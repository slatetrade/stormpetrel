//! Sans-I/O driver pairing `stormpetrel_proto::Connection` with `rustls::quic`
//! for interoperability tests against `quinn-proto`.

use std::{alloc::Global, sync::Arc, time::Duration};

use rustls::{
  pki_types::ServerName,
  quic::{
    ClientConnection, Connection as QuicTls, KeyChange, Secrets, ServerConnection,
    Version as QuicVersion,
  },
};
use stormpetrel_proto::{
  Accepted, Arrival, Client, Config, Connection, ConnectionId, CryptoError, EarlyData,
  EcnCodepoint, Event, Handled, Lent, Level, Path, ProtectedPacket, Reason, Role, Server, Target,
  Time, Transmit, packet::decode_packet,
};

use crate::our_crypto::{OurCrypto, from_keys, from_packet_key_set};

/// Non-zero monotonic origin for `stormpetrel_proto::Time` in tests.
pub const BASE_TIME_NS: u64 = 1_000_000_000;

/// Fixed wall-clock date in seconds since Unix epoch (`2026-06-01T00:00:00Z`),
/// aligned with `tls_fixture::FixedClock`.
pub const WALL_DATE_SECS: u64 = 1_780_272_000;

/// Local connection ID length used by our test endpoints (`>= 4` octets).
pub const OUR_CID_LEN: usize = 8;

/// Maximum number of buffered early-packet remainders per connection.
const KEPT_CAP: usize = 16;

/// Converts simulated elapsed time to a `stormpetrel_proto::Time`.
#[inline]
pub const fn sim_to_time(sim: Duration) -> Time {
  Time::from_nanos(BASE_TIME_NS).saturating_add(sim)
}

/// Converts a `stormpetrel_proto::Time` back to simulated elapsed time.
#[inline]
pub const fn time_to_sim(at: Time) -> Duration {
  at.since(Time::from_nanos(BASE_TIME_NS))
}

/// Converts a `stormpetrel_proto::EcnCodepoint` to the two-bit `line` ECN value.
#[inline]
pub const fn our_ecn_to_bits(ecn: EcnCodepoint) -> u8 {
  match ecn {
    EcnCodepoint::NotEct => 0b00,
    EcnCodepoint::Ect1 => 0b01,
    EcnCodepoint::Ect0 => 0b10,
    EcnCodepoint::Ce => 0b11,
  }
}

/// Converts a two-bit `line` ECN value to `stormpetrel_proto::EcnCodepoint`.
#[inline]
pub const fn bits_to_our_ecn(bits: u8) -> EcnCodepoint {
  match bits & 0b11 {
    0b01 => EcnCodepoint::Ect1,
    0b10 => EcnCodepoint::Ect0,
    0b11 => EcnCodepoint::Ce,
    _ => EcnCodepoint::NotEct,
  }
}

fn splitmix64(state: &mut u64) -> u64 {
  *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
  let mut z = *state;
  z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
  z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
  z ^ (z >> 31)
}

fn fill_chance(state: &mut u64, buf: &mut [u8]) {
  for chunk in buf.chunks_mut(8) {
    let word = splitmix64(state).to_le_bytes();
    chunk.copy_from_slice(&word[..chunk.len()]);
  }
}

fn make_cid(seed: u64, tag: u8) -> ConnectionId {
  let mut st = seed ^ ((tag as u64).wrapping_mul(0x517c_c1b7_2722_0a95));
  let bytes = splitmix64(&mut st).to_le_bytes();
  ConnectionId::from_slice(&bytes).expect("8-octet connection ID")
}

struct KeptPacket {
  arrival: Arrival,
  rest: Vec<u8>,
}

/// Client-side test endpoint backed by `stormpetrel_proto::Connection`.
pub type OurClient = OurEnd<Client>;

/// Server-side test endpoint backed by `stormpetrel_proto::Connection`.
pub type OurServer = OurEnd<Server>;

/// Test endpoint driving `stormpetrel_proto::Connection<Ro, OurCrypto, Vec<u8>>`
/// alongside `rustls::quic`.
pub struct OurEnd<Ro: Role> {
  conn: Connection<Ro, OurCrypto, Vec<u8>>,
  tls: Option<QuicTls>,
  server_tls_init: Option<(Arc<rustls::ServerConfig>, u64)>,
  secrets: Option<Secrets>,
  write_level: Level,
  peer_params_delivered: bool,
  has_handshake_keys: bool,
  has_one_rtt_keys: bool,
  handshake_completed: bool,
  confirmed: bool,
  closed_reason: Option<Reason>,
  peer_close_reason: Vec<u8>,
  stream_rx: Vec<u8>,
  stream_fin: bool,
  kept: Vec<KeptPacket>,
  max_kept: usize,
  key_updates_supplied: u32,
  tx_datagrams: u64,
  tx_bytes: u64,
  rx_datagrams: u64,
  install_data_chance: u64,
  rng: u64,
}

impl OurClient {
  /// Starts a new outbound client connection and queues its TLS ClientHello.
  pub fn connect(
    now: Time,
    config: &Config,
    client_tls: Arc<rustls::ClientConfig>,
    reset_secret: &[u8],
    seed: u64,
    install_data_chance: u64,
    path: Path,
  ) -> Self {
    let our_id = make_cid(seed, 0xc1);
    let first_id = make_cid(seed, 0xd1);
    let target = Target::new(our_id, first_id, path, &[]).expect("valid client target");
    let conn = Connection::connect_in(now, config, OurCrypto::new(reset_secret), target, Global)
      .expect("client connect_in");

    let mut tp_buf = [0u8; 512];
    let tp_len = conn
      .local_parameters(seed ^ 0x1111_2222_3333_4444, &mut tp_buf)
      .expect("client local_parameters");
    let tls_conn = ClientConnection::new(
      client_tls,
      QuicVersion::V1,
      ServerName::try_from("localhost").expect("localhost server name"),
      tp_buf[..tp_len].to_vec(),
    )
    .expect("rustls quic client");

    let mut end = Self {
      conn,
      tls: Some(QuicTls::Client(tls_conn)),
      server_tls_init: None,
      secrets: None,
      write_level: Level::Initial,
      peer_params_delivered: false,
      has_handshake_keys: false,
      has_one_rtt_keys: false,
      handshake_completed: false,
      confirmed: false,
      closed_reason: None,
      peer_close_reason: Vec::new(),
      stream_rx: Vec::new(),
      stream_fin: false,
      kept: Vec::new(),
      max_kept: 0,
      key_updates_supplied: 0,
      tx_datagrams: 0,
      tx_bytes: 0,
      rx_datagrams: 0,
      install_data_chance,
      rng: seed ^ 0xa5a5_5a5a_0123_4567,
    };
    let _ = end.drain_write_hs(now);
    end.poll_events();
    end
  }
}

impl OurServer {
  /// Constructs an accepted server connection before any datagram is processed.
  ///
  /// TLS state is deferred until the first `Lent::Crypto` slice arrives so an
  /// unopened or immediately closed connection constructs no TLS state.
  pub fn accept_unstarted(
    config: &Config,
    server_tls: Arc<rustls::ServerConfig>,
    reset_secret: &[u8],
    seed: u64,
    install_data_chance: u64,
    accepted: Accepted,
  ) -> Self {
    let our_id = make_cid(seed, 0x51);
    let conn = Connection::accept_in(
      config,
      OurCrypto::new(reset_secret),
      accepted,
      our_id,
      Global,
    )
    .expect("server accept_in");
    Self {
      conn,
      tls: None,
      server_tls_init: Some((server_tls, seed ^ 0x5555_6666_7777_8888)),
      secrets: None,
      write_level: Level::Initial,
      peer_params_delivered: false,
      has_handshake_keys: false,
      has_one_rtt_keys: false,
      handshake_completed: false,
      confirmed: false,
      closed_reason: None,
      peer_close_reason: Vec::new(),
      stream_rx: Vec::new(),
      stream_fin: false,
      kept: Vec::new(),
      max_kept: 0,
      key_updates_supplied: 0,
      tx_datagrams: 0,
      tx_bytes: 0,
      rx_datagrams: 0,
      install_data_chance,
      rng: seed ^ 0x5a5a_a5a5_7654_3210,
    }
  }

  /// Extracts connection IDs from an incoming Initial datagram using
  /// `packet::decode_packet`, accepts the connection, and processes the datagram.
  pub fn accept_from_datagram(
    now: Time,
    config: &Config,
    server_tls: Arc<rustls::ServerConfig>,
    reset_secret: &[u8],
    seed: u64,
    install_data_chance: u64,
    arrival: Arrival,
    first_datagram: &mut [u8],
  ) -> Option<Self> {
    let Ok((_, ProtectedPacket::Initial(init))) = decode_packet(first_datagram, OUR_CID_LEN) else {
      return None;
    };
    let accepted = Accepted::new(
      arrival.path(),
      init.dcid(),
      init.scid(),
      arrival.at(),
      WALL_DATE_SECS,
    );
    let mut server = Self::accept_unstarted(
      config,
      server_tls,
      reset_secret,
      seed,
      install_data_chance,
      accepted,
    );
    server.handle_datagram(now, arrival, first_datagram);
    Some(server)
  }
}

impl<Ro: Role> OurEnd<Ro> {
  fn is_closed_or_over(&self) -> bool {
    self.closed_reason.is_some() || self.conn.is_over()
  }

  fn collect_lent(
    lent: Lent<'_>,
    crypto_out: &mut Vec<(Level, Vec<u8>)>,
    stream_rx: &mut Vec<u8>,
    stream_fin: &mut bool,
    peer_close_reason: &mut Vec<u8>,
  ) -> usize {
    match lent {
      Lent::Crypto(piece) => {
        crypto_out.push((piece.level(), piece.octets().to_vec()));
        piece.octets().len()
      }
      Lent::Stream(piece) => {
        stream_rx.extend_from_slice(piece.octets());
        if piece.end() {
          *stream_fin = true;
        }
        piece.octets().len()
      }
      Lent::Reason(text) => {
        peer_close_reason.clear();
        peer_close_reason.extend_from_slice(text);
        0
      }
      Lent::Datagram(_) | Lent::Token(_) => 0,
    }
  }

  fn ensure_server_tls(&mut self) {
    if self.tls.is_some() || self.is_closed_or_over() {
      return;
    }
    let Some((server_tls, tp_seed)) = self.server_tls_init.take() else {
      return;
    };
    let mut tp_buf = [0u8; 512];
    let tp_len = self
      .conn
      .local_parameters(tp_seed, &mut tp_buf)
      .expect("server local_parameters");
    let tls_conn = ServerConnection::new(server_tls, QuicVersion::V1, tp_buf[..tp_len].to_vec())
      .expect("rustls quic server");
    self.tls = Some(QuicTls::Server(tls_conn));
  }

  fn maybe_deliver_peer_params(&mut self, now: Time) {
    if self.peer_params_delivered || self.is_closed_or_over() {
      return;
    }
    let tp_owned = self
      .tls
      .as_ref()
      .and_then(QuicTls::quic_transport_parameters)
      .map(<[u8]>::to_vec);
    if let Some(tp) = tp_owned {
      self.peer_params_delivered = true;
      self.conn.peer_parameters(now, &tp, EarlyData::NotSent);
      self.poll_events();
    }
  }

  fn drain_write_hs(&mut self, now: Time) -> bool {
    let mut progressed = false;

    loop {
      if self.is_closed_or_over() {
        break;
      }
      self.maybe_deliver_peer_params(now);
      if self.is_closed_or_over() {
        break;
      }

      let mut out = Vec::new();
      let kc = match self.tls.as_mut() {
        Some(tls) => tls.write_hs(&mut out),
        None => break,
      };

      // Deliver peer transport parameters strictly ahead of any key installation.
      self.maybe_deliver_peer_params(now);
      if self.is_closed_or_over() {
        break;
      }

      if !out.is_empty() {
        let level = self.write_level;
        match self.conn.write_crypto(level, out) {
          Ok(()) => {}
          Err((_, CryptoError::Discarded)) => {
            self.poll_events();
            break;
          }
          Err((_, err)) => panic!("write_crypto({level:?}) failed: {err:?}"),
        }
      }

      match kc {
        Some(KeyChange::Handshake { keys }) => {
          let (hdr, pkt) = from_keys(keys);
          self.conn.install_handshake(hdr, pkt);
          self.has_handshake_keys = true;
          self.write_level = Level::Handshake;
          progressed = true;
          self.poll_events();
        }
        Some(KeyChange::OneRtt { keys, mut next }) => {
          let (hdr, pkt_now) = from_keys(keys);
          let pkt_next = from_packet_key_set(next.next_packet_keys());
          self.secrets = Some(next);
          self
            .conn
            .install_data(hdr, pkt_now, pkt_next, self.install_data_chance);
          self.has_one_rtt_keys = true;
          self.write_level = Level::Data;
          progressed = true;
          self.poll_events();
        }
        None => break,
      }
    }

    let tls_done = self.tls.as_ref().is_some_and(|tls| !tls.is_handshaking());
    if !self.is_closed_or_over() && !self.handshake_completed && tls_done {
      self.maybe_deliver_peer_params(now);
      if !self.is_closed_or_over() {
        self.handshake_completed = true;
        self.conn.handshake_complete(now);
        progressed = true;
        self.poll_events();
      }
    }

    progressed
  }

  fn pump_tls(&mut self, now: Time, chunks: Vec<(Level, Vec<u8>)>) -> bool {
    if chunks.is_empty() || self.is_closed_or_over() {
      return false;
    }
    self.ensure_server_tls();
    let mut progressed = false;

    for (_level, bytes) in chunks {
      if self.is_closed_or_over() {
        break;
      }
      let read_res = match self.tls.as_mut() {
        Some(tls) =>
        {
          #[allow(deprecated)]
          tls.read_hs(&bytes)
        }
        None => break,
      };
      if read_res.is_err() {
        let alert = self
          .tls
          .as_ref()
          .and_then(QuicTls::alert)
          .map(u8::from)
          .unwrap_or(80);
        self.conn.fail(now, alert);
        self.poll_events();
        return progressed;
      }
      progressed |= self.drain_write_hs(now);
    }

    progressed
  }

  fn drain_kept(&mut self, now: Time) {
    loop {
      if self.kept.is_empty() || self.is_closed_or_over() {
        break;
      }
      let pending = std::mem::take(&mut self.kept);
      let mut crypto_out = Vec::new();
      let mut made_progress = false;

      for mut item in pending {
        if self.is_closed_or_over() {
          break;
        }
        let prev_len = item.rest.len();
        let handled = self
          .conn
          .handle_rest(now, item.arrival, &mut item.rest, |lent| {
            Self::collect_lent(
              lent,
              &mut crypto_out,
              &mut self.stream_rx,
              &mut self.stream_fin,
              &mut self.peer_close_reason,
            )
          });
        self.poll_events();
        match handled {
          Handled::Whole => {
            made_progress = true;
          }
          Handled::Rest(off) => {
            if off > 0 {
              made_progress = true;
            }
            if off < prev_len && self.kept.len() < KEPT_CAP {
              self.kept.push(KeptPacket {
                arrival: item.arrival,
                rest: item.rest[off..].to_vec(),
              });
              self.max_kept = self.max_kept.max(self.kept.len());
            }
          }
        }
      }

      if !crypto_out.is_empty() {
        made_progress |= self.pump_tls(now, crypto_out);
      }
      self.poll_events();

      if !made_progress {
        break;
      }
    }
  }

  fn poll_events(&mut self) {
    while let Some(ev) = self.conn.poll_event() {
      match ev {
        Event::WantsKeys => {
          if let Some(secrets) = self.secrets.as_mut() {
            let next_pkt = from_packet_key_set(secrets.next_packet_keys());
            if self.conn.bring_next_keys(next_pkt) {
              self.key_updates_supplied += 1;
            }
          }
        }
        Event::Confirmed => {
          self.confirmed = true;
        }
        Event::Closed(reason) => {
          assert!(
            self.closed_reason.is_none(),
            "Event::Closed delivered more than once: prev={:?}, new={:?}",
            self.closed_reason,
            reason
          );
          self.closed_reason = Some(reason);
        }
        _ => {}
      }
    }
  }

  /// Feeds one incoming datagram, retains any early-key remainder, pumps TLS,
  /// and replays retained remainders whenever new keys or completion arrive.
  pub fn handle_datagram(&mut self, now: Time, arrival: Arrival, datagram: &mut [u8]) {
    self.rx_datagrams += 1;
    let mut crypto_out = Vec::new();
    let handled = self.conn.handle_datagram(arrival, datagram, |lent| {
      Self::collect_lent(
        lent,
        &mut crypto_out,
        &mut self.stream_rx,
        &mut self.stream_fin,
        &mut self.peer_close_reason,
      )
    });
    self.poll_events();

    if let Handled::Rest(off) = handled
      && off < datagram.len()
      && !self.is_closed_or_over()
      && self.kept.len() < KEPT_CAP
    {
      self.kept.push(KeptPacket {
        arrival,
        rest: datagram[off..].to_vec(),
      });
      self.max_kept = self.max_kept.max(self.kept.len());
    }

    if !crypto_out.is_empty() && !self.is_closed_or_over() {
      let tls_progressed = self.pump_tls(now, crypto_out);
      if tls_progressed && !self.kept.is_empty() {
        self.drain_kept(now);
      }
    }
    self.poll_events();
  }

  /// Advances connection timers to `now`.
  pub fn handle_deadline(&mut self, now: Time) {
    self.conn.handle_deadline(now);
    self.poll_events();
  }

  /// Returns the earliest connection timer deadline.
  pub fn deadline(&self) -> Option<Time> {
    self.conn.deadline()
  }

  /// Emits the next outbound datagram into `out`.
  pub fn poll_transmit(&mut self, now: Time, out: &mut [u8]) -> Option<Transmit> {
    let mut rng = self.rng;
    let tx = self
      .conn
      .poll_transmit(now, |buf| fill_chance(&mut rng, buf), out, 1);
    self.rng = rng;
    if let Some(ref t) = tx {
      self.tx_datagrams += 1;
      self.tx_bytes += t.len() as u64;
    }
    self.poll_events();
    tx
  }

  /// Initiates an application close with `code` and `reason`.
  pub fn close(&mut self, now: Time, code: u64, reason: &[u8]) -> bool {
    let ok = self.conn.close(now, code, reason.to_vec());
    self.poll_events();
    ok
  }

  /// Returns `true` once the connection has reached its terminal state.
  pub fn is_over(&self) -> bool {
    self.conn.is_over()
  }

  /// Exports 32 octets of TLS keying material for `label` and `context`.
  pub fn export_keying_material(&self, label: &[u8], context: &[u8]) -> [u8; 32] {
    let tls = self.tls.as_ref().expect("TLS state must exist for EKM");
    tls
      .export_keying_material([0u8; 32], label, Some(context))
      .expect("our export_keying_material")
  }

  /// Returns `true` if a `rustls` connection instance was created.
  pub fn has_tls(&self) -> bool {
    self.tls.is_some()
  }

  /// Returns `true` once Handshake keys have been installed.
  pub fn has_handshake_keys(&self) -> bool {
    self.has_handshake_keys
  }

  /// Returns `true` once 1-RTT keys have been installed.
  pub fn has_one_rtt_keys(&self) -> bool {
    self.has_one_rtt_keys
  }

  /// Returns `true` once `handshake_complete` has been delivered.
  pub fn is_handshake_completed(&self) -> bool {
    self.handshake_completed
  }

  /// Returns `true` once `Event::Confirmed` has been observed.
  pub fn is_confirmed(&self) -> bool {
    self.confirmed
  }

  /// Returns the single closing reason delivered via `Event::Closed`, if any.
  pub fn closed_reason(&self) -> Option<Reason> {
    self.closed_reason
  }

  /// Returns the peer's `CONNECTION_CLOSE` reason phrase received via `Lent::Reason`.
  pub fn peer_close_reason(&self) -> &[u8] {
    &self.peer_close_reason
  }

  /// Returns all contiguous stream octets received via `Lent::Stream`.
  pub fn stream_rx(&self) -> &[u8] {
    &self.stream_rx
  }

  /// Returns `true` if `Lent::Stream` observed `FIN`.
  pub fn stream_fin(&self) -> bool {
    self.stream_fin
  }

  /// Returns the peak number of buffered early packets held simultaneously.
  pub fn max_kept(&self) -> usize {
    self.max_kept
  }

  /// Returns how many next-generation 1-RTT key sets were supplied via `bring_next_keys`.
  pub fn key_updates_supplied(&self) -> u32 {
    self.key_updates_supplied
  }

  /// Returns total outbound datagrams emitted by this endpoint.
  pub fn tx_datagrams(&self) -> u64 {
    self.tx_datagrams
  }

  /// Returns total outbound octets emitted by this endpoint.
  pub fn tx_bytes(&self) -> u64 {
    self.tx_bytes
  }

  /// Returns total inbound datagrams delivered to this endpoint.
  pub fn rx_datagrams(&self) -> u64 {
    self.rx_datagrams
  }
}
