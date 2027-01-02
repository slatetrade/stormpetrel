//! Whole-handshake cost harness for `stormpetrel-proto` (client and server)
//! alongside the shared `HandshakeMetrics` report format used by both
//! `stormpetrel` and `quinn-proto` (`v011` and `main_git`).

use std::{
  alloc::Global,
  hint::black_box,
  net::{IpAddr, Ipv4Addr, SocketAddr},
  sync::Arc,
  time::Duration,
};

use line::{Line, Plan};
use rustls::{
  pki_types::ServerName,
  quic::{ClientConnection, KeyChange, Secrets, ServerConnection, Version as QuicVersion},
};
use stormpetrel_proto::{
  Accepted, Arrival, Client, Config, Connection, ConnectionId, CryptoError, EarlyData,
  EcnCodepoint, Event, Handled, Lent, Level, Path, ProtectedPacket, Server, Target, Time, Transmit,
  packet::decode_packet,
};

use crate::{
  counting::{self, Bucket},
  our_crypto::{OurCrypto, from_keys, from_packet_key_set},
  tls_fixture::TlsFixture,
};

const BASE_TIME_NS: u64 = 1_000_000_000;
const WALL_DATE_SECS: u64 = 1_780_272_000;
const OUR_CID_LEN: usize = 8;
const OUR_RESET_SECRET: &[u8] = b"stormpetrel-against-reset-secret";
const INSTALL_DATA_CHANCE: u64 = 500;
const KEPT_CAP: usize = 16;

/// Seed shared across all engines for deterministic TLS and network setup.
pub const HANDSHAKE_BASE_SEED: u64 = 0x4853_c057_0001;

/// Number of live settled connections used to measure confirmed-at-rest memory.
pub const REST_CONNECTIONS: usize = 100;

/// Maximum virtual time allowed after confirmation for delayed ACKs to settle.
pub const SETTLE_CAP: Duration = Duration::from_millis(500);

/// Threshold above which a pending connection timer is considered idle (at rest).
pub const IDLE_TIMER_THRESHOLD: Duration = Duration::from_secs(1);

pub const CLIENT_ADDR: SocketAddr =
  SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 10_000);
pub const SERVER_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 443);

/// Structured whole-handshake cost metrics printed by `--handshake-metrics`.
pub struct HandshakeMetrics {
  pub engine: &'static str,
  pub reserves: bool,
  pub confirm_sim_ns: u64,
  pub confirm_client_tx_datagrams: u64,
  pub confirm_client_tx_bytes: u64,
  pub confirm_server_tx_datagrams: u64,
  pub confirm_server_tx_bytes: u64,
  pub settled_sim_ns: u64,
  pub settled_client_tx_datagrams: u64,
  pub settled_client_tx_bytes: u64,
  pub settled_server_tx_datagrams: u64,
  pub settled_server_tx_bytes: u64,
  pub settled_line_sent: u64,
  pub settled_line_delivered: u64,
  pub settled_fingerprint: u64,
  pub client_hs_allocs: u64,
  pub client_hs_bytes: u64,
  pub client_hs_tls_allocs: Option<u64>,
  pub client_hs_tls_bytes: Option<u64>,
  pub client_hs_quic_allocs: Option<u64>,
  pub client_hs_quic_bytes: Option<u64>,
  pub server_hs_allocs: u64,
  pub server_hs_bytes: u64,
  pub server_hs_tls_allocs: Option<u64>,
  pub server_hs_tls_bytes: Option<u64>,
  pub server_hs_quic_allocs: Option<u64>,
  pub server_hs_quic_bytes: Option<u64>,
  pub client_post_confirm_allocs: u64,
  pub client_post_confirm_bytes: u64,
  pub server_post_confirm_allocs: u64,
  pub server_post_confirm_bytes: u64,
  pub client_peak_bytes: usize,
  pub server_peak_bytes: usize,
  pub rest_conns: usize,
  pub client_rest_total_bytes: usize,
  pub client_rest_struct_bytes: usize,
  pub client_rest_heap_bytes: usize,
  pub client_rest_quic_bytes: Option<usize>,
  pub client_rest_tls_bytes: Option<usize>,
  pub client_rest_ep_marginal_bytes: Option<usize>,
  pub server_rest_total_bytes: usize,
  pub server_rest_struct_bytes: usize,
  pub server_rest_heap_bytes: usize,
  pub server_rest_quic_bytes: Option<usize>,
  pub server_rest_tls_bytes: Option<usize>,
  pub server_rest_ep_marginal_bytes: Option<usize>,
}

fn opt_u64(v: Option<u64>) -> String {
  match v {
    Some(x) => x.to_string(),
    None => "null".to_owned(),
  }
}

fn opt_usize(v: Option<usize>) -> String {
  match v {
    Some(x) => x.to_string(),
    None => "null".to_owned(),
  }
}

impl HandshakeMetrics {
  pub fn to_json(&self) -> String {
    format!(
      "{{\"engine\":\"{}\",\"reserves\":{},\
       \"confirm_sim_ns\":{},\"confirm_client_tx_datagrams\":{},\"confirm_client_tx_bytes\":{},\
       \"confirm_server_tx_datagrams\":{},\"confirm_server_tx_bytes\":{},\
       \"settled_sim_ns\":{},\"settled_client_tx_datagrams\":{},\"settled_client_tx_bytes\":{},\
       \"settled_server_tx_datagrams\":{},\"settled_server_tx_bytes\":{},\
       \"settled_line_sent\":{},\"settled_line_delivered\":{},\"settled_fingerprint\":{},\
       \"client_hs_allocs\":{},\"client_hs_bytes\":{},\
       \"client_hs_tls_allocs\":{},\"client_hs_tls_bytes\":{},\
       \"client_hs_quic_allocs\":{},\"client_hs_quic_bytes\":{},\
       \"server_hs_allocs\":{},\"server_hs_bytes\":{},\
       \"server_hs_tls_allocs\":{},\"server_hs_tls_bytes\":{},\
       \"server_hs_quic_allocs\":{},\"server_hs_quic_bytes\":{},\
       \"client_post_confirm_allocs\":{},\"client_post_confirm_bytes\":{},\
       \"server_post_confirm_allocs\":{},\"server_post_confirm_bytes\":{},\
       \"client_peak_bytes\":{},\"server_peak_bytes\":{},\
       \"rest_conns\":{},\
       \"client_rest_total_bytes\":{},\"client_rest_struct_bytes\":{},\"client_rest_heap_bytes\":{},\
       \"client_rest_quic_bytes\":{},\"client_rest_tls_bytes\":{},\"client_rest_ep_marginal_bytes\":{},\
       \"server_rest_total_bytes\":{},\"server_rest_struct_bytes\":{},\"server_rest_heap_bytes\":{},\
       \"server_rest_quic_bytes\":{},\"server_rest_tls_bytes\":{},\"server_rest_ep_marginal_bytes\":{}}}",
      self.engine,
      self.reserves,
      self.confirm_sim_ns,
      self.confirm_client_tx_datagrams,
      self.confirm_client_tx_bytes,
      self.confirm_server_tx_datagrams,
      self.confirm_server_tx_bytes,
      self.settled_sim_ns,
      self.settled_client_tx_datagrams,
      self.settled_client_tx_bytes,
      self.settled_server_tx_datagrams,
      self.settled_server_tx_bytes,
      self.settled_line_sent,
      self.settled_line_delivered,
      self.settled_fingerprint,
      self.client_hs_allocs,
      self.client_hs_bytes,
      opt_u64(self.client_hs_tls_allocs),
      opt_u64(self.client_hs_tls_bytes),
      opt_u64(self.client_hs_quic_allocs),
      opt_u64(self.client_hs_quic_bytes),
      self.server_hs_allocs,
      self.server_hs_bytes,
      opt_u64(self.server_hs_tls_allocs),
      opt_u64(self.server_hs_tls_bytes),
      opt_u64(self.server_hs_quic_allocs),
      opt_u64(self.server_hs_quic_bytes),
      self.client_post_confirm_allocs,
      self.client_post_confirm_bytes,
      self.server_post_confirm_allocs,
      self.server_post_confirm_bytes,
      self.client_peak_bytes,
      self.server_peak_bytes,
      self.rest_conns,
      self.client_rest_total_bytes,
      self.client_rest_struct_bytes,
      self.client_rest_heap_bytes,
      opt_usize(self.client_rest_quic_bytes),
      opt_usize(self.client_rest_tls_bytes),
      opt_usize(self.client_rest_ep_marginal_bytes),
      self.server_rest_total_bytes,
      self.server_rest_struct_bytes,
      self.server_rest_heap_bytes,
      opt_usize(self.server_rest_quic_bytes),
      opt_usize(self.server_rest_tls_bytes),
      opt_usize(self.server_rest_ep_marginal_bytes),
    )
  }
}

#[inline]
const fn sim_to_time(sim: Duration) -> Time {
  Time::from_nanos(BASE_TIME_NS).saturating_add(sim)
}

#[inline]
const fn time_to_sim(at: Time) -> Duration {
  at.since(Time::from_nanos(BASE_TIME_NS))
}

#[inline]
const fn our_ecn_to_bits(ecn: EcnCodepoint) -> u8 {
  match ecn {
    EcnCodepoint::NotEct => 0b00,
    EcnCodepoint::Ect1 => 0b01,
    EcnCodepoint::Ect0 => 0b10,
    EcnCodepoint::Ce => 0b11,
  }
}

#[inline]
const fn bits_to_our_ecn(bits: u8) -> EcnCodepoint {
  match bits & 0b11 {
    0b01 => EcnCodepoint::Ect1,
    0b10 => EcnCodepoint::Ect0,
    0b11 => EcnCodepoint::Ce,
    _ => EcnCodepoint::NotEct,
  }
}

#[inline]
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

struct CryptoScratch {
  buf: Vec<u8>,
  spans: Vec<(usize, usize)>,
}

impl CryptoScratch {
  fn new() -> Self {
    Self {
      buf: Vec::with_capacity(4_096),
      spans: Vec::with_capacity(8),
    }
  }

  #[inline]
  fn clear(&mut self) {
    self.buf.clear();
    self.spans.clear();
  }

  #[inline]
  fn push(&mut self, octets: &[u8]) {
    let start = self.buf.len();
    self.buf.extend_from_slice(octets);
    self.spans.push((start, self.buf.len()));
  }

  #[inline]
  fn is_empty(&self) -> bool {
    self.spans.is_empty()
  }
}

struct SpClient {
  conn: Connection<Client, OurCrypto, Vec<u8>>,
  tls: Option<ClientConnection>,
  secrets: Option<Secrets>,
  write_level: Level,
  peer_params_delivered: bool,
  handshake_completed: bool,
  confirmed: bool,
  kept: Vec<KeptPacket>,
  rng: u64,
}

impl SpClient {
  fn connect(
    now: Time,
    config: &Config,
    client_tls: Arc<rustls::ClientConfig>,
    crypto: OurCrypto,
    seed: u64,
    path: Path,
  ) -> Self {
    let our_id = make_cid(seed, 0xc1);
    let first_id = make_cid(seed, 0xd1);
    let target = Target::new(our_id, first_id, path, &[]).expect("valid client target");
    let conn =
      Connection::connect_in(now, config, crypto, target, Global).expect("client connect_in");

    let mut tp_buf = [0u8; 512];
    let tp_len = conn
      .local_parameters(seed ^ 0x1111_2222_3333_4444, &mut tp_buf)
      .expect("client local_parameters");
    let tls_conn = counting::in_tls_scope(|| {
      ClientConnection::new(
        client_tls,
        QuicVersion::V1,
        ServerName::try_from("localhost").expect("localhost"),
        tp_buf[..tp_len].to_vec(),
      )
      .expect("rustls quic client")
    });

    let mut end = Self {
      conn,
      tls: Some(tls_conn),
      secrets: None,
      write_level: Level::Initial,
      peer_params_delivered: false,
      handshake_completed: false,
      confirmed: false,
      kept: Vec::new(),
      rng: seed ^ 0xa5a5_5a5a_0123_4567,
    };
    let _ = end.drain_write_hs(now);
    end.poll_events();
    end
  }

  fn maybe_deliver_peer_params(&mut self, now: Time) {
    if self.peer_params_delivered || self.conn.is_over() {
      return;
    }
    if let Some(tp) = self
      .tls
      .as_ref()
      .and_then(|t| t.quic_transport_parameters())
    {
      self.peer_params_delivered = true;
      self.conn.peer_parameters(now, tp, EarlyData::NotSent);
      self.poll_events();
    }
  }

  fn drain_write_hs(&mut self, now: Time) -> bool {
    let mut progressed = false;
    loop {
      if self.conn.is_over() {
        break;
      }
      self.maybe_deliver_peer_params(now);
      if self.conn.is_over() {
        break;
      }
      let mut out = Vec::new();
      let kc = match self.tls.as_mut() {
        Some(tls) => counting::in_tls_scope(|| tls.write_hs(&mut out)),
        None => break,
      };
      self.maybe_deliver_peer_params(now);
      if self.conn.is_over() {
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
          Err((_, err)) => panic!("client write_crypto({level:?}) failed: {err:?}"),
        }
      }
      match kc {
        Some(KeyChange::Handshake { keys }) => {
          let (hdr, pkt) = from_keys(keys);
          self.conn.install_handshake(hdr, pkt);
          self.write_level = Level::Handshake;
          progressed = true;
          self.poll_events();
        }
        Some(KeyChange::OneRtt { keys, mut next }) => {
          let (hdr, pkt_now) = from_keys(keys);
          let pkt_next = counting::in_tls_scope(|| from_packet_key_set(next.next_packet_keys()));
          self.secrets = Some(next);
          self
            .conn
            .install_data(hdr, pkt_now, pkt_next, INSTALL_DATA_CHANCE);
          self.write_level = Level::Data;
          progressed = true;
          self.poll_events();
        }
        None => break,
      }
    }
    let tls_done = self.tls.as_ref().is_some_and(|t| !t.is_handshaking());
    if !self.conn.is_over() && !self.handshake_completed && tls_done {
      self.maybe_deliver_peer_params(now);
      if !self.conn.is_over() {
        self.handshake_completed = true;
        self.conn.handshake_complete(now);
        progressed = true;
        self.poll_events();
      }
    }
    progressed
  }

  fn pump_tls(&mut self, now: Time, scratch: &CryptoScratch) -> bool {
    let mut progressed = false;
    for &(start, end) in &scratch.spans {
      if self.conn.is_over() {
        break;
      }
      let slice = &scratch.buf[start..end];
      let res = match self.tls.as_mut() {
        Some(tls) => counting::in_tls_scope(|| {
          #[allow(deprecated)]
          tls.read_hs(slice)
        }),
        None => break,
      };
      if let Err(err) = res {
        panic!("client TLS error during lossless handshake: {err:?}");
      }
      progressed |= self.drain_write_hs(now);
    }
    progressed
  }

  fn drain_kept(&mut self, now: Time, scratch: &mut CryptoScratch) {
    loop {
      if self.kept.is_empty() || self.conn.is_over() {
        break;
      }
      let pending = std::mem::take(&mut self.kept);
      let mut made_progress = false;
      for mut item in pending {
        if self.conn.is_over() {
          break;
        }
        let mut off = 0usize;
        loop {
          scratch.clear();
          let handled = self
            .conn
            .handle_rest(now, item.arrival, &mut item.rest[off..], |lent| {
              if let Lent::Crypto(piece) = lent {
                scratch.push(piece.octets());
                piece.octets().len()
              } else {
                0
              }
            });
          self.poll_events();
          let progressed = if !scratch.is_empty() && !self.conn.is_over() {
            self.pump_tls(now, scratch)
          } else {
            false
          };
          made_progress |= progressed;
          match handled {
            Handled::Whole => {
              made_progress = true;
              break;
            }
            Handled::Rest(rel) => {
              if rel > 0 {
                made_progress = true;
              }
              off += rel;
              if off >= item.rest.len() || self.conn.is_over() {
                break;
              }
              if progressed {
                continue;
              }
              if self.kept.len() < KEPT_CAP {
                self.kept.push(KeptPacket {
                  arrival: item.arrival,
                  rest: item.rest[off..].to_vec(),
                });
              }
              break;
            }
          }
        }
      }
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
            let next_pkt =
              counting::in_tls_scope(|| from_packet_key_set(secrets.next_packet_keys()));
            let _ = self.conn.bring_next_keys(next_pkt);
          }
        }
        Event::Confirmed => {
          self.confirmed = true;
        }
        Event::Closed(reason) => {
          let tp_info = self
            .tls
            .as_ref()
            .and_then(|t| t.quic_transport_parameters())
            .map(|tp| {
              (
                tp.len(),
                stormpetrel_proto::transport_params::decode(
                  tp,
                  stormpetrel_proto::EndpointRole::Server,
                ),
              )
            });
          panic!(
            "stormpetrel client unexpectedly closed during handshake: {reason:?}; peer_tp={tp_info:?}"
          );
        }
        _ => {}
      }
    }
  }

  fn handle_datagram(
    &mut self,
    now: Time,
    arrival: Arrival,
    datagram: &mut [u8],
    scratch: &mut CryptoScratch,
  ) {
    let mut off = 0usize;
    let mut first = true;
    loop {
      scratch.clear();
      let handled = if first {
        first = false;
        self
          .conn
          .handle_datagram(arrival, &mut datagram[off..], |lent| {
            if let Lent::Crypto(piece) = lent {
              scratch.push(piece.octets());
              piece.octets().len()
            } else {
              0
            }
          })
      } else {
        self
          .conn
          .handle_rest(now, arrival, &mut datagram[off..], |lent| {
            if let Lent::Crypto(piece) = lent {
              scratch.push(piece.octets());
              piece.octets().len()
            } else {
              0
            }
          })
      };
      self.poll_events();

      let progressed = if !scratch.is_empty() && !self.conn.is_over() {
        self.pump_tls(now, scratch)
      } else {
        false
      };

      match handled {
        Handled::Whole => {
          if progressed && !self.kept.is_empty() {
            self.drain_kept(now, scratch);
          }
          break;
        }
        Handled::Rest(rel) => {
          off += rel;
          if off >= datagram.len() || self.conn.is_over() {
            break;
          }
          if progressed {
            continue;
          }
          if self.kept.len() < KEPT_CAP {
            self.kept.push(KeptPacket {
              arrival,
              rest: datagram[off..].to_vec(),
            });
          }
          break;
        }
      }
    }
    self.poll_events();
  }

  fn handle_deadline(&mut self, now: Time) {
    self.conn.handle_deadline(now);
    self.poll_events();
  }

  fn deadline(&self) -> Option<Time> {
    self.conn.deadline()
  }

  fn poll_transmit(&mut self, now: Time, out: &mut [u8]) -> Option<Transmit> {
    let mut rng = self.rng;
    let tx = self
      .conn
      .poll_transmit(now, |buf| fill_chance(&mut rng, buf), out, 1);
    self.rng = rng;
    self.poll_events();
    tx
  }
}

struct SpServer {
  conn: Connection<Server, OurCrypto, Vec<u8>>,
  tls: Option<ServerConnection>,
  server_tls_init: Option<(Arc<rustls::ServerConfig>, u64)>,
  secrets: Option<Secrets>,
  write_level: Level,
  peer_params_delivered: bool,
  handshake_completed: bool,
  confirmed: bool,
  kept: Vec<KeptPacket>,
  rng: u64,
}

impl SpServer {
  fn accept_from_datagram(
    now: Time,
    config: &Config,
    server_tls: Arc<rustls::ServerConfig>,
    crypto: OurCrypto,
    seed: u64,
    arrival: Arrival,
    datagram: &mut [u8],
    scratch: &mut CryptoScratch,
  ) -> Self {
    let (_, ProtectedPacket::Initial(init)) =
      decode_packet(datagram, OUR_CID_LEN).expect("first server datagram is Initial")
    else {
      panic!("first server datagram was not Initial");
    };
    let accepted = Accepted::new(
      arrival.path(),
      init.dcid(),
      init.scid(),
      arrival.at(),
      WALL_DATE_SECS,
    );
    let our_id = make_cid(seed, 0x51);
    let conn =
      Connection::accept_in(config, crypto, accepted, our_id, Global).expect("server accept_in");
    let mut server = Self {
      conn,
      tls: None,
      server_tls_init: Some((server_tls, seed ^ 0x5555_6666_7777_8888)),
      secrets: None,
      write_level: Level::Initial,
      peer_params_delivered: false,
      handshake_completed: false,
      confirmed: false,
      kept: Vec::new(),
      rng: seed ^ 0x5a5a_a5a5_7654_3210,
    };
    server.handle_datagram(now, arrival, datagram, scratch);
    server
  }

  fn ensure_server_tls(&mut self) {
    if self.tls.is_some() || self.conn.is_over() {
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
    let tls_conn = counting::in_tls_scope(|| {
      ServerConnection::new(server_tls, QuicVersion::V1, tp_buf[..tp_len].to_vec())
        .expect("rustls quic server")
    });
    self.tls = Some(tls_conn);
  }

  fn maybe_deliver_peer_params(&mut self, now: Time) {
    if self.peer_params_delivered || self.conn.is_over() {
      return;
    }
    if let Some(tp) = self
      .tls
      .as_ref()
      .and_then(|t| t.quic_transport_parameters())
    {
      self.peer_params_delivered = true;
      self.conn.peer_parameters(now, tp, EarlyData::NotSent);
      self.poll_events();
    }
  }

  fn drain_write_hs(&mut self, now: Time) -> bool {
    let mut progressed = false;
    loop {
      if self.conn.is_over() {
        break;
      }
      self.maybe_deliver_peer_params(now);
      if self.conn.is_over() {
        break;
      }
      let mut out = Vec::new();
      let kc = match self.tls.as_mut() {
        Some(tls) => counting::in_tls_scope(|| tls.write_hs(&mut out)),
        None => break,
      };
      self.maybe_deliver_peer_params(now);
      if self.conn.is_over() {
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
          Err((_, err)) => panic!("server write_crypto({level:?}) failed: {err:?}"),
        }
      }
      match kc {
        Some(KeyChange::Handshake { keys }) => {
          let (hdr, pkt) = from_keys(keys);
          self.conn.install_handshake(hdr, pkt);
          self.write_level = Level::Handshake;
          progressed = true;
          self.poll_events();
        }
        Some(KeyChange::OneRtt { keys, mut next }) => {
          let (hdr, pkt_now) = from_keys(keys);
          let pkt_next = counting::in_tls_scope(|| from_packet_key_set(next.next_packet_keys()));
          self.secrets = Some(next);
          self
            .conn
            .install_data(hdr, pkt_now, pkt_next, INSTALL_DATA_CHANCE);
          self.write_level = Level::Data;
          progressed = true;
          self.poll_events();
        }
        None => break,
      }
    }
    let tls_done = self.tls.as_ref().is_some_and(|t| !t.is_handshaking());
    if !self.conn.is_over() && !self.handshake_completed && tls_done {
      self.maybe_deliver_peer_params(now);
      if !self.conn.is_over() {
        self.handshake_completed = true;
        self.conn.handshake_complete(now);
        progressed = true;
        self.poll_events();
      }
    }
    progressed
  }

  fn pump_tls(&mut self, now: Time, scratch: &CryptoScratch) -> bool {
    self.ensure_server_tls();
    let mut progressed = false;
    for &(start, end) in &scratch.spans {
      if self.conn.is_over() {
        break;
      }
      let slice = &scratch.buf[start..end];
      let res = match self.tls.as_mut() {
        Some(tls) => counting::in_tls_scope(|| {
          #[allow(deprecated)]
          tls.read_hs(slice)
        }),
        None => break,
      };
      if let Err(err) = res {
        panic!("server TLS error during lossless handshake: {err:?}");
      }
      progressed |= self.drain_write_hs(now);
    }
    progressed
  }

  fn drain_kept(&mut self, now: Time, scratch: &mut CryptoScratch) {
    loop {
      if self.kept.is_empty() || self.conn.is_over() {
        break;
      }
      let pending = std::mem::take(&mut self.kept);
      let mut made_progress = false;
      for mut item in pending {
        if self.conn.is_over() {
          break;
        }
        let mut off = 0usize;
        loop {
          scratch.clear();
          let handled = self
            .conn
            .handle_rest(now, item.arrival, &mut item.rest[off..], |lent| {
              if let Lent::Crypto(piece) = lent {
                scratch.push(piece.octets());
                piece.octets().len()
              } else {
                0
              }
            });
          self.poll_events();
          let progressed = if !scratch.is_empty() && !self.conn.is_over() {
            self.pump_tls(now, scratch)
          } else {
            false
          };
          made_progress |= progressed;
          match handled {
            Handled::Whole => {
              made_progress = true;
              break;
            }
            Handled::Rest(rel) => {
              if rel > 0 {
                made_progress = true;
              }
              off += rel;
              if off >= item.rest.len() || self.conn.is_over() {
                break;
              }
              if progressed {
                continue;
              }
              if self.kept.len() < KEPT_CAP {
                self.kept.push(KeptPacket {
                  arrival: item.arrival,
                  rest: item.rest[off..].to_vec(),
                });
              }
              break;
            }
          }
        }
      }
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
            let next_pkt =
              counting::in_tls_scope(|| from_packet_key_set(secrets.next_packet_keys()));
            let _ = self.conn.bring_next_keys(next_pkt);
          }
        }
        Event::Confirmed => {
          self.confirmed = true;
        }
        Event::Closed(reason) => {
          panic!("stormpetrel server unexpectedly closed during handshake: {reason:?}");
        }
        _ => {}
      }
    }
  }

  fn handle_datagram(
    &mut self,
    now: Time,
    arrival: Arrival,
    datagram: &mut [u8],
    scratch: &mut CryptoScratch,
  ) {
    let mut off = 0usize;
    let mut first = true;
    loop {
      scratch.clear();
      let handled = if first {
        first = false;
        self
          .conn
          .handle_datagram(arrival, &mut datagram[off..], |lent| {
            if let Lent::Crypto(piece) = lent {
              scratch.push(piece.octets());
              piece.octets().len()
            } else {
              0
            }
          })
      } else {
        self
          .conn
          .handle_rest(now, arrival, &mut datagram[off..], |lent| {
            if let Lent::Crypto(piece) = lent {
              scratch.push(piece.octets());
              piece.octets().len()
            } else {
              0
            }
          })
      };
      self.poll_events();

      let progressed = if !scratch.is_empty() && !self.conn.is_over() {
        self.pump_tls(now, scratch)
      } else {
        false
      };

      match handled {
        Handled::Whole => {
          if progressed && !self.kept.is_empty() {
            self.drain_kept(now, scratch);
          }
          break;
        }
        Handled::Rest(rel) => {
          off += rel;
          if off >= datagram.len() || self.conn.is_over() {
            break;
          }
          if progressed {
            continue;
          }
          if self.kept.len() < KEPT_CAP {
            self.kept.push(KeptPacket {
              arrival,
              rest: datagram[off..].to_vec(),
            });
          }
          break;
        }
      }
    }
    self.poll_events();
  }

  fn handle_deadline(&mut self, now: Time) {
    self.conn.handle_deadline(now);
    self.poll_events();
  }

  fn deadline(&self) -> Option<Time> {
    self.conn.deadline()
  }

  fn poll_transmit(&mut self, now: Time, out: &mut [u8]) -> Option<Transmit> {
    let mut rng = self.rng;
    let tx = self
      .conn
      .poll_transmit(now, |buf| fill_chance(&mut rng, buf), out, 1);
    self.rng = rng;
    self.poll_events();
    tx
  }
}

enum ClientAction<'a> {
  Connect {
    now: Time,
    config: &'a Config,
    client_tls: &'a Arc<rustls::ClientConfig>,
    crypto: &'a OurCrypto,
    seed: u64,
    path: Path,
    slot: &'a mut Option<SpClient>,
  },
  PollTransmit {
    client: &'a mut SpClient,
    now: Time,
    out: &'a mut [u8],
    tx_out: &'a mut Option<Transmit>,
  },
  Deadline {
    client: &'a SpClient,
    out: &'a mut Option<Time>,
  },
  HandleDeadline {
    client: &'a mut SpClient,
    now: Time,
  },
  Recv {
    client: &'a mut SpClient,
    now: Time,
    arrival: Arrival,
    datagram: &'a mut [u8],
    scratch: &'a mut CryptoScratch,
  },
}

enum ServerAction<'a> {
  AcceptOrRecv {
    slot: &'a mut Option<SpServer>,
    now: Time,
    config: &'a Config,
    server_tls: &'a Arc<rustls::ServerConfig>,
    crypto: &'a OurCrypto,
    seed: u64,
    arrival: Arrival,
    datagram: &'a mut [u8],
    scratch: &'a mut CryptoScratch,
  },
  PollTransmit {
    server: &'a mut SpServer,
    now: Time,
    out: &'a mut [u8],
    tx_out: &'a mut Option<Transmit>,
  },
  Deadline {
    server: &'a SpServer,
    out: &'a mut Option<Time>,
  },
  HandleDeadline {
    server: &'a mut SpServer,
    now: Time,
  },
}

#[inline(never)]
fn sp_client_body(action: ClientAction<'_>) {
  counting::in_bucket(Bucket::Client, || match action {
    ClientAction::Connect {
      now,
      config,
      client_tls,
      crypto,
      seed,
      path,
      slot,
    } => {
      *slot = Some(SpClient::connect(
        now,
        config,
        client_tls.clone(),
        crypto.clone(),
        seed,
        path,
      ));
    }
    ClientAction::PollTransmit {
      client,
      now,
      out,
      tx_out,
    } => {
      *tx_out = client.poll_transmit(now, out);
    }
    ClientAction::Deadline { client, out } => {
      *out = client.deadline();
    }
    ClientAction::HandleDeadline { client, now } => {
      client.handle_deadline(now);
    }
    ClientAction::Recv {
      client,
      now,
      arrival,
      datagram,
      scratch,
    } => {
      client.handle_datagram(now, arrival, datagram, scratch);
    }
  });
}

#[inline(never)]
fn sp_server_body(action: ServerAction<'_>) {
  counting::in_bucket(Bucket::Server, || match action {
    ServerAction::AcceptOrRecv {
      slot,
      now,
      config,
      server_tls,
      crypto,
      seed,
      arrival,
      datagram,
      scratch,
    } => match slot.as_mut() {
      None => {
        *slot = Some(SpServer::accept_from_datagram(
          now,
          config,
          server_tls.clone(),
          crypto.clone(),
          seed,
          arrival,
          datagram,
          scratch,
        ));
      }
      Some(server) => {
        server.handle_datagram(now, arrival, datagram, scratch);
      }
    },
    ServerAction::PollTransmit {
      server,
      now,
      out,
      tx_out,
    } => {
      *tx_out = server.poll_transmit(now, out);
    }
    ServerAction::Deadline { server, out } => {
      *out = server.deadline();
    }
    ServerAction::HandleDeadline { server, now } => {
      server.handle_deadline(now);
    }
  });
}

/// Non-inlined, closure-free Callgrind toggle boundary for client handshake work.
#[inline(never)]
fn sp_client_hs_step(action: ClientAction<'_>) {
  sp_client_body(action);
  black_box(());
}

/// Non-inlined, closure-free Callgrind toggle boundary for server handshake work.
#[inline(never)]
fn sp_server_hs_step(action: ServerAction<'_>) {
  sp_server_body(action);
  black_box(());
}

#[inline]
fn run_client(measured: bool, action: ClientAction<'_>) {
  if measured {
    sp_client_hs_step(action);
  } else {
    sp_client_body(action);
  }
}

#[inline]
fn run_server(measured: bool, action: ServerAction<'_>) {
  if measured {
    sp_server_hs_step(action);
  } else {
    sp_server_body(action);
  }
}

struct OneHandshakeOutcome {
  client: SpClient,
  server: SpServer,
  confirm_sim: Duration,
  confirm_c_tx_dgrams: u64,
  confirm_c_tx_bytes: u64,
  confirm_s_tx_dgrams: u64,
  confirm_s_tx_bytes: u64,
  settled_sim: Duration,
  settled_c_tx_dgrams: u64,
  settled_c_tx_bytes: u64,
  settled_s_tx_dgrams: u64,
  settled_s_tx_bytes: u64,
  line_sent: u64,
  line_delivered: u64,
  fingerprint: u64,
}

#[allow(clippy::too_many_arguments)]
fn drive_one_handshake(
  measured: bool,
  arm_post_confirm: bool,
  seed: u64,
  client_addr: SocketAddr,
  c_cfg: &Config,
  s_cfg: &Config,
  fx: &TlsFixture,
  c_crypto: &OurCrypto,
  s_crypto: &OurCrypto,
  tx_buf: &mut [u8],
  c_scratch: &mut CryptoScratch,
  s_scratch: &mut CryptoScratch,
) -> OneHandshakeOutcome {
  TlsFixture::reset_rng(seed);
  let mut line = Line::new(seed);
  line.set_plan(Plan::new().with_mtu(1_452));

  let mut client_slot: Option<SpClient> = None;
  run_client(
    measured,
    ClientAction::Connect {
      now: sim_to_time(Duration::ZERO),
      config: c_cfg,
      client_tls: &fx.client_tls,
      crypto: c_crypto,
      seed,
      path: Path::new(client_addr, SERVER_ADDR),
      slot: &mut client_slot,
    },
  );
  let mut client = client_slot.expect("client created");
  let mut server_slot: Option<SpServer> = None;

  let mut c_tx_dgrams = 0u64;
  let mut c_tx_bytes = 0u64;
  let mut s_tx_dgrams = 0u64;
  let mut s_tx_bytes = 0u64;

  let mut confirmed_at: Option<Duration> = None;
  let mut confirm_c_tx_dgrams = 0u64;
  let mut confirm_c_tx_bytes = 0u64;
  let mut confirm_s_tx_dgrams = 0u64;
  let mut confirm_s_tx_bytes = 0u64;

  let max_sim = Duration::from_secs(10);
  for _ in 0..10_000 {
    let now = sim_to_time(line.now());

    // Flush client transmits.
    loop {
      let mut tx = None;
      run_client(
        measured,
        ClientAction::PollTransmit {
          client: &mut client,
          now,
          out: tx_buf,
          tx_out: &mut tx,
        },
      );
      let Some(tx) = tx else {
        break;
      };
      c_tx_dgrams += 1;
      c_tx_bytes += tx.len() as u64;
      line.send(
        tx.path().local(),
        tx.path().peer(),
        our_ecn_to_bits(tx.ecn()),
        tx.segment(),
        &tx_buf[..tx.len()],
      );
    }

    // Flush server transmits.
    if let Some(server) = server_slot.as_mut() {
      loop {
        let mut tx = None;
        run_server(
          measured,
          ServerAction::PollTransmit {
            server,
            now,
            out: tx_buf,
            tx_out: &mut tx,
          },
        );
        let Some(tx) = tx else {
          break;
        };
        s_tx_dgrams += 1;
        s_tx_bytes += tx.len() as u64;
        line.send(
          tx.path().local(),
          tx.path().peer(),
          our_ecn_to_bits(tx.ecn()),
          tx.segment(),
          &tx_buf[..tx.len()],
        );
      }
    }

    let both_confirmed = client.confirmed && server_slot.as_ref().is_some_and(|s| s.confirmed);
    if both_confirmed && confirmed_at.is_none() {
      confirmed_at = Some(line.now());
      confirm_c_tx_dgrams = c_tx_dgrams;
      confirm_c_tx_bytes = c_tx_bytes;
      confirm_s_tx_dgrams = s_tx_dgrams;
      confirm_s_tx_bytes = s_tx_bytes;
      if arm_post_confirm {
        counting::arm_post_handshake();
      }
    }

    let mut c_dl = None;
    run_client(
      measured,
      ClientAction::Deadline {
        client: &client,
        out: &mut c_dl,
      },
    );
    let c_to = c_dl.map(time_to_sim);

    let mut s_dl = None;
    if let Some(server) = server_slot.as_ref() {
      run_server(
        measured,
        ServerAction::Deadline {
          server,
          out: &mut s_dl,
        },
      );
    }
    let s_to = s_dl.map(time_to_sim);

    let mut next_at = line.next();
    for cand in [c_to, s_to].into_iter().flatten() {
      next_at = Some(match next_at {
        Some(cur) => cur.min(cand),
        None => cand,
      });
    }

    if let Some(cat) = confirmed_at {
      let quiet_timers =
        next_at.is_none_or(|t| t.saturating_sub(line.now()) >= IDLE_TIMER_THRESHOLD);
      if line.next().is_none() && (quiet_timers || line.now() >= cat + SETTLE_CAP) {
        break;
      }
    }

    let Some(target) = next_at else {
      break;
    };
    let limit = confirmed_at.map_or(max_sim, |cat| cat + SETTLE_CAP);
    if target > limit {
      break;
    }

    let arrivals = line.advance(target.max(line.now()));
    let now = sim_to_time(line.now());

    if c_to.is_some_and(|t| t <= line.now()) {
      run_client(
        measured,
        ClientAction::HandleDeadline {
          client: &mut client,
          now,
        },
      );
    }
    if s_to.is_some_and(|t| t <= line.now())
      && let Some(server) = server_slot.as_mut()
    {
      run_server(measured, ServerAction::HandleDeadline { server, now });
    }

    for arr in arrivals {
      let to = arr.to();
      let arrival = Arrival::new(now, Path::new(to, arr.from()), bits_to_our_ecn(arr.ecn()));
      let mut raw = arr.into_data();
      if to == SERVER_ADDR {
        run_server(
          measured,
          ServerAction::AcceptOrRecv {
            slot: &mut server_slot,
            now,
            config: s_cfg,
            server_tls: &fx.server_tls,
            crypto: s_crypto,
            seed,
            arrival,
            datagram: &mut raw,
            scratch: s_scratch,
          },
        );
      } else {
        run_client(
          measured,
          ClientAction::Recv {
            client: &mut client,
            now,
            arrival,
            datagram: &mut raw,
            scratch: c_scratch,
          },
        );
      }
    }
  }

  let server = server_slot.expect("server created");
  assert!(
    client.confirmed && server.confirmed,
    "stormpetrel handshake did not confirm within virtual clock limit"
  );
  assert!(
    line.next().is_none(),
    "stormpetrel handshake left datagrams in flight after settlement"
  );
  assert!(
    client.kept.is_empty() && server.kept.is_empty(),
    "lossless in-order handshake should keep zero early packets"
  );
  let rep = line.report();
  OneHandshakeOutcome {
    client,
    server,
    confirm_sim: confirmed_at.expect("confirmed timestamp"),
    confirm_c_tx_dgrams,
    confirm_c_tx_bytes,
    confirm_s_tx_dgrams,
    confirm_s_tx_bytes,
    settled_sim: line.now(),
    settled_c_tx_dgrams: c_tx_dgrams,
    settled_c_tx_bytes: c_tx_bytes,
    settled_s_tx_dgrams: s_tx_dgrams,
    settled_s_tx_bytes: s_tx_bytes,
    line_sent: rep.sent(),
    line_delivered: rep.delivered(),
    fingerprint: rep.fingerprint(),
  }
}

/// Measures single-handshake wire, allocation, peak memory, and 100-connection
/// confirmed-at-rest memory for `stormpetrel-proto`.
pub fn run_stormpetrel_metrics(engine: &'static str, reserves: bool) -> HandshakeMetrics {
  let fx = TlsFixture::new(HANDSHAKE_BASE_SEED);
  let c_cfg = Config::for_client().with_reserves(reserves);
  let s_cfg = Config::for_server().with_reserves(reserves);
  let c_crypto = OurCrypto::new(OUR_RESET_SECRET);
  let s_crypto = OurCrypto::new(OUR_RESET_SECRET);
  let mut tx_buf = vec![0u8; 2_048];
  let mut c_scratch = CryptoScratch::new();
  let mut s_scratch = CryptoScratch::new();

  // Warm-up handshake outside counting so one-time TLS/crypto statics settle.
  let warm = drive_one_handshake(
    false,
    false,
    HANDSHAKE_BASE_SEED ^ 0xffff,
    CLIENT_ADDR,
    &c_cfg,
    &s_cfg,
    &fx,
    &c_crypto,
    &s_crypto,
    &mut tx_buf,
    &mut c_scratch,
    &mut s_scratch,
  );
  drop(warm);

  // 1. Single measured handshake: wire counts, handshake allocs, post-confirm allocs, peak.
  counting::reset();
  let one = drive_one_handshake(
    false,
    true,
    HANDSHAKE_BASE_SEED,
    CLIENT_ADDR,
    &c_cfg,
    &s_cfg,
    &fx,
    &c_crypto,
    &s_crypto,
    &mut tx_buf,
    &mut c_scratch,
    &mut s_scratch,
  );
  counting::disarm_post_handshake();
  let c_snap = counting::snapshot(Bucket::Client);
  let s_snap = counting::snapshot(Bucket::Server);

  let c_quic_struct = std::mem::size_of::<Connection<Client, OurCrypto, Vec<u8>>>();
  let s_quic_struct = std::mem::size_of::<Connection<Server, OurCrypto, Vec<u8>>>();
  let c_tls_struct =
    std::mem::size_of::<ClientConnection>() + std::mem::size_of::<Option<Secrets>>();
  let s_tls_struct =
    std::mem::size_of::<ServerConnection>() + std::mem::size_of::<Option<Secrets>>();
  let c_struct = c_quic_struct + c_tls_struct;
  let s_struct = s_quic_struct + s_tls_struct;

  let OneHandshakeOutcome {
    client: one_c,
    server: one_s,
    confirm_sim,
    confirm_c_tx_dgrams,
    confirm_c_tx_bytes,
    confirm_s_tx_dgrams,
    confirm_s_tx_bytes,
    settled_sim,
    settled_c_tx_dgrams,
    settled_c_tx_bytes,
    settled_s_tx_dgrams,
    settled_s_tx_bytes,
    line_sent,
    line_delivered,
    fingerprint,
  } = one;
  counting::in_bucket(Bucket::Client, || drop(one_c));
  counting::in_bucket(Bucket::Server, || drop(one_s));

  // 2. Confirmed-at-rest memory across REST_CONNECTIONS live settled handshakes.
  counting::reset();
  let mut clients: Vec<SpClient> = Vec::with_capacity(REST_CONNECTIONS);
  let mut servers: Vec<SpServer> = Vec::with_capacity(REST_CONNECTIONS);
  for idx in 0..REST_CONNECTIONS {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 10_000 + idx as u16);
    let out = drive_one_handshake(
      false,
      false,
      HANDSHAKE_BASE_SEED.wrapping_add(idx as u64),
      addr,
      &c_cfg,
      &s_cfg,
      &fx,
      &c_crypto,
      &s_crypto,
      &mut tx_buf,
      &mut c_scratch,
      &mut s_scratch,
    );
    clients.push(out.client);
    servers.push(out.server);
  }

  let c_live_all = counting::snapshot(Bucket::Client).live;
  let s_live_all = counting::snapshot(Bucket::Server).live;

  // Drop TLS + Secrets alone inside each side's bucket to isolate TLS vs QUIC heap.
  counting::in_bucket(Bucket::Client, || {
    for c in &mut clients {
      drop(c.tls.take());
      drop(c.secrets.take());
    }
  });
  counting::in_bucket(Bucket::Server, || {
    for s in &mut servers {
      drop(s.tls.take());
      drop(s.secrets.take());
    }
  });
  let c_live_quic = counting::snapshot(Bucket::Client).live;
  let s_live_quic = counting::snapshot(Bucket::Server).live;

  // Drop the remaining Connection structs and verify zero leaked octets.
  counting::in_bucket(Bucket::Client, || clients.clear());
  counting::in_bucket(Bucket::Server, || servers.clear());
  let c_live_end = counting::snapshot(Bucket::Client).live;
  let s_live_end = counting::snapshot(Bucket::Server).live;
  assert_eq!(
    c_live_end, 0,
    "client bucket must return to 0 after dropping all connections"
  );
  assert_eq!(
    s_live_end, 0,
    "server bucket must return to 0 after dropping all connections"
  );

  let c_tls_heap = c_live_all.saturating_sub(c_live_quic) / REST_CONNECTIONS;
  let c_quic_heap = c_live_quic / REST_CONNECTIONS;
  let s_tls_heap = s_live_all.saturating_sub(s_live_quic) / REST_CONNECTIONS;
  let s_quic_heap = s_live_quic / REST_CONNECTIONS;

  HandshakeMetrics {
    engine,
    reserves,
    confirm_sim_ns: confirm_sim.as_nanos() as u64,
    confirm_client_tx_datagrams: confirm_c_tx_dgrams,
    confirm_client_tx_bytes: confirm_c_tx_bytes,
    confirm_server_tx_datagrams: confirm_s_tx_dgrams,
    confirm_server_tx_bytes: confirm_s_tx_bytes,
    settled_sim_ns: settled_sim.as_nanos() as u64,
    settled_client_tx_datagrams: settled_c_tx_dgrams,
    settled_client_tx_bytes: settled_c_tx_bytes,
    settled_server_tx_datagrams: settled_s_tx_dgrams,
    settled_server_tx_bytes: settled_s_tx_bytes,
    settled_line_sent: line_sent,
    settled_line_delivered: line_delivered,
    settled_fingerprint: fingerprint,
    client_hs_allocs: c_snap.total_allocs,
    client_hs_bytes: c_snap.total_bytes,
    client_hs_tls_allocs: Some(c_snap.tls_allocs),
    client_hs_tls_bytes: Some(c_snap.tls_bytes),
    client_hs_quic_allocs: Some(c_snap.total_allocs.saturating_sub(c_snap.tls_allocs)),
    client_hs_quic_bytes: Some(c_snap.total_bytes.saturating_sub(c_snap.tls_bytes)),
    server_hs_allocs: s_snap.total_allocs,
    server_hs_bytes: s_snap.total_bytes,
    server_hs_tls_allocs: Some(s_snap.tls_allocs),
    server_hs_tls_bytes: Some(s_snap.tls_bytes),
    server_hs_quic_allocs: Some(s_snap.total_allocs.saturating_sub(s_snap.tls_allocs)),
    server_hs_quic_bytes: Some(s_snap.total_bytes.saturating_sub(s_snap.tls_bytes)),
    client_post_confirm_allocs: c_snap.post_hs_allocs,
    client_post_confirm_bytes: c_snap.post_hs_bytes,
    server_post_confirm_allocs: s_snap.post_hs_allocs,
    server_post_confirm_bytes: s_snap.post_hs_bytes,
    client_peak_bytes: c_snap.peak.saturating_add(c_struct),
    server_peak_bytes: s_snap.peak.saturating_add(s_struct),
    rest_conns: REST_CONNECTIONS,
    client_rest_total_bytes: c_struct + c_quic_heap + c_tls_heap,
    client_rest_struct_bytes: c_struct,
    client_rest_heap_bytes: c_quic_heap + c_tls_heap,
    client_rest_quic_bytes: Some(c_quic_struct + c_quic_heap),
    client_rest_tls_bytes: Some(c_tls_struct + c_tls_heap),
    client_rest_ep_marginal_bytes: None,
    server_rest_total_bytes: s_struct + s_quic_heap + s_tls_heap,
    server_rest_struct_bytes: s_struct,
    server_rest_heap_bytes: s_quic_heap + s_tls_heap,
    server_rest_quic_bytes: Some(s_quic_struct + s_quic_heap),
    server_rest_tls_bytes: Some(s_tls_struct + s_tls_heap),
    server_rest_ep_marginal_bytes: None,
  }
}

/// Runs 1 unmeasured warm-up handshake followed by `iterations` measured
/// handshakes whose client and server calls pass through `sp_client_hs_step`
/// and `sp_server_hs_step` for Callgrind toggle collection.
pub fn run_stormpetrel_count(reserves: bool, iterations: usize) -> u64 {
  let fx = TlsFixture::new(HANDSHAKE_BASE_SEED);
  let c_cfg = Config::for_client().with_reserves(reserves);
  let s_cfg = Config::for_server().with_reserves(reserves);
  let c_crypto = OurCrypto::new(OUR_RESET_SECRET);
  let s_crypto = OurCrypto::new(OUR_RESET_SECRET);
  let mut tx_buf = vec![0u8; 2_048];
  let mut c_scratch = CryptoScratch::new();
  let mut s_scratch = CryptoScratch::new();

  // Warm up once outside the Callgrind toggle functions.
  let warm = drive_one_handshake(
    false,
    false,
    HANDSHAKE_BASE_SEED ^ 0xffff,
    CLIENT_ADDR,
    &c_cfg,
    &s_cfg,
    &fx,
    &c_crypto,
    &s_crypto,
    &mut tx_buf,
    &mut c_scratch,
    &mut s_scratch,
  );
  black_box(warm.fingerprint);
  drop(warm);

  let mut acc = 0u64;
  for idx in 0..iterations {
    let out = drive_one_handshake(
      true,
      false,
      HANDSHAKE_BASE_SEED.wrapping_add(idx as u64),
      CLIENT_ADDR,
      &c_cfg,
      &s_cfg,
      &fx,
      &c_crypto,
      &s_crypto,
      &mut tx_buf,
      &mut c_scratch,
      &mut s_scratch,
    );
    acc ^= out.fingerprint;
    drop(out);
  }
  black_box(acc)
}
