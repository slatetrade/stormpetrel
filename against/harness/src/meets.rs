// Two-endpoint deterministic real-TLS test harness over `line/`.
//
// Included inside `mod v011::meets` and `mod main_git::meets` so every
// scenario runs identically against both `quinn-proto =0.11.19` and
// `quinn-proto` `main`.

use std::{
  collections::VecDeque,
  net::SocketAddr,
  sync::Arc,
  time::{Duration, Instant},
};

use bytes::{Bytes, BytesMut};
use line::{Arrival as LineArrival, Line, Plan};
use stormpetrel_proto::{
  Accepted, Arrival as OurArrival, Config as OurConfig, ConnectionId, Limits as OurLimits, Path,
  Reason as OurReason, Time as OurTime, TransportError,
};

use crate::{
  our_end::{
    OurClient, OurServer, WALL_DATE_SECS, bits_to_our_ecn, our_ecn_to_bits, sim_to_time,
    time_to_sim,
  },
  tls_fixture::TlsFixture,
};

const CLIENT_ADDR: SocketAddr = SocketAddr::new(
  std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
  10_000,
);
const SERVER_ADDR: SocketAddr = SocketAddr::new(
  std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 2)),
  443,
);
const EKM_LABEL: &[u8] = b"EXPORTER-stormpetrel-meets";
const EKM_CONTEXT: &[u8] = b"meets-context";
const STREAM_PAYLOAD_LEN: usize = 3_000;
const STREAM_PAYLOAD_BYTE: u8 = 0xa5;

#[derive(Clone)]
struct MeetConfig {
  seed: u64,
  rtt: Duration,
  loss_per_mille: u16,
  large_cert: bool,
  untrusted_client: bool,
  require_retry: bool,
  swap_server_first_two: bool,
  swap_client_finished_stream: bool,
  client_idle: Duration,
  server_idle: Duration,
  keep_alive: Option<Duration>,
  bidi_streams: u32,
  uni_streams: u32,
  datagram_buf: usize,
  max_sim: Duration,
}

impl MeetConfig {
  fn new(seed: u64, rtt: Duration) -> Self {
    Self {
      seed,
      rtt,
      loss_per_mille: 0,
      large_cert: false,
      untrusted_client: false,
      require_retry: false,
      swap_server_first_two: false,
      swap_client_finished_stream: false,
      client_idle: Duration::from_secs(30),
      server_idle: Duration::from_secs(30),
      keep_alive: None,
      bidi_streams: 100,
      uni_streams: 100,
      datagram_buf: 65_536,
      max_sim: Duration::from_secs(30),
    }
  }
}

struct HeldDatagram {
  to: SocketAddr,
  ecn: u8,
  segment: Option<usize>,
  data: Vec<u8>,
}

struct MeetSession {
  cfg: MeetConfig,
  base: Instant,
  line: Line,
  client_ep: qp::Endpoint,
  server_ep: qp::Endpoint,
  client_handle: qp::ConnectionHandle,
  client_conn: qp::Connection,
  server_slot: Option<(qp::ConnectionHandle, qp::Connection)>,
  tx_buf: Vec<u8>,
  resp_buf: Vec<u8>,
  client_connected: bool,
  server_connected: bool,
  confirmed_at: Option<Duration>,
  client_lost: Option<qp::ConnectionError>,
  server_lost: Option<qp::ConnectionError>,
  retries: u32,
  client_tx_datagrams: u64,
  client_tx_bytes: u64,
  server_tx_datagrams: u64,
  server_tx_bytes: u64,
  held_server_first: Option<HeldDatagram>,
  server_swap_done: bool,
  client_stream_written: bool,
  held_client_fin: Option<HeldDatagram>,
  client_swap_done: bool,
  server_stream_bytes: Vec<u8>,
  server_stream_fin: bool,
}

fn build_meet_transport(
  idle: Duration,
  keep_alive: Option<Duration>,
  bidi_streams: u32,
  uni_streams: u32,
  datagram_buf: usize,
) -> Arc<qp::TransportConfig> {
  let mut t = qp::TransportConfig::default();
  t.initial_mtu(1_200);
  t.min_mtu(1_200);
  t.mtu_discovery_config(None);
  t.enable_segmentation_offload(false);
  t.max_idle_timeout(Some(
    qp::IdleTimeout::try_from(idle).expect("valid idle timeout"),
  ));
  t.keep_alive_interval(keep_alive);
  t.max_concurrent_bidi_streams(qp::VarInt::from_u32(bidi_streams));
  t.max_concurrent_uni_streams(qp::VarInt::from_u32(uni_streams));
  t.datagram_receive_buffer_size(Some(datagram_buf));
  t.datagram_send_buffer_size(datagram_buf);
  Arc::new(t)
}

fn seed_bytes(seed: u64, salt: u8) -> [u8; 32] {
  let mut out = [salt; 32];
  out[..8].copy_from_slice(&seed.to_le_bytes());
  out[8..16].copy_from_slice(&seed.rotate_left(19).to_le_bytes());
  out
}

impl MeetSession {
  fn new(cfg: MeetConfig) -> Self {
    let base = Instant::now();
    let fx = if cfg.large_cert {
      TlsFixture::new_large_cert(cfg.seed)
    } else {
      TlsFixture::new(cfg.seed)
    };

    let c_transport = build_meet_transport(
      cfg.client_idle,
      cfg.keep_alive,
      cfg.bidi_streams,
      cfg.uni_streams,
      cfg.datagram_buf,
    );
    let s_transport = build_meet_transport(
      cfg.server_idle,
      cfg.keep_alive,
      cfg.bidi_streams,
      cfg.uni_streams,
      cfg.datagram_buf,
    );

    let mut c_ep_cfg = qp::EndpointConfig::new(Arc::new(PlainHmacKey));
    c_ep_cfg.max_udp_payload_size(1_452).expect("client mtu");
    c_ep_cfg.rng_seed(Some(seed_bytes(cfg.seed, 0x11)));

    let mut s_ep_cfg = qp::EndpointConfig::new(Arc::new(PlainHmacKey));
    s_ep_cfg.max_udp_payload_size(1_452).expect("server mtu");
    s_ep_cfg.rng_seed(Some(seed_bytes(cfg.seed, 0x22)));

    let mut client_cfg = if cfg.untrusted_client {
      make_rustls_client_raw(TlsFixture::untrusted_client_tls())
    } else {
      make_rustls_client(&fx)
    };
    client_cfg.transport_config(c_transport);

    let mut server_cfg = make_rustls_server(&fx);
    server_cfg.transport_config(s_transport);
    server_cfg.time_source(Arc::new(FixedTimeSource));

    let mut client_ep = new_endpoint(Arc::new(c_ep_cfg), None, false, seed_bytes(cfg.seed, 0x11));
    let server_ep = new_endpoint(
      Arc::new(s_ep_cfg),
      Some(Arc::new(server_cfg)),
      false,
      seed_bytes(cfg.seed, 0x22),
    );

    let (client_handle, client_conn) = client_ep
      .connect(base, client_cfg, SERVER_ADDR, "localhost")
      .expect("client connect");

    let one_way = cfg.rtt / 2;
    let mut line = Line::new(cfg.seed);
    line.set_plan(
      Plan::new()
        .with_delay(one_way..one_way)
        .with_loss(cfg.loss_per_mille)
        .with_mtu(1_452),
    );

    Self {
      cfg,
      base,
      line,
      client_ep,
      server_ep,
      client_handle,
      client_conn,
      server_slot: None,
      tx_buf: Vec::with_capacity(2_048),
      resp_buf: Vec::with_capacity(2_048),
      client_connected: false,
      server_connected: false,
      confirmed_at: None,
      client_lost: None,
      server_lost: None,
      retries: 0,
      client_tx_datagrams: 0,
      client_tx_bytes: 0,
      server_tx_datagrams: 0,
      server_tx_bytes: 0,
      held_server_first: None,
      server_swap_done: false,
      client_stream_written: false,
      held_client_fin: None,
      client_swap_done: false,
      server_stream_bytes: Vec::new(),
      server_stream_fin: false,
    }
  }

  fn now(&self) -> Instant {
    self.base + self.line.now()
  }

  fn sim_now(&self) -> Duration {
    self.line.now()
  }

  fn is_confirmed(&self) -> bool {
    self.confirmed_at.is_some()
  }

  fn record_confirm(&mut self) {
    if self.confirmed_at.is_none()
      && self.client_connected
      && self.server_connected
      && self.client_conn.stats().frame_rx.handshake_done >= 1
    {
      self.confirmed_at = Some(self.line.now());
    }
  }

  fn send_from_client(&mut self, tx: &qp::Transmit, data: &[u8]) {
    let ecn = ecn_to_bits(tx.ecn);
    self.client_tx_datagrams += tx_datagram_count(tx);
    self.client_tx_bytes += data.len() as u64;

    if self.cfg.swap_client_finished_stream && self.client_stream_written && !self.client_swap_done
    {
      if let Some(first) = self.held_client_fin.take() {
        self
          .line
          .send(CLIENT_ADDR, tx.destination, ecn, tx.segment_size, data);
        self
          .line
          .send(CLIENT_ADDR, first.to, first.ecn, first.segment, &first.data);
        self.client_swap_done = true;
      } else {
        self.held_client_fin = Some(HeldDatagram {
          to: tx.destination,
          ecn,
          segment: tx.segment_size,
          data: data.to_vec(),
        });
      }
      return;
    }

    self
      .line
      .send(CLIENT_ADDR, tx.destination, ecn, tx.segment_size, data);
  }

  fn send_from_server(&mut self, tx: &qp::Transmit, data: &[u8]) {
    let ecn = ecn_to_bits(tx.ecn);
    self.server_tx_datagrams += tx_datagram_count(tx);
    self.server_tx_bytes += data.len() as u64;

    if self.cfg.swap_server_first_two && !self.server_swap_done {
      if let Some(first) = self.held_server_first.take() {
        self
          .line
          .send(SERVER_ADDR, tx.destination, ecn, tx.segment_size, data);
        self
          .line
          .send(SERVER_ADDR, first.to, first.ecn, first.segment, &first.data);
        self.server_swap_done = true;
      } else {
        self.held_server_first = Some(HeldDatagram {
          to: tx.destination,
          ecn,
          segment: tx.segment_size,
          data: data.to_vec(),
        });
      }
      return;
    }

    self
      .line
      .send(SERVER_ADDR, tx.destination, ecn, tx.segment_size, data);
  }

  fn maybe_write_client_stream(&mut self) {
    if !self.cfg.swap_client_finished_stream || !self.client_connected || self.client_stream_written
    {
      return;
    }
    let id = self
      .client_conn
      .streams()
      .open(qp::Dir::Uni)
      .expect("open client uni stream");
    let payload = [STREAM_PAYLOAD_BYTE; STREAM_PAYLOAD_LEN];
    let mut off = 0;
    while off < payload.len() {
      match self.client_conn.send_stream(id).write(&payload[off..]) {
        Ok(n) if n > 0 => off += n,
        Ok(_) | Err(qp::WriteError::Blocked) => break,
        Err(e) => panic!("client stream write error: {e:?}"),
      }
    }
    assert_eq!(
      off, STREAM_PAYLOAD_LEN,
      "all 3,000 stream octets must write"
    );
    self
      .client_conn
      .send_stream(id)
      .finish()
      .expect("finish client uni stream");
    self.client_stream_written = true;
  }

  fn drain_server_stream(&mut self, id: qp::StreamId) {
    if let Some((_, sc)) = self.server_slot.as_mut()
      && let Ok(mut chunks) = sc.recv_stream(id).read(true)
    {
      loop {
        match chunks.next(usize::MAX) {
          Ok(Some(chunk)) => self.server_stream_bytes.extend_from_slice(&chunk.bytes),
          Ok(None) => {
            self.server_stream_fin = true;
            break;
          }
          Err(qp::ReadError::Blocked) => break,
          Err(e) => panic!("server stream read error: {e:?}"),
        }
      }
    }
  }

  fn poll_client_events(&mut self) {
    while let Some(ev) = self.client_conn.poll_endpoint_events() {
      if let Some(cev) = self.client_ep.handle_event(self.client_handle, ev) {
        self.client_conn.handle_event(cev);
      }
    }
    while let Some(ev) = self.client_conn.poll() {
      match ev {
        qp::Event::Connected => self.client_connected = true,
        qp::Event::ConnectionLost { reason } => {
          if self.client_lost.is_none() {
            self.client_lost = Some(reason);
          }
        }
        _ => {}
      }
    }
    self.maybe_write_client_stream();
    self.record_confirm();
  }

  fn poll_server_events(&mut self) {
    let mut readable = Vec::new();
    if let Some((sh, sc)) = self.server_slot.as_mut() {
      while let Some(ev) = sc.poll_endpoint_events() {
        if let Some(cev) = self.server_ep.handle_event(*sh, ev) {
          sc.handle_event(cev);
        }
      }
      while let Some(ev) = sc.poll() {
        match ev {
          qp::Event::Connected => self.server_connected = true,
          qp::Event::ConnectionLost { reason } => {
            if self.server_lost.is_none() {
              self.server_lost = Some(reason);
            }
          }
          qp::Event::Stream(qp::StreamEvent::Opened { dir: qp::Dir::Uni }) => {
            while let Some(id) = sc.streams().accept(qp::Dir::Uni) {
              readable.push(id);
            }
          }
          qp::Event::Stream(qp::StreamEvent::Readable { id }) => readable.push(id),
          _ => {}
        }
      }
    }
    for id in readable {
      self.drain_server_stream(id);
    }
    self.record_confirm();
  }

  fn flush_sends(&mut self) {
    let now = self.now();
    loop {
      self.tx_buf.clear();
      let Some(tx) = self.client_conn.poll_transmit(now, 1, &mut self.tx_buf) else {
        break;
      };
      let data = self.tx_buf[..tx.size].to_vec();
      self.send_from_client(&tx, &data);
    }
    loop {
      self.tx_buf.clear();
      let tx = match self.server_slot.as_mut() {
        Some((_, sc)) => sc.poll_transmit(now, 1, &mut self.tx_buf),
        None => None,
      };
      let Some(tx) = tx else {
        break;
      };
      let data = self.tx_buf[..tx.size].to_vec();
      self.send_from_server(&tx, &data);
    }
    // Never deadlock if a flight had only a single datagram.
    if self.line.next().is_none() {
      if let Some(first) = self.held_server_first.take() {
        self
          .line
          .send(SERVER_ADDR, first.to, first.ecn, first.segment, &first.data);
      }
      if let Some(first) = self.held_client_fin.take() {
        self
          .line
          .send(CLIENT_ADDR, first.to, first.ecn, first.segment, &first.data);
      }
    }
  }

  fn step_once(&mut self, max_sim: Duration) -> bool {
    self.flush_sends();
    let mut next_at = self.line.next();
    let c_to = self
      .client_conn
      .poll_timeout()
      .map(|t| t.saturating_duration_since(self.base));
    let s_to = self
      .server_slot
      .as_mut()
      .and_then(|(_, sc)| sc.poll_timeout())
      .map(|t| t.saturating_duration_since(self.base));

    for cand in [c_to, s_to].into_iter().flatten() {
      next_at = Some(match next_at {
        Some(cur) => cur.min(cand),
        None => cand,
      });
    }

    let Some(target) = next_at else {
      return false;
    };
    if target > max_sim {
      return false;
    }

    let arrivals = self.line.advance(target.max(self.line.now()));
    let now = self.now();

    if c_to.is_some_and(|t| t <= self.line.now()) {
      self.client_conn.handle_timeout(now);
      self.poll_client_events();
    }
    if s_to.is_some_and(|t| t <= self.line.now()) {
      if let Some((_, sc)) = self.server_slot.as_mut() {
        sc.handle_timeout(now);
      }
      self.poll_server_events();
    }

    for arr in arrivals {
      let ecn = bits_to_ecn(arr.ecn());
      if arr.to() == SERVER_ADDR {
        self.resp_buf.clear();
        let data = BytesMut::from(arr.data());
        match self
          .server_ep
          .handle(now, arr.from(), None, ecn, data, &mut self.resp_buf)
        {
          Some(qp::DatagramEvent::NewConnection(inc)) => {
            if self.cfg.require_retry && inc.may_retry() {
              self.resp_buf.clear();
              let tx = self
                .server_ep
                .retry(inc, &mut self.resp_buf)
                .expect("server retry");
              self.retries += 1;
              let bytes = self.resp_buf[..tx.size].to_vec();
              self.send_from_server(&tx, &bytes);
            } else {
              self.resp_buf.clear();
              let (h, c) = self
                .server_ep
                .accept(inc, now, &mut self.resp_buf, None)
                .expect("server accept");
              self.server_slot = Some((h, c));
            }
          }
          Some(qp::DatagramEvent::ConnectionEvent(h, ev)) => {
            if let Some((sh, sc)) = self.server_slot.as_mut() {
              debug_assert_eq!(h, *sh);
              sc.handle_event(ev);
            }
          }
          Some(qp::DatagramEvent::Response(tx)) => {
            let bytes = self.resp_buf[..tx.size].to_vec();
            self.send_from_server(&tx, &bytes);
          }
          None => {}
        }
        self.poll_server_events();
      } else {
        self.resp_buf.clear();
        let data = BytesMut::from(arr.data());
        match self
          .client_ep
          .handle(now, arr.from(), None, ecn, data, &mut self.resp_buf)
        {
          Some(qp::DatagramEvent::ConnectionEvent(h, ev)) => {
            debug_assert_eq!(h, self.client_handle);
            self.client_conn.handle_event(ev);
          }
          Some(qp::DatagramEvent::Response(tx)) => {
            let bytes = self.resp_buf[..tx.size].to_vec();
            self.send_from_client(&tx, &bytes);
          }
          Some(qp::DatagramEvent::NewConnection(_)) | None => {}
        }
        self.poll_client_events();
      }
    }

    true
  }

  fn drive_until<F: Fn(&Self) -> bool>(&mut self, max_sim: Duration, stop: F) {
    for _ in 0..200_000 {
      if stop(self) {
        return;
      }
      if !self.step_once(max_sim) {
        return;
      }
    }
    panic!(
      "meets session exceeded step budget at sim_now={:?}",
      self.line.now()
    );
  }

  fn advance_to(&mut self, until: Duration) {
    self.drive_until(until, |sess| sess.sim_now() >= until);
    if self.line.now() < until {
      let _ = self.line.advance(until);
    }
  }

  fn export_keying_materials(&self) -> ([u8; 32], [u8; 32]) {
    let mut c_out = [0u8; 32];
    self
      .client_conn
      .crypto_session()
      .export_keying_material(&mut c_out, EKM_LABEL, EKM_CONTEXT)
      .expect("client export_keying_material");
    let mut s_out = [0u8; 32];
    let (_, sc) = self.server_slot.as_ref().expect("server connection");
    sc.crypto_session()
      .export_keying_material(&mut s_out, EKM_LABEL, EKM_CONTEXT)
      .expect("server export_keying_material");
    (c_out, s_out)
  }

  fn count_openable_streams(&mut self) -> (u32, u32, u32, u32) {
    let mut c_bi = 0u32;
    while self.client_conn.streams().open(qp::Dir::Bi).is_some() {
      c_bi += 1;
    }
    let mut c_uni = 0u32;
    while self.client_conn.streams().open(qp::Dir::Uni).is_some() {
      c_uni += 1;
    }
    let (_, sc) = self.server_slot.as_mut().expect("server connection");
    let mut s_bi = 0u32;
    while sc.streams().open(qp::Dir::Bi).is_some() {
      s_bi += 1;
    }
    let mut s_uni = 0u32;
    while sc.streams().open(qp::Dir::Uni).is_some() {
      s_uni += 1;
    }
    (c_bi, c_uni, s_bi, s_uni)
  }
}

const OUR_RESET_SECRET: &[u8] = b"stormpetrel-against-reset-secret";
const OUR_DEFAULT_PEER_BIDI: u32 = 23;
const OUR_DEFAULT_PEER_UNI: u32 = 19;
const OUR_DEFAULT_DATAGRAM_FRAME: u64 = 512;

#[derive(Clone)]
struct CrossConfig {
  seed: u64,
  rtt: Duration,
  loss_per_mille: u16,
  large_cert: bool,
  untrusted_client: bool,
  require_retry: bool,
  swap_server_first_two: bool,
  swap_client_finished_stream: bool,
  our_idle: Duration,
  quinn_idle: Duration,
  handshake_most: Duration,
  our_keep_alive: Option<Duration>,
  quinn_keep_alive: Option<Duration>,
  our_peer_bidi: u32,
  our_peer_uni: u32,
  quinn_bidi: u32,
  quinn_uni: u32,
  our_datagram_frame: Option<u64>,
  quinn_datagram_buf: usize,
  install_data_chance: u64,
  max_sim: Duration,
}

impl CrossConfig {
  fn new(seed: u64, rtt: Duration) -> Self {
    Self {
      seed,
      rtt,
      loss_per_mille: 0,
      large_cert: false,
      untrusted_client: false,
      require_retry: false,
      swap_server_first_two: false,
      swap_client_finished_stream: false,
      our_idle: Duration::from_secs(30),
      quinn_idle: Duration::from_secs(30),
      handshake_most: Duration::from_secs(10),
      our_keep_alive: None,
      quinn_keep_alive: None,
      our_peer_bidi: OUR_DEFAULT_PEER_BIDI,
      our_peer_uni: OUR_DEFAULT_PEER_UNI,
      quinn_bidi: 100,
      quinn_uni: 100,
      our_datagram_frame: Some(OUR_DEFAULT_DATAGRAM_FRAME),
      quinn_datagram_buf: 65_536,
      install_data_chance: 500,
      max_sim: Duration::from_secs(30),
    }
  }
}

fn build_our_config(is_client: bool, cfg: &CrossConfig) -> OurConfig {
  let limits = if is_client {
    OurLimits::for_client()
  } else {
    OurLimits::for_server()
  }
  .with_max_peer_bidi_streams(cfg.our_peer_bidi)
  .with_max_peer_uni_streams(cfg.our_peer_uni);

  let base = if is_client {
    OurConfig::for_client()
  } else {
    OurConfig::for_server()
  };

  base
    .with_limits(limits)
    .with_idle(cfg.our_idle)
    .with_keep_alive(cfg.our_keep_alive)
    .with_handshake_most(cfg.handshake_most)
    .with_datagram_frame(cfg.our_datagram_frame)
}

fn count_quinn_streams(conn: &mut qp::Connection) -> (u32, u32) {
  let mut bi = 0u32;
  while conn.streams().open(qp::Dir::Bi).is_some() {
    bi += 1;
  }
  let mut uni = 0u32;
  while conn.streams().open(qp::Dir::Uni).is_some() {
    uni += 1;
  }
  (bi, uni)
}

struct OurClientSession {
  cfg: CrossConfig,
  base: Instant,
  line: Line,
  pending_arrivals: VecDeque<LineArrival>,
  our: OurClient,
  server_ep: qp::Endpoint,
  server_slot: Option<(qp::ConnectionHandle, qp::Connection)>,
  our_tx_buf: Vec<u8>,
  tx_buf: Vec<u8>,
  resp_buf: Vec<u8>,
  server_connected: bool,
  confirmed_at: Option<Duration>,
  server_lost: Option<qp::ConnectionError>,
  retries: u32,
  server_tx_datagrams: u64,
  server_tx_bytes: u64,
  held_server_first: Option<HeldDatagram>,
  server_swap_done: bool,
}

impl OurClientSession {
  fn new(cfg: CrossConfig) -> Self {
    let base = Instant::now();
    let fx = if cfg.large_cert {
      TlsFixture::new_large_cert(cfg.seed)
    } else {
      TlsFixture::new(cfg.seed)
    };

    let s_transport = build_meet_transport(
      cfg.quinn_idle,
      cfg.quinn_keep_alive,
      cfg.quinn_bidi,
      cfg.quinn_uni,
      cfg.quinn_datagram_buf,
    );
    let mut s_ep_cfg = qp::EndpointConfig::new(Arc::new(PlainHmacKey));
    s_ep_cfg.max_udp_payload_size(1_452).expect("server mtu");
    s_ep_cfg.rng_seed(Some(seed_bytes(cfg.seed, 0x22)));

    let mut server_cfg = make_rustls_server(&fx);
    server_cfg.transport_config(s_transport);
    server_cfg.time_source(Arc::new(FixedTimeSource));

    let server_ep = new_endpoint(
      Arc::new(s_ep_cfg),
      Some(Arc::new(server_cfg)),
      false,
      seed_bytes(cfg.seed, 0x22),
    );

    let client_tls = if cfg.untrusted_client {
      TlsFixture::untrusted_client_tls()
    } else {
      fx.client_tls
    };
    let our_cfg = build_our_config(true, &cfg);
    let our = OurClient::connect(
      sim_to_time(Duration::ZERO),
      &our_cfg,
      client_tls,
      OUR_RESET_SECRET,
      cfg.seed,
      cfg.install_data_chance,
      Path::new(CLIENT_ADDR, SERVER_ADDR),
    );

    let one_way = cfg.rtt / 2;
    let mut line = Line::new(cfg.seed);
    line.set_plan(
      Plan::new()
        .with_delay(one_way..one_way)
        .with_loss(cfg.loss_per_mille)
        .with_mtu(1_452),
    );

    Self {
      cfg,
      base,
      line,
      pending_arrivals: VecDeque::new(),
      our,
      server_ep,
      server_slot: None,
      our_tx_buf: vec![0u8; 2_048],
      tx_buf: Vec::with_capacity(2_048),
      resp_buf: Vec::with_capacity(2_048),
      server_connected: false,
      confirmed_at: None,
      server_lost: None,
      retries: 0,
      server_tx_datagrams: 0,
      server_tx_bytes: 0,
      held_server_first: None,
      server_swap_done: false,
    }
  }

  fn now_inst(&self) -> Instant {
    self.base + self.line.now()
  }

  fn now_time(&self) -> OurTime {
    sim_to_time(self.line.now())
  }

  fn sim_now(&self) -> Duration {
    self.line.now()
  }

  fn is_confirmed(&self) -> bool {
    self.confirmed_at.is_some()
  }

  fn record_confirm(&mut self) {
    if self.confirmed_at.is_none()
      && self.our.is_handshake_completed()
      && self.our.is_confirmed()
      && self.server_connected
    {
      self.confirmed_at = Some(self.line.now());
    }
  }

  fn send_from_server(&mut self, tx: &qp::Transmit, data: &[u8]) {
    let ecn = ecn_to_bits(tx.ecn);
    self.server_tx_datagrams += tx_datagram_count(tx);
    self.server_tx_bytes += data.len() as u64;

    if self.cfg.swap_server_first_two && !self.server_swap_done {
      if let Some(first) = self.held_server_first.take() {
        self
          .line
          .send(SERVER_ADDR, tx.destination, ecn, tx.segment_size, data);
        self
          .line
          .send(SERVER_ADDR, first.to, first.ecn, first.segment, &first.data);
        self.server_swap_done = true;
      } else {
        self.held_server_first = Some(HeldDatagram {
          to: tx.destination,
          ecn,
          segment: tx.segment_size,
          data: data.to_vec(),
        });
      }
      return;
    }

    self
      .line
      .send(SERVER_ADDR, tx.destination, ecn, tx.segment_size, data);
  }

  fn poll_server_events(&mut self) {
    if let Some((sh, sc)) = self.server_slot.as_mut() {
      while let Some(ev) = sc.poll_endpoint_events() {
        if let Some(cev) = self.server_ep.handle_event(*sh, ev) {
          sc.handle_event(cev);
        }
      }
      while let Some(ev) = sc.poll() {
        match ev {
          qp::Event::Connected => self.server_connected = true,
          qp::Event::ConnectionLost { reason } => {
            if self.server_lost.is_none() {
              self.server_lost = Some(reason);
            }
          }
          _ => {}
        }
      }
    }
    self.record_confirm();
  }

  fn flush_sends(&mut self) {
    let now_time = self.now_time();
    while let Some(tx) = self.our.poll_transmit(now_time, &mut self.our_tx_buf) {
      let ecn = our_ecn_to_bits(tx.ecn());
      let len = tx.len();
      self.line.send(
        CLIENT_ADDR,
        tx.path().peer(),
        ecn,
        tx.segment(),
        &self.our_tx_buf[..len],
      );
    }

    let now_inst = self.now_inst();
    loop {
      self.tx_buf.clear();
      let tx = match self.server_slot.as_mut() {
        Some((_, sc)) => sc.poll_transmit(now_inst, 1, &mut self.tx_buf),
        None => None,
      };
      let Some(tx) = tx else {
        break;
      };
      let data = self.tx_buf[..tx.size].to_vec();
      self.send_from_server(&tx, &data);
    }

    if self.line.next().is_none()
      && self.pending_arrivals.is_empty()
      && let Some(first) = self.held_server_first.take()
    {
      self
        .line
        .send(SERVER_ADDR, first.to, first.ecn, first.segment, &first.data);
    }
    self.record_confirm();
  }

  fn deliver_arrival(&mut self, arr: LineArrival) {
    let now_inst = self.now_inst();
    let now_time = self.now_time();
    if arr.to() == SERVER_ADDR {
      let ecn = bits_to_ecn(arr.ecn());
      self.resp_buf.clear();
      let data = BytesMut::from(arr.data());
      match self
        .server_ep
        .handle(now_inst, arr.from(), None, ecn, data, &mut self.resp_buf)
      {
        Some(qp::DatagramEvent::NewConnection(inc)) => {
          if self.cfg.require_retry && inc.may_retry() {
            self.resp_buf.clear();
            let tx = self
              .server_ep
              .retry(inc, &mut self.resp_buf)
              .expect("server retry");
            self.retries += 1;
            let bytes = self.resp_buf[..tx.size].to_vec();
            self.send_from_server(&tx, &bytes);
          } else {
            self.resp_buf.clear();
            let (h, c) = self
              .server_ep
              .accept(inc, now_inst, &mut self.resp_buf, None)
              .expect("server accept");
            self.server_slot = Some((h, c));
          }
        }
        Some(qp::DatagramEvent::ConnectionEvent(h, ev)) => {
          if let Some((sh, sc)) = self.server_slot.as_mut() {
            debug_assert_eq!(h, *sh);
            sc.handle_event(ev);
          }
        }
        Some(qp::DatagramEvent::Response(tx)) => {
          let bytes = self.resp_buf[..tx.size].to_vec();
          self.send_from_server(&tx, &bytes);
        }
        None => {}
      }
      self.poll_server_events();
    } else {
      let arrival = OurArrival::new(
        now_time,
        Path::new(CLIENT_ADDR, arr.from()),
        bits_to_our_ecn(arr.ecn()),
      );
      let mut raw = arr.data().to_vec();
      self.our.handle_datagram(now_time, arrival, &mut raw);
      self.record_confirm();
    }
  }

  fn step_once(&mut self, max_sim: Duration) -> bool {
    if let Some(arr) = self.pending_arrivals.pop_front() {
      self.deliver_arrival(arr);
      return true;
    }

    self.flush_sends();

    let mut next_at = self.line.next();
    let our_to = self.our.deadline().map(time_to_sim);
    let s_to = self
      .server_slot
      .as_mut()
      .and_then(|(_, sc)| sc.poll_timeout())
      .map(|t| t.saturating_duration_since(self.base));

    for cand in [our_to, s_to].into_iter().flatten() {
      next_at = Some(match next_at {
        Some(cur) => cur.min(cand),
        None => cand,
      });
    }

    let Some(target) = next_at else {
      return false;
    };
    if target > max_sim {
      return false;
    }

    let arrivals = self.line.advance(target.max(self.line.now()));
    if our_to.is_some_and(|t| t <= self.line.now()) {
      self.our.handle_deadline(self.now_time());
      self.record_confirm();
    }
    if s_to.is_some_and(|t| t <= self.line.now()) {
      let now_inst = self.now_inst();
      if let Some((_, sc)) = self.server_slot.as_mut() {
        sc.handle_timeout(now_inst);
      }
      self.poll_server_events();
    }
    self.pending_arrivals.extend(arrivals);
    true
  }

  fn drive_until<F: Fn(&Self) -> bool>(&mut self, max_sim: Duration, stop: F) {
    for _ in 0..200_000 {
      if stop(self) {
        return;
      }
      if !self.step_once(max_sim) {
        return;
      }
    }
    panic!(
      "OurClientSession exceeded step budget at sim_now={:?}",
      self.line.now()
    );
  }

  fn advance_to(&mut self, until: Duration) {
    self.drive_until(until, |sess| {
      sess.sim_now() >= until && sess.pending_arrivals.is_empty()
    });
    self.flush_sends();
    if self.line.now() < until {
      let arrivals = self.line.advance(until);
      self.pending_arrivals.extend(arrivals);
      while let Some(arr) = self.pending_arrivals.pop_front() {
        self.deliver_arrival(arr);
      }
      self.flush_sends();
    }
  }

  fn export_keying_materials(&self) -> ([u8; 32], [u8; 32]) {
    let c_out = self.our.export_keying_material(EKM_LABEL, EKM_CONTEXT);
    let mut s_out = [0u8; 32];
    let (_, sc) = self.server_slot.as_ref().expect("quinn server connection");
    sc.crypto_session()
      .export_keying_material(&mut s_out, EKM_LABEL, EKM_CONTEXT)
      .expect("quinn server export_keying_material");
    (c_out, s_out)
  }
}

struct OurServerSession {
  cfg: CrossConfig,
  base: Instant,
  line: Line,
  pending_arrivals: VecDeque<LineArrival>,
  client_ep: qp::Endpoint,
  client_handle: qp::ConnectionHandle,
  client_conn: qp::Connection,
  our_cfg: OurConfig,
  our_server_tls: Arc<rustls::ServerConfig>,
  our: Option<OurServer>,
  our_tx_buf: Vec<u8>,
  tx_buf: Vec<u8>,
  resp_buf: Vec<u8>,
  client_connected: bool,
  confirmed_at: Option<Duration>,
  client_lost: Option<qp::ConnectionError>,
  client_tx_datagrams: u64,
  client_tx_bytes: u64,
  client_stream_written: bool,
  held_client_fin: Option<HeldDatagram>,
  client_swap_done: bool,
}

impl OurServerSession {
  fn new(cfg: CrossConfig) -> Self {
    let base = Instant::now();
    let fx = if cfg.large_cert {
      TlsFixture::new_large_cert(cfg.seed)
    } else {
      TlsFixture::new(cfg.seed)
    };

    let c_transport = build_meet_transport(
      cfg.quinn_idle,
      cfg.quinn_keep_alive,
      cfg.quinn_bidi,
      cfg.quinn_uni,
      cfg.quinn_datagram_buf,
    );
    let mut c_ep_cfg = qp::EndpointConfig::new(Arc::new(PlainHmacKey));
    c_ep_cfg.max_udp_payload_size(1_452).expect("client mtu");
    c_ep_cfg.rng_seed(Some(seed_bytes(cfg.seed, 0x11)));

    let mut client_cfg = if cfg.untrusted_client {
      make_rustls_client_raw(TlsFixture::untrusted_client_tls())
    } else {
      make_rustls_client(&fx)
    };
    client_cfg.transport_config(c_transport);

    let mut client_ep = new_endpoint(Arc::new(c_ep_cfg), None, false, seed_bytes(cfg.seed, 0x11));
    let (client_handle, client_conn) = client_ep
      .connect(base, client_cfg, SERVER_ADDR, "localhost")
      .expect("quinn client connect");

    let our_cfg = build_our_config(false, &cfg);

    let one_way = cfg.rtt / 2;
    let mut line = Line::new(cfg.seed);
    line.set_plan(
      Plan::new()
        .with_delay(one_way..one_way)
        .with_loss(cfg.loss_per_mille)
        .with_mtu(1_452),
    );

    Self {
      cfg,
      base,
      line,
      pending_arrivals: VecDeque::new(),
      client_ep,
      client_handle,
      client_conn,
      our_cfg,
      our_server_tls: fx.server_tls,
      our: None,
      our_tx_buf: vec![0u8; 2_048],
      tx_buf: Vec::with_capacity(2_048),
      resp_buf: Vec::with_capacity(2_048),
      client_connected: false,
      confirmed_at: None,
      client_lost: None,
      client_tx_datagrams: 0,
      client_tx_bytes: 0,
      client_stream_written: false,
      held_client_fin: None,
      client_swap_done: false,
    }
  }

  fn now_inst(&self) -> Instant {
    self.base + self.line.now()
  }

  fn now_time(&self) -> OurTime {
    sim_to_time(self.line.now())
  }

  fn sim_now(&self) -> Duration {
    self.line.now()
  }

  fn is_confirmed(&self) -> bool {
    self.confirmed_at.is_some()
  }

  fn record_confirm(&mut self) {
    if self.confirmed_at.is_none()
      && self.client_connected
      && self.client_conn.stats().frame_rx.handshake_done >= 1
      && self
        .our
        .as_ref()
        .is_some_and(|s| s.is_handshake_completed() && s.is_confirmed())
    {
      self.confirmed_at = Some(self.line.now());
    }
  }

  fn send_from_client(&mut self, tx: &qp::Transmit, data: &[u8]) {
    let ecn = ecn_to_bits(tx.ecn);
    self.client_tx_datagrams += tx_datagram_count(tx);
    self.client_tx_bytes += data.len() as u64;

    if self.cfg.swap_client_finished_stream && self.client_stream_written && !self.client_swap_done
    {
      if let Some(first) = self.held_client_fin.take() {
        self
          .line
          .send(CLIENT_ADDR, tx.destination, ecn, tx.segment_size, data);
        self
          .line
          .send(CLIENT_ADDR, first.to, first.ecn, first.segment, &first.data);
        self.client_swap_done = true;
      } else {
        self.held_client_fin = Some(HeldDatagram {
          to: tx.destination,
          ecn,
          segment: tx.segment_size,
          data: data.to_vec(),
        });
      }
      return;
    }

    self
      .line
      .send(CLIENT_ADDR, tx.destination, ecn, tx.segment_size, data);
  }

  fn maybe_write_client_stream(&mut self) {
    if !self.cfg.swap_client_finished_stream || !self.client_connected || self.client_stream_written
    {
      return;
    }
    let id = self
      .client_conn
      .streams()
      .open(qp::Dir::Uni)
      .expect("open quinn client uni stream");
    let payload = [STREAM_PAYLOAD_BYTE; STREAM_PAYLOAD_LEN];
    let mut off = 0;
    while off < payload.len() {
      match self.client_conn.send_stream(id).write(&payload[off..]) {
        Ok(n) if n > 0 => off += n,
        Ok(_) | Err(qp::WriteError::Blocked) => break,
        Err(e) => panic!("quinn client stream write error: {e:?}"),
      }
    }
    assert_eq!(
      off, STREAM_PAYLOAD_LEN,
      "all 3,000 stream octets must write"
    );
    self
      .client_conn
      .send_stream(id)
      .finish()
      .expect("finish quinn client uni stream");
    self.client_stream_written = true;
  }

  fn poll_client_events(&mut self) {
    while let Some(ev) = self.client_conn.poll_endpoint_events() {
      if let Some(cev) = self.client_ep.handle_event(self.client_handle, ev) {
        self.client_conn.handle_event(cev);
      }
    }
    while let Some(ev) = self.client_conn.poll() {
      match ev {
        qp::Event::Connected => self.client_connected = true,
        qp::Event::ConnectionLost { reason } => {
          if self.client_lost.is_none() {
            self.client_lost = Some(reason);
          }
        }
        _ => {}
      }
    }
    self.maybe_write_client_stream();
    self.record_confirm();
  }

  fn flush_sends(&mut self) {
    let now_inst = self.now_inst();
    loop {
      self.tx_buf.clear();
      let Some(tx) = self
        .client_conn
        .poll_transmit(now_inst, 1, &mut self.tx_buf)
      else {
        break;
      };
      let data = self.tx_buf[..tx.size].to_vec();
      self.send_from_client(&tx, &data);
    }

    let now_time = self.now_time();
    if let Some(server) = self.our.as_mut() {
      while let Some(tx) = server.poll_transmit(now_time, &mut self.our_tx_buf) {
        let ecn = our_ecn_to_bits(tx.ecn());
        let len = tx.len();
        self.line.send(
          SERVER_ADDR,
          tx.path().peer(),
          ecn,
          tx.segment(),
          &self.our_tx_buf[..len],
        );
      }
    }

    if self.line.next().is_none()
      && self.pending_arrivals.is_empty()
      && let Some(first) = self.held_client_fin.take()
    {
      self
        .line
        .send(CLIENT_ADDR, first.to, first.ecn, first.segment, &first.data);
    }
    self.record_confirm();
  }

  fn deliver_arrival(&mut self, arr: LineArrival) {
    let now_inst = self.now_inst();
    let now_time = self.now_time();
    if arr.to() == SERVER_ADDR {
      let arrival = OurArrival::new(
        now_time,
        Path::new(SERVER_ADDR, arr.from()),
        bits_to_our_ecn(arr.ecn()),
      );
      let mut raw = arr.data().to_vec();
      if let Some(server) = self.our.as_mut() {
        server.handle_datagram(now_time, arrival, &mut raw);
      } else {
        self.our = OurServer::accept_from_datagram(
          now_time,
          &self.our_cfg,
          self.our_server_tls.clone(),
          OUR_RESET_SECRET,
          self.cfg.seed,
          self.cfg.install_data_chance,
          arrival,
          &mut raw,
        );
      }
      self.record_confirm();
    } else {
      let ecn = bits_to_ecn(arr.ecn());
      self.resp_buf.clear();
      let data = BytesMut::from(arr.data());
      match self
        .client_ep
        .handle(now_inst, arr.from(), None, ecn, data, &mut self.resp_buf)
      {
        Some(qp::DatagramEvent::ConnectionEvent(h, ev)) => {
          debug_assert_eq!(h, self.client_handle);
          self.client_conn.handle_event(ev);
        }
        Some(qp::DatagramEvent::Response(tx)) => {
          let bytes = self.resp_buf[..tx.size].to_vec();
          self.send_from_client(&tx, &bytes);
        }
        Some(qp::DatagramEvent::NewConnection(_)) | None => {}
      }
      self.poll_client_events();
    }
  }

  fn step_once(&mut self, max_sim: Duration) -> bool {
    if let Some(arr) = self.pending_arrivals.pop_front() {
      self.deliver_arrival(arr);
      return true;
    }

    self.flush_sends();

    let mut next_at = self.line.next();
    let c_to = self
      .client_conn
      .poll_timeout()
      .map(|t| t.saturating_duration_since(self.base));
    let our_to = self
      .our
      .as_ref()
      .and_then(|s| s.deadline())
      .map(time_to_sim);

    for cand in [c_to, our_to].into_iter().flatten() {
      next_at = Some(match next_at {
        Some(cur) => cur.min(cand),
        None => cand,
      });
    }

    let Some(target) = next_at else {
      return false;
    };
    if target > max_sim {
      return false;
    }

    let arrivals = self.line.advance(target.max(self.line.now()));
    if c_to.is_some_and(|t| t <= self.line.now()) {
      self.client_conn.handle_timeout(self.now_inst());
      self.poll_client_events();
    }
    if our_to.is_some_and(|t| t <= self.line.now()) {
      let now_time = self.now_time();
      if let Some(server) = self.our.as_mut() {
        server.handle_deadline(now_time);
      }
      self.record_confirm();
    }
    self.pending_arrivals.extend(arrivals);
    true
  }

  fn drive_until<F: Fn(&Self) -> bool>(&mut self, max_sim: Duration, stop: F) {
    for _ in 0..200_000 {
      if stop(self) {
        return;
      }
      if !self.step_once(max_sim) {
        return;
      }
    }
    panic!(
      "OurServerSession exceeded step budget at sim_now={:?}",
      self.line.now()
    );
  }

  fn advance_to(&mut self, until: Duration) {
    self.drive_until(until, |sess| {
      sess.sim_now() >= until && sess.pending_arrivals.is_empty()
    });
    self.flush_sends();
    if self.line.now() < until {
      let arrivals = self.line.advance(until);
      self.pending_arrivals.extend(arrivals);
      while let Some(arr) = self.pending_arrivals.pop_front() {
        self.deliver_arrival(arr);
      }
      self.flush_sends();
    }
  }

  fn export_keying_materials(&self) -> ([u8; 32], [u8; 32]) {
    let mut c_out = [0u8; 32];
    self
      .client_conn
      .crypto_session()
      .export_keying_material(&mut c_out, EKM_LABEL, EKM_CONTEXT)
      .expect("quinn client export_keying_material");
    let s_out = self
      .our
      .as_ref()
      .expect("our server connection")
      .export_keying_material(EKM_LABEL, EKM_CONTEXT);
    (c_out, s_out)
  }
}
