// Shared `quinn-proto` workload driver.
//
// Included once per `quinn-proto` version module (`v011` and `main_git`),
// which provide `qp`, `CidArg<'a>`, `new_endpoint`, `make_rustls_client`, and
// `make_rustls_server`.

use std::{
  collections::{HashMap, VecDeque},
  net::SocketAddr,
  sync::Arc,
  time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use bytes::{Bytes, BytesMut};
use line::{Line, Plan, Reorder};

use crate::{
  Metrics,
  counting::{self, Bucket},
  tls_fixture::TlsFixture,
};

struct FixedTimeSource;

impl qp::TimeSource for FixedTimeSource {
  fn now(&self) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_780_272_000)
  }
}

fn ecn_to_bits(ecn: Option<qp::EcnCodepoint>) -> u8 {
  match ecn {
    None => 0,
    Some(qp::EcnCodepoint::Ect1) => 0b01,
    Some(qp::EcnCodepoint::Ect0) => 0b10,
    Some(qp::EcnCodepoint::Ce) => 0b11,
  }
}

fn bits_to_ecn(bits: u8) -> Option<qp::EcnCodepoint> {
  qp::EcnCodepoint::from_bits(bits)
}

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum Row {
  Handshake,
  Bulk,
  BulkBatched,
  BulkSmallWrites,
  BulkLossy,
  BulkReordered,
  Exchanges,
  Streams1000,
  Datagrams,
  DatagramsBatched,
  Idle1000,
  HandshakeRustls,
  BulkRustls,
}

impl Row {
  pub fn parse(name: &str) -> Option<Self> {
    match name {
      "handshake" => Some(Self::Handshake),
      "bulk" => Some(Self::Bulk),
      "bulk_batched" => Some(Self::BulkBatched),
      "bulk_small_writes" => Some(Self::BulkSmallWrites),
      "bulk_lossy" => Some(Self::BulkLossy),
      "bulk_reordered" => Some(Self::BulkReordered),
      "exchanges" => Some(Self::Exchanges),
      "streams_1000" => Some(Self::Streams1000),
      "datagrams" => Some(Self::Datagrams),
      "datagrams_batched" => Some(Self::DatagramsBatched),
      "idle_1000" => Some(Self::Idle1000),
      "handshake_rustls" => Some(Self::HandshakeRustls),
      "bulk_rustls" => Some(Self::BulkRustls),
      _ => None,
    }
  }

  pub fn name(self) -> &'static str {
    match self {
      Self::Handshake => "handshake",
      Self::Bulk => "bulk",
      Self::BulkBatched => "bulk_batched",
      Self::BulkSmallWrites => "bulk_small_writes",
      Self::BulkLossy => "bulk_lossy",
      Self::BulkReordered => "bulk_reordered",
      Self::Exchanges => "exchanges",
      Self::Streams1000 => "streams_1000",
      Self::Datagrams => "datagrams",
      Self::DatagramsBatched => "datagrams_batched",
      Self::Idle1000 => "idle_1000",
      Self::HandshakeRustls => "handshake_rustls",
      Self::BulkRustls => "bulk_rustls",
    }
  }

  fn uses_rustls(self) -> bool {
    matches!(self, Self::HandshakeRustls | Self::BulkRustls)
  }

  fn is_batched(self) -> bool {
    matches!(self, Self::BulkBatched | Self::DatagramsBatched)
  }
}

const BATCH_MAX_DATAGRAMS: usize = 10;

#[inline]
fn tx_datagram_count(tx: &qp::Transmit) -> u64 {
  if tx.size == 0 {
    return 0;
  }
  match tx.segment_size {
    Some(seg) if seg > 0 => tx.size.div_ceil(seg) as u64,
    _ => 1,
  }
}

#[inline]
fn rx_datagram_count(data_len: usize, stride: Option<usize>) -> u64 {
  if data_len == 0 {
    return 0;
  }
  match stride {
    Some(seg) if seg > 0 => data_len.div_ceil(seg) as u64,
    _ => 1,
  }
}

fn build_transport(row: Row) -> Arc<qp::TransportConfig> {
  let mut t = qp::TransportConfig::default();
  t.initial_mtu(1_452);
  t.min_mtu(1_452);
  t.mtu_discovery_config(None);
  t.enable_segmentation_offload(row.is_batched());
  t.max_idle_timeout(Some(
    qp::IdleTimeout::try_from(Duration::from_secs(300)).expect("idle timeout"),
  ));
  match row {
    Row::Bulk
    | Row::BulkBatched
    | Row::BulkSmallWrites
    | Row::BulkLossy
    | Row::BulkReordered
    | Row::BulkRustls => {
      let win = qp::VarInt::from_u32(4 * 1024 * 1024);
      t.receive_window(win);
      t.stream_receive_window(win);
      t.send_window(4 * 1024 * 1024);
    }
    Row::Exchanges => {
      t.max_concurrent_bidi_streams(qp::VarInt::from_u32(256));
      let win = qp::VarInt::from_u32(4 * 1024 * 1024);
      t.receive_window(win);
      t.stream_receive_window(qp::VarInt::from_u32(256 * 1024));
      t.send_window(4 * 1024 * 1024);
    }
    Row::Streams1000 => {
      t.max_concurrent_uni_streams(qp::VarInt::from_u32(1_024));
      let win = qp::VarInt::from_u32(32 * 1024 * 1024);
      t.receive_window(win);
      t.stream_receive_window(qp::VarInt::from_u32(64 * 1024));
      t.send_window(32 * 1024 * 1024);
    }
    Row::Datagrams | Row::DatagramsBatched => {
      t.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
      t.datagram_send_buffer_size(4 * 1024 * 1024);
    }
    Row::Handshake | Row::HandshakeRustls | Row::Idle1000 => {}
  }
  Arc::new(t)
}

fn build_configs(
  row: Row,
  seed: u64,
) -> (
  Arc<qp::EndpointConfig>,
  Arc<qp::EndpointConfig>,
  qp::ClientConfig,
  Arc<qp::ServerConfig>,
) {
  let transport = build_transport(row);

  let mut c_ep = qp::EndpointConfig::new(Arc::new(PlainHmacKey));
  c_ep.max_udp_payload_size(1_452).expect("mtu");
  c_ep.rng_seed(Some([0x11; 32]));
  let mut s_ep = qp::EndpointConfig::new(Arc::new(PlainHmacKey));
  s_ep.max_udp_payload_size(1_452).expect("mtu");
  s_ep.rng_seed(Some([0x22; 32]));

  let (mut client_cfg, mut server_cfg) = if row.uses_rustls() {
    let fixture = TlsFixture::new(seed);
    let c = make_rustls_client(&fixture);
    let s = make_rustls_server(&fixture);
    (c, s)
  } else {
    let c = qp::ClientConfig::new(Arc::new(PlainClientConfig));
    let s = qp::ServerConfig::new(Arc::new(PlainServerConfig), Arc::new(PlainTokenKey));
    (c, s)
  };
  client_cfg.transport_config(transport.clone());
  server_cfg.transport_config(transport);
  server_cfg.time_source(Arc::new(FixedTimeSource));

  (
    Arc::new(c_ep),
    Arc::new(s_ep),
    client_cfg,
    Arc::new(server_cfg),
  )
}

fn build_plan(row: Row) -> Plan {
  let base = Plan::new().with_mtu(1_452);
  match row {
    Row::BulkLossy => base.with_loss(10),
    Row::BulkReordered => base.with_reorder(Some(Reorder::new(16, 8))),
    Row::BulkBatched | Row::DatagramsBatched => base.with_gro(BATCH_MAX_DATAGRAMS),
    _ => base,
  }
}

struct BulkApp {
  total: usize,
  chunk: usize,
  stream: Option<qp::StreamId>,
  sent: usize,
  finished: bool,
  recv_stream: Option<qp::StreamId>,
  received: usize,
  server_done: bool,
  payload: Vec<u8>,
}

impl BulkApp {
  fn new(total: usize, chunk: usize) -> Self {
    Self {
      total,
      chunk,
      stream: None,
      sent: 0,
      finished: false,
      recv_stream: None,
      received: 0,
      server_done: false,
      payload: vec![0x5au8; chunk],
    }
  }

  fn client_drive(&mut self, conn: &mut qp::Connection) {
    if self.finished {
      return;
    }
    let id = match self.stream {
      Some(id) => id,
      None => match conn.streams().open(qp::Dir::Uni) {
        Some(id) => {
          self.stream = Some(id);
          id
        }
        None => return,
      },
    };
    while self.sent < self.total {
      let rem = self.total - self.sent;
      let to_write = rem.min(self.chunk);
      match conn.send_stream(id).write(&self.payload[..to_write]) {
        Ok(n) if n > 0 => self.sent += n,
        Ok(_) | Err(qp::WriteError::Blocked) => break,
        Err(e) => panic!("bulk write error: {e:?}"),
      }
    }
    if self.sent == self.total && !self.finished {
      conn.send_stream(id).finish().expect("bulk finish");
      self.finished = true;
    }
  }

  fn server_on_event(&mut self, conn: &mut qp::Connection, ev: qp::Event) {
    match ev {
      qp::Event::Stream(qp::StreamEvent::Opened { dir: qp::Dir::Uni }) => {
        while let Some(id) = conn.streams().accept(qp::Dir::Uni) {
          self.recv_stream = Some(id);
          self.server_drain(conn, id);
        }
      }
      qp::Event::Stream(qp::StreamEvent::Readable { id }) => {
        self.server_drain(conn, id);
      }
      _ => {}
    }
  }

  fn server_drain(&mut self, conn: &mut qp::Connection, id: qp::StreamId) {
    if let Ok(mut chunks) = conn.recv_stream(id).read(true) {
      loop {
        match chunks.next(usize::MAX) {
          Ok(Some(c)) => self.received += c.bytes.len(),
          Ok(None) => {
            self.server_done = true;
            break;
          }
          Err(qp::ReadError::Blocked) => break,
          Err(e) => panic!("bulk read error: {e:?}"),
        }
      }
    }
  }
}

struct ExchangesApp {
  target: usize,
  max_inflight: usize,
  started: usize,
  completed: usize,
  client_inflight: usize,
  client_rx: Vec<usize>,
  server_rx: Vec<usize>,
  server_pending_tx: VecDeque<(qp::StreamId, usize)>,
  req_buf: [u8; 100],
  resp_buf: [u8; 400],
}

impl ExchangesApp {
  fn new(target: usize, max_inflight: usize) -> Self {
    Self {
      target,
      max_inflight,
      started: 0,
      completed: 0,
      client_inflight: 0,
      client_rx: vec![0; target],
      server_rx: vec![0; target],
      server_pending_tx: VecDeque::new(),
      req_buf: [0x11; 100],
      resp_buf: [0x22; 400],
    }
  }

  fn client_drive(&mut self, conn: &mut qp::Connection) {
    while self.started < self.target && self.client_inflight < self.max_inflight {
      let Some(id) = conn.streams().open(qp::Dir::Bi) else {
        break;
      };
      let mut off = 0;
      while off < self.req_buf.len() {
        match conn.send_stream(id).write(&self.req_buf[off..]) {
          Ok(n) => off += n,
          Err(qp::WriteError::Blocked) => break,
          Err(e) => panic!("exchange req write: {e:?}"),
        }
      }
      assert_eq!(off, self.req_buf.len(), "100-byte request must fit");
      conn.send_stream(id).finish().expect("exchange req finish");
      self.client_rx[id.index() as usize] = 0;
      self.client_inflight += 1;
      self.started += 1;
    }
  }

  fn client_on_event(&mut self, conn: &mut qp::Connection, ev: qp::Event) -> bool {
    if let qp::Event::Stream(qp::StreamEvent::Readable { id }) = ev {
      let idx = id.index() as usize;
      if let Ok(mut chunks) = conn.recv_stream(id).read(true) {
        let mut fin = false;
        loop {
          match chunks.next(usize::MAX) {
            Ok(Some(c)) => {
              self.client_rx[idx] += c.bytes.len();
            }
            Ok(None) => {
              fin = true;
              break;
            }
            Err(qp::ReadError::Blocked) => break,
            Err(e) => panic!("exchange client read: {e:?}"),
          }
        }
        if fin {
          assert_eq!(self.client_rx[idx], self.resp_buf.len());
          self.client_inflight -= 1;
          self.completed += 1;
          return true;
        }
      }
    }
    false
  }

  fn server_on_event(&mut self, conn: &mut qp::Connection, ev: qp::Event) -> bool {
    match ev {
      qp::Event::Stream(qp::StreamEvent::Opened { dir: qp::Dir::Bi }) => {
        let mut ready = false;
        while let Some(id) = conn.streams().accept(qp::Dir::Bi) {
          self.server_rx[id.index() as usize] = 0;
          ready |= self.server_drain(conn, id);
        }
        ready
      }
      qp::Event::Stream(qp::StreamEvent::Readable { id }) => self.server_drain(conn, id),
      _ => false,
    }
  }

  fn server_drain(&mut self, conn: &mut qp::Connection, id: qp::StreamId) -> bool {
    let idx = id.index() as usize;
    if let Ok(mut chunks) = conn.recv_stream(id).read(true) {
      let mut fin = false;
      loop {
        match chunks.next(usize::MAX) {
          Ok(Some(c)) => {
            self.server_rx[idx] += c.bytes.len();
          }
          Ok(None) => {
            fin = true;
            break;
          }
          Err(qp::ReadError::Blocked) => break,
          Err(e) => panic!("exchange server read: {e:?}"),
        }
      }
      if fin {
        assert_eq!(self.server_rx[idx], self.req_buf.len());
        self.server_pending_tx.push_back((id, 0));
        return true;
      }
    }
    false
  }

  fn server_drive(&mut self, conn: &mut qp::Connection) {
    let mut still = VecDeque::new();
    while let Some((id, mut off)) = self.server_pending_tx.pop_front() {
      let mut blocked = false;
      while off < self.resp_buf.len() {
        match conn.send_stream(id).write(&self.resp_buf[off..]) {
          Ok(n) if n > 0 => off += n,
          Ok(_) | Err(qp::WriteError::Blocked) => {
            blocked = true;
            break;
          }
          Err(e) => panic!("exchange resp write: {e:?}"),
        }
      }
      if blocked {
        still.push_back((id, off));
      } else {
        conn.send_stream(id).finish().expect("exchange resp finish");
      }
    }
    self.server_pending_tx = still;
  }
}

struct Streams1000App {
  total_streams: usize,
  per_stream: usize,
  opened: usize,
  active: Vec<(qp::StreamId, usize)>,
  server_received: Vec<usize>,
  server_completed: usize,
  chunk: Vec<u8>,
}

impl Streams1000App {
  fn new(total_streams: usize, per_stream: usize) -> Self {
    Self {
      total_streams,
      per_stream,
      opened: 0,
      active: Vec::with_capacity(total_streams),
      server_received: vec![0; total_streams],
      server_completed: 0,
      chunk: vec![0x3cu8; per_stream],
    }
  }

  fn client_drive(&mut self, conn: &mut qp::Connection) {
    while self.opened < self.total_streams {
      let Some(id) = conn.streams().open(qp::Dir::Uni) else {
        break;
      };
      self.active.push((id, 0));
      self.opened += 1;
    }
    let mut next = Vec::with_capacity(self.active.len());
    for (id, mut off) in self.active.drain(..) {
      while off < self.per_stream {
        match conn.send_stream(id).write(&self.chunk[off..]) {
          Ok(n) if n > 0 => off += n,
          Ok(_) | Err(qp::WriteError::Blocked) => break,
          Err(e) => panic!("streams_1000 write: {e:?}"),
        }
      }
      if off == self.per_stream {
        conn.send_stream(id).finish().expect("streams_1000 finish");
      } else {
        next.push((id, off));
      }
    }
    self.active = next;
  }

  fn server_on_event(&mut self, conn: &mut qp::Connection, ev: qp::Event) {
    match ev {
      qp::Event::Stream(qp::StreamEvent::Opened { dir: qp::Dir::Uni }) => {
        while let Some(id) = conn.streams().accept(qp::Dir::Uni) {
          self.server_received[id.index() as usize] = 0;
          self.server_drain(conn, id);
        }
      }
      qp::Event::Stream(qp::StreamEvent::Readable { id }) => {
        self.server_drain(conn, id);
      }
      _ => {}
    }
  }

  fn server_drain(&mut self, conn: &mut qp::Connection, id: qp::StreamId) {
    let idx = id.index() as usize;
    if let Ok(mut chunks) = conn.recv_stream(id).read(true) {
      let mut fin = false;
      loop {
        match chunks.next(usize::MAX) {
          Ok(Some(c)) => {
            self.server_received[idx] += c.bytes.len();
          }
          Ok(None) => {
            fin = true;
            break;
          }
          Err(qp::ReadError::Blocked) => break,
          Err(e) => panic!("streams_1000 read: {e:?}"),
        }
      }
      if fin {
        assert_eq!(self.server_received[idx], self.per_stream);
        self.server_completed += 1;
      }
    }
  }
}

struct DatagramsApp {
  target: usize,
  sent: usize,
  received: usize,
  payload: Bytes,
}

impl DatagramsApp {
  fn new(target: usize, size: usize) -> Self {
    Self {
      target,
      sent: 0,
      received: 0,
      payload: Bytes::from(vec![0x7du8; size]),
    }
  }

  fn client_drive(&mut self, conn: &mut qp::Connection) {
    while self.sent < self.target {
      if conn.datagrams().send_buffer_space() < self.payload.len() {
        break;
      }
      match conn.datagrams().send(self.payload.clone(), false) {
        Ok(()) => self.sent += 1,
        Err(qp::SendDatagramError::Disabled | qp::SendDatagramError::TooLarge) => {
          panic!("datagrams unexpectedly rejected");
        }
        Err(_) => break,
      }
    }
  }

  fn server_drain(&mut self, conn: &mut qp::Connection) {
    while let Some(d) = conn.datagrams().recv() {
      assert_eq!(d.len(), self.payload.len());
      self.received += 1;
    }
  }
}

enum App {
  Handshake {
    client_connected: bool,
    server_connected: bool,
    post_server_rx: usize,
  },
  Bulk(BulkApp),
  Exchanges(ExchangesApp),
  Streams1000(Streams1000App),
  Datagrams(DatagramsApp),
}

impl App {
  fn new(row: Row) -> Self {
    match row {
      Row::Handshake | Row::HandshakeRustls => Self::Handshake {
        client_connected: false,
        server_connected: false,
        post_server_rx: 0,
      },
      Row::Bulk
      | Row::BulkBatched
      | Row::BulkLossy
      | Row::BulkReordered
      | Row::BulkRustls => Self::Bulk(BulkApp::new(16 * 1024 * 1024, 64 * 1024)),
      Row::BulkSmallWrites => Self::Bulk(BulkApp::new(16 * 1024 * 1024, 512)),
      Row::Exchanges => Self::Exchanges(ExchangesApp::new(10_000, 100)),
      Row::Streams1000 => Self::Streams1000(Streams1000App::new(1_000, 16 * 1024)),
      Row::Datagrams | Row::DatagramsBatched => Self::Datagrams(DatagramsApp::new(100_000, 1_200)),
      Row::Idle1000 => unreachable!("idle_1000 uses its own runner"),
    }
  }

  fn is_done(&self) -> bool {
    match self {
      Self::Handshake {
        client_connected,
        server_connected,
        post_server_rx,
      } => *client_connected && *server_connected && *post_server_rx >= 1,
      Self::Bulk(b) => b.server_done && b.received == b.total,
      Self::Exchanges(e) => e.completed == e.target,
      Self::Streams1000(s) => s.server_completed == s.total_streams,
      Self::Datagrams(d) => d.received == d.target,
    }
  }
}

#[inline(never)]
fn client_drive_step(conn: &mut qp::Connection, app: &mut App) {
  counting::in_bucket(Bucket::Client, || match app {
    App::Bulk(b) => b.client_drive(conn),
    App::Exchanges(e) => e.client_drive(conn),
    App::Streams1000(s) => s.client_drive(conn),
    App::Datagrams(d) => d.client_drive(conn),
    App::Handshake { .. } => {}
  });
}

#[inline(never)]
fn client_send_step(
  conn: &mut qp::Connection,
  now: Instant,
  max_datagrams: usize,
  tx_buf: &mut Vec<u8>,
) -> Option<qp::Transmit> {
  counting::in_bucket(Bucket::Client, || {
    tx_buf.clear();
    conn.poll_transmit(now, max_datagrams, tx_buf)
  })
}

#[inline]
fn handle_client_datagram(
  ep: &mut qp::Endpoint,
  ch: qp::ConnectionHandle,
  conn: &mut qp::Connection,
  now: Instant,
  from: SocketAddr,
  ecn_cp: Option<qp::EcnCodepoint>,
  chunk: BytesMut,
  resp_buf: &mut Vec<u8>,
  out: &mut Option<qp::Transmit>,
) {
  if out.is_none() {
    resp_buf.clear();
  }
  match ep.handle(now, from, None, ecn_cp, chunk, resp_buf) {
    Some(qp::DatagramEvent::ConnectionEvent(h, ev)) => {
      debug_assert_eq!(h, ch);
      conn.handle_event(ev);
    }
    Some(qp::DatagramEvent::Response(tx)) => {
      *out = Some(tx);
    }
    Some(qp::DatagramEvent::NewConnection(_)) | None => {}
  }
}

#[inline(never)]
fn client_recv_step(
  ep: &mut qp::Endpoint,
  ch: qp::ConnectionHandle,
  conn: &mut qp::Connection,
  app: &mut App,
  now: Instant,
  from: SocketAddr,
  ecn: u8,
  stride: Option<usize>,
  raw: &[u8],
  resp_buf: &mut Vec<u8>,
  client_connected: &mut bool,
  server_connected: bool,
  client_needs_drive: &mut bool,
) -> Option<qp::Transmit> {
  counting::in_bucket(Bucket::Client, || {
    let mut data = BytesMut::from(raw);
    let ecn_cp = bits_to_ecn(ecn);
    let mut out = None;
    match stride {
      Some(seg) if seg > 0 && seg < data.len() => {
        while !data.is_empty() {
          let take = seg.min(data.len());
          let chunk = data.split_to(take);
          handle_client_datagram(ep, ch, conn, now, from, ecn_cp, chunk, resp_buf, &mut out);
        }
      }
      _ => handle_client_datagram(ep, ch, conn, now, from, ecn_cp, data, resp_buf, &mut out),
    }
    while let Some(ev) = conn.poll_endpoint_events() {
      if let Some(cev) = ep.handle_event(ch, ev) {
        conn.handle_event(cev);
      }
    }
    while let Some(ev) = conn.poll() {
      match ev {
        qp::Event::Connected => {
          *client_connected = true;
          if let App::Handshake {
            client_connected: cc,
            ..
          } = app
          {
            *cc = true;
          }
        }
        qp::Event::ConnectionLost { reason } => panic!("client connection lost: {reason:?}"),
        qp::Event::Stream(qp::StreamEvent::Writable { .. } | qp::StreamEvent::Available { .. }) => {
          *client_needs_drive = true;
        }
        other => {
          if let App::Exchanges(e) = app
            && e.client_on_event(conn, other)
          {
            *client_needs_drive = true;
          }
        }
      }
    }
    if server_connected
      && let App::Handshake { post_server_rx, .. } = app
    {
      *post_server_rx += 1;
    }
    out
  })
}

#[inline(never)]
fn server_drive_step(conn: &mut qp::Connection, app: &mut App) {
  counting::in_bucket(Bucket::Server, || {
    if let App::Exchanges(e) = app {
      e.server_drive(conn);
    }
  });
}

#[inline(never)]
fn server_send_step(
  conn: &mut qp::Connection,
  now: Instant,
  max_datagrams: usize,
  tx_buf: &mut Vec<u8>,
) -> Option<qp::Transmit> {
  counting::in_bucket(Bucket::Server, || {
    tx_buf.clear();
    conn.poll_transmit(now, max_datagrams, tx_buf)
  })
}

#[inline]
fn handle_server_datagram(
  ep: &mut qp::Endpoint,
  server_slot: &mut Option<(qp::ConnectionHandle, qp::Connection)>,
  now: Instant,
  from: SocketAddr,
  ecn_cp: Option<qp::EcnCodepoint>,
  chunk: BytesMut,
  resp_buf: &mut Vec<u8>,
  out: &mut Option<qp::Transmit>,
) {
  if out.is_none() {
    resp_buf.clear();
  }
  match ep.handle(now, from, None, ecn_cp, chunk, resp_buf) {
    Some(qp::DatagramEvent::NewConnection(inc)) => {
      let (h, c) = ep.accept(inc, now, resp_buf, None).expect("server accept");
      *server_slot = Some((h, c));
    }
    Some(qp::DatagramEvent::ConnectionEvent(h, ev)) => {
      if let Some((sh, sc)) = server_slot.as_mut() {
        debug_assert_eq!(h, *sh);
        sc.handle_event(ev);
      }
    }
    Some(qp::DatagramEvent::Response(tx)) => {
      *out = Some(tx);
    }
    None => {}
  }
}

#[inline(never)]
fn server_recv_step(
  ep: &mut qp::Endpoint,
  server_slot: &mut Option<(qp::ConnectionHandle, qp::Connection)>,
  app: &mut App,
  now: Instant,
  from: SocketAddr,
  ecn: u8,
  stride: Option<usize>,
  raw: &[u8],
  resp_buf: &mut Vec<u8>,
  server_connected: &mut bool,
  server_needs_drive: &mut bool,
) -> Option<qp::Transmit> {
  counting::in_bucket(Bucket::Server, || {
    let mut data = BytesMut::from(raw);
    let ecn_cp = bits_to_ecn(ecn);
    let mut out = None;
    match stride {
      Some(seg) if seg > 0 && seg < data.len() => {
        while !data.is_empty() {
          let take = seg.min(data.len());
          let chunk = data.split_to(take);
          handle_server_datagram(
            ep,
            server_slot,
            now,
            from,
            ecn_cp,
            chunk,
            resp_buf,
            &mut out,
          );
        }
      }
      _ => handle_server_datagram(
        ep,
        server_slot,
        now,
        from,
        ecn_cp,
        data,
        resp_buf,
        &mut out,
      ),
    }
    if let Some((sh, sc)) = server_slot.as_mut() {
      while let Some(ev) = sc.poll_endpoint_events() {
        if let Some(cev) = ep.handle_event(*sh, ev) {
          sc.handle_event(cev);
        }
      }
      while let Some(ev) = sc.poll() {
        match ev {
          qp::Event::Connected => {
            *server_connected = true;
            if let App::Handshake {
              server_connected: sc_flag,
              ..
            } = app
            {
              *sc_flag = true;
            }
          }
          qp::Event::ConnectionLost { reason } => panic!("server connection lost: {reason:?}"),
          qp::Event::DatagramReceived => {
            if let App::Datagrams(d) = app {
              d.server_drain(sc);
            }
          }
          qp::Event::Stream(
            qp::StreamEvent::Writable { .. } | qp::StreamEvent::Available { .. },
          ) => {
            *server_needs_drive = true;
          }
          other => match app {
            App::Bulk(b) => b.server_on_event(sc, other),
            App::Exchanges(e) => {
              if e.server_on_event(sc, other) {
                *server_needs_drive = true;
              }
            }
            App::Streams1000(s) => s.server_on_event(sc, other),
            App::Datagrams(_) | App::Handshake { .. } => {}
          },
        }
      }
    }
    out
  })
}

fn run_idle_1000(engine: &'static str) -> Metrics {
  const N: usize = 1_000;
  counting::reset();
  let wall_start = Instant::now();
  let base = wall_start;
  let (c_ep_cfg, s_ep_cfg, client_cfg, server_cfg) = build_configs(Row::Idle1000, 0x1d1e_0001);
  let mut line = Line::new(0x1d1e_0001);
  line.set_plan(build_plan(Row::Idle1000));

  let server_addr: SocketAddr = "192.0.2.2:443".parse().unwrap();
  let mut c_ep = counting::in_bucket(Bucket::Client, || new_endpoint(c_ep_cfg, None, false, [0x11; 32]));
  let mut s_ep = counting::in_bucket(Bucket::Server, || {
    new_endpoint(s_ep_cfg, Some(server_cfg), false, [0x22; 32])
  });

  let mut clients: Vec<(SocketAddr, qp::ConnectionHandle, qp::Connection)> = Vec::with_capacity(N);
  let mut servers: HashMap<qp::ConnectionHandle, qp::Connection> = HashMap::with_capacity(N);
  let mut tx_buf = Vec::with_capacity(2_048);
  let mut resp_buf = Vec::with_capacity(2_048);
  let mut c_tx = 0u64;
  let mut c_rx = 0u64;
  let mut s_tx = 0u64;
  let mut s_rx = 0u64;

  // Handshake each of the 1,000 connections cleanly and keep them all alive.
  for idx in 0..N {
    let client_addr: SocketAddr = format!("192.0.2.1:{}", 10_000 + idx).parse().unwrap();
    let now = base + line.now();
    let (ch, mut c_conn) = counting::in_bucket(Bucket::Client, || {
      c_ep
        .connect(now, client_cfg.clone(), server_addr, "localhost")
        .expect("idle connect")
    });
    let mut s_handle: Option<qp::ConnectionHandle> = None;
    let mut c_done = false;
    let mut s_done = false;

    for _ in 0..200 {
      let now = base + line.now();
      while let Some(tx) = counting::in_bucket(Bucket::Client, || {
        tx_buf.clear();
        c_conn.poll_transmit(now, 1, &mut tx_buf)
      }) {
        c_tx += 1;
        line.send(
          client_addr,
          tx.destination,
          ecn_to_bits(tx.ecn),
          tx.segment_size,
          &tx_buf[..tx.size],
        );
      }
      if let Some(sh) = s_handle
        && let Some(sc) = servers.get_mut(&sh)
      {
        while let Some(tx) = counting::in_bucket(Bucket::Server, || {
          tx_buf.clear();
          sc.poll_transmit(now, 1, &mut tx_buf)
        }) {
          s_tx += 1;
          line.send(
            server_addr,
            tx.destination,
            ecn_to_bits(tx.ecn),
            tx.segment_size,
            &tx_buf[..tx.size],
          );
        }
      }
      if c_done && s_done && line.next().is_none() {
        break;
      }
      let next_t = line.next().unwrap_or_else(|| line.now() + Duration::from_millis(10));
      let arrivals = line.advance(next_t);
      let now = base + line.now();
      for arr in arrivals {
        if arr.to() == server_addr {
          s_rx += 1;
          counting::in_bucket(Bucket::Server, || {
            let data = BytesMut::from(arr.data());
            resp_buf.clear();
            match s_ep.handle(now, arr.from(), None, bits_to_ecn(arr.ecn()), data, &mut resp_buf) {
              Some(qp::DatagramEvent::NewConnection(inc)) => {
                let (h, c) = s_ep.accept(inc, now, &mut resp_buf, None).expect("accept");
                s_handle = Some(h);
                servers.insert(h, c);
              }
              Some(qp::DatagramEvent::ConnectionEvent(h, ev)) => {
                if let Some(sc) = servers.get_mut(&h) {
                  sc.handle_event(ev);
                }
              }
              _ => {}
            }
            if let Some(sh) = s_handle
              && let Some(sc) = servers.get_mut(&sh)
            {
              while let Some(ev) = sc.poll_endpoint_events() {
                if let Some(cev) = s_ep.handle_event(sh, ev) {
                  sc.handle_event(cev);
                }
              }
              while let Some(ev) = sc.poll() {
                if matches!(ev, qp::Event::Connected) {
                  s_done = true;
                }
              }
            }
          });
        } else {
          c_rx += 1;
          counting::in_bucket(Bucket::Client, || {
            let data = BytesMut::from(arr.data());
            resp_buf.clear();
            if let Some(qp::DatagramEvent::ConnectionEvent(_, ev)) =
              c_ep.handle(now, arr.from(), None, bits_to_ecn(arr.ecn()), data, &mut resp_buf)
            {
              c_conn.handle_event(ev);
            }
            while let Some(ev) = c_conn.poll_endpoint_events() {
              if let Some(cev) = c_ep.handle_event(ch, ev) {
                c_conn.handle_event(cev);
              }
            }
            while let Some(ev) = c_conn.poll() {
              if matches!(ev, qp::Event::Connected) {
                c_done = true;
              }
            }
          });
        }
      }
    }
    assert!(c_done && s_done, "idle connection {idx} failed handshake");
    clients.push((client_addr, ch, c_conn));
  }

  let c_snap = counting::snapshot(Bucket::Client);
  let s_snap = counting::snapshot(Bucket::Server);
  let conn_size = std::mem::size_of::<qp::Connection>();
  let c_live = c_snap.live.saturating_add(N.saturating_mul(conn_size));
  let s_live = s_snap.live.saturating_add(N.saturating_mul(conn_size));
  let per_conn = (c_live + s_live) / (2 * N);
  let rep = line.report();
  let sim_time_ns = line.now().as_nanos() as u64;
  let wall_time_ns = wall_start.elapsed().as_nanos() as u64;

  // Keep both alive until snapshots are taken.
  std::hint::black_box((clients.len(), servers.len()));
  drop(clients);
  drop(servers);

  Metrics {
    family: "conn",
    engine,
    row: "idle_1000",
    client_tx_datagrams: c_tx,
    client_rx_datagrams: c_rx,
    server_tx_datagrams: s_tx,
    server_rx_datagrams: s_rx,
    line_sent: rep.sent(),
    line_lost: rep.lost(),
    line_delivered: rep.delivered(),
    client_allocs_post_hs: 0,
    client_bytes_post_hs: 0,
    client_peak_bytes: c_live / N,
    server_allocs_post_hs: 0,
    server_bytes_post_hs: 0,
    server_peak_bytes: s_live / N,
    idle_per_conn_bytes: Some(per_conn),
    sim_time_ns,
    wall_time_ns,
    ops: N as u64,
    fingerprint: rep.fingerprint(),
  }
}

pub fn run(engine: &'static str, row: Row) -> Metrics {
  if row == Row::Idle1000 {
    return run_idle_1000(engine);
  }
  counting::reset();
  let wall_start = Instant::now();
  let base = wall_start;
  let seed = 0x501d_0001u64 ^ (row as u64);
  let (c_ep_cfg, s_ep_cfg, client_cfg, server_cfg) = build_configs(row, seed);
  let mut line = Line::new(seed);
  line.set_plan(build_plan(row));

  let client_addr: SocketAddr = "192.0.2.1:10000".parse().unwrap();
  let server_addr: SocketAddr = "192.0.2.2:443".parse().unwrap();

  let mut c_ep = counting::in_bucket(Bucket::Client, || {
    new_endpoint(c_ep_cfg, None, false, [0x11; 32])
  });
  let mut s_ep = counting::in_bucket(Bucket::Server, || {
    new_endpoint(s_ep_cfg, Some(server_cfg), false, [0x22; 32])
  });

  let (c_handle, mut c_conn) = counting::in_bucket(Bucket::Client, || {
    c_ep
      .connect(base, client_cfg, server_addr, "localhost")
      .expect("client connect")
  });
  let mut server_slot: Option<(qp::ConnectionHandle, qp::Connection)> = None;
  let mut app = App::new(row);
  let mut client_connected = false;
  let mut server_connected = false;
  let mut post_hs_armed = false;
  let mut client_needs_drive = false;
  let mut server_needs_drive = false;

  let max_datagrams = if row.is_batched() {
    BATCH_MAX_DATAGRAMS
  } else {
    1
  };
  let tx_cap = if row.is_batched() {
    BATCH_MAX_DATAGRAMS * 1_500
  } else {
    2_048
  };
  let mut c_tx_buf = Vec::with_capacity(tx_cap);
  let mut s_tx_buf = Vec::with_capacity(tx_cap);
  let mut resp_buf = Vec::with_capacity(2_048);

  let mut c_tx = 0u64;
  let mut c_rx = 0u64;
  let mut s_tx = 0u64;
  let mut s_rx = 0u64;

  let max_sim = Duration::from_secs(600);
  while !app.is_done() && line.now() < max_sim {
    let now = base + line.now();

    // Drive client sends: feed application once in front of the transmit loop,
    // then poll_transmit alone inside the loop.
    let app_ready = client_connected && server_connected;
    if app_ready && !post_hs_armed {
      counting::arm_post_handshake();
      post_hs_armed = true;
      client_needs_drive = true;
    }
    loop {
      if app_ready && client_needs_drive {
        client_needs_drive = false;
        client_drive_step(&mut c_conn, &mut app);
      }
      let mut sent_any = false;
      while let Some(tx) = client_send_step(&mut c_conn, now, max_datagrams, &mut c_tx_buf) {
        sent_any = true;
        c_tx += tx_datagram_count(&tx);
        line.send(
          client_addr,
          tx.destination,
          ecn_to_bits(tx.ecn),
          tx.segment_size,
          &c_tx_buf[..tx.size],
        );
      }
      if app_ready
        && sent_any
        && let App::Datagrams(d) = &app
        && d.sent < d.target
      {
        client_needs_drive = true;
        if c_conn.datagrams().send_buffer_space() >= 3 * 1024 * 1024 {
          continue;
        }
      }
      break;
    }

    // Drive server sends.
    if let Some((_, sc)) = server_slot.as_mut() {
      if server_needs_drive {
        server_needs_drive = false;
        server_drive_step(sc, &mut app);
      }
      while let Some(tx) = server_send_step(sc, now, max_datagrams, &mut s_tx_buf) {
        s_tx += tx_datagram_count(&tx);
        line.send(
          server_addr,
          tx.destination,
          ecn_to_bits(tx.ecn),
          tx.segment_size,
          &s_tx_buf[..tx.size],
        );
      }
    }

    if app.is_done() {
      break;
    }

    // Compute next event time across line arrivals and both connection timers.
    let mut next_at = line.next();
    let c_to = counting::in_bucket(Bucket::Client, || c_conn.poll_timeout())
      .map(|t| t.saturating_duration_since(base));
    let s_to = server_slot
      .as_mut()
      .and_then(|(_, sc)| counting::in_bucket(Bucket::Server, || sc.poll_timeout()))
      .map(|t| t.saturating_duration_since(base));

    for cand in [c_to, s_to].into_iter().flatten() {
      next_at = Some(match next_at {
        Some(cur) => cur.min(cand),
        None => cand,
      });
    }
    let Some(target) = next_at else {
      break;
    };
    let target = target.max(line.now());
    let arrivals = line.advance(target);
    let now = base + line.now();

    // Deliver timeouts if due.
    if c_to.is_some_and(|t| t <= line.now()) {
      counting::in_bucket(Bucket::Client, || c_conn.handle_timeout(now));
    }
    if s_to.is_some_and(|t| t <= line.now())
      && let Some((_, sc)) = server_slot.as_mut()
    {
      counting::in_bucket(Bucket::Server, || sc.handle_timeout(now));
    }

    // Deliver arrivals.
    for arr in arrivals {
      let rx_count = rx_datagram_count(arr.data().len(), arr.stride());
      if arr.to() == server_addr {
        s_rx += rx_count;
        if let Some(tx) = server_recv_step(
          &mut s_ep,
          &mut server_slot,
          &mut app,
          now,
          arr.from(),
          arr.ecn(),
          arr.stride(),
          arr.data(),
          &mut resp_buf,
          &mut server_connected,
          &mut server_needs_drive,
        ) {
          s_tx += tx_datagram_count(&tx);
          line.send(
            server_addr,
            tx.destination,
            ecn_to_bits(tx.ecn),
            tx.segment_size,
            &resp_buf[..tx.size],
          );
        }
      } else {
        c_rx += rx_count;
        if let Some(tx) = client_recv_step(
          &mut c_ep,
          c_handle,
          &mut c_conn,
          &mut app,
          now,
          arr.from(),
          arr.ecn(),
          arr.stride(),
          arr.data(),
          &mut resp_buf,
          &mut client_connected,
          server_connected,
          &mut client_needs_drive,
        ) {
          c_tx += tx_datagram_count(&tx);
          line.send(
            client_addr,
            tx.destination,
            ecn_to_bits(tx.ecn),
            tx.segment_size,
            &resp_buf[..tx.size],
          );
        }
      }
    }
  }

  assert!(
    app.is_done(),
    "workload {engine}/{} did not finish within virtual clock limit (now={:?})",
    row.name(),
    line.now()
  );

  counting::disarm_post_handshake();
  let c_snap = counting::snapshot(Bucket::Client);
  let s_snap = counting::snapshot(Bucket::Server);
  let conn_size = std::mem::size_of::<qp::Connection>();
  let rep = line.report();
  let sim_time_ns = line.now().as_nanos() as u64;
  let wall_time_ns = wall_start.elapsed().as_nanos() as u64;

  Metrics {
    family: "conn",
    engine,
    row: row.name(),
    client_tx_datagrams: c_tx,
    client_rx_datagrams: c_rx,
    server_tx_datagrams: s_tx,
    server_rx_datagrams: s_rx,
    line_sent: rep.sent(),
    line_lost: rep.lost(),
    line_delivered: rep.delivered(),
    client_allocs_post_hs: c_snap.post_hs_allocs,
    client_bytes_post_hs: c_snap.post_hs_bytes,
    client_peak_bytes: c_snap.peak.saturating_add(conn_size),
    server_allocs_post_hs: s_snap.post_hs_allocs,
    server_bytes_post_hs: s_snap.post_hs_bytes,
    server_peak_bytes: s_snap.peak.saturating_add(conn_size),
    idle_per_conn_bytes: None,
    sim_time_ns,
    wall_time_ns,
    ops: 1,
    fingerprint: rep.fingerprint(),
  }
}
