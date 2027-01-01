//! Endpoint seam, bad-line definitions, workload drivers, and table printer
//! for simulated-network QUIC baselines over `line/`.
//!
//! Nothing in this module mentions or depends on a specific QUIC stack: every
//! workload drives two arbitrary [`BulkEnd`] endpoints over [`line::Line`].

use std::{
  collections::{BTreeMap, VecDeque},
  net::{IpAddr, Ipv4Addr, SocketAddr},
  time::Duration,
};

use line::{Line, Plan, Reorder, Report};

/// Fixed client address on the simulated line.
pub const CLIENT_ADDR: SocketAddr =
  SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 10_000);
/// Fixed server address on the simulated line.
pub const SERVER_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 443);

/// Transfer sizes (binary MiB / KiB, matching the harness convention).
pub const WIRE_BULK_BYTES: usize = 30 * 1024 * 1024;
pub const STD_BULK_BYTES: usize = 3 * 1024 * 1024;
pub const MANY_STREAMS: usize = 100;
pub const MANY_STREAM_BYTES: usize = 10 * 1024;
pub const BESIDE_DGRAM_LEN: usize = 1_000;
pub const BESIDE_DGRAM_INTERVAL: Duration = Duration::from_millis(10);

const REQ_BYTES: &[u8] = b"GET\n";
const WRITE_CHUNK: usize = 64 * 1024;
const READ_CHUNK: usize = 64 * 1024;
const MAX_SIM_TIME: Duration = Duration::from_secs(300);
const MAX_STEPS: usize = 20_000_000;

/// Configuration shared by both endpoints in a bad-line run.
#[derive(Clone, Copy, Debug)]
pub struct EndConfig {
  pub seed: u64,
  pub max_udp_payload: u16,
  pub conn_window: u64,
  pub stream_window: u64,
  pub max_bidi_streams: u32,
  pub max_uni_streams: u32,
  pub datagram_buf: usize,
  pub idle_timeout: Duration,
}

impl EndConfig {
  /// Default large-window configuration so the simulated line is the sole bottleneck.
  pub const fn new(seed: u64) -> Self {
    Self {
      seed,
      max_udp_payload: 1_452,
      conn_window: 16 * 1024 * 1024,
      stream_window: 8 * 1024 * 1024,
      max_bidi_streams: 256,
      max_uni_streams: 256,
      datagram_buf: 4 * 1024 * 1024,
      idle_timeout: Duration::from_secs(300),
    }
  }
}

/// One outbound datagram emitted by a [`BulkEnd`].
pub struct OutDatagram {
  pub to: SocketAddr,
  pub ecn: u8,
  pub segment: Option<usize>,
  pub data: Vec<u8>,
}

/// Cumulative per-endpoint counters reported at the end of a run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EndStats {
  pub tx_datagrams: u64,
  pub tx_bytes: u64,
  pub lost_packets: u64,
}

/// Stream direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamDir {
  Bi,
  Uni,
}

/// Result of one non-blocking stream read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadOutcome {
  pub bytes: usize,
  pub finished: bool,
}

/// Minimal seam implemented by each QUIC stack under test.
pub trait BulkEnd {
  /// Delivers one arriving datagram at virtual time `now`.
  fn on_datagram(&mut self, now: Duration, from: SocketAddr, ecn: u8, data: &[u8]);

  /// Pulls the next outbound datagram ready at virtual time `now`.
  fn poll_transmit(&mut self, now: Duration, scratch: &mut Vec<u8>) -> Option<OutDatagram>;

  /// Returns the earliest virtual time at which [`BulkEnd::on_timeout`] must be called.
  fn deadline(&mut self) -> Option<Duration>;

  /// Advances timers to virtual time `now`.
  fn on_timeout(&mut self, now: Duration);

  /// Returns `true` once the handshake has completed on this side.
  fn is_connected(&self) -> bool;

  /// Returns an error description if the connection failed unexpectedly.
  fn failed(&self) -> Option<&str>;

  /// Opens a new locally initiated stream in `dir`, returning its numeric ID.
  fn open_stream(&mut self, dir: StreamDir) -> Option<u64>;

  /// Accepts the next peer-initiated stream in `dir`, returning its numeric ID.
  fn accept_stream(&mut self, dir: StreamDir) -> Option<u64>;

  /// Writes up to `data.len()` octets to `stream`, returning octets accepted.
  fn write_stream(&mut self, stream: u64, data: &[u8]) -> usize;

  /// Marks the send half of `stream` finished (FIN).
  fn finish_stream(&mut self, stream: u64);

  /// Reads contiguous octets from `stream` into `buf`.
  fn read_stream(&mut self, stream: u64, buf: &mut [u8]) -> ReadOutcome;

  /// Queues an unreliable QUIC DATAGRAM; returns `true` if accepted.
  fn send_datagram(&mut self, data: &[u8]) -> bool;

  /// Pops the next received QUIC DATAGRAM, if any.
  fn recv_datagram(&mut self) -> Option<Vec<u8>>;

  /// Returns cumulative transmit and sender-perceived loss counters.
  fn stats(&self) -> EndStats;

  /// Returns the endpoint's current smoothed RTT estimate, if available.
  fn rtt(&self) -> Option<Duration>;
}

/// Specification of one simulated network line.
#[derive(Clone, Copy, Debug)]
pub struct BadLine {
  pub name: &'static str,
  pub mbps: u64,
  pub rate_bps: u64,
  pub rtt_ms: u64,
  pub one_way_min: Duration,
  pub one_way_max: Duration,
  pub buffer_bytes: usize,
  pub loss_per_mille: u16,
  pub lost_rows: Option<(u16, u8)>,
  pub reorder: Option<(u64, usize)>,
  pub seeds: usize,
}

impl BadLine {
  /// Builds the [`line::Plan`] for this network profile.
  pub fn plan(&self) -> Plan {
    let mut p = Plan::new()
      .with_delay(self.one_way_min..self.one_way_max)
      .with_mtu(1_452)
      .with_rate(self.rate_bps, self.buffer_bytes);
    if self.loss_per_mille > 0 {
      p = p.with_loss(self.loss_per_mille);
    }
    if let Some((pm, len)) = self.lost_rows {
      p = p.with_lost_rows(pm, len);
    }
    if let Some((every, later)) = self.reorder {
      p = p.with_reorder(Some(Reorder::new(every, later)));
    }
    p
  }

  /// Nominal round-trip propagation time.
  pub const fn rtt(&self) -> Duration {
    Duration::from_millis(self.rtt_ms)
  }

  /// `true` when the line has no random or burst loss configured.
  pub const fn is_lossless(&self) -> bool {
    self.loss_per_mille == 0 && self.lost_rows.is_none()
  }

  /// `true` when the line has fixed propagation delay and no reordering.
  pub const fn is_constant_in_order(&self) -> bool {
    self.one_way_min.as_nanos() == self.one_way_max.as_nanos() && self.reorder.is_none()
  }

  /// Total bulk payload octets for `down`, `up`, and `beside`.
  pub const fn bulk_bytes(&self) -> usize {
    if self.mbps == 1_000 {
      WIRE_BULK_BYTES
    } else {
      STD_BULK_BYTES
    }
  }
}

/// The ten bad lines.
pub const ALL_LINES: &[BadLine] = &[
  BadLine {
    name: "wire",
    mbps: 1_000,
    rate_bps: 125_000_000,
    rtt_ms: 1,
    one_way_min: Duration::from_micros(500),
    one_way_max: Duration::from_micros(500),
    buffer_bytes: 125_000, // 1 BDP
    loss_per_mille: 0,
    lost_rows: None,
    reorder: None,
    seeds: 1,
  },
  BadLine {
    name: "home",
    mbps: 100,
    rate_bps: 12_500_000,
    rtt_ms: 20,
    one_way_min: Duration::from_millis(10),
    one_way_max: Duration::from_millis(10),
    buffer_bytes: 250_000, // 1 BDP
    loss_per_mille: 0,
    lost_rows: None,
    reorder: None,
    seeds: 1,
  },
  BadLine {
    name: "shallow",
    mbps: 100,
    rate_bps: 12_500_000,
    rtt_ms: 40,
    one_way_min: Duration::from_millis(20),
    one_way_max: Duration::from_millis(20),
    buffer_bytes: 50_000, // 0.1 BDP
    loss_per_mille: 0,
    lost_rows: None,
    reorder: None,
    seeds: 1,
  },
  BadLine {
    name: "deep",
    mbps: 20,
    rate_bps: 2_500_000,
    rtt_ms: 40,
    one_way_min: Duration::from_millis(20),
    one_way_max: Duration::from_millis(20),
    buffer_bytes: 800_000, // 8 BDP
    loss_per_mille: 0,
    lost_rows: None,
    reorder: None,
    seeds: 1,
  },
  BadLine {
    name: "mobile",
    mbps: 20,
    rate_bps: 2_500_000,
    rtt_ms: 60,
    one_way_min: Duration::from_millis(25),
    one_way_max: Duration::from_millis(35),
    buffer_bytes: 600_000, // 4 BDP
    loss_per_mille: 5,     // 0.5%
    lost_rows: None,
    reorder: None,
    seeds: 20,
  },
  BadLine {
    name: "far",
    mbps: 50,
    rate_bps: 6_250_000,
    rtt_ms: 200,
    one_way_min: Duration::from_millis(100),
    one_way_max: Duration::from_millis(100),
    buffer_bytes: 1_250_000, // 1 BDP
    loss_per_mille: 1,       // 0.1%
    lost_rows: None,
    reorder: None,
    seeds: 20,
  },
  BadLine {
    name: "lossy",
    mbps: 20,
    rate_bps: 2_500_000,
    rtt_ms: 50,
    one_way_min: Duration::from_millis(25),
    one_way_max: Duration::from_millis(25),
    buffer_bytes: 125_000, // 1 BDP
    loss_per_mille: 20,    // 2%
    lost_rows: None,
    reorder: None,
    seeds: 20,
  },
  BadLine {
    name: "rows",
    mbps: 20,
    rate_bps: 2_500_000,
    rtt_ms: 50,
    one_way_min: Duration::from_millis(25),
    one_way_max: Duration::from_millis(25),
    buffer_bytes: 125_000, // 1 BDP
    loss_per_mille: 0,
    lost_rows: Some((2, 8)), // rows of 8, 2 in 1,000
    reorder: None,
    seeds: 20,
  },
  BadLine {
    name: "mixed",
    mbps: 50,
    rate_bps: 6_250_000,
    rtt_ms: 30,
    one_way_min: Duration::from_millis(15),
    one_way_max: Duration::from_millis(15),
    buffer_bytes: 187_500, // 1 BDP
    loss_per_mille: 0,
    lost_rows: None,
    reorder: Some((20, 5)), // every 20th comes 5 later
    seeds: 1,
  },
  BadLine {
    name: "space",
    mbps: 25,
    rate_bps: 3_125_000,
    rtt_ms: 600,
    one_way_min: Duration::from_millis(300),
    one_way_max: Duration::from_millis(300),
    buffer_bytes: 937_500, // 0.5 BDP
    loss_per_mille: 5,     // 0.5%
    lost_rows: None,
    reorder: None,
    seeds: 20,
  },
];

/// The four transfer workloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Load {
  Down,
  Up,
  Many,
  Beside,
}

impl Load {
  pub const fn name(self) -> &'static str {
    match self {
      Self::Down => "down",
      Self::Up => "up",
      Self::Many => "many",
      Self::Beside => "beside",
    }
  }
}

pub const ALL_LOADS: &[Load] = &[Load::Down, Load::Up, Load::Many, Load::Beside];

/// Exact measured outcome of one simulated run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunResult {
  pub elapsed: Duration,
  pub many_p50: Option<Duration>,
  pub many_max: Option<Duration>,
  pub dgrams_sent: u64,
  pub dgrams_received: u64,
  pub dgrams_lost: u64,
  pub dgram_lat_p50: Option<Duration>,
  pub dgram_lat_p99: Option<Duration>,
  pub client_stats: EndStats,
  pub server_stats: EndStats,
  pub line_sent: u64,
  pub line_lost: u64,
  pub line_queue_dropped: u64,
  pub line_delivered: u64,
  pub client_rtt: Option<Duration>,
  pub server_rtt: Option<Duration>,
  pub max_window_wire_bytes: u64,
}

/// Sliding 100 ms arrival-cap checker enforcing that on a lossless line the
/// wire octets arriving in any 100 ms window never exceed what rate and buffer
/// allow.
struct WindowCapChecker {
  c2s: VecDeque<(Duration, u64)>,
  c2s_bytes: u64,
  s2c: VecDeque<(Duration, u64)>,
  s2c_bytes: u64,
  max_seen: u64,
  lossless: bool,
  constant_in_order: bool,
  rate_and_buf_cap: u64,
  tight_rate_cap: u64,
}

impl WindowCapChecker {
  fn new(spec: &BadLine) -> Self {
    let hundred_ms_rate = spec.rate_bps / 10;
    Self {
      c2s: VecDeque::new(),
      c2s_bytes: 0,
      s2c: VecDeque::new(),
      s2c_bytes: 0,
      max_seen: 0,
      lossless: spec.is_lossless(),
      constant_in_order: spec.is_constant_in_order(),
      rate_and_buf_cap: hundred_ms_rate.saturating_add(spec.buffer_bytes as u64),
      // On a constant-delay in-order serializer, wire octets finishing inside
      // any (t - 100ms, t] window can exceed rate * 0.1 by at most one packet
      // already in flight at the window boundary (+ small rounding margin).
      tight_rate_cap: hundred_ms_rate.saturating_add(2 * 1_480),
    }
  }

  fn record(&mut self, to: SocketAddr, at: Duration, payload_len: usize, line_name: &str) {
    let wire_len = (payload_len as u64).saturating_add(28);
    let (q, sum) = if to == SERVER_ADDR {
      (&mut self.c2s, &mut self.c2s_bytes)
    } else {
      (&mut self.s2c, &mut self.s2c_bytes)
    };
    while let Some(&(t, len)) = q.front() {
      if at.saturating_sub(t) >= Duration::from_millis(100) {
        q.pop_front();
        *sum = sum.saturating_sub(len);
      } else {
        break;
      }
    }
    q.push_back((at, wire_len));
    *sum = sum.saturating_add(wire_len);
    if *sum > self.max_seen {
      self.max_seen = *sum;
    }
    if self.lossless {
      assert!(
        *sum <= self.rate_and_buf_cap,
        "line={line_name}: 100 ms arrival window {sum} B exceeded rate+buffer cap {} B at {at:?}",
        self.rate_and_buf_cap
      );
      if self.constant_in_order {
        assert!(
          *sum <= self.tight_rate_cap,
          "line={line_name}: 100 ms arrival window {sum} B exceeded serializer cap {} B at {at:?}",
          self.tight_rate_cap
        );
      }
    }
  }
}

struct WorkloadState {
  load: Load,
  total_bytes: usize,
  write_buf: Vec<u8>,
  read_buf: Vec<u8>,
  // Down / Beside
  down_stream: Option<u64>,
  down_req_sent: bool,
  server_down_stream: Option<u64>,
  server_req_done: bool,
  server_sent: usize,
  server_finished: bool,
  client_received: usize,
  client_finished: bool,
  // Up
  up_stream: Option<u64>,
  up_sent: usize,
  up_finished: bool,
  server_up_stream: Option<u64>,
  server_received: usize,
  server_up_finished: bool,
  // Many
  many_opened: bool,
  many_tx: Vec<(u64, usize, bool)>,
  many_rx: BTreeMap<u64, (usize, bool)>,
  many_done_times: Vec<Duration>,
  // Beside datagrams
  next_dgram_at: Option<Duration>,
  dgram_seq: u32,
  dgrams_sent: u64,
  dgram_latencies: Vec<Duration>,
  transfer_done_at: Option<Duration>,
  drain_until: Option<Duration>,
}

impl WorkloadState {
  fn new(load: Load, spec: &BadLine) -> Self {
    Self {
      load,
      total_bytes: spec.bulk_bytes(),
      write_buf: vec![0x5au8; WRITE_CHUNK],
      read_buf: vec![0u8; READ_CHUNK],
      down_stream: None,
      down_req_sent: false,
      server_down_stream: None,
      server_req_done: false,
      server_sent: 0,
      server_finished: false,
      client_received: 0,
      client_finished: false,
      up_stream: None,
      up_sent: 0,
      up_finished: false,
      server_up_stream: None,
      server_received: 0,
      server_up_finished: false,
      many_opened: false,
      many_tx: Vec::new(),
      many_rx: BTreeMap::new(),
      many_done_times: Vec::new(),
      next_dgram_at: None,
      dgram_seq: 0,
      dgrams_sent: 0,
      dgram_latencies: Vec::new(),
      transfer_done_at: None,
      drain_until: None,
    }
  }

  fn drive<C: BulkEnd, S: BulkEnd>(
    &mut self,
    now: Duration,
    spec: &BadLine,
    client: &mut C,
    server: &mut S,
  ) {
    match self.load {
      Load::Down | Load::Beside => {
        if client.is_connected() && !self.down_req_sent {
          if let Some(id) = client.open_stream(StreamDir::Bi) {
            let n = client.write_stream(id, REQ_BYTES);
            assert_eq!(
              n,
              REQ_BYTES.len(),
              "request must fit in initial stream window"
            );
            client.finish_stream(id);
            self.down_stream = Some(id);
            self.down_req_sent = true;
          }
        }
        if self.server_down_stream.is_none()
          && let Some(id) = server.accept_stream(StreamDir::Bi)
        {
          self.server_down_stream = Some(id);
        }
        if let Some(sid) = self.server_down_stream
          && !self.server_req_done
        {
          loop {
            let out = server.read_stream(sid, &mut self.read_buf);
            if out.finished {
              self.server_req_done = true;
              if self.load == Load::Beside && self.next_dgram_at.is_none() {
                self.next_dgram_at = Some(now);
              }
              break;
            }
            if out.bytes == 0 {
              break;
            }
          }
        }
        if let Some(sid) = self.server_down_stream
          && self.server_req_done
          && !self.server_finished
        {
          while self.server_sent < self.total_bytes {
            let want = (self.total_bytes - self.server_sent).min(self.write_buf.len());
            let n = server.write_stream(sid, &self.write_buf[..want]);
            if n == 0 {
              break;
            }
            self.server_sent += n;
          }
          if self.server_sent == self.total_bytes {
            server.finish_stream(sid);
            self.server_finished = true;
          }
        }
        if let Some(cid) = self.down_stream
          && !self.client_finished
        {
          loop {
            let out = client.read_stream(cid, &mut self.read_buf);
            self.client_received += out.bytes;
            if out.finished {
              self.client_finished = true;
              assert_eq!(
                self.client_received, self.total_bytes,
                "down received wrong byte count"
              );
              self.transfer_done_at = Some(now);
              if self.load == Load::Beside {
                self.next_dgram_at = None;
                let drain = (spec.rtt() * 3).max(Duration::from_millis(500));
                self.drain_until = Some(now.saturating_add(drain));
              }
              break;
            }
            if out.bytes == 0 {
              break;
            }
          }
        }
        if self.load == Load::Beside {
          while let Some(due) = self.next_dgram_at {
            if due > now || self.transfer_done_at.is_some() {
              break;
            }
            let mut pkt = vec![0x3cu8; BESIDE_DGRAM_LEN];
            let send_ns = now.as_nanos() as u64;
            pkt[..8].copy_from_slice(&send_ns.to_le_bytes());
            pkt[8..12].copy_from_slice(&self.dgram_seq.to_le_bytes());
            self.dgram_seq = self.dgram_seq.wrapping_add(1);
            let _accepted = server.send_datagram(&pkt);
            self.dgrams_sent += 1;
            self.next_dgram_at = Some(due.saturating_add(BESIDE_DGRAM_INTERVAL));
          }
          while let Some(dgram) = client.recv_datagram() {
            assert_eq!(dgram.len(), BESIDE_DGRAM_LEN);
            let sent_ns = u64::from_le_bytes(dgram[..8].try_into().unwrap());
            let sent_at = Duration::from_nanos(sent_ns);
            assert!(
              now >= sent_at,
              "datagram arrived at {now:?} before it was sent at {sent_at:?}"
            );
            self.dgram_latencies.push(now - sent_at);
          }
        }
      }
      Load::Up => {
        if client.is_connected() && self.up_stream.is_none() {
          self.up_stream = client.open_stream(StreamDir::Uni);
        }
        if let Some(cid) = self.up_stream
          && !self.up_finished
        {
          while self.up_sent < self.total_bytes {
            let want = (self.total_bytes - self.up_sent).min(self.write_buf.len());
            let n = client.write_stream(cid, &self.write_buf[..want]);
            if n == 0 {
              break;
            }
            self.up_sent += n;
          }
          if self.up_sent == self.total_bytes {
            client.finish_stream(cid);
            self.up_finished = true;
          }
        }
        if self.server_up_stream.is_none()
          && let Some(id) = server.accept_stream(StreamDir::Uni)
        {
          self.server_up_stream = Some(id);
        }
        if let Some(sid) = self.server_up_stream
          && !self.server_up_finished
        {
          loop {
            let out = server.read_stream(sid, &mut self.read_buf);
            self.server_received += out.bytes;
            if out.finished {
              self.server_up_finished = true;
              assert_eq!(
                self.server_received, self.total_bytes,
                "up received wrong byte count"
              );
              self.transfer_done_at = Some(now);
              break;
            }
            if out.bytes == 0 {
              break;
            }
          }
        }
      }
      Load::Many => {
        if server.is_connected() && !self.many_opened {
          for _ in 0..MANY_STREAMS {
            let id = server
              .open_stream(StreamDir::Uni)
              .expect("open server uni stream in many");
            self.many_tx.push((id, 0, false));
          }
          self.many_opened = true;
        }
        if self.many_opened {
          // Round-robin writes so streams make balanced progress if flow control blocks.
          let mut any_progress = true;
          while any_progress {
            any_progress = false;
            for (id, sent, done) in &mut self.many_tx {
              if *done {
                continue;
              }
              if *sent < MANY_STREAM_BYTES {
                let want = MANY_STREAM_BYTES - *sent;
                let n = server.write_stream(*id, &self.write_buf[..want]);
                if n > 0 {
                  *sent += n;
                  any_progress = true;
                }
              }
              if *sent == MANY_STREAM_BYTES && !*done {
                server.finish_stream(*id);
                *done = true;
                any_progress = true;
              }
            }
          }
        }
        while let Some(id) = client.accept_stream(StreamDir::Uni) {
          self.many_rx.entry(id).or_insert((0, false));
        }
        let ids: Vec<u64> = self
          .many_rx
          .iter()
          .filter_map(|(&id, &(_, done))| (!done).then_some(id))
          .collect();
        for id in ids {
          loop {
            let out = client.read_stream(id, &mut self.read_buf);
            let entry = self.many_rx.get_mut(&id).unwrap();
            entry.0 += out.bytes;
            if out.finished {
              entry.1 = true;
              assert_eq!(entry.0, MANY_STREAM_BYTES, "many stream byte mismatch");
              self.many_done_times.push(now);
              if self.many_done_times.len() == MANY_STREAMS {
                self.transfer_done_at = Some(now);
              }
              break;
            }
            if out.bytes == 0 {
              break;
            }
          }
        }
      }
    }
  }

  fn is_stopped(&self, now: Duration) -> bool {
    match self.load {
      Load::Down | Load::Up | Load::Many => self.transfer_done_at.is_some(),
      Load::Beside => self.drain_until.is_some_and(|until| now >= until),
    }
  }

  fn next_tick(&self) -> Option<Duration> {
    match (self.next_dgram_at, self.drain_until) {
      (Some(a), Some(b)) => Some(a.min(b)),
      (Some(a), None) => Some(a),
      (None, Some(b)) => Some(b),
      (None, None) => None,
    }
  }
}

/// Runs a single `(line_spec, load, seed)` transfer over `line/` using `client`
/// and `server` strictly through [`BulkEnd`].
pub fn run_once<C: BulkEnd, S: BulkEnd>(
  spec: &BadLine,
  load: Load,
  seed: u64,
  mut client: C,
  mut server: S,
) -> RunResult {
  let mut line = Line::new(seed);
  line.set_plan(spec.plan());
  let mut cap = WindowCapChecker::new(spec);
  let mut app = WorkloadState::new(load, spec);
  let mut scratch = Vec::with_capacity(2_048);

  for step in 0..MAX_STEPS {
    let now = line.now();
    app.drive(now, spec, &mut client, &mut server);

    loop {
      let mut sent_any = false;
      while let Some(tx) = client.poll_transmit(now, &mut scratch) {
        line.send(CLIENT_ADDR, tx.to, tx.ecn, tx.segment, &tx.data);
        sent_any = true;
      }
      while let Some(tx) = server.poll_transmit(now + Duration::from_millis(5), &mut scratch) {
        line.send(SERVER_ADDR, tx.to, tx.ecn, tx.segment, &tx.data);
        sent_any = true;
      }
      if !sent_any {
        break;
      }
    }

    if let Some(err) = client.failed() {
      panic!(
        "client failed on line={} load={} seed={seed} at {now:?}: {err}",
        spec.name,
        load.name()
      );
    }
    if let Some(err) = server.failed() {
      panic!(
        "server failed on line={} load={} seed={seed} at {now:?}: {err}",
        spec.name,
        load.name()
      );
    }

    if app.is_stopped(now) {
      let elapsed = app.transfer_done_at.expect("transfer_done_at");
      let (many_p50, many_max) = if load == Load::Many {
        app.many_done_times.sort_unstable();
        let n = app.many_done_times.len();
        assert_eq!(n, MANY_STREAMS);
        let p50 = (app.many_done_times[n / 2 - 1] + app.many_done_times[n / 2]) / 2;
        (Some(p50), Some(app.many_done_times[n - 1]))
      } else {
        (None, None)
      };
      let (dgrams_received, dgrams_lost, dgram_lat_p50, dgram_lat_p99) = if load == Load::Beside {
        app.dgram_latencies.sort_unstable();
        let rx = app.dgram_latencies.len() as u64;
        let lost = app.dgrams_sent.saturating_sub(rx);
        let p50 = percentile_dur(&app.dgram_latencies, 50, 100);
        let p99 = percentile_dur(&app.dgram_latencies, 99, 100);
        (rx, lost, p50, p99)
      } else {
        (0, 0, None, None)
      };
      let report: Report = line.report();
      return RunResult {
        elapsed,
        many_p50,
        many_max,
        dgrams_sent: app.dgrams_sent,
        dgrams_received,
        dgrams_lost,
        dgram_lat_p50,
        dgram_lat_p99,
        client_stats: client.stats(),
        server_stats: server.stats(),
        line_sent: report.sent(),
        line_lost: report.lost(),
        line_queue_dropped: report.queue_dropped(),
        line_delivered: report.delivered(),
        client_rtt: client.rtt(),
        server_rtt: server.rtt(),
        max_window_wire_bytes: cap.max_seen,
      };
    }

    let c_to = client.deadline();
    let s_to = server.deadline();
    let next_line = line.next();
    let next_app = app.next_tick();

    let mut target: Option<Duration> = None;
    for cand in [next_line, c_to, s_to, next_app].into_iter().flatten() {
      target = Some(match target {
        Some(cur) => cur.min(cand),
        None => cand,
      });
    }

    let Some(t) = target else {
      panic!(
        "stalled with no pending events on line={} load={} seed={seed} at {now:?}",
        spec.name,
        load.name()
      );
    };
    assert!(
      t <= MAX_SIM_TIME,
      "exceeded max sim time {MAX_SIM_TIME:?} on line={} load={} seed={seed} at step={step}",
      spec.name,
      load.name()
    );

    let advance_to = t.max(now);
    let arrivals = line.advance(advance_to);
    let now = line.now();

    if c_to.is_some_and(|d| d <= now) {
      client.on_timeout(now);
    }
    if s_to.is_some_and(|d| d <= now) {
      server.on_timeout(now);
    }

    for arr in arrivals {
      cap.record(arr.to(), now, arr.data().len(), spec.name);
      if arr.to() == SERVER_ADDR {
        server.on_datagram(now, arr.from(), arr.ecn(), arr.data());
      } else {
        client.on_datagram(now, arr.from(), arr.ecn(), arr.data());
      }
    }
  }

  panic!(
    "exceeded step budget ({MAX_STEPS}) on line={} load={} seed={seed}",
    spec.name,
    load.name()
  );
}

fn percentile_dur(sorted: &[Duration], num: usize, den: usize) -> Option<Duration> {
  if sorted.is_empty() {
    return None;
  }
  let idx = ((sorted.len() - 1) * num)
    .div_ceil(den)
    .min(sorted.len() - 1);
  Some(sorted[idx])
}

fn median_dur(vals: &mut [Duration]) -> Duration {
  vals.sort_unstable();
  let n = vals.len();
  if n % 2 == 1 {
    vals[n / 2]
  } else {
    (vals[n / 2 - 1] + vals[n / 2]) / 2
  }
}

fn median_u64(vals: &mut [u64]) -> u64 {
  vals.sort_unstable();
  let n = vals.len();
  if n % 2 == 1 {
    vals[n / 2]
  } else {
    (vals[n / 2 - 1] + vals[n / 2]) / 2
  }
}

/// Aggregated statistics across seeds for one `(engine, line, load)` cell.
#[derive(Clone, Debug)]
pub struct CellSummary {
  pub seeds: usize,
  pub elapsed_med: Duration,
  pub elapsed_max: Duration,
  pub many_p50_med: Option<Duration>,
  pub many_p50_max: Option<Duration>,
  pub many_max_med: Option<Duration>,
  pub dgram_lat_p50_med: Option<Duration>,
  pub dgram_lat_p99_med: Option<Duration>,
  pub dgram_sent_med: u64,
  pub dgram_lost_med: u64,
  pub dgram_lost_max: u64,
  pub c_tx_dgrams_med: u64,
  pub c_tx_bytes_med: u64,
  pub s_tx_dgrams_med: u64,
  pub s_tx_bytes_med: u64,
  pub line_lost_med: u64,
  pub line_qdrop_med: u64,
  pub c_lost_med: u64,
  pub s_lost_med: u64,
}

impl CellSummary {
  /// Aggregates a non-empty slice of per-seed [`RunResult`] values.
  pub fn from_runs(runs: &[RunResult]) -> Self {
    assert!(!runs.is_empty());
    let mut elapsed: Vec<Duration> = runs.iter().map(|r| r.elapsed).collect();
    let elapsed_med = median_dur(&mut elapsed);
    let elapsed_max = *elapsed.last().unwrap();

    let (many_p50_med, many_p50_max, many_max_med) = if runs[0].many_p50.is_some() {
      let mut p50s: Vec<Duration> = runs.iter().map(|r| r.many_p50.unwrap()).collect();
      let mut maxs: Vec<Duration> = runs.iter().map(|r| r.many_max.unwrap()).collect();
      let p50_m = median_dur(&mut p50s);
      let p50_w = *p50s.last().unwrap();
      let max_m = median_dur(&mut maxs);
      (Some(p50_m), Some(p50_w), Some(max_m))
    } else {
      (None, None, None)
    };

    let dgram_lat_p50_med = {
      let mut v: Vec<Duration> = runs.iter().filter_map(|r| r.dgram_lat_p50).collect();
      (!v.is_empty()).then(|| median_dur(&mut v))
    };
    let dgram_lat_p99_med = {
      let mut v: Vec<Duration> = runs.iter().filter_map(|r| r.dgram_lat_p99).collect();
      (!v.is_empty()).then(|| median_dur(&mut v))
    };

    let mut d_sent: Vec<u64> = runs.iter().map(|r| r.dgrams_sent).collect();
    let mut d_lost: Vec<u64> = runs.iter().map(|r| r.dgrams_lost).collect();
    let dgram_sent_med = median_u64(&mut d_sent);
    let dgram_lost_med = median_u64(&mut d_lost);
    let dgram_lost_max = *d_lost.last().unwrap();

    let mut c_tx_d: Vec<u64> = runs.iter().map(|r| r.client_stats.tx_datagrams).collect();
    let mut c_tx_b: Vec<u64> = runs.iter().map(|r| r.client_stats.tx_bytes).collect();
    let mut s_tx_d: Vec<u64> = runs.iter().map(|r| r.server_stats.tx_datagrams).collect();
    let mut s_tx_b: Vec<u64> = runs.iter().map(|r| r.server_stats.tx_bytes).collect();
    let mut l_lost: Vec<u64> = runs.iter().map(|r| r.line_lost).collect();
    let mut l_qdrop: Vec<u64> = runs.iter().map(|r| r.line_queue_dropped).collect();
    let mut c_lost: Vec<u64> = runs.iter().map(|r| r.client_stats.lost_packets).collect();
    let mut s_lost: Vec<u64> = runs.iter().map(|r| r.server_stats.lost_packets).collect();

    Self {
      seeds: runs.len(),
      elapsed_med,
      elapsed_max,
      many_p50_med,
      many_p50_max,
      many_max_med,
      dgram_lat_p50_med,
      dgram_lat_p99_med,
      dgram_sent_med,
      dgram_lost_med,
      dgram_lost_max,
      c_tx_dgrams_med: median_u64(&mut c_tx_d),
      c_tx_bytes_med: median_u64(&mut c_tx_b),
      s_tx_dgrams_med: median_u64(&mut s_tx_d),
      s_tx_bytes_med: median_u64(&mut s_tx_b),
      line_lost_med: median_u64(&mut l_lost),
      line_qdrop_med: median_u64(&mut l_qdrop),
      c_lost_med: median_u64(&mut c_lost),
      s_lost_med: median_u64(&mut s_lost),
    }
  }
}

/// Runs all seeds for one `(spec, load)` using the supplied endpoint pair factory.
pub fn run_cell<C, S, F>(
  spec: &BadLine,
  load: Load,
  base_seed: u64,
  mut make_pair: F,
) -> CellSummary
where
  C: BulkEnd,
  S: BulkEnd,
  F: FnMut(EndConfig) -> (C, S),
{
  let mut runs = Vec::with_capacity(spec.seeds);
  for i in 0..spec.seeds {
    let seed = base_seed.wrapping_add(i as u64);
    let (client, server) = make_pair(EndConfig::new(seed));
    runs.push(run_once(spec, load, seed, client, server));
  }
  CellSummary::from_runs(&runs)
}

fn fmt_ms(d: Duration) -> String {
  format!("{:.2} ms", d.as_secs_f64() * 1_000.0)
}

fn fmt_med_max(med: Duration, max: Duration, seeds: usize) -> String {
  if seeds <= 1 {
    fmt_ms(med)
  } else {
    format!("{} / {}", fmt_ms(med), fmt_ms(max))
  }
}

/// Prints Markdown tables for all four loads comparing `engine_a` and `engine_b`.
pub fn print_tables(
  engine_a: &str,
  engine_b: &str,
  results: &BTreeMap<(&'static str, &'static str), (CellSummary, CellSummary)>,
) {
  for &load in ALL_LOADS {
    println!("\n### Load: `{}`\n", load.name());
    match load {
      Load::Down | Load::Up => {
        println!(
          "| Line | Seeds | {engine_a} (med / worst) | {engine_b} (med / worst) | {engine_a} tx (C / S dgrams, line lost / qdrop, sender lost C/S) | {engine_b} tx (C / S dgrams, line lost / qdrop, sender lost C/S) |"
        );
        println!("|---|---:|---:|---:|---|---|");
        for spec in ALL_LINES {
          let (a, b) = &results[&(load.name(), spec.name)];
          println!(
            "| `{}` | {} | {} | {} | {}/{} ({}/{}) lost {}/{} snd {}/{} | {}/{} ({}/{}) lost {}/{} snd {}/{} |",
            spec.name,
            spec.seeds,
            fmt_med_max(a.elapsed_med, a.elapsed_max, a.seeds),
            fmt_med_max(b.elapsed_med, b.elapsed_max, b.seeds),
            a.c_tx_dgrams_med,
            a.s_tx_dgrams_med,
            a.c_tx_bytes_med,
            a.s_tx_bytes_med,
            a.line_lost_med,
            a.line_qdrop_med,
            a.c_lost_med,
            a.s_lost_med,
            b.c_tx_dgrams_med,
            b.s_tx_dgrams_med,
            b.c_tx_bytes_med,
            b.s_tx_bytes_med,
            b.line_lost_med,
            b.line_qdrop_med,
            b.c_lost_med,
            b.s_lost_med,
          );
        }
      }
      Load::Many => {
        println!(
          "| Line | Seeds | {engine_a} total (med / worst) | {engine_a} stream p50 (med / worst) ; p100 | {engine_b} total (med / worst) | {engine_b} stream p50 (med / worst) ; p100 | {engine_a} counts | {engine_b} counts |"
        );
        println!("|---|---:|---:|---:|---:|---:|---|---|");
        for spec in ALL_LINES {
          let (a, b) = &results[&(load.name(), spec.name)];
          println!(
            "| `{}` | {} | {} | {} ; {} | {} | {} ; {} | C/S {}/{} ({}/{}) line {}/{} snd {}/{} | C/S {}/{} ({}/{}) line {}/{} snd {}/{} |",
            spec.name,
            spec.seeds,
            fmt_med_max(a.elapsed_med, a.elapsed_max, a.seeds),
            fmt_med_max(a.many_p50_med.unwrap(), a.many_p50_max.unwrap(), a.seeds),
            fmt_ms(a.many_max_med.unwrap()),
            fmt_med_max(b.elapsed_med, b.elapsed_max, b.seeds),
            fmt_med_max(b.many_p50_med.unwrap(), b.many_p50_max.unwrap(), b.seeds),
            fmt_ms(b.many_max_med.unwrap()),
            a.c_tx_dgrams_med,
            a.s_tx_dgrams_med,
            a.c_tx_bytes_med,
            a.s_tx_bytes_med,
            a.line_lost_med,
            a.line_qdrop_med,
            a.c_lost_med,
            a.s_lost_med,
            b.c_tx_dgrams_med,
            b.s_tx_dgrams_med,
            b.c_tx_bytes_med,
            b.s_tx_bytes_med,
            b.line_lost_med,
            b.line_qdrop_med,
            b.c_lost_med,
            b.s_lost_med,
          );
        }
      }
      Load::Beside => {
        println!(
          "| Line | Seeds | {engine_a} down (med / worst) | {engine_a} dgram p50 / p99 / lost med..max (of) | {engine_b} down (med / worst) | {engine_b} dgram p50 / p99 / lost med..max (of) | {engine_a} counts | {engine_b} counts |"
        );
        println!("|---|---:|---:|---:|---:|---:|---|---|");
        for spec in ALL_LINES {
          let (a, b) = &results[&(load.name(), spec.name)];
          let a_p50 = a.dgram_lat_p50_med.map_or_else(|| "-".to_owned(), fmt_ms);
          let a_p99 = a.dgram_lat_p99_med.map_or_else(|| "-".to_owned(), fmt_ms);
          let b_p50 = b.dgram_lat_p50_med.map_or_else(|| "-".to_owned(), fmt_ms);
          let b_p99 = b.dgram_lat_p99_med.map_or_else(|| "-".to_owned(), fmt_ms);
          let a_lost = if a.seeds <= 1 {
            format!("{}", a.dgram_lost_med)
          } else {
            format!("{}..{}", a.dgram_lost_med, a.dgram_lost_max)
          };
          let b_lost = if b.seeds <= 1 {
            format!("{}", b.dgram_lost_med)
          } else {
            format!("{}..{}", b.dgram_lost_med, b.dgram_lost_max)
          };
          println!(
            "| `{}` | {} | {} | {} / {} / {} ({}) | {} | {} / {} / {} ({}) | C/S {}/{} ({}/{}) line {}/{} snd {}/{} | C/S {}/{} ({}/{}) line {}/{} snd {}/{} |",
            spec.name,
            spec.seeds,
            fmt_med_max(a.elapsed_med, a.elapsed_max, a.seeds),
            a_p50,
            a_p99,
            a_lost,
            a.dgram_sent_med,
            fmt_med_max(b.elapsed_med, b.elapsed_max, b.seeds),
            b_p50,
            b_p99,
            b_lost,
            b.dgram_sent_med,
            a.c_tx_dgrams_med,
            a.s_tx_dgrams_med,
            a.c_tx_bytes_med,
            a.s_tx_bytes_med,
            a.line_lost_med,
            a.line_qdrop_med,
            a.c_lost_med,
            a.s_lost_med,
            b.c_tx_dgrams_med,
            b.s_tx_dgrams_med,
            b.c_tx_bytes_med,
            b.s_tx_bytes_med,
            b.line_lost_med,
            b.line_qdrop_med,
            b.c_lost_med,
            b.s_lost_med,
          );
        }
      }
    }
  }
}
