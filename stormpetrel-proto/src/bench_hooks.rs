//! Benchmark hooks for private `recovery`, `received` and `keys` modules (W12 perf).
//! Doc-hidden and exempt from semver.

use core::{
  net::{IpAddr, Ipv4Addr, SocketAddr},
  time::Duration,
};
use std::{alloc::Global, vec::Vec};

use crate::{
  cid::ConnectionId,
  connection::{
    Path,
    end::End,
    ids::Ids,
    mtu::Mtu,
    paths::{Origin, Paths},
  },
  endpoint::{
    Handle,
    attempts::{AttemptLimits, Attempts, First, Judged},
    nobody::{Nobody, RESET_EVERY, destination},
    table::{TOKENS_EACH, Table},
  },
  frame::{
    AckFrame, AckRange, Frame, NewConnectionIdFrame, StreamDir, StreamFrame, decode_frame,
    encode_ack,
  },
  keys::{
    ResetToken,
    hollow::{Hollow, HollowKeys},
    levels::Levels,
    protect::Purpose,
  },
  limits::Limits,
  packet::{PacketType, ShortHeader},
  packet_number,
  received::{EcnCodepoint, Received, Space},
  recovery::{Fate, Recovery, Room, Sent},
  stream::{
    Needed, Streams,
    types::{Item, Level, PeerLimits, StreamId},
  },
  time::Time,
};

/// Pre-reserved recovery benchmark harness with zero allocations per run.
pub struct BenchRecovery {
  rec: Recovery<u32, Global>,
  count: usize,
}

impl BenchRecovery {
  /// Pre-allocates rings for `count` packets in flight.
  pub fn new(count: usize) -> Option<Self> {
    let cap = count.saturating_add(64);
    let limits = Limits::new()
      .with_max_packets_in_flight(cap)
      .with_max_items(cap);
    let rec = Recovery::with_reserved(true, limits, Global).ok()?;
    Some(Self { rec, count })
  }

  /// Sends `count` packets into `Space::Data` and processes `ack` (which
  /// acknowledges every second packet), returning the settled count.
  pub fn run_ack_every_second(&mut self, ack: &AckFrame<'_>) -> u64 {
    self.rec.reset_for_bench();
    let info = Sent {
      size: 1_200,
      eliciting: true,
      padded: false,
      ecn: false,
      path_probe: false,
    };
    for i in 0..self.count {
      let t = Time::from_nanos((i as u64).saturating_mul(100_000));
      let _ = self.rec.sent(t, Space::Data, info);
    }
    let now = Time::from_nanos(
      (self.count as u64)
        .saturating_mul(100_000)
        .saturating_add(20_000_000),
    );
    let mut settled = 0u64;
    let _ = self.rec.handle_ack(
      now,
      Space::Data,
      ack,
      Duration::from_millis(1),
      true,
      |_, _| {
        settled = settled.saturating_add(1);
      },
    );
    settled.wrapping_add(self.rec.in_flight())
  }
}

/// Pre-reserved full-ring recovery benchmark harness with zero allocations
/// per run.
pub struct BenchFullRing {
  rec: Recovery<u32, Global>,
  next_ack_pn: u64,
  now_ns: u64,
}

impl BenchFullRing {
  /// Pre-allocates rings at the default bound (`8_192` packets in flight),
  /// advances `head` past zero, and fills the packet ring to its bound.
  pub fn new() -> Option<Self> {
    let limits = Limits::new();
    let cap = limits.max_packets_in_flight();
    let mut rec = Recovery::with_reserved(true, limits, Global).ok()?;
    let info = Sent {
      size: 1_200,
      eliciting: true,
      padded: false,
      ecn: false,
      path_probe: false,
    };
    // Advance packet numbers and ring head to 64 so every ACK stays in the
    // 2-byte varint range during Callgrind runs and the ring starts wrapped.
    for i in 0..64u64 {
      let _ = rec.sent(
        Time::from_nanos(i.saturating_mul(50_000)),
        Space::Data,
        info,
      );
    }
    let mut ack_buf = [0u8; 24];
    let range = AckRange::new(0, 63).ok()?;
    let ack_len = encode_ack(0, &[range], None, &mut ack_buf).ok()?;
    let ack_slice = ack_buf.get(..ack_len)?;
    let (_, Frame::Ack(ack)) = decode_frame(ack_slice).ok()? else {
      return None;
    };
    let _ = rec.handle_ack(
      Time::from_nanos(64u64.saturating_mul(50_000).saturating_add(100_000_000)),
      Space::Data,
      &ack,
      Duration::ZERO,
      true,
      |_, _| {},
    );
    let mut now_ns = 200_000_000u64;
    for _ in 0..cap {
      let _ = rec.sent(Time::from_nanos(now_ns), Space::Data, info);
      now_ns = now_ns.saturating_add(50_000);
    }
    Some(Self {
      rec,
      next_ack_pn: 64,
      now_ns,
    })
  }

  /// Runs `rounds` steps at the full-ring bound: each step acknowledges two
  /// oldest packets, sends two replacements back to the bound, and queries
  /// `room` while the ring is full.
  pub fn run_ack_two_send_two(&mut self, rounds: usize) -> u64 {
    let info = Sent {
      size: 1_200,
      eliciting: true,
      padded: false,
      ecn: false,
      path_probe: false,
    };
    let mut ack_buf = [0u8; 24];
    let mut full_hits = 0u64;
    for _ in 0..rounds {
      let lo = self.next_ack_pn;
      let hi = lo.saturating_add(1);
      self.next_ack_pn = lo.saturating_add(2);
      let now = Time::from_nanos(self.now_ns);
      let now_second = now.saturating_add(Duration::from_micros(50));
      self.now_ns = self.now_ns.saturating_add(100_000);
      if let Ok(range) = AckRange::new(lo, hi)
        && let Ok(ack_len) = encode_ack(0, &[range], None, &mut ack_buf)
        && let Some(ack_slice) = ack_buf.get(..ack_len)
        && let Ok((_, Frame::Ack(ack))) = decode_frame(ack_slice)
      {
        let _ = self
          .rec
          .handle_ack(now, Space::Data, &ack, Duration::ZERO, true, |_, _| {});
      }
      let _ = self.rec.sent(now, Space::Data, info);
      let _ = self.rec.sent(now_second, Space::Data, info);
      if matches!(self.rec.room(now_second, Space::Data, true), Room::Full) {
        full_hits = full_hits.saturating_add(1);
      }
    }
    full_hits
  }
}

/// Zero-allocation received-packet benchmark harness.
pub struct BenchReceived {
  rx: Received,
  next_pn: u64,
}

impl Default for BenchReceived {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}

impl BenchReceived {
  /// Creates an Application Data received-packet tracker.
  #[inline]
  pub const fn new() -> Self {
    Self {
      rx: Received::new(Space::Data),
      next_pn: 0,
    }
  }

  /// Receives two in-order eliciting packets, encodes the resulting ACK frame
  /// into `out`, and prunes the acknowledged range.
  #[inline]
  pub fn run_in_order_pair(&mut self, now_ns: u64, out: &mut [u8]) -> usize {
    let pn0 = self.next_pn;
    let pn1 = pn0.saturating_add(1);
    self.next_pn = pn0.saturating_add(2);
    let t0 = Time::from_nanos(now_ns);
    let t1 = t0.saturating_add(Duration::from_micros(500));
    let _ = self.rx.insert(t0, pn0, true, EcnCodepoint::NotEct);
    let _ = self.rx.insert(t1, pn1, true, EcnCodepoint::NotEct);
    if let Some((len, largest)) = self.rx.write(t1, out.len(), out) {
      self.rx.ack_acked(largest);
      len
    } else {
      0
    }
  }
}

/// Zero-allocation stream receive benchmark harness (`in_order_take` and `gap_64k`).
pub struct BenchStreamRecv {
  st: Streams<&'static [u8], Global>,
  stream_id: StreamId,
  next_offset: u64,
}

impl BenchStreamRecv {
  /// Pre-allocates receive buffers for stream benchmarks.
  pub fn new() -> Option<Self> {
    let limits = Limits::new()
      .with_max_local_bidi_streams(2)
      .with_max_local_uni_streams(2)
      .with_max_peer_bidi_streams(2)
      .with_max_peer_uni_streams(2)
      .with_max_chunks(8)
      .with_max_items(64)
      .with_max_crypto_octets(4_096)
      .with_max_datagrams(4)
      .with_connection_window(262_144)
      .with_stream_window(131_072)
      .with_stream_update_threshold(32_768)
      .with_connection_update_threshold(32_768);
    let mut st = Streams::with_reserved(true, limits, Global).ok()?;
    let stream_id = StreamId::from_parts(0, false, StreamDir::Uni)?;
    let mut needed = Needed::default();
    st.make_room(&mut needed, stream_id, 0, 131_072).ok()?;
    Some(Self {
      st,
      stream_id,
      next_offset: 0,
    })
  }

  /// Receives `n` contiguous 1 KiB pieces in order and takes each immediately.
  pub fn run_in_order_take(&mut self, n: usize, payload: &[u8]) -> usize {
    let mut taken = 0usize;
    let mut ctrl = [0u8; 64];
    for _ in 0..n {
      let Ok(sf) = StreamFrame::new(self.stream_id.get(), self.next_offset, payload, false) else {
        break;
      };
      if self
        .st
        .receive(&sf, |p| {
          let len = p.octets.len();
          taken = taken.saturating_add(len);
          len
        })
        .is_err()
      {
        break;
      }
      self.next_offset = self.next_offset.saturating_add(payload.len() as u64);
      self.flush_control(&mut ctrl);
    }
    taken
  }

  fn flush_control(&mut self, ctrl: &mut [u8; 64]) {
    if !self.st.has_control() {
      return;
    }
    let mut items = [Item::Window; 4];
    let mut len = 0usize;
    let _ = self.st.write_control(ctrl, |it| {
      if let Some(slot) = items.get_mut(len) {
        *slot = it;
        len = len.saturating_add(1);
        true
      } else {
        false
      }
    });
    for &it in items.get(..len).unwrap_or(&[]) {
      self.st.settle(it, Fate::Acked);
    }
  }

  /// For `n` rounds, buffers 64 KiB (64 x 1 KiB) ahead of a 1 KiB gap, then
  /// delivers the missing head piece so all 65 KiB flush in order.
  pub fn run_gap_64k(&mut self, n: usize, chunk_1k: &[u8]) -> usize {
    let mut taken = 0usize;
    let mut ctrl = [0u8; 64];
    let step = chunk_1k.len() as u64;
    for _ in 0..n {
      let base = self.next_offset;
      for i in 1..=64u64 {
        let off = base.saturating_add(i.saturating_mul(step));
        let Ok(sf) = StreamFrame::new(self.stream_id.get(), off, chunk_1k, false) else {
          return taken;
        };
        if self.st.receive(&sf, |p| p.octets.len()).is_err() {
          return taken;
        }
      }
      let Ok(head) = StreamFrame::new(self.stream_id.get(), base, chunk_1k, false) else {
        return taken;
      };
      if self
        .st
        .receive(&head, |p| {
          let len = p.octets.len();
          taken = taken.saturating_add(len);
          len
        })
        .is_err()
      {
        return taken;
      }
      self.next_offset = base.saturating_add(65u64.saturating_mul(step));
      self.flush_control(&mut ctrl);
    }
    taken
  }
}

/// Zero-allocation stream send + settlement benchmark harness (in-order vs
/// reverse-order acknowledgment of 16 KiB chunks up to 1 MiB).
pub struct BenchStreamSend {
  st: Streams<&'static [u8], Global>,
  stream_id: StreamId,
  items: Vec<Item>,
  pkt: [u8; 1_200],
}

impl BenchStreamSend {
  /// Pre-allocates send rings, chunks, and item buffer for up to 1 MiB in flight.
  pub fn new() -> Option<Self> {
    let limits = Limits::new()
      .with_max_local_bidi_streams(2)
      .with_max_local_uni_streams(2)
      .with_max_peer_bidi_streams(2)
      .with_max_peer_uni_streams(2)
      .with_max_send_octets(2_097_152)
      .with_max_chunks(128)
      .with_max_items(2_048)
      .with_max_crypto_octets(4_096)
      .with_max_datagrams(4)
      .with_connection_window(65_536)
      .with_stream_window(65_536);
    let mut st = Streams::with_reserved(true, limits, Global).ok()?;
    st.peer_limits(PeerLimits {
      initial_max_data: crate::varint::MAX,
      initial_max_stream_data_bidi_local: crate::varint::MAX,
      initial_max_stream_data_bidi_remote: crate::varint::MAX,
      initial_max_stream_data_uni: crate::varint::MAX,
      initial_max_streams_bidi: 4,
      initial_max_streams_uni: 4,
      max_datagram_frame_size: None,
    })
    .ok()?;
    let stream_id = st.open(StreamDir::Uni).ok()?;
    Some(Self {
      st,
      stream_id,
      items: Vec::with_capacity(2_048),
      pkt: [0u8; 1_200],
    })
  }

  /// Queues `chunk_count` chunks of `chunk_16k`, writes every packet out via
  /// `write_new`, and settles all emitted items either in order or in reverse.
  pub fn run_chunks(
    &mut self,
    chunk_count: usize,
    chunk_16k: &'static [u8],
    reverse_ack: bool,
  ) -> usize {
    self.items.clear();
    for _ in 0..chunk_count {
      if self.st.send(self.stream_id, chunk_16k).is_err() {
        break;
      }
    }
    let mut bytes_written = 0usize;
    loop {
      let n = self.st.write_new(Level::Data, &mut self.pkt, |it| {
        self.items.push(it);
        true
      });
      if n == 0 {
        break;
      }
      bytes_written = bytes_written.saturating_add(n);
    }
    if reverse_ack {
      while let Some(it) = self.items.pop() {
        self.st.settle(it, Fate::Acked);
      }
    } else {
      for it in self.items.drain(..) {
        self.st.settle(it, Fate::Acked);
      }
    }
    bytes_written
  }
}

/// What sealing and opening a 1-RTT packet costs around the cryptography, which does next to
/// nothing here.
pub struct BenchKeys {
  levels: Levels<Hollow>,
  id: ConnectionId,
  number: u64,
}

impl Default for BenchKeys {
  fn default() -> Self {
    Self::new()
  }
}

impl BenchKeys {
  /// A connection behind its handshake.
  pub fn new() -> Self {
    let [now, next] = [HollowKeys::new(1), HollowKeys::new(2)];
    let mut levels = Levels::new();
    levels.install_data(now, now, next, u64::MAX);
    levels.complete();
    levels.confirm();
    Self {
      levels,
      id: ConnectionId::from_slice(&[0x11; 8]).unwrap_or_default(),
      number: 1_000,
    }
  }

  /// Writes the header of the next packet into `packet`, and seals it. Returns where its number
  /// begins, or 0 if it was refused.
  #[inline]
  pub fn seal(&mut self, packet: &mut [u8]) -> usize {
    self.number = self.number.saturating_add(1);
    let acked = self.number.saturating_sub(200);
    let Ok(number) = packet_number::encode(self.number, Some(acked)) else {
      return 0;
    };
    let Ok(written) = ShortHeader::new(self.id, false, false, number).encode(packet) else {
      return 0;
    };
    let sealed = self.levels.seal(
      Time::from_nanos(1),
      PacketType::OneRtt,
      Purpose::Traffic,
      self.number,
      &written,
      packet,
    );
    match sealed {
      Ok(()) => written.pn_offset(),
      Err(_) => 0,
    }
  }

  /// Opens the packet that was sealed last. Returns how long its payload is, or 0 if it was
  /// refused.
  #[inline]
  pub fn open(&mut self, at: usize, packet: &mut [u8]) -> usize {
    let opened = self.levels.open(
      Time::from_nanos(1),
      Duration::from_millis(1),
      PacketType::OneRtt,
      at,
      self.number.checked_sub(1),
      packet,
    );
    opened.map_or(0, |opened| opened.payload().len())
  }
}

/// Zero-allocation connection ID rotation benchmark harness.
pub struct BenchIds {
  ids: Ids,
  our_active_num: u64,
  our_active_cid: ConnectionId,
  our_next_cid: ConnectionId,
  peer_active_num: u64,
  peer_next_seq: u64,
  salt: u64,
}

impl Default for BenchIds {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}

impl BenchIds {
  /// Initializes both local and peer IDs ready for continuous rotation.
  pub fn new() -> Self {
    let our0 = ConnectionId::from_slice(&[0xa0; 8]).unwrap_or_default();
    let their0 = ConnectionId::from_slice(&[0xb0; 8]).unwrap_or_default();
    let mut ids = Ids::new(our0, their0);
    ids.peer_allows(3);
    let our1 = ConnectionId::from_slice(&[0xa1; 8]).unwrap_or_default();
    let _ = ids.bring(our1, ResetToken::new([0x11; 16]));
    while let Some((what, _)) = ids.owed() {
      ids.sent(what);
      ids.settled(what, Fate::Acked);
    }
    Self {
      ids,
      our_active_num: 0,
      our_active_cid: our0,
      our_next_cid: our1,
      peer_active_num: 0,
      peer_next_seq: 1,
      salt: 2,
    }
  }

  /// Rotates one peer ID and one local ID `rounds` times.
  pub fn run_rotate(&mut self, rounds: usize) -> u64 {
    let mut acc = 0u64;
    for _ in 0..rounds {
      let seq = self.peer_next_seq;
      self.peer_next_seq = seq.saturating_add(1);
      let mut cid_bytes = seq.to_le_bytes();
      if let Some(first) = cid_bytes.first_mut() {
        *first ^= 0x55;
      }
      let mut tok = [0u8; 16];
      if let Some(dst) = tok.get_mut(..8) {
        dst.copy_from_slice(&seq.to_le_bytes());
      }
      if let Some(dst) = tok.get_mut(8..) {
        dst.copy_from_slice(&seq.to_be_bytes());
      }
      if let Ok(cid) = ConnectionId::from_slice(&cid_bytes)
        && let Ok(frame) = NewConnectionIdFrame::new(seq, seq, cid, tok)
        && self.ids.from_peer(&frame).is_ok()
        && let Some(new_peer) = self.ids.take()
      {
        let _ = self.ids.release(self.peer_active_num);
        self.peer_active_num = new_peer;
        acc = acc.wrapping_add(new_peer);
      }

      if self
        .ids
        .retired_by_peer(self.our_active_num, &self.our_next_cid)
        .is_ok()
      {
        if let Some(gone) = self.ids.take_retired() {
          acc = acc.wrapping_add(gone.len() as u64);
        }
        self.our_active_num = self.our_active_num.saturating_add(1);
        self.our_active_cid = self.our_next_cid;
        self.salt = self.salt.saturating_add(1);
        let mut next_raw = self.salt.to_le_bytes();
        if let Some(first) = next_raw.first_mut() {
          *first ^= 0xaa;
        }
        let next_cid = ConnectionId::from_slice(&next_raw).unwrap_or(self.our_active_cid);
        let mut our_tok = [0u8; 16];
        if let Some(dst) = our_tok.get_mut(..8) {
          dst.copy_from_slice(&self.salt.to_le_bytes());
        }
        if self.ids.bring(next_cid, ResetToken::new(our_tok)) {
          self.our_next_cid = next_cid;
        }
      }

      while let Some((what, _)) = self.ids.owed() {
        self.ids.sent(what);
        self.ids.settled(what, Fate::Acked);
        acc = acc.wrapping_add(1);
      }
    }
    acc
  }
}

/// Zero-allocation `End` opened/sent hot-path benchmark harness.
pub struct BenchEnd {
  end: End,
  now_ns: u64,
}

impl Default for BenchEnd {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}

impl BenchEnd {
  /// Constructs a confirmed connection end tracker with idle timeout and keep-alive.
  pub fn new() -> Self {
    let mut end = End::new(
      Time::from_nanos(1_000_000),
      Duration::from_secs(30),
      Some(Duration::from_secs(10)),
      Duration::from_secs(10),
    );
    end.peer_idle(Duration::from_secs(30));
    end.completed();
    end.confirmed();
    Self {
      end,
      now_ns: 1_000_000,
    }
  }

  /// Exercises `opened`, `sent`, and `deadline` `rounds` times.
  pub fn run_opened_sent(&mut self, rounds: usize) -> u64 {
    let pto = Duration::from_millis(50);
    let mut acc = 0u64;
    for _ in 0..rounds {
      self.now_ns = self.now_ns.saturating_add(500_000);
      let t0 = Time::from_nanos(self.now_ns);
      self.end.opened(t0, true);
      self.now_ns = self.now_ns.saturating_add(500_000);
      let t1 = Time::from_nanos(self.now_ns);
      self.end.sent(t1, true);
      if let Some(dl) = self.end.deadline(pto) {
        acc = acc.wrapping_add(dl.as_nanos());
      }
    }
    acc
  }
}

/// Zero-allocation `Paths::came` benchmark harness.
pub struct BenchPaths {
  paths: Paths,
  samples: [Path; 4],
}

impl Default for BenchPaths {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}

impl BenchPaths {
  /// Creates a server `Paths` populated with `InUse`, `Last`, and `Probed` slots.
  pub fn new() -> Self {
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443);
    let peer_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 5001);
    let peer_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)), 5002);
    let peer_c = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3)), 5003);
    let peer_d = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4)), 5004);
    let p_a = Path::new(local, peer_a);
    let p_b = Path::new(local, peer_b);
    let p_c = Path::new(local, peer_c);
    let p_d = Path::new(local, peer_d);

    let mut paths = Paths::new(false, true, p_a, true);
    paths.confirmed();
    let _ = paths.moved(Time::from_nanos(1), &p_b, 1_200, 1, Duration::from_secs(1));
    let _ = paths.question(&p_c, 1_200, [7u8; 8]);
    Self {
      paths,
      samples: [p_b, p_a, p_c, p_d],
    }
  }

  /// Runs `n` `Paths::came` lookups cycling across `InUse`, `Last`, `Probed`,
  /// and an unknown path.
  #[inline]
  pub fn run_came(&mut self, n: usize) -> u64 {
    let mut acc = 0u64;
    for i in 0..n {
      if let Some(p) = self.samples.get(i & 3) {
        let code = match self.paths.came(p, 1_200) {
          Origin::Known(s) => s as u64,
          Origin::Elsewhere => 10,
          Origin::Refused => 20,
        };
        acc = acc.wrapping_add(code);
      }
    }
    acc
  }
}

/// Zero-allocation endpoint lookup table benchmark harness.
pub struct BenchTable {
  table: Table<Global>,
  find_ids: Vec<[u8; 8]>,
}

impl BenchTable {
  /// Pre-populates a table with `count` connections, each holding 3 IDs, a
  /// first-packet entry, and 3 reset tokens.
  pub fn populated(count: u32) -> Option<Self> {
    let mut table = Table::new_in(count, [0x24; 16], Global).ok()?;
    let mut find_ids = Vec::new();
    let _ = find_ids.try_reserve_exact(count as usize);
    for i in 0..count {
      let h = table.open()?;
      let b = i.to_le_bytes();
      let id0 = [b[0], b[1], b[2], b[3], 0x10, 0x20, 0x30, 0x00];
      let id1 = [b[0], b[1], b[2], b[3], 0x10, 0x20, 0x30, 0x01];
      let id2 = [b[0], b[1], b[2], b[3], 0x10, 0x20, 0x30, 0x02];
      let first_id = [b[0], b[1], b[2], b[3], 0xaa, 0xbb, 0xcc, 0xdd];
      if let Ok(c) = ConnectionId::from_slice(&id0) {
        let _ = table.add_id(h, &c);
      }
      if let Ok(c) = ConnectionId::from_slice(&id1) {
        let _ = table.add_id(h, &c);
      }
      if let Ok(c) = ConnectionId::from_slice(&id2) {
        let _ = table.add_id(h, &c);
      }
      let peer = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(10, (i >> 16) as u8, (i >> 8) as u8, i as u8)),
        40_000u16.wrapping_add((i & 0x3fff) as u16),
      );
      if let Ok(c) = ConnectionId::from_slice(&first_id) {
        let _ = table.set_first(h, peer, &c);
      }
      let t0 = ResetToken::new([b[0], b[1], b[2], b[3], 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
      let t1 = ResetToken::new([b[0], b[1], b[2], b[3], 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
      let t2 = ResetToken::new([b[0], b[1], b[2], b[3], 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
      let toks: [Option<ResetToken>; TOKENS_EACH] = [Some(t0), Some(t1), Some(t2)];
      table.set_tokens(h, toks);
      find_ids.push(id0);
    }
    Some(Self { table, find_ids })
  }

  /// Creates an empty table with capacity `most` for open/close churn benchmarks.
  pub fn empty(most: u32) -> Option<Self> {
    let table = Table::new_in(most, [0x42; 16], Global).ok()?;
    Some(Self {
      table,
      find_ids: Vec::new(),
    })
  }

  /// Runs `n` `find_id` lookups across the pre-populated table.
  #[inline]
  pub fn run_find(&self, n: usize) -> u64 {
    let len = self.find_ids.len();
    if len == 0 {
      return 0;
    }
    let mut acc = 0u64;
    let mut idx = 0usize;
    for _ in 0..n {
      if let Some(id) = self.find_ids.get(idx)
        && let Some(h) = self.table.find_id(id)
      {
        acc = acc.wrapping_add(u64::from(h.place()));
      }
      idx = idx.saturating_add(7);
      if idx >= len {
        idx = idx.saturating_sub(len);
      }
    }
    acc
  }

  /// Runs `n` open -> add_id -> set_first -> set_tokens -> close cycles.
  #[inline]
  pub fn run_open_close(&mut self, n: usize) -> u64 {
    let mut acc = 0u64;
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 5000);
    for i in 0..n {
      if let Some(h) = self.table.open() {
        let b = (i as u32).to_le_bytes();
        let id = [b[0], b[1], b[2], b[3], 1, 2, 3, 4];
        if let Ok(cid) = ConnectionId::from_slice(&id) {
          let _ = self.table.add_id(h, &cid);
          let _ = self.table.set_first(h, peer, &cid);
        }
        let tok = ResetToken::new([b[0], b[1], b[2], b[3], 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        self.table.set_tokens(h, [Some(tok), None, None]);
        if self.table.close(h) {
          acc = acc.wrapping_add(1);
        }
      }
    }
    acc
  }
}

/// Zero-allocation server attempt begin/take benchmark harness.
pub struct BenchAttempts {
  attempts: Attempts<Global>,
  path: Path,
  first: First,
}

impl BenchAttempts {
  /// Creates an `Attempts` queue pre-allocated for `begin`/`take` cycles.
  pub fn new() -> Option<Self> {
    let attempts = Attempts::new_in(AttemptLimits::new(), Global).ok()?;
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443);
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 5000);
    let first = First {
      to: ConnectionId::from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).ok()?,
      from: ConnectionId::from_slice(&[8, 7, 6, 5, 4, 3, 2, 1]).ok()?,
    };
    Some(Self {
      attempts,
      path: Path::new(local, peer),
      first,
    })
  }

  /// Runs `n` `begin` + `more` + `take` cycles with zero heap allocations.
  #[inline]
  pub fn run_begin_take(&mut self, n: usize) -> u64 {
    let mut acc = 0u64;
    for i in 0..n {
      let at = Time::from_nanos((i as u64).saturating_mul(1_000));
      if let Some(slot) = self.attempts.begin(
        at,
        1_700_000_000,
        self.path,
        self.first,
        Judged::None,
        1_200,
        Handle::new(i as u32, 0),
      ) {
        let _ = self.attempts.more(slot, 1_200);
        if let Some(accepted) = self.attempts.take(slot) {
          acc = acc.wrapping_add(accepted.at().as_nanos());
        }
      }
    }
    acc
  }
}

/// Zero-allocation `Mtu::acked` + `Mtu::look` benchmark harness.
pub struct BenchMtu {
  mtu: Mtu,
  next_pn: u64,
  now_ns: u64,
}

impl Default for BenchMtu {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}

impl BenchMtu {
  /// Creates an `Mtu` already converged at 1,452 octets for steady-state ACK
  /// accounting benchmarks.
  pub fn new() -> Self {
    let mut mtu = Mtu::new(0, 1_452);
    mtu.begin(true);
    if let Some(sz) = mtu.owed(Time::from_nanos(1)) {
      mtu.asked(Time::from_nanos(1), 0, sz);
      mtu.acked(0, sz, true);
      let _ = mtu.look(Time::from_nanos(2));
    }
    Self {
      mtu,
      next_pn: 1,
      now_ns: 1_000_000,
    }
  }

  /// Runs `n` non-probe `acked` calls at 1,452 octets with periodic `look` calls.
  #[inline]
  pub fn run_acked(&mut self, n: usize) -> u64 {
    let mut acc = 0u64;
    for i in 0..n {
      let pn = self.next_pn;
      self.next_pn = pn.saturating_add(1);
      self.mtu.acked(pn, 1_452, false);
      if (i & 15) == 15 {
        self.now_ns = self.now_ns.saturating_add(1_000_000);
        let _ = self.mtu.look(Time::from_nanos(self.now_ns));
      }
      acc = acc.wrapping_add(u64::from(self.mtu.size()));
    }
    acc
  }
}

/// Zero-allocation stranger-datagram benchmark harness (`Nobody::answer` and `destination`).
pub struct BenchNobody {
  nobody: Nobody,
  now_ns: u64,
  short_pkt: [u8; 64],
  long_pkt: [u8; 64],
  out: [u8; 128],
}

impl Default for BenchNobody {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}

impl BenchNobody {
  /// Constructs prebuilt short-header and long-header datagrams with 8-byte CIDs.
  pub fn new() -> Self {
    let mut short_pkt = [0x5au8; 64];
    if let Some(b) = short_pkt.first_mut() {
      *b = 0x41;
    }
    let mut long_pkt = [0x3cu8; 64];
    if let Some(hdr) = long_pkt.get_mut(..6) {
      hdr.copy_from_slice(&[0xc0, 0, 0, 0, 1, 8]);
    }
    if let Some(b) = long_pkt.get_mut(14) {
      *b = 8;
    }
    Self {
      nobody: Nobody::new(),
      now_ns: 0,
      short_pkt,
      long_pkt,
      out: [0u8; 128],
    }
  }

  /// Writes `n` stateless resets paced `RESET_EVERY` apart over `Hollow` crypto.
  #[inline]
  pub fn run_resets(&mut self, n: usize) -> usize {
    let step = RESET_EVERY.as_nanos() as u64;
    let mut total = 0usize;
    let mut s = 0x42u8;
    for _ in 0..n {
      let now = Time::from_nanos(self.now_ns);
      self.now_ns = self.now_ns.saturating_add(step);
      let written = self.nobody.answer(
        now,
        &self.short_pkt,
        8,
        &Hollow,
        |buf| {
          for b in buf.iter_mut() {
            s = s.wrapping_add(1);
            *b = s;
          }
        },
        &mut self.out,
      );
      total = total.wrapping_add(written);
    }
    total
  }

  /// Extracts destination connection IDs `n` times, alternating short and long headers.
  #[inline]
  pub fn run_destination(&self, n: usize) -> usize {
    let mut total = 0usize;
    for i in 0..n {
      let dgram: &[u8] = if (i & 1) == 0 {
        &self.short_pkt
      } else {
        &self.long_pkt
      };
      if let Some(cid) = destination(dgram, 8) {
        total = total
          .wrapping_add(cid.len())
          .wrapping_add(usize::from(cid.first().copied().unwrap_or(0)));
      }
    }
    total
  }
}
