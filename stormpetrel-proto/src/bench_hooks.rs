//! Benchmark hooks for private `recovery`, `received` and `keys` modules (W12 perf).
//! Doc-hidden and exempt from semver.

use core::time::Duration;
use std::{alloc::Global, vec::Vec};

use crate::{
  cid::ConnectionId,
  connection::{
    build::{Ask, Why},
    item::{Control, Item as ConnItem, Lent},
    packet::{Arrived, Next, Opening, Packets},
  },
  frame::{
    AckFrame, AckRange, Frame, StreamDir, StreamFrame, decode_frame, decode_payload, encode_ack,
  },
  keys::{
    hollow::{Hollow, HollowKeys},
    levels::Levels,
    protect::Purpose,
  },
  limits::Limits,
  packet::{PacketType, ShortHeader, VERSION_1},
  packet_number,
  received::{EcnCodepoint, Received, Space},
  recovery::{Fate, Recovery, Room, Sent, Settled},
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

  /// Switches recovery into `by_time` mode, leaves an unacknowledged packet
  /// sitting at the front of a `count`-packet flight (not yet late), and
  /// processes `ack` acknowledging packets behind the hole.
  pub fn run_ack_hole_by_time(
    &mut self,
    ack_p3: &AckFrame<'_>,
    ack_p0: &AckFrame<'_>,
    ack_hole: &AckFrame<'_>,
  ) -> u64 {
    self.rec.reset_for_bench();
    let info = Sent {
      size: 1_200,
      eliciting: true,
      padded: false,
      ecn: false,
      path_probe: false,
    };
    for i in 0..4u64 {
      let _ = self.rec.sent(
        Time::from_nanos(i.saturating_mul(100_000)),
        Space::Data,
        info,
      );
    }
    let _ = self.rec.handle_ack(
      Time::from_nanos(20_000_000),
      Space::Data,
      ack_p3,
      Duration::ZERO,
      true,
      |_, _| {},
    );
    let _ = self.rec.handle_ack(
      Time::from_nanos(21_000_000),
      Space::Data,
      ack_p0,
      Duration::ZERO,
      true,
      |_, _| {},
    );

    // Send `count` packets (PNs 4..4+count) spaced 5 us apart (<= 5 ms total),
    // leaving PN 4 unacknowledged as an old hole in front.
    for i in 0..self.count {
      let t = Time::from_nanos(30_000_000u64.saturating_add((i as u64).saturating_mul(5_000)));
      let _ = self.rec.sent(t, Space::Data, info);
    }
    let mut settled = 0u64;
    let _ = self.rec.handle_ack(
      Time::from_nanos(40_000_000),
      Space::Data,
      ack_hole,
      Duration::ZERO,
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

  /// Runs `rounds` calls to `new_path` while the packet ring sits at its full
  /// `8_192` bound.
  pub fn run_new_path(&mut self, rounds: usize) -> u64 {
    let mut acc = 0u64;
    for _ in 0..rounds {
      let saved = self.rec.new_path();
      acc = acc.wrapping_add(saved.probe_timeout().as_nanos() as u64);
    }
    acc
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
    if let Some((len, Some(largest))) = self.rx.write(t1, out.len(), 0, out) {
      self.rx.ack_acked(largest);
      len
    } else {
      0
    }
  }

  /// Creates an Application Data received-packet tracker pre-warmed on
  /// `warmup_pns` (writing an ACK behind every second arrival and settling one
  /// frame behind) so steady-state late-arrival benchmarks can copy the 256 B
  /// tracker without allocation.
  pub fn with_late_warmup(warmup_pns: &[u64]) -> Self {
    let mut rx = Received::new(Space::Data);
    let mut out = [0u8; 1_200];
    let mut now_ns = 1_000_000u64;
    let mut last_ack: Option<u64> = None;
    for (idx, &pn) in warmup_pns.iter().enumerate() {
      now_ns = now_ns.wrapping_add(100_000);
      let now = Time::from_nanos(now_ns);
      let _ = rx.insert(now, pn, true, EcnCodepoint::NotEct);
      if (idx & 1) == 1
        && let Some((_, largest)) = rx.write(now, out.len(), 0, &mut out)
      {
        if let Some(prev) = last_ack {
          rx.ack_acked(prev);
        }
        if largest.is_some() {
          last_ack = largest;
        }
      }
    }
    Self { rx, next_pn: 0 }
  }

  /// Copies the pre-warmed tracker, inserts `pns` (with an ACK written behind
  /// every second arrival and acknowledged one frame later), and returns the
  /// total ACK octets written.
  pub fn run_late_from(&self, pns: &[u64], out: &mut [u8]) -> usize {
    let mut rx = self.rx;
    let mut now_ns = 100_000_000u64;
    let mut written = 0usize;
    let mut last_ack: Option<u64> = None;
    for (idx, &pn) in pns.iter().enumerate() {
      now_ns = now_ns.wrapping_add(100_000);
      let now = Time::from_nanos(now_ns);
      let _ = rx.insert(now, pn, true, EcnCodepoint::NotEct);
      if (idx & 1) == 1
        && let Some((len, largest)) = rx.write(now, out.len(), 0, out)
      {
        written = written.saturating_add(len);
        if let Some(prev) = last_ack {
          rx.ack_acked(prev);
        }
        if largest.is_some() {
          last_ack = largest;
        }
      }
    }
    written
  }

  /// Creates an Application Data received-packet tracker pre-populated with
  /// four disjoint packet-number ranges for benchmarking `encoded_len`.
  pub fn with_four_ranges() -> Self {
    let mut rx = Received::new(Space::Data);
    let mut t_ns = 1_000_000u64;
    for base in [70u64, 80, 90, 100] {
      for off in 0u64..=6 {
        let _ = rx.insert(
          Time::from_nanos(t_ns),
          base.saturating_add(off),
          true,
          EcnCodepoint::NotEct,
        );
        t_ns = t_ns.saturating_add(200_000);
      }
    }
    Self { rx, next_pn: 107 }
  }

  /// Computes `Received::encoded_len` for `room` octets at `now_ns`.
  #[inline]
  pub fn run_encoded_len(&self, now_ns: u64, room: usize) -> usize {
    self.rx.encoded_len(Time::from_nanos(now_ns), room)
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

struct EmptyControl;

impl Control for EmptyControl {
  #[inline]
  fn front(&self, _kind: PacketType, _room: usize) -> Option<(ConnItem, Frame<'_>)> {
    None
  }

  #[inline]
  fn written(&mut self, _kind: PacketType) {}

  #[inline]
  fn settled(&mut self, _item: ConnItem, _fate: Fate) {}

  #[inline]
  fn packet(&mut self, _packet: Settled) {}
}

struct PingOnceControl {
  owed: bool,
}

impl Control for PingOnceControl {
  #[inline]
  fn front(&self, _kind: PacketType, room: usize) -> Option<(ConnItem, Frame<'_>)> {
    if self.owed && room >= 1 {
      Some((ConnItem::Ping(1), Frame::Ping))
    } else {
      None
    }
  }

  #[inline]
  fn written(&mut self, _kind: PacketType) {
    self.owed = false;
  }

  #[inline]
  fn settled(&mut self, _item: ConnItem, _fate: Fate) {}

  #[inline]
  fn packet(&mut self, _packet: Settled) {}
}

static BENCH_STREAM_16K: [u8; 16_384] = [0x5au8; 16_384];
static BENCH_SMALL_64: [u8; 64] = [0x3cu8; 64];
static BENCH_DGRAM_48: [u8; 48] = [0x6eu8; 48];

/// Distinct buffer wrapper so packet benchmarks monomorphize [`Streams`]
/// independently from the standalone stream benchmarks under `codegen-units = 1`.
#[repr(transparent)]
struct BenchPacketSlice(&'static [u8]);

impl AsRef<[u8]> for BenchPacketSlice {
  #[inline]
  fn as_ref(&self) -> &[u8] {
    self.0
  }
}

/// Pre-reserved packet-layer send benchmark harness (`quic_packet_send_1000`
/// and `quic_packet_small_frames_1000`).
pub struct BenchPacketSend {
  packets: Packets<Hollow, BenchPacketSlice, Global>,
  stream: StreamId,
  peer_id: ConnectionId,
  our_id: ConnectionId,
  now_ns: u64,
  rx_pn: u64,
  last_acked: Option<u64>,
  out: [u8; 1_452],
}

impl BenchPacketSend {
  /// Pre-allocates packet-layer state with 1-RTT hollow keys and an open stream.
  pub fn new(datagram_size: u16) -> Option<Self> {
    let limits = Limits::new()
      .with_max_packets_in_flight(64)
      .with_max_items(256)
      .with_max_chunks(64)
      .with_max_datagrams(16)
      .with_max_local_bidi_streams(4)
      .with_max_local_uni_streams(2)
      .with_max_peer_bidi_streams(2)
      .with_max_peer_uni_streams(2);
    let mut packets =
      Packets::with_reserved(true, limits, VERSION_1, 8, Some(1_200), Global).ok()?;
    let [now, next] = [HollowKeys::new(1), HollowKeys::new(2)];
    packets.levels_mut().install_data(now, now, next, u64::MAX);
    packets.levels_mut().complete();
    packets.levels_mut().confirm();
    packets.set_size(datagram_size);
    packets
      .streams_mut()
      .peer_limits(PeerLimits {
        initial_max_data: 1u64 << 50,
        initial_max_stream_data_bidi_local: 1u64 << 50,
        initial_max_stream_data_bidi_remote: 1u64 << 50,
        initial_max_stream_data_uni: 1u64 << 50,
        initial_max_streams_bidi: 4,
        initial_max_streams_uni: 4,
        max_datagram_frame_size: Some(1_200),
      })
      .ok()?;
    packets
      .recovery_mut()
      .set_next_pn_for_bench(Space::Data, 40_000, Some(39_999));
    let stream = packets.streams_mut().open(StreamDir::Bidi).ok()?;
    let peer_id = ConnectionId::from_slice(&[0x22; 8]).ok()?;
    let our_id = ConnectionId::from_slice(&[0x11; 8]).ok()?;
    Some(Self {
      packets,
      stream,
      peer_id,
      our_id,
      now_ns: 1_000_000,
      rx_pn: 40_000,
      last_acked: Some(39_999),
      out: [0u8; 1_452],
    })
  }

  fn ack_in_flight(&mut self, now: Time, upto: u64, control: &mut impl Control) {
    let start = self.last_acked.map_or(0, |p| p.saturating_add(1));
    if upto < start {
      return;
    }
    let Ok(range) = AckRange::new(start, upto) else {
      return;
    };
    let mut ack_buf = [0u8; 32];
    let Ok(len) = encode_ack(0, &[range], None, &mut ack_buf) else {
      return;
    };
    let Some(slice) = ack_buf.get(..len) else {
      return;
    };
    let Ok((_, frame)) = decode_frame(slice) else {
      return;
    };
    let arrived = Arrived {
      at: now,
      now,
      kind: PacketType::OneRtt,
      number: self.rx_pn,
      generation: 0,
      is_confirmed: true,
    };
    let _ = self.packets.act(&arrived, &frame, control, &mut |_| 0);
    self.last_acked = Some(upto);
  }

  /// Builds and seals `n` 1,452-octet 1-RTT packets carrying stream data.
  pub fn run_send_stream(&mut self, n: usize) -> usize {
    let mut control = EmptyControl;
    let ask = Ask {
      kind: PacketType::OneRtt,
      to: self.peer_id,
      from: self.our_id,
      token: &[],
      why: Why::Room,
      purpose: Purpose::Traffic,
      path_probe: false,
      is_confirmed: true,
      spin: false,
      must_pad: false,
    };
    let mut total = 0usize;
    let mut pending = 0u8;
    let mut last_sent = 0u64;
    for _ in 0..n {
      if !self.packets.streams().has_new(Level::Data) {
        let _ = self
          .packets
          .streams_mut()
          .send(self.stream, BenchPacketSlice(BENCH_STREAM_16K.as_slice()));
      }
      self.now_ns = self.now_ns.saturating_add(1_000_000);
      let now = Time::from_nanos(self.now_ns);
      if let Some(draft) = self
        .packets
        .build(now, &ask, &mut control, &mut self.out, 0)
        && self
          .packets
          .seal(now, &draft, false, &mut control, &mut self.out)
          .is_ok()
      {
        total = total.saturating_add(draft.sealed_len());
        last_sent = draft.number;
        pending = pending.saturating_add(1);
        if pending >= 4 {
          self.now_ns = self.now_ns.saturating_add(100_000);
          self.ack_in_flight(Time::from_nanos(self.now_ns), last_sent, &mut control);
          pending = 0;
        }
      }
    }
    if pending > 0 {
      self.now_ns = self.now_ns.saturating_add(100_000);
      self.ack_in_flight(Time::from_nanos(self.now_ns), last_sent, &mut control);
    }
    total
  }

  /// Builds and seals `n` 1-RTT packets each carrying a control PING, a small
  /// stream frame, a small datagram, and a riding ACK.
  pub fn run_small_frames(&mut self, n: usize) -> usize {
    let mut control = PingOnceControl { owed: false };
    let ask = Ask {
      kind: PacketType::OneRtt,
      to: self.peer_id,
      from: self.our_id,
      token: &[],
      why: Why::Room,
      purpose: Purpose::Traffic,
      path_probe: false,
      is_confirmed: true,
      spin: false,
      must_pad: false,
    };
    let mut total = 0usize;
    let mut pending = 0u8;
    let mut last_sent = 0u64;
    let mut buf = [0u8; 1_200];
    for _ in 0..n {
      self.now_ns = self.now_ns.saturating_add(1_000_000);
      let now = Time::from_nanos(self.now_ns);
      control.owed = true;
      let _ = self
        .packets
        .streams_mut()
        .send(self.stream, BenchPacketSlice(BENCH_SMALL_64.as_slice()));
      let _ = self
        .packets
        .streams_mut()
        .send_datagram(BenchPacketSlice(BENCH_DGRAM_48.as_slice()), 1_200);
      let _ = self.packets.received_mut().insert(
        Space::Data,
        now,
        self.rx_pn,
        true,
        EcnCodepoint::NotEct,
      );
      self.rx_pn = self.rx_pn.saturating_add(1);
      if let Some(draft) = self.packets.build(now, &ask, &mut control, &mut buf, 0)
        && self
          .packets
          .seal(now, &draft, false, &mut control, &mut buf)
          .is_ok()
      {
        total = total.saturating_add(draft.sealed_len());
        last_sent = draft.number;
        pending = pending.saturating_add(1);
        if pending >= 4 {
          self.now_ns = self.now_ns.saturating_add(100_000);
          self.ack_in_flight(Time::from_nanos(self.now_ns), last_sent, &mut control);
          pending = 0;
        }
      }
    }
    if pending > 0 {
      self.now_ns = self.now_ns.saturating_add(100_000);
      self.ack_in_flight(Time::from_nanos(self.now_ns), last_sent, &mut control);
    }
    total
  }
}

/// Pre-reserved packet-layer receive benchmark harness (`quic_packet_receive_1000`).
pub struct BenchPacketRecv {
  packets: Packets<Hollow, BenchPacketSlice, Global>,
  pkt: [u8; 1_452],
  next_pn: u64,
  next_offset: u64,
  now_ns: u64,
}

impl BenchPacketRecv {
  /// Pre-allocates receiver state and builds a 1,452-octet 1-RTT template packet.
  pub fn new() -> Option<Self> {
    let limits = Limits::new()
      .with_max_packets_in_flight(64)
      .with_max_items(128)
      .with_max_chunks(16)
      .with_max_datagrams(4)
      .with_max_local_bidi_streams(2)
      .with_max_local_uni_streams(2)
      .with_max_peer_bidi_streams(2)
      .with_max_peer_uni_streams(2)
      .with_connection_window(262_144)
      .with_stream_window(131_072)
      .with_stream_update_threshold(32_768)
      .with_connection_update_threshold(32_768);
    let mut packets =
      Packets::with_reserved(false, limits, VERSION_1, 8, Some(1_200), Global).ok()?;
    let [now, next] = [HollowKeys::new(1), HollowKeys::new(2)];
    packets.levels_mut().install_data(now, now, next, u64::MAX);
    packets.levels_mut().complete();
    packets.levels_mut().confirm();
    let stream_id = StreamId::from_parts(0, true, StreamDir::Uni)?;
    let mut needed = Needed::default();
    packets
      .streams_mut()
      .make_room(&mut needed, stream_id, 0, 131_072)
      .ok()?;

    // 1-RTT short header (1 + 8 + 4 = 13B) + STREAM(0x0c, id=2, 8B offset, 1413B data) + 16B tag = 1452B.
    let mut pkt = [0x5au8; 1_452];
    if let Some(cid) = pkt.get_mut(1..9) {
      cid.fill(0x11);
    }
    if let Some(head) = pkt.get_mut(13..15) {
      head.copy_from_slice(&[0x0c, 0x02]);
    }
    Some(Self {
      packets,
      pkt,
      next_pn: 40_000,
      next_offset: 0,
      now_ns: 1_000_000,
    })
  }

  /// Processes `n` 1,452-octet 1-RTT packets through `next -> open -> read -> act -> note`.
  pub fn run_receive(&mut self, n: usize) -> usize {
    const CHUNK_LEN: usize = 1_452 - 23 - 16;
    let mut control = EmptyControl;
    let mut taken = 0usize;
    let mut ctrl_buf = [0u8; 64];
    let mut ack_buf = [0u8; 64];

    for _ in 0..n {
      let pn = self.next_pn;
      self.next_pn = pn.saturating_add(1);
      let off = self.next_offset;
      self.next_offset = off.saturating_add(CHUNK_LEN as u64);
      self.now_ns = self.now_ns.saturating_add(100_000);
      let now = Time::from_nanos(self.now_ns);

      // Populate 8-byte varint offset, masked 4-byte PN, first byte, and Hollow tag.
      let off_bytes = (0xc000_0000_0000_0000u64 | off).to_be_bytes();
      if let Some(slot) = self.pkt.get_mut(15..23) {
        slot.copy_from_slice(&off_bytes);
      }
      // HollowKeys mask is pkt[13..18] = [0x0c, 0x02, off_bytes[0], off_bytes[1], off_bytes[2]].
      let mask0 = 0x0cu8;
      let mask_pn = u32::from_be_bytes([0x02, off_bytes[0], off_bytes[1], off_bytes[2]]);
      if let Some(first) = self.pkt.first_mut() {
        *first = 0x43 ^ (mask0 & 0x1f);
      }
      let pn_masked = ((pn as u32) ^ mask_pn).to_be_bytes();
      if let Some(slot) = self.pkt.get_mut(9..13) {
        slot.copy_from_slice(&pn_masked);
      }
      let tag = ((1u128 << 64) | u128::from(pn)).to_le_bytes();
      if let Some(slot) = self.pkt.get_mut(1_436..1_452) {
        slot.copy_from_slice(&tag);
      }

      if let Some(Next::Packet(cut)) = self.packets.next(&self.pkt)
        && let Some(pkt_slice) = self.pkt.get_mut(..cut.len)
        && let Opening::Open {
          number,
          generation,
          payload,
        } = self.packets.open(now, &cut, pkt_slice)
        && let Some(plain) = pkt_slice.get(payload)
        && let Ok(reading) = self.packets.read(cut.kind, plain)
      {
        let arrived = Arrived {
          at: now,
          now,
          kind: cut.kind,
          number,
          generation,
          is_confirmed: true,
        };
        if let Ok(iter) = decode_payload(plain) {
          for frame in iter.flatten() {
            let _ = self
              .packets
              .act(&arrived, &frame, &mut control, &mut |lent| {
                if let Lent::Stream(p) = lent {
                  let l = p.octets.len();
                  taken = taken.saturating_add(l);
                  l
                } else {
                  0
                }
              });
          }
        }
        self
          .packets
          .note(&arrived, reading.asks, EcnCodepoint::NotEct);
      }

      if self.packets.streams().has_control() {
        let mut items = [Item::Window; 4];
        let mut count = 0usize;
        let _ = self
          .packets
          .streams_mut()
          .write_control(&mut ctrl_buf, |it| {
            if let Some(slot) = items.get_mut(count) {
              *slot = it;
              count = count.saturating_add(1);
              true
            } else {
              false
            }
          });
        for &it in items.get(..count).unwrap_or(&[]) {
          self.packets.streams_mut().settle(it, Fate::Acked);
        }
      }
      if self.packets.received().should_ack(Space::Data, now)
        && let Some((_, Some(largest))) =
          self
            .packets
            .received_mut()
            .write(Space::Data, now, ack_buf.len(), 0, &mut ack_buf)
      {
        self.packets.received_mut().ack_acked(Space::Data, largest);
      }
    }
    taken
  }
}

/// Pre-reserved ACK-alone packet build/seal benchmark (`quic_packet_ack_alone_1000`).
pub struct BenchPacketAckAlone {
  packets: Packets<Hollow, BenchPacketSlice, Global>,
  peer_id: ConnectionId,
  our_id: ConnectionId,
  now_ns: u64,
  rx_pn: u64,
  out: [u8; 128],
}

impl BenchPacketAckAlone {
  /// Pre-allocates packet-layer state with 1-RTT hollow keys for ACK-only emission.
  pub fn new() -> Option<Self> {
    let limits = Limits::new()
      .with_max_packets_in_flight(16)
      .with_max_items(32)
      .with_max_chunks(4)
      .with_max_datagrams(0);
    let mut packets = Packets::with_reserved(true, limits, VERSION_1, 8, None, Global).ok()?;
    let [now, next] = [HollowKeys::new(1), HollowKeys::new(2)];
    packets.levels_mut().install_data(now, now, next, u64::MAX);
    packets.levels_mut().complete();
    packets.levels_mut().confirm();
    packets
      .recovery_mut()
      .set_next_pn_for_bench(Space::Data, 40_000, None);
    let peer_id = ConnectionId::from_slice(&[0x22; 8]).ok()?;
    let our_id = ConnectionId::from_slice(&[0x11; 8]).ok()?;
    Some(Self {
      packets,
      peer_id,
      our_id,
      now_ns: 1_000_000,
      rx_pn: 40_000,
      out: [0u8; 128],
    })
  }

  /// Inserts two in-order packets and builds + seals one ACK-only 1-RTT packet, `n` times.
  pub fn run_ack_alone(&mut self, n: usize) -> usize {
    let mut control = EmptyControl;
    let ask = Ask {
      kind: PacketType::OneRtt,
      to: self.peer_id,
      from: self.our_id,
      token: &[],
      why: Why::AckAlone,
      purpose: Purpose::Traffic,
      path_probe: false,
      is_confirmed: true,
      spin: false,
      must_pad: false,
    };
    let mut total = 0usize;
    for _ in 0..n {
      let pn0 = self.rx_pn;
      let pn1 = pn0.saturating_add(1);
      self.rx_pn = pn0.saturating_add(2);
      self.now_ns = self.now_ns.saturating_add(1_000_000);
      let t0 = Time::from_nanos(self.now_ns);
      let t1 = t0.saturating_add(Duration::from_micros(200));
      let _ = self
        .packets
        .received_mut()
        .insert(Space::Data, t0, pn0, true, EcnCodepoint::NotEct);
      let _ = self
        .packets
        .received_mut()
        .insert(Space::Data, t1, pn1, true, EcnCodepoint::NotEct);
      if let Some(draft) = self.packets.build(t1, &ask, &mut control, &mut self.out, 0)
        && self
          .packets
          .seal(t1, &draft, false, &mut control, &mut self.out)
          .is_ok()
      {
        total = total.saturating_add(draft.sealed_len());
        self.packets.received_mut().ack_acked(Space::Data, pn1);
      }
    }
    total
  }
}
