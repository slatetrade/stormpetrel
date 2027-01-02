//! Benchmark hooks for private `recovery`, `received` and `keys` modules (W12 perf).
//! Doc-hidden and exempt from semver.

use core::time::Duration;
use std::{alloc::Global, vec::Vec};

use crate::{
  cid::ConnectionId,
  frame::{AckFrame, AckRange, Frame, StreamDir, StreamFrame, decode_frame, encode_ack},
  keys::{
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
