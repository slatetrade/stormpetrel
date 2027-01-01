//! Benchmark hooks for private `recovery` and `received` modules (W12 perf).
//! Doc-hidden and exempt from semver.

use core::time::Duration;
use std::alloc::Global;

use crate::{
  frame::{AckFrame, AckRange, Frame, decode_frame, encode_ack},
  limits::Limits,
  received::{EcnCodepoint, Received, Space},
  recovery::{Recovery, Room, Sent},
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
