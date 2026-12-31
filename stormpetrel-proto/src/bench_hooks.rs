//! Benchmark hooks for private `recovery`, `received` and `keys` modules (W12 perf).
//! Doc-hidden and exempt from semver.

use core::time::Duration;
use std::alloc::Global;

use crate::{
  cid::ConnectionId,
  frame::AckFrame,
  keys::{
    hollow::{Hollow, HollowKeys},
    levels::Levels,
    protect::Purpose,
  },
  limits::Limits,
  packet::{PacketType, ShortHeader},
  packet_number,
  received::{EcnCodepoint, Received, Space},
  recovery::{Recovery, Sent},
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
