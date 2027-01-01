//! Internal hooks exercising Q2 state machines over a caller-supplied
//! `Allocator` for the zero-global-allocation arena gate test.
//! Doc-hidden and exempt from semver.

use core::time::Duration;
use std::alloc::Allocator;

use crate::{
  frame::{AckRange, EcnCounts, Frame, decode_frame, encode_ack},
  limits::{CongestionAlgorithm, Limits},
  received::{EcnCodepoint, Received, Space},
  recovery::{Recovery, Sent, View},
  time::Time,
};

const MS: u64 = 1_000_000;
const TWO_MS: u64 = 2 * MS;
const TEN_MS: u64 = 10 * MS;
const TWO_HUNDRED_MS: u64 = 200 * MS;

/// Runs a full Q2 recovery + received-packet lifecycle over `alloc` (both
/// pre-reserved via `with_reserved` and lazily growing via `new_in`), without
/// touching the global allocator.
///
/// Returns `Ok(reserved_bound_octets)` on success, or `Err(reason)` if any
/// invariant or allocation failed.
pub fn exercise_q2_in<A: Allocator + Clone>(alloc: A) -> Result<usize, &'static str> {
  let limits = Limits::new()
    .with_congestion(CongestionAlgorithm::Cubic)
    .with_max_packets_in_flight(32)
    .with_max_items(64);
  let bound = limits.recovery_memory::<u32>().octets();

  // 1. Pre-reserved recovery over the caller's allocator.
  let mut rec = Recovery::<u32, A>::with_reserved(true, limits, alloc.clone())
    .map_err(|_| "with_reserved failed on static arena")?;
  drive_recovery(&mut rec)?;

  // 2. Lazily growing recovery over the caller's allocator.
  let mut lazy = Recovery::<u32, A>::new_in(false, limits, alloc);
  drive_recovery(&mut lazy)?;

  // 3. Received packet tracking (stack-only, zero allocations).
  let mut rx = Received::new(Space::Data);
  let mut ack_buf = [0u8; 64];
  for pn in 0..40u64 {
    let t = Time::from_nanos(pn.saturating_mul(TWO_MS));
    if !rx.insert(t, pn, true, EcnCodepoint::Ect0) {
      return Err("Received::insert rejected fresh packet");
    }
    #[cfg(feature = "simulation")]
    if rx.check().is_err() {
      return Err("Received::check failed during arena gate");
    }
    if rx.should_ack(t)
      && let Some((written, largest)) = rx.write(t, ack_buf.len(), &mut ack_buf)
    {
      if written == 0 {
        return Err("Received::write wrote 0 bytes");
      }
      rx.ack_acked(largest);
    }
  }
  #[cfg(feature = "simulation")]
  {
    let _ = rx.digest();
    let _ = rx.marks();
  }

  Ok(bound)
}

fn drive_recovery<A: Allocator>(rec: &mut Recovery<u32, A>) -> Result<(), &'static str> {
  let info = Sent {
    size: 1_200,
    eliciting: true,
    padded: false,
    ecn: true,
    path_probe: false,
  };
  let mut ack_buf = [0u8; 64];
  let mut settled = 0u32;

  for i in 0..16u32 {
    let t = Time::from_nanos(u64::from(i).saturating_add(1).saturating_mul(TEN_MS));
    let _ = rec.room(t, Space::Data, true);
    if !rec.item(Space::Data, i.saturating_add(1)) {
      return Err("Recovery::item failed within limits");
    }
    let _ = rec.sent(t, Space::Data, info);
    #[cfg(feature = "simulation")]
    if rec.check().is_err() {
      return Err("Recovery::check failed after sent");
    }
  }

  // Acknowledge packets 12..=15 -> settles 12..=15 as Acked and 0..=11 as Lost.
  let range = AckRange::new(12, 15).map_err(|_| "invalid ack range")?;
  let ecn = EcnCounts::new(4, 0, 0).ok();
  let ack_len = encode_ack(0, &[range], ecn, &mut ack_buf).map_err(|_| "encode_ack failed")?;
  let ack_slice = ack_buf.get(..ack_len).ok_or("ack slice out of bounds")?;
  let (_, Frame::Ack(ack)) = decode_frame(ack_slice).map_err(|_| "decode_frame failed")? else {
    return Err("expected ACK frame");
  };
  rec
    .handle_ack(
      Time::from_nanos(TWO_HUNDRED_MS),
      Space::Data,
      &ack,
      Duration::from_millis(1),
      true,
      |_, _| {
        settled = settled.saturating_add(1);
      },
    )
    .map_err(|_| "handle_ack failed")?;

  let view = View {
    client: true,
    confirmed: true,
    keys: [false, false, true],
    waiting: [None, None],
    heard: Time::from_nanos(TWO_HUNDRED_MS),
    may_send: true,
  };
  if let Some(due) = rec.deadline(&view) {
    let _ = rec.handle_deadline(due, &view, |_, _| {
      settled = settled.saturating_add(1);
    });
  }
  if !rec.probe(Space::Data, false, |_, _| {
    settled = settled.saturating_add(1);
  }) {
    return Err("probe reported no room on non-empty ring");
  }
  rec.discard(Space::Data, |_, _| {
    settled = settled.saturating_add(1);
  });
  if settled != 16 || rec.in_flight() != 0 {
    return Err("items not settled cleanly in arena gate");
  }
  #[cfg(feature = "simulation")]
  {
    rec.check().map_err(|_| "Recovery::check failed at end")?;
    let _ = rec.digest();
    let _ = rec.marks();
  }
  Ok(())
}

/// Returns `true` when `Recovery::probe` reports `false` on an empty ring
/// whose allocator refuses allocation.
pub fn probe_refuses_when_empty_ring_oom<A: Allocator + Clone>(alloc: A) -> bool {
  let mut rec = Recovery::<u32, A>::new_in(true, Limits::new(), alloc);
  let mut settled = 0usize;
  let ok = rec.probe(Space::Data, false, |_, _| {
    settled = settled.saturating_add(1);
  });
  !ok && settled == 0 && rec.in_flight() == 0
}
