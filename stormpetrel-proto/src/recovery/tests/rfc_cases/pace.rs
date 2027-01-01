use super::super::super::{Fate, Recovery, Room, pace::Pacer};
use super::super::{collect_fates, ms, pkt};
use super::{ack_ranges_at, rec_with};
use crate::{
  limits::{CongestionAlgorithm, Limits},
  received::Space,
};
use core::time::Duration;
use std::vec::Vec;

#[test]
fn pacer_capacity_saturation_refill_rate_and_cwnd_clamp() {
  let d = 1_200u64;
  let srtt = Duration::from_millis(100);

  // 1. Burst capacity initializes to clamp(window * 10 ms / srtt, 10 * d, 256 * d)
  //    and initial tokens match capacity.
  let mut p = Pacer::new(d);
  assert_eq!(p.tokens(), 10 * d);
  assert_eq!(Pacer::cap(12_000, srtt, d), 10 * d);
  assert_eq!(Pacer::cap(240_000, srtt, d), 24_000);
  assert_eq!(Pacer::cap(100_000_000, srtt, d), 256 * d);
  assert_eq!(p.check(ms(0), 240_000, srtt, d), Ok(24_000));
  assert_eq!(p.tokens(), 24_000);

  // 2. Sending deducts bytes and saturates at zero on u64::MAX without underflow or panic.
  p.on_sent(ms(0), 1_200, 240_000, srtt, d);
  assert_eq!(p.tokens(), 22_800);
  p.on_sent(ms(0), u64::MAX, 240_000, srtt, d);
  assert_eq!(p.tokens(), 0);

  // 3. Refills at 1.25 * window / srtt (300_000 B / 100 ms = 3_000 B/ms) capped at 24_000:
  //    after 4 ms -> 12_000 B; after 20 ms -> capped at 24_000 B.
  assert_eq!(p.check(ms(4), 240_000, srtt, d), Ok(12_000));
  assert_eq!(p.check(ms(20), 240_000, srtt, d), Ok(24_000));

  // 4. Reducing cwnd immediately lowers capacity and clamps accumulated tokens to new cap.
  assert_eq!(p.check(ms(20), 120_000, srtt, d), Ok(12_000));
  assert_eq!(p.tokens(), 12_000);

  // 5. Zero RTT and backward timestamp complete cleanly without division by zero or underflow.
  let mut p_edge = Pacer::new(d);
  assert_eq!(
    p_edge.check(ms(100), 120_000, Duration::ZERO, d),
    Ok(256 * d)
  );
  p_edge.on_sent(ms(50), 1_200, 120_000, srtt, d);
  assert_eq!(p_edge.tokens(), 10_800);
  p_edge.on_sent(ms(40), 1_200, 120_000, srtt, d);
  assert_eq!(p_edge.tokens(), 9_600);
}

#[test]
fn pacer_spreads_1_25_cwnd_over_srtt_and_defers_past_now() {
  let d = 1_200u64;
  let srtt = Duration::from_millis(100);

  // 1. Pacer spreads 1.25 * cwnd bytes across one srtt (w = 96_000 -> 1.25 * w = 120_000 B
  //    = 10 bursts of 10 packets spaced by exact 10 ms).
  let mut p = Pacer::new(d);
  let w = 96_000u64;
  for _ in 0..10 {
    assert!(p.check(ms(0), w, srtt, d).is_ok());
    p.on_sent(ms(0), d, w, srtt, d);
  }
  let mut now = ms(0);
  let mut sent = 0u64;
  let target = w * 5 / 4; // 120_000
  while sent < target {
    match p.check(now, w, srtt, d) {
      Ok(_) => {
        if sent < target - 10 * d {
          assert!(now < ms(100));
        }
        p.on_sent(now, d, w, srtt, d);
        sent += d;
      }
      Err(until) => {
        assert!(until > now);
        now = until;
      }
    }
  }
  assert_eq!(now, ms(100));

  // 2. Sending after the scheduled wait already passed advances next wait from now, not the past.
  let Err(scheduled) = p.check(now, w, srtt, d) else {
    panic!("bucket must be drained");
  };
  let late_now = scheduled.saturating_add(Duration::from_millis(50));
  for _ in 0..10 {
    assert!(p.check(late_now, w, srtt, d).is_ok());
    p.on_sent(late_now, d, w, srtt, d);
  }
  let Err(next_wait) = p.check(late_now, w, srtt, d) else {
    panic!("bucket must be drained again");
  };
  assert!(next_wait > late_now);

  // 3. Exact 1 ms computed wait defers send past now (window = 2_457_600, srtt = 10 ms ->
  //    cap = 256 * 1_200 = 307_200, wait = 307_200 * 4 * 10 ms / (5 * 2_457_600) = 1 ms).
  let mut p_1ms = Pacer::new(d);
  let w_1ms = 2_457_600u64;
  let rtt_10ms = Duration::from_millis(10);
  for _ in 0..256 {
    assert!(p_1ms.check(ms(10), w_1ms, rtt_10ms, d).is_ok());
    p_1ms.on_sent(ms(10), d, w_1ms, rtt_10ms, d);
  }
  assert_eq!(p_1ms.check(ms(10), w_1ms, rtt_10ms, d), Err(ms(11)));

  // 4. High BDP burst drains the 256-packet cap and advances scheduled send time past start.
  let mut p_hi = Pacer::new(d);
  let mut hi_now = ms(0);
  for _ in 0..300 {
    match p_hi.check(hi_now, 10_000_000, rtt_10ms, d) {
      Ok(_) => p_hi.on_sent(hi_now, d, 10_000_000, rtt_10ms, d),
      Err(until) => {
        assert!(until > hi_now);
        hi_now = until;
        p_hi.on_sent(hi_now, d, 10_000_000, rtt_10ms, d);
      }
    }
  }
  assert!(hi_now > ms(0));

  // 5. End-to-end Recovery from idle: initial 10-packet burst immediate, then non-zero
  //    pacing delay until cwnd is exhausted (Room::Window).
  let limits = Limits::new()
    .with_congestion(CongestionAlgorithm::NewReno)
    .with_max_packets_in_flight(64)
    .with_max_items(128);
  let mut rec = Recovery::<u32>::with_reserved(true, limits, std::alloc::Global).expect("reserve");
  // Establish 100 ms RTT and grow cwnd to 20 packets (24_000 B).
  let mut lo = 0u64;
  let mut hi = 0u64;
  for k in 0..10u64 {
    let pn = rec.sent(ms(0), Space::Data, pkt(1_200, true));
    if k == 0 {
      lo = pn;
    }
    hi = pn;
  }
  ack_ranges_at(
    &mut rec,
    ms(100),
    Space::Data,
    &[(lo, hi)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rec.window(), 24_000);

  let start = ms(500);
  for _ in 0..10 {
    assert!(matches!(
      rec.room(start, Space::Data, true),
      Room::Octets(_)
    ));
    let _ = rec.sent(start, Space::Data, pkt(1_200, true));
  }
  let Room::Pace(wake) = rec.room(start, Space::Data, true) else {
    panic!("expected Room::Pace after 10-packet initial burst");
  };
  assert!(wake > start);
  for _ in 0..10 {
    assert!(matches!(rec.room(wake, Space::Data, true), Room::Octets(_)));
    let _ = rec.sent(wake, Space::Data, pkt(1_200, true));
  }
  assert_eq!(rec.room(wake, Space::Data, true), Room::Window);
}

#[test]
fn pacer_refill_respects_cwnd_cancel_uncharged_and_ack_reopens_budget() {
  let mut rec = rec_with(true, CongestionAlgorithm::NewReno);
  let mut pns = Vec::new();
  for _ in 0..10 {
    assert!(matches!(
      rec.room(ms(0), Space::Data, true),
      Room::Octets(_)
    ));
    pns.push(rec.sent(ms(0), Space::Data, pkt(1_200, true)));
  }
  assert_eq!(rec.in_flight(), 12_000);

  // Refilling the pacer bucket over 5 seconds still cannot bypass cwnd.
  assert_eq!(rec.room(ms(5_000), Space::Data, true), Room::Window);

  // Cancelling an unsubmitted packet does not charge congestion control or alter in_flight.
  assert!(rec.item(Space::Data, 7));
  let mut cancelled = Vec::new();
  rec.cancel_pending(Space::Data, collect_fates(&mut cancelled));
  assert_eq!(cancelled, [(7, Fate::Lost)]);
  assert_eq!(rec.in_flight(), 12_000);
  assert_eq!(rec.room(ms(5_000), Space::Data, true), Room::Window);

  // Acknowledging one MSS packet (1_200 B) in slow start drops in_flight to 10_800
  // and grows cwnd to 13_200, reopening exact 2 * MSS (2_400 B) of send budget.
  ack_ranges_at(
    &mut rec,
    ms(5_020),
    Space::Data,
    &[(pns[0], pns[0])],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rec.in_flight(), 10_800);
  assert_eq!(rec.window(), 13_200);
  assert_eq!(rec.room(ms(5_020), Space::Data, true), Room::Octets(2_400));
}
