use super::super::super::{
  Fate, INITIAL_DATAGRAM, INITIAL_RTT, INITIAL_RTT_VAR, Owed, Recovery, Sent, congestion::Cubic,
};
use super::super::{Rng, collect_fates, ms, pkt};
use super::{
  ack_ranges_at, confirmed_view, ecn_pkt, establish_rtt, padded_non_eliciting, path_probe_pkt,
  rec_with, unconfirmed_view,
};
use crate::{
  error::TransportError, frame::EcnCounts, limits::CongestionAlgorithm, received::Space, time::Time,
};
use core::time::Duration;
use std::vec::Vec;

// ============================================================================
// Section 4: RTT Estimation & ECN Validation (Recovery)
// ============================================================================

#[test]
fn initial_rtt_and_per_space_pto_before_first_sample() {
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
  rec.set_peer_max_ack_delay(Duration::from_millis(40));
  assert_eq!(rec.rtt(), INITIAL_RTT);
  assert_eq!(rec.rtt_var(), INITIAL_RTT_VAR);
  assert_eq!(rec.min_rtt(), None);
  assert_eq!(rec.latest_rtt(), Duration::ZERO);

  // Initial PTO = 333 + 4 * 166.5 = 999 ms (excludes peer max_ack_delay).
  let _ = rec.sent(ms(100), Space::Initial, pkt(1_200, true));
  let v_init = unconfirmed_view(true, [true, false, false]);
  assert_eq!(rec.deadline(&v_init), Some(ms(1_099)));

  // Handshake PTO = 999 ms (excludes peer max_ack_delay).
  let _ = rec.sent(ms(200), Space::Handshake, pkt(1_200, true));
  let v_hs = unconfirmed_view(true, [false, true, false]);
  assert_eq!(rec.deadline(&v_hs), Some(ms(1_199)));

  // Confirmed Data PTO = 999 + 40 = 1,039 ms.
  let _ = rec.sent(ms(300), Space::Data, pkt(1_200, true));
  let v_data = confirmed_view(true);
  assert_eq!(rec.deadline(&v_data), Some(ms(1_339)));
}

#[test]
fn rtt_first_sample_ignores_ack_delay_and_enables_persistent_congestion() {
  let mut rec = rec_with(true, CongestionAlgorithm::NewReno);
  let view = confirmed_view(true);
  assert_eq!(rec.min_rtt(), None);
  assert_eq!(rec.latest_rtt(), Duration::ZERO);

  // First sample: 100 ms with 40 ms ack_delay -> delay ignored; min=latest=smoothed=100 ms,
  // rtt_var=50 ms, and no loss timer armed.
  let p0 = rec.sent(ms(0), Space::Data, pkt(1_200, true));
  ack_ranges_at(
    &mut rec,
    ms(100),
    Space::Data,
    &[(p0, p0)],
    None,
    Duration::from_millis(40),
    true,
  )
  .unwrap();
  assert_eq!(rec.min_rtt(), Some(Duration::from_millis(100)));
  assert_eq!(rec.latest_rtt(), Duration::from_millis(100));
  assert_eq!(rec.rtt(), Duration::from_millis(100));
  assert_eq!(rec.rtt_var(), Duration::from_millis(50));
  assert_eq!(rec.deadline(&view), None);
}

#[test]
fn rtt_subsequent_ewma_min_rtt_exact_boundary_and_initial_lower_sample() {
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
  rec.set_peer_max_ack_delay(Duration::from_millis(25));

  // Sample 1: 100 ms.
  let p0 = rec.sent(ms(0), Space::Data, pkt(1_200, true));
  ack_ranges_at(
    &mut rec,
    ms(100),
    Space::Data,
    &[(p0, p0)],
    None,
    Duration::from_millis(20),
    true,
  )
  .unwrap();

  // Sample 2: latest=140 ms, delay=20 ms -> 140-20=120 >= min(100).
  // latest_rtt stays raw (140 ms); smoothed=(7*100+120)/8=102.5 ms; var=(3*50+20)/4=42.5 ms.
  let p1 = rec.sent(ms(200), Space::Data, pkt(1_200, true));
  ack_ranges_at(
    &mut rec,
    ms(340),
    Space::Data,
    &[(p1, p1)],
    None,
    Duration::from_millis(20),
    true,
  )
  .unwrap();
  assert_eq!(rec.latest_rtt(), Duration::from_millis(140));
  assert_eq!(rec.min_rtt(), Some(Duration::from_millis(100)));
  assert_eq!(rec.rtt(), Duration::from_nanos(102_500_000));
  assert_eq!(rec.rtt_var(), Duration::from_nanos(42_500_000));

  // Sample 3: latest=110 ms, delay=20 ms -> 110-20=90 < min(100) -> delay ignored!
  // smoothed=(7*102.5+110)/8=103.4375 ms; var=(3*42.5+7.5)/4=33.75 ms.
  let p2 = rec.sent(ms(400), Space::Data, pkt(1_200, true));
  ack_ranges_at(
    &mut rec,
    ms(510),
    Space::Data,
    &[(p2, p2)],
    None,
    Duration::from_millis(20),
    true,
  )
  .unwrap();
  assert_eq!(rec.latest_rtt(), Duration::from_millis(110));
  assert_eq!(rec.min_rtt(), Some(Duration::from_millis(100)));
  assert_eq!(rec.rtt(), Duration::from_nanos(103_437_500));
  assert_eq!(rec.rtt_var(), Duration::from_nanos(33_750_000));

  // Sample 4: lower sample 80 ms with delay=10 ms -> lowers min_rtt to 80 ms,
  // 80-10 < 80 so delay not subtracted.
  let p3 = rec.sent(ms(600), Space::Data, pkt(1_200, true));
  ack_ranges_at(
    &mut rec,
    ms(680),
    Space::Data,
    &[(p3, p3)],
    None,
    Duration::from_millis(10),
    true,
  )
  .unwrap();
  assert_eq!(rec.min_rtt(), Some(Duration::from_millis(80)));
  assert_eq!(rec.rtt(), Duration::from_nanos(100_507_812));
  assert_eq!(rec.rtt_var(), Duration::from_nanos(31_171_875));

  // Confirm Application Data PTO uses updated smoothed_rtt, rtt_var, and peer_max_ack_delay.
  let _p4 = rec.sent(ms(700), Space::Data, pkt(1_200, true));
  let expected_pto = Duration::from_nanos(100_507_812)
    + Duration::from_nanos(31_171_875 * 4)
    + Duration::from_millis(25);
  assert_eq!(
    rec.deadline(&confirmed_view(true)),
    Some(ms(700).saturating_add(expected_pto))
  );

  // Exact boundary latest_rtt == min_rtt + ack_delay (150 == 100 + 50): ack_delay IS subtracted.
  let mut r_eq = rec_with(true, CongestionAlgorithm::Cubic);
  r_eq.set_peer_max_ack_delay(Duration::from_millis(50));
  let q0 = r_eq.sent(ms(0), Space::Data, pkt(1_200, true));
  ack_ranges_at(
    &mut r_eq,
    ms(100),
    Space::Data,
    &[(q0, q0)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  let q1 = r_eq.sent(ms(200), Space::Data, pkt(1_200, true));
  ack_ranges_at(
    &mut r_eq,
    ms(350),
    Space::Data,
    &[(q1, q1)],
    None,
    Duration::from_millis(50),
    true,
  )
  .unwrap();
  assert_eq!(r_eq.latest_rtt(), Duration::from_millis(150));
  assert_eq!(r_eq.rtt(), Duration::from_millis(100));
  assert_eq!(r_eq.rtt_var(), Duration::from_nanos(37_500_000));

  // Before confirmation, a lower Initial RTT sample with zero delay updates min_rtt and smoothed_rtt.
  let mut r_init = rec_with(true, CongestionAlgorithm::Cubic);
  let i0 = r_init.sent(ms(0), Space::Initial, pkt(1_200, true));
  ack_ranges_at(
    &mut r_init,
    ms(100),
    Space::Initial,
    &[(i0, i0)],
    None,
    Duration::ZERO,
    false,
  )
  .unwrap();
  let i1 = r_init.sent(ms(100), Space::Initial, pkt(1_200, true));
  ack_ranges_at(
    &mut r_init,
    ms(160),
    Space::Initial,
    &[(i1, i1)],
    None,
    Duration::ZERO,
    false,
  )
  .unwrap();
  assert_eq!(r_init.min_rtt(), Some(Duration::from_millis(60)));
  assert_eq!(r_init.rtt(), Duration::from_millis(95));
}

#[test]
fn rtt_duplicate_ack_leaves_all_estimates_and_timers_unchanged() {
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
  let _ = rec.sent(ms(0), Space::Data, pkt(1_200, true)); // pn 0
  let _ = rec.sent(ms(10), Space::Data, pkt(1_200, true)); // pn 1
  ack_ranges_at(
    &mut rec,
    ms(60),
    Space::Data,
    &[(1, 1)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();

  let view = confirmed_view(true);
  let srtt = rec.rtt();
  let var = rec.rtt_var();
  let latest = rec.latest_rtt();
  let min = rec.min_rtt();
  let dl = rec.deadline(&view);
  assert_eq!(rec.largest_acked(Space::Data), Some(1));

  // Duplicate ACK for pn 1 at a much later time changes none of the RTT estimates or deadline.
  ack_ranges_at(
    &mut rec,
    ms(500),
    Space::Data,
    &[(1, 1)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rec.rtt(), srtt);
  assert_eq!(rec.rtt_var(), var);
  assert_eq!(rec.latest_rtt(), latest);
  assert_eq!(rec.min_rtt(), min);
  assert_eq!(rec.deadline(&view), dl);
}

#[test]
fn ecn_validation_accepts_higher_ect0_delta_within_total_marked() {
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
  let _p0 = rec.sent(ms(0), Space::Data, ecn_pkt(1_200, true));
  let _p1 = rec.sent(ms(1), Space::Data, ecn_pkt(1_200, true));
  let p2 = rec.sent(ms(2), Space::Data, ecn_pkt(1_200, true));

  // Peer received 2 marked packets (prior ACK lost), now ACKs only pn 2 (newly_acked_marked = 1)
  // reporting ect0 = 2 (exceeds 1 newly acked, stays within 3 total sent).
  ack_ranges_at(
    &mut rec,
    ms(30),
    Space::Data,
    &[(p2, p2)],
    Some(EcnCounts::new(2, 0, 0).unwrap()),
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert!(rec.ecn_capable());

  // Validation succeeded: 3 subsequent PTOs without an ACK do not disable ECN.
  let _p3 = rec.sent(ms(40), Space::Data, ecn_pkt(1_200, true));
  let view = confirmed_view(true);
  for _ in 0..3 {
    let due = rec.deadline(&view).expect("pto deadline");
    let _ = rec.handle_deadline(due, &view, |_, _| {});
  }
  assert!(rec.ecn_capable());
}

#[test]
fn ecn_validation_failure_disables_permanently_across_invalid_inputs() {
  // Every invalid count combination fails ECN and stays disabled across subsequent valid ACKs.
  let cases: &[(Option<EcnCounts>, EcnCounts)] = &[
    (None, EcnCounts::new(2, 0, 0).unwrap()),
    (
      Some(EcnCounts::new(0, 1, 0).unwrap()),
      EcnCounts::new(2, 1, 0).unwrap(),
    ),
    (
      Some(EcnCounts::new(3, 0, 0).unwrap()),
      EcnCounts::new(4, 0, 0).unwrap(),
    ),
    (
      Some(EcnCounts::new(0, 0, 0).unwrap()),
      EcnCounts::new(2, 0, 0).unwrap(),
    ),
    (
      Some(EcnCounts::new(1, 0, 2).unwrap()),
      EcnCounts::new(2, 0, 2).unwrap(),
    ),
  ];

  for &(bad_ecn, later_good_ecn) in cases {
    let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
    let p0 = rec.sent(ms(0), Space::Data, ecn_pkt(1_200, true));
    let p1 = rec.sent(ms(1), Space::Data, ecn_pkt(1_200, true));
    ack_ranges_at(
      &mut rec,
      ms(20),
      Space::Data,
      &[(p0, p0)],
      bad_ecn,
      Duration::ZERO,
      true,
    )
    .unwrap();
    assert!(!rec.ecn_capable(), "bad_ecn={bad_ecn:?} must disable ECN");

    // Subsequent valid ECN counts on the same path must not re-enable ECN.
    ack_ranges_at(
      &mut rec,
      ms(40),
      Space::Data,
      &[(p1, p1)],
      Some(later_good_ecn),
      Duration::ZERO,
      true,
    )
    .unwrap();
    assert!(!rec.ecn_capable());
  }
}

#[test]
fn ecn_new_path_ect1_baseline_increase_fails_and_ce_triggers_congestion() {
  // 1. After new_path() with non-zero baseline ect1 = 1, an incremental ect1 increase
  //    (1 -> 2) fails validation on the new path.
  let mut r_fail = rec_with(true, CongestionAlgorithm::NewReno);
  let p0 = r_fail.sent(ms(0), Space::Data, ecn_pkt(1_200, true));
  ack_ranges_at(
    &mut r_fail,
    ms(20),
    Space::Data,
    &[(p0, p0)],
    Some(EcnCounts::new(0, 1, 0).unwrap()),
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert!(!r_fail.ecn_capable());

  r_fail.new_path();
  assert!(r_fail.ecn_capable());
  let p1 = r_fail.sent(ms(40), Space::Data, ecn_pkt(1_200, true));
  ack_ranges_at(
    &mut r_fail,
    ms(60),
    Space::Data,
    &[(p1, p1)],
    Some(EcnCounts::new(0, 2, 0).unwrap()),
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert!(!r_fail.ecn_capable());

  // 2. After new_path() with non-zero baseline ect1 = 1, unchanged ect1 = 1 with a new CE mark
  //    succeeds, validates ECN, and reports congestion.
  let mut r_ok = rec_with(true, CongestionAlgorithm::NewReno);
  let q0 = r_ok.sent(ms(0), Space::Data, ecn_pkt(1_200, true));
  ack_ranges_at(
    &mut r_ok,
    ms(20),
    Space::Data,
    &[(q0, q0)],
    Some(EcnCounts::new(0, 1, 0).unwrap()),
    Duration::ZERO,
    true,
  )
  .unwrap();
  r_ok.new_path();
  let w_new = r_ok.window();
  let q1 = r_ok.sent(ms(40), Space::Data, ecn_pkt(1_200, true));
  ack_ranges_at(
    &mut r_ok,
    ms(60),
    Space::Data,
    &[(q1, q1)],
    Some(EcnCounts::new(0, 1, 1).unwrap()),
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert!(r_ok.ecn_capable());
  assert_eq!(r_ok.window(), w_new / 2);

  // Confirm ECN is validated on the new path (survives 3 PTOs).
  let _q2 = r_ok.sent(ms(70), Space::Data, ecn_pkt(1_200, true));
  let view = confirmed_view(true);
  for _ in 0..3 {
    let due = r_ok.deadline(&view).expect("pto deadline");
    let _ = r_ok.handle_deadline(due, &view, |_, _| {});
  }
  assert!(r_ok.ecn_capable());
}

#[test]
fn ecn_ce_congestion_and_reordered_ack_preserves_baseline() {
  let mut rec = rec_with(true, CongestionAlgorithm::NewReno);
  let w0 = rec.window();
  let p0 = rec.sent(ms(9), Space::Data, ecn_pkt(1_200, true));
  let p1 = rec.sent(ms(10), Space::Data, ecn_pkt(1_200, true));

  // ACK pn 1 at 30 ms (RTT = 20 ms, loss_delay = 22.5 ms; pn 0 age = 21 ms stays unsettled)
  // with ect0 = 1, ce = 1 -> congestion event cuts cwnd; baseline becomes (1, 0, 1).
  ack_ranges_at(
    &mut rec,
    ms(30),
    Space::Data,
    &[(p1, p1)],
    Some(EcnCounts::new(1, 0, 1).unwrap()),
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert!(rec.ecn_capable());
  assert_eq!(rec.window(), w0 / 2);

  // Reordered ACK for unsettled pn 0 with lower counts (0, 0, 0) does not raise largest_acked:
  // must neither fail ECN nor roll back the baseline counts.
  ack_ranges_at(
    &mut rec,
    ms(31),
    Space::Data,
    &[(p0, p0)],
    Some(EcnCounts::new(0, 0, 0).unwrap()),
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert!(rec.ecn_capable());

  // Third ACK for post-recovery pn 2 with ect0 = 2, ce = 1 (d_ect0 = 1, d_ce = 0):
  // if the reordered ACK had reset baseline ce to 0, this would falsely cut cwnd again.
  let p2 = rec.sent(ms(40), Space::Data, ecn_pkt(1_200, true));
  ack_ranges_at(
    &mut rec,
    ms(60),
    Space::Data,
    &[(p2, p2)],
    Some(EcnCounts::new(2, 0, 1).unwrap()),
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert!(rec.ecn_capable());
  assert_eq!(rec.window(), w0 / 2);
}

#[test]
fn ecn_invalid_ect1_fails_validation_without_ce_congestion_event() {
  for alg in [CongestionAlgorithm::NewReno, CongestionAlgorithm::Cubic] {
    let mut rec = rec_with(true, alg);
    let w0 = rec.window();
    let p0 = rec.sent(ms(0), Space::Data, ecn_pkt(1_200, true));
    ack_ranges_at(
      &mut rec,
      ms(20),
      Space::Data,
      &[(p0, p0)],
      Some(EcnCounts::new(0, 1, 1).unwrap()),
      Duration::ZERO,
      true,
    )
    .unwrap();
    assert!(!rec.ecn_capable());
    assert_eq!(rec.window(), w0);
    assert_eq!(rec.ssthresh(), u64::MAX);
  }
}

// ============================================================================
// Section 5: Loss Detection, PTO Timers & Space Discard (Recovery)
// ============================================================================

#[test]
fn loss_thresholds_packet_distance_and_time_delay_exact_boundaries() {
  // 1. 1s RTT -> loss_delay = 9/8 * 1s = 1,125 ms; time-threshold exact boundary.
  let mut r1 = rec_with(true, CongestionAlgorithm::Cubic);
  let _ = establish_rtt(&mut r1, Space::Data, ms(0), Duration::from_secs(1));
  assert!(r1.item(Space::Data, 1));
  let _p1 = r1.sent(ms(2_000), Space::Data, pkt(1_200, true));
  let p2 = r1.sent(ms(2_100), Space::Data, pkt(1_200, true));
  let log = ack_ranges_at(
    &mut r1,
    ms(3_100),
    Space::Data,
    &[(p2, p2)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert!(log.is_empty());
  let view = confirmed_view(true);
  assert_eq!(r1.deadline(&view), Some(ms(3_125)));

  let mut lost = Vec::new();
  let _ = r1.handle_deadline(
    Time::from_nanos(ms(3_125).as_nanos() - 1),
    &view,
    collect_fates(&mut lost),
  );
  assert!(lost.is_empty());
  let _ = r1.handle_deadline(ms(3_125), &view, collect_fates(&mut lost));
  assert_eq!(lost, [(1, Fate::Lost)]);

  // 2. loss_delay uses max(smoothed_rtt, latest_rtt) in both directions.
  // 2a. latest_rtt (160 ms) > smoothed_rtt (107.5 ms) -> loss_delay = 180 ms.
  let mut r_lat = rec_with(true, CongestionAlgorithm::Cubic);
  let _ = establish_rtt(&mut r_lat, Space::Data, ms(0), Duration::from_millis(100));
  let _q1 = r_lat.sent(ms(210), Space::Data, pkt(1_200, true));
  let q2 = r_lat.sent(ms(220), Space::Data, pkt(1_200, true));
  ack_ranges_at(
    &mut r_lat,
    ms(380),
    Space::Data,
    &[(q2, q2)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(r_lat.deadline(&view), Some(ms(390)));

  // 2b. smoothed_rtt (90 ms) > latest_rtt (20 ms) -> loss_delay = 101.25 ms.
  let mut r_sm = rec_with(true, CongestionAlgorithm::Cubic);
  let _ = establish_rtt(&mut r_sm, Space::Data, ms(0), Duration::from_millis(100));
  let _s1 = r_sm.sent(ms(200), Space::Data, pkt(1_200, true));
  let s2 = r_sm.sent(ms(250), Space::Data, pkt(1_200, true));
  ack_ranges_at(
    &mut r_sm,
    ms(270),
    Space::Data,
    &[(s2, s2)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(r_sm.deadline(&view), Some(Time::from_nanos(301_250_000)));

  // 3. kPacketThreshold == 3: distance 2 arms loss timer, distance 3 declares loss.
  let mut r_pkt = rec_with(true, CongestionAlgorithm::Cubic);
  let _ = establish_rtt(&mut r_pkt, Space::Data, ms(0), Duration::from_millis(80));
  assert!(r_pkt.item(Space::Data, 10));
  let _k1 = r_pkt.sent(ms(100), Space::Data, pkt(1_200, true)); // pn 1
  let _k2 = r_pkt.sent(ms(101), Space::Data, pkt(1_200, true)); // pn 2
  let k3 = r_pkt.sent(ms(102), Space::Data, pkt(1_200, true)); // pn 3
  let k4 = r_pkt.sent(ms(103), Space::Data, pkt(1_200, true)); // pn 4
  let l_dist2 = ack_ranges_at(
    &mut r_pkt,
    ms(182),
    Space::Data,
    &[(k3, k3)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert!(l_dist2.is_empty());
  assert_eq!(r_pkt.deadline(&view), Some(ms(190)));
  let l_dist3 = ack_ranges_at(
    &mut r_pkt,
    ms(183),
    Space::Data,
    &[(k4, k4)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(l_dist3, [(10, Fate::Lost)]);

  // 4. 1 ns RTT sample floors loss_delay at kGranularity (1 ms).
  let mut r_tiny = rec_with(true, CongestionAlgorithm::Cubic);
  let t0 = ms(10);
  let p0 = r_tiny.sent(t0, Space::Data, pkt(1_200, true));
  ack_ranges_at(
    &mut r_tiny,
    Time::from_nanos(t0.as_nanos() + 1),
    Space::Data,
    &[(p0, p0)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert!(r_tiny.item(Space::Data, 99));
  let _t1 = r_tiny.sent(ms(20), Space::Data, pkt(1_200, true));
  let t2 = r_tiny.sent(
    Time::from_nanos(ms(20).as_nanos() + 100),
    Space::Data,
    pkt(1_200, true),
  );
  let tiny_log = ack_ranges_at(
    &mut r_tiny,
    Time::from_nanos(ms(20).as_nanos() + 101),
    Space::Data,
    &[(t2, t2)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert!(tiny_log.is_empty());
  assert_eq!(r_tiny.deadline(&view), Some(ms(21)));
}

#[test]
fn loss_detection_retains_unlost_and_above_largest_and_arms_earliest() {
  let view = confirmed_view(true);

  // 1. Neither time nor packet threshold met -> zero loss and no congestion event.
  let mut r_none = rec_with(true, CongestionAlgorithm::NewReno);
  let _ = establish_rtt(&mut r_none, Space::Data, ms(0), Duration::from_millis(80));
  let w0 = r_none.window();
  assert!(r_none.item(Space::Data, 1));
  let _ = r_none.sent(ms(100), Space::Data, pkt(1_200, true));
  assert!(r_none.item(Space::Data, 2));
  let _ = r_none.sent(ms(105), Space::Data, pkt(1_200, true));
  assert!(r_none.item(Space::Data, 3));
  let p3 = r_none.sent(ms(110), Space::Data, pkt(1_200, true));
  let l0 = ack_ranges_at(
    &mut r_none,
    ms(185),
    Space::Data,
    &[(p3, p3)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(l0, [(3, Fate::Acked)]);
  assert_eq!(r_none.ssthresh(), u64::MAX);
  assert!(r_none.window() >= w0);

  // 2. Mixed flight: pn 1 loses by packet threshold, pn 2 and pn 3 stay armed at earliest
  //    (pn 2), and pn 5 (> largest_acked = 4) is never declared lost even far past loss_delay.
  let mut r = rec_with(true, CongestionAlgorithm::Cubic);
  let _ = establish_rtt(&mut r, Space::Data, ms(0), Duration::from_millis(80));
  assert!(r.item(Space::Data, 1));
  let _ = r.sent(ms(125), Space::Data, pkt(1_200, true)); // pn 1
  assert!(r.item(Space::Data, 2));
  let _ = r.sent(ms(126), Space::Data, pkt(1_200, true)); // pn 2
  assert!(r.item(Space::Data, 3));
  let _ = r.sent(ms(127), Space::Data, pkt(1_200, true)); // pn 3
  assert!(r.item(Space::Data, 4));
  let p4 = r.sent(ms(130), Space::Data, pkt(1_200, true)); // pn 4
  assert!(r.item(Space::Data, 5));
  let _ = r.sent(ms(135), Space::Data, pkt(1_200, true)); // pn 5 (> largest)

  let l1 = ack_ranges_at(
    &mut r,
    ms(210),
    Space::Data,
    &[(p4, p4)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(l1, [(1, Fate::Lost), (4, Fate::Acked)]);
  assert_eq!(r.deadline(&view), Some(ms(216)));

  let mut lost2 = Vec::new();
  let _ = r.handle_deadline(ms(216), &view, collect_fates(&mut lost2));
  assert_eq!(lost2, [(2, Fate::Lost)]);
  assert_eq!(r.deadline(&view), Some(ms(217)));

  // Advance far past loss_delay for pn 5: pn 3 (< 4) loses, pn 5 (> 4) stays in flight.
  let mut lost3 = Vec::new();
  let _ = r.handle_deadline(ms(500), &view, collect_fates(&mut lost3));
  assert_eq!(lost3, [(3, Fate::Lost)]);
  assert_eq!(r.in_flight(), 1_200);

  let dup = ack_ranges_at(
    &mut r,
    ms(600),
    Space::Data,
    &[(p4, p4)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert!(dup.is_empty());
  assert_eq!(r.in_flight(), 1_200);
}

#[test]
fn time_threshold_loss_and_subsequent_send_stay_consistent() {
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
  let _ = establish_rtt(&mut rec, Space::Data, ms(0), Duration::from_millis(40));
  let view = confirmed_view(true);

  assert!(rec.item(Space::Data, 1));
  let p1 = rec.sent(ms(100), Space::Data, pkt(1_000, true));
  assert!(rec.item(Space::Data, 2));
  let _p2 = rec.sent(ms(106), Space::Data, pkt(1_001, true));
  assert!(rec.item(Space::Data, 3));
  let p3 = rec.sent(ms(110), Space::Data, pkt(1_002, true));
  assert_eq!(rec.ring_packets_len(Space::Data), 3);
  assert_eq!(rec.in_flight(), 3_003);

  // ACK pn 1 and pn 3 at 150 ms (RTT stays 40 ms, loss_delay = 45 ms): pn 2 stays in flight
  // and arms the loss timer at 106 + 45 = 151 ms.
  let acked = ack_ranges_at(
    &mut rec,
    ms(150),
    Space::Data,
    &[(p3, p3), (p1, p1)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(acked, [(1, Fate::Acked), (3, Fate::Acked)]);
  assert_eq!(rec.in_flight(), 1_001);
  // Ring retains pn 2 (unsettled) and pn 3 (settled hole behind it) until pn 2 settles.
  assert_eq!(rec.ring_packets_len(Space::Data), 2);
  assert_eq!(rec.deadline(&view), Some(ms(151)));

  // Expiring the loss timer declares pn 2 lost without PTO probes and drains in_flight to 0.
  let mut log = Vec::new();
  let owed = rec.handle_deadline(ms(151), &view, collect_fates(&mut log));
  assert_eq!(owed, Owed::NONE);
  assert_eq!(rec.pto_count(), 0);
  assert_eq!(log, [(2, Fate::Lost)]);
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(rec.ring_packets_len(Space::Data), 0);
  assert_eq!(rec.deadline(&view), None);

  // Sending more packets after time-threshold loss stays consistent, and the already-lost
  // packet does not perturb the loss timer computed for newer packets.
  assert!(rec.item(Space::Data, 4));
  let _p4 = rec.sent(ms(201), Space::Data, pkt(1_200, true));
  assert!(rec.item(Space::Data, 5));
  let p5 = rec.sent(ms(205), Space::Data, pkt(1_200, true));
  let _ = ack_ranges_at(
    &mut rec,
    ms(245),
    Space::Data,
    &[(p5, p5)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rec.deadline(&view), Some(ms(246)));
  assert_eq!(rec.in_flight(), rec.debug_in_flight_sum());
  #[cfg(feature = "simulation")]
  rec.check().unwrap();
}

#[test]
fn handshake_loss_ignores_unacked_zero_rtt_data_packets() {
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
  let _ = establish_rtt(&mut rec, Space::Initial, ms(0), Duration::from_millis(40));

  // Send 0-RTT Data packets with no Data ACK ever received.
  assert!(rec.item(Space::Data, 900));
  let _d0 = rec.sent(ms(50), Space::Data, pkt(1_200, true));
  assert!(rec.item(Space::Data, 901));
  let _d1 = rec.sent(ms(51), Space::Data, pkt(1_200, true));

  // Arm Handshake time-threshold loss timer on HS pn 0.
  assert!(rec.item(Space::Handshake, 10));
  let _h0 = rec.sent(ms(62), Space::Handshake, pkt(1_200, true));
  assert!(rec.item(Space::Handshake, 11));
  let h1 = rec.sent(ms(65), Space::Handshake, pkt(1_200, true));
  let ack_log = ack_ranges_at(
    &mut rec,
    ms(105),
    Space::Handshake,
    &[(h1, h1)],
    None,
    Duration::ZERO,
    false,
  )
  .unwrap();
  assert_eq!(ack_log, [(11, Fate::Acked)]);

  // Expire Handshake loss timer at 200 ms (> 1.5 * RTT and > loss_delay for 0-RTT packets):
  // only Handshake pn 0 is declared lost; 0-RTT Data packets remain untouched in flight.
  let view = unconfirmed_view(true, [false, true, true]);
  let mut lost = Vec::new();
  let owed = rec.handle_deadline(ms(200), &view, collect_fates(&mut lost));
  assert_eq!(owed, Owed::NONE);
  assert_eq!(lost, [(10, Fate::Lost)]);
  assert_eq!(rec.ring_packets_len(Space::Data), 2);
  assert_eq!(rec.in_flight(), 2_400);
}

#[test]
fn slow_burst_below_pto_never_requeues_before_ack() {
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
  let view = confirmed_view(true);

  // No ACK ever received in Data: send 4 packets.
  for id in 1..=4u32 {
    assert!(rec.item(Space::Data, id));
    let _ = rec.sent(ms(u64::from(id)), Space::Data, pkt(1_200, true));
  }
  let pto_due = rec.deadline(&view).expect("data pto");
  assert_eq!(pto_due, ms(4 + 1_024));

  // Polling ticks below PTO never declares packets lost or fires probes.
  for tick in [50u64, 250, 600, 1_027] {
    let mut log = Vec::new();
    let owed = rec.handle_deadline(ms(tick), &view, collect_fates(&mut log));
    assert_eq!(owed, Owed::NONE);
    assert!(log.is_empty());
    assert_eq!(rec.pto_count(), 0);
  }
  assert_eq!(rec.in_flight(), 4 * 1_200);

  // Even when PTO expires with no ACK ever received, no packets are declared lost.
  let mut pto_log = Vec::new();
  let owed = rec.handle_deadline(pto_due, &view, collect_fates(&mut pto_log));
  assert_eq!(owed.get(Space::Data), 2);
  assert!(pto_log.is_empty());
  assert_eq!(rec.in_flight(), 4 * 1_200);

  // Acknowledging the burst settles all 4 items cleanly.
  let acked = ack_ranges_at(
    &mut rec,
    pto_due.saturating_add(Duration::from_millis(10)),
    Space::Data,
    &[(0, 3)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(
    acked,
    [
      (1, Fate::Acked),
      (2, Fate::Acked),
      (3, Fate::Acked),
      (4, Fate::Acked),
    ]
  );
  assert_eq!(rec.in_flight(), 0);
}

#[test]
fn handle_ack_removes_acked_resets_pto_gates_rtt_and_detects_loss() {
  let mut rec = rec_with(false, CongestionAlgorithm::Cubic);
  let view = confirmed_view(false);

  assert!(rec.item(Space::Data, 0));
  let _ = rec.sent(ms(0), Space::Data, pkt(1_000, true));
  for id in 1..4u32 {
    assert!(rec.item(Space::Data, id));
    let _ = rec.sent(ms(u64::from(id)), Space::Data, pkt(1_200, true));
  }
  let due = rec.deadline(&view).unwrap();
  let _ = rec.handle_deadline(due, &view, |_, _| {});
  assert_eq!(rec.pto_count(), 1);

  // ACK 1..=3 declares pn 0 lost immediately by packet threshold, settles 1..=3 Acked,
  // resets pto_count to 0 on peer-validated path, updates RTT, and empties the ring.
  let log = ack_ranges_at(
    &mut rec,
    ms(2_000),
    Space::Data,
    &[(1, 3)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(
    log,
    [
      (0, Fate::Lost),
      (1, Fate::Acked),
      (2, Fate::Acked),
      (3, Fate::Acked),
    ]
  );
  assert_eq!(rec.pto_count(), 0);
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(rec.ring_packets_len(Space::Data), 0);
  assert_eq!(rec.min_rtt(), Some(Duration::from_millis(1_997)));

  // Duplicate ACK 1..=3 declares zero additional loss and leaves pto_count and RTT unchanged.
  let dup = ack_ranges_at(
    &mut rec,
    ms(2_500),
    Space::Data,
    &[(1, 3)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert!(dup.is_empty());
  assert_eq!(rec.pto_count(), 0);
  assert_eq!(rec.min_rtt(), Some(Duration::from_millis(1_997)));

  // Acknowledging only a non-ack-eliciting packet does not update RTT.
  let p4 = rec.sent(ms(2_600), Space::Data, padded_non_eliciting(1_200));
  ack_ranges_at(
    &mut rec,
    ms(2_610),
    Space::Data,
    &[(p4, p4)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(rec.min_rtt(), Some(Duration::from_millis(1_997)));
}

#[test]
fn invalid_ack_preserves_armed_loss_timer_for_subsequent_expiry() {
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
  let _ = establish_rtt(&mut rec, Space::Data, ms(0), Duration::from_millis(40));
  let view = confirmed_view(true);

  assert!(rec.item(Space::Data, 1));
  let _p1 = rec.sent(ms(102), Space::Data, pkt(1_200, true));
  let skipped = rec.skip_next(Space::Data);
  assert_eq!(skipped, 2);
  let p3 = rec.sent(ms(105), Space::Data, pkt(1_200, true));

  ack_ranges_at(
    &mut rec,
    ms(145),
    Space::Data,
    &[(p3, p3)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rec.deadline(&view), Some(ms(147)));

  // Unsent packet number and range spanning skipped number both return ProtocolViolation
  // without disturbing the armed loss timer.
  assert_eq!(
    ack_ranges_at(
      &mut rec,
      ms(146),
      Space::Data,
      &[(99, 99)],
      None,
      Duration::ZERO,
      true
    ),
    Err(TransportError::ProtocolViolation)
  );
  assert_eq!(
    ack_ranges_at(
      &mut rec,
      ms(146),
      Space::Data,
      &[(1, 3)],
      None,
      Duration::ZERO,
      true
    ),
    Err(TransportError::ProtocolViolation)
  );
  assert_eq!(rec.deadline(&view), Some(ms(147)));

  // Subsequent loss timeout declares pn 1 lost cleanly.
  let mut lost = Vec::new();
  let _ = rec.handle_deadline(ms(147), &view, collect_fates(&mut lost));
  assert_eq!(lost, [(1, Fate::Lost)]);
  assert_eq!(rec.in_flight(), 0);
}

#[test]
fn mixed_packet_sequence_all_lost_on_much_later_ack() {
  let seeds = if cfg!(miri) { 4u64 } else { 24u64 };
  for seed in 0..seeds {
    let mut rng = Rng::new(seed ^ 0x270_0000);
    let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
    let _ = establish_rtt(&mut rec, Space::Data, ms(0), Duration::from_millis(20));

    let count = 4 + rng.range_usize(12);
    let mut expected_lost = Vec::new();
    for i in 0..count {
      let eliciting = rng.chance(0.6);
      let padded = !eliciting && rng.chance(0.5);
      let ecn = rng.chance(0.5);
      let path_probe = eliciting && rng.chance(0.3);
      let has_item = eliciting || padded || rng.chance(0.5);
      let id = (i as u32) + 1;
      if has_item {
        assert!(rec.item(Space::Data, id));
        expected_lost.push((id, Fate::Lost));
      }
      let _ = rec.sent(
        ms(50 + i as u64),
        Space::Data,
        Sent {
          size: if eliciting || padded { 1_200 } else { 40 },
          eliciting,
          padded,
          ecn,
          path_probe,
        },
      );
    }

    // Send a much later packet >= 3 slots higher and well past loss_delay.
    let _ = rec.sent(ms(5_000), Space::Data, pkt(40, false));
    let _ = rec.sent(ms(5_001), Space::Data, pkt(40, false));
    let _ = rec.sent(ms(5_002), Space::Data, pkt(40, false));
    assert!(rec.item(Space::Data, 999));
    let last_pn = rec.sent(ms(5_003), Space::Data, pkt(1_200, true));

    let log = ack_ranges_at(
      &mut rec,
      ms(5_023),
      Space::Data,
      &[(last_pn, last_pn)],
      None,
      Duration::ZERO,
      true,
    )
    .unwrap();
    expected_lost.push((999, Fate::Acked));
    assert_eq!(log, expected_lost);
    assert_eq!(rec.ring_packets_len(Space::Data), 0);
    assert_eq!(rec.in_flight(), 0);
  }
}

#[test]
fn pmtu_probe_loss_on_timer_clears_in_flight_without_cc_event() {
  for alg in [CongestionAlgorithm::NewReno, CongestionAlgorithm::Cubic] {
    let mut rec = rec_with(true, alg);
    let _ = establish_rtt(&mut rec, Space::Data, ms(0), Duration::from_millis(40));
    let view = confirmed_view(true);

    // Time-threshold loss of PMTU probe.
    assert!(rec.item(Space::Data, 1));
    let _probe = rec.sent(ms(102), Space::Data, path_probe_pkt(1_400));
    let p2 = rec.sent(ms(105), Space::Data, pkt(1_200, true));
    ack_ranges_at(
      &mut rec,
      ms(145),
      Space::Data,
      &[(p2, p2)],
      None,
      Duration::ZERO,
      true,
    )
    .unwrap();
    let w_before = rec.window();
    assert_eq!(rec.in_flight(), 1_400);
    assert_eq!(rec.deadline(&view), Some(ms(147)));

    let mut log = Vec::new();
    let _ = rec.handle_deadline(ms(147), &view, collect_fates(&mut log));
    assert_eq!(log, [(1, Fate::Lost)]);
    assert_eq!(rec.in_flight(), 0);
    assert_eq!(rec.ring_packets_len(Space::Data), 0);
    assert_eq!(rec.window(), w_before);
    assert_eq!(rec.ssthresh(), u64::MAX);

    // Packet-threshold loss of PMTU probe also leaves cwnd and slow start untouched.
    assert!(rec.item(Space::Data, 2));
    let _probe2 = rec.sent(ms(200), Space::Data, path_probe_pkt(1_450));
    let q1 = rec.sent(ms(201), Space::Data, pkt(1_200, true));
    let _q2 = rec.sent(ms(202), Space::Data, pkt(1_200, true));
    let q3 = rec.sent(ms(203), Space::Data, pkt(1_200, true));
    let log2 = ack_ranges_at(
      &mut rec,
      ms(243),
      Space::Data,
      &[(q1, q3)],
      None,
      Duration::ZERO,
      true,
    )
    .unwrap();
    assert_eq!(log2, [(2, Fate::Lost)]);
    assert_eq!(rec.in_flight(), 0);
    assert!(rec.window() >= w_before);
    assert_eq!(rec.ssthresh(), u64::MAX);
  }
}

// ============================================================================
// Section 6: Persistent Congestion (Recovery)
// ============================================================================

/// Helper that establishes a 20 ms RTT (`pc_duration = 225 ms` on the next
/// 20 ms ACK sample with default 25 ms `peer_max_ack_delay`).
fn rec_with_20ms_rtt(alg: CongestionAlgorithm) -> Recovery<u32> {
  let mut rec = rec_with(true, alg);
  rec.set_peer_max_ack_delay(Duration::from_millis(25));
  let _ = establish_rtt(&mut rec, Space::Data, ms(0), Duration::from_millis(20));
  rec
}

#[test]
fn persistent_congestion_exact_boundary_and_granularity_floor() {
  // Exact 3 * PTO (225 ms) -> normal loss cut; 3 * PTO + 1 ns -> persistent congestion collapse.
  for alg in [CongestionAlgorithm::NewReno, CongestionAlgorithm::Cubic] {
    for (span_ns, expect_pc) in [(225_000_000u64, false), (225_000_001u64, true)] {
      let mut rec = rec_with_20ms_rtt(alg);
      let w_pre = rec.window();
      let t_first = ms(100);
      let t_second = Time::from_nanos(t_first.as_nanos() + span_ns);
      let _p1 = rec.sent(t_first, Space::Data, pkt(1_200, true));
      let _p2 = rec.sent(t_second, Space::Data, pkt(1_200, true));
      let _p3 = rec.sent(
        t_second.saturating_add(Duration::from_millis(1)),
        Space::Data,
        pkt(1_200, true),
      );
      let _p4 = rec.sent(
        t_second.saturating_add(Duration::from_millis(2)),
        Space::Data,
        pkt(1_200, true),
      );
      let p5_t = t_second.saturating_add(Duration::from_millis(3));
      let p5 = rec.sent(p5_t, Space::Data, pkt(1_200, true));

      rec.idle();
      ack_ranges_at(
        &mut rec,
        p5_t.saturating_add(Duration::from_millis(20)),
        Space::Data,
        &[(p5, p5)],
        None,
        Duration::ZERO,
        true,
      )
      .unwrap();

      let expected_normal = match alg {
        CongestionAlgorithm::NewReno => w_pre / 2,
        CongestionAlgorithm::Cubic => w_pre * 7 / 10,
      };
      if expect_pc {
        assert_eq!(rec.window(), 2 * INITIAL_DATAGRAM, "{alg:?} span={span_ns}");
      } else {
        assert_eq!(rec.window(), expected_normal, "{alg:?} span={span_ns}");
      }
    }
  }

  // 4 * rtt_var < 1 ms floors at kGranularity (1 ms):
  // 100 us RTT -> var = 37.5 us -> 4 * var = 150 us -> floored to 1 ms ->
  // pc_duration = (100 us + 1 ms + 25 ms) * 3 = 78_300_000 ns.
  for (span_ns, expect_pc) in [(78_300_000u64, false), (78_300_001u64, true)] {
    let mut rec = rec_with(true, CongestionAlgorithm::NewReno);
    rec.set_peer_max_ack_delay(Duration::from_millis(25));
    let _ = establish_rtt(&mut rec, Space::Data, ms(0), Duration::from_micros(100));
    let w_pre = rec.window();
    let t1 = ms(10);
    let t2 = Time::from_nanos(t1.as_nanos() + span_ns);
    let _ = rec.sent(t1, Space::Data, pkt(1_200, true));
    let _ = rec.sent(t2, Space::Data, pkt(1_200, true));
    let _ = rec.sent(
      Time::from_nanos(t2.as_nanos() + 1_000),
      Space::Data,
      pkt(1_200, true),
    );
    let _ = rec.sent(
      Time::from_nanos(t2.as_nanos() + 2_000),
      Space::Data,
      pkt(1_200, true),
    );
    let p5_t = Time::from_nanos(t2.as_nanos() + 3_000);
    let p5 = rec.sent(p5_t, Space::Data, pkt(1_200, true));
    rec.idle();
    ack_ranges_at(
      &mut rec,
      Time::from_nanos(p5_t.as_nanos() + 100_000),
      Space::Data,
      &[(p5, p5)],
      None,
      Duration::ZERO,
      true,
    )
    .unwrap();
    if expect_pc {
      assert_eq!(rec.window(), 2 * INITIAL_DATAGRAM);
    } else {
      assert_eq!(rec.window(), w_pre / 2);
    }
  }
}

#[test]
fn persistent_congestion_non_eliciting_and_pmtu_boundary_rules() {
  // 1. Padded non-ack-eliciting packet as start or end of span does NOT trigger PC.
  for start_padded in [true, false] {
    let mut rec = rec_with_20ms_rtt(CongestionAlgorithm::NewReno);
    let w_pre = rec.window();
    let first_info = if start_padded {
      padded_non_eliciting(1_200)
    } else {
      pkt(1_200, true)
    };
    let last_info = if start_padded {
      pkt(1_200, true)
    } else {
      padded_non_eliciting(1_200)
    };
    let _ = rec.sent(ms(100), Space::Data, first_info);
    let _ = rec.sent(ms(400), Space::Data, last_info);
    let _ = rec.sent(ms(401), Space::Data, pkt(1_200, true));
    let _ = rec.sent(ms(402), Space::Data, pkt(1_200, true));
    let p5 = rec.sent(ms(403), Space::Data, pkt(1_200, true));
    rec.idle();
    ack_ranges_at(
      &mut rec,
      ms(423),
      Space::Data,
      &[(p5, p5)],
      None,
      Duration::ZERO,
      true,
    )
    .unwrap();
    assert_eq!(rec.window(), w_pre / 2);
  }

  // 2. Leading non-ack-eliciting packet is skipped (span measured from first eliciting),
  //    and trailing non-ack-eliciting neither extends an under-threshold span nor cancels
  //    an already-met persistent congestion span.
  let mut r_lead = rec_with_20ms_rtt(CongestionAlgorithm::NewReno);
  let w_lead = r_lead.window();
  let _ = r_lead.sent(ms(100), Space::Data, padded_non_eliciting(1_200)); // skipped
  let _ = r_lead.sent(ms(400), Space::Data, pkt(1_200, true)); // eliciting start
  let _ = r_lead.sent(ms(450), Space::Data, pkt(1_200, true)); // eliciting end (50 ms <= 225 ms)
  let _ = r_lead.sent(ms(800), Space::Data, padded_non_eliciting(1_200)); // trailing ignored
  let _ = r_lead.sent(ms(801), Space::Data, pkt(1_200, true));
  let _ = r_lead.sent(ms(802), Space::Data, pkt(1_200, true));
  let p_hi = r_lead.sent(ms(803), Space::Data, pkt(1_200, true));
  r_lead.idle();
  ack_ranges_at(
    &mut r_lead,
    ms(823),
    Space::Data,
    &[(p_hi, p_hi)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(r_lead.window(), w_lead / 2);

  // Trailing non-ack-eliciting cannot cancel already-met PC; intermediate non-ack-eliciting
  // (both quiet and padded) and eliciting packets inside span still trigger PC.
  let mut r_mid = rec_with_20ms_rtt(CongestionAlgorithm::NewReno);
  let _ = r_mid.sent(ms(100), Space::Data, pkt(1_200, true)); // eliciting start
  let _ = r_mid.sent(ms(200), Space::Data, pkt(40, false)); // intermediate quiet
  let _ = r_mid.sent(ms(250), Space::Data, padded_non_eliciting(1_200)); // intermediate padded
  let _ = r_mid.sent(ms(300), Space::Data, pkt(1_200, true)); // intermediate eliciting
  let _ = r_mid.sent(ms(400), Space::Data, pkt(1_200, true)); // eliciting end (300 ms > 225 ms)
  let _ = r_mid.sent(ms(410), Space::Data, padded_non_eliciting(1_200)); // trailing non-eliciting
  let _ = r_mid.sent(ms(411), Space::Data, pkt(1_200, true));
  let _ = r_mid.sent(ms(412), Space::Data, pkt(1_200, true));
  let p_end = r_mid.sent(ms(413), Space::Data, pkt(1_200, true));
  r_mid.idle();
  ack_ranges_at(
    &mut r_mid,
    ms(433),
    Space::Data,
    &[(p_end, p_end)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(r_mid.window(), 2 * INITIAL_DATAGRAM);

  // 3. PMTU probe cannot start a persistent congestion period (nor trigger CC alone).
  let mut r_pmtu = rec_with_20ms_rtt(CongestionAlgorithm::NewReno);
  let w_pmtu = r_pmtu.window();
  let _ = r_pmtu.sent(ms(100), Space::Data, path_probe_pkt(1_400));
  let _ = r_pmtu.sent(ms(400), Space::Data, pkt(1_200, true));
  let _ = r_pmtu.sent(ms(401), Space::Data, pkt(1_200, true));
  let _ = r_pmtu.sent(ms(402), Space::Data, pkt(1_200, true));
  let p_pmtu = r_pmtu.sent(ms(403), Space::Data, pkt(1_200, true));
  r_pmtu.idle();
  ack_ranges_at(
    &mut r_pmtu,
    ms(423),
    Space::Data,
    &[(p_pmtu, p_pmtu)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(r_pmtu.window(), w_pmtu / 2);
}

#[test]
fn persistent_congestion_gap_splits_runs_and_evaluates_each_side() {
  // 1. Two sub-threshold contiguous runs separated by an acked packet do not combine.
  let mut r_split = rec_with_20ms_rtt(CongestionAlgorithm::NewReno);
  let w0 = r_split.window();
  let _ = r_split.sent(ms(100), Space::Data, pkt(1_200, true)); // pn 1 (lost)
  let _ = r_split.sent(ms(250), Space::Data, pkt(1_200, true)); // pn 2 (lost; 150 ms <= 225 ms)
  let p3 = r_split.sent(ms(260), Space::Data, pkt(1_200, true)); // pn 3 (acked gap)
  let _ = r_split.sent(ms(300), Space::Data, pkt(1_200, true)); // pn 4 (lost)
  let _ = r_split.sent(ms(450), Space::Data, pkt(1_200, true)); // pn 5 (lost; 150 ms <= 225 ms)
  let _ = r_split.sent(ms(451), Space::Data, pkt(1_200, true));
  let _ = r_split.sent(ms(452), Space::Data, pkt(1_200, true));
  let p8 = r_split.sent(ms(453), Space::Data, pkt(1_200, true));
  r_split.idle();
  ack_ranges_at(
    &mut r_split,
    ms(473),
    Space::Data,
    &[(p8, p8), (p3, p3)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(r_split.window(), w0 / 2);

  // 2. Over-threshold contiguous run on the LOWER side of a gap triggers PC.
  let mut r_lo = rec_with_20ms_rtt(CongestionAlgorithm::NewReno);
  let _ = r_lo.sent(ms(100), Space::Data, pkt(1_200, true)); // pn 1
  let _ = r_lo.sent(ms(400), Space::Data, pkt(1_200, true)); // pn 2 (300 ms > 225 ms!)
  let p3 = r_lo.sent(ms(410), Space::Data, pkt(1_200, true)); // pn 3 (acked gap)
  let _ = r_lo.sent(ms(420), Space::Data, pkt(1_200, true)); // pn 4
  let _ = r_lo.sent(ms(430), Space::Data, pkt(1_200, true)); // pn 5
  let _ = r_lo.sent(ms(431), Space::Data, pkt(1_200, true));
  let _ = r_lo.sent(ms(432), Space::Data, pkt(1_200, true));
  let p8 = r_lo.sent(ms(433), Space::Data, pkt(1_200, true));
  r_lo.idle();
  ack_ranges_at(
    &mut r_lo,
    ms(453),
    Space::Data,
    &[(p8, p8), (p3, p3)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(r_lo.window(), 2 * INITIAL_DATAGRAM);

  // 3. Over-threshold contiguous run on the UPPER side of a gap triggers PC.
  let mut r_hi = rec_with_20ms_rtt(CongestionAlgorithm::NewReno);
  let _ = r_hi.sent(ms(100), Space::Data, pkt(1_200, true)); // pn 1
  let p2 = r_hi.sent(ms(110), Space::Data, pkt(1_200, true)); // pn 2 (acked gap)
  let _ = r_hi.sent(ms(120), Space::Data, pkt(1_200, true)); // pn 3
  let _ = r_hi.sent(ms(420), Space::Data, pkt(1_200, true)); // pn 4 (300 ms > 225 ms!)
  let _ = r_hi.sent(ms(421), Space::Data, pkt(1_200, true));
  let _ = r_hi.sent(ms(422), Space::Data, pkt(1_200, true));
  let p7 = r_hi.sent(ms(423), Space::Data, pkt(1_200, true));
  r_hi.idle();
  ack_ranges_at(
    &mut r_hi,
    ms(443),
    Space::Data,
    &[(p7, p7), (p2, p2)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(r_hi.window(), 2 * INITIAL_DATAGRAM);

  // 4. After a gap, a leading non-ack-eliciting lost packet does not start the post-gap span.
  let mut r_post = rec_with_20ms_rtt(CongestionAlgorithm::NewReno);
  let w_post = r_post.window();
  let _ = r_post.sent(ms(100), Space::Data, pkt(1_200, true)); // pn 1
  let p2 = r_post.sent(ms(110), Space::Data, pkt(1_200, true)); // pn 2 (acked gap)
  let _ = r_post.sent(ms(120), Space::Data, padded_non_eliciting(1_200)); // pn 3 (ignored)
  let _ = r_post.sent(ms(400), Space::Data, pkt(1_200, true)); // pn 4 (first post-gap eliciting)
  let _ = r_post.sent(ms(450), Space::Data, pkt(1_200, true)); // pn 5 (50 ms <= 225 ms)
  let _ = r_post.sent(ms(451), Space::Data, pkt(1_200, true));
  let _ = r_post.sent(ms(452), Space::Data, pkt(1_200, true));
  let p8 = r_post.sent(ms(453), Space::Data, pkt(1_200, true));
  r_post.idle();
  ack_ranges_at(
    &mut r_post,
    ms(473),
    Space::Data,
    &[(p8, p8), (p2, p2)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(r_post.window(), w_post / 2);
}

#[test]
fn persistent_congestion_requires_two_packets_after_first_rtt_sample() {
  for alg in [CongestionAlgorithm::NewReno, CongestionAlgorithm::Cubic] {
    // 1. No lost packets -> cwnd stays at initial.
    let mut r_clean = rec_with(true, alg);
    let w_init = r_clean.window();
    let p0 = r_clean.sent(ms(0), Space::Data, pkt(1_200, true));
    r_clean.idle();
    ack_ranges_at(
      &mut r_clean,
      ms(20),
      Space::Data,
      &[(p0, p0)],
      None,
      Duration::ZERO,
      true,
    )
    .unwrap();
    assert_eq!(r_clean.window(), w_init);

    // 2. Packets sent BEFORE any RTT sample do not trigger PC even across a 5 s span.
    let mut r_pre = rec_with(true, alg);
    let w_pre = r_pre.window();
    let _ = r_pre.sent(ms(0), Space::Data, pkt(1_200, true));
    let _ = r_pre.sent(ms(5_000), Space::Data, pkt(1_200, true));
    let _ = r_pre.sent(ms(5_001), Space::Data, pkt(1_200, true));
    let _ = r_pre.sent(ms(5_002), Space::Data, pkt(1_200, true));
    let p4 = r_pre.sent(ms(5_003), Space::Data, pkt(1_200, true));
    r_pre.idle();
    ack_ranges_at(
      &mut r_pre,
      ms(5_023),
      Space::Data,
      &[(p4, p4)],
      None,
      Duration::ZERO,
      true,
    )
    .unwrap();
    let expected_normal = match alg {
      CongestionAlgorithm::NewReno => w_pre / 2,
      CongestionAlgorithm::Cubic => w_pre * 7 / 10,
    };
    assert_eq!(r_pre.window(), expected_normal);

    // 3. Single lost ack-eliciting packet never triggers PC.
    let mut r_one = rec_with_20ms_rtt(alg);
    let w_one = r_one.window();
    let _ = r_one.sent(ms(100), Space::Data, pkt(1_200, true)); // pn 1 (only lost packet)
    let _ = r_one.sent(ms(500), Space::Data, pkt(1_200, true)); // pn 2
    let _ = r_one.sent(ms(501), Space::Data, pkt(1_200, true)); // pn 3
    let p4 = r_one.sent(ms(502), Space::Data, pkt(1_200, true)); // pn 4
    r_one.idle();
    ack_ranges_at(
      &mut r_one,
      ms(522),
      Space::Data,
      &[(2, p4)],
      None,
      Duration::ZERO,
      true,
    )
    .unwrap();
    let expected_one = match alg {
      CongestionAlgorithm::NewReno => w_one / 2,
      CongestionAlgorithm::Cubic => w_one * 7 / 10,
    };
    assert_eq!(r_one.window(), expected_one);

    // 4. First RTT sample collected in Initial (so Data has NO previous largest_acked):
    //    two lost Data packets spanning > 3 * PTO still trigger PC!
    let mut r_no_prev = rec_with(true, alg);
    r_no_prev.set_peer_max_ack_delay(Duration::from_millis(25));
    let _ = establish_rtt(
      &mut r_no_prev,
      Space::Initial,
      ms(0),
      Duration::from_millis(20),
    );
    assert_eq!(r_no_prev.largest_acked(Space::Data), None);
    let _ = r_no_prev.sent(ms(100), Space::Data, pkt(1_200, true));
    let _ = r_no_prev.sent(ms(326), Space::Data, pkt(1_200, true));
    let _ = r_no_prev.sent(ms(327), Space::Data, pkt(1_200, true));
    let _ = r_no_prev.sent(ms(328), Space::Data, pkt(1_200, true));
    let p_end = r_no_prev.sent(ms(329), Space::Data, pkt(1_200, true));
    r_no_prev.idle();
    ack_ranges_at(
      &mut r_no_prev,
      ms(349),
      Space::Data,
      &[(p_end, p_end)],
      None,
      Duration::ZERO,
      true,
    )
    .unwrap();
    assert_eq!(r_no_prev.window(), 2 * INITIAL_DATAGRAM);
  }
}

#[test]
fn persistent_congestion_after_lost_flight_and_three_pto_probes() {
  for alg in [CongestionAlgorithm::NewReno, CongestionAlgorithm::Cubic] {
    let mut rec = rec_with_20ms_rtt(alg);
    let view = confirmed_view(true);

    // Entire slow-start flight sent at 100 ms (all lost).
    for _ in 0..10 {
      let _ = rec.sent(ms(100), Space::Data, pkt(1_200, true));
    }

    // Three consecutive PTO expirations; probes 1 and 2 are lost, probe 3 is acknowledged.
    let mut probe3_pn = 0u64;
    let mut probe3_at = ms(0);
    for round in 0..3 {
      let due = rec.deadline(&view).expect("pto deadline");
      let owed = rec.handle_deadline(due, &view, |_, _| {});
      assert_eq!(owed.get(Space::Data), 2);
      assert!(rec.probe(Space::Data, true, |_, _| {}));
      let pn = rec.sent(due, Space::Data, pkt(1_200, true));
      if round == 2 {
        probe3_pn = pn;
        probe3_at = due;
      }
    }

    rec.idle();
    ack_ranges_at(
      &mut rec,
      probe3_at.saturating_add(Duration::from_millis(20)),
      Space::Data,
      &[(probe3_pn, probe3_pn)],
      None,
      Duration::ZERO,
      true,
    )
    .unwrap();
    assert_eq!(rec.window(), 2 * INITIAL_DATAGRAM);
  }
}
