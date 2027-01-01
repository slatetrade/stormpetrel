use super::super::super::{
  INITIAL_DATAGRAM, Recovery, Room, Sent,
  congestion::{Congestion, Cubic, icbrt_u128, initial_window, min_window},
};
use super::super::{MS, Rng, ms, pkt, ranges_from_numbers};
use super::{ack_ranges_at, confirmed_view, establish_rtt, rec_with};
use crate::{
  frame::EcnCounts,
  limits::{CongestionAlgorithm, Limits},
  received::Space,
  time::Time,
};
use core::time::Duration;
use std::vec::Vec;

// ============================================================================
// Section 7: Congestion Control (NewReno, CUBIC) & Pacing
// ============================================================================

#[test]
fn initial_and_minimum_cwnd_formulas_and_set_datagram_before_traffic() {
  // Initial window formula min(10 * d, max(14_720, 2 * d)) across small, medium, jumbo MTUs.
  for (d, expected_init) in [
    (1_000u64, 10_000u64),
    (1_200, 12_000),
    (1_472, 14_720),
    (1_500, 14_720),
    (2_000, 14_720),
    (7_360, 14_720),
    (8_000, 16_000),
    (9_000, 18_000),
  ] {
    assert_eq!(initial_window(d), expected_init, "initial_window({d})");
    assert_eq!(min_window(d), 2 * d, "min_window({d})");
  }

  for alg in [CongestionAlgorithm::Cubic, CongestionAlgorithm::NewReno] {
    let mut rec = rec_with(true, alg);
    assert_eq!(rec.window(), 10 * INITIAL_DATAGRAM);
    assert_eq!(rec.in_flight(), 0);
    assert_eq!(rec.ssthresh(), u64::MAX);

    // Updating datagram before traffic initializes cwnd for larger and then smaller MTU.
    rec.set_datagram(1_472);
    assert_eq!(rec.window(), 14_720);
    rec.set_datagram(1_200);
    assert_eq!(rec.window(), 12_000);

    // After handshake confirmation, sender can send 10 MTU-sized packets before Window limit.
    for _ in 0..10 {
      assert!(matches!(
        rec.room(ms(0), Space::Data, true),
        Room::Octets(_)
      ));
      let _ = rec.sent(ms(0), Space::Data, pkt(1_200, true));
    }
    assert_eq!(rec.room(ms(0), Space::Data, true), Room::Window);
  }
}

#[test]
fn room_congestion_limited_iff_remaining_window_below_datagram_and_min_floor() {
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
  // cwnd = 12_000, datagram = 1_200 -> remaining 1_200 (in_flight = 10_800) is NOT limited.
  let _ = rec.sent(ms(0), Space::Data, pkt(10_800, true));
  assert_eq!(rec.room(ms(0), Space::Data, true), Room::Octets(1_200));

  // One more byte (remaining 1_199 < datagram) becomes congestion-limited.
  let _ = rec.sent(ms(0), Space::Data, pkt(1, true));
  assert_eq!(rec.room(ms(0), Space::Data, true), Room::Window);

  // Exceeding cwnd (in_flight > cwnd) also stays congestion-limited.
  let _ = rec.sent(ms(0), Space::Data, pkt(2_000, true));
  assert!(rec.in_flight() > rec.window());
  assert_eq!(rec.room(ms(0), Space::Data, true), Room::Window);

  // Repeated losses never reduce cwnd below 2 * datagram (even when already at min_window).
  for alg in [CongestionAlgorithm::NewReno, CongestionAlgorithm::Cubic] {
    let mut cc = Congestion::new(alg, 1_200);
    for step in 1..=20u64 {
      cc.on_congestion_event(ms(step * 10 - 1), ms(step * 10));
      assert!(cc.window() >= 2_400, "{alg:?} dropped below min_window");
    }
    assert_eq!(cc.window(), 2_400);
    // Additional loss when already at minimum_window leaves window at 2_400.
    cc.on_congestion_event(ms(500), ms(510));
    assert_eq!(cc.window(), 2_400);
  }
}

#[test]
fn newreno_slow_start_1_and_3_mss_and_full_lifecycle() {
  let mut rec = rec_with(true, CongestionAlgorithm::NewReno);
  let _ = establish_rtt(&mut rec, Space::Data, ms(0), Duration::from_millis(20));

  // Send a full 10-packet flight so slow start is utilized (2 * 12_000 = 24_000).
  let mut pns = Vec::new();
  for _ in 0..10 {
    pns.push(rec.sent(ms(40), Space::Data, pkt(1_200, true)));
  }
  assert_eq!(rec.window(), 12_000);

  // 1 full-MSS ACK increases cwnd by 1 MSS (12_000 -> 13_200).
  ack_ranges_at(
    &mut rec,
    ms(60),
    Space::Data,
    &[(pns[0], pns[0])],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rec.window(), 13_200);

  // 3 full-MSS ACKs increase cwnd by 3 MSS (13_200 -> 16_800).
  ack_ranges_at(
    &mut rec,
    ms(60),
    Space::Data,
    &[(pns[1], pns[3])],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rec.window(), 16_800);

  // 4 more full-MSS ACKs (8 total) reach 21_600.
  ack_ranges_at(
    &mut rec,
    ms(60),
    Space::Data,
    &[(pns[4], pns[7])],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rec.window(), 21_600);

  // Drain pns[8..=9] and trigger a packet-threshold gap loss (3+ slots behind) -> halves to 10_800.
  let _ = rec.sent(ms(80), Space::Data, pkt(1_200, true)); // pn 11 (lost)
  let _ = rec.sent(ms(81), Space::Data, pkt(1_200, true)); // pn 12
  let _ = rec.sent(ms(82), Space::Data, pkt(1_200, true)); // pn 13
  let p14 = rec.sent(ms(83), Space::Data, pkt(1_200, true)); // pn 14
  ack_ranges_at(
    &mut rec,
    ms(103),
    Space::Data,
    &[(p14, p14), (pns[8], pns[9])],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rec.window(), 10_800);
  assert_eq!(rec.ssthresh(), 10_800);

  // Post-recovery flight of 9 packets (10_800 B, utilized) in congestion avoidance grows by 1 MSS.
  let mut ca_first = 0u64;
  let mut ca_last = 0u64;
  for k in 0..9u64 {
    let pn = rec.sent(ms(140), Space::Data, pkt(1_200, true));
    if k == 0 {
      ca_first = pn;
    }
    ca_last = pn;
  }
  ack_ranges_at(
    &mut rec,
    ms(160),
    Space::Data,
    &[(ca_first, ca_last)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rec.window(), 12_000);

  // Subsequent post-recovery loss halves 12_000 -> 6_000.
  let _ = rec.sent(ms(180), Space::Data, pkt(1_200, true)); // lost
  let _ = rec.sent(ms(181), Space::Data, pkt(1_200, true));
  let _ = rec.sent(ms(182), Space::Data, pkt(1_200, true));
  let p_loss2 = rec.sent(ms(183), Space::Data, pkt(1_200, true));
  rec.idle();
  ack_ranges_at(
    &mut rec,
    ms(203),
    Space::Data,
    &[(p_loss2, p_loss2)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rec.window(), 6_000);

  // Persistent congestion collapses to 2 * MSS (2_400).
  let _ = rec.sent(ms(250), Space::Data, pkt(1_200, true));
  let _ = rec.sent(ms(800), Space::Data, pkt(1_200, true));
  let _ = rec.sent(ms(801), Space::Data, pkt(1_200, true));
  let _ = rec.sent(ms(802), Space::Data, pkt(1_200, true));
  let p_pc = rec.sent(ms(803), Space::Data, pkt(1_200, true));
  rec.idle();
  ack_ranges_at(
    &mut rec,
    ms(823),
    Space::Data,
    &[(p_pc, p_pc)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rec.window(), 2_400);
}

#[test]
fn newreno_recovery_exit_ca_exact_cwnd_threshold_and_growth_past_pre_loss() {
  // 1. Exact CA byte-counting threshold on Congestion(NewReno):
  //    cwnd bytes are required to grow by 1 MSS; cwnd - 1 bytes leave cwnd unchanged.
  let mut cc = Congestion::new(CongestionAlgorithm::NewReno, 1_200);
  assert_eq!(cc.window(), 12_000);
  cc.on_congestion_event(ms(10), ms(20));
  assert_eq!(cc.window(), 6_000);

  // Packet sent <= recovery_start does not increase cwnd.
  cc.on_ack(6_000, ms(20), ms(40), Duration::from_millis(20));
  assert_eq!(cc.window(), 6_000);

  // Post-recovery: 5_999 bytes stays at 6_000; 1 more byte reaches 6_000 and grows to 7_200.
  cc.on_ack(5_999, ms(21), ms(50), Duration::from_millis(20));
  assert_eq!(cc.window(), 6_000);
  cc.on_ack(1, ms(21), ms(50), Duration::from_millis(20));
  assert_eq!(cc.window(), 7_200);

  // Next MSS requires 7_200 bytes (6 full-MSS ACKs).
  for _ in 0..5 {
    cc.on_ack(1_200, ms(60), ms(80), Duration::from_millis(20));
    assert_eq!(cc.window(), 7_200);
  }
  cc.on_ack(1_200, ms(60), ms(80), Duration::from_millis(20));
  assert_eq!(cc.window(), 8_400);

  // 2. End-to-end Recovery(NewReno): exit recovery into CA and grow strictly past pre-loss cwnd.
  let mut rec = rec_with(true, CongestionAlgorithm::NewReno);
  let _ = establish_rtt(&mut rec, Space::Data, ms(0), Duration::from_millis(20));
  let pre_loss = rec.window();
  let _ = rec.sent(ms(40), Space::Data, pkt(1_200, true));
  let _ = rec.sent(ms(41), Space::Data, pkt(1_200, true));
  let _ = rec.sent(ms(42), Space::Data, pkt(1_200, true));
  let p4 = rec.sent(ms(43), Space::Data, pkt(1_200, true));
  ack_ranges_at(
    &mut rec,
    ms(63),
    Space::Data,
    &[(p4, p4)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rec.window(), pre_loss / 2);

  let mut t = 100u64;
  for _ in 0..8 {
    let pkts = rec.window() / INITIAL_DATAGRAM;
    let mut lo = 0u64;
    let mut hi = 0u64;
    for k in 0..pkts {
      let pn = rec.sent(ms(t), Space::Data, pkt(1_200, true));
      if k == 0 {
        lo = pn;
      }
      hi = pn;
    }
    ack_ranges_at(
      &mut rec,
      ms(t + 20),
      Space::Data,
      &[(lo, hi)],
      None,
      Duration::ZERO,
      true,
    )
    .unwrap();
    t += 40;
  }
  assert!(rec.window() > pre_loss);
}

#[test]
fn newreno_recovery_single_cut_across_flights_and_post_exit_old_loss() {
  // 1. After NewReno enters recovery and exits via a post-recovery ACK (accumulating
  //    acked_bytes), losing an older packet sent <= recovery_start neither cuts cwnd
  //    again nor clears accumulated acked_bytes.
  let mut rec = rec_with(true, CongestionAlgorithm::NewReno);
  let _ = establish_rtt(&mut rec, Space::Data, ms(0), Duration::from_millis(40));
  let view = confirmed_view(true);

  let _p1 = rec.sent(ms(42), Space::Data, pkt(1_200, true));
  let p2 = rec.sent(ms(43), Space::Data, pkt(1_200, true));
  let _p3 = rec.sent(ms(44), Space::Data, pkt(1_200, true));
  let _p4 = rec.sent(ms(45), Space::Data, pkt(1_200, true));
  let p5 = rec.sent(ms(45), Space::Data, pkt(1_200, true));
  let _p6 = rec.sent(ms(84), Space::Data, pkt(1_200, true)); // sent <= 85 ms, stays in flight

  // ACK 2..=5 at 85 ms: pn 1 lost -> recovery_start = 85 ms, cwnd = 6_000, acked_bytes = 0.
  ack_ranges_at(
    &mut rec,
    ms(85),
    Space::Data,
    &[(p2, p5)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rec.window(), 6_000);

  // Fill the 6_000-byte cwnd (pn 6 + 4 post-recovery packets pn 7..=10) at 86 ms so the round
  // is window-limited, then ACK pn 7 at 126 ms -> exits recovery and accumulates 1_200
  // acked_bytes while pn 6 (age 42 ms < 45 ms) arms the loss timer at 129 ms.
  let p7 = rec.sent(ms(86), Space::Data, pkt(1_200, true));
  let p8 = rec.sent(ms(86), Space::Data, pkt(1_200, true));
  let _p9 = rec.sent(ms(86), Space::Data, pkt(1_200, true));
  let _p10 = rec.sent(ms(86), Space::Data, pkt(1_200, true));
  ack_ranges_at(
    &mut rec,
    ms(126),
    Space::Data,
    &[(p7, p7)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rec.window(), 6_000);
  assert_eq!(rec.deadline(&view), Some(ms(129)));

  // Expire loss timer at 129 ms: pn 6 (sent at 84 ms <= 85 ms) is declared lost AFTER exit.
  let _ = rec.handle_deadline(ms(129), &view, |_, _| {});
  assert_eq!(rec.window(), 6_000);

  // Refill the 6_000-byte cwnd (pn 8..=10 still in flight + pn 11..=12 -> window_limited) and
  // ACK 4 packets pn 8..=11 (4_800 B): 1_200 preserved + 4_800 = 6_000 -> grows to 7_200!
  let p11 = rec.sent(ms(130), Space::Data, pkt(1_200, true));
  let _p12 = rec.sent(ms(130), Space::Data, pkt(1_200, true));
  ack_ranges_at(
    &mut rec,
    ms(170),
    Space::Data,
    &[(p8, p11)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rec.window(), 7_200);

  // 2. Multiple losses from the same flight cut NewReno cwnd only once even when an earlier
  //    packet is acked in between, and the same guarantee holds on a second recovery period.
  let mut r2 = rec_with(true, CongestionAlgorithm::NewReno);
  let _ = establish_rtt(&mut r2, Space::Data, ms(0), Duration::from_millis(20));
  let w0 = r2.window();
  // Flight 1: pn 1..=9 at t = 40 ms.
  for _ in 0..9 {
    let _ = r2.sent(ms(40), Space::Data, pkt(1_200, true));
  }
  // ACK pn 4 -> pn 1 lost (cuts to w0 / 2, recovery_start = 60 ms).
  ack_ranges_at(
    &mut r2,
    ms(60),
    Space::Data,
    &[(4, 4)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(r2.window(), w0 / 2);
  // ACK pn 2 (earlier packet) and pn 9 -> pn 3, 5, 6 lost, all sent at 40 ms <= 60 ms -> no recut.
  ack_ranges_at(
    &mut r2,
    ms(65),
    Space::Data,
    &[(9, 9), (2, 2)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(r2.window(), w0 / 2);

  // Exit recovery and trigger a second recovery period with multiple losses from Flight 2.
  let p_exit = r2.sent(ms(80), Space::Data, pkt(1_200, true));
  ack_ranges_at(
    &mut r2,
    ms(100),
    Space::Data,
    &[(p_exit, p_exit)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  let w1 = r2.window();
  let base = r2.next_packet_number(Space::Data);
  for _ in 0..9 {
    let _ = r2.sent(ms(110), Space::Data, pkt(1_200, true));
  }
  ack_ranges_at(
    &mut r2,
    ms(130),
    Space::Data,
    &[(base + 3, base + 3)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(r2.window(), w1 / 2);
  ack_ranges_at(
    &mut r2,
    ms(135),
    Space::Data,
    &[(base + 8, base + 8), (base + 1, base + 1)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(r2.window(), w1 / 2);
}

#[test]
fn cubic_slow_start_1_3_mss_and_12_round_doubling() {
  // 1. Recovery(Cubic) slow start: 1 MSS and 3 MSS per ACK under full utilization,
  //    plus 5 packet-by-packet doubling rounds (10 -> 320 packets).
  let limits = Limits::new()
    .with_congestion(CongestionAlgorithm::Cubic)
    .with_max_packets_in_flight(512)
    .with_max_items(512);
  let mut rec = Recovery::<u32>::with_reserved(true, limits, std::alloc::Global).expect("reserve");
  let _ = establish_rtt(&mut rec, Space::Data, ms(0), Duration::from_millis(200));

  let mut pns = Vec::new();
  for _ in 0..10 {
    pns.push(rec.sent(ms(250), Space::Data, pkt(1_200, true)));
  }
  ack_ranges_at(
    &mut rec,
    ms(450),
    Space::Data,
    &[(pns[0], pns[0])],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rec.window(), 13_200);
  ack_ranges_at(
    &mut rec,
    ms(450),
    Space::Data,
    &[(pns[1], pns[3])],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rec.window(), 16_800);
  ack_ranges_at(
    &mut rec,
    ms(450),
    Space::Data,
    &[(pns[4], pns[9])],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rec.window(), 24_000);

  let mut t = 500u64;
  for expected_pkts in [40u64, 80, 160, 320] {
    let flight = rec.window() / INITIAL_DATAGRAM;
    let mut lo = 0u64;
    let mut hi = 0u64;
    for k in 0..flight {
      let pn = rec.sent(ms(t), Space::Data, pkt(1_200, true));
      if k == 0 {
        lo = pn;
      }
      hi = pn;
    }
    ack_ranges_at(
      &mut rec,
      ms(t + 200),
      Space::Data,
      &[(lo, hi)],
      None,
      Duration::ZERO,
      true,
    )
    .unwrap();
    assert_eq!(rec.window(), expected_pkts * INITIAL_DATAGRAM);
    t += 200;
  }

  // 2. Direct Cubic slow start doubles each 200 ms round from 10 to 20_480 packets over 12 rounds.
  let mut cc = Cubic::new(1_200);
  assert_eq!(cc.window(), 10 * 1_200);
  let mut now_ms = 200u64;
  for round in 1..=11u32 {
    let w = cc.window();
    cc.on_ack(w, ms(now_ms - 200), ms(now_ms), Duration::from_millis(200));
    assert_eq!(cc.window(), (10u64 << round) * 1_200);
    now_ms += 200;
  }
  assert_eq!(cc.window(), 20_480 * 1_200);
}

#[test]
fn cubic_loss_beta_recovery_boundaries_and_exit_past_pre_loss() {
  // 1. Direct Cubic checks: SS +1 MSS, loss cuts by 0.7, sent < / == recovery_start
  //    stays in recovery, additional loss in recovery does not recut, sent > recovery_start
  //    exits recovery into CA.
  let mut cc = Cubic::new(1_200);
  cc.on_ack(1_200, ms(0), ms(20), Duration::from_millis(20));
  assert_eq!(cc.window(), 13_200);

  cc.on_congestion_event(ms(25), ms(50));
  let post_loss = 13_200 * 7 / 10; // 9_240
  assert_eq!(cc.window(), post_loss);
  assert_eq!(cc.ssthresh(), post_loss);

  // Packets sent strictly before or exactly at recovery_start (50 ms) do not grow cwnd.
  cc.on_ack(1_200, ms(49), ms(70), Duration::from_millis(20));
  cc.on_ack(1_200, ms(50), ms(70), Duration::from_millis(20));
  assert_eq!(cc.window(), post_loss);

  // Additional loss sent <= recovery_start does not cut cwnd again.
  cc.on_congestion_event(ms(50), ms(75));
  assert_eq!(cc.window(), post_loss);

  // Packet sent strictly after recovery_start (50 ms + 1 ns) exits recovery into CA and grows cwnd.
  let after_rec = Time::from_nanos(ms(50).as_nanos() + 1);
  cc.on_ack(1_200, after_rec, ms(100), Duration::from_millis(100));
  assert!(cc.window() > post_loss);

  // 2. End-to-end Recovery(Cubic): exit recovery into CA and grow strictly past pre-loss cwnd,
  //    then a CA loss with cwnd >= w_max cuts by 0.7 without fast convergence.
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
  let _ = establish_rtt(&mut rec, Space::Data, ms(0), Duration::from_millis(100));
  let pre_loss = rec.window();
  let _ = rec.sent(ms(150), Space::Data, pkt(1_200, true));
  let _ = rec.sent(ms(151), Space::Data, pkt(1_200, true));
  let _ = rec.sent(ms(152), Space::Data, pkt(1_200, true));
  let p4 = rec.sent(ms(153), Space::Data, pkt(1_200, true));
  ack_ranges_at(
    &mut rec,
    ms(253),
    Space::Data,
    &[(p4, p4)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rec.window(), pre_loss * 7 / 10);

  let mut t = 300u64;
  for _ in 0..16 {
    let pkts = rec.window() / INITIAL_DATAGRAM;
    let mut lo = 0u64;
    let mut hi = 0u64;
    for k in 0..pkts {
      let pn = rec.sent(ms(t), Space::Data, pkt(1_200, true));
      if k == 0 {
        lo = pn;
      }
      hi = pn;
    }
    ack_ranges_at(
      &mut rec,
      ms(t + 100),
      Space::Data,
      &[(lo, hi)],
      None,
      Duration::ZERO,
      true,
    )
    .unwrap();
    t += 120;
  }
  let ca_peak = rec.window();
  assert!(ca_peak > pre_loss);

  // Loss in CA with cwnd >= w_max cuts by 0.7.
  let _ = rec.sent(ms(t), Space::Data, pkt(1_200, true));
  let _ = rec.sent(ms(t + 1), Space::Data, pkt(1_200, true));
  let _ = rec.sent(ms(t + 2), Space::Data, pkt(1_200, true));
  let p_hi = rec.sent(ms(t + 3), Space::Data, pkt(1_200, true));
  rec.idle();
  ack_ranges_at(
    &mut rec,
    ms(t + 103),
    Space::Data,
    &[(p_hi, p_hi)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rec.window(), ca_peak * 7 / 10);
}

#[test]
fn cubic_k_formula_concave_convex_and_2560_packet_trajectory() {
  // 1. Exact K = 2.0 s (2000 ms) for W_max=10240, cwnd=7040, MSS=1000, C=0.4.
  assert_eq!(min_window(1_000), 2_000);
  assert_eq!(initial_window(1_000), 10_000);
  let k_ms = icbrt_u128(u128::from(10_240u64 - 7_040) * 2_500_000_000 / 1_000);
  assert_eq!(k_ms, 2_000);

  // 2. Concave (t < K) and convex (t > K) per-ACK gain formula checks on W_max = 1000 * d.
  let mut cc = Cubic::new(1_200);
  cc.on_ack(
    1_000 * 1_200 - cc.window(),
    ms(0),
    ms(10),
    Duration::from_millis(100),
  );
  cc.on_congestion_event(ms(10), ms(20));
  assert_eq!(cc.window(), 700 * 1_200);
  cc.on_ack(1_200, ms(30), ms(100), Duration::from_millis(100));
  let w0 = cc.window();
  assert_eq!(w0, 840_016);
  // Concave at elapsed 2_900 ms (t + RTT = 3_000 ms < K = 9_085 ms): gain = 360.
  cc.on_ack(1_200, ms(2_900), ms(3_000), Duration::from_millis(100));
  assert_eq!(cc.window() - w0, 360);
  let w1 = cc.window();
  // Convex at elapsed 12_000 ms (t + RTT = 12_100 ms > K = 9_085 ms): gain = 532.
  cc.on_ack(1_200, ms(12_000), ms(12_100), Duration::from_millis(100));
  assert_eq!(cc.window() - w1, 532);

  // 3. Concave trajectory up to W_max stays within 1 * d per RTT of W_cubic(t).
  let mut c_track = Cubic::new(1_200);
  let w_max_pkts = 500u64;
  c_track.on_ack(
    w_max_pkts * 1_200 - c_track.window(),
    ms(0),
    ms(10),
    Duration::from_millis(200),
  );
  c_track.on_congestion_event(ms(10), ms(20));
  let k_s = (150.0f64 / 0.4).cbrt();
  let mut t_ms = 200u64;
  let ep_ms = 200u64;
  for _ in 0..35 {
    let pkts = c_track.window() / 1_200;
    for _ in 0..pkts {
      c_track.on_ack(1_200, ms(t_ms - 150), ms(t_ms), Duration::from_millis(200));
    }
    let t_cur = ((t_ms - ep_ms) as f64) / 1_000.0;
    let t_plus = ((t_ms - ep_ms + 200) as f64) / 1_000.0;
    let dt_cur = t_cur - k_s;
    let dt_plus = t_plus - k_s;
    let w_cur = (w_max_pkts as f64 + 0.4 * dt_cur * dt_cur * dt_cur) * 1_200.0;
    let w_plus = (w_max_pkts as f64 + 0.4 * dt_plus * dt_plus * dt_plus) * 1_200.0;
    let w_f = c_track.window() as f64;
    assert!(
      w_f >= w_cur - 1_200.0 && w_f <= w_plus + 1_200.0,
      "t={t_plus:.2}s w={w_f:.1} expected within [{w_cur:.1}, {w_plus:.1}]"
    );
    t_ms += 200;
  }
  assert!(c_track.window() >= 498 * 1_200);

  // 4. Loss at 2560 packets (~3 MB) cuts to exact 1792 packets and recovers over 135 rounds.
  let mut c2560 = Cubic::new(1_200);
  c2560.on_ack(
    2_560 * 1_200 - c2560.window(),
    ms(0),
    ms(100),
    Duration::from_millis(200),
  );
  assert_eq!(c2560.window(), 2_560 * 1_200);
  c2560.on_congestion_event(ms(100), ms(300));
  assert_eq!(c2560.window(), 1_792 * 1_200);
  let mut now_ms = 500u64;
  for round in 0..135usize {
    let sent_ms = now_ms - 200;
    let pkts = c2560.window() / 1_200;
    for _ in 0..pkts {
      c2560.on_ack(1_200, ms(sent_ms), ms(now_ms), Duration::from_millis(200));
    }
    if round == 62 {
      // Near K = 12.428 s, cwnd approaches W_max (2560 packets).
      assert!(c2560.window() >= 2_555 * 1_200);
      assert!(c2560.window() <= 2_565 * 1_200);
    }
    now_ms += 200;
  }
  // Convex growth past K carries cwnd past 3700 packets by round 135.
  assert!(c2560.window() > 3_700 * 1_200);
}

#[test]
fn cubic_reno_friendly_region_and_cubic_overtake() {
  // Small W_max = 10 * d, RTT = 100 ms: starts in Reno-friendly region growing at
  // alpha = 9/17 * d per RTT, transitions to 1 * d per RTT above w_prior, and then
  // convex CUBIC overtakes W_est and accelerates past 2 * d per RTT.
  let mut cc = Cubic::new(1_200);
  cc.on_congestion_event(ms(0), ms(10));
  assert_eq!(cc.window(), 8_400);

  let mut t_ms = 120u64;
  let expected_first_five = [9_015u64, 9_632, 10_250, 10_869, 11_488];
  let mut overtook = false;
  for round in 0..85usize {
    let sent_ms = t_ms - 100;
    let w_before = cc.window();
    let mut rem = w_before;
    while rem > 0 {
      let step = rem.min(1_200);
      cc.on_ack(step, ms(sent_ms), ms(t_ms), Duration::from_millis(100));
      rem -= step;
    }
    if let Some(&expected) = expected_first_five.get(round) {
      assert_eq!(cc.window(), expected, "round {round}");
    }
    if round >= 75 && cc.window() - w_before > 2 * 1_200 {
      overtook = true;
    }
    t_ms += 100;
  }
  assert!(
    overtook,
    "CUBIC must overtake Reno-friendly W_est in convex region"
  );
}

#[test]
fn cubic_fast_convergence_and_second_loss_trajectory() {
  // 1. Loss at 2560 packets -> grow to ~2359 (< 2560) -> second loss triggers fast convergence
  //    (w_max scaled by 17/20 = 0.85, cwnd cut by 0.7) and grows strictly above reduced cwnd.
  let mut fc = Cubic::new(1_200);
  fc.on_ack(
    2_560 * 1_200 - fc.window(),
    ms(0),
    ms(100),
    Duration::from_millis(200),
  );
  fc.on_congestion_event(ms(100), ms(300));
  let mut t_ms = 500u64;
  while fc.window() < 2_346 * 1_200 {
    let pkts = fc.window() / 1_200;
    for _ in 0..pkts {
      fc.on_ack(1_200, ms(t_ms - 200), ms(t_ms), Duration::from_millis(200));
    }
    t_ms += 200;
  }
  let w_at_second_loss = fc.window();
  assert!(w_at_second_loss < 2_560 * 1_200);
  fc.on_congestion_event(ms(t_ms - 100), ms(t_ms));
  let reduced = w_at_second_loss * 7 / 10;
  assert_eq!(fc.window(), reduced);

  // Build a fresh control experiencing its FIRST loss at the exact same w_at_second_loss
  // (no fast convergence -> w_max = w_at_second_loss instead of 0.85 * w_at_second_loss).
  let mut ctrl = Cubic::new(1_200);
  ctrl.on_ack(
    w_at_second_loss - ctrl.window(),
    ms(0),
    ms(t_ms - 100),
    Duration::from_millis(200),
  );
  ctrl.on_congestion_event(ms(t_ms - 100), ms(t_ms));
  assert_eq!(ctrl.window(), reduced);

  // Over the first 10 rounds, fast convergence aims for a lower w_max (0.85 * w) so it stays
  // strictly below the non-fast-convergence control while still growing above reduced cwnd.
  let mut run_t = t_ms + 200;
  for _ in 0..10 {
    let n_fc = fc.window() / 1_200;
    for _ in 0..n_fc {
      fc.on_ack(
        1_200,
        ms(run_t - 150),
        ms(run_t),
        Duration::from_millis(200),
      );
    }
    let n_ctrl = ctrl.window() / 1_200;
    for _ in 0..n_ctrl {
      ctrl.on_ack(
        1_200,
        ms(run_t - 150),
        ms(run_t),
        Duration::from_millis(200),
      );
    }
    run_t += 200;
  }
  assert!(fc.window() > reduced);
  assert!(fc.window() < ctrl.window());

  // Over 110 more rounds (120 total), fast convergence crosses its lower K earlier and accelerates.
  for _ in 0..110 {
    let n_fc = fc.window() / 1_200;
    for _ in 0..n_fc {
      fc.on_ack(
        1_200,
        ms(run_t - 150),
        ms(run_t),
        Duration::from_millis(200),
      );
    }
    run_t += 200;
  }
  assert!(fc.window() > w_at_second_loss);

  // 2. Second loss when cwnd >= prior w_max does NOT apply fast convergence (matches single loss).
  let mut no_fc = Cubic::new(1_200);
  no_fc.on_congestion_event(ms(0), ms(10)); // w_max = 12_000, cwnd = 8_400
  let mut cur = 200u64;
  while no_fc.window() < 20_000 {
    let pkts = no_fc.window() / 1_200;
    for _ in 0..pkts {
      no_fc.on_ack(1_200, ms(cur - 100), ms(cur), Duration::from_millis(100));
    }
    cur += 100;
  }
  let w_hi = no_fc.window();
  no_fc.on_congestion_event(ms(cur - 50), ms(cur));
  let mut single = Cubic::new(1_200);
  single.on_ack(
    w_hi - single.window(),
    ms(0),
    ms(cur - 50),
    Duration::from_millis(100),
  );
  single.on_congestion_event(ms(cur - 50), ms(cur));
  assert_eq!(no_fc.window(), single.window());
  for r in 1..=5u64 {
    let at = cur + r * 100;
    no_fc.on_ack(1_200, ms(at - 50), ms(at), Duration::from_millis(100));
    single.on_ack(1_200, ms(at - 50), ms(at), Duration::from_millis(100));
    assert_eq!(no_fc.window(), single.window());
  }
}

#[test]
fn cubic_rtt_drop_growth_cap_ack_ratio_and_timestamp_underflow() {
  // 1. Sharp RTT drop in concave region makes target < cwnd -> cwnd does NOT shrink.
  let mut c_drop = Cubic::new(1_200);
  c_drop.on_ack(
    500 * 1_200 - c_drop.window(),
    ms(0),
    ms(10),
    Duration::from_secs(1),
  );
  c_drop.on_congestion_event(ms(10), ms(20));
  c_drop.on_ack(c_drop.window(), ms(50), ms(100), Duration::from_secs(1));
  let w_pre = c_drop.window();
  assert_eq!(w_pre, 484_992);
  c_drop.on_ack(1_200, ms(99), ms(100), Duration::from_millis(1));
  assert_eq!(c_drop.window(), w_pre);

  // 2. Small 1 ms RTT and huge convex target: per-ACK growth capped at bytes / 2.
  let mut c_cap = Cubic::new(1_200);
  c_cap.on_congestion_event(ms(0), ms(10));
  c_cap.on_ack(1_200, ms(20), ms(100), Duration::from_millis(1));
  let before_cap = c_cap.window();
  c_cap.on_ack(1_200, ms(50_000), ms(50_100), Duration::from_millis(1));
  assert_eq!(c_cap.window() - before_cap, 600);

  // 3. At the 1.5 * cwnd cap, acknowledging 40 packets grows cwnd by exact 20 MSS
  //    identically for ACK ratios of 1, 2, and 10 packets per ACK.
  for ratio in [1u64, 2, 10] {
    let mut cr = Cubic::new(1_200);
    cr.on_congestion_event(ms(10), ms(20));
    cr.on_ack(1_200, ms(50), ms(100), Duration::from_millis(100));
    let w_start = cr.window();
    for _ in 0..(40 / ratio) {
      cr.on_ack(
        1_200 * ratio,
        ms(50_000),
        ms(50_100),
        Duration::from_millis(100),
      );
    }
    assert_eq!(cr.window(), w_start + 20 * 1_200, "ratio={ratio}");
  }

  // 4. ACK timestamp earlier than CA epoch_start completes without underflow or panic.
  let mut c_back = Cubic::new(1_200);
  c_back.on_congestion_event(ms(10), ms(20));
  c_back.on_ack(1_200, ms(100), ms(500), Duration::from_millis(20));
  let w_ep = c_back.window();
  c_back.on_ack(1_200, ms(101), ms(400), Duration::from_millis(20));
  assert!(c_back.window() >= w_ep);
}

#[test]
fn cubic_idle_epoch_shift_transient_zero_flight_and_zero_byte_send() {
  // 1. Transient in_flight == 0 between RTT-spaced full bursts does NOT shift epoch_start
  //    and grows cwnd strictly past post-loss ssthresh.
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
  let _ = establish_rtt(&mut rec, Space::Data, ms(0), Duration::from_millis(100));
  let _ = rec.sent(ms(120), Space::Data, pkt(1_200, true));
  let _ = rec.sent(ms(121), Space::Data, pkt(1_200, true));
  let _ = rec.sent(ms(122), Space::Data, pkt(1_200, true));
  let p4 = rec.sent(ms(123), Space::Data, pkt(1_200, true));
  ack_ranges_at(
    &mut rec,
    ms(223),
    Space::Data,
    &[(p4, p4)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  let post_loss = rec.window();
  assert_eq!(post_loss, 8_400);

  let mut t = 300u64;
  for _ in 0..6 {
    let pkts = rec.window() / INITIAL_DATAGRAM;
    let mut lo = 0u64;
    let mut hi = 0u64;
    for k in 0..pkts {
      let pn = rec.sent(ms(t), Space::Data, pkt(1_200, true));
      if k == 0 {
        lo = pn;
      }
      hi = pn;
    }
    ack_ranges_at(
      &mut rec,
      ms(t + 100),
      Space::Data,
      &[(lo, hi)],
      None,
      Duration::ZERO,
      true,
    )
    .unwrap();
    assert_eq!(rec.in_flight(), 0);
    t += 100;
  }
  assert!(rec.window() > post_loss);

  // 2. 5-second idle gap shifts epoch_start forward so cwnd does not jump on resume;
  //    sending a 0-byte non-in-flight packet while idle does not disturb the epoch shift.
  let mut shifted = Cubic::new(1_200);
  let mut unshifted = Cubic::new(1_200);
  shifted.on_congestion_event(ms(10), ms(20));
  unshifted.on_congestion_event(ms(10), ms(20));
  // Start CA epoch at t = 100 ms on both.
  shifted.on_ack(1_200, ms(50), ms(100), Duration::from_millis(100));
  unshifted.on_ack(1_200, ms(50), ms(100), Duration::from_millis(100));
  let w_at_epoch = shifted.window();

  shifted.set_idle(Some(ms(100)));
  // 5-second idle gap ends at t = 5_100 ms -> epoch shifts forward on next ACK.
  shifted.clear_idle();
  shifted.on_ack(1_200, ms(5_100), ms(5_200), Duration::from_millis(100));
  unshifted.on_ack(1_200, ms(5_100), ms(5_200), Duration::from_millis(100));
  assert!(shifted.window() < unshifted.window());
  assert!(shifted.window() <= w_at_epoch + 200);

  // End-to-end Recovery(Cubic): under-utilized ACK arms idle_since, 0-byte non-in-flight
  // send leaves in_flight and window unchanged, and resuming after 5 s via room() shifts epoch.
  let mut r_idle = rec_with(true, CongestionAlgorithm::Cubic);
  let _ = establish_rtt(&mut r_idle, Space::Data, ms(0), Duration::from_millis(20));
  let _ = r_idle.sent(ms(40), Space::Data, pkt(1_200, true));
  let _ = r_idle.sent(ms(41), Space::Data, pkt(1_200, true));
  let _ = r_idle.sent(ms(42), Space::Data, pkt(1_200, true));
  let p_l = r_idle.sent(ms(43), Space::Data, pkt(1_200, true));
  ack_ranges_at(
    &mut r_idle,
    ms(63),
    Space::Data,
    &[(p_l, p_l)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  let w_post = r_idle.window();
  // Exit recovery with a full 7-packet flight so epoch_start = 120 ms.
  let mut lo = 0u64;
  let mut hi = 0u64;
  for k in 0..7u64 {
    let pn = r_idle.sent(ms(100), Space::Data, pkt(1_200, true));
    if k == 0 {
      lo = pn;
    }
    hi = pn;
  }
  assert_eq!(r_idle.room(ms(100), Space::Data, true), Room::Window);
  ack_ranges_at(
    &mut r_idle,
    ms(120),
    Space::Data,
    &[(lo, hi)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  let w_ep = r_idle.window();
  assert!(w_ep > w_post);

  // Two small packets spaced > 1 RTT drop used below window so ACK marks unused (idle_since).
  let s1 = r_idle.sent(ms(200), Space::Data, pkt(1_200, true));
  let s2 = r_idle.sent(ms(225), Space::Data, pkt(1_200, true));
  ack_ranges_at(
    &mut r_idle,
    ms(245),
    Space::Data,
    &[(s1, s2)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(r_idle.window(), w_ep);
  assert_eq!(r_idle.in_flight(), 0);

  // Zero-byte non-in-flight packet during idle leaves in_flight == 0 and window unchanged.
  let _zero = r_idle.sent(ms(2_500), Space::Data, pkt(0, false));
  assert_eq!(r_idle.in_flight(), 0);
  assert_eq!(r_idle.window(), w_ep);

  // Resume at t = 5_245 ms (5 s idle gap) by filling window until room() returns Window.
  let mut r_lo = 0u64;
  let mut r_hi = 0u64;
  let mut sent_n = 0u64;
  while matches!(r_idle.room(ms(5_245), Space::Data, true), Room::Octets(_)) {
    let pn = r_idle.sent(ms(5_245), Space::Data, pkt(1_200, true));
    if sent_n == 0 {
      r_lo = pn;
    }
    r_hi = pn;
    sent_n += 1;
  }
  ack_ranges_at(
    &mut r_idle,
    ms(5_265),
    Space::Data,
    &[(r_lo, r_hi)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  // Epoch shifted by 5 s, so growth over 1 RTT is modest (< 1 MSS), not a 5-second convex surge.
  assert!(r_idle.window() <= w_ep + INITIAL_DATAGRAM);

  // 3. App-limited 1 MB/round trajectory with loss at 640 packets (~750 KB -> 448 packets).
  let mut c_app = Cubic::new(1_200);
  c_app.on_ack(
    640 * 1_200 - c_app.window(),
    ms(0),
    ms(10),
    Duration::from_millis(200),
  );
  c_app.on_congestion_event(ms(10), ms(20));
  assert_eq!(c_app.window(), 448 * 1_200);
  let app_cap = 1_048_576u64;
  let mut now_ms = 220u64;
  let mut frozen_window: Option<u64> = None;
  let mut idle_rounds = 0u32;
  for _ in 0..120 {
    let w = c_app.window();
    let flight = w.min(app_cap);
    if flight + 1_200 <= w {
      c_app.set_idle(Some(ms(now_ms)));
      let prev = *frozen_window.get_or_insert(w);
      assert_eq!(w, prev);
      idle_rounds += 1;
      now_ms += 200;
      continue;
    }
    c_app.clear_idle();
    let mut rem = flight;
    while rem > 0 {
      let step = rem.min(1_200);
      c_app.on_ack(
        step,
        ms(now_ms - 180),
        ms(now_ms),
        Duration::from_millis(200),
      );
      rem -= step;
    }
    now_ms += 200;
  }
  assert!(idle_rounds >= 20);
  assert!(c_app.window() > 640 * 1_200);
  assert!(c_app.window() <= app_cap + 12 * 1_200);
}

#[test]
fn cubic_persistent_congestion_slow_start_exit_and_in_flight_invariant() {
  // 1. Persistent congestion collapses CUBIC to min_window (slow start), and crossing
  //    ssthresh into CA starts with w_max = cwnd and K = 0 (immediate convex growth).
  let mut cc = Cubic::new(1_200);
  cc.on_ack(
    100 * 1_200 - cc.window(),
    ms(0),
    ms(10),
    Duration::from_millis(100),
  );
  cc.on_congestion_event(ms(10), ms(20)); // ssthresh = 70 * d = 84_000, w_max = 120_000
  assert_eq!(cc.ssthresh(), 84_000);
  cc.on_persistent_congestion();
  assert_eq!(cc.window(), 2_400);

  // Slow start grows linearly up to and past ssthresh = 84_000.
  cc.on_ack(81_600, ms(30), ms(130), Duration::from_millis(100));
  assert_eq!(cc.window(), 84_000);

  // First CA ACK starts epoch with K = 0, w_max = 84_000 (not pre-outage 120_000):
  // compare against a reference Cubic whose loss happened at 120_000 (K = 5_212 ms, concave jump).
  let mut ref_no_pc = Cubic::new(1_200);
  ref_no_pc.on_ack(
    100 * 1_200 - ref_no_pc.window(),
    ms(0),
    ms(10),
    Duration::from_millis(100),
  );
  ref_no_pc.on_congestion_event(ms(10), ms(20));
  cc.on_ack(1_200, ms(200), ms(300), Duration::from_millis(100));
  ref_no_pc.on_ack(1_200, ms(200), ms(300), Duration::from_millis(100));
  // With K = 0, W_cubic(0.1 s) = 84_000 + 0.48 B (tiny), whereas ref_no_pc jumps toward 120_000.
  assert!(cc.window() < ref_no_pc.window());
  assert!(cc.window() >= 84_000);

  // 2. Multi-seed CUBIC bytes_in_flight invariant across sends, ACKs, losses, ECN CE signals,
  //    set_datagram MTU updates, and discards.
  let seeds = if cfg!(miri) { 4u64 } else { 20u64 };
  for seed in 0..seeds {
    let mut rng = Rng::new(seed ^ 0x188_c0b1c);
    let limits = Limits::new()
      .with_congestion(CongestionAlgorithm::Cubic)
      .with_max_packets_in_flight(64)
      .with_max_items(128);
    let mut rec =
      Recovery::<u32>::with_reserved(true, limits, std::alloc::Global).expect("reserve");
    let mut now_ns = 10 * MS;
    let mut pns: [Vec<u64>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    let mut ecn_marked = [0u64; 3];
    let mut ce_total = [0u64; 3];
    let mut discarded = [false; 3];

    for _ in 0..80 {
      now_ns += (1 + rng.range(30)) * MS;
      let now = Time::from_nanos(now_ns);
      let si = rng.range_usize(3);
      let space = Space::ALL[si];
      match rng.range(10) {
        0..=4 => {
          if discarded[si] {
            continue;
          }
          let eliciting = rng.chance(0.8);
          let padded = !eliciting && rng.chance(0.4);
          let ecn = rec.ecn_capable() && rng.chance(0.5);
          if (eliciting || padded) && matches!(rec.room(now, space, true), Room::Full) {
            continue;
          }
          let size = (40 + rng.range(1_400)) as u16;
          let pn = rec.sent(
            now,
            space,
            Sent {
              size,
              eliciting,
              padded,
              ecn,
              path_probe: eliciting && rng.chance(0.1),
            },
          );
          if ecn {
            ecn_marked[si] += 1;
          }
          pns[si].push(pn);
        }
        5..=7 => {
          if discarded[si] || pns[si].is_empty() {
            continue;
          }
          let take = 1 + rng.range_usize(4).min(pns[si].len() - 1);
          let start = pns[si].len() - take;
          let chosen: Vec<u64> = pns[si][start..].to_vec();
          let ranges = ranges_from_numbers(&chosen);
          let ecn = if ecn_marked[si] > 0 && rng.chance(0.5) {
            if rng.chance(0.3) && ce_total[si] < ecn_marked[si] {
              ce_total[si] += 1;
            }
            let ect0 = ecn_marked[si].saturating_sub(ce_total[si]);
            Some(EcnCounts::new(ect0, 0, ce_total[si]).unwrap())
          } else {
            None
          };
          let _ = ack_ranges_at(&mut rec, now, space, &ranges, ecn, Duration::ZERO, true);
        }
        8 => {
          rec.set_datagram(1_200 + rng.range(400));
        }
        _ => {
          if discarded[si] {
            continue;
          }
          rec.discard(space, |_, _| {});
          pns[si].clear();
          if space != Space::Data {
            discarded[si] = true;
          }
        }
      }
      assert_eq!(rec.in_flight(), rec.debug_in_flight_sum(), "seed={seed}");
      #[cfg(feature = "simulation")]
      rec.check().expect("recovery invariant");
    }
  }
}

#[test]
fn utilization_gates_single_cwnd_packet_slow_start_and_ca_bursts() {
  // 1. Single packet filling the entire initial cwnd (12_000 B) is congestion-limited
  //    rather than app-limited, so acknowledging it doubles cwnd to 24_000 and drains in_flight.
  for alg in [CongestionAlgorithm::NewReno, CongestionAlgorithm::Cubic] {
    let mut rec = rec_with(true, alg);
    let p0 = rec.sent(ms(0), Space::Data, pkt(12_000, true));
    assert_eq!(rec.in_flight(), 12_000);
    assert_eq!(rec.room(ms(0), Space::Data, true), Room::Window);
    ack_ranges_at(
      &mut rec,
      ms(20),
      Space::Data,
      &[(p0, p0)],
      None,
      Duration::ZERO,
      true,
    )
    .unwrap();
    assert_eq!(rec.in_flight(), 0);
    assert_eq!(rec.window(), 24_000);
  }

  // 2. Slow start grows up to 2 * max_in_flight after a utilized flight, then stops growing
  //    when subsequent small sends remain below half cwnd.
  for alg in [CongestionAlgorithm::NewReno, CongestionAlgorithm::Cubic] {
    let mut rec = rec_with(true, alg);
    let _ = establish_rtt(&mut rec, Space::Data, ms(0), Duration::from_millis(20));
    let mut lo = 0u64;
    let mut hi = 0u64;
    for k in 0..10u64 {
      let pn = rec.sent(ms(40), Space::Data, pkt(1_200, true));
      if k == 0 {
        lo = pn;
      }
      hi = pn;
    }
    ack_ranges_at(
      &mut rec,
      ms(60),
      Space::Data,
      &[(lo, hi)],
      None,
      Duration::ZERO,
      true,
    )
    .unwrap();
    assert_eq!(rec.window(), 24_000);

    // Advance 2 RTTs with 1-packet sends (1_200 << 24_000 / 2): window stops growing.
    let s1 = rec.sent(ms(100), Space::Data, pkt(1_200, true));
    let s2 = rec.sent(ms(125), Space::Data, pkt(1_200, true));
    ack_ranges_at(
      &mut rec,
      ms(145),
      Space::Data,
      &[(s1, s2)],
      None,
      Duration::ZERO,
      true,
    )
    .unwrap();
    assert_eq!(rec.window(), 24_000);
  }

  // 3. NewReno CA: under-utilized bursts leave both cwnd and acked_bytes unchanged,
  //    whereas bursts reaching the threshold accumulate acked_bytes and grow cwnd.
  let mut r_ca = rec_with(true, CongestionAlgorithm::NewReno);
  let _ = establish_rtt(&mut r_ca, Space::Data, ms(0), Duration::from_millis(20));
  let _ = r_ca.sent(ms(40), Space::Data, pkt(1_200, true)); // pn 1 (lost)
  let p2 = r_ca.sent(ms(41), Space::Data, pkt(1_200, true));
  let _ = r_ca.sent(ms(42), Space::Data, pkt(1_200, true));
  let _ = r_ca.sent(ms(43), Space::Data, pkt(1_200, true));
  let p5 = r_ca.sent(ms(44), Space::Data, pkt(1_200, true));
  ack_ranges_at(
    &mut r_ca,
    ms(64),
    Space::Data,
    &[(p2, p5)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(r_ca.window(), 6_000);

  // Drop prev_most_in_flight via two spaced 1-packet sends, then send ten 2-packet bursts
  // (2_400 + 1_200 <= 6_000 -> under-utilized): cwnd stays 6_000 AND acked_bytes stays 0.
  let u1 = r_ca.sent(ms(100), Space::Data, pkt(1_200, true));
  let u2 = r_ca.sent(ms(125), Space::Data, pkt(1_200, true));
  ack_ranges_at(
    &mut r_ca,
    ms(145),
    Space::Data,
    &[(u1, u2)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  let mut t = 180u64;
  for _ in 0..10 {
    let a = r_ca.sent(ms(t), Space::Data, pkt(1_200, true));
    let b = r_ca.sent(ms(t), Space::Data, pkt(1_200, true));
    ack_ranges_at(
      &mut r_ca,
      ms(t + 20),
      Space::Data,
      &[(a, b)],
      None,
      Duration::ZERO,
      true,
    )
    .unwrap();
    t += 40;
  }
  assert_eq!(r_ca.window(), 6_000);

  // Now send a utilized 5-packet flight (6_000 + 1_200 > 6_000): ACKing 4 packets (4_800 B)
  // proves acked_bytes was still 0 (window stays 6_000), and ACKing the 5th reaches 6_000 -> 7_200.
  let mut f = Vec::new();
  for _ in 0..5 {
    f.push(r_ca.sent(ms(t), Space::Data, pkt(1_200, true)));
  }
  ack_ranges_at(
    &mut r_ca,
    ms(t + 20),
    Space::Data,
    &[(f[0], f[3])],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(r_ca.window(), 6_000);
  ack_ranges_at(
    &mut r_ca,
    ms(t + 20),
    Space::Data,
    &[(f[4], f[4])],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(r_ca.window(), 7_200);
}
