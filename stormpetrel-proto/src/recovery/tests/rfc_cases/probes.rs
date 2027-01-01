use super::super::super::{Fate, Owed, View, congestion::Cubic};
use super::super::{collect_fates, ms, pkt};
use super::{ack_ranges_at, confirmed_view, establish_rtt, rec_with, unconfirmed_view};
use crate::{
  limits::CongestionAlgorithm,
  received::{EcnCodepoint, Received, Space},
  time::Time,
};
use core::time::Duration;
use std::vec::Vec;

#[test]
fn pto_backoff_exponential_1_to_6_zero_var_and_large_count_no_overflow() {
  // 1. Non-zero rtt_var (20 ms RTT, var=10 ms -> base PTO = 60 ms, Data PTO = 85 ms).
  let mut r_init = rec_with(true, CongestionAlgorithm::Cubic);
  let _ = establish_rtt(
    &mut r_init,
    Space::Initial,
    ms(0),
    Duration::from_millis(20),
  );
  let _ = r_init.sent(ms(100), Space::Initial, pkt(1_200, true));
  let v_init = unconfirmed_view(true, [true, false, false]);
  for k in 1..=6u32 {
    let due = r_init.deadline(&v_init).expect("init pto");
    let _ = r_init.handle_deadline(due, &v_init, |_, _| {});
    assert_eq!(r_init.pto_count(), k as u8);
    let expected = ms(100).saturating_add(Duration::from_millis(60 * (1u64 << k)));
    assert_eq!(r_init.deadline(&v_init), Some(expected));
  }

  // Confirmed Data PTO with 3 consecutive expirations backs off 8x while base RTT/var stay fixed.
  let mut r_data = rec_with(true, CongestionAlgorithm::Cubic);
  r_data.set_peer_max_ack_delay(Duration::from_millis(25));
  let _ = establish_rtt(&mut r_data, Space::Data, ms(0), Duration::from_millis(20));
  let srtt_before = r_data.rtt();
  let var_before = r_data.rtt_var();
  let _ = r_data.sent(ms(100), Space::Data, pkt(1_200, true));
  let v_data = confirmed_view(true);
  let initial_dl = r_data.deadline(&v_data).unwrap();
  assert_eq!(initial_dl, ms(185));
  for k in 1..=3u32 {
    let due = r_data.deadline(&v_data).unwrap();
    let _ = r_data.handle_deadline(due, &v_data, |_, _| {});
    assert_eq!(r_data.pto_count(), k as u8);
  }
  assert_eq!(
    r_data.deadline(&v_data),
    Some(ms(100).saturating_add(Duration::from_millis(85 * 8)))
  );
  assert_eq!(r_data.rtt(), srtt_before);
  assert_eq!(r_data.rtt_var(), var_before);

  // 2. Zero rtt_var (0 ns RTT sample -> 4 * rtt_var clamped to 1 ms kGranularity).
  let mut r_zero = rec_with(true, CongestionAlgorithm::Cubic);
  let _ = establish_rtt(&mut r_zero, Space::Initial, ms(0), Duration::ZERO);
  let _ = r_zero.sent(ms(50), Space::Initial, pkt(1_200, true));
  for k in 1..=6u32 {
    let due = r_zero.deadline(&v_init).expect("zero var pto");
    let _ = r_zero.handle_deadline(due, &v_init, |_, _| {});
    assert_eq!(r_zero.pto_count(), k as u8);
    let expected = ms(50).saturating_add(Duration::from_millis(1u64 << k));
    assert_eq!(r_zero.deadline(&v_init), Some(expected));
  }

  // 3. Very large PTO count (saturating u8 past 255) and near-u64::MAX timestamp never overflow.
  let mut r_big = rec_with(true, CongestionAlgorithm::Cubic);
  let _ = r_big.sent(ms(10), Space::Data, pkt(1_200, true));
  for _ in 0..300 {
    let due = r_big.deadline(&v_data).expect("big pto");
    let owed = r_big.handle_deadline(due, &v_data, |_, _| {});
    assert_eq!(owed.get(Space::Data), 2);
  }
  assert_eq!(r_big.pto_count(), u8::MAX);
  let capped_due = r_big.deadline(&v_data).expect("capped pto");
  assert_eq!(
    capped_due,
    ms(10).saturating_add(Duration::from_millis(1_024 * (1u64 << 16)))
  );
  let _ = r_big.sent(
    Time::from_nanos(u64::MAX - 500),
    Space::Data,
    pkt(1_200, true),
  );
  assert_eq!(r_big.deadline(&v_data), Some(Time::from_nanos(u64::MAX)));
}

#[test]
fn pto_expiry_requests_probes_without_loss_and_probe_ack_declares_loss() {
  // 1. Initial PTO does not fire 1 ns early and fires on deadline.
  let mut r_init = rec_with(true, CongestionAlgorithm::Cubic);
  let _ = r_init.sent(ms(10), Space::Initial, pkt(1_200, true));
  let v_init = unconfirmed_view(true, [true, false, false]);
  let due_init = r_init.deadline(&v_init).unwrap();
  assert_eq!(due_init, ms(1_009));
  assert_eq!(
    r_init.handle_deadline(
      Time::from_nanos(due_init.as_nanos() - 1),
      &v_init,
      |_, _| {}
    ),
    Owed::NONE
  );
  assert_eq!(r_init.pto_count(), 0);
  let owed_init = r_init.handle_deadline(due_init, &v_init, |_, _| {});
  assert_eq!(owed_init.get(Space::Initial), 2);
  assert_eq!(r_init.pto_count(), 1);

  // 2. Data PTO does not fire 1 ns early, consecutive PTOs increment pto_count without loss,
  //    sending a PTO probe adds to in_flight, and ACKing the probe declares earlier packets lost.
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
  let v_data = confirmed_view(true);
  for id in 1..=3u32 {
    assert!(rec.item(Space::Data, id));
    let _ = rec.sent(ms(10), Space::Data, pkt(1_200, true));
  }
  let due0 = rec.deadline(&v_data).unwrap();
  assert_eq!(due0, ms(1_034));
  let mut log = Vec::new();
  assert_eq!(
    rec.handle_deadline(
      Time::from_nanos(due0.as_nanos() - 1),
      &v_data,
      collect_fates(&mut log)
    ),
    Owed::NONE
  );
  assert!(log.is_empty());
  assert_eq!(rec.pto_count(), 0);

  for expected_count in 1..=3u8 {
    let due = rec.deadline(&v_data).unwrap();
    let owed = rec.handle_deadline(due, &v_data, collect_fates(&mut log));
    assert_eq!(owed.get(Space::Data), 2);
    assert_eq!(rec.pto_count(), expected_count);
    assert!(log.is_empty());
    assert_eq!(rec.in_flight(), 3 * 1_200);
  }
  let probe_t = rec.deadline(&v_data).unwrap();
  assert!(rec.probe(Space::Data, true, collect_fates(&mut log)));
  assert!(log.is_empty());
  assert!(rec.item(Space::Data, 4));
  let p_probe = rec.sent(probe_t, Space::Data, pkt(1_200, true));
  assert_eq!(rec.in_flight(), 4 * 1_200);

  let ack_log = ack_ranges_at(
    &mut rec,
    probe_t.saturating_add(Duration::from_millis(50)),
    Space::Data,
    &[(p_probe, p_probe)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(
    ack_log,
    [
      (1, Fate::Lost),
      (2, Fate::Lost),
      (3, Fate::Lost),
      (4, Fate::Acked),
    ]
  );
  assert_eq!(rec.ring_packets_len(Space::Data), 0);
  assert_eq!(rec.in_flight(), 0);

  // 3. Send pn 0 and pn 1, ACK only pn 0 -> no loss, PTO fires with pto_count = 1 and zero loss.
  let mut r_pair = rec_with(true, CongestionAlgorithm::Cubic);
  assert!(r_pair.item(Space::Data, 10));
  let a0 = r_pair.sent(ms(0), Space::Data, pkt(1_200, true));
  assert!(r_pair.item(Space::Data, 11));
  let _a1 = r_pair.sent(ms(5), Space::Data, pkt(1_200, true));
  let l0 = ack_ranges_at(
    &mut r_pair,
    ms(40),
    Space::Data,
    &[(a0, a0)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(l0, [(10, Fate::Acked)]);
  assert_eq!(r_pair.in_flight(), 1_200);
  let dl = r_pair.deadline(&v_data).expect("pto for pn 1");
  let mut p_lost = Vec::new();
  let owed_pair = r_pair.handle_deadline(dl, &v_data, collect_fates(&mut p_lost));
  assert_eq!(owed_pair.get(Space::Data), 2);
  assert_eq!(r_pair.pto_count(), 1);
  assert!(p_lost.is_empty());
  assert_eq!(r_pair.in_flight(), 1_200);
}

#[test]
fn loss_timer_precedes_pto_early_fire_keeps_armed_then_transitions_to_pto() {
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
  let view = confirmed_view(true);

  // 0 timers armed initially.
  assert_eq!(rec.deadline(&view), None);

  // Establish 80 ms RTT (var = 40 ms, loss_delay = 90 ms, Data PTO = 80 + 160 + 25 = 265 ms).
  let _ = establish_rtt(&mut rec, Space::Data, ms(0), Duration::from_millis(80));
  assert_eq!(rec.deadline(&view), None);

  // Only PTO armed when a packet is in flight with no loss timer.
  assert!(rec.item(Space::Data, 1));
  let _p1 = rec.sent(ms(105), Space::Data, pkt(1_200, true));
  assert_eq!(rec.deadline(&view), Some(ms(105 + 265)));

  assert!(rec.item(Space::Data, 2));
  let p2 = rec.sent(ms(110), Space::Data, pkt(1_200, true));
  assert!(rec.item(Space::Data, 3));
  let _p3 = rec.sent(ms(120), Space::Data, pkt(1_200, true));

  // ACK pn 2 at 190 ms (latest = 80 ms -> loss_delay = 90 ms): both loss timer (195 ms)
  // and tail packet pn 3 PTO apply; deadline exposes only the loss timer.
  ack_ranges_at(
    &mut rec,
    ms(190),
    Space::Data,
    &[(p2, p2)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rec.deadline(&view), Some(ms(195)));
  // Loss timer stays armed even when anti-amplification blocks PTO (may_send = false).
  let blocked = View {
    may_send: false,
    ..view
  };
  assert_eq!(rec.deadline(&blocked), Some(ms(195)));

  // Early fire at 194 ms leaves loss timer armed and PTO disarmed.
  let mut log = Vec::new();
  let owed_early = rec.handle_deadline(ms(194), &view, collect_fates(&mut log));
  assert_eq!(owed_early, Owed::NONE);
  assert!(log.is_empty());
  assert_eq!(rec.pto_count(), 0);
  assert_eq!(rec.deadline(&view), Some(ms(195)));

  // Fire at 195 ms declares pn 1 lost without increasing pto_count, clears loss timer,
  // and transitions deadline to pn 3's PTO.
  let owed_loss = rec.handle_deadline(ms(195), &view, collect_fates(&mut log));
  assert_eq!(owed_loss, Owed::NONE);
  assert_eq!(log, [(1, Fate::Lost)]);
  assert_eq!(rec.pto_count(), 0);
  let pto_dl = rec.deadline(&view).expect("tail packet pto");
  assert!(pto_dl > ms(195));

  // Firing PTO doubles backoff, requests 2 probes, re-arms PTO, and declares no loss.
  log.clear();
  let owed_pto = rec.handle_deadline(pto_dl, &view, collect_fates(&mut log));
  assert_eq!(owed_pto.get(Space::Data), 2);
  assert_eq!(rec.pto_count(), 1);
  assert!(log.is_empty());
  assert!(rec.deadline(&view).unwrap() > pto_dl);

  // Client anti-deadlock PTO with zero packets in flight requests 1 probe.
  let mut c = rec_with(true, CongestionAlgorithm::Cubic);
  let v_ad = unconfirmed_view(true, [false, true, false]);
  let ad_dl = c.deadline(&v_ad).expect("anti-deadlock pto");
  let owed_ad = c.handle_deadline(ad_dl, &v_ad, |_, _| {});
  assert_eq!(owed_ad.get(Space::Handshake), 1);
  assert_eq!(c.pto_count(), 1);
}

#[test]
fn pto_simultaneous_spaces_single_backoff_and_server_probe_transitions() {
  let mut srv = rec_with(false, CongestionAlgorithm::Cubic);
  let _i0 = srv.sent(ms(0), Space::Initial, pkt(1_200, true));
  let _h0 = srv.sent(ms(0), Space::Handshake, pkt(1_200, true));
  let _d0 = srv.sent(ms(0), Space::Data, pkt(1_200, true));
  let view = unconfirmed_view(false, [true, true, true]);

  // Simultaneous Initial + Handshake expiry triggers a single backoff and probes both.
  let due1 = srv.deadline(&view).expect("combined pto");
  let owed1 = srv.handle_deadline(due1, &view, |_, _| {});
  assert_eq!(srv.pto_count(), 1);
  assert_eq!(owed1.get(Space::Initial), 1);
  assert_eq!(owed1.get(Space::Handshake), 1);
  assert_eq!(owed1.get(Space::Data), 0);

  // Once Initial packet is acknowledged, subsequent PTO probes only Handshake.
  ack_ranges_at(
    &mut srv,
    ms(1_050),
    Space::Initial,
    &[(0, 0)],
    None,
    Duration::ZERO,
    false,
  )
  .unwrap();
  assert_eq!(srv.pto_count(), 0);
  let due2 = srv.deadline(&view).expect("handshake pto");
  let owed2 = srv.handle_deadline(due2, &view, |_, _| {});
  assert_eq!(srv.pto_count(), 1);
  assert_eq!(owed2.get(Space::Initial), 0);
  assert_eq!(owed2.get(Space::Handshake), 2);
  assert_eq!(owed2.get(Space::Data), 0);
}

#[test]
fn pto_unconfirmed_clears_on_initial_ack_and_client_anti_deadlock_disarms_on_hs_ack() {
  // 1. Fresh manager with no armed timers leaves timers disarmed and counters zero.
  let mut idle_rec = rec_with(true, CongestionAlgorithm::Cubic);
  let v_empty = unconfirmed_view(true, [false, false, false]);
  assert_eq!(idle_rec.deadline(&v_empty), None);
  let mut lost = Vec::new();
  assert_eq!(
    idle_rec.handle_deadline(ms(5_000), &v_empty, collect_fates(&mut lost)),
    Owed::NONE
  );
  assert!(lost.is_empty());
  assert_eq!(idle_rec.pto_count(), 0);

  // 2. Validated/confirmed path arms PTO on eliciting send and disarms when nothing in flight.
  let mut val = rec_with(true, CongestionAlgorithm::Cubic);
  let v_conf = confirmed_view(true);
  assert_eq!(val.deadline(&v_conf), None);
  let p0 = val.sent(ms(10), Space::Data, pkt(1_200, true));
  assert!(val.deadline(&v_conf).is_some());
  ack_ranges_at(
    &mut val,
    ms(30),
    Space::Data,
    &[(p0, p0)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(val.deadline(&v_conf), None);

  // 3. Before handshake completion, ACKing all Initial packets clears timer even with 0-RTT
  //    Data packets in flight (on server, and on client once Handshake ACK validates address).
  let mut srv = rec_with(false, CongestionAlgorithm::Cubic);
  let si0 = srv.sent(ms(0), Space::Initial, pkt(1_200, true));
  let _sd0 = srv.sent(ms(1), Space::Data, pkt(1_200, true));
  let v_srv = unconfirmed_view(false, [true, false, true]);
  assert!(srv.deadline(&v_srv).is_some());
  ack_ranges_at(
    &mut srv,
    ms(20),
    Space::Initial,
    &[(si0, si0)],
    None,
    Duration::ZERO,
    false,
  )
  .unwrap();
  assert_eq!(srv.deadline(&v_srv), None);
  assert_eq!(srv.in_flight(), 1_200);

  // 4. Unconfirmed client with Handshake keys and zero packets in flight arms anti-deadlock
  //    PTO (cancelled when amplification-limited); receiving a Handshake ACK completes peer
  //    address validation, resets pto_count, and disarms the anti-deadlock PTO.
  let mut cli = rec_with(true, CongestionAlgorithm::Cubic);
  let mut v_cli = unconfirmed_view(true, [false, true, false]);
  v_cli.heard = ms(100);
  assert_eq!(cli.deadline(&v_cli), Some(ms(1_099)));
  v_cli.may_send = false;
  assert_eq!(cli.deadline(&v_cli), None);
  v_cli.may_send = true;

  let h0 = cli.sent(ms(110), Space::Handshake, pkt(1_200, true));
  let due = cli.deadline(&v_cli).unwrap();
  let _ = cli.handle_deadline(due, &v_cli, |_, _| {});
  assert_eq!(cli.pto_count(), 1);

  ack_ranges_at(
    &mut cli,
    due.saturating_add(Duration::from_millis(10)),
    Space::Handshake,
    &[(h0, h0)],
    None,
    Duration::ZERO,
    false,
  )
  .unwrap();
  assert_eq!(cli.pto_count(), 0);
  assert_eq!(cli.deadline(&v_cli), None);
}

#[test]
fn pto_non_in_flight_ack_keeps_pto_armed_and_1ns_rtt_granularity_and_max_ack_delay() {
  // 1. Acknowledging a non-congestion-controlled packet keeps PTO armed for another
  //    ack-eliciting packet still in flight.
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
  let v_conf = confirmed_view(true);
  let q0 = rec.sent(ms(10), Space::Data, pkt(40, false));
  let _e1 = rec.sent(ms(20), Space::Data, pkt(1_200, true));
  ack_ranges_at(
    &mut rec,
    ms(30),
    Space::Data,
    &[(q0, q0)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rec.deadline(&v_conf), Some(ms(20 + 1_024)));

  // 2. After a 1 ns RTT sample in Handshake, PTO is at least 1 ms (kGranularity) in the future.
  let mut r_hs = rec_with(true, CongestionAlgorithm::Cubic);
  let h0 = r_hs.sent(ms(10), Space::Handshake, pkt(1_200, true));
  ack_ranges_at(
    &mut r_hs,
    Time::from_nanos(ms(10).as_nanos() + 1),
    Space::Handshake,
    &[(h0, h0)],
    None,
    Duration::ZERO,
    false,
  )
  .unwrap();
  let _h1 = r_hs.sent(ms(50), Space::Handshake, pkt(1_200, true));
  let v_hs = unconfirmed_view(true, [false, true, false]);
  assert_eq!(
    r_hs.deadline(&v_hs),
    Some(Time::from_nanos(ms(51).as_nanos() + 1))
  );

  // 3. Peer max_ack_delay applies only to Data PTO (not Initial), while local Received
  //    max_ack_delay independently governs delayed Data ACKs.
  let mut r_mad = rec_with(true, CongestionAlgorithm::Cubic);
  r_mad.set_peer_max_ack_delay(Duration::from_millis(80));
  let _ = r_mad.sent(ms(0), Space::Initial, pkt(1_200, true));
  let _ = r_mad.sent(ms(0), Space::Data, pkt(1_200, true));
  assert_eq!(
    r_mad.deadline(&unconfirmed_view(true, [true, false, false])),
    Some(ms(999))
  );
  assert_eq!(r_mad.deadline(&v_conf), Some(ms(1_079)));

  let mut rx = Received::new(Space::Data);
  rx.set_max_ack_delay(Duration::from_millis(12));
  assert!(rx.insert(ms(100), 0, true, EcnCodepoint::NotEct));
  assert_eq!(rx.ack_deadline(), Some(ms(112)));
}

#[test]
fn discard_initial_and_handshake_clears_timers_and_preserves_data() {
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
  let _ = establish_rtt(&mut rec, Space::Initial, ms(0), Duration::from_millis(40));

  // Arm Initial loss timer.
  assert!(rec.item(Space::Initial, 1));
  let _i1 = rec.sent(ms(102), Space::Initial, pkt(1_200, true));
  let i2 = rec.sent(ms(105), Space::Initial, pkt(1_200, true));
  ack_ranges_at(
    &mut rec,
    ms(145),
    Space::Initial,
    &[(i2, i2)],
    None,
    Duration::ZERO,
    false,
  )
  .unwrap();

  // Send 3 Handshake packets (ACK 2 of them) + 1 Data packet (1300 B).
  assert!(rec.item(Space::Handshake, 10));
  let h0 = rec.sent(ms(150), Space::Handshake, pkt(1_000, true));
  assert!(rec.item(Space::Handshake, 11));
  let h1 = rec.sent(ms(151), Space::Handshake, pkt(1_100, true));
  assert!(rec.item(Space::Handshake, 12));
  let _h2 = rec.sent(ms(152), Space::Handshake, pkt(1_200, true));
  assert!(rec.item(Space::Data, 20));
  let _d0 = rec.sent(ms(153), Space::Data, pkt(1_300, true));

  ack_ranges_at(
    &mut rec,
    ms(190),
    Space::Handshake,
    &[(h0, h1)],
    None,
    Duration::ZERO,
    false,
  )
  .unwrap();
  // Remaining in flight: Initial pn 1 (1200) + HS pn 2 (1200) + Data pn 0 (1300) = 3700.
  assert_eq!(rec.in_flight(), 3_700);

  // Discard Initial: clears Initial loss timer and subtracts only Initial bytes.
  let mut init_log = Vec::new();
  rec.discard(Space::Initial, collect_fates(&mut init_log));
  assert_eq!(init_log, [(1, Fate::Acked)]);
  assert_eq!(rec.in_flight(), 2_500);
  let v_no_init = unconfirmed_view(true, [false, true, true]);
  assert!(rec.deadline(&v_no_init).unwrap() > ms(190));

  // Sending in discarded Initial while keys[0] == false does not re-arm Initial timer.
  let _ = rec.sent(ms(191), Space::Initial, pkt(40, false));
  assert!(rec.deadline(&v_no_init).unwrap() > ms(190));

  // Discard Handshake: clears Handshake counters and subtracts only remaining HS bytes (1200),
  // preserving Data packet (1300 B) intact.
  let mut hs_log = Vec::new();
  rec.discard(Space::Handshake, collect_fates(&mut hs_log));
  assert_eq!(hs_log, [(12, Fate::Acked)]);
  assert_eq!(rec.ring_packets_len(Space::Handshake), 0);
  assert_eq!(rec.in_flight(), 1_300);
  assert_eq!(rec.ring_packets_len(Space::Data), 1);

  // Confirming handshake past Data PTO schedules probing for Application Data only.
  let mut r_conf = rec_with(true, CongestionAlgorithm::Cubic);
  let _ = r_conf.sent(ms(0), Space::Data, pkt(1_200, true));
  r_conf.discard(Space::Handshake, |_, _| {});
  let v_conf = confirmed_view(true);
  assert_eq!(r_conf.deadline(&v_conf), Some(ms(1_024)));
  let owed = r_conf.handle_deadline(ms(1_500), &v_conf, |_, _| {});
  assert_eq!(owed.get(Space::Initial), 0);
  assert_eq!(owed.get(Space::Handshake), 0);
  assert_eq!(owed.get(Space::Data), 2);
}

#[test]
fn ack_on_discarded_initial_space_settles_nothing() {
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
  assert!(rec.item(Space::Initial, 1));
  let _p0 = rec.sent(ms(0), Space::Initial, pkt(1_200, true));
  assert!(rec.item(Space::Initial, 2));
  let _p1 = rec.sent(ms(10), Space::Initial, pkt(1_200, true));

  let mut discarded = Vec::new();
  rec.discard(Space::Initial, collect_fates(&mut discarded));
  assert_eq!(discarded, [(1, Fate::Acked), (2, Fate::Acked)]);
  assert_eq!(rec.in_flight(), 0);

  let after = ack_ranges_at(
    &mut rec,
    ms(50),
    Space::Initial,
    &[(0, 1)],
    None,
    Duration::ZERO,
    false,
  )
  .unwrap();
  assert!(after.is_empty());
  assert_eq!(rec.in_flight(), 0);
}

#[test]
fn pto_timer_picks_earlier_of_initial_and_handshake_in_flight() {
  // 1. Initial sent earlier than Handshake (with an even earlier 0-RTT Data packet
  //    in flight): unconfirmed PTO equals Initial's deadline (10 + 999 = 1009 ms),
  //    not Handshake's (80 + 999 = 1079 ms) and not Data's (5 + 999 = 1004 ms).
  let mut r1 = rec_with(true, CongestionAlgorithm::Cubic);
  let _d0 = r1.sent(ms(5), Space::Data, pkt(1_200, true));
  let i0 = r1.sent(ms(10), Space::Initial, pkt(1_200, true));
  let _h0 = r1.sent(ms(80), Space::Handshake, pkt(1_200, true));
  let view = unconfirmed_view(true, [true, true, true]);
  assert_eq!(r1.deadline(&view), Some(ms(1_009)));

  // ACKing Initial at ms(30) establishes RTT = 20 ms (var = 10 ms -> base PTO = 60 ms)
  // and shifts PTO to Handshake's deadline (80 + 60 = 140 ms).
  ack_ranges_at(
    &mut r1,
    ms(30),
    Space::Initial,
    &[(i0, i0)],
    None,
    Duration::ZERO,
    false,
  )
  .unwrap();
  assert_eq!(r1.deadline(&view), Some(ms(140)));

  // 2. Handshake sent earlier than Initial with measured 20 ms RTT (base PTO = 60 ms):
  //    PTO picks Handshake (100 + 60 = 160 ms) over Initial (135 + 60 = 195 ms).
  let mut r2 = rec_with(true, CongestionAlgorithm::Cubic);
  let _ = establish_rtt(&mut r2, Space::Initial, ms(0), Duration::from_millis(20));
  let _h1 = r2.sent(ms(100), Space::Handshake, pkt(1_200, true));
  let _i1 = r2.sent(ms(135), Space::Initial, pkt(1_200, true));
  let v2 = unconfirmed_view(true, [true, true, false]);
  assert_eq!(r2.deadline(&v2), Some(ms(160)));

  // Sending a newer Handshake packet at ms(150) moves Handshake's PTO to 210 ms,
  // so PTO flips back to the earlier Initial deadline (135 + 60 = 195 ms).
  let _h2 = r2.sent(ms(150), Space::Handshake, pkt(1_200, true));
  assert_eq!(r2.deadline(&v2), Some(ms(195)));

  // Firing PTO at ms(195) doubles backoff (120 ms) and still picks the earlier
  // space: min(135 + 120, 150 + 120) = 255 ms.
  let owed = r2.handle_deadline(ms(195), &v2, |_, _| {});
  assert_eq!(r2.pto_count(), 1);
  assert_eq!(owed.get(Space::Initial), 1);
  assert_eq!(owed.get(Space::Handshake), 1);
  assert_eq!(r2.deadline(&v2), Some(ms(255)));
}
