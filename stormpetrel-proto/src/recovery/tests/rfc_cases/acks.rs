use super::super::super::{Fate, Recovery, Room, congestion::Cubic};
use super::super::{MS, Rng, US, collect_fates, decode_ack_buf, ms, pkt};
use super::{
  ack_ranges_at, confirmed_view, decode_received_ack, ecn_pkt, encode_ack_with_delay,
  establish_rtt, padded_non_eliciting, rec_with,
};
use crate::{
  frame::{AckRange, EcnCounts, Frame, decode_frame, encode_ack},
  limits::{CongestionAlgorithm, Limits},
  packet_number::{MAX_PACKET_NUMBER, PacketNumberLen, decode as decode_pn},
  received::{AckDue, DEFAULT_MAX_ACK_DELAY, EcnCodepoint, MAX_RANGES, Received, Space},
  time::Time,
  varint,
};
use core::{cmp::Reverse, time::Duration};
use std::{collections::BinaryHeap, vec::Vec};

// ============================================================================
// Section 1: Packet Number Spaces & Sent-Packet Tracking
// ============================================================================

#[test]
fn new_spaces_initialize_empty_with_no_duplicates() {
  let rec = rec_with(true, CongestionAlgorithm::Cubic);
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(Space::ALL, [Space::Initial, Space::Handshake, Space::Data]);
  for space in Space::ALL {
    assert_eq!(rec.next_packet_number(space), 0);
    assert_eq!(rec.largest_acked(space), None);
    assert_eq!(rec.ring_packets_len(space), 0);

    let rx = Received::new(space);
    assert_eq!(rx.largest_seen(), None);
    assert_eq!(rx.range_count(), 0);
    assert_eq!(rx.floor(), 0);
    assert!(rx.is_new(0));
    assert!(rx.is_new(1));
    assert!(rx.is_new(MAX_PACKET_NUMBER));
    assert!(!rx.is_new(MAX_PACKET_NUMBER + 1));
  }

  // Recording a packet in one space does not mark it duplicate in another.
  let mut rx_init = Received::new(Space::Initial);
  let rx_hs = Received::new(Space::Handshake);
  let rx_data = Received::new(Space::Data);
  assert!(rx_init.insert(ms(1), 0, true, EcnCodepoint::NotEct));
  assert!(!rx_init.is_new(0));
  assert!(rx_hs.is_new(0));
  assert!(rx_data.is_new(0));
}

#[test]
fn multi_range_ack_with_ecn_and_delay_settles_only_covered() {
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
  rec.set_peer_max_ack_delay(Duration::from_millis(25));

  // Establish initial 100 ms RTT so loss_delay = 112.5 ms.
  let p0 = rec.sent(ms(0), Space::Data, ecn_pkt(1_200, true));
  ack_ranges_at(
    &mut rec,
    ms(100),
    Space::Data,
    &[(p0, p0)],
    Some(EcnCounts::new(1, 0, 0).unwrap()),
    Duration::ZERO,
    true,
  )
  .unwrap();

  // Send pn 1..=7 closely spaced at t=110..116 ms so time threshold does not fire.
  for id in 1..=7u32 {
    assert!(rec.item(Space::Data, id));
    let pn = rec.sent(ms(110 + u64::from(id)), Space::Data, ecn_pkt(1_200, true));
    assert_eq!(pn, u64::from(id));
  }

  // Multi-range ACK covering [6..=7], [3..=4], [1..=1] (leaving gaps 2 and 5)
  // with ack_delay = 10 ticks (80 us at exponent 3 -> passed as 10 ms here)
  // and cumulative ECN counts ect0 = 6.
  let ecn = EcnCounts::new(6, 0, 0).unwrap();
  let wire = encode_ack_with_delay(125, &[(6, 7), (3, 4), (1, 1)], Some(ecn));
  let ack = decode_ack_buf(&wire);
  assert_eq!(ack.ack_delay(), 125);
  assert_eq!(ack.ecn(), Some(ecn));

  let mut log = Vec::new();
  rec
    .handle_ack(
      ms(227),
      Space::Data,
      &ack,
      Duration::from_millis(10),
      true,
      collect_fates(&mut log),
    )
    .unwrap();

  // pn 2 is 5 behind largest=7 -> lost by packet threshold; pn 5 is 2 behind
  // largest=7 and 112 ms < 112.5 ms loss_delay -> stays unacknowledged in flight!
  assert_eq!(
    log,
    [
      (2, Fate::Lost),
      (1, Fate::Acked),
      (3, Fate::Acked),
      (4, Fate::Acked),
      (6, Fate::Acked),
      (7, Fate::Acked),
    ]
  );
  assert_eq!(rec.in_flight(), 1_200);
  assert!(rec.ecn_capable());
  // latest = 227 - 117 = 110 ms, adjusted = 110 - 10 = 100 ms -> smoothed stays 100 ms.
  assert_eq!(rec.latest_rtt(), Duration::from_millis(110));
  assert_eq!(rec.rtt(), Duration::from_millis(100));
}

#[test]
fn early_ack_prevents_loss_and_cancel_pending_recovers_items() {
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);

  // Submit pn 0 (item 10) and pn 1 (item 11).
  assert!(rec.item(Space::Initial, 10));
  let p0 = rec.sent(ms(0), Space::Initial, pkt(1_200, true));
  assert!(rec.item(Space::Initial, 11));
  let _p1 = rec.sent(ms(10), Space::Initial, pkt(1_200, true));

  // Early ACK for pn 0 settles item 10 as Acked.
  let early = ack_ranges_at(
    &mut rec,
    ms(20),
    Space::Initial,
    &[(p0, p0)],
    None,
    Duration::ZERO,
    false,
  )
  .unwrap();
  assert_eq!(early, [(10, Fate::Acked)]);

  // Submit pn 2, 3, 4 (items 12, 13, 14) and ACK pn 4 -> only unacked pn 1 is lost,
  // never already-acked pn 0.
  assert!(rec.item(Space::Initial, 12));
  let _p2 = rec.sent(ms(30), Space::Initial, pkt(1_200, true));
  assert!(rec.item(Space::Initial, 13));
  let _p3 = rec.sent(ms(31), Space::Initial, pkt(1_200, true));
  assert!(rec.item(Space::Initial, 14));
  let p4 = rec.sent(ms(32), Space::Initial, pkt(1_200, true));

  let log = ack_ranges_at(
    &mut rec,
    ms(40),
    Space::Initial,
    &[(p4, p4)],
    None,
    Duration::ZERO,
    false,
  )
  .unwrap();
  assert_eq!(log, [(11, Fate::Lost), (14, Fate::Acked)]);

  // Reserve items for an unsubmitted packet and cancel it -> items returned Lost
  // without consuming a packet number.
  let next_before = rec.next_packet_number(Space::Initial);
  assert!(rec.item(Space::Initial, 50));
  assert!(rec.item(Space::Initial, 51));
  let mut cancelled = Vec::new();
  rec.cancel_pending(Space::Initial, collect_fates(&mut cancelled));
  assert_eq!(cancelled, [(50, Fate::Lost), (51, Fate::Lost)]);
  assert_eq!(rec.next_packet_number(Space::Initial), next_before);
}

#[test]
fn sent_tracks_in_flight_ecn_and_arms_pto_only_for_eliciting() {
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
  let view = confirmed_view(true);

  // Unpadded non-ack-eliciting packet: not in flight, no ring record, no PTO.
  let _q = rec.sent(ms(10), Space::Data, pkt(40, false));
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(rec.ring_packets_len(Space::Data), 0);
  assert_eq!(rec.deadline(&view), None);

  // Padded non-ack-eliciting packet: counts as in-flight and outstanding, no PTO.
  let _pad = rec.sent(ms(20), Space::Data, padded_non_eliciting(1_200));
  assert_eq!(rec.in_flight(), 1_200);
  assert_eq!(rec.ring_packets_len(Space::Data), 1);
  assert_eq!(rec.deadline(&view), None);

  // Ack-eliciting ECN packet: counts as in-flight, arms PTO, tracks ECN marking.
  let pe = rec.sent(ms(30), Space::Data, ecn_pkt(1_200, true));
  assert_eq!(rec.in_flight(), 2_400);
  assert_eq!(rec.ring_packets_len(Space::Data), 2);
  assert!(rec.deadline(&view).is_some());

  // ACKing the ECN-marked packet without ECN counts proves ECN marking was recorded.
  ack_ranges_at(
    &mut rec,
    ms(60),
    Space::Data,
    &[(pe, pe)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert!(!rec.ecn_capable());
}

#[test]
fn ack_only_packets_after_rtt_leave_tracking_and_slow_start_untouched() {
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
  let _ = establish_rtt(&mut rec, Space::Data, ms(0), Duration::from_millis(20));
  let win_before = rec.window();
  let ssthresh_before = rec.ssthresh();
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(rec.ring_packets_len(Space::Data), 0);
  let room_before = rec.room(ms(30), Space::Data, true);

  let q1 = rec.sent(ms(30), Space::Data, pkt(40, false));
  let q2 = rec.sent(ms(31), Space::Data, pkt(40, false));
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(rec.ring_packets_len(Space::Data), 0);
  assert_eq!(rec.room(ms(31), Space::Data, true), room_before);

  ack_ranges_at(
    &mut rec,
    ms(50),
    Space::Data,
    &[(q1, q2)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(rec.ring_packets_len(Space::Data), 0);
  assert_eq!(rec.window(), win_before);
  assert_eq!(rec.ssthresh(), ssthresh_before);
  assert_eq!(rec.ssthresh(), u64::MAX);
}

#[test]
fn non_in_flight_packet_loss_leaves_cwnd_and_slow_start_intact() {
  for alg in [CongestionAlgorithm::NewReno, CongestionAlgorithm::Cubic] {
    let mut rec = rec_with(true, alg);
    let _ = establish_rtt(&mut rec, Space::Data, ms(0), Duration::from_millis(20));
    let w_before = rec.window();
    assert_eq!(rec.ssthresh(), u64::MAX);

    // Non-eliciting, non-padded packet carrying an item enters the ring with in_flight == false.
    assert!(rec.item(Space::Data, 77));
    let _p_quiet = rec.sent(ms(30), Space::Data, pkt(40, false));
    assert_eq!(rec.in_flight(), 0);

    let p2 = rec.sent(ms(31), Space::Data, pkt(1_200, true));
    let _p3 = rec.sent(ms(32), Space::Data, pkt(1_200, true));
    let p4 = rec.sent(ms(33), Space::Data, pkt(1_200, true));
    let log = ack_ranges_at(
      &mut rec,
      ms(53),
      Space::Data,
      &[(p2, p4)],
      None,
      Duration::ZERO,
      true,
    )
    .unwrap();
    assert_eq!(log, [(77, Fate::Lost)]);
    assert!(rec.window() >= w_before, "{alg:?} must not cut cwnd");
    assert_eq!(rec.ssthresh(), u64::MAX, "{alg:?} must stay in slow start");
  }
}

#[test]
fn skip_initial_packet_numbers_and_track_first_sent_at_four() {
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
  for expected in 0..4u64 {
    assert_eq!(rec.skip_next(Space::Data), expected);
  }
  assert!(rec.item(Space::Data, 404));
  let pn = rec.sent(ms(10), Space::Data, pkt(1_200, true));
  assert_eq!(pn, 4);
  assert_eq!(rec.ring_packets_len(Space::Data), 1);
  assert_eq!(rec.in_flight(), 1_200);

  let log = ack_ranges_at(
    &mut rec,
    ms(30),
    Space::Data,
    &[(4, 4)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(log, [(404, Fate::Acked)]);
  assert_eq!(rec.in_flight(), 0);
}

#[test]
fn ack_for_untracked_ranges_settles_nothing() {
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
  let _q0 = rec.sent(ms(0), Space::Data, pkt(40, false));
  let _q1 = rec.sent(ms(1), Space::Data, pkt(40, false));
  assert!(rec.item(Space::Data, 10));
  let p2 = rec.sent(ms(2), Space::Data, pkt(1_200, true));

  // ACK pn 2 first so pn 2 settles and drains.
  let log1 = ack_ranges_at(
    &mut rec,
    ms(20),
    Space::Data,
    &[(p2, p2)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(log1, [(10, Fate::Acked)]);

  // ACK covering only untracked pn 0..=1 succeeds and settles nothing.
  let log2 = ack_ranges_at(
    &mut rec,
    ms(30),
    Space::Data,
    &[(0, 1)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert!(log2.is_empty());

  // A lower-numbered ACK (!raised_largest) still settles earlier unacknowledged packets.
  let mut rec2 = rec_with(true, CongestionAlgorithm::Cubic);
  let _ = establish_rtt(&mut rec2, Space::Data, ms(0), Duration::from_millis(100));
  assert!(rec2.item(Space::Data, 20));
  let pa = rec2.sent(ms(100), Space::Data, pkt(1_200, true));
  assert!(rec2.item(Space::Data, 21));
  let pb = rec2.sent(ms(101), Space::Data, pkt(1_200, true));
  assert!(rec2.item(Space::Data, 22));
  let pc = rec2.sent(ms(102), Space::Data, pkt(1_200, true));
  let hi_ack = ack_ranges_at(
    &mut rec2,
    ms(110),
    Space::Data,
    &[(pc, pc)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(hi_ack, [(22, Fate::Acked)]);
  let lo_ack = ack_ranges_at(
    &mut rec2,
    ms(115),
    Space::Data,
    &[(pa, pb)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(lo_ack, [(20, Fate::Acked), (21, Fate::Acked)]);
  assert_eq!(rec2.in_flight(), 0);
}

#[test]
fn middle_ack_preserves_ascending_order_and_discard_drains_remaining() {
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
  for id in 0..5u32 {
    assert!(rec.item(Space::Data, id));
    let _ = rec.sent(ms(100 + u64::from(id)), Space::Data, pkt(1_200, true));
  }

  // Acknowledge middle packet pn 2 at 140 ms (rtt = 38 ms, loss_delay = 42.75 ms;
  // pn 0 age is 40 ms < 42.75 ms and gap is 2 < 3, so pn 0 and pn 1 stay in flight).
  let mid = ack_ranges_at(
    &mut rec,
    ms(140),
    Space::Data,
    &[(2, 2)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(mid, [(2, Fate::Acked)]);
  assert_eq!(rec.in_flight(), 4 * 1_200);

  // Draining remaining packets yields 0, 1, 3, 4 in ascending order and empties tracker.
  let mut drained = Vec::new();
  rec.discard(Space::Data, collect_fates(&mut drained));
  assert_eq!(
    drained,
    [
      (0, Fate::Acked),
      (1, Fate::Acked),
      (3, Fate::Acked),
      (4, Fate::Acked),
    ]
  );
  assert_eq!(rec.ring_packets_len(Space::Data), 0);
  assert_eq!(rec.in_flight(), 0);

  // Second drain yields nothing.
  drained.clear();
  rec.discard(Space::Data, collect_fates(&mut drained));
  assert!(drained.is_empty());
}

#[test]
fn discard_zero_rtt_data_settles_in_flight_or_empty_when_acked() {
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
  for id in 10..13u32 {
    assert!(rec.item(Space::Data, id));
    let _ = rec.sent(ms(u64::from(id)), Space::Data, pkt(1_200, true));
  }
  assert_eq!(rec.in_flight(), 3 * 1_200);

  let mut log = Vec::new();
  rec.discard(Space::Data, collect_fates(&mut log));
  assert_eq!(
    log,
    [(10, Fate::Acked), (11, Fate::Acked), (12, Fate::Acked)]
  );
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(rec.next_packet_number(Space::Data), 3);

  // When all Data packets are already acknowledged, discard yields nothing.
  let mut rec2 = rec_with(true, CongestionAlgorithm::Cubic);
  assert!(rec2.item(Space::Data, 20));
  let p0 = rec2.sent(ms(0), Space::Data, pkt(1_200, true));
  assert!(rec2.item(Space::Data, 21));
  let p1 = rec2.sent(ms(1), Space::Data, pkt(1_200, true));
  let acked = ack_ranges_at(
    &mut rec2,
    ms(20),
    Space::Data,
    &[(p0, p1)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(acked, [(20, Fate::Acked), (21, Fate::Acked)]);

  log.clear();
  rec2.discard(Space::Data, collect_fates(&mut log));
  assert!(log.is_empty());
  assert_eq!(rec2.in_flight(), 0);
}

#[test]
fn multi_packet_ack_range_delivers_ascending_preserves_neighbors_and_ignores_dup() {
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
  // pn 0 carries no items.
  let _p0 = rec.sent(ms(0), Space::Data, pkt(1_200, true));
  for (offset, id) in [101u32, 102, 103, 104].into_iter().enumerate() {
    assert!(rec.item(Space::Data, id));
    let _ = rec.sent(ms(1 + offset as u64), Space::Data, pkt(1_200, true));
  }
  // Reserve a pending unsubmitted item for pn 5.
  assert!(rec.item(Space::Data, 105));

  // ACK range 1..=3 delivers 101, 102, 103 in ascending order; pn 4 and pending 105 stay intact.
  let first = ack_ranges_at(
    &mut rec,
    ms(20),
    Space::Data,
    &[(1, 3)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(
    first,
    [(101, Fate::Acked), (102, Fate::Acked), (103, Fate::Acked)]
  );
  // Front pn 0 settled lost at 3-packet threshold and holes 1..=3 reclaimed behind it, leaving pn 4.
  assert_eq!(rec.ring_packets_len(Space::Data), 1);

  // Duplicate ACK for 1..=3 settles nothing.
  let dup = ack_ranges_at(
    &mut rec,
    ms(25),
    Space::Data,
    &[(1, 3)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert!(dup.is_empty());

  // Submitting pn 5 commits pending item 105, and ACKing 4..=5 delivers 104 and 105.
  let p5 = rec.sent(ms(26), Space::Data, pkt(1_200, true));
  assert_eq!(p5, 5);
  let rest = ack_ranges_at(
    &mut rec,
    ms(40),
    Space::Data,
    &[(4, 5)],
    None,
    Duration::ZERO,
    true,
  )
  .unwrap();
  assert_eq!(rest, [(104, Fate::Acked), (105, Fate::Acked)]);
  assert_eq!(rec.ring_packets_len(Space::Data), 0);
}

#[test]
fn ack_range_detection_over_hundreds_of_packets_matches_exact_ranges() {
  let limits = Limits::new()
    .with_max_packets_in_flight(1_024)
    .with_max_items(1_024);
  let mut rec = Recovery::<u32>::with_reserved(true, limits, std::alloc::Global).expect("reserve");

  // Establish a 500 ms RTT (loss_delay = 562.5 ms) and advance next to 100
  // with non-in-flight packets so RTT stays pinned at 500 ms.
  let _ = establish_rtt(&mut rec, Space::Data, ms(0), Duration::from_millis(500));
  for _ in 1..100u64 {
    let _ = rec.sent(ms(500), Space::Data, pkt(40, false));
  }

  // Send packets 100..count carrying their own packet number as item ID.
  let count = if cfg!(miri) { 180u32 } else { 1_000u32 };
  for pn in 100..count {
    assert!(rec.item(Space::Data, pn));
    let got = rec.sent(ms(600), Space::Data, pkt(1_200, true));
    assert_eq!(got, u64::from(pn));
  }

  // Walk in 10-packet windows at t=1100 ms (RTT stays 500 ms, age 500 ms < 562.5 ms)
  // exercising disjoint, interleaved, duplicate, gap-filling, partially overlapping,
  // and lower-numbered ACK ranges.
  let mut base = 100u64;
  let mut acked_total = 0usize;
  while base + 10 <= u64::from(count) {
    // Disjoint / interleaved: [base+3..=base+4, base..=base+1] (gap base+2 is 2 < 3 behind base+4).
    let l1 = ack_ranges_at(
      &mut rec,
      ms(1_100),
      Space::Data,
      &[(base + 3, base + 4), (base, base + 1)],
      None,
      Duration::ZERO,
      true,
    )
    .unwrap();
    assert_eq!(
      l1,
      [
        (base as u32, Fate::Acked),
        ((base + 1) as u32, Fate::Acked),
        ((base + 3) as u32, Fate::Acked),
        ((base + 4) as u32, Fate::Acked),
      ]
    );

    // Duplicate of lower range settles nothing.
    let l_dup = ack_ranges_at(
      &mut rec,
      ms(1_100),
      Space::Data,
      &[(base, base + 1)],
      None,
      Duration::ZERO,
      true,
    )
    .unwrap();
    assert!(l_dup.is_empty());

    // Gap-filling + partially overlapping: [base+1..=base+6] settles only base+2, base+5, base+6.
    let l2 = ack_ranges_at(
      &mut rec,
      ms(1_100),
      Space::Data,
      &[(base + 1, base + 6)],
      None,
      Duration::ZERO,
      true,
    )
    .unwrap();
    assert_eq!(
      l2,
      [
        ((base + 2) as u32, Fate::Acked),
        ((base + 5) as u32, Fate::Acked),
        ((base + 6) as u32, Fate::Acked),
      ]
    );

    // Lower-numbered already-acked range settles nothing.
    if base > 100 {
      let l_low = ack_ranges_at(
        &mut rec,
        ms(1_100),
        Space::Data,
        &[(100, 104)],
        None,
        Duration::ZERO,
        true,
      )
      .unwrap();
      assert!(l_low.is_empty());
    }

    // Complete window: [base+5..=base+9] settles only base+7, base+8, base+9.
    let l3 = ack_ranges_at(
      &mut rec,
      ms(1_100),
      Space::Data,
      &[(base + 5, base + 9)],
      None,
      Duration::ZERO,
      true,
    )
    .unwrap();
    assert_eq!(
      l3,
      [
        ((base + 7) as u32, Fate::Acked),
        ((base + 8) as u32, Fate::Acked),
        ((base + 9) as u32, Fate::Acked),
      ]
    );

    acked_total += l1.len() + l2.len() + l3.len();
    base += 10;
  }

  assert_eq!(acked_total, (count - 100) as usize);
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(rec.ring_packets_len(Space::Data), 0);
}

// ============================================================================
// Section 2: ACK Reception, Ranges, Delay & ECN Feedback (Received)
// ============================================================================

#[test]
fn received_ce_non_eliciting_records_count_without_ack() {
  for space in Space::ALL {
    let mut rx = Received::new(space);
    assert!(rx.insert(ms(10), 0, false, EcnCodepoint::Ce));
    assert_eq!(rx.ecn_counts(), Some(EcnCounts::new(0, 0, 1).unwrap()));
    assert_eq!(rx.ack_due(), AckDue::None);
    assert!(!rx.should_ack(ms(10_000)));
    assert_eq!(rx.ack_deadline(), None);
  }
}

#[test]
fn received_ecn_tracking_distinguishes_not_ect_from_all_ecn_marks() {
  let mut rx = Received::new(Space::Data);
  assert!(rx.insert(ms(0), 0, true, EcnCodepoint::NotEct));
  assert!(rx.insert(ms(1), 1, true, EcnCodepoint::NotEct));
  assert_eq!(rx.ecn_counts(), None);

  let mut buf = [0u8; 64];
  let (len, _) = rx.write(ms(1), 64, &mut buf).unwrap();
  assert_eq!(buf[0], 0x02, "Not-ECT only must emit plain ACK frame");
  let (_, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
    panic!("expected ACK");
  };
  assert_eq!(ack.ecn(), None);

  // Each ECN codepoint increments only its own counter; NotEct leaves all three unchanged.
  assert!(rx.insert(ms(2), 2, true, EcnCodepoint::Ect0));
  assert_eq!(rx.ecn_counts(), Some(EcnCounts::new(1, 0, 0).unwrap()));
  assert!(rx.insert(ms(3), 3, true, EcnCodepoint::Ect1));
  assert_eq!(rx.ecn_counts(), Some(EcnCounts::new(1, 1, 0).unwrap()));
  assert!(rx.insert(ms(4), 4, true, EcnCodepoint::Ce));
  assert_eq!(rx.ecn_counts(), Some(EcnCounts::new(1, 1, 1).unwrap()));
  assert!(rx.insert(ms(5), 5, true, EcnCodepoint::NotEct));
  assert_eq!(rx.ecn_counts(), Some(EcnCounts::new(1, 1, 1).unwrap()));

  let (len2, _) = rx.write(ms(5), 64, &mut buf).unwrap();
  assert_eq!(buf[0], 0x03, "ECN-marked packets must emit ACK_ECN frame");
  let (_, Frame::Ack(ack2)) = decode_frame(&buf[..len2]).unwrap() else {
    panic!("expected ACK");
  };
  assert_eq!(ack2.ecn(), Some(EcnCounts::new(1, 1, 1).unwrap()));

  // Each individual ECN codepoint on a fresh Received independently enables ACK_ECN (0x03).
  for (cp, expected) in [
    (EcnCodepoint::Ect0, EcnCounts::new(1, 0, 0).unwrap()),
    (EcnCodepoint::Ect1, EcnCounts::new(0, 1, 0).unwrap()),
    (EcnCodepoint::Ce, EcnCounts::new(0, 0, 1).unwrap()),
  ] {
    let mut single = Received::new(Space::Data);
    assert!(single.insert(ms(0), 0, true, cp));
    assert_eq!(single.ecn_counts(), Some(expected));
    let (n, _) = single.write(ms(0), 64, &mut buf).unwrap();
    assert_eq!(buf[0], 0x03);
    let (_, Frame::Ack(a)) = decode_frame(&buf[..n]).unwrap() else {
      panic!("expected ACK");
    };
    assert_eq!(a.ecn(), Some(expected));
  }
}

#[test]
fn received_ack_ecn_reserves_space_and_truncates_extra_ranges() {
  let mut rx_plain = Received::new(Space::Data);
  let mut rx_ecn = Received::new(Space::Data);
  for i in 0..8u64 {
    let pn = i * 2;
    assert!(rx_plain.insert(ms(0), pn, true, EcnCodepoint::NotEct));
    assert!(rx_ecn.insert(ms(0), pn, true, EcnCodepoint::Ect0));
  }

  // Room = 11 bytes: plain header (5 B) + 3 extra ranges (6 B) = 11 B -> 4 ranges.
  // With ECN (3 B for small counts), header+ECN = 8 B -> only 1 extra range fits (10 B) -> 2 ranges.
  let plain = decode_received_ack(&mut rx_plain, ms(0), 11).unwrap();
  let ecn_ack = decode_received_ack(&mut rx_ecn, ms(0), 11).unwrap();
  assert!(plain.len <= 11);
  assert!(ecn_ack.len <= 11);
  assert_eq!(plain.ecn, None);
  assert_eq!(ecn_ack.ecn, Some(EcnCounts::new(8, 0, 0).unwrap()));
  assert_eq!(plain.ranges.len(), 4);
  assert_eq!(ecn_ack.ranges.len(), 2);
  assert_eq!(
    ecn_ack.ranges,
    [
      AckRange::new(14, 14).unwrap(),
      AckRange::new(12, 12).unwrap()
    ]
  );

  // Room = 7 bytes fits 1 plain range (5 B) but not 1 range + 3-byte ECN (8 B):
  // write must return None without modifying the output buffer.
  let mut rx_tight = Received::new(Space::Data);
  assert!(rx_tight.insert(ms(0), 0, true, EcnCodepoint::Ect0));
  let mut buf = [0xccu8; 16];
  assert!(rx_tight.write(ms(0), 7, &mut buf).is_none());
  assert!(buf.iter().all(|&b| b == 0xcc));
}

#[test]
fn received_range_coalescing_disjoint_duplicates_and_abutting() {
  let mut rx = Received::new(Space::Data);

  // Disjoint runs stay separate without merging across gaps.
  for pn in [0u64, 1, 2, 5, 6, 7, 10, 11, 12] {
    assert!(rx.insert(ms(0), pn, false, EcnCodepoint::NotEct));
  }
  assert_eq!(rx.range_count(), 3);
  let decoded = decode_received_ack(&mut rx, ms(0), 128).unwrap();
  assert_eq!(
    decoded.ranges,
    [
      AckRange::new(10, 12).unwrap(),
      AckRange::new(5, 7).unwrap(),
      AckRange::new(0, 2).unwrap(),
    ]
  );

  // Identical / contained re-insertions return false and leave count and ranges unchanged.
  for dup in [0u64, 1, 2, 5, 6, 7, 10, 11, 12] {
    assert!(!rx.insert(ms(1), dup, true, EcnCodepoint::NotEct));
  }
  assert_eq!(rx.range_count(), 3);

  // Abut lower boundary of [10..=12] and upper boundary of [0..=2] -> still 3 ranges.
  assert!(rx.insert(ms(2), 9, false, EcnCodepoint::NotEct));
  assert!(rx.insert(ms(2), 3, false, EcnCodepoint::NotEct));
  assert_eq!(rx.range_count(), 3);

  // Bridge gaps 4 and 8 out of order -> coalesces into single contiguous range [0..=12].
  assert!(rx.insert(ms(3), 8, false, EcnCodepoint::NotEct));
  assert_eq!(rx.range_count(), 2);
  assert!(rx.insert(ms(3), 4, false, EcnCodepoint::NotEct));
  assert_eq!(rx.range_count(), 1);
  let merged = decode_received_ack(&mut rx, ms(3), 128).unwrap();
  assert_eq!(merged.ranges, [AckRange::new(0, 12).unwrap()]);
}

#[test]
fn received_two_descending_ranges_and_duplicate_marking() {
  let mut rx = Received::new(Space::Data);
  for pn in [0u64, 1, 2, 5, 6, 7] {
    assert!(rx.insert(ms(0), pn, true, EcnCodepoint::NotEct));
  }
  assert_eq!(rx.range_count(), 2);
  let decoded = decode_received_ack(&mut rx, ms(0), 64).unwrap();
  assert_eq!(decoded.largest, 7);
  assert_eq!(
    decoded.ranges,
    [AckRange::new(5, 7).unwrap(), AckRange::new(0, 2).unwrap()]
  );
  for seen in [0u64, 1, 2, 5, 6, 7] {
    assert!(!rx.is_new(seen));
  }
  assert!(rx.is_new(3));
  assert!(rx.is_new(4));
}

#[test]
fn received_dedup_unseen_initial_and_gap_tracking() {
  let mut rx = Received::new(Space::Data);
  assert!(rx.is_new(0));
  assert!(rx.is_new(1));

  assert!(rx.insert(ms(0), 0, false, EcnCodepoint::NotEct));
  assert!(rx.insert(ms(0), 1, false, EcnCodepoint::NotEct));
  assert!(rx.insert(ms(0), 3, false, EcnCodepoint::NotEct));
  assert!(!rx.is_new(0));
  assert!(!rx.is_new(1));
  assert!(!rx.is_new(3));
  assert!(rx.is_new(2));
  assert!(rx.is_new(200));
}

#[test]
fn received_full_32_ranges_evicts_lowest_on_higher_and_drops_lower() {
  let mut rx = Received::new(Space::Data);
  for i in 1..=(MAX_RANGES as u64) {
    assert!(rx.insert(ms(0), i * 2, true, EcnCodepoint::NotEct));
  }
  assert_eq!(rx.range_count(), MAX_RANGES);
  assert_eq!(rx.floor(), 0);

  // Inserting 0 below all 32 stored ranges drops it without altering stored ranges.
  let _ = rx.insert(ms(1), 0, false, EcnCodepoint::NotEct);
  assert_eq!(rx.range_count(), MAX_RANGES);
  assert_eq!(rx.floor(), 1);
  assert!(!rx.is_new(0));
  let before_evict = decode_received_ack(&mut rx, ms(1), 512).unwrap();
  assert_eq!(before_evict.ranges.len(), MAX_RANGES);
  assert_eq!(before_evict.ranges[0], AckRange::new(64, 64).unwrap());
  assert_eq!(
    before_evict.ranges[MAX_RANGES - 1],
    AckRange::new(2, 2).unwrap()
  );

  // Inserting 66 above all 32 ranges evicts lowest [2, 2] and raises floor to 3.
  assert!(rx.insert(ms(2), 66, true, EcnCodepoint::NotEct));
  assert_eq!(rx.range_count(), MAX_RANGES);
  assert_eq!(rx.floor(), 3);
  assert!(!rx.is_new(2));
  let after_evict = decode_received_ack(&mut rx, ms(2), 512).unwrap();
  assert_eq!(after_evict.ranges.len(), MAX_RANGES);
  assert_eq!(after_evict.ranges[0], AckRange::new(66, 66).unwrap());
  assert_eq!(
    after_evict.ranges[MAX_RANGES - 1],
    AckRange::new(4, 4).unwrap()
  );
}

#[test]
fn received_large_gaps_and_max_packet_number_range_encoding() {
  // Single AckRange spanning 1..=2^62-1 round-trips as one interval.
  let full = AckRange::new(1, varint::MAX).unwrap();
  let mut wire = [0u8; 64];
  let n = encode_ack(0, &[full], None, &mut wire).unwrap();
  let (used, Frame::Ack(ack)) = decode_frame(&wire[..n]).unwrap() else {
    panic!("expected ACK");
  };
  assert_eq!(used, n);
  assert_eq!(ack.range_count(), 1);
  assert_eq!(ack.largest_acked(), varint::MAX);
  assert_eq!(ack.first_ack_range(), varint::MAX - 1);
  assert_eq!(ack.ranges().collect::<Vec<_>>(), [full]);

  // Received accepts MAX_PACKET_NUMBER and rejects MAX_PACKET_NUMBER + 1.
  let mut rx_max = Received::new(Space::Data);
  assert!(rx_max.insert(ms(0), MAX_PACKET_NUMBER, true, EcnCodepoint::NotEct));
  assert!(!rx_max.insert(ms(0), MAX_PACKET_NUMBER + 1, true, EcnCodepoint::NotEct));
  assert_eq!(rx_max.largest_seen(), Some(MAX_PACKET_NUMBER));

  // Large gaps (10 and 10_000_000; 100 and 10_000) stay as 2 disjoint ranges.
  for (lo, hi) in [(10u64, 10_000_000u64), (100, 10_000)] {
    let mut rx = Received::new(Space::Data);
    assert!(rx.insert(ms(0), lo, true, EcnCodepoint::NotEct));
    assert!(rx.insert(ms(1), hi, true, EcnCodepoint::NotEct));
    assert_eq!(rx.range_count(), 2);
    assert_eq!(rx.floor(), 0);
    assert!(rx.is_new(lo + 1));
    assert!(!rx.is_new(lo));
    assert!(!rx.is_new(hi));
    let decoded = decode_received_ack(&mut rx, ms(1), 64).unwrap();
    assert_eq!(decoded.largest, hi);
    assert_eq!(
      decoded.ranges,
      [
        AckRange::new(hi, hi).unwrap(),
        AckRange::new(lo, lo).unwrap()
      ]
    );
  }
}

#[test]
fn received_ack_delay_exponent_scaling_and_varint_max_roundtrip() {
  // Exact right-shift check for exponents 0, 3, and 10.
  for (exp, expected_ticks) in [(0u8, 10_240u64), (3, 1_280), (10, 10)] {
    let mut rx = Received::new(Space::Data);
    rx.set_ack_delay_exponent(exp);
    assert!(rx.insert(ms(10), 0, true, EcnCodepoint::NotEct));
    let write_at = ms(10).saturating_add(Duration::from_micros(10_240));
    let decoded = decode_received_ack(&mut rx, write_at, 64).unwrap();
    assert_eq!(decoded.delay, expected_ticks, "exponent {exp}");
  }

  // Every exponent 0..=20 truncates downward by strictly less than 2^exp us.
  for exp in 0..=20u8 {
    let unit = 1u64 << exp;
    for extra in [0u64, 1, unit / 2, unit - 1] {
      let actual_us = unit.saturating_mul(3).saturating_add(extra);
      let mut rx = Received::new(Space::Data);
      rx.set_ack_delay_exponent(exp);
      assert!(rx.insert(ms(0), 0, true, EcnCodepoint::NotEct));
      let write_at = Time::from_nanos(actual_us.saturating_mul(US));
      let decoded = decode_received_ack(&mut rx, write_at, 64).unwrap();
      let decoded_us = decoded
        .delay
        .checked_shl(u32::from(exp))
        .expect("no shift overflow");
      assert!(decoded_us <= actual_us);
      assert!(actual_us - decoded_us < unit);
    }
  }

  // VarInt::MAX ACK delay encodes, decodes, and re-encodes without overflow.
  let range = [AckRange::new(5, 5).unwrap()];
  let mut buf1 = [0u8; 32];
  let n1 = encode_ack(varint::MAX, &range, None, &mut buf1).unwrap();
  let (used, frame) = decode_frame(&buf1[..n1]).unwrap();
  assert_eq!(used, n1);
  let Frame::Ack(ack) = frame else {
    panic!("expected ACK");
  };
  assert_eq!(ack.ack_delay(), varint::MAX);
  let mut buf2 = [0u8; 32];
  let n2 = frame.encode(&mut buf2).unwrap();
  assert_eq!(&buf2[..n2], &buf1[..n1]);

  // Received::write handles near-u64::MAX elapsed time without overflow.
  let mut rx_max = Received::new(Space::Data);
  rx_max.set_ack_delay_exponent(0);
  assert!(rx_max.insert(Time::from_nanos(0), 0, true, EcnCodepoint::NotEct));
  let decoded_max = decode_received_ack(&mut rx_max, Time::from_nanos(u64::MAX), 64).unwrap();
  assert_eq!(decoded_max.delay, u64::MAX / 1_000);
}

#[test]
fn received_ack_acked_prunes_below_trims_straddling_and_empties_at_max() {
  let mut rx = Received::new(Space::Data);
  for pn in [0u64, 1, 2, 5, 6, 7, 8, 9, 12, 13, 14, 15] {
    assert!(rx.insert(ms(0), pn, true, EcnCodepoint::NotEct));
  }
  assert!(decode_received_ack(&mut rx, ms(0), 128).is_some());

  // Prune through 7: drops [0..=2], trims [5..=9] to [8..=9], preserves [12..=15].
  rx.ack_acked(7);
  assert_eq!(rx.settled(), 8);
  let decoded = decode_received_ack(&mut rx, ms(1), 128).unwrap();
  assert_eq!(decoded.largest, 15);
  assert_eq!(
    decoded.ranges,
    [AckRange::new(12, 15).unwrap(), AckRange::new(8, 9).unwrap(),]
  );

  // Prune at max element (15): clears pending ACKs so write returns None.
  rx.ack_acked(15);
  assert_eq!(rx.settled(), 16);
  assert!(!rx.should_ack(ms(100)));
  assert_eq!(rx.ack_deadline(), None);
  assert!(decode_received_ack(&mut rx, ms(2), 128).is_none());

  // Older ACK acknowledged while newer ACK and newer packet remain unacked:
  // pruning advances only to older largest + 1 and keeps newer ranges open.
  let mut rx2 = Received::new(Space::Data);
  for pn in 0..=5u64 {
    assert!(rx2.insert(ms(0), pn, true, EcnCodepoint::NotEct));
  }
  let ack1 = decode_received_ack(&mut rx2, ms(0), 64).unwrap();
  assert_eq!(ack1.largest, 5);
  for pn in 6..=9u64 {
    assert!(rx2.insert(ms(10), pn, true, EcnCodepoint::NotEct));
  }
  let ack2 = decode_received_ack(&mut rx2, ms(10), 64).unwrap();
  assert_eq!(ack2.largest, 9);
  assert!(rx2.insert(ms(20), 10, true, EcnCodepoint::NotEct));
  assert!(rx2.insert(ms(21), 11, true, EcnCodepoint::NotEct));
  assert!(rx2.should_ack(ms(21)));

  // Partial overlap: acknowledging ACK #1 (largest = 5) leaves 6..=11 pending.
  rx2.ack_acked(5);
  assert_eq!(rx2.settled(), 6);
  assert!(rx2.should_ack(ms(21)));
  let ack3 = decode_received_ack(&mut rx2, ms(21), 64).unwrap();
  assert_eq!(ack3.largest, 11);
  assert_eq!(ack3.ranges, [AckRange::new(6, 11).unwrap()]);

  // Full coverage after write clears ack_needed.
  rx2.ack_acked(11);
  assert_eq!(rx2.settled(), 12);
  assert!(!rx2.should_ack(ms(1_000)));
  assert!(decode_received_ack(&mut rx2, ms(22), 64).is_none());
}

#[test]
fn received_data_ack_scheduling_delayed_immediate_and_reordering() {
  // 1. Default and custom max_ack_delay: 1st in-order -> Delayed, 2nd -> Immediate,
  //    single after write -> Delayed again.
  for delay_ms in [25u64, 40] {
    let mut rx = Received::new(Space::Data);
    rx.set_max_ack_delay(Duration::from_millis(delay_ms));
    assert!(rx.insert(ms(10), 0, true, EcnCodepoint::NotEct));
    let expected = ms(10 + delay_ms);
    assert_eq!(rx.ack_due(), AckDue::Delayed(expected));
    assert_eq!(rx.ack_deadline(), Some(expected));
    assert!(!rx.should_ack(Time::from_nanos(expected.as_nanos() - 1)));
    assert!(rx.should_ack(expected));

    assert!(rx.insert(ms(12), 1, true, EcnCodepoint::NotEct));
    assert_eq!(rx.ack_due(), AckDue::Immediate);
    assert_eq!(rx.ack_deadline(), None);
    assert!(rx.should_ack(ms(12)));
    assert!(decode_received_ack(&mut rx, ms(12), 64).is_some());
    assert_eq!(rx.ack_due(), AckDue::None);

    // Single eliciting packet after ACK waits for max_ack_delay again.
    assert!(rx.insert(ms(20), 2, true, EcnCodepoint::NotEct));
    assert_eq!(rx.ack_due(), AckDue::Delayed(ms(20 + delay_ms)));
    assert!(!rx.should_ack(ms(20)));
    assert!(rx.should_ack(ms(20 + delay_ms)));
  }

  // 2. Skipping packet 0 (receiving pn 1 first) schedules immediate ACK.
  let mut rx_skip0 = Received::new(Space::Data);
  assert!(rx_skip0.insert(ms(10), 1, true, EcnCodepoint::NotEct));
  assert_eq!(rx_skip0.ack_due(), AckDue::Immediate);
  assert!(rx_skip0.should_ack(ms(10)));

  // 3. After ACKing pn 1: receiving pn 0 triggers Immediate, whereas pn 2 is Delayed.
  let mut rx_back = Received::new(Space::Data);
  assert!(rx_back.insert(ms(10), 1, true, EcnCodepoint::NotEct));
  assert!(decode_received_ack(&mut rx_back, ms(10), 64).is_some());
  let mut rx_fwd = rx_back.clone();

  assert!(rx_back.insert(ms(15), 0, true, EcnCodepoint::NotEct));
  assert_eq!(rx_back.ack_due(), AckDue::Immediate);

  assert!(rx_fwd.insert(ms(15), 2, true, EcnCodepoint::NotEct));
  assert_eq!(
    rx_fwd.ack_due(),
    AckDue::Delayed(ms(15).saturating_add(DEFAULT_MAX_ACK_DELAY))
  );

  // 4. Sequence 9 -> write -> 10 (waits) -> 15 (immediate) -> 11 (keeps largest = 15).
  let mut rx_seq = Received::new(Space::Data);
  assert!(rx_seq.insert(ms(0), 9, true, EcnCodepoint::NotEct));
  assert!(rx_seq.should_ack(ms(0)));
  let ack9 = decode_received_ack(&mut rx_seq, ms(0), 64).unwrap();
  assert_eq!(ack9.largest, 9);
  assert_eq!(rx_seq.ack_due(), AckDue::None);

  assert!(rx_seq.insert(ms(5), 10, true, EcnCodepoint::NotEct));
  assert_eq!(
    rx_seq.ack_due(),
    AckDue::Delayed(ms(5).saturating_add(DEFAULT_MAX_ACK_DELAY))
  );
  assert!(rx_seq.insert(ms(6), 15, true, EcnCodepoint::NotEct));
  assert_eq!(rx_seq.ack_due(), AckDue::Immediate);
  assert!(rx_seq.insert(ms(7), 11, true, EcnCodepoint::NotEct));
  assert_eq!(rx_seq.largest_seen(), Some(15));
  let ack15 = decode_received_ack(&mut rx_seq, ms(7), 64).unwrap();
  assert_eq!(ack15.largest, 15);
}

#[test]
fn received_non_eliciting_out_of_order_does_not_trigger_or_reset_delay() {
  // Out-of-order non-eliciting 1 then 0 leaves ack_due None and count at 0,
  // so subsequent in-order eliciting 2 is Delayed and 3 is Immediate.
  let mut rx = Received::new(Space::Data);
  assert!(rx.insert(ms(0), 1, false, EcnCodepoint::NotEct));
  assert!(rx.insert(ms(1), 0, false, EcnCodepoint::NotEct));
  assert_eq!(rx.ack_due(), AckDue::None);
  assert!(!rx.should_ack(ms(1_000)));

  assert!(rx.insert(ms(10), 2, true, EcnCodepoint::NotEct));
  assert_eq!(
    rx.ack_due(),
    AckDue::Delayed(ms(10).saturating_add(DEFAULT_MAX_ACK_DELAY))
  );
  assert!(rx.insert(ms(12), 3, true, EcnCodepoint::NotEct));
  assert_eq!(rx.ack_due(), AckDue::Immediate);

  // Non-eliciting pn 2 after eliciting pn 1 neither triggers Immediate nor resets delayed timer.
  let mut rx2 = Received::new(Space::Data);
  assert!(rx2.insert(ms(0), 0, false, EcnCodepoint::NotEct));
  assert!(rx2.insert(ms(10), 1, true, EcnCodepoint::NotEct));
  let deadline = ms(10).saturating_add(DEFAULT_MAX_ACK_DELAY);
  assert_eq!(rx2.ack_deadline(), Some(deadline));

  assert!(rx2.insert(ms(20), 2, false, EcnCodepoint::NotEct));
  assert_eq!(rx2.ack_due(), AckDue::Delayed(deadline));
  assert_eq!(rx2.ack_deadline(), Some(deadline));
}

#[test]
fn received_write_short_room_leaves_timer_armed_and_truncates_cleanly() {
  // 1. Single range produces valid 1-range ACK within limit.
  let mut rx1 = Received::new(Space::Data);
  for pn in 10..=15u64 {
    assert!(rx1.insert(ms(0), pn, true, EcnCodepoint::NotEct));
  }
  let single = decode_received_ack(&mut rx1, ms(0), 16).unwrap();
  assert!(single.len <= 16);
  assert_eq!(single.largest, 15);
  assert_eq!(single.ranges, [AckRange::new(10, 15).unwrap()]);

  // 2. Room 1 byte short of fixed 1-range ACK (5 B): returns None, buffer untouched,
  //    and delayed ACK timer stays armed.
  let mut rx_short = Received::new(Space::Data);
  assert!(rx_short.insert(ms(10), 0, true, EcnCodepoint::NotEct));
  let due = ms(10).saturating_add(DEFAULT_MAX_ACK_DELAY);
  assert_eq!(rx_short.ack_deadline(), Some(due));
  let mut buf = [0x55u8; 16];
  assert!(rx_short.write(ms(10), 4, &mut buf).is_none());
  assert!(buf.iter().all(|&b| b == 0x55));
  assert_eq!(rx_short.ack_due(), AckDue::Delayed(due));
  assert_eq!(rx_short.ack_deadline(), Some(due));
  // Exact 5 bytes succeeds.
  assert_eq!(rx_short.write(ms(10), 5, &mut buf), Some((5, 0)));

  // 3. Two disjoint ranges (0 and 2 -> 7 B full, 5 B single): room 6 truncates to [2..=2],
  //    exact room 7 encodes both [(2, 2), (0, 0)].
  let mut rx2 = Received::new(Space::Data);
  assert!(rx2.insert(ms(0), 0, true, EcnCodepoint::NotEct));
  assert!(rx2.insert(ms(0), 2, true, EcnCodepoint::NotEct));
  let mut rx2_trunc = rx2.clone();
  let trunc = decode_received_ack(&mut rx2_trunc, ms(0), 6).unwrap();
  assert_eq!(trunc.len, 5);
  assert_eq!(trunc.ranges, [AckRange::new(2, 2).unwrap()]);
  let full = decode_received_ack(&mut rx2, ms(0), 7).unwrap();
  assert_eq!(full.len, 7);
  assert_eq!(
    full.ranges,
    [AckRange::new(2, 2).unwrap(), AckRange::new(0, 0).unwrap()]
  );

  // 4. Earlier frame occupying prefix bytes: remaining room truncates ACK without overflow.
  let mut rx_many = Received::new(Space::Data);
  for i in 0..10u64 {
    assert!(rx_many.insert(ms(0), i * 2, true, EcnCodepoint::NotEct));
  }
  let mut pkt_buf = [0xaau8; 24];
  let prefix = 15usize;
  let room = pkt_buf.len() - prefix; // 9 bytes -> fits 5 B + 2 extra ranges (4 B) = 9 B.
  let (written, largest_many) = rx_many
    .write(ms(0), room, &mut pkt_buf[prefix..])
    .expect("write truncated ack");
  assert!(prefix + written <= pkt_buf.len());
  assert_eq!(largest_many, 18);
  assert!(pkt_buf[..prefix].iter().all(|&b| b == 0xaa));
  let (used, Frame::Ack(ack)) = decode_frame(&pkt_buf[prefix..prefix + written]).unwrap() else {
    panic!("expected ACK");
  };
  assert_eq!(used, written);
  assert_eq!(ack.range_count(), 3);
}

#[test]
fn received_wire_ack_ranges_exact_fields_and_readonly_write() {
  let mut rx = Received::new(Space::Data);
  for pn in [100u64, 101, 104, 105, 110] {
    assert!(rx.insert(ms(0), pn, true, EcnCodepoint::NotEct));
  }
  let mut buf = [0u8; 32];
  let (len, largest) = rx.write(ms(0), 32, &mut buf).unwrap();
  assert_eq!(largest, 110);
  // type=0x02, largest=110 (0x40 0x6e), delay=0, count=2, first=0, gap1=3, len1=1, gap2=1, len2=1.
  assert_eq!(
    &buf[..len],
    &[0x02, 0x40, 0x6e, 0x00, 0x02, 0x00, 0x03, 0x01, 0x01, 0x01]
  );

  // Writing an ACK does not retire tracked ranges or block unreceived earlier packets.
  assert_eq!(rx.range_count(), 3);
  assert_eq!(rx.floor(), 0);
  assert!(rx.is_new(102));
  assert!(rx.is_new(103));
  assert!(rx.is_new(106));
  let mut buf2 = [0u8; 32];
  let (len2, largest2) = rx.write(ms(0), 32, &mut buf2).unwrap();
  assert_eq!(largest2, 110);
  assert_eq!(&buf2[..len2], &buf[..len]);
}

#[test]
fn received_single_eliciting_packets_fire_delayed_ack_with_open_cwnd() {
  let mut rec = rec_with(true, CongestionAlgorithm::Cubic);
  let mut rx = Received::new(Space::Data);
  rx.set_max_ack_delay(Duration::from_millis(20));

  for step in 0..4u64 {
    let t_rx = ms(step * 50);
    assert!(matches!(rec.room(t_rx, Space::Data, true), Room::Octets(_)));
    assert!(rx.insert(t_rx, step, true, EcnCodepoint::NotEct));
    let due = t_rx.saturating_add(Duration::from_millis(20));
    assert_eq!(rx.ack_deadline(), Some(due));
    assert!(!rx.should_ack(t_rx));
    assert!(rx.should_ack(due));
    let decoded = decode_received_ack(&mut rx, due, 64).unwrap();
    assert_eq!(decoded.largest, step);
    assert!(!rx.should_ack(due));
  }
}

// ============================================================================
// Section 3: Bidirectional ACK Exchange & Termination (Received + Recovery)
// ============================================================================

#[derive(Eq, PartialEq)]
struct NetPkt {
  number: u64,
  eliciting: bool,
  ack: Option<Vec<u8>>,
}

#[derive(Eq, PartialEq)]
enum BiEv {
  Send { is_b: bool },
  Rx { to_b: bool, pkt: NetPkt },
  AckTimer { is_b: bool, tag: u64 },
}

impl Ord for BiEv {
  fn cmp(&self, other: &Self) -> core::cmp::Ordering {
    let rank = |ev: &Self| match ev {
      Self::Send { .. } => 0u8,
      Self::Rx { .. } => 1,
      Self::AckTimer { .. } => 2,
    };
    rank(self).cmp(&rank(other))
  }
}

impl PartialOrd for BiEv {
  fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
    Some(self.cmp(other))
  }
}

struct BiPeer {
  rec: Recovery<u64>,
  rx: Received,
  timer_tag: u64,
  ack_packets_sent: usize,
  immediate_acks: usize,
}

impl BiPeer {
  fn new(client: bool, max_ack_delay: Duration) -> Self {
    let mut rx = Received::new(Space::Data);
    rx.set_max_ack_delay(max_ack_delay);
    let limits = Limits::new()
      .with_max_packets_in_flight(128)
      .with_max_items(128);
    Self {
      rec: Recovery::with_reserved(client, limits, std::alloc::Global).expect("reserve"),
      rx,
      timer_tag: 0,
      ack_packets_sent: 0,
      immediate_acks: 0,
    }
  }
}

struct BiConfig {
  owd_ns: u64,
  delay_a: Duration,
  delay_b: Duration,
  data_pkts_each: usize,
  spacing_ns: u64,
  drop_every_fifth: bool,
  seed: u64,
  random_drop_prob: f64,
  jitter_ns: u64,
}

fn push_bi_ev(q: &mut BinaryHeap<Reverse<(u64, u64, BiEv)>>, seq: &mut u64, at_ns: u64, ev: BiEv) {
  *seq += 1;
  q.push(Reverse((at_ns, *seq, ev)));
}

fn run_bidirectional_exchange(cfg: BiConfig) -> (BiPeer, BiPeer, usize) {
  let mut rng = Rng::new(cfg.seed);
  let mut peers = [
    BiPeer::new(true, cfg.delay_a),
    BiPeer::new(false, cfg.delay_b),
  ];
  let mut q: BinaryHeap<Reverse<(u64, u64, BiEv)>> = BinaryHeap::new();
  let mut seq = 0u64;

  // Schedule interleaved bidirectional data transmissions across >2 RTTs.
  for i in 0..cfg.data_pkts_each {
    let at_ns = (i as u64) * cfg.spacing_ns;
    push_bi_ev(&mut q, &mut seq, at_ns, BiEv::Send { is_b: false });
    push_bi_ev(&mut q, &mut seq, at_ns, BiEv::Send { is_b: true });
  }

  let mut drop_counter = 0u8;
  let mut events = 0usize;
  let max_events = 20_000usize;
  while let Some(Reverse((now_ns, _, ev))) = q.pop() {
    events += 1;
    assert!(
      events < max_events,
      "bidirectional ACK exchange failed to terminate"
    );
    let now = Time::from_nanos(now_ns);
    let idx = match ev {
      BiEv::Send { is_b } => {
        let sender = usize::from(is_b);
        let pn = peers[sender].rec.sent(now, Space::Data, pkt(1_200, true));
        drop_counter += 1;
        let mut drop_fifth = false;
        if drop_counter == 5 {
          drop_counter = 0;
          drop_fifth = cfg.drop_every_fifth;
        }
        let drop_rand = cfg.random_drop_prob > 0.0 && rng.chance(cfg.random_drop_prob);
        if !drop_fifth && !drop_rand {
          let jit = if cfg.jitter_ns > 0 {
            rng.range(cfg.jitter_ns)
          } else {
            0
          };
          push_bi_ev(
            &mut q,
            &mut seq,
            now_ns + cfg.owd_ns + jit,
            BiEv::Rx {
              to_b: !is_b,
              pkt: NetPkt {
                number: pn,
                eliciting: true,
                ack: None,
              },
            },
          );
        }
        continue;
      }
      BiEv::Rx { to_b, pkt: wire } => {
        let me = usize::from(to_b);
        if !peers[me]
          .rx
          .insert(now, wire.number, wire.eliciting, EcnCodepoint::NotEct)
        {
          continue;
        }
        if peers[me].rx.ack_due() == AckDue::Immediate {
          peers[me].immediate_acks += 1;
        }
        if let Some(ack_bytes) = wire.ack {
          let (_, Frame::Ack(ack)) = decode_frame(&ack_bytes).expect("decode ack") else {
            panic!("expected ACK");
          };
          let mut acked_largest_acks = Vec::new();
          peers[me]
            .rec
            .handle_ack(
              now,
              Space::Data,
              &ack,
              Duration::ZERO,
              true,
              |largest_acked_in_pkt, fate| {
                if fate == Fate::Acked {
                  acked_largest_acks.push(largest_acked_in_pkt);
                }
              },
            )
            .expect("handle ack");
          for settled_largest in acked_largest_acks {
            peers[me].rx.ack_acked(settled_largest);
          }
        }
        me
      }
      BiEv::AckTimer { is_b, tag } => {
        let me = usize::from(is_b);
        if peers[me].timer_tag != tag {
          continue;
        }
        me
      }
    };

    if peers[idx].rx.should_ack(now) {
      let mut buf = [0u8; 256];
      if let Some((len, largest)) = peers[idx].rx.write(now, 256, &mut buf) {
        let tracked = peers[idx].rec.item(Space::Data, largest);
        assert!(tracked);
        let pn = peers[idx].rec.sent(now, Space::Data, pkt(40, false));
        peers[idx].ack_packets_sent += 1;
        let jit = if cfg.jitter_ns > 0 {
          rng.range(cfg.jitter_ns)
        } else {
          0
        };
        push_bi_ev(
          &mut q,
          &mut seq,
          now_ns + cfg.owd_ns + jit,
          BiEv::Rx {
            to_b: idx == 0,
            pkt: NetPkt {
              number: pn,
              eliciting: false,
              ack: Some(buf[..len].to_vec()),
            },
          },
        );
      }
    } else if let Some(dl) = peers[idx].rx.ack_deadline() {
      peers[idx].timer_tag += 1;
      let tag = peers[idx].timer_tag;
      push_bi_ev(
        &mut q,
        &mut seq,
        dl.as_nanos().max(now_ns),
        BiEv::AckTimer {
          is_b: idx == 1,
          tag,
        },
      );
    }
  }

  let [a, b] = peers;
  (a, b, events)
}

#[test]
fn bidirectional_asymmetric_delay_exchange_prunes_and_settles() {
  let (a, b, _) = run_bidirectional_exchange(BiConfig {
    owd_ns: 500 * MS,
    delay_a: Duration::from_millis(25),
    delay_b: Duration::from_millis(100),
    data_pkts_each: 16,
    spacing_ns: 120 * MS,
    drop_every_fifth: false,
    seed: 0x181,
    random_drop_prob: 0.0,
    jitter_ns: 0,
  });
  assert_eq!(a.rx.ack_due(), AckDue::None);
  assert_eq!(b.rx.ack_due(), AckDue::None);
  assert!(!a.rx.should_ack(ms(100_000)));
  assert!(!b.rx.should_ack(ms(100_000)));
  assert_eq!(a.rx.ack_deadline(), None);
  assert_eq!(b.rx.ack_deadline(), None);
  assert!(a.rx.settled() > 0);
  assert!(b.rx.settled() > 0);
  assert!(a.ack_packets_sent > 0);
  assert!(b.ack_packets_sent > 0);
}

#[test]
fn bidirectional_every_fifth_drop_immediately_acks_gaps_and_settles() {
  let (a, b, _) = run_bidirectional_exchange(BiConfig {
    owd_ns: 20 * MS,
    delay_a: Duration::from_millis(25),
    delay_b: Duration::from_millis(25),
    data_pkts_each: 16,
    spacing_ns: 20 * MS,
    drop_every_fifth: true,
    seed: 0x182,
    random_drop_prob: 0.0,
    jitter_ns: 0,
  });
  assert!(a.immediate_acks > 0);
  assert!(b.immediate_acks > 0);
  assert_eq!(a.rx.ack_due(), AckDue::None);
  assert_eq!(b.rx.ack_due(), AckDue::None);
  assert_eq!(a.rx.ack_deadline(), None);
  assert_eq!(b.rx.ack_deadline(), None);
  assert!(a.rx.settled() > 0);
  assert!(b.rx.settled() > 0);
}

#[test]
fn bidirectional_randomized_ack_schedules_terminate_without_ack_loop() {
  let seeds = if cfg!(miri) { 6u64 } else { 40u64 };
  for seed in 0..seeds {
    let mut rng = Rng::new(seed ^ 0x184_0000);
    let owd = (5 + rng.range(100)) * MS;
    let delay_a = Duration::from_millis(1 + rng.range(80));
    let delay_b = Duration::from_millis(1 + rng.range(80));
    let pkts = 6 + rng.range_usize(12);
    let drop_prob = if rng.chance(0.5) { 0.15 } else { 0.0 };
    let jit = if rng.chance(0.5) { 10 * MS } else { 0 };
    let (a, b, events) = run_bidirectional_exchange(BiConfig {
      owd_ns: owd,
      delay_a,
      delay_b,
      data_pkts_each: pkts,
      spacing_ns: 30 * MS,
      drop_every_fifth: false,
      seed,
      random_drop_prob: drop_prob,
      jitter_ns: jit,
    });
    assert!(events < 5_000);
    assert_eq!(a.rx.ack_due(), AckDue::None);
    assert_eq!(b.rx.ack_due(), AckDue::None);
    assert_eq!(a.rx.ack_deadline(), None);
    assert_eq!(b.rx.ack_deadline(), None);
  }
}

#[test]
fn received_retains_largest_processed_after_pruning_all_ack_ranges_for_pn_decode() {
  // 1. After ack_acked settles every reportable ACK range (RFC 9000 §13.2.3),
  //    largest_seen stays retained so RFC 9000 Appendix A.3 16-bit PN expansion succeeds.
  let mut rx = Received::new(Space::Data);
  let largest_a3 = 0xa82f_30ea_u64;
  assert!(rx.insert(ms(1), largest_a3 - 4, true, EcnCodepoint::NotEct));
  assert!(rx.insert(ms(2), largest_a3, true, EcnCodepoint::NotEct));
  let ack = decode_received_ack(&mut rx, ms(5), 256).expect("initial ack");
  assert_eq!(ack.largest, largest_a3);

  rx.ack_acked(largest_a3);
  assert!(!rx.should_ack(ms(1_000)));
  assert_eq!(rx.ack_deadline(), None);
  assert!(decode_received_ack(&mut rx, ms(10), 256).is_none());
  assert_eq!(rx.largest_seen(), Some(largest_a3));

  let decoded_a3 = decode_pn(rx.largest_seen(), 0x9b32, PacketNumberLen::Two);
  assert_eq!(decoded_a3, 0xa82f_9b32);
  assert!(rx.insert(ms(20), decoded_a3, true, EcnCodepoint::NotEct));
  assert_eq!(rx.largest_seen(), Some(0xa82f_9b32));
  let ack_next = decode_received_ack(&mut rx, ms(20), 256).expect("next ack");
  assert_eq!(
    ack_next.ranges,
    [AckRange::new(0xa82f_9b32, 0xa82f_9b32).unwrap()]
  );

  // 2. Across range eviction (> MAX_RANGES) followed by full ack_acked pruning,
  //    largest_seen still reconstructs a 1-byte PN wrapping over a 256 boundary.
  let mut rx2 = Received::new(Space::Data);
  let total_ranges = MAX_RANGES + 5;
  let base = 0x10_00fe_u64 - 2 * (total_ranges as u64 - 1);
  for i in 0..total_ranges {
    let pn = base + 2 * (i as u64);
    assert!(rx2.insert(ms(i as u64), pn, true, EcnCodepoint::NotEct));
  }
  assert_eq!(rx2.range_count(), MAX_RANGES);
  assert_eq!(rx2.largest_seen(), Some(0x10_00fe));
  let _ = decode_received_ack(&mut rx2, ms(100), 512).expect("ack before prune");
  rx2.ack_acked(0x10_00fe);
  assert!(decode_received_ack(&mut rx2, ms(101), 512).is_none());
  assert_eq!(rx2.largest_seen(), Some(0x10_00fe));
  assert_eq!(
    decode_pn(rx2.largest_seen(), 0x05, PacketNumberLen::One),
    0x10_0105
  );

  // 3. Initial and Handshake spaces likewise retain largest_seen after full pruning.
  for space in [Space::Initial, Space::Handshake] {
    let mut rxs = Received::new(space);
    let top = 0x01_00fc_u64;
    assert!(rxs.insert(ms(1), top, true, EcnCodepoint::NotEct));
    let _ = decode_received_ack(&mut rxs, ms(2), 128).expect("space ack");
    rxs.ack_acked(top);
    assert!(decode_received_ack(&mut rxs, ms(3), 128).is_none());
    assert_eq!(rxs.largest_seen(), Some(top));
    assert_eq!(
      decode_pn(rxs.largest_seen(), 0x04, PacketNumberLen::One),
      0x01_0104
    );
  }
}
