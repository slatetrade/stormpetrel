//! Clean-room unit tests for RFC 9000 ACK generation and RFC 9002 / RFC 9438
//! loss recovery, RTT estimation, ECN validation, congestion control, and pacing.

use core::{cmp::Reverse, time::Duration};
use std::{collections::BinaryHeap, vec::Vec};

use crate::{
  error::TransportError,
  frame::{AckRange, EcnCounts, Frame, decode_frame, encode_ack},
  limits::{CongestionAlgorithm, Limits},
  packet_number::MAX_PACKET_NUMBER,
  received::{AckDue, DEFAULT_MAX_ACK_DELAY, EcnCodepoint, MAX_RANGES, Received, Space},
  time::Time,
  varint,
};

use super::{
  super::{
    Fate, INITIAL_DATAGRAM, INITIAL_RTT, INITIAL_RTT_VAR, Owed, Recovery, Room, Sent, View,
    congestion::{Congestion, Cubic, icbrt_u128, initial_window, min_window},
    pace::Pacer,
  },
  MS, Rng, US, collect_fates, decode_ack_buf, encode_ack_buf, ms, pkt, ranges_from_numbers,
};

fn rec_with(client: bool, alg: CongestionAlgorithm) -> Recovery<u32> {
  let limits = Limits::new()
    .with_congestion(alg)
    .with_max_packets_in_flight(512)
    .with_max_items(512);
  Recovery::with_reserved(client, limits, std::alloc::Global).expect("reserve")
}

fn confirmed_view(client: bool) -> View {
  View {
    client,
    confirmed: true,
    keys: [false, false, true],
    waiting: [None, None],
    heard: ms(0),
    may_send: true,
  }
}

fn unconfirmed_view(client: bool, keys: [bool; 3]) -> View {
  View {
    client,
    confirmed: false,
    keys,
    waiting: [None, None],
    heard: ms(0),
    may_send: true,
  }
}

fn encode_ack_with_delay(
  delay_ticks: u64,
  ranges: &[(u64, u64)],
  ecn: Option<EcnCounts>,
) -> Vec<u8> {
  let ack_ranges: Vec<AckRange> = ranges
    .iter()
    .map(|&(lo, hi)| AckRange::new(lo, hi).expect("valid range"))
    .collect();
  let mut buf = std::vec![0u8; 64 + ack_ranges.len() * 16];
  let len = encode_ack(delay_ticks, &ack_ranges, ecn, &mut buf).expect("encode ack");
  buf.truncate(len);
  buf
}

fn ack_ranges_at(
  rec: &mut Recovery<u32>,
  now: Time,
  space: Space,
  ranges: &[(u64, u64)],
  ecn: Option<EcnCounts>,
  delay: Duration,
  confirmed: bool,
) -> Result<Vec<(u32, Fate)>, TransportError> {
  let buf = encode_ack_buf(ranges, ecn);
  let mut log = Vec::new();
  rec.handle_ack(
    now,
    space,
    &decode_ack_buf(&buf),
    delay,
    confirmed,
    collect_fates(&mut log),
  )?;
  Ok(log)
}

fn establish_rtt(rec: &mut Recovery<u32>, space: Space, sent_at: Time, rtt: Duration) -> u64 {
  let pn = rec.sent(sent_at, space, pkt(1_200, true));
  let ack_at = sent_at.saturating_add(rtt);
  let confirmed = space == Space::Data;
  ack_ranges_at(
    rec,
    ack_at,
    space,
    &[(pn, pn)],
    None,
    Duration::ZERO,
    confirmed,
  )
  .expect("establish rtt ack");
  pn
}

fn ecn_pkt(size: u16, eliciting: bool) -> Sent {
  Sent {
    size,
    eliciting,
    padded: false,
    ecn: true,
    path_probe: false,
  }
}

fn padded_non_eliciting(size: u16) -> Sent {
  Sent {
    size,
    eliciting: false,
    padded: true,
    ecn: false,
    path_probe: false,
  }
}

fn path_probe_pkt(size: u16) -> Sent {
  Sent {
    size,
    eliciting: true,
    padded: false,
    ecn: false,
    path_probe: true,
  }
}

struct DecodedAck {
  len: usize,
  largest: u64,
  ranges: Vec<AckRange>,
  delay: u64,
  ecn: Option<EcnCounts>,
}

fn decode_received_ack(rx: &mut Received, now: Time, room: usize) -> Option<DecodedAck> {
  let mut buf = [0u8; 512];
  let (len, largest) = rx.write(now, room, &mut buf)?;
  let (used, Frame::Ack(ack)) = decode_frame(&buf[..len]).expect("decode written ack") else {
    panic!("expected ACK frame");
  };
  assert_eq!(used, len);
  let ranges: Vec<AckRange> = ack.ranges().collect();
  Some(DecodedAck {
    len,
    largest,
    ranges,
    delay: ack.ack_delay(),
    ecn: ack.ecn(),
  })
}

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
