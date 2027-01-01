//! Exhaustive unit tests covering every rule of sections 2–8 and proving every
//! one of the 15 named regression mistakes is caught.

use core::time::Duration;
use std::vec::Vec;

use crate::{
  error::TransportError,
  frame::EcnCounts,
  limits::{CongestionAlgorithm, Limits},
  received::{AckDue, EcnCodepoint, Received, Space},
  time::Time,
};

use super::{
  super::{Fate, INITIAL_DATAGRAM, INITIAL_RTT, Owed, Recovery, Room, View},
  collect_fates, decode_ack_buf, encode_ack_buf, ms, pkt,
};

fn new_rec(client: bool, limits: Limits) -> Recovery<u32> {
  Recovery::with_reserved(client, limits, std::alloc::Global).expect("reserve")
}

fn base_view(client: bool, confirmed: bool) -> View {
  View {
    client,
    confirmed,
    keys: [true, false, false],
    waiting: [None, None],
    heard: ms(0),
    may_send: true,
  }
}

// ---- Section 2: packets, items, quiet, probe, discard, retry, new_path ----

#[test]
fn sec2_quiet_ack_only_packets_take_no_ring_slots() {
  let limits = Limits::new()
    .with_max_packets_in_flight(32)
    .with_max_items(64);
  let mut rec = new_rec(true, limits);
  for i in 0..50u64 {
    let n = rec.sent(ms(i), Space::Data, pkt(40, false));
    assert_eq!(n, i);
  }
  assert_eq!(rec.ring_packets_len(Space::Data), 0);
  assert_eq!(rec.in_flight(), 0);
}

#[test]
fn sec2_lazy_new_grows_via_room_item_and_probe() {
  let mut rec = Recovery::<u32>::new(true, Limits::new());
  assert!(matches!(
    rec.room(ms(0), Space::Data, true),
    Room::Octets(_)
  ));
  assert!(rec.item(Space::Data, 1));
  let pn0 = rec.sent(ms(0), Space::Data, pkt(1200, true));
  assert_eq!(pn0, 0);
  assert_eq!(rec.in_flight(), 1200);
  assert!(rec.probe(Space::Handshake, true, |_, _| {}));
  let pn_h = rec.sent(ms(1), Space::Handshake, pkt(1200, true));
  assert_eq!(pn_h, 0);
  assert_eq!(rec.in_flight(), 2400);
}

#[test]
fn sec2_item_refuses_when_ring_or_packet_cap_reached() {
  // Minimum item cap (`data_item_cap == 128`): refusing before writing a frame
  // leaves state intact.
  let limits = Limits::new()
    .with_max_packets_in_flight(32)
    .with_max_items(64);
  let mut rec = new_rec(true, limits);
  for i in 0..128u32 {
    assert!(rec.item(Space::Data, i));
  }
  assert!(!rec.item(Space::Data, 999));
  let _ = rec.sent(ms(10), Space::Data, pkt(1200, true));

  // Per-packet 255-item cap.
  let mut big = Recovery::<u32>::new(true, Limits::new());
  for i in 0..255u32 {
    assert!(big.item(Space::Data, i));
  }
  assert!(!big.item(Space::Data, 255));
  let _ = big.sent(ms(10), Space::Data, pkt(1200, true));
  let mut settled = Vec::new();
  big.discard(Space::Data, collect_fates(&mut settled));
  assert_eq!(settled.len(), 255);
}

#[test]
fn sec2_cancel_pending_returns_unsent_items_as_lost_and_restores_ring() {
  // 1. Empty ring: item asked for, no packet sent, then another packet sent and
  //    acknowledged -> first item is Lost, second item is Acked.
  let mut rec = new_rec(true, Limits::new());
  assert!(rec.item(Space::Data, 1));
  let mut log = Vec::new();
  rec.cancel_pending(Space::Data, collect_fates(&mut log));
  assert_eq!(log, [(1, Fate::Lost)]);
  #[cfg(feature = "simulation")]
  rec.check().unwrap();

  // Calling again with no pending items is a no-op.
  log.clear();
  rec.cancel_pending(Space::Data, collect_fates(&mut log));
  assert!(log.is_empty());

  assert!(rec.item(Space::Data, 2));
  let pn = rec.sent(ms(10), Space::Data, pkt(1200, true));
  let b = encode_ack_buf(&[(pn, pn)], None);
  log.clear();
  rec
    .handle_ack(
      ms(30),
      Space::Data,
      &decode_ack_buf(&b),
      Duration::ZERO,
      true,
      collect_fates(&mut log),
    )
    .unwrap();
  assert_eq!(log, [(2, Fate::Acked)]);

  // 2. Non-empty ring with committed packets ahead of pending reservations,
  //    filling the minimum item ring (128 items) and restoring every slot.
  let limits = Limits::new()
    .with_max_packets_in_flight(32)
    .with_max_items(64);
  let mut r2 = new_rec(true, limits);
  assert!(r2.item(Space::Data, 100));
  let p0 = r2.sent(ms(0), Space::Data, pkt(1200, true));
  for k in 0..127u32 {
    assert!(r2.item(Space::Data, 200 + k));
  }
  assert!(!r2.item(Space::Data, 999));

  let mut cancelled = Vec::new();
  r2.cancel_pending(Space::Data, collect_fates(&mut cancelled));
  assert_eq!(cancelled.len(), 127);
  assert!(cancelled.iter().all(|&(_, fate)| fate == Fate::Lost));
  assert_eq!(cancelled[0].0, 200);
  assert_eq!(cancelled[126].0, 326);
  #[cfg(feature = "simulation")]
  r2.check().unwrap();

  // All 127 slots are available again and p0's committed item 100 is intact.
  for k in 0..127u32 {
    assert!(r2.item(Space::Data, 400 + k));
  }
  let p1 = r2.sent(ms(10), Space::Data, pkt(1200, true));
  let mut acked = Vec::new();
  let b01 = encode_ack_buf(&[(p0, p1)], None);
  r2.handle_ack(
    ms(30),
    Space::Data,
    &decode_ack_buf(&b01),
    Duration::ZERO,
    true,
    collect_fates(&mut acked),
  )
  .unwrap();
  assert_eq!(acked.len(), 128);
  assert_eq!(acked[0], (100, Fate::Acked));
  assert_eq!(acked[1], (400, Fate::Acked));
  assert_eq!(acked[127], (526, Fate::Acked));
}

#[test]
fn sec2_probe_evicts_full_ring_without_cutting_window_and_steals_items() {
  let limits = Limits::new()
    .with_max_packets_in_flight(32)
    .with_max_items(64);
  let mut rec = new_rec(true, limits);
  let w0 = rec.window();
  for i in 0..32u32 {
    assert!(rec.item(Space::Data, i + 10));
    let _ = rec.sent(ms(u64::from(i) * 10), Space::Data, pkt(1200, true));
  }
  assert_eq!(rec.ring_packets_len(Space::Data), 32);

  // Full ring + waits=true: evicts oldest (pkt 0, item 10) without touching window.
  let mut log = Vec::new();
  assert!(rec.probe(Space::Data, true, collect_fates(&mut log)));
  assert_eq!(log, [(10, Fate::Lost)]);
  assert_eq!(rec.window(), w0);
  assert_eq!(rec.ring_packets_len(Space::Data), 31);
  assert_eq!(rec.in_flight(), 31 * 1200);

  // Room exists + waits=false: steals oldest remaining packet's items (pkt 1, item 11),
  // keeping pkt 1's record in flight.
  log.clear();
  assert!(rec.probe(Space::Data, false, collect_fates(&mut log)));
  assert_eq!(log, [(11, Fate::Lost)]);
  assert_eq!(rec.ring_packets_len(Space::Data), 31);
  assert_eq!(rec.in_flight(), 31 * 1200);

  // Later acknowledging pkt 1 does NOT double-settle item 11.
  log.clear();
  let buf = encode_ack_buf(&[(1, 1)], None);
  rec
    .handle_ack(
      ms(500),
      Space::Data,
      &decode_ack_buf(&buf),
      Duration::ZERO,
      true,
      collect_fates(&mut log),
    )
    .unwrap();
  assert!(log.is_empty());
  assert_eq!(rec.in_flight(), 30 * 1200);
}

#[test]
fn sec2_discard_initial_resets_pto_and_discard_data_keeps_numbers_and_pto() {
  let mut rec = new_rec(false, Limits::new());
  assert!(rec.item(Space::Initial, 1));
  let _ = rec.sent(ms(10), Space::Initial, pkt(1200, true));
  assert!(rec.item(Space::Data, 2));
  let _ = rec.sent(ms(20), Space::Data, pkt(1200, true));

  let mut view = base_view(false, false);
  let due = rec.deadline(&view).unwrap();
  let _ = rec.handle_deadline(due, &view, |_, _| {});
  assert_eq!(rec.pto_count(), 1);

  // Discard Data (0-RTT rejected): settles as Acked, preserves next PN and pto_count.
  let mut log = Vec::new();
  rec.discard(Space::Data, collect_fates(&mut log));
  assert_eq!(log, [(2, Fate::Acked)]);
  assert_eq!(rec.next_packet_number(Space::Data), 1);
  assert_eq!(rec.pto_count(), 1);
  assert_eq!(rec.in_flight(), 1200);

  // Discard Initial: settles as Acked and resets pto_count to 0.
  log.clear();
  rec.discard(Space::Initial, collect_fates(&mut log));
  assert_eq!(log, [(1, Fate::Acked)]);
  assert_eq!(rec.pto_count(), 0);
  assert_eq!(rec.in_flight(), 0);
  view.keys[0] = false;
  assert_eq!(rec.deadline(&view), None);
}

#[test]
fn sec2_discard_releases_handshake_ring_memory_and_keeps_data() {
  let mut lazy = Recovery::<u32>::new(true, Limits::new());
  for (idx, space) in Space::ALL.into_iter().enumerate() {
    assert!(lazy.item(space, idx as u32 + 1));
    let _ = lazy.sent(ms(idx as u64 * 10), space, pkt(1200, true));
    let (p_cap, i_cap) = lazy.ring_capacities(space);
    assert!(p_cap > 0 && i_cap > 0, "{space:?} must allocate lazily");
  }

  lazy.discard(Space::Initial, |_, _| {});
  assert_eq!(lazy.ring_capacities(Space::Initial), (0, 0));

  lazy.discard(Space::Handshake, |_, _| {});
  assert_eq!(lazy.ring_capacities(Space::Handshake), (0, 0));

  let data_caps = lazy.ring_capacities(Space::Data);
  lazy.discard(Space::Data, |_, _| {});
  assert_eq!(lazy.ring_capacities(Space::Data), data_caps);
  assert!(lazy.item(Space::Data, 99));
  let _ = lazy.sent(ms(50), Space::Data, pkt(1200, true));
  #[cfg(feature = "simulation")]
  lazy.check().unwrap();

  // Pre-reserved rings keep their backing storage after discard.
  let mut reserved = new_rec(true, Limits::new());
  let init_caps = reserved.ring_capacities(Space::Initial);
  let hs_caps = reserved.ring_capacities(Space::Handshake);
  assert!(init_caps.0 > 0 && init_caps.1 > 0);
  reserved.discard(Space::Initial, |_, _| {});
  reserved.discard(Space::Handshake, |_, _| {});
  assert_eq!(reserved.ring_capacities(Space::Initial), init_caps);
  assert_eq!(reserved.ring_capacities(Space::Handshake), hs_caps);
}

#[test]
fn sec2_discard_of_already_dead_space_preserves_pto_count() {
  let mut rec = new_rec(false, Limits::new());
  let _ = rec.sent(ms(0), Space::Initial, pkt(1200, true));
  let _ = rec.sent(ms(5), Space::Handshake, pkt(1200, true));

  // First discard of Initial resets pto_count.
  let mut view = base_view(false, false);
  view.keys = [true, true, false];
  let due1 = rec.deadline(&view).unwrap();
  let _ = rec.handle_deadline(due1, &view, |_, _| {});
  assert_eq!(rec.pto_count(), 1);
  rec.discard(Space::Initial, |_, _| {});
  assert_eq!(rec.pto_count(), 0);

  // Fire PTO again in Handshake, then discard Initial a second time: dead space
  // must leave pto_count untouched.
  view.keys = [false, true, false];
  let due2 = rec.deadline(&view).unwrap();
  let _ = rec.handle_deadline(due2, &view, |_, _| {});
  assert_eq!(rec.pto_count(), 1);
  rec.discard(Space::Initial, |_, _| {});
  assert_eq!(rec.pto_count(), 1);

  // First discard of Handshake resets pto_count; a second discard leaves it
  // untouched after a Data PTO fires.
  rec.discard(Space::Handshake, |_, _| {});
  assert_eq!(rec.pto_count(), 0);
  let _ = rec.sent(ms(2_000), Space::Data, pkt(1200, true));
  view.confirmed = true;
  view.keys = [false, false, true];
  let due3 = rec.deadline(&view).unwrap();
  let _ = rec.handle_deadline(due3, &view, |_, _| {});
  assert_eq!(rec.pto_count(), 1);
  rec.discard(Space::Handshake, |_, _| {});
  assert_eq!(rec.pto_count(), 1);
}

#[test]
fn sec2_retry_settles_lost_resets_state_and_keeps_packet_numbers() {
  let mut rec = new_rec(true, Limits::new());
  assert!(rec.item(Space::Initial, 7));
  let _ = rec.sent(ms(10), Space::Initial, pkt(1200, true));
  let buf = encode_ack_buf(&[(0, 0)], None);
  rec
    .handle_ack(
      ms(60),
      Space::Initial,
      &decode_ack_buf(&buf),
      Duration::ZERO,
      false,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.min_rtt(), Some(Duration::from_millis(50)));

  assert!(rec.item(Space::Initial, 8));
  let _ = rec.sent(ms(70), Space::Initial, pkt(1200, true));
  let mut log = Vec::new();
  rec.retry(collect_fates(&mut log));
  assert_eq!(log, [(8, Fate::Lost)]);
  assert_eq!(rec.next_packet_number(Space::Initial), 2);
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(rec.min_rtt(), None);
  assert_eq!(rec.rtt(), INITIAL_RTT);
  assert_eq!(rec.pto_count(), 0);
}

#[test]
fn sec2_new_path_isolates_old_packets_from_window_and_rtt() {
  let mut rec = new_rec(true, Limits::new());
  assert!(rec.item(Space::Data, 1));
  let _ = rec.sent(ms(10), Space::Data, pkt(1200, true));
  assert!(rec.item(Space::Data, 2));
  let _ = rec.sent(ms(20), Space::Data, pkt(1200, true));
  assert_eq!(rec.in_flight(), 2400);

  rec.new_path();
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(rec.min_rtt(), None);
  let w_new = rec.window();

  // Send one packet on the new path (pn 2), then ACK old pn 0 and pn 1:
  // items settle, but RTT and window do NOT change from old-path packets.
  let _ = rec.sent(ms(100), Space::Data, pkt(1200, true));
  assert_eq!(rec.in_flight(), 1200);
  let mut log = Vec::new();
  let buf = encode_ack_buf(&[(0, 1)], None);
  rec
    .handle_ack(
      ms(120),
      Space::Data,
      &decode_ack_buf(&buf),
      Duration::ZERO,
      true,
      collect_fates(&mut log),
    )
    .unwrap();
  assert_eq!(log, [(1, Fate::Acked), (2, Fate::Acked)]);
  assert_eq!(rec.in_flight(), 1200);
  assert_eq!(rec.min_rtt(), None);
  assert_eq!(rec.window(), w_new);
}

#[test]
fn sec2_new_path_resets_pto_count_and_backoff() {
  let mut rec = new_rec(true, Limits::new());
  rec.set_peer_max_ack_delay(Duration::from_millis(25));
  let _ = rec.sent(ms(10), Space::Data, pkt(1200, true));

  let mut view = base_view(true, true);
  view.keys = [false, false, true];
  for expected in 1..=5u8 {
    let due = rec.deadline(&view).expect("pto deadline");
    let owed = rec.handle_deadline(due, &view, |_, _| {});
    assert_eq!(owed.get(Space::Data), 2);
    assert_eq!(rec.pto_count(), expected);
  }

  rec.new_path();
  assert_eq!(rec.pto_count(), 0);

  let _ = rec.sent(ms(50_000), Space::Data, pkt(1200, true));
  // 1x initial PTO (333 + 666 + 25 = 1,024 ms), not 32x from the old path.
  assert_eq!(rec.deadline(&view), Some(ms(51_024)));
}

#[test]
fn sec2_new_path_mark_does_not_timestamp_old_path_ack_only_packet() {
  let mut rec = new_rec(true, Limits::new());
  // Establish a 20 ms RTT on the old path.
  let p0 = rec.sent(ms(0), Space::Data, pkt(1200, true));
  let b0 = encode_ack_buf(&[(p0, p0)], None);
  rec
    .handle_ack(
      ms(20),
      Space::Data,
      &decode_ack_buf(&b0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.rtt(), Duration::from_millis(20));

  // Receiving side on the old 20 ms path: one MAX_DATA (eliciting) and ACK-only packets in flight.
  let max_data = rec.sent(ms(25), Space::Data, pkt(60, true));
  let _ack1 = rec.sent(ms(26), Space::Data, pkt(40, false));
  let _ack2 = rec.sent(ms(30), Space::Data, pkt(40, false));
  let newest_old_ack = rec.sent(ms(34), Space::Data, pkt(40, false));

  // Migrate to a new path, then send one ACK-only packet 0.1 ms later.
  rec.new_path();
  let t_new_ack = ms(34).saturating_add(Duration::from_micros(100));
  let _new_path_ack = rec.sent(t_new_ack, Space::Data, pkt(40, false));

  // 1 ms later, an ACK arrives naming the old path's MAX_DATA and newest ACK-only packet:
  // the single new-path mark must not supply a send time for the older packet number.
  let t_recv = t_new_ack.saturating_add(Duration::from_millis(1));
  let old_ack = encode_ack_buf(&[(max_data, newest_old_ack)], None);
  rec
    .handle_ack(
      t_recv,
      Space::Data,
      &decode_ack_buf(&old_ack),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.min_rtt(), None);
  assert_eq!(rec.rtt(), INITIAL_RTT);
}

#[test]
fn sec2_new_path_expires_running_loss_timer_at_once() {
  let mut rec = new_rec(true, Limits::new());
  // Establish a 20 ms old path (`loss_delay` = 22.5 ms).
  let p0 = rec.sent(ms(0), Space::Data, pkt(1200, true));
  let b0 = encode_ack_buf(&[(p0, p0)], None);
  rec
    .handle_ack(
      ms(20),
      Space::Data,
      &decode_ack_buf(&b0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();

  // Send p1 (carrying item 10) at 50 ms and p2 at 51 ms; ACK p2 at 71 ms.
  // p1 is 21 ms old (< 22.5 ms loss_delay), so loss_at is in the future.
  assert!(rec.item(Space::Data, 10));
  let _p1 = rec.sent(ms(50), Space::Data, pkt(1200, true));
  let p2 = rec.sent(ms(51), Space::Data, pkt(1200, true));
  let b2 = encode_ack_buf(&[(p2, p2)], None);
  rec
    .handle_ack(
      ms(71),
      Space::Data,
      &decode_ack_buf(&b2),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();

  let mut view = base_view(true, true);
  view.keys = [false, false, true];
  let old_dl = rec.deadline(&view).expect("loss timer armed");
  assert!(old_dl > ms(71));

  // Switching path lets the running loss timer expire immediately at 71 ms
  // and declares the old-path packet lost without waiting on the new path's RTT.
  rec.new_path();
  assert_eq!(rec.deadline(&view), Some(ms(71)));
  let mut log = Vec::new();
  let owed = rec.handle_deadline(ms(71), &view, collect_fates(&mut log));
  assert_eq!(owed, Owed::NONE);
  assert_eq!(log, [(10, Fate::Lost)]);

  // An old-path packet below a new-path ACK is also declared lost at once on
  // handle_ack without touching the new path's congestion window.
  assert!(rec.item(Space::Data, 20));
  let _p3 = rec.sent(ms(72), Space::Data, pkt(1200, true));
  rec.new_path();
  let mut first_new = 0u64;
  let mut last_new = 0u64;
  for k in 0..6u64 {
    let pn = rec.sent(ms(73 + k), Space::Data, pkt(1200, true));
    if k == 0 {
      first_new = pn;
    }
    last_new = pn;
  }
  let w_before = rec.window();
  let b4 = encode_ack_buf(&[(first_new, last_new)], None);
  log.clear();
  rec
    .handle_ack(
      ms(80),
      Space::Data,
      &decode_ack_buf(&b4),
      Duration::ZERO,
      true,
      collect_fates(&mut log),
    )
    .unwrap();
  assert_eq!(log, [(20, Fate::Lost)]);
  assert!(rec.window() > w_before);
}

#[test]
fn sec2_new_path_ecn_tracks_counted_while_disabled_and_ect1_delta() {
  let mut ecn_pkt = pkt(1200, true);
  ecn_pkt.ecn = true;

  // 1. ECT(1) on the old path fails ECN there, but a constant cumulative ECT(1)
  //    count on the new path does not disable ECN on the new path.
  let mut r1 = new_rec(true, Limits::new());
  let p0 = r1.sent(ms(0), Space::Data, ecn_pkt);
  let b0 = encode_ack_buf(&[(p0, p0)], Some(EcnCounts::new(0, 1, 0).unwrap()));
  r1.handle_ack(
    ms(20),
    Space::Data,
    &decode_ack_buf(&b0),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  assert!(!r1.ecn_capable());

  r1.new_path();
  assert!(r1.ecn_capable());
  let p1 = r1.sent(ms(50), Space::Data, ecn_pkt);
  let b1 = encode_ack_buf(&[(p1, p1)], Some(EcnCounts::new(1, 1, 0).unwrap()));
  r1.handle_ack(
    ms(70),
    Space::Data,
    &decode_ack_buf(&b1),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  assert!(r1.ecn_capable());

  // 2. CE counts received while ECN was disabled on the old path are still
  //    tracked in `counted`, so migrating to a clean new path does not fire a
  //    spurious congestion event on the first new-path ACK.
  let mut r2 = new_rec(
    true,
    Limits::new().with_congestion(CongestionAlgorithm::NewReno),
  );
  let q0 = r2.sent(ms(0), Space::Data, ecn_pkt);
  let _ = r2.sent(ms(1), Space::Data, ecn_pkt);
  let _ = r2.sent(ms(2), Space::Data, ecn_pkt);
  let a0 = encode_ack_buf(&[(q0, q0)], None);
  r2.handle_ack(
    ms(20),
    Space::Data,
    &decode_ack_buf(&a0),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  assert!(!r2.ecn_capable());

  // While disabled on path 1, peer reports cumulative ect0=1, ce=2.
  let q1 = r2.sent(ms(30), Space::Data, pkt(1200, true));
  let a1 = encode_ack_buf(&[(q1, q1)], Some(EcnCounts::new(1, 0, 2).unwrap()));
  r2.handle_ack(
    ms(50),
    Space::Data,
    &decode_ack_buf(&a1),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  assert!(!r2.ecn_capable());

  // Switch to path 2: first ECN-marked packet gets ect0=2, ce=2 (delta +1 ect0, +0 ce).
  r2.new_path();
  let w_new = r2.window();
  let q2 = r2.sent(ms(100), Space::Data, ecn_pkt);
  let a2 = encode_ack_buf(&[(q2, q2)], Some(EcnCounts::new(2, 0, 2).unwrap()));
  r2.handle_ack(
    ms(120),
    Space::Data,
    &decode_ack_buf(&a2),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  assert!(r2.ecn_capable());
  assert_eq!(r2.window(), w_new);
  assert_eq!(r2.ssthresh(), u64::MAX);

  // 3. Old-path marked packets whose marks were bleached do not fail ECN on
  //    the new path when acknowledged alongside a marked new-path packet.
  let mut r3 = new_rec(true, Limits::new());
  let old0 = r3.sent(ms(0), Space::Data, ecn_pkt);
  let old1 = r3.sent(ms(5), Space::Data, ecn_pkt);
  r3.new_path();
  let new0 = r3.sent(ms(20), Space::Data, ecn_pkt);
  let a3 = encode_ack_buf(&[(old0, new0)], Some(EcnCounts::new(1, 0, 0).unwrap()));
  assert_eq!(old1, old0 + 1);
  r3.handle_ack(
    ms(40),
    Space::Data,
    &decode_ack_buf(&a3),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  assert!(r3.ecn_capable());
}

// ---- Section 3: ACK handling (points 1–7) ----

#[test]
fn sec3_point1_refuses_unsent_and_skipped_without_mutation() {
  let mut rec = new_rec(true, Limits::new());
  let _ = rec.sent(ms(10), Space::Data, pkt(1200, true)); // pn 0
  let skipped = rec.skip_next(Space::Data); // pn 1 skipped
  assert_eq!(skipped, 1);
  let _ = rec.sent(ms(20), Space::Data, pkt(1200, true)); // pn 2

  // Unsent packet number (3 >= next=3).
  let bad_unsent = encode_ack_buf(&[(0, 3)], None);
  let mut log = Vec::new();
  assert_eq!(
    rec.handle_ack(
      ms(50),
      Space::Data,
      &decode_ack_buf(&bad_unsent),
      Duration::ZERO,
      true,
      collect_fates(&mut log),
    ),
    Err(TransportError::ProtocolViolation)
  );
  assert_eq!(rec.largest_acked(Space::Data), None);
  assert_eq!(rec.in_flight(), 2400);

  // Range covering skipped pn 1.
  let bad_skip = encode_ack_buf(&[(0, 2)], None);
  assert_eq!(
    rec.handle_ack(
      ms(50),
      Space::Data,
      &decode_ack_buf(&bad_skip),
      Duration::ZERO,
      true,
      collect_fates(&mut log),
    ),
    Err(TransportError::ProtocolViolation)
  );
  assert_eq!(rec.largest_acked(Space::Data), None);
  assert_eq!(rec.in_flight(), 2400);
}

#[test]
fn sec3_point2_quiet_largest_raises_largest_and_detects_loss_of_earlier_request() {
  let mut rec = new_rec(true, Limits::new());
  assert!(rec.item(Space::Data, 42));
  let _ = rec.sent(ms(10), Space::Data, pkt(1200, true)); // pn 0 (request)
  let _ = rec.sent(ms(15), Space::Data, pkt(40, false)); // pn 1 (ACK-only)
  let _ = rec.sent(ms(20), Space::Data, pkt(40, false)); // pn 2 (ACK-only)
  let _ = rec.sent(ms(25), Space::Data, pkt(40, false)); // pn 3 (ACK-only, quiet)

  // Peer ACKs only pn 3 (quiet): raises largest to 3 -> pn 0 is 3 below -> Lost!
  let mut log = Vec::new();
  let buf = encode_ack_buf(&[(3, 3)], None);
  rec
    .handle_ack(
      ms(50),
      Space::Data,
      &decode_ack_buf(&buf),
      Duration::ZERO,
      true,
      collect_fates(&mut log),
    )
    .unwrap();
  assert_eq!(log, [(42, Fate::Lost)]);
  assert_eq!(rec.in_flight(), 0);
  // No eliciting packet was acked, so no RTT sample.
  assert_eq!(rec.min_rtt(), None);
}

#[test]
fn sec3_point2_duplicate_ack_acknowledging_nothing_changes_nothing() {
  let mut rec = new_rec(false, Limits::new());
  let _ = rec.sent(ms(10), Space::Data, pkt(1200, true)); // pn 0
  let _ = rec.sent(ms(20), Space::Data, pkt(1200, true)); // pn 1
  let buf1 = encode_ack_buf(&[(1, 1)], None);
  rec
    .handle_ack(
      ms(60),
      Space::Data,
      &decode_ack_buf(&buf1),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  let view = base_view(false, true);
  let rtt_before = rec.rtt();
  let win_before = rec.window();
  let dl_before = rec.deadline(&view);

  // Duplicate ACK for pn 1 only: no record acked, largest does not rise -> no-op.
  rec
    .handle_ack(
      ms(200),
      Space::Data,
      &decode_ack_buf(&buf1),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.rtt(), rtt_before);
  assert_eq!(rec.window(), win_before);
  assert_eq!(rec.deadline(&view), dl_before);
}

#[test]
fn sec3_point2_ack_of_quiet_packet_alone_resets_pto_and_clears_quiet() {
  let mut rec = new_rec(false, Limits::new());
  let _ = rec.sent(ms(0), Space::Data, pkt(1200, true)); // pn 0
  let _ = rec.sent(ms(10), Space::Data, pkt(40, false)); // pn 1 (quiet)
  let _ = rec.sent(ms(20), Space::Data, pkt(1200, true)); // pn 2

  // First ACK covers pn 2 only: largest_acked rises to 2, pn 0 is declared lost
  // immediately by time threshold, and quiet (pn 1) stays open.
  let b2 = encode_ack_buf(&[(2, 2)], None);
  rec
    .handle_ack(
      ms(40),
      Space::Data,
      &decode_ack_buf(&b2),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.in_flight(), 0);
  // Send pn 3 and fire PTO once so pto_count == 1.
  let mut view = base_view(false, true);
  view.keys = [false, false, true];
  let _ = rec.sent(ms(50), Space::Data, pkt(1200, true)); // pn 3
  let pto_due = rec.deadline(&view).unwrap();
  let _ = rec.handle_deadline(pto_due, &view, |_, _| {});
  assert_eq!(rec.pto_count(), 1);

  // ACK covering 1..=2 newly acknowledges quiet (pn 1) without raising largest_acked
  // and without acknowledging any tracked record: must not return early, so
  // pto_count resets to 0 and quiet is cleared.
  let b12 = encode_ack_buf(&[(1, 2)], None);
  rec
    .handle_ack(
      pto_due.saturating_add(Duration::from_millis(5)),
      Space::Data,
      &decode_ack_buf(&b12),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.pto_count(), 0);

  // Fire PTO again; repeating the exact same ACK 1..=2 now acknowledges nothing
  // (quiet was already cleared), so pto_count stays at 1.
  let pto_due2 = rec.deadline(&view).unwrap();
  let _ = rec.handle_deadline(pto_due2, &view, |_, _| {});
  assert_eq!(rec.pto_count(), 1);
  rec
    .handle_ack(
      pto_due2.saturating_add(Duration::from_millis(5)),
      Space::Data,
      &decode_ack_buf(&b12),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.pto_count(), 1);
}

#[test]
fn sec3_point3_rtt_ignored_when_largest_not_newly_acked() {
  let mut rec = new_rec(true, Limits::new());
  let _ = rec.sent(ms(10), Space::Data, pkt(1200, true)); // pn 0
  let _ = rec.sent(ms(20), Space::Data, pkt(1200, true)); // pn 1

  // First ACK acks pn 1 at t=70 -> RTT = 50 ms.
  let buf1 = encode_ack_buf(&[(1, 1)], None);
  rec
    .handle_ack(
      ms(70),
      Space::Data,
      &decode_ack_buf(&buf1),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.rtt(), Duration::from_millis(50));

  // Second ACK covers 0..=1 at t=500: pn 0 is newly acked, but largest (pn 1)
  // was ALREADY acked, so NO RTT sample may be taken from pn 0.
  let buf2 = encode_ack_buf(&[(0, 1)], None);
  rec
    .handle_ack(
      ms(500),
      Space::Data,
      &decode_ack_buf(&buf2),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.rtt(), Duration::from_millis(50));
  assert_eq!(rec.latest_rtt(), Duration::from_millis(50));
}

#[test]
fn sec3_point3_path_probe_ack_does_not_move_rtt_estimate() {
  let mut rec = new_rec(true, Limits::new());
  for i in 0..4u64 {
    let sent_at = ms(i * 20);
    let pn = rec.sent(sent_at, Space::Data, pkt(1200, true));
    let b = encode_ack_buf(&[(pn, pn)], None);
    rec
      .handle_ack(
        ms(i * 20 + 10),
        Space::Data,
        &decode_ack_buf(&b),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
  }
  let srtt_before = rec.rtt();
  let var_before = rec.rtt_var();
  let latest_before = rec.latest_rtt();
  let min_before = rec.min_rtt();
  assert_eq!(srtt_before, Duration::from_millis(10));

  let mut probe = pkt(1200, true);
  probe.path_probe = true;
  let probe_pn = rec.sent(ms(100), Space::Data, probe);
  assert_eq!(rec.in_flight(), 1200);

  // ACK arrives 200 ms later naming the path probe as largest_acked:
  // in-flight octets drop to 0, while the current path's RTT estimate does not move.
  let b_probe = encode_ack_buf(&[(probe_pn, probe_pn)], None);
  rec
    .handle_ack(
      ms(300),
      Space::Data,
      &decode_ack_buf(&b_probe),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(rec.rtt(), srtt_before);
  assert_eq!(rec.rtt_var(), var_before);
  assert_eq!(rec.latest_rtt(), latest_before);
  assert_eq!(rec.min_rtt(), min_before);
}

#[test]
fn sec3_point3_ack_delay_rules_and_not_subtracted_below_min_rtt() {
  let mut rec = new_rec(true, Limits::new());
  rec.set_peer_max_ack_delay(Duration::from_millis(25));

  // First sample in Initial: 100 ms -> min=100, smoothed=100, var=50.
  let _ = rec.sent(ms(0), Space::Initial, pkt(1200, true));
  let b0 = encode_ack_buf(&[(0, 0)], None);
  rec
    .handle_ack(
      ms(100),
      Space::Initial,
      &decode_ack_buf(&b0),
      Duration::from_millis(40),
      false,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.min_rtt(), Some(Duration::from_millis(100)));
  assert_eq!(rec.rtt(), Duration::from_millis(100));
  assert_eq!(rec.rtt_var(), Duration::from_millis(50));

  // Second sample in Initial: latest=140ms, delay=30ms -> delay NEVER taken off in Initial!
  let _ = rec.sent(ms(100), Space::Initial, pkt(1200, true));
  let b1 = encode_ack_buf(&[(1, 1)], None);
  rec
    .handle_ack(
      ms(240),
      Space::Initial,
      &decode_ack_buf(&b1),
      Duration::from_millis(30),
      false,
      |_, _| {},
    )
    .unwrap();
  // var = (3*50 + |100-140|)/4 = 47.5ms; smoothed = (7*100 + 140)/8 = 105ms.
  assert_eq!(rec.rtt_var(), Duration::from_micros(47_500));
  assert_eq!(rec.rtt(), Duration::from_millis(105));

  // Handshake sample: latest=145ms, delay=40ms (raw delay taken off -> adjusted=105ms >= min=100ms).
  let _ = rec.sent(ms(300), Space::Handshake, pkt(1200, true));
  let bh = encode_ack_buf(&[(0, 0)], None);
  rec
    .handle_ack(
      ms(445),
      Space::Handshake,
      &decode_ack_buf(&bh),
      Duration::from_millis(40),
      false,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.rtt(), Duration::from_millis(105));

  // Data (confirmed): latest=110ms, delay=20ms -> 110 - 20 = 90ms < min_rtt (100ms),
  // so delay is NOT subtracted at all (adjusted = 110ms, not clamped to 100ms).
  let _ = rec.sent(ms(500), Space::Data, pkt(1200, true));
  let bd = encode_ack_buf(&[(0, 0)], None);
  rec
    .handle_ack(
      ms(610),
      Space::Data,
      &decode_ack_buf(&bd),
      Duration::from_millis(20),
      true,
      |_, _| {},
    )
    .unwrap();
  // adjusted = 110 -> smoothed = (7*105 + 110)/8 = 105.625ms.
  assert_eq!(rec.rtt(), Duration::from_micros(105_625));

  // Data (confirmed): latest=180ms, delay=60ms -> capped at peer_max_ack_delay=25ms -> adjusted=155ms.
  let _ = rec.sent(ms(700), Space::Data, pkt(1200, true));
  let bd2 = encode_ack_buf(&[(1, 1)], None);
  rec
    .handle_ack(
      ms(880),
      Space::Data,
      &decode_ack_buf(&bd2),
      Duration::from_millis(60),
      true,
      |_, _| {},
    )
    .unwrap();
  let expected_ns = (105_625_000u64 * 7 + 155_000_000) / 8;
  assert_eq!(rec.rtt(), Duration::from_nanos(expected_ns));
}

#[test]
fn sec3_point4_ecn_counts_are_per_space() {
  let mut rec = new_rec(true, Limits::new());
  let mut ecn_pkt = pkt(1200, true);
  ecn_pkt.ecn = true;
  let _ = rec.sent(ms(10), Space::Initial, ecn_pkt);
  let _ = rec.sent(ms(20), Space::Handshake, ecn_pkt);
  let _ = rec.sent(ms(30), Space::Data, ecn_pkt);

  // Each space independently reports ect0=1 (if shared, Handshake & Data would fail
  // because d_ect0 = 1 - 1 = 0 < 1).
  let b0 = encode_ack_buf(&[(0, 0)], Some(EcnCounts::new(1, 0, 0).unwrap()));
  for space in Space::ALL {
    rec
      .handle_ack(
        ms(60),
        space,
        &decode_ack_buf(&b0),
        Duration::ZERO,
        false,
        |_, _| {},
      )
      .unwrap();
    assert!(rec.ecn_capable(), "ECN must stay valid for {space:?}");
  }
}

#[test]
fn sec3_point4_old_ack_does_not_validate_or_fail_ecn() {
  let mut rec = new_rec(true, Limits::new());
  let mut ecn_pkt = pkt(1200, true);
  ecn_pkt.ecn = true;
  let _ = rec.sent(ms(10), Space::Data, ecn_pkt); // pn 0
  let _ = rec.sent(ms(20), Space::Data, ecn_pkt); // pn 1

  let b1 = encode_ack_buf(&[(1, 1)], Some(EcnCounts::new(1, 0, 0).unwrap()));
  rec
    .handle_ack(
      ms(50),
      Space::Data,
      &decode_ack_buf(&b1),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert!(rec.ecn_capable());

  // Reordered older ACK for pn 0 with lower ECN counts (0,0,0) and no rise in largest:
  // MUST NOT fail ECN validation!
  let b0 = encode_ack_buf(&[(0, 0)], Some(EcnCounts::new(0, 0, 0).unwrap()));
  rec
    .handle_ack(
      ms(60),
      Space::Data,
      &decode_ack_buf(&b0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert!(rec.ecn_capable());
}

#[test]
fn sec3_point4_all_six_ecn_failure_causes_and_ce_congestion_event() {
  let mut ecn_pkt = pkt(1200, true);
  ecn_pkt.ecn = true;

  // (1) Missing counts when marked packet acked.
  let mut r = new_rec(true, Limits::new());
  let _ = r.sent(ms(0), Space::Data, ecn_pkt);
  let b = encode_ack_buf(&[(0, 0)], None);
  r.handle_ack(
    ms(20),
    Space::Data,
    &decode_ack_buf(&b),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  assert!(!r.ecn_capable());

  // (2) Any ECT(1).
  let mut r = new_rec(true, Limits::new());
  let _ = r.sent(ms(0), Space::Data, ecn_pkt);
  let b = encode_ack_buf(&[(0, 0)], Some(EcnCounts::new(1, 1, 0).unwrap()));
  r.handle_ack(
    ms(20),
    Space::Data,
    &decode_ack_buf(&b),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  assert!(!r.ecn_capable());

  // (3) More ECT(0) than sent in this space.
  let mut r = new_rec(true, Limits::new());
  let _ = r.sent(ms(0), Space::Data, ecn_pkt);
  let b = encode_ack_buf(&[(0, 0)], Some(EcnCounts::new(2, 0, 0).unwrap()));
  r.handle_ack(
    ms(20),
    Space::Data,
    &decode_ack_buf(&b),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  assert!(!r.ecn_capable());

  // (4) Count went down on rising largest.
  let mut r = new_rec(true, Limits::new());
  let _ = r.sent(ms(0), Space::Data, ecn_pkt);
  let _ = r.sent(ms(10), Space::Data, ecn_pkt);
  let b0 = encode_ack_buf(&[(0, 0)], Some(EcnCounts::new(2, 0, 0).unwrap()));
  r.handle_ack(
    ms(20),
    Space::Data,
    &decode_ack_buf(&b0),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  assert!(r.ecn_capable());
  let b1 = encode_ack_buf(&[(0, 1)], Some(EcnCounts::new(1, 0, 0).unwrap()));
  r.handle_ack(
    ms(30),
    Space::Data,
    &decode_ack_buf(&b1),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  assert!(!r.ecn_capable());

  // (5) d_ect0 + d_ce < newly_acked_marked.
  let mut r = new_rec(true, Limits::new());
  let _ = r.sent(ms(0), Space::Data, ecn_pkt);
  let _ = r.sent(ms(5), Space::Data, ecn_pkt);
  let b = encode_ack_buf(&[(0, 1)], Some(EcnCounts::new(1, 0, 0).unwrap()));
  r.handle_ack(
    ms(20),
    Space::Data,
    &decode_ack_buf(&b),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  assert!(!r.ecn_capable());

  // (6) Three PTOs expire before any marked packet is acknowledged.
  let mut r = new_rec(true, Limits::new());
  let _ = r.sent(ms(0), Space::Data, ecn_pkt);
  let view = base_view(true, true);
  for _ in 0..2 {
    let due = r.deadline(&view).unwrap();
    let _ = r.handle_deadline(due, &view, |_, _| {});
    assert!(r.ecn_capable());
  }
  let due = r.deadline(&view).unwrap();
  let _ = r.handle_deadline(due, &view, |_, _| {});
  assert!(!r.ecn_capable());

  // Valid CE increment triggers a congestion event.
  let mut r = new_rec(
    true,
    Limits::new().with_congestion(CongestionAlgorithm::NewReno),
  );
  let w0 = r.window();
  let _ = r.sent(ms(0), Space::Data, ecn_pkt);
  let b = encode_ack_buf(&[(0, 0)], Some(EcnCounts::new(0, 0, 1).unwrap()));
  r.handle_ack(
    ms(20),
    Space::Data,
    &decode_ack_buf(&b),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  assert!(r.ecn_capable());
  assert_eq!(r.window(), w0 / 2);
}

#[test]
fn sec3_point4_ce_with_untracked_largest_cuts_window_once_per_rtt() {
  let mut ecn_elicit = pkt(1200, true);
  ecn_elicit.ecn = true;
  let mut ecn_quiet = pkt(40, false);
  ecn_quiet.ecn = true;

  for alg in [CongestionAlgorithm::Cubic, CongestionAlgorithm::NewReno] {
    let mut rec = new_rec(true, Limits::new().with_congestion(alg));
    let w0 = rec.window();

    // Send 5 (eliciting, ACK-only) pairs in one flight, then one trailing
    // ACK-only packet so all five earlier ACK-only packets drop out of `quiet`.
    for k in 0..5u64 {
      let e = rec.sent(ms(10 + 2 * k), Space::Data, ecn_elicit);
      let q = rec.sent(ms(11 + 2 * k), Space::Data, ecn_quiet);
      assert_eq!(e, 2 * k);
      assert_eq!(q, 2 * k + 1);
    }
    let _ = rec.sent(ms(25), Space::Data, ecn_quiet);

    // Five ACKs within one RTT, each with an untracked ACK-only largest_acked
    // and CE incremented by 1, must shrink the window only once.
    let mut w_after_first = 0u64;
    for k in 0..5u64 {
      let b = encode_ack_buf(
        &[(2 * k, 2 * k + 1)],
        Some(EcnCounts::new(k + 1, 0, k + 1).unwrap()),
      );
      rec
        .handle_ack(
          ms(50 + k),
          Space::Data,
          &decode_ack_buf(&b),
          Duration::ZERO,
          true,
          |_, _| {},
        )
        .unwrap();
      assert!(rec.ecn_capable());
      if k == 0 {
        w_after_first = rec.window();
        assert!(w_after_first < w0, "{alg:?} must shrink on first CE");
      } else {
        assert_eq!(
          rec.window(),
          w_after_first,
          "{alg:?} must not re-cut window on ACK {k} within the same RTT"
        );
      }
    }
  }

  // An ACK with CE that acknowledges only an untracked ACK-only packet in Data
  // still dates the congestion event from QuietMarks (RFC 9002 §7.3.1).
  let mut rec = new_rec(
    true,
    Limits::new().with_congestion(CongestionAlgorithm::Cubic),
  );
  let w0 = rec.window();
  let _ = rec.sent(ms(10), Space::Data, ecn_quiet); // pn 0 (recorded in QuietMarks)
  let _ = rec.sent(ms(15), Space::Data, ecn_quiet); // pn 1 (now quiet)
  let b = encode_ack_buf(&[(0, 0)], Some(EcnCounts::new(0, 0, 1).unwrap()));
  rec
    .handle_ack(
      ms(50),
      Space::Data,
      &decode_ack_buf(&b),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert!(rec.ecn_capable());
  assert!(rec.window() < w0);
}

#[test]
fn sec3_point4_ce_rise_on_ack_only_packets_is_never_lost() {
  let mut ecn_elicit = pkt(1200, true);
  ecn_elicit.ecn = true;
  let mut ecn_quiet = pkt(40, false);
  ecn_quiet.ecn = true;

  for alg in [CongestionAlgorithm::Cubic, CongestionAlgorithm::NewReno] {
    let mut rec = new_rec(true, Limits::new().with_congestion(alg));
    // 0..=9 carry data; 10..=12 are ACK-only (12 overwrites `quiet`).
    for k in 0..10u64 {
      let _ = rec.sent(Time::from_nanos(k * 100_000), Space::Data, ecn_elicit);
    }
    let _ = rec.sent(ms(2), Space::Data, ecn_quiet); // pn 10
    let _ = rec.sent(ms(3), Space::Data, ecn_quiet); // pn 11
    let _ = rec.sent(ms(4), Space::Data, ecn_quiet); // pn 12

    // ACK 0..=9 with CE = 0.
    let b0 = encode_ack_buf(&[(0, 9)], Some(EcnCounts::new(10, 0, 0).unwrap()));
    rec
      .handle_ack(
        ms(40),
        Space::Data,
        &decode_ack_buf(&b0),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
    let w_before = rec.window();

    // 13..=22 carry data in flight.
    for k in 0..10u64 {
      let _ = rec.sent(
        Time::from_nanos(40_000_000 + k * 100_000),
        Space::Data,
        ecn_elicit,
      );
    }

    // ACK 0..=11 with CE = 2 newly names only untracked ACK-only packets 10..=11:
    // QuietMarks dates the signal and fires one congestion event.
    let b1 = encode_ack_buf(&[(0, 11)], Some(EcnCounts::new(10, 0, 2).unwrap()));
    rec
      .handle_ack(
        ms(42),
        Space::Data,
        &decode_ack_buf(&b1),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
    let w_after = rec.window();
    assert!(
      w_after < w_before,
      "{alg:?} must cut window on CE rise for ACK-only packets 10..=11"
    );

    // ACK 0..=22 with CE still 2 must not trigger a second congestion event.
    let b2 = encode_ack_buf(&[(0, 22)], Some(EcnCounts::new(21, 0, 2).unwrap()));
    rec
      .handle_ack(
        ms(80),
        Space::Data,
        &decode_ack_buf(&b2),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
    assert!(rec.ecn_capable());
    assert_eq!(
      rec.window(),
      w_after,
      "{alg:?} must not cut window a second time on unchanged CE"
    );
  }

  // In Handshake (no QuietMarks), an ACK naming only an overwritten ACK-only
  // packet preserves the previous CE count so the next ACK acts on the rise.
  let mut rec = new_rec(
    true,
    Limits::new().with_congestion(CongestionAlgorithm::NewReno),
  );
  let w0 = rec.window();
  let _ = rec.sent(ms(10), Space::Handshake, ecn_quiet); // pn 0 (overwritten)
  let _ = rec.sent(ms(15), Space::Handshake, ecn_quiet); // pn 1 (now quiet)
  let _ = rec.sent(ms(20), Space::Handshake, ecn_elicit); // pn 2

  let b0 = encode_ack_buf(&[(0, 0)], Some(EcnCounts::new(0, 0, 1).unwrap()));
  rec
    .handle_ack(
      ms(40),
      Space::Handshake,
      &decode_ack_buf(&b0),
      Duration::ZERO,
      false,
      |_, _| {},
    )
    .unwrap();
  assert!(rec.ecn_capable());
  assert_eq!(rec.window(), w0);

  let b1 = encode_ack_buf(&[(0, 2)], Some(EcnCounts::new(2, 0, 1).unwrap()));
  rec
    .handle_ack(
      ms(60),
      Space::Handshake,
      &decode_ack_buf(&b1),
      Duration::ZERO,
      false,
      |_, _| {},
    )
    .unwrap();
  assert!(rec.ecn_capable());
  assert_eq!(rec.window(), w0 / 2);
}

#[test]
fn sec3_point4_old_path_ce_ignored_on_new_path_for_three_ptos() {
  let mut ecn_pkt = pkt(1200, true);
  ecn_pkt.ecn = true;

  // Old path: 50 ms one way (100 ms RTT), srtt=100 ms, var=50 ms, mad=25 ms ->
  // old PTO = 325 ms, 3 * old PTO = 975 ms from migration at t = 115 ms (until 1,090 ms).
  let make_migrated = |alg| {
    let mut rec = new_rec(true, Limits::new().with_congestion(alg));
    let p0 = rec.sent(ms(0), Space::Data, ecn_pkt);
    let b0 = encode_ack_buf(&[(p0, p0)], Some(EcnCounts::new(1, 0, 0).unwrap()));
    rec
      .handle_ack(
        ms(100),
        Space::Data,
        &decode_ack_buf(&b0),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
    // Three more old-path marked packets still in flight when migrating.
    let _ = rec.sent(ms(105), Space::Data, ecn_pkt);
    let _ = rec.sent(ms(110), Space::Data, ecn_pkt);
    let _ = rec.sent(ms(115), Space::Data, ecn_pkt);
    rec.new_path();
    rec
  };

  for alg in [CongestionAlgorithm::Cubic, CongestionAlgorithm::NewReno] {
    // 1. Within 3 old-path PTOs: ACK names first packet of new 5 ms one-way path
    //    (pn 4) with ECT(0) up by 1 (the new path's packet) and CE up by 2 (old path).
    //    d_ect0 (1) >= newly_acked_marked (1) -> no congestion event, still in slow start.
    let mut r1 = make_migrated(alg);
    let w_new = r1.window();
    let pn_new = r1.sent(ms(120), Space::Data, ecn_pkt);
    let b = encode_ack_buf(&[(pn_new, pn_new)], Some(EcnCounts::new(2, 0, 2).unwrap()));
    r1.handle_ack(
      ms(130),
      Space::Data,
      &decode_ack_buf(&b),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
    assert!(r1.ecn_capable());
    assert!(r1.window() >= w_new, "{alg:?} must ignore old-path CE");
    assert_eq!(r1.ssthresh(), u64::MAX, "{alg:?} must remain in slow start");

    // 2. Same within 3 old-path PTOs, but ECT(0) is one less (0 delta < 1 new marked):
    //    the new path's own packet took CE -> congestion event fires.
    let mut r2 = make_migrated(alg);
    let w_new = r2.window();
    let pn_new = r2.sent(ms(120), Space::Data, ecn_pkt);
    let b = encode_ack_buf(&[(pn_new, pn_new)], Some(EcnCounts::new(1, 0, 3).unwrap()));
    r2.handle_ack(
      ms(130),
      Space::Data,
      &decode_ack_buf(&b),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
    assert!(r2.ecn_capable());
    assert!(r2.window() < w_new, "{alg:?} must react to new-path CE");
    assert!(r2.ssthresh() < u64::MAX);

    // 3. Same as (1) (d_ect0 == 1 == newly_acked_marked, d_ce == 2), but arriving
    //    at t = 1,090 ms (>= 115 + 975 ms, behind 3 old-path PTOs) -> event fires.
    let mut r3 = make_migrated(alg);
    let w_new = r3.window();
    let pn_new = r3.sent(ms(1_080), Space::Data, ecn_pkt);
    let b = encode_ack_buf(&[(pn_new, pn_new)], Some(EcnCounts::new(2, 0, 2).unwrap()));
    r3.handle_ack(
      ms(1_090),
      Space::Data,
      &decode_ack_buf(&b),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
    assert!(r3.ecn_capable());
    assert!(r3.window() < w_new, "{alg:?} must react after 3 old PTOs");
    assert!(r3.ssthresh() < u64::MAX);
  }

  // 4. A second migration from a faster path preserves the later deadline from
  //    the first slow path (`1,090 ms` > `135 + 165 = 300 ms`).
  let mut r4 = make_migrated(CongestionAlgorithm::NewReno);
  let p_fast = r4.sent(ms(120), Space::Data, ecn_pkt);
  let b_fast = encode_ack_buf(&[(p_fast, p_fast)], Some(EcnCounts::new(2, 0, 0).unwrap()));
  r4.handle_ack(
    ms(130),
    Space::Data,
    &decode_ack_buf(&b_fast),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  let _ = r4.sent(ms(135), Space::Data, ecn_pkt);
  r4.new_path();
  let w_new = r4.window();
  let p_third = r4.sent(ms(400), Space::Data, ecn_pkt);
  let b_third = encode_ack_buf(
    &[(p_third, p_third)],
    Some(EcnCounts::new(3, 0, 2).unwrap()),
  );
  r4.handle_ack(
    ms(410),
    Space::Data,
    &decode_ack_buf(&b_third),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  assert!(r4.window() >= w_new);
  assert_eq!(r4.ssthresh(), u64::MAX);
}

#[test]
fn sec3_point5_time_loss_uses_new_rtt_from_point3() {
  // Initial smoothed RTT is 333ms (loss_delay = 374.625ms).
  // Send pn 0 at t=0, pn 1 at t=20ms. ACK pn 1 at t=40ms -> NEW RTT = 20ms,
  // NEW loss_delay = 9/8 * 20ms = 22.5ms.
  // pn 0 is 40ms old >= 22.5ms (NEW) but < 374.625ms (OLD)!
  // Must be declared lost immediately using the new RTT.
  let mut rec = new_rec(true, Limits::new());
  assert!(rec.item(Space::Data, 100));
  let _ = rec.sent(ms(0), Space::Data, pkt(1200, true)); // pn 0
  let _ = rec.sent(ms(20), Space::Data, pkt(1200, true)); // pn 1

  let mut log = Vec::new();
  let b1 = encode_ack_buf(&[(1, 1)], None);
  rec
    .handle_ack(
      ms(40),
      Space::Data,
      &decode_ack_buf(&b1),
      Duration::ZERO,
      true,
      collect_fates(&mut log),
    )
    .unwrap();
  assert_eq!(log, [(100, Fate::Lost)]);
}

#[test]
fn sec3_point5_congestion_event_precedes_persistent_congestion() {
  let mut rec = new_rec(
    true,
    Limits::new().with_congestion(CongestionAlgorithm::NewReno),
  );
  // Grow window well above initial via full slow-start flights so ssthresh != 2 * d.
  for i in 0..10u64 {
    let _ = rec.sent(ms(0), Space::Data, pkt(1200, true));
    let _ = i;
  }
  let b_f1 = encode_ack_buf(&[(0, 9)], None);
  rec
    .handle_ack(
      ms(10),
      Space::Data,
      &decode_ack_buf(&b_f1),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  for _ in 10..22u64 {
    let _ = rec.sent(ms(20), Space::Data, pkt(1200, true));
  }
  let b_f2 = encode_ack_buf(&[(10, 21)], None);
  rec
    .handle_ack(
      ms(30),
      Space::Data,
      &decode_ack_buf(&b_f2),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  let w_before = rec.window();
  assert!(w_before > 20 * INITIAL_DATAGRAM);

  // RTT is 10ms, var ~ 5ms, max_ack_delay = 25ms -> pc_duration = 3*(10+20+25)=165ms.
  // Send pn 22 at t=500ms, pn 23 at t=800ms (300ms apart > pc_duration), both lost
  // when pn 26 is acked at t=900ms.
  let _ = rec.sent(ms(500), Space::Data, pkt(1200, true)); // pn 22
  let _ = rec.sent(ms(800), Space::Data, pkt(1200, true)); // pn 23
  let _ = rec.sent(ms(810), Space::Data, pkt(1200, true)); // pn 24
  let _ = rec.sent(ms(820), Space::Data, pkt(1200, true)); // pn 25
  let _ = rec.sent(ms(890), Space::Data, pkt(1200, true)); // pn 26

  let b = encode_ack_buf(&[(26, 26)], None);
  rec
    .handle_ack(
      ms(900),
      Space::Data,
      &decode_ack_buf(&b),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  // Window collapsed to 2*d in Point 5, then grew by pn 24 (1200 B) in slow
  // start during Point 6 because ssthresh came from pre-outage w_before / 2
  // (NOT 2*d!).
  assert_eq!(rec.ssthresh(), w_before / 2);
  assert!(rec.ssthresh() > 2 * INITIAL_DATAGRAM);
  assert_eq!(rec.window(), 2 * INITIAL_DATAGRAM + 1200);
}

#[test]
fn sec3_point5_persistent_congestion_resets_min_rtt_on_slower_path() {
  let mut rec = new_rec(
    true,
    Limits::new().with_congestion(CongestionAlgorithm::NewReno),
  );
  rec.set_peer_max_ack_delay(Duration::from_millis(25));

  // Steady 20 ms path.
  for i in 0..3u64 {
    let sent_at = ms(i * 100);
    let pn = rec.sent(sent_at, Space::Data, pkt(1200, true));
    let b = encode_ack_buf(&[(pn, pn)], None);
    rec
      .handle_ack(
        ms(i * 100 + 20),
        Space::Data,
        &decode_ack_buf(&b),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
  }
  assert_eq!(rec.min_rtt(), Some(Duration::from_millis(20)));

  // Path shifts to 200 ms and hits persistent congestion (pn 3 and pn 4 lost
  // 1,000 ms apart > pc_duration of ~793 ms).
  let _ = rec.sent(ms(500), Space::Data, pkt(1200, true)); // pn 3 (lost)
  let _ = rec.sent(ms(1_500), Space::Data, pkt(1200, true)); // pn 4 (lost)
  let _ = rec.sent(ms(1_510), Space::Data, pkt(1200, true)); // pn 5
  let _ = rec.sent(ms(1_520), Space::Data, pkt(1200, true)); // pn 6
  let pn7 = rec.sent(ms(1_530), Space::Data, pkt(1200, true)); // pn 7 (acked)
  let b7 = encode_ack_buf(&[(pn7, pn7)], None);
  rec
    .handle_ack(
      ms(1_730),
      Space::Data,
      &decode_ack_buf(&b7),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.min_rtt(), Some(Duration::from_millis(200)));
  assert_eq!(rec.window(), 2 * INITIAL_DATAGRAM + 1200);
  #[cfg(feature = "simulation")]
  rec.check().unwrap();

  // Next 200 ms sample with 25 ms ACK delay must not subtract delay below the
  // reset 200 ms min_rtt: smoothed = (7 * 42.5 ms + 200 ms) / 8 = 62.1875 ms.
  let pn8 = rec.sent(ms(1_800), Space::Data, pkt(1200, true));
  let b8 = encode_ack_buf(&[(pn8, pn8)], None);
  rec
    .handle_ack(
      ms(2_000),
      Space::Data,
      &decode_ack_buf(&b8),
      Duration::from_millis(25),
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.min_rtt(), Some(Duration::from_millis(200)));
  assert_eq!(rec.rtt(), Duration::from_nanos(62_187_500));

  // Converge on the 200 ms path (still with 25 ms ACK delay), using flights
  // that utilize the congestion window so it grows back above 8 datagrams.
  let mut t = 2_100u64;
  for _ in 0..40 {
    let count = (rec.window() / INITIAL_DATAGRAM).clamp(1, 10);
    let mut lo = 0u64;
    let mut hi = 0u64;
    for k in 0..count {
      let pn = rec.sent(ms(t), Space::Data, pkt(1200, true));
      if k == 0 {
        lo = pn;
      }
      hi = pn;
    }
    let b = encode_ack_buf(&[(lo, hi)], None);
    rec
      .handle_ack(
        ms(t + 200),
        Space::Data,
        &decode_ack_buf(&b),
        Duration::from_millis(25),
        true,
        |_, _| {},
      )
      .unwrap();
    t += 300;
  }
  assert!(rec.rtt() >= Duration::from_millis(195));

  // A 500 ms loss gap would have exceeded the stale 20 ms persistent-congestion
  // threshold (~210 ms), but stays below the 200 ms path's threshold (> 675 ms).
  let w_before = rec.window();
  assert!(w_before >= 8 * INITIAL_DATAGRAM);
  let _ = rec.sent(ms(t), Space::Data, pkt(1200, true));
  let _ = rec.sent(ms(t + 500), Space::Data, pkt(1200, true));
  let _ = rec.sent(ms(t + 510), Space::Data, pkt(1200, true));
  let _ = rec.sent(ms(t + 520), Space::Data, pkt(1200, true));
  let pn_hi = rec.sent(ms(t + 530), Space::Data, pkt(1200, true));
  let b_hi = encode_ack_buf(&[(pn_hi, pn_hi)], None);
  rec
    .handle_ack(
      ms(t + 730),
      Space::Data,
      &decode_ack_buf(&b_hi),
      Duration::from_millis(25),
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.window(), w_before / 2);
}

#[test]
fn sec3_point5_path_probe_loss_and_gap_break_for_persistent_congestion() {
  let mut rec = new_rec(
    true,
    Limits::new().with_congestion(CongestionAlgorithm::NewReno),
  );
  // Establish RTT = 10ms.
  let _ = rec.sent(ms(0), Space::Data, pkt(1200, true)); // pn 0
  let b0 = encode_ack_buf(&[(0, 0)], None);
  rec
    .handle_ack(
      ms(10),
      Space::Data,
      &decode_ack_buf(&b0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  let w_after_rtt = rec.window();

  // Lost path_probe says nothing to congestion window.
  let mut probe = pkt(1400, true);
  probe.path_probe = true;
  let _ = rec.sent(ms(20), Space::Data, probe); // pn 1 (path probe, lost)
  let _ = rec.sent(ms(21), Space::Data, pkt(1200, true)); // pn 2
  let _ = rec.sent(ms(22), Space::Data, pkt(1200, true)); // pn 3
  let _ = rec.sent(ms(23), Space::Data, pkt(1200, true)); // pn 4
  let b = encode_ack_buf(&[(2, 4)], None);
  rec
    .handle_ack(
      ms(33),
      Space::Data,
      &decode_ack_buf(&b),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert!(rec.window() >= w_after_rtt);

  // An acknowledged packet between two lost packets breaks persistent congestion.
  let w_pre = rec.window();
  let _ = rec.sent(ms(100), Space::Data, pkt(1200, true)); // pn 5 (lost)
  let _ = rec.sent(ms(500), Space::Data, pkt(1200, true)); // pn 6 (acked!)
  let _ = rec.sent(ms(900), Space::Data, pkt(1200, true)); // pn 7 (lost)
  let _ = rec.sent(ms(901), Space::Data, pkt(1200, true)); // pn 8
  let _ = rec.sent(ms(902), Space::Data, pkt(1200, true)); // pn 9
  let _ = rec.sent(ms(903), Space::Data, pkt(1200, true)); // pn 10
  let b2 = encode_ack_buf(&[(8, 10), (6, 6)], None);
  rec
    .handle_ack(
      ms(913),
      Space::Data,
      &decode_ack_buf(&b2),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  // Normal congestion cut (w_pre / 2), NOT persistent congestion collapse to 2*d.
  assert_eq!(rec.window(), w_pre / 2);
}

#[test]
fn sec3_point5_acked_ack_only_packet_breaks_persistent_congestion() {
  // 1. ACK-only packet acknowledged in the same multi-range ACK between two
  //    lost eliciting packets breaks the persistent-congestion run.
  let mut r1 = new_rec(
    true,
    Limits::new().with_congestion(CongestionAlgorithm::NewReno),
  );
  let _ = r1.sent(ms(0), Space::Data, pkt(1200, true)); // pn 0
  let b0 = encode_ack_buf(&[(0, 0)], None);
  r1.handle_ack(
    ms(10),
    Space::Data,
    &decode_ack_buf(&b0),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  let w_pre = r1.window();

  let _ = r1.sent(ms(20), Space::Data, pkt(1200, true)); // pn 1 (lost)
  let _ = r1.sent(ms(22), Space::Data, pkt(40, false)); // pn 2 (ACK-only, acked)
  let _ = r1.sent(ms(300), Space::Data, pkt(1200, true)); // pn 3 (lost)
  let _ = r1.sent(ms(301), Space::Data, pkt(1200, true)); // pn 4
  let _ = r1.sent(ms(302), Space::Data, pkt(1200, true)); // pn 5
  let _ = r1.sent(ms(303), Space::Data, pkt(1200, true)); // pn 6
  let b_same = encode_ack_buf(&[(6, 6), (2, 2)], None);
  r1.handle_ack(
    ms(313),
    Space::Data,
    &decode_ack_buf(&b_same),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  assert_eq!(r1.window(), w_pre / 2);

  // 2. ACK-only packet acknowledged in an earlier ACK (not repeated in the
  //    later ACK that declares both pn 1 and pn 3 lost) also breaks the run.
  let mut r2 = new_rec(
    true,
    Limits::new().with_congestion(CongestionAlgorithm::NewReno),
  );
  let _ = r2.sent(ms(0), Space::Data, pkt(1200, true)); // pn 0
  r2.handle_ack(
    ms(10),
    Space::Data,
    &decode_ack_buf(&b0),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  let w_pre2 = r2.window();

  let _ = r2.sent(ms(20), Space::Data, pkt(1200, true)); // pn 1 (lost later)
  let _ = r2.sent(ms(22), Space::Data, pkt(40, false)); // pn 2 (ACK-only)
  let b2 = encode_ack_buf(&[(2, 2)], None);
  r2.handle_ack(
    ms(25),
    Space::Data,
    &decode_ack_buf(&b2),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  let _ = r2.sent(ms(300), Space::Data, pkt(1200, true)); // pn 3 (lost)
  let _ = r2.sent(ms(301), Space::Data, pkt(1200, true)); // pn 4
  let _ = r2.sent(ms(302), Space::Data, pkt(1200, true)); // pn 5
  let _ = r2.sent(ms(303), Space::Data, pkt(1200, true)); // pn 6
  let b6 = encode_ack_buf(&[(6, 6)], None);
  r2.handle_ack(
    ms(313),
    Space::Data,
    &decode_ack_buf(&b6),
    Duration::ZERO,
    true,
    |_, _| {},
  )
  .unwrap();
  assert_eq!(r2.window(), w_pre2 / 2);
}

#[test]
fn sec3_point6_loss_in_same_recovery_period_does_not_recut() {
  let mut rec = new_rec(
    true,
    Limits::new().with_congestion(CongestionAlgorithm::NewReno),
  );
  // Send pn 0..=8 before any loss.
  for i in 0..9u64 {
    let _ = rec.sent(ms(10 + i), Space::Data, pkt(1200, true));
  }
  let w0 = rec.window();
  // ACK pn 3 at t=50 -> pn 0 is lost -> enters recovery (recovery_start = 50ms), w = w0/2.
  let b1 = encode_ack_buf(&[(3, 3)], None);
  rec
    .handle_ack(
      ms(50),
      Space::Data,
      &decode_ack_buf(&b1),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.window(), w0 / 2);

  // ACK pn 8 at t=60 -> pn 1,2,4,5 are lost, all sent <= 50ms -> MUST NOT halve again!
  // Also pn 8 was sent at 18ms <= 50ms -> MUST NOT grow window!
  let b2 = encode_ack_buf(&[(8, 8)], None);
  rec
    .handle_ack(
      ms(60),
      Space::Data,
      &decode_ack_buf(&b2),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.window(), w0 / 2);
}

#[test]
fn sec3_point6_idle_and_full_suppress_window_growth() {
  for alg in [CongestionAlgorithm::NewReno, CongestionAlgorithm::Cubic] {
    let mut rec = new_rec(true, Limits::new().with_congestion(alg));
    let w0 = rec.window();
    let _ = rec.sent(ms(0), Space::Data, pkt(1200, true)); // pn 0
    rec.idle();
    let b0 = encode_ack_buf(&[(0, 0)], None);
    rec
      .handle_ack(
        ms(20),
        Space::Data,
        &decode_ack_buf(&b0),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
    assert_eq!(rec.window(), w0, "{alg:?} must not grow while idle");

    // Fill congestion window so room() returns Window, clearing idle.
    let mut pn = 1u64;
    let mut send_t = ms(30);
    loop {
      match rec.room(send_t, Space::Data, true) {
        Room::Octets(_) => {
          let _ = rec.sent(send_t, Space::Data, pkt(1200, true));
          pn += 1;
        }
        Room::Pace(until) => {
          send_t = until;
        }
        Room::Window => break,
        Room::Full => panic!("unexpected Room::Full"),
      }
    }
    let last = pn - 1;
    let b1 = encode_ack_buf(&[(1, last)], None);
    rec
      .handle_ack(
        send_t.saturating_add(Duration::from_millis(20)),
        Space::Data,
        &decode_ack_buf(&b1),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
    assert!(
      rec.window() > w0,
      "{alg:?} must grow after Window clears idle"
    );
  }

  // Room::Full also counts as idle.
  let limits = Limits::new()
    .with_max_packets_in_flight(32)
    .with_max_items(64);
  let mut rec = new_rec(true, limits);
  let w0 = rec.window();
  for i in 0..32u64 {
    let _ = rec.sent(ms(i), Space::Data, pkt(1200, true));
  }
  assert_eq!(rec.room(ms(32), Space::Data, true), Room::Full);
  let b = encode_ack_buf(&[(0, 31)], None);
  rec
    .handle_ack(
      ms(60),
      Space::Data,
      &decode_ack_buf(&b),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.window(), w0);
}

#[test]
fn sec3_point6_unused_window_stays_bounded_on_small_bursts() {
  // 20 datagrams every 100 ms RTT, calling `idle()` whenever nothing waits,
  // over 500 round trips (reduced under Miri): window stays <= 2 * max in flight
  // instead of growing unboundedly behind pacer `Room::Pace` replies.
  let rounds: u64 = if cfg!(miri) { 40 } else { 500 };
  let rtt_ms: u64 = 100;
  let burst: u64 = 20;

  for alg in [CongestionAlgorithm::Cubic, CongestionAlgorithm::NewReno] {
    let mut rec = new_rec(true, Limits::new().with_congestion(alg));
    let mut max_in_flight = 0u64;
    let mut pending_acks: std::collections::VecDeque<(u64, u64)> =
      std::collections::VecDeque::new();
    let mut now_ns: u64 = 0;

    for round in 0..rounds {
      let round_start = round * rtt_ms * 1_000_000;
      let mut unsent = burst;
      let mut cur_ns = round_start;

      while unsent > 0 {
        now_ns = now_ns.max(cur_ns);
        // Deliver any ACKs due at or before now_ns.
        let mut acked = Vec::new();
        while pending_acks.front().is_some_and(|&(due, _)| due <= now_ns) {
          acked.push(pending_acks.pop_front().unwrap().1);
        }
        if !acked.is_empty() {
          let ranges = super::ranges_from_numbers(&acked);
          let buf = encode_ack_buf(&ranges, None);
          rec
            .handle_ack(
              Time::from_nanos(now_ns),
              Space::Data,
              &decode_ack_buf(&buf),
              Duration::ZERO,
              true,
              |_, _| {},
            )
            .unwrap();
        }

        match rec.room(Time::from_nanos(now_ns), Space::Data, true) {
          Room::Octets(_) => {
            let pn = rec.sent(Time::from_nanos(now_ns), Space::Data, pkt(1200, true));
            max_in_flight = max_in_flight.max(rec.in_flight());
            pending_acks.push_back((now_ns + rtt_ms * 1_000_000, pn));
            unsent -= 1;
          }
          Room::Pace(until) => {
            cur_ns = until.as_nanos().max(now_ns + 1);
          }
          Room::Window | Room::Full => {
            if let Some(&(due, _)) = pending_acks.front() {
              cur_ns = due.max(now_ns + 1);
            } else {
              break;
            }
          }
        }
      }
      rec.idle();
    }

    // Drain remaining ACKs.
    while let Some((due, pn)) = pending_acks.pop_front() {
      now_ns = now_ns.max(due);
      let buf = encode_ack_buf(&[(pn, pn)], None);
      rec
        .handle_ack(
          Time::from_nanos(now_ns),
          Space::Data,
          &decode_ack_buf(&buf),
          Duration::ZERO,
          true,
          |_, _| {},
        )
        .unwrap();
    }

    assert!(max_in_flight > 0);
    assert!(
      rec.window() <= max_in_flight * 2,
      "{alg:?}: window {} exceeded 2 * max_in_flight ({})",
      rec.window(),
      max_in_flight * 2
    );
  }

  // Above ssthresh (congestion avoidance): window grows only when `m + d > window`.
  for alg in [CongestionAlgorithm::Cubic, CongestionAlgorithm::NewReno] {
    let mut rec = new_rec(true, Limits::new().with_congestion(alg));
    // Establish 20 ms RTT and exit slow start via a single loss.
    for k in 0..4u64 {
      let _ = rec.sent(ms(k), Space::Data, pkt(1200, true));
    }
    let b = encode_ack_buf(&[(3, 3)], None);
    rec
      .handle_ack(
        ms(20),
        Space::Data,
        &decode_ack_buf(&b),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
    let w_ca = rec.window();
    assert!(w_ca >= rec.ssthresh() && w_ca >= 5 * INITIAL_DATAGRAM);

    // Two RTTs later, send only 2 packets per RTT (`m = 2400`, `m + d = 3600 <= w_ca`).
    let mut t = 100u64;
    for _ in 0..10 {
      let p0 = rec.sent(ms(t), Space::Data, pkt(1200, true));
      let p1 = rec.sent(ms(t + 1), Space::Data, pkt(1200, true));
      let ack = encode_ack_buf(&[(p0, p1)], None);
      rec
        .handle_ack(
          ms(t + 20),
          Space::Data,
          &decode_ack_buf(&ack),
          Duration::ZERO,
          true,
          |_, _| {},
        )
        .unwrap();
      t += 40;
    }
    assert_eq!(
      rec.window(),
      w_ca,
      "{alg:?} must not grow in CA when m + d <= window"
    );

    // Filling the window (`m == w_ca`, `m + d > w_ca`) lets CA grow again.
    let need = (w_ca / INITIAL_DATAGRAM).max(1);
    for _ in 0..3 {
      let mut lo = 0u64;
      let mut hi = 0u64;
      for k in 0..need {
        let pn = rec.sent(ms(t), Space::Data, pkt(1200, true));
        if k == 0 {
          lo = pn;
        }
        hi = pn;
      }
      let ack = encode_ack_buf(&[(lo, hi)], None);
      rec
        .handle_ack(
          ms(t + 20),
          Space::Data,
          &decode_ack_buf(&ack),
          Duration::ZERO,
          true,
          |_, _| {},
        )
        .unwrap();
      t += 40;
    }
    assert!(
      rec.window() > w_ca,
      "{alg:?} must grow in CA once window is utilized"
    );
  }
}

#[test]
fn sec5_minimum_limits_never_trap_room_at_full() {
  let limits = Limits::new()
    .with_max_packets_in_flight(0)
    .with_max_items(15);
  assert_eq!(limits.max_packets_in_flight(), 32);
  assert_eq!(limits.max_items(), 64);
  let mut rec = new_rec(true, limits);
  assert!(matches!(
    rec.room(ms(0), Space::Data, true),
    Room::Octets(_)
  ));
}

#[test]
fn sec3_point7_client_pto_count_not_reset_until_handshake_ack_or_confirmed() {
  let mut rec = new_rec(true, Limits::new());
  let _ = rec.sent(ms(0), Space::Initial, pkt(1200, true));
  let mut view = base_view(true, false);
  let d = rec.deadline(&view).unwrap();
  let _ = rec.handle_deadline(d, &view, |_, _| {});
  assert_eq!(rec.pto_count(), 1);

  // ACK in Initial does NOT reset client's pto_count before Handshake ACK.
  let b0 = encode_ack_buf(&[(0, 0)], None);
  rec
    .handle_ack(
      d.saturating_add(Duration::from_millis(10)),
      Space::Initial,
      &decode_ack_buf(&b0),
      Duration::ZERO,
      false,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.pto_count(), 1);

  // ACK in Handshake resets client's pto_count to 0.
  view.keys[1] = true;
  let _ = rec.sent(
    d.saturating_add(Duration::from_millis(20)),
    Space::Handshake,
    pkt(1200, true),
  );
  assert!(rec.deadline(&view).is_some());
  rec
    .handle_ack(
      d.saturating_add(Duration::from_millis(30)),
      Space::Handshake,
      &decode_ack_buf(&b0),
      Duration::ZERO,
      false,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.pto_count(), 0);
}

// ---- Section 4: Every row of the clock table & Owed combinations ----

#[test]
fn sec4_row1_loss_at_precedes_everything_even_when_may_send_false() {
  let mut rec = new_rec(false, Limits::new());
  // Establish RTT = 40ms -> loss_delay = 45ms.
  let _ = rec.sent(ms(0), Space::Data, pkt(1200, true)); // pn 0
  let b0 = encode_ack_buf(&[(0, 0)], None);
  rec
    .handle_ack(
      ms(40),
      Space::Data,
      &decode_ack_buf(&b0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();

  assert!(rec.item(Space::Data, 77));
  let _ = rec.sent(ms(50), Space::Data, pkt(1200, true)); // pn 1 (gap < 3)
  let _ = rec.sent(ms(55), Space::Data, pkt(1200, true)); // pn 2 (acked)
  let b2 = encode_ack_buf(&[(2, 2)], None);
  rec
    .handle_ack(
      ms(70),
      Space::Data,
      &decode_ack_buf(&b2),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();

  let mut view = base_view(false, true);
  view.may_send = false;
  // ACKing pn 2 (sent at 55ms, acked at 70ms -> latest=15ms) updates smoothed
  // from 40ms to (7*40 + 15)/8 = 36.875ms; loss_delay = 9/8 * 36.875ms = 41.484375ms.
  // pn 1 sent at 50ms -> loss_at = 91.484375ms, returned even with may_send == false!
  let due = rec.deadline(&view).unwrap();
  assert_eq!(due, Time::from_nanos(91_484_375));
  let mut log = Vec::new();
  let owed = rec.handle_deadline(due, &view, collect_fates(&mut log));
  assert_eq!(owed, Owed::NONE);
  assert_eq!(log, [(77, Fate::Lost)]);
  assert_eq!(rec.pto_count(), 0);
}

#[test]
fn sec4_row2_may_send_false_cancels_pto_and_fires_past_deadline_on_unblock() {
  let mut rec = new_rec(false, Limits::new());
  let _ = rec.sent(ms(10), Space::Initial, pkt(1200, true));
  let mut view = base_view(false, false);
  let expected = ms(10).saturating_add(Duration::from_millis(999));
  assert_eq!(rec.deadline(&view), Some(expected));

  view.may_send = false;
  assert_eq!(rec.deadline(&view), None);
  assert_eq!(rec.handle_deadline(ms(2_000), &view, |_, _| {}), Owed::NONE);
  assert_eq!(rec.pto_count(), 0);

  // Unblocked after deadline passed: deadline is in the past and fires now.
  view.may_send = true;
  assert_eq!(rec.deadline(&view), Some(expected));
  let owed = rec.handle_deadline(ms(2_000), &view, |_, _| {});
  assert_eq!(owed.get(Space::Initial), 2);
  assert_eq!(rec.pto_count(), 1);
}

#[test]
fn sec4_row3_waiting_arms_clock_when_nothing_in_flight() {
  let rec = new_rec(false, Limits::new());
  let mut view = base_view(false, false);
  view.keys = [true, true, false];
  view.waiting = [None, Some(ms(100))];
  assert_eq!(
    rec.deadline(&view),
    Some(ms(100).saturating_add(Duration::from_millis(999)))
  );
}

#[test]
fn sec4_owed_two_probes_when_single_space_active_and_one_each_when_both() {
  // Single space active -> 2 probes.
  let mut rec = new_rec(false, Limits::new());
  let _ = rec.sent(ms(10), Space::Handshake, pkt(1200, true));
  let mut view = base_view(false, false);
  view.keys = [true, true, false];
  let due = rec.deadline(&view).unwrap();
  let owed = rec.handle_deadline(due, &view, |_, _| {});
  assert_eq!(owed.get(Space::Initial), 0);
  assert_eq!(owed.get(Space::Handshake), 2);
  assert_eq!(owed.get(Space::Data), 0);

  // Both Initial (waiting) and Handshake (in flight) -> 1 probe each.
  view.waiting = [Some(ms(5)), None];
  let due2 = rec.deadline(&view).unwrap();
  let owed2 = rec.handle_deadline(due2, &view, |_, _| {});
  assert_eq!(owed2.get(Space::Initial), 1);
  assert_eq!(owed2.get(Space::Handshake), 1);
  assert_eq!(owed2.get(Space::Data), 0);
}

#[test]
fn sec4_owed_client_probes_data_alongside_single_handshake_space() {
  // 1. Client Finished (Handshake) and 1-RTT request (Data) lost together at
  //    50 ms on a 50 ms RTT (25 ms one-way) path: PTO fires at 200 ms with
  //    [0, 1, 1], so the request reaches the server at 225 ms (175 ms elapsed,
  //    one full RTT ahead of 225 ms elapsed under [0, 2, 0]).
  let mut rec = new_rec(true, Limits::new());
  let owd_ms = 25u64;
  let _ = rec.sent(ms(0), Space::Initial, pkt(1200, true));
  let init_ack = encode_ack_buf(&[(0, 0)], None);
  rec
    .handle_ack(
      ms(50),
      Space::Initial,
      &decode_ack_buf(&init_ack),
      Duration::ZERO,
      false,
      |_, _| {},
    )
    .unwrap();
  rec.discard(Space::Initial, |_, _| {});
  assert_eq!(rec.rtt(), Duration::from_millis(50));
  assert_eq!(rec.rtt_var(), Duration::from_millis(25));

  // Finished + request leave at 50 ms and are both dropped on the wire.
  let sent_at = 50u64;
  assert!(rec.item(Space::Handshake, 1));
  let _ = rec.sent(ms(sent_at), Space::Handshake, pkt(100, true));
  assert!(rec.item(Space::Data, 2));
  let _ = rec.sent(ms(sent_at), Space::Data, pkt(1200, true));

  let view = View {
    client: true,
    confirmed: false,
    keys: [false, true, true],
    waiting: [None, None],
    heard: ms(sent_at),
    may_send: true,
  };
  // base_pto = 50 + 4 * 25 = 150 ms -> deadline at 200 ms.
  let due = rec.deadline(&view).expect("handshake PTO");
  assert_eq!(due, ms(200));
  let owed = rec.handle_deadline(due, &view, |_, _| {});
  assert_eq!(owed.get(Space::Initial), 0);
  assert_eq!(owed.get(Space::Handshake), 1);
  assert_eq!(owed.get(Space::Data), 1);
  let request_elapsed_ms = due.as_nanos() / 1_000_000 + owd_ms - sent_at;
  assert_eq!(request_elapsed_ms, 175);

  // 2. Early data (0-RTT) alongside Initial alone -> [1, 0, 1].
  let mut r_early = new_rec(true, Limits::new());
  let _ = r_early.sent(ms(0), Space::Initial, pkt(1200, true));
  let _ = r_early.sent(ms(0), Space::Data, pkt(1200, true));
  let mut v_early = base_view(true, false);
  v_early.keys = [true, false, true];
  let due_early = r_early.deadline(&v_early).unwrap();
  let owed_early = r_early.handle_deadline(due_early, &v_early, |_, _| {});
  assert_eq!(owed_early.get(Space::Initial), 1);
  assert_eq!(owed_early.get(Space::Handshake), 0);
  assert_eq!(owed_early.get(Space::Data), 1);

  // 3. When both Initial and Handshake have work, stays [1, 1, 0].
  let _ = r_early.sent(ms(10), Space::Handshake, pkt(1200, true));
  v_early.keys = [true, true, true];
  let due_both = r_early.deadline(&v_early).unwrap();
  let owed_both = r_early.handle_deadline(due_both, &v_early, |_, _| {});
  assert_eq!(owed_both.get(Space::Initial), 1);
  assert_eq!(owed_both.get(Space::Handshake), 1);
  assert_eq!(owed_both.get(Space::Data), 0);

  // 4. Server stays [0, 2, 0] before confirmation even with 0.5-RTT Data in flight.
  let mut r_srv = new_rec(false, Limits::new());
  let _ = r_srv.sent(ms(0), Space::Handshake, pkt(1200, true));
  let _ = r_srv.sent(ms(0), Space::Data, pkt(1200, true));
  let mut v_srv = base_view(false, false);
  v_srv.keys = [false, true, true];
  let due_srv = r_srv.deadline(&v_srv).unwrap();
  let owed_srv = r_srv.handle_deadline(due_srv, &v_srv, |_, _| {});
  assert_eq!(owed_srv.get(Space::Initial), 0);
  assert_eq!(owed_srv.get(Space::Handshake), 2);
  assert_eq!(owed_srv.get(Space::Data), 0);
}

#[test]
fn sec4_row4_client_anti_deadlock_and_not_confirmed_until_flag() {
  let mut rec = new_rec(true, Limits::new());
  let mut view = base_view(true, false);
  view.keys = [false, true, true];
  view.heard = ms(200);
  // Client with nothing in flight in any space and no HS ACK yet -> pure
  // anti-deadlock probe (1 in Handshake).
  let due_empty = rec.deadline(&view).unwrap();
  assert_eq!(
    due_empty,
    ms(200).saturating_add(Duration::from_millis(999))
  );
  let owed_empty = rec.handle_deadline(due_empty, &view, |_, _| {});
  assert_eq!(owed_empty.get(Space::Initial), 0);
  assert_eq!(owed_empty.get(Space::Handshake), 1);
  assert_eq!(owed_empty.get(Space::Data), 0);

  // With client early Data in flight and empty Initial/Handshake spaces,
  // confirmation is still false (anti-deadlock clock stays anchored on heard)
  // and the client probes both Handshake and Data ([0, 1, 1]).
  let mut rec_data = new_rec(true, Limits::new());
  let _ = rec_data.sent(ms(150), Space::Data, pkt(1200, true));
  let due = rec_data.deadline(&view).unwrap();
  assert_eq!(due, ms(200).saturating_add(Duration::from_millis(999)));
  let owed = rec_data.handle_deadline(due, &view, |_, _| {});
  assert_eq!(owed.get(Space::Initial), 0);
  assert_eq!(owed.get(Space::Handshake), 1);
  assert_eq!(owed.get(Space::Data), 1);

  // Without Handshake or Data keys, anti-deadlock probe goes to Initial alone.
  view.keys = [true, false, false];
  let due2 = rec_data.deadline(&view).unwrap();
  let owed2 = rec_data.handle_deadline(due2, &view, |_, _| {});
  assert_eq!(owed2.get(Space::Initial), 1);
  assert_eq!(owed2.get(Space::Handshake), 0);
  assert_eq!(owed2.get(Space::Data), 0);
}

#[test]
fn sec4_row5_unconfirmed_server_with_only_data_in_flight_has_no_clock() {
  let mut rec = new_rec(false, Limits::new());
  let _ = rec.sent(ms(10), Space::Data, pkt(1200, true));
  let mut view = base_view(false, false);
  view.keys = [false, false, true];
  assert_eq!(rec.deadline(&view), None);
}

#[test]
fn sec4_row6_confirmed_data_doubles_max_ack_delay_and_owes_two_probes() {
  let mut rec = new_rec(true, Limits::new());
  rec.set_peer_max_ack_delay(Duration::from_millis(25));
  let _ = rec.sent(ms(100), Space::Data, pkt(1200, true));
  let mut view = base_view(true, true);
  view.keys = [false, false, true];

  // pto_count == 0: 100 + 999 + 25 = 1124ms.
  let d0 = rec.deadline(&view).unwrap();
  assert_eq!(d0, ms(1_124));
  let owed = rec.handle_deadline(d0, &view, |_, _| {});
  assert_eq!(owed.get(Space::Data), 2);
  assert_eq!(rec.pto_count(), 1);

  // pto_count == 1: 100 + 2*(999 + 25) = 2148ms (max_ack_delay doubled too!).
  assert_eq!(rec.deadline(&view), Some(ms(2_148)));
}

// ---- Section 5 & 7: room order, 2-datagram Data reserve, ACK-only, <2ms pace ----

#[test]
fn sec5_room_reserves_two_datagrams_for_handshake_and_ack_only_never_blocked() {
  let mut rec = new_rec(true, Limits::new());
  let w = rec.window(); // 12_000 (10 * 1200)
  assert_eq!(rec.room(ms(0), Space::Data, false), Room::Octets(w - 2400));
  // Fill 8 datagrams (9600 octets): Data unconfirmed now gets Window,
  // while Handshake still gets Octets(2400)!
  for _ in 0..8 {
    let _ = rec.sent(ms(0), Space::Data, pkt(1200, true));
  }
  assert_eq!(rec.room(ms(0), Space::Data, false), Room::Window);
  assert_eq!(rec.room(ms(0), Space::Handshake, false), Room::Octets(2400));

  // Fill remaining 2 datagrams -> Window full, yet ACK-only packet sends freely.
  let _ = rec.sent(ms(0), Space::Handshake, pkt(1200, true));
  let _ = rec.sent(ms(0), Space::Handshake, pkt(1200, true));
  assert_eq!(rec.room(ms(0), Space::Handshake, false), Room::Window);
  let ack_pn = rec.sent(ms(1), Space::Data, pkt(40, false));
  assert_eq!(ack_pn, 8);
  assert_eq!(rec.in_flight(), w);
}

#[test]
fn sec5_room_unconfirmed_handshake_reserve_capped_at_2400_for_large_datagram() {
  let mut rec = new_rec(true, Limits::new());
  rec.set_datagram(8_000);
  // Before traffic, initial window is min(10 * 8000, max(2 * 8000, 14720)) = 16_000.
  // Keeping back 2 * min(8000, 1200) = 2400 leaves 13_600 octets (more than one
  // datagram), whereas 2 * 8000 would have blocked unconfirmed Data completely.
  assert_eq!(rec.window(), 16_000);
  assert_eq!(
    rec.room(ms(0), Space::Data, false),
    Room::Octets(16_000 - 2_400)
  );
}

#[test]
fn sec5_room_octets_bounded_by_pacer_bucket() {
  let limits = Limits::new()
    .with_max_packets_in_flight(256)
    .with_max_items(512);
  let mut rec = new_rec(true, limits);

  // Establish 100 ms RTT and grow window to exactly 100 datagrams (120,000 B):
  // 10 -> 20 -> 40 -> 80 -> 100 (capped at 2 * 50 datagrams in flight).
  let mut t = 0u64;
  for flight in [10u64, 20, 40, 50] {
    let mut lo = 0u64;
    let mut hi = 0u64;
    for k in 0..flight {
      let pn = rec.sent(ms(t), Space::Data, pkt(1200, true));
      if k == 0 {
        lo = pn;
      }
      hi = pn;
    }
    let b = encode_ack_buf(&[(lo, hi)], None);
    rec
      .handle_ack(
        ms(t + 100),
        Space::Data,
        &decode_ack_buf(&b),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
    t += 200;
  }
  assert_eq!(rec.rtt(), Duration::from_millis(100));
  assert_eq!(rec.window(), 100 * INITIAL_DATAGRAM);

  // At 100 ms RTT and 100-datagram window, bucket cap is window * 10ms / 100ms
  // = 10 datagrams (12,000 B), never the full 120,000 B congestion window.
  let now = ms(t + 200);
  let cap = 10 * INITIAL_DATAGRAM;
  assert_eq!(rec.room(now, Space::Data, true), Room::Octets(cap));

  // Debiting 3 datagrams shrinks the reported batch size to the remaining bucket.
  for _ in 0..3 {
    let _ = rec.sent(now, Space::Data, pkt(1200, true));
  }
  assert_eq!(
    rec.room(now, Space::Data, true),
    Room::Octets(cap - 3 * INITIAL_DATAGRAM)
  );

  // Debiting 6 more leaves exactly 1 datagram in the bucket; 1 more hits Pace.
  for _ in 0..6 {
    let _ = rec.sent(now, Space::Data, pkt(1200, true));
  }
  assert_eq!(
    rec.room(now, Space::Data, true),
    Room::Octets(INITIAL_DATAGRAM)
  );
  let _ = rec.sent(now, Space::Data, pkt(1200, true));
  assert!(matches!(rec.room(now, Space::Data, true), Room::Pace(_)));
}

#[test]
fn sec7_pace_below_2ms_rtt_bounds_burst_with_1ms_wake() {
  let limits = Limits::new()
    .with_max_packets_in_flight(512)
    .with_max_items(1024);
  let mut rec = new_rec(true, limits);
  // Establish 500 us RTT (< 2 ms) and grow window past 256 datagrams via full
  // slow-start flights so the pacer's 256-datagram burst cap triggers before
  // the congestion window.
  for round in 0..8u64 {
    let t = Time::from_nanos(round * 1_000_000);
    let count = (rec.window() / INITIAL_DATAGRAM).min(270);
    let mut lo = 0u64;
    let mut hi = 0u64;
    for k in 0..count {
      let pn = rec.sent(t, Space::Data, pkt(1200, true));
      if k == 0 {
        lo = pn;
      }
      hi = pn;
    }
    let b = encode_ack_buf(&[(lo, hi)], None);
    rec
      .handle_ack(
        t.saturating_add(Duration::from_micros(500)),
        Space::Data,
        &decode_ack_buf(&b),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
    if rec.window() > 260 * INITIAL_DATAGRAM {
      break;
    }
  }
  assert!(rec.rtt() < Duration::from_millis(2));
  assert!(rec.window() > 260 * INITIAL_DATAGRAM);

  let now = ms(500);
  // Drain the 256-datagram max burst bucket at `now`.
  for _ in 0..256 {
    assert!(matches!(rec.room(now, Space::Data, true), Room::Octets(_)));
    let _ = rec.sent(now, Space::Data, pkt(1200, true));
  }
  assert_eq!(
    rec.room(now, Space::Data, true),
    Room::Pace(now.saturating_add(Duration::from_millis(1)))
  );
}

#[test]
fn sec7_pace_retains_sub_octet_credit_under_rapid_polling() {
  use super::super::pace::Pacer;

  let window = 12_000u64;
  let rtt = Duration::from_millis(100);
  let d = 1_200u64;
  let poll_ns = 12_700u64;
  let duration_ns = if cfg!(miri) {
    100_000_000u64
  } else {
    1_000_000_000u64
  };

  let mut pacer = Pacer::new(d);
  // Drain the initial bucket at t = 0 so steady-state refill alone supplies every
  // subsequent octet.
  let mut initial_burst = 0u64;
  while pacer
    .check(Time::from_nanos(0), window, Some(rtt), d)
    .is_ok()
  {
    pacer.on_sent(Time::from_nanos(0), d, window, Some(rtt), d);
    initial_burst += 1;
  }
  assert!(initial_burst >= 1);
  assert!(
    pacer
      .check(Time::from_nanos(0), window, Some(rtt), d)
      .is_err()
  );

  let mut now_ns = poll_ns;
  let mut sent = 0u64;
  while now_ns <= duration_ns {
    let now = Time::from_nanos(now_ns);
    if pacer.check(now, window, Some(rtt), d).is_ok() {
      pacer.on_sent(now, d, window, Some(rtt), d);
      sent += d;
    }
    now_ns += poll_ns;
  }

  // Target rate: 1.25 * window / rtt = 150,000 octets/s (within 1%).
  let expected = if cfg!(miri) { 15_000u64 } else { 150_000u64 };
  let measured = if cfg!(miri) {
    let _ = pacer.check(Time::from_nanos(duration_ns), window, Some(rtt), d);
    sent + pacer.tokens()
  } else {
    sent
  };
  let lo = expected * 99 / 100;
  let hi = expected * 101 / 100;
  assert!(
    (lo..=hi).contains(&measured),
    "paced octets {measured} outside 1% of {expected} ({lo}..={hi})"
  );
}

// ---- Section 8: due ACK rules ----

#[test]
fn sec8_non_eliciting_never_triggers_ack() {
  for space in Space::ALL {
    let mut rx = Received::new(space);
    assert!(rx.insert(ms(10), 0, false, EcnCodepoint::Ce));
    assert!(rx.insert(ms(11), 5, false, EcnCodepoint::Ce));
    assert!(rx.insert(ms(12), 2, false, EcnCodepoint::Ce));
    assert_eq!(rx.ack_due(), AckDue::None);
    assert!(!rx.should_ack(ms(10_000)));
  }
}

#[test]
fn sec8_due_ack_every_trigger() {
  // Initial & Handshake: immediate on first eliciting.
  for space in [Space::Initial, Space::Handshake] {
    let mut rx = Received::new(space);
    assert!(rx.insert(ms(10), 0, true, EcnCodepoint::NotEct));
    assert_eq!(rx.ack_due(), AckDue::Immediate);
  }
  // Data: 1st in-order -> delayed 25 ms; 2nd -> immediate.
  let mut rx = Received::new(Space::Data);
  assert!(rx.insert(ms(10), 0, true, EcnCodepoint::NotEct));
  assert_eq!(rx.ack_due(), AckDue::Delayed(ms(35)));
  assert!(rx.insert(ms(15), 1, true, EcnCodepoint::NotEct));
  assert_eq!(rx.ack_due(), AckDue::Immediate);

  // Data: out of order -> immediate.
  let mut rx = Received::new(Space::Data);
  assert!(rx.insert(ms(10), 4, false, EcnCodepoint::NotEct));
  assert!(rx.insert(ms(11), 2, true, EcnCodepoint::NotEct));
  assert_eq!(rx.ack_due(), AckDue::Immediate);

  // Data: new gap -> immediate.
  let mut rx = Received::new(Space::Data);
  assert!(rx.insert(ms(10), 0, false, EcnCodepoint::NotEct));
  assert!(rx.insert(ms(11), 3, true, EcnCodepoint::NotEct));
  assert_eq!(rx.ack_due(), AckDue::Immediate);

  // Data: CE mark -> immediate.
  let mut rx = Received::new(Space::Data);
  assert!(rx.insert(ms(10), 0, true, EcnCodepoint::Ce));
  assert_eq!(rx.ack_due(), AckDue::Immediate);
}

#[test]
fn sec3_point4_ecn_pto_fallback_tracks_current_path_and_post_retry_marks() {
  let mut ecn_pkt = pkt(1200, true);
  ecn_pkt.ecn = true;

  // After new_path(), unmarked packets must not trip 3-PTO ECN fallback even
  // though the previous path sent marked packets.
  let mut rec = new_rec(true, Limits::new());
  let p0 = rec.sent(ms(0), Space::Data, ecn_pkt);
  let b0 = encode_ack_buf(&[(p0, p0)], Some(EcnCounts::new(1, 0, 0).unwrap()));
  rec
    .handle_ack(
      ms(20),
      Space::Data,
      &decode_ack_buf(&b0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert!(rec.ecn_capable());

  rec.new_path();
  assert!(rec.ecn_capable());
  let _ = rec.sent(ms(100), Space::Data, pkt(1200, true));
  let view = base_view(true, true);
  for _ in 0..3 {
    let due = rec.deadline(&view).expect("pto deadline");
    let _ = rec.handle_deadline(due, &view, |_, _| {});
  }
  assert!(
    rec.ecn_capable(),
    "unmarked new-path packets must not trigger 3-PTO ECN fallback"
  );

  // Sending a marked packet on the new path arms the 3-PTO fallback again.
  let _ = rec.sent(ms(10_000), Space::Data, ecn_pkt);
  for _ in 0..3 {
    let due = rec.deadline(&view).expect("pto deadline");
    let _ = rec.handle_deadline(due, &view, |_, _| {});
  }
  assert!(
    !rec.ecn_capable(),
    "3 PTOs after sending a marked packet on the new path must disable ECN"
  );

  // After retry(), unmarked Initial packets must not inherit pre-Retry marks.
  let mut rec2 = new_rec(true, Limits::new());
  let _ = rec2.sent(ms(0), Space::Initial, ecn_pkt);
  rec2.retry(|_, _| {});
  assert!(rec2.ecn_capable());
  let _ = rec2.sent(ms(10), Space::Initial, pkt(1200, true));
  let init_view = View {
    client: true,
    confirmed: false,
    keys: [true, false, false],
    waiting: [None, None],
    heard: ms(0),
    may_send: true,
  };
  for _ in 0..3 {
    let due = rec2.deadline(&init_view).expect("initial pto deadline");
    let _ = rec2.handle_deadline(due, &init_view, |_, _| {});
  }
  assert!(
    rec2.ecn_capable(),
    "unmarked post-Retry packets must not trigger 3-PTO ECN fallback"
  );

  let _ = rec2.sent(ms(10_000), Space::Initial, ecn_pkt);
  for _ in 0..3 {
    let due = rec2.deadline(&init_view).expect("initial pto deadline");
    let _ = rec2.handle_deadline(due, &init_view, |_, _| {});
  }
  assert!(
    !rec2.ecn_capable(),
    "3 PTOs after a post-Retry marked packet must disable ECN"
  );
}

#[test]
fn sec3_point4_ecn_validation_fails_when_ect0_plus_ce_exceeds_marked() {
  // 1. marked == 0: forged CE on unmarked packets fails validation and leaves
  //    the congestion window untouched.
  let mut rec = new_rec(
    true,
    Limits::new().with_congestion(CongestionAlgorithm::NewReno),
  );
  let w0 = rec.window();
  let p0 = rec.sent(ms(0), Space::Data, pkt(1200, true));
  let ack0 = encode_ack_buf(&[(p0, p0)], Some(EcnCounts::new(0, 0, 1).unwrap()));
  rec
    .handle_ack(
      ms(20),
      Space::Data,
      &decode_ack_buf(&ack0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert!(!rec.ecn_capable());
  assert_eq!(rec.window(), w0);

  // 2. marked == 2: ect0 + ce = 3 > 2 fails validation and does not cut cwnd.
  let mut ecn_pkt = pkt(1200, true);
  ecn_pkt.ecn = true;
  let mut rec2 = new_rec(
    true,
    Limits::new().with_congestion(CongestionAlgorithm::NewReno),
  );
  let q0 = rec2.sent(ms(0), Space::Data, ecn_pkt);
  let q1 = rec2.sent(ms(1), Space::Data, ecn_pkt);
  let b0 = encode_ack_buf(&[(q0, q0)], Some(EcnCounts::new(1, 0, 0).unwrap()));
  rec2
    .handle_ack(
      ms(20),
      Space::Data,
      &decode_ack_buf(&b0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert!(rec2.ecn_capable());
  let w1 = rec2.window();
  let b1 = encode_ack_buf(&[(q0, q1)], Some(EcnCounts::new(2, 0, 1).unwrap()));
  rec2
    .handle_ack(
      ms(25),
      Space::Data,
      &decode_ack_buf(&b1),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert!(!rec2.ecn_capable());
  assert_eq!(rec2.window(), w1);

  // 3. Boundary: marked == 2 with ect0 + ce == 2 succeeds and cuts cwnd.
  let mut rec3 = new_rec(
    true,
    Limits::new().with_congestion(CongestionAlgorithm::NewReno),
  );
  let w3 = rec3.window();
  let r0 = rec3.sent(ms(0), Space::Data, ecn_pkt);
  let r1 = rec3.sent(ms(1), Space::Data, ecn_pkt);
  let c0 = encode_ack_buf(&[(r0, r1)], Some(EcnCounts::new(1, 0, 1).unwrap()));
  rec3
    .handle_ack(
      ms(20),
      Space::Data,
      &decode_ack_buf(&c0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert!(rec3.ecn_capable());
  assert_eq!(rec3.window(), w3 / 2);
}

#[test]
fn sec3_point3_old_path_ack_only_not_dated_by_new_path_quiet_marks() {
  for marks in [3u64, 15, 16, 30] {
    let mut rec = new_rec(true, Limits::new());
    assert!(rec.item(Space::Data, 0));
    let p0 = rec.sent(ms(0), Space::Data, pkt(1200, true));
    let ack0 = encode_ack_buf(&[(p0, p0)], None);
    rec
      .handle_ack(
        ms(50),
        Space::Data,
        &decode_ack_buf(&ack0),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();

    // Send one eliciting packet and one ACK-only packet on the old path.
    assert!(rec.item(Space::Data, 1));
    let _p1 = rec.sent(ms(1_000), Space::Data, pkt(60, true));
    let p2 = rec.sent(ms(1_001), Space::Data, pkt(40, false));
    assert_eq!(p2, 2);

    // Migrate to a new path and fill QuietMarks with ACK-only packets there.
    rec.new_path();
    let mut t = 1_002u64;
    for _ in 0..marks {
      let _ = rec.sent(ms(t), Space::Data, pkt(40, false));
      t += 43;
    }

    // Late ACK of old-path packets 0..=2 must not sample RTT from the new path's marks.
    let late = encode_ack_buf(&[(0, p2)], None);
    rec
      .handle_ack(
        ms(t),
        Space::Data,
        &decode_ack_buf(&late),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
    assert_eq!(
      rec.min_rtt(),
      None,
      "marks={marks}: old-path ACK-only packet must not produce a new-path RTT sample"
    );
    assert_eq!(rec.rtt(), Duration::from_millis(333));

    // A new-path eliciting packet acknowledged alongside a new-path ACK-only packet
    // still produces a normal RTT sample.
    assert!(rec.item(Space::Data, 2));
    let p_new = rec.sent(ms(t + 1), Space::Data, pkt(60, true));
    let q_new = rec.sent(ms(t + 2), Space::Data, pkt(40, false));
    let _ = rec.sent(ms(t + 3), Space::Data, pkt(40, false));
    let ack_new = encode_ack_buf(&[(p_new, q_new)], None);
    rec
      .handle_ack(
        ms(t + 22),
        Space::Data,
        &decode_ack_buf(&ack_new),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
    assert!(
      rec.min_rtt().is_some(),
      "marks={marks}: new-path ACK-only packet must still yield an RTT sample"
    );
  }
}

#[test]
fn sec4_owed_client_probes_early_data_when_handshake_spaces_empty() {
  // Client with early Data in flight and nothing in flight in Initial or
  // Handshake owes both the handshake anti-deadlock probe and a Data probe.
  let mut rec = new_rec(true, Limits::new());
  let _ = rec.sent(ms(10), Space::Data, pkt(1200, true));

  // Handshake keys available -> [0, 1, 1].
  let hs_view = View {
    client: true,
    confirmed: false,
    keys: [true, true, true],
    waiting: [None, None],
    heard: ms(5),
    may_send: true,
  };
  let due_hs = rec.deadline(&hs_view).expect("anti-deadlock pto");
  let owed_hs = rec.handle_deadline(due_hs, &hs_view, |_, _| {});
  assert_eq!(owed_hs.get(Space::Initial), 0);
  assert_eq!(owed_hs.get(Space::Handshake), 1);
  assert_eq!(owed_hs.get(Space::Data), 1);

  // Initial keys only (no Handshake keys yet) -> [1, 0, 1].
  let init_view = View {
    client: true,
    confirmed: false,
    keys: [true, false, true],
    waiting: [None, None],
    heard: ms(5),
    may_send: true,
  };
  let due_init = rec.deadline(&init_view).expect("anti-deadlock pto");
  let owed_init = rec.handle_deadline(due_init, &init_view, |_, _| {});
  assert_eq!(owed_init.get(Space::Initial), 1);
  assert_eq!(owed_init.get(Space::Handshake), 0);
  assert_eq!(owed_init.get(Space::Data), 1);

  // Without early Data in flight, only the single handshake probe is owed.
  let mut rec_empty = new_rec(true, Limits::new());
  let due_e = rec_empty.deadline(&hs_view).expect("anti-deadlock pto");
  let owed_e = rec_empty.handle_deadline(due_e, &hs_view, |_, _| {});
  assert_eq!(owed_e.get(Space::Initial), 0);
  assert_eq!(owed_e.get(Space::Handshake), 1);
  assert_eq!(owed_e.get(Space::Data), 0);
}
