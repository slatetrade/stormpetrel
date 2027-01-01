//! Tests for recovery path-state handoff, packet settlement callbacks,
//! `give_way`, `rest`, `probe_timeout`, `Pacer::cap`, paced round-utilization
//! tracking, and RFC 9002 / ECN edge behaviors.

use core::{cmp::Reverse, time::Duration};
use std::{alloc::Global, collections::BinaryHeap, vec, vec::Vec};

use crate::{
  frame::{EcnCounts, Frame, decode_frame},
  limits::{CongestionAlgorithm, Limits, MAX_ITEM_BYTES},
  received::{EcnCodepoint, Received, Space},
  time::Time,
};

use super::{
  super::{
    DEFAULT_PEER_MAX_ACK_DELAY, Fate, INITIAL_DATAGRAM, INITIAL_RTT, PathState, Recovery, Room,
    Settle, Settled, View, pace::Pacer,
  },
  MS, decode_ack_buf, encode_ack_buf, pkt,
};

const NS: u64 = 1_000_000_000;

fn new_rec(client: bool, limits: Limits) -> Recovery<u32> {
  Recovery::with_reserved(client, limits, Global).expect("reserve")
}

fn base_view(client: bool, confirmed: bool) -> View {
  View {
    client,
    confirmed,
    keys: [!confirmed, !confirmed, true],
    waiting: [None, None],
    heard: Time::from_nanos(0),
    may_send: true,
  }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum Event {
  Item(u32, Fate),
  Packet(Settled),
}

struct EventRecorder<'a>(&'a mut Vec<Event>);

impl Settle<u32> for EventRecorder<'_> {
  fn item(&mut self, item: u32, fate: Fate) {
    self.0.push(Event::Item(item, fate));
  }

  fn packet(&mut self, packet: Settled) {
    self.0.push(Event::Packet(packet));
  }
}

// ---- Settled & Settle ----

#[test]
fn settled_delivered_after_items_and_for_evicted_path_probes_only() {
  let limits = Limits::new()
    .with_max_packets_in_flight(32)
    .with_max_items(64);
  let mut rec = new_rec(true, limits);

  // Packet 0 carries two items and will be declared lost by packet threshold.
  assert!(rec.item(Space::Data, 10));
  assert!(rec.item(Space::Data, 11));
  let p0 = rec.sent(Time::from_nanos(10 * MS), Space::Data, pkt(1_200, true));
  assert_eq!(p0, 0);

  // Packets 1..=3 each carry one item; acknowledging pn 3 settles pn 0 as Lost
  // and pn 3 as Acked, each with items delivered strictly before its Settled.
  for k in 1..=3u64 {
    assert!(rec.item(Space::Data, 20 + k as u32));
    let pn = rec.sent(
      Time::from_nanos((10 + k) * MS),
      Space::Data,
      pkt(1_200, true),
    );
    assert_eq!(pn, k);
  }

  let mut events = Vec::new();
  let ack = encode_ack_buf(&[(3, 3)], None);
  rec
    .handle_ack(
      Time::from_nanos(40 * MS),
      Space::Data,
      &decode_ack_buf(&ack),
      Duration::ZERO,
      true,
      EventRecorder(&mut events),
    )
    .unwrap();

  assert_eq!(
    events,
    vec![
      Event::Item(10, Fate::Lost),
      Event::Item(11, Fate::Lost),
      Event::Packet(Settled {
        space: Space::Data,
        number: 0,
        at: Time::from_nanos(10 * MS),
        size: 1_200,
        path_probe: false,
        fate: Fate::Lost,
      }),
      Event::Item(23, Fate::Acked),
      Event::Packet(Settled {
        space: Space::Data,
        number: 3,
        at: Time::from_nanos(13 * MS),
        size: 1_200,
        path_probe: false,
        fate: Fate::Acked,
      }),
    ]
  );

  // Loss timer expiry in `handle_deadline` also delivers items before Settled.
  let view = base_view(true, true);
  let due = rec.deadline(&view).expect("loss timer for pn 1 and 2");
  events.clear();
  let _ = rec.handle_deadline(due, &view, EventRecorder(&mut events));
  let idx_item_21 = events
    .iter()
    .position(|e| *e == Event::Item(21, Fate::Lost))
    .expect("item 21 lost");
  let idx_pkt_1 = events
    .iter()
    .position(|e| {
      *e == Event::Packet(Settled {
        space: Space::Data,
        number: 1,
        at: Time::from_nanos(11 * MS),
        size: 1_200,
        path_probe: false,
        fate: Fate::Lost,
      })
    })
    .expect("packet 1 settled");
  assert!(
    idx_item_21 < idx_pkt_1,
    "items must be settled before their packet on loss timer expiry"
  );

  // `probe` eviction delivers `Settled` for `path_probe == true` only.
  let mut rec_probe = new_rec(true, limits);
  let mut probe_info = pkt(1_200, true);
  probe_info.path_probe = true;
  assert!(rec_probe.item(Space::Data, 70));
  let _ = rec_probe.sent(Time::from_nanos(MS), Space::Data, probe_info);
  assert!(rec_probe.item(Space::Data, 71));
  let _ = rec_probe.sent(Time::from_nanos(2 * MS), Space::Data, pkt(1_200, true));
  for k in 2..32u64 {
    let _ = rec_probe.sent(
      Time::from_nanos((k + 1) * MS),
      Space::Data,
      pkt(1_200, true),
    );
  }
  events.clear();
  assert!(rec_probe.probe(Space::Data, true, EventRecorder(&mut events)));
  assert_eq!(
    events,
    vec![
      Event::Item(70, Fate::Lost),
      Event::Packet(Settled {
        space: Space::Data,
        number: 0,
        at: Time::from_nanos(MS),
        size: 1_200,
        path_probe: true,
        fate: Fate::Lost,
      }),
    ]
  );
  // Refill to cap and evict pn 1 (non-probe): item settles, packet is NOT reported.
  let _ = rec_probe.sent(Time::from_nanos(40 * MS), Space::Data, pkt(1_200, true));
  events.clear();
  assert!(rec_probe.probe(Space::Data, true, EventRecorder(&mut events)));
  assert_eq!(events, vec![Event::Item(71, Fate::Lost)]);

  // `give_way` eviction also reports `path_probe == true` only.
  let mut rec_gw = new_rec(true, limits);
  assert!(rec_gw.item(Space::Data, 80));
  let _ = rec_gw.sent(Time::from_nanos(MS), Space::Data, probe_info);
  for k in 1..32u64 {
    let _ = rec_gw.sent(
      Time::from_nanos((k + 1) * MS),
      Space::Data,
      pkt(1_200, true),
    );
  }
  let _ = rec_gw.new_path();
  events.clear();
  assert!(rec_gw.give_way(Space::Data, EventRecorder(&mut events)));
  assert_eq!(
    events,
    vec![
      Event::Item(80, Fate::Lost),
      Event::Packet(Settled {
        space: Space::Data,
        number: 0,
        at: Time::from_nanos(MS),
        size: 1_200,
        path_probe: true,
        fate: Fate::Lost,
      }),
    ]
  );

  // `cancel_pending`, `discard`, and `retry` settle items only, never packets.
  let mut rec_life = new_rec(true, limits);
  assert!(rec_life.item(Space::Initial, 91));
  events.clear();
  rec_life.cancel_pending(Space::Initial, EventRecorder(&mut events));
  assert_eq!(events, vec![Event::Item(91, Fate::Lost)]);

  assert!(rec_life.item(Space::Initial, 92));
  let _ = rec_life.sent(Time::from_nanos(MS), Space::Initial, probe_info);
  events.clear();
  rec_life.discard(Space::Initial, EventRecorder(&mut events));
  assert_eq!(events, vec![Event::Item(92, Fate::Acked)]);

  assert!(rec_life.item(Space::Data, 93));
  let _ = rec_life.sent(Time::from_nanos(2 * MS), Space::Data, probe_info);
  events.clear();
  rec_life.retry(EventRecorder(&mut events));
  assert_eq!(events, vec![Event::Item(93, Fate::Lost)]);
}

// ---- probe_timeout & PathState ----

#[test]
fn probe_timeout_before_and_after_sample_and_path_state() {
  assert!(size_of::<PathState>() <= 320);

  let mut rec = new_rec(true, Limits::new());
  assert_eq!(rec.probe_timeout(), Duration::from_millis(1_024));

  // PTO backoff does not inflate `probe_timeout()`.
  let _ = rec.sent(Time::from_nanos(0), Space::Data, pkt(1_200, true));
  let view = base_view(true, true);
  let due1 = rec.deadline(&view).unwrap();
  let _ = rec.handle_deadline(due1, &view, |_, _| {});
  let due2 = rec.deadline(&view).unwrap();
  let _ = rec.handle_deadline(due2, &view, |_, _| {});
  assert_eq!(rec.pto_count(), 2);
  assert_eq!(rec.probe_timeout(), Duration::from_millis(1_024));

  // After a 20 ms RTT sample: smoothed=20 ms, var=10 ms, 4*var=40 ms,
  // peer_max_ack_delay=25 ms => 85 ms.
  let ack = encode_ack_buf(&[(0, 0)], None);
  rec
    .handle_ack(
      Time::from_nanos(20 * MS),
      Space::Data,
      &decode_ack_buf(&ack),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.probe_timeout(), Duration::from_millis(85));

  // With tiny variance (4*var < 1 ms), the 1 ms granularity floor applies.
  rec.set_peer_max_ack_delay(Duration::from_millis(10));
  for k in 1..40u64 {
    let t = Time::from_nanos((100 + k * 5) * MS);
    let pn = rec.sent(t, Space::Data, pkt(1_200, true));
    let b = encode_ack_buf(&[(pn, pn)], None);
    rec
      .handle_ack(
        t.saturating_add(Duration::from_micros(200)),
        Space::Data,
        &decode_ack_buf(&b),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
  }
  let expected = rec
    .rtt()
    .saturating_add(
      rec
        .rtt_var()
        .saturating_mul(4)
        .max(Duration::from_millis(1)),
    )
    .saturating_add(Duration::from_millis(10));
  assert_eq!(rec.probe_timeout(), expected);

  // `PathState` is Copy and preserves `probe_timeout()`.
  let saved = rec.new_path();
  let saved_copy = saved;
  assert_eq!(saved.probe_timeout(), expected);
  assert_eq!(saved_copy.probe_timeout(), expected);
  assert_eq!(
    rec.probe_timeout(),
    INITIAL_RTT
      .saturating_add(Duration::from_millis(666))
      .saturating_add(Duration::from_millis(10))
  );
  // Restore default delay expectation check on a fresh Recovery.
  let fresh = new_rec(false, Limits::new());
  assert_eq!(
    fresh.probe_timeout(),
    Duration::from_millis(999).saturating_add(DEFAULT_PEER_MAX_ACK_DELAY)
  );
}

// ---- rest ----

#[test]
fn rest_releases_empty_data_rings_and_keeps_live_ones() {
  let limits = Limits::new()
    .with_max_packets_in_flight(64)
    .with_max_items(128);
  let mut rec = Recovery::<u32>::new(true, limits);

  assert!(rec.item(Space::Data, 1));
  let pn = rec.sent(Time::from_nanos(MS), Space::Data, pkt(1_200, true));
  let (pc, ic) = rec.ring_capacities(Space::Data);
  assert!(pc > 0 && ic > 0);

  // Non-empty ring is kept by `rest()`.
  rec.rest();
  assert_eq!(rec.ring_capacities(Space::Data), (pc, ic));

  // Acknowledge the packet so both rings are empty -> `rest()` releases both.
  let ack = encode_ack_buf(&[(pn, pn)], None);
  rec
    .handle_ack(
      Time::from_nanos(20 * MS),
      Space::Data,
      &decode_ack_buf(&ack),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  rec.rest();
  assert_eq!(rec.ring_capacities(Space::Data), (0, 0));

  // Pending item alone prevents release.
  assert!(rec.item(Space::Data, 2));
  let (pc2, ic2) = rec.ring_capacities(Space::Data);
  assert!(pc2 > 0 && ic2 > 0);
  rec.rest();
  assert_eq!(rec.ring_capacities(Space::Data), (pc2, ic2));
  rec.cancel_pending(Space::Data, |_, _| {});
  rec.rest();
  assert_eq!(rec.ring_capacities(Space::Data), (0, 0));
}

// ---- new_path & restore_path ----

#[test]
fn new_path_and_restore_path_preserve_state_and_retire_in_flight() {
  let mut rec = new_rec(true, Limits::new());
  let mut ecn_pkt = pkt(1_200, true);
  ecn_pkt.ecn = true;

  // Build path A state: 40 ms RTT, grown window, ECN disabled after failure.
  for k in 0..4u64 {
    let t = Time::from_nanos(k * 50 * MS);
    let pn = rec.sent(t, Space::Data, ecn_pkt);
    let ack = encode_ack_buf(&[(pn, pn)], None);
    rec
      .handle_ack(
        t.saturating_add(Duration::from_millis(40)),
        Space::Data,
        &decode_ack_buf(&ack),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
  }
  assert!(!rec.ecn_capable());
  let rtt_a = rec.rtt();
  let min_a = rec.min_rtt();
  let pto_a = rec.probe_timeout();
  let win_a = rec.window();
  assert_eq!(rtt_a, Duration::from_millis(40));

  // Move to path B; save path A.
  let saved_a = rec.new_path();
  assert_eq!(rec.in_flight(), 0);
  assert!(rec.ecn_capable());
  assert_eq!(rec.min_rtt(), None);

  // Put packets in flight and grow pto_count on path B, then raise datagram size.
  assert!(rec.item(Space::Data, 100));
  let pn_b = rec.sent(Time::from_nanos(300 * MS), Space::Data, pkt(1_200, true));
  assert_eq!(rec.in_flight(), 1_200);
  let view = base_view(true, true);
  let due = rec.deadline(&view).unwrap();
  let _ = rec.handle_deadline(due, &view, |_, _| {});
  assert_eq!(rec.pto_count(), 1);
  rec.set_datagram(1_452);

  // Restore path A: old path B packets no longer count in flight, pto_count is 0,
  // saved RTT/ECN/window are restored, and current datagram size stays 1,452.
  rec.restore_path(Time::from_nanos(2_000 * MS), saved_a);
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(rec.pto_count(), 0);
  assert_eq!(rec.rtt(), rtt_a);
  assert_eq!(rec.min_rtt(), min_a);
  assert_eq!(rec.probe_timeout(), pto_a);
  assert!(!rec.ecn_capable());
  assert!(rec.window() >= win_a.min(2 * 1_452));
  #[cfg(feature = "simulation")]
  rec.check().unwrap();

  // ACKing path B's packet settles its item without touching restored path A's
  // RTT, window, or in_flight.
  let win_before = rec.window();
  let mut settled = Vec::new();
  let ack_b = encode_ack_buf(&[(pn_b, pn_b)], None);
  rec
    .handle_ack(
      Time::from_nanos(2_500 * MS),
      Space::Data,
      &decode_ack_buf(&ack_b),
      Duration::ZERO,
      true,
      |it, fate| settled.push((it, fate)),
    )
    .unwrap();
  assert_eq!(settled, vec![(100, Fate::Acked)]);
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(rec.rtt(), rtt_a);
  assert_eq!(rec.window(), win_before);
  #[cfg(feature = "simulation")]
  rec.check().unwrap();
}

// ---- give_way ----

#[test]
fn give_way_unblocks_full_32_and_64_rings_immediately_and_protects_current_path() {
  for cap in [32usize, 64] {
    let limits = Limits::new()
      .with_max_packets_in_flight(cap)
      .with_max_items(cap * 2);
    let mut rec = new_rec(true, limits);

    // Establish 30 ms RTT on the old path.
    let p0 = rec.sent(Time::from_nanos(0), Space::Data, pkt(1_200, true));
    let ack0 = encode_ack_buf(&[(p0, p0)], None);
    rec
      .handle_ack(
        Time::from_nanos(30 * MS),
        Space::Data,
        &decode_ack_buf(&ack0),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
    assert_eq!(rec.rtt(), Duration::from_millis(30));

    // Fill all `cap` packet slots on the old path (old path now goes dead).
    let move_at = Time::from_nanos(50 * MS);
    for k in 0..cap {
      assert!(rec.item(Space::Data, k as u32));
      let _ = rec.sent(move_at, Space::Data, pkt(1_200, true));
    }
    assert_eq!(rec.ring_packets_len(Space::Data), cap);

    // Migrate to a new path at `move_at`: ring is full of dead old-path records.
    let _saved = rec.new_path();
    assert_eq!(rec.room(move_at, Space::Data, true), Room::Full);

    // `give_way` immediately frees room for the first packet on the new path on
    // the very first call (zero wait instead of 990..1,023 ms).
    let mut lost_items = Vec::new();
    assert!(rec.give_way(Space::Data, |it, fate| {
      assert_eq!(fate, Fate::Lost);
      lost_items.push(it);
    }));
    assert!(!lost_items.is_empty());
    assert!(
      matches!(rec.room(move_at, Space::Data, true), Room::Octets(_)),
      "cap={cap}: first data on new path must have room immediately after give_way"
    );
    assert!(rec.item(Space::Data, 9_999));
    let _ = rec.sent(move_at, Space::Data, pkt(1_200, true));
    #[cfg(feature = "simulation")]
    rec.check().unwrap();
  }

  // `give_way` must NEVER evict a record belonging to the current path.
  let limits = Limits::new()
    .with_max_packets_in_flight(32)
    .with_max_items(64);
  let mut rec = new_rec(true, limits);
  for k in 0..32u32 {
    assert!(rec.item(Space::Data, k));
    let _ = rec.sent(
      Time::from_nanos(u64::from(k) * MS),
      Space::Data,
      pkt(1_200, true),
    );
  }
  assert_eq!(
    rec.room(Time::from_nanos(40 * MS), Space::Data, true),
    Room::Full
  );
  let mut evicted = Vec::new();
  assert!(!rec.give_way(Space::Data, |it, fate| evicted.push((it, fate))));
  assert!(evicted.is_empty());
  assert_eq!(rec.ring_packets_len(Space::Data), 32);
  assert_eq!(rec.in_flight(), 32 * 1_200);
}

// ---- handle_ack with older now (kept packet) ----

#[test]
fn handle_ack_with_older_now_samples_with_ack_now_and_uses_largest_time_for_rest() {
  let mut rec = new_rec(true, Limits::new());
  let p0 = rec.sent(Time::from_nanos(100 * MS), Space::Data, pkt(1_200, true));
  let p1 = rec.sent(Time::from_nanos(110 * MS), Space::Data, pkt(1_200, true));
  // Later packet advances `last_now` to 500 ms before the kept ACK arrives.
  let _p2 = rec.sent(Time::from_nanos(500 * MS), Space::Data, pkt(1_200, true));

  // Kept ACK arrived at 140 ms acknowledging only p1 (p0 skipped -> time loss).
  // RTT sample must be 140 - 110 = 30 ms (not 500 - 110 = 390 ms), while loss
  // detection must use `eff_now = 500 ms` (400 ms > 9/8 * 30 ms => p0 is lost).
  let mut lost = Vec::new();
  let ack = encode_ack_buf(&[(p1, p1)], None);
  rec
    .handle_ack(
      Time::from_nanos(140 * MS),
      Space::Data,
      &decode_ack_buf(&ack),
      Duration::ZERO,
      true,
      EventRecorder(&mut lost),
    )
    .unwrap();
  assert_eq!(rec.rtt(), Duration::from_millis(30));
  assert_eq!(rec.min_rtt(), Some(Duration::from_millis(30)));
  assert!(
    lost.iter().any(|e| matches!(
      e,
      Event::Packet(Settled {
        number,
        fate: Fate::Lost,
        ..
      }) if *number == p0
    )),
    "time-threshold loss must use eff_now (500 ms), not kept ACK's now (140 ms)"
  );

  // If `now <= sent_at`, no RTT sample is taken.
  let mut rec2 = new_rec(true, Limits::new());
  let q0 = rec2.sent(Time::from_nanos(200 * MS), Space::Data, pkt(1_200, true));
  let ack_eq = encode_ack_buf(&[(q0, q0)], None);
  rec2
    .handle_ack(
      Time::from_nanos(200 * MS),
      Space::Data,
      &decode_ack_buf(&ack_eq),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec2.min_rtt(), None);
  assert_eq!(rec2.rtt(), INITIAL_RTT);

  let q1 = rec2.sent(Time::from_nanos(300 * MS), Space::Data, pkt(1_200, true));
  let ack_earlier = encode_ack_buf(&[(q1, q1)], None);
  rec2
    .handle_ack(
      Time::from_nanos(250 * MS),
      Space::Data,
      &decode_ack_buf(&ack_earlier),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec2.min_rtt(), None);
  assert_eq!(rec2.rtt(), INITIAL_RTT);
}

// ---- ECN 3 PTOs after validation ----

#[test]
fn handle_deadline_ecn_three_ptos_after_validation_and_unmarked_ack_does_not_reset() {
  let mut rec = new_rec(true, Limits::new());
  let mut ecn_pkt = pkt(1_200, true);
  ecn_pkt.ecn = true;
  let view = base_view(true, true);

  // Validate ECN on this path.
  let p0 = rec.sent(Time::from_nanos(0), Space::Data, ecn_pkt);
  let ack0 = encode_ack_buf(&[(p0, p0)], Some(EcnCounts::new(1, 0, 0).unwrap()));
  rec
    .handle_ack(
      Time::from_nanos(20 * MS),
      Space::Data,
      &decode_ack_buf(&ack0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert!(rec.ecn_capable());

  // Path begins blackholing marked packets.
  let _p1 = rec.sent(Time::from_nanos(30 * MS), Space::Data, ecn_pkt);
  let due1 = rec.deadline(&view).unwrap();
  let _ = rec.handle_deadline(due1, &view, |_, _| {});
  assert!(rec.ecn_capable());

  // Unmarked PTO probe gets acknowledged: must NOT reset consecutive ECN PTO count.
  let p2_unmarked = rec.sent(due1, Space::Data, pkt(1_200, true));
  let ack_unmarked = encode_ack_buf(
    &[(p2_unmarked, p2_unmarked)],
    Some(EcnCounts::new(1, 0, 0).unwrap()),
  );
  rec
    .handle_ack(
      due1.saturating_add(Duration::from_millis(20)),
      Space::Data,
      &decode_ack_buf(&ack_unmarked),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert!(rec.ecn_capable());

  // Send another marked packet (dropped), fire PTO #2 (still capable), then PTO #3 -> disabled!
  let _p3 = rec.sent(
    due1.saturating_add(Duration::from_millis(25)),
    Space::Data,
    ecn_pkt,
  );
  let due2 = rec.deadline(&view).unwrap();
  let _ = rec.handle_deadline(due2, &view, |_, _| {});
  assert!(rec.ecn_capable());
  let due3 = rec.deadline(&view).unwrap();
  let _ = rec.handle_deadline(due3, &view, |_, _| {});
  assert!(
    !rec.ecn_capable(),
    "3 consecutive PTOs without an acked marked packet must disable ECN even after validation"
  );

  // Transfer continues cleanly with unmarked packets.
  let p4 = rec.sent(due3, Space::Data, pkt(1_200, true));
  let ack4 = encode_ack_buf(&[(p4, p4)], Some(EcnCounts::new(1, 0, 0).unwrap()));
  rec
    .handle_ack(
      due3.saturating_add(Duration::from_millis(20)),
      Space::Data,
      &decode_ack_buf(&ack4),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert!(!rec.ecn_capable());
  assert_eq!(rec.largest_acked(Space::Data), Some(p4));

  // Control: acknowledging a newly acked marked packet resets the ECN PTO counter.
  let mut rec2 = new_rec(true, Limits::new());
  let q0 = rec2.sent(Time::from_nanos(0), Space::Data, ecn_pkt);
  let qa0 = encode_ack_buf(&[(q0, q0)], Some(EcnCounts::new(1, 0, 0).unwrap()));
  rec2
    .handle_ack(
      Time::from_nanos(20 * MS),
      Space::Data,
      &decode_ack_buf(&qa0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  let q1 = rec2.sent(Time::from_nanos(30 * MS), Space::Data, ecn_pkt);
  for _ in 0..2 {
    let d = rec2.deadline(&view).unwrap();
    let _ = rec2.handle_deadline(d, &view, |_, _| {});
  }
  assert!(rec2.ecn_capable());
  // Marked packet q1 finally arrives and is acknowledged -> resets ecn_pto_count to 0.
  let qa1 = encode_ack_buf(&[(q1, q1)], Some(EcnCounts::new(2, 0, 0).unwrap()));
  rec2
    .handle_ack(
      Time::from_nanos(500 * MS),
      Space::Data,
      &decode_ack_buf(&qa1),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  let _q2 = rec2.sent(Time::from_nanos(510 * MS), Space::Data, ecn_pkt);
  for _ in 0..2 {
    let d = rec2.deadline(&view).unwrap();
    let _ = rec2.handle_deadline(d, &view, |_, _| {});
  }
  assert!(
    rec2.ecn_capable(),
    "marked ACK must reset ECN PTO counter so 2 subsequent PTOs stay capable"
  );
  let d3 = rec2.deadline(&view).unwrap();
  let _ = rec2.handle_deadline(d3, &view, |_, _| {});
  assert!(!rec2.ecn_capable());
}

// ---- Pacer::cap ----

#[test]
fn pacer_cap_exact_values_and_token_clamping_and_backwards_time() {
  assert_eq!(
    Pacer::cap(1_250_000, Some(Duration::from_millis(10)), 1_450),
    250_000
  );
  assert_eq!(
    Pacer::cap(14_500, Some(Duration::from_millis(100)), 1_450),
    1_450
  );
  assert_eq!(Pacer::cap(999_999, None, 1_450), 14_500);
  assert_eq!(Pacer::cap(0, None, 1_450), 14_500);

  // Lower bound (1 datagram) and upper bound (256 datagrams) and zero RTT.
  assert_eq!(
    Pacer::cap(2_900, Some(Duration::from_secs(10)), 1_450),
    1_450
  );
  assert_eq!(
    Pacer::cap(100_000_000, Some(Duration::from_millis(1)), 1_450),
    256 * 1_450
  );
  assert_eq!(Pacer::cap(14_500, Some(Duration::ZERO), 1_450), 256 * 1_450);

  // Exhaustive equivalence check against the direct `u128` formula across edge
  // values (zero, saturation, 584-year fallback, and every regime boundary).
  let ref_cap = |window: u64, srtt: Duration, datagram: u64| -> u64 {
    let ten_d = datagram.saturating_mul(10);
    let max_cap = datagram.saturating_mul(256);
    let srtt_ns = srtt.as_nanos();
    if srtt_ns == 0 {
      return max_cap;
    }
    let w = u128::from(window);
    let t_short = u64::try_from(w.saturating_mul(2_000_000) / srtt_ns).unwrap_or(max_cap);
    let t_long = u64::try_from(w.saturating_mul(10_000_000) / srtt_ns).unwrap_or(max_cap);
    t_short.max(ten_d.min(t_long)).clamp(datagram, max_cap)
  };
  let windows = [
    0u64,
    1,
    1_200,
    12_000,
    14_500,
    60_000,
    120_000,
    300_000,
    1_250_000,
    10_000_000,
    u64::MAX / 10_000_000,
    u64::MAX / 2_000_000,
    u64::MAX,
  ];
  let rtts = [
    Duration::ZERO,
    Duration::from_nanos(1),
    Duration::from_micros(500),
    Duration::from_millis(2),
    Duration::from_millis(10),
    Duration::from_millis(50),
    Duration::from_millis(100),
    Duration::from_secs(10),
    Duration::from_nanos(u64::MAX),
    Duration::from_secs(u64::MAX / 2),
    Duration::MAX,
  ];
  let datagrams = [
    0u64,
    1,
    1_200,
    1_450,
    9_000,
    u64::MAX / 256,
    u64::MAX / 10,
    u64::MAX,
  ];
  for &w in &windows {
    for &r in &rtts {
      for &d in &datagrams {
        assert_eq!(
          Pacer::cap(w, Some(r), d),
          ref_cap(w, r, d),
          "mismatch for w={w}, r={r:?}, d={d}"
        );
      }
    }
  }

  // Stored tokens clamp down when window or MTU shrinks.
  let mut pacer = Pacer::new(1_450);
  let t0 = Time::from_nanos(100 * MS);
  let big = pacer
    .check(t0, 1_250_000, Some(Duration::from_millis(10)), 1_450)
    .unwrap();
  assert_eq!(big, 250_000);
  let shrunk = pacer
    .check(
      t0.saturating_add(Duration::from_millis(1)),
      14_500,
      Some(Duration::from_millis(100)),
      1_450,
    )
    .unwrap();
  assert_eq!(shrunk, 1_450);
  assert_eq!(pacer.tokens(), 1_450);

  // Backwards timestamp saturates elapsed time to zero and never panics.
  pacer.on_sent(
    t0.saturating_add(Duration::from_millis(1)),
    1_450,
    14_500,
    Some(Duration::from_millis(100)),
    1_450,
  );
  assert_eq!(pacer.tokens(), 0);
  let back = pacer.check(
    Time::from_nanos(MS),
    14_500,
    Some(Duration::from_millis(100)),
    1_450,
  );
  assert!(back.is_err());
  assert_eq!(pacer.tokens(), 0);
}

// ---- Coarse driver wakeups & paced round utilization ----

#[derive(Eq, PartialEq, Ord, PartialOrd)]
enum CoarseEv {
  Data(u64),
  Ack(Vec<u8>),
  Pace(u64),
  Timer(u64),
}

type CoarseQueue = BinaryHeap<Reverse<(u64, u64, CoarseEv)>>;

struct CoarseSim {
  rec: Recovery<u32>,
  rx: Received,
  view: View,
  q: CoarseQueue,
  seq: u64,
  owd_ns: u64,
  tx_ns: u64,
  buf_pkts: u64,
  tick_ns: u64,
  free_ns: u64,
  pending_loss: Option<u64>,
  delivered: u64,
  pace_at: Option<u64>,
  timer_at: Option<u64>,
}

impl CoarseSim {
  fn quantize(&self, t: u64) -> u64 {
    if self.tick_ns == 0 {
      t
    } else {
      t.div_ceil(self.tick_ns) * self.tick_ns
    }
  }

  fn push(&mut self, at: u64, ev: CoarseEv) {
    self.seq += 1;
    self.q.push(Reverse((at, self.seq, ev)));
  }

  fn wire(&mut self, now_ns: u64, pn: u64) {
    let start = now_ns.max(self.free_ns);
    if start.saturating_sub(now_ns) > self.buf_pkts * self.tx_ns {
      return;
    }
    self.free_ns = start + self.tx_ns;
    if let Some(at) = self.pending_loss
      && now_ns >= at
    {
      self.pending_loss = None;
      return;
    }
    self.push(start + self.tx_ns + self.owd_ns, CoarseEv::Data(pn));
  }

  fn send_burst(&mut self, now_ns: u64) {
    let now = Time::from_nanos(now_ns);
    loop {
      match self.rec.room(now, Space::Data, true) {
        Room::Octets(_) => {
          let _ = self.rec.item(Space::Data, 0);
          let pn = self
            .rec
            .sent(now, Space::Data, pkt(INITIAL_DATAGRAM as u16, true));
          self.wire(now_ns, pn);
        }
        Room::Pace(until) => {
          let w = self.quantize(until.as_nanos());
          if self.pace_at.is_none_or(|p| p <= now_ns || w < p) {
            self.pace_at = Some(w);
            self.push(w, CoarseEv::Pace(w));
          }
          break;
        }
        Room::Window | Room::Full => break,
      }
    }
    let dl = self
      .rec
      .deadline(&self.view)
      .map(|t| self.quantize(t.as_nanos()));
    if dl != self.timer_at {
      self.timer_at = dl;
      if let Some(t) = dl {
        self.push(t.max(now_ns), CoarseEv::Timer(t));
      }
    }
  }
}

fn run_coarse_line(
  alg: CongestionAlgorithm,
  rate_bps: u64,
  rtt_ms: u64,
  buf_pkts: u64,
  tick_ns: u64,
  loss_at_ns: Option<u64>,
  until_ns: u64,
) -> (u64, u64) {
  let limits = Limits::new()
    .with_congestion(alg)
    .with_max_packets_in_flight(8_192)
    .with_max_items(16_384);
  let mut sim = CoarseSim {
    rec: Recovery::<u32>::new(false, limits),
    rx: Received::new(Space::Data),
    view: View {
      client: false,
      confirmed: true,
      keys: [false, false, true],
      waiting: [None, None],
      heard: Time::from_nanos(0),
      may_send: true,
    },
    q: BinaryHeap::new(),
    seq: 0,
    owd_ns: rtt_ms * MS / 2,
    tx_ns: INITIAL_DATAGRAM * 8 * NS / rate_bps,
    buf_pkts,
    tick_ns,
    free_ns: 0,
    pending_loss: loss_at_ns,
    delivered: 0,
    pace_at: None,
    timer_at: None,
  };

  sim.send_burst(0);

  let mut ack_buf = [0u8; 256];
  while let Some(Reverse((t, _, ev))) = sim.q.pop() {
    if t > until_ns {
      break;
    }
    let now = Time::from_nanos(t);
    match ev {
      CoarseEv::Data(pn) => {
        if sim.rx.insert(now, pn, true, EcnCodepoint::NotEct) {
          sim.delivered += 1;
          if sim.rx.should_ack(now)
            && let Some((len, _)) = sim.rx.write(now, 256, 0, &mut ack_buf)
          {
            sim.push(t + sim.owd_ns, CoarseEv::Ack(ack_buf[..len].to_vec()));
          }
        }
      }
      CoarseEv::Ack(bytes) => {
        let mut batch = vec![bytes];
        while let Some(Reverse((nt, _, CoarseEv::Ack(_)))) = sim.q.peek() {
          if *nt != t {
            break;
          }
          if let Some(Reverse((_, _, CoarseEv::Ack(more)))) = sim.q.pop() {
            batch.push(more);
          }
        }
        for raw in batch {
          let (_, Frame::Ack(ack)) = decode_frame(&raw).expect("ack") else {
            panic!("expected ACK");
          };
          let delay = Duration::from_micros(ack.ack_delay().saturating_mul(8));
          sim
            .rec
            .handle_ack(now, Space::Data, &ack, delay, true, |_, _| {})
            .unwrap();
        }
        sim.send_burst(t);
      }
      CoarseEv::Pace(tag) => {
        if sim.pace_at == Some(tag) {
          sim.pace_at = None;
          sim.send_burst(t);
        }
      }
      CoarseEv::Timer(tag) => {
        if sim.timer_at == Some(tag) {
          sim.timer_at = None;
          let owed = sim.rec.handle_deadline(now, &sim.view, |_, _| {});
          for _ in 0..owed.get(Space::Data) {
            if sim.rec.probe(Space::Data, true, |_, _| {}) {
              let _ = sim.rec.item(Space::Data, 0);
              let pn = sim
                .rec
                .sent(now, Space::Data, pkt(INITIAL_DATAGRAM as u16, true));
              sim.wire(t, pn);
            }
          }
          sim.send_burst(t);
        }
      }
    }
  }
  (sim.delivered, sim.rec.window())
}

#[test]
fn coarse_driver_wakeups_deliver_95_percent_and_idle_stays_bounded() {
  if cfg!(miri) {
    let (d0, _) = run_coarse_line(
      CongestionAlgorithm::Cubic,
      2_000_000,
      50,
      20,
      0,
      None,
      200 * MS,
    );
    let (d10, _) = run_coarse_line(
      CongestionAlgorithm::Cubic,
      2_000_000,
      50,
      20,
      10 * MS,
      None,
      200 * MS,
    );
    assert!(d0 > 0 && d10 > 0);
  } else {
    let (ss_rate, ss_rtt, ss_dur) = (80_000_000u64, 50u64, 4 * NS);
    let (loss_rate, loss_rtt, loss_at, loss_dur) = (60_000_000u64, 60u64, 500 * MS, 8 * NS);

    for alg in [CongestionAlgorithm::Cubic, CongestionAlgorithm::NewReno] {
      // Slow start (no loss).
      let ss_bdp = (ss_rate * ss_rtt / 8_000 / INITIAL_DATAGRAM).max(20);
      let (d0, _) = run_coarse_line(alg, ss_rate, ss_rtt, ss_bdp, 0, None, ss_dur);
      let (d10, _) = run_coarse_line(alg, ss_rate, ss_rtt, ss_bdp, 10 * MS, None, ss_dur);
      let (d15, _) = run_coarse_line(alg, ss_rate, ss_rtt, ss_bdp, 15_625_000, None, ss_dur);
      assert!(d0 > 0);
      assert!(
        d10 * 100 >= d0 * 95,
        "{alg:?} slow-start 10ms tick delivered {d10}/{d0} (< 95%)"
      );
      assert!(
        d15 * 100 >= d0 * 95,
        "{alg:?} slow-start 15.625ms tick delivered {d15}/{d0} (< 95%)"
      );

      // After a loss (congestion avoidance).
      let loss_bdp = (loss_rate * loss_rtt / 8_000 / INITIAL_DATAGRAM).max(20);
      let (l0, _) = run_coarse_line(
        alg,
        loss_rate,
        loss_rtt,
        loss_bdp,
        0,
        Some(loss_at),
        loss_dur,
      );
      let (l10, _) = run_coarse_line(
        alg,
        loss_rate,
        loss_rtt,
        loss_bdp,
        10 * MS,
        Some(loss_at),
        loss_dur,
      );
      let (l15, _) = run_coarse_line(
        alg,
        loss_rate,
        loss_rtt,
        loss_bdp,
        15_625_000,
        Some(loss_at),
        loss_dur,
      );
      assert!(l0 > 0);
      assert!(
        l10 * 100 >= l0 * 95,
        "{alg:?} post-loss 10ms tick delivered {l10}/{l0} (< 95%)"
      );
      assert!(
        l15 * 100 >= l0 * 95,
        "{alg:?} post-loss 15.625ms tick delivered {l15}/{l0} (< 95%)"
      );
    }
  }

  // Application-limited sender that hits Pace inside each small burst and then
  // calls `idle()` keeps its window bounded (`dry` suppresses `paced`).
  for alg in [CongestionAlgorithm::Cubic, CongestionAlgorithm::NewReno] {
    let limits = Limits::new().with_congestion(alg);
    let mut rec = new_rec(true, limits);
    let mut now_ns = 0u64;
    // Grow window once to 20 datagrams so burst of 4 is strictly under half window.
    let mut lo = 0u64;
    let mut hi = 0u64;
    for k in 0..10u64 {
      let pn = rec.sent(Time::from_nanos(now_ns), Space::Data, pkt(1_200, true));
      if k == 0 {
        lo = pn;
      }
      hi = pn;
    }
    now_ns += 100 * MS;
    let ack0 = encode_ack_buf(&[(lo, hi)], None);
    rec
      .handle_ack(
        Time::from_nanos(now_ns),
        Space::Data,
        &decode_ack_buf(&ack0),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
    let w_start = rec.window();
    assert_eq!(w_start, 20 * INITIAL_DATAGRAM);

    // Each round: send 4 packets (hits Room::Pace after bucket of 2 datagrams),
    // then application has nothing left to send -> calls `idle()`.
    for _ in 0..10 {
      now_ns += 120 * MS;
      let mut first = 0u64;
      let mut last = 0u64;
      let mut sent = 0u64;
      let mut t = now_ns;
      while sent < 4 {
        match rec.room(Time::from_nanos(t), Space::Data, true) {
          Room::Octets(_) => {
            let pn = rec.sent(Time::from_nanos(t), Space::Data, pkt(1_200, true));
            if sent == 0 {
              first = pn;
            }
            last = pn;
            sent += 1;
          }
          Room::Pace(until) => {
            t = until.as_nanos();
          }
          Room::Window | Room::Full => break,
        }
      }
      rec.idle();
      let ack_t = t + 100 * MS;
      let ack = encode_ack_buf(&[(first, last)], None);
      rec
        .handle_ack(
          Time::from_nanos(ack_t),
          Space::Data,
          &decode_ack_buf(&ack),
          Duration::ZERO,
          true,
          |_, _| {},
        )
        .unwrap();
      now_ns = ack_t;
    }
    assert_eq!(
      rec.window(),
      w_start,
      "{alg:?} application-limited sender must keep its window bounded"
    );
  }
}

// ---- Path pacer reset, ECN validation, and congestion edge rules ----

#[test]
fn new_path_refreshes_pacer_burst_budget() {
  let mut rec = new_rec(true, Limits::new());
  // Establish 100 ms RTT so bucket shrinks to 1 datagram after initial 10-datagram flight.
  let p0 = rec.sent(Time::from_nanos(0), Space::Data, pkt(1_200, true));
  let ack = encode_ack_buf(&[(p0, p0)], None);
  rec
    .handle_ack(
      Time::from_nanos(100 * MS),
      Space::Data,
      &decode_ack_buf(&ack),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  // Drain pacer on old path until throttled.
  let t = Time::from_nanos(110 * MS);
  while matches!(rec.room(t, Space::Data, true), Room::Octets(_)) {
    let _ = rec.sent(t, Space::Data, pkt(1_200, true));
  }
  assert!(matches!(rec.room(t, Space::Data, true), Room::Pace(_)));

  // Resetting path state refreshes the pacer burst budget to full 10-datagram capacity.
  let _ = rec.new_path();
  assert_eq!(
    rec.room(t, Space::Data, true),
    Room::Octets(10 * INITIAL_DATAGRAM)
  );
}

#[test]
fn ecn_validation_unmarked_promotion_lost_ack_and_ect1_baseline() {
  let mut ecn_pkt = pkt(1_200, true);
  ecn_pkt.ecn = true;

  // ACK acknowledging only unmarked packets does not promote unvalidated ECN.
  let mut r10 = new_rec(true, Limits::new());
  let p0 = r10.sent(Time::from_nanos(0), Space::Data, pkt(1_200, true));
  let a0 = encode_ack_buf(&[(p0, p0)], Some(EcnCounts::new(0, 0, 0).unwrap()));
  r10
    .handle_ack(
      Time::from_nanos(20 * MS),
      Space::Data,
      &decode_ack_buf(&a0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert!(r10.ecn_capable());
  // If path is still unvalidated, sending a marked packet and receiving an ACK
  // without ECN counts fails ECN.
  let p1 = r10.sent(Time::from_nanos(30 * MS), Space::Data, ecn_pkt);
  let a1 = encode_ack_buf(&[(p1, p1)], None);
  r10
    .handle_ack(
      Time::from_nanos(50 * MS),
      Space::Data,
      &decode_ack_buf(&a1),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert!(!r10.ecn_capable());

  // Matching ECT(0) promotes an unvalidated path; a failed path stays failed.
  let mut r12 = new_rec(true, Limits::new());
  let q0 = r12.sent(Time::from_nanos(0), Space::Data, ecn_pkt);
  let qa0 = encode_ack_buf(&[(q0, q0)], Some(EcnCounts::new(1, 0, 0).unwrap()));
  r12
    .handle_ack(
      Time::from_nanos(20 * MS),
      Space::Data,
      &decode_ack_buf(&qa0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert!(r12.ecn_capable());
  // Fail ECN via missing counts, then verify a subsequent valid ECN ACK keeps it disabled.
  let q1 = r12.sent(Time::from_nanos(30 * MS), Space::Data, ecn_pkt);
  let qa1 = encode_ack_buf(&[(q1, q1)], None);
  r12
    .handle_ack(
      Time::from_nanos(50 * MS),
      Space::Data,
      &decode_ack_buf(&qa1),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert!(!r12.ecn_capable());
  let q2 = r12.sent(Time::from_nanos(60 * MS), Space::Data, ecn_pkt);
  let qa2 = encode_ack_buf(&[(q2, q2)], Some(EcnCounts::new(3, 0, 0).unwrap()));
  r12
    .handle_ack(
      Time::from_nanos(80 * MS),
      Space::Data,
      &decode_ack_buf(&qa2),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert!(!r12.ecn_capable());

  // A lost earlier ACK causes reported ECT(0) delta > newly acked marked
  // packets, yet <= total sent marked packets in space -> validates cleanly.
  let mut r15 = new_rec(true, Limits::new());
  for k in 0..5u64 {
    let _ = r15.sent(Time::from_nanos(k * MS), Space::Data, ecn_pkt);
  }
  // Peer received all 5 (ect0 = 5), earlier ACK for 0..=2 was lost, this ACK
  // names only 3..=4 (newly_acked_marked = 2, delta ect0 = 5 <= total marked = 5).
  let a15 = encode_ack_buf(&[(3, 4)], Some(EcnCounts::new(5, 0, 0).unwrap()));
  r15
    .handle_ack(
      Time::from_nanos(30 * MS),
      Space::Data,
      &decode_ack_buf(&a15),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert!(r15.ecn_capable());

  // After ECN reset via new_path with non-zero prior ECT(1) baseline,
  // validation checks ECT(1) incrementally above that baseline.
  let mut r16 = new_rec(true, Limits::new());
  let s0 = r16.sent(Time::from_nanos(0), Space::Data, ecn_pkt);
  // Prior path sees ect1 = 5 (fails ECN, establishing baseline ect1 = 5).
  let sa0 = encode_ack_buf(&[(s0, s0)], Some(EcnCounts::new(1, 5, 0).unwrap()));
  r16
    .handle_ack(
      Time::from_nanos(20 * MS),
      Space::Data,
      &decode_ack_buf(&sa0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert!(!r16.ecn_capable());
  let _ = r16.new_path();
  assert!(r16.ecn_capable());
  let s1 = r16.sent(Time::from_nanos(40 * MS), Space::Data, ecn_pkt);
  // Same ect1 = 5 baseline (delta 0) with ect0 = 2 succeeds!
  let sa1 = encode_ack_buf(&[(s1, s1)], Some(EcnCounts::new(2, 5, 0).unwrap()));
  r16
    .handle_ack(
      Time::from_nanos(60 * MS),
      Space::Data,
      &decode_ack_buf(&sa1),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert!(r16.ecn_capable());
  // Incrementing ect1 to 6 above baseline fails ECN.
  let s2 = r16.sent(Time::from_nanos(70 * MS), Space::Data, ecn_pkt);
  let sa2 = encode_ack_buf(&[(s2, s2)], Some(EcnCounts::new(3, 6, 0).unwrap()));
  r16
    .handle_ack(
      Time::from_nanos(90 * MS),
      Space::Data,
      &decode_ack_buf(&sa2),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert!(!r16.ecn_capable());
}

#[test]
fn disjoint_ack_window_boundary_and_cubic_long_idle() {
  // 1-RTT ACK with multiple disjoint ranges, ACK delay, and ECN counts.
  let mut r29 = new_rec(true, Limits::new());
  let mut ecn_pkt = pkt(1_200, true);
  ecn_pkt.ecn = true;
  for k in 0..8u64 {
    assert!(r29.item(Space::Data, k as u32));
    let _ = r29.sent(Time::from_nanos(k * MS), Space::Data, ecn_pkt);
  }
  // Establish min_rtt = 20 ms first on pn 0? No, test single multi-range ACK directly:
  // ACK covers [6..=7], [3..=4], [0..=0]; gaps are 1, 2, 5.
  // With largest=7: 1 and 2 are >= 3 below 7 -> Lost; 5 is < 3 below 7 -> still in flight!
  let mut settled = Vec::new();
  let ack29 = encode_ack_buf(
    &[(6, 7), (3, 4), (0, 0)],
    Some(EcnCounts::new(5, 0, 0).unwrap()),
  );
  r29
    .handle_ack(
      Time::from_nanos(47 * MS),
      Space::Data,
      &decode_ack_buf(&ack29),
      Duration::from_millis(5),
      true,
      |it, fate| settled.push((it, fate)),
    )
    .unwrap();
  assert!(settled.contains(&(0, Fate::Acked)));
  assert!(settled.contains(&(3, Fate::Acked)));
  assert!(settled.contains(&(4, Fate::Acked)));
  assert!(settled.contains(&(6, Fate::Acked)));
  assert!(settled.contains(&(7, Fate::Acked)));
  assert!(settled.contains(&(1, Fate::Lost)));
  assert!(settled.contains(&(2, Fate::Lost)));
  assert!(!settled.iter().any(|&(it, _)| it == 5));
  assert_eq!(r29.in_flight(), 1_200);
  assert!(r29.ecn_capable());
  assert_eq!(r29.rtt(), Duration::from_millis(40));

  // Congestion-limited iff remaining window < one datagram.
  let mut r32 = new_rec(true, Limits::new());
  let w = r32.window();
  assert_eq!(w, 10 * INITIAL_DATAGRAM);
  let t = Time::from_nanos(10 * MS);
  for _ in 0..9 {
    let _ = r32.sent(t, Space::Data, pkt(1_200, true));
  }
  // Remaining window == exactly 1 datagram (1,200) -> NOT window-limited.
  assert_eq!(
    r32.room(t, Space::Data, true),
    Room::Octets(INITIAL_DATAGRAM)
  );
  // One more byte in flight -> remaining window == 1,199 < 1,200 -> Window!
  let _ = r32.sent(t, Space::Data, pkt(1, true));
  assert_eq!(r32.room(t, Space::Data, true), Room::Window);

  // CUBIC congestion avoidance after days..a year saturates cleanly.
  let limits = Limits::new().with_congestion(CongestionAlgorithm::Cubic);
  let mut r35 = new_rec(true, limits);
  // Enter congestion avoidance via a loss.
  for k in 0..5u64 {
    let _ = r35.sent(Time::from_nanos(k * MS), Space::Data, pkt(1_200, true));
  }
  let a_loss = encode_ack_buf(&[(4, 4)], None);
  r35
    .handle_ack(
      Time::from_nanos(30 * MS),
      Space::Data,
      &decode_ack_buf(&a_loss),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  // Advance by 1 day, 30 days, and 365 days in congestion avoidance without panic.
  let mut t_ns = 100 * MS;
  for days in [1u64, 30, 365] {
    t_ns = t_ns.saturating_add(days * 86_400 * NS);
    let pn = r35.sent(Time::from_nanos(t_ns), Space::Data, pkt(1_200, true));
    let a = encode_ack_buf(&[(pn, pn)], None);
    r35
      .handle_ack(
        Time::from_nanos(t_ns + 20 * MS),
        Space::Data,
        &decode_ack_buf(&a),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
    assert!(r35.window() >= 2 * INITIAL_DATAGRAM);
    #[cfg(feature = "simulation")]
    r35.check().unwrap();
  }
}

#[test]
fn max_memory_item_budget_constant_is_16_octets() {
  assert_eq!(MAX_ITEM_BYTES, 16);
}

#[test]
fn ack_in_discarded_space_changes_nothing() {
  let mut rec = new_rec(true, Limits::new());
  let t0 = Time::from_nanos(10 * MS);
  let t1 = Time::from_nanos(20 * MS);

  // Send two packets in Initial and two in Handshake so `next == 2` and `handshake_acked == false`.
  for sp in [Space::Initial, Space::Handshake] {
    assert!(rec.item(sp, 1));
    assert_eq!(rec.sent(t0, sp, pkt(1_200, true)), 0);
    assert!(rec.item(sp, 2));
    assert_eq!(rec.sent(t1, sp, pkt(1_200, true)), 1);
  }

  // Expire PTO once so `pto_count > 0` (observable through `pto_count()` and deadline backoff).
  let view_before = View {
    client: true,
    confirmed: false,
    keys: [true, true, false],
    waiting: [None, None],
    heard: t1,
    may_send: true,
  };
  let due = rec.deadline(&view_before).expect("PTO deadline must exist");
  let owed = rec.handle_deadline(due, &view_before, |_, _| {});
  assert!(!owed.is_empty());
  assert!(rec.pto_count() > 0);

  // Discard both Initial and Handshake spaces.
  rec.discard(Space::Initial, |_, _| {});
  rec.discard(Space::Handshake, |_, _| {});
  assert_eq!(rec.largest_acked(Space::Initial), None);
  assert_eq!(rec.largest_acked(Space::Handshake), None);

  let pto_before = rec.pto_count();
  let rtt_before = rec.rtt();
  let min_rtt_before = rec.min_rtt();
  let latest_before = rec.latest_rtt();
  let view_after = View {
    client: true,
    confirmed: false,
    keys: [false, false, true],
    waiting: [None, None],
    heard: due,
    may_send: true,
  };
  // Put one Data packet in flight so deadline backoff stays observable too.
  let t_data = due.saturating_add(Duration::from_millis(5));
  let _ = rec.sent(t_data, Space::Data, pkt(1_200, true));
  let deadline_before = rec.deadline(&view_after);
  #[cfg(feature = "simulation")]
  let digest_before = rec.digest();

  let ack0 = encode_ack_buf(&[(0, 0)], None);
  let ack_time = t_data.saturating_add(Duration::from_millis(50));
  for sp in [Space::Initial, Space::Handshake] {
    rec
      .handle_ack(
        ack_time,
        sp,
        &decode_ack_buf(&ack0),
        Duration::ZERO,
        false,
        |item, fate| panic!("must not settle discarded space {sp:?}: {item:?} {fate:?}"),
      )
      .unwrap();
    assert_eq!(rec.largest_acked(sp), None);
  }

  assert_eq!(rec.pto_count(), pto_before);
  assert_eq!(rec.rtt(), rtt_before);
  assert_eq!(rec.min_rtt(), min_rtt_before);
  assert_eq!(rec.latest_rtt(), latest_before);
  assert_eq!(rec.deadline(&view_after), deadline_before);
  #[cfg(feature = "simulation")]
  assert_eq!(rec.digest(), digest_before);

  // Confirm `handshake_acked` remained `false`: acknowledging a Data packet while
  // unconfirmed must NOT reset `pto_count` on a client unless Handshake was acked.
  let ack_data = encode_ack_buf(&[(0, 0)], None);
  rec
    .handle_ack(
      ack_time.saturating_add(Duration::from_millis(10)),
      Space::Data,
      &decode_ack_buf(&ack_data),
      Duration::ZERO,
      false,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.pto_count(), pto_before);
}

#[test]
fn set_datagram_recomputes_initial_window_after_new_path_not_restore_path_or_traffic() {
  let mut rec = new_rec(true, Limits::new());
  rec.set_datagram(1_452);
  assert_eq!(rec.window(), 14_520);

  // Establish traffic and grow the congestion window on path A.
  let mut t = 10u64;
  for _ in 0..4 {
    let mut lo = 0;
    let mut hi = 0;
    for k in 0..8 {
      let pn = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_452, true));
      if k == 0 {
        lo = pn;
      }
      hi = pn;
      t += 1;
    }
    t += 20;
    let ack = encode_ack_buf(&[(lo, hi)], None);
    rec
      .handle_ack(
        Time::from_nanos(t * MS),
        Space::Data,
        &decode_ack_buf(&ack),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
    t += 5;
  }
  let earned_window = rec.window();
  assert!(
    earned_window > 14_520,
    "expected grown window > 14_520, got {earned_window}"
  );

  // Move to path B (still carrying 1_452) and immediately drop datagram to 1_200
  // before any packet is sent on path B: initial window recomputes to 12_000.
  let saved_a = rec.new_path();
  assert_eq!(rec.window(), 14_520);
  rec.set_datagram(1_200);
  assert_eq!(
    rec.window(),
    12_000,
    "set_datagram after new_path before traffic must recompute initial window"
  );

  // Once a packet leaves on path B, set_datagram keeps the window (only floor).
  let _ = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
  t += 1;
  rec.set_datagram(1_452);
  assert_eq!(
    rec.window(),
    12_000,
    "set_datagram after first packet on new path must not reset window"
  );

  // Restoring path A carries its earned window: set_datagram before any packet
  // on the restored path must keep the earned window, not reset to 12_000.
  rec.restore_path(Time::from_nanos(t * MS), saved_a);
  assert_eq!(rec.window(), earned_window);
  rec.set_datagram(1_200);
  assert_eq!(
    rec.window(),
    earned_window,
    "set_datagram behind restore_path must preserve the earned window"
  );
  #[cfg(feature = "simulation")]
  rec.check().unwrap();
}

#[test]
fn path_probe_after_new_path_stays_isolated_from_rtt_and_congestion() {
  let limits = Limits::new()
    .with_max_packets_in_flight(64)
    .with_max_items(128);
  let mut rec = new_rec(true, limits);

  // Fill the ring on path A before moving so path_from advances over a full ring.
  for k in 0..64u64 {
    let _ = rec.sent(
      Time::from_nanos((k + 1) * MS),
      Space::Data,
      pkt(1_200, true),
    );
  }
  let _ = rec.new_path();
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(rec.min_rtt(), None);
  assert!(rec.give_way(Space::Data, |_, _| {}));

  // Send a path probe on the new path and acknowledge it as largest_acked:
  // it must NOT establish an RTT sample.
  let mut probe_info = pkt(1_400, true);
  probe_info.path_probe = true;
  let probe_ack_pn = rec.sent(Time::from_nanos(100 * MS), Space::Data, probe_info);
  assert_eq!(rec.in_flight(), 1_400);
  let ack_probe = encode_ack_buf(&[(probe_ack_pn, probe_ack_pn)], None);
  rec
    .handle_ack(
      Time::from_nanos(125 * MS),
      Space::Data,
      &decode_ack_buf(&ack_probe),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(
    rec.min_rtt(),
    None,
    "acknowledging a path probe after new_path must not produce an RTT sample"
  );
  assert_eq!(rec.rtt(), INITIAL_RTT);

  // Send another path probe on the new path and lose it behind three ordinary
  // packets: losing the probe must decrement in_flight without cutting cwnd.
  let win_before = rec.window();
  let probe_lost_pn = rec.sent(Time::from_nanos(200 * MS), Space::Data, probe_info);
  let _ = rec.sent(Time::from_nanos(201 * MS), Space::Data, pkt(1_200, true));
  let _ = rec.sent(Time::from_nanos(202 * MS), Space::Data, pkt(1_200, true));
  let hi_pn = rec.sent(Time::from_nanos(203 * MS), Space::Data, pkt(1_200, true));
  let ack_hi = encode_ack_buf(&[(hi_pn, hi_pn)], None);
  let mut settled_probes = Vec::new();
  rec
    .handle_ack(
      Time::from_nanos(240 * MS),
      Space::Data,
      &decode_ack_buf(&ack_hi),
      Duration::ZERO,
      true,
      EventRecorder(&mut settled_probes),
    )
    .unwrap();
  assert!(
    settled_probes.iter().any(|e| {
      matches!(
        e,
        Event::Packet(Settled {
          number,
          path_probe: true,
          fate: Fate::Lost,
          ..
        }) if *number == probe_lost_pn
      )
    }),
    "lost path probe must be reported as Settled"
  );
  assert!(
    rec.window() >= win_before,
    "losing a path probe after new_path must not cut cwnd"
  );
  assert_eq!(
    rec.ssthresh(),
    u64::MAX,
    "losing a path probe after new_path must not enter congestion recovery"
  );
  #[cfg(feature = "simulation")]
  rec.check().unwrap();
}
