//! Targeted tests covering documented promises and RFC 9000 / 9002 / 9438
//! rules across `recovery`, `congestion`, and `pace` that are not held by the
//! core suites, plus witness tests for unmended production faults.

use core::time::Duration;
use std::vec::Vec;

use crate::{
  frame::EcnCounts,
  limits::{CongestionAlgorithm, Limits},
  received::Space,
  time::Time,
};

use super::{
  super::{
    Fate, INITIAL_DATAGRAM, INITIAL_RTT, Owed, Recovery, Room, Sent, View,
    congestion::{initial_window, min_window},
    pace::Pacer,
  },
  US, collect_fates, decode_ack_buf, encode_ack_buf, ms, pkt,
};

fn new_rec(client: bool, limits: Limits) -> Recovery<u32> {
  Recovery::with_reserved(client, limits, std::alloc::Global).expect("reserve")
}

fn confirmed_view() -> View {
  View {
    client: true,
    confirmed: true,
    keys: [false, false, true],
    waiting: [None, None],
    heard: ms(0),
    may_send: true,
  }
}

// ── Fault witnesses (unmended in `src/`) ─────────────────────────────────────

#[test]
fn fault_witness_ecn_pto_fallback_counts_previous_path_and_retry_marks() {
  let mut ecn_pkt = pkt(1200, true);
  ecn_pkt.ecn = true;

  // 1. After `new_path()`, zero marked packets are sent on the new path, yet
  //    3 PTOs still disable ECN because `spaces[Data].marked` stayed non-zero.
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
  let _ = rec.sent(ms(100), Space::Data, pkt(1200, true)); // ecn = false
  let view = confirmed_view();
  for _ in 0..3 {
    let due = rec.deadline(&view).expect("pto deadline");
    let _ = rec.handle_deadline(due, &view, |_, _| {});
  }
  assert!(
    !rec.ecn_capable(),
    "witness: old-path marked count wrongly triggers 3-PTO ECN fallback on new path"
  );

  // 2. After `retry()`, zero marked packets are sent after Retry, yet 3 PTOs
  //    still disable ECN because `spaces[Initial].marked` stayed non-zero.
  let mut rec_retry = new_rec(true, Limits::new());
  let _ = rec_retry.sent(ms(0), Space::Initial, ecn_pkt);
  rec_retry.retry(|_, _| {});
  assert!(rec_retry.ecn_capable());
  let _ = rec_retry.sent(ms(10), Space::Initial, pkt(1200, true)); // ecn = false
  let init_view = View {
    client: true,
    confirmed: false,
    keys: [true, false, false],
    waiting: [None, None],
    heard: ms(0),
    may_send: true,
  };
  for _ in 0..3 {
    let due = rec_retry.deadline(&init_view).expect("pto deadline");
    let _ = rec_retry.handle_deadline(due, &init_view, |_, _| {});
  }
  assert!(
    !rec_retry.ecn_capable(),
    "witness: pre-Retry marked count wrongly triggers 3-PTO ECN fallback after Retry"
  );
}

#[test]
fn fault_witness_ecn_ce_without_marked_packets_cuts_window() {
  let mut rec = new_rec(
    true,
    Limits::new().with_congestion(CongestionAlgorithm::NewReno),
  );
  let w0 = rec.window();

  // Send an unmarked packet (`ecn = false`, so `marked == 0`).
  let p0 = rec.sent(ms(0), Space::Data, pkt(1200, true));
  let ack_ce = encode_ack_buf(&[(p0, p0)], Some(EcnCounts::new(0, 0, 1).unwrap()));
  rec
    .handle_ack(
      ms(20),
      Space::Data,
      &decode_ack_buf(&ack_ce),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();

  // Witness: `process_ecn` checks `counts.ect0() > marked` without `ecn_ce()`,
  // so bogus CE counts on unmarked traffic keep ECN enabled and halve cwnd.
  assert!(rec.ecn_capable());
  assert_eq!(rec.window(), w0 / 2);
}

// ── Pacer direct contract (RFC 9002 §7.7) ────────────────────────────────────

#[test]
fn pacer_cap_clamping_refill_rate_sub_octet_credit_and_reset() {
  let d = 1_200u64;
  // Minimum cap = 10 * d when window * 10ms / smoothed < 10 * d.
  assert_eq!(Pacer::cap(2_400, Duration::from_millis(100), d), 10 * d);
  // Maximum cap = 256 * d when window * 10ms / smoothed > 256 * d or smoothed == 0.
  assert_eq!(
    Pacer::cap(100_000_000, Duration::from_millis(10), d),
    256 * d
  );
  assert_eq!(Pacer::cap(2_400, Duration::ZERO, d), 256 * d);
  // Interior value: window = 120_000, smoothed = 40 ms -> 120_000 * 10 / 40 = 30_000.
  assert_eq!(Pacer::cap(120_000, Duration::from_millis(40), d), 30_000);

  let mut pacer = Pacer::new(d);
  let rtt = Duration::from_millis(100);
  let win = 16_000u64; // rate = 5/4 * 16_000 / 0.1s = 200_000 B/s = 1 B per 5 us; cap = 10*d = 12_000

  // First check seeds prev and fills bucket to cap (12_000).
  assert_eq!(pacer.check(ms(10), win, rtt, d), None);
  for _ in 0..10 {
    pacer.on_sent(ms(10), d, win, rtt, d);
  }
  // Bucket is now 0 (< d). Next wakeup must allow refilling back to full cap.
  let wake = pacer
    .check(ms(10), win, rtt, d)
    .expect("empty bucket must throttle");
  // Need 12_000 B at 200_000 B/s = 60 ms.
  assert_eq!(wake, ms(70));

  // Sub-octet intervals (2 us < 5 us needed for 1 byte) leave `prev` unchanged so
  // three 2 us steps (6 us total) accumulate >= 1 byte instead of losing credit.
  let t_step1 = Time::from_nanos(10 * 1_000_000 + 2 * US);
  let t_step2 = Time::from_nanos(10 * 1_000_000 + 4 * US);
  let t_step3 = Time::from_nanos(10 * 1_000_000 + 6 * US);
  let w1 = pacer.check(t_step1, win, rtt, d).unwrap();
  let w2 = pacer.check(t_step2, win, rtt, d).unwrap();
  assert!(w2 > w1, "zero-byte tick must not discard elapsed time");
  let w3 = pacer.check(t_step3, win, rtt, d).unwrap();
  // At +6 us, 1 byte refilled so need dropped from 12_000 to 11_999 -> wait shrinks by 5 us.
  assert!(w3 < t_step3.saturating_add(Duration::from_millis(60)));

  // Refilling at `wake` clears throttle immediately.
  assert_eq!(pacer.check(wake, win, rtt, d), None);

  // `reset` restores full 10*d bucket and clears `prev`.
  pacer.on_sent(wake, 12_000, win, rtt, d);
  assert!(pacer.check(wake, win, rtt, d).is_some());
  pacer.reset(d);
  assert_eq!(pacer.check(wake, win, rtt, d), None);
}

// ── `set_datagram` clamping and before-vs-after traffic rules ────────────────

#[test]
fn set_datagram_clamps_bounds_and_distinguishes_before_and_after_traffic() {
  for alg in [CongestionAlgorithm::Cubic, CongestionAlgorithm::NewReno] {
    // Before traffic: re-initializes window for the new datagram size.
    let mut rec = new_rec(true, Limits::new().with_congestion(alg));
    rec.set_datagram(0); // clamps to 1 -> initial_window(1) = 10
    assert_eq!(rec.window(), initial_window(1));
    #[cfg(feature = "simulation")]
    rec.check().unwrap();

    rec.set_datagram(u64::MAX); // clamps to u16::MAX (65_535) -> initial_window = 2 * 65_535
    assert_eq!(rec.window(), initial_window(u64::from(u16::MAX)));
    #[cfg(feature = "simulation")]
    rec.check().unwrap();

    rec.set_datagram(1_452);
    assert_eq!(rec.window(), initial_window(1_452));

    // After traffic: does NOT reset window to initial_window(d), only raises to 2*d floor.
    let p0 = rec.sent(ms(0), Space::Data, pkt(1_452, true));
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
    let w_grown = rec.window();
    assert_eq!(w_grown, initial_window(1_452) + 1_452);

    // Lowering datagram after traffic keeps the larger grown window intact.
    rec.set_datagram(1_200);
    assert_eq!(rec.window(), w_grown);

    // Raising datagram so `2 * d > window` raises window strictly to `2 * d` floor.
    let huge_d = 10_000u64;
    assert!(min_window(huge_d) > w_grown);
    rec.set_datagram(huge_d);
    assert_eq!(rec.window(), min_window(huge_d));
    #[cfg(feature = "simulation")]
    rec.check().unwrap();
  }
}

// ── Padded non-eliciting & item-bearing non-in-flight packets (RFC 9002 §2) ──

#[test]
fn padded_non_eliciting_packet_is_in_flight_without_arming_pto() {
  let mut rec = new_rec(
    true,
    Limits::new().with_congestion(CongestionAlgorithm::NewReno),
  );
  let w0 = rec.window();
  let view = confirmed_view();

  let padded = Sent {
    size: 1_200,
    eliciting: false,
    padded: true,
    ecn: false,
    path_probe: false,
  };
  let p0 = rec.sent(ms(10), Space::Data, padded);
  assert_eq!(rec.in_flight(), 1_200);
  // Non-eliciting padded packet must NOT arm PTO.
  assert_eq!(rec.deadline(&view), None);

  // Acknowledging it frees in_flight and grows cwnd, without creating an RTT sample.
  let b0 = encode_ack_buf(&[(p0, p0)], None);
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
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(rec.window(), w0 + 1_200);
  assert_eq!(rec.min_rtt(), None);

  // Losing a padded non-eliciting packet triggers a congestion event.
  let w1 = rec.window();
  let _ = rec.sent(ms(50), Space::Data, padded); // pn 1 (lost)
  let _ = rec.sent(ms(51), Space::Data, pkt(1_200, true)); // pn 2
  let _ = rec.sent(ms(52), Space::Data, pkt(1_200, true)); // pn 3
  let p4 = rec.sent(ms(53), Space::Data, pkt(1_200, true)); // pn 4
  let b4 = encode_ack_buf(&[(p4, p4)], None);
  rec
    .handle_ack(
      ms(70),
      Space::Data,
      &decode_ack_buf(&b4),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.window(), w1 / 2);
}

#[test]
fn non_in_flight_packet_with_item_settles_item_without_touching_in_flight_or_rtt() {
  let mut rec = new_rec(true, Limits::new());
  assert!(rec.item(Space::Data, 77));
  let p0 = rec.sent(ms(10), Space::Data, pkt(40, false));
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(rec.ring_packets_len(Space::Data), 1);

  let mut log = Vec::new();
  let b0 = encode_ack_buf(&[(p0, p0)], None);
  rec
    .handle_ack(
      ms(50),
      Space::Data,
      &decode_ack_buf(&b0),
      Duration::ZERO,
      true,
      collect_fates(&mut log),
    )
    .unwrap();
  assert_eq!(log, [(77, Fate::Acked)]);
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(rec.min_rtt(), None);
  #[cfg(feature = "simulation")]
  rec.check().unwrap();
}

// ── Unconfirmed Data ACK delay & QuietMarks wraparound / discard ─────────────

#[test]
fn unconfirmed_data_ack_subtracts_raw_delay_without_capping_at_peer_max_ack_delay() {
  let mut rec = new_rec(true, Limits::new());
  rec.set_peer_max_ack_delay(Duration::from_millis(25));

  // Establish min_rtt = 50 ms, smoothed = 50 ms.
  let p0 = rec.sent(ms(0), Space::Initial, pkt(1200, true));
  let b0 = encode_ack_buf(&[(p0, p0)], None);
  rec
    .handle_ack(
      ms(50),
      Space::Initial,
      &decode_ack_buf(&b0),
      Duration::ZERO,
      false,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.rtt(), Duration::from_millis(50));

  // Unconfirmed Data (`confirmed == false`): latest = 150 ms, delay = 60 ms (> 25 ms).
  // RFC 9002 §5.3: cap applies only once confirmed, so raw 60 ms is subtracted
  // -> adjusted = 90 ms -> smoothed = (7 * 50 + 90) / 8 = 55 ms (not 59.375 ms).
  let d0 = rec.sent(ms(100), Space::Data, pkt(1200, true));
  let bd = encode_ack_buf(&[(d0, d0)], None);
  rec
    .handle_ack(
      ms(250),
      Space::Data,
      &decode_ack_buf(&bd),
      Duration::from_millis(60),
      false,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.rtt(), Duration::from_millis(55));
}

#[test]
fn quiet_marks_wraparound_and_discard_data_clears_marks() {
  let mut rec = new_rec(true, Limits::new());
  // Establish 80 ms RTT so QuietMarks spacing = 80 ms / 8 = 10 ms.
  let p0 = rec.sent(ms(0), Space::Data, pkt(1200, true));
  let b0 = encode_ack_buf(&[(p0, p0)], None);
  rec
    .handle_ack(
      ms(80),
      Space::Data,
      &decode_ack_buf(&b0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.rtt(), Duration::from_millis(80));

  // Send 18 quiet ACK-only packets spaced 10 ms apart so the 16-entry ring wraps
  // and holds marks for pn 3..=18 (timestamps 120 ms..=270 ms).
  let elicit = rec.sent(ms(90), Space::Data, pkt(1200, true)); // pn 1
  assert_eq!(elicit, 1);
  let old_quiet = rec.sent(ms(100), Space::Data, pkt(40, false)); // pn 2 (will wrap out)
  for k in 1..=17u64 {
    let _ = rec.sent(ms(100 + k * 10), Space::Data, pkt(40, false));
  }
  // pn 2 is older than all 16 marks (oldest is pn 4 at 120 ms), so `when(2)`
  // falls back to the oldest mark (120 ms) -> RTT sample = 300 - 120 = 180 ms.
  let b_old = encode_ack_buf(&[(elicit, old_quiet)], None);
  rec
    .handle_ack(
      ms(300),
      Space::Data,
      &decode_ack_buf(&b_old),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.latest_rtt(), Duration::from_millis(180));

  // `discard(Space::Data)` clears `quiet_marks`: a subsequent ACK naming a
  // pre-discard quiet packet number must not fabricate an RTT sample.
  rec.discard(Space::Data, |_, _| {});
  let e_after = rec.sent(ms(400), Space::Data, pkt(1200, true));
  let q_after = rec.sent(ms(405), Space::Data, pkt(40, false));
  let _q_evict = rec.sent(ms(406), Space::Data, pkt(40, false));
  let latest_before = rec.latest_rtt();
  // q_after (405 ms) was noted as mark 0, then discard clears marks again.
  rec.discard(Space::Data, |_, _| {});
  let e2 = rec.sent(ms(500), Space::Data, pkt(1200, true));
  let b_no_mark = encode_ack_buf(&[(e2, e2), (e_after, q_after)], None);
  // e2 is ack_largest -> RTT taken from e2 (10 ms), not stale marks.
  rec
    .handle_ack(
      ms(510),
      Space::Data,
      &decode_ack_buf(&b_no_mark),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_ne!(rec.latest_rtt(), latest_before);
  assert_eq!(rec.latest_rtt(), Duration::from_millis(10));
}

// ── Probe steal from non-head packet, multi-space loss timer & PTO edge rules ─

#[test]
fn probe_steals_items_from_non_head_packet_and_drains_cleanly() {
  let mut rec = new_rec(true, Limits::new());
  // Front packet (pn 0) carries 0 items; second packet (pn 1) carries items 10 and 11;
  // third packet (pn 2) carries item 12.
  let p0 = rec.sent(ms(0), Space::Data, pkt(1200, true));
  assert!(rec.item(Space::Data, 10));
  assert!(rec.item(Space::Data, 11));
  let p1 = rec.sent(ms(10), Space::Data, pkt(1200, true));
  assert!(rec.item(Space::Data, 12));
  let p2 = rec.sent(ms(20), Space::Data, pkt(1200, true));

  // `probe(Data, false)` scans past pn 0 (0 items) and steals pn 1's items.
  let mut log = Vec::new();
  rec.probe(Space::Data, false, collect_fates(&mut log));
  assert_eq!(log, [(10, Fate::Lost), (11, Fate::Lost)]);
  #[cfg(feature = "simulation")]
  rec.check().unwrap();

  // Ack pn 0..=2: pn 1's stolen items are not double-settled, pn 2's item 12 settles Acked.
  log.clear();
  let b = encode_ack_buf(&[(p0, p2)], None);
  rec
    .handle_ack(
      ms(50),
      Space::Data,
      &decode_ack_buf(&b),
      Duration::ZERO,
      true,
      collect_fates(&mut log),
    )
    .unwrap();
  assert_eq!(p1, p0 + 1);
  assert_eq!(log, [(12, Fate::Acked)]);
  assert_eq!(rec.in_flight(), 0);
  #[cfg(feature = "simulation")]
  rec.check().unwrap();
}

#[test]
fn timer_edge_cases_early_fire_multi_space_loss_backoff_cap_and_owed_empty() {
  assert!(Owed::NONE.is_empty());

  // Multi-space earliest_loss: Handshake loss_at precedes Data loss_at.
  let mut rec = new_rec(true, Limits::new());
  // Establish 20 ms RTT (`loss_delay` = 22.5 ms).
  let i0 = rec.sent(ms(0), Space::Initial, pkt(1200, true));
  let bi0 = encode_ack_buf(&[(i0, i0)], None);
  rec
    .handle_ack(
      ms(20),
      Space::Initial,
      &decode_ack_buf(&bi0),
      Duration::ZERO,
      false,
      |_, _| {},
    )
    .unwrap();

  // Handshake: pn 0 at 30 ms (loss_at = 52.5 ms), pn 1 at 31 ms acked at 51 ms.
  assert!(rec.item(Space::Handshake, 100));
  let _h0 = rec.sent(ms(30), Space::Handshake, pkt(1200, true));
  let h1 = rec.sent(ms(31), Space::Handshake, pkt(1200, true));
  let bh1 = encode_ack_buf(&[(h1, h1)], None);
  rec
    .handle_ack(
      ms(51),
      Space::Handshake,
      &decode_ack_buf(&bh1),
      Duration::ZERO,
      false,
      |_, _| {},
    )
    .unwrap();

  // Data: pn 0 at 35 ms (loss_at = 57.5 ms), pn 1 at 36 ms acked at 52 ms.
  assert!(rec.item(Space::Data, 200));
  let _d0 = rec.sent(ms(35), Space::Data, pkt(1200, true));
  let d1 = rec.sent(ms(36), Space::Data, pkt(1200, true));
  let bd1 = encode_ack_buf(&[(d1, d1)], None);
  rec
    .handle_ack(
      ms(52),
      Space::Data,
      &decode_ack_buf(&bd1),
      Duration::ZERO,
      false,
      |_, _| {},
    )
    .unwrap();

  let view = View {
    client: true,
    confirmed: false,
    keys: [false, true, true],
    waiting: [None, None],
    heard: ms(52),
    may_send: true,
  };
  let first_due = rec.deadline(&view).expect("handshake loss timer");
  // Firing BEFORE deadline does nothing.
  let mut log = Vec::new();
  assert_eq!(
    rec.handle_deadline(
      Time::from_nanos(first_due.as_nanos().saturating_sub(1)),
      &view,
      collect_fates(&mut log),
    ),
    Owed::NONE
  );
  assert!(log.is_empty());

  // Fire at first_due: expires Handshake loss ONLY; next deadline is Data loss.
  assert_eq!(
    rec.handle_deadline(first_due, &view, collect_fates(&mut log)),
    Owed::NONE
  );
  assert_eq!(log, [(100, Fate::Lost)]);
  assert_eq!(rec.pto_count(), 0);
  let second_due = rec.deadline(&view).expect("data loss timer");
  assert!(second_due > first_due);
  log.clear();
  assert_eq!(
    rec.handle_deadline(second_due, &view, collect_fates(&mut log)),
    Owed::NONE
  );
  assert_eq!(log, [(200, Fate::Lost)]);

  // PTO backoff caps shift at MAX_PTO_BACKOFF (16) even after 20 PTOs without overflow.
  let mut rec_pto = new_rec(true, Limits::new());
  let _ = rec_pto.sent(ms(0), Space::Data, pkt(1200, true));
  let cview = confirmed_view();
  for expected in 1..=20u8 {
    let due = rec_pto.deadline(&cview).expect("pto");
    let owed = rec_pto.handle_deadline(due, &cview, |_, _| {});
    assert!(!owed.is_empty());
    assert_eq!(owed.get(Space::Data), 2);
    assert_eq!(rec_pto.pto_count(), expected);
  }
  // 17th and 20th backoff share the exact same 2^16 multiplier.
  let due_20 = rec_pto.deadline(&cview).unwrap();
  let _ = rec_pto.handle_deadline(due_20, &cview, |_, _| {});
  assert_eq!(rec_pto.deadline(&cview), Some(due_20));

  // Client anti-deadlock anchor takes `max(view.heard, last_eliciting)`.
  let mut rec_ad = new_rec(true, Limits::new());
  let _ = rec_ad.sent(ms(500), Space::Data, pkt(1200, true));
  let ad_view = View {
    client: true,
    confirmed: false,
    keys: [false, true, true],
    waiting: [None, None],
    heard: ms(100), // older than Data's last_eliciting (500 ms)
    may_send: true,
  };
  assert_eq!(
    rec_ad.deadline(&ad_view),
    Some(ms(500).saturating_add(Duration::from_millis(999)))
  );
  // Early handle_deadline before PTO does not increment pto_count.
  assert_eq!(
    rec_ad.handle_deadline(ms(600), &ad_view, |_, _| {}),
    Owed::NONE
  );
  assert_eq!(rec_ad.pto_count(), 0);
}

#[test]
fn retry_settles_uncommitted_items_and_reset_for_bench_restores_initial_state() {
  let mut rec = new_rec(true, Limits::new());
  assert!(rec.item(Space::Initial, 1));
  let _ = rec.sent(ms(10), Space::Initial, pkt(1200, true));
  // Uncommitted pending item reserved before `sent` must still settle on `retry()`.
  assert!(rec.item(Space::Initial, 2));

  let mut log = Vec::new();
  rec.retry(collect_fates(&mut log));
  assert_eq!(log, [(1, Fate::Lost), (2, Fate::Lost)]);
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(rec.largest_acked(Space::Initial), None);
  #[cfg(feature = "simulation")]
  rec.check().unwrap();

  // `reset_for_bench` clears packet numbers, RTT, ECN, and window back to initial.
  let _ = rec.sent(ms(20), Space::Data, pkt(1200, true));
  let _ = rec.skip_next(Space::Data);
  rec.reset_for_bench();
  assert_eq!(rec.next_packet_number(Space::Initial), 0);
  assert_eq!(rec.next_packet_number(Space::Data), 0);
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(rec.rtt(), INITIAL_RTT);
  assert_eq!(rec.min_rtt(), None);
  assert_eq!(rec.window(), initial_window(INITIAL_DATAGRAM));
  assert!(rec.ecn_capable());
  #[cfg(feature = "simulation")]
  rec.check().unwrap();
}
