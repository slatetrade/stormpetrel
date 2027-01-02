//! Tests for spurious-loss tracking and congestion-control undo (RFC 9002 §6.1,
//! RFC 9438 §4.9.2).

use core::time::Duration;
use std::{alloc::Global, collections::VecDeque, net::SocketAddr, vec, vec::Vec};

use crate::{
  frame::{EcnCounts, Frame, decode_frame},
  limits::{CongestionAlgorithm, Limits},
  received::{EcnCodepoint, Received, Space},
  time::Time,
};

use super::{
  super::{Fate, INITIAL_DATAGRAM, PathState, Recovery, Room, Sent, View, undo::Undo},
  MS, decode_ack_buf, encode_ack_buf, pkt,
};

fn new_rec(alg: CongestionAlgorithm) -> Recovery<u32> {
  let limits = Limits::new()
    .with_congestion(alg)
    .with_max_packets_in_flight(1_024)
    .with_max_items(2_048);
  Recovery::with_reserved(true, limits, Global).expect("reserve")
}

fn confirmed_view() -> View {
  View {
    client: true,
    confirmed: true,
    keys: [false, false, true],
    waiting: [None, None],
    heard: Time::from_nanos(0),
    may_send: true,
  }
}

/// Drives `rec` through a few RTTs so CUBIC / NewReno have grown the window
/// well above `min_window` and hold an established RTT sample.
fn grow_window(rec: &mut Recovery<u32>, mut now_ms: u64, rounds: u64) -> u64 {
  for _ in 0..rounds {
    let mut batch = Vec::new();
    for _ in 0..8 {
      let pn = rec.sent(Time::from_nanos(now_ms * MS), Space::Data, pkt(1_200, true));
      batch.push(pn);
      now_ms += 1;
    }
    now_ms += 20;
    let lo = batch[0];
    let hi = *batch.last().unwrap();
    let ack = encode_ack_buf(&[(lo, hi)], None);
    rec
      .handle_ack(
        Time::from_nanos(now_ms * MS),
        Space::Data,
        &decode_ack_buf(&ack),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
    now_ms += 5;
  }
  now_ms
}

#[test]
fn undo_restores_cubic_and_newreno_and_preserves_datagram_and_idle() {
  assert!(size_of::<Undo>() <= 432);

  for alg in [CongestionAlgorithm::Cubic, CongestionAlgorithm::NewReno] {
    let mut rec = new_rec(alg);
    let mut t = grow_window(&mut rec, 10, 4);
    let pre_cut_window = rec.window();
    assert!(pre_cut_window > 4 * INITIAL_DATAGRAM);

    // Send packets p0, p1, p2, p3, p4; ACK only p4 -> p0 and p1 are declared lost.
    let p0 = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
    t += 1;
    let _p1 = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
    t += 1;
    let _p2 = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
    t += 1;
    let _p3 = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
    t += 1;
    let p4 = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
    t += 20;

    let ack_p4 = encode_ack_buf(&[(p4, p4)], None);
    rec
      .handle_ack(
        Time::from_nanos(t * MS),
        Space::Data,
        &decode_ack_buf(&ack_p4),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
    let cut_window = rec.window();
    assert!(
      cut_window < pre_cut_window,
      "{alg:?}: expected window cut ({cut_window} < {pre_cut_window})"
    );
    assert_eq!(rec.wrong_losses(), 0);

    // Change datagram size AFTER the cut and mark sender idle; undo must keep
    // the new datagram size and idleness state rather than overwriting them.
    rec.set_datagram(1_450);
    rec.idle();

    // Naming only p0 (while p1 is still missing) must NOT undo the cut yet.
    t += 2;
    let ack_p0 = encode_ack_buf(&[(p4, p4), (p0, p0)], None);
    rec
      .handle_ack(
        Time::from_nanos(t * MS),
        Space::Data,
        &decode_ack_buf(&ack_p0),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
    assert_eq!(rec.wrong_losses(), 1);
    assert_eq!(
      rec.window(),
      cut_window,
      "{alg:?}: window must NOT undo while p1 remains unnamed"
    );

    // Naming p1 clears the last tracked bit -> window restores to pre_cut_window!
    // Also acknowledge p2 and p3 so no unacknowledged packets remain in flight
    // when checking that idleness survived take_back below.
    t += 2;
    let ack_p1 = encode_ack_buf(&[(p0, p4)], None);
    rec
      .handle_ack(
        Time::from_nanos(t * MS),
        Space::Data,
        &decode_ack_buf(&ack_p1),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
    assert_eq!(rec.wrong_losses(), 2);
    assert_eq!(
      rec.window(),
      pre_cut_window,
      "{alg:?}: window must restore to pre-cut value once all lost packets are named"
    );

    // Controller must retain the updated datagram size (1_450, not old 1_200).
    assert_eq!(
      rec.congestion.datagram(),
      1_450,
      "{alg:?}: datagram size must remain 1_450 after take_back"
    );
    #[cfg(feature = "simulation")]
    rec
      .check()
      .expect("datagram size must remain 1_450 after take_back");

    // Because `idle()` was kept across take_back, an ACK of a newly sent packet
    // does not grow the window while app_limited remains set.
    t += 2;
    let p5 = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_450, true));
    t += 20;
    let ack_p5 = encode_ack_buf(&[(p5, p5)], None);
    rec
      .handle_ack(
        Time::from_nanos(t * MS),
        Space::Data,
        &decode_ack_buf(&ack_p5),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
    assert_eq!(
      rec.window(),
      pre_cut_window,
      "{alg:?}: idleness mark must survive take_back"
    );
  }
}

#[test]
fn a_true_loss_behind_an_undo() {
  for alg in [CongestionAlgorithm::Cubic, CongestionAlgorithm::NewReno] {
    let mut rec = new_rec(alg);
    let mut t = grow_window(&mut rec, 10, 4);
    let pre_cut_window = rec.window();
    assert!(rec.recovery_start().is_none());

    // Send 6 packets before any cut: p0, p1, p2 (spurious losses), p3 (will be
    // truly lost later!), p4, p5.
    let p0 = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
    t += 1;
    let _p1 = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
    t += 1;
    let p2 = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
    t += 1;
    assert!(rec.item(Space::Data, 303));
    let _p3 = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
    t += 1;
    let _p4 = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
    t += 1;
    let p5 = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));

    // ACK p5 -> p0, p1, p2 are declared lost (3 losses), cutting window and
    // setting `recovery_start` after p3's send time.
    t += 20;
    let ack_p5 = encode_ack_buf(&[(p5, p5)], None);
    rec
      .handle_ack(
        Time::from_nanos(t * MS),
        Space::Data,
        &decode_ack_buf(&ack_p5),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
    let after_first_cut = rec.window();
    assert!(after_first_cut < pre_cut_window);
    assert!(rec.recovery_start().is_some());

    // Late ACK names all three spurious losses (p0, p1, p2) -> cut is undone
    // AND `recovery_start` is restored to `None`.
    t += 2;
    let ack_spurious = encode_ack_buf(&[(p5, p5), (p0, p2)], None);
    rec
      .handle_ack(
        Time::from_nanos(t * MS),
        Space::Data,
        &decode_ack_buf(&ack_spurious),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .unwrap();
    assert_eq!(rec.wrong_losses(), 3);
    assert_eq!(rec.window(), pre_cut_window);
    assert_eq!(
      rec.recovery_start(),
      None,
      "{alg:?}: recovery_start must be restored when a cut is undone"
    );

    // Now p3 (sent in front of the undone cut!) is truly lost behind p6..=p7.
    t += 2;
    let _p6 = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
    t += 1;
    let p7 = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
    t += 30;
    let ack_p7 = encode_ack_buf(&[(p7, p7), (p5, p5), (p0, p2)], None);
    let mut lost_p3 = false;
    rec
      .handle_ack(
        Time::from_nanos(t * MS),
        Space::Data,
        &decode_ack_buf(&ack_p7),
        Duration::ZERO,
        true,
        |item, fate| {
          if item == 303 && fate == Fate::Lost {
            lost_p3 = true;
          }
        },
      )
      .unwrap();
    assert!(lost_p3, "{alg:?}: p3 must be declared lost");
    assert_eq!(
      rec.window(),
      after_first_cut,
      "{alg:?}: true loss of packet sent in front of undone cut must cut the window once"
    );
  }
}

#[test]
fn undo_dropped_by_ecn_ce_persistent_congestion_expiry_span_and_path_reset() {
  // 1. ECN CE mark drops kept snapshot so late ACK does not undo.
  let mut rec = new_rec(CongestionAlgorithm::Cubic);
  let ecn_pkt = Sent {
    size: 1_200,
    eliciting: true,
    padded: false,
    ecn: true,
    path_probe: false,
  };
  let mut t = 10u64;
  // Validate ECN and grow window.
  let mut ect0 = 0u64;
  for _ in 0..4 {
    let mut first = 0;
    let mut last = 0;
    for k in 0..8 {
      let pn = rec.sent(Time::from_nanos(t * MS), Space::Data, ecn_pkt);
      if k == 0 {
        first = pn;
      }
      last = pn;
      ect0 += 1;
      t += 1;
    }
    t += 20;
    let ack = encode_ack_buf(&[(first, last)], Some(EcnCounts::new(ect0, 0, 0).unwrap()));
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
  let pre_window = rec.window();
  let p0 = rec.sent(Time::from_nanos(t * MS), Space::Data, ecn_pkt);
  t += 1;
  let _p1 = rec.sent(Time::from_nanos(t * MS), Space::Data, ecn_pkt);
  t += 1;
  let _p2 = rec.sent(Time::from_nanos(t * MS), Space::Data, ecn_pkt);
  t += 1;
  let p3 = rec.sent(Time::from_nanos(t * MS), Space::Data, ecn_pkt);
  t += 1;
  let p4 = rec.sent(Time::from_nanos(t * MS), Space::Data, ecn_pkt);
  t += 20;
  // First ACK p3 without CE -> p0 declared lost, saving the pre-cut snapshot.
  let ack_p3 = encode_ack_buf(&[(p3, p3)], Some(EcnCounts::new(ect0 + 1, 0, 0).unwrap()));
  rec
    .handle_ack(
      Time::from_nanos(t * MS),
      Space::Data,
      &decode_ack_buf(&ack_p3),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  let cut_w = rec.window();
  assert!(cut_w < pre_window);
  assert!(rec.undo.has_kept());

  // Next ACK p4 with 1 CE mark -> ECN congestion event drops the kept snapshot.
  t += 1;
  let ack_ce = encode_ack_buf(&[(p3, p4)], Some(EcnCounts::new(ect0 + 1, 0, 1).unwrap()));
  rec
    .handle_ack(
      Time::from_nanos(t * MS),
      Space::Data,
      &decode_ack_buf(&ack_ce),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert!(!rec.undo.has_kept());

  t += 2;
  let ack_p0 = encode_ack_buf(
    &[(p3, p4), (p0, p0)],
    Some(EcnCounts::new(ect0 + 2, 0, 1).unwrap()),
  );
  rec
    .handle_ack(
      Time::from_nanos(t * MS),
      Space::Data,
      &decode_ack_buf(&ack_p0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.wrong_losses(), 1);
  assert_eq!(
    rec.window(),
    cut_w,
    "ECN CE congestion event must prevent undoing the cut"
  );

  // 2. Expiry after 2 * probe_timeout drops old word and kept while keeping
  // newer word intact.
  let mut rec_exp = new_rec(CongestionAlgorithm::NewReno);
  let mut te = grow_window(&mut rec_exp, 10, 4);
  let pre_exp = rec_exp.window();
  let e0 = rec_exp.sent(Time::from_nanos(te * MS), Space::Data, pkt(1_200, true));
  te += 1;
  let _ = rec_exp.sent(Time::from_nanos(te * MS), Space::Data, pkt(1_200, true));
  te += 1;
  let _ = rec_exp.sent(Time::from_nanos(te * MS), Space::Data, pkt(1_200, true));
  te += 1;
  let e3 = rec_exp.sent(Time::from_nanos(te * MS), Space::Data, pkt(1_200, true));
  te += 20;
  let ack_e3 = encode_ack_buf(&[(e3, e3)], None);
  rec_exp
    .handle_ack(
      Time::from_nanos(te * MS),
      Space::Data,
      &decode_ack_buf(&ack_e3),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  let cut_exp = rec_exp.window();
  assert!(cut_exp < pre_exp);

  // Advance past 2 * probe_timeout -> old word (word 0) expires and drops kept,
  // while a newer loss in word 1 stays tracked.
  let two_pto_ms = (rec_exp.probe_timeout().as_millis() as u64) * 2 + 10;
  // Advance packet numbers into word 1 (>= 64).
  while rec_exp.next_packet_number(Space::Data) < 64 {
    let pn = rec_exp.sent(Time::from_nanos(te * MS), Space::Data, pkt(1_200, true));
    te += 1;
    let a = encode_ack_buf(&[(pn, pn)], None);
    let _ = rec_exp.handle_ack(
      Time::from_nanos((te + 10) * MS),
      Space::Data,
      &decode_ack_buf(&a),
      Duration::ZERO,
      true,
      |_, _| {},
    );
  }
  te += two_pto_ms - 5;
  let w1_lost = rec_exp.sent(Time::from_nanos(te * MS), Space::Data, pkt(1_200, true));
  te += 1;
  let _ = rec_exp.sent(Time::from_nanos(te * MS), Space::Data, pkt(1_200, true));
  te += 1;
  let _ = rec_exp.sent(Time::from_nanos(te * MS), Space::Data, pkt(1_200, true));
  te += 1;
  let w1_hi = rec_exp.sent(Time::from_nanos(te * MS), Space::Data, pkt(1_200, true));
  te += 20;
  // Now word 0 (e0) is older than 2*PTO, while w1_lost is brand new!
  let ack_w1 = encode_ack_buf(&[(w1_hi, w1_hi)], None);
  rec_exp
    .handle_ack(
      Time::from_nanos(te * MS),
      Space::Data,
      &decode_ack_buf(&ack_w1),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  // Naming e0 now sees 0 wrong losses because word 0 expired!
  let ack_old = encode_ack_buf(&[(w1_hi, w1_hi), (e0, e0)], None);
  rec_exp
    .handle_ack(
      Time::from_nanos((te + 1) * MS),
      Space::Data,
      &decode_ack_buf(&ack_old),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec_exp.wrong_losses(), 0);
  // Naming w1_lost IS still tracked!
  let ack_new = encode_ack_buf(&[(w1_hi, w1_hi), (w1_lost, w1_lost)], None);
  rec_exp
    .handle_ack(
      Time::from_nanos((te + 2) * MS),
      Space::Data,
      &decode_ack_buf(&ack_new),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec_exp.wrong_losses(), 1);

  // 3. Path switch (`new_path` / `restore_path`) clears tracked Undo bits.
  let mut rec_path = new_rec(CongestionAlgorithm::NewReno);
  let mut tp = grow_window(&mut rec_path, 10, 3);
  let pp0 = rec_path.sent(Time::from_nanos(tp * MS), Space::Data, pkt(1_200, true));
  tp += 1;
  let _ = rec_path.sent(Time::from_nanos(tp * MS), Space::Data, pkt(1_200, true));
  tp += 1;
  let _ = rec_path.sent(Time::from_nanos(tp * MS), Space::Data, pkt(1_200, true));
  tp += 1;
  let pp3 = rec_path.sent(Time::from_nanos(tp * MS), Space::Data, pkt(1_200, true));
  tp += 20;
  let a_pp3 = encode_ack_buf(&[(pp3, pp3)], None);
  rec_path
    .handle_ack(
      Time::from_nanos(tp * MS),
      Space::Data,
      &decode_ack_buf(&a_pp3),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  let saved = rec_path.new_path();
  let a_pp0 = encode_ack_buf(&[(pp3, pp3), (pp0, pp0)], None);
  rec_path
    .handle_ack(
      Time::from_nanos((tp + 5) * MS),
      Space::Data,
      &decode_ack_buf(&a_pp0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec_path.wrong_losses(), 0);
  rec_path.restore_path(Time::from_nanos((tp + 10) * MS), saved);
  assert_eq!(rec_path.wrong_losses(), 0);
}

#[test]
fn late_ack_for_non_in_flight_or_path_probe_and_loss_timer_isolation() {
  // ACK-only and path-probe packets are excluded from Undo, and lost packets
  // retained in Undo do not alter the loss timer for newer packets.
  let mut rec = new_rec(CongestionAlgorithm::NewReno);
  let mut t = grow_window(&mut rec, 10, 4);
  let pre_w = rec.window();

  // Send a quiet ACK-only packet (not in flight) and a path-probe packet.
  let q_pn = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(40, false));
  t += 1;
  let mut probe_info = pkt(1_200, true);
  probe_info.path_probe = true;
  let probe_pn = rec.sent(Time::from_nanos(t * MS), Space::Data, probe_info);
  t += 1;
  let p_real = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
  t += 1;
  let p_keep1 = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
  t += 1;
  let p_keep2 = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
  t += 1;
  let p_hi = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
  t += 20;

  // ACK p_hi: probe_pn and p_real are lost; p_keep1 and p_keep2 wait on loss timer.
  let ack_hi = encode_ack_buf(&[(p_hi, p_hi)], None);
  rec
    .handle_ack(
      Time::from_nanos(t * MS),
      Space::Data,
      &decode_ack_buf(&ack_hi),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  let cut_w = rec.window();
  assert!(cut_w < pre_w);

  // Loss deadline belongs strictly to p_keep1 (not p_real in Undo).
  let view = confirmed_view();
  let dl = rec.deadline(&view).expect("loss timer for p_keep1");
  let expected_min = Time::from_nanos((t - 22) * MS); // p_keep1 send time
  assert!(dl > expected_min);

  // Late ACK naming only q_pn and probe_pn must neither increment wrong_losses
  // nor undo the congestion cut triggered by p_real.
  t += 2;
  let ack_non = encode_ack_buf(&[(p_hi, p_hi), (q_pn, probe_pn)], None);
  rec
    .handle_ack(
      Time::from_nanos(t * MS),
      Space::Data,
      &decode_ack_buf(&ack_non),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.wrong_losses(), 0);
  assert_eq!(rec.window(), cut_w);
  let _ = (p_real, p_keep1, p_keep2);
}

#[test]
fn time_loss_disables_three_packet_threshold_grows_k_once_per_rtt_and_resets_after_calm_cuts() {
  assert!(size_of::<PathState>() <= 344);

  let mut rec = new_rec(CongestionAlgorithm::Cubic);
  assert_eq!(rec.time_loss_state(), (false, 0, 0, 0));
  let mut t = grow_window(&mut rec, 10, 4);

  // Trigger first spurious loss: p0, p1 declared lost behind p4, then p0 arrives.
  let p0 = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
  t += 1;
  let p1 = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
  t += 1;
  let _p2 = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
  t += 1;
  let _p3 = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
  t += 1;
  let p4 = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
  t += 20;
  let a4 = encode_ack_buf(&[(p4, p4)], None);
  rec
    .handle_ack(
      Time::from_nanos(t * MS),
      Space::Data,
      &decode_ack_buf(&a4),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.time_loss_state(), (false, 0, 0, 0));

  // Naming p0 activates by_time = true, k = 1, calm = 16, k_from = next.
  t += 1;
  let a0 = encode_ack_buf(&[(p4, p4), (p0, p0)], None);
  rec
    .handle_ack(
      Time::from_nanos(t * MS),
      Space::Data,
      &decode_ack_buf(&a0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  let (by_time, k, k_from, calm) = rec.time_loss_state();
  assert!(by_time);
  assert_eq!(k, 1);
  assert_eq!(calm, 16);
  assert_eq!(k_from, rec.next_packet_number(Space::Data));

  // Naming p1 (which is < k_from, from the same RTT) must NOT grow k!
  t += 1;
  let a1 = encode_ack_buf(&[(p4, p4), (p0, p1)], None);
  rec
    .handle_ack(
      Time::from_nanos(t * MS),
      Space::Data,
      &decode_ack_buf(&a1),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(
    rec.time_loss_state().1,
    1,
    "k must not grow for another spurious loss below k_from"
  );

  // The 3-packet threshold is now disabled: sending 8 packets within 1 ms
  // and ACKing only the 8th within 10 ms (< loss_delay) declares ZERO lost.
  let mut batch = Vec::new();
  for _ in 0..8 {
    let pn = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
    batch.push(pn);
  }
  t += 10;
  let hi = *batch.last().unwrap();
  let a_hi = encode_ack_buf(&[(hi, hi)], None);
  let mut lost_any = false;
  rec
    .handle_ack(
      Time::from_nanos(t * MS),
      Space::Data,
      &decode_ack_buf(&a_hi),
      Duration::ZERO,
      true,
      |_, fate| {
        if fate == Fate::Lost {
          lost_any = true;
        }
      },
    )
    .unwrap();
  assert!(
    !lost_any,
    "by_time must not declare packets lost by the 3-packet threshold"
  );

  // Wait past loss_delay so batch[0] (>= k_from) is declared lost by time, then
  // acknowledge batch[0] -> k grows from 1 to 2!
  t += 40;
  let pn_after = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
  t += 20;
  let a_after = encode_ack_buf(&[(pn_after, pn_after)], None);
  rec
    .handle_ack(
      Time::from_nanos(t * MS),
      Space::Data,
      &decode_ack_buf(&a_after),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  t += 1;
  let a_late = encode_ack_buf(&[(pn_after, pn_after), (batch[0], batch[0])], None);
  rec
    .handle_ack(
      Time::from_nanos(t * MS),
      Space::Data,
      &decode_ack_buf(&a_late),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(
    rec.time_loss_state().1,
    2,
    "spurious loss >= k_from grows k"
  );
  assert_eq!(
    rec.time_loss_state().3,
    16,
    "spurious loss resets calm to 16"
  );

  // 16 genuine cuts (one per RTT) decrement calm to 0 and reset k back to 1
  // while keeping by_time = true (count of three never comes back).
  for cut_idx in 0..16u8 {
    // Grow window above min_window so each loss genuinely cuts the window.
    t = grow_window(&mut rec, t + 5, 3);
    let lost_pn = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
    t += 80;
    let probe_pn = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
    t += 20;
    let ack = encode_ack_buf(&[(probe_pn, probe_pn)], None);
    let w_before = rec.window();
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
    assert!(
      rec.window() < w_before,
      "cut {cut_idx}: expected genuine window cut"
    );
    let _ = lost_pn;
    if cut_idx < 15 {
      assert_eq!(rec.time_loss_state().1, 2);
      assert_eq!(rec.time_loss_state().3, 15 - cut_idx);
    } else {
      assert!(rec.time_loss_state().0);
      assert_eq!(rec.time_loss_state().1, 1, "16th calm cut resets k to 1");
      assert_eq!(rec.time_loss_state().3, 0);
    }
  }

  // Verify count-of-three did NOT come back after calm hit 0.
  let mut check_batch = Vec::new();
  for _ in 0..6 {
    let pn = rec.sent(Time::from_nanos(t * MS), Space::Data, pkt(1_200, true));
    check_batch.push(pn);
  }
  t += 5;
  let last_pn = *check_batch.last().unwrap();
  let ack_check = encode_ack_buf(&[(last_pn, last_pn)], None);
  let mut lost_by_3 = false;
  rec
    .handle_ack(
      Time::from_nanos(t * MS),
      Space::Data,
      &decode_ack_buf(&ack_check),
      Duration::ZERO,
      true,
      |_, fate| {
        if fate == Fate::Lost {
          lost_by_3 = true;
        }
      },
    )
    .unwrap();
  assert!(
    !lost_by_3,
    "3-packet threshold must NOT return after calm reaches 0"
  );

  // PathState saves and restores (by_time, k, k_from, calm) per path.
  let saved_state = rec.time_loss_state();
  let path = rec.new_path();
  assert_eq!(rec.time_loss_state(), (false, 0, 0, 0));
  rec.restore_path(Time::from_nanos((t + 10) * MS), path);
  assert_eq!(rec.time_loss_state(), saved_state);
}

// ---- Reordering Bar Simulation over `line::Line` ----

/// Uncapped test-local packet-number tracker used by the reordering bar so
/// `Recovery` is measured without receiver-side range-cap drops.
#[derive(Default)]
struct AllReceived {
  /// Descending inclusive `(smallest, largest)` packet-number ranges.
  ranges: Vec<(u64, u64)>,
}

impl AllReceived {
  fn insert(&mut self, pn: u64) {
    if let Some(first) = self.ranges.first_mut()
      && first.1.checked_add(1) == Some(pn)
    {
      first.1 = pn;
      return;
    }
    let mut i = 0;
    while i < self.ranges.len() {
      let (lo, hi) = self.ranges[i];
      if hi < pn {
        if i > 0 && pn >= self.ranges[i - 1].0 {
          return;
        }
        let merge_left = i > 0 && pn.checked_add(1) == Some(self.ranges[i - 1].0);
        let merge_right = hi.checked_add(1) == Some(pn);
        match (merge_left, merge_right) {
          (true, true) => {
            self.ranges[i - 1].0 = lo;
            self.ranges.remove(i);
          }
          (true, false) => self.ranges[i - 1].0 = pn,
          (false, true) => self.ranges[i].1 = pn,
          (false, false) => self.ranges.insert(i, (pn, pn)),
        }
        return;
      }
      if pn >= lo {
        return;
      }
      i += 1;
    }
    if let Some(last) = self.ranges.last_mut()
      && pn.checked_add(1) == Some(last.0)
    {
      last.0 = pn;
      return;
    }
    self.ranges.push((pn, pn));
  }

  fn encode_ack(&self, ranges_scratch: &mut Vec<crate::frame::AckRange>, out: &mut Vec<u8>) {
    ranges_scratch.clear();
    for &(lo, hi) in &self.ranges {
      ranges_scratch.push(crate::frame::AckRange::new(lo, hi).expect("valid range"));
    }
    let need = 64 + ranges_scratch.len() * 16;
    if out.len() < need {
      out.resize(need, 0);
    }
    let len = crate::frame::encode_ack(0, ranges_scratch, None, out).expect("encode ack");
    out.truncate(len);
  }
}

#[derive(Copy, Clone)]
enum BarReceiver {
  Uncapped,
  Real,
}

fn run_bar_transfer(
  plan_fwd: line::Plan,
  owd: Duration,
  packets: u32,
  seed: u64,
  receiver: BarReceiver,
) -> (u64, u64, u64, u64) {
  let client_addr: SocketAddr = "192.0.2.1:4430".parse().unwrap();
  let server_addr: SocketAddr = "192.0.2.2:443".parse().unwrap();

  let mut net = line::Line::new(seed);
  net.set_plan_between(client_addr, server_addr, plan_fwd);
  net.set_plan_between(
    server_addr,
    client_addr,
    line::Plan::new().with_delay(owd..owd),
  );

  let limits = Limits::new()
    .with_congestion(CongestionAlgorithm::Cubic)
    .with_max_packets_in_flight(8_192)
    .with_max_items(16_384);
  let mut rec = Recovery::<u32>::new(true, limits);
  rec.set_datagram(1_450);
  let mut rx_real = Received::new(Space::Data);
  rx_real.set_ack_every(1);
  let mut rx_all = AllReceived::default();
  let mut ack_ranges = Vec::with_capacity(64);
  let mut ack_vec = Vec::with_capacity(1_024);

  let view = confirmed_view();
  let mut next_item = 0u32;
  let mut retransmit: VecDeque<u32> = VecDeque::new();
  let mut acked_items = vec![false; packets as usize];
  let mut acked_count = 0u32;
  let mut total_sent = 0u64;
  let mut refused = 0u64;
  let mut pace_at: Option<Time> = None;
  let mut ack_buf = [0u8; 1_159];
  let mut data_buf = [0u8; 1_450];

  while acked_count < packets {
    let now = Time::from_nanos(net.now().as_nanos() as u64);

    // Send as much as room/pacer/data allow.
    while !retransmit.is_empty() || next_item < packets {
      match rec.room(now, Space::Data, true) {
        Room::Octets(_) => {
          pace_at = None;
          let item = if let Some(r) = retransmit.pop_front() {
            r
          } else {
            let id = next_item;
            next_item += 1;
            id
          };
          if !rec.item(Space::Data, item) {
            retransmit.push_front(item);
            break;
          }
          let pn = rec.sent(now, Space::Data, pkt(1_450, true));
          total_sent += 1;
          data_buf[..8].copy_from_slice(&pn.to_be_bytes());
          net.send(client_addr, server_addr, 0, None, &data_buf);
        }
        Room::Pace(until) => {
          pace_at = Some(until);
          break;
        }
        Room::Window | Room::Full => break,
      }
    }

    // Advance virtual clock to the earliest event: network arrival, pacer, or recovery timer.
    let net_next = net.next();
    let rec_dl = rec
      .deadline(&view)
      .map(|t| Duration::from_nanos(t.as_nanos()));
    let pace_dl = pace_at.map(|t| Duration::from_nanos(t.as_nanos()));
    let next_at = [net_next, rec_dl, pace_dl].into_iter().flatten().min();
    let Some(target) = next_at else {
      break;
    };
    let arrivals = net.advance(target);
    let cur = Time::from_nanos(net.now().as_nanos() as u64);
    if pace_at.is_some_and(|p| cur >= p) {
      pace_at = None;
    }

    for arr in arrivals {
      if arr.to() == server_addr {
        let pn = u64::from_be_bytes(arr.data()[..8].try_into().unwrap());
        match receiver {
          BarReceiver::Uncapped => {
            rx_all.insert(pn);
            ack_vec.clear();
            rx_all.encode_ack(&mut ack_ranges, &mut ack_vec);
            net.send(server_addr, client_addr, 0, None, &ack_vec);
          }
          BarReceiver::Real => {
            if !rx_real.insert(cur, pn, true, EcnCodepoint::NotEct) {
              refused += 1;
            }
            if rx_real.should_ack(cur)
              && let Some((len, _)) = rx_real.write(cur, ack_buf.len(), 0, &mut ack_buf)
            {
              net.send(server_addr, client_addr, 0, None, &ack_buf[..len]);
            }
          }
        }
      } else {
        let Ok((_, Frame::Ack(ack))) = decode_frame(arr.data()) else {
          continue;
        };
        let _ = rec.handle_ack(
          cur,
          Space::Data,
          &ack,
          Duration::ZERO,
          true,
          |item, fate| {
            let idx = item as usize;
            match fate {
              Fate::Acked => {
                if !acked_items[idx] {
                  acked_items[idx] = true;
                  acked_count += 1;
                }
              }
              Fate::Lost => {
                if !acked_items[idx] {
                  retransmit.push_back(item);
                }
              }
            }
          },
        );
      }
    }

    if rec.deadline(&view).is_some_and(|d| cur >= d) {
      let owed = rec.handle_deadline(cur, &view, |item, fate| {
        if fate == Fate::Lost && !acked_items[item as usize] {
          retransmit.push_back(item);
        }
      });
      for _ in 0..owed.get(Space::Data) {
        let item = retransmit.pop_front().unwrap_or_else(|| {
          if next_item < packets {
            let id = next_item;
            next_item += 1;
            id
          } else {
            0
          }
        });
        if rec.probe(Space::Data, true, |ev, fate| {
          if fate == Fate::Lost && !acked_items[ev as usize] {
            retransmit.push_back(ev);
          }
        }) && rec.item(Space::Data, item)
        {
          let pn = rec.sent(cur, Space::Data, pkt(1_450, true));
          total_sent += 1;
          data_buf[..8].copy_from_slice(&pn.to_be_bytes());
          net.send(client_addr, server_addr, 0, None, &data_buf);
        }
      }
    }
  }
  assert_eq!(acked_count, packets);
  let elapsed_ms = (net.now().as_nanos() / 1_000_000) as u64;
  (elapsed_ms, total_sent, net.report().lost(), refused)
}

#[test]
fn all_received_keeps_and_merges_arbitrary_ranges() {
  let mut rx = AllReceived::default();
  for i in (0..128u64).step_by(2) {
    rx.insert(i);
  }
  assert_eq!(rx.ranges.len(), 64);
  for i in (1..128u64).step_by(2) {
    rx.insert(i);
  }
  assert_eq!(rx.ranges, vec![(0, 127)]);
  rx.insert(42);
  rx.insert(128);
  assert_eq!(rx.ranges, vec![(0, 128)]);
}

#[test]
fn undo_and_time_meet_reordering_bar() {
  let packets = if cfg!(miri) { 64 } else { 8_000 };
  let seeds = if cfg!(miri) { 1u64 } else { 10u64 };
  let lines: &[(&str, u64, u64, u64, u16, u64)] = &[
    // (name, rate_bps_bytes, owd_ms, jitter_ms, loss_pm, max_ratio_pct)
    ("116M_10ms_0", 14_500_000, 5, 1, 0, 115),
    ("928M_10ms_0", 116_000_000, 5, 2, 0, 115),
    ("232M_50ms_0", 29_000_000, 25, 10, 0, 115),
    ("928M_10ms_0.1", 116_000_000, 5, 2, 1, 140),
    ("232M_50ms_0.1", 29_000_000, 25, 10, 1, 140),
  ];

  for &(name, rate, owd_ms, jit_ms, loss_pm, max_ratio_pct) in lines {
    let owd = Duration::from_millis(owd_ms);
    let jit = Duration::from_millis(jit_ms);
    let mut ord_sum = 0u64;
    let mut jit_sum = 0u64;
    let mut burst_sum = 0u64;
    let mut jit_wasted = 0u64;
    let mut burst_wasted = 0u64;

    for s in 0..seeds {
      let plan_ord = line::Plan::new()
        .with_rate(rate)
        .with_delay(owd..owd)
        .with_loss(loss_pm);
      let (ms_o, _, _, _) =
        run_bar_transfer(plan_ord, owd, packets, 500 + s, BarReceiver::Uncapped);
      ord_sum += ms_o;

      let plan_jit = line::Plan::new()
        .with_rate(rate)
        .with_delay(owd..owd + jit)
        .with_loss(loss_pm);
      let (ms_j, sent_j, lost_j, _) =
        run_bar_transfer(plan_jit, owd, packets, 1_000 + s, BarReceiver::Uncapped);
      jit_sum += ms_j;
      jit_wasted += sent_j.saturating_sub(u64::from(packets).saturating_add(lost_j));

      let plan_burst = line::Plan::new()
        .with_rate(rate)
        .with_delay(owd..owd)
        .with_late_bursts(32, 100, jit)
        .with_loss(loss_pm);
      let (ms_b, sent_b, lost_b, _) =
        run_bar_transfer(plan_burst, owd, packets, 2_000 + s, BarReceiver::Uncapped);
      burst_sum += ms_b;
      burst_wasted += sent_b.saturating_sub(u64::from(packets).saturating_add(lost_b));
    }

    let avg_ord = (ord_sum / seeds).max(1);
    let avg_jit = jit_sum / seeds;
    let avg_burst = burst_sum / seeds;
    let max_wasted = u64::from(packets) * seeds / 100;
    std::eprintln!(
      "UNDO_TIME_BAR {name}: ord={avg_ord}ms jit={avg_jit}ms ({:.3}x, wasted={jit_wasted}/{}) burst={avg_burst}ms ({:.3}x, wasted={burst_wasted}/{})",
      avg_jit as f64 / avg_ord as f64,
      u64::from(packets) * seeds,
      avg_burst as f64 / avg_ord as f64,
      u64::from(packets) * seeds,
    );

    if !cfg!(miri) {
      assert!(
        avg_jit * 100 <= avg_ord * max_ratio_pct,
        "{name} jitter: {avg_jit} ms exceeds {max_ratio_pct}% of in-order {avg_ord} ms"
      );
      assert!(
        avg_burst * 100 <= avg_ord * max_ratio_pct,
        "{name} bursts: {avg_burst} ms exceeds {max_ratio_pct}% of in-order {avg_ord} ms"
      );
      assert!(
        jit_wasted <= max_wasted,
        "{name} jitter wasted {jit_wasted} packets (> 1% limit {max_wasted})"
      );
      assert!(
        burst_wasted <= max_wasted,
        "{name} bursts wasted {burst_wasted} packets (> 1% limit {max_wasted})"
      );
    }
  }

  // Reordering bar over production `Received` on the two highest-disorder lines
  // (0% loss <= 1.15x, 0.1% loss <= 1.40x, zero packets refused).
  if !cfg!(miri) {
    let real_lines: &[(&str, u64, u64, u64, u16, u64)] = &[
      ("928M_10ms_0", 116_000_000, 5, 2, 0, 115),
      ("232M_50ms_0", 29_000_000, 25, 10, 0, 115),
      ("928M_10ms_0.1", 116_000_000, 5, 2, 1, 140),
      ("232M_50ms_0.1", 29_000_000, 25, 10, 1, 140),
    ];
    for &(name, rate, owd_ms, jit_ms, loss_pm, max_ratio_pct) in real_lines {
      let owd = Duration::from_millis(owd_ms);
      let jit = Duration::from_millis(jit_ms);
      let mut ord_sum = 0u64;
      let mut jit_sum = 0u64;
      let mut jit_wasted = 0u64;
      let mut total_refused = 0u64;
      for s in 0..seeds {
        let plan_ord = line::Plan::new()
          .with_rate(rate)
          .with_delay(owd..owd)
          .with_loss(loss_pm);
        let (ms_o, _, _, ref_o) =
          run_bar_transfer(plan_ord, owd, packets, 500 + s, BarReceiver::Real);
        ord_sum += ms_o;
        total_refused += ref_o;

        let plan_jit = line::Plan::new()
          .with_rate(rate)
          .with_delay(owd..owd + jit)
          .with_loss(loss_pm);
        let (ms_j, sent_j, lost_j, ref_j) =
          run_bar_transfer(plan_jit, owd, packets, 1_000 + s, BarReceiver::Real);
        jit_sum += ms_j;
        jit_wasted += sent_j.saturating_sub(u64::from(packets).saturating_add(lost_j));
        total_refused += ref_j;
      }
      let avg_ord = (ord_sum / seeds).max(1);
      let avg_jit = jit_sum / seeds;
      let max_wasted = u64::from(packets) * seeds / 100;
      std::eprintln!(
        "UNDO_TIME_REAL_RECEIVED {name}: ord={avg_ord}ms jit={avg_jit}ms ({:.3}x, wasted={jit_wasted}/{}, refused={total_refused})",
        avg_jit as f64 / avg_ord as f64,
        u64::from(packets) * seeds,
      );
      assert_eq!(
        total_refused, 0,
        "{name}: real Received refused {total_refused} good packets"
      );
      assert!(
        avg_jit * 100 <= avg_ord * max_ratio_pct,
        "{name}: real Received jitter {avg_jit} ms exceeds {max_ratio_pct}% of in-order {avg_ord} ms"
      );
      assert!(
        jit_wasted <= max_wasted,
        "{name}: real Received jitter wasted {jit_wasted} packets (> 1% limit {max_wasted})"
      );
    }
  }
}
