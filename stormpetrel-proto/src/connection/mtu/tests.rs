use core::time::Duration;
use std::vec::Vec;

use super::{
  Change, MTU_AGAIN, MTU_BURSTS, MTU_FULL, MTU_MOST, MTU_REST, MTU_STEP, MTU_TRIES, Mtu,
};
use crate::time::Time;

#[cfg(feature = "simulation")]
use crate::simulation::{
  MARK_MTU_FALLEN, MARK_MTU_GROWN, MARK_MTU_PROBE_ORPHANED_CLEARED, MARK_MTU_PROBE_RETRIED,
  MARK_MTU_REPROBE_AFTER_AGAIN, MARKS,
};

fn t_s(secs: u64) -> Time {
  Time::from_nanos(secs.saturating_mul(1_000_000_000))
}

fn t_ms(ms: u64) -> Time {
  Time::from_nanos(ms.saturating_mul(1_000_000))
}

fn ms(v: u64) -> Duration {
  Duration::from_millis(v)
}

#[cfg(feature = "simulation")]
fn check_ok(mtu: &Mtu) {
  assert_eq!(mtu.check(), Ok(()));
}

#[cfg(not(feature = "simulation"))]
fn check_ok(_mtu: &Mtu) {}

// ── Search state table rows ──────────────────────────────────────────────────

#[test]
fn row_not_begun_begun_sent_full_and_at_once() {
  let mut m = Mtu::new(0, MTU_MOST);
  assert_eq!(m.size(), 1_200);
  assert_eq!(m.owed(t_s(0)), None);

  // Without at_once: waits for MTU_FULL (10) calls to sent_full().
  m.begin(false);
  for _ in 0..(MTU_FULL - 1) {
    assert_eq!(m.owed(t_s(0)), None);
    m.sent_full();
  }
  assert_eq!(m.owed(t_s(0)), None);
  m.sent_full();
  // Top is tried first!
  assert_eq!(m.owed(t_s(0)), Some(MTU_MOST));
  check_ok(&m);

  // With at_once: owed immediately without sent_full().
  let mut m2 = Mtu::new(0, MTU_MOST);
  m2.begin(true);
  assert_eq!(m2.owed(t_s(0)), Some(MTU_MOST));
  check_ok(&m2);

  // Disabled or no range above 1,200: never emits probes.
  let mut m3 = Mtu::new(0, 1_200);
  m3.begin(true);
  assert_eq!(m3.owed(t_s(0)), None);
  assert_eq!(m3.look(t_s(0)), Change::None);
  assert_eq!(m3.owed(t_s(1_000)), None);
  check_ok(&m3);
}

#[test]
fn row_asked_acked_lost_retries_done_and_reprobe_after_mtu_again() {
  let mut m = Mtu::new(0, MTU_MOST);
  m.begin(true);

  // One probe at a time.
  assert_eq!(m.owed(t_s(0)), Some(1_452));
  m.asked(t_s(0), 10, 1_452);
  assert_eq!(m.owed(t_s(0)), None);

  // Delayed/mismatched probe ack for wrong number does not confirm 1,452.
  m.acked(9, 1_452, true);
  assert_eq!(m.size(), 1_200);
  assert_eq!(m.owed(t_s(0)), None);

  // Losing 1st and 2nd attempt retries the exact same size 1,452.
  m.lost(10, t_s(0), 1_452, true, ms(50));
  assert_eq!(m.look(t_s(1)), Change::None);
  assert_eq!(m.owed(t_s(1)), Some(1_452));
  m.asked(t_s(1), 11, 1_452);
  m.lost(11, t_s(1), 1_452, true, ms(50));
  assert_eq!(m.look(t_s(2)), Change::None);
  assert_eq!(m.owed(t_s(2)), Some(1_452));
  m.asked(t_s(2), 12, 1_452);

  // 3rd loss lowers high to 1,451; next probe is midpoint (1200 + 1451) / 2 = 1325.
  m.lost(12, t_s(2), 1_452, true, ms(50));
  assert_eq!(m.look(t_s(3)), Change::None);
  assert_eq!(m.owed(t_s(3)), Some(1_325));
  m.asked(t_s(3), 13, 1_325);
  m.acked(13, 1_325, true);
  assert_eq!(m.look(t_s(4)), Change::Grown);
  assert_eq!(m.size(), 1_325);

  // Continue converging on a 1,325-byte line: 1388, 1356, 1340 all fail 3x -> high=1339 (1339-1325=14 < 20 -> Done).
  let mut pn = 14u64;
  let mut now = 5u64;
  while let Some(sz) = m.owed(t_s(now)) {
    m.asked(t_s(now), pn, sz);
    m.lost(pn, t_s(now), sz, true, ms(50));
    let _ = m.look(t_s(now));
    pn += 1;
    now += 1;
  }
  let done_at = t_s(now - 1);
  // Before MTU_AGAIN (600s): no probes.
  assert_eq!(
    m.owed(done_at.saturating_add(Duration::from_secs(599))),
    None
  );
  // At MTU_AGAIN (600s): size < top so re-probing begins with top (1_452).
  let again_at = done_at.saturating_add(MTU_AGAIN);
  assert_eq!(m.owed(again_at), Some(1_452));
  assert_eq!(m.look(again_at), Change::None);
  assert_eq!(m.owed(again_at), Some(1_452));
  check_ok(&m);
}

#[test]
fn row_peer_most_clamps_mid_search_without_panic() {
  let mut m = Mtu::new(0, 1_500);
  m.begin(true);
  assert_eq!(m.owed(t_s(0)), Some(1_500));
  m.asked(t_s(0), 1, 1_500);

  // Peer advertises max_udp_payload_size = 1,350 mid-probe: clears oversized probe cleanly.
  m.peer_most(1_350);
  assert_eq!(m.size(), 1_200);
  assert_eq!(m.owed(t_s(1)), Some(1_350));
  m.asked(t_s(1), 2, 1_350);
  m.acked(2, 1_350, true);
  assert_eq!(m.look(t_s(2)), Change::Grown);
  assert_eq!(m.size(), 1_350);

  // Lowering below active size clamps size too (never above top, never below 1,200).
  m.peer_most(1_280);
  assert_eq!(m.size(), 1_280);
  m.peer_most(500);
  assert_eq!(m.size(), 1_200);
  check_ok(&m);
}

// ── Simulated line convergence & dynamic drop ────────────────────────────────

#[test]
fn simulated_line_every_mtu_1200_to_1500_converges_within_15_questions() {
  // Exact counts for MTU_MOST = 1,452: 1 for 1,452, 11 for 1,400.
  for (line_mtu, expected_q) in [(1_452u16, 1usize), (1_400u16, 11usize)] {
    let mut m = Mtu::new(0, MTU_MOST);
    m.begin(true);
    let mut pn = 1u64;
    let mut q = 0usize;
    while let Some(sz) = m.owed(t_s(pn)) {
      m.asked(t_s(pn), pn, sz);
      q += 1;
      if sz <= line_mtu {
        m.acked(pn, sz, true);
      } else {
        m.lost(pn, t_s(pn), sz, true, ms(50));
      }
      let _ = m.look(t_s(pn));
      pn += 1;
    }
    assert_eq!(q, expected_q, "line_mtu={line_mtu}");
    assert!(m.size() <= line_mtu);
    assert!(line_mtu - m.size() < MTU_STEP);
    check_ok(&m);
  }

  // Every single MTU from 1,200 to 1,500 converges to within MTU_STEP in <= 15 questions.
  for line_mtu in 1_200u16..=1_500u16 {
    let mut m = Mtu::new(0, 1_500);
    m.begin(true);
    let mut pn = 1u64;
    let mut q = 0usize;
    while let Some(sz) = m.owed(t_s(pn)) {
      m.asked(t_s(pn), pn, sz);
      q += 1;
      if sz <= line_mtu {
        m.acked(pn, sz, true);
      } else {
        m.lost(pn, t_s(pn), sz, true, ms(50));
      }
      let _ = m.look(t_s(pn));
      pn += 1;
      assert!(q <= 15, "line_mtu={line_mtu} exceeded 15 questions");
    }
    assert!(
      m.size() <= line_mtu,
      "line_mtu={line_mtu} size={}",
      m.size()
    );
    assert!(
      line_mtu - m.size() < MTU_STEP,
      "line_mtu={line_mtu} size={}",
      m.size()
    );
    check_ok(&m);
  }
}

#[test]
fn simulated_line_falls_from_1452_to_1300_behind_fourth_burst() {
  let mut m = Mtu::new(0, MTU_MOST);
  m.begin(true);
  let sz = m.owed(t_s(0)).unwrap();
  assert_eq!(sz, 1_452);
  m.asked(t_s(0), 1, sz);
  m.acked(1, sz, true);
  assert_eq!(m.look(t_s(1)), Change::Grown);
  assert_eq!(m.size(), 1_452);

  // Line drops to 1,300: 4 separate bursts (> 1 RTT apart) of lost 1,452-byte packets.
  let rtt = ms(50);
  for burst in 0u64..3 {
    let t = t_s(10 + burst);
    m.lost(10 + burst, t, 1_452, false, rtt);
    assert_eq!(
      m.look(t),
      Change::None,
      "burst {burst} should not trigger yet"
    );
    assert_eq!(m.size(), 1_452);
  }
  // 4th suspicious burst -> Fallen to 1,200, resting for MTU_REST (60s).
  let fall_at = t_s(13);
  m.lost(13, fall_at, 1_452, false, rtt);
  assert_eq!(m.look(fall_at), Change::Fallen);
  assert_eq!(m.size(), 1_200);
  assert_eq!(
    m.owed(fall_at.saturating_add(Duration::from_secs(59))),
    None
  );

  // After MTU_REST (60s), re-probing resumes and finds ~1,300 within MTU_STEP.
  let resume = fall_at.saturating_add(MTU_REST);
  let mut pn = 100u64;
  let mut t = resume;
  while let Some(psz) = m.owed(t) {
    m.asked(t, pn, psz);
    if psz <= 1_300 {
      m.acked(pn, psz, true);
    } else {
      m.lost(pn, t, psz, true, rtt);
    }
    let _ = m.look(t);
    pn += 1;
    t = t.saturating_add(ms(100));
  }
  assert!(m.size() <= 1_300 && 1_300 - m.size() < MTU_STEP);
  check_ok(&m);
}

// ── Three named false alarms ─────────────────────────────────────────────────

#[test]
fn false_alarm_steady_loss_of_five_percent_with_few_largest_packets() {
  let mut m = Mtu::new(0, MTU_MOST);
  m.begin(true);
  m.asked(t_s(0), 1, 1_452);
  m.acked(1, 1_452, true);
  assert_eq!(m.look(t_s(1)), Change::Grown);
  assert_eq!(m.size(), 1_452);

  // 2,000 packets at 5% uniform loss (1 in 20 lost); every 10th packet is 1,452
  // (others are 600 bytes). Periodic acked 1,452 packets clear prior bursts.
  let rtt = ms(50);
  for i in 2u64..2_002 {
    let now = t_ms(i * 20);
    let size = if i % 10 == 0 { 1_452 } else { 600 };
    let is_lost = (i.wrapping_mul(7) % 20) == 0;
    if is_lost {
      m.lost(i, now, size, false, rtt);
    } else {
      m.acked(i, size, false);
    }
    assert_ne!(m.look(now), Change::Fallen, "false alarm at packet {i}");
    assert_eq!(m.size(), 1_452);
  }
  check_ok(&m);
}

#[test]
fn false_alarm_lost_packets_of_exactly_1200_octets() {
  let mut m = Mtu::new(0, MTU_MOST);
  m.begin(true);
  m.asked(t_s(0), 1, 1_452);
  m.acked(1, 1_452, true);
  assert_eq!(m.look(t_s(1)), Change::Grown);
  assert_eq!(m.size(), 1_452);

  // 50 separate bursts of exactly 1,200-octet losses must never trigger Fallen.
  let rtt = ms(50);
  for i in 0u64..50 {
    let t = t_s(10 + i);
    m.lost(10 + i, t, 1_200, false, rtt);
    assert_eq!(m.look(t), Change::None);
    assert_eq!(m.size(), 1_452);
  }
  check_ok(&m);
}

#[test]
fn false_alarm_one_ack_with_four_old_holes_and_full_datagrams_behind_them() {
  let mut m = Mtu::new(0, MTU_MOST);
  m.begin(true);
  m.asked(t_s(0), 1, 1_452);
  m.acked(1, 1_452, true);
  assert_eq!(m.look(t_s(1)), Change::Grown);
  assert_eq!(m.size(), 1_452);

  // One ACK delivers 4 old lost bursts followed by acks of newer 1,452-byte packets
  // BEFORE look() is called. None of the 4 bursts remain suspicious!
  let rtt = ms(50);
  m.lost(10, t_s(2), 1_452, false, rtt);
  m.lost(20, t_s(3), 1_452, false, rtt);
  m.lost(30, t_s(4), 1_452, false, rtt);
  m.lost(40, t_s(5), 1_452, false, rtt);
  m.acked(41, 1_452, false);
  m.acked(42, 1_452, false);
  assert_eq!(m.look(t_s(6)), Change::None);
  assert_eq!(m.size(), 1_452);
  check_ok(&m);
}

// ── Regression tests for named mistakes ──────────────────────────────────────

#[test]
fn mistake_01_lost_waits_for_acked_before_look_decides() {
  // lost() must not decide Fallen before the same ACK's acked() delivers proof.
  let mut m = Mtu::new(0, MTU_MOST);
  m.begin(true);
  m.asked(t_s(0), 1, 1_452);
  m.acked(1, 1_452, true);
  let _ = m.look(t_s(1));

  let rtt = ms(50);
  m.lost(10, t_s(2), 1_452, false, rtt);
  m.lost(20, t_s(3), 1_452, false, rtt);
  m.lost(30, t_s(4), 1_452, false, rtt);
  m.lost(40, t_s(5), 1_452, false, rtt);
  m.acked(41, 1_452, false);
  assert_eq!(m.look(t_s(6)), Change::None);
  assert_eq!(m.size(), 1_452);
  check_ok(&m);
}

#[test]
fn mistake_02_top_is_tried_first() {
  // Top (1,452) must be tried first, not last.
  let mut m = Mtu::new(0, MTU_MOST);
  m.begin(true);
  assert_eq!(m.owed(t_s(0)), Some(MTU_MOST));
  check_ok(&m);
}

#[test]
fn mistake_03_lost_probe_does_not_count_as_burst() {
  // Lost MTU probes must never count as black-hole bursts.
  let mut m = Mtu::new(0, 1_500);
  m.begin(true);
  // First establish 1,400 as active size.
  m.asked(t_s(0), 1, 1_400);
  m.acked(1, 1_400, true);
  let _ = m.look(t_s(1));

  // Lose 6 separate probes (1s apart): must NEVER trigger black-hole Fallen!
  let rtt = ms(50);
  for i in 0u64..6 {
    let t = t_s(10 + i);
    m.asked(t, 10 + i, 1_500);
    m.lost(10 + i, t, 1_500, true, rtt);
    assert_ne!(m.look(t), Change::Fallen);
  }
  check_ok(&m);
}

#[test]
fn mistake_04_search_respects_peer_most() {
  // Search must never exceed peer's max_udp_payload_size.
  let mut m = Mtu::new(0, 1_452);
  m.peer_most(1_320);
  m.begin(true);
  assert_eq!(m.owed(t_s(0)), Some(1_320));
  check_ok(&m);
}

#[test]
fn mistake_05a_does_not_wait_forever_for_evicted_probe() {
  // Must not wait forever for a probe evicted from the recovery ring without fate.
  let mut m = Mtu::new(0, MTU_MOST);
  m.begin(true);
  let _ = m.look(t_s(0));
  m.asked(t_s(0), 10, MTU_MOST);
  // Advance past MTU_REST without reporting acked or lost for packet 10.
  let _ = m.look(t_s(61));
  assert!(m.owed(t_s(61)).is_some());
  check_ok(&m);
}

#[test]
fn mistake_05b_does_not_wait_forever_for_pre_back_probe() {
  // Must not wait forever for a probe sent before back(first) returned to this path.
  let mut m = Mtu::new(0, MTU_MOST);
  m.begin(true);
  m.asked(t_s(0), 10, MTU_MOST);
  m.back(50);
  assert!(m.owed(t_s(1)).is_some());
  check_ok(&m);
}

#[test]
fn a_living_size_never_hides_a_dead_one() {
  let rtt = ms(20);
  for ack_first in [true, false] {
    for (first_sz, second_sz) in [(1_452u16, 1_300u16), (1_300u16, 1_452u16)] {
      let mut m = Mtu::new(0, MTU_MOST);
      m.begin(true);
      m.asked(t_s(0), 1, 1_452);
      m.acked(1, 1_452, true);
      assert_eq!(m.look(t_s(1)), Change::Grown);
      assert_eq!(m.size(), 1_452);

      // Three separate 1,452-octet loss bursts (> 1 RTT apart).
      for k in 0u64..3 {
        let pn = 10 + k * 10;
        let t = t_s(10 + k);
        m.lost(pn, t, 1_452, false, rtt);
        assert_eq!(m.look(t), Change::None);
      }

      // Next event brings one dead 1,452 loss, one living 1,300 loss, and an ACK
      // for a later 1,300 packet. Regardless of loss or ACK order, the disproved
      // 1,300 burst must never displace one of the four suspicious 1,452 bursts.
      if ack_first {
        m.acked(42, 1_300, false);
        m.lost(40, t_s(13), first_sz, false, rtt);
        m.lost(41, t_s(14), second_sz, false, rtt);
      } else {
        m.lost(40, t_s(13), first_sz, false, rtt);
        m.lost(41, t_s(14), second_sz, false, rtt);
        m.acked(42, 1_300, false);
      }
      assert_eq!(
        m.look(t_s(15)),
        Change::Fallen,
        "ack_first={ack_first} order=({first_sz},{second_sz})"
      );
      assert_eq!(m.size(), 1_200);
      check_ok(&m);
    }
  }
}

#[test]
fn a_question_lives_a_whole_rest_from_when_it_went() {
  let mut m = Mtu::new(0, MTU_MOST);
  m.begin(true);
  assert_eq!(m.look(t_s(0)), Change::None);

  // Wait longer than MTU_REST before actually sending the probe at t = 61s.
  assert_eq!(m.owed(t_s(61)), Some(1_452));
  m.asked(t_s(61), 10, 1_452);

  // An unrelated look 1 ms later must NOT expire the fresh probe.
  assert_eq!(m.look(t_ms(61_001)), Change::None);
  assert_eq!(m.owed(t_ms(61_001)), None);

  // Still alive 1 ms before 61s + MTU_REST (121s), and its ACK confirms 1,452.
  assert_eq!(m.look(t_ms(120_999)), Change::None);
  assert_eq!(m.owed(t_ms(120_999)), None);
  m.acked(10, 1_452, true);
  assert_eq!(m.look(t_ms(120_999)), Change::Grown);
  assert_eq!(m.size(), 1_452);
  check_ok(&m);

  // Without an ACK, the probe lives until exactly sent_at + MTU_REST (121s).
  let mut m2 = Mtu::new(0, MTU_MOST);
  m2.begin(true);
  assert_eq!(m2.look(t_s(0)), Change::None);
  m2.asked(t_s(61), 20, 1_452);
  assert_eq!(m2.look(t_ms(120_999)), Change::None);
  assert_eq!(m2.owed(t_ms(120_999)), None);
  assert_eq!(m2.look(t_s(121)), Change::None);
  assert_eq!(m2.owed(t_s(121)), Some(1_326));
  check_ok(&m2);
}

#[test]
fn a_burst_is_never_longer_than_one_round_trip() {
  // Part 1: at RTT 10 ms, rising losses at 100, 109, and 118 ms span 18 ms
  // (> 1 RTT), so 118 ms starts a distinct burst behind two older bursts.
  let mut m = Mtu::new(0, MTU_MOST);
  m.begin(true);
  m.asked(t_s(0), 1, 1_452);
  m.acked(1, 1_452, true);
  assert_eq!(m.look(t_ms(1)), Change::Grown);
  m.lost(10, t_ms(10), 1_452, false, ms(10));
  m.lost(20, t_ms(50), 1_452, false, ms(10));
  assert_eq!(m.look(t_ms(60)), Change::None);
  m.lost(30, t_ms(100), 1_452, false, ms(10));
  m.lost(31, t_ms(109), 1_452, false, ms(10));
  m.lost(32, t_ms(118), 1_452, false, ms(10));
  assert_eq!(m.look(t_ms(120)), Change::Fallen);
  check_ok(&m);

  // Part 2: a lost packet joins ONLY the newest burst (never searching older
  // bursts to extend or revive an already-disproved earlier burst when RTT grows).
  let mut m2 = Mtu::new(0, MTU_MOST);
  m2.begin(true);
  m2.asked(t_s(0), 1, 1_452);
  m2.acked(1, 1_452, true);
  assert_eq!(m2.look(t_ms(1)), Change::Grown);

  // Two distinct bursts at 100 ms (pn 10) and 115 ms (pn 20) under 10 ms RTT.
  m2.lost(10, t_ms(100), 1_452, false, ms(10));
  m2.lost(20, t_ms(115), 1_452, false, ms(10));
  // Proof pn 15 disproves the older burst (pn 10), leaving only burst pn 20 suspicious.
  m2.acked(15, 1_452, false);
  // Under a wider 30 ms RTT, pn 30 at 130 ms must join the newest burst (115 ms),
  // never search back to 100 ms and revive the disproved burst.
  m2.lost(30, t_ms(130), 1_452, false, ms(30));
  // Two more distinct bursts make 3 suspicious bursts total (not 4).
  m2.lost(40, t_ms(200), 1_452, false, ms(10));
  m2.lost(50, t_ms(250), 1_452, false, ms(10));
  assert_eq!(m2.look(t_ms(300)), Change::None);
  assert_eq!(m2.size(), 1_452);
  check_ok(&m2);
}

#[test]
fn old_large_proofs_give_way_to_new_ones() {
  let rtt = ms(50);
  let mut m = Mtu::new(0, MTU_MOST);
  m.begin(true);
  m.asked(t_s(0), 1, 1_452);
  m.acked(1, 1_452, true);
  assert_eq!(m.look(t_s(1)), Change::Grown);
  assert_eq!(m.size(), 1_452);

  // Fill all four proof slots with descending sizes in rising packet-number order.
  m.acked(10, 1_452, false);
  m.acked(11, 1_451, false);
  m.acked(12, 1_450, false);
  m.acked(13, 1_449, false);
  assert_eq!(m.look(t_s(2)), Change::None);

  // Genuine fallback to 1,200 behind four 1,452 loss bursts.
  for k in 0u64..4 {
    m.lost(20 + k, t_s(10 + k), 1_452, false, rtt);
  }
  assert_eq!(m.look(t_s(15)), Change::Fallen);
  assert_eq!(m.size(), 1_200);

  // Wait MTU_REST and rediscover 1,325 (1,452 fails 3x, 1,325 succeeds).
  let mut t = t_s(15).saturating_add(MTU_REST);
  let mut pn = 40u64;
  for _ in 0..MTU_TRIES {
    assert_eq!(m.owed(t), Some(1_452));
    m.asked(t, pn, 1_452);
    m.lost(pn, t, 1_452, true, rtt);
    let _ = m.look(t);
    pn += 1;
    t = t.saturating_add(ms(100));
  }
  assert_eq!(m.owed(t), Some(1_325));
  m.asked(t, pn, 1_325);
  m.acked(pn, 1_325, true);
  assert_eq!(m.look(t), Change::Grown);
  assert_eq!(m.size(), 1_325);

  // Four isolated 1,325 losses where the newer 1,325 ACK arrives before the
  // older packet is declared lost (as in packet-threshold loss detection): new
  // proofs must displace the four old large proofs rather than being dropped.
  for k in 0u64..4 {
    let loss_pn = 100 + k * 10;
    let ack_pn = loss_pn + 1;
    let lt = t_s(100 + k * 2);
    let at = t_s(101 + k * 2);
    m.acked(ack_pn, 1_325, false);
    m.lost(loss_pn, lt, 1_325, false, rtt);
    assert_eq!(m.look(at), Change::None, "false fallback at burst {k}");
    assert_eq!(m.size(), 1_325);
  }

  // Also verify that if a fifth proof is OLDER than all four stored proofs,
  // the oldest (the newcomer itself) is dropped so newer smaller proofs stay intact.
  let mut m2 = Mtu::new(0, MTU_MOST);
  m2.begin(true);
  m2.asked(t_s(0), 1, 1_452);
  m2.acked(1, 1_452, true);
  assert_eq!(m2.look(t_s(1)), Change::Grown);
  m2.acked(50, 1_304, false);
  m2.acked(51, 1_303, false);
  m2.acked(52, 1_302, false);
  m2.acked(60, 1_301, false);
  // An older but larger proof (pn 20, size 1_452) must be dropped as the oldest,
  // not displace the newest smaller proof (pn 60, size 1_301).
  m2.acked(20, 1_452, false);
  // Bursts at pn 54..=57 (size 1,301) are covered only by pn 60 (1,301).
  m2.lost(54, t_s(10), 1_301, false, rtt);
  m2.lost(55, t_s(11), 1_301, false, rtt);
  m2.lost(56, t_s(12), 1_301, false, rtt);
  m2.lost(57, t_s(13), 1_301, false, rtt);
  assert_eq!(m2.look(t_s(14)), Change::None);
  check_ok(&m);
  check_ok(&m2);
}

#[test]
fn a_probe_that_arrives_ends_the_bursts_below_it() {
  let rtt = ms(50);

  // Part 1: an acknowledged search probe is a proof like any other and clears
  // earlier bursts whose packet numbers and sizes it covers.
  let mut m = Mtu::new(0, MTU_MOST);
  m.begin(true);
  let mut pn = 1u64;
  let mut now = 1u64;
  while let Some(sz) = m.owed(t_s(now)) {
    m.asked(t_s(now), pn, sz);
    if sz <= 1_325 {
      m.acked(pn, sz, true);
    } else {
      m.lost(pn, t_s(now), sz, true, rtt);
    }
    let _ = m.look(t_s(now));
    pn += 1;
    now += 1;
  }
  assert_eq!(m.size(), 1_325);
  let done_at = t_s(now - 1);

  // Three separate 1,325-octet loss bursts before re-probing.
  for k in 0u64..3 {
    let t = done_at.saturating_add(Duration::from_secs(10 + k));
    m.lost(100 + k * 10, t, 1_325, false, rtt);
    assert_eq!(m.look(t), Change::None);
  }

  // After MTU_AGAIN, a 1,452 search probe arrives and confirms 1,452.
  let again = done_at.saturating_add(MTU_AGAIN);
  assert_eq!(m.owed(again), Some(1_452));
  m.asked(again, 200, 1_452);
  m.acked(200, 1_452, true);
  assert_eq!(m.look(again), Change::Grown);
  assert_eq!(m.size(), 1_452);

  // One ordinary 1,452 loss afterwards is only burst #1 (not #4), because the
  // confirmed 1,452 probe disproved all three earlier 1,325 bursts.
  let after = again.saturating_add(Duration::from_secs(5));
  m.lost(210, after, 1_452, false, rtt);
  assert_eq!(m.look(after), Change::None);
  assert_eq!(m.size(), 1_452);
  check_ok(&m);

  // Part 2: acked() forgets disproved bursts immediately even if newer proofs
  // later push that proof out of the four-proof table before look() runs.
  let mut m2 = Mtu::new(0, MTU_MOST);
  m2.begin(true);
  m2.asked(t_s(0), 1, 1_452);
  m2.acked(1, 1_452, true);
  assert_eq!(m2.look(t_s(1)), Change::Grown);
  m2.lost(10, t_s(10), 1_300, false, rtt);
  m2.lost(20, t_s(11), 1_300, false, rtt);
  m2.lost(30, t_s(12), 1_300, false, rtt);
  m2.acked(31, 1_300, false);
  // Four newer smaller proofs displace (31, 1_300) before look().
  m2.acked(40, 1_250, false);
  m2.acked(41, 1_240, false);
  m2.acked(42, 1_230, false);
  m2.acked(43, 1_220, false);
  // One new 1,300 burst must NOT combine with the already-disproved three.
  m2.lost(50, t_s(13), 1_300, false, rtt);
  assert_eq!(m2.look(t_s(14)), Change::None);
  assert_eq!(m2.size(), 1_452);
  check_ok(&m2);
}

#[test]
fn a_gap_of_17_octets_is_tried_again_after_ten_minutes() {
  let rtt = ms(50);

  // Lose 1,452 three times, then ACK 1,325, 1,388, 1,419, and 1,435 so the
  // search finishes at 1,435 (17 octets below top = 1,452).
  let mut m = Mtu::new(0, MTU_MOST);
  m.begin(true);
  let mut pn = 1u64;
  let mut t = t_s(1);
  for _ in 0..MTU_TRIES {
    assert_eq!(m.owed(t), Some(1_452));
    m.asked(t, pn, 1_452);
    m.lost(pn, t, 1_452, true, rtt);
    assert_eq!(m.look(t), Change::None);
    pn += 1;
    t = t.saturating_add(Duration::from_secs(1));
  }
  let mut done_at = t;
  for expected in [1_325u16, 1_388, 1_419, 1_435] {
    assert_eq!(m.owed(t), Some(expected));
    m.asked(t, pn, expected);
    m.acked(pn, expected, true);
    assert_eq!(m.look(t), Change::Grown);
    done_at = t;
    pn += 1;
    t = t.saturating_add(Duration::from_secs(1));
  }
  assert_eq!(m.size(), 1_435);
  assert_eq!(m.owed(t), None);

  // After MTU_AGAIN (600 s), top = 1,452 MUST be tried despite the 17-octet gap,
  // even when look() runs before owed() and across probe retries.
  let again = done_at.saturating_add(MTU_AGAIN);
  assert_eq!(m.owed(again), Some(1_452));
  assert_eq!(m.look(again), Change::None);
  assert_eq!(m.owed(again), Some(1_452));
  // One lost try still retries 1,452; a subsequent ACK grows size to 1,452.
  m.asked(again, pn, 1_452);
  m.lost(pn, again, 1_452, true, rtt);
  let retry_at = again.saturating_add(Duration::from_secs(1));
  assert_eq!(m.look(retry_at), Change::None);
  assert_eq!(m.owed(retry_at), Some(1_452));
  pn += 1;
  m.asked(retry_at, pn, 1_452);
  m.acked(pn, 1_452, true);
  assert_eq!(m.look(retry_at), Change::Grown);
  assert_eq!(m.size(), 1_452);
  check_ok(&m);

  // If the 17-octet-gap top probe fails all 3 tries, the search finishes cleanly
  // into Done for another MTU_AGAIN.
  let mut m2 = Mtu::new(0, 1_217);
  m2.begin(true);
  for k in 0..MTU_TRIES {
    let ts = t_s(1 + u64::from(k));
    assert_eq!(m2.owed(ts), Some(1_217));
    m2.asked(ts, 10 + u64::from(k), 1_217);
    m2.lost(10 + u64::from(k), ts, 1_217, true, rtt);
    assert_eq!(m2.look(ts), Change::None);
  }
  assert_eq!(m2.owed(t_s(4)), None);
  assert_eq!(m2.owed(t_s(3).saturating_add(MTU_AGAIN)), Some(1_217));
  check_ok(&m2);
}

#[test]
fn a_small_loss_that_joins_the_newest_burst_hides_no_other() {
  let rtt = ms(10);
  let mut m = Mtu::new(0, MTU_MOST);
  m.begin(true);
  m.asked(t_ms(0), 1, 1_452);
  m.acked(1, 1_452, true);
  assert_eq!(m.look(t_ms(1)), Change::Grown);
  assert_eq!(m.size(), 1_452);

  // Three isolated suspicious 1,452-octet bursts.
  let mut pn = 10u64;
  let mut t = 100u64;
  for _ in 0..3 {
    m.lost(pn, t_ms(t), 1_452, false, rtt);
    assert_eq!(m.look(t_ms(t + 1)), Change::None);
    pn += 10;
    t += 100;
  }

  // In each event: one new 1,452 burst followed 20 ms later by another 1,452
  // loss that a 1,000-octet loss joins 1 ms later, plus a small ACK. The small
  // loss in the newest burst must never displace the fourth suspicious burst.
  let mut fell_at = None;
  for i in 0..1_000usize {
    pn += 10;
    t += 40;
    m.lost(pn, t_ms(t), 1_452, false, rtt);
    m.lost(pn + 1, t_ms(t + 20), 1_452, false, rtt);
    m.lost(pn + 2, t_ms(t + 21), 1_000, false, rtt);
    m.acked(pn + 3, 300, false);
    if m.look(t_ms(t + 22)) == Change::Fallen {
      fell_at = Some(i + 1);
      break;
    }
  }
  assert_eq!(fell_at, Some(1));
  assert_eq!(m.size(), 1_200);
  check_ok(&m);
}

#[test]
fn one_burst_of_two_sizes_in_two_events() {
  let rtt = ms(10);

  // Three earlier suspicious bursts, then one mixed-size burst (1,000 + 1,452
  // within 100 us) split across two events with look() in between: no false fall.
  let mut m = Mtu::new(0, MTU_MOST);
  m.begin(true);
  m.asked(t_ms(0), 1, 1_452);
  m.acked(1, 1_452, true);
  assert_eq!(m.look(t_ms(1)), Change::Grown);
  for k in 0u64..3 {
    let ts = 100_000 + k * 100_000; // microseconds
    m.lost(10 + k * 10, Time::from_nanos(ts * 1_000), 1_452, false, rtt);
    assert_eq!(m.look(Time::from_nanos((ts + 500) * 1_000)), Change::None);
  }
  let base_us = 400_000u64;
  m.lost(50, Time::from_nanos(base_us * 1_000), 1_000, false, rtt);
  assert_eq!(
    m.look(Time::from_nanos((base_us + 50) * 1_000)),
    Change::None
  );
  m.lost(
    51,
    Time::from_nanos((base_us + 100) * 1_000),
    1_452,
    false,
    rtt,
  );
  assert_eq!(
    m.look(Time::from_nanos((base_us + 200) * 1_000)),
    Change::None
  );
  assert_eq!(m.size(), 1_452);
  check_ok(&m);

  // Both orders of the mixed-size burst's two halves across two events behind
  // two earlier suspicious bursts, followed by one later 1,452 burst: only
  // three suspicious bursts in total, never four.
  for (first_sz, second_sz) in [(1_000u16, 1_452u16), (1_452u16, 1_000u16)] {
    let mut m2 = Mtu::new(0, MTU_MOST);
    m2.begin(true);
    m2.asked(t_ms(0), 1, 1_452);
    m2.acked(1, 1_452, true);
    assert_eq!(m2.look(t_ms(1)), Change::Grown);
    for k in 0u64..2 {
      let ts = 100_000 + k * 100_000;
      m2.lost(10 + k * 10, Time::from_nanos(ts * 1_000), 1_452, false, rtt);
      assert_eq!(m2.look(Time::from_nanos((ts + 500) * 1_000)), Change::None);
    }
    let b_us = 300_000u64;
    m2.lost(40, Time::from_nanos(b_us * 1_000), first_sz, false, rtt);
    assert_eq!(
      m2.look(Time::from_nanos((b_us + 50) * 1_000)),
      Change::None,
      "order=({first_sz},{second_sz}) after first half"
    );
    m2.lost(
      41,
      Time::from_nanos((b_us + 100) * 1_000),
      second_sz,
      false,
      rtt,
    );
    assert_eq!(
      m2.look(Time::from_nanos((b_us + 200) * 1_000)),
      Change::None,
      "order=({first_sz},{second_sz}) after second half"
    );
    m2.lost(
      50,
      Time::from_nanos((b_us + 100_000) * 1_000),
      1_452,
      false,
      rtt,
    );
    assert_eq!(
      m2.look(Time::from_nanos((b_us + 100_500) * 1_000)),
      Change::None,
      "order=({first_sz},{second_sz}) after third suspicious burst"
    );
    assert_eq!(m2.size(), 1_452);
    check_ok(&m2);
  }

  // An open burst disproved by acked() keeps its least at 1,200 and stays open
  // across look(), so another 1,452 loss in the same RTT does not create a 4th burst.
  let mut m3 = Mtu::new(0, MTU_MOST);
  m3.begin(true);
  m3.asked(t_ms(0), 1, 1_452);
  m3.acked(1, 1_452, true);
  assert_eq!(m3.look(t_ms(1)), Change::Grown);
  for k in 0u64..3 {
    let ts = 100_000 + k * 100_000;
    m3.lost(10 + k * 10, Time::from_nanos(ts * 1_000), 1_452, false, rtt);
    assert_eq!(m3.look(Time::from_nanos((ts + 500) * 1_000)), Change::None);
  }
  let c_us = 400_000u64;
  m3.lost(50, Time::from_nanos(c_us * 1_000), 1_452, false, rtt);
  m3.acked(51, 1_452, false);
  assert_eq!(m3.look(Time::from_nanos((c_us + 50) * 1_000)), Change::None);
  m3.lost(
    52,
    Time::from_nanos((c_us + 100) * 1_000),
    1_452,
    false,
    rtt,
  );
  assert_eq!(
    m3.look(Time::from_nanos((c_us + 200) * 1_000)),
    Change::None
  );
  assert_eq!(m3.size(), 1_452);
  check_ok(&m3);
}

#[test]
fn looking_more_often_changes_nothing() {
  const DT_MS: [u64; 5] = [0, 1, 5, 12, 40];
  const LOSS_SIZES: [u16; 6] = [300, 1_000, 1_200, 1_201, 1_300, 1_452];
  const ACK_SIZES: [u16; 4] = [300, 1_201, 1_300, 1_452];
  const PROBE_ACKS: [u16; 4] = [0, 1_201, 1_300, 1_452];
  let rtt = ms(10);
  let seeds: u64 = if cfg!(miri) { 64 } else { 60_000 };

  #[derive(Copy, Clone)]
  enum Ev {
    Lost(u64, u64, u16),
    Acked(u64, u16),
  }

  let mut events = Vec::with_capacity(80);
  let mut cuts = Vec::with_capacity(80);

  for seed in 0..seeds {
    let mut rng = Rng((seed + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0xbf58_476d_1ce4_e5b9);
    events.clear();
    cuts.clear();

    let count = 5 + rng.range(56) as usize;
    let mut n = 10u64;
    let mut t_ms_val = 100u64;
    for _ in 0..count {
      n += 1 + rng.range(3);
      t_ms_val += DT_MS[rng.range(5) as usize];
      let lz = LOSS_SIZES[rng.range(6) as usize];
      events.push(Ev::Lost(n, t_ms_val, lz));
      cuts.push(rng.range(10) < 3);
      if rng.range(4) == 0 {
        let ack_pn = n.saturating_add(rng.range(7)).saturating_sub(4);
        let az = ACK_SIZES[rng.range(4) as usize];
        events.push(Ev::Acked(ack_pn, az));
        cuts.push(rng.range(10) < 3);
      }
    }

    let make_mtu = || {
      let mut m = Mtu::new(0, MTU_MOST);
      m.begin(true);
      m.asked(t_ms(0), 1, 1_452);
      m.acked(1, 1_452, true);
      assert_eq!(m.look(t_ms(1)), Change::Grown);
      m
    };

    let mut m_whole = make_mtu();
    let mut m_split = make_mtu();

    for &ev in &events {
      match ev {
        Ev::Lost(pn, ts, sz) => m_whole.lost(pn, t_ms(ts), sz, false, rtt),
        Ev::Acked(pn, sz) => m_whole.acked(pn, sz, false),
      }
    }
    let whole_fell = m_whole.look(t_ms(t_ms_val + 1)) == Change::Fallen;

    let mut split_fell = false;
    let mut cur_t = 100u64;
    for (idx, &ev) in events.iter().enumerate() {
      match ev {
        Ev::Lost(pn, ts, sz) => {
          cur_t = ts;
          m_split.lost(pn, t_ms(ts), sz, false, rtt);
        }
        Ev::Acked(pn, sz) => m_split.acked(pn, sz, false),
      }
      if cuts[idx] && m_split.look(t_ms(cur_t)) == Change::Fallen {
        split_fell = true;
        break;
      }
    }
    if !split_fell {
      split_fell = m_split.look(t_ms(t_ms_val + 1)) == Change::Fallen;
    }

    assert!(
      !(whole_fell && !split_fell),
      "seed={seed}: looking more often lost a black-hole fall"
    );

    if !whole_fell && !split_fell {
      let probe_sz = PROBE_ACKS[(seed % 4) as usize];
      if probe_sz > 0 {
        m_whole.acked(n + 5, probe_sz, false);
        m_split.acked(n + 5, probe_sz, false);
      }
      let mut extra_whole = 0u32;
      let mut extra_split = 0u32;
      let mut tail_pn = n + 20;
      let mut tail_t = t_ms_val + 100;
      for k in 1..=5u32 {
        if extra_whole == 0 {
          m_whole.lost(tail_pn, t_ms(tail_t), 1_452, false, rtt);
          if m_whole.look(t_ms(tail_t + 1)) == Change::Fallen {
            extra_whole = k;
          }
        }
        if extra_split == 0 {
          m_split.lost(tail_pn, t_ms(tail_t), 1_452, false, rtt);
          if m_split.look(t_ms(tail_t + 1)) == Change::Fallen {
            extra_split = k;
          }
        }
        tail_pn += 10;
        tail_t += 100;
      }
      assert_eq!(
        extra_whole, extra_split,
        "seed={seed} probe_sz={probe_sz}: remaining suspicious bursts diverged"
      );
    }
  }
}

#[test]
fn a_proof_counts_in_either_order() {
  let rtt = ms(10);
  let setup = || {
    let mut m = Mtu::new(0, MTU_MOST);
    m.begin(true);
    m.asked(t_ms(0), 1, 1_452);
    m.acked(1, 1_452, true);
    assert_eq!(m.look(t_ms(1)), Change::Grown);
    for (i, pn) in [2u64, 4, 6].into_iter().enumerate() {
      let at = t_ms(100 + (i as u64) * 100);
      m.lost(pn, at, 1_452, false, rtt);
      assert_eq!(m.look(t_ms(101 + (i as u64) * 100)), Change::None);
    }
    m
  };

  // Proof arrives first, then loss, then four smaller proofs evict proof 11.
  let mut proof_first = setup();
  proof_first.acked(11, 1_400, false);
  proof_first.lost(10, t_ms(400), 1_400, false, rtt);
  proof_first.acked(12, 1_399, false);
  proof_first.acked(13, 1_398, false);
  proof_first.acked(14, 1_397, false);
  proof_first.acked(15, 1_396, false);
  assert_eq!(proof_first.look(t_ms(401)), Change::None);
  assert_eq!(proof_first.size(), 1_452);
  check_ok(&proof_first);

  // Loss arrives first, then proof 11, then the same four smaller proofs.
  let mut loss_first = setup();
  loss_first.lost(10, t_ms(400), 1_400, false, rtt);
  loss_first.acked(11, 1_400, false);
  loss_first.acked(12, 1_399, false);
  loss_first.acked(13, 1_398, false);
  loss_first.acked(14, 1_397, false);
  loss_first.acked(15, 1_396, false);
  assert_eq!(loss_first.look(t_ms(401)), Change::None);
  assert_eq!(loss_first.size(), 1_452);
  check_ok(&loss_first);

  // Held proof disproves the open burst when a second loss grows it to <= 1,400.
  let mut grow_case = setup();
  grow_case.acked(11, 1_400, false);
  grow_case.lost(8, t_ms(400), 1_452, false, rtt);
  grow_case.lost(10, t_ms(405), 1_400, false, rtt);
  grow_case.acked(12, 1_399, false);
  grow_case.acked(13, 1_398, false);
  grow_case.acked(14, 1_397, false);
  grow_case.acked(15, 1_396, false);
  assert_eq!(grow_case.look(t_ms(406)), Change::None);
  assert_eq!(grow_case.size(), 1_452);
  check_ok(&grow_case);
}

#[test]
fn a_question_that_nobody_settles_is_asked_again_behind_a_minute() {
  let rtt = ms(20);

  // Without any look(), owed() sees that MTU_REST has elapsed since asked().
  let mut m = Mtu::new(0, MTU_MOST);
  m.begin(true);
  assert_eq!(m.owed(t_s(10)), Some(1_452));
  m.asked(t_s(10), 1, 1_452);
  assert_eq!(m.owed(t_ms(69_999)), None);
  assert_eq!(m.owed(t_s(70)), Some(1_326));
  check_ok(&m);

  // Re-asking after MTU_REST without calling look() resets tries to 0:
  // after 2 losses of 1,326 (tries = 2), a third 1,326 probe that expires
  // silently allows a fresh 1,326 probe whose first loss does NOT lower high.
  let mut m2 = Mtu::new(0, MTU_MOST);
  m2.begin(true);
  for k in 0..MTU_TRIES {
    let ts = t_s(1 + u64::from(k));
    m2.asked(ts, 1 + u64::from(k), 1_452);
    m2.lost(1 + u64::from(k), ts, 1_452, true, rtt);
  }
  assert_eq!(m2.owed(t_s(5)), Some(1_325));
  m2.asked(t_s(5), 10, 1_325);
  m2.lost(10, t_s(5), 1_325, true, rtt);
  m2.asked(t_s(6), 11, 1_325);
  m2.lost(11, t_s(6), 1_325, true, rtt);
  // Third attempt is sent at t = 10 s and never settled.
  assert_eq!(m2.owed(t_s(10)), Some(1_325));
  m2.asked(t_s(10), 12, 1_325);
  assert_eq!(m2.owed(t_ms(69_999)), None);
  assert_eq!(m2.owed(t_s(70)), Some(1_325));
  // Calling asked() directly after the minute clears tries to 0.
  m2.asked(t_s(70), 13, 1_325);
  m2.lost(13, t_s(71), 1_325, true, rtt);
  assert_eq!(m2.owed(t_s(71)), Some(1_325));
  check_ok(&m2);

  // A late ACK arriving after the minute (before any new asked/look) still confirms size.
  let mut m3 = Mtu::new(0, MTU_MOST);
  m3.begin(true);
  m3.asked(t_s(10), 1, 1_452);
  assert_eq!(m3.owed(t_s(71)), Some(1_326));
  m3.acked(1, 1_452, true);
  assert_eq!(m3.size(), 1_452);
  assert_eq!(m3.look(t_s(71)), Change::Grown);
  check_ok(&m3);
}

// ── Simulation marks & canonical digest ──────────────────────────────────────

#[cfg(feature = "simulation")]
#[test]
fn all_five_mtu_marks_are_reachable_and_named() {
  let mut seen: u128 = 0;

  let mut m = Mtu::new(0, MTU_MOST);
  m.begin(true);
  let _ = m.look(t_s(0));
  // 1. probe_retried
  m.asked(t_s(0), 1, 1_452);
  m.lost(1, t_s(0), 1_452, true, ms(50));
  let _ = m.look(t_s(1));
  // 2. probe_orphaned_cleared
  m.asked(t_s(1), 2, 1_452);
  let _ = m.look(t_s(62));
  // 3. grown
  m.asked(t_s(62), 3, 1_452);
  m.acked(3, 1_452, true);
  assert_eq!(m.look(t_s(63)), Change::Grown);
  // 4. fallen + 5. reprobe_after_again (resting -> ready)
  for b in 0u64..4 {
    m.lost(10 + b, t_s(70 + b), 1_452, false, ms(50));
  }
  assert_eq!(m.look(t_s(75)), Change::Fallen);
  let _ = m.look(t_s(135)); // 75 + 60s MTU_REST -> reprobe

  seen |= m.marks();
  assert_eq!(m.marks(), 0);
  let all = MARK_MTU_GROWN
    | MARK_MTU_FALLEN
    | MARK_MTU_PROBE_RETRIED
    | MARK_MTU_REPROBE_AFTER_AGAIN
    | MARK_MTU_PROBE_ORPHANED_CLEARED;
  assert_eq!(seen & all, all);

  for bit in [
    MARK_MTU_GROWN,
    MARK_MTU_FALLEN,
    MARK_MTU_PROBE_RETRIED,
    MARK_MTU_REPROBE_AFTER_AGAIN,
    MARK_MTU_PROBE_ORPHANED_CLEARED,
  ] {
    let idx = bit.trailing_zeros() as usize;
    assert!(MARKS[idx].starts_with("mtu."), "idx={idx}");
  }
}

#[cfg(feature = "simulation")]
#[test]
fn digest_is_deterministic_and_sensitive_to_state() {
  let mut a = Mtu::new(0, MTU_MOST);
  let mut b = Mtu::new(0, MTU_MOST);
  assert_eq!(a.digest(), b.digest());
  a.begin(true);
  assert_ne!(a.digest(), b.digest());
  b.begin(true);
  assert_eq!(a.digest(), b.digest());
}

// ── Independent second model (10,000 seeds × 200 steps) ──────────────────────

struct Rng(u64);

impl Rng {
  fn next(&mut self) -> u64 {
    let mut x = self.0;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    self.0 = x;
    x
  }

  fn range(&mut self, upper: u64) -> u64 {
    self.next() % upper
  }
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum ModelPhase {
  NotBegun,
  Begun,
  Ready,
  Asked,
  Done,
  Resting,
}

#[derive(Copy, Clone)]
struct ModelBurst {
  begun: Time,
  last: u64,
  least: u16,
}

struct ReferenceMtu {
  first: u64,
  size: u16,
  our_most: u16,
  peer_most: u16,
  high: u16,
  phase: ModelPhase,
  tries: u8,
  tried_top: bool,
  full_sent: u8,
  probe_number: u64,
  probe_size: u16,
  probe_asked_at: Time,
  wait_until: Time,
  grown: bool,
  open: Option<ModelBurst>,
  bursts: Vec<ModelBurst>,
  proofs: Vec<(u64, u16)>,
}

impl ReferenceMtu {
  fn new(first: u64, most: u16) -> Self {
    let clamped = most.max(1_200);
    Self {
      first,
      size: 1_200,
      our_most: clamped,
      peer_most: u16::MAX,
      high: clamped,
      phase: ModelPhase::NotBegun,
      tries: 0,
      tried_top: false,
      full_sent: 0,
      probe_number: 0,
      probe_size: 0,
      probe_asked_at: Time::from_nanos(0),
      wait_until: Time::from_nanos(0),
      grown: false,
      open: None,
      bursts: Vec::new(),
      proofs: Vec::new(),
    }
  }

  fn probe_expired(&self, now: Time) -> bool {
    self.phase == ModelPhase::Asked && now >= self.probe_asked_at.saturating_add(MTU_REST)
  }

  fn top(&self) -> u16 {
    self.our_most.min(self.peer_most).max(1_200)
  }

  fn peer_most(&mut self, octets: u64) {
    self.peer_most = octets.clamp(1_200, u64::from(u16::MAX)) as u16;
    let t = self.top();
    self.high = self.high.min(t);
    self.size = self.size.min(t);
    if self.phase == ModelPhase::Asked && self.probe_size > t {
      self.phase = ModelPhase::Ready;
      self.tries = 0;
      self.probe_size = 0;
      self.tried_top = false;
      self.probe_asked_at = Time::from_nanos(0);
    }
  }

  fn back(&mut self, first: u64) {
    self.first = first;
    self.open = None;
    self.bursts.clear();
    self.proofs.clear();
    if self.phase == ModelPhase::Asked {
      self.phase = ModelPhase::Ready;
      self.tries = 0;
      self.probe_size = 0;
      self.probe_asked_at = Time::from_nanos(0);
    }
  }

  fn begin(&mut self, at_once: bool) {
    match self.phase {
      ModelPhase::NotBegun => {
        self.high = self.top();
        self.tries = 0;
        self.full_sent = 0;
        self.tried_top = false;
        self.phase = if at_once {
          ModelPhase::Ready
        } else {
          ModelPhase::Begun
        };
      }
      ModelPhase::Begun if at_once => {
        self.high = self.top();
        self.tries = 0;
        self.tried_top = false;
        self.phase = ModelPhase::Ready;
      }
      _ => {}
    }
  }

  fn next_size(&self, high: u16, tried_top: bool, tries: u8, top: u16) -> Option<u16> {
    let bh = high.min(top);
    if self.size >= bh {
      return None;
    }
    if !tried_top {
      return Some(top);
    }
    if tries > 0 && self.probe_size > self.size && self.probe_size <= bh {
      return Some(self.probe_size);
    }
    if bh.saturating_sub(self.size) < MTU_STEP {
      return None;
    }
    let mid = self.size + (bh - self.size) / 2;
    (mid > self.size && mid <= bh).then_some(mid)
  }

  fn owed(&self, now: Time) -> Option<u16> {
    let t = self.top();
    match self.phase {
      ModelPhase::NotBegun | ModelPhase::Begun => None,
      ModelPhase::Asked => {
        if self.probe_expired(now) {
          self.next_size(self.high, self.tried_top, 0, t)
        } else {
          None
        }
      }
      ModelPhase::Ready => self.next_size(self.high, self.tried_top, self.tries, t),
      ModelPhase::Done | ModelPhase::Resting => {
        if self.size < t && now >= self.wait_until {
          self.next_size(t, false, 0, t)
        } else {
          None
        }
      }
    }
  }

  fn asked(&mut self, now: Time, number: u64, size: u16) {
    let t = self.top();
    let bounded = size.clamp(1_200, t);
    if self.probe_expired(now) {
      self.tries = 0;
    } else if matches!(self.phase, ModelPhase::Done | ModelPhase::Resting) {
      self.high = t;
      self.tries = 0;
      self.tried_top = false;
    }
    if bounded == t {
      self.tried_top = true;
    }
    self.probe_number = number;
    self.probe_size = bounded;
    self.probe_asked_at = now;
    self.phase = ModelPhase::Asked;
  }

  fn sent_full(&mut self) {
    if self.phase == ModelPhase::Begun {
      self.full_sent = self.full_sent.saturating_add(1);
      if self.full_sent >= MTU_FULL {
        self.high = self.top();
        self.tries = 0;
        self.tried_top = false;
        self.phase = ModelPhase::Ready;
      }
    }
  }

  fn apply_proof(&mut self, number: u64, size: u16) {
    if let Some(ref mut ob) = self.open
      && number > ob.last
      && size >= ob.least
    {
      ob.least = 1_200;
    }
    self
      .bursts
      .retain(|b| !(number > b.last && size >= b.least));
    if self
      .proofs
      .iter()
      .any(|&(pn, ps)| pn >= number && ps >= size)
    {
      return;
    }
    self
      .proofs
      .retain(|&(pn, ps)| !(pn <= number && ps <= size));
    if self.proofs.len() < 4 {
      self.proofs.push((number, size));
    } else {
      let mut oldest_idx = None;
      let mut min_n = number;
      for (idx, &(pn, _)) in self.proofs.iter().enumerate() {
        if pn < min_n {
          min_n = pn;
          oldest_idx = Some(idx);
        }
      }
      if let Some(idx) = oldest_idx {
        self.proofs[idx] = (number, size);
      }
    }
  }

  fn acked(&mut self, number: u64, size: u16, is_probe: bool) {
    if self.phase == ModelPhase::Asked && number == self.probe_number {
      let confirmed = size.min(self.probe_size).min(self.top());
      if confirmed > self.size {
        self.size = confirmed;
        if self.high < self.size {
          self.high = self.size;
        }
        self.grown = true;
      }
      self.tries = 0;
      self.probe_size = 0;
      self.probe_asked_at = Time::from_nanos(0);
      self.phase = ModelPhase::Ready;
      if number >= self.first && confirmed > 1_200 {
        self.apply_proof(number, confirmed);
      }
      return;
    }
    if is_probe || number < self.first || size <= 1_200 {
      return;
    }
    self.apply_proof(number, size);
  }

  fn lost(&mut self, number: u64, at: Time, size: u16, is_probe: bool, rtt: Duration) {
    if self.phase == ModelPhase::Asked && number == self.probe_number {
      self.tries += 1;
      self.probe_asked_at = Time::from_nanos(0);
      if self.tries >= MTU_TRIES {
        self.high = self.probe_size.saturating_sub(1).max(self.size);
        self.tries = 0;
        self.probe_size = 0;
      }
      self.phase = ModelPhase::Ready;
      return;
    }
    if is_probe || number < self.first {
      return;
    }
    let mut grew = false;
    if let Some(ref mut ob) = self.open {
      if at <= ob.begun.saturating_add(rtt) {
        ob.last = ob.last.max(number);
        ob.least = ob.least.min(size);
        grew = true;
      } else {
        let closed = *ob;
        self.open = None;
        let proofs = self.proofs.clone();
        let sus = |b: ModelBurst| {
          b.least > 1_200 && !proofs.iter().any(|&(pn, ps)| pn > b.last && ps >= b.least)
        };
        self.bursts.retain(|&b| sus(b));
        if sus(closed) {
          self.bursts.push(closed);
          if self.bursts.len() > 4 {
            let mut drop_idx = 0usize;
            for (idx, b) in self.bursts.iter().enumerate().skip(1) {
              let cur = self.bursts[drop_idx];
              if b.least < cur.least || (b.least == cur.least && b.last < cur.last) {
                drop_idx = idx;
              }
            }
            self.bursts.remove(drop_idx);
          }
        }
      }
    }
    if !grew {
      self.open = Some(ModelBurst {
        begun: at,
        last: number,
        least: size,
      });
    }
    if let Some(ref mut ob) = self.open
      && (ob.least <= 1_200
        || self
          .proofs
          .iter()
          .any(|&(pn, ps)| pn > ob.last && ps >= ob.least))
    {
      ob.least = ob.least.min(1_200);
    }
  }

  fn look(&mut self, now: Time) -> Change {
    if self.probe_expired(now) {
      self.phase = ModelPhase::Ready;
      self.tries = 0;
      self.probe_size = 0;
      self.probe_asked_at = Time::from_nanos(0);
    }
    let proofs = self.proofs.clone();
    let sus = |b: ModelBurst| {
      b.least > 1_200 && !proofs.iter().any(|&(pn, ps)| pn > b.last && ps >= b.least)
    };
    self.bursts.retain(|&b| sus(b));
    let open_sus = usize::from(self.open.is_some_and(sus));
    if self.bursts.len() + open_sus > MTU_BURSTS {
      self.grown = false;
      self.probe_asked_at = Time::from_nanos(0);
      self.size = 1_200;
      self.high = self.top();
      self.tries = 0;
      self.probe_size = 0;
      self.tried_top = false;
      self.bursts.clear();
      self.open = None;
      if self.phase != ModelPhase::NotBegun {
        self.phase = ModelPhase::Resting;
        self.wait_until = now.saturating_add(MTU_REST);
      }
      return Change::Fallen;
    }
    let t = self.top();
    match self.phase {
      ModelPhase::Ready
        if self
          .next_size(self.high, self.tried_top, self.tries, t)
          .is_none() =>
      {
        self.phase = ModelPhase::Done;
        self.wait_until = now.saturating_add(MTU_AGAIN);
      }
      ModelPhase::Done | ModelPhase::Resting if self.size < t && now >= self.wait_until => {
        self.phase = ModelPhase::Ready;
        self.high = t;
        self.tries = 0;
        self.probe_size = 0;
        self.tried_top = false;
      }
      _ => {}
    }
    if self.grown {
      self.grown = false;
      Change::Grown
    } else {
      Change::None
    }
  }
}

#[test]
fn second_model_equivalence_over_ten_thousand_seeds() {
  let seeds: u64 = if cfg!(miri) { 64 } else { 10_000 };
  let steps: usize = if cfg!(miri) { 40 } else { 200 };

  for seed in 1..=seeds {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x369d_ea0f_31a5_3f85);
    let most = (1_200 + rng.range(400)) as u16;
    let first = rng.range(10);
    let mut real = Mtu::new(first, most);
    let mut model = ReferenceMtu::new(first, most);
    let mut now_ns = 1_000_000u64;
    let mut cur_first = first;
    let mut next_pn = first;
    let mut last_lost_pn: Option<u64> = None;
    let mut last_lost_at_ns = 0u64;

    for step in 0..steps {
      now_ns = now_ns.saturating_add(rng.range(4_000_000_000));
      let now = Time::from_nanos(now_ns);
      let sz = (1_180 + rng.range(400)) as u16;
      let is_probe = rng.range(4) == 0;

      match rng.range(9) {
        0 => {
          let pm = 1_150 + rng.range(500);
          real.peer_most(pm);
          model.peer_most(pm);
        }
        1 => {
          if rng.range(4) == 0 {
            next_pn += 1;
            cur_first = next_pn;
            last_lost_pn = None;
            last_lost_at_ns = 0;
            real.back(next_pn);
            model.back(next_pn);
          }
        }
        2 => {
          let at_once = rng.range(2) == 0;
          real.begin(at_once);
          model.begin(at_once);
        }
        3 => {
          let ro = real.owed(now);
          let mo = model.owed(now);
          assert_eq!(ro, mo, "seed={seed} step={step}");
          if let Some(psz) = ro {
            let pn = next_pn;
            next_pn += 1;
            real.asked(now, pn, psz);
            model.asked(now, pn, psz);
          }
        }
        4 => {
          real.sent_full();
          model.sent_full();
        }
        5 => {
          let pn = if rng.range(2) == 0 && model.phase == ModelPhase::Asked {
            model.probe_number
          } else {
            next_pn.saturating_sub(rng.range(8))
          };
          real.acked(pn, sz, is_probe);
          model.acked(pn, sz, is_probe);
        }
        6 => {
          let rtt = ms(rng.range(100) + 1);
          if is_probe {
            let pn = if rng.range(2) == 0 && model.phase == ModelPhase::Asked {
              model.probe_number
            } else {
              next_pn.saturating_sub(rng.range(8))
            };
            let sent_at = Time::from_nanos(now_ns.saturating_sub(rng.range(200_000_000)));
            real.lost(pn, sent_at, sz, true, rtt);
            model.lost(pn, sent_at, sz, true, rtt);
          } else if cur_first > 0 && rng.range(8) == 0 {
            let pn = rng.range(cur_first);
            let sent_at = Time::from_nanos(now_ns.saturating_sub(rng.range(200_000_000)));
            real.lost(pn, sent_at, sz, false, rtt);
            model.lost(pn, sent_at, sz, false, rtt);
          } else {
            let pn = match last_lost_pn {
              Some(prev) => prev.max(cur_first) + 1 + rng.range(3),
              None => cur_first + rng.range(3),
            };
            let sent_at_ns = last_lost_at_ns
              .saturating_add(rng.range(400_000_000))
              .min(now_ns);
            last_lost_pn = Some(pn);
            last_lost_at_ns = sent_at_ns;
            next_pn = next_pn.max(pn + 1);
            let sent_at = Time::from_nanos(sent_at_ns);
            real.lost(pn, sent_at, sz, false, rtt);
            model.lost(pn, sent_at, sz, false, rtt);
          }
        }
        _ => {
          assert_eq!(real.look(now), model.look(now), "seed={seed} step={step}");
        }
      }

      check_ok(&real);
      assert_eq!(real.size(), model.size, "seed={seed} step={step}");
      assert_eq!(real.owed(now), model.owed(now), "seed={seed} step={step}");
    }
  }
}
