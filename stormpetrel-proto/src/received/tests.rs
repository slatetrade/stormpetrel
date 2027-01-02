use core::time::Duration;
use std::{
  collections::{BTreeMap, BTreeSet},
  vec::Vec,
};

use crate::{
  frame::{AckRange, Frame, decode_frame},
  time::Time,
};

#[cfg(feature = "simulation")]
use crate::simulation::{
  MARK_RECEIVED_BELOW_WINDOW, MARK_RECEIVED_CUT, MARK_RECEIVED_HELD_BACK, MARK_RECEIVED_PASSED_OVER,
};

use super::*;

#[test]
fn in_order_merging_and_ack_write() {
  let mut rx = Received::new(Space::Data);
  let t0 = Time::from_nanos(10_000_000);
  assert!(rx.is_new(0));
  assert!(rx.insert(t0, 0, true, EcnCodepoint::Ect0));
  assert!(!rx.is_new(0));
  assert!(!rx.insert(t0, 0, true, EcnCodepoint::Ce)); // duplicate ignored
  assert_eq!(rx.open_ranges(), 1);
  assert_eq!(rx.largest_seen(), Some(0));
  // First in-order Data packet: delayed 25 ms.
  assert!(!rx.should_ack(t0));
  assert_eq!(
    rx.ack_deadline(),
    Some(t0.saturating_add(Duration::from_millis(25)))
  );
  assert!(rx.should_ack(t0.saturating_add(Duration::from_millis(25))));

  // Second eliciting Data packet makes ACK due immediately.
  let t1 = t0.saturating_add(Duration::from_millis(2));
  assert!(rx.insert(t1, 1, true, EcnCodepoint::Ect0));
  assert_eq!(rx.open_ranges(), 1);
  assert!(rx.should_ack(t1));

  let mut buf = [0u8; 64];
  let (len, largest) = rx
    .write(
      t1.saturating_add(Duration::from_micros(80)),
      64,
      0,
      &mut buf,
    )
    .unwrap();
  assert_eq!(largest, Some(1));
  assert!(!rx.should_ack(t1.saturating_add(Duration::from_secs(1))));
  let (used, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
    panic!("expected ACK");
  };
  assert_eq!(used, len);
  assert_eq!(ack.largest_acked(), 1);
  assert_eq!(ack.ack_delay(), 10); // 80 us >> 3 == 10
  assert_eq!(ack.ecn(), Some(EcnCounts::new(2, 0, 0).unwrap()));
  let ranges: Vec<_> = ack.ranges().collect();
  assert_eq!(ranges, [AckRange::new(0, 1).unwrap()]);
}

#[test]
fn ack_acked_stops_reacknowledging_without_turning_holes_into_duplicates() {
  let mut rx = Received::new(Space::Data);
  let t0 = Time::from_nanos(0);
  let mut buf = [0u8; 64];
  for n in [10u64, 11, 12, 15] {
    assert!(rx.insert(t0, n, true, EcnCodepoint::NotEct));
  }
  let (_, first_largest) = rx.write(t0, 64, 0, &mut buf).unwrap();
  assert_eq!(first_largest, Some(15));
  for n in [16u64, 20] {
    assert!(rx.insert(t0, n, true, EcnCodepoint::NotEct));
  }
  assert_eq!(rx.largest_seen(), Some(20));

  // Settle up to 15: bitmap stays intact for duplicate detection; 13 and 14
  // remain new while 10..=12 and 15 are still rejected as duplicates.
  rx.ack_acked(15);
  assert_eq!(rx.floor(), 0);
  assert_eq!(rx.settled(), 16);
  assert!(rx.is_new(13));
  assert!(rx.is_new(14));
  for dup in [10u64, 11, 12, 15, 16, 20] {
    assert!(!rx.is_new(dup), "{dup} must still be rejected as duplicate");
  }
  assert!(rx.is_new(17));

  let (len, largest) = rx.write(t0, 64, 0, &mut buf).unwrap();
  assert_eq!(largest, Some(20));
  let (_, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
    panic!("expected ACK");
  };
  let ranges: Vec<_> = ack.ranges().collect();
  assert_eq!(
    ranges,
    [
      AckRange::new(20, 20).unwrap(),
      AckRange::new(16, 16).unwrap()
    ]
  );
  assert!(!rx.is_new(15));
  assert!(rx.is_new(13));

  // Settle past largest_seen: write yields None, yet holes remain acceptable
  // and previously received numbers remain duplicates.
  rx.ack_acked(20);
  assert_eq!(rx.floor(), 0);
  assert_eq!(rx.settled(), 21);
  assert_eq!(rx.largest_seen(), Some(20));
  assert!(rx.write(t0, 64, 0, &mut buf).is_none());
  assert!(rx.is_new(13));
  assert!(!rx.is_new(15));
}

#[test]
fn two_paths_10ms_and_60ms_accepts_late_challenge_after_ack_acked() {
  const MS: u64 = 1_000_000;
  let mut rx = Received::new(Space::Data);
  let mut buf = [0u8; 64];

  // Traffic flows on path A (10 ms RTT, 5 ms one-way): pn 0..=4 arrive.
  for pn in 0..=4u64 {
    assert!(rx.insert(
      Time::from_nanos((5 + pn) * MS),
      pn,
      true,
      EcnCodepoint::NotEct
    ));
  }
  // At t=10 ms peer sends PATH_CHALLENGE as pn 5 on path B (60 ms RTT -> 30 ms
  // one-way, arriving at t=40 ms). Meanwhile path A carries pn 6..=25 and
  // acknowledges our ACK up to pn 20 at t=35 ms.
  for pn in 6..=25u64 {
    let t = Time::from_nanos((10 + pn) * MS);
    assert!(rx.insert(t, pn, true, EcnCodepoint::NotEct));
    if rx.should_ack(t) {
      let _ = rx.write(t, 64, 0, &mut buf);
    }
  }
  rx.ack_acked(20);
  assert_eq!(rx.floor(), 0);
  assert_eq!(rx.settled(), 21);

  // At t=40 ms, pn 5 arrives over the 60 ms path: must be accepted as new,
  // acknowledged in the frame written behind it, and rejected on replay.
  let t_late = Time::from_nanos(40 * MS);
  assert!(rx.is_new(5));
  assert!(rx.insert(t_late, 5, true, EcnCodepoint::NotEct));
  assert!(!rx.is_new(5));
  assert!(rx.should_ack(t_late));
  let (len, _) = rx
    .write(t_late, 64, 0, &mut buf)
    .expect("write ACK for late 5");
  let (_, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
    panic!("expected ACK");
  };
  assert!(
    ack.ranges().any(|r| r.smallest() <= 5 && 5 <= r.largest()),
    "ACK frame behind late pn 5 must name 5"
  );
}

#[test]
fn every_eliciting_packet_is_acknowledged_at_least_once() {
  // Under Miri, walk 4 seeds x 120 steps of random arrivals, cut frames, and settlements.
  #[cfg(miri)]
  const SEEDS: u64 = 4;
  #[cfg(not(miri))]
  const SEEDS: u64 = 400;

  let next_u64 = |state: &mut u64| -> u64 {
    *state = state
      .wrapping_mul(6_364_136_223_846_793_005)
      .wrapping_add(1_442_695_040_888_963_407);
    *state
  };

  for seed in 0..SEEDS {
    let mut rng = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut rx = Received::new(Space::Data);
    let mut now = Time::from_nanos(0);
    let mut unacked: BTreeSet<u64> = BTreeSet::new();
    let mut sent_acks: Vec<u64> = Vec::new();
    let mut last_fit_all = true;
    let mut buf = [0u8; 64];
    let mut full_buf = [0u8; 256];

    for _step in 0..120 {
      let r = next_u64(&mut rng);
      now = now.saturating_add(Duration::from_millis((r & 31) + 1));

      match (r >> 8) % 6 {
        // Single arrival in any order.
        0 | 1 => {
          let pn = (next_u64(&mut rng) >> 16) % 56;
          let eliciting = (next_u64(&mut rng) & 3) != 0;
          if rx.insert(now, pn, eliciting, EcnCodepoint::NotEct) && eliciting {
            unacked.insert(pn);
          }
        }
        // Two arrivals in front of one write.
        2 => {
          for _ in 0..2 {
            let pn = (next_u64(&mut rng) >> 16) % 56;
            let eliciting = (next_u64(&mut rng) & 3) != 0;
            if rx.insert(now, pn, eliciting, EcnCodepoint::NotEct) && eliciting {
              unacked.insert(pn);
            }
          }
        }
        // Write an ACK frame with 20..=64 octets of room.
        3 | 4 => {
          let room = 20 + ((next_u64(&mut rng) >> 16) as usize % 45);
          let full_len = rx.write_preview_len(now, 256);
          if let Some((written, largest_opt)) = rx.write(now, room, 0, &mut buf) {
            last_fit_all = largest_opt.is_some();
            assert_eq!(last_fit_all, full_len == Some(written));
            let (_, Frame::Ack(ack)) = decode_frame(&buf[..written]).unwrap() else {
              panic!("expected ACK frame");
            };
            for range in ack.ranges() {
              unacked.retain(|&n| n < range.smallest() || n > range.largest());
            }
            if let Some(largest) = largest_opt {
              sent_acks.push(largest);
            }
          }
        }
        // Acknowledge any earlier written whole ACK frame.
        _ => {
          if !sent_acks.is_empty() {
            let idx = (next_u64(&mut rng) >> 16) as usize % sent_acks.len();
            let largest = sent_acks[idx];
            rx.ack_acked(largest);
          }
        }
      }

      #[cfg(feature = "simulation")]
      rx.check().unwrap();

      if rx.ack_deadline().is_none() && !rx.should_ack(now) && last_fit_all {
        assert!(
          unacked.is_empty(),
          "seed {seed}: unacknowledged eliciting packets remain: {unacked:?}"
        );
      }
    }

    // Flush any remaining delayed or truncated ACK with full room.
    now = now.saturating_add(DEFAULT_MAX_ACK_DELAY);
    if (rx.should_ack(now) || !last_fit_all)
      && let Some((written, _)) = rx.write(now, 256, 0, &mut full_buf)
    {
      let (_, Frame::Ack(ack)) = decode_frame(&full_buf[..written]).unwrap() else {
        panic!("expected ACK frame");
      };
      for range in ack.ranges() {
        unacked.retain(|&n| n < range.smallest() || n > range.largest());
      }
    }
    assert!(
      unacked.is_empty(),
      "seed {seed}: unacknowledged eliciting packets after flush: {unacked:?}"
    );
  }
}

impl Received {
  fn write_preview_len(&self, now: Time, room: usize) -> Option<usize> {
    let mut copy = *self;
    let mut tmp = [0u8; 256];
    copy.write(now, room, 0, &mut tmp).map(|(n, _)| n)
  }
}

#[test]
fn write_truncates_oldest_ranges_to_fit_room() {
  let mut rx = Received::new(Space::Data);
  let t0 = Time::from_nanos(0);
  for i in 0..10u64 {
    assert!(rx.insert(t0, i * 2, true, EcnCodepoint::NotEct));
  }
  let mut buf = [0u8; 64];
  // Room 6 fits only 1 range (type + largest + delay + count + first = 5 bytes):
  // the frame is cut, returns no settlement item, and stays owed after delay.
  let (len, largest) = rx.write(t0, 6, 0, &mut buf).unwrap();
  assert_eq!(largest, None);
  assert!(len <= 6);
  assert!(!rx.should_ack(t0));
  assert_eq!(
    rx.ack_deadline(),
    Some(t0.saturating_add(DEFAULT_MAX_ACK_DELAY))
  );
  assert!(rx.rides());
  let (_, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
    panic!("expected ACK");
  };
  assert_eq!(ack.largest_acked(), 18);
  let ranges: Vec<_> = ack.ranges().collect();
  assert_eq!(ranges, [AckRange::new(18, 18).unwrap()]);

  // Too small for even 1 range -> None, buffer untouched.
  buf.fill(0xaa);
  assert!(rx.write(t0, 4, 0, &mut buf).is_none());
  assert!(buf.iter().all(|&b| b == 0xaa));
}

#[test]
fn non_eliciting_never_triggers_ack_due() {
  let t0 = Time::from_nanos(5_000);
  for space in Space::ALL {
    let mut rx = Received::new(space);
    assert!(rx.insert(t0, 5, false, EcnCodepoint::Ce));
    assert!(rx.insert(t0, 2, false, EcnCodepoint::Ce));
    assert!(rx.insert(t0, 9, false, EcnCodepoint::Ce));
    assert!(!rx.should_ack(t0.saturating_add(Duration::from_secs(10))));
    assert_eq!(rx.ack_deadline(), None);
  }
}

#[test]
fn due_ack_triggers_for_every_rule_of_section_8() {
  let t0 = Time::from_nanos(1_000_000);

  // Initial & Handshake: immediate on first eliciting packet.
  for space in [Space::Initial, Space::Handshake] {
    let mut rx = Received::new(space);
    assert!(rx.insert(t0, 0, true, EcnCodepoint::NotEct));
    assert_eq!(rx.ack_due(), AckDue::Immediate);
    assert!(rx.should_ack(t0));
  }

  // Data: out of order -> immediate.
  let mut rx = Received::new(Space::Data);
  assert!(rx.insert(t0, 5, false, EcnCodepoint::NotEct));
  assert!(rx.insert(t0, 3, true, EcnCodepoint::NotEct));
  assert_eq!(rx.ack_due(), AckDue::Immediate);

  // Data: new gap -> immediate.
  let mut rx = Received::new(Space::Data);
  assert!(rx.insert(t0, 0, false, EcnCodepoint::NotEct));
  assert!(rx.insert(t0, 2, true, EcnCodepoint::NotEct));
  assert_eq!(rx.ack_due(), AckDue::Immediate);

  // Data: CE mark -> immediate.
  let mut rx = Received::new(Space::Data);
  assert!(rx.insert(t0, 0, true, EcnCodepoint::Ce));
  assert_eq!(rx.ack_due(), AckDue::Immediate);
}

#[test]
fn ack_only_packet_does_not_hide_hole_before_eliciting_packet() {
  let t0 = Time::from_nanos(1_000_000);
  let mut buf = [0u8; 64];

  // 5 (eliciting), acked and cleared, then 8 (ACK-only), then 9 (eliciting):
  // hole 6..=7 remains between 5 and the merged range [8..=9], so ACK is immediate.
  let mut rx = Received::new(Space::Data);
  assert!(rx.insert(t0, 5, true, EcnCodepoint::NotEct));
  assert!(rx.write(t0, 64, 0, &mut buf).is_some());
  assert_eq!(rx.ack_due(), AckDue::None);
  assert!(rx.insert(t0, 8, false, EcnCodepoint::NotEct));
  assert_eq!(rx.ack_due(), AckDue::None);
  assert!(rx.insert(t0, 9, true, EcnCodepoint::NotEct));
  assert_eq!(rx.ack_due(), AckDue::Immediate);

  // Control: 5 (eliciting), cleared, then 6 (ACK-only), then 7 (eliciting):
  // range [5..=7] begins at 5 <= 5 + 1, so there is no hole and ACK is delayed.
  let mut rx_contiguous = Received::new(Space::Data);
  assert!(rx_contiguous.insert(t0, 5, true, EcnCodepoint::NotEct));
  assert!(rx_contiguous.write(t0, 64, 0, &mut buf).is_some());
  assert!(rx_contiguous.insert(t0, 6, false, EcnCodepoint::NotEct));
  assert!(rx_contiguous.insert(t0, 7, true, EcnCodepoint::NotEct));
  assert_eq!(
    rx_contiguous.ack_due(),
    AckDue::Delayed(t0.saturating_add(DEFAULT_MAX_ACK_DELAY))
  );

  // Out-of-order eliciting packet below largest_eliciting triggers immediate ACK.
  let mut rx_ooo = Received::new(Space::Data);
  assert!(rx_ooo.insert(t0, 5, true, EcnCodepoint::NotEct));
  assert!(rx_ooo.write(t0, 64, 0, &mut buf).is_some());
  assert!(rx_ooo.insert(t0, 0, true, EcnCodepoint::NotEct));
  assert_eq!(rx_ooo.ack_due(), AckDue::Immediate);
}

#[cfg(feature = "simulation")]
#[test]
fn simulation_check_detects_corrupted_received_state() {
  let t0 = Time::from_nanos(1_000_000);

  // 1. Bit set above largest in the top word.
  let mut rx = Received::new(Space::Data);
  assert!(rx.insert(t0, 5, true, EcnCodepoint::NotEct));
  rx.bits[0] |= 1u64 << 6;
  assert!(
    rx.check().is_err(),
    "bit above largest packet number must fail check()"
  );

  // 2. Gap inside `run..=largest`.
  let mut rx2 = Received::new(Space::Data);
  for n in 4..=8u64 {
    assert!(rx2.insert(t0, n, true, EcnCodepoint::NotEct));
  }
  rx2.bits[0] &= !(1u64 << 6);
  assert!(
    rx2.check().is_err(),
    "missing bit inside newest run must fail check()"
  );

  // 3. `run` stops above an adjacent set bit (`run - 1` is set inside window).
  let mut rx3 = Received::new(Space::Data);
  for n in 4..=8u64 {
    assert!(rx3.insert(t0, n, true, EcnCodepoint::NotEct));
  }
  rx3.run = 6;
  assert!(
    rx3.check().is_err(),
    "run shorter than contiguous ones must fail check()"
  );

  // 4. `settled > written`, `written > next`, `watched > written`, `asked > next`.
  let mut rx4 = Received::new(Space::Data);
  assert!(rx4.insert(t0, 5, true, EcnCodepoint::NotEct));
  rx4.settled = 1;
  assert!(rx4.check().is_err(), "settled > written must fail check()");

  let mut rx5 = Received::new(Space::Data);
  assert!(rx5.insert(t0, 5, true, EcnCodepoint::NotEct));
  rx5.written = 7;
  assert!(rx5.check().is_err(), "written > next must fail check()");

  let mut rx6 = Received::new(Space::Data);
  assert!(rx6.insert(t0, 5, true, EcnCodepoint::NotEct));
  rx6.watched = 1;
  assert!(rx6.check().is_err(), "watched > written must fail check()");

  // 5. `settled > late` during an active watch.
  let mut rx7 = Received::new(Space::Data);
  assert!(rx7.insert(t0, 5, true, EcnCodepoint::NotEct));
  let mut buf = [0u8; 64];
  let _ = rx7.write(t0, 64, 0, &mut buf).unwrap();
  rx7.settled = 4;
  rx7.late = 3;
  assert!(
    rx7.check().is_err(),
    "settled > late with active watch must fail check()"
  );

  // 6. `ack_due` disagrees with `eliciting_since_ack`.
  let mut rx8 = Received::new(Space::Data);
  assert!(rx8.insert(t0, 0, true, EcnCodepoint::NotEct));
  rx8.ack_due = AckDue::None;
  assert!(
    rx8.check().is_err(),
    "AckDue::None with eliciting_since_ack > 0 must fail check()"
  );
}

#[test]
fn ack_acked_clamps_settled_to_largest_seen_plus_one() {
  let mut empty = Received::new(Space::Data);
  empty.ack_acked(0);
  empty.ack_acked(u64::MAX);
  assert_eq!(empty.largest_seen(), None);
  assert_eq!(empty.settled(), 0);
  #[cfg(feature = "simulation")]
  empty.check().unwrap();

  let t0 = Time::from_nanos(10_000_000);
  let mut rx = Received::new(Space::Data);
  let mut buf = [0u8; 64];
  assert!(rx.insert(t0, 5, true, EcnCodepoint::NotEct));
  assert!(rx.write(t0, 64, 0, &mut buf).is_some());
  rx.ack_acked(10);
  assert_eq!(rx.settled(), 6);
  rx.ack_acked(u64::MAX);
  assert_eq!(rx.settled(), 6);
  #[cfg(feature = "simulation")]
  rx.check().unwrap();
}

#[test]
fn received_encoded_len_matches_write_zero_least() {
  let t0 = Time::from_nanos(10_000_000);
  let t1 = t0.saturating_add(Duration::from_millis(12));
  let mut rx = Received::new(Space::Data);
  let mut buf = [0u8; 256];
  assert_eq!(rx.encoded_len(t0, 256), 0);

  for &pn in &[0u64, 1, 5, 6, 10, 20, 40, 80, 120] {
    assert!(rx.insert(t0, pn, true, EcnCodepoint::Ect0));
  }
  for room in [0usize, 1, 4, 8, 9, 12, 16, 20, 32, 64, 256] {
    let mut copy = rx;
    let predicted = copy.encoded_len(t1, room);
    let actual = copy.write(t1, room, 0, &mut buf).map_or(0, |(n, _)| n);
    assert_eq!(predicted, actual, "room={room}");
  }

  let (_, Some(largest)) = rx.write(t1, 256, 0, &mut buf).unwrap() else {
    panic!("expected whole frame");
  };
  rx.ack_acked(largest);
  assert_eq!(rx.encoded_len(t1, 256), 0);
}

#[test]
fn received_write_least_widens_delay_then_first_range_then_largest() {
  let t0 = Time::from_nanos(1_000_000);
  let mut base = Received::new(Space::Data);
  // Range [3..=5]: largest=5 (1B), delay=0 (1B), first_range=2 (1B) => minimal 5B.
  for pn in 3..=5u64 {
    assert!(base.insert(t0, pn, true, EcnCodepoint::NotEct));
  }
  let mut buf = [0u8; 64];

  // Widening priority: delay -> first_range -> largest.
  for (least, exp_len, exp_w_largest, exp_w_delay, exp_w_first) in [
    (0usize, 5usize, 1usize, 1usize, 1usize),
    (5, 5, 1, 1, 1),
    (6, 6, 1, 2, 1),
    (8, 8, 1, 4, 1),
    (9, 12, 1, 8, 1),
    (12, 12, 1, 8, 1),
    (13, 13, 1, 8, 2),
    (14, 15, 1, 8, 4),
    (16, 19, 1, 8, 8),
    (20, 20, 2, 8, 8),
    (22, 22, 4, 8, 8),
    (23, 26, 8, 8, 8),
    (26, 26, 8, 8, 8),
  ] {
    let mut rx = base;
    let (len, largest) = rx.write(t0, 64, least, &mut buf).expect("write with least");
    assert_eq!(largest, Some(5), "least={least}");
    assert_eq!(len, exp_len, "least={least}");
    assert!(len >= least, "least={least}");
    // Verify exact field wire widths in order: type(1), largest, delay, count(1), first_range.
    let mut pos = 1usize;
    let (wl, v_largest) = crate::varint::decode(&buf[pos..len]).unwrap();
    pos += wl;
    let (wd, v_delay) = crate::varint::decode(&buf[pos..len]).unwrap();
    pos += wd;
    let (wc, v_count) = crate::varint::decode(&buf[pos..len]).unwrap();
    pos += wc;
    let (wf, v_first) = crate::varint::decode(&buf[pos..len]).unwrap();
    pos += wf;
    assert_eq!(pos, len);
    assert_eq!(
      (wl, wd, wc, wf),
      (exp_w_largest, exp_w_delay, 1, exp_w_first)
    );
    assert_eq!((v_largest, v_delay, v_count, v_first), (5, 0, 0, 2));
  }

  // Large ACK delay (already 4-byte or 8-byte varint): widening must spill over
  // to first_range and largest so the encoded frame is never shorter than `least`.
  for (elapsed, least) in [
    (Duration::from_secs(10), 20usize),
    (Duration::from_secs(10), 26),
    (Duration::from_secs(10_000), 20),
    (Duration::from_secs(10_000), 26),
  ] {
    let mut rx = base;
    let t_now = t0.saturating_add(elapsed);
    let (len, largest) = rx
      .write(t_now, 64, least, &mut buf)
      .expect("write with large delay and least");
    assert_eq!(largest, Some(5));
    assert!(
      len >= least,
      "large delay ({elapsed:?}) produced {len} < least {least}"
    );
    let (used, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
      panic!("expected ACK");
    };
    assert_eq!(used, len);
    assert_eq!(ack.largest_acked(), 5);
    let ranges: Vec<_> = ack.ranges().collect();
    assert_eq!(ranges, [AckRange::new(3, 5).unwrap()]);
  }

  // Exact tight room where greedy delay-first widening would overshoot cap:
  // w_largest=2 (pn 100), w_first=2 (span 100), w_delay=1 (0) => minimal 7B,
  // room=15, least=15 must succeed via w_largest=4 (+2), w_first=8 (+6), w_delay=1 (+0).
  let mut tight = Received::new(Space::Data);
  for pn in 0..=100u64 {
    assert!(tight.insert(t0, pn, true, EcnCodepoint::NotEct));
  }
  let (tight_len, tight_largest) = tight
    .write(t0, 15, 15, &mut buf)
    .expect("tight exact room=least=15 must succeed");
  assert_eq!(tight_largest, Some(100));
  assert_eq!(tight_len, 15);
  let (used, Frame::Ack(ack)) = decode_frame(&buf[..tight_len]).unwrap() else {
    panic!("expected ACK");
  };
  assert_eq!(used, tight_len);
  assert_eq!(ack.largest_acked(), 100);

  // `least > room` fails cleanly without mutating `out` or ACK state.
  let mut unchanged = base;
  buf.fill(0x55);
  assert!(unchanged.write(t0, 12, 14, &mut buf).is_none());
  assert!(buf.iter().all(|&b| b == 0x55));
  assert!(unchanged.should_ack(t0));
}

#[test]
fn received_rides_and_quiet_most() {
  let t0 = Time::from_nanos(1_000_000);
  let mut buf = [0u8; 64];
  let mut rx = Received::new(Space::Data);
  assert!(!rx.rides());

  // 1..=QUIET_MOST non-ack-eliciting packets neither trigger should_ack nor rides.
  for pn in 0..u64::from(QUIET_MOST) {
    assert!(rx.insert(t0, pn, false, EcnCodepoint::NotEct));
    assert!(!rx.should_ack(t0.saturating_add(Duration::from_secs(10))));
    assert!(!rx.rides(), "pn={pn} must not ride at <= QUIET_MOST");
  }

  // (QUIET_MOST + 1)-th non-ack-eliciting packet enables voluntary piggyback ACK.
  assert!(rx.insert(t0, u64::from(QUIET_MOST), false, EcnCodepoint::NotEct));
  assert!(!rx.should_ack(t0.saturating_add(Duration::from_secs(10))));
  assert!(rx.rides());

  let (_, largest) = rx.write(t0, 64, 0, &mut buf).unwrap();
  assert_eq!(largest, Some(u64::from(QUIET_MOST)));
  assert!(!rx.rides());

  // Single ack-eliciting packet rides immediately even before the delayed-ACK timer fires.
  let next_pn = u64::from(QUIET_MOST) + 1;
  assert!(rx.insert(t0, next_pn, true, EcnCodepoint::NotEct));
  assert!(!rx.should_ack(t0));
  assert!(rx.rides());

  // `ack_acked` before writing cannot settle an unwritten packet, so it still rides.
  rx.ack_acked(next_pn);
  assert!(rx.rides());

  // Writing clears rides; settling leaves nothing unsettled so rides stays false.
  let (_, largest) = rx.write(t0, 64, 0, &mut buf).unwrap();
  assert_eq!(largest, Some(next_pn));
  assert!(!rx.rides());
  rx.ack_acked(next_pn);
  assert!(!rx.rides());
}

#[test]
fn received_open_ranges_counts_from_settled() {
  let t0 = Time::from_nanos(1_000_000);
  let mut buf = [0u8; 64];
  let mut rx = Received::new(Space::Data);
  assert_eq!(rx.open_ranges(), 0);

  for pn in [0u64, 2] {
    assert!(rx.insert(t0, pn, true, EcnCodepoint::NotEct));
  }
  assert_eq!(rx.open_ranges(), 2);
  let (_, first_ack) = rx.write(t0, 64, 0, &mut buf).unwrap();
  assert_eq!(first_ack, Some(2));

  for pn in [4u64, 6] {
    assert!(rx.insert(t0, pn, true, EcnCodepoint::NotEct));
  }
  assert_eq!(rx.open_ranges(), 4);
  let (_, second_ack) = rx.write(t0, 64, 0, &mut buf).unwrap();
  assert_eq!(second_ack, Some(6));

  rx.ack_acked(2);
  assert_eq!(rx.open_ranges(), 2);

  rx.ack_acked(6);
  assert_eq!(rx.open_ranges(), 0);
}

#[test]
fn received_set_ack_every_configures_data_threshold() {
  let t0 = Time::from_nanos(1_000_000);
  let mut buf = [0u8; 64];
  let mut rx = Received::new(Space::Data);
  rx.set_ack_every(4);

  for pn in 0..3u64 {
    assert!(rx.insert(t0, pn, true, EcnCodepoint::NotEct));
    assert_eq!(
      rx.ack_due(),
      AckDue::Delayed(t0.saturating_add(DEFAULT_MAX_ACK_DELAY)),
      "pn={pn} below threshold 4 must stay delayed"
    );
  }
  assert!(rx.insert(t0, 3, true, EcnCodepoint::NotEct));
  assert_eq!(rx.ack_due(), AckDue::Immediate);

  let (len, largest) = rx.write(t0, 64, 0, &mut buf).unwrap();
  assert_eq!(largest, Some(3));
  let (_, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
    panic!("expected ACK");
  };
  let ranges: Vec<_> = ack.ranges().collect();
  assert_eq!(ranges, [AckRange::new(0, 3).unwrap()]);

  // Zero clamps to 1 (immediate ACK on every eliciting packet).
  rx.set_ack_every(0);
  assert!(rx.insert(t0, 4, true, EcnCodepoint::NotEct));
  assert_eq!(rx.ack_due(), AckDue::Immediate);
}

#[test]
fn receiver_ecn_tracking_and_ack_frame_type() {
  let t0 = Time::from_nanos(1_000_000);
  let mut buf = [0u8; 64];

  // CE-marked non-ack-eliciting packet increments CE without arming ACK or timer.
  let mut rx_ce = Received::new(Space::Data);
  assert!(rx_ce.insert(t0, 0, false, EcnCodepoint::Ce));
  assert_eq!(rx_ce.ecn_counts(), Some(EcnCounts::new(0, 0, 1).unwrap()));
  assert!(!rx_ce.should_ack(t0.saturating_add(Duration::from_secs(10))));
  assert_eq!(rx_ce.ack_deadline(), None);

  // Not-ECT only emits 0x02 (no ECN counts); each ECN codepoint emits 0x03.
  let mut rx_plain = Received::new(Space::Data);
  assert!(rx_plain.insert(t0, 0, true, EcnCodepoint::NotEct));
  let (len, _) = rx_plain.write(t0, 64, 0, &mut buf).unwrap();
  assert_eq!(buf[0], 0x02);
  let (_, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
    panic!("expected ACK");
  };
  assert_eq!(ack.ecn(), None);

  for (cp, expected) in [
    (EcnCodepoint::Ect0, EcnCounts::new(1, 0, 0).unwrap()),
    (EcnCodepoint::Ect1, EcnCounts::new(0, 1, 0).unwrap()),
    (EcnCodepoint::Ce, EcnCounts::new(0, 0, 1).unwrap()),
  ] {
    let mut rx = Received::new(Space::Data);
    assert!(rx.insert(t0, 0, true, cp));
    let (len, _) = rx.write(t0, 64, 0, &mut buf).unwrap();
    assert_eq!(buf[0], 0x03);
    let (_, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
      panic!("expected ACK");
    };
    assert_eq!(ack.ecn(), Some(expected));
  }
}

#[test]
fn ack_delay_measures_from_largest_not_reset_by_lower_packet() {
  let t_largest = Time::from_nanos(100_000_000);
  let t_lower = Time::from_nanos(140_000_000);
  let t_write = Time::from_nanos(150_000_000);
  let mut buf = [0u8; 64];

  let mut rx = Received::new(Space::Data);
  assert!(rx.insert(t_largest, 10, true, EcnCodepoint::NotEct));
  assert!(rx.insert(t_lower, 5, true, EcnCodepoint::NotEct));

  let (len, largest) = rx.write(t_write, 64, 0, &mut buf).unwrap();
  assert_eq!(largest, Some(10));
  let (_, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
    panic!("expected ACK");
  };
  // Elapsed since largest (100 ms -> 150 ms) is 50,000 us >> 3 == 6,250 ticks (not 1,250).
  assert_eq!(ack.ack_delay(), 50_000 >> 3);
}

// ---- Bitmap window, watch, and cut-frame verification ----

#[test]
fn late_packet_after_first_frame_holds_back_settled_when_second_frame_lost() {
  let t0 = Time::from_nanos(1_000_000);
  let mut buf = [0u8; 64];
  let mut rx = Received::new(Space::Data);

  for pn in [1u64, 2, 3, 4, 5, 6, 7, 9] {
    assert!(rx.insert(t0, pn, true, EcnCodepoint::NotEct));
  }
  let (_, f1_item) = rx.write(t0, 64, 0, &mut buf).unwrap();
  assert_eq!(f1_item, Some(9));

  // Late 8 arrives; F2 names 1..=9 and is lost.
  assert!(rx.insert(t0, 8, true, EcnCodepoint::NotEct));
  let (_, f2_item) = rx.write(t0, 64, 0, &mut buf).unwrap();
  assert_eq!(f2_item, Some(9));

  // F1 is acknowledged: settled advances only to 8 (never past late 8).
  rx.ack_acked(9);
  assert_eq!(rx.settled(), 8);
  #[cfg(feature = "simulation")]
  {
    rx.check().unwrap();
    assert_ne!(rx.marks() & MARK_RECEIVED_HELD_BACK, 0);
  }

  // Packet 10 arrives; F3 must name 8..=10.
  assert!(rx.insert(t0, 10, true, EcnCodepoint::NotEct));
  let (len, f3_item) = rx.write(t0, 64, 0, &mut buf).unwrap();
  assert_eq!(f3_item, Some(10));
  let (_, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
    panic!("expected ACK");
  };
  let ranges: Vec<_> = ack.ranges().collect();
  assert_eq!(ranges, [AckRange::new(8, 10).unwrap()]);
}

#[test]
fn one_gigabit_ten_ms_disorder_refuses_nothing_and_writes_whole_frames() {
  // Under Miri, walk 1,088 packets (> one 1,024-bit bitmap turn) at full 10 ms disorder,
  // writing and decoding every 32nd due ACK plus the tail.
  let packets: u64 = if cfg!(miri) { 1_088 } else { 12_000 };
  // 1,450 octets at 1 Gbit/s => 11,600 ns spacing (~86.2 packets/ms; 10 ms = ~862 packets).
  const SPACING_NS: u64 = 11_600;
  const MAX_JITTER_NS: u64 = 10_000_000;

  let mut rng = 0x243f_6a88_85a3_08d3u64;
  let mut arrivals: Vec<(u64, u64)> = Vec::with_capacity(packets as usize);
  for pn in 0..packets {
    rng = rng
      .wrapping_mul(6_364_136_223_846_793_005)
      .wrapping_add(1_442_695_040_888_963_407);
    let jitter = (rng >> 16) % (MAX_JITTER_NS + 1);
    arrivals.push((pn * SPACING_NS + jitter, pn));
  }
  arrivals.sort_unstable();

  let mut rx = Received::new(Space::Data);
  let mut buf = [0u8; 1_159];
  let mut frames = 0usize;
  let mut last_ack: Option<u64> = None;

  for (idx, &(arr_ns, pn)) in arrivals.iter().enumerate() {
    let now = Time::from_nanos(arr_ns);
    assert!(
      rx.insert(now, pn, true, EcnCodepoint::NotEct),
      "packet {pn} refused at arrival {idx} (floor={})",
      rx.floor()
    );
    let write_now = !cfg!(miri) || (idx & 31) == 0 || idx + 1 == arrivals.len();
    if write_now && rx.should_ack(now) {
      let (len, item) = rx
        .write(now, buf.len(), 0, &mut buf)
        .expect("whole ACK fits in 1,159 octets");
      assert!(item.is_some(), "frame {frames} was cut in 1,159 octets");
      let (used, Frame::Ack(_)) = decode_frame(&buf[..len]).unwrap() else {
        panic!("expected ACK");
      };
      assert_eq!(used, len);
      frames += 1;
      if let Some(prev) = last_ack {
        rx.ack_acked(prev);
      }
      last_ack = item;
    }
  }
  assert!(frames > 0);
  #[cfg(feature = "simulation")]
  rx.check().unwrap();
}

#[test]
fn word_edge_steps_and_jumps_match_second_model() {
  const STEPS: &[u64] = &[
    1,
    2,
    63,
    64,
    65,
    960,
    961,
    1_023,
    1_024,
    1_025,
    1_000_000,
    1u64 << 61,
  ];
  // Under Miri, walk both word edges (0, 63) and all 12 step/jump sizes with bit 0
  // and bit 63 set in every ring word.
  let offsets: &[u64] = if cfg!(miri) {
    &[0, 63]
  } else {
    &[
      0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
      26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48,
      49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63,
    ]
  };
  let t0 = Time::from_nanos(1_000_000);
  let mut buf = [0u8; 1_159];

  // Build one base state per word offset with non-zero bits in every ring word
  // so stale bits would be exposed on any word wrap or jump.
  for &off in offsets {
    let base_top = 1_024 + off;
    let mut base_rx = Received::new(Space::Data);
    let mut base_model: BTreeSet<u64> = BTreeSet::new();
    if cfg!(miri) {
      for word_start in (0..base_top).step_by(64) {
        for n in [word_start, word_start + 63] {
          if n < base_top {
            assert!(base_rx.insert(t0, n, false, EcnCodepoint::NotEct));
            base_model.insert(n);
          }
        }
      }
    } else {
      for n in (0..base_top).step_by(2) {
        assert!(base_rx.insert(t0, n, false, EcnCodepoint::NotEct));
        base_model.insert(n);
      }
    }
    assert!(base_rx.insert(t0, base_top, true, EcnCodepoint::NotEct));
    base_model.insert(base_top);

    for &step in STEPS {
      let mut rx = base_rx;
      let mut model = base_model.clone();
      let target = base_top + step;
      assert!(target <= MAX_PACKET_NUMBER);
      assert!(rx.is_new(target));
      assert!(rx.insert(t0, target, true, EcnCodepoint::NotEct));
      model.insert(target);

      #[cfg(feature = "simulation")]
      rx.check().unwrap();

      let floor = rx.floor();
      let expected_floor = ((target >> 6).saturating_sub(15)) << 6;
      assert_eq!(floor, expected_floor, "off={off} step={step}");
      if floor > 0 {
        assert!(!rx.is_new(floor - 1), "below window must be false");
        assert!(!rx.insert(t0, floor - 1, true, EcnCodepoint::NotEct));
      }
      assert_eq!(rx.is_new(floor), !model.contains(&floor));
      if floor < target {
        assert_eq!(rx.is_new(floor + 1), !model.contains(&(floor + 1)));
      }
      assert!(!rx.is_new(target));
      if target < MAX_PACKET_NUMBER {
        assert!(rx.is_new(target + 1));
      }

      // Check active window bits against the second model and verify the encoded
      // ACK frame names the exact expected set of numbers.
      let expected_open: Vec<u64> = if cfg!(miri) {
        for word_start in (floor..=target).step_by(64) {
          for bit in [0u64, 1, 62, 63] {
            let n = word_start + bit;
            if n <= target {
              let present = model.contains(&n);
              assert_eq!(rx.is_new(n), !present, "off={off} step={step} n={n}");
            }
          }
        }
        if target > floor {
          assert_eq!(
            rx.is_new(target - 1),
            !model.contains(&(target - 1)),
            "off={off} step={step} n={}",
            target - 1
          );
        }
        model.range(floor..=target).copied().collect()
      } else {
        let mut open = Vec::new();
        for n in floor..=target {
          let present = model.contains(&n);
          assert_eq!(rx.is_new(n), !present, "off={off} step={step} n={n}");
          if present {
            open.push(n);
          }
        }
        open
      };
      let (len, item) = rx.write(t0, buf.len(), 0, &mut buf).unwrap();
      assert_eq!(item, Some(target));
      let (used, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
        panic!("expected ACK");
      };
      assert_eq!(used, len);
      let mut decoded_open: Vec<u64> = Vec::new();
      for range in ack.ranges() {
        for n in (range.smallest()..=range.largest()).rev() {
          decoded_open.push(n);
        }
      }
      decoded_open.reverse();
      assert_eq!(decoded_open, expected_open, "off={off} step={step}");
    }
  }
}

#[test]
fn five_thousand_in_order_without_ack_encode_as_one_range() {
  let t0 = Time::from_nanos(1_000_000);
  let mut rx = Received::new(Space::Data);
  for pn in 0..5_000u64 {
    assert!(rx.insert(t0, pn, true, EcnCodepoint::NotEct));
  }
  assert_eq!(rx.open_ranges(), 1);
  assert!(rx.floor() > 0);
  #[cfg(feature = "simulation")]
  rx.check().unwrap();

  let mut buf = [0u8; 64];
  let (len, item) = rx.write(t0, buf.len(), 0, &mut buf).unwrap();
  assert_eq!(item, Some(4_999));
  #[cfg(feature = "simulation")]
  assert_ne!(rx.marks() & MARK_RECEIVED_PASSED_OVER, 0);

  let (used, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
    panic!("expected ACK");
  };
  assert_eq!(used, len);
  let ranges: Vec<_> = ack.ranges().collect();
  assert_eq!(ranges, [AckRange::new(0, 4_999).unwrap()]);
}

#[test]
fn every_second_of_1024_encodes_512_ranges_in_1029_and_1066_octets() {
  let t0 = Time::from_nanos(0);
  let mut rx = Received::new(Space::Data);
  for i in 0..512u64 {
    assert!(rx.insert(t0, i * 2, true, EcnCodepoint::NotEct));
  }
  assert_eq!(rx.open_ranges(), 512);
  assert_eq!(rx.encoded_len(t0, 1_159), 1_029);

  let mut buf = [0u8; 1_159];
  let (len, item) = rx.write(t0, buf.len(), 0, &mut buf).unwrap();
  assert_eq!(item, Some(1_022));
  assert_eq!(len, 1_029);
  let (used, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
    panic!("expected ACK");
  };
  assert_eq!(used, len);
  assert_eq!(ack.range_count(), 512);

  // Largest possible packet numbers, largest delay varint (8B), and largest ECN
  // counts (3 × 8B): 1 + 8 + 8 + 2 + 1 + 511*2 + 24 == 1,066 octets.
  let mut max_rx = Received::new(Space::Data);
  let start = MAX_PACKET_NUMBER - 1_022;
  for i in 0..512u64 {
    assert!(max_rx.insert(t0, start + i * 2, true, EcnCodepoint::NotEct));
  }
  max_rx.ecn = [varint::MAX; 3];
  let t_huge = Time::from_nanos(u64::MAX);
  assert_eq!(max_rx.open_ranges(), 512);
  assert_eq!(max_rx.encoded_len(t_huge, 1_159), 1_066);

  let (max_len, max_item) = max_rx.write(t_huge, buf.len(), 0, &mut buf).unwrap();
  assert_eq!(max_item, Some(MAX_PACKET_NUMBER));
  assert_eq!(max_len, 1_066);
  let (used, Frame::Ack(ack)) = decode_frame(&buf[..max_len]).unwrap() else {
    panic!("expected ACK");
  };
  assert_eq!(used, max_len);
  assert_eq!(ack.largest_acked(), MAX_PACKET_NUMBER);
  assert_eq!(ack.range_count(), 512);
  assert_eq!(
    ack.ecn(),
    Some(EcnCounts::new(varint::MAX, varint::MAX, varint::MAX).unwrap())
  );
}

#[test]
fn two_acknowledged_frames_in_a_row_settle_to_zero_open_ranges() {
  let t0 = Time::from_nanos(1_000_000);
  let mut buf = [0u8; 64];
  let mut rx = Received::new(Space::Data);

  // Create a held-back watch first: 1..=7, 9 -> F1 -> late 8 -> F2.
  for pn in [1u64, 2, 3, 4, 5, 6, 7, 9] {
    assert!(rx.insert(t0, pn, true, EcnCodepoint::NotEct));
  }
  let _ = rx.write(t0, 64, 0, &mut buf).unwrap();
  assert!(rx.insert(t0, 8, true, EcnCodepoint::NotEct));

  // Two acknowledged whole frames in a row with nothing late between or behind them.
  assert!(rx.insert(t0, 10, true, EcnCodepoint::NotEct));
  let (_, Some(l1)) = rx.write(t0, 64, 0, &mut buf).unwrap() else {
    panic!("expected whole frame 1");
  };
  rx.ack_acked(l1);
  // First ACK was held back at 8 and ended the watch.
  assert_eq!(rx.settled(), 8);

  assert!(rx.insert(t0, 11, true, EcnCodepoint::NotEct));
  let (_, Some(l2)) = rx.write(t0, 64, 0, &mut buf).unwrap() else {
    panic!("expected whole frame 2");
  };
  rx.ack_acked(l2);
  assert_eq!(rx.settled(), 12);
  assert_eq!(rx.open_ranges(), 0);
  #[cfg(feature = "simulation")]
  rx.check().unwrap();
}

#[test]
fn cut_frame_preserves_watch_and_has_no_item() {
  let t0 = Time::from_nanos(1_000_000);
  let mut buf = [0u8; 64];
  let mut rx = Received::new(Space::Data);

  for pn in 1..=5u64 {
    assert!(rx.insert(t0, pn, true, EcnCodepoint::NotEct));
  }
  let (_, f1_item) = rx.write(t0, 64, 0, &mut buf).unwrap();
  assert_eq!(f1_item, Some(5));
  assert_eq!(rx.written, 6);
  assert_eq!(rx.watched, 6);

  assert!(rx.insert(t0, 7, true, EcnCodepoint::NotEct));
  assert!(rx.insert(t0, 9, true, EcnCodepoint::NotEct));
  assert_eq!(rx.open_ranges(), 3);
  assert!(rx.should_ack(t0));

  // Room 7 fits two ranges ([9..=9] and [7..=7]): cut frame.
  let (len, f2_item) = rx.write(t0, 7, 0, &mut buf).unwrap();
  assert_eq!(len, 7);
  assert_eq!(f2_item, None);
  let (_, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
    panic!("expected ACK");
  };
  let ranges: Vec<_> = ack.ranges().collect();
  assert_eq!(
    ranges,
    [AckRange::new(9, 9).unwrap(), AckRange::new(7, 7).unwrap()]
  );

  // Cut frame keeps counts owed, moves due ACK to delayed (not immediate), and
  // leaves written and watched untouched.
  assert!(rx.rides());
  assert!(!rx.should_ack(t0));
  assert_eq!(
    rx.ack_deadline(),
    Some(t0.saturating_add(DEFAULT_MAX_ACK_DELAY))
  );
  assert_eq!(rx.written, 6);
  assert_eq!(rx.watched, 6);
  #[cfg(feature = "simulation")]
  assert_ne!(rx.marks() & MARK_RECEIVED_CUT, 0);

  // Acknowledging F1 still settles up to 6 because the cut frame did not disturb the watch.
  rx.ack_acked(5);
  assert_eq!(rx.settled(), 6);
  #[cfg(feature = "simulation")]
  rx.check().unwrap();
}

#[test]
fn more_than_32_ranges_and_2byte_count_encoding() {
  let t0 = Time::from_nanos(1_000_000);
  let mut buf = [0u8; 1_159];

  // 40 disjoint ranges (1-byte ack_range_count).
  let mut rx40 = Received::new(Space::Data);
  for i in 0..40u64 {
    assert!(rx40.insert(t0, i * 2, true, EcnCodepoint::NotEct));
  }
  assert_eq!(rx40.open_ranges(), 40);
  let (len40, item40) = rx40.write(t0, buf.len(), 0, &mut buf).unwrap();
  assert_eq!(item40, Some(78));
  let (_, Frame::Ack(ack40)) = decode_frame(&buf[..len40]).unwrap() else {
    panic!("expected ACK");
  };
  assert_eq!(ack40.range_count(), 40);

  // 80 disjoint ranges (2-byte ack_range_count), both whole and cut.
  let mut rx80 = Received::new(Space::Data);
  for i in 0..80u64 {
    assert!(rx80.insert(t0, i * 2, true, EcnCodepoint::NotEct));
  }
  assert_eq!(rx80.open_ranges(), 80);
  let mut rx80_cut = rx80;
  let (len_whole, item_whole) = rx80.write(t0, buf.len(), 0, &mut buf).unwrap();
  assert_eq!(item_whole, Some(158));
  let (_, Frame::Ack(ack_whole)) = decode_frame(&buf[..len_whole]).unwrap() else {
    panic!("expected ACK");
  };
  assert_eq!(ack_whole.range_count(), 80);

  // Cut frame when open_ranges() > 64 still uses the 2-byte count varint and
  // agrees with encoded_len(t0, room).
  let room = 20;
  assert_eq!(rx80_cut.encoded_len(t0, room), 19);
  let (len_cut, item_cut) = rx80_cut.write(t0, room, 0, &mut buf).unwrap();
  assert_eq!(len_cut, 19);
  assert_eq!(item_cut, None);
  let (used, Frame::Ack(ack_cut)) = decode_frame(&buf[..len_cut]).unwrap() else {
    panic!("expected ACK");
  };
  assert_eq!(used, len_cut);
  assert!(ack_cut.range_count() < 64);
}

#[test]
fn unfilled_gaps_within_window_and_below_window_refusal() {
  let t0 = Time::from_nanos(1_000_000);
  let mut buf = [0u8; 1_159];

  // Unfilled gaps within the 960..1,023 window trigger immediate ACK, while
  // packets below floor() are refused without mutating state.
  let mut rx = Received::new(Space::Data);
  assert!(rx.insert(t0, 0, true, EcnCodepoint::NotEct));
  let _ = rx.write(t0, buf.len(), 0, &mut buf).unwrap();
  assert!(rx.insert(t0, 2_000, true, EcnCodepoint::NotEct));
  assert_eq!(rx.ack_due(), AckDue::Immediate);
  let _ = rx.write(t0, buf.len(), 0, &mut buf).unwrap();

  let floor = rx.floor();
  assert_eq!(floor, 1_024);

  // Below floor: not new, insert refuses without changing state, sets mark.
  #[cfg(feature = "simulation")]
  let digest_before = rx.digest();
  assert!(!rx.is_new(floor - 1));
  assert!(!rx.insert(t0, floor - 1, true, EcnCodepoint::NotEct));
  #[cfg(feature = "simulation")]
  {
    assert_eq!(rx.digest(), digest_before);
    assert_ne!(rx.marks() & MARK_RECEIVED_BELOW_WINDOW, 0);
  }

  // At floor (inside window): accepted as new, triggers immediate ACK for late arrival.
  assert!(rx.is_new(floor));
  assert!(rx.insert(t0, floor, true, EcnCodepoint::NotEct));
  assert_eq!(rx.ack_due(), AckDue::Immediate);
  assert!(!rx.is_new(floor));

  // Unfilled gap immediately behind largest still triggers immediate ACK on eliciting packet.
  let _ = rx.write(t0, buf.len(), 0, &mut buf).unwrap();
  assert!(rx.insert(t0, 2_002, false, EcnCodepoint::NotEct));
  assert_eq!(rx.ack_due(), AckDue::None);
  assert!(rx.insert(t0, 2_003, true, EcnCodepoint::NotEct));
  assert_eq!(rx.ack_due(), AckDue::Immediate);
}

#[test]
fn watch_rules_for_all_ack_acked_edges() {
  let t0 = Time::from_nanos(1_000_000);
  let mut buf = [0u8; 64];

  // 1. Late packet lowers `settled` so it is acknowledged again.
  let mut rx = Received::new(Space::Data);
  assert!(rx.insert(t0, 10, true, EcnCodepoint::NotEct));
  let _ = rx.write(t0, 64, 0, &mut buf).unwrap();
  rx.ack_acked(10);
  assert_eq!(rx.settled(), 11);
  assert!(rx.insert(t0, 5, true, EcnCodepoint::NotEct));
  assert_eq!(rx.settled(), 5);
  let (len, _) = rx.write(t0, 64, 0, &mut buf).unwrap();
  let (_, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
    panic!("expected ACK");
  };
  assert!(ack.ranges().any(|r| r.smallest() <= 5 && 5 <= r.largest()));

  // 2. A later whole frame does NOT replace an active watch.
  let mut rx2 = Received::new(Space::Data);
  for pn in 0..=5u64 {
    assert!(rx2.insert(t0, pn, true, EcnCodepoint::NotEct));
  }
  let _ = rx2.write(t0, 64, 0, &mut buf).unwrap(); // watched = 6
  assert!(rx2.insert(t0, 7, true, EcnCodepoint::NotEct));
  let _ = rx2.write(t0, 64, 0, &mut buf).unwrap(); // must keep watched = 6
  rx2.ack_acked(5);
  assert_eq!(rx2.settled(), 6);

  // 3. A watch never begins at a `next` that a whole frame wrote before.
  let mut rx3 = Received::new(Space::Data);
  for pn in 1..=5u64 {
    assert!(rx3.insert(t0, pn, true, EcnCodepoint::NotEct));
  }
  let _ = rx3.write(t0, 64, 0, &mut buf).unwrap(); // F1: written = 6, watched = 6
  assert!(rx3.insert(t0, 0, true, EcnCodepoint::NotEct)); // late = 0
  rx3.ack_acked(5); // held back at 0 -> watch ends (watched = 0)
  assert_eq!(rx3.settled(), 0);
  // F2 is written at the same `next == written == 6`: must NOT start a watch.
  let _ = rx3.write(t0, 64, 0, &mut buf).unwrap();
  // An old delayed acknowledgement of F1 (largest = 5) must NOT settle 0.
  rx3.ack_acked(5);
  assert_eq!(rx3.settled(), 0);

  // 4. An acknowledgement from before the active watch (`end < watched`) does not settle.
  let mut rx4 = Received::new(Space::Data);
  for pn in [0u64, 2, 3] {
    assert!(rx4.insert(t0, pn, true, EcnCodepoint::NotEct));
  }
  let _ = rx4.write(t0, 64, 0, &mut buf).unwrap(); // F0: written = 4, watched = 4
  assert!(rx4.insert(t0, 1, true, EcnCodepoint::NotEct)); // late = 1
  rx4.ack_acked(3); // held back at 1, watch ends
  assert_eq!(rx4.settled(), 1);
  assert!(rx4.insert(t0, 5, true, EcnCodepoint::NotEct));
  let _ = rx4.write(t0, 64, 0, &mut buf).unwrap(); // F1: written = 6, watched = 6
  // Delayed acknowledgement of F0 (`end = 4 < watched = 6`) must not settle 1..=3.
  rx4.ack_acked(3);
  assert_eq!(rx4.settled(), 1);

  // 5. A watch that `late` held back ends so later acknowledged frames can settle past `late`.
  let mut rx5 = Received::new(Space::Data);
  for pn in [0u64, 1, 2, 4, 5] {
    assert!(rx5.insert(t0, pn, true, EcnCodepoint::NotEct));
  }
  let _ = rx5.write(t0, 64, 0, &mut buf).unwrap(); // F1: watched = 6
  assert!(rx5.insert(t0, 3, true, EcnCodepoint::NotEct)); // late = 3
  rx5.ack_acked(5); // settled = 3, watch MUST end
  assert_eq!(rx5.settled(), 3);
  assert!(rx5.insert(t0, 6, true, EcnCodepoint::NotEct));
  let _ = rx5.write(t0, 64, 0, &mut buf).unwrap(); // F2 starts fresh watch at 7
  rx5.ack_acked(6);
  assert_eq!(rx5.settled(), 7);
}

#[test]
fn random_histories_match_observer_and_never_settle_unnamed() {
  // Under Miri, run 3 seeds x 32 steps covering disorder, jumps, cut frames, lost ACKs,
  // and holes that are never named.
  #[cfg(miri)]
  const SEEDS: u64 = 3;
  #[cfg(not(miri))]
  const SEEDS: u64 = 1_500;

  struct Rng(u64);
  impl Rng {
    fn next_u64(&mut self) -> u64 {
      self.0 = self
        .0
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
      self.0
    }
    fn range(&mut self, bound: usize) -> usize {
      (self.next_u64() >> 16) as usize % bound
    }
    fn chance(&mut self, num: u64, den: u64) -> bool {
      (self.next_u64() >> 16) % den < num
    }
  }

  fn count_ranges_ref(came: &BTreeMap<u64, bool>, rx: &Received) -> usize {
    let Some(largest) = rx.largest_seen() else {
      return 0;
    };
    if rx.settled() > largest {
      return 0;
    }
    let low = rx.settled().max(rx.floor());
    let mut prev: Option<u64> = None;
    let mut count = 0usize;
    for &n in came.keys() {
      if n >= low || (n >= rx.run && n >= rx.settled()) {
        if prev.is_none_or(|p| n != p + 1) {
          count += 1;
        }
        prev = Some(n);
      }
    }
    count
  }

  const GAPS: &[u64] = &[
    1,
    2,
    61,
    62,
    63,
    64,
    65,
    127,
    500,
    900,
    959,
    960,
    961,
    1_022,
    1_023,
    1_024,
    1_025,
    5_000,
    1_000_000,
    1u64 << 40,
  ];

  let mut buf = [0u8; 1_159];

  for seed in 0..SEEDS {
    let mut rng = Rng(seed.wrapping_add(0x9e37_79b9_7f4a_7c15));
    let space = if rng.chance(1, 10) {
      Space::Initial
    } else {
      Space::Data
    };
    let mut rx = Received::new(space);
    if space == Space::Data {
      let every = [1u8, 2, 2, 10][rng.range(4)];
      rx.set_ack_every(every);
    }

    let kind = if cfg!(miri) {
      [1usize, 5, 3][(seed as usize) % 3]
    } else if seed % 50 == 7 {
      0usize // order
    } else {
      [0usize, 1, 1, 2, 3, 4, 5][rng.range(7)]
    };
    let steps: usize = if cfg!(miri) {
      32
    } else if seed % 50 == 7 {
      4_000
    } else if seed % 20 == 0 {
      1_500
    } else {
      [60usize, 300, 300][rng.range(3)]
    };
    let batch_max: usize = if cfg!(miri) {
      [1usize, 2, 4][(seed as usize) % 3]
    } else if seed % 50 == 7 {
      2_500
    } else if seed % 20 == 0 {
      1_200
    } else {
      [1usize, 1, 2, 10, 64, 64][rng.range(6)]
    };
    let depth: u64 = match kind {
      0 => 0,
      1 => [2u64, 8, 40, 200][rng.range(4)],
      2 => [900u64, 1_000, 1_500][rng.range(3)],
      3 => 3,
      4 => [0u64, 30, 800][rng.range(3)],
      _ => [5u64, 300][rng.range(2)],
    };
    let lose_pm: u64 = if cfg!(miri) {
      150
    } else if steps > 2_000 {
      0
    } else {
      [0u64, 10, 100, 400][rng.range(4)]
    };
    let double_pm: u64 = [0u64, 50][rng.range(2)];

    let mut n = 0u64;
    let mut seq: Vec<(u64, u64)> = Vec::with_capacity(steps);
    let jump_pct = if cfg!(miri) { 15 } else { 3 };
    for k in 0..steps as u64 {
      if (kind == 3 || kind == 5) && rng.chance(jump_pct, 100) {
        n = n.saturating_add(GAPS[rng.range(GAPS.len())]);
      }
      if kind == 4 {
        n = n.saturating_add(1);
      }
      if !rng.chance(lose_pm, 1_000) {
        let jitter = if depth == 0 {
          0
        } else {
          (rng.next_u64() >> 16) % (depth * 64 + 1)
        };
        seq.push((k * 64 + jitter, n));
        if rng.chance(double_pm, 1_000) {
          let j2 = (rng.next_u64() >> 16) % ((depth + 5) * 64 + 1);
          seq.push((k * 64 + j2, n));
        }
      }
      n = n.saturating_add(1);
    }
    seq.sort_unstable();
    let line: Vec<u64> = seq.into_iter().map(|(_, pn)| pn).collect();

    let room_small_pct = if cfg!(miri) {
      [0u64, 50, 25][(seed as usize) % 3]
    } else {
      [0u64, 0, 10, 50][rng.range(4)]
    };
    let has_item_pct = if cfg!(miri) {
      100
    } else {
      [5u64, 30, 100][rng.range(3)]
    };
    let lost_pct = if cfg!(miri) {
      50
    } else {
      [0u64, 30, 70][rng.range(3)]
    };

    let mut came: BTreeMap<u64, bool> = BTreeMap::new();
    let mut named: BTreeSet<u64> = BTreeSet::new();
    let mut known: BTreeSet<u64> = BTreeSet::new();
    let mut unnamed: BTreeSet<u64> = BTreeSet::new();
    let mut flying: Vec<(u64, bool, u64, Vec<u64>)> = Vec::new();
    let mut now_us: u64 = 0;
    let mut after_cut = false;

    let write_frame = |rx: &mut Received,
                       now_us: u64,
                       room: usize,
                       came: &BTreeMap<u64, bool>,
                       named: &mut BTreeSet<u64>,
                       unnamed: &mut BTreeSet<u64>,
                       flying: &mut Vec<(u64, bool, u64, Vec<u64>)>,
                       after_cut: &mut bool,
                       rng: &mut Rng,
                       buf: &mut [u8; 1_159]| {
      let now = Time::from_nanos(now_us * 1_000);
      let low = rx.settled().max(rx.floor());
      let mut open: Vec<u64> = came
        .keys()
        .copied()
        .filter(|&x| x >= low || (x >= rx.run && x >= rx.settled()))
        .collect();
      open.reverse();

      let planned = rx.encoded_len(now, room);
      let got = rx.write(now, room, 0, buf);
      let Some((written, item)) = got else {
        assert_eq!(planned, 0, "seed {seed}: planned != 0 when write None");
        assert!(
          open.is_empty() || room < 60,
          "seed {seed}: write returned None with open={open:?} room={room}"
        );
        return;
      };
      assert_eq!(written, planned, "seed {seed}: encoded_len mismatch");
      assert!(written <= room);
      let cut = item.is_none();
      assert!(
        !cut || room < 1_159,
        "seed {seed}: frame cut with full packet room {room}"
      );

      let (used, Frame::Ack(ack)) = decode_frame(&buf[..written]).unwrap() else {
        panic!("seed {seed}: undecodable ACK");
      };
      assert_eq!(used, written);
      let max_came = *came.keys().next_back().unwrap();
      assert_eq!(ack.largest_acked(), max_came);
      if let Some(l) = item {
        assert_eq!(l, max_came);
      }

      let mut says: Vec<u64> = Vec::new();
      for r in ack.ranges() {
        for x in (r.smallest()..=r.largest()).rev() {
          assert!(came.contains_key(&x), "seed {seed}: named unreceived {x}");
          says.push(x);
        }
      }
      if !cut {
        assert_eq!(
          says, open,
          "seed {seed}: whole frame did not name all open packets"
        );
      } else {
        assert_eq!(
          says.as_slice(),
          &open[..says.len()],
          "seed {seed}: cut frame did not name newest prefix"
        );
      }
      for &x in &says {
        named.insert(x);
        unnamed.remove(&x);
      }
      if !cut {
        assert!(
          unnamed.is_empty(),
          "seed {seed}: whole frame left unnamed packets: {unnamed:?}"
        );
      }
      *after_cut = cut;
      assert!(
        !rx.should_ack(now),
        "seed {seed}: ACK due again immediately after write"
      );
      if let Some(largest) = item
        && rng.chance(has_item_pct, 100)
      {
        let delay = [1u64, 20, 100, 400][rng.range(4)];
        let arrive = now_us + (rng.next_u64() % (delay + 1));
        let delivered = !rng.chance(lost_pct, 100);
        flying.push((arrive, delivered, largest, says));
      }
    };

    let deliver_acks = |rx: &mut Received,
                        now_us: u64,
                        came: &BTreeMap<u64, bool>,
                        known: &mut BTreeSet<u64>,
                        flying: &mut Vec<(u64, bool, u64, Vec<u64>)>| {
      let mut ready: Vec<(u64, bool, u64, Vec<u64>)> = Vec::new();
      let mut keep: Vec<(u64, bool, u64, Vec<u64>)> = Vec::new();
      for f in flying.drain(..) {
        if f.0 <= now_us {
          ready.push(f);
        } else {
          keep.push(f);
        }
      }
      *flying = keep;
      ready.sort_by_key(|f| f.0);
      for (_, delivered, largest, says) in ready {
        if !delivered {
          continue;
        }
        let before = rx.settled();
        for x in says {
          known.insert(x);
        }
        rx.ack_acked(largest);
        let floor = rx.floor();
        let lo = before.max(floor);
        let hi = rx.settled();
        if lo < hi {
          for (&x, _) in came.range(lo..hi) {
            assert!(
              known.contains(&x),
              "seed {seed}: settled {x} that no acknowledged frame named (lo={lo} hi={hi})"
            );
          }
        }
      }
    };

    let mut i = 0usize;
    while i < line.len() {
      let take = 1 + rng.range(batch_max);
      let end = (i + take).min(line.len());
      for &pn in &line[i..end] {
        now_us += 1;
        let now = Time::from_nanos(now_us * 1_000);
        let is_new = rx.is_new(pn);
        let floor = rx.floor();
        if let Some(top) = rx.largest_seen() {
          assert!(
            floor == 0 || (top + 1 - 1_024 <= floor && floor <= top + 1 - 961),
            "seed {seed}: bad floor {floor} for top {top}"
          );
        }
        if came.contains_key(&pn) {
          assert!(!is_new, "seed {seed}: duplicate {pn} treated as new");
        } else if pn >= floor {
          assert!(is_new, "seed {seed}: good packet {pn} refused");
        } else {
          assert!(!is_new, "seed {seed}: below-window {pn} treated as new");
        }

        let asks = rng.chance(8, 10);
        let ecn = match rng.range(4) {
          0 | 1 => EcnCodepoint::NotEct,
          2 => EcnCodepoint::Ect0,
          _ if rng.chance(5, 100) => EcnCodepoint::Ce,
          _ => EcnCodepoint::NotEct,
        };
        #[cfg(feature = "simulation")]
        let digest_before = rx.digest();
        let took = rx.insert(now, pn, asks, ecn);
        assert_eq!(took, is_new, "seed {seed}: is_new disagreed with insert");
        if took {
          came.insert(pn, asks);
          unnamed.insert(pn);
          let cur_floor = rx.floor();
          let cur_run = rx.run;
          unnamed.retain(|&m| m >= cur_floor || m >= cur_run);
          if asks {
            assert_ne!(rx.ack_due(), AckDue::None, "seed {seed}: ack_due None");
          }
        } else {
          #[cfg(feature = "simulation")]
          assert_eq!(
            rx.digest(),
            digest_before,
            "seed {seed}: refusal mutated state"
          );
        }
        deliver_acks(&mut rx, now_us, &came, &mut known, &mut flying);
      }
      i = end;

      #[cfg(feature = "simulation")]
      rx.check().unwrap();
      assert_eq!(
        rx.open_ranges(),
        count_ranges_ref(&came, &rx),
        "seed {seed}: open_ranges mismatch"
      );

      let now = Time::from_nanos(now_us * 1_000);
      if rx.ack_due() != AckDue::None || rx.rides() {
        assert!(
          rx.largest_seen().is_some_and(|top| rx.settled() <= top)
            && (!unnamed.is_empty() || after_cut),
          "seed {seed}: due/rides with nothing new"
        );
      }
      if rx.should_ack(now) || (rx.rides() && rng.chance(3, 10)) {
        let room = if rng.chance(room_small_pct, 100) {
          20 + rng.range(281)
        } else {
          1_159
        };
        write_frame(
          &mut rx,
          now_us,
          room,
          &came,
          &mut named,
          &mut unnamed,
          &mut flying,
          &mut after_cut,
          &mut rng,
          &mut buf,
        );
        #[cfg(feature = "simulation")]
        rx.check().unwrap();
      }
    }

    // Flush owed ACKs in whole packets.
    for _ in 0..3 {
      let now = Time::from_nanos(now_us * 1_000);
      if rx.should_ack(now) {
        write_frame(
          &mut rx,
          now_us,
          1_159,
          &came,
          &mut named,
          &mut unnamed,
          &mut flying,
          &mut after_cut,
          &mut rng,
          &mut buf,
        );
      }
      if let Some(dl) = rx.ack_deadline() {
        now_us = now_us.max(dl.as_nanos() / 1_000);
      }
      deliver_acks(&mut rx, now_us, &came, &mut known, &mut flying);
    }
    assert_eq!(rx.ack_due(), AckDue::None, "seed {seed}: ACK still owed");
    assert!(
      !unnamed
        .iter()
        .any(|x| came.get(x).copied().unwrap_or(false)),
      "seed {seed}: eliciting packet never named"
    );

    // Two acknowledged whole frames in a row settle cleanly to open_ranges() == 0.
    for _ in 0..2 {
      now_us += 1;
      let next_pn = rx.largest_seen().map_or(0, |top| top + 1);
      if next_pn > MAX_PACKET_NUMBER {
        break;
      }
      let now = Time::from_nanos(now_us * 1_000);
      assert!(rx.insert(now, next_pn, true, EcnCodepoint::NotEct));
      came.insert(next_pn, true);
      unnamed.insert(next_pn);
      write_frame(
        &mut rx,
        now_us,
        1_159,
        &came,
        &mut named,
        &mut unnamed,
        &mut flying,
        &mut after_cut,
        &mut rng,
        &mut buf,
      );
      for &x in &named {
        known.insert(x);
      }
      rx.ack_acked(next_pn);
      #[cfg(feature = "simulation")]
      rx.check().unwrap();
    }
    if let Some(top) = rx.largest_seen()
      && top < MAX_PACKET_NUMBER
    {
      assert_eq!(rx.settled(), top + 1, "seed {seed}: failed to settle");
      assert_eq!(rx.open_ranges(), 0, "seed {seed}: open_ranges != 0");
    }
  }
}
