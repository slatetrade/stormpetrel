use core::time::Duration;
use std::{collections::BTreeSet, vec::Vec};

use crate::{
  frame::{Frame, decode_frame},
  time::Time,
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
  assert_eq!(rx.range_count(), 1);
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
  assert_eq!(rx.range_count(), 1);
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
  assert_eq!(largest, 1);
  assert!(!rx.should_ack(t1.saturating_add(Duration::from_secs(1))));
  let (used, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
    panic!("expected ACK");
  };
  assert_eq!(used, len);
  assert_eq!(ack.largest_acked(), 1);
  assert_eq!(ack.ack_delay(), 10); // 80 us >> 3 == 10
  assert_eq!(ack.ecn(), Some(EcnCounts::new(2, 0, 0).unwrap()));
  let ranges: std::vec::Vec<_> = ack.ranges().collect();
  assert_eq!(ranges, [AckRange::new(0, 1).unwrap()]);
}

#[test]
fn evicts_33rd_range_and_raises_floor() {
  let mut rx = Received::new(Space::Data);
  let t0 = Time::from_nanos(1_000);
  // Insert 32 disjoint even packet numbers: 0, 2, 4, ..., 62.
  for i in 0..32u64 {
    assert!(rx.insert(t0, i * 2, true, EcnCodepoint::NotEct));
  }
  assert_eq!(rx.range_count(), 32);
  assert_eq!(rx.floor(), 0);

  // 33rd disjoint range at 64 evicts [0, 0] and raises floor to 1.
  assert!(rx.insert(t0, 64, true, EcnCodepoint::NotEct));
  assert_eq!(rx.range_count(), 32);
  assert_eq!(rx.floor(), 1);
  assert!(!rx.is_new(0));
  assert!(rx.is_new(1));

  // Inserting 1 extends the lowest stored range [2, 2] to [1, 2] (still 32 ranges).
  assert!(rx.insert(t0, 1, false, EcnCodepoint::NotEct));
  assert_eq!(rx.range_count(), 32);
  assert_eq!(rx.floor(), 1);
  assert!(!rx.is_new(1));

  // Inserting 66 evicts [1, 2] and raises floor to 3.
  assert!(rx.insert(t0, 66, true, EcnCodepoint::NotEct));
  assert_eq!(rx.range_count(), 32);
  assert_eq!(rx.floor(), 3);
  assert!(!rx.is_new(2));

  // Inserting 3 merges into [4, 4] -> [3, 4], still 32 ranges; inserting 5 merges
  // [3, 4] and [6, 6] -> 31 ranges.
  assert!(rx.insert(t0, 3, false, EcnCodepoint::NotEct));
  assert_eq!(rx.range_count(), 32);
  assert!(rx.insert(t0, 5, false, EcnCodepoint::NotEct));
  assert_eq!(rx.range_count(), 31);

  // Inserting a disjoint singleton below all 32 ranges drops it and raises floor.
  let mut rx2 = Received::new(Space::Data);
  for i in 1..=32u64 {
    assert!(rx2.insert(t0, i * 2, true, EcnCodepoint::NotEct)); // 2, 4, ..., 64
  }
  assert!(rx2.insert(t0, 0, false, EcnCodepoint::NotEct));
  assert_eq!(rx2.range_count(), 32);
  assert_eq!(rx2.floor(), 1);
  assert!(!rx2.is_new(0));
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
  assert_eq!(first_largest, 15);
  for n in [16u64, 20] {
    assert!(rx.insert(t0, n, true, EcnCodepoint::NotEct));
  }
  assert_eq!(rx.range_count(), 3);
  assert_eq!(rx.largest_seen(), Some(20));

  // Settle up to 15: ranges stay intact for duplicate detection; 13 and 14
  // remain new while 10..=12 and 15 are still rejected as duplicates.
  rx.ack_acked(15);
  assert_eq!(rx.floor(), 0);
  assert_eq!(rx.settled(), 16);
  assert_eq!(rx.range_count(), 3);
  assert!(rx.is_new(13));
  assert!(rx.is_new(14));
  for dup in [10u64, 11, 12, 15, 16, 20] {
    assert!(!rx.is_new(dup), "{dup} must still be rejected as duplicate");
  }
  assert!(rx.is_new(17));

  let (len, largest) = rx.write(t0, 64, 0, &mut buf).unwrap();
  assert_eq!(largest, 20);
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
  // Restoring the trimmed range in place keeps 15 as a duplicate.
  assert!(!rx.is_new(15));
  assert!(rx.is_new(13));

  // Settle past largest_seen: write yields None, yet holes remain acceptable
  // and previously received numbers remain duplicates.
  rx.ack_acked(20);
  assert_eq!(rx.floor(), 0);
  assert_eq!(rx.settled(), 21);
  assert_eq!(rx.range_count(), 3);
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
fn thirty_one_unfilled_holes_never_raise_floor_until_32nd() {
  let mut rx = Received::new(Space::Data);
  let t0 = Time::from_nanos(1_000);
  let mut buf = [0u8; 128];
  // 32 disjoint singletons (0, 2, 4, ..., 62) create 31 unfilled holes (1, 3, ..., 61).
  for i in 0..32u64 {
    assert!(rx.insert(t0, i * 2, true, EcnCodepoint::NotEct));
  }
  let _ = rx.write(t0, 128, 0, &mut buf).unwrap();
  rx.ack_acked(62);
  assert_eq!(rx.range_count(), 32);
  assert_eq!(rx.floor(), 0);
  for hole in (1..62u64).step_by(2) {
    assert!(rx.is_new(hole), "hole {hole} must stay new");
  }

  // The 32nd hole (at 63, via packet 64) evicts [0, 0] and raises floor to 1.
  assert!(rx.insert(t0, 64, true, EcnCodepoint::NotEct));
  assert_eq!(rx.range_count(), 32);
  assert_eq!(rx.floor(), 1);
  assert!(!rx.is_new(0));
  assert!(rx.is_new(1));
  let _ = rx.write(t0, 128, 0, &mut buf).unwrap();
  rx.ack_acked(64);
  assert_eq!(rx.floor(), 1);
}

#[test]
fn every_eliciting_packet_is_acknowledged_at_least_once() {
  #[cfg(miri)]
  const SEEDS: u64 = 16;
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
          let full_len = rx.clone().write(now, 256, 0, &mut full_buf).map(|(n, _)| n);
          if let Some((written, largest)) = rx.write(now, room, 0, &mut buf) {
            last_fit_all = full_len == Some(written);
            let (_, Frame::Ack(ack)) = decode_frame(&buf[..written]).unwrap() else {
              panic!("expected ACK frame");
            };
            for range in ack.ranges() {
              unacked.retain(|&n| n < range.smallest() || n > range.largest());
            }
            sent_acks.push(largest);
          }
        }
        // Acknowledge any earlier written ACK frame.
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

#[test]
fn write_truncates_oldest_ranges_to_fit_room() {
  let mut rx = Received::new(Space::Data);
  let t0 = Time::from_nanos(0);
  for i in 0..10u64 {
    assert!(rx.insert(t0, i * 2, true, EcnCodepoint::NotEct));
  }
  let mut buf = [0u8; 64];
  // Room 6 fits only 1 range (type + largest + delay + count + first = 5 bytes).
  let (len, largest) = rx.write(t0, 6, 0, &mut buf).unwrap();
  assert_eq!(largest, 18);
  assert!(len <= 6);
  let (_, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
    panic!("expected ACK");
  };
  let ranges: std::vec::Vec<_> = ack.ranges().collect();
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
  let mut rx = Received::new(Space::Data);
  rx.largest_seen = Some(10);
  rx.ranges[0] = AckRange::new(5, 10).unwrap();
  rx.ranges[1] = AckRange::new(4, 4).unwrap();
  rx.len = 2;
  assert!(
    rx.check().is_err(),
    "adjacent unmerged ranges must fail check()"
  );

  let mut rx2 = Received::new(Space::Data);
  rx2.floor = 10;
  rx2.largest_seen = Some(12);
  rx2.ranges[0] = AckRange::new(5, 12).unwrap();
  rx2.len = 1;
  assert!(
    rx2.check().is_err(),
    "range extending below floor must fail check()"
  );

  let mut rx3 = Received::new(Space::Data);
  rx3.largest_seen = Some(10);
  rx3.settled = 12;
  assert!(
    rx3.check().is_err(),
    "settled past largest_seen + 1 must fail check()"
  );

  let mut rx4 = Received::new(Space::Data);
  rx4.largest_seen = Some(10);
  rx4.settled = 6;
  rx4.unsent = 5;
  assert!(
    rx4.check().is_err(),
    "settled past unsent must fail check()"
  );
}

#[test]
fn evicted_33rd_range_keeps_settled_and_unsent_at_or_above_floor() {
  let t0 = Time::from_nanos(10_000_000);
  let mut rx = Received::new(Space::Data);
  for k in 1..=32u64 {
    assert!(rx.insert(t0, 2 * k, true, EcnCodepoint::NotEct));
  }
  let mut buf = [0u8; 256];
  let (_, largest) = rx.write(t0, 256, 0, &mut buf).unwrap();
  assert_eq!(largest, 64);
  rx.ack_acked(64);
  assert_eq!(rx.settled(), 65);
  assert!(rx.write(t0, 256, 0, &mut buf).is_none());

  // Late packet 0 is dropped as the 33rd lowest singleton: floor advances to 1,
  // settled stays 65, and already-settled ranges are not re-acknowledged.
  assert!(rx.insert(t0, 0, false, EcnCodepoint::NotEct));
  assert_eq!(rx.floor(), 1);
  assert_eq!(rx.settled(), 65);
  assert!(rx.write(t0, 256, 0, &mut buf).is_none());
  #[cfg(feature = "simulation")]
  rx.check().unwrap();

  // Evicting the lowest stored range raises settled and unsent to floor.
  let mut rx2 = Received::new(Space::Data);
  for k in 0..32u64 {
    assert!(rx2.insert(t0, 2 * k, false, EcnCodepoint::NotEct));
  }
  assert_eq!(rx2.floor(), 0);
  assert_eq!(rx2.settled(), 0);
  assert!(rx2.insert(t0, 64, false, EcnCodepoint::NotEct));
  assert_eq!(rx2.floor(), 1);
  assert!(rx2.settled() >= rx2.floor());
  assert!(rx2.unsent >= rx2.floor());
  #[cfg(feature = "simulation")]
  rx2.check().unwrap();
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
fn received_copy_and_default_is_initial() {
  let a = Received::default();
  let b = a; // Copy
  let mut c = Received::new(Space::Initial);
  let mut d = b;
  let t0 = Time::from_nanos(5_000_000);
  assert!(c.insert(t0, 0, true, EcnCodepoint::NotEct));
  assert!(d.insert(t0, 0, true, EcnCodepoint::NotEct));
  assert_eq!(d.ack_due(), AckDue::Immediate);
  assert_eq!(c.ack_due(), d.ack_due());
  #[cfg(feature = "simulation")]
  assert_eq!(c.digest(), d.digest());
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

  let (_, largest) = rx.write(t1, 256, 0, &mut buf).unwrap();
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
    assert_eq!(largest, 5, "least={least}");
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
    assert_eq!(largest, 5);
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
  assert_eq!(tight_largest, 100);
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
  assert_eq!(largest, u64::from(QUIET_MOST));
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
  assert_eq!(largest, next_pn);
  assert!(!rx.rides());
  rx.ack_acked(largest);
  assert!(!rx.rides());
}

#[test]
fn received_open_ranges_counts_from_settled() {
  let t0 = Time::from_nanos(1_000_000);
  let mut buf = [0u8; 64];
  let mut rx = Received::new(Space::Data);
  assert_eq!(rx.open_ranges(), 0);

  for pn in [0u64, 2, 4, 6] {
    assert!(rx.insert(t0, pn, true, EcnCodepoint::NotEct));
  }
  assert_eq!(rx.range_count(), 4);
  assert_eq!(rx.open_ranges(), 4);

  let _ = rx.write(t0, 64, 0, &mut buf).unwrap();
  rx.ack_acked(2);
  assert_eq!(rx.range_count(), 4);
  assert_eq!(rx.open_ranges(), 2);

  rx.ack_acked(6);
  assert_eq!(rx.range_count(), 4);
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
  assert_eq!(largest, 3);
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
  assert_eq!(largest, 10);
  let (_, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
    panic!("expected ACK");
  };
  // Elapsed since largest (100 ms -> 150 ms) is 50,000 us >> 3 == 6,250 ticks (not 1,250).
  assert_eq!(ack.ack_delay(), 50_000 >> 3);
}
