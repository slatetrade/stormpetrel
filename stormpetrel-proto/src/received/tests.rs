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
    .write(t1.saturating_add(Duration::from_micros(80)), 64, &mut buf)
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
  let (_, first_largest) = rx.write(t0, 64, &mut buf).unwrap();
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

  let (len, largest) = rx.write(t0, 64, &mut buf).unwrap();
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
  assert!(rx.write(t0, 64, &mut buf).is_none());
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
      let _ = rx.write(t, 64, &mut buf);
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
    .write(t_late, 64, &mut buf)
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
  let _ = rx.write(t0, 128, &mut buf).unwrap();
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
  let _ = rx.write(t0, 128, &mut buf).unwrap();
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
          let full_len = rx.clone().write(now, 256, &mut full_buf).map(|(n, _)| n);
          if let Some((written, largest)) = rx.write(now, room, &mut buf) {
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
      && let Some((written, _)) = rx.write(now, 256, &mut full_buf)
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
  let (len, largest) = rx.write(t0, 6, &mut buf).unwrap();
  assert_eq!(largest, 18);
  assert!(len <= 6);
  let (_, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
    panic!("expected ACK");
  };
  let ranges: std::vec::Vec<_> = ack.ranges().collect();
  assert_eq!(ranges, [AckRange::new(18, 18).unwrap()]);

  // Too small for even 1 range -> None, buffer untouched.
  buf.fill(0xaa);
  assert!(rx.write(t0, 4, &mut buf).is_none());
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
  assert!(rx.write(t0, 64, &mut buf).is_some());
  assert_eq!(rx.ack_due(), AckDue::None);
  assert!(rx.insert(t0, 8, false, EcnCodepoint::NotEct));
  assert_eq!(rx.ack_due(), AckDue::None);
  assert!(rx.insert(t0, 9, true, EcnCodepoint::NotEct));
  assert_eq!(rx.ack_due(), AckDue::Immediate);

  // Control: 5 (eliciting), cleared, then 6 (ACK-only), then 7 (eliciting):
  // range [5..=7] begins at 5 <= 5 + 1, so there is no hole and ACK is delayed.
  let mut rx_contiguous = Received::new(Space::Data);
  assert!(rx_contiguous.insert(t0, 5, true, EcnCodepoint::NotEct));
  assert!(rx_contiguous.write(t0, 64, &mut buf).is_some());
  assert!(rx_contiguous.insert(t0, 6, false, EcnCodepoint::NotEct));
  assert!(rx_contiguous.insert(t0, 7, true, EcnCodepoint::NotEct));
  assert_eq!(
    rx_contiguous.ack_due(),
    AckDue::Delayed(t0.saturating_add(DEFAULT_MAX_ACK_DELAY))
  );

  // Out-of-order eliciting packet below largest_eliciting triggers immediate ACK.
  let mut rx_ooo = Received::new(Space::Data);
  assert!(rx_ooo.insert(t0, 5, true, EcnCodepoint::NotEct));
  assert!(rx_ooo.write(t0, 64, &mut buf).is_some());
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
fn fault_witness_evicted_33rd_singleton_pulls_settled_below_floor() {
  let mut rx = Received::new(Space::Data);
  let t0 = Time::from_nanos(1_000);
  let mut buf = [0u8; 256];

  for i in 1..=32u64 {
    assert!(rx.insert(t0, i * 2, true, EcnCodepoint::NotEct));
  }
  let (_, largest) = rx.write(t0, 256, &mut buf).unwrap();
  assert_eq!(largest, 64);
  rx.ack_acked(64);
  assert_eq!(rx.settled(), 65);
  assert!(rx.write(t0, 256, &mut buf).is_none());

  // Packet 0 falls below all 32 stored ranges and is dropped (floor rises to 1),
  // yet `insert` still drags `settled` and `unsent` down to 0.
  assert!(rx.insert(t0, 0, false, EcnCodepoint::NotEct));
  assert_eq!(rx.floor(), 1);
  assert_eq!(rx.settled(), 0);
  rx.ack_acked(64);
  assert_eq!(rx.settled(), 0);

  let (len, reacked_largest) = rx
    .write(t0, 256, &mut buf)
    .expect("settled regression forces re-acknowledgement of stored ranges");
  assert_eq!(reacked_largest, 64);
  let (_, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
    panic!("expected ACK");
  };
  let ranges: Vec<_> = ack.ranges().collect();
  assert_eq!(ranges.len(), 32);
  assert!(ranges.iter().all(|r| r.smallest() >= 2));
}

#[test]
fn fault_witness_ack_acked_unclamped_violates_check() {
  let mut rx = Received::new(Space::Data);
  rx.ack_acked(0);
  assert_eq!(rx.largest_seen(), None);
  assert_eq!(rx.settled(), 1);
  #[cfg(feature = "simulation")]
  assert!(rx.check().is_err());

  let mut rx2 = Received::new(Space::Data);
  let t0 = Time::from_nanos(1_000);
  let mut buf = [0u8; 64];
  assert!(rx2.insert(t0, 5, true, EcnCodepoint::NotEct));
  assert!(rx2.write(t0, 64, &mut buf).is_some());
  rx2.ack_acked(10);
  assert_eq!(rx2.largest_seen(), Some(5));
  assert_eq!(rx2.settled(), 11);
  #[cfg(feature = "simulation")]
  assert!(rx2.check().is_err());
}

#[test]
fn max_ack_delay_exponent_clamping_and_delay_encoding() {
  let mut rx = Received::new(Space::Data);
  rx.set_max_ack_delay(Duration::from_millis(5));
  rx.set_ack_delay_exponent(25); // clamped to 20 per RFC 9000 §18.2
  #[cfg(feature = "simulation")]
  rx.check().unwrap();

  let t0 = Time::from_nanos(100_000_000);
  assert!(rx.insert(t0, 0, true, EcnCodepoint::NotEct));
  assert_eq!(
    rx.ack_deadline(),
    Some(t0.saturating_add(Duration::from_millis(5)))
  );
  assert!(!rx.should_ack(t0.saturating_add(Duration::from_millis(4))));
  assert!(rx.should_ack(t0.saturating_add(Duration::from_millis(5))));

  // 2_097_152 us >> 20 == 2 ticks.
  let mut buf = [0u8; 64];
  let (len, _) = rx
    .write(
      t0.saturating_add(Duration::from_micros(2_097_152)),
      64,
      &mut buf,
    )
    .unwrap();
  let (_, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
    panic!("expected ACK");
  };
  assert_eq!(ack.ack_delay(), 2);

  // Exponent 0 encodes raw microseconds; now < largest_at saturates delay to 0.
  let mut rx0 = Received::new(Space::Data);
  rx0.set_max_ack_delay(Duration::ZERO);
  rx0.set_ack_delay_exponent(0);
  assert!(rx0.insert(t0, 0, true, EcnCodepoint::NotEct));
  assert!(rx0.should_ack(t0));
  let (len_past, _) = rx0.write(Time::from_nanos(1_000), 64, &mut buf).unwrap();
  let (_, Frame::Ack(ack_past)) = decode_frame(&buf[..len_past]).unwrap() else {
    panic!("expected ACK");
  };
  assert_eq!(ack_past.ack_delay(), 0);

  let (len_us, _) = rx0
    .write(t0.saturating_add(Duration::from_micros(123)), 64, &mut buf)
    .unwrap();
  let (_, Frame::Ack(ack_us)) = decode_frame(&buf[..len_us]).unwrap() else {
    panic!("expected ACK");
  };
  assert_eq!(ack_us.ack_delay(), 123);
}

#[test]
fn ecn_ect1_counted_without_accelerating_ack_and_out_of_range_pn_rejected() {
  let mut rx = Received::new(Space::Data);
  let t0 = Time::from_nanos(10_000);

  // Packet numbers above MAX_PACKET_NUMBER are refused without mutating state.
  assert!(!rx.is_new(MAX_PACKET_NUMBER + 1));
  assert!(!rx.is_new(u64::MAX));
  assert!(!rx.insert(t0, MAX_PACKET_NUMBER + 1, true, EcnCodepoint::Ce));
  assert!(!rx.insert(t0, u64::MAX, true, EcnCodepoint::Ect1));
  assert_eq!(rx.largest_seen(), None);
  assert_eq!(rx.ecn_counts(), None);
  assert_eq!(rx.ack_due(), AckDue::None);

  // ECT(1) increments ect1 counter, encodes ACK_ECN, and does not accelerate ACK.
  assert!(rx.insert(t0, 0, true, EcnCodepoint::Ect1));
  assert_eq!(rx.ecn_counts(), Some(EcnCounts::new(0, 1, 0).unwrap()));
  assert_eq!(
    rx.ack_due(),
    AckDue::Delayed(t0.saturating_add(DEFAULT_MAX_ACK_DELAY))
  );
  assert!(rx.insert(t0, 1, false, EcnCodepoint::Ect0));
  assert!(rx.insert(t0, 2, false, EcnCodepoint::Ce));
  assert_eq!(rx.ecn_counts(), Some(EcnCounts::new(1, 1, 1).unwrap()));

  let mut buf = [0u8; 64];
  let (len, _) = rx.write(t0, 64, &mut buf).unwrap();
  let (_, Frame::Ack(ack)) = decode_frame(&buf[..len]).unwrap() else {
    panic!("expected ACK");
  };
  assert_eq!(ack.ecn(), Some(EcnCounts::new(1, 1, 1).unwrap()));
}

#[test]
fn partial_write_and_short_out_buffer_preserve_unwritten_ranges_across_ack_acked() {
  let mut rx = Received::new(Space::Data);
  let t0 = Time::from_nanos(0);
  for i in 0..6u64 {
    assert!(rx.insert(t0, i * 2, true, EcnCodepoint::NotEct)); // 0, 2, 4, 6, 8, 10
  }

  // `out.len() < room` caps output to `out.len()` without modifying `out` when too small.
  let mut tiny = [0x55u8; 4];
  assert!(rx.write(t0, 64, &mut tiny).is_none());
  assert_eq!(tiny, [0x55u8; 4]);

  // Partial write (room = 6 fits only [10..=10]) keeps `unsent = 0`.
  let mut buf = [0u8; 64];
  let (len1, largest1) = rx.write(t0, 6, &mut buf).unwrap();
  assert_eq!(largest1, 10);
  let (_, Frame::Ack(ack1)) = decode_frame(&buf[..len1]).unwrap() else {
    panic!("expected ACK");
  };
  assert_eq!(
    ack1.ranges().collect::<Vec<_>>(),
    [AckRange::new(10, 10).unwrap()]
  );

  // Acknowledging that partial ACK must NOT settle unwritten lower ranges 0..=8.
  rx.ack_acked(largest1);
  assert_eq!(rx.settled(), 0);
  let (len2, largest2) = rx.write(t0, 64, &mut buf).unwrap();
  assert_eq!(largest2, 10);
  let (_, Frame::Ack(ack2)) = decode_frame(&buf[..len2]).unwrap() else {
    panic!("expected ACK");
  };
  assert_eq!(ack2.ranges().count(), 6);
  rx.ack_acked(largest2);
  assert_eq!(rx.settled(), 11);
  assert!(rx.write(t0, 64, &mut buf).is_none());
}

#[test]
fn middle_insertion_eviction_and_all_four_range_merge_shapes() {
  let mut rx = Received::new(Space::Data);
  let t0 = Time::from_nanos(0);
  // Populate 32 disjoint singletons: 0, 2, 4, ..., 60, 66 (gap of 5 between 60 and 66).
  for i in 0..31u64 {
    assert!(rx.insert(t0, i * 2, false, EcnCodepoint::NotEct));
  }
  assert!(rx.insert(t0, 66, false, EcnCodepoint::NotEct));
  assert_eq!(rx.range_count(), 32);
  assert_eq!(rx.floor(), 0);

  // Inserting 63 in the middle of the full 32-range array evicts [0..=0] and raises floor to 1.
  assert!(rx.insert(t0, 63, false, EcnCodepoint::NotEct));
  assert_eq!(rx.range_count(), 32);
  assert_eq!(rx.floor(), 1);
  assert!(!rx.is_new(0));
  assert!(!rx.is_new(63));
  assert!(rx.is_new(62));
  assert!(rx.is_new(64));

  // Extend upper neighbor down (65 merges into [66..=66] -> [65..=66]).
  assert!(rx.insert(t0, 65, false, EcnCodepoint::NotEct));
  assert_eq!(rx.range_count(), 32);
  // Extend lower neighbor up (61 merges into [60..=60] -> [60..=61]).
  assert!(rx.insert(t0, 61, false, EcnCodepoint::NotEct));
  assert_eq!(rx.range_count(), 32);
  // Bridge [60..=61] and [63..=63] with 62 -> 31 ranges; bridge with 64 -> 30 ranges.
  assert!(rx.insert(t0, 62, false, EcnCodepoint::NotEct));
  assert_eq!(rx.range_count(), 31);
  assert!(rx.insert(t0, 64, false, EcnCodepoint::NotEct));
  assert_eq!(rx.range_count(), 30);

  #[cfg(feature = "simulation")]
  rx.check().unwrap();
}
