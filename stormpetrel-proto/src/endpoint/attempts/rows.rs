//! Additional unit tests for `TwoPeriods` boundary configurations.

use core::time::Duration;
use std::alloc::Global;

use crate::{
  block::Reserved,
  endpoint::used::{TwoPeriods, UsedTokens},
  time::Time,
};

#[test]
fn two_periods_zero_capacity_never_panics_and_rejects_every_salt() {
  let budget = TwoPeriods::<Global>::memory(0, Reserved::NOTHING);
  assert_eq!(budget.octets(), 0);

  let mut tp = TwoPeriods::new_in(0, Duration::from_secs(60), [0x11; 16], Global).unwrap();
  let s1 = [0x01; 16];
  let s2 = [0x02; 16];

  assert!(!tp.take(&s1, Time::from_nanos(0)));
  assert!(!tp.take(&s1, Time::from_nanos(0)));
  assert!(!tp.take(&s2, Time::from_nanos(60_000_000_000)));
  assert!(!tp.take(&s1, Time::from_nanos(180_000_000_000)));
  assert!(!tp.take(&s2, Time::from_nanos(u64::MAX)));
}

#[test]
fn two_periods_zero_period_deduplicates_within_instant_and_clears_on_advance() {
  let mut tp = TwoPeriods::new_in(3, Duration::ZERO, [0x22; 16], Global).unwrap();
  let t0 = Time::from_nanos(1_000);
  let s1 = [0x10; 16];
  let s2 = [0x20; 16];
  let s3 = [0x30; 16];
  let s4 = [0x40; 16];

  // Within the same instant, replay detection and per-period capacity hold.
  assert!(tp.take(&s1, t0));
  assert!(!tp.take(&s1, t0));
  assert!(tp.take(&s2, t0));
  assert!(tp.take(&s3, t0));
  assert!(!tp.take(&s4, t0));

  // A non-advancing timestamp does not rotate or clear recorded salts.
  let earlier = Time::from_nanos(500);
  assert!(!tp.take(&s1, earlier));
  assert!(!tp.take(&s4, earlier));

  // Any strictly later timestamp clears both tables and accepts salts again.
  let t1 = Time::from_nanos(1_001);
  assert!(tp.take(&s1, t1));
  assert!(!tp.take(&s1, t1));
  assert!(tp.take(&s4, t1));

  // Advancing to Time::MAX clears cleanly without overflow or panic.
  let tmax = Time::from_nanos(u64::MAX);
  assert!(tp.take(&s1, tmax));
  assert!(!tp.take(&s1, tmax));
  assert!(tp.take(&s2, tmax));
}

#[test]
fn two_periods_zero_capacity_and_zero_period_never_panics() {
  let mut tp = TwoPeriods::new_in(0, Duration::ZERO, [0x33; 16], Global).unwrap();
  let salt = [0xaa; 16];

  assert!(!tp.take(&salt, Time::from_nanos(0)));
  assert!(!tp.take(&salt, Time::from_nanos(1)));
  assert!(!tp.take(&salt, Time::from_nanos(u64::MAX)));
}
