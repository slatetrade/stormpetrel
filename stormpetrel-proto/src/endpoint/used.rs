//! Single-use address-token replay filters (`NEW_TOKEN`, RFC 9000 §8.1.4).

use core::{fmt, time::Duration};
use std::alloc::{Allocator, Global};

use super::hash::sip;
use crate::{
  block::{Block, Reserved},
  error::NoMemory,
  time::Time,
};

/// Default per-period capacity of [`TwoPeriods`] when the caller does not
/// choose another limit.
pub(crate) const DEFAULT_USED_MOST: u32 = 65_536;

/// Slots per entry in each period table (load factor never exceeds 50%).
const SLOTS_PER_ENTRY: usize = 2;

/// Checked for each `NEW_TOKEN` address token received in a client `Initial`
/// packet (RFC 9000 §8.1.4).
///
/// Returns `true` if `salt` was not seen before and has now been recorded;
/// `false` if it was already used or cannot be recorded.
pub trait UsedTokens {
  /// Attempts to consume `salt` at monotonic timestamp `at`.
  fn take(&mut self, salt: &[u8; 16], at: Time) -> bool;
}

/// Default replay filter that treats every `NEW_TOKEN` as already used so a
/// server without replay state never trusts address tokens without a Retry.
#[derive(Debug, Default, Copy, Clone, Eq, PartialEq)]
pub struct NoTokens;

impl UsedTokens for NoTokens {
  #[inline]
  fn take(&mut self, _salt: &[u8; 16], _at: Time) -> bool {
    false
  }
}

#[inline]
fn home_slot(hash: u64, len: usize) -> usize {
  ((u128::from(hash).wrapping_mul(len as u128)) >> 64) as usize
}

#[inline]
fn next_slot(idx: usize, len: usize) -> usize {
  let next = idx.saturating_add(1);
  if next >= len { 0 } else { next }
}

fn contains_hash(table: &[u64], hash: u64) -> bool {
  let len = table.len();
  if len == 0 {
    return false;
  }
  let mut cur = home_slot(hash, len);
  for _ in 0..len {
    let Some(&val) = table.get(cur) else {
      return false;
    };
    if val == 0 {
      return false;
    }
    if val == hash {
      return true;
    }
    cur = next_slot(cur, len);
  }
  false
}

fn insert_hash(table: &mut [u64], hash: u64) -> bool {
  let len = table.len();
  if len == 0 {
    return false;
  }
  let mut cur = home_slot(hash, len);
  for _ in 0..len {
    if let Some(slot) = table.get_mut(cur) {
      if *slot == 0 {
        *slot = hash;
        return true;
      }
      if *slot == hash {
        return false;
      }
    }
    cur = next_slot(cur, len);
  }
  false
}

/// Fixed-memory two-period replay filter for `NEW_TOKEN` salts.
///
/// Holds two open-addressed `u64` hash tables (current period and previous
/// period), each sized at `2 * most` slots so load never exceeds 50%. Every
/// recorded salt remains rejected for at least `period` (and at most
/// `2 * period`) so tokens cannot be replayed across a period boundary.
pub struct TwoPeriods<A: Allocator = Global> {
  current: Block<u64, A>,
  previous: Block<u64, A>,
  key: [u8; 16],
  period: Duration,
  period_start: Option<Time>,
  most: u32,
  current_len: u32,
  previous_len: u32,
}

impl<A: Allocator> fmt::Debug for TwoPeriods<A> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("TwoPeriods")
      .field("most", &self.most)
      .field("period", &self.period)
      .field("current_len", &self.current_len)
      .field("previous_len", &self.previous_len)
      .finish_non_exhaustive()
  }
}

impl<A: Allocator + Clone> TwoPeriods<A> {
  /// Allocates both fixed-size period tables up front in `alloc` and never
  /// allocates again.
  ///
  /// `period` should be at least as long as [`TokenAges::address`](crate::keys::TokenAges::address)
  /// so no still-valid address token can expire from the filter early.
  pub fn new_in(most: u32, period: Duration, key: [u8; 16], alloc: A) -> Result<Self, NoMemory> {
    let most_usize = usize::try_from(most).map_err(|_| NoMemory)?;
    let slots = most_usize.checked_mul(SLOTS_PER_ENTRY).ok_or(NoMemory)?;

    let mut current = Block::new_in(slots, alloc.clone());
    current.take_all()?;
    let mut previous = Block::new_in(slots, alloc);
    previous.take_all()?;

    Ok(Self {
      current,
      previous,
      key,
      period,
      period_start: None,
      most,
      current_len: 0,
      previous_len: 0,
    })
  }
}

impl<A: Allocator> TwoPeriods<A> {
  /// Adds this filter's upfront allocation budget for `most` entries per period
  /// to `so_far`.
  pub(crate) const fn memory(most: u32, so_far: Reserved) -> Reserved {
    let slots = (most as usize).saturating_mul(SLOTS_PER_ENTRY);
    so_far.and::<u64>(slots).and::<u64>(slots)
  }

  fn hash_salt(&self, salt: &[u8; 16]) -> u64 {
    let h = sip::<1, 3>(&self.key, &[salt]);
    if h == 0 { 1 } else { h }
  }

  fn rotate(&mut self, at: Time) {
    let Some(start) = self.period_start else {
      self.period_start = Some(at);
      return;
    };

    if self.period.is_zero() {
      if at > start {
        self.current.as_mut().fill(0);
        self.previous.as_mut().fill(0);
        self.current_len = 0;
        self.previous_len = 0;
        self.period_start = Some(at);
      }
      return;
    }

    let next1 = start.saturating_add(self.period);
    if at < next1 {
      return;
    }

    let next2 = start.saturating_add(self.period.saturating_mul(2));
    if at >= next2 {
      self.current.as_mut().fill(0);
      self.previous.as_mut().fill(0);
      self.current_len = 0;
      self.previous_len = 0;
      self.period_start = Some(at);
    } else {
      core::mem::swap(&mut self.current, &mut self.previous);
      self.current.as_mut().fill(0);
      self.previous_len = self.current_len;
      self.current_len = 0;
      self.period_start = Some(next1);
    }
  }
}

impl<A: Allocator> UsedTokens for TwoPeriods<A> {
  fn take(&mut self, salt: &[u8; 16], at: Time) -> bool {
    if self.most == 0 {
      return false;
    }
    self.rotate(at);
    let h = self.hash_salt(salt);
    if contains_hash(self.current.as_slice(), h) {
      return false;
    }

    if contains_hash(self.previous.as_slice(), h) {
      return false;
    }

    if self.current_len >= self.most {
      return false;
    }

    if insert_hash(self.current.as_mut(), h) {
      self.current_len = self.current_len.saturating_add(1);
      true
    } else {
      false
    }
  }
}
