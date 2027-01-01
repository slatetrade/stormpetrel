//! Received packet number tracking and ACK generation (RFC 9000 §13.2, §13.4.1).
//!
//! Tracks up to 32 disjoint packet-number ranges inline per packet number space,
//! highest range first, with zero heap allocation.

use core::time::Duration;

use crate::{
  frame::{AckRange, EcnCounts},
  packet_number::MAX_PACKET_NUMBER,
  time::Time,
  transport_params::DEFAULT_ACK_DELAY_EXPONENT,
  varint,
};

#[cfg(feature = "simulation")]
use crate::simulation::{
  Broken, Hasher, MARK_RECEIVED_ECN_CE, MARK_RECEIVED_OUT_OF_ORDER_ACK, MARK_RECEIVED_RANGE_EVICTED,
};

/// Maximum number of disjoint received packet-number ranges tracked per space.
pub(crate) const MAX_RANGES: usize = 32;

/// Default maximum delay before acknowledging an in-order ack-eliciting packet
/// in Application Data (RFC 9000 §18.2).
pub(crate) const DEFAULT_MAX_ACK_DELAY: Duration = Duration::from_millis(25);

/// QUIC packet number spaces (RFC 9000 §12.3, RFC 9002 Appendix A.2).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[repr(u8)]
pub(crate) enum Space {
  /// Initial packet number space.
  Initial = 0,
  /// Handshake packet number space.
  Handshake = 1,
  /// Application Data (0-RTT and 1-RTT) packet number space.
  Data = 2,
}

impl Space {
  /// All three spaces in ascending encryption-level order.
  pub(crate) const ALL: [Self; 3] = [Self::Initial, Self::Handshake, Self::Data];

  /// Array index (`0..3`) for per-space tables.
  #[inline]
  pub(crate) const fn index(self) -> usize {
    self as usize
  }
}

/// IP ECN codepoint observed on a received UDP datagram (RFC 9000 §13.4.1).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Default)]
pub(crate) enum EcnCodepoint {
  /// Not-ECT (`0b00`).
  #[default]
  NotEct,
  /// ECT(0) (`0b10`).
  Ect0,
  /// ECT(1) (`0b01`).
  Ect1,
  /// Congestion Experienced (`0b11`).
  Ce,
}

/// Whether and when an ACK frame is due for a packet number space.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum AckDue {
  /// No ACK is owed (only non-ack-eliciting packets or nothing new received).
  None,
  /// Send an ACK no later than this timestamp (unless accelerated sooner).
  Delayed(Time),
  /// Send an ACK on the next transmit turn.
  Immediate,
}

/// Per-space tracker for received packet numbers, ECN counts, and ACK timing.
#[derive(Debug, Clone)]
pub(crate) struct Received {
  space: Space,
  ranges: [AckRange; MAX_RANGES],
  len: usize,
  /// Numbers below this one are refused. It rises only when the array of ranges is full and its
  /// lowest one goes.
  floor: u64,
  /// The peer knows what we have below this one: it is not acknowledged again.
  settled: u64,
  /// The lowest number that has come since a frame with all open ranges was written, `u64::MAX` if
  /// there is none.
  unsent: u64,
  largest_seen: Option<u64>,
  largest_eliciting: Option<u64>,
  largest_at: Time,
  ack_due: AckDue,
  eliciting_since_ack: u32,
  max_ack_delay: Duration,
  ack_delay_exponent: u8,
  ect0: u64,
  ect1: u64,
  ce: u64,
  has_ecn: bool,
  #[cfg(feature = "simulation")]
  marks: u128,
}

impl Received {
  /// Creates an empty tracker for `space`.
  #[inline]
  pub(crate) const fn new(space: Space) -> Self {
    Self {
      space,
      ranges: [AckRange::ZERO; MAX_RANGES],
      len: 0,
      floor: 0,
      settled: 0,
      unsent: u64::MAX,
      largest_seen: None,
      largest_eliciting: None,
      largest_at: Time::from_nanos(0),
      ack_due: AckDue::None,
      eliciting_since_ack: 0,
      max_ack_delay: DEFAULT_MAX_ACK_DELAY,
      ack_delay_exponent: DEFAULT_ACK_DELAY_EXPONENT,
      ect0: 0,
      ect1: 0,
      ce: 0,
      has_ecn: false,
      #[cfg(feature = "simulation")]
      marks: 0,
    }
  }

  /// Overrides the local maximum ACK delay for Application Data packets.
  #[inline]
  pub(crate) const fn set_max_ack_delay(&mut self, delay: Duration) {
    self.max_ack_delay = delay;
  }

  /// Overrides the ACK delay exponent used when encoding the ACK Delay field.
  #[inline]
  pub(crate) const fn set_ack_delay_exponent(&mut self, exponent: u8) {
    self.ack_delay_exponent = if exponent > 20 { 20 } else { exponent };
  }

  /// Returns `true` if `number` has not been received yet and is not below the
  /// duplicate-suppression floor (RFC 9000 §12.3, §13.2.3).
  #[inline]
  pub(crate) fn is_new(&self, number: u64) -> bool {
    if number > MAX_PACKET_NUMBER || number < self.floor {
      return false;
    }
    if let Some(first) = self.ranges.first()
      && self.len > 0
      && number > first.largest()
    {
      return true;
    }
    let Some(active) = self.ranges.get(..self.len) else {
      return false;
    };
    for range in active {
      if number > range.largest() {
        return true;
      }
      if number >= range.smallest() {
        return false;
      }
    }
    true
  }

  /// Records a newly authenticated and fully processed packet (RFC 9000 §13.1).
  ///
  /// Returns `false` and leaves all state unchanged if `number` is a duplicate
  /// or below the floor.
  pub(crate) fn insert(
    &mut self,
    now: Time,
    number: u64,
    eliciting: bool,
    ecn: EcnCodepoint,
  ) -> bool {
    let inserted_start = if self.len > 0
      && number <= MAX_PACKET_NUMBER
      && let Some(first) = self.ranges.first_mut()
      && first.largest().saturating_add(1) == number
    {
      let start = first.smallest();
      if let Ok(merged) = AckRange::new(start, number) {
        *first = merged;
      }
      self.largest_seen = Some(number);
      self.largest_at = now;
      self.settled = self.settled.min(number).max(self.floor);
      self.unsent = self.unsent.min(number).max(self.floor);
      Some(start)
    } else {
      if !self.is_new(number) {
        return false;
      }
      if self.largest_seen.is_none_or(|prev| number > prev) {
        self.largest_seen = Some(number);
        self.largest_at = now;
      }
      let start = self.insert_range(number);
      if start.is_some() {
        self.settled = self.settled.min(number);
        self.unsent = self.unsent.min(number);
      }
      self.settled = self.settled.max(self.floor);
      self.unsent = self.unsent.max(self.floor);
      start
    };

    if !matches!(ecn, EcnCodepoint::NotEct) {
      match ecn {
        EcnCodepoint::NotEct => {}
        EcnCodepoint::Ect0 => {
          self.ect0 = self.ect0.saturating_add(1);
          self.has_ecn = true;
        }
        EcnCodepoint::Ect1 => {
          self.ect1 = self.ect1.saturating_add(1);
          self.has_ecn = true;
        }
        EcnCodepoint::Ce => {
          self.ce = self.ce.saturating_add(1);
          self.has_ecn = true;
          #[cfg(feature = "simulation")]
          {
            self.marks |= MARK_RECEIVED_ECN_CE;
          }
        }
      }
    }

    if eliciting {
      match self.space {
        Space::Initial | Space::Handshake => {
          self.ack_due = AckDue::Immediate;
        }
        Space::Data => {
          self.eliciting_since_ack = self.eliciting_since_ack.saturating_add(1);
          let out_of_order = self.largest_eliciting.is_some_and(|prev| number < prev);
          let range_start = inserted_start.unwrap_or(number);
          let new_gap = self
            .largest_eliciting
            .map_or(range_start > 0, |prev| range_start > prev.saturating_add(1));
          if out_of_order || new_gap || ecn == EcnCodepoint::Ce {
            #[cfg(feature = "simulation")]
            {
              self.marks |= MARK_RECEIVED_OUT_OF_ORDER_ACK;
            }
            self.ack_due = AckDue::Immediate;
          } else if self.eliciting_since_ack >= 2 {
            self.ack_due = AckDue::Immediate;
          } else if matches!(self.ack_due, AckDue::None) {
            self.ack_due = AckDue::Delayed(now.saturating_add(self.max_ack_delay));
          }
        }
      }
      if self.largest_eliciting.is_none_or(|prev| number > prev) {
        self.largest_eliciting = Some(number);
      }
    }

    true
  }

  /// Inserts `number` into the descending disjoint range array, merging
  /// adjacent ranges and evicting the lowest range on a 33rd range.
  ///
  /// Returns `Some(range_smallest)` if `number` is kept in the range array, or
  /// `None` if it was dropped as a 33rd lowest singleton.
  fn insert_range(&mut self, number: u64) -> Option<u64> {
    // Fast path: in-order packet extending the highest range.
    if self.len > 0
      && let Some(first) = self.ranges.first_mut()
      && first.largest().saturating_add(1) == number
    {
      let start = first.smallest();
      if let Ok(merged) = AckRange::new(start, number) {
        *first = merged;
      }
      return Some(start);
    }

    let mut pos = 0usize;
    while pos < self.len {
      let Some(range) = self.ranges.get(pos) else {
        break;
      };
      if range.largest() < number {
        break;
      }
      pos = pos.saturating_add(1);
    }

    let merge_hi = pos > 0
      && self
        .ranges
        .get(pos.saturating_sub(1))
        .is_some_and(|hi| hi.smallest() == number.saturating_add(1));
    let merge_lo = pos < self.len
      && self
        .ranges
        .get(pos)
        .is_some_and(|lo| lo.largest().saturating_add(1) == number);

    match (merge_hi, merge_lo) {
      (true, true) => {
        let hi_idx = pos.saturating_sub(1);
        let merged = self
          .ranges
          .get(hi_idx)
          .copied()
          .zip(self.ranges.get(pos).copied())
          .and_then(|(hi, lo)| AckRange::new(lo.smallest(), hi.largest()).ok());
        let start = merged.map_or(number, AckRange::smallest);
        if let Some(m) = merged
          && let Some(slot) = self.ranges.get_mut(hi_idx)
        {
          *slot = m;
        }
        // Shift ranges[pos + 1..self.len] left by one.
        let mut i = pos;
        let last = self.len.saturating_sub(1);
        while i < last {
          let next = i.saturating_add(1);
          if let Some(&val) = self.ranges.get(next)
            && let Some(dst) = self.ranges.get_mut(i)
          {
            *dst = val;
          }
          i = next;
        }
        self.len = last;
        Some(start)
      }
      (true, false) => {
        let hi_idx = pos.saturating_sub(1);
        if let Some(slot) = self.ranges.get_mut(hi_idx)
          && let Ok(ext) = AckRange::new(number, slot.largest())
        {
          *slot = ext;
        }
        Some(number)
      }
      (false, true) => {
        let mut start = number;
        if let Some(slot) = self.ranges.get_mut(pos) {
          start = slot.smallest();
          if let Ok(ext) = AckRange::new(start, number) {
            *slot = ext;
          }
        }
        Some(start)
      }
      (false, false) => {
        let single = AckRange::new(number, number).ok()?;
        if self.len == MAX_RANGES {
          #[cfg(feature = "simulation")]
          {
            self.marks |= MARK_RECEIVED_RANGE_EVICTED;
          }
          if pos >= MAX_RANGES {
            // The new singleton would be the 33rd (lowest) range: drop it and
            // advance the floor above it.
            self.floor = self.floor.max(number.saturating_add(1));
            return None;
          }
          // Evict the lowest stored range and raise the floor above it.
          if let Some(&dropped) = self.ranges.get(MAX_RANGES.saturating_sub(1)) {
            self.floor = self.floor.max(dropped.largest().saturating_add(1));
          }
          let mut i = MAX_RANGES.saturating_sub(1);
          while i > pos {
            let prev = i.saturating_sub(1);
            if let Some(&val) = self.ranges.get(prev)
              && let Some(dst) = self.ranges.get_mut(i)
            {
              *dst = val;
            }
            i = prev;
          }
          if let Some(slot) = self.ranges.get_mut(pos) {
            *slot = single;
          }
          Some(number)
        } else {
          let mut i = self.len;
          while i > pos {
            let prev = i.saturating_sub(1);
            if let Some(&val) = self.ranges.get(prev)
              && let Some(dst) = self.ranges.get_mut(i)
            {
              *dst = val;
            }
            i = prev;
          }
          if let Some(slot) = self.ranges.get_mut(pos) {
            *slot = single;
          }
          self.len = self.len.saturating_add(1);
          Some(number)
        }
      }
    }
  }

  #[inline]
  fn has_unsettled(&self) -> bool {
    self.len > 0
      && self
        .ranges
        .first()
        .is_some_and(|first| first.largest() >= self.settled)
  }

  /// Returns `true` if an ACK frame should be emitted at `now`.
  #[inline]
  pub(crate) fn should_ack(&self, now: Time) -> bool {
    if !self.has_unsettled() {
      return false;
    }
    match self.ack_due {
      AckDue::None => false,
      AckDue::Immediate => true,
      AckDue::Delayed(at) => now >= at,
    }
  }

  /// Returns the timer deadline for a delayed ACK, if one is armed.
  #[inline]
  pub(crate) fn ack_deadline(&self) -> Option<Time> {
    if !self.has_unsettled() {
      return None;
    }
    match self.ack_due {
      AckDue::Delayed(at) => Some(at),
      AckDue::None | AckDue::Immediate => None,
    }
  }

  /// Returns the current ACK-due state.
  #[inline]
  pub(crate) const fn ack_due(&self) -> AckDue {
    self.ack_due
  }

  /// Returns the largest packet number ever processed in this space.
  #[inline]
  pub(crate) const fn largest_seen(&self) -> Option<u64> {
    self.largest_seen
  }

  /// Returns the current duplicate-suppression floor.
  #[inline]
  pub(crate) const fn floor(&self) -> u64 {
    self.floor
  }

  /// Returns the lower bound below which received packets are no longer
  /// acknowledged again.
  #[cfg(test)]
  #[inline]
  pub(crate) const fn settled(&self) -> u64 {
    self.settled
  }

  /// Returns the number of tracked disjoint ranges (`0..=32`).
  #[inline]
  pub(crate) const fn range_count(&self) -> usize {
    self.len
  }

  /// Returns the cumulative ECN counts if any ECN-marked packet was received.
  #[inline]
  pub(crate) const fn ecn_counts(&self) -> Option<EcnCounts> {
    if !self.has_ecn {
      return None;
    }
    let ect0 = if self.ect0 > varint::MAX {
      varint::MAX
    } else {
      self.ect0
    };
    let ect1 = if self.ect1 > varint::MAX {
      varint::MAX
    } else {
      self.ect1
    };
    let ce = if self.ce > varint::MAX {
      varint::MAX
    } else {
      self.ce
    };
    match EcnCounts::new(ect0, ect1, ce) {
      Ok(counts) => Some(counts),
      Err(_) => None,
    }
  }

  /// Encodes an `ACK` frame carrying the highest ranges that fit into `room`
  /// octets of `out`, the delay since the largest packet arrived, and any ECN
  /// counts.
  ///
  /// Returns `Some((bytes_written, largest_acknowledged))` on success and clears
  /// the ACK-due state. Returns `None` without modifying `out` if nothing is
  /// tracked or even the highest range does not fit.
  pub(crate) fn write(&mut self, now: Time, room: usize, out: &mut [u8]) -> Option<(usize, u64)> {
    if self.len == 0 {
      return None;
    }
    let first = *self.ranges.first()?;
    let largest = first.largest();
    if largest < self.settled {
      return None;
    }
    let cap = room.min(out.len());

    let delay_ticks = if now <= self.largest_at {
      0u64
    } else {
      let elapsed_ns = now.since(self.largest_at).as_nanos();
      let delay_us = if let Ok(ns64) = u64::try_from(elapsed_ns) {
        u128::from(ns64.checked_div(1_000).unwrap_or(0))
      } else {
        elapsed_ns.checked_div(1_000).unwrap_or(0)
      };
      let shift = u32::from(self.ack_delay_exponent.min(20));
      let delay_ticks_u128 = delay_us.checked_shr(shift).unwrap_or(0);
      u64::try_from(delay_ticks_u128)
        .unwrap_or(varint::MAX)
        .min(varint::MAX)
    };

    let first_smallest = first.smallest().max(self.settled);
    let first_range = largest.saturating_sub(first_smallest);

    // Fast path: single active range with no ECN counts (in-order traffic).
    if self.len == 1 && !self.has_ecn {
      let total = 2usize
        .saturating_add(varint::len_of(largest))
        .saturating_add(varint::len_of(delay_ticks))
        .saturating_add(varint::len_of(first_range));
      if total > cap {
        return None;
      }
      let mut cur = out.get_mut(..total)?;
      put_u8(&mut cur, 0x02)?;
      put_varint(&mut cur, largest)?;
      put_varint(&mut cur, delay_ticks)?;
      put_u8(&mut cur, 0x00)?;
      put_varint(&mut cur, first_range)?;
      self.unsent = u64::MAX;
      self.ack_due = AckDue::None;
      self.eliciting_since_ack = 0;
      return Some((total, largest));
    }

    let mut limit = 1usize;
    while limit < self.len
      && self
        .ranges
        .get(limit)
        .is_some_and(|range| range.largest() >= self.settled)
    {
      limit = limit.saturating_add(1);
    }

    let ecn = self.ecn_counts();
    let ecn_len = match ecn {
      Some(c) => varint::len_of(c.ect0())
        .saturating_add(varint::len_of(c.ect1()))
        .saturating_add(varint::len_of(c.ecn_ce())),
      None => 0,
    };

    // Since MAX_RANGES == 32, ack_range_count is in 0..=31 and always encodes
    // in exactly 1 varint octet.
    let mut total = 2usize
      .saturating_add(varint::len_of(largest))
      .saturating_add(varint::len_of(delay_ticks))
      .saturating_add(varint::len_of(first_range))
      .saturating_add(ecn_len);

    if total > cap {
      return None;
    }

    let mut fit = 1usize;
    let mut prev_smallest = first_smallest;
    while fit < limit {
      let Some(range) = self.ranges.get(fit) else {
        break;
      };
      let eff_smallest = range.smallest().max(self.settled);
      let gap = prev_smallest
        .saturating_sub(range.largest())
        .saturating_sub(2);
      let span = range.largest().saturating_sub(eff_smallest);
      let extra = varint::len_of(gap).saturating_add(varint::len_of(span));
      let next_total = total.saturating_add(extra);
      if next_total > cap {
        break;
      }
      total = next_total;
      prev_smallest = eff_smallest;
      fit = fit.saturating_add(1);
    }

    let mut cur = out.get_mut(..total)?;
    put_u8(&mut cur, if ecn.is_some() { 0x03 } else { 0x02 })?;
    put_varint(&mut cur, largest)?;
    put_varint(&mut cur, delay_ticks)?;
    put_u8(&mut cur, fit.saturating_sub(1) as u8)?;
    put_varint(&mut cur, first_range)?;

    let mut prev_smallest = first_smallest;
    for range in self.ranges.get(1..fit)? {
      let eff_smallest = range.smallest().max(self.settled);
      let gap = prev_smallest
        .saturating_sub(range.largest())
        .saturating_sub(2);
      let span = range.largest().saturating_sub(eff_smallest);
      put_varint(&mut cur, gap)?;
      put_varint(&mut cur, span)?;
      prev_smallest = eff_smallest;
    }
    if let Some(c) = ecn {
      put_varint(&mut cur, c.ect0())?;
      put_varint(&mut cur, c.ect1())?;
      put_varint(&mut cur, c.ecn_ce())?;
    }

    if fit == limit {
      self.unsent = u64::MAX;
    }
    self.ack_due = AckDue::None;
    self.eliciting_since_ack = 0;
    Some((total, largest))
  }

  /// Records that an outgoing packet carrying an ACK up to `largest` has been
  /// acknowledged, so packet numbers up to `largest` need not be acknowledged
  /// again (RFC 9000 §13.2.4) while keeping stored ranges for duplicate
  /// suppression across slower paths (RFC 9000 §12.3).
  pub(crate) fn ack_acked(&mut self, largest: u64) {
    let Some(seen) = self.largest_seen else {
      return;
    };
    let cap = self.unsent.min(seen.saturating_add(1));
    self.settled = self.settled.max(largest.saturating_add(1)).min(cap);
  }

  /// Verifies all internal invariants of `Received`.
  #[cfg(feature = "simulation")]
  pub(crate) fn check(&self) -> Result<(), Broken> {
    if self.len > MAX_RANGES {
      return Err(Broken::new("received: range count exceeds MAX_RANGES"));
    }
    if self.ack_delay_exponent > 20 {
      return Err(Broken::new("received: ack_delay_exponent exceeds 20"));
    }
    if !self.has_ecn && (self.ect0 != 0 || self.ect1 != 0 || self.ce != 0) {
      return Err(Broken::new(
        "received: ECN counters non-zero while has_ecn is false",
      ));
    }
    let Some(active) = self.ranges.get(..self.len) else {
      return Err(Broken::new("received: active range slice out of bounds"));
    };
    let mut prev_smallest: Option<u64> = None;
    for range in active {
      if range.smallest() > range.largest() || range.largest() > MAX_PACKET_NUMBER {
        return Err(Broken::new("received: invalid AckRange bounds"));
      }
      if range.smallest() < self.floor {
        return Err(Broken::new("received: stored range extends below floor"));
      }
      if let Some(prev) = prev_smallest
        && range.largest().saturating_add(2) > prev
      {
        return Err(Broken::new(
          "received: ranges not strictly descending and disjoint",
        ));
      }
      prev_smallest = Some(range.smallest());
    }
    if let Some(first) = active.first() {
      match self.largest_seen {
        Some(seen) if first.largest() <= seen => {}
        _ => {
          return Err(Broken::new(
            "received: highest stored range exceeds largest_seen",
          ));
        }
      }
    }
    match self.largest_seen {
      Some(seen) if self.settled <= seen.saturating_add(1) => {}
      None if self.settled == 0 => {}
      _ => {
        return Err(Broken::new("received: settled exceeds largest_seen + 1"));
      }
    }
    if self.settled < self.floor {
      return Err(Broken::new("received: settled lies below floor"));
    }
    if self.unsent < self.floor {
      return Err(Broken::new("received: unsent lies below floor"));
    }
    if self.settled > self.unsent {
      return Err(Broken::new("received: settled exceeds unsent"));
    }
    if let Some(le) = self.largest_eliciting
      && self.largest_seen.is_none_or(|seen| le > seen)
    {
      return Err(Broken::new(
        "received: largest_eliciting exceeds largest_seen",
      ));
    }
    Ok(())
  }

  /// Computes an architecture-independent deterministic digest of `Received`.
  #[cfg(feature = "simulation")]
  pub(crate) fn digest(&self) -> u64 {
    let mut h = Hasher::new();
    h.write_u8(self.space as u8);
    h.write_u64(self.len as u64);
    for range in self.ranges.get(..self.len).unwrap_or(&[]) {
      h.write_u64(range.smallest());
      h.write_u64(range.largest());
    }
    h.write_u64(self.floor);
    h.write_u64(self.settled);
    h.write_u64(self.unsent);
    h.write_opt_u64(self.largest_seen);
    h.write_opt_u64(self.largest_eliciting);
    h.write_u64(self.largest_at.as_nanos());
    match self.ack_due {
      AckDue::None => h.write_u8(0),
      AckDue::Delayed(t) => {
        h.write_u8(1);
        h.write_u64(t.as_nanos());
      }
      AckDue::Immediate => h.write_u8(2),
    }
    h.write_u32(self.eliciting_since_ack);
    h.write_duration(self.max_ack_delay);
    h.write_u8(self.ack_delay_exponent);
    h.write_u64(self.ect0);
    h.write_u64(self.ect1);
    h.write_u64(self.ce);
    h.write_bool(self.has_ecn);
    h.finish()
  }

  /// Returns the rare-branch mark bits set since the previous call and clears them.
  #[cfg(feature = "simulation")]
  pub(crate) fn marks(&mut self) -> u128 {
    let out = self.marks;
    self.marks = 0;
    out
  }
}

#[inline]
fn put_u8(cur: &mut &mut [u8], byte: u8) -> Option<()> {
  let (dst, rest) = core::mem::take(cur).split_first_mut()?;
  *dst = byte;
  *cur = rest;
  Some(())
}

#[inline]
fn put_varint(cur: &mut &mut [u8], val: u64) -> Option<()> {
  if val < 64 {
    return put_u8(cur, val as u8);
  }
  put_varint_multi(cur, val)
}

#[inline]
fn put_varint_multi(cur: &mut &mut [u8], val: u64) -> Option<()> {
  if val < 16_384 {
    let (dst, rest) = core::mem::take(cur).split_first_chunk_mut::<2>()?;
    *dst = ((val as u16) | 0x4000).to_be_bytes();
    *cur = rest;
    Some(())
  } else if val < 1_073_741_824 {
    let (dst, rest) = core::mem::take(cur).split_first_chunk_mut::<4>()?;
    *dst = ((val as u32) | 0x8000_0000).to_be_bytes();
    *cur = rest;
    Some(())
  } else {
    let (dst, rest) = core::mem::take(cur).split_first_chunk_mut::<8>()?;
    *dst = (val | 0xc000_0000_0000_0000).to_be_bytes();
    *cur = rest;
    Some(())
  }
}

#[cfg(test)]
mod tests;
