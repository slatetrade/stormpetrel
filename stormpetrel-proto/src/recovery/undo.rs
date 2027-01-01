//! Spurious-loss tracking and congestion-control undo (RFC 9002 §6.1, RFC 9438 §4.9.2).
//!
//! Tracks up to [`UNDO_BITS`] (`1,024`) Application Data packet numbers declared
//! lost since the first congestion cut, together with the pre-cut controller
//! snapshot. When incoming acknowledgements name every tracked lost packet
//! before the retention window expires, the pre-cut congestion state is
//! returned so the sender can restore it if its window is larger.

use core::time::Duration;

use crate::{frame::AckFrame, time::Time};

#[cfg(feature = "simulation")]
use crate::simulation::Hasher;

use super::congestion::Congestion;

/// Number of packet numbers tracked in the spurious-loss bitmap (16 words × 64 bits).
pub(crate) const UNDO_BITS: usize = 1_024;

/// Number of 64-bit words in [`Undo`].
const UNDO_WORDS: usize = UNDO_BITS >> 6;

/// One 64-packet bitmap word and the timestamp of its oldest declared loss.
#[derive(Debug, Copy, Clone)]
struct Word {
  lost: u64,
  at: Time,
}

impl Word {
  const EMPTY: Self = Self {
    lost: 0,
    at: Time::from_nanos(0),
  };
}

/// Result of checking an incoming `ACK` frame against [`Undo`].
#[derive(Debug, Copy, Clone)]
pub(super) struct Named {
  /// Number of previously declared-lost packets named by the ACK.
  pub(super) wrong: u32,
  /// Highest packet number among the wrongly declared losses (`0` when `wrong == 0`).
  pub(super) largest: u64,
  /// Pre-cut controller snapshot when every tracked lost packet has now been
  /// named by ACKs (`None` otherwise).
  pub(super) back: Option<Congestion>,
}

/// Inline spurious-loss tracker for Application Data packets (non-probe only).
#[derive(Debug, Copy, Clone)]
pub(super) struct Undo {
  words: [Word; UNDO_WORDS],
  first: u64,
  active: u16,
  kept: Option<Congestion>,
}

const _: () = assert!(size_of::<Undo>() <= 432);

impl Undo {
  /// Creates an empty tracker with no lost packets and no saved snapshot.
  #[inline]
  pub(super) const fn new() -> Self {
    Self {
      words: [Word::EMPTY; UNDO_WORDS],
      first: 0,
      active: 0,
      kept: None,
    }
  }

  /// Returns whether any declared-lost packet bits are currently tracked.
  #[inline]
  pub(super) const fn is_active(&self) -> bool {
    self.active != 0
  }

  /// Returns whether a pre-cut congestion snapshot is currently held.
  #[inline]
  pub(super) const fn has_kept(&self) -> bool {
    self.kept.is_some()
  }

  /// Shifts leading empty words out so `words[0]` holds the oldest active word
  /// whenever any bit is set.
  #[inline]
  fn compact(&mut self) {
    if self.active == 0 {
      self.first = 0;
      return;
    }
    let lead = self.active.trailing_zeros() as usize;
    if lead > 0 {
      self.shift_left(lead);
    }
  }

  fn shift_left(&mut self, shift: usize) {
    if shift == 0 {
      return;
    }
    if shift >= UNDO_WORDS {
      self.words = [Word::EMPTY; UNDO_WORDS];
      self.active = 0;
      self.first = self.first.saturating_add(shift as u64);
      return;
    }
    let keep = UNDO_WORDS.saturating_sub(shift);
    let mut i = 0usize;
    while i < keep {
      if let Some(&src) = self.words.get(i.saturating_add(shift))
        && let Some(dst) = self.words.get_mut(i)
      {
        *dst = src;
      }
      i = i.saturating_add(1);
    }
    while i < UNDO_WORDS {
      if let Some(dst) = self.words.get_mut(i) {
        *dst = Word::EMPTY;
      }
      i = i.saturating_add(1);
    }
    self.active = self.active.wrapping_shr(shift as u32);
    self.first = self.first.saturating_add(shift as u64);
  }

  /// Expires words older than `keep`, clears any bits named by `ack`, and
  /// returns the count of newly discovered spurious losses plus the saved
  /// controller snapshot if every tracked loss has now been acknowledged.
  #[inline]
  pub(super) fn named(&mut self, now: Time, keep: Duration, ack: &AckFrame<'_>) -> Named {
    if self.active == 0 {
      return Named {
        wrong: 0,
        largest: 0,
        back: None,
      };
    }
    self.named_active(now, keep, ack)
  }

  #[cold]
  fn named_active(&mut self, now: Time, keep: Duration, ack: &AckFrame<'_>) -> Named {
    let mut expired = false;
    let mut i = 0usize;
    while i < UNDO_WORDS {
      if let Some(w) = self.words.get_mut(i)
        && w.lost != 0
        && now.since(w.at) > keep
      {
        *w = Word::EMPTY;
        self.active &= !1u16.wrapping_shl(i as u32);
        expired = true;
      }
      i = i.saturating_add(1);
    }
    if expired {
      self.kept = None;
      self.compact();
    }

    if self.active == 0 {
      return Named {
        wrong: 0,
        largest: 0,
        back: None,
      };
    }

    let min_pn = self.first.saturating_mul(64);
    let max_pn = self
      .first
      .saturating_add(UNDO_WORDS as u64)
      .saturating_mul(64)
      .saturating_sub(1);

    let mut wrong = 0u32;
    let mut largest = 0u64;

    for range in ack.ranges() {
      if range.largest() < min_pn {
        break;
      }
      if range.smallest() > max_pn {
        continue;
      }
      let lo = range.smallest().max(min_pn);
      let hi = range.largest().min(max_pn);
      let lo_w = usize::try_from((lo >> 6).saturating_sub(self.first)).unwrap_or(0);
      let hi_w = usize::try_from((hi >> 6).saturating_sub(self.first))
        .unwrap_or(UNDO_WORDS.saturating_sub(1))
        .min(UNDO_WORDS.saturating_sub(1));

      let mut wi = lo_w;
      while wi <= hi_w {
        let bit_lo = if wi == lo_w { (lo & 63) as u32 } else { 0 };
        let bit_hi = if wi == hi_w { (hi & 63) as u32 } else { 63 };
        let span = bit_hi.saturating_sub(bit_lo);
        let mask = (u64::MAX >> 63u32.saturating_sub(span)) << bit_lo;
        if let Some(w) = self.words.get_mut(wi) {
          let hit = w.lost & mask;
          if hit != 0 {
            w.lost &= !hit;
            if w.lost == 0 {
              w.at = Time::from_nanos(0);
              self.active &= !1u16.wrapping_shl(wi as u32);
            }
            wrong = wrong.saturating_add(hit.count_ones());
            let top_bit = 63u32.saturating_sub(hit.leading_zeros());
            let pn = self
              .first
              .saturating_add(wi as u64)
              .saturating_mul(64)
              .saturating_add(u64::from(top_bit));
            largest = largest.max(pn);
          }
        }
        wi = wi.saturating_add(1);
      }
    }

    if wrong == 0 {
      return Named {
        wrong: 0,
        largest: 0,
        back: None,
      };
    }

    if self.active == 0 {
      self.first = 0;
      let back = self.kept.take();
      return Named {
        wrong,
        largest,
        back,
      };
    }

    self.compact();
    Named {
      wrong,
      largest,
      back: None,
    }
  }

  /// Records a bitmask of Application Data packets in 64-packet word
  /// `word_idx` as declared lost at `now`.
  #[inline(never)]
  pub(super) fn lost_word(&mut self, now: Time, word_idx: u64, mask: u64) {
    if mask == 0 {
      return;
    }
    let diff = word_idx.wrapping_sub(self.first);
    if self.active != 0 && diff < UNDO_WORDS as u64 {
      let slot_idx = diff as usize;
      if let Some(slot) = self.words.get_mut(slot_idx) {
        if slot.lost == 0 {
          slot.at = now;
          self.active |= 1u16.wrapping_shl(slot_idx as u32);
        } else {
          slot.at = slot.at.min(now);
        }
        slot.lost |= mask;
      }
      return;
    }
    self.lost_slow(now, word_idx, mask);
  }

  /// Records Application Data packet `number` as declared lost at `now`.
  #[cfg(test)]
  #[inline]
  pub(super) fn lost(&mut self, now: Time, number: u64) {
    self.lost_word(now, number >> 6, 1u64.wrapping_shl((number & 63) as u32));
  }

  #[cold]
  #[inline(never)]
  fn lost_slow(&mut self, now: Time, word_idx: u64, mask: u64) {
    if self.active == 0 {
      self.first = word_idx;
      if let Some(slot) = self.words.get_mut(0) {
        *slot = Word {
          lost: mask,
          at: now,
        };
      }
      self.active = 1;
      return;
    }
    if word_idx < self.first {
      self.kept = None;
      return;
    }
    let diff = word_idx.saturating_sub(self.first);
    if diff >= UNDO_WORDS as u64 {
      self.kept = None;
      let shift = diff.saturating_sub((UNDO_WORDS as u64).saturating_sub(1));
      if shift >= UNDO_WORDS as u64 {
        self.words = [Word::EMPTY; UNDO_WORDS];
        self.first = word_idx;
        if let Some(slot) = self.words.get_mut(0) {
          *slot = Word {
            lost: mask,
            at: now,
          };
        }
        self.active = 1;
        return;
      }
      self.shift_left(usize::try_from(shift).unwrap_or(UNDO_WORDS));
    }
    let slot_idx = usize::try_from(word_idx.saturating_sub(self.first)).unwrap_or(0);
    if let Some(slot) = self.words.get_mut(slot_idx) {
      if slot.lost == 0 {
        slot.at = now;
        self.active |= 1u16.wrapping_shl(slot_idx as u32);
      } else {
        slot.at = slot.at.min(now);
      }
      slot.lost |= mask;
    }
  }

  /// Saves the pre-cut controller snapshot if none is currently kept and at
  /// least one lost packet is tracked.
  #[inline]
  pub(super) fn cut(&mut self, before: Congestion) {
    if self.active != 0 && self.kept.is_none() {
      self.kept = Some(before);
    }
  }

  /// Discards any saved pre-cut controller snapshot while preserving tracked
  /// lost bits (for example after an ECN CE cut or persistent congestion).
  #[inline]
  pub(super) fn drop_kept(&mut self) {
    self.kept = None;
  }

  /// Clears all tracked lost bits and any saved controller snapshot.
  #[inline]
  pub(super) fn clear(&mut self) {
    if self.active != 0 {
      self.clear_active();
    }
  }

  #[cold]
  #[inline(never)]
  fn clear_active(&mut self) {
    self.words = [Word::EMPTY; UNDO_WORDS];
    self.first = 0;
    self.active = 0;
    self.kept = None;
  }

  #[cfg(feature = "simulation")]
  pub(super) fn digest(&self, h: &mut Hasher) {
    h.write_u64(self.first);
    for w in &self.words {
      h.write_u64(w.lost);
      h.write_time(w.at);
    }
    match &self.kept {
      None => h.write_u8(0),
      Some(c) => {
        h.write_u8(1);
        c.digest(h);
      }
    }
  }
}
