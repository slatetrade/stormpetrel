//! Received packet number tracking and ACK generation (RFC 9000 §12.3,
//! §13.2, §13.4.1, §19.3).
//!
//! Tracks the newest 1,024 packet numbers per space in a 16-word inline ring
//! bitmap with zero heap allocation.

use core::time::Duration;

use crate::{
  frame::EcnCounts, packet_number::MAX_PACKET_NUMBER, time::Time,
  transport_params::DEFAULT_ACK_DELAY_EXPONENT, varint,
};

#[cfg(feature = "simulation")]
use crate::simulation::{
  Broken, Hasher, MARK_RECEIVED_BELOW_WINDOW, MARK_RECEIVED_CUT, MARK_RECEIVED_ECN_CE,
  MARK_RECEIVED_HELD_BACK, MARK_RECEIVED_OUT_OF_ORDER_ACK, MARK_RECEIVED_PASSED_OVER,
};

/// Number of 64-bit bitmap words kept in the ring (`16 × 64 = 1,024` numbers).
const WORDS: usize = 16;

/// Ring index mask (`WORDS - 1`, power of two).
const WORD_MASK: u64 = (WORDS as u64) - 1;

/// Default maximum delay before acknowledging an in-order ack-eliciting packet
/// in Application Data (RFC 9000 §18.2).
pub(crate) const DEFAULT_MAX_ACK_DELAY: Duration = Duration::from_millis(25);

/// Non-ack-eliciting packets received since the last ACK before an outgoing
/// packet piggybacks a voluntary ACK so the peer can prune its ACK history
/// (RFC 9000 §13.2.4).
pub(crate) const QUIET_MOST: u8 = 10;

/// Default number of in-order ack-eliciting Application Data packets that make
/// an ACK immediately due (RFC 9000 §13.2.1).
const DEFAULT_ACK_EVERY: u8 = 2;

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
///
/// Holds 1,024 packet numbers in an inline 16-word ring bitmap where number `n`
/// occupies bit `n & 63` of word `(n >> 6) & 15`, and every bit above the
/// largest received packet number in its word is zero.
#[derive(Debug, Copy, Clone)]
pub(crate) struct Received {
  bits: [u64; WORDS],
  /// One past the largest received packet number, or `0` if none has arrived.
  next: u64,
  /// Lowest packet number of the newest contiguous received range.
  run: u64,
  /// Packet numbers strictly below `settled` are no longer acknowledged.
  settled: u64,
  /// One past the largest ack-eliciting packet number received, or `0` if none.
  asked: u64,
  /// `next` at the last whole ACK frame written.
  written: u64,
  /// `next` at the whole ACK frame that began the active settlement watch, or `0`.
  watched: u64,
  /// Lowest packet number that arrived while `< written` during the active
  /// watch, or `u64::MAX` when none.
  late: u64,
  largest_at: Time,
  ack_due: AckDue,
  max_ack_delay: Duration,
  ecn: [u64; 3],
  eliciting_since_ack: u8,
  quiet_since_ack: u8,
  ack_every: u8,
  #[cfg(feature = "simulation")]
  marks: u128,
}

#[cfg(not(feature = "simulation"))]
const _: () = assert!(core::mem::size_of::<Received>() <= 256);

impl Default for Received {
  #[inline]
  fn default() -> Self {
    Self::new(Space::Initial)
  }
}

#[inline]
const fn word_index(n: u64) -> usize {
  ((n >> 6) & WORD_MASK) as usize
}

#[inline]
fn ecn_encoded_len(ecn: Option<EcnCounts>) -> usize {
  match ecn {
    Some(c) => varint::len_of(c.ect0())
      .saturating_add(varint::len_of(c.ect1()))
      .saturating_add(varint::len_of(c.ecn_ce())),
    None => 0,
  }
}

impl Received {
  /// Creates an empty tracker for `space`.
  #[inline]
  pub(crate) const fn new(space: Space) -> Self {
    let ack_every = match space {
      Space::Initial | Space::Handshake => 1,
      Space::Data => DEFAULT_ACK_EVERY,
    };
    Self {
      bits: [0; WORDS],
      next: 0,
      run: 0,
      settled: 0,
      asked: 0,
      written: 0,
      watched: 0,
      late: u64::MAX,
      largest_at: Time::from_nanos(0),
      ack_due: AckDue::None,
      max_ack_delay: DEFAULT_MAX_ACK_DELAY,
      ecn: [0; 3],
      eliciting_since_ack: 0,
      quiet_since_ack: 0,
      ack_every,
      #[cfg(feature = "simulation")]
      marks: 0,
    }
  }

  /// Overrides how many in-order ack-eliciting Application Data packets make
  /// an ACK immediately due (`2` by default, clamped to at least `1`).
  #[inline]
  pub(crate) const fn set_ack_every(&mut self, n: u8) {
    self.ack_every = if n == 0 { 1 } else { n };
  }

  /// Overrides the local maximum ACK delay for Application Data packets.
  #[inline]
  pub(crate) const fn set_max_ack_delay(&mut self, delay: Duration) {
    self.max_ack_delay = delay;
  }

  #[inline]
  fn word(&self, n: u64) -> u64 {
    self.bits.get(word_index(n)).copied().unwrap_or(0)
  }

  #[inline]
  fn word_at(&self, w: u64) -> u64 {
    self
      .bits
      .get((w & WORD_MASK) as usize)
      .copied()
      .unwrap_or(0)
  }

  #[inline]
  fn word_mut(&mut self, n: u64) -> Option<&mut u64> {
    self.bits.get_mut(word_index(n))
  }

  #[inline]
  fn has_bit(&self, n: u64) -> bool {
    (self.word(n) & 1u64.wrapping_shl((n & 63) as u32)) != 0
  }

  #[inline]
  const fn low(&self) -> u64 {
    let floor = self.floor();
    if self.settled > floor {
      self.settled
    } else {
      floor
    }
  }

  /// Returns the lowest number in the contiguous run of ones ending at `n`,
  /// clamped to at least `low`.
  #[inline]
  fn start_of(&self, mut n: u64, low: u64) -> u64 {
    loop {
      let have = ((n & 63) as u32).saturating_add(1);
      let shifted = self.word(n).wrapping_shl(64u32.saturating_sub(have));
      let ones = shifted.leading_ones();
      if ones < have {
        return n.saturating_add(1).saturating_sub(u64::from(ones)).max(low);
      }
      let word_start = n.saturating_add(1).saturating_sub(u64::from(have));
      if word_start <= low {
        return low;
      }
      n = word_start.saturating_sub(1);
    }
  }

  /// Returns `true` if `number` has not been received yet and is not below the
  /// duplicate-suppression window (RFC 9000 §12.3, §13.2.3).
  #[inline]
  pub(crate) fn is_new(&self, number: u64) -> bool {
    if number > MAX_PACKET_NUMBER || number < self.floor() {
      return false;
    }
    if number >= self.next {
      return true;
    }
    !self.has_bit(number)
  }

  /// Records a newly authenticated and fully processed packet (RFC 9000 §13.1).
  ///
  /// Returns `false` and leaves all state unchanged if `number` is a duplicate
  /// or lies below the duplicate-suppression window.
  pub(crate) fn insert(
    &mut self,
    now: Time,
    number: u64,
    eliciting: bool,
    ecn: EcnCodepoint,
  ) -> bool {
    let start = if number == self.next && number <= MAX_PACKET_NUMBER {
      let bit_pos = (number & 63) as u32;
      if let Some(slot) = self.word_mut(number) {
        if bit_pos == 0 {
          *slot = 1;
        } else {
          *slot |= 1u64.wrapping_shl(bit_pos);
        }
      }
      self.next = number.saturating_add(1);
      self.largest_at = now;
      self.run
    } else {
      if number > MAX_PACKET_NUMBER {
        return false;
      }
      let floor = self.floor();
      if number < floor {
        #[cfg(feature = "simulation")]
        {
          self.marks |= MARK_RECEIVED_BELOW_WINDOW;
        }
        return false;
      }
      if number > self.next {
        let new_word = number >> 6;
        if self.next > 0 {
          let old_word = self.next.saturating_sub(1) >> 6;
          let gap_words = new_word.saturating_sub(old_word);
          if gap_words >= WORDS as u64 {
            self.bits = [0; WORDS];
          } else {
            let mut k = 0u64;
            while k < gap_words {
              if let Some(slot) = self
                .bits
                .get_mut((new_word.wrapping_sub(k) & WORD_MASK) as usize)
              {
                *slot = 0;
              }
              k = k.saturating_add(1);
            }
          }
        }
        if let Some(slot) = self.word_mut(number) {
          *slot |= 1u64.wrapping_shl((number & 63) as u32);
        }
        self.run = number;
        self.next = number.saturating_add(1);
        self.largest_at = now;
        number
      } else {
        let bit = 1u64.wrapping_shl((number & 63) as u32);
        let Some(slot) = self.word_mut(number) else {
          return false;
        };
        if (*slot & bit) != 0 {
          return false;
        }
        *slot |= bit;
        self.settled = self.settled.min(number);
        if self.watched != 0 && number < self.written {
          self.late = self.late.min(number);
        }
        let s = self.start_of(number, floor);
        if number.saturating_add(1) == self.run {
          self.run = s;
        }
        s
      }
    };

    if !matches!(ecn, EcnCodepoint::NotEct) {
      let [ect0, ect1, ce] = &mut self.ecn;
      match ecn {
        EcnCodepoint::NotEct => {}
        EcnCodepoint::Ect0 => *ect0 = ect0.saturating_add(1),
        EcnCodepoint::Ect1 => *ect1 = ect1.saturating_add(1),
        EcnCodepoint::Ce => {
          *ce = ce.saturating_add(1);
          #[cfg(feature = "simulation")]
          {
            self.marks |= MARK_RECEIVED_ECN_CE;
          }
        }
      }
    }

    if eliciting {
      self.eliciting_since_ack = self.eliciting_since_ack.saturating_add(1);
      if number < self.asked || start > self.asked || matches!(ecn, EcnCodepoint::Ce) {
        #[cfg(feature = "simulation")]
        {
          self.marks |= MARK_RECEIVED_OUT_OF_ORDER_ACK;
        }
        self.ack_due = AckDue::Immediate;
      } else if self.eliciting_since_ack >= self.ack_every {
        self.ack_due = AckDue::Immediate;
      } else if matches!(self.ack_due, AckDue::None) {
        self.ack_due = AckDue::Delayed(now.saturating_add(self.max_ack_delay));
      }
      self.asked = self.asked.max(number.saturating_add(1));
    } else {
      self.quiet_since_ack = self.quiet_since_ack.saturating_add(1);
    }

    true
  }

  /// Returns `true` if an ACK frame should be emitted at `now`.
  #[inline]
  pub(crate) const fn should_ack(&self, now: Time) -> bool {
    match self.ack_due {
      AckDue::None => false,
      AckDue::Immediate => true,
      AckDue::Delayed(at) => now.as_nanos() >= at.as_nanos(),
    }
  }

  /// Returns the timer deadline for a delayed ACK, if one is armed.
  #[inline]
  pub(crate) const fn ack_deadline(&self) -> Option<Time> {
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
    self.next.checked_sub(1)
  }

  /// Returns the current duplicate-suppression floor (`64 × max(0, (largest >> 6) - 15)`).
  #[inline]
  pub(crate) const fn floor(&self) -> u64 {
    if self.next == 0 {
      return 0;
    }
    let top_word = self.next.saturating_sub(1) >> 6;
    top_word.saturating_sub((WORDS as u64).saturating_sub(1)) << 6
  }

  /// Returns the lower bound below which received packets are no longer
  /// acknowledged again.
  #[cfg(test)]
  #[inline]
  pub(crate) const fn settled(&self) -> u64 {
    self.settled
  }

  /// Returns `true` if an ACK frame should ride along on an outgoing packet:
  /// at least one ack-eliciting packet has not yet been acknowledged, or more
  /// than [`QUIET_MOST`] non-ack-eliciting packets arrived since the last ACK.
  #[inline]
  pub(crate) const fn rides(&self) -> bool {
    self.eliciting_since_ack > 0 || self.quiet_since_ack > QUIET_MOST
  }

  /// Returns the number of disjoint received ranges extending to or above
  /// `settled` within the tracked window (`0..=512`).
  pub(crate) fn open_ranges(&self) -> usize {
    if self.settled >= self.next {
      return 0;
    }
    let low = self.low();
    if self.run <= low {
      return 1;
    }
    let n = self.run.saturating_sub(1);
    let lo_w = low >> 6;
    let hi_w = n >> 6;
    let mut count = 1usize;
    let mut w = lo_w;
    while w <= hi_w {
      let mut x = self.word_at(w);
      if w == hi_w {
        let drop_top = 63u32.saturating_sub((n & 63) as u32);
        x &= u64::MAX.wrapping_shr(drop_top);
      }
      if w == lo_w {
        x &= u64::MAX.wrapping_shl((low & 63) as u32);
      }
      let below = if w == lo_w {
        0
      } else {
        self.word_at(w.saturating_sub(1)) >> 63
      };
      let starts = x & !(x.wrapping_shl(1) | below);
      count = count.saturating_add(starts.count_ones() as usize);
      w = w.saturating_add(1);
    }
    count
  }

  /// Returns the varint width (`1` or `2`) used for `ack_range_count`.
  ///
  /// When `self.run - low <= 127`, at most 63 disjoint ranges can sit below
  /// `self.run` (`open_ranges() <= 64`), so the count always fits in 1 octet
  /// without scanning words.
  #[inline]
  fn range_count_width(&self, low: u64) -> usize {
    if self.run.saturating_sub(low) <= 127 || self.open_ranges() <= 64 {
      1
    } else {
      2
    }
  }

  /// Returns the cumulative ECN counts if any ECN-marked packet was received.
  #[inline]
  pub(crate) const fn ecn_counts(&self) -> Option<EcnCounts> {
    let [e0, e1, e2] = self.ecn;
    if (e0 | e1 | e2) == 0 {
      return None;
    }
    let ect0 = if e0 > varint::MAX { varint::MAX } else { e0 };
    let ect1 = if e1 > varint::MAX { varint::MAX } else { e1 };
    let ce = if e2 > varint::MAX { varint::MAX } else { e2 };
    match EcnCounts::new(ect0, ect1, ce) {
      Ok(counts) => Some(counts),
      Err(_) => None,
    }
  }

  #[inline]
  fn ack_delay_ticks(&self, now: Time) -> u64 {
    let elapsed_ns = now.as_nanos().saturating_sub(self.largest_at.as_nanos());
    let delay_us = elapsed_ns.checked_div(1_000).unwrap_or(0);
    (delay_us >> u32::from(DEFAULT_ACK_DELAY_EXPONENT)).min(varint::MAX)
  }

  /// Visits each disjoint received range strictly below `self.run` down to
  /// `low`, passing `(gap, span)` to `f`. Returns `true` if `f` stopped early.
  ///
  /// Every visited range lies within `[low, self.run - 2]` inside the 1,024-bit
  /// window, so both `gap` and `span` are strictly below `1,024`.
  #[inline]
  fn for_each_extra_range(
    &self,
    first_start: u64,
    low: u64,
    mut f: impl FnMut(u64, u64) -> bool,
  ) -> bool {
    if self.run.saturating_sub(low) < 2 {
      return false;
    }
    let start_at = self.run.wrapping_sub(2);
    let low_w = low >> 6;
    let low_mask = u64::MAX.wrapping_shl((low & 63) as u32);
    let mut w = start_at >> 6;
    let mut bits_left = ((start_at & 63) as u32).wrapping_add(1);
    let mut raw = self.word_at(w);
    if w == low_w {
      raw &= low_mask;
    }
    let mut rem = raw.wrapping_shl(64u32.wrapping_sub(bits_left));
    let mut prev = first_start;

    loop {
      while rem == 0 {
        if w == low_w {
          return false;
        }
        w = w.wrapping_sub(1);
        rem = self.word_at(w);
        if w == low_w {
          rem &= low_mask;
        }
        bits_left = 64;
      }

      let lz = rem.leading_zeros();
      // `rem != 0`, so `lz < bits_left <= 64` and `hi_bit` is in `0..64`.
      let hi_bit = bits_left.wrapping_sub(1).wrapping_sub(lz);
      let hi = (w << 6) | u64::from(hi_bit);
      rem = rem.wrapping_shl(lz);
      bits_left = bits_left.wrapping_sub(lz);

      let ones = rem.leading_ones();
      let (lo, span) = if ones < bits_left {
        let span = u64::from(ones.wrapping_sub(1));
        rem = rem.wrapping_shl(ones);
        bits_left = bits_left.wrapping_sub(ones);
        (hi.wrapping_sub(span), span)
      } else {
        let mut lo = w << 6;
        rem = 0;
        bits_left = 0;
        while w > low_w {
          w = w.wrapping_sub(1);
          let mut nw = self.word_at(w);
          if w == low_w {
            nw &= low_mask;
          }
          let no = nw.leading_ones();
          if no == 64 {
            lo = w << 6;
          } else {
            let rem_bits = 64u32.wrapping_sub(no);
            lo = (w << 6).wrapping_add(u64::from(rem_bits));
            rem = nw.wrapping_shl(no);
            bits_left = rem_bits;
            break;
          }
        }
        (lo, hi.wrapping_sub(lo))
      };

      let gap = prev.wrapping_sub(hi).wrapping_sub(2);
      if !f(gap, span) {
        return true;
      }
      prev = lo;
    }
  }

  /// Returns the exact number of octets that `write(now, room, 0, ..)` will
  /// write, or `0` if nothing can be written into `room`.
  #[inline]
  pub(crate) fn encoded_len(&self, now: Time, room: usize) -> usize {
    if self.settled >= self.next {
      return 0;
    }
    let largest = self.next.wrapping_sub(1);
    let low = self.low();
    let first_start = self.run.max(self.settled);
    let first_range = largest.wrapping_sub(first_start);
    let delay_ticks = self.ack_delay_ticks(now);
    let ecn_len = ecn_encoded_len(self.ecn_counts());
    let wide = self.range_count_width(low);
    let mut total = 1usize
      .wrapping_add(varint::len_of(largest))
      .wrapping_add(varint::len_of(delay_ticks))
      .wrapping_add(wide)
      .wrapping_add(varint::len_of(first_range))
      .wrapping_add(ecn_len);
    if total > room {
      return 0;
    }
    if self.run.saturating_sub(low) < 2 {
      return total;
    }

    // Within a single 64-bit word every intra-word gap and span is below 64
    // (1 varint octet each), so complete ranges inside a word can be counted
    // with one `count_ones` instead of looping per range; only word-crossing
    // gaps and runs can take a 2-octet varint.
    let start_at = self.run.wrapping_sub(2);
    let low_w = low >> 6;
    let low_mask = u64::MAX.wrapping_shl((low & 63) as u32);
    let mut w = start_at >> 6;
    let mut x = self.word_at(w) & u64::MAX.wrapping_shr(63u32.wrapping_sub((start_at & 63) as u32));
    if w == low_w {
      x &= low_mask;
    }

    let mut prev = first_start;
    let mut in_run = false;
    let mut run_hi = 0u64;

    loop {
      if in_run {
        if (x as i64) < 0 {
          let top_ones = x.leading_ones();
          if top_ones == 64 {
            if w == low_w {
              let gap = prev.wrapping_sub(run_hi).wrapping_sub(2);
              let span = run_hi.wrapping_sub(low);
              let more = 2usize
                .wrapping_add(usize::from(gap >= 64))
                .wrapping_add(usize::from(span >= 64));
              let next_total = total.wrapping_add(more);
              if next_total <= room {
                total = next_total;
              }
              return total;
            }
            w = w.wrapping_sub(1);
            x = self.word_at(w);
            if w == low_w {
              x &= low_mask;
            }
            continue;
          }
          let lo = (w << 6).wrapping_add(u64::from(64u32.wrapping_sub(top_ones)));
          let gap = prev.wrapping_sub(run_hi).wrapping_sub(2);
          let span = run_hi.wrapping_sub(lo);
          let more = 2usize
            .wrapping_add(usize::from(gap >= 64))
            .wrapping_add(usize::from(span >= 64));
          let next_total = total.wrapping_add(more);
          if next_total > room {
            return total;
          }
          total = next_total;
          prev = lo;
          in_run = false;
          x &= u64::MAX.wrapping_shr(top_ones);
        } else {
          let lo = w.wrapping_add(1) << 6;
          let gap = prev.wrapping_sub(run_hi).wrapping_sub(2);
          let span = run_hi.wrapping_sub(lo);
          let more = 2usize
            .wrapping_add(usize::from(gap >= 64))
            .wrapping_add(usize::from(span >= 64));
          let next_total = total.wrapping_add(more);
          if next_total > room {
            return total;
          }
          total = next_total;
          prev = lo;
          in_run = false;
        }
      }

      if x != 0 {
        let has_bot = (x & 1) != 0 && w > low_w;
        let (x_c, bot_ones) = if has_bot {
          let bo = x.trailing_ones();
          let xc = if bo == 64 {
            0
          } else {
            x & u64::MAX.wrapping_shl(bo)
          };
          (xc, bo)
        } else {
          (x, 0)
        };

        if x_c != 0 {
          let k = (x_c & !x_c.wrapping_shl(1)).count_ones() as usize;
          let top_hi = (w << 6) | u64::from(63u32.wrapping_sub(x_c.leading_zeros()));
          let first_gap = prev.wrapping_sub(top_hi).wrapping_sub(2);
          let first_wide = usize::from(first_gap >= 64);
          let word_bytes = (k << 1).wrapping_add(first_wide);
          let next_total = total.wrapping_add(word_bytes);
          if next_total <= room {
            total = next_total;
            prev = (w << 6) | u64::from(x_c.trailing_zeros());
          } else {
            let first_cost = 2usize.wrapping_add(first_wide);
            let after_first = total.wrapping_add(first_cost);
            if after_first > room {
              return total;
            }
            let extra_fit = room.wrapping_sub(after_first) & !1usize;
            return after_first.wrapping_add(extra_fit);
          }
        }

        if has_bot {
          in_run = true;
          run_hi = (w << 6) | u64::from(bot_ones.wrapping_sub(1));
        }
      }

      if w == low_w {
        return total;
      }
      w = w.wrapping_sub(1);
      x = self.word_at(w);
      if w == low_w {
        x &= low_mask;
      }
    }
  }

  /// Encodes an `ACK` frame carrying the highest open ranges that fit into
  /// `room` octets of `out`, the delay since the largest packet arrived, and
  /// any ECN counts, using non-minimal varints for `ACK Delay`,
  /// `First ACK Range`, and `Largest Acknowledged` (in that order) if needed
  /// to reach at least `least` octets.
  ///
  /// Returns `Some((bytes_written, Some(largest)))` for a whole frame (clearing
  /// ACK-due state and advancing the settlement watch), `Some((bytes_written,
  /// None))` for a cut frame (keeping counts owed, re-arming a due ACK for
  /// `max_ack_delay`, and leaving the watch untouched), or `None` without
  /// modifying `out` if nothing is open, the frame does not fit in `room`, or
  /// `least` cannot be reached.
  pub(crate) fn write(
    &mut self,
    now: Time,
    room: usize,
    least: usize,
    out: &mut [u8],
  ) -> Option<(usize, Option<u64>)> {
    if self.settled >= self.next {
      return None;
    }
    let cap = room.min(out.len());
    if least > cap {
      return None;
    }
    let largest = self.next.saturating_sub(1);
    let low = self.low();
    let first_start = self.run.max(self.settled);
    let first_range = largest.saturating_sub(first_start);
    let delay_ticks = self.ack_delay_ticks(now);

    if self.run <= low && least == 0 && self.ecn == [0; 3] {
      let total = 2usize
        .saturating_add(varint::len_of(largest))
        .saturating_add(varint::len_of(delay_ticks))
        .saturating_add(varint::len_of(first_range));
      if total > cap {
        return None;
      }
      let mut cur = out.get_mut(..total)?;
      put_u8(&mut cur, 0x02)?;
      put_varint_min(&mut cur, largest)?;
      put_varint_min(&mut cur, delay_ticks)?;
      put_u8(&mut cur, 0x00)?;
      put_varint_min(&mut cur, first_range)?;
      if !cur.is_empty() {
        return None;
      }
      self.finish_whole();
      return Some((total, Some(largest)));
    }

    let ecn = self.ecn_counts();
    let ecn_len = ecn_encoded_len(ecn);
    let wide = self.range_count_width(low);
    let w_largest_min = varint::len_of(largest);
    let w_delay_min = varint::len_of(delay_ticks);
    let w_first_min = varint::len_of(first_range);
    let min_header = 1usize
      .saturating_add(w_largest_min)
      .saturating_add(w_delay_min)
      .saturating_add(wide)
      .saturating_add(w_first_min);
    let min_base = min_header.saturating_add(ecn_len);
    if min_base > cap {
      return None;
    }

    if least <= min_base {
      let body_cap = cap.saturating_sub(ecn_len);
      let mut body_pos = min_header;
      let mut count = 1u64;
      let cut = self.for_each_extra_range(first_start, low, |gap, span| {
        let more = 2usize
          .wrapping_add(usize::from(gap >= 64))
          .wrapping_add(usize::from(span >= 64));
        let next_pos = body_pos.wrapping_add(more);
        if next_pos > body_cap {
          return false;
        }
        if let Some(mut dst) = out.get_mut(body_pos..next_pos)
          && put_varint_min(&mut dst, gap).is_some()
          && put_varint_min(&mut dst, span).is_some()
          && dst.is_empty()
        {
          body_pos = next_pos;
          count = count.wrapping_add(1);
          true
        } else {
          false
        }
      });

      let total = body_pos.saturating_add(ecn_len);
      let mut head = out.get_mut(..min_header)?;
      put_u8(&mut head, if ecn.is_some() { 0x03 } else { 0x02 })?;
      put_varint_min(&mut head, largest)?;
      put_varint_min(&mut head, delay_ticks)?;
      put_varint_width(&mut head, count.saturating_sub(1), wide)?;
      put_varint_min(&mut head, first_range)?;
      if !head.is_empty() {
        return None;
      }
      if let Some(c) = ecn {
        let mut tail = out.get_mut(body_pos..total)?;
        put_varint_min(&mut tail, c.ect0())?;
        put_varint_min(&mut tail, c.ect1())?;
        put_varint_min(&mut tail, c.ecn_ce())?;
        if !tail.is_empty() {
          return None;
        }
      }
      return Some(self.finish_frame(now, total, largest, cut));
    }

    // `least > min_base`: plan range fit and field widening before touching `out`.
    let mut plan_total = min_base;
    let mut plan_count = 1u64;
    let cut = self.for_each_extra_range(first_start, low, |gap, span| {
      let next_total = plan_total
        .saturating_add(varint::len_of(gap))
        .saturating_add(varint::len_of(span));
      if next_total > cap {
        return false;
      }
      plan_total = next_total;
      plan_count = plan_count.saturating_add(1);
      true
    });

    let (w_delay, w_first, w_largest, total) = if plan_total < least {
      widen_fields(
        plan_total,
        least,
        cap,
        w_delay_min,
        w_first_min,
        w_largest_min,
      )?
    } else {
      (w_delay_min, w_first_min, w_largest_min, plan_total)
    };

    let mut cur = out.get_mut(..total)?;
    put_u8(&mut cur, if ecn.is_some() { 0x03 } else { 0x02 })?;
    put_varint_width(&mut cur, largest, w_largest)?;
    put_varint_width(&mut cur, delay_ticks, w_delay)?;
    put_varint_width(&mut cur, plan_count.saturating_sub(1), wide)?;
    put_varint_width(&mut cur, first_range, w_first)?;

    if plan_count > 1 {
      let mut emitted = 1u64;
      let mut ok = true;
      let _ = self.for_each_extra_range(first_start, low, |gap, span| {
        if emitted >= plan_count {
          return false;
        }
        if put_varint_min(&mut cur, gap).is_none() || put_varint_min(&mut cur, span).is_none() {
          ok = false;
          return false;
        }
        emitted = emitted.saturating_add(1);
        true
      });
      if !ok {
        return None;
      }
    }

    if let Some(c) = ecn {
      put_varint_min(&mut cur, c.ect0())?;
      put_varint_min(&mut cur, c.ect1())?;
      put_varint_min(&mut cur, c.ecn_ce())?;
    }
    if !cur.is_empty() {
      return None;
    }

    Some(self.finish_frame(now, total, largest, cut))
  }

  #[inline]
  fn finish_whole(&mut self) {
    #[cfg(feature = "simulation")]
    if self.floor() > self.written {
      self.marks |= MARK_RECEIVED_PASSED_OVER;
    }
    self.ack_due = AckDue::None;
    self.eliciting_since_ack = 0;
    self.quiet_since_ack = 0;
    if self.watched == 0 && self.next > self.written {
      self.watched = self.next;
      self.late = u64::MAX;
    }
    self.written = self.next;
  }

  #[inline]
  fn finish_frame(
    &mut self,
    now: Time,
    total: usize,
    largest: u64,
    cut: bool,
  ) -> (usize, Option<u64>) {
    if cut {
      #[cfg(feature = "simulation")]
      {
        self.marks |= MARK_RECEIVED_CUT;
        if self.floor() > self.written {
          self.marks |= MARK_RECEIVED_PASSED_OVER;
        }
      }
      if self.should_ack(now) {
        self.ack_due = AckDue::Delayed(now.saturating_add(self.max_ack_delay));
      }
      (total, None)
    } else {
      self.finish_whole();
      (total, Some(largest))
    }
  }

  /// Records that an outgoing packet carrying a whole ACK up to `largest` has
  /// been acknowledged, advancing `settled` only over numbers that the
  /// acknowledged frame definitely named (RFC 9000 §13.2.4) while keeping the
  /// bitmap intact for duplicate suppression (RFC 9000 §12.3).
  pub(crate) fn ack_acked(&mut self, largest: u64) {
    let end = largest.saturating_add(1).min(self.written);
    if self.watched != 0 && end >= self.watched {
      let reach = end.min(self.late);
      self.settled = self.settled.max(reach);
      if self.late < end {
        self.watched = 0;
        self.late = u64::MAX;
        #[cfg(feature = "simulation")]
        {
          self.marks |= MARK_RECEIVED_HELD_BACK;
        }
      }
    }
  }

  /// Verifies all internal invariants of `Received`.
  #[cfg(feature = "simulation")]
  pub(crate) fn check(&self) -> Result<(), Broken> {
    if self.ack_every == 0 {
      return Err(Broken::new("received: ack_every is zero"));
    }
    if self.next > MAX_PACKET_NUMBER.saturating_add(1) {
      return Err(Broken::new("received: next exceeds MAX_PACKET_NUMBER + 1"));
    }
    if matches!(self.ack_due, AckDue::None) != (self.eliciting_since_ack == 0) {
      return Err(Broken::new(
        "received: ack_due disagrees with eliciting_since_ack",
      ));
    }
    if self.next == 0 {
      if self.bits.iter().any(|&w| w != 0) {
        return Err(Broken::new("received: non-zero bits while empty"));
      }
      if self.run != 0
        || self.settled != 0
        || self.asked != 0
        || self.written != 0
        || self.watched != 0
        || self.quiet_since_ack != 0
      {
        return Err(Broken::new("received: non-zero fields while empty"));
      }
      if self.late != u64::MAX {
        return Err(Broken::new("received: late set while empty"));
      }
      if self.ecn != [0; 3] {
        return Err(Broken::new("received: ECN counters non-zero while empty"));
      }
      return Ok(());
    }

    let top = self.next.saturating_sub(1);
    if self.word(top).wrapping_shr((top & 63) as u32) != 1 {
      return Err(Broken::new(
        "received: largest bit missing or bit set above largest",
      ));
    }
    let floor = self.floor();
    if self.run > top {
      return Err(Broken::new("received: run exceeds largest"));
    }
    let run_clamped = self.run.max(floor);
    let actual_start = self.start_of(top, floor);
    if actual_start > run_clamped {
      return Err(Broken::new("received: missing bit inside newest run"));
    }
    if actual_start < run_clamped {
      return Err(Broken::new("received: run stops above adjacent set bit"));
    }
    if self.settled > self.written {
      return Err(Broken::new("received: settled exceeds written"));
    }
    if self.written > self.next {
      return Err(Broken::new("received: written exceeds next"));
    }
    if self.watched > self.written {
      return Err(Broken::new("received: watched exceeds written"));
    }
    if self.asked > self.next {
      return Err(Broken::new("received: asked exceeds next"));
    }
    if self.watched != 0 && self.settled > self.late {
      return Err(Broken::new("received: settled exceeds late during watch"));
    }
    if self.watched == 0 && self.late != u64::MAX {
      return Err(Broken::new("received: late set without active watch"));
    }
    if self.asked > floor && !self.has_bit(self.asked.saturating_sub(1)) {
      return Err(Broken::new("received: asked bit not set in window"));
    }
    if self.settled >= self.next && self.quiet_since_ack > 0 {
      return Err(Broken::new(
        "received: quiet_since_ack non-zero while all settled",
      ));
    }
    Ok(())
  }

  /// Computes an architecture-independent deterministic digest of `Received`.
  #[cfg(feature = "simulation")]
  pub(crate) fn digest(&self) -> u64 {
    let mut h = Hasher::new();
    for &w in &self.bits {
      h.write_u64(w);
    }
    h.write_u64(self.next);
    h.write_u64(self.run);
    h.write_u64(self.settled);
    h.write_u64(self.asked);
    h.write_u64(self.written);
    h.write_u64(self.watched);
    h.write_u64(self.late);
    h.write_u64(self.largest_at.as_nanos());
    match self.ack_due {
      AckDue::None => h.write_u8(0),
      AckDue::Delayed(t) => {
        h.write_u8(1);
        h.write_u64(t.as_nanos());
      }
      AckDue::Immediate => h.write_u8(2),
    }
    h.write_duration(self.max_ack_delay);
    for &c in &self.ecn {
      h.write_u64(c);
    }
    h.write_u8(self.eliciting_since_ack);
    h.write_u8(self.quiet_since_ack);
    h.write_u8(self.ack_every);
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
fn widen_fields(
  plan_total: usize,
  least: usize,
  cap: usize,
  w_delay_min: usize,
  w_first_min: usize,
  w_largest_min: usize,
) -> Option<(usize, usize, usize, usize)> {
  for wl in [1usize, 2, 4, 8] {
    if wl < w_largest_min {
      continue;
    }
    for wf in [1usize, 2, 4, 8] {
      if wf < w_first_min {
        continue;
      }
      for wd in [1usize, 2, 4, 8] {
        if wd < w_delay_min {
          continue;
        }
        let cand = plan_total
          .saturating_add(wl.saturating_sub(w_largest_min))
          .saturating_add(wf.saturating_sub(w_first_min))
          .saturating_add(wd.saturating_sub(w_delay_min));
        if cand >= least && cand <= cap {
          return Some((wd, wf, wl, cand));
        }
      }
    }
  }
  None
}

#[inline]
fn put_u8(cur: &mut &mut [u8], byte: u8) -> Option<()> {
  let (dst, rest) = core::mem::take(cur).split_first_mut()?;
  *dst = byte;
  *cur = rest;
  Some(())
}

#[inline]
fn put_varint_min(cur: &mut &mut [u8], val: u64) -> Option<()> {
  if val < 64 {
    put_u8(cur, val as u8)
  } else if val < 16_384 {
    let (dst, rest) = core::mem::take(cur).split_first_chunk_mut::<2>()?;
    *dst = ((val as u16) | 0x4000).to_be_bytes();
    *cur = rest;
    Some(())
  } else if val < 1_073_741_824 {
    let (dst, rest) = core::mem::take(cur).split_first_chunk_mut::<4>()?;
    *dst = ((val as u32) | 0x8000_0000).to_be_bytes();
    *cur = rest;
    Some(())
  } else if val <= varint::MAX {
    let (dst, rest) = core::mem::take(cur).split_first_chunk_mut::<8>()?;
    *dst = (val | 0xc000_0000_0000_0000).to_be_bytes();
    *cur = rest;
    Some(())
  } else {
    None
  }
}

#[inline]
fn put_varint_width(cur: &mut &mut [u8], val: u64, width: usize) -> Option<()> {
  match width {
    1 => {
      if val >= 64 {
        return None;
      }
      put_u8(cur, u8::try_from(val).ok()?)
    }
    2 => {
      if val >= 16_384 {
        return None;
      }
      let (dst, rest) = core::mem::take(cur).split_first_chunk_mut::<2>()?;
      *dst = (u16::try_from(val).ok()? | 0x4000).to_be_bytes();
      *cur = rest;
      Some(())
    }
    4 => {
      if val >= 1_073_741_824 {
        return None;
      }
      let (dst, rest) = core::mem::take(cur).split_first_chunk_mut::<4>()?;
      *dst = (u32::try_from(val).ok()? | 0x8000_0000).to_be_bytes();
      *cur = rest;
      Some(())
    }
    8 => {
      if val > varint::MAX {
        return None;
      }
      let (dst, rest) = core::mem::take(cur).split_first_chunk_mut::<8>()?;
      *dst = (val | 0xc000_0000_0000_0000).to_be_bytes();
      *cur = rest;
      Some(())
    }
    _ => None,
  }
}

#[cfg(test)]
mod tests;
