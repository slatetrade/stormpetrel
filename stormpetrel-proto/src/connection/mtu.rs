//! Path MTU discovery (DPLPMTUD) and burst-based black-hole detection
//! (RFC 9000 §14.2, §14.3; RFC 8899).

use core::time::Duration;

use crate::time::Time;

#[cfg(feature = "simulation")]
use crate::simulation::{
  Broken, Hasher, MARK_MTU_FALLEN, MARK_MTU_GROWN, MARK_MTU_PROBE_ORPHANED_CLEARED,
  MARK_MTU_PROBE_RETRIED, MARK_MTU_REPROBE_AFTER_AGAIN,
};

/// Minimum QUIC UDP payload size (RFC 9000 §14.1).
const MTU_FLOOR: u16 = 1_200;

/// Default maximum UDP payload size for Ethernet over IPv6 (1,500 - 40 - 8).
pub(crate) const MTU_MOST: u16 = 1_452;

/// Search termination granularity: probing stops once `high - size < MTU_STEP`.
pub(crate) const MTU_STEP: u16 = 20;

/// Consecutive losses of one probe size required before lowering `high`.
pub(crate) const MTU_TRIES: u8 = 3;

/// Full-sized datagrams sent before starting the search unless datagrams are
/// negotiated (`at_once`).
pub(crate) const MTU_FULL: u8 = 10;

/// Interval before re-probing upward after a completed search (`size < top`).
pub(crate) const MTU_AGAIN: Duration = Duration::from_secs(600);

/// Cool-off interval after black-hole fallback before probing resumes.
pub(crate) const MTU_REST: Duration = Duration::from_secs(60);

/// Maximum suspicious loss bursts tolerated before declaring a black hole
/// (the 4th suspicious burst triggers fallback to 1,200).
pub(crate) const MTU_BURSTS: usize = 3;

/// Maximum tracked loss bursts and acknowledged-size proofs.
const TRACK_CAP: usize = 4;

#[cfg(feature = "simulation")]
const MARK_MTU_SHIFT: u32 = 64;

/// Size change reported by [`Mtu::look`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum Change {
  /// Active MTU did not change.
  None,
  /// A probe was acknowledged and raised the active MTU.
  Grown,
  /// More than `MTU_BURSTS` suspicious bursts occurred; MTU fell back to 1,200.
  Fallen,
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[repr(u8)]
enum Phase {
  NotBegun = 0,
  Begun = 1,
  Ready = 2,
  Asked = 3,
  Done = 4,
  Resting = 5,
}

const FLAG_TRIED_TOP: u8 = 1 << 0;
const FLAG_GROWN_PENDING: u8 = 1 << 1;
const FLAG_HAS_LAST_LOST: u8 = 1 << 2;

/// DPLPMTUD search and burst-based black-hole detector (<= 224 octets inline).
pub(crate) struct Mtu {
  first: u64,
  probe_number: u64,
  wait_until: Time,
  probe_asked_at: Time,
  last_lost_num: u64,
  last_lost_at: Time,
  burst_begun: [Time; TRACK_CAP],
  burst_last: [u64; TRACK_CAP],
  proof_num: [u64; TRACK_CAP],
  burst_least: [u16; TRACK_CAP],
  proof_size: [u16; TRACK_CAP],
  size: u16,
  our_most: u16,
  peer_most: u16,
  high: u16,
  probe_size: u16,
  phase: Phase,
  tries: u8,
  full_sent: u8,
  burst_len: u8,
  proof_len: u8,
  flags: u8,
  #[cfg(feature = "simulation")]
  marks_bits: u8,
}

const _: () = assert!(size_of::<Mtu>() <= 224);

impl Mtu {
  /// Creates an MTU state machine starting at 1,200 octets for packets from
  /// `first` onward, capped locally by `most`.
  pub(crate) const fn new(first: u64, most: u16) -> Self {
    let clamped_most = if most < MTU_FLOOR { MTU_FLOOR } else { most };
    Self {
      first,
      probe_number: 0,
      wait_until: Time::from_nanos(0),
      probe_asked_at: Time::from_nanos(0),
      last_lost_num: 0,
      last_lost_at: Time::from_nanos(0),
      burst_begun: [Time::from_nanos(0); TRACK_CAP],
      burst_last: [0u64; TRACK_CAP],
      proof_num: [0u64; TRACK_CAP],
      burst_least: [0u16; TRACK_CAP],
      proof_size: [0u16; TRACK_CAP],
      size: MTU_FLOOR,
      our_most: clamped_most,
      peer_most: u16::MAX,
      high: clamped_most,
      probe_size: 0,
      phase: Phase::NotBegun,
      tries: 0,
      full_sent: 0,
      burst_len: 0,
      proof_len: 0,
      flags: 0,
      #[cfg(feature = "simulation")]
      marks_bits: 0,
    }
  }

  #[inline]
  const fn flag(&self, bit: u8) -> bool {
    (self.flags & bit) != 0
  }

  #[inline]
  fn set_flag(&mut self, bit: u8) {
    self.flags |= bit;
  }

  #[inline]
  fn clear_flag(&mut self, bit: u8) {
    self.flags &= !bit;
  }

  #[cfg(feature = "simulation")]
  #[inline]
  fn mark(&mut self, bit: u128) {
    let shifted = bit >> MARK_MTU_SHIFT;
    self.marks_bits |= (shifted & 0xff) as u8;
  }

  #[cfg(not(feature = "simulation"))]
  #[inline]
  fn mark(&mut self, _bit: u128) {}

  #[inline]
  fn top(&self) -> u16 {
    let lim = if self.our_most <= self.peer_most {
      self.our_most
    } else {
      self.peer_most
    };
    if lim < MTU_FLOOR { MTU_FLOOR } else { lim }
  }

  /// Applies the peer's advertised `max_udp_payload_size` transport parameter.
  pub(crate) fn peer_most(&mut self, octets: u64) {
    let clamped = if octets < u64::from(MTU_FLOOR) {
      MTU_FLOOR
    } else if octets > u64::from(u16::MAX) {
      u16::MAX
    } else {
      octets as u16
    };
    self.peer_most = clamped;
    let t = self.top();
    if self.high > t {
      self.high = t;
    }
    if self.size > t {
      self.size = t;
    }
    if self.phase == Phase::Asked && self.probe_size > t {
      self.phase = Phase::Ready;
      self.tries = 0;
      self.probe_size = 0;
      self.probe_asked_at = Time::from_nanos(0);
      self.clear_flag(FLAG_TRIED_TOP);
    }
  }

  /// Resets path-specific probe, burst, and proof state when returning to a
  /// previously validated path from packet number `first` onward.
  pub(crate) fn back(&mut self, first: u64) {
    self.first = first;
    self.last_lost_num = 0;
    self.last_lost_at = Time::from_nanos(0);
    self.clear_flag(FLAG_HAS_LAST_LOST);
    self.burst_len = 0;
    self.proof_len = 0;
    self.burst_begun = [Time::from_nanos(0); TRACK_CAP];
    self.burst_last = [0u64; TRACK_CAP];
    self.burst_least = [0u16; TRACK_CAP];
    self.proof_num = [0u64; TRACK_CAP];
    self.proof_size = [0u16; TRACK_CAP];

    if self.phase == Phase::Asked {
      self.phase = Phase::Ready;
      self.tries = 0;
      self.probe_size = 0;
      self.probe_asked_at = Time::from_nanos(0);
    }
  }

  /// Enables MTU discovery once the path is `Whole` and the handshake is
  /// confirmed. When `at_once` is `true` (datagrams agreed), probing starts
  /// immediately without waiting for `MTU_FULL` full datagrams.
  pub(crate) fn begin(&mut self, at_once: bool) {
    match self.phase {
      Phase::NotBegun => {
        self.high = self.top();
        self.tries = 0;
        self.full_sent = 0;
        self.clear_flag(FLAG_TRIED_TOP);
        self.phase = if at_once { Phase::Ready } else { Phase::Begun };
      }
      Phase::Begun if at_once => {
        self.high = self.top();
        self.tries = 0;
        self.clear_flag(FLAG_TRIED_TOP);
        self.phase = Phase::Ready;
      }
      _ => {}
    }
  }

  /// Returns the currently active maximum UDP payload size (`1_200..=top`).
  #[inline]
  pub(crate) const fn size(&self) -> u16 {
    self.size
  }

  /// Returns the probe payload size owed at `now`, or `None` if no probe may be
  /// sent now.
  pub(crate) fn owed(&self, now: Time) -> Option<u16> {
    let top = self.top();
    match self.phase {
      Phase::NotBegun | Phase::Begun | Phase::Asked => None,
      Phase::Ready => self.next_probe_size(self.high, self.flag(FLAG_TRIED_TOP), self.tries, top),
      Phase::Done | Phase::Resting => {
        if self.size < top && now >= self.wait_until {
          self.next_probe_size(top, false, 0, top)
        } else {
          None
        }
      }
    }
  }

  fn next_probe_size(&self, high: u16, tried_top: bool, tries: u8, top: u16) -> Option<u16> {
    let bounded_high = high.min(top);
    if self.size >= bounded_high {
      return None;
    }
    if !tried_top {
      return Some(top);
    }
    if tries > 0 && self.probe_size > self.size && self.probe_size <= bounded_high {
      return Some(self.probe_size);
    }
    if bounded_high.saturating_sub(self.size) < MTU_STEP {
      return None;
    }
    let mid = self
      .size
      .saturating_add(bounded_high.saturating_sub(self.size) >> 1);
    if mid > self.size && mid <= bounded_high {
      Some(mid)
    } else {
      None
    }
  }

  /// Records that a probe packet of `size` octets was transmitted at `now` with
  /// packet number `number`.
  pub(crate) fn asked(&mut self, now: Time, number: u64, size: u16) {
    let top = self.top();
    let bounded = size.clamp(MTU_FLOOR, top);
    if matches!(self.phase, Phase::Done | Phase::Resting) {
      self.high = top;
      self.tries = 0;
      self.clear_flag(FLAG_TRIED_TOP);
      self.mark(MARK_MTU_REPROBE_AFTER_AGAIN_BIT);
    }
    if bounded == top {
      self.set_flag(FLAG_TRIED_TOP);
    }
    self.probe_number = number;
    self.probe_size = bounded;
    self.probe_asked_at = now;
    self.phase = Phase::Asked;
  }

  /// Records a non-probe datagram transmitted at the full current [`size`](Self::size).
  pub(crate) fn sent_full(&mut self) {
    if self.phase == Phase::Begun {
      self.full_sent = self.full_sent.saturating_add(1);
      if self.full_sent >= MTU_FULL {
        self.high = self.top();
        self.tries = 0;
        self.clear_flag(FLAG_TRIED_TOP);
        self.phase = Phase::Ready;
      }
    }
  }

  /// Processes an acknowledged Application Data packet.
  pub(crate) fn acked(&mut self, number: u64, size: u16, is_probe: bool) {
    if self.phase == Phase::Asked && number == self.probe_number {
      let top = self.top();
      let confirmed = size.min(self.probe_size).min(top);
      if confirmed > self.size {
        self.size = confirmed;
        if self.high < self.size {
          self.high = self.size;
        }
        self.set_flag(FLAG_GROWN_PENDING);
        self.mark(MARK_MTU_GROWN_BIT);
      }
      self.tries = 0;
      self.probe_size = 0;
      self.probe_asked_at = Time::from_nanos(0);
      self.phase = Phase::Ready;
      if number >= self.first && confirmed > MTU_FLOOR {
        self.apply_proof(number, confirmed);
      }
      return;
    }

    if is_probe || number < self.first || size <= MTU_FLOOR {
      return;
    }

    self.apply_proof(number, size);
  }

  /// Processes a lost Application Data packet.
  pub(crate) fn lost(&mut self, number: u64, at: Time, size: u16, is_probe: bool, rtt: Duration) {
    if self.phase == Phase::Asked && number == self.probe_number {
      self.tries = self.tries.saturating_add(1);
      self.probe_asked_at = Time::from_nanos(0);
      if self.tries >= MTU_TRIES {
        self.high = self.probe_size.saturating_sub(1).max(self.size);
        self.tries = 0;
        self.probe_size = 0;
        self.phase = Phase::Ready;
      } else {
        self.phase = Phase::Ready;
        self.mark(MARK_MTU_PROBE_RETRIED_BIT);
      }
      return;
    }

    if is_probe || number < self.first {
      return;
    }

    self.record_burst(number, at, size, rtt);
  }

  /// Evaluates pending search transitions and suspicious loss bursts after all
  /// `acked` and `lost` callbacks for an event have been delivered.
  pub(crate) fn look(&mut self, now: Time) -> Change {
    // Clear an orphaned in-flight probe (e.g., evicted from a full recovery ring
    // without settlement) once MTU_REST has elapsed since it was asked.
    if self.phase == Phase::Asked && now >= self.probe_asked_at.saturating_add(MTU_REST) {
      self.phase = Phase::Ready;
      self.tries = 0;
      self.probe_size = 0;
      self.probe_asked_at = Time::from_nanos(0);
      self.mark(MARK_MTU_PROBE_ORPHANED_CLEARED_BIT);
    }

    // Prune non-suspicious bursts and check for black-hole (> MTU_BURSTS = 4+).
    self.prune_non_suspicious_bursts();
    if usize::from(self.burst_len) > MTU_BURSTS {
      self.clear_flag(FLAG_GROWN_PENDING);
      self.probe_asked_at = Time::from_nanos(0);
      self.size = MTU_FLOOR;
      self.high = self.top();
      self.tries = 0;
      self.probe_size = 0;
      self.clear_flag(FLAG_TRIED_TOP);
      self.burst_len = 0;
      self.burst_begun = [Time::from_nanos(0); TRACK_CAP];
      self.burst_last = [0u64; TRACK_CAP];
      self.burst_least = [0u16; TRACK_CAP];
      if self.phase != Phase::NotBegun {
        self.phase = Phase::Resting;
        self.wait_until = now.saturating_add(MTU_REST);
      }
      self.mark(MARK_MTU_FALLEN_BIT);
      return Change::Fallen;
    }

    let top = self.top();
    match self.phase {
      Phase::Ready => {
        if self
          .next_probe_size(self.high, self.flag(FLAG_TRIED_TOP), self.tries, top)
          .is_none()
        {
          self.phase = Phase::Done;
          self.wait_until = now.saturating_add(MTU_AGAIN);
        }
      }
      Phase::Done | Phase::Resting => {
        if self.size < top && now >= self.wait_until {
          self.phase = Phase::Ready;
          self.high = top;
          self.tries = 0;
          self.probe_size = 0;
          self.clear_flag(FLAG_TRIED_TOP);
          self.mark(MARK_MTU_REPROBE_AFTER_AGAIN_BIT);
        }
      }
      Phase::NotBegun | Phase::Begun | Phase::Asked => {}
    }

    if self.flag(FLAG_GROWN_PENDING) {
      self.clear_flag(FLAG_GROWN_PENDING);
      Change::Grown
    } else {
      Change::None
    }
  }

  // ── Black-hole burst & proof helpers ───────────────────────────────────────

  fn apply_proof(&mut self, number: u64, size: u16) {
    self.forget_bursts_disproved_by(number, size);
    self.record_proof(number, size);
  }

  fn forget_bursts_disproved_by(&mut self, number: u64, size: u16) {
    let len = usize::from(self.burst_len).min(TRACK_CAP);
    let mut write = 0usize;
    let mut read = 0usize;
    while read < len {
      let disproved = match (self.burst_last.get(read), self.burst_least.get(read)) {
        (Some(&last), Some(&least)) => number > last && size >= least,
        _ => true,
      };
      if !disproved {
        if write != read
          && let (Some(&begun), Some(&last), Some(&least)) = (
            self.burst_begun.get(read),
            self.burst_last.get(read),
            self.burst_least.get(read),
          )
        {
          if let Some(dst) = self.burst_begun.get_mut(write) {
            *dst = begun;
          }
          if let Some(dst) = self.burst_last.get_mut(write) {
            *dst = last;
          }
          if let Some(dst) = self.burst_least.get_mut(write) {
            *dst = least;
          }
        }
        write = write.saturating_add(1);
      }
      read = read.saturating_add(1);
    }
    let mut clear = write;
    while clear < len {
      if let Some(dst) = self.burst_begun.get_mut(clear) {
        *dst = Time::from_nanos(0);
      }
      if let Some(dst) = self.burst_last.get_mut(clear) {
        *dst = 0;
      }
      if let Some(dst) = self.burst_least.get_mut(clear) {
        *dst = 0;
      }
      clear = clear.saturating_add(1);
    }
    self.burst_len = write as u8;
  }

  fn record_proof(&mut self, number: u64, size: u16) {
    let len = usize::from(self.proof_len).min(TRACK_CAP);
    // Ignore if already dominated by a proof with >= number and >= size.
    let mut i = 0usize;
    while i < len {
      if let (Some(&pn), Some(&ps)) = (self.proof_num.get(i), self.proof_size.get(i))
        && pn >= number
        && ps >= size
      {
        return;
      }
      i = i.saturating_add(1);
    }

    // Remove existing proofs dominated by the newcomer (pn <= number && ps <= size).
    let mut write = 0usize;
    let mut read = 0usize;
    while read < len {
      let dominated = match (self.proof_num.get(read), self.proof_size.get(read)) {
        (Some(&pn), Some(&ps)) => pn <= number && ps <= size,
        _ => true,
      };
      if !dominated {
        if write != read
          && let (Some(&pn), Some(&ps)) = (self.proof_num.get(read), self.proof_size.get(read))
        {
          if let Some(dst) = self.proof_num.get_mut(write) {
            *dst = pn;
          }
          if let Some(dst) = self.proof_size.get_mut(write) {
            *dst = ps;
          }
        }
        write = write.saturating_add(1);
      }
      read = read.saturating_add(1);
    }
    let mut clear = write;
    while clear < len {
      if let Some(dst) = self.proof_num.get_mut(clear) {
        *dst = 0;
      }
      if let Some(dst) = self.proof_size.get_mut(clear) {
        *dst = 0;
      }
      clear = clear.saturating_add(1);
    }

    if write < TRACK_CAP {
      if let Some(dst) = self.proof_num.get_mut(write) {
        *dst = number;
      }
      if let Some(dst) = self.proof_size.get_mut(write) {
        *dst = size;
      }
      self.proof_len = write.saturating_add(1) as u8;
      return;
    }

    // Five candidates: drop the oldest (smallest packet number), including if
    // that is the newcomer itself.
    let mut oldest_idx = None;
    let mut min_num = number;
    let mut k = 0usize;
    while k < TRACK_CAP {
      if let Some(&pn) = self.proof_num.get(k)
        && pn < min_num
      {
        min_num = pn;
        oldest_idx = Some(k);
      }
      k = k.saturating_add(1);
    }
    if let Some(idx) = oldest_idx {
      if let Some(dst) = self.proof_num.get_mut(idx) {
        *dst = number;
      }
      if let Some(dst) = self.proof_size.get_mut(idx) {
        *dst = size;
      }
    }
    self.proof_len = TRACK_CAP as u8;
  }

  fn record_burst(&mut self, number: u64, at: Time, size: u16, rtt: Duration) {
    if self.flag(FLAG_HAS_LAST_LOST) {
      debug_assert!(
        number > self.last_lost_num,
        "lost packet numbers must arrive in rising order"
      );
      debug_assert!(
        at >= self.last_lost_at,
        "lost packet timestamps must arrive in non-decreasing order"
      );
    }
    self.last_lost_num = number;
    self.last_lost_at = at;
    self.set_flag(FLAG_HAS_LAST_LOST);

    let len = usize::from(self.burst_len).min(TRACK_CAP);
    // Merge only into the newest burst if `at` falls within `rtt` of its `begun`.
    if let Some(newest_idx) = len.checked_sub(1)
      && let Some(&begun) = self.burst_begun.get(newest_idx)
      && at <= begun.saturating_add(rtt)
    {
      if let Some(last) = self.burst_last.get_mut(newest_idx) {
        *last = (*last).max(number);
      }
      if let Some(least) = self.burst_least.get_mut(newest_idx) {
        *least = (*least).min(size);
      }
      return;
    }

    // Start a new burst.
    if len < TRACK_CAP {
      if let Some(dst) = self.burst_begun.get_mut(len) {
        *dst = at;
      }
      if let Some(dst) = self.burst_last.get_mut(len) {
        *dst = number;
      }
      if let Some(dst) = self.burst_least.get_mut(len) {
        *dst = size;
      }
      self.burst_len = len.saturating_add(1) as u8;
      return;
    }

    // Fifth burst: first forget all bursts that are no longer suspicious.
    self.prune_non_suspicious_bursts();
    let kept = usize::from(self.burst_len).min(TRACK_CAP);
    if kept < TRACK_CAP {
      if let Some(dst) = self.burst_begun.get_mut(kept) {
        *dst = at;
      }
      if let Some(dst) = self.burst_last.get_mut(kept) {
        *dst = number;
      }
      if let Some(dst) = self.burst_least.get_mut(kept) {
        *dst = size;
      }
      self.burst_len = kept.saturating_add(1) as u8;
      return;
    }

    // Four suspicious bursts remain: among the five (including the newcomer),
    // drop the one with the smallest `least`, tie-breaking by smallest `last`.
    let mut drop_idx: Option<usize> = None;
    let mut min_least = size;
    let mut min_last = number;
    let mut k = 0usize;
    while k < TRACK_CAP {
      if let (Some(&bl), Some(&bs)) = (self.burst_last.get(k), self.burst_least.get(k))
        && (bs < min_least || (bs == min_least && bl < min_last))
      {
        min_least = bs;
        min_last = bl;
        drop_idx = Some(k);
      }
      k = k.saturating_add(1);
    }
    if let Some(idx) = drop_idx {
      let mut j = idx;
      while j.saturating_add(1) < TRACK_CAP {
        let next = j.saturating_add(1);
        if let Some(&b) = self.burst_begun.get(next)
          && let Some(dst) = self.burst_begun.get_mut(j)
        {
          *dst = b;
        }
        if let Some(&l) = self.burst_last.get(next)
          && let Some(dst) = self.burst_last.get_mut(j)
        {
          *dst = l;
        }
        if let Some(&s) = self.burst_least.get(next)
          && let Some(dst) = self.burst_least.get_mut(j)
        {
          *dst = s;
        }
        j = next;
      }
      if let Some(dst) = self.burst_begun.get_mut(TRACK_CAP - 1) {
        *dst = at;
      }
      if let Some(dst) = self.burst_last.get_mut(TRACK_CAP - 1) {
        *dst = number;
      }
      if let Some(dst) = self.burst_least.get_mut(TRACK_CAP - 1) {
        *dst = size;
      }
    }
  }

  fn is_burst_suspicious(&self, idx: usize) -> bool {
    let (Some(&last), Some(&least)) = (self.burst_last.get(idx), self.burst_least.get(idx)) else {
      return false;
    };
    if least <= MTU_FLOOR {
      return false;
    }
    let plen = usize::from(self.proof_len).min(TRACK_CAP);
    let mut p = 0usize;
    while p < plen {
      if let (Some(&pn), Some(&ps)) = (self.proof_num.get(p), self.proof_size.get(p))
        && pn > last
        && ps >= least
      {
        return false;
      }
      p = p.saturating_add(1);
    }
    true
  }

  fn prune_non_suspicious_bursts(&mut self) {
    let len = usize::from(self.burst_len).min(TRACK_CAP);
    let mut write = 0usize;
    let mut read = 0usize;
    while read < len {
      if self.is_burst_suspicious(read) {
        if write != read
          && let (Some(&begun), Some(&last), Some(&least)) = (
            self.burst_begun.get(read),
            self.burst_last.get(read),
            self.burst_least.get(read),
          )
        {
          if let Some(dst) = self.burst_begun.get_mut(write) {
            *dst = begun;
          }
          if let Some(dst) = self.burst_last.get_mut(write) {
            *dst = last;
          }
          if let Some(dst) = self.burst_least.get_mut(write) {
            *dst = least;
          }
        }
        write = write.saturating_add(1);
      }
      read = read.saturating_add(1);
    }
    let mut clear = write;
    while clear < len {
      if let Some(dst) = self.burst_begun.get_mut(clear) {
        *dst = Time::from_nanos(0);
      }
      if let Some(dst) = self.burst_last.get_mut(clear) {
        *dst = 0;
      }
      if let Some(dst) = self.burst_least.get_mut(clear) {
        *dst = 0;
      }
      clear = clear.saturating_add(1);
    }
    self.burst_len = write as u8;
  }
}

#[cfg(feature = "simulation")]
const MARK_MTU_GROWN_BIT: u128 = MARK_MTU_GROWN;
#[cfg(not(feature = "simulation"))]
const MARK_MTU_GROWN_BIT: u128 = 0;

#[cfg(feature = "simulation")]
const MARK_MTU_FALLEN_BIT: u128 = MARK_MTU_FALLEN;
#[cfg(not(feature = "simulation"))]
const MARK_MTU_FALLEN_BIT: u128 = 0;

#[cfg(feature = "simulation")]
const MARK_MTU_PROBE_RETRIED_BIT: u128 = MARK_MTU_PROBE_RETRIED;
#[cfg(not(feature = "simulation"))]
const MARK_MTU_PROBE_RETRIED_BIT: u128 = 0;

#[cfg(feature = "simulation")]
const MARK_MTU_REPROBE_AFTER_AGAIN_BIT: u128 = MARK_MTU_REPROBE_AFTER_AGAIN;
#[cfg(not(feature = "simulation"))]
const MARK_MTU_REPROBE_AFTER_AGAIN_BIT: u128 = 0;

#[cfg(feature = "simulation")]
const MARK_MTU_PROBE_ORPHANED_CLEARED_BIT: u128 = MARK_MTU_PROBE_ORPHANED_CLEARED;
#[cfg(not(feature = "simulation"))]
const MARK_MTU_PROBE_ORPHANED_CLEARED_BIT: u128 = 0;

#[cfg(feature = "simulation")]
impl Mtu {
  /// Verifies all internal invariants of `Mtu`.
  pub(crate) fn check(&self) -> Result<(), Broken> {
    let top = self.top();
    if self.size < MTU_FLOOR || self.size > top {
      return Err(Broken::new("mtu: active size outside [1200, top]"));
    }
    if self.high < self.size || self.high > top {
      return Err(Broken::new("mtu: high outside [size, top]"));
    }
    if self.tries >= MTU_TRIES {
      return Err(Broken::new(
        "mtu: tries reached MTU_TRIES without resetting",
      ));
    }
    if usize::from(self.burst_len) > TRACK_CAP || usize::from(self.proof_len) > TRACK_CAP {
      return Err(Broken::new("mtu: burst or proof len exceeds 4"));
    }
    if self.phase == Phase::Asked && (self.probe_size < MTU_FLOOR || self.probe_size > top) {
      return Err(Broken::new("mtu: in-flight probe size outside [1200, top]"));
    }
    let plen = usize::from(self.proof_len);
    let mut i = 0usize;
    while i < plen {
      if self.proof_size.get(i).copied().unwrap_or(0) <= MTU_FLOOR {
        return Err(Broken::new("mtu: proof recorded size <= 1200"));
      }
      i = i.saturating_add(1);
    }
    Ok(())
  }

  /// Hashes all decision-relevant MTU state into a canonical 64-bit digest.
  pub(crate) fn digest(&self) -> u64 {
    let mut h = Hasher::new();
    h.write_u64(self.first);
    h.write_u16(self.size);
    h.write_u16(self.our_most);
    h.write_u16(self.peer_most);
    h.write_u16(self.high);
    h.write_u8(self.phase as u8);
    h.write_u8(self.tries);
    h.write_u8(self.full_sent);
    h.write_u8(self.flags);
    h.write_u64(self.probe_number);
    h.write_u16(self.probe_size);
    h.write_time(self.wait_until);
    h.write_time(self.probe_asked_at);
    h.write_u8(self.burst_len);
    let blen = usize::from(self.burst_len).min(TRACK_CAP);
    let mut i = 0usize;
    while i < blen {
      if let (Some(&b), Some(&l), Some(&s)) = (
        self.burst_begun.get(i),
        self.burst_last.get(i),
        self.burst_least.get(i),
      ) {
        h.write_time(b);
        h.write_u64(l);
        h.write_u16(s);
      }
      i = i.saturating_add(1);
    }
    h.write_u8(self.proof_len);
    let plen = usize::from(self.proof_len).min(TRACK_CAP);
    let mut k = 0usize;
    while k < plen {
      if let (Some(&n), Some(&s)) = (self.proof_num.get(k), self.proof_size.get(k)) {
        h.write_u64(n);
        h.write_u16(s);
      }
      k = k.saturating_add(1);
    }
    h.finish()
  }

  /// Returns and clears the rare-branch mark bits recorded since the last call.
  pub(crate) fn marks(&mut self) -> u128 {
    let bits = self.marks_bits;
    self.marks_bits = 0;
    u128::from(bits) << MARK_MTU_SHIFT
  }
}

#[cfg(test)]
mod tests;
