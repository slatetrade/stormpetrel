//! Path tracking, anti-amplification budget, and path validation state machine
//! (RFC 9000 §8, §9).

use core::{net::SocketAddr, time::Duration};

#[cfg(feature = "simulation")]
use super::canonical_ip;
use super::{Path, same_addr, same_ip};
use crate::time::Time;

#[cfg(feature = "simulation")]
use crate::simulation::{
  Broken, Hasher, MARK_PATHS_CLIENT_PACKET_TO_OLD_LOCAL, MARK_PATHS_PROBED_KEPT_UNDER_FLOOD,
  MARK_PATHS_SMALL_ANSWER_ADDRESS_ONLY, MARK_PATHS_VALIDATION_BACK_TO_LAST,
  MARK_PATHS_VALIDATION_LOST,
};

#[cfg(test)]
mod tests;

/// Maximum queued `PATH_RESPONSE` payloads held across all tracked paths
/// (144 octets total, fitting comfortably beside other frames).
pub(crate) const ANSWERS_MOST: usize = 16;

/// Minimum remaining send budget required to transmit a standalone path probe
/// or response packet (a packet carrying one challenge/response fits in <= 50 octets).
const PROBE_MIN_ALLOWS: u64 = 64;

/// Minimum remaining send budget required before `InUse` is considered capable
/// of sending a full 1,200-octet datagram on the normal transmit path.
const WHOLE_MIN_ALLOWS: u64 = 1_200;

/// Number of `PATH_CHALLENGE` transmissions scheduled per validation round
/// (at `since`, `since + span`, and `since + 2 * span`).
const QUESTIONS_PER_ROUND: usize = 3;

#[cfg(feature = "simulation")]
const MARK_PATHS_SHIFT: u32 = 59;

/// One of the three bounded path slots tracked by a connection.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum Spot {
  /// The currently active path.
  InUse = 0,
  /// The most recently validated path kept as fallback during migration.
  Last = 1,
  /// An auxiliary path that sent a `PATH_CHALLENGE` and awaits its response.
  Probed = 2,
}

#[cfg(feature = "simulation")]
impl Spot {
  #[inline]
  const fn from_u8(v: u8) -> Option<Self> {
    match v {
      0 => Some(Self::InUse),
      1 => Some(Self::Last),
      2 => Some(Self::Probed),
      _ => None,
    }
  }
}

/// Validation level of a tracked path.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum Validation {
  /// Neither reachability nor 1,200-octet path MTU has been proven (3x limit applies).
  Unknown = 0,
  /// Peer reachability proved via a `< 1,200`-octet challenge (3x limit lifted; full probe pending).
  Address = 1,
  /// Full path validation completed (1,200-octet probe answered, Handshake opened, or client path).
  Whole = 2,
}

/// Classification of an incoming datagram's source/destination path.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum Origin {
  /// Matches one of the tracked path slots (or a client's alternate local address).
  Known(Spot),
  /// Comes from an untracked address while migration is permitted.
  Elsewhere,
  /// Must be discarded silently before any packet content is processed.
  Refused,
}

/// Summary returned after an active path change (`moved` or `local_changed`).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct Moved {
  /// `true` when moving back to the previously validated `Last` path.
  pub(crate) is_back: bool,
  /// `true` when both local and peer IP addresses remained unchanged (port-only rebinding).
  pub(crate) is_port_only: bool,
  /// `true` when the former `InUse` path was `Whole` and became `Last`.
  pub(crate) left_validated: bool,
  /// Peer connection ID sequence number no longer referenced by any slot, if any.
  pub(crate) gone: Option<u64>,
}

/// Outcome of advancing validation round timers in [`Paths::handle_deadline`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum Outcome {
  /// No validation round expired.
  Nothing,
  /// `InUse` validation timed out and fell back to `Last`.
  Back {
    /// Peer connection ID sequence number no longer referenced by any slot, if any.
    gone: Option<u64>,
  },
  /// `Last` re-validation round expired and `Last` was forgotten.
  LastGone {
    /// Peer connection ID sequence number no longer referenced by any slot, if any.
    gone: Option<u64>,
  },
  /// `InUse` validation timed out with no `Last` fallback path available.
  Lost,
}

/// What an answer has changed: the place whose question it fits and its state
/// now; whether `Last` is empty by it; and the peer's ID that no place has any
/// more.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct Answered {
  /// The slot whose validation round matched the `PATH_RESPONSE` payload.
  pub(crate) spot: Spot,
  /// That slot's validation state after applying the response.
  pub(crate) validation: Validation,
  /// `true` if forgetting an idle `Last` emptied the `Last` slot.
  pub(crate) last_forgotten: bool,
  /// Peer connection ID sequence number no longer referenced by any slot, if any.
  pub(crate) gone: Option<u64>,
}

const PLACE_HAS_THEIRS: u8 = 1 << 0;
const PLACE_ROUND_ACTIVE: u8 = 1 << 1;

const STATE_IS_CLIENT: u8 = 1 << 0;
const STATE_ALLOW_MOVES: u8 = 1 << 1;
const STATE_CONFIRMED: u8 = 1 << 2;
const STATE_MOVES_FORBIDDEN: u8 = 1 << 3;

#[derive(Copy, Clone)]
struct Place {
  path: Option<Path>,
  came: u64,
  went: u64,
  theirs: u64,
  since: Time,
  span: Duration,
  sent_data: [[u8; 8]; QUESTIONS_PER_ROUND],
  validation: Validation,
  flags: u8,
  sent_whole: u8,
  sent_count: u8,
  next_slot: u8,
}

impl Place {
  const fn empty() -> Self {
    Self {
      path: None,
      came: 0,
      went: 0,
      theirs: 0,
      since: Time::from_nanos(0),
      span: Duration::ZERO,
      sent_data: [[0u8; 8]; QUESTIONS_PER_ROUND],
      validation: Validation::Unknown,
      flags: 0,
      sent_whole: 0,
      sent_count: 0,
      next_slot: 0,
    }
  }

  #[inline]
  const fn is_occupied(&self) -> bool {
    self.path.is_some()
  }

  #[inline]
  const fn has_theirs(&self) -> bool {
    (self.flags & PLACE_HAS_THEIRS) != 0
  }

  #[inline]
  const fn theirs(&self) -> Option<u64> {
    if self.has_theirs() {
      Some(self.theirs)
    } else {
      None
    }
  }

  #[inline]
  fn set_theirs(&mut self, number: Option<u64>) {
    match number {
      Some(n) => {
        self.theirs = n;
        self.flags |= PLACE_HAS_THEIRS;
      }
      None => {
        self.theirs = 0;
        self.flags &= !PLACE_HAS_THEIRS;
      }
    }
  }

  #[inline]
  const fn round_active(&self) -> bool {
    (self.flags & PLACE_ROUND_ACTIVE) != 0
  }

  fn start_round(&mut self, now: Time, span: Duration) {
    self.since = now;
    self.span = span;
    self.sent_data = [[0u8; 8]; QUESTIONS_PER_ROUND];
    self.sent_whole = 0;
    self.sent_count = 0;
    self.next_slot = 0;
    self.flags |= PLACE_ROUND_ACTIVE;
  }

  fn start_round_keeping_whole(&mut self, now: Time, span: Duration) {
    let old_count = usize::from(self.sent_count).min(QUESTIONS_PER_ROUND);
    let mut kept_data = [[0u8; 8]; QUESTIONS_PER_ROUND];
    let mut kept_whole = 0u8;
    let mut kept_count = 0usize;
    let mut i = 0usize;
    while i < old_count {
      let bit = 1u8.wrapping_shl(i as u32);
      if (self.sent_whole & bit) != 0
        && let Some(&payload) = self.sent_data.get(i)
        && let Some(dst) = kept_data.get_mut(kept_count)
      {
        *dst = payload;
        kept_whole |= 1u8.wrapping_shl(kept_count as u32);
        kept_count = kept_count.saturating_add(1);
      }
      i = i.saturating_add(1);
    }
    self.since = now;
    self.span = span;
    self.sent_data = kept_data;
    self.sent_whole = kept_whole;
    self.sent_count = kept_count as u8;
    self.next_slot = kept_count as u8;
    self.flags |= PLACE_ROUND_ACTIVE;
  }

  fn clear_round(&mut self) {
    self.since = Time::from_nanos(0);
    self.span = Duration::ZERO;
    self.sent_data = [[0u8; 8]; QUESTIONS_PER_ROUND];
    self.sent_whole = 0;
    self.sent_count = 0;
    self.next_slot = 0;
    self.flags &= !PLACE_ROUND_ACTIVE;
  }

  #[inline]
  fn due_at(&self, slot: u8) -> Time {
    self
      .since
      .saturating_add(self.span.saturating_mul(u32::from(slot)))
  }

  #[inline]
  fn end_at(&self) -> Time {
    self.since.saturating_add(self.span.saturating_mul(3))
  }

  fn match_question(&self, data: &[u8; 8]) -> Option<bool> {
    if !self.round_active() {
      return None;
    }
    let count = usize::from(self.sent_count).min(QUESTIONS_PER_ROUND);
    let mut matched = false;
    let mut matched_whole = false;
    let mut i = 0usize;
    while i < count {
      if let Some(sent) = self.sent_data.get(i)
        && sent == data
      {
        matched = true;
        let bit = 1u8.wrapping_shl(i as u32);
        if (self.sent_whole & bit) != 0 {
          matched_whole = true;
        }
      }
      i = i.saturating_add(1);
    }
    matched.then_some(matched_whole)
  }
}

/// Bounded three-slot QUIC path tracking and validation state machine.
pub(crate) struct Paths {
  in_use: Place,
  last: Place,
  probed: Place,
  answer_data: [[u8; 8]; ANSWERS_MOST],
  answer_spot: [u8; ANSWERS_MOST],
  answer_len: u8,
  state_flags: u8,
  #[cfg(feature = "simulation")]
  marks_bits: u8,
}

const _: () = assert!(size_of::<Paths>() <= 704);

impl Paths {
  /// Creates path state anchored on the initial `path` with peer CID sequence `0`.
  pub(crate) fn new(is_client: bool, may_move: bool, path: Path, is_validated: bool) -> Self {
    let mut in_use = Place::empty();
    in_use.path = Some(path);
    in_use.validation = if is_client || is_validated {
      Validation::Whole
    } else {
      Validation::Unknown
    };
    in_use.set_theirs(Some(0));

    let mut state_flags = 0u8;
    if is_client {
      state_flags |= STATE_IS_CLIENT;
    }
    if may_move {
      state_flags |= STATE_ALLOW_MOVES;
    }

    Self {
      in_use,
      last: Place::empty(),
      probed: Place::empty(),
      answer_data: [[0u8; 8]; ANSWERS_MOST],
      answer_spot: [0u8; ANSWERS_MOST],
      answer_len: 0,
      state_flags,
      #[cfg(feature = "simulation")]
      marks_bits: 0,
    }
  }

  #[inline]
  const fn is_client(&self) -> bool {
    (self.state_flags & STATE_IS_CLIENT) != 0
  }

  #[inline]
  const fn place(&self, spot: Spot) -> &Place {
    match spot {
      Spot::InUse => &self.in_use,
      Spot::Last => &self.last,
      Spot::Probed => &self.probed,
    }
  }

  #[inline]
  fn place_mut(&mut self, spot: Spot) -> &mut Place {
    match spot {
      Spot::InUse => &mut self.in_use,
      Spot::Last => &mut self.last,
      Spot::Probed => &mut self.probed,
    }
  }

  #[cfg(feature = "simulation")]
  #[inline]
  fn mark(&mut self, bit: u128) {
    let shifted = bit >> MARK_PATHS_SHIFT;
    self.marks_bits |= (shifted & 0xff) as u8;
  }

  #[cfg(not(feature = "simulation"))]
  #[inline]
  fn mark(&mut self, _bit: u128) {}

  /// Classifies an arriving datagram's path and credits its `octets` before
  /// packet decryption.
  pub(crate) fn came(&mut self, path: &Path, octets: usize) -> Origin {
    if let Some(in_use_path) = self.in_use.path
      && in_use_path == *path
    {
      self.credit_came(Spot::InUse, octets);
      return Origin::Known(Spot::InUse);
    }
    if let Some(last_path) = self.last.path
      && last_path == *path
    {
      self.credit_came(Spot::Last, octets);
      return Origin::Known(Spot::Last);
    }
    if let Some(probed_path) = self.probed.path
      && probed_path == *path
    {
      self.credit_came(Spot::Probed, octets);
      return Origin::Known(Spot::Probed);
    }
    if self.is_client()
      && let Some(in_use_path) = self.in_use.path
      && same_addr(path.peer(), in_use_path.peer())
    {
      self.credit_came(Spot::InUse, octets);
      self.mark(MARK_PATHS_CLIENT_PACKET_TO_OLD_LOCAL_BIT);
      return Origin::Known(Spot::InUse);
    }
    if self.is_client() || !self.may_move() {
      Origin::Refused
    } else {
      Origin::Elsewhere
    }
  }

  fn credit_came(&mut self, spot: Spot, octets: usize) {
    let place = self.place_mut(spot);
    place.came = place.came.saturating_add(octets as u64);
  }

  /// Charges `octets` sent on `spot` against its anti-amplification budget.
  pub(crate) fn went(&mut self, spot: Spot, octets: usize) {
    let place = self.place_mut(spot);
    if place.is_occupied() {
      place.went = place.went.saturating_add(octets as u64);
    }
  }

  /// Returns how many octets may still be sent on `spot` (`u64::MAX` once
  /// address-validated or at a client).
  pub(crate) fn allows(&self, spot: Spot) -> u64 {
    let place = self.place(spot);
    if !place.is_occupied() {
      return 0;
    }
    if self.is_client() || place.validation != Validation::Unknown {
      return u64::MAX;
    }
    place.came.saturating_mul(3).saturating_sub(place.went)
  }

  /// Marks `InUse` as fully validated (e.g., when a Handshake packet opens).
  pub(crate) fn validated(&mut self) {
    self.in_use.validation = Validation::Whole;
    self.in_use.clear_round();
    let _ = self.maybe_forget_idle_last();
  }

  /// Records that the handshake is confirmed, enabling migration if allowed.
  pub(crate) fn confirmed(&mut self) {
    self.state_flags |= STATE_CONFIRMED;
  }

  /// Records that the peer sent `disable_active_migration`.
  ///
  /// RFC 9000 §18.2 restricts active migration by the receiving endpoint only;
  /// a server never migrates actively, so this changes nothing at a server.
  pub(crate) fn forbid_moves(&mut self) {
    if self.is_client() {
      self.state_flags |= STATE_MOVES_FORBIDDEN;
    }
  }

  /// Returns `true` when the handshake is confirmed and migration is allowed.
  #[inline]
  pub(crate) fn may_move(&self) -> bool {
    (self.state_flags & STATE_CONFIRMED) != 0
      && (self.state_flags & STATE_ALLOW_MOVES) != 0
      && (self.state_flags & STATE_MOVES_FORBIDDEN) == 0
  }

  /// Returns `true` if a client may actively migrate to `local`.
  pub(crate) fn may_change(&self, local: &SocketAddr) -> bool {
    if !self.is_client() || !self.may_move() {
      return false;
    }

    self
      .in_use
      .path
      .is_some_and(|cur| !same_addr(*local, cur.local()))
  }

  /// Queues a `PATH_RESPONSE` for a received `PATH_CHALLENGE` on `path`.
  ///
  /// Returns an evicted peer CID sequence number if `Probed` was replaced by a
  /// new path and no remaining slot still references that number.
  pub(crate) fn question(&mut self, path: &Path, octets: usize, data: [u8; 8]) -> Option<u64> {
    if let Some(spot) = self.find_spot(path) {
      self.push_answer(spot, data);
      return None;
    }

    if self.is_client() {
      return None;
    }

    if self.probed.is_occupied() && self.has_answer(Spot::Probed) {
      self.mark(MARK_PATHS_PROBED_KEPT_UNDER_FLOOD_BIT);
      return None;
    }

    if usize::from(self.answer_len) >= ANSWERS_MOST {
      self.mark(MARK_PATHS_PROBED_KEPT_UNDER_FLOOD_BIT);
      return None;
    }

    let evicted_theirs = self.probed.theirs();
    let mut next = Place::empty();
    next.path = Some(*path);
    next.validation = Validation::Unknown;
    next.came = octets as u64;
    self.probed = next;
    self.push_answer(Spot::Probed, data);
    self.gone_if_unused(evicted_theirs)
  }

  /// Processes a received `PATH_RESPONSE` payload against any active validation
  /// round regardless of which path carried the frame.
  pub(crate) fn answer(&mut self, now: Time, data: &[u8; 8]) -> Option<Answered> {
    if let Some(is_whole) = self.in_use.match_question(data) {
      if is_whole {
        self.in_use.validation = Validation::Whole;
        self.in_use.clear_round();
        let (last_forgotten, gone) = self.maybe_forget_idle_last();
        return Some(Answered {
          spot: Spot::InUse,
          validation: Validation::Whole,
          last_forgotten,
          gone,
        });
      }

      self.in_use.validation = Validation::Address;
      let span = self.in_use.span;
      self.in_use.start_round_keeping_whole(now, span);
      self.mark(MARK_PATHS_SMALL_ANSWER_ADDRESS_ONLY_BIT);
      return Some(Answered {
        spot: Spot::InUse,
        validation: Validation::Address,
        last_forgotten: false,
        gone: None,
      });
    }

    if self.last.is_occupied() && self.last.match_question(data).is_some() {
      self.last.clear_round();
      let val = self.last.validation;
      let (last_forgotten, gone) = self.maybe_forget_idle_last();
      return Some(Answered {
        spot: Spot::Last,
        validation: val,
        last_forgotten,
        gone,
      });
    }

    None
  }

  /// Migrates the active path to `path` using peer CID sequence `theirs` and
  /// validation probe interval `span`.
  ///
  /// The caller passes the peer CID sequence number that the destination place
  /// already holds, if it has one.
  pub(crate) fn moved(
    &mut self,
    now: Time,
    path: &Path,
    octets: usize,
    theirs: u64,
    span: Duration,
  ) -> Moved {
    let Some(old_path) = self.in_use.path else {
      return Moved {
        is_back: false,
        is_port_only: false,
        left_validated: false,
        gone: None,
      };
    };

    let is_port_only =
      same_ip(old_path.local(), path.local()) && same_ip(old_path.peer(), path.peer());

    // Moving onto the already-active path: update its peer ID only.
    if old_path == *path {
      let gone = self.set_theirs(Spot::InUse, Some(theirs));
      return Moved {
        is_back: false,
        is_port_only,
        left_validated: false,
        gone,
      };
    }

    // Moving back to `Last`: restore it without starting a round; leave former `InUse`.
    if let Some(last_path) = self.last.path
      && last_path == *path
    {
      debug_assert!(
        self.last.theirs().is_none() || self.last.theirs() == Some(theirs),
        "moved to Last with a different peer CID number"
      );
      let left = self.in_use;
      let mut restored = self.last;
      restored.clear_round();
      restored.set_theirs(Some(theirs));
      self.in_use = restored;
      self.last = Place::empty();
      let probed_has_answers = self.probed.is_occupied() && self.has_answer(Spot::Probed);
      let gone = self.leave_place(
        left,
        Spot::InUse,
        probed_has_answers,
        [None, Some(Spot::InUse), Some(Spot::Probed)],
      );
      return Moved {
        is_back: true,
        is_port_only,
        left_validated: false,
        gone,
      };
    }

    // Client never moves from incoming packets; if called defensively, update InUse only.
    if self.is_client() {
      let old_in_use_theirs = self.in_use.theirs();
      self.in_use.path = Some(*path);
      self.in_use.validation = Validation::Whole;
      self.in_use.came = octets as u64;
      self.in_use.went = 0;
      self.in_use.clear_round();
      self.in_use.set_theirs(Some(theirs));
      let gone = self.gone_if_unused(old_in_use_theirs);
      return Moved {
        is_back: false,
        is_port_only,
        left_validated: false,
        gone,
      };
    }

    let from_probed = self.probed.path.is_some_and(|p| p == *path);
    let old_in_use = self.in_use;
    let save_old_in_use = old_in_use.validation == Validation::Whole;

    let (probed_has_answers, probed_dst) = if from_probed {
      let mut next = self.probed;
      debug_assert!(
        next.theirs().is_none() || next.theirs() == Some(theirs),
        "moved to Probed with a different peer CID number"
      );
      self.probed = Place::empty();
      next.set_theirs(Some(theirs));
      next.start_round(now, span);
      self.in_use = next;
      (false, Some(Spot::InUse))
    } else {
      let has_answers = self.probed.is_occupied() && self.has_answer(Spot::Probed);
      let mut next = Place::empty();
      next.path = Some(*path);
      next.validation = Validation::Unknown;
      next.came = octets as u64;
      next.set_theirs(Some(theirs));
      next.start_round(now, span);
      self.in_use = next;
      (has_answers, Some(Spot::Probed))
    };

    let gone = if save_old_in_use {
      let left = self.last;
      let mut new_last = old_in_use;
      new_last.start_round(now, span);
      self.last = new_last;
      self.leave_place(
        left,
        Spot::Last,
        probed_has_answers,
        [Some(Spot::Last), None, probed_dst],
      )
    } else {
      self.leave_place(
        old_in_use,
        Spot::InUse,
        probed_has_answers,
        [None, Some(Spot::Last), probed_dst],
      )
    };

    Moved {
      is_back: false,
      is_port_only,
      left_validated: save_old_in_use,
      gone,
    }
  }

  /// Applies a client-initiated local address change, keeping `InUse` in
  /// [`Validation::Whole`] with reset byte counters and round state.
  pub(crate) fn local_changed(&mut self, local: SocketAddr, theirs: u64) -> Moved {
    let Some(old_path) = self.in_use.path else {
      return Moved {
        is_back: false,
        is_port_only: false,
        left_validated: false,
        gone: None,
      };
    };

    let is_port_only = same_ip(old_path.local(), local);
    let new_path = Path::new(local, old_path.peer());
    let old_theirs = self.in_use.theirs();

    let mut last_dst = Some(Spot::Last);
    if self.last.path.is_some_and(|p| p == new_path) {
      last_dst = None;
      self.last = Place::empty();
    }
    let mut probed_dst = Some(Spot::Probed);
    if self.probed.path.is_some_and(|p| p == new_path) {
      probed_dst = None;
      self.probed = Place::empty();
    }

    self.in_use.path = Some(new_path);
    self.in_use.validation = Validation::Whole;
    self.in_use.came = 0;
    self.in_use.went = 0;
    self.in_use.clear_round();
    self.in_use.set_theirs(Some(theirs));
    self.remap_all_answers([None, last_dst, probed_dst]);
    let _ = self.maybe_forget_idle_last();

    let gone = self.gone_if_unused(old_theirs);

    Moved {
      is_back: false,
      is_port_only,
      left_validated: false,
      gone,
    }
  }

  /// Returns the [`Path`] stored in `spot`, if occupied.
  #[inline]
  pub(crate) fn path(&self, spot: Spot) -> Option<&Path> {
    self.place(spot).path.as_ref()
  }

  /// Returns the peer connection ID sequence number assigned to `spot`, if any.
  #[inline]
  pub(crate) fn theirs(&self, spot: Spot) -> Option<u64> {
    let place = self.place(spot);
    if place.is_occupied() {
      place.theirs()
    } else {
      None
    }
  }

  /// Replaces the peer connection ID sequence number assigned to `spot`.
  ///
  /// Returns the former sequence number if no occupied slot still references it.
  pub(crate) fn set_theirs(&mut self, spot: Spot, number: Option<u64>) -> Option<u64> {
    let place = self.place_mut(spot);
    if !place.is_occupied() {
      return None;
    }
    let old = place.theirs();
    place.set_theirs(number);
    self.gone_if_unused(old)
  }

  /// Returns the next path slot that requires a standalone path-probe/response
  /// packet at `now` (`InUse` when `allows < 1,200`, `Last`, or `Probed`),
  /// skipping any slot whose send budget is below 64 octets.
  pub(crate) fn owed_alone(&self, now: Time) -> Option<Spot> {
    let in_use_allows = self.allows(Spot::InUse);
    if (PROBE_MIN_ALLOWS..WHOLE_MIN_ALLOWS).contains(&in_use_allows)
      && (self.has_answer(Spot::InUse) || self.owes_question(now, Spot::InUse))
    {
      return Some(Spot::InUse);
    }
    if self.last.is_occupied()
      && self.allows(Spot::Last) >= PROBE_MIN_ALLOWS
      && (self.has_answer(Spot::Last) || self.owes_question(now, Spot::Last))
    {
      return Some(Spot::Last);
    }
    if self.probed.is_occupied()
      && self.allows(Spot::Probed) >= PROBE_MIN_ALLOWS
      && (self.has_answer(Spot::Probed) || self.owes_question(now, Spot::Probed))
    {
      return Some(Spot::Probed);
    }
    None
  }

  /// Returns the oldest queued `PATH_RESPONSE` payload owed on `spot` without
  /// removing it.
  pub(crate) fn answer_owed(&self, spot: Spot) -> Option<[u8; 8]> {
    let target = spot as u8;
    let len = usize::from(self.answer_len).min(ANSWERS_MOST);
    let mut i = 0usize;
    while i < len {
      if self.answer_spot.get(i).copied() == Some(target) {
        return self.answer_data.get(i).copied();
      }
      i = i.saturating_add(1);
    }
    None
  }

  /// Removes the oldest queued `PATH_RESPONSE` payload for `spot` once sent.
  pub(crate) fn answered(&mut self, spot: Spot) {
    let target = spot as u8;
    let len = usize::from(self.answer_len).min(ANSWERS_MOST);
    let mut i = 0usize;
    while i < len {
      if self.answer_spot.get(i).copied() == Some(target) {
        self.remove_answer_at(i);
        return;
      }
      i = i.saturating_add(1);
    }
  }

  /// Returns `true` if `spot` owes a `PATH_CHALLENGE` at `now`.
  pub(crate) fn owes_question(&self, now: Time, spot: Spot) -> bool {
    if self.is_client() {
      return false;
    }
    let place = self.place(spot);
    if !place.is_occupied() || !place.round_active() {
      return false;
    }
    if usize::from(place.next_slot) >= QUESTIONS_PER_ROUND
      || usize::from(place.sent_count) >= QUESTIONS_PER_ROUND
    {
      return false;
    }
    now >= place.due_at(place.next_slot)
  }

  /// Records a sent (or skipped) `PATH_CHALLENGE` for `spot`'s active round.
  pub(crate) fn asked(&mut self, now: Time, spot: Spot, data: [u8; 8], is_whole: bool) {
    if self.is_client() {
      return;
    }
    let place = self.place_mut(spot);
    if !place.is_occupied() || !place.round_active() {
      return;
    }
    let idx = usize::from(place.sent_count);
    if idx >= QUESTIONS_PER_ROUND {
      return;
    }
    if let Some(slot) = place.sent_data.get_mut(idx) {
      *slot = data;
    }
    if is_whole {
      place.sent_whole |= 1u8.wrapping_shl(idx as u32);
    } else {
      place.sent_whole &= !1u8.wrapping_shl(idx as u32);
    }
    place.sent_count = place.sent_count.saturating_add(1);

    let mut next = place.next_slot.saturating_add(1);
    while usize::from(next) < QUESTIONS_PER_ROUND && place.due_at(next) <= now {
      next = next.saturating_add(1);
    }
    place.next_slot = next.min(QUESTIONS_PER_ROUND as u8);
  }

  /// Returns the earliest pending validation deadline across active rounds.
  ///
  /// Question send times on slots with less than 64 octets of amplification
  /// budget are skipped so blocked probes never wake the caller early.
  /// Called after building packets, so any question due at `now` is sent (or
  /// recorded with `asked`) before `deadline` is queried again.
  pub(crate) fn deadline(&self) -> Option<Time> {
    let mut earliest: Option<Time> = None;
    for spot in [Spot::InUse, Spot::Last] {
      let place = self.place(spot);
      if !place.is_occupied() || !place.round_active() {
        continue;
      }
      let end = place.end_at();
      earliest = Some(match earliest {
        Some(cur) if cur <= end => cur,
        _ => end,
      });

      if self.allows(spot) >= PROBE_MIN_ALLOWS
        && usize::from(place.next_slot) < QUESTIONS_PER_ROUND
        && usize::from(place.sent_count) < QUESTIONS_PER_ROUND
      {
        let due = place.due_at(place.next_slot);
        earliest = Some(match earliest {
          Some(cur) if cur <= due => cur,
          _ => due,
        });
      }
    }
    earliest
  }

  /// Advances expired validation rounds at `now`, reporting whichever round
  /// ended first (with `InUse` breaking ties).
  pub(crate) fn handle_deadline(&mut self, now: Time) -> Outcome {
    let in_use_over = self.in_use.round_active() && now >= self.in_use.end_at();
    let last_over =
      self.last.is_occupied() && self.last.round_active() && now >= self.last.end_at();

    if last_over && !(in_use_over && self.in_use.end_at() <= self.last.end_at()) {
      let old_last_theirs = self.last.theirs();
      self.remap_all_answers([Some(Spot::InUse), None, Some(Spot::Probed)]);
      self.last = Place::empty();
      let gone = self.gone_if_unused(old_last_theirs);
      return Outcome::LastGone { gone };
    }

    if in_use_over {
      if self.last.is_occupied() {
        let old_in_use_theirs = self.in_use.theirs();
        let mut restored = self.last;
        restored.clear_round();
        self.in_use = restored;
        self.last = Place::empty();
        self.remap_all_answers([None, Some(Spot::InUse), Some(Spot::Probed)]);
        let gone = self.gone_if_unused(old_in_use_theirs);
        self.mark(MARK_PATHS_VALIDATION_BACK_TO_LAST_BIT);
        return Outcome::Back { gone };
      }
      self.in_use.clear_round();
      self.mark(MARK_PATHS_VALIDATION_LOST_BIT);
      return Outcome::Lost;
    }

    Outcome::Nothing
  }

  // ── Internal helpers ───────────────────────────────────────────────────────

  fn find_spot(&self, path: &Path) -> Option<Spot> {
    if self.in_use.path.is_some_and(|p| p == *path) {
      return Some(Spot::InUse);
    }
    if self.last.path.is_some_and(|p| p == *path) {
      return Some(Spot::Last);
    }
    if self.probed.path.is_some_and(|p| p == *path) {
      return Some(Spot::Probed);
    }
    None
  }

  /// Disposes of a vacated place: if answers wait for it and none wait on
  /// `Probed`, it moves into `Probed` with its round cleared and validation
  /// capped at `Address`; otherwise it is dropped with its answers.
  ///
  /// Remaps all queued answers in a single pass via `map` and returns the sole
  /// peer CID sequence number that is no longer referenced by any slot, if any.
  fn leave_place(
    &mut self,
    mut left: Place,
    left_spot: Spot,
    probed_has_answers: bool,
    mut map: [Option<Spot>; 3],
  ) -> Option<u64> {
    let gone_candidate = if left.is_occupied() && self.has_answer(left_spot) && !probed_has_answers
    {
      let old_probed_theirs = self.probed.theirs();
      left.clear_round();
      if left.validation == Validation::Whole {
        left.validation = Validation::Address;
      }
      self.probed = left;
      if let Some(slot) = map.get_mut(left_spot as usize) {
        *slot = Some(Spot::Probed);
      }
      if let Some(probed_dst) = map.get_mut(Spot::Probed as usize)
        && *probed_dst == Some(Spot::Probed)
      {
        *probed_dst = None;
      }
      old_probed_theirs
    } else {
      if let Some(slot) = map.get_mut(left_spot as usize) {
        *slot = None;
      }
      left.theirs()
    };

    self.remap_all_answers(map);
    self.gone_if_unused(gone_candidate)
  }

  fn maybe_forget_idle_last(&mut self) -> (bool, Option<u64>) {
    if self.in_use.validation == Validation::Whole
      && self.last.is_occupied()
      && !self.last.round_active()
    {
      let left = self.last;
      self.last = Place::empty();
      let probed_has_answers = self.probed.is_occupied() && self.has_answer(Spot::Probed);
      let gone = self.leave_place(
        left,
        Spot::Last,
        probed_has_answers,
        [Some(Spot::InUse), None, Some(Spot::Probed)],
      );
      return (true, gone);
    }
    (false, None)
  }

  fn gone_if_unused(&self, candidate: Option<u64>) -> Option<u64> {
    let number = candidate?;
    if self.in_use.is_occupied() && self.in_use.theirs() == Some(number) {
      return None;
    }
    if self.last.is_occupied() && self.last.theirs() == Some(number) {
      return None;
    }
    if self.probed.is_occupied() && self.probed.theirs() == Some(number) {
      return None;
    }
    Some(number)
  }

  fn has_answer(&self, spot: Spot) -> bool {
    self.answer_owed(spot).is_some()
  }

  fn push_answer(&mut self, spot: Spot, data: [u8; 8]) {
    let target = spot as u8;
    let len = usize::from(self.answer_len).min(ANSWERS_MOST);
    let mut i = 0usize;
    while i < len {
      if self.answer_spot.get(i).copied() == Some(target)
        && self.answer_data.get(i).copied() == Some(data)
      {
        return;
      }
      i = i.saturating_add(1);
    }
    if len >= ANSWERS_MOST {
      self.mark(MARK_PATHS_PROBED_KEPT_UNDER_FLOOD_BIT);
      return;
    }
    if let (Some(dst_data), Some(dst_spot)) =
      (self.answer_data.get_mut(len), self.answer_spot.get_mut(len))
    {
      *dst_data = data;
      *dst_spot = target;
      self.answer_len = self.answer_len.saturating_add(1);
    }
  }

  fn remove_answer_at(&mut self, idx: usize) {
    let len = usize::from(self.answer_len).min(ANSWERS_MOST);
    if idx >= len {
      return;
    }
    let mut i = idx;
    while i.saturating_add(1) < len {
      let next = i.saturating_add(1);
      if let Some(d) = self.answer_data.get(next).copied()
        && let Some(dst) = self.answer_data.get_mut(i)
      {
        *dst = d;
      }
      if let Some(s) = self.answer_spot.get(next).copied()
        && let Some(dst) = self.answer_spot.get_mut(i)
      {
        *dst = s;
      }
      i = next;
    }
    let last = len.saturating_sub(1);
    if let Some(dst) = self.answer_data.get_mut(last) {
      *dst = [0u8; 8];
    }
    if let Some(dst) = self.answer_spot.get_mut(last) {
      *dst = 0;
    }
    self.answer_len = last as u8;
  }

  /// Rewrites or drops every queued answer in one pass using a three-slot
  /// destination table indexed by `Spot as usize`.
  fn remap_all_answers(&mut self, map: [Option<Spot>; 3]) {
    let len = usize::from(self.answer_len).min(ANSWERS_MOST);
    let mut write = 0usize;
    let mut read = 0usize;
    while read < len {
      let mapped = self
        .answer_spot
        .get(read)
        .copied()
        .and_then(|raw| map.get(usize::from(raw)).copied().flatten());
      if let Some(new_spot) = mapped {
        if let Some(d) = self.answer_data.get(read).copied()
          && let Some(dst) = self.answer_data.get_mut(write)
        {
          *dst = d;
        }
        if let Some(dst) = self.answer_spot.get_mut(write) {
          *dst = new_spot as u8;
        }
        write = write.saturating_add(1);
      }
      read = read.saturating_add(1);
    }
    let mut clear = write;
    while clear < len {
      if let Some(dst) = self.answer_data.get_mut(clear) {
        *dst = [0u8; 8];
      }
      if let Some(dst) = self.answer_spot.get_mut(clear) {
        *dst = 0;
      }
      clear = clear.saturating_add(1);
    }
    self.answer_len = write as u8;
  }
}

#[cfg(feature = "simulation")]
const MARK_PATHS_SMALL_ANSWER_ADDRESS_ONLY_BIT: u128 = MARK_PATHS_SMALL_ANSWER_ADDRESS_ONLY;
#[cfg(not(feature = "simulation"))]
const MARK_PATHS_SMALL_ANSWER_ADDRESS_ONLY_BIT: u128 = 0;

#[cfg(feature = "simulation")]
const MARK_PATHS_VALIDATION_BACK_TO_LAST_BIT: u128 = MARK_PATHS_VALIDATION_BACK_TO_LAST;
#[cfg(not(feature = "simulation"))]
const MARK_PATHS_VALIDATION_BACK_TO_LAST_BIT: u128 = 0;

#[cfg(feature = "simulation")]
const MARK_PATHS_VALIDATION_LOST_BIT: u128 = MARK_PATHS_VALIDATION_LOST;
#[cfg(not(feature = "simulation"))]
const MARK_PATHS_VALIDATION_LOST_BIT: u128 = 0;

#[cfg(feature = "simulation")]
const MARK_PATHS_PROBED_KEPT_UNDER_FLOOD_BIT: u128 = MARK_PATHS_PROBED_KEPT_UNDER_FLOOD;
#[cfg(not(feature = "simulation"))]
const MARK_PATHS_PROBED_KEPT_UNDER_FLOOD_BIT: u128 = 0;

#[cfg(feature = "simulation")]
const MARK_PATHS_CLIENT_PACKET_TO_OLD_LOCAL_BIT: u128 = MARK_PATHS_CLIENT_PACKET_TO_OLD_LOCAL;
#[cfg(not(feature = "simulation"))]
const MARK_PATHS_CLIENT_PACKET_TO_OLD_LOCAL_BIT: u128 = 0;

#[cfg(feature = "simulation")]
impl Paths {
  /// Verifies all internal invariants of `Paths`.
  pub(crate) fn check(&self) -> Result<(), Broken> {
    if !self.in_use.is_occupied() {
      return Err(Broken::new("paths: InUse slot is empty"));
    }

    if self.is_client() {
      if self.in_use.validation != Validation::Whole {
        return Err(Broken::new("paths: client InUse is not Whole"));
      }
      if self.in_use.round_active() {
        return Err(Broken::new("paths: client has active question round"));
      }
      if self.last.is_occupied() || self.probed.is_occupied() {
        return Err(Broken::new("paths: client holds Last or Probed slot"));
      }
    }

    if self.probed.round_active() {
      return Err(Broken::new("paths: Probed slot has active round"));
    }

    if self.probed.is_occupied() && self.probed.validation == Validation::Whole {
      return Err(Broken::new("paths: Probed slot is Whole"));
    }

    if self.last.is_occupied() && self.last.validation != Validation::Whole {
      return Err(Broken::new("paths: Last slot is not Whole"));
    }

    if self.in_use.validation == Validation::Whole {
      if self.in_use.round_active() {
        return Err(Broken::new("paths: Whole InUse still has active round"));
      }
      if self.last.is_occupied() && !self.last.round_active() {
        return Err(Broken::new(
          "paths: idle Last not forgotten while InUse is Whole",
        ));
      }
    }

    for spot in [Spot::InUse, Spot::Last, Spot::Probed] {
      let p = self.place(spot);
      if !p.is_occupied() {
        if p.has_theirs() || p.round_active() || p.sent_count != 0 || p.next_slot != 0 {
          return Err(Broken::new("paths: empty slot retains stale metadata"));
        }
      } else {
        if usize::from(p.sent_count) > QUESTIONS_PER_ROUND
          || usize::from(p.next_slot) > QUESTIONS_PER_ROUND
        {
          return Err(Broken::new("paths: round counters exceed 3"));
        }
        if !p.round_active() && (p.sent_count != 0 || p.next_slot != 0) {
          return Err(Broken::new("paths: inactive round has nonzero counters"));
        }
        if p.sent_count > p.next_slot {
          return Err(Broken::new("paths: sent_count exceeds next_slot"));
        }
      }
    }

    if let (Some(a), Some(b)) = (self.in_use.path, self.last.path)
      && a == b
    {
      return Err(Broken::new("paths: InUse and Last hold same path"));
    }
    if let (Some(a), Some(b)) = (self.in_use.path, self.probed.path)
      && a == b
    {
      return Err(Broken::new("paths: InUse and Probed hold same path"));
    }
    if let (Some(a), Some(b)) = (self.last.path, self.probed.path)
      && a == b
    {
      return Err(Broken::new("paths: Last and Probed hold same path"));
    }

    let len = usize::from(self.answer_len);
    if len > ANSWERS_MOST {
      return Err(Broken::new("paths: answer_len exceeds ANSWERS_MOST"));
    }

    let mut i = 0usize;
    while i < len {
      let Some(spot_raw) = self.answer_spot.get(i).copied() else {
        return Err(Broken::new("paths: answer index out of bounds"));
      };
      let Some(spot) = Spot::from_u8(spot_raw) else {
        return Err(Broken::new("paths: invalid answer spot tag"));
      };
      if !self.place(spot).is_occupied() {
        return Err(Broken::new("paths: answer queued for empty spot"));
      }
      let data_i = self.answer_data.get(i).copied();
      let mut j = i.saturating_add(1);
      while j < len {
        if self.answer_spot.get(j).copied() == Some(spot_raw)
          && self.answer_data.get(j).copied() == data_i
        {
          return Err(Broken::new("paths: duplicate queued answer for same spot"));
        }
        j = j.saturating_add(1);
      }
      i = i.saturating_add(1);
    }

    Ok(())
  }

  /// Hashes all decision-relevant state into a canonical 64-bit digest.
  pub(crate) fn digest(&self) -> u64 {
    let mut h = Hasher::new();
    h.write_u8(self.state_flags);
    for place in [&self.in_use, &self.last, &self.probed] {
      match place.path {
        None => h.write_u8(0),
        Some(p) => {
          h.write_u8(1);
          h.write_bytes(&canonical_ip(p.local().ip()));
          if let SocketAddr::V6(v6) = p.local()
            && v6.ip().is_unicast_link_local()
          {
            h.write_u32(v6.scope_id());
          }
          h.write_u16(p.local().port());
          h.write_bytes(&canonical_ip(p.peer().ip()));
          if let SocketAddr::V6(v6) = p.peer()
            && v6.ip().is_unicast_link_local()
          {
            h.write_u32(v6.scope_id());
          }
          h.write_u16(p.peer().port());
          h.write_u8(place.validation as u8);
          h.write_u64(place.came);
          h.write_u64(place.went);
          match place.theirs() {
            None => h.write_u8(0),
            Some(n) => {
              h.write_u8(1);
              h.write_u64(n);
            }
          }
          if place.round_active() {
            h.write_u8(1);
            h.write_time(place.since);
            h.write_duration(place.span);
            h.write_u8(place.sent_count);
            h.write_u8(place.next_slot);
            h.write_u8(place.sent_whole);
            let cnt = usize::from(place.sent_count).min(QUESTIONS_PER_ROUND);
            let mut k = 0usize;
            while k < cnt {
              if let Some(d) = place.sent_data.get(k) {
                h.write_bytes(d);
              }
              k = k.saturating_add(1);
            }
          } else {
            h.write_u8(0);
          }
        }
      }
    }
    let len = usize::from(self.answer_len).min(ANSWERS_MOST);
    h.write_u8(len as u8);
    let mut i = 0usize;
    while i < len {
      if let Some(&s) = self.answer_spot.get(i) {
        h.write_u8(s);
      }
      if let Some(d) = self.answer_data.get(i) {
        h.write_bytes(d);
      }
      i = i.saturating_add(1);
    }
    h.finish()
  }

  /// Returns and clears the rare-branch mark bits recorded since the last call.
  pub(crate) fn marks(&mut self) -> u128 {
    let bits = self.marks_bits;
    self.marks_bits = 0;
    u128::from(bits) << MARK_PATHS_SHIFT
  }
}
