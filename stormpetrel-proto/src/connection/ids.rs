//! Connection identifier tracking and retirement for both endpoints
//! (RFC 9000 §5.1, §19.15, §19.16).

use crate::{
  cid::ConnectionId,
  error::TransportError,
  frame::{Frame, NewConnectionIdFrame, RetireConnectionIdFrame},
  keys::ResetToken,
  varint,
};

#[cfg(feature = "simulation")]
use crate::simulation::{
  Broken, Hasher, MARK_IDS_FROM_PEER_BELOW_RETIRE, MARK_IDS_OUR_FRAME_RETRANSMITTED,
  MARK_IDS_PEER_LIMIT_EXCEEDED, MARK_IDS_PROTOCOL_VIOLATION, MARK_IDS_RETIRED_IN_USE_ASKED_BACK,
};

/// Outcome of a packet carrying a connection ID management frame.
#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) use crate::recovery::Fate;

/// Outcome of a packet carrying a connection ID management frame (bare `no_std` tier).
#[cfg(not(any(feature = "alloc", feature = "std")))]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum Fate {
  /// The packet (or its key space) was acknowledged or discarded.
  Acked,
  /// The packet was declared lost, evicted, retried, or stolen for a probe.
  Lost,
}

/// Maximum number of local connection IDs kept active at once: one in use,
/// one for a path being probed, and one in reserve.
pub(crate) const OUR_IDS: usize = 3;

/// Maximum number of active peer connection IDs we accept (`active_connection_id_limit`):
/// three paths plus two spares in reserve.
pub(crate) const THEIR_IDS: usize = 5;

/// Maximum number of unacknowledged `RETIRE_CONNECTION_ID` frames kept in flight
/// (twice `THEIR_IDS`, RFC 9000 §5.1.2).
pub(crate) const RETIRED_MOST: usize = 10;

/// Total inline slots for peer connection IDs: up to `THEIR_IDS` active plus up
/// to three `AskedBack` IDs still pinned to active/backup/probed paths.
const THEIR_SLOTS: usize = 8;

/// Maximum distance above the lowest unseen peer sequence number that can be
/// tracked in the 64-bit seen bitmap.
const SEEN_WINDOW: u64 = 64;

/// A connection ID frame tracked as an item inside a sent packet.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum IdFrame {
  /// Outbound `NEW_CONNECTION_ID` frame for our local sequence number.
  New(u64),
  /// Outbound `RETIRE_CONNECTION_ID` frame for a peer sequence number.
  Retire(u64),
}

#[derive(Copy, Clone, Eq, PartialEq)]
#[repr(u8)]
enum OurState {
  Empty = 0,
  New = 1,
  Sent = 2,
  Acked = 3,
  Lost = 4,
}

#[derive(Copy, Clone)]
struct OurSlot {
  number: u64,
  id: ConnectionId,
  token: ResetToken,
  state: OurState,
}

impl OurSlot {
  const EMPTY: Self = Self {
    number: 0,
    id: ConnectionId::EMPTY,
    token: ResetToken::new([0u8; 16]),
    state: OurState::Empty,
  };
}

#[derive(Copy, Clone, Eq, PartialEq)]
#[repr(u8)]
enum PeerState {
  Empty = 0,
  Unused = 1,
  InUse = 2,
  AskedBack = 3,
}

#[derive(Copy, Clone)]
struct PeerSlot {
  number: u64,
  id: ConnectionId,
  token: ResetToken,
  has_token: bool,
  state: PeerState,
}

impl PeerSlot {
  const EMPTY: Self = Self {
    number: 0,
    id: ConnectionId::EMPTY,
    token: ResetToken::new([0u8; 16]),
    has_token: false,
    state: PeerState::Empty,
  };
}

#[derive(Copy, Clone, Eq, PartialEq)]
#[repr(u8)]
enum RetireState {
  Empty = 0,
  Owed = 1,
  Sent = 2,
}

/// Test-only fault injection switches verifying that every named mistake turns
/// its regression test red. Compiles away completely outside `#[cfg(test)]`.
#[cfg(test)]
#[derive(Copy, Clone, Eq, PartialEq)]
pub(crate) enum Planted {
  LimitBeforeRetire,
  ResendRetiredOnLoss,
  AcceptRetireNeverSent,
  AllowDuplicateToken,
  LinearWalkRetirePriorTo,
  FreeInUseInFromPeer,
}

/// Both endpoints' connection identifiers, retirement queues, and sequence tracking.
pub(crate) struct Ids {
  ours: [OurSlot; OUR_IDS],
  theirs: [PeerSlot; THEIR_SLOTS],
  retire_numbers: [u64; RETIRED_MOST],
  next_our_number: u64,
  seen_base: u64,
  seen_bits: u64,
  retire_below: u64,
  retired_ours: [ConnectionId; OUR_IDS],
  retire_states: [RetireState; RETIRED_MOST],
  our_limit: u8,
  retired_ours_head: u8,
  retired_ours_len: u8,
  peer_empty: bool,
  #[cfg(feature = "simulation")]
  marks_bits: u8,
  #[cfg(test)]
  planted: Option<Planted>,
}

const _: () = assert!(size_of::<Ids>() <= 768);

#[cfg(feature = "simulation")]
const MARK_IDS_SHIFT: u32 = 49;

impl Ids {
  /// Initializes connection ID state with sequence number `0` for both sides.
  ///
  /// The peer's sequence number `0` starts in use without a stateless reset token
  /// until [`set_first_token`](Self::set_first_token) supplies one.
  pub(crate) const fn new(ours: ConnectionId, theirs: ConnectionId) -> Self {
    let our_slots = [
      OurSlot {
        number: 0,
        id: ours,
        token: ResetToken::new([0u8; 16]),
        state: OurState::Acked,
      },
      OurSlot::EMPTY,
      OurSlot::EMPTY,
    ];

    let their_slots = [
      PeerSlot {
        number: 0,
        id: theirs,
        token: ResetToken::new([0u8; 16]),
        has_token: false,
        state: PeerState::InUse,
      },
      PeerSlot::EMPTY,
      PeerSlot::EMPTY,
      PeerSlot::EMPTY,
      PeerSlot::EMPTY,
      PeerSlot::EMPTY,
      PeerSlot::EMPTY,
      PeerSlot::EMPTY,
    ];

    Self {
      ours: our_slots,
      theirs: their_slots,
      retire_numbers: [0u64; RETIRED_MOST],
      next_our_number: 1,
      seen_base: 1,
      seen_bits: 0,
      retire_below: 0,
      retired_ours: [ConnectionId::EMPTY; OUR_IDS],
      retire_states: [RetireState::Empty; RETIRED_MOST],
      our_limit: 0,
      retired_ours_head: 0,
      retired_ours_len: 0,
      peer_empty: theirs.is_empty(),
      #[cfg(feature = "simulation")]
      marks_bits: 0,
      #[cfg(test)]
      planted: None,
    }
  }

  #[cfg(test)]
  pub(crate) fn set_planted(&mut self, planted: Option<Planted>) {
    self.planted = planted;
  }

  #[cfg(test)]
  fn has_planted(&self, kind: Planted) -> bool {
    self.planted == Some(kind)
  }

  #[cfg(feature = "simulation")]
  #[inline]
  fn mark(&mut self, bit: u128) {
    let shifted = bit >> MARK_IDS_SHIFT;
    self.marks_bits |= (shifted & 0xff) as u8;
  }

  #[cfg(not(feature = "simulation"))]
  #[inline]
  fn mark(&mut self, _bit: u128) {}

  // ── Our connection IDs ─────────────────────────────────────────────────────

  /// Records the peer's `active_connection_id_limit` transport parameter.
  pub(crate) fn peer_allows(&mut self, limit: u64) {
    let cap = limit.min(OUR_IDS as u64) as u8;
    self.our_limit = cap;
  }

  /// Returns how many fresh local connection IDs the endpoint should supply via
  /// [`bring`](Self::bring).
  ///
  /// Returns `0` before [`peer_allows`](Self::peer_allows) is called and while
  /// retired local IDs are still waiting in [`take_retired`](Self::take_retired).
  pub(crate) fn wanted(&self) -> usize {
    if self.retired_ours_len > 0 {
      return 0;
    }
    usize::from(self.our_limit).saturating_sub(self.our_live_count())
  }

  /// Registers a fresh local connection ID and its stateless reset token if one
  /// is currently wanted.
  ///
  /// Returns `false` without changing state if none is wanted, `id` is empty,
  /// `id` duplicates an active local ID, or the sequence space is exhausted.
  pub(crate) fn bring(&mut self, id: ConnectionId, token: ResetToken) -> bool {
    if self.wanted() == 0
      || id.is_empty()
      || self.next_our_number > varint::MAX
      || self.number_of_ours(&id).is_some()
    {
      return false;
    }
    for slot in &mut self.ours {
      if slot.state == OurState::Empty {
        let number = self.next_our_number;
        self.next_our_number = number.saturating_add(1);
        *slot = OurSlot {
          number,
          id,
          token,
          state: OurState::New,
        };
        return true;
      }
    }
    false
  }

  /// Pops the oldest local connection ID retired by the peer so the endpoint can
  /// remove it from its routing table.
  pub(crate) fn take_retired(&mut self) -> Option<ConnectionId> {
    if self.retired_ours_len == 0 {
      return None;
    }
    let head = usize::from(self.retired_ours_head);
    let id = *self.retired_ours.get(head)?;
    if let Some(slot) = self.retired_ours.get_mut(head) {
      *slot = ConnectionId::EMPTY;
    }
    let next_head = head.saturating_add(1);
    self.retired_ours_head = if next_head >= OUR_IDS {
      0
    } else {
      next_head as u8
    };
    self.retired_ours_len = self.retired_ours_len.saturating_sub(1);
    Some(id)
  }

  /// Handles an incoming `RETIRE_CONNECTION_ID` frame naming `number`, received
  /// in a packet addressed to destination connection ID `to` (RFC 9000 §19.16).
  pub(crate) fn retired_by_peer(
    &mut self,
    number: u64,
    to: &ConnectionId,
  ) -> Result<(), TransportError> {
    if number >= self.next_our_number {
      self.mark(MARK_IDS_PROTOCOL_VIOLATION_BIT);
      return Err(TransportError::ProtocolViolation);
    }

    for slot in &mut self.ours {
      if slot.state != OurState::Empty && slot.number == number {
        #[cfg(test)]
        let accept_unsent = self.has_planted(Planted::AcceptRetireNeverSent);
        #[cfg(not(test))]
        let accept_unsent = false;

        if slot.state == OurState::New && !accept_unsent {
          self.mark(MARK_IDS_PROTOCOL_VIOLATION_BIT);
          return Err(TransportError::ProtocolViolation);
        }
        if slot.id == *to {
          self.mark(MARK_IDS_PROTOCOL_VIOLATION_BIT);
          return Err(TransportError::ProtocolViolation);
        }
        let retired_id = slot.id;
        #[cfg(test)]
        let resend_after_retire = self.has_planted(Planted::ResendRetiredOnLoss);
        #[cfg(not(test))]
        let resend_after_retire = false;

        if !resend_after_retire {
          *slot = OurSlot::EMPTY;
        }
        self.push_retired_our(retired_id);
        return Ok(());
      }
    }

    // `number < next_our_number` and no longer live: already retired before.
    Ok(())
  }

  /// Returns the sequence number of `id` if it is currently one of our live
  /// local connection IDs.
  pub(crate) fn number_of_ours(&self, id: &ConnectionId) -> Option<u64> {
    for slot in &self.ours {
      if slot.state != OurState::Empty && slot.id == *id {
        return Some(slot.number);
      }
    }
    None
  }

  fn our_live_count(&self) -> usize {
    let mut count = 0usize;
    for slot in &self.ours {
      if slot.state != OurState::Empty {
        count = count.saturating_add(1);
      }
    }
    count
  }

  fn push_retired_our(&mut self, id: ConnectionId) {
    let len = usize::from(self.retired_ours_len);
    if len >= OUR_IDS {
      return;
    }
    let idx = usize::from(self.retired_ours_head).saturating_add(len);
    let slot_idx = if idx >= OUR_IDS {
      idx.saturating_sub(OUR_IDS)
    } else {
      idx
    };
    if let Some(slot) = self.retired_ours.get_mut(slot_idx) {
      *slot = id;
      self.retired_ours_len = self.retired_ours_len.saturating_add(1);
    }
  }

  // ── Peer's connection IDs ──────────────────────────────────────────────────

  /// Updates the peer's sequence number `0` connection ID (from a Retry or the
  /// first Initial packet that opened).
  pub(crate) fn set_first(&mut self, id: ConnectionId) {
    self.peer_empty = id.is_empty();
    for slot in &mut self.theirs {
      if slot.state != PeerState::Empty && slot.number == 0 {
        slot.id = id;
        if self.peer_empty {
          slot.has_token = false;
          slot.token = ResetToken::new([0u8; 16]);
        }
        return;
      }
    }
  }

  /// Records the stateless reset token carried in the server's transport
  /// parameters for the peer's sequence number `0` connection ID.
  pub(crate) fn set_first_token(&mut self, token: ResetToken) {
    if self.peer_empty {
      return;
    }
    for slot in &mut self.theirs {
      if slot.state != PeerState::Empty && slot.number == 0 {
        slot.token = token;
        slot.has_token = true;
        return;
      }
    }
  }

  /// Registers the peer's `preferred_address` connection ID as sequence number `1`.
  pub(crate) fn add_preferred(
    &mut self,
    id: ConnectionId,
    token: ResetToken,
  ) -> Result<(), TransportError> {
    let Ok(frame) = NewConnectionIdFrame::new(1, 0, id, *token.octets()) else {
      self.mark(MARK_IDS_PROTOCOL_VIOLATION_BIT);
      return Err(TransportError::ProtocolViolation);
    };
    self.from_peer(&frame)
  }

  /// Processes an incoming `NEW_CONNECTION_ID` frame (RFC 9000 §5.1, §19.15).
  pub(crate) fn from_peer(&mut self, frame: &NewConnectionIdFrame) -> Result<(), TransportError> {
    // Peer uses a zero-length connection ID (RFC 9000 §19.15).
    if self.peer_empty {
      self.mark(MARK_IDS_PROTOCOL_VIOLATION_BIT);
      return Err(TransportError::ProtocolViolation);
    }

    let seq = frame.sequence_number();
    let rpt = frame.retire_prior_to();
    let cid = frame.cid();
    let tok = ResetToken::new(*frame.stateless_reset_token());

    #[cfg(test)]
    let allow_dup_token = self.has_planted(Planted::AllowDuplicateToken);
    #[cfg(not(test))]
    let allow_dup_token = false;

    // Reject any conflicting CID or reset token against currently live peer IDs.
    for slot in &self.theirs {
      if slot.state == PeerState::Empty {
        continue;
      }
      if slot.number == seq {
        if slot.id != cid || !slot.has_token || slot.token != tok {
          self.mark(MARK_IDS_PROTOCOL_VIOLATION_BIT);
          return Err(TransportError::ProtocolViolation);
        }
      } else if slot.id == cid || (!allow_dup_token && slot.has_token && slot.token == tok) {
        self.mark(MARK_IDS_PROTOCOL_VIOLATION_BIT);
        return Err(TransportError::ProtocolViolation);
      }
    }

    #[cfg(test)]
    if self.has_planted(Planted::LimitBeforeRetire)
      && !self.is_seen(seq)
      && seq >= rpt
      && self.non_asked_back_count() >= THEIR_IDS
    {
      self.mark(MARK_IDS_PEER_LIMIT_EXCEEDED_BIT);
      return Err(TransportError::ConnectionIdLimitError);
    }

    // Advance `retire_below` and retire or mark `AskedBack` live peer IDs below it.
    if rpt > self.retire_below {
      #[cfg(test)]
      if self.has_planted(Planted::LinearWalkRetirePriorTo)
        && rpt.saturating_sub(self.retire_below) > 1_024
      {
        panic!("linear walk over retire_prior_to");
      }

      let mut unused_to_retire = 0usize;
      for slot in &self.theirs {
        if slot.state == PeerState::Unused && slot.number < rpt {
          unused_to_retire = unused_to_retire.saturating_add(1);
        }
      }
      if self.retire_count().saturating_add(unused_to_retire) > RETIRED_MOST {
        self.mark(MARK_IDS_PEER_LIMIT_EXCEEDED_BIT);
        return Err(TransportError::ConnectionIdLimitError);
      }

      self.retire_below = rpt;

      #[cfg(test)]
      let free_in_use = self.has_planted(Planted::FreeInUseInFromPeer);
      #[cfg(not(test))]
      let free_in_use = false;

      let mut to_queue = [0u64; THEIR_SLOTS];
      let mut to_queue_len = 0usize;
      let mut asked_back_any = false;

      for slot in &mut self.theirs {
        if slot.state == PeerState::Empty || slot.number >= rpt {
          continue;
        }
        match slot.state {
          PeerState::Unused => {
            if let Some(dst) = to_queue.get_mut(to_queue_len) {
              *dst = slot.number;
              to_queue_len = to_queue_len.saturating_add(1);
            }
            *slot = PeerSlot::EMPTY;
          }
          PeerState::InUse => {
            if free_in_use {
              if let Some(dst) = to_queue.get_mut(to_queue_len) {
                *dst = slot.number;
                to_queue_len = to_queue_len.saturating_add(1);
              }
              *slot = PeerSlot::EMPTY;
            } else {
              slot.state = PeerState::AskedBack;
              asked_back_any = true;
            }
          }
          PeerState::AskedBack | PeerState::Empty => {}
        }
      }

      if asked_back_any {
        self.mark(MARK_IDS_RETIRED_IN_USE_ASKED_BACK_BIT);
      }

      for &num in to_queue.get(..to_queue_len).unwrap_or(&[]) {
        self.queue_retire(num)?;
      }
    }

    // Sequence number was already seen.
    if self.is_seen(seq) {
      return Ok(());
    }

    // Sequence number is 64 or more above the lowest unseen number.
    if seq >= self.seen_base.saturating_add(SEEN_WINDOW) {
      self.mark(MARK_IDS_PEER_LIMIT_EXCEEDED_BIT);
      return Err(TransportError::ConnectionIdLimitError);
    }

    // Unseen sequence number below `retire_below`: mark seen and retire immediately.
    if seq < self.retire_below {
      self.mark(MARK_IDS_FROM_PEER_BELOW_RETIRE_BIT);
      self.queue_retire(seq)?;
      self.mark_seen(seq);
      return Ok(());
    }

    // Adding this ID would exceed `THEIR_IDS` active (non-`AskedBack`) IDs.
    if self.non_asked_back_count() >= THEIR_IDS {
      self.mark(MARK_IDS_PEER_LIMIT_EXCEEDED_BIT);
      return Err(TransportError::ConnectionIdLimitError);
    }

    // Store in a free slot as `Unused`.
    let mut free_idx: Option<usize> = None;
    for (idx, slot) in self.theirs.iter().enumerate() {
      if slot.state == PeerState::Empty {
        free_idx = Some(idx);
        break;
      }
    }
    let Some(idx) = free_idx else {
      self.mark(MARK_IDS_PEER_LIMIT_EXCEEDED_BIT);
      return Err(TransportError::ConnectionIdLimitError);
    };

    self.mark_seen(seq);
    if let Some(slot) = self.theirs.get_mut(idx) {
      *slot = PeerSlot {
        number: seq,
        id: cid,
        token: tok,
        has_token: true,
        state: PeerState::Unused,
      };
    }
    Ok(())
  }

  /// Returns the peer's connection ID for `number` if currently held.
  pub(crate) fn theirs(&self, number: u64) -> Option<ConnectionId> {
    for slot in &self.theirs {
      if slot.state != PeerState::Empty && slot.number == number {
        return Some(slot.id);
      }
    }
    None
  }

  /// Returns the stateless reset token for `number` if that peer connection ID
  /// is currently in use (`InUse` or `AskedBack`), non-empty, and has a token
  /// (RFC 9000 §10.3.1).
  pub(crate) fn token(&self, number: u64) -> Option<ResetToken> {
    for slot in &self.theirs {
      if matches!(slot.state, PeerState::InUse | PeerState::AskedBack)
        && slot.number == number
        && slot.has_token
        && !slot.id.is_empty()
      {
        return Some(slot.token);
      }
    }
    None
  }

  /// Claims the lowest-numbered `Unused` peer connection ID for a path, marking
  /// it `InUse`.
  ///
  /// When the peer uses a zero-length connection ID, always returns `Some(0)`.
  pub(crate) fn take(&mut self) -> Option<u64> {
    if self.peer_empty {
      return Some(0);
    }
    let mut best_idx: Option<usize> = None;
    let mut best_num = u64::MAX;
    for (idx, slot) in self.theirs.iter().enumerate() {
      if slot.state == PeerState::Unused && (best_idx.is_none() || slot.number < best_num) {
        best_idx = Some(idx);
        best_num = slot.number;
      }
    }
    let idx = best_idx?;
    if let Some(slot) = self.theirs.get_mut(idx) {
      slot.state = PeerState::InUse;
      Some(slot.number)
    } else {
      None
    }
  }

  /// Returns `true` if `number` is currently in use and the peer has requested
  /// its retirement via `retire_prior_to`.
  pub(crate) fn asked_back(&self, number: u64) -> bool {
    for slot in &self.theirs {
      if slot.state == PeerState::AskedBack && slot.number == number {
        return true;
      }
    }
    false
  }

  /// Releases a peer connection ID that no path holds any longer, queuing a
  /// `RETIRE_CONNECTION_ID` frame.
  ///
  /// Does nothing when the peer uses a zero-length connection ID (`number == 0`).
  pub(crate) fn release(&mut self, number: u64) -> Result<(), TransportError> {
    if self.peer_empty && number == 0 {
      return Ok(());
    }
    let mut found_idx: Option<usize> = None;
    for (idx, slot) in self.theirs.iter().enumerate() {
      if matches!(slot.state, PeerState::InUse | PeerState::AskedBack) && slot.number == number {
        found_idx = Some(idx);
        break;
      }
    }
    let Some(idx) = found_idx else {
      return Ok(());
    };
    self.queue_retire(number)?;
    if let Some(slot) = self.theirs.get_mut(idx) {
      *slot = PeerSlot::EMPTY;
    }
    Ok(())
  }

  // ── Outbound frames ────────────────────────────────────────────────────────

  /// Returns the next owed frame without mutating state.
  ///
  /// `RETIRE_CONNECTION_ID` frames come before `NEW_CONNECTION_ID` frames;
  /// within each kind the lowest sequence number comes first.
  pub(crate) fn owed(&self) -> Option<(IdFrame, Frame<'static>)> {
    let mut best_retire: Option<u64> = None;
    for idx in 0..RETIRED_MOST {
      if self.retire_states.get(idx) == Some(&RetireState::Owed)
        && let Some(&num) = self.retire_numbers.get(idx)
        && best_retire.is_none_or(|cur| num < cur)
      {
        best_retire = Some(num);
      }
    }
    if let Some(num) = best_retire {
      let frame = RetireConnectionIdFrame::new(num).ok()?;
      return Some((IdFrame::Retire(num), Frame::RetireConnectionId(frame)));
    }

    let mut best_our: Option<&OurSlot> = None;
    for slot in &self.ours {
      if matches!(slot.state, OurState::New | OurState::Lost)
        && best_our.is_none_or(|cur| slot.number < cur.number)
      {
        best_our = Some(slot);
      }
    }
    if let Some(slot) = best_our {
      let frame = NewConnectionIdFrame::new(slot.number, 0, slot.id, *slot.token.octets()).ok()?;
      return Some((IdFrame::New(slot.number), Frame::NewConnectionId(frame)));
    }

    None
  }

  /// Marks `what` as transmitted in a packet.
  pub(crate) fn sent(&mut self, what: IdFrame) {
    match what {
      IdFrame::Retire(num) => {
        for idx in 0..RETIRED_MOST {
          if self.retire_states.get(idx) == Some(&RetireState::Owed)
            && self.retire_numbers.get(idx) == Some(&num)
          {
            if let Some(st) = self.retire_states.get_mut(idx) {
              *st = RetireState::Sent;
            }
            return;
          }
        }
      }
      IdFrame::New(num) => {
        for slot in &mut self.ours {
          if matches!(slot.state, OurState::New | OurState::Lost) && slot.number == num {
            slot.state = OurState::Sent;
            return;
          }
        }
      }
    }
  }

  /// Resolves a previously sent `IdFrame` when its packet is acknowledged or lost.
  pub(crate) fn settled(&mut self, what: IdFrame, fate: Fate) {
    match what {
      IdFrame::Retire(num) => {
        for idx in 0..RETIRED_MOST {
          if self.retire_states.get(idx) != Some(&RetireState::Empty)
            && self.retire_numbers.get(idx) == Some(&num)
          {
            match fate {
              Fate::Acked => {
                if let Some(st) = self.retire_states.get_mut(idx) {
                  *st = RetireState::Empty;
                }
                if let Some(n) = self.retire_numbers.get_mut(idx) {
                  *n = 0;
                }
              }
              Fate::Lost => {
                if self.retire_states.get(idx) == Some(&RetireState::Sent) {
                  if let Some(st) = self.retire_states.get_mut(idx) {
                    *st = RetireState::Owed;
                  }
                  self.mark(MARK_IDS_OUR_FRAME_RETRANSMITTED_BIT);
                }
              }
            }
            return;
          }
        }
      }
      IdFrame::New(num) => {
        for slot in &mut self.ours {
          if slot.state != OurState::Empty && slot.number == num {
            match fate {
              Fate::Acked => {
                slot.state = OurState::Acked;
              }
              Fate::Lost => {
                if slot.state == OurState::Sent {
                  slot.state = OurState::Lost;
                  self.mark(MARK_IDS_OUR_FRAME_RETRANSMITTED_BIT);
                }
              }
            }
            return;
          }
        }
      }
    }
  }

  // ── Internal helpers ───────────────────────────────────────────────────────

  fn is_seen(&self, seq: u64) -> bool {
    if seq < self.seen_base {
      return true;
    }
    let delta = seq.saturating_sub(self.seen_base);
    if delta < SEEN_WINDOW {
      (self.seen_bits & 1u64.wrapping_shl(delta as u32)) != 0
    } else {
      false
    }
  }

  fn mark_seen(&mut self, seq: u64) {
    if seq < self.seen_base {
      return;
    }
    let delta = seq.saturating_sub(self.seen_base);
    if delta < SEEN_WINDOW {
      self.seen_bits |= 1u64.wrapping_shl(delta as u32);
      let advance = self.seen_bits.trailing_ones();
      if advance > 0 {
        self.seen_base = self.seen_base.saturating_add(u64::from(advance));
        self.seen_bits = self.seen_bits.checked_shr(advance).unwrap_or(0);
      }
    }
  }

  fn non_asked_back_count(&self) -> usize {
    let mut count = 0usize;
    for slot in &self.theirs {
      if matches!(slot.state, PeerState::Unused | PeerState::InUse) {
        count = count.saturating_add(1);
      }
    }
    count
  }

  fn retire_count(&self) -> usize {
    let mut count = 0usize;
    for &st in &self.retire_states {
      if st != RetireState::Empty {
        count = count.saturating_add(1);
      }
    }
    count
  }

  fn queue_retire(&mut self, number: u64) -> Result<(), TransportError> {
    let mut free_idx: Option<usize> = None;
    for idx in 0..RETIRED_MOST {
      let st = self
        .retire_states
        .get(idx)
        .copied()
        .unwrap_or(RetireState::Empty);
      if st != RetireState::Empty {
        if self.retire_numbers.get(idx) == Some(&number) {
          return Ok(());
        }
      } else if free_idx.is_none() {
        free_idx = Some(idx);
      }
    }
    let Some(idx) = free_idx else {
      self.mark(MARK_IDS_PEER_LIMIT_EXCEEDED_BIT);
      return Err(TransportError::ConnectionIdLimitError);
    };
    if let Some(n) = self.retire_numbers.get_mut(idx) {
      *n = number;
    }
    if let Some(st) = self.retire_states.get_mut(idx) {
      *st = RetireState::Owed;
    }
    Ok(())
  }
}

#[cfg(feature = "simulation")]
const MARK_IDS_RETIRED_IN_USE_ASKED_BACK_BIT: u128 = MARK_IDS_RETIRED_IN_USE_ASKED_BACK;
#[cfg(not(feature = "simulation"))]
const MARK_IDS_RETIRED_IN_USE_ASKED_BACK_BIT: u128 = 0;

#[cfg(feature = "simulation")]
const MARK_IDS_FROM_PEER_BELOW_RETIRE_BIT: u128 = MARK_IDS_FROM_PEER_BELOW_RETIRE;
#[cfg(not(feature = "simulation"))]
const MARK_IDS_FROM_PEER_BELOW_RETIRE_BIT: u128 = 0;

#[cfg(feature = "simulation")]
const MARK_IDS_PEER_LIMIT_EXCEEDED_BIT: u128 = MARK_IDS_PEER_LIMIT_EXCEEDED;
#[cfg(not(feature = "simulation"))]
const MARK_IDS_PEER_LIMIT_EXCEEDED_BIT: u128 = 0;

#[cfg(feature = "simulation")]
const MARK_IDS_PROTOCOL_VIOLATION_BIT: u128 = MARK_IDS_PROTOCOL_VIOLATION;
#[cfg(not(feature = "simulation"))]
const MARK_IDS_PROTOCOL_VIOLATION_BIT: u128 = 0;

#[cfg(feature = "simulation")]
const MARK_IDS_OUR_FRAME_RETRANSMITTED_BIT: u128 = MARK_IDS_OUR_FRAME_RETRANSMITTED;
#[cfg(not(feature = "simulation"))]
const MARK_IDS_OUR_FRAME_RETRANSMITTED_BIT: u128 = 0;

#[cfg(feature = "simulation")]
impl Ids {
  /// Verifies all internal invariants of `Ids`.
  pub(crate) fn check(&self) -> Result<(), Broken> {
    if self.seen_base < 1 {
      return Err(Broken::new("ids: seen_base below 1"));
    }
    if (self.seen_bits & 1) != 0 {
      return Err(Broken::new("ids: lowest unseen bit is set in seen_bits"));
    }
    if usize::from(self.our_limit) > OUR_IDS {
      return Err(Broken::new("ids: our_limit exceeds OUR_IDS"));
    }
    if usize::from(self.retired_ours_len) > OUR_IDS
      || usize::from(self.retired_ours_head) >= OUR_IDS
    {
      return Err(Broken::new("ids: retired_ours queue indices out of range"));
    }
    if self.next_our_number < 1 || self.next_our_number > varint::MAX.saturating_add(1) {
      return Err(Broken::new("ids: next_our_number out of range"));
    }

    // Check our live slots.
    for i in 0..OUR_IDS {
      let Some(a) = self.ours.get(i) else {
        continue;
      };
      if a.state == OurState::Empty {
        continue;
      }
      if a.number >= self.next_our_number {
        return Err(Broken::new("ids: our live number >= next_our_number"));
      }
      if a.number == 0 && matches!(a.state, OurState::New | OurState::Lost) {
        return Err(Broken::new("ids: our sequence 0 must not be New or Lost"));
      }
      if a.number != 0 && a.id.is_empty() {
        return Err(Broken::new("ids: issued local CID is empty"));
      }
      for j in i.saturating_add(1)..OUR_IDS {
        let Some(b) = self.ours.get(j) else {
          continue;
        };
        if b.state == OurState::Empty {
          continue;
        }
        if a.number == b.number {
          return Err(Broken::new("ids: duplicate local sequence number"));
        }
        if a.id == b.id {
          return Err(Broken::new("ids: duplicate active local CID"));
        }
      }
    }

    // Check peer live slots.
    let mut non_asked = 0usize;
    let mut peer_live = 0usize;
    for i in 0..THEIR_SLOTS {
      let Some(a) = self.theirs.get(i) else {
        continue;
      };
      if a.state == PeerState::Empty {
        continue;
      }
      peer_live = peer_live.saturating_add(1);
      if !self.is_seen(a.number) {
        return Err(Broken::new("ids: live peer number not marked seen"));
      }
      if self.peer_empty {
        if a.number != 0 || !a.id.is_empty() || a.state != PeerState::InUse || a.has_token {
          return Err(Broken::new("ids: inconsistent empty peer CID state"));
        }
      } else {
        if a.id.is_empty() {
          return Err(Broken::new(
            "ids: empty CID stored while peer_empty is false",
          ));
        }
        match a.state {
          PeerState::Unused | PeerState::InUse => {
            non_asked = non_asked.saturating_add(1);
            if a.number < self.retire_below {
              return Err(Broken::new("ids: active peer CID below retire_below"));
            }
          }
          PeerState::AskedBack => {
            if a.number >= self.retire_below {
              return Err(Broken::new(
                "ids: AskedBack peer CID at or above retire_below",
              ));
            }
          }
          PeerState::Empty => {}
        }
      }
      for j in i.saturating_add(1)..THEIR_SLOTS {
        let Some(b) = self.theirs.get(j) else {
          continue;
        };
        if b.state == PeerState::Empty {
          continue;
        }
        if a.number == b.number {
          return Err(Broken::new("ids: duplicate peer sequence number"));
        }
        if a.id == b.id {
          return Err(Broken::new("ids: duplicate active peer CID"));
        }
        if a.has_token && b.has_token && a.token == b.token {
          return Err(Broken::new("ids: duplicate peer stateless reset token"));
        }
      }
    }

    if non_asked > THEIR_IDS {
      return Err(Broken::new("ids: non-AskedBack peer CIDs exceed THEIR_IDS"));
    }
    if self.peer_empty && (peer_live != 1 || self.retire_below != 0 || self.retire_count() != 0) {
      return Err(Broken::new("ids: invalid peer_empty invariants"));
    }

    // Check pending RETIRE_CONNECTION_ID entries.
    for i in 0..RETIRED_MOST {
      let st_i = self
        .retire_states
        .get(i)
        .copied()
        .unwrap_or(RetireState::Empty);
      if st_i == RetireState::Empty {
        continue;
      }
      let num_i = self.retire_numbers.get(i).copied().unwrap_or(0);
      if num_i > varint::MAX {
        return Err(Broken::new(
          "ids: pending retire number exceeds varint::MAX",
        ));
      }
      if !self.is_seen(num_i) {
        return Err(Broken::new("ids: pending retire number was never seen"));
      }
      if self.theirs(num_i).is_some() {
        return Err(Broken::new("ids: pending retire number is still live"));
      }
      for j in i.saturating_add(1)..RETIRED_MOST {
        let st_j = self
          .retire_states
          .get(j)
          .copied()
          .unwrap_or(RetireState::Empty);
        if st_j != RetireState::Empty && self.retire_numbers.get(j) == Some(&num_i) {
          return Err(Broken::new("ids: duplicate pending retire number"));
        }
      }
    }

    Ok(())
  }

  /// Hashes all decision-relevant state into a canonical 64-bit digest.
  pub(crate) fn digest(&self) -> u64 {
    fn sort_indices<const N: usize>(
      order: &mut [usize; N],
      len: usize,
      key: impl Fn(usize) -> u64,
    ) {
      for i in 0..len {
        for j in i.saturating_add(1)..len {
          let ai = order.get(i).copied().unwrap_or(0);
          let aj = order.get(j).copied().unwrap_or(0);
          if key(aj) < key(ai) {
            if let Some(s) = order.get_mut(i) {
              *s = aj;
            }
            if let Some(s) = order.get_mut(j) {
              *s = ai;
            }
          }
        }
      }
    }

    let mut h = Hasher::new();
    h.write_u8(self.our_limit);
    h.write_u64(self.next_our_number);
    h.write_bool(self.peer_empty);
    h.write_u64(self.seen_base);
    h.write_u64(self.seen_bits);
    h.write_u64(self.retire_below);

    let mut our_order = [0usize; OUR_IDS];
    let mut our_len = 0usize;
    for (idx, slot) in self.ours.iter().enumerate() {
      if slot.state != OurState::Empty
        && let Some(dst) = our_order.get_mut(our_len)
      {
        *dst = idx;
        our_len = our_len.saturating_add(1);
      }
    }
    sort_indices(&mut our_order, our_len, |idx| {
      self.ours.get(idx).map_or(0, |s| s.number)
    });
    h.write_u8(our_len as u8);
    for &idx in our_order.get(..our_len).unwrap_or(&[]) {
      if let Some(slot) = self.ours.get(idx) {
        h.write_u64(slot.number);
        h.write_u8(slot.id.len() as u8);
        h.write_bytes(slot.id.as_bytes());
        h.write_bytes(slot.token.octets());
        h.write_u8(slot.state as u8);
      }
    }

    h.write_u8(self.retired_ours_len);
    for off in 0..usize::from(self.retired_ours_len) {
      let raw = usize::from(self.retired_ours_head).saturating_add(off);
      let idx = if raw >= OUR_IDS {
        raw.saturating_sub(OUR_IDS)
      } else {
        raw
      };
      if let Some(cid) = self.retired_ours.get(idx) {
        h.write_u8(cid.len() as u8);
        h.write_bytes(cid.as_bytes());
      }
    }

    let mut their_order = [0usize; THEIR_SLOTS];
    let mut their_len = 0usize;
    for (idx, slot) in self.theirs.iter().enumerate() {
      if slot.state != PeerState::Empty
        && let Some(dst) = their_order.get_mut(their_len)
      {
        *dst = idx;
        their_len = their_len.saturating_add(1);
      }
    }
    sort_indices(&mut their_order, their_len, |idx| {
      self.theirs.get(idx).map_or(0, |s| s.number)
    });
    h.write_u8(their_len as u8);
    for &idx in their_order.get(..their_len).unwrap_or(&[]) {
      if let Some(slot) = self.theirs.get(idx) {
        h.write_u64(slot.number);
        h.write_u8(slot.id.len() as u8);
        h.write_bytes(slot.id.as_bytes());
        h.write_bool(slot.has_token);
        if slot.has_token {
          h.write_bytes(slot.token.octets());
        }
        h.write_u8(slot.state as u8);
      }
    }

    let mut ret_order = [0usize; RETIRED_MOST];
    let mut ret_len = 0usize;
    for idx in 0..RETIRED_MOST {
      if self
        .retire_states
        .get(idx)
        .copied()
        .unwrap_or(RetireState::Empty)
        != RetireState::Empty
        && let Some(dst) = ret_order.get_mut(ret_len)
      {
        *dst = idx;
        ret_len = ret_len.saturating_add(1);
      }
    }
    sort_indices(&mut ret_order, ret_len, |idx| {
      self.retire_numbers.get(idx).copied().unwrap_or(0)
    });
    h.write_u8(ret_len as u8);
    for &idx in ret_order.get(..ret_len).unwrap_or(&[]) {
      let num = self.retire_numbers.get(idx).copied().unwrap_or(0);
      let st = self
        .retire_states
        .get(idx)
        .copied()
        .unwrap_or(RetireState::Empty);
      h.write_u64(num);
      h.write_u8(st as u8);
    }

    h.finish()
  }

  /// Returns and clears the rare-branch mark bits recorded since the last call.
  pub(crate) fn marks(&mut self) -> u128 {
    let bits = self.marks_bits;
    self.marks_bits = 0;
    u128::from(bits) << MARK_IDS_SHIFT
  }
}

#[cfg(test)]
mod tests;
