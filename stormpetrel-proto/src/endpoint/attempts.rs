//! Server-side incoming connection attempts, token judgement, and Initial
//! refusal packet generation (RFC 9000 §7.2, §8.1, §14.1).

use core::{
  net::{Ipv4Addr, SocketAddr, SocketAddrV4},
  time::Duration,
};
use std::alloc::{Allocator, Global};

use super::{Accepted, Handle, used::UsedTokens};
use crate::{
  block::{Block, Reserved},
  cid::ConnectionId,
  connection::Path,
  error::{NoMemory, TransportError},
  frame::{ConnectionCloseFrame, Frame},
  keys::{Crypto, TAG_LEN, Token, TokenAges, protect::seal_packet, read_token},
  packet::InitialHeader,
  packet_number::{EncodedPacketNumber, PacketNumberLen},
  time::Time,
  transport_params::EndpointRole,
};

#[cfg(feature = "simulation")]
use crate::simulation::{
  Broken, Hasher, MARK_ATTEMPTS_EXPIRED, MARK_ATTEMPTS_FORGOTTEN, MARK_ATTEMPTS_MORE_REJECTED,
  MARK_ATTEMPTS_REJECTED_NO_ROOM, MARK_ATTEMPTS_RETRY_VALIDATED,
};

#[cfg(test)]
mod tests;

/// Default maximum concurrent pending connection attempts.
pub(crate) const DEFAULT_ATTEMPTS: u32 = 1_024;

/// Default maximum datagrams buffered per pending attempt.
pub(crate) const DEFAULT_ATTEMPT_DATAGRAMS: u8 = 16;

/// Default maximum total buffered datagram octets across all pending attempts
/// (4 MiB).
pub(crate) const DEFAULT_ATTEMPTS_OCTETS: usize = 4 * 1024 * 1024;

/// Default lifetime of a pending attempt (matches `handshake_most`).
pub(crate) const DEFAULT_ATTEMPT_AGE: Duration = Duration::from_secs(10);

const NONE_SLOT: u32 = u32::MAX;

const FLAG_OCCUPIED: u8 = 1 << 0;
const FLAG_VALIDATED: u8 = 1 << 1;
const FLAG_MAY_RETRY: u8 = 1 << 2;
const FLAG_HAS_RETRY: u8 = 1 << 3;

#[cfg(feature = "simulation")]
const MARK_ATTEMPTS_SHIFT: u32 = 79;

/// Bounds governing server-side incoming connection attempts before acceptance.
///
/// `age` matches `Config::handshake_most` (default 10 s): an attempt accepted
/// later would have no handshake time left.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct AttemptLimits {
  attempts: u32,
  datagrams: u8,
  octets: usize,
  age: Duration,
}

impl Default for AttemptLimits {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}

impl AttemptLimits {
  /// Creates default attempt limits (`1,024` attempts, `16` datagrams each,
  /// `4 MiB` total octets, `10 s` lifetime).
  #[inline]
  pub const fn new() -> Self {
    Self {
      attempts: DEFAULT_ATTEMPTS,
      datagrams: DEFAULT_ATTEMPT_DATAGRAMS,
      octets: DEFAULT_ATTEMPTS_OCTETS,
      age: DEFAULT_ATTEMPT_AGE,
    }
  }

  /// Sets the maximum number of concurrent pending attempts.
  #[must_use]
  #[inline]
  pub const fn with_attempts(mut self, attempts: u32) -> Self {
    self.attempts = attempts;
    self
  }

  /// Sets the maximum number of buffered datagrams per pending attempt.
  #[must_use]
  #[inline]
  pub const fn with_datagrams(mut self, datagrams: u8) -> Self {
    self.datagrams = datagrams;
    self
  }

  /// Sets the maximum total octets buffered across all pending attempts.
  #[must_use]
  #[inline]
  pub const fn with_octets(mut self, octets: usize) -> Self {
    self.octets = octets;
    self
  }

  /// Sets how long an unaccepted attempt lives before expiring.
  #[must_use]
  #[inline]
  pub const fn with_age(mut self, age: Duration) -> Self {
    self.age = age;
    self
  }

  /// Returns the maximum number of concurrent pending attempts.
  #[inline]
  pub const fn attempts(&self) -> u32 {
    self.attempts
  }

  /// Returns the maximum number of datagrams per attempt.
  #[inline]
  pub const fn datagrams(&self) -> u8 {
    self.datagrams
  }

  /// Returns the maximum total octets across all pending attempts.
  #[inline]
  pub const fn octets(&self) -> usize {
    self.octets
  }

  /// Returns the lifetime of a pending attempt.
  #[inline]
  pub const fn age(&self) -> Duration {
    self.age
  }
}

/// Engine-visible summary of a pending incoming connection attempt.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct Attempt {
  path: Path,
  is_validated: bool,
  may_retry: bool,
  at: Time,
  octets: usize,
}

impl Attempt {
  /// Returns the network path on which the attempt began.
  #[inline]
  pub const fn path(&self) -> Path {
    self.path
  }

  /// Returns `true` if the client's address was validated by a Retry or address
  /// token.
  #[inline]
  pub const fn is_validated(&self) -> bool {
    self.is_validated
  }

  /// Returns `true` if the server may still issue a Retry for this attempt
  /// (`false` once already validated via Retry or `NEW_TOKEN`).
  #[inline]
  pub const fn may_retry(&self) -> bool {
    self.may_retry
  }

  /// Returns the monotonic arrival timestamp of the client's first datagram.
  #[inline]
  pub const fn at(&self) -> Time {
    self.at
  }

  /// Returns the total datagram octets buffered so far for this attempt.
  #[inline]
  pub const fn octets(&self) -> usize {
    self.octets
  }
}

/// Connection IDs extracted from the client's first `Initial` packet.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct First {
  /// Destination Connection ID chosen by the client (or server Retry SCID).
  pub(crate) to: ConnectionId,
  /// Source Connection ID chosen by the client.
  pub(crate) from: ConnectionId,
}

/// Result of inspecting the token on a client's first `Initial` packet.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum Judged {
  /// No usable token (empty, foreign/unreadable, or replayed `NEW_TOKEN`).
  None,
  /// Validated by a Retry token (`first_id = Some(odcid)`) or unused
  /// `NEW_TOKEN` (`first_id = None`).
  Validated {
    /// Original Destination Connection ID recovered from a Retry token, if any.
    first_id: Option<ConnectionId>,
  },
  /// Our own Retry token failed validation (wrong address/port, expired, or
  /// wrong DCID); must be refused with `INVALID_TOKEN`.
  Invalid,
}

/// Inspects `token` on an incoming client `Initial` without deriving any packet
/// protection keys.
#[allow(clippy::too_many_arguments)]
pub(crate) fn judge<C: Crypto>(
  crypto: &C,
  token: &[u8],
  from: SocketAddr,
  to: &ConnectionId,
  now: Time,
  date: u64,
  ages: TokenAges,
  used: &mut impl UsedTokens,
) -> Judged {
  if token.is_empty() {
    return Judged::None;
  }
  match read_token(crypto, token, from, to, date, ages) {
    None => Judged::None,
    Some(Err(_)) => Judged::Invalid,
    Some(Ok(Token::Retry { first_id })) => Judged::Validated {
      first_id: Some(first_id),
    },
    Some(Ok(Token::Address { salt })) => {
      if used.take(&salt, now) {
        Judged::Validated { first_id: None }
      } else {
        Judged::None
      }
    }
  }
}

/// Writes an `Initial` packet carrying only a transport `CONNECTION_CLOSE`
/// frame with `error`, sealed with server Initial keys derived from `first.to`.
///
/// Returns the encoded packet length in octets, or `0` if `out` is too short.
pub(crate) fn write_refusal<C: Crypto>(
  crypto: &C,
  first: &First,
  error: TransportError,
  out: &mut [u8],
) -> usize {
  let Ok(close) = ConnectionCloseFrame::transport(error.code(), 0, &[]) else {
    return 0;
  };
  let frame = Frame::ConnectionClose(close);
  let Ok(close_len) = frame.encoded_len() else {
    return 0;
  };
  // RFC 9001 §5.4.2: pn_len(1) + plaintext + TAG_LEN(16) >= 20 => plaintext >= 3.
  let plaintext_len = close_len.max(3);
  let payload_len = plaintext_len.saturating_add(TAG_LEN);
  let pn = EncodedPacketNumber::new(PacketNumberLen::One, 0);
  let hdr = InitialHeader::new(first.from, first.to, &[], payload_len, pn);
  let Ok(hdr_len) = hdr.encoded_len() else {
    return 0;
  };
  let total = hdr_len.saturating_add(payload_len);
  let Some(pkt) = out.get_mut(..total) else {
    return 0;
  };
  let Ok(written) = hdr.encode(pkt) else {
    return 0;
  };
  let Some(body) = pkt.get_mut(written.len()..) else {
    return 0;
  };
  let Ok(enc) = frame.encode(body) else {
    return 0;
  };
  if let Some(tail) = body.get_mut(enc..) {
    tail.fill(0);
  }
  let (headers, packets) = crypto.initial(&first.to, EndpointRole::Server);
  if seal_packet(&packets, &headers, 0, &written, pkt).is_err() {
    return 0;
  }
  total
}

#[derive(Copy, Clone)]
struct Entry {
  path: Path,
  at: Time,
  date: u64,
  octets: usize,
  handle_place: u32,
  handle_gen: u32,
  prev: u32,
  next: u32,
  first_id: ConnectionId,
  client_id: ConnectionId,
  retry_id: ConnectionId,
  datagrams: u8,
  flags: u8,
}

const _: () = assert!(size_of::<Entry>() <= 192);

impl Default for Entry {
  fn default() -> Self {
    let zero = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
    Self {
      path: Path::new(zero, zero),
      at: Time::from_nanos(0),
      date: 0,
      octets: 0,
      handle_place: 0,
      handle_gen: 0,
      prev: NONE_SLOT,
      next: NONE_SLOT,
      first_id: ConnectionId::EMPTY,
      client_id: ConnectionId::EMPTY,
      retry_id: ConnectionId::EMPTY,
      datagrams: 0,
      flags: 0,
    }
  }
}

impl Entry {
  #[inline]
  const fn is_occupied(&self) -> bool {
    (self.flags & FLAG_OCCUPIED) != 0
  }

  #[inline]
  const fn is_validated(&self) -> bool {
    (self.flags & FLAG_VALIDATED) != 0
  }

  #[inline]
  const fn may_retry(&self) -> bool {
    (self.flags & FLAG_MAY_RETRY) != 0
  }

  #[inline]
  const fn has_retry(&self) -> bool {
    (self.flags & FLAG_HAS_RETRY) != 0
  }

  #[inline]
  const fn handle(&self) -> Handle {
    Handle::new(self.handle_place, self.handle_gen)
  }
}

/// Fixed-capacity server queue of pending incoming connection attempts.
///
/// Reserves all memory up front in [`Attempts::new_in`] (at most 192 octets per
/// attempt) and maintains an O(1) arrival-order expiry list and free list.
pub(crate) struct Attempts<A: Allocator = Global> {
  entries: Block<Entry, A>,
  limits: AttemptLimits,
  total_octets: usize,
  live: u32,
  free_head: u32,
  head: u32,
  tail: u32,
  #[cfg(feature = "simulation")]
  marks_bits: u8,
}

impl<A: Allocator> Attempts<A> {
  /// Allocates all attempt slots up front in `alloc` and never allocates again.
  pub(crate) fn new_in(limits: AttemptLimits, alloc: A) -> Result<Self, NoMemory> {
    if limits.attempts == NONE_SLOT {
      return Err(NoMemory);
    }
    let cap = usize::try_from(limits.attempts).map_err(|_| NoMemory)?;
    let mut entries: Block<Entry, A> = Block::new_in(cap, alloc);
    entries.take_all()?;

    let slice = entries.as_mut();
    let mut i = 0usize;
    while i < cap {
      if let Some(e) = slice.get_mut(i) {
        let next = i.saturating_add(1);
        e.next = if next < cap { next as u32 } else { NONE_SLOT };
        e.prev = NONE_SLOT;
      }
      i = i.saturating_add(1);
    }

    Ok(Self {
      entries,
      limits,
      total_octets: 0,
      live: 0,
      free_head: if cap == 0 { NONE_SLOT } else { 0 },
      head: NONE_SLOT,
      tail: NONE_SLOT,
      #[cfg(feature = "simulation")]
      marks_bits: 0,
    })
  }

  /// Adds this queue's upfront allocation budget for `limits` to `so_far`.
  pub(crate) const fn memory(limits: AttemptLimits, so_far: Reserved) -> Reserved {
    so_far.and::<Entry>(limits.attempts as usize)
  }

  #[cfg(feature = "simulation")]
  #[inline]
  fn mark(&mut self, bit: u128) {
    let shifted = bit >> MARK_ATTEMPTS_SHIFT;
    self.marks_bits |= (shifted & 0xff) as u8;
  }

  #[cfg(not(feature = "simulation"))]
  #[inline]
  fn mark(&mut self, _bit: u128) {}

  /// Returns `true` if a new attempt with `octets` initial datagram size fits
  /// within the configured attempt-count, per-attempt datagram, and total
  /// octet bounds.
  #[inline]
  pub(crate) fn has_room(&self, octets: usize) -> bool {
    self.free_head != NONE_SLOT
      && self.limits.datagrams > 0
      && self
        .total_octets
        .checked_add(octets)
        .is_some_and(|sum| sum <= self.limits.octets)
  }

  /// Records a new incoming attempt and returns its slot index, or `None` if
  /// limits are exceeded or `judged` is [`Judged::Invalid`].
  #[allow(clippy::too_many_arguments)]
  pub(crate) fn begin(
    &mut self,
    at: Time,
    date: u64,
    path: Path,
    first: First,
    judged: Judged,
    octets: usize,
    handle: Handle,
  ) -> Option<u32> {
    if !self.has_room(octets) {
      self.mark(MARK_ATTEMPTS_REJECTED_NO_ROOM_BIT);
      return None;
    }

    let (flags, first_id, retry_id) = match judged {
      Judged::Invalid => return None,
      Judged::Validated {
        first_id: Some(orig),
      } => {
        self.mark(MARK_ATTEMPTS_RETRY_VALIDATED_BIT);
        (FLAG_OCCUPIED | FLAG_VALIDATED | FLAG_HAS_RETRY, orig, first.to)
      }
      Judged::Validated { first_id: None } => {
        (FLAG_OCCUPIED | FLAG_VALIDATED, first.to, ConnectionId::EMPTY)
      }
      Judged::None => (
        FLAG_OCCUPIED | FLAG_MAY_RETRY,
        first.to,
        ConnectionId::EMPTY,
      ),
    };

    if self.free_head == NONE_SLOT {
      self.mark(MARK_ATTEMPTS_REJECTED_NO_ROOM_BIT);
      return None;
    }
    let slot = self.free_head;
    let entry = self.entries.as_mut().get_mut(slot as usize)?;
    self.free_head = entry.next;

    let old_tail = self.tail;
    *entry = Entry {
      path,
      at,
      date,
      octets,
      handle_place: handle.place(),
      handle_gen: handle.generation(),
      prev: old_tail,
      next: NONE_SLOT,
      first_id,
      client_id: first.from,
      retry_id,
      datagrams: 1,
      flags,
    };

    if old_tail != NONE_SLOT {
      if let Some(prev_tail) = self.entries.as_mut().get_mut(old_tail as usize) {
        prev_tail.next = slot;
      }
    } else {
      self.head = slot;
    }
    self.tail = slot;
    self.total_octets = self.total_octets.saturating_add(octets);
    self.live = self.live.saturating_add(1);
    Some(slot)
  }

  /// Accounts an additional datagram of `octets` for an existing attempt `slot`.
  ///
  /// Returns `false` (leaving state unchanged) if `slot` is invalid or either
  /// the per-attempt datagram limit or global octet limit would be exceeded.
  pub(crate) fn more(&mut self, slot: u32, octets: usize) -> bool {
    let Some(entry) = self.entries.as_slice().get(slot as usize) else {
      return false;
    };
    if !entry.is_occupied() {
      return false;
    }
    if entry.datagrams >= self.limits.datagrams {
      self.mark(MARK_ATTEMPTS_MORE_REJECTED_BIT);
      return false;
    }
    let Some(new_total) = self.total_octets.checked_add(octets) else {
      self.mark(MARK_ATTEMPTS_MORE_REJECTED_BIT);
      return false;
    };
    if new_total > self.limits.octets {
      self.mark(MARK_ATTEMPTS_MORE_REJECTED_BIT);
      return false;
    }
    if let Some(entry_mut) = self.entries.as_mut().get_mut(slot as usize) {
      entry_mut.datagrams = entry_mut.datagrams.saturating_add(1);
      entry_mut.octets = entry_mut.octets.saturating_add(octets);
      self.total_octets = new_total;
      true
    } else {
      false
    }
  }

  /// Returns an engine-visible summary of the attempt at `slot`, if live.
  pub(crate) fn view(&self, slot: u32) -> Option<Attempt> {
    let entry = self.entries.as_slice().get(slot as usize)?;
    if !entry.is_occupied() {
      return None;
    }
    Some(Attempt {
      path: entry.path,
      is_validated: entry.is_validated(),
      may_retry: entry.may_retry(),
      at: entry.at,
      octets: entry.octets,
    })
  }

  /// Consumes `slot` upon engine acceptance, returning its [`Accepted`] record
  /// and releasing its slot and buffered octet count.
  pub(crate) fn take(&mut self, slot: u32) -> Option<Accepted> {
    let entry = self.remove_slot(slot)?;
    let mut accepted = Accepted::new(
      entry.path,
      entry.first_id,
      entry.client_id,
      entry.at,
      entry.date,
    );
    if entry.has_retry() {
      accepted = accepted.with_retry(entry.retry_id);
    } else if entry.is_validated() {
      accepted = accepted.with_validated();
    }
    Some(accepted)
  }

  /// Removes `slot` without accepting it (refuse/retry/ignore), returning its
  /// table [`Handle`] and releasing its slot and buffered octet count.
  pub(crate) fn forget(&mut self, slot: u32) -> Option<Handle> {
    let entry = self.remove_slot(slot)?;
    self.mark(MARK_ATTEMPTS_FORGOTTEN_BIT);
    Some(entry.handle())
  }

  /// Returns the expiry deadline of the oldest pending attempt, if any.
  pub(crate) fn deadline(&self) -> Option<Time> {
    if self.head == NONE_SLOT {
      return None;
    }
    let entry = self.entries.as_slice().get(self.head as usize)?;
    if !entry.is_occupied() {
      return None;
    }
    Some(entry.at.saturating_add(self.limits.age))
  }

  /// Expires at most one attempt whose lifetime has elapsed at `now`, returning
  /// its table [`Handle`] so the caller can close it in `Table`.
  pub(crate) fn expire(&mut self, now: Time) -> Option<Handle> {
    let dl = self.deadline()?;
    if now < dl {
      return None;
    }
    let oldest = self.head;
    let entry = self.remove_slot(oldest)?;
    self.mark(MARK_ATTEMPTS_EXPIRED_BIT);
    Some(entry.handle())
  }

  fn remove_slot(&mut self, slot: u32) -> Option<Entry> {
    let entry = self.entries.as_slice().get(slot as usize).copied()?;
    if !entry.is_occupied() {
      return None;
    }

    if entry.prev != NONE_SLOT {
      if let Some(prev_e) = self.entries.as_mut().get_mut(entry.prev as usize) {
        prev_e.next = entry.next;
      }
    } else {
      self.head = entry.next;
    }

    if entry.next != NONE_SLOT {
      if let Some(next_e) = self.entries.as_mut().get_mut(entry.next as usize) {
        next_e.prev = entry.prev;
      }
    } else {
      self.tail = entry.prev;
    }

    if let Some(dst) = self.entries.as_mut().get_mut(slot as usize) {
      *dst = Entry::default();
      dst.next = self.free_head;
      dst.prev = NONE_SLOT;
    }
    self.free_head = slot;
    self.total_octets = self.total_octets.saturating_sub(entry.octets);
    self.live = self.live.saturating_sub(1);
    Some(entry)
  }
}

#[cfg(feature = "simulation")]
const MARK_ATTEMPTS_REJECTED_NO_ROOM_BIT: u128 = MARK_ATTEMPTS_REJECTED_NO_ROOM;
#[cfg(not(feature = "simulation"))]
const MARK_ATTEMPTS_REJECTED_NO_ROOM_BIT: u128 = 0;

#[cfg(feature = "simulation")]
const MARK_ATTEMPTS_MORE_REJECTED_BIT: u128 = MARK_ATTEMPTS_MORE_REJECTED;
#[cfg(not(feature = "simulation"))]
const MARK_ATTEMPTS_MORE_REJECTED_BIT: u128 = 0;

#[cfg(feature = "simulation")]
const MARK_ATTEMPTS_EXPIRED_BIT: u128 = MARK_ATTEMPTS_EXPIRED;
#[cfg(not(feature = "simulation"))]
const MARK_ATTEMPTS_EXPIRED_BIT: u128 = 0;

#[cfg(feature = "simulation")]
const MARK_ATTEMPTS_RETRY_VALIDATED_BIT: u128 = MARK_ATTEMPTS_RETRY_VALIDATED;
#[cfg(not(feature = "simulation"))]
const MARK_ATTEMPTS_RETRY_VALIDATED_BIT: u128 = 0;

#[cfg(feature = "simulation")]
const MARK_ATTEMPTS_FORGOTTEN_BIT: u128 = MARK_ATTEMPTS_FORGOTTEN;
#[cfg(not(feature = "simulation"))]
const MARK_ATTEMPTS_FORGOTTEN_BIT: u128 = 0;

#[cfg(feature = "simulation")]
impl<A: Allocator> Attempts<A> {
  /// Verifies all internal invariants of `Attempts`: list linkage, free-list
  /// completeness, live count, and exact octet accounting.
  pub(crate) fn check(&self) -> Result<(), Broken> {
    let entries = self.entries.as_slice();
    let cap = self.limits.attempts as usize;
    if entries.len() != cap {
      return Err(Broken::new("attempts: backing block length disagrees with limit"));
    }

    // Walk active doubly-linked list from head to tail.
    let mut active_seen = 0u32;
    let mut octets_sum = 0usize;
    let mut prev = NONE_SLOT;
    let mut cur = self.head;
    while cur != NONE_SLOT {
      if active_seen >= self.live {
        return Err(Broken::new("attempts: active list cycle or excess nodes"));
      }
      let Some(e) = entries.get(cur as usize) else {
        return Err(Broken::new("attempts: active list points out of bounds"));
      };
      if !e.is_occupied() {
        return Err(Broken::new("attempts: active list contains unoccupied entry"));
      }
      if e.prev != prev {
        return Err(Broken::new("attempts: broken prev link in active list"));
      }
      if e.datagrams == 0 || e.datagrams > self.limits.datagrams {
        return Err(Broken::new("attempts: datagram count out of bounds"));
      }
      if e.has_retry() && (!e.is_validated() || e.may_retry()) {
        return Err(Broken::new("attempts: retry attempt must be validated and not retryable"));
      }
      if e.is_validated() && e.may_retry() {
        return Err(Broken::new("attempts: validated attempt cannot allow Retry"));
      }
      octets_sum = octets_sum.saturating_add(e.octets);
      prev = cur;
      cur = e.next;
      active_seen = active_seen.saturating_add(1);
    }
    if active_seen != self.live {
      return Err(Broken::new("attempts: live count disagrees with active list"));
    }
    if prev != self.tail {
      return Err(Broken::new("attempts: tail disagrees with last active node"));
    }
    if octets_sum != self.total_octets {
      return Err(Broken::new("attempts: total_octets disagrees with active sum"));
    }
    if self.total_octets > self.limits.octets {
      return Err(Broken::new("attempts: total_octets exceeds configured limit"));
    }

    // Walk free list to verify exact complement of active entries.
    let expected_free = cap.saturating_sub(self.live as usize);
    let mut free_seen = 0usize;
    let mut cur_free = self.free_head;
    while cur_free != NONE_SLOT {
      if free_seen >= expected_free {
        return Err(Broken::new("attempts: free list cycle or excess nodes"));
      }
      let Some(e) = entries.get(cur_free as usize) else {
        return Err(Broken::new("attempts: free list points out of bounds"));
      };
      if e.is_occupied() {
        return Err(Broken::new("attempts: free list contains occupied entry"));
      }
      free_seen = free_seen.saturating_add(1);
      cur_free = e.next;
    }
    if free_seen != expected_free {
      return Err(Broken::new("attempts: free list missing inactive slots"));
    }

    Ok(())
  }

  /// Hashes all decision-relevant attempt queue state into a canonical 64-bit
  /// digest.
  pub(crate) fn digest(&self) -> u64 {
    let mut h = Hasher::new();
    h.write_u32(self.limits.attempts);
    h.write_u8(self.limits.datagrams);
    h.write_u64(self.limits.octets as u64);
    h.write_duration(self.limits.age);
    h.write_u64(self.total_octets as u64);
    h.write_u32(self.live);
    h.write_u32(self.head);
    h.write_u32(self.tail);
    h.write_u32(self.free_head);
    let entries = self.entries.as_slice();
    let mut cur = self.head;
    let mut guard = 0u32;
    while cur != NONE_SLOT && guard < self.live {
      if let Some(e) = entries.get(cur as usize) {
        h.write_u32(cur);
        h.write_bytes(&crate::connection::canonical_ip(e.path.local().ip()));
        h.write_u16(e.path.local().port());
        h.write_bytes(&crate::connection::canonical_ip(e.path.peer().ip()));
        h.write_u16(e.path.peer().port());
        h.write_time(e.at);
        h.write_u64(e.date);
        h.write_u64(e.octets as u64);
        h.write_u32(e.handle_place);
        h.write_u32(e.handle_gen);
        h.write_u8(e.datagrams);
        h.write_u8(e.flags);
        h.write_u8(e.first_id.len() as u8);
        h.write_bytes(e.first_id.as_bytes());
        h.write_u8(e.client_id.len() as u8);
        h.write_bytes(e.client_id.as_bytes());
        if e.has_retry() {
          h.write_u8(e.retry_id.len() as u8);
          h.write_bytes(e.retry_id.as_bytes());
        }
        cur = e.next;
      } else {
        break;
      }
      guard = guard.saturating_add(1);
    }
    let mut cur_free = self.free_head;
    let mut free_guard = 0usize;
    while cur_free != NONE_SLOT && free_guard < entries.len() {
      h.write_u32(cur_free);
      let Some(e) = entries.get(cur_free as usize) else {
        break;
      };
      cur_free = e.next;
      free_guard = free_guard.saturating_add(1);
    }
    h.write_u32(NONE_SLOT);
    h.finish()
  }

  /// Returns and clears the rare-branch mark bits recorded since the last call.
  pub(crate) fn marks(&mut self) -> u128 {
    let bits = self.marks_bits;
    self.marks_bits = 0;
    u128::from(bits) << MARK_ATTEMPTS_SHIFT
  }
}
