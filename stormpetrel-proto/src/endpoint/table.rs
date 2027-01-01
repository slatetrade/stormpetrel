//! Fixed-capacity open-addressed endpoint lookup table for local connection
//! IDs, client initial destination IDs, and peer stateless reset tokens
//! (RFC 9000 §5.1, §5.2, §10.3.1).

use core::net::SocketAddr;
use std::alloc::{Allocator, Global};

use super::{Handle, hash::sip};
use crate::{
  block::{Block, Reserved},
  cid::ConnectionId,
  connection::canonical_ip,
  error::NoMemory,
  keys::ResetToken,
};

#[cfg(feature = "simulation")]
use crate::simulation::{
  Broken, Hasher, MARK_TABLE_BACKWARD_SHIFT_MOVED, MARK_TABLE_FIRST_REPLACED,
  MARK_TABLE_FULL_OPEN_REJECTED, MARK_TABLE_PROBE_COLLISION_STEP,
  MARK_TABLE_STALE_HANDLE_REJECTED,
};

#[cfg(test)]
mod tests;

/// Maximum local connection IDs registered simultaneously per connection.
pub(crate) const IDS_EACH: usize = 3;

/// Maximum active peer stateless reset tokens registered per connection.
pub(crate) const TOKENS_EACH: usize = 3;

/// Slots reserved per connection capacity (14 slots for at most 7 entries keeps
/// the load factor at or below 50%, bounding probe lengths under 64 at 100k
/// connections).
const SLOTS_PER_CONN: usize = 14;

const NONE_FREE: u32 = u32::MAX;

const WHAT_FREE: u8 = 0;
const WHAT_ID: u8 = 1;
const WHAT_FIRST: u8 = 2;
const WHAT_TOKEN: u8 = 3;

const FLAG_LIVE: u8 = 1 << 0;
const FLAG_HAS_FIRST: u8 = 1 << 1;
const FLAG_ID_0: u8 = 1 << 2;
const FLAG_TOKEN_0: u8 = 1 << 5;

#[cfg(feature = "simulation")]
const MARK_TABLE_SHIFT: u32 = 69;

/// Result of attempting to insert a connection ID or initial-packet route into
/// [`Table`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum Added {
  /// The entry was registered for the given handle.
  Yes,
  /// Another live registration already owns the same key.
  Taken,
  /// This connection already holds [`IDS_EACH`] registered local IDs.
  Full,
  /// The handle is out of range, closed, or belongs to an older generation.
  Gone,
}

#[derive(Copy, Clone, Default)]
struct Slot {
  hash: u64,
  place: u32,
  what: u8,
}

const _: () = assert!(size_of::<Slot>() == 16);

#[derive(Copy, Clone, Default)]
struct Place {
  token_hashes: [u64; TOKENS_EACH],
  generation: u32,
  next_free: u32,
  note: u32,
  first_port: u16,
  flags: u8,
  ids: [ConnectionId; IDS_EACH],
  first_id: ConnectionId,
  first_ip: [u8; 16],
}

const _: () = assert!(size_of::<Place>() <= 168);

impl Place {
  #[inline]
  const fn is_live(&self) -> bool {
    (self.flags & FLAG_LIVE) != 0
  }

  #[inline]
  const fn has_first(&self) -> bool {
    (self.flags & FLAG_HAS_FIRST) != 0
  }

  #[inline]
  const fn id_bit(i: usize) -> u8 {
    FLAG_ID_0.wrapping_shl(i as u32)
  }

  #[inline]
  const fn token_bit(i: usize) -> u8 {
    FLAG_TOKEN_0.wrapping_shl(i as u32)
  }

  #[inline]
  const fn has_id_at(&self, i: usize) -> bool {
    (self.flags & Self::id_bit(i)) != 0
  }

  #[inline]
  const fn has_token_at(&self, i: usize) -> bool {
    (self.flags & Self::token_bit(i)) != 0
  }

  fn matches_id(&self, id: &[u8]) -> bool {
    let mut i = 0usize;
    while i < IDS_EACH {
      if self.has_id_at(i)
        && let Some(stored) = self.ids.get(i)
        && stored.as_bytes() == id
      {
        return true;
      }
      i = i.saturating_add(1);
    }
    false
  }

  fn find_id_index(&self, id: &ConnectionId) -> Option<usize> {
    let mut i = 0usize;
    while i < IDS_EACH {
      if self.has_id_at(i)
        && let Some(stored) = self.ids.get(i)
        && stored == id
      {
        return Some(i);
      }
      i = i.saturating_add(1);
    }
    None
  }

  fn free_id_index(&self) -> Option<usize> {
    let mut i = 0usize;
    while i < IDS_EACH {
      if !self.has_id_at(i) {
        return Some(i);
      }
      i = i.saturating_add(1);
    }
    None
  }

  fn matches_first(&self, ip: &[u8; 16], port: u16, id: &[u8]) -> bool {
    self.has_first()
      && self.first_port == port
      && self.first_ip == *ip
      && self.first_id.as_bytes() == id
  }

  fn clear_entries(&mut self) {
    self.token_hashes = [0u64; TOKENS_EACH];
    self.note = 0;
    self.first_port = 0;
    self.flags &= FLAG_LIVE;
    self.ids = [ConnectionId::EMPTY; IDS_EACH];
    self.first_id = ConnectionId::EMPTY;
    self.first_ip = [0u8; 16];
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

#[inline]
fn cyclic_dist(from: usize, to: usize, len: usize) -> usize {
  if to >= from {
    to.saturating_sub(from)
  } else {
    len.saturating_sub(from).saturating_add(to)
  }
}

/// Fixed-capacity open-addressed endpoint routing table.
///
/// Reserves `most * 14` hash slots (16 octets each) plus `most` connection
/// places (at most 168 octets each) up front in [`Table::new_in`] — at most 392
/// octets per connection — and never allocates afterwards.
pub(crate) struct Table<A: Allocator = Global> {
  slots: Block<Slot, A>,
  places: Block<Place, A>,
  key: [u8; 16],
  most: u32,
  live: u32,
  free_head: u32,
  #[cfg(feature = "simulation")]
  marks_bits: u8,
}

impl<A: Allocator + Clone> Table<A> {
  /// Allocates all memory up front for up to `most` simultaneous connections
  /// (at most 392 octets per connection: 224 octets of hash slots and at most
  /// 168 octets of per-connection place state) and never allocates again.
  pub(crate) fn new_in(most: u32, key: [u8; 16], alloc: A) -> Result<Self, NoMemory> {
    if most == NONE_FREE {
      return Err(NoMemory);
    }
    let most_usize = usize::try_from(most).map_err(|_| NoMemory)?;
    let slot_count = most_usize.checked_mul(SLOTS_PER_CONN).ok_or(NoMemory)?;

    let mut slots: Block<Slot, A> = Block::new_in(slot_count, alloc.clone());
    slots.take_all()?;
    let mut places: Block<Place, A> = Block::new_in(most_usize, alloc);
    places.take_all()?;

    let places_slice = places.as_mut();
    let mut i = 0usize;
    while i < most_usize {
      if let Some(p) = places_slice.get_mut(i) {
        let next = i.saturating_add(1);
        p.next_free = if next < most_usize {
          next as u32
        } else {
          NONE_FREE
        };
      }
      i = i.saturating_add(1);
    }

    Ok(Self {
      slots,
      places,
      key,
      most,
      live: 0,
      free_head: if most == 0 { NONE_FREE } else { 0 },
      #[cfg(feature = "simulation")]
      marks_bits: 0,
    })
  }
}

impl<A: Allocator> Table<A> {
  /// Adds this table's upfront allocation budget for `most` connections to
  /// `so_far`.
  pub(crate) const fn memory(most: u32, so_far: Reserved) -> Reserved {
    let most_usize = most as usize;
    let slot_count = most_usize.saturating_mul(SLOTS_PER_CONN);
    so_far.and::<Slot>(slot_count).and::<Place>(most_usize)
  }

  #[cfg(feature = "simulation")]
  #[inline]
  fn mark(&mut self, bit: u128) {
    let shifted = bit >> MARK_TABLE_SHIFT;
    self.marks_bits |= (shifted & 0xff) as u8;
  }

  #[cfg(not(feature = "simulation"))]
  #[inline]
  fn mark(&mut self, _bit: u128) {}

  /// Reserves a free connection place and returns its versioned [`Handle`].
  pub(crate) fn open(&mut self) -> Option<Handle> {
    if self.free_head == NONE_FREE {
      self.mark(MARK_TABLE_FULL_OPEN_REJECTED_BIT);
      return None;
    }
    let idx = self.free_head;
    let place = self.places.as_mut().get_mut(idx as usize)?;
    self.free_head = place.next_free;
    place.next_free = NONE_FREE;
    place.clear_entries();
    place.flags = FLAG_LIVE;
    let generation = place.generation;
    self.live = self.live.saturating_add(1);
    Some(Handle::new(idx, generation))
  }

  /// Removes every entry owned by `handle`, bumps its generation, and returns
  /// the place to the free list.
  pub(crate) fn close(&mut self, handle: Handle) -> bool {
    let Some(idx) = self.live_index(handle) else {
      self.mark(MARK_TABLE_STALE_HANDLE_REJECTED_BIT);
      return false;
    };

    let Some(snapshot) = self.places.as_slice().get(idx).copied() else {
      return false;
    };

    let mut i = 0usize;
    while i < IDS_EACH {
      if snapshot.has_id_at(i)
        && let Some(id) = snapshot.ids.get(i)
      {
        let h = self.hash_id(id.as_bytes());
        self.remove_slot_matching(WHAT_ID, h, idx as u32);
      }
      i = i.saturating_add(1);
    }

    if snapshot.has_first() {
      let h = self.hash_first_parts(&snapshot.first_ip, snapshot.first_port, snapshot.first_id.as_bytes());
      self.remove_slot_matching(WHAT_FIRST, h, idx as u32);
    }

    let mut k = 0usize;
    while k < TOKENS_EACH {
      if snapshot.has_token_at(k)
        && let Some(&th) = snapshot.token_hashes.get(k)
      {
        self.remove_slot_matching(WHAT_TOKEN, th, idx as u32);
      }
      k = k.saturating_add(1);
    }

    if let Some(place) = self.places.as_mut().get_mut(idx) {
      place.clear_entries();
      place.flags = 0;
      place.generation = place.generation.wrapping_add(1);
      place.next_free = self.free_head;
      self.free_head = idx as u32;
      self.live = self.live.saturating_sub(1);
      true
    } else {
      false
    }
  }

  /// Registers a local connection ID for `handle`.
  pub(crate) fn add_id(&mut self, handle: Handle, id: &ConnectionId) -> Added {
    let Some(idx) = self.live_index(handle) else {
      self.mark(MARK_TABLE_STALE_HANDLE_REJECTED_BIT);
      return Added::Gone;
    };

    let hash = self.hash_id(id.as_bytes());
    if self.find_id_place(hash, id.as_bytes()).is_some() {
      return Added::Taken;
    }

    let Some(free_slot) = self.places.as_slice().get(idx).and_then(Place::free_id_index) else {
      return Added::Full;
    };

    if !self.insert_slot(Slot {
      hash,
      place: idx as u32,
      what: WHAT_ID,
    }) {
      return Added::Full;
    }

    if let Some(place) = self.places.as_mut().get_mut(idx)
      && let Some(dst) = place.ids.get_mut(free_slot)
    {
      *dst = *id;
      place.flags |= Place::id_bit(free_slot);
    }
    Added::Yes
  }

  /// Unregisters a local connection ID owned by `handle`.
  pub(crate) fn remove_id(&mut self, handle: Handle, id: &ConnectionId) -> bool {
    let Some(idx) = self.live_index(handle) else {
      self.mark(MARK_TABLE_STALE_HANDLE_REJECTED_BIT);
      return false;
    };

    let Some(id_slot) = self
      .places
      .as_slice()
      .get(idx)
      .and_then(|p| p.find_id_index(id))
    else {
      return false;
    };

    let hash = self.hash_id(id.as_bytes());
    self.remove_slot_matching(WHAT_ID, hash, idx as u32);

    if let Some(place) = self.places.as_mut().get_mut(idx) {
      if let Some(dst) = place.ids.get_mut(id_slot) {
        *dst = ConnectionId::EMPTY;
      }
      place.flags &= !Place::id_bit(id_slot);
      true
    } else {
      false
    }
  }

  /// Associates `(peer, id)` from the client's first Initial packet with
  /// `handle`.
  pub(crate) fn set_first(
    &mut self,
    handle: Handle,
    peer: SocketAddr,
    id: &ConnectionId,
  ) -> Added {
    let Some(idx) = self.live_index(handle) else {
      self.mark(MARK_TABLE_STALE_HANDLE_REJECTED_BIT);
      return Added::Gone;
    };

    let ip = self.addr_ip_key(peer);
    let port = peer.port();
    let hash = self.hash_first_parts(&ip, port, id.as_bytes());

    if let Some(owner) = self.find_first_place(hash, &ip, port, id.as_bytes()) {
      if owner == idx {
        return Added::Yes;
      }
      return Added::Taken;
    }

    let prev = self.places.as_slice().get(idx).and_then(|p| {
      p.has_first()
        .then_some((p.first_ip, p.first_port, p.first_id))
    });

    if let Some((old_ip, old_port, old_id)) = prev {
      let old_hash = self.hash_first_parts(&old_ip, old_port, old_id.as_bytes());
      self.remove_slot_matching(WHAT_FIRST, old_hash, idx as u32);
      self.mark(MARK_TABLE_FIRST_REPLACED_BIT);
    }

    if !self.insert_slot(Slot {
      hash,
      place: idx as u32,
      what: WHAT_FIRST,
    }) {
      return Added::Full;
    }

    if let Some(place) = self.places.as_mut().get_mut(idx) {
      place.first_ip = ip;
      place.first_port = port;
      place.first_id = *id;
      place.flags |= FLAG_HAS_FIRST;
    }
    Added::Yes
  }

  /// Replaces the set of active peer stateless reset tokens registered for
  /// `handle`.
  pub(crate) fn set_tokens(
    &mut self,
    handle: Handle,
    tokens: [Option<ResetToken>; TOKENS_EACH],
  ) {
    let Some(idx) = self.live_index(handle) else {
      self.mark(MARK_TABLE_STALE_HANDLE_REJECTED_BIT);
      return;
    };

    if let Some(prev) = self.places.as_slice().get(idx).copied() {
      let mut k = 0usize;
      while k < TOKENS_EACH {
        if prev.has_token_at(k)
          && let Some(&th) = prev.token_hashes.get(k)
        {
          self.remove_slot_matching(WHAT_TOKEN, th, idx as u32);
        }
        k = k.saturating_add(1);
      }
    }

    let mut new_hashes = [0u64; TOKENS_EACH];
    let mut new_count = 0usize;
    let mut i = 0usize;
    while i < TOKENS_EACH {
      if let Some(Some(tok)) = tokens.get(i) {
        let h = self.hash_token(tok);
        let mut dup = false;
        let mut j = 0usize;
        while j < new_count {
          if new_hashes.get(j).copied() == Some(h) {
            dup = true;
            break;
          }
          j = j.saturating_add(1);
        }
        if !dup && let Some(dst) = new_hashes.get_mut(new_count) {
          *dst = h;
          new_count = new_count.saturating_add(1);
        }
      }
      i = i.saturating_add(1);
    }

    let mut mask = 0u8;
    let mut inserted_hashes = [0u64; TOKENS_EACH];
    let mut k = 0usize;
    while k < new_count {
      if let Some(&h) = new_hashes.get(k)
        && self.insert_slot(Slot {
          hash: h,
          place: idx as u32,
          what: WHAT_TOKEN,
        })
      {
        if let Some(dst) = inserted_hashes.get_mut(k) {
          *dst = h;
        }
        mask |= Place::token_bit(k);
      }
      k = k.saturating_add(1);
    }

    if let Some(place) = self.places.as_mut().get_mut(idx) {
      let token_bits = Place::token_bit(0) | Place::token_bit(1) | Place::token_bit(2);
      place.flags = (place.flags & !token_bits) | mask;
      place.token_hashes = inserted_hashes;
    }
  }

  /// Looks up a connection by one of its registered local connection IDs.
  pub(crate) fn find_id(&self, id: &[u8]) -> Option<Handle> {
    let hash = self.hash_id(id);
    let idx = self.find_id_place(hash, id)?;
    let place = self.places.as_slice().get(idx)?;
    Some(Handle::new(idx as u32, place.generation))
  }

  /// Looks up a connection by its client initial `(peer, id)` pair.
  pub(crate) fn find_first(&self, peer: SocketAddr, id: &[u8]) -> Option<Handle> {
    let ip = self.addr_ip_key(peer);
    let port = peer.port();
    let hash = self.hash_first_parts(&ip, port, id);
    let idx = self.find_first_place(hash, &ip, port, id)?;
    let place = self.places.as_slice().get(idx)?;
    Some(Handle::new(idx as u32, place.generation))
  }

  /// Looks up a connection by the last 16 octets of a candidate stateless reset
  /// datagram.
  pub(crate) fn find_token(&self, last: &ResetToken) -> Option<Handle> {
    let hash = self.hash_token(last);
    let idx = self.find_token_hash_place(hash)?;
    let place = self.places.as_slice().get(idx as usize)?;
    Some(Handle::new(idx, place.generation))
  }

  fn find_token_hash_place(&self, hash: u64) -> Option<u32> {
    let len = self.slots.len();
    if len == 0 {
      return None;
    }
    let slots = self.slots.as_slice();
    let mut cur = home_slot(hash, len);
    for _ in 0..len {
      let slot = slots.get(cur)?;
      if slot.what == WHAT_FREE {
        return None;
      }
      if slot.what == WHAT_TOKEN
        && slot.hash == hash
        && let Some(place) = self.places.as_slice().get(slot.place as usize)
        && place.is_live()
      {
        return Some(slot.place);
      }
      cur = next_slot(cur, len);
    }
    None
  }

  /// Returns the caller-owned `note` for `handle`, or `None` if `handle` is
  /// stale or closed.
  pub(crate) fn note(&self, handle: Handle) -> Option<u32> {
    let idx = self.live_index(handle)?;
    self.places.as_slice().get(idx).map(|p| p.note)
  }

  /// Sets the caller-owned `note` for `handle` if it is still live.
  pub(crate) fn set_note(&mut self, handle: Handle, note: u32) {
    let Some(idx) = self.live_index(handle) else {
      self.mark(MARK_TABLE_STALE_HANDLE_REJECTED_BIT);
      return;
    };
    if let Some(place) = self.places.as_mut().get_mut(idx) {
      place.note = note;
    }
  }

  /// Returns the number of currently open connections in the table.
  #[inline]
  pub(crate) fn live(&self) -> u32 {
    self.live
  }

  // ── Internal helpers ───────────────────────────────────────────────────────

  fn live_index(&self, handle: Handle) -> Option<usize> {
    let idx = handle.place() as usize;
    let place = self.places.as_slice().get(idx)?;
    if place.is_live() && place.generation == handle.generation() {
      Some(idx)
    } else {
      None
    }
  }

  fn addr_ip_key(&self, peer: SocketAddr) -> [u8; 16] {
    canonical_ip(peer.ip())
  }

  #[inline]
  fn hash_id(&self, id: &[u8]) -> u64 {
    sip::<1, 3>(&self.key, &[&[WHAT_ID], id])
  }

  #[inline]
  fn hash_first_parts(&self, ip: &[u8; 16], port: u16, id: &[u8]) -> u64 {
    let port_bytes = port.to_be_bytes();
    sip::<1, 3>(&self.key, &[&[WHAT_FIRST], ip, &port_bytes, id])
  }

  #[inline]
  fn hash_token(&self, token: &ResetToken) -> u64 {
    sip::<1, 3>(&self.key, &[&[WHAT_TOKEN], token.octets()])
  }

  fn find_id_place(&self, hash: u64, id: &[u8]) -> Option<usize> {
    let len = self.slots.len();
    if len == 0 {
      return None;
    }
    let slots = self.slots.as_slice();
    let places = self.places.as_slice();
    let mut cur = home_slot(hash, len);
    for _ in 0..len {
      let slot = slots.get(cur)?;
      if slot.what == WHAT_FREE {
        return None;
      }
      if slot.what == WHAT_ID && slot.hash == hash {
        let idx = slot.place as usize;
        if let Some(place) = places.get(idx)
          && place.is_live()
          && place.matches_id(id)
        {
          return Some(idx);
        }
      }
      cur = next_slot(cur, len);
    }
    None
  }

  fn find_first_place(&self, hash: u64, ip: &[u8; 16], port: u16, id: &[u8]) -> Option<usize> {
    let len = self.slots.len();
    if len == 0 {
      return None;
    }
    let slots = self.slots.as_slice();
    let places = self.places.as_slice();
    let mut cur = home_slot(hash, len);
    for _ in 0..len {
      let slot = slots.get(cur)?;
      if slot.what == WHAT_FREE {
        return None;
      }
      if slot.what == WHAT_FIRST && slot.hash == hash {
        let idx = slot.place as usize;
        if let Some(place) = places.get(idx)
          && place.is_live()
          && place.matches_first(ip, port, id)
        {
          return Some(idx);
        }
      }
      cur = next_slot(cur, len);
    }
    None
  }

  fn insert_slot(&mut self, entry: Slot) -> bool {
    let len = self.slots.len();
    if len == 0 {
      return false;
    }
    let mut cur = home_slot(entry.hash, len);
    let mut collided = false;
    for _ in 0..len {
      if let Some(slot) = self.slots.as_mut().get_mut(cur) {
        if slot.what == WHAT_FREE {
          *slot = entry;
          if collided {
            self.mark(MARK_TABLE_PROBE_COLLISION_STEP_BIT);
          }
          return true;
        }
        collided = true;
      }
      cur = next_slot(cur, len);
    }
    false
  }

  fn remove_slot_matching(&mut self, what: u8, hash: u64, place: u32) {
    let len = self.slots.len();
    if len == 0 {
      return;
    }
    let slots = self.slots.as_slice();
    let mut cur = home_slot(hash, len);
    let mut found = None;
    for _ in 0..len {
      let Some(slot) = slots.get(cur) else {
        break;
      };
      if slot.what == WHAT_FREE {
        break;
      }
      if slot.what == what && slot.hash == hash && slot.place == place {
        found = Some(cur);
        break;
      }
      cur = next_slot(cur, len);
    }
    if let Some(hole) = found {
      self.remove_slot_at(hole);
    }
  }

  fn remove_slot_at(&mut self, mut hole: usize) {
    let len = self.slots.len();
    if len == 0 {
      return;
    }

    let mut moved = false;
    let mut cur = next_slot(hole, len);
    for _ in 0..len {
      let Some(entry) = self.slots.as_slice().get(cur).copied() else {
        break;
      };
      if entry.what == WHAT_FREE {
        break;
      }
      let home = home_slot(entry.hash, len);
      if cyclic_dist(home, hole, len) < cyclic_dist(home, cur, len) {
        if let Some(dst) = self.slots.as_mut().get_mut(hole) {
          *dst = entry;
        }
        hole = cur;
        moved = true;
      }
      cur = next_slot(cur, len);
    }
    if let Some(dst) = self.slots.as_mut().get_mut(hole) {
      *dst = Slot::default();
    }
    if moved {
      self.mark(MARK_TABLE_BACKWARD_SHIFT_MOVED_BIT);
    }
  }
}

#[cfg(feature = "simulation")]
const MARK_TABLE_FULL_OPEN_REJECTED_BIT: u128 = MARK_TABLE_FULL_OPEN_REJECTED;
#[cfg(not(feature = "simulation"))]
const MARK_TABLE_FULL_OPEN_REJECTED_BIT: u128 = 0;

#[cfg(feature = "simulation")]
const MARK_TABLE_STALE_HANDLE_REJECTED_BIT: u128 = MARK_TABLE_STALE_HANDLE_REJECTED;
#[cfg(not(feature = "simulation"))]
const MARK_TABLE_STALE_HANDLE_REJECTED_BIT: u128 = 0;

#[cfg(feature = "simulation")]
const MARK_TABLE_BACKWARD_SHIFT_MOVED_BIT: u128 = MARK_TABLE_BACKWARD_SHIFT_MOVED;
#[cfg(not(feature = "simulation"))]
const MARK_TABLE_BACKWARD_SHIFT_MOVED_BIT: u128 = 0;

#[cfg(feature = "simulation")]
const MARK_TABLE_FIRST_REPLACED_BIT: u128 = MARK_TABLE_FIRST_REPLACED;
#[cfg(not(feature = "simulation"))]
const MARK_TABLE_FIRST_REPLACED_BIT: u128 = 0;

#[cfg(feature = "simulation")]
const MARK_TABLE_PROBE_COLLISION_STEP_BIT: u128 = MARK_TABLE_PROBE_COLLISION_STEP;
#[cfg(not(feature = "simulation"))]
const MARK_TABLE_PROBE_COLLISION_STEP_BIT: u128 = 0;

#[cfg(feature = "simulation")]
impl<A: Allocator> Table<A> {
  /// Verifies all internal invariants of `Table`: slot reachability from home
  /// hash without free gaps, exact bijection between occupied slots and live
  /// place entries, and acyclic free-list accounting.
  pub(crate) fn check(&self) -> Result<(), Broken> {
    let most = self.most as usize;
    let places = self.places.as_slice();
    let slots = self.slots.as_slice();
    if places.len() != most {
      return Err(Broken::new("table: places length disagrees with most"));
    }
    if slots.len() != most.saturating_mul(SLOTS_PER_CONN) {
      return Err(Broken::new("table: slots length disagrees with most * 14"));
    }

    let mut live_count = 0u32;
    let mut expected_slots = 0usize;
    let mut p_idx = 0usize;
    while p_idx < most {
      let Some(place) = places.get(p_idx) else {
        return Err(Broken::new("table: place index out of bounds"));
      };
      if place.is_live() {
        live_count = live_count.saturating_add(1);
        if place.next_free != NONE_FREE {
          return Err(Broken::new("table: live place still linked in free list"));
        }
        let mut i = 0usize;
        while i < IDS_EACH {
          if place.has_id_at(i) {
            let Some(id) = place.ids.get(i) else {
              return Err(Broken::new("table: id index out of bounds"));
            };
            let h = self.hash_id(id.as_bytes());
            if !self.slot_reachable(WHAT_ID, h, p_idx as u32) {
              return Err(Broken::new("table: live ID not reachable from its hash"));
            }
            expected_slots = expected_slots.saturating_add(1);
          }
          i = i.saturating_add(1);
        }
        if place.has_first() {
          let h = self.hash_first_parts(&place.first_ip, place.first_port, place.first_id.as_bytes());
          if !self.slot_reachable(WHAT_FIRST, h, p_idx as u32) {
            return Err(Broken::new("table: live first entry not reachable from its hash"));
          }
          expected_slots = expected_slots.saturating_add(1);
        }
        let mut k = 0usize;
        while k < TOKENS_EACH {
          if place.has_token_at(k) {
            let Some(&th) = place.token_hashes.get(k) else {
              return Err(Broken::new("table: token index out of bounds"));
            };
            if !self.slot_reachable(WHAT_TOKEN, th, p_idx as u32) {
              return Err(Broken::new("table: live token not reachable from its hash"));
            }
            expected_slots = expected_slots.saturating_add(1);
          }
          k = k.saturating_add(1);
        }
      } else if place.flags != 0 {
        return Err(Broken::new("table: closed place retains entry flags"));
      }
      p_idx = p_idx.saturating_add(1);
    }

    if live_count != self.live {
      return Err(Broken::new("table: live counter disagrees with live places"));
    }

    // Walk free list up to (most - live) + 1 steps to verify exact count and acyclicity.
    let expected_free = most.saturating_sub(live_count as usize);
    let mut free_seen = 0usize;
    let mut cur_free = self.free_head;
    while cur_free != NONE_FREE {
      if free_seen >= expected_free {
        return Err(Broken::new("table: free list cycle or excess nodes"));
      }
      let Some(place) = places.get(cur_free as usize) else {
        return Err(Broken::new("table: free list points out of bounds"));
      };
      if place.is_live() {
        return Err(Broken::new("table: free list contains a live place"));
      }
      free_seen = free_seen.saturating_add(1);
      cur_free = place.next_free;
    }
    if free_seen != expected_free {
      return Err(Broken::new("table: free list missing closed places"));
    }

    // Every occupied slot must be reachable from its home slot with no free gap
    // and correspond to a live place that owns that entry.
    let slot_len = slots.len();
    let mut occupied_slots = 0usize;
    let mut s_idx = 0usize;
    while s_idx < slot_len {
      let Some(slot) = slots.get(s_idx) else {
        return Err(Broken::new("table: slot index out of bounds"));
      };
      if slot.what != WHAT_FREE {
        occupied_slots = occupied_slots.saturating_add(1);
        let Some(place) = places.get(slot.place as usize) else {
          return Err(Broken::new("table: slot points out of bounds"));
        };
        if !place.is_live() {
          return Err(Broken::new("table: slot points to a closed place"));
        }
        // Verify no WHAT_FREE gap between home_slot(slot.hash) and s_idx.
        let mut probe = home_slot(slot.hash, slot_len);
        let mut reached = false;
        for _ in 0..slot_len {
          if probe == s_idx {
            reached = true;
            break;
          }
          if slots.get(probe).is_none_or(|s| s.what == WHAT_FREE) {
            break;
          }
          probe = next_slot(probe, slot_len);
        }
        if !reached {
          return Err(Broken::new("table: occupied slot unreachable from home hash"));
        }
        let owned = match slot.what {
          WHAT_ID => {
            let mut ok = false;
            let mut i = 0usize;
            while i < IDS_EACH {
              if place.has_id_at(i)
                && let Some(id) = place.ids.get(i)
                && self.hash_id(id.as_bytes()) == slot.hash
              {
                ok = true;
                break;
              }
              i = i.saturating_add(1);
            }
            ok
          }
          WHAT_FIRST => {
            place.has_first()
              && self.hash_first_parts(
                &place.first_ip,
                place.first_port,
                place.first_id.as_bytes(),
              ) == slot.hash
          }
          WHAT_TOKEN => {
            let mut ok = false;
            let mut k = 0usize;
            while k < TOKENS_EACH {
              if place.has_token_at(k) && place.token_hashes.get(k).copied() == Some(slot.hash) {
                ok = true;
                break;
              }
              k = k.saturating_add(1);
            }
            ok
          }
          _ => false,
        };
        if !owned {
          return Err(Broken::new("table: occupied slot not owned by its place"));
        }
      }
      s_idx = s_idx.saturating_add(1);
    }

    if occupied_slots != expected_slots {
      return Err(Broken::new("table: occupied slot count disagrees with place entries"));
    }

    Ok(())
  }

  fn slot_reachable(&self, what: u8, hash: u64, place: u32) -> bool {
    let len = self.slots.len();
    if len == 0 {
      return false;
    }
    let slots = self.slots.as_slice();
    let mut cur = home_slot(hash, len);
    for _ in 0..len {
      let Some(slot) = slots.get(cur) else {
        return false;
      };
      if slot.what == WHAT_FREE {
        return false;
      }
      if slot.what == what && slot.hash == hash && slot.place == place {
        return true;
      }
      cur = next_slot(cur, len);
    }
    false
  }

  /// Hashes all decision-relevant table state into a canonical 64-bit digest.
  pub(crate) fn digest(&self) -> u64 {
    let mut h = Hasher::new();
    h.write_u32(self.most);
    h.write_u32(self.live);
    h.write_u32(self.free_head);
    h.write_bytes(&self.key);
    for (idx, place) in self.places.as_slice().iter().enumerate() {
      h.write_u32(place.generation);
      h.write_u8(place.flags);
      if place.is_live() {
        h.write_u32(place.note);
        let mut i = 0usize;
        while i < IDS_EACH {
          if place.has_id_at(i)
            && let Some(id) = place.ids.get(i)
          {
            h.write_u8(1);
            h.write_u8(id.len() as u8);
            h.write_bytes(id.as_bytes());
          } else {
            h.write_u8(0);
          }
          i = i.saturating_add(1);
        }
        if place.has_first() {
          h.write_u8(1);
          h.write_bytes(&place.first_ip);
          h.write_u16(place.first_port);
          h.write_u8(place.first_id.len() as u8);
          h.write_bytes(place.first_id.as_bytes());
        } else {
          h.write_u8(0);
        }
        let mut k = 0usize;
        while k < TOKENS_EACH {
          if place.has_token_at(k)
            && let Some(&th) = place.token_hashes.get(k)
          {
            h.write_u8(1);
            h.write_u64(th);
            h.write_u8(u8::from(self.find_token_hash_place(th) == Some(idx as u32)));
          } else {
            h.write_u8(0);
          }
          k = k.saturating_add(1);
        }
      } else {
        h.write_u32(place.next_free);
      }
    }
    h.finish()
  }

  /// Returns and clears the rare-branch mark bits recorded since the last call.
  pub(crate) fn marks(&mut self) -> u128 {
    let bits = self.marks_bits;
    self.marks_bits = 0;
    u128::from(bits) << MARK_TABLE_SHIFT
  }
}
