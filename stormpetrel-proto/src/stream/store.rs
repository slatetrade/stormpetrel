//! Storage for active QUIC streams of one kind, keyed by 62-bit [`StreamId`].
//!
//! Stream identifiers of one kind strictly increase, so the active index list
//! is sorted by construction and binary search locates any stream in O(log n)
//! while direct slot lookups via a stream's `place` run in O(1).

use std::alloc::{Allocator, Global};

use crate::{
  block::{Block, Reserved},
  error::NoMemory,
  stream::types::{MAX_SLOT, NONE, StreamId},
};

/// Room for one stream.
#[derive(Debug, Copy, Clone)]
pub(crate) enum Slot<S> {
  /// Empty, pointing to the next free slot or [`NONE`].
  Free(u32),
  /// Occupied by the stream with this identifier.
  Used(StreamId, S),
}

impl<S> Default for Slot<S> {
  #[inline]
  fn default() -> Self {
    Self::Free(NONE)
  }
}

/// Sorted list entry mapping a [`StreamId`] to its slot index.
#[derive(Debug, Copy, Clone)]
pub(crate) struct Entry {
  id: StreamId,
  slot: u32,
}

impl Default for Entry {
  #[inline]
  fn default() -> Self {
    Self {
      id: StreamId::MAX,
      slot: NONE,
    }
  }
}

/// Cursor tracking occupancy of slots and the sorted list.
#[derive(Debug, Copy, Clone)]
struct Cursor {
  live: usize,
  front: usize,
  back: usize,
  free: u32,
  fresh: usize,
}

impl Cursor {
  #[inline]
  const fn new() -> Self {
    Self {
      live: 0,
      front: 0,
      back: 0,
      free: NONE,
      fresh: 0,
    }
  }
}

/// Initial growth increment when growing lazily.
const FIRST: usize = 8;

/// Length of the sorted entry list for `most` live streams: twice `most` so a
/// full list always has at least half tombstones to squeeze out.
#[inline]
const fn most_listed(most: usize) -> usize {
  most.saturating_mul(2)
}

/// Adds the memory required for a [`StreamStore`] of at most `most` streams.
#[inline]
pub(crate) const fn memory<S>(most: usize, so_far: Reserved) -> Reserved {
  so_far.and::<Slot<S>>(most).and::<Entry>(most_listed(most))
}

/// Locates `id` in the active window `[cursor.front..cursor.back)` of `list`.
#[inline]
fn find(list: &[Entry], cursor: &Cursor, id: StreamId) -> Option<usize> {
  let used = list.get(cursor.front..cursor.back)?;
  let at = used
    .binary_search_by(|entry| entry.id.get().cmp(&id.get()))
    .ok()?;
  if used.get(at)?.slot == NONE {
    return None;
  }
  Some(cursor.front.saturating_add(at))
}

/// Store for streams of one kind (local/peer, bidi/uni).
pub(crate) struct StreamStore<S, A: Allocator = Global> {
  slots: Block<Slot<S>, A>,
  list: Block<Entry, A>,
  cursor: Cursor,
}

impl<S, A: Allocator + Clone> StreamStore<S, A> {
  /// Creates an empty store holding at most `most` concurrent streams.
  #[inline]
  pub(crate) fn new_in(most: usize, alloc: A) -> Self {
    let capped = most.min(MAX_SLOT as usize);
    Self {
      slots: Block::new_in(capped, alloc.clone()),
      list: Block::new_in(most_listed(capped), alloc),
      cursor: Cursor::new(),
    }
  }
}

impl<S: Copy, A: Allocator> StreamStore<S, A> {
  /// Pre-allocates all slot and list memory up to the store's configured cap.
  pub(crate) fn take_all(&mut self) -> Result<(), NoMemory> {
    self.slots.take_all()?;
    self.list.take_all()
  }

  /// Maximum concurrent streams this store can hold.
  #[inline]
  pub(crate) const fn cap(&self) -> usize {
    self.slots.most()
  }

  /// Number of currently live streams.
  #[inline]
  pub(crate) const fn live(&self) -> usize {
    self.cursor.live
  }

  /// Returns `true` when no streams are stored.
  #[inline]
  pub(crate) const fn is_empty(&self) -> bool {
    self.cursor.live == 0
  }

  /// Ensures `more` additional streams can be inserted without failing.
  pub(crate) fn ensure_places(&mut self, more: usize) -> Result<(), NoMemory> {
    if more == 0 {
      return Ok(());
    }
    let need_live = self.cursor.live.saturating_add(more);
    if need_live > self.slots.most() {
      return Err(NoMemory);
    }
    // Count how many free slots already lie inside the allocated prefix.
    let reused_free = self.cursor.fresh.saturating_sub(self.cursor.live);
    let need_fresh = self
      .cursor
      .fresh
      .saturating_add(more.saturating_sub(reused_free));
    if need_fresh > self.slots.len() {
      let ample = self.slots.len().saturating_mul(2).max(FIRST);
      self.slots.grow(need_fresh, ample)?;
    }
    let need_back = self.cursor.back.saturating_add(more);
    if need_back > self.list.len() {
      let len = self.list.len();
      let is_half_empty = self.cursor.live.saturating_mul(2) <= len;
      if is_half_empty && need_live <= len {
        self.squeeze();
      } else {
        let ample = len.saturating_mul(2).max(FIRST);
        if self.list.grow(need_back, ample).is_err() {
          self.squeeze();
          let need_after = self.cursor.back.saturating_add(more);
          if need_after > self.list.len() {
            self.list.grow(need_after, ample)?;
          }
        }
      }
    }
    Ok(())
  }

  /// Ensures at least one stream can be inserted; returns `false` on cap or OOM.
  #[inline]
  pub(crate) fn has_place(&mut self) -> bool {
    (self.cursor.free != NONE || self.cursor.fresh < self.slots.len() || self.grow_slots())
      && (self.cursor.back < self.list.len() || self.make_list_place())
  }

  #[cold]
  fn grow_slots(&mut self) -> bool {
    let ample = self.slots.len().saturating_mul(2).max(FIRST);
    self
      .slots
      .grow(self.cursor.fresh.saturating_add(1), ample)
      .is_ok()
  }

  #[cold]
  fn make_list_place(&mut self) -> bool {
    let len = self.list.len();
    let is_half_empty = self.cursor.live.saturating_mul(2) <= len;
    if !(is_half_empty && self.cursor.live < len) {
      let ample = len.saturating_mul(2).max(FIRST);
      if self.list.grow(len.saturating_add(1), ample).is_ok() {
        return true;
      }
    }
    self.squeeze();
    self.cursor.back < self.list.len()
  }

  /// Inserts `stream` behind all previously inserted identifiers, returning its
  /// assigned slot index on success.
  #[inline]
  pub(crate) fn insert(&mut self, id: StreamId, stream: S) -> Option<u32> {
    let last = self
      .cursor
      .back
      .checked_sub(1)
      .and_then(|idx| self.list.as_slice().get(idx));
    if last.is_some_and(|entry| entry.id.get() >= id.get()) {
      return None;
    }
    let is_reused = self.cursor.free != NONE;
    let slot = if is_reused {
      usize::try_from(self.cursor.free).ok()?
    } else {
      self.cursor.fresh
    };
    let number = u32::try_from(slot).ok()?;
    if number >= MAX_SLOT {
      return None;
    }
    if self.cursor.back >= self.list.len() {
      return None;
    }
    let room = self.slots.as_mut().get_mut(slot)?;
    if is_reused {
      self.cursor.free = match room {
        Slot::Free(next) => *next,
        Slot::Used(..) => NONE,
      };
    } else {
      self.cursor.fresh = slot.saturating_add(1);
    }
    *room = Slot::Used(id, stream);
    if let Some(entry) = self.list.as_mut().get_mut(self.cursor.back) {
      *entry = Entry { id, slot: number };
    }
    self.cursor.back = self.cursor.back.saturating_add(1);
    self.cursor.live = self.cursor.live.saturating_add(1);
    Some(number)
  }

  /// Locates `id` by binary search and returns its slot index.
  #[inline]
  pub(crate) fn find_slot(&self, id: StreamId) -> Option<u32> {
    let at = find(self.list.as_slice(), &self.cursor, id)?;
    let slot = self.list.as_slice().get(at)?.slot;
    if slot == NONE { None } else { Some(slot) }
  }

  /// Direct O(1) shared lookup by `slot`.
  #[inline]
  pub(crate) fn get_slot(&self, slot: u32) -> Option<(StreamId, &S)> {
    match self.slots.as_slice().get(usize::try_from(slot).ok()?)? {
      Slot::Used(id, stream) => Some((*id, stream)),
      Slot::Free(_) => None,
    }
  }

  /// Direct O(1) mutable lookup by `slot`.
  #[inline]
  pub(crate) fn get_slot_mut(&mut self, slot: u32) -> Option<(StreamId, &mut S)> {
    match self.slots.as_mut().get_mut(usize::try_from(slot).ok()?)? {
      Slot::Used(id, stream) => Some((*id, stream)),
      Slot::Free(_) => None,
    }
  }

  /// Removes the stream with `id`, freeing its slot.
  #[inline]
  pub(crate) fn remove(&mut self, id: StreamId) -> Option<S> {
    let at = find(self.list.as_slice(), &self.cursor, id)?;
    self.remove_at(at)
  }

  fn remove_at(&mut self, at: usize) -> Option<S> {
    let number = self.list.as_slice().get(at)?.slot;
    let slot_idx = usize::try_from(number).ok()?;
    let room = self.slots.as_mut().get_mut(slot_idx)?;
    let Slot::Used(_, stream) = *room else {
      return None;
    };
    *room = Slot::Free(self.cursor.free);
    self.cursor.free = number;
    if let Some(entry) = self.list.as_mut().get_mut(at) {
      entry.slot = NONE;
    }
    self.cursor.live = self.cursor.live.saturating_sub(1);
    if self.cursor.live == 0 {
      self.cursor.front = 0;
      self.cursor.back = 0;
    } else {
      while self.cursor.front < self.cursor.back
        && self
          .list
          .as_slice()
          .get(self.cursor.front)
          .is_some_and(|entry| entry.slot == NONE)
      {
        self.cursor.front = self.cursor.front.saturating_add(1);
      }
    }
    Some(stream)
  }

  fn squeeze(&mut self) {
    let mut kept = 0usize;
    for at in self.cursor.front..self.cursor.back {
      let Some(&entry) = self.list.as_slice().get(at) else {
        break;
      };
      if entry.slot != NONE
        && let Some(dst) = self.list.as_mut().get_mut(kept)
      {
        *dst = entry;
        kept = kept.saturating_add(1);
      }
    }
    self.cursor.front = 0;
    self.cursor.back = kept;
  }

  /// Visits every live `(slot, StreamId, &S)` in ascending `StreamId` order.
  #[cfg(any(feature = "simulation", feature = "__alloc_gate"))]
  pub(crate) fn for_each(&self, mut f: impl FnMut(u32, StreamId, &S)) {
    let list = self.list.as_slice();
    for at in self.cursor.front..self.cursor.back {
      let Some(&entry) = list.get(at) else {
        break;
      };
      if entry.slot != NONE
        && let Some((id, stream)) = self.get_slot(entry.slot)
      {
        f(entry.slot, id, stream);
      }
    }
  }

  /// Visits every live `(slot, StreamId, &mut S)` in slot order.
  pub(crate) fn for_each_mut(&mut self, mut f: impl FnMut(u32, StreamId, &mut S)) {
    let limit = self.cursor.fresh.min(self.slots.len());
    if let Some(prefix) = self.slots.as_mut().get_mut(..limit) {
      for (idx, slot) in prefix.iter_mut().enumerate() {
        if let Slot::Used(id, stream) = slot
          && let Ok(slot_u32) = u32::try_from(idx)
        {
          f(slot_u32, *id, stream);
        }
      }
    }
  }

  /// Empties the store in O(fresh) without releasing reserved backing blocks.
  pub(crate) fn clear(&mut self) {
    let limit = self.cursor.fresh.min(self.slots.len());
    if let Some(prefix) = self.slots.as_mut().get_mut(..limit) {
      for slot in prefix {
        *slot = Slot::Free(NONE);
      }
    }
    self.cursor = Cursor::new();
  }

  /// Releases backing slot and list blocks when the store holds no live
  /// streams, resetting free-list and fresh cursors. Pre-reserved storage stays
  /// allocated. Returns `true` if backing memory was freed.
  pub(crate) fn rest(&mut self) -> bool {
    if !self.is_empty() {
      return false;
    }
    let before = self.slots.len().saturating_add(self.list.len());
    self.slots.release();
    self.list.release();
    self.cursor = Cursor::new();
    self.slots.len().saturating_add(self.list.len()) < before
  }

  #[cfg(test)]
  pub(crate) fn list_len(&self) -> usize {
    self.list.len()
  }

  #[cfg(test)]
  pub(crate) const fn list_back(&self) -> usize {
    self.cursor.back
  }
}
