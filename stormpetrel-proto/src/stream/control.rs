//! Deduplicated outbound control-frame ring (`RESET_STREAM`, `STOP_SENDING`,
//! `MAX_STREAM_DATA`, `MAX_DATA`, `MAX_STREAMS`).
//!
//! Each stream and each connection-level control kind appears in the ring at
//! most once via bitmasks, capping ring occupancy at `4 * total_streams + 3`.

use std::alloc::{Allocator, Global};

use crate::{block::Reserved, error::NoMemory, frame::StreamDir, ring::Ring, stream::types::Item};

/// Per-stream control dedup bit for `RESET_STREAM`.
pub(crate) const CTRL_RESET: u8 = 1 << 0;

/// Per-stream control dedup bit for `STOP_SENDING`.
pub(crate) const CTRL_STOP: u8 = 1 << 1;

/// Per-stream control dedup bit for `MAX_STREAM_DATA`.
pub(crate) const CTRL_STREAM_WINDOW: u8 = 1 << 2;

const CONN_WINDOW: u8 = 1 << 0;
const CONN_STREAMS_BIDI: u8 = 1 << 1;
const CONN_STREAMS_UNI: u8 = 1 << 2;

/// Ring capacity formula (`4 * total_streams + 3`).
#[inline]
pub(crate) const fn control_ring_cap(total_streams: usize) -> usize {
  total_streams.saturating_mul(4).saturating_add(3)
}

/// Adds the memory required for [`ControlRing`] to `so_far`.
#[inline]
pub(crate) const fn control_ring_memory(total_streams: usize, so_far: Reserved) -> Reserved {
  so_far.and::<Item>(control_ring_cap(total_streams))
}

/// Bounded deduplicated FIFO ring of outbound control items.
pub(crate) struct ControlRing<A: Allocator = Global> {
  ring: Ring<Item, A>,
  conn_queued: u8,
}

impl<A: Allocator> ControlRing<A> {
  /// Creates an empty control ring bounded by `4 * total_streams + 3`.
  #[inline]
  pub(crate) fn new_in(total_streams: usize, alloc: A) -> Self {
    Self {
      ring: Ring::new_in(control_ring_cap(total_streams), alloc),
      conn_queued: 0,
    }
  }

  /// Pre-allocates the full ring capacity up front.
  pub(crate) fn take_all(&mut self) -> Result<(), NoMemory> {
    self.ring.take_all()
  }

  /// Ensures `more` entries can be pushed without later allocation.
  #[inline]
  pub(crate) fn ensure_places(&mut self, more: usize) -> Result<(), NoMemory> {
    if self.ring.has_places(more) {
      Ok(())
    } else {
      Err(NoMemory)
    }
  }

  /// Ensures total ring capacity for `total_streams` live streams plus 3
  /// connection-level entries (`4 * total_streams + 3`, clamped to `most()`).
  #[inline]
  pub(crate) fn ensure_for_streams(&mut self, total_streams: usize) -> Result<(), NoMemory> {
    let target = control_ring_cap(total_streams).min(self.ring.most());
    let more = target.saturating_sub(self.ring.len());
    if self.ring.has_places(more) {
      Ok(())
    } else {
      Err(NoMemory)
    }
  }

  /// Returns `true` when no control frames wait to be written.
  #[inline]
  pub(crate) const fn is_empty(&self) -> bool {
    self.ring.is_empty()
  }

  /// Number of queued control items.
  #[inline]
  pub(crate) const fn len(&self) -> usize {
    self.ring.len()
  }

  /// Allocated capacity of the underlying control ring.
  #[cfg(test)]
  #[inline]
  pub(crate) fn capacity(&self) -> usize {
    self.ring.capacity()
  }

  /// Peeks at the oldest queued control item.
  #[inline]
  pub(crate) fn front(&self) -> Option<Item> {
    self.ring.get(0).copied()
  }

  /// Pops the oldest queued control item and clears connection-level dedup bits.
  #[inline]
  pub(crate) fn pop(&mut self) -> Option<Item> {
    let it = self.ring.pop_front()?;
    match it {
      Item::Window => self.conn_queued &= !CONN_WINDOW,
      Item::Streams(StreamDir::Bidi) => self.conn_queued &= !CONN_STREAMS_BIDI,
      Item::Streams(StreamDir::Uni) => self.conn_queued &= !CONN_STREAMS_UNI,
      _ => {}
    }
    Some(it)
  }

  /// Enqueues `Item::Window` (`MAX_DATA`) if not already queued (non-allocating).
  #[inline]
  pub(crate) fn push_window(&mut self) -> bool {
    if (self.conn_queued & CONN_WINDOW) != 0 {
      return false;
    }
    if self.ring.push_back(Item::Window) {
      self.conn_queued |= CONN_WINDOW;
      true
    } else {
      false
    }
  }

  /// Enqueues `Item::Streams(dir)` (`MAX_STREAMS`) if not already queued (non-allocating).
  #[inline]
  pub(crate) fn push_streams(&mut self, dir: StreamDir) -> bool {
    let bit = match dir {
      StreamDir::Bidi => CONN_STREAMS_BIDI,
      StreamDir::Uni => CONN_STREAMS_UNI,
    };
    if (self.conn_queued & bit) != 0 {
      return false;
    }
    if self.ring.push_back(Item::Streams(dir)) {
      self.conn_queued |= bit;
      true
    } else {
      false
    }
  }

  /// Enqueues a per-stream control item if its `bit` in `stream_bits` is clear
  /// (non-allocating). Returns `true` iff newly queued.
  #[inline]
  pub(crate) fn push_stream(&mut self, stream_bits: &mut u8, bit: u8, item: Item) -> bool {
    if (*stream_bits & bit) != 0 {
      return false;
    }
    if self.ring.push_back(item) {
      *stream_bits |= bit;
      true
    } else {
      false
    }
  }

  /// Clears all queued control items and connection dedup bits.
  pub(crate) fn clear(&mut self) {
    while self.ring.pop_front().is_some() {}
    self.conn_queued = 0;
  }
}
