//! What must come again when lost has its place before it is made: a stream's
//! four frames hold slots in the ring while it lives, and the connection's six
//! live in a bitmask that needs no allocation.

use std::alloc::{Allocator, Global};

use crate::{block::Reserved, error::NoMemory, frame::StreamDir, ring::Ring, stream::types::Item};

/// Per-stream control dedup bit for `RESET_STREAM`.
pub(crate) const CTRL_RESET: u8 = 1 << 0;

/// Per-stream control dedup bit for `STOP_SENDING`.
pub(crate) const CTRL_STOP: u8 = 1 << 1;

/// Per-stream control dedup bit for `MAX_STREAM_DATA`.
pub(crate) const CTRL_STREAM_WINDOW: u8 = 1 << 2;

/// Per-stream control dedup bit for `STREAM_DATA_BLOCKED`.
pub(crate) const CTRL_STREAM_DATA_BLOCKED: u8 = 1 << 3;

const CONN_WINDOW: u8 = 1 << 0;
const CONN_STREAMS_BIDI: u8 = 1 << 1;
const CONN_STREAMS_UNI: u8 = 1 << 2;
const CONN_DATA_BLOCKED: u8 = 1 << 3;
const CONN_STREAMS_BLOCKED_BIDI: u8 = 1 << 4;
const CONN_STREAMS_BLOCKED_UNI: u8 = 1 << 5;

/// Ring capacity formula (`4 * total_streams`).
#[inline]
pub(crate) const fn control_ring_cap(total_streams: usize) -> usize {
  total_streams.saturating_mul(4)
}

/// Adds the memory required for [`ControlRing`] to `so_far`.
#[inline]
pub(crate) const fn control_ring_memory(total_streams: usize, so_far: Reserved) -> Reserved {
  so_far.and::<Item>(control_ring_cap(total_streams))
}

#[inline]
const fn conn_front(bits: u8) -> Option<(u8, Item)> {
  if bits == 0 {
    return None;
  }
  match bits.trailing_zeros() {
    0 => Some((CONN_WINDOW, Item::Window)),
    1 => Some((CONN_STREAMS_BIDI, Item::Streams(StreamDir::Bidi))),
    2 => Some((CONN_STREAMS_UNI, Item::Streams(StreamDir::Uni))),
    3 => Some((CONN_DATA_BLOCKED, Item::DataBlocked)),
    4 => Some((
      CONN_STREAMS_BLOCKED_BIDI,
      Item::StreamsBlocked(StreamDir::Bidi),
    )),
    5 => Some((
      CONN_STREAMS_BLOCKED_UNI,
      Item::StreamsBlocked(StreamDir::Uni),
    )),
    _ => None,
  }
}

/// Bounded deduplicated control queue: connection-level items live in a
/// bitmask and per-stream items live in a FIFO ring bounded by `4 * total_streams`.
pub(crate) struct ControlRing<A: Allocator = Global> {
  ring: Ring<Item, A>,
  conn_queued: u8,
}

impl<A: Allocator> ControlRing<A> {
  /// Creates an empty control queue bounded by `4 * total_streams`.
  #[inline]
  pub(crate) fn new_in(total_streams: usize, alloc: A) -> Self {
    Self {
      ring: Ring::new_in(control_ring_cap(total_streams), alloc),
      conn_queued: 0,
    }
  }

  /// Pre-allocates the full stream ring capacity up front.
  pub(crate) fn take_all(&mut self) -> Result<(), NoMemory> {
    self.ring.take_all()
  }

  /// Ensures total ring capacity for `total_streams` live streams
  /// (`4 * total_streams`, clamped to `most()`).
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
    self.conn_queued == 0 && self.ring.is_empty()
  }

  /// Number of queued control items (connection bits plus stream ring).
  #[inline]
  pub(crate) const fn len(&self) -> usize {
    (self.conn_queued.count_ones() as usize).saturating_add(self.ring.len())
  }

  /// Allocated capacity of the underlying stream control ring.
  #[cfg(test)]
  #[inline]
  pub(crate) fn capacity(&self) -> usize {
    self.ring.capacity()
  }

  /// Peeks at the next queued control item: connection frames first in bit
  /// order, then the oldest per-stream item in the ring.
  #[inline]
  pub(crate) fn front(&self) -> Option<Item> {
    if let Some((_, it)) = conn_front(self.conn_queued) {
      return Some(it);
    }
    self.ring.get(0).copied()
  }

  /// Pops the item that [`front`](Self::front) would show.
  #[inline]
  pub(crate) fn pop(&mut self) -> Option<Item> {
    if let Some((bit, it)) = conn_front(self.conn_queued) {
      self.conn_queued &= !bit;
      return Some(it);
    }
    self.ring.pop_front()
  }

  /// Marks `Item::Window` (`MAX_DATA`) due; returns `true` iff it was clear.
  #[inline]
  pub(crate) fn push_window(&mut self) -> bool {
    let was_clear = (self.conn_queued & CONN_WINDOW) == 0;
    self.conn_queued |= CONN_WINDOW;
    was_clear
  }

  /// Marks `Item::Streams(dir)` (`MAX_STREAMS`) due; returns `true` iff it was clear.
  #[inline]
  pub(crate) fn push_streams(&mut self, dir: StreamDir) -> bool {
    let bit = match dir {
      StreamDir::Bidi => CONN_STREAMS_BIDI,
      StreamDir::Uni => CONN_STREAMS_UNI,
    };
    let was_clear = (self.conn_queued & bit) == 0;
    self.conn_queued |= bit;
    was_clear
  }

  /// Marks `Item::DataBlocked` (`DATA_BLOCKED`) due; returns `true` iff it was clear.
  #[inline]
  pub(crate) fn push_data_blocked(&mut self) -> bool {
    let was_clear = (self.conn_queued & CONN_DATA_BLOCKED) == 0;
    self.conn_queued |= CONN_DATA_BLOCKED;
    was_clear
  }

  /// Marks `Item::StreamsBlocked(dir)` (`STREAMS_BLOCKED`) due; returns `true`
  /// iff it was clear.
  #[inline]
  pub(crate) fn push_streams_blocked(&mut self, dir: StreamDir) -> bool {
    let bit = match dir {
      StreamDir::Bidi => CONN_STREAMS_BLOCKED_BIDI,
      StreamDir::Uni => CONN_STREAMS_BLOCKED_UNI,
    };
    let was_clear = (self.conn_queued & bit) == 0;
    self.conn_queued |= bit;
    was_clear
  }

  /// Enqueues a per-stream control item if its `bit` in `stream_bits` is clear
  /// (non-allocating). Returns `true` iff newly queued.
  #[inline]
  pub(crate) fn push_stream(&mut self, stream_bits: &mut u8, bit: u8, item: Item) -> bool {
    if (*stream_bits & bit) != 0 {
      return false;
    }
    let pushed = self.ring.push_back(item);
    debug_assert!(
      pushed,
      "a live stream always has a place in the control ring"
    );
    if pushed {
      *stream_bits |= bit;
      true
    } else {
      false
    }
  }

  /// Clears all queued control items and connection bits.
  pub(crate) fn clear(&mut self) {
    while self.ring.pop_front().is_some() {}
    self.conn_queued = 0;
  }

  /// Releases the stream ring's backing storage when empty (unless pre-reserved),
  /// leaving connection control bits intact. Returns `true` if memory was freed.
  pub(crate) fn rest(&mut self) -> bool {
    if !self.ring.is_empty() {
      return false;
    }
    let before = self.ring.cap();
    self.ring.release();
    self.ring.cap() < before
  }
}
