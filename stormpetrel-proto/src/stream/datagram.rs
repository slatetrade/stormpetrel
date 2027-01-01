//! Outbound unreliable `DATAGRAM` ring (RFC 9221).
//!
//! Each datagram is written once, whole, with no retransmission item. Any
//! queued datagram that no longer fits an empty packet (after a path MTU drop
//! or longer connection ID) is dropped and counted so it never blocks the ring.

use std::{
  alloc::{Allocator, Global},
  vec::Vec,
};

use crate::{
  block::Reserved,
  error::NoMemory,
  frame::{DatagramFrame, Frame},
  stream::types::{DatagramError, WhenFull},
  varint,
};

/// Initial growth step when growing lazily.
const FIRST: usize = 8;

/// Bounded FIFO ring of outbound `DATAGRAM` payloads `B`.
pub(crate) struct DatagramQueue<B, A: Allocator = Global> {
  slots: Vec<Option<B>, A>,
  head: usize,
  len: usize,
  most: usize,
  is_kept: bool,
  dropped: u64,
  sent: u64,
}

/// Adds the memory required for a [`DatagramQueue`] of at most `most` entries.
#[inline]
pub(crate) const fn datagram_queue_memory<B>(most: usize, so_far: Reserved) -> Reserved {
  so_far.and::<Option<B>>(most)
}

impl<B, A: Allocator> DatagramQueue<B, A> {
  /// Creates an empty datagram ring capped at `most` queued payloads.
  #[inline]
  pub(crate) fn new_in(most: usize, alloc: A) -> Self {
    Self {
      slots: Vec::new_in(alloc),
      head: 0,
      len: 0,
      most,
      is_kept: false,
      dropped: 0,
      sent: 0,
    }
  }

  /// Pre-allocates every ring slot up front.
  pub(crate) fn take_all(&mut self) -> Result<(), NoMemory> {
    if self.most > self.slots.len() {
      let more = self.most.saturating_sub(self.slots.len());
      if self.slots.try_reserve_exact(more).is_err() {
        return Err(NoMemory);
      }
      self.slots.resize_with(self.most, || None);
    }
    self.is_kept = true;
    Ok(())
  }

  /// Number of currently queued datagrams.
  #[inline]
  pub(crate) const fn len(&self) -> usize {
    self.len
  }

  /// Returns `true` when no datagrams are queued.
  #[inline]
  pub(crate) const fn is_empty(&self) -> bool {
    self.len == 0
  }

  /// Count of queued datagrams dropped because they no longer fit an empty
  /// packet or were evicted by [`WhenFull::DropOldest`].
  #[inline]
  pub(crate) const fn dropped(&self) -> u64 {
    self.dropped
  }

  /// Count of `DATAGRAM` frames written into outbound packets.
  #[inline]
  pub(crate) const fn sent(&self) -> u64 {
    self.sent
  }

  /// Drops every queued datagram without resetting `dropped` or `sent`.
  pub(crate) fn clear(&mut self) {
    while self.pop_front().is_some() {}
  }

  /// Releases the ring's backing memory when empty (unless pre-reserved).
  /// Returns `true` if backing memory was freed.
  pub(crate) fn rest(&mut self) -> bool {
    if self.len != 0 || self.is_kept {
      return false;
    }
    let released = self.slots.capacity() > 0;
    self.slots.clear();
    self.slots.shrink_to(0);
    self.head = 0;
    released
  }

  #[inline]
  fn place(&self, offset: usize) -> usize {
    let cap = self.slots.len();
    let behind = cap.saturating_sub(self.head);
    if offset < behind {
      self.head.saturating_add(offset)
    } else {
      offset.saturating_sub(behind)
    }
  }

  #[cold]
  fn ensure_one(&mut self) -> Result<(), NoMemory> {
    if self.len < self.slots.len() {
      return Ok(());
    }
    let need = self.len.saturating_add(1);
    if need > self.most {
      return Err(NoMemory);
    }
    if self.head < self.slots.len() {
      self.slots.rotate_left(self.head);
      self.head = 0;
    }
    let ample = self.slots.len().saturating_mul(2).max(FIRST).min(self.most);
    let target = if self.try_reserve(ample) {
      ample
    } else if need < ample && self.try_reserve(need) {
      need
    } else {
      return Err(NoMemory);
    };
    self.slots.resize_with(target, || None);
    Ok(())
  }

  fn try_reserve(&mut self, target: usize) -> bool {
    let more = target.saturating_sub(self.slots.len());
    self.slots.try_reserve_exact(more).is_ok()
  }

  #[inline]
  fn pop_front(&mut self) -> Option<B> {
    if self.len == 0 {
      return None;
    }
    let idx = self.head;
    let item = self.slots.get_mut(idx)?.take();
    self.len = self.len.saturating_sub(1);
    self.head = if self.len == 0 { 0 } else { self.place(1) };
    item
  }
}

/// Encoded wire size of a `DATAGRAM` frame carrying an explicit `Length` field
/// (`0x31`, RFC 9221 §4).
#[inline]
pub(crate) const fn datagram_frame_len(payload_len: usize) -> Option<usize> {
  let payload_u64 = payload_len as u64;
  if payload_u64 > varint::MAX {
    return None;
  }
  let Some(hdr) = 1usize.checked_add(varint::len_of(payload_u64)) else {
    return None;
  };
  hdr.checked_add(payload_len)
}

/// Largest payload length `n` whose explicit-length `DATAGRAM` frame
/// (`1 + varint_len(n) + n`) fits within `min(max_empty_packet, peer_max)`.
///
/// Returns `None` if peer limits are not known, if `peer_max == Some(0)`, or if
/// no payload (not even `n = 0`) fits.
#[inline]
pub(crate) const fn largest_datagram_for(
  peer_max: Option<u64>,
  max_empty_packet: usize,
) -> Option<usize> {
  let Some(peer_limit) = peer_max else {
    return None;
  };
  if peer_limit == 0 {
    return None;
  }
  let pkt_cap = max_empty_packet as u64;
  let room = if pkt_cap < peer_limit {
    pkt_cap
  } else {
    peer_limit
  };
  let n: u64 = if room < 2 {
    return None;
  } else if room <= 65 {
    room.saturating_sub(2)
  } else if room < 67 {
    63
  } else if room <= 16_386 {
    room.saturating_sub(3)
  } else if room < 16_389 {
    16_383
  } else if room <= 1_073_741_828 {
    room.saturating_sub(5)
  } else if room < 1_073_741_833 {
    1_073_741_823
  } else {
    let cand = room.saturating_sub(9);
    if cand > varint::MAX {
      varint::MAX
    } else {
      cand
    }
  };
  // `n < room <= max_empty_packet as u64 <= usize::MAX as u64`.
  Some(n as usize)
}

impl<B: AsRef<[u8]>, A: Allocator> DatagramQueue<B, A> {
  /// Validates and enqueues `octets` for transmission.
  ///
  /// Returns `Ok(true)` when [`WhenFull::DropOldest`] evicted an older entry,
  /// `Ok(false)` when enqueued without eviction.
  pub(crate) fn push(
    &mut self,
    octets: B,
    peer_max: Option<u64>,
    max_empty_packet: usize,
    when_full: WhenFull,
  ) -> Result<bool, (B, DatagramError)> {
    let Some(peer_limit) = peer_max else {
      return Err((octets, DatagramError::NotAgreed));
    };
    if peer_limit == 0 {
      return Err((octets, DatagramError::NotAgreed));
    }
    let Some(frame_len) = datagram_frame_len(octets.as_ref().len()) else {
      return Err((octets, DatagramError::TooLong));
    };
    if (frame_len as u64) > peer_limit || frame_len > max_empty_packet {
      return Err((octets, DatagramError::TooLong));
    }
    if self.most == 0 {
      return Err((octets, DatagramError::Full));
    }
    let mut evicted = false;
    if self.len >= self.most {
      match when_full {
        WhenFull::Refuse => return Err((octets, DatagramError::Full)),
        WhenFull::DropOldest => {
          let _ = self.pop_front();
          self.dropped = self.dropped.saturating_add(1);
          evicted = true;
        }
      }
    }
    if self.ensure_one().is_err() {
      return Err((octets, DatagramError::NoMemory));
    }
    let idx = self.place(self.len);
    if let Some(slot) = self.slots.get_mut(idx) {
      *slot = Some(octets);
      self.len = self.len.saturating_add(1);
      Ok(evicted)
    } else {
      Err((octets, DatagramError::NoMemory))
    }
  }

  /// Writes queued `DATAGRAM` frames into `out` as long as they fit.
  ///
  /// Any front datagram that exceeds `max_empty_packet` or `peer_max` is
  /// dropped and counted so the queue never stalls behind an oversized entry.
  pub(crate) fn write(
    &mut self,
    out: &mut [u8],
    peer_max: Option<u64>,
    max_empty_packet: usize,
  ) -> usize {
    let mut pos = 0usize;
    while self.len > 0 {
      let idx = self.head;
      let Some(Some(front)) = self.slots.get(idx) else {
        let _ = self.pop_front();
        continue;
      };
      let data = front.as_ref();
      let Some(frame_len) = datagram_frame_len(data.len()) else {
        let _ = self.pop_front();
        self.dropped = self.dropped.saturating_add(1);
        continue;
      };
      let over_peer = peer_max.is_none_or(|limit| limit == 0 || (frame_len as u64) > limit);
      if over_peer || frame_len > max_empty_packet {
        let _ = self.pop_front();
        self.dropped = self.dropped.saturating_add(1);
        continue;
      }
      let avail = out.len().saturating_sub(pos);
      if frame_len > avail {
        break;
      }
      let Ok(frame) = DatagramFrame::new(data) else {
        let _ = self.pop_front();
        self.dropped = self.dropped.saturating_add(1);
        continue;
      };
      let Some(dst) = out.get_mut(pos..) else {
        break;
      };
      let Ok(written) = Frame::Datagram(frame).encode(dst) else {
        break;
      };
      let _ = self.pop_front();
      self.sent = self.sent.saturating_add(1);
      pos = pos.saturating_add(written);
    }
    pos
  }
}
