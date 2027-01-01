//! Outbound chunk storage, per-level retransmit queues, and zero-copy
//! multi-slice `STREAM` / `CRYPTO` frame encoders (RFC 9000 §13.3, §19.6, §19.8).

use std::{
  alloc::{Allocator, Global},
  vec::Vec,
};

use crate::{
  block::{Block, Reserved},
  error::NoMemory,
  frame::{CryptoFrame, StreamFrame},
  limits::HANDSHAKE_MAX_ITEMS,
  ring::Ring,
  stream::types::{Item, Level, NONE, crypto_level, crypto_place},
  varint,
};

/// Maximum payload octets in a single regular-stream `Item::Octets` slice.
/// Fits inside the smallest QUIC packet (1,200 octets) with header overhead.
pub(crate) const MAX_STREAM_ITEM_LEN: usize = 1_100;

/// Maximum payload octets in a single `CRYPTO` `Item::Octets` slice.
/// Leaves room for a 512-octet Retry token in a 1,200-octet Initial packet.
pub(crate) const MAX_CRYPTO_ITEM_LEN: usize = 512;

/// Minimum payload room required to begin writing new octets when the stream
/// has more unsent data than fits.
pub(crate) const MIN_NEW_FRAME_ROOM: usize = 64;

/// Dedicated chunk slots reserved for outbound `CRYPTO` flights so CRYPTO
/// octets never compete with stream `max_chunks` or `max_send_octets`.
pub(crate) const CRYPTO_CHUNK_CAP: usize = 256;

/// Initial growth step for lazy chunk pools.
const FIRST: usize = 8;

/// Metadata for one outbound chunk (`Copy` so the slab lives in [`Block`]).
#[derive(Debug, Copy, Clone)]
pub(crate) struct ChunkMeta {
  /// Stream offset of the first octet in this chunk.
  pub(crate) at: u64,
  /// Total octets in this chunk.
  pub(crate) len: u32,
  /// Octets already placed into outbound frames (`0..=len`).
  pub(crate) sent: u32,
  /// Octets not yet acknowledged (`0..=len`; chunk frees at `0`).
  pub(crate) open: u32,
  /// Next unsent chunk of the same stream, or next free chunk when `!alive`.
  pub(crate) next: u32,
  /// Owning stream place (or one of the three CRYPTO stream sentinels).
  pub(crate) stream: u32,
  /// Whether this chunk slot is currently allocated.
  pub(crate) alive: bool,
}

impl Default for ChunkMeta {
  #[inline]
  fn default() -> Self {
    Self {
      at: 0,
      len: 0,
      sent: 0,
      open: 0,
      next: NONE,
      stream: NONE,
      alive: false,
    }
  }
}

/// Bounded growable storage for non-`Copy` caller buffers `B`.
pub(crate) struct BufPool<B, A: Allocator = Global> {
  slots: Vec<Option<B>, A>,
  most: usize,
  is_kept: bool,
}

impl<B, A: Allocator> BufPool<B, A> {
  #[inline]
  pub(crate) fn new_in(most: usize, alloc: A) -> Self {
    Self {
      slots: Vec::new_in(alloc),
      most,
      is_kept: false,
    }
  }

  pub(crate) fn take_all(&mut self) -> Result<(), NoMemory> {
    self.grow(self.most, self.most)?;
    self.is_kept = true;
    Ok(())
  }

  #[inline]
  pub(crate) fn len(&self) -> usize {
    self.slots.len()
  }

  #[cold]
  pub(crate) fn grow(&mut self, need: usize, ample: usize) -> Result<(), NoMemory> {
    let len = self.slots.len();
    if need <= len {
      return Ok(());
    }
    if need > self.most {
      return Err(NoMemory);
    }
    let ample = ample.max(need).min(self.most);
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
  pub(crate) fn get(&self, idx: usize) -> Option<&B> {
    self.slots.get(idx)?.as_ref()
  }

  #[inline]
  pub(crate) fn put(&mut self, idx: usize, val: B) -> Result<(), B> {
    if let Some(slot) = self.slots.get_mut(idx) {
      *slot = Some(val);
      Ok(())
    } else {
      Err(val)
    }
  }

  #[inline]
  pub(crate) fn take(&mut self, idx: usize) -> Option<B> {
    self.slots.get_mut(idx)?.take()
  }
}

/// Fixed-bound pool of outbound stream and CRYPTO chunks.
pub(crate) struct ChunkPool<B, A: Allocator = Global> {
  meta: Block<ChunkMeta, A>,
  bufs: BufPool<B, A>,
  max_stream_chunks: usize,
  free_head: u32,
  fresh: usize,
  stream_chunks_used: usize,
  crypto_chunks_used: usize,
  send_octets_used: u64,
}

/// Adds the memory required for a [`ChunkPool`] with `max_stream_chunks` stream
/// chunks plus [`CRYPTO_CHUNK_CAP`] CRYPTO chunks.
#[inline]
pub(crate) const fn chunk_pool_memory<B>(max_stream_chunks: usize, so_far: Reserved) -> Reserved {
  let total = max_stream_chunks.saturating_add(CRYPTO_CHUNK_CAP);
  so_far.and::<ChunkMeta>(total).and::<Option<B>>(total)
}

impl<B, A: Allocator + Clone> ChunkPool<B, A> {
  /// Creates an empty pool supporting up to `max_stream_chunks` regular stream
  /// chunks and [`CRYPTO_CHUNK_CAP`] CRYPTO chunks.
  pub(crate) fn new_in(max_stream_chunks: usize, alloc: A) -> Self {
    let total = max_stream_chunks.saturating_add(CRYPTO_CHUNK_CAP);
    Self {
      meta: Block::new_in(total, alloc.clone()),
      bufs: BufPool::new_in(total, alloc),
      max_stream_chunks,
      free_head: NONE,
      fresh: 0,
      stream_chunks_used: 0,
      crypto_chunks_used: 0,
      send_octets_used: 0,
    }
  }
}

impl<B, A: Allocator> ChunkPool<B, A> {
  /// Pre-allocates every chunk slot up front.
  pub(crate) fn take_all(&mut self) -> Result<(), NoMemory> {
    self.meta.take_all()?;
    self.bufs.take_all()
  }

  /// Currently held regular-stream chunks.
  #[inline]
  pub(crate) const fn stream_chunks_used(&self) -> usize {
    self.stream_chunks_used
  }

  /// Currently held CRYPTO chunks.
  #[inline]
  pub(crate) const fn crypto_chunks_used(&self) -> usize {
    self.crypto_chunks_used
  }

  /// Total live chunks (stream + CRYPTO).
  #[inline]
  pub(crate) const fn total_live(&self) -> usize {
    self
      .stream_chunks_used
      .saturating_add(self.crypto_chunks_used)
  }

  /// Total octets held across all live regular-stream chunks (whole chunks).
  #[inline]
  pub(crate) const fn send_octets_used(&self) -> u64 {
    self.send_octets_used
  }

  /// Ensures at least one slot is allocated in both `meta` and `bufs`.
  fn ensure_one_slot(&mut self) -> Result<(), NoMemory> {
    if self.free_head != NONE {
      return Ok(());
    }
    let need = self.fresh.saturating_add(1);
    if need > self.meta.len() {
      let ample = self.meta.len().saturating_mul(2).max(FIRST);
      self.meta.grow(need, ample)?;
    }
    if need > self.bufs.len() {
      let ample = self.bufs.len().saturating_mul(2).max(FIRST);
      self.bufs.grow(need, ample)?;
    }
    Ok(())
  }

  /// Allocates a new chunk for either a regular stream or a CRYPTO stream.
  pub(crate) fn alloc(
    &mut self,
    stream: u32,
    at: u64,
    len: u32,
    octets: B,
  ) -> Result<u32, (B, NoMemory)> {
    let is_crypto = crypto_level(stream).is_some();
    if is_crypto {
      if self.crypto_chunks_used >= CRYPTO_CHUNK_CAP {
        return Err((octets, NoMemory));
      }
    } else if self.stream_chunks_used >= self.max_stream_chunks {
      return Err((octets, NoMemory));
    }
    if let Err(err) = self.ensure_one_slot() {
      return Err((octets, err));
    }
    let idx = if self.free_head != NONE {
      let Ok(i) = usize::try_from(self.free_head) else {
        return Err((octets, NoMemory));
      };
      if let Some(m) = self.meta.as_slice().get(i) {
        self.free_head = m.next;
      } else {
        return Err((octets, NoMemory));
      }
      i
    } else {
      let i = self.fresh;
      self.fresh = self.fresh.saturating_add(1);
      i
    };
    let Ok(idx_u32) = u32::try_from(idx) else {
      return Err((octets, NoMemory));
    };
    if let Some(m) = self.meta.as_mut().get_mut(idx) {
      *m = ChunkMeta {
        at,
        len,
        sent: 0,
        open: len,
        next: NONE,
        stream,
        alive: true,
      };
    } else {
      return Err((octets, NoMemory));
    }
    if let Err(octets) = self.bufs.put(idx, octets) {
      if let Some(m) = self.meta.as_mut().get_mut(idx) {
        *m = ChunkMeta {
          next: self.free_head,
          alive: false,
          ..ChunkMeta::default()
        };
        self.free_head = idx_u32;
      }
      return Err((octets, NoMemory));
    }
    if is_crypto {
      self.crypto_chunks_used = self.crypto_chunks_used.saturating_add(1);
    } else {
      self.stream_chunks_used = self.stream_chunks_used.saturating_add(1);
      self.send_octets_used = self.send_octets_used.saturating_add(u64::from(len));
    }
    Ok(idx_u32)
  }

  /// Direct shared lookup of chunk metadata.
  #[inline]
  pub(crate) fn get(&self, idx: u32) -> Option<&ChunkMeta> {
    let m = self.meta.as_slice().get(usize::try_from(idx).ok()?)?;
    if m.alive { Some(m) } else { None }
  }

  /// Direct mutable lookup of chunk metadata.
  #[inline]
  pub(crate) fn get_mut(&mut self, idx: u32) -> Option<&mut ChunkMeta> {
    let m = self.meta.as_mut().get_mut(usize::try_from(idx).ok()?)?;
    if m.alive { Some(m) } else { None }
  }

  /// Frees chunk `idx`, dropping its buffer `B` and updating accounting.
  /// Returns the freed metadata when the chunk was alive.
  pub(crate) fn free(&mut self, idx: u32) -> Option<ChunkMeta> {
    let i = usize::try_from(idx).ok()?;
    let m = self.meta.as_mut().get_mut(i)?;
    if !m.alive {
      return None;
    }
    let old = *m;
    *m = ChunkMeta {
      next: self.free_head,
      alive: false,
      ..ChunkMeta::default()
    };
    self.free_head = idx;
    let _ = self.bufs.take(i);
    if crypto_level(old.stream).is_some() {
      self.crypto_chunks_used = self.crypto_chunks_used.saturating_sub(1);
    } else {
      self.stream_chunks_used = self.stream_chunks_used.saturating_sub(1);
      self.send_octets_used = self.send_octets_used.saturating_sub(u64::from(old.len));
    }
    Some(old)
  }

  /// Decrements `open` by `len` on a regular-stream chunk, freeing it when
  /// `open` reaches `0`. Returns `Some(freed)` if `idx` was a live non-CRYPTO
  /// chunk, or `None` if dead or CRYPTO.
  #[inline]
  pub(crate) fn ack_stream_chunk(&mut self, idx: u32, len: u16) -> Option<(u32, bool)> {
    let i = usize::try_from(idx).ok()?;
    let m = self.meta.as_mut().get_mut(i)?;
    if !m.alive || crypto_level(m.stream).is_some() {
      return None;
    }
    let owner = m.stream;
    m.open = m.open.saturating_sub(u32::from(len));
    if m.open > 0 {
      return Some((owner, false));
    }
    let old_len = m.len;
    *m = ChunkMeta {
      next: self.free_head,
      alive: false,
      ..ChunkMeta::default()
    };
    self.free_head = idx;
    let _ = self.bufs.take(i);
    self.stream_chunks_used = self.stream_chunks_used.saturating_sub(1);
    self.send_octets_used = self.send_octets_used.saturating_sub(u64::from(old_len));
    Some((owner, true))
  }

  /// Frees every alive chunk belonging to `crypto_place(level)`.
  pub(crate) fn clear_crypto_level(&mut self, level: Level) {
    let target = crypto_place(level);
    let limit = self.fresh.min(self.meta.len());
    for i in 0..limit {
      let matches = self
        .meta
        .as_slice()
        .get(i)
        .is_some_and(|m| m.alive && m.stream == target);
      if matches && let Ok(idx_u32) = u32::try_from(i) {
        let _ = self.free(idx_u32);
      }
    }
  }

  /// Frees every alive chunk belonging to regular (non-CRYPTO) streams.
  pub(crate) fn clear_stream_chunks(&mut self) {
    let limit = self.fresh.min(self.meta.len());
    for i in 0..limit {
      let matches = self
        .meta
        .as_slice()
        .get(i)
        .is_some_and(|m| m.alive && crypto_level(m.stream).is_none());
      if matches && let Ok(idx_u32) = u32::try_from(i) {
        let _ = self.free(idx_u32);
      }
    }
  }
}

impl<B: AsRef<[u8]>, A: Allocator> ChunkPool<B, A> {
  /// Returns the borrowed slice `[at..at + len)` inside live chunk `idx`.
  #[inline]
  pub(crate) fn slice(&self, idx: u32, at: u32, len: usize) -> Option<&[u8]> {
    let i = usize::try_from(idx).ok()?;
    let m = self.meta.as_slice().get(i)?;
    if !m.alive {
      return None;
    }
    let start = usize::try_from(at).ok()?;
    let end = start.checked_add(len)?;
    self.bufs.get(i)?.as_ref().get(start..end)
  }
}

/// Three per-level retransmit wait queues (`Initial`, `Handshake`, `Data`).
pub(crate) struct WaitQueues<A: Allocator = Global> {
  queues: [Ring<Item, A>; 3],
}

/// Adds the memory required for [`WaitQueues`] to `so_far`.
#[inline]
pub(crate) const fn wait_queues_memory(
  max_items: usize,
  max_send_streams: usize,
  so_far: Reserved,
) -> Reserved {
  let data_cap = data_wait_cap(max_items, max_send_streams);
  so_far
    .and::<Item>(HANDSHAKE_MAX_ITEMS)
    .and::<Item>(HANDSHAKE_MAX_ITEMS)
    .and::<Item>(data_cap)
}

#[inline]
const fn data_wait_cap(max_items: usize, max_send_streams: usize) -> usize {
  max_items
    .saturating_add(max_send_streams)
    .saturating_add(HANDSHAKE_MAX_ITEMS)
}

impl<A: Allocator + Clone> WaitQueues<A> {
  /// Creates empty per-level retransmit wait queues.
  pub(crate) fn new_in(max_items: usize, max_send_streams: usize, alloc: A) -> Self {
    let data_cap = data_wait_cap(max_items, max_send_streams);
    Self {
      queues: [
        Ring::new_in(HANDSHAKE_MAX_ITEMS, alloc.clone()),
        Ring::new_in(HANDSHAKE_MAX_ITEMS, alloc.clone()),
        Ring::new_in(data_cap, alloc),
      ],
    }
  }
}

impl<A: Allocator> WaitQueues<A> {
  /// Pre-allocates all three wait queues to full capacity.
  pub(crate) fn take_all(&mut self) -> Result<(), NoMemory> {
    for q in &mut self.queues {
      q.take_all()?;
    }
    Ok(())
  }

  /// Returns `true` when `level`'s wait queue is already allocated to its bound.
  #[inline]
  pub(crate) fn is_at_bound(&self, level: Level) -> bool {
    self
      .queues
      .get(level.index())
      .is_some_and(|q| q.cap() >= q.most())
  }

  /// Ensures `level`'s wait queue has total capacity at least `min_cap`
  /// (clamped to `most()`).
  #[inline]
  pub(crate) fn ensure_cap(&mut self, level: Level, min_cap: usize) -> Result<(), NoMemory> {
    let Some(q) = self.queues.get_mut(level.index()) else {
      return Err(NoMemory);
    };
    let target = min_cap.min(q.most());
    let more = target.saturating_sub(q.len());
    if q.has_places(more) {
      Ok(())
    } else {
      Err(NoMemory)
    }
  }

  /// Pushes `item` to the back of `level`'s wait queue (non-allocating).
  #[inline]
  pub(crate) fn push(&mut self, level: Level, item: Item) -> bool {
    self
      .queues
      .get_mut(level.index())
      .is_some_and(|q| q.push_back(item))
  }

  /// Peeks at the oldest waiting item in `level`.
  #[inline]
  pub(crate) fn front(&self, level: Level) -> Option<Item> {
    self.queues.get(level.index())?.get(0).copied()
  }

  /// Pops the oldest waiting item in `level`.
  #[inline]
  pub(crate) fn pop(&mut self, level: Level) -> Option<Item> {
    self.queues.get_mut(level.index())?.pop_front()
  }

  /// Returns `true` if `level` has at least one waiting item.
  #[inline]
  pub(crate) fn has_waiting(&self, level: Level) -> bool {
    self
      .queues
      .get(level.index())
      .is_some_and(|q| !q.is_empty())
  }

  /// Returns how many items currently wait in `level`.
  #[inline]
  pub(crate) fn len(&self, level: Level) -> usize {
    self.queues.get(level.index()).map_or(0, Ring::len)
  }

  /// Returns the currently allocated slot capacity of `level`'s wait queue.
  #[cfg(test)]
  #[inline]
  pub(crate) fn cap(&self, level: Level) -> usize {
    self.queues.get(level.index()).map_or(0, Ring::cap)
  }

  /// Inspects waiting item `at` in `level` without removing it (for tests).
  #[cfg(test)]
  #[inline]
  pub(crate) fn get(&self, level: Level, at: usize) -> Option<Item> {
    self.queues.get(level.index())?.get(at).copied()
  }

  /// Clears every item in `level`.
  pub(crate) fn clear_level(&mut self, level: Level) {
    if let Some(q) = self.queues.get_mut(level.index()) {
      while q.pop_front().is_some() {}
    }
  }

  /// Removes every item matching `pred` from `level`, preserving FIFO order of the rest.
  pub(crate) fn retain_level(&mut self, level: Level, mut pred: impl FnMut(Item) -> bool) {
    let Some(q) = self.queues.get_mut(level.index()) else {
      return;
    };
    let n = q.len();
    for _ in 0..n {
      if let Some(it) = q.pop_front()
        && pred(it)
      {
        let _ = q.push_back(it);
      }
    }
  }
}

/// Encoded header length of an explicit-length `STREAM` frame.
#[inline]
pub(crate) const fn stream_frame_header_len(stream_id: u64, offset: u64, data_len: usize) -> usize {
  let off_len = if offset == 0 {
    0
  } else {
    varint::len_of(offset)
  };
  1usize
    .saturating_add(varint::len_of(stream_id))
    .saturating_add(off_len)
    .saturating_add(varint::len_of(data_len as u64))
}

/// Total encoded length of an explicit-length `STREAM` frame.
#[inline]
pub(crate) const fn stream_frame_len(stream_id: u64, offset: u64, data_len: usize) -> usize {
  stream_frame_header_len(stream_id, offset, data_len).saturating_add(data_len)
}

/// Total encoded length of a `CRYPTO` frame.
#[inline]
pub(crate) const fn crypto_frame_len(offset: u64, data_len: usize) -> usize {
  1usize
    .saturating_add(varint::len_of(offset))
    .saturating_add(varint::len_of(data_len as u64))
    .saturating_add(data_len)
}

#[inline]
fn put_u8(cur: &mut &mut [u8], byte: u8) -> Option<()> {
  let (dst, rest) = core::mem::take(cur).split_first_mut()?;
  *dst = byte;
  *cur = rest;
  Some(())
}

#[inline]
fn put_varint(cur: &mut &mut [u8], val: u64) -> Option<()> {
  if val < 64 {
    return put_u8(cur, val as u8);
  }
  put_varint_multi(cur, val)
}

#[inline]
fn put_varint_multi(cur: &mut &mut [u8], val: u64) -> Option<()> {
  if val < 16_384 {
    let (dst, rest) = core::mem::take(cur).split_first_chunk_mut::<2>()?;
    *dst = ((val as u16) | 0x4000).to_be_bytes();
    *cur = rest;
    Some(())
  } else if val < 1_073_741_824 {
    let (dst, rest) = core::mem::take(cur).split_first_chunk_mut::<4>()?;
    *dst = ((val as u32) | 0x8000_0000).to_be_bytes();
    *cur = rest;
    Some(())
  } else {
    let (dst, rest) = core::mem::take(cur).split_first_chunk_mut::<8>()?;
    *dst = (val | 0xc000_0000_0000_0000).to_be_bytes();
    *cur = rest;
    Some(())
  }
}

/// Writes an explicit-length `STREAM` frame header (`0x08 | OFF | LEN | FIN`)
/// followed by a single chunk payload slice directly into `out`.
#[inline]
pub(crate) fn encode_stream_frame_single<B: AsRef<[u8]>, A: Allocator>(
  stream_id: u64,
  offset: u64,
  fin: bool,
  pick: (u32, u32, usize),
  chunks: &ChunkPool<B, A>,
  out: &mut [u8],
) -> Option<usize> {
  if stream_id > varint::MAX || offset > varint::MAX {
    return None;
  }
  let (chunk_idx, at, len) = pick;
  let needed = stream_frame_len(stream_id, offset, len);
  let mut cur = out.get_mut(..needed)?;
  let src = chunks.slice(chunk_idx, at, len)?;
  let mut frame_type = 0x08u8 | 0x02u8;
  if offset != 0 {
    frame_type |= 0x04u8;
  }
  if fin {
    frame_type |= 0x01u8;
  }
  put_u8(&mut cur, frame_type)?;
  put_varint(&mut cur, stream_id)?;
  if offset != 0 {
    put_varint(&mut cur, offset)?;
  }
  put_varint(&mut cur, len as u64)?;
  if cur.len() != src.len() {
    return None;
  }
  cur.copy_from_slice(src);
  Some(needed)
}

/// Writes an explicit-length `STREAM` frame header (`0x08 | OFF | LEN | FIN`)
/// followed by zero or more payload slices directly into `out`.
pub(crate) fn encode_stream_frame_slices<B: AsRef<[u8]>, A: Allocator>(
  stream_id: u64,
  offset: u64,
  fin: bool,
  total_len: usize,
  picks: &[(u32, u32, u16)],
  chunks: &ChunkPool<B, A>,
  out: &mut [u8],
) -> Option<usize> {
  if stream_id > varint::MAX || offset > varint::MAX {
    return None;
  }
  let needed = stream_frame_len(stream_id, offset, total_len);
  let mut cur = out.get_mut(..needed)?;
  let mut frame_type = 0x08u8 | 0x02u8; // LEN always set so further frames can follow
  if offset != 0 {
    frame_type |= 0x04u8;
  }
  if fin {
    frame_type |= 0x01u8;
  }
  put_u8(&mut cur, frame_type)?;
  put_varint(&mut cur, stream_id)?;
  if offset != 0 {
    put_varint(&mut cur, offset)?;
  }
  put_varint(&mut cur, total_len as u64)?;
  for &(chunk_idx, at, len) in picks {
    let n = usize::from(len);
    let src = chunks.slice(chunk_idx, at, n)?;
    let (dst, rest) = core::mem::take(&mut cur).split_at_mut_checked(n)?;
    dst.copy_from_slice(src);
    cur = rest;
  }
  Some(needed)
}

/// Writes a `CRYPTO` frame header (`0x06`) followed by payload slices directly into `out`.
pub(crate) fn encode_crypto_frame_slices<B: AsRef<[u8]>, A: Allocator>(
  offset: u64,
  total_len: usize,
  picks: &[(u32, u32, u16)],
  chunks: &ChunkPool<B, A>,
  out: &mut [u8],
) -> Option<usize> {
  if offset > varint::MAX {
    return None;
  }
  let needed = crypto_frame_len(offset, total_len);
  let mut cur = out.get_mut(..needed)?;
  put_u8(&mut cur, 0x06u8)?;
  put_varint(&mut cur, offset)?;
  put_varint(&mut cur, total_len as u64)?;
  for &(chunk_idx, at, len) in picks {
    let n = usize::from(len);
    let src = chunks.slice(chunk_idx, at, n)?;
    let (dst, rest) = core::mem::take(&mut cur).split_at_mut_checked(n)?;
    dst.copy_from_slice(src);
    cur = rest;
  }
  Some(needed)
}

/// Computes maximum stream data payload bytes that fit into `room` for an
/// explicit-length `STREAM` frame.
#[inline]
pub(crate) const fn max_stream_payload(stream_id: u64, offset: u64, room: usize) -> usize {
  match StreamFrame::max_data_len(stream_id, offset, true, room) {
    Some(n) => n,
    None => 0,
  }
}

/// Computes maximum `CRYPTO` payload bytes that fit into `room`.
#[inline]
pub(crate) const fn max_crypto_payload(offset: u64, room: usize) -> usize {
  match CryptoFrame::max_data_len(offset, room) {
    Some(n) => n,
    None => 0,
  }
}
