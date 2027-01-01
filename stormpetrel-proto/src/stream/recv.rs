//! Inbound 4 KiB block reassembly pool and per-stream receive state
//! (RFC 9000 §3.2, §4.1, §7.5, §19.6, §19.8).

use std::alloc::{Allocator, Global};

use crate::{
  block::{Block, Reserved},
  error::NoMemory,
  limits::Limits,
  stream::types::{Level, NONE},
};

pub(crate) const BLOCK_SIZE: usize = 4_096;
pub(crate) const BLOCK_SHIFT: u32 = 12;
pub(crate) const BLOCK_MASK: u64 = (BLOCK_SIZE as u64) - 1;
const BLOCK_WORDS: usize = 64;
pub(crate) const FIRST: usize = 1;

/// What the frames of one packet need, counted up while the connection asks for each of them. Each
/// packet begins with a new one: most frames are taken at once and leave unused what was counted
/// for them.
#[derive(Debug, Default, Copy, Clone)]
pub(crate) struct Needed {
  blocks: usize,
  rows: usize,
  pub(in crate::stream) peer_bidi: usize,
  pub(in crate::stream) peer_uni: usize,
}

/// One 4 KiB receive reassembly block with a 64-word presence bitmap.
#[derive(Copy, Clone)]
pub(crate) struct Stored {
  pub(crate) octets: [u8; BLOCK_SIZE],
  pub(crate) there: [u64; BLOCK_WORDS],
}

impl Default for Stored {
  #[inline]
  fn default() -> Self {
    Self {
      octets: [0u8; BLOCK_SIZE],
      there: [0u64; BLOCK_WORDS],
    }
  }
}

impl Stored {
  #[inline]
  pub(crate) fn clear_bits(&mut self) {
    self.there = [0u64; BLOCK_WORDS];
  }

  /// Copies `data` at `start` (`start + data.len() <= 4096`) and sets presence bits.
  pub(crate) fn write_slice(&mut self, start: usize, data: &[u8]) {
    let Some(end) = start.checked_add(data.len()) else {
      return;
    };
    if data.is_empty() || end > BLOCK_SIZE {
      return;
    }
    let Some(dst) = self.octets.get_mut(start..end) else {
      return;
    };
    if dst.len() != data.len() {
      return;
    }
    dst.copy_from_slice(data);
    let (w0, b0) = (start >> 6, start & 63);
    let last = end.saturating_sub(1);
    let (w1, b1) = (last >> 6, last & 63);
    if w0 == w1 {
      let count = end.saturating_sub(start);
      let mask = if count >= 64 {
        u64::MAX
      } else {
        1u64
          .wrapping_shl(count as u32)
          .saturating_sub(1)
          .wrapping_shl(b0 as u32)
      };
      if let Some(w) = self.there.get_mut(w0) {
        *w |= mask;
      }
      return;
    }
    if let Some(w) = self.there.get_mut(w0) {
      *w |= u64::MAX.wrapping_shl(b0 as u32);
    }
    if let Some(mid) = self.there.get_mut(w0.saturating_add(1)..w1) {
      mid.fill(u64::MAX);
    }
    if let Some(w) = self.there.get_mut(w1) {
      *w |= u64::MAX.wrapping_shr(63u32.saturating_sub(b1 as u32));
    }
  }

  /// Length of the contiguous run of present octets from `start`, scanning whole 64-bit words.
  pub(crate) fn contiguous_from(&self, start: usize) -> usize {
    if start >= BLOCK_SIZE {
      return 0;
    }
    let (mut w, b) = (start >> 6, start & 63);
    let Some(&first) = self.there.get(w) else {
      return 0;
    };
    let ones = first.wrapping_shr(b as u32).trailing_ones() as usize;
    let avail = 64usize.saturating_sub(b);
    if ones < avail {
      return ones;
    }
    let mut total = avail;
    w = w.saturating_add(1);
    while let Some(&word) = self.there.get(w) {
      if word == u64::MAX {
        total = total.saturating_add(64);
        w = w.saturating_add(1);
      } else {
        total = total.saturating_add(word.trailing_ones() as usize);
        break;
      }
    }
    total
  }
}

/// Per-stream or per-CRYPTO-level receive reassembly cursors and row handle.
#[derive(Debug, Copy, Clone)]
pub(crate) struct RecvState {
  pub(crate) read: u64,
  pub(crate) ready: u64,
  pub(crate) highest: u64,
  pub(crate) final_size: Option<u64>,
  pub(crate) row: u32,
  pub(crate) row_base_blk: u64,
  pub(crate) row_head: usize,
  pub(crate) stored_blocks: usize,
  pub(crate) end_delivered: bool,
}

impl RecvState {
  #[inline]
  pub(crate) const fn new() -> Self {
    Self {
      read: 0,
      ready: 0,
      highest: 0,
      final_size: None,
      row: NONE,
      row_base_blk: 0,
      row_head: 0,
      stored_blocks: 0,
      end_delivered: false,
    }
  }
}

/// Derived worst-case block and row capacities for [`RecvPool`].
#[derive(Debug, Copy, Clone)]
pub(crate) struct RecvBounds {
  pub(crate) max_recv_streams: usize,
  pub(crate) stream_row_len: usize,
  pub(crate) crypto_row_len: usize,
  pub(crate) stream_blocks_cap: usize,
  pub(crate) crypto_blocks_cap: usize,
  pub(crate) total_blocks_cap: usize,
}

impl RecvBounds {
  pub(crate) const fn from_limits(limits: &Limits) -> Self {
    let max_recv_streams = (limits.max_local_bidi_streams() as usize)
      .saturating_add(limits.max_peer_bidi_streams() as usize)
      .saturating_add(limits.max_peer_uni_streams() as usize);
    let stream_row_len = u64_to_usize(limits.stream_window() >> BLOCK_SHIFT).saturating_add(2);
    let crypto_row_len = u64_to_usize(limits.max_crypto_octets() >> BLOCK_SHIFT).saturating_add(2);
    let conn_blocks = u64_to_usize(limits.connection_window() >> BLOCK_SHIFT);
    let stream_blocks_cap = conn_blocks.saturating_add(max_recv_streams.saturating_mul(2));
    let crypto_blocks_cap = crypto_row_len.saturating_mul(3);
    Self {
      max_recv_streams,
      stream_row_len,
      crypto_row_len,
      stream_blocks_cap,
      crypto_blocks_cap,
      total_blocks_cap: stream_blocks_cap.saturating_add(crypto_blocks_cap),
    }
  }
}

#[inline]
const fn u64_to_usize(v: u64) -> usize {
  if v > (usize::MAX as u64) {
    usize::MAX
  } else {
    v as usize
  }
}

/// Adds the memory required for [`RecvPool`] under `limits` to `so_far`.
pub(crate) const fn recv_pool_memory(limits: &Limits, so_far: Reserved) -> Reserved {
  let b = RecvBounds::from_limits(limits);
  so_far
    .and::<Stored>(b.total_blocks_cap)
    .and::<u32>(b.total_blocks_cap)
    .and::<u32>(b.max_recv_streams.saturating_mul(b.stream_row_len))
    .and::<u32>(b.max_recv_streams)
    .and::<u32>(b.crypto_row_len.saturating_mul(3))
}

/// Shared pool of 4 KiB [`Stored`] blocks and per-stream block-index rows.
pub(crate) struct RecvPool<A: Allocator = Global> {
  bounds: RecvBounds,
  blocks: Block<Stored, A>,
  block_next: Block<u32, A>,
  free_block: u32,
  fresh_blocks: usize,
  live_stream_blocks: usize,
  live_crypto_blocks: usize,
  rows: Block<u32, A>,
  row_next: Block<u32, A>,
  free_row: u32,
  fresh_rows: usize,
  live_rows: usize,
  crypto_rows: Block<u32, A>,
  crypto_rows_ready: bool,
  all_reserved: bool,
}

impl<A: Allocator + Clone> RecvPool<A> {
  pub(crate) fn new_in(limits: &Limits, alloc: A) -> Self {
    let b = RecvBounds::from_limits(limits);
    Self {
      bounds: b,
      blocks: Block::new_in(b.total_blocks_cap, alloc.clone()),
      block_next: Block::new_in(b.total_blocks_cap, alloc.clone()),
      free_block: NONE,
      fresh_blocks: 0,
      live_stream_blocks: 0,
      live_crypto_blocks: 0,
      rows: Block::new_in(
        b.max_recv_streams.saturating_mul(b.stream_row_len),
        alloc.clone(),
      ),
      row_next: Block::new_in(b.max_recv_streams, alloc.clone()),
      free_row: NONE,
      fresh_rows: 0,
      live_rows: 0,
      crypto_rows: Block::new_in(b.crypto_row_len.saturating_mul(3), alloc),
      crypto_rows_ready: false,
      all_reserved: false,
    }
  }
}

impl<A: Allocator> RecvPool<A> {
  pub(crate) fn take_all(&mut self) -> Result<(), NoMemory> {
    self.blocks.take_all()?;
    self.block_next.take_all()?;
    self.rows.take_all()?;
    self.row_next.take_all()?;
    self.crypto_rows.take_all()?;
    self.crypto_rows.as_mut().fill(NONE);
    self.crypto_rows_ready = true;
    self.all_reserved = true;
    Ok(())
  }

  #[inline]
  pub(crate) const fn live_stream_blocks(&self) -> usize {
    self.live_stream_blocks
  }

  #[inline]
  pub(crate) const fn total_live_blocks(&self) -> usize {
    self
      .live_stream_blocks
      .saturating_add(self.live_crypto_blocks)
  }

  #[inline]
  pub(crate) const fn live_rows(&self) -> usize {
    self.live_rows
  }

  #[cfg(test)]
  #[inline]
  pub(crate) fn blocks_capacity(&self) -> usize {
    self.blocks.len()
  }

  #[cfg(test)]
  #[inline]
  pub(crate) fn rows_capacity(&self) -> usize {
    self.row_next.len()
  }

  #[inline]
  fn row_pos(&self, state: &RecvState, crypto: Option<Level>, blk_num: u64) -> Option<usize> {
    let row_len = if crypto.is_some() {
      self.bounds.crypto_row_len
    } else {
      self.bounds.stream_row_len
    };
    let delta = usize::try_from(blk_num.checked_sub(state.row_base_blk)?).ok()?;
    if delta >= row_len {
      return None;
    }
    let idx = state.row_head.saturating_add(delta);
    let slot = if idx >= row_len {
      idx.saturating_sub(row_len)
    } else {
      idx
    };
    let row_idx = match crypto {
      Some(lvl) if self.crypto_rows_ready => lvl.index(),
      None if state.row != NONE => usize::try_from(state.row).ok()?,
      _ => return None,
    };
    Some(row_idx.saturating_mul(row_len).saturating_add(slot))
  }

  #[inline]
  fn row_get(&self, state: &RecvState, crypto: Option<Level>, blk_num: u64) -> u32 {
    if state.stored_blocks == 0 {
      return NONE;
    }
    let Some(pos) = self.row_pos(state, crypto, blk_num) else {
      return NONE;
    };
    let slice = if crypto.is_some() {
      self.crypto_rows.as_slice()
    } else {
      self.rows.as_slice()
    };
    slice.get(pos).copied().unwrap_or(NONE)
  }

  #[inline]
  fn row_set(&mut self, state: &RecvState, crypto: Option<Level>, blk_num: u64, blk: u32) -> bool {
    let Some(pos) = self.row_pos(state, crypto, blk_num) else {
      return false;
    };
    let slice = if crypto.is_some() {
      self.crypto_rows.as_mut()
    } else {
      self.rows.as_mut()
    };
    if let Some(entry) = slice.get_mut(pos) {
      *entry = blk;
      true
    } else {
      false
    }
  }

  /// Ensures blocks and rows exist for `[start..end)` before any frame acts.
  pub(crate) fn make_room(
    &mut self,
    needed: &mut Needed,
    state: Option<&RecvState>,
    crypto: Option<Level>,
    start: u64,
    end: u64,
  ) -> Result<(), NoMemory> {
    if start >= end || self.all_reserved {
      return Ok(());
    }
    let first_blk = start >> BLOCK_SHIFT;
    let last_blk = end.saturating_sub(1) >> BLOCK_SHIFT;
    let span = u64_to_usize(last_blk.saturating_sub(first_blk).saturating_add(1));
    let needed_blocks = match state {
      Some(st) if st.stored_blocks > 0 => (0..span)
        .filter(|&k| self.row_get(st, crypto, first_blk.saturating_add(k as u64)) == NONE)
        .count(),
      _ => span,
    };

    if crypto.is_some() {
      if !self.crypto_rows_ready {
        let entries = self.bounds.crypto_row_len.saturating_mul(3);
        self.crypto_rows.grow(entries, entries)?;
        self.crypto_rows.as_mut().fill(NONE);
        self.crypto_rows_ready = true;
      }
    } else if state.is_none_or(|st| st.row == NONE) && self.bounds.max_recv_streams > 0 {
      let next_rows = needed
        .rows
        .saturating_add(1)
        .min(self.bounds.max_recv_streams.saturating_sub(self.live_rows));
      let extra = next_rows.saturating_sub(self.fresh_rows.saturating_sub(self.live_rows));
      let need_fresh = self
        .fresh_rows
        .saturating_add(extra)
        .min(self.bounds.max_recv_streams);
      let row_len = self.bounds.stream_row_len;
      let need_entries = need_fresh.saturating_mul(row_len);
      if need_fresh > self.row_next.len() {
        let ample = self
          .row_next
          .len()
          .saturating_mul(2)
          .max(FIRST)
          .max(need_fresh)
          .min(self.bounds.max_recv_streams);
        self.row_next.grow(need_fresh, ample)?;
      }
      if need_entries > self.rows.len() {
        let ample_rows = self
          .rows
          .len()
          .checked_div(row_len)
          .unwrap_or(0)
          .saturating_mul(2)
          .max(FIRST)
          .max(need_fresh)
          .min(self.bounds.max_recv_streams);
        self
          .rows
          .grow(need_entries, ample_rows.saturating_mul(row_len))?;
      }
      needed.rows = next_rows;
    }

    if needed_blocks > 0 {
      let live = self.total_live_blocks();
      let next_blocks = needed
        .blocks
        .saturating_add(needed_blocks)
        .min(self.bounds.total_blocks_cap.saturating_sub(live));
      let extra = next_blocks.saturating_sub(self.fresh_blocks.saturating_sub(live));
      let need_fresh = self
        .fresh_blocks
        .saturating_add(extra)
        .min(self.bounds.total_blocks_cap);
      if need_fresh > self.block_next.len() {
        let ample = self
          .block_next
          .len()
          .saturating_mul(2)
          .max(FIRST)
          .max(need_fresh)
          .min(self.bounds.total_blocks_cap);
        self.block_next.grow(need_fresh, ample)?;
      }
      if need_fresh > self.blocks.len() {
        let ample = self
          .blocks
          .len()
          .saturating_mul(2)
          .max(FIRST)
          .max(need_fresh)
          .min(self.bounds.total_blocks_cap);
        self.blocks.grow(need_fresh, ample)?;
      }
      needed.blocks = next_blocks;
    }
    Ok(())
  }

  fn alloc_block_no_grow(&mut self, is_crypto: bool) -> Option<u32> {
    let over = if is_crypto {
      self.live_crypto_blocks >= self.bounds.crypto_blocks_cap
    } else {
      self.live_stream_blocks >= self.bounds.stream_blocks_cap
    };
    if over {
      return None;
    }
    let idx = if self.free_block != NONE {
      let i = usize::try_from(self.free_block).ok()?;
      self.free_block = *self.block_next.as_slice().get(i)?;
      i
    } else if self.fresh_blocks < self.blocks.len() && self.fresh_blocks < self.block_next.len() {
      let i = self.fresh_blocks;
      self.fresh_blocks = self.fresh_blocks.saturating_add(1);
      i
    } else {
      return None;
    };
    let idx_u32 = u32::try_from(idx).ok()?;
    self.blocks.as_mut().get_mut(idx)?.clear_bits();
    if is_crypto {
      self.live_crypto_blocks = self.live_crypto_blocks.saturating_add(1);
    } else {
      self.live_stream_blocks = self.live_stream_blocks.saturating_add(1);
    }
    Some(idx_u32)
  }

  fn free_block(&mut self, idx: u32, is_crypto: bool) {
    if let Ok(i) = usize::try_from(idx)
      && let Some(slot) = self.block_next.as_mut().get_mut(i)
    {
      *slot = self.free_block;
      self.free_block = idx;
      if is_crypto {
        self.live_crypto_blocks = self.live_crypto_blocks.saturating_sub(1);
      } else {
        self.live_stream_blocks = self.live_stream_blocks.saturating_sub(1);
      }
    }
  }

  fn alloc_row_no_grow(&mut self) -> Option<u32> {
    let row_len = self.bounds.stream_row_len;
    let (idx, is_fresh) = if self.free_row != NONE {
      let i = usize::try_from(self.free_row).ok()?;
      self.free_row = *self.row_next.as_slice().get(i)?;
      (i, false)
    } else if self.fresh_rows < self.row_next.len()
      && self.fresh_rows.saturating_add(1).saturating_mul(row_len) <= self.rows.len()
    {
      let i = self.fresh_rows;
      self.fresh_rows = self.fresh_rows.saturating_add(1);
      (i, true)
    } else {
      return None;
    };
    let idx_u32 = u32::try_from(idx).ok()?;
    if is_fresh {
      let base = idx.saturating_mul(row_len);
      self
        .rows
        .as_mut()
        .get_mut(base..base.saturating_add(row_len))?
        .fill(NONE);
    }
    self.live_rows = self.live_rows.saturating_add(1);
    Some(idx_u32)
  }

  fn free_row(&mut self, row: u32) {
    if let Ok(i) = usize::try_from(row)
      && let Some(slot) = self.row_next.as_mut().get_mut(i)
    {
      *slot = self.free_row;
      self.free_row = row;
      self.live_rows = self.live_rows.saturating_sub(1);
    }
  }

  /// Stores `data` starting at `offset` (skipping `< state.ready`) and advances `state.ready`.
  ///
  /// Returns `false` if a required row or block slot was missing.
  pub(crate) fn store_slice(
    &mut self,
    state: &mut RecvState,
    crypto: Option<Level>,
    offset: u64,
    data: &[u8],
  ) -> bool {
    let start = offset.max(state.ready);
    let frame_end = offset.saturating_add(data.len() as u64);
    if start >= frame_end {
      return true;
    }
    let Some(mut rem) = data.get(u64_to_usize(start.saturating_sub(offset))..) else {
      return true;
    };
    if state.stored_blocks == 0 {
      state.row_base_blk = state.read >> BLOCK_SHIFT;
      state.row_head = 0;
    }
    let is_crypto = crypto.is_some();
    let mut cursor = start;
    while !rem.is_empty() {
      let blk_num = cursor >> BLOCK_SHIFT;
      let off_in_blk = (cursor & BLOCK_MASK) as usize;
      let take = BLOCK_SIZE.saturating_sub(off_in_blk).min(rem.len());
      let Some((chunk, rest)) = rem.split_at_checked(take) else {
        break;
      };
      if !is_crypto && state.row == NONE {
        let Some(r) = self.alloc_row_no_grow() else {
          self.advance_ready(state, crypto);
          return false;
        };
        state.row = r;
        state.row_base_blk = state.read >> BLOCK_SHIFT;
        state.row_head = 0;
      }
      let mut blk_idx = self.row_get(state, crypto, blk_num);
      if blk_idx == NONE {
        let Some(new_blk) = self.alloc_block_no_grow(is_crypto) else {
          self.advance_ready(state, crypto);
          return false;
        };
        if !self.row_set(state, crypto, blk_num, new_blk) {
          self.free_block(new_blk, is_crypto);
          self.advance_ready(state, crypto);
          return false;
        }
        state.stored_blocks = state.stored_blocks.saturating_add(1);
        blk_idx = new_blk;
      }
      if let Ok(i) = usize::try_from(blk_idx)
        && let Some(stored) = self.blocks.as_mut().get_mut(i)
      {
        stored.write_slice(off_in_blk, chunk);
      } else {
        self.advance_ready(state, crypto);
        return false;
      }
      cursor = cursor.saturating_add(take as u64);
      rem = rest;
    }
    self.advance_ready(state, crypto);
    true
  }

  /// Advances `state.ready` across contiguous present octets word-by-word.
  pub(crate) fn advance_ready(&self, state: &mut RecvState, crypto: Option<Level>) {
    while state.stored_blocks > 0 && state.final_size.is_none_or(|fs| state.ready < fs) {
      let blk_idx = self.row_get(state, crypto, state.ready >> BLOCK_SHIFT);
      let Some(stored) = usize::try_from(blk_idx)
        .ok()
        .and_then(|i| self.blocks.as_slice().get(i))
      else {
        break;
      };
      let off = (state.ready & BLOCK_MASK) as usize;
      let mut adv = stored.contiguous_from(off);
      if let Some(fs) = state.final_size {
        adv = adv.min(u64_to_usize(fs.saturating_sub(state.ready)));
      }
      if adv == 0 {
        break;
      }
      state.ready = state.ready.saturating_add(adv as u64);
      if off.saturating_add(adv) < BLOCK_SIZE {
        break;
      }
    }
  }

  /// Returns the first contiguous unread slice `[state.read .. ready_in_block)`.
  pub(crate) fn peek_ready(&self, state: &RecvState, crypto: Option<Level>) -> Option<&[u8]> {
    if state.read >= state.ready {
      return None;
    }
    let blk_num = state.read >> BLOCK_SHIFT;
    let blk_idx = self.row_get(state, crypto, blk_num);
    if blk_idx == NONE {
      return None;
    }
    let stored = self.blocks.as_slice().get(usize::try_from(blk_idx).ok()?)?;
    let blk_off = (state.read & BLOCK_MASK) as usize;
    let avail_end = state.ready.min(blk_num.saturating_add(1) << BLOCK_SHIFT);
    let len = usize::try_from(avail_end.saturating_sub(state.read)).ok()?;
    stored.octets.get(blk_off..blk_off.saturating_add(len))
  }

  /// Frees every stored block at or below `state.read`, returning the stream's row when empty.
  pub(crate) fn free_before_read(&mut self, state: &mut RecvState, crypto: Option<Level>) {
    let target_blk = state.read >> BLOCK_SHIFT;
    let is_crypto = crypto.is_some();
    let row_len = if is_crypto {
      self.bounds.crypto_row_len
    } else {
      self.bounds.stream_row_len
    };
    while state.row_base_blk < target_blk && state.stored_blocks > 0 {
      let cur_blk = state.row_base_blk;
      let blk_idx = self.row_get(state, crypto, cur_blk);
      if blk_idx != NONE {
        let _ = self.row_set(state, crypto, cur_blk, NONE);
        self.free_block(blk_idx, is_crypto);
        state.stored_blocks = state.stored_blocks.saturating_sub(1);
      }
      state.row_base_blk = state.row_base_blk.saturating_add(1);
      let next_head = state.row_head.saturating_add(1);
      state.row_head = if next_head >= row_len { 0 } else { next_head };
    }
    if state.stored_blocks > 0
      && state.read == state.ready
      && state.read >= state.highest
      && state.row_base_blk == target_blk
    {
      let blk_idx = self.row_get(state, crypto, target_blk);
      if blk_idx != NONE {
        let _ = self.row_set(state, crypto, target_blk, NONE);
        self.free_block(blk_idx, is_crypto);
        state.stored_blocks = state.stored_blocks.saturating_sub(1);
      }
    }
    if state.stored_blocks == 0 {
      state.row_base_blk = target_blk;
      state.row_head = 0;
      if !is_crypto && state.row != NONE {
        let r = state.row;
        state.row = NONE;
        self.free_row(r);
      }
    }
  }

  /// Frees every stored block (and row, for regular streams) held by `state`.
  pub(crate) fn free_all(&mut self, state: &mut RecvState, crypto: Option<Level>) {
    if state.stored_blocks > 0 {
      let is_crypto = crypto.is_some();
      let row_len = if is_crypto {
        self.bounds.crypto_row_len
      } else {
        self.bounds.stream_row_len
      };
      let base = match crypto {
        Some(lvl) if self.crypto_rows_ready => Some(lvl.index().saturating_mul(row_len)),
        None if state.row != NONE => usize::try_from(state.row)
          .ok()
          .map(|r| r.saturating_mul(row_len)),
        _ => None,
      };
      if let Some(base) = base
        && row_len > 0
      {
        let mut remaining = state.stored_blocks;
        let mut idx = if state.row_head < row_len {
          state.row_head
        } else {
          0
        };
        for _ in 0..row_len {
          let pos = base.saturating_add(idx);
          let slice = if is_crypto {
            self.crypto_rows.as_mut()
          } else {
            self.rows.as_mut()
          };
          let blk = slice
            .get_mut(pos)
            .map(|s| core::mem::replace(s, NONE))
            .unwrap_or(NONE);
          if blk != NONE {
            self.free_block(blk, is_crypto);
            remaining = remaining.saturating_sub(1);
            if remaining == 0 {
              break;
            }
          }
          idx = idx.saturating_add(1);
          if idx >= row_len {
            idx = 0;
          }
        }
      }
      state.stored_blocks = 0;
    }
    if crypto.is_none() && state.row != NONE {
      let r = state.row;
      state.row = NONE;
      self.free_row(r);
    }
    state.row_base_blk = state.read >> BLOCK_SHIFT;
    state.row_head = 0;
  }

  /// Releases backing blocks and rows for each sub-pool that currently holds
  /// nothing, resetting its free list and fresh counter. Pre-reserved pools
  /// remain allocated. Returns `true` if any backing memory was freed.
  pub(crate) fn rest(&mut self) -> bool {
    let mut released = false;
    if self.total_live_blocks() == 0 {
      let before = self.blocks.len().saturating_add(self.block_next.len());
      self.blocks.release();
      self.block_next.release();
      self.free_block = NONE;
      self.fresh_blocks = 0;
      if self.blocks.len().saturating_add(self.block_next.len()) < before {
        released = true;
      }
    }
    if self.live_rows == 0 {
      let before = self.rows.len().saturating_add(self.row_next.len());
      self.rows.release();
      self.row_next.release();
      self.free_row = NONE;
      self.fresh_rows = 0;
      if self.rows.len().saturating_add(self.row_next.len()) < before {
        released = true;
      }
    }
    if self.live_crypto_blocks == 0 && !self.all_reserved {
      let before = self.crypto_rows.len();
      self.crypto_rows.release();
      self.crypto_rows_ready = false;
      if self.crypto_rows.len() < before {
        released = true;
      }
    }
    released
  }

  /// Verifies that every row currently on the free list is completely empty (`NONE`).
  #[cfg(feature = "simulation")]
  pub(crate) fn check_free_rows_empty(&self) -> bool {
    let row_len = self.bounds.stream_row_len;
    let mut cur = self.free_row;
    let mut steps = 0usize;
    while cur != NONE {
      if steps >= self.fresh_rows {
        return false;
      }
      let Ok(i) = usize::try_from(cur) else {
        return false;
      };
      let base = i.saturating_mul(row_len);
      let Some(slice) = self.rows.as_slice().get(base..base.saturating_add(row_len)) else {
        return false;
      };
      if slice.iter().any(|&slot| slot != NONE) {
        return false;
      }
      let Some(&next) = self.row_next.as_slice().get(i) else {
        return false;
      };
      cur = next;
      steps = steps.saturating_add(1);
    }
    true
  }
}
