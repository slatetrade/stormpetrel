//! Outbound `STREAM`, `CRYPTO`, and `DATAGRAM` queueing and packet writing
//! for [`Streams`](super::Streams).

use std::alloc::Allocator;

use crate::{
  limits::HANDSHAKE_MAX_ITEMS,
  stream::{
    send::{
      MAX_CRYPTO_ITEM_LEN, MAX_STREAM_ITEM_LEN, MIN_NEW_FRAME_ROOM, crypto_frame_len,
      encode_crypto_frame_slices, encode_stream_frame_single, encode_stream_frame_slices,
      max_crypto_payload, max_stream_payload, stream_frame_len,
    },
    types::{
      CryptoError, DatagramError, Held, Item, Level, NONE, SendError, StreamId, crypto_level,
      crypto_place,
    },
  },
  varint,
};

#[cfg(feature = "simulation")]
use crate::simulation::{MARK_STREAM_DATAGRAM_DROPPED_OVERSIZED, MARK_STREAM_RETRANSMIT_WRITTEN};

use super::{MAX_COALESCED_PICKS, Streams};

impl<B: AsRef<[u8]>, A: Allocator> Streams<B, A> {
  /// The places that the queue of Data needs so that everything that lives could wait there at
  /// once: live stream items, one end for each live stream, live Data CRYPTO items, and `more`
  /// new ones.
  fn data_places(&self, more: usize) -> usize {
    self
      .live_data_items
      .saturating_add(self.live_streams())
      .saturating_add(self.crypto.get(Level::Data).live_items)
      .saturating_add(more)
  }

  /// Hands `octets` to `stream` all-or-nothing. Each chunk consumes an item, so
  /// callers producing many tiny pieces should gather them first.
  ///
  /// After a refusal no event is armed: ask [`send_room`](Self::send_room). It
  /// says how much there is, and at nothing it arms the event.
  pub(crate) fn send(&mut self, stream: StreamId, octets: B) -> Result<(), (B, SendError)> {
    let Some(place) = self.stores.find(stream, self.is_client) else {
      return Err((octets, SendError::InvalidState));
    };
    let Some((_, s)) = self.stores.get(place) else {
      return Err((octets, SendError::InvalidState));
    };
    if !s.can_accept_send() {
      return Err((octets, SendError::InvalidState));
    }
    let (queued_end, peer_max) = (s.queued_end, s.peer_max_data);
    let raw_len = octets.as_ref().len();
    if raw_len == 0 {
      return Ok(());
    }
    let Ok(len_u32) = u32::try_from(raw_len) else {
      return Err((octets, SendError::Held(Held::Memory)));
    };
    let len_u64 = u64::from(len_u32);
    let Some(next_end) = queued_end
      .checked_add(len_u64)
      .filter(|&e| e <= varint::MAX && e <= peer_max)
    else {
      return Err((octets, SendError::Held(Held::Stream)));
    };
    if self.conn_send_used.saturating_add(len_u64) > self.peer_max_data {
      return Err((octets, SendError::Held(Held::Connection)));
    }
    if self.chunks.stream_chunks_used() >= self.limits.max_chunks()
      || self.chunks.send_octets_used().saturating_add(len_u64) > self.limits.max_send_octets()
    {
      return Err((octets, SendError::Held(Held::Memory)));
    }
    let chunk_idx = match self.chunks.alloc(place, queued_end, len_u32, octets) {
      Ok(i) => i,
      Err((b, _)) => return Err((b, SendError::NoMemory)),
    };
    let Some((_, s)) = self.stores.get_mut(place) else {
      let _ = self.chunks.free(chunk_idx);
      return Ok(());
    };
    s.queued_end = next_end;
    s.open_octets = s.open_octets.saturating_add(len_u64);
    s.refs = s.refs.saturating_add(1);
    if s.unsent_head == NONE {
      s.unsent_head = chunk_idx;
    }
    let old_tail = core::mem::replace(&mut s.unsent_tail, chunk_idx);
    if old_tail != NONE
      && let Some(prev) = self.chunks.get_mut(old_tail)
    {
      prev.next = chunk_idx;
    }
    self.conn_send_used = self.conn_send_used.saturating_add(len_u64);
    self.ranks.enqueue(place, &mut self.stores);
    Ok(())
  }

  pub(crate) fn write_crypto(&mut self, level: Level, octets: B) -> Result<(), (B, CryptoError)> {
    let c_copy = *self.crypto.get(level);
    if c_copy.discarded {
      return Err((octets, CryptoError::Discarded));
    }
    let raw_len = octets.as_ref().len();
    if raw_len == 0 {
      return Ok(());
    }
    let Ok(len_u32) = u32::try_from(raw_len) else {
      return Err((octets, CryptoError::NoMemory));
    };
    let len_u64 = u64::from(len_u32);
    let Some(next_end) = c_copy
      .send_queued_end
      .checked_add(len_u64)
      .filter(|&e| e <= varint::MAX)
    else {
      return Err((octets, CryptoError::NoMemory));
    };
    let chunk_idx =
      match self
        .chunks
        .alloc(crypto_place(level), c_copy.send_queued_end, len_u32, octets)
      {
        Ok(i) => i,
        Err((b, _)) => return Err((b, CryptoError::NoMemory)),
      };
    let c = self.crypto.get_mut(level);
    c.send_queued_end = next_end;
    c.open_octets = c.open_octets.saturating_add(len_u64);
    if c.unsent_head == NONE {
      c.unsent_head = chunk_idx;
    }
    let old_tail = core::mem::replace(&mut c.unsent_tail, chunk_idx);
    if old_tail != NONE
      && let Some(prev) = self.chunks.get_mut(old_tail)
    {
      prev.next = chunk_idx;
    }
    Ok(())
  }

  pub(crate) fn send_datagram(
    &mut self,
    octets: B,
    max_empty_packet: usize,
  ) -> Result<(), (B, DatagramError)> {
    self.datagrams.push(
      octets,
      self.peer_initial.max_datagram_frame_size,
      max_empty_packet,
    )
  }

  pub(crate) fn write_datagram(&mut self, out: &mut [u8], max_empty_packet: usize) -> usize {
    #[cfg(feature = "simulation")]
    let before = self.datagrams.dropped();
    let written = self.datagrams.write(
      out,
      self.peer_initial.max_datagram_frame_size,
      max_empty_packet,
    );
    #[cfg(feature = "simulation")]
    if self.datagrams.dropped() > before {
      self.marks |= MARK_STREAM_DATAGRAM_DROPPED_OVERSIZED;
    }
    written
  }

  // ── Octet Frame Writing ────────────────────────────────────────────────────

  pub(crate) fn write_again(
    &mut self,
    level: Level,
    out: &mut [u8],
    mut item: impl FnMut(Item) -> bool,
  ) -> usize {
    let mut pos = 0usize;
    while let Some(front) = self.wait.front(level) {
      let rem = out.len().saturating_sub(pos);
      match front {
        Item::Octets { chunk, at, len } => {
          let Some(meta) = self.chunks.get(chunk).copied() else {
            let _ = self.wait.pop(level);
            continue;
          };
          let offset = meta.at.saturating_add(u64::from(at));
          let len_usize = usize::from(len);
          if let Some(lvl) = crypto_level(meta.stream) {
            if self.crypto.get(lvl).discarded {
              let _ = self.wait.pop(level);
              continue;
            }
            if crypto_frame_len(offset, len_usize) > rem || !item(front) {
              break;
            }
            let _ = self.wait.pop(level);
            if let Some(dst) = out.get_mut(pos..)
              && let Some(n) = encode_crypto_frame_slices(
                offset,
                len_usize,
                &[(chunk, at, len)],
                &self.chunks,
                dst,
              )
            {
              pos = pos.saturating_add(n);
            }
            continue;
          }
          let Some((id, s)) = self.stores.get(meta.stream) else {
            let _ = self.wait.pop(level);
            self.ack_stream_octets(meta.stream, chunk, len);
            continue;
          };
          if s.reset_code.is_some() || s.send_ended {
            let _ = self.wait.pop(level);
            self.ack_stream_octets(meta.stream, chunk, len);
            continue;
          }
          if stream_frame_len(id.get(), offset, len_usize) > rem || !item(front) {
            break;
          }
          let _ = self.wait.pop(level);
          if let Some(dst) = out.get_mut(pos..)
            && let Some(n) = encode_stream_frame_slices(
              id.get(),
              offset,
              false,
              len_usize,
              &[(chunk, at, len)],
              &self.chunks,
              dst,
            )
          {
            pos = pos.saturating_add(n);
          }
        }
        Item::End(place) => {
          let Some((id, s)) = self.stores.get(place) else {
            let _ = self.wait.pop(level);
            continue;
          };
          if s.reset_code.is_some() || s.send_ended {
            let _ = self.wait.pop(level);
            if let Some((_, s)) = self.stores.get_mut(place) {
              s.refs = s.refs.saturating_sub(1);
            }
            self.maybe_reclaim(place);
            continue;
          }
          let offset = s.sent_end;
          if stream_frame_len(id.get(), offset, 0) > rem || !item(front) {
            break;
          }
          let _ = self.wait.pop(level);
          if let Some(dst) = out.get_mut(pos..)
            && let Some(n) =
              encode_stream_frame_slices(id.get(), offset, true, 0, &[], &self.chunks, dst)
          {
            pos = pos.saturating_add(n);
          }
        }
        _ => {
          let _ = self.wait.pop(level);
        }
      }
    }
    #[cfg(feature = "simulation")]
    if pos > 0 {
      self.marks |= MARK_STREAM_RETRANSMIT_WRITTEN;
    }
    pos
  }

  fn pick_unsent_slices(
    &mut self,
    cur: &mut u32,
    sent_end: &mut u64,
    max_payload: usize,
    item_cap: usize,
    item_budget: usize,
    item: &mut impl FnMut(Item) -> bool,
  ) -> ([(u32, u32, u16); MAX_COALESCED_PICKS], usize, usize, bool) {
    let mut picks = [(0u32, 0u32, 0u16); MAX_COALESCED_PICKS];
    let limit = MAX_COALESCED_PICKS.min(item_budget);
    let (mut pick_len, mut total, mut refused) = (0usize, 0usize, false);
    while pick_len < limit && total < max_payload && *cur != NONE {
      let Some(meta) = self.chunks.get(*cur).copied() else {
        break;
      };
      let avail = usize::try_from(meta.len.saturating_sub(meta.sent)).unwrap_or(0);
      if avail == 0 {
        *cur = meta.next;
        continue;
      }
      let take = avail.min(item_cap).min(max_payload.saturating_sub(total));
      let Ok(take_u16) = u16::try_from(take) else {
        break;
      };
      if take == 0
        || !item(Item::Octets {
          chunk: *cur,
          at: meta.sent,
          len: take_u16,
        })
      {
        refused = take > 0;
        break;
      }
      if let Some(slot) = picks.get_mut(pick_len) {
        *slot = (*cur, meta.sent, take_u16);
        pick_len = pick_len.saturating_add(1);
      }
      total = total.saturating_add(take);
      *sent_end = sent_end.saturating_add(take as u64);
      let done = self.chunks.get_mut(*cur).is_some_and(|m| {
        m.sent = m.sent.saturating_add(u32::from(take_u16));
        m.sent >= m.len
      });
      if done {
        *cur = meta.next;
      }
    }
    (picks, pick_len, total, refused)
  }

  pub(crate) fn write_new(
    &mut self,
    level: Level,
    out: &mut [u8],
    mut item: impl FnMut(Item) -> bool,
  ) -> usize {
    let mut pos = 0usize;
    while self.can_write_crypto_new(level) {
      let c = *self.crypto.get(level);
      let budget = HANDSHAKE_MAX_ITEMS.saturating_sub(c.live_items);
      let more = MAX_COALESCED_PICKS.min(budget);
      let need_wait = if level == Level::Data {
        self.data_places(more)
      } else {
        c.live_items.saturating_add(more)
      };
      if self.wait.ensure_cap(level, need_wait).is_err() {
        break;
      }
      let max_pay = max_crypto_payload(c.send_sent_end, out.len().saturating_sub(pos));
      let unsent = c.send_queued_end.saturating_sub(c.send_sent_end);
      if max_pay == 0 || (max_pay < MIN_NEW_FRAME_ROOM && unsent > (max_pay as u64)) {
        break;
      }
      let (mut cur, mut next_end) = (c.unsent_head, c.send_sent_end);
      let (picks, plen, total, refused) = self.pick_unsent_slices(
        &mut cur,
        &mut next_end,
        max_pay,
        MAX_CRYPTO_ITEM_LEN,
        budget,
        &mut item,
      );
      if plen == 0 {
        return pos;
      }
      let cs = self.crypto.get_mut(level);
      cs.unsent_head = cur;
      if cur == NONE {
        cs.unsent_tail = NONE;
      }
      cs.send_sent_end = next_end;
      cs.live_items = cs.live_items.saturating_add(plen);
      if let Some(dst) = out.get_mut(pos..)
        && let Some(n) = encode_crypto_frame_slices(
          c.send_sent_end,
          total,
          picks.get(..plen).unwrap_or(&[]),
          &self.chunks,
          dst,
        )
      {
        pos = pos.saturating_add(n);
      }
      if refused {
        return pos;
      }
    }
    if level != Level::Data {
      return pos;
    }
    while self.can_write_stream_new() {
      let Some((rank, place)) = self.ranks.front() else {
        break;
      };
      if !self.wait.is_at_bound(Level::Data) {
        let places = self.data_places(MAX_COALESCED_PICKS);
        if self.wait.ensure_cap(Level::Data, places).is_err() {
          break;
        }
      }
      let Some((id, unsent_head, sent_end, queued_end, finish_called, end_sent, turns)) =
        self.stores.get(place).map(|(id, s)| {
          (
            id,
            s.unsent_head,
            s.sent_end,
            s.queued_end,
            s.finish_called,
            s.end_sent,
            s.rank_links.turns,
          )
        })
      else {
        self.ranks.remove(place, &mut self.stores);
        continue;
      };
      let rem = out.len().saturating_sub(pos);
      if unsent_head == NONE {
        if finish_called && !end_sent {
          if stream_frame_len(id.get(), sent_end, 0) > rem || !item(Item::End(place)) {
            break;
          }
          if let Some((_, s)) = self.stores.get_mut(place) {
            s.end_sent = true;
            s.refs = s.refs.saturating_add(1);
          }
          if let Some(dst) = out.get_mut(pos..)
            && let Some(n) =
              encode_stream_frame_slices(id.get(), sent_end, true, 0, &[], &self.chunks, dst)
          {
            pos = pos.saturating_add(n);
          }
        }
        self.ranks.remove(place, &mut self.stores);
        continue;
      }
      let budget = self.limits.max_items().saturating_sub(self.live_data_items);
      if budget == 0 {
        break;
      }
      let max_pay = max_stream_payload(id.get(), sent_end, rem);
      let unsent = queued_end.saturating_sub(sent_end);
      if max_pay == 0 || (max_pay < MIN_NEW_FRAME_ROOM && unsent > (max_pay as u64)) {
        break;
      }

      // Single-chunk fast path: avoids zeroing the 32-slot coalescing array
      // when the head chunk satisfies the frame on its own (emitting one or
      // more <= MAX_STREAM_ITEM_LEN items from one contiguous chunk slice).
      let head_single = self.chunks.get(unsent_head).and_then(|m| {
        let avail = usize::try_from(m.len.saturating_sub(m.sent)).unwrap_or(0);
        if avail > 0 && (avail >= max_pay || m.next == NONE) {
          Some((m.sent, avail.min(max_pay), m.next))
        } else {
          None
        }
      });
      if let Some((start_at, want, next_chunk)) = head_single {
        let limit = MAX_COALESCED_PICKS.min(budget);
        let (mut total, mut plen, mut refused) = (0usize, 0usize, false);
        let mut cursor_at = start_at;
        while plen < limit && total < want {
          let piece = MAX_STREAM_ITEM_LEN.min(want.saturating_sub(total));
          let Ok(piece_u16) = u16::try_from(piece) else {
            break;
          };
          if !item(Item::Octets {
            chunk: unsent_head,
            at: cursor_at,
            len: piece_u16,
          }) {
            refused = true;
            break;
          }
          cursor_at = cursor_at.saturating_add(u32::from(piece_u16));
          total = total.saturating_add(piece);
          plen = plen.saturating_add(1);
        }
        if plen == 0 {
          break;
        }
        let done = self.chunks.get_mut(unsent_head).is_some_and(|m| {
          m.sent = cursor_at;
          m.sent >= m.len
        });
        let cur = if done { next_chunk } else { unsent_head };
        let next_end = sent_end.saturating_add(total as u64);
        self.live_data_items = self.live_data_items.saturating_add(plen);
        let mut fin = false;
        if !refused && cur == NONE && finish_called && !end_sent {
          if item(Item::End(place)) {
            fin = true;
          } else {
            refused = true;
          }
        }
        let added_refs = (plen as u32).saturating_add(u32::from(fin));
        let still_new = self.stores.get_mut(place).is_some_and(|(_, s)| {
          s.unsent_head = cur;
          if cur == NONE {
            s.unsent_tail = NONE;
          }
          s.sent_end = next_end;
          s.refs = s.refs.saturating_add(added_refs);
          if fin {
            s.end_sent = true;
          }
          s.has_new_to_send()
        });
        if let Some(dst) = out.get_mut(pos..)
          && let Some(n) = encode_stream_frame_single(
            id.get(),
            sent_end,
            fin,
            (unsent_head, start_at, total),
            &self.chunks,
            dst,
          )
        {
          pos = pos.saturating_add(n);
        }
        if !still_new {
          self.ranks.remove(place, &mut self.stores);
        } else if turns {
          self.ranks.rotate_front(rank, &mut self.stores);
        }
        if refused {
          break;
        }
        continue;
      }

      let (mut cur, mut next_end) = (unsent_head, sent_end);
      let (picks, plen, total, mut refused) = self.pick_unsent_slices(
        &mut cur,
        &mut next_end,
        max_pay,
        MAX_STREAM_ITEM_LEN,
        budget,
        &mut item,
      );
      if plen == 0 {
        break;
      }
      self.live_data_items = self.live_data_items.saturating_add(plen);
      let mut fin = false;
      if !refused && cur == NONE && finish_called && !end_sent {
        if item(Item::End(place)) {
          fin = true;
        } else {
          refused = true;
        }
      }
      let added_refs = (plen as u32).saturating_add(u32::from(fin));
      let still_new = self.stores.get_mut(place).is_some_and(|(_, s)| {
        s.unsent_head = cur;
        if cur == NONE {
          s.unsent_tail = NONE;
        }
        s.sent_end = next_end;
        s.refs = s.refs.saturating_add(added_refs);
        if fin {
          s.end_sent = true;
        }
        s.has_new_to_send()
      });
      if let Some(dst) = out.get_mut(pos..)
        && let Some(n) = encode_stream_frame_slices(
          id.get(),
          sent_end,
          fin,
          total,
          picks.get(..plen).unwrap_or(&[]),
          &self.chunks,
          dst,
        )
      {
        pos = pos.saturating_add(n);
      }
      if !still_new {
        self.ranks.remove(place, &mut self.stores);
      } else if turns {
        self.ranks.rotate_front(rank, &mut self.stores);
      }
      if refused {
        break;
      }
    }
    pos
  }
}
