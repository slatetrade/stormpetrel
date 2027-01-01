//! Inbound stream/CRYPTO frame handling, reassembly reads, and simulation
//! inspection helpers for [`Streams`](super::Streams).

use std::alloc::Allocator;

use crate::{
  error::{NoMemory, TransportError},
  frame::{
    CryptoFrame, DataBlockedFrame, MAX_STREAMS_LIMIT, MaxDataFrame, MaxStreamDataFrame,
    MaxStreamsFrame, ResetStreamFrame, StopSendingFrame, StreamDataBlockedFrame, StreamDir,
    StreamFrame, StreamsBlockedFrame,
  },
  stream::{
    Needed,
    types::{Consumed, CryptoPiece, Level, Piece, StreamId, StreamKind, make_place},
  },
  varint,
};

#[cfg(feature = "simulation")]
use crate::{
  limits::HANDSHAKE_MAX_ITEMS,
  simulation::{
    Broken, Hasher, MARK_STREAM_FIN_BEFORE_LAST_BYTES, MARK_STREAM_PEER_IMPLICIT_OPEN,
    MARK_STREAM_RESET_CREDITS_WINDOW, MARK_STREAMS_PLUS_BLOCKED_FORCED_WINDOW,
  },
};

use super::{EVT_OPENED, EVT_RESET, EVT_STOPPED, EVT_STREAM_ROOM, StreamEntry, Streams};
#[cfg(test)]
use super::{NONE, StreamSnapshot};
#[cfg(test)]
use crate::stream::types::Item;

impl<B, A: Allocator> Streams<B, A> {
  // ── Inbound Pre-Reservation & Stream Resolution ────────────────────────────

  pub(crate) fn make_room_peer_stream(
    &mut self,
    needed: &mut Needed,
    stream: StreamId,
  ) -> Result<(), NoMemory> {
    let kind = StreamKind::of_id(stream, self.is_client);
    let (dir, seq) = (kind.dir(), stream.index());
    if kind.is_local()
      || seq >= *self.peer_advertised_streams.get(dir)
      || seq < *self.next_peer_seq.get(dir)
    {
      return Ok(());
    }
    let count = usize::try_from(
      seq
        .saturating_sub(*self.next_peer_seq.get(dir))
        .saturating_add(1),
    )
    .map_err(|_| NoMemory)?;
    if let Some(st) = self.stores.by_kind.get_mut(kind.as_usize()) {
      st.ensure_places(count)?;
    }
    let (next_bidi, next_uni) = match dir {
      StreamDir::Bidi => (needed.peer_bidi.max(count), needed.peer_uni),
      StreamDir::Uni => (needed.peer_bidi, needed.peer_uni.max(count)),
    };
    let total_after = self
      .live_streams()
      .saturating_add(next_bidi)
      .saturating_add(next_uni);
    self.control.ensure_for_streams(total_after)?;
    needed.peer_bidi = next_bidi;
    needed.peer_uni = next_uni;
    Ok(())
  }

  /// Pre-reserves stream slots, control-ring room, and receive reassembly
  /// blocks for one `STREAM` frame before pass 2 runs.
  ///
  /// A frame beyond the limit that the peer has been told gets no place; if a
  /// frame in front of it in the same packet raises the limit, it may end as
  /// `InternalError`.
  pub(crate) fn make_room(
    &mut self,
    needed: &mut Needed,
    stream: StreamId,
    offset: u64,
    len: usize,
  ) -> Result<(), NoMemory> {
    let kind = StreamKind::of_id(stream, self.is_client);
    if !kind.can_recv() {
      return Ok(());
    }
    self.make_room_peer_stream(needed, stream)?;
    self.control.ensure_for_streams(
      self
        .live_streams()
        .saturating_add(needed.peer_bidi)
        .saturating_add(needed.peer_uni),
    )?;
    let Some(end) = (len > 0).then(|| offset.checked_add(len as u64)).flatten() else {
      return Ok(());
    };
    if end > varint::MAX {
      return Ok(());
    }
    if let Some(place) = self.stores.find(stream, self.is_client) {
      let Some((_, s)) = self.stores.get(place) else {
        return Ok(());
      };
      if s.recv_ended
        || s.stopped_locally
        || end > s.recv_max_data
        || self
          .conn_recv_highest
          .saturating_add(end.saturating_sub(s.recv.highest))
          > self.conn_recv_max_data
      {
        return Ok(());
      }
      return self
        .recv_pool
        .make_room(needed, Some(&s.recv), None, offset.max(s.recv.read), end);
    }
    let (dir, seq) = (kind.dir(), stream.index());
    if kind.is_local()
      || seq >= *self.peer_advertised_streams.get(dir)
      || seq < *self.next_peer_seq.get(dir)
      || end > self.limits.stream_window()
      || self.conn_recv_highest.saturating_add(end) > self.conn_recv_max_data
    {
      return Ok(());
    }
    self.recv_pool.make_room(needed, None, None, offset, end)
  }

  pub(crate) fn make_room_crypto(
    &mut self,
    needed: &mut Needed,
    level: Level,
    offset: u64,
    len: usize,
  ) -> Result<(), NoMemory> {
    let c = *self.crypto.get(level);
    let Some(end) = (!c.discarded && !c.recv_ended && len > 0)
      .then(|| offset.checked_add(len as u64))
      .flatten()
    else {
      return Ok(());
    };
    if end > varint::MAX || end.saturating_sub(c.recv.read) > self.limits.max_crypto_octets() {
      return Ok(());
    }
    self.recv_pool.make_room(
      needed,
      Some(&c.recv),
      Some(level),
      offset.max(c.recv.read),
      end,
    )
  }

  fn resolve_stream(
    &mut self,
    stream: StreamId,
    need_send: bool,
    need_recv: bool,
  ) -> Result<Option<u32>, TransportError> {
    let kind = StreamKind::of_id(stream, self.is_client);
    if (need_send && !kind.can_send()) || (need_recv && !kind.can_recv()) {
      return Err(TransportError::StreamStateError);
    }
    let (dir, seq) = (kind.dir(), stream.index());
    if kind.is_local() {
      if seq >= *self.next_local_seq.get(dir) {
        return Err(TransportError::StreamStateError);
      }
      return Ok(self.stores.find(stream, self.is_client));
    }
    if seq >= *self.peer_advertised_streams.get(dir) {
      return Err(TransportError::StreamLimitError);
    }
    if seq >= *self.next_peer_seq.get(dir) {
      let implicit = seq > *self.next_peer_seq.get(dir);
      let (send_init, recv_win) = (self.initial_send_window(kind), self.limits.stream_window());
      let mut k = *self.next_peer_seq.get(dir);
      while k <= seq {
        let id =
          StreamId::from_parts(k, !self.is_client, dir).ok_or(TransportError::StreamLimitError)?;
        let slot = self
          .stores
          .by_kind
          .get_mut(kind.as_usize())
          .and_then(|st| st.insert(id, StreamEntry::new(kind, send_init, recv_win)))
          .ok_or(TransportError::InternalError)?;
        if kind.can_send() {
          self.open_sends = self.open_sends.saturating_add(1);
        }
        self.raise_event(make_place(kind, slot), EVT_OPENED);
        k = k.saturating_add(1);
      }
      *self.next_peer_seq.get_mut(dir) = seq.saturating_add(1);
      self.maybe_advertise_peer_streams(dir);
      #[cfg(feature = "simulation")]
      if implicit {
        self.marks |= MARK_STREAM_PEER_IMPLICIT_OPEN;
      }
      #[cfg(not(feature = "simulation"))]
      let _ = implicit;
    }
    Ok(self.stores.find(stream, self.is_client))
  }

  // ── Inbound Frames (Non-Allocating) ────────────────────────────────────────

  /// Delivers an inbound `STREAM` frame, invoking `on` for contiguous octets
  /// starting at the read cursor.
  ///
  /// Whoever leaves octets untaken in `on` hears nothing of what follows,
  /// neither through `on` nor through an event, and must come back by itself
  /// via `read` and `consume`.
  pub(crate) fn receive(
    &mut self,
    frame: &StreamFrame<'_>,
    mut on: impl FnMut(Piece<'_>) -> usize,
  ) -> Result<(), TransportError> {
    let id = StreamId::new(frame.stream_id()).ok_or(TransportError::FrameEncodingError)?;
    let (offset, data, fin) = (frame.offset(), frame.data(), frame.fin());
    let frame_end = offset
      .checked_add(data.len() as u64)
      .filter(|&e| e <= varint::MAX)
      .ok_or(TransportError::FrameEncodingError)?;
    let Some(place) = self.resolve_stream(id, false, true)? else {
      return Ok(());
    };
    let Some((_, s)) = self.stores.get_mut(place) else {
      return Ok(());
    };
    match s.recv.final_size {
      Some(fs) if frame_end > fs || (fin && frame_end != fs) => {
        return Err(TransportError::FinalSizeError);
      }
      None if fin && frame_end < s.recv.highest => return Err(TransportError::FinalSizeError),
      _ => {}
    }
    let delta = frame_end.saturating_sub(s.recv.highest);
    if frame_end > s.recv_max_data
      || self.conn_recv_highest.saturating_add(delta) > self.conn_recv_max_data
    {
      return Err(TransportError::FlowControlError);
    }
    self.conn_recv_highest = self.conn_recv_highest.saturating_add(delta);
    if fin {
      #[cfg(feature = "simulation")]
      if offset > s.recv.ready {
        self.marks |= MARK_STREAM_FIN_BEFORE_LAST_BYTES;
      }
      s.recv.final_size = Some(frame_end);
    }
    s.recv.highest = s.recv.highest.max(frame_end);
    if s.recv_ended {
      return Ok(());
    }
    if s.stopped_locally {
      let credit = s.recv.highest.saturating_sub(s.recv.read);
      s.recv.read = s.recv.highest;
      let ended = s.recv.final_size.is_some();
      if ended {
        s.recv_ended = true;
      }
      self.credit_connection(credit);
      if ended {
        self.maybe_reclaim(place);
      }
      return Ok(());
    }
    let start = offset.max(s.recv.read);
    let slice = data
      .get(usize::try_from(start.saturating_sub(offset)).unwrap_or(data.len())..)
      .unwrap_or(&[]);
    if start != s.recv.ready || s.recv.read != s.recv.ready {
      let stored = slice.is_empty() || self.recv_pool.store_slice(&mut s.recv, None, start, slice);
      self.maybe_update_conn_window();
      self.maybe_update_stream_window(place, false);
      return if stored {
        Ok(())
      } else {
        Err(TransportError::InternalError)
      };
    }
    let number = s.attached;
    if slice.is_empty() {
      if s.recv.final_size == Some(s.recv.ready) && !s.recv.end_delivered {
        let _ = on(Piece {
          stream: id,
          number,
          octets: &[],
          end: true,
        });
        self.finish_stream_recv(place);
      }
      return Ok(());
    }
    let piece_end = s.recv.final_size == Some(start.saturating_add(slice.len() as u64));
    let taken = on(Piece {
      stream: id,
      number,
      octets: slice,
      end: piece_end,
    })
    .min(slice.len());
    let taken_u64 = taken as u64;
    s.recv.read = s.recv.read.saturating_add(taken_u64);
    s.recv.ready = s.recv.ready.saturating_add(taken_u64);
    self.recv_pool.free_before_read(&mut s.recv, None);
    let store_rem = taken < slice.len();
    let mut stored = true;
    if store_rem {
      stored = self.recv_pool.store_slice(
        &mut s.recv,
        None,
        start.saturating_add(taken_u64),
        slice.get(taken..).unwrap_or(&[]),
      );
    } else if !piece_end {
      self.recv_pool.advance_ready(&mut s.recv, None);
    }
    self.credit_connection(taken_u64);
    self.maybe_update_stream_window(place, false);
    if store_rem {
      return if stored {
        Ok(())
      } else {
        Err(TransportError::InternalError)
      };
    }
    if piece_end {
      self.finish_stream_recv(place);
      return Ok(());
    }
    loop {
      let Some((_, s)) = self.stores.get_mut(place) else {
        return Ok(());
      };
      if s.recv.read == s.recv.ready {
        if s.recv.final_size == Some(s.recv.read) && !s.recv.end_delivered {
          let _ = on(Piece {
            stream: id,
            number,
            octets: &[],
            end: true,
          });
          self.finish_stream_recv(place);
        }
        return Ok(());
      }
      let Some(chunk) = self.recv_pool.peek_ready(&s.recv, None) else {
        return Ok(());
      };
      let len = chunk.len();
      let pe = s.recv.final_size == Some(s.recv.read.saturating_add(len as u64));
      let t = on(Piece {
        stream: id,
        number,
        octets: chunk,
        end: pe,
      })
      .min(len);
      let t_u64 = t as u64;
      s.recv.read = s.recv.read.saturating_add(t_u64);
      self.recv_pool.free_before_read(&mut s.recv, None);
      self.credit_connection(t_u64);
      self.maybe_update_stream_window(place, false);
      if t < len {
        return Ok(());
      }
      if pe {
        self.finish_stream_recv(place);
        return Ok(());
      }
    }
  }

  fn finish_stream_recv(&mut self, place: u32) {
    if let Some((_, s)) = self.stores.get_mut(place) {
      s.recv.end_delivered = true;
      s.recv_ended = true;
      self.recv_pool.free_all(&mut s.recv, None);
    }
    self.maybe_reclaim(place);
  }

  /// Ends the inbound CRYPTO stream for `level` when moving to the next
  /// encryption level.
  ///
  /// Fails with `PROTOCOL_VIOLATION` if any received CRYPTO octets at `level`
  /// have not yet been consumed. Subsequent `receive_crypto` calls reject
  /// octets beyond the highest offset already seen with the same error and
  /// ignore earlier offsets.
  pub(crate) fn end_crypto(&mut self, level: Level) -> Result<(), TransportError> {
    let c = self.crypto.get_mut(level);
    if c.discarded {
      return Ok(());
    }
    if c.recv.read < c.recv.highest {
      return Err(TransportError::ProtocolViolation);
    }
    c.recv_ended = true;
    Ok(())
  }

  pub(crate) fn receive_crypto(
    &mut self,
    level: Level,
    frame: &CryptoFrame<'_>,
    mut on: impl FnMut(CryptoPiece<'_>) -> usize,
  ) -> Result<(), TransportError> {
    let c = self.crypto.get_mut(level);
    let (offset, data) = (frame.offset(), frame.data());
    let frame_end = offset
      .checked_add(data.len() as u64)
      .filter(|&e| e <= varint::MAX)
      .ok_or(TransportError::FrameEncodingError)?;
    if c.discarded {
      return Ok(());
    }
    if c.recv_ended {
      if frame_end > c.recv.highest {
        return Err(TransportError::ProtocolViolation);
      }
      return Ok(());
    }
    if frame_end.saturating_sub(c.recv.read) > self.limits.max_crypto_octets() {
      return Err(TransportError::CryptoBufferExceeded);
    }
    c.recv.highest = c.recv.highest.max(frame_end);
    let start = offset.max(c.recv.read);
    let slice = data
      .get(usize::try_from(start.saturating_sub(offset)).unwrap_or(data.len())..)
      .unwrap_or(&[]);
    if slice.is_empty() {
      return Ok(());
    }
    if start != c.recv.ready || c.recv.read != c.recv.ready {
      return if self
        .recv_pool
        .store_slice(&mut c.recv, Some(level), start, slice)
      {
        Ok(())
      } else {
        Err(TransportError::InternalError)
      };
    }
    let taken = on(CryptoPiece {
      level,
      octets: slice,
    })
    .min(slice.len());
    let t_u64 = taken as u64;
    c.recv.read = c.recv.read.saturating_add(t_u64);
    c.recv.ready = c.recv.ready.saturating_add(t_u64);
    self.recv_pool.free_before_read(&mut c.recv, Some(level));
    if taken < slice.len() {
      return if self.recv_pool.store_slice(
        &mut c.recv,
        Some(level),
        start.saturating_add(t_u64),
        slice.get(taken..).unwrap_or(&[]),
      ) {
        Ok(())
      } else {
        Err(TransportError::InternalError)
      };
    }
    self.recv_pool.advance_ready(&mut c.recv, Some(level));
    while c.recv.read < c.recv.ready {
      let Some(chunk) = self.recv_pool.peek_ready(&c.recv, Some(level)) else {
        break;
      };
      let len = chunk.len();
      let t = on(CryptoPiece {
        level,
        octets: chunk,
      })
      .min(len);
      c.recv.read = c.recv.read.saturating_add(t as u64);
      self.recv_pool.free_before_read(&mut c.recv, Some(level));
      if t < len {
        break;
      }
    }
    Ok(())
  }

  pub(crate) fn handle_reset_stream(
    &mut self,
    frame: &ResetStreamFrame,
  ) -> Result<(), TransportError> {
    let id = StreamId::new(frame.stream_id()).ok_or(TransportError::FrameEncodingError)?;
    let fs = frame.final_size();
    if fs > varint::MAX {
      return Err(TransportError::FrameEncodingError);
    }
    let Some(place) = self.resolve_stream(id, false, true)? else {
      return Ok(());
    };
    let Some((_, s)) = self.stores.get_mut(place) else {
      return Ok(());
    };
    match s.recv.final_size {
      Some(prev) if prev != fs => return Err(TransportError::FinalSizeError),
      None if fs < s.recv.highest => return Err(TransportError::FinalSizeError),
      _ => {}
    }
    let delta = fs.saturating_sub(s.recv.highest);
    if fs > s.recv_max_data
      || self.conn_recv_highest.saturating_add(delta) > self.conn_recv_max_data
    {
      return Err(TransportError::FlowControlError);
    }
    if s.recv_ended || (s.recv.final_size.is_some() && s.recv.ready >= fs) || s.peer_reset {
      return Ok(());
    }
    self.conn_recv_highest = self.conn_recv_highest.saturating_add(delta);
    s.recv.final_size = Some(fs);
    s.recv.highest = s.recv.highest.max(fs);
    self.recv_pool.free_all(&mut s.recv, None);
    let credit = fs.saturating_sub(s.recv.read);
    s.recv.read = fs;
    s.recv.ready = fs;
    s.peer_reset = true;
    s.peer_reset_code = frame.error_code();
    s.recv_ended = true;
    self.credit_connection(credit);
    #[cfg(feature = "simulation")]
    if credit > 0 {
      self.marks |= MARK_STREAM_RESET_CREDITS_WINDOW;
    }
    self.raise_event(place, EVT_RESET);
    self.maybe_reclaim(place);
    Ok(())
  }

  pub(crate) fn handle_stop_sending(
    &mut self,
    frame: &StopSendingFrame,
  ) -> Result<(), TransportError> {
    let id = StreamId::new(frame.stream_id()).ok_or(TransportError::FrameEncodingError)?;
    let Some(place) = self.resolve_stream(id, true, false)? else {
      return Ok(());
    };
    let eligible = self
      .stores
      .get(place)
      .is_some_and(|(_, s)| !s.send_ended && s.reset_code.is_none());
    if eligible && self.reset_place(place, frame.error_code()) {
      if let Some((_, s)) = self.stores.get_mut(place) {
        s.stopped_code = frame.error_code();
      }
      self.raise_event(place, EVT_STOPPED);
    }
    Ok(())
  }

  pub(crate) fn handle_max_data(&mut self, frame: &MaxDataFrame) {
    let next = frame.max_data().min(varint::MAX);
    if next > self.peer_max_data {
      self.peer_max_data = next;
      self.maybe_fire_conn_room();
    }
  }

  pub(crate) fn handle_max_stream_data(
    &mut self,
    frame: &MaxStreamDataFrame,
  ) -> Result<(), TransportError> {
    let id = StreamId::new(frame.stream_id()).ok_or(TransportError::FrameEncodingError)?;
    let Some(place) = self.resolve_stream(id, true, false)? else {
      return Ok(());
    };
    let next = frame.max_stream_data().min(varint::MAX);
    let Some((_, s)) = self.stores.get_mut(place) else {
      return Ok(());
    };
    if next > s.peer_max_data {
      s.peer_max_data = next;
      if s.want_stream_room && s.can_accept_send() && s.peer_max_data > s.queued_end {
        s.want_stream_room = false;
        self.raise_event(place, EVT_STREAM_ROOM);
      }
    }
    Ok(())
  }

  pub(crate) fn handle_max_streams(&mut self, frame: &MaxStreamsFrame) {
    let dir = frame.dir();
    let next = frame.max_streams().min(MAX_STREAMS_LIMIT);
    if next > *self.peer_max_streams.get(dir) {
      *self.peer_max_streams.get_mut(dir) = next;
      self.maybe_fire_local_streams(dir);
    }
  }

  #[inline]
  pub(crate) fn handle_data_blocked(&mut self, frame: &DataBlockedFrame) {
    if frame.max_data() == self.conn_recv_max_data {
      self.force_update_conn_window();
    }
  }

  pub(crate) fn handle_stream_data_blocked(
    &mut self,
    frame: &StreamDataBlockedFrame,
  ) -> Result<(), TransportError> {
    let id = StreamId::new(frame.stream_id()).ok_or(TransportError::FrameEncodingError)?;
    let Some(place) = self.resolve_stream(id, false, true)? else {
      return Ok(());
    };
    let matches = self
      .stores
      .get(place)
      .is_some_and(|(_, s)| frame.max_stream_data() == s.recv_max_data);
    if matches {
      #[cfg(feature = "simulation")]
      let before = self.stores.get(place).map_or(0, |(_, s)| s.recv_max_data);
      self.maybe_update_stream_window(place, true);
      #[cfg(feature = "simulation")]
      if self
        .stores
        .get(place)
        .is_some_and(|(_, s)| s.recv_max_data > before)
      {
        self.marks |= MARK_STREAMS_PLUS_BLOCKED_FORCED_WINDOW;
      }
    }
    Ok(())
  }

  #[inline]
  pub(crate) fn handle_streams_blocked(&mut self, _frame: &StreamsBlockedFrame) {}

  // ── Reading Buffered Octets ────────────────────────────────────────────────

  /// Returns the next contiguous buffered slice on `stream`, if any.
  ///
  /// Whoever leaves octets untaken hears nothing of what follows, neither
  /// through `on` nor through an event, and must come back by itself via
  /// `read` and `consume`.
  pub(crate) fn read(&self, stream: StreamId) -> Option<Piece<'_>> {
    let place = self.stores.find(stream, self.is_client)?;
    let (id, s) = self.stores.get(place)?;
    if s.recv_ended || s.stopped_locally || s.peer_reset {
      return None;
    }
    if let Some(octets) = self.recv_pool.peek_ready(&s.recv, None) {
      let end = s.recv.final_size == Some(s.recv.read.saturating_add(octets.len() as u64));
      return Some(Piece {
        stream: id,
        number: s.attached,
        octets,
        end,
      });
    }
    (s.recv.final_size == Some(s.recv.read) && !s.recv.end_delivered).then_some(Piece {
      stream: id,
      number: s.attached,
      octets: &[],
      end: true,
    })
  }

  /// Advances `stream`'s read cursor by up to `n` ready octets, returning how
  /// many octets were consumed and whether the receive half ended by it.
  ///
  /// [`Consumed::ended`] counts as the end of the receive half and is reported
  /// once; calling `consume(stream, 0)` takes an end that carries no unread
  /// octets.
  pub(crate) fn consume(&mut self, stream: StreamId, n: usize) -> Consumed {
    let Some(place) = self.stores.find(stream, self.is_client) else {
      return Consumed::ZERO;
    };
    let Some((_, s)) = self.stores.get_mut(place) else {
      return Consumed::ZERO;
    };
    if s.recv_ended || s.stopped_locally || s.peer_reset {
      return Consumed::ZERO;
    }
    let avail = usize::try_from(s.recv.ready.saturating_sub(s.recv.read)).unwrap_or(usize::MAX);
    let take = n.min(avail);
    s.recv.read = s.recv.read.saturating_add(take as u64);
    self.recv_pool.free_before_read(&mut s.recv, None);
    let at_end = s.recv.final_size == Some(s.recv.read);
    self.credit_connection(take as u64);
    self.maybe_update_stream_window(place, false);
    if at_end {
      self.finish_stream_recv(place);
    }
    Consumed::new(take, at_end)
  }

  pub(crate) fn read_crypto(&self, level: Level) -> Option<CryptoPiece<'_>> {
    let c = self.crypto.get(level);
    (!c.discarded)
      .then(|| self.recv_pool.peek_ready(&c.recv, Some(level)))
      .flatten()
      .map(|octets| CryptoPiece { level, octets })
  }

  pub(crate) fn consume_crypto(&mut self, level: Level, n: usize) -> usize {
    let c = self.crypto.get_mut(level);
    if c.discarded {
      return 0;
    }
    let avail = usize::try_from(c.recv.ready.saturating_sub(c.recv.read)).unwrap_or(usize::MAX);
    let take = n.min(avail);
    c.recv.read = c.recv.read.saturating_add(take as u64);
    self.recv_pool.free_before_read(&mut c.recv, Some(level));
    take
  }

  /// Verifies all internal invariants of `Streams` against live state.
  #[cfg(feature = "simulation")]
  pub(crate) fn check(&self) -> Result<(), Broken> {
    if self.conn_recv_consumed > self.conn_recv_highest {
      return Err(Broken::new(
        "streams: conn_recv_consumed exceeds conn_recv_highest",
      ));
    }
    if self.conn_recv_highest > self.conn_recv_max_data {
      return Err(Broken::new(
        "streams: conn_recv_highest exceeds conn_recv_max_data",
      ));
    }
    let conn_target = self
      .conn_recv_consumed
      .saturating_add(self.limits.connection_window())
      .min(varint::MAX);
    if self.conn_recv_highest == self.conn_recv_max_data && conn_target > self.conn_recv_max_data {
      return Err(Broken::new(
        "streams: conn_recv window exhausted while credit is owed",
      ));
    }
    if self.conn_send_used > self.peer_max_data {
      return Err(Broken::new("streams: conn_send_used exceeds peer_max_data"));
    }
    if self.live_data_items > self.limits.max_items() {
      return Err(Broken::new("streams: live_data_items exceeds max_items"));
    }
    if !self.recv_pool.check_free_rows_empty() {
      return Err(Broken::new("streams: freed receive row is not empty"));
    }
    for dir in [StreamDir::Bidi, StreamDir::Uni] {
      let advertised = *self.peer_advertised_streams.get(dir);
      let target = self
        .peer_gone
        .get(dir)
        .saturating_add(*self.peer_max_open.get(dir))
        .min(MAX_STREAMS_LIMIT);
      if *self.next_peer_seq.get(dir) == advertised && target > advertised {
        return Err(Broken::new(
          "streams: peer stream limit exhausted while credit is owed",
        ));
      }
    }
    let mut err: Option<Broken> = None;
    let mut counted_open_sends = 0usize;
    for st in &self.stores.by_kind {
      st.for_each(|_, _, s| {
        if !s.send_ended {
          counted_open_sends = counted_open_sends.saturating_add(1);
        }
        if err.is_some() {
          return;
        }
        if s.sent_end > s.queued_end {
          err = Some(Broken::new("streams: stream sent_end exceeds queued_end"));
        } else if s.open_octets > s.queued_end {
          err = Some(Broken::new(
            "streams: stream open_octets exceeds queued_end",
          ));
        } else if !s.stopped_locally && s.recv.read > s.recv.ready {
          err = Some(Broken::new("streams: stream recv.read exceeds recv.ready"));
        } else if s.recv.ready > s.recv.highest {
          err = Some(Broken::new(
            "streams: stream recv.ready exceeds recv.highest",
          ));
        } else if s.recv.highest > s.recv_max_data {
          err = Some(Broken::new(
            "streams: stream recv.highest exceeds recv_max_data",
          ));
        } else if !s.recv_ended
          && !s.stopped_locally
          && s.recv.final_size.is_none()
          && s.recv.highest == s.recv_max_data
          && s
            .recv
            .read
            .saturating_add(s.recv_window_cap)
            .min(varint::MAX)
            > s.recv_max_data
        {
          err = Some(Broken::new(
            "streams: stream recv window exhausted while credit is owed",
          ));
        } else if s.recv.final_size.is_some_and(|fs| s.recv.highest > fs) {
          err = Some(Broken::new(
            "streams: stream recv.highest exceeds final_size",
          ));
        } else if s.released && (s.events != 0 || s.in_event_list) {
          err = Some(Broken::new(
            "streams: released stream still has pending events",
          ));
        } else if s.is_reclaimable() {
          err = Some(Broken::new("streams: reclaimable stream remained in store"));
        }
      });
    }
    if let Some(broken) = err {
      return Err(broken);
    }
    if counted_open_sends != self.open_sends {
      return Err(Broken::new(
        "streams: open_sends counter drifted from live open send halves",
      ));
    }
    for level in Level::ALL {
      let c = self.crypto.get(level);
      if c.send_sent_end > c.send_queued_end {
        return Err(Broken::new(
          "streams: crypto send_sent_end exceeds send_queued_end",
        ));
      }
      if c.open_octets > c.send_queued_end {
        return Err(Broken::new(
          "streams: crypto open_octets exceeds send_queued_end",
        ));
      }
      if c.live_items > HANDSHAKE_MAX_ITEMS {
        return Err(Broken::new(
          "streams: crypto live_items exceeds HANDSHAKE_MAX_ITEMS",
        ));
      }
      if c.discarded && c.live_items != 0 {
        return Err(Broken::new(
          "streams: discarded crypto level still has live items",
        ));
      }
      if c.recv.read > c.recv.ready {
        return Err(Broken::new("streams: crypto recv.read exceeds recv.ready"));
      }
      if c.recv.ready > c.recv.highest {
        return Err(Broken::new(
          "streams: crypto recv.ready exceeds recv.highest",
        ));
      }
      if c.recv_ended
        && !c.discarded
        && (c.recv.read != c.recv.highest || c.recv.stored_blocks != 0)
      {
        return Err(Broken::new(
          "streams: ended crypto level still holds unconsumed octets",
        ));
      }
    }
    Ok(())
  }

  /// Computes an architecture-independent deterministic digest of `Streams`.
  ///
  /// Ignores allocator identity, backing buffer capacities, internal slot
  /// handles, and pointer addresses so two runs from the same seed agree on
  /// every host and across lazy vs pre-reserved storage.
  #[cfg(feature = "simulation")]
  pub(crate) fn digest(&self) -> u64 {
    let mut h = Hasher::new();
    h.write_bool(self.is_client);
    h.write_u64(self.peer_max_data);
    h.write_u64(self.peer_max_streams.bidi);
    h.write_u64(self.peer_max_streams.uni);
    h.write_u64(self.data_blocked_at);
    h.write_u64(self.streams_blocked_at.bidi);
    h.write_u64(self.streams_blocked_at.uni);
    h.write_u64(self.conn_send_used);
    h.write_u64(self.live_data_items as u64);
    h.write_u64(self.open_sends as u64);
    h.write_u64(self.next_local_seq.bidi);
    h.write_u64(self.next_local_seq.uni);
    h.write_u64(self.next_peer_seq.bidi);
    h.write_u64(self.next_peer_seq.uni);
    h.write_u64(self.peer_max_open.bidi);
    h.write_u64(self.peer_max_open.uni);
    h.write_u64(self.peer_gone.bidi);
    h.write_u64(self.peer_gone.uni);
    h.write_u64(self.peer_advertised_streams.bidi);
    h.write_u64(self.peer_advertised_streams.uni);
    h.write_u64(self.conn_recv_max_data);
    h.write_u64(self.conn_recv_highest);
    h.write_u64(self.conn_recv_consumed);
    h.write_bool(self.want_conn_room);
    h.write_bool(self.want_mem_room);
    h.write_bool(self.want_datagram_room);
    h.write_bool(self.want_local_streams.bidi);
    h.write_bool(self.want_local_streams.uni);
    h.write_u8(self.conn_events);
    h.write_u64(self.datagrams.len() as u64);
    h.write_u64(self.datagrams.dropped());
    h.write_u64(self.datagrams.sent());
    for st in &self.stores.by_kind {
      h.write_u64(st.live() as u64);
      st.for_each(|_, id, s| {
        h.write_u64(id.get());
        h.write_opt_u64(s.attached.map(u64::from));
        h.write_u64(s.peer_max_data);
        h.write_u64(s.blocked_at);
        h.write_u64(s.queued_end);
        h.write_u64(s.sent_end);
        h.write_u64(s.open_octets);
        h.write_bool(s.finish_called);
        h.write_bool(s.end_sent);
        h.write_bool(s.end_acked);
        h.write_opt_u64(s.reset_code);
        h.write_bool(s.send_ended);
        h.write_bool(s.want_stream_room);
        h.write_u8(s.rank_links.rank.get());
        h.write_bool(s.rank_links.turns);
        h.write_bool(s.rank_links.queued);
        h.write_u64(s.recv.read);
        h.write_u64(s.recv.ready);
        h.write_u64(s.recv.highest);
        h.write_opt_u64(s.recv.final_size);
        h.write_u64(s.recv.stored_blocks as u64);
        h.write_bool(s.recv.end_delivered);
        h.write_u64(s.recv_window_cap);
        h.write_u64(s.recv_max_data);
        h.write_bool(s.stopped_locally);
        h.write_u64(s.stop_code);
        h.write_bool(s.peer_reset);
        h.write_u64(s.peer_reset_code);
        h.write_bool(s.recv_ended);
        h.write_u8(s.ctrl_queued);
        h.write_u8(s.events);
        h.write_u64(s.stopped_code);
        h.write_u32(s.refs);
        h.write_bool(s.released);
      });
    }
    for level in Level::ALL {
      let c = self.crypto.get(level);
      h.write_u64(c.send_queued_end);
      h.write_u64(c.send_sent_end);
      h.write_u64(c.open_octets);
      h.write_u64(c.live_items as u64);
      h.write_u64(c.recv.read);
      h.write_u64(c.recv.ready);
      h.write_u64(c.recv.highest);
      h.write_u64(c.recv.stored_blocks as u64);
      h.write_bool(c.discarded);
      h.write_bool(c.recv_ended);
    }
    h.finish()
  }

  /// Returns rare-branch mark bits set since the previous call and clears them.
  #[cfg(feature = "simulation")]
  pub(crate) fn marks(&mut self) -> u128 {
    let out = self.marks;
    self.marks = 0;
    out
  }
}

#[cfg(any(test, feature = "__alloc_gate"))]
impl<B, A: Allocator> Streams<B, A> {
  pub(crate) fn conn_recv_max_data(&self) -> u64 {
    self.conn_recv_max_data
  }

  pub(crate) fn peer_advertised_streams(&self, dir: StreamDir) -> u64 {
    *self.peer_advertised_streams.get(dir)
  }

  #[cfg(feature = "__alloc_gate")]
  pub(crate) fn for_each_open_recv_window(&self, mut f: impl FnMut(StreamId, u64)) {
    for st in &self.stores.by_kind {
      st.for_each(|_, id, s| {
        if !s.recv_ended && !s.stopped_locally && s.recv.final_size.is_none() {
          f(id, s.recv_max_data);
        }
      });
    }
  }
}

#[cfg(test)]
impl<B, A: Allocator> Streams<B, A> {
  pub(crate) fn inspect_stream(&self, stream: StreamId) -> Option<StreamSnapshot> {
    let place = self.stores.find(stream, self.is_client)?;
    let (_, s) = self.stores.get(place)?;
    Some(StreamSnapshot {
      place,
      queued_end: s.queued_end,
      sent_end: s.sent_end,
      open_octets: s.open_octets,
      peer_max_data: s.peer_max_data,
      recv_read: s.recv.read,
      recv_ready: s.recv.ready,
      recv_highest: s.recv.highest,
      recv_max_data: s.recv_max_data,
      final_size: s.recv.final_size,
      refs: s.refs,
      send_ended: s.send_ended,
      recv_ended: s.recv_ended,
      reset_code: s.reset_code,
      stopped_locally: s.stopped_locally,
    })
  }

  pub(crate) fn for_each_waiting_item(&self, level: Level, mut f: impl FnMut(Item, u32)) {
    for i in 0..self.wait.len(level) {
      if let Some(it) = self.wait.get(level, i) {
        let owner = match it {
          Item::Octets { chunk, .. } => self.chunks.get(chunk).map_or(NONE, |m| m.stream),
          Item::End(p)
          | Item::Reset(p)
          | Item::Stop(p)
          | Item::StreamWindow(p)
          | Item::StreamDataBlocked(p) => p,
          Item::Window | Item::Streams(_) | Item::DataBlocked | Item::StreamsBlocked(_) => NONE,
        };
        f(it, owner);
      }
    }
  }

  pub(crate) fn inspect_chunk(&self, idx: u32) -> Option<(u32, u64, u32, u32, u32)> {
    let m = self.chunks.get(idx)?;
    Some((m.stream, m.at, m.len, m.sent, m.open))
  }

  pub(crate) fn conn_recv_highest(&self) -> u64 {
    self.conn_recv_highest
  }

  pub(crate) fn conn_recv_consumed(&self) -> u64 {
    self.conn_recv_consumed
  }

  pub(crate) fn conn_send_used(&self) -> u64 {
    self.conn_send_used
  }

  pub(crate) fn peer_max_data(&self) -> u64 {
    self.peer_max_data
  }

  pub(crate) fn recv_blocks_capacity(&self) -> usize {
    self.recv_pool.blocks_capacity()
  }

  pub(crate) fn recv_rows_capacity(&self) -> usize {
    self.recv_pool.rows_capacity()
  }

  pub(crate) fn control_ring_capacity(&self) -> usize {
    self.control.capacity()
  }

  pub(crate) fn wait_len(&self, level: Level) -> usize {
    self.wait.len(level)
  }

  pub(crate) fn wait_cap(&self, level: Level) -> usize {
    self.wait.cap(level)
  }
}
