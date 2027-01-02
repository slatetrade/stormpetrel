//! QUIC stream coordinator: four per-kind stores, three CRYPTO streams,
//! outbound flow control, inbound reassembly, control ring, and intrusive events.

mod inbound;
mod outbound;

use std::alloc::{Allocator, Global};

use crate::{
  block::Reserved,
  error::{NoMemory, TransportError},
  frame::{
    DataBlockedFrame, Frame, MAX_STREAMS_LIMIT, MaxDataFrame, MaxStreamDataFrame, MaxStreamsFrame,
    ResetStreamFrame, StopSendingFrame, StreamDataBlockedFrame, StreamDir, StreamsBlockedFrame,
  },
  limits::{HANDSHAKE_MAX_ITEMS, Limits},
  recovery::Fate,
  stream::{
    control::{
      CTRL_RESET, CTRL_STOP, CTRL_STREAM_DATA_BLOCKED, CTRL_STREAM_WINDOW, ControlRing,
      control_ring_memory,
    },
    datagram::{DatagramQueue, datagram_queue_memory, largest_datagram_for},
    rank::{RankAccess, RankLinks, RankRings},
    recv::{RecvPool, RecvState, recv_pool_memory},
    send::{ChunkPool, WaitQueues, chunk_pool_memory, wait_queues_memory},
    store::{StreamStore, memory as stream_store_memory},
    types::{
      ByDir, ByLevel, CRYPTO_DATA, Held, Item, Level, MAX_STREAM_INDEX, NONE, OpenError,
      PeerLimits, Rank, SendError, SendRoom, StreamEvent, StreamId, StreamKind, crypto_level,
      make_place, split_place,
    },
  },
  varint,
};

#[cfg(feature = "simulation")]
use crate::simulation::{
  MARK_STREAM_CRYPTO_DISCARDED, MARK_STREAM_EARLY_DATA_BEGIN_AGAIN,
  MARK_STREAM_FLOW_WINDOW_UPDATE_QUEUED, MARK_STREAM_PEER_STREAMS_CREDIT_QUEUED,
  MARK_STREAM_RECLAIMED, MARK_STREAMS_PLUS_BLOCKED_DROPPED_STALE,
  MARK_STREAMS_PLUS_BLOCKED_FORCED_WINDOW, MARK_STREAMS_PLUS_BLOCKED_QUEUED,
  MARK_STREAMS_PLUS_REST_RELEASED,
};

const EVT_OPENED: u8 = 1 << 0;
const EVT_STREAM_ROOM: u8 = 1 << 1;
const EVT_STOPPED: u8 = 1 << 2;
const EVT_FINISHED: u8 = 1 << 3;
const EVT_RESET: u8 = 1 << 4;

const CONN_EVT_ROOM: u8 = 1 << 0;
const CONN_EVT_STREAMS_BIDI: u8 = 1 << 1;
const CONN_EVT_STREAMS_UNI: u8 = 1 << 2;
const CONN_EVT_DATAGRAM_ROOM: u8 = 1 << 3;
const MAX_COALESCED_PICKS: usize = 32;
const NO_BLOCKED_LIMIT: u64 = u64::MAX;

/// Per-stream state stored inline in one of the four [`StreamStore`] tables.
#[derive(Debug, Copy, Clone)]
pub(crate) struct StreamEntry {
  attached: Option<u32>,
  peer_max_data: u64,
  blocked_at: u64,
  queued_end: u64,
  sent_end: u64,
  open_octets: u64,
  unsent_head: u32,
  unsent_tail: u32,
  finish_called: bool,
  end_sent: bool,
  end_acked: bool,
  reset_code: Option<u64>,
  send_ended: bool,
  want_stream_room: bool,
  rank_links: RankLinks,
  recv: RecvState,
  recv_window_cap: u64,
  recv_max_data: u64,
  stopped_locally: bool,
  stop_code: u64,
  peer_reset: bool,
  peer_reset_code: u64,
  recv_ended: bool,
  ctrl_queued: u8,
  events: u8,
  in_event_list: bool,
  event_prev: u32,
  event_next: u32,
  stopped_code: u64,
  refs: u32,
  released: bool,
}

impl StreamEntry {
  const fn new(kind: StreamKind, peer_max_data: u64, recv_window: u64) -> Self {
    Self {
      attached: None,
      peer_max_data,
      blocked_at: NO_BLOCKED_LIMIT,
      queued_end: 0,
      sent_end: 0,
      open_octets: 0,
      unsent_head: NONE,
      unsent_tail: NONE,
      finish_called: false,
      end_sent: false,
      end_acked: false,
      reset_code: None,
      send_ended: !kind.can_send(),
      want_stream_room: false,
      rank_links: RankLinks {
        prev: NONE,
        next: NONE,
        rank: Rank::DEFAULT,
        turns: true,
        queued: false,
      },
      recv: RecvState::new(),
      recv_window_cap: recv_window,
      recv_max_data: recv_window,
      stopped_locally: false,
      stop_code: 0,
      peer_reset: false,
      peer_reset_code: 0,
      recv_ended: !kind.can_recv(),
      ctrl_queued: 0,
      events: 0,
      in_event_list: false,
      event_prev: NONE,
      event_next: NONE,
      stopped_code: 0,
      refs: 0,
      released: false,
    }
  }

  #[inline]
  const fn can_accept_send(&self) -> bool {
    !self.send_ended && !self.finish_called && self.reset_code.is_none()
  }

  #[inline]
  const fn has_new_to_send(&self) -> bool {
    !self.send_ended
      && self.reset_code.is_none()
      && (self.unsent_head != NONE || (self.finish_called && !self.end_sent))
  }

  #[inline]
  const fn is_reclaimable(&self) -> bool {
    self.released
      && self.send_ended
      && self.recv_ended
      && self.refs == 0
      && self.events == 0
      && !self.in_event_list
  }
}

#[derive(Debug, Copy, Clone)]
struct CryptoStream {
  send_queued_end: u64,
  send_sent_end: u64,
  open_octets: u64,
  live_items: usize,
  unsent_head: u32,
  unsent_tail: u32,
  recv: RecvState,
  discarded: bool,
  recv_ended: bool,
}

impl CryptoStream {
  const fn new() -> Self {
    Self {
      send_queued_end: 0,
      send_sent_end: 0,
      open_octets: 0,
      live_items: 0,
      unsent_head: NONE,
      unsent_tail: NONE,
      recv: RecvState::new(),
      discarded: false,
      recv_ended: false,
    }
  }
}

struct StreamStores<A: Allocator = Global> {
  by_kind: [StreamStore<StreamEntry, A>; StreamKind::COUNT],
}

impl<A: Allocator + Clone> StreamStores<A> {
  fn new_in(limits: &Limits, alloc: A) -> Self {
    Self {
      by_kind: [
        StreamStore::new_in(limits.max_local_bidi_streams() as usize, alloc.clone()),
        StreamStore::new_in(limits.max_local_uni_streams() as usize, alloc.clone()),
        StreamStore::new_in(limits.max_peer_bidi_streams() as usize, alloc.clone()),
        StreamStore::new_in(limits.max_peer_uni_streams() as usize, alloc),
      ],
    }
  }
}

impl<A: Allocator> StreamStores<A> {
  fn take_all(&mut self) -> Result<(), NoMemory> {
    for s in &mut self.by_kind {
      s.take_all()?;
    }
    Ok(())
  }

  #[inline]
  fn get(&self, place: u32) -> Option<(StreamId, &StreamEntry)> {
    let (kind, slot) = split_place(place);
    self.by_kind.get(kind.as_usize())?.get_slot(slot)
  }

  #[inline]
  fn get_mut(&mut self, place: u32) -> Option<(StreamId, &mut StreamEntry)> {
    let (kind, slot) = split_place(place);
    self.by_kind.get_mut(kind.as_usize())?.get_slot_mut(slot)
  }

  #[inline]
  fn find(&self, id: StreamId, is_client: bool) -> Option<u32> {
    let kind = StreamKind::of_id(id, is_client);
    Some(make_place(
      kind,
      self.by_kind.get(kind.as_usize())?.find_slot(id)?,
    ))
  }
}

impl<A: Allocator> RankAccess for StreamStores<A> {
  #[inline]
  fn rank_links_mut(&mut self, place: u32) -> Option<&mut RankLinks> {
    self.get_mut(place).map(|(_, s)| &mut s.rank_links)
  }
}

/// Adds the exact heap memory required by [`Streams`] under `limits`.
pub(crate) const fn streams_memory<B>(limits: &Limits, so_far: Reserved) -> Reserved {
  let lb = limits.max_local_bidi_streams() as usize;
  let lu = limits.max_local_uni_streams() as usize;
  let pb = limits.max_peer_bidi_streams() as usize;
  let pu = limits.max_peer_uni_streams() as usize;
  let total = lb.saturating_add(lu).saturating_add(pb).saturating_add(pu);
  let send = lb.saturating_add(lu).saturating_add(pb);
  let r = stream_store_memory::<StreamEntry>(lb, so_far);
  let r = stream_store_memory::<StreamEntry>(lu, r);
  let r = stream_store_memory::<StreamEntry>(pb, r);
  let r = stream_store_memory::<StreamEntry>(pu, r);
  let r = chunk_pool_memory::<B>(limits.max_chunks(), r);
  let r = wait_queues_memory(limits.max_items(), send, r);
  let r = control_ring_memory(total, r);
  let r = recv_pool_memory(limits, r);
  datagram_queue_memory::<B>(limits.max_datagrams(), r)
}

#[inline]
const fn window_threshold(avail: u64, cap: u64, configured: u32) -> u64 {
  if avail == 0 {
    return 1;
  }
  let half = if (cap >> 1) == 0 { 1 } else { cap >> 1 };
  let cfg = if configured == 0 {
    1
  } else {
    configured as u64
  };
  if cfg < half { cfg } else { half }
}

/// QUIC stream manager, flow control, scheduler, CRYPTO streams, and datagrams.
pub(crate) struct Streams<B, A: Allocator = Global> {
  is_client: bool,
  limits: Limits,
  stores: StreamStores<A>,
  crypto: ByLevel<CryptoStream>,
  chunks: ChunkPool<B, A>,
  wait: WaitQueues<A>,
  control: ControlRing<A>,
  ranks: RankRings,
  recv_pool: RecvPool<A>,
  datagrams: DatagramQueue<B, A>,
  peer_initial: PeerLimits,
  peer_limits_applied: bool,
  peer_max_data: u64,
  peer_max_streams: ByDir<u64>,
  data_blocked_at: u64,
  streams_blocked_at: ByDir<u64>,
  conn_send_used: u64,
  live_data_items: usize,
  open_sends: usize,
  live_end_items: u32,
  live_conn_ctrl_items: u32,
  next_local_seq: ByDir<u64>,
  next_peer_seq: ByDir<u64>,
  peer_max_open: ByDir<u64>,
  peer_gone: ByDir<u64>,
  peer_advertised_streams: ByDir<u64>,
  conn_recv_max_data: u64,
  conn_recv_highest: u64,
  conn_recv_consumed: u64,
  want_conn_room: bool,
  want_mem_room: bool,
  want_datagram_room: bool,
  want_local_streams: ByDir<bool>,
  conn_events: u8,
  event_head: u32,
  event_tail: u32,
  #[cfg(feature = "simulation")]
  marks: u128,
}

impl<B, A: Allocator + Clone> Streams<B, A> {
  pub(crate) fn new_in(is_client: bool, limits: Limits, alloc: A) -> Self {
    let lb = limits.max_local_bidi_streams() as usize;
    let lu = limits.max_local_uni_streams() as usize;
    let pb = limits.max_peer_bidi_streams() as usize;
    let pu = limits.max_peer_uni_streams() as usize;
    let total = lb.saturating_add(lu).saturating_add(pb).saturating_add(pu);
    let send = lb.saturating_add(lu).saturating_add(pb);
    let peer_open = ByDir::new(
      u64::from(limits.max_peer_bidi_streams()),
      u64::from(limits.max_peer_uni_streams()),
    );
    Self {
      is_client,
      limits,
      stores: StreamStores::new_in(&limits, alloc.clone()),
      crypto: ByLevel {
        initial: CryptoStream::new(),
        handshake: CryptoStream::new(),
        data: CryptoStream::new(),
      },
      chunks: ChunkPool::new_in(limits.max_chunks(), alloc.clone()),
      wait: WaitQueues::new_in(limits.max_items(), send, alloc.clone()),
      control: ControlRing::new_in(total, alloc.clone()),
      ranks: RankRings::new(),
      recv_pool: RecvPool::new_in(&limits, alloc.clone()),
      datagrams: DatagramQueue::new_in(limits.max_datagrams(), alloc),
      peer_initial: PeerLimits::default(),
      peer_limits_applied: false,
      peer_max_data: 0,
      peer_max_streams: ByDir::new(0, 0),
      data_blocked_at: NO_BLOCKED_LIMIT,
      streams_blocked_at: ByDir::new(NO_BLOCKED_LIMIT, NO_BLOCKED_LIMIT),
      conn_send_used: 0,
      live_data_items: 0,
      open_sends: 0,
      live_end_items: 0,
      live_conn_ctrl_items: 0,
      next_local_seq: ByDir::new(0, 0),
      next_peer_seq: ByDir::new(0, 0),
      peer_max_open: peer_open,
      peer_gone: ByDir::new(0, 0),
      peer_advertised_streams: peer_open,
      conn_recv_max_data: limits.connection_window(),
      conn_recv_highest: 0,
      conn_recv_consumed: 0,
      want_conn_room: false,
      want_mem_room: false,
      want_datagram_room: false,
      want_local_streams: ByDir::new(false, false),
      conn_events: 0,
      event_head: NONE,
      event_tail: NONE,
      #[cfg(feature = "simulation")]
      marks: 0,
    }
  }

  pub(crate) fn with_reserved(is_client: bool, limits: Limits, alloc: A) -> Result<Self, NoMemory> {
    let mut s = Self::new_in(is_client, limits, alloc);
    s.stores.take_all()?;
    s.chunks.take_all()?;
    s.wait.take_all()?;
    s.control.take_all()?;
    s.recv_pool.take_all()?;
    s.datagrams.take_all()?;
    Ok(s)
  }
}

impl<B, A: Allocator> Streams<B, A> {
  #[inline]
  pub(crate) fn has_waiting(&self, level: Level) -> bool {
    self.wait.has_waiting(level)
  }

  #[inline]
  fn can_write_crypto_new(&self, level: Level) -> bool {
    let c = self.crypto.get(level);
    !c.discarded && c.unsent_head != NONE && c.live_items < HANDSHAKE_MAX_ITEMS
  }

  #[inline]
  fn can_write_stream_new(&self) -> bool {
    let Some((_, place)) = self.ranks.front() else {
      return false;
    };
    if self.live_data_items < self.limits.max_items() {
      return true;
    }
    self
      .stores
      .get(place)
      .is_some_and(|(_, s)| s.unsent_head == NONE && s.finish_called && !s.end_sent)
  }

  #[inline]
  pub(crate) fn has_new(&self, level: Level) -> bool {
    self.can_write_crypto_new(level) || (level == Level::Data && self.can_write_stream_new())
  }

  #[inline]
  pub(crate) const fn has_control(&self) -> bool {
    !self.control.is_empty()
  }

  #[inline]
  pub(crate) const fn has_datagrams(&self) -> bool {
    !self.datagrams.is_empty()
  }

  #[inline]
  pub(crate) const fn dropped_datagrams(&self) -> u64 {
    self.datagrams.dropped()
  }

  #[inline]
  pub(crate) const fn sent_datagrams(&self) -> u64 {
    self.datagrams.sent()
  }

  #[inline]
  pub(crate) const fn open_sends(&self) -> usize {
    self.open_sends
  }

  #[inline]
  pub(crate) fn largest_datagram(&self, max_empty_packet: usize) -> Option<usize> {
    if !self.peer_limits_applied {
      return None;
    }
    largest_datagram_for(self.peer_initial.max_datagram_frame_size, max_empty_packet)
  }

  /// Releases backing memory of every empty non-reserved pool.
  ///
  /// The control ring is only released when no stream lives and no
  /// connection-level control item is in flight; each level's waiting ring is
  /// only released when nothing for that level is in flight.
  pub(crate) fn rest(&mut self) {
    let mut released = false;
    if self.chunks.rest() {
      released = true;
    }
    if self.crypto.get(Level::Initial).live_items == 0 && self.wait.release_level(Level::Initial) {
      released = true;
    }
    if self.crypto.get(Level::Handshake).live_items == 0
      && self.wait.release_level(Level::Handshake)
    {
      released = true;
    }
    if self.live_data_items == 0
      && self.live_end_items == 0
      && self.crypto.get(Level::Data).live_items == 0
      && self.wait.release_level(Level::Data)
    {
      released = true;
    }
    if self.live_streams() == 0 && self.live_conn_ctrl_items == 0 && self.control.rest() {
      released = true;
    }
    if self.datagrams.rest() {
      released = true;
    }
    if self.recv_pool.rest() {
      released = true;
    }
    for st in &mut self.stores.by_kind {
      if st.rest() {
        released = true;
      }
    }
    #[cfg(feature = "simulation")]
    if released {
      self.marks |= MARK_STREAMS_PLUS_REST_RELEASED;
    }
    #[cfg(not(feature = "simulation"))]
    let _ = released;
  }

  #[inline]
  pub(crate) fn live_streams(&self) -> usize {
    self
      .stores
      .by_kind
      .iter()
      .fold(0usize, |a, s| a.saturating_add(s.live()))
  }

  #[inline]
  pub(crate) const fn live_chunks(&self) -> usize {
    self.chunks.total_live()
  }

  #[inline]
  pub(crate) const fn live_data_items(&self) -> usize {
    self.live_data_items
  }

  #[inline]
  pub(crate) const fn live_blocks(&self) -> usize {
    self.recv_pool.total_live_blocks()
  }

  #[inline]
  pub(crate) const fn live_stream_blocks(&self) -> usize {
    self.recv_pool.live_stream_blocks()
  }

  #[inline]
  pub(crate) const fn live_rows(&self) -> usize {
    self.recv_pool.live_rows()
  }

  // ── Events ─────────────────────────────────────────────────────────────────

  fn raise_event(&mut self, place: u32, bit: u8) {
    let tail = self.event_tail;
    {
      let Some((_, s)) = self.stores.get_mut(place) else {
        return;
      };
      if s.released {
        return;
      }
      s.events |= bit;
      if s.in_event_list {
        return;
      }
      s.in_event_list = true;
      s.event_prev = tail;
      s.event_next = NONE;
    }
    if tail == NONE {
      self.event_head = place;
    } else if let Some((_, t)) = self.stores.get_mut(tail) {
      t.event_next = place;
    }
    self.event_tail = place;
  }

  fn unlink_event(&mut self, place: u32) {
    let (prev, next) = {
      let Some((_, s)) = self.stores.get_mut(place) else {
        return;
      };
      if !s.in_event_list {
        return;
      }
      s.in_event_list = false;
      (
        core::mem::replace(&mut s.event_prev, NONE),
        core::mem::replace(&mut s.event_next, NONE),
      )
    };
    if prev == NONE {
      self.event_head = next;
    } else if let Some((_, p)) = self.stores.get_mut(prev) {
      p.event_next = next;
    }
    if next == NONE {
      self.event_tail = prev;
    } else if let Some((_, n)) = self.stores.get_mut(next) {
      n.event_prev = prev;
    }
  }

  fn maybe_fire_conn_room(&mut self) {
    if self.want_conn_room && self.peer_max_data > self.conn_send_used {
      self.want_conn_room = false;
      self.conn_events |= CONN_EVT_ROOM;
    }
    if self.want_mem_room
      && self.chunks.stream_chunks_used() < self.limits.max_chunks()
      && self.chunks.send_octets_used() < self.limits.max_send_octets()
    {
      self.want_mem_room = false;
      self.conn_events |= CONN_EVT_ROOM;
    }
  }

  fn maybe_fire_local_streams(&mut self, dir: StreamDir) {
    let kind = if dir.is_bidi() {
      StreamKind::LocalBidi
    } else {
      StreamKind::LocalUni
    };
    let has_slot = self
      .stores
      .by_kind
      .get(kind.as_usize())
      .is_some_and(|st| st.live() < st.cap());
    if *self.want_local_streams.get(dir)
      && *self.next_local_seq.get(dir) < *self.peer_max_streams.get(dir)
      && has_slot
    {
      *self.want_local_streams.get_mut(dir) = false;
      self.conn_events |= if dir.is_bidi() {
        CONN_EVT_STREAMS_BIDI
      } else {
        CONN_EVT_STREAMS_UNI
      };
    }
  }

  pub(crate) fn poll_event(&mut self) -> Option<StreamEvent> {
    for (bit, evt) in [
      (CONN_EVT_ROOM, StreamEvent::Room),
      (CONN_EVT_STREAMS_BIDI, StreamEvent::Streams(StreamDir::Bidi)),
      (CONN_EVT_STREAMS_UNI, StreamEvent::Streams(StreamDir::Uni)),
      (CONN_EVT_DATAGRAM_ROOM, StreamEvent::DatagramRoom),
    ] {
      if (self.conn_events & bit) != 0 {
        self.conn_events &= !bit;
        return Some(evt);
      }
    }
    while self.event_head != NONE {
      let place = self.event_head;
      let Some((id, s)) = self.stores.get_mut(place) else {
        self.event_head = NONE;
        self.event_tail = NONE;
        return None;
      };
      let number = s.attached;
      let evt = if (s.events & EVT_OPENED) != 0 {
        s.events &= !EVT_OPENED;
        Some(StreamEvent::Opened { stream: id, number })
      } else if (s.events & EVT_STREAM_ROOM) != 0 {
        s.events &= !EVT_STREAM_ROOM;
        Some(StreamEvent::StreamRoom { stream: id, number })
      } else if (s.events & EVT_STOPPED) != 0 {
        s.events &= !EVT_STOPPED;
        Some(StreamEvent::Stopped {
          stream: id,
          number,
          code: s.stopped_code,
        })
      } else if (s.events & EVT_FINISHED) != 0 {
        s.events &= !EVT_FINISHED;
        Some(StreamEvent::Finished { stream: id, number })
      } else if (s.events & EVT_RESET) != 0 {
        s.events &= !EVT_RESET;
        Some(StreamEvent::Reset {
          stream: id,
          number,
          code: s.peer_reset_code,
        })
      } else {
        None
      };
      let empty = s.events == 0;
      if empty {
        self.unlink_event(place);
        self.maybe_reclaim(place);
      }
      if evt.is_some() {
        return evt;
      }
    }
    None
  }

  // ── Configuration & Lifecycle ──────────────────────────────────────────────

  /// Applies peer transport-parameter flow-control and stream limits.
  ///
  /// Takes effect immediately on all live streams, so after early data it
  /// must be called only once no more 0-RTT packets are sent (RFC 9000
  /// Section 7.4.1).
  pub(crate) fn peer_limits(&mut self, next: PeerLimits) -> Result<(), TransportError> {
    if self.peer_limits_applied {
      let p = self.peer_initial;
      let dgram_shrunk = match (p.max_datagram_frame_size, next.max_datagram_frame_size) {
        (Some(a), None) => a > 0,
        (Some(a), Some(b)) => b < a,
        (None, _) => false,
      };
      if next.initial_max_data < p.initial_max_data
        || next.initial_max_stream_data_bidi_local < p.initial_max_stream_data_bidi_local
        || next.initial_max_stream_data_bidi_remote < p.initial_max_stream_data_bidi_remote
        || next.initial_max_stream_data_uni < p.initial_max_stream_data_uni
        || next.initial_max_streams_bidi < p.initial_max_streams_bidi
        || next.initial_max_streams_uni < p.initial_max_streams_uni
        || dgram_shrunk
      {
        return Err(TransportError::ProtocolViolation);
      }
    }
    self.peer_initial = next;
    self.peer_limits_applied = true;
    self.peer_max_data = self
      .peer_max_data
      .max(next.initial_max_data.min(varint::MAX));
    self.peer_max_streams.bidi = self
      .peer_max_streams
      .bidi
      .max(next.initial_max_streams_bidi.min(MAX_STREAMS_LIMIT));
    self.peer_max_streams.uni = self
      .peer_max_streams
      .uni
      .max(next.initial_max_streams_uni.min(MAX_STREAMS_LIMIT));
    for kind in [
      StreamKind::LocalBidi,
      StreamKind::LocalUni,
      StreamKind::PeerBidi,
    ] {
      let window = self.initial_send_window(kind);
      let mut add_head = NONE;
      let mut add_tail = NONE;
      if let Some(st) = self.stores.by_kind.get_mut(kind.as_usize()) {
        st.for_each_mut(|slot, _, s| {
          s.peer_max_data = s.peer_max_data.max(window);
          if s.want_stream_room && s.can_accept_send() && s.peer_max_data > s.queued_end {
            s.want_stream_room = false;
            if !s.released {
              s.events |= EVT_STREAM_ROOM;
              if !s.in_event_list {
                let place = make_place(kind, slot);
                s.in_event_list = true;
                s.event_prev = add_tail;
                s.event_next = NONE;
                if add_head == NONE {
                  add_head = place;
                }
                add_tail = place;
              }
            }
          }
        });
      }
      if add_head != NONE {
        let mut cur = add_tail;
        while let Some(prev) = self.stores.get(cur).map(|(_, s)| s.event_prev) {
          if prev == NONE {
            break;
          }
          if let Some((_, p)) = self.stores.get_mut(prev) {
            p.event_next = cur;
          }
          cur = prev;
        }
        let old_tail = self.event_tail;
        if let Some((_, h)) = self.stores.get_mut(add_head) {
          h.event_prev = old_tail;
        }
        if old_tail == NONE {
          self.event_head = add_head;
        } else if let Some((_, t)) = self.stores.get_mut(old_tail) {
          t.event_next = add_head;
        }
        self.event_tail = add_tail;
      }
    }
    self.maybe_fire_conn_room();
    self.maybe_fire_local_streams(StreamDir::Bidi);
    self.maybe_fire_local_streams(StreamDir::Uni);
    Ok(())
  }

  pub(crate) fn set_peer_streams(&mut self, dir: StreamDir, n: u32) {
    let max_cfg = if dir.is_bidi() {
      self.limits.max_peer_bidi_streams()
    } else {
      self.limits.max_peer_uni_streams()
    };
    let capped = u64::from(n.min(max_cfg));
    *self.peer_max_open.get_mut(dir) = capped;
    let target = self
      .peer_gone
      .get(dir)
      .saturating_add(capped)
      .min(MAX_STREAMS_LIMIT);
    if target > *self.peer_advertised_streams.get(dir) {
      let _ = self.control.ensure_places(1);
      *self.peer_advertised_streams.get_mut(dir) = target;
      let _ = self.control.push_streams(dir);
      #[cfg(feature = "simulation")]
      {
        self.marks |= MARK_STREAM_PEER_STREAMS_CREDIT_QUEUED;
      }
    }
  }

  pub(crate) fn set_window(&mut self, stream: StreamId, octets: u64) {
    let Some(place) = self.stores.find(stream, self.is_client) else {
      return;
    };
    if let Some((_, s)) = self.stores.get_mut(place) {
      s.recv_window_cap = octets.min(self.limits.stream_window());
    }
    let _ = self.control.ensure_places(1);
    self.maybe_update_stream_window(place, true);
  }

  pub(crate) fn set_rank(&mut self, stream: StreamId, rank: Rank, turns: bool) {
    if let Some(place) = self.stores.find(stream, self.is_client) {
      self.ranks.set_rank(place, rank, turns, &mut self.stores);
    }
  }

  pub(crate) fn attach(&mut self, stream: StreamId, number: u32) -> bool {
    let Some(place) = self.stores.find(stream, self.is_client) else {
      return false;
    };
    let Some((_, s)) = self.stores.get_mut(place) else {
      return false;
    };
    s.attached = Some(number);
    true
  }

  /// Discards all outbound and inbound CRYPTO state for `level`.
  ///
  /// `Recovery::discard` must be called before `Streams::discard` so every
  /// in-flight item for `level` is settled before its chunk slots are cleared
  /// and reused.
  pub(crate) fn discard(&mut self, level: Level) {
    if level == Level::Data {
      let target = CRYPTO_DATA;
      let chunks = &self.chunks;
      self.wait.retain_level(Level::Data, |it| match it {
        Item::Octets { chunk, .. } => chunks.get(chunk).is_none_or(|c| c.stream != target),
        _ => true,
      });
    } else {
      self.wait.clear_level(level);
    }
    self.chunks.clear_crypto_level(level);
    let c = self.crypto.get_mut(level);
    self.recv_pool.free_all(&mut c.recv, Some(level));
    c.unsent_head = NONE;
    c.unsent_tail = NONE;
    c.open_octets = 0;
    c.live_items = 0;
    c.discarded = true;
    #[cfg(feature = "simulation")]
    {
      self.marks |= MARK_STREAM_CRYPTO_DISCARDED;
    }
  }

  /// Resets all application-data stream state after 0-RTT is rejected.
  ///
  /// `Recovery::discard` for `Space::Data` must be called before
  /// `Streams::begin_again` so stale 0-RTT items are settled before chunk and
  /// stream slots are cleared and reused for 1-RTT data.
  pub(crate) fn begin_again(&mut self) {
    self.chunks.clear_stream_chunks();
    let chunks = &self.chunks;
    self.wait.retain_level(Level::Data, |it| match it {
      Item::Octets { chunk, .. } => chunks.get(chunk).is_some_and(|c| c.stream == CRYPTO_DATA),
      _ => false,
    });
    self.control.clear();
    for st in &mut self.stores.by_kind {
      st.for_each_mut(|_, _, e| self.recv_pool.free_all(&mut e.recv, None));
      st.clear();
    }
    self.ranks.clear();
    self.datagrams.clear();
    let peer_open = ByDir::new(
      u64::from(self.limits.max_peer_bidi_streams()),
      u64::from(self.limits.max_peer_uni_streams()),
    );
    self.peer_initial = PeerLimits::default();
    self.peer_limits_applied = false;
    self.peer_max_data = 0;
    self.peer_max_streams = ByDir::new(0, 0);
    self.data_blocked_at = NO_BLOCKED_LIMIT;
    self.streams_blocked_at = ByDir::new(NO_BLOCKED_LIMIT, NO_BLOCKED_LIMIT);
    self.conn_send_used = 0;
    self.live_data_items = 0;
    self.open_sends = 0;
    self.live_end_items = 0;
    self.live_conn_ctrl_items = 0;
    self.next_local_seq = ByDir::new(0, 0);
    self.next_peer_seq = ByDir::new(0, 0);
    self.peer_gone = ByDir::new(0, 0);
    debug_assert!(
      *self.peer_max_open.get(StreamDir::Bidi) <= *peer_open.get(StreamDir::Bidi)
        && *self.peer_max_open.get(StreamDir::Uni) <= *peer_open.get(StreamDir::Uni),
      "peer_max_open must never exceed transport parameter initial limits"
    );
    self.peer_advertised_streams = peer_open;
    self.conn_recv_max_data = self.limits.connection_window();
    self.conn_recv_highest = 0;
    self.conn_recv_consumed = 0;
    self.want_conn_room = false;
    self.want_mem_room = false;
    self.want_datagram_room = false;
    self.want_local_streams = ByDir::new(false, false);
    self.conn_events = 0;
    self.event_head = NONE;
    self.event_tail = NONE;
    #[cfg(feature = "simulation")]
    {
      self.marks |= MARK_STREAM_EARLY_DATA_BEGIN_AGAIN;
    }
  }

  // ── Stream Opening & Reclaiming ────────────────────────────────────────────

  #[inline]
  const fn initial_send_window(&self, kind: StreamKind) -> u64 {
    let raw = match kind {
      StreamKind::LocalBidi => self.peer_initial.initial_max_stream_data_bidi_remote,
      StreamKind::LocalUni => self.peer_initial.initial_max_stream_data_uni,
      StreamKind::PeerBidi => self.peer_initial.initial_max_stream_data_bidi_local,
      StreamKind::PeerUni => 0,
    };
    if raw > varint::MAX { varint::MAX } else { raw }
  }

  pub(crate) fn open(&mut self, dir: StreamDir) -> Result<StreamId, OpenError> {
    let seq = *self.next_local_seq.get(dir);
    if seq >= *self.peer_max_streams.get(dir) || seq > MAX_STREAM_INDEX {
      *self.want_local_streams.get_mut(dir) = true;
      self.queue_streams_blocked(dir);
      return Err(OpenError::PeerLimit);
    }
    let kind = if dir.is_bidi() {
      StreamKind::LocalBidi
    } else {
      StreamKind::LocalUni
    };
    let store = self
      .stores
      .by_kind
      .get_mut(kind.as_usize())
      .ok_or(OpenError::NoPlace)?;
    if store.live() >= store.cap() {
      *self.want_local_streams.get_mut(dir) = true;
      return Err(OpenError::NoPlace);
    }
    if !store.has_place() {
      return Err(OpenError::NoMemory);
    }
    let total_after = self.live_streams().saturating_add(1);
    self
      .control
      .ensure_for_streams(total_after)
      .map_err(|_| OpenError::NoMemory)?;
    let id = StreamId::from_parts(seq, self.is_client, dir).ok_or(OpenError::PeerLimit)?;
    let entry = StreamEntry::new(
      kind,
      self.initial_send_window(kind),
      self.limits.stream_window(),
    );
    let store = self
      .stores
      .by_kind
      .get_mut(kind.as_usize())
      .ok_or(OpenError::NoPlace)?;
    if store.insert(id, entry).is_none() {
      return Err(OpenError::NoMemory);
    }
    *self.next_local_seq.get_mut(dir) = seq.saturating_add(1);
    self.open_sends = self.open_sends.saturating_add(1);
    Ok(id)
  }

  /// Marks that the application has let go of `stream`.
  ///
  /// A stream's slot is never freed — and peer stream credit (`MAX_STREAMS`)
  /// is never advanced for it — until the application calls `release`, both
  /// halves have ended, and no chunks or in-flight/waiting items still name it.
  pub(crate) fn release(&mut self, stream: StreamId) -> bool {
    let Some(place) = self.stores.find(stream, self.is_client) else {
      return false;
    };
    let Some((_, s)) = self.stores.get_mut(place) else {
      return false;
    };
    if s.released {
      return false;
    }
    s.released = true;
    s.events = 0;
    self.unlink_event(place);
    self.maybe_reclaim(place);
    true
  }

  #[inline]
  fn maybe_reclaim(&mut self, place: u32) {
    let Some((id, s)) = self.stores.get(place) else {
      return;
    };
    if !s.is_reclaimable() {
      return;
    }
    let kind = split_place(place).0;
    self.ranks.remove(place, &mut self.stores);
    if self
      .stores
      .by_kind
      .get_mut(kind.as_usize())
      .and_then(|st| st.remove(id))
      .is_none()
    {
      return;
    }
    #[cfg(feature = "simulation")]
    {
      self.marks |= MARK_STREAM_RECLAIMED;
    }
    if kind.is_local() {
      self.maybe_fire_local_streams(kind.dir());
      return;
    }
    let dir = kind.dir();
    let gone = self.peer_gone.get(dir).saturating_add(1);
    *self.peer_gone.get_mut(dir) = gone;
    self.maybe_advertise_peer_streams(dir);
  }

  fn maybe_advertise_peer_streams(&mut self, dir: StreamDir) {
    let max_open = *self.peer_max_open.get(dir);
    let gone = *self.peer_gone.get(dir);
    let target = gone.saturating_add(max_open).min(MAX_STREAMS_LIMIT);
    let advertised = *self.peer_advertised_streams.get(dir);
    let pending = target.saturating_sub(advertised);
    if pending == 0 {
      return;
    }
    let avail = advertised.saturating_sub(*self.next_peer_seq.get(dir));
    let threshold = if avail == 0 {
      1
    } else {
      (max_open >> 2).max(1)
    };
    if pending >= threshold {
      *self.peer_advertised_streams.get_mut(dir) = target;
      let _ = self.control.push_streams(dir);
      #[cfg(feature = "simulation")]
      {
        self.marks |= MARK_STREAM_PEER_STREAMS_CREDIT_QUEUED;
      }
    }
  }

  // ── Outbound Flow Control, Finish, Reset & Stop ────────────────────────────

  pub(super) fn queue_stream_data_blocked(&mut self, place: u32) {
    let Some((_, s)) = self.stores.get(place) else {
      return;
    };
    let limit = s.peer_max_data;
    if s.blocked_at == limit {
      return;
    }
    if (s.ctrl_queued & CTRL_STREAM_DATA_BLOCKED) != 0 {
      if let Some((_, s)) = self.stores.get_mut(place) {
        s.blocked_at = limit;
      }
      return;
    }
    let _ = self.control.ensure_places(1);
    if let Some((_, s)) = self.stores.get_mut(place)
      && self.control.push_stream(
        &mut s.ctrl_queued,
        CTRL_STREAM_DATA_BLOCKED,
        Item::StreamDataBlocked(place),
      )
    {
      s.blocked_at = limit;
      s.refs = s.refs.saturating_add(1);
      #[cfg(feature = "simulation")]
      {
        self.marks |= MARK_STREAMS_PLUS_BLOCKED_QUEUED;
      }
    }
  }

  pub(super) fn queue_data_blocked(&mut self) {
    let limit = self.peer_max_data;
    if self.data_blocked_at == limit {
      return;
    }
    if self.control.is_data_blocked_queued() {
      self.data_blocked_at = limit;
      return;
    }
    let _ = self.control.ensure_places(1);
    if self.control.push_data_blocked() {
      self.data_blocked_at = limit;
      #[cfg(feature = "simulation")]
      {
        self.marks |= MARK_STREAMS_PLUS_BLOCKED_QUEUED;
      }
    }
  }

  fn queue_streams_blocked(&mut self, dir: StreamDir) {
    let limit = *self.peer_max_streams.get(dir);
    if *self.streams_blocked_at.get(dir) == limit {
      return;
    }
    if self.control.is_streams_blocked_queued(dir) {
      *self.streams_blocked_at.get_mut(dir) = limit;
      return;
    }
    let _ = self.control.ensure_places(1);
    if self.control.push_streams_blocked(dir) {
      *self.streams_blocked_at.get_mut(dir) = limit;
      #[cfg(feature = "simulation")]
      {
        self.marks |= MARK_STREAMS_PLUS_BLOCKED_QUEUED;
      }
    }
  }

  pub(crate) fn send_room(&mut self, stream: StreamId) -> SendRoom {
    let Some(place) = self.stores.find(stream, self.is_client) else {
      return SendRoom::closed();
    };
    let Some((_, s)) = self.stores.get_mut(place) else {
      return SendRoom::closed();
    };
    if !s.can_accept_send() {
      return SendRoom::closed();
    }
    let by_stream = s.peer_max_data.saturating_sub(s.queued_end);
    let by_conn = self.peer_max_data.saturating_sub(self.conn_send_used);
    let by_mem = if self.chunks.stream_chunks_used() >= self.limits.max_chunks() {
      0
    } else {
      self
        .limits
        .max_send_octets()
        .saturating_sub(self.chunks.send_octets_used())
    };
    let octets = by_stream.min(by_conn).min(by_mem);
    if octets > 0 {
      return SendRoom::open(octets);
    }
    if by_stream == 0 {
      s.want_stream_room = true;
      self.queue_stream_data_blocked(place);
      SendRoom::blocked(Held::Stream)
    } else if by_conn == 0 {
      self.want_conn_room = true;
      self.queue_data_blocked();
      SendRoom::blocked(Held::Connection)
    } else {
      self.want_mem_room = true;
      SendRoom::blocked(Held::Memory)
    }
  }

  pub(crate) fn finish(&mut self, stream: StreamId) -> Result<(), SendError> {
    let place = self
      .stores
      .find(stream, self.is_client)
      .ok_or(SendError::InvalidState)?;
    let (_, s) = self.stores.get_mut(place).ok_or(SendError::InvalidState)?;
    if !s.can_accept_send() {
      return Err(SendError::InvalidState);
    }
    s.finish_called = true;
    self.ranks.enqueue(place, &mut self.stores);
    Ok(())
  }

  pub(crate) fn reset(&mut self, stream: StreamId, code: u64) -> bool {
    self
      .stores
      .find(stream, self.is_client)
      .is_some_and(|p| self.reset_place(p, code))
  }

  fn reset_place(&mut self, place: u32, code: u64) -> bool {
    if code > varint::MAX {
      return false;
    }
    let Some((_, s)) = self.stores.get_mut(place) else {
      return false;
    };
    if s.send_ended || s.reset_code.is_some() {
      return false;
    }
    let unsent = s.queued_end.saturating_sub(s.sent_end);
    s.queued_end = s.sent_end;
    s.open_octets = s.open_octets.saturating_sub(unsent);
    s.finish_called = false;
    s.reset_code = Some(code);
    let mut cur = core::mem::replace(&mut s.unsent_head, NONE);
    s.unsent_tail = NONE;
    let mut freed = 0u32;
    while cur != NONE {
      let Some(m) = self.chunks.get_mut(cur) else {
        break;
      };
      let next = core::mem::replace(&mut m.next, NONE);
      m.open = m.open.saturating_sub(m.len.saturating_sub(m.sent));
      m.sent = m.len;
      if m.open == 0 && self.chunks.free(cur).is_some() {
        freed = freed.saturating_add(1);
      }
      cur = next;
    }
    let _ = self.control.ensure_places(1);
    s.refs = s.refs.saturating_sub(freed);
    if self
      .control
      .push_stream(&mut s.ctrl_queued, CTRL_RESET, Item::Reset(place))
    {
      s.refs = s.refs.saturating_add(1);
    }
    self.conn_send_used = self.conn_send_used.saturating_sub(unsent);
    self.ranks.remove(place, &mut self.stores);
    self.maybe_fire_conn_room();
    true
  }

  pub(crate) fn stop(&mut self, stream: StreamId, code: u64) -> bool {
    if code > varint::MAX {
      return false;
    }
    let Some(place) = self.stores.find(stream, self.is_client) else {
      return false;
    };
    let _ = self.control.ensure_places(2);
    let Some((_, s)) = self.stores.get_mut(place) else {
      return false;
    };
    if s.recv_ended {
      return false;
    }
    self.recv_pool.free_all(&mut s.recv, None);
    let credit = s.recv.highest.saturating_sub(s.recv.read);
    s.recv.read = s.recv.highest;
    let all_arrived = s.recv.final_size.is_some_and(|fs| s.recv.ready >= fs);
    if all_arrived {
      s.recv.end_delivered = true;
      s.recv_ended = true;
    } else if !s.stopped_locally {
      s.stopped_locally = true;
      s.stop_code = code;
      if self
        .control
        .push_stream(&mut s.ctrl_queued, CTRL_STOP, Item::Stop(place))
      {
        s.refs = s.refs.saturating_add(1);
      }
    }
    self.credit_connection(credit);
    if all_arrived {
      self.maybe_reclaim(place);
    }
    true
  }

  // ── Receive Window Updates ─────────────────────────────────────────────────

  #[inline]
  fn credit_connection(&mut self, octets: u64) {
    if octets > 0 {
      self.conn_recv_consumed = self.conn_recv_consumed.saturating_add(octets);
    }
    self.maybe_update_conn_window();
  }

  fn maybe_update_conn_window(&mut self) {
    let cap = self.limits.connection_window();
    let target = self.conn_recv_consumed.saturating_add(cap).min(varint::MAX);
    let pending = target.saturating_sub(self.conn_recv_max_data);
    if pending == 0 {
      return;
    }
    let avail = self
      .conn_recv_max_data
      .saturating_sub(self.conn_recv_highest);
    if pending >= window_threshold(avail, cap, self.limits.connection_update_threshold()) {
      self.conn_recv_max_data = target;
      let _ = self.control.push_window();
      #[cfg(feature = "simulation")]
      {
        self.marks |= MARK_STREAM_FLOW_WINDOW_UPDATE_QUEUED;
      }
    }
  }

  #[inline]
  fn maybe_update_stream_window(&mut self, place: u32, force: bool) {
    let Some((_, s)) = self.stores.get_mut(place) else {
      return;
    };
    if s.recv_ended || s.stopped_locally || s.recv.final_size.is_some() {
      return;
    }
    let cap = s.recv_window_cap;
    let target = s.recv.read.saturating_add(cap).min(varint::MAX);
    let pending = target.saturating_sub(s.recv_max_data);
    if pending == 0 {
      return;
    }
    let threshold = if force {
      1
    } else {
      window_threshold(
        s.recv_max_data.saturating_sub(s.recv.highest),
        cap,
        self.limits.stream_update_threshold(),
      )
    };
    if pending >= threshold {
      s.recv_max_data = target;
      if self.control.push_stream(
        &mut s.ctrl_queued,
        CTRL_STREAM_WINDOW,
        Item::StreamWindow(place),
      ) {
        s.refs = s.refs.saturating_add(1);
        #[cfg(feature = "simulation")]
        {
          self.marks |= MARK_STREAM_FLOW_WINDOW_UPDATE_QUEUED;
        }
      }
    }
  }

  // ── Control Frame Writing (Non-Allocating) ─────────────────────────────────

  pub(super) fn force_update_conn_window(&mut self) {
    let cap = self.limits.connection_window();
    let target = self.conn_recv_consumed.saturating_add(cap).min(varint::MAX);
    let pending = target.saturating_sub(self.conn_recv_max_data);
    if pending == 0 {
      return;
    }
    let queued = self.control.is_window_queued()
      || self.control.push_window()
      || (self.control.ensure_places(1).is_ok() && self.control.push_window());
    if queued {
      self.conn_recv_max_data = target;
      #[cfg(feature = "simulation")]
      {
        self.marks |=
          MARK_STREAM_FLOW_WINDOW_UPDATE_QUEUED | MARK_STREAMS_PLUS_BLOCKED_FORCED_WINDOW;
      }
    }
  }

  fn drop_stream_ctrl(&mut self, place: u32, bit: u8) {
    let _ = self.control.pop();
    if let Some((_, s)) = self.stores.get_mut(place) {
      s.ctrl_queued &= !bit;
      s.refs = s.refs.saturating_sub(1);
    }
    self.maybe_reclaim(place);
  }

  pub(crate) fn write_control(
    &mut self,
    out: &mut [u8],
    mut item: impl FnMut(Item) -> bool,
  ) -> usize {
    let mut pos = 0usize;
    while let Some(front) = self.control.front() {
      let (frame, clear) = match front {
        Item::Reset(p) => {
          let Some((id, s)) = self.stores.get(p) else {
            self.drop_stream_ctrl(p, CTRL_RESET);
            continue;
          };
          let Some(code) = (!s.send_ended).then_some(s.reset_code).flatten() else {
            self.drop_stream_ctrl(p, CTRL_RESET);
            continue;
          };
          let Ok(f) = ResetStreamFrame::new(id.get(), code, s.sent_end) else {
            self.drop_stream_ctrl(p, CTRL_RESET);
            continue;
          };
          (Frame::ResetStream(f), Some((p, CTRL_RESET)))
        }
        Item::Stop(p) => {
          let Some((id, s)) = self.stores.get(p) else {
            self.drop_stream_ctrl(p, CTRL_STOP);
            continue;
          };
          if s.recv_ended || !s.stopped_locally {
            self.drop_stream_ctrl(p, CTRL_STOP);
            continue;
          }
          let Ok(f) = StopSendingFrame::new(id.get(), s.stop_code) else {
            self.drop_stream_ctrl(p, CTRL_STOP);
            continue;
          };
          (Frame::StopSending(f), Some((p, CTRL_STOP)))
        }
        Item::StreamWindow(p) => {
          let Some((id, s)) = self.stores.get(p) else {
            self.drop_stream_ctrl(p, CTRL_STREAM_WINDOW);
            continue;
          };
          if s.recv_ended || s.stopped_locally || s.recv.final_size.is_some() {
            self.drop_stream_ctrl(p, CTRL_STREAM_WINDOW);
            continue;
          }
          let Ok(f) = MaxStreamDataFrame::new(id.get(), s.recv_max_data) else {
            self.drop_stream_ctrl(p, CTRL_STREAM_WINDOW);
            continue;
          };
          (Frame::MaxStreamData(f), Some((p, CTRL_STREAM_WINDOW)))
        }
        Item::Window => match MaxDataFrame::new(self.conn_recv_max_data) {
          Ok(f) => (Frame::MaxData(f), None),
          Err(_) => {
            let _ = self.control.pop();
            continue;
          }
        },
        Item::Streams(dir) => {
          match MaxStreamsFrame::new(dir, *self.peer_advertised_streams.get(dir)) {
            Ok(f) => (Frame::MaxStreams(f), None),
            Err(_) => {
              let _ = self.control.pop();
              continue;
            }
          }
        }
        Item::StreamDataBlocked(p) => {
          let Some((id, s)) = self.stores.get(p) else {
            self.drop_stream_ctrl(p, CTRL_STREAM_DATA_BLOCKED);
            continue;
          };
          if !s.can_accept_send() || s.blocked_at != s.peer_max_data {
            #[cfg(feature = "simulation")]
            if s.blocked_at != s.peer_max_data {
              self.marks |= MARK_STREAMS_PLUS_BLOCKED_DROPPED_STALE;
            }
            self.drop_stream_ctrl(p, CTRL_STREAM_DATA_BLOCKED);
            continue;
          }
          let Ok(f) = StreamDataBlockedFrame::new(id.get(), s.peer_max_data) else {
            self.drop_stream_ctrl(p, CTRL_STREAM_DATA_BLOCKED);
            continue;
          };
          (
            Frame::StreamDataBlocked(f),
            Some((p, CTRL_STREAM_DATA_BLOCKED)),
          )
        }
        Item::DataBlocked => {
          if self.data_blocked_at != self.peer_max_data {
            #[cfg(feature = "simulation")]
            {
              self.marks |= MARK_STREAMS_PLUS_BLOCKED_DROPPED_STALE;
            }
            let _ = self.control.pop();
            continue;
          }
          match DataBlockedFrame::new(self.peer_max_data) {
            Ok(f) => (Frame::DataBlocked(f), None),
            Err(_) => {
              let _ = self.control.pop();
              continue;
            }
          }
        }
        Item::StreamsBlocked(dir) => {
          let cur_limit = *self.peer_max_streams.get(dir);
          if *self.streams_blocked_at.get(dir) != cur_limit {
            #[cfg(feature = "simulation")]
            {
              self.marks |= MARK_STREAMS_PLUS_BLOCKED_DROPPED_STALE;
            }
            let _ = self.control.pop();
            continue;
          }
          match StreamsBlockedFrame::new(dir, cur_limit) {
            Ok(f) => (Frame::StreamsBlocked(f), None),
            Err(_) => {
              let _ = self.control.pop();
              continue;
            }
          }
        }
        Item::Octets { .. } | Item::End(_) => {
          let _ = self.control.pop();
          continue;
        }
      };
      let Ok(needed) = frame.encoded_len() else {
        break;
      };
      if needed > out.len().saturating_sub(pos) || !item(front) {
        break;
      }
      let _ = self.control.pop();
      if let Some((place, bit)) = clear {
        if let Some((_, s)) = self.stores.get_mut(place) {
          s.ctrl_queued &= !bit;
        }
      } else {
        self.live_conn_ctrl_items = self.live_conn_ctrl_items.saturating_add(1);
      }
      if let Some(dst) = out.get_mut(pos..)
        && let Ok(n) = frame.encode(dst)
      {
        pos = pos.saturating_add(n);
      }
    }
    pos
  }

  // ── Settlement (Non-Allocating) ────────────────────────────────────────────

  fn settle_stream_ctrl(&mut self, place: u32, fate: Fate, bit: u8, item: Item, end_send: bool) {
    let mut drop_ref = fate == Fate::Acked;
    if let Some((_, s)) = self.stores.get_mut(place) {
      if fate == Fate::Acked {
        if end_send && !s.send_ended {
          s.send_ended = true;
          self.open_sends = self.open_sends.saturating_sub(1);
        }
      } else {
        let keep = match item {
          Item::Reset(_) => !s.send_ended,
          Item::Stop(_) => !s.recv_ended && s.stopped_locally,
          Item::StreamWindow(_) => {
            !s.recv_ended && !s.stopped_locally && s.recv.final_size.is_none()
          }
          Item::StreamDataBlocked(_) => s.can_accept_send() && s.blocked_at == s.peer_max_data,
          _ => false,
        };
        if !keep || !self.control.push_stream(&mut s.ctrl_queued, bit, item) {
          drop_ref = true;
        }
      }
      if drop_ref {
        s.refs = s.refs.saturating_sub(1);
      }
    }
    if drop_ref {
      self.maybe_reclaim(place);
    }
  }

  pub(crate) fn settle(&mut self, item: Item, fate: Fate) {
    match item {
      Item::Octets { chunk, len, .. } => {
        let Some(owner) = self.chunks.get(chunk).map(|m| m.stream) else {
          return;
        };
        if let Some(lvl) = crypto_level(owner) {
          let c = self.crypto.get_mut(lvl);
          if c.discarded {
            return;
          }
          if fate == Fate::Lost {
            let waits = self.wait.push(lvl, item);
            debug_assert!(waits, "an item has a place before it is made");
            return;
          }
          c.live_items = c.live_items.saturating_sub(1);
          c.open_octets = c.open_octets.saturating_sub(u64::from(len));
          let free_now = self.chunks.get_mut(chunk).is_some_and(|m| {
            m.open = m.open.saturating_sub(u32::from(len));
            m.open == 0
          });
          if free_now {
            let _ = self.chunks.free(chunk);
          }
          return;
        }
        let is_reset = self
          .stores
          .get(owner)
          .is_none_or(|(_, s)| s.reset_code.is_some() || s.send_ended);
        if fate == Fate::Lost && !is_reset {
          let waits = self.wait.push(Level::Data, item);
          debug_assert!(waits, "an item has a place before it is made");
        } else {
          self.ack_stream_octets(owner, chunk, len);
        }
      }
      Item::End(place) => {
        let is_reset = self
          .stores
          .get(place)
          .is_none_or(|(_, s)| s.reset_code.is_some() || s.send_ended);
        if fate == Fate::Lost && !is_reset {
          let waits = self.wait.push(Level::Data, item);
          debug_assert!(waits, "an item has a place before it is made");
          return;
        }
        self.live_end_items = self.live_end_items.saturating_sub(1);
        let mut finished = false;
        if let Some((_, s)) = self.stores.get_mut(place) {
          s.refs = s.refs.saturating_sub(1);
          if fate == Fate::Acked && !s.send_ended && s.reset_code.is_none() {
            s.end_acked = true;
            if s.open_octets == 0 {
              s.send_ended = true;
              self.open_sends = self.open_sends.saturating_sub(1);
              finished = true;
            }
          }
        }
        if finished {
          self.raise_event(place, EVT_FINISHED);
        }
        self.maybe_reclaim(place);
      }
      Item::Reset(p) => self.settle_stream_ctrl(p, fate, CTRL_RESET, item, true),
      Item::Stop(p) => self.settle_stream_ctrl(p, fate, CTRL_STOP, item, false),
      Item::StreamWindow(p) => self.settle_stream_ctrl(p, fate, CTRL_STREAM_WINDOW, item, false),
      Item::StreamDataBlocked(p) => {
        self.settle_stream_ctrl(p, fate, CTRL_STREAM_DATA_BLOCKED, item, false)
      }
      Item::Window => {
        self.live_conn_ctrl_items = self.live_conn_ctrl_items.saturating_sub(1);
        if fate == Fate::Lost {
          let _ = self.control.push_window();
        }
      }
      Item::Streams(dir) => {
        self.live_conn_ctrl_items = self.live_conn_ctrl_items.saturating_sub(1);
        if fate == Fate::Lost {
          let _ = self.control.push_streams(dir);
        }
      }
      Item::DataBlocked => {
        self.live_conn_ctrl_items = self.live_conn_ctrl_items.saturating_sub(1);
        if fate == Fate::Lost && self.data_blocked_at == self.peer_max_data {
          let _ = self.control.push_data_blocked();
        }
      }
      Item::StreamsBlocked(dir) => {
        self.live_conn_ctrl_items = self.live_conn_ctrl_items.saturating_sub(1);
        if fate == Fate::Lost
          && *self.streams_blocked_at.get(dir) == *self.peer_max_streams.get(dir)
        {
          let _ = self.control.push_streams_blocked(dir);
        }
      }
    }
  }

  #[inline]
  fn ack_stream_octets(&mut self, place: u32, chunk: u32, len: u16) {
    self.live_data_items = self.live_data_items.saturating_sub(1);
    let free_chunk = self.chunks.get_mut(chunk).is_some_and(|m| {
      m.open = m.open.saturating_sub(u32::from(len));
      m.open == 0
    });
    let chunk_freed = free_chunk && self.chunks.free(chunk).is_some();
    let mut finished = false;
    if let Some((_, s)) = self.stores.get_mut(place) {
      s.open_octets = s.open_octets.saturating_sub(u64::from(len));
      s.refs = s
        .refs
        .saturating_sub(1u32.saturating_add(u32::from(chunk_freed)));
      if !s.send_ended && s.reset_code.is_none() && s.end_acked && s.open_octets == 0 {
        s.send_ended = true;
        self.open_sends = self.open_sends.saturating_sub(1);
        finished = true;
      }
    }
    if chunk_freed {
      self.maybe_fire_conn_room();
    }
    if finished {
      self.raise_event(place, EVT_FINISHED);
    }
    self.maybe_reclaim(place);
  }
}

#[cfg(test)]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct StreamSnapshot {
  pub(crate) place: u32,
  pub(crate) queued_end: u64,
  pub(crate) sent_end: u64,
  pub(crate) open_octets: u64,
  pub(crate) peer_max_data: u64,
  pub(crate) recv_read: u64,
  pub(crate) recv_ready: u64,
  pub(crate) recv_highest: u64,
  pub(crate) recv_max_data: u64,
  pub(crate) final_size: Option<u64>,
  pub(crate) refs: u32,
  pub(crate) send_ended: bool,
  pub(crate) recv_ended: bool,
  pub(crate) reset_code: Option<u64>,
  pub(crate) stopped_locally: bool,
}
