//! Independent reference model representing every stream's receive buffer as a
//! `BTreeMap<u64, u8>` and flow-control windows as explicit sums. Asserts exact
//! equality of every answer, delivered octet, event, and transport error across
//! randomized operation traces.

use std::{
  alloc::Global,
  collections::{BTreeMap, VecDeque},
  vec,
  vec::Vec,
};

use crate::{
  Held, TransportError,
  frame::{
    DataBlockedFrame, Frame, MaxDataFrame, MaxStreamDataFrame, MaxStreamsFrame, ResetStreamFrame,
    StopSendingFrame, StreamDataBlockedFrame, StreamDir, StreamFrame, decode_payload,
  },
  limits::Limits,
  recovery::Fate,
  stream::{
    Needed, Streams,
    datagram::datagram_frame_len,
    types::{
      DatagramError, Item, Level, OpenError, PeerLimits, SendError, StreamEvent, StreamId, WhenFull,
    },
  },
};

use super::{Rng, peer_limits_for};

#[inline]
fn check_real(real: &Streams<Vec<u8>, Global>, seed: u64, ctx: &str) {
  #[cfg(feature = "simulation")]
  real
    .check()
    .unwrap_or_else(|b| panic!("seed {seed}: Streams::check failed after {ctx}: {b:?}"));
  #[cfg(not(feature = "simulation"))]
  let _ = (real, seed, ctx);
}

struct ModelStream {
  can_send: bool,
  peer_max_data: u64,
  blocked_at: u64,
  queued_end: u64,
  finish_called: bool,
  reset_code: Option<u64>,
  send_ended: bool,
  map: BTreeMap<u64, u8>,
  read: u64,
  ready: u64,
  highest: u64,
  final_size: Option<u64>,
  recv_max_data: u64,
  stopped_locally: bool,
  peer_reset: bool,
  recv_ended: bool,
  end_delivered: bool,
  attached: Option<u32>,
  released: bool,
}

impl ModelStream {
  fn new(can_send: bool, can_recv: bool, peer_max_data: u64, recv_window: u64) -> Self {
    Self {
      can_send,
      peer_max_data,
      blocked_at: u64::MAX,
      queued_end: 0,
      finish_called: false,
      reset_code: None,
      send_ended: !can_send,
      map: BTreeMap::new(),
      read: 0,
      ready: 0,
      highest: 0,
      final_size: None,
      recv_max_data: recv_window,
      stopped_locally: false,
      peer_reset: false,
      recv_ended: !can_recv,
      end_delivered: false,
      attached: None,
      released: false,
    }
  }

  fn can_accept_send(&self) -> bool {
    self.can_send && !self.send_ended && !self.finish_called && self.reset_code.is_none()
  }

  fn advance_ready(&mut self) {
    while self.final_size.is_none_or(|fs| self.ready < fs) && self.map.contains_key(&self.ready) {
      self.ready += 1;
    }
  }
}

struct SecondModel {
  is_client: bool,
  limits: Limits,
  peer_initial: PeerLimits,
  peer_max_data: u64,
  peer_max_streams: [u64; 2],
  data_blocked_at: u64,
  streams_blocked_at: [u64; 2],
  conn_send_used: u64,
  next_local_seq: [u64; 2],
  next_peer_seq: [u64; 2],
  peer_gone: [u64; 2],
  peer_advertised: [u64; 2],
  conn_recv_max_data: u64,
  conn_recv_highest: u64,
  conn_recv_consumed: u64,
  want_local_streams: [bool; 2],
  want_datagram_room: bool,
  datagrams: VecDeque<Vec<u8>>,
  sent_datagrams: u64,
  dropped_datagrams: u64,
  streams: BTreeMap<StreamId, ModelStream>,
  events: VecDeque<StreamEvent>,
}

impl SecondModel {
  fn new(is_client: bool, limits: Limits, pl: PeerLimits) -> Self {
    Self {
      is_client,
      limits,
      peer_initial: pl,
      peer_max_data: pl.initial_max_data,
      peer_max_streams: [pl.initial_max_streams_bidi, pl.initial_max_streams_uni],
      data_blocked_at: u64::MAX,
      streams_blocked_at: [u64::MAX, u64::MAX],
      conn_send_used: 0,
      next_local_seq: [0, 0],
      next_peer_seq: [0, 0],
      peer_gone: [0, 0],
      peer_advertised: [
        u64::from(limits.max_peer_bidi_streams()),
        u64::from(limits.max_peer_uni_streams()),
      ],
      conn_recv_max_data: limits.connection_window(),
      conn_recv_highest: 0,
      conn_recv_consumed: 0,
      want_local_streams: [false, false],
      want_datagram_room: false,
      datagrams: VecDeque::new(),
      sent_datagrams: 0,
      dropped_datagrams: 0,
      streams: BTreeMap::new(),
      events: VecDeque::new(),
    }
  }

  fn open_sends(&self) -> usize {
    self.streams.values().filter(|s| !s.send_ended).count()
  }

  fn is_local(&self, id: StreamId) -> bool {
    id.is_client_initiated() == self.is_client
  }

  fn has_pending_event_for(&self, id: StreamId) -> bool {
    self.events.iter().any(|e| match *e {
      StreamEvent::Opened { stream, .. }
      | StreamEvent::Finished { stream, .. }
      | StreamEvent::Stopped { stream, .. }
      | StreamEvent::Reset { stream, .. }
      | StreamEvent::StreamRoom { stream, .. } => stream == id,
      StreamEvent::Room | StreamEvent::Streams(_) | StreamEvent::DatagramRoom => false,
    })
  }

  fn maybe_reclaim(&mut self, id: StreamId, real_still_live: bool) {
    if real_still_live || self.has_pending_event_for(id) {
      return;
    }
    let Some(s) = self.streams.get(&id) else {
      return;
    };
    if !(s.released && s.send_ended && s.recv_ended) {
      return;
    }
    self.streams.remove(&id);
    if !self.is_local(id) {
      let d = if id.is_bidi() { 0 } else { 1 };
      self.peer_gone[d] += 1;
      self.maybe_advertise_peer_streams(d);
    }
  }

  fn maybe_advertise_peer_streams(&mut self, d: usize) {
    let max_open = if d == 0 {
      u64::from(self.limits.max_peer_bidi_streams())
    } else {
      u64::from(self.limits.max_peer_uni_streams())
    };
    let target = self.peer_gone[d]
      .saturating_add(max_open)
      .min(crate::frame::MAX_STREAMS_LIMIT);
    let pending = target.saturating_sub(self.peer_advertised[d]);
    if pending == 0 {
      return;
    }
    let avail = self.peer_advertised[d].saturating_sub(self.next_peer_seq[d]);
    let threshold = if avail == 0 { 1 } else { (max_open / 4).max(1) };
    if pending >= threshold {
      self.peer_advertised[d] = target;
    }
  }

  fn open(&mut self, dir: StreamDir) -> Result<StreamId, OpenError> {
    let d = if dir.is_bidi() { 0 } else { 1 };
    let seq = self.next_local_seq[d];
    if seq >= self.peer_max_streams[d] {
      self.want_local_streams[d] = true;
      self.streams_blocked_at[d] = self.peer_max_streams[d];
      return Err(OpenError::PeerLimit);
    }
    let cap = if dir.is_bidi() {
      self.limits.max_local_bidi_streams() as usize
    } else {
      self.limits.max_local_uni_streams() as usize
    };
    let live = self
      .streams
      .iter()
      .filter(|&(id, _)| self.is_local(*id) && id.dir() == dir)
      .count();
    if live >= cap {
      self.want_local_streams[d] = true;
      return Err(OpenError::NoPlace);
    }
    let id = StreamId::from_parts(seq, self.is_client, dir).unwrap();
    let send_init = if dir.is_bidi() {
      self.peer_initial.initial_max_stream_data_bidi_remote
    } else {
      self.peer_initial.initial_max_stream_data_uni
    };
    self.streams.insert(
      id,
      ModelStream::new(true, dir.is_bidi(), send_init, self.limits.stream_window()),
    );
    self.next_local_seq[d] += 1;
    Ok(id)
  }

  fn resolve(
    &mut self,
    id: StreamId,
    need_send: bool,
    need_recv: bool,
  ) -> Result<bool, TransportError> {
    let local = self.is_local(id);
    let can_send = local || id.is_bidi();
    let can_recv = !local || id.is_bidi();
    if (need_send && !can_send) || (need_recv && !can_recv) {
      return Err(TransportError::StreamStateError);
    }
    let d = if id.is_bidi() { 0 } else { 1 };
    let seq = id.index();
    if local {
      if seq >= self.next_local_seq[d] {
        return Err(TransportError::StreamStateError);
      }
      return Ok(self.streams.contains_key(&id));
    }
    if seq >= self.peer_advertised[d] {
      return Err(TransportError::StreamLimitError);
    }
    if seq >= self.next_peer_seq[d] {
      for k in self.next_peer_seq[d]..=seq {
        let pid = StreamId::from_parts(k, !self.is_client, id.dir()).unwrap();
        let send_init = if id.is_bidi() {
          self.peer_initial.initial_max_stream_data_bidi_local
        } else {
          0
        };
        self.streams.insert(
          pid,
          ModelStream::new(id.is_bidi(), true, send_init, self.limits.stream_window()),
        );
        self.events.push_back(StreamEvent::Opened {
          stream: pid,
          number: None,
        });
      }
      self.next_peer_seq[d] = seq + 1;
      self.maybe_advertise_peer_streams(d);
    }
    Ok(self.streams.contains_key(&id))
  }

  fn credit_conn(&mut self, n: u64) {
    self.conn_recv_consumed += n;
    let cap = self.limits.connection_window();
    let target = self
      .conn_recv_consumed
      .saturating_add(cap)
      .min(crate::varint::MAX);
    let pending = target.saturating_sub(self.conn_recv_max_data);
    if pending == 0 {
      return;
    }
    let avail = self
      .conn_recv_max_data
      .saturating_sub(self.conn_recv_highest);
    let thr = if avail == 0 {
      1
    } else {
      u64::from(self.limits.connection_update_threshold())
        .min((cap / 2).max(1))
        .max(1)
    };
    if pending >= thr {
      self.conn_recv_max_data = target;
    }
  }

  fn credit_stream(&mut self, id: StreamId) {
    let Some(s) = self.streams.get_mut(&id) else {
      return;
    };
    if s.recv_ended || s.stopped_locally || s.final_size.is_some() {
      return;
    }
    let cap = self.limits.stream_window();
    let target = s.read + cap;
    let pending = target.saturating_sub(s.recv_max_data);
    let avail = s.recv_max_data.saturating_sub(s.highest);
    let thr = if avail == 0 {
      1
    } else {
      u64::from(self.limits.stream_update_threshold())
        .min((cap / 2).max(1))
        .max(1)
    };
    if pending >= thr {
      s.recv_max_data = target;
    }
  }

  fn force_credit_conn(&mut self, reported_limit: u64) {
    if reported_limit != self.conn_recv_max_data {
      return;
    }
    let cap = self.limits.connection_window();
    let target = self
      .conn_recv_consumed
      .saturating_add(cap)
      .min(crate::varint::MAX);
    if target > self.conn_recv_max_data {
      self.conn_recv_max_data = target;
    }
  }

  fn force_credit_stream(&mut self, id: StreamId, reported_limit: u64) {
    let Some(s) = self.streams.get_mut(&id) else {
      return;
    };
    if s.recv_ended || s.stopped_locally || s.final_size.is_some() {
      return;
    }
    if reported_limit != s.recv_max_data {
      return;
    }
    let target = s
      .read
      .saturating_add(self.limits.stream_window())
      .min(crate::varint::MAX);
    if target > s.recv_max_data {
      s.recv_max_data = target;
    }
  }

  fn send_datagram(
    &mut self,
    data: Vec<u8>,
    max_empty_packet: usize,
    when_full: WhenFull,
  ) -> Result<(), DatagramError> {
    let Some(peer_limit) = self.peer_initial.max_datagram_frame_size else {
      return Err(DatagramError::NotAgreed);
    };
    if peer_limit == 0 {
      return Err(DatagramError::NotAgreed);
    }
    let Some(frame_len) = datagram_frame_len(data.len()) else {
      return Err(DatagramError::TooLong);
    };
    if (frame_len as u64) > peer_limit || frame_len > max_empty_packet {
      return Err(DatagramError::TooLong);
    }
    let cap = self.limits.max_datagrams();
    if cap == 0 {
      self.want_datagram_room = true;
      return Err(DatagramError::Full);
    }
    if self.datagrams.len() >= cap {
      match when_full {
        WhenFull::Refuse => {
          self.want_datagram_room = true;
          return Err(DatagramError::Full);
        }
        WhenFull::DropOldest => {
          let _ = self.datagrams.pop_front();
          self.dropped_datagrams += 1;
        }
      }
    }
    self.datagrams.push_back(data);
    Ok(())
  }

  fn write_datagram(&mut self, room: usize, max_empty_packet: usize) -> usize {
    let len_before = self.datagrams.len();
    let mut pos = 0usize;
    while let Some(front) = self.datagrams.front() {
      let Some(frame_len) = datagram_frame_len(front.len()) else {
        self.datagrams.pop_front();
        self.dropped_datagrams += 1;
        continue;
      };
      let over_peer = self
        .peer_initial
        .max_datagram_frame_size
        .is_none_or(|l| l == 0 || (frame_len as u64) > l);
      if over_peer || frame_len > max_empty_packet {
        self.datagrams.pop_front();
        self.dropped_datagrams += 1;
        continue;
      }
      if frame_len > room.saturating_sub(pos) {
        break;
      }
      self.datagrams.pop_front();
      self.sent_datagrams += 1;
      pos += frame_len;
    }
    if self.datagrams.len() < len_before && self.want_datagram_room {
      self.want_datagram_room = false;
      self.events.push_back(StreamEvent::DatagramRoom);
    }
    pos
  }

  fn receive(
    &mut self,
    sf: &StreamFrame<'_>,
    take_budget: usize,
  ) -> Result<(Vec<u8>, bool), TransportError> {
    let id = StreamId::new(sf.stream_id()).unwrap();
    let (offset, data, fin) = (sf.offset(), sf.data(), sf.fin());
    let frame_end = offset + data.len() as u64;
    if !self.resolve(id, false, true)? {
      return Ok((Vec::new(), false));
    }
    let s = self.streams.get(&id).unwrap();
    if let Some(fs) = s.final_size {
      if frame_end > fs || (fin && frame_end != fs) {
        return Err(TransportError::FinalSizeError);
      }
    } else if fin && frame_end < s.highest {
      return Err(TransportError::FinalSizeError);
    }
    let delta = frame_end.saturating_sub(s.highest);
    if frame_end > s.recv_max_data || self.conn_recv_highest + delta > self.conn_recv_max_data {
      return Err(TransportError::FlowControlError);
    }
    self.conn_recv_highest += delta;
    let s = self.streams.get_mut(&id).unwrap();
    if fin {
      s.final_size = Some(frame_end);
    }
    s.highest = s.highest.max(frame_end);
    if s.recv_ended {
      return Ok((Vec::new(), false));
    }
    if s.stopped_locally {
      let c = s.highest - s.read;
      s.read = s.highest;
      if s.final_size.is_some() {
        s.recv_ended = true;
      }
      self.credit_conn(c);
      return Ok((Vec::new(), false));
    }
    let was_unread = s.read < s.ready;
    let start = offset.max(s.read);
    let direct_at_ready = !was_unread && start == s.ready;
    for (i, &b) in data.iter().enumerate() {
      let off = offset + i as u64;
      if off >= s.read {
        s.map.entry(off).or_insert(b);
      }
    }
    s.advance_ready();
    if !direct_at_ready {
      self.credit_conn(0);
      self.credit_stream(id);
      return Ok((Vec::new(), false));
    }
    let mut out = Vec::new();
    let mut saw_end = false;
    let avail = (s.ready - s.read) as usize;
    if avail == 0 {
      if s.final_size == Some(s.read) && !s.end_delivered {
        s.end_delivered = true;
        s.recv_ended = true;
        saw_end = true;
      }
      return Ok((out, saw_end));
    }
    let take = avail.min(take_budget);
    for _ in 0..take {
      let b = s.map.remove(&s.read).unwrap();
      out.push(b);
      s.read += 1;
    }
    if take == avail && s.final_size == Some(s.read) {
      s.end_delivered = true;
      s.recv_ended = true;
      saw_end = true;
    }
    self.credit_conn(take as u64);
    self.credit_stream(id);
    Ok((out, saw_end))
  }

  fn consume(&mut self, id: StreamId, n: usize) -> (Vec<u8>, bool) {
    let Some(s) = self.streams.get_mut(&id) else {
      return (Vec::new(), false);
    };
    if s.recv_ended || s.stopped_locally || s.peer_reset {
      return (Vec::new(), false);
    }
    let avail = (s.ready - s.read) as usize;
    let take = avail.min(n);
    let mut out = Vec::with_capacity(take);
    for _ in 0..take {
      out.push(s.map.remove(&s.read).unwrap());
      s.read += 1;
    }
    let mut saw_end = false;
    if s.final_size == Some(s.read) && !s.end_delivered {
      s.end_delivered = true;
      s.recv_ended = true;
      saw_end = true;
    }
    self.credit_conn(take as u64);
    self.credit_stream(id);
    (out, saw_end)
  }

  fn handle_reset(&mut self, rf: &ResetStreamFrame) -> Result<(), TransportError> {
    let id = StreamId::new(rf.stream_id()).unwrap();
    let fs = rf.final_size();
    if !self.resolve(id, false, true)? {
      return Ok(());
    }
    let s = self.streams.get(&id).unwrap();
    if let Some(prev) = s.final_size {
      if prev != fs {
        return Err(TransportError::FinalSizeError);
      }
    } else if fs < s.highest {
      return Err(TransportError::FinalSizeError);
    }
    let delta = fs.saturating_sub(s.highest);
    if fs > s.recv_max_data || self.conn_recv_highest + delta > self.conn_recv_max_data {
      return Err(TransportError::FlowControlError);
    }
    if (s.final_size.is_some() && s.ready >= fs) || s.peer_reset {
      return Ok(());
    }
    self.conn_recv_highest += delta;
    let s = self.streams.get_mut(&id).unwrap();
    s.final_size = Some(fs);
    s.highest = s.highest.max(fs);
    s.map.clear();
    let credit = fs.saturating_sub(s.read);
    s.read = fs;
    s.ready = fs;
    s.peer_reset = true;
    s.recv_ended = true;
    let released = s.released;
    let number = s.attached;
    self.credit_conn(credit);
    if !released {
      self.events.push_back(StreamEvent::Reset {
        stream: id,
        number,
        code: rf.error_code(),
      });
    }
    Ok(())
  }

  fn release(&mut self, id: StreamId) -> bool {
    let Some(s) = self.streams.get_mut(&id) else {
      return false;
    };
    if s.released {
      return false;
    }
    s.released = true;
    self.events.retain(|e| match *e {
      StreamEvent::Opened { stream, .. }
      | StreamEvent::Finished { stream, .. }
      | StreamEvent::Stopped { stream, .. }
      | StreamEvent::Reset { stream, .. }
      | StreamEvent::StreamRoom { stream, .. } => stream != id,
      StreamEvent::Room | StreamEvent::Streams(_) | StreamEvent::DatagramRoom => true,
    });
    true
  }

  fn stop(&mut self, id: StreamId) -> bool {
    let Some(s) = self.streams.get_mut(&id) else {
      return false;
    };
    if s.recv_ended {
      return false;
    }
    s.map.clear();
    let credit = s.highest - s.read;
    s.read = s.highest;
    if s.final_size.is_some_and(|fs| s.ready >= fs) {
      s.end_delivered = true;
      s.recv_ended = true;
    } else {
      s.stopped_locally = true;
    }
    self.credit_conn(credit);
    true
  }

  fn send(
    &mut self,
    id: StreamId,
    len: u64,
    live_chunks: usize,
    held_octets: u64,
  ) -> Result<(), SendError> {
    let Some(s) = self.streams.get_mut(&id) else {
      return Err(SendError::InvalidState);
    };
    if !s.can_accept_send() {
      return Err(SendError::InvalidState);
    }
    if len == 0 {
      return Ok(());
    }
    if s.queued_end + len > s.peer_max_data {
      s.blocked_at = s.peer_max_data;
      return Err(SendError::Held(Held::Stream));
    }
    if self.conn_send_used + len > self.peer_max_data {
      self.data_blocked_at = self.peer_max_data;
      return Err(SendError::Held(Held::Connection));
    }
    if live_chunks >= self.limits.max_chunks() || held_octets + len > self.limits.max_send_octets()
    {
      return Err(SendError::Held(Held::Memory));
    }
    s.queued_end += len;
    self.conn_send_used += len;
    Ok(())
  }
}

#[test]
fn matches_second_model_across_random_operations() {
  let runs = if cfg!(miri) { 6u64 } else { 200u64 };
  let steps = if cfg!(miri) { 40 } else { 150 };

  for seed in 0..runs {
    let mut rng = Rng::new(seed + 0x5555);
    let limits = Limits::new()
      .with_max_local_bidi_streams(4)
      .with_max_local_uni_streams(4)
      .with_max_peer_bidi_streams(4)
      .with_max_peer_uni_streams(4)
      .with_connection_window(8_192)
      .with_stream_window(4_096)
      .with_max_send_octets(8_192)
      .with_max_chunks(64)
      .with_max_datagrams(3)
      .with_stream_update_threshold(512)
      .with_connection_update_threshold(1_024);
    let pl = peer_limits_for(6_000, 3_000, 4, 4, Some(300));

    let reserved = seed % 2 == 0;
    let mut real: Streams<Vec<u8>, Global> = if reserved {
      Streams::with_reserved(true, limits, Global).unwrap()
    } else {
      Streams::new_in(true, limits, Global)
    };
    real.peer_limits(pl).unwrap();
    check_real(&real, seed, "peer_limits");
    let mut model = SecondModel::new(true, limits, pl);

    let mut in_flight: Vec<Item> = Vec::new();
    let mut local_ids: Vec<StreamId> = Vec::new();
    let peer_candidates: Vec<StreamId> = (0..6u64)
      .flat_map(|k| {
        [
          StreamId::from_parts(k, false, StreamDir::Bidi).unwrap(),
          StreamId::from_parts(k, false, StreamDir::Uni).unwrap(),
        ]
      })
      .collect();

    for _ in 0..steps {
      // Randomly exercise `rest()` between steps: digest must stay identical and
      // all subsequent operations must continue seamlessly.
      if rng.pct(20) {
        #[cfg(feature = "simulation")]
        let before = real.digest();
        real.rest();
        check_real(&real, seed, "rest");
        #[cfg(feature = "simulation")]
        assert_eq!(
          real.digest(),
          before,
          "seed {seed}: rest() must not change digest()"
        );
      }

      match rng.usize(12) {
        0 => {
          let dir = if rng.pct(50) {
            StreamDir::Bidi
          } else {
            StreamDir::Uni
          };
          let r = real.open(dir);
          check_real(&real, seed, "open");
          let m = model.open(dir);
          assert_eq!(r, m, "seed {seed}: open({dir:?}) mismatch");
          if let Ok(id) = r {
            local_ids.push(id);
          }
        }
        1 if !local_ids.is_empty() => {
          let id = local_ids[rng.usize(local_ids.len())];
          let len = rng.usize(600);
          let held_chunks = real.live_chunks();
          let held_octets = real.conn_send_used();
          let m = model.send(id, len as u64, held_chunks, held_octets);
          let r = real.send(id, vec![0xab; len]).map_err(|(_, e)| e);
          check_real(&real, seed, "send");
          if m != Err(SendError::Held(Held::Memory)) && r != Err(SendError::Held(Held::Memory)) {
            assert_eq!(r, m, "seed {seed}: send({id}, {len}) mismatch");
          } else if r.is_ok()
            && m.is_err()
            && let Some(ms) = model.streams.get_mut(&id)
          {
            ms.queued_end += len as u64;
            model.conn_send_used += len as u64;
          }
        }
        2 => {
          let id = if !local_ids.is_empty() && rng.pct(30) {
            local_ids[rng.usize(local_ids.len())]
          } else {
            peer_candidates[rng.usize(peer_candidates.len())]
          };
          let offset = rng.usize(5_000) as u64;
          let len = rng.usize(600);
          let fin = rng.pct(15);
          let payload: Vec<u8> = (0..len)
            .map(|i| ((offset as u8).wrapping_add(i as u8)).wrapping_mul(17))
            .collect();
          let sf = StreamFrame::new(id.get(), offset, &payload, fin).unwrap();
          let mut needed = Needed::default();
          real.make_room(&mut needed, id, offset, len).unwrap();
          let budget = match rng.usize(3) {
            0 => 0,
            1 => 1 + rng.usize(300),
            _ => usize::MAX,
          };

          let mut real_out = Vec::new();
          let mut real_end = false;
          let mut rem = budget;
          let r_res = real.receive(&sf, |p| {
            let take = p.octets.len().min(rem);
            rem -= take;
            real_out.extend_from_slice(&p.octets[..take]);
            if take == p.octets.len() && p.end {
              real_end = true;
            }
            take
          });
          check_real(&real, seed, "receive");
          let m_res = model.receive(&sf, budget);
          assert_eq!(
            r_res,
            m_res.as_ref().map(|_| ()).map_err(|&e| e),
            "seed {seed}: receive({id}, off={offset}, len={len}, fin={fin}) error mismatch"
          );
          if let Ok((m_out, m_end)) = m_res {
            assert_eq!(
              real_out, m_out,
              "seed {seed}: delivered octets mismatch on {id}"
            );
            assert_eq!(real_end, m_end, "seed {seed}: end flag mismatch on {id}");
          }
          model.maybe_reclaim(id, real.inspect_stream(id).is_some());
        }
        3 => {
          let id = if !local_ids.is_empty() && rng.pct(30) {
            local_ids[rng.usize(local_ids.len())]
          } else {
            peer_candidates[rng.usize(peer_candidates.len())]
          };
          let want = if rng.pct(20) { 0 } else { 1 + rng.usize(400) };
          if rng.pct(50) {
            // Direct consume without calling `read()` first: verifies `Consumed`
            // reports both octet count and receive-half end directly.
            let c = real.consume(id, want);
            check_real(&real, seed, "consume_direct");
            let (m_bytes, m_end) = model.consume(id, want);
            assert_eq!(
              c.octets(),
              m_bytes.len(),
              "seed {seed}: direct consume({id}, {want}) octets mismatch"
            );
            assert_eq!(
              c.ended(),
              m_end,
              "seed {seed}: direct consume({id}, {want}) end mismatch"
            );
          } else {
            let mut r_bytes = Vec::new();
            let mut r_end = false;
            let mut left = want;
            while let Some(p) = real.read(id) {
              if p.octets.is_empty() && p.end {
                let c = real.consume(id, 0);
                assert_eq!(c.octets(), 0);
                assert!(c.ended());
                r_end = true;
                check_real(&real, seed, "consume_empty");
                break;
              }
              if left == 0 {
                break;
              }
              let plen = p.octets.len();
              let pend = p.end;
              let take = plen.min(left);
              r_bytes.extend_from_slice(&p.octets[..take]);
              let c = real.consume(id, take);
              assert_eq!(c.octets(), take);
              assert_eq!(c.ended(), take == plen && pend);
              if c.ended() {
                r_end = true;
              }
              check_real(&real, seed, "consume");
              left -= take;
              if r_end {
                break;
              }
            }
            let (m_bytes, m_end) = model.consume(id, want);
            assert_eq!(
              r_bytes, m_bytes,
              "seed {seed}: consume({id}) bytes mismatch"
            );
            assert_eq!(r_end, m_end, "seed {seed}: consume({id}) end mismatch");
          }
          model.maybe_reclaim(id, real.inspect_stream(id).is_some());
        }
        4 => {
          let id = peer_candidates[rng.usize(peer_candidates.len())];
          let fs = rng.usize(5_000) as u64;
          let mut needed = Needed::default();
          real.make_room_peer_stream(&mut needed, id).unwrap();
          let rf = ResetStreamFrame::new(id.get(), 7, fs).unwrap();
          let r = real.handle_reset_stream(&rf);
          check_real(&real, seed, "handle_reset_stream");
          let m = model.handle_reset(&rf);
          assert_eq!(r, m, "seed {seed}: RESET_STREAM({id}, {fs}) mismatch");
          model.maybe_reclaim(id, real.inspect_stream(id).is_some());
        }
        5 => {
          let id = peer_candidates[rng.usize(peer_candidates.len())];
          let r = real.stop(id, 9);
          check_real(&real, seed, "stop");
          let m = model.stop(id);
          assert_eq!(r, m, "seed {seed}: stop({id}) mismatch");
          model.maybe_reclaim(id, real.inspect_stream(id).is_some());
        }
        6 => {
          let id = peer_candidates[rng.usize(peer_candidates.len())];
          let mut needed = Needed::default();
          real.make_room_peer_stream(&mut needed, id).unwrap();
          let s_limit = if rng.pct(50) {
            model.streams.get(&id).map_or(0, |ms| ms.recv_max_data)
          } else {
            model
              .streams
              .get(&id)
              .map_or(0, |ms| ms.recv_max_data.saturating_sub(1))
          };
          let r = real
            .handle_stream_data_blocked(&StreamDataBlockedFrame::new(id.get(), s_limit).unwrap());
          check_real(&real, seed, "handle_stream_data_blocked");
          let m = model.resolve(id, false, true).map(|exists| {
            if exists {
              model.force_credit_stream(id, s_limit);
            }
          });
          assert_eq!(r, m, "seed {seed}: STREAM_DATA_BLOCKED({id}) mismatch");
          let c_limit = if rng.pct(50) {
            model.conn_recv_max_data
          } else {
            model.conn_recv_max_data.saturating_sub(1)
          };
          real.handle_data_blocked(&DataBlockedFrame::new(c_limit).unwrap());
          model.force_credit_conn(c_limit);
          check_real(&real, seed, "handle_data_blocked");
          let extra = 6_000 + (rng.usize(4_000) as u64);
          real.handle_max_data(&MaxDataFrame::new(extra).unwrap());
          check_real(&real, seed, "handle_max_data");
          model.peer_max_data = model.peer_max_data.max(extra);
          if let Some(&lid) = local_ids.first() {
            let sextra = 3_000 + (rng.usize(4_000) as u64);
            let _ =
              real.handle_max_stream_data(&MaxStreamDataFrame::new(lid.get(), sextra).unwrap());
            check_real(&real, seed, "handle_max_stream_data");
            if let Some(ms) = model.streams.get_mut(&lid) {
              ms.peer_max_data = ms.peer_max_data.max(sextra);
            }
          }
          // Keep MAX_STREAMS monotonically at or above initial without spuriously firing Streams.
          real.handle_max_streams(&MaxStreamsFrame::new(StreamDir::Bidi, 4).unwrap());
          check_real(&real, seed, "handle_max_streams");
        }
        7 => {
          let mut out = [0u8; 600];
          let _ = real.write_new(Level::Data, &mut out, |it| {
            in_flight.push(it);
            true
          });
          check_real(&real, seed, "write_new");
          let mut ctrl = [0u8; 256];
          let cn = real.write_control(&mut ctrl, |it| {
            in_flight.push(it);
            true
          });
          if cn > 0 {
            for res in decode_payload(&ctrl[..cn]).unwrap() {
              match res.unwrap() {
                Frame::DataBlocked(db) => {
                  assert_eq!(
                    db.max_data(),
                    model.data_blocked_at,
                    "seed {seed}: DATA_BLOCKED limit != model.data_blocked_at"
                  );
                  assert_eq!(
                    db.max_data(),
                    model.peer_max_data,
                    "seed {seed}: DATA_BLOCKED emitted stale limit"
                  );
                }
                Frame::StreamDataBlocked(sdb) => {
                  let sid = StreamId::new(sdb.stream_id()).unwrap();
                  let ms = model.streams.get(&sid).expect("blocked stream live");
                  assert_eq!(
                    sdb.max_stream_data(),
                    ms.blocked_at,
                    "seed {seed}: STREAM_DATA_BLOCKED limit != model.blocked_at"
                  );
                  assert_eq!(
                    sdb.max_stream_data(),
                    ms.peer_max_data,
                    "seed {seed}: STREAM_DATA_BLOCKED emitted stale limit"
                  );
                }
                Frame::StreamsBlocked(sb) => {
                  let d = if sb.dir().is_bidi() { 0 } else { 1 };
                  assert_eq!(
                    sb.max_streams(),
                    model.streams_blocked_at[d],
                    "seed {seed}: STREAMS_BLOCKED limit != model.streams_blocked_at"
                  );
                  assert_eq!(
                    sb.max_streams(),
                    model.peer_max_streams[d],
                    "seed {seed}: STREAMS_BLOCKED emitted stale limit"
                  );
                }
                _ => {}
              }
            }
          }
          check_real(&real, seed, "write_control");
          if let Some(it) = in_flight.pop() {
            let fate = if rng.pct(70) { Fate::Acked } else { Fate::Lost };
            real.settle(it, fate);
            check_real(&real, seed, "settle");
          }
          for &pid in &peer_candidates {
            model.maybe_reclaim(pid, real.inspect_stream(pid).is_some());
          }
          for &lid in &local_ids {
            model.maybe_reclaim(lid, real.inspect_stream(lid).is_some());
          }
        }
        8 => {
          let id = peer_candidates[rng.usize(peer_candidates.len())];
          let r = real.release(id);
          check_real(&real, seed, "release");
          let m = model.release(id);
          assert_eq!(r, m, "seed {seed}: release({id}) mismatch");
          model.maybe_reclaim(id, real.inspect_stream(id).is_some());
        }
        9 => {
          let len = rng.usize(320);
          let mtu = 50 + rng.usize(300);
          let policy = if rng.pct(50) {
            WhenFull::Refuse
          } else {
            WhenFull::DropOldest
          };
          let r = real
            .send_datagram(vec![0x77; len], mtu, policy)
            .map_err(|(_, e)| e);
          let m = model.send_datagram(vec![0x77; len], mtu, policy);
          assert_eq!(
            r, m,
            "seed {seed}: send_datagram(len={len}, mtu={mtu}, {policy:?}) mismatch"
          );
          check_real(&real, seed, "send_datagram");
        }
        10 => {
          let room = rng.usize(350);
          let mtu = 50 + rng.usize(300);
          let mut out = vec![0u8; room];
          let rn = real.write_datagram(&mut out, mtu);
          let mn = model.write_datagram(room, mtu);
          assert_eq!(rn, mn, "seed {seed}: write_datagram len mismatch");
          check_real(&real, seed, "write_datagram");
        }
        _ => {
          // Drain all events from both and check exact per-stream and
          // connection-level FIFO sequence equality (`Streams` coalesces
          // pending flags per stream in its intrusive event list).
          let mut r_evts = Vec::new();
          while let Some(e) = real.poll_event() {
            check_real(&real, seed, "poll_event");
            r_evts.push(e);
          }
          let m_evts: Vec<StreamEvent> = model.events.drain(..).collect();
          let partition = |evts: &[StreamEvent]| {
            let mut conn = Vec::new();
            let mut by_stream: BTreeMap<StreamId, Vec<StreamEvent>> = BTreeMap::new();
            for &e in evts {
              match e {
                StreamEvent::Opened { stream, .. }
                | StreamEvent::StreamRoom { stream, .. }
                | StreamEvent::Stopped { stream, .. }
                | StreamEvent::Finished { stream, .. }
                | StreamEvent::Reset { stream, .. } => {
                  by_stream.entry(stream).or_default().push(e);
                }
                StreamEvent::Room | StreamEvent::Streams(_) | StreamEvent::DatagramRoom => {
                  conn.push(e);
                }
              }
            }
            (conn, by_stream)
          };
          assert_eq!(
            partition(&r_evts),
            partition(&m_evts),
            "seed {seed}: polled events mismatch (real={r_evts:?}, model={m_evts:?})"
          );
          for &pid in &peer_candidates {
            model.maybe_reclaim(pid, real.inspect_stream(pid).is_some());
          }
          for &lid in &local_ids {
            model.maybe_reclaim(lid, real.inspect_stream(lid).is_some());
          }
          assert_eq!(
            real.conn_recv_highest(),
            model.conn_recv_highest,
            "seed {seed}: conn_recv_highest"
          );
          assert_eq!(
            real.conn_recv_consumed(),
            model.conn_recv_consumed,
            "seed {seed}: conn_recv_consumed"
          );
          assert_eq!(
            real.conn_recv_max_data(),
            model.conn_recv_max_data,
            "seed {seed}: conn_recv_max_data"
          );
          assert_eq!(
            real.peer_advertised_streams(StreamDir::Uni),
            model.peer_advertised[1],
            "seed {seed}: peer_advertised uni"
          );
          let peer_uni = StreamId::from_parts(0, false, StreamDir::Uni).unwrap();
          assert_eq!(
            real.handle_stop_sending(&StopSendingFrame::new(peer_uni.get(), 1).unwrap()),
            Err(TransportError::StreamStateError)
          );
          check_real(&real, seed, "poll_and_stop_sending");
        }
      }
      assert_eq!(
        real.open_sends(),
        model.open_sends(),
        "seed {seed}: open_sends mismatch"
      );
      assert_eq!(
        real.sent_datagrams(),
        model.sent_datagrams,
        "seed {seed}: sent_datagrams mismatch"
      );
      assert_eq!(
        real.dropped_datagrams(),
        model.dropped_datagrams,
        "seed {seed}: dropped_datagrams mismatch"
      );
    }
  }
}
