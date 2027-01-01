//! QUIC loss detection, round-trip estimation, ECN validation, congestion
//! control, and pacing (RFC 9002, RFC 9000 §13.4.2, RFC 9438).

pub(crate) mod congestion;
pub(crate) mod pace;

use core::time::Duration;
use std::alloc::{Allocator, Global};

use crate::{
  error::{NoMemory, TransportError},
  frame::{AckFrame, AckRange, EcnCounts},
  limits::{Limits, MAX_ITEM_BYTES, PACKET_RECORD_BYTES},
  received::Space,
  ring::Ring,
  time::Time,
};

use self::{
  congestion::Congestion,
  pace::{Pacer, clamp_u64, duration_from_ns},
};

#[cfg(feature = "simulation")]
use crate::simulation::{
  Broken, Hasher, MARK_RECOVERY_ECN_CE_CONGESTION, MARK_RECOVERY_ECN_FAILED,
  MARK_RECOVERY_NEW_PATH_RESET, MARK_RECOVERY_OPTIMISTIC_ACK_REJECTED,
  MARK_RECOVERY_PACER_THROTTLED, MARK_RECOVERY_PACKET_THRESHOLD_LOSS,
  MARK_RECOVERY_PERSISTENT_CONGESTION, MARK_RECOVERY_PROBE_EVICTED_OLDEST,
  MARK_RECOVERY_PROBE_STOLE_ITEMS, MARK_RECOVERY_PTO_FIRED, MARK_RECOVERY_RETRY_RESET,
  MARK_RECOVERY_TIME_THRESHOLD_LOSS,
};

/// Initial maximum datagram payload size in octets (RFC 9000 §14.1).
pub(crate) const INITIAL_DATAGRAM: u64 = 1_200;

/// Initial smoothed RTT before the first sample (RFC 9002 §6.2.2).
pub(crate) const INITIAL_RTT: Duration = Duration::from_millis(333);

/// Initial RTT variance before the first sample (half of 333 ms).
pub(crate) const INITIAL_RTT_VAR: Duration = Duration::from_nanos(166_500_000);

/// Default peer maximum ACK delay (RFC 9000 §18.2).
pub(crate) const DEFAULT_PEER_MAX_ACK_DELAY: Duration = Duration::from_millis(25);

const GRANULARITY: Duration = Duration::from_millis(1);
const PACKET_THRESHOLD: u64 = 3;
const MAX_PTO_BACKOFF: u8 = 16;
const MIN_ITEM_ROOM: usize = 32;
const PERSISTENT_CONGESTION_THRESHOLD: u32 = 3;
const ECN_MAX_PTOS_WITHOUT_ACK: u8 = 3;

const FLAG_ELICITING: u8 = 1 << 0;
const FLAG_IN_FLIGHT: u8 = 1 << 1;
const FLAG_ECN: u8 = 1 << 2;
const FLAG_PATH_PROBE: u8 = 1 << 3;
const FLAG_CURRENT_PATH: u8 = 1 << 4;
const FLAG_SETTLED: u8 = 1 << 5;
const FLAG_JUST_ACKED: u8 = 1 << 6;
const FLAG_JUST_LOST: u8 = 1 << 7;

/// Per-packet record stored in flight (24 octets).
#[derive(Debug, Copy, Clone, Default)]
struct Packet {
  number: u64,
  at: Time,
  first_item: u32,
  items: u8,
  flags: u8,
  size: u16,
}

const _: () = assert!(size_of::<Packet>() == PACKET_RECORD_BYTES);

impl Packet {
  #[inline]
  const fn has(self, flag: u8) -> bool {
    (self.flags & flag) != 0
  }
}

/// Outcome delivered once per tracked item when its packet is resolved.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum Fate {
  /// The packet (or its key space) was acknowledged or discarded.
  Acked,
  /// The packet was declared lost, evicted, retried, or stolen for a probe.
  Lost,
}

/// Metadata for a transmitted packet recorded by [`Recovery::sent`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct Sent {
  /// Protected QUIC packet length in octets.
  pub(crate) size: u16,
  /// Whether the packet contained at least one ack-eliciting frame.
  pub(crate) eliciting: bool,
  /// Whether the packet contained a `PADDING` frame.
  pub(crate) padded: bool,
  /// Whether the packet was sent with an ECT(0) IP marking.
  pub(crate) ecn: bool,
  /// Whether this packet is an MTU / path probe (loss ignored by congestion).
  pub(crate) path_probe: bool,
}

/// Transmission permission returned by [`Recovery::room`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum Room {
  /// Up to `n` octets may be placed in flight.
  Octets(u64),
  /// Blocked by the congestion window.
  Window,
  /// Blocked by the pacer until the returned timestamp.
  Pace(Time),
  /// Blocked by ring capacity or memory exhaustion.
  Full,
}

/// Connection-level handshake and amplification state consulted by the clock.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct View {
  /// `true` for the client endpoint, `false` for the server.
  pub(crate) client: bool,
  /// `true` once the handshake is confirmed (RFC 9001 §4.1.2).
  pub(crate) confirmed: bool,
  /// Whether send keys are currently installed for `[Initial, Handshake, Data]`.
  pub(crate) keys: [bool; 3],
  /// Earliest time unsent frames have been waiting in `[Initial, Handshake]`.
  pub(crate) waiting: [Option<Time>; 2],
  /// Timestamp of the last datagram received from the peer.
  pub(crate) heard: Time,
  /// `false` while an unvalidated server is blocked by the 3x amplification cap.
  pub(crate) may_send: bool,
}

/// Number of PTO probe packets owed in each packet number space.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Default)]
pub(crate) struct Owed {
  counts: [u8; 3],
}

impl Owed {
  /// No probes owed in any space.
  pub(crate) const NONE: Self = Self { counts: [0, 0, 0] };

  /// Returns the number of probes owed in `space`.
  #[inline]
  pub(crate) const fn get(self, space: Space) -> u8 {
    let [init, hs, data] = self.counts;
    match space {
      Space::Initial => init,
      Space::Handshake => hs,
      Space::Data => data,
    }
  }

  /// Returns `true` if no probes are owed in any space.
  #[inline]
  pub(crate) const fn is_empty(self) -> bool {
    let [init, hs, data] = self.counts;
    init == 0 && hs == 0 && data == 0
  }
}

/// Per-space in-flight tracking state.
struct InSpace<T, A: Allocator> {
  packets: Ring<Packet, A>,
  items: Ring<T, A>,
  items_head: u32,
  items_tail: u32,
  pending_first: u32,
  pending_items: u8,
  next: u64,
  largest_acked: Option<u64>,
  last_eliciting: Option<Time>,
  loss_at: Option<Time>,
  eliciting: u32,
  skipped: Option<u64>,
  quiet: Option<(u64, Time, bool)>,
  marked: u64,
  counted: EcnCounts,
  discarded: bool,
}

impl<T: Copy + Default, A: Allocator> InSpace<T, A> {
  fn new_in(pkt_cap: usize, item_cap: usize, alloc_pkt: A, alloc_item: A) -> Self {
    Self {
      packets: Ring::new_in(pkt_cap, alloc_pkt),
      items: Ring::new_in(item_cap, alloc_item),
      items_head: 0,
      items_tail: 0,
      pending_first: 0,
      pending_items: 0,
      next: 0,
      largest_acked: None,
      last_eliciting: None,
      loss_at: None,
      eliciting: 0,
      skipped: None,
      quiet: None,
      marked: 0,
      counted: EcnCounts::ZERO,
      discarded: false,
    }
  }

  fn upper_bound(&self, target: u64) -> usize {
    let (mut lo, mut hi) = (0usize, self.packets.len());
    while lo < hi {
      let mid = lo.saturating_add(hi.saturating_sub(lo) >> 1);
      if self.packets.get(mid).is_some_and(|p| p.number <= target) {
        lo = mid.saturating_add(1);
      } else {
        hi = mid;
      }
    }
    lo
  }

  #[inline]
  fn settle_packet_items(&self, pkt: Packet, fate: Fate, settle: &mut impl FnMut(T, Fate)) {
    let base = pkt.first_item.wrapping_sub(self.items_head) as usize;
    for k in 0..usize::from(pkt.items) {
      if let Some(&item) = self.items.get(base.saturating_add(k)) {
        settle(item, fate);
      }
    }
  }

  fn drain_settled(&mut self) {
    while self.packets.get(0).is_some_and(|p| p.has(FLAG_SETTLED)) {
      let _ = self.packets.pop_front();
    }
    let target_head = match self.packets.get(0) {
      Some(front) => front.first_item,
      None if self.pending_items > 0 => self.pending_first,
      None => self.items_tail,
    };
    for _ in 0..(target_head.wrapping_sub(self.items_head) as usize) {
      if self.items.pop_front().is_none() {
        break;
      }
    }
    self.items_head = target_head;
  }

  fn clear_with_fate(&mut self, fate: Fate, settle: &mut impl FnMut(T, Fate)) -> u64 {
    let mut removed_in_flight = 0u64;
    for idx in 0..self.packets.len() {
      if let Some(&pkt) = self.packets.get(idx)
        && !pkt.has(FLAG_SETTLED)
      {
        self.settle_packet_items(pkt, fate, settle);
        if pkt.has(FLAG_IN_FLIGHT) && pkt.has(FLAG_CURRENT_PATH) {
          removed_in_flight = removed_in_flight.saturating_add(u64::from(pkt.size));
        }
      }
    }
    let base = self.pending_first.wrapping_sub(self.items_head) as usize;
    for k in 0..usize::from(self.pending_items) {
      if let Some(&item) = self.items.get(base.saturating_add(k)) {
        settle(item, fate);
      }
    }
    self.pending_items = 0;
    while self.packets.pop_front().is_some() {}
    while self.items.pop_front().is_some() {}
    self.items_head = self.items_tail;
    self.eliciting = 0;
    self.last_eliciting = None;
    self.loss_at = None;
    self.quiet = None;
    removed_in_flight
  }
}

/// When packets with an ACK alone have left: one mark for each eighth of a round trip, so that the
/// time of each of them is known to within that eighth, for two round trips back.
#[derive(Debug, Clone, Copy)]
struct QuietMarks {
  marks: [(u64, Time); 16],
  len: u8,
  next: u8,
  floor: u64,
}

impl QuietMarks {
  #[inline]
  const fn new() -> Self {
    Self {
      marks: [(0, Time::from_nanos(0)); 16],
      len: 0,
      next: 0,
      floor: 0,
    }
  }

  #[inline]
  fn clear_from(&mut self, floor: u64) {
    self.len = 0;
    self.next = 0;
    self.floor = floor;
  }

  /// A packet with an ACK alone has left.
  #[inline]
  fn note(&mut self, number: u64, now: Time, spacing: Duration) {
    if self.len > 0 {
      let last = usize::from(self.next.wrapping_sub(1) & 15);
      if let Some(&(_, at)) = self.marks.get(last)
        && now.since(at) < spacing
      {
        return;
      }
    }
    let idx = usize::from(self.next & 15);
    if let Some(slot) = self.marks.get_mut(idx) {
      *slot = (number, now);
    }
    self.next = self.next.wrapping_add(1) & 15;
    if usize::from(self.len) < self.marks.len() {
      self.len = self.len.saturating_add(1);
    }
  }

  /// The time at which `number` left, or up to one spacing before it. For a number older than all
  /// marks, the time of the oldest one once all sixteen are in use; `None` while fewer exist.
  #[inline]
  fn when(&self, number: u64) -> Option<Time> {
    if number < self.floor {
      return None;
    }
    let count = usize::from(self.len);
    if count == 0 {
      return None;
    }
    let mut i = 1usize;
    while i <= count {
      let idx = usize::from(self.next.wrapping_sub(i as u8) & 15);
      if let Some(&(num, at)) = self.marks.get(idx)
        && num <= number
      {
        return Some(at);
      }
      i = i.saturating_add(1);
    }
    // Older than every mark. Sixteen of them reach back two round trips, and then the oldest one is
    // near enough. With fewer, the packet left before the first mark of this path: no sample.
    if count < self.marks.len() {
      return None;
    }
    let oldest = usize::from(self.next.wrapping_sub(self.len) & 15);
    self.marks.get(oldest).map(|&(_, at)| at)
  }
}

/// QUIC loss recovery, RTT estimation, ECN validation, congestion control, and
/// pacing state across all three packet number spaces.
pub(crate) struct Recovery<T: Copy + Default, A: Allocator = Global> {
  spaces: [InSpace<T, A>; 3],
  quiet_marks: QuietMarks,
  client: bool,
  datagram: u64,
  peer_max_ack_delay: Duration,
  in_flight: u64,
  round_start: Option<Time>,
  most_in_flight: u64,
  prev_most_in_flight: u64,
  window_limited: bool,
  prev_window_limited: bool,
  has_sent: bool,
  has_rtt_sample: bool,
  first_rtt_sample: Option<Time>,
  latest_rtt: Duration,
  min_rtt: Duration,
  smoothed_rtt: Duration,
  rtt_var: Duration,
  pto_count: u8,
  handshake_acked: bool,
  ecn_capable: bool,
  ecn_validated: bool,
  ecn_marked_on_path: bool,
  ecn_pto_count: u8,
  old_path_until: Option<Time>,
  last_now: Option<Time>,
  congestion: Congestion,
  pace: Pacer,
  #[cfg(feature = "simulation")]
  marks: u128,
}

impl<T: Copy + Default> Recovery<T, Global> {
  /// Creates a lazily growing recovery instance on the global allocator.
  pub(crate) fn new(client: bool, limits: Limits) -> Self {
    const {
      assert!(size_of::<T>() <= MAX_ITEM_BYTES);
    }
    Self::new_in(client, limits, Global)
  }
}

impl<T: Copy + Default, A: Allocator + Clone> Recovery<T, A> {
  /// Creates a lazily growing recovery instance backed by `alloc`.
  pub(crate) fn new_in(client: bool, limits: Limits, alloc: A) -> Self {
    const {
      assert!(size_of::<T>() <= MAX_ITEM_BYTES);
    }
    let (hs_p, hs_i) = (limits.handshake_packet_cap(), limits.handshake_item_cap());
    let (d_p, d_i) = (limits.max_packets_in_flight(), limits.data_item_cap());
    Self {
      spaces: [
        InSpace::new_in(hs_p, hs_i, alloc.clone(), alloc.clone()),
        InSpace::new_in(hs_p, hs_i, alloc.clone(), alloc.clone()),
        InSpace::new_in(d_p, d_i, alloc.clone(), alloc),
      ],
      quiet_marks: QuietMarks::new(),
      client,
      datagram: INITIAL_DATAGRAM,
      peer_max_ack_delay: DEFAULT_PEER_MAX_ACK_DELAY,
      in_flight: 0,
      round_start: None,
      most_in_flight: 0,
      prev_most_in_flight: 0,
      window_limited: false,
      prev_window_limited: false,
      has_sent: false,
      has_rtt_sample: false,
      first_rtt_sample: None,
      latest_rtt: Duration::ZERO,
      min_rtt: Duration::MAX,
      smoothed_rtt: INITIAL_RTT,
      rtt_var: INITIAL_RTT_VAR,
      pto_count: 0,
      handshake_acked: false,
      ecn_capable: true,
      ecn_validated: false,
      ecn_marked_on_path: false,
      ecn_pto_count: 0,
      old_path_until: None,
      last_now: None,
      congestion: Congestion::new(limits.congestion(), INITIAL_DATAGRAM),
      pace: Pacer::new(INITIAL_DATAGRAM),
      #[cfg(feature = "simulation")]
      marks: 0,
    }
  }

  /// Pre-allocates every packet and item ring up to `limits`.
  pub(crate) fn with_reserved(client: bool, limits: Limits, alloc: A) -> Result<Self, NoMemory> {
    let mut rec = Self::new_in(client, limits, alloc);
    for sp in &mut rec.spaces {
      sp.packets.take_all()?;
      sp.items.take_all()?;
    }
    Ok(rec)
  }
}

impl<T: Copy + Default, A: Allocator> Recovery<T, A> {
  #[inline]
  fn space(&self, space: Space) -> &InSpace<T, A> {
    let [init, hs, data] = &self.spaces;
    match space {
      Space::Initial => init,
      Space::Handshake => hs,
      Space::Data => data,
    }
  }

  #[inline]
  fn space_mut(&mut self, space: Space) -> &mut InSpace<T, A> {
    let [init, hs, data] = &mut self.spaces;
    match space {
      Space::Initial => init,
      Space::Handshake => hs,
      Space::Data => data,
    }
  }

  #[inline]
  fn record_now(&mut self, now: Time) {
    self.last_now = Some(self.last_now.map_or(now, |prev| prev.max(now)));
  }

  fn reset_path_state(&mut self) {
    self.in_flight = 0;
    self.round_start = None;
    self.most_in_flight = 0;
    self.prev_most_in_flight = 0;
    self.window_limited = false;
    self.prev_window_limited = false;
    self.has_rtt_sample = false;
    self.first_rtt_sample = None;
    self.latest_rtt = Duration::ZERO;
    self.min_rtt = Duration::MAX;
    self.smoothed_rtt = INITIAL_RTT;
    self.rtt_var = INITIAL_RTT_VAR;
    self.pto_count = 0;
    self.ecn_capable = true;
    self.ecn_validated = false;
    self.ecn_marked_on_path = false;
    self.ecn_pto_count = 0;
    let data_next = self.space(Space::Data).next;
    self.quiet_marks.clear_from(data_next);
    self.congestion.reset(self.datagram);
    self.pace.reset(self.datagram);
  }

  /// Returns the current smoothed RTT estimate.
  #[inline]
  pub(crate) const fn rtt(&self) -> Duration {
    self.smoothed_rtt
  }

  /// Returns the minimum observed RTT, or `None` before the first sample.
  #[inline]
  pub(crate) const fn min_rtt(&self) -> Option<Duration> {
    if self.has_rtt_sample {
      Some(self.min_rtt)
    } else {
      None
    }
  }

  /// Returns the current RTT variance estimate.
  #[inline]
  pub(crate) const fn rtt_var(&self) -> Duration {
    self.rtt_var
  }

  /// Returns the most recent RTT sample (zero before the first sample).
  #[inline]
  pub(crate) const fn latest_rtt(&self) -> Duration {
    self.latest_rtt
  }

  /// Returns the octets currently in flight on the active path.
  #[inline]
  pub(crate) const fn in_flight(&self) -> u64 {
    self.in_flight
  }

  /// Returns the current congestion window in octets.
  #[inline]
  pub(crate) const fn window(&self) -> u64 {
    self.congestion.window()
  }

  /// Returns whether outgoing packets on the current path should carry ECT(0).
  #[inline]
  pub(crate) const fn ecn_capable(&self) -> bool {
    self.ecn_capable
  }

  /// Returns the next packet number to be assigned in `space`.
  #[inline]
  pub(crate) fn next_packet_number(&self, space: Space) -> u64 {
    self.space(space).next
  }

  /// Returns the largest packet number acknowledged in `space`, if any.
  #[inline]
  pub(crate) fn largest_acked(&self, space: Space) -> Option<u64> {
    self.space(space).largest_acked
  }

  /// Returns the current PTO backoff counter.
  #[inline]
  pub(crate) const fn pto_count(&self) -> u8 {
    self.pto_count
  }

  #[cfg(test)]
  #[inline]
  pub(crate) fn ring_packets_len(&self, space: Space) -> usize {
    self.space(space).packets.len()
  }

  #[cfg(test)]
  #[inline]
  pub(crate) fn ring_capacities(&self, space: Space) -> (usize, usize) {
    let sp = self.space(space);
    (sp.packets.capacity(), sp.items.capacity())
  }

  #[cfg(test)]
  #[inline]
  pub(crate) const fn ssthresh(&self) -> u64 {
    self.congestion.ssthresh()
  }

  #[cfg(test)]
  #[inline]
  pub(crate) const fn recovery_start(&self) -> Option<Time> {
    self.congestion.recovery_start()
  }

  #[cfg(test)]
  pub(crate) fn debug_in_flight_sum(&self) -> u64 {
    let mut sum = 0u64;
    for sp in &self.spaces {
      for idx in 0..sp.packets.len() {
        if let Some(&pkt) = sp.packets.get(idx)
          && !pkt.has(FLAG_SETTLED)
          && pkt.has(FLAG_IN_FLIGHT)
          && pkt.has(FLAG_CURRENT_PATH)
        {
          sum = sum.saturating_add(u64::from(pkt.size));
        }
      }
    }
    sum
  }

  /// Updates the maximum datagram payload size in octets.
  pub(crate) fn set_datagram(&mut self, datagram: u64) {
    let clamped = clamp_u64(datagram, 1, u64::from(u16::MAX));
    self.datagram = clamped;
    let before_traffic = !self.has_sent;
    self.congestion.set_datagram(clamped, before_traffic);
    if before_traffic {
      self.pace.reset(clamped);
    }
  }

  /// Updates the peer's `max_ack_delay` transport parameter.
  #[inline]
  pub(crate) const fn set_peer_max_ack_delay(&mut self, delay: Duration) {
    self.peer_max_ack_delay = delay;
  }

  /// Skips the next packet number in `space` to detect optimistic ACKs
  /// (RFC 9000 §12.3), returning the skipped number.
  pub(crate) fn skip_next(&mut self, space: Space) -> u64 {
    let sp = self.space_mut(space);
    let skipped = sp.next;
    sp.skipped = Some(skipped);
    sp.next = sp.next.saturating_add(1);
    skipped
  }

  /// Reserves room for one more item in the packet being assembled for `space`
  /// (at most 255). Must be called before writing the corresponding frame. If
  /// the packet is not sent, call [`cancel_pending`](Self::cancel_pending) to
  /// return every pending item as [`Fate::Lost`].
  pub(crate) fn item(&mut self, space: Space, item: T) -> bool {
    let sp = self.space_mut(space);
    if sp.pending_items == u8::MAX || !sp.packets.has_places(1) || !sp.items.has_places(1) {
      return false;
    }
    if !sp.items.push_back(item) {
      return false;
    }
    if sp.pending_items == 0 {
      sp.pending_first = sp.items_tail;
    }
    sp.items_tail = sp.items_tail.wrapping_add(1);
    sp.pending_items = sp.pending_items.saturating_add(1);
    true
  }

  /// Returns every item reserved by [`item`](Self::item) for an unsent packet
  /// in `space` as [`Fate::Lost`], restoring the item ring to its state before
  /// those reservations.
  pub(crate) fn cancel_pending(&mut self, space: Space, mut settle: impl FnMut(T, Fate)) {
    let sp = self.space_mut(space);
    let count = usize::from(sp.pending_items);
    if count == 0 {
      return;
    }
    let base = sp.pending_first.wrapping_sub(sp.items_head) as usize;
    for k in 0..count {
      if let Some(&item) = sp.items.get(base.saturating_add(k)) {
        settle(item, Fate::Lost);
      }
    }
    for _ in 0..count {
      let _ = sp.items.pop_back();
    }
    sp.items_tail = sp.pending_first;
    sp.pending_items = 0;
  }

  /// Records a transmitted packet in `space` and returns its packet number.
  pub(crate) fn sent(&mut self, now: Time, space: Space, info: Sent) -> u64 {
    self.record_now(now);
    self.has_sent = true;

    let in_flight = info.eliciting || info.padded;
    let spacing = duration_from_ns(self.latest_rtt.max(self.smoothed_rtt).as_nanos() >> 3);
    if info.ecn {
      self.ecn_marked_on_path = true;
    }
    let sp = self.space_mut(space);
    let number = sp.next;
    sp.next = sp.next.saturating_add(1);
    if info.ecn {
      sp.marked = sp.marked.saturating_add(1);
    }

    let pending_count = sp.pending_items;
    if !in_flight && pending_count == 0 {
      sp.quiet = Some((number, now, info.ecn));
      if space == Space::Data {
        self.quiet_marks.note(number, now, spacing);
      }
      return number;
    }

    let first_item = if pending_count > 0 {
      sp.pending_first
    } else {
      sp.items_tail
    };
    let flags = FLAG_CURRENT_PATH
      | if info.eliciting { FLAG_ELICITING } else { 0 }
      | if in_flight { FLAG_IN_FLIGHT } else { 0 }
      | if info.ecn { FLAG_ECN } else { 0 }
      | if info.path_probe { FLAG_PATH_PROBE } else { 0 };
    let record = Packet {
      number,
      at: now,
      first_item,
      items: pending_count,
      flags,
      size: info.size,
    };
    let pushed = sp.packets.push_back(record);
    debug_assert!(
      pushed,
      "room, item, or probe must precede sent for every packet in flight or carrying items"
    );
    if pushed {
      sp.pending_items = 0;
      if info.eliciting {
        sp.eliciting = sp.eliciting.saturating_add(1);
        sp.last_eliciting = Some(now);
      }
      if in_flight {
        let size = u64::from(info.size);
        self.in_flight = self.in_flight.saturating_add(size);
        if self
          .round_start
          .is_none_or(|start| now.since(start) >= self.smoothed_rtt)
        {
          self.round_start = Some(now);
          self.prev_most_in_flight = self.most_in_flight;
          self.most_in_flight = 0;
          self.prev_window_limited = self.window_limited;
          self.window_limited = false;
        }
        self.most_in_flight = self.most_in_flight.max(self.in_flight);
        let window = self.congestion.window();
        if self.in_flight.saturating_add(self.datagram) > window {
          self.window_limited = true;
        }
        self
          .pace
          .on_sent(now, size, window, self.smoothed_rtt, self.datagram);
      }
    }
    number
  }

  /// Queries whether `space` may send a non-probe, non-ACK-only packet at `now`.
  pub(crate) fn room(&mut self, now: Time, space: Space, confirmed: bool) -> Room {
    self.record_now(now);
    let sp = self.space_mut(space);
    if !sp.packets.has_places(1) || !sp.items.has_places(MIN_ITEM_ROOM) {
      self.congestion.set_idle(Some(now));
      return Room::Full;
    }
    let base_window = self.congestion.window();
    let eff_window = if !confirmed && space == Space::Data {
      base_window.saturating_sub(self.datagram.min(INITIAL_DATAGRAM).saturating_mul(2))
    } else {
      base_window
    };
    if self.in_flight.saturating_add(self.datagram) > eff_window {
      self.congestion.clear_idle();
      return Room::Window;
    }
    let bucket = match self
      .pace
      .check(now, base_window, self.smoothed_rtt, self.datagram)
    {
      Ok(tokens) => tokens,
      Err(until) => {
        #[cfg(feature = "simulation")]
        {
          self.marks |= MARK_RECOVERY_PACER_THROTTLED;
        }
        self.congestion.clear_idle();
        return Room::Pace(until);
      }
    };
    let win_room = eff_window.saturating_sub(self.in_flight);
    Room::Octets(win_room.min(bucket).max(self.datagram))
  }

  /// Marks the sender as idle (had room to send, but no data available).
  #[inline]
  pub(crate) fn idle(&mut self) {
    self.congestion.set_idle(self.last_now);
  }

  /// Prepares `space` before sending an owed PTO probe.
  ///
  /// Returns `true` when `space` has room for at least one packet record and
  /// one item, or `false` if the ring is empty and the allocator refused to
  /// grow it (in which case the caller must not send a probe in `space`).
  #[must_use]
  pub(crate) fn probe(
    &mut self,
    space: Space,
    waits: bool,
    mut settle: impl FnMut(T, Fate),
  ) -> bool {
    let mut has_room = false;
    loop {
      let sp = self.space_mut(space);
      if sp.packets.has_places(1) && sp.items.has_places(1) {
        has_room = true;
        break;
      }
      let Some(&front) = sp.packets.get(0) else {
        break;
      };
      if !front.has(FLAG_SETTLED) {
        sp.settle_packet_items(front, Fate::Lost, &mut settle);
        if let Some(slot) = sp.packets.get_mut(0) {
          slot.items = 0;
          slot.flags |= FLAG_SETTLED;
        }
        if front.has(FLAG_ELICITING) {
          sp.eliciting = sp.eliciting.saturating_sub(1);
        }
        #[cfg(feature = "simulation")]
        {
          self.marks |= MARK_RECOVERY_PROBE_EVICTED_OLDEST;
        }
        if front.has(FLAG_IN_FLIGHT) && front.has(FLAG_CURRENT_PATH) {
          self.in_flight = self.in_flight.saturating_sub(u64::from(front.size));
        }
      }
      self.space_mut(space).drain_settled();
    }
    if !has_room {
      return false;
    }

    if waits {
      return true;
    }
    let mut stole = false;
    let sp = self.space_mut(space);
    for idx in 0..sp.packets.len() {
      let Some(&pkt) = sp.packets.get(idx) else {
        break;
      };
      if !pkt.has(FLAG_SETTLED) && pkt.items > 0 {
        stole = true;
        sp.settle_packet_items(pkt, Fate::Lost, &mut settle);
        let at_head = pkt.first_item == sp.items_head;
        if let Some(slot) = sp.packets.get_mut(idx) {
          slot.items = 0;
        }
        if at_head {
          let mut popped = 0u32;
          for _ in 0..usize::from(pkt.items) {
            if sp.items.pop_front().is_none() {
              break;
            }
            popped = popped.saturating_add(1);
          }
          sp.items_head = sp.items_head.wrapping_add(popped);
          let new_head = sp.items_head;
          for j in 0..=idx {
            if let Some(slot) = sp.packets.get_mut(j) {
              slot.first_item = new_head;
            }
          }
        }
        break;
      }
    }
    #[cfg(feature = "simulation")]
    if stole {
      self.marks |= MARK_RECOVERY_PROBE_STOLE_ITEMS;
    }
    #[cfg(not(feature = "simulation"))]
    let _ = stole;
    true
  }

  /// Verifies all internal invariants of `Recovery` against live state.
  #[cfg(feature = "simulation")]
  pub(crate) fn check(&self) -> Result<(), Broken> {
    if self.datagram == 0 || self.datagram > u64::from(u16::MAX) {
      return Err(Broken::new("recovery: datagram size out of 1..=65535"));
    }
    if usize::from(self.quiet_marks.len) > self.quiet_marks.marks.len()
      || usize::from(self.quiet_marks.next) >= self.quiet_marks.marks.len()
    {
      return Err(Broken::new("recovery: quiet_marks indices out of bounds"));
    }
    self.congestion.check(self.datagram)?;
    if self.has_rtt_sample {
      if self.first_rtt_sample.is_none() {
        return Err(Broken::new(
          "recovery: has_rtt_sample without first_rtt_sample",
        ));
      }
      if self.min_rtt == Duration::MAX {
        return Err(Broken::new("recovery: has_rtt_sample with unset min_rtt"));
      }
    }

    let mut computed_in_flight = 0u64;
    for sp in &self.spaces {
      if sp.packets.len() > sp.packets.most() {
        return Err(Broken::new("recovery: packet ring length exceeds cap"));
      }
      if sp.items.len() > sp.items.most() {
        return Err(Broken::new("recovery: item ring length exceeds cap"));
      }
      if sp.packets.get(0).is_some_and(|p| p.has(FLAG_SETTLED)) {
        return Err(Broken::new(
          "recovery: settled packet remained at ring front",
        ));
      }
      let expected_items_len = sp.items_tail.wrapping_sub(sp.items_head) as usize;
      if sp.items.len() != expected_items_len {
        return Err(Broken::new(
          "recovery: item ring length diverges from head/tail",
        ));
      }
      if usize::from(sp.pending_items) > sp.items.len() {
        return Err(Broken::new(
          "recovery: pending_items exceeds item ring length",
        ));
      }
      if sp.largest_acked.is_some_and(|la| la >= sp.next) {
        return Err(Broken::new("recovery: largest_acked >= next packet number"));
      }

      let committed_items = sp.items.len().saturating_sub(usize::from(sp.pending_items));
      let mut prev_pn: Option<u64> = None;
      let mut computed_eliciting = 0u32;
      for idx in 0..sp.packets.len() {
        let Some(&pkt) = sp.packets.get(idx) else {
          return Err(Broken::new("recovery: packet ring get(idx) returned None"));
        };
        if pkt.number >= sp.next {
          return Err(Broken::new("recovery: tracked packet number >= next"));
        }
        if prev_pn.is_some_and(|prev| pkt.number <= prev) {
          return Err(Broken::new(
            "recovery: packet ring numbers not strictly ascending",
          ));
        }
        prev_pn = Some(pkt.number);
        if pkt.has(FLAG_JUST_ACKED) || pkt.has(FLAG_JUST_LOST) {
          return Err(Broken::new("recovery: transient ack/loss flag left set"));
        }
        if !pkt.has(FLAG_SETTLED) {
          if pkt.has(FLAG_ELICITING) {
            computed_eliciting = computed_eliciting.saturating_add(1);
          }
          if pkt.has(FLAG_IN_FLIGHT) && pkt.has(FLAG_CURRENT_PATH) {
            computed_in_flight = computed_in_flight.saturating_add(u64::from(pkt.size));
          }
          if pkt.items > 0 {
            let rel_start = pkt.first_item.wrapping_sub(sp.items_head) as usize;
            let Some(rel_end) = rel_start.checked_add(usize::from(pkt.items)) else {
              return Err(Broken::new("recovery: packet item span overflow"));
            };
            if rel_end > committed_items {
              return Err(Broken::new(
                "recovery: packet item span exceeds committed items",
              ));
            }
          }
        }
      }
      if computed_eliciting != sp.eliciting {
        return Err(Broken::new(
          "recovery: eliciting counter diverges from packet ring",
        ));
      }
    }

    if computed_in_flight != self.in_flight {
      return Err(Broken::new(
        "recovery: in_flight diverges from unsettled current-path sum",
      ));
    }
    Ok(())
  }

  /// Computes an architecture-independent deterministic digest of `Recovery`.
  ///
  /// Ignores allocator identity, buffer capacities, pointer addresses, and
  /// struct padding so two runs from the same seed agree on every host.
  #[cfg(feature = "simulation")]
  pub(crate) fn digest(&self) -> u64 {
    let mut h = Hasher::new();
    h.write_bool(self.client);
    h.write_u64(self.datagram);
    h.write_duration(self.peer_max_ack_delay);
    h.write_u64(self.in_flight);
    h.write_opt_time(self.round_start);
    h.write_u64(self.most_in_flight);
    h.write_u64(self.prev_most_in_flight);
    h.write_bool(self.window_limited);
    h.write_bool(self.prev_window_limited);
    h.write_bool(self.has_sent);
    h.write_bool(self.has_rtt_sample);
    h.write_opt_time(self.first_rtt_sample);
    h.write_duration(self.latest_rtt);
    h.write_duration(self.min_rtt);
    h.write_duration(self.smoothed_rtt);
    h.write_duration(self.rtt_var);
    h.write_u8(self.pto_count);
    h.write_bool(self.handshake_acked);
    h.write_bool(self.ecn_capable);
    h.write_bool(self.ecn_validated);
    h.write_bool(self.ecn_marked_on_path);
    h.write_u8(self.ecn_pto_count);
    h.write_opt_time(self.old_path_until);
    h.write_opt_time(self.last_now);
    self.congestion.digest(&mut h);
    self.pace.digest(&mut h);
    h.write_u64(self.quiet_marks.floor);
    h.write_u8(self.quiet_marks.len);
    for i in 0..usize::from(self.quiet_marks.len) {
      let idx = usize::from(
        self
          .quiet_marks
          .next
          .wrapping_sub(self.quiet_marks.len)
          .wrapping_add(i as u8)
          & 15,
      );
      if let Some(&(num, at)) = self.quiet_marks.marks.get(idx) {
        h.write_u64(num);
        h.write_time(at);
      }
    }
    for sp in &self.spaces {
      h.write_u64(sp.packets.len() as u64);
      for idx in 0..sp.packets.len() {
        if let Some(&pkt) = sp.packets.get(idx) {
          h.write_u64(pkt.number);
          h.write_time(pkt.at);
          h.write_u32(pkt.first_item);
          h.write_u8(pkt.items);
          h.write_u8(pkt.flags);
          h.write_u16(pkt.size);
        }
      }
      h.write_u64(sp.items.len() as u64);
      h.write_u32(sp.items_head);
      h.write_u32(sp.items_tail);
      h.write_u32(sp.pending_first);
      h.write_u8(sp.pending_items);
      h.write_u64(sp.next);
      h.write_opt_u64(sp.largest_acked);
      h.write_opt_time(sp.last_eliciting);
      h.write_opt_time(sp.loss_at);
      h.write_u32(sp.eliciting);
      h.write_opt_u64(sp.skipped);
      match sp.quiet {
        None => h.write_u8(0),
        Some((pn, at, ecn)) => {
          h.write_u8(1);
          h.write_u64(pn);
          h.write_time(at);
          h.write_bool(ecn);
        }
      }
      h.write_u64(sp.marked);
      h.write_u64(sp.counted.ect0());
      h.write_u64(sp.counted.ect1());
      h.write_u64(sp.counted.ecn_ce());
      h.write_bool(sp.discarded);
    }
    h.finish()
  }

  /// Returns rare-branch mark bits set since the previous call and clears them.
  #[cfg(feature = "simulation")]
  pub(crate) fn marks(&mut self) -> u128 {
    let out = self.marks | self.congestion.take_marks();
    self.marks = 0;
    out
  }

  /// Resets in-place for repeatable zero-allocation benchmarking while keeping
  /// pre-allocated ring buffers intact.
  #[cfg(any(feature = "alloc", feature = "std"))]
  pub(crate) fn reset_for_bench(&mut self) {
    for sp in &mut self.spaces {
      while sp.packets.pop_front().is_some() {}
      while sp.items.pop_front().is_some() {}
      sp.items_head = 0;
      sp.items_tail = 0;
      sp.pending_first = 0;
      sp.pending_items = 0;
      sp.next = 0;
      sp.largest_acked = None;
      sp.last_eliciting = None;
      sp.loss_at = None;
      sp.eliciting = 0;
      sp.skipped = None;
      sp.quiet = None;
      sp.marked = 0;
      sp.counted = EcnCounts::ZERO;
      sp.discarded = false;
    }
    self.pto_count = 0;
    self.handshake_acked = false;
    self.old_path_until = None;
    #[cfg(feature = "simulation")]
    {
      self.marks = 0;
      let _ = self.congestion.take_marks();
    }
    self.reset_path_state();
  }
}

/// A packet of a path that was left is not waited for: the round trip of this path says nothing
/// about it.
#[inline]
fn is_late(pkt: Packet, now: Time, loss_delay: Duration) -> bool {
  !pkt.has(FLAG_CURRENT_PATH) || now.since(pkt.at) >= loss_delay
}

#[inline]
fn check_quiet_range(
  quiet: Option<(u64, Time, bool)>,
  range: AckRange,
  ack_largest: u64,
  quiet_acked: &mut bool,
  largest_newly_acked_at: &mut Option<(Time, bool)>,
  newly_acked_marked: &mut u64,
) {
  if let Some((q_num, q_at, q_ecn)) = quiet
    && !*quiet_acked
    && range.smallest() <= q_num
    && q_num <= range.largest()
  {
    *quiet_acked = true;
    if q_num == ack_largest {
      *largest_newly_acked_at = Some((q_at, true));
    }
    if q_ecn {
      *newly_acked_marked = newly_acked_marked.saturating_add(1);
    }
  }
}

#[cfg(test)]
mod tests;
