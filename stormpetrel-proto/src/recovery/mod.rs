//! QUIC loss detection, round-trip estimation, ECN validation, congestion
//! control, and pacing (RFC 9002, RFC 9000 §13.4.2, RFC 9438).

pub(crate) mod congestion;
pub(crate) mod pace;
pub(crate) mod undo;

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
  undo::Undo,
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
const CALM_CUTS: u8 = 16;

const FLAG_ELICITING: u8 = 1 << 0;
const FLAG_IN_FLIGHT: u8 = 1 << 1;
const FLAG_ECN: u8 = 1 << 2;
const FLAG_PATH_PROBE: u8 = 1 << 3;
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

/// Outcome of one tracked packet, delivered once after its items by
/// [`Recovery::handle_ack`] and [`Recovery::handle_deadline`], and for an
/// evicted path probe by [`Recovery::probe`] and [`Recovery::give_way`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct Settled {
  /// Packet number space of the resolved packet.
  pub(crate) space: Space,
  /// Packet number of the resolved packet.
  pub(crate) number: u64,
  /// Timestamp at which the packet was sent.
  pub(crate) at: Time,
  /// Protected QUIC packet length in octets.
  pub(crate) size: u16,
  /// Whether the packet was marked as a path / MTU probe.
  pub(crate) path_probe: bool,
  /// Final fate of the packet.
  pub(crate) fate: Fate,
}

/// Receiver of per-item and per-packet settlement outcomes.
pub(crate) trait Settle<T> {
  /// Delivers the final fate of one item carried by a packet.
  fn item(&mut self, item: T, fate: Fate);
  /// Delivers the final outcome of a packet after all of its items.
  fn packet(&mut self, _packet: Settled) {}
}

impl<T, F: FnMut(T, Fate)> Settle<T> for F {
  #[inline]
  fn item(&mut self, item: T, fate: Fate) {
    self(item, fate);
  }
}

/// Snapshot of per-path RTT, ECN, congestion-control, and pacing state handed
/// out by [`Recovery::new_path`] and restored by [`Recovery::restore_path`].
#[derive(Debug, Copy, Clone)]
pub(crate) struct PathState {
  has_rtt_sample: bool,
  first_rtt_sample: Option<Time>,
  latest_rtt: Duration,
  min_rtt: Duration,
  smoothed_rtt: Duration,
  rtt_var: Duration,
  peer_max_ack_delay: Duration,
  ecn_capable: bool,
  ecn_validated: bool,
  k: u16,
  k_from: u64,
  calm: u8,
  congestion: Congestion,
  pace: Pacer,
}

const _: () = assert!(size_of::<PathState>() <= 344);

impl PathState {
  /// Returns the base probe timeout for this saved path without backoff.
  #[inline]
  pub(crate) fn probe_timeout(&self) -> Duration {
    let var4 = self
      .rtt_var
      .as_nanos()
      .saturating_mul(4)
      .max(GRANULARITY.as_nanos());
    let pto = self
      .smoothed_rtt
      .as_nanos()
      .saturating_add(var4)
      .saturating_add(self.peer_max_ack_delay.as_nanos());
    duration_from_ns(pto)
  }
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
  path_from: u64,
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
      path_from: 0,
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
  fn settle_packet_items(&self, pkt: Packet, fate: Fate, settle: &mut impl Settle<T>) {
    let base = pkt.first_item.wrapping_sub(self.items_head) as usize;
    for k in 0..usize::from(pkt.items) {
      if let Some(&item) = self.items.get(base.saturating_add(k)) {
        settle.item(item, fate);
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

  fn clear_with_fate(&mut self, fate: Fate, settle: &mut impl Settle<T>) -> u64 {
    let mut removed_in_flight = 0u64;
    for idx in 0..self.packets.len() {
      if let Some(&pkt) = self.packets.get(idx)
        && !pkt.has(FLAG_SETTLED)
      {
        self.settle_packet_items(pkt, fate, settle);
        if pkt.has(FLAG_IN_FLIGHT) && pkt.number >= self.path_from {
          removed_in_flight = removed_in_flight.saturating_add(u64::from(pkt.size));
        }
      }
    }
    let base = self.pending_first.wrapping_sub(self.items_head) as usize;
    for k in 0..usize::from(self.pending_items) {
      if let Some(&item) = self.items.get(base.saturating_add(k)) {
        settle.item(item, fate);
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
  paced: bool,
  prev_paced: bool,
  dry: bool,
  prev_dry: bool,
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
  undo: Undo,
  k: u16,
  k_from: u64,
  calm: u8,
  wrong_losses: u64,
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
      paced: false,
      prev_paced: false,
      dry: false,
      prev_dry: false,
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
      undo: Undo::new(),
      k: 0,
      k_from: 0,
      calm: 0,
      wrong_losses: 0,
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
    self.paced = false;
    self.prev_paced = false;
    self.dry = false;
    self.prev_dry = false;
    self.has_sent = false;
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
    self.undo.clear();
    if self.k != 0 {
      self.k = 0;
      self.k_from = 0;
      self.calm = 0;
    }
  }

  /// Returns the number of Application Data packets declared lost and later
  /// named by an acknowledgement.
  #[inline]
  pub(crate) const fn wrong_losses(&self) -> u64 {
    self.wrong_losses
  }

  #[cfg(test)]
  #[inline]
  pub(crate) const fn time_loss_state(&self) -> (bool, u16, u64, u8) {
    (self.k != 0, self.k, self.k_from, self.calm)
  }

  /// Returns the base probe timeout (`smoothed + max(4 * variance, 1 ms) +
  /// peer_max_ack_delay`) without `pto_count` backoff (`1,024 ms` before the
  /// first RTT sample under default transport parameters).
  #[inline]
  pub(crate) fn probe_timeout(&self) -> Duration {
    self.base_pto().saturating_add(self.peer_max_ack_delay)
  }

  /// Releases the Application Data packet and item rings when both are empty.
  pub(crate) fn rest(&mut self) {
    let data = self.space_mut(Space::Data);
    if data.packets.is_empty() && data.items.is_empty() && data.pending_items == 0 {
      data.packets.release();
      data.items.release();
    }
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
          && pkt.number >= sp.path_from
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
  pub(crate) fn cancel_pending(&mut self, space: Space, mut settle: impl Settle<T>) {
    let sp = self.space_mut(space);
    let count = usize::from(sp.pending_items);
    if count == 0 {
      return;
    }
    let base = sp.pending_first.wrapping_sub(sp.items_head) as usize;
    for k in 0..count {
      if let Some(&item) = sp.items.get(base.saturating_add(k)) {
        settle.item(item, Fate::Lost);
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
        let spacing = duration_from_ns(self.latest_rtt.max(self.smoothed_rtt).as_nanos() >> 3);
        self.quiet_marks.note(number, now, spacing);
      }
      return number;
    }

    let first_item = if pending_count > 0 {
      sp.pending_first
    } else {
      sp.items_tail
    };
    let flags = if info.eliciting { FLAG_ELICITING } else { 0 }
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
          self.prev_paced = self.paced;
          self.paced = false;
          self.prev_dry = self.dry;
          self.dry = false;
        }
        self.most_in_flight = self.most_in_flight.max(self.in_flight);
        let window = self.congestion.window();
        if self.in_flight.saturating_add(self.datagram) > window {
          self.window_limited = true;
        }
        let smoothed = self.has_rtt_sample.then_some(self.smoothed_rtt);
        self
          .pace
          .on_sent(now, size, window, smoothed, self.datagram);
      }
    }
    number
  }

  /// Queries whether `space` may send a non-probe, non-ACK-only packet at `now`.
  pub(crate) fn room(&mut self, now: Time, space: Space, confirmed: bool) -> Room {
    self.record_now(now);
    let sp = self.space_mut(space);
    if !sp.packets.has_places(1) || !sp.items.has_places(MIN_ITEM_ROOM) {
      self.dry = true;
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
    let smoothed = self.has_rtt_sample.then_some(self.smoothed_rtt);
    let bucket = match self.pace.check(now, base_window, smoothed, self.datagram) {
      Ok(tokens) => tokens,
      Err(until) => {
        #[cfg(feature = "simulation")]
        {
          self.marks |= MARK_RECOVERY_PACER_THROTTLED;
        }
        self.paced = true;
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
    self.dry = true;
    self.congestion.set_idle(self.last_now);
  }

  /// Evicts oldest records belonging to a retired path until `space` has room
  /// for what [`room`](Self::room) asks for, returning `true` when that room is
  /// available. Never evicts a record of the path in use.
  #[must_use]
  pub(crate) fn give_way(&mut self, space: Space, mut settle: impl Settle<T>) -> bool {
    loop {
      let sp = self.space_mut(space);
      if sp.packets.has_places(1) && sp.items.has_places(MIN_ITEM_ROOM) {
        return true;
      }
      let Some(&front) = sp.packets.get(0) else {
        return false;
      };
      if front.number >= sp.path_from {
        return false;
      }
      if !front.has(FLAG_SETTLED) {
        sp.settle_packet_items(front, Fate::Lost, &mut settle);
        if front.has(FLAG_PATH_PROBE) {
          settle.packet(Settled {
            space,
            number: front.number,
            at: front.at,
            size: front.size,
            path_probe: true,
            fate: Fate::Lost,
          });
        }
        if let Some(slot) = sp.packets.get_mut(0) {
          slot.items = 0;
          slot.flags |= FLAG_SETTLED;
        }
        if front.has(FLAG_ELICITING) {
          sp.eliciting = sp.eliciting.saturating_sub(1);
        }
      }
      sp.drain_settled();
      if sp.packets.is_empty() {
        sp.loss_at = None;
      }
    }
  }

  /// Prepares `space` before sending an owed PTO probe.
  ///
  /// Returns `true` when `space` has room for at least one packet record and
  /// one item, or `false` if the ring is empty and the allocator refused to
  /// grow it (in which case the caller must not send a probe in `space`).
  #[must_use]
  pub(crate) fn probe(&mut self, space: Space, waits: bool, mut settle: impl Settle<T>) -> bool {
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
      let path_from = sp.path_from;
      if !front.has(FLAG_SETTLED) {
        sp.settle_packet_items(front, Fate::Lost, &mut settle);
        if front.has(FLAG_PATH_PROBE) {
          settle.packet(Settled {
            space,
            number: front.number,
            at: front.at,
            size: front.size,
            path_probe: true,
            fate: Fate::Lost,
          });
        }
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
        if front.has(FLAG_IN_FLIGHT) && front.number >= path_from {
          self.in_flight = self.in_flight.saturating_sub(u64::from(front.size));
        }
      }
      self.space_mut(space).drain_settled();
      let sp = self.space_mut(space);
      if sp.packets.is_empty() {
        sp.loss_at = None;
      }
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

  /// Processes an incoming `ACK` frame in `space` (RFC 9002 Appendix A.7,
  /// RFC 9000 §13.4.2).
  ///
  /// `now` may be older than the largest timestamp seen (for a buffered packet
  /// processed later): the RTT sample uses `now` and is skipped if `now <= sent_at`,
  /// while loss detection, ECN, and congestion control use the largest timestamp seen.
  pub(crate) fn handle_ack(
    &mut self,
    now: Time,
    space: Space,
    ack: &AckFrame<'_>,
    delay: Duration,
    confirmed: bool,
    mut settle: impl Settle<T>,
  ) -> Result<(), TransportError> {
    if self.space(space).discarded {
      return Ok(());
    }
    self.record_now(now);
    let eff_now = self.last_now.unwrap_or(now);

    // 1. Validate before any state mutation.
    let ack_largest = ack.largest_acked();
    let (next, skipped, prev_largest) = {
      let sp = self.space(space);
      (sp.next, sp.skipped, sp.largest_acked)
    };
    if ack_largest >= next {
      return Err(TransportError::ProtocolViolation);
    }
    if let Some(skip) = skipped {
      for range in ack.ranges() {
        if range.smallest() <= skip && skip <= range.largest() {
          #[cfg(feature = "simulation")]
          {
            self.marks |= MARK_RECOVERY_OPTIMISTIC_ACK_REJECTED;
          }
          return Err(TransportError::ProtocolViolation);
        }
        if range.largest() < skip {
          break;
        }
      }
    }

    if space == Space::Data && self.undo.is_active() {
      self.check_wrong_losses(eff_now, ack);
    }

    let new_largest = prev_largest.map_or(ack_largest, |prev| prev.max(ack_largest));
    let raised_largest = prev_largest.is_none_or(|prev| ack_largest > prev);

    // 2. Single descending walk over records <= new_largest and ACK ranges.
    let mut largest_newly_acked_at: Option<(Time, bool)> = None;
    let mut newest_acked_current_path: Option<Time> = None;
    let mut any_record_acked = false;
    let mut any_eliciting_acked = false;
    let mut newly_acked_marked = 0u64;
    let mut waiting = [0usize; 2];
    let mut waiting_len = 0usize;
    let mut any_lost = false;
    let mut pkt_threshold_lost = false;
    let mut quiet_acked = false;

    let by_time = self.k != 0;
    let end_idx = {
      let sp = self.space_mut(space);
      let path_from = sp.path_from;
      let end = sp.upper_bound(new_largest);
      let quiet = sp.quiet;
      let mut ranges = ack.ranges();
      let mut cur_range = ranges.next();

      for idx in (0..end).rev() {
        let Some(slot) = sp.packets.get_mut(idx) else {
          break;
        };
        let pkt = *slot;
        if pkt.has(FLAG_SETTLED) {
          continue;
        }
        while let Some(r) = cur_range {
          if r.smallest() > pkt.number {
            check_quiet_range(
              quiet,
              r,
              ack_largest,
              &mut quiet_acked,
              &mut largest_newly_acked_at,
              &mut newly_acked_marked,
            );
            cur_range = ranges.next();
          } else {
            break;
          }
        }
        if cur_range.is_some_and(|r| pkt.number <= r.largest()) {
          slot.flags |= FLAG_JUST_ACKED;
          any_record_acked = true;
          if pkt.has(FLAG_ELICITING) {
            any_eliciting_acked = true;
          }
          let on_current = pkt.number >= path_from;
          if pkt.has(FLAG_ECN) && on_current {
            newly_acked_marked = newly_acked_marked.saturating_add(1);
          }
          if on_current {
            newest_acked_current_path =
              Some(newest_acked_current_path.map_or(pkt.at, |prev| prev.max(pkt.at)));
          }
          if pkt.number == ack_largest {
            largest_newly_acked_at = Some((pkt.at, on_current && !pkt.has(FLAG_PATH_PROBE)));
          }
        } else if !by_time {
          if new_largest >= pkt.number.saturating_add(PACKET_THRESHOLD) {
            slot.flags |= FLAG_JUST_LOST;
            any_lost = true;
            pkt_threshold_lost = true;
          } else if let Some(w_slot) = waiting.get_mut(waiting_len) {
            *w_slot = idx;
            waiting_len = waiting_len.saturating_add(1);
          }
        }
      }

      if let Some((q_num, _, _)) = quiet
        && !quiet_acked
      {
        while let Some(r) = cur_range {
          check_quiet_range(
            quiet,
            r,
            ack_largest,
            &mut quiet_acked,
            &mut largest_newly_acked_at,
            &mut newly_acked_marked,
          );
          if quiet_acked || r.largest() < q_num {
            break;
          }
          cur_range = ranges.next();
        }
      }
      end
    };

    if raised_largest && space == Space::Data && largest_newly_acked_at.is_none() {
      largest_newly_acked_at = self.quiet_marks.when(ack_largest).map(|at| (at, true));
    }

    if !any_record_acked && !quiet_acked && !raised_largest {
      return Ok(());
    }

    {
      let sp = self.space_mut(space);
      sp.largest_acked = Some(new_largest);
      if quiet_acked {
        if let Some((_, q_at, _)) = sp.quiet {
          newest_acked_current_path =
            Some(newest_acked_current_path.map_or(q_at, |prev| prev.max(q_at)));
        }
        sp.quiet = None;
      }
    }

    // 3. Round-trip sample (RFC 9002 §5.3).
    if let Some((sent_at, current_path)) = largest_newly_acked_at
      && current_path
      && any_eliciting_acked
      && now > sent_at
    {
      self.update_rtt(eff_now, space, now.since(sent_at), delay, confirmed);
    }

    // 4. ECN validation (RFC 9000 §13.4.2), only when largest_acked rose.
    if raised_largest {
      let ecn_sent_at = match (newest_acked_current_path, largest_newly_acked_at) {
        (Some(a), Some((b, true))) => Some(a.max(b)),
        (Some(a), _) => Some(a),
        (None, Some((b, true))) => Some(b),
        (None, _) => None,
      };
      self.process_ecn(eff_now, space, ack.ecn(), newly_acked_marked, ecn_sent_at);
    }
    if self.ecn_capable && newly_acked_marked > 0 {
      self.ecn_pto_count = 0;
    }

    // 5. Time-threshold losses (with the updated RTT), congestion event, then
    //    persistent congestion.
    #[cfg(feature = "simulation")]
    if pkt_threshold_lost {
      self.marks |= MARK_RECOVERY_PACKET_THRESHOLD_LOSS;
    }
    #[cfg(not(feature = "simulation"))]
    let _ = pkt_threshold_lost;
    let mut time_threshold_lost = false;
    if by_time {
      let loss_delay = self.loss_delay();
      let lost = Self::mark_time_losses(self.space_mut(space), end_idx, eff_now, loss_delay);
      any_lost |= lost;
      time_threshold_lost = lost;
    } else {
      self.space_mut(space).loss_at = None;
      if waiting_len > 0 {
        let loss_delay = self.loss_delay();
        let sp = self.space_mut(space);
        let path_from = sp.path_from;
        for &pkt_idx in waiting.get(..waiting_len).unwrap_or(&[]) {
          if let Some(&pkt) = sp.packets.get(pkt_idx) {
            if is_late(pkt, path_from, eff_now, loss_delay) {
              if let Some(slot) = sp.packets.get_mut(pkt_idx) {
                slot.flags |= FLAG_JUST_LOST;
              }
              any_lost = true;
              time_threshold_lost = true;
            } else {
              let at = pkt.at.saturating_add(loss_delay);
              sp.loss_at = Some(sp.loss_at.map_or(at, |prev| prev.min(at)));
            }
          }
        }
      }
    }
    #[cfg(feature = "simulation")]
    if time_threshold_lost {
      self.marks |= MARK_RECOVERY_TIME_THRESHOLD_LOSS;
    }
    #[cfg(not(feature = "simulation"))]
    let _ = time_threshold_lost;
    if any_lost {
      self.settle_lost(
        eff_now,
        space,
        end_idx,
        Some((ack, prev_largest)),
        &mut settle,
      );
    }

    // 6. Settle newly acknowledged records and grow the congestion window.
    if any_record_acked {
      let [init, hs, data] = &mut self.spaces;
      let sp = match space {
        Space::Initial => init,
        Space::Handshake => hs,
        Space::Data => data,
      };
      let path_from = sp.path_from;
      let in_flight = &mut self.in_flight;
      let congestion = &mut self.congestion;
      let used_twice = self
        .most_in_flight
        .max(self.prev_most_in_flight)
        .saturating_mul(2);
      let paced_used = (self.paced || self.prev_paced) && !(self.dry || self.prev_dry);
      let win_limited = self.window_limited || self.prev_window_limited;
      let smoothed_rtt = self.smoothed_rtt;
      for idx in 0..end_idx {
        let Some(slot) = sp.packets.get_mut(idx) else {
          break;
        };
        if !slot.has(FLAG_JUST_ACKED) {
          continue;
        }
        let pkt = *slot;
        slot.items = 0;
        slot.flags = (pkt.flags & !FLAG_JUST_ACKED) | FLAG_SETTLED;
        if pkt.items > 0 {
          sp.settle_packet_items(pkt, Fate::Acked, &mut settle);
        }
        settle.packet(Settled {
          space,
          number: pkt.number,
          at: pkt.at,
          size: pkt.size,
          path_probe: pkt.has(FLAG_PATH_PROBE),
          fate: Fate::Acked,
        });
        if pkt.has(FLAG_ELICITING) {
          sp.eliciting = sp.eliciting.saturating_sub(1);
        }
        if pkt.has(FLAG_IN_FLIGHT) && pkt.number >= path_from {
          let size = u64::from(pkt.size);
          *in_flight = in_flight.saturating_sub(size);
          let window = congestion.window();
          let underused = !paced_used
            && if window < congestion.ssthresh() {
              window >= used_twice
            } else {
              !win_limited
            };
          if underused {
            congestion.on_unused_ack(eff_now);
          } else {
            congestion.on_ack(size, pkt.at, eff_now, smoothed_rtt);
          }
        }
      }
    }

    // 7. Reset PTO backoff once peer address validation is done, and drain.
    if space == Space::Handshake {
      self.handshake_acked = true;
    }
    if !self.client || self.handshake_acked || confirmed {
      self.pto_count = 0;
    }
    self.space_mut(space).drain_settled();
    Ok(())
  }

  #[inline]
  fn update_rtt(
    &mut self,
    now: Time,
    space: Space,
    latest: Duration,
    delay: Duration,
    confirmed: bool,
  ) {
    self.latest_rtt = latest;
    if !self.has_rtt_sample {
      self.has_rtt_sample = true;
      self.first_rtt_sample = Some(now);
      self.min_rtt = latest;
      self.smoothed_rtt = latest;
      self.rtt_var = duration_from_ns(latest.as_nanos() >> 1);
      return;
    }
    if latest < self.min_rtt {
      self.min_rtt = latest;
    }
    let ack_delay = match space {
      Space::Initial => Duration::ZERO,
      Space::Handshake => delay,
      Space::Data if confirmed => delay.min(self.peer_max_ack_delay),
      Space::Data => delay,
    };
    let adjusted = match latest.checked_sub(ack_delay) {
      Some(rest) if rest >= self.min_rtt => rest,
      _ => latest,
    };
    let diff_ns = self.smoothed_rtt.as_nanos().abs_diff(adjusted.as_nanos());
    let var_ns = self
      .rtt_var
      .as_nanos()
      .saturating_mul(3)
      .saturating_add(diff_ns)
      >> 2;
    let smoothed_ns = self
      .smoothed_rtt
      .as_nanos()
      .saturating_mul(7)
      .saturating_add(adjusted.as_nanos())
      >> 3;
    self.rtt_var = duration_from_ns(var_ns);
    self.smoothed_rtt = duration_from_ns(smoothed_ns);
  }

  #[inline]
  fn process_ecn(
    &mut self,
    now: Time,
    space: Space,
    ecn: Option<EcnCounts>,
    newly_acked_marked: u64,
    ecn_sent_at: Option<Time>,
  ) {
    let Some(counts) = ecn else {
      if self.ecn_capable && newly_acked_marked > 0 {
        self.ecn_capable = false;
        #[cfg(feature = "simulation")]
        {
          self.marks |= MARK_RECOVERY_ECN_FAILED;
        }
      }
      return;
    };
    let (prev, marked) = {
      let sp = self.space_mut(space);
      let prev = sp.counted;
      sp.counted = counts;
      (prev, sp.marked)
    };
    if !self.ecn_capable {
      return;
    }
    if counts.ect1() > prev.ect1()
      || counts.ect0() < prev.ect0()
      || counts.ect1() < prev.ect1()
      || counts.ecn_ce() < prev.ecn_ce()
      || counts.ect0().saturating_add(counts.ecn_ce()) > marked
    {
      self.ecn_capable = false;
      #[cfg(feature = "simulation")]
      {
        self.marks |= MARK_RECOVERY_ECN_FAILED;
      }
      return;
    }
    let d_ect0 = counts.ect0().saturating_sub(prev.ect0());
    let d_ce = counts.ecn_ce().saturating_sub(prev.ecn_ce());
    if d_ect0.saturating_add(d_ce) < newly_acked_marked {
      self.ecn_capable = false;
      #[cfg(feature = "simulation")]
      {
        self.marks |= MARK_RECOVERY_ECN_FAILED;
      }
      return;
    }
    if newly_acked_marked > 0 {
      self.ecn_validated = true;
    }
    if d_ce > 0 {
      let in_old_path_window = self.old_path_until.is_some_and(|until| now < until);
      if in_old_path_window && d_ect0 >= newly_acked_marked {
        // Old-path CE counts may still arrive within three old-path PTOs; act
        // only when fewer ECT(0) marks returned than current-path marked
        // packets newly acknowledged (RFC 9000 §9.4).
      } else if let Some(sent_at) = ecn_sent_at {
        #[cfg(feature = "simulation")]
        {
          self.marks |= MARK_RECOVERY_ECN_CE_CONGESTION;
        }
        let before_w = self.congestion.window();
        self.congestion.on_congestion_event(sent_at, now);
        self.undo.drop_kept();
        if self.congestion.window() < before_w && self.k != 0 {
          self.calm = self.calm.saturating_sub(1);
          if self.calm == 0 {
            self.k = 1;
          }
        }
      } else if !in_old_path_window
        && let Ok(kept) = EcnCounts::new(counts.ect0(), counts.ect1(), prev.ecn_ce())
      {
        self.space_mut(space).counted = kept;
      }
    }
  }

  #[cold]
  #[inline(never)]
  fn check_wrong_losses(&mut self, eff_now: Time, ack: &AckFrame<'_>) {
    let keep = self.probe_timeout().saturating_mul(2);
    let named = self.undo.named(eff_now, keep, ack);
    if named.wrong > 0 {
      self.wrong_losses = self.wrong_losses.saturating_add(u64::from(named.wrong));
      if let Some(back) = named.back
        && back.window() > self.congestion.window()
      {
        self.congestion.take_back(&back);
      }
      let data_next = self.space(Space::Data).next;
      if self.k == 0 {
        self.k = 1;
        self.k_from = data_next;
        self.calm = CALM_CUTS;
      } else {
        self.calm = CALM_CUTS;
        if named.largest >= self.k_from {
          self.k = self.k.saturating_add(1);
          self.k_from = data_next;
        }
      }
    }
  }

  #[cold]
  #[inline(never)]
  fn mark_time_losses(
    sp: &mut InSpace<T, A>,
    end_idx: usize,
    eff_now: Time,
    loss_delay: Duration,
  ) -> bool {
    let path_from = sp.path_from;
    sp.loss_at = None;
    let mut lost = false;
    for idx in 0..end_idx {
      let Some(&pkt) = sp.packets.get(idx) else {
        break;
      };
      if pkt.has(FLAG_SETTLED) || pkt.has(FLAG_JUST_ACKED) {
        continue;
      }
      if is_late(pkt, path_from, eff_now, loss_delay) {
        if let Some(slot) = sp.packets.get_mut(idx) {
          slot.flags |= FLAG_JUST_LOST;
        }
        lost = true;
      } else {
        sp.loss_at = Some(pkt.at.saturating_add(loss_delay));
        break;
      }
    }
    lost
  }

  #[inline]
  fn loss_delay(&self) -> Duration {
    let base_ns = self.latest_rtt.max(self.smoothed_rtt).as_nanos();
    let std_ns = (base_ns.saturating_mul(9) >> 3).max(GRANULARITY.as_nanos());
    if self.k != 0 {
      return self.loss_delay_by_time(base_ns, std_ns);
    }
    duration_from_ns(std_ns)
  }

  #[cold]
  #[inline(never)]
  fn loss_delay_by_time(&self, base_ns: u128, std_ns: u128) -> Duration {
    let min_ns = if self.has_rtt_sample {
      self.min_rtt.as_nanos()
    } else {
      self.smoothed_rtt.as_nanos()
    };
    let extra_ns =
      (min_ns.saturating_mul(u128::from(self.k)) >> 2).min(self.smoothed_rtt.as_nanos());
    let time_ns = base_ns.saturating_add(extra_ns);
    duration_from_ns(std_ns.max(time_ns))
  }

  #[inline]
  fn base_pto(&self) -> Duration {
    self
      .smoothed_rtt
      .saturating_add(self.rtt_var.saturating_mul(4).max(GRANULARITY))
  }

  #[inline(never)]
  fn settle_lost(
    &mut self,
    now: Time,
    space: Space,
    end_idx: usize,
    persistent_ack: Option<(&AckFrame<'_>, Option<u64>)>,
    settle: &mut impl Settle<T>,
  ) {
    let path_from = self.space(space).path_from;
    let mut persistent = false;
    if let (Some((ack, prev_largest)), Some(first_sample)) = (persistent_ack, self.first_rtt_sample)
    {
      let pc_duration = self
        .base_pto()
        .saturating_add(self.peer_max_ack_delay)
        .saturating_mul(PERSISTENT_CONGESTION_THRESHOLD);
      // Every packet in `sp.packets` has `pkt.at <= now`, so two lost packets
      // sent strictly after `first_sample` cannot span more than `pc_duration`
      // unless `now.since(first_sample) > pc_duration`.
      if now.since(first_sample) > pc_duration {
        let sp = self.space(space);
        let mut run_last_at: Option<Time> = None;
        let mut run_prev_pn: Option<u64> = None;
        let mut ranges = ack.ranges();
        let mut cur_range = ranges.next();

        for idx in (0..end_idx).rev() {
          let Some(&pkt) = sp.packets.get(idx) else {
            break;
          };
          if let Some(hi_pn) = run_prev_pn {
            while cur_range.is_some_and(|r| r.smallest() >= hi_pn) {
              cur_range = ranges.next();
            }
            let acked_between = cur_range.is_some_and(|r| r.largest() > pkt.number)
              || prev_largest.is_some_and(|pl| pkt.number < pl && pl < hi_pn);
            if acked_between {
              run_last_at = None;
              run_prev_pn = None;
            }
          }
          if pkt.has(FLAG_JUST_LOST) {
            if pkt.has(FLAG_ELICITING)
              && pkt.number >= path_from
              && !pkt.has(FLAG_PATH_PROBE)
              && pkt.at > first_sample
            {
              match run_last_at {
                None => {
                  run_last_at = Some(pkt.at);
                  run_prev_pn = Some(pkt.number);
                }
                Some(last_at) => {
                  if last_at.since(pkt.at) > pc_duration {
                    persistent = true;
                    break;
                  }
                  run_prev_pn = Some(pkt.number);
                }
              }
            }
          } else if pkt.has(FLAG_SETTLED) || pkt.has(FLAG_JUST_ACKED) {
            run_last_at = None;
            run_prev_pn = None;
          }
        }
      }
    }

    let [init, hs, data] = &mut self.spaces;
    let sp = match space {
      Space::Initial => init,
      Space::Handshake => hs,
      Space::Data => data,
    };
    let in_flight = &mut self.in_flight;
    let undo = &mut self.undo;
    let track_undo = space == Space::Data;
    let mut newest_lost_for_cc: Option<Time> = None;
    let mut undo_word = u64::MAX;
    let mut undo_mask = 0u64;

    for idx in 0..end_idx {
      let Some(slot) = sp.packets.get_mut(idx) else {
        break;
      };
      if !slot.has(FLAG_JUST_LOST) {
        continue;
      }
      let pkt = *slot;
      slot.items = 0;
      slot.flags = (pkt.flags & !FLAG_JUST_LOST) | FLAG_SETTLED;
      if pkt.items > 0 {
        sp.settle_packet_items(pkt, Fate::Lost, settle);
      }
      settle.packet(Settled {
        space,
        number: pkt.number,
        at: pkt.at,
        size: pkt.size,
        path_probe: pkt.has(FLAG_PATH_PROBE),
        fate: Fate::Lost,
      });
      if pkt.has(FLAG_ELICITING) {
        sp.eliciting = sp.eliciting.saturating_sub(1);
      }
      if pkt.has(FLAG_IN_FLIGHT) && pkt.number >= path_from {
        *in_flight = in_flight.saturating_sub(u64::from(pkt.size));
        if !pkt.has(FLAG_PATH_PROBE) {
          if track_undo {
            let w = pkt.number >> 6;
            let b = 1u64.wrapping_shl((pkt.number & 63) as u32);
            if w == undo_word {
              undo_mask |= b;
            } else {
              if undo_mask != 0 {
                undo.lost_word(now, undo_word, undo_mask);
              }
              undo_word = w;
              undo_mask = b;
            }
          }
          newest_lost_for_cc = Some(newest_lost_for_cc.map_or(pkt.at, |prev| prev.max(pkt.at)));
        }
      }
    }
    if undo_mask != 0 {
      undo.lost_word(now, undo_word, undo_mask);
    }

    if let Some(sent_at) = newest_lost_for_cc {
      let before = (space == Space::Data && !self.undo.has_kept()).then_some(self.congestion);
      let before_w = self.congestion.window();
      self.congestion.on_congestion_event(sent_at, now);
      if self.congestion.window() < before_w {
        if let Some(kept) = before {
          self.undo.cut(kept);
        }
        if self.k != 0 {
          self.calm = self.calm.saturating_sub(1);
          if self.calm == 0 {
            self.k = 1;
          }
        }
      }
    }
    if persistent {
      #[cfg(feature = "simulation")]
      {
        self.marks |= MARK_RECOVERY_PERSISTENT_CONGESTION;
      }
      self.min_rtt = self.latest_rtt;
      self.congestion.on_persistent_congestion();
      self.undo.drop_kept();
    }
  }

  fn earliest_loss(&self) -> Option<(Time, Space)> {
    let mut best: Option<(Time, Space)> = None;
    for space in Space::ALL {
      if let Some(at) = self.space(space).loss_at
        && best.is_none_or(|(b, _)| at < b)
      {
        best = Some((at, space));
      }
    }
    best
  }

  fn pto_deadline(&self, view: &View) -> Option<Time> {
    if !view.may_send {
      return None;
    }
    let mult = 1u32 << u32::from(self.pto_count.min(MAX_PTO_BACKOFF));
    let base = self.base_pto().saturating_mul(mult);
    let [k_init, k_hs, _] = view.keys;
    let [w_init, w_hs] = view.waiting;

    if !view.confirmed {
      let mut best: Option<Time> = None;
      for (space, has_keys, waiting) in [
        (Space::Initial, k_init, w_init),
        (Space::Handshake, k_hs, w_hs),
      ] {
        if !has_keys {
          continue;
        }
        let sp = self.space(space);
        let anchor = if sp.eliciting > 0 {
          sp.last_eliciting
        } else {
          waiting.map(|w| sp.last_eliciting.map_or(w, |last| last.max(w)))
        };
        if let Some(a) = anchor {
          let due = a.saturating_add(base);
          if best.is_none_or(|b| due < b) {
            best = Some(due);
          }
        }
      }
      if best.is_some() {
        return best;
      }
      if view.client && !self.handshake_acked && (k_init || k_hs) {
        let mut anchor = view.heard;
        for space in Space::ALL {
          if let Some(last) = self.space(space).last_eliciting {
            anchor = anchor.max(last);
          }
        }
        return Some(anchor.saturating_add(base));
      }
      return None;
    }

    let data = self.space(Space::Data);
    if data.eliciting > 0
      && let Some(last) = data.last_eliciting
    {
      let delay = self.peer_max_ack_delay.saturating_mul(mult);
      return Some(last.saturating_add(base).saturating_add(delay));
    }
    None
  }

  /// Returns the next loss-detection or PTO timer deadline, if any.
  pub(crate) fn deadline(&self, view: &View) -> Option<Time> {
    self
      .earliest_loss()
      .map(|(at, _)| at)
      .or_else(|| self.pto_deadline(view))
  }

  /// Fires the loss-detection or PTO timer at `now`, returning any probes owed.
  pub(crate) fn handle_deadline(
    &mut self,
    now: Time,
    view: &View,
    mut settle: impl Settle<T>,
  ) -> Owed {
    self.record_now(now);
    if let Some((due, space)) = self.earliest_loss() {
      if now >= due {
        self.expire_loss_timer(now, space, &mut settle);
      }
      return Owed::NONE;
    }

    let Some(due) = self.pto_deadline(view) else {
      return Owed::NONE;
    };
    if now < due {
      return Owed::NONE;
    }

    self.pto_count = self.pto_count.saturating_add(1);
    #[cfg(feature = "simulation")]
    {
      self.marks |= MARK_RECOVERY_PTO_FIRED;
    }
    if self.ecn_capable && self.ecn_marked_on_path {
      self.ecn_pto_count = self.ecn_pto_count.saturating_add(1);
      if self.ecn_pto_count >= ECN_MAX_PTOS_WITHOUT_ACK {
        self.ecn_capable = false;
        #[cfg(feature = "simulation")]
        {
          self.marks |= MARK_RECOVERY_ECN_FAILED;
        }
      }
    }

    if view.confirmed {
      return Owed { counts: [0, 0, 2] };
    }
    let [k_init, k_hs, k_data] = view.keys;
    let [w_init, w_hs] = view.waiting;
    let has_init = k_init && (self.space(Space::Initial).eliciting > 0 || w_init.is_some());
    let has_hs = k_hs && (self.space(Space::Handshake).eliciting > 0 || w_hs.is_some());
    let has_data = view.client && k_data && self.space(Space::Data).eliciting > 0;
    match (has_init, has_hs) {
      (true, true) => Owed { counts: [1, 1, 0] },
      (true, false) if has_data => Owed { counts: [1, 0, 1] },
      (true, false) => Owed { counts: [2, 0, 0] },
      (false, true) if has_data => Owed { counts: [0, 1, 1] },
      (false, true) => Owed { counts: [0, 2, 0] },
      (false, false) if k_hs && has_data => Owed { counts: [0, 1, 1] },
      (false, false) if k_hs => Owed { counts: [0, 1, 0] },
      (false, false) if k_init && has_data => Owed { counts: [1, 0, 1] },
      (false, false) if k_init => Owed { counts: [1, 0, 0] },
      (false, false) => Owed::NONE,
    }
  }

  fn expire_loss_timer(&mut self, now: Time, space: Space, settle: &mut impl Settle<T>) {
    let Some(largest) = self.space(space).largest_acked else {
      self.space_mut(space).loss_at = None;
      return;
    };
    let loss_delay = self.loss_delay();
    let by_time = self.k != 0;
    let mut any_lost = false;
    let mut pkt_threshold_lost = false;
    let mut time_threshold_lost = false;
    let end_idx = {
      let sp = self.space_mut(space);
      let path_from = sp.path_from;
      sp.loss_at = None;
      let end = sp.upper_bound(largest);
      for idx in 0..end {
        let Some(&pkt) = sp.packets.get(idx) else {
          break;
        };
        if !pkt.has(FLAG_SETTLED) {
          let by_pkt = !by_time && largest >= pkt.number.saturating_add(PACKET_THRESHOLD);
          let by_t = is_late(pkt, path_from, now, loss_delay);
          if by_pkt || by_t {
            if let Some(slot) = sp.packets.get_mut(idx) {
              slot.flags |= FLAG_JUST_LOST;
            }
            any_lost = true;
            pkt_threshold_lost |= by_pkt;
            time_threshold_lost |= by_t;
          } else {
            let at = pkt.at.saturating_add(loss_delay);
            sp.loss_at = Some(sp.loss_at.map_or(at, |prev| prev.min(at)));
            if by_time {
              break;
            }
          }
        }
      }
      end
    };
    #[cfg(feature = "simulation")]
    {
      if pkt_threshold_lost {
        self.marks |= MARK_RECOVERY_PACKET_THRESHOLD_LOSS;
      }
      if time_threshold_lost {
        self.marks |= MARK_RECOVERY_TIME_THRESHOLD_LOSS;
      }
    }
    #[cfg(not(feature = "simulation"))]
    let _ = (pkt_threshold_lost, time_threshold_lost);
    if any_lost {
      self.settle_lost(now, space, end_idx, None, settle);
    }
    self.space_mut(space).drain_settled();
  }

  /// Discards all in-flight state in `space`, settling items as [`Fate::Acked`].
  pub(crate) fn discard(&mut self, space: Space, mut settle: impl Settle<T>) {
    let removed = self
      .space_mut(space)
      .clear_with_fate(Fate::Acked, &mut settle);
    self.in_flight = self.in_flight.saturating_sub(removed);
    if space != Space::Data {
      let sp = self.space_mut(space);
      let already_discarded = sp.discarded;
      sp.discarded = true;
      sp.largest_acked = None;
      sp.skipped = None;
      sp.packets.release();
      sp.items.release();
      if !already_discarded {
        self.pto_count = 0;
      }
    } else {
      let data_next = self.space(Space::Data).next;
      self.quiet_marks.clear_from(data_next);
      self.undo.clear();
    }
  }

  /// Resets recovery state upon receiving a `Retry` packet (RFC 9002 §6.3).
  pub(crate) fn retry(&mut self, mut settle: impl Settle<T>) {
    #[cfg(feature = "simulation")]
    {
      self.marks |= MARK_RECOVERY_RETRY_RESET;
    }
    for space in Space::ALL {
      let sp = self.space_mut(space);
      let _ = sp.clear_with_fate(Fate::Lost, &mut settle);
      sp.path_from = sp.next;
      sp.largest_acked = None;
      sp.discarded = false;
    }
    self.handshake_acked = false;
    self.old_path_until = None;
    self.reset_path_state();
  }

  fn retire_current_path(&mut self) {
    #[cfg(feature = "simulation")]
    {
      self.marks |= MARK_RECOVERY_NEW_PATH_RESET;
      self.marks |= self.congestion.take_marks();
    }
    let var4 = self
      .rtt_var
      .as_nanos()
      .saturating_mul(4)
      .max(GRANULARITY.as_nanos());
    let old_pto_ns = self
      .smoothed_rtt
      .as_nanos()
      .saturating_add(var4)
      .saturating_add(self.peer_max_ack_delay.as_nanos());
    let add_ns = u64::try_from(old_pto_ns.saturating_mul(3)).unwrap_or(u64::MAX);
    let until = Time::from_nanos(
      self
        .last_now
        .map_or(0, Time::as_nanos)
        .saturating_add(add_ns),
    );
    self.old_path_until = Some(self.old_path_until.map_or(until, |prev| prev.max(until)));
    for sp in &mut self.spaces {
      sp.path_from = sp.next;
      sp.quiet = None;
      if sp.loss_at.is_some() {
        sp.loss_at = self.last_now;
      }
    }
  }

  /// Starts a new network path while retaining older records for item
  /// settlement only, returning the saved [`PathState`] of the path being left.
  pub(crate) fn new_path(&mut self) -> PathState {
    #[cfg(feature = "simulation")]
    let mut saved_congestion = self.congestion;
    #[cfg(feature = "simulation")]
    let _ = saved_congestion.take_marks();
    #[cfg(not(feature = "simulation"))]
    let saved_congestion = self.congestion;

    let saved = PathState {
      has_rtt_sample: self.has_rtt_sample,
      first_rtt_sample: self.first_rtt_sample,
      latest_rtt: self.latest_rtt,
      min_rtt: self.min_rtt,
      smoothed_rtt: self.smoothed_rtt,
      rtt_var: self.rtt_var,
      peer_max_ack_delay: self.peer_max_ack_delay,
      ecn_capable: self.ecn_capable,
      ecn_validated: self.ecn_validated,
      k: self.k,
      k_from: self.k_from,
      calm: self.calm,
      congestion: saved_congestion,
      pace: self.pace,
    };
    self.retire_current_path();
    self.reset_path_state();
    saved
  }

  /// Switches back to a previously saved [`PathState`], retiring all in-flight
  /// records of the path being left and keeping the current datagram size until
  /// [`set_datagram`](Self::set_datagram) updates it.
  pub(crate) fn restore_path(&mut self, now: Time, state: PathState) {
    self.record_now(now);
    self.retire_current_path();
    self.in_flight = 0;
    self.round_start = None;
    self.most_in_flight = 0;
    self.prev_most_in_flight = 0;
    self.window_limited = false;
    self.prev_window_limited = false;
    self.paced = false;
    self.prev_paced = false;
    self.dry = false;
    self.prev_dry = false;
    self.has_sent = true;
    self.pto_count = 0;
    let data_next = self.space(Space::Data).next;
    self.quiet_marks.clear_from(data_next);

    self.has_rtt_sample = state.has_rtt_sample;
    self.first_rtt_sample = state.first_rtt_sample;
    self.latest_rtt = state.latest_rtt;
    self.min_rtt = state.min_rtt;
    self.smoothed_rtt = state.smoothed_rtt;
    self.rtt_var = state.rtt_var;
    self.ecn_capable = state.ecn_capable;
    self.ecn_validated = state.ecn_validated;
    self.ecn_marked_on_path = false;
    self.ecn_pto_count = 0;
    self.congestion = state.congestion;
    self.congestion.set_datagram(self.datagram, false);
    self.pace = state.pace;
    self.k = state.k;
    self.k_from = state.k_from;
    self.calm = state.calm;
    self.undo.clear();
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
      if sp.path_from > sp.next {
        return Err(Broken::new(
          "recovery: path_from exceeds next packet number",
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
          if pkt.has(FLAG_IN_FLIGHT) && pkt.number >= sp.path_from {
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
    h.write_bool(self.paced);
    h.write_bool(self.prev_paced);
    h.write_bool(self.dry);
    h.write_bool(self.prev_dry);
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
    self.undo.digest(&mut h);
    h.write_bool(self.k != 0);
    h.write_u16(self.k);
    h.write_u64(self.k_from);
    h.write_u8(self.calm);
    h.write_u64(self.wrong_losses);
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
      h.write_u64(sp.path_from);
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
      sp.path_from = 0;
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
    self.wrong_losses = 0;
    #[cfg(feature = "simulation")]
    {
      self.marks = 0;
      let _ = self.congestion.take_marks();
    }
    self.reset_path_state();
  }

  /// Advances `space`'s starting packet number (and optional `largest_acked`)
  /// on an idle tracker so benchmark loops never cross varint or packet-number
  /// width boundaries mid-run.
  #[cfg(feature = "__bench")]
  pub(crate) fn set_next_pn_for_bench(
    &mut self,
    space: Space,
    next: u64,
    largest_acked: Option<u64>,
  ) {
    let sp = self.space_mut(space);
    sp.next = next;
    sp.largest_acked = largest_acked.filter(|&la| la < next);
  }
}

/// A packet of a path that was left is not waited for: the round trip of this path says nothing
/// about it.
#[inline]
fn is_late(pkt: Packet, path_from: u64, now: Time, loss_delay: Duration) -> bool {
  pkt.number < path_from || now.since(pkt.at) >= loss_delay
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
