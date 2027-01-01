//! A deterministic, socket-free datagram network with a virtual clock.
//!
//! `line` models an unreliable IP/UDP path completely in memory: latency,
//! jitter, loss, duplication, single-bit corruption, ECN CE marking, MTU
//! enforcement, GSO segmentation, GRO coalescing, bounded in-flight queues,
//! deterministic reordering, and NAT address migration, all driven solely by
//! an explicit seed and a virtual [`Duration`] clock. Nothing asks the
//! operating system for wall-clock time or entropy.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod bad_lines;

pub use bad_lines::{BAD_LINES, BadLine, STD_BULK_BYTES, WIRE_BULK_BYTES, bad_line};

use std::{
  cmp::Reverse,
  collections::{BTreeMap, BTreeSet, BinaryHeap, VecDeque},
  net::{IpAddr, SocketAddr},
  ops::Range,
  time::Duration,
};

/// Default one-way propagation delay (10 ms).
pub const DEFAULT_DELAY: Duration = Duration::from_millis(10);

/// Default datagram MTU in octets (1,452 octets).
pub const DEFAULT_MTU: usize = 1_452;

/// Deterministic periodic reordering rule.
///
/// Every `every`-th delivered datagram on a direction is held back until
/// `later` subsequent datagrams on that direction have been scheduled (or until
/// a short fallback deadline expires when traffic stops), then released right
/// behind them.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Reorder {
  every: u64,
  later: usize,
}

impl Reorder {
  /// Creates a rule that delays every `every`-th datagram by `later` packets.
  ///
  /// Setting `every == 0` or `later == 0` disables reordering.
  #[inline]
  pub const fn new(every: u64, later: usize) -> Self {
    Self { every, later }
  }

  /// Period in packets between reordered datagrams.
  #[inline]
  pub const fn every(self) -> u64 {
    self.every
  }

  /// Number of subsequent packets to let pass before releasing the held packet.
  #[inline]
  pub const fn later(self) -> usize {
    self.later
  }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct LateBursts {
  length: u32,
  per_mille: u16,
  by: Duration,
}

/// Network impairment, queue-bound, and batching parameters.
///
/// Defaults: 10 ms one-way delay, in order, nothing lost, MTU of 1,452 octets,
/// unbounded queue, no rate limit, no burst loss, no late bursts, and each
/// datagram delivered individually.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
  delay: Range<Duration>,
  loss: u16,
  lost_rows_per_mille: u16,
  lost_rows_len: u8,
  copies: u16,
  flipped_bits: u16,
  ecn_marks: u16,
  mtu: usize,
  gro: usize,
  max_queue: Option<usize>,
  reorder: Option<Reorder>,
  rate: u64,
  rate_buffer: usize,
  late_bursts: Option<LateBursts>,
  down: bool,
}

impl Default for Plan {
  fn default() -> Self {
    Self::new()
  }
}

impl Plan {
  /// Default lossless 10 ms plan with an MTU of 1,452 octets and no GRO.
  pub const fn new() -> Self {
    Self {
      delay: DEFAULT_DELAY..DEFAULT_DELAY,
      loss: 0,
      lost_rows_per_mille: 0,
      lost_rows_len: 0,
      copies: 0,
      flipped_bits: 0,
      ecn_marks: 0,
      mtu: DEFAULT_MTU,
      gro: 1,
      max_queue: None,
      reorder: None,
      rate: 0,
      rate_buffer: 0,
      late_bursts: None,
      down: false,
    }
  }

  /// Sets the uniform one-way delay range.
  #[must_use]
  pub fn with_delay(mut self, delay: Range<Duration>) -> Self {
    self.delay = delay;
    self
  }

  /// Sets the drop probability in parts per thousand (`0..=1000`).
  #[must_use]
  pub const fn with_loss(mut self, per_mille: u16) -> Self {
    self.loss = per_mille;
    self
  }

  /// Sets the duplication probability in parts per thousand (`0..=1000`).
  #[must_use]
  pub const fn with_copies(mut self, per_mille: u16) -> Self {
    self.copies = per_mille;
    self
  }

  /// Sets the single-bit corruption probability in parts per thousand (`0..=1000`).
  #[must_use]
  pub const fn with_flipped_bits(mut self, per_mille: u16) -> Self {
    self.flipped_bits = per_mille;
    self
  }

  /// Sets the probability in parts per thousand (`0..=1000`) that an ECT
  /// codepoint is marked CE.
  #[must_use]
  pub const fn with_ecn_marks(mut self, per_mille: u16) -> Self {
    self.ecn_marks = per_mille;
    self
  }

  /// Sets the path MTU in octets. Datagrams strictly longer than `mtu` are lost.
  #[must_use]
  pub const fn with_mtu(mut self, mtu: usize) -> Self {
    self.mtu = mtu;
    self
  }

  /// Sets the maximum number of datagrams coalesced into one [`Arrival`].
  #[must_use]
  pub const fn with_gro(mut self, max_batch: usize) -> Self {
    self.gro = max_batch;
    self
  }

  /// Bounds the in-flight queue depth. Datagrams arriving while the queue is
  /// at capacity are dropped.
  #[must_use]
  pub const fn with_max_queue(mut self, max_queue: Option<usize>) -> Self {
    self.max_queue = max_queue;
    self
  }

  /// Sets a deterministic periodic reordering rule.
  #[must_use]
  pub const fn with_reorder(mut self, reorder: Option<Reorder>) -> Self {
    self.reorder = reorder;
    self
  }

  /// Limits each direction to `octets_per_second` with a byte-counted waiting
  /// queue of `buffer` octets.
  ///
  /// Each accepted datagram is serialized one behind the other for
  /// `(data.len() + 28) / octets_per_second` before propagation delay is added.
  /// Datagrams that would exceed `buffer` waiting octets are tail-dropped and
  /// counted in [`Report::queue_dropped`]. Setting `octets_per_second` to `0`
  /// disables rate limiting and the rate buffer.
  #[must_use]
  pub const fn with_rate(mut self, octets_per_second: u64, buffer: usize) -> Self {
    self.rate = octets_per_second;
    self.rate_buffer = buffer;
    self
  }

  /// Drops bursts of `length` consecutive datagrams on a direction, starting
  /// with probability `per_mille` parts per thousand (`0..=1000`).
  ///
  /// Setting `per_mille` or `length` to `0` disables burst loss.
  #[must_use]
  pub const fn with_lost_rows(mut self, per_mille: u16, length: u8) -> Self {
    self.lost_rows_per_mille = per_mille;
    self.lost_rows_len = length;
    self
  }

  /// Delays whole bursts of `length` consecutive datagrams by `by` with
  /// probability `per_mille` parts per thousand (`0..=1000`).
  ///
  /// Setting `length == 0`, `per_mille == 0`, or `by.is_zero()` disables burst
  /// delays.
  #[must_use]
  pub const fn with_late_bursts(mut self, length: u32, per_mille: u16, by: Duration) -> Self {
    self.late_bursts = if length == 0 || per_mille == 0 || by.is_zero() {
      None
    } else {
      Some(LateBursts {
        length,
        per_mille,
        by,
      })
    };
    self
  }

  /// Drops every datagram when `down` is `true`.
  #[must_use]
  pub const fn with_down(mut self, down: bool) -> Self {
    self.down = down;
    self
  }
}

/// One received datagram, or a GRO batch of datagrams of equal length (with an
/// optional shorter trailing datagram).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arrival {
  to: SocketAddr,
  from: SocketAddr,
  ecn: u8,
  stride: Option<usize>,
  data: Vec<u8>,
}

impl Arrival {
  /// Destination socket address.
  #[inline]
  pub const fn to(&self) -> SocketAddr {
    self.to
  }

  /// Source socket address as seen by the recipient.
  #[inline]
  pub const fn from(&self) -> SocketAddr {
    self.from
  }

  /// Two-bit ECN codepoint.
  #[inline]
  pub const fn ecn(&self) -> u8 {
    self.ecn
  }

  /// Segment length when multiple datagrams were coalesced via GRO.
  #[inline]
  pub const fn stride(&self) -> Option<usize> {
    self.stride
  }

  /// Datagram payload bytes.
  #[inline]
  pub fn data(&self) -> &[u8] {
    &self.data
  }

  /// Consumes the arrival and returns its owned payload buffer.
  #[inline]
  pub fn into_data(self) -> Vec<u8> {
    self.data
  }
}

/// Summary statistics and deterministic fingerprint from [`Line::report`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
  sent: u64,
  lost: u64,
  queue_dropped: u64,
  delivered: u64,
  fingerprint: u64,
}

impl Report {
  /// Number of individual datagrams passed to [`Line::send`].
  #[inline]
  pub const fn sent(&self) -> u64 {
    self.sent
  }

  /// Number of datagrams dropped due to loss, MTU, queue bound, forgotten
  /// address, or link down.
  #[inline]
  pub const fn lost(&self) -> u64 {
    self.lost
  }

  /// Subset of [`Report::lost`] dropped because the in-flight queue was full.
  #[inline]
  pub const fn queue_dropped(&self) -> u64 {
    self.queue_dropped
  }

  /// Number of datagrams delivered by [`Line::advance`] (including duplicates).
  #[inline]
  pub const fn delivered(&self) -> u64 {
    self.delivered
  }

  /// Hash over every delivered datagram's bytes, endpoints, ECN bits, and
  /// virtual arrival timestamp.
  #[inline]
  pub const fn fingerprint(&self) -> u64 {
    self.fingerprint
  }
}

/// A deterministic in-memory datagram line with a virtual clock.
///
/// The same seed and the same sequence of calls always produce the exact same
/// deliveries, timestamps, and [`Report::fingerprint`].
pub struct Line {
  rng: SplitMix64,
  now: Duration,
  plan: Plan,
  plans: BTreeMap<(SocketAddr, SocketAddr), Plan>,
  internal_to_external: BTreeMap<SocketAddr, SocketAddr>,
  external_to_internal: BTreeMap<SocketAddr, SocketAddr>,
  forgotten: BTreeSet<SocketAddr>,
  queue: BinaryHeap<Reverse<Packet>>,
  reorder_state: BTreeMap<(SocketAddr, SocketAddr), ReorderDir>,
  rate_state: BTreeMap<(SocketAddr, SocketAddr), RateDir>,
  burst_loss: BTreeMap<(SocketAddr, SocketAddr), u8>,
  burst_state: BTreeMap<(SocketAddr, SocketAddr), BurstDir>,
  seq: u64,
  sent: u64,
  lost: u64,
  queue_dropped: u64,
  delivered: u64,
  fingerprint: u64,
}

#[derive(Default)]
struct RateDir {
  busy_until: Duration,
  waiting: VecDeque<(Duration, usize)>,
  waiting_bytes: usize,
}

#[derive(Default)]
struct BurstDir {
  pos: u32,
  late: bool,
}

#[derive(Default)]
struct ReorderDir {
  count: u64,
  held: VecDeque<HeldPacket>,
}

struct HeldPacket {
  remaining: usize,
  fallback_at: Duration,
  packet: Packet,
}

impl Line {
  /// Creates a new line seeded with `seed` and virtual clock at `Duration::ZERO`.
  pub fn new(seed: u64) -> Self {
    Self {
      rng: SplitMix64(seed),
      now: Duration::ZERO,
      plan: Plan::new(),
      plans: BTreeMap::new(),
      internal_to_external: BTreeMap::new(),
      external_to_internal: BTreeMap::new(),
      forgotten: BTreeSet::new(),
      queue: BinaryHeap::new(),
      reorder_state: BTreeMap::new(),
      rate_state: BTreeMap::new(),
      burst_loss: BTreeMap::new(),
      burst_state: BTreeMap::new(),
      seq: 0,
      sent: 0,
      lost: 0,
      queue_dropped: 0,
      delivered: 0,
      fingerprint: 0xcbf2_9ce4_8422_2325,
    }
  }

  /// Current virtual clock time since start.
  #[inline]
  pub const fn now(&self) -> Duration {
    self.now
  }

  /// Number of datagrams currently buffered in flight (including held packets).
  pub fn in_flight(&self) -> usize {
    let held: usize = self.reorder_state.values().map(|s| s.held.len()).sum();
    self.queue.len().saturating_add(held)
  }

  /// Sets the default impairment plan for all directions.
  pub fn set_plan(&mut self, plan: Plan) {
    self.plan = plan;
  }

  /// Sets an impairment plan for datagrams travelling from `from` to `to`.
  pub fn set_plan_between(&mut self, from: SocketAddr, to: SocketAddr, plan: Plan) {
    self.plans.insert((from, to), plan);
  }

  /// Sends one datagram, or several of `segment` octets with a potentially
  /// shorter tail, modelling UDP GSO.
  pub fn send(
    &mut self,
    from: SocketAddr,
    to: SocketAddr,
    ecn: u8,
    segment: Option<usize>,
    data: &[u8],
  ) {
    if data.is_empty() {
      return;
    }
    let stride = match segment {
      Some(s) if s > 0 && s < data.len() => s,
      _ => data.len(),
    };
    for chunk in data.chunks(stride) {
      self.send_one(from, to, ecn, chunk);
    }
  }

  /// Rebinds `old` to appear externally as `new`, modelling a NAT rebind.
  ///
  /// Inbound datagrams sent to `old` are dropped; inbound datagrams sent to
  /// `new` reach `old`.
  pub fn move_address(&mut self, old: SocketAddr, new: SocketAddr) {
    let internal = self.external_to_internal.remove(&old).unwrap_or(old);
    if let Some(prev_ext) = self.internal_to_external.insert(internal, new) {
      self.external_to_internal.remove(&prev_ext);
      self.forgotten.insert(prev_ext);
    }
    self.forgotten.insert(old);
    self.forgotten.remove(&new);
    self.external_to_internal.insert(new, internal);
  }

  /// Earliest virtual time at which a datagram will arrive, or `None` if idle.
  pub fn next(&self) -> Option<Duration> {
    let mut best = self.queue.peek().map(|Reverse(p)| p.arrive_at);
    for dir in self.reorder_state.values() {
      for held in &dir.held {
        best = Some(match best {
          Some(cur) => cur.min(held.fallback_at),
          None => held.fallback_at,
        });
      }
    }
    best
  }

  /// Advances the virtual clock to `at` (never backwards) and returns every
  /// datagram arriving at or before `at`, in arrival order.
  pub fn advance(&mut self, at: Duration) -> Vec<Arrival> {
    if at > self.now {
      self.now = at;
    }

    // Release any held-for-reorder packets whose fallback deadline expired
    // because traffic stopped before `later` more packets were sent.
    let mut expired = Vec::new();
    for dir in self.reorder_state.values_mut() {
      while let Some(front) = dir.held.front() {
        if front.fallback_at <= self.now {
          if let Some(mut item) = dir.held.pop_front() {
            item.packet.arrive_at = item.packet.arrive_at.max(item.fallback_at);
            expired.push(item.packet);
          }
        } else {
          break;
        }
      }
    }
    for mut pkt in expired {
      pkt.seq = self.next_seq();
      self.queue.push(Reverse(pkt));
    }

    let mut ready = Vec::new();
    while let Some(Reverse(top)) = self.queue.peek() {
      if top.arrive_at > self.now {
        break;
      }
      if let Some(Reverse(pkt)) = self.queue.pop() {
        self.delivered = self.delivered.saturating_add(1);
        self.mix_packet(&pkt);
        ready.push(pkt);
      }
    }

    let mut out = Vec::with_capacity(ready.len());
    let mut i = 0;
    while i < ready.len() {
      let first = &ready[i];
      let gro = first.gro.max(1);
      if gro <= 1 {
        out.push(Arrival {
          to: first.to,
          from: first.from,
          ecn: first.ecn,
          stride: None,
          data: first.data.clone(),
        });
        i += 1;
        continue;
      }

      let seg_len = first.data.len();
      let mut joined = first.data.clone();
      let mut count = 1usize;
      while count < gro && i + count < ready.len() {
        let next = &ready[i + count];
        if next.arrive_at != first.arrive_at
          || next.from != first.from
          || next.to != first.to
          || next.ecn != first.ecn
          || next.gro != first.gro
        {
          break;
        }
        if next.data.len() == seg_len {
          joined.extend_from_slice(&next.data);
          count += 1;
        } else if next.data.len() < seg_len && !next.data.is_empty() {
          joined.extend_from_slice(&next.data);
          count += 1;
          break;
        } else {
          break;
        }
      }

      let stride = if count > 1 { Some(seg_len) } else { None };
      out.push(Arrival {
        to: first.to,
        from: first.from,
        ecn: first.ecn,
        stride,
        data: joined,
      });
      i += count;
    }

    out
  }

  /// Summary counts and deterministic fingerprint over everything delivered.
  #[inline]
  pub const fn report(&self) -> Report {
    Report {
      sent: self.sent,
      lost: self.lost,
      queue_dropped: self.queue_dropped,
      delivered: self.delivered,
      fingerprint: self.fingerprint,
    }
  }

  fn send_one(&mut self, from: SocketAddr, to: SocketAddr, ecn: u8, data: &[u8]) {
    self.sent = self.sent.saturating_add(1);

    let seen_from = self
      .internal_to_external
      .get(&from)
      .copied()
      .unwrap_or(from);

    if self.forgotten.contains(&to) {
      self.lost = self.lost.saturating_add(1);
      return;
    }
    let delivered_to = self.external_to_internal.get(&to).copied().unwrap_or(to);

    let plan = self
      .plans
      .get(&(seen_from, to))
      .or_else(|| self.plans.get(&(from, to)))
      .or_else(|| self.plans.get(&(from, delivered_to)))
      .unwrap_or(&self.plan)
      .clone();

    if plan.down || data.len() > plan.mtu {
      self.lost = self.lost.saturating_add(1);
      return;
    }

    let dir_key = (seen_from, delivered_to);

    let depart_at = if plan.rate > 0 {
      let wire_len = data.len().saturating_add(28);
      let dir = self.rate_state.entry(dir_key).or_default();
      while dir
        .waiting
        .front()
        .is_some_and(|&(start_at, _)| start_at <= self.now)
      {
        if let Some((_, bytes)) = dir.waiting.pop_front() {
          dir.waiting_bytes = dir.waiting_bytes.saturating_sub(bytes);
        }
      }
      if self.now < dir.busy_until && dir.waiting_bytes.saturating_add(wire_len) > plan.rate_buffer
      {
        self.lost = self.lost.saturating_add(1);
        self.queue_dropped = self.queue_dropped.saturating_add(1);
        return;
      }
      let start_at = self.now.max(dir.busy_until);
      let ser_ns = (wire_len as u128)
        .saturating_mul(1_000_000_000u128)
        .div_ceil(u128::from(plan.rate));
      let ser_dur = Duration::from_nanos(ser_ns.min(u128::from(u64::MAX)) as u64);
      let finish_at = start_at.saturating_add(ser_dur);
      if start_at > self.now {
        dir.waiting.push_back((start_at, wire_len));
        dir.waiting_bytes = dir.waiting_bytes.saturating_add(wire_len);
      }
      dir.busy_until = finish_at;
      finish_at
    } else {
      self.now
    };

    if self.rng.chance(plan.loss) {
      self.lost = self.lost.saturating_add(1);
      return;
    }

    if plan.lost_rows_per_mille > 0 && plan.lost_rows_len > 0 {
      let rem = self.burst_loss.entry(dir_key).or_insert(0);
      if *rem > 0 {
        *rem -= 1;
        self.lost = self.lost.saturating_add(1);
        return;
      }
      if self.rng.chance(plan.lost_rows_per_mille) {
        *rem = plan.lost_rows_len - 1;
        self.lost = self.lost.saturating_add(1);
        return;
      }
    }

    if let Some(cap) = plan.max_queue
      && self.in_flight() >= cap
    {
      self.lost = self.lost.saturating_add(1);
      self.queue_dropped = self.queue_dropped.saturating_add(1);
      return;
    }

    let mut pkt_ecn = ecn & 0b11;
    if (pkt_ecn == 0b01 || pkt_ecn == 0b10) && self.rng.chance(plan.ecn_marks) {
      pkt_ecn = 0b11;
    }

    let mut payload = data.to_vec();
    if !payload.is_empty() && self.rng.chance(plan.flipped_bits) {
      let byte_idx = (self.rng.next_u64() as usize) % payload.len();
      let bit_idx = (self.rng.next_u64() & 7) as u8;
      payload[byte_idx] ^= 1u8 << bit_idx;
    }

    let mut delay = self.sample_delay(&plan.delay);
    if let Some(burst) = plan.late_bursts {
      let st = self.burst_state.entry(dir_key).or_default();
      if st.pos == 0 {
        st.late = self.rng.chance(burst.per_mille);
      }
      if st.late {
        delay = delay.saturating_add(burst.by);
      }
      st.pos = st.pos.saturating_add(1);
      if st.pos >= burst.length {
        st.pos = 0;
      }
    }
    let arrive_at = depart_at.saturating_add(delay);

    let pkt = Packet {
      arrive_at,
      seq: 0,
      from: seen_from,
      to: delivered_to,
      ecn: pkt_ecn,
      gro: plan.gro,
      data: payload.clone(),
    };

    if let Some(rule) = plan.reorder
      && rule.every > 0
      && rule.later > 0
    {
      let fallback = arrive_at.saturating_add(plan.delay.end.max(Duration::from_millis(1)));
      let dir = self.reorder_state.entry(dir_key).or_default();
      dir.count = dir.count.saturating_add(1);
      if dir.count.is_multiple_of(rule.every) {
        dir.held.push_back(HeldPacket {
          remaining: rule.later,
          fallback_at: fallback,
          packet: pkt,
        });
      } else {
        let mut to_release = Vec::new();
        for item in &mut dir.held {
          item.remaining = item.remaining.saturating_sub(1);
        }
        while dir.held.front().is_some_and(|item| item.remaining == 0) {
          if let Some(item) = dir.held.pop_front() {
            to_release.push(item.packet);
          }
        }
        let mut scheduled = pkt;
        scheduled.seq = self.next_seq();
        self.queue.push(Reverse(scheduled));
        for mut released in to_release {
          released.arrive_at = released.arrive_at.max(arrive_at);
          released.seq = self.next_seq();
          self.queue.push(Reverse(released));
        }
      }
    } else {
      let mut scheduled = pkt;
      scheduled.seq = self.next_seq();
      self.queue.push(Reverse(scheduled));
    }

    if self.rng.chance(plan.copies) {
      if plan.max_queue.is_none_or(|cap| self.in_flight() < cap) {
        let dup_delay = self.sample_delay(&plan.delay);
        let dup_seq = self.next_seq();
        self.queue.push(Reverse(Packet {
          arrive_at: depart_at.saturating_add(dup_delay),
          seq: dup_seq,
          from: seen_from,
          to: delivered_to,
          ecn: pkt_ecn,
          gro: plan.gro,
          data: payload,
        }));
      } else {
        self.lost = self.lost.saturating_add(1);
        self.queue_dropped = self.queue_dropped.saturating_add(1);
      }
    }
  }

  fn sample_delay(&mut self, range: &Range<Duration>) -> Duration {
    if range.start >= range.end {
      return range.start;
    }
    let span = range.end.saturating_sub(range.start);
    let nanos = span.as_nanos();
    if nanos == 0 {
      return range.start;
    }
    let offset = (u128::from(self.rng.next_u64()) % nanos) as u64;
    range.start.saturating_add(Duration::from_nanos(offset))
  }

  fn next_seq(&mut self) -> u64 {
    let seq = self.seq;
    self.seq = self.seq.wrapping_add(1);
    seq
  }

  fn mix_packet(&mut self, pkt: &Packet) {
    let elapsed = pkt.arrive_at.as_nanos();
    self.mix_bytes(&elapsed.to_le_bytes());
    self.mix_addr(pkt.from);
    self.mix_addr(pkt.to);
    self.mix_bytes(&[pkt.ecn]);
    self.mix_bytes(&(pkt.data.len() as u64).to_le_bytes());
    self.mix_bytes(&pkt.data);
  }

  fn mix_addr(&mut self, addr: SocketAddr) {
    match addr.ip() {
      IpAddr::V4(v4) => {
        self.mix_bytes(&[4]);
        self.mix_bytes(&v4.octets());
      }
      IpAddr::V6(v6) => {
        self.mix_bytes(&[6]);
        self.mix_bytes(&v6.octets());
      }
    }
    self.mix_bytes(&addr.port().to_le_bytes());
  }

  fn mix_bytes(&mut self, bytes: &[u8]) {
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    for &b in bytes {
      self.fingerprint ^= u64::from(b);
      self.fingerprint = self.fingerprint.wrapping_mul(PRIME);
    }
  }
}

#[derive(Eq, PartialEq)]
struct Packet {
  arrive_at: Duration,
  seq: u64,
  from: SocketAddr,
  to: SocketAddr,
  ecn: u8,
  gro: usize,
  data: Vec<u8>,
}

impl Ord for Packet {
  fn cmp(&self, other: &Self) -> std::cmp::Ordering {
    (self.arrive_at, self.seq).cmp(&(other.arrive_at, other.seq))
  }
}

impl PartialOrd for Packet {
  fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
    Some(self.cmp(other))
  }
}

struct SplitMix64(u64);

impl SplitMix64 {
  fn next_u64(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
  }

  fn chance(&mut self, per_mille: u16) -> bool {
    per_mille > 0 && (self.next_u64() % 1_000) < u64::from(per_mille)
  }
}

#[cfg(test)]
mod tests;
