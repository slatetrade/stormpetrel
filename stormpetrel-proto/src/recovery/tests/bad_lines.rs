//! `Recovery<u32>` (CUBIC + pacer + UNDO) measured over the ten named bad
//! lines (`line::BAD_LINES`) on the `down` transfer workload.

use core::time::Duration;
use std::{
  collections::VecDeque,
  net::{IpAddr, Ipv4Addr, SocketAddr},
  time::Instant,
  vec,
  vec::Vec,
};

use line::{BAD_LINES, BadLine, DEFAULT_MTU, Line, bad_line};

use crate::{
  frame::{AckFrame, AckRange, Frame, decode_frame, encode_ack},
  limits::{CongestionAlgorithm, Limits},
  received::Space,
  time::Time,
};

use super::{
  super::{Fate, Recovery, Room, Settle, Settled, View},
  decode_ack_buf, encode_ack_buf, pkt,
};

const CLIENT_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 10_000);
const SERVER_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 443);

const DATAGRAM_LEN: usize = DEFAULT_MTU;
const PAYLOAD_PER_PACKET: usize = 1_419;
const DATA_OVERHEAD: usize = DATAGRAM_LEN - PAYLOAD_PER_PACKET;
/// 1-RTT packet framing overhead for an ACK-only packet: 1-octet short header,
/// 8-octet DCID, 2-octet packet number, and 16-octet AEAD authentication tag.
const ACK_PACKET_OVERHEAD: usize = 27;
const MAX_ACK_FRAME_LEN: usize = DATAGRAM_LEN - ACK_PACKET_OVERHEAD;

const ACK_EVERY: u32 = 2;
const MAX_ACK_DELAY: Duration = Duration::from_millis(25);
const ACK_DELAY_EXPONENT: u32 = 3;

const MAX_PACKETS_IN_FLIGHT: usize = 8_192;
const MAX_ITEMS: usize = 16_384;

const DOWN_SEED_BASE: u64 = 0xba00_0000;
const MAX_SIM_TIME: Duration = Duration::from_secs(300);

/// Hand-reckoned `down` elapsed times for the two lossless baseline lines.
const HAND_WIRE_US: u64 = 267_060;
const HAND_HOME_US: u64 = 373_130;

/// Own-median regression guard (`<= 1.05x` each line's observed median).
const BASELINE_MEDIAN_US: &[(&str, u64)] = &[
  ("wire", 266_797),
  ("home", 369_635),
  ("shallow", 569_786),
  ("deep", 1_477_306),
  ("mobile", 4_520_988),
  ("far", 2_869_113),
  ("lossy", 12_764_590),
  ("rows", 1_676_202),
  ("mixed", 679_420),
  ("space", 25_586_760),
];

#[inline]
const fn down_seed(line_idx: usize, seed_idx: usize) -> u64 {
  DOWN_SEED_BASE + ((line_idx as u64) << 8) + (seed_idx as u64)
}

#[inline]
const fn request_arrival_time(spec: &BadLine) -> Duration {
  let rtt_ns = spec.rtt().as_nanos();
  let half_ns = rtt_ns / 2;
  Duration::from_nanos((rtt_ns + half_ns) as u64)
}

#[inline]
const fn decode_ack_delay(ack: &AckFrame<'_>) -> Duration {
  Duration::from_micros(ack.ack_delay().saturating_mul(1u64 << ACK_DELAY_EXPONENT))
}

#[inline]
fn pick_send_item(
  retransmit: &mut VecDeque<u32>,
  queued_retx: &mut [bool],
  next_item: &mut u32,
  total_packets: u32,
) -> Option<u32> {
  if let Some(item) = retransmit.pop_front() {
    queued_retx[item as usize] = false;
    return Some(item);
  }
  if *next_item < total_packets {
    let id = *next_item;
    *next_item += 1;
    return Some(id);
  }
  None
}

/// Uncapped receiver keeping every received packet number and scheduling ACKs
/// per RFC 9000 §13.2: after every second packet, immediately on a missing
/// packet number or out-of-order arrival, otherwise after `25 ms`, reporting
/// the true elapsed delay since the largest acknowledged packet arrived.
struct AckReceiver {
  ranges: Vec<(u64, u64)>,
  largest_seen: Option<u64>,
  largest_at: Duration,
  eliciting_since_ack: u32,
  ack_due: Option<Duration>,
  acks_sent: u64,
  ack_bytes_sent: u64,
}

impl AckReceiver {
  fn new() -> Self {
    Self {
      ranges: Vec::with_capacity(64),
      largest_seen: None,
      largest_at: Duration::ZERO,
      eliciting_since_ack: 0,
      ack_due: None,
      acks_sent: 0,
      ack_bytes_sent: 0,
    }
  }

  fn insert_range(&mut self, pn: u64) -> bool {
    if let Some(first) = self.ranges.first_mut() {
      if first.1.checked_add(1) == Some(pn) {
        first.1 = pn;
        return true;
      }
      if pn >= first.0 && pn <= first.1 {
        return false;
      }
    }
    let mut i = 0;
    while i < self.ranges.len() {
      let (lo, hi) = self.ranges[i];
      if hi < pn {
        if i > 0 && pn >= self.ranges[i - 1].0 {
          return false;
        }
        let merge_left = i > 0 && pn.checked_add(1) == Some(self.ranges[i - 1].0);
        let merge_right = hi.checked_add(1) == Some(pn);
        match (merge_left, merge_right) {
          (true, true) => {
            self.ranges[i - 1].0 = lo;
            self.ranges.remove(i);
          }
          (true, false) => self.ranges[i - 1].0 = pn,
          (false, true) => self.ranges[i].1 = pn,
          (false, false) => self.ranges.insert(i, (pn, pn)),
        }
        return true;
      }
      if pn >= lo {
        return false;
      }
      i += 1;
    }
    if let Some(last) = self.ranges.last_mut()
      && pn.checked_add(1) == Some(last.0)
    {
      last.0 = pn;
      return true;
    }
    self.ranges.push((pn, pn));
    true
  }

  fn on_packet(&mut self, now: Duration, pn: u64) -> bool {
    if !self.insert_range(pn) {
      return false;
    }
    let out_of_order = self.largest_seen.is_some_and(|prev| pn < prev);
    let new_gap = self
      .largest_seen
      .map_or(pn > 0, |prev| pn > prev.saturating_add(1));

    if self.largest_seen.is_none_or(|prev| pn > prev) {
      self.largest_seen = Some(pn);
      self.largest_at = now;
    }

    self.eliciting_since_ack = self.eliciting_since_ack.saturating_add(1);
    if out_of_order || new_gap || self.eliciting_since_ack >= ACK_EVERY {
      self.ack_due = Some(now);
    } else if self.ack_due.is_none() {
      self.ack_due = Some(now.saturating_add(MAX_ACK_DELAY));
    }
    true
  }

  #[inline]
  const fn due(&self) -> Option<Duration> {
    self.ack_due
  }

  fn take_ack_datagram(
    &mut self,
    now: Duration,
    ranges_scratch: &mut Vec<AckRange>,
    out: &mut Vec<u8>,
  ) -> bool {
    if !self.ack_due.is_some_and(|due| due <= now) || self.ranges.is_empty() {
      return false;
    }
    let delay_us = now.saturating_sub(self.largest_at).as_micros() as u64;
    let delay_ticks = delay_us >> ACK_DELAY_EXPONENT;

    ranges_scratch.clear();
    for &(lo, hi) in &self.ranges {
      ranges_scratch.push(AckRange::new(lo, hi).expect("valid ack range"));
    }

    out.resize(DATAGRAM_LEN, 0);
    let mut keep = ranges_scratch.len();
    let frame_len = loop {
      match encode_ack(
        delay_ticks,
        &ranges_scratch[..keep],
        None,
        &mut out[ACK_PACKET_OVERHEAD..ACK_PACKET_OVERHEAD + MAX_ACK_FRAME_LEN],
      ) {
        Ok(len) => break len,
        Err(_) if keep > 1 => keep /= 2,
        Err(err) => panic!("encode_ack failed with 1 range: {err:?}"),
      }
    };
    out.truncate(ACK_PACKET_OVERHEAD + frame_len);

    self.ack_due = None;
    self.eliciting_since_ack = 0;
    self.acks_sent += 1;
    self.ack_bytes_sent += out.len() as u64;
    true
  }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockReason {
  Idle,
  Window,
  Pace,
  Full,
}

struct TransferSettle<'a> {
  acked_items: &'a mut [bool],
  queued_retx: &'a mut [bool],
  retransmit: &'a mut VecDeque<u32>,
  packets_lost: &'a mut u64,
}

impl Settle<u32> for TransferSettle<'_> {
  fn item(&mut self, item: u32, fate: Fate) {
    let idx = item as usize;
    match fate {
      Fate::Acked => {
        self.acked_items[idx] = true;
      }
      Fate::Lost => {
        if !self.acked_items[idx] && !self.queued_retx[idx] {
          self.queued_retx[idx] = true;
          self.retransmit.push_back(item);
        }
      }
    }
  }

  fn packet(&mut self, packet: Settled) {
    if packet.fate == Fate::Lost {
      *self.packets_lost += 1;
    }
  }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DownRun {
  elapsed: Duration,
  active: Duration,
  cwnd_cuts: u64,
  cwnd_undos: u64,
  persistent_congestions: u64,
  packets_lost: u64,
  wrong_losses: u64,
  line_lost: u64,
  line_queue_dropped: u64,
  room_full_hits: u64,
  window_blocked: Duration,
  pace_blocked: Duration,
  data_sent_packets: u64,
  data_sent_bytes: u64,
  ack_packets_sent: u64,
  ack_bytes_sent: u64,
  pto_probes_sent: u64,
  first_data_sent_at: Duration,
  first_cut_at: Option<Duration>,
  min_cwnd: u64,
  max_cwnd: u64,
  final_cwnd: u64,
  final_srtt: Duration,
  min_rtt: Duration,
  final_k: u16,
  fingerprint: u64,
}

#[derive(Default)]
struct WindowStats {
  cwnd_cuts: u64,
  cwnd_undos: u64,
  persistent_congestions: u64,
  first_cut_at: Option<Duration>,
  min_cwnd: u64,
  max_cwnd: u64,
}

impl WindowStats {
  fn new(initial_cwnd: u64) -> Self {
    Self {
      cwnd_cuts: 0,
      cwnd_undos: 0,
      persistent_congestions: 0,
      first_cut_at: None,
      min_cwnd: initial_cwnd,
      max_cwnd: initial_cwnd,
    }
  }

  fn note(
    &mut self,
    rec: &Recovery<u32>,
    cur: Time,
    cur_dur: Duration,
    before: (u64, Option<Time>, u64),
  ) {
    let (w_before, rec_start_before, wrong_before) = before;
    let w_after = rec.window();
    let rec_start_after = rec.recovery_start();
    let wrong_after = rec.wrong_losses();

    if wrong_after > wrong_before && w_after > w_before {
      self.cwnd_undos += 1;
    }
    let persistent = rec_start_after.is_none()
      && w_after < w_before
      && wrong_after == wrong_before
      && w_after == 2 * (DATAGRAM_LEN as u64);
    let cut = (rec_start_after == Some(cur) && rec_start_before != Some(cur)) || persistent;
    if persistent {
      self.persistent_congestions += 1;
    }
    if cut {
      self.cwnd_cuts += 1;
      if self.first_cut_at.is_none() {
        self.first_cut_at = Some(cur_dur);
      }
    }
    self.min_cwnd = self.min_cwnd.min(w_after);
    self.max_cwnd = self.max_cwnd.max(w_after);
  }
}

fn run_down_transfer(spec: &BadLine, seed: u64) -> DownRun {
  let total_bytes = spec.bulk_bytes();
  let full_packets = (total_bytes / PAYLOAD_PER_PACKET) as u32;
  let tail_payload = total_bytes % PAYLOAD_PER_PACKET;
  let total_packets = full_packets + u32::from(tail_payload > 0);

  let packet_udp_len = |item: u32| -> u16 {
    if item < full_packets {
      DATAGRAM_LEN as u16
    } else {
      (tail_payload + DATA_OVERHEAD) as u16
    }
  };
  let item_payload_len = |item: u32| -> usize {
    if item < full_packets {
      PAYLOAD_PER_PACKET
    } else {
      tail_payload
    }
  };

  let mut net = Line::new(seed);
  net.set_plan(spec.plan());

  let limits = Limits::new()
    .with_congestion(CongestionAlgorithm::Cubic)
    .with_max_packets_in_flight(MAX_PACKETS_IN_FLIGHT)
    .with_max_items(MAX_ITEMS);
  let mut rec = Recovery::<u32>::new(false, limits);
  rec.set_datagram(DATAGRAM_LEN as u64);

  // Handshake gives the first RTT sample equal to the line RTT, and the
  // client's request arrives at the server at 1.5 RTT.
  let rtt = spec.rtt();
  let req_at = request_arrival_time(spec);
  let hs_sent_at = req_at.saturating_sub(rtt);
  let req_time = Time::from_nanos(req_at.as_nanos() as u64);
  if rtt > Duration::ZERO {
    let hs_time = Time::from_nanos(hs_sent_at.as_nanos() as u64);
    assert!(matches!(
      rec.room(hs_time, Space::Handshake, false),
      Room::Octets(_)
    ));
    let hs_pn = rec.sent(hs_time, Space::Handshake, pkt(1_200, true));
    let hs_ack = encode_ack_buf(&[(hs_pn, hs_pn)], None);
    rec
      .handle_ack(
        req_time,
        Space::Handshake,
        &decode_ack_buf(&hs_ack),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .expect("handshake ack");
  }
  rec.discard(Space::Initial, |_, _| {});
  rec.discard(Space::Handshake, |_, _| {});
  let _ = net.advance(req_at);

  let view = View {
    client: false,
    confirmed: true,
    keys: [false, false, true],
    waiting: [None, None],
    heard: req_time,
    may_send: true,
  };

  let mut rx = AckReceiver::new();
  let mut ack_ranges = Vec::with_capacity(64);
  let mut ack_buf = Vec::with_capacity(DATAGRAM_LEN);
  let mut data_buf = [0u8; DATAGRAM_LEN];

  let mut next_item = 0u32;
  let mut retransmit = VecDeque::new();
  let mut queued_retx = vec![false; total_packets as usize];
  let mut acked_items = vec![false; total_packets as usize];
  let mut received_items = vec![false; total_packets as usize];
  let mut received_count = 0u32;
  let mut received_bytes = 0usize;

  let mut pace_at: Option<Time> = None;
  let mut win_stats = WindowStats::new(rec.window());
  let mut packets_lost = 0u64;
  let mut room_full_hits = 0u64;
  let mut window_blocked = Duration::ZERO;
  let mut pace_blocked = Duration::ZERO;
  let mut data_sent_packets = 0u64;
  let mut data_sent_bytes = 0u64;
  let mut pto_probes_sent = 0u64;
  let mut first_data_sent_at: Option<Duration> = None;

  while received_count < total_packets {
    let now_dur = net.now();
    let now = Time::from_nanos(now_dur.as_nanos() as u64);

    if rx.take_ack_datagram(now_dur, &mut ack_ranges, &mut ack_buf) {
      net.send(CLIENT_ADDR, SERVER_ADDR, 0, None, &ack_buf);
    }

    let mut block_reason = BlockReason::Idle;
    while !retransmit.is_empty() || next_item < total_packets {
      match rec.room(now, Space::Data, true) {
        Room::Octets(_) => {
          pace_at = None;
          let Some(item) = pick_send_item(
            &mut retransmit,
            &mut queued_retx,
            &mut next_item,
            total_packets,
          ) else {
            break;
          };
          if acked_items[item as usize] {
            continue;
          }
          if !rec.item(Space::Data, item) {
            room_full_hits += 1;
            if !queued_retx[item as usize] {
              queued_retx[item as usize] = true;
              retransmit.push_front(item);
            }
            block_reason = BlockReason::Full;
            break;
          }
          let udp_len = packet_udp_len(item);
          let pn = rec.sent(now, Space::Data, pkt(udp_len, true));
          if first_data_sent_at.is_none() {
            first_data_sent_at = Some(now_dur);
          }
          data_sent_packets += 1;
          data_sent_bytes += u64::from(udp_len);
          data_buf[..8].copy_from_slice(&pn.to_be_bytes());
          data_buf[8..12].copy_from_slice(&item.to_be_bytes());
          net.send(
            SERVER_ADDR,
            CLIENT_ADDR,
            0,
            None,
            &data_buf[..usize::from(udp_len)],
          );
        }
        Room::Pace(until) => {
          pace_at = Some(until);
          block_reason = BlockReason::Pace;
          break;
        }
        Room::Window => {
          block_reason = BlockReason::Window;
          break;
        }
        Room::Full => {
          room_full_hits += 1;
          block_reason = BlockReason::Full;
          break;
        }
      }
    }

    let net_next = net.next();
    let rx_due = rx.due();
    let rec_dl = rec
      .deadline(&view)
      .map(|t| Duration::from_nanos(t.as_nanos()));
    let pace_dl = pace_at.map(|t| Duration::from_nanos(t.as_nanos()));
    let target = [net_next, rx_due, rec_dl, pace_dl]
      .into_iter()
      .flatten()
      .min()
      .unwrap_or_else(|| {
        panic!(
          "line={} seed={seed}: transfer stalled at {now_dur:?} ({received_count}/{total_packets})",
          spec.name
        )
      });
    assert!(
      target <= MAX_SIM_TIME,
      "line={} seed={seed}: exceeded {MAX_SIM_TIME:?} ({received_count}/{total_packets})",
      spec.name
    );

    let dt = target.saturating_sub(now_dur);
    match block_reason {
      BlockReason::Window => window_blocked = window_blocked.saturating_add(dt),
      BlockReason::Pace => pace_blocked = pace_blocked.saturating_add(dt),
      BlockReason::Idle | BlockReason::Full => {}
    }

    let arrivals = net.advance(target);
    let cur_dur = net.now();
    let cur = Time::from_nanos(cur_dur.as_nanos() as u64);
    if pace_at.is_some_and(|p| cur >= p) {
      pace_at = None;
    }

    for arr in arrivals {
      if arr.to() == CLIENT_ADDR {
        let data = arr.data();
        let pn = u64::from_be_bytes(data[..8].try_into().expect("pn"));
        let item = u32::from_be_bytes(data[8..12].try_into().expect("item"));
        rx.on_packet(cur_dur, pn);
        let idx = item as usize;
        if !received_items[idx] {
          received_items[idx] = true;
          received_count += 1;
          received_bytes += item_payload_len(item);
          if received_count == total_packets {
            assert_eq!(received_bytes, total_bytes);
            break;
          }
        }
      } else {
        let payload = arr.data();
        if payload.len() <= ACK_PACKET_OVERHEAD {
          continue;
        }
        let Ok((_, Frame::Ack(ack))) = decode_frame(&payload[ACK_PACKET_OVERHEAD..]) else {
          continue;
        };
        let ack_delay = decode_ack_delay(&ack);
        let before = (rec.window(), rec.recovery_start(), rec.wrong_losses());
        let settle = TransferSettle {
          acked_items: &mut acked_items,
          queued_retx: &mut queued_retx,
          retransmit: &mut retransmit,
          packets_lost: &mut packets_lost,
        };
        rec
          .handle_ack(cur, Space::Data, &ack, ack_delay, true, settle)
          .expect("valid ack");
        win_stats.note(&rec, cur, cur_dur, before);
      }
    }

    if received_count == total_packets {
      break;
    }

    if rx.take_ack_datagram(cur_dur, &mut ack_ranges, &mut ack_buf) {
      net.send(CLIENT_ADDR, SERVER_ADDR, 0, None, &ack_buf);
    }

    if rec.deadline(&view).is_some_and(|d| cur >= d) {
      let before = (rec.window(), rec.recovery_start(), rec.wrong_losses());
      let settle = TransferSettle {
        acked_items: &mut acked_items,
        queued_retx: &mut queued_retx,
        retransmit: &mut retransmit,
        packets_lost: &mut packets_lost,
      };
      let owed = rec.handle_deadline(cur, &view, settle);
      win_stats.note(&rec, cur, cur_dur, before);

      let probe_count = owed.get(Space::Data);
      for _ in 0..probe_count {
        let probe_item = pick_send_item(
          &mut retransmit,
          &mut queued_retx,
          &mut next_item,
          total_packets,
        )
        .or_else(|| {
          acked_items
            .iter()
            .position(|&acked| !acked)
            .map(|i| i as u32)
        });
        let Some(item) = probe_item else {
          break;
        };
        let settle = TransferSettle {
          acked_items: &mut acked_items,
          queued_retx: &mut queued_retx,
          retransmit: &mut retransmit,
          packets_lost: &mut packets_lost,
        };
        let probed = rec.probe(Space::Data, true, settle);
        if probed && rec.item(Space::Data, item) {
          let udp_len = packet_udp_len(item);
          let pn = rec.sent(cur, Space::Data, pkt(udp_len, true));
          data_sent_packets += 1;
          data_sent_bytes += u64::from(udp_len);
          pto_probes_sent += 1;
          data_buf[..8].copy_from_slice(&pn.to_be_bytes());
          data_buf[8..12].copy_from_slice(&item.to_be_bytes());
          net.send(
            SERVER_ADDR,
            CLIENT_ADDR,
            0,
            None,
            &data_buf[..usize::from(udp_len)],
          );
        } else {
          room_full_hits += 1;
          if !acked_items[item as usize] && !queued_retx[item as usize] {
            queued_retx[item as usize] = true;
            retransmit.push_front(item);
          }
          break;
        }
      }
    }
  }

  let elapsed = net.now();
  let report = net.report();
  let (_, final_k, _, _) = rec.time_loss_state();
  DownRun {
    elapsed,
    active: elapsed.saturating_sub(req_at),
    cwnd_cuts: win_stats.cwnd_cuts,
    cwnd_undos: win_stats.cwnd_undos,
    persistent_congestions: win_stats.persistent_congestions,
    packets_lost,
    wrong_losses: rec.wrong_losses(),
    line_lost: report.lost(),
    line_queue_dropped: report.queue_dropped(),
    room_full_hits,
    window_blocked,
    pace_blocked,
    data_sent_packets,
    data_sent_bytes,
    ack_packets_sent: rx.acks_sent,
    ack_bytes_sent: rx.ack_bytes_sent,
    pto_probes_sent,
    first_data_sent_at: first_data_sent_at.expect("at least one data packet sent"),
    first_cut_at: win_stats.first_cut_at,
    min_cwnd: win_stats.min_cwnd,
    max_cwnd: win_stats.max_cwnd,
    final_cwnd: rec.window(),
    final_srtt: rec.rtt(),
    min_rtt: rec.min_rtt().unwrap_or(rtt),
    final_k,
    fingerprint: report.fingerprint(),
  }
}

fn median_dur(vals: &mut [Duration]) -> Duration {
  vals.sort_unstable();
  let n = vals.len();
  if n.is_multiple_of(2) {
    (vals[n / 2 - 1] + vals[n / 2]) / 2
  } else {
    vals[n / 2]
  }
}

fn median_u64(vals: &mut [u64]) -> u64 {
  vals.sort_unstable();
  let n = vals.len();
  if n.is_multiple_of(2) {
    (vals[n / 2 - 1] + vals[n / 2]) / 2
  } else {
    vals[n / 2]
  }
}

fn pct_tenths(part: Duration, whole: Duration) -> u64 {
  let w = whole.as_nanos();
  if w == 0 {
    return 0;
  }
  ((part.as_nanos().saturating_mul(1_000)) / w) as u64
}

#[test]
fn receiver_ack_policy_delay_every_second_and_retransmit_priority() {
  // 1. Every second in-order packet triggers an immediate ACK; the first waits 25 ms.
  let mut rx = AckReceiver::new();
  let mut ranges = Vec::new();
  let mut buf = Vec::new();
  assert!(rx.on_packet(Duration::from_millis(10), 0));
  assert_eq!(rx.due(), Some(Duration::from_millis(35)));
  assert!(!rx.take_ack_datagram(Duration::from_millis(10), &mut ranges, &mut buf));

  assert!(rx.on_packet(Duration::from_millis(11), 1));
  assert_eq!(rx.due(), Some(Duration::from_millis(11)));
  assert!(rx.take_ack_datagram(Duration::from_millis(11), &mut ranges, &mut buf));
  assert!(buf.len() > ACK_PACKET_OVERHEAD && buf.len() <= DATAGRAM_LEN);
  let (_, Frame::Ack(ack_imm)) = decode_frame(&buf[ACK_PACKET_OVERHEAD..]).expect("ack") else {
    panic!("expected ACK");
  };
  assert_eq!(decode_ack_delay(&ack_imm), Duration::ZERO);

  // 2. A missing packet number (gap) and an out-of-order (late) packet both trigger
  // immediate ACKs; the late packet reports the true elapsed delay since largest_seen.
  assert!(rx.on_packet(Duration::from_millis(20), 3));
  assert_eq!(rx.due(), Some(Duration::from_millis(20)));
  assert!(rx.take_ack_datagram(Duration::from_millis(20), &mut ranges, &mut buf));

  assert!(rx.on_packet(Duration::from_millis(26), 2));
  assert_eq!(rx.due(), Some(Duration::from_millis(26)));
  assert!(rx.take_ack_datagram(Duration::from_millis(26), &mut ranges, &mut buf));
  let (_, Frame::Ack(ack_late)) = decode_frame(&buf[ACK_PACKET_OVERHEAD..]).expect("ack") else {
    panic!("expected ACK");
  };
  assert_eq!(decode_ack_delay(&ack_late), Duration::from_millis(6));

  // 3. Delayed ACK after 25 ms reports true ack_delay so Recovery's smoothed_rtt
  // is not inflated by the 25 ms wait.
  let mut rx_delay = AckReceiver::new();
  assert!(rx_delay.on_packet(Duration::from_millis(100), 0));
  assert_eq!(rx_delay.due(), Some(Duration::from_millis(125)));
  assert!(rx_delay.take_ack_datagram(Duration::from_millis(125), &mut ranges, &mut buf));
  let (_, Frame::Ack(ack_delayed)) = decode_frame(&buf[ACK_PACKET_OVERHEAD..]).expect("ack") else {
    panic!("expected ACK");
  };
  let reported_delay = decode_ack_delay(&ack_delayed);
  assert_eq!(reported_delay, Duration::from_millis(25));

  let limits = Limits::new()
    .with_congestion(CongestionAlgorithm::Cubic)
    .with_max_packets_in_flight(64)
    .with_max_items(128);
  let mut rec = Recovery::<u32>::new(false, limits);
  rec.set_datagram(DATAGRAM_LEN as u64);
  // Seed initial RTT = 20 ms via Handshake.
  let hs_time = Time::from_nanos(10_000_000);
  assert!(matches!(
    rec.room(hs_time, Space::Handshake, false),
    Room::Octets(_)
  ));
  let hs_pn = rec.sent(hs_time, Space::Handshake, pkt(1_200, true));
  let hs_ack = encode_ack_buf(&[(hs_pn, hs_pn)], None);
  rec
    .handle_ack(
      Time::from_nanos(30_000_000),
      Space::Handshake,
      &decode_ack_buf(&hs_ack),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(rec.rtt(), Duration::from_millis(20));

  // Send Data packet 0 at 90 ms -> arrives at receiver at 100 ms -> delayed ACK at
  // 125 ms -> arrives at sender at 135 ms (latest_rtt = 45 ms, ack_delay = 25 ms).
  let p0_time = Time::from_nanos(90_000_000);
  assert!(matches!(
    rec.room(p0_time, Space::Data, true),
    Room::Octets(_)
  ));
  let p0 = rec.sent(p0_time, Space::Data, pkt(DATAGRAM_LEN as u16, true));
  assert_eq!(p0, 0);
  rec
    .handle_ack(
      Time::from_nanos(135_000_000),
      Space::Data,
      &ack_delayed,
      reported_delay,
      true,
      |_, _| {},
    )
    .unwrap();
  assert_eq!(
    rec.rtt(),
    Duration::from_millis(20),
    "reported 25 ms ack_delay must keep smoothed_rtt at 20 ms instead of inflating it"
  );

  // 4. Retransmissions always go ahead of new items.
  let mut retx = VecDeque::from([0u32, 3u32]);
  let mut queued = [false; 10];
  queued[0] = true;
  queued[3] = true;
  let mut next_item = 5u32;
  assert_eq!(
    pick_send_item(&mut retx, &mut queued, &mut next_item, 10),
    Some(0)
  );
  assert_eq!(
    pick_send_item(&mut retx, &mut queued, &mut next_item, 10),
    Some(3)
  );
  assert_eq!(
    pick_send_item(&mut retx, &mut queued, &mut next_item, 10),
    Some(5)
  );
  assert_eq!(next_item, 6);

  // 5. Request arrival time is 1.5 RTT.
  let home = bad_line("home").expect("home");
  assert_eq!(request_arrival_time(home), Duration::from_millis(30));
  let wire = bad_line("wire").expect("wire");
  assert_eq!(request_arrival_time(wire), Duration::from_micros(1_500));
}

#[test]
#[cfg_attr(miri, ignore = "full bad-line transfers exceed Miri crate budget")]
fn wire_and_home_match_hand_reckoning_and_repeat_identically() {
  let wire = bad_line("wire").expect("wire");
  let wire_a = run_down_transfer(wire, down_seed(0, 0));
  let wire_b = run_down_transfer(wire, down_seed(0, 0));
  assert_eq!(wire_a, wire_b, "wire must repeat identically on all fields");
  assert_eq!(wire_a.room_full_hits, 0);
  assert_eq!(wire_a.first_data_sent_at, Duration::from_micros(1_500));
  assert!(
    wire_a.ack_packets_sent < wire_a.data_sent_packets * 3 / 4,
    "expected delayed/every-2nd ACK cadence on wire, got {} ACKs for {} data packets",
    wire_a.ack_packets_sent,
    wire_a.data_sent_packets
  );
  let wire_us = wire_a.elapsed.as_micros() as u64;
  let wire_lo = HAND_WIRE_US * 97 / 100;
  let wire_hi = HAND_WIRE_US * 103 / 100;
  assert!(
    (wire_lo..=wire_hi).contains(&wire_us),
    "wire down {wire_us} us outside 3% of hand reckoning {HAND_WIRE_US} us ([{wire_lo}, {wire_hi}])"
  );

  let home = bad_line("home").expect("home");
  let home_a = run_down_transfer(home, down_seed(1, 0));
  let home_b = run_down_transfer(home, down_seed(1, 0));
  assert_eq!(home_a, home_b, "home must repeat identically on all fields");
  assert_eq!(home_a.room_full_hits, 0);
  assert_eq!(home_a.first_data_sent_at, Duration::from_millis(30));
  assert!(
    home_a.ack_packets_sent < home_a.data_sent_packets * 3 / 4,
    "expected delayed/every-2nd ACK cadence on home, got {} ACKs for {} data packets",
    home_a.ack_packets_sent,
    home_a.data_sent_packets
  );
  let home_us = home_a.elapsed.as_micros() as u64;
  let home_lo = HAND_HOME_US * 97 / 100;
  let home_hi = HAND_HOME_US * 103 / 100;
  assert!(
    (home_lo..=home_hi).contains(&home_us),
    "home down {home_us} us outside 3% of hand reckoning {HAND_HOME_US} us ([{home_lo}, {home_hi}])"
  );
}

#[test]
#[cfg_attr(miri, ignore = "ten bad-line recovery sweeps exceed Miri crate budget")]
fn ten_bad_lines_down_recovery_baseline() {
  let started = Instant::now();
  std::eprintln!(
    "| Line | Seeds | med (ms) | worst (ms) | cuts (med/max) | undos | pc | first_cut_ms | held_lost | wrong | line_lost/qdrop | room_full | win% | pace% | tx_data/ack (bytes) | pto | k | min/max/end_cwnd | srtt/min_rtt | wall_ms |"
  );

  for (line_idx, spec) in BAD_LINES.iter().enumerate() {
    let line_start = Instant::now();
    let mut runs = Vec::with_capacity(spec.seeds);
    for seed_idx in 0..spec.seeds {
      let run = run_down_transfer(spec, down_seed(line_idx, seed_idx));
      assert_eq!(
        run.room_full_hits, 0,
        "line={} seed_idx={seed_idx}: Room::Full occurred {} times",
        spec.name, run.room_full_hits
      );
      runs.push(run);
    }
    let wall_ms = line_start.elapsed().as_millis();

    // Verify repeatability on the first seed of a stochastic line as well.
    if spec.name == "mobile" {
      let repeat = run_down_transfer(spec, down_seed(line_idx, 0));
      assert_eq!(runs[0], repeat, "mobile seed 0 must repeat identically");
    }

    let mut elapsed: Vec<Duration> = runs.iter().map(|r| r.elapsed).collect();
    let med_elapsed = median_dur(&mut elapsed);
    let max_elapsed = *elapsed.last().expect("non-empty");

    let mut cuts: Vec<u64> = runs.iter().map(|r| r.cwnd_cuts).collect();
    let med_cuts = median_u64(&mut cuts);
    let max_cuts = *cuts.last().expect("non-empty");

    let mut undos: Vec<u64> = runs.iter().map(|r| r.cwnd_undos).collect();
    let med_undos = median_u64(&mut undos);

    let mut pcs: Vec<u64> = runs.iter().map(|r| r.persistent_congestions).collect();
    let med_pc = median_u64(&mut pcs);

    let mut lost: Vec<u64> = runs.iter().map(|r| r.packets_lost).collect();
    let med_lost = median_u64(&mut lost);

    let mut wrong: Vec<u64> = runs.iter().map(|r| r.wrong_losses).collect();
    let med_wrong = median_u64(&mut wrong);

    let mut l_lost: Vec<u64> = runs.iter().map(|r| r.line_lost).collect();
    let med_l_lost = median_u64(&mut l_lost);

    let mut l_qdrop: Vec<u64> = runs.iter().map(|r| r.line_queue_dropped).collect();
    let med_l_qdrop = median_u64(&mut l_qdrop);

    let max_full = runs.iter().map(|r| r.room_full_hits).max().unwrap_or(0);

    let mut win_pcts: Vec<u64> = runs
      .iter()
      .map(|r| pct_tenths(r.window_blocked, r.active))
      .collect();
    let med_win_pct = median_u64(&mut win_pcts);

    let mut pace_pcts: Vec<u64> = runs
      .iter()
      .map(|r| pct_tenths(r.pace_blocked, r.active))
      .collect();
    let med_pace_pct = median_u64(&mut pace_pcts);

    let mut data_tx: Vec<u64> = runs.iter().map(|r| r.data_sent_packets).collect();
    let med_data_tx = median_u64(&mut data_tx);
    let mut data_b: Vec<u64> = runs.iter().map(|r| r.data_sent_bytes).collect();
    let med_data_b = median_u64(&mut data_b);

    let mut ack_tx: Vec<u64> = runs.iter().map(|r| r.ack_packets_sent).collect();
    let med_ack_tx = median_u64(&mut ack_tx);
    let mut ack_b: Vec<u64> = runs.iter().map(|r| r.ack_bytes_sent).collect();
    let med_ack_b = median_u64(&mut ack_b);

    let mut first_cuts: Vec<Duration> = runs.iter().filter_map(|r| r.first_cut_at).collect();
    let first_cut_str = if first_cuts.is_empty() {
      std::string::String::from("-")
    } else {
      std::format!("{:.1}", median_dur(&mut first_cuts).as_secs_f64() * 1_000.0)
    };

    let mut ptos: Vec<u64> = runs.iter().map(|r| r.pto_probes_sent).collect();
    let med_pto = median_u64(&mut ptos);

    let mut ks: Vec<u64> = runs.iter().map(|r| u64::from(r.final_k)).collect();
    let med_k = median_u64(&mut ks);

    let mut min_ws: Vec<u64> = runs.iter().map(|r| r.min_cwnd).collect();
    let med_min_w = median_u64(&mut min_ws);
    let mut max_ws: Vec<u64> = runs.iter().map(|r| r.max_cwnd).collect();
    let med_max_w = median_u64(&mut max_ws);
    let mut end_ws: Vec<u64> = runs.iter().map(|r| r.final_cwnd).collect();
    let med_end_w = median_u64(&mut end_ws);

    let mut srtts: Vec<Duration> = runs.iter().map(|r| r.final_srtt).collect();
    let med_srtt = median_dur(&mut srtts);
    let mut mrtts: Vec<Duration> = runs.iter().map(|r| r.min_rtt).collect();
    let med_mrtt = median_dur(&mut mrtts);

    let line_row = std::format!(
      "| `{}` | {} | {:.2} | {:.2} | {}/{} | {} | {} | {} | {} | {} | {}/{} | {} | {:.1}% | {:.1}% | {}/{} ({}/{}) | {} | {} | {}/{}/{} | {:.1}/{:.1} | {} |",
      spec.name,
      spec.seeds,
      med_elapsed.as_secs_f64() * 1_000.0,
      max_elapsed.as_secs_f64() * 1_000.0,
      med_cuts,
      max_cuts,
      med_undos,
      med_pc,
      first_cut_str,
      med_lost,
      med_wrong,
      med_l_lost,
      med_l_qdrop,
      max_full,
      (med_win_pct as f64) / 10.0,
      (med_pace_pct as f64) / 10.0,
      med_data_tx,
      med_ack_tx,
      med_data_b,
      med_ack_b,
      med_pto,
      med_k,
      med_min_w,
      med_max_w,
      med_end_w,
      med_srtt.as_secs_f64() * 1_000.0,
      med_mrtt.as_secs_f64() * 1_000.0,
      wall_ms,
    );
    std::eprintln!("{line_row}");

    let med_us = med_elapsed.as_micros() as u64;
    let baseline_us = BASELINE_MEDIAN_US
      .iter()
      .find(|&&(name, _)| name == spec.name)
      .map(|&(_, v)| v)
      .expect("baseline entry");
    let ceiling_us = baseline_us * 105 / 100;
    assert!(
      med_us <= ceiling_us,
      "line={} median {med_us} us regressed past 1.05x baseline {baseline_us} us (cap {ceiling_us} us)",
      spec.name
    );
  }

  let total_wall = started.elapsed();
  std::eprintln!(
    "BAD_LINES_RECOVERY_TOTAL_WALL={:.2}s",
    total_wall.as_secs_f64()
  );
}

#[test]
#[cfg_attr(miri, ignore = "100-seed space measurement exceeds Miri crate budget")]
fn space_100_seeds_measurement() {
  let line_idx = BAD_LINES
    .iter()
    .position(|l| l.name == "space")
    .expect("space line");
  let spec = &BAD_LINES[line_idx];
  let started = Instant::now();
  let mut runs = Vec::with_capacity(100);
  for seed_idx in 0..100 {
    let run = run_down_transfer(spec, down_seed(line_idx, seed_idx));
    assert_eq!(run.room_full_hits, 0);
    runs.push(run);
  }
  let mut ms: Vec<f64> = runs
    .iter()
    .map(|r| r.elapsed.as_secs_f64() * 1_000.0)
    .collect();
  ms.sort_by(|a, b| a.total_cmp(b));
  let med = (ms[49] + ms[50]) / 2.0;
  let p25 = (ms[24] + ms[25]) / 2.0;
  let p75 = (ms[74] + ms[75]) / 2.0;
  let iqr = p75 - p25;
  // Exact 95% confidence interval for the median of n=100 order statistics:
  // k = 40..61 (1-based), i.e., indices 39 and 60 (binomial coverage 96.48%).
  let ci_lo = ms[39];
  let ci_hi = ms[60];
  let min = ms[0];
  let max = ms[99];
  let mut cuts: Vec<u64> = runs.iter().map(|r| r.cwnd_cuts).collect();
  let med_cuts = median_u64(&mut cuts);
  let mut lost: Vec<u64> = runs.iter().map(|r| r.packets_lost).collect();
  let med_lost = median_u64(&mut lost);
  let mut l_lost: Vec<u64> = runs.iter().map(|r| r.line_lost).collect();
  let med_l_lost = median_u64(&mut l_lost);
  let mut win_pcts: Vec<u64> = runs
    .iter()
    .map(|r| pct_tenths(r.window_blocked, r.active))
    .collect();
  let med_win = median_u64(&mut win_pcts);
  let mut pace_pcts: Vec<u64> = runs
    .iter()
    .map(|r| pct_tenths(r.pace_blocked, r.active))
    .collect();
  let med_pace = median_u64(&mut pace_pcts);
  let mut fcuts: Vec<Duration> = runs.iter().filter_map(|r| r.first_cut_at).collect();
  let med_fcut = median_dur(&mut fcuts).as_secs_f64() * 1_000.0;
  let mut max_ws: Vec<u64> = runs.iter().map(|r| r.max_cwnd).collect();
  let med_max_w = median_u64(&mut max_ws);
  let mut end_ws: Vec<u64> = runs.iter().map(|r| r.final_cwnd).collect();
  let med_end_w = median_u64(&mut end_ws);
  let line = std::format!(
    "SPACE_100_OURS: n=100 med={med:.2}ms p25={p25:.2}ms p75={p75:.2}ms iqr={iqr:.2}ms ci95=[{ci_lo:.2},{ci_hi:.2}]ms min={min:.2}ms max={max:.2}ms cuts={med_cuts} lost={med_lost} line_lost={med_l_lost} first_cut={med_fcut:.1}ms max_cwnd={med_max_w} end_cwnd={med_end_w} win={:.1}% pace={:.1}% wall={:.2}s",
    (med_win as f64) / 10.0,
    (med_pace as f64) / 10.0,
    started.elapsed().as_secs_f64()
  );
  std::eprintln!("{line}");
  panic!("MEASUREMENT_OUTPUT: {line}");
}
