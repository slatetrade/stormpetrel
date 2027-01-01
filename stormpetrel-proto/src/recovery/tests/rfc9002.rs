//! Independent `BTreeMap` + `f64` reference model of RFC 9002 Appendices A
//! and B compared against `Recovery` (NewReno) over 10,000 random histories.
//!
//! Seven deliberate divergences from verbatim Appendices A and B are documented
//! inline where this implementation makes a different choice:
//! 1. No ACK delay is subtracted in Initial (`Space::Initial`).
//! 2. Persistent congestion inspects a single space and only behind an ACK
//!    (never on a loss-timer expiry).
//! 3. When a ring is full before a probe, oldest packets are given up as lost
//!    without notifying congestion control.
//! 4. Before handshake confirmation, the PTO clock accounts for waiting
//!    Initial/Handshake frames and client anti-deadlock.
//! 5. Congestion-window growth is gated on recent bytes in flight over the
//!    current and previous round trip (RFC 9438 §4.6, RFC 9002 §7.8).
//! 6. `undo_of_a_wrong_loss`: spurious Application Data losses undo the
//!    congestion cut once every tracked lost packet is acknowledged within
//!    two probe timeouts and 1,024 packet numbers.
//! 7. `time_behind_a_wrong_loss`: after the first spurious loss on a path,
//!    time threshold alone decides loss with adaptive `k * min_rtt / 4` slack.

use core::time::Duration;
use std::{collections::BTreeMap, vec::Vec};

use crate::{
  frame::EcnCounts,
  limits::{CongestionAlgorithm, Limits},
  received::Space,
  time::Time,
};

use super::{
  super::{Fate, INITIAL_DATAGRAM, Recovery, Room, Sent, View},
  MS, Rng, US, decode_ack_buf, encode_ack_buf, ranges_from_numbers,
};

#[derive(Clone, Copy)]
struct ModelPkt {
  number: u64,
  sent_ns: f64,
  size: u64,
  eliciting: bool,
  in_flight: bool,
  path_probe: bool,
}

struct ModelSpace {
  sent: BTreeMap<u64, ModelPkt>,
  next: u64,
  largest_acked: Option<u64>,
  last_eliciting: Option<f64>,
  loss_at: Option<f64>,
  quiet: Option<(u64, f64)>,
}

struct ModelQuietMarks {
  marks: std::collections::VecDeque<(u64, f64)>,
}

impl ModelQuietMarks {
  fn new() -> Self {
    Self {
      marks: std::collections::VecDeque::with_capacity(16),
    }
  }

  fn clear(&mut self) {
    self.marks.clear();
  }

  fn note(&mut self, number: u64, now_ns: f64, spacing_ns: f64) {
    if let Some(&(_, at)) = self.marks.back()
      && now_ns - at < spacing_ns
    {
      return;
    }
    if self.marks.len() == 16 {
      self.marks.pop_front();
    }
    self.marks.push_back((number, now_ns));
  }

  fn when(&self, number: u64) -> Option<f64> {
    for &(num, at) in self.marks.iter().rev() {
      if num <= number {
        return Some(at);
      }
    }
    if self.marks.len() < 16 {
      return None;
    }
    self.marks.front().map(|&(_, at)| at)
  }
}

impl ModelSpace {
  fn new() -> Self {
    Self {
      sent: BTreeMap::new(),
      next: 0,
      largest_acked: None,
      last_eliciting: None,
      loss_at: None,
      quiet: None,
    }
  }

  fn eliciting_count(&self) -> usize {
    self.sent.values().filter(|p| p.eliciting).count()
  }
}

struct Rfc9002Model {
  client: bool,
  spaces: [ModelSpace; 3],
  quiet_marks: ModelQuietMarks,
  d: f64,
  max_ack_delay_ns: f64,
  has_rtt: bool,
  first_rtt_ns: Option<f64>,
  latest_rtt: f64,
  min_rtt: f64,
  smoothed_rtt: f64,
  rtt_var: f64,
  pto_count: u8,
  hs_acked: bool,
  // Smooth Appendix B.5 `f64` window beside RFC 3465 §2.1 byte-counting window.
  cwnd: f64,
  ssthresh: f64,
  cwnd_bc: u64,
  ssthresh_bc: u64,
  acked_bytes_bc: u64,
  recovery_start: Option<f64>,
  in_flight: u64,
  round_start: Option<f64>,
  most_in_flight: u64,
  prev_most_in_flight: u64,
  window_limited: bool,
  prev_window_limited: bool,
  paced: bool,
  prev_paced: bool,
  dry: bool,
  prev_dry: bool,
  app_limited: bool,
  cap_pkts: [usize; 3],
  // Divergence #6 (`undo_of_a_wrong_loss`) and #7 (`time_behind_a_wrong_loss`).
  undo_words: [(u64, f64); 16],
  undo_first: u64,
  undo_kept: Option<(f64, f64, u64, u64, u64, Option<f64>)>,
  by_time: bool,
  k: u16,
  k_from: u64,
  calm: u8,
}

impl Rfc9002Model {
  fn new(client: bool, limits: Limits) -> Self {
    let d = INITIAL_DATAGRAM as f64;
    let init_w_u64 = (10 * INITIAL_DATAGRAM).min((2 * INITIAL_DATAGRAM).max(14_720));
    let init_w = init_w_u64 as f64;
    Self {
      client,
      spaces: [ModelSpace::new(), ModelSpace::new(), ModelSpace::new()],
      quiet_marks: ModelQuietMarks::new(),
      d,
      max_ack_delay_ns: 25.0 * (MS as f64),
      has_rtt: false,
      first_rtt_ns: None,
      latest_rtt: 0.0,
      min_rtt: f64::INFINITY,
      smoothed_rtt: 333.0 * (MS as f64),
      rtt_var: 166.5 * (MS as f64),
      pto_count: 0,
      hs_acked: false,
      cwnd: init_w,
      ssthresh: f64::INFINITY,
      cwnd_bc: init_w_u64,
      ssthresh_bc: u64::MAX,
      acked_bytes_bc: 0,
      recovery_start: None,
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
      app_limited: false,
      cap_pkts: [
        limits.handshake_packet_cap(),
        limits.handshake_packet_cap(),
        limits.max_packets_in_flight(),
      ],
      undo_words: [(0, 0.0); 16],
      undo_first: 0,
      undo_kept: None,
      by_time: false,
      k: 0,
      k_from: 0,
      calm: 0,
    }
  }

  fn undo_any(&self) -> bool {
    self.undo_words.iter().any(|&(bits, _)| bits != 0)
  }

  fn undo_compact(&mut self) {
    let lead = self
      .undo_words
      .iter()
      .position(|&(bits, _)| bits != 0)
      .unwrap_or(16);
    if lead == 0 {
      return;
    }
    if lead == 16 {
      self.undo_first = 0;
      return;
    }
    for i in 0..(16 - lead) {
      self.undo_words[i] = self.undo_words[i + lead];
    }
    for slot in &mut self.undo_words[(16 - lead)..] {
      *slot = (0, 0.0);
    }
    self.undo_first += lead as u64;
  }

  fn undo_lost(&mut self, now_ns: f64, number: u64) {
    let word = number >> 6;
    let bit = 1u64 << (number & 63);
    if !self.undo_any() {
      self.undo_first = word;
      self.undo_words[0] = (bit, now_ns);
      return;
    }
    if word < self.undo_first {
      self.undo_kept = None;
      return;
    }
    let diff = word - self.undo_first;
    if diff >= 16 {
      self.undo_kept = None;
      let shift = diff - 15;
      if shift >= 16 {
        self.undo_words = [(0, 0.0); 16];
        self.undo_first = word;
        self.undo_words[0] = (bit, now_ns);
        return;
      }
      let s = shift as usize;
      for i in 0..(16 - s) {
        self.undo_words[i] = self.undo_words[i + s];
      }
      for slot in &mut self.undo_words[(16 - s)..] {
        *slot = (0, 0.0);
      }
      self.undo_first += shift;
    }
    let idx = (word - self.undo_first) as usize;
    let (bits, at) = &mut self.undo_words[idx];
    if *bits == 0 {
      *at = now_ns;
    } else {
      *at = at.min(now_ns);
    }
    *bits |= bit;
  }

  fn undo_named(&mut self, now_ns: f64, ranges: &[(u64, u64)]) {
    let pto = self.smoothed_rtt + (4.0 * self.rtt_var).max(MS as f64) + self.max_ack_delay_ns;
    let keep = 2.0 * pto;
    let mut expired = false;
    for slot in &mut self.undo_words {
      if slot.0 != 0 && (now_ns - slot.1) > keep {
        *slot = (0, 0.0);
        expired = true;
      }
    }
    if expired {
      self.undo_kept = None;
      self.undo_compact();
    }
    if !self.undo_any() {
      return;
    }
    let min_pn = self.undo_first * 64;
    let max_pn = (self.undo_first + 16) * 64 - 1;
    let mut wrong = 0u32;
    let mut largest = 0u64;
    for &(r_lo, r_hi) in ranges {
      if r_hi < min_pn {
        break;
      }
      if r_lo > max_pn {
        continue;
      }
      let lo = r_lo.max(min_pn);
      let hi = r_hi.min(max_pn);
      let lo_w = ((lo >> 6) - self.undo_first) as usize;
      let hi_w = ((hi >> 6) - self.undo_first) as usize;
      for wi in lo_w..=hi_w {
        let bit_lo = if wi == lo_w { (lo & 63) as u32 } else { 0 };
        let bit_hi = if wi == hi_w { (hi & 63) as u32 } else { 63 };
        let mask = (u64::MAX >> (63 - (bit_hi - bit_lo))) << bit_lo;
        let hit = self.undo_words[wi].0 & mask;
        if hit != 0 {
          self.undo_words[wi].0 &= !hit;
          if self.undo_words[wi].0 == 0 {
            self.undo_words[wi].1 = 0.0;
          }
          wrong += hit.count_ones();
          let top_bit = 63 - hit.leading_zeros();
          let pn = (self.undo_first + wi as u64) * 64 + u64::from(top_bit);
          largest = largest.max(pn);
        }
      }
    }
    if wrong > 0 {
      if !self.undo_any() {
        self.undo_first = 0;
        if let Some((cwnd, ssthresh, cwnd_bc, ssthresh_bc, acked_bc, rec_start)) =
          self.undo_kept.take()
          && cwnd_bc > self.cwnd_bc
        {
          self.cwnd = cwnd;
          self.ssthresh = ssthresh;
          self.cwnd_bc = cwnd_bc;
          self.ssthresh_bc = ssthresh_bc;
          self.acked_bytes_bc = acked_bc;
          self.recovery_start = rec_start;
        }
      } else {
        self.undo_compact();
      }
      let data_next = self.spaces[Space::Data.index()].next;
      if !self.by_time {
        self.by_time = true;
        self.k = 1;
        self.k_from = data_next;
        self.calm = 16;
      } else {
        self.calm = 16;
        if largest >= self.k_from {
          self.k = self.k.saturating_add(1);
          self.k_from = data_next;
        }
      }
    }
  }

  fn sent(&mut self, now_ns: f64, space: Space, info: Sent, has_item: bool) -> u64 {
    let spacing = self.latest_rtt.max(self.smoothed_rtt) / 8.0;
    let sp = &mut self.spaces[space.index()];
    let num = sp.next;
    sp.next += 1;
    let in_flight = info.eliciting || info.padded;
    if !in_flight && !has_item {
      sp.quiet = Some((num, now_ns));
      if space == Space::Data {
        self.quiet_marks.note(num, now_ns, spacing);
      }
      return num;
    }
    sp.sent.insert(
      num,
      ModelPkt {
        number: num,
        sent_ns: now_ns,
        size: u64::from(info.size),
        eliciting: info.eliciting,
        in_flight,
        path_probe: info.path_probe,
      },
    );
    if info.eliciting {
      sp.last_eliciting = Some(now_ns);
    }
    if in_flight {
      self.in_flight += u64::from(info.size);
      if self
        .round_start
        .is_none_or(|start| (now_ns - start) >= self.smoothed_rtt)
      {
        self.round_start = Some(now_ns);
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
      if self.in_flight.saturating_add(INITIAL_DATAGRAM) > self.cwnd_bc {
        self.window_limited = true;
      }
    }
    num
  }

  fn probe_evict(&mut self, space: Space) -> Vec<u64> {
    // Divergence #4: when the packet ring is full before a probe, oldest packets
    // are dropped as lost without telling congestion control.
    let mut dropped = Vec::new();
    let cap = self.cap_pkts[space.index()];
    let sp = &mut self.spaces[space.index()];
    while sp.sent.len() >= cap {
      if let Some((&k, _)) = sp.sent.first_key_value() {
        let p = sp.sent.remove(&k).unwrap();
        if p.in_flight {
          self.in_flight -= p.size;
        }
        dropped.push(p.number);
      } else {
        break;
      }
    }
    dropped
  }

  fn update_rtt(&mut self, now_ns: f64, space: Space, latest: f64, delay: f64, confirmed: bool) {
    self.latest_rtt = latest;
    if !self.has_rtt {
      self.has_rtt = true;
      self.first_rtt_ns = Some(now_ns);
      self.min_rtt = latest;
      self.smoothed_rtt = latest;
      self.rtt_var = latest / 2.0;
      return;
    }
    self.min_rtt = self.min_rtt.min(latest);
    // Divergence #1: no ACK delay is subtracted in Initial.
    let ack_delay = match space {
      Space::Initial => 0.0,
      Space::Handshake => delay,
      Space::Data if confirmed => delay.min(self.max_ack_delay_ns),
      Space::Data => delay,
    };
    let adjusted = if latest >= self.min_rtt + ack_delay {
      latest - ack_delay
    } else {
      latest
    };
    self.rtt_var = 0.75 * self.rtt_var + 0.25 * (self.smoothed_rtt - adjusted).abs();
    self.smoothed_rtt = 0.875 * self.smoothed_rtt + 0.125 * adjusted;
  }

  fn on_congestion_event(&mut self, sent_ns: f64, now_ns: f64) {
    if self.recovery_start.is_some_and(|s| sent_ns <= s) {
      return;
    }
    self.recovery_start = Some(now_ns);
    self.ssthresh = (self.cwnd * 0.5).max(2.0 * self.d);
    self.cwnd = self.ssthresh;
    self.ssthresh_bc = (self.cwnd_bc / 2).max(2 * INITIAL_DATAGRAM);
    self.cwnd_bc = self.ssthresh_bc;
    self.acked_bytes_bc = 0;
  }

  fn detect_lost(
    &mut self,
    now_ns: f64,
    space: Space,
    check_persistent: bool,
    acked_between: &[(u64, u64)],
  ) -> Vec<u64> {
    let sp = &mut self.spaces[space.index()];
    let Some(largest) = sp.largest_acked else {
      sp.loss_at = None;
      return Vec::new();
    };
    let base = self.latest_rtt.max(self.smoothed_rtt);
    let std_delay = (9.0 / 8.0 * base).max(MS as f64);
    let loss_delay = if self.by_time {
      let min_r = if self.has_rtt {
        self.min_rtt
      } else {
        self.smoothed_rtt
      };
      let extra = (min_r * f64::from(self.k) / 4.0).min(self.smoothed_rtt);
      std_delay.max(base + extra)
    } else {
      std_delay
    };
    sp.loss_at = None;

    let mut lost = Vec::new();
    let keys: Vec<u64> = sp.sent.keys().copied().filter(|&n| n <= largest).collect();
    for n in keys {
      let p = sp.sent[&n];
      let by_pkt = !self.by_time && largest >= n + 3;
      if by_pkt || now_ns - p.sent_ns >= loss_delay {
        sp.sent.remove(&n);
        lost.push(p);
      } else {
        let at = p.sent_ns + loss_delay;
        sp.loss_at = Some(sp.loss_at.map_or(at, |prev| prev.min(at)));
        if self.by_time {
          break;
        }
      }
    }

    if lost.is_empty() {
      return Vec::new();
    }

    let mut newest_cc: Option<f64> = None;
    for &p in &lost {
      if p.in_flight {
        self.in_flight -= p.size;
        if !p.path_probe {
          if space == Space::Data {
            self.undo_lost(now_ns, p.number);
          }
          newest_cc = Some(newest_cc.map_or(p.sent_ns, |prev| prev.max(p.sent_ns)));
        }
      }
    }
    if let Some(sent_ns) = newest_cc {
      let before = (
        self.cwnd,
        self.ssthresh,
        self.cwnd_bc,
        self.ssthresh_bc,
        self.acked_bytes_bc,
        self.recovery_start,
      );
      self.on_congestion_event(sent_ns, now_ns);
      if self.cwnd_bc < before.2 {
        if space == Space::Data && self.undo_kept.is_none() {
          self.undo_kept = Some(before);
        }
        if self.by_time {
          self.calm = self.calm.saturating_sub(1);
          if self.calm == 0 {
            self.k = 1;
          }
        }
      }
    }

    // Divergence #3: persistent congestion inspects a single space and only
    // behind an ACK (never behind a loss timer).
    if check_persistent && let Some(first_rtt) = self.first_rtt_ns {
      let pto = self.smoothed_rtt + (4.0 * self.rtt_var).max(MS as f64) + self.max_ack_delay_ns;
      let pc_dur = 3.0 * pto;
      let mut run_first: Option<(u64, f64)> = None;
      let mut persistent = false;
      for &p in &lost {
        if let Some((prev_n, first_at)) = run_first {
          // If any acked packet (including ACK-only) sits between prev_n and p.number, the gap broke.
          if acked_between
            .iter()
            .any(|&(lo, hi)| lo < p.number && hi > prev_n)
          {
            run_first = None;
          } else if p.eliciting
            && !p.path_probe
            && p.sent_ns > first_rtt
            && p.sent_ns - first_at > pc_dur
          {
            persistent = true;
          }
        }
        if p.eliciting && !p.path_probe && p.sent_ns > first_rtt {
          run_first = match run_first {
            Some((_, first_at)) => Some((p.number, first_at)),
            None => Some((p.number, p.sent_ns)),
          };
        }
      }
      if persistent {
        if self.has_rtt {
          self.min_rtt = self.latest_rtt;
        }
        self.cwnd = 2.0 * self.d;
        self.cwnd_bc = 2 * INITIAL_DATAGRAM;
        self.acked_bytes_bc = 0;
        self.recovery_start = None;
        self.undo_kept = None;
      }
    }

    lost.iter().map(|p| p.number).collect()
  }

  fn handle_ack(
    &mut self,
    now_ns: f64,
    space: Space,
    ranges: &[(u64, u64)],
    delay_ns: f64,
    confirmed: bool,
    acked_history: &mut Vec<(u64, u64)>,
  ) -> Vec<u64> {
    let ack_largest = ranges[0].1;
    if space == Space::Data {
      self.undo_named(now_ns, ranges);
    }
    let sp = &mut self.spaces[space.index()];
    let raised = sp.largest_acked.is_none_or(|prev| ack_largest > prev);
    let in_ranges = |n: u64| ranges.iter().any(|&(lo, hi)| lo <= n && n <= hi);

    let acked_keys: Vec<u64> = sp.sent.keys().copied().filter(|&n| in_ranges(n)).collect();
    let quiet_hit = sp.quiet.filter(|&(qn, _)| in_ranges(qn));
    if acked_keys.is_empty() && quiet_hit.is_none() && !raised {
      return Vec::new();
    }
    sp.largest_acked = Some(sp.largest_acked.map_or(ack_largest, |p| p.max(ack_largest)));
    if quiet_hit.is_some() {
      sp.quiet = None;
    }
    acked_history.extend_from_slice(ranges);

    let mut newly_acked = Vec::new();
    for k in acked_keys {
      let p = sp.sent.remove(&k).unwrap();
      newly_acked.push(p);
    }

    let largest_sent = match newly_acked.iter().find(|p| p.number == ack_largest) {
      Some(p) => (!p.path_probe).then_some(p.sent_ns),
      None => quiet_hit
        .filter(|&(qn, _)| qn == ack_largest)
        .map(|(_, t)| t)
        .or_else(|| {
          (raised && space == Space::Data)
            .then(|| self.quiet_marks.when(ack_largest))
            .flatten()
        }),
    };
    let any_eliciting = newly_acked.iter().any(|p| p.eliciting);
    if let Some(sent_ns) = largest_sent
      && any_eliciting
    {
      self.update_rtt(now_ns, space, now_ns - sent_ns, delay_ns, confirmed);
    }

    let lost = self.detect_lost(now_ns, space, true, acked_history);

    for p in newly_acked {
      if p.in_flight {
        self.in_flight -= p.size;
        let used = self.most_in_flight.max(self.prev_most_in_flight);
        let paced_used = (self.paced || self.prev_paced) && !(self.dry || self.prev_dry);
        let underused = !paced_used
          && if self.cwnd_bc < self.ssthresh_bc {
            self.cwnd_bc >= used.saturating_mul(2)
          } else {
            !(self.window_limited || self.prev_window_limited)
          };
        if !self.app_limited && !underused && !self.recovery_start.is_some_and(|s| p.sent_ns <= s) {
          if self.cwnd < self.ssthresh {
            self.cwnd += p.size as f64;
          } else {
            self.cwnd += self.d * (p.size as f64) / self.cwnd;
          }
          if self.cwnd_bc < self.ssthresh_bc {
            self.cwnd_bc += p.size;
          } else {
            self.acked_bytes_bc += p.size;
            while self.acked_bytes_bc >= self.cwnd_bc {
              self.acked_bytes_bc -= self.cwnd_bc;
              self.cwnd_bc += INITIAL_DATAGRAM;
            }
          }
        }
      }
    }

    if space == Space::Handshake {
      self.hs_acked = true;
    }
    if !self.client || self.hs_acked || confirmed {
      self.pto_count = 0;
    }
    lost
  }

  fn deadline(&self, view: &View) -> Option<f64> {
    let mut best_loss: Option<f64> = None;
    for sp in &self.spaces {
      if let Some(at) = sp.loss_at {
        best_loss = Some(best_loss.map_or(at, |b| b.min(at)));
      }
    }
    if best_loss.is_some() {
      return best_loss;
    }
    if !view.may_send {
      return None;
    }
    let mult = f64::from(1u32 << u32::from(self.pto_count.min(16)));
    let base = (self.smoothed_rtt + (4.0 * self.rtt_var).max(MS as f64)) * mult;

    if !view.confirmed {
      // Divergence #5: unconfirmed clock includes waiting frames and client
      // anti-deadlock anchor.
      let mut best: Option<f64> = None;
      for (i, sp_enum) in [Space::Initial, Space::Handshake].into_iter().enumerate() {
        if !view.keys[i] {
          continue;
        }
        let sp = &self.spaces[sp_enum.index()];
        let anchor = if sp.eliciting_count() > 0 {
          sp.last_eliciting
        } else {
          view.waiting[i].map(|w| {
            let wn = w.as_nanos() as f64;
            sp.last_eliciting.map_or(wn, |l| l.max(wn))
          })
        };
        if let Some(a) = anchor {
          let due = a + base;
          best = Some(best.map_or(due, |b| b.min(due)));
        }
      }
      if best.is_some() {
        return best;
      }
      if view.client && !self.hs_acked && (view.keys[0] || view.keys[1]) {
        let mut a = view.heard.as_nanos() as f64;
        for sp in &self.spaces {
          if let Some(l) = sp.last_eliciting {
            a = a.max(l);
          }
        }
        return Some(a + base);
      }
      return None;
    }

    let data = &self.spaces[Space::Data.index()];
    if data.eliciting_count() > 0 {
      data
        .last_eliciting
        .map(|l| l + base + self.max_ack_delay_ns * mult)
    } else {
      None
    }
  }

  fn handle_deadline(
    &mut self,
    now_ns: f64,
    view: &View,
    acked_history: &[Vec<(u64, u64)>; 3],
  ) -> Vec<u64> {
    let mut best_loss: Option<(f64, Space)> = None;
    for space in Space::ALL {
      if let Some(at) = self.spaces[space.index()].loss_at
        && best_loss.is_none_or(|(b, _)| at < b)
      {
        best_loss = Some((at, space));
      }
    }
    if let Some((due, space)) = best_loss {
      if now_ns >= due {
        return self.detect_lost(now_ns, space, false, &acked_history[space.index()]);
      }
      return Vec::new();
    }
    if let Some(due) = self.deadline(view)
      && now_ns >= due
    {
      self.pto_count = self.pto_count.saturating_add(1);
    }
    Vec::new()
  }

  fn discard(&mut self, space: Space) {
    let sp = &mut self.spaces[space.index()];
    for p in sp.sent.values() {
      if p.in_flight {
        self.in_flight -= p.size;
      }
    }
    sp.sent.clear();
    sp.last_eliciting = None;
    sp.loss_at = None;
    sp.quiet = None;
    if space != Space::Data {
      sp.largest_acked = None;
      self.pto_count = 0;
    } else {
      self.quiet_marks.clear();
      self.undo_words = [(0, 0.0); 16];
      self.undo_first = 0;
      self.undo_kept = None;
    }
  }
}

#[test]
fn recovery_matches_rfc9002_model_over_10_000_histories() {
  let histories = if cfg!(miri) { 16 } else { 10_000 };

  for seed in 0..histories {
    let mut rng = Rng::new(seed ^ 0x9002_a00b_0000_1337);
    let client = rng.range(2) == 0;
    let limits = Limits::new()
      .with_congestion(CongestionAlgorithm::NewReno)
      .with_max_packets_in_flight(64)
      .with_max_items(256);

    let mut rec = Recovery::<u32>::new(client, limits);
    let mut model = Rfc9002Model::new(client, limits);

    let mut now_ns: u64 = 10 * MS;
    let mut confirmed = false;
    let mut keys = [true, true, true];
    let mut sent_nums: [Vec<u64>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    let mut acked_hist: [Vec<(u64, u64)>; 3] = [Vec::new(), Vec::new(), Vec::new()];

    let steps = if cfg!(miri) { 30 } else { 85 };
    for _ in 0..steps {
      now_ns += (1 + rng.range(25)) * MS;
      if !confirmed && rng.chance(0.08) {
        confirmed = true;
        if keys[0] {
          keys[0] = false;
          rec.discard(Space::Initial, |_, _| {});
          model.discard(Space::Initial);
          sent_nums[0].clear();
        }
        if keys[1] {
          keys[1] = false;
          rec.discard(Space::Handshake, |_, _| {});
          model.discard(Space::Handshake);
          sent_nums[1].clear();
        }
      }

      let space = if confirmed {
        Space::Data
      } else {
        match rng.range(3) {
          0 if keys[0] => Space::Initial,
          1 if keys[1] => Space::Handshake,
          _ => Space::Data,
        }
      };

      let view = View {
        client,
        confirmed,
        keys,
        waiting: [None, None],
        heard: Time::from_nanos(now_ns.saturating_sub(5 * MS)),
        may_send: true,
      };

      let roll = rng.range(100);
      if roll < 48 {
        if rng.chance(0.35) {
          match rec.room(Time::from_nanos(now_ns), space, confirmed) {
            Room::Full => {
              model.dry = true;
              model.app_limited = true;
            }
            Room::Pace(_) => {
              model.paced = true;
              model.app_limited = false;
            }
            Room::Window => {
              model.app_limited = false;
            }
            Room::Octets(_) => {}
          }
        }
        let eliciting = rng.chance(0.85);
        let info = Sent {
          size: if eliciting { 1200 } else { 40 },
          eliciting,
          padded: false,
          ecn: false,
          path_probe: eliciting && rng.chance(0.05),
        };
        if eliciting && rec.ring_packets_len(space) >= model.cap_pkts[space.index()] {
          // Divergence #4: probe eviction frees a slot without cutting window.
          let mut rec_lost = Vec::new();
          assert!(rec.probe(space, true, |pn, fate| {
            if fate == Fate::Lost {
              rec_lost.push(u64::from(pn));
            }
          }));
          let mod_lost = model.probe_evict(space);
          assert_eq!(rec_lost, mod_lost, "seed={seed} probe evict mismatch");
        }
        let pn = rec.next_packet_number(space);
        if eliciting {
          assert!(rec.item(space, pn as u32));
        }
        let got_pn = rec.sent(Time::from_nanos(now_ns), space, info);
        let mod_pn = model.sent(now_ns as f64, space, info, eliciting);
        assert_eq!(got_pn, mod_pn);
        sent_nums[space.index()].push(got_pn);
      } else if roll < 52 {
        rec.idle();
        model.dry = true;
        model.app_limited = true;
      } else if roll < 86 {
        let pool = &sent_nums[space.index()];
        if pool.is_empty() {
          continue;
        }
        let mut chosen = Vec::new();
        for &n in pool.iter().rev().take(12) {
          if rng.chance(0.45) {
            chosen.push(n);
          }
        }
        if chosen.is_empty() {
          chosen.push(*pool.last().unwrap());
        }
        let ranges = ranges_from_numbers(&chosen);
        let delay_ms = rng.range(40);
        let delay = Duration::from_millis(delay_ms);
        let ack_buf = encode_ack_buf(&ranges, Option::<EcnCounts>::None);
        let mut rec_lost = Vec::new();
        rec
          .handle_ack(
            Time::from_nanos(now_ns),
            space,
            &decode_ack_buf(&ack_buf),
            delay,
            confirmed,
            |pn, fate| {
              if fate == Fate::Lost {
                rec_lost.push(u64::from(pn));
              }
            },
          )
          .unwrap();
        let mod_lost = model.handle_ack(
          now_ns as f64,
          space,
          &ranges,
          (delay_ms * MS) as f64,
          confirmed,
          &mut acked_hist[space.index()],
        );
        rec_lost.sort_unstable();
        let mut mod_lost = mod_lost;
        mod_lost.sort_unstable();
        assert_eq!(
          rec_lost, mod_lost,
          "seed={seed} lost packets mismatch on ack in {space:?}"
        );
      } else if let Some(due) = rec.deadline(&view) {
        let fire_ns = model
          .deadline(&view)
          .map_or(due.as_nanos(), |m| due.as_nanos().max(m.ceil() as u64))
          .saturating_add(US);
        if fire_ns >= now_ns && fire_ns - now_ns <= 10_000 * MS {
          now_ns = fire_ns;
          let mut rec_lost = Vec::new();
          let _ = rec.handle_deadline(Time::from_nanos(now_ns), &view, |pn, fate| {
            if fate == Fate::Lost {
              rec_lost.push(u64::from(pn));
            }
          });
          let mut mod_lost = model.handle_deadline(now_ns as f64, &view, &acked_hist);
          rec_lost.sort_unstable();
          mod_lost.sort_unstable();
          assert_eq!(rec_lost, mod_lost, "seed={seed} loss-timer mismatch");
        }
      }

      // Check invariants after every step.
      assert_eq!(rec.in_flight(), model.in_flight, "seed={seed} in_flight");
      assert_eq!(rec.pto_count(), model.pto_count, "seed={seed} pto_count");
      let srtt_diff = (rec.rtt().as_nanos() as f64 - model.smoothed_rtt).abs();
      let var_diff = (rec.rtt_var().as_nanos() as f64 - model.rtt_var).abs();
      assert!(
        srtt_diff <= US as f64,
        "seed={seed} srtt diff {srtt_diff} ns > 1 us"
      );
      assert!(
        var_diff <= US as f64,
        "seed={seed} rtt_var diff {var_diff} ns > 1 us"
      );
      assert_eq!(
        rec.window(),
        model.cwnd_bc,
        "seed={seed} byte-counted cwnd mismatch"
      );
      let win_diff = (rec.window() as f64 - model.cwnd).abs();
      assert!(
        win_diff <= 1.5 * INITIAL_DATAGRAM as f64,
        "seed={seed} smooth cwnd diff {win_diff} > 1.5 datagrams (int={} flt={:.1})",
        rec.window(),
        model.cwnd
      );
      if confirmed {
        let rec_dl = rec.deadline(&view).map(|t| t.as_nanos() as f64);
        let mod_dl = model.deadline(&view);
        match (rec_dl, mod_dl) {
          (None, None) => {}
          (Some(r), Some(m)) => {
            let tol = (US as f64) * f64::from(1u32 << u32::from(rec.pto_count().min(10)));
            assert!(
              (r - m).abs() <= tol,
              "seed={seed} confirmed clock diff {} ns (tol {tol})",
              (r - m).abs()
            );
          }
          (r, m) => panic!("seed={seed} confirmed clock presence mismatch: rec={r:?} mod={m:?}"),
        }
      }
    }
  }
}
