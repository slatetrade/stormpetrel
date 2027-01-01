//! Second independent witness for QUIC loss recovery and NewReno congestion
//! control written plainly from RFC 9002 Appendices A and B.
//!
//! Layer A contains minimal reproducing tests for every catalogued divergence
//! (D1–D12) plus positive witnesses pinning agreement (RFC 9002 §7.3.1 CE on
//! ACK-only packets, RFC 9002 §7.6.2 ACK-only break in persistent congestion,
//! and padded non-eliciting packets). Layer B runs randomized differential
//! comparisons across Initial/Handshake/Data, multiple ACK-only packets, path
//! migrations (`new_path`), and per-packet ECN ECT(0)/CE feedback, continuing
//! step-by-step comparison behind ACK-only packets, behind `new_path`, and
//! across CE rises.

use core::time::Duration;
use std::{
  collections::{BTreeMap, BTreeSet},
  format,
  string::String,
  vec,
  vec::Vec,
};

use crate::{
  frame::EcnCounts,
  limits::{CongestionAlgorithm, Limits},
  received::Space,
  time::Time,
};

use super::{
  super::{Fate, INITIAL_DATAGRAM, Recovery, Room, Sent, View},
  MS, Rng, decode_ack_buf, encode_ack_buf, ranges_from_numbers,
};

// ── RFC 9002 Appendix A.2 & B.1 constants ────────────────────────────────────

const K_PACKET_THRESHOLD: u64 = 3;
const K_GRANULARITY_NS: u64 = MS;
const K_INITIAL_RTT_NS: u64 = 333 * MS;
const K_PERSISTENT_CONGESTION_THRESHOLD: u64 = 3;
const DEFAULT_MAX_ACK_DELAY_NS: u64 = 25 * MS;
const MAX_PTO_SHIFT: u32 = 16;

// ── RFC 9002 Appendix A.3 & B.2 verbatim state ───────────────────────────────

#[derive(Clone, Copy, Debug)]
struct VerbatimPacket {
  packet_number: u64,
  ack_eliciting: bool,
  in_flight: bool,
  current_path: bool,
  sent_bytes: u64,
  time_sent: u64,
  ecn: bool,
  path_probe: bool,
}

#[derive(Clone, Copy, Debug)]
struct FlightSample {
  time_sent: u64,
  in_flight: u64,
  cwnd: u64,
  srtt: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UtilizationVerdict {
  /// Window was definitely utilized within the latest RTT (RFC 9002 §7.8 / RFC 9438 §5.8).
  Utilized,
  /// Window was definitely underutilized across the recent two RTT-separated rounds.
  Underutilized,
  /// Straddles the 1-RTT..2-RTT phase boundary.
  Boundary,
}

#[derive(Clone, Debug)]
struct VerbatimSpace {
  sent_packets: BTreeMap<u64, VerbatimPacket>,
  next_packet_number: u64,
  largest_acked_packet: Option<u64>,
  time_of_last_ack_eliciting_packet: Option<u64>,
  loss_time: Option<u64>,
  in_flight_loss_time: Option<u64>,
  ecn_ect0_counter: u64,
  ecn_ce_counter: u64,
  deferred_current_ce: bool,
  acked_packets: BTreeSet<u64>,
}

impl VerbatimSpace {
  fn new() -> Self {
    Self {
      sent_packets: BTreeMap::new(),
      next_packet_number: 0,
      largest_acked_packet: None,
      time_of_last_ack_eliciting_packet: None,
      loss_time: None,
      in_flight_loss_time: None,
      ecn_ect0_counter: 0,
      ecn_ce_counter: 0,
      deferred_current_ce: false,
      acked_packets: BTreeSet::new(),
    }
  }

  fn has_ack_eliciting_in_flight(&self) -> bool {
    self.sent_packets.values().any(|p| p.ack_eliciting)
  }
}

/// Plain, slow implementation of RFC 9002 Appendices A and B.
#[derive(Clone, Debug)]
struct VerbatimRfc9002 {
  is_client: bool,
  max_datagram_size: u64,
  spaces: [VerbatimSpace; 3],
  latest_rtt: u64,
  smoothed_rtt: u64,
  rttvar: u64,
  min_rtt: u64,
  first_rtt_sample: Option<u64>,
  max_ack_delay: u64,
  pto_count: u8,
  handshake_acked: bool,
  handshake_confirmed: bool,
  // RFC 9002 Appendix B.2 congestion control state.
  bytes_in_flight: u64,
  // Verbatim Appendix B.5 window (`max_datagram_size * sent_bytes / cwnd`).
  cwnd_verbatim: u64,
  ssthresh_verbatim: u64,
  // Appendix B.5 byte-counting window (RFC 3465 §2.1, noted in Appendix B.5).
  cwnd_bc: u64,
  ssthresh_bc: u64,
  acked_bytes_bc: u64,
  // Chronological flight log for independent RFC 9002 §7.8 / RFC 9438 §5.8
  // utilization checks (does not copy `Recovery`'s rolling-round state).
  flight_log: Vec<FlightSample>,
  congestion_recovery_start_time: Option<u64>,
  app_limited: bool,
  // When true (Layer B), apply per-packet RFC 9000 §9.4 / §13.4.2.1 ECN
  // rules and retain old-path packets for item settlement / immediate expiry.
  guarded_mode: bool,
  // Last event timestamp for verbatim Appendix A.8 anti-deadlock anchor.
  last_event_time: u64,
}

impl VerbatimRfc9002 {
  fn new(is_client: bool) -> Self {
    let d = INITIAL_DATAGRAM;
    let init_w = (10 * d).min((2 * d).max(14_720));
    Self {
      is_client,
      max_datagram_size: d,
      spaces: [
        VerbatimSpace::new(),
        VerbatimSpace::new(),
        VerbatimSpace::new(),
      ],
      latest_rtt: 0,
      smoothed_rtt: K_INITIAL_RTT_NS,
      rttvar: K_INITIAL_RTT_NS / 2,
      min_rtt: u64::MAX,
      first_rtt_sample: None,
      max_ack_delay: DEFAULT_MAX_ACK_DELAY_NS,
      pto_count: 0,
      handshake_acked: false,
      handshake_confirmed: false,
      bytes_in_flight: 0,
      cwnd_verbatim: init_w,
      ssthresh_verbatim: u64::MAX,
      cwnd_bc: init_w,
      ssthresh_bc: u64::MAX,
      acked_bytes_bc: 0,
      flight_log: Vec::new(),
      congestion_recovery_start_time: None,
      app_limited: false,
      guarded_mode: false,
      last_event_time: 0,
    }
  }

  // RFC 9002 Appendix A.5 & B.4: OnPacketSent.
  fn on_packet_sent(&mut self, now: u64, space: Space, info: Sent) -> u64 {
    let cwnd = self.cwnd_bc;
    self.on_packet_sent_with_cwnd(now, space, info, cwnd)
  }

  fn on_packet_sent_with_cwnd(&mut self, now: u64, space: Space, info: Sent, cwnd: u64) -> u64 {
    self.last_event_time = self.last_event_time.max(now);
    let sp = &mut self.spaces[space.index()];
    let pn = sp.next_packet_number;
    sp.next_packet_number += 1;
    let in_flight = info.eliciting || info.padded;
    let sent_bytes = u64::from(info.size);

    sp.sent_packets.insert(
      pn,
      VerbatimPacket {
        packet_number: pn,
        ack_eliciting: info.eliciting,
        in_flight,
        current_path: true,
        sent_bytes,
        time_sent: now,
        ecn: info.ecn,
        path_probe: info.path_probe,
      },
    );
    if in_flight {
      if info.eliciting {
        sp.time_of_last_ack_eliciting_packet = Some(now);
      }
      self.bytes_in_flight += sent_bytes;
      self.flight_log.push(FlightSample {
        time_sent: now,
        in_flight: self.bytes_in_flight,
        cwnd,
        srtt: self.smoothed_rtt,
      });
    }
    pn
  }

  /// Independent RFC 9002 §7.8 and RFC 9438 §5.8 utilization judgment over the
  /// chronological flight log.
  fn rfc78_utilization(&self, w: u64, ssthresh: u64) -> UtilizationVerdict {
    let Some(last) = self.flight_log.last() else {
      return UtilizationVerdict::Underutilized;
    };
    let d = self.max_datagram_size;
    let saturated = |s: &FlightSample| {
      if w < ssthresh {
        s.in_flight.saturating_mul(2) > w
      } else {
        s.in_flight.saturating_add(d) > s.cwnd
      }
    };

    // Definitely utilized: the latest send or any send within one minimum RTT
    // of it saturated the window.
    if saturated(last) {
      return UtilizationVerdict::Utilized;
    }
    let mut min_srtt = last.srtt;
    for s in self.flight_log.iter().rev().skip(1) {
      min_srtt = min_srtt.min(s.srtt);
      if last.time_sent.saturating_sub(s.time_sent) >= min_srtt {
        break;
      }
      if saturated(s) {
        return UtilizationVerdict::Utilized;
      }
    }

    // Definitely underutilized: walking backward across two guaranteed RTT-wide
    // gaps finds no send that saturated the window.
    let mut rollovers = 0u8;
    let mut anchor_t = last.time_sent;
    let mut max_srtt = last.srtt;
    for s in self.flight_log.iter().rev() {
      max_srtt = max_srtt.max(s.srtt);
      if max_srtt > 0 && anchor_t.saturating_sub(s.time_sent) >= max_srtt {
        rollovers += 1;
        if rollovers >= 2 {
          break;
        }
        anchor_t = s.time_sent;
        max_srtt = s.srtt;
      }
      if saturated(s) {
        return UtilizationVerdict::Boundary;
      }
    }
    UtilizationVerdict::Underutilized
  }

  // RFC 9002 Appendix A.7: UpdateRtt (verbatim — subtracts ack_delay in all
  // spaces, capping by max_ack_delay only once handshake is confirmed).
  fn update_rtt(&mut self, now: u64, latest_rtt: u64, mut ack_delay: u64) {
    self.latest_rtt = latest_rtt;
    if self.first_rtt_sample.is_none() {
      self.min_rtt = latest_rtt;
      self.smoothed_rtt = latest_rtt;
      self.rttvar = latest_rtt / 2;
      self.first_rtt_sample = Some(now);
      return;
    }
    self.min_rtt = self.min_rtt.min(latest_rtt);
    if self.handshake_confirmed {
      ack_delay = ack_delay.min(self.max_ack_delay);
    }
    let adjusted_rtt = if latest_rtt >= self.min_rtt.saturating_add(ack_delay) {
      latest_rtt - ack_delay
    } else {
      latest_rtt
    };
    let diff = self.smoothed_rtt.abs_diff(adjusted_rtt);
    self.rttvar = ((u128::from(self.rttvar) * 3 + u128::from(diff)) / 4) as u64;
    self.smoothed_rtt = ((u128::from(self.smoothed_rtt) * 7 + u128::from(adjusted_rtt)) / 8) as u64;
  }

  // RFC 9002 Appendix B.6: InCongestionRecovery.
  fn in_congestion_recovery(&self, sent_time: u64) -> bool {
    self
      .congestion_recovery_start_time
      .is_some_and(|start| sent_time <= start)
  }

  // RFC 9002 Appendix B.6: OnCongestionEvent. Returns `true` when a new
  // congestion event fired (not already in recovery).
  fn on_congestion_event(&mut self, now: u64, sent_time: u64) -> bool {
    if self.in_congestion_recovery(sent_time) {
      return false;
    }
    self.congestion_recovery_start_time = Some(now);
    let min_w = 2 * self.max_datagram_size;
    self.ssthresh_verbatim = (self.cwnd_verbatim / 2).max(min_w);
    self.cwnd_verbatim = self.ssthresh_verbatim;
    self.ssthresh_bc = (self.cwnd_bc / 2).max(min_w);
    self.cwnd_bc = self.ssthresh_bc;
    self.acked_bytes_bc = 0;
    true
  }

  // RFC 9002 Appendix A.7: ProcessECN (verbatim).
  fn process_ecn(
    &mut self,
    now: u64,
    space: Space,
    ecn: Option<EcnCounts>,
    largest_sent_time: u64,
  ) -> bool {
    let Some(counts) = ecn else {
      return false;
    };
    let sp = &mut self.spaces[space.index()];
    sp.ecn_ect0_counter = counts.ect0();
    if counts.ecn_ce() > sp.ecn_ce_counter {
      sp.ecn_ce_counter = counts.ecn_ce();
      return self.on_congestion_event(now, largest_sent_time);
    }
    false
  }

  // RFC 9000 §9.4 & RFC 9002 §7.3.1: per-packet path-aware ECN CE handling
  // without copying `Recovery`'s 3-PTO window heuristic. Only CE marks on
  // current-path packets trigger a congestion response on the current path; an
  // undated current-path CE rise is deferred until a current-path packet
  // timestamp is available.
  fn process_ecn_rfc9000(
    &mut self,
    now: u64,
    space: Space,
    ecn: Option<EcnCounts>,
    current_path_ce_inc: bool,
    newest_current_sent: Option<u64>,
  ) -> bool {
    if let Some(counts) = ecn {
      let sp = &mut self.spaces[space.index()];
      sp.ecn_ect0_counter = counts.ect0();
      sp.ecn_ce_counter = counts.ecn_ce();
    }
    let pending = self.spaces[space.index()].deferred_current_ce || current_path_ce_inc;
    if !pending {
      return false;
    }
    if let Some(sent_time) = newest_current_sent {
      self.spaces[space.index()].deferred_current_ce = false;
      return self.on_congestion_event(now, sent_time);
    }
    self.spaces[space.index()].deferred_current_ce = true;
    false
  }

  // RFC 9002 Appendix A.10: InPersistentCongestion.
  fn in_persistent_congestion(&self, space: Space, lost_packets: &[VerbatimPacket]) -> bool {
    let Some(first_rtt) = self.first_rtt_sample else {
      return false;
    };
    let pto = self.smoothed_rtt + (4 * self.rttvar).max(K_GRANULARITY_NS) + self.max_ack_delay;
    let congestion_period = pto * K_PERSISTENT_CONGESTION_THRESHOLD;
    let sp = &self.spaces[space.index()];

    // Check every pair (a, b) of ack-eliciting, current-path, non-path-probe
    // lost packets sent after first_rtt with no acknowledged packet between them.
    let eligible: Vec<&VerbatimPacket> = lost_packets
      .iter()
      .filter(|p| p.ack_eliciting && p.current_path && !p.path_probe && p.time_sent > first_rtt)
      .collect();
    for (i, first) in eligible.iter().enumerate() {
      for last in &eligible[(i + 1)..] {
        let span = last.time_sent.saturating_sub(first.time_sent);
        if span <= congestion_period {
          continue;
        }
        let any_acked_between = sp
          .acked_packets
          .range((first.packet_number + 1)..last.packet_number)
          .next()
          .is_some();
        if !any_acked_between {
          return true;
        }
      }
    }
    false
  }

  // RFC 9002 Appendix B.7: OnPacketsLost. Returns `(persistent, cc_event)`.
  fn on_packets_lost(
    &mut self,
    now: u64,
    space: Space,
    lost_packets: &[VerbatimPacket],
  ) -> (bool, bool) {
    let mut largest_cc_sent_time: Option<u64> = None;
    for p in lost_packets {
      if p.in_flight {
        self.bytes_in_flight -= p.sent_bytes;
        if !p.path_probe {
          largest_cc_sent_time =
            Some(largest_cc_sent_time.map_or(p.time_sent, |prev| prev.max(p.time_sent)));
        }
      }
    }
    let cc_event = if let Some(sent_time) = largest_cc_sent_time {
      self.on_congestion_event(now, sent_time)
    } else {
      false
    };
    if self.in_persistent_congestion(space, lost_packets) {
      let min_w = 2 * self.max_datagram_size;
      self.cwnd_verbatim = min_w;
      self.cwnd_bc = min_w;
      self.acked_bytes_bc = 0;
      self.congestion_recovery_start_time = None;
      return (true, cc_event);
    }
    (false, cc_event)
  }

  // RFC 9002 Appendix B.5: OnPacketsAcked.
  fn on_packets_acked(&mut self, acked_packets: &[VerbatimPacket]) {
    for p in acked_packets {
      if !p.in_flight {
        continue;
      }
      self.bytes_in_flight -= p.sent_bytes;
      if self.app_limited || self.in_congestion_recovery(p.time_sent) {
        continue;
      }
      // Verbatim Appendix B.5 formula.
      if self.cwnd_verbatim < self.ssthresh_verbatim {
        self.cwnd_verbatim += p.sent_bytes;
      } else {
        self.cwnd_verbatim += (self.max_datagram_size * p.sent_bytes) / self.cwnd_verbatim;
      }
      // RFC 3465 byte-counting form (noted in Appendix B.5).
      if self.cwnd_bc < self.ssthresh_bc {
        self.cwnd_bc += p.sent_bytes;
      } else {
        self.acked_bytes_bc += p.sent_bytes;
        while self.acked_bytes_bc >= self.cwnd_bc {
          self.acked_bytes_bc -= self.cwnd_bc;
          self.cwnd_bc += self.max_datagram_size;
        }
      }
    }
  }

  // RFC 9002 Appendix A.10: DetectAndRemoveLostPackets.
  // Returns `(lost_packets, persistent, cc_event)`.
  fn detect_and_remove_lost_packets(
    &mut self,
    now: u64,
    space: Space,
  ) -> (Vec<VerbatimPacket>, bool, bool) {
    let sp = &mut self.spaces[space.index()];
    sp.loss_time = None;
    sp.in_flight_loss_time = None;
    let Some(largest_acked) = sp.largest_acked_packet else {
      return (Vec::new(), false, false);
    };
    let loss_delay = ((u128::from(self.latest_rtt.max(self.smoothed_rtt)) * 9) / 8)
      .max(u128::from(K_GRANULARITY_NS)) as u64;

    let mut lost_packets = Vec::new();
    let candidates: Vec<u64> = sp
      .sent_packets
      .keys()
      .copied()
      .filter(|&pn| pn <= largest_acked)
      .collect();
    for pn in candidates {
      let pkt = sp.sent_packets[&pn];
      let is_late =
        (self.guarded_mode && !pkt.current_path) || now.saturating_sub(pkt.time_sent) >= loss_delay;
      if is_late || largest_acked >= pn + K_PACKET_THRESHOLD {
        sp.sent_packets.remove(&pn);
        lost_packets.push(pkt);
      } else {
        let t = pkt.time_sent + loss_delay;
        sp.loss_time = Some(sp.loss_time.map_or(t, |prev| prev.min(t)));
        if pkt.in_flight {
          sp.in_flight_loss_time = Some(sp.in_flight_loss_time.map_or(t, |prev| prev.min(t)));
        }
      }
    }
    let (persistent, cc_event) = if !lost_packets.is_empty() {
      self.on_packets_lost(now, space, &lost_packets)
    } else {
      (false, false)
    };
    (lost_packets, persistent, cc_event)
  }

  // RFC 9002 Appendix A.7: OnAckReceived (Layer A convenience wrapper).
  fn on_ack_received(
    &mut self,
    now: u64,
    space: Space,
    ranges: &[(u64, u64)],
    ack_delay: u64,
    ecn: Option<EcnCounts>,
    confirmed: bool,
  ) -> (Vec<VerbatimPacket>, bool) {
    let (lost, pc, _, _) =
      self.on_ack_received_ex(now, space, ranges, ack_delay, ecn, confirmed, false);
    (lost, pc)
  }

  // RFC 9002 Appendix A.7: OnAckReceived returning
  // `(lost_packets, persistent_congestion, cc_event, newly_acked)`.
  #[allow(clippy::too_many_arguments)]
  fn on_ack_received_ex(
    &mut self,
    now: u64,
    space: Space,
    ranges: &[(u64, u64)],
    ack_delay: u64,
    ecn: Option<EcnCounts>,
    confirmed: bool,
    current_path_ce_inc: bool,
  ) -> (Vec<VerbatimPacket>, bool, bool, Vec<VerbatimPacket>) {
    self.last_event_time = self.last_event_time.max(now);
    self.handshake_confirmed = confirmed;
    let ack_largest = ranges[0].1;

    let sp = &mut self.spaces[space.index()];
    let prev_largest = sp.largest_acked_packet;
    let raised = prev_largest.is_none_or(|p| ack_largest > p);
    sp.largest_acked_packet = Some(prev_largest.map_or(ack_largest, |p| p.max(ack_largest)));

    let in_ranges = |pn: u64| ranges.iter().any(|&(lo, hi)| (lo..=hi).contains(&pn));
    let keys: Vec<u64> = sp
      .sent_packets
      .keys()
      .copied()
      .filter(|&pn| in_ranges(pn))
      .collect();

    if keys.is_empty() {
      let mut cc_event = false;
      if self.guarded_mode && raised {
        cc_event |= self.process_ecn_rfc9000(now, space, ecn, current_path_ce_inc, None);
      }
      if raised {
        let (lost, pc, loss_cc) = self.detect_and_remove_lost_packets(now, space);
        cc_event |= loss_cc;
        if self.guarded_mode {
          if space == Space::Handshake {
            self.handshake_acked = true;
          }
          if self.peer_completed_address_validation() {
            self.pto_count = 0;
          }
        }
        return (lost, pc, cc_event, Vec::new());
      }
      return (Vec::new(), false, cc_event, Vec::new());
    }

    let mut newly_acked = Vec::with_capacity(keys.len());
    for k in keys {
      let p = sp.sent_packets.remove(&k).expect("key exists");
      sp.acked_packets.insert(k);
      newly_acked.push(p);
    }

    let largest_newly_acked = newly_acked.iter().find(|p| p.packet_number == ack_largest);
    let includes_eliciting = newly_acked.iter().any(|p| p.ack_eliciting);
    if let Some(largest_pkt) = largest_newly_acked
      && largest_pkt.current_path
      && includes_eliciting
    {
      let latest_rtt = now.saturating_sub(largest_pkt.time_sent);
      self.update_rtt(now, latest_rtt, ack_delay);
    }

    let newest_current_sent = newly_acked
      .iter()
      .filter(|p| p.current_path)
      .map(|p| p.time_sent)
      .max();
    let ecn_cc = if self.guarded_mode {
      if raised {
        self.process_ecn_rfc9000(now, space, ecn, current_path_ce_inc, newest_current_sent)
      } else {
        false
      }
    } else if let Some(largest_pkt) = largest_newly_acked {
      self.process_ecn(now, space, ecn, largest_pkt.time_sent)
    } else if let Some(newest) = newly_acked.last() {
      self.process_ecn(now, space, ecn, newest.time_sent)
    } else {
      false
    };

    let (lost_packets, persistent, loss_cc) = self.detect_and_remove_lost_packets(now, space);
    self.on_packets_acked(&newly_acked);

    if space == Space::Handshake {
      self.handshake_acked = true;
    }
    if self.peer_completed_address_validation() {
      self.pto_count = 0;
    }
    (lost_packets, persistent, ecn_cc || loss_cc, newly_acked)
  }

  // RFC 9002 Appendix A.8: PeerCompletedAddressValidation.
  fn peer_completed_address_validation(&self) -> bool {
    if !self.is_client {
      return true;
    }
    self.handshake_acked || self.handshake_confirmed
  }

  // RFC 9002 Appendix A.8: GetLossTimeAndSpace.
  fn get_loss_time_and_space(&self) -> Option<(u64, Space)> {
    let mut best: Option<(u64, Space)> = None;
    for space in Space::ALL {
      if let Some(t) = self.spaces[space.index()].loss_time
        && best.is_none_or(|(b, _)| t < b)
      {
        best = Some((t, space));
      }
    }
    best
  }

  // RFC 9002 Appendix A.8: GetPtoTimeAndSpace.
  fn get_pto_time_and_space(&self, view: &View) -> Option<(u64, Space)> {
    if !view.may_send {
      return None;
    }
    let mult = 1u64 << u32::from(self.pto_count).min(MAX_PTO_SHIFT);
    let base_duration = (self.smoothed_rtt + (4 * self.rttvar).max(K_GRANULARITY_NS)) * mult;

    let any_eliciting = self
      .spaces
      .iter()
      .any(VerbatimSpace::has_ack_eliciting_in_flight);
    if !any_eliciting {
      if self.peer_completed_address_validation() {
        return None;
      }
      if view.keys[Space::Handshake.index()] {
        return Some((self.last_event_time + base_duration, Space::Handshake));
      }
      if view.keys[Space::Initial.index()] {
        return Some((self.last_event_time + base_duration, Space::Initial));
      }
      return None;
    }

    let mut pto_timeout: Option<(u64, Space)> = None;
    for space in Space::ALL {
      let sp = &self.spaces[space.index()];
      if !sp.has_ack_eliciting_in_flight() {
        continue;
      }
      let mut duration = base_duration;
      if space == Space::Data {
        if !view.confirmed {
          return pto_timeout;
        }
        duration += self.max_ack_delay * mult;
      }
      if let Some(last) = sp.time_of_last_ack_eliciting_packet {
        let t = last + duration;
        if pto_timeout.is_none_or(|(best, _)| t < best) {
          pto_timeout = Some((t, space));
        }
      }
    }
    pto_timeout
  }

  // RFC 9002 Appendix A.8: SetLossDetectionTimer (returns current timer value).
  fn loss_detection_timer(&self, view: &View) -> Option<u64> {
    if let Some((t, _)) = self.get_loss_time_and_space() {
      return Some(t);
    }
    self.get_pto_time_and_space(view).map(|(t, _)| t)
  }

  // In-flight-only loss timer (excludes non-in-flight ACK-only packets, D2d),
  // using each space's stored deadline from `detect_and_remove_lost_packets`.
  fn in_flight_loss_time_and_space(&self) -> Option<(u64, Space)> {
    let mut best: Option<(u64, Space)> = None;
    for space in Space::ALL {
      if let Some(t) = self.spaces[space.index()].in_flight_loss_time
        && best.is_none_or(|(b, _)| t < b)
      {
        best = Some((t, space));
      }
    }
    best
  }

  fn in_flight_loss_detection_timer(&self, view: &View) -> Option<u64> {
    if let Some((t, _)) = self.in_flight_loss_time_and_space() {
      return Some(t);
    }
    self.get_pto_time_and_space(view).map(|(t, _)| t)
  }

  // RFC 9002 Appendix A.9: OnLossDetectionTimeout (in-flight variant for Layer B
  // that ignores non-in-flight ACK-only loss timers, D2d).
  fn on_in_flight_loss_detection_timeout(
    &mut self,
    now: u64,
    view: &View,
  ) -> (Vec<VerbatimPacket>, bool, bool) {
    self.last_event_time = self.last_event_time.max(now);
    self.handshake_confirmed = view.confirmed;
    if let Some((due, space)) = self.in_flight_loss_time_and_space() {
      if now >= due {
        return self.detect_and_remove_lost_packets(now, space);
      }
      return (Vec::new(), false, false);
    }
    // Expire any stale ACK-only loss_time before firing PTO so D2d never
    // suppresses a PTO that Recovery fires.
    let loss_delay = ((u128::from(self.latest_rtt.max(self.smoothed_rtt)) * 9) / 8)
      .max(u128::from(K_GRANULARITY_NS)) as u64;
    for sp in &mut self.spaces {
      if let Some(largest) = sp.largest_acked_packet {
        let drop_pns: Vec<u64> = sp
          .sent_packets
          .iter()
          .filter(|&(&pn, p)| {
            !p.in_flight
              && pn <= largest
              && (now.saturating_sub(p.time_sent) >= loss_delay
                || largest >= pn + K_PACKET_THRESHOLD)
          })
          .map(|(&pn, _)| pn)
          .collect();
        for pn in drop_pns {
          sp.sent_packets.remove(&pn);
        }
        sp.loss_time = None;
      }
    }
    if let Some((due, _space)) = self.get_pto_time_and_space(view)
      && now >= due
    {
      self.pto_count = self.pto_count.saturating_add(1);
    }
    (Vec::new(), false, false)
  }

  // RFC 9002 Appendix A.11: OnPacketNumberSpaceDiscarded.
  fn on_space_discarded(&mut self, space: Space) {
    let sp = &mut self.spaces[space.index()];
    for p in sp.sent_packets.values() {
      if p.in_flight {
        self.bytes_in_flight -= p.sent_bytes;
      }
    }
    sp.sent_packets.clear();
    sp.time_of_last_ack_eliciting_packet = None;
    sp.loss_time = None;
    sp.in_flight_loss_time = None;
    sp.deferred_current_ce = false;
    if space != Space::Data {
      sp.largest_acked_packet = None;
      self.pto_count = 0;
    }
  }

  // RFC 9000 §9.4: path migration resets RTT, congestion controller, PTO, and
  // bytes_in_flight for the new path.
  fn on_new_path(&mut self) {
    let d = self.max_datagram_size;
    let init_w = (10 * d).min((2 * d).max(14_720));
    self.bytes_in_flight = 0;
    self.latest_rtt = 0;
    self.smoothed_rtt = K_INITIAL_RTT_NS;
    self.rttvar = K_INITIAL_RTT_NS / 2;
    self.min_rtt = u64::MAX;
    self.first_rtt_sample = None;
    self.pto_count = 0;
    self.cwnd_verbatim = init_w;
    self.ssthresh_verbatim = u64::MAX;
    self.cwnd_bc = init_w;
    self.ssthresh_bc = u64::MAX;
    self.acked_bytes_bc = 0;
    self.flight_log.clear();
    self.congestion_recovery_start_time = None;
    self.app_limited = false;
    if self.guarded_mode {
      let last_now = self.last_event_time;
      for sp in &mut self.spaces {
        sp.deferred_current_ce = false;
        sp.sent_packets
          .retain(|_, p| p.in_flight || !p.current_path);
        for p in sp.sent_packets.values_mut() {
          p.current_path = false;
          p.in_flight = false;
        }
        if sp.in_flight_loss_time.is_some() {
          sp.in_flight_loss_time = Some(last_now);
          sp.loss_time = Some(last_now);
        } else {
          sp.loss_time = None;
        }
      }
    } else {
      for sp in &mut self.spaces {
        sp.deferred_current_ce = false;
        sp.sent_packets.clear();
        sp.time_of_last_ack_eliciting_packet = None;
        sp.loss_time = None;
        sp.in_flight_loss_time = None;
      }
    }
  }
}

fn lost_in_flight_pns(pkts: &[VerbatimPacket]) -> Vec<u64> {
  let mut out: Vec<u64> = pkts
    .iter()
    .filter(|p| p.in_flight || !p.current_path)
    .map(|p| p.packet_number)
    .collect();
  out.sort_unstable();
  out
}

fn confirmed_view(now_ns: u64, client: bool) -> View {
  View {
    client,
    confirmed: true,
    keys: [false, false, true],
    waiting: [None, None],
    heard: Time::from_nanos(now_ns),
    may_send: true,
  }
}

// ── Layer A: Minimal reproducing tests for every catalogued divergence ───────

/// D1: Initial ACK with non-zero ack_delay.
/// Verbatim Appendix A.7 subtracts `ack_delay` in Initial; `Recovery` ignores
/// `ack_delay` in Initial (`Duration::ZERO`, per RFC 9002 §5.3).
#[test]
fn witness_d1_initial_ack_delay() {
  let limits = Limits::new().with_congestion(CongestionAlgorithm::NewReno);
  let mut rec = Recovery::<u32>::new(true, limits);
  let mut model = VerbatimRfc9002::new(true);

  let info = Sent {
    size: 1200,
    eliciting: true,
    padded: true,
    ecn: false,
    path_probe: false,
  };
  assert!(rec.item(Space::Initial, 0));
  let p0 = rec.sent(Time::from_nanos(0), Space::Initial, info);
  assert_eq!(p0, model.on_packet_sent(0, Space::Initial, info));
  assert!(rec.item(Space::Initial, 1));
  let p1 = rec.sent(Time::from_nanos(10 * MS), Space::Initial, info);
  assert_eq!(p1, model.on_packet_sent(10 * MS, Space::Initial, info));

  // First sample establishes min_rtt = 20 ms.
  let ack0 = encode_ack_buf(&[(0, 0)], None);
  rec
    .handle_ack(
      Time::from_nanos(20 * MS),
      Space::Initial,
      &decode_ack_buf(&ack0),
      Duration::ZERO,
      false,
      |_, _| {},
    )
    .unwrap();
  model.on_ack_received(20 * MS, Space::Initial, &[(0, 0)], 0, None, false);
  assert_eq!(rec.rtt().as_nanos() as u64, model.smoothed_rtt);

  // Second Initial ACK has latest_rtt = 50 ms and peer-reported ack_delay = 20 ms.
  let ack1 = encode_ack_buf(&[(1, 1)], None);
  rec
    .handle_ack(
      Time::from_nanos(60 * MS),
      Space::Initial,
      &decode_ack_buf(&ack1),
      Duration::from_millis(20),
      false,
      |_, _| {},
    )
    .unwrap();
  model.on_ack_received(60 * MS, Space::Initial, &[(1, 1)], 20 * MS, None, false);

  // Recovery ignores ack_delay in Initial (adjusted = 50 ms -> srtt = 23.75 ms);
  // verbatim Appendix A.7 subtracts 20 ms (adjusted = 30 ms -> srtt = 21.25 ms).
  assert_eq!(rec.rtt(), Duration::from_micros(23_750));
  assert_eq!(model.smoothed_rtt, 21_250_000);
}

/// D2a: Two ACK-only packets in flight; ACK acknowledges the first one alongside
/// an earlier eliciting packet.
/// With `QuietMarks` in Data space, `Recovery` retains spaced timestamps for
/// earlier ACK-only packets and samples RTT = 20 ms just like verbatim
/// Appendix A.7 (even after `pn 2` overwrote the single `quiet` slot).
#[test]
fn witness_d2a_two_ack_only_packets_overwrite_quiet() {
  let limits = Limits::new().with_congestion(CongestionAlgorithm::NewReno);
  let mut rec = Recovery::<u32>::new(true, limits);
  let mut model = VerbatimRfc9002::new(true);

  let data = Sent {
    size: 1200,
    eliciting: true,
    padded: false,
    ecn: false,
    path_probe: false,
  };
  let ack_only = Sent {
    size: 40,
    eliciting: false,
    padded: false,
    ecn: false,
    path_probe: false,
  };

  assert!(rec.item(Space::Data, 0));
  assert_eq!(
    rec.sent(Time::from_nanos(10 * MS), Space::Data, data),
    model.on_packet_sent(10 * MS, Space::Data, data)
  );
  // Two ACK-only packets (pn 1, pn 2).
  assert_eq!(
    rec.sent(Time::from_nanos(20 * MS), Space::Data, ack_only),
    model.on_packet_sent(20 * MS, Space::Data, ack_only)
  );
  assert_eq!(
    rec.sent(Time::from_nanos(25 * MS), Space::Data, ack_only),
    model.on_packet_sent(25 * MS, Space::Data, ack_only)
  );

  // ACK {0, 1} at t = 40 ms: largest_acked = 1 is ACK-only, and {0, 1} includes
  // eliciting pn 0.
  let ack = encode_ack_buf(&[(0, 1)], None);
  rec
    .handle_ack(
      Time::from_nanos(40 * MS),
      Space::Data,
      &decode_ack_buf(&ack),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  model.on_ack_received(40 * MS, Space::Data, &[(0, 1)], 0, None, true);

  // Both verbatim Appendix A.7 and Recovery (via QuietMarks) sample 20 ms.
  assert_eq!(model.smoothed_rtt, 20 * MS);
  assert_eq!(rec.rtt(), Duration::from_millis(20));
}

/// D2b: Late ACK acknowledging only the stored `quiet` (ACK-only) packet when
/// `largest_acked` already sits higher.
/// Both verbatim Appendix A.7 and `Recovery` treat the newly acknowledged
/// `quiet` packet as non-empty, run time-based loss detection (declaring pn 0
/// lost), and reset `pto_count = 0`.
#[test]
fn witness_d2b_late_ack_of_quiet_packet_alone() {
  let limits = Limits::new().with_congestion(CongestionAlgorithm::NewReno);
  let mut rec = Recovery::<u32>::new(true, limits);
  let mut model = VerbatimRfc9002::new(true);

  let data = Sent {
    size: 1200,
    eliciting: true,
    padded: false,
    ecn: false,
    path_probe: false,
  };
  let ack_only = Sent {
    size: 40,
    eliciting: false,
    padded: false,
    ecn: false,
    path_probe: false,
  };

  assert!(rec.item(Space::Data, 0));
  rec.sent(Time::from_nanos(17 * MS), Space::Data, data);
  model.on_packet_sent(17 * MS, Space::Data, data);
  rec.sent(Time::from_nanos(17_500_000), Space::Data, ack_only);
  model.on_packet_sent(17_500_000, Space::Data, ack_only);
  assert!(rec.item(Space::Data, 2));
  rec.sent(Time::from_nanos(18 * MS), Space::Data, data);
  model.on_packet_sent(18 * MS, Space::Data, data);

  // ACK {2} at t = 28 ms: RTT = 10 ms, loss_delay = 11.25 ms; pn 0 age = 11 ms < 11.25 ms.
  let ack2 = encode_ack_buf(&[(2, 2)], None);
  let mut r_lost = Vec::new();
  rec
    .handle_ack(
      Time::from_nanos(28 * MS),
      Space::Data,
      &decode_ack_buf(&ack2),
      Duration::ZERO,
      true,
      |pn, f| {
        if f == Fate::Lost {
          r_lost.push(u64::from(pn));
        }
      },
    )
    .unwrap();
  let (m_lost_raw, _) = model.on_ack_received(28 * MS, Space::Data, &[(2, 2)], 0, None, true);
  let m_lost = lost_in_flight_pns(&m_lost_raw);
  assert!(r_lost.is_empty() && m_lost.is_empty());

  // At t = 30 ms (pn 0 age = 13 ms >= 11.25 ms), late ACK {1} arrives alone.
  let ack1 = encode_ack_buf(&[(1, 1)], None);
  rec
    .handle_ack(
      Time::from_nanos(30 * MS),
      Space::Data,
      &decode_ack_buf(&ack1),
      Duration::ZERO,
      true,
      |pn, f| {
        if f == Fate::Lost {
          r_lost.push(u64::from(pn));
        }
      },
    )
    .unwrap();
  let (m_lost_raw, _) = model.on_ack_received(30 * MS, Space::Data, &[(1, 1)], 0, None, true);
  let m_lost = lost_in_flight_pns(&m_lost_raw);

  // Both verbatim Appendix A.7 and Recovery declare pn 0 lost now.
  assert_eq!(m_lost, vec![0]);
  assert_eq!(r_lost, vec![0]);
  assert_eq!(model.bytes_in_flight, 0);
  assert_eq!(rec.in_flight(), 0);
}

/// D2c (now agreement): An acknowledged ACK-only packet sitting between two
/// lost eliciting packets separated by more than 3 * PTO breaks persistent
/// congestion in both verbatim RFC 9002 §7.6.2 and `Recovery` (both when the
/// ACK-only packet was acknowledged in an earlier ACK and in the same ACK).
#[test]
fn witness_d2c_acked_ack_only_packet_in_persistent_congestion_gap() {
  let limits = Limits::new().with_congestion(CongestionAlgorithm::NewReno);
  let mut rec = Recovery::<u32>::new(true, limits);
  let mut model = VerbatimRfc9002::new(true);

  let data = Sent {
    size: 1200,
    eliciting: true,
    padded: false,
    ecn: false,
    path_probe: false,
  };
  let ack_only = Sent {
    size: 40,
    eliciting: false,
    padded: false,
    ecn: false,
    path_probe: false,
  };

  // Establish first RTT sample = 10 ms at t = 10 ms -> 3 * PTO = 165 ms.
  assert!(rec.item(Space::Data, 0));
  rec.sent(Time::from_nanos(0), Space::Data, data);
  model.on_packet_sent(0, Space::Data, data);
  let ack0 = encode_ack_buf(&[(0, 0)], None);
  rec
    .handle_ack(
      Time::from_nanos(10 * MS),
      Space::Data,
      &decode_ack_buf(&ack0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  model.on_ack_received(10 * MS, Space::Data, &[(0, 0)], 0, None, true);

  // Send pn 1 (eliciting, t = 20 ms) and pn 2 (ACK-only, t = 22 ms), then ACK
  // pn 2 at t = 25 ms while pn 1 is still below loss_delay (5 ms < 11.25 ms).
  assert!(rec.item(Space::Data, 1));
  rec.sent(Time::from_nanos(20 * MS), Space::Data, data);
  model.on_packet_sent(20 * MS, Space::Data, data);
  rec.sent(Time::from_nanos(22 * MS), Space::Data, ack_only);
  model.on_packet_sent(22 * MS, Space::Data, ack_only);

  let ack2 = encode_ack_buf(&[(2, 2)], None);
  rec
    .handle_ack(
      Time::from_nanos(25 * MS),
      Space::Data,
      &decode_ack_buf(&ack2),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  model.on_ack_received(25 * MS, Space::Data, &[(2, 2)], 0, None, true);

  // Send pn 3 (eliciting, t = 300 ms, span 280 ms > 150 ms) and pn 4..=6.
  for (pn, t) in [
    (3u32, 300 * MS),
    (4, 301 * MS),
    (5, 302 * MS),
    (6, 303 * MS),
  ] {
    assert!(rec.item(Space::Data, pn));
    rec.sent(Time::from_nanos(t), Space::Data, data);
    model.on_packet_sent(t, Space::Data, data);
  }

  // ACK {6} at t = 313 ms loses both pn 1 and pn 3 in the same batch.
  let ack6 = encode_ack_buf(&[(6, 6)], None);
  rec
    .handle_ack(
      Time::from_nanos(313 * MS),
      Space::Data,
      &decode_ack_buf(&ack6),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  let (_, m_pc) = model.on_ack_received(313 * MS, Space::Data, &[(6, 6)], 0, None, true);

  // Both verbatim RFC 9002 and Recovery see pn 2 was acked between pn 1 and
  // pn 3, so neither triggers persistent congestion (both halve cwnd).
  assert!(!m_pc);
  assert!(rec.recovery_start().is_some());
  assert_eq!(
    model.rfc78_utilization(6_000, 6_000),
    UtilizationVerdict::Underutilized
  );
  assert_eq!(rec.window(), 6_000);
  assert_eq!(model.cwnd_bc, 6_600);
}

/// D2d: Unacked ACK-only packet sitting below `largest_acked` within
/// `kPacketThreshold` (found by the randomized witness shrinker on seed 91).
/// Verbatim RFC 9002 Appendix A.10 sets `loss_time` on the non-in-flight
/// ACK-only packet (waking up early solely to discard it), whereas `Recovery`
/// omits ACK-only packets from `sp.packets` and arms `loss_at` only on the
/// next in-flight packet (`pn 1`, 30 ms later).
#[test]
fn witness_d2d_unacked_ack_only_packet_loss_timer() {
  let limits = Limits::new().with_congestion(CongestionAlgorithm::NewReno);
  let mut rec = Recovery::<u32>::new(true, limits);
  let mut model = VerbatimRfc9002::new(true);

  let data = Sent {
    size: 1200,
    eliciting: true,
    padded: false,
    ecn: false,
    path_probe: false,
  };
  let ack_only = Sent {
    size: 40,
    eliciting: false,
    padded: false,
    ecn: false,
    path_probe: false,
  };

  // pn 0 (ACK-only) at 100 ms, pn 1 (eliciting) at 130 ms, pn 2 (eliciting) at 135 ms.
  rec.sent(Time::from_nanos(100 * MS), Space::Data, ack_only);
  model.on_packet_sent(100 * MS, Space::Data, ack_only);
  assert!(rec.item(Space::Data, 1));
  rec.sent(Time::from_nanos(130 * MS), Space::Data, data);
  model.on_packet_sent(130 * MS, Space::Data, data);
  assert!(rec.item(Space::Data, 2));
  rec.sent(Time::from_nanos(135 * MS), Space::Data, data);
  model.on_packet_sent(135 * MS, Space::Data, data);

  // ACK {2} at 635 ms -> latest_rtt = 500 ms, loss_delay = 562.5 ms;
  // pn 0 age = 535 ms < 562.5 ms and pn 1 age = 505 ms < 562.5 ms.
  let ack2 = encode_ack_buf(&[(2, 2)], None);
  rec
    .handle_ack(
      Time::from_nanos(635 * MS),
      Space::Data,
      &decode_ack_buf(&ack2),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  model.on_ack_received(635 * MS, Space::Data, &[(2, 2)], 0, None, true);

  let view = confirmed_view(635 * MS, true);
  // Verbatim Appendix A.10 sets loss_time = 100 + 562.5 = 662.5 ms (on pn 0);
  // Recovery skips ACK-only pn 0 and sets loss_at = 130 + 562.5 = 692.5 ms (on pn 1).
  assert_eq!(model.loss_detection_timer(&view), Some(662_500_000));
  assert_eq!(rec.deadline(&view), Some(Time::from_nanos(692_500_000)));
}

/// D3a: Persistent congestion triggered on a loss timer (`OnLossDetectionTimeout`)
/// when uncapped `ack_delay` before handshake confirmation keeps `srtt`/`rttvar`
/// small while raising `latest_rtt` (and thus `loss_delay`) above `3 * PTO`.
/// Verbatim Appendix A.9/A.10 runs `InPersistentCongestion` inside `OnPacketsLost`
/// on loss-timer expiry (`cwnd = 2 * d`); `Recovery::expire_loss_timer` passes
/// `check_persistent = false` and only halves `cwnd`.
#[test]
fn witness_d3a_persistent_congestion_on_loss_timer() {
  let limits = Limits::new().with_congestion(CongestionAlgorithm::NewReno);
  let mut rec = Recovery::<u32>::new(true, limits);
  let mut model = VerbatimRfc9002::new(true);
  let data = Sent {
    size: 1200,
    eliciting: true,
    padded: false,
    ecn: false,
    path_probe: false,
  };

  // Six 10 ms RTT samples converge srtt = 10 ms and shrink rttvar below 1.2 ms
  // so 3 * PTO ~ 120 ms (first_rtt_sample = 10 ms).
  for i in 0..6u32 {
    let t_send = u64::from(i) * 15 * MS;
    assert!(rec.item(Space::Data, i));
    rec.sent(Time::from_nanos(t_send), Space::Data, data);
    model.on_packet_sent(t_send, Space::Data, data);
    let ack = encode_ack_buf(&[(u64::from(i), u64::from(i))], None);
    let t_ack = t_send + 10 * MS;
    rec
      .handle_ack(
        Time::from_nanos(t_ack),
        Space::Data,
        &decode_ack_buf(&ack),
        Duration::ZERO,
        false,
        |_, _| {},
      )
      .unwrap();
    model.on_ack_received(
      t_ack,
      Space::Data,
      &[(u64::from(i), u64::from(i))],
      0,
      None,
      false,
    );
  }
  assert_eq!(
    model.rfc78_utilization(12_000, u64::MAX),
    UtilizationVerdict::Underutilized
  );
  assert_eq!(rec.window(), 12_000);

  // Send pn 6 at t = 100 ms, pn 7 at t = 230 ms (span = 130 ms > 3 * PTO), and
  // pn 8 at t = 231 ms.
  for (pn, t) in [(6u32, 100 * MS), (7, 230 * MS), (8, 231 * MS)] {
    assert!(rec.item(Space::Data, pn));
    rec.sent(Time::from_nanos(t), Space::Data, data);
    model.on_packet_sent(t, Space::Data, data);
  }

  // ACK {8} arrives at t = 1431 ms (latest_rtt = 1200 ms) with uncapped
  // ack_delay = 1190 ms (unconfirmed), so adjusted_rtt = 10 ms keeps 3 * PTO
  // near 119 ms while loss_delay = 9/8 * 1200 = 1350 ms keeps both pn 6 (age
  // 1331 ms) and pn 7 (age 1201 ms) waiting on the loss timer!
  let ack8 = encode_ack_buf(&[(8, 8)], None);
  let mut r_lost = Vec::new();
  rec
    .handle_ack(
      Time::from_nanos(1_431 * MS),
      Space::Data,
      &decode_ack_buf(&ack8),
      Duration::from_millis(1_190),
      false,
      |pn, f| {
        if f == Fate::Lost {
          r_lost.push(u64::from(pn));
        }
      },
    )
    .unwrap();
  let (m_lost_raw, _) =
    model.on_ack_received(1_431 * MS, Space::Data, &[(8, 8)], 1_190 * MS, None, false);
  assert!(r_lost.is_empty() && lost_in_flight_pns(&m_lost_raw).is_empty());

  // Fire loss timer at t = 1600 ms (past both 100+1350=1450 and 230+1350=1580).
  let view = View {
    client: true,
    confirmed: false,
    keys: [false, false, true],
    waiting: [None, None],
    heard: Time::from_nanos(1_600 * MS),
    may_send: true,
  };
  let _ = rec.handle_deadline(Time::from_nanos(1_600 * MS), &view, |pn, f| {
    if f == Fate::Lost {
      r_lost.push(u64::from(pn));
    }
  });
  let (m_lost_raw, m_pc, _) = model.on_in_flight_loss_detection_timeout(1_600 * MS, &view);
  let m_lost = lost_in_flight_pns(&m_lost_raw);
  r_lost.sort_unstable();
  assert_eq!(r_lost, vec![6, 7]);
  assert_eq!(m_lost, vec![6, 7]);
  assert!(
    m_pc,
    "verbatim Appendix A.9/A.10 triggers persistent congestion"
  );
  // Verbatim collapses to 2 * d (2400); Recovery only halves cwnd (12000 / 2 = 6000).
  assert_eq!(model.cwnd_bc, 2_400);
  assert_eq!(rec.window(), 6_000);
}

/// D3b: Persistent congestion resets `min_rtt = latest_rtt` in `Recovery`
/// (RFC 9002 §5.2 allows resetting `min_rtt`), while verbatim RFC 9002 Appendix
/// B.7 leaves `min_rtt` unchanged.
#[test]
fn witness_d3b_persistent_congestion_min_rtt_reset() {
  let limits = Limits::new().with_congestion(CongestionAlgorithm::NewReno);
  let mut rec = Recovery::<u32>::new(true, limits);
  let mut model = VerbatimRfc9002::new(true);
  let data = Sent {
    size: 1200,
    eliciting: true,
    padded: false,
    ecn: false,
    path_probe: false,
  };

  // First RTT sample = 20 ms -> PTO = 20 + 40 + 25 = 85 ms, 3 * PTO = 255 ms.
  assert!(rec.item(Space::Data, 0));
  rec.sent(Time::from_nanos(0), Space::Data, data);
  model.on_packet_sent(0, Space::Data, data);
  let ack0 = encode_ack_buf(&[(0, 0)], None);
  rec
    .handle_ack(
      Time::from_nanos(20 * MS),
      Space::Data,
      &decode_ack_buf(&ack0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  model.on_ack_received(20 * MS, Space::Data, &[(0, 0)], 0, None, true);
  assert_eq!(rec.min_rtt(), Some(Duration::from_millis(20)));
  assert_eq!(model.min_rtt, 20 * MS);

  // Path slows to 200 ms; pn 1 (t = 30 ms) and pn 2 (t = 2000 ms) are both lost
  // when pn 5 (sent at t = 2010 ms) is acked at t = 2210 ms (latest_rtt = 200 ms).
  for (pn, t) in [
    (1u32, 30 * MS),
    (2, 2_000 * MS),
    (3, 2_002 * MS),
    (4, 2_004 * MS),
    (5, 2_010 * MS),
  ] {
    assert!(rec.item(Space::Data, pn));
    rec.sent(Time::from_nanos(t), Space::Data, data);
    model.on_packet_sent(t, Space::Data, data);
  }
  let ack5 = encode_ack_buf(&[(5, 5)], None);
  rec
    .handle_ack(
      Time::from_nanos(2_210 * MS),
      Space::Data,
      &decode_ack_buf(&ack5),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  model.on_ack_received(2_210 * MS, Space::Data, &[(5, 5)], 0, None, true);

  // Both collapse cwnd identically, while Recovery resets min_rtt to 200 ms.
  assert_eq!(rec.window(), model.cwnd_bc);
  assert_eq!(rec.min_rtt(), Some(Duration::from_millis(200)));
  assert_eq!(model.min_rtt, 20 * MS);
}

/// D4: NewReno congestion avoidance — RFC 3465 byte counting vs verbatim
/// Appendix B.5 integer division `max_datagram_size * sent_bytes / cwnd`.
#[test]
fn witness_d4_byte_counting_vs_appendix_b5_integer_division() {
  let limits = Limits::new().with_congestion(CongestionAlgorithm::NewReno);
  let mut rec = Recovery::<u32>::new(true, limits);
  let mut model = VerbatimRfc9002::new(true);

  let big = Sent {
    size: 1200,
    eliciting: true,
    padded: false,
    ecn: false,
    path_probe: false,
  };
  let small = Sent {
    size: 40,
    eliciting: true,
    padded: false,
    ecn: false,
    path_probe: false,
  };

  // Trigger a single loss to enter congestion avoidance (cwnd = ssthresh = 6000),
  // with 5 * 1200 = 6000 B in flight so m + d > cwnd permits CA growth.
  for pn in 0..5u32 {
    assert!(rec.item(Space::Data, pn));
    rec.sent(Time::from_nanos(u64::from(pn) * MS), Space::Data, big);
    model.on_packet_sent(u64::from(pn) * MS, Space::Data, big);
  }
  let ack4 = encode_ack_buf(&[(4, 4)], None);
  rec
    .handle_ack(
      Time::from_nanos(20 * MS),
      Space::Data,
      &decode_ack_buf(&ack4),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  model.on_ack_received(20 * MS, Space::Data, &[(4, 4)], 0, None, true);
  assert_eq!(rec.window(), 6_000);
  assert_eq!(model.cwnd_verbatim, 6_000);

  // Send and ack one small 40-byte packet after recovery_start (20 ms).
  assert!(rec.item(Space::Data, 5));
  rec.sent(Time::from_nanos(30 * MS), Space::Data, small);
  model.on_packet_sent(30 * MS, Space::Data, small);
  let ack5 = encode_ack_buf(&[(5, 5)], None);
  rec
    .handle_ack(
      Time::from_nanos(50 * MS),
      Space::Data,
      &decode_ack_buf(&ack5),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  model.on_ack_received(50 * MS, Space::Data, &[(5, 5)], 0, None, true);

  // Verbatim Appendix B.5 immediately adds 1200 * 40 / 6000 = 8 bytes (6008);
  // byte counting holds 40 bytes until a full cwnd accumulates (6000).
  assert_eq!(model.cwnd_verbatim, 6_008);
  assert_eq!(model.cwnd_bc, 6_000);
  assert_eq!(rec.window(), 6_000);
}

/// D5: Full 32-packet ring + PTO probe eviction + RFC 9002 §7.8 app-limited
/// window hold.
/// Verbatim RFC 9002 has an unbounded sent map. `Recovery` caps the ring at
/// `max_packets_in_flight` (min 32): `room()` returns `Room::Full` (marking
/// the sender app-limited) and `probe()` evicts oldest packets as `Fate::Lost`
/// without cutting `cwnd`. Per RFC 9002 §7.8, the window stays held until the
/// sender fills the congestion window (`Room::Window`) or hits the pacer
/// (`Room::Pace`).
#[test]
fn witness_d5_full_ring_eviction_and_app_limited_stickiness() {
  let limits = Limits::new()
    .with_congestion(CongestionAlgorithm::NewReno)
    .with_max_packets_in_flight(32)
    .with_max_items(64);
  let mut rec = Recovery::<u32>::new(true, limits);
  let mut model = VerbatimRfc9002::new(true);

  let small = Sent {
    size: 100,
    eliciting: true,
    padded: false,
    ecn: false,
    path_probe: false,
  };

  for i in 0..32u32 {
    assert!(rec.item(Space::Data, i));
    rec.sent(Time::from_nanos(u64::from(i) * MS), Space::Data, small);
    model.on_packet_sent(u64::from(i) * MS, Space::Data, small);
  }
  assert_eq!(rec.in_flight(), 3_200);
  assert_eq!(model.bytes_in_flight, 3_200);

  // Ring is full -> `room()` returns `Room::Full` and sets `app_limited = true`.
  assert!(matches!(
    rec.room(Time::from_nanos(40 * MS), Space::Data, true),
    Room::Full
  ));

  // Probe evicts oldest packet (pn 0) as Lost without cutting cwnd.
  let mut evicted = Vec::new();
  assert!(rec.probe(Space::Data, true, |pn, fate| {
    if fate == Fate::Lost {
      evicted.push(pn);
    }
  }));
  assert_eq!(evicted, vec![0]);
  assert_eq!(rec.in_flight(), 3_100);
  assert_eq!(model.bytes_in_flight, 3_200);
  assert_eq!(rec.window(), 12_000);

  // Now `room()` returns `Room::Octets`, NOT `Room::Window`, so `app_limited`
  // remains true! Acknowledging pn 1 leaves Recovery's window stuck at 12_000
  // while verbatim Appendix B grows slow-start cwnd to 12_100.
  assert!(matches!(
    rec.room(Time::from_nanos(41 * MS), Space::Data, true),
    Room::Octets(_)
  ));
  let ack1 = encode_ack_buf(&[(1, 1)], None);
  rec
    .handle_ack(
      Time::from_nanos(50 * MS),
      Space::Data,
      &decode_ack_buf(&ack1),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  model.on_ack_received(50 * MS, Space::Data, &[(1, 1)], 0, None, true);
  assert_eq!(rec.window(), 12_000);
  assert_eq!(model.cwnd_bc, 12_100);
}

/// D6: `new_path()` expires any running old-path `sp.loss_at` immediately at
/// `last_now`, and firing it declares old-path packets below `largest_acked`
/// lost at once (without waiting on the new path's reset RTT), whereas verbatim
/// `on_new_path()` drops old-path records on the spot without arming a timer.
#[test]
fn witness_d6_new_path_stale_loss_timer_and_old_pto() {
  let limits = Limits::new().with_congestion(CongestionAlgorithm::NewReno);
  let mut rec = Recovery::<u32>::new(true, limits);
  let mut model = VerbatimRfc9002::new(true);
  let data = Sent {
    size: 1200,
    eliciting: true,
    padded: false,
    ecn: false,
    path_probe: false,
  };

  // Old path RTT = 10 ms -> loss_delay = 11.25 ms.
  assert!(rec.item(Space::Data, 0));
  rec.sent(Time::from_nanos(15 * MS), Space::Data, data);
  model.on_packet_sent(15 * MS, Space::Data, data);
  assert!(rec.item(Space::Data, 1));
  rec.sent(Time::from_nanos(16 * MS), Space::Data, data);
  model.on_packet_sent(16 * MS, Space::Data, data);

  let ack1 = encode_ack_buf(&[(1, 1)], None);
  rec
    .handle_ack(
      Time::from_nanos(26 * MS),
      Space::Data,
      &decode_ack_buf(&ack1),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  model.on_ack_received(26 * MS, Space::Data, &[(1, 1)], 0, None, true);

  let view = confirmed_view(26 * MS, true);
  // Both agree on loss_at = 15 ms + 11.25 ms = 26.25 ms before migration.
  assert_eq!(rec.deadline(&view), Some(Time::from_nanos(26_250_000)));
  assert_eq!(model.loss_detection_timer(&view), Some(26_250_000));

  // Migrate to a new path at t = 26 ms: RTT resets to 333 ms and the running
  // loss timer expires immediately at last_now (26 ms).
  rec.new_path();
  model.on_new_path();
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(model.bytes_in_flight, 0);

  assert_eq!(rec.deadline(&view), Some(Time::from_nanos(26 * MS)));
  assert_eq!(model.loss_detection_timer(&view), None);

  // Firing at 26 ms declares old-path pn 0 lost at once and clears the timer.
  let mut lost = Vec::new();
  let owed = rec.handle_deadline(Time::from_nanos(26 * MS), &view, |pn, f| {
    if f == Fate::Lost {
      lost.push(pn);
    }
  });
  assert_eq!(lost, vec![0]);
  assert_eq!(owed.get(Space::Data), 0);
  assert_eq!(rec.deadline(&view), None);
}

/// D7: Unconfirmed PTO differences:
/// (a) once `confirmed == true`, `Recovery` ignores un-discarded Initial/Handshake
/// packets while verbatim Appendix A.8 still scans all spaces;
/// (b) client anti-deadlock PTO anchors at `max(view.heard, last_eliciting)` in
/// `Recovery` vs `now` in verbatim Appendix A.8.
#[test]
fn witness_d7_unconfirmed_and_confirmed_pto_clock() {
  let limits = Limits::new().with_congestion(CongestionAlgorithm::NewReno);
  let mut rec = Recovery::<u32>::new(true, limits);
  let mut model = VerbatimRfc9002::new(true);
  let data = Sent {
    size: 1200,
    eliciting: true,
    padded: false,
    ecn: false,
    path_probe: false,
  };

  // Client with Initial + Handshake keys, nothing in flight, heard peer at 5 ms,
  // current time 20 ms.
  let view_unconfirmed = View {
    client: true,
    confirmed: false,
    keys: [true, true, false],
    waiting: [None, None],
    heard: Time::from_nanos(5 * MS),
    may_send: true,
  };
  model.last_event_time = 20 * MS;
  // Base PTO = 333 + 4 * 166.5 = 999 ms.
  assert_eq!(
    rec.deadline(&view_unconfirmed),
    Some(Time::from_nanos(5 * MS + 999 * MS))
  );
  assert_eq!(
    model.loss_detection_timer(&view_unconfirmed),
    Some(20 * MS + 999 * MS)
  );

  // Send an Initial packet at t = 20 ms, then mark confirmed WITHOUT discarding Initial.
  assert!(rec.item(Space::Initial, 0));
  rec.sent(Time::from_nanos(20 * MS), Space::Initial, data);
  model.on_packet_sent(20 * MS, Space::Initial, data);
  let view_conf = View {
    client: true,
    confirmed: true,
    keys: [true, false, true],
    waiting: [None, None],
    heard: Time::from_nanos(20 * MS),
    may_send: true,
  };
  // Recovery checks only Space::Data once confirmed -> None.
  // Verbatim Appendix A.8 still checks Initial -> 20 + 999 = 1019 ms.
  assert_eq!(rec.deadline(&view_conf), None);
  assert_eq!(
    model.loss_detection_timer(&view_conf),
    Some(20 * MS + 999 * MS)
  );
}

/// D8: ECN CE counter increase on an ACK whose `largest_acked` did NOT increase.
/// Verbatim Appendix A.7 `ProcessECN` checks `ack.ecn_ce_count > ecn_ce_counters`
/// on every ACK with newly acked packets; `Recovery::handle_ack` follows
/// RFC 9000 §13.4.2.1 and only calls `process_ecn` when `largest_acked` rises.
#[test]
fn witness_d8_ecn_ce_when_largest_acked_unchanged() {
  let limits = Limits::new().with_congestion(CongestionAlgorithm::NewReno);
  let mut rec = Recovery::<u32>::new(true, limits);
  let mut model = VerbatimRfc9002::new(true);
  let ecn_pkt = Sent {
    size: 1200,
    eliciting: true,
    padded: false,
    ecn: true,
    path_probe: false,
  };

  for pn in 0..3u32 {
    assert!(rec.item(Space::Data, pn));
    rec.sent(Time::from_nanos(u64::from(pn) * MS), Space::Data, ecn_pkt);
    model.on_packet_sent(u64::from(pn) * MS, Space::Data, ecn_pkt);
  }

  // ACK #1 raises largest_acked to 2 with ECT(0)=1, CE=0.
  let ecn1 = EcnCounts::new(1, 0, 0).ok();
  let ack1 = encode_ack_buf(&[(2, 2)], ecn1);
  rec
    .handle_ack(
      Time::from_nanos(20 * MS),
      Space::Data,
      &decode_ack_buf(&ack1),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  model.on_ack_received(20 * MS, Space::Data, &[(2, 2)], 0, ecn1, true);
  assert_eq!(rec.window(), 12_000);

  // ACK #2 acknowledges pn 0 at t = 20.5 ms (pn 1 age = 19.5 ms < 20.25 ms, so
  // pn 1 is NOT lost!) with largest_acked STILL 2 (not raised!) and CE=1.
  let ecn2 = EcnCounts::new(1, 0, 1).ok();
  let ack2 = encode_ack_buf(&[(2, 2), (0, 0)], ecn2);
  rec
    .handle_ack(
      Time::from_nanos(20_500_000),
      Space::Data,
      &decode_ack_buf(&ack2),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  model.on_ack_received(20_500_000, Space::Data, &[(2, 2), (0, 0)], 0, ecn2, true);

  // Verbatim Appendix A.7 triggers a congestion event (halving cwnd);
  // Recovery ignores ECN counts when largest_acked did not increase.
  assert!(model.cwnd_bc < rec.window());
  assert_eq!(model.cwnd_bc, 6_600);
  assert_eq!(rec.window(), 12_000);
}

/// D9: Padded non-eliciting packets (`padded: true, eliciting: false`) agree
/// exactly between verbatim RFC 9002 Appendix A/B and `Recovery` on `in_flight`,
/// loss, window, and PTO (no divergence — explicit positive witness!).
#[test]
fn witness_padded_non_eliciting_packets_agree_exactly() {
  let limits = Limits::new().with_congestion(CongestionAlgorithm::NewReno);
  let mut rec = Recovery::<u32>::new(true, limits);
  let mut model = VerbatimRfc9002::new(true);

  let padded_only = Sent {
    size: 1200,
    eliciting: false,
    padded: true,
    ecn: false,
    path_probe: false,
  };
  let eliciting = Sent {
    size: 1200,
    eliciting: true,
    padded: false,
    ecn: false,
    path_probe: false,
  };

  assert!(rec.item(Space::Data, 0));
  rec.sent(Time::from_nanos(10 * MS), Space::Data, padded_only);
  model.on_packet_sent(10 * MS, Space::Data, padded_only);

  let view = confirmed_view(10 * MS, true);
  // Padded non-eliciting packet counts in bytes_in_flight, but does NOT arm PTO.
  assert_eq!(rec.in_flight(), 1200);
  assert_eq!(model.bytes_in_flight, 1200);
  assert_eq!(rec.deadline(&view), None);
  assert_eq!(model.loss_detection_timer(&view), None);

  // Send 3 eliciting packets and ACK pn 3 -> pn 0 (padded non-eliciting) is lost
  // by packet threshold and triggers a congestion event in both!
  for pn in 1..=3u32 {
    assert!(rec.item(Space::Data, pn));
    rec.sent(
      Time::from_nanos(10 * MS + u64::from(pn) * MS),
      Space::Data,
      eliciting,
    );
    model.on_packet_sent(10 * MS + u64::from(pn) * MS, Space::Data, eliciting);
  }
  let ack3 = encode_ack_buf(&[(3, 3)], None);
  let mut r_lost = Vec::new();
  rec
    .handle_ack(
      Time::from_nanos(30 * MS),
      Space::Data,
      &decode_ack_buf(&ack3),
      Duration::ZERO,
      true,
      |pn, f| {
        if f == Fate::Lost {
          r_lost.push(u64::from(pn));
        }
      },
    )
    .unwrap();
  let (m_lost_raw, _) = model.on_ack_received(30 * MS, Space::Data, &[(3, 3)], 0, None, true);
  let m_lost = lost_in_flight_pns(&m_lost_raw);
  assert_eq!(r_lost, vec![0]);
  assert_eq!(m_lost, vec![0]);
  assert_eq!(rec.in_flight(), model.bytes_in_flight);
  assert_eq!(rec.window(), model.cwnd_bc);
  let view2 = confirmed_view(30 * MS, true);
  assert_eq!(
    rec.deadline(&view2).map(Time::as_nanos),
    model.loss_detection_timer(&view2)
  );
}

/// D10: A path probe acknowledged as `largest_acked` does not feed the active
/// path's RTT estimator in `Recovery` (RFC 9000 §9.4), whereas verbatim
/// Appendix A.7 updates RTT from any newly acknowledged largest packet.
#[test]
fn witness_path_probe_rtt_excluded() {
  let limits = Limits::new().with_congestion(CongestionAlgorithm::NewReno);
  let mut rec = Recovery::<u32>::new(true, limits);
  let mut model = VerbatimRfc9002::new(true);

  let data = Sent {
    size: 1200,
    eliciting: true,
    padded: false,
    ecn: false,
    path_probe: false,
  };
  let probe = Sent {
    size: 1200,
    eliciting: true,
    padded: false,
    ecn: false,
    path_probe: true,
  };

  assert!(rec.item(Space::Data, 0));
  rec.sent(Time::from_nanos(0), Space::Data, data);
  model.on_packet_sent(0, Space::Data, data);
  let ack0 = encode_ack_buf(&[(0, 0)], None);
  rec
    .handle_ack(
      Time::from_nanos(10 * MS),
      Space::Data,
      &decode_ack_buf(&ack0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  model.on_ack_received(10 * MS, Space::Data, &[(0, 0)], 0, None, true);
  assert_eq!(rec.rtt(), Duration::from_millis(10));
  assert_eq!(model.smoothed_rtt, 10 * MS);

  // Path probe over a 200 ms alternate path: Recovery keeps srtt at 10 ms while
  // verbatim Appendix A.7 shifts srtt to (7 * 10 + 200) / 8 = 33.75 ms.
  assert!(rec.item(Space::Data, 1));
  rec.sent(Time::from_nanos(20 * MS), Space::Data, probe);
  model.on_packet_sent(20 * MS, Space::Data, probe);
  let ack1 = encode_ack_buf(&[(1, 1)], None);
  rec
    .handle_ack(
      Time::from_nanos(220 * MS),
      Space::Data,
      &decode_ack_buf(&ack1),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  model.on_ack_received(220 * MS, Space::Data, &[(1, 1)], 0, None, true);
  assert_eq!(rec.rtt(), Duration::from_millis(10));
  assert_eq!(model.smoothed_rtt, 33_750_000);
  assert_eq!(rec.in_flight(), 0);
  assert_eq!(model.bytes_in_flight, 0);
}

/// Positive witness (RFC 9002 §7.3.1): a CE rise on an ACK newly naming only
/// untracked ACK-only packets triggers the same congestion cut in both
/// `Recovery` and `VerbatimRfc9002`.
#[test]
fn witness_ce_rise_on_ack_only_packets_agrees() {
  let limits = Limits::new().with_congestion(CongestionAlgorithm::NewReno);
  let mut rec = Recovery::<u32>::new(true, limits);
  let mut model = VerbatimRfc9002::new(true);
  model.guarded_mode = true;

  let data = Sent {
    size: 1200,
    eliciting: true,
    padded: false,
    ecn: true,
    path_probe: false,
  };
  let ack_only = Sent {
    size: 40,
    eliciting: false,
    padded: false,
    ecn: true,
    path_probe: false,
  };

  for k in 0..10u64 {
    let t = k * 100_000;
    assert!(rec.item(Space::Data, k as u32));
    assert_eq!(
      rec.sent(Time::from_nanos(t), Space::Data, data),
      model.on_packet_sent(t, Space::Data, data)
    );
  }
  for t_ms in [2u64, 3, 4] {
    assert_eq!(
      rec.sent(Time::from_nanos(t_ms * MS), Space::Data, ack_only),
      model.on_packet_sent(t_ms * MS, Space::Data, ack_only)
    );
  }

  let ecn0 = EcnCounts::new(10, 0, 0).ok();
  let ack0 = encode_ack_buf(&[(0, 9)], ecn0);
  rec
    .handle_ack(
      Time::from_nanos(40 * MS),
      Space::Data,
      &decode_ack_buf(&ack0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  model.on_ack_received_ex(40 * MS, Space::Data, &[(0, 9)], 0, ecn0, true, false);
  assert_eq!(rec.window(), 24_000);
  assert_eq!(model.cwnd_bc, 24_000);

  for k in 0..10u64 {
    let t = 40 * MS + k * 100_000;
    assert!(rec.item(Space::Data, 100 + k as u32));
    assert_eq!(
      rec.sent(Time::from_nanos(t), Space::Data, data),
      model.on_packet_sent(t, Space::Data, data)
    );
  }

  let ecn1 = EcnCounts::new(10, 0, 2).ok();
  let ack1 = encode_ack_buf(&[(0, 11)], ecn1);
  rec
    .handle_ack(
      Time::from_nanos(42 * MS),
      Space::Data,
      &decode_ack_buf(&ack1),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  model.on_ack_received_ex(42 * MS, Space::Data, &[(0, 11)], 0, ecn1, true, true);
  assert_eq!(rec.window(), 12_000);
  assert_eq!(model.cwnd_bc, 12_000);

  let ecn2 = EcnCounts::new(21, 0, 2).ok();
  let ack2 = encode_ack_buf(&[(0, 22)], ecn2);
  rec
    .handle_ack(
      Time::from_nanos(80 * MS),
      Space::Data,
      &decode_ack_buf(&ack2),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  model.on_ack_received_ex(80 * MS, Space::Data, &[(0, 22)], 0, ecn2, true, false);
  assert_eq!(rec.window(), 12_000);
  assert_eq!(model.cwnd_bc, 12_000);
}

/// D11: Unused congestion window growth gate (RFC 9438 §4.6, RFC 9002 §7.8).
/// Verbatim Appendix B.5 grows `cwnd` on every acknowledged in-flight packet
/// regardless of bytes in flight; `Recovery` grows below `ssthresh` only when
/// `window < 2 * m` (where `m` is max in flight over this and the prior RTT).
#[test]
fn witness_d11_unused_window_growth_cap() {
  let limits = Limits::new().with_congestion(CongestionAlgorithm::NewReno);
  let mut rec = Recovery::<u32>::new(true, limits);
  let mut model = VerbatimRfc9002::new(true);
  let data = Sent {
    size: 1200,
    eliciting: true,
    padded: false,
    ecn: false,
    path_probe: false,
  };

  assert!(rec.item(Space::Data, 0));
  rec.sent(Time::from_nanos(0), Space::Data, data);
  model.on_packet_sent(0, Space::Data, data);
  let ack0 = encode_ack_buf(&[(0, 0)], None);
  rec
    .handle_ack(
      Time::from_nanos(20 * MS),
      Space::Data,
      &decode_ack_buf(&ack0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  model.on_ack_received(20 * MS, Space::Data, &[(0, 0)], 0, None, true);

  assert_eq!(model.cwnd_bc, 13_200);
  assert_eq!(
    model.rfc78_utilization(12_000, u64::MAX),
    UtilizationVerdict::Underutilized
  );
  assert_eq!(rec.window(), 12_000);
}

/// D12: Old-path ECN CE suppression for three old-path PTOs after migration
/// (RFC 9000 §9.4). Verbatim Appendix A.7 cuts the new path's window when old
/// packets raise CE alongside a newly acknowledged new-path packet; `Recovery`
/// suppresses CE during the three-PTO window when `d_ect0 >= newly_acked_marked`.
#[test]
fn witness_d12_old_path_ce_suppressed_after_migration() {
  let limits = Limits::new().with_congestion(CongestionAlgorithm::NewReno);
  let mut rec = Recovery::<u32>::new(true, limits);
  let mut model = VerbatimRfc9002::new(true);
  let ecn_data = Sent {
    size: 1200,
    eliciting: true,
    padded: false,
    ecn: true,
    path_probe: false,
  };

  assert!(rec.item(Space::Data, 0));
  rec.sent(Time::from_nanos(0), Space::Data, ecn_data);
  model.on_packet_sent(0, Space::Data, ecn_data);
  let ecn0 = EcnCounts::new(1, 0, 0).ok();
  let ack0 = encode_ack_buf(&[(0, 0)], ecn0);
  rec
    .handle_ack(
      Time::from_nanos(100 * MS),
      Space::Data,
      &decode_ack_buf(&ack0),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  model.on_ack_received(100 * MS, Space::Data, &[(0, 0)], 0, ecn0, true);

  // Two old-path marked packets still in flight when migrating at t = 110 ms.
  for (pn, t) in [(1u32, 105 * MS), (2, 110 * MS)] {
    assert!(rec.item(Space::Data, pn));
    rec.sent(Time::from_nanos(t), Space::Data, ecn_data);
    model.on_packet_sent(t, Space::Data, ecn_data);
  }
  rec.new_path();
  model.on_new_path();

  // First packet on new 10 ms RTT path returns ECT(0) (+1) while old path adds CE (+2).
  assert!(rec.item(Space::Data, 3));
  rec.sent(Time::from_nanos(120 * MS), Space::Data, ecn_data);
  model.on_packet_sent(120 * MS, Space::Data, ecn_data);
  let ecn1 = EcnCounts::new(2, 0, 2).ok();
  let ack1 = encode_ack_buf(&[(3, 3)], ecn1);
  rec
    .handle_ack(
      Time::from_nanos(130 * MS),
      Space::Data,
      &decode_ack_buf(&ack1),
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  let mut model_verbatim = model.clone();
  model_verbatim.on_ack_received(130 * MS, Space::Data, &[(3, 3)], 0, ecn1, true);
  model.guarded_mode = true;
  model.on_ack_received_ex(130 * MS, Space::Data, &[(3, 3)], 0, ecn1, true, false);

  assert_eq!(model_verbatim.cwnd_bc, 6_000);
  assert!(model_verbatim.congestion_recovery_start_time.is_some());
  assert_eq!(model.congestion_recovery_start_time, None);
  assert_eq!(rec.recovery_start(), None);
  assert_eq!(rec.window(), 12_000);
}

// ── Layer B: Randomized differential witness with automatic shrinker ─────────

#[derive(Clone, Debug)]
enum Op {
  Send {
    dt_ns: u64,
    space: Space,
    info: Sent,
  },
  Ack {
    dt_ns: u64,
    space: Space,
    // Indices into sent history (clamped/resolved at replay time so shrinking
    // stays valid!).
    pick_pns: Vec<u64>,
    delay_ns: u64,
    ecn_ce_inc: bool,
  },
  FireDeadline {
    extra_ns: u64,
  },
  ConfirmAndDiscardHandshake {
    dt_ns: u64,
  },
  NewPath {
    dt_ns: u64,
  },
  RoomCheck {
    dt_ns: u64,
    space: Space,
  },
  ProbeEvict {
    space: Space,
  },
}

fn step_newreno_ack(w: &mut u64, a: &mut u64, ss: u64, d: u64, bytes: u64) {
  if *w < ss {
    *w = w.saturating_add(bytes);
  } else {
    *a = a.saturating_add(bytes);
    while *a >= *w && *w > 0 {
      *a -= *w;
      *w = w.saturating_add(d);
    }
  }
}

#[derive(Clone, Copy, Debug, Default)]
struct DivergenceFlags {
  /// D1: Initial ACK with non-zero ack_delay (Recovery uses 0 in Initial).
  initial_ack_delay: bool,
  /// D2a: RTT sampled from an overwritten ACK-only largest_acked (QuietMarks
  /// approximates send time to within max(latest, srtt)/8 in Data, and is
  /// absent in Initial/Handshake).
  quiet_rtt_approx: bool,
  /// D2a CE boundary: CE rise on an overwritten ACK-only packet where either
  /// the space has no QuietMarks (Initial/Handshake, deferred to next ACK) or
  /// `recovery_start` sits inside the QuietMarks spacing window.
  quiet_ce_boundary: bool,
  /// Late non-raising ACK newly naming only an overwritten ACK-only packet
  /// returns early in Recovery without resetting PTO or running loss check.
  quiet_late_non_raising_ack: bool,
  /// RFC 9000 §9.4 3-PTO heuristic edge: old-path CE arrived after the 3-PTO
  /// suppression window expired (Recovery cuts cwnd; per-packet tracking knows
  /// the mark came from the old path).
  old_path_ce_after_window: bool,
  /// RFC 9000 §9.4 3-PTO heuristic edge: current-path CE arrived inside the
  /// 3-PTO window while `d_ect0 >= newly_acked_marked` (for example from an
  /// old-path ECT(0) return, a banked non-raising ACK, or an overwritten
  /// marked ACK-only packet).
  old_path_ect0_masks_new_ce: bool,
  /// D3a/D3b: persistent congestion on loss timer or min_rtt reset on PC.
  persistent_congestion: bool,
  /// D5: full 32-packet ring eviction / Room::Full / app_limited stickiness.
  full_ring_or_app_limited: bool,
  /// D7: unconfirmed PTO clock differences.
  unconfirmed_pto: bool,
  /// D10: path_probe as largest_acked excluded from Recovery RTT estimator.
  path_probe_rtt: bool,
  /// RFC 9000 §13.4.2.1: 3 PTOs expired before ECN validation disabled ECN.
  ecn_disabled_by_pto: bool,
}

impl DivergenceFlags {
  fn any(self) -> bool {
    self.initial_ack_delay
      || self.quiet_rtt_approx
      || self.quiet_ce_boundary
      || self.quiet_late_non_raising_ack
      || self.old_path_ce_after_window
      || self.old_path_ect0_masks_new_ce
      || self.persistent_congestion
      || self.full_ring_or_app_limited
      || self.unconfirmed_pto
      || self.path_probe_rtt
      || self.ecn_disabled_by_pto
  }
}

#[derive(Default)]
struct ReplayStats {
  compared_steps: usize,
  compared_after_second_ack_only: usize,
  compared_after_new_path: usize,
  compared_after_ce: usize,
  checked_rfc78_utilized: usize,
  checked_rfc78_underutilized: usize,
  checked_persistent_congestion_acks: usize,
  hit_second_ack_only: bool,
  hit_new_path: bool,
  hit_ce: bool,
  hit_ecn_unchanged_largest: bool,
}

struct ReplayOutcome {
  mismatch: Option<String>,
  flags: DivergenceFlags,
  stats: ReplayStats,
}

fn replay_sequence(client: bool, max_pkts: usize, ops: &[Op]) -> ReplayOutcome {
  let limits = Limits::new()
    .with_congestion(CongestionAlgorithm::NewReno)
    .with_max_packets_in_flight(max_pkts)
    .with_max_items(max_pkts.saturating_mul(4).max(64));
  let mut rec = Recovery::<u32>::new(client, limits);
  let mut model = VerbatimRfc9002::new(client);
  model.guarded_mode = true;

  let mut now_ns = 10 * MS;
  let mut confirmed = false;
  let mut keys = [true, true, true];
  let mut sent_pns: [Vec<u64>; 3] = [Vec::new(), Vec::new(), Vec::new()];
  let mut old_path_pns: [BTreeSet<u64>; 3] = [BTreeSet::new(), BTreeSet::new(), BTreeSet::new()];
  let mut quiet_pns: [BTreeSet<u64>; 3] = [BTreeSet::new(), BTreeSet::new(), BTreeSet::new()];
  let mut last_quiet: [Option<u64>; 3] = [None; 3];
  let mut probe_pns: [BTreeSet<u64>; 3] = [BTreeSet::new(), BTreeSet::new(), BTreeSet::new()];
  let mut marked_pns: [BTreeSet<u64>; 3] = [BTreeSet::new(), BTreeSet::new(), BTreeSet::new()];
  let mut peer_received: [BTreeSet<u64>; 3] = [BTreeSet::new(), BTreeSet::new(), BTreeSet::new()];
  let mut peer_ect0 = [0u64; 3];
  let mut peer_ce = [0u64; 3];
  let mut unprocessed_current_ce = [0u64; 3];
  let mut unprocessed_old_ce = [0u64; 3];
  let mut migrated_3pto_until: Option<u64> = None;
  let mut ca_acked_lo = 0u64;
  let mut ca_acked_hi = 0u64;
  let mut ack_only_total = [0usize; 3];
  let mut seen_second_ack_only = false;
  let mut seen_new_path = false;
  let mut seen_ce = false;
  let mut flags = DivergenceFlags::default();
  let mut stats = ReplayStats::default();

  for (step_idx, op) in ops.iter().enumerate() {
    match op {
      Op::Send { dt_ns, space, info } => {
        if !keys[space.index()] {
          continue;
        }
        now_ns = now_ns.saturating_add(*dt_ns);
        let cap = if *space == Space::Data {
          limits.max_packets_in_flight()
        } else {
          limits.handshake_packet_cap()
        };
        let in_flight = info.eliciting || info.padded;
        if in_flight && rec.ring_packets_len(*space) >= cap {
          flags.full_ring_or_app_limited = true;
          continue;
        }
        let pn = rec.next_packet_number(*space);
        if in_flight && !rec.item(*space, pn as u32) {
          flags.full_ring_or_app_limited = true;
          continue;
        }
        let prev_rec_w = rec.window();
        let r_pn = rec.sent(Time::from_nanos(now_ns), *space, *info);
        let m_pn = model.on_packet_sent_with_cwnd(now_ns, *space, *info, prev_rec_w);
        if r_pn != m_pn {
          return ReplayOutcome {
            mismatch: Some(format!("step {step_idx} Send pn rec={r_pn} model={m_pn}")),
            flags,
            stats,
          };
        }
        let si = space.index();
        if info.ecn {
          marked_pns[si].insert(r_pn);
        }
        sent_pns[si].push(r_pn);
        if info.path_probe {
          probe_pns[si].insert(r_pn);
        }
        if !in_flight {
          quiet_pns[si].insert(r_pn);
          last_quiet[si] = Some(r_pn);
          ack_only_total[si] += 1;
          if ack_only_total[si] >= 2 {
            seen_second_ack_only = true;
            stats.hit_second_ack_only = true;
          }
        }
      }
      Op::Ack {
        dt_ns,
        space,
        pick_pns,
        delay_ns,
        ecn_ce_inc,
      } => {
        let si = space.index();
        if !keys[si] || sent_pns[si].is_empty() {
          continue;
        }
        now_ns = now_ns.saturating_add(*dt_ns);
        let max_pn = *sent_pns[si].last().unwrap();
        let chosen: Vec<u64> = pick_pns
          .iter()
          .copied()
          .filter(|&pn| pn <= max_pn && sent_pns[si].contains(&pn))
          .collect();
        if chosen.is_empty() {
          continue;
        }
        let ranges = ranges_from_numbers(&chosen);
        let ack_largest = ranges[0].1;

        if *space == Space::Initial && *delay_ns > 0 {
          flags.initial_ack_delay = true;
        }
        let prev_largest = rec.largest_acked(*space);
        let raised = prev_largest.is_none_or(|p| ack_largest > p);
        if probe_pns[si].contains(&ack_largest) {
          flags.path_probe_rtt = true;
        }
        for &(lo, hi) in &ranges {
          probe_pns[si].retain(|&pn| pn < lo || pn > hi);
        }

        // Track physically valid per-packet ECN counts as the peer receives
        // each marked packet for the first time, keeping old-path and
        // current-path CE marks separate for RFC 9000 §9.4.
        let prev_peer_ce = peer_ce[si];
        let prev_model_ect0 = model.spaces[si].ecn_ect0_counter;
        let prev_model_ce = model.spaces[si].ecn_ce_counter;
        let mut marked_ce_this_ack = false;
        for &pn in &chosen {
          if peer_received[si].insert(pn) && marked_pns[si].contains(&pn) {
            let is_old = old_path_pns[si].contains(&pn);
            if *ecn_ce_inc && !marked_ce_this_ack {
              peer_ce[si] += 1;
              marked_ce_this_ack = true;
              if is_old {
                unprocessed_old_ce[si] += 1;
              } else {
                unprocessed_current_ce[si] += 1;
              }
            } else {
              peer_ect0[si] += 1;
            }
          }
        }
        if peer_ce[si] > prev_peer_ce {
          seen_ce = true;
          stats.hit_ce = true;
          if !raised {
            stats.hit_ecn_unchanged_largest = true;
          }
        }
        let ecn = if peer_ect0[si] + peer_ce[si] > 0 {
          EcnCounts::new(peer_ect0[si], 0, peer_ce[si]).ok()
        } else {
          None
        };

        // Inspect narrow, catalogued ACK-only / 3-PTO heuristic edge cases
        // BEFORE mutating `model` so every excluded step has a named reason.
        let in_ranges = |pn: u64| ranges.iter().any(|&(lo, hi)| (lo..=hi).contains(&pn));
        let newly_acked_model: Vec<VerbatimPacket> = model.spaces[si]
          .sent_packets
          .values()
          .copied()
          .filter(|p| in_ranges(p.packet_number))
          .collect();
        let any_eliciting_newly_acked = newly_acked_model.iter().any(|p| p.ack_eliciting);
        let any_rec_tracked_newly_acked = newly_acked_model
          .iter()
          .any(|p| p.in_flight || !p.current_path);
        let any_current_in_flight_acked = newly_acked_model
          .iter()
          .any(|p| p.in_flight && p.current_path);
        let quiet_slot_hit = last_quiet[si].is_some_and(in_ranges);
        let quiet_marked_hit =
          last_quiet[si].is_some_and(|q| in_ranges(q) && marked_pns[si].contains(&q));
        let largest_is_overwritten_quiet =
          quiet_pns[si].contains(&ack_largest) && last_quiet[si] != Some(ack_largest);
        let ce_will_rise =
          raised && ecn.is_some_and(|c| c.ecn_ce() > prev_model_ce) && rec.ecn_capable();

        let cur_ce = if raised {
          let cur = unprocessed_current_ce[si] > 0;
          let old = unprocessed_old_ce[si] > 0;
          let pending_cur = cur || model.spaces[si].deferred_current_ce;
          let d_ect0 = ecn.map_or(0, |c| c.ect0().saturating_sub(prev_model_ect0));
          let in_old_window = migrated_3pto_until.is_some_and(|u| now_ns < u);
          let mut rec_newly_acked_marked = newly_acked_model
            .iter()
            .filter(|p| p.in_flight && p.current_path && p.ecn)
            .count() as u64;
          if quiet_marked_hit {
            rec_newly_acked_marked += 1;
          }
          if rec.ecn_capable() {
            if old && !pending_cur && (!in_old_window || d_ect0 < rec_newly_acked_marked) {
              flags.old_path_ce_after_window = true;
            }
            if pending_cur && in_old_window && d_ect0 >= rec_newly_acked_marked {
              flags.old_path_ect0_masks_new_ce = true;
            }
          }
          unprocessed_current_ce[si] = 0;
          unprocessed_old_ce[si] = 0;
          cur
        } else {
          false
        };

        if largest_is_overwritten_quiet && any_eliciting_newly_acked {
          flags.quiet_rtt_approx = true;
        }
        if ce_will_rise
          && !any_current_in_flight_acked
          && !quiet_slot_hit
          && newly_acked_model
            .iter()
            .any(|p| !p.in_flight && p.current_path && last_quiet[si] != Some(p.packet_number))
          && (*space != Space::Data
            || !largest_is_overwritten_quiet
            || model.congestion_recovery_start_time.is_some())
        {
          flags.quiet_ce_boundary = true;
        }
        if !raised
          && !any_rec_tracked_newly_acked
          && (quiet_slot_hit == newly_acked_model.is_empty())
        {
          let loss_due = model
            .in_flight_loss_time_and_space()
            .is_some_and(|(t, sp)| sp == *space && now_ns >= t);
          if rec.pto_count() > 0 || loss_due || *space == Space::Handshake {
            flags.quiet_late_non_raising_ack = true;
          }
        }

        if quiet_slot_hit {
          last_quiet[si] = None;
        }

        let w_before = rec.window();
        let ss_before = rec.ssthresh();
        let ack_buf = encode_ack_buf(&ranges, ecn);
        let mut r_lost = Vec::new();
        rec
          .handle_ack(
            Time::from_nanos(now_ns),
            *space,
            &decode_ack_buf(&ack_buf),
            Duration::from_nanos(*delay_ns),
            confirmed,
            |pn, f| {
              if f == Fate::Lost {
                r_lost.push(u64::from(pn));
              }
            },
          )
          .unwrap();
        let (m_lost_raw, m_pc, m_cc_event, m_newly_acked) =
          model.on_ack_received_ex(now_ns, *space, &ranges, *delay_ns, ecn, confirmed, cur_ce);
        let m_lost = lost_in_flight_pns(&m_lost_raw);
        let m_had_cc_loss = m_lost_raw
          .iter()
          .any(|p| p.in_flight && p.current_path && !p.path_probe);
        r_lost.sort_unstable();

        if !rec.ecn_capable() {
          flags.ecn_disabled_by_pto = true;
        }

        // Compare lost set, in_flight, persistent-congestion verdict, recovery
        // start, ssthresh, and RFC 9002 §7.8 window bounds BEFORE setting
        // `flags.persistent_congestion` for D3b `min_rtt` divergence on later steps.
        if !flags.any() {
          if r_lost != m_lost {
            return ReplayOutcome {
              mismatch: Some(format!(
                "step {step_idx} Ack({space:?}, ranges={ranges:?}, ecn={ecn:?}) lost mismatch: rec={r_lost:?} model={m_lost:?}"
              )),
              flags,
              stats,
            };
          }
          if rec.in_flight() != model.bytes_in_flight {
            return ReplayOutcome {
              mismatch: Some(format!(
                "step {step_idx} Ack({space:?}, ranges={ranges:?}) in_flight mismatch: rec={} model={}",
                rec.in_flight(),
                model.bytes_in_flight
              )),
              flags,
              stats,
            };
          }
          if m_had_cc_loss {
            let r_pc = rec.recovery_start().is_none();
            if r_pc != m_pc {
              return ReplayOutcome {
                mismatch: Some(format!(
                  "step {step_idx} Ack({space:?}, ranges={ranges:?}) persistent congestion verdict mismatch: rec_pc={r_pc} model_pc={m_pc}"
                )),
                flags,
                stats,
              };
            }
            if m_pc {
              stats.checked_persistent_congestion_acks += 1;
            }
          }
          let r_rec_start = rec.recovery_start().map(Time::as_nanos);
          if r_rec_start != model.congestion_recovery_start_time {
            return ReplayOutcome {
              mismatch: Some(format!(
                "step {step_idx} Ack({space:?}, ranges={ranges:?}) recovery_start mismatch: rec={r_rec_start:?} model={:?}",
                model.congestion_recovery_start_time
              )),
              flags,
              stats,
            };
          }

          let d = model.max_datagram_size;
          let min_w = 2 * d;
          let expected_ss = if m_cc_event {
            (w_before / 2).max(min_w)
          } else {
            ss_before
          };
          if rec.ssthresh() != expected_ss {
            return ReplayOutcome {
              mismatch: Some(format!(
                "step {step_idx} Ack({space:?}, ranges={ranges:?}) ssthresh mismatch: rec={} expected={expected_ss} (w_before={w_before} ss_before={ss_before} cc={m_cc_event} pc={m_pc})",
                rec.ssthresh()
              )),
              flags,
              stats,
            };
          }

          if m_cc_event || m_pc {
            ca_acked_lo = 0;
            ca_acked_hi = 0;
          }
          let mut w_lo = if m_pc {
            min_w
          } else if m_cc_event {
            expected_ss
          } else {
            w_before
          };
          let mut w_hi = w_lo;
          let mut a_lo = ca_acked_lo;
          let mut a_hi = ca_acked_hi;
          let rec_start_after = model.congestion_recovery_start_time;
          let mut saw_boundary_ca = false;

          for p in &m_newly_acked {
            if !p.in_flight || !p.current_path {
              continue;
            }
            if rec_start_after.is_some_and(|s| p.time_sent <= s) {
              continue;
            }
            if w_lo < w_hi {
              a_lo = 0;
              a_hi = w_hi.saturating_sub(1);
            }
            let v_lo = model.rfc78_utilization(w_lo, expected_ss);
            let v_hi = if w_hi == w_lo {
              v_lo
            } else {
              model.rfc78_utilization(w_hi, expected_ss)
            };
            if w_lo == w_hi {
              match v_lo {
                UtilizationVerdict::Utilized => stats.checked_rfc78_utilized += 1,
                UtilizationVerdict::Underutilized => stats.checked_rfc78_underutilized += 1,
                UtilizationVerdict::Boundary => {}
              }
            }
            let must_grow =
              v_lo == UtilizationVerdict::Utilized && v_hi == UtilizationVerdict::Utilized;
            let may_grow = !(v_lo == UtilizationVerdict::Underutilized
              && v_hi == UtilizationVerdict::Underutilized);
            if must_grow {
              step_newreno_ack(&mut w_lo, &mut a_lo, expected_ss, d, p.sent_bytes);
            } else if may_grow && w_lo >= expected_ss {
              saw_boundary_ca = true;
            }
            if may_grow {
              let straddles_ss = w_lo < expected_ss && w_hi >= expected_ss;
              step_newreno_ack(&mut w_hi, &mut a_hi, expected_ss, d, p.sent_bytes);
              if straddles_ss {
                let from_ss = expected_ss.saturating_sub(1).saturating_add(p.sent_bytes);
                if from_ss > w_hi {
                  w_hi = from_ss;
                  a_hi = 0;
                }
              }
            }
          }

          let r_w = rec.window();
          if !(w_lo..=w_hi).contains(&r_w) {
            return ReplayOutcome {
              mismatch: Some(format!(
                "step {step_idx} Ack({space:?}, ranges={ranges:?}) window mismatch: rec={r_w} expected=[{w_lo}, {w_hi}] (w_before={w_before} ss={expected_ss} cc={m_cc_event} pc={m_pc})"
              )),
              flags,
              stats,
            };
          }
          if r_w < expected_ss {
            ca_acked_lo = 0;
            ca_acked_hi = 0;
          } else if w_lo == w_hi && !saw_boundary_ca {
            ca_acked_lo = a_lo;
            ca_acked_hi = a_hi;
          } else {
            ca_acked_lo = 0;
            ca_acked_hi = r_w.saturating_sub(1);
          }
        }

        // Only after verifying this ACK's persistent-congestion verdict and
        // state, flag D3b if `min_rtt` diverged for subsequent steps.
        if m_pc && rec.min_rtt().map(|d| d.as_nanos() as u64) != Some(model.min_rtt) {
          flags.persistent_congestion = true;
        }
      }
      Op::FireDeadline { extra_ns } => {
        let view = View {
          client,
          confirmed,
          keys,
          waiting: [None, None],
          heard: Time::from_nanos(now_ns),
          may_send: true,
        };
        let Some(r_due) = rec.deadline(&view) else {
          continue;
        };

        if !confirmed && model.in_flight_loss_time_and_space().is_none() {
          flags.unconfirmed_pto = true;
        }
        let target = r_due.as_nanos().saturating_add(*extra_ns).max(now_ns);
        if target - now_ns > 30_000 * MS {
          continue;
        }
        now_ns = target;
        let view_now = View {
          client,
          confirmed,
          keys,
          waiting: [None, None],
          heard: Time::from_nanos(now_ns),
          may_send: true,
        };
        let w_before = rec.window();
        let ss_before = rec.ssthresh();
        let mut r_lost = Vec::new();
        let _ = rec.handle_deadline(Time::from_nanos(now_ns), &view_now, |pn, f| {
          if f == Fate::Lost {
            r_lost.push(u64::from(pn));
          }
        });
        let (m_lost_raw, m_pc, m_cc_event) =
          model.on_in_flight_loss_detection_timeout(now_ns, &view_now);
        if !rec.ecn_capable() {
          flags.ecn_disabled_by_pto = true;
        }
        let m_lost = lost_in_flight_pns(&m_lost_raw);
        r_lost.sort_unstable();
        if !flags.any() {
          if r_lost != m_lost {
            return ReplayOutcome {
              mismatch: Some(format!(
                "step {step_idx} FireDeadline lost mismatch: rec={r_lost:?} model={m_lost:?}"
              )),
              flags,
              stats,
            };
          }
          if rec.in_flight() != model.bytes_in_flight {
            return ReplayOutcome {
              mismatch: Some(format!(
                "step {step_idx} FireDeadline in_flight mismatch: rec={} model={}",
                rec.in_flight(),
                model.bytes_in_flight
              )),
              flags,
              stats,
            };
          }
        }
        if m_pc {
          // D3a: loss-timer persistent congestion diverges between Appendix A.9
          // and Recovery.
          flags.persistent_congestion = true;
        } else if !flags.any() {
          let min_w = 2 * model.max_datagram_size;
          let expected_ss = if m_cc_event {
            (w_before / 2).max(min_w)
          } else {
            ss_before
          };
          let expected_w = if m_cc_event { expected_ss } else { w_before };
          if rec.recovery_start().map(Time::as_nanos) != model.congestion_recovery_start_time {
            return ReplayOutcome {
              mismatch: Some(format!(
                "step {step_idx} FireDeadline recovery_start mismatch: rec={:?} model={:?}",
                rec.recovery_start().map(Time::as_nanos),
                model.congestion_recovery_start_time
              )),
              flags,
              stats,
            };
          }
          if rec.ssthresh() != expected_ss || rec.window() != expected_w {
            return ReplayOutcome {
              mismatch: Some(format!(
                "step {step_idx} FireDeadline cc mismatch: rec=(w={}, ss={}) expected=(w={expected_w}, ss={expected_ss})",
                rec.window(),
                rec.ssthresh()
              )),
              flags,
              stats,
            };
          }
          if m_cc_event {
            ca_acked_lo = 0;
            ca_acked_hi = 0;
          }
        }
      }
      Op::ConfirmAndDiscardHandshake { dt_ns } => {
        if confirmed {
          continue;
        }
        now_ns = now_ns.saturating_add(*dt_ns);
        confirmed = true;
        for sp in [Space::Initial, Space::Handshake] {
          if keys[sp.index()] {
            keys[sp.index()] = false;
            rec.discard(sp, |_, _| {});
            model.on_space_discarded(sp);
            sent_pns[sp.index()].clear();
            old_path_pns[sp.index()].clear();
            quiet_pns[sp.index()].clear();
            last_quiet[sp.index()] = None;
            probe_pns[sp.index()].clear();
            marked_pns[sp.index()].clear();
            peer_received[sp.index()].clear();
            peer_ect0[sp.index()] = 0;
            peer_ce[sp.index()] = 0;
            unprocessed_current_ce[sp.index()] = 0;
            unprocessed_old_ce[sp.index()] = 0;
          }
        }
      }
      Op::NewPath { dt_ns } => {
        now_ns = now_ns.saturating_add(*dt_ns);
        seen_new_path = true;
        stats.hit_new_path = true;
        let old_pto =
          model.smoothed_rtt + (4 * model.rttvar).max(K_GRANULARITY_NS) + model.max_ack_delay;
        let until = model
          .last_event_time
          .saturating_add(old_pto.saturating_mul(3));
        migrated_3pto_until = Some(migrated_3pto_until.map_or(until, |prev| prev.max(until)));
        for sp in Space::ALL {
          let si = sp.index();
          old_path_pns[si].extend(sent_pns[si].iter().copied());
          unprocessed_old_ce[si] += unprocessed_current_ce[si];
          unprocessed_current_ce[si] = 0;
          quiet_pns[si].clear();
          last_quiet[si] = None;
          probe_pns[si].clear();
        }
        ca_acked_lo = 0;
        ca_acked_hi = 0;
        rec.new_path();
        model.on_new_path();
        // Migration resets RTT, congestion state, PTO, and ECN capability on
        // both sides. If no unacked packets carry a pre-migration divergence
        // across paths, clear path-local flags so comparison resumes.
        if Space::ALL.iter().all(|&sp| {
          rec.ring_packets_len(sp) == 0 && model.spaces[sp.index()].sent_packets.is_empty()
        }) {
          flags.initial_ack_delay = false;
          flags.quiet_rtt_approx = false;
          flags.quiet_ce_boundary = false;
          flags.quiet_late_non_raising_ack = false;
          flags.old_path_ce_after_window = false;
          flags.old_path_ect0_masks_new_ce = false;
          flags.persistent_congestion = false;
          flags.path_probe_rtt = false;
          flags.ecn_disabled_by_pto = false;
        }
      }
      Op::RoomCheck { dt_ns, space } => {
        now_ns = now_ns.saturating_add(*dt_ns);
        model.last_event_time = model.last_event_time.max(now_ns);
        let r = rec.room(Time::from_nanos(now_ns), *space, confirmed);
        if matches!(r, Room::Full) {
          flags.full_ring_or_app_limited = true;
        }
      }
      Op::ProbeEvict { space } => {
        let cap = if *space == Space::Data {
          limits.max_packets_in_flight()
        } else {
          limits.handshake_packet_cap()
        };
        if rec.ring_packets_len(*space) >= cap {
          flags.full_ring_or_app_limited = true;
          let _ = rec.probe(*space, true, |_, _| {});
        }
      }
    }

    // Step-by-step comparison whenever no catalogued divergence is active.
    if !flags.any() {
      stats.compared_steps += 1;
      if seen_second_ack_only {
        stats.compared_after_second_ack_only += 1;
      }
      if seen_new_path {
        stats.compared_after_new_path += 1;
      }
      if seen_ce {
        stats.compared_after_ce += 1;
      }

      if rec.in_flight() != model.bytes_in_flight {
        return ReplayOutcome {
          mismatch: Some(format!(
            "step {step_idx} in_flight mismatch: rec={} model={}",
            rec.in_flight(),
            model.bytes_in_flight
          )),
          flags,
          stats,
        };
      }
      let view = View {
        client,
        confirmed,
        keys,
        waiting: [None, None],
        heard: Time::from_nanos(now_ns),
        may_send: true,
      };
      let r_dl = rec.deadline(&view).map(Time::as_nanos);
      if confirmed {
        let m_dl = model.in_flight_loss_detection_timer(&view);
        if r_dl != m_dl {
          return ReplayOutcome {
            mismatch: Some(format!(
              "step {step_idx} confirmed timer mismatch: rec={r_dl:?} model={m_dl:?}"
            )),
            flags,
            stats,
          };
        }
      } else if let Some((m_loss, _)) = model.in_flight_loss_time_and_space()
        && r_dl != Some(m_loss)
      {
        return ReplayOutcome {
          mismatch: Some(format!(
            "step {step_idx} unconfirmed loss-timer mismatch: rec={r_dl:?} model_loss={m_loss}"
          )),
          flags,
          stats,
        };
      }
    }
  }

  ReplayOutcome {
    mismatch: None,
    flags,
    stats,
  }
}

/// Shrinks a failing sequence to the shortest reproducing prefix and drops
/// unnecessary intermediate operations so any newly discovered difference is
/// immediately readable.
fn shrink_sequence(client: bool, max_pkts: usize, ops: &[Op]) -> (Vec<Op>, String) {
  let mut cur = ops.to_vec();
  let mut reason = replay_sequence(client, max_pkts, &cur)
    .mismatch
    .unwrap_or_default();

  // 1. Shorten to minimal failing prefix.
  for len in 1..=cur.len() {
    if let Some(m) = replay_sequence(client, max_pkts, &cur[..len]).mismatch {
      cur.truncate(len);
      reason = m;
      break;
    }
  }

  // 2. Greedily remove unnecessary single operations.
  let mut changed = true;
  while changed && cur.len() > 1 {
    changed = false;
    for i in 0..cur.len() {
      let mut cand = Vec::with_capacity(cur.len() - 1);
      cand.extend_from_slice(&cur[..i]);
      cand.extend_from_slice(&cur[(i + 1)..]);
      if let Some(m) = replay_sequence(client, max_pkts, &cand).mismatch {
        cur = cand;
        reason = m;
        changed = true;
        break;
      }
    }
  }
  (cur, reason)
}

/// Clean-subset randomized witness: exercises Initial/Handshake/Data, padded
/// non-eliciting packets, path probes, late ACKs reaching across the entire
/// sent history, split multi-range ACKs, packet and time threshold losses,
/// ECN ECT(0)/CE marks, and confirmed PTO + loss timers across 2,000 seeds.
///
/// Any disagreement on `(lost, in_flight, window, timer)` outside the
/// catalogued divergences shrinks automatically and fails the test with the
/// minimal sequence.
#[test]
fn witness_clean_subset_agrees_on_every_step() {
  let seeds = if cfg!(miri) { 12 } else { 2_000 };
  let steps = if cfg!(miri) { 28 } else { 85 };

  let mut compared_after_ce = 0usize;
  let mut checked_rfc78_utilized = 0usize;
  let mut checked_rfc78_underutilized = 0usize;
  let mut checked_persistent_congestion_acks = 0usize;

  for seed in 0..seeds {
    let mut rng = Rng::new(seed ^ 0x9002_2222_aaaa_5555);
    let client = rng.range(2) == 0;
    let mut ops = Vec::with_capacity(steps);
    let mut confirmed = false;
    let mut next_pn = [0u64; 3];

    // Confirm early on half the seeds so Data-space late/split ACKs get deep coverage.
    if rng.chance(0.5) {
      confirmed = true;
      ops.push(Op::ConfirmAndDiscardHandshake { dt_ns: MS });
    }

    for step in 0..steps {
      let dt_ns = if step > 6 && rng.chance(0.05) {
        (120 + rng.range(380)) * MS
      } else {
        (1 + rng.range(20)) * MS
      };
      if !confirmed && rng.chance(0.08) {
        confirmed = true;
        ops.push(Op::ConfirmAndDiscardHandshake { dt_ns });
        continue;
      }
      let space = if confirmed {
        Space::Data
      } else {
        match rng.range(3) {
          0 => Space::Initial,
          1 => Space::Handshake,
          _ => Space::Data,
        }
      };

      let roll = rng.range(100);
      if roll < 50 {
        let padded_only = rng.chance(0.15);
        let eliciting = !padded_only;
        let info = Sent {
          size: if padded_only {
            1200
          } else {
            (200 + rng.range(1_253)) as u16
          },
          eliciting,
          padded: padded_only || rng.chance(0.15),
          ecn: rng.chance(0.5),
          path_probe: eliciting && rng.chance(0.10),
        };
        next_pn[space.index()] += 1;
        ops.push(Op::Send { dt_ns, space, info });
      } else if roll < 88 {
        let n = next_pn[space.index()];
        if n == 0 {
          continue;
        }
        // Build late and split multi-range ACKs across the entire history.
        let mut picks = Vec::new();
        let count = 1 + rng.range(6) as usize;
        for _ in 0..count {
          let pn = if rng.chance(0.35) {
            rng.range(n)
          } else {
            let lo = n.saturating_sub(16);
            lo + rng.range(n - lo)
          };
          picks.push(pn);
        }
        let delay_ns = if space == Space::Initial {
          0
        } else {
          rng.range(40) * MS
        };
        ops.push(Op::Ack {
          dt_ns,
          space,
          pick_pns: picks,
          delay_ns,
          ecn_ce_inc: rng.chance(0.12),
        });
      } else {
        ops.push(Op::FireDeadline {
          extra_ns: rng.range(5) * MS,
        });
      }
    }

    let out = replay_sequence(client, 128, &ops);
    if out.mismatch.is_some() {
      let (min_ops, reason) = shrink_sequence(client, 128, &ops);
      panic!(
        "UNCATALOGUED DIVERGENCE on seed={seed} (client={client}): {reason}\nminimal sequence ({} ops): {min_ops:#?}",
        min_ops.len()
      );
    }
    compared_after_ce += out.stats.compared_after_ce;
    checked_rfc78_utilized += out.stats.checked_rfc78_utilized;
    checked_rfc78_underutilized += out.stats.checked_rfc78_underutilized;
    checked_persistent_congestion_acks += out.stats.checked_persistent_congestion_acks;
  }

  if !cfg!(miri) {
    assert!(
      compared_after_ce > 0,
      "clean subset never compared steps after an ECN CE rise"
    );
    assert!(
      checked_rfc78_utilized > 500,
      "clean subset checked too few RFC 9002 §7.8 Utilized ACKs: {checked_rfc78_utilized}"
    );
    assert!(
      checked_rfc78_underutilized > 500,
      "clean subset checked too few RFC 9002 §7.8 Underutilized ACKs: {checked_rfc78_underutilized}"
    );
    assert!(
      checked_persistent_congestion_acks > 0,
      "clean subset never verified an Op::Ack persistent-congestion verdict"
    );
  }
}

/// Dedicated witness exercising multiple ACK-only packets, path migrations
/// (`new_path`), and per-packet ECN CE together, asserting that step-by-step
/// comparison continues actively behind the second ACK-only packet, behind
/// `new_path`, and across CE rises.
#[test]
fn witness_ack_only_migration_and_ce_agree_on_every_step() {
  let seeds = if cfg!(miri) { 12 } else { 2_000 };
  let steps = if cfg!(miri) { 28 } else { 90 };

  let mut compared_after_second_ack_only = 0usize;
  let mut compared_after_new_path = 0usize;
  let mut compared_after_ce = 0usize;

  for seed in 0..seeds {
    let mut rng = Rng::new(seed ^ 0x9002_7777_ccce_0001);
    let client = rng.range(2) == 0;
    let mut ops = Vec::with_capacity(steps);
    ops.push(Op::ConfirmAndDiscardHandshake { dt_ns: MS });
    let mut next_pn = 0u64;

    for _ in 0..steps {
      let dt_ns = (1 + rng.range(25)) * MS;
      let roll = rng.range(100);
      if roll < 48 {
        let ack_only = rng.chance(0.30);
        let info = Sent {
          size: if ack_only {
            40
          } else {
            (400 + rng.range(1_053)) as u16
          },
          eliciting: !ack_only,
          padded: false,
          ecn: rng.chance(0.75),
          path_probe: false,
        };
        next_pn += 1;
        ops.push(Op::Send {
          dt_ns,
          space: Space::Data,
          info,
        });
      } else if roll < 84 {
        if next_pn == 0 {
          continue;
        }
        let mut picks = Vec::new();
        let count = 1 + rng.range(5) as usize;
        for _ in 0..count {
          let lo = next_pn.saturating_sub(14);
          picks.push(lo + rng.range(next_pn - lo));
        }
        ops.push(Op::Ack {
          dt_ns,
          space: Space::Data,
          pick_pns: picks,
          delay_ns: rng.range(30) * MS,
          ecn_ce_inc: rng.chance(0.18),
        });
      } else if roll < 94 {
        ops.push(Op::FireDeadline {
          extra_ns: rng.range(5) * MS,
        });
      } else {
        ops.push(Op::NewPath { dt_ns });
      }
    }

    let out = replay_sequence(client, 128, &ops);
    if out.mismatch.is_some() {
      let (min_ops, reason) = shrink_sequence(client, 128, &ops);
      panic!(
        "UNCATALOGUED DIVERGENCE in ack-only/migration/CE seed={seed}: {reason}\nminimal sequence ({} ops): {min_ops:#?}",
        min_ops.len()
      );
    }
    compared_after_second_ack_only += out.stats.compared_after_second_ack_only;
    compared_after_new_path += out.stats.compared_after_new_path;
    compared_after_ce += out.stats.compared_after_ce;
  }

  if !cfg!(miri) {
    assert!(
      compared_after_second_ack_only > 1_000,
      "expected deep comparison after 2nd ACK-only packet, got {compared_after_second_ack_only}"
    );
    assert!(
      compared_after_new_path > 1_000,
      "expected deep comparison after new_path(), got {compared_after_new_path}"
    );
    assert!(
      compared_after_ce > 1_000,
      "expected deep comparison after ECN CE, got {compared_after_ce}"
    );
  }
}

/// Full unconstrained stress witness: enables ACK-only packets, `new_path()`,
/// full 32-packet rings + `room()` + `probe()`, ECN CE, padded packets,
/// late/split ACKs, and unconfirmed timers all together across 2,000 seeds.
/// Verifies every divergence class fires across the corpus and that zero
/// uncatalogued divergences occur while comparison continues behind ACK-only
/// packets, migrations, and CE rises.
#[test]
fn witness_unconstrained_full_stress_and_coverage() {
  let seeds = if cfg!(miri) { 16 } else { 2_000 };
  let steps = if cfg!(miri) { 24 } else { 90 };

  let mut hit_initial_delay = 0usize;
  let mut hit_second_ack_only = 0usize;
  let mut hit_full_ring = 0usize;
  let mut hit_new_path = 0usize;
  let mut hit_unconfirmed = 0usize;
  let mut hit_ecn_unchanged = 0usize;
  let mut compared_after_second_ack_only = 0usize;
  let mut compared_after_new_path = 0usize;
  let mut compared_after_ce = 0usize;

  for seed in 0..seeds {
    let mut rng = Rng::new(seed ^ 0x9002_beef_cafe_1234);
    let client = rng.range(2) == 0;
    let mut ops = Vec::with_capacity(steps);
    let mut confirmed = false;
    let mut next_pn = [0u64; 3];

    let burst_seed = (seed % 8) == 0;
    if burst_seed {
      confirmed = true;
      ops.push(Op::ConfirmAndDiscardHandshake { dt_ns: MS });
    }
    for _ in 0..steps {
      let dt_ns = (1 + rng.range(45)) * MS;
      if !confirmed && rng.chance(0.06) {
        confirmed = true;
        ops.push(Op::ConfirmAndDiscardHandshake { dt_ns });
        continue;
      }
      let space = if confirmed {
        Space::Data
      } else {
        match rng.range(3) {
          0 => Space::Initial,
          1 => Space::Handshake,
          _ => Space::Data,
        }
      };

      let roll = rng.range(100);
      let send_cutoff = if burst_seed { 76 } else { 46 };
      let ack_cutoff = if burst_seed { 82 } else { 78 };
      if roll < send_cutoff {
        let mode = rng.range(10);
        let (eliciting, padded) = match mode {
          0..=1 => (false, false), // ACK-only (without data)
          2 => (false, true),      // padded non-eliciting
          3 => (true, true),       // padded eliciting
          _ => (true, false),      // regular eliciting
        };
        let info = Sent {
          size: if !eliciting && !padded {
            40
          } else {
            (100 + rng.range(1_353)) as u16
          },
          eliciting,
          padded,
          ecn: rng.chance(0.45),
          path_probe: eliciting && rng.chance(0.10),
        };
        next_pn[space.index()] += 1;
        ops.push(Op::Send { dt_ns, space, info });
      } else if roll < ack_cutoff {
        let n = next_pn[space.index()];
        if n == 0 {
          continue;
        }
        let mut picks = Vec::new();
        let count = 1 + rng.range(6) as usize;
        for _ in 0..count {
          picks.push(rng.range(n));
        }
        ops.push(Op::Ack {
          dt_ns,
          space,
          pick_pns: picks,
          delay_ns: rng.range(40) * MS,
          ecn_ce_inc: rng.chance(0.20),
        });
      } else if roll < 88 {
        ops.push(Op::FireDeadline {
          extra_ns: rng.range(10) * MS,
        });
      } else if roll < 92 {
        ops.push(Op::NewPath { dt_ns });
      } else if roll < 96 {
        ops.push(Op::RoomCheck { dt_ns, space });
      } else {
        ops.push(Op::ProbeEvict { space });
      }
    }

    let out = replay_sequence(client, 32, &ops);
    if out.mismatch.is_some() {
      let (min_ops, reason) = shrink_sequence(client, 32, &ops);
      panic!(
        "UNCATALOGUED DIVERGENCE in unconstrained stress seed={seed}: {reason}\nminimal sequence ({} ops): {min_ops:#?}",
        min_ops.len()
      );
    }
    if out.flags.initial_ack_delay {
      hit_initial_delay += 1;
    }
    if out.stats.hit_second_ack_only {
      hit_second_ack_only += 1;
    }
    if out.flags.full_ring_or_app_limited {
      hit_full_ring += 1;
    }
    if out.stats.hit_new_path {
      hit_new_path += 1;
    }
    if out.flags.unconfirmed_pto {
      hit_unconfirmed += 1;
    }
    if out.stats.hit_ecn_unchanged_largest {
      hit_ecn_unchanged += 1;
    }
    compared_after_second_ack_only += out.stats.compared_after_second_ack_only;
    compared_after_new_path += out.stats.compared_after_new_path;
    compared_after_ce += out.stats.compared_after_ce;
  }

  if !cfg!(miri) {
    assert!(hit_initial_delay > 0, "corpus never hit initial_ack_delay");
    assert!(
      hit_second_ack_only > 0,
      "corpus never hit multiple ACK-only packets"
    );
    assert!(
      hit_full_ring > 0,
      "corpus never hit full_ring_or_app_limited"
    );
    assert!(hit_new_path > 0, "corpus never hit new_path");
    assert!(hit_unconfirmed > 0, "corpus never hit unconfirmed_pto");
    assert!(
      hit_ecn_unchanged > 0,
      "corpus never hit ecn_unchanged_largest"
    );
    assert!(
      compared_after_second_ack_only > 0,
      "stress corpus never compared behind 2nd ACK-only packet"
    );
    assert!(
      compared_after_new_path > 0,
      "stress corpus never compared behind new_path()"
    );
    assert!(
      compared_after_ce > 0,
      "stress corpus never compared behind ECN CE"
    );
  }
}
