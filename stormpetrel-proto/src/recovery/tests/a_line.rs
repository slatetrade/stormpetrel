//! Simulated link with real `Recovery` and `Received` instances measuring
//! steady-state throughput on a lossless 100 Mbit/s 40 ms bottleneck and
//! Mathis-law throughput under 0.1% and 1% random loss.

use core::{cmp::Reverse, time::Duration};
use std::{collections::BinaryHeap, vec::Vec};

use crate::{
  frame::{Frame, decode_frame},
  limits::{CongestionAlgorithm, Limits},
  received::{EcnCodepoint, Received, Space},
  time::Time,
};

use super::{
  super::{Recovery, Room, Sent, View},
  MS, Rng,
};

const D: u64 = 1_452;
const NS: u64 = 1_000_000_000;

#[derive(Eq, PartialEq)]
enum Ev {
  Pace,
  Timer(u64),
  Rx(u64),
  LateAck(u64),
  Ack(Vec<u8>),
}

impl Ord for Ev {
  fn cmp(&self, other: &Self) -> core::cmp::Ordering {
    let rank = |e: &Self| match e {
      Self::Ack(_) => 0u8,
      Self::Rx(_) => 1,
      Self::LateAck(_) => 2,
      Self::Pace => 3,
      Self::Timer(_) => 4,
    };
    rank(self).cmp(&rank(other))
  }
}

impl PartialOrd for Ev {
  fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
    Some(self.cmp(other))
  }
}

struct LineSpec {
  rate_bps: u64,
  rtt_ms: u64,
  buf_pkts: u64,
  loss_prob: f64,
  secs: u64,
  skip_secs: u64,
}

fn simulate(alg: CongestionAlgorithm, line: LineSpec, seed: u64) -> f64 {
  let LineSpec {
    rate_bps,
    rtt_ms,
    buf_pkts,
    loss_prob,
    secs,
    skip_secs,
  } = line;
  let mut rng = Rng::new(seed ^ 0x1a11_0000_a11e_0001);
  let mut rec = Recovery::<u32>::new(true, Limits::new().with_congestion(alg));
  rec.set_datagram(D);
  let mut rx = Received::new(Space::Data);

  let one_way_ns = (rtt_ms * MS) / 2;
  let tx_ns = ((u128::from(NS) * 8 * u128::from(D)) / u128::from(rate_bps)) as u64;
  let end_ns = secs * NS;
  let skip_ns = skip_secs * NS;

  let mut q: BinaryHeap<Reverse<(u64, u64, Ev)>> = BinaryHeap::new();
  let mut seq = 0u64;
  let mut now_ns = 0u64;
  let mut free_ns = 0u64;
  let mut pace_wake: Option<u64> = None;
  let mut timer_gen = 0u64;
  let mut late_gen = 0u64;
  let mut delivered = 0u64;

  let view = View {
    client: true,
    confirmed: true,
    keys: [false, false, true],
    waiting: [None, None],
    heard: Time::from_nanos(0),
    may_send: true,
  };

  let push = |at: u64, ev: Ev, q: &mut BinaryHeap<Reverse<(u64, u64, Ev)>>, seq: &mut u64| {
    *seq += 1;
    q.push(Reverse((at, *seq, ev)));
  };

  let send_one = |rec: &mut Recovery<u32>,
                  now_ns: u64,
                  free_ns: &mut u64,
                  rng: &mut Rng,
                  q: &mut BinaryHeap<Reverse<(u64, u64, Ev)>>,
                  seq: &mut u64| {
    let pn = rec.sent(
      Time::from_nanos(now_ns),
      Space::Data,
      Sent {
        size: D as u16,
        eliciting: true,
        padded: false,
        ecn: false,
        path_probe: false,
      },
    );
    let start = now_ns.max(*free_ns);
    if start - now_ns <= buf_pkts.saturating_mul(tx_ns) && !rng.chance(loss_prob) {
      *free_ns = start + tx_ns;
      *seq += 1;
      q.push(Reverse((*free_ns + one_way_ns, *seq, Ev::Rx(pn))));
    }
  };

  let send_burst = |rec: &mut Recovery<u32>,
                    now_ns: u64,
                    free_ns: &mut u64,
                    pace_wake: &mut Option<u64>,
                    timer_gen: &mut u64,
                    rng: &mut Rng,
                    q: &mut BinaryHeap<Reverse<(u64, u64, Ev)>>,
                    seq: &mut u64| {
    loop {
      match rec.room(Time::from_nanos(now_ns), Space::Data, true) {
        Room::Octets(_) => send_one(rec, now_ns, free_ns, rng, q, seq),
        Room::Pace(until) => {
          let t = until.as_nanos();
          if pace_wake.is_none_or(|w| w <= now_ns || t < w) {
            *pace_wake = Some(t);
            push(t, Ev::Pace, q, seq);
          }
          break;
        }
        Room::Window | Room::Full => break,
      }
    }
    *timer_gen += 1;
    if let Some(dl) = rec.deadline(&view) {
      push(dl.as_nanos().max(now_ns + 1), Ev::Timer(*timer_gen), q, seq);
    }
  };

  send_burst(
    &mut rec,
    now_ns,
    &mut free_ns,
    &mut pace_wake,
    &mut timer_gen,
    &mut rng,
    &mut q,
    &mut seq,
  );

  while let Some(Reverse((t, _, ev))) = q.pop() {
    now_ns = t;
    if now_ns > end_ns {
      break;
    }
    let now = Time::from_nanos(now_ns);
    match ev {
      Ev::Pace => {
        send_burst(
          &mut rec,
          now_ns,
          &mut free_ns,
          &mut pace_wake,
          &mut timer_gen,
          &mut rng,
          &mut q,
          &mut seq,
        );
      }
      Ev::Timer(tag) => {
        if tag != timer_gen {
          continue;
        }
        let owed = rec.handle_deadline(now, &view, |_, _| {});
        for _ in 0..owed.get(Space::Data) {
          if rec.probe(Space::Data, true, |_, _| {}) {
            send_one(&mut rec, now_ns, &mut free_ns, &mut rng, &mut q, &mut seq);
          }
        }
        send_burst(
          &mut rec,
          now_ns,
          &mut free_ns,
          &mut pace_wake,
          &mut timer_gen,
          &mut rng,
          &mut q,
          &mut seq,
        );
      }
      Ev::Rx(pn) => {
        if rx.insert(now, pn, true, EcnCodepoint::NotEct) {
          if now_ns > skip_ns {
            delivered += D;
          }
          if rx.should_ack(now) {
            let mut buf = [0u8; 256];
            if let Some((len, _)) = rx.write(now, 256, 0, &mut buf) {
              late_gen += 1;
              push(
                now_ns + one_way_ns,
                Ev::Ack(buf[..len].to_vec()),
                &mut q,
                &mut seq,
              );
            }
          } else if let Some(dl) = rx.ack_deadline() {
            late_gen += 1;
            push(dl.as_nanos(), Ev::LateAck(late_gen), &mut q, &mut seq);
          }
        }
      }
      Ev::LateAck(tag) => {
        if tag == late_gen && rx.should_ack(now) {
          let mut buf = [0u8; 256];
          if let Some((len, _)) = rx.write(now, 256, 0, &mut buf) {
            push(
              now_ns + one_way_ns,
              Ev::Ack(buf[..len].to_vec()),
              &mut q,
              &mut seq,
            );
          }
        }
      }
      Ev::Ack(bytes) => {
        let (_, Frame::Ack(ack)) = decode_frame(&bytes).expect("ack") else {
          panic!("expected ACK");
        };
        let delay = Duration::from_micros(ack.ack_delay().saturating_mul(8));
        rec
          .handle_ack(now, Space::Data, &ack, delay, true, |_, _| {})
          .expect("valid ack");
        send_burst(
          &mut rec,
          now_ns,
          &mut free_ns,
          &mut pace_wake,
          &mut timer_gen,
          &mut rng,
          &mut q,
          &mut seq,
        );
      }
    }
  }

  (delivered as f64) * 8.0 / ((secs - skip_secs) as f64)
}

#[test]
fn a_line_lossless_100mbit_reaches_90_percent_for_both_algorithms() {
  if cfg!(miri) {
    let bps = simulate(
      CongestionAlgorithm::Cubic,
      LineSpec {
        rate_bps: 10_000_000,
        rtt_ms: 10,
        buf_pkts: 64,
        loss_prob: 0.0,
        secs: 2,
        skip_secs: 1,
      },
      1,
    );
    assert!(bps > 0.0);
    return;
  }
  let rate = 100_000_000u64;
  let rtt_ms = 40u64;
  let bdp_pkts = rate * rtt_ms / 8_000 / D;
  for alg in [CongestionAlgorithm::NewReno, CongestionAlgorithm::Cubic] {
    let bps = simulate(
      alg,
      LineSpec {
        rate_bps: rate,
        rtt_ms,
        buf_pkts: bdp_pkts,
        loss_prob: 0.0,
        secs: 20,
        skip_secs: 5,
      },
      1,
    );
    let util = bps / (rate as f64);
    assert!(
      util >= 0.90,
      "{alg:?} reached only {:.1}% of 100 Mbit/s (expected >= 90%)",
      util * 100.0
    );
  }
}

#[test]
fn a_line_newreno_random_loss_matches_mathis_formula_within_30_percent() {
  if cfg!(miri) {
    let bps = simulate(
      CongestionAlgorithm::NewReno,
      LineSpec {
        rate_bps: 10_000_000,
        rtt_ms: 10,
        buf_pkts: 64,
        loss_prob: 0.01,
        secs: 2,
        skip_secs: 1,
      },
      1,
    );
    assert!(bps > 0.0);
    return;
  }
  let rate = 1_000_000_000u64;
  let rtt_ms = 40u64;
  for &p in &[0.001f64, 0.01f64] {
    let mut sum = 0.0;
    for seed in 1..=3u64 {
      sum += simulate(
        CongestionAlgorithm::NewReno,
        LineSpec {
          rate_bps: rate,
          rtt_ms,
          buf_pkts: 1_000_000,
          loss_prob: p,
          secs: 40,
          skip_secs: 10,
        },
        seed,
      );
    }
    let avg = sum / 3.0;
    let mathis = 1.22 * (D as f64) * 8.0 / (0.040 * p.sqrt());
    let ratio = avg / mathis;
    assert!(
      (0.70..=1.30).contains(&ratio),
      "NewReno at p={p}: avg={:.2} Mbit/s, mathis={:.2} Mbit/s, ratio={ratio:.2}",
      avg / 1e6,
      mathis / 1e6
    );
  }
}

/// Simulates the receiving side of a long answer: ACK-only packets leave every
/// `gap_ns` while `MAX_DATA` leaves twice per round trip, and the peer's ACKs
/// arrive one `line_ns` later naming the newest ACK-only packet it had seen.
fn run_receiving_side(
  initial_rtt_ms: u64,
  line_ms: u64,
  gap_ns: u64,
  target_samples: usize,
) -> (Duration, Duration, Duration) {
  let mut rec = Recovery::<u32>::new(true, Limits::new());
  rec.set_peer_max_ack_delay(Duration::from_millis(25));

  // Establish initial RTT (handshake or prior steady path).
  let init_ns = initial_rtt_ms * MS;
  let init_rounds = if initial_rtt_ms < line_ms {
    20u64
  } else {
    1u64
  };
  let mut now_ns = 10 * MS;
  for _ in 0..init_rounds {
    assert!(matches!(
      rec.room(Time::from_nanos(now_ns), Space::Data, true),
      Room::Octets(_)
    ));
    let pn = rec.sent(
      Time::from_nanos(now_ns),
      Space::Data,
      Sent {
        size: 1_200,
        eliciting: true,
        padded: false,
        ecn: false,
        path_probe: false,
      },
    );
    now_ns += init_ns;
    let ack_buf = super::encode_ack_buf(&[(pn, pn)], None);
    rec
      .handle_ack(
        Time::from_nanos(now_ns),
        Space::Data,
        &super::decode_ack_buf(&ack_buf),
        Duration::ZERO,
        true,
        |_, _| {},
      )
      .expect("init ack");
    now_ns += MS;
  }

  let line_ns = line_ms * MS;
  let max_data_period = line_ns / 2;
  let mut next_max = now_ns;
  let mut pending: std::collections::VecDeque<(u64, u64, u64)> = std::collections::VecDeque::new();
  let mut samples = 0usize;

  while samples < target_samples {
    now_ns += gap_ns;
    let now = Time::from_nanos(now_ns);
    let q_pn = rec.sent(
      now,
      Space::Data,
      Sent {
        size: 40,
        eliciting: false,
        padded: false,
        ecn: false,
        path_probe: false,
      },
    );

    if now_ns >= next_max {
      next_max = now_ns + max_data_period;
      assert!(matches!(rec.room(now, Space::Data, true), Room::Octets(_)));
      let m_pn = rec.sent(
        now,
        Space::Data,
        Sent {
          size: 64,
          eliciting: true,
          padded: false,
          ecn: false,
          path_probe: false,
        },
      );
      // Peer acknowledges both the MAX_DATA packet and an ACK-only packet sent
      // just after it, arriving one full line RTT later.
      let q2 = rec.sent(
        now,
        Space::Data,
        Sent {
          size: 40,
          eliciting: false,
          padded: false,
          ecn: false,
          path_probe: false,
        },
      );
      let _ = q_pn;
      pending.push_back((now_ns + line_ns, m_pn, q2));
    }

    while pending.front().is_some_and(|&(due, _, _)| due <= now_ns) {
      let (_, m_pn, ack_hi) = pending.pop_front().unwrap();
      let ack_buf = super::encode_ack_buf(&[(m_pn, ack_hi)], None);
      rec
        .handle_ack(
          now,
          Space::Data,
          &super::decode_ack_buf(&ack_buf),
          Duration::ZERO,
          true,
          |_, _| {},
        )
        .expect("data ack");
      samples += 1;
    }
  }

  let pto = rec
    .rtt()
    .saturating_add(
      rec
        .rtt_var()
        .saturating_mul(4)
        .max(Duration::from_millis(1)),
    )
    .saturating_add(Duration::from_millis(25));
  (rec.rtt(), pto, rec.min_rtt().expect("min_rtt"))
}

#[test]
fn a_line_receiving_side_tracks_rtt_through_ack_only_stream() {
  // 10 Mbit/s (~1.92 ms per 2-packet ACK) and 100 Mbit/s (~0.192 ms per ACK).
  let gaps: &[(&str, u64)] = if cfg!(miri) {
    &[("10 Mbit/s", 1_920_000)]
  } else {
    &[("10 Mbit/s", 1_920_000), ("100 Mbit/s", 192_000)]
  };

  for &(rate, gap_ns) in gaps {
    // 300 ms handshake onto a 20 ms line: after 40 samples, smoothed_rtt < 30 ms
    // and PTO < 100 ms; min_rtt never drops below the 20 ms line.
    let (srtt, pto, min_rtt) = run_receiving_side(300, 20, gap_ns, 40);
    assert!(
      srtt < Duration::from_millis(30),
      "{rate} (300->20ms): srtt={srtt:?} >= 30ms"
    );
    assert!(
      pto < Duration::from_millis(100),
      "{rate} (300->20ms): pto={pto:?} >= 100ms"
    );
    assert!(
      min_rtt >= Duration::from_millis(20),
      "{rate} (300->20ms): min_rtt={min_rtt:?} < 20ms"
    );

    // 20 ms line suddenly shifts to 300 ms: after 20 samples, smoothed_rtt > 250 ms
    // and min_rtt stays >= 20 ms.
    let (srtt_up, _, min_rtt_up) = run_receiving_side(20, 300, gap_ns, 20);
    assert!(
      srtt_up > Duration::from_millis(250),
      "{rate} (20->300ms): srtt={srtt_up:?} <= 250ms"
    );
    assert!(
      min_rtt_up >= Duration::from_millis(20),
      "{rate} (20->300ms): min_rtt={min_rtt_up:?} < 20ms"
    );
  }
}

#[derive(Eq, PartialEq)]
enum BunchEv {
  Ack(Vec<u8>),
  Rx(u64),
  App,
  Pace,
  Timer(u64),
}

impl Ord for BunchEv {
  fn cmp(&self, other: &Self) -> core::cmp::Ordering {
    let rank = |e: &Self| match e {
      Self::Ack(_) => 0u8,
      Self::Rx(_) => 1,
      Self::App => 2,
      Self::Pace => 3,
      Self::Timer(_) => 4,
    };
    rank(self).cmp(&rank(other))
  }
}

impl PartialOrd for BunchEv {
  fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
    Some(self.cmp(other))
  }
}

/// Runs a 1200-octet CUBIC bottleneck with optional ACK bunching (`bunch_ns`)
/// and an optional application-limited middle phase (`limited_window_ns`),
/// returning `(utilization, w_start_pkts, w_end_pkts, phase2_trace, phase2_drops)`.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn run_cubic_line(
  rate_bps: u64,
  rtt_ms: u64,
  buf_pkts: u64,
  bunch_ns: u64,
  limited_phase: Option<(u64, u64, u64)>,
  until_ns: u64,
) -> (f64, u64, u64, u64, Vec<u64>, u64) {
  const MSS: u64 = 1_200;
  let mut rec = Recovery::<u32>::new(
    false,
    Limits::new().with_congestion(CongestionAlgorithm::Cubic),
  );
  rec.set_datagram(MSS);
  let mut rx = Received::new(Space::Data);

  let rtt_ns = rtt_ms * MS;
  let owd_ns = rtt_ns / 2;
  let tx_ns = ((u128::from(NS) * 8 * u128::from(MSS)) / u128::from(rate_bps)) as u64;
  let view = View {
    client: false,
    confirmed: true,
    keys: [false, false, true],
    waiting: [None, None],
    heard: Time::from_nanos(0),
    may_send: true,
  };

  let mut q: BinaryHeap<Reverse<(u64, u64, BunchEv)>> = BinaryHeap::new();
  let mut seq = 0u64;
  let mut free_ns = 0u64;
  let mut pace_at: Option<u64> = None;
  let mut timer_gen = 0u64;
  let mut delivered = 0u64;
  let mut drops = 0u64;
  let mut have = u64::MAX;
  let mut phase = 0u8;
  let mut w_start = 0u64;
  let mut w_settled = 0u64;
  let mut w_end = 0u64;
  let mut drops_at_phase2 = 0u64;
  let mut next_trace_ns = 0u64;
  let mut trace = Vec::new();

  let push =
    |at: u64, ev: BunchEv, q: &mut BinaryHeap<Reverse<(u64, u64, BunchEv)>>, seq: &mut u64| {
      *seq += 1;
      q.push(Reverse((at, *seq, ev)));
    };

  let send_one = |rec: &mut Recovery<u32>,
                  now_ns: u64,
                  free_ns: &mut u64,
                  drops: &mut u64,
                  q: &mut BinaryHeap<Reverse<(u64, u64, BunchEv)>>,
                  seq: &mut u64| {
    let _ = rec.item(Space::Data, 0);
    let pn = rec.sent(
      Time::from_nanos(now_ns),
      Space::Data,
      Sent {
        size: MSS as u16,
        eliciting: true,
        padded: false,
        ecn: false,
        path_probe: false,
      },
    );
    let start = now_ns.max(*free_ns);
    if start - now_ns > buf_pkts.saturating_mul(tx_ns) {
      *drops += 1;
      return;
    }
    *free_ns = start + tx_ns;
    push(*free_ns + owd_ns, BunchEv::Rx(pn), q, seq);
  };

  let send_burst = |rec: &mut Recovery<u32>,
                    now_ns: u64,
                    have: &mut u64,
                    free_ns: &mut u64,
                    drops: &mut u64,
                    pace_at: &mut Option<u64>,
                    timer_gen: &mut u64,
                    q: &mut BinaryHeap<Reverse<(u64, u64, BunchEv)>>,
                    seq: &mut u64| {
    loop {
      match rec.room(Time::from_nanos(now_ns), Space::Data, true) {
        Room::Octets(_) => {
          if *have == 0 {
            rec.idle();
            break;
          }
          if *have != u64::MAX {
            *have -= 1;
          }
          send_one(rec, now_ns, free_ns, drops, q, seq);
        }
        Room::Pace(until) => {
          let t = until.as_nanos();
          if pace_at.is_none_or(|w| w <= now_ns || t < w) {
            *pace_at = Some(t);
            push(t, BunchEv::Pace, q, seq);
          }
          break;
        }
        Room::Window | Room::Full => break,
      }
    }
    *timer_gen += 1;
    if let Some(dl) = rec.deadline(&view) {
      push(
        dl.as_nanos().max(now_ns + 1),
        BunchEv::Timer(*timer_gen),
        q,
        seq,
      );
    }
  };

  send_burst(
    &mut rec,
    0,
    &mut have,
    &mut free_ns,
    &mut drops,
    &mut pace_at,
    &mut timer_gen,
    &mut q,
    &mut seq,
  );

  while let Some(Reverse((t, _, ev))) = q.pop() {
    if t > until_ns {
      break;
    }
    if let Some((t0, t1, _burst)) = limited_phase {
      if phase == 0 && t >= t0 {
        phase = 1;
        have = 0;
        w_start = rec.window() / MSS;
        push(t, BunchEv::App, &mut q, &mut seq);
      }
      if phase == 1 && w_settled == 0 && t >= t0 + NS {
        w_settled = rec.window() / MSS;
      }
      if phase == 1 && t >= t1 {
        phase = 2;
        have = u64::MAX;
        w_end = rec.window() / MSS;
        drops_at_phase2 = drops;
        next_trace_ns = t1;
        send_burst(
          &mut rec,
          t,
          &mut have,
          &mut free_ns,
          &mut drops,
          &mut pace_at,
          &mut timer_gen,
          &mut q,
          &mut seq,
        );
      }
      if phase == 2 {
        while t >= next_trace_ns {
          trace.push(rec.window() / MSS);
          next_trace_ns += rtt_ns;
        }
      }
    }

    let now = Time::from_nanos(t);
    match ev {
      BunchEv::Rx(pn) => {
        if rx.insert(now, pn, true, EcnCodepoint::NotEct) {
          delivered += 1;
          if rx.should_ack(now) || phase == 1 {
            let mut buf = [0u8; 256];
            if let Some((len, _)) = rx.write(now, 256, 0, &mut buf) {
              let mut at = t + owd_ns;
              if bunch_ns > 0 {
                at = at.div_ceil(bunch_ns) * bunch_ns;
              }
              push(at, BunchEv::Ack(buf[..len].to_vec()), &mut q, &mut seq);
            }
          }
        }
      }
      BunchEv::Ack(bytes) => {
        let mut batch = std::vec![bytes];
        while let Some(Reverse((next_t, _, BunchEv::Ack(_)))) = q.peek() {
          if *next_t != t {
            break;
          }
          if let Some(Reverse((_, _, BunchEv::Ack(more)))) = q.pop() {
            batch.push(more);
          }
        }
        for wire in &batch {
          let (_, Frame::Ack(ack)) = decode_frame(wire).expect("ack") else {
            panic!("expected ACK");
          };
          let delay = Duration::from_micros(ack.ack_delay().saturating_mul(8));
          rec
            .handle_ack(now, Space::Data, &ack, delay, true, |_, _| {})
            .expect("valid ack");
        }
        send_burst(
          &mut rec,
          t,
          &mut have,
          &mut free_ns,
          &mut drops,
          &mut pace_at,
          &mut timer_gen,
          &mut q,
          &mut seq,
        );
      }
      BunchEv::App => {
        if phase == 1
          && let Some((_, _, burst)) = limited_phase
        {
          have = have.saturating_add(burst);
          send_burst(
            &mut rec,
            t,
            &mut have,
            &mut free_ns,
            &mut drops,
            &mut pace_at,
            &mut timer_gen,
            &mut q,
            &mut seq,
          );
          push(t + rtt_ns, BunchEv::App, &mut q, &mut seq);
        }
      }
      BunchEv::Pace => {
        pace_at = None;
        send_burst(
          &mut rec,
          t,
          &mut have,
          &mut free_ns,
          &mut drops,
          &mut pace_at,
          &mut timer_gen,
          &mut q,
          &mut seq,
        );
      }
      BunchEv::Timer(tag) => {
        if tag != timer_gen {
          continue;
        }
        let owed = rec.handle_deadline(now, &view, |_, _| {});
        for _ in 0..owed.get(Space::Data) {
          if rec.probe(Space::Data, true, |_, _| {}) {
            send_one(&mut rec, t, &mut free_ns, &mut drops, &mut q, &mut seq);
          }
        }
        send_burst(
          &mut rec,
          t,
          &mut have,
          &mut free_ns,
          &mut drops,
          &mut pace_at,
          &mut timer_gen,
          &mut q,
          &mut seq,
        );
      }
    }
  }

  let util =
    (delivered as f64) * (MSS as f64) * 8.0 / ((until_ns as f64 / 1e9) * (rate_bps as f64));
  (
    util,
    w_start,
    w_settled,
    w_end,
    trace,
    drops.saturating_sub(drops_at_phase2),
  )
}

#[test]
fn a_line_cubic_freezes_epoch_during_paced_underutilized_bursts() {
  // 20 Mbit/s, 100 ms RTT, 1 BDP buffer, CUBIC behind a loss, then 60 datagrams
  // per RTT (burst larger than the pacer bucket so each burst hits Room::Pace),
  // followed by bulk data. CUBIC's epoch must stay frozen while underutilized.
  let rate = 20_000_000u64;
  let rtt_ms = 100u64;
  let bdp = rate * rtt_ms / 8_000 / 1_200;
  let (t0, t1, t2) = if cfg!(miri) {
    (2 * NS, 6 * NS, 7 * NS)
  } else {
    (10 * NS, 610 * NS, 613 * NS)
  };
  let (_, w_start, w_settled, w_end, trace, phase2_drops) =
    run_cubic_line(rate, rtt_ms, bdp, 0, Some((t0, t1, 60)), t2);
  assert!(w_start >= 150, "expected post-loss window, got {w_start}");
  assert!(
    w_settled <= w_start + 5,
    "window grew unexpectedly while settling into limited phase: w_start={w_start}, w_settled={w_settled}"
  );
  assert_eq!(
    w_end, w_settled,
    "window must not grow while sending 60 datagrams per RTT"
  );
  if !cfg!(miri) {
    assert!(
      trace.len() >= 4,
      "expected at least 4 post-limited RTT samples, got {}",
      trace.len()
    );
    for (idx, &w) in trace[..4].iter().enumerate() {
      assert!(
        w <= w_end + 15,
        "CUBIC jumped at RTT {idx} after 600 s underutilized period: w_end={w_end}, trace={:?}",
        &trace[..trace.len().min(8)]
      );
    }
    assert!(
      phase2_drops <= 25,
      "excessive post-idle drops ({phase2_drops}); trace={:?}",
      &trace[..trace.len().min(8)]
    );
  }
}

#[test]
fn a_line_bunched_acks_grow_window_in_congestion_avoidance() {
  if cfg!(miri) {
    let rate = 20_000_000u64;
    let rtt_ms = 100u64;
    let bdp = rate * rtt_ms / 8_000 / 1_200;
    let (util, _, _, _, _, _) =
      run_cubic_line(rate, rtt_ms, (bdp / 10).max(8), 25 * MS, None, 3 * NS);
    assert!(util > 0.25, "miri bunched ACK sanity util={util:.3}");
    return;
  }

  // 50 Mbit/s, 600 ms RTT, 0.1 BDP buffer, 45 ms ACK bunches, 60 s:
  // window-limited flag reaches ~0.727 utilization (vs ~0.634 with per-packet check).
  let rate1 = 50_000_000u64;
  let rtt1 = 600u64;
  let buf1 = rate1 * rtt1 / 8_000 / 1_200 / 10;
  let (util1, _, _, _, _, _) = run_cubic_line(rate1, rtt1, buf1, 45 * MS, None, 60 * NS);
  assert!(
    util1 >= 0.70,
    "50 Mbit/s 600 ms 45 ms bunch reached only {util1:.3} (expected >= 0.70)"
  );

  // 200 Mbit/s, 100 ms RTT, 0.1 BDP buffer, 25 ms ACK bunches, 40 s:
  // window-limited flag reaches ~0.546 utilization (vs ~0.513 with per-packet check).
  let rate2 = 200_000_000u64;
  let rtt2 = 100u64;
  let buf2 = rate2 * rtt2 / 8_000 / 1_200 / 10;
  let (util2, _, _, _, _, _) = run_cubic_line(rate2, rtt2, buf2, 25 * MS, None, 40 * NS);
  assert!(
    util2 >= 0.53,
    "200 Mbit/s 100 ms 25 ms bunch reached only {util2:.3} (expected >= 0.53)"
  );
}
