//! Clean-room unit tests for RFC 9000 ACK generation and RFC 9002 / RFC 9438
//! loss recovery, RTT estimation, ECN validation, congestion control, and pacing.

mod acks;
mod loss;
mod pace;
mod probes;
mod window;

use core::time::Duration;
use std::vec::Vec;

use crate::{
  error::TransportError,
  frame::{AckRange, EcnCounts, Frame, decode_frame, encode_ack},
  limits::{CongestionAlgorithm, Limits},
  received::{Received, Space},
  time::Time,
};

use super::{
  super::{Fate, Recovery, Sent, View},
  collect_fates, decode_ack_buf, encode_ack_buf, ms, pkt,
};

pub(super) fn rec_with(client: bool, alg: CongestionAlgorithm) -> Recovery<u32> {
  let limits = Limits::new()
    .with_congestion(alg)
    .with_max_packets_in_flight(512)
    .with_max_items(512);
  Recovery::with_reserved(client, limits, std::alloc::Global).expect("reserve")
}

pub(super) fn confirmed_view(client: bool) -> View {
  View {
    client,
    confirmed: true,
    keys: [false, false, true],
    waiting: [None, None],
    heard: ms(0),
    may_send: true,
  }
}

pub(super) fn unconfirmed_view(client: bool, keys: [bool; 3]) -> View {
  View {
    client,
    confirmed: false,
    keys,
    waiting: [None, None],
    heard: ms(0),
    may_send: true,
  }
}

pub(super) fn encode_ack_with_delay(
  delay_ticks: u64,
  ranges: &[(u64, u64)],
  ecn: Option<EcnCounts>,
) -> Vec<u8> {
  let ack_ranges: Vec<AckRange> = ranges
    .iter()
    .map(|&(lo, hi)| AckRange::new(lo, hi).expect("valid range"))
    .collect();
  let mut buf = std::vec![0u8; 64 + ack_ranges.len() * 16];
  let len = encode_ack(delay_ticks, &ack_ranges, ecn, &mut buf).expect("encode ack");
  buf.truncate(len);
  buf
}

pub(super) fn ack_ranges_at(
  rec: &mut Recovery<u32>,
  now: Time,
  space: Space,
  ranges: &[(u64, u64)],
  ecn: Option<EcnCounts>,
  delay: Duration,
  confirmed: bool,
) -> Result<Vec<(u32, Fate)>, TransportError> {
  let buf = encode_ack_buf(ranges, ecn);
  let mut log = Vec::new();
  rec.handle_ack(
    now,
    space,
    &decode_ack_buf(&buf),
    delay,
    confirmed,
    collect_fates(&mut log),
  )?;
  Ok(log)
}

pub(super) fn establish_rtt(
  rec: &mut Recovery<u32>,
  space: Space,
  sent_at: Time,
  rtt: Duration,
) -> u64 {
  let pn = rec.sent(sent_at, space, pkt(1_200, true));
  let ack_at = sent_at.saturating_add(rtt);
  let confirmed = space == Space::Data;
  ack_ranges_at(
    rec,
    ack_at,
    space,
    &[(pn, pn)],
    None,
    Duration::ZERO,
    confirmed,
  )
  .expect("establish rtt ack");
  pn
}

pub(super) fn ecn_pkt(size: u16, eliciting: bool) -> Sent {
  Sent {
    size,
    eliciting,
    padded: false,
    ecn: true,
    path_probe: false,
  }
}

pub(super) fn padded_non_eliciting(size: u16) -> Sent {
  Sent {
    size,
    eliciting: false,
    padded: true,
    ecn: false,
    path_probe: false,
  }
}

pub(super) fn path_probe_pkt(size: u16) -> Sent {
  Sent {
    size,
    eliciting: true,
    padded: false,
    ecn: false,
    path_probe: true,
  }
}

pub(super) struct DecodedAck {
  pub(super) len: usize,
  pub(super) largest: u64,
  pub(super) ranges: Vec<AckRange>,
  pub(super) delay: u64,
  pub(super) ecn: Option<EcnCounts>,
}

pub(super) fn decode_received_ack(rx: &mut Received, now: Time, room: usize) -> Option<DecodedAck> {
  let mut buf = [0u8; 512];
  let (len, largest) = rx.write(now, room, &mut buf)?;
  let (used, Frame::Ack(ack)) = decode_frame(&buf[..len]).expect("decode written ack") else {
    panic!("expected ACK frame");
  };
  assert_eq!(used, len);
  let ranges: Vec<AckRange> = ack.ranges().collect();
  Some(DecodedAck {
    len,
    largest,
    ranges,
    delay: ack.ack_delay(),
    ecn: ack.ecn(),
  })
}
