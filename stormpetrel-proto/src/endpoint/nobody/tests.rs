use core::time::Duration;
use std::vec::Vec;

use super::*;
use crate::{
  cid::ConnectionId,
  keys::{
    Crypto,
    plain::Plain,
    reset::{MIN_RESET_LEN, RESET_CHANCE_LEN, is_reset, last_octets, write_reset},
  },
  packet::{
    InitialHeader, LongHeader, LongHeaderKind, ProtectedPacket, RetryHeader, VERSION_1,
    VERSION_NEGOTIATION, VersionNegotiationHeader, decode_packet,
  },
  packet_number::{EncodedPacketNumber, PacketNumberLen},
  time::Time,
};

#[derive(Clone)]
struct SplitMix64(u64);

impl SplitMix64 {
  const fn new(seed: u64) -> Self {
    Self(seed)
  }

  fn next_u64(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
  }

  fn next_usize(&mut self, bound: usize) -> usize {
    if bound == 0 {
      0
    } else {
      (self.next_u64() as usize) % bound
    }
  }

  fn fill_bytes(&mut self, dst: &mut [u8]) {
    let mut i = 0;
    while i < dst.len() {
      let bytes = self.next_u64().to_le_bytes();
      let take = (dst.len() - i).min(bytes.len());
      dst[i..i + take].copy_from_slice(&bytes[..take]);
      i += take;
    }
  }
}

fn make_unknown_version_datagram(
  version: u32,
  dcid: &[u8],
  scid: &[u8],
  total_len: usize,
  fixed_bit: bool,
) -> Vec<u8> {
  let first = 0x80u8 | if fixed_bit { 0x40 } else { 0x00 } | 0x03;
  let mut buf = Vec::with_capacity(total_len.max(7 + dcid.len() + scid.len()));
  buf.push(first);
  buf.extend_from_slice(&version.to_be_bytes());
  buf.push(u8::try_from(dcid.len()).unwrap());
  buf.extend_from_slice(dcid);
  buf.push(u8::try_from(scid.len()).unwrap());
  buf.extend_from_slice(scid);
  if buf.len() < total_len {
    buf.resize(total_len, 0xaa);
  }
  buf
}

fn make_vn_datagram(dcid: &[u8], scid: &[u8], versions: &[u32], total_len: usize) -> Vec<u8> {
  let mut hdr_buf = std::vec![0u8; 7 + dcid.len() + scid.len() + versions.len() * 4];
  let n = VersionNegotiationHeader::new(dcid, scid, versions)
    .encode(&mut hdr_buf)
    .unwrap();
  hdr_buf.truncate(n);
  if hdr_buf.len() < total_len {
    let extra = (total_len - hdr_buf.len()).div_ceil(4);
    for i in 0..extra {
      let v = 0x0a0a_0a0a ^ ((u32::try_from(i).unwrap() & 0x0f) << 28);
      hdr_buf.extend_from_slice(&v.to_be_bytes());
    }
  }
  hdr_buf
}

fn make_short_datagram(dcid: &[u8], total_len: usize, fixed_bit: bool) -> Vec<u8> {
  let first = if fixed_bit { 0x40u8 } else { 0x00u8 } | 0x01;
  let mut buf = Vec::with_capacity(total_len.max(1 + dcid.len()));
  buf.push(first);
  buf.extend_from_slice(dcid);
  if buf.len() < total_len {
    buf.resize(total_len, 0x5c);
  }
  buf
}

fn is_grease_version(v: u32) -> bool {
  (v & 0x0f0f_0f0f) == 0x0a0a_0a0a
}

fn plain_crypto() -> Plain {
  Plain::new(0x55)
}

// ── destination() tests ─────────────────────────────────────────────────────

#[test]
fn destination_reads_short_and_long_headers() {
  assert_eq!(destination(&[], 8), None);
  assert_eq!(destination(&[0x40], 1), None);
  assert_eq!(destination(&[0x40, 1, 2, 3], 4), None);
  assert_eq!(destination(&[0x40, 1, 2, 3, 4], 4), Some(&[1, 2, 3, 4][..]));
  assert_eq!(destination(&[0x40], 0), Some(&[][..]));
  // Short header with fixed bit 0 still follows RFC 8999 §5.2 layout.
  assert_eq!(destination(&[0x00, 9, 8, 7], 3), Some(&[9, 8, 7][..]));
  // Short header with id_len > MAX_CID_LEN (20) is rejected.
  let long_short = [0x40u8; 32];
  assert_eq!(destination(&long_short, 20), Some(&long_short[1..21]));
  assert_eq!(destination(&long_short, 21), None);

  // Long header (v1, VN, and unknown version with up to 255-byte DCID).
  assert_eq!(destination(&[0xc0, 0, 0, 0, 1], 8), None);
  assert_eq!(destination(&[0xc0, 0, 0, 0, 1, 4, 1, 2, 3], 8), None);
  assert_eq!(
    destination(&[0xc0, 0, 0, 0, 1, 4, 1, 2, 3, 4, 0], 8),
    Some(&[1, 2, 3, 4][..])
  );
  let big_dcid = [0x7bu8; 255];
  let unk = make_unknown_version_datagram(0xfeed_face, &big_dcid, &[1, 2], 1_200, false);
  assert_eq!(destination(&unk, 8), Some(&big_dcid[..]));

  let vn = make_vn_datagram(&[0xaa, 0xbb], &[0xcc], &[VERSION_1], 64);
  assert_eq!(destination(&vn, 8), Some(&[0xaa, 0xbb][..]));
}

// ── Table row tests ─────────────────────────────────────────────────────────

fn check_no_answer_to_vn(mut nobody: Nobody) {
  let crypto = plain_crypto();
  let vn = make_vn_datagram(&[1, 2, 3, 4], &[5, 6, 7, 8], &[VERSION_1], 1_200);
  assert!(vn.len() >= MIN_VN_DATAGRAM_LEN);
  let mut out = [0u8; 1_500];
  let len = nobody.answer(
    Time::from_nanos(1_000_000),
    &vn,
    8,
    &crypto,
    |buf| buf.fill(0x21),
    &mut out,
  );
  assert_eq!(len, 0, "must never answer a Version Negotiation packet");
}

#[test]
fn row_1_long_header_version_zero_gets_no_answer() {
  check_no_answer_to_vn(Nobody::new());

  // Also test short VN and malformed VN (empty version list / version 0 inside list).
  let mut nobody = Nobody::new();
  let crypto = plain_crypto();
  let mut out = [0u8; 1_500];
  let short_vn = make_vn_datagram(&[1, 2], &[3, 4], &[VERSION_1], 0);
  assert_eq!(
    nobody.answer(Time::from_nanos(0), &short_vn, 8, &crypto, |_| {}, &mut out),
    0
  );
  let mut malformed_vn = std::vec![0x80, 0, 0, 0, 0, 2, 1, 2, 2, 3, 4];
  malformed_vn.resize(1_200, 0);
  assert_eq!(
    nobody.answer(
      Time::from_nanos(0),
      &malformed_vn,
      8,
      &crypto,
      |_| {},
      &mut out
    ),
    0
  );
}

#[test]
fn row_2_unknown_version_at_least_1200_gets_version_negotiation() {
  let mut nobody = Nobody::new();
  let crypto = plain_crypto();
  let mut out = [0u8; 1_500];

  for (dcid_len, scid_len, fixed_bit) in [
    (0usize, 0usize, true),
    (8, 12, true),
    (20, 20, true),
    (255, 255, false),
  ] {
    let dcid: Vec<u8> = (0..dcid_len).map(|i| (i as u8).wrapping_mul(3)).collect();
    let scid: Vec<u8> = (0..scid_len)
      .map(|i| (i as u8).wrapping_add(0x80))
      .collect();
    let dgram = make_unknown_version_datagram(0xdead_beef, &dcid, &scid, 1_200, fixed_bit);

    let len = nobody.answer(
      Time::from_nanos(5_000_000),
      &dgram,
      8,
      &crypto,
      |buf| {
        for (idx, b) in buf.iter_mut().enumerate() {
          *b = 0x40u8.wrapping_add(idx as u8);
        }
      },
      &mut out,
    );
    assert!(len > 0);
    assert!(len <= dgram.len());
    assert_eq!(len, 15 + dcid_len + scid_len);
    assert_ne!(out[0] & 0x80, 0);
    assert_ne!(out[0] & 0x40, 0);

    let (consumed, parsed) = decode_packet(&out[..len], 8).unwrap();
    assert_eq!(consumed, len);
    let ProtectedPacket::VersionNegotiation(vn) = parsed else {
      panic!("expected VersionNegotiation, got {parsed:?}");
    };
    assert_eq!(vn.dcid(), scid.as_slice());
    assert_eq!(vn.scid(), dcid.as_slice());
    let vers: Vec<u32> = vn.supported_versions().collect();
    assert_eq!(vers.len(), 2);
    assert!(is_grease_version(vers[0]));
    assert_ne!(vers[0], 0xdead_beef);
    assert_ne!(vers[0], VERSION_NEGOTIATION);
    assert_ne!(vers[0], VERSION_1);
    assert_eq!(vers[1], VERSION_1);
  }

  // Output buffer too small -> 0 without panicking.
  let dgram = make_unknown_version_datagram(0x1234_5678, &[1; 16], &[2; 16], 1_200, true);
  let mut tiny = [0u8; 46]; // needs 15 + 32 = 47
  assert_eq!(
    nobody.answer(Time::from_nanos(0), &dgram, 8, &crypto, |_| {}, &mut tiny),
    0
  );
}

fn check_grease_never_matches_client_version(mut nobody: Nobody) {
  let crypto = plain_crypto();
  let mut out = [0u8; 1_500];
  for &(client_ver, draw_bytes, expected_grease) in &[
    (
      0x3a5a_7a9au32,
      [0x31u8, 0x52, 0x73, 0x94, 0x05],
      0x2a5a_7a9au32,
    ),
    (
      0x0a0a_0a0au32,
      [0x00u8, 0x00, 0x00, 0x00, 0x3f],
      0x1a0a_0a0au32,
    ),
    (
      0xfafa_fafau32,
      [0xffu8, 0xff, 0xff, 0xff, 0x00],
      0xeafa_fafau32,
    ),
  ] {
    let dgram = make_unknown_version_datagram(client_ver, &[1, 2, 3], &[4, 5], 1_200, true);
    let len = nobody.answer(
      Time::from_nanos(10_000_000),
      &dgram,
      8,
      &crypto,
      |buf| {
        for (i, b) in buf.iter_mut().enumerate() {
          *b = draw_bytes[i % draw_bytes.len()];
        }
      },
      &mut out,
    );
    assert!(len > 0);
    let (_, ProtectedPacket::VersionNegotiation(vn)) = decode_packet(&out[..len], 8).unwrap()
    else {
      panic!("expected VersionNegotiation");
    };
    let vers: Vec<u32> = vn.supported_versions().collect();
    assert_eq!(vers.len(), 2);
    assert!(is_grease_version(vers[0]));
    assert_ne!(
      vers[0], client_ver,
      "drawn GREASE version must not match client's version"
    );
    assert_eq!(vers[0], expected_grease);
    assert_eq!(vers[1], VERSION_1);
  }
}

#[test]
fn row_2_unknown_version_grease_collision_flips_first_octet() {
  check_grease_never_matches_client_version(Nobody::new());
}

#[test]
fn row_3_unknown_version_below_1200_gets_no_answer() {
  let mut nobody = Nobody::new();
  let crypto = plain_crypto();
  let mut out = [0u8; 1_500];
  let short_dgram = make_unknown_version_datagram(0x0000_0002, &[1; 8], &[2; 8], 1_199, true);
  assert_eq!(short_dgram.len(), 1_199);
  assert_eq!(
    nobody.answer(
      Time::from_nanos(0),
      &short_dgram,
      8,
      &crypto,
      |buf| buf.fill(0x11),
      &mut out,
    ),
    0
  );

  let ok_dgram = make_unknown_version_datagram(0x0000_0002, &[1; 8], &[2; 8], 1_200, true);
  assert!(
    nobody.answer(
      Time::from_nanos(0),
      &ok_dgram,
      8,
      &crypto,
      |buf| buf.fill(0x11),
      &mut out,
    ) > 0
  );
}

#[test]
fn row_4_our_version_long_headers_get_no_answer() {
  let mut nobody = Nobody::new();
  let crypto = plain_crypto();
  let mut out = [0u8; 1_500];
  let dcid = ConnectionId::from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
  let scid = ConnectionId::from_slice(&[9, 8, 7, 6, 5, 4, 3, 2]).unwrap();
  let pn = EncodedPacketNumber::new(PacketNumberLen::Two, 1);

  // Initial (VERSION_1), >= 1200 octets.
  let mut init = std::vec![0u8; 1_200];
  let w = InitialHeader::new(dcid, scid, &[], 1_100, pn)
    .encode(&mut init)
    .unwrap();
  let init_len = w.len() + 1_100;
  init.resize(init_len.max(1_200), 0);
  assert_eq!(
    nobody.answer(Time::from_nanos(0), &init, 8, &crypto, |_| {}, &mut out),
    0
  );

  // 0-RTT and Handshake (VERSION_1), >= 1200 octets.
  for kind in [LongHeaderKind::ZeroRtt, LongHeaderKind::Handshake] {
    let mut pkt = std::vec![0u8; 1_200];
    let w = LongHeader::new(kind, dcid, scid, 1_100, pn)
      .encode(&mut pkt)
      .unwrap();
    pkt.resize((w.len() + 1_100).max(1_200), 0);
    assert_eq!(
      nobody.answer(Time::from_nanos(0), &pkt, 8, &crypto, |_| {}, &mut out),
      0
    );
  }

  // Retry (VERSION_1), >= 1200 octets.
  let token = [0x42u8; 1_161];
  let mut retry = std::vec![0u8; 1_300];
  let n = RetryHeader::new(dcid, scid, &token, [0x99; 16])
    .encode(&mut retry)
    .unwrap();
  retry.truncate(n);
  assert!(retry.len() >= 1_200);
  assert_eq!(
    nobody.answer(Time::from_nanos(0), &retry, 8, &crypto, |_| {}, &mut out),
    0
  );
}

#[test]
fn row_5_short_header_with_quic_bit_gets_reset_rate_limited() {
  let mut nobody = Nobody::new();
  let crypto = plain_crypto();
  let id_bytes = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
  let cid = ConnectionId::from_slice(&id_bytes).unwrap();
  let dgram = make_short_datagram(&id_bytes, 64, true);
  let mut out = [0u8; 128];

  // First reset succeeds even at t = 0.
  let len1 = nobody.answer(
    Time::from_nanos(0),
    &dgram,
    8,
    &crypto,
    |buf| buf.fill(0x77),
    &mut out,
  );
  assert!(len1 >= MIN_RESET_LEN);
  assert!(len1 < dgram.len());
  assert_eq!(out[0] & 0xc0, 0x40);
  let tok = last_octets(&out[..len1]).unwrap();
  assert!(is_reset(&tok, &[crypto.reset_token(&cid)]));

  // One nanosecond before RESET_EVERY -> suppressed.
  let just_before = Time::from_nanos((RESET_EVERY.as_nanos() as u64) - 1);
  assert_eq!(
    nobody.answer(
      just_before,
      &dgram,
      8,
      &crypto,
      |buf| buf.fill(0x77),
      &mut out,
    ),
    0
  );

  // Exactly RESET_EVERY -> allowed again.
  let at_boundary = Time::from_nanos(RESET_EVERY.as_nanos() as u64);
  let len2 = nobody.answer(
    at_boundary,
    &dgram,
    8,
    &crypto,
    |buf| buf.fill(0x77),
    &mut out,
  );
  assert_eq!(len2, len1);

  // Version Negotiation is unaffected by the reset rate limit!
  let unk = make_unknown_version_datagram(0x0000_00ff, &[1; 8], &[2; 8], 1_200, true);
  assert!(
    nobody.answer(
      at_boundary,
      &unk,
      8,
      &crypto,
      |buf| buf.fill(0x33),
      &mut out,
    ) > 0
  );

  // Saturation near u64::MAX never breaks rate limiting.
  let near_max = Time::from_nanos(u64::MAX - 5_000_000);
  assert!(
    nobody.answer(near_max, &dgram, 8, &crypto, |buf| buf.fill(0x22), &mut out) >= MIN_RESET_LEN
  );
  assert_eq!(
    nobody.answer(
      Time::from_nanos(u64::MAX),
      &dgram,
      8,
      &crypto,
      |buf| buf.fill(0x22),
      &mut out,
    ),
    0
  );
}

fn check_unwritten_reset_does_not_set_time(mut nobody: Nobody) {
  let crypto = plain_crypto();
  let t0 = Time::from_nanos(100_000_000);
  let t1 = t0.saturating_add(Duration::from_millis(1));
  let mut out = [0u8; 128];

  // Case A: empty ID (`id_len == 0`) -> write_reset returns None.
  let empty_id_dgram = make_short_datagram(&[], 64, true);
  assert_eq!(
    nobody.answer(t0, &empty_id_dgram, 0, &crypto, |b| b.fill(0), &mut out),
    0
  );

  // Case B: datagram too short to answer with a shorter reset (`len == 21`).
  let short_dgram = make_short_datagram(&[1, 2, 3, 4], MIN_RESET_LEN, true);
  assert_eq!(
    nobody.answer(t0, &short_dgram, 4, &crypto, |b| b.fill(0), &mut out),
    0
  );

  // Case C: `out` too small for the reset length drawn by `write_reset`.
  let ok_dgram = make_short_datagram(&[1, 2, 3, 4], 64, true);
  let mut tiny = [0u8; 20];
  assert_eq!(
    nobody.answer(t0, &ok_dgram, 4, &crypto, |b| b.fill(0), &mut tiny),
    0
  );

  // Only 1 ms later (< 20 ms), a valid reset MUST still succeed because none was written!
  let len = nobody.answer(t1, &ok_dgram, 4, &crypto, |b| b.fill(0), &mut out);
  assert!(
    len >= MIN_RESET_LEN,
    "cooldown must not arm when no reset was written"
  );
}

#[test]
fn row_5_short_header_unwritable_does_not_arm_rate_limit() {
  check_unwritten_reset_does_not_set_time(Nobody::new());

  // Also test each individual unwritable cause in isolation.
  let crypto = plain_crypto();
  let t0 = Time::from_nanos(50_000_000);
  let t1 = t0.saturating_add(Duration::from_millis(1));
  let valid = make_short_datagram(&[1, 2, 3, 4], 64, true);
  let mut out = [0u8; 128];

  // Isolation A: id_len == 0
  let mut n1 = Nobody::new();
  assert_eq!(
    n1.answer(
      t0,
      &make_short_datagram(&[], 64, true),
      0,
      &crypto,
      |b| b.fill(0),
      &mut out
    ),
    0
  );
  assert!(n1.answer(t1, &valid, 4, &crypto, |b| b.fill(0), &mut out) >= MIN_RESET_LEN);

  // Isolation B: datagram len == 21
  let mut n2 = Nobody::new();
  assert_eq!(
    n2.answer(
      t0,
      &make_short_datagram(&[1, 2, 3, 4], 21, true),
      4,
      &crypto,
      |b| b.fill(0),
      &mut out
    ),
    0
  );
  assert!(n2.answer(t1, &valid, 4, &crypto, |b| b.fill(0), &mut out) >= MIN_RESET_LEN);

  // Isolation C: tiny out buffer
  let mut n3 = Nobody::new();
  let mut tiny = [0u8; 20];
  assert_eq!(
    n3.answer(t0, &valid, 4, &crypto, |b| b.fill(0), &mut tiny),
    0
  );
  assert!(n3.answer(t1, &valid, 4, &crypto, |b| b.fill(0), &mut out) >= MIN_RESET_LEN);
}

#[test]
fn row_5_two_endpoints_answering_each_other_fall_silent() {
  let mut a = Nobody::new();
  let mut b = Nobody::new();
  let crypto = plain_crypto();
  let mut cur = make_short_datagram(&[0xaa; 8], 1_200, true);
  let mut now = Time::from_nanos(0);
  let mut out = [0u8; 1_200];

  let mut rounds = 0usize;
  loop {
    let responder = if rounds % 2 == 0 { &mut a } else { &mut b };
    let n = responder.answer(now, &cur, 8, &crypto, |buf| buf.fill(0xff), &mut out);
    if n == 0 {
      break;
    }
    assert!(n < cur.len(), "each reset must be strictly shorter");
    cur = out[..n].to_vec();
    now = now.saturating_add(RESET_EVERY);
    rounds += 1;
    assert!(rounds <= 64, "reset ping-pong failed to terminate");
  }
  assert!(rounds > 0);
  assert_eq!(cur.len(), MIN_RESET_LEN);
}

#[test]
fn row_6_short_header_without_quic_bit_and_unreadable_get_no_answer() {
  let mut nobody = Nobody::new();
  let crypto = plain_crypto();
  let mut out = [0u8; 1_500];
  let now = Time::from_nanos(1_000_000);

  // Empty.
  assert_eq!(nobody.answer(now, &[], 8, &crypto, |_| {}, &mut out), 0);
  // Short header without QUIC bit (e.g. STUN / DTLS multiplexed on same port).
  let no_quic_bit = make_short_datagram(&[1, 2, 3, 4, 5, 6, 7, 8], 64, false);
  assert_eq!(
    nobody.answer(now, &no_quic_bit, 8, &crypto, |_| {}, &mut out),
    0
  );
  // Short header with invalid id_len > 20.
  let ok_short = make_short_datagram(&[1; 20], 64, true);
  assert_eq!(
    nobody.answer(now, &ok_short, 21, &crypto, |_| {}, &mut out),
    0
  );
  // Truncated long header (only 5 bytes).
  assert_eq!(
    nobody.answer(
      now,
      &[0xc0, 0xde, 0xad, 0xbe, 0xef],
      8,
      &crypto,
      |_| {},
      &mut out
    ),
    0
  );
  // Long header with DCID len exceeding datagram length.
  assert_eq!(
    nobody.answer(
      now,
      &[0xc0, 0xde, 0xad, 0xbe, 0xef, 50, 1, 2, 3],
      8,
      &crypto,
      |_| {},
      &mut out
    ),
    0
  );
  // QUIC v1 long header with DCID > 20 bytes (unreadable as v1).
  let mut bad_v1 = std::vec![0xc0, 0, 0, 0, 1, 21];
  bad_v1.resize(1_200, 0x11);
  assert_eq!(nobody.answer(now, &bad_v1, 8, &crypto, |_| {}, &mut out), 0);
}

// ── Regression tests for named mistakes ─────────────────────────────────────

#[test]
fn mistake_01_no_answer_to_version_negotiation() {
  check_no_answer_to_vn(Nobody::new());
}

#[test]
fn mistake_02_unwritten_reset_does_not_set_time() {
  check_unwritten_reset_does_not_set_time(Nobody::new());
}

#[test]
fn mistake_03_grease_never_matches_client_version() {
  check_grease_never_matches_client_version(Nobody::new());
}

// ── Simulation door tests ───────────────────────────────────────────────────

#[cfg(feature = "simulation")]
#[test]
fn simulation_marks_all_five_bits_covered_and_cleared() {
  use crate::simulation::MARKS;

  for (slot, name) in MARKS.iter().enumerate().take(79).skip(74) {
    assert!(!name.is_empty(), "MARKS[{slot}] must be named");
  }

  let mut nobody = Nobody::new();
  let crypto = plain_crypto();
  let mut out = [0u8; 1_500];
  let t0 = Time::from_nanos(10_000_000);

  // 1. Short VN dropped (bit 76).
  let short_unk = make_unknown_version_datagram(0x1234_5678, &[1; 4], &[2; 4], 1_199, true);
  assert_eq!(
    nobody.answer(t0, &short_unk, 8, &crypto, |_| {}, &mut out),
    0
  );

  // 2. VN written + GREASE collision flipped (bits 74, 75).
  let col_unk = make_unknown_version_datagram(0x1a2a_3a4a, &[1; 4], &[2; 4], 1_200, true);
  assert!(
    nobody.answer(
      t0,
      &col_unk,
      8,
      &crypto,
      |buf| {
        let src = [0x10u8, 0x20, 0x30, 0x40, 0x07];
        for (i, b) in buf.iter_mut().enumerate() {
          *b = src[i % src.len()];
        }
      },
      &mut out,
    ) > 0
  );

  // 3. Unwritable reset (bit 78).
  let too_short = make_short_datagram(&[1; 8], MIN_RESET_LEN, true);
  assert_eq!(
    nobody.answer(t0, &too_short, 8, &crypto, |_| {}, &mut out),
    0
  );

  // 4. Valid reset + rate-limited reset (bit 77).
  let ok_short = make_short_datagram(&[1; 8], 64, true);
  assert!(nobody.answer(t0, &ok_short, 8, &crypto, |b| b.fill(0x55), &mut out) > 0);
  assert_eq!(
    nobody.answer(
      t0.saturating_add(Duration::from_millis(5)),
      &ok_short,
      8,
      &crypto,
      |b| b.fill(0x55),
      &mut out,
    ),
    0
  );

  let bits = nobody.marks();
  for bit in 74..79u32 {
    assert_ne!(bits & (1u128 << bit), 0, "expected mark bit {bit} set");
  }
  assert_eq!(nobody.marks(), 0, "marks() must clear after reading");
  assert!(nobody.check().is_ok());
}

#[cfg(feature = "simulation")]
#[test]
fn simulation_digest_distinguishes_state_and_check_passes() {
  let mut a = Nobody::new();
  let b = Nobody::new();
  assert_eq!(a.digest(), b.digest());
  assert!(a.check().is_ok());

  let crypto = plain_crypto();
  let mut out = [0u8; 128];
  let dgram = make_short_datagram(&[7; 8], 64, true);
  assert!(
    a.answer(
      Time::from_nanos(0),
      &dgram,
      8,
      &crypto,
      |b| b.fill(1),
      &mut out
    ) > 0
  );
  assert_ne!(a.digest(), b.digest());
  assert!(a.check().is_ok());
}

// ── Independent second model (10,000 seeds x 200 steps) ─────────────────────

struct ModelNobody {
  last_reset: Option<Time>,
}

impl ModelNobody {
  const fn new() -> Self {
    Self { last_reset: None }
  }

  fn destination(datagram: &[u8], id_len: usize) -> Option<&[u8]> {
    let &first = datagram.first()?;
    if (first & 0x80) != 0 {
      if datagram.len() < 6 {
        return None;
      }
      let dcid_len = usize::from(datagram[5]);
      if datagram.len() < 6 + dcid_len {
        return None;
      }
      Some(&datagram[6..6 + dcid_len])
    } else {
      if id_len > MAX_CID_LEN || datagram.len() < 1 + id_len {
        return None;
      }
      Some(&datagram[1..1 + id_len])
    }
  }

  fn answer<C: Crypto>(
    &mut self,
    now: Time,
    datagram: &[u8],
    id_len: usize,
    crypto: &C,
    mut chance: impl FnMut(&mut [u8]),
    out: &mut [u8],
  ) -> usize {
    let Some(&first) = datagram.first() else {
      return 0;
    };
    if (first & 0x80) != 0 {
      // Long header: byte 0, version (4), dcid_len (1), dcid, scid_len (1), scid.
      if datagram.len() < 6 {
        return 0;
      }
      let version = u32::from_be_bytes([datagram[1], datagram[2], datagram[3], datagram[4]]);
      let dcid_len = usize::from(datagram[5]);
      if datagram.len() < 7 + dcid_len {
        return 0;
      }
      let dcid = &datagram[6..6 + dcid_len];
      let scid_len = usize::from(datagram[6 + dcid_len]);
      if datagram.len() < 7 + dcid_len + scid_len {
        return 0;
      }
      let scid = &datagram[7 + dcid_len..7 + dcid_len + scid_len];

      if version == VERSION_NEGOTIATION || version == VERSION_1 {
        return 0;
      }
      if datagram.len() < MIN_VN_DATAGRAM_LEN {
        return 0;
      }
      let needed = 15 + scid.len() + dcid.len();
      if needed > datagram.len() || needed > out.len() {
        return 0;
      }
      let mut draw = [0u8; 5];
      chance(&mut draw);
      let mut grease = u32::from_be_bytes([
        (draw[0] & 0xf0) | 0x0a,
        (draw[1] & 0xf0) | 0x0a,
        (draw[2] & 0xf0) | 0x0a,
        (draw[3] & 0xf0) | 0x0a,
      ]);
      if grease == version {
        grease ^= 0x1000_0000;
      }
      out[0] = 0x80 | 0x40 | (draw[4] & 0x3f);
      out[1..5].copy_from_slice(&0u32.to_be_bytes());
      out[5] = scid.len() as u8;
      out[6..6 + scid.len()].copy_from_slice(scid);
      let p = 6 + scid.len();
      out[p] = dcid.len() as u8;
      out[p + 1..p + 1 + dcid.len()].copy_from_slice(dcid);
      let q = p + 1 + dcid.len();
      out[q..q + 4].copy_from_slice(&grease.to_be_bytes());
      out[q + 4..q + 8].copy_from_slice(&VERSION_1.to_be_bytes());
      q + 8
    } else {
      // Short header.
      if id_len > MAX_CID_LEN || datagram.len() < 1 + id_len + 1 {
        return 0;
      }
      if (first & 0x40) == 0 {
        return 0;
      }
      if let Some(last) = self.last_reset {
        let next = last.saturating_add(RESET_EVERY);
        if now < next || next == Time::from_nanos(u64::MAX) {
          return 0;
        }
      }
      if id_len == 0 || datagram.len() <= MIN_RESET_LEN {
        return 0;
      }
      let Ok(id) = ConnectionId::from_slice(&datagram[1..1 + id_len]) else {
        return 0;
      };
      let mut draw = [0u8; RESET_CHANCE_LEN];
      chance(&mut draw);
      match write_reset(crypto, &id, datagram.len(), &draw, out) {
        Some(len) => {
          self.last_reset = Some(now);
          len
        }
        None => 0,
      }
    }
  }
}

#[test]
fn model_matches_nobody_10000_seeds_200_steps() {
  let seeds: u64 = if cfg!(miri) { 64 } else { 10_000 };
  let steps: usize = if cfg!(miri) { 40 } else { 200 };

  let crypto = plain_crypto();
  let mut real_out = [0u8; 600];
  let mut model_out = [0u8; 600];
  let mut dgram = Vec::with_capacity(1_300);

  for seed in 0..seeds {
    let mut rng = SplitMix64::new(seed.wrapping_mul(0x9e37_79b9).wrapping_add(1));
    let mut real = Nobody::new();
    let mut model = ModelNobody::new();
    let mut now_ns: u64 = if seed % 5 == 0 {
      0
    } else {
      rng.next_u64() % 100_000_000
    };

    for _step in 0..steps {
      // Advance clock by 0..=30ms (frequently hitting the 20ms boundary).
      let delta_ns = match rng.next_usize(6) {
        0 => 0,
        1 => 19_999_999,
        2 => 20_000_000,
        3 => 1_000_000,
        _ => (rng.next_u64() % 30) * 1_000_000,
      };
      now_ns = now_ns.saturating_add(delta_ns);
      let now = Time::from_nanos(now_ns);

      let id_len = match rng.next_usize(6) {
        0 => 0,
        1 => 4,
        2 => 8,
        3 => 20,
        4 => 21,
        _ => rng.next_usize(22),
      };

      dgram.clear();
      let kind = rng.next_usize(8);
      match kind {
        0 => {
          // Version Negotiation (version 0).
          let dlen = rng.next_usize(16);
          let slen = rng.next_usize(16);
          let mut d = std::vec![0u8; dlen];
          let mut s = std::vec![0u8; slen];
          rng.fill_bytes(&mut d);
          rng.fill_bytes(&mut s);
          let total = if rng.next_usize(2) == 0 { 1_200 } else { 64 };
          dgram = make_vn_datagram(&d, &s, &[VERSION_1], total);
        }
        1 | 2 => {
          // Unknown version (including frequent forced GREASE collisions).
          let dlen = if rng.next_usize(8) == 0 {
            255
          } else {
            rng.next_usize(24)
          };
          let slen = if rng.next_usize(8) == 0 {
            255
          } else {
            rng.next_usize(24)
          };
          let mut d = std::vec![0u8; dlen];
          let mut s = std::vec![0u8; slen];
          rng.fill_bytes(&mut d);
          rng.fill_bytes(&mut s);
          let ver = match rng.next_usize(4) {
            0 => 0x1a2a_3a4a,
            1 => 0x0a0a_0a0a,
            2 => 0x6b33_43cf, // QUIC v2
            _ => {
              let v = (rng.next_u64() as u32) | 2;
              if v == VERSION_1 { 3 } else { v }
            }
          };
          let total = match rng.next_usize(4) {
            0 => 1_199,
            1 => 1_200,
            2 => 1_250,
            _ => 7 + dlen + slen + rng.next_usize(32),
          };
          dgram = make_unknown_version_datagram(ver, &d, &s, total, rng.next_usize(2) == 0);
        }
        3 => {
          // Long header of VERSION_1.
          let dlen = rng.next_usize(21);
          let slen = rng.next_usize(21);
          let mut d = std::vec![0u8; dlen];
          let mut s = std::vec![0u8; slen];
          rng.fill_bytes(&mut d);
          rng.fill_bytes(&mut s);
          let dcid = ConnectionId::from_slice(&d).unwrap();
          let scid = ConnectionId::from_slice(&s).unwrap();
          let pn = EncodedPacketNumber::new(PacketNumberLen::Two, 1);
          dgram.resize(1_200, 0);
          let _ = InitialHeader::new(dcid, scid, &[], 1_100, pn).encode(&mut dgram);
        }
        4 | 5 => {
          // Short header with QUIC bit set.
          let cid_len = id_len.min(MAX_CID_LEN);
          let mut cid = std::vec![0u8; cid_len];
          rng.fill_bytes(&mut cid);
          let total = match rng.next_usize(6) {
            0 => 20,
            1 => 21,
            2 => 22,
            3 => 43,
            4 => 64,
            _ => 22 + rng.next_usize(120),
          };
          dgram = make_short_datagram(&cid, total, true);
        }
        6 => {
          // Short header without QUIC bit.
          let cid_len = id_len.min(MAX_CID_LEN);
          let mut cid = std::vec![0u8; cid_len];
          rng.fill_bytes(&mut cid);
          dgram = make_short_datagram(&cid, 64, false);
        }
        _ => {
          // Arbitrary random / truncated bytes.
          let len = rng.next_usize(32);
          dgram.resize(len, 0);
          rng.fill_bytes(&mut dgram);
        }
      }

      assert_eq!(
        destination(&dgram, id_len),
        ModelNobody::destination(&dgram, id_len),
        "destination mismatch at seed={seed}"
      );

      let out_len = match rng.next_usize(5) {
        0 => 0,
        1 => 20,
        2 => 45,
        3 => 100,
        _ => real_out.len(),
      };
      let chance_seed = rng.next_u64();
      let mut real_rng = SplitMix64::new(chance_seed);
      let mut model_rng = SplitMix64::new(chance_seed);

      real_out[..out_len].fill(0xee);
      model_out[..out_len].fill(0xee);

      let r_len = real.answer(
        now,
        &dgram,
        id_len,
        &crypto,
        |b| real_rng.fill_bytes(b),
        &mut real_out[..out_len],
      );
      let m_len = model.answer(
        now,
        &dgram,
        id_len,
        &crypto,
        |b| model_rng.fill_bytes(b),
        &mut model_out[..out_len],
      );

      assert_eq!(r_len, m_len, "length mismatch at seed={seed}, kind={kind}");
      assert!(r_len <= out_len);
      assert!(r_len <= dgram.len());
      if r_len > 0 && (dgram[0] & 0x80) == 0 {
        assert!(r_len < dgram.len(), "reset must be strictly shorter");
      }
      assert_eq!(
        &real_out[..r_len],
        &model_out[..m_len],
        "output bytes mismatch at seed={seed}, kind={kind}"
      );

      #[cfg(feature = "simulation")]
      assert!(real.check().is_ok(), "check() failed at seed={seed}");
    }
  }
}

#[test]
fn version_negotiation_copies_incoming_scid_to_dcid() {
  let mut nobody = Nobody::new();
  let crypto = plain_crypto();
  let dcid = [0x10u8, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17];
  let scid = [0xa0u8, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9];
  let dgram = make_unknown_version_datagram(0xface_b00c, &dcid, &scid, 1_200, true);
  let mut out = [0u8; 1_500];

  let len = nobody.answer(
    Time::from_nanos(1_000),
    &dgram,
    8,
    &crypto,
    |buf| buf.fill(0x20),
    &mut out,
  );
  assert!(len > 0);
  let (consumed, parsed) = decode_packet(&out[..len], 8).unwrap();
  assert_eq!(consumed, len);
  let ProtectedPacket::VersionNegotiation(vn) = parsed else {
    panic!("expected VersionNegotiation, got {parsed:?}");
  };
  assert_eq!(vn.dcid(), scid.as_slice());
}

#[test]
fn version_negotiation_copies_incoming_dcid_to_scid() {
  let mut nobody = Nobody::new();
  let crypto = plain_crypto();
  let dcid = [0x31u8, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39];
  let scid = [0xc1u8, 0xc2, 0xc3, 0xc4];
  let dgram = make_unknown_version_datagram(0xface_b00c, &dcid, &scid, 1_200, true);
  let mut out = [0u8; 1_500];

  let len = nobody.answer(
    Time::from_nanos(2_000),
    &dgram,
    8,
    &crypto,
    |buf| buf.fill(0x30),
    &mut out,
  );
  assert!(len > 0);
  let (consumed, parsed) = decode_packet(&out[..len], 8).unwrap();
  assert_eq!(consumed, len);
  let ProtectedPacket::VersionNegotiation(vn) = parsed else {
    panic!("expected VersionNegotiation, got {parsed:?}");
  };
  assert_eq!(vn.scid(), dcid.as_slice());
}

#[test]
fn version_negotiation_ignores_v1_cid_length_limits() {
  let mut nobody = Nobody::new();
  let crypto = plain_crypto();
  let mut out = [0u8; 1_500];

  for (dcid_len, scid_len) in [
    (0usize, 0usize),
    (0, 255),
    (255, 0),
    (3, 5),
    (7, 21),
    (21, 7),
    (64, 128),
    (255, 255),
  ] {
    let dcid: Vec<u8> = (0..dcid_len).map(|i| (i as u8).wrapping_mul(5)).collect();
    let scid: Vec<u8> = (0..scid_len).map(|i| (i as u8).wrapping_add(11)).collect();
    let dgram = make_unknown_version_datagram(0x0000_0002, &dcid, &scid, 1_200, false);

    let len = nobody.answer(
      Time::from_nanos(3_000),
      &dgram,
      8,
      &crypto,
      |buf| buf.fill(0x44),
      &mut out,
    );
    assert_eq!(len, 15 + dcid_len + scid_len);
    let (consumed, parsed) = decode_packet(&out[..len], 8).unwrap();
    assert_eq!(consumed, len);
    let ProtectedPacket::VersionNegotiation(vn) = parsed else {
      panic!("expected VersionNegotiation, got {parsed:?}");
    };
    assert_eq!(vn.dcid(), scid.as_slice());
    assert_eq!(vn.scid(), dcid.as_slice());
  }
}

#[test]
fn single_datagram_emits_at_most_one_version_negotiation() {
  let mut nobody = Nobody::new();
  let crypto = plain_crypto();
  let p1 = make_unknown_version_datagram(0x0000_0002, &[0x11; 8], &[0x22; 8], 600, true);
  let p2 = make_unknown_version_datagram(0x0000_0003, &[0x33; 8], &[0x44; 8], 600, true);
  let mut coalesced = Vec::with_capacity(p1.len() + p2.len());
  coalesced.extend_from_slice(&p1);
  coalesced.extend_from_slice(&p2);
  assert_eq!(coalesced.len(), 1_200);

  let mut out = [0u8; 1_500];
  let len = nobody.answer(
    Time::from_nanos(4_000),
    &coalesced,
    8,
    &crypto,
    |buf| buf.fill(0x55),
    &mut out,
  );
  // Exactly one Version Negotiation packet (for the leading unknown-version packet),
  // carrying two 4-byte versions (GREASE + v1) and no second packet behind it.
  assert_eq!(len, 15 + 8 + 8);
  let (consumed, parsed) = decode_packet(&out[..len], 8).unwrap();
  assert_eq!(consumed, len);
  let ProtectedPacket::VersionNegotiation(vn) = parsed else {
    panic!("expected VersionNegotiation, got {parsed:?}");
  };
  assert_eq!(vn.dcid(), &[0x22; 8]);
  assert_eq!(vn.scid(), &[0x11; 8]);
  assert_eq!(vn.supported_versions().count(), 2);
}
