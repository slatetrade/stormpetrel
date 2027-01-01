use super::{check_invariants, decode_frames, write_again_pkt, write_new_pkt};
use crate::{
  TransportError,
  frame::{CryptoFrame, Frame},
  limits::Limits,
  recovery::Fate,
  stream::{Streams, types::Level},
};
use std::{alloc::Global, vec::Vec};

// ── CRYPTO streams ───────────────────────────────────────────────────────────

#[test]
fn crypto_recv_bound_advances_relative_to_consumed() {
  let limits = Limits::new().with_max_crypto_octets(4_096);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();

  let mut got = Vec::new();
  s.receive_crypto(
    Level::Initial,
    &CryptoFrame::new(0, &[0x11; 100]).unwrap(),
    |p| {
      got.extend_from_slice(p.octets);
      p.octets.len()
    },
  )
  .unwrap();
  assert_eq!(got.len(), 100);

  // Consumed 100 bytes; frame ending at 100 + 4_096 = 4_196 must succeed.
  s.receive_crypto(
    Level::Initial,
    &CryptoFrame::new(4_000, &[0x22; 196]).unwrap(),
    |_| 0,
  )
  .unwrap();

  // One byte past 100 + 4_096 must fail with CRYPTO_BUFFER_EXCEEDED.
  assert_eq!(
    s.receive_crypto(
      Level::Initial,
      &CryptoFrame::new(4_196, &[0x33]).unwrap(),
      |_| 0
    ),
    Err(TransportError::CryptoBufferExceeded)
  );

  // Closing the gap delivers [100..4_196) contiguously and frees all blocks.
  s.receive_crypto(
    Level::Initial,
    &CryptoFrame::new(100, &[0x44; 3_900]).unwrap(),
    |p| {
      got.extend_from_slice(p.octets);
      p.octets.len()
    },
  )
  .unwrap();
  assert_eq!(got.len(), 4_196);
  assert_eq!(got[..100], [0x11; 100]);
  assert_eq!(got[100..4_000], [0x44; 3_900]);
  assert_eq!(got[4_000..4_196], [0x22; 196]);
  assert_eq!(s.live_blocks(), 0);
  check_invariants(&s);
}

#[test]
fn crypto_send_packs_disjoint_lost_items_and_frees_on_ack() {
  let mut s: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  s.write_crypto(Level::Initial, b"01234".to_vec()).unwrap();
  let (_, items0) = write_new_pkt(&mut s, Level::Initial, 64);
  s.write_crypto(Level::Initial, b"56789".to_vec()).unwrap();
  let (_, items1) = write_new_pkt(&mut s, Level::Initial, 64);
  s.write_crypto(Level::Initial, b"abcde".to_vec()).unwrap();
  let (_, items2) = write_new_pkt(&mut s, Level::Initial, 64);
  assert_eq!(items0.len(), 1);
  assert_eq!(items1.len(), 1);
  assert_eq!(items2.len(), 1);
  assert_eq!(s.live_chunks(), 3);

  // Ack middle chunk while losing first and third chunks.
  s.settle(items1[0], Fate::Acked);
  assert_eq!(s.live_chunks(), 2);
  s.settle(items0[0], Fate::Lost);
  s.settle(items2[0], Fate::Lost);

  // Both disjoint lost ranges pack into one packet.
  let (wire, resent) = write_again_pkt(&mut s, Level::Initial, 128);
  assert_eq!(resent.len(), 2);
  let frames = decode_frames(&wire);
  assert_eq!(frames.len(), 2);
  assert!(matches!(frames[0], Frame::Crypto(cf) if cf.offset() == 0 && cf.data() == b"01234"));
  assert!(matches!(frames[1], Frame::Crypto(cf) if cf.offset() == 10 && cf.data() == b"abcde"));

  // Chunks remain live until both retransmitted items are acknowledged.
  assert_eq!(s.live_chunks(), 2);
  s.settle(resent[0], Fate::Acked);
  assert_eq!(s.live_chunks(), 1);
  s.settle(resent[1], Fate::Acked);
  assert_eq!(s.live_chunks(), 0);
  check_invariants(&s);
}
