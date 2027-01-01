use std::{alloc::Global, vec, vec::Vec};

use crate::{
  Rank,
  frame::{Frame, StreamDir, decode_payload},
  limits::Limits,
  stream::{
    Streams,
    types::{Level, StreamId},
  },
};

use super::peer_limits_for;

fn next_sent_stream_ids(s: &mut Streams<Vec<u8>, Global>, buf_len: usize) -> Vec<StreamId> {
  let mut out = vec![0u8; buf_len];
  let n = s.write_new(Level::Data, &mut out, |_| true);
  if n == 0 {
    return Vec::new();
  }
  decode_payload(&out[..n])
    .expect("payload")
    .map(|r| match r.expect("frame") {
      Frame::Stream(sf) => StreamId::new(sf.stream_id()).expect("sid"),
      other => panic!("expected STREAM, got {other:?}"),
    })
    .collect()
}

#[test]
fn strict_order_across_all_32_ranks() {
  let limits = Limits::new()
    .with_max_local_bidi_streams(32)
    .with_connection_window(256 * 1024)
    .with_stream_window(16 * 1024);
  let mut s = Streams::with_reserved(true, limits, Global).expect("reserve");
  s.peer_limits(peer_limits_for(256 * 1024, 16 * 1024, 32, 8, None))
    .unwrap();

  // Open 32 streams and assign ranks in reverse order (31 down to 0).
  let mut ids = Vec::new();
  for i in 0u8..32 {
    let id = s.open(StreamDir::Bidi).unwrap();
    let rank = Rank::new(31 - i).unwrap();
    s.set_rank(id, rank, false);
    s.send(id, vec![i; 200]).unwrap();
    ids.push((rank.get(), id));
  }

  // Drain one stream per packet; must emerge strictly from rank 0 to rank 31.
  let mut order = Vec::new();
  while s.has_new(Level::Data) {
    let got = next_sent_stream_ids(&mut s, 250);
    assert_eq!(got.len(), 1);
    order.push(got[0]);
  }
  ids.sort_by_key(|&(r, _)| r);
  let expected: Vec<StreamId> = ids.into_iter().map(|(_, id)| id).collect();
  assert_eq!(order, expected);
}

#[test]
fn turns_true_rotates_and_turns_false_drains_front_first() {
  let limits = Limits::new()
    .with_max_local_bidi_streams(8)
    .with_connection_window(256 * 1024)
    .with_stream_window(64 * 1024);
  let mut s = Streams::with_reserved(true, limits, Global).expect("reserve");
  s.peer_limits(peer_limits_for(256 * 1024, 64 * 1024, 8, 8, None))
    .unwrap();

  // Group A (rank 5, turns = true): round-robin between a0, a1, a2.
  let a0 = s.open(StreamDir::Bidi).unwrap();
  let a1 = s.open(StreamDir::Bidi).unwrap();
  let a2 = s.open(StreamDir::Bidi).unwrap();
  for id in [a0, a1, a2] {
    s.set_rank(id, Rank::new(5).unwrap(), true);
    s.send(id, vec![0xaa; 3_000]).unwrap();
  }

  // Each 1,120-byte packet sends ~1,100 bytes from the front stream, then rotates it behind.
  let mut seq = Vec::new();
  for _ in 0..6 {
    let got = next_sent_stream_ids(&mut s, 1_120);
    assert_eq!(got.len(), 1);
    seq.push(got[0]);
  }
  assert_eq!(seq, vec![a0, a1, a2, a0, a1, a2]);

  // Drain remainder of rank 5.
  while s.has_new(Level::Data) {
    let _ = next_sent_stream_ids(&mut s, 1_200);
  }

  // Group B (rank 10, turns = false): front stream drains completely before second starts.
  let b0 = s.open(StreamDir::Bidi).unwrap();
  let b1 = s.open(StreamDir::Bidi).unwrap();
  s.set_rank(b0, Rank::new(10).unwrap(), false);
  s.set_rank(b1, Rank::new(10).unwrap(), false);
  s.send(b0, vec![0xbb; 3_000]).unwrap();
  s.send(b1, vec![0xcc; 2_000]).unwrap();

  let mut b_seq = Vec::new();
  while s.has_new(Level::Data) {
    let got = next_sent_stream_ids(&mut s, 1_120);
    b_seq.extend(got);
  }
  // Every b0 frame must appear before the first b1 frame.
  let first_b1 = b_seq.iter().position(|&id| id == b1).expect("b1 sent");
  assert!(b_seq[..first_b1].iter().all(|&id| id == b0));
  assert!(b_seq[first_b1..].iter().all(|&id| id == b1));
}

#[test]
fn set_rank_while_waiting_moves_stream_live() {
  let limits = Limits::new()
    .with_max_local_bidi_streams(8)
    .with_connection_window(256 * 1024)
    .with_stream_window(64 * 1024);
  let mut s = Streams::with_reserved(true, limits, Global).expect("reserve");
  s.peer_limits(peer_limits_for(256 * 1024, 64 * 1024, 8, 8, None))
    .unwrap();

  let low = s.open(StreamDir::Bidi).unwrap();
  let mid = s.open(StreamDir::Bidi).unwrap();
  let high = s.open(StreamDir::Bidi).unwrap();
  s.set_rank(low, Rank::new(25).unwrap(), false);
  s.set_rank(mid, Rank::new(12).unwrap(), false);
  s.set_rank(high, Rank::new(2).unwrap(), false);

  s.send(low, vec![1; 2_000]).unwrap();
  s.send(mid, vec![2; 2_000]).unwrap();
  s.send(high, vec![3; 2_000]).unwrap();

  // First packet comes from `high` (rank 2).
  assert_eq!(next_sent_stream_ids(&mut s, 1_120), vec![high]);

  // Promote `low` to rank 0 while it is waiting in rank 25, and demote `high` to rank 20!
  s.set_rank(low, Rank::HIGHEST, false);
  s.set_rank(high, Rank::new(20).unwrap(), false);

  // Next two packets must drain `low` (rank 0) completely before `mid` (rank 12) and `high` (rank 20).
  let mut rest = Vec::new();
  while s.has_new(Level::Data) {
    rest.extend(next_sent_stream_ids(&mut s, 1_120));
  }
  let pos_low_end = rest.iter().rposition(|&id| id == low).unwrap();
  let pos_mid_start = rest.iter().position(|&id| id == mid).unwrap();
  let pos_mid_end = rest.iter().rposition(|&id| id == mid).unwrap();
  let pos_high_start = rest.iter().position(|&id| id == high).unwrap();
  assert!(pos_low_end < pos_mid_start);
  assert!(pos_mid_end < pos_high_start);
}

#[test]
fn http3_seventeen_ranks_supported() {
  let limits = Limits::new().with_max_local_bidi_streams(20);
  let mut s = Streams::with_reserved(true, limits, Global).expect("reserve");
  s.peer_limits(peer_limits_for(256 * 1024, 16 * 1024, 20, 8, None))
    .unwrap();
  // Critical HTTP/3 streams at rank 0 + 16 urgency/incremental buckets (ranks 1..=16).
  let mut streams = Vec::new();
  for r in (0u8..17).rev() {
    let id = s.open(StreamDir::Bidi).unwrap();
    s.set_rank(id, Rank::new(r).unwrap(), r >= 9);
    s.send(id, vec![r; 100]).unwrap();
    streams.push((r, id));
  }
  let mut out_order = Vec::new();
  while s.has_new(Level::Data) {
    out_order.extend(next_sent_stream_ids(&mut s, 130));
  }
  streams.reverse();
  let expected: Vec<StreamId> = streams.into_iter().map(|(_, id)| id).collect();
  assert_eq!(out_order, expected);
}
