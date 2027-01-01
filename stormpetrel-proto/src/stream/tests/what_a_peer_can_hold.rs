use std::{alloc::Global, vec::Vec};

use crate::{
  TransportError,
  frame::{StreamDir, StreamFrame},
  limits::Limits,
  stream::{Needed, Streams, recv, types::StreamId},
};

fn block_bound(limits: &Limits) -> usize {
  let recv_streams = (limits.max_local_bidi_streams() as usize)
    + (limits.max_peer_bidi_streams() as usize)
    + (limits.max_peer_uni_streams() as usize);
  (limits.connection_window() as usize / 4_096) + 2 * recv_streams
}

#[test]
fn one_octet_in_each_block_stays_within_bound() {
  let limits = Limits::new()
    .with_max_local_bidi_streams(0)
    .with_max_peer_bidi_streams(4)
    .with_max_peer_uni_streams(0)
    .with_connection_window(32 * 4_096)
    .with_stream_window(32 * 4_096);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let cap = block_bound(&limits);

  // Place 1 octet at offset k * 4096 + 1 across all 32 blocks on stream 0,
  // leaving a gap at offset 0 so nothing becomes ready.
  for blk in 0u64..31 {
    let off = blk * 4_096 + 1;
    let sf = StreamFrame::new(0, off, &[0x5a], false).unwrap();
    s.receive(&sf, |_| 0).unwrap();
    assert!(s.live_stream_blocks() <= cap);
    assert!(s.live_rows() <= 4);
  }
  // Last octet of the window (offset 32*4096 - 1).
  let last = StreamFrame::new(0, 32 * 4_096 - 1, &[0xee], false).unwrap();
  s.receive(&last, |_| 0).unwrap();
  assert!(s.live_stream_blocks() <= cap);

  // One byte past the connection window must fail with FLOW_CONTROL_ERROR.
  let over = StreamFrame::new(0, 32 * 4_096, &[0xff], false).unwrap();
  assert_eq!(
    s.receive(&over, |_| 0),
    Err(TransportError::FlowControlError)
  );
}

#[test]
fn last_octet_of_each_stream_window_across_many_streams_within_bound() {
  let n_streams = if cfg!(miri) { 4u32 } else { 16u32 };
  let conn_win = 16 * 4_096u64;
  let per_stream = conn_win / u64::from(n_streams);
  let limits = Limits::new()
    .with_max_local_bidi_streams(0)
    .with_max_peer_bidi_streams(n_streams)
    .with_max_peer_uni_streams(0)
    .with_connection_window(conn_win)
    .with_stream_window(per_stream);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let cap = block_bound(&limits);

  // Peer puts 1 octet at offset 1 and 1 octet at the very last offset of each stream's window.
  for k in 0..u64::from(n_streams) {
    let sid = StreamId::from_parts(k, true, StreamDir::Bidi)
      .unwrap()
      .get();
    s.receive(&StreamFrame::new(sid, 1, &[1], false).unwrap(), |_| 0)
      .unwrap();
    s.receive(
      &StreamFrame::new(sid, per_stream - 1, &[2], false).unwrap(),
      |_| 0,
    )
    .unwrap();
    assert!(s.live_stream_blocks() <= cap);
    assert!(s.live_rows() <= n_streams as usize);
  }
  assert_eq!(s.conn_recv_highest(), conn_win);

  // Any further octet on any stream must be rejected with FLOW_CONTROL_ERROR.
  assert_eq!(
    s.receive(
      &StreamFrame::new(0, per_stream, &[3], false).unwrap(),
      |_| 0
    ),
    Err(TransportError::FlowControlError)
  );
}

#[test]
fn backwards_and_every_second_octet_reassemble_exact_and_free_blocks() {
  let total = if cfg!(miri) { 2_048usize } else { 65_536usize };
  let limits = Limits::new()
    .with_max_local_bidi_streams(0)
    .with_max_peer_bidi_streams(2)
    .with_max_peer_uni_streams(0)
    .with_connection_window(128 * 1024)
    .with_stream_window(128 * 1024);
  let cap = block_bound(&limits);

  // 1. Backwards, one octet at a time (or small chunks under Miri).
  {
    let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
    let expected: Vec<u8> = (0..total)
      .map(|i| (i.wrapping_mul(37) & 0xff) as u8)
      .collect();
    let mut got = Vec::new();
    let step = if cfg!(miri) { 8 } else { 1 };
    let mut end = total;
    while end > 0 {
      let start = end.saturating_sub(step);
      let fin = end == total;
      let sf = StreamFrame::new(0, start as u64, &expected[start..end], fin).unwrap();
      s.receive(&sf, |p| {
        got.extend_from_slice(p.octets);
        p.octets.len()
      })
      .unwrap();
      assert!(s.live_stream_blocks() <= cap);
      end = start;
    }
    assert_eq!(got, expected);
    assert_eq!(s.live_stream_blocks(), 0);
    assert_eq!(s.live_rows(), 0);
  }

  // 2. Every second octet (odd offsets first, then even offsets).
  {
    let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
    let expected: Vec<u8> = (0..total)
      .map(|i| (i.wrapping_mul(53) & 0xff) as u8)
      .collect();
    let mut got = Vec::new();
    let mut i = 1usize;
    while i < total {
      let fin = i + 1 == total;
      let sf = StreamFrame::new(0, i as u64, &expected[i..i + 1], fin).unwrap();
      s.receive(&sf, |p| {
        got.extend_from_slice(p.octets);
        p.octets.len()
      })
      .unwrap();
      assert!(s.live_stream_blocks() <= cap);
      i += 2;
    }
    assert!(got.is_empty());
    let mut i = 0usize;
    while i < total {
      let fin = i + 1 == total;
      let sf = StreamFrame::new(0, i as u64, &expected[i..i + 1], fin).unwrap();
      s.receive(&sf, |p| {
        got.extend_from_slice(p.octets);
        p.octets.len()
      })
      .unwrap();
      assert!(s.live_stream_blocks() <= cap);
      i += 2;
    }
    assert_eq!(got, expected);
    assert_eq!(s.live_stream_blocks(), 0);
    assert_eq!(s.live_rows(), 0);
  }
}

#[test]
fn stopped_stream_repeated_pieces_cannot_inflate_window_or_blocks() {
  let limits = Limits::new()
    .with_max_local_bidi_streams(0)
    .with_max_peer_bidi_streams(2)
    .with_max_peer_uni_streams(0)
    .with_connection_window(16_384)
    .with_stream_window(16_384)
    .with_connection_update_threshold(1);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();

  // Receive 4 KiB out of order, then stop(0).
  s.receive(
    &StreamFrame::new(0, 1_000, &[0xaa; 3_000], false).unwrap(),
    |_| 0,
  )
  .unwrap();
  assert!(s.stop(StreamId::new(0).unwrap(), 7));
  assert_eq!(s.live_stream_blocks(), 0);
  assert_eq!(s.conn_recv_consumed(), 4_000);
  let max_after_stop = s.conn_recv_max_data();

  // Peer maliciously repeats [0..4000) 200 times; must grant ZERO extra credit!
  for _ in 0..200 {
    s.receive(
      &StreamFrame::new(0, 0, &[0xbb; 4_000], false).unwrap(),
      |_| 0,
    )
    .unwrap();
    assert_eq!(s.conn_recv_consumed(), 4_000);
    assert_eq!(s.conn_recv_max_data(), max_after_stop);
    assert_eq!(s.live_stream_blocks(), 0);
  }

  // Only genuinely higher offsets credit the delta (4000 -> 5000 = +1000).
  s.receive(
    &StreamFrame::new(0, 3_000, &[0xcc; 2_000], false).unwrap(),
    |_| 0,
  )
  .unwrap();
  assert_eq!(s.conn_recv_consumed(), 5_000);
  assert_eq!(s.live_stream_blocks(), 0);
}

#[test]
fn lazy_new_in_make_room_bounds_and_rollback() {
  let limits = Limits::new()
    .with_max_local_bidi_streams(0)
    .with_max_peer_bidi_streams(2)
    .with_max_peer_uni_streams(0)
    .with_connection_window(32_768)
    .with_stream_window(16_384);
  let mut s: Streams<Vec<u8>, Global> = Streams::new_in(false, limits, Global);
  let sid = StreamId::new(0).unwrap();

  // Multiple frames in one packet pre-reserved before first frame acts.
  let mut needed = Needed::default();
  s.make_room(&mut needed, sid, 4_096, 2_000).unwrap();
  s.make_room(&mut needed, sid, 8_192, 2_000).unwrap();
  s.make_room(&mut needed, sid, 0, 4_096).unwrap();

  let mut got = Vec::new();
  s.receive(
    &StreamFrame::new(0, 4_096, &[2u8; 2_000], false).unwrap(),
    |p| {
      got.extend_from_slice(p.octets);
      p.octets.len()
    },
  )
  .unwrap();
  s.receive(
    &StreamFrame::new(0, 8_192, &[3u8; 2_000], false).unwrap(),
    |p| {
      got.extend_from_slice(p.octets);
      p.octets.len()
    },
  )
  .unwrap();
  assert!(got.is_empty());
  s.receive(
    &StreamFrame::new(0, 0, &[1u8; 4_096], false).unwrap(),
    |p| {
      got.extend_from_slice(p.octets);
      p.octets.len()
    },
  )
  .unwrap();
  assert_eq!(got.len(), 6_096);
  assert_eq!(&got[..4_096], &[1u8; 4_096][..]);
  assert_eq!(&got[4_096..6_096], &[2u8; 2_000][..]);
  assert!(s.live_stream_blocks() <= block_bound(&limits));
}

#[test]
fn taken_at_once_holds_one_block() {
  let limits = Limits::new()
    .with_max_local_bidi_streams(0)
    .with_max_peer_bidi_streams(4)
    .with_max_peer_uni_streams(0)
    .with_connection_window(16 * 1024 * 1024)
    .with_stream_window(16 * 1024 * 1024);
  let mut s: Streams<Vec<u8>, Global> = Streams::new_in(false, limits, Global);
  let sid = StreamId::new(0).unwrap();
  let payload = [0x42u8; 1_024];
  let packets = if cfg!(miri) { 64usize } else { 10_000usize };
  let mut off = 0u64;
  let mut taken = 0usize;

  for _ in 0..packets {
    let mut needed = Needed::default();
    s.make_room(&mut needed, sid, off, payload.len()).unwrap();
    let sf = StreamFrame::new(sid.get(), off, &payload, false).unwrap();
    s.receive(&sf, |p| {
      taken += p.octets.len();
      p.octets.len()
    })
    .unwrap();
    off += payload.len() as u64;
  }

  assert_eq!(taken, packets * payload.len());
  assert_eq!(s.live_stream_blocks(), 0);
  assert_eq!(s.live_rows(), 0);
  assert_eq!(recv::FIRST, 1);
  assert!(
    s.recv_blocks_capacity() <= recv::FIRST,
    "blocks capacity grew to {} past first step {}",
    s.recv_blocks_capacity(),
    recv::FIRST
  );
  assert!(
    s.recv_rows_capacity() <= recv::FIRST,
    "rows capacity grew to {} past first step {}",
    s.recv_rows_capacity(),
    recv::FIRST
  );
}

#[test]
fn one_packet_three_streams_gets_all_three_blocks() {
  let limits = Limits::new()
    .with_max_local_bidi_streams(0)
    .with_max_peer_bidi_streams(4)
    .with_max_peer_uni_streams(0)
    .with_connection_window(64 * 1024)
    .with_stream_window(16 * 1024);
  let mut s: Streams<Vec<u8>, Global> = Streams::new_in(false, limits, Global);
  let sids = [
    StreamId::new(0).unwrap(),
    StreamId::new(4).unwrap(),
    StreamId::new(8).unwrap(),
  ];

  // Ask for all three streams' blocks with one per-packet `Needed` before any
  // frame acts.
  let mut needed = Needed::default();
  for &sid in &sids {
    s.make_room(&mut needed, sid, 100, 100).unwrap();
  }
  assert!(s.recv_blocks_capacity() >= 3);
  assert!(s.recv_rows_capacity() >= 3);

  // Deliver all three out-of-order frames; each stores its block cleanly.
  for (i, &sid) in sids.iter().enumerate() {
    let tail = [(i as u8) + 10; 100];
    let sf = StreamFrame::new(sid.get(), 100, &tail, true).unwrap();
    s.receive(&sf, |_| 0).unwrap();
  }
  assert_eq!(s.live_stream_blocks(), 3);
  assert_eq!(s.live_rows(), 3);

  // Deliver the missing heads and confirm exact reassembly and release.
  for (i, &sid) in sids.iter().enumerate() {
    let head = [(i as u8) + 1; 100];
    let mut got = Vec::new();
    let mut saw_end = false;
    let sf = StreamFrame::new(sid.get(), 0, &head, false).unwrap();
    s.receive(&sf, |p| {
      got.extend_from_slice(p.octets);
      if p.end {
        saw_end = true;
      }
      p.octets.len()
    })
    .unwrap();
    assert!(saw_end);
    assert_eq!(got.len(), 200);
    assert_eq!(&got[..100], &head[..]);
    assert_eq!(&got[100..], &[(i as u8) + 10; 100][..]);
  }
  assert_eq!(s.live_stream_blocks(), 0);
  assert_eq!(s.live_rows(), 0);
}

#[test]
fn one_packet_sums_new_peer_bidi_and_uni_streams_for_control_ring() {
  let limits = Limits::new()
    .with_max_local_bidi_streams(0)
    .with_max_local_uni_streams(0)
    .with_max_peer_bidi_streams(8)
    .with_max_peer_uni_streams(8)
    .with_connection_window(131_072)
    .with_stream_window(16_384);
  let mut s: Streams<Vec<u8>, Global> = Streams::new_in(false, limits, Global);

  let bidi_2 = StreamId::from_parts(2, true, StreamDir::Bidi).unwrap();
  let bidi_5 = StreamId::from_parts(5, true, StreamDir::Bidi).unwrap();
  let uni_5 = StreamId::from_parts(5, true, StreamDir::Uni).unwrap();

  // One packet opens peer bidi 0..=5 (6 streams) and peer uni 0..=5 (6 streams)
  // before pass 2 runs. Control ring must size for their sum (12 streams -> 4*12+3 = 51).
  let mut needed = Needed::default();
  s.make_room(&mut needed, bidi_2, 0, 16).unwrap();
  s.make_room(&mut needed, bidi_5, 0, 16).unwrap();
  s.make_room_peer_stream(&mut needed, uni_5).unwrap();
  assert!(
    s.control_ring_capacity() >= 4 * 12 + 3,
    "expected control ring capacity >= 51 for 6 bidi + 6 uni streams, got {}",
    s.control_ring_capacity()
  );
}
