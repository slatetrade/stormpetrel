use super::{check_invariants, read_all_buffered};
use crate::{
  TransportError,
  frame::{ResetStreamFrame, StreamDir, StreamFrame},
  limits::Limits,
  stream::{Streams, types::StreamId},
};
use std::{alloc::Global, vec, vec::Vec};

// ── Inbound reassembly, partial reads, gaps, overlaps & 4 KiB boundaries ────

#[test]
fn partial_read_and_zero_consume_defer_fin_until_final_byte() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();
  let sid = StreamId::new(0).unwrap();

  // Nonexistent stream returns None and consumes 0.
  assert!(srv.read(sid).is_none());
  assert_eq!(srv.consume(sid, 10).octets(), 0);

  // Receive two contiguous chunks with FIN buffered (on takes 0).
  srv
    .receive(&StreamFrame::new(0, 0, b"hello", false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(0, 5, b"world", true).unwrap(), |_| 0)
    .unwrap();

  // Zero-length consume changes nothing.
  assert_eq!(srv.consume(sid, 0).octets(), 0);
  assert_eq!(srv.read(sid).unwrap().octets, b"helloworld");
  assert!(srv.read(sid).unwrap().end);
  assert!(!srv.inspect_stream(sid).unwrap().recv_ended);

  // Read 1 byte at a time, then 4 bytes (exact first chunk), then 3 bytes, then final 2 bytes.
  assert_eq!(&srv.read(sid).unwrap().octets[..1], b"h");
  assert_eq!(srv.consume(sid, 1).octets(), 1);
  assert!(!srv.inspect_stream(sid).unwrap().recv_ended);

  assert_eq!(&srv.read(sid).unwrap().octets[..4], b"ello");
  assert_eq!(srv.consume(sid, 4).octets(), 4);
  assert_eq!(srv.read(sid).unwrap().octets, b"world");
  assert!(!srv.inspect_stream(sid).unwrap().recv_ended);

  assert_eq!(srv.consume(sid, 3).octets(), 3);
  assert_eq!(srv.read(sid).unwrap().octets, b"ld");
  assert!(srv.read(sid).unwrap().end);
  assert!(!srv.inspect_stream(sid).unwrap().recv_ended);

  // Consuming with capacity larger than buffered length drains exact remaining 2 bytes and finishes.
  assert_eq!(srv.consume(sid, 100).octets(), 2);
  assert!(srv.inspect_stream(sid).unwrap().recv_ended);
  assert!(srv.read(sid).is_none());
  assert_eq!(srv.consume(sid, 1).octets(), 0);

  // Separate stream: read 1 byte at a time across two chunks until empty.
  let s1 = StreamId::new(4).unwrap();
  srv
    .receive(&StreamFrame::new(4, 0, b"ab", false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(4, 2, b"cd", true).unwrap(), |_| 0)
    .unwrap();
  let mut one_by_one = Vec::new();
  for _ in 0..4 {
    let b = srv.read(s1).unwrap().octets[0];
    one_by_one.push(b);
    assert_eq!(srv.consume(s1, 1).octets(), 1);
  }
  assert_eq!(one_by_one, b"abcd");
  assert!(srv.read(s1).is_none());
  assert_eq!(srv.live_blocks(), 0);
  check_invariants(&srv);
}

#[test]
fn interleaved_read_and_consume_advances_offset_with_fin_on_final_byte() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();
  let sid = StreamId::new(0).unwrap();

  // Deliver out of order: [10..19)+FIN, [0..5), [5..10).
  srv
    .receive(&StreamFrame::new(0, 10, b"012345678", true).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(0, 0, b"abcde", false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(0, 5, b"FGHIJ", false).unwrap(), |_| 0)
    .unwrap();

  // Read [0..5), discard [5..10), read [10..19) incrementally into small slices.
  let first = srv.read(sid).unwrap().octets[..5].to_vec();
  assert_eq!(first, b"abcde");
  assert_eq!(srv.consume(sid, 5).octets(), 5);
  assert!(!srv.inspect_stream(sid).unwrap().recv_ended);

  // Discard 5 bytes without copying.
  assert_eq!(srv.consume(sid, 5).octets(), 5);
  assert!(!srv.inspect_stream(sid).unwrap().recv_ended);

  // Read remaining 9 bytes in 4-byte steps; recv_ended flips only on the final byte.
  let mut tail = Vec::new();
  while let Some(piece) = srv.read(sid) {
    let take = piece.octets.len().min(4);
    tail.extend_from_slice(&piece.octets[..take]);
    let is_final = take == piece.octets.len() && piece.end;
    assert_eq!(srv.consume(sid, take).octets(), take);
    assert_eq!(srv.inspect_stream(sid).unwrap().recv_ended, is_final);
  }
  assert_eq!(tail, b"012345678");
  assert_eq!(srv.live_blocks(), 0);
  check_invariants(&srv);
}

#[test]
fn direct_delivery_zero_take_and_partial_take_in_receive_callback() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();

  // Direct full delivery in callback with sequential frames + FIN.
  let s0 = StreamId::new(0).unwrap();
  let mut got0 = Vec::new();
  let mut end0 = false;
  srv
    .receive(&StreamFrame::new(0, 0, b"first", false).unwrap(), |p| {
      assert!(!p.end);
      got0.extend_from_slice(p.octets);
      p.octets.len()
    })
    .unwrap();
  assert_eq!(srv.inspect_stream(s0).unwrap().recv_read, 5);
  assert!(!srv.inspect_stream(s0).unwrap().recv_ended);
  srv
    .receive(&StreamFrame::new(0, 5, b"last", true).unwrap(), |p| {
      got0.extend_from_slice(p.octets);
      end0 = p.end;
      p.octets.len()
    })
    .unwrap();
  assert_eq!(got0, b"firstlast");
  assert!(end0);
  assert!(srv.inspect_stream(s0).unwrap().recv_ended);

  // Returning 0 from callback buffers the entire slice intact.
  let s1 = StreamId::new(4).unwrap();
  srv
    .receive(&StreamFrame::new(4, 0, b"buffered", true).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.inspect_stream(s1).unwrap().recv_read, 0);
  assert_eq!(
    read_all_buffered(&mut srv, s1),
    (b"buffered".to_vec(), true)
  );

  // Partial take in callback delivers prefix immediately and buffers remainder.
  let s2 = StreamId::new(8).unwrap();
  let mut got2 = Vec::new();
  srv
    .receive(&StreamFrame::new(8, 0, b"abcdefgh", true).unwrap(), |p| {
      got2.extend_from_slice(&p.octets[..3]);
      3
    })
    .unwrap();
  assert_eq!(got2, b"abc");
  assert!(!srv.inspect_stream(s2).unwrap().recv_ended);
  let (rest, end2) = read_all_buffered(&mut srv, s2);
  got2.extend_from_slice(&rest);
  assert_eq!(got2, b"abcdefgh");
  assert!(end2);
  assert!(srv.inspect_stream(s2).unwrap().recv_ended);
  assert_eq!(srv.live_blocks(), 0);
  check_invariants(&srv);
}

#[test]
fn out_of_order_frames_and_fin_wait_for_offset_zero_prefix() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();

  // [4..8) and interior [2..3) stay unreadable until [0..4) arrives.
  let s0 = StreamId::new(0).unwrap();
  srv
    .receive(&StreamFrame::new(0, 4, b"4567", true).unwrap(), |_| {
      panic!("out-of-order data must not deliver before offset 0")
    })
    .unwrap();
  assert!(srv.read(s0).is_none());
  assert!(!srv.inspect_stream(s0).unwrap().recv_ended);
  srv
    .receive(&StreamFrame::new(0, 2, b"2", false).unwrap(), |_| 0)
    .unwrap();
  assert!(srv.read(s0).is_none());
  srv
    .receive(&StreamFrame::new(0, 0, b"0123", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(
    read_all_buffered(&mut srv, s0),
    (b"01234567".to_vec(), true)
  );
  assert!(srv.inspect_stream(s0).unwrap().recv_ended);

  // [10..20) alone yields None; [0..5) exposes only [0..5) while [5..10) is missing; [5..10) unlocks all.
  let s1 = StreamId::new(4).unwrap();
  srv
    .receive(
      &StreamFrame::new(4, 10, b"abcdefghij", true).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert!(srv.read(s1).is_none());
  srv
    .receive(&StreamFrame::new(4, 0, b"01234", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.read(s1).unwrap().octets, b"01234");
  assert!(!srv.read(s1).unwrap().end);
  srv
    .receive(&StreamFrame::new(4, 5, b"56789", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(
    read_all_buffered(&mut srv, s1),
    (b"0123456789abcdefghij".to_vec(), true)
  );

  // Data and FIN split arriving in either order produce identical bytes and completion.
  let s2 = StreamId::new(8).unwrap();
  let s3 = StreamId::new(12).unwrap();
  srv
    .receive(&StreamFrame::new(8, 0, b"abcd", false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(8, 4, b"ef", true).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(12, 4, b"ef", true).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(12, 0, b"abcd", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(
    read_all_buffered(&mut srv, s2),
    read_all_buffered(&mut srv, s3)
  );
  assert_eq!(srv.live_blocks(), 0);
  check_invariants(&srv);
}

#[test]
fn out_of_order_backwards_and_adjacent_fragments_coalesce() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();

  // Backwards extension [4..8), [3..4), then [0..3).
  let s0 = StreamId::new(0).unwrap();
  srv
    .receive(&StreamFrame::new(0, 4, b"4567", false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(0, 3, b"3", false).unwrap(), |_| 0)
    .unwrap();
  assert!(srv.read(s0).is_none());
  srv
    .receive(&StreamFrame::new(0, 0, b"012", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(
    read_all_buffered(&mut srv, s0),
    (b"01234567".to_vec(), false)
  );

  // Multiple adjacent interior fragments [2..4), [4..6), [6..8) then [0..2).
  let s1 = StreamId::new(4).unwrap();
  srv
    .receive(&StreamFrame::new(4, 2, b"23", false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(4, 4, b"45", false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(4, 6, b"67", true).unwrap(), |_| 0)
    .unwrap();
  assert!(srv.read(s1).is_none());
  srv
    .receive(&StreamFrame::new(4, 0, b"01", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(
    read_all_buffered(&mut srv, s1),
    (b"01234567".to_vec(), true)
  );

  // Bridging two out-of-order fragments [5..8) and [2..3) with [3..5), then [0..2), plus appending [8..10).
  let s2 = StreamId::new(8).unwrap();
  srv
    .receive(&StreamFrame::new(8, 5, b"567", false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(8, 2, b"2", false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(8, 3, b"34", false).unwrap(), |_| 0)
    .unwrap();
  assert!(srv.read(s2).is_none());
  srv
    .receive(&StreamFrame::new(8, 0, b"01", false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(8, 8, b"89", true).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(
    read_all_buffered(&mut srv, s2),
    (b"0123456789".to_vec(), true)
  );
  assert_eq!(srv.live_blocks(), 0);
  check_invariants(&srv);
}

#[test]
fn empty_fin_after_buffered_data_merges_fin_on_read() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();
  let sid = StreamId::new(0).unwrap();
  srv
    .receive(&StreamFrame::new(0, 0, b"012345678", false).unwrap(), |_| 0)
    .unwrap();
  assert!(!srv.read(sid).unwrap().end);
  srv
    .receive(&StreamFrame::new(0, 9, b"", true).unwrap(), |_| 0)
    .unwrap();
  let piece = srv.read(sid).unwrap();
  assert_eq!(piece.octets, b"012345678");
  assert!(piece.end);
  assert_eq!(srv.consume(sid, 9).octets(), 9);
  assert!(srv.inspect_stream(sid).unwrap().recv_ended);
  check_invariants(&srv);
}

#[test]
fn overlapping_in_order_frames_reassemble_without_duplication_or_fc_drift() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();
  let sid = StreamId::new(0).unwrap();
  srv
    .receive(&StreamFrame::new(0, 0, b"012345", false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(0, 3, b"345678", true).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 9);
  assert_eq!(
    read_all_buffered(&mut srv, sid),
    (b"012345678".to_vec(), true)
  );
  check_invariants(&srv);
}

#[test]
fn out_of_order_frame_overlapping_both_sides_reassembles_cleanly() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();

  // [0..3), [7..10), then [2..9) overlapping both sides, plus duplicate [3..6).
  let s0 = StreamId::new(0).unwrap();
  srv
    .receive(&StreamFrame::new(0, 0, b"012", false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(0, 7, b"789", true).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(0, 2, b"2345678", false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(0, 3, b"345", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 10);
  assert_eq!(
    read_all_buffered(&mut srv, s0),
    (b"0123456789".to_vec(), true)
  );

  // [7..9), [10..16)+FIN, [0..6), then spanning [1..16)+FIN.
  let s1 = StreamId::new(4).unwrap();
  srv
    .receive(&StreamFrame::new(4, 7, b"78", false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(4, 10, b"abcdef", true).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(4, 0, b"012345", false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(
      &StreamFrame::new(4, 1, b"123456789abcdef", true).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 26);
  assert_eq!(
    read_all_buffered(&mut srv, s1),
    (b"0123456789abcdef".to_vec(), true)
  );

  // Prefix overlapping multiple out-of-order fragments and front/end/spanning overlaps.
  let s2 = StreamId::new(8).unwrap();
  srv
    .receive(
      &StreamFrame::new(8, 10, b"0123456789", true).unwrap(),
      |_| 0,
    )
    .unwrap();
  srv
    .receive(&StreamFrame::new(8, 6, b"678901", false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(8, 3, b"34567", false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(8, 12, b"23456789", false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(
      &StreamFrame::new(8, 0, b"01234567890123456789", true).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 46);
  assert_eq!(
    read_all_buffered(&mut srv, s2),
    (b"01234567890123456789".to_vec(), true)
  );
  check_invariants(&srv);
}

#[test]
fn contained_duplicate_in_contiguous_buffer_preserves_original_bytes() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();
  let sid = StreamId::new(0).unwrap();
  srv
    .receive(&StreamFrame::new(0, 0, b"abcdefghi", false).unwrap(), |_| 0)
    .unwrap();
  // Duplicate completely contained within buffered contiguous [0..9) must not alter bytes or length.
  srv
    .receive(&StreamFrame::new(0, 2, b"XXXX", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.read(sid).unwrap().octets, b"abcdefghi");
  assert_eq!(srv.conn_recv_highest(), 9);
  check_invariants(&srv);
}

#[test]
fn overlapping_tail_extension_preserves_contiguous_prefix_with_fin() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();
  let sid = StreamId::new(0).unwrap();
  srv
    .receive(&StreamFrame::new(0, 0, b"012345678", false).unwrap(), |_| 0)
    .unwrap();
  // Overlaps byte 8 of contiguous buffered [0..9) and extends [9..13)+FIN; byte 8 stays '8'.
  srv
    .receive(&StreamFrame::new(0, 8, b"Xabcd", true).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 13);
  assert_eq!(
    read_all_buffered(&mut srv, sid),
    (b"012345678abcd".to_vec(), true)
  );
  check_invariants(&srv);
}

#[test]
fn overlapping_superset_and_tail_extensions_append_only_new_bytes() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();
  let sid = StreamId::new(0).unwrap();
  srv
    .receive(&StreamFrame::new(0, 0, b"0123", false).unwrap(), |_| 0)
    .unwrap();
  // Superset covering [0..4) and extending to 6.
  srv
    .receive(&StreamFrame::new(0, 0, b"012345", false).unwrap(), |_| 0)
    .unwrap();
  // Smaller tail overlap [5..7).
  srv
    .receive(&StreamFrame::new(0, 5, b"56", false).unwrap(), |_| 0)
    .unwrap();
  // Larger tail overlap [4..12)+FIN.
  srv
    .receive(&StreamFrame::new(0, 4, b"456789ab", true).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 12);
  assert_eq!(
    read_all_buffered(&mut srv, sid),
    (b"0123456789ab".to_vec(), true)
  );
  check_invariants(&srv);
}

#[test]
fn prefix_overlapping_ooo_fragment_stops_at_later_gap() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();
  let sid = StreamId::new(0).unwrap();
  srv
    .receive(&StreamFrame::new(0, 2, b"23", false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(0, 6, b"67", true).unwrap(), |_| 0)
    .unwrap();
  // [0..4) overlaps [2..4) but leaves [4..6) missing: only [0..4) becomes readable.
  srv
    .receive(&StreamFrame::new(0, 0, b"0123", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.read(sid).unwrap().octets, b"0123");
  assert!(!srv.read(sid).unwrap().end);
  srv
    .receive(&StreamFrame::new(0, 4, b"45", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(
    read_all_buffered(&mut srv, sid),
    (b"01234567".to_vec(), true)
  );
  check_invariants(&srv);
}

#[test]
fn stale_and_partially_consumed_overlaps_deliver_only_unread_bytes() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();
  let sid = StreamId::new(0).unwrap();

  // Receive [0..7), read and consume [0..5), leaving unread [5..7).
  srv
    .receive(&StreamFrame::new(0, 0, b"0123456", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.consume(sid, 5).octets(), 5);
  assert_eq!(srv.read(sid).unwrap().octets, b"56");

  // Stale data wholly inside consumed [0..5) must not disturb unread [5..7).
  srv
    .receive(&StreamFrame::new(0, 1, b"XXX", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.read(sid).unwrap().octets, b"56");

  // Frame overlapping unread tail [5..7) and extending to [7..10).
  srv
    .receive(&StreamFrame::new(0, 6, b"6789", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.read(sid).unwrap().octets, b"56789");

  // Consume [5..10), buffer gap tail [13..16)+FIN, then receive frame starting in consumed [8..14).
  assert_eq!(srv.consume(sid, 5).octets(), 5);
  srv
    .receive(&StreamFrame::new(0, 13, b"def", true).unwrap(), |_| 0)
    .unwrap();
  let mut got = Vec::new();
  let mut end = false;
  srv
    .receive(&StreamFrame::new(0, 8, b"89abcd", false).unwrap(), |p| {
      got.extend_from_slice(p.octets);
      end |= p.end;
      p.octets.len()
    })
    .unwrap();
  assert_eq!(got, b"abcdef");
  assert!(end);
  assert_eq!(srv.live_blocks(), 0);
  check_invariants(&srv);
}

#[test]
fn spanning_frame_preserves_contiguous_first_chunk_and_covers_ooo_tail() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();
  let sid = StreamId::new(0).unwrap();
  srv
    .receive(&StreamFrame::new(0, 0, b"FIRST", false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(0, 8, b"old!", false).unwrap(), |_| 0)
    .unwrap();
  // Starts at contiguous [0..5) (preserved) and spans across gap and [8..12) to offset 14.
  srv
    .receive(
      &StreamFrame::new(0, 0, b"xxxxx567NEW!ab", true).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(
    read_all_buffered(&mut srv, sid),
    (b"FIRST567NEW!ab".to_vec(), true)
  );
  check_invariants(&srv);
}

#[test]
fn spanning_frame_over_ooo_chunks_delivers_full_spanning_payload() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();
  let sid = StreamId::new(0).unwrap();
  srv
    .receive(&StreamFrame::new(0, 2, b"aa", false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(0, 6, b"bb", false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(0, 0, b"0123456789", true).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(
    read_all_buffered(&mut srv, sid),
    (b"0123456789".to_vec(), true)
  );
  check_invariants(&srv);
}

#[test]
fn non_overlapping_and_overlapping_ooo_fc_counts_highest_offset_only() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();

  // Stream 0: non-overlapping out-of-order [5..10) with FIN charges 10; filling [0..5) charges 0 more.
  let s0 = StreamId::new(0).unwrap();
  srv
    .receive(&StreamFrame::new(0, 5, b"56789", true).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 10);
  srv
    .receive(&StreamFrame::new(0, 0, b"01234", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 10);
  assert_eq!(
    read_all_buffered(&mut srv, s0),
    (b"0123456789".to_vec(), true)
  );

  // Stream 4: [0..5) charges +5 (15), [2..6) charges +1 (16), contained dup [1..4) charges +0.
  let s1 = StreamId::new(4).unwrap();
  srv
    .receive(&StreamFrame::new(4, 0, b"01234", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 15);
  srv
    .receive(&StreamFrame::new(4, 2, b"2345", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 16);
  srv
    .receive(&StreamFrame::new(4, 1, b"123", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 16);
  // [7..10) with FIN charges +4 (20), dup inside non-first [8..9) charges +0, 1-byte bridge [6..7) charges +0.
  srv
    .receive(&StreamFrame::new(4, 7, b"789", true).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 20);
  srv
    .receive(&StreamFrame::new(4, 8, b"8", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 20);
  srv
    .receive(&StreamFrame::new(4, 6, b"6", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 20);
  // Duplicate [2..9) spanning prior chunks charges +0.
  srv
    .receive(&StreamFrame::new(4, 2, b"2345678", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 20);
  assert_eq!(
    read_all_buffered(&mut srv, s1),
    (b"0123456789".to_vec(), true)
  );

  // Stream 8: gap-filling overlap into later segment + same-offset extension + spanning extension.
  let s2 = StreamId::new(8).unwrap();
  srv
    .receive(&StreamFrame::new(8, 4, b"456", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 27);
  srv
    .receive(&StreamFrame::new(8, 0, b"012345", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 27);
  srv
    .receive(&StreamFrame::new(8, 4, b"45678", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 29);
  srv
    .receive(&StreamFrame::new(8, 11, b"bc", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 33);
  srv
    .receive(&StreamFrame::new(8, 9, b"9abcde", true).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 35);
  assert_eq!(
    read_all_buffered(&mut srv, s2),
    (b"0123456789abcde".to_vec(), true)
  );
  check_invariants(&srv);
}

#[test]
fn block_boundary_4096_in_order_reverse_and_fin_reassembly() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(8)
    .with_connection_window(128 * 1024)
    .with_stream_window(32 * 1024);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let blk_a: Vec<u8> = (0usize..4_096).map(|i| (i & 0xff) as u8).collect();
  let blk_b: Vec<u8> = (0usize..4_096).map(|i| ((i + 73) & 0xff) as u8).collect();
  let mut expected_two = blk_a.clone();
  expected_two.extend_from_slice(&blk_b);

  // Two adjacent 4096-byte blocks in order.
  let s0 = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  srv
    .receive(
      &StreamFrame::new(s0.get(), 0, &blk_a, false).unwrap(),
      |_| 0,
    )
    .unwrap();
  srv
    .receive(
      &StreamFrame::new(s0.get(), 4_096, &blk_b, true).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(
    read_all_buffered(&mut srv, s0),
    (expected_two.clone(), true)
  );

  // Two adjacent 4096-byte blocks in reverse order.
  let s1 = StreamId::from_parts(1, true, StreamDir::Uni).unwrap();
  srv
    .receive(
      &StreamFrame::new(s1.get(), 4_096, &blk_b, true).unwrap(),
      |_| 0,
    )
    .unwrap();
  srv
    .receive(
      &StreamFrame::new(s1.get(), 0, &blk_a, false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(read_all_buffered(&mut srv, s1), (expected_two, true));

  // FIN ahead of and alongside data at sizes 4095, 4096, 4097 spanning the block boundary.
  for (idx, len) in [(2u64, 4_095usize), (3, 4_096), (4, 4_097)] {
    let sid = StreamId::from_parts(idx, true, StreamDir::Uni).unwrap();
    let payload: Vec<u8> = (0..len).map(|i| ((i * 11) & 0xff) as u8).collect();
    srv
      .receive(
        &StreamFrame::new(sid.get(), len as u64, b"", true).unwrap(),
        |_| 0,
      )
      .unwrap();
    srv
      .receive(
        &StreamFrame::new(sid.get(), 0, &payload, false).unwrap(),
        |_| 0,
      )
      .unwrap();
    assert_eq!(read_all_buffered(&mut srv, sid), (payload, true));
  }
  assert_eq!(srv.live_blocks(), 0);
  check_invariants(&srv);
}

#[test]
fn earlier_ooo_fragment_before_many_buffered_fragments_reassembles_intact() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();
  let sid = StreamId::new(0).unwrap();
  let expected: Vec<u8> = (0u8..210).collect();

  // Buffer 20 disjoint 1-byte fragments at offsets 10, 20, ..., 200.
  for k in 1usize..=20 {
    let off = k * 10;
    srv
      .receive(
        &StreamFrame::new(0, off as u64, &expected[off..off + 1], false).unwrap(),
        |_| 0,
      )
      .unwrap();
  }
  // Insert an earlier fragment at offset 5 ahead of all 20 fragments.
  srv
    .receive(
      &StreamFrame::new(0, 5, &expected[5..6], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert!(srv.read(sid).is_none());

  // Fill every remaining gap and deliver FIN.
  for off in 0usize..expected.len() {
    let fin = off + 1 == expected.len();
    srv
      .receive(
        &StreamFrame::new(0, off as u64, &expected[off..off + 1], fin).unwrap(),
        |_| 0,
      )
      .unwrap();
  }
  assert_eq!(read_all_buffered(&mut srv, sid), (expected, true));
  assert_eq!(srv.live_blocks(), 0);
  check_invariants(&srv);
}

#[test]
fn many_adjacent_and_alternating_pair_frames_reassemble_cleanly() {
  let count = if cfg!(miri) { 32usize } else { 512usize };
  let limits = Limits::new()
    .with_max_peer_uni_streams(4)
    .with_connection_window(256 * 1024)
    .with_stream_window(128 * 1024);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();

  // Adjacent multi-byte frames.
  let s0 = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  let mut exp0 = Vec::with_capacity(count * 16);
  for i in 0..count {
    let chunk = [(i & 0xff) as u8; 16];
    exp0.extend_from_slice(&chunk);
    let fin = i + 1 == count;
    srv
      .receive(
        &StreamFrame::new(s0.get(), (i * 16) as u64, &chunk, fin).unwrap(),
        |_| 0,
      )
      .unwrap();
  }
  assert_eq!(read_all_buffered(&mut srv, s0), (exp0, true));

  // Alternating out-of-order 1-byte pairs filling each gap immediately.
  let s1 = StreamId::from_parts(1, true, StreamDir::Uni).unwrap();
  let mut exp1 = Vec::with_capacity(count * 2);
  for i in 0..count {
    let a = ((i * 2) & 0xff) as u8;
    let b = ((i * 2 + 1) & 0xff) as u8;
    exp1.push(a);
    exp1.push(b);
    let off = (i * 2) as u64;
    let fin = i + 1 == count;
    srv
      .receive(
        &StreamFrame::new(s1.get(), off + 1, &[b], fin).unwrap(),
        |_| 0,
      )
      .unwrap();
    srv
      .receive(
        &StreamFrame::new(s1.get(), off, &[a], false).unwrap(),
        |_| 0,
      )
      .unwrap();
  }
  assert_eq!(read_all_buffered(&mut srv, s1), (exp1, true));
  assert_eq!(srv.live_blocks(), 0);
  check_invariants(&srv);
}

#[test]
fn sequential_large_chunk_stream_reassembly_exact_total_offset() {
  let chunks = if cfg!(miri) { 16usize } else { 10_000usize };
  let limits = Limits::new()
    .with_max_peer_uni_streams(2)
    .with_connection_window(16_384)
    .with_stream_window(16_384)
    .with_connection_update_threshold(1)
    .with_stream_update_threshold(1);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  let chunk = vec![0x5au8; 9_000];
  let mut off = 0u64;
  let mut popped = 0u64;
  for _ in 0..chunks {
    srv
      .receive(
        &StreamFrame::new(sid.get(), off, &chunk, false).unwrap(),
        |p| {
          popped += p.octets.len() as u64;
          p.octets.len()
        },
      )
      .unwrap();
    off += chunk.len() as u64;
  }
  assert_eq!(popped, off);
  assert_eq!(srv.live_blocks(), 0);
  check_invariants(&srv);
}

#[test]
fn contiguous_writes_of_varying_lengths_deliver_exact_bytes() {
  let max_len = if cfg!(miri) { 64usize } else { 9_999usize };
  let limits = Limits::new()
    .with_max_peer_uni_streams(2)
    .with_connection_window(16_384)
    .with_stream_window(16_384)
    .with_connection_update_threshold(1)
    .with_stream_update_threshold(1);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  let source: Vec<u8> = (0..=max_len)
    .map(|i| (i.wrapping_mul(29) & 0xff) as u8)
    .collect();
  let mut off = 0u64;
  let mut scratch = Vec::with_capacity(max_len);
  for len in 0..=max_len {
    let slice = &source[..len];
    scratch.clear();
    srv
      .receive(
        &StreamFrame::new(sid.get(), off, slice, false).unwrap(),
        |p| {
          scratch.extend_from_slice(p.octets);
          p.octets.len()
        },
      )
      .unwrap();
    assert_eq!(scratch.as_slice(), slice);
    off += len as u64;
  }
  assert_eq!(srv.live_blocks(), 0);
  check_invariants(&srv);
}

// ── Final size, FIN, RESET_STREAM & STOP_SENDING ─────────────────────────────

#[test]
fn consumed_data_with_new_fin_surfaces_eof_and_ignores_duplicate_fin() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();

  // Stream 0: consume [0..5), duplicate non-FIN ignored, duplicate [0..5)+FIN surfaces EOF once, later FIN ignored.
  let s0 = StreamId::new(0).unwrap();
  srv
    .receive(&StreamFrame::new(0, 0, b"hello", false).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  srv
    .receive(&StreamFrame::new(0, 0, b"hello", false).unwrap(), |_| {
      panic!("already-consumed non-FIN duplicate must not invoke callback")
    })
    .unwrap();
  let mut eof_hits = 0usize;
  srv
    .receive(&StreamFrame::new(0, 0, b"hello", true).unwrap(), |p| {
      assert!(p.octets.is_empty());
      assert!(p.end);
      eof_hits += 1;
      0
    })
    .unwrap();
  assert_eq!(eof_hits, 1);
  assert!(srv.inspect_stream(s0).unwrap().recv_ended);
  // Duplicate FIN frames (with data or zero-length) do not re-notify or error.
  srv
    .receive(&StreamFrame::new(0, 0, b"hello", true).unwrap(), |_| {
      panic!("duplicate FIN must not re-deliver EOF")
    })
    .unwrap();
  srv
    .receive(&StreamFrame::new(0, 5, b"", true).unwrap(), |_| {
      panic!("duplicate empty FIN must not re-deliver EOF")
    })
    .unwrap();
  assert!(srv.read(s0).is_none());

  // Stream 4: identical STREAM+FIN delivered twice delivers data once with end=true.
  let mut got4 = Vec::new();
  let mut end4 = 0usize;
  let dup = StreamFrame::new(4, 0, b"same", true).unwrap();
  srv
    .receive(&dup, |p| {
      got4.extend_from_slice(p.octets);
      if p.end {
        end4 += 1;
      }
      p.octets.len()
    })
    .unwrap();
  srv
    .receive(&dup, |_| {
      panic!("duplicate identical FIN frame must not re-deliver")
    })
    .unwrap();
  assert_eq!(got4, b"same");
  assert_eq!(end4, 1);

  // Stream 8: stopped after consuming [0..5) -> duplicate [0..5)+FIN ends recv without invoking callback.
  let s8 = StreamId::new(8).unwrap();
  srv
    .receive(&StreamFrame::new(8, 0, b"hello", false).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  assert!(srv.stop(s8, 3));
  srv
    .receive(&StreamFrame::new(8, 0, b"hello", true).unwrap(), |_| {
      panic!("stopped stream must not deliver EOF")
    })
    .unwrap();
  assert!(srv.inspect_stream(s8).unwrap().recv_ended);
  check_invariants(&srv);
}

#[test]
fn consumed_stream_rejects_shorter_fin_and_accepts_overlapping_matching_fin() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();
  let sid = StreamId::new(0).unwrap();

  srv
    .receive(&StreamFrame::new(0, 0, b"012345678", false).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  // Already-consumed non-FIN [3..8) dropped without buffering.
  srv
    .receive(&StreamFrame::new(0, 3, b"34567", false).unwrap(), |_| {
      panic!("consumed non-FIN must not deliver")
    })
    .unwrap();
  assert_eq!(srv.live_blocks(), 0);

  // Shorter FIN [4..8)+FIN below highest 9 fails with FINAL_SIZE_ERROR.
  assert_eq!(
    srv.receive(&StreamFrame::new(0, 4, b"4567", true).unwrap(), |_| 0),
    Err(TransportError::FinalSizeError)
  );

  // Overlapping FIN [5..9)+FIN matching offset 9 delivers empty EOF once, then read() is None.
  let mut saw_end = false;
  srv
    .receive(&StreamFrame::new(0, 5, b"5678", true).unwrap(), |p| {
      assert!(p.octets.is_empty());
      saw_end = p.end;
      0
    })
    .unwrap();
  assert!(saw_end);
  assert!(srv.read(sid).is_none());
  assert!(srv.inspect_stream(sid).unwrap().recv_ended);
  check_invariants(&srv);
}

#[test]
fn empty_fin_fixes_final_size_and_rejects_conflicting_fin() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();
  let sid = StreamId::new(0).unwrap();

  let mut saw_end = false;
  srv
    .receive(&StreamFrame::new(0, 0, b"", true).unwrap(), |p| {
      assert!(p.octets.is_empty());
      saw_end = p.end;
      0
    })
    .unwrap();
  assert!(saw_end);
  assert_eq!(srv.inspect_stream(sid).unwrap().final_size, Some(0));

  // Non-empty data at offset 0 or FIN at offset 1 fails with FINAL_SIZE_ERROR.
  assert_eq!(
    srv.receive(&StreamFrame::new(0, 0, b"a", false).unwrap(), |_| 0),
    Err(TransportError::FinalSizeError)
  );
  assert_eq!(
    srv.receive(&StreamFrame::new(0, 1, b"", true).unwrap(), |_| 0),
    Err(TransportError::FinalSizeError)
  );
  check_invariants(&srv);
}

#[test]
fn empty_non_fin_frame_at_higher_offset_advances_fc_once_and_bounds_fin() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(4)
    .with_connection_window(100)
    .with_stream_window(100);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();

  // Empty non-FIN frame at offset 50 advances highest and connection FC to 50 without buffering blocks.
  srv
    .receive(&StreamFrame::new(sid.get(), 50, b"", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 50);
  assert_eq!(srv.inspect_stream(sid).unwrap().recv_highest, 50);
  assert_eq!(srv.live_blocks(), 0);
  assert!(srv.read(sid).is_none());

  // Empty non-FIN past window fails with FLOW_CONTROL_ERROR.
  assert_eq!(
    srv.receive(
      &StreamFrame::new(sid.get(), 101, b"", false).unwrap(),
      |_| 0
    ),
    Err(TransportError::FlowControlError)
  );

  // FIN below offset 50 fails with FINAL_SIZE_ERROR.
  assert_eq!(
    srv.receive(
      &StreamFrame::new(sid.get(), 0, b"abc", true).unwrap(),
      |_| 0
    ),
    Err(TransportError::FinalSizeError)
  );

  // Filling [0..50) charges zero additional flow control.
  let payload = vec![0x7au8; 50];
  srv
    .receive(
      &StreamFrame::new(sid.get(), 0, &payload, true).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 50);
  // Duplicate FIN at 50 accepted; FIN at 51 rejected.
  srv
    .receive(&StreamFrame::new(sid.get(), 50, b"", true).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(
    srv.receive(&StreamFrame::new(sid.get(), 51, b"", true).unwrap(), |_| 0),
    Err(TransportError::FinalSizeError)
  );
  assert_eq!(read_all_buffered(&mut srv, sid), (payload, true));
  check_invariants(&srv);
}

#[test]
fn final_size_errors_across_fin_and_reset_stream() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();

  // Stream 0: FIN at 10 -> smaller FIN, larger FIN, past-end data, smaller/larger RESET fail.
  let s0 = StreamId::new(0).unwrap();
  srv
    .receive(&StreamFrame::new(0, 0, b"0123456789", true).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  assert!(srv.inspect_stream(s0).unwrap().recv_ended);
  assert!(srv.read(s0).is_none());
  assert_eq!(
    srv.receive(&StreamFrame::new(0, 0, b"0123", true).unwrap(), |_| 0),
    Err(TransportError::FinalSizeError)
  );
  assert_eq!(
    srv.receive(
      &StreamFrame::new(0, 0, b"0123456789a", true).unwrap(),
      |_| 0
    ),
    Err(TransportError::FinalSizeError)
  );
  assert_eq!(
    srv.receive(&StreamFrame::new(0, 10, b"x", false).unwrap(), |_| 0),
    Err(TransportError::FinalSizeError)
  );
  assert_eq!(
    srv.handle_reset_stream(&ResetStreamFrame::new(0, 1, 9).unwrap()),
    Err(TransportError::FinalSizeError)
  );
  assert_eq!(
    srv.handle_reset_stream(&ResetStreamFrame::new(0, 1, 11).unwrap()),
    Err(TransportError::FinalSizeError)
  );
  // In DataRead, matching RESET_STREAM(10) succeeds without error.
  srv
    .handle_reset_stream(&ResetStreamFrame::new(0, 1, 10).unwrap())
    .unwrap();

  // Stream 4: contiguous received [0..10) -> RESET_STREAM(9) fails with FinalSizeError.
  srv
    .receive(
      &StreamFrame::new(4, 0, b"0123456789", false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(
    srv.handle_reset_stream(&ResetStreamFrame::new(4, 1, 9).unwrap()),
    Err(TransportError::FinalSizeError)
  );

  // Stream 8: out-of-order [10..15) -> RESET_STREAM(14) fails; RESET_STREAM(20) succeeds; second RESET(21) fails; duplicate RESET(20) succeeds.
  srv
    .receive(&StreamFrame::new(8, 10, b"abcde", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(
    srv.handle_reset_stream(&ResetStreamFrame::new(8, 1, 14).unwrap()),
    Err(TransportError::FinalSizeError)
  );
  srv
    .handle_reset_stream(&ResetStreamFrame::new(8, 1, 20).unwrap())
    .unwrap();
  assert_eq!(
    srv.handle_reset_stream(&ResetStreamFrame::new(8, 1, 19).unwrap()),
    Err(TransportError::FinalSizeError)
  );
  assert_eq!(
    srv.handle_reset_stream(&ResetStreamFrame::new(8, 1, 21).unwrap()),
    Err(TransportError::FinalSizeError)
  );
  srv
    .handle_reset_stream(&ResetStreamFrame::new(8, 1, 20).unwrap())
    .unwrap();

  // Stream 12: empty non-FIN at 0 is accepted cleanly, FIN below highest fails.
  srv
    .receive(&StreamFrame::new(12, 0, b"", false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(12, 4, b"4567", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(
    srv.receive(&StreamFrame::new(12, 0, b"0123", true).unwrap(), |_| 0),
    Err(TransportError::FinalSizeError)
  );
  check_invariants(&srv);
}
