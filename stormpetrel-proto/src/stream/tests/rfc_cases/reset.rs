use super::super::{deliver_payload, make_pair, peer_limits_for};
use super::{
  check_invariants, decode_frames, drain_events, read_all_buffered, take_control, write_new_pkt,
};
use crate::{
  Held, TransportError,
  frame::{
    Frame, MaxDataFrame, MaxStreamDataFrame, MaxStreamsFrame, ResetStreamFrame, StopSendingFrame,
    StreamDir, StreamFrame,
  },
  limits::Limits,
  recovery::Fate,
  stream::{
    Streams,
    types::{Level, SendError, StreamEvent, StreamId},
  },
  varint,
};
use std::{alloc::Global, vec, vec::Vec};

#[test]
fn reset_stream_after_all_prior_bytes_read_emits_reset_once() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();
  let sid = StreamId::new(0).unwrap();
  srv
    .receive(&StreamFrame::new(0, 0, b"hello", false).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  let _ = drain_events(&mut srv);

  srv
    .handle_reset_stream(&ResetStreamFrame::new(0, 42, 5).unwrap())
    .unwrap();
  assert_eq!(
    drain_events(&mut srv),
    [StreamEvent::Reset {
      stream: sid,
      number: None,
      code: 42,
    }]
  );
  assert!(srv.inspect_stream(sid).unwrap().recv_ended);

  // Duplicate RESET_STREAM at same final_size is ignored without another Reset event.
  srv
    .handle_reset_stream(&ResetStreamFrame::new(0, 42, 5).unwrap())
    .unwrap();
  assert!(drain_events(&mut srv).is_empty());
  check_invariants(&srv);
}

#[test]
fn reset_stream_with_unread_data_discards_notifies_and_credits_fc() {
  let limits = Limits::new()
    .with_max_peer_bidi_streams(4)
    .with_connection_window(100)
    .with_stream_window(100)
    .with_connection_update_threshold(100);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();

  // Stream 0: receive 30 unread, read 10, then RESET_STREAM(code=5, final_size=60).
  let s0 = StreamId::new(0).unwrap();
  srv
    .receive(&StreamFrame::new(0, 0, &[1u8; 30], false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.consume(s0, 10).octets(), 10);
  let _ = drain_events(&mut srv);
  assert_eq!(srv.conn_recv_highest(), 30);
  assert_eq!(srv.conn_recv_consumed(), 10);

  srv
    .handle_reset_stream(&ResetStreamFrame::new(0, 5, 60).unwrap())
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 60); // +30 new offset delta
  assert_eq!(srv.conn_recv_consumed(), 60); // +50 remaining unconsumed (20 unread + 30 unreceived)
  assert_eq!(srv.live_blocks(), 0);
  assert!(srv.read(s0).is_none());
  assert!(srv.inspect_stream(s0).unwrap().recv_ended);
  assert_eq!(
    drain_events(&mut srv),
    [StreamEvent::Reset {
      stream: s0,
      number: None,
      code: 5,
    }]
  );
  // Consumed 60 >= half of 100 -> MAX_DATA(160) queued!
  let (ctrl, _) = take_control(&mut srv);
  assert_eq!(
    decode_frames(&ctrl),
    [Frame::MaxData(MaxDataFrame::new(160).unwrap())]
  );

  // Duplicate reset at same final_size adds zero deltas and emits no event.
  srv
    .handle_reset_stream(&ResetStreamFrame::new(0, 5, 60).unwrap())
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 60);
  assert_eq!(srv.conn_recv_consumed(), 60);
  assert!(drain_events(&mut srv).is_empty());

  // Stream 4: RESET_STREAM before any data arrives (final_size = 20).
  let s1 = StreamId::new(4).unwrap();
  srv
    .handle_reset_stream(&ResetStreamFrame::new(4, 17, 20).unwrap())
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 80);
  assert_eq!(srv.conn_recv_consumed(), 80);
  assert!(drain_events(&mut srv).contains(&StreamEvent::Reset {
    stream: s1,
    number: None,
    code: 17,
  }));
  check_invariants(&srv);
}

#[test]
fn reset_stream_matching_highest_credits_unread_and_duplicate_is_zero() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();
  let sid = StreamId::new(0).unwrap();
  srv
    .receive(&StreamFrame::new(0, 0, &[9u8; 40], false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 40);
  assert_eq!(srv.conn_recv_consumed(), 0);
  let _ = drain_events(&mut srv);

  srv
    .handle_reset_stream(&ResetStreamFrame::new(0, 3, 40).unwrap())
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 40);
  assert_eq!(srv.conn_recv_consumed(), 40);
  assert_eq!(srv.live_blocks(), 0);
  assert_eq!(
    drain_events(&mut srv),
    [StreamEvent::Reset {
      stream: sid,
      number: None,
      code: 3,
    }]
  );

  // Duplicate reset adds zero deltas and emits no event.
  srv
    .handle_reset_stream(&ResetStreamFrame::new(0, 3, 40).unwrap())
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 40);
  assert_eq!(srv.conn_recv_consumed(), 40);
  assert!(drain_events(&mut srv).is_empty());
  check_invariants(&srv);
}

#[test]
fn reset_stream_in_size_known_datarecvd_and_consumed_states() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();

  // Stream 0: DataRecvd unread -> matching RESET_STREAM preserves unread bytes and emits no Reset.
  let s0 = StreamId::new(0).unwrap();
  srv
    .receive(&StreamFrame::new(0, 0, b"hello", true).unwrap(), |_| 0)
    .unwrap();
  let _ = drain_events(&mut srv);
  srv
    .handle_reset_stream(&ResetStreamFrame::new(0, 7, 5).unwrap())
    .unwrap();
  assert!(drain_events(&mut srv).is_empty());
  assert_eq!(read_all_buffered(&mut srv, s0), (b"hello".to_vec(), true));

  // Stream 4: DataRecvd partially read -> matching RESET_STREAM preserves remaining bytes.
  let s1 = StreamId::new(4).unwrap();
  srv
    .receive(&StreamFrame::new(4, 0, b"world", true).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.consume(s1, 2).octets(), 2);
  let _ = drain_events(&mut srv);
  srv
    .handle_reset_stream(&ResetStreamFrame::new(4, 7, 5).unwrap())
    .unwrap();
  assert!(drain_events(&mut srv).is_empty());
  assert_eq!(read_all_buffered(&mut srv, s1), (b"rld".to_vec(), true));

  // Stream 8: SizeKnown with gap -> matching RESET_STREAM discards buffered tail, credits 10, emits Reset once.
  let s2 = StreamId::new(8).unwrap();
  srv
    .receive(&StreamFrame::new(8, 5, b"56789", true).unwrap(), |_| 0)
    .unwrap();
  let _ = drain_events(&mut srv);
  let before_consumed = srv.conn_recv_consumed();
  srv
    .handle_reset_stream(&ResetStreamFrame::new(8, 9, 10).unwrap())
    .unwrap();
  assert_eq!(srv.conn_recv_consumed(), before_consumed + 10);
  assert_eq!(
    drain_events(&mut srv),
    [StreamEvent::Reset {
      stream: s2,
      number: None,
      code: 9,
    }]
  );
  // Duplicate reset and late gap frame are ignored cleanly.
  srv
    .handle_reset_stream(&ResetStreamFrame::new(8, 9, 10).unwrap())
    .unwrap();
  srv
    .receive(&StreamFrame::new(8, 0, b"01234", false).unwrap(), |_| 0)
    .unwrap();
  assert!(drain_events(&mut srv).is_empty());

  // Stream 12: empty FIN at 0 already delivered -> matching RESET_STREAM(0) emits no Reset.
  srv
    .receive(&StreamFrame::new(12, 0, b"", true).unwrap(), |_| 0)
    .unwrap();
  let _ = drain_events(&mut srv);
  srv
    .handle_reset_stream(&ResetStreamFrame::new(12, 1, 0).unwrap())
    .unwrap();
  assert!(drain_events(&mut srv).is_empty());
  check_invariants(&srv);
}

#[test]
fn reset_stream_accounts_fc_ignores_in_range_and_rejects_changed_final_size() {
  let limits = Limits::new()
    .with_max_peer_bidi_streams(4)
    .with_connection_window(200)
    .with_stream_window(200);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();

  srv
    .handle_reset_stream(&ResetStreamFrame::new(0, 8, 50).unwrap())
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 50);
  assert_eq!(srv.conn_recv_consumed(), 50);
  // Late data within final_size=50 and duplicate reset are ignored.
  srv
    .receive(&StreamFrame::new(0, 10, b"late", false).unwrap(), |_| {
      panic!("reset stream must ignore late in-range data")
    })
    .unwrap();
  srv
    .handle_reset_stream(&ResetStreamFrame::new(0, 8, 50).unwrap())
    .unwrap();
  // Differing final_size via RESET_STREAM or STREAM+FIN fails with FINAL_SIZE_ERROR.
  assert_eq!(
    srv.handle_reset_stream(&ResetStreamFrame::new(0, 8, 51).unwrap()),
    Err(TransportError::FinalSizeError)
  );
  assert_eq!(
    srv.receive(&StreamFrame::new(0, 0, b"short", true).unwrap(), |_| 0),
    Err(TransportError::FinalSizeError)
  );
  check_invariants(&srv);
}

#[test]
fn reset_stream_final_size_counts_against_connection_max_data() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(4)
    .with_connection_window(100)
    .with_stream_window(100)
    .with_connection_update_threshold(100);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();

  // Reset stream 2 with final_size=40 (< half of 100, so conn_recv_max_data remains 100).
  srv
    .handle_reset_stream(&ResetStreamFrame::new(2, 1, 40).unwrap())
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 40);
  assert_eq!(srv.conn_recv_max_data(), 100);

  // 60 bytes on stream 6 fits exactly; 61 bytes exceeds connection limit 100.
  assert_eq!(
    srv.receive(&StreamFrame::new(6, 0, &[0u8; 61], false).unwrap(), |_| 0),
    Err(TransportError::FlowControlError)
  );
  srv
    .receive(&StreamFrame::new(6, 0, &[0u8; 60], false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 100);
  check_invariants(&srv);
}

#[test]
fn reset_stream_exceeding_stream_or_conn_window_fails_flow_control() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(4)
    .with_connection_window(120)
    .with_stream_window(80);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();

  // Exceeds per-stream window (81 > 80) -> FLOW_CONTROL_ERROR.
  assert_eq!(
    srv.handle_reset_stream(&ResetStreamFrame::new(2, 1, 81).unwrap()),
    Err(TransportError::FlowControlError)
  );

  // Stream 2 takes 70 bytes (with duplicate that must NOT double-charge); stream 6 reset(51) exceeds conn 120.
  srv
    .receive(&StreamFrame::new(2, 0, &[1u8; 70], false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(2, 0, &[1u8; 70], false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 70);
  assert_eq!(
    srv.handle_reset_stream(&ResetStreamFrame::new(6, 2, 51).unwrap()),
    Err(TransportError::FlowControlError)
  );
  // Exact 50 fits (70 + 50 == 120).
  srv
    .handle_reset_stream(&ResetStreamFrame::new(6, 2, 50).unwrap())
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 120);
  check_invariants(&srv);
}

#[test]
fn reset_stream_credits_unreceived_gap_up_to_final_size_and_emits_max_data() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(4)
    .with_connection_window(100)
    .with_stream_window(100)
    .with_connection_update_threshold(100);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();

  // Receive 20 bytes, then RESET_STREAM with final_size == full connection window (100).
  srv
    .receive(&StreamFrame::new(2, 0, &[0u8; 20], false).unwrap(), |_| 0)
    .unwrap();
  srv
    .handle_reset_stream(&ResetStreamFrame::new(2, 4, 100).unwrap())
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 100);
  assert_eq!(srv.conn_recv_consumed(), 100);
  assert_eq!(srv.conn_recv_max_data(), 200);
  let (ctrl, _) = take_control(&mut srv);
  assert_eq!(
    decode_frames(&ctrl),
    [Frame::MaxData(MaxDataFrame::new(200).unwrap())]
  );
  check_invariants(&srv);
}

#[test]
fn handle_reset_stream_validates_state_limits_fc_final_size_and_closed() {
  let limits = Limits::new()
    .with_max_local_uni_streams(2)
    .with_max_peer_uni_streams(2)
    .with_connection_window(100)
    .with_stream_window(60);
  let mut cli: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  cli
    .peer_limits(peer_limits_for(1_000, 1_000, 2, 2, None))
    .unwrap();

  let lu = cli.open(StreamDir::Uni).unwrap();
  assert_eq!(
    cli.handle_reset_stream(&ResetStreamFrame::new(lu.get(), 1, 0).unwrap()),
    Err(TransportError::StreamStateError)
  );
  // Over peer uni limit (index 2 -> id 11 on client).
  assert_eq!(
    cli.handle_reset_stream(&ResetStreamFrame::new(11, 1, 0).unwrap()),
    Err(TransportError::StreamLimitError)
  );
  // Over stream FC (61 > 60).
  assert_eq!(
    cli.handle_reset_stream(&ResetStreamFrame::new(3, 1, 61).unwrap()),
    Err(TransportError::FlowControlError)
  );
  // Valid reset on stream 3, then conflicting final_size fails, duplicate succeeds.
  cli
    .receive(&StreamFrame::new(3, 0, &[1u8; 20], false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(
    cli.handle_reset_stream(&ResetStreamFrame::new(3, 1, 19).unwrap()),
    Err(TransportError::FinalSizeError)
  );
  cli
    .handle_reset_stream(&ResetStreamFrame::new(3, 1, 30).unwrap())
    .unwrap();
  cli
    .handle_reset_stream(&ResetStreamFrame::new(3, 1, 30).unwrap())
    .unwrap();
  assert_eq!(
    cli.handle_reset_stream(&ResetStreamFrame::new(3, 1, 31).unwrap()),
    Err(TransportError::FinalSizeError)
  );
  // Release reclaims stream 3; late reset on closed stream is ignored.
  assert!(cli.release(StreamId::new(3).unwrap()));
  cli
    .handle_reset_stream(&ResetStreamFrame::new(3, 1, 99).unwrap())
    .unwrap();
  check_invariants(&cli);
}

#[test]
fn stopping_state_final_size_and_reset_interactions() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(8)
    .with_connection_window(400)
    .with_stream_window(200)
    .with_connection_update_threshold(200);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();

  // Stream 0 (id 2): contiguous [0..10), stop() -> RESET(9) fails; [10..20) retires immediately -> RESET(19) fails, RESET(20) succeeds.
  let s0 = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  srv
    .receive(
      &StreamFrame::new(s0.get(), 0, &[1u8; 10], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert!(srv.stop(s0, 5));
  assert_eq!(srv.live_blocks(), 0);
  assert_eq!(srv.conn_recv_consumed(), 10);
  assert_eq!(
    srv.handle_reset_stream(&ResetStreamFrame::new(s0.get(), 1, 9).unwrap()),
    Err(TransportError::FinalSizeError)
  );
  srv
    .receive(
      &StreamFrame::new(s0.get(), 10, &[2u8; 10], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(srv.conn_recv_consumed(), 20);
  assert_eq!(
    srv.handle_reset_stream(&ResetStreamFrame::new(s0.get(), 1, 19).unwrap()),
    Err(TransportError::FinalSizeError)
  );
  // First FIN in Stopping below highest 20 fails with FINAL_SIZE_ERROR.
  assert_eq!(
    srv.receive(
      &StreamFrame::new(s0.get(), 0, b"short", true).unwrap(),
      |_| 0
    ),
    Err(TransportError::FinalSizeError)
  );
  srv
    .handle_reset_stream(&ResetStreamFrame::new(s0.get(), 1, 20).unwrap())
    .unwrap();

  // Stream 1 (id 6): out-of-order [5..10), stop() -> RESET(9) fails; non-FIN [10..15) leaves final_size open -> RESET(25) succeeds and credits delta.
  let s1 = StreamId::from_parts(1, true, StreamDir::Uni).unwrap();
  srv
    .receive(
      &StreamFrame::new(s1.get(), 5, &[3u8; 5], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert!(srv.stop(s1, 6));
  assert_eq!(srv.conn_recv_consumed(), 30);
  assert_eq!(
    srv.handle_reset_stream(&ResetStreamFrame::new(s1.get(), 1, 9).unwrap()),
    Err(TransportError::FinalSizeError)
  );
  srv
    .receive(
      &StreamFrame::new(s1.get(), 10, &[4u8; 5], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(srv.conn_recv_consumed(), 35);
  srv
    .handle_reset_stream(&ResetStreamFrame::new(s1.get(), 1, 25).unwrap())
    .unwrap();
  assert_eq!(srv.conn_recv_consumed(), 45);
  assert_eq!(srv.inspect_stream(s1).unwrap().final_size, Some(25));

  // Stream 2 (id 10): 1 byte received, stop(), RESET(4) credits remaining 3 bytes.
  let s2 = StreamId::from_parts(2, true, StreamDir::Uni).unwrap();
  srv
    .receive(&StreamFrame::new(s2.get(), 0, b"a", false).unwrap(), |_| 0)
    .unwrap();
  assert!(srv.stop(s2, 7));
  let c_before = srv.conn_recv_consumed();
  srv
    .handle_reset_stream(&ResetStreamFrame::new(s2.get(), 1, 4).unwrap())
    .unwrap();
  assert_eq!(srv.conn_recv_consumed(), c_before + 3);

  // Stream 3 (id 14): stop(), then FIN behind gap [5..10)+FIN accounts highest=10, filling [0..5) adds 0.
  let s3 = StreamId::from_parts(3, true, StreamDir::Uni).unwrap();
  srv
    .receive(&StreamFrame::new(s3.get(), 0, b"0", false).unwrap(), |_| 0)
    .unwrap();
  assert!(srv.stop(s3, 8));
  let h_before = srv.conn_recv_highest();
  srv
    .receive(
      &StreamFrame::new(s3.get(), 5, b"56789", true).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), h_before + 9);
  srv
    .receive(
      &StreamFrame::new(s3.get(), 1, b"1234", false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), h_before + 9);

  // Stream 4 (id 18): in Stopping state, first STREAM+FIN exceeding remaining connection window fails with FlowControlError.
  let mut srv_fc: Streams<Vec<u8>, Global> = Streams::with_reserved(
    false,
    Limits::new()
      .with_max_peer_uni_streams(2)
      .with_connection_window(50)
      .with_stream_window(100)
      .with_connection_update_threshold(50),
    Global,
  )
  .unwrap();
  let su = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  srv_fc
    .receive(
      &StreamFrame::new(su.get(), 0, &[0u8; 10], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert!(srv_fc.stop(su, 9));
  assert_eq!(
    srv_fc.receive(&StreamFrame::new(su.get(), 50, b"x", true).unwrap(), |_| 0),
    Err(TransportError::FlowControlError)
  );
  // Consuming >= half window in Stopping state emits MAX_DATA.
  srv_fc
    .receive(
      &StreamFrame::new(su.get(), 10, &[0u8; 20], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(srv_fc.conn_recv_consumed(), 30);
  let (ctrl, _) = take_control(&mut srv_fc);
  assert!(decode_frames(&ctrl).contains(&Frame::MaxData(MaxDataFrame::new(80).unwrap())));
  check_invariants(&srv);
  check_invariants(&srv_fc);
}

#[test]
fn stopping_after_out_of_order_fin_preserves_final_size_checks() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();

  // Establish final_size = 10 behind gap [0..5), then stop() -> enters Stopping with final_size = Some(10).
  srv
    .receive(
      &StreamFrame::new(sid.get(), 5, b"56789", true).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert!(srv.stop(sid, 4));
  assert!(srv.inspect_stream(sid).unwrap().stopped_locally);
  assert_eq!(srv.inspect_stream(sid).unwrap().final_size, Some(10));

  // Smaller and larger RESET_STREAM fail with FINAL_SIZE_ERROR.
  assert_eq!(
    srv.handle_reset_stream(&ResetStreamFrame::new(sid.get(), 1, 9).unwrap()),
    Err(TransportError::FinalSizeError)
  );
  assert_eq!(
    srv.handle_reset_stream(&ResetStreamFrame::new(sid.get(), 1, 11).unwrap()),
    Err(TransportError::FinalSizeError)
  );
  // Smaller and larger STREAM+FIN fail and preserve final_size = Some(10).
  assert_eq!(
    srv.receive(
      &StreamFrame::new(sid.get(), 0, b"012", true).unwrap(),
      |_| 0
    ),
    Err(TransportError::FinalSizeError)
  );
  assert_eq!(
    srv.receive(
      &StreamFrame::new(sid.get(), 5, b"567890", true).unwrap(),
      |_| 0
    ),
    Err(TransportError::FinalSizeError)
  );
  assert_eq!(srv.inspect_stream(sid).unwrap().final_size, Some(10));
  // Non-FIN data at or beyond final_size fails with FINAL_SIZE_ERROR.
  assert_eq!(
    srv.receive(
      &StreamFrame::new(sid.get(), 10, b"x", false).unwrap(),
      |_| 0
    ),
    Err(TransportError::FinalSizeError)
  );
  // Matching retransmitted FIN and matching RESET_STREAM succeed.
  srv
    .receive(
      &StreamFrame::new(sid.get(), 5, b"56789", true).unwrap(),
      |_| 0,
    )
    .unwrap();
  srv
    .handle_reset_stream(&ResetStreamFrame::new(sid.get(), 1, 10).unwrap())
    .unwrap();
  check_invariants(&srv);
}

#[test]
fn stopped_stream_empty_frame_and_reset_advance_fc_by_delta_only() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();

  srv
    .receive(
      &StreamFrame::new(sid.get(), 0, b"01234", false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert!(srv.stop(sid, 1));
  assert_eq!(srv.conn_recv_highest(), 5);
  assert_eq!(srv.conn_recv_consumed(), 5);

  // Empty non-FIN frame at offset 30 advances both highest and consumed by 25 without buffering.
  srv
    .receive(&StreamFrame::new(sid.get(), 30, b"", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 30);
  assert_eq!(srv.conn_recv_consumed(), 30);
  assert_eq!(srv.live_blocks(), 0);

  // RESET_STREAM at final_size 30 adds 0 delta to highest and consumed.
  srv
    .handle_reset_stream(&ResetStreamFrame::new(sid.get(), 1, 30).unwrap())
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 30);
  assert_eq!(srv.conn_recv_consumed(), 30);

  // On a second stopped stream, RESET_STREAM at 45 after empty frame at 30 adds only delta 15.
  let s1 = StreamId::from_parts(1, true, StreamDir::Uni).unwrap();
  srv
    .receive(
      &StreamFrame::new(s1.get(), 0, b"abc", false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert!(srv.stop(s1, 2));
  srv
    .receive(&StreamFrame::new(s1.get(), 30, b"", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 60);
  assert_eq!(srv.conn_recv_consumed(), 60);
  srv
    .handle_reset_stream(&ResetStreamFrame::new(s1.get(), 2, 45).unwrap())
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 75);
  assert_eq!(srv.conn_recv_consumed(), 75);
  check_invariants(&srv);
}

#[test]
fn stop_with_unread_bytes_credits_max_data_and_emits_stop_sending() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(4)
    .with_connection_window(100)
    .with_stream_window(100)
    .with_connection_update_threshold(100);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();

  srv
    .receive(
      &StreamFrame::new(sid.get(), 0, &[0xaa; 60], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert!(!srv.has_control());
  assert!(srv.stop(sid, 77));
  assert_eq!(srv.live_blocks(), 0);
  assert_eq!(srv.conn_recv_consumed(), 60);
  assert_eq!(srv.conn_recv_max_data(), 160);

  let (ctrl, _) = take_control(&mut srv);
  let frames = decode_frames(&ctrl);
  assert!(frames.contains(&Frame::StopSending(
    StopSendingFrame::new(sid.get(), 77).unwrap()
  )));
  assert!(frames.contains(&Frame::MaxData(MaxDataFrame::new(160).unwrap())));
  check_invariants(&srv);
}

#[test]
fn stop_in_size_known_credits_conn_fc_immediately_with_stop_sending() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(4)
    .with_connection_window(100)
    .with_stream_window(100)
    .with_connection_update_threshold(100);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();

  // SizeKnown with gap [0..50): [50..80)+FIN.
  srv
    .receive(
      &StreamFrame::new(sid.get(), 50, &[1u8; 30], true).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert!(srv.stop(sid, 13));
  assert_eq!(srv.conn_recv_consumed(), 80);
  assert_eq!(srv.conn_recv_max_data(), 180);
  let (ctrl, _) = take_control(&mut srv);
  let frames = decode_frames(&ctrl);
  assert!(frames.contains(&Frame::StopSending(
    StopSendingFrame::new(sid.get(), 13).unwrap()
  )));
  assert!(frames.contains(&Frame::MaxData(MaxDataFrame::new(180).unwrap())));

  // Duplicate accepted, past final_size rejected with FinalSizeError.
  srv
    .receive(
      &StreamFrame::new(sid.get(), 50, &[1u8; 30], true).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(
    srv.receive(
      &StreamFrame::new(sid.get(), 80, b"x", false).unwrap(),
      |_| 0
    ),
    Err(TransportError::FinalSizeError)
  );
  check_invariants(&srv);
}

#[test]
fn stop_in_recv_retires_on_arrival_enforces_fc_and_final_size() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(4)
    .with_connection_window(400)
    .with_stream_window(200);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();

  srv
    .receive(
      &StreamFrame::new(sid.get(), 0, &[1u8; 50], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert!(srv.stop(sid, 4));
  assert_eq!(srv.conn_recv_consumed(), 50);

  // Subsequent in-limit arrival retires immediately.
  srv
    .receive(
      &StreamFrame::new(sid.get(), 50, &[2u8; 40], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(srv.conn_recv_consumed(), 90);
  // Past stream limit fails with FlowControlError.
  assert_eq!(
    srv.receive(
      &StreamFrame::new(sid.get(), 200, b"x", false).unwrap(),
      |_| 0
    ),
    Err(TransportError::FlowControlError)
  );
  // FIN at 120 accepted; data past 120 fails with FinalSizeError.
  srv
    .receive(
      &StreamFrame::new(sid.get(), 90, &[3u8; 30], true).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(srv.conn_recv_consumed(), 120);
  assert_eq!(
    srv.receive(
      &StreamFrame::new(sid.get(), 120, b"y", false).unwrap(),
      |_| 0
    ),
    Err(TransportError::FinalSizeError)
  );
  check_invariants(&srv);
}

#[test]
fn after_stop_sending_acked_duplicates_fc_and_new_bytes_behave_cleanly() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(4)
    .with_connection_window(300)
    .with_stream_window(100);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();

  srv
    .receive(
      &StreamFrame::new(sid.get(), 0, &[1u8; 40], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert!(srv.stop(sid, 5));
  let (_, ctrl) = take_control(&mut srv);
  for it in ctrl {
    srv.settle(it, Fate::Acked);
  }
  assert_eq!(srv.conn_recv_highest(), 40);
  assert_eq!(srv.conn_recv_consumed(), 40);

  // Duplicate leaves FC unchanged.
  srv
    .receive(
      &StreamFrame::new(sid.get(), 0, &[1u8; 40], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 40);
  assert_eq!(srv.conn_recv_consumed(), 40);

  // Exceeding stream limit 100 fails with FlowControlError.
  assert_eq!(
    srv.receive(
      &StreamFrame::new(sid.get(), 100, b"z", false).unwrap(),
      |_| 0
    ),
    Err(TransportError::FlowControlError)
  );

  // New in-limit bytes [40..70) are immediately consumed and retired.
  srv
    .receive(
      &StreamFrame::new(sid.get(), 40, &[2u8; 30], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 70);
  assert_eq!(srv.conn_recv_consumed(), 70);
  check_invariants(&srv);
}

#[test]
fn stop_after_datarecvd_or_reset_discards_without_stop_sending() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();

  // Stream 0 (id 2): DataRecvd unread -> stop() discards blocks, emits NO STOP_SENDING, release reclaims.
  let s0 = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  srv
    .receive(
      &StreamFrame::new(s0.get(), 0, b"unread", true).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(srv.live_blocks(), 1);
  assert!(srv.stop(s0, 1));
  assert_eq!(srv.live_blocks(), 0);
  assert!(srv.inspect_stream(s0).unwrap().recv_ended);
  let (ctrl0, _) = take_control(&mut srv);
  assert!(
    !decode_frames(&ctrl0)
      .iter()
      .any(|f| matches!(f, Frame::StopSending(_)))
  );
  assert!(srv.release(s0));
  assert_eq!(srv.live_streams(), 0);

  // Stream 1 (id 6): DataRead (already consumed) -> stop() returns false, emits NO STOP_SENDING.
  let s1 = StreamId::from_parts(1, true, StreamDir::Uni).unwrap();
  srv
    .receive(
      &StreamFrame::new(s1.get(), 0, b"done", true).unwrap(),
      |p| p.octets.len(),
    )
    .unwrap();
  let _ = take_control(&mut srv);
  assert!(!srv.stop(s1, 2));
  assert!(!srv.has_control());

  // Stream 2 (id 10): ResetRecvd -> stop() returns false, emits NO STOP_SENDING, release reclaims.
  let s2 = StreamId::from_parts(2, true, StreamDir::Uni).unwrap();
  srv
    .handle_reset_stream(&ResetStreamFrame::new(s2.get(), 9, 0).unwrap())
    .unwrap();
  let _ = take_control(&mut srv);
  assert!(!srv.stop(s2, 3));
  assert!(!srv.has_control());
  assert!(srv.release(s2));
  check_invariants(&srv);
}

#[test]
fn stop_in_datarecvd_uni_reclaims_and_emits_max_streams_and_max_data() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(2)
    .with_connection_window(100)
    .with_stream_window(100)
    .with_connection_update_threshold(100);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let s0 = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();

  // Fill 80 bytes with FIN (DataRecvd unread).
  srv
    .receive(
      &StreamFrame::new(s0.get(), 0, &[5u8; 80], true).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert!(!srv.has_control());

  // stop() + release() discards unread bytes, credits MAX_DATA(180), emits NO STOP_SENDING, and emits MAX_STREAMS(3).
  assert!(srv.stop(s0, 4));
  assert!(srv.release(s0));
  assert_eq!(srv.live_streams(), 0);
  assert_eq!(srv.conn_recv_max_data(), 180);
  assert_eq!(srv.peer_advertised_streams(StreamDir::Uni), 3);

  let (ctrl, _) = take_control(&mut srv);
  let frames = decode_frames(&ctrl);
  assert!(frames.contains(&Frame::MaxData(MaxDataFrame::new(180).unwrap())));
  assert!(frames.contains(&Frame::MaxStreams(
    MaxStreamsFrame::new(StreamDir::Uni, 3).unwrap()
  )));
  assert!(!frames.iter().any(|f| matches!(f, Frame::StopSending(_))));

  // Peer can immediately send on a new stream using released connection credit.
  let s1 = StreamId::from_parts(1, true, StreamDir::Uni).unwrap();
  srv
    .receive(
      &StreamFrame::new(s1.get(), 0, &[6u8; 80], true).unwrap(),
      |_| 0,
    )
    .unwrap();
  check_invariants(&srv);
}

#[test]
fn stop_sending_tx_idempotence_retransmit_and_cancellation() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();

  // Receive data without FIN (unknown final size), call stop(77), then stop(99).
  srv
    .receive(
      &StreamFrame::new(sid.get(), 0, b"hi", false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert!(srv.stop(sid, 77));
  assert!(srv.stop(sid, 99));
  assert!(srv.read(sid).is_none());

  let (w1, it1) = take_control(&mut srv);
  assert_eq!(it1.len(), 1);
  assert_eq!(
    decode_frames(&w1),
    [Frame::StopSending(
      StopSendingFrame::new(sid.get(), 77).unwrap()
    )]
  );
  // Calling stop() again after emission still emits no duplicate STOP_SENDING.
  assert!(srv.stop(sid, 123));
  assert!(!srv.has_control());

  // Lost STOP_SENDING retransmits with the same first code 77 until ACKed.
  srv.settle(it1[0], Fate::Lost);
  assert!(srv.has_control());
  let (w2, it2) = take_control(&mut srv);
  assert_eq!(
    decode_frames(&w2),
    [Frame::StopSending(
      StopSendingFrame::new(sid.get(), 77).unwrap()
    )]
  );
  srv.settle(it2[0], Fate::Acked);
  assert!(!srv.has_control());

  // SizeKnown with gap also emits a single STOP_SENDING with first code.
  let s1 = StreamId::from_parts(1, true, StreamDir::Uni).unwrap();
  srv
    .receive(
      &StreamFrame::new(s1.get(), 4, b"tail", true).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert!(srv.stop(s1, 31));
  assert!(srv.stop(s1, 32));
  let (w3, _) = take_control(&mut srv);
  assert_eq!(
    decode_frames(&w3),
    [Frame::StopSending(
      StopSendingFrame::new(s1.get(), 31).unwrap()
    )]
  );
  check_invariants(&srv);
}

#[test]
fn stop_in_size_known_sends_stop_sending_and_cancels_when_data_arrives() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();

  // Case 1: SizeKnown with gap -> stop() transmits STOP_SENDING; receiving missing prefix before ACK ends recv.
  let s0 = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  srv
    .receive(
      &StreamFrame::new(s0.get(), 5, b"56789", true).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert!(srv.stop(s0, 11));
  let (w0, it0) = take_control(&mut srv);
  assert_eq!(
    decode_frames(&w0),
    [Frame::StopSending(
      StopSendingFrame::new(s0.get(), 11).unwrap()
    )]
  );
  srv
    .receive(
      &StreamFrame::new(s0.get(), 0, b"01234", false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert!(srv.inspect_stream(s0).unwrap().recv_ended);
  srv.settle(it0[0], Fate::Acked);
  assert!(srv.release(s0));
  assert_eq!(srv.live_streams(), 0);

  // Case 2: STOP_SENDING queued unsent -> receiving all data and FIN cancels queued STOP_SENDING.
  let s1 = StreamId::from_parts(1, true, StreamDir::Uni).unwrap();
  srv
    .receive(
      &StreamFrame::new(s1.get(), 0, b"part", false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert!(srv.stop(s1, 12));
  assert!(srv.has_control());
  srv
    .receive(&StreamFrame::new(s1.get(), 4, b"end", true).unwrap(), |_| 0)
    .unwrap();
  assert!(srv.inspect_stream(s1).unwrap().recv_ended);
  let (w1, it1) = take_control(&mut srv);
  assert!(w1.is_empty());
  assert!(it1.is_empty());
  check_invariants(&srv);
}

#[test]
fn lost_stop_sending_not_retransmitted_after_fin_received() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();

  srv
    .receive(
      &StreamFrame::new(sid.get(), 0, b"hi", false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert!(srv.stop(sid, 8));
  let (_, it1) = take_control(&mut srv);

  // Lost while open without FIN -> re-queues.
  srv.settle(it1[0], Fate::Lost);
  assert!(srv.has_control());
  let (_, it2) = take_control(&mut srv);

  // Peer delivers FIN -> recv ends; losing STOP_SENDING now does NOT retransmit!
  srv
    .receive(&StreamFrame::new(sid.get(), 2, b"!", true).unwrap(), |_| 0)
    .unwrap();
  srv.settle(it2[0], Fate::Lost);
  assert!(!srv.has_control());

  // Losing STOP_SENDING after stream is reclaimed is also a safe no-op.
  assert!(srv.release(sid));
  assert_eq!(srv.live_streams(), 0);
  srv.settle(it2[0], Fate::Lost);
  assert!(!srv.has_control());
  check_invariants(&srv);
}

#[test]
fn stop_racing_in_flight_reset_cancels_stop_sending_and_stays_unreadable() {
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  srv
    .receive(
      &StreamFrame::new(sid.get(), 0, b"data", false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert!(srv.stop(sid, 15));
  assert!(srv.has_control());

  // In-flight RESET_STREAM arrives before queued STOP_SENDING is written -> cancels STOP_SENDING.
  srv
    .handle_reset_stream(&ResetStreamFrame::new(sid.get(), 9, 4).unwrap())
    .unwrap();
  assert!(srv.inspect_stream(sid).unwrap().recv_ended);
  assert!(srv.read(sid).is_none());
  let (w, items) = take_control(&mut srv);
  assert!(w.is_empty());
  assert!(items.is_empty());
  check_invariants(&srv);
}

#[test]
fn local_stop_ignores_subsequent_stream_frames_and_peer_rejects_writes() {
  let (mut cli, mut srv) = make_pair(Limits::new());
  let id = cli.open(StreamDir::Uni).unwrap();
  cli.send(id, b"hello".to_vec()).unwrap();
  let (w0, _) = write_new_pkt(&mut cli, Level::Data, 128);
  deliver_payload(&mut srv, Level::Data, &w0, |_, _, _, _| 0, |_, _| 0).unwrap();

  // Receiver calls stop() discarding unread data; later frames/FIN/RESET never make stream readable.
  assert!(srv.stop(id, 44));
  assert!(srv.read(id).is_none());
  assert_eq!(srv.live_blocks(), 0);
  let (stop_wire, _) = take_control(&mut srv);

  srv
    .receive(
      &StreamFrame::new(id.get(), 5, b"more", false).unwrap(),
      |_| panic!("stopped stream must not deliver bytes"),
    )
    .unwrap();
  assert!(srv.read(id).is_none());
  srv
    .receive(&StreamFrame::new(id.get(), 9, b"!", true).unwrap(), |_| {
      panic!("stopped stream must not deliver FIN")
    })
    .unwrap();
  assert!(srv.read(id).is_none());

  // Deliver STOP_SENDING to sender -> sender rejects further writes.
  deliver_payload(&mut cli, Level::Data, &stop_wire, |_, _, _, _| 0, |_, _| 0).unwrap();
  assert_eq!(
    cli.send(id, b"blocked".to_vec()).unwrap_err().1,
    SendError::InvalidState
  );
  check_invariants(&cli);
  check_invariants(&srv);
}

#[test]
fn local_stop_emits_stop_sending_peer_reports_first_code_once() {
  let (mut cli, mut srv) = make_pair(Limits::new());
  let id = cli.open(StreamDir::Bidi).unwrap();
  cli.send(id, b"hi".to_vec()).unwrap();
  let (w0, w0_it) = write_new_pkt(&mut cli, Level::Data, 128);
  deliver_payload(&mut srv, Level::Data, &w0, |_, _, d, _| d.len(), |_, _| 0).unwrap();
  for it in w0_it {
    cli.settle(it, Fate::Acked);
  }

  assert!(srv.stop(id, 21));
  assert!(srv.read(id).is_none());
  let (stop_wire, stop_it) = take_control(&mut srv);
  deliver_payload(&mut cli, Level::Data, &stop_wire, |_, _, _, _| 0, |_, _| 0).unwrap();
  srv.settle(stop_it[0], Fate::Acked);
  // Duplicate STOP_SENDING with a different code is ignored on peer.
  cli
    .handle_stop_sending(&StopSendingFrame::new(id.get(), 99).unwrap())
    .unwrap();
  assert_eq!(
    drain_events(&mut cli),
    [StreamEvent::Stopped {
      stream: id,
      number: None,
      code: 21,
    }]
  );

  // Client sends RESET_STREAM(21) and server finishes its send half -> both collect cleanly on release.
  let (cli_rst, cli_rst_it) = take_control(&mut cli);
  deliver_payload(&mut srv, Level::Data, &cli_rst, |_, _, _, _| 0, |_, _| 0).unwrap();
  cli.settle(cli_rst_it[0], Fate::Acked);
  srv.finish(id).unwrap();
  let (srv_fin, srv_fin_it) = write_new_pkt(&mut srv, Level::Data, 64);
  deliver_payload(&mut cli, Level::Data, &srv_fin, |_, _, _, _| 0, |_, _| 0).unwrap();
  srv.settle(srv_fin_it[0], Fate::Acked);
  assert!(cli.release(id));
  assert!(srv.release(id));
  assert_eq!(cli.live_streams(), 0);
  assert_eq!(srv.live_streams(), 0);
  check_invariants(&cli);
  check_invariants(&srv);
}

#[test]
fn stop_read_preserves_unsent_fin_and_replenishes_only_after_both_halves() {
  let limits = Limits::new().with_max_peer_bidi_streams(2);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let s0 = StreamId::new(0).unwrap();

  srv
    .receive(&StreamFrame::new(0, 0, b"hi", false).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  // Queue unsent FIN on server's send half, then stop receive half and release.
  srv.finish(s0).unwrap();
  assert!(srv.stop(s0, 7));
  assert!(srv.release(s0));
  // Unsent FIN MUST NOT be dropped by stop(), and MAX_STREAMS MUST NOT advance yet.
  assert!(srv.has_new(Level::Data));
  assert_eq!(srv.peer_advertised_streams(StreamDir::Bidi), 2);

  let (_, ctrl_it) = take_control(&mut srv);
  let (fin_wire, fin_it) = write_new_pkt(&mut srv, Level::Data, 64);
  assert!(matches!(
    decode_frames(&fin_wire).as_slice(),
    [Frame::Stream(sf)] if sf.fin()
  ));

  // Peer RESET_STREAM ends receive half, but send FIN is still unacked -> no MAX_STREAMS yet.
  srv
    .handle_reset_stream(&ResetStreamFrame::new(0, 7, 2).unwrap())
    .unwrap();
  assert_eq!(srv.peer_advertised_streams(StreamDir::Bidi), 2);

  // Acking STOP_SENDING and send FIN completes both halves -> reclaims and emits MAX_STREAMS(3).
  for it in ctrl_it.into_iter().chain(fin_it) {
    srv.settle(it, Fate::Acked);
  }
  assert_eq!(srv.live_streams(), 0);
  assert_eq!(srv.peer_advertised_streams(StreamDir::Bidi), 3);
  check_invariants(&srv);
}

#[test]
fn simultaneous_local_stop_and_reset_waits_for_peer_reset_stream() {
  let (mut cli, mut srv) = make_pair(Limits::new());
  let id = cli.open(StreamDir::Bidi).unwrap();
  cli.send(id, b"hello".to_vec()).unwrap();
  let (w0, _) = write_new_pkt(&mut cli, Level::Data, 128);
  deliver_payload(&mut srv, Level::Data, &w0, |_, _, d, _| d.len(), |_, _| 0).unwrap();

  // Server shuts down both read (code 11) and write (code 22) halves.
  assert!(srv.stop(id, 11));
  assert!(srv.reset(id, 22));
  let (srv_ctrl, srv_it) = take_control(&mut srv);
  let frames = decode_frames(&srv_ctrl);
  assert!(frames.contains(&Frame::StopSending(
    StopSendingFrame::new(id.get(), 11).unwrap()
  )));
  assert!(frames.contains(&Frame::ResetStream(
    ResetStreamFrame::new(id.get(), 22, 0).unwrap()
  )));

  // Acking server's STOP_SENDING and RESET_STREAM alone does NOT end server's receive half.
  for it in srv_it {
    srv.settle(it, Fate::Acked);
  }
  assert!(srv.release(id));
  assert!(srv.inspect_stream(id).unwrap().send_ended);
  assert!(!srv.inspect_stream(id).unwrap().recv_ended);
  assert_eq!(srv.live_streams(), 1);

  // Deliver to client -> client reports Stopped(11) and Reset(22) and replies with RESET_STREAM(11, 5).
  deliver_payload(&mut cli, Level::Data, &srv_ctrl, |_, _, _, _| 0, |_, _| 0).unwrap();
  let cli_evts = drain_events(&mut cli);
  assert!(cli_evts.contains(&StreamEvent::Stopped {
    stream: id,
    number: None,
    code: 11,
  }));
  assert!(cli_evts.contains(&StreamEvent::Reset {
    stream: id,
    number: None,
    code: 22,
  }));
  let (cli_rst, _) = take_control(&mut cli);
  assert_eq!(
    decode_frames(&cli_rst),
    [Frame::ResetStream(
      ResetStreamFrame::new(id.get(), 11, 5).unwrap()
    )]
  );

  // Server receives client's RESET_STREAM -> stream now closes and reclaims.
  deliver_payload(&mut srv, Level::Data, &cli_rst, |_, _, _, _| 0, |_, _| 0).unwrap();
  assert_eq!(srv.live_streams(), 0);
  check_invariants(&cli);
  check_invariants(&srv);
}

// ── Local reset & peer STOP_SENDING lifecycles ───────────────────────────────

#[test]
fn local_and_remote_resets_across_bidi_and_uni_streams() {
  let (mut cli, mut srv) = make_pair(Limits::new());

  // Local uni reset -> peer receives Reset; local bidi reset -> peer receives Reset; peer uni reset -> local receives Reset.
  let cu = cli.open(StreamDir::Uni).unwrap();
  cli.send(cu, b"ab".to_vec()).unwrap();
  let (w_cu, it_cu) = write_new_pkt(&mut cli, Level::Data, 64);
  deliver_payload(&mut srv, Level::Data, &w_cu, |_, _, _, _| 0, |_, _| 0).unwrap();
  assert!(cli.reset(cu, 10));
  let (r_cu, r_cu_it) = take_control(&mut cli);
  deliver_payload(&mut srv, Level::Data, &r_cu, |_, _, _, _| 0, |_, _| 0).unwrap();
  assert!(drain_events(&mut srv).contains(&StreamEvent::Reset {
    stream: cu,
    number: None,
    code: 10,
  }));
  for it in it_cu.into_iter().chain(r_cu_it) {
    cli.settle(it, Fate::Acked);
  }
  assert!(cli.inspect_stream(cu).unwrap().send_ended);

  let cb = cli.open(StreamDir::Bidi).unwrap();
  assert!(cli.reset(cb, 20));
  let (r_cb, r_cb_it) = take_control(&mut cli);
  deliver_payload(&mut srv, Level::Data, &r_cb, |_, _, _, _| 0, |_, _| 0).unwrap();
  assert!(drain_events(&mut srv).contains(&StreamEvent::Reset {
    stream: cb,
    number: None,
    code: 20,
  }));
  cli.settle(r_cb_it[0], Fate::Acked);
  assert!(cli.inspect_stream(cb).unwrap().send_ended);

  let su = srv.open(StreamDir::Uni).unwrap();
  assert!(srv.reset(su, 30));
  let (r_su, r_su_it) = take_control(&mut srv);
  deliver_payload(&mut cli, Level::Data, &r_su, |_, _, _, _| 0, |_, _| 0).unwrap();
  assert!(drain_events(&mut cli).contains(&StreamEvent::Reset {
    stream: su,
    number: None,
    code: 30,
  }));
  srv.settle(r_su_it[0], Fate::Acked);
  assert!(srv.inspect_stream(su).unwrap().send_ended);
  check_invariants(&cli);
  check_invariants(&srv);
}

#[test]
fn local_reset_emits_sent_end_forbids_writes_and_keeps_reverse_bidi_open() {
  let (mut cli, mut srv) = make_pair(Limits::new());

  // Unsent reset reports final_size = 0.
  let s0 = cli.open(StreamDir::Uni).unwrap();
  assert!(cli.reset(s0, 11));
  let (w0, it0) = take_control(&mut cli);
  assert_eq!(
    decode_frames(&w0),
    [Frame::ResetStream(
      ResetStreamFrame::new(s0.get(), 11, 0).unwrap()
    )]
  );
  // Duplicate reset returns false and sends nothing.
  assert!(!cli.reset(s0, 99));
  assert!(!cli.has_control());
  assert_eq!(
    cli.send(s0, b"x".to_vec()).unwrap_err().1,
    SendError::InvalidState
  );
  assert_eq!(cli.finish(s0), Err(SendError::InvalidState));
  cli.settle(it0[0], Fate::Acked);
  assert_eq!(
    cli.send(s0, b"y".to_vec()).unwrap_err().1,
    SendError::InvalidState
  );

  // Sent 4 bytes on bidi stream -> reset reports final_size = 4, delivers Reset to peer, reverse half finishes cleanly.
  let sb = cli.open(StreamDir::Bidi).unwrap();
  cli.send(sb, b"abcd".to_vec()).unwrap();
  let (w_sb, it_sb) = write_new_pkt(&mut cli, Level::Data, 64);
  deliver_payload(&mut srv, Level::Data, &w_sb, |_, _, _, _| 0, |_, _| 0).unwrap();
  assert!(cli.reset(sb, 22));
  assert!(!cli.reset(sb, 33));
  let (r_sb, r_sb_it) = take_control(&mut cli);
  assert_eq!(
    decode_frames(&r_sb),
    [Frame::ResetStream(
      ResetStreamFrame::new(sb.get(), 22, 4).unwrap()
    )]
  );
  deliver_payload(&mut srv, Level::Data, &r_sb, |_, _, _, _| 0, |_, _| 0).unwrap();
  assert!(drain_events(&mut srv).contains(&StreamEvent::Reset {
    stream: sb,
    number: None,
    code: 22,
  }));
  for it in it_sb.into_iter().chain(r_sb_it) {
    cli.settle(it, Fate::Acked);
  }

  // Server can still send and finish the reverse direction of the bidirectional stream.
  srv.send(sb, b"response".to_vec()).unwrap();
  srv.finish(sb).unwrap();
  let (resp, resp_it) = write_new_pkt(&mut srv, Level::Data, 128);
  let mut cli_got = Vec::new();
  let mut cli_end = false;
  deliver_payload(
    &mut cli,
    Level::Data,
    &resp,
    |_, _, d, end| {
      cli_got.extend_from_slice(d);
      cli_end |= end;
      d.len()
    },
    |_, _| 0,
  )
  .unwrap();
  assert_eq!(cli_got, b"response");
  assert!(cli_end);
  for it in resp_it {
    srv.settle(it, Fate::Acked);
  }
  check_invariants(&cli);
  check_invariants(&srv);
}

#[test]
fn local_reset_with_max_varint_code_isolates_error_to_stream() {
  let (mut cli, mut srv) = make_pair(Limits::new());
  let s0 = cli.open(StreamDir::Uni).unwrap();
  assert!(cli.reset(s0, varint::MAX));
  let (wire, it) = take_control(&mut cli);
  assert_eq!(
    decode_frames(&wire),
    [Frame::ResetStream(
      ResetStreamFrame::new(s0.get(), varint::MAX, 0).unwrap()
    )]
  );
  deliver_payload(&mut srv, Level::Data, &wire, |_, _, _, _| 0, |_, _| 0).unwrap();
  assert!(drain_events(&mut srv).contains(&StreamEvent::Reset {
    stream: s0,
    number: None,
    code: varint::MAX,
  }));
  cli.settle(it[0], Fate::Acked);

  // Connection remains healthy and can open and deliver further streams.
  let s1 = cli.open(StreamDir::Uni).unwrap();
  cli.send(s1, b"still-ok".to_vec()).unwrap();
  cli.finish(s1).unwrap();
  let (w1, _) = write_new_pkt(&mut cli, Level::Data, 128);
  let mut got = Vec::new();
  deliver_payload(
    &mut srv,
    Level::Data,
    &w1,
    |_, _, d, _| {
      got.extend_from_slice(d);
      d.len()
    },
    |_, _| 0,
  )
  .unwrap();
  assert_eq!(got, b"still-ok");
  check_invariants(&cli);
  check_invariants(&srv);
}

#[test]
fn local_reset_with_only_unsent_data_discards_and_sends_zero_final_size() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();

  // 1. Unsent state: discards all unsent bytes, emits final_size 0, restores conn_send_used, reclaims on ACK+release.
  let s0 = cli.open(StreamDir::Uni).unwrap();
  cli.send(s0, vec![0xaa; 200]).unwrap();
  assert_eq!(cli.conn_send_used(), 200);
  assert!(cli.reset(s0, 1));
  assert!(!cli.reset(s0, 2));
  assert_eq!(cli.conn_send_used(), 0);
  assert_eq!(cli.live_chunks(), 0);
  let (w0, it0) = take_control(&mut cli);
  assert_eq!(
    decode_frames(&w0),
    [Frame::ResetStream(
      ResetStreamFrame::new(s0.get(), 1, 0).unwrap()
    )]
  );
  cli.settle(it0[0], Fate::Acked);
  assert!(cli.release(s0));
  assert_eq!(cli.live_streams(), 0);

  // 2. Partially sent state: 1,500 queued, 1,100 sent -> final_size = 1,100, 400 unsent restored.
  let s1 = cli.open(StreamDir::Uni).unwrap();
  cli.send(s1, vec![0xbb; 1_500]).unwrap();
  let (_, p1) = write_new_pkt(&mut cli, Level::Data, 1_104);
  assert!(cli.reset(s1, 2));
  assert_eq!(cli.conn_send_used(), 1_100);
  let (w1, it1) = take_control(&mut cli);
  assert_eq!(
    decode_frames(&w1),
    [Frame::ResetStream(
      ResetStreamFrame::new(s1.get(), 2, 1_100).unwrap()
    )]
  );
  for it in p1.into_iter().chain(it1) {
    cli.settle(it, Fate::Acked);
  }
  assert!(cli.release(s1));

  // 3. Fully sent state: 100 sent -> final_size = 100, 0 unsent discarded.
  let s2 = cli.open(StreamDir::Uni).unwrap();
  cli.send(s2, vec![0xcc; 100]).unwrap();
  let (_, p2) = write_new_pkt(&mut cli, Level::Data, 200);
  let used_before = cli.conn_send_used();
  assert!(cli.reset(s2, 3));
  assert_eq!(cli.conn_send_used(), used_before);
  let (w2, it2) = take_control(&mut cli);
  assert_eq!(
    decode_frames(&w2),
    [Frame::ResetStream(
      ResetStreamFrame::new(s2.get(), 3, 100).unwrap()
    )]
  );
  for it in p2.into_iter().chain(it2) {
    cli.settle(it, Fate::Acked);
  }
  assert!(cli.release(s2));

  // 4. Fully acknowledged (DataRecvd) state -> reset returns false and sends nothing.
  let s3 = cli.open(StreamDir::Uni).unwrap();
  cli.send(s3, vec![0xdd; 50]).unwrap();
  cli.finish(s3).unwrap();
  let (_, p3) = write_new_pkt(&mut cli, Level::Data, 200);
  for it in p3 {
    cli.settle(it, Fate::Acked);
  }
  assert!(!cli.reset(s3, 4));
  assert!(!cli.has_control());
  check_invariants(&cli);
}

#[test]
fn reset_after_retransmit_loss_reports_highest_sent_not_rewound() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = cli.open(StreamDir::Uni).unwrap();

  cli.send(id, vec![1u8; 40]).unwrap();
  let (_, p1) = write_new_pkt(&mut cli, Level::Data, 100);
  cli.send(id, vec![2u8; 10]).unwrap();
  let (_, p2) = write_new_pkt(&mut cli, Level::Data, 100);
  assert_eq!(cli.inspect_stream(id).unwrap().sent_end, 50);

  // Mark [40..50) lost, then reset: RESET_STREAM final_size must be 50 (highest ever sent).
  cli.settle(p2[0], Fate::Lost);
  assert!(cli.reset(id, 7));
  let (ctrl, _) = take_control(&mut cli);
  assert_eq!(
    decode_frames(&ctrl),
    [Frame::ResetStream(
      ResetStreamFrame::new(id.get(), 7, 50).unwrap()
    )]
  );
  cli.settle(p1[0], Fate::Acked);
  check_invariants(&cli);
}

#[test]
fn local_reset_in_data_sent_discards_inflight_and_ignores_late_fin_ack() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = cli.open(StreamDir::Uni).unwrap();

  cli.send(id, b"hello".to_vec()).unwrap();
  cli.finish(id).unwrap();
  let (_, items) = write_new_pkt(&mut cli, Level::Data, 128);
  assert_eq!(items.len(), 2); // Octets + End

  // Reset in DataSent while both data and FIN are in flight.
  assert!(cli.reset(id, 8));
  let (_, ctrl) = take_control(&mut cli);

  // Late ACK of FIN and data must NOT emit Finished or end stream before RESET_STREAM ACK.
  cli.settle(items[1], Fate::Acked);
  cli.settle(items[0], Fate::Acked);
  assert!(drain_events(&mut cli).is_empty());
  assert!(!cli.inspect_stream(id).unwrap().send_ended);
  assert_eq!(cli.live_chunks(), 0);
  assert_eq!(cli.live_data_items(), 0);

  // Acking RESET_STREAM ends the send half cleanly without emitting Finished.
  cli.settle(ctrl[0], Fate::Acked);
  assert!(cli.inspect_stream(id).unwrap().send_ended);
  assert!(drain_events(&mut cli).is_empty());
  check_invariants(&cli);
}

#[test]
fn reset_stream_ack_ends_send_and_lost_requeues_until_acked() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = cli.open(StreamDir::Uni).unwrap();
  cli.send(id, b"hi".to_vec()).unwrap();
  let (_, d_it) = write_new_pkt(&mut cli, Level::Data, 64);
  cli.settle(d_it[0], Fate::Acked);

  assert!(cli.reset(id, 55));
  let (w1, c1) = take_control(&mut cli);
  assert_eq!(
    decode_frames(&w1),
    [Frame::ResetStream(
      ResetStreamFrame::new(id.get(), 55, 2).unwrap()
    )]
  );
  // Lost RESET_STREAM re-queues with identical error code and final_size.
  cli.settle(c1[0], Fate::Lost);
  assert!(cli.has_control());
  let (w2, c2) = take_control(&mut cli);
  assert_eq!(
    decode_frames(&w2),
    [Frame::ResetStream(
      ResetStreamFrame::new(id.get(), 55, 2).unwrap()
    )]
  );
  // Acking RESET_STREAM ends send half; subsequent loss settlement does NOT re-emit RESET_STREAM.
  cli.settle(c2[0], Fate::Acked);
  assert!(cli.inspect_stream(id).unwrap().send_ended);
  assert!(!cli.has_control());
  cli.settle(c2[0], Fate::Lost);
  assert!(!cli.has_control());
  assert!(cli.release(id));
  assert_eq!(cli.live_streams(), 0);
  // Loss after stream closed/reclaimed is a no-op.
  cli.settle(c2[0], Fate::Lost);
  assert!(!cli.has_control());

  // Queued RESET_STREAM retry is suppressed in write_control once send_ended becomes true.
  let id2 = cli.open(StreamDir::Uni).unwrap();
  assert!(cli.reset(id2, 77));
  let (_, r1) = take_control(&mut cli);
  cli.settle(r1[0], Fate::Lost);
  assert!(cli.has_control());
  cli.settle(r1[0], Fate::Acked);
  assert!(cli.inspect_stream(id2).unwrap().send_ended);
  let (w_sup, c_sup) = take_control(&mut cli);
  assert!(w_sup.is_empty());
  assert!(c_sup.is_empty());
  assert!(cli.release(id2));
  assert_eq!(cli.live_streams(), 0);
  check_invariants(&cli);
}

#[test]
fn reset_or_stop_in_datarecvd_preserves_finished_and_otherwise_waits_for_reset_ack() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();

  // Stream 0: all data + FIN acked (DataRecvd) -> local reset and peer STOP_SENDING both preserve finished.
  let s0 = cli.open(StreamDir::Uni).unwrap();
  cli.send(s0, b"done".to_vec()).unwrap();
  cli.finish(s0).unwrap();
  let (_, p0) = write_new_pkt(&mut cli, Level::Data, 128);
  for it in p0 {
    cli.settle(it, Fate::Acked);
  }
  assert!(cli.inspect_stream(s0).unwrap().send_ended);
  let _ = drain_events(&mut cli);
  assert!(!cli.reset(s0, 1));
  cli
    .handle_stop_sending(&StopSendingFrame::new(s0.get(), 2).unwrap())
    .unwrap();
  assert!(!cli.has_control());
  assert!(drain_events(&mut cli).is_empty());
  assert!(cli.inspect_stream(s0).unwrap().send_ended);

  // Stream 1: reset before ACK -> stays send_ended=false even after data+FIN ack until RESET_STREAM acks.
  let s1 = cli.open(StreamDir::Uni).unwrap();
  cli.send(s1, b"wait".to_vec()).unwrap();
  cli.finish(s1).unwrap();
  let (_, p1) = write_new_pkt(&mut cli, Level::Data, 128);
  assert!(cli.reset(s1, 3));
  let (_, r1) = take_control(&mut cli);
  for it in p1 {
    cli.settle(it, Fate::Acked);
  }
  assert!(!cli.inspect_stream(s1).unwrap().send_ended);
  cli.settle(r1[0], Fate::Acked);
  assert!(cli.inspect_stream(s1).unwrap().send_ended);
  check_invariants(&cli);
}

#[test]
fn peer_stop_sending_emits_reset_reports_stopped_and_ignores_duplicates() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = cli.open(StreamDir::Uni).unwrap();
  cli.send(id, b"abc".to_vec()).unwrap();
  let (_, d_it) = write_new_pkt(&mut cli, Level::Data, 64);

  cli
    .handle_stop_sending(&StopSendingFrame::new(id.get(), 42).unwrap())
    .unwrap();
  assert_eq!(
    drain_events(&mut cli),
    [StreamEvent::Stopped {
      stream: id,
      number: None,
      code: 42,
    }]
  );
  // Subsequent writes and finishes fail with InvalidState.
  assert_eq!(
    cli.send(id, b"x".to_vec()).unwrap_err().1,
    SendError::InvalidState
  );
  assert_eq!(cli.finish(id), Err(SendError::InvalidState));

  let (ctrl, c_it) = take_control(&mut cli);
  assert_eq!(
    decode_frames(&ctrl),
    [Frame::ResetStream(
      ResetStreamFrame::new(id.get(), 42, 3).unwrap()
    )]
  );
  // Stream stays retained until RESET_STREAM and data item settle + release.
  assert!(cli.release(id));
  assert_eq!(cli.live_streams(), 1);
  cli.settle(d_it[0], Fate::Acked);
  assert_eq!(cli.live_streams(), 1);
  cli.settle(c_it[0], Fate::Acked);
  assert_eq!(cli.live_streams(), 0);

  // Post-collection duplicate STOP_SENDING is silently ignored and stream never resurrects.
  cli
    .handle_stop_sending(&StopSendingFrame::new(id.get(), 42).unwrap())
    .unwrap();
  assert_eq!(cli.live_streams(), 0);
  assert_eq!(
    cli.send(id, b"y".to_vec()).unwrap_err().1,
    SendError::InvalidState
  );
  check_invariants(&cli);
}

#[test]
fn peer_stop_sending_with_unsent_data_and_fin_reports_sent_end() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = cli.open(StreamDir::Uni).unwrap();

  // Queue 1,500 bytes + FIN; transmit only 1,100 bytes; remaining 400 + FIN are unsent.
  cli.send(id, vec![0xab; 1_500]).unwrap();
  cli.finish(id).unwrap();
  let (_, p1) = write_new_pkt(&mut cli, Level::Data, 1_104);
  assert_eq!(cli.inspect_stream(id).unwrap().sent_end, 1_100);
  assert_eq!(cli.conn_send_used(), 1_500);

  cli
    .handle_stop_sending(&StopSendingFrame::new(id.get(), 88).unwrap())
    .unwrap();
  assert_eq!(
    drain_events(&mut cli),
    [StreamEvent::Stopped {
      stream: id,
      number: None,
      code: 88,
    }]
  );
  // Unsent 400 bytes discarded and restored to conn_send_used; RESET_STREAM reports sent_end=1,100.
  assert_eq!(cli.conn_send_used(), 1_100);
  assert!(!cli.has_new(Level::Data));
  let (ctrl, _) = take_control(&mut cli);
  assert_eq!(
    decode_frames(&ctrl),
    [Frame::ResetStream(
      ResetStreamFrame::new(id.get(), 88, 1_100).unwrap()
    )]
  );
  cli.settle(p1[0], Fate::Acked);
  check_invariants(&cli);
}

#[test]
fn peer_stop_sending_with_all_unsent_reports_final_size_zero() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = cli.open(StreamDir::Uni).unwrap();
  cli.send(id, vec![0x55; 300]).unwrap();
  assert_eq!(cli.inspect_stream(id).unwrap().sent_end, 0);

  cli
    .handle_stop_sending(&StopSendingFrame::new(id.get(), 9).unwrap())
    .unwrap();
  assert_eq!(
    drain_events(&mut cli),
    [StreamEvent::Stopped {
      stream: id,
      number: None,
      code: 9,
    }]
  );
  assert_eq!(cli.live_chunks(), 0);
  assert_eq!(cli.conn_send_used(), 0);
  let (ctrl, it) = take_control(&mut cli);
  assert_eq!(
    decode_frames(&ctrl),
    [Frame::ResetStream(
      ResetStreamFrame::new(id.get(), 9, 0).unwrap()
    )]
  );
  cli.settle(it[0], Fate::Acked);
  assert!(cli.release(id));
  assert_eq!(cli.live_streams(), 0);
  check_invariants(&cli);
}

#[test]
fn peer_stop_sending_restores_unsent_connection_send_credit() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(500, 500, 4, 4, None))
    .unwrap();
  let s0 = cli.open(StreamDir::Uni).unwrap();
  let s1 = cli.open(StreamDir::Uni).unwrap();

  // Fill entire 500-byte connection window on s0 without emitting; s1 is blocked on Held::Connection.
  cli.send(s0, vec![1u8; 500]).unwrap();
  assert_eq!(cli.send_room(s1).held(), Some(Held::Connection));

  // STOP_SENDING drops s0's 500 unsent bytes, restores connection credit, and emits StreamEvent::Room!
  cli
    .handle_stop_sending(&StopSendingFrame::new(s0.get(), 12).unwrap())
    .unwrap();
  assert_eq!(cli.conn_send_used(), 0);
  let evts = drain_events(&mut cli);
  assert!(evts.contains(&StreamEvent::Room));
  assert_eq!(cli.send_room(s1).octets(), 500);
  cli.send(s1, vec![2u8; 500]).unwrap();
  check_invariants(&cli);
}

#[test]
fn peer_stop_sending_clears_fin_retains_first_code_and_ignores_second() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = cli.open(StreamDir::Uni).unwrap();
  cli.finish(id).unwrap();
  assert!(cli.has_new(Level::Data));

  // STOP_SENDING(0) clears pending FIN; send_room query does not consume Stopped(0); STOP_SENDING(42) ignored.
  cli
    .handle_stop_sending(&StopSendingFrame::new(id.get(), 0).unwrap())
    .unwrap();
  assert!(!cli.has_new(Level::Data));
  assert!(cli.send_room(id).is_empty());
  cli
    .handle_stop_sending(&StopSendingFrame::new(id.get(), 42).unwrap())
    .unwrap();
  assert_eq!(
    drain_events(&mut cli),
    [StreamEvent::Stopped {
      stream: id,
      number: None,
      code: 0,
    }]
  );
  let (ctrl, _) = take_control(&mut cli);
  assert_eq!(
    decode_frames(&ctrl),
    [Frame::ResetStream(
      ResetStreamFrame::new(id.get(), 0, 0).unwrap()
    )]
  );
  check_invariants(&cli);
}

#[test]
fn unpolled_stopped_event_retains_bidi_stream_after_recv_and_reset_ack() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = cli.open(StreamDir::Bidi).unwrap();

  cli
    .handle_stop_sending(&StopSendingFrame::new(id.get(), 61).unwrap())
    .unwrap();
  let (_, r_it) = take_control(&mut cli);
  // Both receive half completes AND RESET_STREAM is acknowledged before polling Stopped.
  cli
    .receive(
      &StreamFrame::new(id.get(), 0, b"done", true).unwrap(),
      |p| p.octets.len(),
    )
    .unwrap();
  cli.settle(r_it[0], Fate::Acked);
  assert_eq!(cli.live_streams(), 1);

  // Application still observes Stopped(61) once, then release collects the stream.
  assert_eq!(
    drain_events(&mut cli),
    [StreamEvent::Stopped {
      stream: id,
      number: None,
      code: 61,
    }]
  );
  assert!(cli.release(id));
  assert_eq!(cli.live_streams(), 0);
  check_invariants(&cli);
}

#[test]
fn stopped_event_survives_both_fin_and_reset_acks_before_poll() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = cli.open(StreamDir::Uni).unwrap();

  cli.send(id, b"fin".to_vec()).unwrap();
  cli.finish(id).unwrap();
  let (_, data_fin_items) = write_new_pkt(&mut cli, Level::Data, 128);
  cli
    .handle_stop_sending(&StopSendingFrame::new(id.get(), 73).unwrap())
    .unwrap();
  let (_, reset_items) = take_control(&mut cli);

  // Acknowledge both STREAM+FIN and RESET_STREAM before polling events.
  for it in data_fin_items.into_iter().chain(reset_items) {
    cli.settle(it, Fate::Acked);
  }
  assert_eq!(cli.live_streams(), 1);
  assert_eq!(
    drain_events(&mut cli),
    [StreamEvent::Stopped {
      stream: id,
      number: None,
      code: 73,
    }]
  );
  assert!(cli.release(id));
  assert_eq!(cli.live_streams(), 0);
  check_invariants(&cli);
}

#[test]
fn send_room_query_does_not_discard_unpolled_stopped_event() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = cli.open(StreamDir::Uni).unwrap();

  cli
    .handle_stop_sending(&StopSendingFrame::new(id.get(), 14).unwrap())
    .unwrap();
  let (_, r_it) = take_control(&mut cli);
  cli.settle(r_it[0], Fate::Acked);

  // Querying send_room without polling events must not clear Stopped or drop the stream.
  assert!(cli.send_room(id).is_empty());
  assert_eq!(cli.live_streams(), 1);
  assert_eq!(
    cli.send(id, b"x".to_vec()).unwrap_err().1,
    SendError::InvalidState
  );
  assert_eq!(
    drain_events(&mut cli),
    [StreamEvent::Stopped {
      stream: id,
      number: None,
      code: 14,
    }]
  );
  check_invariants(&cli);
}

#[test]
fn stop_sending_in_data_sent_sends_reset_and_ignores_late_fin_ack() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = cli.open(StreamDir::Uni).unwrap();

  cli.send(id, b"hello".to_vec()).unwrap();
  cli.finish(id).unwrap();
  let (_, items) = write_new_pkt(&mut cli, Level::Data, 128);
  assert_eq!(items.len(), 2);

  // STOP_SENDING arrives in DataSent while waiting for FIN ACK.
  cli
    .handle_stop_sending(&StopSendingFrame::new(id.get(), 51).unwrap())
    .unwrap();
  let (ctrl, c_it) = take_control(&mut cli);
  assert_eq!(
    decode_frames(&ctrl),
    [Frame::ResetStream(
      ResetStreamFrame::new(id.get(), 51, 5).unwrap()
    )]
  );
  assert_eq!(
    drain_events(&mut cli),
    [StreamEvent::Stopped {
      stream: id,
      number: None,
      code: 51,
    }]
  );

  // Late ACK of data and FIN does not finish the stream or emit Finished.
  cli.settle(items[0], Fate::Acked);
  cli.settle(items[1], Fate::Acked);
  assert!(!cli.inspect_stream(id).unwrap().send_ended);
  assert!(drain_events(&mut cli).is_empty());

  // RESET_STREAM ACK ends the send half.
  cli.settle(c_it[0], Fate::Acked);
  assert!(cli.inspect_stream(id).unwrap().send_ended);
  check_invariants(&cli);
}

#[test]
fn peer_stop_sending_ignored_after_reset_or_datarecvd() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();

  // Already reset (ResetSent and ResetRecvd) -> STOP_SENDING does nothing.
  let s0 = cli.open(StreamDir::Uni).unwrap();
  assert!(cli.reset(s0, 3));
  let (_, r_it) = take_control(&mut cli);
  cli
    .handle_stop_sending(&StopSendingFrame::new(s0.get(), 99).unwrap())
    .unwrap();
  assert!(!cli.has_control());
  assert!(drain_events(&mut cli).is_empty());
  cli.settle(r_it[0], Fate::Acked);
  cli
    .handle_stop_sending(&StopSendingFrame::new(s0.get(), 99).unwrap())
    .unwrap();
  assert!(!cli.has_control());
  assert!(drain_events(&mut cli).is_empty());

  // Already DataRecvd -> STOP_SENDING does nothing and preserves finished state.
  let s1 = cli.open(StreamDir::Uni).unwrap();
  cli.send(s1, b"ok".to_vec()).unwrap();
  cli.finish(s1).unwrap();
  let (_, p1) = write_new_pkt(&mut cli, Level::Data, 128);
  for it in p1 {
    cli.settle(it, Fate::Acked);
  }
  let _ = drain_events(&mut cli);
  cli
    .handle_stop_sending(&StopSendingFrame::new(s1.get(), 88).unwrap())
    .unwrap();
  assert!(!cli.has_control());
  assert!(drain_events(&mut cli).is_empty());
  assert!(cli.inspect_stream(s1).unwrap().send_ended);
  check_invariants(&cli);
}

#[test]
fn peer_stop_sending_preserves_acked_discards_rest_and_ignores_late_acks() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = cli.open(StreamDir::Uni).unwrap();

  // Send 2 bytes and ACK them, send 3 more bytes in flight, queue 4 more unsent.
  cli.send(id, b"ab".to_vec()).unwrap();
  let (_, p0) = write_new_pkt(&mut cli, Level::Data, 64);
  cli.settle(p0[0], Fate::Acked);
  cli.send(id, b"cde".to_vec()).unwrap();
  let (_, p1) = write_new_pkt(&mut cli, Level::Data, 64);
  cli.send(id, b"fghi".to_vec()).unwrap();
  assert_eq!(cli.inspect_stream(id).unwrap().open_octets, 3 + 4);

  // STOP_SENDING discards the 4 unsent bytes; late ACK of in-flight 3 bytes clears remaining open_octets cleanly.
  cli
    .handle_stop_sending(&StopSendingFrame::new(id.get(), 5).unwrap())
    .unwrap();
  assert_eq!(cli.inspect_stream(id).unwrap().open_octets, 3);
  let (ctrl, c_it) = take_control(&mut cli);
  assert_eq!(
    decode_frames(&ctrl),
    [Frame::ResetStream(
      ResetStreamFrame::new(id.get(), 5, 5).unwrap()
    )]
  );
  cli.settle(p1[0], Fate::Acked);
  assert_eq!(cli.inspect_stream(id).unwrap().open_octets, 0);
  assert_eq!(cli.live_chunks(), 0);
  cli.settle(c_it[0], Fate::Acked);
  assert!(cli.inspect_stream(id).unwrap().send_ended);
  check_invariants(&cli);
}

#[test]
fn reset_stream_blocked_on_conn_fc_ignores_later_max_data() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(0, 1_000, 4, 4, None))
    .unwrap();
  let id = cli.open(StreamDir::Uni).unwrap();
  assert_eq!(cli.send_room(id).held(), Some(Held::Connection));

  assert!(cli.reset(id, 4));
  let _ = take_control(&mut cli);
  cli.handle_max_data(&MaxDataFrame::new(2_000).unwrap());
  assert_eq!(
    cli.send(id, b"no".to_vec()).unwrap_err().1,
    SendError::InvalidState
  );
  assert!(cli.send_room(id).is_empty());
  assert_eq!(cli.conn_send_used(), 0);
  check_invariants(&cli);
}

#[test]
fn handle_stop_sending_validates_state_limits_and_opens_peer_bidi() {
  let limits = Limits::new()
    .with_max_local_bidi_streams(2)
    .with_max_peer_bidi_streams(2)
    .with_max_peer_uni_streams(2);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  srv
    .peer_limits(peer_limits_for(65_536, 16_384, 2, 2, None))
    .unwrap();

  // Peer-initiated uni (2) and unopened local bidi (1) -> StreamStateError.
  assert_eq!(
    srv.handle_stop_sending(&StopSendingFrame::new(2, 1).unwrap()),
    Err(TransportError::StreamStateError)
  );
  assert_eq!(
    srv.handle_stop_sending(&StopSendingFrame::new(1, 1).unwrap()),
    Err(TransportError::StreamStateError)
  );
  // Over-limit peer bidi (index 2 -> id 8) -> StreamLimitError.
  assert_eq!(
    srv.handle_stop_sending(&StopSendingFrame::new(8, 1).unwrap()),
    Err(TransportError::StreamLimitError)
  );

  // Open peer bidi 0 (implicitly opened by STOP_SENDING): schedules RESET_STREAM, emits Stopped once, ignores dup & closed.
  let pb0 = StreamId::new(0).unwrap();
  srv
    .handle_stop_sending(&StopSendingFrame::new(0, 27).unwrap())
    .unwrap();
  assert_eq!(
    drain_events(&mut srv),
    [
      StreamEvent::Opened {
        stream: pb0,
        number: None,
      },
      StreamEvent::Stopped {
        stream: pb0,
        number: None,
        code: 27,
      },
    ]
  );
  srv
    .handle_stop_sending(&StopSendingFrame::new(0, 99).unwrap())
    .unwrap();
  assert!(drain_events(&mut srv).is_empty());
  let (ctrl, c_it) = take_control(&mut srv);
  assert_eq!(
    decode_frames(&ctrl),
    [Frame::ResetStream(ResetStreamFrame::new(0, 27, 0).unwrap())]
  );
  srv.settle(c_it[0], Fate::Acked);
  srv
    .receive(&StreamFrame::new(0, 0, b"", true).unwrap(), |_| 0)
    .unwrap();
  assert!(srv.release(pb0));
  assert_eq!(srv.live_streams(), 0);
  // Closed stream ignores STOP_SENDING.
  srv
    .handle_stop_sending(&StopSendingFrame::new(0, 27).unwrap())
    .unwrap();
  check_invariants(&srv);
}

#[test]
fn bidirectional_reset_preserves_flow_control_and_window_updates_on_open_half() {
  let limits = Limits::new()
    .with_max_peer_bidi_streams(4)
    .with_stream_window(100)
    .with_connection_window(150);

  // Part 1: client resets its send half; server->client half keeps enforcing
  // stream/connection flow control and emitting MAX_STREAM_DATA + MAX_DATA.
  let (mut cli, mut srv) = make_pair(limits);
  let sb = cli.open(StreamDir::Bidi).unwrap();
  cli.send(sb, vec![0x11; 10]).unwrap();
  let (w0, it0) = write_new_pkt(&mut cli, Level::Data, 128);
  deliver_payload(&mut srv, Level::Data, &w0, |_, _, _, _| 0, |_, _| 0).unwrap();
  assert!(cli.reset(sb, 42));
  let (rst, rst_it) = take_control(&mut cli);
  deliver_payload(&mut srv, Level::Data, &rst, |_, _, _, _| 0, |_, _| 0).unwrap();
  assert!(drain_events(&mut srv).contains(&StreamEvent::Reset {
    stream: sb,
    number: None,
    code: 42,
  }));
  for it in it0.into_iter().chain(rst_it) {
    cli.settle(it, Fate::Acked);
  }

  // Server fills the exact 100-byte receive window on the unterminated half.
  assert_eq!(srv.send_room(sb).octets(), 100);
  srv.send(sb, vec![0xab; 100]).unwrap();
  assert_eq!(srv.send_room(sb).octets(), 0);
  assert_eq!(srv.send_room(sb).held(), Some(Held::Stream));
  assert_eq!(
    srv.send(sb, vec![0xcd; 1]).unwrap_err().1,
    SendError::Held(Held::Stream)
  );
  let (resp1, resp1_it) = write_new_pkt(&mut srv, Level::Data, 256);
  deliver_payload(&mut cli, Level::Data, &resp1, |_, _, _, _| 0, |_, _| 0).unwrap();
  for it in resp1_it {
    srv.settle(it, Fate::Acked);
  }

  // Client still enforces flow control on the open receive half after local reset.
  assert_eq!(
    cli.receive(
      &StreamFrame::new(sb.get(), 100, b"x", false).unwrap(),
      |_| 0
    ),
    Err(TransportError::FlowControlError)
  );

  // Consuming the 100 bytes replenishes both MAX_STREAM_DATA and MAX_DATA.
  let (got1, end1) = read_all_buffered(&mut cli, sb);
  assert_eq!(got1, vec![0xab; 100]);
  assert!(!end1);
  let (upd, upd_it) = take_control(&mut cli);
  let upd_frames = decode_frames(&upd);
  assert!(upd_frames.contains(&Frame::MaxStreamData(
    MaxStreamDataFrame::new(sb.get(), 200).unwrap()
  )));
  assert!(upd_frames.contains(&Frame::MaxData(MaxDataFrame::new(250).unwrap())));
  let _ = drain_events(&mut srv);
  deliver_payload(&mut srv, Level::Data, &upd, |_, _, _, _| 0, |_, _| 0).unwrap();
  for it in upd_it {
    cli.settle(it, Fate::Acked);
  }
  assert!(drain_events(&mut srv).contains(&StreamEvent::StreamRoom {
    stream: sb,
    number: None,
  }));
  assert_eq!(srv.send_room(sb).octets(), 100);

  // Server sends the remaining payload and FIN cleanly across the replenished window.
  srv.send(sb, vec![0xef; 60]).unwrap();
  srv.finish(sb).unwrap();
  let (resp2, resp2_it) = write_new_pkt(&mut srv, Level::Data, 256);
  deliver_payload(&mut cli, Level::Data, &resp2, |_, _, _, _| 0, |_, _| 0).unwrap();
  for it in resp2_it {
    srv.settle(it, Fate::Acked);
  }
  let (got2, end2) = read_all_buffered(&mut cli, sb);
  assert_eq!(got2, vec![0xef; 60]);
  assert!(end2);
  check_invariants(&cli);
  check_invariants(&srv);

  // Part 2: symmetric — server resets its send half; client->server half keeps
  // enforcing flow control and replenishing MAX_STREAM_DATA + MAX_DATA.
  let (mut cli2, mut srv2) = make_pair(limits);
  let sb2 = cli2.open(StreamDir::Bidi).unwrap();
  cli2.send(sb2, vec![0x22; 10]).unwrap();
  let (c1, c1_it) = write_new_pkt(&mut cli2, Level::Data, 128);
  deliver_payload(&mut srv2, Level::Data, &c1, |_, _, _, _| 0, |_, _| 0).unwrap();
  for it in c1_it {
    cli2.settle(it, Fate::Acked);
  }
  srv2.send(sb2, vec![0x33; 8]).unwrap();
  let (s1, s1_it) = write_new_pkt(&mut srv2, Level::Data, 128);
  deliver_payload(&mut cli2, Level::Data, &s1, |_, _, _, _| 0, |_, _| 0).unwrap();
  assert!(srv2.reset(sb2, 77));
  let (srst, srst_it) = take_control(&mut srv2);
  deliver_payload(&mut cli2, Level::Data, &srst, |_, _, _, _| 0, |_, _| 0).unwrap();
  assert!(drain_events(&mut cli2).contains(&StreamEvent::Reset {
    stream: sb2,
    number: None,
    code: 77,
  }));
  for it in s1_it.into_iter().chain(srst_it) {
    srv2.settle(it, Fate::Acked);
  }

  // Client fills the remaining 90 bytes of its 100-byte stream send window.
  assert_eq!(cli2.send_room(sb2).octets(), 90);
  cli2.send(sb2, vec![0x55; 90]).unwrap();
  assert_eq!(cli2.send_room(sb2).octets(), 0);
  assert_eq!(
    cli2.send(sb2, vec![0x66; 1]).unwrap_err().1,
    SendError::Held(Held::Stream)
  );
  let (c2, c2_it) = write_new_pkt(&mut cli2, Level::Data, 256);
  deliver_payload(&mut srv2, Level::Data, &c2, |_, _, _, _| 0, |_, _| 0).unwrap();
  for it in c2_it {
    cli2.settle(it, Fate::Acked);
  }

  // Server still enforces receive flow control on the open direction after sending RESET_STREAM.
  assert_eq!(
    srv2.receive(
      &StreamFrame::new(sb2.get(), 100, b"z", false).unwrap(),
      |_| 0
    ),
    Err(TransportError::FlowControlError)
  );

  // Server consumes all 100 bytes and replenishes MAX_STREAM_DATA + MAX_DATA.
  let (sgot1, send1) = read_all_buffered(&mut srv2, sb2);
  assert_eq!(sgot1.len(), 100);
  assert!(!send1);
  let (supd, supd_it) = take_control(&mut srv2);
  let supd_frames = decode_frames(&supd);
  assert!(supd_frames.contains(&Frame::MaxStreamData(
    MaxStreamDataFrame::new(sb2.get(), 200).unwrap()
  )));
  assert!(supd_frames.contains(&Frame::MaxData(MaxDataFrame::new(250).unwrap())));
  deliver_payload(&mut cli2, Level::Data, &supd, |_, _, _, _| 0, |_, _| 0).unwrap();
  for it in supd_it {
    srv2.settle(it, Fate::Acked);
  }
  assert_eq!(cli2.send_room(sb2).octets(), 100);

  cli2.send(sb2, vec![0x77; 40]).unwrap();
  cli2.finish(sb2).unwrap();
  let (c3, c3_it) = write_new_pkt(&mut cli2, Level::Data, 256);
  deliver_payload(&mut srv2, Level::Data, &c3, |_, _, _, _| 0, |_, _| 0).unwrap();
  for it in c3_it {
    cli2.settle(it, Fate::Acked);
  }
  let (sgot2, send2) = read_all_buffered(&mut srv2, sb2);
  assert_eq!(sgot2, vec![0x77; 40]);
  assert!(send2);
  check_invariants(&cli2);
  check_invariants(&srv2);
}
