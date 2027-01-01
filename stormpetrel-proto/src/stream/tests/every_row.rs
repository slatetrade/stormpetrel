use std::{alloc::Global, vec, vec::Vec};

use crate::{
  Held, TransportError,
  frame::{
    CryptoFrame, DataBlockedFrame, Frame, MaxDataFrame, MaxStreamDataFrame, MaxStreamsFrame,
    ResetStreamFrame, StopSendingFrame, StreamDataBlockedFrame, StreamDir, StreamFrame,
    StreamsBlockedFrame, decode_payload,
  },
  limits::Limits,
  received::Space,
  recovery::{Fate, Recovery, Sent},
  stream::{
    Needed, Streams,
    types::{
      Consumed, CryptoError, DatagramError, Item, Level, OpenError, SendError, StreamEvent,
      StreamId, WhenFull,
    },
  },
  time::Time,
};

use super::{deliver_payload, make_pair, peer_limits_for};

fn drain_events(s: &mut Streams<Vec<u8>, Global>) -> Vec<StreamEvent> {
  let mut out = Vec::new();
  while let Some(e) = s.poll_event() {
    out.push(e);
  }
  out
}

// ── Section 2 table rows (settle) ────────────────────────────────────────────

#[test]
fn sec2_row1_octets_acked_and_last_octet_finishes_after_end() {
  let limits = Limits::new().with_max_local_bidi_streams(4);
  let mut s = Streams::with_reserved(true, limits, Global).unwrap();
  s.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = s.open(StreamDir::Bidi).unwrap();
  s.attach(id, 77);
  s.send(id, vec![0xab; 2_000]).unwrap();
  s.finish(id).unwrap();

  // Packet 1 carries first 1,100 octets (4-byte header + 1,100 payload);
  // packet 2 carries remaining 900 + End.
  let mut items1 = Vec::new();
  let mut out1 = [0u8; 1_104];
  let n1 = s.write_new(Level::Data, &mut out1, |it| {
    items1.push(it);
    true
  });
  assert!(n1 > 0 && items1.len() == 1);

  let mut items2 = Vec::new();
  let mut out2 = [0u8; 1_106];
  let n2 = s.write_new(Level::Data, &mut out2, |it| {
    items2.push(it);
    true
  });
  assert!(n2 > 0 && items2.len() == 2);
  assert!(matches!(items2[1], Item::End(_)));

  // Acknowledge packet 2 FIRST (End arrives while packet 1's 1,100 octets are still open).
  for &it in &items2 {
    s.settle(it, Fate::Acked);
  }
  assert!(
    drain_events(&mut s).is_empty(),
    "must not finish while octets remain open"
  );
  assert_eq!(
    s.live_chunks(),
    1,
    "chunk must stay alive until all octets acked"
  );

  // Now acknowledge packet 1 (last open octet): Finished event must fire and chunk frees!
  for &it in &items1 {
    s.settle(it, Fate::Acked);
  }
  assert_eq!(
    drain_events(&mut s),
    vec![StreamEvent::Finished {
      stream: id,
      number: Some(77),
    }]
  );
  assert_eq!(s.live_chunks(), 0);
  assert_eq!(s.live_data_items(), 0);
}

#[test]
fn sec2_row1_octets_lost_requeues_or_acks_when_reset() {
  let limits = Limits::new().with_max_local_bidi_streams(4);
  let mut s = Streams::with_reserved(true, limits, Global).unwrap();
  s.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = s.open(StreamDir::Bidi).unwrap();
  s.send(id, vec![1; 1_500]).unwrap();

  let mut items = Vec::new();
  let mut out = [0u8; 1_104];
  assert!(
    s.write_new(Level::Data, &mut out, |it| {
      items.push(it);
      true
    }) > 0
  );
  assert_eq!(items.len(), 1);

  // Lost before reset -> enters wait[Data].
  s.settle(items[0], Fate::Lost);
  assert!(s.has_waiting(Level::Data));

  // Retransmit it, then reset stream, then lose it -> treated as acked (NOT re-queued).
  let mut items_again = Vec::new();
  assert!(
    s.write_again(Level::Data, &mut out, |it| {
      items_again.push(it);
      true
    }) > 0
  );
  assert_eq!(items_again, items);
  assert!(!s.has_waiting(Level::Data));

  assert!(s.reset(id, 9));
  s.settle(items_again[0], Fate::Lost);
  assert!(
    !s.has_waiting(Level::Data),
    "reset stream octets must not re-queue"
  );
  assert_eq!(s.live_chunks(), 0);
  assert_eq!(s.live_data_items(), 0);
}

#[test]
fn sec2_row2_end_acked_and_lost() {
  let limits = Limits::new().with_max_local_uni_streams(4);
  let mut s = Streams::with_reserved(true, limits, Global).unwrap();
  s.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = s.open(StreamDir::Uni).unwrap();
  s.finish(id).unwrap();

  let mut items = Vec::new();
  let mut out = [0u8; 64];
  assert!(
    s.write_new(Level::Data, &mut out, |it| {
      items.push(it);
      true
    }) > 0
  );
  assert!(matches!(items[0], Item::End(_)));

  // Lose End -> must wait again.
  s.settle(items[0], Fate::Lost);
  assert!(s.has_waiting(Level::Data));

  let mut retrans = Vec::new();
  assert!(
    s.write_again(Level::Data, &mut out, |it| {
      retrans.push(it);
      true
    }) > 0
  );
  assert_eq!(retrans, items);

  // Ack End with 0 open octets -> Finished event; slot stays held until release().
  s.settle(retrans[0], Fate::Acked);
  assert_eq!(
    drain_events(&mut s),
    vec![StreamEvent::Finished {
      stream: id,
      number: None,
    }]
  );
  assert_eq!(s.live_streams(), 1);
  assert!(s.release(id));
  assert_eq!(s.live_streams(), 0);
}

#[test]
fn sec2_row3_reset_acked_and_lost() {
  let limits = Limits::new().with_max_local_uni_streams(4);
  let mut s = Streams::with_reserved(true, limits, Global).unwrap();
  s.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = s.open(StreamDir::Uni).unwrap();
  assert!(s.reset(id, 42));

  let mut ctrl = Vec::new();
  let mut out = [0u8; 64];
  assert!(
    s.write_control(&mut out, |it| {
      ctrl.push(it);
      true
    }) > 0
  );
  assert!(matches!(ctrl[0], Item::Reset(_)));

  // Lose Reset -> re-queues in control ring; stream stays alive.
  s.settle(ctrl[0], Fate::Lost);
  assert!(s.has_control());
  assert_eq!(s.live_streams(), 1);

  let mut ctrl2 = Vec::new();
  assert!(
    s.write_control(&mut out, |it| {
      ctrl2.push(it);
      true
    }) > 0
  );
  // Ack Reset -> half ended (no Finished event); slot stays held until release().
  s.settle(ctrl2[0], Fate::Acked);
  assert!(drain_events(&mut s).is_empty());
  assert_eq!(s.live_streams(), 1);
  assert!(s.release(id));
  assert_eq!(s.live_streams(), 0);
}

#[test]
fn sec2_row4_stop_acked_and_lost_drops_if_peer_ended() {
  let limits = Limits::new().with_max_peer_uni_streams(4);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  s.receive(
    &StreamFrame::new(sid.get(), 0, b"hi", false).unwrap(),
    |_| 0,
  )
  .unwrap();
  let _ = drain_events(&mut s);

  assert!(s.stop(sid, 11));
  let mut ctrl = Vec::new();
  let mut out = [0u8; 64];
  assert!(
    s.write_control(&mut out, |it| {
      ctrl.push(it);
      true
    }) > 0
  );
  assert!(matches!(ctrl[0], Item::Stop(_)));

  // Lost while peer half still open -> re-queues.
  s.settle(ctrl[0], Fate::Lost);
  assert!(s.has_control());

  let mut ctrl2 = Vec::new();
  assert!(
    s.write_control(&mut out, |it| {
      ctrl2.push(it);
      true
    }) > 0
  );
  // Peer resets meanwhile -> recv half ends; when Stop is lost, it must NOT re-queue!
  s.handle_reset_stream(&ResetStreamFrame::new(sid.get(), 11, 2).unwrap())
    .unwrap();
  let _ = drain_events(&mut s);
  s.settle(ctrl2[0], Fate::Lost);
  assert!(!s.has_control());
  assert_eq!(s.live_streams(), 1);
  assert!(s.release(sid));
  assert_eq!(s.live_streams(), 0);
}

#[test]
fn sec2_row5_window_and_streams_lost_write_latest_value() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(4)
    .with_connection_window(4_096)
    .with_stream_window(4_096)
    .with_connection_update_threshold(512)
    .with_stream_update_threshold(512);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();

  // Receive and take 1,000 bytes -> queues MAX_DATA(5096) and MAX_STREAM_DATA(5096).
  s.receive(
    &StreamFrame::new(sid.get(), 0, &[1u8; 1_000], false).unwrap(),
    |p| p.octets.len(),
  )
  .unwrap();
  let mut ctrl = Vec::new();
  let mut out = [0u8; 128];
  let n = s.write_control(&mut out, |it| {
    ctrl.push(it);
    true
  });
  assert!(n > 0 && ctrl.len() == 2);

  // Receive & take another 1,000 bytes before the first control frames are lost ->
  // advertised windows advance to 6,096.
  s.receive(
    &StreamFrame::new(sid.get(), 1_000, &[2u8; 1_000], false).unwrap(),
    |p| p.octets.len(),
  )
  .unwrap();
  for &it in &ctrl {
    s.settle(it, Fate::Lost);
  }
  let mut out2 = [0u8; 128];
  let n2 = s.write_control(&mut out2, |_| true);
  let frames: Vec<Frame<'_>> = decode_payload(&out2[..n2])
    .unwrap()
    .map(|r| r.unwrap())
    .collect();
  assert!(
    frames
      .iter()
      .any(|f| matches!(f, Frame::MaxData(m) if m.max_data() == 6_096))
  );
  assert!(
    frames
      .iter()
      .any(|f| matches!(f, Frame::MaxStreamData(m) if m.max_stream_data() == 6_096))
  );
}

// ── Section 4 table rows (receive) ───────────────────────────────────────────

#[test]
fn sec4_row1_stream_state_error() {
  let limits = Limits::new();
  let mut c: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  c.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let local_uni = c.open(StreamDir::Uni).unwrap();
  // Peer sending STREAM on our uni stream -> STREAM_STATE_ERROR.
  assert_eq!(
    c.receive(
      &StreamFrame::new(local_uni.get(), 0, b"x", false).unwrap(),
      |_| 0
    ),
    Err(TransportError::StreamStateError)
  );
  // Peer sending STREAM on our unopened local bidi stream -> STREAM_STATE_ERROR.
  let unopened_local_bidi = StreamId::from_parts(0, true, StreamDir::Bidi).unwrap();
  assert_eq!(
    c.receive(
      &StreamFrame::new(unopened_local_bidi.get(), 0, b"x", false).unwrap(),
      |_| 0
    ),
    Err(TransportError::StreamStateError)
  );
}

#[test]
fn sec4_row2_stream_limit_error() {
  let limits = Limits::new().with_max_peer_bidi_streams(2);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let over = StreamId::from_parts(2, true, StreamDir::Bidi).unwrap();
  assert_eq!(
    s.receive(
      &StreamFrame::new(over.get(), 0, b"x", false).unwrap(),
      |_| 0
    ),
    Err(TransportError::StreamLimitError)
  );
}

#[test]
fn sec4_row3_gone_stream_ignored() {
  let limits = Limits::new().with_max_peer_uni_streams(4);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  s.receive(&StreamFrame::new(sid.get(), 0, b"ok", true).unwrap(), |p| {
    p.octets.len()
  })
  .unwrap();
  let _ = drain_events(&mut s);
  assert_eq!(s.live_streams(), 1);
  assert!(s.release(sid));
  assert_eq!(s.live_streams(), 0);
  // Late duplicate frame on gone stream -> Ok(()), no panic, no reopen.
  s.receive(
    &StreamFrame::new(sid.get(), 0, b"ok", true).unwrap(),
    |_| panic!("gone stream must not deliver bytes"),
  )
  .unwrap();
  assert_eq!(s.live_streams(), 0);
}

#[test]
fn sec4_row4_final_size_error() {
  let limits = Limits::new().with_max_peer_uni_streams(4);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let s0 = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  let s1 = StreamId::from_parts(1, true, StreamDir::Uni).unwrap();

  // End known at 4; receiving byte at offset 4..5 -> FINAL_SIZE_ERROR.
  s.receive(&StreamFrame::new(s0.get(), 2, b"cd", true).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(
    s.receive(&StreamFrame::new(s0.get(), 4, b"e", false).unwrap(), |_| 0),
    Err(TransportError::FinalSizeError)
  );
  // Another end at 3 -> FINAL_SIZE_ERROR.
  assert_eq!(
    s.receive(&StreamFrame::new(s0.get(), 0, b"abc", true).unwrap(), |_| 0),
    Err(TransportError::FinalSizeError)
  );
  // End below highest already received on s1 -> FINAL_SIZE_ERROR.
  s.receive(
    &StreamFrame::new(s1.get(), 5, b"xyz", false).unwrap(),
    |_| 0,
  )
  .unwrap();
  assert_eq!(
    s.receive(&StreamFrame::new(s1.get(), 0, b"ab", true).unwrap(), |_| 0),
    Err(TransportError::FinalSizeError)
  );
}

#[test]
fn sec4_row5_flow_control_error() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(4)
    .with_stream_window(100)
    .with_connection_window(150);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let s0 = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  let s1 = StreamId::from_parts(1, true, StreamDir::Uni).unwrap();

  // Exceeds per-stream window (101 > 100).
  assert_eq!(
    s.receive(
      &StreamFrame::new(s0.get(), 0, &[0u8; 101], false).unwrap(),
      |_| 0
    ),
    Err(TransportError::FlowControlError)
  );
  // 100 on s0 + 51 on s1 = 151 > 150 connection window -> FLOW_CONTROL_ERROR.
  s.receive(
    &StreamFrame::new(s0.get(), 0, &[0u8; 100], false).unwrap(),
    |_| 0,
  )
  .unwrap();
  assert_eq!(
    s.receive(
      &StreamFrame::new(s1.get(), 0, &[0u8; 51], false).unwrap(),
      |_| 0
    ),
    Err(TransportError::FlowControlError)
  );
}

#[test]
fn sec4_row6_below_read_passed_over() {
  let limits = Limits::new().with_max_peer_uni_streams(4);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();

  let mut got = Vec::new();
  s.receive(
    &StreamFrame::new(sid.get(), 0, b"hello", false).unwrap(),
    |p| {
      got.extend_from_slice(p.octets);
      p.octets.len()
    },
  )
  .unwrap();
  assert_eq!(got, b"hello");

  // Retransmission wholly below read -> passed over.
  s.receive(
    &StreamFrame::new(sid.get(), 0, b"hello", false).unwrap(),
    |_| panic!("already-read slice must not be offered again"),
  )
  .unwrap();

  // Partially overlapping retransmission [2..9) -> only [5..9) offered!
  s.receive(
    &StreamFrame::new(sid.get(), 2, b"llo_wor", false).unwrap(),
    |p| {
      got.extend_from_slice(p.octets);
      p.octets.len()
    },
  )
  .unwrap();
  assert_eq!(got, b"hello_wor");
}

// ── All 15 named mistakes from Q3 §9 ─────────────────────────────────────────

#[test]
fn mistake_01_connection_credit_counts_offsets_not_octets() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(4)
    .with_stream_window(1_000)
    .with_connection_window(1_000);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  // Repeat [0..600) five times (3,000 raw octets, highest offset only 600).
  for _ in 0..5 {
    s.receive(
      &StreamFrame::new(sid.get(), 0, &[7u8; 600], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  }
  assert_eq!(s.conn_recv_highest(), 600);
  // [600..1000) must still fit!
  s.receive(
    &StreamFrame::new(sid.get(), 600, &[8u8; 400], false).unwrap(),
    |_| 0,
  )
  .unwrap();
  assert_eq!(s.conn_recv_highest(), 1_000);
}

#[test]
fn mistake_02_place_waits_until_no_item_names_it() {
  let limits = Limits::new()
    .with_max_local_uni_streams(1)
    .with_connection_window(16_384);
  let mut s = Streams::with_reserved(true, limits, Global).unwrap();
  s.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let s0 = s.open(StreamDir::Uni).unwrap();
  s.send(s0, vec![1u8; 500]).unwrap();
  let mut data_items = Vec::new();
  let mut out = [0u8; 1_200];
  assert!(
    s.write_new(Level::Data, &mut out, |it| {
      data_items.push(it);
      true
    }) > 0
  );
  // Reset s0 while data_items[0] is STILL in flight; then ack Reset FIRST.
  assert!(s.reset(s0, 3));
  let mut ctrl = Vec::new();
  assert!(
    s.write_control(&mut out, |it| {
      ctrl.push(it);
      true
    }) > 0
  );
  s.settle(ctrl[0], Fate::Acked);
  // Release while data_items[0] is still in flight: place MUST NOT free yet!
  assert!(s.release(s0));
  assert_eq!(s.open(StreamDir::Uni), Err(OpenError::NoPlace));
  // Now settle the late data item -> place frees AND Streams(Uni) event fires!
  s.settle(data_items[0], Fate::Lost);
  assert_eq!(
    drain_events(&mut s),
    vec![StreamEvent::Streams(StreamDir::Uni)]
  );
  let s1 = s.open(StreamDir::Uni).unwrap();
  assert_ne!(s0, s1);
}

#[test]
fn mistake_03_end_lost_with_last_octets_is_resent() {
  let limits = Limits::new().with_max_local_uni_streams(2);
  let (mut c, mut srv) = make_pair(limits);
  let id = c.open(StreamDir::Uni).unwrap();
  c.send(id, b"final".to_vec()).unwrap();
  c.finish(id).unwrap();

  let mut items = Vec::new();
  let mut pkt = [0u8; 256];
  let n = c.write_new(Level::Data, &mut pkt, |it| {
    items.push(it);
    true
  });
  assert!(n > 0 && items.len() == 2);
  // Lose BOTH the octets and the End!
  for &it in &items {
    c.settle(it, Fate::Lost);
  }
  let mut pkt2 = [0u8; 256];
  let mut items2 = Vec::new();
  let n2 = c.write_again(Level::Data, &mut pkt2, |it| {
    items2.push(it);
    true
  });
  assert!(n2 > 0 && items2.len() == 2);
  let mut got = Vec::new();
  let mut saw_end = false;
  deliver_payload(
    &mut srv,
    Level::Data,
    &pkt2[..n2],
    |_, _, data, end| {
      got.extend_from_slice(data);
      saw_end |= end;
      data.len()
    },
    |_, _| 0,
  )
  .unwrap();
  assert_eq!(got, b"final");
  assert!(saw_end);
}

#[test]
fn mistake_04_reset_stream_octets_never_sent_again() {
  let limits = Limits::new().with_max_local_uni_streams(2);
  let mut s = Streams::with_reserved(true, limits, Global).unwrap();
  s.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = s.open(StreamDir::Uni).unwrap();
  s.send(id, vec![5u8; 1_000]).unwrap();
  let mut items = Vec::new();
  let mut out = [0u8; 1_200];
  assert!(
    s.write_new(Level::Data, &mut out, |it| {
      items.push(it);
      true
    }) > 0
  );
  // Put item in wait[Data] first, THEN reset the stream.
  s.settle(items[0], Fate::Lost);
  assert!(s.has_waiting(Level::Data));
  assert!(s.reset(id, 55));

  // write_again must drop the waiting octets without writing a single byte!
  let mut out2 = [0u8; 1_200];
  assert_eq!(
    s.write_again(Level::Data, &mut out2, |_| panic!("must not emit")),
    0
  );
  assert_eq!(s.live_chunks(), 0);
}

#[test]
fn mistake_05_reset_returns_missing_octets_to_connection_window() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(4)
    .with_connection_window(2_000)
    .with_stream_window(2_000)
    .with_connection_update_threshold(1);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  // Receive [1000..1500) out of order (0..1000 never arrives), then RESET(final_size = 1800).
  s.receive(
    &StreamFrame::new(sid.get(), 1_000, &[1u8; 500], false).unwrap(),
    |_| 0,
  )
  .unwrap();
  s.handle_reset_stream(&ResetStreamFrame::new(sid.get(), 9, 1_800).unwrap())
    .unwrap();
  // All 1,800 octets (including the 1,000 missing + 500 unread + 300 unsent) must return to conn credit!
  assert_eq!(s.conn_recv_consumed(), 1_800);
  assert_eq!(s.conn_recv_max_data(), 3_800);
  assert!(s.has_control());
  assert_eq!(s.live_blocks(), 0);
}

#[test]
fn mistake_06_no_credit_for_untaken_octets() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(4)
    .with_connection_window(4_096)
    .with_stream_window(4_096)
    .with_connection_update_threshold(1)
    .with_stream_update_threshold(1);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  // Caller takes 0 octets -> zero credit granted!
  s.receive(
    &StreamFrame::new(sid.get(), 0, &[1u8; 2_000], false).unwrap(),
    |_| 0,
  )
  .unwrap();
  assert_eq!(s.conn_recv_consumed(), 0);
  assert_eq!(s.conn_recv_max_data(), 4_096);
  assert!(!s.has_control());
  // Once caller consumes 500, credit advances by exactly 500.
  let c = s.consume(sid, 500);
  assert_eq!(c.octets(), 500);
  assert!(!c.ended());
  assert_eq!(s.conn_recv_consumed(), 500);
  assert_eq!(s.conn_recv_max_data(), 4_596);
  assert!(s.has_control());
}

#[test]
fn mistake_07_lower_peer_streams_opened_implicitly() {
  let limits = Limits::new().with_max_peer_bidi_streams(8);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  // Peer jumps straight to stream index 3 (stream_id = 12).
  let s3 = StreamId::from_parts(3, true, StreamDir::Bidi).unwrap();
  s.receive(&StreamFrame::new(s3.get(), 0, b"hi", false).unwrap(), |p| {
    p.octets.len()
  })
  .unwrap();
  let opened: Vec<StreamId> = drain_events(&mut s)
    .into_iter()
    .map(|e| match e {
      StreamEvent::Opened { stream, .. } => stream,
      other => panic!("expected Opened, got {other:?}"),
    })
    .collect();
  assert_eq!(
    opened,
    vec![
      StreamId::from_parts(0, true, StreamDir::Bidi).unwrap(),
      StreamId::from_parts(1, true, StreamDir::Bidi).unwrap(),
      StreamId::from_parts(2, true, StreamDir::Bidi).unwrap(),
      s3,
    ]
  );
  assert_eq!(s.live_streams(), 4);
}

#[test]
fn mistake_08_retransmit_item_never_cut() {
  let limits = Limits::new().with_max_local_uni_streams(2);
  let mut s = Streams::with_reserved(true, limits, Global).unwrap();
  s.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = s.open(StreamDir::Uni).unwrap();
  s.send(id, vec![9u8; 600]).unwrap();
  let mut items = Vec::new();
  let mut out = [0u8; 700];
  assert!(
    s.write_new(Level::Data, &mut out, |it| {
      items.push(it);
      true
    }) > 0
  );
  assert_eq!(items.len(), 1);
  s.settle(items[0], Fate::Lost);

  // Buffer of 400 bytes cannot fit the 600-byte waiting item: must write 0, NOT split!
  let mut small = [0u8; 400];
  assert_eq!(
    s.write_again(Level::Data, &mut small, |_| panic!("must not split")),
    0
  );
  assert!(s.has_waiting(Level::Data));
}

#[test]
fn mistake_09_reset_final_size_is_sent_not_handed_over() {
  let limits = Limits::new().with_max_local_uni_streams(2);
  let mut s = Streams::with_reserved(true, limits, Global).unwrap();
  s.peer_limits(peer_limits_for(10_000, 10_000, 4, 4, None))
    .unwrap();
  let id = s.open(StreamDir::Uni).unwrap();
  // Hand over 5,000 octets, send only 1,100 (4-byte header + 1,100 payload), then reset!
  s.send(id, vec![3u8; 5_000]).unwrap();
  assert_eq!(s.conn_send_used(), 5_000);
  let mut out = [0u8; 1_104];
  assert!(s.write_new(Level::Data, &mut out, |_| true) > 0);
  assert!(s.reset(id, 77));
  // Unsent 3,900 octets returned immediately to connection send window!
  assert_eq!(s.conn_send_used(), 1_100);

  let mut ctrl_out = [0u8; 64];
  let n = s.write_control(&mut ctrl_out, |_| true);
  let frames: Vec<Frame<'_>> = decode_payload(&ctrl_out[..n])
    .unwrap()
    .map(|r| r.unwrap())
    .collect();
  assert_eq!(
    frames,
    vec![Frame::ResetStream(
      ResetStreamFrame::new(id.get(), 77, 1_100).unwrap()
    )]
  );
}

#[test]
fn mistake_10_chunk_survives_last_octet_acked_before_first() {
  let limits = Limits::new().with_max_local_uni_streams(2);
  let mut s = Streams::with_reserved(true, limits, Global).unwrap();
  s.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = s.open(StreamDir::Uni).unwrap();
  s.send(id, vec![0x42; 2_200]).unwrap();

  let mut items = Vec::new();
  let mut out1 = [0u8; 1_104];
  assert!(
    s.write_new(Level::Data, &mut out1, |it| {
      items.push(it);
      true
    }) > 0
  );
  let mut out2 = [0u8; 1_106];
  assert!(
    s.write_new(Level::Data, &mut out2, |it| {
      items.push(it);
      true
    }) > 0
  );
  assert_eq!(items.len(), 2);

  // Ack the LAST 1,100 octets first: chunk MUST remain alive so first 1,100 can retransmit!
  s.settle(items[1], Fate::Acked);
  assert_eq!(s.live_chunks(), 1);
  s.settle(items[0], Fate::Lost);
  let mut out2 = [0u8; 1_200];
  let n = s.write_again(Level::Data, &mut out2, |_| true);
  assert!(n > 1_100);
  s.settle(items[0], Fate::Acked);
  assert_eq!(s.live_chunks(), 0);
}

#[test]
fn mistake_11_end_arrives_before_last_octets_still_ends_half() {
  let limits = Limits::new().with_max_peer_uni_streams(4);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  // Empty FIN arrives at offset 10 before [0..10)!
  s.receive(&StreamFrame::new(sid.get(), 10, &[], true).unwrap(), |_| {
    panic!("must not deliver end while gap [0..10) remains")
  })
  .unwrap();
  assert_eq!(s.live_streams(), 1);

  let mut got = Vec::new();
  let mut saw_end = false;
  s.receive(
    &StreamFrame::new(sid.get(), 0, b"0123456789", false).unwrap(),
    |p| {
      got.extend_from_slice(p.octets);
      saw_end |= p.end;
      p.octets.len()
    },
  )
  .unwrap();
  assert_eq!(got, b"0123456789");
  assert!(saw_end);
  let _ = drain_events(&mut s);
  assert_eq!(s.live_streams(), 1);
  assert!(s.release(sid));
  assert_eq!(s.live_streams(), 0);
}

#[test]
fn mistake_12_discarded_level_never_blocks_queue() {
  let limits = Limits::new().with_max_local_uni_streams(2);
  let mut s = Streams::with_reserved(true, limits, Global).unwrap();
  s.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();

  // Put a Handshake CRYPTO item into wait[Handshake], and a Data stream item into wait[Data].
  s.write_crypto(Level::Handshake, vec![0x11; 300]).unwrap();
  let mut hs_items = Vec::new();
  let mut out = [0u8; 600];
  assert!(
    s.write_new(Level::Handshake, &mut out, |it| {
      hs_items.push(it);
      true
    }) > 0
  );
  s.settle(hs_items[0], Fate::Lost);
  assert!(s.has_waiting(Level::Handshake));

  let id = s.open(StreamDir::Uni).unwrap();
  s.send(id, vec![0x22; 200]).unwrap();
  let mut data_items = Vec::new();
  assert!(
    s.write_new(Level::Data, &mut out, |it| {
      data_items.push(it);
      true
    }) > 0
  );
  s.settle(data_items[0], Fate::Lost);

  // Discard Handshake keys: wait[Handshake] clears, write_crypto(Handshake) refused,
  // and wait[Data] continues unimpeded!
  s.discard(Level::Handshake);
  assert!(!s.has_waiting(Level::Handshake));
  assert!(matches!(
    s.write_crypto(Level::Handshake, vec![1]),
    Err((_, CryptoError::Discarded))
  ));
  assert!(s.has_waiting(Level::Data));
  assert!(s.write_again(Level::Data, &mut out, |_| true) > 0);
}

#[test]
fn mistake_13_begin_again_after_discard_vs_before_discard() {
  let limits = Limits::new()
    .with_max_packets_in_flight(16)
    .with_max_items(64)
    .with_max_local_uni_streams(4);

  // 1. Correct order: recovery.discard(Data, settle) THEN streams.begin_again().
  {
    let mut rec: Recovery<Item, Global> = Recovery::with_reserved(true, limits, Global).unwrap();
    let mut st: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
    st.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
      .unwrap();
    let s0 = st.open(StreamDir::Uni).unwrap();
    st.send(s0, vec![0xaa; 300]).unwrap();
    let mut out = [0u8; 600];
    let n = st.write_new(Level::Data, &mut out, |it| rec.item(Space::Data, it));
    assert!(n > 0);
    let _ = rec.sent(
      Time::from_nanos(1_000),
      Space::Data,
      Sent {
        size: n as u16,
        eliciting: true,
        padded: false,
        ecn: false,
        path_probe: false,
      },
    );
    // Discard Data in Recovery FIRST, then begin_again().
    rec.discard(Space::Data, |it, fate| st.settle(it, fate));
    st.begin_again();
    assert_eq!(st.live_streams(), 0);
    assert_eq!(st.live_chunks(), 0);
    assert_eq!(st.live_data_items(), 0);
    // Re-apply handshake peer_limits and open fresh stream 0 with 500 bytes.
    st.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
      .unwrap();
    let fresh = st.open(StreamDir::Uni).unwrap();
    assert_eq!(fresh, s0);
    st.send(fresh, vec![0xbb; 500]).unwrap();
    assert_eq!(st.inspect_stream(fresh).unwrap().open_octets, 500);
  }

  // 2. Wrong order demonstration: begin_again() BEFORE recovery.discard(Data, settle)
  // causes stale 0-RTT item (chunk 0, len 300) to hit the NEW chunk 0 (len 500)!
  {
    let mut rec: Recovery<Item, Global> = Recovery::with_reserved(true, limits, Global).unwrap();
    let mut st: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
    st.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
      .unwrap();
    let s0 = st.open(StreamDir::Uni).unwrap();
    st.send(s0, vec![0xaa; 300]).unwrap();
    let mut out = [0u8; 600];
    let n = st.write_new(Level::Data, &mut out, |it| rec.item(Space::Data, it));
    let _ = rec.sent(
      Time::from_nanos(1_000),
      Space::Data,
      Sent {
        size: n as u16,
        eliciting: true,
        padded: false,
        ecn: false,
        path_probe: false,
      },
    );
    // Wrong order!
    st.begin_again();
    st.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
      .unwrap();
    let fresh = st.open(StreamDir::Uni).unwrap();
    st.send(fresh, vec![0xbb; 500]).unwrap();
    // Stale 0-RTT item settles against new chunk 0 -> corrupts open_octets from 500 to 200!
    rec.discard(Space::Data, |it, fate| st.settle(it, fate));
    assert_ne!(st.inspect_stream(fresh).unwrap().open_octets, 500);
  }
}

#[test]
fn mistake_14_refused_item_writes_nothing_to_out() {
  let limits = Limits::new().with_max_local_uni_streams(2);
  let mut s = Streams::with_reserved(true, limits, Global).unwrap();
  s.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = s.open(StreamDir::Uni).unwrap();
  s.send(id, vec![0x77; 200]).unwrap();

  let mut out = [0xffu8; 256];
  assert_eq!(s.write_new(Level::Data, &mut out, |_| false), 0);
  assert_eq!(
    out, [0xffu8; 256],
    "out must remain untouched on item refusal"
  );
  assert_eq!(s.inspect_stream(id).unwrap().sent_end, 0);

  // Also check write_control refusal leaves out untouched.
  assert!(s.reset(id, 1));
  assert_eq!(s.write_control(&mut out, |_| false), 0);
  assert_eq!(out, [0xffu8; 256]);
  assert!(s.has_control());
}

#[test]
fn mistake_15_stopped_stream_repeat_gives_no_credit() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(4)
    .with_connection_window(8_192)
    .with_stream_window(8_192)
    .with_connection_update_threshold(1);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  s.receive(
    &StreamFrame::new(sid.get(), 0, &[1u8; 1_000], false).unwrap(),
    |_| 0,
  )
  .unwrap();
  assert!(s.stop(sid, 12));
  assert_eq!(s.conn_recv_consumed(), 1_000);
  // Repeating [0..1000) grants zero additional credit.
  for _ in 0..10 {
    s.receive(
      &StreamFrame::new(sid.get(), 0, &[1u8; 1_000], false).unwrap(),
      |_| 0,
    )
    .unwrap();
    assert_eq!(s.conn_recv_consumed(), 1_000);
  }
}

// ── Additional §1, §2, §3, §6 contract tests ─────────────────────────────────

#[test]
fn peer_limits_shrink_is_protocol_violation_and_growth_wakes_room() {
  let limits = Limits::new().with_max_local_bidi_streams(4);
  let mut s = Streams::with_reserved(true, limits, Global).unwrap();
  let remembered = peer_limits_for(1_000, 500, 1, 1, Some(500));
  s.peer_limits(remembered).unwrap();
  let id = s.open(StreamDir::Bidi).unwrap();
  s.send(id, vec![1u8; 500]).unwrap();
  assert_eq!(s.send_room(id).held(), Some(Held::Stream));

  // Shrinking any remembered parameter is PROTOCOL_VIOLATION.
  let mut shrunk = remembered;
  shrunk.initial_max_data = 999;
  assert_eq!(
    s.peer_limits(shrunk),
    Err(TransportError::ProtocolViolation)
  );
  let mut shrunk_dgram = remembered;
  shrunk_dgram.max_datagram_frame_size = Some(499);
  assert_eq!(
    s.peer_limits(shrunk_dgram),
    Err(TransportError::ProtocolViolation)
  );

  // Growing limits wakes StreamRoom and allows more sends.
  let grown = peer_limits_for(2_000, 1_500, 2, 2, Some(1_000));
  s.peer_limits(grown).unwrap();
  assert_eq!(
    drain_events(&mut s),
    vec![StreamEvent::StreamRoom {
      stream: id,
      number: None,
    }]
  );
  assert_eq!(s.send_room(id).octets(), 1_000);
}

#[test]
fn peer_limits_wakes_all_hundred_blocked_streams() {
  let limits = Limits::new().with_max_local_bidi_streams(100);
  let mut s: Streams<Vec<u8>, Global> = Streams::new_in(true, limits, Global);
  let remembered = peer_limits_for(65_536, 0, 100, 0, None);
  s.peer_limits(remembered).unwrap();

  let mut opened = Vec::with_capacity(100);
  for _ in 0..100 {
    let id = s.open(StreamDir::Bidi).unwrap();
    assert_eq!(s.send_room(id).held(), Some(Held::Stream));
    opened.push(id);
  }

  let grown = peer_limits_for(65_536, 4_096, 100, 0, None);
  s.peer_limits(grown).unwrap();

  let events = drain_events(&mut s);
  assert_eq!(events.len(), 100);
  let mut woken = std::collections::BTreeSet::new();
  for ev in events {
    match ev {
      StreamEvent::StreamRoom { stream, number } => {
        assert_eq!(number, None);
        assert!(woken.insert(stream), "stream {stream} woken more than once");
      }
      other => panic!("unexpected event: {other:?}"),
    }
  }
  assert_eq!(woken.len(), 100);
  for id in opened {
    assert!(woken.contains(&id), "stream {id} never woken");
  }
}

#[test]
fn peer_control_frames_state_and_stop_sending_idempotence() {
  let limits = Limits::new()
    .with_max_local_bidi_streams(4)
    .with_max_local_uni_streams(4)
    .with_max_peer_bidi_streams(4)
    .with_max_peer_uni_streams(4);
  let mut c = Streams::with_reserved(true, limits, Global).unwrap();
  c.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let local_uni = c.open(StreamDir::Uni).unwrap();
  let peer_uni = StreamId::from_parts(0, false, StreamDir::Uni).unwrap();
  let unopened_local_bidi = StreamId::from_parts(0, true, StreamDir::Bidi).unwrap();

  // MAX_STREAM_DATA / STOP_SENDING on peer-only stream or unopened local -> STREAM_STATE_ERROR.
  assert_eq!(
    c.handle_max_stream_data(&MaxStreamDataFrame::new(peer_uni.get(), 100).unwrap()),
    Err(TransportError::StreamStateError)
  );
  assert_eq!(
    c.handle_stop_sending(&StopSendingFrame::new(peer_uni.get(), 1).unwrap()),
    Err(TransportError::StreamStateError)
  );
  assert_eq!(
    c.handle_max_stream_data(&MaxStreamDataFrame::new(unopened_local_bidi.get(), 100).unwrap()),
    Err(TransportError::StreamStateError)
  );
  // STREAM_DATA_BLOCKED on send-only stream -> STREAM_STATE_ERROR (RFC 9000 §19.13).
  assert_eq!(
    c.handle_stream_data_blocked(&StreamDataBlockedFrame::new(local_uni.get(), 0).unwrap()),
    Err(TransportError::StreamStateError)
  );
  // DATA_BLOCKED and STREAMS_BLOCKED change nothing.
  c.handle_data_blocked(&DataBlockedFrame::new(0).unwrap());
  c.handle_streams_blocked(&StreamsBlockedFrame::new(StreamDir::Bidi, 0).unwrap());

  // STOP_SENDING on local_uni resets with code 10 and emits Stopped once;
  // a second STOP_SENDING with code 99 does nothing (reset code never changes!).
  c.handle_stop_sending(&StopSendingFrame::new(local_uni.get(), 10).unwrap())
    .unwrap();
  assert_eq!(
    drain_events(&mut c),
    vec![StreamEvent::Stopped {
      stream: local_uni,
      number: None,
      code: 10,
    }]
  );
  c.handle_stop_sending(&StopSendingFrame::new(local_uni.get(), 99).unwrap())
    .unwrap();
  assert!(drain_events(&mut c).is_empty());
  let mut out = [0u8; 64];
  let n = c.write_control(&mut out, |_| true);
  let frames: Vec<Frame<'_>> = decode_payload(&out[..n])
    .unwrap()
    .map(|r| r.unwrap())
    .collect();
  assert_eq!(
    frames,
    vec![Frame::ResetStream(
      ResetStreamFrame::new(local_uni.get(), 10, 0).unwrap()
    )]
  );
}

#[test]
fn datagrams_validation_and_drop_when_mtu_shrinks() {
  let limits = Limits::new().with_max_datagrams(2);
  let mut s = Streams::with_reserved(true, limits, Global).unwrap();

  // Not agreed before peer_limits.
  assert!(matches!(
    s.send_datagram(vec![1, 2, 3], 1_200, WhenFull::Refuse),
    Err((_, DatagramError::NotAgreed))
  ));

  s.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, Some(500)))
    .unwrap();
  // Too long for peer limit or empty packet.
  assert!(matches!(
    s.send_datagram(vec![0u8; 500], 1_200, WhenFull::Refuse),
    Err((_, DatagramError::TooLong))
  ));
  assert!(matches!(
    s.send_datagram(vec![0u8; 200], 100, WhenFull::Refuse),
    Err((_, DatagramError::TooLong))
  ));

  // Queue two datagrams: 300 bytes then 50 bytes; third hits Full.
  s.send_datagram(vec![0xaa; 300], 1_200, WhenFull::Refuse)
    .unwrap();
  s.send_datagram(vec![0xbb; 50], 1_200, WhenFull::Refuse)
    .unwrap();
  assert!(matches!(
    s.send_datagram(vec![0xcc; 10], 1_200, WhenFull::Refuse),
    Err((_, DatagramError::Full))
  ));

  // Path shrinks to 200 bytes empty packet: front 300-byte datagram MUST be dropped
  // and counted, allowing the 50-byte datagram behind it to be written!
  let mut out = [0u8; 200];
  let n = s.write_datagram(&mut out, 200);
  assert_eq!(s.dropped_datagrams(), 1);
  let frames: Vec<Frame<'_>> = decode_payload(&out[..n])
    .unwrap()
    .map(|r| r.unwrap())
    .collect();
  assert_eq!(frames.len(), 1);
  assert!(matches!(frames[0], Frame::Datagram(d) if d.data() == [0xbb; 50]));
  assert!(!s.has_datagrams());
}

#[test]
fn set_window_and_set_peer_streams_never_retract_credit() {
  let limits = Limits::new()
    .with_max_peer_bidi_streams(10)
    .with_stream_window(10_000);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  assert_eq!(s.peer_advertised_streams(StreamDir::Bidi), 10);
  // Lowering concurrent target from 10 to 4 never lowers advertised credit.
  s.set_peer_streams(StreamDir::Bidi, 4);
  assert_eq!(s.peer_advertised_streams(StreamDir::Bidi), 10);

  let sid = StreamId::from_parts(0, true, StreamDir::Bidi).unwrap();
  s.receive(
    &StreamFrame::new(sid.get(), 0, &[1u8; 100], false).unwrap(),
    |p| p.octets.len(),
  )
  .unwrap();
  // Lowering stream window to 500 never retracts 10,000; raising back to 10,000 updates cleanly.
  s.set_window(sid, 500);
  assert_eq!(s.inspect_stream(sid).unwrap().recv_max_data, 10_000);
  s.set_window(sid, 10_000);
  assert_eq!(s.inspect_stream(sid).unwrap().recv_max_data, 10_100);
}

#[test]
fn send_refusal_returns_buffer_with_exact_held_reason() {
  let limits = Limits::new()
    .with_max_local_uni_streams(2)
    .with_max_send_octets(300)
    .with_max_chunks(2);
  let mut s = Streams::with_reserved(true, limits, Global).unwrap();
  s.peer_limits(peer_limits_for(250, 200, 2, 2, None))
    .unwrap();
  let id = s.open(StreamDir::Uni).unwrap();

  // Over stream window (201 > 200) -> Held::Stream, buffer returned intact.
  let (buf, err) = s.send(id, vec![0x11; 201]).unwrap_err();
  assert_eq!(buf.len(), 201);
  assert_eq!(err, SendError::Held(Held::Stream));

  // Raise stream window to 500 -> over connection window (251 > 250) -> Held::Connection.
  s.handle_max_stream_data(&MaxStreamDataFrame::new(id.get(), 500).unwrap())
    .unwrap();
  let (_, err) = s.send(id, vec![0x22; 251]).unwrap_err();
  assert_eq!(err, SendError::Held(Held::Connection));

  // Raise connection window to 500 -> over max_send_octets (301 > 300) -> Held::Memory.
  s.handle_max_data(&MaxDataFrame::new(500).unwrap());
  let (_, err) = s.send(id, vec![0x33; 301]).unwrap_err();
  assert_eq!(err, SendError::Held(Held::Memory));
}

#[test]
fn max_streams_wakes_open_after_peer_limit() {
  let limits = Limits::new().with_max_local_bidi_streams(4);
  let mut s = Streams::with_reserved(true, limits, Global).unwrap();
  s.peer_limits(peer_limits_for(65_536, 16_384, 1, 0, None))
    .unwrap();
  let _ = s.open(StreamDir::Bidi).unwrap();
  assert_eq!(s.open(StreamDir::Bidi), Err(OpenError::PeerLimit));
  s.handle_max_streams(&MaxStreamsFrame::new(StreamDir::Bidi, 2).unwrap());
  assert_eq!(
    drain_events(&mut s),
    vec![StreamEvent::Streams(StreamDir::Bidi)]
  );
  assert!(s.open(StreamDir::Bidi).is_ok());
}

#[test]
fn crypto_buffer_exceeded_reassembly_and_discard() {
  let limits = Limits::new().with_max_crypto_octets(4_096);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();

  // Out-of-order up to exact 4,096-octet bound succeeds.
  s.receive_crypto(
    Level::Initial,
    &CryptoFrame::new(4_000, &[0xaa; 96]).unwrap(),
    |_| 0,
  )
  .unwrap();
  // One octet past 4,096 -> CRYPTO_BUFFER_EXCEEDED.
  assert_eq!(
    s.receive_crypto(
      Level::Initial,
      &CryptoFrame::new(4_096, &[0xbb]).unwrap(),
      |_| 0
    ),
    Err(TransportError::CryptoBufferExceeded)
  );
  // Gap closes and caller takes partially via on, then finishes via read_crypto/consume_crypto.
  let mut got = Vec::new();
  s.receive_crypto(
    Level::Initial,
    &CryptoFrame::new(0, &[0x11; 4_000]).unwrap(),
    |p| {
      let take = p.octets.len().min(100);
      got.extend_from_slice(&p.octets[..take]);
      take
    },
  )
  .unwrap();
  assert_eq!(got.len(), 100);
  while let Some(piece) = s.read_crypto(Level::Initial) {
    let n = piece.octets.len();
    got.extend_from_slice(piece.octets);
    assert_eq!(s.consume_crypto(Level::Initial, n), n);
  }
  assert_eq!(got.len(), 4_096);
  assert_eq!(&got[..4_000], &[0x11; 4_000][..]);
  assert_eq!(&got[4_000..], &[0xaa; 96][..]);
  assert_eq!(s.live_blocks(), 0);
}

#[test]
fn release_holds_slot_and_max_streams_until_app_lets_go() {
  // 1. Peer uni stream ends on wire, yet stays live and withholds MAX_STREAMS
  //    until the application calls release().
  let limits = Limits::new().with_max_peer_uni_streams(2);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let p0 = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  let p1 = StreamId::from_parts(1, true, StreamDir::Uni).unwrap();
  let p2 = StreamId::from_parts(2, true, StreamDir::Uni).unwrap();

  srv
    .receive(&StreamFrame::new(p0.get(), 0, b"a", true).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  srv
    .receive(&StreamFrame::new(p1.get(), 0, b"b", true).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  let _ = drain_events(&mut srv);

  // Both streams ended cleanly, yet neither is released: slots remain taken
  // and peer stream limit stays at 2 (p2 refused with STREAM_LIMIT_ERROR).
  assert_eq!(srv.live_streams(), 2);
  assert_eq!(srv.peer_advertised_streams(StreamDir::Uni), 2);
  assert!(!srv.has_control());
  assert_eq!(
    srv.receive(&StreamFrame::new(p2.get(), 0, b"c", true).unwrap(), |_| 0),
    Err(TransportError::StreamLimitError)
  );

  // Releasing p0 frees its slot and advances MAX_STREAMS to 3.
  assert!(srv.release(p0));
  assert!(!srv.release(p0));
  assert_eq!(srv.live_streams(), 1);
  assert_eq!(srv.peer_advertised_streams(StreamDir::Uni), 3);
  assert!(srv.has_control());

  // Peer can now open p2; releasing p2 BEFORE polling its Opened event drops
  // the unpolled event cleanly and reclaims p2 immediately.
  srv
    .receive(&StreamFrame::new(p2.get(), 0, b"c", true).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  assert!(srv.release(p2));
  assert!(drain_events(&mut srv).is_empty());
  assert_eq!(srv.live_streams(), 1);
  assert_eq!(srv.peer_advertised_streams(StreamDir::Uni), 4);

  // 2. Local uni stream: slot stays held after FIN is ACKed until release(),
  //    then fires Streams(Uni) once released.
  let cli_limits = Limits::new().with_max_local_uni_streams(1);
  let mut cli = Streams::<Vec<u8>, Global>::with_reserved(true, cli_limits, Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let l0 = cli.open(StreamDir::Uni).unwrap();
  cli.finish(l0).unwrap();
  let mut out = [0u8; 64];
  let mut items = Vec::new();
  assert!(
    cli.write_new(Level::Data, &mut out, |it| {
      items.push(it);
      true
    }) > 0
  );
  cli.settle(items[0], Fate::Acked);
  let _ = drain_events(&mut cli);
  assert_eq!(cli.live_streams(), 1);
  assert_eq!(cli.open(StreamDir::Uni), Err(OpenError::NoPlace));
  assert!(cli.release(l0));
  assert_eq!(cli.live_streams(), 0);
  assert_eq!(
    drain_events(&mut cli),
    vec![StreamEvent::Streams(StreamDir::Uni)]
  );
  assert!(cli.open(StreamDir::Uni).is_ok());
}

#[test]
fn two_hundred_streams_all_lost_at_once_all_retransmit() {
  let count = 200u32;
  let limits = Limits::new()
    .with_max_local_bidi_streams(count)
    .with_max_peer_bidi_streams(count)
    .with_max_chunks(256)
    .with_max_items(256)
    .with_max_send_octets(64 * 1024)
    .with_connection_window(64 * 1024)
    .with_stream_window(4_096);
  let mut sender: Streams<Vec<u8>, Global> = Streams::new_in(true, limits, Global);
  sender
    .peer_limits(peer_limits_for(64 * 1024, 4_096, u64::from(count), 0, None))
    .unwrap();
  let mut peer: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();

  let mut ids = Vec::with_capacity(count as usize);
  for i in 0..count {
    let id = sender.open(StreamDir::Bidi).unwrap();
    sender.send(id, vec![(i & 0xff) as u8; 100]).unwrap();
    sender.finish(id).unwrap();
    ids.push(id);
  }

  let mut sent_items = Vec::new();
  let mut buf = [0u8; 1_200];
  loop {
    let n = sender.write_new(Level::Data, &mut buf, |it| {
      sent_items.push(it);
      true
    });
    if n == 0 {
      break;
    }
  }
  assert_eq!(sent_items.len(), (count as usize) * 2);

  // Every octets item and every End item is lost at once; all 400 must wait.
  for &it in &sent_items {
    sender.settle(it, Fate::Lost);
  }
  assert_eq!(sender.wait_len(Level::Data), (count as usize) * 2);

  // Retransmit every waiting item, deliver to peer, and verify all 200 streams complete.
  let mut resent_items = Vec::new();
  let mut got = vec![(Vec::new(), false); count as usize];
  loop {
    let n = sender.write_again(Level::Data, &mut buf, |it| {
      resent_items.push(it);
      true
    });
    if n == 0 {
      break;
    }
    deliver_payload(
      &mut peer,
      Level::Data,
      &buf[..n],
      |sid, _, data, end| {
        let idx = sid.index() as usize;
        got[idx].0.extend_from_slice(data);
        if end {
          got[idx].1 = true;
        }
        data.len()
      },
      |_, _| 0,
    )
    .unwrap();
  }
  assert_eq!(sender.wait_len(Level::Data), 0);
  assert_eq!(resent_items.len(), (count as usize) * 2);
  for &it in &resent_items {
    sender.settle(it, Fate::Acked);
  }
  assert_eq!(sender.live_data_items(), 0);
  assert_eq!(sender.live_chunks(), 0);
  for (i, (bytes, saw_end)) in got.iter().enumerate() {
    assert!(*saw_end, "stream {i} missed End on retransmit");
    assert_eq!(bytes.as_slice(), vec![(i & 0xff) as u8; 100].as_slice());
  }
  let _ = ids;
}

#[test]
fn one_mib_handed_over_without_writes_keeps_wait_queue_at_first_step() {
  let one_mib = 1_024 * 1_024usize;
  let limits = Limits::new()
    .with_max_local_bidi_streams(4)
    .with_max_chunks(256)
    .with_max_items(2_048)
    .with_max_send_octets(2 * 1_024 * 1_024);
  let mut s: Streams<Vec<u8>, Global> = Streams::new_in(true, limits, Global);
  s.peer_limits(peer_limits_for(
    2 * 1_024 * 1_024,
    2 * 1_024 * 1_024,
    4,
    0,
    None,
  ))
  .unwrap();

  let id = s.open(StreamDir::Bidi).unwrap();
  s.send(id, vec![0x5au8; one_mib]).unwrap();
  assert!(
    s.wait_cap(Level::Data) <= 8,
    "wait queue grew to {} slots before any frame was written",
    s.wait_cap(Level::Data)
  );
}

#[test]
fn crypto_large_flight_257_items_all_lost_and_200kb_in_70_octet_packets() {
  // 1. 257 * 512-byte Handshake CRYPTO flight: write_new bounds live items to
  //    HANDSHAKE_MAX_ITEMS (256), loses all 256 without dropping any, delivers
  //    them via write_again, then emits the 257th once space frees.
  let limits = Limits::new().with_max_crypto_octets(256 * 1024);
  let mut sender: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  let mut peer: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let flight_257: Vec<u8> = (0usize..(257 * 512))
    .map(|i| (i.wrapping_mul(17).wrapping_add(3) & 0xff) as u8)
    .collect();
  sender
    .write_crypto(Level::Handshake, flight_257.clone())
    .unwrap();

  let mut first_wave = Vec::new();
  let mut buf = [0u8; 530];
  let mut sent_off = 0u64;
  loop {
    let room = 1 + crate::varint::len_of(sent_off) + 2 + 512;
    let n = sender.write_new(Level::Handshake, &mut buf[..room], |it| {
      first_wave.push(it);
      true
    });
    if n == 0 {
      break;
    }
    sent_off += 512;
  }
  assert_eq!(first_wave.len(), 256);

  // Lose all 256 items at once: every item fits in the wait queue.
  for &it in &first_wave {
    sender.settle(it, Fate::Lost);
  }
  assert_eq!(sender.wait_len(Level::Handshake), 256);

  // Retransmit all 256 items, deliver to peer, and acknowledge them.
  let mut got = Vec::with_capacity(flight_257.len());
  let mut resent = Vec::new();
  loop {
    let n = sender.write_again(Level::Handshake, &mut buf, |it| {
      resent.push(it);
      true
    });
    if n == 0 {
      break;
    }
    deliver_payload(
      &mut peer,
      Level::Handshake,
      &buf[..n],
      |_, _, _, _| 0,
      |_, data| {
        got.extend_from_slice(data);
        data.len()
      },
    )
    .unwrap();
  }
  assert_eq!(resent.len(), 256);
  assert_eq!(sender.wait_len(Level::Handshake), 0);
  for &it in &resent {
    sender.settle(it, Fate::Acked);
  }

  // Now the 257th item writes, delivers, and releases the chunk.
  let mut tail_items = Vec::new();
  loop {
    let n = sender.write_new(Level::Handshake, &mut buf, |it| {
      tail_items.push(it);
      true
    });
    if n == 0 {
      break;
    }
    deliver_payload(
      &mut peer,
      Level::Handshake,
      &buf[..n],
      |_, _, _, _| 0,
      |_, data| {
        got.extend_from_slice(data);
        data.len()
      },
    )
    .unwrap();
  }
  assert_eq!(tail_items.len(), 1);
  for &it in &tail_items {
    sender.settle(it, Fate::Acked);
  }
  assert_eq!(got, flight_257);
  assert_eq!(sender.live_chunks(), 0);
  assert_eq!(sender.wait_len(Level::Handshake), 0);
  #[cfg(feature = "simulation")]
  {
    sender.check().unwrap();
    peer.check().unwrap();
  }

  // 2. 200 KB Handshake CRYPTO flight through minimum-room packets (71 octets:
  //    1-byte type + 4-byte offset past 16,384 + 2-byte length + 64-byte
  //    MIN_NEW_FRAME_ROOM payload) with loss every alternate round delivers
  //    every octet cleanly with zero leaks.
  let flight_200k: Vec<u8> = (0usize..(200 * 1024))
    .map(|i| (i.wrapping_mul(31).wrapping_add(7) & 0xff) as u8)
    .collect();
  let mut s2: Streams<Vec<u8>, Global> = Streams::new_in(true, limits, Global);
  let mut p2: Streams<Vec<u8>, Global> = Streams::new_in(false, limits, Global);
  s2.write_crypto(Level::Handshake, flight_200k.clone())
    .unwrap();

  let mut got_200k = Vec::with_capacity(flight_200k.len());
  let mut pkt_small = [0u8; 71];
  let mut round = 0usize;
  loop {
    let mut wave = Vec::new();
    let mut packets: Vec<Vec<u8>> = Vec::new();
    loop {
      let mut n = s2.write_again(Level::Handshake, &mut pkt_small, |it| {
        wave.push(it);
        true
      });
      if n == 0 {
        n = s2.write_new(Level::Handshake, &mut pkt_small, |it| {
          wave.push(it);
          true
        });
      }
      if n == 0 {
        break;
      }
      packets.push(pkt_small[..n].to_vec());
    }
    if wave.is_empty() {
      break;
    }
    assert!(wave.len() <= 256);
    if round.is_multiple_of(2) {
      for &it in &wave {
        s2.settle(it, Fate::Lost);
      }
      assert_eq!(s2.wait_len(Level::Handshake), wave.len());
    } else {
      for wire in &packets {
        deliver_payload(
          &mut p2,
          Level::Handshake,
          wire,
          |_, _, _, _| 0,
          |_, data| {
            got_200k.extend_from_slice(data);
            data.len()
          },
        )
        .unwrap();
      }
      for &it in &wave {
        s2.settle(it, Fate::Acked);
      }
    }
    round += 1;
    assert!(round < 500, "200 KB CRYPTO flight did not make progress");
  }
  assert_eq!(got_200k, flight_200k);
  assert_eq!(s2.live_chunks(), 0);
  assert_eq!(s2.wait_len(Level::Handshake), 0);
  #[cfg(feature = "simulation")]
  {
    s2.check().unwrap();
    p2.check().unwrap();
  }
}

#[test]
fn reset_stream_after_stopped_recv_ended_validates_final_size_and_emits_no_event() {
  let limits = Limits::new().with_max_peer_bidi_streams(4);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let id = StreamId::new(0).unwrap();

  // Peer sends FIN at offset 10 before bytes 0..10 arrive -> final_size = Some(10), ready = 0.
  let fin = StreamFrame::new(id.get(), 10, &[], true).unwrap();
  s.receive(&fin, |_| 0).unwrap();
  assert!(s.stop(id, 7));

  // Subsequent STREAM frame marks recv_ended = true once stopped_locally && final_size.is_some().
  let body = StreamFrame::new(id.get(), 0, b"a", false).unwrap();
  s.receive(&body, |_| 0).unwrap();
  assert!(s.inspect_stream(id).unwrap().recv_ended);
  assert!(!s.stop(id, 8));
  let _ = drain_events(&mut s);

  // A mismatched final_size is still a protocol fault even after recv_ended.
  let bad_reset = ResetStreamFrame::new(id.get(), 9, 11).unwrap();
  assert_eq!(
    s.handle_reset_stream(&bad_reset),
    Err(TransportError::FinalSizeError)
  );

  // A matching RESET_STREAM is silently ignored and emits no Reset event.
  let reset = ResetStreamFrame::new(id.get(), 9, 10).unwrap();
  s.handle_reset_stream(&reset).unwrap();
  assert!(s.poll_event().is_none());
  #[cfg(feature = "simulation")]
  s.check().unwrap();
}

#[test]
fn consume_reports_receive_end_without_re_reading_and_takes_empty_end() {
  // Case A: 100 octets shown and left -> FIN alone arrives -> consume(100) ends
  // the receive half and reports ended() once.
  let limits = Limits::new().with_max_peer_bidi_streams(4);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Bidi).unwrap();
  s.receive(
    &StreamFrame::new(sid.get(), 0, &[0x11; 100], false).unwrap(),
    |p| {
      assert_eq!(p.octets.len(), 100);
      assert!(!p.end);
      0
    },
  )
  .unwrap();
  let p = s.read(sid).unwrap();
  assert_eq!(p.octets.len(), 100);
  assert!(!p.end);

  let mut calls = 0usize;
  s.receive(
    &StreamFrame::new(sid.get(), 100, &[], true).unwrap(),
    |_| {
      calls += 1;
      0
    },
  )
  .unwrap();
  assert_eq!(calls, 0);

  let c = s.consume(sid, 100);
  assert_eq!(c.octets(), 100);
  assert!(c.ended());
  assert!(s.read(sid).is_none());
  assert_eq!(s.consume(sid, 0), Consumed::ZERO);

  // Case B: 5,000 octets + FIN buffered across two 4 KiB blocks -> read() only
  // shows the first 4,096 with end == false -> consume(5_000) takes all 5,000
  // and reports ended() == true once.
  let sid2 = StreamId::from_parts(1, true, StreamDir::Bidi).unwrap();
  s.receive(
    &StreamFrame::new(sid2.get(), 0, &[0x22; 5_000], true).unwrap(),
    |_| 0,
  )
  .unwrap();
  let p2 = s.read(sid2).unwrap();
  assert_eq!(p2.octets.len(), 4_096);
  assert!(!p2.end);
  let c2 = s.consume(sid2, 5_000);
  assert_eq!(c2.octets(), 5_000);
  assert!(c2.ended());
  assert!(s.read(sid2).is_none());
  assert_eq!(s.consume(sid2, 0), Consumed::ZERO);

  // Case C: out-of-order FIN behind a gap, then gap closed leaving octets
  // unread; consuming the octets ends the receive half once.
  let sid3 = StreamId::from_parts(2, true, StreamDir::Bidi).unwrap();
  s.receive(
    &StreamFrame::new(sid3.get(), 0, &[0x33; 10], false).unwrap(),
    |_| 0,
  )
  .unwrap();
  assert_eq!(s.consume(sid3, 10), Consumed::new(10, false));
  let sid4 = StreamId::from_parts(3, true, StreamDir::Bidi).unwrap();
  s.receive(&StreamFrame::new(sid4.get(), 10, &[], true).unwrap(), |_| 0)
    .unwrap();
  s.receive(
    &StreamFrame::new(sid4.get(), 0, &[0x44; 10], false).unwrap(),
    |p| {
      assert_eq!(p.octets.len(), 10);
      assert!(p.end);
      0
    },
  )
  .unwrap();
  assert_eq!(s.consume(sid4, 10), Consumed::new(10, true));
  assert_eq!(s.consume(sid4, 0), Consumed::ZERO);

  // Empty FIN arriving while unread octets are buffered at offset 10..14.
  s.receive(
    &StreamFrame::new(sid3.get(), 10, &[0x55; 4], false).unwrap(),
    |_| 0,
  )
  .unwrap();
  s.receive(&StreamFrame::new(sid3.get(), 14, &[], true).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(s.consume(sid3, 4), Consumed::new(4, true));
  assert_eq!(s.consume(sid3, 0), Consumed::ZERO);

  // Case D: partial consume reports ended() == false, final consume reports
  // ended() == true once, and consume(0) before end returns Consumed::ZERO.
  let mut s2: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid5 = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  s2.receive(
    &StreamFrame::new(sid5.get(), 0, &[0x66; 8], false).unwrap(),
    |_| 0,
  )
  .unwrap();
  assert_eq!(s2.consume(sid5, 0), Consumed::ZERO);
  s2.receive(&StreamFrame::new(sid5.get(), 8, &[], true).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(s2.consume(sid5, 4), Consumed::new(4, false));
  assert_eq!(s2.consume(sid5, 4), Consumed::new(4, true));
  assert_eq!(s2.consume(sid5, 0), Consumed::ZERO);
}

fn pump_pair_once(
  src: &mut Streams<Vec<u8>, Global>,
  dst: &mut Streams<Vec<u8>, Global>,
  on: &mut impl FnMut(crate::stream::types::Piece<'_>) -> usize,
) -> bool {
  let mut buf = [0u8; 1_225];
  let mut items = Vec::new();
  let mut pos = src.write_control(&mut buf, |it| {
    items.push(it);
    true
  });
  pos += src.write_again(Level::Data, &mut buf[pos..], |it| {
    items.push(it);
    true
  });
  pos += src.write_new(Level::Data, &mut buf[pos..], |it| {
    items.push(it);
    true
  });
  if pos == 0 {
    return false;
  }
  let frames: Vec<Frame<'_>> = decode_payload(&buf[..pos])
    .expect("valid payload")
    .map(|r| r.expect("valid frame"))
    .collect();
  let mut need = crate::stream::Needed::default();
  for f in &frames {
    if let Frame::Stream(sf) = f {
      let sid = StreamId::new(sf.stream_id()).unwrap();
      dst
        .make_room(&mut need, sid, sf.offset(), sf.data().len())
        .unwrap();
    }
  }
  for f in frames {
    match f {
      Frame::Stream(sf) => dst.receive(&sf, &mut *on).unwrap(),
      Frame::MaxData(md) => dst.handle_max_data(&md),
      Frame::MaxStreamData(msd) => dst.handle_max_stream_data(&msd).unwrap(),
      Frame::MaxStreams(ms) => dst.handle_max_streams(&ms),
      _ => {}
    }
  }
  for it in items {
    src.settle(it, Fate::Acked);
  }
  #[cfg(feature = "simulation")]
  {
    src.check().unwrap();
    dst.check().unwrap();
  }
  true
}

#[test]
fn window_update_fires_when_highest_exhausts_stream_or_connection_window() {
  // Case A: single stream with 64 KiB window; 30,000 octets consumed (below
  // half-window threshold), then a 40,000-octet message buffered unread while
  // waiting for the full unit. Exhausting the 64 KiB stream window must push
  // MAX_STREAM_DATA for the owed 30,000 octets so the sender finishes.
  let ls = Limits::new()
    .with_stream_window(65_536)
    .with_connection_window(1 << 20);
  let lc = Limits::new()
    .with_stream_window(4 << 20)
    .with_connection_window(16 << 20);
  let mut c: Streams<Vec<u8>, Global> = Streams::new_in(true, lc, Global);
  let mut s: Streams<Vec<u8>, Global> = Streams::new_in(false, ls, Global);
  c.peer_limits(peer_limits_for(
    ls.connection_window(),
    ls.stream_window(),
    u64::from(ls.max_peer_bidi_streams()),
    u64::from(ls.max_peer_uni_streams()),
    None,
  ))
  .unwrap();
  s.peer_limits(peer_limits_for(
    lc.connection_window(),
    lc.stream_window(),
    u64::from(lc.max_peer_bidi_streams()),
    u64::from(lc.max_peer_uni_streams()),
    None,
  ))
  .unwrap();
  let sid = c.open(StreamDir::Bidi).unwrap();
  let first = 30_000usize;
  let unit = 40_000usize;
  let total = first + unit;
  let mut queued = 0usize;
  let mut want = first;
  loop {
    while queued < total {
      let room = c.send_room(sid).octets();
      if room == 0 {
        break;
      }
      let take = (room as usize).min(total - queued).min(16_384);
      c.send(sid, vec![0xaa; take]).unwrap();
      queued += take;
    }
    let mut moved = false;
    while pump_pair_once(&mut c, &mut s, &mut |p| {
      let t = p.octets.len().min(want);
      want -= t;
      t
    }) {
      moved = true;
    }
    while pump_pair_once(&mut s, &mut c, &mut |_| 0) {
      moved = true;
    }
    let snap = s.inspect_stream(sid).unwrap();
    if snap.recv_ready.saturating_sub(snap.recv_read) >= unit as u64 {
      let consumed = s.consume(sid, unit);
      assert_eq!(consumed, Consumed::new(unit, false));
      break;
    }
    assert!(
      moved,
      "single stream stalled with {} of {} octets queued",
      queued, total
    );
  }
  assert_eq!(queued, total);

  // Case B: connection window exhausted by four unread request streams after
  // an encoder stream consumed 30,000 octets (below threshold). A subsequent
  // 100-octet encoder update must not stall behind the owed connection credit.
  let ls2 = Limits::new();
  let lc2 = Limits::new()
    .with_stream_window(4 << 20)
    .with_connection_window(16 << 20);
  let mut c2: Streams<Vec<u8>, Global> = Streams::new_in(true, lc2, Global);
  let mut s2: Streams<Vec<u8>, Global> = Streams::new_in(false, ls2, Global);
  c2.peer_limits(peer_limits_for(
    ls2.connection_window(),
    ls2.stream_window(),
    u64::from(ls2.max_peer_bidi_streams()),
    u64::from(ls2.max_peer_uni_streams()),
    None,
  ))
  .unwrap();
  s2.peer_limits(peer_limits_for(
    lc2.connection_window(),
    lc2.stream_window(),
    u64::from(lc2.max_peer_bidi_streams()),
    u64::from(lc2.max_peer_uni_streams()),
    None,
  ))
  .unwrap();
  let enc = c2.open(StreamDir::Uni).unwrap();
  let reqs = [
    c2.open(StreamDir::Bidi).unwrap(),
    c2.open(StreamDir::Bidi).unwrap(),
    c2.open(StreamDir::Bidi).unwrap(),
    c2.open(StreamDir::Bidi).unwrap(),
  ];
  let mut enc_taken = 0usize;
  let feed = |c: &mut Streams<Vec<u8>, Global>,
              s: &mut Streams<Vec<u8>, Global>,
              targets: &mut [(StreamId, usize)],
              taken: &mut usize| {
    loop {
      for (id, left) in targets.iter_mut() {
        while *left > 0 {
          let room = c.send_room(*id).octets();
          if room == 0 {
            break;
          }
          let take = (room as usize).min(*left).min(16_384);
          c.send(*id, vec![0xbb; take]).unwrap();
          *left -= take;
        }
      }
      let mut moved = false;
      while pump_pair_once(c, s, &mut |p| {
        if p.stream == enc {
          *taken += p.octets.len();
          p.octets.len()
        } else {
          0
        }
      }) {
        moved = true;
      }
      while pump_pair_once(s, c, &mut |_| 0) {
        moved = true;
      }
      if !moved {
        break;
      }
    }
  };
  let mut phase1 = [(enc, 30_000)];
  feed(&mut c2, &mut s2, &mut phase1, &mut enc_taken);
  assert_eq!(enc_taken, 30_000);
  let mut phase2 = [
    (reqs[0], 520_000),
    (reqs[1], 520_000),
    (reqs[2], 520_000),
    (reqs[3], 520_000),
  ];
  feed(&mut c2, &mut s2, &mut phase2, &mut enc_taken);
  let mut phase3 = [(enc, 100)];
  feed(&mut c2, &mut s2, &mut phase3, &mut enc_taken);
  assert_eq!(phase3[0].1, 0);
  assert_eq!(enc_taken, 30_100);
}

#[test]
fn frame_fills_packet_and_equal_rank_turns_share_fairly() {
  // Single STREAM and single CRYPTO frame fill a 1,400-byte packet with zero
  // trailing room while splitting internal tracking items at 1,100 / 512.
  let lim_single = Limits::new()
    .with_max_send_octets(1 << 20)
    .with_max_crypto_octets(64 * 1024);
  let mut single: Streams<Vec<u8>, Global> = Streams::new_in(true, lim_single, Global);
  single
    .peer_limits(peer_limits_for(1 << 20, 1 << 20, 8, 8, None))
    .unwrap();
  let sid = single.open(StreamDir::Bidi).unwrap();
  single.send(sid, vec![0x5a; 10_000]).unwrap();
  let mut pkt = [0u8; 1_400];
  let mut s_items = Vec::new();
  let n_stream = single.write_new(Level::Data, &mut pkt, |it| {
    s_items.push(it);
    true
  });
  assert_eq!(n_stream, 1_400, "single STREAM frame must fill the packet");
  assert_eq!(
    s_items.len(),
    2,
    "1,396 octets splits into 1,100 + 296 items"
  );
  let frames: Vec<Frame<'_>> = decode_payload(&pkt[..n_stream])
    .unwrap()
    .map(|r| r.unwrap())
    .collect();
  assert_eq!(frames.len(), 1);
  match frames[0] {
    Frame::Stream(sf) => assert_eq!(sf.data().len(), 1_396),
    other => panic!("expected STREAM frame, got {other:?}"),
  }

  single
    .write_crypto(Level::Handshake, vec![0x3c; 4_096])
    .unwrap();
  let mut c_items = Vec::new();
  let n_crypto = single.write_new(Level::Handshake, &mut pkt, |it| {
    c_items.push(it);
    true
  });
  assert_eq!(n_crypto, 1_400, "single CRYPTO frame must fill the packet");
  assert_eq!(
    c_items.len(),
    3,
    "1,396 CRYPTO octets splits into 512 + 512 + 372 items"
  );

  // Two and four equal-rank streams taking turns get equal shares across
  // 1-RTT datagram sizes from 1,200 to 1,472 and CID lengths 0, 8, 20.
  let sizes: Vec<usize> = if cfg!(miri) {
    vec![1_200, 1_252, 1_350, 1_452, 1_472]
  } else {
    (1_200usize..=1_472).collect()
  };
  let packets = if cfg!(miri) { 8usize } else { 16usize };
  let lim_fair = Limits::new()
    .with_max_send_octets(1 << 20)
    .with_max_chunks(1_024)
    .with_max_items(1_024);
  for n_streams in [2usize, 4usize] {
    for cid_len in [0usize, 8, 20] {
      for &dgram in &sizes {
        let room = dgram - 1 - cid_len - 2 - 16;
        let mut s: Streams<Vec<u8>, Global> = Streams::new_in(true, lim_fair, Global);
        s.peer_limits(peer_limits_for(
          crate::varint::MAX,
          crate::varint::MAX,
          16,
          16,
          None,
        ))
        .unwrap();
        let mut ids = Vec::with_capacity(n_streams);
        for _ in 0..n_streams {
          let id = s.open(StreamDir::Bidi).unwrap();
          s.send(id, vec![0x11; 32 * 1024]).unwrap();
          ids.push(id);
        }
        let mut got = vec![0usize; n_streams];
        let mut buf = vec![0u8; room];
        for _ in 0..packets {
          let mut items = Vec::new();
          let n = s.write_new(Level::Data, &mut buf, |it| {
            items.push(it);
            true
          });
          assert_eq!(n, room, "packet of room {room} left unused trailing space");
          for res in decode_payload(&buf[..n]).unwrap() {
            match res.unwrap() {
              Frame::Stream(sf) => {
                let idx = ids
                  .iter()
                  .position(|id| id.get() == sf.stream_id())
                  .unwrap();
                got[idx] += sf.data().len();
              }
              other => panic!("unexpected frame {other:?}"),
            }
          }
          for it in items {
            s.settle(it, Fate::Acked);
          }
        }
        let total: usize = got.iter().sum();
        let expected = total / n_streams;
        for (idx, &bytes) in got.iter().enumerate() {
          let diff = bytes.abs_diff(expected);
          assert!(
            diff <= expected / 50,
            "unfair share for n={n_streams} dgram={dgram} cid={cid_len} stream {idx}: got {bytes}, expected ~{expected}"
          );
        }
      }
    }
  }
}

#[test]
fn receive_without_room_for_octets_returns_internal_error() {
  let limits = Limits::new();
  let mut s: Streams<Vec<u8>, Global> = Streams::new_in(false, limits, Global);
  s.peer_limits(peer_limits_for(1 << 30, 1 << 30, 100, 8, None))
    .unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Bidi).unwrap();

  // Room made for the stream slot alone, not for buffered octets.
  let mut needed = Needed::default();
  s.make_room_peer_stream(&mut needed, sid).unwrap();
  let err = s
    .receive(
      &StreamFrame::new(sid.get(), 0, &[0xaa; 1_000], false).unwrap(),
      |_| 0,
    )
    .unwrap_err();
  assert_eq!(err, TransportError::InternalError);

  // Out-of-order stream frame without make_room also returns InternalError.
  let err_ooo = s
    .receive(
      &StreamFrame::new(sid.get(), 2_000, &[0xbb; 100], false).unwrap(),
      |_| 0,
    )
    .unwrap_err();
  assert_eq!(err_ooo, TransportError::InternalError);

  // CRYPTO frame left untaken without make_room_crypto also returns InternalError.
  let err_crypto = s
    .receive_crypto(
      Level::Initial,
      &CryptoFrame::new(0, &[0xcc; 200]).unwrap(),
      |_| 0,
    )
    .unwrap_err();
  assert_eq!(err_crypto, TransportError::InternalError);
}

#[test]
fn send_room_closed_for_unknown_finished_reset_and_stopped_streams() {
  let limits = Limits::new()
    .with_max_local_bidi_streams(8)
    .with_max_peer_uni_streams(4);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  s.peer_limits(peer_limits_for(65_536, 16_384, 8, 4, None))
    .unwrap();

  // 1. Unknown stream: closed, zero octets, held == None, no event armed.
  let unknown = StreamId::from_parts(7, true, StreamDir::Bidi).unwrap();
  let r_unknown = s.send_room(unknown);
  assert_eq!(r_unknown.octets(), 0);
  assert_eq!(r_unknown.held(), None);
  assert!(r_unknown.is_closed());
  assert!(r_unknown.is_empty());

  // 2. Finished stream: closed after finish().
  let finished = s.open(StreamDir::Bidi).unwrap();
  assert!(!s.send_room(finished).is_closed());
  s.finish(finished).unwrap();
  let r_finished = s.send_room(finished);
  assert_eq!(r_finished.octets(), 0);
  assert_eq!(r_finished.held(), None);
  assert!(r_finished.is_closed());
  assert!(r_finished.is_empty());

  // 3. Reset stream: closed after local reset().
  let reset = s.open(StreamDir::Bidi).unwrap();
  assert!(s.reset(reset, 0x10));
  let r_reset = s.send_room(reset);
  assert_eq!(r_reset.octets(), 0);
  assert_eq!(r_reset.held(), None);
  assert!(r_reset.is_closed());
  assert!(r_reset.is_empty());

  // 4. Stopped stream: closed after peer STOP_SENDING.
  let stopped = s.open(StreamDir::Bidi).unwrap();
  s.handle_stop_sending(&StopSendingFrame::new(stopped.get(), 0x20).unwrap())
    .unwrap();
  let r_stopped = s.send_room(stopped);
  assert_eq!(r_stopped.octets(), 0);
  assert_eq!(r_stopped.held(), None);
  assert!(r_stopped.is_closed());
  assert!(r_stopped.is_empty());

  // Also verify receive-only peer uni stream reports closed.
  let peer_uni = StreamId::from_parts(0, false, StreamDir::Uni).unwrap();
  s.receive(
    &StreamFrame::new(peer_uni.get(), 0, b"hi", false).unwrap(),
    |p| p.octets.len(),
  )
  .unwrap();
  let r_peer_uni = s.send_room(peer_uni);
  assert_eq!(r_peer_uni.octets(), 0);
  assert_eq!(r_peer_uni.held(), None);
  assert!(r_peer_uni.is_closed());

  // Raising peer limits later must not fire StreamRoom for any closed stream.
  let _ = drain_events(&mut s);
  s.peer_limits(peer_limits_for(131_072, 32_768, 16, 8, None))
    .unwrap();
  assert!(drain_events(&mut s).is_empty());
}

#[test]
fn peer_limits_walks_live_streams_not_configured_cap() {
  // With u32::MAX configured stream limits, calling peer_limits twice
  // (remembered early-data parameters then handshake parameters) must finish
  // immediately in O(live) and still wake every blocked live stream.
  let limits = Limits::new()
    .with_max_local_bidi_streams(u32::MAX)
    .with_max_local_uni_streams(u32::MAX)
    .with_max_peer_bidi_streams(u32::MAX);
  let mut s: Streams<Vec<u8>, Global> = Streams::new_in(true, limits, Global);
  s.peer_limits(peer_limits_for(65_536, 0, 8, 8, None))
    .unwrap();
  let b0 = s.open(StreamDir::Bidi).unwrap();
  let b1 = s.open(StreamDir::Bidi).unwrap();
  let u0 = s.open(StreamDir::Uni).unwrap();
  assert_eq!(s.send_room(b0).held(), Some(Held::Stream));
  assert_eq!(s.send_room(b1).held(), Some(Held::Stream));
  assert_eq!(s.send_room(u0).held(), Some(Held::Stream));

  s.peer_limits(peer_limits_for(65_536, 4_096, 8, 8, None))
    .unwrap();
  let events = drain_events(&mut s);
  assert_eq!(
    events,
    vec![
      StreamEvent::StreamRoom {
        stream: b0,
        number: None,
      },
      StreamEvent::StreamRoom {
        stream: b1,
        number: None,
      },
      StreamEvent::StreamRoom {
        stream: u0,
        number: None,
      },
    ]
  );
  #[cfg(feature = "simulation")]
  s.check().unwrap();
}

#[test]
fn stop_sending_after_fin_acked_while_earlier_octets_unacked_resets_stream() {
  let limits = Limits::new().with_max_local_bidi_streams(4);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  s.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = s.open(StreamDir::Bidi).unwrap();
  s.attach(id, 42);
  s.send(id, vec![0xab; 2_000]).unwrap();
  s.finish(id).unwrap();

  // Packet 1 carries [0..1_100); packet 2 carries [1_100..2_000) + FIN.
  let mut items1 = Vec::new();
  let mut out1 = [0u8; 1_104];
  assert!(
    s.write_new(Level::Data, &mut out1, |it| {
      items1.push(it);
      true
    }) > 0
  );
  let mut items2 = Vec::new();
  let mut out2 = [0u8; 1_106];
  assert!(
    s.write_new(Level::Data, &mut out2, |it| {
      items2.push(it);
      true
    }) > 0
  );
  assert!(matches!(items2.last(), Some(Item::End(_))));

  // Acknowledge packet 2 (including FIN) while packet 1's octets remain open.
  for &it in &items2 {
    s.settle(it, Fate::Acked);
  }
  assert!(drain_events(&mut s).is_empty());

  // STOP_SENDING arrives: send_ended is still false, so RESET_STREAM must go
  // out and Stopped must fire for the application.
  s.handle_stop_sending(&StopSendingFrame::new(id.get(), 0x77).unwrap())
    .unwrap();
  assert_eq!(
    drain_events(&mut s),
    vec![StreamEvent::Stopped {
      stream: id,
      number: Some(42),
      code: 0x77,
    }]
  );
  let mut ctrl = [0u8; 64];
  let mut ctrl_items = Vec::new();
  let n = s.write_control(&mut ctrl, |it| {
    ctrl_items.push(it);
    true
  });
  let frames: Vec<Frame<'_>> = decode_payload(&ctrl[..n])
    .unwrap()
    .map(|r| r.unwrap())
    .collect();
  assert_eq!(
    frames,
    vec![Frame::ResetStream(
      ResetStreamFrame::new(id.get(), 0x77, 2_000).unwrap()
    )]
  );

  // Losing packet 1's octets after STOP_SENDING must not retransmit them.
  for &it in &items1 {
    s.settle(it, Fate::Lost);
  }
  assert!(!s.has_waiting(Level::Data));
  for &it in &ctrl_items {
    s.settle(it, Fate::Acked);
  }
  assert_eq!(s.live_chunks(), 0);
  #[cfg(feature = "simulation")]
  s.check().unwrap();
}

#[test]
fn ensure_places_grows_when_more_than_half_live_and_squeezes_when_half_empty() {
  use crate::stream::store::StreamStore;

  // Case A: list length 8 with 7 live streams and 1 interior tombstone
  // (live * 2 = 14 > 8): ensure_places(1) must grow rather than squeeze.
  let mut store: StreamStore<u32, Global> = StreamStore::new_in(32, Global);
  for i in 0u64..8 {
    let id = StreamId::from_parts(i, true, StreamDir::Bidi).unwrap();
    assert!(store.has_place());
    assert!(store.insert(id, i as u32).is_some());
  }
  assert_eq!(store.list_len(), 8);
  assert_eq!(store.list_back(), 8);
  assert!(
    store
      .remove(StreamId::from_parts(4, true, StreamDir::Bidi).unwrap())
      .is_some()
  );
  assert_eq!(store.live(), 7);
  store.ensure_places(1).unwrap();
  assert!(
    store.list_len() > 8,
    "ensure_places must grow when list is more than half live"
  );
  assert_eq!(
    store.list_back(),
    8,
    "ensure_places must not squeeze when list is more than half live"
  );

  // Case B: list length 8 with 4 live streams and 4 interior tombstones
  // (live * 2 = 8 <= 8, live + 1 <= 8): ensure_places(1) must squeeze in place.
  let mut half: StreamStore<u32, Global> = StreamStore::new_in(32, Global);
  for i in 0u64..8 {
    let id = StreamId::from_parts(i, true, StreamDir::Bidi).unwrap();
    assert!(half.has_place());
    assert!(half.insert(id, i as u32).is_some());
  }
  for i in [1u64, 3, 5, 6] {
    assert!(
      half
        .remove(StreamId::from_parts(i, true, StreamDir::Bidi).unwrap())
        .is_some()
    );
  }
  assert_eq!(half.live(), 4);
  assert_eq!(half.list_len(), 8);
  assert_eq!(half.list_back(), 8);
  half.ensure_places(1).unwrap();
  assert_eq!(
    half.list_len(),
    8,
    "ensure_places must squeeze in place when half-empty"
  );
  assert_eq!(half.list_back(), 4);
}

#[test]
fn recv_pool_reuses_empty_rows_and_free_all_wraps_from_row_head() {
  // Small 16 KiB window -> row_len = 6 slots, easy to wrap row_head across
  // multiple blocks before freeing via stop() and reusing the same row.
  let limits = Limits::new()
    .with_max_peer_bidi_streams(4)
    .with_stream_window(16_384)
    .with_connection_window(65_536);
  let mut s: Streams<Vec<u8>, Global> = Streams::new_in(false, limits, Global);
  let s0 = StreamId::from_parts(0, true, StreamDir::Bidi).unwrap();
  let s1 = StreamId::from_parts(1, true, StreamDir::Bidi).unwrap();

  // Seed an out-of-order block at block 1 (+10 gap) so the row stays live,
  // then advance read across 5 blocks (20 KiB) so row_head wraps to slot 5
  // with blocks stored at slots 5 and 0 before free_all runs via stop().
  let mut seed_need = crate::stream::Needed::default();
  s.make_room(&mut seed_need, s0, 4_096 + 10, 10).unwrap();
  s.receive(
    &StreamFrame::new(s0.get(), 4_096 + 10, &[0xdd; 10], false).unwrap(),
    |_| 0,
  )
  .unwrap();
  for i in 0u64..5 {
    let off = i * 4_096;
    let mut need = crate::stream::Needed::default();
    s.make_room(&mut need, s0, off + 8_192 + 10, 10).unwrap();
    s.make_room(&mut need, s0, off, 4_096).unwrap();
    s.receive(
      &StreamFrame::new(s0.get(), off + 8_192 + 10, &[i as u8; 10], false).unwrap(),
      |_| 0,
    )
    .unwrap();
    s.receive(
      &StreamFrame::new(s0.get(), off, &[0xaa; 4_096], false).unwrap(),
      |p| p.octets.len(),
    )
    .unwrap();
  }
  assert_eq!(s.live_rows(), 1);
  assert_eq!(s.live_stream_blocks(), 2);
  assert_eq!(s.recv_rows_capacity(), 1);
  assert!(s.stop(s0, 0x33));
  assert_eq!(s.live_rows(), 0);
  assert_eq!(s.live_stream_blocks(), 0);
  #[cfg(feature = "simulation")]
  s.check().unwrap();

  // Reuse the freed row on stream s1 without growing row capacity; verify exact
  // out-of-order reassembly across the reused row.
  let mut need2 = crate::stream::Needed::default();
  s.make_room(&mut need2, s1, 4_096, 300).unwrap();
  s.receive(
    &StreamFrame::new(s1.get(), 4_096, &[0x77; 300], true).unwrap(),
    |_| 0,
  )
  .unwrap();
  assert_eq!(s.live_rows(), 1);
  assert_eq!(s.recv_rows_capacity(), 1);
  let mut need3 = crate::stream::Needed::default();
  s.make_room(&mut need3, s1, 0, 4_096).unwrap();
  let mut got = Vec::new();
  let mut ended = false;
  s.receive(
    &StreamFrame::new(s1.get(), 0, &[0x55; 4_096], false).unwrap(),
    |p| {
      got.extend_from_slice(p.octets);
      ended |= p.end;
      p.octets.len()
    },
  )
  .unwrap();
  assert_eq!(got.len(), 4_396);
  assert!(ended);
  assert_eq!(&got[..4_096], &[0x55; 4_096][..]);
  assert_eq!(&got[4_096..], &[0x77; 300][..]);
  assert_eq!(s.live_rows(), 0);
  assert_eq!(s.live_stream_blocks(), 0);
  #[cfg(feature = "simulation")]
  s.check().unwrap();
}

#[test]
fn has_new_reflects_item_budget_and_allows_front_end_only_stream() {
  // 1. Data stream item budget (64): once all 64 live items are in use,
  //    has_new(Data) becomes false even with unsent octets remaining, EXCEPT
  //    when the front stream in rank order has only its End left.
  let limits = Limits::new()
    .with_max_items(64)
    .with_max_send_octets(256 * 1024)
    .with_max_crypto_octets(256 * 1024);
  let mut s: Streams<Vec<u8>, Global> = Streams::new_in(true, limits, Global);
  s.peer_limits(peer_limits_for(256 * 1024, 256 * 1024, 8, 8, None))
    .unwrap();
  let data_stream = s.open(StreamDir::Bidi).unwrap();
  s.send(data_stream, vec![0xaa; 65 * 1_100]).unwrap();
  assert!(s.has_new(Level::Data));

  let mut items = Vec::new();
  let mut pkt = [0u8; 1_200];
  while s.has_new(Level::Data) {
    let n = s.write_new(Level::Data, &mut pkt, |it| {
      items.push(it);
      true
    });
    assert!(n > 0, "has_new was true yet write_new wrote 0");
  }
  assert_eq!(items.len(), 64);
  assert_eq!(s.live_data_items(), 64);
  assert!(!s.has_new(Level::Data));
  assert_eq!(s.write_new(Level::Data, &mut pkt, |_| true), 0);

  // An End-only stream placed ahead of the blocked stream needs no item budget.
  let fin_only = s.open(StreamDir::Bidi).unwrap();
  s.set_rank(fin_only, crate::Rank::HIGHEST, false);
  s.finish(fin_only).unwrap();
  assert!(s.has_new(Level::Data));
  let mut end_items = Vec::new();
  let n_end = s.write_new(Level::Data, &mut pkt, |it| {
    end_items.push(it);
    true
  });
  assert!(n_end > 0);
  assert_eq!(end_items.len(), 1);
  assert!(matches!(end_items[0], Item::End(_)));
  assert!(!s.has_new(Level::Data));

  // Acknowledging one data item re-opens the budget and restores has_new.
  s.settle(items[0], Fate::Acked);
  assert!(s.has_new(Level::Data));

  // 2. CRYPTO item budget (HANDSHAKE_MAX_ITEMS = 256): has_new(Handshake)
  //    turns false once all 256 items are in use and returns true on ack.
  s.write_crypto(Level::Handshake, vec![0xbb; 257 * 512])
    .unwrap();
  let mut crypto_items = Vec::new();
  let mut cbuf = [0u8; 530];
  let mut off = 0u64;
  while s.has_new(Level::Handshake) {
    let room = 1 + crate::varint::len_of(off) + 2 + 512;
    let n = s.write_new(Level::Handshake, &mut cbuf[..room], |it| {
      crypto_items.push(it);
      true
    });
    assert!(n > 0, "has_new(Handshake) was true yet write_new wrote 0");
    off += 512;
  }
  assert_eq!(crypto_items.len(), 256);
  assert!(!s.has_new(Level::Handshake));
  assert_eq!(s.write_new(Level::Handshake, &mut cbuf, |_| true), 0);
  s.settle(crypto_items[0], Fate::Acked);
  assert!(s.has_new(Level::Handshake));
}

#[test]
fn max_streams_fires_below_quarter_when_peer_exhausts_advertised_limit() {
  // Ordering A: peer exhausts all 8 uni streams first (quarter threshold = 2),
  // then 1 stream finishes and is released -> MAX_STREAMS(9) must go out at once.
  let limits = Limits::new().with_max_peer_uni_streams(8);
  let mut s1: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  for i in 0u64..8 {
    let sid = StreamId::from_parts(i, true, StreamDir::Uni).unwrap();
    s1.receive(
      &StreamFrame::new(sid.get(), 0, b"x", i == 0).unwrap(),
      |p| p.octets.len(),
    )
    .unwrap();
  }
  assert_eq!(s1.peer_advertised_streams(StreamDir::Uni), 8);
  assert!(!s1.has_control());
  let first = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  assert!(s1.release(first));
  assert_eq!(s1.peer_advertised_streams(StreamDir::Uni), 9);
  assert!(s1.has_control());
  let mut ctrl = [0u8; 32];
  let n = s1.write_control(&mut ctrl, |_| true);
  let frames: Vec<Frame<'_>> = decode_payload(&ctrl[..n])
    .unwrap()
    .map(|r| r.unwrap())
    .collect();
  assert_eq!(
    frames,
    vec![Frame::MaxStreams(
      MaxStreamsFrame::new(StreamDir::Uni, 9).unwrap()
    )]
  );
  #[cfg(feature = "simulation")]
  s1.check().unwrap();

  // Ordering B: 1 stream finishes and is released while 7 stream numbers remain
  // (below quarter = 2, so MAX_STREAMS waits), then peer opens streams 1..=7
  // exhausting the advertised limit -> MAX_STREAMS(9) fires immediately on open.
  let mut s2: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  s2.receive(
    &StreamFrame::new(first.get(), 0, b"x", true).unwrap(),
    |p| p.octets.len(),
  )
  .unwrap();
  assert!(s2.release(first));
  assert_eq!(s2.peer_advertised_streams(StreamDir::Uni), 8);
  assert!(!s2.has_control());
  for i in 1u64..8 {
    let sid = StreamId::from_parts(i, true, StreamDir::Uni).unwrap();
    s2.receive(&StreamFrame::new(sid.get(), 0, b"x", false).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  }
  assert_eq!(s2.peer_advertised_streams(StreamDir::Uni), 9);
  assert!(s2.has_control());
  let n2 = s2.write_control(&mut ctrl, |_| true);
  let frames2: Vec<Frame<'_>> = decode_payload(&ctrl[..n2])
    .unwrap()
    .map(|r| r.unwrap())
    .collect();
  assert_eq!(
    frames2,
    vec![Frame::MaxStreams(
      MaxStreamsFrame::new(StreamDir::Uni, 9).unwrap()
    )]
  );
  #[cfg(feature = "simulation")]
  s2.check().unwrap();
}
