//! Targeted tests covering documented promises and RFC 9000 / 9221 rules across
//! `stream` (`Streams`, `PeerLimits`, `DatagramQueue`, `RecvPool`, `ControlRing`,
//! `CRYPTO` streams) not held by existing suites, plus witness tests for
//! unmended production faults.

use std::{alloc::Global, vec, vec::Vec};

use crate::{
  Held, NoMemory, TransportError,
  frame::{
    CryptoFrame, Frame, MAX_STREAMS_LIMIT, MaxDataFrame, MaxStreamDataFrame, MaxStreamsFrame,
    ResetStreamFrame, StopSendingFrame, StreamDataBlockedFrame, StreamDir, StreamFrame,
    decode_payload,
  },
  limits::Limits,
  recovery::Fate,
  stream::{
    Needed, Streams,
    send::{CRYPTO_CHUNK_CAP, MAX_CRYPTO_ITEM_LEN},
    types::{
      CryptoError, DatagramError, Item, Level, OpenError, PeerLimits, SendError, SendRoom,
      StreamEvent, StreamId,
    },
  },
  transport_params::TransportParameters,
  varint,
};

use super::peer_limits_for;

fn drain_events(s: &mut Streams<Vec<u8>, Global>) -> Vec<StreamEvent> {
  let mut out = Vec::new();
  while let Some(e) = s.poll_event() {
    out.push(e);
  }
  out
}

// ── Fault witnesses (unmended in `src/`) ─────────────────────────────────────

#[test]
fn fault_witness_crypto_lost_items_past_handshake_cap_dropped() {
  let mut s: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  // 257 * 512 bytes exceeds `HANDSHAKE_MAX_ITEMS` (256) slices once framed.
  let total = 257 * MAX_CRYPTO_ITEM_LEN;
  s.write_crypto(Level::Handshake, vec![0xaa; total]).unwrap();

  let mut items = Vec::new();
  let mut out = [0u8; 530];
  loop {
    let n = s.write_new(Level::Handshake, &mut out, |it| {
      items.push(it);
      true
    });
    if n == 0 {
      break;
    }
  }
  assert_eq!(items.len(), 257);

  // Witness: `wait[Handshake]` caps at 256 and `settle` discards the 257th lost
  // item silently, leaking the chunk and losing 512 bytes permanently.
  for &it in &items {
    s.settle(it, Fate::Lost);
  }
  assert_eq!(s.wait_len(Level::Handshake), 256);

  let mut resent = Vec::new();
  let mut big_out = [0u8; 1_200];
  loop {
    let n = s.write_again(Level::Handshake, &mut big_out, |it| {
      resent.push(it);
      true
    });
    if n == 0 {
      break;
    }
  }
  assert_eq!(resent.len(), 256);
  for &it in &resent {
    s.settle(it, Fate::Acked);
  }
  assert_eq!(s.live_chunks(), 1);
}

#[test]
fn fault_witness_reset_stream_fires_event_after_stopped_recv_ended() {
  let limits = Limits::new().with_max_peer_bidi_streams(4);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Bidi).unwrap();

  // Out-of-order FIN makes `final_size = Some(10)` while `ready == 0`.
  s.receive(&StreamFrame::new(sid.get(), 10, &[], true).unwrap(), |_| 0)
    .unwrap();
  assert!(s.stop(sid, 7));
  // Next STREAM frame ends receive half (`recv_ended = true`) with `ready` still 0.
  s.receive(&StreamFrame::new(sid.get(), 0, b"a", false).unwrap(), |_| 0)
    .unwrap();
  assert!(s.inspect_stream(sid).unwrap().recv_ended);
  assert!(!s.stop(sid, 8));
  let _ = drain_events(&mut s);

  // Witness: `handle_reset_stream` checks `ready >= fs` without checking
  // `recv_ended`, emitting a late `StreamEvent::Reset` on an already-ended half.
  s.handle_reset_stream(&ResetStreamFrame::new(sid.get(), 9, 10).unwrap())
    .unwrap();
  assert_eq!(
    drain_events(&mut s),
    vec![StreamEvent::Reset {
      stream: sid,
      number: None,
      code: 9,
    }]
  );
}

// ── PeerLimits extraction & exhaustive monotonicity ──────────────────────────

#[test]
fn peer_limits_from_transport_params_and_all_seven_monotonicity_checks() {
  let tp = TransportParameters::default()
    .with_initial_max_data(10_000)
    .unwrap()
    .with_initial_max_stream_data_bidi_local(2_000)
    .unwrap()
    .with_initial_max_stream_data_bidi_remote(3_000)
    .unwrap()
    .with_initial_max_stream_data_uni(4_000)
    .unwrap()
    .with_initial_max_streams_bidi(12)
    .unwrap()
    .with_initial_max_streams_uni(7)
    .unwrap()
    .with_max_datagram_frame_size(Some(1_200))
    .unwrap();
  let pl = PeerLimits::from_transport_params(&tp);
  assert_eq!(pl.initial_max_data, 10_000);
  assert_eq!(pl.initial_max_stream_data_bidi_local, 2_000);
  assert_eq!(pl.initial_max_stream_data_bidi_remote, 3_000);
  assert_eq!(pl.initial_max_stream_data_uni, 4_000);
  assert_eq!(pl.initial_max_streams_bidi, 12);
  assert_eq!(pl.initial_max_streams_uni, 7);
  assert_eq!(pl.max_datagram_frame_size, Some(1_200));

  let limits = Limits::new()
    .with_max_local_bidi_streams(4)
    .with_max_local_uni_streams(4)
    .with_max_peer_bidi_streams(4);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  let base = PeerLimits {
    initial_max_data: 1_000,
    initial_max_stream_data_bidi_local: 200,
    initial_max_stream_data_bidi_remote: 300,
    initial_max_stream_data_uni: 400,
    initial_max_streams_bidi: 1,
    initial_max_streams_uni: 1,
    max_datagram_frame_size: Some(500),
  };
  s.peer_limits(base).unwrap();

  // Shrinking each of the 7 remembered parameters fails with PROTOCOL_VIOLATION.
  let shrink_cases = [
    PeerLimits {
      initial_max_data: 999,
      ..base
    },
    PeerLimits {
      initial_max_stream_data_bidi_local: 199,
      ..base
    },
    PeerLimits {
      initial_max_stream_data_bidi_remote: 299,
      ..base
    },
    PeerLimits {
      initial_max_stream_data_uni: 399,
      ..base
    },
    PeerLimits {
      initial_max_streams_bidi: 0,
      ..base
    },
    PeerLimits {
      initial_max_streams_uni: 0,
      ..base
    },
    PeerLimits {
      max_datagram_frame_size: Some(499),
      ..base
    },
    PeerLimits {
      max_datagram_frame_size: None,
      ..base
    },
  ];
  for bad in shrink_cases {
    assert_eq!(s.peer_limits(bad), Err(TransportError::ProtocolViolation));
  }

  // `max_datagram_frame_size`: `Some(0) -> None` and `None -> Some(0)` are both allowed.
  let mut s0: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  s0.peer_limits(PeerLimits {
    max_datagram_frame_size: Some(0),
    ..base
  })
  .unwrap();
  s0.peer_limits(PeerLimits {
    max_datagram_frame_size: None,
    ..base
  })
  .unwrap();
  s0.peer_limits(PeerLimits {
    max_datagram_frame_size: Some(0),
    ..base
  })
  .unwrap();

  // Growing `peer_limits` wakes blocked `Room`, `Streams(Bidi)`, `Streams(Uni)`,
  // `LocalUni`, and `PeerBidi` send windows.
  let lu = s.open(StreamDir::Uni).unwrap();
  let lb = s.open(StreamDir::Bidi).unwrap();
  let pb = StreamId::from_parts(0, false, StreamDir::Bidi).unwrap();
  s.receive(&StreamFrame::new(pb.get(), 0, b"hi", false).unwrap(), |p| {
    p.octets.len()
  })
  .unwrap();
  let _ = drain_events(&mut s);

  // Exhaust local stream credits and stream/connection windows to arm all waiters.
  assert_eq!(s.open(StreamDir::Bidi), Err(OpenError::PeerLimit));
  assert_eq!(s.open(StreamDir::Uni), Err(OpenError::PeerLimit));
  s.send(lu, vec![1u8; 400]).unwrap();
  assert_eq!(s.send_room(lu), SendRoom::blocked(Held::Stream));
  s.send(pb, vec![2u8; 200]).unwrap();
  assert_eq!(s.send_room(pb), SendRoom::blocked(Held::Stream));
  s.send(lb, vec![3u8; 300]).unwrap();
  assert_eq!(s.send_room(lb), SendRoom::blocked(Held::Stream));
  // Raise lb's stream limit via MAX_STREAM_DATA so conn window (1000) is exhausted next.
  s.handle_max_stream_data(&MaxStreamDataFrame::new(lb.get(), 500).unwrap())
    .unwrap();
  let _ = drain_events(&mut s);
  s.send(lb, vec![4u8; 100]).unwrap(); // conn_send_used == 1000 == peer_max_data
  assert_eq!(s.send_room(lb), SendRoom::blocked(Held::Connection));

  // Growing all limits wakes Room, Streams(Bidi), Streams(Uni), and StreamRoom for lu & pb.
  s.peer_limits(PeerLimits {
    initial_max_data: 4_000,
    initial_max_stream_data_bidi_local: 1_000,
    initial_max_stream_data_bidi_remote: 1_000,
    initial_max_stream_data_uni: 1_000,
    initial_max_streams_bidi: 4,
    initial_max_streams_uni: 4,
    max_datagram_frame_size: Some(1_000),
  })
  .unwrap();
  let evts = drain_events(&mut s);
  assert!(evts.contains(&StreamEvent::Room));
  assert!(evts.contains(&StreamEvent::Streams(StreamDir::Bidi)));
  assert!(evts.contains(&StreamEvent::Streams(StreamDir::Uni)));
  assert!(evts.contains(&StreamEvent::StreamRoom {
    stream: lu,
    number: None,
  }));
  assert!(evts.contains(&StreamEvent::StreamRoom {
    stream: pb,
    number: None,
  }));
}

// ── Inbound frame state-error, implicit-open & RFC 9000 §3.5 / §19 rules ─────

#[test]
fn inbound_control_frames_implicit_open_state_errors_and_idempotency() {
  let limits = Limits::new()
    .with_max_local_bidi_streams(4)
    .with_max_local_uni_streams(4)
    .with_max_peer_bidi_streams(6)
    .with_max_peer_uni_streams(6)
    .with_stream_window(500)
    .with_connection_window(800);
  let mut c: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  c.peer_limits(peer_limits_for(8_000, 4_000, 4, 4, None))
    .unwrap();

  let local_uni = c.open(StreamDir::Uni).unwrap();
  let unopened_local_bidi = StreamId::from_parts(0, true, StreamDir::Bidi).unwrap();
  let over_peer_bidi = StreamId::from_parts(6, false, StreamDir::Bidi).unwrap();
  let over_peer_uni = StreamId::from_parts(6, false, StreamDir::Uni).unwrap();

  // RESET_STREAM state/limit/final-size/flow-control errors.
  assert_eq!(
    c.handle_reset_stream(&ResetStreamFrame::new(local_uni.get(), 1, 0).unwrap()),
    Err(TransportError::StreamStateError)
  );
  assert_eq!(
    c.handle_reset_stream(&ResetStreamFrame::new(unopened_local_bidi.get(), 1, 0).unwrap()),
    Err(TransportError::StreamStateError)
  );
  assert_eq!(
    c.handle_reset_stream(&ResetStreamFrame::new(over_peer_uni.get(), 1, 0).unwrap()),
    Err(TransportError::StreamLimitError)
  );
  // RESET_STREAM implicitly opens peer-uni index 0 and 1.
  let pu0 = StreamId::from_parts(0, false, StreamDir::Uni).unwrap();
  let pu1 = StreamId::from_parts(1, false, StreamDir::Uni).unwrap();
  c.handle_reset_stream(&ResetStreamFrame::new(pu1.get(), 5, 100).unwrap())
    .unwrap();
  let evts = drain_events(&mut c);
  assert!(evts.contains(&StreamEvent::Opened {
    stream: pu0,
    number: None,
  }));
  assert!(evts.contains(&StreamEvent::Opened {
    stream: pu1,
    number: None,
  }));
  assert!(evts.contains(&StreamEvent::Reset {
    stream: pu1,
    number: None,
    code: 5,
  }));
  // Duplicate RESET_STREAM with same final_size is ignored; different final_size -> FINAL_SIZE_ERROR.
  c.handle_reset_stream(&ResetStreamFrame::new(pu1.get(), 99, 100).unwrap())
    .unwrap();
  assert!(drain_events(&mut c).is_empty());
  assert_eq!(
    c.handle_reset_stream(&ResetStreamFrame::new(pu1.get(), 5, 101).unwrap()),
    Err(TransportError::FinalSizeError)
  );
  // RESET_STREAM exceeding per-stream window (501 > 500) -> FLOW_CONTROL_ERROR.
  assert_eq!(
    c.handle_reset_stream(&ResetStreamFrame::new(pu0.get(), 1, 501).unwrap()),
    Err(TransportError::FlowControlError)
  );
  // RESET_STREAM below already-received highest -> FINAL_SIZE_ERROR.
  c.receive(
    &StreamFrame::new(pu0.get(), 0, b"12345", false).unwrap(),
    |_| 0,
  )
  .unwrap();
  assert_eq!(
    c.handle_reset_stream(&ResetStreamFrame::new(pu0.get(), 1, 4).unwrap()),
    Err(TransportError::FinalSizeError)
  );
  // RESET_STREAM after all bytes arrived (`ready >= fs`) is ignored without Reset event.
  c.receive(
    &StreamFrame::new(pu0.get(), 5, b"67890", true).unwrap(),
    |_| 0,
  )
  .unwrap();
  let _ = drain_events(&mut c);
  c.handle_reset_stream(&ResetStreamFrame::new(pu0.get(), 9, 10).unwrap())
    .unwrap();
  assert!(drain_events(&mut c).is_empty());

  // STOP_SENDING & MAX_STREAM_DATA & STREAM_DATA_BLOCKED implicit open on peer-bidi.
  let pb0 = StreamId::from_parts(0, false, StreamDir::Bidi).unwrap();
  let pb1 = StreamId::from_parts(1, false, StreamDir::Bidi).unwrap();
  let pb2 = StreamId::from_parts(2, false, StreamDir::Bidi).unwrap();
  let pb3 = StreamId::from_parts(3, false, StreamDir::Bidi).unwrap();
  assert_eq!(
    c.handle_stop_sending(&StopSendingFrame::new(over_peer_bidi.get(), 1).unwrap()),
    Err(TransportError::StreamLimitError)
  );
  assert_eq!(
    c.handle_max_stream_data(&MaxStreamDataFrame::new(over_peer_bidi.get(), 100).unwrap()),
    Err(TransportError::StreamLimitError)
  );
  assert_eq!(
    c.handle_stream_data_blocked(&StreamDataBlockedFrame::new(over_peer_bidi.get(), 0).unwrap()),
    Err(TransportError::StreamLimitError)
  );
  // Implicitly open pb0 and pb1 via MAX_STREAM_DATA on pb1.
  c.handle_max_stream_data(&MaxStreamDataFrame::new(pb1.get(), 5_000).unwrap())
    .unwrap();
  assert_eq!(c.inspect_stream(pb1).unwrap().peer_max_data, 5_000);
  // Non-increasing MAX_STREAM_DATA never shrinks peer_max_data.
  c.handle_max_stream_data(&MaxStreamDataFrame::new(pb1.get(), 100).unwrap())
    .unwrap();
  assert_eq!(c.inspect_stream(pb1).unwrap().peer_max_data, 5_000);
  let _ = drain_events(&mut c);

  // Implicitly open pb2 via STOP_SENDING; emits Opened and Stopped.
  c.handle_stop_sending(&StopSendingFrame::new(pb2.get(), 33).unwrap())
    .unwrap();
  let evts2 = drain_events(&mut c);
  assert!(evts2.contains(&StreamEvent::Opened {
    stream: pb2,
    number: None,
  }));
  assert!(evts2.contains(&StreamEvent::Stopped {
    stream: pb2,
    number: None,
    code: 33,
  }));

  // Implicitly open pb3 via STREAM_DATA_BLOCKED.
  c.handle_stream_data_blocked(&StreamDataBlockedFrame::new(pb3.get(), 0).unwrap())
    .unwrap();
  assert_eq!(
    drain_events(&mut c),
    vec![StreamEvent::Opened {
      stream: pb3,
      number: None,
    }]
  );

  // RFC 9000 §3.5: STOP_SENDING after FIN is ACKed (`end_acked == true`) is ignored.
  let lb0 = c.open(StreamDir::Bidi).unwrap();
  c.send(lb0, vec![0xaa; 1_500]).unwrap();
  c.finish(lb0).unwrap();
  let mut out = [0u8; 1_120];
  let mut items1 = Vec::new();
  let _ = c.write_new(Level::Data, &mut out, |it| {
    items1.push(it);
    true
  });
  let mut items2 = Vec::new();
  let _ = c.write_new(Level::Data, &mut out, |it| {
    items2.push(it);
    true
  });
  // Ack packet 2 (contains End) while packet 1's octets remain open.
  for &it in &items2 {
    c.settle(it, Fate::Acked);
  }
  c.handle_stop_sending(&StopSendingFrame::new(lb0.get(), 88).unwrap())
    .unwrap();
  assert!(drain_events(&mut c).is_empty());
  assert_eq!(c.inspect_stream(lb0).unwrap().reset_code, None);

  // Non-increasing MAX_DATA and MAX_STREAMS never shrink limits.
  let max_before = c.peer_max_data();
  c.handle_max_data(&MaxDataFrame::new(1).unwrap());
  assert_eq!(c.peer_max_data(), max_before);
  c.handle_max_streams(&MaxStreamsFrame::new(StreamDir::Bidi, 1).unwrap());
  c.handle_max_streams(&MaxStreamsFrame::new(StreamDir::Bidi, MAX_STREAMS_LIMIT).unwrap());
  assert_eq!(pb0.index(), 0);
}

// ── Send, send_room, finish, reset, stop, attach, set_window, set_peer_streams

#[test]
fn send_refusal_does_not_arm_events_and_empty_send_and_invalid_states() {
  let limits = Limits::new()
    .with_max_local_bidi_streams(2)
    .with_max_peer_uni_streams(2)
    .with_max_chunks(1)
    .with_max_send_octets(10_000);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  s.peer_limits(peer_limits_for(1_000, 100, 2, 2, None))
    .unwrap();

  let id = s.open(StreamDir::Bidi).unwrap();
  assert!(s.attach(id, 42));
  assert!(!s.attach(StreamId::from_parts(9, true, StreamDir::Bidi).unwrap(), 1));

  // Refused `send` must NOT arm `StreamRoom` when peer later raises MAX_STREAM_DATA.
  let (ret, err) = s.send(id, vec![1u8; 101]).unwrap_err();
  assert_eq!(ret.len(), 101);
  assert_eq!(err, SendError::Held(Held::Stream));
  s.handle_max_stream_data(&MaxStreamDataFrame::new(id.get(), 200).unwrap())
    .unwrap();
  assert!(
    drain_events(&mut s).is_empty(),
    "send refusal must not arm StreamRoom without send_room()"
  );

  // Fill the single chunk slot (`max_chunks == 1`), triggering `Held::Memory` via chunk cap.
  s.send(id, vec![2u8; 50]).unwrap();
  assert_eq!(s.send_room(id), SendRoom::blocked(Held::Memory));
  // Empty send succeeds even when send_room is 0 and allocates no chunk.
  s.send(id, Vec::new()).unwrap();
  assert_eq!(s.live_chunks(), 1);
  // Non-empty send fails with Held::Memory.
  assert!(matches!(
    s.send(id, vec![3u8; 1]),
    Err((_, SendError::Held(Held::Memory)))
  ));

  // Flush & ack the single chunk -> frees chunk and fires `StreamEvent::Room`.
  let mut out = [0u8; 256];
  let mut items = Vec::new();
  assert!(
    s.write_new(Level::Data, &mut out, |it| {
      items.push(it);
      true
    }) > 0
  );
  for it in items {
    s.settle(it, Fate::Acked);
  }
  assert_eq!(drain_events(&mut s), vec![StreamEvent::Room]);

  // Invalid states: unknown stream, peer-uni (recv-only), already finished, already reset.
  let unknown = StreamId::from_parts(5, true, StreamDir::Bidi).unwrap();
  let peer_uni = StreamId::from_parts(0, false, StreamDir::Uni).unwrap();
  s.receive(
    &StreamFrame::new(peer_uni.get(), 0, b"hi", false).unwrap(),
    |_| 0,
  )
  .unwrap();
  let _ = drain_events(&mut s);

  assert!(matches!(
    s.send(unknown, vec![1]),
    Err((_, SendError::InvalidState))
  ));
  assert!(matches!(
    s.send(peer_uni, vec![1]),
    Err((_, SendError::InvalidState))
  ));
  assert_eq!(s.finish(unknown), Err(SendError::InvalidState));
  assert_eq!(s.finish(peer_uni), Err(SendError::InvalidState));

  s.finish(id).unwrap();
  assert!(matches!(
    s.send(id, vec![1]),
    Err((_, SendError::InvalidState))
  ));
  assert_eq!(s.finish(id), Err(SendError::InvalidState));
  assert_eq!(s.send_room(id), SendRoom::blocked(Held::Stream));

  // `reset` and `stop` reject codes > varint::MAX and invalid stream states.
  assert!(!s.reset(id, varint::MAX + 1));
  assert!(!s.reset(unknown, 0));
  assert!(!s.reset(peer_uni, 0));
  assert!(s.reset(id, 5));
  assert!(!s.reset(id, 6)); // already reset

  assert!(!s.stop(peer_uni, varint::MAX + 1));
  assert!(!s.stop(unknown, 0));
  // Receive all bytes + FIN on peer_uni without consuming; `stop` sees `all_arrived`
  // and ends receive half immediately WITHOUT queuing `STOP_SENDING`.
  s.receive(
    &StreamFrame::new(peer_uni.get(), 2, b"!", true).unwrap(),
    |_| 0,
  )
  .unwrap();
  // Drain `Reset` control item from `id` first.
  let mut ctrl_buf = [0u8; 64];
  let _ = s.write_control(&mut ctrl_buf, |_| true);
  assert!(!s.has_control());
  assert!(s.stop(peer_uni, 9));
  assert!(
    !s.has_control(),
    "all_arrived stop must not queue STOP_SENDING"
  );
  assert!(s.inspect_stream(peer_uni).unwrap().recv_ended);
  assert!(!s.stop(peer_uni, 10));
}

#[test]
fn attach_propagates_number_to_pieces_and_events_and_set_window_set_peer_streams_clamp() {
  let limits = Limits::new()
    .with_max_peer_bidi_streams(4)
    .with_stream_window(4_096);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  s.peer_limits(peer_limits_for(8_000, 100, 4, 4, None))
    .unwrap();

  let sid = StreamId::from_parts(0, true, StreamDir::Bidi).unwrap();
  s.receive(
    &StreamFrame::new(sid.get(), 0, b"ab", false).unwrap(),
    |_| 0,
  )
  .unwrap();
  assert!(s.attach(sid, 999));

  // `read` and `receive` carry `number: Some(999)`.
  let p = s.read(sid).unwrap();
  assert_eq!(p.number, Some(999));
  assert_eq!(s.consume(sid, 2), 2);
  let mut got_num = None;
  s.receive(
    &StreamFrame::new(sid.get(), 2, b"cd", false).unwrap(),
    |piece| {
      got_num = piece.number;
      piece.octets.len()
    },
  )
  .unwrap();
  assert_eq!(got_num, Some(999));

  // `StreamRoom` and `Stopped` and `Reset` carry `number: Some(999)`.
  let _ = drain_events(&mut s);
  s.send(sid, vec![0u8; 100]).unwrap();
  assert_eq!(s.send_room(sid), SendRoom::blocked(Held::Stream));
  s.handle_max_stream_data(&MaxStreamDataFrame::new(sid.get(), 200).unwrap())
    .unwrap();
  s.handle_stop_sending(&StopSendingFrame::new(sid.get(), 17).unwrap())
    .unwrap();
  s.handle_reset_stream(&ResetStreamFrame::new(sid.get(), 23, 10).unwrap())
    .unwrap();
  let evts = drain_events(&mut s);
  assert_eq!(
    evts,
    vec![
      StreamEvent::StreamRoom {
        stream: sid,
        number: Some(999),
      },
      StreamEvent::Stopped {
        stream: sid,
        number: Some(999),
        code: 17,
      },
      StreamEvent::Reset {
        stream: sid,
        number: Some(999),
        code: 23,
      },
    ]
  );

  // `set_window` clamps above `limits.stream_window()` and ignores unknown/ended streams.
  let sid1 = StreamId::from_parts(1, true, StreamDir::Bidi).unwrap();
  s.receive(
    &StreamFrame::new(sid1.get(), 0, b"1234", false).unwrap(),
    |p| p.octets.len(),
  )
  .unwrap();
  s.set_window(sid1, 100_000); // clamped to 4_096 -> target = 4 + 4_096 = 4_100
  assert_eq!(s.inspect_stream(sid1).unwrap().recv_max_data, 4_100);
  s.set_window(StreamId::from_parts(9, true, StreamDir::Bidi).unwrap(), 100);

  // `set_peer_streams` clamps above `limits.max_peer_bidi_streams()` (4), and raises
  // advertised limit once streams are reclaimed.
  s.set_peer_streams(StreamDir::Bidi, 1_000);
  assert_eq!(s.peer_advertised_streams(StreamDir::Bidi), 4);
}

// ── Multi-chunk coalescing, MIN_NEW_FRAME_ROOM, stale control skipping ───────

#[test]
fn write_new_coalesces_small_chunks_and_respects_min_new_frame_room() {
  let limits = Limits::new()
    .with_max_local_uni_streams(2)
    .with_max_chunks(64)
    .with_max_items(64);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  s.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = s.open(StreamDir::Uni).unwrap();

  // Queue 5 small 10-byte chunks: must coalesce into ONE 50-byte STREAM frame!
  for b in 0u8..5 {
    s.send(id, vec![b; 10]).unwrap();
  }
  let mut out = [0u8; 128];
  let mut items = Vec::new();
  let n = s.write_new(Level::Data, &mut out, |it| {
    items.push(it);
    true
  });
  assert_eq!(items.len(), 5);
  let frames: Vec<Frame<'_>> = decode_payload(&out[..n])
    .unwrap()
    .map(|r| r.unwrap())
    .collect();
  assert_eq!(frames.len(), 1);
  let Frame::Stream(sf) = frames[0] else {
    panic!("expected STREAM");
  };
  assert_eq!(sf.data().len(), 50);

  // MIN_NEW_FRAME_ROOM (64): when unsent (200) > max_pay (40 < 64), writes 0 bytes;
  // when unsent (30) <= max_pay (40 < 64), writes the final tail!
  let id2 = s.open(StreamDir::Uni).unwrap();
  s.send(id2, vec![0xaa; 200]).unwrap();
  let mut small = [0u8; 44]; // ~40 bytes payload room < 64
  assert_eq!(s.write_new(Level::Data, &mut small, |_| true), 0);
  // Drain 170 bytes into a larger buffer, leaving 30 unsent bytes.
  let mut med = [0u8; 174];
  let n_med = s.write_new(Level::Data, &mut med, |_| true);
  assert!(n_med > 0);
  let left = s.inspect_stream(id2).unwrap().queued_end - s.inspect_stream(id2).unwrap().sent_end;
  assert!(left > 0 && left < 40);
  assert!(s.write_new(Level::Data, &mut small, |_| true) > 0);
  assert!(!s.has_new(Level::Data));
}

#[test]
fn write_control_and_settle_drop_stale_stream_window_and_reclaim_refs() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(4)
    .with_stream_window(4_096)
    .with_connection_window(8_192)
    .with_stream_update_threshold(1);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();

  // Consuming 100 bytes queues MAX_STREAM_DATA (`refs == 1`).
  s.receive(
    &StreamFrame::new(sid.get(), 0, &[1u8; 100], false).unwrap(),
    |p| p.octets.len(),
  )
  .unwrap();
  assert!(s.has_control());
  assert_eq!(s.inspect_stream(sid).unwrap().refs, 1);

  // Now FIN arrives and finishes receive half BEFORE `write_control` runs!
  s.receive(&StreamFrame::new(sid.get(), 100, &[], true).unwrap(), |_| 0)
    .unwrap();
  let _ = drain_events(&mut s);
  assert!(s.release(sid));
  // Stale `Item::StreamWindow` is still in control ring (`refs == 1`), holding slot.
  assert_eq!(s.live_streams(), 1);
  let mut out = [0u8; 128];
  let _ = s.write_control(&mut out, |_| true);
  // `write_control` dropped the stale StreamWindow and reclaimed `sid` cleanly!
  assert_eq!(s.live_streams(), 0);

  // Same when `Item::StreamWindow` is already in flight and settles as `Fate::Lost`
  // after FIN arrives: must NOT re-queue and must decrement `refs` to reclaim!
  let sid1 = StreamId::from_parts(1, true, StreamDir::Uni).unwrap();
  s.receive(
    &StreamFrame::new(sid1.get(), 0, &[2u8; 100], false).unwrap(),
    |p| p.octets.len(),
  )
  .unwrap();
  let mut ctrl = Vec::new();
  let _ = s.write_control(&mut out, |it| {
    ctrl.push(it);
    true
  });
  let win_item = ctrl
    .into_iter()
    .find(|it| matches!(it, Item::StreamWindow(_)))
    .expect("StreamWindow item");
  s.receive(
    &StreamFrame::new(sid1.get(), 100, &[], true).unwrap(),
    |_| 0,
  )
  .unwrap();
  let _ = drain_events(&mut s);
  assert!(s.release(sid1));
  assert_eq!(s.live_streams(), 1);
  s.settle(win_item, Fate::Lost);
  assert_eq!(s.live_streams(), 0);
}

// ── CRYPTO: `discard(Level::Data)`, `make_room_crypto`, `begin_again`, cap ───

#[test]
fn crypto_discard_data_retains_streams_and_make_room_crypto_and_begin_again() {
  let limits = Limits::new()
    .with_max_local_uni_streams(4)
    .with_max_crypto_octets(16_384);
  let mut s: Streams<Vec<u8>, Global> = Streams::new_in(true, limits, Global);
  s.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();

  // Lazy `make_room_crypto` across multiple 4 KiB blocks + out-of-order reassembly.
  let mut needed = Needed::default();
  s.make_room_crypto(&mut needed, Level::Handshake, 4_096, 100)
    .unwrap();
  s.make_room_crypto(&mut needed, Level::Handshake, 0, 4_096)
    .unwrap();
  // Ignored when len == 0 or > max_crypto_octets or offset overflow.
  s.make_room_crypto(&mut needed, Level::Handshake, 0, 0)
    .unwrap();
  s.make_room_crypto(&mut needed, Level::Handshake, 20_000, 10)
    .unwrap();
  s.make_room_crypto(&mut needed, Level::Handshake, u64::MAX, 10)
    .unwrap();

  s.receive_crypto(
    Level::Handshake,
    &CryptoFrame::new(4_096, &[0xbb; 100]).unwrap(),
    |_| 0,
  )
  .unwrap();
  let mut got = Vec::new();
  s.receive_crypto(
    Level::Handshake,
    &CryptoFrame::new(0, &[0xaa; 4_096]).unwrap(),
    |p| {
      got.extend_from_slice(p.octets);
      p.octets.len()
    },
  )
  .unwrap();
  assert_eq!(got.len(), 4_196);
  assert_eq!(&got[..4_096], &[0xaa; 4_096][..]);
  assert_eq!(&got[4_096..], &[0xbb; 100][..]);
  assert_eq!(s.live_blocks(), 0);

  // Queue both a `Level::Data` CRYPTO item and a regular stream item into `wait[Data]`.
  s.write_crypto(Level::Data, vec![0xcc; 80]).unwrap();
  let sid = s.open(StreamDir::Uni).unwrap();
  s.send(sid, vec![0xdd; 80]).unwrap();
  let mut out = [0u8; 512];
  let mut items = Vec::new();
  assert!(
    s.write_new(Level::Data, &mut out, |it| {
      items.push(it);
      true
    }) > 0
  );
  assert_eq!(items.len(), 2);
  for &it in &items {
    s.settle(it, Fate::Lost);
  }
  assert_eq!(s.wait_len(Level::Data), 2);

  // `begin_again()` clears regular stream chunks/wait items while retaining `CRYPTO_DATA`
  // AND preserving `dropped_datagrams()`.
  s.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, Some(500)))
    .unwrap();
  s.send_datagram(vec![1u8; 200], 500).unwrap();
  assert_eq!(s.write_datagram(&mut out, 50), 0);
  assert_eq!(s.dropped_datagrams(), 1);
  s.begin_again();
  assert_eq!(s.dropped_datagrams(), 1);
  assert_eq!(s.live_streams(), 0);
  assert_eq!(
    s.wait_len(Level::Data),
    1,
    "CRYPTO_DATA wait item must survive begin_again"
  );

  // Re-open a regular stream, lose its item alongside the surviving CRYPTO_DATA item,
  // then `discard(Level::Data)`: MUST drop ONLY CRYPTO_DATA and keep the stream item!
  s.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let sid2 = s.open(StreamDir::Uni).unwrap();
  s.send(sid2, vec![0xee; 80]).unwrap();
  let mut s_items = Vec::new();
  assert!(
    s.write_new(Level::Data, &mut out, |it| {
      s_items.push(it);
      true
    }) > 0
  );
  s.settle(s_items[0], Fate::Lost);
  assert_eq!(s.wait_len(Level::Data), 2);

  s.discard(Level::Data);
  assert_eq!(
    s.wait_len(Level::Data),
    1,
    "discard(Level::Data) must drop only CRYPTO_DATA and keep regular stream items"
  );
  assert!(matches!(
    s.write_crypto(Level::Data, vec![1]),
    Err((_, CryptoError::Discarded))
  ));
  // Discarded level ignores inbound CRYPTO and returns None/0 from read/consume.
  s.receive_crypto(
    Level::Data,
    &CryptoFrame::new(0, b"ignored").unwrap(),
    |_| panic!("discarded CRYPTO level must not deliver bytes"),
  )
  .unwrap();
  assert_eq!(s.read_crypto(Level::Data), None);
  assert_eq!(s.consume_crypto(Level::Data, 10), 0);

  // Regular stream item still retransmits cleanly.
  assert!(s.write_again(Level::Data, &mut out, |_| true) > 0);
}

#[test]
fn write_crypto_chunk_cap_and_datagram_zero_peer_limit_and_packing() {
  let mut s: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();

  // Fill all `CRYPTO_CHUNK_CAP` (256) slots -> 257th returns `CryptoError::NoMemory`.
  for _ in 0..CRYPTO_CHUNK_CAP {
    s.write_crypto(Level::Initial, vec![1]).unwrap();
  }
  let (ret, err) = s.write_crypto(Level::Initial, vec![2]).unwrap_err();
  assert_eq!(ret, vec![2]);
  assert_eq!(err, CryptoError::NoMemory);
  // Empty CRYPTO write succeeds even at cap without allocating.
  s.write_crypto(Level::Initial, Vec::new()).unwrap();

  // `max_datagram_frame_size = Some(0)` refuses with `NotAgreed` (RFC 9221 §3).
  s.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, Some(0)))
    .unwrap();
  assert!(matches!(
    s.send_datagram(vec![1], 1_200),
    Err((_, DatagramError::NotAgreed))
  ));

  // Multiple datagrams pack into one buffer until remaining room is insufficient,
  // leaving the next valid datagram queued (NOT dropped!).
  s.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, Some(500)))
    .unwrap();
  s.send_datagram(vec![0x11; 10], 500).unwrap(); // 12 wire bytes
  s.send_datagram(vec![0x22; 10], 500).unwrap(); // 12 wire bytes
  s.send_datagram(vec![0x33; 10], 500).unwrap(); // 12 wire bytes
  let mut out = [0u8; 25]; // fits exactly 2 frames (24 bytes), not 3 (36 bytes)
  let n = s.write_datagram(&mut out, 500);
  assert_eq!(n, 24);
  assert_eq!(s.dropped_datagrams(), 0);
  assert!(s.has_datagrams());
  let n2 = s.write_datagram(&mut out, 500);
  assert_eq!(n2, 12);
  assert!(!s.has_datagrams());

  // `Streams::with_reserved` refuses impossible limits cleanly without panicking.
  let huge = Limits::new().with_max_items(usize::MAX);
  assert!(matches!(
    Streams::<Vec<u8>, Global>::with_reserved(true, huge, Global),
    Err(NoMemory)
  ));
}
