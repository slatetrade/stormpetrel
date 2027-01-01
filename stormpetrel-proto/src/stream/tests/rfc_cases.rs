use std::{alloc::Global, vec, vec::Vec};

use crate::{
  Held, Rank, TransportError,
  frame::{
    CryptoFrame, DataBlockedFrame, Frame, FrameError, MAX_STREAMS_LIMIT, MaxDataFrame,
    MaxStreamDataFrame, MaxStreamsFrame, ResetStreamFrame, StopSendingFrame,
    StreamDataBlockedFrame, StreamDir, StreamFrame, StreamsBlockedFrame, decode_frame,
    decode_payload,
  },
  limits::Limits,
  recovery::Fate,
  stream::{
    Streams,
    types::{
      Item, Level, MAX_STREAM_INDEX, OpenError, PeerLimits, SendError, StreamEvent, StreamId,
    },
  },
  varint,
};

use super::{deliver_payload, make_pair, peer_limits_for};

fn drain_events(s: &mut Streams<Vec<u8>, Global>) -> Vec<StreamEvent> {
  let mut out = Vec::new();
  while let Some(e) = s.poll_event() {
    out.push(e);
  }
  out
}

fn take_control(s: &mut Streams<Vec<u8>, Global>) -> (Vec<u8>, Vec<Item>) {
  let mut buf = vec![0u8; 512];
  let mut items = Vec::new();
  let n = s.write_control(&mut buf, |it| {
    items.push(it);
    true
  });
  buf.truncate(n);
  (buf, items)
}

fn decode_frames(wire: &[u8]) -> Vec<Frame<'_>> {
  if wire.is_empty() {
    return Vec::new();
  }
  decode_payload(wire)
    .expect("valid payload")
    .map(|r| r.expect("valid frame"))
    .collect()
}

fn write_new_pkt(
  s: &mut Streams<Vec<u8>, Global>,
  level: Level,
  room: usize,
) -> (Vec<u8>, Vec<Item>) {
  let mut buf = vec![0u8; room];
  let mut items = Vec::new();
  let n = s.write_new(level, &mut buf, |it| {
    items.push(it);
    true
  });
  buf.truncate(n);
  (buf, items)
}

fn write_again_pkt(
  s: &mut Streams<Vec<u8>, Global>,
  level: Level,
  room: usize,
) -> (Vec<u8>, Vec<Item>) {
  let mut buf = vec![0u8; room];
  let mut items = Vec::new();
  let n = s.write_again(level, &mut buf, |it| {
    items.push(it);
    true
  });
  buf.truncate(n);
  (buf, items)
}

fn read_all_buffered(s: &mut Streams<Vec<u8>, Global>, id: StreamId) -> (Vec<u8>, bool) {
  let mut out = Vec::new();
  let mut saw_end = false;
  while let Some(piece) = s.read(id) {
    let n = piece.octets.len();
    let end = piece.end;
    out.extend_from_slice(piece.octets);
    let _ = s.consume(id, n);
    if end {
      saw_end = true;
      break;
    }
    if n == 0 {
      break;
    }
  }
  (out, saw_end)
}

fn sent_stream_ids(s: &mut Streams<Vec<u8>, Global>, room: usize) -> Vec<StreamId> {
  let (wire, _) = write_new_pkt(s, Level::Data, room);
  decode_frames(&wire)
    .into_iter()
    .map(|f| match f {
      Frame::Stream(sf) => StreamId::new(sf.stream_id()).expect("valid stream id"),
      other => panic!("expected STREAM frame, got {other:?}"),
    })
    .collect()
}

#[inline]
fn check_invariants(st: &Streams<Vec<u8>, Global>) {
  #[cfg(feature = "simulation")]
  st.check().unwrap();
  #[cfg(not(feature = "simulation"))]
  let _ = st;
}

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

// ── Stream IDs, allocation & limits ──────────────────────────────────────────

#[test]
fn stream_id_sequential_bit_layout_and_stride() {
  let id16 = StreamId::new(16).unwrap();
  assert!(id16.is_client_initiated());
  assert!(id16.is_bidi());
  assert_eq!(id16.index(), 4);
  assert_eq!(
    id16,
    StreamId::from_parts(4, true, StreamDir::Bidi).unwrap()
  );
  assert_ne!(id16, StreamId::new(17).unwrap());

  let id35 = StreamId::new(35).unwrap();
  assert!(id35.is_server_initiated());
  assert!(id35.is_uni());
  assert_eq!(id35.index(), 8);
  assert_eq!(
    id35,
    StreamId::from_parts(8, false, StreamDir::Uni).unwrap()
  );

  // Initial IDs and stride by 4 for all four initiator/direction combinations.
  for (client, dir, base) in [
    (true, StreamDir::Bidi, 0u64),
    (false, StreamDir::Bidi, 1),
    (true, StreamDir::Uni, 2),
    (false, StreamDir::Uni, 3),
  ] {
    for seq in 0..4u64 {
      let id = StreamId::from_parts(seq, client, dir).unwrap();
      assert_eq!(id.get(), base + seq * 4);
      assert_eq!(id.index(), seq);
      assert_eq!(id.is_client_initiated(), client);
      assert_eq!(id.dir(), dir);
    }
    // Overflow past 2^60 - 1 returns None for every kind.
    assert_eq!(
      StreamId::from_parts(MAX_STREAM_INDEX + 1, client, dir),
      None
    );
    let max_of_kind = StreamId::from_parts(MAX_STREAM_INDEX, client, dir).unwrap();
    let prev_of_kind = StreamId::from_parts(MAX_STREAM_INDEX - 1, client, dir).unwrap();
    assert_eq!(prev_of_kind.get() + 4, max_of_kind.get());
    assert_eq!(StreamId::new(max_of_kind.get() + 4), None);
  }
  assert_eq!(StreamId::new(varint::MAX), Some(StreamId::MAX));
  assert_eq!(StreamId::new(varint::MAX + 1), None);

  // Live sequential allocation checks both client and server.
  for is_client in [true, false] {
    let mut s: Streams<Vec<u8>, Global> =
      Streams::with_reserved(is_client, Limits::new(), Global).unwrap();
    s.peer_limits(peer_limits_for(65_536, 16_384, 3, 3, None))
      .unwrap();
    let b0 = s.open(StreamDir::Bidi).unwrap();
    let b1 = s.open(StreamDir::Bidi).unwrap();
    let b2 = s.open(StreamDir::Bidi).unwrap();
    let u0 = s.open(StreamDir::Uni).unwrap();
    let u1 = s.open(StreamDir::Uni).unwrap();
    let u2 = s.open(StreamDir::Uni).unwrap();
    let base_b = u64::from(!is_client);
    let base_u = 2 + u64::from(!is_client);
    assert_eq!(
      [b0.get(), b1.get(), b2.get()],
      [base_b, base_b + 4, base_b + 8]
    );
    assert_eq!(
      [u0.get(), u1.get(), u2.get()],
      [base_u, base_u + 4, base_u + 8]
    );
    assert_eq!(s.open(StreamDir::Bidi), Err(OpenError::PeerLimit));
    assert_eq!(s.open(StreamDir::Uni), Err(OpenError::PeerLimit));
  }
}

#[test]
fn zero_concurrent_stream_limits_accepted_and_enforced() {
  let limits = Limits::new()
    .with_max_local_bidi_streams(0)
    .with_max_local_uni_streams(0)
    .with_max_peer_bidi_streams(0)
    .with_max_peer_uni_streams(0);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  s.peer_limits(peer_limits_for(65_536, 16_384, 0, 0, None))
    .unwrap();

  assert_eq!(s.peer_advertised_streams(StreamDir::Bidi), 0);
  assert_eq!(s.peer_advertised_streams(StreamDir::Uni), 0);
  assert_eq!(s.open(StreamDir::Bidi), Err(OpenError::PeerLimit));
  assert_eq!(s.open(StreamDir::Uni), Err(OpenError::PeerLimit));
  assert_eq!(
    s.receive(&StreamFrame::new(0, 0, b"a", false).unwrap(), |_| 0),
    Err(TransportError::StreamLimitError)
  );
  assert_eq!(
    s.receive(&StreamFrame::new(2, 0, b"a", false).unwrap(), |_| 0),
    Err(TransportError::StreamLimitError)
  );
  check_invariants(&s);
}

#[test]
fn empty_non_fin_send_and_idle_stream_emit_no_frames() {
  let mut s: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  s.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = s.open(StreamDir::Bidi).unwrap();
  assert_eq!(s.live_streams(), 1);
  assert!(!s.has_new(Level::Data));
  let (wire0, items0) = write_new_pkt(&mut s, Level::Data, 256);
  assert!(wire0.is_empty());
  assert!(items0.is_empty());

  // Empty non-FIN send creates no queued bytes and transmits no frame.
  s.send(id, Vec::new()).unwrap();
  assert_eq!(s.inspect_stream(id).unwrap().queued_end, 0);
  assert!(!s.has_new(Level::Data));
  let (wire1, items1) = write_new_pkt(&mut s, Level::Data, 256);
  assert!(wire1.is_empty());
  assert!(items1.is_empty());
  check_invariants(&s);
}

#[test]
fn open_refused_at_zero_limit_does_not_consume_stream_id() {
  let mut s: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  s.peer_limits(peer_limits_for(65_536, 16_384, 0, 0, None))
    .unwrap();
  assert_eq!(s.open(StreamDir::Bidi), Err(OpenError::PeerLimit));
  assert_eq!(s.open(StreamDir::Uni), Err(OpenError::PeerLimit));

  s.handle_max_streams(&MaxStreamsFrame::new(StreamDir::Bidi, 1).unwrap());
  s.handle_max_streams(&MaxStreamsFrame::new(StreamDir::Uni, 1).unwrap());
  assert_eq!(
    drain_events(&mut s),
    [
      StreamEvent::Streams(StreamDir::Bidi),
      StreamEvent::Streams(StreamDir::Uni),
    ]
  );
  assert_eq!(s.open(StreamDir::Bidi).unwrap().get(), 0);
  assert_eq!(s.open(StreamDir::Uni).unwrap().get(), 2);
  check_invariants(&s);
}

#[test]
fn client_and_server_local_stream_allocation_and_max_streams_updates() {
  // Client starts blocked at 0, allocates 0 (bidi) and 2, 6 (uni), ignores non-increasing updates.
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 0, 0, None))
    .unwrap();
  assert_eq!(cli.open(StreamDir::Bidi), Err(OpenError::PeerLimit));
  assert_eq!(cli.open(StreamDir::Uni), Err(OpenError::PeerLimit));

  cli.handle_max_streams(&MaxStreamsFrame::new(StreamDir::Bidi, 1).unwrap());
  cli.handle_max_streams(&MaxStreamsFrame::new(StreamDir::Uni, 2).unwrap());
  let _ = drain_events(&mut cli);
  assert_eq!(cli.open(StreamDir::Bidi).unwrap().get(), 0);
  assert_eq!(cli.open(StreamDir::Bidi), Err(OpenError::PeerLimit));
  assert_eq!(cli.open(StreamDir::Uni).unwrap().get(), 2);
  assert_eq!(cli.open(StreamDir::Uni).unwrap().get(), 6);
  assert_eq!(cli.open(StreamDir::Uni), Err(OpenError::PeerLimit));

  // Non-increasing MAX_STREAMS frames add zero capacity and emit no event.
  cli.handle_max_streams(&MaxStreamsFrame::new(StreamDir::Uni, 1).unwrap());
  cli.handle_max_streams(&MaxStreamsFrame::new(StreamDir::Uni, 2).unwrap());
  assert!(drain_events(&mut cli).is_empty());
  assert_eq!(cli.open(StreamDir::Uni), Err(OpenError::PeerLimit));

  // Increasing MAX_STREAMS up to MAX_STREAMS_LIMIT unblocks allocation.
  cli.handle_max_streams(&MaxStreamsFrame::new(StreamDir::Uni, MAX_STREAMS_LIMIT).unwrap());
  cli.handle_max_streams(&MaxStreamsFrame::new(StreamDir::Bidi, MAX_STREAMS_LIMIT).unwrap());
  assert_eq!(
    drain_events(&mut cli),
    [
      StreamEvent::Streams(StreamDir::Bidi),
      StreamEvent::Streams(StreamDir::Uni),
    ]
  );
  assert_eq!(cli.open(StreamDir::Bidi).unwrap().get(), 4);
  assert_eq!(cli.open(StreamDir::Uni).unwrap().get(), 10);

  // Server initialized with 1 bidi and 1 uni allocates 1 and 3, then blocks until raised.
  let mut srv: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new(), Global).unwrap();
  srv
    .peer_limits(peer_limits_for(65_536, 16_384, 1, 1, None))
    .unwrap();
  assert_eq!(srv.open(StreamDir::Bidi).unwrap().get(), 1);
  assert_eq!(srv.open(StreamDir::Bidi), Err(OpenError::PeerLimit));
  assert_eq!(srv.open(StreamDir::Uni).unwrap().get(), 3);
  assert_eq!(srv.open(StreamDir::Uni), Err(OpenError::PeerLimit));
  srv.handle_max_streams(&MaxStreamsFrame::new(StreamDir::Bidi, 2).unwrap());
  srv.handle_max_streams(&MaxStreamsFrame::new(StreamDir::Uni, 2).unwrap());
  assert_eq!(srv.open(StreamDir::Bidi).unwrap().get(), 5);
  assert_eq!(srv.open(StreamDir::Uni).unwrap().get(), 7);
  check_invariants(&cli);
  check_invariants(&srv);
}

#[test]
fn peer_stream_limits_client_and_server_exact_boundary_and_refill() {
  let limits = Limits::new()
    .with_max_peer_bidi_streams(2)
    .with_max_peer_uni_streams(1);

  // Client side accepting server-initiated streams: bidi 1, 5; uni 3.
  let mut cli: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 2, 1, None))
    .unwrap();
  cli
    .receive(&StreamFrame::new(1, 0, b"a", true).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  cli
    .receive(&StreamFrame::new(5, 0, b"b", false).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  assert_eq!(
    cli.receive(&StreamFrame::new(9, 0, b"c", false).unwrap(), |_| 0),
    Err(TransportError::StreamLimitError)
  );
  cli
    .receive(&StreamFrame::new(3, 0, b"u", true).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  assert_eq!(
    cli.receive(&StreamFrame::new(7, 0, b"v", false).unwrap(), |_| 0),
    Err(TransportError::StreamLimitError)
  );

  // Retire bidi stream 1 (finish + ack send half, then release) and uni stream 3.
  let sb1 = StreamId::new(1).unwrap();
  cli.finish(sb1).unwrap();
  let (_, end_items) = write_new_pkt(&mut cli, Level::Data, 64);
  for it in end_items {
    cli.settle(it, Fate::Acked);
  }
  assert!(cli.release(sb1));
  assert!(cli.release(StreamId::new(3).unwrap()));
  let (ctrl_wire, _) = take_control(&mut cli);
  let frames = decode_frames(&ctrl_wire);
  assert!(frames.contains(&Frame::MaxStreams(
    MaxStreamsFrame::new(StreamDir::Bidi, 3).unwrap()
  )));
  assert!(frames.contains(&Frame::MaxStreams(
    MaxStreamsFrame::new(StreamDir::Uni, 2).unwrap()
  )));

  // Previously rejected IDs 9 and 7 are now admitted; 13 and 11 are rejected.
  cli
    .receive(&StreamFrame::new(9, 0, b"c", false).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  assert_eq!(
    cli.receive(&StreamFrame::new(13, 0, b"d", false).unwrap(), |_| 0),
    Err(TransportError::StreamLimitError)
  );
  cli
    .receive(&StreamFrame::new(7, 0, b"v", false).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  assert_eq!(
    cli.receive(&StreamFrame::new(11, 0, b"w", false).unwrap(), |_| 0),
    Err(TransportError::StreamLimitError)
  );

  // Server side accepting client-initiated streams: bidi 0, 4 (limit 2), uni 2 (limit 1).
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  srv
    .peer_limits(peer_limits_for(65_536, 16_384, 2, 1, None))
    .unwrap();
  srv
    .receive(&StreamFrame::new(0, 0, b"a", true).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  srv
    .receive(&StreamFrame::new(4, 0, b"b", false).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  assert_eq!(
    srv.receive(&StreamFrame::new(8, 0, b"c", false).unwrap(), |_| 0),
    Err(TransportError::StreamLimitError)
  );
  srv
    .receive(&StreamFrame::new(2, 0, b"u", true).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  assert_eq!(
    srv.receive(&StreamFrame::new(6, 0, b"v", false).unwrap(), |_| 0),
    Err(TransportError::StreamLimitError)
  );
  let cb0 = StreamId::new(0).unwrap();
  srv.finish(cb0).unwrap();
  let (_, items) = write_new_pkt(&mut srv, Level::Data, 64);
  for it in items {
    srv.settle(it, Fate::Acked);
  }
  assert!(srv.release(cb0));
  assert!(srv.release(StreamId::new(2).unwrap()));
  srv
    .receive(&StreamFrame::new(8, 0, b"c", false).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  assert_eq!(
    srv.receive(&StreamFrame::new(12, 0, b"d", false).unwrap(), |_| 0),
    Err(TransportError::StreamLimitError)
  );
  srv
    .receive(&StreamFrame::new(6, 0, b"v", false).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  assert_eq!(
    srv.receive(&StreamFrame::new(10, 0, b"w", false).unwrap(), |_| 0),
    Err(TransportError::StreamLimitError)
  );

  // Limit of 3 bidi streams allows ID 8 (3rd) and rejects ID 12 (4th).
  let mut srv3: Streams<Vec<u8>, Global> =
    Streams::with_reserved(false, Limits::new().with_max_peer_bidi_streams(3), Global).unwrap();
  srv3
    .receive(&StreamFrame::new(8, 0, b"ok", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(
    srv3.receive(&StreamFrame::new(12, 0, b"no", false).unwrap(), |_| 0),
    Err(TransportError::StreamLimitError)
  );
  check_invariants(&cli);
  check_invariants(&srv);
  check_invariants(&srv3);
}

#[test]
fn peer_streams_out_of_order_implicit_open_and_skipped_lower_ids() {
  let limits = Limits::new()
    .with_max_peer_bidi_streams(4)
    .with_max_peer_uni_streams(4);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();

  // Peer opens bidi 8, then 12, then skipped 4.
  srv
    .receive(&StreamFrame::new(8, 0, b"x", false).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  let opened: Vec<u64> = drain_events(&mut srv)
    .into_iter()
    .map(|e| match e {
      StreamEvent::Opened { stream, .. } => stream.get(),
      other => panic!("expected Opened, got {other:?}"),
    })
    .collect();
  assert_eq!(opened, [0, 4, 8]);
  assert_eq!(srv.live_streams(), 3);

  srv
    .receive(&StreamFrame::new(12, 0, b"y", false).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  assert_eq!(srv.live_streams(), 4);
  // Skipped lower ID 4 succeeds without increasing live stream count.
  srv
    .receive(&StreamFrame::new(4, 0, b"z", false).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  assert_eq!(srv.live_streams(), 4);
  // 5th bidi stream (ID 16) exceeds limit 4.
  assert_eq!(
    srv.receive(&StreamFrame::new(16, 0, b"!", false).unwrap(), |_| 0),
    Err(TransportError::StreamLimitError)
  );

  // RESET_STREAM on peer uni 10 implicitly opens 2, 6, 10 without resetting 2 or 6.
  let _ = drain_events(&mut srv);
  srv
    .handle_reset_stream(&ResetStreamFrame::new(10, 55, 0).unwrap())
    .unwrap();
  let evts = drain_events(&mut srv);
  assert_eq!(
    evts,
    [
      StreamEvent::Opened {
        stream: StreamId::new(2).unwrap(),
        number: None,
      },
      StreamEvent::Opened {
        stream: StreamId::new(6).unwrap(),
        number: None,
      },
      StreamEvent::Opened {
        stream: StreamId::new(10).unwrap(),
        number: None,
      },
      StreamEvent::Reset {
        stream: StreamId::new(10).unwrap(),
        number: None,
        code: 55,
      },
    ]
  );
  assert!(
    !srv
      .inspect_stream(StreamId::new(2).unwrap())
      .unwrap()
      .recv_ended
  );
  assert!(
    !srv
      .inspect_stream(StreamId::new(6).unwrap())
      .unwrap()
      .recv_ended
  );
  assert!(
    srv
      .inspect_stream(StreamId::new(10).unwrap())
      .unwrap()
      .recv_ended
  );
  check_invariants(&srv);
}

#[test]
fn local_and_remote_stream_capacities_are_independent() {
  let limits = Limits::new()
    .with_max_local_bidi_streams(3)
    .with_max_peer_bidi_streams(2);
  let mut cli: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 2, 0, None))
    .unwrap();

  // Exhaust remote capacity (2 peer bidi streams: 1, 5).
  cli
    .receive(&StreamFrame::new(1, 0, b"a", false).unwrap(), |_| 0)
    .unwrap();
  cli
    .receive(&StreamFrame::new(5, 0, b"b", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(
    cli.receive(&StreamFrame::new(9, 0, b"c", false).unwrap(), |_| 0),
    Err(TransportError::StreamLimitError)
  );
  // Local capacity min(3, 2) = 2 is untouched.
  assert_eq!(cli.open(StreamDir::Bidi).unwrap().get(), 0);
  assert_eq!(cli.open(StreamDir::Bidi).unwrap().get(), 4);
  assert_eq!(cli.open(StreamDir::Bidi), Err(OpenError::PeerLimit));

  // Reverse order: exhaust local capacity first, remote capacity remains untouched.
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  srv
    .peer_limits(peer_limits_for(65_536, 16_384, 2, 0, None))
    .unwrap();
  assert_eq!(srv.open(StreamDir::Bidi).unwrap().get(), 1);
  assert_eq!(srv.open(StreamDir::Bidi).unwrap().get(), 5);
  assert_eq!(srv.open(StreamDir::Bidi), Err(OpenError::PeerLimit));
  srv
    .receive(&StreamFrame::new(0, 0, b"a", false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(4, 0, b"b", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(
    srv.receive(&StreamFrame::new(8, 0, b"c", false).unwrap(), |_| 0),
    Err(TransportError::StreamLimitError)
  );
  check_invariants(&cli);
  check_invariants(&srv);
}

#[test]
fn peer_bidi_replenishment_requires_both_halves_and_release() {
  let limits = Limits::new()
    .with_max_local_bidi_streams(4)
    .with_max_peer_bidi_streams(2);
  let (mut cli, mut srv) = make_pair(limits);

  let s0 = cli.open(StreamDir::Bidi).unwrap();
  let s1 = cli.open(StreamDir::Bidi).unwrap();
  assert_eq!(cli.open(StreamDir::Bidi), Err(OpenError::PeerLimit));

  cli.send(s0, b"req".to_vec()).unwrap();
  cli.finish(s0).unwrap();
  let (w0, it0) = write_new_pkt(&mut cli, Level::Data, 256);
  deliver_payload(&mut srv, Level::Data, &w0, |_, _, d, _| d.len(), |_, _| 0).unwrap();
  for it in it0 {
    cli.settle(it, Fate::Acked);
  }
  let _ = drain_events(&mut srv);

  // Server receive half ended, but send half is still open: no MAX_STREAMS even after release.
  assert!(srv.release(s0));
  assert_eq!(srv.peer_advertised_streams(StreamDir::Bidi), 2);
  assert!(!srv.has_control());

  // Server finishes send half, writes FIN, still NOT acked: still no MAX_STREAMS.
  srv.finish(s0).unwrap();
  let (wf, end_it) = write_new_pkt(&mut srv, Level::Data, 64);
  assert!(!wf.is_empty());
  assert_eq!(srv.peer_advertised_streams(StreamDir::Bidi), 2);
  assert!(!srv.has_control());

  // Once server send FIN is acknowledged, s0 reclaims and emits MAX_STREAMS(Bidi, 3).
  for it in end_it {
    srv.settle(it, Fate::Acked);
  }
  assert_eq!(srv.peer_advertised_streams(StreamDir::Bidi), 3);
  let (ctrl, _) = take_control(&mut srv);
  assert_eq!(
    decode_frames(&ctrl),
    [Frame::MaxStreams(
      MaxStreamsFrame::new(StreamDir::Bidi, 3).unwrap()
    )]
  );
  deliver_payload(&mut cli, Level::Data, &ctrl, |_, _, _, _| 0, |_, _| 0).unwrap();

  // Client can now open replacement stream s2, and s3 is refused.
  let s2 = cli.open(StreamDir::Bidi).unwrap();
  assert_eq!(s2.get(), 8);
  assert_eq!(cli.open(StreamDir::Bidi), Err(OpenError::PeerLimit));
  let _ = s1;
  check_invariants(&cli);
  check_invariants(&srv);
}

#[test]
fn peer_bidi_reset_replenishes_only_after_both_halves_end_and_release() {
  let limits = Limits::new().with_max_peer_bidi_streams(2);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let s0 = StreamId::new(0).unwrap();

  // Peer resets its send half; server send half is still open.
  srv
    .handle_reset_stream(&ResetStreamFrame::new(0, 9, 0).unwrap())
    .unwrap();
  assert_eq!(srv.peer_advertised_streams(StreamDir::Bidi), 2);
  assert!(srv.reset(s0, 12));
  let (_, ctrl) = take_control(&mut srv);
  assert_eq!(ctrl.len(), 1);
  // Ack RESET_STREAM before polling Reset event or releasing: still held.
  srv.settle(ctrl[0], Fate::Acked);
  assert_eq!(srv.live_streams(), 1);
  assert_eq!(srv.peer_advertised_streams(StreamDir::Bidi), 2);

  let evts = drain_events(&mut srv);
  assert!(evts.contains(&StreamEvent::Reset {
    stream: s0,
    number: None,
    code: 9,
  }));
  assert_eq!(srv.peer_advertised_streams(StreamDir::Bidi), 2);

  // Release now reclaims s0 and emits MAX_STREAMS(Bidi, 3).
  assert!(srv.release(s0));
  assert_eq!(srv.live_streams(), 0);
  assert_eq!(srv.peer_advertised_streams(StreamDir::Bidi), 3);
  let (wire, _) = take_control(&mut srv);
  assert_eq!(
    decode_frames(&wire),
    [Frame::MaxStreams(
      MaxStreamsFrame::new(StreamDir::Bidi, 3).unwrap()
    )]
  );
  check_invariants(&srv);
}

#[test]
fn peer_uni_replenishment_on_completion_and_local_stream_no_refill() {
  let limits = Limits::new()
    .with_max_local_uni_streams(4)
    .with_max_peer_uni_streams(2);
  let (mut cli, mut srv) = make_pair(limits);

  // Completing a local uni stream emits NO MAX_STREAMS.
  let su0 = srv.open(StreamDir::Uni).unwrap();
  srv.finish(su0).unwrap();
  let (_, items) = write_new_pkt(&mut srv, Level::Data, 64);
  for it in items {
    srv.settle(it, Fate::Acked);
  }
  let _ = drain_events(&mut srv);
  assert!(srv.release(su0));
  assert!(!srv.has_control());
  assert_eq!(srv.peer_advertised_streams(StreamDir::Uni), 2);

  // Client opens 2 uni streams, hits limit on 3rd.
  let cu0 = cli.open(StreamDir::Uni).unwrap();
  let _cu1 = cli.open(StreamDir::Uni).unwrap();
  assert_eq!(cli.open(StreamDir::Uni), Err(OpenError::PeerLimit));

  cli.send(cu0, b"done".to_vec()).unwrap();
  cli.finish(cu0).unwrap();
  let (wire, _) = write_new_pkt(&mut cli, Level::Data, 128);
  deliver_payload(&mut srv, Level::Data, &wire, |_, _, d, _| d.len(), |_, _| 0).unwrap();
  let _ = drain_events(&mut srv);
  assert!(srv.release(cu0));

  let (ctrl, _) = take_control(&mut srv);
  assert_eq!(
    decode_frames(&ctrl),
    [Frame::MaxStreams(
      MaxStreamsFrame::new(StreamDir::Uni, 3).unwrap()
    )]
  );
  deliver_payload(&mut cli, Level::Data, &ctrl, |_, _, _, _| 0, |_, _| 0).unwrap();
  assert_eq!(cli.open(StreamDir::Uni).unwrap().get(), 10);
  assert_eq!(cli.open(StreamDir::Uni), Err(OpenError::PeerLimit));
  check_invariants(&cli);
  check_invariants(&srv);
}

#[test]
fn aged_connection_stream_replenishment_tracks_concurrency_not_cumulative() {
  let limits = Limits::new().with_max_peer_uni_streams(4);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();

  let rounds = if cfg!(miri) { 12u64 } else { 40u64 };
  for seq in 0..rounds {
    let sid = StreamId::from_parts(seq, true, StreamDir::Uni).unwrap();
    srv
      .receive(&StreamFrame::new(sid.get(), 0, b"x", true).unwrap(), |p| {
        p.octets.len()
      })
      .unwrap();
    assert!(srv.release(sid));
    let (ctrl, _) = take_control(&mut srv);
    let expected_limit = seq + 1 + 4;
    assert_eq!(srv.peer_advertised_streams(StreamDir::Uni), expected_limit);
    assert_eq!(
      decode_frames(&ctrl),
      [Frame::MaxStreams(
        MaxStreamsFrame::new(StreamDir::Uni, expected_limit).unwrap()
      )]
    );
  }
  assert_eq!(srv.live_streams(), 0);
  check_invariants(&srv);
}

#[test]
fn set_peer_streams_monotonic_lower_raise_after_retire_and_refill() {
  let limits = Limits::new().with_max_peer_uni_streams(6);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  assert_eq!(srv.peer_advertised_streams(StreamDir::Uni), 6);

  // Lowering concurrent target from 6 to 2 never retracts advertised 6.
  srv.set_peer_streams(StreamDir::Uni, 2);
  assert_eq!(srv.peer_advertised_streams(StreamDir::Uni), 6);
  assert!(!srv.has_control());

  // Retire 4 streams: peer_gone=4, target = 4 + 2 = 6 <= 6 -> still no MAX_STREAMS.
  for seq in 0..4u64 {
    let sid = StreamId::from_parts(seq, true, StreamDir::Uni).unwrap();
    srv
      .receive(&StreamFrame::new(sid.get(), 0, b"a", true).unwrap(), |p| {
        p.octets.len()
      })
      .unwrap();
    assert!(srv.release(sid));
  }
  assert_eq!(srv.peer_advertised_streams(StreamDir::Uni), 6);
  assert!(!srv.has_control());

  // Raising target from 2 to 3 pushes target = 4 + 3 = 7 > 6 -> emits MAX_STREAMS(7) immediately.
  srv.set_peer_streams(StreamDir::Uni, 3);
  assert_eq!(srv.peer_advertised_streams(StreamDir::Uni), 7);
  let (w1, _) = take_control(&mut srv);
  assert_eq!(
    decode_frames(&w1),
    [Frame::MaxStreams(
      MaxStreamsFrame::new(StreamDir::Uni, 7).unwrap()
    )]
  );

  // Retiring one more stream grants another slot -> MAX_STREAMS(8).
  let s4 = StreamId::from_parts(4, true, StreamDir::Uni).unwrap();
  srv
    .receive(&StreamFrame::new(s4.get(), 0, b"b", true).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  assert!(srv.release(s4));
  let (w2, _) = take_control(&mut srv);
  assert_eq!(
    decode_frames(&w2),
    [Frame::MaxStreams(
      MaxStreamsFrame::new(StreamDir::Uni, 8).unwrap()
    )]
  );
  check_invariants(&srv);
}

#[test]
fn lost_max_streams_retransmits_and_preserves_on_short_buffer() {
  let limits = Limits::new()
    .with_max_peer_bidi_streams(2)
    .with_max_peer_uni_streams(2);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();

  // Complete and release one bidi stream and one uni stream to queue both MAX_STREAMS.
  let pb = StreamId::new(0).unwrap();
  srv
    .receive(&StreamFrame::new(0, 0, b"a", true).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  srv.finish(pb).unwrap();
  let (_, end_it) = write_new_pkt(&mut srv, Level::Data, 64);
  for it in end_it {
    srv.settle(it, Fate::Acked);
  }
  assert!(srv.release(pb));

  let pu = StreamId::new(2).unwrap();
  srv
    .receive(&StreamFrame::new(2, 0, b"b", true).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  assert!(srv.release(pu));

  let (wire, items) = take_control(&mut srv);
  assert_eq!(items.len(), 2);
  let frames = decode_frames(&wire);
  assert!(frames.contains(&Frame::MaxStreams(
    MaxStreamsFrame::new(StreamDir::Bidi, 3).unwrap()
  )));
  assert!(frames.contains(&Frame::MaxStreams(
    MaxStreamsFrame::new(StreamDir::Uni, 3).unwrap()
  )));

  // Lose both MAX_STREAMS frames -> re-queued in control ring.
  for it in items {
    srv.settle(it, Fate::Lost);
  }
  assert!(srv.has_control());

  // 1-byte buffer is too short: writes 0 and preserves both frames.
  let mut tiny = [0u8; 1];
  assert_eq!(srv.write_control(&mut tiny, |_| true), 0);
  assert!(srv.has_control());

  // Adequate buffer retransmits both; ACK clears control interest.
  let (wire2, items2) = take_control(&mut srv);
  assert_eq!(items2.len(), 2);
  let frames2 = decode_frames(&wire2);
  assert!(frames2.contains(&Frame::MaxStreams(
    MaxStreamsFrame::new(StreamDir::Bidi, 3).unwrap()
  )));
  assert!(frames2.contains(&Frame::MaxStreams(
    MaxStreamsFrame::new(StreamDir::Uni, 3).unwrap()
  )));
  for it in items2 {
    srv.settle(it, Fate::Acked);
  }
  assert!(!srv.has_control());
  check_invariants(&srv);
}

#[test]
fn streams_blocked_and_max_streams_2_60_bounds() {
  for dir in [StreamDir::Bidi, StreamDir::Uni] {
    let ms_ok = MaxStreamsFrame::new(dir, MAX_STREAMS_LIMIT).unwrap();
    assert_eq!(ms_ok.max_streams(), MAX_STREAMS_LIMIT);
    let ms_err = MaxStreamsFrame::new(dir, MAX_STREAMS_LIMIT + 1).unwrap_err();
    assert_eq!(
      ms_err,
      FrameError::MaxStreamsExceeded(MAX_STREAMS_LIMIT + 1)
    );
    assert_eq!(
      ms_err.to_transport(),
      Some(TransportError::FrameEncodingError)
    );

    let sb_ok = StreamsBlockedFrame::new(dir, MAX_STREAMS_LIMIT).unwrap();
    assert_eq!(sb_ok.max_streams(), MAX_STREAMS_LIMIT);
    let sb_err = StreamsBlockedFrame::new(dir, MAX_STREAMS_LIMIT + 1).unwrap_err();
    assert_eq!(
      sb_err,
      FrameError::MaxStreamsExceeded(MAX_STREAMS_LIMIT + 1)
    );
    assert_eq!(
      sb_err.to_transport(),
      Some(TransportError::FrameEncodingError)
    );
  }

  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli.handle_streams_blocked(&StreamsBlockedFrame::new(StreamDir::Bidi, 0).unwrap());
  cli.handle_streams_blocked(&StreamsBlockedFrame::new(StreamDir::Uni, MAX_STREAMS_LIMIT).unwrap());
  cli.handle_max_streams(&MaxStreamsFrame::new(StreamDir::Bidi, 1).unwrap());
  assert_eq!(cli.open(StreamDir::Bidi).unwrap().get(), 0);
  assert_eq!(cli.open(StreamDir::Uni), Err(OpenError::PeerLimit));
  cli.handle_max_streams(&MaxStreamsFrame::new(StreamDir::Uni, 1).unwrap());
  assert_eq!(cli.open(StreamDir::Uni).unwrap().get(), 2);
  check_invariants(&cli);
}

#[test]
fn even_stream_completion_doubles_max_streams_while_odd_remain_open() {
  let limits = Limits::new().with_max_peer_uni_streams(4);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();

  // Open and release only even-indexed peer uni streams (seq 0, 2, 4, 6).
  for seq in [0u64, 2, 4, 6] {
    let sid = StreamId::from_parts(seq, true, StreamDir::Uni).unwrap();
    srv
      .receive(&StreamFrame::new(sid.get(), 0, b"e", true).unwrap(), |p| {
        p.octets.len()
      })
      .unwrap();
    assert!(srv.release(sid));
    let _ = take_control(&mut srv);
  }
  // 4 even streams retired -> MAX_STREAMS doubled from 4 to 8 while odd 1, 3, 5 stay live.
  assert_eq!(srv.peer_advertised_streams(StreamDir::Uni), 8);
  assert_eq!(srv.live_streams(), 3);

  // Skipped odd streams 1, 3, 5 remain open and receive data cleanly.
  for seq in [1u64, 3, 5] {
    let sid = StreamId::from_parts(seq, true, StreamDir::Uni).unwrap();
    let mut got = Vec::new();
    srv
      .receive(
        &StreamFrame::new(sid.get(), 0, b"odd", true).unwrap(),
        |p| {
          got.extend_from_slice(p.octets);
          p.octets.len()
        },
      )
      .unwrap();
    assert_eq!(got, b"odd");
    assert!(srv.release(sid));
  }
  assert_eq!(srv.live_streams(), 0);
  check_invariants(&srv);
}

#[test]
fn out_of_order_stream_completion_collects_and_ignores_late_stream_frame() {
  let limits = Limits::new().with_max_peer_uni_streams(4);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();

  let s0 = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  let s1 = StreamId::from_parts(1, true, StreamDir::Uni).unwrap();
  let s2 = StreamId::from_parts(2, true, StreamDir::Uni).unwrap();

  // Complete in order 2, 0, 1.
  for sid in [s2, s0, s1] {
    srv
      .receive(&StreamFrame::new(sid.get(), 0, b"ok", true).unwrap(), |p| {
        p.octets.len()
      })
      .unwrap();
    assert!(srv.release(sid));
  }
  assert_eq!(srv.live_streams(), 0);

  // Late duplicate STREAM frames must not recreate active state.
  for sid in [s0, s1, s2] {
    srv
      .receive(
        &StreamFrame::new(sid.get(), 0, b"late", true).unwrap(),
        |_| panic!("reclaimed stream must not deliver bytes"),
      )
      .unwrap();
  }
  assert_eq!(srv.live_streams(), 0);
  check_invariants(&srv);
}

// ── Directionality, state errors & lifecycle ─────────────────────────────────

#[test]
fn unidirectional_halves_initial_state_and_invalid_shutdowns() {
  for is_client in [true, false] {
    let mut s: Streams<Vec<u8>, Global> =
      Streams::with_reserved(is_client, Limits::new(), Global).unwrap();
    s.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
      .unwrap();

    // Local uni: open for send, closed for receive.
    let lu = s.open(StreamDir::Uni).unwrap();
    assert!(s.inspect_stream(lu).unwrap().recv_ended);
    assert!(!s.inspect_stream(lu).unwrap().send_ended);
    assert!(s.read(lu).is_none());
    assert!(!s.stop(lu, 1));
    s.send(lu, b"tx".to_vec()).unwrap();
    assert_eq!(
      s.receive(&StreamFrame::new(lu.get(), 0, b"rx", false).unwrap(), |_| 0),
      Err(TransportError::StreamStateError)
    );

    // Peer uni: open for receive, closed for send.
    let pu = StreamId::from_parts(0, !is_client, StreamDir::Uni).unwrap();
    s.receive(&StreamFrame::new(pu.get(), 0, b"rx", false).unwrap(), |_| 0)
      .unwrap();
    assert!(s.inspect_stream(pu).unwrap().send_ended);
    assert!(!s.inspect_stream(pu).unwrap().recv_ended);
    assert_eq!(
      s.send(pu, b"tx".to_vec()).unwrap_err().1,
      SendError::InvalidState
    );
    assert_eq!(s.finish(pu), Err(SendError::InvalidState));
    assert!(!s.reset(pu, 1));

    // Local bidi and peer bidi: both halves start open.
    let lb = s.open(StreamDir::Bidi).unwrap();
    assert!(!s.inspect_stream(lb).unwrap().send_ended);
    assert!(!s.inspect_stream(lb).unwrap().recv_ended);
    s.send(lb, b"ok".to_vec()).unwrap();

    let pb = StreamId::from_parts(0, !is_client, StreamDir::Bidi).unwrap();
    s.receive(&StreamFrame::new(pb.get(), 0, b"in", false).unwrap(), |_| 0)
      .unwrap();
    assert!(!s.inspect_stream(pb).unwrap().send_ended);
    assert!(!s.inspect_stream(pb).unwrap().recv_ended);
    s.send(pb, b"out".to_vec()).unwrap();
    check_invariants(&s);
  }
}

#[test]
fn frames_on_unopened_local_and_wrong_dir_uni_fail_stream_state() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();

  // Unopened local bidi (0) and unopened local uni (2): all five frames fail with STREAM_STATE_ERROR.
  for raw in [0u64, 2] {
    assert_eq!(
      cli.receive(&StreamFrame::new(raw, 0, b"x", false).unwrap(), |_| 0),
      Err(TransportError::StreamStateError)
    );
    assert_eq!(
      cli.handle_reset_stream(&ResetStreamFrame::new(raw, 1, 0).unwrap()),
      Err(TransportError::StreamStateError)
    );
    assert_eq!(
      cli.handle_stop_sending(&StopSendingFrame::new(raw, 1).unwrap()),
      Err(TransportError::StreamStateError)
    );
    assert_eq!(
      cli.handle_max_stream_data(&MaxStreamDataFrame::new(raw, 100).unwrap()),
      Err(TransportError::StreamStateError)
    );
    assert_eq!(
      cli.handle_stream_data_blocked(&StreamDataBlockedFrame::new(raw, 0).unwrap()),
      Err(TransportError::StreamStateError)
    );
  }

  // Opened local uni (send-only): receive-side frames fail with STREAM_STATE_ERROR.
  let lu = cli.open(StreamDir::Uni).unwrap();
  assert_eq!(
    cli.receive(&StreamFrame::new(lu.get(), 0, b"x", false).unwrap(), |_| 0),
    Err(TransportError::StreamStateError)
  );
  assert_eq!(
    cli.handle_reset_stream(&ResetStreamFrame::new(lu.get(), 1, 0).unwrap()),
    Err(TransportError::StreamStateError)
  );
  assert_eq!(
    cli.handle_stream_data_blocked(&StreamDataBlockedFrame::new(lu.get(), 0).unwrap()),
    Err(TransportError::StreamStateError)
  );

  // Peer uni (receive-only): send-side frames fail with STREAM_STATE_ERROR, STREAM_DATA_BLOCKED accepted.
  let pu = StreamId::from_parts(0, false, StreamDir::Uni).unwrap();
  assert_eq!(
    cli.handle_stop_sending(&StopSendingFrame::new(pu.get(), 1).unwrap()),
    Err(TransportError::StreamStateError)
  );
  assert_eq!(
    cli.handle_max_stream_data(&MaxStreamDataFrame::new(pu.get(), 100).unwrap()),
    Err(TransportError::StreamStateError)
  );
  cli
    .handle_stream_data_blocked(&StreamDataBlockedFrame::new(pu.get(), 0).unwrap())
    .unwrap();
  // Peer bidi also accepts STREAM_DATA_BLOCKED.
  let pb = StreamId::from_parts(0, false, StreamDir::Bidi).unwrap();
  cli
    .handle_stream_data_blocked(&StreamDataBlockedFrame::new(pb.get(), 0).unwrap())
    .unwrap();
  check_invariants(&cli);
}

#[test]
fn closed_reclaimed_streams_ignore_all_late_frames_and_reject_sends() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();

  // Nonexistent stream shutdowns return false.
  let ghost = StreamId::new(40).unwrap();
  assert!(!cli.reset(ghost, 1));
  assert!(!cli.stop(ghost, 1));

  // Complete and reclaim: (1) local bidi 0, (2) peer bidi 1, (3) peer uni 3.
  let lb = cli.open(StreamDir::Bidi).unwrap();
  cli.finish(lb).unwrap();
  let (_, items) = write_new_pkt(&mut cli, Level::Data, 64);
  for it in items {
    cli.settle(it, Fate::Acked);
  }
  cli
    .receive(&StreamFrame::new(lb.get(), 0, b"ok", true).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  assert!(cli.release(lb));

  let pb = StreamId::new(1).unwrap();
  cli
    .receive(&StreamFrame::new(pb.get(), 0, b"ok", true).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  cli.finish(pb).unwrap();
  let (_, items) = write_new_pkt(&mut cli, Level::Data, 64);
  for it in items {
    cli.settle(it, Fate::Acked);
  }
  assert!(cli.release(pb));

  let pu = StreamId::new(3).unwrap();
  cli
    .receive(&StreamFrame::new(pu.get(), 0, b"ok", true).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  assert!(cli.release(pu));
  assert_eq!(cli.live_streams(), 0);

  // All five late frames on reclaimed bidi streams are silently ignored without reopening.
  for sid in [lb, pb] {
    cli
      .receive(
        &StreamFrame::new(sid.get(), 0, b"ok", true).unwrap(),
        |_| panic!("reclaimed stream must not deliver bytes"),
      )
      .unwrap();
    cli
      .handle_reset_stream(&ResetStreamFrame::new(sid.get(), 1, 2).unwrap())
      .unwrap();
    cli
      .handle_stop_sending(&StopSendingFrame::new(sid.get(), 1).unwrap())
      .unwrap();
    cli
      .handle_max_stream_data(&MaxStreamDataFrame::new(sid.get(), 999).unwrap())
      .unwrap();
    cli
      .handle_stream_data_blocked(&StreamDataBlockedFrame::new(sid.get(), 0).unwrap())
      .unwrap();
    assert_eq!(
      cli.send(sid, b"x".to_vec()).unwrap_err().1,
      SendError::InvalidState
    );
    assert_eq!(cli.finish(sid), Err(SendError::InvalidState));
    assert!(!cli.reset(sid, 1));
    assert!(!cli.stop(sid, 1));
  }
  // Reclaimed peer uni ignores receive-side late frames.
  cli
    .receive(&StreamFrame::new(pu.get(), 0, b"ok", true).unwrap(), |_| {
      panic!("reclaimed uni stream must not deliver bytes")
    })
    .unwrap();
  cli
    .handle_reset_stream(&ResetStreamFrame::new(pu.get(), 1, 2).unwrap())
    .unwrap();
  cli
    .handle_stream_data_blocked(&StreamDataBlockedFrame::new(pu.get(), 0).unwrap())
    .unwrap();
  assert_eq!(cli.live_streams(), 0);
  check_invariants(&cli);
}

#[test]
fn bidi_stream_reclaims_only_after_both_halves_finish() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();

  // Case 1: FIN + out-of-order data acked on send half, recv still open -> stays live even after release.
  let s0 = cli.open(StreamDir::Bidi).unwrap();
  cli.send(s0, vec![0xaa; 1_500]).unwrap();
  cli.finish(s0).unwrap();
  let (_, p1) = write_new_pkt(&mut cli, Level::Data, 1_120);
  let (_, p2) = write_new_pkt(&mut cli, Level::Data, 1_120);
  assert!(cli.release(s0));
  for it in p2 {
    cli.settle(it, Fate::Acked);
  }
  assert!(!cli.inspect_stream(s0).unwrap().send_ended);
  for it in p1 {
    cli.settle(it, Fate::Acked);
  }
  assert!(cli.inspect_stream(s0).unwrap().send_ended);
  assert_eq!(cli.live_streams(), 1);
  // Finishing receive half now reclaims s0.
  cli
    .receive(
      &StreamFrame::new(s0.get(), 0, b"reply", true).unwrap(),
      |p| p.octets.len(),
    )
    .unwrap();
  assert_eq!(cli.live_streams(), 0);

  // Case 2: RESET_STREAM acknowledged while recv is open -> stays live until recv ends.
  let s1 = cli.open(StreamDir::Bidi).unwrap();
  assert!(cli.reset(s1, 3));
  let (_, r_items) = take_control(&mut cli);
  cli.settle(r_items[0], Fate::Acked);
  assert!(cli.release(s1));
  assert_eq!(cli.live_streams(), 1);
  cli
    .receive(&StreamFrame::new(s1.get(), 0, b"end", true).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  assert_eq!(cli.live_streams(), 0);
  // Post-close settle is a safe no-op.
  cli.settle(r_items[0], Fate::Acked);
  assert_eq!(cli.live_streams(), 0);
  check_invariants(&cli);
}

#[test]
fn uni_stream_reclaims_when_single_active_half_finishes() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();

  let lu = cli.open(StreamDir::Uni).unwrap();
  cli.send(lu, b"abc".to_vec()).unwrap();
  cli.finish(lu).unwrap();
  let (_, items) = write_new_pkt(&mut cli, Level::Data, 128);
  assert!(cli.release(lu));
  assert_eq!(cli.live_streams(), 1);
  for it in items {
    cli.settle(it, Fate::Acked);
  }
  assert_eq!(cli.live_streams(), 0);

  let pu = StreamId::from_parts(0, false, StreamDir::Uni).unwrap();
  cli
    .receive(&StreamFrame::new(pu.get(), 0, b"xyz", true).unwrap(), |_| 0)
    .unwrap();
  assert!(cli.release(pu));
  // Unread data still held until consumed.
  assert_eq!(cli.live_streams(), 1);
  assert_eq!(cli.consume(pu, 3).octets(), 3);
  assert_eq!(cli.live_streams(), 0);
  check_invariants(&cli);
}

#[test]
fn bidi_write_fin_and_stop_read_delivers_payload_and_closes_halves() {
  let (mut cli, mut srv) = make_pair(Limits::new());
  let id = cli.open(StreamDir::Bidi).unwrap();
  cli.send(id, b"payload".to_vec()).unwrap();
  cli.finish(id).unwrap();
  assert!(cli.stop(id, 5));

  let (ctrl, c_it) = take_control(&mut cli);
  let (data, d_it) = write_new_pkt(&mut cli, Level::Data, 256);
  let mut got = Vec::new();
  let mut saw_end = false;
  deliver_payload(
    &mut srv,
    Level::Data,
    &data,
    |_, _, bytes, end| {
      got.extend_from_slice(bytes);
      saw_end |= end;
      bytes.len()
    },
    |_, _| 0,
  )
  .unwrap();
  deliver_payload(&mut srv, Level::Data, &ctrl, |_, _, _, _| 0, |_, _| 0).unwrap();
  assert_eq!(got, b"payload");
  assert!(saw_end);

  // Server replies with RESET_STREAM in response to STOP_SENDING.
  let (srv_ctrl, _) = take_control(&mut srv);
  deliver_payload(&mut cli, Level::Data, &srv_ctrl, |_, _, _, _| 0, |_, _| 0).unwrap();
  for it in c_it.into_iter().chain(d_it) {
    cli.settle(it, Fate::Acked);
  }
  // Both halves ended: further stop() and reset() return false.
  assert!(!cli.stop(id, 6));
  assert!(!cli.reset(id, 7));
  check_invariants(&cli);
  check_invariants(&srv);
}

#[test]
fn bidi_collect_waits_for_all_acks_reads_events_but_ignores_stop_after_local_reset() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();

  let id = cli.open(StreamDir::Bidi).unwrap();
  assert!(cli.reset(id, 19));
  let (_, r_it) = take_control(&mut cli);

  // Peer STOP_SENDING arriving after local reset emits NO Stopped event.
  cli
    .handle_stop_sending(&StopSendingFrame::new(id.get(), 77).unwrap())
    .unwrap();
  assert!(drain_events(&mut cli).is_empty());

  // Peer sends data+FIN unread: stream stays alive until read + reset ACK + release.
  cli
    .receive(&StreamFrame::new(id.get(), 0, b"hi", true).unwrap(), |_| 0)
    .unwrap();
  cli.settle(r_it[0], Fate::Acked);
  assert_eq!(cli.live_streams(), 1);
  assert_eq!(cli.consume(id, 2).octets(), 2);
  assert!(cli.release(id));
  assert_eq!(cli.live_streams(), 0);
  check_invariants(&cli);
}

#[test]
fn peer_bidi_full_duplex_ooo_recv_and_send_preserves_stream_id() {
  let (mut cli, mut srv) = make_pair(Limits::new());
  let id = cli.open(StreamDir::Bidi).unwrap();
  assert_eq!(id.get(), 0);

  // Client sends out-of-order frames [5..10)+FIN then [0..5) to server.
  srv
    .receive(&StreamFrame::new(0, 5, b"world", true).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(
    drain_events(&mut srv),
    [StreamEvent::Opened {
      stream: id,
      number: None,
    }]
  );
  // Server simultaneously sends response + FIN on the peer-initiated bidi stream.
  srv.send(id, b"reply".to_vec()).unwrap();
  srv.finish(id).unwrap();
  let (srv_wire, srv_items) = write_new_pkt(&mut srv, Level::Data, 256);

  let mut srv_got = Vec::new();
  let mut srv_end = false;
  srv
    .receive(&StreamFrame::new(0, 0, b"hello", false).unwrap(), |p| {
      assert_eq!(p.stream, id);
      srv_got.extend_from_slice(p.octets);
      srv_end |= p.end;
      p.octets.len()
    })
    .unwrap();
  assert_eq!(srv_got, b"helloworld");
  assert!(srv_end);

  let mut cli_got = Vec::new();
  let mut cli_end = false;
  deliver_payload(
    &mut cli,
    Level::Data,
    &srv_wire,
    |sid, _, data, end| {
      assert_eq!(sid, id);
      cli_got.extend_from_slice(data);
      cli_end |= end;
      data.len()
    },
    |_, _| 0,
  )
  .unwrap();
  assert_eq!(cli_got, b"reply");
  assert!(cli_end);

  for it in srv_items {
    srv.settle(it, Fate::Acked);
  }
  assert_eq!(
    drain_events(&mut srv),
    [StreamEvent::Finished {
      stream: id,
      number: None,
    }]
  );
  check_invariants(&cli);
  check_invariants(&srv);
}

// ── Send data, FIN, selective loss & offset limits ───────────────────────────

#[test]
fn multi_write_reassembles_across_packets_and_rejects_write_after_finish() {
  let (mut cli, mut srv) = make_pair(Limits::new());
  let id = cli.open(StreamDir::Bidi).unwrap();

  // Multiple sequential writes coalesce contiguously and split across constrained packets.
  cli.send(id, b"hello ".to_vec()).unwrap();
  cli.send(id, b"world".to_vec()).unwrap();
  cli.send(id, b"12345678".to_vec()).unwrap();
  assert_eq!(cli.inspect_stream(id).unwrap().queued_end, 19);
  cli.finish(id).unwrap();

  // Writing non-empty data after finish() fails with InvalidState.
  assert_eq!(
    cli.send(id, b"extra".to_vec()).unwrap_err().1,
    SendError::InvalidState
  );

  // Send in small packets: FIN must appear ONLY on the final packet.
  let mut all_items = Vec::new();
  let mut delivered = Vec::new();
  let mut fin_packets = 0usize;
  let mut pkt_count = 0usize;
  let mut frame_count = 0usize;
  while cli.has_new(Level::Data) {
    let (wire, items) = write_new_pkt(&mut cli, Level::Data, 100);
    assert!(!wire.is_empty());
    pkt_count += 1;
    let frames = decode_frames(&wire);
    frame_count += frames.len();
    for f in &frames {
      if let Frame::Stream(sf) = f
        && sf.fin()
      {
        fin_packets += 1;
      }
    }
    deliver_payload(
      &mut srv,
      Level::Data,
      &wire,
      |_, _, data, _| {
        delivered.extend_from_slice(data);
        data.len()
      },
      |_, _| 0,
    )
    .unwrap();
    all_items.extend(items);
  }
  assert_eq!(pkt_count, 1);
  assert_eq!(frame_count, 1);
  assert_eq!(fin_packets, 1);
  assert_eq!(delivered, b"hello world12345678");
  assert_eq!(all_items.len(), 4); // 3 coalesced chunk items + 1 End item in 1 packet
  assert_eq!(
    drain_events(&mut srv),
    [StreamEvent::Opened {
      stream: id,
      number: None,
    }]
  );
  // All bytes remain unacknowledged until ACKed.
  assert_eq!(cli.inspect_stream(id).unwrap().open_octets, 19);
  assert!(!cli.inspect_stream(id).unwrap().send_ended);
  for it in all_items {
    cli.settle(it, Fate::Acked);
  }
  assert_eq!(cli.inspect_stream(id).unwrap().open_octets, 0);
  assert!(cli.inspect_stream(id).unwrap().send_ended);

  // Larger data splits across multiple packets with FIN only on the last packet.
  let s2 = cli.open(StreamDir::Uni).unwrap();
  let big: Vec<u8> = (0usize..2_600).map(|i| (i & 0xff) as u8).collect();
  cli.send(s2, big.clone()).unwrap();
  cli.finish(s2).unwrap();
  let mut got2 = Vec::new();
  let mut saw_fin_at = Vec::new();
  let mut items2 = Vec::new();
  while cli.has_new(Level::Data) {
    let (wire, its) = write_new_pkt(&mut cli, Level::Data, 1_120);
    assert!(!wire.is_empty());
    let has_fin = decode_frames(&wire)
      .iter()
      .any(|f| matches!(f, Frame::Stream(sf) if sf.fin()));
    saw_fin_at.push(has_fin);
    deliver_payload(
      &mut srv,
      Level::Data,
      &wire,
      |_, _, d, _| {
        got2.extend_from_slice(d);
        d.len()
      },
      |_, _| 0,
    )
    .unwrap();
    items2.extend(its);
  }
  assert_eq!(saw_fin_at.len(), 3);
  assert_eq!(saw_fin_at, [false, false, true]);
  assert_eq!(got2, big);
  // Partial ACK does not complete send half until all frames are acked.
  cli.settle(items2[0], Fate::Acked);
  assert!(!cli.inspect_stream(s2).unwrap().send_ended);
  for it in &items2[1..] {
    cli.settle(*it, Fate::Acked);
  }
  assert!(cli.inspect_stream(s2).unwrap().send_ended);

  // Raising send window and writing more advances offset contiguously (100..200).
  let mut c3: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  c3.peer_limits(peer_limits_for(1_000, 100, 4, 4, None))
    .unwrap();
  let s3 = c3.open(StreamDir::Uni).unwrap();
  c3.send(s3, vec![1u8; 100]).unwrap();
  let (w_a, _) = write_new_pkt(&mut c3, Level::Data, 200);
  assert!(matches!(
    decode_frames(&w_a).as_slice(),
    [Frame::Stream(sf)] if sf.offset() == 0 && sf.data().len() == 100
  ));
  c3.handle_max_stream_data(&MaxStreamDataFrame::new(s3.get(), 200).unwrap())
    .unwrap();
  c3.send(s3, vec![2u8; 100]).unwrap();
  let (w_b, _) = write_new_pkt(&mut c3, Level::Data, 200);
  assert!(matches!(
    decode_frames(&w_b).as_slice(),
    [Frame::Stream(sf)] if sf.offset() == 100 && sf.data().len() == 100
  ));
  check_invariants(&cli);
  check_invariants(&srv);
  check_invariants(&c3);
}

#[test]
fn concurrent_streams_demultiplex_independently_in_any_read_order() {
  let (mut cli, mut srv) = make_pair(Limits::new());
  let s0 = cli.open(StreamDir::Uni).unwrap();
  let s1 = cli.open(StreamDir::Uni).unwrap();
  let s2 = cli.open(StreamDir::Uni).unwrap();

  cli.send(s0, b"alpha".to_vec()).unwrap();
  cli.finish(s0).unwrap();
  cli.send(s1, b"bravo!".to_vec()).unwrap();
  cli.finish(s1).unwrap();
  cli.send(s2, b"charlie".to_vec()).unwrap();
  cli.finish(s2).unwrap();

  // Pack all three streams in one flight and buffer on peer without immediate take.
  let (wire, _) = write_new_pkt(&mut cli, Level::Data, 1_200);
  deliver_payload(&mut srv, Level::Data, &wire, |_, _, _, _| 0, |_, _| 0).unwrap();

  // Read in reverse order (s2, s0, s1).
  assert_eq!(read_all_buffered(&mut srv, s2), (b"charlie".to_vec(), true));
  assert_eq!(read_all_buffered(&mut srv, s0), (b"alpha".to_vec(), true));
  assert_eq!(read_all_buffered(&mut srv, s1), (b"bravo!".to_vec(), true));
  check_invariants(&cli);
  check_invariants(&srv);
}

#[test]
fn finish_coalesces_fin_onto_unsent_data_and_emits_empty_fin_at_zero() {
  let (mut cli, mut srv) = make_pair(Limits::new());

  // Non-empty write followed by finish() coalesces FIN onto the data frame.
  let s0 = cli.open(StreamDir::Uni).unwrap();
  cli.send(s0, b"hello".to_vec()).unwrap();
  cli.finish(s0).unwrap();
  let (w0, it0) = write_new_pkt(&mut cli, Level::Data, 256);
  assert_eq!(it0.len(), 2);
  let frames0 = decode_frames(&w0);
  assert_eq!(frames0.len(), 1);
  assert!(matches!(frames0[0], Frame::Stream(sf) if sf.data() == b"hello" && sf.fin()));
  for it in it0 {
    cli.settle(it, Fate::Acked);
  }
  assert!(cli.inspect_stream(s0).unwrap().send_ended);

  // Finishing with zero written bytes emits a single empty STREAM+FIN at offset 0.
  let s1 = cli.open(StreamDir::Uni).unwrap();
  cli.finish(s1).unwrap();
  let (w1, it1) = write_new_pkt(&mut cli, Level::Data, 64);
  assert_eq!(it1.len(), 1);
  let frames1 = decode_frames(&w1);
  assert_eq!(frames1.len(), 1);
  assert!(
    matches!(frames1[0], Frame::Stream(sf) if sf.offset() == 0 && sf.data().is_empty() && sf.fin())
  );
  // Emits nothing further while awaiting ACK.
  assert!(!cli.has_new(Level::Data));
  assert!(write_new_pkt(&mut cli, Level::Data, 64).0.is_empty());

  // Deliver empty offset-0 FIN to peer -> EOF delivered and recv_ended set.
  let mut saw_end = false;
  deliver_payload(
    &mut srv,
    Level::Data,
    &w1,
    |_, _, data, end| {
      assert!(data.is_empty());
      saw_end = end;
      0
    },
    |_, _| 0,
  )
  .unwrap();
  assert!(saw_end);
  assert!(srv.inspect_stream(s1).unwrap().recv_ended);

  cli.settle(it1[0], Fate::Acked);
  assert!(cli.inspect_stream(s1).unwrap().send_ended);
  check_invariants(&cli);
  check_invariants(&srv);
}

#[test]
fn empty_fin_after_sent_data_delivers_eof_once() {
  let (mut cli, mut srv) = make_pair(Limits::new());
  let id = cli.open(StreamDir::Uni).unwrap();
  cli.send(id, b"data".to_vec()).unwrap();
  let (w_data, it_data) = write_new_pkt(&mut cli, Level::Data, 128);
  assert!(matches!(
    decode_frames(&w_data).as_slice(),
    [Frame::Stream(sf)] if sf.data() == b"data" && !sf.fin()
  ));

  let mut got = Vec::new();
  deliver_payload(
    &mut srv,
    Level::Data,
    &w_data,
    |_, _, d, end| {
      assert!(!end);
      got.extend_from_slice(d);
      d.len()
    },
    |_, _| 0,
  )
  .unwrap();
  assert_eq!(got, b"data");

  // Call finish() AFTER data was emitted -> stream becomes sendable for empty FIN at offset 4.
  cli.finish(id).unwrap();
  assert!(cli.has_new(Level::Data));
  let (w_fin, it_fin) = write_new_pkt(&mut cli, Level::Data, 64);
  assert!(!cli.has_new(Level::Data));
  assert!(matches!(
    decode_frames(&w_fin).as_slice(),
    [Frame::Stream(sf)] if sf.offset() == 4 && sf.data().is_empty() && sf.fin()
  ));

  // In DataSent, stream is not complete until BOTH data and FIN are acknowledged.
  cli.settle(it_data[0], Fate::Acked);
  assert!(!cli.inspect_stream(id).unwrap().send_ended);
  assert!(drain_events(&mut cli).is_empty());
  cli.settle(it_fin[0], Fate::Acked);
  assert!(cli.inspect_stream(id).unwrap().send_ended);
  assert_eq!(
    drain_events(&mut cli),
    [StreamEvent::Finished {
      stream: id,
      number: None,
    }]
  );

  // Deliver empty FIN to peer -> EOF delivered once; duplicate FIN does not re-notify.
  let mut eof_count = 0usize;
  deliver_payload(
    &mut srv,
    Level::Data,
    &w_fin,
    |_, _, d, end| {
      assert!(d.is_empty());
      if end {
        eof_count += 1;
      }
      0
    },
    |_, _| 0,
  )
  .unwrap();
  assert_eq!(eof_count, 1);
  assert!(srv.inspect_stream(id).unwrap().recv_ended);

  deliver_payload(
    &mut srv,
    Level::Data,
    &w_fin,
    |_, _, _, _| {
      eof_count += 1;
      0
    },
    |_, _| 0,
  )
  .unwrap();
  assert_eq!(eof_count, 1);
  check_invariants(&cli);
  check_invariants(&srv);
}

#[test]
fn remote_bidi_empty_finish_sends_fin_and_delivers_eof() {
  let (mut cli, mut srv) = make_pair(Limits::new());
  let id = cli.open(StreamDir::Bidi).unwrap();
  cli.send(id, b"ping".to_vec()).unwrap();
  let (w_req, _) = write_new_pkt(&mut cli, Level::Data, 128);
  deliver_payload(
    &mut srv,
    Level::Data,
    &w_req,
    |_, _, d, _| d.len(),
    |_, _| 0,
  )
  .unwrap();

  // Server closes send half of remote-initiated bidi stream with 0 bytes written.
  srv.finish(id).unwrap();
  let (w_fin, _) = write_new_pkt(&mut srv, Level::Data, 64);
  assert!(matches!(
    decode_frames(&w_fin).as_slice(),
    [Frame::Stream(sf)] if sf.stream_id() == id.get() && sf.offset() == 0 && sf.data().is_empty() && sf.fin()
  ));

  let mut saw_end = false;
  deliver_payload(
    &mut cli,
    Level::Data,
    &w_fin,
    |sid, _, d, end| {
      assert_eq!(sid, id);
      assert!(d.is_empty());
      saw_end = end;
      0
    },
    |_, _| 0,
  )
  .unwrap();
  assert!(saw_end);
  assert!(cli.inspect_stream(id).unwrap().recv_ended);
  check_invariants(&cli);
  check_invariants(&srv);
}

#[test]
fn local_finish_before_peer_empty_fin_still_delivers_peer_eof() {
  let (mut cli, mut srv) = make_pair(Limits::new());
  let id = cli.open(StreamDir::Bidi).unwrap();
  cli.send(id, b"req".to_vec()).unwrap();
  cli.finish(id).unwrap();
  let (w_req, items) = write_new_pkt(&mut cli, Level::Data, 128);
  deliver_payload(
    &mut srv,
    Level::Data,
    &w_req,
    |_, _, d, _| d.len(),
    |_, _| 0,
  )
  .unwrap();
  // Client finishes and acknowledges its send half before reading peer FIN.
  for it in items {
    cli.settle(it, Fate::Acked);
  }
  assert!(cli.inspect_stream(id).unwrap().send_ended);
  assert_eq!(cli.live_streams(), 1);

  // Server sends empty FIN; client still observes EOF cleanly.
  srv.finish(id).unwrap();
  let (w_fin, _) = write_new_pkt(&mut srv, Level::Data, 64);
  let mut saw_end = false;
  deliver_payload(
    &mut cli,
    Level::Data,
    &w_fin,
    |_, _, d, end| {
      assert!(d.is_empty());
      saw_end = end;
      0
    },
    |_, _| 0,
  )
  .unwrap();
  assert!(saw_end);
  assert!(cli.inspect_stream(id).unwrap().recv_ended);
  assert!(cli.release(id));
  assert_eq!(cli.live_streams(), 0);
  check_invariants(&cli);
}

#[test]
fn acking_data_while_fin_unsent_keeps_stream_open_until_fin_acked() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = cli.open(StreamDir::Uni).unwrap();
  cli.send(id, b"hello".to_vec()).unwrap();
  let (_, data_items) = write_new_pkt(&mut cli, Level::Data, 128);

  // Queue zero-length FIN unsent, then acknowledge all prior data.
  cli.finish(id).unwrap();
  cli.settle(data_items[0], Fate::Acked);
  assert!(!cli.inspect_stream(id).unwrap().send_ended);
  assert!(drain_events(&mut cli).is_empty());
  assert!(cli.has_new(Level::Data));

  // Emit and acknowledge the zero-length FIN.
  let (w_fin, fin_items) = write_new_pkt(&mut cli, Level::Data, 64);
  assert!(matches!(
    decode_frames(&w_fin).as_slice(),
    [Frame::Stream(sf)] if sf.offset() == 5 && sf.data().is_empty() && sf.fin()
  ));
  cli.settle(fin_items[0], Fate::Acked);
  assert!(cli.inspect_stream(id).unwrap().send_ended);
  assert_eq!(
    drain_events(&mut cli),
    [StreamEvent::Finished {
      stream: id,
      number: None,
    }]
  );
  check_invariants(&cli);
}

#[test]
fn header_only_packet_room_emits_no_empty_non_fin_stream_frame() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(0, 1_000, 4, 4, None))
    .unwrap();
  let id = cli.open(StreamDir::Uni).unwrap();

  // Unblock connection window via MAX_DATA and queue 10 bytes.
  cli.handle_max_data(&MaxDataFrame::new(1_000).unwrap());
  cli.send(id, b"0123456789".to_vec()).unwrap();

  // 1, 2, or 3 bytes fits at most the STREAM header with 0 payload -> must write 0!
  for room in [1usize, 2, 3] {
    let (wire, items) = write_new_pkt(&mut cli, Level::Data, room);
    assert!(
      wire.is_empty(),
      "room {room} must not emit empty non-FIN frame"
    );
    assert!(items.is_empty());
    assert_eq!(cli.inspect_stream(id).unwrap().sent_end, 0);
  }

  // Once adequate room is available, all 10 bytes emit cleanly.
  let (wire, items) = write_new_pkt(&mut cli, Level::Data, 64);
  assert_eq!(items.len(), 1);
  assert!(matches!(
    decode_frames(&wire).as_slice(),
    [Frame::Stream(sf)] if sf.data() == b"0123456789" && !sf.fin()
  ));
  check_invariants(&cli);
}

#[test]
fn selective_loss_retransmits_only_lost_slices_and_respects_acked_fin() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();

  // Part 1: 3 packets of data + FIN; lose middle packet only while acking prefix and tail+FIN.
  let s0 = cli.open(StreamDir::Uni).unwrap();
  cli.send(s0, vec![0x11; 500]).unwrap();
  let (_, p1) = write_new_pkt(&mut cli, Level::Data, 600);
  cli.send(s0, vec![0x22; 500]).unwrap();
  let (_, p2) = write_new_pkt(&mut cli, Level::Data, 600);
  cli.send(s0, vec![0x33; 200]).unwrap();
  cli.finish(s0).unwrap();
  let (_, p3) = write_new_pkt(&mut cli, Level::Data, 600);
  assert_eq!(p3.len(), 2); // Octets + End

  cli.settle(p1[0], Fate::Acked);
  cli.settle(p2[0], Fate::Lost);
  for it in &p3 {
    cli.settle(*it, Fate::Acked);
  }
  assert!(!cli.inspect_stream(s0).unwrap().send_ended);
  assert!(cli.has_waiting(Level::Data));

  // Retransmission emits ONLY [500..1000) with fin=false (FIN already acked!).
  let (re_wire, re_it) = write_again_pkt(&mut cli, Level::Data, 600);
  assert_eq!(re_it.len(), 1);
  assert!(matches!(
    decode_frames(&re_wire).as_slice(),
    [Frame::Stream(sf)] if sf.offset() == 500 && sf.data() == [0x22; 500] && !sf.fin()
  ));
  cli.settle(re_it[0], Fate::Acked);
  assert!(cli.inspect_stream(s0).unwrap().send_ended);
  assert!(!cli.has_new(Level::Data));
  assert!(!cli.has_waiting(Level::Data));
  assert_eq!(cli.live_chunks(), 0);

  // Settling FIN lost after send_ended emits no duplicate FIN frame.
  cli.settle(p3[1], Fate::Lost);
  assert!(!cli.has_waiting(Level::Data));
  assert!(write_again_pkt(&mut cli, Level::Data, 128).0.is_empty());

  // Part 2: lose tail + FIN after acking prefix -> retransmits tail AND FIN.
  let s1 = cli.open(StreamDir::Uni).unwrap();
  cli.send(s1, b"first".to_vec()).unwrap();
  let (_, q1) = write_new_pkt(&mut cli, Level::Data, 128);
  cli.send(s1, b"last".to_vec()).unwrap();
  cli.finish(s1).unwrap();
  let (_, q2) = write_new_pkt(&mut cli, Level::Data, 128);
  cli.settle(q1[0], Fate::Acked);
  for it in &q2 {
    cli.settle(*it, Fate::Lost);
  }
  let (re2_wire, re2_it) = write_again_pkt(&mut cli, Level::Data, 256);
  let frames2 = decode_frames(&re2_wire);
  assert!(
    frames2
      .iter()
      .any(|f| matches!(f, Frame::Stream(sf) if sf.offset() == 5 && sf.data() == b"last"))
  );
  assert!(
    frames2
      .iter()
      .any(|f| matches!(f, Frame::Stream(sf) if sf.offset() == 9 && sf.fin()))
  );
  for it in re2_it {
    cli.settle(it, Fate::Acked);
  }
  assert!(cli.inspect_stream(s1).unwrap().send_ended);
  assert_eq!(cli.live_chunks(), 0);

  // Part 3: single chunk split into 3 slices; losing middle slice (at > 0) retransmits exact slice.
  let s2 = cli.open(StreamDir::Uni).unwrap();
  let mut payload = Vec::with_capacity(300);
  for i in 0..300usize {
    payload.push((i % 251) as u8);
  }
  cli.send(s2, payload.clone()).unwrap();
  let (w_a, i_a) = write_new_pkt(&mut cli, Level::Data, 110);
  let (w_b, i_b) = write_new_pkt(&mut cli, Level::Data, 110);
  let (w_c, i_c) = write_new_pkt(&mut cli, Level::Data, 200);
  assert!(!cli.has_new(Level::Data));
  let fa_frames = decode_frames(&w_a);
  let [Frame::Stream(fa)] = fa_frames.as_slice() else {
    panic!("expected single STREAM frame in slice A");
  };
  let fb_frames = decode_frames(&w_b);
  let [Frame::Stream(fb)] = fb_frames.as_slice() else {
    panic!("expected single STREAM frame in slice B");
  };
  let fc_frames = decode_frames(&w_c);
  let [Frame::Stream(fc)] = fc_frames.as_slice() else {
    panic!("expected single STREAM frame in slice C");
  };
  let mid_off = fb.offset();
  let mid_len = fb.data().len();
  assert!(mid_off > 0);
  assert_eq!(fa.data().len() + mid_len + fc.data().len(), 300);
  for it in i_a.into_iter().chain(i_c) {
    cli.settle(it, Fate::Acked);
  }
  assert_eq!(i_b.len(), 1);
  cli.settle(i_b[0], Fate::Lost);
  let (re3_wire, re3_it) = write_again_pkt(&mut cli, Level::Data, 200);
  assert_eq!(re3_it.len(), 1);
  let mid_start = mid_off as usize;
  assert!(matches!(
    decode_frames(&re3_wire).as_slice(),
    [Frame::Stream(sf)] if sf.offset() == mid_off && sf.data() == &payload[mid_start..mid_start + mid_len] && !sf.fin()
  ));
  cli.settle(re3_it[0], Fate::Acked);
  assert_eq!(cli.live_chunks(), 0);
  check_invariants(&cli);
}

#[test]
fn retransmitted_lost_slices_precede_fresh_unsent_data_with_fin() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = cli.open(StreamDir::Uni).unwrap();

  cli.send(id, b"0123".to_vec()).unwrap();
  let (_, p0) = write_new_pkt(&mut cli, Level::Data, 64);
  cli.send(id, b"45678".to_vec()).unwrap();
  let (_, p1) = write_new_pkt(&mut cli, Level::Data, 64);
  cli.send(id, b"9abcd".to_vec()).unwrap();
  let (_, p2) = write_new_pkt(&mut cli, Level::Data, 64);
  // Queue fresh trailing data + FIN.
  cli.send(id, b"efghi".to_vec()).unwrap();
  cli.finish(id).unwrap();

  // Lose [4..9) then [0..4), ACK [9..14).
  cli.settle(p1[0], Fate::Lost);
  cli.settle(p0[0], Fate::Lost);
  cli.settle(p2[0], Fate::Acked);

  // Coalesce write_again then write_new into one packet: lost slices come FIRST, fresh + FIN follow!
  let mut buf = [0u8; 256];
  let n1 = cli.write_again(Level::Data, &mut buf, |_| true);
  let n2 = cli.write_new(Level::Data, &mut buf[n1..], |_| true);
  let frames = decode_frames(&buf[..n1 + n2]);
  assert_eq!(frames.len(), 3);
  assert!(
    matches!(frames[0], Frame::Stream(sf) if sf.offset() == 4 && sf.data() == b"45678" && !sf.fin())
  );
  assert!(
    matches!(frames[1], Frame::Stream(sf) if sf.offset() == 0 && sf.data() == b"0123" && !sf.fin())
  );
  assert!(
    matches!(frames[2], Frame::Stream(sf) if sf.offset() == 14 && sf.data() == b"efghi" && sf.fin())
  );
  check_invariants(&cli);
}

#[test]
fn send_accounting_tracks_write_emit_retransmit_and_ack() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = cli.open(StreamDir::Uni).unwrap();

  let sn0 = cli.inspect_stream(id).unwrap();
  assert_eq!((sn0.queued_end, sn0.sent_end, sn0.open_octets), (0, 0, 0));

  cli.send(id, vec![0xaa; 120]).unwrap();
  let sn1 = cli.inspect_stream(id).unwrap();
  assert_eq!(
    (sn1.queued_end, sn1.sent_end, sn1.open_octets),
    (120, 0, 120)
  );
  assert_eq!(cli.live_chunks(), 1);

  let (_, it1) = write_new_pkt(&mut cli, Level::Data, 200);
  let sn2 = cli.inspect_stream(id).unwrap();
  assert_eq!(
    (sn2.queued_end, sn2.sent_end, sn2.open_octets),
    (120, 120, 120)
  );

  cli.send(id, vec![0xbb; 80]).unwrap();
  let (_, it2) = write_new_pkt(&mut cli, Level::Data, 200);
  assert_eq!(cli.inspect_stream(id).unwrap().sent_end, 200);

  // Lose first 120 bytes -> wait queue holds it, sent_end stays 200, open_octets stays 200.
  cli.settle(it1[0], Fate::Lost);
  assert!(cli.has_waiting(Level::Data));
  assert_eq!(cli.inspect_stream(id).unwrap().open_octets, 200);
  let (_, re1) = write_again_pkt(&mut cli, Level::Data, 200);
  assert!(!cli.has_waiting(Level::Data));

  // Finish and ack everything.
  cli.finish(id).unwrap();
  let (_, it_fin) = write_new_pkt(&mut cli, Level::Data, 64);
  cli.settle(re1[0], Fate::Acked);
  assert_eq!(cli.inspect_stream(id).unwrap().open_octets, 80);
  cli.settle(it2[0], Fate::Acked);
  assert_eq!(cli.inspect_stream(id).unwrap().open_octets, 0);
  assert!(!cli.inspect_stream(id).unwrap().send_ended);
  cli.settle(it_fin[0], Fate::Acked);
  assert!(cli.inspect_stream(id).unwrap().send_ended);
  assert_eq!(cli.live_chunks(), 0);
  check_invariants(&cli);
}

#[test]
fn idle_stream_resumes_for_retransmit_new_write_empty_fin_and_lost_fin() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let id = cli.open(StreamDir::Uni).unwrap();

  // Send 10 bytes -> becomes idle once emitted.
  cli.send(id, vec![1u8; 10]).unwrap();
  let (_, it1) = write_new_pkt(&mut cli, Level::Data, 64);
  assert!(!cli.has_new(Level::Data));
  assert_eq!(cli.conn_send_used(), 10);

  // Lose 10 bytes -> retransmits without consuming additional connection credit.
  cli.settle(it1[0], Fate::Lost);
  let (re1_wire, re1_it) = write_again_pkt(&mut cli, Level::Data, 64);
  assert!(!re1_wire.is_empty());
  assert_eq!(cli.conn_send_used(), 10);

  // New write resumes transmission at offset 10.
  cli.send(id, vec![2u8; 5]).unwrap();
  let (w2, it2) = write_new_pkt(&mut cli, Level::Data, 64);
  assert!(matches!(
    decode_frames(&w2).as_slice(),
    [Frame::Stream(sf)] if sf.offset() == 10 && sf.data().len() == 5
  ));
  assert!(!cli.has_new(Level::Data));

  // Empty FIN resumes transmission, then gets lost and retransmits.
  cli.finish(id).unwrap();
  let (w_fin, it_fin) = write_new_pkt(&mut cli, Level::Data, 64);
  assert!(matches!(
    decode_frames(&w_fin).as_slice(),
    [Frame::Stream(sf)] if sf.offset() == 15 && sf.data().is_empty() && sf.fin()
  ));
  cli.settle(it_fin[0], Fate::Lost);
  let (w_fin2, it_fin2) = write_again_pkt(&mut cli, Level::Data, 64);
  assert!(matches!(
    decode_frames(&w_fin2).as_slice(),
    [Frame::Stream(sf)] if sf.offset() == 15 && sf.data().is_empty() && sf.fin()
  ));

  // Ack all data and FIN -> send completes cleanly.
  cli.settle(re1_it[0], Fate::Acked);
  cli.settle(it2[0], Fate::Acked);
  cli.settle(it_fin2[0], Fate::Acked);
  assert!(cli.inspect_stream(id).unwrap().send_ended);
  check_invariants(&cli);
}

#[test]
fn stream_frame_offset_max_62bit_boundary() {
  // Exact 2^62 - 1 end offset succeeds.
  let ok = StreamFrame::new(0, varint::MAX - 4, b"1234", false).unwrap();
  assert_eq!(ok.offset() + ok.data().len() as u64, varint::MAX);
  let ok_empty = StreamFrame::new(0, varint::MAX, b"", true).unwrap();
  assert_eq!(ok_empty.offset(), varint::MAX);

  // Exceeding 2^62 - 1 by 1 byte fails with OffsetOverflow -> FrameEncodingError.
  let err1 = StreamFrame::new(0, varint::MAX - 3, b"1234", false).unwrap_err();
  assert_eq!(err1, FrameError::OffsetOverflow);
  assert_eq!(
    err1.to_transport(),
    Some(TransportError::FrameEncodingError)
  );
  let err2 = StreamFrame::new(0, varint::MAX, b"a", false).unwrap_err();
  assert_eq!(err2, FrameError::OffsetOverflow);

  // Wire decoding a STREAM frame with offset = 2^62 - 1 and len = 1 fails with OffsetOverflow.
  let mut wire = vec![0x0e]; // STREAM | OFF | LEN
  wire.push(0x00); // stream_id = 0
  let mut off_buf = [0u8; 8];
  let n = varint::encode(varint::MAX, &mut off_buf).unwrap();
  wire.extend_from_slice(&off_buf[..n]);
  wire.push(0x01); // length = 1
  wire.push(0xaa); // 1 payload byte -> end = 2^62
  assert_eq!(decode_frame(&wire), Err(FrameError::OffsetOverflow));
}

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

// ── Flow control: windows, updates, limits, blocking & 0-RTT ────────────────

#[test]
fn initial_receive_windows_match_limits_and_zero_window_emits_no_update() {
  let limits = Limits::new()
    .with_max_peer_bidi_streams(4)
    .with_connection_window(3_000)
    .with_stream_window(1_200);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  assert_eq!(srv.conn_recv_max_data(), 3_000);
  srv
    .receive(&StreamFrame::new(0, 0, b"a", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(
    srv
      .inspect_stream(StreamId::new(0).unwrap())
      .unwrap()
      .recv_max_data,
    1_200
  );

  // Zero initial connection and stream windows schedule no immediate update frame.
  let zero_limits = Limits::new()
    .with_max_peer_uni_streams(2)
    .with_connection_window(0)
    .with_stream_window(0);
  let mut z: Streams<Vec<u8>, Global> = Streams::with_reserved(false, zero_limits, Global).unwrap();
  assert_eq!(z.conn_recv_max_data(), 0);
  assert!(!z.has_control());
  assert_eq!(
    z.receive(&StreamFrame::new(2, 0, b"x", false).unwrap(), |_| 0),
    Err(TransportError::FlowControlError)
  );
  check_invariants(&srv);
  check_invariants(&z);
}

#[test]
fn peer_limits_distinct_send_windows_per_stream_kind() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(PeerLimits {
      initial_max_data: 10_000,
      initial_max_stream_data_bidi_local: 300,
      initial_max_stream_data_bidi_remote: 500,
      initial_max_stream_data_uni: 0,
      initial_max_streams_bidi: 4,
      initial_max_streams_uni: 4,
      max_datagram_frame_size: None,
    })
    .unwrap();

  // Local uni gets peer initial_max_stream_data_uni = 0 -> non-empty write blocked.
  let lu = cli.open(StreamDir::Uni).unwrap();
  assert_eq!(cli.send_room(lu).held(), Some(Held::Stream));
  assert_eq!(
    cli.send(lu, b"a".to_vec()).unwrap_err().1,
    SendError::Held(Held::Stream)
  );

  // Local bidi gets peer initial_max_stream_data_bidi_remote = 500.
  let lb = cli.open(StreamDir::Bidi).unwrap();
  assert_eq!(cli.send_room(lb).octets(), 500);

  // Peer-initiated bidi gets peer initial_max_stream_data_bidi_local = 300.
  let pb = StreamId::new(1).unwrap();
  cli
    .receive(&StreamFrame::new(1, 0, b"hi", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(cli.send_room(pb).octets(), 300);
  check_invariants(&cli);
}

#[test]
fn peer_limits_upgrade_from_remembered_applies_to_new_bidi_and_uni_streams() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  // Remembered 0-RTT peer parameters have small stream windows (100).
  cli
    .peer_limits(peer_limits_for(1_000, 100, 4, 4, None))
    .unwrap();
  // Handshake delivers larger negotiated parameters (600 bidi_remote, 400 uni).
  cli
    .peer_limits(PeerLimits {
      initial_max_data: 4_000,
      initial_max_stream_data_bidi_local: 500,
      initial_max_stream_data_bidi_remote: 600,
      initial_max_stream_data_uni: 400,
      initial_max_streams_bidi: 4,
      initial_max_streams_uni: 4,
      max_datagram_frame_size: None,
    })
    .unwrap();

  let lb = cli.open(StreamDir::Bidi).unwrap();
  let lu = cli.open(StreamDir::Uni).unwrap();
  assert_eq!(cli.send_room(lb).octets(), 600);
  assert_eq!(cli.send_room(lu).octets(), 400);
  cli.send(lb, vec![1u8; 600]).unwrap();
  cli.send(lu, vec![2u8; 400]).unwrap();
  assert_eq!(
    cli.send(lb, vec![3u8; 1]).unwrap_err().1,
    SendError::Held(Held::Stream)
  );
  assert_eq!(
    cli.send(lu, vec![4u8; 1]).unwrap_err().1,
    SendError::Held(Held::Stream)
  );
  check_invariants(&cli);
}

#[test]
fn receive_flow_control_exact_limits_bidi_and_uni() {
  let limits = Limits::new()
    .with_max_peer_bidi_streams(4)
    .with_max_peer_uni_streams(4)
    .with_connection_window(150)
    .with_stream_window(100);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();

  // Exact 100-byte stream window succeeds on bidi stream 0; duplicate does not double-charge; +1 fails.
  srv
    .receive(&StreamFrame::new(0, 0, &[1u8; 100], false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(0, 0, &[1u8; 100], false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 100);
  assert_eq!(
    srv.receive(&StreamFrame::new(0, 100, b"x", false).unwrap(), |_| 0),
    Err(TransportError::FlowControlError)
  );

  // Remaining connection window is 50: 50 bytes on uni stream 2 succeeds (duplicate safe), +1 fails with FlowControlError.
  srv
    .receive(&StreamFrame::new(2, 0, &[2u8; 50], false).unwrap(), |_| 0)
    .unwrap();
  srv
    .receive(&StreamFrame::new(2, 0, &[2u8; 50], false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 150);
  assert_eq!(
    srv.receive(&StreamFrame::new(2, 50, b"y", false).unwrap(), |_| 0),
    Err(TransportError::FlowControlError)
  );
  check_invariants(&srv);
}

#[test]
fn receive_flow_control_rejects_over_limit_then_accepts_after_consume_update() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(2)
    .with_connection_window(1_000)
    .with_stream_window(100)
    .with_stream_update_threshold(50);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();

  srv
    .receive(
      &StreamFrame::new(sid.get(), 0, &[1u8; 100], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  // [100..130) exceeds stream window 100.
  assert_eq!(
    srv.receive(
      &StreamFrame::new(sid.get(), 100, &[2u8; 30], false).unwrap(),
      |_| 0
    ),
    Err(TransportError::FlowControlError)
  );
  // Consuming 60 bytes triggers MAX_STREAM_DATA(160).
  assert_eq!(srv.consume(sid, 60).octets(), 60);
  assert_eq!(srv.inspect_stream(sid).unwrap().recv_max_data, 160);
  assert!(srv.has_control());
  // Previously rejected [100..130) is now accepted cleanly!
  srv
    .receive(
      &StreamFrame::new(sid.get(), 100, &[2u8; 30], true).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(srv.inspect_stream(sid).unwrap().recv_highest, 130);
  check_invariants(&srv);
}

#[test]
fn receive_flow_control_multi_stream_accounting_and_reads() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(4)
    .with_connection_window(1_000)
    .with_stream_window(500);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let s0 = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  let s1 = StreamId::from_parts(1, true, StreamDir::Uni).unwrap();

  // In-order frame on s0 advances stream & conn highest while consumed stays 0.
  srv
    .receive(
      &StreamFrame::new(s0.get(), 0, &[1u8; 40], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(srv.inspect_stream(s0).unwrap().recv_highest, 40);
  assert_eq!(srv.conn_recv_highest(), 40);
  assert_eq!(srv.conn_recv_consumed(), 0);

  // Out-of-order frame on s1 advances s1 highest to 70, sums into conn 110; filling gap adds 0.
  srv
    .receive(
      &StreamFrame::new(s1.get(), 30, &[2u8; 40], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(srv.inspect_stream(s1).unwrap().recv_highest, 70);
  assert_eq!(srv.conn_recv_highest(), 110);
  srv
    .receive(
      &StreamFrame::new(s1.get(), 0, &[3u8; 30], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(srv.inspect_stream(s1).unwrap().recv_highest, 70);
  assert_eq!(srv.conn_recv_highest(), 110);

  // Duplicate leaves highest & consumed unchanged.
  srv
    .receive(
      &StreamFrame::new(s0.get(), 0, &[1u8; 40], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 110);
  assert_eq!(srv.conn_recv_consumed(), 0);

  // Reading from both streams advances per-stream read and conn consumed; empty read changes nothing.
  assert_eq!(srv.consume(s0, 40).octets(), 40);
  assert_eq!(srv.consume(s1, 30).octets(), 30);
  assert_eq!(srv.inspect_stream(s0).unwrap().recv_read, 40);
  assert_eq!(srv.inspect_stream(s1).unwrap().recv_read, 30);
  assert_eq!(srv.conn_recv_consumed(), 70);
  assert_eq!(srv.consume(s0, 10).octets(), 0);
  assert_eq!(srv.conn_recv_consumed(), 70);
  check_invariants(&srv);
}

#[test]
fn receive_validates_state_limits_fc_and_reassembles_overlaps() {
  let limits = Limits::new()
    .with_max_local_uni_streams(2)
    .with_max_peer_uni_streams(2)
    .with_connection_window(100)
    .with_stream_window(100);
  let mut cli: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  cli
    .peer_limits(peer_limits_for(1_000, 1_000, 2, 2, None))
    .unwrap();

  let lu = cli.open(StreamDir::Uni).unwrap();
  assert_eq!(
    cli.receive(&StreamFrame::new(lu.get(), 0, b"a", false).unwrap(), |_| 0),
    Err(TransportError::StreamStateError)
  );
  // Unopened local bidi 0 -> StreamStateError; over-limit peer uni 11 -> StreamLimitError.
  assert_eq!(
    cli.receive(&StreamFrame::new(0, 0, b"a", false).unwrap(), |_| 0),
    Err(TransportError::StreamStateError)
  );
  assert_eq!(
    cli.receive(&StreamFrame::new(11, 0, b"a", false).unwrap(), |_| 0),
    Err(TransportError::StreamLimitError)
  );
  // Exceeding connection FC -> FlowControlError.
  assert_eq!(
    cli.receive(&StreamFrame::new(3, 0, &[0u8; 101], false).unwrap(), |_| 0),
    Err(TransportError::FlowControlError)
  );
  // Out-of-order, duplicate, and overlapping frames reassemble cleanly without double-counting FC.
  cli
    .receive(&StreamFrame::new(3, 5, b"56789", true).unwrap(), |_| 0)
    .unwrap();
  cli
    .receive(&StreamFrame::new(3, 5, b"56789", false).unwrap(), |_| 0)
    .unwrap();
  cli
    .receive(&StreamFrame::new(3, 0, b"0123456", false).unwrap(), |_| 0)
    .unwrap();
  assert_eq!(cli.conn_recv_highest(), 10);
  assert_eq!(
    read_all_buffered(&mut cli, StreamId::new(3).unwrap()),
    (b"0123456789".to_vec(), true)
  );
  check_invariants(&cli);
}

#[test]
fn half_window_threshold_gates_stream_and_connection_updates() {
  // Configured threshold = 100 >= half(100) = 50 -> updates fire at consumed == 50 when avail > 0.
  let limits = Limits::new()
    .with_max_peer_uni_streams(2)
    .with_connection_window(100)
    .with_stream_window(100)
    .with_connection_update_threshold(100)
    .with_stream_update_threshold(100);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();

  // Receive 60 bytes (< 100 so avail = 40 > 0).
  srv
    .receive(
      &StreamFrame::new(sid.get(), 0, &[1u8; 60], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  // Consuming 49 bytes leaves remaining window 51 >= 50 -> NO update.
  assert_eq!(srv.consume(sid, 49).octets(), 49);
  assert!(!srv.has_control());
  assert_eq!(srv.conn_recv_max_data(), 100);
  assert_eq!(srv.inspect_stream(sid).unwrap().recv_max_data, 100);

  // Consuming 1 more byte (50 total) triggers MAX_DATA(150) and MAX_STREAM_DATA(150).
  assert_eq!(srv.consume(sid, 1).octets(), 1);
  assert_eq!(srv.conn_recv_max_data(), 150);
  assert_eq!(srv.inspect_stream(sid).unwrap().recv_max_data, 150);
  let (ctrl, _) = take_control(&mut srv);
  let frames = decode_frames(&ctrl);
  assert!(frames.contains(&Frame::MaxData(MaxDataFrame::new(150).unwrap())));
  assert!(frames.contains(&Frame::MaxStreamData(
    MaxStreamDataFrame::new(sid.get(), 150).unwrap()
  )));

  // Data past updated 150 still fails with FLOW_CONTROL_ERROR.
  assert_eq!(
    srv.receive(
      &StreamFrame::new(sid.get(), 150, b"x", false).unwrap(),
      |_| 0
    ),
    Err(TransportError::FlowControlError)
  );
  check_invariants(&srv);
}

#[test]
fn configurable_tenth_window_update_threshold_for_stream_and_conn() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(2)
    .with_connection_window(1_000)
    .with_stream_window(1_000)
    .with_connection_update_threshold(100)
    .with_stream_update_threshold(100);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();

  // Receive 200 bytes (< 1000 so avail > 0).
  srv
    .receive(
      &StreamFrame::new(sid.get(), 0, &[1u8; 200], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  // Retiring 99 bytes (< 100 = 1/10 of window) emits no update.
  assert_eq!(srv.consume(sid, 99).octets(), 99);
  assert!(!srv.has_control());
  // Retiring 1 more byte (100) schedules MAX_DATA(1100) and MAX_STREAM_DATA(1100).
  assert_eq!(srv.consume(sid, 1).octets(), 1);
  let (ctrl, _) = take_control(&mut srv);
  let frames = decode_frames(&ctrl);
  assert!(frames.contains(&Frame::MaxData(MaxDataFrame::new(1_100).unwrap())));
  assert!(frames.contains(&Frame::MaxStreamData(
    MaxStreamDataFrame::new(sid.get(), 1_100).unwrap()
  )));

  // Retiring 10 units out of 100-unit window with threshold 20 schedules no update.
  let lim100 = Limits::new()
    .with_max_peer_uni_streams(2)
    .with_connection_window(100)
    .with_stream_window(100)
    .with_connection_update_threshold(20)
    .with_stream_update_threshold(20);
  let mut s100: Streams<Vec<u8>, Global> = Streams::with_reserved(false, lim100, Global).unwrap();
  s100
    .receive(
      &StreamFrame::new(sid.get(), 0, &[0u8; 30], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(s100.consume(sid, 10).octets(), 10);
  assert!(!s100.has_control());
  check_invariants(&srv);
  check_invariants(&s100);
}

#[test]
fn separate_stream_and_connection_thresholds_emit_independently() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(2)
    .with_stream_window(1_000)
    .with_connection_window(2_000)
    .with_stream_update_threshold(200)
    .with_connection_update_threshold(500);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();

  srv
    .receive(
      &StreamFrame::new(sid.get(), 0, &[1u8; 600], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  // 199 consumed -> below both 200 and 500 -> no update.
  assert_eq!(srv.consume(sid, 199).octets(), 199);
  assert!(!srv.has_control());

  // 200 consumed -> emits MAX_STREAM_DATA(1200) ALONE.
  assert_eq!(srv.consume(sid, 1).octets(), 1);
  let (w1, _) = take_control(&mut srv);
  assert_eq!(
    decode_frames(&w1),
    [Frame::MaxStreamData(
      MaxStreamDataFrame::new(sid.get(), 1_200).unwrap()
    )]
  );

  // Advance to 400 consumed (drains second stream update at 1400), then 499 (no update), then 500 -> emits MAX_DATA(2500) ALONE.
  assert_eq!(srv.consume(sid, 200).octets(), 200);
  let _ = take_control(&mut srv);
  assert_eq!(srv.consume(sid, 99).octets(), 99);
  assert!(!srv.has_control());
  assert_eq!(srv.consume(sid, 1).octets(), 1);
  let (w2, _) = take_control(&mut srv);
  assert_eq!(
    decode_frames(&w2),
    [Frame::MaxData(MaxDataFrame::new(2_500).unwrap())]
  );
  check_invariants(&srv);
}

#[test]
fn window_update_emits_only_after_read_not_on_receipt() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(4)
    .with_connection_window(300)
    .with_stream_window(100)
    .with_connection_update_threshold(50)
    .with_stream_update_threshold(50);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();

  // Stream 0 (Recv): full stream window received unread -> NO update until read.
  let s0 = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  srv
    .receive(
      &StreamFrame::new(s0.get(), 0, &[1u8; 100], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert!(!srv.has_control());

  // Stream 1 (SizeKnown): out-of-order FIN received unread -> still NO update.
  let s1 = StreamId::from_parts(1, true, StreamDir::Uni).unwrap();
  srv
    .receive(
      &StreamFrame::new(s1.get(), 50, &[2u8; 50], true).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert!(!srv.has_control());

  // Stream 2 (DataRecvd): full stream + FIN received unread -> still NO update.
  let s2 = StreamId::from_parts(2, true, StreamDir::Uni).unwrap();
  srv
    .receive(
      &StreamFrame::new(s2.get(), 0, &[3u8; 100], true).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert!(!srv.has_control());

  // Reading s0 emits MAX_STREAM_DATA + MAX_DATA and writing clears pending.
  assert_eq!(srv.consume(s0, 100).octets(), 100);
  let (w, _) = take_control(&mut srv);
  assert!(!w.is_empty());
  assert!(!srv.has_control());
  check_invariants(&srv);
}

#[test]
fn in_flight_window_updates_and_loss_retransmission() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(2)
    .with_connection_window(1_000)
    .with_stream_window(1_000)
    .with_connection_update_threshold(100)
    .with_stream_update_threshold(100);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();

  srv
    .receive(
      &StreamFrame::new(sid.get(), 0, &[1u8; 500], false).unwrap(),
      |_| 0,
    )
    .unwrap();

  // Consume 100 (queues 1100), then 100 more while still pending -> advances emitted value to 1200.
  assert_eq!(srv.consume(sid, 100).octets(), 100);
  assert_eq!(srv.consume(sid, 100).octets(), 100);
  let (w1, it1) = take_control(&mut srv);
  assert!(!srv.has_control());
  assert_eq!(it1.len(), 2);
  let f1 = decode_frames(&w1);
  assert!(f1.contains(&Frame::MaxData(MaxDataFrame::new(1_200).unwrap())));
  assert!(f1.contains(&Frame::MaxStreamData(
    MaxStreamDataFrame::new(sid.get(), 1_200).unwrap()
  )));

  // Zero-byte consume is a no-op and schedules nothing.
  assert_eq!(srv.consume(sid, 0).octets(), 0);
  assert!(!srv.has_control());

  // While w1 is still in flight, consuming another 100 crosses next threshold -> emits higher 1300!
  assert_eq!(srv.consume(sid, 100).octets(), 100);
  let (w2, it2) = take_control(&mut srv);
  let f2 = decode_frames(&w2);
  assert!(f2.contains(&Frame::MaxData(MaxDataFrame::new(1_300).unwrap())));
  assert!(f2.contains(&Frame::MaxStreamData(
    MaxStreamDataFrame::new(sid.get(), 1_300).unwrap()
  )));

  // Acking w1 leaves w2 settled independently; losing w2 retransmits BOTH MAX_DATA and MAX_STREAM_DATA!
  for it in it1 {
    srv.settle(it, Fate::Acked);
  }
  for it in it2 {
    srv.settle(it, Fate::Lost);
  }
  assert!(srv.has_control());
  let (w3, it3) = take_control(&mut srv);
  let f3 = decode_frames(&w3);
  assert!(f3.contains(&Frame::MaxData(MaxDataFrame::new(1_300).unwrap())));
  assert!(f3.contains(&Frame::MaxStreamData(
    MaxStreamDataFrame::new(sid.get(), 1_300).unwrap()
  )));
  for &it in &it3 {
    srv.settle(it, Fate::Acked);
  }
  assert!(!srv.has_control());

  // Close and reclaim stream -> losing an old Item::StreamWindow is silently ignored.
  let stale_sw = it3
    .into_iter()
    .find(|it| matches!(it, Item::StreamWindow(_)))
    .unwrap();
  srv
    .receive(&StreamFrame::new(sid.get(), 500, b"", true).unwrap(), |_| 0)
    .unwrap();
  let _ = read_all_buffered(&mut srv, sid);
  let _ = take_control(&mut srv);
  assert!(srv.release(sid));
  let _ = take_control(&mut srv);
  srv.settle(stale_sw, Fate::Lost);
  assert!(!srv.has_control());
  check_invariants(&srv);
}

#[test]
fn no_max_stream_data_emitted_after_fin_or_reset() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(4)
    .with_connection_window(10_000)
    .with_stream_window(1_000)
    .with_stream_update_threshold(100)
    .with_connection_update_threshold(5_000);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();

  // Stream 0: queue MAX_STREAM_DATA by reading, then FIN arrives before write_control -> suppressed!
  let s0 = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  srv
    .receive(
      &StreamFrame::new(s0.get(), 0, &[1u8; 200], false).unwrap(),
      |p| p.octets.len(),
    )
    .unwrap();
  assert!(srv.has_control());
  srv
    .receive(&StreamFrame::new(s0.get(), 200, b"", true).unwrap(), |_| 0)
    .unwrap();
  let (w0, _) = take_control(&mut srv);
  assert!(w0.is_empty());

  // Stream 1: queue MAX_STREAM_DATA, then RESET_STREAM arrives before write_control -> suppressed!
  let s1 = StreamId::from_parts(1, true, StreamDir::Uni).unwrap();
  srv
    .receive(
      &StreamFrame::new(s1.get(), 0, &[2u8; 200], false).unwrap(),
      |p| p.octets.len(),
    )
    .unwrap();
  assert!(srv.has_control());
  srv
    .handle_reset_stream(&ResetStreamFrame::new(s1.get(), 7, 200).unwrap())
    .unwrap();
  let (w1, _) = take_control(&mut srv);
  assert!(w1.is_empty());

  // Stream 2: receive all data with FIN and read it -> NO MAX_STREAM_DATA scheduled!
  let s2 = StreamId::from_parts(2, true, StreamDir::Uni).unwrap();
  srv
    .receive(
      &StreamFrame::new(s2.get(), 0, &[3u8; 200], true).unwrap(),
      |p| p.octets.len(),
    )
    .unwrap();
  assert!(!srv.has_control());
  check_invariants(&srv);
}

#[test]
fn size_known_and_datarecvd_flow_control_and_final_size_checks() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(4)
    .with_connection_window(400)
    .with_stream_window(200)
    .with_connection_update_threshold(50)
    .with_stream_update_threshold(50);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();

  // Stream 0 in SizeKnown ([50..100)+FIN): duplicate & gap-fill leave FC unchanged; past 100 -> FinalSizeError; reading credits conn FC without MAX_STREAM_DATA.
  let s0 = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  srv
    .receive(
      &StreamFrame::new(s0.get(), 50, &[1u8; 50], true).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 100);
  srv
    .receive(
      &StreamFrame::new(s0.get(), 50, &[1u8; 50], true).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 100);
  assert_eq!(
    srv.receive(
      &StreamFrame::new(s0.get(), 100, b"x", false).unwrap(),
      |_| 0
    ),
    Err(TransportError::FinalSizeError)
  );
  srv
    .receive(
      &StreamFrame::new(s0.get(), 0, &[2u8; 50], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 100);
  // Now in DataRecvd: duplicate (with/without FIN) leaves FC unchanged, past 100 -> FinalSizeError.
  srv
    .receive(
      &StreamFrame::new(s0.get(), 0, &[2u8; 50], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  srv
    .receive(
      &StreamFrame::new(s0.get(), 50, &[1u8; 50], true).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(srv.conn_recv_highest(), 100);
  assert_eq!(
    srv.receive(
      &StreamFrame::new(s0.get(), 100, b"y", false).unwrap(),
      |_| 0
    ),
    Err(TransportError::FinalSizeError)
  );
  // Reading retires all 100 bytes into connection MAX_DATA and emits NO MAX_STREAM_DATA.
  assert_eq!(srv.consume(s0, 100).octets(), 100);
  assert_eq!(srv.conn_recv_consumed(), 100);
  let (ctrl, _) = take_control(&mut srv);
  assert_eq!(
    decode_frames(&ctrl),
    [Frame::MaxData(MaxDataFrame::new(500).unwrap())]
  );
  check_invariants(&srv);
}

#[test]
fn set_window_raises_immediately_and_shrink_is_monotonic() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(2)
    .with_connection_window(4_000)
    .with_stream_window(1_000)
    .with_stream_update_threshold(500);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();

  srv
    .receive(
      &StreamFrame::new(sid.get(), 0, &[1u8; 300], false).unwrap(),
      |_| 0,
    )
    .unwrap();
  // Unchanged window schedules no update.
  srv.set_window(sid, 1_000);
  assert!(!srv.has_control());

  // Lowering window to 400 does not retract 1,000 and schedules no frame.
  srv.set_window(sid, 400);
  assert!(!srv.has_control());
  assert_eq!(srv.inspect_stream(sid).unwrap().recv_max_data, 1_000);
  // Consuming 300 leaves read + 400 = 700 <= 1,000 -> still no MAX_STREAM_DATA.
  assert_eq!(srv.consume(sid, 300).octets(), 300);
  assert!(!srv.has_control());

  // Consuming [300..900) pushes read + 400 = 1,300 > 1,000 -> emits MAX_STREAM_DATA(1,300).
  srv
    .receive(
      &StreamFrame::new(sid.get(), 300, &[2u8; 600], false).unwrap(),
      |p| p.octets.len(),
    )
    .unwrap();
  let (w1, _) = take_control(&mut srv);
  assert!(decode_frames(&w1).contains(&Frame::MaxStreamData(
    MaxStreamDataFrame::new(sid.get(), 1_300).unwrap()
  )));

  // Raising active window from 400 to 900 immediately schedules MAX_STREAM_DATA(1,800).
  srv.set_window(sid, 900);
  let (w2, _) = take_control(&mut srv);
  assert_eq!(
    decode_frames(&w2),
    [Frame::MaxStreamData(
      MaxStreamDataFrame::new(sid.get(), 1_800).unwrap()
    )]
  );
  check_invariants(&srv);
}

#[test]
fn send_and_peer_consume_replenish_stream_and_connection_credit() {
  let limits = Limits::new()
    .with_max_local_uni_streams(2)
    .with_max_peer_uni_streams(2)
    .with_connection_window(200)
    .with_stream_window(100)
    .with_connection_update_threshold(50)
    .with_stream_update_threshold(50);
  let (mut cli, mut srv) = make_pair(limits);
  let id = cli.open(StreamDir::Uni).unwrap();

  assert_eq!(cli.send_room(id).octets(), 100);
  cli.send(id, vec![0xaa; 100]).unwrap();
  assert_eq!(cli.send_room(id).held(), Some(Held::Stream));
  let (w0, _) = write_new_pkt(&mut cli, Level::Data, 256);
  // Deliver & consume on server -> server emits MAX_STREAM_DATA(200) + MAX_DATA(300).
  deliver_payload(&mut srv, Level::Data, &w0, |_, _, d, _| d.len(), |_, _| 0).unwrap();
  let (ctrl, _) = take_control(&mut srv);
  deliver_payload(&mut cli, Level::Data, &ctrl, |_, _, _, _| 0, |_, _| 0).unwrap();
  assert_eq!(cli.send_room(id).octets(), 100);

  // Exhaust connection-level initial_max_data on a pair where stream_window > connection_window.
  let conn_limits = Limits::new()
    .with_max_local_uni_streams(2)
    .with_max_peer_uni_streams(2)
    .with_connection_window(200)
    .with_stream_window(500)
    .with_connection_update_threshold(100)
    .with_stream_update_threshold(500);
  let (mut cli2, mut srv2) = make_pair(conn_limits);
  let s2 = cli2.open(StreamDir::Uni).unwrap();
  cli2.send(s2, vec![0xbb; 200]).unwrap();
  assert_eq!(cli2.send_room(s2).held(), Some(Held::Connection));
  let (w1, _) = write_new_pkt(&mut cli2, Level::Data, 256);
  deliver_payload(&mut srv2, Level::Data, &w1, |_, _, d, _| d.len(), |_, _| 0).unwrap();
  let (ctrl2, _) = take_control(&mut srv2);
  assert!(decode_frames(&ctrl2).contains(&Frame::MaxData(MaxDataFrame::new(400).unwrap())));
  deliver_payload(&mut cli2, Level::Data, &ctrl2, |_, _, _, _| 0, |_, _| 0).unwrap();
  assert_eq!(cli2.send_room(s2).octets(), 200);
  check_invariants(&cli);
  check_invariants(&srv);
  check_invariants(&cli2);
  check_invariants(&srv2);
}

#[test]
fn connection_send_credit_shared_across_streams_and_replenished_by_max_data() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(150, 500, 4, 4, None))
    .unwrap();
  let s0 = cli.open(StreamDir::Uni).unwrap();
  let s1 = cli.open(StreamDir::Uni).unwrap();

  cli.send(s0, vec![1u8; 100]).unwrap();
  assert_eq!(cli.send_room(s1).octets(), 50);
  assert_eq!(
    cli.send(s1, vec![2u8; 51]).unwrap_err().1,
    SendError::Held(Held::Connection)
  );
  cli.send(s1, vec![2u8; 50]).unwrap();
  // Both streams are now blocked by connection window.
  assert_eq!(cli.send_room(s0).held(), Some(Held::Connection));
  assert_eq!(cli.send_room(s1).held(), Some(Held::Connection));

  // MAX_DATA(250) replenishes 100 bytes shared across both streams.
  cli.handle_max_data(&MaxDataFrame::new(250).unwrap());
  assert_eq!(cli.send_room(s0).octets(), 100);
  assert_eq!(cli.send_room(s1).octets(), 100);
  check_invariants(&cli);
}

#[test]
fn send_flow_control_ignores_non_increasing_and_applies_higher_limits() {
  let limits = Limits::new()
    .with_max_local_bidi_streams(2)
    .with_max_send_octets(2_500);
  let mut cli: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  cli
    .peer_limits(peer_limits_for(1_500, 1_000, 2, 2, None))
    .unwrap();
  let id = cli.open(StreamDir::Bidi).unwrap();
  assert_eq!(id.get(), 0);
  assert_eq!(cli.send_room(id).octets(), 1_000);

  // Write exact 1,000-byte stream limit -> blocked on Held::Stream; emits 1,000-byte STREAM frame for stream 0.
  cli.send(id, vec![0xaa; 1_000]).unwrap();
  assert_eq!(cli.send_room(id).held(), Some(Held::Stream));
  let (w0, _) = write_new_pkt(&mut cli, Level::Data, 1_120);
  assert!(matches!(
    decode_frames(&w0).as_slice(),
    [Frame::Stream(sf)] if sf.stream_id() == 0 && sf.data().len() == 1_000 && !sf.fin()
  ));

  // Equal and smaller MAX_STREAM_DATA are ignored with no event.
  cli
    .handle_max_stream_data(&MaxStreamDataFrame::new(0, 500).unwrap())
    .unwrap();
  cli
    .handle_max_stream_data(&MaxStreamDataFrame::new(0, 1_000).unwrap())
    .unwrap();
  assert!(drain_events(&mut cli).is_empty());
  assert_eq!(cli.send_room(id).held(), Some(Held::Stream));

  // Raise MAX_STREAM_DATA to 3,000 -> emits StreamRoom, now capped at remaining conn window (500).
  cli
    .handle_max_stream_data(&MaxStreamDataFrame::new(0, 3_000).unwrap())
    .unwrap();
  assert_eq!(
    drain_events(&mut cli),
    [StreamEvent::StreamRoom {
      stream: id,
      number: None,
    }]
  );
  assert_eq!(cli.send_room(id).octets(), 500);
  cli.send(id, vec![0xbb; 500]).unwrap();
  assert_eq!(cli.send_room(id).held(), Some(Held::Connection));

  // Equal and smaller MAX_DATA are ignored with no event.
  cli.handle_max_data(&MaxDataFrame::new(1_000).unwrap());
  cli.handle_max_data(&MaxDataFrame::new(1_500).unwrap());
  assert_eq!(cli.peer_max_data(), 1_500);
  assert!(drain_events(&mut cli).is_empty());

  // Raise MAX_DATA to 2,000 -> accepts 500 more (2,000 total), then blocks at 2,000; raise to 5,000 -> hits max_send_octets (2,500).
  cli.handle_max_data(&MaxDataFrame::new(2_000).unwrap());
  assert_eq!(drain_events(&mut cli), [StreamEvent::Room]);
  assert_eq!(cli.send_room(id).octets(), 500);
  cli.send(id, vec![0xcc; 500]).unwrap();
  assert_eq!(cli.send_room(id).held(), Some(Held::Connection));

  cli.handle_max_data(&MaxDataFrame::new(5_000).unwrap());
  assert_eq!(cli.send_room(id).octets(), 500); // 2500 - 2000 = 500 (max_send_octets cap)
  cli.send(id, vec![0xdd; 500]).unwrap();
  assert_eq!(cli.send_room(id).held(), Some(Held::Memory));
  cli.finish(id).unwrap();
  assert!(cli.send_room(id).is_empty());
  check_invariants(&cli);
}

#[test]
fn send_exact_stream_window_with_fin_emits_all_bytes_and_fin() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(1_000, 128, 2, 2, None))
    .unwrap();
  let id = cli.open(StreamDir::Uni).unwrap();

  cli.send(id, vec![0x42; 128]).unwrap();
  cli.finish(id).unwrap();
  let (wire, _) = write_new_pkt(&mut cli, Level::Data, 256);
  assert!(matches!(
    decode_frames(&wire).as_slice(),
    [Frame::Stream(sf)] if sf.data() == [0x42; 128] && sf.fin()
  ));
  check_invariants(&cli);
}

#[test]
fn send_room_and_events_track_stream_window_finish_reset_and_max_stream_data() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(10_000, 100, 4, 4, None))
    .unwrap();

  let s0 = cli.open(StreamDir::Uni).unwrap();
  cli.send(s0, vec![1u8; 100]).unwrap();
  assert_eq!(cli.send_room(s0).held(), Some(Held::Stream));
  cli
    .handle_max_stream_data(&MaxStreamDataFrame::new(s0.get(), 150).unwrap())
    .unwrap();
  assert_eq!(
    drain_events(&mut cli),
    [StreamEvent::StreamRoom {
      stream: s0,
      number: None,
    }]
  );
  assert_eq!(cli.send_room(s0).octets(), 50);
  cli.finish(s0).unwrap();
  assert!(cli.send_room(s0).is_empty());

  let s1 = cli.open(StreamDir::Uni).unwrap();
  assert_eq!(cli.send_room(s1).octets(), 100);
  assert!(cli.reset(s1, 3));
  assert!(cli.send_room(s1).is_empty());
  check_invariants(&cli);
}

#[test]
fn send_room_and_events_track_connection_window_and_max_data() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(100, 500, 4, 4, None))
    .unwrap();
  let id = cli.open(StreamDir::Uni).unwrap();

  cli.send(id, vec![1u8; 100]).unwrap();
  assert_eq!(cli.send_room(id).held(), Some(Held::Connection));

  // MAX_DATA equal to conn_send_used (100) does NOT emit Room.
  cli.handle_max_data(&MaxDataFrame::new(100).unwrap());
  assert!(drain_events(&mut cli).is_empty());

  // MAX_DATA strictly exceeding 100 emits Room and opens capacity.
  cli.handle_max_data(&MaxDataFrame::new(180).unwrap());
  assert_eq!(drain_events(&mut cli), [StreamEvent::Room]);
  assert_eq!(cli.send_room(id).octets(), 80);
  check_invariants(&cli);
}

#[test]
fn ack_while_conn_blocked_emits_no_room_until_max_data_raises_limit() {
  let limits = Limits::new()
    .with_max_local_uni_streams(2)
    .with_max_send_octets(1_000);
  let mut cli: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  cli
    .peer_limits(peer_limits_for(100, 300, 2, 2, None))
    .unwrap();
  let id = cli.open(StreamDir::Uni).unwrap();

  cli.send(id, vec![1u8; 100]).unwrap();
  assert_eq!(cli.send_room(id).held(), Some(Held::Connection));
  let (_, items) = write_new_pkt(&mut cli, Level::Data, 200);

  // Acknowledging sent bytes while blocked on MAX_DATA emits NO Room event.
  cli.settle(items[0], Fate::Acked);
  assert!(drain_events(&mut cli).is_empty());
  assert_eq!(cli.send_room(id).held(), Some(Held::Connection));

  // Larger MAX_DATA opens room up to remaining stream window (min(200, 150) = 150) and emits Room.
  cli.handle_max_data(&MaxDataFrame::new(250).unwrap());
  assert_eq!(drain_events(&mut cli), [StreamEvent::Room]);
  assert_eq!(cli.send_room(id).octets(), 150);
  check_invariants(&cli);
}

#[test]
fn send_room_stream_vs_conn_credit_events_and_min_cap() {
  // Case 1: zero stream credit with positive conn credit -> StreamRoom on MAX_STREAM_DATA, querying does not consume credit.
  let limits = Limits::new().with_max_send_octets(150);
  let mut c1: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  c1.peer_limits(peer_limits_for(200, 0, 4, 4, None)).unwrap();
  let s0 = c1.open(StreamDir::Uni).unwrap();
  assert_eq!(
    c1.send(s0, vec![1]).unwrap_err().1,
    SendError::Held(Held::Stream)
  );
  assert_eq!(c1.send_room(s0).held(), Some(Held::Stream));
  c1.handle_max_stream_data(&MaxStreamDataFrame::new(s0.get(), 100).unwrap())
    .unwrap();
  assert_eq!(
    drain_events(&mut c1),
    [StreamEvent::StreamRoom {
      stream: s0,
      number: None,
    }]
  );
  assert_eq!(c1.send_room(s0).octets(), 100);
  assert_eq!(c1.send_room(s0).octets(), 100);

  // Case 2: blocked on connection credit -> MAX_STREAM_DATA emits no event; MAX_DATA emits Room with min(stream, conn, mem).
  let mut c2: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  c2.peer_limits(peer_limits_for(0, 100, 4, 4, None)).unwrap();
  let s1 = c2.open(StreamDir::Uni).unwrap();
  assert_eq!(c2.send_room(s1).held(), Some(Held::Connection));
  c2.handle_max_stream_data(&MaxStreamDataFrame::new(s1.get(), 200).unwrap())
    .unwrap();
  assert!(drain_events(&mut c2).is_empty());
  c2.handle_max_data(&MaxDataFrame::new(80).unwrap());
  assert_eq!(drain_events(&mut c2), [StreamEvent::Room]);
  assert_eq!(c2.send_room(s1).octets(), 80);
  c2.send(s1, vec![2u8; 80]).unwrap();

  // Case 3: capped by max_send_octets (150 < 400 < 500).
  let mut c3: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  c3.peer_limits(peer_limits_for(500, 400, 4, 4, None))
    .unwrap();
  let s2 = c3.open(StreamDir::Uni).unwrap();
  assert_eq!(c3.send_room(s2).octets(), 150);
  check_invariants(&c1);
  check_invariants(&c2);
  check_invariants(&c3);
}

#[test]
fn zero_credit_allows_empty_send_and_fin_but_blocks_non_empty() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli.peer_limits(peer_limits_for(0, 0, 4, 4, None)).unwrap();
  let s0 = cli.open(StreamDir::Uni).unwrap();

  // Empty non-FIN write succeeds at zero credit; non-empty fails; empty FIN succeeds and emits FIN!
  cli.send(s0, Vec::new()).unwrap();
  assert_eq!(
    cli.send(s0, b"x".to_vec()).unwrap_err().1,
    SendError::Held(Held::Stream)
  );
  cli.finish(s0).unwrap();
  let (wire, _) = write_new_pkt(&mut cli, Level::Data, 64);
  assert!(matches!(
    decode_frames(&wire).as_slice(),
    [Frame::Stream(sf)] if sf.stream_id() == s0.get() && sf.data().is_empty() && sf.fin()
  ));

  // Exhausted connection credit still permits retransmitting lost data on one stream and empty FIN on another.
  let mut c2: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  c2.peer_limits(peer_limits_for(10, 100, 4, 4, None))
    .unwrap();
  let a = c2.open(StreamDir::Uni).unwrap();
  let b = c2.open(StreamDir::Uni).unwrap();
  c2.send(a, vec![1u8; 10]).unwrap();
  let (_, a_it) = write_new_pkt(&mut c2, Level::Data, 64);
  c2.settle(a_it[0], Fate::Lost);
  // Connection credit is now 0: fresh data on b fails, empty FIN on b and retransmit on a both succeed!
  assert_eq!(
    c2.send(b, vec![2]).unwrap_err().1,
    SendError::Held(Held::Connection)
  );
  c2.finish(b).unwrap();
  let (re_a, _) = write_again_pkt(&mut c2, Level::Data, 64);
  let (fin_b, _) = write_new_pkt(&mut c2, Level::Data, 64);
  assert!(matches!(
    decode_frames(&re_a).as_slice(),
    [Frame::Stream(sf)] if sf.stream_id() == a.get() && sf.data().len() == 10
  ));
  assert!(matches!(
    decode_frames(&fin_b).as_slice(),
    [Frame::Stream(sf)] if sf.stream_id() == b.get() && sf.data().is_empty() && sf.fin()
  ));
  check_invariants(&cli);
  check_invariants(&c2);
}

#[test]
fn retransmit_succeeds_at_zero_stream_and_connection_credit() {
  // 1. Blocked on per-stream MAX_STREAM_DATA: lost frame retransmits while new data stays blocked.
  let mut c1: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  c1.peer_limits(peer_limits_for(1_000, 50, 4, 4, None))
    .unwrap();
  let s0 = c1.open(StreamDir::Uni).unwrap();
  c1.send(s0, vec![0xaa; 50]).unwrap();
  let (_, it0) = write_new_pkt(&mut c1, Level::Data, 128);
  assert_eq!(
    c1.send(s0, vec![1]).unwrap_err().1,
    SendError::Held(Held::Stream)
  );
  c1.settle(it0[0], Fate::Lost);
  let (re0, re0_it) = write_again_pkt(&mut c1, Level::Data, 128);
  assert!(matches!(
    decode_frames(&re0).as_slice(),
    [Frame::Stream(sf)] if sf.data() == [0xaa; 50]
  ));
  assert_eq!(
    c1.send(s0, vec![1]).unwrap_err().1,
    SendError::Held(Held::Stream)
  );
  c1.settle(re0_it[0], Fate::Acked);
  // Post-ACK loss report on already-freed chunk emits nothing.
  c1.settle(re0_it[0], Fate::Lost);
  assert!(!c1.has_waiting(Level::Data));

  // 2. Shared 7-byte connection MAX_DATA across two 4-byte streams: retransmit at 0 credit, 8th byte after MAX_DATA(8).
  let mut c2: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  c2.peer_limits(peer_limits_for(7, 100, 4, 4, None)).unwrap();
  let a = c2.open(StreamDir::Uni).unwrap();
  let b = c2.open(StreamDir::Uni).unwrap();
  c2.send(a, vec![1u8; 4]).unwrap();
  c2.send(b, vec![2u8; 3]).unwrap();
  assert_eq!(
    c2.send(b, vec![3]).unwrap_err().1,
    SendError::Held(Held::Connection)
  );
  let (_, a_it) = write_new_pkt(&mut c2, Level::Data, 64);
  assert_eq!(a_it.len(), 2);
  c2.settle(a_it[0], Fate::Lost);
  // Retransmission consumes 0 fresh connection credit.
  let (re_a, _) = write_again_pkt(&mut c2, Level::Data, 64);
  assert!(matches!(
    decode_frames(&re_a).as_slice(),
    [Frame::Stream(sf)] if sf.stream_id() == a.get() && sf.data() == [1u8; 4]
  ));
  assert_eq!(c2.conn_send_used(), 7);
  // MAX_DATA(8) unlocks the 8th byte.
  c2.handle_max_data(&MaxDataFrame::new(8).unwrap());
  c2.send(b, vec![3]).unwrap();
  let (w_b, _) = write_new_pkt(&mut c2, Level::Data, 64);
  assert!(matches!(
    decode_frames(&w_b).as_slice(),
    [Frame::Stream(sf)] if sf.stream_id() == b.get() && sf.offset() == 3 && sf.data() == [3]
  ));
  check_invariants(&c1);
  check_invariants(&c2);
}

#[test]
fn stream_and_conn_blocked_limits_and_peer_blocked_frame_acceptance() {
  let (mut cli, mut srv) = make_pair(
    Limits::new()
      .with_max_local_uni_streams(4)
      .with_max_peer_uni_streams(4)
      .with_connection_window(150)
      .with_stream_window(100),
  );
  let s0 = cli.open(StreamDir::Uni).unwrap();
  cli.send(s0, vec![1u8; 100]).unwrap();
  assert_eq!(cli.send_room(s0).held(), Some(Held::Stream));
  assert_eq!(
    cli.send(s0, vec![1]).unwrap_err().1,
    SendError::Held(Held::Stream)
  );
  srv
    .handle_stream_data_blocked(&StreamDataBlockedFrame::new(s0.get(), 100).unwrap())
    .unwrap();

  let s1 = cli.open(StreamDir::Uni).unwrap();
  cli.send(s1, vec![2u8; 50]).unwrap();
  assert_eq!(cli.send_room(s1).held(), Some(Held::Connection));
  assert_eq!(
    cli.send(s1, vec![2]).unwrap_err().1,
    SendError::Held(Held::Connection)
  );
  srv.handle_data_blocked(&DataBlockedFrame::new(150).unwrap());
  check_invariants(&cli);
  check_invariants(&srv);
}

#[test]
fn conn_fc_zero_initial_blocks_accepts_data_blocked_and_emits_max_data() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(0, 100, 4, 4, None))
    .unwrap();
  let id = cli.open(StreamDir::Uni).unwrap();
  assert_eq!(
    cli.send(id, b"a".to_vec()).unwrap_err().1,
    SendError::Held(Held::Connection)
  );
  cli.handle_max_data(&MaxDataFrame::new(10).unwrap());
  cli.send(id, vec![0x11; 10]).unwrap();

  let limits = Limits::new()
    .with_max_peer_uni_streams(2)
    .with_connection_window(8)
    .with_stream_window(8)
    .with_connection_update_threshold(8)
    .with_stream_update_threshold(8);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  srv.handle_data_blocked(&DataBlockedFrame::new(8).unwrap());
  // Receive and consume 4 bytes (half of 8) -> emits MAX_DATA(12).
  srv
    .receive(&StreamFrame::new(2, 0, b"1234", false).unwrap(), |p| {
      p.octets.len()
    })
    .unwrap();
  let (ctrl, _) = take_control(&mut srv);
  assert!(decode_frames(&ctrl).contains(&Frame::MaxData(MaxDataFrame::new(12).unwrap())));
  check_invariants(&cli);
  check_invariants(&srv);
}

#[test]
fn handle_max_stream_data_validates_state_limits_opens_and_ignores_closed() {
  let limits = Limits::new()
    .with_max_peer_bidi_streams(2)
    .with_max_peer_uni_streams(2);
  let mut srv: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  srv
    .peer_limits(peer_limits_for(10_000, 0, 2, 2, None))
    .unwrap();

  // Receive-only peer uni (2) -> StreamStateError; over-limit peer bidi (8) -> StreamLimitError.
  assert_eq!(
    srv.handle_max_stream_data(&MaxStreamDataFrame::new(2, 100).unwrap()),
    Err(TransportError::StreamStateError)
  );
  assert_eq!(
    srv.handle_max_stream_data(&MaxStreamDataFrame::new(8, 100).unwrap()),
    Err(TransportError::StreamLimitError)
  );

  // Valid peer bidi (0) is implicitly opened and receives credit 50; empty FIN allowed at 0 remaining credit.
  let pb0 = StreamId::new(0).unwrap();
  srv
    .handle_max_stream_data(&MaxStreamDataFrame::new(0, 50).unwrap())
    .unwrap();
  assert_eq!(srv.send_room(pb0).octets(), 50);
  srv.send(pb0, vec![0xaa; 50]).unwrap();
  assert_eq!(srv.send_room(pb0).held(), Some(Held::Stream));
  srv.finish(pb0).unwrap();
  let (_, items) = write_new_pkt(&mut srv, Level::Data, 128);
  for it in items {
    srv.settle(it, Fate::Acked);
  }
  srv
    .receive(&StreamFrame::new(0, 0, b"", true).unwrap(), |_| 0)
    .unwrap();
  assert!(srv.release(pb0));
  assert_eq!(srv.live_streams(), 0);

  // Closed stream ignores late MAX_STREAM_DATA.
  srv
    .handle_max_stream_data(&MaxStreamDataFrame::new(0, 500).unwrap())
    .unwrap();
  check_invariants(&srv);
}

#[test]
fn flow_control_credit_above_4gib_does_not_truncate() {
  let big_mem = (1u64 << 33) + 123;
  let big_conn = (1u64 << 33) + 500;
  let big_stream = (1u64 << 33) + 400;
  let limits = Limits::new()
    .with_max_local_uni_streams(2)
    .with_max_send_octets(big_mem);
  let mut cli: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  cli
    .peer_limits(peer_limits_for(big_conn, big_stream, 2, 2, None))
    .unwrap();
  let id = cli.open(StreamDir::Uni).unwrap();

  let room = cli.send_room(id);
  assert_eq!(room.octets(), big_mem);
  assert!(room.octets() > u64::from(u32::MAX));
  cli.send(id, vec![0u8; 23]).unwrap();
  assert_eq!(cli.send_room(id).octets(), big_mem - 23);
  check_invariants(&cli);
}

// ── Priority & rank scheduling ───────────────────────────────────────────────

#[test]
fn rank_default_creation_order_and_round_robin_rotation() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(256 * 1024, 64 * 1024, 8, 8, None))
    .unwrap();
  let s0 = cli.open(StreamDir::Bidi).unwrap();
  let s1 = cli.open(StreamDir::Bidi).unwrap();
  let s2 = cli.open(StreamDir::Bidi).unwrap();
  for id in [s0, s1, s2] {
    cli.send(id, vec![0xaa; 2_200]).unwrap();
  }
  let mut seq = Vec::new();
  for _ in 0..6 {
    let got = sent_stream_ids(&mut cli, 1_120);
    assert_eq!(got.len(), 1);
    seq.push(got[0]);
  }
  assert_eq!(seq, [s0, s1, s2, s0, s1, s2]);
  check_invariants(&cli);
}

#[test]
fn rank_arbitrary_enqueue_order_rotates_round_robin() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(256 * 1024, 64 * 1024, 8, 8, None))
    .unwrap();
  let s0 = cli.open(StreamDir::Bidi).unwrap(); // 0
  let s1 = cli.open(StreamDir::Bidi).unwrap(); // 4
  let s2 = cli.open(StreamDir::Bidi).unwrap(); // 8
  let s3 = cli.open(StreamDir::Bidi).unwrap(); // 12

  // Enqueue in order 12, 4, 8, 0 at the same rank.
  for id in [s3, s1, s2, s0] {
    cli.send(id, vec![0xbb; 2_200]).unwrap();
  }
  let mut seq = Vec::new();
  for _ in 0..8 {
    let got = sent_stream_ids(&mut cli, 1_120);
    assert_eq!(got.len(), 1);
    seq.push(got[0]);
  }
  assert_eq!(seq, [s3, s1, s2, s0, s3, s1, s2, s0]);
  check_invariants(&cli);
}

#[test]
fn rank_distinct_levels_dedup_removal_and_default_insertion() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(256 * 1024, 64 * 1024, 8, 8, None))
    .unwrap();

  let high = cli.open(StreamDir::Uni).unwrap();
  let mid_drop = cli.open(StreamDir::Uni).unwrap();
  let low = cli.open(StreamDir::Uni).unwrap();
  let def = cli.open(StreamDir::Uni).unwrap();

  cli.set_rank(low, Rank::new(24).unwrap(), false);
  cli.set_rank(mid_drop, Rank::new(8).unwrap(), false);
  cli.set_rank(high, Rank::new(2).unwrap(), false);
  // Re-applying same rank introduces no duplicates.
  cli.set_rank(high, Rank::new(2).unwrap(), false);

  for id in [low, mid_drop, high] {
    cli.send(id, vec![1u8; 200]).unwrap();
  }
  // Re-applying rank while queued also introduces no duplicates.
  cli.set_rank(high, Rank::new(2).unwrap(), false);
  // Resetting and removing mid_drop preserves relative order of remaining streams.
  assert!(cli.reset(mid_drop, 1));
  // Adding a default-rank stream (rank 16) places it between rank 2 and rank 24.
  cli.send(def, vec![2u8; 200]).unwrap();

  let mut order = Vec::new();
  while cli.has_new(Level::Data) {
    order.extend(sent_stream_ids(&mut cli, 240));
  }
  assert_eq!(order, [high, def, low]);
  check_invariants(&cli);
}

#[test]
fn rank_mixed_groups_rotate_and_update_independently() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(256 * 1024, 64 * 1024, 8, 8, None))
    .unwrap();

  let a0 = cli.open(StreamDir::Uni).unwrap();
  let a1 = cli.open(StreamDir::Uni).unwrap();
  let b0 = cli.open(StreamDir::Uni).unwrap();
  let b1 = cli.open(StreamDir::Uni).unwrap();
  cli.set_rank(a0, Rank::new(3).unwrap(), true);
  cli.set_rank(a1, Rank::new(3).unwrap(), true);
  cli.set_rank(b0, Rank::new(12).unwrap(), true);
  cli.set_rank(b1, Rank::new(12).unwrap(), true);

  cli.send(a0, vec![1u8; 2_200]).unwrap();
  cli.send(a1, vec![2u8; 2_200]).unwrap();
  cli.send(b0, vec![3u8; 2_200]).unwrap();
  cli.send(b1, vec![4u8; 2_200]).unwrap();

  // Rank 3 rotates within its own group before rank 12 runs; removing a1 does not affect rank 12.
  assert_eq!(sent_stream_ids(&mut cli, 1_120), [a0]);
  assert!(cli.reset(a1, 1));
  assert_eq!(sent_stream_ids(&mut cli, 1_120), [a0]);

  // Now rank 12 rotates b0, b1, b0, b1 cleanly.
  let mut b_order = Vec::new();
  while cli.has_new(Level::Data) {
    b_order.extend(sent_stream_ids(&mut cli, 1_120));
  }
  assert_eq!(b_order, [b0, b1, b0, b1]);
  check_invariants(&cli);
}

#[test]
fn rank_completing_or_blocking_stream_does_not_stall_others() {
  let mut cli: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, Limits::new(), Global).unwrap();
  cli
    .peer_limits(peer_limits_for(65_536, 100, 4, 4, None))
    .unwrap();

  let s0 = cli.open(StreamDir::Uni).unwrap();
  let s1 = cli.open(StreamDir::Uni).unwrap();
  let s2 = cli.open(StreamDir::Uni).unwrap();
  cli.set_rank(s0, Rank::new(1).unwrap(), false);
  cli.set_rank(s1, Rank::new(2).unwrap(), false);
  cli.set_rank(s2, Rank::new(3).unwrap(), false);

  // s0 completes and removes; s1 exhausts its 100-byte per-stream window; s2 still transmits without stall.
  cli.send(s0, vec![0x11; 100]).unwrap();
  cli.finish(s0).unwrap();
  let (_, s0_it) = write_new_pkt(&mut cli, Level::Data, 200);
  for it in s0_it {
    cli.settle(it, Fate::Acked);
  }
  assert!(cli.release(s0));

  cli.send(s1, vec![0x22; 100]).unwrap();
  let _ = write_new_pkt(&mut cli, Level::Data, 200);
  assert_eq!(
    cli.send(s1, vec![0x22; 50]).unwrap_err().1,
    SendError::Held(Held::Stream)
  );

  cli.send(s2, vec![0x33; 100]).unwrap();
  assert_eq!(sent_stream_ids(&mut cli, 200), [s2]);

  // Raising s1's MAX_STREAM_DATA lets s1 send and transmit next.
  cli
    .handle_max_stream_data(&MaxStreamDataFrame::new(s1.get(), 200).unwrap())
    .unwrap();
  cli.send(s1, vec![0x44; 50]).unwrap();
  assert_eq!(sent_stream_ids(&mut cli, 200), [s1]);
  check_invariants(&cli);
}
