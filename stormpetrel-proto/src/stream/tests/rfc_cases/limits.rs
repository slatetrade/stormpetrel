use super::super::{deliver_payload, make_pair, peer_limits_for};
use super::{
  check_invariants, decode_frames, drain_events, read_all_buffered, take_control, write_again_pkt,
  write_new_pkt,
};
use crate::{
  Held, TransportError,
  frame::{
    DataBlockedFrame, Frame, FrameError, MAX_STREAMS_LIMIT, MaxDataFrame, MaxStreamDataFrame,
    MaxStreamsFrame, ResetStreamFrame, StreamDataBlockedFrame, StreamDir, StreamFrame,
    StreamsBlockedFrame,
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
use std::{alloc::Global, vec, vec::Vec};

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
