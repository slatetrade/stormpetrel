use super::super::{deliver_payload, make_pair, peer_limits_for};
use super::{
  check_invariants, decode_frames, drain_events, read_all_buffered, sent_stream_ids, take_control,
  write_again_pkt, write_new_pkt,
};
use crate::{
  Held, Rank, TransportError,
  frame::{
    Frame, FrameError, MaxDataFrame, MaxStreamDataFrame, ResetStreamFrame, StopSendingFrame,
    StreamDataBlockedFrame, StreamDir, StreamFrame, decode_frame,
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
