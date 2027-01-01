use std::{alloc::Global, vec, vec::Vec};

use crate::{
  Held, MAX_STREAM_WINDOW, Rank, TransportError, WhenFull,
  frame::{
    CryptoFrame, DataBlockedFrame, Frame, MaxDataFrame, MaxStreamDataFrame, MaxStreamsFrame,
    ResetStreamFrame, StopSendingFrame, StreamDataBlockedFrame, StreamDir, StreamFrame,
    StreamsBlockedFrame, decode_payload,
  },
  limits::Limits,
  recovery::Fate,
  stream::{
    Needed, Streams,
    control::{CTRL_RESET, ControlRing, control_ring_cap},
    send::stream_frame_len,
    types::{DatagramError, Item, Level, OpenError, SendError, StreamEvent, StreamId},
  },
  varint,
};

use super::{deliver_payload, make_pair, peer_limits_for};

fn check_ok<B>(st: &Streams<B, Global>) {
  #[cfg(feature = "simulation")]
  st.check().expect("Streams::check failed");
  #[cfg(not(feature = "simulation"))]
  let _ = st;
}

fn drain_events<B>(st: &mut Streams<B, Global>) -> Vec<StreamEvent> {
  let mut out = Vec::new();
  while let Some(e) = st.poll_event() {
    out.push(e);
  }
  out
}

fn take_control_frames(st: &mut Streams<Vec<u8>, Global>) -> (Vec<Frame<'static>>, Vec<Item>) {
  let mut buf = [0u8; 512];
  let mut items = Vec::new();
  let n = st.write_control(&mut buf, |it| {
    items.push(it);
    true
  });
  let mut frames = Vec::new();
  if n > 0 {
    for res in decode_payload(&buf[..n]).expect("valid control payload") {
      let frame = res.expect("valid control frame");
      // Owned copy for non-borrowing control frames.
      match frame {
        Frame::MaxData(f) => frames.push(Frame::MaxData(f)),
        Frame::MaxStreamData(f) => frames.push(Frame::MaxStreamData(f)),
        Frame::MaxStreams(f) => frames.push(Frame::MaxStreams(f)),
        Frame::DataBlocked(f) => frames.push(Frame::DataBlocked(f)),
        Frame::StreamDataBlocked(f) => frames.push(Frame::StreamDataBlocked(f)),
        Frame::StreamsBlocked(f) => frames.push(Frame::StreamsBlocked(f)),
        Frame::ResetStream(f) => frames.push(Frame::ResetStream(f)),
        Frame::StopSending(f) => frames.push(Frame::StopSending(f)),
        other => panic!("unexpected control frame: {other:?}"),
      }
    }
  }
  (frames, items)
}

// ── Outbound BLOCKED frames: table rows & mistakes 1 and 2 ───────────────────

#[test]
fn stream_data_blocked_once_per_limit_retransmits_on_loss_and_drops_when_raised() {
  let limits = Limits::new()
    .with_max_local_uni_streams(2)
    .with_max_send_octets(10_000)
    .with_max_chunks(16);
  let mut s: Streams<Vec<u8>, Global> = Streams::new_in(true, limits, Global);
  s.peer_limits(peer_limits_for(10_000, 100, 4, 4, None))
    .unwrap();
  let sid = s.open(StreamDir::Uni).unwrap();

  // Fill stream window to 100.
  s.send(sid, vec![1u8; 100]).unwrap();
  assert!(!s.has_control());

  // First Held::Stream via send_room queues STREAM_DATA_BLOCKED(100).
  let room = s.send_room(sid);
  assert_eq!(room.held(), Some(Held::Stream));
  assert!(s.has_control());

  // Repeated send_room and send calls at the same limit emit nothing more.
  assert_eq!(s.send_room(sid).held(), Some(Held::Stream));
  assert!(matches!(
    s.send(sid, vec![2u8; 10]),
    Err((_, SendError::Held(Held::Stream)))
  ));

  let (frames, items) = take_control_frames(&mut s);
  assert_eq!(
    frames,
    vec![Frame::StreamDataBlocked(
      StreamDataBlockedFrame::new(sid.get(), 100).unwrap()
    )]
  );
  assert_eq!(items.len(), 1);
  assert!(!s.has_control());

  // Still at limit 100: another send_room does NOT queue a duplicate frame.
  assert_eq!(s.send_room(sid).held(), Some(Held::Stream));
  assert!(!s.has_control());

  // Lost while still at limit 100 -> retransmitted once.
  s.settle(items[0], Fate::Lost);
  let (frames2, items2) = take_control_frames(&mut s);
  assert_eq!(
    frames2,
    vec![Frame::StreamDataBlocked(
      StreamDataBlockedFrame::new(sid.get(), 100).unwrap()
    )]
  );
  assert_eq!(items2.len(), 1);

  // Peer raises limit to 200 before the in-flight frame is declared lost -> NOT retransmitted.
  s.handle_max_stream_data(&MaxStreamDataFrame::new(sid.get(), 200).unwrap())
    .unwrap();
  s.settle(items2[0], Fate::Lost);
  assert!(!s.has_control());

  // Block again at 200 via all-or-nothing send (remaining room 100, piece 150).
  assert!(matches!(
    s.send(sid, vec![3u8; 150]),
    Err((_, SendError::Held(Held::Stream)))
  ));
  assert!(s.has_control());

  // Peer raises limit to 300 BEFORE write_control runs -> pending frame is dropped unsent.
  s.handle_max_stream_data(&MaxStreamDataFrame::new(sid.get(), 300).unwrap())
    .unwrap();
  let (frames3, items3) = take_control_frames(&mut s);
  assert!(frames3.is_empty());
  assert!(items3.is_empty());

  // Block at 300, then reset stream BEFORE write_control -> dropped unsent (only RESET_STREAM goes).
  assert!(matches!(
    s.send(sid, vec![4u8; 250]),
    Err((_, SendError::Held(Held::Stream)))
  ));
  assert!(s.reset(sid, 42));
  let (frames4, items4) = take_control_frames(&mut s);
  assert_eq!(
    frames4,
    vec![Frame::ResetStream(
      ResetStreamFrame::new(sid.get(), 42, 0).unwrap()
    )]
  );
  for it in items4 {
    s.settle(it, Fate::Acked);
  }
  check_ok(&s);
}

#[test]
fn data_blocked_and_streams_blocked_rules_and_no_blocked_on_local_caps() {
  let limits = Limits::new()
    .with_max_local_bidi_streams(1)
    .with_max_local_uni_streams(2)
    .with_max_send_octets(250)
    .with_max_chunks(2);
  let mut s: Streams<Vec<u8>, Global> = Streams::new_in(true, limits, Global);
  s.peer_limits(peer_limits_for(200, 1_000, 2, 1, None))
    .unwrap();

  // Open 1 uni stream -> second hits PeerLimit (1) -> queues STREAMS_BLOCKED(Uni, 1) once.
  let u0 = s.open(StreamDir::Uni).unwrap();
  assert_eq!(s.open(StreamDir::Uni), Err(OpenError::PeerLimit));
  assert_eq!(s.open(StreamDir::Uni), Err(OpenError::PeerLimit));

  // Open 1 bidi stream -> second hits local NoPlace (max_local_bidi = 1 < peer 2) -> NO BLOCKED frame!
  let _b0 = s.open(StreamDir::Bidi).unwrap();
  assert_eq!(s.open(StreamDir::Bidi), Err(OpenError::NoPlace));

  let (frames, items) = take_control_frames(&mut s);
  assert_eq!(
    frames,
    vec![Frame::StreamsBlocked(
      StreamsBlockedFrame::new(StreamDir::Uni, 1).unwrap()
    )]
  );
  // Lost while still at 1 -> retransmitted.
  s.settle(items[0], Fate::Lost);
  let (frames_re, items_re) = take_control_frames(&mut s);
  assert_eq!(frames_re, frames);
  // Acked, still at 1 -> repeated open(Uni) does NOT re-emit.
  s.settle(items_re[0], Fate::Acked);
  assert_eq!(s.open(StreamDir::Uni), Err(OpenError::PeerLimit));
  assert!(!s.has_control());

  // Raise MAX_STREAMS(Uni, 2), open u1, block at 2, raise to 3 before write_control -> dropped unsent.
  s.handle_max_streams(&MaxStreamsFrame::new(StreamDir::Uni, 2).unwrap());
  let _u1 = s.open(StreamDir::Uni).unwrap();
  assert_eq!(s.open(StreamDir::Uni), Err(OpenError::PeerLimit));
  s.handle_max_streams(&MaxStreamsFrame::new(StreamDir::Uni, 3).unwrap());
  let (dropped_sb, _) = take_control_frames(&mut s);
  assert!(dropped_sb.is_empty());

  // Connection DATA_BLOCKED: fill conn window 200.
  s.send(u0, vec![9u8; 200]).unwrap();
  assert_eq!(s.send_room(u0).held(), Some(Held::Connection));
  assert_eq!(s.send_room(u0).held(), Some(Held::Connection));
  assert!(matches!(
    s.send(u0, vec![9u8; 10]),
    Err((_, SendError::Held(Held::Connection)))
  ));
  let (db_frames, db_items) = take_control_frames(&mut s);
  assert_eq!(
    db_frames,
    vec![Frame::DataBlocked(DataBlockedFrame::new(200).unwrap())]
  );
  // Lost at 200 -> retransmitted.
  s.settle(db_items[0], Fate::Lost);
  let (db_re, db_re_items) = take_control_frames(&mut s);
  assert_eq!(db_re, db_frames);
  s.settle(db_re_items[0], Fate::Acked);

  // Raise conn window to 500, hit local Held::Memory (max_send_octets = 250) -> NO DATA_BLOCKED!
  s.handle_max_data(&MaxDataFrame::new(500).unwrap());
  assert!(matches!(
    s.send(u0, vec![1u8; 100]),
    Err((_, SendError::Held(Held::Memory)))
  ));
  assert!(!s.has_control());
  // Also fill max_chunks = 2 -> send_room returns Held::Memory -> NO DATA_BLOCKED!
  s.send(u0, vec![1u8; 50]).unwrap();
  assert_eq!(s.send_room(u0).held(), Some(Held::Memory));
  assert!(!s.has_control());

  // Block at conn window 500? Raise max_send_octets via a fresh Streams to test queued DATA_BLOCKED dropped on raise.
  let mut s2: Streams<Vec<u8>, Global> = Streams::new_in(true, Limits::new(), Global);
  s2.peer_limits(peer_limits_for(100, 1_000, 4, 4, None))
    .unwrap();
  let x = s2.open(StreamDir::Uni).unwrap();
  s2.send(x, vec![0u8; 100]).unwrap();
  assert_eq!(s2.send_room(x).held(), Some(Held::Connection));
  s2.handle_max_data(&MaxDataFrame::new(500).unwrap());
  let (none_db, _) = take_control_frames(&mut s2);
  assert!(none_db.is_empty());
  check_ok(&s);
  check_ok(&s2);
}

// ── Inbound BLOCKED frames & Mistake 3 & Right-if (4) ────────────────────────

#[test]
fn inbound_blocked_flushes_credit_below_threshold_only_for_current_limit() {
  let limits = Limits::new()
    .with_max_peer_uni_streams(4)
    .with_connection_window(4_096)
    .with_stream_window(2_048)
    .with_connection_update_threshold(1_024)
    .with_stream_update_threshold(1_024);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();

  let sid = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  // Peer sends 10 bytes, app takes all 10 (well below 1,024 threshold -> no automatic update).
  s.receive(
    &StreamFrame::new(sid.get(), 0, &[0x55; 10], false).unwrap(),
    |p| p.octets.len(),
  )
  .unwrap();
  assert!(!s.has_control());
  assert_eq!(s.conn_recv_max_data(), 4_096);
  assert_eq!(s.inspect_stream(sid).unwrap().recv_max_data, 2_048);

  // Older limit (< last advertised) MUST NOT send any window update (Mistake 3).
  s.handle_data_blocked(&DataBlockedFrame::new(4_095).unwrap());
  s.handle_stream_data_blocked(&StreamDataBlockedFrame::new(sid.get(), 2_047).unwrap())
    .unwrap();
  assert!(!s.has_control());
  assert_eq!(s.conn_recv_max_data(), 4_096);
  assert_eq!(s.inspect_stream(sid).unwrap().recv_max_data, 2_048);

  // Exact current limit flushes even 10 octets below threshold.
  s.handle_stream_data_blocked(&StreamDataBlockedFrame::new(sid.get(), 2_048).unwrap())
    .unwrap();
  s.handle_data_blocked(&DataBlockedFrame::new(4_096).unwrap());
  let (frames, items) = take_control_frames(&mut s);
  assert_eq!(
    frames,
    vec![
      Frame::MaxStreamData(MaxStreamDataFrame::new(sid.get(), 2_058).unwrap()),
      Frame::MaxData(MaxDataFrame::new(4_106).unwrap()),
    ]
  );
  for it in items {
    s.settle(it, Fate::Acked);
  }

  // Now peer sends 1 more byte (consumed = 11), then sends BLOCKED with the OLDER limit
  // (2_048 / 4_096): new limit is already on its way, so nothing is emitted!
  s.receive(
    &StreamFrame::new(sid.get(), 10, &[0x66], false).unwrap(),
    |p| p.octets.len(),
  )
  .unwrap();
  s.handle_stream_data_blocked(&StreamDataBlockedFrame::new(sid.get(), 2_048).unwrap())
    .unwrap();
  s.handle_data_blocked(&DataBlockedFrame::new(4_096).unwrap());
  assert!(!s.has_control());

  // Sending BLOCKED with the NEW current limit (2_058 / 4_106) flushes even that single octet!
  s.handle_stream_data_blocked(&StreamDataBlockedFrame::new(sid.get(), 2_058).unwrap())
    .unwrap();
  s.handle_data_blocked(&DataBlockedFrame::new(4_106).unwrap());
  let (frames2, _) = take_control_frames(&mut s);
  assert_eq!(
    frames2,
    vec![
      Frame::MaxStreamData(MaxStreamDataFrame::new(sid.get(), 2_059).unwrap()),
      Frame::MaxData(MaxDataFrame::new(4_107).unwrap()),
    ]
  );
  check_ok(&s);
}

#[test]
fn two_ends_sending_whole_pieces_larger_than_below_threshold_never_stall() {
  // Right-if (4): window = 1_000, threshold = 500, piece size = 600.
  // Piece 1 (600) fits (400 left). Peer consumes 600 -> Wait: 600 >= 500 would auto-update;
  // so use window = 1_000, threshold = 500, and piece size = 450!
  // Piece 1 (450): leaves 550 in window. Receiver consumes 450 (< 500 threshold -> NO auto update!).
  // Piece 2 (450): fits in 550 (leaves 100 in window). Receiver consumes 450 -> total 900 >= 500 -> updates!
  // Now use window = 1_000, threshold = 499, piece = 400 + 400? Better:
  // window = 1_000, threshold = 500, piece = 350:
  // - Piece 1 (350) consumed (< 500: NO auto MAX_DATA / MAX_STREAM_DATA). 650 left.
  // - Piece 2 (350) consumed (700 >= 500 -> updates to 1_700).
  // Even sharper (guaranteed stall WITHOUT inbound BLOCKED flush!):
  // window = 1_000, threshold = 500, piece size = 700? No, 700 >= 500 triggers auto-update!
  // How can a whole piece exceed remaining room while consumed < threshold?
  // window = 1_000, threshold = 500 (half of 1_000):
  // - Send 400-byte piece first -> consumed = 400 < 500 (NO auto-update!), remaining = 600.
  // - Next send 700-byte piece whole -> 700 > 600 (BLOCKED!), even though 400 bytes were consumed!
  // Without DATA_BLOCKED / STREAM_DATA_BLOCKED forcing the 400-byte credit, BOTH ends stall forever!
  let limits = Limits::new()
    .with_max_local_bidi_streams(2)
    .with_max_peer_bidi_streams(2)
    .with_connection_window(1_000)
    .with_stream_window(1_000)
    .with_connection_update_threshold(500)
    .with_stream_update_threshold(500);
  let (mut client, mut server) = make_pair(limits);

  let c_sid = client.open(StreamDir::Bidi).unwrap();
  let s_sid = server.open(StreamDir::Bidi).unwrap();

  let mut c_plan: Vec<usize> = Vec::new();
  let mut s_plan: Vec<usize> = Vec::new();
  for _ in 0..8 {
    c_plan.extend_from_slice(&[400, 700]);
    s_plan.extend_from_slice(&[400, 700]);
  }
  let mut c_idx = 0usize;
  let mut s_idx = 0usize;
  let mut c_got = 0usize;
  let mut s_got = 0usize;
  let total_each: usize = c_plan.iter().sum();

  let mut wire = [0u8; 1_200];
  for _round in 0..200 {
    // Try sending next whole piece on each side.
    if let Some(&sz) = c_plan.get(c_idx)
      && client.send(c_sid, vec![0xaa; sz]).is_ok()
    {
      c_idx += 1;
    }
    if let Some(&sz) = s_plan.get(s_idx)
      && server.send(s_sid, vec![0xbb; sz]).is_ok()
    {
      s_idx += 1;
    }

    // Pump client -> server (control + data).
    let mut c_items = Vec::new();
    let n1 = client.write_control(&mut wire, |it| {
      c_items.push(it);
      true
    });
    let n2 = client.write_new(Level::Data, &mut wire[n1..], |it| {
      c_items.push(it);
      true
    });
    if n1 + n2 > 0 {
      deliver_payload(
        &mut server,
        Level::Data,
        &wire[..n1 + n2],
        |_, _, octets, _| {
          s_got += octets.len();
          octets.len()
        },
        |_, _| 0,
      )
      .unwrap();
      for it in c_items {
        client.settle(it, Fate::Acked);
      }
    }

    // Pump server -> client (control + data).
    let mut s_items = Vec::new();
    let m1 = server.write_control(&mut wire, |it| {
      s_items.push(it);
      true
    });
    let m2 = server.write_new(Level::Data, &mut wire[m1..], |it| {
      s_items.push(it);
      true
    });
    if m1 + m2 > 0 {
      deliver_payload(
        &mut client,
        Level::Data,
        &wire[..m1 + m2],
        |_, _, octets, _| {
          c_got += octets.len();
          octets.len()
        },
        |_, _| 0,
      )
      .unwrap();
      for it in s_items {
        server.settle(it, Fate::Acked);
      }
    }

    if c_got == total_each && s_got == total_each {
      break;
    }
  }
  assert_eq!(c_got, total_each, "client stalled waiting for credit");
  assert_eq!(s_got, total_each, "server stalled waiting for credit");
  check_ok(&client);
  check_ok(&server);
}

// ── Datagrams: largest_datagram, WhenFull, sent_datagrams, DatagramRoom ──────

#[test]
fn largest_datagram_matches_send_datagram_exhaustively() {
  let limits = Limits::new().with_max_datagrams(1);
  let mut s: Streams<&[u8], Global> = Streams::new_in(true, limits, Global);

  // Before peer_limits -> None.
  assert_eq!(s.largest_datagram(1_200), None);
  assert!(matches!(
    s.send_datagram(&[], 1_200, WhenFull::Refuse),
    Err((_, DatagramError::NotAgreed))
  ));

  // peer_max = None or Some(0) -> None.
  s.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  assert_eq!(s.largest_datagram(1_200), None);

  let mut s0: Streams<&[u8], Global> = Streams::new_in(true, limits, Global);
  s0.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, Some(0)))
    .unwrap();
  assert_eq!(s0.largest_datagram(1_200), None);
  assert!(matches!(
    s0.send_datagram(&[], 1_200, WhenFull::Refuse),
    Err((_, DatagramError::NotAgreed))
  ));

  // Right-if (3) & Mistake 7: check every peer limit and room across 0..=1_500 and 16_380..=16_390.
  let big = vec![0x42u8; 16_400];
  let ranges: Vec<usize> = if cfg!(miri) {
    [0, 1, 2, 3, 64, 65, 66, 67, 68, 1_200, 1_500]
      .into_iter()
      .chain(16_380..=16_390)
      .collect()
  } else {
    (0..=1_500).chain(16_380..=16_390).collect()
  };

  for &room in &ranges {
    // Case A: peer_limit >= room (room is the binding constraint).
    let mut st: Streams<&[u8], Global> = Streams::new_in(true, limits, Global);
    st.peer_limits(peer_limits_for(
      65_536,
      16_384,
      4,
      4,
      Some((room as u64).saturating_add(16).max(1)),
    ))
    .unwrap();
    match st.largest_datagram(room) {
      None => {
        assert!(room < 2, "room={room} should fit empty datagram");
        assert!(matches!(
          st.send_datagram(&[], room, WhenFull::Refuse),
          Err((_, DatagramError::TooLong))
        ));
      }
      Some(n) => {
        assert!(
          1 + varint::len_of(n as u64) + n <= room,
          "largest_datagram({room}) = {n} does not fit"
        );
        st.send_datagram(&big[..n], room, WhenFull::Refuse)
          .unwrap_or_else(|(_, e)| panic!("room={room}, n={n} rejected: {e:?}"));
        assert!(
          matches!(
            st.send_datagram(&big[..n + 1], room, WhenFull::DropOldest),
            Err((_, DatagramError::TooLong))
          ),
          "room={room}, n+1={} must be TooLong",
          n + 1
        );
      }
    }

    // Case B: peer_limit == room with larger max_empty_packet (peer_limit is binding).
    let mut st2: Streams<&[u8], Global> = Streams::new_in(true, limits, Global);
    st2
      .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, Some(room as u64)))
      .unwrap();
    let pkt = room + 64;
    match st2.largest_datagram(pkt) {
      None => {
        assert!(room < 2);
        let expected = if room == 0 {
          DatagramError::NotAgreed
        } else {
          DatagramError::TooLong
        };
        assert_eq!(
          st2.send_datagram(&[], pkt, WhenFull::Refuse).unwrap_err().1,
          expected
        );
      }
      Some(n) => {
        st2
          .send_datagram(&big[..n], pkt, WhenFull::Refuse)
          .unwrap_or_else(|(_, e)| panic!("peer_limit={room}, n={n} rejected: {e:?}"));
        assert!(
          matches!(
            st2.send_datagram(&big[..n + 1], pkt, WhenFull::DropOldest),
            Err((_, DatagramError::TooLong))
          ),
          "peer_limit={room}, n+1={} must be TooLong",
          n + 1
        );
      }
    }
  }

  // Spot-check the exact varint gap boundaries.
  let mut sb: Streams<&[u8], Global> = Streams::new_in(true, limits, Global);
  sb.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, Some(20_000)))
    .unwrap();
  assert_eq!(sb.largest_datagram(1), None);
  assert_eq!(sb.largest_datagram(2), Some(0));
  assert_eq!(sb.largest_datagram(65), Some(63));
  assert_eq!(sb.largest_datagram(66), Some(63));
  assert_eq!(sb.largest_datagram(67), Some(64));
  assert_eq!(sb.largest_datagram(16_386), Some(16_383));
  assert_eq!(sb.largest_datagram(16_387), Some(16_383));
  assert_eq!(sb.largest_datagram(16_388), Some(16_383));
  assert_eq!(sb.largest_datagram(16_389), Some(16_384));
}

#[test]
fn datagram_drop_oldest_zero_cap_sent_count_and_room_event() {
  // Zero capacity: even DropOldest must return Full and never grow.
  let mut s0: Streams<Vec<u8>, Global> =
    Streams::new_in(true, Limits::new().with_max_datagrams(0), Global);
  s0.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, Some(1_200)))
    .unwrap();
  assert!(matches!(
    s0.send_datagram(vec![1], 1_200, WhenFull::DropOldest),
    Err((_, DatagramError::Full))
  ));
  assert_eq!(s0.dropped_datagrams(), 0);
  assert_eq!(s0.sent_datagrams(), 0);
  assert!(!s0.has_datagrams());

  // Capacity = 2: empty datagrams count against capacity.
  let mut s: Streams<Vec<u8>, Global> =
    Streams::new_in(true, Limits::new().with_max_datagrams(2), Global);
  s.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, Some(1_200)))
    .unwrap();
  s.send_datagram(Vec::new(), 1_200, WhenFull::Refuse)
    .unwrap();
  s.send_datagram(vec![0xaa; 10], 1_200, WhenFull::Refuse)
    .unwrap();

  // Without a prior Full refusal, writing datagrams MUST NOT emit DatagramRoom (Mistake 8).
  let mut out = [0u8; 256];
  assert!(s.write_datagram(&mut out, 1_200) > 0);
  assert_eq!(s.sent_datagrams(), 2);
  assert!(
    drain_events(&mut s).is_empty(),
    "DatagramRoom must not fire without prior Full refusal"
  );

  // Fill again, refuse once -> arms DatagramRoom; DropOldest evicts oldest and increments dropped.
  s.send_datagram(vec![0x11; 50], 1_200, WhenFull::Refuse)
    .unwrap();
  s.send_datagram(vec![0x22; 4], 1_200, WhenFull::Refuse)
    .unwrap();
  assert!(matches!(
    s.send_datagram(vec![0x33; 4], 1_200, WhenFull::Refuse),
    Err((_, DatagramError::Full))
  ));
  // DropOldest replaces [0x11; 50] with [0x33; 60] (queue stays full, no DatagramRoom yet).
  s.send_datagram(vec![0x33; 60], 1_200, WhenFull::DropOldest)
    .unwrap();
  assert_eq!(s.dropped_datagrams(), 1);
  assert!(drain_events(&mut s).is_empty());

  // Shrink MTU so only [0x22; 4] fits and [0x33; 60] is dropped -> frees slots, fires DatagramRoom ONCE!
  let n = s.write_datagram(&mut out, 20);
  assert!(n > 0);
  assert_eq!(s.sent_datagrams(), 3);
  assert_eq!(s.dropped_datagrams(), 2);
  assert_eq!(drain_events(&mut s), vec![StreamEvent::DatagramRoom]);

  // Refill and drop oversized ONLY (written == 0) after a Full refusal -> DatagramRoom STILL fires once!
  s.send_datagram(vec![0x44; 80], 1_200, WhenFull::Refuse)
    .unwrap();
  s.send_datagram(vec![0x55; 80], 1_200, WhenFull::Refuse)
    .unwrap();
  assert!(matches!(
    s.send_datagram(vec![0x66; 80], 1_200, WhenFull::Refuse),
    Err((_, DatagramError::Full))
  ));
  assert_eq!(s.write_datagram(&mut out, 10), 0);
  assert_eq!(s.dropped_datagrams(), 4);
  assert_eq!(drain_events(&mut s), vec![StreamEvent::DatagramRoom]);
  assert!(drain_events(&mut s).is_empty());
  check_ok(&s);
}

// ── open_sends O(1) counter ──────────────────────────────────────────────────

#[test]
fn open_sends_tracks_all_send_halves_without_walk() {
  let limits = Limits::new()
    .with_max_local_bidi_streams(4)
    .with_max_local_uni_streams(4)
    .with_max_peer_bidi_streams(4)
    .with_max_peer_uni_streams(4);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  s.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  assert_eq!(s.open_sends(), 0);

  let lb = s.open(StreamDir::Bidi).unwrap();
  let lu = s.open(StreamDir::Uni).unwrap();
  assert_eq!(s.open_sends(), 2);

  // Peer-initiated uni stream has no send half; peer-initiated bidi stream DOES.
  let pu = StreamId::from_parts(0, false, StreamDir::Uni).unwrap();
  let pb = StreamId::from_parts(0, false, StreamDir::Bidi).unwrap();
  s.receive(&StreamFrame::new(pu.get(), 0, b"hi", false).unwrap(), |_| 2)
    .unwrap();
  assert_eq!(s.open_sends(), 2);
  s.receive(&StreamFrame::new(pb.get(), 0, b"hi", false).unwrap(), |_| 2)
    .unwrap();
  assert_eq!(s.open_sends(), 3);

  // Finish + send + ack lu -> open_sends drops to 2.
  s.send(lu, b"abc".to_vec()).unwrap();
  s.finish(lu).unwrap();
  let mut out = [0u8; 256];
  let mut items = Vec::new();
  let _ = s.write_new(Level::Data, &mut out, |it| {
    items.push(it);
    true
  });
  // Before ACK, still 3.
  assert_eq!(s.open_sends(), 3);
  for it in items {
    s.settle(it, Fate::Acked);
  }
  assert_eq!(s.open_sends(), 2);

  // Reset lb + ack RESET_STREAM -> open_sends drops to 1.
  assert!(s.reset(lb, 7));
  let (_, r_items) = take_control_frames(&mut s);
  assert_eq!(s.open_sends(), 2);
  for it in r_items {
    s.settle(it, Fate::Acked);
  }
  assert_eq!(s.open_sends(), 1);

  // Peer STOP_SENDING on pb -> sends RESET_STREAM -> ack drops to 0.
  s.handle_stop_sending(&StopSendingFrame::new(pb.get(), 9).unwrap())
    .unwrap();
  let (_, ss_items) = take_control_frames(&mut s);
  assert_eq!(s.open_sends(), 1);
  for it in ss_items {
    s.settle(it, Fate::Acked);
  }
  assert_eq!(s.open_sends(), 0);
  check_ok(&s);

  // begin_again resets open_sends to 0 cleanly.
  let _ = s.open(StreamDir::Uni).unwrap();
  assert_eq!(s.open_sends(), 1);
  s.begin_again();
  assert_eq!(s.open_sends(), 0);
  check_ok(&s);
}

// ── begin_again keeps set_peer_streams (Mistake 6, RS-009) ───────────────────

#[test]
fn begin_again_keeps_a_lower_number_of_streams() {
  let limits = Limits::new()
    .with_max_peer_bidi_streams(10)
    .with_max_peer_uni_streams(10);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();

  // Lower peer concurrent targets to 4 (bidi) and 3 (uni) before 0-RTT rejection.
  s.set_peer_streams(StreamDir::Bidi, 4);
  s.set_peer_streams(StreamDir::Uni, 3);
  s.begin_again();
  check_ok(&s);
  assert_eq!(s.peer_advertised_streams(StreamDir::Bidi), 10);
  assert_eq!(s.peer_advertised_streams(StreamDir::Uni), 10);
  assert!(!s.has_control());

  // Retire 6 bidi streams (6 + 4 = 10 == init) and 7 uni streams (7 + 3 = 10 == init):
  // MAX_STREAMS must never be sent while gone + lower <= initial transport parameter.
  for k in 0..6u64 {
    let bidi = StreamId::from_parts(k, false, StreamDir::Bidi).unwrap();
    s.receive(&StreamFrame::new(bidi.get(), 0, b"", true).unwrap(), |_| 0)
      .unwrap();
    assert!(s.reset(bidi, 0));
    let (_, r_items) = take_control_frames(&mut s);
    for it in r_items {
      s.settle(it, Fate::Acked);
    }
    assert!(s.release(bidi));
    assert_eq!(s.peer_advertised_streams(StreamDir::Bidi), 10);
    assert!(!s.has_control());
  }
  for k in 0..7u64 {
    let uni = StreamId::from_parts(k, false, StreamDir::Uni).unwrap();
    s.receive(&StreamFrame::new(uni.get(), 0, b"", true).unwrap(), |_| 0)
      .unwrap();
    assert!(s.release(uni));
    assert_eq!(s.peer_advertised_streams(StreamDir::Uni), 10);
    assert!(!s.has_control());
  }

  // Retiring the 7th bidi stream (7 + 4 = 11 > 10) emits MAX_STREAMS(Bidi, 11).
  let bidi6 = StreamId::from_parts(6, false, StreamDir::Bidi).unwrap();
  s.receive(&StreamFrame::new(bidi6.get(), 0, b"", true).unwrap(), |_| 0)
    .unwrap();
  assert!(s.reset(bidi6, 0));
  let (r_frames, r_items) = take_control_frames(&mut s);
  assert!(!r_frames.iter().any(|f| matches!(f, Frame::MaxStreams(_))));
  for it in r_items {
    s.settle(it, Fate::Acked);
  }
  assert!(s.release(bidi6));
  assert_eq!(s.peer_advertised_streams(StreamDir::Bidi), 11);
  let (bidi_frames, bidi_items) = take_control_frames(&mut s);
  assert_eq!(
    bidi_frames,
    [Frame::MaxStreams(
      MaxStreamsFrame::new(StreamDir::Bidi, 11).unwrap()
    )]
  );
  for it in bidi_items {
    s.settle(it, Fate::Acked);
  }

  // Retiring the 8th uni stream (8 + 3 = 11 > 10) emits MAX_STREAMS(Uni, 11).
  let uni7 = StreamId::from_parts(7, false, StreamDir::Uni).unwrap();
  s.receive(&StreamFrame::new(uni7.get(), 0, b"", true).unwrap(), |_| 0)
    .unwrap();
  assert!(s.release(uni7));
  assert_eq!(s.peer_advertised_streams(StreamDir::Uni), 11);
  let (uni_frames, uni_items) = take_control_frames(&mut s);
  assert_eq!(
    uni_frames,
    [Frame::MaxStreams(
      MaxStreamsFrame::new(StreamDir::Uni, 11).unwrap()
    )]
  );
  for it in uni_items {
    s.settle(it, Fate::Acked);
  }
  check_ok(&s);
}

// ── end_crypto & CRYPTO buffer bounds (HS-032, HS-033) ───────────────────────

#[test]
fn end_crypto_enforces_consumed_and_rejects_bytes_beyond_highest() {
  let limits = Limits::new().with_max_crypto_octets(4_096);
  let mut s: Streams<Vec<u8>, Global> = Streams::new_in(true, limits, Global);
  let mut needed = Needed::default();

  // Receive 50 bytes, take only 30 -> end_crypto must fail with ProtocolViolation.
  s.make_room_crypto(&mut needed, Level::Initial, 0, 50)
    .unwrap();
  s.receive_crypto(
    Level::Initial,
    &CryptoFrame::new(0, &[1u8; 50]).unwrap(),
    |_| 30,
  )
  .unwrap();
  assert_eq!(
    s.end_crypto(Level::Initial),
    Err(TransportError::ProtocolViolation)
  );

  // Consume remaining 20, plus receive out-of-order [60..70) -> still unconsumed -> ProtocolViolation.
  assert_eq!(s.consume_crypto(Level::Initial, 20), 20);
  s.make_room_crypto(&mut needed, Level::Initial, 60, 10)
    .unwrap();
  s.receive_crypto(
    Level::Initial,
    &CryptoFrame::new(60, &[2u8; 10]).unwrap(),
    |_| 0,
  )
  .unwrap();
  assert_eq!(
    s.end_crypto(Level::Initial),
    Err(TransportError::ProtocolViolation)
  );

  // Fill gap [50..60) and consume all 20 -> end_crypto succeeds.
  s.make_room_crypto(&mut needed, Level::Initial, 50, 10)
    .unwrap();
  s.receive_crypto(
    Level::Initial,
    &CryptoFrame::new(50, &[3u8; 10]).unwrap(),
    |p| p.octets.len(),
  )
  .unwrap();
  assert_eq!(s.end_crypto(Level::Initial), Ok(()));
  check_ok(&s);

  // Duplicate / older frame within highest (70) is ignored without invoking `on`.
  let mut called = false;
  assert_eq!(
    s.receive_crypto(
      Level::Initial,
      &CryptoFrame::new(0, &[1u8; 70]).unwrap(),
      |_| {
        called = true;
        0
      }
    ),
    Ok(())
  );
  assert!(!called);

  // Any bytes beyond highest (70) fail with ProtocolViolation.
  assert_eq!(
    s.receive_crypto(
      Level::Initial,
      &CryptoFrame::new(70, &[9u8; 1]).unwrap(),
      |_| 1
    ),
    Err(TransportError::ProtocolViolation)
  );
  assert_eq!(
    s.receive_crypto(
      Level::Initial,
      &CryptoFrame::new(65, &[9u8; 6]).unwrap(),
      |_| 6
    ),
    Err(TransportError::ProtocolViolation)
  );

  // HS-032: CRYPTO receive buffer bound is measured relative to consumed bytes.
  let mut s2: Streams<Vec<u8>, Global> =
    Streams::new_in(true, Limits::new().with_max_crypto_octets(4_096), Global);
  let mut n2 = Needed::default();
  s2.make_room_crypto(&mut n2, Level::Handshake, 0, 2_048)
    .unwrap();
  s2.receive_crypto(
    Level::Handshake,
    &CryptoFrame::new(0, &[0xaa; 2_048]).unwrap(),
    |p| p.octets.len(),
  )
  .unwrap();
  // Consumed 2,048 -> offset 4,096..6,144 (end - read = 4,096 <= max_crypto_octets) is accepted!
  s2.make_room_crypto(&mut n2, Level::Handshake, 4_096, 2_048)
    .unwrap();
  s2.receive_crypto(
    Level::Handshake,
    &CryptoFrame::new(4_096, &[0xbb; 2_048]).unwrap(),
    |p| p.octets.len(),
  )
  .unwrap();
  // One byte past read + max_crypto_octets -> CryptoBufferExceeded.
  assert_eq!(
    s2.receive_crypto(
      Level::Handshake,
      &CryptoFrame::new(6_144, &[0xcc; 1]).unwrap(),
      |_| 0
    ),
    Err(TransportError::CryptoBufferExceeded)
  );

  // HS-033: 1-byte out-of-order fragments with gaps stay bounded in fixed 4 KiB blocks.
  let mut s3: Streams<Vec<u8>, Global> =
    Streams::new_in(true, Limits::new().with_max_crypto_octets(4_096), Global);
  let mut n3 = Needed::default();
  for i in (1..4_096u64).step_by(2) {
    s3.make_room_crypto(&mut n3, Level::Handshake, i, 1)
      .unwrap();
    s3.receive_crypto(Level::Handshake, &CryptoFrame::new(i, &[7]).unwrap(), |_| 0)
      .unwrap();
  }
  assert!(s3.live_blocks() <= 2);
  assert_eq!(
    s3.receive_crypto(
      Level::Handshake,
      &CryptoFrame::new(4_096, &[7]).unwrap(),
      |_| 0
    ),
    Err(TransportError::CryptoBufferExceeded)
  );
  check_ok(&s2);
  check_ok(&s3);
}

// ── rest(): free lists reset, control/wait ring retention (Mistakes 4 & 5) ──

#[test]
fn rest_releases_empty_pools_resets_free_lists_and_preserves_reserved() {
  let limits = Limits::new()
    .with_max_local_bidi_streams(4)
    .with_max_local_uni_streams(4)
    .with_max_peer_bidi_streams(4)
    .with_max_peer_uni_streams(4)
    .with_max_chunks(16)
    .with_max_items(32)
    .with_max_crypto_octets(4_096)
    .with_max_datagrams(4)
    .with_connection_window(16_384)
    .with_stream_window(8_192);

  // Lazy instance starts with 0 allocated capacities (S-061).
  let mut lazy: Streams<Vec<u8>, Global> = Streams::new_in(true, limits, Global);
  assert_eq!(lazy.control_ring_capacity(), 0);
  assert_eq!(lazy.recv_blocks_capacity(), 0);
  assert_eq!(lazy.recv_rows_capacity(), 0);
  assert_eq!(lazy.wait_cap(Level::Data), 0);

  lazy
    .peer_limits(peer_limits_for(16_384, 8_192, 4, 4, Some(1_200)))
    .unwrap();

  // Exercise every pool (stores, chunks, wait[Initial/Data], control, datagrams, recv blocks/rows/crypto).
  let mut needed = Needed::default();
  let sid = lazy.open(StreamDir::Bidi).unwrap();
  lazy.send(sid, vec![0xaa; 200]).unwrap();
  lazy.finish(sid).unwrap();
  let mut out = [0u8; 512];
  let mut items = Vec::new();
  let _ = lazy.write_new(Level::Data, &mut out, |it| {
    items.push(it);
    true
  });
  for &it in &items {
    lazy.settle(it, Fate::Lost);
  }
  let mut retrans = Vec::new();
  let _ = lazy.write_again(Level::Data, &mut out, |it| {
    retrans.push(it);
    true
  });
  for it in retrans {
    lazy.settle(it, Fate::Acked);
  }

  // Receive out-of-order stream + CRYPTO data.
  let p_uni = StreamId::from_parts(0, false, StreamDir::Uni).unwrap();
  lazy.make_room(&mut needed, p_uni, 100, 50).unwrap();
  lazy
    .receive(
      &StreamFrame::new(p_uni.get(), 100, &[0xbb; 50], true).unwrap(),
      |_| 0,
    )
    .unwrap();
  lazy.make_room(&mut needed, p_uni, 0, 100).unwrap();
  lazy
    .receive(
      &StreamFrame::new(p_uni.get(), 0, &[0xcc; 100], false).unwrap(),
      |p| p.octets.len(),
    )
    .unwrap();
  assert!(lazy.release(p_uni));

  lazy.make_room(&mut needed, sid, 0, 10).unwrap();
  lazy
    .receive(
      &StreamFrame::new(sid.get(), 0, &[0xdd; 10], true).unwrap(),
      |p| p.octets.len(),
    )
    .unwrap();
  assert!(lazy.release(sid));

  lazy
    .make_room_crypto(&mut needed, Level::Initial, 10, 20)
    .unwrap();
  lazy
    .receive_crypto(
      Level::Initial,
      &CryptoFrame::new(10, &[1u8; 20]).unwrap(),
      |_| 0,
    )
    .unwrap();
  lazy
    .make_room_crypto(&mut needed, Level::Initial, 0, 10)
    .unwrap();
  lazy
    .receive_crypto(
      Level::Initial,
      &CryptoFrame::new(0, &[2u8; 10]).unwrap(),
      |p| p.octets.len(),
    )
    .unwrap();

  lazy
    .send_datagram(vec![0xee; 20], 1_200, WhenFull::Refuse)
    .unwrap();
  assert!(lazy.write_datagram(&mut out, 1_200) > 0);
  let (_, c_items) = take_control_frames(&mut lazy);
  for it in c_items {
    lazy.settle(it, Fate::Acked);
  }
  while lazy.poll_event().is_some() {}

  assert_eq!(lazy.live_streams(), 0);
  assert_eq!(lazy.live_chunks(), 0);
  assert_eq!(lazy.live_blocks(), 0);
  assert_eq!(lazy.live_rows(), 0);
  assert!(lazy.control_ring_capacity() > 0);
  assert!(lazy.recv_blocks_capacity() > 0);
  assert!(lazy.recv_rows_capacity() > 0);
  assert!(lazy.wait_cap(Level::Data) > 0);

  #[cfg(feature = "simulation")]
  let before_digest = lazy.digest();
  lazy.rest();
  #[cfg(feature = "simulation")]
  assert_eq!(lazy.digest(), before_digest);
  check_ok(&lazy);

  assert_eq!(lazy.control_ring_capacity(), 0);
  assert_eq!(lazy.recv_blocks_capacity(), 0);
  assert_eq!(lazy.recv_rows_capacity(), 0);
  assert_eq!(lazy.wait_cap(Level::Initial), 0);
  assert_eq!(lazy.wait_cap(Level::Handshake), 0);
  assert_eq!(lazy.wait_cap(Level::Data), 0);

  // Immediately reuse EVERY pool after rest() — catches Mistake 4 (surviving free list)!
  let sid2 = lazy.open(StreamDir::Bidi).unwrap();
  lazy.send(sid2, vec![0x99; 100]).unwrap();
  let mut items2 = Vec::new();
  assert!(
    lazy.write_new(Level::Data, &mut out, |it| {
      items2.push(it);
      true
    }) > 0
  );
  for it in items2 {
    lazy.settle(it, Fate::Acked);
  }
  let mut n2 = Needed::default();
  lazy.make_room(&mut n2, sid2, 50, 50).unwrap();
  lazy
    .receive(
      &StreamFrame::new(sid2.get(), 50, &[0x11; 50], true).unwrap(),
      |_| 0,
    )
    .unwrap();
  lazy.make_room(&mut n2, sid2, 0, 50).unwrap();
  let mut got = 0usize;
  lazy
    .receive(
      &StreamFrame::new(sid2.get(), 0, &[0x22; 50], false).unwrap(),
      |p| {
        got += p.octets.len();
        p.octets.len()
      },
    )
    .unwrap();
  assert_eq!(got, 100);
  lazy
    .make_room_crypto(&mut n2, Level::Handshake, 16, 16)
    .unwrap();
  lazy
    .receive_crypto(
      Level::Handshake,
      &CryptoFrame::new(16, &[3u8; 16]).unwrap(),
      |_| 0,
    )
    .unwrap();
  lazy
    .send_datagram(vec![0x77; 16], 1_200, WhenFull::Refuse)
    .unwrap();
  assert!(lazy.write_datagram(&mut out, 1_200) > 0);
  check_ok(&lazy);

  // Pre-reserved instance keeps all its memory across rest().
  let mut reserved: Streams<Vec<u8>, Global> =
    Streams::with_reserved(true, limits, Global).unwrap();
  let (c0, b0, r0, w0) = (
    reserved.control_ring_capacity(),
    reserved.recv_blocks_capacity(),
    reserved.recv_rows_capacity(),
    reserved.wait_cap(Level::Data),
  );
  assert!(c0 > 0 && b0 > 0 && r0 > 0 && w0 > 0);
  reserved.rest();
  assert_eq!(reserved.control_ring_capacity(), c0);
  assert_eq!(reserved.recv_blocks_capacity(), b0);
  assert_eq!(reserved.recv_rows_capacity(), r0);
  assert_eq!(reserved.wait_cap(Level::Data), w0);
  check_ok(&reserved);
}

#[test]
fn rest_keeps_control_ring_while_stream_lives_and_wait_ring_while_in_flight() {
  let limits = Limits::new()
    .with_max_local_bidi_streams(2)
    .with_max_peer_uni_streams(2)
    .with_connection_window(8_192)
    .with_stream_window(4_096)
    .with_stream_update_threshold(64)
    .with_connection_update_threshold(64);
  let mut s: Streams<Vec<u8>, Global> = Streams::new_in(true, limits, Global);
  s.peer_limits(peer_limits_for(8_192, 4_096, 2, 2, None))
    .unwrap();

  // Open a stream (control ring allocated, currently empty).
  let sid = s.open(StreamDir::Bidi).unwrap();
  assert!(!s.has_control());
  let ctrl_cap_before = s.control_ring_capacity();
  assert!(ctrl_cap_before >= control_ring_cap(1));

  // Send a zero-length FIN so Item::End is in flight while wait[Data] is empty and live_data_items == 0.
  s.finish(sid).unwrap();
  let mut out = [0u8; 256];
  let mut fin_items = Vec::new();
  assert!(
    s.write_new(Level::Data, &mut out, |it| {
      fin_items.push(it);
      true
    }) > 0
  );
  assert_eq!(fin_items.len(), 1);
  assert_eq!(s.live_data_items(), 0);
  let wait_cap_before = s.wait_cap(Level::Data);
  assert!(wait_cap_before > 0);

  // Calling rest() while stream lives and Item::End is in flight MUST retain BOTH
  // the control ring (Mistake 5) and wait[Data]!
  s.rest();
  assert_eq!(
    s.control_ring_capacity(),
    ctrl_cap_before,
    "control ring must not be released while a stream lives"
  );
  assert_eq!(
    s.wait_cap(Level::Data),
    wait_cap_before,
    "wait[Data] ring must not be released while Item::End is in flight"
  );

  // Non-allocating consume + loss of Item::End both work cleanly afterwards!
  let mut needed = Needed::default();
  s.make_room(&mut needed, sid, 0, 128).unwrap();
  s.receive(
    &StreamFrame::new(sid.get(), 0, &[0x5a; 128], false).unwrap(),
    |_| 0,
  )
  .unwrap();
  let consumed = s.consume(sid, 128);
  assert_eq!(consumed.octets(), 128);
  assert!(
    s.has_control(),
    "MAX_STREAM_DATA / MAX_DATA must queue cleanly after rest() while stream lives"
  );
  s.settle(fin_items[0], Fate::Lost);
  assert!(s.has_waiting(Level::Data));
  check_ok(&s);
}

// ── E8: read, consume and poll_event go on when nobody sends any more ────────

#[test]
fn e8_read_consume_and_poll_event_continue_when_send_side_is_done() {
  let limits = Limits::new()
    .with_max_local_bidi_streams(2)
    .with_stream_window(4_096)
    .with_connection_window(8_192);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  s.peer_limits(peer_limits_for(8_192, 4_096, 2, 2, None))
    .unwrap();

  let sid = s.open(StreamDir::Bidi).unwrap();
  // End the send side completely (finish + ack).
  s.finish(sid).unwrap();
  let mut out = [0u8; 128];
  let mut items = Vec::new();
  let _ = s.write_new(Level::Data, &mut out, |it| {
    items.push(it);
    true
  });
  for it in items {
    s.settle(it, Fate::Acked);
  }
  // No more sends are possible now.
  assert!(s.send_room(sid).is_closed());
  assert!(matches!(
    s.send(sid, vec![1]),
    Err((_, SendError::InvalidState))
  ));

  // Inbound data arrives and is left unread in `on`.
  s.receive(
    &StreamFrame::new(sid.get(), 0, b"after-send-done", true).unwrap(),
    |_| 0,
  )
  .unwrap();

  // `poll_event`, `read`, and `consume` all continue working cleanly.
  assert_eq!(
    drain_events(&mut s),
    vec![StreamEvent::Finished {
      stream: sid,
      number: None,
    }]
  );
  let p = s.read(sid).expect("buffered octets remain readable");
  assert_eq!(p.octets, b"after-send-done");
  assert!(p.end);
  let c1 = s.consume(sid, 6);
  assert_eq!(c1.octets(), 6);
  assert!(!c1.ended());
  let p2 = s.read(sid).expect("remaining octets readable");
  assert_eq!(p2.octets, b"send-done");
  assert!(p2.end);
  let c2 = s.consume(sid, 9);
  assert_eq!(c2.octets(), 9);
  assert!(c2.ended());
  assert!(s.read(sid).is_none());
  assert!(s.release(sid));
  assert_eq!(s.live_streams(), 0);
  check_ok(&s);
}

// ── Remaining STREAMS+ catalog rows & simulation marks 44..49 ────────────────

#[test]
fn units_streams_plus_rows_coverage() {
  // LM-007: window setters clamp cleanly to MAX_STREAM_WINDOW and varint::MAX.
  let clamped = Limits::new()
    .with_stream_window(MAX_STREAM_WINDOW.saturating_add(1))
    .with_connection_window(varint::MAX.saturating_add(1));
  assert_eq!(clamped.stream_window(), MAX_STREAM_WINDOW);
  assert_eq!(clamped.connection_window(), varint::MAX);

  // Control ring capacity holds 4 per stream (connection frames live in bits).
  assert_eq!(control_ring_cap(0), 0);
  assert_eq!(control_ring_cap(12), 48);

  // S-041: invalid direction ops rejected without disrupting valid half.
  let limits = Limits::new()
    .with_max_local_uni_streams(4)
    .with_max_peer_uni_streams(4)
    .with_max_local_bidi_streams(4)
    .with_max_peer_bidi_streams(4);
  let mut s: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  s.peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let l_uni = s.open(StreamDir::Uni).unwrap();
  assert!(!s.stop(l_uni, 1)); // read-side stop on send-only uni rejected
  assert!(s.send(l_uni, b"ok".to_vec()).is_ok());

  let p_uni = StreamId::from_parts(0, false, StreamDir::Uni).unwrap();
  s.receive(
    &StreamFrame::new(p_uni.get(), 0, b"data", false).unwrap(),
    |_| 0,
  )
  .unwrap();
  assert_eq!(s.finish(p_uni), Err(SendError::InvalidState));
  assert!(!s.reset(p_uni, 1));
  s.set_rank(p_uni, Rank::HIGHEST, false); // no-op on recv-only
  assert_eq!(s.read(p_uni).unwrap().octets, b"data");

  // S-042: acknowledging sent bytes while still flow-control blocked does NOT make stream writable.
  let mut s42: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  s42
    .peer_limits(peer_limits_for(100, 100, 4, 4, None))
    .unwrap();
  let st42 = s42.open(StreamDir::Uni).unwrap();
  s42.send(st42, vec![1u8; 100]).unwrap();
  assert_eq!(s42.send_room(st42).held(), Some(Held::Stream));
  let mut out = [0u8; 256];
  let mut items42 = Vec::new();
  assert!(
    s42.write_new(Level::Data, &mut out, |it| {
      items42.push(it);
      true
    }) > 0
  );
  for it in items42 {
    s42.settle(it, Fate::Acked);
  }
  assert_eq!(s42.send_room(st42).held(), Some(Held::Stream));
  s42
    .handle_max_stream_data(&MaxStreamDataFrame::new(st42.get(), 200).unwrap())
    .unwrap();
  s42.handle_max_data(&MaxDataFrame::new(200).unwrap());
  assert_eq!(s42.send_room(st42).octets(), 100);

  // S-044 / S-058: duplicate RESET_STREAM does not double-credit; local stop after peer reset is no-op.
  let mut s44: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let p44 = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  s44
    .handle_reset_stream(&ResetStreamFrame::new(p44.get(), 1, 500).unwrap())
    .unwrap();
  let c_after_first = s44.conn_recv_consumed();
  s44
    .handle_reset_stream(&ResetStreamFrame::new(p44.get(), 1, 500).unwrap())
    .unwrap();
  assert_eq!(s44.conn_recv_consumed(), c_after_first);
  assert_eq!(
    s44.handle_reset_stream(&ResetStreamFrame::new(p44.get(), 1, 501).unwrap()),
    Err(TransportError::FinalSizeError)
  );
  assert!(!s44.stop(p44, 2));
  assert_eq!(s44.conn_recv_consumed(), c_after_first);

  // S-048: STOP_SENDING on unseen peer bidi stream implicitly opens it and schedules RESET_STREAM.
  let mut s48: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let pb1 = StreamId::from_parts(1, true, StreamDir::Bidi).unwrap();
  s48
    .handle_stop_sending(&StopSendingFrame::new(pb1.get(), 77).unwrap())
    .unwrap();
  let (f48, _) = take_control_frames(&mut s48);
  assert_eq!(
    f48,
    vec![Frame::ResetStream(
      ResetStreamFrame::new(pb1.get(), 77, 0).unwrap()
    )]
  );
  let ev48 = drain_events(&mut s48);
  assert!(
    ev48
      .iter()
      .any(|e| matches!(e, StreamEvent::Opened { stream, .. } if *stream == pb1))
  );
  assert!(
    ev48
      .iter()
      .any(|e| matches!(e, StreamEvent::Stopped { stream, code: 77, .. } if *stream == pb1))
  );

  // S-049 / S-050: varint boundaries for stream_frame_len and no zero-length non-FIN STREAM frame.
  for id in [
    0u64,
    63,
    64,
    16_383,
    16_384,
    (1 << 30) - 1,
    1 << 30,
    varint::MAX,
  ] {
    for off in [0u64, 1, 63, 64, 16_383, 16_384, (1 << 30) - 1, 1 << 30] {
      let expected = 1
        + varint::len_of(id)
        + if off == 0 { 0 } else { varint::len_of(off) }
        + varint::len_of(10)
        + 10;
      assert_eq!(stream_frame_len(id, off, 10), expected);
    }
  }
  let mut s50: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  s50
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let st50 = s50.open(StreamDir::Uni).unwrap();
  s50.send(st50, vec![0xab; 100]).unwrap();
  // Room = 3 bytes (fits only 1-byte type + 1-byte stream_id + 1-byte len = header, 0 payload):
  // MUST emit 0 bytes (never a zero-length non-FIN STREAM frame).
  let mut tiny = [0u8; 3];
  assert_eq!(s50.write_new(Level::Data, &mut tiny, |_| true), 0);

  // S-052: acknowledging prior data while zero-length FIN is unsent does NOT finish or collect stream.
  let mut s52: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  s52
    .peer_limits(peer_limits_for(65_536, 16_384, 4, 4, None))
    .unwrap();
  let st52 = s52.open(StreamDir::Uni).unwrap();
  s52.send(st52, b"data".to_vec()).unwrap();
  let mut it52 = Vec::new();
  assert!(
    s52.write_new(Level::Data, &mut out, |it| {
      it52.push(it);
      true
    }) > 0
  );
  s52.finish(st52).unwrap();
  assert!(s52.release(st52));
  for it in it52 {
    s52.settle(it, Fate::Acked);
  }
  // FIN has not been written or acknowledged yet -> stream MUST stay live!
  assert_eq!(s52.live_streams(), 1);
  assert_eq!(s52.open_sends(), 1);
  let mut fin52 = Vec::new();
  assert!(
    s52.write_new(Level::Data, &mut out, |it| {
      fin52.push(it);
      true
    }) > 0
  );
  for it in fin52 {
    s52.settle(it, Fate::Acked);
  }
  assert_eq!(s52.live_streams(), 0);
  assert_eq!(s52.open_sends(), 0);

  // S-054: local stop in SizeKnown state (final_size known, data incomplete) releases credit up to final_size.
  let mut s54: Streams<Vec<u8>, Global> = Streams::with_reserved(false, limits, Global).unwrap();
  let p54 = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  s54
    .receive(
      &StreamFrame::new(p54.get(), 1_000, b"end", true).unwrap(),
      |_| 0,
    )
    .unwrap();
  assert_eq!(s54.conn_recv_consumed(), 0);
  assert!(s54.stop(p54, 12));
  assert_eq!(s54.conn_recv_consumed(), 1_003);

  // S-055: newly opened stream reusing a reclaimed slot starts at default stream window.
  let lim55 = Limits::new()
    .with_max_peer_uni_streams(1)
    .with_stream_window(4_096);
  let mut s55: Streams<Vec<u8>, Global> = Streams::with_reserved(false, lim55, Global).unwrap();
  let a55 = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  s55
    .receive(&StreamFrame::new(a55.get(), 0, b"x", true).unwrap(), |_| 1)
    .unwrap();
  s55.set_window(a55, 512);
  assert!(s55.release(a55));
  assert_eq!(s55.live_streams(), 0);
  let b55 = StreamId::from_parts(1, true, StreamDir::Uni).unwrap();
  s55
    .receive(&StreamFrame::new(b55.get(), 0, b"y", false).unwrap(), |_| 1)
    .unwrap();
  assert_eq!(s55.inspect_stream(b55).unwrap().recv_max_data, 4_096);

  // S-056: 64-bit flow-control credit exceeding 2^32 without wrapping/truncating.
  let big_credit = (1u64 << 33) + 123_456;
  let mut s56: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
  s56
    .peer_limits(peer_limits_for(big_credit, big_credit, 4, 4, None))
    .unwrap();
  let st56 = s56.open(StreamDir::Uni).unwrap();
  assert_eq!(s56.peer_max_data(), big_credit);
  assert_eq!(s56.inspect_stream(st56).unwrap().peer_max_data, big_credit);
  s56.handle_max_data(&MaxDataFrame::new(big_credit + 10_000).unwrap());
  s56
    .handle_max_stream_data(&MaxStreamDataFrame::new(st56.get(), big_credit + 10_000).unwrap())
    .unwrap();
  assert_eq!(s56.peer_max_data(), big_credit + 10_000);
  assert_eq!(
    s56.inspect_stream(st56).unwrap().peer_max_data,
    big_credit + 10_000
  );

  // S-059 / S-060: raising & idempotently re-setting set_peer_streams without allocating slots;
  // failed open(PeerLimit) does not consume a StreamId.
  let lim59 = Limits::new()
    .with_max_local_uni_streams(2)
    .with_max_peer_bidi_streams(6);
  let mut s59: Streams<Vec<u8>, Global> = Streams::new_in(true, lim59, Global);
  s59
    .peer_limits(peer_limits_for(65_536, 16_384, 0, 0, None))
    .unwrap();
  assert_eq!(s59.open(StreamDir::Uni), Err(OpenError::PeerLimit));
  s59.handle_max_streams(&MaxStreamsFrame::new(StreamDir::Uni, 1).unwrap());
  assert_eq!(
    s59.open(StreamDir::Uni).unwrap(),
    StreamId::from_parts(0, true, StreamDir::Uni).unwrap()
  );
  s59.set_peer_streams(StreamDir::Bidi, 6);
  s59.set_peer_streams(StreamDir::Bidi, 6);
  assert_eq!(s59.live_streams(), 1);
  assert_eq!(s59.recv_blocks_capacity(), 0);
  check_ok(&s);
  check_ok(&s42);
  check_ok(&s44);
  check_ok(&s48);
  check_ok(&s50);
  check_ok(&s52);
  check_ok(&s54);
  check_ok(&s55);
  check_ok(&s56);
  check_ok(&s59);
}

#[cfg(feature = "simulation")]
#[test]
fn all_five_streams_plus_marks_are_reachable_and_named() {
  use crate::simulation::{
    MARK_STREAMS_PLUS_BLOCKED_DROPPED_STALE, MARK_STREAMS_PLUS_BLOCKED_FORCED_WINDOW,
    MARK_STREAMS_PLUS_BLOCKED_QUEUED, MARK_STREAMS_PLUS_DATAGRAM_DROP_OLDEST,
    MARK_STREAMS_PLUS_REST_RELEASED, MARKS,
  };

  for (idx, name) in MARKS.iter().enumerate().take(49).skip(44) {
    assert!(
      name.starts_with("streams_plus."),
      "MARKS[{idx}] = {name:?} must start with streams_plus."
    );
  }

  let limits = Limits::new()
    .with_max_local_uni_streams(2)
    .with_max_peer_uni_streams(2)
    .with_max_datagrams(1)
    .with_connection_window(4_096)
    .with_stream_window(4_096)
    .with_connection_update_threshold(1_024)
    .with_stream_update_threshold(1_024);
  let mut s: Streams<Vec<u8>, Global> = Streams::new_in(true, limits, Global);
  s.peer_limits(peer_limits_for(100, 100, 2, 2, Some(1_200)))
    .unwrap();

  let mut seen = 0u128;

  // 1. blocked_queued + blocked_dropped_stale.
  let sid = s.open(StreamDir::Uni).unwrap();
  s.send(sid, vec![1u8; 100]).unwrap();
  assert_eq!(s.send_room(sid).held(), Some(Held::Stream));
  seen |= s.marks();
  s.handle_max_stream_data(&MaxStreamDataFrame::new(sid.get(), 200).unwrap())
    .unwrap();
  let _ = take_control_frames(&mut s);
  seen |= s.marks();

  // 2. blocked_forced_window.
  let p_uni = StreamId::from_parts(0, false, StreamDir::Uni).unwrap();
  let mut needed = Needed::default();
  s.make_room(&mut needed, p_uni, 0, 10).unwrap();
  s.receive(
    &StreamFrame::new(p_uni.get(), 0, &[0x55; 10], false).unwrap(),
    |p| p.octets.len(),
  )
  .unwrap();
  s.handle_data_blocked(&DataBlockedFrame::new(4_096).unwrap());
  seen |= s.marks();

  // 3. datagram_drop_oldest.
  s.send_datagram(vec![1; 10], 1_200, WhenFull::Refuse)
    .unwrap();
  s.send_datagram(vec![2; 10], 1_200, WhenFull::DropOldest)
    .unwrap();
  seen |= s.marks();

  // 4. rest_released.
  let mut out = [0u8; 128];
  assert!(s.write_datagram(&mut out, 1_200) > 0);
  s.rest();
  seen |= s.marks();

  for (bit, name) in [
    (
      MARK_STREAMS_PLUS_BLOCKED_QUEUED,
      "streams_plus.blocked_queued",
    ),
    (
      MARK_STREAMS_PLUS_BLOCKED_DROPPED_STALE,
      "streams_plus.blocked_dropped_stale",
    ),
    (
      MARK_STREAMS_PLUS_BLOCKED_FORCED_WINDOW,
      "streams_plus.blocked_forced_window",
    ),
    (
      MARK_STREAMS_PLUS_DATAGRAM_DROP_OLDEST,
      "streams_plus.datagram_drop_oldest",
    ),
    (
      MARK_STREAMS_PLUS_REST_RELEASED,
      "streams_plus.rest_released",
    ),
  ] {
    assert_ne!(seen & bit, 0, "mark {name} was never triggered");
  }
}

#[test]
fn control_ring_conn_bits_survive_rest_order_first_and_requeue_on_loss() {
  // 1. Direct ControlRing check: connection bits precede stream ring items in
  //    bit order, len/is_empty/clear cover both, and rest() leaves bits alone.
  let mut ctrl: ControlRing<Global> = ControlRing::new_in(2, Global);
  ctrl.ensure_for_streams(1).unwrap();
  let mut stream_bits = 0u8;
  assert!(ctrl.push_stream(&mut stream_bits, CTRL_RESET, Item::Reset(7)));
  // Queue all 6 connection bits in reverse bit order after the stream item.
  assert!(ctrl.push_streams_blocked(StreamDir::Uni));
  assert!(!ctrl.push_streams_blocked(StreamDir::Uni));
  assert!(ctrl.push_streams_blocked(StreamDir::Bidi));
  assert!(ctrl.push_data_blocked());
  assert!(ctrl.push_streams(StreamDir::Uni));
  assert!(ctrl.push_streams(StreamDir::Bidi));
  assert!(ctrl.push_window());
  assert_eq!(ctrl.len(), 7);
  assert!(!ctrl.is_empty());

  let expected = [
    Item::Window,
    Item::Streams(StreamDir::Bidi),
    Item::Streams(StreamDir::Uni),
    Item::DataBlocked,
    Item::StreamsBlocked(StreamDir::Bidi),
    Item::StreamsBlocked(StreamDir::Uni),
    Item::Reset(7),
  ];
  for want in expected {
    assert_eq!(ctrl.front(), Some(want));
    assert_eq!(ctrl.pop(), Some(want));
  }
  assert!(ctrl.is_empty());
  assert_eq!(ctrl.len(), 0);
  assert_eq!(ctrl.front(), None);
  assert_eq!(ctrl.pop(), None);

  // rest() releases the empty stream ring and keeps connection bits intact.
  assert!(ctrl.capacity() >= 4);
  assert!(ctrl.push_streams(StreamDir::Bidi));
  assert!(ctrl.rest());
  assert_eq!(ctrl.capacity(), 0);
  assert!(!ctrl.is_empty());
  assert_eq!(ctrl.len(), 1);
  assert_eq!(ctrl.front(), Some(Item::Streams(StreamDir::Bidi)));
  assert_eq!(ctrl.pop(), Some(Item::Streams(StreamDir::Bidi)));
  assert!(ctrl.is_empty());

  // clear() zeroes connection bits as well as ring items.
  assert!(ctrl.push_window());
  assert!(ctrl.push_data_blocked());
  ctrl.clear();
  assert!(ctrl.is_empty());
  assert_eq!(ctrl.len(), 0);

  // 2. End-to-end Streams check: rest() keeps queued MAX_STREAMS, lost
  //    MAX_STREAMS (both directions) re-queues cleanly, and connection frames
  //    write ahead of stream control frames.
  let limits = Limits::new()
    .with_max_local_bidi_streams(1)
    .with_max_peer_bidi_streams(1)
    .with_max_peer_uni_streams(1)
    .with_connection_window(4_096)
    .with_stream_window(2_048);
  let mut s: Streams<Vec<u8>, Global> = Streams::new_in(false, limits, Global);
  s.set_peer_streams(StreamDir::Bidi, 0);
  s.set_peer_streams(StreamDir::Uni, 0);

  let pb = StreamId::from_parts(0, true, StreamDir::Bidi).unwrap();
  let pu = StreamId::from_parts(0, true, StreamDir::Uni).unwrap();
  let mut needed = Needed::default();
  s.make_room(&mut needed, pb, 0, 2).unwrap();
  s.receive(&StreamFrame::new(pb.get(), 0, b"ok", true).unwrap(), |p| {
    p.octets.len()
  })
  .unwrap();
  s.finish(pb).unwrap();
  let mut wire = [0u8; 128];
  let mut fin_items = Vec::new();
  assert!(
    s.write_new(Level::Data, &mut wire, |it| {
      fin_items.push(it);
      true
    }) > 0
  );
  for it in fin_items {
    s.settle(it, Fate::Acked);
  }
  assert!(s.release(pb));

  s.make_room(&mut needed, pu, 0, 2).unwrap();
  s.receive(&StreamFrame::new(pu.get(), 0, b"ok", true).unwrap(), |p| {
    p.octets.len()
  })
  .unwrap();
  assert!(s.release(pu));
  let _ = drain_events(&mut s);
  assert_eq!(s.live_streams(), 0);

  // Queue MAX_STREAMS(Bidi, 2) and MAX_STREAMS(Uni, 2), call rest(), verify
  // ring freed while both frames survive.
  s.set_peer_streams(StreamDir::Bidi, 1);
  s.set_peer_streams(StreamDir::Uni, 1);
  assert!(s.control_ring_capacity() > 0);
  s.rest();
  assert_eq!(s.control_ring_capacity(), 0);
  assert!(s.has_control());

  let (frames, items) = take_control_frames(&mut s);
  assert_eq!(
    frames,
    vec![
      Frame::MaxStreams(MaxStreamsFrame::new(StreamDir::Bidi, 2).unwrap()),
      Frame::MaxStreams(MaxStreamsFrame::new(StreamDir::Uni, 2).unwrap()),
    ]
  );
  assert_eq!(items.len(), 2);

  // Lose both MAX_STREAMS -> both must come again.
  for it in items {
    s.settle(it, Fate::Lost);
  }
  assert!(s.has_control());
  let (frames2, items2) = take_control_frames(&mut s);
  assert_eq!(
    frames2,
    vec![
      Frame::MaxStreams(MaxStreamsFrame::new(StreamDir::Bidi, 2).unwrap()),
      Frame::MaxStreams(MaxStreamsFrame::new(StreamDir::Uni, 2).unwrap()),
    ]
  );
  for it in items2 {
    s.settle(it, Fate::Acked);
  }
  assert!(!s.has_control());
  check_ok(&s);
}
