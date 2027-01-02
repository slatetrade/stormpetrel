//! Exhaustive table-row, named-scenario, invariant, and RFC-case tests for
//! [`Packets`](crate::connection::packet::Packets).

use core::time::Duration;
use std::{alloc::Global, collections::VecDeque, vec, vec::Vec};

use crate::{
  cid::ConnectionId,
  connection::{
    build::Why,
    item::{Item, Lent, space_of},
    packet::{Arrived, Fault, Front, Next, Opening, Packets},
  },
  error::TransportError,
  frame::{
    AckRange, ConnectionCloseFrame, CryptoFrame, DatagramFrame, Frame, MaxStreamDataFrame,
    NewConnectionIdFrame, NewTokenFrame, PathChallengeFrame, PathResponseFrame, ResetStreamFrame,
    RetireConnectionIdFrame, StopSendingFrame, StreamDataBlockedFrame, StreamDir, StreamFrame,
    decode_payload, encode_ack,
  },
  keys::{
    plain::Plain,
    protect::Purpose,
  },
  limits::{CongestionAlgorithm, Limits},
  packet::{
    InitialHeader, LongHeader, LongHeaderKind, PacketType, RetryHeader, ShortHeader, VERSION_1,
    VersionNegotiationHeader,
  },
  packet_number::{EncodedPacketNumber, PacketNumberLen},
  received::{EcnCodepoint, Space},
  recovery::{Fate, INITIAL_DATAGRAM, Room},
  stream::types::{Level, StreamId},
  time::Time,
  transport_params::EndpointRole,
  varint,
};

#[cfg(feature = "simulation")]
use crate::simulation::{
  MARK_PACKET_ACK_ROOM_RECLAIMED, MARK_PACKET_FRONT_AGAIN, MARK_PACKET_FRONT_DATAGRAM,
  MARK_PACKET_NO_KEYS_KEPT, MARK_PACKET_PING_WITH_ACK, MARK_RECEIVED_BELOW_WINDOW,
  MARK_RECEIVED_CUT,
};

use super::{
  MS, OwnedFrame, PlainPair, VecControl, ask_for, build_and_seal_one, deliver_datagram,
};

/// Helper: seals an arbitrary raw plaintext payload into a valid packet of `kind`
/// using `sender`'s installed keys.
fn seal_custom_payload(
  sender: &mut Packets<Plain, Vec<u8>, Global>,
  kind: PacketType,
  to: ConnectionId,
  from: ConnectionId,
  now: Time,
  payload: &[u8],
  pad_to: usize,
) -> (u64, Vec<u8>) {
  let mut buf = vec![0u8; (payload.len() + 128).max(pad_to).max(256)];
  let mut ask = ask_for(kind, to, from, Why::Room);
  ask.purpose = Purpose::Traffic;
  let space = space_of(kind);
  let _ = sender.recovery_mut().room(now, space, true);
  let mut draft = sender.begin(&ask, &mut buf, 0).expect("begin custom");
  draft.has_place = true;
  let start = draft.end;
  buf[start..start + payload.len()].copy_from_slice(payload);
  draft.end = start + payload.len();
  draft.asks = true;
  if pad_to > 0 {
    sender.pad(&mut draft, pad_to, &mut buf);
  } else {
    let min_end = (draft.at + draft.header.pn_offset() + 4).max(draft.at + 22 + 8 - 16);
    if draft.end < min_end {
      buf[draft.end..min_end].fill(0);
      draft.end = min_end;
      draft.is_padded = true;
    }
  }
  let mut ctrl = VecControl::new();
  sender.seal(now, &draft, false, &mut ctrl, &mut buf).unwrap();
  buf.truncate(draft.sealed_end());
  (draft.number, buf)
}

// ── Named tests from specification ───────────────────────────────────────────

#[test]
fn full_datagrams_while_the_peer_only_acknowledges() {
  // Part A: 12,000 full-packet datagrams (each filling an empty 1-RTT packet),
  // sent every 5 ms while the peer sends only ACKs. Every datagram must go in
  // the very build call immediately behind send_datagram.
  let limits = Limits::new()
    .with_max_packets_in_flight(64)
    .with_max_items(128)
    .with_max_chunks(64)
    .with_max_datagrams(8)
    .with_connection_window(1 << 24)
    .with_stream_window(1 << 22);
  let mut pair = PlainPair::new(limits, Some(1_200), u64::MAX);
  let mut c_ctrl = VecControl::new();
  let mut s_ctrl = VecControl::new();
  let count = if cfg!(miri) { 40usize } else { 12_000usize };

  let empty_room = pair.client.empty_1rtt_payload_room(pair.server_cid);
  // 0x30 (no length) or 0x31 + 2-byte length -> largest payload that fits in empty_room.
  let dgram_payload_len = empty_room - 3;
  let mut out = [0u8; 1_200];
  let mut ack_buf = [0u8; 1_200];
  let mut received_dgrams = 0usize;
  #[cfg(feature = "simulation")]
  let mut saw_reclaim_or_front = 0u128;

  for i in 0..count {
    let now = Time::from_nanos(((i as u64) + 1) * 5 * MS);
    pair
      .client
      .streams_mut()
      .send_datagram(vec![(i & 0xff) as u8; dgram_payload_len], 1_200)
      .unwrap();
    let ask = ask_for(PacketType::OneRtt, pair.server_cid, pair.client_cid, Why::Room);
    let draft = build_and_seal_one(&mut pair.client, &mut c_ctrl, now, &ask, &mut out)
      .unwrap_or_else(|| panic!("datagram {i} did not go immediately behind send_datagram"));
    assert!(
      !pair.client.streams().has_datagrams(),
      "datagram {i} stayed queued instead of going immediately"
    );

    let mut pkt = out[..draft.sealed_end()].to_vec();
    let deliv = deliver_datagram(
      &mut pair.server,
      &mut s_ctrl,
      now.saturating_add(Duration::from_millis(2)),
      EcnCodepoint::NotEct,
      &mut pkt,
      |l| match l {
        Lent::Datagram(d) => d.len(),
        _ => 0,
      },
    );
    received_dgrams += deliv.datagrams.len();

    // Server sends an ACK whenever due (and nothing of its own).
    let ack_now = now.saturating_add(Duration::from_millis(3));
    if pair.server.received().should_ack(Space::Data, ack_now) {
      let s_ask = ask_for(PacketType::OneRtt, pair.client_cid, pair.server_cid, Why::AckAlone);
      if let Some(s_draft) =
        build_and_seal_one(&mut pair.server, &mut s_ctrl, ack_now, &s_ask, &mut ack_buf)
      {
        let mut apkt = ack_buf[..s_draft.sealed_end()].to_vec();
        let _ = deliver_datagram(
          &mut pair.client,
          &mut c_ctrl,
          now.saturating_add(Duration::from_millis(4)),
          EcnCodepoint::NotEct,
          &mut apkt,
          |_| 0,
        );
      }
    }
    #[cfg(feature = "simulation")]
    {
      saw_reclaim_or_front |= pair.client.marks();
    }
  }
  assert_eq!(received_dgrams, count);
  #[cfg(feature = "simulation")]
  assert!(
    (saw_reclaim_or_front & (MARK_PACKET_ACK_ROOM_RECLAIMED | MARK_PACKET_FRONT_DATAGRAM)) != 0,
    "expected ACK room reclaim or Front::Datagram mark during 12,000 full datagrams"
  );

  // Part B: lost 1,100-octet stream pieces while peer keeps triggering ACKs.
  // Front::Again must deliver every lost 1,100-octet piece rather than letting
  // a due ACK starve it forever.
  let mut pair_b = PlainPair::new(limits, Some(1_200), u64::MAX);
  let mut cb = VecControl::new();
  let sid = pair_b.client.streams_mut().open(StreamDir::Bidi).unwrap();
  pair_b
    .client
    .streams_mut()
    .send(sid, vec![0xab; 1_100])
    .unwrap();
  pair_b.client.streams_mut().finish(sid).unwrap();

  let t0 = Time::from_nanos(10 * MS);
  let ask = ask_for(PacketType::OneRtt, pair_b.server_cid, pair_b.client_cid, Why::Room);
  let d0 = build_and_seal_one(&mut pair_b.client, &mut cb, t0, &ask, &mut out).unwrap();
  assert!(d0.sealed_len() >= 1_100);

  // Lose packet 0 by sending packets 1..=3 and acknowledging only 1..=3 (3-packet threshold).
  for k in 1u64..=3 {
    cb.push(Item::Ping(k as u32), OwnedFrame::Ping);
    let tk = Time::from_nanos((10 + k) * MS);
    let _ = build_and_seal_one(&mut pair_b.client, &mut cb, tk, &ask, &mut out).unwrap();
  }
  let mut ack_raw = [0u8; 32];
  let alen = encode_ack(0, &[AckRange::new(1, 3).unwrap()], None, &mut ack_raw).unwrap();
  let (_, ack_frame) = crate::frame::decode_frame(&ack_raw[..alen]).unwrap();
  let t_ack = Time::from_nanos(30 * MS);
  pair_b
    .client
    .act(
      &Arrived {
        at: t_ack,
        now: t_ack,
        kind: PacketType::OneRtt,
        number: 0,
        generation: 0,
        is_confirmed: true,
      },
      &ack_frame,
      &mut cb,
      &mut |_| 0,
    )
    .unwrap();
  assert!(
    pair_b.client.streams().has_waiting(Level::Data),
    "lost 1,100-octet stream piece must be queued for retransmission"
  );

  // Populate 80 disjoint received ranges within the 1,024-number bitmap window
  // so the due ACK takes ~165 octets (leaving < 1,104 octets beside it in a
  // 1,200-octet packet so the 1,100-octet STREAM cannot fit).
  for r in 0u64..80 {
    pair_b.client.received_mut().insert(
      Space::Data,
      t_ack,
      r * 2,
      true,
      EcnCodepoint::NotEct,
    );
  }
  assert!(pair_b.client.received().should_ack(Space::Data, t_ack));

  // Packet 1: due ACK takes its room, 1,100-octet retransmission doesn't fit, so
  // ACK goes and `front` becomes `Front::Again`.
  let d1 = build_and_seal_one(&mut pair_b.client, &mut cb, t_ack, &ask, &mut out).unwrap();
  assert!(d1.sealed_len() > 0);
  assert_eq!(pair_b.client.front, Front::Again);
  assert!(pair_b.client.streams().has_waiting(Level::Data));

  // Peer triggers ANOTHER large due ACK right away!
  for r in 80u64..160 {
    pair_b.client.received_mut().insert(
      Space::Data,
      t_ack,
      r * 2,
      true,
      EcnCodepoint::NotEct,
    );
  }
  // Packet 2: `Front::Again` writes the 1,100-octet retransmission FIRST!
  let d2 = build_and_seal_one(&mut pair_b.client, &mut cb, t_ack, &ask, &mut out).unwrap();
  assert!(d2.sealed_len() >= 1_100);
  assert!(
    !pair_b.client.streams().has_waiting(Level::Data),
    "Front::Again must deliver the 1,100-octet retransmission despite another due ACK"
  );
  assert_eq!(pair_b.client.front, Front::Usual);
  #[cfg(feature = "simulation")]
  assert!((pair_b.client.marks() & MARK_PACKET_FRONT_AGAIN) != 0);
}

#[test]
fn a_third_packet_that_finds_30_octets() {
  let limits = Limits::new().with_congestion(CongestionAlgorithm::NewReno);
  let mut pair = PlainPair::new(limits, Some(1_200), u64::MAX);
  let mut ctrl = VecControl::new();
  let t0 = Time::from_nanos(10 * MS);

  // Queue a 200-octet datagram in Data (cannot fit in 30 octets!).
  pair
    .client
    .streams_mut()
    .send_datagram(vec![0xdd; 200], 1_200)
    .unwrap();
  assert!(pair.client.streams().has_datagrams());

  // Initial + Handshake leave exactly 30 octets at the tail of a 1,200-octet datagram.
  let mut out = [0u8; 1_200];
  let at = 1_170usize;
  let ask = ask_for(PacketType::OneRtt, pair.server_cid, pair.client_cid, Why::Room);
  let d = pair.client.build(t0, &ask, &mut ctrl, &mut out, at);
  assert!(d.is_none(), "200-octet datagram cannot fit in 30 octets");
  // `front` must stay Usual on None.
  assert_eq!(pair.client.front, Front::Usual);

  // Prove recovery was NOT marked idle: send a packet and acknowledge it -> NewReno
  // window MUST grow (if idle had been called, app_limited would suppress growth!).
  let mut pkt = [0u8; 1_200];
  let d_next = build_and_seal_one(&mut pair.client, &mut ctrl, t0, &ask, &mut pkt)
    .expect("next datagram at offset 0 must carry the waiting datagram");
  assert!(d_next.sealed_len() >= 200);
  assert!(!pair.client.streams().has_datagrams());

  // Grow window by filling enough in flight (> window/2) and acknowledging.
  let win_before = pair.client.recovery().window();
  for k in 1u64..=6 {
    pair
      .client
      .streams_mut()
      .send_datagram(vec![0xee; 1_100], 1_200)
      .unwrap();
    let _ = build_and_seal_one(
      &mut pair.client,
      &mut ctrl,
      Time::from_nanos((10 + k) * MS),
      &ask,
      &mut pkt,
    )
    .unwrap();
  }
  let mut ack_raw = [0u8; 32];
  let alen = encode_ack(0, &[AckRange::new(0, 6).unwrap()], None, &mut ack_raw).unwrap();
  let (_, ack_frame) = crate::frame::decode_frame(&ack_raw[..alen]).unwrap();
  let t_ack = Time::from_nanos(30 * MS);
  pair
    .client
    .act(
      &Arrived {
        at: t_ack,
        now: t_ack,
        kind: PacketType::OneRtt,
        number: 0,
        generation: 0,
        is_confirmed: true,
      },
      &ack_frame,
      &mut ctrl,
      &mut |_| 0,
    )
    .unwrap();
  assert!(
    pair.client.recovery().window() > win_before,
    "a_third_packet_that_finds_30_octets must NOT mark recovery idle"
  );
}

// ── Inbound and Outbound Table Rows and Invariants ───────────────────────────

#[test]
fn next_classifies_packet_retry_versions_passed_and_none() {
  let pair = PlainPair::new(Limits::new(), None, u64::MAX);

  // Empty and truncated inputs return None .
  assert!(pair.server.next(&[]).is_none());
  assert!(pair.server.next(&[0x40, 0x01]).is_none());

  // Version Negotiation is recognized by version 0 regardless of fixed bit.
  let mut vn_buf = [0u8; 64];
  let vn_len = VersionNegotiationHeader::new(&[1; 8], &[2; 8], &[VERSION_1, 0x0000_0002])
    .encode(&mut vn_buf)
    .unwrap();
  assert_eq!(pair.client.next(&vn_buf[..vn_len]), Some(Next::Versions(vn_len)));

  // Retry for our version -> Next::Retry; Retry for another version -> Next::Passed.
  let mut retry_buf = [0u8; 64];
  let r_len = RetryHeader::new(pair.client_cid, pair.server_cid, b"tok", [0x55; 16])
    .encode(&mut retry_buf)
    .unwrap();
  assert_eq!(pair.client.next(&retry_buf[..r_len]), Some(Next::Retry(r_len)));
  // Flip fixed bit to 0 on Retry -> Passed.
  retry_buf[0] &= !0x40;
  assert_eq!(pair.client.next(&retry_buf[..r_len]), Some(Next::Passed(r_len)));

  // Unknown version long header -> Next::Passed .
  let mut other_ver = [0u8; 64];
  let w = LongHeader::new(
    LongHeaderKind::Handshake,
    pair.server_cid,
    pair.client_cid,
    24,
    EncodedPacketNumber::new(PacketNumberLen::One, 0),
  )
  .with_version(0xface_b00c)
  .encode(&mut other_ver)
  .unwrap();
  let total = w.pn_offset() + 1 + 24;
  assert_eq!(pair.server.next(&other_ver[..total]), Some(Next::Passed(total)));

  // Fixed bit 0 on Initial and 1-RTT short header -> Next::Passed .
  let mut init_buf = [0u8; 64];
  let wi = InitialHeader::new(
    pair.server_cid,
    pair.client_cid,
    b"abc",
    24,
    EncodedPacketNumber::new(PacketNumberLen::One, 0),
  )
  .with_fixed_bit(false)
  .encode(&mut init_buf)
  .unwrap();
  let itotal = wi.pn_offset() + 1 + 24;
  assert_eq!(pair.server.next(&init_buf[..itotal]), Some(Next::Passed(itotal)));

  // Fixed bit 1 Initial with token reports has_token = true.
  init_buf[0] |= 0x40;
  match pair.server.next(&init_buf[..itotal]) {
    Some(Next::Packet(cut)) => {
      assert_eq!(cut.kind, PacketType::Initial);
      assert_eq!(cut.len, itotal);
      assert!(cut.has_token);
      assert_eq!(cut.to, pair.server_cid);
      assert_eq!(cut.from, Some(pair.client_cid));
    }
    other => panic!("expected Initial Cut, got {other:?}"),
  }

  let mut short_buf = [0u8; 40];
  let _ = ShortHeader::new(
    pair.server_cid,
    false,
    false,
    EncodedPacketNumber::new(PacketNumberLen::One, 1),
  )
  .with_fixed_bit(false)
  .encode(&mut short_buf)
  .unwrap();
  assert_eq!(pair.server.next(&short_buf), Some(Next::Passed(short_buf.len())));

  // Custom version via InitialHeader::with_version / LongHeader::with_version.
  let custom_ver = 0x6b33_43cf;
  let mut v2_pair = PlainPair::with_cids(
    Limits::new(),
    custom_ver,
    pair.client_cid,
    pair.server_cid,
    None,
    u64::MAX,
  );
  let mut v2_out = [0u8; 256];
  let mut ctrl = VecControl::new();
  let ask = ask_for(PacketType::Initial, pair.server_cid, pair.client_cid, Why::Probe);
  let d = build_and_seal_one(&mut v2_pair.client, &mut ctrl, Time::from_nanos(MS), &ask, &mut v2_out).unwrap();
  // Custom version is stamped into the wire header; both mismatched-version ends pass it.
  assert_eq!(&v2_out[1..5], &custom_ver.to_be_bytes());
  assert_eq!(pair.server.next(&v2_out[..d.sealed_end()]), Some(Next::Passed(d.sealed_end())));
  assert_eq!(v2_pair.server.next(&init_buf[..itotal]), Some(Next::Passed(itotal)));
}

#[test]
fn open_clears_fixed_bit_except_no_keys_and_checks_duplicates_after_aead() {
  let mut pair = PlainPair::new(Limits::new(), None, u64::MAX);
  let mut ctrl = VecControl::new();
  let t = Time::from_nanos(10 * MS);

  // Build coalesced [Initial, Handshake] datagram from client.
  let mut dgram = [0u8; 512];
  let ask_i = ask_for(PacketType::Initial, pair.server_cid, pair.client_cid, Why::Probe);
  let di = pair.client.build(t, &ask_i, &mut ctrl, &mut dgram, 0).unwrap();
  let ask_h = ask_for(PacketType::Handshake, pair.server_cid, pair.client_cid, Why::Probe);
  let dh = pair.client.build(t, &ask_h, &mut ctrl, &mut dgram, di.sealed_end()).unwrap();
  pair.client.seal(t, &di, false, &mut ctrl, &mut dgram).unwrap();
  pair.client.seal(t, &dh, false, &mut ctrl, &mut dgram).unwrap();
  let total = dh.sealed_end();

  // Remove Handshake keys from server temporarily so Handshake returns NoKeys.
  pair.server.levels_mut().forget(PacketType::Handshake);
  let mut working = dgram[..total].to_vec();
  let res1 = deliver_datagram(&mut pair.server, &mut ctrl, t, EcnCodepoint::NotEct, &mut working, |_| 0);
  assert_eq!(res1.opened, 1);
  assert_eq!(res1.no_keys, 1);
  // Initial's fixed bit was cleared (0x40 == 0), Handshake's fixed bit stayed 1!
  assert_eq!(working[0] & 0x40, 0);
  assert_ne!(working[di.sealed_end()] & 0x40, 0);
  #[cfg(feature = "simulation")]
  assert!((pair.server.marks() & MARK_PACKET_NO_KEYS_KEPT) != 0);

  // Install Handshake keys and re-feed the SAME buffer: Initial is Passed, Handshake opens!
  let (sh, sp) = pair.plain.keys(PacketType::Handshake, EndpointRole::Server, 30);
  pair.server.levels_mut().install_handshake(sh, sp);
  let res2 = deliver_datagram(&mut pair.server, &mut ctrl, t, EcnCodepoint::NotEct, &mut working, |_| 0);
  assert_eq!(res2.passed, 1);
  assert_eq!(res2.opened, 1);

  // Duplicate packet with valid AEAD returns Opening::Again .
  let mut dup = dgram[..di.sealed_end()].to_vec();
  let res_dup = deliver_datagram(&mut pair.server, &mut ctrl, t, EcnCodepoint::NotEct, &mut dup, |_| 0);
  assert_eq!(res_dup.again, 1);
  assert_eq!(dup[0] & 0x40, 0);

  // Valid packet below the 1,024-number received window returns Opening::Again
  // and sets `received.below_window`.
  let mut old_pkt = [0u8; 64];
  let old_hdr = ShortHeader::new(
    pair.server_cid,
    false,
    false,
    EncodedPacketNumber::new(PacketNumberLen::Two, 100),
  )
  .encode(&mut old_pkt)
  .unwrap();
  let old_payload_end = old_hdr.len() + 16;
  old_pkt[old_hdr.len()] = 0x01; // PING
  pair
    .client
    .levels_mut()
    .seal(
      t,
      PacketType::OneRtt,
      Purpose::Traffic,
      100,
      &old_hdr,
      &mut old_pkt[..old_payload_end + 16],
    )
    .unwrap();
  pair
    .server
    .received_mut()
    .insert(Space::Data, t, 1_500, false, EcnCodepoint::NotEct);
  assert_eq!(pair.server.received().get(Space::Data).floor(), 512);
  #[cfg(feature = "simulation")]
  let _ = pair.server.marks();
  let mut old_wire = old_pkt[..old_payload_end + 16].to_vec();
  let res_old = deliver_datagram(
    &mut pair.server,
    &mut ctrl,
    t,
    EcnCodepoint::NotEct,
    &mut old_wire,
    |_| 0,
  );
  assert_eq!(res_old.again, 1);
  assert_eq!(old_wire[0] & 0x40, 0);
  #[cfg(feature = "simulation")]
  assert_ne!(
    pair.server.marks() & MARK_RECEIVED_BELOW_WINDOW,
    0,
    "open below window must set received.below_window mark"
  );

  // Forged packet reusing already-seen PN with bad AEAD returns Refused (NOT Again).
  let mut forged = dgram[..di.sealed_end()].to_vec();
  let last = forged.len() - 1;
  forged[last] ^= 0xff;
  let res_forged = deliver_datagram(&mut pair.server, &mut ctrl, t, EcnCodepoint::NotEct, &mut forged, |_| 0);
  assert_eq!(res_forged.refused, 1);
  assert_eq!(res_forged.again, 0);
  assert_eq!(forged[0] & 0x40, 0);

  // Client discards reflected 0-RTT packet without closing .
  let mut zrtt = [0u8; 256];
  // Temporarily remove 1-RTT on client so client can seal a 0-RTT packet.
  let mut zrtt_pair = PlainPair::new(Limits::new(), Some(1_200), u64::MAX);
  zrtt_pair.client.levels_mut().forget(PacketType::OneRtt);
  zrtt_pair.client.streams_mut().send_datagram(vec![1, 2, 3], 1_200).unwrap();
  let ask_z = ask_for(PacketType::ZeroRtt, zrtt_pair.server_cid, zrtt_pair.client_cid, Why::Room);
  let dz = build_and_seal_one(&mut zrtt_pair.client, &mut ctrl, t, &ask_z, &mut zrtt).unwrap();
  let mut reflected = zrtt[..dz.sealed_end()].to_vec();
  let res_ref = deliver_datagram(&mut zrtt_pair.client, &mut ctrl, t, EcnCodepoint::NotEct, &mut reflected, |_| 0);
  assert_eq!(res_ref.refused, 1);
  assert_eq!(res_ref.broken, None);
}

#[test]
fn read_validates_empty_unknown_forbidden_partial_and_defers_note() {
  // , , , , , , .
  let mut pair = PlainPair::new(Limits::new(), Some(1_200), u64::MAX);
  let mut ctrl = VecControl::new();
  let t = Time::from_nanos(10 * MS);

  // Empty payload -> PROTOCOL_VIOLATION .
  assert_eq!(
    pair.server.read(PacketType::OneRtt, &[]),
    Err(Fault::Error {
      error: TransportError::ProtocolViolation,
      frame: 0,
    })
  );

  // PADDING-only payload accepted, not ack-eliciting .
  let r_pad = pair.server.read(PacketType::OneRtt, &[0x00, 0x00, 0x00]).unwrap();
  assert!(!r_pad.asks && !r_pad.moves && !r_pad.closes);

  // Unknown frame type -> FRAME_ENCODING_ERROR .
  assert_eq!(
    pair.server.read(PacketType::OneRtt, &[0x3f]),
    Err(Fault::Error {
      error: TransportError::FrameEncodingError,
      frame: 0,
    })
  );

  // Zero-length NEW_TOKEN -> FRAME_ENCODING_ERROR .
  assert_eq!(
    pair.server.read(PacketType::OneRtt, &[0x07, 0x00]),
    Err(Fault::Error {
      error: TransportError::FrameEncodingError,
      frame: 0,
    })
  );

  // Application CONNECTION_CLOSE (0x1d) in Initial/Handshake -> PROTOCOL_VIOLATION .
  let mut cc_app = [0u8; 32];
  let cc_len = Frame::ConnectionClose(ConnectionCloseFrame::application(9, b"bye").unwrap())
    .encode(&mut cc_app)
    .unwrap();
  assert_eq!(
    pair.server.read(PacketType::Initial, &cc_app[..cc_len]),
    Err(Fault::Error {
      error: TransportError::ProtocolViolation,
      frame: 0x1d,
    })
  );
  assert_eq!(
    pair.server.read(PacketType::Handshake, &cc_app[..cc_len]),
    Err(Fault::Error {
      error: TransportError::ProtocolViolation,
      frame: 0x1d,
    })
  );

  // STREAM frame in Initial -> PROTOCOL_VIOLATION ; CRYPTO in 0-RTT -> PROTOCOL_VIOLATION .
  let mut sf_buf = [0u8; 32];
  let sf_len = Frame::Stream(StreamFrame::new(0, 0, b"hi", false).unwrap())
    .encode(&mut sf_buf)
    .unwrap();
  assert_eq!(
    pair.server.read(PacketType::Initial, &sf_buf[..sf_len]),
    Err(Fault::Error {
      error: TransportError::ProtocolViolation,
      frame: 0x0a,
    })
  );
  let mut cf_buf = [0u8; 32];
  let cf_len = Frame::Crypto(CryptoFrame::new(0, b"hi").unwrap())
    .encode(&mut cf_buf)
    .unwrap();
  assert_eq!(
    pair.server.read(PacketType::ZeroRtt, &cf_buf[..cf_len]),
    Err(Fault::Error {
      error: TransportError::ProtocolViolation,
      frame: 0x06,
    })
  );

  // RETIRE_CONNECTION_ID in 0-RTT -> PROTOCOL_VIOLATION (RFC 9000 §12.5).
  let mut rcid_buf = [0u8; 16];
  let rcid_len = Frame::RetireConnectionId(RetireConnectionIdFrame::new(0).unwrap())
    .encode(&mut rcid_buf)
    .unwrap();
  assert_eq!(
    pair.server.read(PacketType::ZeroRtt, &rcid_buf[..rcid_len]),
    Err(Fault::Error {
      error: TransportError::ProtocolViolation,
      frame: 0x19,
    })
  );

  // authenticated packet with valid STREAM followed
  // by malformed frame closes with FRAME_ENCODING_ERROR, leaves stream data untouched,
  // and does NOT note the packet in `received`.
  let mut bad_payload = sf_buf[..sf_len].to_vec();
  bad_payload.push(0x04); // truncated RESET_STREAM
  let (_, mut bad_pkt) = seal_custom_payload(
    &mut pair.client,
    PacketType::OneRtt,
    pair.server_cid,
    pair.client_cid,
    t,
    &bad_payload,
    0,
  );
  let mut delivered_bytes = 0usize;
  let deliv_bad = deliver_datagram(
    &mut pair.server,
    &mut ctrl,
    t,
    EcnCodepoint::NotEct,
    &mut bad_pkt,
    |l| match l {
      Lent::Stream(p) => {
        delivered_bytes += p.octets.len();
        p.octets.len()
      }
      _ => 0,
    },
  );
  assert_eq!(
    deliv_bad.fault,
    Some(Fault::Error {
      error: TransportError::FrameEncodingError,
      frame: 0,
    })
  );
  assert_eq!(delivered_bytes, 0, "leading frame must not act when trailing frame fails");
  assert_eq!(
    pair.server.received().largest_seen(Space::Data),
    None,
    "faulted packet must NOT be noted in received"
  );

  // CONNECTION_CLOSE alone has asks=false, closes=true; and when
  // placed BEFORE a STREAM frame, CONNECTION_CLOSE returns Ok(false) so the STREAM
  // frame still acts before close is finalized.
  let r_cc = pair.server.read(PacketType::OneRtt, &cc_app[..cc_len]).unwrap();
  assert!(!r_cc.asks && r_cc.moves && r_cc.closes);

  let mut cc_then_stream = cc_app[..cc_len].to_vec();
  cc_then_stream.extend_from_slice(&sf_buf[..sf_len]);
  let (_, mut cc_pkt) = seal_custom_payload(
    &mut pair.client,
    PacketType::OneRtt,
    pair.server_cid,
    pair.client_cid,
    t,
    &cc_then_stream,
    0,
  );
  let mut got = Vec::new();
  let deliv_cc = deliver_datagram(
    &mut pair.server,
    &mut ctrl,
    t,
    EcnCodepoint::NotEct,
    &mut cc_pkt,
    |l| match l {
      Lent::Stream(p) => {
        got.extend_from_slice(p.octets);
        p.octets.len()
      }
      _ => 0,
    },
  );
  assert_eq!(got, b"hi", "STREAM behind CONNECTION_CLOSE must still act");
  assert_eq!(deliv_cc.closed, Some((true, 9, b"bye".to_vec())));
  assert!(deliv_cc.readings[0].asks);
  assert!(deliv_cc.readings[0].closes);

  // CRYPTO preceding ACK in Initial accepted regardless of frame order.
  let mut init_payload = cf_buf[..cf_len].to_vec();
  let mut ack_init = [0u8; 32];
  let alen = encode_ack(0, &[AckRange::new(0, 0).unwrap()], None, &mut ack_init).unwrap();
  // Ensure server sent Initial PN 0 so ACK is valid.
  let mut tmp = [0u8; 256];
  let _ = build_and_seal_one(
    &mut pair.server,
    &mut ctrl,
    t,
    &ask_for(PacketType::Initial, pair.client_cid, pair.server_cid, Why::Probe),
    &mut tmp,
  );
  init_payload.extend_from_slice(&ack_init[..alen]);
  let (_, mut init_pkt) = seal_custom_payload(
    &mut pair.client,
    PacketType::Initial,
    pair.server_cid,
    pair.client_cid,
    t,
    &init_payload,
    1_200,
  );
  let mut crypto_got = Vec::new();
  let deliv_init = deliver_datagram(
    &mut pair.server,
    &mut ctrl,
    t,
    EcnCodepoint::NotEct,
    &mut init_pkt,
    |l| match l {
      Lent::Crypto(cp) => {
        crypto_got.extend_from_slice(cp.octets);
        0 // Even returning 0 must take CRYPTO whole!
      }
      _ => 0,
    },
  );
  assert_eq!(deliv_init.opened, 1);
  assert_eq!(crypto_got, b"hi");
  assert!(pair.server.streams().read_crypto(Level::Initial).is_none());
}

#[test]
fn act_covers_datagram_bounds_ack_delay_exponent_key_updates_and_control_frames() {
  // and every row of act table.
  let t = Time::from_nanos(100 * MS);
  let mut ctrl = VecControl::new();

  // datagram_most = None rejects any DATAGRAM; Some(10) accepts exact wire len 10 and rejects 11.
  let mut p_none = PlainPair::new(Limits::new(), None, u64::MAX);
  let arrived = Arrived {
    at: t,
    now: t,
    kind: PacketType::OneRtt,
    number: 0,
    generation: 0,
    is_confirmed: true,
  };
  let dg_frame = Frame::Datagram(DatagramFrame::new(b"1234").unwrap());
  assert_eq!(
    p_none.server.act(&arrived, &dg_frame, &mut ctrl, &mut |_| 0),
    Err(TransportError::ProtocolViolation)
  );

  let mut p_zero = PlainPair::new(Limits::new(), Some(0), u64::MAX);
  assert_eq!(
    p_zero.server.act(&arrived, &dg_frame, &mut ctrl, &mut |_| 0),
    Err(TransportError::ProtocolViolation)
  );

  let mut p_10 = PlainPair::new(Limits::new(), Some(10), u64::MAX);
  let dg_exact = Frame::Datagram(DatagramFrame::new(b"12345678").unwrap()); // 1 + 1 + 8 = 10
  assert_eq!(dg_exact.encoded_len().unwrap(), 10);
  let mut got_dg = Vec::new();
  assert_eq!(
    p_10.server.act(&arrived, &dg_exact, &mut ctrl, &mut |l| {
      if let Lent::Datagram(d) = l {
        got_dg.extend_from_slice(d);
      }
      0
    }),
    Ok(true)
  );
  assert_eq!(got_dg, b"12345678");
  let dg_over = Frame::Datagram(DatagramFrame::new(b"123456789").unwrap()); // 1 + 1 + 9 = 11 > 10
  assert_eq!(
    p_10.server.act(&arrived, &dg_over, &mut ctrl, &mut |_| 0),
    Err(TransportError::ProtocolViolation)
  );

  // ACK delay scaling with peer_ack_exponent = 20 and VarInt::MAX never overflows.
  let mut pair = PlainPair::new(Limits::new(), Some(1_200), 1);
  pair.client.set_peer_ack_exponent(20);
  let mut out = [0u8; 256];
  let ask = ask_for(PacketType::OneRtt, pair.server_cid, pair.client_cid, Why::Probe);
  let d0 = build_and_seal_one(&mut pair.client, &mut ctrl, Time::from_nanos(10 * MS), &ask, &mut out).unwrap();
  assert_eq!(d0.number, 0);
  let mut ack_huge = [0u8; 32];
  let alen = encode_ack(varint::MAX, &[AckRange::new(0, 0).unwrap()], None, &mut ack_huge).unwrap();
  let (_, f_huge) = crate::frame::decode_frame(&ack_huge[..alen]).unwrap();
  assert_eq!(
    pair.client.act(
      &Arrived {
        at: Time::from_nanos(50 * MS),
        now: Time::from_nanos(50 * MS),
        kind: PacketType::OneRtt,
        number: 0,
        generation: 0,
        is_confirmed: true,
      },
      &f_huge,
      &mut ctrl,
      &mut |_| 0,
    ),
    Ok(true)
  );

  // packet 1 triggers first key change (first_change = 1 -> gen 1);
  // acknowledging PN 1 in a packet opened by gen 0 returns KeyUpdateError!
  let d1 = build_and_seal_one(&mut pair.client, &mut ctrl, Time::from_nanos(60 * MS), &ask, &mut out).unwrap();
  assert_eq!(d1.number, 1);
  let mut ack1 = [0u8; 32];
  let alen1 = encode_ack(0, &[AckRange::new(1, 1).unwrap()], None, &mut ack1).unwrap();
  let (_, f_ack1) = crate::frame::decode_frame(&ack1[..alen1]).unwrap();
  assert_eq!(
    pair.client.act(
      &Arrived {
        at: Time::from_nanos(70 * MS),
        now: Time::from_nanos(70 * MS),
        kind: PacketType::OneRtt,
        number: 1,
        generation: 0, // stale generation!
        is_confirmed: true,
      },
      &f_ack1,
      &mut ctrl,
      &mut |_| 0,
    ),
    Err(TransportError::KeyUpdateError)
  );

  // Connection-level frames all return Ok(false).
  let ncid = NewConnectionIdFrame::new(1, 0, pair.server_cid, [0x99; 16]).unwrap();
  let conn_frames = [
    Frame::NewToken(NewTokenFrame::new(b"tok").unwrap()),
    Frame::NewConnectionId(ncid),
    Frame::RetireConnectionId(RetireConnectionIdFrame::new(0).unwrap()),
    Frame::PathChallenge(PathChallengeFrame::new([1; 8])),
    Frame::PathResponse(PathResponseFrame::new([2; 8])),
    Frame::ConnectionClose(ConnectionCloseFrame::transport(0, 0, b"").unwrap()),
    Frame::HandshakeDone,
  ];
  for f in &conn_frames {
    assert_eq!(
      pair.client.act(&arrived, f, &mut ctrl, &mut |_| 0),
      Ok(false),
      "connection frame {f:?} must return Ok(false)"
    );
  }

  // STREAM_STATE_ERROR on unopened local stream propagates from act.
  let bad_local_bidi = StreamId::from_parts(9, true, StreamDir::Bidi).unwrap();
  let msd = Frame::MaxStreamData(MaxStreamDataFrame::new(bad_local_bidi.get(), 100).unwrap());
  assert_eq!(
    pair.client.act(&arrived, &msd, &mut ctrl, &mut |_| 0),
    Err(TransportError::StreamStateError)
  );
  // make_room_peer_stream runs inside read for RESET_STREAM, STOP_SENDING,
  // MAX_STREAM_DATA, and STREAM_DATA_BLOCKED without mutating state.
  let peer_s = StreamId::from_parts(1, false, StreamDir::Bidi).unwrap();
  let mut payload = [0u8; 64];
  let mut pos = 0usize;
  for f in [
    Frame::ResetStream(ResetStreamFrame::new(peer_s.get(), 1, 0).unwrap()),
    Frame::StopSending(StopSendingFrame::new(peer_s.get(), 2).unwrap()),
    Frame::MaxStreamData(MaxStreamDataFrame::new(peer_s.get(), 1024).unwrap()),
    Frame::StreamDataBlocked(StreamDataBlockedFrame::new(peer_s.get(), 0).unwrap()),
  ] {
    pos += f.encode(&mut payload[pos..]).unwrap();
  }
  assert!(pair.client.read(PacketType::OneRtt, &payload[..pos]).is_ok());
}

#[test]
fn build_order_cancel_end_level_ack_reclaim_padding_skips_and_close() {
  let limits = Limits::new().with_congestion(CongestionAlgorithm::NewReno);
  let t0 = Time::from_nanos(10 * MS);

  // seal refusal cancels pending items and leaves
  // recovery unsent; unsent build never consumes should_ack.
  let mut pair = PlainPair::new(limits, Some(1_200), u64::MAX);
  let mut ctrl = VecControl::new();
  ctrl.push(Item::Token, OwnedFrame::NewToken(vec![0xaa; 10]));
  let sid = pair.client.streams_mut().open(StreamDir::Bidi).unwrap();
  pair.client.streams_mut().send(sid, vec![0x11; 100]).unwrap();
  pair
    .client
    .received_mut()
    .insert(Space::Data, t0, 0, true, EcnCodepoint::NotEct);
  pair
    .client
    .received_mut()
    .insert(Space::Data, t0, 1, true, EcnCodepoint::NotEct);
  assert!(pair.client.received().should_ack(Space::Data, t0));

  // Tiny buffer (too small for begin) -> returns None, ACK still due, nothing sent!
  let mut tiny = [0u8; 16];
  let ask = ask_for(PacketType::OneRtt, pair.server_cid, pair.client_cid, Why::Room);
  assert!(pair.client.build(t0, &ask, &mut ctrl, &mut tiny, 0).is_none());
  assert!(pair.client.received().should_ack(Space::Data, t0));
  assert_eq!(pair.client.recovery().next_packet_number(Space::Data), 0);

  // Non-due riding ACK (`rides == true, should_ack == false`) when `begin`
  // succeeds in a 50-octet tail (enough room for an ACK, too small for a
  // 200-octet datagram) and Step 4 writes nothing -> returns None and leaves
  // the pending ACK state intact.
  let mut pair_unsent_ack = PlainPair::new(limits, Some(1_200), u64::MAX);
  let mut cua = VecControl::new();
  pair_unsent_ack
    .client
    .received_mut()
    .insert(Space::Data, t0, 0, true, EcnCodepoint::NotEct);
  assert!(!pair_unsent_ack.client.received().should_ack(Space::Data, t0));
  assert!(pair_unsent_ack.client.received().rides(Space::Data));
  pair_unsent_ack
    .client
    .streams_mut()
    .send_datagram(vec![0xdd; 200], 1_200)
    .unwrap();
  let mut tail_out = [0u8; 1_200];
  assert!(
    pair_unsent_ack
      .client
      .build(t0, &ask, &mut cua, &mut tail_out, 1_150)
      .is_none()
  );
  assert!(
    pair_unsent_ack.client.received().rides(Space::Data),
    "unsent packet must leave riding ACK state untouched"
  );
  assert!(
    pair_unsent_ack
      .client
      .received()
      .should_ack(Space::Data, t0.saturating_add(Duration::from_millis(30))),
    "unsent packet must not clear pending delayed-ACK timer"
  );

  // Forget 1-RTT keys right before seal -> seal fails and cancels pending items!
  let mut out = [0u8; 1_200];
  let draft = pair.client.build(t0, &ask, &mut ctrl, &mut out, 0).unwrap();
  pair.client.levels_mut().forget(PacketType::OneRtt);
  assert!(pair.client.seal(t0, &draft, false, &mut ctrl, &mut out).is_err());
  assert_eq!(pair.client.recovery().next_packet_number(Space::Data), 0);
  assert!(pair.client.streams().has_waiting(Level::Data));
  assert!(ctrl.settled_items.iter().any(|&(it, f)| it == Item::Token && f == Fate::Lost));

  // end_level(Initial) discards recovery BEFORE streams so pending Initial
  // CRYPTO items settle cleanly, resets Initial's inline Receipts tracker
  // without touching Handshake or Data, and end_level(Handshake) resets
  // Handshake without touching Data.
  let mut pair5 = PlainPair::new(limits, None, u64::MAX);
  let mut ctrl5 = VecControl::new();
  pair5
    .client
    .streams_mut()
    .write_crypto(Level::Initial, vec![0x55; 200])
    .unwrap();
  assert!(
    pair5
      .client
      .received_mut()
      .insert(Space::Initial, t0, 0, true, EcnCodepoint::NotEct)
  );
  assert!(
    pair5
      .client
      .received_mut()
      .insert(Space::Handshake, t0, 0, true, EcnCodepoint::NotEct)
  );
  assert!(
    pair5
      .client
      .received_mut()
      .insert(Space::Data, t0, 0, true, EcnCodepoint::NotEct)
  );
  let ask_i = ask_for(PacketType::Initial, pair5.server_cid, pair5.client_cid, Why::Room);
  let _ = build_and_seal_one(&mut pair5.client, &mut ctrl5, t0, &ask_i, &mut out).unwrap();
  assert!(pair5.client.recovery().in_flight() > 0);
  pair5.client.end_level(PacketType::Initial, &mut ctrl5);
  assert_eq!(pair5.client.recovery().in_flight(), 0);
  assert!(!pair5.client.levels().has(PacketType::Initial));
  assert_eq!(pair5.client.received().largest_seen(Space::Initial), None);
  assert!(!pair5.client.received().should_ack(Space::Initial, t0));
  assert_eq!(
    pair5.client.received().largest_seen(Space::Handshake),
    Some(0)
  );
  assert_eq!(pair5.client.received().largest_seen(Space::Data), Some(0));
  pair5.client.end_level(PacketType::Handshake, &mut ctrl5);
  assert!(!pair5.client.levels().has(PacketType::Handshake));
  assert_eq!(pair5.client.received().largest_seen(Space::Handshake), None);
  assert!(!pair5.client.received().should_ack(Space::Handshake, t0));
  assert_eq!(pair5.client.received().largest_seen(Space::Data), Some(0));
  #[cfg(feature = "simulation")]
  pair5.client.check().unwrap();

  // Verify exact discard ordering in end_level: recovery.discard must settle
  // in-flight items BEFORE streams.discard frees and drops level CRYPTO chunks.
  {
    use core::cell::RefCell;
    use std::rc::Rc;

    #[derive(Debug)]
    struct TrackDrop {
      bytes: Vec<u8>,
      log: Rc<RefCell<Vec<&'static str>>>,
    }
    impl AsRef<[u8]> for TrackDrop {
      fn as_ref(&self) -> &[u8] {
        &self.bytes
      }
    }
    impl Drop for TrackDrop {
      fn drop(&mut self) {
        self.log.borrow_mut().push("crypto_dropped");
      }
    }
    struct OrderControl {
      sent: bool,
      log: Rc<RefCell<Vec<&'static str>>>,
    }
    impl crate::connection::item::Control for OrderControl {
      fn front(&self, kind: PacketType, _room: usize) -> Option<(Item, Frame<'_>)> {
        if kind == PacketType::Initial && !self.sent {
          Some((Item::Ping(7), Frame::Ping))
        } else {
          None
        }
      }
      fn written(&mut self, _kind: PacketType) {
        self.sent = true;
      }
      fn settled(&mut self, item: Item, _fate: Fate) {
        if item == Item::Ping(7) {
          self.log.borrow_mut().push("control_settled");
        }
      }
      fn packet(&mut self, _packet: crate::recovery::Settled) {}
    }

    let log = Rc::new(RefCell::new(Vec::new()));
    let plain = Plain::new(0x55aa);
    let (init_seal, init_open) = plain.keys(PacketType::Initial, EndpointRole::Client, 30);
    let mut pkts: Packets<Plain, TrackDrop, Global> =
      Packets::new_in(true, limits, VERSION_1, 8, None, Global);
    pkts.levels_mut().install_initial(init_seal, init_open);

    let mut octrl = OrderControl {
      sent: false,
      log: Rc::clone(&log),
    };
    let mut obuf = [0u8; 1_200];
    let oask = ask_for(PacketType::Initial, pair5.server_cid, pair5.client_cid, Why::Room);
    let od = pkts.build(t0, &oask, &mut octrl, &mut obuf, 0).unwrap();
    pkts.seal(t0, &od, false, &mut octrl, &mut obuf).unwrap();

    // Queue an unsent Initial CRYPTO chunk in streams; end_level must settle
    // recovery's in-flight Item::Ping(7) before streams drops this chunk.
    pkts
      .streams_mut()
      .write_crypto(
        Level::Initial,
        TrackDrop {
          bytes: vec![0x55; 64],
          log: Rc::clone(&log),
        },
      )
      .unwrap();
    pkts.end_level(PacketType::Initial, &mut octrl);
    assert_eq!(
      *log.borrow(),
      vec!["control_settled", "crypto_dropped"],
      "end_level must discard recovery before streams"
    );
  }

  // non-due ACK (`rides == true, should_ack == false`) room is reclaimed
  // when nothing fits beside it!
  let mut pair6 = PlainPair::new(limits, Some(1_200), u64::MAX);
  let mut ctrl6 = VecControl::new();
  pair6
    .client
    .received_mut()
    .insert(Space::Data, t0, 0, true, EcnCodepoint::NotEct);
  assert!(!pair6.client.received().should_ack(Space::Data, t0));
  assert!(pair6.client.received().rides(Space::Data));
  let room6 = pair6.client.empty_1rtt_payload_room(pair6.server_cid);
  pair6
    .client
    .streams_mut()
    .send_datagram(vec![0x77; room6 - 3], 1_200)
    .unwrap();
  let d6 = build_and_seal_one(&mut pair6.client, &mut ctrl6, t0, &ask, &mut out)
    .expect("reclaiming non-due ACK room must let full datagram go");
  assert!(d6.sealed_len() >= room6);
  #[cfg(feature = "simulation")]
  assert!((pair6.client.marks() & MARK_PACKET_ACK_ROOM_RECLAIMED) != 0);

  // server ACK alone has no place, is NOT padded,
  // stays out of flight, and 1-RTT ACK alone widens varints to >= 22 + our_id_len with 0 PADDING!
  let long_cid = ConnectionId::from_slice(&[0x99; 20]).unwrap();
  let mut pair9 = PlainPair::with_cids(limits, VERSION_1, ConnectionId::EMPTY, long_cid, None, u64::MAX);
  let mut ctrl9 = VecControl::new();
  pair9
    .server
    .received_mut()
    .insert(Space::Data, t0, 0, true, EcnCodepoint::NotEct);
  pair9
    .server
    .received_mut()
    .insert(Space::Data, t0, 1, true, EcnCodepoint::NotEct);
  let s_ask = ask_for(PacketType::OneRtt, ConnectionId::EMPTY, long_cid, Why::AckAlone);
  let d9 = build_and_seal_one(&mut pair9.server, &mut ctrl9, t0, &s_ask, &mut out).unwrap();
  assert!(!d9.has_place);
  assert!(!d9.is_padded);
  assert!(!d9.asks);
  assert_eq!(pair9.server.recovery().in_flight(), 0);
  assert!(
    d9.sealed_len() >= 22 + 20,
    "1-RTT ACK alone must reach 22 + our_id_len (42) via varint widening, got {}",
    d9.sealed_len()
  );
  // Open at client and verify payload has ONLY Frame::Ack (zero PADDING!).
  let mut ack_pkt = out[..d9.sealed_end()].to_vec();
  let Some(Next::Packet(cut9)) = pair9.client.next(&ack_pkt) else {
    panic!("expected short packet");
  };
  let Opening::Open { payload, .. } = pair9.client.open(t0, &cut9, &mut ack_pkt) else {
    panic!("expected open");
  };
  let frames9: Vec<Frame<'_>> = decode_payload(&ack_pkt[payload])
    .unwrap()
    .map(Result::unwrap)
    .collect();
  assert_eq!(frames9.len(), 1);
  assert!(matches!(frames9[0], Frame::Ack(_)));

  // pad on a Data packet with has_place && !asks MUST insert PING ahead of PADDING!
  let mut pad_buf = [0u8; 1_200];
  let mut pad_ask = ask_for(PacketType::OneRtt, ConnectionId::EMPTY, long_cid, Why::AckAlone);
  pad_ask.must_pad = true;
  pair9
    .server
    .received_mut()
    .insert(Space::Data, t0, 2, true, EcnCodepoint::NotEct);
  pair9
    .server
    .received_mut()
    .insert(Space::Data, t0, 3, true, EcnCodepoint::NotEct);
  let mut d_pad = pair9
    .server
    .build(t0, &pad_ask, &mut ctrl9, &mut pad_buf, 0)
    .expect("must_pad + ack_due takes place via probe");
  assert!(d_pad.has_place && !d_pad.asks);
  pair9.server.pad(&mut d_pad, 1_200, &mut pad_buf);
  assert!(d_pad.asks, "pad() on Data packet with place must emit PING");
  assert!(d_pad.is_padded);
  assert_eq!(d_pad.sealed_end(), 1_200);
  pair9.server.seal(t0, &d_pad, false, &mut ctrl9, &mut pad_buf).unwrap();

  // Verify Step 5 periodic PING beside multi-range ACK AND suppression when window full .
  let mut pair_ping = PlainPair::new(limits, None, u64::MAX);
  let mut cp = VecControl::new();
  pair_ping
    .client
    .received_mut()
    .insert(Space::Data, t0, 0, true, EcnCodepoint::NotEct);
  pair_ping
    .client
    .received_mut()
    .insert(Space::Data, t0, 2, true, EcnCodepoint::NotEct); // 2 open ranges!
  assert_eq!(pair_ping.client.received().open_ranges(Space::Data), 2);
  let d_ping = build_and_seal_one(&mut pair_ping.client, &mut cp, t0, &ask, &mut out).unwrap();
  assert!(d_ping.asks, "multi-range due ACK with place must bundle PING");
  #[cfg(feature = "simulation")]
  assert!((pair_ping.client.marks() & MARK_PACKET_PING_WITH_ACK) != 0);

  // Fill congestion window -> next multi-range due ACK must suppress PING .
  let t1 = Time::from_nanos(500 * MS);
  while matches!(pair_ping.client.recovery_mut().room(t1, Space::Data, true), Room::Octets(_)) {
    let _ = pair_ping.client.recovery_mut().sent(
      t1,
      Space::Data,
      crate::recovery::Sent {
        size: INITIAL_DATAGRAM as u16,
        eliciting: true,
        padded: false,
        ecn: false,
        path_probe: false,
      },
    );
  }
  pair_ping
    .client
    .received_mut()
    .insert(Space::Data, t1, 4, true, EcnCodepoint::NotEct);
  pair_ping
    .client
    .received_mut()
    .insert(Space::Data, t1, 6, true, EcnCodepoint::NotEct);
  let d_noping = build_and_seal_one(&mut pair_ping.client, &mut cp, t1, &ask, &mut out).unwrap();
  assert!(
    !d_noping.asks && !d_noping.has_place,
    "full congestion window must suppress PING and send pure ACK alone"
  );

  // & : set_skip skips Data PN at skip_at and doubles skip_step;
  // acknowledging the skipped PN returns PROTOCOL_VIOLATION.
  let mut pair_sk = PlainPair::new(limits, None, u64::MAX);
  let mut csk = VecControl::new();
  pair_sk.client.set_skip(3); // skips PN 3, then 3 + 64 = 67
  let mut seen_pns = Vec::new();
  for k in 0u64..5 {
    let tk = Time::from_nanos((10 + k) * MS);
    let ask_p = ask_for(PacketType::OneRtt, pair_sk.server_cid, pair_sk.client_cid, Why::Probe);
    let d = build_and_seal_one(&mut pair_sk.client, &mut csk, tk, &ask_p, &mut out).unwrap();
    seen_pns.push(d.number);
  }
  assert_eq!(seen_pns, vec![0, 1, 2, 4, 5], "PN 3 must be skipped");
  let mut ack_skip = [0u8; 32];
  let alen_s = encode_ack(0, &[AckRange::new(3, 3).unwrap()], None, &mut ack_skip).unwrap();
  let (_, f_skip) = crate::frame::decode_frame(&ack_skip[..alen_s]).unwrap();
  assert_eq!(
    pair_sk.client.act(
      &Arrived {
        at: Time::from_nanos(20 * MS),
        now: Time::from_nanos(20 * MS),
        kind: PacketType::OneRtt,
        number: 0,
        generation: 0,
        is_confirmed: true,
      },
      &f_skip,
      &mut csk,
      &mut |_| 0,
    ),
    Err(TransportError::ProtocolViolation)
  );

  // , , , :
  // Path frames excluded from Initial, packed together in 1-RTT setting wants_whole,
  // unfitting control frames stay queued, write_again beats write_new, and zero-len FIN asks.
  let mut pair_ord = PlainPair::new(limits, Some(1_200), u64::MAX);
  let mut cord = VecControl::new();
  cord.push(Item::None, OwnedFrame::PathChallenge([1; 8]));
  cord.push(Item::None, OwnedFrame::PathResponse([2; 8]));
  // In Initial, PathChallenge/PathResponse must not be emitted .
  let init_ask = ask_for(PacketType::Initial, pair_ord.server_cid, pair_ord.client_cid, Why::Room);
  assert!(pair_ord.client.build(t0, &init_ask, &mut cord, &mut out, 0).is_none());
  assert_eq!(cord.queue.len(), 2);
  // In 1-RTT with tiny room that fits only 1 of the 2 9-byte path frames, the 2nd stays queued .
  let mut small_buf = [0u8; 40]; // 1+8+1=10 header + 16 tag = 26 -> 14 bytes payload -> fits 1st 9B frame only!
  let d_p1 = build_and_seal_one(&mut pair_ord.client, &mut cord, t0, &ask, &mut small_buf).unwrap();
  assert!(d_p1.wants_whole);
  assert_eq!(cord.queue.len(), 1, "unfitting second path frame must remain queued");

  // Coalesced 1-RTT behind Handshake preserves preceding bytes with zero trailing bytes .
  let mut coal = [0xaau8; 256];
  let hs_ask = ask_for(PacketType::Handshake, pair_ord.server_cid, pair_ord.client_cid, Why::Probe);
  let d_hs = pair_ord.client.build(t0, &hs_ask, &mut cord, &mut coal, 0).unwrap();
  let d_1r = pair_ord.client.build(t0, &ask, &mut cord, &mut coal, d_hs.sealed_end()).unwrap();
  pair_ord.client.seal(t0, &d_hs, false, &mut cord, &mut coal).unwrap();
  pair_ord.client.seal(t0, &d_1r, false, &mut cord, &mut coal).unwrap();
  assert!(d_1r.wants_whole);
  assert_eq!(cord.queue.len(), 0);
  // Trailing sentinel bytes past d_1r.sealed_end untouched.
  assert!(coal[d_1r.sealed_end()..].iter().all(|&b| b == 0xaa));
  // Both coalesced packets open cleanly at server.
  let mut coal_in = coal[..d_1r.sealed_end()].to_vec();
  let deliv_c = deliver_datagram(&mut pair_ord.server, &mut VecControl::new(), t0, EcnCodepoint::NotEct, &mut coal_in, |_| 0);
  assert_eq!(deliv_c.opened, 2);

  // zero-length STREAM frame with FIN marks packet ack-eliciting.
  let mut pair_fin = PlainPair::new(limits, None, u64::MAX);
  let mut cfin = VecControl::new();
  let fsid = pair_fin.client.streams_mut().open(StreamDir::Uni).unwrap();
  pair_fin.client.streams_mut().finish(fsid).unwrap();
  let d_fin = build_and_seal_one(&mut pair_fin.client, &mut cfin, t0, &ask, &mut out).unwrap();
  assert!(d_fin.asks, "zero-length STREAM FIN must be ack-eliciting");

  // Purpose::Close never counts as eliciting or padded even when padded to 1,200 octets.
  let mut close_buf = [0u8; 1_200];
  let mut close_ask = ask_for(PacketType::Initial, pair_fin.server_cid, pair_fin.client_cid, Why::AckAlone);
  close_ask.purpose = Purpose::Close;
  let mut d_cl = pair_fin.client.begin(&close_ask, &mut close_buf, 0).unwrap();
  let cc = Frame::ConnectionClose(ConnectionCloseFrame::transport(0, 0, b"done").unwrap());
  assert!(pair_fin.client.put(&mut d_cl, Item::None, &cc, &mut close_buf));
  pair_fin.client.pad(&mut d_cl, 1_200, &mut close_buf);
  assert_eq!(d_cl.sealed_end(), 1_200);
  let in_flight_before = pair_fin.client.recovery().in_flight();
  pair_fin.client.seal(t0, &d_cl, false, &mut cfin, &mut close_buf).unwrap();
  assert_eq!(
    pair_fin.client.recovery().in_flight(),
    in_flight_before,
    "Purpose::Close padded to 1,200 must not enter in_flight"
  );
}

#[test]
fn an_ack_of_512_ranges() {
  let limits = Limits::new()
    .with_congestion(CongestionAlgorithm::NewReno)
    .with_max_packets_in_flight(64)
    .with_max_items(128)
    .with_max_chunks(64)
    .with_max_datagrams(8)
    .with_connection_window(1 << 24)
    .with_stream_window(1 << 22);
  let mut pair = PlainPair::new(limits, Some(1_200), u64::MAX);
  let mut ctrl = VecControl::new();
  let mut s_ctrl = VecControl::new();
  let mut out = [0u8; 1_200];
  let t0 = Time::from_nanos(10 * MS);
  let ask = ask_for(PacketType::OneRtt, pair.server_cid, pair.client_cid, Why::Room);

  // Send a 1,100-octet stream piece in packet 0, then lose it via packets 1..=3.
  let sid = pair.client.streams_mut().open(StreamDir::Bidi).unwrap();
  pair
    .client
    .streams_mut()
    .send(sid, vec![0xab; 1_100])
    .unwrap();
  let d0 = build_and_seal_one(&mut pair.client, &mut ctrl, t0, &ask, &mut out).unwrap();
  assert!(d0.sealed_len() >= 1_100);

  for k in 1u64..=3 {
    ctrl.push(Item::Ping(k as u32), OwnedFrame::Ping);
    let tk = Time::from_nanos((10 + k) * MS);
    let _ = build_and_seal_one(&mut pair.client, &mut ctrl, tk, &ask, &mut out).unwrap();
  }
  let mut ack_raw = [0u8; 32];
  let alen = encode_ack(0, &[AckRange::new(1, 3).unwrap()], None, &mut ack_raw).unwrap();
  let (_, Frame::Ack(ack_1_3)) = crate::frame::decode_frame(&ack_raw[..alen]).unwrap() else {
    panic!("expected ACK");
  };
  let t_ack = Time::from_nanos(30 * MS);
  pair
    .client
    .act_ack(
      &Arrived {
        at: t_ack,
        now: t_ack,
        kind: PacketType::OneRtt,
        number: 0,
        generation: 0,
        is_confirmed: true,
      },
      &ack_1_3,
      &mut ctrl,
    )
    .unwrap();
  assert!(pair.client.streams().has_waiting(Level::Data));

  // Peer leaves out every second packet number across the 1,024-number window.
  for i in 0u64..512 {
    assert!(pair.client.received_mut().insert(
      Space::Data,
      t_ack,
      i * 2,
      true,
      EcnCodepoint::NotEct,
    ));
  }
  assert_eq!(pair.client.received().open_ranges(Space::Data), 512);
  assert!(pair.client.received().should_ack(Space::Data, t_ack));
  assert_eq!(pair.client.received().encoded_len(Space::Data, t_ack, 1_159), 1_029);

  // Packet 1 begins with the whole 512-range ACK (1,029 octets) and queues Front::Again.
  let d1 = pair.client.build(t_ack, &ask, &mut ctrl, &mut out, 0).unwrap();
  let mut saw_512 = false;
  for item in decode_payload(&out[d1.at + d1.header.len()..d1.end]).unwrap() {
    if let Frame::Ack(ack) = item.unwrap() {
      assert_eq!(ack.range_count(), 512);
      assert_eq!(ack.largest_acked(), 1_022);
      saw_512 = true;
    }
  }
  assert!(saw_512, "packet 1 must carry the whole 512-range ACK");
  pair.client.seal(t_ack, &d1, false, &mut ctrl, &mut out).unwrap();
  assert!(!pair.client.received().should_ack(Space::Data, t_ack));
  assert_eq!(pair.client.front, Front::Again);
  assert!(pair.client.streams().has_waiting(Level::Data));

  // Packet 2 delivers the lost 1,100-octet stream piece immediately.
  let d2 = build_and_seal_one(&mut pair.client, &mut ctrl, t_ack, &ask, &mut out).unwrap();
  assert!(d2.sealed_len() >= 1_100);
  assert!(!pair.client.streams().has_waiting(Level::Data));
  assert_eq!(pair.client.front, Front::Usual);

  let mut pkt2 = out[..d2.sealed_end()].to_vec();
  let mut got_stream = 0usize;
  let deliv = deliver_datagram(
    &mut pair.server,
    &mut s_ctrl,
    t_ack,
    EcnCodepoint::NotEct,
    &mut pkt2,
    |l| match l {
      Lent::Stream(p) => {
        got_stream += p.octets.len();
        p.octets.len()
      }
      _ => 0,
    },
  );
  assert_eq!(deliv.opened, 1);
  assert_eq!(got_stream, 1_100);

  // A 500-octet datagram waiting beside a 512-range due ACK (1,029 octets) must
  // not cut the ACK: Step 3 reserves the full ACK length without a 256-octet cap.
  let mut pair_cap = PlainPair::new(limits, Some(1_200), u64::MAX);
  let mut ctrl_cap = VecControl::new();
  for i in 0u64..512 {
    assert!(pair_cap.client.received_mut().insert(
      Space::Data,
      t_ack,
      i * 2,
      true,
      EcnCodepoint::NotEct,
    ));
  }
  pair_cap
    .client
    .streams_mut()
    .send_datagram(vec![0xcc; 500], 1_200)
    .unwrap();
  let d_cap1 = pair_cap
    .client
    .build(t_ack, &ask, &mut ctrl_cap, &mut out, 0)
    .unwrap();
  let mut saw_whole_512 = false;
  for item in decode_payload(&out[d_cap1.at + d_cap1.header.len()..d_cap1.end]).unwrap() {
    if let Frame::Ack(ack) = item.unwrap() {
      assert_eq!(
        ack.range_count(),
        512,
        "500-octet datagram must not cut 512-range due ACK"
      );
      saw_whole_512 = true;
    }
  }
  assert!(saw_whole_512);
  pair_cap
    .client
    .seal(t_ack, &d_cap1, false, &mut ctrl_cap, &mut out)
    .unwrap();
  assert!(pair_cap.client.streams().has_datagrams());
  let d_cap2 =
    build_and_seal_one(&mut pair_cap.client, &mut ctrl_cap, t_ack, &ask, &mut out).unwrap();
  assert!(d_cap2.sealed_len() >= 500);
  assert!(!pair_cap.client.streams().has_datagrams());
  #[cfg(feature = "simulation")]
  {
    pair.client.check().unwrap();
    pair.server.check().unwrap();
    pair_cap.client.check().unwrap();
  }
}

#[test]
fn cut_ack_has_no_item_and_does_not_settle_lost_whole_ack() {
  let limits = Limits::new()
    .with_congestion(CongestionAlgorithm::NewReno)
    .with_max_packets_in_flight(64)
    .with_max_items(128)
    .with_max_chunks(64)
    .with_max_datagrams(8)
    .with_connection_window(1 << 24)
    .with_stream_window(1 << 22);
  let client_cid = ConnectionId::from_slice(&[0x11; 20]).unwrap();
  let server_cid = ConnectionId::from_slice(&[0x22; 20]).unwrap();
  let mut pair =
    PlainPair::with_cids(limits, VERSION_1, client_cid, server_cid, Some(1_200), u64::MAX);
  let mut ctrl = VecControl::new();
  let mut out = [0u8; 1_200];
  let t0 = Time::from_nanos(10 * MS);
  let ask = ask_for(PacketType::OneRtt, pair.server_cid, pair.client_cid, Why::Room);

  // Peer sends 40 disjoint even packets (0, 2, ..., 78): whole ACK is ~85 octets.
  for i in 0u64..40 {
    assert!(pair.client.received_mut().insert(
      Space::Data,
      t0,
      i * 2,
      true,
      EcnCodepoint::NotEct,
    ));
  }
  // Packet 0 carries a whole ACK beside a small datagram, opening a watch at
  // `written = 79`. Assume packet 0 is lost in transit.
  pair
    .client
    .streams_mut()
    .send_datagram(vec![0x11; 100], 1_200)
    .unwrap();
  let d0 = build_and_seal_one(&mut pair.client, &mut ctrl, t0, &ask, &mut out).unwrap();
  assert_eq!(d0.number, 0);
  assert!(d0.asks);
  assert_eq!(pair.client.received().get(Space::Data).settled(), 0);

  // Next in-order eliciting packet (79) sets `rides == true, should_ack == false`.
  let t1 = Time::from_nanos(11 * MS);
  assert!(pair.client.received_mut().insert(
    Space::Data,
    t1,
    79,
    true,
    EcnCodepoint::NotEct,
  ));
  assert!(!pair.client.received().should_ack(Space::Data, t1));
  assert!(pair.client.received().rides(Space::Data));

  // A 1,130-octet datagram reclaims the riding ACK's room and leaves ~29 octets,
  // so Step 6 writes a cut ACK naming only the newest ranges.
  pair
    .client
    .streams_mut()
    .send_datagram(vec![0x22; 1_130], 1_200)
    .unwrap();
  let d1 = pair.client.build(t1, &ask, &mut ctrl, &mut out, 0).unwrap();
  assert_eq!(d1.number, 1);
  assert!(d1.asks);
  let mut saw_cut_ack = false;
  for item in decode_payload(&out[d1.at + d1.header.len()..d1.end]).unwrap() {
    if let Frame::Ack(ack) = item.unwrap() {
      assert!(ack.range_count() < 40, "packet 1 ACK must be cut");
      assert_eq!(ack.largest_acked(), 79);
      saw_cut_ack = true;
    }
  }
  assert!(saw_cut_ack, "packet 1 must carry a cut ACK frame");
  pair.client.seal(t1, &d1, false, &mut ctrl, &mut out).unwrap();

  // Peer acknowledges packet 1 alone (packet 0's whole ACK was lost). Because a
  // cut ACK registers no Item::Ack, settled must remain 0.
  let mut ack_raw = [0u8; 32];
  let alen = encode_ack(0, &[AckRange::new(1, 1).unwrap()], None, &mut ack_raw).unwrap();
  let (_, Frame::Ack(ack_1)) = crate::frame::decode_frame(&ack_raw[..alen]).unwrap() else {
    panic!("expected ACK");
  };
  let t2 = Time::from_nanos(20 * MS);
  pair
    .client
    .act_ack(
      &Arrived {
        at: t2,
        now: t2,
        kind: PacketType::OneRtt,
        number: 80,
        generation: 0,
        is_confirmed: true,
      },
      &ack_1,
      &mut ctrl,
    )
    .unwrap();
  assert_eq!(
    pair.client.received().get(Space::Data).settled(),
    0,
    "acknowledging a cut ACK must never settle packets from a lost whole ACK"
  );
  #[cfg(feature = "simulation")]
  pair.client.check().unwrap();
}

#[test]
fn a_long_ack_beside_datagrams_gets_short_again() {
  // Under Miri, run 390 ticks (RTT 50, 90-tick 50%-loss burst, 2-RTT tail) exercising
  // cut ACK frames behind 1,100-octet datagrams, PING-aided whole ACKs, and recovery.
  let (ticks, rtt_ticks, burst_start, burst_end, tail_start) = if cfg!(miri) {
    (390usize, 50usize, 150usize, 240usize, 290usize)
  } else {
    (6_000usize, 50usize, 1_000usize, 1_300usize, 4_500usize)
  };

  let limits = Limits::new()
    .with_congestion(CongestionAlgorithm::NewReno)
    .with_max_packets_in_flight(128)
    .with_max_items(256)
    .with_max_chunks(64)
    .with_max_datagrams(8)
    .with_connection_window(1 << 24)
    .with_stream_window(1 << 22);
  let client_cid = ConnectionId::from_slice(&[0x11; 20]).unwrap();
  let server_cid = ConnectionId::from_slice(&[0x22; 20]).unwrap();
  let mut pair = PlainPair::with_cids(limits, VERSION_1, client_cid, server_cid, Some(1_200), u64::MAX);
  let mut ctrl = VecControl::new();
  let mut out = [0u8; 1_200];
  let mut ack_wire = [0u8; 32];

  let mut rng = 0x9e37_79b9_7f4a_7c15u64;
  let next_u64 = |state: &mut u64| -> u64 {
    *state = state
      .wrapping_mul(6_364_136_223_846_793_005)
      .wrapping_add(1_442_695_040_888_963_407);
    *state
  };

  let mut peer_pn = 0u64;
  let mut flying: VecDeque<(usize, u64)> = VecDeque::new();
  let mut largest_acked_by_peer: Option<u64> = None;
  let tail_rtts = (ticks - tail_start) / rtt_ticks;
  let mut rtt_settles = vec![0usize; tail_rtts];
  let mut tail_ack_octets = 0usize;
  let mut tail_ack_frames = 0usize;
  #[cfg(feature = "simulation")]
  let mut saw_marks = 0u128;

  for t in 0..ticks {
    let now = Time::from_nanos(((t as u64) + 1) * 400_000);

    // Incoming peer traffic: 5% loss normally, 50% loss during the burst.
    let drop_pct = if (burst_start..burst_end).contains(&t) {
      50u64
    } else {
      5u64
    };
    while (next_u64(&mut rng) >> 16) % 100 < drop_pct {
      peer_pn += 1;
    }
    assert!(pair.client.received_mut().insert(
      Space::Data,
      now,
      peer_pn,
      true,
      EcnCodepoint::NotEct,
    ));
    peer_pn += 1;

    // Peer acknowledges our ack-eliciting packets one RTT later.
    let settled_before = pair.client.received().get(Space::Data).settled();
    while let Some(&(at_t, sent_pn)) = flying.front() {
      if at_t > t {
        break;
      }
      let _ = flying.pop_front();
      let new_largest = largest_acked_by_peer.map_or(sent_pn, |prev| prev.max(sent_pn));
      largest_acked_by_peer = Some(new_largest);
      let alen = encode_ack(
        0,
        &[AckRange::new(0, new_largest).unwrap()],
        None,
        &mut ack_wire,
      )
      .unwrap();
      let (_, Frame::Ack(ack)) = crate::frame::decode_frame(&ack_wire[..alen]).unwrap() else {
        panic!("expected ACK");
      };
      pair
        .client
        .act_ack(
          &Arrived {
            at: now,
            now,
            kind: PacketType::OneRtt,
            number: peer_pn,
            generation: 0,
            is_confirmed: true,
          },
          &ack,
          &mut ctrl,
        )
        .unwrap();
    }
    let settled_after = pair.client.received().get(Space::Data).settled();
    if t >= tail_start && settled_after > settled_before {
      let bucket = (t - tail_start) / rtt_ticks;
      if let Some(slot) = rtt_settles.get_mut(bucket) {
        *slot += 1;
      }
    }

    // Queue a 1,100-octet datagram and transmit one packet.
    if !pair.client.streams().has_datagrams() {
      pair
        .client
        .streams_mut()
        .send_datagram(vec![0x5a; 1_100], 1_200)
        .unwrap();
    }
    let ask = ask_for(PacketType::OneRtt, pair.server_cid, pair.client_cid, Why::Room);
    if let Some(draft) = pair.client.build(now, &ask, &mut ctrl, &mut out, 0) {
      for item in decode_payload(&out[draft.at + draft.header.len()..draft.end]).unwrap() {
        if let Frame::Ack(ack) = item.unwrap() {
          let ack_len = Frame::Ack(ack).encoded_len().unwrap();
          if t >= tail_start {
            tail_ack_octets += ack_len;
            tail_ack_frames += 1;
          }
        }
      }
      pair.client.seal(now, &draft, false, &mut ctrl, &mut out).unwrap();
      if draft.asks {
        flying.push_back((t + rtt_ticks, draft.number));
      }
    }

    #[cfg(feature = "simulation")]
    {
      saw_marks |= pair.client.marks();
    }
  }

  assert!(tail_ack_frames > 0, "expected ACK frames in the tail");
  assert!(
    tail_ack_octets <= tail_ack_frames * 20,
    "mean ACK length in tail exceeded 20 octets: {tail_ack_octets} / {tail_ack_frames}"
  );
  for (idx, &count) in rtt_settles.iter().enumerate() {
    assert!(count > 0, "tail RTT {idx} settled nothing");
  }
  #[cfg(feature = "simulation")]
  {
    assert_ne!(
      saw_marks & MARK_RECEIVED_CUT,
      0,
      "burst must exercise cut ACK frames beside 1,100-octet datagrams"
    );
    assert_ne!(
      saw_marks & MARK_PACKET_PING_WITH_ACK,
      0,
      "recovery from long ACK must exercise PING beside due ACK"
    );
    pair.client.check().unwrap();
  }
}
