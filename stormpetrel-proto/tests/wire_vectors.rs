//! Clean-room RFC 9000 / 8999 / 9001 wire layout and boundary tests for
//! transport parameters, packet headers, and QUIC frames.

use core::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use stormpetrel_proto::{
  AckRange, ConnectionCloseFrame, ConnectionId, CryptoFrame, DataBlockedFrame, EcnCounts,
  EncodedPacketNumber, EndpointRole, Frame, FrameError, InitialHeader, LongHeader, LongHeaderKind,
  MaxDataFrame, MaxStreamDataFrame, MaxStreamsFrame, PacketNumberLen, PacketType,
  PathChallengeFrame, PathResponseFrame, PreferredAddress, ProtectedPacket, ResetStreamFrame,
  RetireConnectionIdFrame, RetryHeader, ShortHeader, StopSendingFrame, StreamDataBlockedFrame,
  StreamDir, StreamFrame, StreamsBlockedFrame, TransportParameters, VERSION_1,
  VersionNegotiationHeader,
  frame::{decode_frame, decode_payload, encode_ack},
  packet::{decode_datagram, decode_packet, decode_unprotected_long, decode_unprotected_short},
  transport_params::{
    self, DEFAULT_ACK_DELAY_EXPONENT, DEFAULT_ACTIVE_CONNECTION_ID_LIMIT, DEFAULT_MAX_ACK_DELAY,
    DEFAULT_MAX_UDP_PAYLOAD_SIZE, PARAM_INITIAL_MAX_DATA, PARAM_PREFERRED_ADDRESS,
  },
  varint,
};

fn assert_allowed_matrix(frame: &Frame<'_>, expected: [bool; 4]) {
  let types = [
    PacketType::Initial,
    PacketType::ZeroRtt,
    PacketType::Handshake,
    PacketType::OneRtt,
  ];
  for (pt, want) in types.into_iter().zip(expected) {
    assert_eq!(frame.allowed_in(pt), want, "packet type {pt:?}");
  }
}

fn append_tp(out: &mut Vec<u8>, id: u64, val: &[u8]) {
  let mut tmp = [0u8; 8];
  let n = varint::encode(id, &mut tmp).unwrap();
  out.extend_from_slice(&tmp[..n]);
  let n = varint::encode(val.len() as u64, &mut tmp).unwrap();
  out.extend_from_slice(&tmp[..n]);
  out.extend_from_slice(val);
}

fn parse_tlvs(mut bytes: &[u8]) -> Vec<(u64, &[u8])> {
  let mut out = Vec::new();
  while !bytes.is_empty() {
    let (used_id, id) = varint::decode(bytes).unwrap();
    bytes = &bytes[used_id..];
    let (used_len, len) = varint::decode(bytes).unwrap();
    bytes = &bytes[used_len..];
    let len = len as usize;
    let (val, rest) = bytes.split_at(len);
    out.push((id, val));
    bytes = rest;
  }
  out
}

// ── Transport parameters (RFC 9000 §7.4, §18.1, §18.2) ──────────────────────

#[test]
fn transport_params_empty_decodes_all_defaults_and_encodes_empty() {
  for role in [EndpointRole::Client, EndpointRole::Server] {
    let decoded = transport_params::decode(&[], role).unwrap();
    assert_eq!(decoded.max_idle_timeout(), 0);
    assert_eq!(decoded.initial_max_data(), 0);
    assert_eq!(decoded.initial_max_stream_data_bidi_local(), 0);
    assert_eq!(decoded.initial_max_stream_data_bidi_remote(), 0);
    assert_eq!(decoded.initial_max_stream_data_uni(), 0);
    assert_eq!(decoded.initial_max_streams_bidi(), 0);
    assert_eq!(decoded.initial_max_streams_uni(), 0);
    assert_eq!(decoded.max_udp_payload_size(), DEFAULT_MAX_UDP_PAYLOAD_SIZE);
    assert_eq!(decoded.ack_delay_exponent(), DEFAULT_ACK_DELAY_EXPONENT);
    assert_eq!(decoded.max_ack_delay(), DEFAULT_MAX_ACK_DELAY);
    assert_eq!(
      decoded.active_connection_id_limit(),
      DEFAULT_ACTIVE_CONNECTION_ID_LIMIT
    );
    assert!(!decoded.disable_active_migration());
    assert_eq!(decoded.original_destination_connection_id(), None);
    assert_eq!(decoded.initial_source_connection_id(), None);
    assert_eq!(decoded.retry_source_connection_id(), None);
    assert_eq!(decoded.stateless_reset_token(), None);
    assert_eq!(decoded.preferred_address(), None);
    assert_eq!(decoded.max_datagram_frame_size(), None);

    let default_tp = TransportParameters::new();
    assert_eq!(decoded, default_tp);
    // Encoding all-default parameters omits every default known parameter (only 1 GREASE TLV).
    let mut buf = [0u8; 64];
    let n = transport_params::encode(&default_tp, role, 0, &mut buf).unwrap();
    let tlvs = parse_tlvs(&buf[..n]);
    assert_eq!(tlvs.len(), 1);
    assert!(transport_params::is_reserved_id(tlvs[0].0));
    assert_eq!(
      transport_params::decode(&buf[..n], role).unwrap(),
      default_tp
    );
  }
}

#[test]
fn transport_params_skips_non_reserved_unknown_with_payload_before_known() {
  // Non-reserved unknown ID 0x1234 (not of the form 31 * N + 27) carrying 7-byte payload.
  assert!(!transport_params::is_reserved_id(0x1234));
  let mut wire = Vec::new();
  append_tp(&mut wire, 0x1234, &[0xde, 0xad, 0xbe, 0xef, 1, 2, 3]);
  let mut vbuf = [0u8; 8];
  let vn = varint::encode(98_765, &mut vbuf).unwrap();
  append_tp(&mut wire, PARAM_INITIAL_MAX_DATA, &vbuf[..vn]);
  // Another non-reserved unknown ID 0x4000 with empty payload after known TP.
  assert!(!transport_params::is_reserved_id(0x4000));
  append_tp(&mut wire, 0x4000, &[]);

  for role in [EndpointRole::Client, EndpointRole::Server] {
    let decoded = transport_params::decode(&wire, role).unwrap();
    assert_eq!(decoded.initial_max_data(), 98_765);
    assert_eq!(decoded.max_idle_timeout(), 0);
  }
}

#[test]
fn preferred_address_wire_layout_dual_stack_v4_v6_and_20_byte_cid() {
  let cases: [(SocketAddrV4, SocketAddrV6, Vec<u8>, [u8; 16]); 4] = [
    (
      SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 42), 8443),
      SocketAddrV6::new(Ipv6Addr::new(0x2001, 0x0db8, 0, 1, 2, 3, 4, 5), 9443, 0, 0),
      vec![0x11, 0x22, 0x33, 0x44],
      [0xa5u8; 16],
    ),
    (
      SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), 443),
      SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0),
      vec![0x01],
      [0x10u8; 16],
    ),
    (
      SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
      SocketAddrV6::new(Ipv6Addr::LOCALHOST, 4433, 0, 0),
      vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02],
      [0x22u8; 16],
    ),
    (
      SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 12345),
      SocketAddrV6::new(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1), 54321, 0, 0),
      (0x10u8..0x24u8).collect(),
      [0x5cu8; 16],
    ),
  ];

  for (v4, v6, cid_bytes, token) in cases {
    let cid = ConnectionId::from_slice(&cid_bytes).unwrap();
    let pa = PreferredAddress::new(v4, v6, cid, token).unwrap();
    let tp = TransportParameters::new().with_preferred_address(Some(pa));

    // Exact RFC 9000 §18.2 Figure 22 layout:
    // IPv4(4) | Port(2 BE) | IPv6(16) | Port(2 BE) | CID len(1) | CID(N) | Token(16)
    let mut expected_val = Vec::with_capacity(41 + cid_bytes.len());
    expected_val.extend_from_slice(&v4.ip().octets());
    expected_val.extend_from_slice(&v4.port().to_be_bytes());
    expected_val.extend_from_slice(&v6.ip().octets());
    expected_val.extend_from_slice(&v6.port().to_be_bytes());
    expected_val.push(cid_bytes.len() as u8);
    expected_val.extend_from_slice(&cid_bytes);
    expected_val.extend_from_slice(&token);

    let mut expected_wire = Vec::new();
    append_tp(&mut expected_wire, PARAM_PREFERRED_ADDRESS, &expected_val);

    let mut encoded = [0u8; 160];
    let n = transport_params::encode(&tp, EndpointRole::Server, 0, &mut encoded).unwrap();
    let tlvs = parse_tlvs(&encoded[..n]);
    assert_eq!(tlvs.len(), 2);
    let mut saw_pa = false;
    let mut saw_grease = false;
    for (id, val) in tlvs {
      if id == PARAM_PREFERRED_ADDRESS {
        assert_eq!(val, expected_val.as_slice());
        saw_pa = true;
      } else {
        assert!(transport_params::is_reserved_id(id));
        saw_grease = true;
      }
    }
    assert!(saw_pa && saw_grease);

    let decoded = transport_params::decode(&expected_wire, EndpointRole::Server).unwrap();
    let got = decoded.preferred_address().unwrap();
    assert_eq!(got.ipv4(), v4);
    assert_eq!(got.ipv6(), v6);
    assert_eq!(got.cid().as_bytes(), cid_bytes.as_slice());
    assert_eq!(got.stateless_reset_token(), &token);
  }
}

// ── Packet headers (RFC 9000 §17, RFC 8999 §5–§6) ───────────────────────────

#[test]
fn long_header_zero_rtt_and_handshake_raw_wire_layout_and_distinction() {
  let dcid = ConnectionId::from_slice(&[0x01, 0x02, 0x03, 0x04]).unwrap();
  let scid = ConnectionId::from_slice(&[0xaa, 0xbb]).unwrap();
  let pn = EncodedPacketNumber::new(PacketNumberLen::Two, 0x0102);
  let payload = [0x55u8; 20];

  // 0-RTT: first byte = 0x80 | 0x40 | 0x10 | 0x01 (2-byte PN) = 0xd1.
  let zrtt_hdr = LongHeader::new(LongHeaderKind::ZeroRtt, dcid, scid, payload.len(), pn);
  let mut buf = [0u8; 64];
  let written = zrtt_hdr.encode(&mut buf).unwrap();
  let total = written.len() + payload.len();
  buf[written.len()..total].copy_from_slice(&payload);
  let expected_zrtt_prefix: &[u8] = &[
    0xd1, // Long(1) Fixed(1) Type(01=0-RTT) Reserved(00) PNLen(01=2B)
    0x00, 0x00, 0x00, 0x01, // Version 1
    0x04, 0x01, 0x02, 0x03, 0x04, // DCID
    0x02, 0xaa, 0xbb, // SCID (no token field)
    22,   // Length = 2 (PN) + 20 (payload)
    0x01, 0x02, // PN
  ];
  assert_eq!(&buf[..written.len()], expected_zrtt_prefix);

  let (used, pkt) = decode_packet(&buf[..total], 4).unwrap();
  assert_eq!(used, total);
  let ProtectedPacket::ZeroRtt(z) = pkt else {
    panic!("expected ProtectedPacket::ZeroRtt, got {pkt:?}");
  };
  assert_eq!(z.first_byte(), 0xd1);
  assert_eq!(z.version(), VERSION_1);
  assert_eq!(z.dcid(), dcid);
  assert_eq!(z.scid(), scid);
  assert_eq!(z.payload_length(), 22);
  let unp =
    decode_unprotected_long(z.first_byte(), z.protected_part(), z.protected_offset()).unwrap();
  assert_eq!(unp.pn_len(), PacketNumberLen::Two);
  assert_eq!(unp.truncated_pn(), 0x0102);
  assert_eq!(unp.payload(), &payload);

  // Handshake: first byte = 0x80 | 0x40 | 0x20 | 0x00 (1-byte PN) = 0xe0.
  let pn1 = EncodedPacketNumber::new(PacketNumberLen::One, 0x07);
  let hs_hdr = LongHeader::new(LongHeaderKind::Handshake, dcid, scid, payload.len(), pn1);
  let written_hs = hs_hdr.encode(&mut buf).unwrap();
  let total_hs = written_hs.len() + payload.len();
  buf[written_hs.len()..total_hs].copy_from_slice(&payload);
  let expected_hs_prefix: &[u8] = &[
    0xe0, // Long(1) Fixed(1) Type(10=Handshake) Reserved(00) PNLen(00=1B)
    0x00, 0x00, 0x00, 0x01, // Version 1
    0x04, 0x01, 0x02, 0x03, 0x04, // DCID
    0x02, 0xaa, 0xbb, // SCID (no token field)
    21,   // Length = 1 (PN) + 20 (payload)
    0x07, // PN
  ];
  assert_eq!(&buf[..written_hs.len()], expected_hs_prefix);

  let (used_hs, pkt_hs) = decode_packet(&buf[..total_hs], 4).unwrap();
  assert_eq!(used_hs, total_hs);
  let ProtectedPacket::Handshake(h) = pkt_hs else {
    panic!("expected ProtectedPacket::Handshake, got {pkt_hs:?}");
  };
  assert_eq!(h.first_byte(), 0xe0);
  assert_eq!(h.version(), VERSION_1);
  assert_eq!(h.dcid(), dcid);
  assert_eq!(h.scid(), scid);
  assert_eq!(h.payload_length(), 21);
  let unp_hs =
    decode_unprotected_long(h.first_byte(), h.protected_part(), h.protected_offset()).unwrap();
  assert_eq!(unp_hs.pn_len(), PacketNumberLen::One);
  assert_eq!(unp_hs.truncated_pn(), 0x07);
  assert_eq!(unp_hs.payload(), &payload);

  // Distinguish from Initial (0xc0) and Retry (0xf0) long headers.
  let init_hdr = InitialHeader::new(dcid, scid, &[], payload.len(), pn1);
  let w_init = init_hdr.encode(&mut buf).unwrap();
  let total_init = w_init.len() + payload.len();
  buf[w_init.len()..total_init].copy_from_slice(&payload);
  assert_eq!(buf[0] & 0xf0, 0xc0);
  let (_, pkt_init) = decode_packet(&buf[..total_init], 4).unwrap();
  assert!(matches!(pkt_init, ProtectedPacket::Initial(_)));

  let retry_hdr = RetryHeader::new(dcid, scid, b"tok", [0x11; 16]);
  let n_retry = retry_hdr.encode(&mut buf).unwrap();
  assert_eq!(buf[0] & 0xf0, 0xf0);
  let (_, pkt_retry) = decode_packet(&buf[..n_retry], 4).unwrap();
  assert!(matches!(pkt_retry, ProtectedPacket::Retry(_)));
}

#[test]
fn short_header_independent_fixed_spin_key_phase_and_pn_len_bits() {
  let dcid = ConnectionId::from_slice(&[0x10, 0x20, 0x30, 0x40, 0x50]).unwrap();
  let payload = [0xeeu8; 24];

  for fixed in [true, false] {
    for spin in [false, true] {
      for key_phase in [false, true] {
        for (pn_len, pn_val, pn_bits) in [
          (PacketNumberLen::One, 0x12u32, 0x00u8),
          (PacketNumberLen::Two, 0x1234, 0x01),
          (PacketNumberLen::Three, 0x12_3456, 0x02),
          (PacketNumberLen::Four, 0x1234_5678, 0x03),
        ] {
          let pn = EncodedPacketNumber::new(pn_len, pn_val);
          let hdr = ShortHeader::new(dcid, spin, key_phase, pn).with_fixed_bit(fixed);
          let mut buf = [0u8; 64];
          let w = hdr.encode(&mut buf).unwrap();
          let total = w.len() + payload.len();
          buf[w.len()..total].copy_from_slice(&payload);

          let want_first = (if fixed { 0x40 } else { 0 })
            | (if spin { 0x20 } else { 0 })
            | (if key_phase { 0x04 } else { 0 })
            | pn_bits;
          assert_eq!(buf[0], want_first);
          assert_eq!(&buf[1..6], dcid.as_bytes());

          let (used, pkt) = decode_packet(&buf[..total], dcid.len()).unwrap();
          assert_eq!(used, total);
          let ProtectedPacket::Short(s) = pkt else {
            panic!("expected ProtectedPacket::Short");
          };
          assert_eq!(s.fixed_bit(), fixed);
          assert_eq!(s.spin_bit(), spin);
          assert_eq!(s.dcid(), dcid);
          assert_eq!(s.protected_offset(), 1 + dcid.len());

          let unp =
            decode_unprotected_short(s.first_byte(), s.protected_part(), s.protected_offset())
              .unwrap();
          assert_eq!(unp.fixed_bit(), fixed);
          assert_eq!(unp.spin_bit(), Some(spin));
          assert_eq!(unp.key_phase(), Some(key_phase));
          assert_eq!(unp.pn_len(), pn_len);
          assert_eq!(unp.truncated_pn(), pn_val);
          assert_eq!(unp.payload(), &payload);
        }
      }
    }
  }
}

#[test]
fn version_negotiation_raw_wire_layout_arbitrary_unused_bits_and_versions() {
  let dcid = [0xde, 0xad, 0xbe];
  let scid = [0xca, 0xfe, 0xba, 0xbe];
  let versions = [VERSION_1, 0x6b33_43cfu32, 0x1a2a_3a4au32];

  // Test both cleared Fixed Bit (unused=0x15 -> first_byte=0x95) and set Fixed Bit (0x55 -> 0xd5).
  for unused in [0x00u8, 0x15, 0x40, 0x7f] {
    let hdr = VersionNegotiationHeader::new(&dcid, &scid, &versions).with_unused_bits(unused);
    let mut buf = [0u8; 64];
    let n = hdr.encode(&mut buf).unwrap();

    let mut expected = vec![0x80 | unused, 0, 0, 0, 0];
    expected.push(dcid.len() as u8);
    expected.extend_from_slice(&dcid);
    expected.push(scid.len() as u8);
    expected.extend_from_slice(&scid);
    for v in versions {
      expected.extend_from_slice(&v.to_be_bytes());
    }
    assert_eq!(&buf[..n], expected.as_slice());

    let (used, pkt) = decode_packet(&expected, 0).unwrap();
    assert_eq!(used, expected.len());
    let ProtectedPacket::VersionNegotiation(vn) = pkt else {
      panic!("expected VersionNegotiation, got {pkt:?}");
    };
    assert_eq!(vn.first_byte(), 0x80 | unused);
    assert_eq!(vn.unused_bits(), unused);
    assert_eq!(vn.dcid(), &dcid);
    assert_eq!(vn.scid(), &scid);
    let decoded_versions: Vec<u32> = vn.supported_versions().collect();
    assert_eq!(decoded_versions, versions);
  }
}

#[test]
fn retry_packet_ignores_all_16_arbitrary_unused_nibble_values() {
  let dcid = ConnectionId::from_slice(&[0x01, 0x02, 0x03, 0x04]).unwrap();
  let scid = ConnectionId::from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee]).unwrap();
  let token = b"retry-token-octet-payload";
  let tag = [
    0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82, 0x90, 0x58, 0xfb, 0x3f, 0x0f, 0x24, 0x96, 0xba,
  ];

  // RFC 9000 §17.2.5: all 16 values of the 4-bit Unused field (0x00..=0x0f)
  // MUST be ignored on receipt and must not alter decoded Retry fields.
  for unused in 0u8..=0x0f {
    let hdr = RetryHeader::new(dcid, scid, token, tag).with_unused_bits(unused);
    let mut buf = [0u8; 96];
    let n = hdr.encode(&mut buf).unwrap();
    let expected_first = 0xf0 | unused;
    assert_eq!(buf[0], expected_first);

    let (used, pkt) = decode_packet(&buf[..n], dcid.len()).unwrap();
    assert_eq!(used, n);
    let ProtectedPacket::Retry(r) = pkt else {
      panic!("expected ProtectedPacket::Retry for unused={unused:#x}, got {pkt:?}");
    };
    assert_eq!(r.first_byte(), expected_first);
    assert!(r.fixed_bit());
    assert_eq!(r.unused_bits(), unused);
    assert_eq!(r.version(), VERSION_1);
    assert_eq!(r.dcid(), dcid);
    assert_eq!(r.scid(), scid);
    assert_eq!(r.token(), token);
    assert_eq!(r.integrity_tag(), &tag);
    assert_eq!(r.without_tag(), &buf[..n - 16]);
    assert_eq!(r.raw(), &buf[..n]);

    // Datagram iterator yields the identical Retry packet for every unused nibble.
    let mut iter = decode_datagram(&buf[..n], dcid.len());
    let d_pkt = iter.next().expect("one packet").unwrap();
    assert_eq!(d_pkt, ProtectedPacket::Retry(r));
    assert!(iter.next().is_none());
  }
}

// ── Frames (RFC 9000 §12.4, §16, §19) ───────────────────────────────────────

#[test]
fn ack_ecn_raw_wire_counter_order_and_packet_type_permissions() {
  // Distinct ECT(0), ECT(1), and ECN-CE counts so any permutation fails.
  let ecn = EcnCounts::new(11, 222, 33_333).unwrap();
  let ranges = [AckRange::new(8, 10).unwrap(), AckRange::new(1, 3).unwrap()];
  let mut buf = [0u8; 64];
  let n = encode_ack(42, &ranges, Some(ecn), &mut buf).unwrap();

  // Type=0x03 | Largest=10 | Delay=42 | RangeCount=1 | FirstRange=2 (10-8) |
  // Gap=3 (8-3-2) | RangeLen=2 (3-1) | ECT0=11 | ECT1=222 (0x40de) | CE=33333 (0x80008235).
  let expected: &[u8] = &[
    0x03, 10, 42, 1, 2, 3, 2, 11, 0x40, 0xde, 0x80, 0x00, 0x82, 0x35,
  ];
  assert_eq!(&buf[..n], expected);

  let (used, frame) = decode_frame(expected).unwrap();
  assert_eq!(used, expected.len());
  assert_allowed_matrix(&frame, [true, false, true, true]);
  let Frame::Ack(ack) = frame else {
    panic!("expected Frame::Ack");
  };
  assert_eq!(ack.largest_acked(), 10);
  assert_eq!(ack.ack_delay(), 42);
  let got_ranges: Vec<AckRange> = ack.ranges().collect();
  assert_eq!(got_ranges, ranges);
  assert_eq!(ack.ecn(), Some(ecn));
}

#[test]
fn crypto_max_data_len_accounts_for_1_2_4_8_byte_offset_and_length_varints() {
  // Test every offset varint width (1, 2, 4, 8 bytes) with tight rooms around boundaries.
  for offset in [0u64, 63, 64, 16_383, 16_384, 1_073_741_823, 1_073_741_824] {
    let off_len = varint::len_of(offset);
    let min_hdr = 1 + off_len + 1; // type(1) + offset + 1-byte length(0)
    assert_eq!(CryptoFrame::max_data_len(offset, min_hdr - 1), None);
    assert_eq!(CryptoFrame::max_data_len(offset, min_hdr), Some(0));

    // Room around 1->2 (63->64), 2->4 (16383->16384), and 4->8 (2^30 - 1 -> 2^30) length jumps.
    for room in [
      min_hdr + 1,
      min_hdr + 62,
      min_hdr + 63,
      min_hdr + 64,
      min_hdr + 65,
      min_hdr + 16_383,
      min_hdr + 16_384,
      min_hdr + 16_385,
      min_hdr + 16_386,
      min_hdr + 16_387,
      min_hdr + 1_073_741_826,
      min_hdr + 1_073_741_827,
      min_hdr + 1_073_741_828,
      min_hdr + 1_073_741_829,
      min_hdr + 1_073_741_830,
      min_hdr + 1_073_741_831,
      min_hdr + 1_073_741_832,
    ] {
      let cap = CryptoFrame::max_data_len(offset, room).unwrap();
      let encoded_cap = 1 + off_len + varint::len_of(cap as u64) + cap;
      assert!(
        encoded_cap <= room,
        "offset={offset} room={room} cap={cap} encoded={encoded_cap}"
      );
      let next_cap = cap + 1;
      let encoded_next = 1 + off_len + varint::len_of(next_cap as u64) + next_cap;
      assert!(
        encoded_next > room,
        "cap={cap} not maximal for offset={offset} room={room}"
      );
    }

    // Verify an actual CryptoFrame with `cap` bytes encodes into exact `room` for small rooms.
    let room = min_hdr + 65;
    let cap = CryptoFrame::max_data_len(offset, room).unwrap();
    let payload = vec![0x7au8; cap];
    let frame = Frame::Crypto(CryptoFrame::new(offset, &payload).unwrap());
    let mut out = vec![0u8; room];
    let n = frame.encode(&mut out).unwrap();
    assert!(n <= room);
  }
}

#[test]
fn reset_stream_raw_wire_order_non_minimal_varints_and_permissions() {
  let frame = Frame::ResetStream(ResetStreamFrame::new(0x12, 0x0102, 0x4001).unwrap());
  assert_allowed_matrix(&frame, [false, true, false, true]);

  // Type 0x04 | StreamID=0x12 | ErrorCode=0x0102 (0x4102) | FinalSize=0x4001 (0x80004001).
  let expected: &[u8] = &[0x04, 0x12, 0x41, 0x02, 0x80, 0x00, 0x40, 0x01];
  let mut buf = [0u8; 32];
  let n = frame.encode(&mut buf).unwrap();
  assert_eq!(&buf[..n], expected);
  let (used, decoded) = decode_frame(expected).unwrap();
  assert_eq!(used, expected.len());
  assert_eq!(decoded, frame);

  // Non-minimal field varints on decode (2-byte 0x12, 4-byte 0x0102, 8-byte 0x4001).
  let non_minimal: &[u8] = &[
    0x04, 0x40, 0x12, 0x80, 0x00, 0x01, 0x02, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x01,
  ];
  let (used_nm, decoded_nm) = decode_frame(non_minimal).unwrap();
  assert_eq!(used_nm, non_minimal.len());
  assert_eq!(decoded_nm, frame);
}

#[test]
fn stop_sending_raw_wire_order_non_minimal_varints_and_permissions() {
  let frame = Frame::StopSending(StopSendingFrame::new(0x04, 0x0203).unwrap());
  assert_allowed_matrix(&frame, [false, true, false, true]);

  // Type 0x05 | StreamID=0x04 | ErrorCode=0x0203 (0x4203).
  let expected: &[u8] = &[0x05, 0x04, 0x42, 0x03];
  let mut buf = [0u8; 32];
  let n = frame.encode(&mut buf).unwrap();
  assert_eq!(&buf[..n], expected);
  let (used, decoded) = decode_frame(expected).unwrap();
  assert_eq!(used, expected.len());
  assert_eq!(decoded, frame);

  // Non-minimal field varints on decode.
  let non_minimal: &[u8] = &[0x05, 0x40, 0x04, 0x80, 0x00, 0x02, 0x03];
  let (used_nm, decoded_nm) = decode_frame(non_minimal).unwrap();
  assert_eq!(used_nm, non_minimal.len());
  assert_eq!(decoded_nm, frame);
}

#[test]
fn stream_frame_raw_wire_flags_non_zero_offset_len_boundary_and_permissions() {
  // 1. Exhaustive encode and decode of all 8 STREAM type bytes 0x08..=0x0f
  //    (OFF=0x04, LEN=0x02, FIN=0x01), covering every OFF != FIN combination.
  let mut buf = [0u8; 64];
  for has_off in [false, true] {
    for has_len in [false, true] {
      for fin in [false, true] {
        let want_ty = 0x08u8
          | (if has_off { 0x04 } else { 0 })
          | (if has_len { 0x02 } else { 0 })
          | (if fin { 0x01 } else { 0 });
        let offset = if has_off { 0x100u64 } else { 0u64 };
        let payload = b"abc";
        let sf = if has_len {
          StreamFrame::new(0x08, offset, payload, fin).unwrap()
        } else {
          StreamFrame::without_length(0x08, offset, payload, fin).unwrap()
        };
        let frame = Frame::Stream(sf);
        assert_allowed_matrix(&frame, [false, true, false, true]);

        let mut expected = vec![want_ty, 0x08];
        if has_off {
          expected.extend_from_slice(&[0x41, 0x00]); // 0x100 as 2-byte varint
        }
        if has_len {
          expected.push(payload.len() as u8);
        }
        expected.extend_from_slice(payload);

        let n = frame.encode(&mut buf).unwrap();
        assert_eq!(&buf[..n], expected.as_slice(), "type=0x{want_ty:02x}");

        let (used, decoded) = decode_frame(&expected).unwrap();
        assert_eq!(used, expected.len(), "type=0x{want_ty:02x}");
        let Frame::Stream(got) = decoded else {
          panic!("expected Frame::Stream for type=0x{want_ty:02x}");
        };
        assert_eq!(got.stream_id(), 0x08);
        assert_eq!(got.offset(), offset);
        assert_eq!(got.fin(), fin);
        assert_eq!(got.has_length(), has_len);
        assert_eq!(got.data(), payload);
      }
    }
  }

  // 2. LEN=1 leaves a trailing PING (0x01) unconsumed; LEN=0 consumes the remainder.
  let with_len = Frame::Stream(StreamFrame::new(0x08, 0x100, b"abc", true).unwrap());
  let n_wl = with_len.encode(&mut buf).unwrap();
  let mut combined = buf[..n_wl].to_vec();
  combined.push(0x01);
  let frames: Vec<Frame<'_>> = decode_payload(&combined)
    .unwrap()
    .map(|r| r.unwrap())
    .collect();
  assert_eq!(frames, vec![with_len, Frame::Ping]);

  let raw_no_len: &[u8] = &[0x08, 0x04, b'x', b'y', 0x01];
  let (used_nl, dec_nl) = decode_frame(raw_no_len).unwrap();
  assert_eq!(used_nl, raw_no_len.len());
  let Frame::Stream(sf_nl) = dec_nl else {
    panic!("expected Frame::Stream");
  };
  assert_eq!(sf_nl.data(), &[b'x', b'y', 0x01]);
}

#[test]
fn stream_frame_oversized_declared_length_returns_truncated() {
  // STREAM (type 0x0a: LEN=1, OFF=0, FIN=0), stream_id=4, declared length=0x0000cfff (53,247 B)
  // with only 4 trailing payload octets -> must return FrameError::Truncated(_).
  let wire_4b_len: &[u8] = &[0x0a, 0x04, 0x80, 0x00, 0xcf, 0xff, b'a', b'b', b'c', b'd'];
  assert!(matches!(
    decode_frame(wire_4b_len),
    Err(FrameError::Truncated(_))
  ));

  // STREAM (type 0x0e: OFF=1, LEN=1), stream_id=4, offset=1, declared length=0x10_0000_0000
  // (8-byte varint) with 2 trailing octets -> FrameError::Truncated(_).
  let wire_8b_len: &[u8] = &[
    0x0e, 0x04, 0x01, 0xc0, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, b'x', b'y',
  ];
  assert!(matches!(
    decode_frame(wire_8b_len),
    Err(FrameError::Truncated(_))
  ));
}

#[test]
fn max_data_raw_wire_layout_and_permissions() {
  let frame = Frame::MaxData(MaxDataFrame::new(0x0102_0304).unwrap());
  assert_allowed_matrix(&frame, [false, true, false, true]);
  let expected: &[u8] = &[0x10, 0x81, 0x02, 0x03, 0x04];
  let mut buf = [0u8; 16];
  let n = frame.encode(&mut buf).unwrap();
  assert_eq!(&buf[..n], expected);
  let (used, decoded) = decode_frame(expected).unwrap();
  assert_eq!(used, expected.len());
  assert_eq!(decoded, frame);
}

#[test]
fn max_stream_data_raw_wire_order_and_permissions() {
  let frame = Frame::MaxStreamData(MaxStreamDataFrame::new(0x04, 0x1234).unwrap());
  assert_allowed_matrix(&frame, [false, true, false, true]);
  let expected: &[u8] = &[0x11, 0x04, 0x52, 0x34];
  let mut buf = [0u8; 16];
  let n = frame.encode(&mut buf).unwrap();
  assert_eq!(&buf[..n], expected);
  let (used, decoded) = decode_frame(expected).unwrap();
  assert_eq!(used, expected.len());
  assert_eq!(decoded, frame);
}

#[test]
fn max_streams_raw_wire_bidi_0x12_uni_0x13_and_permissions() {
  for (dir, type_byte, limit) in [
    (StreamDir::Bidi, 0x12u8, 100u64),
    (StreamDir::Uni, 0x13u8, 250u64),
  ] {
    let frame = Frame::MaxStreams(MaxStreamsFrame::new(dir, limit).unwrap());
    assert_allowed_matrix(&frame, [false, true, false, true]);
    let mut expected = vec![type_byte];
    let mut tmp = [0u8; 8];
    let wn = varint::encode(limit, &mut tmp).unwrap();
    expected.extend_from_slice(&tmp[..wn]);

    let mut buf = [0u8; 16];
    let n = frame.encode(&mut buf).unwrap();
    assert_eq!(&buf[..n], expected.as_slice());
    let (used, decoded) = decode_frame(&expected).unwrap();
    assert_eq!(used, expected.len());
    let Frame::MaxStreams(ms) = decoded else {
      panic!("expected Frame::MaxStreams");
    };
    assert_eq!(ms.dir(), dir);
    assert_eq!(ms.max_streams(), limit);
  }
}

#[test]
fn data_blocked_raw_wire_layout_and_permissions() {
  let frame = Frame::DataBlocked(DataBlockedFrame::new(0x0506).unwrap());
  assert_allowed_matrix(&frame, [false, true, false, true]);
  let expected: &[u8] = &[0x14, 0x45, 0x06];
  let mut buf = [0u8; 16];
  let n = frame.encode(&mut buf).unwrap();
  assert_eq!(&buf[..n], expected);
  let (used, decoded) = decode_frame(expected).unwrap();
  assert_eq!(used, expected.len());
  assert_eq!(decoded, frame);
}

#[test]
fn stream_data_blocked_raw_wire_order_and_permissions() {
  let frame = Frame::StreamDataBlocked(StreamDataBlockedFrame::new(0x0c, 0x0708).unwrap());
  assert_allowed_matrix(&frame, [false, true, false, true]);
  let expected: &[u8] = &[0x15, 0x0c, 0x47, 0x08];
  let mut buf = [0u8; 16];
  let n = frame.encode(&mut buf).unwrap();
  assert_eq!(&buf[..n], expected);
  let (used, decoded) = decode_frame(expected).unwrap();
  assert_eq!(used, expected.len());
  assert_eq!(decoded, frame);
}

#[test]
fn streams_blocked_raw_wire_bidi_0x16_uni_0x17_and_permissions() {
  for (dir, type_byte, limit) in [
    (StreamDir::Bidi, 0x16u8, 12u64),
    (StreamDir::Uni, 0x17u8, 300u64),
  ] {
    let frame = Frame::StreamsBlocked(StreamsBlockedFrame::new(dir, limit).unwrap());
    assert_allowed_matrix(&frame, [false, true, false, true]);
    let mut expected = vec![type_byte];
    let mut tmp = [0u8; 8];
    let wn = varint::encode(limit, &mut tmp).unwrap();
    expected.extend_from_slice(&tmp[..wn]);

    let mut buf = [0u8; 16];
    let n = frame.encode(&mut buf).unwrap();
    assert_eq!(&buf[..n], expected.as_slice());
    let (used, decoded) = decode_frame(&expected).unwrap();
    assert_eq!(used, expected.len());
    let Frame::StreamsBlocked(sb) = decoded else {
      panic!("expected Frame::StreamsBlocked");
    };
    assert_eq!(sb.dir(), dir);
    assert_eq!(sb.max_streams(), limit);
  }
}

#[test]
fn retire_connection_id_raw_wire_layout_and_permissions() {
  let frame = Frame::RetireConnectionId(RetireConnectionIdFrame::new(0x0105).unwrap());
  assert_allowed_matrix(&frame, [false, true, false, true]);
  let expected: &[u8] = &[0x19, 0x41, 0x05];
  let mut buf = [0u8; 16];
  let n = frame.encode(&mut buf).unwrap();
  assert_eq!(&buf[..n], expected);
  let (used, decoded) = decode_frame(expected).unwrap();
  assert_eq!(used, expected.len());
  assert_eq!(decoded, frame);
}

#[test]
fn path_challenge_raw_wire_layout_and_permissions() {
  let data = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
  let frame = Frame::PathChallenge(PathChallengeFrame::new(data));
  assert_allowed_matrix(&frame, [false, true, false, true]);
  let expected: &[u8] = &[0x1a, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
  let mut buf = [0u8; 16];
  let n = frame.encode(&mut buf).unwrap();
  assert_eq!(&buf[..n], expected);
  let (used, decoded) = decode_frame(expected).unwrap();
  assert_eq!(used, expected.len());
  assert_eq!(decoded, frame);
}

#[test]
fn path_response_raw_wire_layout_and_permissions() {
  let data = [0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10];
  let frame = Frame::PathResponse(PathResponseFrame::new(data));
  assert_allowed_matrix(&frame, [false, false, false, true]);
  let expected: &[u8] = &[0x1b, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10];
  let mut buf = [0u8; 16];
  let n = frame.encode(&mut buf).unwrap();
  assert_eq!(&buf[..n], expected);
  let (used, decoded) = decode_frame(expected).unwrap();
  assert_eq!(used, expected.len());
  assert_eq!(decoded, frame);
}

#[test]
fn connection_close_transport_and_app_raw_wire_non_minimal_and_permissions() {
  // Transport CONNECTION_CLOSE (0x1c): distinct non-zero error_code (0x0a) and frame_type (0x06).
  let tc = Frame::ConnectionClose(ConnectionCloseFrame::transport(0x0a, 0x06, b"bad").unwrap());
  assert_allowed_matrix(&tc, [true, true, true, true]);
  let expected_tc: &[u8] = &[0x1c, 0x0a, 0x06, 0x03, b'b', b'a', b'd'];
  let mut buf = [0u8; 32];
  let n = tc.encode(&mut buf).unwrap();
  assert_eq!(&buf[..n], expected_tc);
  let (used, dec) = decode_frame(expected_tc).unwrap();
  assert_eq!(used, expected_tc.len());
  assert_eq!(dec, tc);

  // Non-minimal field varints on 0x1c decode (2-byte error_code, 2-byte frame_type, 2-byte reason len).
  let non_min_tc: &[u8] = &[0x1c, 0x40, 0x0a, 0x40, 0x06, 0x40, 0x03, b'b', b'a', b'd'];
  let (used_nm, dec_nm) = decode_frame(non_min_tc).unwrap();
  assert_eq!(used_nm, non_min_tc.len());
  assert_eq!(dec_nm, tc);

  // Application CONNECTION_CLOSE (0x1d): no frame_type field; forbidden in Initial and Handshake.
  let ac = Frame::ConnectionClose(ConnectionCloseFrame::application(0x0104, b"bye").unwrap());
  assert_allowed_matrix(&ac, [false, true, false, true]);
  let expected_ac: &[u8] = &[0x1d, 0x41, 0x04, 0x03, b'b', b'y', b'e'];
  let n_ac = ac.encode(&mut buf).unwrap();
  assert_eq!(&buf[..n_ac], expected_ac);
  let (used_ac, dec_ac) = decode_frame(expected_ac).unwrap();
  assert_eq!(used_ac, expected_ac.len());
  assert_eq!(dec_ac, ac);
}

#[test]
fn handshake_done_raw_wire_0x1e_and_permissions() {
  let frame = Frame::HandshakeDone;
  assert_allowed_matrix(&frame, [false, false, false, true]);
  let expected: &[u8] = &[0x1e];
  let mut buf = [0u8; 8];
  let n = frame.encode(&mut buf).unwrap();
  assert_eq!(&buf[..n], expected);
  let (used, decoded) = decode_frame(expected).unwrap();
  assert_eq!(used, 1);
  assert_eq!(decoded, Frame::HandshakeDone);
}
