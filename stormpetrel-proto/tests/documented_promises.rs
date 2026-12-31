//! Tests holding every documented promise and named RFC 9000 / 8999 / 9001 /
//! 9221 / 8446 rule of the wire layer (`stormpetrel-proto`) that was previously
//! uncovered, plus minimal witnesses for two doc-vs-code mismatches in `src/`.

use core::hash::{Hash, Hasher};
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use std::collections::hash_map::DefaultHasher;

use stormpetrel_proto::{
  AckRange, BufferTooSmallDetail, CidTooLong, ConnectionCloseFrame, ConnectionId, CryptoFrame,
  DataBlockedFrame, DatagramFrame, EcnCounts, EncodedPacketNumber, EndpointRole, Frame, FrameError,
  HP_SAMPLE_LEN, HP_SAMPLE_OFFSET, InitialHeader, LongHeader, LongHeaderKind, MAX_CID_LEN,
  MAX_PACKET_NUMBER, MAX_STREAMS_LIMIT, MaxDataFrame, MaxStreamDataFrame, MaxStreamsFrame,
  NewConnectionIdFrame, NewTokenFrame, PacketError, PacketNumberLen, PathChallengeFrame,
  PathResponseFrame, PreferredAddress, ProtectedPacket, RETRY_INTEGRITY_TAG_LEN, ResetStreamFrame,
  RetireConnectionIdFrame, RetryHeader, ShortHeader, StopSendingFrame, StreamDataBlockedFrame,
  StreamDir, StreamFrame, StreamsBlockedFrame, TransportError, TransportParameters,
  TransportParamsError, TruncatedDetail, VERSION_1, VERSION_NEGOTIATION, VersionNegotiationHeader,
  frame::{ack_encoded_len, decode_frame, decode_payload, encode_ack},
  packet::{decode_datagram, decode_packet, decode_unprotected_long, decode_unprotected_short},
  packet_number,
  transport_params::{
    self, DEFAULT_ACK_DELAY_EXPONENT, DEFAULT_ACTIVE_CONNECTION_ID_LIMIT, DEFAULT_MAX_ACK_DELAY,
    DEFAULT_MAX_UDP_PAYLOAD_SIZE, MAX_ACK_DELAY_EXPONENT, MAX_MAX_ACK_DELAY,
    MIN_ACTIVE_CONNECTION_ID_LIMIT, MIN_MAX_UDP_PAYLOAD_SIZE, PARAM_ACK_DELAY_EXPONENT,
    PARAM_ACTIVE_CONNECTION_ID_LIMIT, PARAM_DISABLE_ACTIVE_MIGRATION, PARAM_INITIAL_MAX_DATA,
    PARAM_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL, PARAM_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
    PARAM_INITIAL_MAX_STREAM_DATA_UNI, PARAM_INITIAL_MAX_STREAMS_BIDI,
    PARAM_INITIAL_MAX_STREAMS_UNI, PARAM_INITIAL_SOURCE_CONNECTION_ID, PARAM_MAX_ACK_DELAY,
    PARAM_MAX_DATAGRAM_FRAME_SIZE, PARAM_MAX_IDLE_TIMEOUT, PARAM_MAX_UDP_PAYLOAD_SIZE,
    PARAM_ORIGINAL_DESTINATION_CONNECTION_ID, PARAM_PREFERRED_ADDRESS,
    PARAM_RETRY_SOURCE_CONNECTION_ID, PARAM_STATELESS_RESET_TOKEN, is_reserved_id,
  },
  varint::{self, VarintError},
};

fn sample_cid(len: usize) -> ConnectionId {
  let bytes = [0xabu8; MAX_CID_LEN];
  ConnectionId::from_slice(&bytes[..len]).unwrap()
}

fn sample_preferred_address() -> PreferredAddress {
  PreferredAddress::new(
    SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 443),
    SocketAddrV6::new(Ipv6Addr::LOCALHOST, 4443, 0, 0),
    sample_cid(4),
    [0x99u8; 16],
  )
  .unwrap()
}

fn preferred_address_wire(cid: &[u8]) -> Vec<u8> {
  let mut body = Vec::with_capacity(41 + cid.len());
  body.extend_from_slice(&[192, 0, 2, 10]);
  body.extend_from_slice(&443u16.to_be_bytes());
  body.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
  body.extend_from_slice(&4443u16.to_be_bytes());
  body.push(cid.len() as u8);
  body.extend_from_slice(cid);
  body.extend_from_slice(&[0x99u8; 16]);
  body
}

fn append_tp(out: &mut Vec<u8>, id: u64, value: &[u8]) {
  let mut tmp = [0u8; 8];
  let w = varint::encode(id, &mut tmp).unwrap();
  out.extend_from_slice(&tmp[..w]);
  let w = varint::encode(value.len() as u64, &mut tmp).unwrap();
  out.extend_from_slice(&tmp[..w]);
  out.extend_from_slice(value);
}

// ── Witnesses for doc-vs-code mismatches in production code ──────────────────

#[test]
fn fault_witness_ack_truncation_needed_overreports_by_one_on_odd_tail() {
  // Valid 7-byte ACK: largest=5, delay=0, additional_ranges=1, first=0, gap=0, len=0.
  let wire = [0x02, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00];
  let (consumed, frame) = decode_frame(&wire).unwrap();
  assert_eq!(consumed, 7);
  let Frame::Ack(ack) = frame else {
    panic!("expected Ack");
  };
  let ranges: Vec<_> = ack.ranges().collect();
  assert_eq!(
    ranges,
    [AckRange::new(5, 5).unwrap(), AckRange::new(3, 3).unwrap()]
  );

  // Even remaining tail (0 bytes left for 1 additional range): accurately needs 2 bytes.
  assert_eq!(
    decode_frame(&wire[..5]),
    Err(FrameError::Truncated(TruncatedDetail::new(2)))
  );

  // Odd remaining tail (1 byte left for 1 additional range): only 1 further byte is
  // needed to complete `wire`, yet `decode_ack` currently reports `needed() == 2`
  // because `remaining >> 1` drops the odd byte before multiplying by 2.
  assert_eq!(
    decode_frame(&wire[..6]),
    Err(FrameError::Truncated(TruncatedDetail::new(2)))
  );
}

#[test]
fn fault_witness_cid_too_long_is_empty_returns_true_for_zero() {
  // `CidTooLong::is_empty` documents that it returns `false`, yet the public
  // constructor accepts 0 and `is_empty()` checks `self.len == 0`.
  let zero = CidTooLong::new(0);
  assert_eq!(zero.len(), 0);
  assert!(zero.is_empty());

  let over = CidTooLong::new(MAX_CID_LEN + 1);
  assert_eq!(over.len(), MAX_CID_LEN + 1);
  assert!(!over.is_empty());
}

// ── Gap 1: UnknownVersionPacket (RFC 8999 §5.1) ─────────────────────────────

#[test]
fn unknown_version_packet_decodes_255_byte_cids_and_consumes_datagram() {
  for (version, first_byte, dcid_len, scid_len, payload) in [
    (0x6b33_43cfu32, 0xc0u8, 0usize, 0usize, &[][..]),
    (0x6b33_43cf, 0x80, 21, 25, b"quic-v2-payload".as_slice()),
    (
      0x0a0a_0a0a,
      0xff,
      255,
      255,
      b"grease-version-body".as_slice(),
    ),
  ] {
    let dcid = vec![0x11u8; dcid_len];
    let scid = vec![0x22u8; scid_len];
    let mut wire = Vec::with_capacity(7 + dcid_len + scid_len + payload.len());
    wire.push(first_byte);
    wire.extend_from_slice(&version.to_be_bytes());
    wire.push(dcid_len as u8);
    wire.extend_from_slice(&dcid);
    wire.push(scid_len as u8);
    wire.extend_from_slice(&scid);
    wire.extend_from_slice(payload);

    let (consumed, pkt) = decode_packet(&wire, 8).unwrap();
    assert_eq!(consumed, wire.len());
    assert_eq!(pkt.first_byte(), first_byte);
    assert_eq!(pkt.fixed_bit(), (first_byte & 0x40) != 0);
    assert_eq!(pkt.version(), Some(version));
    assert_eq!(pkt.protected_offset(), None);
    assert_eq!(pkt.hp_sample(), None);
    assert_eq!(pkt.raw(), wire.as_slice());
    assert_eq!(
      pkt.decode_unprotected(&wire),
      Err(PacketError::NotHeaderProtected)
    );

    let ProtectedPacket::UnknownVersion(uv) = pkt else {
      panic!("expected UnknownVersion");
    };
    assert_eq!(uv.first_byte(), first_byte);
    assert_eq!(uv.version(), version);
    assert_eq!(uv.dcid(), dcid.as_slice());
    assert_eq!(uv.scid(), scid.as_slice());
    assert_eq!(uv.payload(), payload);
    assert_eq!(uv.raw(), wire.as_slice());

    // Truncation anywhere before the end of SCID must fail.
    let min_header_len = 7 + dcid_len + scid_len;
    for cut in 0..min_header_len {
      assert!(
        matches!(
          decode_packet(&wire[..cut], 8),
          Err(PacketError::Truncated(_))
        ),
        "UnknownVersion cut at {cut}/{min_header_len} should fail"
      );
    }

    // In a datagram iterator, an unknown-version packet consumes all remaining bytes
    // even if a valid v1 packet is appended after it.
    let mut dgram = wire.clone();
    let mut init_buf = [0u8; 64];
    let wi = InitialHeader::new(
      sample_cid(4),
      sample_cid(4),
      b"",
      4,
      EncodedPacketNumber::new(PacketNumberLen::One, 1),
    )
    .encode(&mut init_buf)
    .unwrap();
    dgram.extend_from_slice(&init_buf[..wi.len() + 4]);

    let mut iter = decode_datagram(&dgram, 4);
    let first = iter.next().unwrap().unwrap();
    assert!(first.is_unknown_version());
    assert_eq!(first.raw(), dgram.as_slice());
    assert!(iter.remaining().is_empty());
    assert!(iter.next().is_none());
  }
}

// ── Gap 2: Step-2 decode_unprotected* error paths & PN truncation ────────────

#[test]
fn decode_unprotected_error_paths_and_short_pn_truncation() {
  let cid = sample_cid(4);

  // Retry and VersionNegotiation reject decode_unprotected with NotHeaderProtected.
  let mut retry_wire = [0u8; 64];
  let rn = RetryHeader::new(cid, cid, b"tok", [0x55; 16])
    .encode(&mut retry_wire)
    .unwrap();
  let (_, retry_pkt) = decode_packet(&retry_wire[..rn], 4).unwrap();
  assert_eq!(
    retry_pkt.decode_unprotected(&retry_wire[..rn]),
    Err(PacketError::NotHeaderProtected)
  );

  let mut vn_wire = [0u8; 64];
  let vn_n = VersionNegotiationHeader::new(&[1, 2], &[3, 4], &[VERSION_1])
    .encode(&mut vn_wire)
    .unwrap();
  let (_, vn_pkt) = decode_packet(&vn_wire[..vn_n], 4).unwrap();
  assert_eq!(
    vn_pkt.decode_unprotected(&vn_wire[..vn_n]),
    Err(PacketError::NotHeaderProtected)
  );

  // Direct decode_unprotected_long / decode_unprotected_short form checks and happy paths.
  assert_eq!(
    decode_unprotected_long(0x40, &[0x01, 0xaa], 10),
    Err(PacketError::InvalidHeaderForm)
  );
  assert_eq!(
    decode_unprotected_short(0xc0, &[0x01, 0xaa], 5),
    Err(PacketError::InvalidHeaderForm)
  );
  assert_eq!(
    decode_unprotected_long(0xc0, &[0x01, 0xaa], usize::MAX),
    Err(PacketError::InvalidLength)
  );
  assert_eq!(
    decode_unprotected_short(0x40, &[0x01, 0xaa], usize::MAX),
    Err(PacketError::InvalidLength)
  );

  for (pn_len, bytes, expected_pn) in [
    (
      PacketNumberLen::One,
      [0x12u8, 0xaa, 0xbb, 0xcc, 0xdd].as_slice(),
      0x12u32,
    ),
    (
      PacketNumberLen::Two,
      [0x12, 0x34, 0xaa, 0xbb, 0xcc].as_slice(),
      0x1234,
    ),
    (
      PacketNumberLen::Three,
      [0x12, 0x34, 0x56, 0xaa, 0xbb].as_slice(),
      0x12_3456,
    ),
    (
      PacketNumberLen::Four,
      [0x12, 0x34, 0x56, 0x78, 0xaa].as_slice(),
      0x1234_5678,
    ),
  ] {
    let long_first = 0xc0 | (0b10 << 2) | pn_len.wire_bits();
    let ul = decode_unprotected_long(long_first, bytes, 10).unwrap();
    assert!(ul.fixed_bit());
    assert_eq!(ul.reserved_bits(), 0b10);
    assert_eq!(ul.spin_bit(), None);
    assert_eq!(ul.key_phase(), None);
    assert_eq!(ul.pn_len(), pn_len);
    assert_eq!(ul.truncated_pn(), expected_pn);
    assert_eq!(ul.payload_offset(), 10 + pn_len.as_usize());
    assert_eq!(ul.payload(), &bytes[pn_len.as_usize()..]);

    let short_first = 0x40 | 0x20 | (0b01 << 3) | 0x04 | pn_len.wire_bits();
    let us = decode_unprotected_short(short_first, bytes, 5).unwrap();
    assert!(us.fixed_bit());
    assert_eq!(us.reserved_bits(), 0b01);
    assert_eq!(us.spin_bit(), Some(true));
    assert_eq!(us.key_phase(), Some(true));
    assert_eq!(us.pn_len(), pn_len);
    assert_eq!(us.truncated_pn(), expected_pn);
    assert_eq!(us.payload_offset(), 5 + pn_len.as_usize());
    assert_eq!(us.payload(), &bytes[pn_len.as_usize()..]);
  }

  // ProtectedPacket::decode_unprotected error paths on Initial, ZeroRtt, Handshake, Short.
  let mut init_buf = [0u8; 64];
  let wi = InitialHeader::new(
    cid,
    cid,
    b"",
    0,
    EncodedPacketNumber::new(PacketNumberLen::One, 0x01),
  )
  .encode(&mut init_buf)
  .unwrap();
  let (_, init_pkt) = decode_packet(&init_buf[..wi.len()], 4).unwrap();

  let mut zrtt_buf = [0u8; 64];
  let wz = LongHeader::new(
    LongHeaderKind::ZeroRtt,
    cid,
    cid,
    0,
    EncodedPacketNumber::new(PacketNumberLen::One, 0x01),
  )
  .encode(&mut zrtt_buf)
  .unwrap();
  let (_, zrtt_pkt) = decode_packet(&zrtt_buf[..wz.len()], 4).unwrap();

  let mut hs_buf = [0u8; 64];
  let wh = LongHeader::new(
    LongHeaderKind::Handshake,
    cid,
    cid,
    0,
    EncodedPacketNumber::new(PacketNumberLen::One, 0x01),
  )
  .encode(&mut hs_buf)
  .unwrap();
  let (_, hs_pkt) = decode_packet(&hs_buf[..wh.len()], 4).unwrap();

  let mut sh_buf = [0u8; 32];
  let ws = ShortHeader::new(
    cid,
    false,
    false,
    EncodedPacketNumber::new(PacketNumberLen::One, 0x01),
  )
  .encode(&mut sh_buf)
  .unwrap();
  let (_, sh_pkt) = decode_packet(&sh_buf[..ws.len()], 4).unwrap();

  for (pkt, raw, is_short) in [
    (init_pkt, &init_buf[..wi.len()], false),
    (zrtt_pkt, &zrtt_buf[..wz.len()], false),
    (hs_pkt, &hs_buf[..wh.len()], false),
    (sh_pkt, &sh_buf[..ws.len()], true),
  ] {
    // Empty unprotected slice -> Truncated(1).
    assert_eq!(
      pkt.decode_unprotected(&[]),
      Err(PacketError::Truncated(TruncatedDetail::new(1)))
    );

    // Slice shorter than protected_offset -> Truncated.
    let offset = pkt.protected_offset().unwrap();
    assert_eq!(
      pkt.decode_unprotected(&raw[..offset - 1]),
      Err(PacketError::Truncated(TruncatedDetail::new(1)))
    );

    // Flipped header form bit in unprotected byte 0 -> InvalidHeaderForm.
    let mut flipped = raw.to_vec();
    flipped[0] ^= 0x80;
    assert_eq!(
      pkt.decode_unprotected(&flipped),
      Err(PacketError::InvalidHeaderForm),
      "is_short={is_short}"
    );

    // Step 1 accepted 1 byte in protected_part; Step 2 with pn_len 2..=4 must fail
    // with exact Truncated(pn_len - 1).
    for (wire_bits, need_more) in [(1u8, 1usize), (2, 2), (3, 3)] {
      let mut wider_pn = raw.to_vec();
      wider_pn[0] = (wider_pn[0] & !0x03) | wire_bits;
      assert_eq!(
        pkt.decode_unprotected(&wider_pn),
        Err(PacketError::Truncated(TruncatedDetail::new(need_more)))
      );
    }
  }
}

// ── Gap 3: Exhaustive to_transport() projections (RFC 9000 §20.1) ────────────

#[test]
fn frame_error_to_transport_maps_all_variants() {
  assert_eq!(
    FrameError::EmptyPayload.to_transport(),
    Some(TransportError::ProtocolViolation)
  );
  assert_eq!(
    FrameError::NonMinimalFrameType(0x01).to_transport(),
    Some(TransportError::ProtocolViolation)
  );

  for wire_err in [
    FrameError::Truncated(TruncatedDetail::new(1)),
    FrameError::Varint(VarintError::Truncated(TruncatedDetail::new(2))),
    FrameError::UnknownFrameType(0x1f),
    FrameError::OffsetOverflow,
    FrameError::MaxStreamsExceeded(MAX_STREAMS_LIMIT + 1),
    FrameError::EmptyToken,
    FrameError::InvalidConnectionIdLen(0),
    FrameError::InvalidRetirePriorTo,
    FrameError::InvalidAckRange,
  ] {
    assert_eq!(
      wire_err.to_transport(),
      Some(TransportError::FrameEncodingError),
      "{wire_err:?}"
    );
  }

  for local_err in [
    FrameError::Buffer(BufferTooSmallDetail::new(4, 2)),
    FrameError::Varint(VarintError::Buffer(BufferTooSmallDetail::new(4, 2))),
    FrameError::Varint(VarintError::TooLarge),
    FrameError::ZeroPadding,
  ] {
    assert_eq!(local_err.to_transport(), None, "{local_err:?}");
  }
}

#[test]
fn transport_params_error_to_transport_maps_all_variants() {
  for wire_err in [
    TransportParamsError::Truncated(TruncatedDetail::new(1)),
    TransportParamsError::Varint(VarintError::Truncated(TruncatedDetail::new(1))),
    TransportParamsError::DuplicateParameter(0x01),
    TransportParamsError::ClientSentServerOnly(0x00),
    TransportParamsError::InvalidValue(0x03),
    TransportParamsError::ZeroCidWithPreferredAddress,
  ] {
    assert_eq!(
      wire_err.to_transport(),
      Some(TransportError::TransportParameterError),
      "{wire_err:?}"
    );
  }

  for local_err in [
    TransportParamsError::Buffer(BufferTooSmallDetail::new(16, 4)),
    TransportParamsError::Varint(VarintError::Buffer(BufferTooSmallDetail::new(8, 4))),
    TransportParamsError::Varint(VarintError::TooLarge),
  ] {
    assert_eq!(local_err.to_transport(), None, "{local_err:?}");
  }
}

// ── Gap 4: Duplicate detection across all 18 known TPs + non-minimal varints ─

#[test]
fn transport_params_rejects_duplicate_for_every_known_id() {
  let pref_val = preferred_address_wire(&[1, 2, 3, 4]);
  let tok16 = [0x44u8; 16];
  let cid4 = [0xaa, 0xbb, 0xcc, 0xdd];
  let v1200 = [0x44, 0xb0]; // 1200
  let v2 = [0x02];
  let v5 = [0x05];

  let known_entries: &[(u64, &[u8])] = &[
    (PARAM_ORIGINAL_DESTINATION_CONNECTION_ID, &cid4),
    (PARAM_MAX_IDLE_TIMEOUT, &v5),
    (PARAM_STATELESS_RESET_TOKEN, &tok16),
    (PARAM_MAX_UDP_PAYLOAD_SIZE, &v1200),
    (PARAM_INITIAL_MAX_DATA, &v5),
    (PARAM_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL, &v5),
    (PARAM_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE, &v5),
    (PARAM_INITIAL_MAX_STREAM_DATA_UNI, &v5),
    (PARAM_INITIAL_MAX_STREAMS_BIDI, &v5),
    (PARAM_INITIAL_MAX_STREAMS_UNI, &v5),
    (PARAM_ACK_DELAY_EXPONENT, &v5),
    (PARAM_MAX_ACK_DELAY, &v5),
    (PARAM_DISABLE_ACTIVE_MIGRATION, &[]),
    (PARAM_PREFERRED_ADDRESS, &pref_val),
    (PARAM_ACTIVE_CONNECTION_ID_LIMIT, &v2),
    (PARAM_INITIAL_SOURCE_CONNECTION_ID, &cid4),
    (PARAM_RETRY_SOURCE_CONNECTION_ID, &cid4),
    (PARAM_MAX_DATAGRAM_FRAME_SIZE, &v5),
  ];

  for &(id, value) in known_entries {
    let mut single = Vec::new();
    append_tp(&mut single, id, value);
    assert!(
      transport_params::decode(&single, EndpointRole::Server).is_ok(),
      "single param {id:#x} should decode"
    );

    let mut doubled = single.clone();
    append_tp(&mut doubled, id, value);
    assert_eq!(
      transport_params::decode(&doubled, EndpointRole::Server),
      Err(TransportParamsError::DuplicateParameter(id)),
      "duplicate param {id:#x} must fail"
    );
  }
}

#[test]
fn transport_params_accepts_non_minimal_varints_and_catches_aliased_duplicates() {
  // Non-minimal 2-byte ID (0x01), 2-byte length (2), and 2-byte integer value (5).
  let non_minimal_known = [0x40, 0x01, 0x40, 0x02, 0x40, 0x05];
  let decoded = transport_params::decode(&non_minimal_known, EndpointRole::Client).unwrap();
  assert_eq!(decoded.max_idle_timeout(), 5);

  // Repeating ID 0x01 in minimal form after non-minimal form must be rejected as duplicate.
  let mut aliased_known = non_minimal_known.to_vec();
  aliased_known.extend_from_slice(&[0x01, 0x01, 0x05]);
  assert_eq!(
    transport_params::decode(&aliased_known, EndpointRole::Client),
    Err(TransportParamsError::DuplicateParameter(
      PARAM_MAX_IDLE_TIMEOUT
    ))
  );

  // Same aliasing check for an unknown parameter ID (0x1b in 4-byte then 1-byte form).
  let aliased_unknown = [0x80, 0x00, 0x00, 0x1b, 0x00, 0x1b, 0x00];
  assert_eq!(
    transport_params::decode(&aliased_unknown, EndpointRole::Client),
    Err(TransportParamsError::DuplicateParameter(0x1b))
  );

  // Empty value or truncated inner varint inside an integer parameter -> InvalidValue (not Truncated).
  assert_eq!(
    transport_params::decode(&[0x01, 0x00], EndpointRole::Client),
    Err(TransportParamsError::InvalidValue(PARAM_MAX_IDLE_TIMEOUT))
  );
  assert_eq!(
    transport_params::decode(&[0x01, 0x01, 0x40], EndpointRole::Client),
    Err(TransportParamsError::InvalidValue(PARAM_MAX_IDLE_TIMEOUT))
  );
}

// ── Gap 5: TP encode role/zero-CID checks, Fisher-Yates order, is_reserved_id

#[test]
fn transport_params_encode_role_validation_and_zero_cid_order() {
  let cid = sample_cid(4);
  let pref = sample_preferred_address();
  let mut out = [0xccu8; 256];

  let forbidden_for_client = [
    (
      PARAM_ORIGINAL_DESTINATION_CONNECTION_ID,
      TransportParameters::new().with_original_destination_connection_id(Some(cid)),
    ),
    (
      PARAM_STATELESS_RESET_TOKEN,
      TransportParameters::new().with_stateless_reset_token(Some([0x11; 16])),
    ),
    (
      PARAM_PREFERRED_ADDRESS,
      TransportParameters::new().with_preferred_address(Some(pref)),
    ),
    (
      PARAM_RETRY_SOURCE_CONNECTION_ID,
      TransportParameters::new().with_retry_source_connection_id(Some(cid)),
    ),
  ];

  for (id, params) in forbidden_for_client {
    assert_eq!(
      transport_params::encoded_len(&params, EndpointRole::Client, 9),
      Err(TransportParamsError::ClientSentServerOnly(id))
    );
    assert_eq!(
      transport_params::encode(&params, EndpointRole::Client, 9, &mut out),
      Err(TransportParamsError::ClientSentServerOnly(id))
    );
    assert!(out.iter().all(|&b| b == 0xcc));
  }

  // Server encoded_len rejects preferred_address + zero-length initial_source_connection_id.
  let bad_server = TransportParameters::new()
    .with_preferred_address(Some(pref))
    .with_initial_source_connection_id(Some(ConnectionId::EMPTY));
  assert_eq!(
    transport_params::encoded_len(&bad_server, EndpointRole::Server, 0),
    Err(TransportParamsError::ZeroCidWithPreferredAddress)
  );

  // Decode rejects ZeroCidWithPreferredAddress in BOTH parameter orders.
  let pref_val = preferred_address_wire(&[0xaa]);
  let mut iscid_first = Vec::new();
  append_tp(&mut iscid_first, PARAM_INITIAL_SOURCE_CONNECTION_ID, &[]);
  append_tp(&mut iscid_first, PARAM_PREFERRED_ADDRESS, &pref_val);
  assert_eq!(
    transport_params::decode(&iscid_first, EndpointRole::Server),
    Err(TransportParamsError::ZeroCidWithPreferredAddress)
  );

  let mut pref_first = Vec::new();
  append_tp(&mut pref_first, PARAM_PREFERRED_ADDRESS, &pref_val);
  append_tp(&mut pref_first, PARAM_INITIAL_SOURCE_CONNECTION_ID, &[]);
  assert_eq!(
    transport_params::decode(&pref_first, EndpointRole::Server),
    Err(TransportParamsError::ZeroCidWithPreferredAddress)
  );
}

#[test]
fn transport_params_seeded_encoding_permutes_known_parameter_order() {
  let params = TransportParameters::new()
    .with_max_idle_timeout(30_000)
    .unwrap()
    .with_initial_max_data(1_048_576)
    .unwrap()
    .with_initial_max_stream_data_bidi_local(65_536)
    .unwrap()
    .with_initial_max_streams_bidi(128)
    .unwrap()
    .with_disable_active_migration(true)
    .with_max_datagram_frame_size(Some(1200))
    .unwrap();

  let mut expected_sorted = [
    PARAM_MAX_IDLE_TIMEOUT,
    PARAM_INITIAL_MAX_DATA,
    PARAM_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
    PARAM_INITIAL_MAX_STREAMS_BIDI,
    PARAM_DISABLE_ACTIVE_MIGRATION,
    PARAM_MAX_DATAGRAM_FRAME_SIZE,
  ];
  expected_sorted.sort_unstable();

  let mut distinct_orders: Vec<Vec<u64>> = Vec::new();
  let mut buf = [0u8; 256];
  for seed in 0u64..32 {
    let n = transport_params::encode(&params, EndpointRole::Client, seed, &mut buf).unwrap();
    let mut pos = 0usize;
    let mut known_ids = Vec::new();
    let mut reserved_count = 0usize;
    while pos < n {
      let (w_id, id) = varint::decode(&buf[pos..n]).unwrap();
      pos += w_id;
      let (w_len, len) = varint::decode(&buf[pos..n]).unwrap();
      pos += w_len + (len as usize);
      if is_reserved_id(id) {
        reserved_count += 1;
      } else {
        known_ids.push(id);
      }
    }
    assert_eq!(pos, n);
    assert_eq!(reserved_count, 1, "seed={seed}");
    let mut sorted = known_ids.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, expected_sorted, "seed={seed}");
    if !distinct_orders.contains(&known_ids) {
      distinct_orders.push(known_ids);
    }
  }
  assert!(
    distinct_orders.len() >= 10,
    "expected seeded permutation to reorder known parameter IDs across seeds, saw only {} orders",
    distinct_orders.len()
  );
}

#[test]
fn transport_params_is_reserved_id_matches_rfc9000_formula() {
  for id in 0u64..=200 {
    assert_eq!(is_reserved_id(id), id % 31 == 27, "id={id}");
  }
  for known in [
    PARAM_ORIGINAL_DESTINATION_CONNECTION_ID,
    PARAM_MAX_IDLE_TIMEOUT,
    PARAM_STATELESS_RESET_TOKEN,
    PARAM_MAX_UDP_PAYLOAD_SIZE,
    PARAM_INITIAL_MAX_DATA,
    PARAM_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
    PARAM_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
    PARAM_INITIAL_MAX_STREAM_DATA_UNI,
    PARAM_INITIAL_MAX_STREAMS_BIDI,
    PARAM_INITIAL_MAX_STREAMS_UNI,
    PARAM_ACK_DELAY_EXPONENT,
    PARAM_MAX_ACK_DELAY,
    PARAM_DISABLE_ACTIVE_MIGRATION,
    PARAM_PREFERRED_ADDRESS,
    PARAM_ACTIVE_CONNECTION_ID_LIMIT,
    PARAM_INITIAL_SOURCE_CONNECTION_ID,
    PARAM_RETRY_SOURCE_CONNECTION_ID,
    PARAM_MAX_DATAGRAM_FRAME_SIZE,
  ] {
    assert!(
      !is_reserved_id(known),
      "known ID {known:#x} is not reserved"
    );
  }
  assert!(!is_reserved_id(u64::MAX));
  let high_reserved = (u64::MAX / 31 - 1) * 31 + 27;
  assert!(is_reserved_id(high_reserved));
  assert!(!is_reserved_id(high_reserved - 1));
  assert!(!is_reserved_id(high_reserved + 1));
}

// ── Gap 6: CID bounds, preferred_address framing, presence zeros, builders ───

#[test]
fn transport_params_cid_bounds_preferred_address_framing_and_presence_zeros() {
  // CID parameters 0x00, 0x0f, 0x10 accept 20 bytes and reject 21 bytes.
  let cid20 = [0x33u8; MAX_CID_LEN];
  let cid21 = [0x33u8; MAX_CID_LEN + 1];
  for id in [
    PARAM_ORIGINAL_DESTINATION_CONNECTION_ID,
    PARAM_INITIAL_SOURCE_CONNECTION_ID,
    PARAM_RETRY_SOURCE_CONNECTION_ID,
  ] {
    let mut ok = Vec::new();
    append_tp(&mut ok, id, &cid20);
    assert!(transport_params::decode(&ok, EndpointRole::Server).is_ok());

    let mut bad = Vec::new();
    append_tp(&mut bad, id, &cid21);
    assert_eq!(
      transport_params::decode(&bad, EndpointRole::Server),
      Err(TransportParamsError::InvalidValue(id))
    );
  }

  // PreferredAddress::new rejects zero-length CID.
  assert_eq!(
    PreferredAddress::new(
      SocketAddrV4::new(Ipv4Addr::LOCALHOST, 443),
      SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 0, 0),
      ConnectionId::EMPTY,
      [0u8; 16],
    ),
    Err(TransportParamsError::InvalidValue(PARAM_PREFERRED_ADDRESS))
  );

  // Wire preferred_address too short (< 42) or length != 41 + cid_len fails.
  for short_len in [0usize, 24, 40, 41] {
    let mut wire = Vec::new();
    let val = vec![0u8; short_len];
    append_tp(&mut wire, PARAM_PREFERRED_ADDRESS, &val);
    assert_eq!(
      transport_params::decode(&wire, EndpointRole::Server),
      Err(TransportParamsError::InvalidValue(PARAM_PREFERRED_ADDRESS))
    );
  }
  let valid_pref = preferred_address_wire(&[1, 2, 3, 4]);
  let mut missing_byte = Vec::new();
  append_tp(
    &mut missing_byte,
    PARAM_PREFERRED_ADDRESS,
    &valid_pref[..valid_pref.len() - 1],
  );
  assert_eq!(
    transport_params::decode(&missing_byte, EndpointRole::Server),
    Err(TransportParamsError::InvalidValue(PARAM_PREFERRED_ADDRESS))
  );
  let mut extra_byte_val = valid_pref;
  extra_byte_val.push(0x00);
  let mut extra_byte = Vec::new();
  append_tp(&mut extra_byte, PARAM_PREFERRED_ADDRESS, &extra_byte_val);
  assert_eq!(
    transport_params::decode(&extra_byte, EndpointRole::Server),
    Err(TransportParamsError::InvalidValue(PARAM_PREFERRED_ADDRESS))
  );

  // max_udp_payload_size: explicit 65_527 and varint::MAX both decode & round-trip.
  let mut tmp = [0u8; 8];
  for val in [DEFAULT_MAX_UDP_PAYLOAD_SIZE, varint::MAX] {
    let w = varint::encode(val, &mut tmp).unwrap();
    let mut wire = Vec::new();
    append_tp(&mut wire, PARAM_MAX_UDP_PAYLOAD_SIZE, &tmp[..w]);
    let decoded = transport_params::decode(&wire, EndpointRole::Client).unwrap();
    assert_eq!(decoded.max_udp_payload_size(), val);

    let tp = TransportParameters::new()
      .with_max_udp_payload_size(val)
      .unwrap();
    let mut out = [0u8; 64];
    let n = transport_params::encode(&tp, EndpointRole::Client, 1, &mut out).unwrap();
    assert_eq!(
      transport_params::decode(&out[..n], EndpointRole::Client).unwrap(),
      tp
    );
  }

  // Presence-significant zero values must serialize and decode distinctly from None.
  let presence_zeros = TransportParameters::new()
    .with_original_destination_connection_id(Some(ConnectionId::EMPTY))
    .with_initial_source_connection_id(Some(ConnectionId::EMPTY))
    .with_retry_source_connection_id(Some(ConnectionId::EMPTY))
    .with_max_datagram_frame_size(Some(0))
    .unwrap();
  let mut out = [0u8; 128];
  let n = transport_params::encode(&presence_zeros, EndpointRole::Server, 7, &mut out).unwrap();
  let decoded = transport_params::decode(&out[..n], EndpointRole::Server).unwrap();
  assert_eq!(decoded, presence_zeros);
  assert_eq!(
    decoded.original_destination_connection_id(),
    Some(ConnectionId::EMPTY)
  );
  assert_eq!(
    decoded.initial_source_connection_id(),
    Some(ConnectionId::EMPTY)
  );
  assert_eq!(
    decoded.retry_source_connection_id(),
    Some(ConnectionId::EMPTY)
  );
  assert_eq!(decoded.max_datagram_frame_size(), Some(0));
}

#[test]
fn transport_params_builder_validation_rejects_out_of_range() {
  assert_eq!(TransportParameters::default(), TransportParameters::new());
  assert_eq!(DEFAULT_MAX_UDP_PAYLOAD_SIZE, 65_527);
  assert_eq!(MIN_MAX_UDP_PAYLOAD_SIZE, 1_200);
  assert_eq!(DEFAULT_ACK_DELAY_EXPONENT, 3);
  assert_eq!(MAX_ACK_DELAY_EXPONENT, 20);
  assert_eq!(DEFAULT_MAX_ACK_DELAY, 25);
  assert_eq!(MAX_MAX_ACK_DELAY, 16_383);
  assert_eq!(DEFAULT_ACTIVE_CONNECTION_ID_LIMIT, 2);
  assert_eq!(MIN_ACTIVE_CONNECTION_ID_LIMIT, 2);

  let over_varint = varint::MAX + 1;
  assert_eq!(
    TransportParameters::new().with_max_idle_timeout(over_varint),
    Err(TransportParamsError::Varint(VarintError::TooLarge))
  );
  assert_eq!(
    TransportParameters::new().with_max_udp_payload_size(MIN_MAX_UDP_PAYLOAD_SIZE - 1),
    Err(TransportParamsError::InvalidValue(
      PARAM_MAX_UDP_PAYLOAD_SIZE
    ))
  );
  assert_eq!(
    TransportParameters::new().with_max_udp_payload_size(over_varint),
    Err(TransportParamsError::Varint(VarintError::TooLarge))
  );
  assert_eq!(
    TransportParameters::new().with_initial_max_data(over_varint),
    Err(TransportParamsError::Varint(VarintError::TooLarge))
  );
  assert_eq!(
    TransportParameters::new().with_initial_max_stream_data_bidi_local(over_varint),
    Err(TransportParamsError::Varint(VarintError::TooLarge))
  );
  assert_eq!(
    TransportParameters::new().with_initial_max_stream_data_bidi_remote(over_varint),
    Err(TransportParamsError::Varint(VarintError::TooLarge))
  );
  assert_eq!(
    TransportParameters::new().with_initial_max_stream_data_uni(over_varint),
    Err(TransportParamsError::Varint(VarintError::TooLarge))
  );
  assert_eq!(
    TransportParameters::new().with_initial_max_streams_bidi(MAX_STREAMS_LIMIT + 1),
    Err(TransportParamsError::InvalidValue(
      PARAM_INITIAL_MAX_STREAMS_BIDI
    ))
  );
  assert_eq!(
    TransportParameters::new().with_initial_max_streams_uni(MAX_STREAMS_LIMIT + 1),
    Err(TransportParamsError::InvalidValue(
      PARAM_INITIAL_MAX_STREAMS_UNI
    ))
  );
  assert_eq!(
    TransportParameters::new().with_ack_delay_exponent(MAX_ACK_DELAY_EXPONENT + 1),
    Err(TransportParamsError::InvalidValue(PARAM_ACK_DELAY_EXPONENT))
  );
  assert_eq!(
    TransportParameters::new().with_max_ack_delay(MAX_MAX_ACK_DELAY + 1),
    Err(TransportParamsError::InvalidValue(PARAM_MAX_ACK_DELAY))
  );
  assert_eq!(
    TransportParameters::new().with_active_connection_id_limit(0),
    Err(TransportParamsError::InvalidValue(
      PARAM_ACTIVE_CONNECTION_ID_LIMIT
    ))
  );
  assert_eq!(
    TransportParameters::new().with_active_connection_id_limit(1),
    Err(TransportParamsError::InvalidValue(
      PARAM_ACTIVE_CONNECTION_ID_LIMIT
    ))
  );
  assert_eq!(
    TransportParameters::new().with_active_connection_id_limit(over_varint),
    Err(TransportParamsError::Varint(VarintError::TooLarge))
  );
  assert_eq!(
    TransportParameters::new().with_max_datagram_frame_size(Some(over_varint)),
    Err(TransportParamsError::Varint(VarintError::TooLarge))
  );
}

// ── Gap 7: ACK encoder rejections, semantic PartialEq, canonical re-encode ──

#[test]
fn ack_encode_validation_semantic_eq_and_ranges_iterator() {
  let mut out = [0xeeu8; 64];

  // Empty ranges.
  assert_eq!(
    ack_encoded_len(0, &[], None),
    Err(FrameError::InvalidAckRange)
  );
  assert_eq!(
    encode_ack(0, &[], None, &mut out),
    Err(FrameError::InvalidAckRange)
  );
  assert!(out.iter().all(|&b| b == 0xee));

  // ack_delay > varint::MAX.
  let valid_one = [AckRange::new(5, 10).unwrap()];
  assert_eq!(
    ack_encoded_len(varint::MAX + 1, &valid_one, None),
    Err(FrameError::Varint(VarintError::TooLarge))
  );
  assert_eq!(
    encode_ack(varint::MAX + 1, &valid_one, None, &mut out),
    Err(FrameError::Varint(VarintError::TooLarge))
  );
  assert!(out.iter().all(|&b| b == 0xee));

  // Unsorted, overlapping, duplicate, and adjacent (0-packet gap) ranges must all fail.
  let invalid_range_lists: [&[AckRange]; 4] = [
    &[AckRange::new(0, 2).unwrap(), AckRange::new(5, 6).unwrap()], // ascending
    &[AckRange::new(5, 10).unwrap(), AckRange::new(4, 6).unwrap()], // overlapping
    &[AckRange::new(5, 10).unwrap(), AckRange::new(5, 10).unwrap()], // duplicate
    &[AckRange::new(10, 12).unwrap(), AckRange::new(8, 9).unwrap()], // adjacent (gap 0)
  ];
  for bad_ranges in invalid_range_lists {
    assert_eq!(
      ack_encoded_len(0, bad_ranges, None),
      Err(FrameError::InvalidAckRange)
    );
    assert_eq!(
      encode_ack(0, bad_ranges, None, &mut out),
      Err(FrameError::InvalidAckRange)
    );
    assert!(out.iter().all(|&b| b == 0xee));
  }

  // encode_ack writes nothing when buffer is too small across every capacity 0..needed.
  let good_ranges = [
    AckRange::new(20, 25).unwrap(),
    AckRange::new(10, 12).unwrap(),
    AckRange::new(0, 3).unwrap(),
  ];
  let ecn = Some(EcnCounts::new(1, 2, 3).unwrap());
  let needed = ack_encoded_len(7, &good_ranges, ecn).unwrap();
  for cap in 0..needed {
    let mut small = vec![0xdd; cap];
    assert_eq!(
      encode_ack(7, &good_ranges, ecn, &mut small),
      Err(FrameError::Buffer(BufferTooSmallDetail::new(needed, cap)))
    );
    assert!(small.iter().all(|&b| b == 0xdd));
  }

  // Semantic AckFrame::eq across non-minimal vs canonical wire encodings + canonical re-encode.
  // Ranges: [20..=25] (first_ack_range=5), gap=6 ([13..=19] unacked -> 7 packets -> gap=6),
  // [10..=12] (range_len=2).
  let canonical_wire = [0x02, 25, 7, 1, 5, 6, 2];
  let non_minimal_wire = [
    0x02, // type (must be minimal)
    0x40, 25, // largest_acked = 25 (2-byte varint)
    0x40, 7, // ack_delay = 7 (2-byte varint)
    0x40, 1, // additional_ranges = 1 (2-byte varint)
    0x40, 5, // first_ack_range = 5 (2-byte varint)
    0x40, 6, // gap = 6 (2-byte varint)
    0x40, 2, // range_len = 2 (2-byte varint)
  ];
  let different_second_range = [0x02, 25, 7, 1, 5, 6, 1]; // [11..=12] instead of [10..=12]

  let (_, Frame::Ack(ack_canon)) = decode_frame(&canonical_wire).unwrap() else {
    unreachable!();
  };
  let (_, Frame::Ack(ack_nonmin)) = decode_frame(&non_minimal_wire).unwrap() else {
    unreachable!();
  };
  let (_, Frame::Ack(ack_diff)) = decode_frame(&different_second_range).unwrap() else {
    unreachable!();
  };

  assert_eq!(ack_canon.first_ack_range(), 5);
  assert_eq!(ack_nonmin, ack_canon);
  assert_ne!(ack_nonmin, ack_diff);

  // Re-encoding the non-minimal AckFrame produces shortest canonical wire bytes.
  let mut reencoded = [0u8; 32];
  let rn = Frame::Ack(ack_nonmin).encode(&mut reencoded).unwrap();
  assert_eq!(&reencoded[..rn], &canonical_wire);

  // AckRanges ExactSizeIterator & FusedIterator across First -> Next -> Done.
  let n = encode_ack(7, &good_ranges, ecn, &mut out).unwrap();
  let (_, Frame::Ack(ack_three)) = decode_frame(&out[..n]).unwrap() else {
    unreachable!();
  };
  let mut iter = ack_three.ranges();
  assert_eq!(iter.len(), 3);
  assert_eq!(iter.size_hint(), (3, Some(3)));
  assert_eq!(iter.next(), Some(good_ranges[0]));
  assert_eq!(iter.len(), 2);
  assert_eq!(iter.size_hint(), (2, Some(2)));
  assert_eq!(iter.next(), Some(good_ranges[1]));
  assert_eq!(iter.len(), 1);
  assert_eq!(iter.size_hint(), (1, Some(1)));
  assert_eq!(iter.next(), Some(good_ranges[2]));
  assert_eq!(iter.len(), 0);
  assert_eq!(iter.size_hint(), (0, Some(0)));
  assert_eq!(iter.next(), None);
  assert_eq!(iter.next(), None);
}

// ── Gap 8: Packet wire edges, hp_sample 19/20, slices, SupportedVersions ─────

#[test]
fn packet_wire_edges_length_zero_non_minimal_hp_sample_and_slices() {
  // Long-header Length == 0 fails with InvalidLength for Initial, 0-RTT, Handshake.
  let init_len0 = [0xc0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];
  let zrtt_len0 = [0xd0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00];
  let hs_len0 = [0xe0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00];
  for wire in [
    init_len0.as_slice(),
    zrtt_len0.as_slice(),
    hs_len0.as_slice(),
  ] {
    assert_eq!(decode_packet(wire, 0), Err(PacketError::InvalidLength));
  }

  // Non-minimal Token Length (2-byte 0x40 0x02) and Length (2-byte 0x40 0x03) in Initial (RFC 9000 §16).
  let init_nonmin = [
    0xc0, 0x00, 0x00, 0x00, 0x01, // first + v1
    0x00, 0x00, // empty dcid, scid
    0x40, 0x02, 0xaa, 0xbb, // 2-byte non-minimal token len = 2, token = [aa, bb]
    0x40, 0x03, // 2-byte non-minimal length = 3
    0x01, 0x02, 0x03, // 3-byte protected remainder
  ];
  let (consumed, pkt) = decode_packet(&init_nonmin, 0).unwrap();
  assert_eq!(consumed, init_nonmin.len());
  let ProtectedPacket::Initial(init) = pkt else {
    panic!("expected Initial");
  };
  assert_eq!(init.token(), &[0xaa, 0xbb]);
  assert_eq!(init.protected_offset(), 13);
  assert_eq!(init.payload_length(), 3);
  assert_eq!(init.header_prefix(), &init_nonmin[..13]);
  assert_eq!(init.protected_part(), &init_nonmin[13..]);

  // Non-minimal Length in Handshake and 0-RTT.
  for first in [0xd0u8, 0xe0u8] {
    let long_nonmin = [first, 0, 0, 0, 1, 0, 0, 0x40, 0x02, 0x99, 0x88];
    let (n, p) = decode_packet(&long_nonmin, 0).unwrap();
    assert_eq!(n, long_nonmin.len());
    assert_eq!(p.protected_offset(), Some(9));
  }

  // hp_sample() boundary: protected_part.len() == 19 -> None; 20 -> Some; header_prefix/protected_part split.
  let cid = sample_cid(4);
  let pn = EncodedPacketNumber::new(PacketNumberLen::One, 1);
  let sample_limit = HP_SAMPLE_OFFSET + HP_SAMPLE_LEN;
  assert_eq!(sample_limit, 20);

  for prot_len in [sample_limit - 1, sample_limit] {
    let pay_len = prot_len - pn.byte_len();

    let mut ibuf = [0u8; 64];
    let wi = InitialHeader::new(cid, cid, b"tk", pay_len, pn)
      .encode(&mut ibuf)
      .unwrap();
    for (i, b) in ibuf[wi.len()..wi.len() + pay_len].iter_mut().enumerate() {
      *b = (i as u8).wrapping_add(1);
    }
    let ilen = wi.len() + pay_len;
    let (_, ipkt) = decode_packet(&ibuf[..ilen], 4).unwrap();
    let ProtectedPacket::Initial(init) = ipkt else {
      unreachable!();
    };
    assert_eq!(init.header_prefix().len(), init.protected_offset());
    assert_eq!(init.protected_part().len(), prot_len);
    assert_eq!(
      [init.header_prefix(), init.protected_part()].concat(),
      init.raw()
    );
    if prot_len < sample_limit {
      assert_eq!(ipkt.hp_sample(), None);
      assert_eq!(init.hp_sample(), None);
    } else {
      let want = &ibuf[init.protected_offset() + HP_SAMPLE_OFFSET..ilen];
      assert_eq!(ipkt.hp_sample().unwrap().as_slice(), want);
      assert_eq!(init.hp_sample().unwrap().as_slice(), want);
    }

    for kind in [LongHeaderKind::ZeroRtt, LongHeaderKind::Handshake] {
      let mut lbuf = [0u8; 64];
      let wl = LongHeader::new(kind, cid, cid, pay_len, pn)
        .encode(&mut lbuf)
        .unwrap();
      let llen = wl.len() + pay_len;
      let (_, lpkt) = decode_packet(&lbuf[..llen], 4).unwrap();
      let (ProtectedPacket::ZeroRtt(pl) | ProtectedPacket::Handshake(pl)) = lpkt else {
        unreachable!();
      };
      assert_eq!([pl.header_prefix(), pl.protected_part()].concat(), pl.raw());
      assert_eq!(lpkt.hp_sample().is_some(), prot_len >= sample_limit);
      assert_eq!(pl.hp_sample().is_some(), prot_len >= sample_limit);
    }

    let mut sbuf = [0u8; 64];
    let ws = ShortHeader::new(cid, true, false, pn)
      .encode(&mut sbuf)
      .unwrap();
    let slen = ws.len() + pay_len;
    let (_, spkt) = decode_packet(&sbuf[..slen], 4).unwrap();
    let ProtectedPacket::Short(ps) = spkt else {
      unreachable!();
    };
    assert_eq!([ps.header_prefix(), ps.protected_part()].concat(), ps.raw());
    assert_eq!(spkt.hp_sample().is_some(), prot_len >= sample_limit);
    assert_eq!(ps.hp_sample().is_some(), prot_len >= sample_limit);
  }

  // RetryPacket::without_tag(), ProtectedPacket::hp_sample() == None on Retry/VN,
  // and SupportedVersions ExactSizeIterator + FusedIterator.
  let mut rbuf = [0u8; 64];
  let rn = RetryHeader::new(cid, cid, b"retry-tok", [0x77; RETRY_INTEGRITY_TAG_LEN])
    .encode(&mut rbuf)
    .unwrap();
  let (_, rpkt) = decode_packet(&rbuf[..rn], 4).unwrap();
  assert_eq!(rpkt.hp_sample(), None);
  let ProtectedPacket::Retry(retry) = rpkt else {
    unreachable!();
  };
  assert_eq!(retry.without_tag().len(), rn - RETRY_INTEGRITY_TAG_LEN);
  assert_eq!(
    [retry.without_tag(), retry.integrity_tag().as_slice()].concat(),
    retry.raw()
  );

  let versions = [VERSION_1, 0x6b33_43cf, 0x1a2a_3a4a];
  let mut vbuf = [0u8; 64];
  let vn_n = VersionNegotiationHeader::new(&[1, 2], &[3, 4], &versions)
    .encode(&mut vbuf)
    .unwrap();
  let (_, vpkt) = decode_packet(&vbuf[..vn_n], 4).unwrap();
  assert_eq!(vpkt.version(), Some(VERSION_NEGOTIATION));
  assert_eq!(vpkt.hp_sample(), None);
  let ProtectedPacket::VersionNegotiation(vn) = vpkt else {
    unreachable!();
  };
  let mut vit = vn.supported_versions();
  assert_eq!(vit.len(), 3);
  assert_eq!(vit.size_hint(), (3, Some(3)));
  assert_eq!(vit.next(), Some(versions[0]));
  assert_eq!(vit.len(), 2);
  assert_eq!(vit.next(), Some(versions[1]));
  assert_eq!(vit.len(), 1);
  assert_eq!(vit.next(), Some(versions[2]));
  assert_eq!(vit.len(), 0);
  assert_eq!(vit.size_hint(), (0, Some(0)));
  assert_eq!(vit.next(), None);
  assert_eq!(vit.next(), None);

  // DatagramIter::remaining() mid-iteration, and non-coalescable packets consume all trailing bytes.
  let mut p1 = [0u8; 64];
  let w1 = InitialHeader::new(cid, cid, b"", 4, pn)
    .encode(&mut p1)
    .unwrap();
  let p1_len = w1.len() + 4;
  let mut p2 = [0u8; 64];
  let w2 = ShortHeader::new(cid, false, false, pn)
    .encode(&mut p2)
    .unwrap();
  let p2_len = w2.len() + 4;

  let mut dgram = Vec::new();
  dgram.extend_from_slice(&p1[..p1_len]);
  dgram.extend_from_slice(&p2[..p2_len]);
  dgram.extend_from_slice(&p1[..p1_len]); // trailing bytes after Short are absorbed by Short!

  let mut dit = decode_datagram(&dgram, 4);
  assert_eq!(dit.remaining().len(), dgram.len());
  let first = dit.next().unwrap().unwrap();
  assert!(first.is_initial());
  assert_eq!(dit.remaining().len(), p2_len + p1_len);
  let second = dit.next().unwrap().unwrap();
  assert!(second.is_short());
  assert_eq!(second.raw().len(), p2_len + p1_len);
  assert!(dit.remaining().is_empty());
  assert!(dit.next().is_none());

  // Retry absorbs all trailing datagram bytes without yielding a second packet.
  let mut retry_joined = rbuf[..rn].to_vec();
  retry_joined.extend_from_slice(&p1[..p1_len]);
  let mut rit = decode_datagram(&retry_joined, 4);
  let only_retry = rit.next().unwrap().unwrap();
  assert!(only_retry.is_retry());
  assert_eq!(only_retry.raw(), retry_joined.as_slice());
  assert!(rit.remaining().is_empty());
  assert!(rit.next().is_none());

  // VersionNegotiation absorbs all trailing bytes as 32-bit versions when the
  // trailing length is a multiple of 4, and fails cleanly with
  // InvalidVersionNegotiation otherwise (never yielding a coalesced packet).
  let mut p1_aligned = [0u8; 64];
  let w1a = InitialHeader::new(cid, cid, b"", 6, pn)
    .encode(&mut p1_aligned)
    .unwrap();
  let p1a_len = w1a.len() + 6;
  assert_eq!(p1a_len % 4, 0);
  let mut vn_joined = vbuf[..vn_n].to_vec();
  vn_joined.extend_from_slice(&p1_aligned[..p1a_len]);
  let mut vnit = decode_datagram(&vn_joined, 4);
  let only_vn = vnit.next().unwrap().unwrap();
  assert!(only_vn.is_version_negotiation());
  assert_eq!(only_vn.raw(), vn_joined.as_slice());
  assert!(vnit.remaining().is_empty());
  assert!(vnit.next().is_none());

  let mut vn_misaligned = vbuf[..vn_n].to_vec();
  vn_misaligned.extend_from_slice(&p1[..p1_len]);
  let mut vn_bad_it = decode_datagram(&vn_misaligned, 4);
  assert_eq!(
    vn_bad_it.next(),
    Some(Err(PacketError::InvalidVersionNegotiation))
  );
  assert!(vn_bad_it.remaining().is_empty());
  assert!(vn_bad_it.next().is_none());
}

// ── Gap 9: Packet encoder errors & writes-nothing across all 5 encoders ─────

#[test]
fn packet_encoders_validate_errors_and_write_nothing_on_short_buffer() {
  let cid = sample_cid(4);
  let pn = EncodedPacketNumber::new(PacketNumberLen::Two, 0x0102);

  // InitialHeader: payload_len == 0 valid, short buffers 0..needed untouched.
  let init_zero = InitialHeader::new(cid, cid, b"tok", 0, pn);
  let init_needed = init_zero.encoded_len().unwrap();
  let mut exact = vec![0u8; init_needed];
  let written = init_zero.encode(&mut exact).unwrap();
  assert!(!written.is_empty());
  assert_eq!(written.len(), init_needed);
  for cap in 0..init_needed {
    let mut small = vec![0xee; cap];
    assert_eq!(
      init_zero.encode(&mut small),
      Err(PacketError::Buffer(BufferTooSmallDetail::new(
        init_needed,
        cap
      )))
    );
    assert!(small.iter().all(|&b| b == 0xee));
  }

  // LongHeader (ZeroRtt & Handshake): payload_len == 0 valid, short buffers untouched.
  for kind in [LongHeaderKind::ZeroRtt, LongHeaderKind::Handshake] {
    let lh = LongHeader::new(kind, cid, cid, 0, pn);
    let needed = lh.encoded_len().unwrap();
    let mut exact = vec![0u8; needed];
    let w = lh.encode(&mut exact).unwrap();
    assert!(!w.is_empty());
    assert_eq!(w.len(), needed);
    for cap in 0..needed {
      let mut small = vec![0xdd; cap];
      assert_eq!(
        lh.encode(&mut small),
        Err(PacketError::Buffer(BufferTooSmallDetail::new(needed, cap)))
      );
      assert!(small.iter().all(|&b| b == 0xdd));
    }
  }

  // On 64-bit targets, payload_len = usize::MAX exceeds varint::MAX -> InvalidLength.
  #[cfg(target_pointer_width = "64")]
  {
    let mut untouched = [0xccu8; 64];
    let bad_init = InitialHeader::new(cid, cid, b"", usize::MAX, pn);
    assert_eq!(bad_init.encoded_len(), Err(PacketError::InvalidLength));
    assert_eq!(
      bad_init.encode(&mut untouched),
      Err(PacketError::InvalidLength)
    );
    assert!(untouched.iter().all(|&b| b == 0xcc));

    let bad_long = LongHeader::new(LongHeaderKind::Handshake, cid, cid, usize::MAX, pn);
    assert_eq!(bad_long.encoded_len(), Err(PacketError::InvalidLength));
    assert_eq!(
      bad_long.encode(&mut untouched),
      Err(PacketError::InvalidLength)
    );
    assert!(untouched.iter().all(|&b| b == 0xcc));
  }

  // ShortHeader: short buffers 0..needed untouched + WrittenHeader::is_empty == false.
  let sh = ShortHeader::new(cid, true, true, pn);
  let sh_needed = sh.encoded_len();
  let mut sh_exact = vec![0u8; sh_needed];
  let sh_w = sh.encode(&mut sh_exact).unwrap();
  assert!(!sh_w.is_empty());
  assert_eq!(sh_w.len(), sh_needed);
  for cap in 0..sh_needed {
    let mut small = vec![0xbb; cap];
    assert_eq!(
      sh.encode(&mut small),
      Err(PacketError::Buffer(BufferTooSmallDetail::new(
        sh_needed, cap
      )))
    );
    assert!(small.iter().all(|&b| b == 0xbb));
  }

  // RetryHeader: empty token -> EmptyRetryToken; short buffers 0..needed untouched.
  let bad_retry = RetryHeader::new(cid, cid, b"", [0x11; 16]);
  let mut untouched = [0xaau8; 64];
  assert_eq!(bad_retry.encoded_len(), Err(PacketError::EmptyRetryToken));
  assert_eq!(
    bad_retry.encode(&mut untouched),
    Err(PacketError::EmptyRetryToken)
  );
  assert!(untouched.iter().all(|&b| b == 0xaa));

  let good_retry = RetryHeader::new(cid, cid, b"token", [0x11; 16]);
  let r_needed = good_retry.encoded_len().unwrap();
  for cap in 0..r_needed {
    let mut small = vec![0xaa; cap];
    assert_eq!(
      good_retry.encode(&mut small),
      Err(PacketError::Buffer(BufferTooSmallDetail::new(
        r_needed, cap
      )))
    );
    assert!(small.iter().all(|&b| b == 0xaa));
  }

  // VersionNegotiationHeader: 256-byte DCID/SCID -> CidTooLong; empty versions -> InvalidVersionNegotiation;
  // short buffers 0..needed untouched.
  let big_cid = [0x11u8; 256];
  let bad_vn_dcid = VersionNegotiationHeader::new(&big_cid, &[], &[VERSION_1]);
  assert_eq!(
    bad_vn_dcid.encoded_len(),
    Err(PacketError::CidTooLong(CidTooLong::new(256)))
  );
  assert_eq!(
    bad_vn_dcid.encode(&mut untouched),
    Err(PacketError::CidTooLong(CidTooLong::new(256)))
  );
  assert!(untouched.iter().all(|&b| b == 0xaa));

  let bad_vn_scid = VersionNegotiationHeader::new(&[], &big_cid, &[VERSION_1]);
  assert_eq!(
    bad_vn_scid.encoded_len(),
    Err(PacketError::CidTooLong(CidTooLong::new(256)))
  );
  assert_eq!(
    bad_vn_scid.encode(&mut untouched),
    Err(PacketError::CidTooLong(CidTooLong::new(256)))
  );
  assert!(untouched.iter().all(|&b| b == 0xaa));

  let bad_vn_vers = VersionNegotiationHeader::new(&[1], &[2], &[]);
  assert_eq!(
    bad_vn_vers.encoded_len(),
    Err(PacketError::InvalidVersionNegotiation)
  );
  assert_eq!(
    bad_vn_vers.encode(&mut untouched),
    Err(PacketError::InvalidVersionNegotiation)
  );
  assert!(untouched.iter().all(|&b| b == 0xaa));

  let good_vn = VersionNegotiationHeader::new(&[1, 2], &[3, 4], &[VERSION_1]);
  let vn_needed = good_vn.encoded_len().unwrap();
  for cap in 0..vn_needed {
    let mut small = vec![0x99; cap];
    assert_eq!(
      good_vn.encode(&mut small),
      Err(PacketError::Buffer(BufferTooSmallDetail::new(
        vn_needed, cap
      )))
    );
    assert!(small.iter().all(|&b| b == 0x99));
  }
}

// ── Gap 10: Frame wire & constructor edge cases ─────────────────────────────

#[test]
fn frame_wire_edges_padding_zero_stream_canon_datagram_close_and_precedence() {
  // Padding(0) -> ZeroPadding without writing; Padding(8) short buffer writes nothing.
  let mut buf = [0xeeu8; 16];
  assert_eq!(
    Frame::Padding(0).encoded_len(),
    Err(FrameError::ZeroPadding)
  );
  assert_eq!(
    Frame::Padding(0).encode(&mut buf),
    Err(FrameError::ZeroPadding)
  );
  assert!(buf.iter().all(|&b| b == 0xee));

  for cap in 0..8 {
    let mut small = vec![0xdd; cap];
    assert_eq!(
      Frame::Padding(8).encode(&mut small),
      Err(FrameError::Buffer(BufferTooSmallDetail::new(8, cap)))
    );
    assert!(small.iter().all(|&b| b == 0xdd));
  }

  // Wire STREAM with OFF=1 and offset==0 decodes offset==0 and re-encodes canonically with OFF=0.
  let stream_off0_nolen = [0x0c, 0x04, 0x00, 0xaa, 0xbb];
  let (c1, f1) = decode_frame(&stream_off0_nolen).unwrap();
  assert_eq!(c1, stream_off0_nolen.len());
  let Frame::Stream(sf1) = f1 else {
    panic!("expected Stream");
  };
  assert_eq!(sf1.stream_id(), 4);
  assert_eq!(sf1.offset(), 0);
  assert!(!sf1.has_length());
  assert_eq!(sf1.data(), &[0xaa, 0xbb]);
  let n1 = f1.encode(&mut buf).unwrap();
  assert_eq!(&buf[..n1], &[0x08, 0x04, 0xaa, 0xbb]);

  let stream_off0_len = [0x0e, 0x04, 0x00, 0x02, 0xaa, 0xbb];
  let (c2, f2) = decode_frame(&stream_off0_len).unwrap();
  assert_eq!(c2, stream_off0_len.len());
  let n2 = f2.encode(&mut buf).unwrap();
  assert_eq!(&buf[..n2], &[0x0a, 0x04, 0x02, 0xaa, 0xbb]);

  // StreamFrame::without_length and DatagramFrame::without_length consume remaining payload
  // (including empty data) and terminate FrameIter.
  let sf_no_len = StreamFrame::without_length(4, 0, b"", true).unwrap();
  assert!(!sf_no_len.has_length());
  let n_sf = Frame::Stream(sf_no_len).encode(&mut buf).unwrap();
  assert_eq!(&buf[..n_sf], &[0x09, 0x04]);
  let mut it = decode_payload(&buf[..n_sf]).unwrap();
  assert_eq!(it.next(), Some(Ok(Frame::Stream(sf_no_len))));
  assert!(it.remaining().is_empty());
  assert_eq!(it.next(), None);

  let dg_no_len = DatagramFrame::without_length(b"").unwrap();
  assert!(!dg_no_len.has_length());
  let n_dg = Frame::Datagram(dg_no_len).encode(&mut buf).unwrap();
  assert_eq!(&buf[..n_dg], &[0x30]);
  let (_, decoded_dg) = decode_frame(&[0x30]).unwrap();
  assert_eq!(decoded_dg, Frame::Datagram(dg_no_len));

  // Length-prefixed empty DATAGRAM (0x31 0x00) allows following frames.
  let mut dgit = decode_payload(&[0x31, 0x00, 0x01]).unwrap();
  assert_eq!(
    dgit.next(),
    Some(Ok(Frame::Datagram(DatagramFrame::new(b"").unwrap())))
  );
  assert_eq!(dgit.remaining(), [0x01].as_slice());
  assert_eq!(dgit.next(), Some(Ok(Frame::Ping)));
  assert!(dgit.remaining().is_empty());
  assert_eq!(dgit.next(), None);

  // ConnectionCloseFrame: valid UTF-8, non-UTF-8 raw bytes (RFC 9000 §19.19),
  // and transport_error() distinction between 0x1c and 0x1d.
  let cc_utf8 = ConnectionCloseFrame::transport(0x0a, 0x06, b"bad frame").unwrap();
  assert_eq!(cc_utf8.reason_str(), Some("bad frame"));
  assert_eq!(
    cc_utf8.transport_error(),
    Some(TransportError::ProtocolViolation)
  );

  let cc_crypto = ConnectionCloseFrame::transport(0x0128, 0x00, b"").unwrap();
  assert_eq!(
    cc_crypto.transport_error(),
    Some(TransportError::CryptoError(0x28))
  );

  let cc_unknown_code = ConnectionCloseFrame::transport(0x11, 0x00, b"").unwrap();
  assert_eq!(cc_unknown_code.transport_error(), None);

  // Non-UTF-8 reason phrase is accepted on decode; reason() preserves octets, reason_str() is None.
  let cc_non_utf8_wire = [0x1c, 0x00, 0x00, 0x02, 0xff, 0xfe];
  let (_, Frame::ConnectionClose(cc_raw)) = decode_frame(&cc_non_utf8_wire).unwrap() else {
    panic!("expected ConnectionClose");
  };
  assert_eq!(cc_raw.reason(), &[0xff, 0xfe]);
  assert_eq!(cc_raw.reason_str(), None);
  assert_eq!(cc_raw.transport_error(), Some(TransportError::NoError));

  // Application close (0x1d) must return None from transport_error() even if code is 0x00 or 0x0a.
  let cc_app0 = ConnectionCloseFrame::application(0x00, b"done").unwrap();
  assert!(cc_app0.is_application());
  assert_eq!(cc_app0.frame_type(), None);
  assert_eq!(cc_app0.transport_error(), None);
  assert_eq!(cc_app0.reason_str(), Some("done"));
  let cc_app_a = ConnectionCloseFrame::application(0x0a, &[0xff]).unwrap();
  assert_eq!(cc_app_a.transport_error(), None);
  assert_eq!(cc_app_a.reason_str(), None);

  // Precedence: non-minimal encoding of an unknown frame type returns NonMinimalFrameType,
  // not UnknownFrameType; 8-byte non-minimal PADDING returns NonMinimalFrameType(0).
  assert_eq!(
    decode_frame(&[0x40, 0x1f]),
    Err(FrameError::NonMinimalFrameType(0x1f))
  );
  assert_eq!(
    decode_frame(&[0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Err(FrameError::NonMinimalFrameType(0))
  );

  // FrameIter::remaining() tracks unconsumed bytes and fuses after an error.
  let mut fit = decode_payload(&[0x01, 0x00, 0x00, 0x1f, 0x01]).unwrap();
  assert_eq!(fit.remaining(), [0x01, 0x00, 0x00, 0x1f, 0x01].as_slice());
  assert_eq!(fit.next(), Some(Ok(Frame::Ping)));
  assert_eq!(fit.remaining(), [0x00, 0x00, 0x1f, 0x01].as_slice());
  assert_eq!(fit.next(), Some(Ok(Frame::Padding(2))));
  assert_eq!(fit.remaining(), [0x1f, 0x01].as_slice());
  assert_eq!(fit.next(), Some(Err(FrameError::UnknownFrameType(0x1f))));
  assert!(fit.remaining().is_empty());
  assert_eq!(fit.next(), None);
  assert_eq!(fit.next(), None);
}

#[test]
fn frame_max_data_len_invalid_inputs_and_4_to_8_byte_jump() {
  let over = varint::MAX + 1;
  assert_eq!(StreamFrame::max_data_len(over, 0, true, 100), None);
  assert_eq!(StreamFrame::max_data_len(0, over, true, 100), None);
  assert_eq!(StreamFrame::max_data_len(0, over, false, 100), None);
  assert_eq!(CryptoFrame::max_data_len(over, 100), None);

  // Exact 4-byte -> 8-byte length varint jump at avail = 1_073_741_827..=1_073_741_832.
  // Prefix for STREAM(id=0, off=0) is 2 bytes; prefix for CRYPTO(off=0) is 2 bytes.
  let prefix = 2usize;
  let cases = [
    (1_073_741_827usize, 1_073_741_823usize), // 4 + (2^30 - 1) = 1_073_741_827
    (1_073_741_828, 1_073_741_823),           // 8 + 2^30 = 1_073_741_832 > avail
    (1_073_741_829, 1_073_741_823),
    (1_073_741_830, 1_073_741_823),
    (1_073_741_831, 1_073_741_823),
    (1_073_741_832, 1_073_741_824), // 8 + 2^30 = 1_073_741_832
  ];
  for (avail, expected) in cases {
    assert_eq!(
      StreamFrame::max_data_len(0, 0, true, prefix + avail),
      Some(expected),
      "STREAM avail={avail}"
    );
    assert_eq!(
      CryptoFrame::max_data_len(0, prefix + avail),
      Some(expected),
      "CRYPTO avail={avail}"
    );
  }

  // Portable cap check at room = usize::MAX.
  let by_room_max = (usize::MAX - 2 - 8) as u64;
  let want = by_room_max.min(varint::MAX) as usize;
  assert_eq!(
    StreamFrame::max_data_len(0, 0, true, usize::MAX),
    Some(want)
  );
  assert_eq!(CryptoFrame::max_data_len(0, usize::MAX), Some(want));
}

#[test]
fn frame_constructors_reject_out_of_range_inputs() {
  let over = varint::MAX + 1;
  let cid = sample_cid(4);
  let tok = [0x11u8; 16];

  assert_eq!(AckRange::new(5, 4), Err(FrameError::InvalidAckRange));
  assert_eq!(AckRange::new(0, over), Err(FrameError::InvalidAckRange));

  assert_eq!(
    EcnCounts::new(over, 0, 0),
    Err(FrameError::Varint(VarintError::TooLarge))
  );
  assert_eq!(
    EcnCounts::new(0, over, 0),
    Err(FrameError::Varint(VarintError::TooLarge))
  );
  assert_eq!(
    EcnCounts::new(0, 0, over),
    Err(FrameError::Varint(VarintError::TooLarge))
  );

  assert_eq!(
    ResetStreamFrame::new(over, 0, 0),
    Err(FrameError::Varint(VarintError::TooLarge))
  );
  assert_eq!(
    ResetStreamFrame::new(0, over, 0),
    Err(FrameError::Varint(VarintError::TooLarge))
  );
  assert_eq!(
    ResetStreamFrame::new(0, 0, over),
    Err(FrameError::Varint(VarintError::TooLarge))
  );

  assert_eq!(
    StopSendingFrame::new(over, 0),
    Err(FrameError::Varint(VarintError::TooLarge))
  );
  assert_eq!(
    StopSendingFrame::new(0, over),
    Err(FrameError::Varint(VarintError::TooLarge))
  );

  assert_eq!(NewTokenFrame::new(&[]), Err(FrameError::EmptyToken));

  assert_eq!(
    StreamFrame::new(over, 0, b"", false),
    Err(FrameError::Varint(VarintError::TooLarge))
  );
  assert_eq!(
    StreamFrame::without_length(over, 0, b"", false),
    Err(FrameError::Varint(VarintError::TooLarge))
  );
  assert_eq!(
    StreamFrame::without_length(0, varint::MAX, b"a", false),
    Err(FrameError::OffsetOverflow)
  );

  assert_eq!(
    MaxDataFrame::new(over),
    Err(FrameError::Varint(VarintError::TooLarge))
  );
  assert_eq!(
    MaxStreamDataFrame::new(over, 0),
    Err(FrameError::Varint(VarintError::TooLarge))
  );
  assert_eq!(
    MaxStreamDataFrame::new(0, over),
    Err(FrameError::Varint(VarintError::TooLarge))
  );
  assert_eq!(
    MaxStreamsFrame::new(StreamDir::Bidi, MAX_STREAMS_LIMIT + 1),
    Err(FrameError::MaxStreamsExceeded(MAX_STREAMS_LIMIT + 1))
  );
  assert_eq!(
    MaxStreamsFrame::new(StreamDir::Uni, MAX_STREAMS_LIMIT + 1),
    Err(FrameError::MaxStreamsExceeded(MAX_STREAMS_LIMIT + 1))
  );
  assert_eq!(
    DataBlockedFrame::new(over),
    Err(FrameError::Varint(VarintError::TooLarge))
  );
  assert_eq!(
    StreamDataBlockedFrame::new(over, 0),
    Err(FrameError::Varint(VarintError::TooLarge))
  );
  assert_eq!(
    StreamDataBlockedFrame::new(0, over),
    Err(FrameError::Varint(VarintError::TooLarge))
  );
  assert_eq!(
    StreamsBlockedFrame::new(StreamDir::Bidi, MAX_STREAMS_LIMIT + 1),
    Err(FrameError::MaxStreamsExceeded(MAX_STREAMS_LIMIT + 1))
  );
  assert_eq!(
    StreamsBlockedFrame::new(StreamDir::Uni, MAX_STREAMS_LIMIT + 1),
    Err(FrameError::MaxStreamsExceeded(MAX_STREAMS_LIMIT + 1))
  );

  assert_eq!(
    NewConnectionIdFrame::new(over, 0, cid, tok),
    Err(FrameError::Varint(VarintError::TooLarge))
  );
  assert_eq!(
    NewConnectionIdFrame::new(0, over, cid, tok),
    Err(FrameError::Varint(VarintError::TooLarge))
  );
  assert_eq!(
    NewConnectionIdFrame::new(1, 2, cid, tok),
    Err(FrameError::InvalidRetirePriorTo)
  );
  assert_eq!(
    NewConnectionIdFrame::new(1, 0, ConnectionId::EMPTY, tok),
    Err(FrameError::InvalidConnectionIdLen(0))
  );

  assert_eq!(
    RetireConnectionIdFrame::new(over),
    Err(FrameError::Varint(VarintError::TooLarge))
  );

  assert_eq!(
    ConnectionCloseFrame::transport(over, 0, b""),
    Err(FrameError::Varint(VarintError::TooLarge))
  );
  assert_eq!(
    ConnectionCloseFrame::transport(0, over, b""),
    Err(FrameError::Varint(VarintError::TooLarge))
  );
  assert_eq!(
    ConnectionCloseFrame::application(over, b""),
    Err(FrameError::Varint(VarintError::TooLarge))
  );

  // PathChallenge / PathResponse getters.
  let pc = PathChallengeFrame::new([1, 2, 3, 4, 5, 6, 7, 8]);
  let pr = PathResponseFrame::new([8, 7, 6, 5, 4, 3, 2, 1]);
  assert_eq!(pc.data(), &[1, 2, 3, 4, 5, 6, 7, 8]);
  assert_eq!(pr.data(), &[8, 7, 6, 5, 4, 3, 2, 1]);
}

// ── Gap 11: Packet number edge rules ────────────────────────────────────────

#[test]
fn packet_number_edges_half_window_clamping_masking_and_encode_bytes() {
  // PacketNumberLen accessors and high-bit masking in from_wire_bits.
  for (len, bits, bytes, bit_len, mask) in [
    (PacketNumberLen::One, 0u8, 1usize, 8u32, 0x0000_00ffu32),
    (PacketNumberLen::Two, 1, 2, 16, 0x0000_ffff),
    (PacketNumberLen::Three, 2, 3, 24, 0x00ff_ffff),
    (PacketNumberLen::Four, 3, 4, 32, 0xffff_ffff),
  ] {
    assert_eq!(PacketNumberLen::from_wire_bits(bits), len);
    assert_eq!(PacketNumberLen::from_wire_bits(0xfc | bits), len);
    assert_eq!(len.wire_bits(), bits);
    assert_eq!(len.as_usize(), bytes);
    assert_eq!(len.bit_len(), bit_len);
    assert_eq!(len.mask(), mask);

    let enc = EncodedPacketNumber::new(len, 0xdead_beef);
    assert_eq!(enc.byte_len(), bytes);
    assert_eq!(enc.value(), 0xdead_beef & mask);

    let mut exact = [0u8; 4];
    assert_eq!(enc.encode_bytes(&mut exact[..bytes]), Ok(bytes));
    assert_eq!(&exact[..bytes], &0xdead_beefu32.to_be_bytes()[4 - bytes..]);

    for cap in 0..bytes {
      let mut small = vec![0x55u8; cap];
      assert_eq!(
        enc.encode_bytes(&mut small),
        Err(BufferTooSmallDetail::new(bytes, cap))
      );
      assert!(small.iter().all(|&b| b == 0x55));
    }
  }

  // encode with full_pn <= largest_acked uses 1 byte (num_unacked = 1).
  let eq_enc = packet_number::encode(1000, Some(1000)).unwrap();
  assert_eq!(eq_enc.len(), PacketNumberLen::One);
  assert_eq!(eq_enc.value(), 1000 & 0xff);
  let lt_enc = packet_number::encode(10, Some(1000)).unwrap();
  assert_eq!(lt_enc.len(), PacketNumberLen::One);
  assert_eq!(lt_enc.value(), 10);

  // decode clamps largest_pn > MAX_PACKET_NUMBER and masks extra high bits of truncated_pn.
  for len in [
    PacketNumberLen::One,
    PacketNumberLen::Two,
    PacketNumberLen::Three,
    PacketNumberLen::Four,
  ] {
    assert_eq!(
      packet_number::decode(Some(u64::MAX), 0x1234_5678, len),
      packet_number::decode(Some(MAX_PACKET_NUMBER), 0x1234_5678, len)
    );
    assert!(packet_number::decode(Some(u64::MAX), 0x1234_5678, len) <= MAX_PACKET_NUMBER);
    assert_eq!(
      packet_number::decode(Some(100), 0xffff_ff42, len),
      packet_number::decode(Some(100), 0xffff_ff42 & len.mask(), len)
    );
  }

  // Exact half-window wrap-up and wrap-down tie-breaking for all 4 widths (RFC 9000 Appendix A.3).
  for len in [
    PacketNumberLen::One,
    PacketNumberLen::Two,
    PacketNumberLen::Three,
    PacketNumberLen::Four,
  ] {
    let pn_win = 1u64 << len.bit_len();
    let pn_hwin = pn_win >> 1;

    // Wrap-up boundary: expected_pn = 2 * pn_win + pn_hwin (so largest_pn = expected_pn - 1).
    // candidate = 2 * pn_win -> candidate + pn_hwin == expected_pn -> wraps UP to 3 * pn_win.
    // candidate = 2 * pn_win + 1 -> candidate + pn_hwin == expected_pn + 1 -> stays 2 * pn_win + 1.
    let largest_up = 2 * pn_win + pn_hwin - 1;
    assert_eq!(packet_number::decode(Some(largest_up), 0, len), 3 * pn_win);
    assert_eq!(
      packet_number::decode(Some(largest_up), 1, len),
      2 * pn_win + 1
    );

    // Wrap-down boundary: expected_pn = 2 * pn_win (so largest_pn = 2 * pn_win - 1).
    // candidate = 2 * pn_win + pn_hwin -> NOT > expected + hwin -> stays 2 * pn_win + pn_hwin.
    // candidate = 2 * pn_win + pn_hwin + 1 -> > expected + hwin -> wraps DOWN to pn_win + pn_hwin + 1.
    let largest_down = 2 * pn_win - 1;
    assert_eq!(
      packet_number::decode(Some(largest_down), pn_hwin as u32, len),
      2 * pn_win + pn_hwin
    );
    assert_eq!(
      packet_number::decode(Some(largest_down), (pn_hwin + 1) as u32, len),
      pn_win + pn_hwin + 1
    );
  }
}

// ── Gap 12: varint 4/8-byte truncation, short buffers, non-minimal, len_of ──

#[test]
fn varint_truncation_short_buffers_non_minimal_and_len_of_edges() {
  // 4-byte truncation: needed = 3, 2, 1.
  for have in 1..4 {
    let input = [0x80u8, 0x00, 0x00];
    assert_eq!(
      varint::decode(&input[..have]),
      Err(VarintError::Truncated(TruncatedDetail::new(4 - have)))
    );
  }
  // 8-byte truncation: needed = 7..=1.
  for have in 1..8 {
    let input = [0xc0u8, 0, 0, 0, 0, 0, 0];
    assert_eq!(
      varint::decode(&input[..have]),
      Err(VarintError::Truncated(TruncatedDetail::new(8 - have)))
    );
  }

  // Non-minimal 2-byte, 4-byte, and 8-byte decodings (RFC 9000 §16).
  assert_eq!(varint::decode(&[0x40, 0x00]), Ok((2, 0)));
  assert_eq!(varint::decode(&[0x80, 0x00, 0x00, 0x00]), Ok((4, 0)));
  assert_eq!(varint::decode(&[0x80, 0x00, 0x00, 0x25]), Ok((4, 37)));
  assert_eq!(
    varint::decode(&[0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
    Ok((8, 0))
  );
  assert_eq!(
    varint::decode(&[0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x25]),
    Ok((8, 37))
  );

  // encode short buffers 0..needed leave output untouched for all 4 width classes.
  for (val, needed) in [
    (0u64, 1usize),
    (63, 1),
    (64, 2),
    (16_383, 2),
    (16_384, 4),
    (1_073_741_823, 4),
    (1_073_741_824, 8),
    (varint::MAX, 8),
  ] {
    assert_eq!(varint::len_of(val), needed);
    for cap in 0..needed {
      let mut small = vec![0x77u8; cap];
      assert_eq!(
        varint::encode(val, &mut small),
        Err(VarintError::Buffer(BufferTooSmallDetail::new(needed, cap)))
      );
      assert!(small.iter().all(|&b| b == 0x77));
    }
  }
}

// ── Gap 13: ConnectionId Hash/AsRef/PartialEq & TransportError alerts ────────

#[test]
fn cid_hash_as_ref_and_slice_eq_contract() {
  fn hash_of<T: Hash>(v: &T) -> u64 {
    let mut h = DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
  }

  let empty_a = ConnectionId::EMPTY;
  let empty_b = ConnectionId::from_slice(&[]).unwrap();
  assert_eq!(empty_a, empty_b);
  assert_eq!(hash_of(&empty_a), hash_of(&empty_b));
  assert_eq!(empty_a.as_ref(), &[][..]);
  assert!(PartialEq::<[u8]>::eq(&empty_a, &[]));
  assert_eq!(empty_a, [].as_slice());

  let cid_a = ConnectionId::from_slice(&[1, 2, 3, 4]).unwrap();
  let cid_b = ConnectionId::from_slice(&[1, 2, 3, 4]).unwrap();
  let cid_c = ConnectionId::from_slice(&[1, 2, 3, 5]).unwrap();
  assert_eq!(cid_a, cid_b);
  assert_eq!(hash_of(&cid_a), hash_of(&cid_b));
  assert_ne!(cid_a, cid_c);
  assert_eq!(cid_a.as_ref(), &[1, 2, 3, 4][..]);
  assert!(PartialEq::<[u8]>::eq(&cid_a, &[1, 2, 3, 4]));
  assert_eq!(cid_a, [1u8, 2, 3, 4].as_slice());
}

#[test]
fn transport_error_constants_and_all_named_tls_alerts() {
  assert_eq!(TransportError::CRYPTO_ERROR_BASE, 0x0100);
  assert_eq!(TransportError::CRYPTO_ERROR_MAX, 0x01ff);

  let named_alerts: &[(u8, &str)] = &[
    (0, "close_notify"),
    (10, "unexpected_message"),
    (20, "bad_record_mac"),
    (22, "record_overflow"),
    (40, "handshake_failure"),
    (42, "bad_certificate"),
    (43, "unsupported_certificate"),
    (44, "certificate_revoked"),
    (45, "certificate_expired"),
    (46, "certificate_unknown"),
    (47, "illegal_parameter"),
    (48, "unknown_ca"),
    (49, "access_denied"),
    (50, "decode_error"),
    (51, "decrypt_error"),
    (70, "protocol_version"),
    (71, "insufficient_security"),
    (80, "internal_error"),
    (86, "inappropriate_fallback"),
    (90, "user_canceled"),
    (109, "missing_extension"),
    (110, "unsupported_extension"),
    (112, "unrecognized_name"),
    (113, "bad_certificate_status_response"),
    (115, "unknown_psk_identity"),
    (116, "certificate_required"),
    (120, "no_application_protocol"),
  ];
  for &(alert, name) in named_alerts {
    let err =
      TransportError::from_code(TransportError::CRYPTO_ERROR_BASE + u64::from(alert)).unwrap();
    assert_eq!(err, TransportError::CryptoError(alert));
    let rendered = format!("{err}");
    assert!(
      rendered.contains(&format!("TLS alert {alert:#04x}: {name})")),
      "alert {alert} rendered as: {rendered}"
    );
  }
}
