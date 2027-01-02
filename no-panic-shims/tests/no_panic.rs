//! Link-time panic-freedom verification for `stormpetrel-proto` public functions.
//!
//! The crate's panic-freedom is enforced statically by the clippy lint wall
//! (`unwrap_used`, `indexing_slicing`, `arithmetic_side_effects`, and siblings)
//! in `lib.rs`, and proved at link time here by wrapping every public entry
//! point in [`no_panic::no_panic`] shims compiled in release with fat LTO.
//!
//! Every call site wraps every argument in [`core::hint::black_box`] (with
//! slices passed as slices rather than arrays) and consumes the return value
//! directly in an assertion or `black_box`.
//!
//! [`the_link_proof_is_not_vacuous`] is the permanent control: under
//! `test-no-panic-lie`, `shim_lie` introduces a reachable panic and building
//! this test in release with fat LTO must fail to link naming `shim_lie`.
#![cfg(feature = "test-no-panic")]

macro_rules! no_panic_shim {
  ($(#[$meta:meta])* fn $name:ident ($($arg:tt)*) $(-> $ret:ty)? $body:block) => {
    $(#[$meta])*
    #[cfg_attr(not(debug_assertions), no_panic::no_panic)]
    #[inline(never)]
    fn $name($($arg)*) $(-> $ret)? {
      ::core::hint::black_box($body)
    }
  };
}

use core::{
  hint::black_box,
  net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
  time::Duration,
};

use stormpetrel_proto::{
  AckRange, BufferTooSmallDetail, CongestionAlgorithm, ConnectionCloseFrame, ConnectionId,
  CryptoFrame, DataBlockedFrame, DatagramFrame, EcnCounts, EncodedPacketNumber, EndpointRole,
  Frame, InitialHeader, Limits, LongHeader, LongHeaderKind, MAX_TOKEN_LEN, MaxDataFrame,
  MaxStreamDataFrame, MaxStreamsFrame, NewConnectionIdFrame, NewTokenFrame, PacketNumberLen,
  PacketType, PathChallengeFrame, PathResponseFrame, PreferredAddress, ProtectedPacket,
  ResetStreamFrame, RetireConnectionIdFrame, RetryHeader, ShortHeader, StopSendingFrame,
  StreamDataBlockedFrame, StreamDir, StreamFrame, StreamsBlockedFrame, Time, TransportError,
  TransportParameters, TruncatedDetail, VERSION_1, VersionNegotiationHeader,
  frame::{ack_encoded_len, decode_frame, decode_payload, encode_ack},
  no_panic_internals::{
    NoPanicAttempts, NoPanicConnection, NoPanicEnd, NoPanicIds, NoPanicKeys, NoPanicMtu,
    NoPanicNobody, NoPanicPackets, NoPanicPaths, NoPanicRecovery, NoPanicStreams, NoPanicTable,
    NoPanicTwoPeriods, RESET_CHANCE, attempts_judge_and_refuse, attempts_packet_ops,
    connection_handshake_ops, connection_timers_and_events, end_packet_ops, ids_packet_ops,
    keys_move_on, keys_open, keys_seal, mtu_packet_ops, nobody_answer, nobody_destination,
    packets_act_ack, packets_act_frame, packets_build_and_seal, packets_next, packets_note,
    packets_open, params_config_keeps, params_peers, params_remembered, paths_packet_ops,
    received_insert_and_write, recovery_handle_ack, recovery_handle_deadline,
    recovery_lifecycle_ops, recovery_restore_path, recovery_sent, reset_write_and_find,
    retry_write_and_check, streams_receive, streams_settle, streams_write_control,
    streams_write_octets, table_packet_ops, token_read, token_write,
  },
  packet::{decode_datagram, decode_packet, decode_unprotected_long, decode_unprotected_short},
  packet_number, transport_params, varint,
};

// ── varint & error codes ─────────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over `varint::len_of`, `varint::encode`, and `varint::decode`.
  fn shim_varint(val: u64, input: &[u8], out: &mut [u8]) -> usize {
    let mut acc = varint::len_of(val);
    match varint::encode(val, out) {
      Ok(n) => acc = acc.wrapping_add(n),
      Err(e) => {
        if let varint::VarintError::Buffer(d) = e {
          acc = acc.wrapping_add(d.needed()).wrapping_add(d.have());
        }
      }
    }
    match varint::decode(input) {
      Ok((n, v)) => acc.wrapping_add(n).wrapping_add(v as usize),
      Err(varint::VarintError::Truncated(t)) => acc.wrapping_add(t.needed()),
      Err(_) => acc,
    }
  }
}

no_panic_shim! {
  /// Shim over `TransportError`, `BufferTooSmallDetail`, and `TruncatedDetail`.
  fn shim_error_codes(code: u64, needed: usize, have: usize) -> usize {
    let b = BufferTooSmallDetail::new(needed, have);
    let t = TruncatedDetail::new(needed);
    let mut acc = b.needed().wrapping_add(b.have()).wrapping_add(t.needed());
    if let Some(err) = TransportError::from_code(code) {
      acc = acc
        .wrapping_add(err.code() as usize)
        .wrapping_add(usize::from(err.crypto_alert().unwrap_or(0)))
        .wrapping_add(err.as_str().len())
        .wrapping_add(err.description().len());
    }
    acc
  }
}

#[test]
fn varint_and_errors_are_panic_free() {
  let mut out = [0u8; 8];
  let mut small = [0u8; 1];
  assert!(
    shim_varint(
      black_box(15_293u64),
      black_box([0x7b, 0xbd].as_slice()),
      black_box(out.as_mut_slice()),
    ) > 0
  );
  assert!(
    shim_varint(
      black_box(u64::MAX),
      black_box([0xc0, 0x00].as_slice()),
      black_box(small.as_mut_slice()),
    ) > 0
  );
  assert!(shim_error_codes(black_box(0x07), black_box(8), black_box(4)) > 0);
  assert!(shim_error_codes(black_box(0x012a), black_box(1), black_box(0)) > 0);
  assert!(shim_error_codes(black_box(0xffff), black_box(2), black_box(1)) > 0);
}

// ── connection IDs & packet numbers ──────────────────────────────────────────

no_panic_shim! {
  /// Shim over `ConnectionId` construction and accessors.
  fn shim_cid(bytes: &[u8]) -> usize {
    match ConnectionId::from_slice(bytes) {
      Ok(cid) => cid
        .len()
        .wrapping_add(usize::from(cid.is_empty()))
        .wrapping_add(cid.as_bytes().len()),
      Err(err) => err.len(),
    }
  }
}

no_panic_shim! {
  /// Shim over `packet_number::encode`, `EncodedPacketNumber::encode_bytes`, and `packet_number::decode`.
  fn shim_packet_number(
    full_pn: u64,
    largest_acked: Option<u64>,
    truncated_pn: u32,
    wire_bits: u8,
    out: &mut [u8],
  ) -> u64 {
    let mut acc = 0u64;
    if let Ok(enc) = packet_number::encode(full_pn, largest_acked) {
      acc = acc
        .wrapping_add(u64::from(enc.value()))
        .wrapping_add(enc.byte_len() as u64)
        .wrapping_add(u64::from(enc.len().wire_bits()))
        .wrapping_add(u64::from(enc.len().bit_len()))
        .wrapping_add(u64::from(enc.len().mask()));
      if let Ok(n) = enc.encode_bytes(out) {
        acc = acc.wrapping_add(n as u64);
      }
    }
    let len = PacketNumberLen::from_wire_bits(wire_bits);
    let decoded = packet_number::decode(largest_acked, truncated_pn, len);
    acc.wrapping_add(decoded)
  }
}

#[test]
fn cid_and_packet_number_are_panic_free() {
  assert!(shim_cid(black_box([1, 2, 3, 4].as_slice())) > 0);
  assert!(shim_cid(black_box([0u8; 25].as_slice())) > 0);

  let mut buf = [0u8; 4];
  let mut tiny = [0u8; 1];
  assert!(
    shim_packet_number(
      black_box(0xac_5c02),
      black_box(Some(0xab_e8b3)),
      black_box(0x9b32),
      black_box(1),
      black_box(buf.as_mut_slice()),
    ) > 0
  );
  assert_eq!(
    shim_packet_number(
      black_box(u64::MAX),
      black_box(None),
      black_box(0),
      black_box(0),
      black_box(tiny.as_mut_slice()),
    ),
    0
  );
}

// ── packet headers (Step 1, Step 2, DatagramIter, encoders) ──────────────────

no_panic_shim! {
  /// Shim over `decode_packet`, `decode_datagram`, `ProtectedPacket::decode_unprotected`,
  /// `decode_unprotected_long`, and `decode_unprotected_short`.
  fn shim_packet_decode(datagram: &[u8], local_cid_len: usize) -> usize {
    let mut acc = 0usize;
    if let Ok((consumed, pkt)) = decode_packet(datagram, local_cid_len) {
      acc = acc
        .wrapping_add(consumed)
        .wrapping_add(pkt.raw().len())
        .wrapping_add(usize::from(pkt.first_byte()))
        .wrapping_add(usize::from(pkt.fixed_bit()))
        .wrapping_add(pkt.version().unwrap_or(0) as usize)
        .wrapping_add(pkt.protected_offset().unwrap_or(0))
        .wrapping_add(pkt.hp_sample().map_or(0, |s| usize::from(s[0])));
      if let Ok(u) = pkt.decode_unprotected(pkt.raw()) {
        acc = acc
          .wrapping_add(usize::from(u.fixed_bit()))
          .wrapping_add(usize::from(u.reserved_bits()))
          .wrapping_add(usize::from(u.spin_bit().unwrap_or(false)))
          .wrapping_add(usize::from(u.key_phase().unwrap_or(false)))
          .wrapping_add(u.pn_len().as_usize())
          .wrapping_add(u.truncated_pn() as usize)
          .wrapping_add(u.payload_offset())
          .wrapping_add(u.payload().len());
      }
      match pkt {
        ProtectedPacket::Initial(p) => {
          acc = acc
            .wrapping_add(p.token().len())
            .wrapping_add(p.header_prefix().len())
            .wrapping_add(p.protected_part().len())
            .wrapping_add(p.payload_length());
        }
        ProtectedPacket::ZeroRtt(p) | ProtectedPacket::Handshake(p) => {
          acc = acc
            .wrapping_add(p.header_prefix().len())
            .wrapping_add(p.protected_part().len())
            .wrapping_add(p.payload_length());
        }
        ProtectedPacket::Short(p) => {
          acc = acc
            .wrapping_add(usize::from(p.spin_bit()))
            .wrapping_add(p.header_prefix().len())
            .wrapping_add(p.protected_part().len());
        }
        ProtectedPacket::Retry(p) => {
          acc = acc
            .wrapping_add(usize::from(p.unused_bits()))
            .wrapping_add(p.token().len())
            .wrapping_add(p.without_tag().len())
            .wrapping_add(usize::from(p.integrity_tag()[0]));
        }
        ProtectedPacket::VersionNegotiation(p) => {
          acc = acc
            .wrapping_add(usize::from(p.unused_bits()))
            .wrapping_add(p.dcid().len())
            .wrapping_add(p.scid().len());
          for v in p.supported_versions() {
            acc = acc.wrapping_add(v as usize);
          }
        }
        ProtectedPacket::UnknownVersion(p) => {
          acc = acc
            .wrapping_add(p.dcid().len())
            .wrapping_add(p.scid().len())
            .wrapping_add(p.payload().len());
        }
        _ => {}
      }
    }
    let mut iter = decode_datagram(datagram, local_cid_len);
    for item in &mut iter {
      match item {
        Ok(p) => acc = acc.wrapping_add(p.raw().len()),
        Err(_) => acc = acc.wrapping_add(1),
      }
    }
    acc = acc.wrapping_add(iter.remaining().len());
    if let Ok(u) = decode_unprotected_long(0xc0, datagram, 1) {
      acc = acc.wrapping_add(u.payload().len());
    }
    if let Ok(u) = decode_unprotected_short(0x40, datagram, 1) {
      acc = acc.wrapping_add(u.payload().len());
    }
    acc
  }
}

no_panic_shim! {
  /// Shim over `InitialHeader`, `LongHeader`, `ShortHeader`, `RetryHeader`,
  /// and `VersionNegotiationHeader` encoders.
  fn shim_packet_encode(
    dcid_bytes: &[u8],
    scid_bytes: &[u8],
    token: &[u8],
    versions: &[u32],
    out: &mut [u8],
  ) -> usize {
    let dcid = ConnectionId::from_slice(dcid_bytes).unwrap_or(ConnectionId::EMPTY);
    let scid = ConnectionId::from_slice(scid_bytes).unwrap_or(ConnectionId::EMPTY);
    let pn = EncodedPacketNumber::new(PacketNumberLen::Two, 0x0102);
    let mut acc = 0usize;

    let init = InitialHeader::new(dcid, scid, token, 20, pn)
      .with_fixed_bit(true)
      .with_reserved_bits(0);
    if let Ok(w) = init.encode(out) {
      acc = acc.wrapping_add(w.len()).wrapping_add(w.pn_offset());
    }
    let long = LongHeader::new(LongHeaderKind::Handshake, dcid, scid, 20, pn)
      .with_fixed_bit(true)
      .with_reserved_bits(0);
    if let Ok(w) = long.encode(out) {
      acc = acc.wrapping_add(w.len()).wrapping_add(usize::from(w.is_empty()));
    }
    let short = ShortHeader::new(dcid, true, false, pn)
      .with_fixed_bit(true)
      .with_reserved_bits(0);
    if let Ok(w) = short.encode(out) {
      acc = acc.wrapping_add(w.len());
    }
    let retry = RetryHeader::new(dcid, scid, token, [0x55; 16])
      .with_unused_bits(0x0a)
      .with_fixed_bit(true);
    if let Ok(n) = retry.encode(out) {
      acc = acc.wrapping_add(n);
    }
    let vn = VersionNegotiationHeader::new(dcid_bytes, scid_bytes, versions)
      .with_unused_bits(0x40);
    if let Ok(n) = vn.encode(out) {
      acc = acc.wrapping_add(n);
    }
    acc
  }
}

#[test]
fn packet_codecs_are_panic_free() {
  let mut out = [0u8; 128];
  let mut tiny = [0u8; 4];
  let versions = [VERSION_1];
  assert!(
    shim_packet_encode(
      black_box([1, 2, 3, 4].as_slice()),
      black_box([5, 6].as_slice()),
      black_box(b"tok".as_slice()),
      black_box(versions.as_slice()),
      black_box(out.as_mut_slice()),
    ) > 0
  );
  assert_eq!(
    shim_packet_encode(
      black_box([1, 2, 3, 4].as_slice()),
      black_box([5, 6].as_slice()),
      black_box(b"tok".as_slice()),
      black_box(versions.as_slice()),
      black_box(tiny.as_mut_slice()),
    ),
    0
  );
  assert!(shim_packet_decode(black_box(out.as_slice()), black_box(4)) > 0);
  assert!(shim_packet_decode(black_box([0x40, 1, 2, 3, 4, 5].as_slice()), black_box(4)) > 0);
  assert_eq!(
    shim_packet_decode(black_box([].as_slice()), black_box(0)),
    0
  );
}

// ── frames (decode, payload iterator, ACK ranges, encode, helpers) ───────────

no_panic_shim! {
  /// Shim over `decode_payload`, `decode_frame`, `AckFrame::ranges`,
  /// `Frame::allowed_in`, `Frame::is_ack_eliciting`, `Frame::is_probing`,
  /// `Frame::encoded_len`, and `Frame::encode`.
  fn shim_frame_decode_and_reencode(payload: &[u8], pt: PacketType, out: &mut [u8]) -> usize {
    let mut acc = 0usize;
    match decode_payload(payload) {
      Ok(mut iter) => {
        for item in &mut iter {
          match item {
            Ok(frame) => {
              acc = acc
                .wrapping_add(usize::from(frame.allowed_in(pt)))
                .wrapping_add(usize::from(frame.is_ack_eliciting()))
                .wrapping_add(usize::from(frame.is_probing()));
              if let Frame::Ack(ack) = frame {
                for r in ack.ranges() {
                  acc = acc
                    .wrapping_add(r.smallest() as usize)
                    .wrapping_add(r.largest() as usize);
                }
              }
              if let Ok(len) = frame.encoded_len() {
                acc = acc.wrapping_add(len);
              }
              if let Ok(n) = frame.encode(out) {
                acc = acc.wrapping_add(n);
              }
            }
            Err(err) => {
              acc = acc.wrapping_add(err.to_transport().map_or(1, |e| e.code() as usize));
            }
          }
        }
        acc = acc.wrapping_add(iter.remaining().len());
      }
      Err(err) => {
        acc = acc.wrapping_add(err.to_transport().map_or(1, |e| e.code() as usize));
      }
    }
    if let Ok((n, _)) = decode_frame(payload) {
      acc = acc.wrapping_add(n);
    }
    acc
  }
}

no_panic_shim! {
  /// Shim over `ack_encoded_len`, `encode_ack`, `StreamFrame::max_data_len`,
  /// `CryptoFrame::max_data_len`, and frame constructors.
  fn shim_frame_encode_helpers(
    val: u64,
    room: usize,
    data: &[u8],
    out: &mut [u8],
  ) -> usize {
    let mut acc = 0usize;
    acc = acc.wrapping_add(StreamFrame::max_data_len(val, val, true, room).unwrap_or(0));
    acc = acc.wrapping_add(StreamFrame::max_data_len(val, val, false, room).unwrap_or(0));
    acc = acc.wrapping_add(CryptoFrame::max_data_len(val, room).unwrap_or(0));

    if let (Ok(r1), Ok(r2)) = (AckRange::new(10, 12), AckRange::new(2, 5)) {
      let ranges = [r1, r2];
      let ecn = EcnCounts::new(1, 2, 3).ok();
      if let Ok(len) = ack_encoded_len(val, &ranges, ecn) {
        acc = acc.wrapping_add(len);
      }
      if let Ok(n) = encode_ack(val, &ranges, ecn, out) {
        acc = acc.wrapping_add(n);
      }
    }

    let cid = ConnectionId::from_slice(&[1, 2, 3, 4]).unwrap_or(ConnectionId::EMPTY);
    if let Ok(f) = ResetStreamFrame::new(val, 1, 2) {
      acc = acc.wrapping_add(Frame::ResetStream(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = StopSendingFrame::new(val, 1) {
      acc = acc.wrapping_add(Frame::StopSending(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = CryptoFrame::new(val, data) {
      acc = acc.wrapping_add(Frame::Crypto(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = NewTokenFrame::new(data) {
      acc = acc.wrapping_add(Frame::NewToken(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = StreamFrame::new(val, 0, data, true) {
      acc = acc.wrapping_add(Frame::Stream(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = StreamFrame::without_length(val, 4, data, false) {
      acc = acc.wrapping_add(Frame::Stream(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = MaxDataFrame::new(val) {
      acc = acc.wrapping_add(Frame::MaxData(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = MaxStreamDataFrame::new(val, val) {
      acc = acc.wrapping_add(Frame::MaxStreamData(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = MaxStreamsFrame::new(StreamDir::Bidi, val) {
      acc = acc.wrapping_add(Frame::MaxStreams(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = DataBlockedFrame::new(val) {
      acc = acc.wrapping_add(Frame::DataBlocked(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = StreamDataBlockedFrame::new(val, val) {
      acc = acc.wrapping_add(Frame::StreamDataBlocked(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = StreamsBlockedFrame::new(StreamDir::Uni, val) {
      acc = acc.wrapping_add(Frame::StreamsBlocked(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = NewConnectionIdFrame::new(val, 0, cid, [0xaa; 16]) {
      acc = acc.wrapping_add(Frame::NewConnectionId(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = RetireConnectionIdFrame::new(val) {
      acc = acc.wrapping_add(Frame::RetireConnectionId(f).encode(out).unwrap_or(0));
    }
    acc = acc.wrapping_add(Frame::PathChallenge(PathChallengeFrame::new([1; 8])).encode(out).unwrap_or(0));
    acc = acc.wrapping_add(Frame::PathResponse(PathResponseFrame::new([2; 8])).encode(out).unwrap_or(0));
    if let Ok(f) = ConnectionCloseFrame::transport(0x0a, 0x06, data) {
      acc = acc
        .wrapping_add(usize::from(f.transport_error().is_some()))
        .wrapping_add(usize::from(f.reason_str().is_some()))
        .wrapping_add(Frame::ConnectionClose(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = ConnectionCloseFrame::application(0x42, data) {
      acc = acc.wrapping_add(Frame::ConnectionClose(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = DatagramFrame::new(data) {
      acc = acc.wrapping_add(Frame::Datagram(f).encode(out).unwrap_or(0));
    }
    if let Ok(f) = DatagramFrame::without_length(data) {
      acc = acc.wrapping_add(Frame::Datagram(f).encode(out).unwrap_or(0));
    }
    acc
  }
}

#[test]
fn frame_codecs_are_panic_free() {
  let mut out = [0u8; 256];
  let mut tiny = [0u8; 2];
  // PADDING + PING + ACK + STREAM
  let payload = [
    0x00, 0x00, 0x01, 0x02, 0x05, 0x00, 0x00, 0x02, 0x0a, 0x04, 0x02, 0x61, 0x62,
  ];
  assert!(
    shim_frame_decode_and_reencode(
      black_box(payload.as_slice()),
      black_box(PacketType::OneRtt),
      black_box(out.as_mut_slice()),
    ) > 0
  );
  assert!(
    shim_frame_decode_and_reencode(
      black_box([].as_slice()),
      black_box(PacketType::Initial),
      black_box(tiny.as_mut_slice()),
    ) > 0
  );
  assert!(
    shim_frame_encode_helpers(
      black_box(16),
      black_box(1200),
      black_box(b"hello".as_slice()),
      black_box(out.as_mut_slice()),
    ) > 0
  );
  assert!(
    shim_frame_encode_helpers(
      black_box(u64::MAX),
      black_box(0),
      black_box([].as_slice()),
      black_box(tiny.as_mut_slice()),
    ) > 0
  );
}

// ── transport parameters ─────────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over `transport_params::decode`, `transport_params::encode`,
  /// `transport_params::encoded_len`, `transport_params::is_reserved_id`,
  /// `PreferredAddress::new`, and `TransportParameters` builders.
  fn shim_transport_params(
    input: &[u8],
    role: EndpointRole,
    seed: u64,
    out: &mut [u8],
  ) -> usize {
    let mut acc = usize::from(transport_params::is_reserved_id(seed));
    match transport_params::decode(input, role) {
      Ok(tp) => {
        acc = acc
          .wrapping_add(tp.max_idle_timeout() as usize)
          .wrapping_add(tp.max_udp_payload_size() as usize)
          .wrapping_add(tp.initial_max_data() as usize)
          .wrapping_add(usize::from(tp.ack_delay_exponent()))
          .wrapping_add(usize::from(tp.max_ack_delay()))
          .wrapping_add(usize::from(tp.disable_active_migration()))
          .wrapping_add(tp.active_connection_id_limit() as usize)
          .wrapping_add(tp.max_datagram_frame_size().unwrap_or(0) as usize);
        if let Ok(len) = transport_params::encoded_len(&tp, role, seed) {
          acc = acc.wrapping_add(len);
        }
        match transport_params::encode(&tp, role, seed, out) {
          Ok(n) => acc = acc.wrapping_add(n),
          Err(e) => {
            acc = acc.wrapping_add(e.to_transport().map_or(1, |t| t.code() as usize));
          }
        }
      }
      Err(err) => {
        acc = acc.wrapping_add(err.to_transport().map_or(1, |t| t.code() as usize));
      }
    }
    let cid = ConnectionId::from_slice(&[1, 2, 3, 4]).unwrap_or(ConnectionId::EMPTY);
    if let Ok(pref) = PreferredAddress::new(
      SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 443),
      SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 0, 0),
      cid,
      [0x33; 16],
    ) {
      acc = acc
        .wrapping_add(usize::from(pref.ipv4().port()))
        .wrapping_add(usize::from(pref.ipv6().port()))
        .wrapping_add(pref.cid().len())
        .wrapping_add(usize::from(pref.stateless_reset_token()[0]));
      let built = TransportParameters::new()
        .with_original_destination_connection_id(Some(cid))
        .with_stateless_reset_token(Some([0x11; 16]))
        .with_disable_active_migration(true)
        .with_preferred_address(Some(pref))
        .with_initial_source_connection_id(Some(cid))
        .with_retry_source_connection_id(Some(cid));
      if let Ok(built) = built
        .with_max_idle_timeout(seed)
        .and_then(|p| p.with_max_udp_payload_size(seed))
        .and_then(|p| p.with_initial_max_data(seed))
        .and_then(|p| p.with_initial_max_stream_data_bidi_local(seed))
        .and_then(|p| p.with_initial_max_stream_data_bidi_remote(seed))
        .and_then(|p| p.with_initial_max_stream_data_uni(seed))
        .and_then(|p| p.with_initial_max_streams_bidi(seed))
        .and_then(|p| p.with_initial_max_streams_uni(seed))
        .and_then(|p| p.with_ack_delay_exponent((seed & 0xff) as u8))
        .and_then(|p| p.with_max_ack_delay((seed & 0xffff) as u16))
        .and_then(|p| p.with_active_connection_id_limit(seed))
        .and_then(|p| p.with_max_datagram_frame_size(Some(seed)))
      {
        acc = acc.wrapping_add(built.initial_max_data() as usize);
      }
    }
    acc
  }
}

#[test]
fn transport_params_are_panic_free() {
  let mut wire = [0u8; 256];
  let mut out = [0u8; 256];
  let mut tiny = [0u8; 2];
  let tp = TransportParameters::new()
    .with_max_idle_timeout(30_000)
    .unwrap()
    .with_initial_max_data(65_536)
    .unwrap()
    .with_disable_active_migration(true)
    .with_max_datagram_frame_size(Some(65_535))
    .unwrap();
  let n = transport_params::encode(&tp, EndpointRole::Client, 99, &mut wire).unwrap();

  assert!(
    shim_transport_params(
      black_box(&wire[..n]),
      black_box(EndpointRole::Client),
      black_box(99),
      black_box(out.as_mut_slice()),
    ) > 0
  );
  assert!(
    shim_transport_params(
      black_box([0x01, 0x01, 0x05, 0x01, 0x01, 0x05].as_slice()),
      black_box(EndpointRole::Server),
      black_box(27),
      black_box(tiny.as_mut_slice()),
    ) > 0
  );
}

// ── time, limits, received & recovery ────────────────────────────────────────

no_panic_shim! {
  /// Shim over `Time` and `Limits` public methods.
  fn shim_time_and_limits(ns0: u64, ns1: u64, add_ms: u64, max_pkts: usize, max_items: usize) -> u64 {
    let t0 = Time::from_nanos(ns0);
    let t1 = Time::from_nanos(ns1);
    let shifted = t0.saturating_add(Duration::from_millis(add_ms));
    let elapsed = shifted.since(t1);
    let limits = Limits::new()
      .with_max_packets_in_flight(max_pkts)
      .with_max_items(max_items)
      .with_max_send_octets(ns0)
      .with_max_chunks(max_pkts)
      .with_max_crypto_octets(ns1)
      .with_stream_window(ns0)
      .with_congestion(if (ns0 & 1) == 0 {
        CongestionAlgorithm::Cubic
      } else {
        CongestionAlgorithm::NewReno
      });
    let mem = limits.max_memory::<[usize; 4]>();
    shifted
      .as_nanos()
      .wrapping_add(elapsed.as_nanos() as u64)
      .wrapping_add(limits.max_packets_in_flight() as u64)
      .wrapping_add(limits.max_items() as u64)
      .wrapping_add(mem.octets() as u64)
      .wrapping_add(mem.pieces() as u64)
  }
}

no_panic_shim! {
  /// Shim over `Received::is_new`, `insert`, `should_ack`, `ack_deadline`, `write`, and `ack_acked`.
  fn shim_received_insert_and_write(
    space: u8,
    now_ns: u64,
    pn0: u64,
    pn1: u64,
    flags: u8,
    room: usize,
    out: &mut [u8],
  ) -> usize {
    received_insert_and_write(space, now_ns, pn0, pn1, flags, room, out)
  }
}

no_panic_shim! {
  /// Shim over `Recovery::sent`.
  fn shim_recovery_sent(
    rec: &mut NoPanicRecovery,
    now_ns: u64,
    space: u8,
    size: u16,
    flags: u8,
  ) -> u64 {
    recovery_sent(rec, now_ns, space, size, flags)
  }
}

no_panic_shim! {
  /// Shim over `Recovery::handle_ack`.
  fn shim_recovery_handle_ack(
    rec: &mut NoPanicRecovery,
    now_ns: u64,
    space: u8,
    ack_wire: &[u8],
    delay_ns: u64,
    confirmed: bool,
  ) -> u64 {
    recovery_handle_ack(rec, now_ns, space, ack_wire, delay_ns, confirmed)
  }
}

no_panic_shim! {
  /// Shim over `Recovery::deadline` and `Recovery::handle_deadline`.
  fn shim_recovery_handle_deadline(
    rec: &mut NoPanicRecovery,
    now_ns: u64,
    client: bool,
    confirmed: bool,
    keys: [bool; 3],
    has_waiting: bool,
    may_send: bool,
  ) -> u64 {
    recovery_handle_deadline(rec, now_ns, client, confirmed, keys, has_waiting, may_send)
  }
}

no_panic_shim! {
  /// Shim over `Recovery::set_datagram`, `set_peer_max_ack_delay`, `idle`, `skip_next`, `discard`, `retry`, and `new_path`.
  fn shim_recovery_lifecycle(
    rec: &mut NoPanicRecovery,
    space: u8,
    datagram: u64,
    delay_ms: u64,
    mode: u8,
  ) -> u64 {
    recovery_lifecycle_ops(rec, space, datagram, delay_ms, mode)
  }
}

no_panic_shim! {
  /// Shim over `Recovery::new_path`, `PathState::probe_timeout`, and `Recovery::restore_path`.
  fn shim_recovery_restore_path(rec: &mut NoPanicRecovery, now_ns: u64) -> u64 {
    recovery_restore_path(rec, now_ns)
  }
}

#[test]
fn recovery_and_received_are_panic_free() {
  assert!(
    shim_time_and_limits(
      black_box(1_000_000),
      black_box(500_000),
      black_box(25),
      black_box(64),
      black_box(128),
    ) > 0
  );

  let mut out = [0u8; 64];
  let mut tiny = [0u8; 2];
  assert!(
    shim_received_insert_and_write(
      black_box(2),
      black_box(10_000_000),
      black_box(0),
      black_box(1),
      black_box(0b01_101_011),
      black_box(64),
      black_box(out.as_mut_slice()),
    ) > 0
  );
  assert!(
    shim_received_insert_and_write(
      black_box(0),
      black_box(u64::MAX),
      black_box(u64::MAX),
      black_box(0),
      black_box(0b110),
      black_box(2),
      black_box(tiny.as_mut_slice()),
    ) < usize::MAX
  );

  let limits = Limits::new()
    .with_max_packets_in_flight(32)
    .with_max_items(64);
  let mut rec = NoPanicRecovery::new(true, limits).expect("reserve");
  assert!(rec.push_item(2, 1));
  assert!(
    shim_recovery_sent(
      black_box(&mut rec),
      black_box(10_000_000),
      black_box(2),
      black_box(1_200),
      black_box(0b0101),
    ) > 0
  );
  assert!(
    shim_recovery_sent(
      black_box(&mut rec),
      black_box(20_000_000),
      black_box(2),
      black_box(40),
      black_box(0),
    ) > 0
  );

  let range = AckRange::new(0, 0).expect("range");
  let ecn = EcnCounts::new(1, 0, 0).ok();
  let mut ack_buf = [0u8; 32];
  let ack_len = encode_ack(0, &[range], ecn, &mut ack_buf).expect("encode ack");
  assert!(
    shim_recovery_handle_ack(
      black_box(&mut rec),
      black_box(40_000_000),
      black_box(2),
      black_box(&ack_buf[..ack_len]),
      black_box(1_000_000),
      black_box(true),
    ) > 0
  );
  assert!(
    shim_recovery_handle_deadline(
      black_box(&mut rec),
      black_box(2_000_000_000),
      black_box(true),
      black_box(false),
      black_box([true, true, true]),
      black_box(true),
      black_box(true),
    ) > 0
  );
  for mode in [0u8, 3] {
    assert!(
      shim_recovery_lifecycle(
        black_box(&mut rec),
        black_box(2),
        black_box(1_452),
        black_box(25),
        black_box(mode),
      ) > 0
    );
  }
  assert!(shim_recovery_restore_path(black_box(&mut rec), black_box(50_000_000)) > 0);
}

// ── streams, flow control & datagrams ────────────────────────────────────────

no_panic_shim! {
  /// Shim over `Streams::receive`, `receive_crypto`, `handle_reset_stream`,
  /// `handle_max_*`, `read`, and `consume`.
  fn shim_streams_receive(
    s: &mut NoPanicStreams,
    frame_wire: &[u8],
    level: u8,
    take_cap: usize,
  ) -> u64 {
    streams_receive(s, frame_wire, level, take_cap)
  }
}

no_panic_shim! {
  /// Shim over `Streams::write_again`.
  fn shim_streams_write_octets(
    s: &mut NoPanicStreams,
    level: u8,
    allow_items: u8,
    out: &mut [u8],
  ) -> usize {
    streams_write_octets(s, level, allow_items, out)
  }
}

no_panic_shim! {
  /// Shim over `Streams::write_control` and `Streams::write_datagram`.
  fn shim_streams_write_control(
    s: &mut NoPanicStreams,
    allow_items: u8,
    max_empty_packet: usize,
    out: &mut [u8],
  ) -> usize {
    streams_write_control(s, allow_items, max_empty_packet, out)
  }
}

no_panic_shim! {
  /// Shim over `Streams::settle`.
  fn shim_streams_settle(
    s: &mut NoPanicStreams,
    kind: u8,
    a: u32,
    b: u32,
    len: u16,
    lost: bool,
  ) -> u64 {
    streams_settle(s, kind, a, b, len, lost)
  }
}

#[test]
fn streams_are_panic_free() {
  let limits = Limits::new()
    .with_max_local_bidi_streams(4)
    .with_max_local_uni_streams(4)
    .with_max_peer_bidi_streams(4)
    .with_max_peer_uni_streams(4)
    .with_max_chunks(16)
    .with_max_items(64)
    .with_max_crypto_octets(4_096)
    .with_max_datagrams(8)
    .with_connection_window(16_384)
    .with_stream_window(8_192);
  let mut st = NoPanicStreams::new(true, limits).expect("reserve streams");

  let mut sf_buf = [0u8; 64];
  let sf = Frame::Stream(StreamFrame::new(1, 0, b"hello", false).expect("stream frame"));
  let sf_len = sf.encode(&mut sf_buf).expect("encode stream frame");

  assert!(
    shim_streams_receive(
      black_box(&mut st),
      black_box(&sf_buf[..sf_len]),
      black_box(2),
      black_box(64),
    ) > 0
  );

  let mut out = [0u8; 256];
  assert!(
    shim_streams_write_octets(
      black_box(&mut st),
      black_box(2),
      black_box(8),
      black_box(out.as_mut_slice()),
    ) > 0
  );
  assert!(
    shim_streams_write_control(
      black_box(&mut st),
      black_box(8),
      black_box(1_200),
      black_box(out.as_mut_slice()),
    ) > 0
  );
  assert!(
    shim_streams_settle(
      black_box(&mut st),
      black_box(5),
      black_box(0),
      black_box(0),
      black_box(0),
      black_box(true),
    ) > 0
  );
}

// ── packet protection, key updates, tokens, Retry & resets ───────────────────

no_panic_shim! {
  /// Shim over `Levels::seal`, `DataKeys::seal`, and `seal_packet`.
  fn shim_keys_seal(
    keys: &mut NoPanicKeys,
    now_ns: u64,
    is_short: bool,
    is_close: bool,
    number: u64,
    packet: &mut [u8],
  ) -> usize {
    keys_seal(keys, now_ns, is_short, is_close, number, packet)
  }
}

no_panic_shim! {
  /// Shim over `Levels::open`, `DataKeys::open`, and `DataKeys::acked`.
  fn shim_keys_open(
    keys: &mut NoPanicKeys,
    now_ns: u64,
    pto_ns: u64,
    is_short: bool,
    at: usize,
    largest: Option<u64>,
    packet: &mut [u8],
  ) -> usize {
    keys_open(keys, now_ns, pto_ns, is_short, at, largest, packet)
  }
}

no_panic_shim! {
  /// Shim over `Levels::deadline`, `Levels::handle_deadline`, `DataKeys::want_change`,
  /// `DataKeys::take_next_owed`, and `DataKeys::bring_next`.
  fn shim_keys_move_on(keys: &mut NoPanicKeys, now_ns: u64, next: u64) -> usize {
    keys_move_on(keys, now_ns, next)
  }
}

no_panic_shim! {
  /// Shim over `write_token`.
  fn shim_token_write(
    salt: [u8; 16],
    ids: Option<(&[u8], &[u8])>,
    to: SocketAddr,
    date: u64,
    out: &mut [u8; MAX_TOKEN_LEN],
  ) -> usize {
    token_write(salt, ids, to, date, out)
  }
}

no_panic_shim! {
  /// Shim over `read_token`.
  fn shim_token_read(
    token: &[u8],
    from: SocketAddr,
    id: &[u8],
    date: u64,
    age_secs: u64,
  ) -> usize {
    token_read(token, from, id, date, age_secs)
  }
}

no_panic_shim! {
  /// Shim over `write_retry` and `check_retry`.
  fn shim_retry(first_id: &[u8], id: &[u8], token: &[u8], out: &mut [u8]) -> usize {
    retry_write_and_check(first_id, id, token, out)
  }
}

no_panic_shim! {
  /// Shim over `write_reset`, `last_octets`, and `is_reset`.
  fn shim_reset(
    id: &[u8],
    answered: usize,
    chance: &[u8; RESET_CHANCE],
    out: &mut [u8],
  ) -> usize {
    reset_write_and_find(id, answered, chance, out)
  }
}

#[test]
fn packet_protection_is_panic_free() {
  // It opens what it has sealed itself, so its keys change from packet to packet.
  let mut keys = NoPanicKeys::new(1);
  for number in 0..4u64 {
    let now_ns = number * 1_000_000_000;
    for is_short in [true, false] {
      let mut packet = [0u8; 64];
      let at = if is_short { 1 } else { 9 };
      assert_eq!(
        shim_keys_seal(
          black_box(&mut keys),
          black_box(now_ns),
          black_box(is_short),
          black_box(false),
          black_box(number),
          black_box(packet.as_mut_slice()),
        ),
        at
      );
      assert_eq!(
        shim_keys_open(
          black_box(&mut keys),
          black_box(now_ns),
          black_box(1_000),
          black_box(is_short),
          black_box(at),
          black_box(number.checked_sub(1)),
          black_box(packet.as_mut_slice()),
        ),
        64 - at - 1 - 16
      );
    }
    assert!(
      shim_keys_move_on(
        black_box(&mut keys),
        black_box(now_ns),
        black_box(number + 1)
      ) > 0
    );
  }
  // A number that was sealed already, and a packet without a sample.
  assert_eq!(
    shim_keys_seal(
      black_box(&mut keys),
      black_box(u64::MAX),
      black_box(true),
      black_box(true),
      black_box(0),
      black_box([0u8; 64].as_mut_slice()),
    ),
    1
  );
  assert_eq!(
    shim_keys_open(
      black_box(&mut keys),
      black_box(u64::MAX),
      black_box(u64::MAX),
      black_box(true),
      black_box(usize::MAX),
      black_box(Some(u64::MAX)),
      black_box([0u8; 40].as_mut_slice()),
    ),
    usize::MAX
  );
}

#[test]
fn tokens_retries_and_resets_are_panic_free() {
  let home = SocketAddr::from(([192, 0, 2, 1], 443));
  let (first_id, id) = ([1u8; 8], [2u8; 20]);
  let mut token = [0u8; MAX_TOKEN_LEN];
  let len = 89;
  assert_eq!(
    shim_token_write(
      black_box([3; 16]),
      black_box(Some((first_id.as_slice(), id.as_slice()))),
      black_box(home),
      black_box(1_000),
      black_box(&mut token),
    ),
    len
  );
  assert_eq!(
    shim_token_read(
      black_box(&token[..len]),
      black_box(home),
      black_box(id.as_slice()),
      black_box(1_001),
      black_box(15),
    ),
    12
  );
  assert_eq!(
    shim_token_read(
      black_box([0u8; 300].as_slice()),
      black_box(home),
      black_box(id.as_slice()),
      black_box(0),
      black_box(u64::MAX),
    ),
    1
  );

  let mut out = [0u8; 256];
  assert_eq!(
    shim_retry(
      black_box(first_id.as_slice()),
      black_box(id.as_slice()),
      black_box(&token[..len]),
      black_box(out.as_mut_slice()),
    ),
    7 + 8 + 20 + len + 16 + 1
  );
  assert_eq!(
    shim_retry(
      black_box([].as_slice()),
      black_box(id.as_slice()),
      black_box([].as_slice()),
      black_box([0u8; 4].as_mut_slice()),
    ),
    usize::MAX
  );

  assert_eq!(
    shim_reset(
      black_box(id.as_slice()),
      black_box(1_200),
      black_box(&[0xff; RESET_CHANCE]),
      black_box(out.as_mut_slice()),
    ),
    62
  );
  assert_eq!(
    shim_reset(
      black_box([].as_slice()),
      black_box(0),
      black_box(&[0; RESET_CHANCE]),
      black_box([].as_mut_slice()),
    ),
    1
  );
}

// ── connection IDs ───────────────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over `Ids` per-packet and per-frame operations.
  fn shim_ids_packet_ops(
    ids: &mut NoPanicIds,
    seq: u64,
    rpt: u64,
    cid_bytes: &[u8],
    tok_bytes: [u8; 16],
    flags: u8,
  ) -> u64 {
    ids_packet_ops(ids, seq, rpt, cid_bytes, tok_bytes, flags)
  }
}

#[test]
fn ids_are_panic_free() {
  let mut ids = NoPanicIds::new(&[1, 2, 3, 4, 5, 6, 7, 8], &[9, 10, 11, 12, 13, 14, 15, 16]);
  assert!(
    shim_ids_packet_ops(
      black_box(&mut ids),
      black_box(1),
      black_box(0),
      black_box([0x11u8; 8].as_slice()),
      black_box([0xaa; 16]),
      black_box(0b0001_1001),
    ) > 0
  );
  assert!(
    shim_ids_packet_ops(
      black_box(&mut ids),
      black_box(2),
      black_box(1),
      black_box([0x22u8; 8].as_slice()),
      black_box([0xbb; 16]),
      black_box(0b0010_0110),
    ) > 0
  );
}

// ── connection parameters & config ───────────────────────────────────────────

no_panic_shim! {
  /// Shim over `parameters::peers`.
  fn shim_params_peers(
    is_client: bool,
    octets: &[u8],
    first_id: &[u8],
    retry_id: Option<&[u8]>,
    theirs: &[u8],
    then_octets: Option<&[u8]>,
  ) -> u64 {
    params_peers(is_client, octets, first_id, retry_id, theirs, then_octets)
  }
}

no_panic_shim! {
  /// Shim over `parameters::remembered`.
  fn shim_params_remembered(octets: &[u8]) -> u64 {
    params_remembered(octets)
  }
}

no_panic_shim! {
  /// Shim over `Config::keeps`.
  fn shim_params_config_keeps(
    connection_window: u64,
    stream_window: u64,
    datagram_frame: Option<u64>,
    then: &[u8],
  ) -> bool {
    params_config_keeps(connection_window, stream_window, datagram_frame, then)
  }
}

#[test]
fn params_are_panic_free() {
  let first = [1u8; 8];
  let theirs = [2u8; 8];
  let mut wire = [0u8; 256];
  let tp = TransportParameters::new()
    .with_original_destination_connection_id(Some(ConnectionId::from_slice(&first).unwrap()))
    .with_initial_source_connection_id(Some(ConnectionId::from_slice(&theirs).unwrap()))
    .with_initial_max_data(65_536)
    .unwrap()
    .with_active_connection_id_limit(5)
    .unwrap();
  let n = transport_params::encode(&tp, EndpointRole::Server, 7, &mut wire).unwrap();

  assert!(
    shim_params_peers(
      black_box(true),
      black_box(&wire[..n]),
      black_box(first.as_slice()),
      black_box(None),
      black_box(theirs.as_slice()),
      black_box(Some(&wire[..n])),
    ) > 0
  );
  assert!(
    shim_params_peers(
      black_box(false),
      black_box([0xff, 0xff].as_slice()),
      black_box(first.as_slice()),
      black_box(Some(theirs.as_slice())),
      black_box(theirs.as_slice()),
      black_box(None),
    ) > 0
  );
  assert!(shim_params_remembered(black_box(&wire[..n])) > 0);
  assert_eq!(
    shim_params_remembered(black_box([0xff, 0xff].as_slice())),
    0
  );
  assert!(shim_params_config_keeps(
    black_box(65_536),
    black_box(65_536),
    black_box(Some(1_200)),
    black_box(&wire[..n]),
  ));
  assert!(!shim_params_config_keeps(
    black_box(1_024),
    black_box(1_024),
    black_box(None),
    black_box(&wire[..n]),
  ));
}

// ── connection end / idle / keep-alive ───────────────────────────────────────

no_panic_shim! {
  /// Shim over `End` per-packet and per-timer operations.
  fn shim_end_packet_ops(
    end: &mut NoPanicEnd,
    now_ns: u64,
    pto_ns: u64,
    mode: u8,
    room: usize,
    text: &[u8],
  ) -> u64 {
    end_packet_ops(end, now_ns, pto_ns, mode, room, text)
  }
}

#[test]
fn end_is_panic_free() {
  let mut end = NoPanicEnd::new(1_000_000, 30_000, Some(5_000), 10_000);
  let text = b"closing \xc3\xa9 reason";
  assert!(
    shim_end_packet_ops(
      black_box(&mut end),
      black_box(2_000_000),
      black_box(100_000_000),
      black_box(0b0_1000),
      black_box(64),
      black_box(text.as_slice()),
    ) > 0
  );
  assert!(
    shim_end_packet_ops(
      black_box(&mut end),
      black_box(3_000_000),
      black_box(100_000_000),
      black_box(0b1_0011),
      black_box(12),
      black_box(text.as_slice()),
    ) > 0
  );
  assert!(
    shim_end_packet_ops(
      black_box(&mut end),
      black_box(u64::MAX),
      black_box(u64::MAX),
      black_box(0b0_0110),
      black_box(2),
      black_box(text.as_slice()),
    ) > 0
  );
}

// ── Paths state machine ──────────────────────────────────────────────────────

no_panic_shim! {
  fn shim_paths_packet_ops(
    paths: &mut NoPanicPaths,
    now_ns: u64,
    local: SocketAddr,
    peer: SocketAddr,
    octets: usize,
    data: [u8; 8],
    op: u8,
  ) -> u64 {
    paths_packet_ops(paths, now_ns, local, peer, octets, data, op)
  }
}

#[test]
fn paths_is_panic_free() {
  let local = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4433));
  let peer_a = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 5000));
  let peer_b = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 2), 5001));
  let mut paths = NoPanicPaths::new(false, true, local, peer_a);
  for op in 0u8..48 {
    let peer = if (op & 1) == 0 { peer_a } else { peer_b };
    black_box(shim_paths_packet_ops(
      black_box(&mut paths),
      black_box(u64::from(op).saturating_mul(100_000_000)),
      black_box(local),
      black_box(peer),
      black_box(1_200),
      black_box([op; 8]),
      black_box(op),
    ));
  }
}

// ── Endpoint Table ───────────────────────────────────────────────────────────

no_panic_shim! {
  fn shim_table_packet_ops(
    table: &mut NoPanicTable,
    place: u32,
    generation: u32,
    peer: SocketAddr,
    id_bytes: &[u8],
    token_bytes: [u8; 16],
    op: u8,
  ) -> u64 {
    table_packet_ops(table, place, generation, peer, id_bytes, token_bytes, op)
  }
}

#[test]
fn table_is_panic_free() {
  let mut table = NoPanicTable::new(8, [0x42; 16]).expect("table allocates");
  let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 5000));
  let id = [1u8, 2, 3, 4, 5, 6, 7, 8];
  for op in 0u8..16 {
    black_box(shim_table_packet_ops(
      black_box(&mut table),
      black_box(0),
      black_box(0),
      black_box(peer),
      black_box(id.as_slice()),
      black_box([op; 16]),
      black_box(op),
    ));
  }
}

// ── Server Attempts & UsedTokens ─────────────────────────────────────────────

no_panic_shim! {
  #[allow(clippy::too_many_arguments)]
  fn shim_attempts_packet_ops(
    attempts: &mut NoPanicAttempts,
    now_ns: u64,
    local: SocketAddr,
    peer: SocketAddr,
    to_bytes: &[u8],
    from_bytes: &[u8],
    octets: usize,
    slot: u32,
    op: u8,
  ) -> u64 {
    attempts_packet_ops(
      attempts, now_ns, local, peer, to_bytes, from_bytes, octets, slot, op,
    )
  }
}

no_panic_shim! {
  #[allow(clippy::too_many_arguments)]
  fn shim_attempts_judge_and_refuse(
    used: &mut NoPanicTwoPeriods,
    token: &[u8],
    from: SocketAddr,
    to_bytes: &[u8],
    from_bytes: &[u8],
    now_ns: u64,
    date: u64,
    salt: [u8; 16],
    out: &mut [u8],
  ) -> usize {
    attempts_judge_and_refuse(used, token, from, to_bytes, from_bytes, now_ns, date, salt, out)
  }
}

#[test]
fn attempts_is_panic_free() {
  let mut attempts = NoPanicAttempts::new(8, 4, 32_768).expect("attempts allocates");
  let mut used = NoPanicTwoPeriods::new(16, 60, [0x42; 16]).expect("two periods allocates");
  let local = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 443));
  let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 5000));
  let to = [1u8; 8];
  let from = [2u8; 8];
  for op in 0u8..24 {
    black_box(shim_attempts_packet_ops(
      black_box(&mut attempts),
      black_box(u64::from(op).saturating_mul(1_000_000_000)),
      black_box(local),
      black_box(peer),
      black_box(to.as_slice()),
      black_box(from.as_slice()),
      black_box(1_200),
      black_box(0),
      black_box(op),
    ));
  }
  let mut out = [0u8; 128];
  black_box(shim_attempts_judge_and_refuse(
    black_box(&mut used),
    black_box([0u8; 32].as_slice()),
    black_box(peer),
    black_box(to.as_slice()),
    black_box(from.as_slice()),
    black_box(1_000_000),
    black_box(1_700_000_000),
    black_box([7u8; 16]),
    black_box(out.as_mut_slice()),
  ));
}

// ── MTU discovery & black-hole detector ──────────────────────────────────────

no_panic_shim! {
  #[allow(clippy::too_many_arguments)]
  fn shim_mtu_packet_ops(
    mtu: &mut NoPanicMtu,
    now_ns: u64,
    at_ns: u64,
    number: u64,
    size: u16,
    rtt_ms: u64,
    is_probe: bool,
    op: u8,
  ) -> u64 {
    mtu_packet_ops(mtu, now_ns, at_ns, number, size, rtt_ms, is_probe, op)
  }
}

#[test]
fn mtu_is_panic_free() {
  let mut mtu = NoPanicMtu::new(0, 1_452);
  for op in 0u8..32 {
    black_box(shim_mtu_packet_ops(
      black_box(&mut mtu),
      black_box(u64::from(op).saturating_mul(1_000_000_000)),
      black_box(u64::from(op).saturating_mul(500_000_000)),
      black_box(u64::from(op)),
      black_box(1_452),
      black_box(50),
      black_box((op & 1) != 0),
      black_box(op),
    ));
  }
}

// ── endpoint stranger handling (Nobody & destination) ───────────────────────

no_panic_shim! {
  /// Shim over `endpoint::nobody::destination`.
  fn shim_nobody_destination(datagram: &[u8], id_len: usize) -> usize {
    nobody_destination(datagram, id_len)
  }
}

no_panic_shim! {
  /// Shim over `Nobody::answer` (Version Negotiation and stateless resets).
  fn shim_nobody_answer(
    nobody: &mut NoPanicNobody,
    now_ns: u64,
    datagram: &[u8],
    id_len: usize,
    seed: u8,
    out: &mut [u8],
  ) -> usize {
    nobody_answer(nobody, now_ns, datagram, id_len, seed, out)
  }
}

#[test]
fn nobody_is_panic_free() {
  let mut nobody = NoPanicNobody::new();
  let mut out = [0u8; 600];

  // Short header reset path.
  let mut short = [0x41u8; 64];
  short[1..9].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
  assert!(shim_nobody_destination(black_box(short.as_slice()), black_box(8)) > 0);
  assert!(
    shim_nobody_answer(
      black_box(&mut nobody),
      black_box(0),
      black_box(short.as_slice()),
      black_box(8),
      black_box(0x5a),
      black_box(out.as_mut_slice()),
    ) >= 21
  );

  // Unknown-version long header Version Negotiation path.
  let mut unk = [0xaa; 1_200];
  unk[0] = 0xc0;
  unk[1..5].copy_from_slice(&0x1a2a_3a4au32.to_be_bytes());
  unk[5] = 8;
  unk[14] = 8;
  assert!(shim_nobody_destination(black_box(unk.as_slice()), black_box(8)) > 0);
  assert!(
    shim_nobody_answer(
      black_box(&mut nobody),
      black_box(1_000_000),
      black_box(unk.as_slice()),
      black_box(8),
      black_box(0x11),
      black_box(out.as_mut_slice()),
    ) > 0
  );

  // Empty & tiny buffer failure paths.
  assert_eq!(
    shim_nobody_destination(black_box([].as_slice()), black_box(8)),
    0
  );
  assert_eq!(
    shim_nobody_answer(
      black_box(&mut nobody),
      black_box(u64::MAX),
      black_box([].as_slice()),
      black_box(25),
      black_box(0),
      black_box([].as_mut_slice()),
    ),
    0
  );
}

no_panic_shim! {
  /// Shim over non-allocating `Packets::{begin, pad, seal}` and setters.
  fn shim_packets_build_and_seal(
    p: &mut NoPanicPackets,
    now_ns: u64,
    mode: u8,
    out: &mut [u8],
  ) -> usize {
    packets_build_and_seal(p, now_ns, mode, out)
  }
}

no_panic_shim! {
  /// Shim over `Packets::next`.
  fn shim_packets_next(p: &NoPanicPackets, rest: &[u8]) -> usize {
    packets_next(p, rest)
  }
}

no_panic_shim! {
  /// Shim over `Packets::open`.
  fn shim_packets_open(
    p: &mut NoPanicPackets,
    now_ns: u64,
    kind_bits: u8,
    number_at: usize,
    packet: &mut [u8],
  ) -> usize {
    packets_open(p, now_ns, kind_bits, number_at, packet)
  }
}

no_panic_shim! {
  /// Shim over `Packets::act_ack`.
  fn shim_packets_act_ack(
    p: &mut NoPanicPackets,
    now_ns: u64,
    kind_bits: u8,
    number: u64,
    generation: u64,
    frame_bytes: &[u8],
  ) -> usize {
    packets_act_ack(p, now_ns, kind_bits, number, generation, frame_bytes)
  }
}

no_panic_shim! {
  /// Shim over `Packets::act_frame`.
  fn shim_packets_act_frame(
    p: &mut NoPanicPackets,
    now_ns: u64,
    kind_bits: u8,
    number: u64,
    generation: u64,
    frame_bytes: &[u8],
  ) -> usize {
    packets_act_frame(p, now_ns, kind_bits, number, generation, frame_bytes)
  }
}

no_panic_shim! {
  /// Shim over `Packets::note`.
  fn shim_packets_note(
    p: &mut NoPanicPackets,
    now_ns: u64,
    kind_bits: u8,
    number: u64,
    asks: bool,
    ecn_bits: u8,
  ) -> usize {
    packets_note(p, now_ns, kind_bits, number, asks, ecn_bits)
  }
}

#[test]
fn packets_hot_paths_are_panic_free() {
  let mut p = NoPanicPackets::new(true).expect("pre-reserved NoPanicPackets");
  let mut out = [0u8; 1_200];
  assert!(
    shim_packets_build_and_seal(
      black_box(&mut p),
      black_box(1_000_000),
      black_box(0x23),
      black_box(out.as_mut_slice()),
    ) > 0
  );
  assert!(shim_packets_next(black_box(&p), black_box(out.as_slice())) > 0);
  assert!(
    shim_packets_open(
      black_box(&mut p),
      black_box(2_000_000),
      black_box(3),
      black_box(9),
      black_box(out.as_mut_slice()),
    ) > 0
  );
  let ack_wire: &[u8] = &[0x02, 0x00, 0x00, 0x00, 0x00];
  assert!(
    shim_packets_act_ack(
      black_box(&mut p),
      black_box(2_000_000),
      black_box(7),
      black_box(0),
      black_box(0),
      black_box(ack_wire),
    ) > 0
  );
  let mut sf_buf = [0u8; 64];
  let sf = Frame::Stream(StreamFrame::new(1, 0, b"hi", false).expect("stream frame"));
  let sf_len = sf.encode(&mut sf_buf).expect("encode stream frame");
  assert!(
    shim_packets_act_frame(
      black_box(&mut p),
      black_box(2_000_000),
      black_box(7),
      black_box(0),
      black_box(0),
      black_box(&sf_buf[..sf_len]),
    ) > 0
  );
  assert!(
    shim_packets_note(
      black_box(&mut p),
      black_box(2_000_000),
      black_box(3),
      black_box(0),
      black_box(true),
      black_box(0),
    ) > 0
  );
}

// ── Connection timers, events & handshake lifecycle ──────────────────────────

no_panic_shim! {
  /// Shim over `Connection::{deadline, handle_deadline, poll_event, path, is_over, close}`.
  fn shim_connection_timers_and_events(
    conn: &mut NoPanicConnection,
    now_ns: u64,
    close_code: u64,
    do_close: bool,
  ) -> u64 {
    connection_timers_and_events(conn, now_ns, close_code, do_close)
  }
}

no_panic_shim! {
  /// Shim over `Connection::{local_parameters, peer_parameters, install_handshake,
  /// install_data, handshake_complete, bring_next_keys, fail}`.
  #[allow(clippy::too_many_arguments)]
  fn shim_connection_handshake_ops(
    conn: &mut NoPanicConnection,
    now_ns: u64,
    seed: u64,
    params_wire: &[u8],
    op: u8,
    alert: u8,
    out: &mut [u8],
  ) -> usize {
    connection_handshake_ops(conn, now_ns, seed, params_wire, op, alert, out)
  }
}

#[test]
fn connection_lifecycle_is_panic_free() {
  let local = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 50_000));
  let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 443));
  let mut conn = NoPanicConnection::new(local, peer).expect("pre-reserved connection");
  let mut out = [0u8; 256];

  for op in 0u8..6 {
    assert!(
      shim_connection_handshake_ops(
        black_box(&mut conn),
        black_box(2_000_000),
        black_box(42),
        black_box([0xff, 0xff].as_slice()),
        black_box(op),
        black_box(0x28),
        black_box(out.as_mut_slice()),
      ) > 0
    );
  }
  assert!(
    shim_connection_timers_and_events(
      black_box(&mut conn),
      black_box(5_000_000),
      black_box(7),
      black_box(true),
    ) > 0
  );
}

// ── the lie-check: this file's own guard against going vacuous ────────────────
#[cfg(feature = "test-no-panic-lie")]
no_panic_shim! {
  /// A shim with a reachable panic, fed the same way the real ones are.
  #[allow(clippy::indexing_slicing)]
  fn shim_lie(input: &[u8]) -> u8 {
    input[0]
  }
}

/// Building this test with `--features test-no-panic-lie --release` must fail to link.
#[cfg(feature = "test-no-panic-lie")]
#[test]
fn the_link_proof_is_not_vacuous() {
  assert_eq!(shim_lie(black_box(b"x".as_slice())), b'x');
}
