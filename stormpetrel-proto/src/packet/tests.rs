use super::*;
use crate::packet_number::{EncodedPacketNumber, PacketNumberLen};

#[test]
fn coalesced_datagram_yields_all_packets_and_stops_on_damage() {
  let dcid = ConnectionId::from_slice(&[1, 2, 3, 4]).unwrap();
  let scid = ConnectionId::from_slice(&[5, 6]).unwrap();
  let pn = EncodedPacketNumber::new(PacketNumberLen::Two, 7);

  let mut datagram = std::vec::Vec::new();

  // Packet 1: Initial with 20-byte dummy payload.
  let init_hdr = InitialHeader::new(dcid, scid, b"tok", 20, pn);
  let mut buf = [0u8; 64];
  let w1 = init_hdr.encode(&mut buf).unwrap();
  datagram.extend_from_slice(&buf[..w1.len()]);
  datagram.extend_from_slice(&[0xaa; 20]);

  // Packet 2: Handshake with 20-byte dummy payload.
  let hs_hdr = LongHeader::new(LongHeaderKind::Handshake, dcid, scid, 20, pn);
  let w2 = hs_hdr.encode(&mut buf).unwrap();
  datagram.extend_from_slice(&buf[..w2.len()]);
  datagram.extend_from_slice(&[0xbb; 20]);

  // Packet 3: Short header with 5-byte dummy payload.
  let sh_hdr = ShortHeader::new(
    dcid,
    true,
    true,
    EncodedPacketNumber::new(PacketNumberLen::One, 9),
  );
  let w3 = sh_hdr.encode(&mut buf).unwrap();
  datagram.extend_from_slice(&buf[..w3.len()]);
  datagram.extend_from_slice(&[0xcc; 5]);

  let mut iter = decode_datagram(&datagram, dcid.len());
  let p1 = iter.next().unwrap().unwrap();
  assert!(p1.is_initial());
  let p2 = iter.next().unwrap().unwrap();
  assert!(p2.is_handshake());
  let p3 = iter.next().unwrap().unwrap();
  assert!(p3.is_short());
  assert!(iter.next().is_none());
  assert!(iter.next().is_none());

  // Now truncate the second packet inside the datagram.
  let damaged_len = w1.len() + 20 + 3;
  let mut damaged = decode_datagram(&datagram[..damaged_len], dcid.len());
  assert!(damaged.next().unwrap().is_ok());
  assert!(damaged.next().unwrap().is_err());
  assert!(damaged.next().is_none());
  assert!(damaged.remaining().is_empty());
}

#[test]
fn zero_length_long_header_yields_and_continues_datagram() {
  let dcid = ConnectionId::from_slice(&[1, 2, 3, 4]).unwrap();
  let scid = ConnectionId::from_slice(&[5, 6]).unwrap();

  let mut datagram = std::vec::Vec::new();
  // Hand-built Initial header with Length = 0 (too short to open, but its end
  // is known per RFC 9000 §12.2 so coalesced packets behind it still parse).
  datagram.push(0xc0);
  datagram.extend_from_slice(&VERSION_1.to_be_bytes());
  datagram.push(dcid.len() as u8);
  datagram.extend_from_slice(dcid.as_bytes());
  datagram.push(scid.len() as u8);
  datagram.extend_from_slice(scid.as_bytes());
  datagram.push(0x00); // token_len = 0
  datagram.push(0x00); // Length = 0
  let zero_end = datagram.len();

  // Trailing valid Short packet in the same datagram.
  let sh_hdr = ShortHeader::new(
    dcid,
    false,
    false,
    EncodedPacketNumber::new(PacketNumberLen::One, 7),
  );
  let mut buf = [0u8; 64];
  let ws = sh_hdr.encode(&mut buf).unwrap();
  datagram.extend_from_slice(&buf[..ws.len()]);
  datagram.extend_from_slice(&[0xdd; 20]);

  let mut iter = decode_datagram(&datagram, dcid.len());
  let p1 = iter.next().unwrap().unwrap();
  let ProtectedPacket::Initial(init) = p1 else {
    panic!("expected zero-length Initial packet");
  };
  assert_eq!(init.raw().len(), zero_end);
  assert_eq!(init.payload_length(), 0);
  assert!(init.protected_part().is_empty());
  assert!(init.hp_sample().is_none());
  assert!(matches!(
    p1.decode_unprotected(init.raw()),
    Err(PacketError::Truncated(_))
  ));

  let p2 = iter.next().unwrap().unwrap();
  assert!(p2.is_short());
  let unprot = p2.decode_unprotected(p2.raw()).unwrap();
  assert_eq!(unprot.truncated_pn(), 7);
  assert_eq!(unprot.payload(), &[0xdd; 20]);
  assert!(iter.next().is_none());
}

#[test]
fn version_negotiation_allows_255_byte_cids() {
  let dcid = [0x11u8; 255];
  let scid = [0x22u8; 255];
  let versions = [VERSION_1, 0x1a2a_3a4a];
  let hdr = VersionNegotiationHeader::new(&dcid, &scid, &versions).with_unused_bits(0x55);
  let mut buf = [0u8; 600];
  let n = hdr.encode(&mut buf).unwrap();
  let (consumed, pkt) = decode_packet(&buf[..n], 0).unwrap();
  assert_eq!(consumed, n);
  let ProtectedPacket::VersionNegotiation(vn) = pkt else {
    panic!("expected VersionNegotiation");
  };
  assert_eq!(vn.unused_bits(), 0x55);
  assert_eq!(vn.dcid(), &dcid);
  assert_eq!(vn.scid(), &scid);
  let got: std::vec::Vec<u32> = vn.supported_versions().collect();
  assert_eq!(got, versions);
}

#[test]
fn version_negotiation_rejects_version_zero() {
  let mut out = [0xeeu8; 64];
  for bad in [
    [VERSION_NEGOTIATION].as_slice(),
    [VERSION_1, VERSION_NEGOTIATION].as_slice(),
    [VERSION_NEGOTIATION, VERSION_1].as_slice(),
  ] {
    let hdr = VersionNegotiationHeader::new(&[1, 2], &[3, 4], bad);
    assert_eq!(
      hdr.encoded_len(),
      Err(PacketError::InvalidVersionNegotiation)
    );
    assert_eq!(
      hdr.encode(&mut out),
      Err(PacketError::InvalidVersionNegotiation)
    );
    assert!(out.iter().all(|&b| b == 0xee));

    let mut wire = std::vec::Vec::new();
    wire.push(0xc0);
    wire.extend_from_slice(&VERSION_NEGOTIATION.to_be_bytes());
    wire.push(2);
    wire.extend_from_slice(&[1, 2]);
    wire.push(2);
    wire.extend_from_slice(&[3, 4]);
    for &v in bad {
      wire.extend_from_slice(&v.to_be_bytes());
    }
    assert_eq!(
      decode_packet(&wire, 0),
      Err(PacketError::InvalidVersionNegotiation)
    );
  }
}

#[test]
fn v1_rejects_cid_over_20_bytes_and_preserves_fixed_and_reserved_bits() {
  let dcid = ConnectionId::from_slice(&[9u8; 8]).unwrap();
  let scid = ConnectionId::from_slice(&[8u8; 4]).unwrap();
  let pn = EncodedPacketNumber::new(PacketNumberLen::One, 0x2a);
  let hdr = LongHeader::new(LongHeaderKind::ZeroRtt, dcid, scid, 19, pn)
    .with_fixed_bit(false)
    .with_reserved_bits(0b11);
  let mut buf = [0u8; 64];
  let w = hdr.encode(&mut buf).unwrap();
  buf[w.len()] = 0x01;
  buf[w.len() + 1] = 0x00;

  let (_, pkt) = decode_packet(&buf[..w.len() + 19], 8).unwrap();
  assert!(!pkt.fixed_bit());
  let unprot = pkt.decode_unprotected(&buf[..w.len() + 19]).unwrap();
  assert!(!unprot.fixed_bit());
  assert_eq!(unprot.reserved_bits(), 0b11);
  assert_eq!(unprot.pn_len(), PacketNumberLen::One);
  assert_eq!(unprot.truncated_pn(), 0x2a);
  assert_eq!(&unprot.payload()[..2], &[0x01, 0x00]);
  assert_eq!(unprot.payload().len(), 19);

  // Corrupt DCID length to 21 in a v1 packet -> CidTooLong.
  let mut bad = [0u8; 64];
  bad[0] = 0xc0;
  bad[1..5].copy_from_slice(&VERSION_1.to_be_bytes());
  bad[5] = 21;
  assert!(matches!(
    decode_packet(&bad, 0),
    Err(PacketError::CidTooLong(e)) if e.len() == 21
  ));
}

#[test]
fn buffer_too_small_writes_nothing() {
  let dcid = ConnectionId::from_slice(&[1, 2, 3, 4]).unwrap();
  let pn = EncodedPacketNumber::new(PacketNumberLen::Two, 0x1234);
  let hdr = ShortHeader::new(dcid, false, true, pn);
  let needed = hdr.encoded_len();
  let mut out = [0xeeu8; 32];
  let err = hdr.encode(&mut out[..needed - 1]).unwrap_err();
  assert_eq!(
    err,
    PacketError::Buffer(BufferTooSmallDetail::new(needed, needed - 1))
  );
  assert!(out.iter().all(|&b| b == 0xee));
}

#[test]
fn long_header_writers_enforce_20_octet_hp_sample_minimum() {
  let dcid = ConnectionId::from_slice(&[1, 2, 3, 4]).unwrap();
  let scid = ConnectionId::from_slice(&[5, 6]).unwrap();
  let mut out = [0xeeu8; 64];

  for pn_len in [
    PacketNumberLen::One,
    PacketNumberLen::Two,
    PacketNumberLen::Three,
    PacketNumberLen::Four,
  ] {
    let pn = EncodedPacketNumber::new(pn_len, 1);
    let min_payload = (HP_SAMPLE_OFFSET + HP_SAMPLE_LEN) - pn.byte_len();

    // 19 octets total -> InvalidLength without touching `out`.
    let bad_init = InitialHeader::new(dcid, scid, b"", min_payload - 1, pn);
    assert_eq!(bad_init.encoded_len(), Err(PacketError::InvalidLength));
    assert_eq!(bad_init.encode(&mut out), Err(PacketError::InvalidLength));
    assert!(out.iter().all(|&b| b == 0xee));

    for kind in [LongHeaderKind::ZeroRtt, LongHeaderKind::Handshake] {
      let bad_long = LongHeader::new(kind, dcid, scid, min_payload - 1, pn);
      assert_eq!(bad_long.encoded_len(), Err(PacketError::InvalidLength));
      assert_eq!(bad_long.encode(&mut out), Err(PacketError::InvalidLength));
      assert!(out.iter().all(|&b| b == 0xee));
    }

    // Exact 20 octets total -> accepted.
    let ok_init = InitialHeader::new(dcid, scid, b"", min_payload, pn);
    assert!(ok_init.encode(&mut out).is_ok());
    for kind in [LongHeaderKind::ZeroRtt, LongHeaderKind::Handshake] {
      let ok_long = LongHeader::new(kind, dcid, scid, min_payload, pn);
      assert!(ok_long.encode(&mut out).is_ok());
    }
    out.fill(0xee);
  }
}

#[test]
fn overflowing_initial_token_length_reports_exact_truncation() {
  // Initial header with empty DCID/SCID and token length 0xffff_ffff starting
  // at offset 15: both 32-bit and 64-bit targets must report Truncated with the
  // exact missing count rather than failing offset addition.
  let wire = [
    0xc0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
  ];
  let expected = PacketError::Truncated(TruncatedDetail::new(u32::MAX as usize));
  assert_eq!(decode_packet(&wire, 0).unwrap_err(), expected);

  let mut iter = decode_datagram(&wire, 0);
  assert_eq!(iter.next().unwrap().unwrap_err(), expected);
  assert!(iter.next().is_none());

  let wire_plus_one = [
    0xc0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xaa,
  ];
  let expected_minus_one = PacketError::Truncated(TruncatedDetail::new((u32::MAX - 1) as usize));
  assert_eq!(
    decode_packet(&wire_plus_one, 0).unwrap_err(),
    expected_minus_one
  );
}
