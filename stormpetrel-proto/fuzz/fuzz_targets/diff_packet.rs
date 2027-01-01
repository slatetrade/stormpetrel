//! Differential fuzz target: `decode_packet`, Step-2 unprotection, and
//! octet-for-octet packet header re-encoding (`stormpetrel-proto-main` vs
//! `stormpetrel-proto`).
#![no_main]

use libfuzzer_sys::fuzz_target;
use stormpetrel_proto as new;
use stormpetrel_proto_main as old;

fn pn_len_old(l: old::PacketNumberLen) -> u8 {
  match l {
    old::PacketNumberLen::One => 1,
    old::PacketNumberLen::Two => 2,
    old::PacketNumberLen::Three => 3,
    old::PacketNumberLen::Four => 4,
  }
}

fn pn_len_new(l: new::PacketNumberLen) -> u8 {
  match l {
    new::PacketNumberLen::One => 1,
    new::PacketNumberLen::Two => 2,
    new::PacketNumberLen::Three => 3,
    new::PacketNumberLen::Four => 4,
  }
}

fn assert_packet_err_eq(o: old::PacketError, n: new::PacketError) {
  assert_eq!(format!("{o:?}"), format!("{n:?}"));
}

fn assert_unprot_eq(o: &old::UnprotectedHeader<'_>, n: &new::UnprotectedHeader<'_>) {
  assert_eq!(o.fixed_bit(), n.fixed_bit());
  assert_eq!(o.reserved_bits(), n.reserved_bits());
  assert_eq!(o.spin_bit(), n.spin_bit());
  assert_eq!(o.key_phase(), n.key_phase());
  assert_eq!(pn_len_old(o.pn_len()), pn_len_new(n.pn_len()));
  assert_eq!(o.truncated_pn(), n.truncated_pn());
  assert_eq!(o.payload_offset(), n.payload_offset());
  assert_eq!(o.payload(), n.payload());
}

fn assert_protected_eq_and_reencode(o: old::ProtectedPacket<'_>, n: new::ProtectedPacket<'_>) {
  assert_eq!(o.raw(), n.raw());
  assert_eq!(o.first_byte(), n.first_byte());
  assert_eq!(o.fixed_bit(), n.fixed_bit());
  assert_eq!(o.version(), n.version());
  assert_eq!(o.protected_offset(), n.protected_offset());
  assert_eq!(o.hp_sample(), n.hp_sample());

  // Also compare Step-2 unprotection on the raw slice (and on an empty / truncated prefix).
  for slice in [o.raw(), &[][..], &o.raw()[..o.raw().len() / 2]] {
    match (o.decode_unprotected(slice), n.decode_unprotected(slice)) {
      (Ok(ou), Ok(nu)) => assert_unprot_eq(&ou, &nu),
      (Err(oe), Err(ne)) => assert_packet_err_eq(oe, ne),
      (ov, nv) => panic!("decode_unprotected mismatch: old={ov:?} new={nv:?}"),
    }
  }

  match (o, n) {
    (old::ProtectedPacket::Initial(oi), new::ProtectedPacket::Initial(ni)) => {
      assert_eq!(oi.first_byte(), ni.first_byte());
      assert_eq!(oi.fixed_bit(), ni.fixed_bit());
      assert_eq!(oi.version(), ni.version());
      assert_eq!(oi.dcid().as_bytes(), ni.dcid().as_bytes());
      assert_eq!(oi.scid().as_bytes(), ni.scid().as_bytes());
      assert_eq!(oi.token(), ni.token());
      assert_eq!(oi.protected_offset(), ni.protected_offset());
      assert_eq!(oi.payload_length(), ni.payload_length());
      assert_eq!(oi.header_prefix(), ni.header_prefix());
      assert_eq!(oi.protected_part(), ni.protected_part());
      assert_eq!(oi.hp_sample(), ni.hp_sample());
      assert_eq!(oi.raw(), ni.raw());

      if let (Ok(ou), Ok(nu)) = (
        o.decode_unprotected(oi.raw()),
        n.decode_unprotected(ni.raw()),
      ) {
        let oh = old::InitialHeader::new(
          oi.dcid(),
          oi.scid(),
          oi.token(),
          ou.payload().len(),
          old::EncodedPacketNumber::new(ou.pn_len(), ou.truncated_pn()),
        )
        .with_fixed_bit(ou.fixed_bit())
        .with_reserved_bits(ou.reserved_bits());
        let nh = new::InitialHeader::new(
          ni.dcid(),
          ni.scid(),
          ni.token(),
          nu.payload().len(),
          new::EncodedPacketNumber::new(nu.pn_len(), nu.truncated_pn()),
        )
        .with_fixed_bit(nu.fixed_bit())
        .with_reserved_bits(nu.reserved_bits());

        let olen = oh.encoded_len().expect("old Initial encoded_len");
        let nlen = nh.encoded_len().expect("new Initial encoded_len");
        assert_eq!(olen, nlen);
        let mut obuf = vec![0xaa; olen];
        let mut nbuf = vec![0xaa; nlen];
        let ow = oh.encode(&mut obuf).expect("old Initial encode");
        let nw = nh.encode(&mut nbuf).expect("new Initial encode");
        assert_eq!(ow.len(), nw.len());
        assert_eq!(ow.pn_offset(), nw.pn_offset());
        assert_eq!(obuf, nbuf);

        let mut os = vec![0xee; olen.saturating_sub(1)];
        let mut ns = vec![0xee; nlen.saturating_sub(1)];
        assert_packet_err_eq(
          oh.encode(&mut os).unwrap_err(),
          nh.encode(&mut ns).unwrap_err(),
        );
        assert_eq!(os, ns);
      }
    }
    (old::ProtectedPacket::ZeroRtt(ol), new::ProtectedPacket::ZeroRtt(nl))
    | (old::ProtectedPacket::Handshake(ol), new::ProtectedPacket::Handshake(nl)) => {
      assert_eq!(o.is_zero_rtt(), n.is_zero_rtt());
      assert_eq!(ol.first_byte(), nl.first_byte());
      assert_eq!(ol.fixed_bit(), nl.fixed_bit());
      assert_eq!(ol.version(), nl.version());
      assert_eq!(ol.dcid().as_bytes(), nl.dcid().as_bytes());
      assert_eq!(ol.scid().as_bytes(), nl.scid().as_bytes());
      assert_eq!(ol.protected_offset(), nl.protected_offset());
      assert_eq!(ol.payload_length(), nl.payload_length());
      assert_eq!(ol.header_prefix(), nl.header_prefix());
      assert_eq!(ol.protected_part(), nl.protected_part());
      assert_eq!(ol.hp_sample(), nl.hp_sample());
      assert_eq!(ol.raw(), nl.raw());

      let okind = if o.is_zero_rtt() {
        old::LongHeaderKind::ZeroRtt
      } else {
        old::LongHeaderKind::Handshake
      };
      let nkind = if n.is_zero_rtt() {
        new::LongHeaderKind::ZeroRtt
      } else {
        new::LongHeaderKind::Handshake
      };
      if let (Ok(ou), Ok(nu)) = (
        o.decode_unprotected(ol.raw()),
        n.decode_unprotected(nl.raw()),
      ) {
        let oh = old::LongHeader::new(
          okind,
          ol.dcid(),
          ol.scid(),
          ou.payload().len(),
          old::EncodedPacketNumber::new(ou.pn_len(), ou.truncated_pn()),
        )
        .with_fixed_bit(ou.fixed_bit())
        .with_reserved_bits(ou.reserved_bits());
        let nh = new::LongHeader::new(
          nkind,
          nl.dcid(),
          nl.scid(),
          nu.payload().len(),
          new::EncodedPacketNumber::new(nu.pn_len(), nu.truncated_pn()),
        )
        .with_fixed_bit(nu.fixed_bit())
        .with_reserved_bits(nu.reserved_bits());

        let olen = oh.encoded_len().expect("old Long encoded_len");
        let nlen = nh.encoded_len().expect("new Long encoded_len");
        assert_eq!(olen, nlen);
        let mut obuf = vec![0xaa; olen];
        let mut nbuf = vec![0xaa; nlen];
        let ow = oh.encode(&mut obuf).expect("old Long encode");
        let nw = nh.encode(&mut nbuf).expect("new Long encode");
        assert_eq!(ow.len(), nw.len());
        assert_eq!(ow.pn_offset(), nw.pn_offset());
        assert_eq!(obuf, nbuf);

        let mut os = vec![0xee; olen.saturating_sub(1)];
        let mut ns = vec![0xee; nlen.saturating_sub(1)];
        assert_packet_err_eq(
          oh.encode(&mut os).unwrap_err(),
          nh.encode(&mut ns).unwrap_err(),
        );
        assert_eq!(os, ns);
      }
    }
    (old::ProtectedPacket::Short(os), new::ProtectedPacket::Short(ns)) => {
      assert_eq!(os.first_byte(), ns.first_byte());
      assert_eq!(os.fixed_bit(), ns.fixed_bit());
      assert_eq!(os.spin_bit(), ns.spin_bit());
      assert_eq!(os.dcid().as_bytes(), ns.dcid().as_bytes());
      assert_eq!(os.protected_offset(), ns.protected_offset());
      assert_eq!(os.header_prefix(), ns.header_prefix());
      assert_eq!(os.protected_part(), ns.protected_part());
      assert_eq!(os.hp_sample(), ns.hp_sample());
      assert_eq!(os.raw(), ns.raw());

      if let (Ok(ou), Ok(nu)) = (
        o.decode_unprotected(os.raw()),
        n.decode_unprotected(ns.raw()),
      ) {
        let oh = old::ShortHeader::new(
          os.dcid(),
          ou.spin_bit().unwrap(),
          ou.key_phase().unwrap(),
          old::EncodedPacketNumber::new(ou.pn_len(), ou.truncated_pn()),
        )
        .with_fixed_bit(ou.fixed_bit())
        .with_reserved_bits(ou.reserved_bits());
        let nh = new::ShortHeader::new(
          ns.dcid(),
          nu.spin_bit().unwrap(),
          nu.key_phase().unwrap(),
          new::EncodedPacketNumber::new(nu.pn_len(), nu.truncated_pn()),
        )
        .with_fixed_bit(nu.fixed_bit())
        .with_reserved_bits(nu.reserved_bits());

        let olen = oh.encoded_len();
        let nlen = nh.encoded_len();
        assert_eq!(olen, nlen);
        let mut obuf = vec![0xaa; olen];
        let mut nbuf = vec![0xaa; nlen];
        let ow = oh.encode(&mut obuf).expect("old Short encode");
        let nw = nh.encode(&mut nbuf).expect("new Short encode");
        assert_eq!(ow.len(), nw.len());
        assert_eq!(ow.pn_offset(), nw.pn_offset());
        assert_eq!(obuf, nbuf);

        let mut os_buf = vec![0xee; olen.saturating_sub(1)];
        let mut ns_buf = vec![0xee; nlen.saturating_sub(1)];
        assert_packet_err_eq(
          oh.encode(&mut os_buf).unwrap_err(),
          nh.encode(&mut ns_buf).unwrap_err(),
        );
        assert_eq!(os_buf, ns_buf);
      }
    }
    (old::ProtectedPacket::Retry(or), new::ProtectedPacket::Retry(nr)) => {
      assert_eq!(or.first_byte(), nr.first_byte());
      assert_eq!(or.fixed_bit(), nr.fixed_bit());
      assert_eq!(or.unused_bits(), nr.unused_bits());
      assert_eq!(or.version(), nr.version());
      assert_eq!(or.dcid().as_bytes(), nr.dcid().as_bytes());
      assert_eq!(or.scid().as_bytes(), nr.scid().as_bytes());
      assert_eq!(or.token(), nr.token());
      assert_eq!(or.integrity_tag(), nr.integrity_tag());
      assert_eq!(or.without_tag(), nr.without_tag());
      assert_eq!(or.raw(), nr.raw());

      let oh = old::RetryHeader::new(or.dcid(), or.scid(), or.token(), *or.integrity_tag())
        .with_unused_bits(or.unused_bits())
        .with_fixed_bit(or.fixed_bit());
      let nh = new::RetryHeader::new(nr.dcid(), nr.scid(), nr.token(), *nr.integrity_tag())
        .with_unused_bits(nr.unused_bits())
        .with_fixed_bit(nr.fixed_bit());
      let olen = oh.encoded_len().expect("old Retry encoded_len");
      let nlen = nh.encoded_len().expect("new Retry encoded_len");
      assert_eq!(olen, nlen);
      let mut obuf = vec![0xaa; olen];
      let mut nbuf = vec![0xaa; nlen];
      assert_eq!(oh.encode(&mut obuf).unwrap(), nh.encode(&mut nbuf).unwrap());
      assert_eq!(obuf, nbuf);
    }
    (
      old::ProtectedPacket::VersionNegotiation(ov),
      new::ProtectedPacket::VersionNegotiation(nv),
    ) => {
      assert_eq!(ov.first_byte(), nv.first_byte());
      assert_eq!(ov.unused_bits(), nv.unused_bits());
      assert_eq!(ov.dcid(), nv.dcid());
      assert_eq!(ov.scid(), nv.scid());
      let overs: Vec<u32> = ov.supported_versions().collect();
      let nvers: Vec<u32> = nv.supported_versions().collect();
      assert_eq!(overs, nvers);
      assert_eq!(ov.raw(), nv.raw());

      let oh = old::VersionNegotiationHeader::new(ov.dcid(), ov.scid(), &overs)
        .with_unused_bits(ov.unused_bits());
      let nh = new::VersionNegotiationHeader::new(nv.dcid(), nv.scid(), &nvers)
        .with_unused_bits(nv.unused_bits());
      let olen = oh.encoded_len().expect("old VN encoded_len");
      let nlen = nh.encoded_len().expect("new VN encoded_len");
      assert_eq!(olen, nlen);
      let mut obuf = vec![0xaa; olen];
      let mut nbuf = vec![0xaa; nlen];
      assert_eq!(oh.encode(&mut obuf).unwrap(), nh.encode(&mut nbuf).unwrap());
      assert_eq!(obuf, nbuf);
    }
    (old::ProtectedPacket::UnknownVersion(ou), new::ProtectedPacket::UnknownVersion(nu)) => {
      assert_eq!(ou.first_byte(), nu.first_byte());
      assert_eq!(ou.version(), nu.version());
      assert_eq!(ou.dcid(), nu.dcid());
      assert_eq!(ou.scid(), nu.scid());
      assert_eq!(ou.payload(), nu.payload());
      assert_eq!(ou.raw(), nu.raw());
    }
    (ov, nv) => panic!("ProtectedPacket variant mismatch: old={ov:?} new={nv:?}"),
  }
}

fuzz_target!(|data: &[u8]| {
  let Some((&sel, packet)) = data.split_first() else {
    let o = old::packet::decode_packet(&[], 0);
    let n = new::packet::decode_packet(&[], 0);
    assert_packet_err_eq(o.unwrap_err(), n.unwrap_err());
    return;
  };
  // Include 0..=25 so local_cid_len > MAX_CID_LEN (CidTooLong) is compared too.
  let local_cid_len = usize::from(sel) % 26;

  match (
    old::packet::decode_packet(packet, local_cid_len),
    new::packet::decode_packet(packet, local_cid_len),
  ) {
    (Ok((oc, op)), Ok((nc, np))) => {
      assert_eq!(oc, nc);
      assert_protected_eq_and_reencode(op, np);
    }
    (Err(oe), Err(ne)) => assert_packet_err_eq(oe, ne),
    (ov, nv) => panic!("decode_packet mismatch (cid={local_cid_len}): old={ov:?} new={nv:?}"),
  }

  // Also directly exercise decode_unprotected_long and decode_unprotected_short.
  if let Some((&first, rest)) = packet.split_first() {
    match (
      old::packet::decode_unprotected_long(first, rest, local_cid_len),
      new::packet::decode_unprotected_long(first, rest, local_cid_len),
    ) {
      (Ok(ou), Ok(nu)) => assert_unprot_eq(&ou, &nu),
      (Err(oe), Err(ne)) => assert_packet_err_eq(oe, ne),
      (ov, nv) => panic!("decode_unprotected_long mismatch: old={ov:?} new={nv:?}"),
    }
    match (
      old::packet::decode_unprotected_short(first, rest, local_cid_len),
      new::packet::decode_unprotected_short(first, rest, local_cid_len),
    ) {
      (Ok(ou), Ok(nu)) => assert_unprot_eq(&ou, &nu),
      (Err(oe), Err(ne)) => assert_packet_err_eq(oe, ne),
      (ov, nv) => panic!("decode_unprotected_short mismatch: old={ov:?} new={nv:?}"),
    }
  }
});
