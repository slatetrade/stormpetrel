//! Differential fuzz target: `decode_datagram` coalesced iteration and
//! octet-for-octet packet re-encoding (`stormpetrel-proto-main` vs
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

fn reencode_old(pkt: old::ProtectedPacket<'_>, out: &mut Vec<u8>) {
  match pkt {
    old::ProtectedPacket::Initial(init) => {
      if let Ok(u) = pkt.decode_unprotected(init.raw()) {
        let h = old::InitialHeader::new(
          init.dcid(),
          init.scid(),
          init.token(),
          u.payload().len(),
          old::EncodedPacketNumber::new(u.pn_len(), u.truncated_pn()),
        )
        .with_fixed_bit(u.fixed_bit())
        .with_reserved_bits(u.reserved_bits());
        let len = h.encoded_len().unwrap();
        let start = out.len();
        out.resize(start + len, 0);
        let w = h.encode(&mut out[start..]).unwrap();
        assert_eq!(w.len(), len);
        out.extend_from_slice(u.payload());
      }
    }
    old::ProtectedPacket::ZeroRtt(long) | old::ProtectedPacket::Handshake(long) => {
      let kind = if pkt.is_zero_rtt() {
        old::LongHeaderKind::ZeroRtt
      } else {
        old::LongHeaderKind::Handshake
      };
      if let Ok(u) = pkt.decode_unprotected(long.raw()) {
        let h = old::LongHeader::new(
          kind,
          long.dcid(),
          long.scid(),
          u.payload().len(),
          old::EncodedPacketNumber::new(u.pn_len(), u.truncated_pn()),
        )
        .with_fixed_bit(u.fixed_bit())
        .with_reserved_bits(u.reserved_bits());
        let len = h.encoded_len().unwrap();
        let start = out.len();
        out.resize(start + len, 0);
        let w = h.encode(&mut out[start..]).unwrap();
        assert_eq!(w.len(), len);
        out.extend_from_slice(u.payload());
      }
    }
    old::ProtectedPacket::Short(short) => {
      if let Ok(u) = pkt.decode_unprotected(short.raw()) {
        let h = old::ShortHeader::new(
          short.dcid(),
          u.spin_bit().unwrap(),
          u.key_phase().unwrap(),
          old::EncodedPacketNumber::new(u.pn_len(), u.truncated_pn()),
        )
        .with_fixed_bit(u.fixed_bit())
        .with_reserved_bits(u.reserved_bits());
        let len = h.encoded_len();
        let start = out.len();
        out.resize(start + len, 0);
        let w = h.encode(&mut out[start..]).unwrap();
        assert_eq!(w.len(), len);
        out.extend_from_slice(u.payload());
      }
    }
    old::ProtectedPacket::Retry(r) => {
      let h = old::RetryHeader::new(r.dcid(), r.scid(), r.token(), *r.integrity_tag())
        .with_unused_bits(r.unused_bits())
        .with_fixed_bit(r.fixed_bit());
      let len = h.encoded_len().unwrap();
      let start = out.len();
      out.resize(start + len, 0);
      let n = h.encode(&mut out[start..]).unwrap();
      assert_eq!(n, len);
    }
    old::ProtectedPacket::VersionNegotiation(vn) => {
      let vers: Vec<u32> = vn.supported_versions().collect();
      let h = old::VersionNegotiationHeader::new(vn.dcid(), vn.scid(), &vers)
        .with_unused_bits(vn.unused_bits());
      let len = h.encoded_len().unwrap();
      let start = out.len();
      out.resize(start + len, 0);
      let n = h.encode(&mut out[start..]).unwrap();
      assert_eq!(n, len);
    }
    old::ProtectedPacket::UnknownVersion(_) => {}
  }
}

fn reencode_new(pkt: new::ProtectedPacket<'_>, out: &mut Vec<u8>) {
  match pkt {
    new::ProtectedPacket::Initial(init) => {
      if let Ok(u) = pkt.decode_unprotected(init.raw()) {
        let h = new::InitialHeader::new(
          init.dcid(),
          init.scid(),
          init.token(),
          u.payload().len(),
          new::EncodedPacketNumber::new(u.pn_len(), u.truncated_pn()),
        )
        .with_fixed_bit(u.fixed_bit())
        .with_reserved_bits(u.reserved_bits());
        let len = h.encoded_len().unwrap();
        let start = out.len();
        out.resize(start + len, 0);
        let w = h.encode(&mut out[start..]).unwrap();
        assert_eq!(w.len(), len);
        out.extend_from_slice(u.payload());
      }
    }
    new::ProtectedPacket::ZeroRtt(long) | new::ProtectedPacket::Handshake(long) => {
      let kind = if pkt.is_zero_rtt() {
        new::LongHeaderKind::ZeroRtt
      } else {
        new::LongHeaderKind::Handshake
      };
      if let Ok(u) = pkt.decode_unprotected(long.raw()) {
        let h = new::LongHeader::new(
          kind,
          long.dcid(),
          long.scid(),
          u.payload().len(),
          new::EncodedPacketNumber::new(u.pn_len(), u.truncated_pn()),
        )
        .with_fixed_bit(u.fixed_bit())
        .with_reserved_bits(u.reserved_bits());
        let len = h.encoded_len().unwrap();
        let start = out.len();
        out.resize(start + len, 0);
        let w = h.encode(&mut out[start..]).unwrap();
        assert_eq!(w.len(), len);
        out.extend_from_slice(u.payload());
      }
    }
    new::ProtectedPacket::Short(short) => {
      if let Ok(u) = pkt.decode_unprotected(short.raw()) {
        let h = new::ShortHeader::new(
          short.dcid(),
          u.spin_bit().unwrap(),
          u.key_phase().unwrap(),
          new::EncodedPacketNumber::new(u.pn_len(), u.truncated_pn()),
        )
        .with_fixed_bit(u.fixed_bit())
        .with_reserved_bits(u.reserved_bits());
        let len = h.encoded_len();
        let start = out.len();
        out.resize(start + len, 0);
        let w = h.encode(&mut out[start..]).unwrap();
        assert_eq!(w.len(), len);
        out.extend_from_slice(u.payload());
      }
    }
    new::ProtectedPacket::Retry(r) => {
      let h = new::RetryHeader::new(r.dcid(), r.scid(), r.token(), *r.integrity_tag())
        .with_unused_bits(r.unused_bits())
        .with_fixed_bit(r.fixed_bit());
      let len = h.encoded_len().unwrap();
      let start = out.len();
      out.resize(start + len, 0);
      let n = h.encode(&mut out[start..]).unwrap();
      assert_eq!(n, len);
    }
    new::ProtectedPacket::VersionNegotiation(vn) => {
      let vers: Vec<u32> = vn.supported_versions().collect();
      let h = new::VersionNegotiationHeader::new(vn.dcid(), vn.scid(), &vers)
        .with_unused_bits(vn.unused_bits());
      let len = h.encoded_len().unwrap();
      let start = out.len();
      out.resize(start + len, 0);
      let n = h.encode(&mut out[start..]).unwrap();
      assert_eq!(n, len);
    }
    new::ProtectedPacket::UnknownVersion(_) => {}
  }
}

fuzz_target!(|data: &[u8]| {
  let Some((&sel, datagram)) = data.split_first() else {
    let mut oi = old::packet::decode_datagram(&[], 0);
    let mut ni = new::packet::decode_datagram(&[], 0);
    assert!(oi.next().is_none());
    assert!(ni.next().is_none());
    assert_eq!(oi.remaining(), ni.remaining());
    return;
  };
  let local_cid_len = usize::from(sel) % 26;

  let mut oiter = old::packet::decode_datagram(datagram, local_cid_len);
  let mut niter = new::packet::decode_datagram(datagram, local_cid_len);
  let mut o_reencoded = Vec::new();
  let mut n_reencoded = Vec::new();

  loop {
    assert_eq!(oiter.remaining(), niter.remaining());
    match (oiter.next(), niter.next()) {
      (None, None) => {
        assert!(oiter.next().is_none());
        assert!(niter.next().is_none());
        assert_eq!(oiter.remaining(), niter.remaining());
        break;
      }
      (Some(Ok(op)), Some(Ok(np))) => {
        assert_eq!(op.raw(), np.raw());
        assert_eq!(op.first_byte(), np.first_byte());
        assert_eq!(op.version(), np.version());
        assert_eq!(op.protected_offset(), np.protected_offset());
        assert_eq!(op.hp_sample(), np.hp_sample());
        assert_eq!(
          (
            op.is_initial(),
            op.is_zero_rtt(),
            op.is_handshake(),
            op.is_retry(),
            op.is_version_negotiation(),
            op.is_short(),
            op.is_unknown_version(),
          ),
          (
            np.is_initial(),
            np.is_zero_rtt(),
            np.is_handshake(),
            np.is_retry(),
            np.is_version_negotiation(),
            np.is_short(),
            np.is_unknown_version(),
          )
        );
        match (
          op.decode_unprotected(op.raw()),
          np.decode_unprotected(np.raw()),
        ) {
          (Ok(ou), Ok(nu)) => {
            assert_eq!(ou.fixed_bit(), nu.fixed_bit());
            assert_eq!(ou.reserved_bits(), nu.reserved_bits());
            assert_eq!(ou.spin_bit(), nu.spin_bit());
            assert_eq!(ou.key_phase(), nu.key_phase());
            assert_eq!(pn_len_old(ou.pn_len()), pn_len_new(nu.pn_len()));
            assert_eq!(ou.truncated_pn(), nu.truncated_pn());
            assert_eq!(ou.payload_offset(), nu.payload_offset());
            assert_eq!(ou.payload(), nu.payload());
          }
          (Err(oe), Err(ne)) => assert_packet_err_eq(oe, ne),
          (ov, nv) => panic!("unprotect mismatch in datagram: old={ov:?} new={nv:?}"),
        }
        reencode_old(op, &mut o_reencoded);
        reencode_new(np, &mut n_reencoded);
      }
      (Some(Err(oe)), Some(Err(ne))) => {
        assert_packet_err_eq(oe, ne);
        assert_eq!(oiter.remaining(), niter.remaining());
        assert!(oiter.next().is_none());
        assert!(niter.next().is_none());
        break;
      }
      (ov, nv) => panic!("decode_datagram step mismatch: old={ov:?} new={nv:?}"),
    }
  }
  assert_eq!(o_reencoded, n_reencoded);
});
