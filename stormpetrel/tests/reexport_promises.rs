//! Smoke tests for the `stormpetrel::proto` re-export surface.

use stormpetrel::proto::{
  ConnectionId, EncodedPacketNumber, EndpointRole, Frame, InitialHeader, PacketNumberLen,
  ProtectedPacket, StreamFrame, TransportError, TransportParameters, VERSION_1,
  frame::decode_payload, packet::decode_datagram, packet_number, transport_params, varint,
};

#[test]
fn umbrella_reexports_full_wire_codec_surface() {
  // varint + error
  let mut vbuf = [0u8; 8];
  let vn = varint::encode(15_293, &mut vbuf).unwrap();
  assert_eq!(varint::decode(&vbuf[..vn]), Ok((2, 15_293)));
  assert_eq!(
    TransportError::from_code(0x0a),
    Some(TransportError::ProtocolViolation)
  );

  // cid + packet_number + packet + frame
  let dcid = ConnectionId::from_slice(&[1, 2, 3, 4]).unwrap();
  let scid = ConnectionId::from_slice(&[5, 6]).unwrap();
  let mut payload = [0u8; 64];
  let plen = Frame::Stream(StreamFrame::new(0, 0, b"hello stormpetrel", true).unwrap())
    .encode(&mut payload)
    .unwrap();
  let pn = packet_number::encode(7, Some(6)).unwrap();
  let hdr = InitialHeader::new(dcid, scid, b"", plen, pn);
  let mut pkt_buf = vec![0u8; hdr.encoded_len().unwrap() + plen];
  let written = hdr.encode(&mut pkt_buf).unwrap();
  pkt_buf[written.len()..].copy_from_slice(&payload[..plen]);

  let mut dit = decode_datagram(&pkt_buf, dcid.len());
  let pkt = dit.next().unwrap().unwrap();
  assert!(dit.next().is_none());
  assert_eq!(pkt.version(), Some(VERSION_1));
  let ProtectedPacket::Initial(_) = pkt else {
    panic!("expected Initial");
  };
  let unprot = pkt.decode_unprotected(&pkt_buf).unwrap();
  assert_eq!(unprot.pn_len(), PacketNumberLen::One);
  assert_eq!(
    packet_number::decode(Some(6), unprot.truncated_pn(), unprot.pn_len()),
    7
  );
  assert_eq!(
    EncodedPacketNumber::new(unprot.pn_len(), unprot.truncated_pn()),
    pn
  );
  let frames: Vec<_> = decode_payload(unprot.payload())
    .unwrap()
    .map(|r| r.unwrap())
    .collect();
  assert_eq!(frames.len(), 1);

  // transport_params
  let tp = TransportParameters::new()
    .with_initial_source_connection_id(Some(scid))
    .with_max_idle_timeout(30_000)
    .unwrap();
  let mut tp_buf = [0u8; 64];
  let tn = transport_params::encode(&tp, EndpointRole::Client, 42, &mut tp_buf).unwrap();
  assert_eq!(
    transport_params::decode(&tp_buf[..tn], EndpointRole::Client).unwrap(),
    tp
  );
}
