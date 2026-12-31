//! Encodes a coalesced QUIC datagram (an Initial packet followed by a 1-RTT
//! short-header packet) and takes it apart step by step using
//! `stormpetrel::proto`.

use stormpetrel::proto::{
  ConnectionId, CryptoFrame, Frame, InitialHeader, ProtectedPacket, ShortHeader, StreamFrame,
  frame::decode_payload, packet::decode_datagram, packet_number,
};

fn build_sample_datagram(
  dcid: ConnectionId,
  scid: ConnectionId,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
  let mut datagram = Vec::new();

  // 1. Initial packet carrying CRYPTO + PADDING frames.
  let mut init_payload = [0u8; 64];
  let mut init_len =
    Frame::Crypto(CryptoFrame::new(0, b"client-hello-fragment")?).encode(&mut init_payload)?;
  init_len += Frame::Padding(8).encode(&mut init_payload[init_len..])?;

  let init_pn = packet_number::encode(0, None)?;
  let init_hdr = InitialHeader::new(dcid, scid, b"", init_len, init_pn);
  let mut init_buf = vec![0u8; init_hdr.encoded_len()? + init_len];
  let written = init_hdr.encode(&mut init_buf)?;
  init_buf[written.len()..].copy_from_slice(&init_payload[..init_len]);
  datagram.extend_from_slice(&init_buf);

  // 2. 1-RTT short-header packet carrying PING + STREAM frames.
  let mut short_payload = [0u8; 64];
  let mut short_len = Frame::Ping.encode(&mut short_payload)?;
  short_len += Frame::Stream(StreamFrame::new(0, 0, b"hello from stormpetrel", true)?)
    .encode(&mut short_payload[short_len..])?;

  let short_pn = packet_number::encode(42, Some(41))?;
  let short_hdr = ShortHeader::new(dcid, true, false, short_pn);
  let mut short_buf = vec![0u8; short_hdr.encoded_len() + short_len];
  let written = short_hdr.encode(&mut short_buf)?;
  short_buf[written.len()..].copy_from_slice(&short_payload[..short_len]);
  datagram.extend_from_slice(&short_buf);

  Ok(datagram)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
  let dcid = ConnectionId::from_slice(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08])?;
  let scid = ConnectionId::from_slice(&[0xf0, 0x67, 0xa5, 0x50])?;
  let datagram = build_sample_datagram(dcid, scid)?;

  println!("datagram: {} bytes", datagram.len());

  for (index, item) in decode_datagram(&datagram, dcid.len()).enumerate() {
    let pkt = item?;
    let largest_acked = match pkt {
      ProtectedPacket::Initial(init) => {
        println!(
          "packet {index}: Initial v={:#010x} dcid_len={} scid_len={} token_len={} protected_at={}",
          init.version(),
          init.dcid().len(),
          init.scid().len(),
          init.token().len(),
          init.protected_offset(),
        );
        None
      }
      ProtectedPacket::Short(short) => {
        println!(
          "packet {index}: Short dcid_len={} spin={} protected_at={}",
          short.dcid().len(),
          short.spin_bit(),
          short.protected_offset(),
        );
        Some(41)
      }
      other => {
        println!("packet {index}: other ({} bytes)", other.raw().len());
        continue;
      }
    };

    // In a real connection the caller removes header protection and decrypts
    // the payload before calling Step 2 and `decode_payload`.
    let unprot = pkt.decode_unprotected(pkt.raw())?;
    let full_pn = packet_number::decode(largest_acked, unprot.truncated_pn(), unprot.pn_len());
    println!(
      "  unprotected: pn={full_pn} (len={}) payload={} bytes",
      unprot.pn_len().as_usize(),
      unprot.payload().len(),
    );

    for frame in decode_payload(unprot.payload())? {
      let frame = frame?;
      match frame {
        Frame::Crypto(cf) => {
          println!(
            "    CRYPTO offset={} len={} ack_eliciting={}",
            cf.offset(),
            cf.data().len(),
            frame.is_ack_eliciting(),
          );
        }
        Frame::Padding(count) => {
          println!("    PADDING count={count} probing={}", frame.is_probing(),);
        }
        Frame::Ping => {
          println!("    PING ack_eliciting={}", frame.is_ack_eliciting());
        }
        Frame::Stream(sf) => {
          let text = core::str::from_utf8(sf.data()).unwrap_or("<binary>");
          println!(
            "    STREAM id={} offset={} fin={} data={text:?}",
            sf.stream_id(),
            sf.offset(),
            sf.fin(),
          );
        }
        other => println!("    {other:?}"),
      }
    }
  }

  Ok(())
}
