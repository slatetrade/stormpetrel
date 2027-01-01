//! Differential fuzz target: `decode_frame`, `decode_payload`, ACK ranges,
//! frame classification, and octet-for-octet frame re-encoding
//! (`stormpetrel-proto-main` vs `stormpetrel-proto`).
#![no_main]

use libfuzzer_sys::fuzz_target;
use stormpetrel_proto as new;
use stormpetrel_proto_main as old;

fn assert_frame_err_eq(o: old::FrameError, n: new::FrameError) {
  assert_eq!(format!("{o:?}"), format!("{n:?}"));
  assert_eq!(
    o.to_transport().map(|e| e.code()),
    n.to_transport().map(|e| e.code())
  );
}

fn assert_frame_eq_and_reencode(of: old::Frame<'_>, nf: new::Frame<'_>) {
  assert_eq!(of.is_ack_eliciting(), nf.is_ack_eliciting());
  assert_eq!(of.is_probing(), nf.is_probing());
  for (opt, npt) in [
    (old::PacketType::Initial, new::PacketType::Initial),
    (old::PacketType::ZeroRtt, new::PacketType::ZeroRtt),
    (old::PacketType::Handshake, new::PacketType::Handshake),
    (old::PacketType::OneRtt, new::PacketType::OneRtt),
  ] {
    assert_eq!(of.allowed_in(opt), nf.allowed_in(npt));
  }

  match (of, nf) {
    (old::Frame::Padding(a), new::Frame::Padding(b)) => assert_eq!(a, b),
    (old::Frame::Ping, new::Frame::Ping) => {}
    (old::Frame::HandshakeDone, new::Frame::HandshakeDone) => {}
    (old::Frame::Ack(a), new::Frame::Ack(b)) => {
      assert_eq!(a.largest_acked(), b.largest_acked());
      assert_eq!(a.ack_delay(), b.ack_delay());
      assert_eq!(a.first_ack_range(), b.first_ack_range());
      assert_eq!(a.range_count(), b.range_count());
      assert_eq!(
        a.ecn().map(|e| (e.ect0(), e.ect1(), e.ecn_ce())),
        b.ecn().map(|e| (e.ect0(), e.ect1(), e.ecn_ce()))
      );
      let oranges: Vec<(u64, u64)> = a.ranges().map(|r| (r.smallest(), r.largest())).collect();
      let nranges: Vec<(u64, u64)> = b.ranges().map(|r| (r.smallest(), r.largest())).collect();
      assert_eq!(oranges, nranges);
    }
    (old::Frame::ResetStream(a), new::Frame::ResetStream(b)) => {
      assert_eq!(
        (a.stream_id(), a.error_code(), a.final_size()),
        (b.stream_id(), b.error_code(), b.final_size())
      );
    }
    (old::Frame::StopSending(a), new::Frame::StopSending(b)) => {
      assert_eq!(
        (a.stream_id(), a.error_code()),
        (b.stream_id(), b.error_code())
      );
    }
    (old::Frame::Crypto(a), new::Frame::Crypto(b)) => {
      assert_eq!((a.offset(), a.data()), (b.offset(), b.data()));
    }
    (old::Frame::NewToken(a), new::Frame::NewToken(b)) => {
      assert_eq!(a.token(), b.token());
    }
    (old::Frame::Stream(a), new::Frame::Stream(b)) => {
      assert_eq!(
        (a.stream_id(), a.offset(), a.fin(), a.has_length(), a.data()),
        (b.stream_id(), b.offset(), b.fin(), b.has_length(), b.data())
      );
    }
    (old::Frame::MaxData(a), new::Frame::MaxData(b)) => {
      assert_eq!(a.max_data(), b.max_data());
    }
    (old::Frame::MaxStreamData(a), new::Frame::MaxStreamData(b)) => {
      assert_eq!(
        (a.stream_id(), a.max_stream_data()),
        (b.stream_id(), b.max_stream_data())
      );
    }
    (old::Frame::MaxStreams(a), new::Frame::MaxStreams(b)) => {
      assert_eq!(
        (a.dir().is_bidi(), a.max_streams()),
        (b.dir().is_bidi(), b.max_streams())
      );
    }
    (old::Frame::DataBlocked(a), new::Frame::DataBlocked(b)) => {
      assert_eq!(a.max_data(), b.max_data());
    }
    (old::Frame::StreamDataBlocked(a), new::Frame::StreamDataBlocked(b)) => {
      assert_eq!(
        (a.stream_id(), a.max_stream_data()),
        (b.stream_id(), b.max_stream_data())
      );
    }
    (old::Frame::StreamsBlocked(a), new::Frame::StreamsBlocked(b)) => {
      assert_eq!(
        (a.dir().is_bidi(), a.max_streams()),
        (b.dir().is_bidi(), b.max_streams())
      );
    }
    (old::Frame::NewConnectionId(a), new::Frame::NewConnectionId(b)) => {
      assert_eq!(
        (
          a.sequence_number(),
          a.retire_prior_to(),
          a.cid().as_bytes(),
          a.stateless_reset_token(),
        ),
        (
          b.sequence_number(),
          b.retire_prior_to(),
          b.cid().as_bytes(),
          b.stateless_reset_token(),
        )
      );
    }
    (old::Frame::RetireConnectionId(a), new::Frame::RetireConnectionId(b)) => {
      assert_eq!(a.sequence_number(), b.sequence_number());
    }
    (old::Frame::PathChallenge(a), new::Frame::PathChallenge(b)) => {
      assert_eq!(a.data(), b.data());
    }
    (old::Frame::PathResponse(a), new::Frame::PathResponse(b)) => {
      assert_eq!(a.data(), b.data());
    }
    (old::Frame::ConnectionClose(a), new::Frame::ConnectionClose(b)) => {
      assert_eq!(
        (
          a.is_application(),
          a.error_code(),
          a.frame_type(),
          a.reason(),
          a.transport_error().map(|e| e.code()),
        ),
        (
          b.is_application(),
          b.error_code(),
          b.frame_type(),
          b.reason(),
          b.transport_error().map(|e| e.code()),
        )
      );
    }
    (old::Frame::Datagram(a), new::Frame::Datagram(b)) => {
      assert_eq!((a.has_length(), a.data()), (b.has_length(), b.data()));
    }
    (ov, nv) => panic!("Frame variant mismatch: old={ov:?} new={nv:?}"),
  }

  let olen = of.encoded_len().expect("old frame encoded_len");
  let nlen = nf.encoded_len().expect("new frame encoded_len");
  assert_eq!(olen, nlen);
  let mut obuf = vec![0xaa; olen];
  let mut nbuf = vec![0xaa; nlen];
  let ow = of.encode(&mut obuf).expect("old frame encode");
  let nw = nf.encode(&mut nbuf).expect("new frame encode");
  assert_eq!(ow, nw);
  assert_eq!(obuf, nbuf);

  // Also compare BufferTooSmall behavior on a 1-byte-short output slice.
  let mut oshort = vec![0xee; olen.saturating_sub(1)];
  let mut nshort = vec![0xee; nlen.saturating_sub(1)];
  assert_frame_err_eq(
    of.encode(&mut oshort).unwrap_err(),
    nf.encode(&mut nshort).unwrap_err(),
  );
  assert_eq!(oshort, nshort);

  // For STREAM and DATAGRAM, also compare the flipped has_length form octet-for-octet.
  if let (old::Frame::Stream(os), new::Frame::Stream(ns)) = (of, nf) {
    let of2 = old::Frame::Stream(os.with_length(!os.has_length()));
    let nf2 = new::Frame::Stream(ns.with_length(!ns.has_length()));
    let l1 = of2.encoded_len().unwrap();
    let l2 = nf2.encoded_len().unwrap();
    assert_eq!(l1, l2);
    let mut b1 = vec![0; l1];
    let mut b2 = vec![0; l2];
    assert_eq!(of2.encode(&mut b1).unwrap(), nf2.encode(&mut b2).unwrap());
    assert_eq!(b1, b2);
  }
  if let (old::Frame::Datagram(od), new::Frame::Datagram(nd)) = (of, nf) {
    let of2 = old::Frame::Datagram(od.with_length(!od.has_length()));
    let nf2 = new::Frame::Datagram(nd.with_length(!nd.has_length()));
    let l1 = of2.encoded_len().unwrap();
    let l2 = nf2.encoded_len().unwrap();
    assert_eq!(l1, l2);
    let mut b1 = vec![0; l1];
    let mut b2 = vec![0; l2];
    assert_eq!(of2.encode(&mut b1).unwrap(), nf2.encode(&mut b2).unwrap());
    assert_eq!(b1, b2);
  }
}

fuzz_target!(|data: &[u8]| {
  // 1. Direct single-frame decode comparison.
  match (
    old::frame::decode_frame(data),
    new::frame::decode_frame(data),
  ) {
    (Ok((oc, of)), Ok((nc, nf))) => {
      assert_eq!(oc, nc);
      assert_frame_eq_and_reencode(of, nf);
    }
    (Err(oe), Err(ne)) => assert_frame_err_eq(oe, ne),
    (ov, nv) => panic!("decode_frame mismatch: old={ov:?} new={nv:?}"),
  }

  // 2. Full payload iterator comparison.
  match (
    old::frame::decode_payload(data),
    new::frame::decode_payload(data),
  ) {
    (Err(oe), Err(ne)) => assert_frame_err_eq(oe, ne),
    (Ok(mut oiter), Ok(mut niter)) => loop {
      match (oiter.next(), niter.next()) {
        (None, None) => break,
        (Some(Ok(of)), Some(Ok(nf))) => assert_frame_eq_and_reencode(of, nf),
        (Some(Err(oe)), Some(Err(ne))) => {
          assert_frame_err_eq(oe, ne);
          assert!(oiter.next().is_none());
          assert!(niter.next().is_none());
          break;
        }
        (ov, nv) => panic!("decode_payload step mismatch: old={ov:?} new={nv:?}"),
      }
    },
    (ov, nv) => panic!("decode_payload init mismatch: old={ov:?} new={nv:?}"),
  }
});
