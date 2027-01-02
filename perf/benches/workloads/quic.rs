//! Wire-format hot paths of `stormpetrel-proto`.
//!
//! Each row executes `n` operations inside the measured region with zero heap
//! allocations and pre-encoded wire inputs built outside the region:
//!
//! - `quic_long_header`: Step-1 `decode_packet` + Step-2 `decode_unprotected`
//!   + `packet_number::decode` over a QUIC v1 Initial long header.
//! - `quic_short_header`: Step-1 `decode_packet` + Step-2 `decode_unprotected`
//!   + `packet_number::decode` over an 8-byte-CID 1-RTT short header.
//! - `quic_coalesced_3`: `decode_datagram` over 3 coalesced packets in one
//!   datagram (Initial + Handshake + 1-RTT short header).
//! - `quic_packet_read`: full 1-RTT short header decode + `decode_payload`
//!   walking an `ACK` (4 ranges) and a 1,150-octet `STREAM` frame.
//! - `quic_packet_write`: full 1-RTT short header encode + `encode_ack` (4
//!   ranges) + 1,150-octet `STREAM` frame encode into a stack buffer.
//! - `quic_params_read` / `quic_params_write`: `transport_params::decode` and
//!   `transport_params::encode` over a realistic QUIC v1 parameter set.
//! - `quic_stream_frame`: `frame::decode_frame` over a `STREAM` frame with
//!   offset, explicit length, and 64-byte payload.
//! - `quic_ack_1`, `quic_ack_8`, `quic_ack_64`: `frame::decode_frame` plus full
//!   infallible traversal of `AckFrame::ranges()` for 1, 8, and 64 ranges.
//! - `quic_recovery_ack_1000`: `n` packets placed in flight (500 at `lo`, 1,000
//!   at `hi`) and one `ACK` acknowledging every second packet.
//! - `quic_recovery_ack_hole_1000`: `n` packets placed in flight in time-based
//!   loss mode behind an unacknowledged front hole and one `ACK` naming packets
//!   behind it.
//! - `quic_recovery_full_ring_1000`: packet ring held at its `8_192` bound while
//!   `n` rounds (500 at `lo`, 1,000 at `hi`) each acknowledge two packets, send
//!   two replacements, and query `room` against the full ring.
//! - `quic_recovery_new_path`: `n` calls to `Recovery::new_path` while the
//!   packet ring sits at its `8_192` bound.
//! - `quic_received_in_order`: `n` pairs of in-order eliciting packets received,
//!   each followed by encoding an `ACK` for two and pruning the range.
//! - `quic_received_encoded_len`: `n` calls to `Received::encoded_len` over a
//!   four-range received tracker.
//! - `quic_received_late_1000`: `n` packets (500 at `lo`, 1,000 at `hi`) each
//!   delayed up to 170 places, with an `ACK` frame written behind every second
//!   arrival.
//! - `quic_stream_in_order_take`: `n` contiguous 1 KiB `STREAM` pieces received
//!   in order and taken immediately.
//! - `quic_stream_gap_64k`: `n` rounds buffering 64 KiB behind a 1 KiB gap then
//!   closing the gap to flush all 65 KiB.
//! - `quic_stream_send_1m_in_order`: `n` x 16 KiB chunks (512 KiB at `lo`, 1 MiB
//!   at `hi`) written as `STREAM` frames and settled in packet order.
//! - `quic_stream_send_1m_reverse_ack`: same `n` x 16 KiB chunks settled from
//!   the last packet back to the first.
//! - `quic_seal_1200`, `quic_open_1200`: `n` 1-RTT packets of 1,200 octets, over
//!   keys that never look at the payload: a tag is a number, and a mask is the
//!   sample. What is counted is everything around the cryptography: the header
//!   written, the key chosen, the mask put on or taken off, the state kept.

use std::hint::black_box;

use stormpetrel_proto::{
  __bench::{
    BenchFullRing, BenchKeys, BenchPacketAckAlone, BenchPacketRecv, BenchPacketSend, BenchReceived,
    BenchRecovery, BenchStreamRecv, BenchStreamSend,
  },
  AckRange, ConnectionId, EncodedPacketNumber, EndpointRole, Frame, InitialHeader, LongHeader,
  LongHeaderKind, PacketNumberLen, ShortHeader, StreamFrame, TransportParameters,
  frame::{decode_frame, decode_payload, encode_ack},
  packet::{decode_datagram, decode_packet},
  packet_number, transport_params,
};

use super::Region;

pub(super) fn long_header(n: usize, region: &mut Region<'_>) {
  let dcid = ConnectionId::from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])
    .expect("8-byte DCID");
  let scid = ConnectionId::from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02])
    .expect("8-byte SCID");
  let pn = EncodedPacketNumber::new(PacketNumberLen::Two, 0x0042);
  let hdr = InitialHeader::new(dcid, scid, &[0x99; 16], 48, pn);
  let mut wire = [0u8; 128];
  let written = hdr.encode(&mut wire).expect("encode initial header");
  let pkt_len = written.len() + 48;
  let pkt = &wire[..pkt_len];

  let check = || -> u64 {
    let (consumed, parsed) = decode_packet(pkt, 8).expect("step 1");
    assert_eq!(consumed, pkt_len);
    let unprot = parsed.decode_unprotected(pkt).expect("step 2");
    packet_number::decode(Some(0x0040), unprot.truncated_pn(), unprot.pn_len())
  };
  assert_eq!(check(), 0x0042);

  region(&mut || {
    let mut acc = 0u64;
    for _ in 0..n {
      let slice = black_box(pkt);
      let (_, parsed) = decode_packet(slice, 8).expect("step 1");
      let unprot = parsed.decode_unprotected(slice).expect("step 2");
      let full = packet_number::decode(Some(0x0040), unprot.truncated_pn(), unprot.pn_len());
      acc = acc
        .wrapping_add(full)
        .wrapping_add(unprot.payload().len() as u64);
    }
    black_box(acc);
  });
}

pub(super) fn short_header(n: usize, region: &mut Region<'_>) {
  let cid = ConnectionId::from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])
    .expect("8-byte CID");
  let pn = EncodedPacketNumber::new(PacketNumberLen::Two, 0x1234);
  let hdr = ShortHeader::new(cid, true, false, pn);
  let mut wire = [0u8; 64];
  let written = hdr.encode(&mut wire).expect("encode short header");
  let pkt_len = written.len() + 32;
  let pkt = &wire[..pkt_len];

  let check = || -> u64 {
    let (_, parsed) = decode_packet(pkt, 8).expect("step 1");
    let unprot = parsed.decode_unprotected(pkt).expect("step 2");
    packet_number::decode(Some(0x1230), unprot.truncated_pn(), unprot.pn_len())
  };
  assert_eq!(check(), 0x1234);

  region(&mut || {
    let mut acc = 0u64;
    for _ in 0..n {
      let slice = black_box(pkt);
      let (_, parsed) = decode_packet(slice, 8).expect("step 1");
      let unprot = parsed.decode_unprotected(slice).expect("step 2");
      let full = packet_number::decode(Some(0x1230), unprot.truncated_pn(), unprot.pn_len());
      acc = acc
        .wrapping_add(full)
        .wrapping_add(unprot.payload().len() as u64);
    }
    black_box(acc);
  });
}

pub(super) fn coalesced_3(n: usize, region: &mut Region<'_>) {
  let dcid = ConnectionId::from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])
    .expect("8-byte DCID");
  let scid = ConnectionId::from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02])
    .expect("8-byte SCID");
  let mut dgram = [0u8; 512];
  let mut pos = 0usize;

  let init_hdr = InitialHeader::new(
    dcid,
    scid,
    &[],
    48,
    EncodedPacketNumber::new(PacketNumberLen::Two, 1),
  );
  let w1 = init_hdr.encode(&mut dgram[pos..]).expect("encode initial");
  pos += w1.len() + 48;

  let hs_hdr = LongHeader::new(
    LongHeaderKind::Handshake,
    dcid,
    scid,
    64,
    EncodedPacketNumber::new(PacketNumberLen::Two, 2),
  );
  let w2 = hs_hdr.encode(&mut dgram[pos..]).expect("encode handshake");
  pos += w2.len() + 64;

  let short_hdr = ShortHeader::new(
    dcid,
    true,
    false,
    EncodedPacketNumber::new(PacketNumberLen::Two, 3),
  );
  let w3 = short_hdr.encode(&mut dgram[pos..]).expect("encode short");
  pos += w3.len() + 48;

  let wire = &dgram[..pos];
  assert_eq!(decode_datagram(wire, 8).count(), 3);

  region(&mut || {
    let mut acc = 0usize;
    for _ in 0..n {
      for pkt in decode_datagram(black_box(wire), 8) {
        let p = pkt.expect("valid coalesced packet");
        acc = acc.wrapping_add(p.raw().len());
      }
    }
    black_box(acc);
  });
}

fn sample_packet_ack_ranges() -> [AckRange; 4] {
  [
    AckRange::new(100, 108).expect("range 0"),
    AckRange::new(90, 96).expect("range 1"),
    AckRange::new(80, 86).expect("range 2"),
    AckRange::new(70, 76).expect("range 3"),
  ]
}

pub(super) fn packet_read(n: usize, region: &mut Region<'_>) {
  let cid = ConnectionId::from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])
    .expect("8-byte CID");
  let pn = EncodedPacketNumber::new(PacketNumberLen::Two, 0x1234);
  let hdr = ShortHeader::new(cid, true, false, pn);
  let ranges = sample_packet_ack_ranges();
  let stream_data = [0x5au8; 1_150];
  let stream = Frame::Stream(StreamFrame::new(4, 65_536, &stream_data, false).expect("stream"));

  let mut wire = [0u8; 1_452];
  let written_hdr = hdr.encode(&mut wire).expect("header");
  let mut pos = written_hdr.len();
  pos += encode_ack(25, &ranges, None, &mut wire[pos..]).expect("ack");
  pos += stream.encode(&mut wire[pos..]).expect("stream");
  let pkt = &wire[..pos];

  region(&mut || {
    let mut acc = 0u64;
    for _ in 0..n {
      let slice = black_box(pkt);
      let (_, parsed) = decode_packet(slice, 8).expect("step 1");
      let unprot = parsed.decode_unprotected(slice).expect("step 2");
      let full_pn = packet_number::decode(Some(0x1230), unprot.truncated_pn(), unprot.pn_len());
      acc = acc.wrapping_add(full_pn);
      for frame in decode_payload(unprot.payload()).expect("payload") {
        match frame.expect("frame") {
          Frame::Ack(ack) => {
            for r in ack.ranges() {
              acc = acc.wrapping_add(r.smallest()).wrapping_add(r.largest());
            }
          }
          Frame::Stream(s) => {
            acc = acc
              .wrapping_add(s.stream_id())
              .wrapping_add(s.offset())
              .wrapping_add(s.data().len() as u64);
          }
          _ => {}
        }
      }
    }
    black_box(acc);
  });
}

pub(super) fn packet_write(n: usize, region: &mut Region<'_>) {
  let cid = ConnectionId::from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])
    .expect("8-byte CID");
  let pn = EncodedPacketNumber::new(PacketNumberLen::Two, 0x1234);
  let hdr = ShortHeader::new(cid, true, false, pn);
  let ranges = sample_packet_ack_ranges();
  let stream_data = [0x5au8; 1_150];
  let stream = Frame::Stream(StreamFrame::new(4, 65_536, &stream_data, false).expect("stream"));
  let mut out = [0u8; 1_452];

  region(&mut || {
    let mut acc = 0usize;
    for _ in 0..n {
      let buf = black_box(&mut out);
      let written_hdr = hdr.encode(buf).expect("header");
      let mut pos = written_hdr.len();
      pos += encode_ack(25, &ranges, None, &mut buf[pos..]).expect("ack");
      pos += stream.encode(&mut buf[pos..]).expect("stream");
      acc = acc.wrapping_add(pos);
    }
    black_box(acc);
  });
}

fn sample_transport_params() -> TransportParameters {
  let scid = ConnectionId::from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])
    .expect("8-byte CID");
  TransportParameters::new()
    .with_max_idle_timeout(30_000)
    .expect("idle")
    .with_max_udp_payload_size(1_452)
    .expect("mtu")
    .with_initial_max_data(4_194_304)
    .expect("max_data")
    .with_initial_max_stream_data_bidi_local(1_048_576)
    .expect("bidi_local")
    .with_initial_max_stream_data_bidi_remote(1_048_576)
    .expect("bidi_remote")
    .with_initial_max_stream_data_uni(1_048_576)
    .expect("uni")
    .with_initial_max_streams_bidi(128)
    .expect("streams_bidi")
    .with_initial_max_streams_uni(128)
    .expect("streams_uni")
    .with_ack_delay_exponent(3)
    .expect("ack_exp")
    .with_max_ack_delay(25)
    .expect("max_ack")
    .with_active_connection_id_limit(4)
    .expect("cid_limit")
    .with_initial_source_connection_id(Some(scid))
    .with_max_datagram_frame_size(Some(1_452))
    .expect("dgram")
}

pub(super) fn params_read(n: usize, region: &mut Region<'_>) {
  let params = sample_transport_params();
  let mut wire = [0u8; 256];
  let len = transport_params::encode(
    &params,
    EndpointRole::Client,
    0x0123_4567_89ab_cdef,
    &mut wire,
  )
  .expect("encode params");
  let encoded = &wire[..len];
  let decoded = transport_params::decode(encoded, EndpointRole::Client).expect("decode params");
  assert_eq!(decoded, params);

  region(&mut || {
    let mut acc = 0u64;
    for _ in 0..n {
      let tp =
        transport_params::decode(black_box(encoded), EndpointRole::Client).expect("decode params");
      acc = acc
        .wrapping_add(tp.initial_max_data())
        .wrapping_add(tp.max_udp_payload_size());
    }
    black_box(acc);
  });
}

pub(super) fn params_write(n: usize, region: &mut Region<'_>) {
  let params = sample_transport_params();
  let mut out = [0u8; 256];

  region(&mut || {
    let mut acc = 0usize;
    for _ in 0..n {
      let written = transport_params::encode(
        black_box(&params),
        EndpointRole::Client,
        0x0123_4567_89ab_cdef,
        black_box(&mut out),
      )
      .expect("encode params");
      acc = acc.wrapping_add(written);
    }
    black_box(acc);
  });
}

pub(super) fn stream_frame(n: usize, region: &mut Region<'_>) {
  let payload = [0x5au8; 64];
  let frame = Frame::Stream(StreamFrame::new(4, 16_384, &payload, false).expect("stream frame"));
  let mut wire = [0u8; 128];
  let len = frame.encode(&mut wire).expect("encode stream frame");
  let encoded = &wire[..len];

  let (consumed, decoded) = decode_frame(encoded).expect("decode stream frame");
  assert_eq!(consumed, len);
  assert_eq!(decoded, frame);

  region(&mut || {
    let mut acc = 0usize;
    for _ in 0..n {
      let (_, f) = decode_frame(black_box(encoded)).expect("decode stream frame");
      if let Frame::Stream(s) = f {
        acc = acc
          .wrapping_add(s.stream_id() as usize)
          .wrapping_add(s.offset() as usize)
          .wrapping_add(s.data().len());
      }
    }
    black_box(acc);
  });
}

fn ack_ranges_workload(range_count: usize, n: usize, region: &mut Region<'_>) {
  let mut ranges = Vec::with_capacity(range_count);
  let mut cursor = 10u64;
  for _ in 0..range_count {
    let smallest = cursor;
    let largest = smallest + 3;
    ranges.push(AckRange::new(smallest, largest).expect("ack range"));
    cursor = largest + 3;
  }
  ranges.reverse();

  let mut wire = vec![0u8; 16 + range_count * 8];
  let len = encode_ack(25, &ranges, None, &mut wire).expect("encode ack");
  let encoded = &wire[..len];

  let (consumed, decoded) = decode_frame(encoded).expect("decode ack");
  assert_eq!(consumed, len);
  let Frame::Ack(ack) = decoded else {
    panic!("expected ACK frame");
  };
  assert_eq!(ack.ranges().count(), range_count);

  region(&mut || {
    let mut acc = 0u64;
    for _ in 0..n {
      let (_, f) = decode_frame(black_box(encoded)).expect("decode ack");
      if let Frame::Ack(a) = f {
        for r in a.ranges() {
          acc = acc.wrapping_add(r.smallest()).wrapping_add(r.largest());
        }
      }
    }
    black_box(acc);
  });
}

pub(super) fn ack_1(n: usize, region: &mut Region<'_>) {
  ack_ranges_workload(1, n, region);
}

pub(super) fn ack_8(n: usize, region: &mut Region<'_>) {
  ack_ranges_workload(8, n, region);
}

pub(super) fn ack_64(n: usize, region: &mut Region<'_>) {
  ack_ranges_workload(64, n, region);
}

pub(super) fn recovery_ack_1000(n: usize, region: &mut Region<'_>) {
  // Acknowledge every second packet: 0, 2, 4, ..., n-2 (descending).
  let mut ranges = Vec::with_capacity(n / 2);
  let mut pn = 0u64;
  while (pn as usize) < n {
    ranges.push(AckRange::new(pn, pn).expect("ack range"));
    pn += 2;
  }
  ranges.reverse();

  let mut wire = vec![0u8; 16 + ranges.len() * 8];
  let len = encode_ack(8, &ranges, None, &mut wire).expect("encode ack");
  let (_, Frame::Ack(ack)) = decode_frame(&wire[..len]).expect("decode ack") else {
    panic!("expected ACK frame");
  };

  let mut bench = BenchRecovery::new(n).expect("reserve bench recovery");
  assert!(bench.run_ack_every_second(&ack) > 0);

  region(&mut || {
    black_box(bench.run_ack_every_second(black_box(&ack)));
  });
}

pub(super) fn recovery_ack_hole_1000(n: usize, region: &mut Region<'_>) {
  let mut w3 = [0u8; 32];
  let l3 = encode_ack(0, &[AckRange::new(3, 3).expect("p3")], None, &mut w3).expect("enc p3");
  let (_, Frame::Ack(ack_p3)) = decode_frame(&w3[..l3]).expect("dec p3") else {
    panic!("expected ACK frame");
  };

  let mut w0 = [0u8; 32];
  let l0 = encode_ack(
    0,
    &[
      AckRange::new(3, 3).expect("p3"),
      AckRange::new(0, 0).expect("p0"),
    ],
    None,
    &mut w0,
  )
  .expect("enc p0");
  let (_, Frame::Ack(ack_p0)) = decode_frame(&w0[..l0]).expect("dec p0") else {
    panic!("expected ACK frame");
  };

  // Acknowledge every second packet from PN 6 upward, leaving PN 4 as an old hole in front.
  let mut ranges = Vec::with_capacity(n / 2);
  let mut pn = 6u64;
  let end = 4u64 + n as u64;
  while pn < end {
    ranges.push(AckRange::new(pn, pn).expect("hole range"));
    pn += 2;
  }
  ranges.reverse();
  let mut wh = vec![0u8; 16 + ranges.len() * 8];
  let lh = encode_ack(0, &ranges, None, &mut wh).expect("enc hole");
  let (_, Frame::Ack(ack_hole)) = decode_frame(&wh[..lh]).expect("dec hole") else {
    panic!("expected ACK frame");
  };

  let mut bench = BenchRecovery::new(n + 8).expect("reserve bench recovery");
  assert!(bench.run_ack_hole_by_time(&ack_p3, &ack_p0, &ack_hole) > 0);

  region(&mut || {
    black_box(bench.run_ack_hole_by_time(
      black_box(&ack_p3),
      black_box(&ack_p0),
      black_box(&ack_hole),
    ));
  });
}

pub(super) fn recovery_full_ring_1000(n: usize, region: &mut Region<'_>) {
  let mut bench = BenchFullRing::new().expect("reserve full-ring recovery");
  assert_eq!(bench.run_ack_two_send_two(1), 1);

  region(&mut || {
    black_box(bench.run_ack_two_send_two(black_box(n)));
  });
}

pub(super) fn recovery_new_path(n: usize, region: &mut Region<'_>) {
  let mut bench = BenchFullRing::new().expect("reserve full-ring recovery");
  assert!(bench.run_new_path(1) > 0);

  region(&mut || {
    black_box(bench.run_new_path(black_box(n)));
  });
}

pub(super) fn received_in_order(n: usize, region: &mut Region<'_>) {
  let mut bench = BenchReceived::new();
  let mut out = [0u8; 64];
  assert!(bench.run_in_order_pair(1_000_000, &mut out) > 0);

  let mut now_ns = 2_000_000u64;
  region(&mut || {
    let mut acc = 0usize;
    for _ in 0..n {
      now_ns = now_ns.wrapping_add(1_000_000);
      acc = acc.wrapping_add(bench.run_in_order_pair(black_box(now_ns), black_box(&mut out)));
    }
    black_box(acc);
  });
}

pub(super) fn received_encoded_len(n: usize, region: &mut Region<'_>) {
  let bench = BenchReceived::with_four_ranges();
  assert!(bench.run_encoded_len(10_000_000, 256) > 0);

  let mut now_ns = 10_000_000u64;
  region(&mut || {
    let mut acc = 0usize;
    for _ in 0..n {
      now_ns = now_ns.wrapping_add(250_000);
      acc = acc.wrapping_add(bench.run_encoded_len(black_box(now_ns), black_box(256)));
    }
    black_box(acc);
  });
}

pub(super) fn received_late_1000(n: usize, region: &mut Region<'_>) {
  const WARMUP: usize = 256;
  const TAIL: usize = 200;
  let total = WARMUP + n + TAIL;
  let mut arrivals: Vec<(u64, u64)> = Vec::with_capacity(total);
  let mut rng = 0x517c_c1b7_2722_0a95u64;
  for k in 0..total as u64 {
    rng = rng
      .wrapping_mul(6_364_136_223_846_793_005)
      .wrapping_add(1_442_695_040_888_963_407);
    let jitter = (rng >> 32) % 171;
    arrivals.push((((k + jitter) << 16) | (rng & 0xffff), k));
  }
  arrivals.sort_unstable();
  let all_pns: Vec<u64> = arrivals.into_iter().map(|(_, pn)| pn).collect();
  let warmup_pns = &all_pns[..WARMUP];
  let measured_pns = &all_pns[WARMUP..WARMUP + n];

  let bench = BenchReceived::with_late_warmup(warmup_pns);
  let mut out = [0u8; 1_200];
  assert!(bench.run_late_from(measured_pns, &mut out) > 0);

  region(&mut || {
    black_box(bench.run_late_from(black_box(measured_pns), black_box(&mut out)));
  });
}

static STREAM_CHUNK_1K: [u8; 1_024] = [0x5au8; 1_024];
static STREAM_CHUNK_16K: [u8; 16_384] = [0x3cu8; 16_384];

pub(super) fn stream_in_order_take(n: usize, region: &mut Region<'_>) {
  let mut bench = BenchStreamRecv::new().expect("reserve stream recv");
  assert_eq!(bench.run_in_order_take(1, &STREAM_CHUNK_1K), 1_024);

  region(&mut || {
    black_box(bench.run_in_order_take(black_box(n), black_box(&STREAM_CHUNK_1K)));
  });
}

pub(super) fn stream_gap_64k(n: usize, region: &mut Region<'_>) {
  let mut bench = BenchStreamRecv::new().expect("reserve stream recv");
  assert_eq!(bench.run_gap_64k(1, &STREAM_CHUNK_1K), 65 * 1_024);

  region(&mut || {
    black_box(bench.run_gap_64k(black_box(n), black_box(&STREAM_CHUNK_1K)));
  });
}

pub(super) fn stream_send_1m_in_order(n: usize, region: &mut Region<'_>) {
  let mut bench = BenchStreamSend::new().expect("reserve stream send");
  assert!(bench.run_chunks(1, &STREAM_CHUNK_16K, false) >= 16_384);

  region(&mut || {
    black_box(bench.run_chunks(black_box(n), black_box(&STREAM_CHUNK_16K), false));
  });
}

pub(super) fn stream_send_1m_reverse_ack(n: usize, region: &mut Region<'_>) {
  let mut bench = BenchStreamSend::new().expect("reserve stream send");
  assert!(bench.run_chunks(1, &STREAM_CHUNK_16K, true) >= 16_384);

  region(&mut || {
    black_box(bench.run_chunks(black_box(n), black_box(&STREAM_CHUNK_16K), true));
  });
}

pub(super) fn seal_1200(n: usize, region: &mut Region<'_>) {
  let mut keys = BenchKeys::new();
  let mut packet = [0x5au8; 1_200];
  assert_eq!(keys.seal(&mut packet), 9);

  region(&mut || {
    let mut acc = 0usize;
    for _ in 0..n {
      acc = acc.wrapping_add(keys.seal(black_box(&mut packet)));
    }
    black_box(acc);
  });
}

pub(super) fn open_1200(n: usize, region: &mut Region<'_>) {
  let mut keys = BenchKeys::new();
  let mut packet = [0x5au8; 1_200];
  let at = keys.seal(&mut packet);
  // The mask covers nothing behind the number, so this much of a packet has to be put back.
  let sealed: [u8; 16] = *packet.first_chunk().expect("a header");
  assert_eq!(keys.open(at, &mut packet), 1_200 - 11 - 16);

  region(&mut || {
    let mut acc = 0usize;
    for _ in 0..n {
      if let Some(header) = packet.first_chunk_mut() {
        *header = sealed;
      }
      acc = acc.wrapping_add(keys.open(black_box(at), black_box(&mut packet)));
    }
    black_box(acc);
  });
}

pub(super) fn packet_send_1000(n: usize, region: &mut Region<'_>) {
  let mut bench = BenchPacketSend::new(1_452).expect("reserve packet send");
  assert!(bench.run_send_stream(1) > 1_400);

  region(&mut || {
    black_box(bench.run_send_stream(black_box(n)));
  });
}

pub(super) fn packet_receive_1000(n: usize, region: &mut Region<'_>) {
  let mut bench = BenchPacketRecv::new().expect("reserve packet recv");
  assert_eq!(bench.run_receive(1), 1_452 - 23 - 16);

  region(&mut || {
    black_box(bench.run_receive(black_box(n)));
  });
}

pub(super) fn packet_ack_alone_1000(n: usize, region: &mut Region<'_>) {
  let mut bench = BenchPacketAckAlone::new().expect("reserve packet ack alone");
  assert!(bench.run_ack_alone(1) >= 30);

  region(&mut || {
    black_box(bench.run_ack_alone(black_box(n)));
  });
}

pub(super) fn packet_small_frames_1000(n: usize, region: &mut Region<'_>) {
  let mut bench = BenchPacketSend::new(1_200).expect("reserve packet small frames");
  assert!(bench.run_small_frames(1) > 100);

  region(&mut || {
    black_box(bench.run_small_frames(black_box(n)));
  });
}
