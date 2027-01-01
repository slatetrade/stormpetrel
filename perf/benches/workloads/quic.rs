//! Wire-format hot paths of `stormpetrel-proto`.
//!
//! Each row executes `n` operations inside the measured region with zero heap
//! allocations and pre-encoded wire inputs built outside the region:
//!
//! - `quic_short_header`: Step-1 `decode_packet` + Step-2 `decode_unprotected`
//!   + `packet_number::decode` over an 8-byte-CID 1-RTT short header.
//! - `quic_stream_frame`: `frame::decode_frame` over a `STREAM` frame with
//!   offset, explicit length, and 64-byte payload.
//! - `quic_ack_1`, `quic_ack_8`, `quic_ack_64`: `frame::decode_frame` plus full
//!   infallible traversal of `AckFrame::ranges()` for 1, 8, and 64 ranges.
//! - `quic_recovery_ack_1000`: `n` packets placed in flight (500 at `lo`, 1,000
//!   at `hi`) and one `ACK` acknowledging every second packet.
//! - `quic_recovery_full_ring_1000`: packet ring held at its `8_192` bound while
//!   `n` rounds (500 at `lo`, 1,000 at `hi`) each acknowledge two packets, send
//!   two replacements, and query `room` against the full ring.
//! - `quic_received_in_order`: `n` pairs of in-order eliciting packets received,
//!   each followed by encoding an `ACK` for two and pruning the range.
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
    BenchFullRing, BenchKeys, BenchReceived, BenchRecovery, BenchStreamRecv, BenchStreamSend,
  },
  AckRange, ConnectionId, EncodedPacketNumber, Frame, PacketNumberLen, ShortHeader, StreamFrame,
  frame::{decode_frame, encode_ack},
  packet::decode_packet,
  packet_number,
};

use super::Region;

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

pub(super) fn recovery_full_ring_1000(n: usize, region: &mut Region<'_>) {
  let mut bench = BenchFullRing::new().expect("reserve full-ring recovery");
  assert_eq!(bench.run_ack_two_send_two(1), 1);

  region(&mut || {
    black_box(bench.run_ack_two_send_two(black_box(n)));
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
