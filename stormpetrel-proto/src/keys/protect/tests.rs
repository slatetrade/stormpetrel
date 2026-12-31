use core::cell::Cell;
use std::vec::Vec;

use super::*;
use crate::{
  keys::{
    TAG_LEN,
    plain::{Plain, PlainHeader, PlainPacket},
    testing::{KINDS, Rng, Unsealed, WIDTHS, unsealed},
  },
  packet::PacketType,
  packet_number::EncodedPacketNumber,
  transport_params::EndpointRole,
};

const SHARED: u64 = 0x1234_5678;

fn keys(kind: PacketType, side: EndpointRole) -> (PlainHeader, PlainPacket) {
  Plain::new(0).keys(kind, side, SHARED)
}

/// Figure 6 of RFC 9001 §5.4.1, step by step.
fn figure_6(packet: &mut [u8], pn_offset: usize, mask: [u8; 5]) {
  let pn_length = usize::from(packet[0] & 0x03) + 1;
  if packet[0] & 0x80 == 0x80 {
    packet[0] ^= mask[0] & 0x0f;
  } else {
    packet[0] ^= mask[0] & 0x1f;
  }
  for i in 0..pn_length {
    packet[pn_offset + i] ^= mask[1 + i];
  }
}

#[test]
fn a_sealed_packet_is_what_the_figure_says_and_opens_at_the_other_end() {
  let mut rng = Rng::new(1);
  for kind in KINDS {
    let (our_headers, our_packets) = keys(kind, EndpointRole::Client);
    let (their_headers, their_packets) = keys(kind, EndpointRole::Server);
    for width in WIDTHS {
      // Together with the number at least 4 octets.
      for len in (4 - width.as_usize())..40 {
        let payload = rng.octets(len);
        let number = 0x0102_0304 + rng.below(1_000);
        let Unsealed { written, packet } = unsealed(
          kind,
          EncodedPacketNumber::new(width, number as u32),
          0,
          &payload,
        );

        let mut sealed = packet.clone();
        seal_packet(&our_packets, &our_headers, number, &written, &mut sealed).unwrap();

        let mut expected = packet.clone();
        let (header, room) = expected.split_at_mut(written.len());
        our_packets.seal(number, header, room).unwrap();
        let at = written.pn_offset();
        let sample: [u8; 16] = expected[at + 4..at + 20].try_into().unwrap();
        figure_6(&mut expected, at, our_headers.our_mask(&sample));
        assert_eq!(sealed, expected, "{kind:?} {width:?} {len}");

        let header = uncover(&their_headers, at, Some(number - 1), &mut sealed).unwrap();
        assert_eq!(header.number, number);
        assert!(!header.phase && !header.is_reserved_set);
        assert_eq!(sealed[..written.len()], packet[..written.len()]);
        let (start, end) = open_payload(&their_packets, header, &mut sealed).unwrap();
        assert_eq!(start, written.len());
        assert_eq!(sealed[start..end], payload[..]);
      }
    }
  }
}

#[test]
fn a_packet_without_a_whole_sample_is_left_alone() {
  let (headers, _) = keys(PacketType::OneRtt, EndpointRole::Server);
  // The number begins at 9, and the sample ends 20 octets behind that.
  for len in 0..=60 {
    let came: Vec<u8> = (0..len).collect();
    let mut packet = came.clone();
    let header = uncover(&headers, 9, None, &mut packet);
    assert_eq!(header.is_some(), len >= 29, "{len}");
    assert!(header.is_some() || packet == came, "{len}");
  }
  assert!(uncover(&headers, usize::MAX, None, &mut [0; 64]).is_none());
}

/// One octet of number and two of payload leave the sample one octet short.
fn seal_what_was_not_padded() -> (Result<(), Refused>, bool) {
  let (headers, packets) = keys(PacketType::OneRtt, EndpointRole::Client);
  let number = EncodedPacketNumber::new(PacketNumberLen::One, 7);
  let Unsealed {
    written,
    mut packet,
  } = unsealed(PacketType::OneRtt, number, 0, &[1, 2]);
  let before = packet.clone();
  let result = seal_packet(&packets, &headers, 7, &written, &mut packet);
  (result, packet == before)
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "the packet was not padded")]
fn whoever_does_not_pad_hears_of_it_in_a_debug_build() {
  let _ = seal_what_was_not_padded();
}

#[cfg(not(debug_assertions))]
#[test]
fn whoever_does_not_pad_is_refused_and_nothing_is_written() {
  assert_eq!(seal_what_was_not_padded(), (Err(Refused), true));
}

#[test]
fn reserved_bits_count_only_behind_an_opening() {
  for kind in KINDS {
    let (our_headers, our_packets) = keys(kind, EndpointRole::Client);
    let (their_headers, their_packets) = keys(kind, EndpointRole::Server);
    for reserved in 1..=3 {
      let number = EncodedPacketNumber::new(PacketNumberLen::Two, 9);
      let Unsealed {
        written,
        mut packet,
      } = unsealed(kind, number, reserved, b"payload");
      seal_packet(&our_packets, &our_headers, 9, &written, &mut packet).unwrap();

      let mut genuine = packet.clone();
      let header = uncover(&their_headers, written.pn_offset(), None, &mut genuine).unwrap();
      assert!(header.is_reserved_set);
      assert_eq!(
        open_payload(&their_packets, header, &mut genuine),
        Err(Unopened::Broken(TransportError::ProtocolViolation))
      );

      // The same bits in a packet that nobody has sealed say nothing.
      *packet.last_mut().unwrap() ^= 1;
      let header = uncover(&their_headers, written.pn_offset(), None, &mut packet).unwrap();
      assert!(header.is_reserved_set);
      assert_eq!(
        open_payload(&their_packets, header, &mut packet),
        Err(Unopened::Refused)
      );
    }
  }
}

/// A library that says that a payload is longer than what it was given.
struct Boaster(Cell<usize>);

impl PacketKeys for Boaster {
  fn seal(&self, _: u64, _: &[u8], _: &mut [u8]) -> Result<(), Refused> {
    Ok(())
  }

  fn open(&self, _: u64, _: &[u8], payload: &mut [u8]) -> Result<usize, Refused> {
    self.0.set(payload.len());
    Ok(payload.len() + 1)
  }

  fn limits(&self) -> KeyLimits {
    KeyLimits::new(1, 1)
  }
}

#[test]
fn a_length_that_cannot_be_is_not_believed() {
  let boaster = Boaster(Cell::new(0));
  let header = Uncovered {
    number: 0,
    phase: false,
    payload: 12,
    is_reserved_set: false,
  };
  assert_eq!(
    open_payload(&boaster, header, &mut [0; 40]),
    Err(Unopened::Refused)
  );
  assert_eq!(boaster.0.get(), 28);
}

/// Seals packets with `keys` one after the other until it is refused, and returns how many.
fn seal_until_refused(
  keys: &mut InUse<PlainPacket>,
  purpose: Purpose,
  next: &mut u64,
) -> (u64, TransportError) {
  let (headers, _) = self::keys(PacketType::Handshake, EndpointRole::Client);
  for sealed in 0.. {
    let number = EncodedPacketNumber::new(PacketNumberLen::Four, *next as u32);
    let Unsealed {
      written,
      mut packet,
    } = unsealed(PacketType::Handshake, number, 0, b"");
    if let Err(error) = keys.seal(&headers, purpose, *next, &written, &mut packet) {
      return (sealed, error);
    }
    *next += 1;
  }
  unreachable!()
}

#[test]
fn a_key_seals_as_often_as_it_may_and_keeps_the_last_packets_for_the_close() {
  for (limit, kept) in [
    (0, 0),
    (1, 0),
    (15, 0),
    (16, 1),
    (64, 4),
    (256, 16),
    (1_000, 16),
  ] {
    let (_, packets) = Plain::new(0).with_limits(KeyLimits::new(limit, 1)).keys(
      PacketType::Handshake,
      EndpointRole::Client,
      SHARED,
    );
    let mut in_use = InUse::new(packets, None);
    let mut next = 0;
    let over = TransportError::AeadLimitReached;
    assert_eq!(
      seal_until_refused(&mut in_use, Purpose::Traffic, &mut next),
      (limit - kept, over)
    );
    assert_eq!(
      seal_until_refused(&mut in_use, Purpose::Close, &mut next),
      (kept, over)
    );
    assert_eq!(in_use.sealed(), limit);
  }
}

#[test]
fn no_number_is_sealed_twice() {
  let (headers, packets) = keys(PacketType::Handshake, EndpointRole::Client);
  let mut in_use = InUse::new(packets, Some(4));
  let mut seal = |number: u64| {
    let encoded = EncodedPacketNumber::new(PacketNumberLen::Four, number as u32);
    let Unsealed {
      written,
      mut packet,
    } = unsealed(PacketType::Handshake, encoded, 0, b"");
    in_use.seal(&headers, Purpose::Traffic, number, &written, &mut packet)
  };
  let refused = Err(TransportError::InternalError);
  // The keys before these have come to 4.
  assert_eq!([seal(3), seal(4)], [refused; 2]);
  assert_eq!([seal(5), seal(8)], [Ok(()); 2]);
  assert_eq!([seal(8), seal(7), seal(0)], [refused; 3]);
  assert_eq!(seal(9), Ok(()));
  assert_eq!(
    (in_use.sealed(), in_use.first(), in_use.last()),
    (3, Some(5), Some(9))
  );
}

#[test]
fn a_number_of_four_octets_needs_no_payload() {
  let (headers, packets) = keys(PacketType::OneRtt, EndpointRole::Client);
  let number = EncodedPacketNumber::new(PacketNumberLen::Four, 1);
  let Unsealed {
    written,
    mut packet,
  } = unsealed(PacketType::OneRtt, number, 0, b"");
  assert_eq!(packet.len(), written.pn_offset() + 4 + TAG_LEN);
  assert_eq!(
    seal_packet(&packets, &headers, 1, &written, &mut packet),
    Ok(())
  );
}

#[test]
fn a_header_that_is_longer_than_the_packet_is_refused() {
  let (headers, packets) = keys(PacketType::Initial, EndpointRole::Client);
  let number = EncodedPacketNumber::new(PacketNumberLen::Four, 1);
  let Unsealed { written, .. } = unsealed(PacketType::Initial, number, 0, b"");
  let header = Uncovered {
    number: 1,
    phase: false,
    payload: written.len(),
    is_reserved_set: false,
  };
  assert_eq!(
    open_payload(&packets, header, &mut [0; 8]),
    Err(Unopened::TooShort)
  );
  let _ = headers;
}
