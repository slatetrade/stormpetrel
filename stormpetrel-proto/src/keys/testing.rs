//! What the tests of this module have in common.

use std::vec::Vec;

use crate::{
  cid::ConnectionId,
  keys::TAG_LEN,
  packet::{InitialHeader, LongHeader, LongHeaderKind, PacketType, ShortHeader, WrittenHeader},
  packet_number::{EncodedPacketNumber, PacketNumberLen},
  time::Time,
};

pub(super) const KINDS: [PacketType; 4] = [
  PacketType::Initial,
  PacketType::ZeroRtt,
  PacketType::Handshake,
  PacketType::OneRtt,
];

pub(super) const WIDTHS: [PacketNumberLen; 4] = [
  PacketNumberLen::One,
  PacketNumberLen::Two,
  PacketNumberLen::Three,
  PacketNumberLen::Four,
];

pub(super) const fn ms(n: u64) -> Time {
  Time::from_nanos(n * 1_000_000)
}

pub(super) fn id(octets: &[u8]) -> ConnectionId {
  ConnectionId::from_slice(octets).unwrap()
}

/// A packet that is ready to be sealed: header, payload, and the room for the tag.
pub(super) struct Unsealed {
  pub(super) written: WrittenHeader,
  pub(super) packet: Vec<u8>,
}

pub(super) fn unsealed(
  kind: PacketType,
  number: EncodedPacketNumber,
  reserved: u8,
  payload: &[u8],
) -> Unsealed {
  let to = id(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
  let len = payload.len() + TAG_LEN;
  let mut packet = std::vec![0u8; 64 + len];
  let long = |kind| LongHeader::new(kind, to, to, len, number).with_reserved_bits(reserved);
  let written = match kind {
    PacketType::Initial => InitialHeader::new(to, to, b"token", len, number)
      .with_reserved_bits(reserved)
      .encode(&mut packet),
    PacketType::ZeroRtt => long(LongHeaderKind::ZeroRtt).encode(&mut packet),
    PacketType::Handshake => long(LongHeaderKind::Handshake).encode(&mut packet),
    PacketType::OneRtt => ShortHeader::new(to, true, false, number)
      .with_reserved_bits(reserved)
      .encode(&mut packet),
  }
  .unwrap();
  packet.truncate(written.len() + len);
  packet[written.len()..][..payload.len()].copy_from_slice(payload);
  Unsealed { written, packet }
}

/// The same numbers on every host: SplitMix64.
pub(super) struct Rng(u64);

impl Rng {
  pub(super) const fn new(seed: u64) -> Self {
    Self(seed)
  }

  pub(super) fn draw(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
  }

  /// A number below `end`.
  pub(super) fn below(&mut self, end: u64) -> u64 {
    self.draw() % end
  }

  /// True `n` times of 1,000.
  pub(super) fn per_mille(&mut self, n: u64) -> bool {
    self.below(1_000) < n
  }

  pub(super) fn pick<T: Copy>(&mut self, from: &[T]) -> T {
    from[self.below(from.len() as u64) as usize]
  }

  pub(super) fn octets(&mut self, len: usize) -> Vec<u8> {
    (0..len).map(|_| self.draw() as u8).collect()
  }
}
