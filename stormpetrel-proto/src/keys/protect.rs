//! One packet, sealed and opened: its payload, and its header (RFC 9001 §5.3 and §5.4).

use core::ops::Range;

use crate::{
  error::TransportError,
  keys::{HeaderKeys, KeyLimits, PacketKeys, Refused, planted},
  packet::{WrittenHeader, extract_hp_sample},
  packet_number::{self, PacketNumberLen},
};

#[cfg(feature = "simulation")]
use crate::simulation::{Broken, Hasher};

/// Tells a long header from a short one, in the first octet (RFC 9000 §17.2 and §17.3.1).
pub(super) const LONG_HEADER: u8 = 0x80;

/// The Key Phase, in the first octet of a short header (RFC 9000 §17.3.1).
pub(super) const KEY_PHASE: u8 = 0x04;

/// A key keeps back at most so many packets for the end of the connection.
const KEPT_FOR_CLOSE: u64 = 16;

/// Returns which bits of the first octet the mask covers: four with a long header, five with a
/// short one (RFC 9001 §5.4.1). The bit that tells the two apart is not among them.
#[inline]
fn covered(first: u8) -> u8 {
  if first & LONG_HEADER != 0 && !planted(33) {
    0x0f
  } else {
    0x1f
  }
}

/// Returns which bits of the first octet are reserved (RFC 9000 §17.2 and §17.3.1).
#[inline]
const fn reserved(first: u8) -> u8 {
  if first & LONG_HEADER != 0 { 0x0c } else { 0x18 }
}

/// Returns how many bits of the four octets from the start of the number on are not the number's:
/// 24, 16, 8 or 0, for one of one to four octets.
#[inline]
const fn spare(first: u8) -> u32 {
  // The two lowest bits are the length less one, and `x ^ 3` is `3 - x`.
  ((first as u32 & 3) ^ 3) << 3
}

/// Puts `mask` on the number that begins at `at`, or takes it off, and returns the four octets
/// from there on, whose last `spare` bits are not the number's.
///
/// All four are read and written, however long the number is, so that its length does not show in
/// the time that this takes (RFC 9001 §9.5). They are always there, for the sample lies behind them.
#[inline]
fn mask_number(packet: &mut [u8], at: usize, mask: [u8; 4], spare: u32) -> Option<u32> {
  let field = packet.get_mut(at..)?.first_chunk_mut::<4>()?;
  let octets = u32::from_be_bytes(*field) ^ (u32::from_be_bytes(mask) & (u32::MAX << spare));
  *field = octets.to_be_bytes();
  Some(octets)
}

/// Seals one whole packet: a header as `written` says it lies there, a payload, and
/// [`TAG_LEN`](super::TAG_LEN) octets of room. The payload comes first, and then the header, with a
/// sample of what has become of the payload (RFC 9001 §5.4.1).
///
/// Number and payload together need 4 octets, or there is nothing to sample (RFC 9001 §5.4.2).
/// Whoever builds the packet pads it. A shorter one is refused before anything is written.
pub(crate) fn seal_packet<P: PacketKeys, H: HeaderKeys>(
  packets: &P,
  headers: &H,
  number: u64,
  written: &WrittenHeader,
  packet: &mut [u8],
) -> Result<(), Refused> {
  let at = written.pn_offset();
  let is_long_enough = extract_hp_sample(packet, at).is_some();
  debug_assert!(is_long_enough, "the packet was not padded");
  if !is_long_enough {
    return Err(Refused);
  }
  let (header, payload) = packet.split_at_mut_checked(written.len()).ok_or(Refused)?;
  packets.seal(number, header, payload)?;

  let [first_mask, mask @ ..] = headers.our_mask(extract_hp_sample(packet, at).ok_or(Refused)?);
  let first = packet.first_mut().ok_or(Refused)?;
  // Read before the mask covers it.
  let spare = spare(*first);
  *first ^= first_mask & covered(*first);
  mask_number(packet, at, mask, spare).ok_or(Refused)?;
  Ok(())
}

/// A packet that has opened.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct Opened {
  pub(super) number: u64,
  pub(super) generation: u64,
  pub(super) payload: (usize, usize),
}

impl Opened {
  /// Returns its number. Whether another one with this number has opened already is for the caller
  /// to look at, and only now (RFC 9000 §12.3).
  #[inline]
  pub(crate) const fn number(&self) -> u64 {
    self.number
  }

  /// Returns which generation of 1-RTT keys has opened it; 0 at every other level.
  #[inline]
  pub(crate) const fn generation(&self) -> u64 {
    self.generation
  }

  /// Returns where in the packet its frames lie.
  #[inline]
  pub(crate) const fn payload(&self) -> Range<usize> {
    self.payload.0..self.payload.1
  }
}

/// Why a packet has not opened.
///
/// If it was the first one of its datagram, the datagram may be a reset, whichever of the first
/// three it is (RFC 9000 §10.3.1).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum Unopened {
  /// There are no keys for it: not yet, or not any more. The packet is as it came.
  NoKeys,
  /// It is too short for a packet, and is thrown away (RFC 9001 §5.4.2).
  TooShort,
  /// No key opens it that its number allows, and it is thrown away (RFC 9001 §5.5). Its octets are
  /// worthless now.
  Refused,
  /// The connection ends with this code.
  Broken(TransportError),
}

/// What a header says when its mask is off. Nobody may act on it before the payload has opened.
#[derive(Copy, Clone)]
pub(super) struct Uncovered {
  pub(super) number: u64,
  /// The Key Phase, if the header is a short one.
  pub(super) phase: bool,
  /// Where the payload begins.
  payload: usize,
  /// One of the reserved bits is set.
  is_reserved_set: bool,
}

/// Takes the mask off the header of a packet whose number begins at `at`, and reads the number by
/// the `largest` one that has been opened in its space (RFC 9000 §17.1).
///
/// Returns `None`, and has written nothing, if the packet is too short for a sample
/// (RFC 9001 §5.4.2).
pub(super) fn uncover<H: HeaderKeys>(
  headers: &H,
  at: usize,
  largest: Option<u64>,
  packet: &mut [u8],
) -> Option<Uncovered> {
  let [first_mask, mask @ ..] = headers.their_mask(extract_hp_sample(packet, at)?);
  let first = packet.first_mut()?;
  *first ^= first_mask & covered(*first);
  let first = *first;
  let spare = spare(first);
  let octets = mask_number(packet, at, mask, spare)?;
  let len = PacketNumberLen::from_wire_bits(first);
  Some(Uncovered {
    number: packet_number::decode(largest, octets >> spare, len),
    phase: first & KEY_PHASE != 0,
    payload: at.checked_add(len.as_usize())?,
    is_reserved_set: first & reserved(first) != 0,
  })
}

/// Opens the payload behind `header`, and returns where it begins and ends.
///
/// The reserved bits are looked at behind the opening and not before it: whoever can tell the two
/// apart by their time learns what the mask covers (RFC 9000 §17.2, RFC 9001 §9.5).
pub(super) fn open_payload<P: PacketKeys>(
  packets: &P,
  header: Uncovered,
  packet: &mut [u8],
) -> Result<(usize, usize), Unopened> {
  if planted(7) && header.is_reserved_set {
    return Err(Unopened::Broken(TransportError::ProtocolViolation));
  }
  let (associated, payload) = packet
    .split_at_mut_checked(header.payload)
    .ok_or(Unopened::TooShort)?;
  let len = packets
    .open(header.number, associated, payload)
    .map_err(|Refused| Unopened::Refused)?;
  if len > payload.len() {
    return Err(Unopened::Refused);
  }
  if header.is_reserved_set {
    return Err(Unopened::Broken(TransportError::ProtocolViolation));
  }
  Ok((header.payload, header.payload.saturating_add(len)))
}

/// What a packet is sealed for.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum Purpose {
  /// Anything but the end of the connection.
  Traffic,
  /// Nothing but a CONNECTION_CLOSE. It may have the last packets of a key: else a connection that
  /// ends because its key is used up could not say so (RFC 9001 §6.6).
  Close,
}

/// Keys for packets that we seal with, and how far they are used up.
pub(super) struct InUse<P> {
  keys: P,
  limits: KeyLimits,
  /// How many packets they have sealed.
  sealed: u64,
  /// The number of the first of these.
  first: Option<u64>,
  /// The last number that was sealed, with these keys or, in the same space, with those before.
  last: Option<u64>,
}

impl<P: PacketKeys> InUse<P> {
  /// Keys that have sealed nothing yet. `last` is the last number that those before them have
  /// sealed.
  pub(super) fn new(keys: P, last: Option<u64>) -> Self {
    let limits = keys.limits();
    Self {
      keys,
      limits,
      sealed: 0,
      first: None,
      last,
    }
  }

  #[inline]
  pub(super) const fn keys(&self) -> &P {
    &self.keys
  }

  #[inline]
  pub(super) fn into_keys(self) -> P {
    self.keys
  }

  #[inline]
  pub(super) const fn limits(&self) -> KeyLimits {
    self.limits
  }

  #[inline]
  pub(super) const fn sealed(&self) -> u64 {
    self.sealed
  }

  pub(super) fn carry_on(&mut self, sealed: u64) {
    self.sealed = sealed;
  }

  #[inline]
  pub(super) const fn first(&self) -> Option<u64> {
    self.first
  }

  #[inline]
  pub(super) const fn last(&self) -> Option<u64> {
    self.last
  }

  /// Whether half of the packets are sealed that one key may seal.
  #[inline]
  pub(super) const fn is_half_used(&self) -> bool {
    self.sealed >= self.limits.sealed() >> 1
  }

  /// Whether there is nothing left but what is kept for the end of the connection: at most
  /// [`KEPT_FOR_CLOSE`] packets, and at most a sixteenth of all.
  #[inline]
  pub(super) fn is_used_up(&self) -> bool {
    let share = if planted(15) {
      0
    } else {
      self.limits.sealed() >> 4
    };
    let kept = if share < KEPT_FOR_CLOSE {
      share
    } else {
      KEPT_FOR_CLOSE
    };
    self.sealed >= self.limits.sealed().saturating_sub(kept)
  }

  /// Seals a packet, or says how the connection has to end.
  ///
  /// `number` is larger than all that were sealed before. A nonce is made of it, and two packets
  /// with the same nonce give away what protects them (RFC 9001 §5.3, RFC 9000 §12.3).
  pub(super) fn seal<H: HeaderKeys>(
    &mut self,
    headers: &H,
    purpose: Purpose,
    number: u64,
    written: &WrittenHeader,
    packet: &mut [u8],
  ) -> Result<(), TransportError> {
    let is_spent = match purpose {
      Purpose::Traffic => self.is_used_up(),
      Purpose::Close => self.sealed >= self.limits.sealed(),
    };
    if is_spent {
      return Err(TransportError::AeadLimitReached);
    }
    if self.last.is_some_and(|last| number <= last) && !planted(16) {
      return Err(TransportError::InternalError);
    }
    seal_packet(&self.keys, headers, number, written, packet)
      .map_err(|Refused| TransportError::InternalError)?;
    self.sealed = self.sealed.saturating_add(1);
    self.first = self.first.or(Some(number));
    self.last = Some(number);
    Ok(())
  }
}

#[cfg(feature = "simulation")]
impl<P> InUse<P> {
  /// Verifies what the counts say about each other.
  pub(super) fn check(&self) -> Result<(), Broken> {
    if self.sealed > self.limits.sealed() {
      return Err(Broken::new("keys: more packets sealed than one key may"));
    }
    let span = match (self.first, self.last) {
      (Some(first), Some(last)) => last.checked_sub(first),
      (None, _) => None,
      (Some(_), None) => {
        return Err(Broken::new("keys: a first number without a last one"));
      }
    };
    // Numbers may be left out between two packets, and none comes twice.
    if self.sealed.checked_sub(1) > span {
      return Err(Broken::new(
        "keys: more packets sealed than there were numbers",
      ));
    }
    if self.sealed == 0 && self.first.is_some() {
      return Err(Broken::new("keys: a first number, and nothing sealed"));
    }
    Ok(())
  }

  /// Feeds everything but the keys themselves into `h`.
  pub(super) fn digest(&self, h: &mut Hasher) {
    h.write_u64(self.limits.sealed());
    h.write_u64(self.limits.failed());
    h.write_u64(self.sealed);
    h.write_opt_u64(self.first);
    h.write_opt_u64(self.last);
  }
}

#[cfg(test)]
mod tests;
