//! Endpoint responses to unrecognized datagrams: Version Negotiation and
//! stateless resets (RFC 9000 §5.2.2, §6, §10.3, §15; RFC 8999).

use core::time::Duration;

use crate::{
  cid::MAX_CID_LEN,
  keys::{
    Crypto,
    reset::{MIN_RESET_LEN, RESET_CHANCE_LEN, write_reset},
  },
  packet::{ProtectedPacket, VERSION_1, VersionNegotiationHeader, decode_packet},
  time::Time,
};

#[cfg(feature = "simulation")]
use crate::simulation::{
  Broken, Hasher, MARK_NOBODY_GREASE_COLLISION_FLIPPED, MARK_NOBODY_RESET_RATE_LIMITED,
  MARK_NOBODY_RESET_UNWRITABLE, MARK_NOBODY_SHIFT, MARK_NOBODY_SHORT_VN_DROPPED,
  MARK_NOBODY_VERSION_NEGOTIATION,
};

/// Minimum interval between stateless resets emitted by the whole endpoint
/// (50/s caps amplification while still letting an honest peer recover).
pub(crate) const RESET_EVERY: Duration = Duration::from_millis(20);

/// Minimum triggering datagram size before emitting a Version Negotiation
/// packet (RFC 9000 §14.1, §6.1).
pub(crate) const MIN_VN_DATAGRAM_LEN: usize = 1_200;

/// Extracts the destination connection ID of a datagram without consulting any
/// endpoint table so an engine can pick its shard (RFC 8999 §5.1–§5.2).
///
/// `id_len` is the byte length of this endpoint's own connection IDs, used only
/// for short-header packets. Returns `None` if `datagram` is too short to
/// contain the destination ID or if `id_len` exceeds [`MAX_CID_LEN`] on a
/// short header.
#[inline]
pub fn destination(datagram: &[u8], id_len: usize) -> Option<&[u8]> {
  let &first = datagram.first()?;
  if (first & 0x80) != 0 {
    let dcid_len = usize::from(*datagram.get(5)?);
    let end = 6usize.checked_add(dcid_len)?;
    datagram.get(6..end)
  } else {
    if id_len > MAX_CID_LEN {
      return None;
    }
    let end = 1usize.checked_add(id_len)?;
    datagram.get(1..end)
  }
}

/// Stranger-datagram responder held by an endpoint.
///
/// Holds only a single [`Time`] tracking when the next stateless reset may be
/// emitted; Version Negotiation packets are stateless.
#[derive(Debug, Clone)]
pub(crate) struct Nobody {
  /// Earliest monotonic time at which another stateless reset may be written.
  ///
  /// Starts at `Time::from_nanos(0)` so the very first reset is allowed at any
  /// timestamp, including `t = 0`. Once a reset is written at `now`, this is
  /// set to `now.saturating_add(RESET_EVERY)`.
  next_reset: Time,
  #[cfg(feature = "simulation")]
  marks_bits: u8,
}

#[cfg(not(feature = "simulation"))]
const _: () = assert!(core::mem::size_of::<Nobody>() == core::mem::size_of::<Time>());

impl Nobody {
  /// Creates a fresh stranger responder with no reset cooldown active.
  #[inline]
  pub(crate) const fn new() -> Self {
    Self {
      next_reset: Time::from_nanos(0),
      #[cfg(feature = "simulation")]
      marks_bits: 0,
    }
  }

  #[inline]
  fn mark(&mut self, _bit: u8) {
    #[cfg(feature = "simulation")]
    {
      self.marks_bits |= _bit;
    }
  }

  /// Writes the answer to a datagram that matched no connection and no
  /// incoming attempt. Returns `0` when the datagram receives no answer.
  ///
  /// Never writes an answer longer than `datagram` (and for a stateless reset,
  /// strictly shorter than `datagram`) or longer than `out`.
  pub(crate) fn answer<C: Crypto>(
    &mut self,
    now: Time,
    datagram: &[u8],
    id_len: usize,
    crypto: &C,
    mut chance: impl FnMut(&mut [u8]),
    out: &mut [u8],
  ) -> usize {
    let Ok((_, packet)) = decode_packet(datagram, id_len) else {
      return 0;
    };

    match packet {
      ProtectedPacket::VersionNegotiation(_) => 0,
      ProtectedPacket::UnknownVersion(unknown) => {
        if datagram.len() < MIN_VN_DATAGRAM_LEN {
          self.mark(MARK_SHORT_VN_DROPPED_BIT);
          return 0;
        }
        let dcid = unknown.scid();
        let scid = unknown.dcid();
        let needed = 15usize
          .saturating_add(dcid.len())
          .saturating_add(scid.len());
        if needed > datagram.len() || needed > out.len() {
          return 0;
        }

        let mut draw = [0u8; 5];
        chance(&mut draw);
        let [r0, r1, r2, r3, unused] = draw;
        let mut grease = u32::from_be_bytes([
          (r0 & 0xf0) | 0x0a,
          (r1 & 0xf0) | 0x0a,
          (r2 & 0xf0) | 0x0a,
          (r3 & 0xf0) | 0x0a,
        ]);
        if grease == unknown.version() {
          self.mark(MARK_GREASE_COLLISION_FLIPPED_BIT);
          grease ^= 0x1000_0000;
        }
        let versions = [grease, VERSION_1];
        let hdr = VersionNegotiationHeader::new(dcid, scid, &versions)
          .with_unused_bits(0x40 | (unused & 0x3f));
        match hdr.encode(out) {
          Ok(len) if len <= datagram.len() => {
            self.mark(MARK_VERSION_NEGOTIATION_BIT);
            len
          }
          _ => 0,
        }
      }
      ProtectedPacket::Short(short) => {
        if !short.fixed_bit() {
          return 0;
        }
        if now < self.next_reset || self.next_reset == Time::from_nanos(u64::MAX) {
          self.mark(MARK_RESET_RATE_LIMITED_BIT);
          return 0;
        }
        let id = short.dcid();
        if id.is_empty() || datagram.len() <= MIN_RESET_LEN {
          self.mark(MARK_RESET_UNWRITABLE_BIT);
          return 0;
        }
        let mut draw = [0u8; RESET_CHANCE_LEN];
        chance(&mut draw);
        match write_reset(crypto, &id, datagram.len(), &draw, out) {
          Some(len) => {
            self.next_reset = now.saturating_add(RESET_EVERY);
            len
          }
          None => {
            self.mark(MARK_RESET_UNWRITABLE_BIT);
            0
          }
        }
      }
      // Long headers of our version (Initial, 0-RTT, Handshake, Retry) get no answer here.
      _ => 0,
    }
  }
}

#[cfg(feature = "simulation")]
const MARK_VERSION_NEGOTIATION_BIT: u8 = MARK_NOBODY_VERSION_NEGOTIATION;
#[cfg(not(feature = "simulation"))]
const MARK_VERSION_NEGOTIATION_BIT: u8 = 0;

#[cfg(feature = "simulation")]
const MARK_GREASE_COLLISION_FLIPPED_BIT: u8 = MARK_NOBODY_GREASE_COLLISION_FLIPPED;
#[cfg(not(feature = "simulation"))]
const MARK_GREASE_COLLISION_FLIPPED_BIT: u8 = 0;

#[cfg(feature = "simulation")]
const MARK_SHORT_VN_DROPPED_BIT: u8 = MARK_NOBODY_SHORT_VN_DROPPED;
#[cfg(not(feature = "simulation"))]
const MARK_SHORT_VN_DROPPED_BIT: u8 = 0;

#[cfg(feature = "simulation")]
const MARK_RESET_RATE_LIMITED_BIT: u8 = MARK_NOBODY_RESET_RATE_LIMITED;
#[cfg(not(feature = "simulation"))]
const MARK_RESET_RATE_LIMITED_BIT: u8 = 0;

#[cfg(feature = "simulation")]
const MARK_RESET_UNWRITABLE_BIT: u8 = MARK_NOBODY_RESET_UNWRITABLE;
#[cfg(not(feature = "simulation"))]
const MARK_RESET_UNWRITABLE_BIT: u8 = 0;

#[cfg(feature = "simulation")]
impl Nobody {
  /// Verifies all internal invariants of `Nobody`.
  pub(crate) fn check(&self) -> Result<(), Broken> {
    let ns = self.next_reset.as_nanos();
    if ns != 0 && ns < (RESET_EVERY.as_nanos() as u64) {
      return Err(Broken::new(
        "nobody: next_reset lies strictly between 0 and RESET_EVERY",
      ));
    }
    Ok(())
  }

  /// Hashes all decision-relevant state into a canonical 64-bit digest.
  pub(crate) fn digest(&self) -> u64 {
    let mut h = Hasher::new();
    h.write_time(self.next_reset);
    h.finish()
  }

  /// Returns and clears the rare-branch mark bits recorded since the last call.
  pub(crate) fn marks(&mut self) -> u128 {
    let bits = self.marks_bits;
    self.marks_bits = 0;
    u128::from(bits) << MARK_NOBODY_SHIFT
  }
}

#[cfg(test)]
mod tests;
