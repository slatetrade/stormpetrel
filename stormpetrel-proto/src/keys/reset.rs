//! Resets without a state: the last word of an endpoint that has lost a connection
//! (RFC 9000 §10.3).

use core::fmt;

use crate::{
  cid::ConnectionId,
  keys::{Crypto, planted},
};

/// The shortest datagram that can be a reset: 5 octets that say nothing, and the token
/// (RFC 9000 §10.3).
pub(crate) const MIN_RESET_LEN: usize = 21;

/// A reset has at most 42 to 60 octets, which is drawn: from 41 on nobody else can tell it from a
/// packet (RFC 9000 §10.3.3), and one that answers a packet of 43 has 42 (RFC 9000 §10.3).
const MIN_LONGEST: usize = 42;

/// How many lengths there are to draw from.
const LENGTHS: usize = 19;

/// How many random octets [`write_reset`] wants: one for the length, and the rest to fill the
/// longest one up to its token.
pub(crate) const RESET_CHANCE_LEN: usize = 45;

const _: () = assert!(RESET_CHANCE_LEN == 1 + (MIN_LONGEST + LENGTHS - 1) - 16);

/// A token with which an endpoint ends a connection that it does not know any more
/// (RFC 9000 §10.3).
///
/// Whoever has it can end the connection, so `Debug` does not show it, and two of them are compared
/// in a time that says nothing about what is in them.
#[derive(Copy, Clone)]
pub struct ResetToken([u8; 16]);

impl ResetToken {
  /// The token with these octets.
  #[inline]
  pub const fn new(octets: [u8; 16]) -> Self {
    Self(octets)
  }

  /// Returns its octets.
  #[inline]
  pub const fn octets(&self) -> &[u8; 16] {
    &self.0
  }
}

impl PartialEq for ResetToken {
  /// One question about both as a whole, and no branch before it (RFC 9000 §10.3.1).
  #[inline]
  fn eq(&self, other: &Self) -> bool {
    (u128::from_ne_bytes(self.0) ^ u128::from_ne_bytes(other.0)) == 0
  }
}

impl Eq for ResetToken {}

impl fmt::Debug for ResetToken {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("ResetToken(..)")
  }
}

/// Writes a reset for `id`, the Destination Connection ID of a packet of `answered` octets that
/// belongs to no connection, and returns its length.
///
/// It is always shorter than what it answers. So two endpoints that answer each other fall silent
/// (RFC 9000 §10.3.3), and it returns `None` for a packet that is too short for that. It does so too
/// if `out` is too short, and for an ID without octets, whose token would end every connection
/// (RFC 9000 §10.3.2).
///
/// How many of them go out in a second is for the caller to say.
pub(crate) fn write_reset<C: Crypto>(
  crypto: &C,
  id: &ConnectionId,
  answered: usize,
  chance: &[u8; RESET_CHANCE_LEN],
  out: &mut [u8],
) -> Option<usize> {
  if id.is_empty() {
    return None;
  }
  let [draw, chance @ ..] = chance;
  let longest = MIN_LONGEST.saturating_add(usize::from(*draw).saturating_mul(LENGTHS) >> 8);
  let longest = longest.saturating_sub(usize::from(planted(35)));
  let len = answered
    .checked_sub(usize::from(!planted(23)))?
    .min(longest);
  if len < MIN_RESET_LEN {
    return None;
  }
  let (front, token) = out.get_mut(..len)?.split_last_chunk_mut::<16>()?;
  front.copy_from_slice(chance.get(..front.len())?);
  // It looks like a packet with a short header.
  let first = front.first_mut()?;
  *first = (*first & 0x3f) | 0x40;
  *token = *crypto.reset_token(id).octets();
  Some(len)
}

/// Returns the last 16 octets of a datagram, which are the token if it is a reset.
///
/// **Taken before the first packet of the datagram is opened,** for that destroys them. It does not
/// matter what the datagram begins with (RFC 9000 §10.3). `None`: it is too short to be one.
pub(crate) fn last_octets(datagram: &[u8]) -> Option<ResetToken> {
  if datagram.len() < MIN_RESET_LEN && !planted(24) {
    return None;
  }
  datagram.last_chunk::<16>().copied().map(ResetToken)
}

/// Whether `last` is one of the tokens that the peer has given us.
///
/// `known` are those of the connection IDs that we use on the path from which the datagram came,
/// and not those of IDs that are retired, or that we have not used yet (RFC 9000 §10.3.1). All of
/// them are looked at.
pub(crate) fn is_reset<'a>(
  last: &ResetToken,
  known: impl IntoIterator<Item = &'a ResetToken>,
) -> bool {
  known
    .into_iter()
    .fold(false, |found, token| found | (token == last))
}

#[cfg(test)]
mod tests;
