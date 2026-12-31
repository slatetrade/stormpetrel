//! The tag of a Retry, which says that its sender has seen the client's packet
//! (RFC 9001 §5.8, RFC 9000 §17.2.5).

use crate::{
  cid::{ConnectionId, MAX_CID_LEN},
  keys::{Crypto, TAG_LEN, planted},
  packet::{PacketError, RetryHeader, RetryPacket},
};

/// The key with which every Retry is tagged (RFC 9001 §5.8). It is no secret.
pub const RETRY_KEY: [u8; 16] = [
  0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];

/// The nonce with which every Retry is tagged (RFC 9001 §5.8).
pub const RETRY_NONCE: [u8; 12] = [
  0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

/// The longest token that a client takes from a Retry. It has to stand in each of its Initial
/// packets (RFC 9000 §8.1.2), beside a piece of the handshake.
pub(crate) const MAX_RETRY_TOKEN_LEN: usize = 512;

/// The longest Retry, without its tag, that is looked at: about what one Ethernet frame holds. The
/// token of a longer one would hardly fit into a packet of the client's.
const MAX_RETRY_LEN: usize = 1_472;

/// Why a client does not go on with a Retry.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum RetryFault {
  /// It is thrown away, as if it had never come (RFC 9000 §17.2.5.2).
  Dropped,
  /// It is the server's, but its token has more than [`MAX_RETRY_TOKEN_LEN`] octets. The server
  /// will send no other one, so the attempt ends.
  TokenTooLong,
}

/// Returns the tag of a Retry, given without it, that answers a packet to `first_id`.
///
/// It goes over the length of that ID, the ID, and the packet: so whoever has not seen the ID cannot
/// make one. These are put together on the stack, in a function of its own, so that nothing but a
/// Retry needs the room. `None`: the packet is longer than [`MAX_RETRY_LEN`].
#[inline(never)]
fn tag_of<C: Crypto>(crypto: &C, first_id: &ConnectionId, packet: &[u8]) -> Option<[u8; TAG_LEN]> {
  let mut pseudo = [0u8; 1 + MAX_CID_LEN + MAX_RETRY_LEN];
  let id = first_id.as_bytes();
  let (len, behind) = pseudo.split_first_mut()?;
  *len = u8::try_from(id.len()).ok()?;
  let (front, behind) = behind.split_at_mut_checked(id.len())?;
  front.copy_from_slice(id);
  behind.get_mut(..packet.len())?.copy_from_slice(packet);
  let len = id.len().checked_add(packet.len())?.checked_add(1)?;
  Some(crypto.retry_tag(pseudo.get(..len)?))
}

/// Writes a Retry that answers a client's packet from `client_id` to `first_id`, and returns its
/// length. The client goes on with `id` and with `token`.
///
/// `id` is not `first_id` (RFC 9000 §17.2.5.1): a client would throw such a Retry away.
pub(crate) fn write_retry<C: Crypto>(
  crypto: &C,
  first_id: &ConnectionId,
  client_id: ConnectionId,
  id: ConnectionId,
  token: &[u8],
  out: &mut [u8],
) -> Result<usize, PacketError> {
  let len = RetryHeader::new(client_id, id, token, [0; TAG_LEN]).encode(out)?;
  let (packet, tag) = out
    .get_mut(..len)
    .and_then(|out| out.split_last_chunk_mut::<TAG_LEN>())
    .ok_or(PacketError::InvalidLength)?;
  *tag = tag_of(crypto, first_id, packet).ok_or(PacketError::InvalidLength)?;
  Ok(len)
}

/// Whether a client goes on with a Retry that has come. Its first packet went to `first_id`.
///
/// That it is the first Retry, and that nothing else has come from the server before it, is for the
/// caller to know (RFC 9000 §17.2.5.2).
pub(crate) fn check_retry<C: Crypto>(
  crypto: &C,
  first_id: &ConnectionId,
  retry: &RetryPacket<'_>,
) -> Result<(), RetryFault> {
  // A server that has seen the packet chooses another ID (RFC 9000 §17.2.5.1).
  if planted(25) && retry.token().len() > MAX_RETRY_TOKEN_LEN {
    return Err(RetryFault::TokenTooLong);
  }
  if (retry.scid() == *first_id && !planted(26))
    || tag_of(crypto, first_id, retry.without_tag()).as_ref() != Some(retry.integrity_tag())
  {
    return Err(RetryFault::Dropped);
  }
  // Only now: else anybody could end the attempt with a Retry of his own.
  if retry.token().len() > MAX_RETRY_TOKEN_LEN {
    return Err(RetryFault::TokenTooLong);
  }
  Ok(())
}

#[cfg(test)]
mod tests;
