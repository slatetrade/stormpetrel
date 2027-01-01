//! Keys that do next to nothing, so that a count shows what this crate does around the
//! cryptography, and so that nothing but this crate can be found to panic.
//!
//! Each answer goes through [`black_box`]: the compiler cannot foresee it, as it cannot foresee a
//! library's, and leaves no branch out that would depend on it.

use core::hint::black_box;

use crate::{
  cid::ConnectionId,
  keys::{Crypto, HeaderKeys, KeyLimits, PacketKeys, Refused, ResetToken, TAG_LEN},
  transport_params::EndpointRole,
};

/// A [`Crypto`] whose tag is a number.
#[derive(Copy, Clone)]
pub(crate) struct Hollow;

/// The keys of [`Hollow`], for packets and for headers.
#[derive(Copy, Clone)]
pub(crate) struct HollowKeys {
  key: u64,
}

impl HollowKeys {
  /// Keys that open what others with the same `key` have sealed, in either direction.
  #[inline]
  pub(crate) const fn new(key: u64) -> Self {
    Self { key }
  }
}

const fn tag(key: u64, number: u64) -> [u8; TAG_LEN] {
  (((key as u128) << 64) | number as u128).to_le_bytes()
}

fn put_tag(key: u64, number: u64, octets: &mut [u8]) -> Result<(), Refused> {
  let (_, room) = octets.split_last_chunk_mut::<TAG_LEN>().ok_or(Refused)?;
  *room = tag(key, number);
  black_box(Ok(()))
}

fn has_tag(key: u64, number: u64, octets: &[u8]) -> Result<usize, Refused> {
  let (body, found) = octets.split_last_chunk::<TAG_LEN>().ok_or(Refused)?;
  let is_right = u128::from_le_bytes(*found) == u128::from_le_bytes(tag(key, number));
  black_box(if is_right {
    Ok(body.len())
  } else {
    Err(Refused)
  })
}

impl PacketKeys for HollowKeys {
  fn seal(&self, number: u64, _: &[u8], payload: &mut [u8]) -> Result<(), Refused> {
    put_tag(self.key, number, payload)
  }

  fn open(&self, number: u64, _: &[u8], payload: &mut [u8]) -> Result<usize, Refused> {
    has_tag(self.key, number, payload)
  }

  /// So many that no count ever ends.
  fn limits(&self) -> KeyLimits {
    black_box(KeyLimits::new(u64::MAX, u64::MAX))
  }
}

impl HeaderKeys for HollowKeys {
  fn our_mask(&self, sample: &[u8; 16]) -> [u8; 5] {
    let [a, b, c, d, e, ..] = *sample;
    black_box([a, b, c, d, e])
  }

  fn their_mask(&self, sample: &[u8; 16]) -> [u8; 5] {
    self.our_mask(sample)
  }
}

impl Crypto for Hollow {
  type Packet = HollowKeys;
  type Header = HollowKeys;

  fn initial(&self, id: &ConnectionId, _: EndpointRole) -> (HollowKeys, HollowKeys) {
    let keys = HollowKeys::new(black_box(id.len() as u64));
    (keys, keys)
  }

  fn retry_tag(&self, pseudo_packet: &[u8]) -> [u8; TAG_LEN] {
    black_box(tag(0, pseudo_packet.len() as u64))
  }

  fn seal_token(&self, salt: &[u8; 16], octets: &mut [u8]) -> Result<(), Refused> {
    let [salt, ..] = *salt;
    put_tag(1, u64::from(salt), octets)
  }

  fn open_token(&self, salt: &[u8; 16], octets: &mut [u8]) -> Result<usize, Refused> {
    let [salt, ..] = *salt;
    has_tag(1, u64::from(salt), octets)
  }

  fn reset_token(&self, id: &ConnectionId) -> ResetToken {
    ResetToken::new(black_box(tag(2, id.len() as u64)))
  }
}
