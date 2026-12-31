//! What protects a packet, and who is believed without one: packet and header protection, keys
//! that change, the tag of a Retry, a server's tokens, and resets without a state
//! (RFC 9001 §5 and §6; RFC 9000 §8.1, §10.3 and §17.2.5).
//!
//! **There is no cryptography in this crate.** It knows when which key is used, what a token says
//! and which octets a reset has. The library that seals and hashes comes in through [`Crypto`].
//! Nothing here allocates.
//!
//! No type of this module shows a key, a token or a mask in its `Debug`.

#[allow(dead_code)]
pub(crate) mod levels;
#[allow(dead_code)]
pub(crate) mod phases;
#[allow(dead_code)]
pub(crate) mod protect;
#[allow(dead_code)]
pub(crate) mod reset;
#[allow(dead_code)]
pub(crate) mod retry;
mod token;

#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) mod hollow;

#[cfg(any(test, fuzzing, feature = "simulation"))]
#[allow(dead_code)]
pub(crate) mod plain;

#[cfg(test)]
mod planted;
#[cfg(test)]
mod testing;

/// Whether this mistake is planted.
#[cfg(test)]
pub(crate) fn planted(which: u32) -> bool {
  static PLANTED: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
  let read = || std::env::var("PLANTED").ok()?.parse().ok();
  *PLANTED.get_or_init(|| read().unwrap_or(0)) == which
}

#[cfg(not(test))]
pub(crate) const fn planted(_: u32) -> bool {
  false
}

pub use reset::ResetToken;
pub use retry::{RETRY_KEY, RETRY_NONCE};
pub use token::{InvalidToken, MAX_TOKEN_LEN, Token, TokenAges, TokenFor, read_token, write_token};

use crate::{cid::ConnectionId, transport_params::EndpointRole};

/// How many octets a tag has: 16 with every cipher suite that QUIC can use (RFC 9001 §5.3).
pub const TAG_LEN: usize = 16;

/// A library has not sealed, or not opened.
///
/// It says no more than that. A packet that does not open is thrown away whatever the reason is
/// (RFC 9001 §5.5), and nobody must be able to learn one.
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[error("refused")]
pub struct Refused;

/// How often an AEAD may be used (RFC 9001 §6.6).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct KeyLimits {
  sealed: u64,
  failed: u64,
}

impl KeyLimits {
  /// At most `sealed` packets with one key, and at most `failed` packets on one connection that
  /// do not open.
  #[inline]
  pub const fn new(sealed: u64, failed: u64) -> Self {
    Self { sealed, failed }
  }

  /// Returns how many packets one key may seal.
  #[inline]
  pub const fn sealed(&self) -> u64 {
    self.sealed
  }

  /// Returns how many packets may fail to open on one connection, with whatever key.
  #[inline]
  pub const fn failed(&self) -> u64 {
    self.failed
  }
}

/// The keys for the packets of one level, for both directions (RFC 9001 §5.3).
///
/// For early data only one direction works: a client seals and a server opens (RFC 9001 §5.6). The
/// other one is [`Refused`].
pub trait PacketKeys {
  /// Seals `payload` in place, with the nonce that `number` makes and with `header` as associated
  /// data. The last [`TAG_LEN`] octets of `payload` are the room for the tag.
  fn seal(&self, number: u64, header: &[u8], payload: &mut [u8]) -> Result<(), Refused>;

  /// Opens `payload` in place, and returns how long it is without the tag.
  ///
  /// If it refuses, what lies in `payload` is worthless: a library may have written over it before
  /// it has compared the tag.
  fn open(&self, number: u64, header: &[u8], payload: &mut [u8]) -> Result<usize, Refused>;

  /// Returns how often these keys may be used. Asked once, when the keys come into use.
  fn limits(&self) -> KeyLimits;
}

/// The keys for the headers of one level, for both directions (RFC 9001 §5.4).
///
/// They stay the same when the keys for packets change (RFC 9001 §6.1), so they are a kind of
/// their own.
pub trait HeaderKeys {
  /// Returns the mask for a packet that we send.
  fn our_mask(&self, sample: &[u8; 16]) -> [u8; 5];

  /// Returns the mask for a packet that the peer has sent.
  ///
  /// Keys that open nothing return whatever they like: the packet is refused behind it.
  fn their_mask(&self, sample: &[u8; 16]) -> [u8; 5];
}

/// Everything that has to do with cryptography and not with TLS. One value serves a whole endpoint.
pub trait Crypto {
  /// The keys for packets. Those of TLS are of this type too.
  type Packet: PacketKeys;
  /// The keys for headers. Those of TLS are of this type too.
  type Header: HeaderKeys;

  /// Returns the Initial keys of `side`, which everybody can make who has seen `id`: the
  /// Destination Connection ID of the client's first packet, or of its first one behind a Retry
  /// (RFC 9001 §5.2).
  fn initial(&self, id: &ConnectionId, side: EndpointRole) -> (Self::Header, Self::Packet);

  /// Returns the tag of a Retry: AES-128-GCM with [`RETRY_KEY`] and [`RETRY_NONCE`] over no
  /// plaintext, and with `pseudo_packet` as associated data (RFC 9001 §5.8).
  fn retry_tag(&self, pseudo_packet: &[u8]) -> [u8; TAG_LEN];

  /// Seals `octets` in place, for this server alone to read. The last [`TAG_LEN`] octets are the
  /// room for the tag.
  ///
  /// The key is made of a secret and of `salt`. The secret is the same on all machines behind one
  /// address, and outlives a restart. No salt comes twice, so the nonce may be a constant.
  fn seal_token(&self, salt: &[u8; 16], octets: &mut [u8]) -> Result<(), Refused>;

  /// Opens what [`seal_token`](Self::seal_token) has sealed, and returns how long it is without
  /// the tag.
  ///
  /// It may try an older secret too, so that a secret can be changed. Whoever does that keeps a
  /// copy of `octets` for the second attempt: they are [`MAX_TOKEN_LEN`] at most.
  fn open_token(&self, salt: &[u8; 16], octets: &mut [u8]) -> Result<usize, Refused>;

  /// Returns the token that resets the connection to which `id` belongs: a pseudorandom function
  /// of all octets of `id`, under a secret like that of the tokens (RFC 9000 §10.3.2).
  fn reset_token(&self, id: &ConnectionId) -> ResetToken;
}
