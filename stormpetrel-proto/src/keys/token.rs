//! The tokens of a server: they say that a client has been at an address before, and the server
//! remembers nothing for it (RFC 9000 §8.1).
//!
//! A token is a salt of 16 random octets in the clear, and sealed behind it (`Crypto` has the
//! key):
//!
//! | Octets | |
//! |---|---|
//! | 1 | what it was made for: a Retry, or a later connection |
//! | 8 | when, in seconds since 1970 |
//! | 16 | the client's IP address, an IPv4 address as `::ffff:a.b.c.d` |
//! | 2 | for a Retry: the client's port |
//! | 1 and 0 to 20 | for a Retry: the length of the ID to which the client's first packet went, and that ID |
//! | 1 and 0 to 20 | for a Retry: the length of the ID that the client goes on with, and that ID |
//! | 16 | the tag |

use core::{
  fmt,
  net::{IpAddr, SocketAddr},
  time::Duration,
};

use crate::{
  cid::{ConnectionId, MAX_CID_LEN},
  keys::{Crypto, Refused, TAG_LEN, planted},
};

const SALT_LEN: usize = 16;

/// What was made for a Retry.
const RETRY: u8 = 1;

/// What was made for a later connection.
const ADDRESS: u8 = 2;

/// The longest that is sealed: everything in the table, with the tag.
const MAX_SEALED_LEN: usize = 1 + 8 + 16 + 2 + 2 * (1 + MAX_CID_LEN) + TAG_LEN;

/// The longest token that [`write_token`] makes. A longer one is not ours.
pub const MAX_TOKEN_LEN: usize = SALT_LEN + MAX_SEALED_LEN;

/// A date may lie so many seconds ahead of ours: two machines that share a secret do not have the
/// same clock.
const MAX_AHEAD: u64 = 60;

/// What a token is made for.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum TokenFor {
  /// A Retry: the client sends it back at once, from the same port (RFC 9000 §8.1.2).
  Retry {
    /// The ID to which the client's first packet went.
    first_id: ConnectionId,
    /// The ID that the Retry gives it, and to which its next packet goes.
    id: ConnectionId,
  },
  /// A NEW_TOKEN frame: the client brings it when it connects again (RFC 9000 §8.1.3).
  Address,
}

/// What a token says that holds: the client is at the address from which it came.
#[derive(Copy, Clone, Eq, PartialEq)]
pub enum Token {
  /// It comes from a Retry of ours.
  Retry {
    /// The ID to which the client's first packet went. It goes into the transport parameters
    /// (RFC 9000 §7.3).
    first_id: ConnectionId,
  },
  /// It comes from an earlier connection.
  Address {
    /// No other token has this one. Whoever wants to take each token only once, as
    /// RFC 9000 §8.1.4 asks for, remembers it for as long as the token holds.
    salt: [u8; 16],
  },
}

impl fmt::Debug for Token {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Retry { first_id } => f.debug_struct("Retry").field("first_id", first_id).finish(),
      Self::Address { .. } => f.debug_struct("Address").finish_non_exhaustive(),
    }
  }
}

/// A token that we have made for a Retry does not hold. The client takes no second Retry, so the
/// attempt ends with [`TransportError::InvalidToken`](crate::TransportError::InvalidToken), if
/// nothing else is wrong with the packet (RFC 9000 §8.1.2).
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[error("the token of a Retry does not hold")]
pub struct InvalidToken;

/// For how long tokens hold.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct TokenAges {
  retry: Duration,
  address: Duration,
}

impl Default for TokenAges {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}

impl TokenAges {
  /// 15 seconds for a Retry, and two weeks for a later connection.
  #[inline]
  pub const fn new() -> Self {
    Self {
      retry: Duration::from_secs(15),
      address: Duration::from_secs(14 * 24 * 60 * 60),
    }
  }

  /// Sets how long a token holds that was made for a Retry. Whole seconds count.
  #[must_use]
  #[inline]
  pub const fn with_retry(mut self, age: Duration) -> Self {
    self.retry = age;
    self
  }

  /// Sets how long a token holds that was made for a later connection. Whole seconds count.
  #[must_use]
  #[inline]
  pub const fn with_address(mut self, age: Duration) -> Self {
    self.address = age;
    self
  }

  /// Returns how long a token holds that was made for a Retry.
  #[inline]
  pub const fn retry(&self) -> Duration {
    self.retry
  }

  /// Returns how long a token holds that was made for a later connection.
  #[inline]
  pub const fn address(&self) -> Duration {
    self.address
  }
}

/// Returns an address in 16 octets. On a socket for both families the same client is
/// `::ffff:192.0.2.1` at one time and `192.0.2.1` at another, and has the same octets here.
#[inline]
fn ip_octets(ip: IpAddr) -> [u8; 16] {
  match ip {
    IpAddr::V4(ip) if planted(21) => ip.to_ipv6_compatible().octets(),
    IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
    IpAddr::V6(ip) => ip.octets(),
  }
}

/// Writes one thing behind another. What does not fit is left out, and `len` says so.
struct Writer<'a> {
  out: &'a mut [u8],
  len: usize,
}

impl Writer<'_> {
  fn put(&mut self, octets: &[u8]) {
    let room = self
      .out
      .get_mut(self.len..)
      .and_then(|room| room.get_mut(..octets.len()));
    if let Some(room) = room {
      room.copy_from_slice(octets);
    }
    self.len = self.len.saturating_add(octets.len());
  }

  fn put_id(&mut self, id: &ConnectionId) {
    // At most `MAX_CID_LEN`.
    self.put(&[id.len() as u8]);
    self.put(id.as_bytes());
  }
}

/// Writes a token for the client at `to` into `out`, and returns its length.
///
/// `salt` comes from a source of random numbers, and is used for this one token. `date` is the
/// time in seconds since 1970.
pub fn write_token<C: Crypto>(
  crypto: &C,
  salt: &[u8; 16],
  purpose: &TokenFor,
  to: SocketAddr,
  date: u64,
  out: &mut [u8; MAX_TOKEN_LEN],
) -> Result<usize, Refused> {
  let (front, sealed) = out.split_first_chunk_mut::<SALT_LEN>().ok_or(Refused)?;
  let mut writer = Writer {
    out: &mut *sealed,
    len: 0,
  };
  match purpose {
    TokenFor::Retry { first_id, id } => {
      writer.put(&[RETRY]);
      writer.put(&date.to_be_bytes());
      writer.put(&ip_octets(to.ip()));
      writer.put(&to.port().to_be_bytes());
      writer.put_id(first_id);
      writer.put_id(id);
    }
    TokenFor::Address => {
      writer.put(&[ADDRESS]);
      writer.put(&date.to_be_bytes());
      writer.put(&ip_octets(to.ip()));
    }
  }
  let len = writer.len.saturating_add(TAG_LEN);
  crypto.seal_token(salt, sealed.get_mut(..len).ok_or(Refused)?)?;
  *front = *salt;
  Ok(len.saturating_add(SALT_LEN))
}

/// Takes one thing behind another from what was sealed.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
  fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
    let (octets, behind) = self.0.split_first_chunk::<N>()?;
    self.0 = behind;
    Some(*octets)
  }

  fn id(&mut self) -> Option<ConnectionId> {
    let [len] = self.array()?;
    let (id, behind) = self.0.split_at_checked(usize::from(len))?;
    self.0 = behind;
    ConnectionId::from_slice(id).ok()
  }
}

/// Reads the token of a client's Initial packet, which came from `from` and went to `id`, at
/// `date`, in seconds since 1970.
///
/// - `None`: it is not ours, or it is one for a later connection that is too old or was made for
///   another IP address. The client is one without a token then. **That a token does not open is no
///   error of the client's:** it may be an honest one, of the server that stood at this address
///   yesterday (RFC 9000 §8.1.3).
/// - `Some(Ok(..))`: it is ours and holds. The client's address is validated.
/// - `Some(Err(..))`: it is ours, was made for a Retry, and does not hold: it is too old, or the
///   packet comes from another address or port, or goes to another ID than the one that the Retry
///   gave.
///
/// `token` stays as it is, for it is part of what protects the packet in which it lies
/// (RFC 9001 §5.3).
pub fn read_token<C: Crypto>(
  crypto: &C,
  token: &[u8],
  from: SocketAddr,
  id: &ConnectionId,
  date: u64,
  ages: TokenAges,
) -> Option<Result<Token, InvalidToken>> {
  let (salt, sealed) = token.split_first_chunk::<SALT_LEN>()?;
  let mut room = [0u8; MAX_SEALED_LEN];
  let octets = room.get_mut(..sealed.len())?;
  octets.copy_from_slice(sealed);
  let len = match crypto.open_token(salt, octets) {
    Ok(len) => len,
    Err(Refused) if planted(18) => return Some(Err(InvalidToken)),
    Err(Refused) => return None,
  };

  // From here on it is ours. What we cannot read all the same was written by another version of us.
  let mut reader = Reader(octets.get(..len)?);
  let [kind] = reader.array()?;
  let made = u64::from_be_bytes(reader.array()?);
  let is_from_here = reader.array::<16>()? == ip_octets(from.ip());
  let is_of_age = |age: Duration| {
    date.saturating_sub(made) <= age.as_secs()
      && (made.saturating_sub(date) <= MAX_AHEAD || planted(22))
  };
  match kind {
    RETRY => {
      let port = u16::from_be_bytes(reader.array()?);
      let first_id = reader.id()?;
      let given = reader.id()?;
      if !reader.0.is_empty() {
        return None;
      }
      let holds = is_from_here
        && is_of_age(ages.retry)
        && (port == from.port() || planted(19))
        && (given == *id || planted(20));
      Some(if holds {
        Ok(Token::Retry { first_id })
      } else {
        Err(InvalidToken)
      })
    }
    ADDRESS if reader.0.is_empty() && is_from_here && is_of_age(ages.address) => {
      Some(Ok(Token::Address { salt: *salt }))
    }
    ADDRESS if planted(34) => Some(Err(InvalidToken)),
    _ => None,
  }
}

#[cfg(test)]
mod tests;
