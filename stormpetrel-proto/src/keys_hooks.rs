//! Hooks for tests that run the private `keys` modules over a real cryptographic library, which
//! only another crate of this workspace may depend on. Doc-hidden and exempt from semver.

use core::{ops::Range, time::Duration};

use crate::{
  cid::ConnectionId,
  error::TransportError,
  keys::{
    Crypto, ResetToken,
    levels::Levels,
    protect::{Purpose, Unopened},
    reset::{self, is_reset, last_octets, write_reset},
    retry::check_retry,
  },
  packet::{PacketError, PacketType, RetryPacket, WrittenHeader},
  time::Time,
};

/// How many random octets [`reset()`] wants.
pub const RESET_CHANCE_LEN: usize = reset::RESET_CHANCE_LEN;

/// A probe timeout for all that is done here.
const PTO: Duration = Duration::from_millis(1);

/// The keys of one end of a connection.
pub struct Keys<C: Crypto>(Levels<C>);

/// A packet that has opened.
pub struct OpenedPacket {
  /// Its number.
  pub number: u64,
  /// The generation of the keys that have opened it.
  pub generation: u64,
  /// Where its frames lie.
  pub payload: Range<usize>,
}

impl<C: Crypto> Default for Keys<C> {
  fn default() -> Self {
    Self::new()
  }
}

impl<C: Crypto> Keys<C> {
  /// No keys yet.
  pub fn new() -> Self {
    Self(Levels::new())
  }

  /// Takes the Initial keys of a connection.
  pub fn install_initial(&mut self, (headers, packets): (C::Header, C::Packet)) {
    self.0.install_initial(headers, packets);
  }

  /// Takes the first two generations of 1-RTT keys. The handshake is behind us.
  pub fn install_data(&mut self, headers: C::Header, now: C::Packet, next: C::Packet) {
    self.0.install_data(headers, now, next, u64::MAX);
    self.0.complete();
    self.0.confirm();
  }

  /// Changes the 1-RTT keys as soon as that is allowed.
  pub fn want_change(&mut self) {
    if let Some(data) = self.0.data() {
      data.want_change();
    }
  }

  /// Returns the generation that is missing, if one is.
  pub fn missing(&mut self) -> Option<u64> {
    let data = self.0.data()?;
    data
      .take_next_owed()
      .then(|| data.generation().saturating_add(1))
  }

  /// Brings the generation that is missing.
  pub fn bring_next(&mut self, keys: C::Packet) -> bool {
    self.0.data().is_some_and(|data| data.bring_next(keys))
  }

  /// Seals a packet in place.
  pub fn seal(
    &mut self,
    now: Time,
    kind: PacketType,
    number: u64,
    written: &WrittenHeader,
    packet: &mut [u8],
  ) -> Result<(), TransportError> {
    self
      .0
      .seal(now, kind, Purpose::Traffic, number, written, packet)
  }

  /// Opens a packet in place. `Err(None)`: it is thrown away.
  pub fn open(
    &mut self,
    now: Time,
    kind: PacketType,
    at: usize,
    largest: Option<u64>,
    packet: &mut [u8],
  ) -> Result<OpenedPacket, Option<TransportError>> {
    match self.0.open(now, PTO, kind, at, largest, packet) {
      Ok(opened) => Ok(OpenedPacket {
        number: opened.number(),
        generation: opened.generation(),
        payload: opened.payload(),
      }),
      Err(Unopened::Broken(error)) => Err(Some(error)),
      Err(Unopened::NoKeys | Unopened::TooShort | Unopened::Refused) => Err(None),
    }
  }

  /// A packet of `generation` has acknowledged `largest`.
  pub fn acked(&mut self, now: Time, largest: u64, generation: u64) -> Result<(), TransportError> {
    match self.0.data() {
      Some(data) => data.acked(now, PTO, largest, generation),
      None => Ok(()),
    }
  }
}

/// Writes a Retry.
pub fn write_retry<C: Crypto>(
  crypto: &C,
  first_id: &ConnectionId,
  client_id: ConnectionId,
  id: ConnectionId,
  token: &[u8],
  out: &mut [u8],
) -> Result<usize, PacketError> {
  crate::keys::retry::write_retry(crypto, first_id, client_id, id, token, out)
}

/// Whether a client takes a Retry.
pub fn takes_retry<C: Crypto>(
  crypto: &C,
  first_id: &ConnectionId,
  retry: &RetryPacket<'_>,
) -> bool {
  check_retry(crypto, first_id, retry).is_ok()
}

/// Writes a reset for `id` that answers a packet of `answered` octets.
pub fn reset<C: Crypto>(
  crypto: &C,
  id: &ConnectionId,
  answered: usize,
  chance: &[u8; RESET_CHANCE_LEN],
  out: &mut [u8],
) -> Option<usize> {
  write_reset(crypto, id, answered, chance, out)
}

/// Whether a datagram is a reset with one of the tokens in `known`.
pub fn ends_with_one_of(datagram: &[u8], known: &[ResetToken]) -> bool {
  last_octets(datagram).is_some_and(|last| is_reset(&last, known))
}
