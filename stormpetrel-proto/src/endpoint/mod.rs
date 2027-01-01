//! QUIC endpoint lookup, stranger handling, and incoming connection attempts.

use crate::{cid::ConnectionId, connection::Path, time::Time};

pub(crate) mod hash;
pub(crate) mod nobody;

cfg_heap! {
  pub(crate) mod attempts;
  pub(crate) mod table;
  pub(crate) mod used;
}

/// A place in the endpoint's lookup table.
///
/// A place that is reused carries a distinct generation; the same generation
/// comes back after 2^32 connections on that place.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct Handle {
  place: u32,
  generation: u32,
}

impl Handle {
  /// Constructs a handle from its table index and generation.
  #[inline]
  pub(crate) const fn new(place: u32, generation: u32) -> Self {
    Self { place, generation }
  }

  /// Returns the zero-based table slot index of this handle.
  #[inline]
  pub const fn place(&self) -> u32 {
    self.place
  }

  /// Returns the reuse generation of this handle.
  #[inline]
  pub(crate) const fn generation(&self) -> u32 {
    self.generation
  }
}

/// What an incoming connection attempt becomes when the engine accepts it.
///
/// A server connection starts from an [`Accepted`]. `date` is the wall time in
/// seconds since 1970 corresponding to `at`. Callers operating without an
/// endpoint construct one with [`Accepted::new`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct Accepted {
  path: Path,
  first_id: ConnectionId,
  client_id: ConnectionId,
  retry_id: Option<ConnectionId>,
  is_validated: bool,
  at: Time,
  date: u64,
}

impl Accepted {
  /// Creates an unvalidated server acceptance record without a Retry exchange.
  #[inline]
  pub const fn new(
    path: Path,
    first_id: ConnectionId,
    client_id: ConnectionId,
    at: Time,
    date: u64,
  ) -> Self {
    Self {
      path,
      first_id,
      client_id,
      retry_id: None,
      is_validated: false,
      at,
      date,
    }
  }

  /// Records the source connection ID chosen for a Retry exchange and marks the
  /// peer address as validated.
  #[must_use]
  #[inline]
  pub const fn with_retry(mut self, retry_id: ConnectionId) -> Self {
    self.retry_id = Some(retry_id);
    self.is_validated = true;
    self
  }

  /// Marks the peer address as validated (for example, via a valid address token).
  #[must_use]
  #[inline]
  pub const fn with_validated(mut self) -> Self {
    self.is_validated = true;
    self
  }

  /// Returns the network path on which the initial packet arrived.
  #[inline]
  pub const fn path(&self) -> Path {
    self.path
  }

  /// Returns the original destination connection ID from the client's first Initial.
  #[inline]
  pub const fn first_id(&self) -> ConnectionId {
    self.first_id
  }

  /// Returns the client's source connection ID.
  #[inline]
  pub const fn client_id(&self) -> ConnectionId {
    self.client_id
  }

  /// Returns the server's Retry source connection ID if a Retry occurred.
  #[inline]
  pub const fn retry_id(&self) -> Option<ConnectionId> {
    self.retry_id
  }

  /// Returns `true` if the client's address has already been validated.
  #[inline]
  pub const fn is_validated(&self) -> bool {
    self.is_validated
  }

  /// Returns the monotonic arrival timestamp of the client's first datagram.
  #[inline]
  pub const fn at(&self) -> Time {
    self.at
  }

  /// Returns the wall-clock date in seconds since 1970 at [`at`](Self::at).
  #[inline]
  pub const fn date(&self) -> u64 {
    self.date
  }
}

#[cfg(test)]
mod tests;
