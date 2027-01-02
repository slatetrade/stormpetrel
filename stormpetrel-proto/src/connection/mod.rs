//! QUIC connection state machines and shared path vocabulary.

use core::net::{IpAddr, SocketAddr};

pub(crate) mod end;
pub(crate) mod ids;
pub(crate) mod mtu;
pub(crate) mod paths;

cfg_heap! {
  pub(crate) mod build;
  pub(crate) mod config;
  pub(crate) mod item;
  pub(crate) mod packet;
  pub(crate) mod parameters;
}

/// Both ends of a network path.
///
/// Two paths compare equal when the wire cannot distinguish them: an IPv4
/// address mapped into IPv6 equals the plain IPv4 address, and IPv6 flow label
/// and scope ID are ignored. Accessors return the addresses as supplied.
#[derive(Debug, Copy, Clone)]
pub struct Path {
  local: SocketAddr,
  peer: SocketAddr,
}

impl Path {
  /// Constructs a path from its local and peer socket addresses.
  #[inline]
  pub const fn new(local: SocketAddr, peer: SocketAddr) -> Self {
    Self { local, peer }
  }

  /// Returns the local socket address as originally supplied.
  #[inline]
  pub const fn local(&self) -> SocketAddr {
    self.local
  }

  /// Returns the peer socket address as originally supplied.
  #[inline]
  pub const fn peer(&self) -> SocketAddr {
    self.peer
  }
}

/// Maps an IP address to its canonical 16-octet IPv6 representation so IPv4
/// and IPv4-mapped IPv6 addresses compare and hash identically.
#[inline]
pub(crate) const fn canonical_ip(ip: IpAddr) -> [u8; 16] {
  match ip {
    IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
    IpAddr::V6(v6) => v6.octets(),
  }
}

/// Returns `true` if two socket addresses identify the same wire endpoint.
#[inline]
pub(crate) const fn same_addr(a: SocketAddr, b: SocketAddr) -> bool {
  a.port() == b.port() && {
    let x = canonical_ip(a.ip());
    let y = canonical_ip(b.ip());
    u128::from_ne_bytes(x) == u128::from_ne_bytes(y)
  }
}

impl PartialEq for Path {
  #[inline]
  fn eq(&self, other: &Self) -> bool {
    same_addr(self.local, other.local) && same_addr(self.peer, other.peer)
  }
}

impl Eq for Path {}

#[cfg(test)]
mod tests;
