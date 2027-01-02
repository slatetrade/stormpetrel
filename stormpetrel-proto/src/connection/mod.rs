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
/// address mapped into IPv6 equals the plain IPv4 address, the IPv6 flow label
/// is ignored, and the IPv6 scope ID counts for link-local addresses alone
/// (RFC 4007). Accessors return the addresses as supplied.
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

/// Returns `true` if two socket addresses identify the same wire IP address.
///
/// IPv4 addresses and their IPv4-mapped IPv6 equivalents compare equal. For
/// link-local IPv6 addresses (`fe80::/10`), the interface scope ID must match
/// (RFC 4007); for all other addresses the scope ID is ignored.
#[inline]
pub(crate) const fn same_ip(a: SocketAddr, b: SocketAddr) -> bool {
  let x = canonical_ip(a.ip());
  let y = canonical_ip(b.ip());
  if u128::from_ne_bytes(x) != u128::from_ne_bytes(y) {
    return false;
  }
  match (a, b) {
    (SocketAddr::V6(va), SocketAddr::V6(vb)) if va.ip().is_unicast_link_local() => {
      va.scope_id() == vb.scope_id()
    }
    _ => true,
  }
}

/// Returns `true` if two socket addresses identify the same wire endpoint.
#[inline]
pub(crate) const fn same_addr(a: SocketAddr, b: SocketAddr) -> bool {
  a.port() == b.port() && same_ip(a, b)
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
