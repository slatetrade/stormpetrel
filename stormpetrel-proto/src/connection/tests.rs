use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use super::{Path, canonical_ip, same_addr, same_ip};

#[cfg(any(feature = "alloc", feature = "std"))]
mod handshake;

#[test]
fn path_preserves_supplied_addresses() {
  let local = SocketAddr::V6(SocketAddrV6::new(
    Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped(),
    443,
    7,
    3,
  ));
  let peer = SocketAddr::V6(SocketAddrV6::new(
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
    50_000,
    42,
    9,
  ));
  let path = Path::new(local, peer);
  assert_eq!(path.local(), local);
  assert_eq!(path.peer(), peer);
  if let SocketAddr::V6(v6) = path.local() {
    assert_eq!(v6.flowinfo(), 7);
    assert_eq!(v6.scope_id(), 3);
  } else {
    panic!("expected V6 local address");
  }
  if let SocketAddr::V6(v6) = path.peer() {
    assert_eq!(v6.flowinfo(), 42);
    assert_eq!(v6.scope_id(), 9);
  } else {
    panic!("expected V6 peer address");
  }
}

#[test]
fn path_equality_canonicalizes_v4_mapped_and_ignores_v6_flow_and_scope() {
  let v4_local = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 443));
  let v6_mapped_local = SocketAddr::V6(SocketAddrV6::new(
    Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped(),
    443,
    123,
    456,
  ));
  let v4_peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 9), 12_345));
  let v6_mapped_peer = SocketAddr::V6(SocketAddrV6::new(
    Ipv4Addr::new(198, 51, 100, 9).to_ipv6_mapped(),
    12_345,
    999,
    777,
  ));

  let a = Path::new(v4_local, v4_peer);
  let b = Path::new(v6_mapped_local, v4_peer);
  let c = Path::new(v4_local, v6_mapped_peer);
  let d = Path::new(v6_mapped_local, v6_mapped_peer);

  assert_eq!(a, b);
  assert_eq!(b, c);
  assert_eq!(c, d);
  assert_eq!(a, d);
  assert_eq!(
    canonical_ip(v4_local.ip()),
    canonical_ip(v6_mapped_local.ip())
  );
  assert!(same_addr(v4_peer, v6_mapped_peer));

  let v6_a = SocketAddr::V6(SocketAddrV6::new(
    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
    8443,
    1,
    2,
  ));
  let v6_b = SocketAddr::V6(SocketAddrV6::new(
    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
    8443,
    99,
    77,
  ));
  assert_eq!(Path::new(v6_a, v6_b), Path::new(v6_b, v6_a));
}

#[test]
fn path_inequality_on_port_or_address() {
  let l1 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 443));
  let l2 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 444));
  let l3 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 2), 443));
  let p1 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 5000));
  let p2 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 5001));
  let p3 = SocketAddr::V6(SocketAddrV6::new(
    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
    5000,
    0,
    0,
  ));

  assert_ne!(Path::new(l1, p1), Path::new(l2, p1));
  assert_ne!(Path::new(l1, p1), Path::new(l3, p1));
  assert_ne!(Path::new(l1, p1), Path::new(l1, p2));
  assert_ne!(Path::new(l1, p1), Path::new(l1, p3));
}

#[test]
fn a_scope_counts_for_link_local_addresses_alone() {
  let doc_a = SocketAddr::V6(SocketAddrV6::new(
    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
    8443,
    1,
    2,
  ));
  let doc_b = SocketAddr::V6(SocketAddrV6::new(
    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
    8443,
    99,
    3,
  ));
  assert!(same_ip(doc_a, doc_b));
  assert!(same_addr(doc_a, doc_b));
  assert_eq!(Path::new(doc_a, doc_b), Path::new(doc_b, doc_a));

  let ll_z2_f1 = SocketAddr::V6(SocketAddrV6::new(
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
    8443,
    1,
    2,
  ));
  let ll_z2_f2 = SocketAddr::V6(SocketAddrV6::new(
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
    8443,
    99,
    2,
  ));
  let ll_z3 = SocketAddr::V6(SocketAddrV6::new(
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
    8443,
    1,
    3,
  ));
  assert!(same_ip(ll_z2_f1, ll_z2_f2));
  assert!(same_addr(ll_z2_f1, ll_z2_f2));
  assert_eq!(Path::new(ll_z2_f1, doc_a), Path::new(ll_z2_f2, doc_b));
  assert!(!same_ip(ll_z2_f1, ll_z3));
  assert!(!same_addr(ll_z2_f1, ll_z3));
  assert_ne!(Path::new(ll_z2_f1, doc_a), Path::new(ll_z3, doc_a));
}
