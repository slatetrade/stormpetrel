use core::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::collections::HashSet;

use super::{Accepted, Handle};
use crate::{cid::ConnectionId, connection::Path, time::Time};

#[test]
fn handle_place_equality_and_hash() {
  let h1 = Handle::new(7, 1);
  let h2 = Handle::new(7, 1);
  let h3 = Handle::new(7, 2);
  let h4 = Handle::new(8, 1);

  assert_eq!(h1.place(), 7);
  assert_eq!(h1.generation(), 1);
  assert_eq!(h1, h2);
  assert_ne!(h1, h3);
  assert_ne!(h1, h4);

  let mut set = HashSet::new();
  assert!(set.insert(h1));
  assert!(!set.insert(h2));
  assert!(set.insert(h3));
  assert!(set.insert(h4));
  assert_eq!(set.len(), 3);
}

#[test]
fn accepted_builders_and_getters() {
  let path = Path::new(
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 443)),
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 2), 54_321)),
  );
  let first_id = ConnectionId::from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
  let client_id = ConnectionId::from_slice(&[9, 10, 11, 12]).unwrap();
  let retry_id =
    ConnectionId::from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22]).unwrap();
  let at = Time::from_nanos(12_345_678);
  let date = 1_767_300_000;

  let base = Accepted::new(path, first_id, client_id, at, date);
  assert_eq!(base.path(), path);
  assert_eq!(base.first_id(), first_id);
  assert_eq!(base.client_id(), client_id);
  assert_eq!(base.retry_id(), None);
  assert!(!base.is_validated());
  assert_eq!(base.at(), at);
  assert_eq!(base.date(), date);

  let validated = base.with_validated();
  assert!(validated.is_validated());
  assert_eq!(validated.retry_id(), None);

  let retried = base.with_retry(retry_id);
  assert!(retried.is_validated());
  assert_eq!(retried.retry_id(), Some(retry_id));
}

cfg_heap! {
  #[path = "attempts/rows.rs"]
  mod attempts_rows;
}
