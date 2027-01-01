//! Public API contract tests for `StreamId`, `Rank`, `Held`, `SendRoom`,
//! `Limits`, `CongestionAlgorithm`, and `Time` across all feature tiers
//! (including `--no-default-features` and `--features alloc`).

use core::time::Duration;
use std::collections::HashSet;

use stormpetrel_proto::{
  CongestionAlgorithm, Held, Limits, Rank, SendRoom, StreamDir, StreamId, Time, varint,
};

#[test]
fn stream_id_rank_and_held_public_contracts() {
  assert_eq!(StreamId::MAX.get(), varint::MAX);
  assert_eq!(StreamId::new(varint::MAX), Some(StreamId::MAX));
  assert_eq!(StreamId::new(varint::MAX + 1), None);
  assert_eq!(StreamId::MAX.index(), (1u64 << 60) - 1);
  assert!(StreamId::MAX.is_server_initiated());
  assert!(!StreamId::MAX.is_client_initiated());
  assert!(StreamId::MAX.is_uni());
  assert!(!StreamId::MAX.is_bidi());
  assert_eq!(StreamId::MAX.dir(), StreamDir::Uni);
  assert_eq!(std::format!("{}", StreamId::new(42).unwrap()), "42");

  // Ordering and hashing consistency for StreamId and Rank.
  let mut ids = HashSet::new();
  let s0 = StreamId::from_parts(0, true, StreamDir::Bidi).unwrap();
  let s1 = StreamId::from_parts(0, false, StreamDir::Bidi).unwrap();
  assert!(s0 < s1);
  assert!(ids.insert(s0));
  assert!(ids.insert(s1));
  assert!(!ids.insert(s0));

  assert_eq!(Rank::COUNT, 32);
  assert_eq!(Rank::default(), Rank::DEFAULT);
  assert_eq!(Rank::DEFAULT.get(), 16);
  assert_eq!(Rank::HIGHEST.get(), 0);
  assert_eq!(Rank::LOWEST.get(), 31);
  assert!(Rank::HIGHEST < Rank::DEFAULT && Rank::DEFAULT < Rank::LOWEST);
  assert_eq!(std::format!("{}", Rank::DEFAULT), "16");
  for r in 0..32u8 {
    assert_eq!(Rank::new(r).unwrap().get(), r);
  }
  assert_eq!(Rank::new(32), None);
  assert_eq!(Rank::new(u8::MAX), None);

  assert!(Held::Stream.is_stream());
  assert!(!Held::Stream.is_connection());
  assert!(Held::Connection.is_connection());
  assert!(!Held::Connection.is_memory());
  assert!(Held::Memory.is_memory());
  assert!(!Held::Memory.is_stream());

  // Ensure SendRoom public getters are callable in every feature tier.
  fn check_send_room_surface(room: SendRoom) -> (u64, Option<Held>, bool) {
    (room.octets(), room.held(), room.is_empty())
  }
  let _ = check_send_room_surface as fn(SendRoom) -> (u64, Option<Held>, bool);
}

#[test]
fn time_and_limits_public_contracts() {
  let t0 = Time::from_nanos(1_000);
  assert_eq!(t0.as_nanos(), 1_000);
  assert_eq!(t0.saturating_add(Duration::MAX), Time::from_nanos(u64::MAX));
  assert_eq!(t0.since(Time::from_nanos(2_000)), Duration::ZERO);
  assert_eq!(
    Time::from_nanos(5_000).since(t0),
    Duration::from_nanos(4_000)
  );

  assert_eq!(CongestionAlgorithm::default(), CongestionAlgorithm::Cubic);
  assert_ne!(CongestionAlgorithm::Cubic, CongestionAlgorithm::NewReno);

  let limits = Limits::new()
    .with_max_packets_in_flight(1)
    .with_max_items(1)
    .with_connection_window(u64::MAX)
    .with_stream_window(u64::MAX)
    .with_max_send_octets(u64::MAX)
    .with_max_crypto_octets(u64::MAX)
    .with_stream_update_threshold(0)
    .with_connection_update_threshold(0);
  assert_eq!(limits.max_packets_in_flight(), 32);
  assert_eq!(limits.max_items(), 64);
  assert_eq!(limits.connection_window(), varint::MAX);
  assert_eq!(limits.stream_window(), varint::MAX);
  assert_eq!(limits.max_send_octets(), varint::MAX);
  assert_eq!(limits.max_crypto_octets(), varint::MAX);
  assert_eq!(limits.stream_update_threshold(), 1);
  assert_eq!(limits.connection_update_threshold(), 1);

  #[cfg(any(feature = "alloc", feature = "std"))]
  {
    let reserved = Limits::for_client().max_memory();
    assert!(reserved.octets() > 0);
    assert!(reserved.pieces() > 0);
  }
}
