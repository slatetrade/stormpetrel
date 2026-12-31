use super::*;

#[test]
fn defaults_and_builders() {
  let limits = Limits::new();
  assert_eq!(limits, Limits::default());
  assert_eq!(
    limits.max_packets_in_flight(),
    DEFAULT_MAX_PACKETS_IN_FLIGHT
  );
  assert_eq!(limits.max_items(), DEFAULT_MAX_ITEMS);
  assert_eq!(limits.congestion(), CongestionAlgorithm::Cubic);

  let custom = limits
    .with_max_packets_in_flight(128)
    .with_max_items(512)
    .with_congestion(CongestionAlgorithm::NewReno);
  assert_eq!(custom.max_packets_in_flight(), 128);
  assert_eq!(custom.max_items(), 512);
  assert_eq!(custom.congestion(), CongestionAlgorithm::NewReno);
  let floor = Limits::new()
    .with_max_packets_in_flight(0)
    .with_max_items(15);
  assert_eq!(floor.max_packets_in_flight(), MIN_MAX_PACKETS_IN_FLIGHT);
  assert_eq!(floor.max_items(), MIN_MAX_ITEMS);
  assert_eq!(
    Limits::new()
      .with_max_packets_in_flight(31)
      .max_packets_in_flight(),
    32
  );
  assert_eq!(
    Limits::new()
      .with_max_packets_in_flight(33)
      .max_packets_in_flight(),
    33
  );
  assert_eq!(Limits::new().with_max_items(63).max_items(), 64);
  assert_eq!(Limits::new().with_max_items(65).max_items(), 65);

  #[cfg(any(feature = "alloc", feature = "std"))]
  {
    assert_eq!(custom.handshake_packet_cap(), 64);
    assert_eq!(custom.handshake_item_cap(), 256);
    assert_eq!(custom.data_item_cap(), 1024);

    assert_eq!(floor.handshake_packet_cap(), 32);
    assert_eq!(floor.handshake_item_cap(), 128);
    assert_eq!(floor.data_item_cap(), 128);
  }
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn max_memory_counts_all_six_rings() {
  let limits = Limits::new();
  let res = limits.max_memory();
  assert_eq!(res.pieces(), 6);
  // 2 * (64*24 + 256*16) + 8192*24 + 32768*16 = 2*(1536 + 4096) + 196608 + 524288 = 732160
  assert_eq!(res.octets(), 732_160);
}
