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
  assert_eq!(limits.max_chunks(), DEFAULT_MAX_CHUNKS);
  assert_eq!(limits.max_crypto_octets(), DEFAULT_MAX_CRYPTO_OCTETS);
  assert_eq!(limits.max_datagrams(), DEFAULT_MAX_DATAGRAMS);
  assert_eq!(limits.congestion(), CongestionAlgorithm::Cubic);

  let client = Limits::for_client();
  assert_eq!(client.max_send_octets(), DEFAULT_CLIENT_MAX_SEND_OCTETS);
  assert_eq!(client.connection_window(), DEFAULT_CLIENT_CONNECTION_WINDOW);
  assert_eq!(client.stream_window(), DEFAULT_CLIENT_STREAM_WINDOW);
  assert_eq!(client.max_local_bidi_streams(), DEFAULT_MAX_BIDI_STREAMS);
  assert_eq!(client.max_peer_bidi_streams(), 0);
  assert_eq!(client.max_peer_uni_streams(), DEFAULT_MAX_UNI_STREAMS);

  let server = Limits::for_server();
  assert_eq!(server.max_send_octets(), DEFAULT_SERVER_MAX_SEND_OCTETS);
  assert_eq!(server.connection_window(), DEFAULT_SERVER_CONNECTION_WINDOW);
  assert_eq!(server.stream_window(), DEFAULT_SERVER_STREAM_WINDOW);
  assert_eq!(server.max_local_bidi_streams(), 0);
  assert_eq!(server.max_peer_bidi_streams(), DEFAULT_MAX_BIDI_STREAMS);
  assert_eq!(server.max_peer_uni_streams(), DEFAULT_MAX_UNI_STREAMS);

  let custom = limits
    .with_max_packets_in_flight(128)
    .with_max_items(512)
    .with_max_send_octets(1_048_576)
    .with_max_chunks(256)
    .with_max_crypto_octets(32_768)
    .with_max_datagrams(16)
    .with_connection_window(524_288)
    .with_stream_window(65_536)
    .with_max_local_bidi_streams(32)
    .with_max_local_uni_streams(4)
    .with_max_peer_bidi_streams(16)
    .with_max_peer_uni_streams(2)
    .with_stream_update_threshold(0)
    .with_connection_update_threshold(0)
    .with_congestion(CongestionAlgorithm::NewReno);
  assert_eq!(custom.max_packets_in_flight(), 128);
  assert_eq!(custom.max_items(), 512);
  assert_eq!(custom.max_send_octets(), 1_048_576);
  assert_eq!(custom.max_chunks(), 256);
  assert_eq!(custom.max_crypto_octets(), 32_768);
  assert_eq!(custom.max_datagrams(), 16);
  assert_eq!(custom.connection_window(), 524_288);
  assert_eq!(custom.stream_window(), 65_536);
  assert_eq!(custom.max_local_bidi_streams(), 32);
  assert_eq!(custom.max_local_uni_streams(), 4);
  assert_eq!(custom.max_peer_bidi_streams(), 16);
  assert_eq!(custom.max_peer_uni_streams(), 2);
  assert_eq!(custom.stream_update_threshold(), 1);
  assert_eq!(custom.connection_update_threshold(), 1);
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
  assert_eq!(
    Limits::new().with_max_crypto_octets(0).max_crypto_octets(),
    MIN_MAX_CRYPTO_OCTETS
  );
  assert_eq!(
    Limits::new()
      .with_max_crypto_octets(MIN_MAX_CRYPTO_OCTETS - 1)
      .max_crypto_octets(),
    MIN_MAX_CRYPTO_OCTETS
  );
  assert_eq!(
    Limits::new()
      .with_max_crypto_octets(MIN_MAX_CRYPTO_OCTETS + 1)
      .max_crypto_octets(),
    MIN_MAX_CRYPTO_OCTETS + 1
  );
  assert_eq!(Limits::new().with_max_send_octets(0).max_send_octets(), 1);
  assert_eq!(Limits::new().with_max_send_octets(1).max_send_octets(), 1);
  assert_eq!(Limits::new().with_max_chunks(0).max_chunks(), 1);
  assert_eq!(Limits::new().with_max_chunks(1).max_chunks(), 1);
  assert_eq!(
    Limits::new()
      .with_stream_window(MAX_STREAM_WINDOW + 1)
      .stream_window(),
    MAX_STREAM_WINDOW
  );
  assert_eq!(
    Limits::new()
      .with_stream_window(MAX_STREAM_WINDOW)
      .stream_window(),
    MAX_STREAM_WINDOW
  );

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
fn max_memory_counts_recovery_and_streams() {
  let limits = Limits::new();
  let rec = limits.recovery_memory::<[u8; crate::limits::MAX_ITEM_BYTES]>();
  assert_eq!(rec.pieces(), 6);
  let total = limits.max_memory::<[usize; 4]>();
  let expected = crate::stream::streams_memory::<[usize; 4]>(&limits, rec);
  assert_eq!(total, expected);
  assert!(total.octets() > rec.octets());
  assert!(total.pieces() > rec.pieces());

  // A larger outbound buffer type B increases max_memory::<B>().octets().
  let wider = limits.max_memory::<[u64; 16]>();
  assert!(wider.octets() > total.octets());
  assert_eq!(wider.pieces(), total.pieces());

  // 16-octet recovery item rings strictly exceed a 12-octet estimate.
  let small_rec = limits.recovery_memory::<crate::stream::types::Item>();
  let small_total = crate::stream::streams_memory::<[usize; 4]>(&limits, small_rec);
  assert!(
    total.octets() > small_total.octets() + 100_000,
    "max_memory must count 16-octet recovery items, not 12-octet items"
  );
}
