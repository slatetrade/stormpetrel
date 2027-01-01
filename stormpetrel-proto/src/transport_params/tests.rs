use super::*;
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

#[test]
fn defaults_roundtrip_and_emit_one_reserved_param() {
  let params = TransportParameters::new();
  assert_eq!(params.max_udp_payload_size(), 65_527);
  assert_eq!(params.ack_delay_exponent(), 3);
  assert_eq!(params.max_ack_delay(), 25);
  assert_eq!(params.active_connection_id_limit(), 2);
  assert!(!params.disable_active_migration());
  assert_eq!(params.max_datagram_frame_size(), None);

  let mut buf = [0u8; 64];
  let n = encode(&params, EndpointRole::Client, 12345, &mut buf).unwrap();
  // Exactly one reserved parameter of form 31*N + 27 must be present.
  let (id_w, id) = varint::decode(&buf[..n]).unwrap();
  assert!(is_reserved_id(id), "expected reserved ID, got {id}");
  let (len_w, val_len) = varint::decode(&buf[id_w..n]).unwrap();
  assert_eq!(id_w + len_w + (val_len as usize), n);

  let decoded = decode(&buf[..n], EndpointRole::Client).unwrap();
  assert_eq!(decoded, params);
}

#[test]
fn seeded_encoding_changes_order_and_is_deterministic() {
  let params = TransportParameters::new()
    .with_max_idle_timeout(30_000)
    .unwrap()
    .with_initial_max_data(1_048_576)
    .unwrap()
    .with_initial_max_stream_data_bidi_local(65_536)
    .unwrap()
    .with_initial_max_streams_bidi(100)
    .unwrap()
    .with_disable_active_migration(true)
    .with_max_datagram_frame_size(Some(65_535))
    .unwrap();

  let mut a1 = [0u8; 256];
  let mut a2 = [0u8; 256];
  let mut b = [0u8; 256];
  let na1 = encode(&params, EndpointRole::Client, 1, &mut a1).unwrap();
  let na2 = encode(&params, EndpointRole::Client, 1, &mut a2).unwrap();
  let nb = encode(&params, EndpointRole::Client, 2, &mut b).unwrap();

  assert_eq!(&a1[..na1], &a2[..na2]);
  assert_ne!(&a1[..na1], &b[..nb]);
  assert_eq!(decode(&a1[..na1], EndpointRole::Client).unwrap(), params);
  assert_eq!(decode(&b[..nb], EndpointRole::Client).unwrap(), params);
}

#[test]
fn duplicate_known_and_unknown_parameters_are_rejected() {
  // Duplicate known parameter (max_idle_timeout twice).
  let dup_known = [0x01, 0x01, 0x05, 0x01, 0x01, 0x06];
  let err = decode(&dup_known, EndpointRole::Client).unwrap_err();
  assert_eq!(err, TransportParamsError::DuplicateParameter(0x01));
  assert_eq!(
    err.to_transport(),
    Some(TransportError::TransportParameterError)
  );

  // Duplicate unknown parameter (0x1b twice).
  let dup_unknown = [0x1b, 0x00, 0x1b, 0x00];
  let err = decode(&dup_unknown, EndpointRole::Client).unwrap_err();
  assert_eq!(err, TransportParamsError::DuplicateParameter(0x1b));

  // Duplicate unknown parameter among the first 64 (both inside and after 64) is rejected.
  let mut first_64 = std::vec::Vec::new();
  let mut tmp = [0u8; 8];
  for i in 0..64u64 {
    let id = 0x1000 + i;
    let w = varint::encode(id, &mut tmp).unwrap();
    first_64.extend_from_slice(&tmp[..w]);
    first_64.push(0x00);
  }
  assert!(decode(&first_64, EndpointRole::Client).is_ok());

  let mut dup_of_first_64 = first_64.clone();
  let w = varint::encode(0x103f, &mut tmp).unwrap();
  dup_of_first_64.extend_from_slice(&tmp[..w]);
  dup_of_first_64.push(0x00);
  assert_eq!(
    decode(&dup_of_first_64, EndpointRole::Client),
    Err(TransportParamsError::DuplicateParameter(0x103f))
  );

  // Duplicate unknown parameter beyond the first 64 is skipped (not an error).
  let mut dup_behind_64 = first_64;
  for _ in 0..2 {
    let w = varint::encode(0x2000, &mut tmp).unwrap();
    dup_behind_64.extend_from_slice(&tmp[..w]);
    dup_behind_64.push(0x00);
  }
  assert!(decode(&dup_behind_64, EndpointRole::Client).is_ok());
}

#[test]
fn large_unknown_parameter_block_uses_at_most_64_comparisons_per_parameter() {
  // Fill an exact 65,535-octet ClientHello transport_parameters extension with
  // distinct unknown parameter IDs (zero-length values except a small pad on
  // the last entry so total length matches `target_len`). Under Miri, use 1,024
  // octets (>300 distinct unknown parameters, >5x past the 64-entry cache) so
  // all four Miri cells stay fast while exercising the same bounded path.
  let target_len: usize = if cfg!(miri) { 1_024 } else { 65_535 };
  let min_unknown: usize = if cfg!(miri) { 300 } else { 19_000 };
  let mut wire = std::vec::Vec::with_capacity(target_len);
  let mut tmp = [0u8; 8];
  let mut id: u64 = 0x21;
  while wire.len() < target_len {
    let id_w = varint::encode(id, &mut tmp).unwrap();
    let remaining = target_len - wire.len();
    if remaining < id_w + 1 {
      unreachable!("loop stops before leaving an unfillable tail");
    }
    let next_id_w = varint::len_of(id + 1);
    let val_len = if remaining - (id_w + 1) < next_id_w + 1 {
      remaining - (id_w + 1)
    } else {
      0
    };
    wire.extend_from_slice(&tmp[..id_w]);
    wire.push(val_len as u8);
    wire.resize(wire.len() + val_len, 0u8);
    id += 1;
  }
  assert_eq!(wire.len(), target_len);

  let mut unknown_count = 0usize;
  let mut max_comparisons = 0usize;
  let decoded = decode::decode_counting(&wire, EndpointRole::Client, |comparisons| {
    unknown_count += 1;
    assert!(
      comparisons <= 64,
      "unknown parameter #{unknown_count} performed {comparisons} comparisons (> 64)"
    );
    if comparisons > max_comparisons {
      max_comparisons = comparisons;
    }
  })
  .unwrap();
  assert_eq!(decoded, TransportParameters::new());
  assert!(
    unknown_count > min_unknown,
    "expected >{min_unknown} distinct unknown parameters, got {unknown_count}"
  );
  assert_eq!(max_comparisons, 64);
}

#[test]
fn debug_redacts_stateless_reset_tokens() {
  let token = [
    0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f, 0x7a, 0x7b, 0x7c, 0x7d,
  ];
  let cid = ConnectionId::from_slice(&[1, 2, 3, 4]).unwrap();
  let pref = PreferredAddress::new(
    SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 443),
    SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 0, 0),
    cid,
    token,
  )
  .unwrap();
  let tp = TransportParameters::new()
    .with_stateless_reset_token(Some(token))
    .with_preferred_address(Some(pref));

  for rendered in [
    std::format!("{pref:?}"),
    std::format!("{pref:#?}"),
    std::format!("{pref:x?}"),
    std::format!("{pref:X?}"),
    std::format!("{tp:?}"),
    std::format!("{tp:#?}"),
    std::format!("{tp:x?}"),
    std::format!("{tp:X?}"),
  ] {
    assert!(
      rendered.contains("stateless_reset_token: ..")
        || rendered.contains("stateless_reset_token: Some(..)"),
      "missing redacted placeholder in: {rendered}"
    );
    for byte in token {
      let dec = std::format!("{byte}");
      let hex_lo = std::format!("{byte:02x}");
      let hex_hi = std::format!("{byte:02X}");
      assert!(
        !rendered.contains(&dec),
        "decimal token byte {dec} leaked in: {rendered}"
      );
      assert!(
        !rendered.contains(&hex_lo),
        "hex token byte {hex_lo} leaked in: {rendered}"
      );
      assert!(
        !rendered.contains(&hex_hi),
        "hex token byte {hex_hi} leaked in: {rendered}"
      );
    }
  }

  let absent = std::format!("{:?}", TransportParameters::new());
  assert!(absent.contains("stateless_reset_token: None"));
}

#[test]
fn server_only_parameters_and_preferred_address_rules() {
  let cid = ConnectionId::from_slice(&[1, 2, 3, 4]).unwrap();
  let pref = PreferredAddress::new(
    SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 443),
    SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 0, 0),
    cid,
    [0xaau8; 16],
  )
  .unwrap();

  let server_params = TransportParameters::new()
    .with_original_destination_connection_id(Some(cid))
    .with_stateless_reset_token(Some([0x11; 16]))
    .with_preferred_address(Some(pref))
    .with_initial_source_connection_id(Some(cid))
    .with_retry_source_connection_id(Some(cid));

  let mut buf = [0u8; 256];
  let n = encode(&server_params, EndpointRole::Server, 7, &mut buf).unwrap();
  assert_eq!(
    decode(&buf[..n], EndpointRole::Server).unwrap(),
    server_params
  );

  // Decoding server-only params as Client MUST fail.
  let err = decode(&buf[..n], EndpointRole::Client).unwrap_err();
  assert!(err.is_client_sent_server_only());

  // Server advertising preferred_address with zero-length initial_source_connection_id -> error.
  let bad = TransportParameters::new()
    .with_preferred_address(Some(pref))
    .with_initial_source_connection_id(Some(ConnectionId::EMPTY));
  assert_eq!(
    encode(&bad, EndpointRole::Server, 0, &mut buf),
    Err(TransportParamsError::ZeroCidWithPreferredAddress)
  );
}

#[test]
fn preferred_address_zeroes_ipv6_flowinfo_and_scope_id() {
  let cid = ConnectionId::from_slice(&[1, 2, 3, 4]).unwrap();
  let pref = PreferredAddress::new(
    SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 443),
    SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 0x1_2345, 7),
    cid,
    [0xbb; 16],
  )
  .unwrap();
  assert_eq!(pref.ipv6().flowinfo(), 0);
  assert_eq!(pref.ipv6().scope_id(), 0);

  let params = TransportParameters::new()
    .with_preferred_address(Some(pref))
    .with_initial_source_connection_id(Some(cid));
  let mut buf = [0u8; 256];
  let n = encode(&params, EndpointRole::Server, 42, &mut buf).unwrap();
  let decoded = decode(&buf[..n], EndpointRole::Server).unwrap();
  assert_eq!(decoded, params);
}

#[test]
fn overflowing_param_length_reports_exact_truncation() {
  // Parameter id 0x01 with value length 0xffff_ffff starting at offset 9: both
  // 32-bit and 64-bit targets must report Truncated with the exact missing
  // count.
  let wire = [0x01, 0xc0, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff];
  let expected = TransportParamsError::Truncated(TruncatedDetail::new(u32::MAX as usize));
  assert_eq!(decode(&wire, EndpointRole::Client).unwrap_err(), expected);

  let wire_plus_one = [0x01, 0xc0, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00];
  let expected_minus_one =
    TransportParamsError::Truncated(TruncatedDetail::new((u32::MAX - 1) as usize));
  assert_eq!(
    decode(&wire_plus_one, EndpointRole::Client).unwrap_err(),
    expected_minus_one
  );
}
