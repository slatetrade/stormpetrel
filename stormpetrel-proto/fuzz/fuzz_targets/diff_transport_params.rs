//! Differential fuzz target: `transport_params::decode` (both roles) and
//! set-equivalent encoding (`stormpetrel-proto-main` vs `stormpetrel-proto`).
#![no_main]

use std::collections::BTreeMap;

use libfuzzer_sys::fuzz_target;
use stormpetrel_proto as new;
use stormpetrel_proto_main as old;

fn assert_tp_err_eq(o: old::TransportParamsError, n: new::TransportParamsError) {
  assert_eq!(format!("{o:?}"), format!("{n:?}"));
  assert_eq!(
    o.to_transport().map(|e| e.code()),
    n.to_transport().map(|e| e.code())
  );
}

fn assert_tp_eq(o: &old::TransportParameters, n: &new::TransportParameters) {
  assert_eq!(
    o.original_destination_connection_id()
      .map(|c| c.as_bytes().to_vec()),
    n.original_destination_connection_id()
      .map(|c| c.as_bytes().to_vec())
  );
  assert_eq!(o.max_idle_timeout(), n.max_idle_timeout());
  assert_eq!(o.stateless_reset_token(), n.stateless_reset_token());
  assert_eq!(o.max_udp_payload_size(), n.max_udp_payload_size());
  assert_eq!(o.initial_max_data(), n.initial_max_data());
  assert_eq!(
    o.initial_max_stream_data_bidi_local(),
    n.initial_max_stream_data_bidi_local()
  );
  assert_eq!(
    o.initial_max_stream_data_bidi_remote(),
    n.initial_max_stream_data_bidi_remote()
  );
  assert_eq!(
    o.initial_max_stream_data_uni(),
    n.initial_max_stream_data_uni()
  );
  assert_eq!(o.initial_max_streams_bidi(), n.initial_max_streams_bidi());
  assert_eq!(o.initial_max_streams_uni(), n.initial_max_streams_uni());
  assert_eq!(o.ack_delay_exponent(), n.ack_delay_exponent());
  assert_eq!(o.max_ack_delay(), n.max_ack_delay());
  assert_eq!(o.disable_active_migration(), n.disable_active_migration());
  match (o.preferred_address(), n.preferred_address()) {
    (None, None) => {}
    (Some(op), Some(np)) => {
      assert_eq!(op.ipv4(), np.ipv4());
      assert_eq!(op.ipv6(), np.ipv6());
      assert_eq!(op.cid().as_bytes(), np.cid().as_bytes());
      assert_eq!(op.stateless_reset_token(), np.stateless_reset_token());
    }
    (ov, nv) => panic!("preferred_address mismatch: old={ov:?} new={nv:?}"),
  }
  assert_eq!(
    o.active_connection_id_limit(),
    n.active_connection_id_limit()
  );
  assert_eq!(
    o.initial_source_connection_id()
      .map(|c| c.as_bytes().to_vec()),
    n.initial_source_connection_id()
      .map(|c| c.as_bytes().to_vec())
  );
  assert_eq!(
    o.retry_source_connection_id()
      .map(|c| c.as_bytes().to_vec()),
    n.retry_source_connection_id()
      .map(|c| c.as_bytes().to_vec())
  );
  assert_eq!(o.max_datagram_frame_size(), n.max_datagram_frame_size());
}

/// Parses an encoded transport-parameter block into its set of non-reserved
/// `(id, value_bytes)` entries, asserting zero duplicate IDs and exactly one
/// valid RFC 9000 §18.1 reserved (`31 * N + 27`) parameter.
fn parse_encoded_param_set(mut wire: &[u8]) -> BTreeMap<u64, Vec<u8>> {
  let mut set = BTreeMap::new();
  let mut reserved_count = 0usize;
  while !wire.is_empty() {
    let (id_w, id) = new::varint::decode(wire).expect("valid encoded param id");
    wire = &wire[id_w..];
    let (len_w, len) = new::varint::decode(wire).expect("valid encoded param len");
    wire = &wire[len_w..];
    let len = usize::try_from(len).expect("len fits usize");
    assert!(wire.len() >= len, "encoded param truncated");
    let val = &wire[..len];
    wire = &wire[len..];
    if new::transport_params::is_reserved_id(id) {
      reserved_count += 1;
    } else {
      assert!(
        set.insert(id, val.to_vec()).is_none(),
        "duplicate encoded param id {id:#x}"
      );
    }
  }
  assert_eq!(
    reserved_count, 1,
    "encoded transport params must emit exactly one reserved parameter"
  );
  set
}

fuzz_target!(|data: &[u8]| {
  let mut seed_bytes = [0u8; 8];
  let take = data.len().min(8);
  seed_bytes[..take].copy_from_slice(&data[..take]);
  let seed = u64::from_le_bytes(seed_bytes);

  for (orole, nrole) in [
    (old::EndpointRole::Client, new::EndpointRole::Client),
    (old::EndpointRole::Server, new::EndpointRole::Server),
  ] {
    match (
      old::transport_params::decode(data, orole),
      new::transport_params::decode(data, nrole),
    ) {
      (Err(oe), Err(ne)) => assert_tp_err_eq(oe, ne),
      (Ok(otp), Ok(ntp)) => {
        assert_tp_eq(&otp, &ntp);

        let olen = old::transport_params::encoded_len(&otp, orole, seed).expect("old encoded_len");
        let nlen = new::transport_params::encoded_len(&ntp, nrole, seed).expect("new encoded_len");
        let mut obuf = vec![0xaa; olen];
        let mut nbuf = vec![0xaa; nlen];
        let ow = old::transport_params::encode(&otp, orole, seed, &mut obuf).expect("old encode");
        let nw = new::transport_params::encode(&ntp, nrole, seed, &mut nbuf).expect("new encode");
        assert_eq!(ow, olen);
        assert_eq!(nw, nlen);

        // Short-buffer check on the new encoder writes nothing.
        let mut short = vec![0xee; nlen.saturating_sub(1)];
        let err = new::transport_params::encode(&ntp, nrole, seed, &mut short).unwrap_err();
        assert!(err.is_buffer());
        assert!(short.iter().all(|&b| b == 0xee));

        // Compare emitted non-reserved parameters as a set (exact IDs and bytes).
        assert_eq!(
          parse_encoded_param_set(&obuf),
          parse_encoded_param_set(&nbuf)
        );

        // Cross-decode both outputs in both implementations.
        let old_from_new =
          old::transport_params::decode(&nbuf, orole).expect("old must decode new output");
        let new_from_old =
          new::transport_params::decode(&obuf, nrole).expect("new must decode old output");
        let new_from_new =
          new::transport_params::decode(&nbuf, nrole).expect("new must decode own output");
        assert_tp_eq(&otp, &new_from_old);
        assert_tp_eq(&old_from_new, &ntp);
        assert_tp_eq(&otp, &new_from_new);
      }
      (ov, nv) => panic!("transport_params::decode mismatch ({orole:?}): old={ov:?} new={nv:?}"),
    }
  }
});
