//! Fuzz target over the opening of packets: two ends whose keys change, packets that come late,
//! twice, damaged or back, and datagrams that the fuzzer has written, over keys that are a
//! checksum.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  if let Err(msg) = stormpetrel_proto::__fuzz::fuzz_keys(data) {
    panic!("keys fuzz invariant violated: {msg}");
  }
});
