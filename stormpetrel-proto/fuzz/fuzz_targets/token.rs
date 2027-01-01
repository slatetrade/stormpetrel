//! Fuzz target over `read_token`, beside a second reader: tokens with any content, sealed as if
//! they were ours, and octets that nobody has sealed.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  if let Err(msg) = stormpetrel_proto::__fuzz::fuzz_token(data) {
    panic!("token fuzz invariant violated: {msg}");
  }
});
