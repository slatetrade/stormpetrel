//! Fuzz target dispatching across the standalone connection and endpoint state machines.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  if let Err(msg) = stormpetrel_proto::__fuzz::fuzz_machines(data) {
    panic!("machine fuzz invariant violated: {msg}");
  }
});
