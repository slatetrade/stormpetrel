//! Fuzz target driving caller stream calls with random packet settlement fates.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  if let Err(msg) = stormpetrel_proto::__fuzz::fuzz_stream_calls(data) {
    panic!("stream_calls fuzz invariant violated: {msg}");
  }
});
