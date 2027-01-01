//! Fuzz target feeding arbitrary peer frame payloads into `Streams`.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  if let Err(msg) = stormpetrel_proto::__fuzz::fuzz_stream_frames(data) {
    panic!("stream_frames fuzz invariant violated: {msg}");
  }
});
