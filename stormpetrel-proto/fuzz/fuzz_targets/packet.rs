//! Fuzz target over the packet layer (`Packets`): arbitrary inbound datagrams
//! and outbound packet assembly over plain keys, verifying every invariant and
//! digest non-mutation on refused or faulted packets.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
  if let Err(msg) = stormpetrel_proto::__fuzz::fuzz_packet(data) {
    panic!("packet fuzz invariant violated: {msg}");
  }
});
