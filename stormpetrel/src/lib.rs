#![doc = include_str!("../README.md")]
#![doc(
  html_logo_url = "https://raw.githubusercontent.com/slatetrade/stormpetrel/main/art/logo-slate.png"
)]
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(docsrs, allow(unused_attributes))]

/// Sans-I/O QUIC protocol core (`no_std`, no-alloc capable, panic-free).
pub use stormpetrel_proto as proto;

#[cfg(test)]
mod tests {
  #[test]
  fn reexports_proto() {
    assert_eq!(crate::proto::varint::len_of(0), 1);
    assert_eq!(crate::proto::VERSION_1, 0x0000_0001);
  }
}
