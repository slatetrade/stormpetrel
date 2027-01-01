# Changelog

## Unreleased

- The traits `Crypto`, `PacketKeys` and `HeaderKeys`: what the core asks of a cryptographic library (RFC 9001 §5 and §6). The crate has none of its own.
- `write_token` and `read_token`: the tokens with which a server validates the address of a client, for a Retry and for a later connection (RFC 9000 §8.1).
- `ProtectedPacket::packet_type`.
- Behind the feature `simulation`: `Plain`, keys for simulations and fuzzers that protect nothing.

## 0.0.1

Initial release of the `stormpetrel-proto` QUIC wire codec (`no_std`, no-alloc capable, `#![forbid(unsafe_code)]`, link-checked panic-free):

- Variable-length integers (RFC 9000 §16).
- Inline QUIC v1 connection identifiers up to 20 octets and borrowed identifiers up to 255 octets for Version Negotiation and unknown versions (RFC 9000 §17.2, RFC 8999 §5.1).
- Packet number truncation and recovery (RFC 9000 §17.1, Appendix A.2 and A.3).
- Two-step packet header decoding and encoding for Initial, 0-RTT, Handshake, Retry, Version Negotiation, and 1-RTT short headers, plus a coalesced datagram iterator (RFC 9000 §12.2 and §17, RFC 8999 §5–§6).
- Frame decoding, validation, classification, and encoding for all RFC 9000 §19 frames and RFC 9221 `DATAGRAM` frames, with `PADDING` run merging and an infallible descending `ACK` range iterator.
- Transport parameter decoding and encoding for all RFC 9000 §18.2 parameters and RFC 9221 `max_datagram_frame_size`, with allocation-free duplicate rejection, role validation, seeded ordering, and reserved parameter emission (RFC 9000 §7.4, §18).
- Transport error codes including `CRYPTO_ERROR` (`0x0100..=0x01ff`) (RFC 9000 §20.1).
- Early connection vocabulary types (`Limits`, `CongestionAlgorithm`, `Time`, `NoMemory`, and `Reserved` via `Limits::max_memory` when `alloc` or `std` is enabled) and the optional `simulation` feature (`simulation::{Broken, MARKS}`, exempt from semver); nothing public accepts them yet in 0.0.1.
