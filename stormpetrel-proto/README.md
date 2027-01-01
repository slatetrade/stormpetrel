# stormpetrel-proto

Sans-I/O QUIC protocol core. Today it exposes the QUIC wire codec of RFC 9000, RFC 8999, and RFC 9221 alongside early vocabulary types (`Limits`, `CongestionAlgorithm`, `Time`, `NoMemory`, and `Reserved` when `alloc` or `std` is enabled) and the optional `simulation` feature; nothing in it opens a connection yet, and no public API takes those vocabulary types yet.

- Variable-length integers (RFC 9000 §16).
- Connection IDs (inline up to 20 octets for QUIC v1, borrowed up to 255 octets for Version Negotiation and unknown versions).
- Packet number encoding and decoding (RFC 9000 §17.1, Appendix A.2 and A.3).
- Two-step packet header decoding and encoding for Initial, 0-RTT, Handshake, Retry, Version Negotiation, and 1-RTT short headers, plus coalesced datagram iteration (RFC 9000 §12.2 and §17, RFC 8999 §5–§6).
- Frame decoding, validation, classification, and encoding for all RFC 9000 §19 frames and RFC 9221 `DATAGRAM` frames, with `PADDING` run merging and an infallible descending `ACK` range iterator.
- Transport parameter decoding and encoding for all RFC 9000 §18.2 parameters and RFC 9221 `max_datagram_frame_size`, with allocation-free duplicate detection, role checks, seeded ordering, and reserved parameter emission (RFC 9000 §18.1).
- Transport error codes (RFC 9000 §20.1, including `CRYPTO_ERROR` `0x0100..=0x01ff`).
- What is asked of a cryptographic library, the trait `Crypto`: there is no cryptography in this crate. And the tokens with which a server validates an address, written and read (RFC 9000 §8.1).
- Early connection vocabulary types (`Limits`, `CongestionAlgorithm`, `Time`, `NoMemory`, and `Reserved` under `alloc`/`std`) and optional `simulation` hooks (`simulation::{Broken, MARKS}`, exempt from semver); no public connection API accepts them yet.

Behind these, and not public yet: which packets have come, which are lost and how much may go (RFC 9002, RFC 9438), and the keys of a connection: packets sealed and opened, keys that change, the tag of a Retry, and resets without a state (RFC 9001 §5 and §6, RFC 9000 §10.3).

The crate is `no_std`, `forbid(unsafe_code)`, and link-checked panic-free; the wire codec itself is allocation-free.

## Features

- `std` *(default)*: enables `std` support and `Reserved` / `Limits::max_memory`.
- `alloc`: enables heap-backed vocabulary (`Reserved` and `Limits::max_memory`) without `std`.
- `simulation`: exposes `simulation::{Broken, MARKS}` for deterministic verification; exempt from semver and compiles away when disabled.

## License

Licensed under either of the Apache License, Version 2.0 or the MIT license, at your option.
