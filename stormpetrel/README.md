# stormpetrel

Today `stormpetrel` contains the Sans-I/O QUIC wire codec alone, re-exported as `stormpetrel::proto` from `stormpetrel-proto`. Nothing in it opens a connection yet: handshake state, streams, congestion control, and async I/O drivers for `tokio`, `smol`, and `io_uring` follow in later releases.

## What is included today

- Variable-length integers (RFC 9000 §16).
- Inline QUIC v1 connection identifiers up to 20 octets, and borrowed identifiers up to 255 octets for Version Negotiation and unknown versions (RFC 9000 §17.2, RFC 8999 §5.1).
- Packet number truncation and recovery (RFC 9000 §17.1, Appendix A.2 and A.3).
- Two-step packet header decoding and encoding for Initial, 0-RTT, Handshake, Retry, Version Negotiation, and 1-RTT short headers, plus a coalesced datagram iterator (RFC 9000 §12.2 and §17, RFC 8999 §5–§6).
- Frame decoding, validation, classification, and encoding for all RFC 9000 §19 frames and RFC 9221 `DATAGRAM` frames, with `PADDING` run merging and an infallible descending `ACK` range iterator.
- Transport parameter decoding and encoding for all RFC 9000 §18.2 parameters and RFC 9221 `max_datagram_frame_size` (RFC 9000 §7.4, §18).
- Transport error codes including `CRYPTO_ERROR` (RFC 9000 §20.1).
- The trait through which a cryptographic library comes in, and the tokens with which a server validates an address (RFC 9001 §5, RFC 9000 §8.1).

The crate is `no_std` without `std`, `forbid(unsafe_code)`, and allocation-free.

## Features

- `std` *(default)*: forwards `stormpetrel-proto/std`.
- `alloc`: forwards `stormpetrel-proto/alloc`.

## Example

See `examples/dissect_datagram.rs` for a program that takes a coalesced QUIC datagram apart into headers, packet numbers, and frames.

## License

Licensed under either of the Apache License, Version 2.0 or the MIT license, at your option.
