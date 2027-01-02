# Changelog

## 0.0.1 (2027-01-02)

Initial release of the `stormpetrel` umbrella crate, re-exporting `stormpetrel-proto` as `stormpetrel::proto`.

This release includes the QUIC wire codec (packet headers, coalesced datagram iteration, frames, transport parameters, and error codes), early connection vocabulary types (`Limits`, `CongestionAlgorithm`, `Time`, `NoMemory`, and `Reserved` when `alloc` or `std` is enabled), and the optional `simulation` feature (`proto::simulation::{Broken, MARKS}`, exempt from semver). Nothing in it opens a connection yet, and no public API accepts `Limits`, `Time`, `NoMemory`, or `Reserved` yet.
