# Changelog

## 0.0.1

Initial release of the `stormpetrel` umbrella crate, re-exporting `stormpetrel-proto` as `stormpetrel::proto`.

Today this release contains the QUIC wire codec alone (packet headers, coalesced datagram iteration, frames, transport parameters, and error codes). Nothing in it opens a connection yet.
