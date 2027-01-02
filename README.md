<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/slatetrade/stormpetrel/main/art/logo-white-ink.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/slatetrade/stormpetrel/main/art/logo-dark-ink.svg">
  <img alt="StormPetrel" src="https://raw.githubusercontent.com/slatetrade/stormpetrel/main/art/logo-slate.png" height="140">
</picture>

<h1>stormpetrel</h1>

**A QUIC core without I/O: no socket, no clock, no task, and no allocation once it runs.**

</div>

---

> **Being built. Nothing here is ready to be used, and nothing is published.**

`stormpetrel` is told what happened, a datagram, a moment in time, a call of the application, and says what it wants: a datagram to send, an event, the next moment at which it has to be asked. Whoever uses it brings the socket and the loop. The same input gives the same output, so a whole connection over a bad network can be run from one seed.

It is written for [`fulmar`](https://github.com/slatetrade/fulmar), whose HTTP/3 will stand on it, and for any other protocol over QUIC.

- `no_std`, `forbid(unsafe_code)`, and no path that panics.
- All memory is given at the start, and everything that a peer can make grow has a limit with a name.
- RFC 9000, RFC 9001, RFC 9002, RFC 9221 and RFC 9287.

## Crates

- [`stormpetrel-proto`](stormpetrel-proto): the Sans-I/O QUIC protocol core (currently the wire codec: packet headers, frames, transport parameters, and error codes).
- [`stormpetrel`](stormpetrel): the top-level crate programs depend on, re-exporting `stormpetrel-proto` as `stormpetrel::proto`.

Drivers for `tokio`, `smol`, and `io_uring` follow when the core is finished.

The name: a storm petrel is a small seabird that lives where the weather is bad. It is a relative of the fulmar.

## License

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT license](LICENSE-MIT), at your option.
