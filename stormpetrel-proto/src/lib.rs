#![doc = include_str!("../README.md")]
#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(docsrs, allow(unused_attributes))]
#![cfg_attr(
  not(test),
  deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::panic_in_result_fn,
    clippy::indexing_slicing,
    clippy::integer_division,
    clippy::arithmetic_side_effects,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::string_slice
  )
)]

// Kept in the workspace's independent tier form so `std` and `alloc` remain
// decoupled; the wire codec itself allocates nothing.
#[cfg(all(not(feature = "std"), not(test), feature = "alloc"))]
#[allow(unused_extern_crates)]
extern crate alloc as std;

#[cfg(any(feature = "std", test))]
#[allow(unused_extern_crates)]
extern crate std;

// Must precede any use of `cfg_heap!`.
#[macro_use]
mod macros;

#[cfg(any(feature = "alloc", feature = "std"))]
#[allow(dead_code)]
pub(crate) mod block;

#[cfg(any(feature = "alloc", feature = "std"))]
#[allow(dead_code)]
pub(crate) mod ring;

cfg_heap! {
  pub use block::Reserved;
}

/// Cross-cutting error building blocks and RFC 9000 §20.1 transport error codes.
pub mod error;
pub use error::{BufferTooSmallDetail, NoMemory, TransportError, TruncatedDetail};

/// Monotonic driver-provided timestamps for QUIC recovery and timers.
pub mod time;
pub use time::Time;

/// Resource limits and congestion-control selection.
pub mod limits;
pub use limits::{
  CongestionAlgorithm, DEFAULT_CLIENT_CONNECTION_WINDOW, DEFAULT_CLIENT_MAX_SEND_OCTETS,
  DEFAULT_CLIENT_STREAM_WINDOW, DEFAULT_MAX_BIDI_STREAMS, DEFAULT_MAX_CHUNKS,
  DEFAULT_MAX_CRYPTO_OCTETS, DEFAULT_MAX_DATAGRAMS, DEFAULT_MAX_ITEMS,
  DEFAULT_MAX_PACKETS_IN_FLIGHT, DEFAULT_MAX_UNI_STREAMS, DEFAULT_SERVER_CONNECTION_WINDOW,
  DEFAULT_SERVER_MAX_SEND_OCTETS, DEFAULT_SERVER_STREAM_WINDOW, DEFAULT_UPDATE_THRESHOLD, Limits,
  MAX_STREAM_WINDOW, MIN_MAX_CRYPTO_OCTETS, MIN_MAX_ITEMS, MIN_MAX_PACKETS_IN_FLIGHT,
};

#[allow(dead_code)]
pub(crate) mod stream;
pub use stream::{Held, Rank, SendRoom, StreamId, WhenFull};
cfg_heap! {
  pub use stream::types::{CryptoError, CryptoPiece, Piece, StreamEvent};
}

#[allow(dead_code)]
pub(crate) mod fate;

#[allow(dead_code)]
pub(crate) mod received;
pub use received::{EcnCodepoint, Space as Level};

#[cfg(any(feature = "alloc", feature = "std"))]
#[allow(dead_code)]
pub(crate) mod recovery;

#[allow(dead_code)]
pub(crate) mod connection;
pub use connection::{
  Arrival, Client, EarlyData, Handled, Path, Role, Server, Target, Transmit, end::Reason,
};
cfg_heap! {
  pub use connection::{Connection, Event, config::Config, item::Lent};
}

#[allow(dead_code)]
pub(crate) mod endpoint;
pub use endpoint::Accepted;

/// Packet protection, key updates, address tokens and stateless resets, over a cryptographic
/// library that the caller brings (RFC 9001 §5 and §6; RFC 9000 §8.1 and §10.3).
pub mod keys;
pub use keys::{
  Crypto, HeaderKeys, InvalidToken, KeyLimits, MAX_TOKEN_LEN, PacketKeys, RETRY_KEY, RETRY_NONCE,
  Refused, ResetToken, TAG_LEN, Token, TokenAges, TokenFor, read_token, write_token,
};

/// Deterministic simulation inspection hooks (`check`, `digest`, `marks`, and
/// [`simulation::MARKS`]).
///
/// Public so external simulators can drive and verify the core, and documented
/// as **free to change in any version**. When the `simulation` feature is off,
/// none of this module or its state exists (zero bytes, zero instructions).
#[cfg(feature = "simulation")]
#[cfg_attr(docsrs, doc(cfg(feature = "simulation")))]
pub mod simulation;

/// QUIC variable-length integer codec (RFC 9000 §16).
pub mod varint;

/// Inline QUIC v1 connection identifiers (up to 20 octets, RFC 9000 §17.2).
pub mod cid;
pub use cid::{CidTooLong, ConnectionId, MAX_CID_LEN};

/// Packet number truncation and recovery (RFC 9000 §17.1, Appendix A.2 and A.3).
pub mod packet_number;
pub use packet_number::{
  EncodedPacketNumber, MAX_PACKET_NUMBER, PacketNumberError, PacketNumberLen,
};

/// Two-step QUIC packet header codec and coalesced datagram iterator
/// (RFC 9000 §12.2 and §17, RFC 8999 §5–§6).
pub mod packet;
pub use packet::{
  DatagramIter, HP_SAMPLE_LEN, HP_SAMPLE_OFFSET, InitialHeader, LongHeader, LongHeaderKind,
  PacketError, PacketType, ProtectedInitial, ProtectedLong, ProtectedPacket, ProtectedShort,
  RETRY_INTEGRITY_TAG_LEN, RetryHeader, RetryPacket, ShortHeader, SupportedVersions,
  UnknownVersionPacket, UnprotectedHeader, VERSION_1, VERSION_NEGOTIATION,
  VersionNegotiationHeader, VersionNegotiationPacket, WrittenHeader,
};

/// QUIC frame codec, payload iterator, and frame classification
/// (RFC 9000 §9.1, §12.4, §13.2, §19; RFC 9221 §4–§5).
pub mod frame;
pub use frame::{
  AckFrame, AckRange, AckRanges, ConnectionCloseFrame, CryptoFrame, DataBlockedFrame,
  DatagramFrame, EcnCounts, Frame, FrameError, FrameIter, MAX_STREAMS_LIMIT, MaxDataFrame,
  MaxStreamDataFrame, MaxStreamsFrame, NewConnectionIdFrame, NewTokenFrame, PathChallengeFrame,
  PathResponseFrame, ResetStreamFrame, RetireConnectionIdFrame, StopSendingFrame,
  StreamDataBlockedFrame, StreamDir, StreamFrame, StreamsBlockedFrame,
};

/// QUIC transport parameters codec (RFC 9000 §7.4, §18; RFC 9221 §3).
pub mod transport_params;
pub use transport_params::{
  DEFAULT_ACK_DELAY_EXPONENT, DEFAULT_ACTIVE_CONNECTION_ID_LIMIT, DEFAULT_MAX_ACK_DELAY,
  DEFAULT_MAX_UDP_PAYLOAD_SIZE, EndpointRole, MAX_ACK_DELAY_EXPONENT, MAX_MAX_ACK_DELAY,
  MIN_ACTIVE_CONNECTION_ID_LIMIT, MIN_MAX_UDP_PAYLOAD_SIZE, PreferredAddress, TransportParameters,
  TransportParamsError,
};

/// Link-time `no_panic` forwarders for `no-panic-shims`. Gated behind
/// `test-no-panic`, doc-hidden, and exempt from semver.
#[cfg(feature = "test-no-panic")]
#[doc(hidden)]
pub mod no_panic_internals;

/// Fuzz harness hooks for `stormpetrel-proto/fuzz`. Gated behind `cfg(fuzzing)`,
/// doc-hidden, and exempt from semver.
#[cfg(all(fuzzing, any(feature = "alloc", feature = "std")))]
#[doc(hidden)]
#[path = "fuzz_hooks.rs"]
pub mod __fuzz;

/// Internal benchmark hooks for workspace Callgrind measurements. Gated behind
/// `__bench`, doc-hidden, and exempt from semver.
#[cfg(all(feature = "__bench", any(feature = "alloc", feature = "std")))]
#[doc(hidden)]
#[path = "bench_hooks.rs"]
pub mod __bench;

/// Internal zero-global-allocation arena gate hooks for integration tests.
/// Gated behind `__alloc_gate`, doc-hidden, and exempt from semver.
#[cfg(all(feature = "__alloc_gate", any(feature = "alloc", feature = "std")))]
#[doc(hidden)]
#[path = "alloc_gate_hooks.rs"]
pub mod __alloc_gate;

/// Internal hooks for tests of the keys over a real cryptographic library.
/// Doc-hidden and exempt from semver.
#[cfg(any(feature = "alloc", feature = "std"))]
#[doc(hidden)]
#[path = "keys_hooks.rs"]
pub mod __keys;
