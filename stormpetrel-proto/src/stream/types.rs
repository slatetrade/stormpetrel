//! Public stream vocabulary types and internal placement / item identifiers
//! (RFC 9000 §2.1, §3, §4; RFC 9221).

use derive_more::{Display, IsVariant};

use crate::{frame::StreamDir, varint};

#[cfg(any(feature = "alloc", feature = "std"))]
use crate::transport_params::TransportParameters;

/// Maximum stream sequence index within one stream kind (`2^60 - 1`, RFC 9000 §2.1).
pub const MAX_STREAM_INDEX: u64 = (1u64 << 60) - 1;

/// A validated 62-bit QUIC stream identifier (`0..=2^62 - 1`, RFC 9000 §2.1).
///
/// The two least-significant bits encode the initiator (bit 0: `0` for client,
/// `1` for server) and directionality (bit 1: `0` for bidirectional, `1` for
/// unidirectional).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Display)]
#[display("{_0}")]
pub struct StreamId(u64);

impl StreamId {
  /// The largest valid 62-bit QUIC stream identifier (`2^62 - 1`).
  pub const MAX: Self = Self(varint::MAX);

  /// Wraps `raw` if it fits within 62 bits (`<= 2^62 - 1`).
  #[inline]
  pub const fn new(raw: u64) -> Option<Self> {
    if raw <= varint::MAX {
      Some(Self(raw))
    } else {
      None
    }
  }

  /// Constructs a stream identifier from its zero-based sequence index within
  /// its kind (`0..2^60`), initiator role (`client`), and direction (`dir`).
  #[inline]
  pub const fn from_parts(index: u64, client: bool, dir: StreamDir) -> Option<Self> {
    if index > MAX_STREAM_INDEX {
      return None;
    }
    let init_bit = if client { 0u64 } else { 1u64 };
    let dir_bit = match dir {
      StreamDir::Bidi => 0u64,
      StreamDir::Uni => 2u64,
    };
    Some(Self((index << 2) | dir_bit | init_bit))
  }

  /// Returns the underlying 62-bit wire identifier.
  #[inline]
  pub const fn get(self) -> u64 {
    self.0
  }

  /// Returns `true` when this stream is client-initiated (bit 0 is `0`).
  #[inline]
  pub const fn is_client_initiated(self) -> bool {
    (self.0 & 1) == 0
  }

  /// Returns `true` when this stream is server-initiated (bit 0 is `1`).
  #[inline]
  pub const fn is_server_initiated(self) -> bool {
    (self.0 & 1) == 1
  }

  /// Returns the stream's directionality (bit 1: `0` bidirectional, `1` unidirectional).
  #[inline]
  pub const fn dir(self) -> StreamDir {
    if (self.0 & 2) == 0 {
      StreamDir::Bidi
    } else {
      StreamDir::Uni
    }
  }

  /// Returns `true` for bidirectional streams.
  #[inline]
  pub const fn is_bidi(self) -> bool {
    (self.0 & 2) == 0
  }

  /// Returns `true` for unidirectional streams.
  #[inline]
  pub const fn is_uni(self) -> bool {
    (self.0 & 2) != 0
  }

  /// Returns the zero-based sequence index within this stream's kind (`0..2^60`).
  #[inline]
  pub const fn index(self) -> u64 {
    self.0 >> 2
  }
}

/// Send scheduling priority rank (`0..32`, where `0` is sent first).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Display)]
#[display("{_0}")]
pub struct Rank(u8);

impl Rank {
  /// Number of distinct scheduling ranks (`32`).
  pub const COUNT: usize = 32;

  /// Highest scheduling priority (`0`).
  pub const HIGHEST: Self = Self(0);

  /// Lowest scheduling priority (`31`).
  pub const LOWEST: Self = Self(31);

  /// Default scheduling priority (`16`).
  pub const DEFAULT: Self = Self(16);

  /// Creates a rank if `value < 32`.
  #[inline]
  pub const fn new(value: u8) -> Option<Self> {
    if (value as usize) < Self::COUNT {
      Some(Self(value))
    } else {
      None
    }
  }

  /// Returns the numeric rank (`0..32`).
  #[inline]
  pub const fn get(self) -> u8 {
    self.0
  }
}

impl Default for Rank {
  #[inline]
  fn default() -> Self {
    Self::DEFAULT
  }
}

/// Reason why a stream currently cannot accept more outbound octets.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, IsVariant)]
pub enum Held {
  /// Blocked by the peer's per-stream flow-control window (`MAX_STREAM_DATA`).
  Stream,
  /// Blocked by the peer's connection-wide flow-control window (`MAX_DATA`).
  Connection,
  /// Blocked by the local outbound buffer cap (`max_send_octets` or `max_chunks`).
  Memory,
}

/// Policy when an outbound `DATAGRAM` is handed to a full queue.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, IsVariant)]
pub enum WhenFull {
  /// Refuse the new datagram and leave queued datagrams untouched.
  Refuse,
  /// Discard the oldest queued datagram and enqueue the new one.
  DropOldest,
}

/// Remaining outbound send room on a stream and, when zero, what holds it.
///
/// A [`SendRoom`] is in one of three states:
/// - open: [`octets`](Self::octets) is non-zero, [`held`](Self::held) is `None`,
///   and [`is_closed`](Self::is_closed) is `false`;
/// - held: [`octets`](Self::octets) is `0`, [`held`](Self::held) is `Some(_)`
///   (and the matching room event has been armed), and [`is_closed`](Self::is_closed)
///   is `false`;
/// - closed: [`octets`](Self::octets) is `0`, [`held`](Self::held) is `None`
///   (no event is armed), and [`is_closed`](Self::is_closed) is `true` — the
///   stream is unknown, finished, reset, stopped, or cannot send.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct SendRoom {
  octets: u64,
  held: Option<Held>,
}

impl SendRoom {
  /// Creates an open [`SendRoom`] with `octets` available bytes (`octets > 0`).
  #[cfg(any(feature = "alloc", feature = "std"))]
  #[inline]
  pub(crate) const fn open(octets: u64) -> Self {
    Self { octets, held: None }
  }

  /// Creates a zero-byte [`SendRoom`] blocked by `held`.
  #[cfg(any(feature = "alloc", feature = "std"))]
  #[inline]
  pub(crate) const fn blocked(held: Held) -> Self {
    Self {
      octets: 0,
      held: Some(held),
    }
  }

  /// Creates a closed [`SendRoom`] for a stream that cannot accept further
  /// octets and arms no event.
  #[cfg(any(feature = "alloc", feature = "std"))]
  #[inline]
  pub(crate) const fn closed() -> Self {
    Self {
      octets: 0,
      held: None,
    }
  }

  /// Returns how many octets can currently be handed to the stream without blocking.
  #[inline]
  pub const fn octets(self) -> u64 {
    self.octets
  }

  /// Returns which limit holds the stream when [`octets`](Self::octets) is `0`
  /// and an event was armed, or `None` when room is available or the stream is
  /// closed.
  #[inline]
  pub const fn held(self) -> Option<Held> {
    self.held
  }

  /// Returns `true` when the stream cannot accept further outbound octets
  /// (unknown, finished, reset, stopped, or receive-only) and no room event
  /// was armed.
  #[inline]
  pub const fn is_closed(self) -> bool {
    self.octets == 0 && self.held.is_none()
  }

  /// Returns `true` when zero octets can currently be accepted.
  #[inline]
  pub const fn is_empty(self) -> bool {
    self.octets == 0
  }
}

// ── Internal heap-tier identifiers & seam types ──────────────────────────────

#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) use crate::received::Space as Level;

/// Sentinel indicating an absent slot, chunk, row, or list link.
#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) const NONE: u32 = u32::MAX;

/// Maximum valid slot index inside a single kind's [`super::store::StreamStore`].
/// Reserves the top values in `u32` for [`CRYPTO_INITIAL`],
/// [`CRYPTO_HANDSHAKE`], [`CRYPTO_DATA`], and [`NONE`].
#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) const MAX_SLOT: u32 = 0x3fff_fff0;

/// Fixed places reserved for the three CRYPTO streams (`Initial`, `Handshake`, `Data`).
#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) const CRYPTO_INITIAL: u32 = u32::MAX - 3;
#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) const CRYPTO_HANDSHAKE: u32 = u32::MAX - 2;
#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) const CRYPTO_DATA: u32 = u32::MAX - 1;

/// Returns the fixed place reserved for `level`'s CRYPTO stream.
#[cfg(any(feature = "alloc", feature = "std"))]
#[inline]
pub(crate) const fn crypto_place(level: Level) -> u32 {
  match level {
    Level::Initial => CRYPTO_INITIAL,
    Level::Handshake => CRYPTO_HANDSHAKE,
    Level::Data => CRYPTO_DATA,
  }
}

/// Pair indexed by [`StreamDir`] without array indexing.
#[cfg(any(feature = "alloc", feature = "std"))]
#[derive(Debug, Copy, Clone, Default)]
pub(crate) struct ByDir<T> {
  pub(crate) bidi: T,
  pub(crate) uni: T,
}

#[cfg(any(feature = "alloc", feature = "std"))]
impl<T> ByDir<T> {
  #[inline]
  pub(crate) const fn new(bidi: T, uni: T) -> Self {
    Self { bidi, uni }
  }

  #[inline]
  pub(crate) const fn get(&self, dir: StreamDir) -> &T {
    match dir {
      StreamDir::Bidi => &self.bidi,
      StreamDir::Uni => &self.uni,
    }
  }

  #[inline]
  pub(crate) const fn get_mut(&mut self, dir: StreamDir) -> &mut T {
    match dir {
      StreamDir::Bidi => &mut self.bidi,
      StreamDir::Uni => &mut self.uni,
    }
  }
}

/// Triple indexed by [`Level`] without array indexing.
#[cfg(any(feature = "alloc", feature = "std"))]
#[derive(Debug, Copy, Clone, Default)]
pub(crate) struct ByLevel<T> {
  pub(crate) initial: T,
  pub(crate) handshake: T,
  pub(crate) data: T,
}

#[cfg(any(feature = "alloc", feature = "std"))]
impl<T> ByLevel<T> {
  #[inline]
  pub(crate) const fn get(&self, level: Level) -> &T {
    match level {
      Level::Initial => &self.initial,
      Level::Handshake => &self.handshake,
      Level::Data => &self.data,
    }
  }

  #[inline]
  pub(crate) const fn get_mut(&mut self, level: Level) -> &mut T {
    match level {
      Level::Initial => &mut self.initial,
      Level::Handshake => &mut self.handshake,
      Level::Data => &mut self.data,
    }
  }
}

/// The four QUIC stream kinds, encoded in the top two bits of a `place: u32`.
#[cfg(any(feature = "alloc", feature = "std"))]
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
#[repr(u8)]
pub(crate) enum StreamKind {
  LocalBidi = 0,
  LocalUni = 1,
  PeerBidi = 2,
  PeerUni = 3,
}

#[cfg(any(feature = "alloc", feature = "std"))]
impl StreamKind {
  pub(crate) const COUNT: usize = 4;

  #[inline]
  pub(crate) const fn as_usize(self) -> usize {
    self as usize
  }

  #[inline]
  pub(crate) const fn from_bits(bits: u32) -> Self {
    match bits & 3 {
      0 => Self::LocalBidi,
      1 => Self::LocalUni,
      2 => Self::PeerBidi,
      _ => Self::PeerUni,
    }
  }

  #[inline]
  pub(crate) const fn of_id(id: StreamId, is_client: bool) -> Self {
    let is_local = id.is_client_initiated() == is_client;
    match (is_local, id.is_uni()) {
      (true, false) => Self::LocalBidi,
      (true, true) => Self::LocalUni,
      (false, false) => Self::PeerBidi,
      (false, true) => Self::PeerUni,
    }
  }

  #[inline]
  pub(crate) const fn is_local(self) -> bool {
    matches!(self, Self::LocalBidi | Self::LocalUni)
  }

  #[inline]
  pub(crate) const fn dir(self) -> StreamDir {
    match self {
      Self::LocalBidi | Self::PeerBidi => StreamDir::Bidi,
      Self::LocalUni | Self::PeerUni => StreamDir::Uni,
    }
  }

  #[inline]
  pub(crate) const fn can_send(self) -> bool {
    !matches!(self, Self::PeerUni)
  }

  #[inline]
  pub(crate) const fn can_recv(self) -> bool {
    !matches!(self, Self::LocalUni)
  }
}

/// Encodes `(kind, slot)` into a compact `u32` stream place.
#[cfg(any(feature = "alloc", feature = "std"))]
#[inline]
pub(crate) const fn make_place(kind: StreamKind, slot: u32) -> u32 {
  ((kind as u32) << 30) | (slot & 0x3fff_ffff)
}

/// Extracts `(kind, slot)` from a non-CRYPTO regular stream place.
#[cfg(any(feature = "alloc", feature = "std"))]
#[inline]
pub(crate) const fn split_place(place: u32) -> (StreamKind, u32) {
  (StreamKind::from_bits(place >> 30), place & 0x3fff_ffff)
}

/// Returns the encryption [`Level`] if `place` names one of the three CRYPTO streams.
#[cfg(any(feature = "alloc", feature = "std"))]
#[inline]
pub(crate) const fn crypto_level(place: u32) -> Option<Level> {
  match place {
    CRYPTO_INITIAL => Some(Level::Initial),
    CRYPTO_HANDSHAKE => Some(Level::Handshake),
    CRYPTO_DATA => Some(Level::Data),
    _ => None,
  }
}

/// Fixed-size tracking handle linking a packet in `recovery` to stream or
/// control state (`Copy`, at most 12 octets).
#[cfg(any(feature = "alloc", feature = "std"))]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum Item {
  /// A slice `[at..at + len)` of chunk `chunk` carried in a `STREAM` or `CRYPTO` frame.
  Octets { chunk: u32, at: u32, len: u16 },
  /// The `FIN` bit for the stream at `place`.
  End(u32),
  /// A `RESET_STREAM` frame for the stream at `place`.
  Reset(u32),
  /// A `STOP_SENDING` frame for the stream at `place`.
  Stop(u32),
  /// A `MAX_STREAM_DATA` frame for the stream at `place`.
  StreamWindow(u32),
  /// A connection-level `MAX_DATA` frame.
  Window,
  /// A connection-level `MAX_STREAMS` frame for `StreamDir`.
  Streams(StreamDir),
  /// A connection-level `DATA_BLOCKED` frame.
  DataBlocked,
  /// A per-stream `STREAM_DATA_BLOCKED` frame for the stream at `place`.
  StreamDataBlocked(u32),
  /// A connection-level `STREAMS_BLOCKED` frame for `StreamDir`.
  StreamsBlocked(StreamDir),
}

#[cfg(any(feature = "alloc", feature = "std"))]
impl Default for Item {
  #[inline]
  fn default() -> Self {
    Self::Window
  }
}

#[cfg(any(feature = "alloc", feature = "std"))]
const _: () = assert!(size_of::<Item>() <= 12);

/// Initial flow-control and stream limits advertised by the peer (either
/// remembered for 0-RTT or delivered during the handshake).
#[cfg(any(feature = "alloc", feature = "std"))]
#[derive(Debug, Copy, Clone, Eq, PartialEq, Default)]
pub(crate) struct PeerLimits {
  pub(crate) initial_max_data: u64,
  pub(crate) initial_max_stream_data_bidi_local: u64,
  pub(crate) initial_max_stream_data_bidi_remote: u64,
  pub(crate) initial_max_stream_data_uni: u64,
  pub(crate) initial_max_streams_bidi: u64,
  pub(crate) initial_max_streams_uni: u64,
  pub(crate) max_datagram_frame_size: Option<u64>,
}

#[cfg(any(feature = "alloc", feature = "std"))]
impl PeerLimits {
  /// Extracts stream and datagram limits from decoded [`TransportParameters`].
  #[inline]
  pub(crate) const fn from_transport_params(tp: &TransportParameters) -> Self {
    Self {
      initial_max_data: tp.initial_max_data(),
      initial_max_stream_data_bidi_local: tp.initial_max_stream_data_bidi_local(),
      initial_max_stream_data_bidi_remote: tp.initial_max_stream_data_bidi_remote(),
      initial_max_stream_data_uni: tp.initial_max_stream_data_uni(),
      initial_max_streams_bidi: tp.initial_max_streams_bidi(),
      initial_max_streams_uni: tp.initial_max_streams_uni(),
      max_datagram_frame_size: tp.max_datagram_frame_size(),
    }
  }
}

/// Outcome of `Streams::consume`.
///
/// [`ended`](Self::ended) counts as the end of the receive half and is
/// reported at most once; `consume(stream, 0)` takes an end that carries no
/// unread octets.
#[cfg(any(feature = "alloc", feature = "std"))]
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Default)]
pub(crate) struct Consumed {
  octets: usize,
  ended: bool,
}

#[cfg(any(feature = "alloc", feature = "std"))]
impl Consumed {
  pub(crate) const ZERO: Self = Self {
    octets: 0,
    ended: false,
  };

  #[inline]
  pub(crate) const fn new(octets: usize, ended: bool) -> Self {
    Self { octets, ended }
  }

  /// Number of octets actually consumed from the receive buffer.
  #[inline]
  pub(crate) const fn octets(self) -> usize {
    self.octets
  }

  /// Returns `true` if consuming these octets ended the receive half
  /// (reported once; subsequent calls return `false`).
  #[inline]
  pub(crate) const fn ended(self) -> bool {
    self.ended
  }
}

/// Contiguous inbound slice handed to the caller by `receive` or `read`.
#[cfg(any(feature = "alloc", feature = "std"))]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct Piece<'a> {
  pub(crate) stream: StreamId,
  pub(crate) number: Option<u32>,
  pub(crate) octets: &'a [u8],
  pub(crate) end: bool,
}

#[cfg(any(feature = "alloc", feature = "std"))]
impl<'a> Piece<'a> {
  /// Returns the identifier of the stream that carried these octets.
  #[inline]
  pub const fn stream(&self) -> StreamId {
    self.stream
  }

  /// Returns the caller-attached opaque handle for this stream, if any.
  #[inline]
  pub const fn number(&self) -> Option<u32> {
    self.number
  }

  /// Returns the contiguous borrowed payload octets.
  #[inline]
  pub const fn octets(&self) -> &'a [u8] {
    self.octets
  }

  /// Returns `true` if this slice reaches the final size (`FIN`) of the stream.
  #[inline]
  pub const fn end(&self) -> bool {
    self.end
  }
}

/// Contiguous inbound CRYPTO slice handed to the caller by `receive_crypto` or `read_crypto`.
#[cfg(any(feature = "alloc", feature = "std"))]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct CryptoPiece<'a> {
  pub(crate) level: Level,
  pub(crate) octets: &'a [u8],
}

#[cfg(any(feature = "alloc", feature = "std"))]
impl<'a> CryptoPiece<'a> {
  /// Returns the encryption level of this `CRYPTO` slice.
  #[inline]
  pub const fn level(&self) -> Level {
    self.level
  }

  /// Returns the contiguous borrowed `CRYPTO` octets.
  #[inline]
  pub const fn octets(&self) -> &'a [u8] {
    self.octets
  }
}

/// Events produced by stream and datagram processing.
#[cfg(any(feature = "alloc", feature = "std"))]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum StreamEvent {
  /// The peer opened `stream`.
  Opened {
    /// Identifier of the newly opened peer stream.
    stream: StreamId,
    /// Caller-attached handle, if any.
    number: Option<u32>,
  },
  /// All octets and the `FIN` of our send half were acknowledged.
  Finished {
    /// Identifier of the finished stream.
    stream: StreamId,
    /// Caller-attached handle, if any.
    number: Option<u32>,
  },
  /// The peer sent `STOP_SENDING(code)`; our send half was reset with `code`.
  Stopped {
    /// Identifier of the stopped stream.
    stream: StreamId,
    /// Caller-attached handle, if any.
    number: Option<u32>,
    /// Application error code carried by `STOP_SENDING`.
    code: u64,
  },
  /// The peer reset its send half before all octets arrived.
  Reset {
    /// Identifier of the reset stream.
    stream: StreamId,
    /// Caller-attached handle, if any.
    number: Option<u32>,
    /// Application error code carried by `RESET_STREAM`.
    code: u64,
  },
  /// A stream that previously reported `Held::Stream` now has send room again.
  StreamRoom {
    /// Identifier of the unblocked stream.
    stream: StreamId,
    /// Caller-attached handle, if any.
    number: Option<u32>,
  },
  /// Connection send window or local send memory opened after reporting zero room.
  Room,
  /// Local stream opening is possible again for `StreamDir` after `open` was refused.
  Streams(StreamDir),
  /// At least one outbound datagram queue slot became free after a `Full` refusal.
  DatagramRoom,
}

/// Reason why opening a new local stream was refused.
#[cfg(any(feature = "alloc", feature = "std"))]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum OpenError {
  /// Peer has not granted stream credit (`MAX_STREAMS`).
  PeerLimit,
  /// Local concurrent stream store is at capacity.
  NoPlace,
  /// Allocator refused to grow the store.
  NoMemory,
}

/// Reason why handing outbound octets to a stream was refused.
#[cfg(any(feature = "alloc", feature = "std"))]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum SendError {
  /// Stream, connection window, or local send buffer bound would be exceeded.
  Held(Held),
  /// Stream does not exist, is receive-only, or its send half is already finished/reset.
  InvalidState,
  /// Allocator refused to grow the chunk pool.
  NoMemory,
}

/// Reason why writing outbound `CRYPTO` octets was refused.
#[cfg(any(feature = "alloc", feature = "std"))]
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum CryptoError {
  /// Keys for this encryption level were already discarded or the connection is closed.
  #[error("encryption level already discarded")]
  Discarded,
  /// `CRYPTO` chunk pool reached capacity or the allocator refused memory.
  #[error("out of memory for CRYPTO buffer")]
  NoMemory,
}

/// Reason why queueing an outbound `DATAGRAM` frame was refused (RFC 9221).
#[cfg(any(feature = "alloc", feature = "std"))]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum DatagramError {
  /// Peer did not negotiate `max_datagram_frame_size > 0`.
  NotAgreed,
  /// Encoded `DATAGRAM` frame exceeds peer limit or current empty-packet room.
  TooLong,
  /// Outbound datagram ring is full (`max_datagrams`).
  Full,
  /// Allocator refused to grow the datagram ring.
  NoMemory,
}
