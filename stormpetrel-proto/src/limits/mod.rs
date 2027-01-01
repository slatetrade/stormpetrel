//! QUIC connection resource bounds and congestion-controller selection
//! ([`Limits`]).

#[cfg(any(feature = "alloc", feature = "std"))]
use crate::block::Reserved;
use crate::varint;

/// Default cap on Application Data packets tracked in flight (`8_192`).
pub const DEFAULT_MAX_PACKETS_IN_FLIGHT: usize = 8_192;

/// Minimum cap on Application Data packets tracked in flight (`32`).
pub const MIN_MAX_PACKETS_IN_FLIGHT: usize = 32;

/// Default cap on live data items (`16_384` for octets, plus as many again for
/// control items).
pub const DEFAULT_MAX_ITEMS: usize = 16_384;

/// Minimum cap on live data items (`64`).
pub const MIN_MAX_ITEMS: usize = 64;

/// Default cap on outbound buffered chunks (`4_096`).
pub const DEFAULT_MAX_CHUNKS: usize = 4_096;

/// Default cap on out-of-order and unread CRYPTO octets per encryption level (`64 KiB`).
pub const DEFAULT_MAX_CRYPTO_OCTETS: u64 = 65_536;

/// Minimum cap on out-of-order and unread CRYPTO octets per encryption level
/// (`4_096`, RFC 9000 Section 7.5).
pub const MIN_MAX_CRYPTO_OCTETS: u64 = 4_096;

/// Maximum per-stream receive flow-control window (`1 GiB`).
pub const MAX_STREAM_WINDOW: u64 = 1 << 30;

/// Default cap on queued outbound `DATAGRAM` frames (`64`).
pub const DEFAULT_MAX_DATAGRAMS: usize = 64;

/// Default per-stream and connection `MAX_STREAM_DATA` / `MAX_DATA` update
/// threshold (`32 KiB`).
pub const DEFAULT_UPDATE_THRESHOLD: u32 = 32_768;

/// Default client outbound send buffer cap (`8 MiB`).
pub const DEFAULT_CLIENT_MAX_SEND_OCTETS: u64 = 8_388_608;

/// Default server outbound send buffer cap (`4 MiB`).
pub const DEFAULT_SERVER_MAX_SEND_OCTETS: u64 = 4_194_304;

/// Default client connection-wide receive window (`16 MiB`).
pub const DEFAULT_CLIENT_CONNECTION_WINDOW: u64 = 16_777_216;

/// Default server connection-wide receive window (`2 MiB`).
pub const DEFAULT_SERVER_CONNECTION_WINDOW: u64 = 2_097_152;

/// Default client per-stream receive window (`4 MiB`).
pub const DEFAULT_CLIENT_STREAM_WINDOW: u64 = 4_194_304;

/// Default server per-stream receive window (`512 KiB`).
pub const DEFAULT_SERVER_STREAM_WINDOW: u64 = 524_288;

/// Default cap on concurrent bidirectional streams (`100`).
pub const DEFAULT_MAX_BIDI_STREAMS: u32 = 100;

/// Default cap on concurrent unidirectional streams (`8`).
pub const DEFAULT_MAX_UNI_STREAMS: u32 = 8;

/// Fixed upper bound on packets tracked in flight in Initial or Handshake.
#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) const HANDSHAKE_MAX_PACKETS: usize = 64;

/// Fixed upper bound on items tracked in Initial or Handshake.
#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) const HANDSHAKE_MAX_ITEMS: usize = 256;

/// Size in octets of one tracked packet record in `recovery`.
#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) const PACKET_RECORD_BYTES: usize = 24;

/// Upper bound in octets of a single tracked item (`Copy`, at most 16 octets).
#[cfg(any(feature = "alloc", feature = "std"))]
pub(crate) const MAX_ITEM_BYTES: usize = 16;

/// Congestion-control algorithm selected for a connection.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Default)]
#[non_exhaustive]
pub enum CongestionAlgorithm {
  /// CUBIC (RFC 9438), the default.
  #[default]
  Cubic,
  /// NewReno (RFC 9002 Appendix B).
  NewReno,
}

/// Resource limits and congestion-control configuration for a QUIC connection.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct Limits {
  max_packets_in_flight: usize,
  max_items: usize,
  max_send_octets: u64,
  max_chunks: usize,
  max_crypto_octets: u64,
  max_datagrams: usize,
  connection_window: u64,
  stream_window: u64,
  max_local_bidi_streams: u32,
  max_local_uni_streams: u32,
  max_peer_bidi_streams: u32,
  max_peer_uni_streams: u32,
  stream_update_threshold: u32,
  connection_update_threshold: u32,
  congestion: CongestionAlgorithm,
}

impl Default for Limits {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}

impl Limits {
  /// Creates general default limits (`8_192` packets in flight, `16_384` data
  /// items, `4_096` chunks, `4 MiB` send buffer, `2 MiB` connection window,
  /// `512 KiB` stream window, `100` bidi and `8` uni streams in each direction,
  /// `64 KiB` CRYPTO buffer, `64` datagrams, and CUBIC congestion control).
  #[inline]
  pub const fn new() -> Self {
    Self {
      max_packets_in_flight: DEFAULT_MAX_PACKETS_IN_FLIGHT,
      max_items: DEFAULT_MAX_ITEMS,
      max_send_octets: DEFAULT_SERVER_MAX_SEND_OCTETS,
      max_chunks: DEFAULT_MAX_CHUNKS,
      max_crypto_octets: DEFAULT_MAX_CRYPTO_OCTETS,
      max_datagrams: DEFAULT_MAX_DATAGRAMS,
      connection_window: DEFAULT_SERVER_CONNECTION_WINDOW,
      stream_window: DEFAULT_SERVER_STREAM_WINDOW,
      max_local_bidi_streams: DEFAULT_MAX_BIDI_STREAMS,
      max_local_uni_streams: DEFAULT_MAX_UNI_STREAMS,
      max_peer_bidi_streams: DEFAULT_MAX_BIDI_STREAMS,
      max_peer_uni_streams: DEFAULT_MAX_UNI_STREAMS,
      stream_update_threshold: DEFAULT_UPDATE_THRESHOLD,
      connection_update_threshold: DEFAULT_UPDATE_THRESHOLD,
      congestion: CongestionAlgorithm::Cubic,
    }
  }

  /// Creates default client limits (`8 MiB` send buffer, `16 MiB` connection
  /// window, `4 MiB` stream window, `100` local bidi, `8` local uni, `0` peer
  /// bidi, `8` peer uni).
  #[inline]
  pub const fn for_client() -> Self {
    Self {
      max_send_octets: DEFAULT_CLIENT_MAX_SEND_OCTETS,
      connection_window: DEFAULT_CLIENT_CONNECTION_WINDOW,
      stream_window: DEFAULT_CLIENT_STREAM_WINDOW,
      max_local_bidi_streams: DEFAULT_MAX_BIDI_STREAMS,
      max_local_uni_streams: DEFAULT_MAX_UNI_STREAMS,
      max_peer_bidi_streams: 0,
      max_peer_uni_streams: DEFAULT_MAX_UNI_STREAMS,
      ..Self::new()
    }
  }

  /// Creates default server limits (`4 MiB` send buffer, `2 MiB` connection
  /// window, `512 KiB` stream window, `0` local bidi, `8` local uni, `100` peer
  /// bidi, `8` peer uni).
  #[inline]
  pub const fn for_server() -> Self {
    Self {
      max_send_octets: DEFAULT_SERVER_MAX_SEND_OCTETS,
      connection_window: DEFAULT_SERVER_CONNECTION_WINDOW,
      stream_window: DEFAULT_SERVER_STREAM_WINDOW,
      max_local_bidi_streams: 0,
      max_local_uni_streams: DEFAULT_MAX_UNI_STREAMS,
      max_peer_bidi_streams: DEFAULT_MAX_BIDI_STREAMS,
      max_peer_uni_streams: DEFAULT_MAX_UNI_STREAMS,
      ..Self::new()
    }
  }

  /// Sets the maximum number of Application Data packets tracked in flight.
  ///
  /// Values smaller than [`MIN_MAX_PACKETS_IN_FLIGHT`] (`32`) are raised to
  /// `32` so the packet ring never blocks transmission permanently.
  #[must_use]
  #[inline]
  pub const fn with_max_packets_in_flight(mut self, max: usize) -> Self {
    self.max_packets_in_flight = if max < MIN_MAX_PACKETS_IN_FLIGHT {
      MIN_MAX_PACKETS_IN_FLIGHT
    } else {
      max
    };
    self
  }

  /// Sets the maximum number of live data items (`items` rings in Application
  /// Data reserve twice this count so control items never compete with data).
  ///
  /// Values smaller than [`MIN_MAX_ITEMS`] (`64`) are raised to `64` so the
  /// item ring always meets the minimum room required to send.
  #[must_use]
  #[inline]
  pub const fn with_max_items(mut self, max: usize) -> Self {
    self.max_items = if max < MIN_MAX_ITEMS {
      MIN_MAX_ITEMS
    } else {
      max
    };
    self
  }

  /// Sets the cap on held outbound stream octets (counted across whole live chunks).
  ///
  /// Values of `0` are raised to `1`; values above `2^62 - 1` are clamped.
  #[must_use]
  #[inline]
  pub const fn with_max_send_octets(mut self, max: u64) -> Self {
    let clamped = clamp_varint(max);
    self.max_send_octets = if clamped == 0 { 1 } else { clamped };
    self
  }

  /// Sets the cap on simultaneously live outbound stream chunks.
  ///
  /// Values of `0` are raised to `1`.
  #[must_use]
  #[inline]
  pub const fn with_max_chunks(mut self, max: usize) -> Self {
    self.max_chunks = if max == 0 { 1 } else { max };
    self
  }

  /// Sets the maximum buffered CRYPTO octets ahead of the read cursor per level.
  ///
  /// Values smaller than [`MIN_MAX_CRYPTO_OCTETS`] (`4_096`, RFC 9000 Section
  /// 7.5) are raised to `4_096`; values above `2^62 - 1` are clamped.
  #[must_use]
  #[inline]
  pub const fn with_max_crypto_octets(mut self, max: u64) -> Self {
    let clamped = clamp_varint(max);
    self.max_crypto_octets = if clamped < MIN_MAX_CRYPTO_OCTETS {
      MIN_MAX_CRYPTO_OCTETS
    } else {
      clamped
    };
    self
  }

  /// Sets the capacity of the outbound `DATAGRAM` ring.
  #[must_use]
  #[inline]
  pub const fn with_max_datagrams(mut self, max: usize) -> Self {
    self.max_datagrams = max;
    self
  }

  /// Sets the connection-wide receive flow-control window in octets (clamped to 62 bits).
  #[must_use]
  #[inline]
  pub const fn with_connection_window(mut self, octets: u64) -> Self {
    self.connection_window = clamp_varint(octets);
    self
  }

  /// Sets the per-stream receive flow-control window in octets, clamped to
  /// [`MAX_STREAM_WINDOW`] (`1 GiB`).
  ///
  /// Each stream currently holding buffered octets allocates a reassembly row
  /// of roughly `window / 1_024` octets (`4` octets per `4 KiB` block).
  #[must_use]
  #[inline]
  pub const fn with_stream_window(mut self, octets: u64) -> Self {
    self.stream_window = if octets > MAX_STREAM_WINDOW {
      MAX_STREAM_WINDOW
    } else {
      octets
    };
    self
  }

  /// Sets the cap on concurrent locally initiated bidirectional streams.
  #[must_use]
  #[inline]
  pub const fn with_max_local_bidi_streams(mut self, max: u32) -> Self {
    self.max_local_bidi_streams = clamp_streams_u32(max);
    self
  }

  /// Sets the cap on concurrent locally initiated unidirectional streams.
  #[must_use]
  #[inline]
  pub const fn with_max_local_uni_streams(mut self, max: u32) -> Self {
    self.max_local_uni_streams = clamp_streams_u32(max);
    self
  }

  /// Sets the cap on concurrent peer-initiated bidirectional streams.
  #[must_use]
  #[inline]
  pub const fn with_max_peer_bidi_streams(mut self, max: u32) -> Self {
    self.max_peer_bidi_streams = clamp_streams_u32(max);
    self
  }

  /// Sets the cap on concurrent peer-initiated unidirectional streams.
  #[must_use]
  #[inline]
  pub const fn with_max_peer_uni_streams(mut self, max: u32) -> Self {
    self.max_peer_uni_streams = clamp_streams_u32(max);
    self
  }

  /// Sets how many consumed octets on one stream trigger a `MAX_STREAM_DATA`
  /// frame (`0` counts as `1`).
  #[must_use]
  #[inline]
  pub const fn with_stream_update_threshold(mut self, octets: u32) -> Self {
    self.stream_update_threshold = if octets == 0 { 1 } else { octets };
    self
  }

  /// Sets how many consumed octets across the connection trigger a `MAX_DATA`
  /// frame (`0` counts as `1`).
  #[must_use]
  #[inline]
  pub const fn with_connection_update_threshold(mut self, octets: u32) -> Self {
    self.connection_update_threshold = if octets == 0 { 1 } else { octets };
    self
  }

  /// Selects the congestion-control algorithm (CUBIC by default).
  #[must_use]
  #[inline]
  pub const fn with_congestion(mut self, congestion: CongestionAlgorithm) -> Self {
    self.congestion = congestion;
    self
  }

  /// Returns the effective cap on Application Data packets tracked in flight
  /// (at least [`MIN_MAX_PACKETS_IN_FLIGHT`]).
  #[inline]
  pub const fn max_packets_in_flight(&self) -> usize {
    self.max_packets_in_flight
  }

  /// Returns the effective cap on live data items (at least [`MIN_MAX_ITEMS`]).
  #[inline]
  pub const fn max_items(&self) -> usize {
    self.max_items
  }

  /// Returns the cap on held outbound stream octets.
  #[inline]
  pub const fn max_send_octets(&self) -> u64 {
    self.max_send_octets
  }

  /// Returns the cap on simultaneously live outbound stream chunks.
  #[inline]
  pub const fn max_chunks(&self) -> usize {
    self.max_chunks
  }

  /// Returns the cap on buffered CRYPTO octets per encryption level.
  #[inline]
  pub const fn max_crypto_octets(&self) -> u64 {
    self.max_crypto_octets
  }

  /// Returns the outbound `DATAGRAM` ring capacity.
  #[inline]
  pub const fn max_datagrams(&self) -> usize {
    self.max_datagrams
  }

  /// Returns the connection-wide receive flow-control window in octets.
  #[inline]
  pub const fn connection_window(&self) -> u64 {
    self.connection_window
  }

  /// Returns the per-stream receive flow-control window in octets.
  #[inline]
  pub const fn stream_window(&self) -> u64 {
    self.stream_window
  }

  /// Returns the cap on concurrent locally initiated bidirectional streams.
  #[inline]
  pub const fn max_local_bidi_streams(&self) -> u32 {
    self.max_local_bidi_streams
  }

  /// Returns the cap on concurrent locally initiated unidirectional streams.
  #[inline]
  pub const fn max_local_uni_streams(&self) -> u32 {
    self.max_local_uni_streams
  }

  /// Returns the cap on concurrent peer-initiated bidirectional streams.
  #[inline]
  pub const fn max_peer_bidi_streams(&self) -> u32 {
    self.max_peer_bidi_streams
  }

  /// Returns the cap on concurrent peer-initiated unidirectional streams.
  #[inline]
  pub const fn max_peer_uni_streams(&self) -> u32 {
    self.max_peer_uni_streams
  }

  /// Returns the `MAX_STREAM_DATA` update threshold in octets.
  #[inline]
  pub const fn stream_update_threshold(&self) -> u32 {
    self.stream_update_threshold
  }

  /// Returns the `MAX_DATA` update threshold in octets.
  #[inline]
  pub const fn connection_update_threshold(&self) -> u32 {
    self.connection_update_threshold
  }

  /// Returns the selected congestion-control algorithm.
  #[inline]
  pub const fn congestion(&self) -> CongestionAlgorithm {
    self.congestion
  }

  /// Packet-ring capacity for Initial or Handshake (at most 64).
  #[cfg(any(feature = "alloc", feature = "std"))]
  #[inline]
  pub(crate) const fn handshake_packet_cap(&self) -> usize {
    if self.max_packets_in_flight < HANDSHAKE_MAX_PACKETS {
      self.max_packets_in_flight
    } else {
      HANDSHAKE_MAX_PACKETS
    }
  }

  /// Item-ring capacity for Initial or Handshake (at most 256).
  #[cfg(any(feature = "alloc", feature = "std"))]
  #[inline]
  pub(crate) const fn handshake_item_cap(&self) -> usize {
    let double = self.data_item_cap();
    if double < HANDSHAKE_MAX_ITEMS {
      double
    } else {
      HANDSHAKE_MAX_ITEMS
    }
  }

  /// Item-ring capacity for Application Data (`2 * max_items`, saturating).
  #[cfg(any(feature = "alloc", feature = "std"))]
  #[inline]
  pub(crate) const fn data_item_cap(&self) -> usize {
    self.max_items.saturating_mul(2)
  }

  /// Returns the memory reservation for recovery rings holding item type `T`.
  #[cfg(any(feature = "alloc", feature = "std"))]
  #[inline]
  pub(crate) const fn recovery_memory<T>(&self) -> Reserved {
    let hs_pkts = self.handshake_packet_cap();
    let hs_items = self.handshake_item_cap();
    let data_pkts = self.max_packets_in_flight;
    let data_items = self.data_item_cap();
    Reserved::NOTHING
      .and::<[u8; PACKET_RECORD_BYTES]>(hs_pkts)
      .and::<T>(hs_items)
      .and::<[u8; PACKET_RECORD_BYTES]>(hs_pkts)
      .and::<T>(hs_items)
      .and::<[u8; PACKET_RECORD_BYTES]>(data_pkts)
      .and::<T>(data_items)
  }

  /// Returns the upper bound on heap memory required under these limits for
  /// outbound buffer type `B` (recovery packet and item rings across all three
  /// packet number spaces plus stream stores, chunks, queues, receive blocks,
  /// and datagram ring).
  #[cfg(any(feature = "alloc", feature = "std"))]
  #[cfg_attr(docsrs, doc(cfg(any(feature = "alloc", feature = "std"))))]
  #[inline]
  pub const fn max_memory<B>(&self) -> Reserved {
    let rec = self.recovery_memory::<crate::stream::types::Item>();
    crate::stream::streams_memory::<B>(self, rec)
  }
}

#[inline]
const fn clamp_varint(val: u64) -> u64 {
  if val > varint::MAX { varint::MAX } else { val }
}

/// Maximum concurrent streams per kind (fits in the 30-bit slot field of a stream place).
const MAX_CONCURRENT_STREAMS_PER_KIND: u32 = 0x3fff_fff0;

#[inline]
const fn clamp_streams_u32(val: u32) -> u32 {
  if val > MAX_CONCURRENT_STREAMS_PER_KIND {
    MAX_CONCURRENT_STREAMS_PER_KIND
  } else {
    val
  }
}

#[cfg(test)]
mod tests;
