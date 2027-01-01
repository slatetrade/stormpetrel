//! Connection configuration and 0-RTT parameter compatibility checks
//! (RFC 9000 §7.4, §18.2; RFC 9221 §3).

use core::time::Duration;

use crate::{
  cid::ConnectionId,
  connection::parameters::{Eight, ours},
  limits::Limits,
  packet::VERSION_1,
  transport_params::{self, EndpointRole, MAX_MAX_ACK_DELAY},
  varint,
};

/// Default idle timeout (`30 s`).
const DEFAULT_IDLE: Duration = Duration::from_secs(30);
/// Minimum non-empty keep-alive interval (`1 ms`).
const MIN_KEEP_ALIVE: Duration = Duration::from_millis(1);
/// Default handshake deadline (`10 s`).
const DEFAULT_HANDSHAKE_MOST: Duration = Duration::from_secs(10);
/// Minimum handshake deadline (`1 s`).
const MIN_HANDSHAKE_MOST: Duration = Duration::from_secs(1);
/// Maximum handshake deadline (`10 min`).
const MAX_HANDSHAKE_MOST: Duration = Duration::from_secs(600);
/// Default upper bound on outbound UDP datagram payload size (`1,452` octets).
const DEFAULT_MOST_DATAGRAM: u16 = 1_452;
/// Minimum permitted outbound UDP datagram payload size (`1,200` octets, RFC 9000 §14.1).
const MIN_MOST_DATAGRAM: u16 = 1_200;
/// Maximum permitted outbound UDP datagram payload size (`9,000` octets).
const MAX_MOST_DATAGRAM: u16 = 9_000;
/// Default packet count between ACK frames (`2`).
const DEFAULT_ACK_EVERY: u8 = 2;
/// Minimum packet count between ACK frames (`1`).
const MIN_ACK_EVERY: u8 = 1;
/// Maximum packet count between ACK frames (`10`).
const MAX_ACK_EVERY: u8 = 10;
/// Default maximum ACK delay (`25 ms`, RFC 9000 §18.2).
const DEFAULT_MAX_ACK_DELAY: Duration = Duration::from_millis(25);
/// Maximum configurable `max_datagram_frame_size` (`65,535` octets).
const MAX_DATAGRAM_FRAME: u64 = 65_535;

/// Rounds `d` up to whole milliseconds (keeping `Duration::ZERO` as zero) and
/// clamps to `max_ms`.
#[inline]
const fn round_up_ms_impl(d: Duration, max_ms: u64, truncate_sub_ms: bool) -> Duration {
  if d.is_zero() {
    return Duration::ZERO;
  }
  let base_ms = d
    .as_secs()
    .saturating_mul(1_000)
    .saturating_add(d.subsec_millis() as u64);
  let extra = if truncate_sub_ms {
    0u64
  } else {
    (d.subsec_nanos() > d.subsec_millis().saturating_mul(1_000_000)) as u64
  };
  let ms = base_ms.saturating_add(extra);
  let clamped = if ms > max_ms { max_ms } else { ms };
  Duration::from_millis(clamped)
}

#[inline]
const fn round_up_ms(d: Duration, max_ms: u64) -> Duration {
  round_up_ms_impl(d, max_ms, false)
}

/// Configuration for a QUIC connection.
///
/// Out-of-range builder arguments are clamped to their permitted borders so
/// every `Config` is valid at construction time.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct Config {
  limits: Limits,
  reserves: bool,
  idle: Duration,
  keep_alive: Option<Duration>,
  handshake_most: Duration,
  most_datagram: u16,
  ack_every: u8,
  max_ack_delay: Duration,
  datagram_frame: Option<u64>,
  may_move: bool,
  version: u32,
}

const _: () = assert!(size_of::<Config>() <= 256);

impl Config {
  #[inline]
  const fn with_defaults(limits: Limits) -> Self {
    Self {
      limits,
      reserves: false,
      idle: DEFAULT_IDLE,
      keep_alive: None,
      handshake_most: DEFAULT_HANDSHAKE_MOST,
      most_datagram: DEFAULT_MOST_DATAGRAM,
      ack_every: DEFAULT_ACK_EVERY,
      max_ack_delay: DEFAULT_MAX_ACK_DELAY,
      datagram_frame: None,
      may_move: true,
      version: VERSION_1,
    }
  }

  /// Creates the default client connection configuration.
  #[inline]
  pub const fn for_client() -> Self {
    Self::with_defaults(Limits::for_client())
  }

  /// Creates the default server connection configuration.
  #[inline]
  pub const fn for_server() -> Self {
    Self::with_defaults(Limits::for_server())
  }

  /// Sets the connection resource limits.
  #[must_use]
  #[inline]
  pub const fn with_limits(mut self, limits: Limits) -> Self {
    self.limits = limits;
    self
  }

  /// Controls whether all connection memory is reserved upfront at creation.
  #[must_use]
  #[inline]
  pub const fn with_reserves(mut self, reserves: bool) -> Self {
    self.reserves = reserves;
    self
  }

  /// Sets the local idle timeout (`Duration::ZERO` disables it).
  ///
  /// Non-zero sub-millisecond durations round up to whole milliseconds and are
  /// capped at `2^62 - 1` ms so a non-zero timeout never becomes disabled.
  #[must_use]
  #[inline]
  pub const fn with_idle(mut self, idle: Duration) -> Self {
    self.idle = round_up_ms(idle, varint::MAX);
    self
  }

  /// Sets the optional post-confirmation keep-alive interval (at least `1 ms`).
  #[must_use]
  #[inline]
  pub const fn with_keep_alive(mut self, keep_alive: Option<Duration>) -> Self {
    self.keep_alive = match keep_alive {
      None => None,
      Some(d) => Some(if d.as_nanos() < MIN_KEEP_ALIVE.as_nanos() {
        MIN_KEEP_ALIVE
      } else {
        d
      }),
    };
    self
  }

  /// Sets the maximum duration allowed for the handshake to complete.
  ///
  /// Clamped to `1 s..=10 min`; there is no unbounded handshake timeout.
  #[must_use]
  #[inline]
  pub const fn with_handshake_most(mut self, handshake_most: Duration) -> Self {
    self.handshake_most = if handshake_most.as_nanos() < MIN_HANDSHAKE_MOST.as_nanos() {
      MIN_HANDSHAKE_MOST
    } else if handshake_most.as_nanos() > MAX_HANDSHAKE_MOST.as_nanos() {
      MAX_HANDSHAKE_MOST
    } else {
      handshake_most
    };
    self
  }

  /// Sets the upper bound on outbound datagram payload size (`1,200..=9,000`).
  #[must_use]
  #[inline]
  pub const fn with_most_datagram(mut self, most_datagram: u16) -> Self {
    self.most_datagram = if most_datagram < MIN_MOST_DATAGRAM {
      MIN_MOST_DATAGRAM
    } else if most_datagram > MAX_MOST_DATAGRAM {
      MAX_MOST_DATAGRAM
    } else {
      most_datagram
    };
    self
  }

  /// Sets how many ack-eliciting packets trigger an immediate ACK (`1..=10`).
  #[must_use]
  #[inline]
  pub const fn with_ack_every(mut self, ack_every: u8) -> Self {
    self.ack_every = if ack_every < MIN_ACK_EVERY {
      MIN_ACK_EVERY
    } else if ack_every > MAX_ACK_EVERY {
      MAX_ACK_EVERY
    } else {
      ack_every
    };
    self
  }

  /// Sets the maximum delay before sending an ACK (`0..=16,383 ms`, rounded up).
  #[must_use]
  #[inline]
  pub const fn with_max_ack_delay(mut self, max_ack_delay: Duration) -> Self {
    self.max_ack_delay = round_up_ms(max_ack_delay, MAX_MAX_ACK_DELAY as u64);
    self
  }

  /// Sets the maximum incoming `DATAGRAM` frame size (`None` or `Some(0)` disables
  /// datagrams; otherwise clamped to `65,535`).
  #[must_use]
  #[inline]
  pub const fn with_datagram_frame(mut self, datagram_frame: Option<u64>) -> Self {
    self.datagram_frame = match datagram_frame {
      None | Some(0) => None,
      Some(n) => Some(if n > MAX_DATAGRAM_FRAME {
        MAX_DATAGRAM_FRAME
      } else {
        n
      }),
    };
    self
  }

  /// Sets whether active connection migration is allowed (`false` advertises
  /// `disable_active_migration`).
  #[must_use]
  #[inline]
  pub const fn with_may_move(mut self, may_move: bool) -> Self {
    self.may_move = may_move;
    self
  }

  /// Sets the QUIC wire version (crate-internal so no version constant is hidden).
  #[must_use]
  #[inline]
  pub(crate) const fn with_version(mut self, version: u32) -> Self {
    self.version = version;
    self
  }

  /// Returns the connection resource limits.
  #[inline]
  pub const fn limits(&self) -> Limits {
    self.limits
  }

  /// Returns `true` if all memory is reserved upfront at creation.
  #[inline]
  pub const fn reserves(&self) -> bool {
    self.reserves
  }

  /// Returns the local idle timeout (`Duration::ZERO` means disabled).
  #[inline]
  pub const fn idle(&self) -> Duration {
    self.idle
  }

  /// Returns the optional keep-alive interval.
  #[inline]
  pub const fn keep_alive(&self) -> Option<Duration> {
    self.keep_alive
  }

  /// Returns the maximum duration allowed for handshake completion.
  #[inline]
  pub const fn handshake_most(&self) -> Duration {
    self.handshake_most
  }

  /// Returns the maximum outbound datagram payload size.
  #[inline]
  pub const fn most_datagram(&self) -> u16 {
    self.most_datagram
  }

  /// Returns the packet threshold between immediate ACKs.
  #[inline]
  pub const fn ack_every(&self) -> u8 {
    self.ack_every
  }

  /// Returns the advertised `max_ack_delay`.
  #[inline]
  pub const fn max_ack_delay(&self) -> Duration {
    self.max_ack_delay
  }

  /// Returns the advertised `max_datagram_frame_size`, or `None` if disabled.
  #[inline]
  pub const fn datagram_frame(&self) -> Option<u64> {
    self.datagram_frame
  }

  /// Returns `true` if active connection migration is permitted.
  #[inline]
  pub const fn may_move(&self) -> bool {
    self.may_move
  }

  /// Returns the QUIC wire version.
  #[inline]
  pub const fn version(&self) -> u32 {
    self.version
  }

  /// Returns `true` if a server with this configuration may accept 0-RTT early
  /// data for a ticket issued with `then`, the encoded server transport
  /// parameters from the earlier connection (RFC 9000 §7.4.1).
  ///
  /// Returns `false` if `then` cannot be decoded or if any of the eight
  /// 0-RTT-governing limits is smaller under `self` than in `then`.
  pub fn keeps(&self, then: &[u8]) -> bool {
    let Ok(previous) = transport_params::decode(then, EndpointRole::Server) else {
      return false;
    };
    let old = Eight::of(&previous);
    let now = Eight::of(&ours(self, ConnectionId::EMPTY, None));
    now.holds(&old)
  }

  #[cfg(test)]
  pub(crate) fn with_idle_planted(mut self, idle: Duration, truncate_sub_ms: bool) -> Self {
    self.idle = round_up_ms_impl(idle, varint::MAX, truncate_sub_ms);
    self
  }
}
