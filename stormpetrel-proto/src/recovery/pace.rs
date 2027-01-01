//! Token-bucket packet pacer (RFC 9002 §7.7).
//!
//! Bounds bursts to `clamp(window * 10 ms / smoothed, 10 * d, 256 * d)` and
//! refills at `5/4 * window / smoothed`. Below a 2 ms RTT, pacing falls back to
//! burst limiting with a 1 ms wakeup interval.

use core::time::Duration;

use crate::time::Time;

#[cfg(feature = "simulation")]
use crate::simulation::Hasher;

/// Burst horizon (10 ms in nanoseconds).
const BURST_HORIZON_NS: u128 = 10_000_000;

/// Minimum RTT below which the driver clock is too coarse for inter-burst
/// scheduling (2 ms).
const MIN_PACE_RTT: Duration = Duration::from_millis(2);

/// Wakeup interval used when RTT is below 2 ms (1 ms).
const COARSE_WAKE: Duration = Duration::from_millis(1);

/// Minimum bucket capacity in datagrams.
const MIN_BURST_DATAGRAMS: u64 = 10;

/// Maximum bucket capacity in datagrams.
const MAX_BURST_DATAGRAMS: u64 = 256;

/// Token-bucket pacer in whole octets and nanoseconds.
#[derive(Debug, Copy, Clone)]
pub(crate) struct Pacer {
  tokens: u64,
  prev: Option<Time>,
}

impl Pacer {
  /// Creates a pacer starting with a 10-datagram burst bucket.
  #[inline]
  pub(crate) const fn new(datagram: u64) -> Self {
    Self {
      tokens: datagram.saturating_mul(MIN_BURST_DATAGRAMS),
      prev: None,
    }
  }

  /// Resets the bucket for a new path or after Retry.
  #[inline]
  pub(crate) const fn reset(&mut self, datagram: u64) {
    self.tokens = datagram.saturating_mul(MIN_BURST_DATAGRAMS);
    self.prev = None;
  }

  #[cfg(test)]
  #[inline]
  pub(crate) const fn tokens(&self) -> u64 {
    self.tokens
  }

  /// Computes the bucket capacity in octets for `window`, `smoothed`, and `datagram`.
  #[inline]
  pub(crate) fn cap(window: u64, smoothed: Duration, datagram: u64) -> u64 {
    let min_cap = datagram.saturating_mul(MIN_BURST_DATAGRAMS);
    let max_cap = datagram.saturating_mul(MAX_BURST_DATAGRAMS);
    let smoothed_ns = smoothed.as_nanos();
    let raw = if smoothed_ns == 0 {
      max_cap
    } else {
      let scaled = u128::from(window)
        .saturating_mul(BURST_HORIZON_NS)
        .checked_div(smoothed_ns)
        .unwrap_or(u128::from(max_cap));
      u64::try_from(scaled).unwrap_or(max_cap)
    };
    clamp_u64(raw, min_cap, max_cap)
  }

  /// Refills tokens up to the current capacity based on elapsed time since
  /// `prev`. Advances `prev` only by the time taken by the whole octets added
  /// (rounded up) so sub-octet credit accumulates across rapid calls.
  fn refill(&mut self, now: Time, window: u64, smoothed: Duration, datagram: u64) -> u64 {
    let cap = Self::cap(window, smoothed, datagram);
    let Some(prev) = self.prev else {
      self.prev = Some(now);
      self.tokens = cap;
      return cap;
    };
    if self.tokens >= cap {
      self.tokens = cap;
      self.prev = Some(now);
      return cap;
    }
    let dt_ns = now.since(prev).as_nanos();
    if dt_ns == 0 {
      return cap;
    }
    let smoothed_ns = smoothed.as_nanos();
    if smoothed_ns == 0 {
      self.tokens = cap;
      self.prev = Some(now);
      return cap;
    }
    let denom = smoothed_ns.saturating_mul(4);
    let rate_num = u128::from(window).saturating_mul(5);
    let added = match dt_ns.checked_mul(rate_num) {
      Some(num) => {
        let q = num.checked_div(denom).unwrap_or(u128::from(cap));
        u64::try_from(q).unwrap_or(cap)
      }
      None => cap,
    };
    if added > 0 {
      let next_tokens = self.tokens.saturating_add(added);
      if next_tokens >= cap {
        self.tokens = cap;
        self.prev = Some(now);
      } else {
        self.tokens = next_tokens;
        let used_ns = u128::from(added)
          .checked_mul(denom)
          .and_then(|num| num.checked_add(rate_num.saturating_sub(1)))
          .and_then(|num| num.checked_div(rate_num))
          .unwrap_or(dt_ns)
          .min(dt_ns);
        self.prev = Some(prev.saturating_add(duration_from_ns(used_ns)).min(now));
      }
    }
    cap
  }

  /// Checks whether at least one datagram can be sent at `now`.
  ///
  /// Returns `Ok(tokens)` giving the current bucket balance (at least
  /// `datagram`) when sending is allowed, or `Err(until)` giving the next send
  /// time when the bucket is below one datagram.
  pub(crate) fn check(
    &mut self,
    now: Time,
    window: u64,
    smoothed: Duration,
    datagram: u64,
  ) -> Result<u64, Time> {
    let cap = self.refill(now, window, smoothed, datagram);
    if self.tokens >= datagram {
      return Ok(self.tokens);
    }
    if smoothed < MIN_PACE_RTT {
      return Err(now.saturating_add(COARSE_WAKE));
    }
    let need = cap.saturating_sub(self.tokens);
    let denom = u128::from(window).saturating_mul(5);
    let wait_ns = if denom == 0 {
      COARSE_WAKE.as_nanos()
    } else {
      let num = u128::from(need)
        .saturating_mul(4)
        .saturating_mul(smoothed.as_nanos());
      // Round up so refilling at `until` reaches `cap`.
      num
        .saturating_add(denom.saturating_sub(1))
        .checked_div(denom)
        .unwrap_or(1)
        .max(1)
    };
    let wait = duration_from_ns(wait_ns);
    Err(now.saturating_add(wait))
  }

  /// Debits `size` octets for a packet counted toward the congestion window
  /// (including PTO probes).
  pub(crate) fn on_sent(
    &mut self,
    now: Time,
    size: u64,
    window: u64,
    smoothed: Duration,
    datagram: u64,
  ) {
    let _ = self.refill(now, window, smoothed, datagram);
    self.tokens = self.tokens.saturating_sub(size);
  }

  #[cfg(feature = "simulation")]
  pub(crate) fn digest(&self, h: &mut Hasher) {
    h.write_u64(self.tokens);
    h.write_opt_time(self.prev);
  }
}

/// Clamps `val` to `[lo, hi]` without `Ord::clamp`'s panic branch when the
/// caller upholds `lo <= hi`.
#[inline]
#[allow(clippy::manual_clamp)]
pub(crate) const fn clamp_u64(val: u64, lo: u64, hi: u64) -> u64 {
  if val < lo {
    lo
  } else if val > hi {
    hi
  } else {
    val
  }
}

/// Converts a nanosecond count in `u128` into a [`Duration`] without panic or
/// integer-division lints.
#[inline]
pub(crate) fn duration_from_ns(ns: u128) -> Duration {
  let secs_u128 = ns.checked_div(1_000_000_000).unwrap_or(0);
  let sub_u128 = ns.checked_rem(1_000_000_000).unwrap_or(0);
  match (u64::try_from(secs_u128), u64::try_from(sub_u128)) {
    (Ok(secs), Ok(sub)) => Duration::from_secs(secs).saturating_add(Duration::from_nanos(sub)),
    _ => Duration::MAX,
  }
}
