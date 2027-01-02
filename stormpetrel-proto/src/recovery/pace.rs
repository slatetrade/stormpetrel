//! Token-bucket packet pacer (RFC 9002 §7.7).
//!
//! Bounds bursts to `10 * d` before the first RTT sample, and afterwards to
//! `clamp(max(t(2 ms), min(10 * d, t(10 ms))), d, 256 * d)` where
//! `t(x) = window * x / smoothed`, refilling at `5/4 * window / smoothed`.
//! Below a 2 ms RTT, pacing falls back to burst limiting with a 1 ms wakeup
//! interval.

use core::time::Duration;

use crate::time::Time;

use super::INITIAL_RTT;

#[cfg(feature = "simulation")]
use crate::simulation::Hasher;

/// High-rate burst horizon (2 ms in nanoseconds).
const SHORT_HORIZON_NS: u128 = 2_000_000;

/// Low-rate burst cap horizon (10 ms in nanoseconds).
const LONG_HORIZON_NS: u128 = 10_000_000;

/// Minimum RTT below which the driver clock is too coarse for inter-burst
/// scheduling (2 ms).
const MIN_PACE_RTT: Duration = Duration::from_millis(2);

/// Wakeup interval used when RTT is below 2 ms (1 ms).
const COARSE_WAKE: Duration = Duration::from_millis(1);

/// Initial and low-rate ceiling burst in datagrams.
const INITIAL_BURST_DATAGRAMS: u64 = 10;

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
      tokens: datagram.saturating_mul(INITIAL_BURST_DATAGRAMS),
      prev: None,
    }
  }

  /// Resets the bucket for a new path or after Retry.
  #[inline]
  pub(crate) const fn reset(&mut self, datagram: u64) {
    self.tokens = datagram.saturating_mul(INITIAL_BURST_DATAGRAMS);
    self.prev = None;
  }

  #[cfg(test)]
  #[inline]
  pub(crate) const fn tokens(&self) -> u64 {
    self.tokens
  }

  /// Computes the bucket capacity in octets for `window`, optional `smoothed`
  /// RTT, and `datagram`.
  ///
  /// Before the first RTT sample (`smoothed == None`), the bucket holds ten
  /// datagrams. Once a sample exists, with `t(x) = window * x / smoothed`,
  /// capacity is `clamp(max(t(2 ms), min(10 * d, t(10 ms))), d, 256 * d)`.
  #[inline]
  pub(crate) fn cap(window: u64, smoothed: Option<Duration>, datagram: u64) -> u64 {
    let ten_d = datagram.saturating_mul(INITIAL_BURST_DATAGRAMS);
    let Some(srtt) = smoothed else {
      return ten_d;
    };
    let max_cap = datagram.saturating_mul(MAX_BURST_DATAGRAMS);
    let srtt_ns = srtt.as_nanos();
    if srtt_ns == 0 {
      return max_cap;
    }
    if let Ok(srtt_u64) = u64::try_from(srtt_ns) {
      let s = u128::from(srtt_u64);
      let a_short = u128::from(window).saturating_mul(SHORT_HORIZON_NS);
      let ten_d_s = u128::from(ten_d).saturating_mul(s);
      if a_short >= ten_d_s {
        if a_short >= u128::from(max_cap).saturating_mul(s) {
          return max_cap;
        }
        let q = div_u128_by_u64(a_short, srtt_u64, max_cap);
        return clamp_u64(q, datagram, max_cap);
      }
      let a_long = u128::from(window).saturating_mul(LONG_HORIZON_NS);
      if a_long >= ten_d_s {
        return ten_d;
      }
      if a_long <= u128::from(datagram).saturating_mul(s) {
        return datagram;
      }
      let q = div_u128_by_u64(a_long, srtt_u64, max_cap);
      return clamp_u64(q, datagram, max_cap);
    }
    let w = u128::from(window);
    let t_short = w
      .saturating_mul(SHORT_HORIZON_NS)
      .checked_div(srtt_ns)
      .unwrap_or(u128::from(max_cap));
    let t_long = w
      .saturating_mul(LONG_HORIZON_NS)
      .checked_div(srtt_ns)
      .unwrap_or(u128::from(max_cap));
    let short_u64 = u64::try_from(t_short).unwrap_or(max_cap);
    let long_u64 = u64::try_from(t_long).unwrap_or(max_cap);
    let raw = short_u64.max(ten_d.min(long_u64));
    clamp_u64(raw, datagram, max_cap)
  }

  /// Refills tokens up to the current capacity based on elapsed time since
  /// `prev`. Advances `prev` only by the time taken by the whole octets added
  /// (rounded up) so sub-octet credit accumulates across rapid calls.
  fn refill(&mut self, now: Time, window: u64, smoothed: Option<Duration>, datagram: u64) -> u64 {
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
    let smoothed_ns = smoothed.unwrap_or(INITIAL_RTT).as_nanos();
    if smoothed_ns == 0 {
      self.tokens = cap;
      self.prev = Some(now);
      return cap;
    }
    let denom = smoothed_ns.saturating_mul(4);
    let rate_num = u128::from(window).saturating_mul(5);
    let added = match dt_ns.checked_mul(rate_num) {
      Some(num) => match (u64::try_from(num), u64::try_from(denom)) {
        (Ok(n), Ok(d)) => n.checked_div(d).unwrap_or(cap),
        _ => num
          .checked_div(denom)
          .and_then(|q| u64::try_from(q).ok())
          .unwrap_or(cap),
      },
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
          .and_then(|num| match (u64::try_from(num), u64::try_from(rate_num)) {
            (Ok(n), Ok(r)) => n.checked_div(r).map(u128::from),
            _ => num.checked_div(rate_num),
          })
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
    smoothed: Option<Duration>,
    datagram: u64,
  ) -> Result<u64, Time> {
    let cap = self.refill(now, window, smoothed, datagram);
    if self.tokens >= datagram {
      return Ok(self.tokens);
    }
    let rtt = smoothed.unwrap_or(INITIAL_RTT);
    if rtt < MIN_PACE_RTT {
      return Err(now.saturating_add(COARSE_WAKE));
    }
    let need = cap.saturating_sub(self.tokens);
    let denom = u128::from(window).saturating_mul(5);
    let wait_ns = if denom == 0 {
      COARSE_WAKE.as_nanos()
    } else {
      let num = u128::from(need)
        .saturating_mul(4)
        .saturating_mul(rtt.as_nanos());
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
    smoothed: Option<Duration>,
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

/// Divides `num` by `den`, using a 64-bit division when `num` fits in `u64`.
#[inline]
fn div_u128_by_u64(num: u128, den: u64, fallback: u64) -> u64 {
  if let Ok(num_u64) = u64::try_from(num) {
    return num_u64.checked_div(den).unwrap_or(fallback);
  }
  num
    .checked_div(u128::from(den))
    .and_then(|q| u64::try_from(q).ok())
    .unwrap_or(fallback)
}

/// Converts a nanosecond count in `u128` into a [`Duration`] without panic or
/// integer-division lints.
#[inline]
pub(crate) fn duration_from_ns(ns: u128) -> Duration {
  if let Ok(ns_u64) = u64::try_from(ns) {
    return Duration::from_nanos(ns_u64);
  }
  let secs_u128 = ns.checked_div(1_000_000_000).unwrap_or(0);
  let sub_u128 = ns.checked_rem(1_000_000_000).unwrap_or(0);
  match (u64::try_from(secs_u128), u64::try_from(sub_u128)) {
    (Ok(secs), Ok(sub)) => Duration::from_secs(secs).saturating_add(Duration::from_nanos(sub)),
    _ => Duration::MAX,
  }
}
