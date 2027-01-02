//! The ten named network profiles ("bad lines") shared by recovery tests and
//! end-to-end transport baselines.

use std::time::Duration;

use crate::{Plan, Reorder};

/// Bulk transfer size on the 1 Gbit/s `wire` profile (30 MiB).
pub const WIRE_BULK_BYTES: usize = 30 * 1024 * 1024;

/// Bulk transfer size on the other nine profiles (3 MiB).
pub const STD_BULK_BYTES: usize = 3 * 1024 * 1024;

/// Specification of one named simulated network line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadLine {
  /// Short profile name (`wire`, `home`, `shallow`, `deep`, `mobile`, `far`,
  /// `lossy`, `rows`, `mixed`, or `space`).
  pub name: &'static str,
  /// Nominal link speed in decimal Mbit/s.
  pub mbps: u64,
  /// Serialization rate in octets per second (`mbps * 125_000`).
  pub rate_bps: u64,
  /// Nominal round-trip propagation delay in milliseconds.
  pub rtt_ms: u64,
  /// Minimum one-way propagation delay.
  pub one_way_min: Duration,
  /// Maximum one-way propagation delay (equal to `one_way_min` when fixed).
  pub one_way_max: Duration,
  /// Waiting-queue capacity in octets behind the bottleneck serializer.
  pub buffer_bytes: usize,
  /// Independent random drop probability in parts per thousand (`0..=1000`).
  pub loss_per_mille: u16,
  /// Optional burst-loss rule `(start_per_mille, run_length)`.
  pub lost_rows: Option<(u16, u8)>,
  /// Optional periodic reordering rule `(every, later)`.
  pub reorder: Option<(u64, usize)>,
  /// Number of deterministic seeds run for this profile.
  pub seeds: usize,
}

impl BadLine {
  /// Builds the [`Plan`] configured for this network profile.
  pub fn plan(&self) -> Plan {
    let mut p = Plan::new()
      .with_delay(self.one_way_min..self.one_way_max)
      .with_mtu(crate::DEFAULT_MTU)
      .with_rate(self.rate_bps, self.buffer_bytes);
    if self.loss_per_mille > 0 {
      p = p.with_loss(self.loss_per_mille);
    }
    if let Some((pm, len)) = self.lost_rows {
      p = p.with_lost_rows(pm, len);
    }
    if let Some((every, later)) = self.reorder {
      p = p.with_reorder(Some(Reorder::new(every, later)));
    }
    p
  }

  /// Nominal round-trip propagation time.
  #[inline]
  pub const fn rtt(&self) -> Duration {
    Duration::from_millis(self.rtt_ms)
  }

  /// Returns `true` when the line has no random or burst loss configured.
  #[inline]
  pub const fn is_lossless(&self) -> bool {
    self.loss_per_mille == 0 && self.lost_rows.is_none()
  }

  /// Returns `true` when the line has fixed propagation delay and no reordering.
  #[inline]
  pub const fn is_constant_in_order(&self) -> bool {
    self.one_way_min.as_nanos() == self.one_way_max.as_nanos() && self.reorder.is_none()
  }

  /// Total bulk payload octets transferred on this profile (`30 MiB` on `wire`,
  /// `3 MiB` on all others).
  #[inline]
  pub const fn bulk_bytes(&self) -> usize {
    if self.mbps == 1_000 {
      WIRE_BULK_BYTES
    } else {
      STD_BULK_BYTES
    }
  }
}

/// The ten named bad-line profiles in canonical order.
pub const BAD_LINES: &[BadLine] = &[
  BadLine {
    name: "wire",
    mbps: 1_000,
    rate_bps: 125_000_000,
    rtt_ms: 1,
    one_way_min: Duration::from_micros(500),
    one_way_max: Duration::from_micros(500),
    buffer_bytes: 125_000,
    loss_per_mille: 0,
    lost_rows: None,
    reorder: None,
    seeds: 1,
  },
  BadLine {
    name: "home",
    mbps: 100,
    rate_bps: 12_500_000,
    rtt_ms: 20,
    one_way_min: Duration::from_millis(10),
    one_way_max: Duration::from_millis(10),
    buffer_bytes: 250_000,
    loss_per_mille: 0,
    lost_rows: None,
    reorder: None,
    seeds: 1,
  },
  BadLine {
    name: "shallow",
    mbps: 100,
    rate_bps: 12_500_000,
    rtt_ms: 40,
    one_way_min: Duration::from_millis(20),
    one_way_max: Duration::from_millis(20),
    buffer_bytes: 50_000,
    loss_per_mille: 0,
    lost_rows: None,
    reorder: None,
    seeds: 1,
  },
  BadLine {
    name: "deep",
    mbps: 20,
    rate_bps: 2_500_000,
    rtt_ms: 40,
    one_way_min: Duration::from_millis(20),
    one_way_max: Duration::from_millis(20),
    buffer_bytes: 800_000,
    loss_per_mille: 0,
    lost_rows: None,
    reorder: None,
    seeds: 1,
  },
  BadLine {
    name: "mobile",
    mbps: 20,
    rate_bps: 2_500_000,
    rtt_ms: 60,
    one_way_min: Duration::from_millis(25),
    one_way_max: Duration::from_millis(35),
    buffer_bytes: 600_000,
    loss_per_mille: 5,
    lost_rows: None,
    reorder: None,
    seeds: 20,
  },
  BadLine {
    name: "far",
    mbps: 50,
    rate_bps: 6_250_000,
    rtt_ms: 200,
    one_way_min: Duration::from_millis(100),
    one_way_max: Duration::from_millis(100),
    buffer_bytes: 1_250_000,
    loss_per_mille: 1,
    lost_rows: None,
    reorder: None,
    seeds: 20,
  },
  BadLine {
    name: "lossy",
    mbps: 20,
    rate_bps: 2_500_000,
    rtt_ms: 50,
    one_way_min: Duration::from_millis(25),
    one_way_max: Duration::from_millis(25),
    buffer_bytes: 125_000,
    loss_per_mille: 20,
    lost_rows: None,
    reorder: None,
    seeds: 20,
  },
  BadLine {
    name: "rows",
    mbps: 20,
    rate_bps: 2_500_000,
    rtt_ms: 50,
    one_way_min: Duration::from_millis(25),
    one_way_max: Duration::from_millis(25),
    buffer_bytes: 125_000,
    loss_per_mille: 0,
    lost_rows: Some((2, 8)),
    reorder: None,
    seeds: 20,
  },
  BadLine {
    name: "mixed",
    mbps: 50,
    rate_bps: 6_250_000,
    rtt_ms: 30,
    one_way_min: Duration::from_millis(15),
    one_way_max: Duration::from_millis(15),
    buffer_bytes: 187_500,
    loss_per_mille: 0,
    lost_rows: None,
    reorder: Some((20, 5)),
    seeds: 1,
  },
  BadLine {
    name: "space",
    mbps: 25,
    rate_bps: 3_125_000,
    rtt_ms: 600,
    one_way_min: Duration::from_millis(300),
    one_way_max: Duration::from_millis(300),
    buffer_bytes: 937_500,
    loss_per_mille: 5,
    lost_rows: None,
    reorder: None,
    seeds: 100,
  },
];

/// Looks up one of the ten named profiles in [`BAD_LINES`] by name.
pub fn bad_line(name: &str) -> Option<&'static BadLine> {
  BAD_LINES.iter().find(|line| line.name == name)
}
