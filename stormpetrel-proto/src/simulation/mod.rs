//! Deterministic simulation inspection hooks (`check`, `digest`, `marks`, and
//! [`MARKS`]).
//!
//! These items are public so external deterministic simulators can verify
//! real-state invariants after each step, hash state identically across
//! architectures and pointer widths, and measure branch coverage across seeds.
//!
//! **Stability:** this module and its items are exempt from semver and may
//! change in any version. When the `simulation` feature is disabled, none of
//! this module or its per-struct mark words exist (zero bytes, zero
//! instructions).

use core::time::Duration;

use crate::time::Time;

pub use crate::keys::plain::{Plain, PlainHeader, PlainPacket};

/// An internal state invariant failed during a simulation `check()`.
#[derive(Debug, Copy, Clone, Eq, PartialEq, thiserror::Error)]
#[error("simulation invariant violated: {reason}")]
pub struct Broken {
  reason: &'static str,
}

impl Broken {
  /// Constructs a [`Broken`] naming the failed invariant.
  #[inline]
  pub(crate) const fn new(reason: &'static str) -> Self {
    Self { reason }
  }

  /// Returns a short static description of the failed invariant.
  #[inline]
  pub const fn reason(self) -> &'static str {
    self.reason
  }
}

/// Names of the rare-branch mark bits reported by `marks() -> u128`.
///
/// Index `i` in `MARKS` corresponds to bit `1u128 << i`. A simulation corpus
/// that never sets a bit in `MARKS` has not exercised that path.
pub const MARKS: &[&str] = &[
  "received.below_window",
  "received.out_of_order_ack",
  "received.ecn_ce",
  "recovery.packet_threshold_loss",
  "recovery.time_threshold_loss",
  "recovery.pto_fired",
  "recovery.probe_evicted_oldest",
  "recovery.probe_stole_items",
  "recovery.persistent_congestion",
  "recovery.ecn_failed",
  "recovery.ecn_ce_congestion",
  "recovery.cubic_fast_convergence",
  "recovery.cubic_epoch_start",
  "recovery.pacer_throttled",
  "recovery.optimistic_ack_rejected",
  "recovery.retry_reset",
  "recovery.new_path_reset",
  "stream.peer_implicit_open",
  "stream.reclaimed",
  "stream.early_data_begin_again",
  "stream.crypto_discarded",
  "stream.retransmit_written",
  "stream.fin_before_last_bytes",
  "stream.reset_credits_window",
  "stream.datagram_dropped_oversized",
  "stream.flow_window_update_queued",
  "stream.peer_streams_credit_queued",
  "keys.changed_by_us",
  "keys.changed_by_peer",
  "keys.changed_by_both",
  "keys.old_behind_new",
  "keys.next_missing",
  "keys.used_up",
  "keys.too_many_failed",
  // Reserved slots (5 each) for the 16 stateful connection and endpoint units,
  // in order: calls, undo, streams+, ids, end, paths, mtu, table, nobody,
  // attempts, packet, handshake, data, moves, rest, endpoint (34..114 of 128).
  // 34..39: calls
  "",
  "",
  "",
  "",
  "",
  // 39..44: undo
  "",
  "",
  "",
  "",
  "",
  // 44..49: streams+
  "",
  "",
  "",
  "",
  "",
  // 49..54: ids
  "",
  "",
  "",
  "",
  "",
  // 54..59: end
  "",
  "",
  "",
  "",
  "",
  // 59..64: paths
  "",
  "",
  "",
  "",
  "",
  // 64..69: mtu
  "",
  "",
  "",
  "",
  "",
  // 69..74: table
  "",
  "",
  "",
  "",
  "",
  // 74..79: nobody
  "",
  "",
  "",
  "",
  "",
  // 79..84: attempts
  "",
  "",
  "",
  "",
  "",
  // 84..89: packet
  "packet.no_keys_kept",
  "packet.front_again",
  "packet.front_datagram",
  "packet.ack_room_reclaimed",
  "packet.ping_with_ack",
  // 89..94: handshake
  "",
  "",
  "",
  "",
  "",
  // 94..99: data
  "",
  "",
  "",
  "",
  "",
  // 99..104: moves
  "",
  "",
  "",
  "",
  "",
  // 104..109: rest
  "",
  "",
  "",
  "",
  "",
  // 109..114: endpoint
  "",
  "",
  "",
  "",
  "",
  // 114..117: received+
  "received.cut",
  "received.held_back",
  "received.passed_over",
];

const _: () = assert!(MARKS.len() == 117);
const _: () = assert!(MARKS.len() <= 128);

#[allow(dead_code)]
pub(crate) const MARK_RECEIVED_BELOW_WINDOW: u128 = 1 << 0;
#[allow(dead_code)]
pub(crate) const MARK_RECEIVED_OUT_OF_ORDER_ACK: u128 = 1 << 1;
#[allow(dead_code)]
pub(crate) const MARK_RECEIVED_ECN_CE: u128 = 1 << 2;
#[allow(dead_code)]
pub(crate) const MARK_RECOVERY_PACKET_THRESHOLD_LOSS: u128 = 1 << 3;
#[allow(dead_code)]
pub(crate) const MARK_RECOVERY_TIME_THRESHOLD_LOSS: u128 = 1 << 4;
#[allow(dead_code)]
pub(crate) const MARK_RECOVERY_PTO_FIRED: u128 = 1 << 5;
#[allow(dead_code)]
pub(crate) const MARK_RECOVERY_PROBE_EVICTED_OLDEST: u128 = 1 << 6;
#[allow(dead_code)]
pub(crate) const MARK_RECOVERY_PROBE_STOLE_ITEMS: u128 = 1 << 7;
#[allow(dead_code)]
pub(crate) const MARK_RECOVERY_PERSISTENT_CONGESTION: u128 = 1 << 8;
#[allow(dead_code)]
pub(crate) const MARK_RECOVERY_ECN_FAILED: u128 = 1 << 9;
#[allow(dead_code)]
pub(crate) const MARK_RECOVERY_ECN_CE_CONGESTION: u128 = 1 << 10;
#[allow(dead_code)]
pub(crate) const MARK_RECOVERY_CUBIC_FAST_CONVERGENCE: u128 = 1 << 11;
#[allow(dead_code)]
pub(crate) const MARK_RECOVERY_CUBIC_EPOCH_START: u128 = 1 << 12;
#[allow(dead_code)]
pub(crate) const MARK_RECOVERY_PACER_THROTTLED: u128 = 1 << 13;
#[allow(dead_code)]
pub(crate) const MARK_RECOVERY_OPTIMISTIC_ACK_REJECTED: u128 = 1 << 14;
#[allow(dead_code)]
pub(crate) const MARK_RECOVERY_RETRY_RESET: u128 = 1 << 15;
#[allow(dead_code)]
pub(crate) const MARK_RECOVERY_NEW_PATH_RESET: u128 = 1 << 16;
#[allow(dead_code)]
pub(crate) const MARK_STREAM_PEER_IMPLICIT_OPEN: u128 = 1 << 17;
#[allow(dead_code)]
pub(crate) const MARK_STREAM_RECLAIMED: u128 = 1 << 18;
#[allow(dead_code)]
pub(crate) const MARK_STREAM_EARLY_DATA_BEGIN_AGAIN: u128 = 1 << 19;
#[allow(dead_code)]
pub(crate) const MARK_STREAM_CRYPTO_DISCARDED: u128 = 1 << 20;
#[allow(dead_code)]
pub(crate) const MARK_STREAM_RETRANSMIT_WRITTEN: u128 = 1 << 21;
#[allow(dead_code)]
pub(crate) const MARK_STREAM_FIN_BEFORE_LAST_BYTES: u128 = 1 << 22;
#[allow(dead_code)]
pub(crate) const MARK_STREAM_RESET_CREDITS_WINDOW: u128 = 1 << 23;
#[allow(dead_code)]
pub(crate) const MARK_STREAM_DATAGRAM_DROPPED_OVERSIZED: u128 = 1 << 24;
#[allow(dead_code)]
pub(crate) const MARK_STREAM_FLOW_WINDOW_UPDATE_QUEUED: u128 = 1 << 25;
#[allow(dead_code)]
pub(crate) const MARK_STREAM_PEER_STREAMS_CREDIT_QUEUED: u128 = 1 << 26;
#[allow(dead_code)]
pub(crate) const MARK_KEYS_CHANGED_BY_US: u128 = 1 << 27;
#[allow(dead_code)]
pub(crate) const MARK_KEYS_CHANGED_BY_PEER: u128 = 1 << 28;
#[allow(dead_code)]
pub(crate) const MARK_KEYS_CHANGED_BY_BOTH: u128 = 1 << 29;
#[allow(dead_code)]
pub(crate) const MARK_KEYS_OLD_BEHIND_NEW: u128 = 1 << 30;
#[allow(dead_code)]
pub(crate) const MARK_KEYS_NEXT_MISSING: u128 = 1 << 31;
#[allow(dead_code)]
pub(crate) const MARK_KEYS_USED_UP: u128 = 1 << 32;
#[allow(dead_code)]
pub(crate) const MARK_KEYS_TOO_MANY_FAILED: u128 = 1 << 33;
#[allow(dead_code)]
pub(crate) const MARK_PACKET_NO_KEYS_KEPT: u128 = 1 << 84;
#[allow(dead_code)]
pub(crate) const MARK_PACKET_FRONT_AGAIN: u128 = 1 << 85;
#[allow(dead_code)]
pub(crate) const MARK_PACKET_FRONT_DATAGRAM: u128 = 1 << 86;
#[allow(dead_code)]
pub(crate) const MARK_PACKET_ACK_ROOM_RECLAIMED: u128 = 1 << 87;
#[allow(dead_code)]
pub(crate) const MARK_PACKET_PING_WITH_ACK: u128 = 1 << 88;
#[allow(dead_code)]
pub(crate) const MARK_RECEIVED_CUT: u128 = 1 << 114;
#[allow(dead_code)]
pub(crate) const MARK_RECEIVED_HELD_BACK: u128 = 1 << 115;
#[allow(dead_code)]
pub(crate) const MARK_RECEIVED_PASSED_OVER: u128 = 1 << 116;

/// Architecture-independent 64-bit FNV-1a state digester.
///
/// Every input is fed in explicit fixed-width little-endian representation so
/// `digest()` agrees across x86-64, Arm, 32-bit, and big-endian hosts, and
/// never depends on pointer addresses, capacities, or struct padding.
#[allow(dead_code)]
pub(crate) struct Hasher(u64);

#[allow(dead_code)]
impl Hasher {
  const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
  const PRIME: u64 = 0x0000_0100_0000_01b3;

  #[inline]
  pub(crate) const fn new() -> Self {
    Self(Self::OFFSET)
  }

  #[inline]
  pub(crate) fn write_bytes(&mut self, bytes: &[u8]) {
    for &b in bytes {
      self.0 ^= u64::from(b);
      self.0 = self.0.wrapping_mul(Self::PRIME);
    }
  }

  #[inline]
  pub(crate) fn write_u8(&mut self, v: u8) {
    self.write_bytes(&[v]);
  }

  #[inline]
  pub(crate) fn write_bool(&mut self, v: bool) {
    self.write_u8(u8::from(v));
  }

  #[inline]
  pub(crate) fn write_u16(&mut self, v: u16) {
    self.write_bytes(&v.to_le_bytes());
  }

  #[inline]
  pub(crate) fn write_u32(&mut self, v: u32) {
    self.write_bytes(&v.to_le_bytes());
  }

  #[inline]
  pub(crate) fn write_u64(&mut self, v: u64) {
    self.write_bytes(&v.to_le_bytes());
  }

  #[inline]
  pub(crate) fn write_u128(&mut self, v: u128) {
    self.write_bytes(&v.to_le_bytes());
  }

  #[inline]
  pub(crate) fn write_duration(&mut self, d: Duration) {
    self.write_u64(d.as_secs());
    self.write_u32(d.subsec_nanos());
  }

  #[inline]
  pub(crate) fn write_opt_u64(&mut self, v: Option<u64>) {
    match v {
      None => self.write_u8(0),
      Some(n) => {
        self.write_u8(1);
        self.write_u64(n);
      }
    }
  }

  #[inline]
  pub(crate) fn write_time(&mut self, t: Time) {
    self.write_u64(t.as_nanos());
  }

  #[inline]
  pub(crate) fn write_opt_time(&mut self, t: Option<Time>) {
    match t {
      None => self.write_u8(0),
      Some(v) => {
        self.write_u8(1);
        self.write_u64(v.as_nanos());
      }
    }
  }

  #[inline]
  pub(crate) const fn finish(self) -> u64 {
    self.0
  }
}

#[cfg(test)]
mod tests;
