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
  "received.range_evicted",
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
  "streams_plus.blocked_queued",
  "streams_plus.blocked_dropped_stale",
  "streams_plus.blocked_forced_window",
  "streams_plus.datagram_drop_oldest",
  "streams_plus.rest_released",
  // 49..54: ids
  "ids.retired_in_use_asked_back",
  "ids.from_peer_below_retire",
  "ids.peer_limit_exceeded",
  "ids.protocol_violation",
  "ids.our_frame_retransmitted",
  // 54..59: end
  "end.close_without_activity_over",
  "end.closing_exponential_reply",
  "end.closing_to_draining",
  "end.handshake_timeout",
  "end.keep_alive_owed",
  // 59..64: paths
  "paths.small_answer_address_only",
  "paths.validation_back_to_last",
  "paths.validation_lost",
  "paths.probed_kept_under_flood",
  "paths.client_packet_to_old_local",
  // 64..69: mtu
  "mtu.grown",
  "mtu.fallen",
  "mtu.probe_retried",
  "mtu.reprobe_after_again",
  "mtu.probe_orphaned_cleared",
  // 69..74: table
  "table.full_open_rejected",
  "table.stale_handle_rejected",
  "table.backward_shift_moved",
  "table.first_replaced",
  "table.probe_collision_step",
  // 74..79: nobody
  "nobody.version_negotiation",
  "nobody.grease_collision_flipped",
  "nobody.short_vn_dropped",
  "nobody.reset_rate_limited",
  "nobody.reset_unwritable",
  // 79..84: attempts
  "attempts.rejected_no_room",
  "attempts.more_rejected",
  "attempts.expired",
  "attempts.retry_validated",
  "attempts.forgotten",
  // 84..89: packet
  "packet.no_keys_kept",
  "packet.front_again",
  "packet.front_datagram",
  "packet.ack_room_reclaimed",
  "packet.ping_with_ack",
  // 89..94: handshake
  "handshake.retry_accepted",
  "handshake.early_packet_kept",
  "handshake.client_confirmed_by_ack",
  "handshake.peer_id_rotated",
  "handshake.server_first_not_opened",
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
];

const _: () = assert!(MARKS.len() == 114);
const _: () = assert!(MARKS.len() <= 128);

#[allow(dead_code)]
pub(crate) const MARK_RECEIVED_RANGE_EVICTED: u128 = 1 << 0;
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
pub(crate) const MARK_STREAMS_PLUS_BLOCKED_QUEUED: u128 = 1 << 44;
#[allow(dead_code)]
pub(crate) const MARK_STREAMS_PLUS_BLOCKED_DROPPED_STALE: u128 = 1 << 45;
#[allow(dead_code)]
pub(crate) const MARK_STREAMS_PLUS_BLOCKED_FORCED_WINDOW: u128 = 1 << 46;
#[allow(dead_code)]
pub(crate) const MARK_STREAMS_PLUS_DATAGRAM_DROP_OLDEST: u128 = 1 << 47;
#[allow(dead_code)]
pub(crate) const MARK_STREAMS_PLUS_REST_RELEASED: u128 = 1 << 48;
#[allow(dead_code)]
pub(crate) const MARK_IDS_RETIRED_IN_USE_ASKED_BACK: u128 = 1 << 49;
#[allow(dead_code)]
pub(crate) const MARK_IDS_FROM_PEER_BELOW_RETIRE: u128 = 1 << 50;
#[allow(dead_code)]
pub(crate) const MARK_IDS_PEER_LIMIT_EXCEEDED: u128 = 1 << 51;
#[allow(dead_code)]
pub(crate) const MARK_IDS_PROTOCOL_VIOLATION: u128 = 1 << 52;
#[allow(dead_code)]
pub(crate) const MARK_IDS_OUR_FRAME_RETRANSMITTED: u128 = 1 << 53;
#[allow(dead_code)]
pub(crate) const MARK_END_CLOSE_WITHOUT_ACTIVITY_OVER: u128 = 1 << 54;
#[allow(dead_code)]
pub(crate) const MARK_END_CLOSING_EXPONENTIAL_REPLY: u128 = 1 << 55;
#[allow(dead_code)]
pub(crate) const MARK_END_CLOSING_TO_DRAINING: u128 = 1 << 56;
#[allow(dead_code)]
pub(crate) const MARK_END_HANDSHAKE_TIMEOUT: u128 = 1 << 57;
#[allow(dead_code)]
pub(crate) const MARK_END_KEEP_ALIVE_OWED: u128 = 1 << 58;
#[allow(dead_code)]
pub(crate) const MARK_PATHS_SMALL_ANSWER_ADDRESS_ONLY: u128 = 1 << 59;
#[allow(dead_code)]
pub(crate) const MARK_PATHS_VALIDATION_BACK_TO_LAST: u128 = 1 << 60;
#[allow(dead_code)]
pub(crate) const MARK_PATHS_VALIDATION_LOST: u128 = 1 << 61;
#[allow(dead_code)]
pub(crate) const MARK_PATHS_PROBED_KEPT_UNDER_FLOOD: u128 = 1 << 62;
#[allow(dead_code)]
pub(crate) const MARK_PATHS_CLIENT_PACKET_TO_OLD_LOCAL: u128 = 1 << 63;
#[allow(dead_code)]
pub(crate) const MARK_MTU_GROWN: u128 = 1 << 64;
#[allow(dead_code)]
pub(crate) const MARK_MTU_FALLEN: u128 = 1 << 65;
#[allow(dead_code)]
pub(crate) const MARK_MTU_PROBE_RETRIED: u128 = 1 << 66;
#[allow(dead_code)]
pub(crate) const MARK_MTU_REPROBE_AFTER_AGAIN: u128 = 1 << 67;
#[allow(dead_code)]
pub(crate) const MARK_MTU_PROBE_ORPHANED_CLEARED: u128 = 1 << 68;
#[allow(dead_code)]
pub(crate) const MARK_TABLE_FULL_OPEN_REJECTED: u128 = 1 << 69;
#[allow(dead_code)]
pub(crate) const MARK_TABLE_STALE_HANDLE_REJECTED: u128 = 1 << 70;
#[allow(dead_code)]
pub(crate) const MARK_TABLE_BACKWARD_SHIFT_MOVED: u128 = 1 << 71;
#[allow(dead_code)]
pub(crate) const MARK_TABLE_FIRST_REPLACED: u128 = 1 << 72;
#[allow(dead_code)]
pub(crate) const MARK_TABLE_PROBE_COLLISION_STEP: u128 = 1 << 73;
#[allow(dead_code)]
pub(crate) const MARK_NOBODY_SHIFT: u32 = 74;
#[allow(dead_code)]
pub(crate) const MARK_NOBODY_VERSION_NEGOTIATION: u8 = 1 << 0;
#[allow(dead_code)]
pub(crate) const MARK_NOBODY_GREASE_COLLISION_FLIPPED: u8 = 1 << 1;
#[allow(dead_code)]
pub(crate) const MARK_NOBODY_SHORT_VN_DROPPED: u8 = 1 << 2;
#[allow(dead_code)]
pub(crate) const MARK_NOBODY_RESET_RATE_LIMITED: u8 = 1 << 3;
#[allow(dead_code)]
pub(crate) const MARK_NOBODY_RESET_UNWRITABLE: u8 = 1 << 4;
#[allow(dead_code)]
pub(crate) const MARK_ATTEMPTS_REJECTED_NO_ROOM: u128 = 1 << 79;
#[allow(dead_code)]
pub(crate) const MARK_ATTEMPTS_MORE_REJECTED: u128 = 1 << 80;
#[allow(dead_code)]
pub(crate) const MARK_ATTEMPTS_EXPIRED: u128 = 1 << 81;
#[allow(dead_code)]
pub(crate) const MARK_ATTEMPTS_RETRY_VALIDATED: u128 = 1 << 82;
#[allow(dead_code)]
pub(crate) const MARK_ATTEMPTS_FORGOTTEN: u128 = 1 << 83;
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
pub(crate) const MARK_HANDSHAKE_RETRY_ACCEPTED: u128 = 1 << 89;
#[allow(dead_code)]
pub(crate) const MARK_HANDSHAKE_EARLY_PACKET_KEPT: u128 = 1 << 90;
#[allow(dead_code)]
pub(crate) const MARK_HANDSHAKE_CLIENT_CONFIRMED_BY_ACK: u128 = 1 << 91;
#[allow(dead_code)]
pub(crate) const MARK_HANDSHAKE_PEER_ID_ROTATED: u128 = 1 << 92;
#[allow(dead_code)]
pub(crate) const MARK_HANDSHAKE_SERVER_FIRST_NOT_OPENED: u128 = 1 << 93;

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
