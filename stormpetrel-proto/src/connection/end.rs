//! Connection closing, draining, idle timeout, keep-alive, and handshake
//! deadline (RFC 9000 §10, §19.19).

use core::time::Duration;

use crate::{
  error::TransportError, frame::ConnectionCloseFrame, packet::PacketType, time::Time, varint,
};

#[cfg(feature = "simulation")]
use crate::simulation::{
  Broken, Hasher, MARK_END_CLOSE_WITHOUT_ACTIVITY_OVER, MARK_END_CLOSING_EXPONENTIAL_REPLY,
  MARK_END_CLOSING_TO_DRAINING, MARK_END_HANDSHAKE_TIMEOUT, MARK_END_KEEP_ALIVE_OWED,
};

#[cfg(test)]
mod tests;

/// Why a connection has ended.
///
/// For transport closes, `frame` carries the triggering frame type (`0` if none
/// was specified). The peer's diagnostic reason phrase is lent directly on
/// receipt and is not retained here.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum Reason {
  /// Locally initiated application close (`0x1d`).
  OursApplication {
    /// Application-defined error code.
    code: u64,
  },
  /// Locally initiated transport close (`0x1c`).
  OursTransport {
    /// QUIC transport error code.
    error: TransportError,
    /// Triggering frame type, or `0` if none.
    frame: u64,
  },
  /// Peer-initiated application close (`0x1d`).
  PeerApplication {
    /// Application-defined error code.
    code: u64,
  },
  /// Peer-initiated transport close (`0x1c`).
  PeerTransport {
    /// QUIC transport error code.
    error: TransportError,
    /// Triggering frame type, or `0` if none.
    frame: u64,
  },
  /// Peer stateless reset matched an active peer connection ID token.
  Reset,
  /// Connection idle timeout elapsed (RFC 9000 §10.1).
  Idle,
  /// Handshake did not complete within `handshake_most`.
  HandshakeTimeout,
  /// Active path validation failed with no validated fallback path.
  PathLost,
  /// Version Negotiation offered no version we support.
  NoVersion,
  /// Retry carried a token longer than our maximum bound.
  LongToken,
  /// Server's first datagram opened no packet or closed immediately.
  NotOpened,
}

/// Lifecycle state of the connection end machine.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[repr(u8)]
pub(crate) enum State {
  Open = 0,
  Closing = 1,
  Draining = 2,
  Over = 3,
}

/// Test-only fault injection switches verifying every named mistake turns its
/// regression test red. Compiles away completely outside `#[cfg(test)]`.
#[cfg(test)]
#[derive(Copy, Clone, Eq, PartialEq)]
pub(crate) enum Planted {
  ResetClosingCountOnSend,
  RecomputeCloseDrainPto,
  ZeroIdleOverridesOther,
  KeepAliveHalfOfOursOnly,
  KeepAliveWithoutPtoFloor,
  KeepAliveZeroWithoutIdle,
  OpenedMovesHandshakeDeadline,
  HandshakeDeadlineAfterCompleted,
  ResetInClosingChangesReason,
  CutInsideUtf8Char,
}

const FLAG_COMPLETED: u16 = 1 << 0;
const FLAG_CONFIRMED: u16 = 1 << 1;
const FLAG_HAS_OPENED: u16 = 1 << 2;
const FLAG_HAS_SENT: u16 = 1 << 3;
const FLAG_SENT_SINCE_OPEN: u16 = 1 << 4;
const FLAG_CLOSE_OWED: u16 = 1 << 5;
const FLAG_PING_OWED: u16 = 1 << 6;
const FLAG_PING_SENT_SINCE_OPEN: u16 = 1 << 7;
const FLAG_CLOSED_TAKEN: u16 = 1 << 8;

#[cfg(feature = "simulation")]
const MARK_END_SHIFT: u32 = 54;

/// Connection close, drain, idle, keep-alive, and handshake-deadline state machine.
pub(crate) struct End {
  our_idle: Duration,
  peer_idle: Duration,
  keep_alive: Option<Duration>,
  reason: Option<Reason>,
  handshake_at: Time,
  last_opened: Time,
  idle_since: Time,
  end_at: Time,
  closing_opened: u64,
  flags: u16,
  state: State,
  #[cfg(feature = "simulation")]
  marks_bits: u8,
  #[cfg(test)]
  planted: Option<Planted>,
  #[cfg(test)]
  closed_at: Time,
  #[cfg(test)]
  handshake_most_for_fault: Duration,
}

#[cfg(not(test))]
const _: () = assert!(size_of::<End>() <= 144);

#[inline]
const fn max_reason_len_for_avail(avail: usize) -> usize {
  if avail <= 64 {
    avail.saturating_sub(1)
  } else if avail == 65 {
    63
  } else if avail <= 16_385 {
    avail.saturating_sub(2)
  } else if avail <= 16_387 {
    16_383
  } else if avail <= 1_073_741_827 {
    avail.saturating_sub(4)
  } else if avail <= 1_073_741_831 {
    1_073_741_823
  } else {
    avail.saturating_sub(8)
  }
}

#[inline]
const fn half_duration(d: Duration) -> Duration {
  let secs = d.as_secs();
  let half_secs = secs >> 1;
  let carry_ns = if (secs & 1) != 0 {
    500_000_000u32
  } else {
    0u32
  };
  let half_ns = (d.subsec_nanos() >> 1).saturating_add(carry_ns);
  Duration::new(half_secs, half_ns)
}

impl End {
  /// Creates an open connection end machine anchored at `now`.
  ///
  /// `idle` of [`Duration::ZERO`] disables our local idle timeout.
  pub(crate) const fn new(
    now: Time,
    idle: Duration,
    keep_alive: Option<Duration>,
    handshake_most: Duration,
  ) -> Self {
    Self {
      our_idle: idle,
      peer_idle: Duration::ZERO,
      keep_alive,
      reason: None,
      handshake_at: now.saturating_add(handshake_most),
      last_opened: now,
      idle_since: now,
      end_at: Time::from_nanos(0),
      closing_opened: 0,
      flags: 0,
      state: State::Open,
      #[cfg(feature = "simulation")]
      marks_bits: 0,
      #[cfg(test)]
      planted: None,
      #[cfg(test)]
      closed_at: now,
      #[cfg(test)]
      handshake_most_for_fault: handshake_most,
    }
  }

  #[cfg(test)]
  pub(crate) fn set_planted(&mut self, planted: Option<Planted>) {
    self.planted = planted;
  }

  #[cfg(test)]
  fn has_planted(&self, kind: Planted) -> bool {
    self.planted == Some(kind)
  }

  #[inline]
  const fn flag(&self, bit: u16) -> bool {
    (self.flags & bit) != 0
  }

  #[inline]
  fn set_flag(&mut self, bit: u16) {
    self.flags |= bit;
  }

  #[inline]
  fn clear_flag(&mut self, bit: u16) {
    self.flags &= !bit;
  }

  #[cfg(feature = "simulation")]
  #[inline]
  fn mark(&mut self, bit: u128) {
    let shifted = bit >> MARK_END_SHIFT;
    self.marks_bits |= (shifted & 0xff) as u8;
  }

  #[cfg(not(feature = "simulation"))]
  #[inline]
  fn mark(&mut self, _bit: u128) {}

  /// Records the peer's advertised `max_idle_timeout` (`Duration::ZERO` = disabled).
  pub(crate) fn peer_idle(&mut self, theirs: Duration) {
    self.peer_idle = theirs;
  }

  /// Marks the handshake as complete, disarming the handshake deadline.
  pub(crate) fn completed(&mut self) {
    self.set_flag(FLAG_COMPLETED);
  }

  /// Marks the handshake as confirmed, permitting post-confirmation keep-alive PINGs.
  pub(crate) fn confirmed(&mut self) {
    self.set_flag(FLAG_CONFIRMED);
  }

  /// Notes a newly opened (non-duplicate) packet at `now`.
  pub(crate) fn opened(&mut self, now: Time, on_path_in_use: bool) {
    self.set_flag(FLAG_HAS_OPENED);
    match self.state {
      State::Open => {
        self.last_opened = now;
        self.idle_since = now;
        self.clear_flag(FLAG_SENT_SINCE_OPEN);
        self.clear_flag(FLAG_PING_OWED);
        self.clear_flag(FLAG_PING_SENT_SINCE_OPEN);
        #[cfg(test)]
        if self.has_planted(Planted::OpenedMovesHandshakeDeadline) {
          self.handshake_at = now.saturating_add(self.handshake_most_for_fault);
        }
      }
      State::Closing => {
        if on_path_in_use {
          self.closing_opened = self.closing_opened.saturating_add(1);
          if self.closing_opened.is_power_of_two() {
            self.set_flag(FLAG_CLOSE_OWED);
            if self.closing_opened >= 2 {
              self.mark(MARK_END_CLOSING_EXPONENTIAL_REPLY_BIT);
            }
          }
        }
      }
      State::Draining | State::Over => {}
    }
  }

  /// Notes a transmitted packet at `now`; `asks` is `true` for ack-eliciting packets.
  pub(crate) fn sent(&mut self, now: Time, asks: bool) {
    self.set_flag(FLAG_HAS_SENT);
    if self.state == State::Open && asks && !self.flag(FLAG_SENT_SINCE_OPEN) {
      self.idle_since = now;
      self.set_flag(FLAG_SENT_SINCE_OPEN);
    }
  }

  /// Initiates a local connection close with `reason` (RFC 9000 §10.2.1).
  ///
  /// If nothing has been sent or opened yet, enters [`State::Over`] silently.
  pub(crate) fn close(&mut self, now: Time, pto: Duration, reason: Reason) {
    if self.state != State::Open {
      return;
    }
    if self.reason.is_none() {
      self.reason = Some(reason);
    }
    self.clear_flag(FLAG_PING_OWED);
    if !self.flag(FLAG_HAS_SENT) && !self.flag(FLAG_HAS_OPENED) {
      self.state = State::Over;
      self.clear_flag(FLAG_CLOSE_OWED);
      self.end_at = Time::from_nanos(0);
      self.mark(MARK_END_CLOSE_WITHOUT_ACTIVITY_OVER_BIT);
      return;
    }
    self.state = State::Closing;
    self.set_flag(FLAG_CLOSE_OWED);
    self.closing_opened = 0;
    self.end_at = now.saturating_add(pto.saturating_mul(3));
    #[cfg(test)]
    {
      self.closed_at = now;
    }
  }

  /// Records a peer `CONNECTION_CLOSE` frame or stateless [`Reason::Reset`]
  /// (RFC 9000 §10.2.2, §10.3.1).
  pub(crate) fn came(&mut self, now: Time, pto: Duration, reason: Reason) {
    match self.state {
      State::Open => {
        if self.reason.is_none() {
          self.reason = Some(reason);
        }
        self.clear_flag(FLAG_PING_OWED);
        self.state = State::Draining;
        self.end_at = now.saturating_add(pto.saturating_mul(3));
        #[cfg(test)]
        {
          self.closed_at = now;
        }
        if matches!(reason, Reason::Reset) {
          self.clear_flag(FLAG_CLOSE_OWED);
        } else {
          self.set_flag(FLAG_CLOSE_OWED);
        }
      }
      State::Closing => {
        #[cfg(test)]
        if self.has_planted(Planted::ResetInClosingChangesReason) && matches!(reason, Reason::Reset)
        {
          self.reason = Some(reason);
        }
        self.state = State::Draining;
        self.clear_flag(FLAG_CLOSE_OWED);
        self.mark(MARK_END_CLOSING_TO_DRAINING_BIT);
      }
      State::Draining | State::Over => {}
    }
  }

  /// Terminates the connection silently and immediately.
  pub(crate) fn stop(&mut self, reason: Reason) {
    if self.state == State::Over {
      return;
    }
    if self.reason.is_none() {
      self.reason = Some(reason);
    }
    self.state = State::Over;
    self.clear_flag(FLAG_CLOSE_OWED);
    self.clear_flag(FLAG_PING_OWED);
    self.end_at = Time::from_nanos(0);
  }

  /// Returns `true` if a `CONNECTION_CLOSE` frame is currently owed.
  #[inline]
  pub(crate) const fn owes_close(&self) -> bool {
    self.flag(FLAG_CLOSE_OWED)
  }

  /// Marks the owed `CONNECTION_CLOSE` frame as sent.
  pub(crate) fn close_sent(&mut self) {
    self.clear_flag(FLAG_CLOSE_OWED);
    #[cfg(test)]
    if self.has_planted(Planted::ResetClosingCountOnSend) {
      self.closing_opened = 0;
    }
  }

  /// Returns `true` if a keep-alive `PING` frame is currently owed.
  #[inline]
  pub(crate) const fn owes_ping(&self) -> bool {
    self.flag(FLAG_PING_OWED)
  }

  /// Marks the owed keep-alive `PING` frame as sent.
  pub(crate) fn ping_sent(&mut self) {
    if self.flag(FLAG_PING_OWED) {
      self.clear_flag(FLAG_PING_OWED);
      self.set_flag(FLAG_PING_SENT_SINCE_OPEN);
    }
  }

  /// Builds the `CONNECTION_CLOSE` frame for `kind` fitting within `room` octets,
  /// truncating `text` cleanly at a UTF-8 character boundary when needed.
  pub(crate) fn frame<'a>(
    &self,
    kind: PacketType,
    room: usize,
    text: &'a [u8],
  ) -> Option<ConnectionCloseFrame<'a>> {
    let reason = self.reason?;
    let is_app_level = match kind {
      PacketType::Initial | PacketType::Handshake => false,
      PacketType::ZeroRtt | PacketType::OneRtt => true,
      _ => return None,
    };

    match (self.state, reason) {
      (State::Closing, Reason::OursApplication { code }) => {
        if !is_app_level {
          let err_code = TransportError::ApplicationError.code();
          let needed = 1usize
            .saturating_add(varint::len_of(err_code))
            .saturating_add(1) // frame_type 0
            .saturating_add(1); // empty reason len 0
          if needed > room {
            return None;
          }
          ConnectionCloseFrame::transport(err_code, 0, &[]).ok()
        } else {
          if code > varint::MAX {
            return None;
          }
          let fixed = 1usize.saturating_add(varint::len_of(code));
          if fixed.saturating_add(1) > room {
            return None;
          }
          let avail = room.saturating_sub(fixed);
          let mut cut = text.len().min(max_reason_len_for_avail(avail));

          #[cfg(test)]
          let skip_utf8_align = self.has_planted(Planted::CutInsideUtf8Char);
          #[cfg(not(test))]
          let skip_utf8_align = false;

          if cut < text.len() && !skip_utf8_align {
            for _ in 0..3 {
              if cut > 0 && text.get(cut).is_some_and(|&b| (b & 0xc0) == 0x80) {
                cut = cut.saturating_sub(1);
              } else {
                break;
              }
            }
          }
          let slice = text.get(..cut).unwrap_or(&[]);
          ConnectionCloseFrame::application(code, slice).ok()
        }
      }
      (State::Closing, Reason::OursTransport { error, frame }) => {
        let err_code = error.code();
        if frame > varint::MAX {
          return None;
        }
        let needed = 1usize
          .saturating_add(varint::len_of(err_code))
          .saturating_add(varint::len_of(frame))
          .saturating_add(1);
        if needed > room {
          return None;
        }
        ConnectionCloseFrame::transport(err_code, frame, &[]).ok()
      }
      (State::Draining, Reason::PeerApplication { .. } | Reason::PeerTransport { .. }) => {
        let err_code = TransportError::NoError.code();
        let needed = 1usize
          .saturating_add(varint::len_of(err_code))
          .saturating_add(1)
          .saturating_add(1);
        if needed > room {
          return None;
        }
        ConnectionCloseFrame::transport(err_code, 0, &[]).ok()
      }
      _ => None,
    }
  }

  /// Returns the earliest pending timer across handshake deadline, idle timeout,
  /// keep-alive, and closing/draining expiry.
  pub(crate) fn deadline(&self, pto: Duration) -> Option<Time> {
    match self.state {
      State::Open => {
        let mut earliest: Option<Time> = None;
        if let Some(t) = self.handshake_deadline() {
          earliest = Some(t);
        }
        if let Some(t) = self.idle_deadline(pto) {
          earliest = Some(match earliest {
            Some(cur) if cur <= t => cur,
            _ => t,
          });
        }
        if let Some(t) = self.keep_alive_deadline(pto) {
          earliest = Some(match earliest {
            Some(cur) if cur <= t => cur,
            _ => t,
          });
        }
        earliest
      }
      State::Closing | State::Draining => Some(self.close_drain_deadline(pto)),
      State::Over => None,
    }
  }

  /// Advances timers at `now` using the current probe timeout `pto`.
  pub(crate) fn handle_deadline(&mut self, now: Time, pto: Duration) {
    match self.state {
      State::Open => {
        let hs = self.handshake_deadline();
        let idle = self.idle_deadline(pto);
        let hs_due = hs.is_some_and(|t| now >= t);
        let idle_due = idle.is_some_and(|t| now >= t);
        match (hs_due, idle_due) {
          (true, true) => {
            let reason = match (hs, idle) {
              (Some(ht), Some(it)) if ht <= it => {
                self.mark(MARK_END_HANDSHAKE_TIMEOUT_BIT);
                Reason::HandshakeTimeout
              }
              _ => Reason::Idle,
            };
            self.stop(reason);
            return;
          }
          (true, false) => {
            self.mark(MARK_END_HANDSHAKE_TIMEOUT_BIT);
            self.stop(Reason::HandshakeTimeout);
            return;
          }
          (false, true) => {
            self.stop(Reason::Idle);
            return;
          }
          (false, false) => {}
        }

        if let Some(ka) = self.keep_alive_deadline(pto)
          && now >= ka
        {
          self.set_flag(FLAG_PING_OWED);
          self.mark(MARK_END_KEEP_ALIVE_OWED_BIT);
        }
      }
      State::Closing | State::Draining => {
        if now >= self.close_drain_deadline(pto) {
          self.state = State::Over;
          self.clear_flag(FLAG_CLOSE_OWED);
          self.end_at = Time::from_nanos(0);
        }
      }
      State::Over => {}
    }
  }

  /// Returns the current lifecycle state.
  #[inline]
  pub(crate) const fn state(&self) -> State {
    self.state
  }

  /// Returns the closing [`Reason`] once after [`State::Open`] is left.
  pub(crate) fn take_closed(&mut self) -> Option<Reason> {
    if self.state == State::Open || self.flag(FLAG_CLOSED_TAKEN) {
      return None;
    }
    let reason = self.reason?;
    self.set_flag(FLAG_CLOSED_TAKEN);
    Some(reason)
  }

  // ── Internal timer calculations ────────────────────────────────────────────

  fn handshake_deadline(&self) -> Option<Time> {
    #[cfg(test)]
    let ignore_completed = self.has_planted(Planted::HandshakeDeadlineAfterCompleted);
    #[cfg(not(test))]
    let ignore_completed = false;

    if self.flag(FLAG_COMPLETED) && !ignore_completed {
      None
    } else {
      Some(self.handshake_at)
    }
  }

  fn agreed_idle(&self) -> Option<Duration> {
    #[cfg(test)]
    if self.has_planted(Planted::ZeroIdleOverridesOther)
      && (self.our_idle.is_zero() || self.peer_idle.is_zero())
    {
      return None;
    }

    match (self.our_idle.is_zero(), self.peer_idle.is_zero()) {
      (true, true) => None,
      (false, true) => Some(self.our_idle),
      (true, false) => Some(self.peer_idle),
      (false, false) => Some(if self.our_idle <= self.peer_idle {
        self.our_idle
      } else {
        self.peer_idle
      }),
    }
  }

  fn effective_idle(&self, pto: Duration) -> Option<Duration> {
    let agreed = self.agreed_idle()?;
    let floor = pto.saturating_mul(3);
    Some(if agreed >= floor { agreed } else { floor })
  }

  fn idle_deadline(&self, pto: Duration) -> Option<Time> {
    self
      .effective_idle(pto)
      .map(|d| self.idle_since.saturating_add(d))
  }

  fn keep_alive_deadline(&self, pto: Duration) -> Option<Time> {
    if !self.flag(FLAG_CONFIRMED)
      || self.flag(FLAG_PING_OWED)
      || self.flag(FLAG_PING_SENT_SINCE_OPEN)
    {
      return None;
    }
    let given = self.keep_alive?;

    #[cfg(test)]
    if self.has_planted(Planted::KeepAliveHalfOfOursOnly) {
      let interval = if self.our_idle.is_zero() {
        given
      } else {
        let half = half_duration(self.our_idle);
        if given <= half { given } else { half }
      };
      return Some(self.last_opened.saturating_add(interval));
    }

    #[cfg(test)]
    if self.has_planted(Planted::KeepAliveWithoutPtoFloor) {
      let interval = match self.agreed_idle() {
        Some(agreed) => {
          let half = half_duration(agreed);
          if given <= half { given } else { half }
        }
        None => given,
      };
      return Some(self.last_opened.saturating_add(interval));
    }

    #[cfg(test)]
    if self.has_planted(Planted::KeepAliveZeroWithoutIdle) && self.effective_idle(pto).is_none() {
      return Some(self.last_opened);
    }

    let interval = match self.effective_idle(pto) {
      Some(idle) => {
        let half = half_duration(idle);
        if given <= half { given } else { half }
      }
      None => given,
    };
    Some(self.last_opened.saturating_add(interval))
  }

  fn close_drain_deadline(&self, pto: Duration) -> Time {
    #[cfg(test)]
    if self.has_planted(Planted::RecomputeCloseDrainPto) {
      return self.closed_at.saturating_add(pto.saturating_mul(3));
    }
    let _ = pto;
    self.end_at
  }
}

#[cfg(feature = "simulation")]
const MARK_END_CLOSE_WITHOUT_ACTIVITY_OVER_BIT: u128 = MARK_END_CLOSE_WITHOUT_ACTIVITY_OVER;
#[cfg(not(feature = "simulation"))]
const MARK_END_CLOSE_WITHOUT_ACTIVITY_OVER_BIT: u128 = 0;

#[cfg(feature = "simulation")]
const MARK_END_CLOSING_EXPONENTIAL_REPLY_BIT: u128 = MARK_END_CLOSING_EXPONENTIAL_REPLY;
#[cfg(not(feature = "simulation"))]
const MARK_END_CLOSING_EXPONENTIAL_REPLY_BIT: u128 = 0;

#[cfg(feature = "simulation")]
const MARK_END_CLOSING_TO_DRAINING_BIT: u128 = MARK_END_CLOSING_TO_DRAINING;
#[cfg(not(feature = "simulation"))]
const MARK_END_CLOSING_TO_DRAINING_BIT: u128 = 0;

#[cfg(feature = "simulation")]
const MARK_END_HANDSHAKE_TIMEOUT_BIT: u128 = MARK_END_HANDSHAKE_TIMEOUT;
#[cfg(not(feature = "simulation"))]
const MARK_END_HANDSHAKE_TIMEOUT_BIT: u128 = 0;

#[cfg(feature = "simulation")]
const MARK_END_KEEP_ALIVE_OWED_BIT: u128 = MARK_END_KEEP_ALIVE_OWED;
#[cfg(not(feature = "simulation"))]
const MARK_END_KEEP_ALIVE_OWED_BIT: u128 = 0;

#[cfg(feature = "simulation")]
impl End {
  /// Verifies all internal invariants of `End`.
  pub(crate) fn check(&self) -> Result<(), Broken> {
    match self.state {
      State::Open => {
        if self.reason.is_some() {
          return Err(Broken::new("end: Open state carries a closing reason"));
        }
        if self.flag(FLAG_CLOSE_OWED) {
          return Err(Broken::new("end: Open state owes a close frame"));
        }
        if self.flag(FLAG_CLOSED_TAKEN) {
          return Err(Broken::new("end: Open state already handed out Closed"));
        }
        if self.flag(FLAG_PING_OWED) && !self.flag(FLAG_CONFIRMED) {
          return Err(Broken::new("end: keep-alive owed before confirmation"));
        }
        if self.flag(FLAG_PING_OWED) && self.flag(FLAG_PING_SENT_SINCE_OPEN) {
          return Err(Broken::new("end: keep-alive both owed and sent since open"));
        }
      }
      State::Closing => {
        if self.reason.is_none() {
          return Err(Broken::new("end: Closing state lacks a reason"));
        }
        if self.flag(FLAG_PING_OWED) {
          return Err(Broken::new("end: Closing state owes keep-alive PING"));
        }
      }
      State::Draining => {
        if self.reason.is_none() {
          return Err(Broken::new("end: Draining state lacks a reason"));
        }
        if self.flag(FLAG_PING_OWED) {
          return Err(Broken::new("end: Draining state owes keep-alive PING"));
        }
        if self.flag(FLAG_CLOSE_OWED) && matches!(self.reason, Some(Reason::Reset)) {
          return Err(Broken::new("end: Reset owes a close frame"));
        }
      }
      State::Over => {
        if self.reason.is_none() {
          return Err(Broken::new("end: Over state lacks a reason"));
        }
        if self.flag(FLAG_CLOSE_OWED) {
          return Err(Broken::new("end: Over state owes a close frame"));
        }
        if self.flag(FLAG_PING_OWED) {
          return Err(Broken::new("end: Over state owes keep-alive PING"));
        }
      }
    }
    Ok(())
  }

  /// Hashes all decision-relevant state into a canonical 64-bit digest.
  pub(crate) fn digest(&self) -> u64 {
    let mut h = Hasher::new();
    h.write_u8(self.state as u8);
    h.write_u16(self.flags);
    h.write_duration(self.our_idle);
    h.write_duration(self.peer_idle);
    match self.keep_alive {
      None => h.write_u8(0),
      Some(d) => {
        h.write_u8(1);
        h.write_duration(d);
      }
    }
    h.write_time(self.handshake_at);
    h.write_time(self.last_opened);
    h.write_time(self.idle_since);
    h.write_time(self.end_at);
    h.write_u64(self.closing_opened);
    match self.reason {
      None => h.write_u8(0),
      Some(Reason::OursApplication { code }) => {
        h.write_u8(1);
        h.write_u64(code);
      }
      Some(Reason::OursTransport { error, frame }) => {
        h.write_u8(2);
        h.write_u64(error.code());
        h.write_u64(frame);
      }
      Some(Reason::PeerApplication { code }) => {
        h.write_u8(3);
        h.write_u64(code);
      }
      Some(Reason::PeerTransport { error, frame }) => {
        h.write_u8(4);
        h.write_u64(error.code());
        h.write_u64(frame);
      }
      Some(Reason::Reset) => h.write_u8(5),
      Some(Reason::Idle) => h.write_u8(6),
      Some(Reason::HandshakeTimeout) => h.write_u8(7),
      Some(Reason::PathLost) => h.write_u8(8),
      Some(Reason::NoVersion) => h.write_u8(9),
      Some(Reason::LongToken) => h.write_u8(10),
      Some(Reason::NotOpened) => h.write_u8(11),
    }
    h.finish()
  }

  /// Returns and clears the rare-branch mark bits recorded since the last call.
  pub(crate) fn marks(&mut self) -> u128 {
    let bits = self.marks_bits;
    self.marks_bits = 0;
    u128::from(bits) << MARK_END_SHIFT
  }
}
