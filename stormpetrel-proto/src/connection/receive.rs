//! Inbound UDP datagram and buffered-packet processing for [`Connection`]
//! (RFC 9000 §§7–12, §14.1, §17.2; RFC 9001 §§4–6).

use std::alloc::Allocator;

use crate::{
  cid::ConnectionId,
  connection::{
    Arrival, Connection, EVT_IDS, EVT_WANTS_KEYS, FLAG_SAW_FIRST_INITIAL,
    FLAG_SERVER_ENDED_INITIAL, FLAG_SERVER_FIRST_DGRAM, Handled, Handshake, Role,
    end::{Reason, State as EndState},
    item::Lent,
    packet::{Arrived, Fault, Next, Opening, frame_type_id},
    paths::{Origin, Spot},
  },
  error::TransportError,
  frame::{ConnectionCloseFrame, Frame, decode_payload},
  keys::{Crypto, ResetToken, reset},
  packet::PacketType,
  received::Space,
  recovery::INITIAL_DATAGRAM,
  time::Time,
};

#[cfg(feature = "simulation")]
use crate::simulation::{
  MARK_HANDSHAKE_CLIENT_CONFIRMED_BY_ACK, MARK_HANDSHAKE_EARLY_PACKET_KEPT,
  MARK_HANDSHAKE_PEER_ID_ROTATED, MARK_HANDSHAKE_SERVER_FIRST_NOT_OPENED,
};

struct WalkOutcome {
  first_opened_or_again: bool,
  any_opened: bool,
  saw_close: bool,
  rest_from: Option<usize>,
}

impl<Ro: Role, C: Crypto, B: AsRef<[u8]>, A: Allocator> Connection<Ro, C, B, A> {
  /// Processes one incoming UDP datagram in place.
  ///
  /// Credits the datagram's full length toward anti-amplification before
  /// opening any packet, checks for stateless resets when the first packet does
  /// not open, and returns [`Handled::Rest`] if any packet awaits keys that may
  /// still arrive.
  pub fn handle_datagram(
    &mut self,
    arrival: Arrival,
    datagram: &mut [u8],
    mut on: impl FnMut(Lent<'_>) -> usize,
  ) -> Handled {
    self.seen = self.seen.max(arrival.at());
    let now = self.seen;
    if super::planted_mistake() == 3 {
      self.heard = now;
    }
    if matches!(self.own.end.state(), EndState::Draining | EndState::Over) {
      return Handled::Whole;
    }

    let path = arrival.path();
    let origin = self.own.paths.came(&path, datagram.len());
    let on_path_in_use = match origin {
      Origin::Known(Spot::InUse) => true,
      Origin::Known(_) => false,
      Origin::Refused | Origin::Elsewhere => return Handled::Whole,
    };

    let last_16 = reset::last_octets(datagram);
    let walk = self.walk_datagram(true, now, arrival, on_path_in_use, datagram, &mut on);

    if !walk.first_opened_or_again
      && !matches!(self.own.end.state(), EndState::Over)
      && let Some(last) = last_16
      && self.matches_peer_reset_token(&last)
    {
      let pto = self.packets.recovery.probe_timeout();
      self.own.end.came(now, pto, Reason::Reset);
      return Handled::Whole;
    }

    if self.flag(FLAG_SERVER_FIRST_DGRAM) {
      self.clear_flag(FLAG_SERVER_FIRST_DGRAM);
      if !walk.any_opened || walk.saw_close {
        self.own.end.stop(Reason::NotOpened);
        #[cfg(feature = "simulation")]
        {
          self.marks |= MARK_HANDSHAKE_SERVER_FIRST_NOT_OPENED;
        }
      }
    }

    if self.own.end.state() != EndState::Open {
      return Handled::Whole;
    }
    match walk.rest_from {
      Some(off) => {
        #[cfg(feature = "simulation")]
        {
          self.marks |= MARK_HANDSHAKE_EARLY_PACKET_KEPT;
        }
        Handled::Rest(off)
      }
      None => Handled::Whole,
    }
  }

  /// Processes a previously buffered datagram slice (`datagram[from..]`) after
  /// new encryption keys arrive or the handshake completes.
  ///
  /// Uses `arrival.at()` for ACK delay and RTT calculation without re-crediting
  /// anti-amplification bytes or re-running stateless-reset detection.
  pub fn handle_rest(
    &mut self,
    now: Time,
    arrival: Arrival,
    rest: &mut [u8],
    mut on: impl FnMut(Lent<'_>) -> usize,
  ) -> Handled {
    self.seen = self.seen.max(now).max(arrival.at());
    let now = self.seen;
    if matches!(self.own.end.state(), EndState::Draining | EndState::Over) {
      return Handled::Whole;
    }

    if super::planted_mistake() == 5 {
      let _ = self.own.paths.came(&arrival.path(), rest.len());
    }
    let on_path_in_use = self
      .own
      .paths
      .path(Spot::InUse)
      .is_some_and(|p| *p == arrival.path());
    let walk = self.walk_datagram(false, now, arrival, on_path_in_use, rest, &mut on);

    if self.own.end.state() != EndState::Open {
      return Handled::Whole;
    }
    match walk.rest_from {
      Some(off) => {
        #[cfg(feature = "simulation")]
        {
          self.marks |= MARK_HANDSHAKE_EARLY_PACKET_KEPT;
        }
        Handled::Rest(off)
      }
      None => Handled::Whole,
    }
  }

  fn matches_peer_reset_token(&self, last: &ResetToken) -> bool {
    let mut tokens = [ResetToken::new([0u8; 16]); 3];
    let mut count = 0usize;
    for spot in [Spot::InUse, Spot::Last, Spot::Probed] {
      if let Some(num) = self.own.paths.theirs(spot)
        && let Some(tok) = self.own.ids.token(num)
        && let Some(dst) = tokens.get_mut(count)
      {
        *dst = tok;
        count = count.saturating_add(1);
      }
    }
    count > 0 && reset::is_reset(last, tokens.get(..count).unwrap_or(&[]))
  }

  fn is_level_over(&self, kind: PacketType) -> bool {
    match kind {
      PacketType::Initial => !self.packets.levels.has(PacketType::Initial),
      PacketType::Handshake => self.state == Handshake::Confirmed,
      PacketType::ZeroRtt => {
        if Ro::IS_CLIENT {
          true
        } else {
          !self.packets.levels.has(PacketType::ZeroRtt)
            && (self.state == Handshake::Confirmed
              || self.packets.levels.has(PacketType::Handshake))
        }
      }
      PacketType::OneRtt => false,
    }
  }

  fn may_keys_still_come(&self, kind: PacketType) -> bool {
    if self.state == Handshake::Confirmed || self.own.end.state() != EndState::Open {
      return false;
    }
    match kind {
      PacketType::Initial => false,
      PacketType::Handshake => true,
      PacketType::OneRtt => !matches!(self.state, Handshake::Complete | Handshake::Confirmed),
      PacketType::ZeroRtt => {
        !Ro::IS_CLIENT
          && !self.packets.levels.has(PacketType::ZeroRtt)
          && !self.packets.levels.has(PacketType::Handshake)
      }
    }
  }

  fn clear_fixed_bit(buf: &mut [u8], offset: usize) {
    if let Some(first) = buf.get_mut(offset) {
      *first &= !0x40;
    }
  }

  fn walk_datagram(
    &mut self,
    is_datagram: bool,
    now: Time,
    arrival: Arrival,
    on_path_in_use: bool,
    buf: &mut [u8],
    on: &mut impl FnMut(Lent<'_>) -> usize,
  ) -> WalkOutcome {
    let dgram_len = buf.len();
    let mut offset = 0usize;
    let mut first_dcid: Option<ConnectionId> = None;
    let mut first_packet_seen = false;
    let mut outcome = WalkOutcome {
      first_opened_or_again: false,
      any_opened: false,
      saw_close: false,
      rest_from: None,
    };

    while offset < dgram_len
      && matches!(self.own.end.state(), EndState::Open | EndState::Closing)
    {
      let Some(rest) = buf.get(offset..) else {
        break;
      };
      let Some(next) = self.packets.next(rest) else {
        break;
      };

      match next {
        Next::Passed(len) => {
          first_packet_seen = true;
          if len == 0 {
            break;
          }
          offset = offset.saturating_add(len);
        }
        Next::Retry(len) => {
          if is_datagram
            && !first_packet_seen
            && Ro::IS_CLIENT
            && self.state == Handshake::First
            && self.own.end.state() == EndState::Open
            && let Some(raw) = buf.get(offset..offset.saturating_add(len))
          {
            self.handle_retry(raw);
          }
          break;
        }
        Next::Versions(len) => {
          if is_datagram
            && !first_packet_seen
            && Ro::IS_CLIENT
            && self.state == Handshake::First
            && self.own.end.state() == EndState::Open
            && let Some(raw) = buf.get(offset..offset.saturating_add(len))
          {
            self.handle_version_negotiation(raw);
          }
          break;
        }
        Next::Packet(cut) => {
          if cut.len == 0 {
            break;
          }
          let pkt_end = offset.saturating_add(cut.len);
          let is_first = !first_packet_seen;
          first_packet_seen = true;

          // Validate coalesced DCID consistency, server Initial minimum size,
          // client token prohibition, long-header SCID lock, and live level.
          let bad_dcid = first_dcid.is_some_and(|expected| cut.to != expected);
          if first_dcid.is_none() {
            first_dcid = Some(cut.to);
          }
          let short_server_initial = !Ro::IS_CLIENT
            && is_datagram
            && cut.kind == PacketType::Initial
            && dgram_len < INITIAL_DATAGRAM as usize;
          let client_initial_token =
            Ro::IS_CLIENT && cut.kind == PacketType::Initial && cut.has_token;
          let bad_long_scid = !cut.kind.is_one_rtt()
            && self.flag(FLAG_SAW_FIRST_INITIAL)
            && cut.from != Some(self.first.theirs);

          if bad_dcid
            || short_server_initial
            || client_initial_token
            || bad_long_scid
            || self.is_level_over(cut.kind)
          {
            Self::clear_fixed_bit(buf, offset);
            offset = pkt_end;
            continue;
          }

          let Some(pkt_slice) = buf.get_mut(offset..pkt_end) else {
            break;
          };
          match self.packets.open(now, &cut, pkt_slice) {
            Opening::NoKeys => {
              if self.may_keys_still_come(cut.kind) {
                if outcome.rest_from.is_none() {
                  outcome.rest_from = Some(offset);
                }
              } else {
                Self::clear_fixed_bit(buf, offset);
              }
              offset = pkt_end;
            }
            Opening::Refused => {
              offset = pkt_end;
            }
            Opening::Again => {
              if is_first {
                outcome.first_opened_or_again = true;
              }
              offset = pkt_end;
            }
            Opening::Broken(err) => {
              self.close_transport(now, err, 0);
              break;
            }
            Opening::Open {
              number,
              generation,
              payload,
            } => {
              outcome.any_opened = true;
              if is_first {
                outcome.first_opened_or_again = true;
              }
              if self.state == Handshake::First {
                self.state = Handshake::Keys;
              }

              // Step 1: validate client address on server Handshake before any
              // frame validation error can close the connection.
              if !Ro::IS_CLIENT && cut.kind == PacketType::Handshake {
                self.own.paths.validated();
              }

              let Some(payload_slice) = pkt_slice.get(payload) else {
                offset = pkt_end;
                continue;
              };

              if self.own.end.state() == EndState::Closing {
                if let Some(cc) = find_connection_close(payload_slice) {
                  outcome.saw_close = true;
                  self.apply_peer_close(now, &cc, on);
                }
                self.own.end.opened(now, on_path_in_use);
                offset = pkt_end;
                continue;
              }

              // Step 2: pass-1 frame validation and receive-memory pre-reservation.
              let reading = match self.packets.read(cut.kind, payload_slice) {
                Ok(r) => r,
                Err(Fault::NoMemory) => {
                  offset = pkt_end;
                  continue;
                }
                Err(Fault::Error { error, frame }) => {
                  self.close_transport(now, error, frame);
                  break;
                }
              };

              // Step 3: record peer's initial SCID from the first opened Initial.
              if cut.kind == PacketType::Initial && !self.flag(FLAG_SAW_FIRST_INITIAL) {
                self.set_flag(FLAG_SAW_FIRST_INITIAL);
                if let Some(from) = cut.from {
                  self.first.theirs = from;
                  if Ro::IS_CLIENT {
                    self.own.ids.set_first(from);
                  }
                }
              }

              // Step 4: pass-2 frame execution (deferring CONNECTION_CLOSE to Step 6).
              let arrived = Arrived {
                at: if super::planted_mistake() == 6 && !is_datagram {
                  now
                } else {
                  arrival.at()
                },
                now,
                kind: cut.kind,
                number,
                generation,
                is_confirmed: self.state == Handshake::Confirmed,
              };
              let mut deferred_close: Option<ConnectionCloseFrame<'_>> = None;
              let mut step4_failed = false;

              if let Ok(iter) = decode_payload(payload_slice) {
                for item in iter {
                  let Ok(frame) = item else {
                    self.close_transport(now, TransportError::FrameEncodingError, 0);
                    step4_failed = true;
                    break;
                  };
                  match self.packets.act(&arrived, &frame, &mut self.own, on) {
                    Ok(true) => {}
                    Ok(false) => {
                      if let Err(err) = self.handle_connection_frame(
                        &frame,
                        &cut.to,
                        &arrival.path(),
                        dgram_len,
                        &mut deferred_close,
                        on,
                      ) {
                        self.close_transport(now, err, frame_type_id(&frame));
                        step4_failed = true;
                        break;
                      }
                    }
                    Err(err) => {
                      self.close_transport(now, err, frame_type_id(&frame));
                      step4_failed = true;
                      break;
                    }
                  }
                }
              }
              if step4_failed {
                break;
              }

              // Step 5: note arrival and advance `heard`.
              self.packets.note(&arrived, reading.asks, arrival.ecn());
              self.heard = now;

              // Step 6: apply deferred CONNECTION_CLOSE (on a server's first
              // datagram, defer termination to the silent NotOpened rule).
              if let Some(cc) = deferred_close {
                outcome.saw_close = true;
                if self.flag(FLAG_SERVER_FIRST_DGRAM) {
                  let _ = on(Lent::Reason(cc.reason()));
                } else {
                  self.apply_peer_close(now, &cc, on);
                }
                break;
              }

              // Step 7: server Initial discard on first Handshake, client confirmation
              // on 1-RTT ACK, idle timer refresh, and key-update event.
              if !Ro::IS_CLIENT
                && cut.kind == PacketType::Handshake
                && !self.flag(FLAG_SERVER_ENDED_INITIAL)
              {
                self.set_flag(FLAG_SERVER_ENDED_INITIAL);
                self.packets.end_level(PacketType::Initial, &mut self.own);
                self.clear_space_queues(Space::Initial);
              }

              let confirmed_by_ack = if super::planted_mistake() == 1 {
                self.packets.recovery.largest_acked(Space::Data).is_some()
              } else {
                self.first_one_rtt.is_some_and(|first_1rtt| {
                  self
                    .packets
                    .recovery
                    .largest_acked(Space::Data)
                    .is_some_and(|la| la >= first_1rtt)
                })
              };
              if Ro::IS_CLIENT && self.state != Handshake::Confirmed && confirmed_by_ack {
                #[cfg(feature = "simulation")]
                {
                  self.marks |= MARK_HANDSHAKE_CLIENT_CONFIRMED_BY_ACK;
                }
                self.confirm();
              }

              self.own.end.opened(now, on_path_in_use);

              if self
                .packets
                .levels
                .data()
                .is_some_and(|d| d.take_next_owed())
              {
                self.events |= EVT_WANTS_KEYS;
              }

              // Step 8: rotate any asked-back peer connection IDs when a spare exists.
              if !self.rotate_asked_back_ids(now) {
                break;
              }

              offset = pkt_end;
            }
          }
        }
      }
    }

    self.clear_stale_waits();
    outcome
  }

  fn handle_connection_frame<'a>(
    &mut self,
    frame: &Frame<'a>,
    packet_dcid: &ConnectionId,
    path: &crate::connection::Path,
    dgram_len: usize,
    deferred_close: &mut Option<ConnectionCloseFrame<'a>>,
    on: &mut impl FnMut(Lent<'_>) -> usize,
  ) -> Result<(), TransportError> {
    match frame {
      Frame::ConnectionClose(cc) => {
        if deferred_close.is_none() {
          *deferred_close = Some(*cc);
        }
        Ok(())
      }
      Frame::HandshakeDone => {
        if Ro::IS_CLIENT {
          self.confirm();
          Ok(())
        } else {
          Err(TransportError::ProtocolViolation)
        }
      }
      Frame::NewToken(f) => {
        if Ro::IS_CLIENT {
          let _ = on(Lent::Token(f.token()));
          Ok(())
        } else {
          Err(TransportError::ProtocolViolation)
        }
      }
      Frame::NewConnectionId(f) => self.own.ids.from_peer(f),
      Frame::RetireConnectionId(f) => {
        self.own.ids.retired_by_peer(f.sequence_number(), packet_dcid)?;
        self.events |= EVT_IDS;
        Ok(())
      }
      Frame::PathChallenge(f) => {
        if let Some(gone) = self.own.paths.question(path, dgram_len, *f.data()) {
          self.own.ids.release(gone)?;
        }
        Ok(())
      }
      Frame::PathResponse(_) => Ok(()),
      _ => Ok(()),
    }
  }

  fn apply_peer_close(
    &mut self,
    now: Time,
    cc: &ConnectionCloseFrame<'_>,
    on: &mut impl FnMut(Lent<'_>) -> usize,
  ) {
    let _ = on(Lent::Reason(cc.reason()));
    let reason = if cc.is_application() {
      Reason::PeerApplication {
        code: cc.error_code(),
      }
    } else {
      Reason::PeerTransport {
        error: cc
          .transport_error()
          .unwrap_or(TransportError::InternalError),
        frame: cc.frame_type().unwrap_or(0),
      }
    };
    let pto = self.packets.recovery.probe_timeout();
    self.own.end.came(now, pto, reason);
  }

  fn rotate_asked_back_ids(&mut self, now: Time) -> bool {
    let mut changed = false;
    for spot in [Spot::InUse, Spot::Last, Spot::Probed] {
      let Some(num) = self.own.paths.theirs(spot) else {
        continue;
      };
      if !self.own.ids.asked_back(num) {
        continue;
      }
      let replacement = if spot == Spot::InUse {
        match self.own.ids.take() {
          Some(next) => Some(next),
          None => {
            if super::planted_mistake() == 7 {
              let _ = self.own.ids.release(num);
            }
            continue;
          }
        }
      } else {
        None
      };
      if let Some(gone) = self.own.paths.set_theirs(spot, replacement)
        && let Err(err) = self.own.ids.release(gone)
      {
        self.close_transport(now, err, 0x18);
        return false;
      }
      changed = true;
    }
    if changed {
      self.spin = None;
      self.events |= EVT_IDS;
      #[cfg(feature = "simulation")]
      {
        self.marks |= MARK_HANDSHAKE_PEER_ID_ROTATED;
      }
    }
    true
  }
}

fn find_connection_close(payload: &[u8]) -> Option<ConnectionCloseFrame<'_>> {
  let iter = decode_payload(payload).ok()?;
  for item in iter {
    if let Ok(Frame::ConnectionClose(cc)) = item {
      return Some(cc);
    }
  }
  None
}
