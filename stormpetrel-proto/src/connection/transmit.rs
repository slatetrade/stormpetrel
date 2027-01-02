//! Outbound datagram assembly, whole-datagram padding, close emission, and PTO
//! probes for [`Connection`] (RFC 9000 §§8.1, 10.2, 12.2, 14.1; RFC 9002 §6.2).

use std::alloc::Allocator;

use crate::{
  cid::ConnectionId,
  connection::{
    Connection, FLAG_SKIP_SEEDED, Handshake, Role, Transmit,
    build::{Ask, Draft, Why},
    end::{Reason, State as EndState},
    item::{Back, space_of},
    packet::SKIP_FIRST,
    paths::Spot,
  },
  error::TransportError,
  frame::Frame,
  keys::{Crypto, TAG_LEN, protect::Purpose},
  packet::{HP_SAMPLE_OFFSET, PacketType},
  received::{EcnCodepoint, Space},
  recovery::INITIAL_DATAGRAM,
  time::Time,
};

/// Minimum packet length overhead above our local CID length (RFC 9000 §10.3).
const MIN_CLOSE_OVERHEAD: usize = 22;

impl<Ro: Role, C: Crypto, B: AsRef<[u8]>, A: Allocator> Connection<Ro, C, B, A> {
  /// Builds and seals the next outbound UDP datagram into `out`.
  ///
  /// Returns `None` if `out` is shorter than 1,200 octets, `segments` is `0`,
  /// or no packet is currently owed or permitted by congestion control, pacing,
  /// or anti-amplification limits.
  pub fn poll_transmit(
    &mut self,
    now: Time,
    mut chance: impl FnMut(&mut [u8]),
    out: &mut [u8],
    segments: usize,
  ) -> Option<Transmit> {
    self.seen = self.seen.max(now);
    let now = self.seen;
    self.packets.clear_pace();

    if out.len() < INITIAL_DATAGRAM as usize || segments == 0 {
      self.update_waits(now);
      return None;
    }

    if self.packets.levels.has(PacketType::OneRtt) && self.spin.is_none() {
      if !self.flag(FLAG_SKIP_SEEDED) {
        let mut bytes = [0u8; 2];
        chance(&mut bytes);
        let [b0, b1] = bytes;
        self.spin = Some((b0 & 1) != 0);
        // SKIP_FIRST is 64 (power of two); mask yields 0..=63 -> 1..=64.
        let first = 1u8.saturating_add(b1 & ((SKIP_FIRST as u8).saturating_sub(1)));
        self.packets.set_skip(first);
        self.set_flag(FLAG_SKIP_SEEDED);
      } else {
        let mut byte = [0u8; 1];
        chance(&mut byte);
        let [b0] = byte;
        self.spin = Some((b0 & 1) != 0);
      }
    }

    // Row 1: owed CONNECTION_CLOSE goes ahead of everything else.
    if self.own.end.owes_close() {
      return self.emit_close(now, out);
    }

    // Row 2: non-Open connections emit nothing except owed closes.
    if self.own.end.state() != EndState::Open {
      return None;
    }

    let allows = self.own.paths.allows(Spot::InUse);

    // Clear probes for spaces whose keys have already been discarded.
    for space in Space::ALL {
      if !self.has_send_keys_in_space(space)
        && let Some(slot) = self.probes.get_mut(space.index())
      {
        *slot = 0;
      }
    }

    // Row 4: owed PTO probes, lowest space first, one datagram per probe
    // (capped at 1,200 octets, NotEct, waiting if allows < 1,200).
    if allows >= INITIAL_DATAGRAM {
      for space in Space::ALL {
        while self.probes.get(space.index()).copied().unwrap_or(0) > 0 {
          if let Some(tx) = self.emit_probe(now, space, allows, out) {
            if let Some(slot) = self.probes.get_mut(space.index()) {
              *slot = slot.saturating_sub(1);
            }
            self.clear_stale_waits();
            return Some(tx);
          }
          if let Some(slot) = self.probes.get_mut(space.index()) {
            *slot = 0;
          }
        }
      }
    }

    // Row 6: ordinary transmission on the active path.
    let tx = self.emit_in_use(now, allows, out);
    if tx.is_some() {
      self.clear_stale_waits();
    } else {
      self.update_waits(now);
    }
    tx
  }

  fn active_kinds(&self) -> ([Option<PacketType>; 4], usize) {
    let mut out = [None; 4];
    let mut len = 0usize;
    let candidates = [
      (
        PacketType::Initial,
        self.packets.levels.has(PacketType::Initial),
      ),
      (
        PacketType::ZeroRtt,
        Ro::IS_CLIENT
          && self.packets.levels.has(PacketType::ZeroRtt)
          && !self.packets.levels.has(PacketType::OneRtt),
      ),
      (
        PacketType::Handshake,
        self.packets.levels.has(PacketType::Handshake),
      ),
      (
        PacketType::OneRtt,
        self.packets.levels.has(PacketType::OneRtt),
      ),
    ];
    for (kind, present) in candidates {
      if present && let Some(slot) = out.get_mut(len) {
        *slot = Some(kind);
        len = len.saturating_add(1);
      }
    }
    (out, len)
  }

  fn in_use_to(&self) -> ConnectionId {
    self
      .own
      .paths
      .theirs(Spot::InUse)
      .and_then(|n| self.own.ids.theirs(n))
      .unwrap_or(ConnectionId::EMPTY)
  }

  fn emit_close(&mut self, now: Time, out: &mut [u8]) -> Option<Transmit> {
    let path = *self.own.paths.path(Spot::InUse)?;
    let allows = self.own.paths.allows(Spot::InUse);
    let max_len = out
      .len()
      .min(usize::from(self.packets.size))
      .min(usize::try_from(allows).unwrap_or(usize::MAX));
    if max_len == 0 {
      return None;
    }

    let (kinds, kind_count) = if self.state == Handshake::Confirmed {
      if self.packets.levels.has(PacketType::OneRtt) {
        ([Some(PacketType::OneRtt), None, None, None], 1)
      } else {
        ([None; 4], 0)
      }
    } else {
      self.active_kinds()
    };

    let to = self.in_use_to();
    let from = self.our_first_id;
    let spin = self.spin.unwrap_or(false);
    let is_confirmed = self.state == Handshake::Confirmed;
    let min_short = MIN_CLOSE_OVERHEAD.saturating_add(usize::from(self.packets.our_id_len));

    let mut drafts: [Option<Draft>; 4] = [None; 4];
    let mut draft_count = 0usize;
    let mut at = 0usize;
    let mut has_initial = false;

    for slot in kinds.get(..kind_count).unwrap_or(&[]) {
      let Some(kind) = *slot else {
        continue;
      };
      let token = if Ro::IS_CLIENT && kind == PacketType::Initial {
        self
          .token
          .as_slice()
          .get(..usize::from(self.token_len))
          .unwrap_or(&[])
      } else {
        &[]
      };
      let reason = self.reason.as_ref().map_or(&[][..], AsRef::as_ref);
      let ask = Ask {
        kind,
        to,
        from,
        token,
        why: Why::AckAlone,
        purpose: Purpose::Close,
        path_probe: false,
        is_confirmed,
        spin,
        must_pad: false,
      };
      let Some(budget) = out.get_mut(..max_len) else {
        break;
      };
      let Some(mut draft) = self.packets.begin(&ask, budget, at) else {
        continue;
      };

      let payload_limit = max_len.saturating_sub(TAG_LEN);
      let frame_room = payload_limit.saturating_sub(draft.end);
      let Some(close_len) = self
        .own
        .end
        .frame(kind, frame_room, reason)
        .and_then(|f| Frame::ConnectionClose(f).encoded_len().ok())
      else {
        continue;
      };

      let space = space_of(kind);
      if kind != PacketType::ZeroRtt
        && self.packets.received.should_ack(space, now)
        && frame_room > close_len
      {
        let ack_room = frame_room.saturating_sub(close_len);
        if let Some(ack_dst) = budget.get_mut(draft.end..draft.end.saturating_add(ack_room))
          && let Some((written, _)) = self
            .packets
            .received
            .write(space, now, ack_room, 0, ack_dst)
        {
          draft.end = draft.end.saturating_add(written);
        }
      }

      let rem_room = payload_limit.saturating_sub(draft.end);
      let Some(close_frame) = self.own.end.frame(kind, rem_room, reason) else {
        continue;
      };
      let frame = Frame::ConnectionClose(close_frame);
      if !self.packets.put(&mut draft, crate::connection::item::Item::None, &frame, budget) {
        continue;
      }

      let min_hp = draft
        .header
        .pn_offset()
        .saturating_add(HP_SAMPLE_OFFSET)
        .saturating_add(TAG_LEN);
      let min_pkt = if kind.is_one_rtt() {
        min_hp.max(min_short)
      } else {
        min_hp
      };
      let min_end = draft.at.saturating_add(min_pkt);
      if draft.sealed_end() < min_end {
        self.packets.pad(&mut draft, min_end, budget);
      }

      if kind == PacketType::Initial {
        has_initial = true;
      }
      at = draft.sealed_end();
      if let Some(dst) = drafts.get_mut(draft_count) {
        *dst = Some(draft);
        draft_count = draft_count.saturating_add(1);
      }
    }

    if draft_count == 0 {
      return None;
    }

    if super::planted_mistake() != 8
      && Ro::IS_CLIENT
      && has_initial
      && at < INITIAL_DATAGRAM as usize
      && max_len >= INITIAL_DATAGRAM as usize
      && let Some(last) = drafts
        .get_mut(draft_count.saturating_sub(1))
        .and_then(Option::as_mut)
      && let Some(budget) = out.get_mut(..max_len)
    {
      self.packets.pad(last, INITIAL_DATAGRAM as usize, budget);
      at = last.sealed_end();
    }

    let budget = out.get_mut(..max_len)?;
    for slot in drafts.get(..draft_count).unwrap_or(&[]) {
      let Some(draft) = *slot else {
        continue;
      };
      if let Err(err) = self
        .packets
        .seal(now, &draft, false, &mut self.own, budget)
      {
        if err == TransportError::AeadLimitReached {
          self
            .own
            .end
            .stop(Reason::OursTransport { error: err, frame: 0 });
        }
        return None;
      }
    }

    self.own.end.close_sent();
    self.own.paths.went(Spot::InUse, at);
    Some(Transmit::new(path, at, None, EcnCodepoint::NotEct))
  }

  fn emit_probe(
    &mut self,
    now: Time,
    probe_space: Space,
    allows: u64,
    out: &mut [u8],
  ) -> Option<Transmit> {
    let max_len = out
      .len()
      .min(INITIAL_DATAGRAM as usize)
      .min(usize::try_from(allows).unwrap_or(usize::MAX));
    let (all_kinds, count) = self.active_kinds();
    let mut kinds = [None; 4];
    let mut klen = 0usize;
    for slot in all_kinds.get(..count).unwrap_or(&[]) {
      let Some(kind) = *slot else {
        continue;
      };
      if space_of(kind).index() >= probe_space.index()
        && let Some(dst) = kinds.get_mut(klen)
      {
        *dst = Some(kind);
        klen = klen.saturating_add(1);
      }
    }
    let probe_ecn = if super::planted_mistake() == 9 && self.packets.recovery.ecn_capable() {
      EcnCodepoint::Ect0
    } else {
      EcnCodepoint::NotEct
    };
    self.emit_datagram(
      now,
      kinds.get(..klen).unwrap_or(&[]),
      Some(probe_space),
      Why::Room,
      max_len,
      probe_ecn,
      out,
    )
  }

  fn emit_in_use(&mut self, now: Time, allows: u64, out: &mut [u8]) -> Option<Transmit> {
    let max_len = out
      .len()
      .min(usize::from(self.packets.size))
      .min(usize::try_from(allows).unwrap_or(usize::MAX));
    let base_why = if allows < INITIAL_DATAGRAM {
      Why::AckAlone
    } else {
      Why::Room
    };
    let ecn = if self.packets.recovery.ecn_capable() {
      EcnCodepoint::Ect0
    } else {
      EcnCodepoint::NotEct
    };
    let (kinds, count) = self.active_kinds();
    self.emit_datagram(
      now,
      kinds.get(..count).unwrap_or(&[]),
      None,
      base_why,
      max_len,
      ecn,
      out,
    )
  }

  #[allow(clippy::too_many_arguments)]
  fn emit_datagram(
    &mut self,
    now: Time,
    kinds: &[Option<PacketType>],
    probe_space: Option<Space>,
    base_why: Why,
    max_len: usize,
    ecn: EcnCodepoint,
    out: &mut [u8],
  ) -> Option<Transmit> {
    let path = *self.own.paths.path(Spot::InUse)?;
    let to = self.in_use_to();
    let from = self.our_first_id;
    let spin = self.spin.unwrap_or(false);
    let is_confirmed = self.state == Handshake::Confirmed;

    let mut drafts: [Option<Draft>; 4] = [None; 4];
    let mut draft_count = 0usize;
    let mut at = 0usize;
    let mut wants_whole = false;
    let mut built_probe_space = probe_space.is_none();

    self.packets.begin_datagram();

    for slot in kinds {
      let Some(kind) = *slot else {
        continue;
      };
      let why = if probe_space == Some(space_of(kind)) {
        Why::Probe
      } else {
        base_why
      };
      let must_pad = wants_whole || (Ro::IS_CLIENT && kind == PacketType::Initial);
      let token = if Ro::IS_CLIENT && kind == PacketType::Initial {
        self
          .token
          .as_slice()
          .get(..usize::from(self.token_len))
          .unwrap_or(&[])
      } else {
        &[]
      };
      let ask = Ask {
        kind,
        to,
        from,
        token,
        why,
        purpose: Purpose::Traffic,
        path_probe: false,
        is_confirmed,
        spin,
        must_pad,
      };
      let Some(budget) = out.get_mut(..max_len) else {
        break;
      };
      if let Some(draft) = self.packets.build(now, &ask, &mut self.own, budget, at) {
        if probe_space == Some(space_of(kind)) {
          built_probe_space = true;
        }
        if (Ro::IS_CLIENT && kind == PacketType::Initial)
          || (!Ro::IS_CLIENT && kind == PacketType::Initial && draft.asks)
          || draft.wants_whole
        {
          wants_whole = true;
        }
        at = draft.sealed_end();
        if let Some(dst) = drafts.get_mut(draft_count) {
          *dst = Some(draft);
          draft_count = draft_count.saturating_add(1);
        }
      } else if probe_space == Some(space_of(kind)) {
        // The requested probe space produced no packet; abort this probe attempt.
        return None;
      }
    }

    if draft_count == 0 || !built_probe_space {
      if draft_count == 0
        && probe_space.is_none()
        && base_why == Why::Room
        && !self.packets.was_held_back()
        && self
          .packets
          .recovery
          .in_flight()
          .saturating_add(u64::from(self.packets.size))
          <= self.packets.recovery.window()
      {
        self.packets.recovery.idle();
      }
      return None;
    }

    if wants_whole
      && at < INITIAL_DATAGRAM as usize
      && max_len >= INITIAL_DATAGRAM as usize
      && let Some(last) = drafts
        .get_mut(draft_count.saturating_sub(1))
        .and_then(Option::as_mut)
      && let Some(budget) = out.get_mut(..max_len)
    {
      self.packets.pad(last, INITIAL_DATAGRAM as usize, budget);
    }

    let mark_ecn = ecn != EcnCodepoint::NotEct;
    let mut sent_handshake = false;
    let mut any_asks = false;
    let mut first_one_rtt_pn: Option<u64> = None;
    let mut sealed_end = 0usize;

    for idx in 0..draft_count {
      let Some(draft) = drafts.get(idx).and_then(|d| *d) else {
        continue;
      };
      if super::planted_mistake() == 2
        && Ro::IS_CLIENT
        && draft.kind == PacketType::Initial
        && drafts
          .get(..draft_count)
          .unwrap_or(&[])
          .iter()
          .any(|d| d.is_some_and(|x| x.kind == PacketType::Handshake))
      {
        self.packets.end_level(PacketType::Initial, &mut self.own);
      }
      let Some(budget) = out.get_mut(..max_len) else {
        break;
      };
      match self
        .packets
        .seal(now, &draft, mark_ecn, &mut self.own, budget)
      {
        Ok(()) => {
          sealed_end = draft.sealed_end();
          any_asks |= draft.asks;
          if draft.kind == PacketType::Handshake {
            sent_handshake = true;
          }
          if draft.kind == PacketType::OneRtt && first_one_rtt_pn.is_none() {
            first_one_rtt_pn = Some(draft.number);
          }
        }
        Err(err) => {
          // Cancel pending items of any remaining unsealed drafts in this datagram.
          for rem in idx.saturating_add(1)..draft_count {
            if let Some(unsealed) = drafts.get(rem).and_then(|d| *d) {
              let back = Back {
                streams: &mut self.packets.streams,
                received: &mut self.packets.received,
                control: &mut self.own,
              };
              self
                .packets
                .recovery
                .cancel_pending(space_of(unsealed.kind), back);
            }
          }
          if err == TransportError::AeadLimitReached {
            self
              .own
              .end
              .stop(Reason::OursTransport { error: err, frame: 0 });
          } else {
            self.close_transport(now, err, 0);
          }
          return None;
        }
      }
    }

    self.own.paths.went(Spot::InUse, sealed_end);
    self.own.end.sent(now, any_asks);

    if Ro::IS_CLIENT {
      if self.first_one_rtt.is_none() && first_one_rtt_pn.is_some() {
        self.first_one_rtt = first_one_rtt_pn;
      }
      if sent_handshake && self.packets.levels.has(PacketType::Initial) {
        self.packets.end_level(PacketType::Initial, &mut self.own);
        self.clear_space_queues(Space::Initial);
        self.token.release();
        self.token_len = 0;
      }
    }

    Some(Transmit::new(path, sealed_end, None, ecn))
  }
}
