//! Outbound packet assembly, padding, and sealing for [`Packets`].

use std::alloc::Allocator;

use crate::{
  cid::ConnectionId,
  connection::{
    item::{Back, Control, Item, space_of},
    packet::{Front, Packets},
  },
  error::TransportError,
  frame::Frame,
  keys::{Crypto, TAG_LEN, protect::Purpose},
  packet::{
    HP_SAMPLE_OFFSET, InitialHeader, LongHeader, LongHeaderKind, PacketType, ShortHeader,
    WrittenHeader,
  },
  packet_number,
  received::Space,
  recovery::{Room, Sent},
  time::Time,
};

#[cfg(feature = "simulation")]
use crate::simulation::{
  MARK_PACKET_ACK_ROOM_RECLAIMED, MARK_PACKET_FRONT_AGAIN, MARK_PACKET_FRONT_DATAGRAM,
  MARK_PACKET_PING_WITH_ACK,
};

/// Maximum octets reserved ahead of frames for an ACK when other frames wait
/// (32 ranges up to 8 octets each, leaving four fifths of a 1,200-octet packet).
pub(crate) const ACK_ROOM: usize = 256;

/// Minimum wire length overhead above our local CID length so a packet cannot
/// be confused with a stateless reset (RFC 9000 §10.3).
const MIN_PACKET_OVERHEAD: usize = 22;

/// Minimum long-header `Length` placeholder so the varint always occupies
/// exactly two octets (`64..=16_383`, RFC 9000 §16).
const TWO_BYTE_VARINT_MIN: usize = 64;

/// Maximum value representable in a two-octet QUIC varint (`2^14 - 1`).
const TWO_BYTE_VARINT_MAX: usize = 16_383;

/// Reason why [`Packets::build`] is assembling a packet.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum Why {
  /// Ordinary congestion-window and pacer-gated transmission.
  Room,
  /// Emit an ACK frame alone (not consuming congestion-window room).
  AckAlone,
  /// Emit an owed PTO probe (bypasses congestion window and pacer).
  Probe,
}

/// Parameters controlling one outbound packet assembled by [`Packets::build`]
/// or [`Packets::begin`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct Ask<'a> {
  pub(crate) kind: PacketType,
  pub(crate) to: ConnectionId,
  pub(crate) from: ConnectionId,
  /// Address-validation token (written in Initial headers only).
  pub(crate) token: &'a [u8],
  pub(crate) why: Why,
  pub(crate) purpose: Purpose,
  pub(crate) path_probe: bool,
  pub(crate) is_confirmed: bool,
  pub(crate) spin: bool,
  /// Caller will pad the enclosing datagram, so every packet inside it needs a
  /// tracked recovery slot.
  pub(crate) must_pad: bool,
}

/// An assembled, not-yet-sealed packet in a datagram buffer.
/// Offsets count from the datagram's first octet.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct Draft {
  pub(crate) kind: PacketType,
  pub(crate) purpose: Purpose,
  pub(crate) path_probe: bool,
  pub(crate) at: usize,
  pub(crate) header: WrittenHeader,
  pub(crate) end: usize,
  pub(crate) number: u64,
  pub(crate) asks: bool,
  pub(crate) has_place: bool,
  pub(crate) is_padded: bool,
  pub(crate) wants_whole: bool,
}

impl Draft {
  /// Returns the byte offset immediately after the AEAD tag once sealed.
  #[inline]
  pub(crate) const fn sealed_end(&self) -> usize {
    self.end.saturating_add(TAG_LEN)
  }

  /// Returns the total sealed length of this packet in octets.
  #[inline]
  pub(crate) const fn sealed_len(&self) -> usize {
    self.sealed_end().saturating_sub(self.at)
  }
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum PutOutcome {
  Written,
  NoRoom,
  ItemFull,
}

impl<C: Crypto, B: AsRef<[u8]>, A: Allocator> Packets<C, B, A> {
  /// Returns the payload capacity of an empty 1-RTT packet of `self.size`
  /// octets with a 4-octet packet number and destination CID `to`.
  #[inline]
  pub(crate) const fn empty_1rtt_payload_room(&self, to: ConnectionId) -> usize {
    let overhead = 5usize.saturating_add(to.len()).saturating_add(TAG_LEN);
    (self.size as usize).saturating_sub(overhead)
  }

  /// Computes the exclusive upper bound inside `out` where plaintext frames
  /// may end, reserving [`TAG_LEN`] for the AEAD tag and capping long-header
  /// `Length` at [`TWO_BYTE_VARINT_MAX`].
  #[inline]
  const fn payload_limit(draft: &Draft, out_len: usize) -> usize {
    let raw_limit = out_len.saturating_sub(TAG_LEN);
    if draft.kind.is_one_rtt() {
      raw_limit
    } else {
      let max_end = draft
        .at
        .saturating_add(draft.header.pn_offset())
        .saturating_add(TWO_BYTE_VARINT_MAX)
        .saturating_sub(TAG_LEN);
      if raw_limit < max_end {
        raw_limit
      } else {
        max_end
      }
    }
  }

  /// Returns `true` if any connection, stream, control, or datagram frame is
  /// waiting to be sent at `kind`.
  pub(crate) fn something_waits<K: Control>(&self, kind: PacketType, control: &K) -> bool {
    let space = space_of(kind);
    let is_zero_rtt = kind == PacketType::ZeroRtt;
    let is_one_rtt = kind == PacketType::OneRtt;
    (!is_zero_rtt && control.front(kind, usize::MAX).is_some())
      || self.streams.has_waiting(space)
      || self.streams.has_new(space)
      || (is_one_rtt && self.streams.has_control())
      || ((is_zero_rtt || is_one_rtt) && self.streams.has_datagrams())
  }

  /// Writes the packet header for `ask` into `out[at..]` and returns a [`Draft`]
  /// positioned at the start of the frame payload.
  ///
  /// Returns `None` without writing if `out[at..]` lacks room for the header,
  /// at least 4 octets from the packet-number offset (for header-protection
  /// sampling, RFC 9001 §5.4.2), and the 16-octet AEAD tag (plus the minimum
  /// `22 + our_id_len` short-header floor for 1-RTT).
  pub(crate) fn begin(&self, ask: &Ask<'_>, out: &mut [u8], at: usize) -> Option<Draft> {
    let dst = out.get_mut(at..)?;
    let avail = dst.len();
    let space = space_of(ask.kind);
    let number = self.recovery.next_packet_number(space);
    let largest_acked = self.recovery.largest_acked(space);
    let enc_pn = packet_number::encode(number, largest_acked).ok()?;
    let pn_len = enc_pn.byte_len();
    let min_short = MIN_PACKET_OVERHEAD.saturating_add(usize::from(self.our_id_len));

    let header = match ask.kind {
      PacketType::OneRtt => {
        let pn_offset = 1usize.saturating_add(ask.to.len());
        let min_hp = pn_offset
          .saturating_add(HP_SAMPLE_OFFSET)
          .saturating_add(TAG_LEN);
        if avail < min_hp.max(min_short) {
          return None;
        }
        ShortHeader::new(ask.to, ask.spin, false, enc_pn)
          .with_fixed_bit(true)
          .encode(dst)
          .ok()?
      }
      PacketType::Initial => {
        let tok_varint = crate::varint::len_of(u64::try_from(ask.token.len()).ok()?);
        let prefix = 7usize
          .checked_add(ask.to.len())?
          .checked_add(ask.from.len())?
          .checked_add(tok_varint)?
          .checked_add(ask.token.len())?;
        let pn_offset = prefix.checked_add(2)?;
        let min_hp = pn_offset
          .checked_add(HP_SAMPLE_OFFSET)?
          .checked_add(TAG_LEN)?;
        if avail < min_hp.max(min_short) {
          return None;
        }
        let wire_len = avail
          .saturating_sub(pn_offset)
          .clamp(TWO_BYTE_VARINT_MIN, TWO_BYTE_VARINT_MAX);
        let payload_len = wire_len.saturating_sub(pn_len);
        InitialHeader::new(ask.to, ask.from, ask.token, payload_len, enc_pn)
          .with_version(self.version)
          .with_fixed_bit(true)
          .encode(dst)
          .ok()?
      }
      PacketType::ZeroRtt | PacketType::Handshake => {
        let prefix = 7usize.checked_add(ask.to.len())?.checked_add(ask.from.len())?;
        let pn_offset = prefix.checked_add(2)?;
        let min_hp = pn_offset
          .checked_add(HP_SAMPLE_OFFSET)?
          .checked_add(TAG_LEN)?;
        if avail < min_hp.max(min_short) {
          return None;
        }
        let wire_len = avail
          .saturating_sub(pn_offset)
          .clamp(TWO_BYTE_VARINT_MIN, TWO_BYTE_VARINT_MAX);
        let payload_len = wire_len.saturating_sub(pn_len);
        let lh_kind = if ask.kind == PacketType::ZeroRtt {
          LongHeaderKind::ZeroRtt
        } else {
          LongHeaderKind::Handshake
        };
        LongHeader::new(lh_kind, ask.to, ask.from, payload_len, enc_pn)
          .with_version(self.version)
          .with_fixed_bit(true)
          .encode(dst)
          .ok()?
      }
    };

    let end = at.checked_add(header.len())?;
    Some(Draft {
      kind: ask.kind,
      purpose: ask.purpose,
      path_probe: ask.path_probe,
      at,
      header,
      end,
      number,
      asks: false,
      has_place: false,
      is_padded: false,
      wants_whole: false,
    })
  }

  fn put_within(
    &mut self,
    draft: &mut Draft,
    item: Item,
    frame: &Frame<'_>,
    limit: usize,
    out: &mut [u8],
  ) -> PutOutcome {
    let rem = limit.saturating_sub(draft.end);
    let Ok(need) = frame.encoded_len() else {
      return PutOutcome::NoRoom;
    };
    if need > rem {
      return PutOutcome::NoRoom;
    }
    if !matches!(item, Item::None) && !self.recovery.item(space_of(draft.kind), item) {
      return PutOutcome::ItemFull;
    }
    let Some(dst) = out.get_mut(draft.end..draft.end.saturating_add(need)) else {
      return PutOutcome::NoRoom;
    };
    let Ok(written) = frame.encode(dst) else {
      return PutOutcome::NoRoom;
    };
    draft.end = draft.end.saturating_add(written);
    if frame.is_ack_eliciting() {
      draft.asks = true;
    }
    if matches!(frame, Frame::PathChallenge(_) | Frame::PathResponse(_)) {
      draft.wants_whole = true;
    }
    if matches!(frame, Frame::Padding(_)) {
      draft.is_padded = true;
    }
    PutOutcome::Written
  }

  /// Appends one `frame` (with optional recovery tracking `item`) to `draft` in `out`.
  ///
  /// Returns `false` without mutating `draft` or `out` if the frame does not fit
  /// or if recovery has no slot for `item`.
  pub(crate) fn put(
    &mut self,
    draft: &mut Draft,
    item: Item,
    frame: &Frame<'_>,
    out: &mut [u8],
  ) -> bool {
    let limit = Self::payload_limit(draft, out.len());
    self.put_within(draft, item, frame, limit, out) == PutOutcome::Written
  }

  /// Pads `draft` so the datagram ends at `to` octets (inclusive of the AEAD tag).
  ///
  /// In Application Data, if `draft` has a tracked recovery place and is not yet
  /// ack-eliciting, emits a `PING` frame before the `PADDING` so the peer
  /// acknowledges the in-flight padded packet.
  pub(crate) fn pad(&self, draft: &mut Draft, to: usize, out: &mut [u8]) {
    let cap = Self::payload_limit(draft, out.len());
    let target_end = to.min(out.len()).saturating_sub(TAG_LEN).min(cap);
    if draft.end >= target_end {
      return;
    }
    if space_of(draft.kind) == Space::Data && draft.has_place && !draft.asks {
      if let Some(slot) = out.get_mut(draft.end) {
        *slot = 0x01; // PING
        draft.end = draft.end.saturating_add(1);
        draft.asks = true;
      }
      if draft.end >= target_end {
        return;
      }
    }
    if let Some(pad_slice) = out.get_mut(draft.end..target_end) {
      pad_slice.fill(0x00);
      draft.end = target_end;
      draft.is_padded = true;
    }
  }

  /// Finalizes long-header `Length`, seals `draft` in place inside `out`, and
  /// records the transmitted packet with recovery (plus periodic Data packet
  /// number skipping).
  ///
  /// On seal refusal, cancels every pending recovery item in `draft`'s space.
  pub(crate) fn seal<K: Control>(
    &mut self,
    now: Time,
    draft: &Draft,
    ecn: bool,
    control: &mut K,
    out: &mut [u8],
  ) -> Result<(), TransportError> {
    let space = space_of(draft.kind);
    let pkt_end = draft.sealed_end();
    let Some(packet) = out.get_mut(draft.at..pkt_end) else {
      let back = Back {
        streams: &mut self.streams,
        received: &mut self.received,
        control,
      };
      self.recovery.cancel_pending(space, back);
      return Err(TransportError::InternalError);
    };

    if !draft.kind.is_one_rtt() {
      let wire_len = packet.len().saturating_sub(draft.header.pn_offset());
      let len_pos = draft.header.pn_offset().saturating_sub(2);
      let Ok(wire_u16) = u16::try_from(wire_len) else {
        let back = Back {
          streams: &mut self.streams,
          received: &mut self.received,
          control,
        };
        self.recovery.cancel_pending(space, back);
        return Err(TransportError::InternalError);
      };
      if wire_len > TWO_BYTE_VARINT_MAX {
        let back = Back {
          streams: &mut self.streams,
          received: &mut self.received,
          control,
        };
        self.recovery.cancel_pending(space, back);
        return Err(TransportError::InternalError);
      }
      if let Some(len_field) = packet.get_mut(len_pos..draft.header.pn_offset())
        && let Some(bytes) = len_field.first_chunk_mut::<2>()
      {
        *bytes = (wire_u16 | 0x4000).to_be_bytes();
      }
    }

    if let Err(err) = self
      .levels
      .seal(now, draft.kind, draft.purpose, draft.number, &draft.header, packet)
    {
      let back = Back {
        streams: &mut self.streams,
        received: &mut self.received,
        control,
      };
      self.recovery.cancel_pending(space, back);
      return Err(err);
    }

    let (eliciting, padded) = if draft.purpose == Purpose::Close {
      (false, false)
    } else {
      (draft.asks, draft.is_padded)
    };
    let size = u16::try_from(packet.len()).unwrap_or(u16::MAX);
    let _ = self.recovery.sent(
      now,
      space,
      Sent {
        size,
        eliciting,
        padded,
        ecn,
        path_probe: draft.path_probe,
      },
    );

    if space == Space::Data
      && self.skip_at < u64::MAX
      && self.recovery.next_packet_number(Space::Data) >= self.skip_at
    {
      let _ = self.recovery.skip_next(Space::Data);
      self.skip_at = self.skip_at.saturating_add(self.skip_step);
      self.skip_step = self.skip_step.saturating_mul(2);
    }
    Ok(())
  }

  /// Writes Step 4 frames (`control`, `streams.write_control`, `write_again`,
  /// and alternating `write_datagram` / `write_new`) up to `frame_limit`.
  #[allow(clippy::too_many_arguments)]
  fn write_step4<K: Control>(
    &mut self,
    draft: &mut Draft,
    ask: &Ask<'_>,
    control: &mut K,
    out: &mut [u8],
    frame_limit: usize,
    max_empty_pkt: usize,
    wrote_again: &mut bool,
    wrote_datagram: &mut bool,
    both_waited: &mut bool,
  ) {
    let space = space_of(ask.kind);
    let is_zero_rtt = ask.kind == PacketType::ZeroRtt;
    let is_one_rtt = ask.kind == PacketType::OneRtt;
    let mut item_full = false;

    if !is_zero_rtt {
      loop {
        let rem = frame_limit.saturating_sub(draft.end);
        let Some((item, frame)) = control.front(ask.kind, rem) else {
          break;
        };
        match self.put_within(draft, item, &frame, frame_limit, out) {
          PutOutcome::Written => control.written(ask.kind),
          PutOutcome::NoRoom => break,
          PutOutcome::ItemFull => {
            item_full = true;
            break;
          }
        }
      }
    }

    if is_one_rtt && !item_full {
      let dst = out.get_mut(draft.end..frame_limit).unwrap_or(&mut []);
      let n = self.streams.write_control(dst, |i| {
        let ok = self.recovery.item(space, Item::Stream(i));
        if !ok {
          item_full = true;
        }
        ok
      });
      if n > 0 {
        draft.end = draft.end.saturating_add(n);
        draft.asks = true;
      }
    }

    if !item_full {
      let dst = out.get_mut(draft.end..frame_limit).unwrap_or(&mut []);
      let n = self.streams.write_again(space, dst, |i| {
        let ok = self.recovery.item(space, Item::Stream(i));
        if !ok {
          item_full = true;
        }
        ok
      });
      if n > 0 {
        draft.end = draft.end.saturating_add(n);
        draft.asks = true;
        *wrote_again = true;
      }
    }

    let allow_dgram = is_zero_rtt || is_one_rtt;
    if allow_dgram && self.streams.has_datagrams() && self.streams.has_new(space) {
      *both_waited = true;
    }

    if allow_dgram && self.datagrams_first {
      let dst = out.get_mut(draft.end..frame_limit).unwrap_or(&mut []);
      let n = self.streams.write_datagram(dst, max_empty_pkt);
      if n > 0 {
        draft.end = draft.end.saturating_add(n);
        draft.asks = true;
        *wrote_datagram = true;
      }
      if !item_full {
        let dst = out.get_mut(draft.end..frame_limit).unwrap_or(&mut []);
        let n = self.streams.write_new(space, dst, |i| {
          let ok = self.recovery.item(space, Item::Stream(i));
          if !ok {
            item_full = true;
          }
          ok
        });
        if n > 0 {
          draft.end = draft.end.saturating_add(n);
          draft.asks = true;
        }
      }
    } else {
      if !item_full {
        let dst = out.get_mut(draft.end..frame_limit).unwrap_or(&mut []);
        let n = self.streams.write_new(space, dst, |i| {
          let ok = self.recovery.item(space, Item::Stream(i));
          if !ok {
            item_full = true;
          }
          ok
        });
        if n > 0 {
          draft.end = draft.end.saturating_add(n);
          draft.asks = true;
        }
      }
      if allow_dgram {
        let dst = out.get_mut(draft.end..frame_limit).unwrap_or(&mut []);
        let n = self.streams.write_datagram(dst, max_empty_pkt);
        if n > 0 {
          draft.end = draft.end.saturating_add(n);
          draft.asks = true;
          *wrote_datagram = true;
        }
      }
    }
  }

  /// Builds the next outbound packet in `out[at..]` following the eight-step
  /// packet assembly order.
  ///
  /// Returns `None` when nothing can or should be written at `at`.
  pub(crate) fn build<K: Control>(
    &mut self,
    now: Time,
    ask: &Ask<'_>,
    control: &mut K,
    out: &mut [u8],
    at: usize,
  ) -> Option<Draft> {
    let space = space_of(ask.kind);
    let is_zero_rtt = ask.kind == PacketType::ZeroRtt;
    let is_one_rtt = ask.kind == PacketType::OneRtt;
    let waits_before = self.something_waits(ask.kind, control);
    let ack_due = !is_zero_rtt && self.received.should_ack(space, now);
    let ack_rides = !is_zero_rtt && self.received.rides(space);
    let want_ack = ack_due || ack_rides;

    // Step 1: determine whether this packet has a tracked recovery place.
    let ping_with_ack_due = ack_due
      && self.received.open_ranges(space) > 1
      && self
        .pinged
        .is_none_or(|last| now.since(last) >= self.recovery.rtt());
    let mut has_place = match ask.why {
      Why::Probe => {
        let back = Back {
          streams: &mut self.streams,
          received: &mut self.received,
          control,
        };
        if !self.recovery.probe(space, waits_before, back) {
          self.held_back = true;
          return None;
        }
        true
      }
      Why::Room => {
        if !waits_before && !ack_due {
          if super::planted_mistake() == 11
            && self
              .recovery
              .in_flight()
              .saturating_add(u64::from(self.size))
              <= self.recovery.window()
          {
            self.recovery.idle();
          }
          return None;
        }
        if !waits_before && !ping_with_ack_due {
          false
        } else {
          let r = match self.recovery.room(now, space, ask.is_confirmed) {
            Room::Full => {
              let back = Back {
                streams: &mut self.streams,
                received: &mut self.received,
                control,
              };
              if self.recovery.give_way(space, back) {
                self.recovery.room(now, space, ask.is_confirmed)
              } else {
                Room::Full
              }
            }
            other => other,
          };
          match r {
            Room::Octets(_) => {
              self.pace = None;
              true
            }
            Room::Pace(until) => {
              if waits_before {
                self.pace = Some(until);
                self.held_back = true;
              }
              false
            }
            Room::Window | Room::Full => {
              if waits_before {
                self.held_back = true;
              }
              false
            }
          }
        }
      }
      Why::AckAlone => {
        if waits_before {
          self.held_back = true;
        }
        false
      }
    };

    let mut ack_only_forced = false;
    if !has_place && ask.must_pad && ack_due {
      let back = Back {
        streams: &mut self.streams,
        received: &mut self.received,
        control,
      };
      if !self.recovery.probe(space, true, back) {
        self.held_back = true;
        return None;
      }
      has_place = true;
      ack_only_forced = true;
    }

    if !has_place && !ack_due {
      return None;
    }

    // Step 2: write header.
    let Some(mut draft) = self.begin(ask, out, at) else {
      if waits_before || ack_due {
        self.held_back = true;
      }
      return None;
    };
    draft.has_place = has_place;
    let frame_start = draft.end;
    let payload_limit = Self::payload_limit(&draft, out.len());
    let max_empty_pkt = self.empty_1rtt_payload_room(ask.to);

    let mut wrote_again = false;
    let mut wrote_datagram = false;
    let mut both_waited = false;

    // Front priority override at the start of a Data datagram (`at == 0`) so
    // an ACK never permanently starves a large retransmission or datagram.
    if space == Space::Data && has_place && !ack_only_forced && at == 0 {
      match self.front {
        Front::Again => {
          let dst = out.get_mut(draft.end..payload_limit).unwrap_or(&mut []);
          let n = self
            .streams
            .write_again(Space::Data, dst, |i| self.recovery.item(Space::Data, Item::Stream(i)));
          if n > 0 {
            draft.end = draft.end.saturating_add(n);
            draft.asks = true;
            wrote_again = true;
            #[cfg(feature = "simulation")]
            {
              self.marks |= MARK_PACKET_FRONT_AGAIN;
            }
          }
        }
        Front::Datagram => {
          let dst = out.get_mut(draft.end..payload_limit).unwrap_or(&mut []);
          let n = self.streams.write_datagram(dst, max_empty_pkt);
          if n > 0 {
            draft.end = draft.end.saturating_add(n);
            draft.asks = true;
            wrote_datagram = true;
            #[cfg(feature = "simulation")]
            {
              self.marks |= MARK_PACKET_FRONT_DATAGRAM;
            }
          }
        }
        Front::Usual => {}
      }
    }

    // Step 3: reserve room for the ACK (written last in Step 6).
    let rem_now = payload_limit.saturating_sub(draft.end);
    let ack_reserve = if want_ack {
      let r = if waits_before && !ack_only_forced {
        ACK_ROOM.min(rem_now)
      } else {
        rem_now
      };
      self.received.encoded_len(space, now, r)
    } else {
      0
    };
    let mut frame_limit = payload_limit.saturating_sub(ack_reserve);

    // Step 4: write frames when this packet has a tracked place.
    if has_place && !ack_only_forced {
      self.write_step4(
        &mut draft,
        ask,
        control,
        out,
        frame_limit,
        max_empty_pkt,
        &mut wrote_again,
        &mut wrote_datagram,
        &mut both_waited,
      );
      if draft.end == frame_start && !ack_due && ack_reserve > 0 {
        #[cfg(feature = "simulation")]
        {
          self.marks |= MARK_PACKET_ACK_ROOM_RECLAIMED;
        }
        frame_limit = payload_limit;
        self.write_step4(
          &mut draft,
          ask,
          control,
          out,
          frame_limit,
          max_empty_pkt,
          &mut wrote_again,
          &mut wrote_datagram,
          &mut both_waited,
        );
      }
    }

    // Step 5: PING without an item for probes or periodic ACK-pruning in multi-range spaces.
    if ask.why == Why::Probe && !draft.asks {
      if draft.end < payload_limit
        && let Some(slot) = out.get_mut(draft.end)
      {
        *slot = 0x01; // PING
        draft.end = draft.end.saturating_add(1);
        draft.asks = true;
      }
    } else if ack_due
      && has_place
      && !ack_only_forced
      && !draft.asks
      && self.received.open_ranges(space) > 1
      && self
        .pinged
        .is_none_or(|last| now.since(last) >= self.recovery.rtt())
    {
      let rem_after_ping = payload_limit.saturating_sub(draft.end.saturating_add(1));
      if draft.end < payload_limit
        && self.received.encoded_len(space, now, rem_after_ping) > 0
        && let Some(slot) = out.get_mut(draft.end)
      {
        *slot = 0x01; // PING
        draft.end = draft.end.saturating_add(1);
        draft.asks = true;
        self.pinged = Some(now);
        #[cfg(feature = "simulation")]
        {
          self.marks |= MARK_PACKET_PING_WITH_ACK;
        }
      }
    }

    // Step 6: write the ACK frame if other frames stand or an ACK is due.
    if want_ack && (draft.end > frame_start || ack_due) {
      let ack_room = payload_limit.saturating_sub(draft.end);
      let ack_alone_1rtt = is_one_rtt && draft.end == frame_start;
      let pn_len = draft.header.len().saturating_sub(draft.header.pn_offset());
      let least = if ack_alone_1rtt {
        5usize
          .saturating_add(usize::from(self.our_id_len))
          .saturating_sub(ask.to.len())
          .saturating_sub(pn_len)
      } else {
        0
      };
      let dst = out.get_mut(draft.end..payload_limit).unwrap_or(&mut []);
      if let Some((written, largest)) = self.received.write(space, now, ack_room, least, dst) {
        draft.end = draft.end.saturating_add(written);
        if draft.asks {
          let _ = self.recovery.item(space, Item::Ack { space, largest });
        }
      }
    }

    // Step 7: if no frame stood, record whether work still waits for this level
    // so the connection decides application idleness across all active levels.
    if draft.end == frame_start {
      if self.something_waits(ask.kind, control) {
        self.held_back = true;
      }
      return None;
    }

    // Step 8: pad packets with a tracked place to minimum stateless-reset and HP
    // sample length (never padding an ACK alone in Application Data).
    if draft.has_place && !(space == Space::Data && !draft.asks) {
      let min_hp_end = draft
        .at
        .saturating_add(draft.header.pn_offset())
        .saturating_add(HP_SAMPLE_OFFSET);
      let min_total_end = draft
        .at
        .saturating_add(MIN_PACKET_OVERHEAD.saturating_add(usize::from(self.our_id_len)))
        .saturating_sub(TAG_LEN);
      let need_end = min_hp_end.max(min_total_end);
      if draft.end < need_end
        && need_end <= payload_limit
        && let Some(pad_slice) = out.get_mut(draft.end..need_end)
      {
        pad_slice.fill(0x00);
        draft.end = need_end;
        draft.is_padded = true;
      }
    }

    if both_waited {
      self.datagrams_first = !self.datagrams_first;
    }
    if space == Space::Data && draft.has_place && !ack_only_forced {
      if self.streams.has_waiting(Space::Data) && !wrote_again {
        self.front = Front::Again;
      } else if self.streams.has_datagrams() && !wrote_datagram {
        self.front = Front::Datagram;
      } else {
        self.front = Front::Usual;
      }
    }

    Some(draft)
  }
}
