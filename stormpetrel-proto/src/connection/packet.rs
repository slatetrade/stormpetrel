//! Packet-level coordination over [`Levels`], [`Recovery`], [`Receipts`], and
//! [`Streams`]: parsing datagram cuts, opening packets, two-pass frame
//! validation and dispatch, recording arrivals, and discarding encryption levels.

use core::{ops::Range, time::Duration};
use std::alloc::{Allocator, Global};

use crate::{
  cid::ConnectionId,
  connection::item::{Back, Control, Item, Lent, Receipts, space_of},
  error::{NoMemory, TransportError},
  frame::{AckFrame, Frame, decode_payload},
  keys::{Crypto, levels::Levels, protect::Unopened},
  limits::Limits,
  packet::{PacketType, ProtectedPacket, decode_packet_for_version},
  received::{EcnCodepoint, Space},
  recovery::{INITIAL_DATAGRAM, Recovery},
  stream::{Needed, Streams, types::StreamId},
  time::Time,
  transport_params::DEFAULT_ACK_DELAY_EXPONENT,
  varint,
};

#[cfg(feature = "simulation")]
use crate::simulation::{Broken, Hasher, MARK_PACKET_NO_KEYS_KEPT};

/// Initial gap before the first skipped packet number in Application Data
/// (RFC 9000 §21.4).
pub(crate) const SKIP_FIRST: u64 = 64;

/// Header metadata for one frame-bearing QUIC packet cut from a UDP datagram.
/// Offsets count from the packet's own first octet.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct Cut {
  pub(crate) kind: PacketType,
  pub(crate) len: usize,
  pub(crate) number_at: usize,
  pub(crate) to: ConnectionId,
  pub(crate) from: Option<ConnectionId>,
  pub(crate) has_token: bool,
}

/// Classification of the next QUIC packet at the head of a UDP datagram slice.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum Next {
  /// A frame-bearing packet for our QUIC version with the fixed bit set.
  Packet(Cut),
  /// A Retry packet for our QUIC version of `0` octets.
  Retry(usize),
  /// A Version Negotiation packet of `0` octets.
  Versions(usize),
  /// A packet skipped by the connection (fixed bit clear or another version)
  /// of `0` octets.
  Passed(usize),
}

/// Result of attempting to remove header protection and open one packet in place.
#[derive(Debug, Clone, Eq, PartialEq)]
pub(crate) enum Opening {
  /// Packet opened cleanly and its packet number is new in its space.
  Open {
    number: u64,
    generation: u64,
    payload: Range<usize>,
  },
  /// Packet opened cleanly, but its packet number was already received.
  Again,
  /// Keys for this packet level are not available yet (or were discarded); the
  /// packet's QUIC fixed bit was left untouched so a kept datagram can retry it.
  NoKeys,
  /// Packet was too short or failed AEAD authentication and is silently dropped.
  Refused,
  /// Packet triggered a connection-fatal cryptographic or header violation.
  Broken(TransportError),
}

/// Summary of pass-1 frame validation produced by [`Packets::read`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct Reading {
  /// At least one ack-eliciting frame is present (RFC 9000 §13.2).
  pub(crate) asks: bool,
  /// At least one non-probing frame is present (RFC 9000 §9.1).
  pub(crate) moves: bool,
  /// At least one `CONNECTION_CLOSE` frame is present.
  pub(crate) closes: bool,
}

/// Failure during pass-1 frame validation and memory pre-reservation.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum Fault {
  /// Wire or level-allowance violation; `frame` is the offending frame type, or
  /// `0` if the frame could not be parsed.
  Error { error: TransportError, frame: u64 },
  /// Allocator refused memory needed to receive the packet's frames.
  NoMemory,
}

/// Metadata for an opened, validated packet delivered to [`Packets::act`] and
/// [`Packets::note`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct Arrived {
  /// Arrival timestamp of the packet (may precede `now` if buffered).
  pub(crate) at: Time,
  /// Current processing clock time.
  pub(crate) now: Time,
  /// Encryption level / packet kind.
  pub(crate) kind: PacketType,
  /// Decoded full packet number.
  pub(crate) number: u64,
  /// 1-RTT key generation that opened the packet (`0` for other levels).
  pub(crate) generation: u64,
  /// Whether the handshake is confirmed.
  pub(crate) is_confirmed: bool,
}

/// Priority override applied at the start of the next Application Data datagram
/// when a waiting retransmission or datagram could not fit beside an ACK.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(super) enum Front {
  Usual,
  Again,
  Datagram,
}

/// Packet-layer state combining encryption levels, loss recovery, received-packet
/// ACK trackers, and streams/datagrams.
pub(crate) struct Packets<C: Crypto, B: AsRef<[u8]>, A: Allocator = Global> {
  pub(super) levels: Levels<C>,
  pub(super) recovery: Recovery<Item, A>,
  pub(super) received: Receipts<A>,
  pub(super) streams: Streams<B, A>,
  pub(super) our_id_len: u8,
  pub(super) version: u32,
  pub(super) size: u16,
  pub(super) peer_ack_exponent: u8,
  pub(super) datagram_most: Option<u64>,
  pub(super) front: Front,
  pub(super) datagrams_first: bool,
  pub(super) held_back: bool,
  pub(super) skip_at: u64,
  pub(super) skip_step: u64,
  pub(super) pinged: Option<Time>,
  pub(super) pace: Option<Time>,
  #[cfg(feature = "simulation")]
  pub(super) marks: u128,
}

impl<C: Crypto, B: AsRef<[u8]>, A: Allocator + Clone> Packets<C, B, A> {
  /// Creates lazily growing packet-layer state backed by `alloc`.
  pub(crate) fn new_in(
    is_client: bool,
    limits: Limits,
    version: u32,
    our_id_len: u8,
    datagram_most: Option<u64>,
    alloc: A,
  ) -> Self {
    Self {
      levels: Levels::new(),
      recovery: Recovery::new_in(is_client, limits, alloc.clone()),
      received: Receipts::new_in(alloc.clone()),
      streams: Streams::new_in(is_client, limits, alloc),
      our_id_len,
      version,
      size: INITIAL_DATAGRAM as u16,
      peer_ack_exponent: DEFAULT_ACK_DELAY_EXPONENT,
      datagram_most,
      front: Front::Usual,
      datagrams_first: false,
      held_back: false,
      skip_at: u64::MAX,
      skip_step: SKIP_FIRST,
      pinged: None,
      pace: None,
      #[cfg(feature = "simulation")]
      marks: 0,
    }
  }

  /// Creates packet-layer state with all rings, pools, and early `Receipts`
  /// pre-reserved from `alloc`.
  pub(crate) fn with_reserved(
    is_client: bool,
    limits: Limits,
    version: u32,
    our_id_len: u8,
    datagram_most: Option<u64>,
    alloc: A,
  ) -> Result<Self, NoMemory> {
    let recovery = Recovery::with_reserved(is_client, limits, alloc.clone())?;
    let received = Receipts::with_reserved(alloc.clone())?;
    let streams = Streams::with_reserved(is_client, limits, alloc)?;
    Ok(Self {
      levels: Levels::new(),
      recovery,
      received,
      streams,
      our_id_len,
      version,
      size: INITIAL_DATAGRAM as u16,
      peer_ack_exponent: DEFAULT_ACK_DELAY_EXPONENT,
      datagram_most,
      front: Front::Usual,
      datagrams_first: false,
      held_back: false,
      skip_at: u64::MAX,
      skip_step: SKIP_FIRST,
      pinged: None,
      pace: None,
      #[cfg(feature = "simulation")]
      marks: 0,
    })
  }
}

impl<C: Crypto, B: AsRef<[u8]>, A: Allocator> Packets<C, B, A> {
  /// Updates the current maximum datagram payload size and informs recovery.
  pub(crate) fn set_size(&mut self, size: u16) {
    self.size = size;
    self.recovery.set_datagram(u64::from(size));
  }

  /// Schedules periodic packet-number skipping in Application Data starting
  /// `first` packets ahead of the current next packet number (`1..=SKIP_FIRST`).
  pub(crate) fn set_skip(&mut self, first: u8) {
    let step = u64::from(first.max(1)).min(SKIP_FIRST);
    self.skip_at = self
      .recovery
      .next_packet_number(Space::Data)
      .saturating_add(step);
    self.skip_step = SKIP_FIRST;
  }

  /// Updates the peer's `ack_delay_exponent` transport parameter (`0..=20`).
  #[inline]
  pub(crate) const fn set_peer_ack_exponent(&mut self, exp: u8) {
    self.peer_ack_exponent = if exp > 20 { 20 } else { exp };
  }

  /// Returns the pacer wakeup deadline recorded by the most recent throttled
  /// `build`, if any.
  #[inline]
  pub(crate) const fn pace(&self) -> Option<Time> {
    self.pace
  }

  /// Clears any stored pacer wakeup deadline.
  #[inline]
  pub(crate) const fn clear_pace(&mut self) {
    self.pace = None;
  }

  /// Resets the per-datagram held-back flag before asking levels for one datagram.
  #[inline]
  pub(crate) const fn begin_datagram(&mut self) {
    self.held_back = false;
  }

  /// Returns `true` if any level in the current datagram attempt had work
  /// waiting and was held back by congestion window, pacing, recovery rings,
  /// anti-amplification, or packet room.
  #[inline]
  pub(crate) const fn was_held_back(&self) -> bool {
    self.held_back
  }

  #[cfg(any(
    test,
    fuzzing,
    feature = "__bench",
    feature = "test-no-panic",
    feature = "__alloc_gate"
  ))]
  #[inline]
  pub(crate) const fn levels(&self) -> &Levels<C> {
    &self.levels
  }

  #[cfg(any(
    test,
    fuzzing,
    feature = "__bench",
    feature = "test-no-panic",
    feature = "__alloc_gate"
  ))]
  #[inline]
  pub(crate) const fn levels_mut(&mut self) -> &mut Levels<C> {
    &mut self.levels
  }

  #[cfg(any(
    test,
    fuzzing,
    feature = "__bench",
    feature = "test-no-panic",
    feature = "__alloc_gate"
  ))]
  #[inline]
  pub(crate) const fn recovery(&self) -> &Recovery<Item, A> {
    &self.recovery
  }

  #[cfg(any(
    test,
    fuzzing,
    feature = "__bench",
    feature = "test-no-panic",
    feature = "__alloc_gate"
  ))]
  #[inline]
  pub(crate) const fn recovery_mut(&mut self) -> &mut Recovery<Item, A> {
    &mut self.recovery
  }

  #[cfg(any(
    test,
    fuzzing,
    feature = "__bench",
    feature = "test-no-panic",
    feature = "__alloc_gate"
  ))]
  #[inline]
  pub(crate) const fn received(&self) -> &Receipts<A> {
    &self.received
  }

  #[cfg(any(
    test,
    fuzzing,
    feature = "__bench",
    feature = "test-no-panic",
    feature = "__alloc_gate"
  ))]
  #[inline]
  pub(crate) const fn received_mut(&mut self) -> &mut Receipts<A> {
    &mut self.received
  }

  #[cfg(any(
    test,
    fuzzing,
    feature = "__bench",
    feature = "test-no-panic",
    feature = "__alloc_gate"
  ))]
  #[inline]
  pub(crate) const fn streams(&self) -> &Streams<B, A> {
    &self.streams
  }

  #[cfg(any(
    test,
    fuzzing,
    feature = "__bench",
    feature = "test-no-panic",
    feature = "__alloc_gate"
  ))]
  #[inline]
  pub(crate) const fn streams_mut(&mut self) -> &mut Streams<B, A> {
    &mut self.streams
  }

  /// Cuts the next QUIC packet from the head of `rest`.
  ///
  /// Returns `None` if no decodable packet remains in `rest`.
  pub(crate) fn next(&self, rest: &[u8]) -> Option<Next> {
    let (len, pkt) =
      decode_packet_for_version(rest, usize::from(self.our_id_len), self.version).ok()?;
    if matches!(pkt, ProtectedPacket::VersionNegotiation(_)) {
      return Some(Next::Versions(len));
    }
    if !pkt.fixed_bit() {
      return Some(Next::Passed(len));
    }
    match pkt {
      ProtectedPacket::Initial(p) => {
        if p.version() != self.version {
          return Some(Next::Passed(len));
        }
        Some(Next::Packet(Cut {
          kind: PacketType::Initial,
          len,
          number_at: p.protected_offset(),
          to: p.dcid(),
          from: Some(p.scid()),
          has_token: !p.token().is_empty(),
        }))
      }
      ProtectedPacket::ZeroRtt(p) => {
        if p.version() != self.version {
          return Some(Next::Passed(len));
        }
        Some(Next::Packet(Cut {
          kind: PacketType::ZeroRtt,
          len,
          number_at: p.protected_offset(),
          to: p.dcid(),
          from: Some(p.scid()),
          has_token: false,
        }))
      }
      ProtectedPacket::Handshake(p) => {
        if p.version() != self.version {
          return Some(Next::Passed(len));
        }
        Some(Next::Packet(Cut {
          kind: PacketType::Handshake,
          len,
          number_at: p.protected_offset(),
          to: p.dcid(),
          from: Some(p.scid()),
          has_token: false,
        }))
      }
      ProtectedPacket::Short(p) => Some(Next::Packet(Cut {
        kind: PacketType::OneRtt,
        len,
        number_at: p.protected_offset(),
        to: p.dcid(),
        from: None,
        has_token: false,
      })),
      ProtectedPacket::Retry(p) => {
        if p.version() != self.version {
          Some(Next::Passed(len))
        } else {
          Some(Next::Retry(len))
        }
      }
      ProtectedPacket::VersionNegotiation(_) => Some(Next::Versions(len)),
      ProtectedPacket::UnknownVersion(_) => Some(Next::Passed(len)),
    }
  }

  /// Removes header protection and decrypts `packet` in place according to `cut`.
  ///
  /// Clears the QUIC fixed bit (`0x40`) in `packet[0]` for every outcome except
  /// [`Opening::NoKeys`], so a buffered coalesced datagram re-fed later skips
  /// packets already processed.
  pub(crate) fn open(&mut self, now: Time, cut: &Cut, packet: &mut [u8]) -> Opening {
    let space = space_of(cut.kind);
    let pto = self.recovery.probe_timeout();
    let largest = self.received.largest_seen(space);
    let res = self
      .levels
      .open(now, pto, cut.kind, cut.number_at, largest, packet);
    if res == Err(Unopened::NoKeys) {
      #[cfg(feature = "simulation")]
      {
        self.marks |= MARK_PACKET_NO_KEYS_KEPT;
      }
      return Opening::NoKeys;
    }
    if let Some(first) = packet.first_mut() {
      *first &= !0x40;
    }
    match res {
      Ok(opened) => {
        if !self.received.is_new(space, opened.number()) {
          return Opening::Again;
        }
        Opening::Open {
          number: opened.number(),
          generation: opened.generation(),
          payload: opened.payload(),
        }
      }
      Err(Unopened::TooShort | Unopened::Refused) => Opening::Refused,
      Err(Unopened::Broken(err)) => Opening::Broken(err),
      Err(Unopened::NoKeys) => Opening::NoKeys,
    }
  }

  /// Pass 1 over a decrypted `payload`: validates every frame's syntax and
  /// packet-type allowance (RFC 9000 §12.4 Table 3) and pre-reserves all memory
  /// needed by `Receipts` and `Streams` without mutating protocol state.
  pub(crate) fn read(&mut self, kind: PacketType, payload: &[u8]) -> Result<Reading, Fault> {
    let mut reading = Reading {
      asks: false,
      moves: false,
      closes: false,
    };
    let mut needed = Needed::default();
    let space = space_of(kind);

    let iter = match decode_payload(payload) {
      Ok(iter) => iter,
      Err(err) => {
        return Err(Fault::Error {
          error: err
            .to_transport()
            .unwrap_or(TransportError::ProtocolViolation),
          frame: 0,
        });
      }
    };

    for item in iter {
      let frame = match item {
        Ok(frame) => frame,
        Err(err) => {
          return Err(Fault::Error {
            error: err
              .to_transport()
              .unwrap_or(TransportError::FrameEncodingError),
            frame: 0,
          });
        }
      };
      if !frame.allowed_in(kind)
        || (kind == PacketType::ZeroRtt && matches!(frame, Frame::RetireConnectionId(_)))
      {
        return Err(Fault::Error {
          error: TransportError::ProtocolViolation,
          frame: frame_type_id(&frame),
        });
      }
      if frame.is_ack_eliciting() {
        reading.asks = true;
      }
      if !frame.is_probing() {
        reading.moves = true;
      }
      if matches!(frame, Frame::ConnectionClose(_)) {
        reading.closes = true;
      }

      match frame {
        Frame::Stream(f) => {
          if let Some(id) = StreamId::new(f.stream_id()) {
            self
              .streams
              .make_room(&mut needed, id, f.offset(), f.data().len())
              .map_err(|_| Fault::NoMemory)?;
          }
        }
        Frame::Crypto(f) => {
          self
            .streams
            .make_room_crypto(&mut needed, space, f.offset(), f.data().len())
            .map_err(|_| Fault::NoMemory)?;
        }
        Frame::ResetStream(f) => {
          if let Some(id) = StreamId::new(f.stream_id()) {
            self
              .streams
              .make_room_peer_stream(&mut needed, id)
              .map_err(|_| Fault::NoMemory)?;
          }
        }
        Frame::StopSending(f) => {
          if let Some(id) = StreamId::new(f.stream_id()) {
            self
              .streams
              .make_room_peer_stream(&mut needed, id)
              .map_err(|_| Fault::NoMemory)?;
          }
        }
        Frame::MaxStreamData(f) => {
          if let Some(id) = StreamId::new(f.stream_id()) {
            self
              .streams
              .make_room_peer_stream(&mut needed, id)
              .map_err(|_| Fault::NoMemory)?;
          }
        }
        Frame::StreamDataBlocked(f) => {
          if let Some(id) = StreamId::new(f.stream_id()) {
            self
              .streams
              .make_room_peer_stream(&mut needed, id)
              .map_err(|_| Fault::NoMemory)?;
          }
        }
        _ => {}
      }
    }

    if matches!(kind, PacketType::Initial | PacketType::Handshake) {
      self.received.ensure_early().map_err(|_| Fault::NoMemory)?;
    }

    Ok(reading)
  }

  /// Pass 2: applies one validated `frame` from `packet`.
  ///
  /// Returns `Ok(true)` if handled at the packet layer, or `Ok(false)` if the
  /// frame belongs to the connection layer (`NEW_TOKEN`, `NEW_CONNECTION_ID`,
  /// `RETIRE_CONNECTION_ID`, `PATH_CHALLENGE`, `PATH_RESPONSE`,
  /// `CONNECTION_CLOSE`, or `HANDSHAKE_DONE`).
  #[inline]
  pub(crate) fn act<K: Control>(
    &mut self,
    packet: &Arrived,
    frame: &Frame<'_>,
    control: &mut K,
    on: &mut impl FnMut(Lent<'_>) -> usize,
  ) -> Result<bool, TransportError> {
    match frame {
      Frame::Ack(ack) => {
        self.act_ack(packet, ack, control)?;
        Ok(true)
      }
      Frame::StopSending(f) => {
        self.streams.handle_stop_sending(f)?;
        Ok(true)
      }
      other => self.act_frame(packet, other, on),
    }
  }

  /// Applies a validated `ACK` frame from `packet` to recovery and 1-RTT key
  /// acknowledgement state.
  pub(crate) fn act_ack<K: Control>(
    &mut self,
    packet: &Arrived,
    ack: &AckFrame<'_>,
    control: &mut K,
  ) -> Result<(), TransportError> {
    let space = space_of(packet.kind);
    let delay = match packet.kind {
      PacketType::Initial | PacketType::Handshake => Duration::ZERO,
      PacketType::ZeroRtt | PacketType::OneRtt => {
        let shift = u32::from(self.peer_ack_exponent.min(20));
        let us = u128::from(ack.ack_delay())
          .checked_shl(shift)
          .unwrap_or(u128::MAX);
        duration_from_us(us)
      }
    };
    let back = Back {
      streams: &mut self.streams,
      received: &mut self.received,
      control,
    };
    self
      .recovery
      .handle_ack(packet.at, space, ack, delay, packet.is_confirmed, back)?;
    if packet.kind == PacketType::OneRtt {
      let pto = self.recovery.probe_timeout();
      if let Some(data) = self.levels.data() {
        data.acked(packet.now, pto, ack.largest_acked(), packet.generation)?;
      }
    }
    Ok(())
  }

  /// Applies a validated non-`ACK`, non-`STOP_SENDING` frame from `packet`.
  pub(crate) fn act_frame(
    &mut self,
    packet: &Arrived,
    frame: &Frame<'_>,
    on: &mut impl FnMut(Lent<'_>) -> usize,
  ) -> Result<bool, TransportError> {
    let space = space_of(packet.kind);
    match frame {
      Frame::Padding(_) | Frame::Ping | Frame::Ack(_) | Frame::StopSending(_) => Ok(true),
      Frame::Crypto(f) => {
        self.streams.receive_crypto(space, f, |piece| {
          let len = piece.octets.len();
          let _ = on(Lent::Crypto(piece));
          len
        })?;
        Ok(true)
      }
      Frame::Stream(f) => {
        self.streams.receive(f, |piece| on(Lent::Stream(piece)))?;
        Ok(true)
      }
      Frame::ResetStream(f) => {
        self.streams.handle_reset_stream(f)?;
        Ok(true)
      }
      Frame::MaxData(f) => {
        self.streams.handle_max_data(f);
        Ok(true)
      }
      Frame::MaxStreamData(f) => {
        self.streams.handle_max_stream_data(f)?;
        Ok(true)
      }
      Frame::MaxStreams(f) => {
        self.streams.handle_max_streams(f);
        Ok(true)
      }
      Frame::DataBlocked(f) => {
        self.streams.handle_data_blocked(f);
        Ok(true)
      }
      Frame::StreamDataBlocked(f) => {
        self.streams.handle_stream_data_blocked(f)?;
        Ok(true)
      }
      Frame::StreamsBlocked(f) => {
        self.streams.handle_streams_blocked(f);
        Ok(true)
      }
      Frame::Datagram(f) => {
        let data_len = f.data().len();
        let len_field = if f.has_length() {
          let data_u64 = u64::try_from(data_len).map_err(|_| TransportError::ProtocolViolation)?;
          varint::len_of(data_u64)
        } else {
          0
        };
        let wire_len = 1usize
          .checked_add(len_field)
          .and_then(|v| v.checked_add(data_len))
          .ok_or(TransportError::ProtocolViolation)?;
        if self
          .datagram_most
          .is_none_or(|most| (wire_len as u64) > most)
        {
          return Err(TransportError::ProtocolViolation);
        }
        let _ = on(Lent::Datagram(f.data()));
        Ok(true)
      }
      Frame::NewToken(_)
      | Frame::NewConnectionId(_)
      | Frame::RetireConnectionId(_)
      | Frame::PathChallenge(_)
      | Frame::PathResponse(_)
      | Frame::ConnectionClose(_)
      | Frame::HandshakeDone => Ok(false),
    }
  }

  /// Records `packet` as received in its packet number space after all frames
  /// have been validated and applied.
  #[inline]
  pub(crate) fn note(&mut self, packet: &Arrived, asks: bool, ecn: EcnCodepoint) {
    let _ = self
      .received
      .insert(space_of(packet.kind), packet.at, packet.number, asks, ecn);
  }

  /// Discards encryption level `kind` in the required order: `recovery` first,
  /// then `streams`, then `levels` (and releases the early `Receipts` block
  /// behind Handshake).
  pub(crate) fn end_level<K: Control>(&mut self, kind: PacketType, control: &mut K) {
    match kind {
      PacketType::Initial | PacketType::Handshake => {
        let space = space_of(kind);
        let back = Back {
          streams: &mut self.streams,
          received: &mut self.received,
          control,
        };
        self.recovery.discard(space, back);
        self.streams.discard(space);
        self.levels.forget(kind);
        if kind == PacketType::Initial {
          self.received.clear_initial();
        } else {
          self.received.release_early();
        }
      }
      PacketType::ZeroRtt => {
        self.levels.forget(PacketType::ZeroRtt);
      }
      PacketType::OneRtt => {}
    }
  }

  /// Verifies all internal invariants across levels, recovery, receipts, and streams.
  #[cfg(feature = "simulation")]
  pub(crate) fn check(&self) -> Result<(), Broken> {
    self.levels.check()?;
    self.recovery.check()?;
    self.received.check()?;
    self.streams.check()?;
    if self.peer_ack_exponent > 20 {
      return Err(Broken::new("packets: peer_ack_exponent exceeds 20"));
    }
    if self.size == 0 {
      return Err(Broken::new("packets: datagram size is zero"));
    }
    if self.skip_step == 0 {
      return Err(Broken::new("packets: skip_step is zero"));
    }
    Ok(())
  }

  /// Computes a deterministic digest of all packet-layer state excluding
  /// `levels` (which holds key-generation state checked separately).
  #[cfg(feature = "simulation")]
  pub(crate) fn digest_without_levels(&self) -> u64 {
    let mut h = Hasher::new();
    h.write_u64(self.recovery.digest());
    self.received.digest(&mut h);
    h.write_u64(self.streams.digest());
    h.write_u8(self.our_id_len);
    h.write_u32(self.version);
    h.write_u16(self.size);
    h.write_u8(self.peer_ack_exponent);
    h.write_opt_u64(self.datagram_most);
    h.write_u8(match self.front {
      Front::Usual => 0,
      Front::Again => 1,
      Front::Datagram => 2,
    });
    h.write_bool(self.datagrams_first);
    h.write_u64(self.skip_at);
    h.write_u64(self.skip_step);
    h.write_opt_time(self.pinged);
    h.write_opt_time(self.pace);
    h.finish()
  }

  /// Computes a deterministic digest of all packet-layer state including `levels`.
  #[cfg(feature = "simulation")]
  pub(crate) fn digest(&self) -> u64 {
    let mut h = Hasher::new();
    h.write_u64(self.levels.digest());
    h.write_u64(self.digest_without_levels());
    h.finish()
  }

  /// Returns rare-branch mark bits set since the previous call and clears them.
  #[cfg(feature = "simulation")]
  pub(crate) fn marks(&mut self) -> u128 {
    let own = core::mem::take(&mut self.marks);
    own
      | self.levels.marks()
      | self.recovery.marks()
      | self.received.marks()
      | self.streams.marks()
  }
}

/// Returns the wire frame type identifier for a decoded frame (RFC 9000 §19,
/// RFC 9221 §4).
#[inline]
pub(crate) const fn frame_type_id(frame: &Frame<'_>) -> u64 {
  match frame {
    Frame::Padding(_) => 0x00,
    Frame::Ping => 0x01,
    Frame::Ack(a) => {
      if a.ecn().is_some() {
        0x03
      } else {
        0x02
      }
    }
    Frame::ResetStream(_) => 0x04,
    Frame::StopSending(_) => 0x05,
    Frame::Crypto(_) => 0x06,
    Frame::NewToken(_) => 0x07,
    Frame::Stream(s) => {
      0x08
        | if s.offset() > 0 { 0x04 } else { 0 }
        | if s.has_length() { 0x02 } else { 0 }
        | if s.fin() { 0x01 } else { 0 }
    }
    Frame::MaxData(_) => 0x10,
    Frame::MaxStreamData(_) => 0x11,
    Frame::MaxStreams(m) => match m.dir() {
      crate::frame::StreamDir::Bidi => 0x12,
      crate::frame::StreamDir::Uni => 0x13,
    },
    Frame::DataBlocked(_) => 0x14,
    Frame::StreamDataBlocked(_) => 0x15,
    Frame::StreamsBlocked(m) => match m.dir() {
      crate::frame::StreamDir::Bidi => 0x16,
      crate::frame::StreamDir::Uni => 0x17,
    },
    Frame::NewConnectionId(_) => 0x18,
    Frame::RetireConnectionId(_) => 0x19,
    Frame::PathChallenge(_) => 0x1a,
    Frame::PathResponse(_) => 0x1b,
    Frame::ConnectionClose(c) => {
      if c.is_application() {
        0x1d
      } else {
        0x1c
      }
    }
    Frame::HandshakeDone => 0x1e,
    Frame::Datagram(d) => {
      if d.has_length() {
        0x31
      } else {
        0x30
      }
    }
  }
}

#[inline]
fn duration_from_us(us: u128) -> Duration {
  if let Ok(us_u64) = u64::try_from(us) {
    return Duration::from_micros(us_u64);
  }
  let secs_u128 = us.checked_div(1_000_000).unwrap_or(0);
  let sub_us = us.checked_rem(1_000_000).unwrap_or(0);
  match (u64::try_from(secs_u128), u64::try_from(sub_us)) {
    (Ok(secs), Ok(sub)) => Duration::from_secs(secs).saturating_add(Duration::from_micros(sub)),
    _ => Duration::MAX,
  }
}

#[cfg(test)]
#[path = "packet/tests/mod.rs"]
mod tests;
