//! Shared packet-layer item vocabulary, received-packet block management,
//! control-frame hook trait, and borrowed delivery payload enum.

use std::alloc::{Allocator, Global};

use crate::{
  block::Block,
  error::NoMemory,
  frame::Frame,
  limits::MAX_ITEM_BYTES,
  packet::PacketType,
  received::{EcnCodepoint, Received, Space},
  recovery::{Fate, Settle, Settled},
  stream::{
    Streams,
    types::{CryptoPiece, Item as StreamItem, Piece},
  },
  time::Time,
};

#[cfg(feature = "simulation")]
use crate::simulation::{Broken, Hasher};

/// Maps a QUIC packet type to its packet number space (RFC 9000 §12.3).
#[inline]
pub(crate) const fn space_of(kind: PacketType) -> Space {
  match kind {
    PacketType::Initial => Space::Initial,
    PacketType::Handshake => Space::Handshake,
    PacketType::ZeroRtt | PacketType::OneRtt => Space::Data,
  }
}

/// Tracking handle for one frame or payload piece carried in a sent packet,
/// stored by [`Recovery`](crate::recovery::Recovery) and returned on settlement.
#[derive(Debug, Default, Copy, Clone, Eq, PartialEq)]
pub(crate) enum Item {
  /// No tracked item.
  #[default]
  None,
  /// Stream, `CRYPTO`, or stream-layer flow-control item.
  Stream(StreamItem),
  /// An `ACK` frame carrying `largest` in `space`.
  Ack { space: Space, largest: u64 },
  /// A `HANDSHAKE_DONE` frame.
  HandshakeDone,
  /// A `NEW_TOKEN` frame.
  Token,
  /// A `NEW_CONNECTION_ID` frame for sequence number `0`.
  NewId(u64),
  /// A `RETIRE_CONNECTION_ID` frame for sequence number `0`.
  RetireId(u64),
  /// An application-requested `PING` frame with caller tag `0`.
  Ping(u32),
}

const _: () = assert!(size_of::<Item>() <= MAX_ITEM_BYTES);
const _: () = assert!(size_of::<Item>() == 16);

/// Connection-level control frame source and settlement sink used by
/// [`Packets`](super::packet::Packets).
pub(crate) trait Control {
  /// Returns the connection's next frame for a packet of `kind` if it fits in
  /// `room` octets, together with its tracking item. Does not mutate state.
  fn front(&self, kind: PacketType, room: usize) -> Option<(Item, Frame<'_>)>;

  /// Marks the frame just returned by [`front`](Self::front) as written into
  /// the packet.
  fn written(&mut self, kind: PacketType);

  /// Delivers settlement of a connection-owned item (never [`Item::None`],
  /// [`Item::Stream`], or [`Item::Ack`]).
  fn settled(&mut self, item: Item, fate: Fate);

  /// Delivers the final outcome of a resolved packet after all of its items.
  fn packet(&mut self, packet: Settled);
}

/// Borrowed inbound data surfaced to the caller during packet processing.
///
/// The callback return value (number of octets consumed) applies only to
/// [`Lent::Stream`]; [`Lent::Crypto`] is always consumed in full.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum Lent<'a> {
  /// Contiguous inbound stream payload slice.
  Stream(Piece<'a>),
  /// Contiguous inbound `CRYPTO` payload slice.
  Crypto(CryptoPiece<'a>),
  /// Inbound `DATAGRAM` payload (RFC 9221).
  Datagram(&'a [u8]),
  /// Inbound `NEW_TOKEN` token octets (RFC 9000 §19.7).
  Token(&'a [u8]),
  /// Peer `CONNECTION_CLOSE` reason phrase octets (RFC 9000 §19.19).
  Reason(&'a [u8]),
}

/// Per-space received-packet trackers.
///
/// Initial and Handshake trackers (1,296 octets together) live in an on-demand
/// two-element [`Block`] allocated on the first Initial or Handshake packet and
/// released once Handshake ends.
pub(crate) struct Receipts<A: Allocator = Global> {
  data: Received,
  early: Block<Received, A>,
}

impl<A: Allocator> Receipts<A> {
  /// Creates trackers with only the Application Data tracker inline and no
  /// allocation for Initial or Handshake yet.
  #[inline]
  pub(crate) fn new_in(alloc: A) -> Self {
    Self {
      data: Received::new(Space::Data),
      early: Block::new_in(2, alloc),
    }
  }

  /// Pre-allocates the two-element Initial/Handshake block immediately.
  pub(crate) fn with_reserved(alloc: A) -> Result<Self, NoMemory> {
    let mut early = Block::new_in(2, alloc);
    early.take_all()?;
    if let Some(hs) = early.as_mut().get_mut(1) {
      *hs = Received::new(Space::Handshake);
    }
    Ok(Self {
      data: Received::new(Space::Data),
      early,
    })
  }

  /// Ensures the Initial/Handshake block is allocated and initialized.
  pub(crate) fn ensure_early(&mut self) -> Result<(), NoMemory> {
    if self.early.len() >= 2 {
      return Ok(());
    }
    self.early.ensure(2)?;
    if let Some(init) = self.early.as_mut().get_mut(0) {
      *init = Received::new(Space::Initial);
    }
    if let Some(hs) = self.early.as_mut().get_mut(1) {
      *hs = Received::new(Space::Handshake);
    }
    Ok(())
  }

  /// Clears Initial tracking state when Initial keys are discarded.
  #[inline]
  pub(crate) fn clear_initial(&mut self) {
    if let Some(init) = self.early.as_mut().get_mut(0) {
      *init = Received::new(Space::Initial);
    }
  }

  /// Clears Initial and Handshake trackers and releases their backing block
  /// (unless pre-reserved).
  #[inline]
  pub(crate) fn release_early(&mut self) {
    if let Some(init) = self.early.as_mut().get_mut(0) {
      *init = Received::new(Space::Initial);
    }
    if let Some(hs) = self.early.as_mut().get_mut(1) {
      *hs = Received::new(Space::Handshake);
    }
    self.early.release();
  }

  /// Returns a shared reference to the tracker for `space`, if present.
  #[inline]
  pub(crate) fn get(&self, space: Space) -> Option<&Received> {
    match space {
      Space::Initial => self.early.as_slice().first(),
      Space::Handshake => self.early.as_slice().get(1),
      Space::Data => Some(&self.data),
    }
  }

  /// Returns a mutable reference to the tracker for `space`, if present.
  #[inline]
  pub(crate) fn get_mut(&mut self, space: Space) -> Option<&mut Received> {
    match space {
      Space::Initial => self.early.as_mut().first_mut(),
      Space::Handshake => self.early.as_mut().get_mut(1),
      Space::Data => Some(&mut self.data),
    }
  }

  /// Returns a mutable reference to the Application Data tracker.
  #[inline]
  pub(crate) const fn data_mut(&mut self) -> &mut Received {
    &mut self.data
  }

  /// Returns the largest packet number seen in `space`, or `None` if absent or empty.
  #[inline]
  pub(crate) fn largest_seen(&self, space: Space) -> Option<u64> {
    self.get(space).and_then(Received::largest_seen)
  }

  /// Returns `true` if `number` has not been received in `space` yet.
  #[inline]
  pub(crate) fn is_new(&self, space: Space, number: u64) -> bool {
    self.get(space).is_none_or(|rx| rx.is_new(number))
  }

  /// Records a received packet in `space` (no-op if its early block was never allocated).
  #[inline]
  pub(crate) fn insert(&mut self, space: Space, now: Time, number: u64, eliciting: bool, ecn: EcnCodepoint) -> bool {
    self
      .get_mut(space)
      .is_some_and(|rx| rx.insert(now, number, eliciting, ecn))
  }

  /// Returns `true` if an ACK frame is currently due in `space` at `now`.
  #[inline]
  pub(crate) fn should_ack(&self, space: Space, now: Time) -> bool {
    self.get(space).is_some_and(|rx| rx.should_ack(now))
  }

  /// Returns `true` if an ACK frame should ride along on an outgoing packet in `space`.
  #[inline]
  pub(crate) fn rides(&self, space: Space) -> bool {
    self.get(space).is_some_and(Received::rides)
  }

  /// Returns the delayed-ACK timer deadline for `space`, if armed.
  #[inline]
  pub(crate) fn ack_deadline(&self, space: Space) -> Option<Time> {
    self.get(space).and_then(Received::ack_deadline)
  }

  /// Returns the number of open (unsettled) received ranges in `space`.
  #[inline]
  pub(crate) fn open_ranges(&self, space: Space) -> usize {
    self.get(space).map_or(0, Received::open_ranges)
  }

  /// Returns the exact ACK length `write(space, now, room, 0, ..)` would emit.
  #[inline]
  pub(crate) fn encoded_len(&self, space: Space, now: Time, room: usize) -> usize {
    self.get(space).map_or(0, |rx| rx.encoded_len(now, room))
  }

  /// Writes an ACK frame for `space` into `out` with at least `least` octets.
  #[inline]
  pub(crate) fn write(
    &mut self,
    space: Space,
    now: Time,
    room: usize,
    least: usize,
    out: &mut [u8],
  ) -> Option<(usize, u64)> {
    self
      .get_mut(space)
      .and_then(|rx| rx.write(now, room, least, out))
  }

  /// Marks packets up to `largest` in `space` as settled (no longer re-acknowledged).
  #[inline]
  pub(crate) fn ack_acked(&mut self, space: Space, largest: u64) {
    if let Some(rx) = self.get_mut(space) {
      rx.ack_acked(largest);
    }
  }

  /// Returns `true` when the Initial/Handshake block currently holds allocated slots.
  #[cfg(test)]
  #[inline]
  pub(crate) fn has_early_block(&self) -> bool {
    self.early.len() > 0
  }

  #[cfg(feature = "simulation")]
  pub(crate) fn check(&self) -> Result<(), Broken> {
    if self.early.len() != 0 && self.early.len() != 2 {
      return Err(Broken::new("receipts: early block len must be 0 or 2"));
    }
    self.data.check()?;
    for rx in self.early.as_slice() {
      rx.check()?;
    }
    Ok(())
  }

  #[cfg(feature = "simulation")]
  pub(crate) fn digest(&self, h: &mut Hasher) {
    h.write_u64(self.data.digest());
    if let Some(init) = self.early.as_slice().first() {
      h.write_u64(init.digest());
    } else {
      h.write_u64(Received::new(Space::Initial).digest());
    }
    if let Some(hs) = self.early.as_slice().get(1) {
      h.write_u64(hs.digest());
    } else {
      h.write_u64(Received::new(Space::Handshake).digest());
    }
  }

  #[cfg(feature = "simulation")]
  pub(crate) fn marks(&mut self) -> u128 {
    let mut m = self.data.marks();
    for rx in self.early.as_mut() {
      m |= rx.marks();
    }
    m
  }
}

/// Short-lived [`Settle`] adapter routing settled items to streams, received
/// ACK trackers, or the connection [`Control`] hook.
pub(crate) struct Back<'a, B, A: Allocator, K> {
  pub(crate) streams: &'a mut Streams<B, A>,
  pub(crate) received: &'a mut Receipts<A>,
  pub(crate) control: &'a mut K,
}

impl<B, A: Allocator, K: Control> Settle<Item> for Back<'_, B, A, K> {
  #[inline]
  fn item(&mut self, item: Item, fate: Fate) {
    match item {
      Item::None => {}
      Item::Stream(i) => self.streams.settle(i, fate),
      Item::Ack { space, largest } => {
        if fate == Fate::Acked {
          self.received.ack_acked(space, largest);
        }
      }
      other => self.control.settled(other, fate),
    }
  }

  #[inline]
  fn packet(&mut self, packet: Settled) {
    self.control.packet(packet);
  }
}
