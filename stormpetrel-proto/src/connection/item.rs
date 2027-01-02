//! Shared packet-layer item vocabulary, received-packet space trackers,
//! control-frame hook trait, and borrowed delivery payload enum.

use std::alloc::Allocator;

use crate::{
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

/// Per-space received-packet trackers stored inline (no heap allocation).
#[derive(Debug, Copy, Clone)]
pub(crate) struct Receipts {
  initial: Received,
  handshake: Received,
  data: Received,
}

#[cfg(not(feature = "simulation"))]
const _: () = assert!(core::mem::size_of::<Receipts>() <= 768);

impl Receipts {
  /// Creates empty trackers for all three packet number spaces.
  #[inline]
  pub(crate) const fn new() -> Self {
    Self {
      initial: Received::new(Space::Initial),
      handshake: Received::new(Space::Handshake),
      data: Received::new(Space::Data),
    }
  }

  /// Replaces the tracker for `space` with a fresh empty tracker when that
  /// encryption level is discarded.
  #[inline]
  pub(crate) fn forget(&mut self, space: Space) {
    *self.get_mut(space) = Received::new(space);
  }

  /// Returns a shared reference to the tracker for `space`.
  #[inline]
  pub(crate) const fn get(&self, space: Space) -> &Received {
    match space {
      Space::Initial => &self.initial,
      Space::Handshake => &self.handshake,
      Space::Data => &self.data,
    }
  }

  /// Returns a mutable reference to the tracker for `space`.
  #[inline]
  pub(crate) const fn get_mut(&mut self, space: Space) -> &mut Received {
    match space {
      Space::Initial => &mut self.initial,
      Space::Handshake => &mut self.handshake,
      Space::Data => &mut self.data,
    }
  }

  /// Returns a mutable reference to the Application Data tracker.
  #[inline]
  pub(crate) const fn data_mut(&mut self) -> &mut Received {
    &mut self.data
  }

  /// Returns the largest packet number seen in `space`, or `None` if empty.
  #[inline]
  pub(crate) const fn largest_seen(&self, space: Space) -> Option<u64> {
    self.get(space).largest_seen()
  }

  /// Returns `true` if `number` is within the window and not yet received in `space`.
  #[inline]
  pub(crate) fn is_new(&self, space: Space, number: u64) -> bool {
    self.get(space).is_new(number)
  }

  /// Records a received packet in `space`.
  #[inline]
  pub(crate) fn insert(
    &mut self,
    space: Space,
    now: Time,
    number: u64,
    eliciting: bool,
    ecn: EcnCodepoint,
  ) -> bool {
    self.get_mut(space).insert(now, number, eliciting, ecn)
  }

  /// Returns `true` if an ACK frame is currently due in `space` at `now`.
  #[inline]
  pub(crate) fn should_ack(&self, space: Space, now: Time) -> bool {
    self.get(space).should_ack(now)
  }

  /// Returns `true` if an ACK frame should ride along on an outgoing packet in `space`.
  #[inline]
  pub(crate) const fn rides(&self, space: Space) -> bool {
    self.get(space).rides()
  }

  /// Returns the delayed-ACK timer deadline for `space`, if armed.
  #[inline]
  pub(crate) const fn ack_deadline(&self, space: Space) -> Option<Time> {
    self.get(space).ack_deadline()
  }

  /// Returns the number of open (unsettled) received ranges in `space`.
  #[inline]
  pub(crate) fn open_ranges(&self, space: Space) -> usize {
    self.get(space).open_ranges()
  }

  /// Returns the exact ACK length `write(space, now, room, 0, ..)` would emit.
  #[inline]
  pub(crate) fn encoded_len(&self, space: Space, now: Time, room: usize) -> usize {
    self.get(space).encoded_len(now, room)
  }

  /// Writes an ACK frame for `space` into `out` with at least `least` octets.
  ///
  /// Returns `Some((len, Some(largest)))` for a whole frame and
  /// `Some((len, None))` for a cut frame.
  #[inline]
  pub(crate) fn write(
    &mut self,
    space: Space,
    now: Time,
    room: usize,
    least: usize,
    out: &mut [u8],
  ) -> Option<(usize, Option<u64>)> {
    self.get_mut(space).write(now, room, least, out)
  }

  /// Marks packets up to `largest` in `space` as settled (no longer re-acknowledged).
  #[inline]
  pub(crate) fn ack_acked(&mut self, space: Space, largest: u64) {
    self.get_mut(space).ack_acked(largest);
  }

  #[cfg(feature = "simulation")]
  pub(crate) fn check(&self) -> Result<(), Broken> {
    self.data.check()?;
    self.initial.check()?;
    self.handshake.check()?;
    Ok(())
  }

  #[cfg(feature = "simulation")]
  pub(crate) fn digest(&self, h: &mut Hasher) {
    h.write_u64(self.data.digest());
    h.write_u64(self.initial.digest());
    h.write_u64(self.handshake.digest());
  }

  #[cfg(feature = "simulation")]
  pub(crate) fn marks(&mut self) -> u128 {
    self.data.marks() | self.initial.marks() | self.handshake.marks()
  }
}

/// Short-lived [`Settle`] adapter routing settled items to streams, received
/// ACK trackers, or the connection [`Control`] hook.
pub(crate) struct Back<'a, B, A: Allocator, K> {
  pub(crate) streams: &'a mut Streams<B, A>,
  pub(crate) received: &'a mut Receipts,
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
