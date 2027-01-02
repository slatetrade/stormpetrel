//! Connection-owned control state implementing packet-layer [`Control`]:
//! connection IDs, path validation responses/questions, connection end
//! tracking, and `HANDSHAKE_DONE` transmission and loss settlement.

use crate::{
  connection::{
    end::End,
    ids::{IdFrame, Ids},
    item::{Control, Item},
    paths::{Paths, Spot},
  },
  frame::{Frame, PathChallengeFrame, PathResponseFrame},
  packet::PacketType,
  recovery::{Fate, Settled},
};

/// State of a single connection-owned control frame (such as `HANDSHAKE_DONE`).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[repr(u8)]
pub(super) enum Owing {
  /// Not yet queued.
  Not = 0,
  /// Queued to be written into the next 1-RTT packet.
  Owed = 1,
  /// Written into a packet (either in flight or already acknowledged).
  Gone = 2,
}

/// Connection-level control state passed to [`Packets`](super::packet::Packets)
/// via [`Control`].
pub(super) struct Own {
  pub(super) ids: Ids,
  pub(super) paths: Paths,
  pub(super) end: End,
  pub(super) done: Owing,
  pub(super) question: Option<[u8; 8]>,
  pub(super) wants_ping: bool,
}

impl Own {
  /// Creates connection-owned control state for a new client or server connection.
  pub(super) const fn new(ids: Ids, paths: Paths, end: End) -> Self {
    Self {
      ids,
      paths,
      end,
      done: Owing::Not,
      question: None,
      wants_ping: false,
    }
  }
}

impl Control for Own {
  fn front(&self, kind: PacketType, room: usize) -> Option<(Item, Frame<'_>)> {
    if !kind.is_one_rtt() {
      return None;
    }

    if let Some(data) = self.paths.answer_owed(Spot::InUse) {
      let frame = Frame::PathResponse(PathResponseFrame::new(data));
      let needed = frame.encoded_len().ok()?;
      return (needed <= room).then_some((Item::None, frame));
    }

    if let Some(data) = self.question {
      let frame = Frame::PathChallenge(PathChallengeFrame::new(data));
      let needed = frame.encoded_len().ok()?;
      return (needed <= room).then_some((Item::None, frame));
    }

    if self.wants_ping {
      return (1 <= room).then_some((Item::None, Frame::Ping));
    }

    if self.done == Owing::Owed {
      return (1 <= room).then_some((Item::HandshakeDone, Frame::HandshakeDone));
    }

    if let Some((what, frame)) = self.ids.owed() {
      let needed = frame.encoded_len().ok()?;
      if needed > room {
        return None;
      }
      let item = match what {
        IdFrame::New(n) => Item::NewId(n),
        IdFrame::Retire(n) => Item::RetireId(n),
      };
      return Some((item, frame));
    }

    if self.end.owes_ping() {
      return (1 <= room).then_some((Item::None, Frame::Ping));
    }

    None
  }

  fn written(&mut self, kind: PacketType) {
    if !kind.is_one_rtt() {
      return;
    }

    if self.paths.answer_owed(Spot::InUse).is_some() {
      self.paths.answered(Spot::InUse);
      self.wants_ping = true;
      return;
    }

    if self.question.take().is_some() {
      self.wants_ping = true;
      return;
    }

    if self.wants_ping {
      self.wants_ping = false;
      return;
    }

    if self.done == Owing::Owed {
      self.done = Owing::Gone;
      return;
    }

    if let Some((what, _)) = self.ids.owed() {
      self.ids.sent(what);
      return;
    }

    if self.end.owes_ping() {
      self.end.ping_sent();
    }
  }

  fn settled(&mut self, item: Item, fate: Fate) {
    match item {
      Item::HandshakeDone => {
        if fate == Fate::Lost {
          self.done = Owing::Owed;
        }
      }
      Item::NewId(n) => self.ids.settled(IdFrame::New(n), fate),
      Item::RetireId(n) => self.ids.settled(IdFrame::Retire(n), fate),
      _ => {}
    }
  }

  fn packet(&mut self, _packet: Settled) {}
}
