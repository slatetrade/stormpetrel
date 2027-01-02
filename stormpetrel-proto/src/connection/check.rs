//! Deterministic simulation inspection (`check`, `digest`, `marks`) for
//! [`Connection`].

use std::alloc::Allocator;

use crate::{
  connection::{
    Connection, Handshake, Role,
    end::State as EndState,
    item::Item,
    own::Owing,
    paths::Spot,
  },
  keys::Crypto,
  packet::PacketType,
  received::Space,
  simulation::{Broken, Hasher},
  stream::types::Level,
};

impl<Ro: Role, C: Crypto, B: AsRef<[u8]>, A: Allocator> Connection<Ro, C, B, A> {
  /// Verifies all internal and cross-machine invariants of the connection.
  pub fn check(&self) -> Result<(), Broken> {
    self.packets.check()?;
    self.own.ids.check()?;
    self.own.paths.check()?;
    self.own.end.check()?;

    // Probes exist only in spaces with send keys (and at most 2 per space).
    for space in Space::ALL {
      let n = self.probes.get(space.index()).copied().unwrap_or(0);
      if n > 2 {
        return Err(Broken::new("connection: probes count exceeds 2"));
      }
      if n > 0 && !self.has_send_keys_in_space(space) {
        return Err(Broken::new("connection: probes owed in space without keys"));
      }
    }

    // Waits exist only in spaces where keys exist and CRYPTO octets still wait.
    for (idx, (kind, level)) in [
      (PacketType::Initial, Level::Initial),
      (PacketType::Handshake, Level::Handshake),
    ]
    .into_iter()
    .enumerate()
    {
      if self.waits.get(idx).copied().flatten().is_some() {
        let waiting = self.packets.levels.has(kind)
          && (self.packets.streams.has_waiting(level) || self.packets.streams.has_new(level));
        if !waiting {
          return Err(Broken::new("connection: waits set where nothing waits"));
        }
      }
    }

    // Every peer CID held by a path slot is in use in `Ids`, and every peer CID
    // marked in use in `Ids` is held by at least one path slot.
    let mut path_nums = [None; 3];
    for (i, spot) in [Spot::InUse, Spot::Last, Spot::Probed].into_iter().enumerate() {
      if let Some(num) = self.own.paths.theirs(spot) {
        if !self.own.ids.is_peer_in_use(num) {
          return Err(Broken::new(
            "connection: path holds peer CID not marked in use in Ids",
          ));
        }
        if let Some(slot) = path_nums.get_mut(i) {
          *slot = Some(num);
        }
      }
    }
    let mut orphan_in_use = false;
    self.own.ids.for_each_peer_in_use(|num| {
      if !path_nums.contains(&Some(num)) {
        orphan_in_use = true;
      }
    });
    if orphan_in_use {
      return Err(Broken::new(
        "connection: peer CID marked in use in Ids without any path slot",
      ));
    }

    // Every item in flight belongs to exactly one waiting owner.
    let mut done_in_flight = 0u32;
    let mut bad_item: Option<&'static str> = None;
    self.packets.recovery.for_each_in_flight_item(|space, item| {
      if bad_item.is_some() {
        return;
      }
      match item {
        Item::None | Item::Stream(_) | Item::Ack { .. } => {}
        Item::HandshakeDone => {
          done_in_flight = done_in_flight.saturating_add(1);
          if space != Space::Data || self.own.done != Owing::Gone || done_in_flight > 1 {
            bad_item = Some("connection: HANDSHAKE_DONE item in flight disagrees with Own::done");
          }
        }
        Item::NewId(n) => {
          if space != Space::Data || !self.own.ids.may_have_new_id_in_flight(n) {
            bad_item = Some("connection: NewId item in flight not Sent or retired in Ids");
          }
        }
        Item::RetireId(n) => {
          if space != Space::Data || !self.own.ids.is_retire_sent(n) {
            bad_item = Some("connection: RetireId item in flight not Sent in Ids");
          }
        }
        Item::Token | Item::Ping(_) => {
          if space != Space::Data {
            bad_item = Some("connection: Data-only control item in flight outside Data space");
          }
        }
      }
    });
    if let Some(msg) = bad_item {
      return Err(Broken::new(msg));
    }

    // Handshake state agrees with `End` flags, and behind `handle_deadline(now)`
    // no `Open` uncompleted connection outlives `handshake_most`.
    let is_complete = matches!(self.state, Handshake::Complete | Handshake::Confirmed);
    if is_complete != self.own.end.is_completed() {
      return Err(Broken::new("connection: Handshake::Complete disagrees with End"));
    }
    if (self.state == Handshake::Confirmed) != self.own.end.is_confirmed() {
      return Err(Broken::new("connection: Handshake::Confirmed disagrees with End"));
    }
    if self.own.end.state() == EndState::Open
      && !is_complete
      && self
        .last_deadline
        .is_some_and(|t| t >= self.own.end.handshake_at())
    {
      return Err(Broken::new(
        "connection: uncompleted connection stayed Open past handshake_most",
      ));
    }

    Ok(())
  }

  /// Computes a deterministic cross-architecture digest of all connection state.
  pub fn digest(&self) -> u64 {
    let mut h = Hasher::new();
    h.write_bool(Ro::IS_CLIENT);
    h.write_u64(self.packets.digest());
    h.write_u64(self.own.ids.digest());
    h.write_u64(self.own.paths.digest());
    h.write_u64(self.own.end.digest());
    h.write_u8(self.own.done as u8);
    h.write_bool(self.own.question.is_some());
    if let Some(q) = self.own.question {
      h.write_bytes(&q);
    }
    h.write_bool(self.own.wants_ping);
    h.write_u8(self.state as u8);
    h.write_bytes(&self.probes);
    for w in self.waits {
      h.write_opt_time(w);
    }
    h.write_time(self.seen);
    h.write_time(self.heard);
    h.write_bytes(self.first.first_id.as_bytes());
    h.write_bool(self.first.retry_id.is_some());
    if let Some(r) = self.first.retry_id {
      h.write_bytes(r.as_bytes());
    }
    h.write_bytes(self.first.theirs.as_bytes());
    h.write_bytes(self.our_first_id.as_bytes());
    h.write_bytes(self.token_slice());
    h.write_opt_u64(self.first_one_rtt);
    h.write_u8(match self.spin {
      None => 0,
      Some(false) => 1,
      Some(true) => 2,
    });
    h.write_bytes(self.reason_bytes());
    h.write_u8(self.events);
    h.write_u8(self.flags);
    h.finish()
  }

  /// Returns and clears all rare-branch mark bits recorded across the connection
  /// and its sub-machines since the last call.
  pub fn marks(&mut self) -> u128 {
    let own = core::mem::take(&mut self.marks);
    own
      | self.packets.marks()
      | self.own.ids.marks()
      | self.own.paths.marks()
      | self.own.end.marks()
  }
}
