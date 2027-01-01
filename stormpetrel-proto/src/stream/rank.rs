//! 32-rank intrusive send scheduler with per-stream round-robin (`turns`)
//! support.
//!
//! Rank `0` is sent first; rank `31` last. A single `u32` bitmask tracks
//! non-empty ranks so choosing the next stream takes one trailing-zeros scan,
//! and circular doubly-linked rings stored inside each stream entry make push,
//! remove, round-robin rotation, and live rank changes strictly O(1) with zero
//! auxiliary heap allocations.

use crate::stream::types::{NONE, Rank};

/// Intrusive ring links and scheduling attributes embedded in each stream entry.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct RankLinks {
  pub(crate) prev: u32,
  pub(crate) next: u32,
  pub(crate) rank: Rank,
  pub(crate) turns: bool,
  pub(crate) queued: bool,
}

impl Default for RankLinks {
  #[inline]
  fn default() -> Self {
    Self {
      prev: NONE,
      next: NONE,
      rank: Rank::DEFAULT,
      turns: true,
      queued: false,
    }
  }
}

/// Lending accessor to the [`RankLinks`] embedded in a stream table.
pub(crate) trait RankAccess {
  fn rank_links_mut(&mut self, place: u32) -> Option<&mut RankLinks>;
}

/// 32 priority rings indexed by [`Rank`], backed by intrusive links on streams.
#[derive(Debug, Copy, Clone)]
pub(crate) struct RankRings {
  /// Bit `r` is set iff `heads[r] != NONE`.
  active: u32,
  /// Front stream `place` of each rank ring, or [`NONE`].
  heads: [u32; Rank::COUNT],
}

impl Default for RankRings {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}

impl RankRings {
  /// Creates 32 empty priority rings.
  #[inline]
  pub(crate) const fn new() -> Self {
    Self {
      active: 0,
      heads: [NONE; Rank::COUNT],
    }
  }

  /// Clears all 32 rings.
  #[inline]
  pub(crate) fn clear(&mut self) {
    self.active = 0;
    self.heads = [NONE; Rank::COUNT];
  }

  /// Returns `true` if no stream is queued in any rank.
  #[inline]
  pub(crate) const fn is_empty(&self) -> bool {
    self.active == 0
  }

  /// Returns the highest-priority (numerically smallest) non-empty rank and
  /// its front stream `place`.
  #[inline]
  pub(crate) fn front(&self) -> Option<(Rank, u32)> {
    if self.active == 0 {
      return None;
    }
    let idx = self.active.trailing_zeros() as usize;
    let head = *self.heads.get(idx)?;
    if head == NONE {
      return None;
    }
    let rank = Rank::new(idx as u8)?;
    Some((rank, head))
  }

  /// Appends `place` to the back of its current rank ring if not already queued.
  #[inline]
  pub(crate) fn enqueue<N: RankAccess>(&mut self, place: u32, nodes: &mut N) {
    let r = {
      let Some(node) = nodes.rank_links_mut(place) else {
        return;
      };
      if node.queued {
        return;
      }
      usize::from(node.rank.get())
    };
    let Some(head_slot) = self.heads.get_mut(r) else {
      return;
    };
    let head = *head_slot;
    if head == NONE {
      if let Some(node) = nodes.rank_links_mut(place) {
        node.prev = place;
        node.next = place;
        node.queued = true;
      }
      *head_slot = place;
      self.active |= 1u32.wrapping_shl(r as u32);
      return;
    }
    let tail = {
      let Some(h) = nodes.rank_links_mut(head) else {
        return;
      };
      let t = h.prev;
      h.prev = place;
      t
    };
    if let Some(t) = nodes.rank_links_mut(tail) {
      t.next = place;
    }
    if let Some(n) = nodes.rank_links_mut(place) {
      n.prev = tail;
      n.next = head;
      n.queued = true;
    }
  }

  /// Removes `place` from its rank ring if queued.
  #[inline]
  pub(crate) fn remove<N: RankAccess>(&mut self, place: u32, nodes: &mut N) {
    let (r, prev, next) = {
      let Some(node) = nodes.rank_links_mut(place) else {
        return;
      };
      if !node.queued {
        return;
      }
      let info = (usize::from(node.rank.get()), node.prev, node.next);
      node.prev = NONE;
      node.next = NONE;
      node.queued = false;
      info
    };
    let Some(head_slot) = self.heads.get_mut(r) else {
      return;
    };
    if next == place || prev == place {
      *head_slot = NONE;
      self.active &= !1u32.wrapping_shl(r as u32);
      return;
    }
    if let Some(p) = nodes.rank_links_mut(prev) {
      p.next = next;
    }
    if let Some(n) = nodes.rank_links_mut(next) {
      n.prev = prev;
    }
    if *head_slot == place {
      *head_slot = next;
    }
  }

  /// Moves the front stream of `rank` behind the others (called when `turns` is
  /// `true` and the stream still has unsent data).
  #[inline]
  pub(crate) fn rotate_front<N: RankAccess>(&mut self, rank: Rank, nodes: &mut N) {
    let r = usize::from(rank.get());
    let Some(head_slot) = self.heads.get_mut(r) else {
      return;
    };
    let head = *head_slot;
    if head == NONE {
      return;
    }
    if let Some(node) = nodes.rank_links_mut(head)
      && node.next != NONE
    {
      *head_slot = node.next;
    }
  }

  /// Updates `place`'s rank and `turns` flag at any time, moving it between
  /// rings in O(1) if it is currently queued.
  pub(crate) fn set_rank<N: RankAccess>(
    &mut self,
    place: u32,
    rank: Rank,
    turns: bool,
    nodes: &mut N,
  ) {
    let was_queued = {
      let Some(node) = nodes.rank_links_mut(place) else {
        return;
      };
      node.turns = turns;
      if !node.queued || node.rank.get() == rank.get() {
        node.rank = rank;
        return;
      }
      true
    };
    if was_queued {
      self.remove(place, nodes);
      if let Some(node) = nodes.rank_links_mut(place) {
        node.rank = rank;
      }
      self.enqueue(place, nodes);
    }
  }
}
