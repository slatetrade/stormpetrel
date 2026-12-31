//! The keys that change while a connection lives: those for 1-RTT packets (RFC 9001 §6).

use core::{mem, time::Duration};

use crate::{
  error::TransportError,
  keys::{
    HeaderKeys, KeyLimits, PacketKeys, planted,
    protect::{InUse, KEY_PHASE, LONG_HEADER, Opened, Purpose, Unopened, open_payload, uncover},
  },
  packet::WrittenHeader,
  time::Time,
};

#[cfg(feature = "simulation")]
use crate::simulation::{
  Broken, Hasher, MARK_KEYS_CHANGED_BY_BOTH, MARK_KEYS_CHANGED_BY_PEER, MARK_KEYS_CHANGED_BY_US,
  MARK_KEYS_NEXT_MISSING, MARK_KEYS_OLD_BEHIND_NEW, MARK_KEYS_USED_UP,
};

/// For so many probe timeouts an old key is kept after the new one has come into use, and for so
/// many we wait after a change is confirmed before we change again (RFC 9001 §6.5).
const REST: u32 = 3;

/// The lowest and the highest number that a generation has opened.
#[derive(Copy, Clone)]
struct Span {
  lowest: u64,
  highest: u64,
}

/// Which of the three generations a packet belongs to, by its phase and its number.
#[derive(Copy, Clone)]
enum Generation {
  Old,
  Now,
  Next,
}

/// The keys of the 1-RTT level: those in use, the next ones, and for a while the ones before.
pub(crate) struct DataKeys<P, H> {
  headers: H,
  now: InUse<P>,
  /// The next generation. It is there before anybody needs it, so that no opening has to make one
  /// and nobody sees by the time it takes that keys have changed (RFC 9001 §9.5). After a change
  /// it is missing until the engine brings another.
  next: Option<P>,
  /// The generation before, and until when it is kept. It has no end as long as the peer has not
  /// used `now`: until then its packets may still come (RFC 9001 §6.1).
  old: Option<(P, Option<Time>)>,
  /// How often the keys have changed. The lowest bit is the Key Phase.
  generation: u64,
  /// What `now` has opened.
  opened: Option<Span>,
  /// The highest number that any generation before `now` has opened.
  opened_before: Option<u64>,
  /// From when on we may change: a packet that `now` has sealed is acknowledged, and the peer has
  /// had its time to throw the old keys away.
  free_from: Option<Time>,
  /// The first change comes when so many packets are sealed.
  first_change: u64,
  /// The caller wants a change.
  is_wanted: bool,
  /// `next` is missing, and the engine has not been told.
  is_next_owed: bool,
  /// We have made the last change, and not the peer.
  #[cfg(feature = "simulation")]
  is_ours: bool,
  #[cfg(feature = "simulation")]
  marks: u128,
}

impl<P: PacketKeys, H: HeaderKeys> DataKeys<P, H> {
  /// The first two generations. We make the first change when `first_change` packets are sealed.
  pub(super) fn new(headers: H, now: P, next: P, first_change: u64) -> Self {
    Self {
      headers,
      now: InUse::new(now, None),
      next: Some(next),
      old: None,
      generation: 0,
      opened: None,
      opened_before: None,
      free_from: None,
      first_change,
      is_wanted: false,
      is_next_owed: false,
      #[cfg(feature = "simulation")]
      is_ours: false,
      #[cfg(feature = "simulation")]
      marks: 0,
    }
  }

  /// Returns how often the keys have changed.
  #[inline]
  pub(crate) const fn generation(&self) -> u64 {
    self.generation
  }

  /// Returns how often the keys in use may be used.
  #[inline]
  pub(super) const fn limits(&self) -> KeyLimits {
    self.now.limits()
  }

  #[inline]
  const fn phase(&self) -> bool {
    self.generation & 1 != 0
  }

  /// Returns whether the next generation is missing and the engine has not been told. Says so once.
  #[inline]
  pub(crate) fn take_next_owed(&mut self) -> bool {
    mem::take(&mut self.is_next_owed)
  }

  /// The generation behind `next`, or `next` itself if it is missing. Returns whether it was
  /// missing; if not, `keys` are one too far, and are dropped.
  pub(crate) fn bring_next(&mut self, keys: P) -> bool {
    if self.next.is_some() {
      return false;
    }
    self.next = Some(keys);
    self.is_next_owed = false;
    true
  }

  /// The caller wants other keys. They change as soon as that is allowed.
  #[inline]
  pub(crate) const fn want_change(&mut self) {
    self.is_wanted = true;
  }

  /// Returns when the old keys go.
  #[inline]
  pub(super) const fn deadline(&self) -> Option<Time> {
    match &self.old {
      Some((_, until)) => *until,
      None => None,
    }
  }

  /// Throws the old keys away when their time has come. A packet does not do that: the next one
  /// may come in an hour.
  pub(super) fn handle_deadline(&mut self, now: Time) {
    if self.deadline().is_some_and(|until| now >= until) {
      self.old = None;
    }
  }

  /// Returns the keys that a packet with this phase and number is tried with (RFC 9001 §6.5), and
  /// whose they are.
  ///
  /// Old and next have the same phase, and every number that `now` has opened lies between theirs,
  /// so any of them tells the two apart. It is the highest one here: of the packets that break
  /// this order the most open then, and end the connection as they have to.
  ///
  /// It is `None` if the right ones are not there. The packet is tried with those in use then,
  /// which cannot open it, so that nobody sees by the time it takes why it was refused
  /// (RFC 9001 §6.3).
  fn choose(&self, phase: bool, number: u64) -> (&P, Option<Generation>) {
    if phase == self.phase() {
      return (self.now.keys(), Some(Generation::Now));
    }
    if let Some((old, _)) = &self.old
      && (planted(1) || self.opened.is_none_or(|opened| number < opened.highest))
    {
      return (old, Some(Generation::Old));
    }
    match &self.next {
      Some(next) => (next, Some(Generation::Next)),
      None => (self.now.keys(), None),
    }
  }

  /// Opens a packet whose number begins at `at`. One that does not open changes nothing.
  pub(super) fn open(
    &mut self,
    now: Time,
    pto: Duration,
    at: usize,
    largest: Option<u64>,
    packet: &mut [u8],
  ) -> Result<Opened, Unopened> {
    if !planted(12) {
      self.handle_deadline(now);
    }
    let header = uncover(&self.headers, at, largest, packet).ok_or(Unopened::TooShort)?;
    let (keys, generation) = self.choose(header.phase, header.number);
    let payload = open_payload(keys, header, packet);
    if planted(2)
      && payload.is_err()
      && let Some(generation) = generation
    {
      let until = now.saturating_add(pto.saturating_mul(REST));
      let _ = self.has_opened(generation, header.number, until);
    }
    let generation = if planted(10) {
      generation.or(Some(Generation::Now))
    } else {
      generation
    };
    let Some(generation) = generation else {
      #[cfg(feature = "simulation")]
      {
        self.marks |= MARK_KEYS_NEXT_MISSING;
      }
      return Err(Unopened::Refused);
    };
    let payload = payload?;
    let until = now.saturating_add(pto.saturating_mul(REST));
    self
      .has_opened(generation, header.number, until)
      .map_err(Unopened::Broken)?;
    Ok(Opened {
      number: header.number,
      generation: match generation {
        Generation::Old => self.generation.wrapping_sub(1),
        Generation::Now | Generation::Next => self.generation,
      },
      payload,
    })
  }

  /// What follows from a packet that has opened. If it is the first one that shows that the peer
  /// has the new keys, the old ones go at `until`.
  ///
  /// A higher number has the same or a newer key (RFC 9001 §6.4). Whoever breaks that ends the
  /// connection.
  fn has_opened(
    &mut self,
    generation: Generation,
    number: u64,
    until: Time,
  ) -> Result<(), TransportError> {
    let is_in_order = match generation {
      Generation::Old | Generation::Now if planted(8) || planted(9) => true,
      Generation::Old => self.opened.is_none_or(|opened| number <= opened.lowest),
      Generation::Now => self.opened_before.is_none_or(|before| number >= before),
      Generation::Next => {
        self
          .opened
          .is_none_or(|opened| number >= opened.highest || planted(8) || planted(9))
          // The peer has changed a second time and has not heard one word from us in between, so
          // nobody has confirmed its first change (RFC 9001 §6.2). For the change out of
          // generation 0 it needs no word of ours, only the handshake (RFC 9001 §6.1).
          && ((self.generation == 0 && !planted(4)) || self.now.first().is_some() || planted(31))
      }
    };
    if !is_in_order {
      return Err(TransportError::KeyUpdateError);
    }
    match generation {
      Generation::Old => {
        self.opened_before = self.opened_before.max(Some(number));
        #[cfg(feature = "simulation")]
        if self.opened.is_some() {
          self.marks |= MARK_KEYS_OLD_BEHIND_NEW;
        }
      }
      Generation::Now => match &mut self.opened {
        Some(opened) if !planted(9) => {
          opened.lowest = opened.lowest.min(number);
          opened.highest = opened.highest.max(number);
        }
        Some(_) => {}
        None => {
          self.opened = Some(Span {
            lowest: number,
            highest: number,
          });
          if let Some((_, end)) = &mut self.old {
            *end = Some(until);
          }
        }
      },
      Generation::Next => {
        if let Some(next) = self.next.take() {
          self.change(next, Some(until));
        }
        self.opened = Some(Span {
          lowest: number,
          highest: number,
        });
        #[cfg(feature = "simulation")]
        {
          self.is_ours = false;
          self.marks |= MARK_KEYS_CHANGED_BY_PEER;
        }
      }
    }
    Ok(())
  }

  /// Puts `next` in the place of the keys in use, and keeps these until `until`.
  ///
  /// Both directions change at once: the next packet that we seal has the new keys, so an
  /// acknowledgement of what has made us change has them too (RFC 9001 §6.2).
  fn change(&mut self, next: P, until: Option<Time>) {
    let last = self.now.last();
    let before = mem::replace(&mut self.now, InUse::new(next, last));
    if planted(6) {
      self.now.carry_on(before.sealed());
    }
    self.old = if planted(5) {
      None
    } else {
      Some((before.into_keys(), until))
    };
    self.generation = self.generation.wrapping_add(1);
    self.opened_before = self
      .opened_before
      .max(self.opened.take().map(|opened| opened.highest));
    self.free_from = None;
    self.is_wanted = self.is_wanted && planted(30);
    self.is_next_owed = true;
  }

  /// Whether we change before the next packet that we seal.
  fn is_change_due(&self, now: Time) -> bool {
    let is_wanted = self.is_wanted
      || self.now.is_half_used()
      || (self.generation == 0 && self.now.sealed() >= self.first_change);
    is_wanted
      && self
        .free_from
        // The rest is there so that no packet is lost. To lose one is better than to end the
        // connection, so keys that are used up do not wait for it.
        .is_some_and(|from| now >= from || (self.now.is_used_up() && !planted(14)))
      || (is_wanted && planted(3))
  }

  /// Seals a packet whose header stands there as `written` says. Changes the keys before that if it
  /// is time, and writes the Key Phase into the header, which nobody else knows.
  pub(super) fn seal(
    &mut self,
    now: Time,
    is_confirmed: bool,
    purpose: Purpose,
    number: u64,
    written: &WrittenHeader,
    packet: &mut [u8],
  ) -> Result<(), TransportError> {
    // Not before the handshake is confirmed (RFC 9001 §6.1).
    if (is_confirmed || planted(28))
      && self.is_change_due(now)
      && let Some(next) = self.next.take()
    {
      self.change(next, None);
      #[cfg(feature = "simulation")]
      {
        self.is_ours = true;
        self.marks |= MARK_KEYS_CHANGED_BY_US;
      }
    }
    let phase = if self.phase() { KEY_PHASE } else { 0 };
    let first = packet
      .first_mut()
      .filter(|first| **first & LONG_HEADER == 0)
      .ok_or(TransportError::InternalError)?;
    if !planted(27) {
      *first = (*first & !KEY_PHASE) | phase;
    }
    let sealed = self
      .now
      .seal(&self.headers, purpose, number, written, packet);
    #[cfg(feature = "simulation")]
    if sealed == Err(TransportError::AeadLimitReached) {
      self.marks |= MARK_KEYS_USED_UP;
    }
    sealed
  }

  /// An ACK frame has acknowledged `largest`, and nothing above. It came in a packet that keys of
  /// `generation` have opened, and names nothing that was never sent.
  pub(crate) fn acked(
    &mut self,
    now: Time,
    pto: Duration,
    largest: u64,
    generation: u64,
  ) -> Result<(), TransportError> {
    let Some(first) = self.now.first() else {
      return Ok(());
    };
    if largest < first {
      // The peer has the new keys and none of our packets that have them, so it has changed too.
      #[cfg(feature = "simulation")]
      if self.is_ours && generation == self.generation {
        self.marks |= MARK_KEYS_CHANGED_BY_BOTH;
      }
      return Ok(());
    }
    // Whoever has opened a packet with the new keys has them, and seals with them from then on
    // (RFC 9001 §6.2).
    if generation != self.generation && !planted(29) {
      return Err(TransportError::KeyUpdateError);
    }
    if self.free_from.is_none() {
      // Behind the first keys there are none that the peer would have to throw away.
      let rest = if self.generation == 0 || planted(13) {
        Duration::ZERO
      } else {
        pto.saturating_mul(REST)
      };
      self.free_from = Some(now.saturating_add(rest));
    }
    Ok(())
  }
}

#[cfg(feature = "simulation")]
impl<P: PacketKeys, H: HeaderKeys> DataKeys<P, H> {
  /// Verifies what always holds between the three generations.
  pub(super) fn check(&self) -> Result<(), Broken> {
    self.now.check()?;
    if let Some(opened) = self.opened {
      if opened.lowest > opened.highest {
        return Err(Broken::new("keys: lowest opened number above the highest"));
      }
      if self
        .opened_before
        .is_some_and(|before| before > opened.lowest)
      {
        return Err(Broken::new(
          "keys: an older key has opened a higher number than the one in use",
        ));
      }
    }
    match &self.old {
      Some(_) if self.generation == 0 => {
        return Err(Broken::new("keys: an old key before the first change"));
      }
      Some((_, until)) if until.is_some() != self.opened.is_some() => {
        return Err(Broken::new(
          "keys: the old key has an end if and only if the new one has opened something",
        ));
      }
      None if self.generation != 0 && self.opened.is_none() => {
        return Err(Broken::new(
          "keys: the old key is gone before the new one has opened anything",
        ));
      }
      _ => {}
    }
    if self.free_from.is_some() && self.now.first().is_none() {
      return Err(Broken::new(
        "keys: free to change, though nothing was sealed that could be acknowledged",
      ));
    }
    if self.next.is_none() && self.generation == 0 {
      return Err(Broken::new("keys: no next key before the first change"));
    }
    if self.next.is_none() && self.old.is_none() && !self.is_next_owed {
      return Err(Broken::new(
        "keys: the next key was asked for and did not come while the old one was kept",
      ));
    }
    Ok(())
  }

  /// Whether we have made the last change, and not the peer.
  #[inline]
  pub(super) const fn is_ours(&self) -> bool {
    self.is_ours
  }

  /// Feeds everything but the keys themselves into `h`.
  pub(super) fn digest(&self, h: &mut Hasher) {
    self.now.digest(h);
    h.write_bool(self.next.is_some());
    h.write_bool(self.old.is_some());
    h.write_opt_time(self.deadline());
    h.write_u64(self.generation);
    h.write_opt_u64(self.opened.map(|opened| opened.lowest));
    h.write_opt_u64(self.opened.map(|opened| opened.highest));
    h.write_opt_u64(self.opened_before);
    h.write_opt_time(self.free_from);
    h.write_u64(self.first_change);
    h.write_bool(self.is_wanted);
    h.write_bool(self.is_next_owed);
    h.write_bool(self.is_ours);
  }

  /// Returns the marks that were set since the last call, and clears them.
  pub(super) fn take_marks(&mut self) -> u128 {
    mem::take(&mut self.marks)
  }
}

#[cfg(test)]
mod tests;
