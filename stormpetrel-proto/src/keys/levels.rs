//! The keys of all four levels, and what they could not open (RFC 9001 §4.1.4, §5.7 and §6.6).

use core::time::Duration;

use crate::{
  error::TransportError,
  keys::{
    Crypto, HeaderKeys, KeyLimits, PacketKeys,
    phases::DataKeys,
    planted,
    protect::{InUse, Opened, Purpose, Unopened, open_payload, uncover},
  },
  packet::{PacketType, WrittenHeader},
  time::Time,
};

#[cfg(feature = "simulation")]
use crate::simulation::{Broken, Hasher, MARK_KEYS_TOO_MANY_FAILED};

/// The keys of a level that never change: of every one but 1-RTT (RFC 9001 §6.1).
struct Fixed<P, H> {
  headers: H,
  packets: InUse<P>,
}

impl<P: PacketKeys, H: HeaderKeys> Fixed<P, H> {
  fn new(headers: H, packets: P) -> Self {
    Self {
      headers,
      packets: InUse::new(packets, None),
    }
  }

  fn open(&self, at: usize, largest: Option<u64>, packet: &mut [u8]) -> Result<Opened, Unopened> {
    let header = uncover(&self.headers, at, largest, packet).ok_or(Unopened::TooShort)?;
    let payload = open_payload(self.packets.keys(), header, packet)?;
    Ok(Opened {
      number: header.number,
      generation: 0,
      payload,
    })
  }
}

/// The keys of a connection.
///
/// What is left to the connection:
/// - when a level comes and when it goes (RFC 9001 §4.9), and when the handshake is complete and
///   confirmed;
/// - to look, behind [`open`](Self::open), whether the number is new;
/// - to hand on what the ACK frames of 1-RTT packets acknowledge, to [`DataKeys::acked`], when the
///   loss recovery has found nothing wrong with them;
/// - to ask [`DataKeys::take_next_owed`] after each packet, and have the engine bring what is
///   missing;
/// - to wake up at the [`deadline`](Self::deadline).
pub(crate) struct Levels<C: Crypto> {
  initial: Option<Fixed<C::Packet, C::Header>>,
  early: Option<Fixed<C::Packet, C::Header>>,
  handshake: Option<Fixed<C::Packet, C::Header>>,
  data: Option<DataKeys<C::Packet, C::Header>>,
  /// The handshake is complete, so 1-RTT packets of the peer may be opened.
  is_complete: bool,
  /// The handshake is confirmed, so we may change keys.
  is_confirmed: bool,
  /// The lowest number that 1-RTT keys have opened.
  first_data: Option<u64>,
  /// How many packets did not open, on the whole connection and with whatever key.
  failed: u64,
  /// There were more of them than there may be. Nothing is opened any more.
  is_over: bool,
  #[cfg(feature = "simulation")]
  marks: u128,
}

impl<C: Crypto> Levels<C> {
  /// A connection without any keys.
  pub(crate) const fn new() -> Self {
    Self {
      initial: None,
      early: None,
      handshake: None,
      data: None,
      is_complete: false,
      is_confirmed: false,
      first_data: None,
      failed: 0,
      is_over: false,
      #[cfg(feature = "simulation")]
      marks: 0,
    }
  }

  /// Takes the Initial keys. A client does it again behind a Retry, with those of the new ID
  /// (RFC 9001 §5.2).
  pub(crate) fn install_initial(&mut self, headers: C::Header, packets: C::Packet) {
    self.initial = Some(Fixed::new(headers, packets));
  }

  /// Takes the keys for early data.
  pub(crate) fn install_early(&mut self, headers: C::Header, packets: C::Packet) {
    self.early = Some(Fixed::new(headers, packets));
  }

  /// Takes the Handshake keys.
  pub(crate) fn install_handshake(&mut self, headers: C::Header, packets: C::Packet) {
    self.handshake = Some(Fixed::new(headers, packets));
  }

  /// Takes the 1-RTT keys, the first two generations of them. They seal at once, and open nothing
  /// before [`complete`](Self::complete).
  ///
  /// We change them for the first time when `first_change` packets are sealed. The connection draws
  /// that from 10 to 1,000: a peer that cannot follow shows it at the beginning of a connection
  /// then, and not after gigabytes.
  pub(crate) fn install_data(
    &mut self,
    headers: C::Header,
    now: C::Packet,
    next: C::Packet,
    first_change: u64,
  ) {
    self.data = Some(DataKeys::new(headers, now, next, first_change));
  }

  /// The handshake is complete. A server has its 1-RTT keys earlier than that, and opens nothing
  /// with them until then: it does not know yet who the client is (RFC 9001 §5.7).
  pub(crate) const fn complete(&mut self) {
    self.is_complete = true;
  }

  /// The handshake is confirmed, and from now on the keys may change (RFC 9001 §6.1).
  pub(crate) const fn confirm(&mut self) {
    self.is_confirmed = true;
  }

  /// Throws the keys of a level away.
  pub(crate) fn forget(&mut self, kind: PacketType) {
    match kind {
      PacketType::Initial => self.initial = None,
      PacketType::ZeroRtt => self.early = None,
      PacketType::Handshake => self.handshake = None,
      PacketType::OneRtt => self.data = None,
    }
  }

  /// Returns the keys of a level at which they never change, if it is one and they are there.
  fn fixed(&mut self, kind: PacketType) -> Option<&mut Fixed<C::Packet, C::Header>> {
    match kind {
      PacketType::Initial => self.initial.as_mut(),
      PacketType::ZeroRtt => self.early.as_mut(),
      PacketType::Handshake => self.handshake.as_mut(),
      PacketType::OneRtt => None,
    }
  }

  /// Whether there are keys for packets of this kind.
  pub(crate) const fn has(&self, kind: PacketType) -> bool {
    match kind {
      PacketType::Initial => self.initial.is_some(),
      PacketType::ZeroRtt => self.early.is_some(),
      PacketType::Handshake => self.handshake.is_some(),
      PacketType::OneRtt => self.data.is_some(),
    }
  }

  /// Returns the 1-RTT keys: for the next generation, a change that the caller wants, and what is
  /// acknowledged.
  #[inline]
  pub(crate) const fn data(&mut self) -> Option<&mut DataKeys<C::Packet, C::Header>> {
    self.data.as_mut()
  }

  /// Returns when the old 1-RTT keys go.
  #[inline]
  pub(crate) const fn deadline(&self) -> Option<Time> {
    match &self.data {
      Some(data) => data.deadline(),
      None => None,
    }
  }

  /// Throws the old 1-RTT keys away when their time has come.
  pub(crate) fn handle_deadline(&mut self, now: Time) {
    if let Some(data) = &mut self.data {
      data.handle_deadline(now);
    }
  }

  /// Opens one packet in place. Its number begins at `at`, and `largest` is the largest one that
  /// has opened in its space. `pto` is the probe timeout as it is now, without any backoff.
  ///
  /// It is one way without a side door (RFC 9001 §9.5): the mask comes off, the number is read, a
  /// key is chosen, and the payload is opened, always and once. Only then is anything looked at.
  ///
  /// **What does not open is destroyed.** Whoever wants to know whether the datagram is a reset
  /// has taken its last octets before.
  pub(crate) fn open(
    &mut self,
    now: Time,
    pto: Duration,
    kind: PacketType,
    at: usize,
    largest: Option<u64>,
    packet: &mut [u8],
  ) -> Result<Opened, Unopened> {
    if self.is_over {
      return Err(Unopened::Broken(TransportError::AeadLimitReached));
    }
    let (opened, limits) = if kind.is_one_rtt() {
      let data = self
        .data
        .as_mut()
        .filter(|_| self.is_complete || planted(11))
        .ok_or(Unopened::NoKeys)?;
      (data.open(now, pto, at, largest, packet), data.limits())
    } else {
      let fixed = self.fixed(kind).ok_or(Unopened::NoKeys)?;
      (fixed.open(at, largest, packet), fixed.packets.limits())
    };
    if opened == Err(Unopened::Refused) {
      self.count_failure(limits)?;
    }
    let number = opened?.number;
    if kind.is_one_rtt() {
      self.first_data = Some(self.first_data.map_or(number, |first| first.min(number)));
    } else if kind.is_zero_rtt()
      && !planted(36)
      && self.first_data.is_some_and(|first| number > first)
    {
      // Behind the first 1-RTT packet nothing comes with older keys (RFC 9001 §5.5 and §5.6).
      return Err(Unopened::Refused);
    }
    opened
  }

  /// One more packet did not open. The connection ends when there are more of them than the AEAD
  /// allows, whatever keys they were tried with (RFC 9001 §6.6).
  fn count_failure(&mut self, limits: KeyLimits) -> Result<(), Unopened> {
    self.failed = self.failed.saturating_add(u64::from(!planted(17)));
    if self.failed <= limits.failed() {
      return Ok(());
    }
    self.is_over = true;
    #[cfg(feature = "simulation")]
    {
      self.marks |= MARK_KEYS_TOO_MANY_FAILED;
    }
    Err(Unopened::Broken(TransportError::AeadLimitReached))
  }

  /// Seals one packet in place, or says how the connection has to end.
  ///
  /// `number` is larger than every one that was sealed at this level. A 1-RTT packet gets its Key
  /// Phase here, and the keys may change before it. Once there are 1-RTT keys, no early data is
  /// sealed any more (RFC 9001 §5.6): an acknowledgement of it would look like one of a later
  /// 1-RTT packet, and so of keys that the peer may not have.
  pub(crate) fn seal(
    &mut self,
    now: Time,
    kind: PacketType,
    purpose: Purpose,
    number: u64,
    written: &WrittenHeader,
    packet: &mut [u8],
  ) -> Result<(), TransportError> {
    if kind.is_one_rtt() {
      let data = self.data.as_mut().ok_or(TransportError::InternalError)?;
      return data.seal(now, self.is_confirmed, purpose, number, written, packet);
    }
    if kind.is_zero_rtt() && self.data.is_some() && !planted(32) {
      return Err(TransportError::InternalError);
    }
    let Fixed { headers, packets } = self.fixed(kind).ok_or(TransportError::InternalError)?;
    packets.seal(headers, purpose, number, written, packet)
  }
}

#[cfg(feature = "simulation")]
impl<C: Crypto> Levels<C> {
  /// Verifies what always holds in the keys of a connection.
  pub(crate) fn check(&self) -> Result<(), Broken> {
    for fixed in [&self.initial, &self.early, &self.handshake]
      .into_iter()
      .flatten()
    {
      fixed.packets.check()?;
    }
    if let Some(data) = &self.data {
      data.check()?;
      if !self.is_confirmed && data.generation() != 0 && data.is_ours() {
        return Err(Broken::new(
          "keys: we have changed them before the handshake was confirmed",
        ));
      }
    }
    if self.is_over && self.failed == 0 {
      return Err(Broken::new("keys: over without a packet that has failed"));
    }
    Ok(())
  }

  /// Computes a digest of everything but the keys themselves, which is the same on every host.
  pub(crate) fn digest(&self) -> u64 {
    let mut h = Hasher::new();
    for fixed in [&self.initial, &self.early, &self.handshake] {
      h.write_bool(fixed.is_some());
      if let Some(fixed) = fixed {
        fixed.packets.digest(&mut h);
      }
    }
    h.write_bool(self.data.is_some());
    if let Some(data) = &self.data {
      data.digest(&mut h);
    }
    h.write_bool(self.is_complete);
    h.write_bool(self.is_confirmed);
    h.write_opt_u64(self.first_data);
    h.write_u64(self.failed);
    h.write_bool(self.is_over);
    h.finish()
  }

  /// Returns the marks that were set since the last call, and clears them.
  pub(crate) fn marks(&mut self) -> u128 {
    let data = self.data.as_mut().map_or(0, DataKeys::take_marks);
    core::mem::take(&mut self.marks) | data
  }
}

#[cfg(test)]
mod tests;
