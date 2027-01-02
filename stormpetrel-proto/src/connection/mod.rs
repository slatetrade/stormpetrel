//! QUIC connection state machines, public connection API, and shared path vocabulary.

use core::net::{IpAddr, SocketAddr};

#[cfg(any(feature = "alloc", feature = "std"))]
use core::marker::PhantomData;
#[cfg(any(feature = "alloc", feature = "std"))]
use std::alloc::{Allocator, Global};

use crate::{
  cid::ConnectionId, keys::retry::MAX_RETRY_TOKEN_LEN, received::EcnCodepoint, time::Time,
};

#[cfg(any(feature = "alloc", feature = "std"))]
use crate::{
  block::Block,
  connection::{
    config::Config,
    end::{End, Reason, State as EndState},
    ids::Ids,
    item::Back,
    own::Own,
    packet::Packets,
    parameters::Seen,
    paths::{Paths, Spot},
  },
  endpoint::Accepted,
  error::{NoMemory, TransportError},
  keys::{Crypto, HeaderKeys, KeyLimits, PacketKeys, Refused, ResetToken, TAG_LEN},
  packet::PacketType,
  received::Space,
  recovery::{INITIAL_DATAGRAM, View},
  stream::types::{Level, StreamEvent},
  transport_params::EndpointRole,
  varint,
};

pub(crate) mod end;
pub(crate) mod ids;
pub(crate) mod mtu;
pub(crate) mod paths;

cfg_heap! {
  pub(crate) mod build;
  #[cfg(feature = "simulation")]
  mod check;
  pub(crate) mod config;
  mod handshake;
  pub(crate) mod item;
  mod own;
  pub(crate) mod packet;
  pub(crate) mod parameters;
  mod receive;
  mod transmit;
}

/// Both ends of a network path.
///
/// Two paths compare equal when the wire cannot distinguish them: an IPv4
/// address mapped into IPv6 equals the plain IPv4 address, the IPv6 flow label
/// is ignored, and the IPv6 scope ID counts for link-local addresses alone
/// (RFC 4007). Accessors return the addresses as supplied.
#[derive(Debug, Copy, Clone)]
pub struct Path {
  local: SocketAddr,
  peer: SocketAddr,
}

impl Path {
  /// Constructs a path from its local and peer socket addresses.
  #[inline]
  pub const fn new(local: SocketAddr, peer: SocketAddr) -> Self {
    Self { local, peer }
  }

  /// Returns the local socket address as originally supplied.
  #[inline]
  pub const fn local(&self) -> SocketAddr {
    self.local
  }

  /// Returns the peer socket address as originally supplied.
  #[inline]
  pub const fn peer(&self) -> SocketAddr {
    self.peer
  }
}

/// Maps an IP address to its canonical 16-octet IPv6 representation so IPv4
/// and IPv4-mapped IPv6 addresses compare and hash identically.
#[inline]
pub(crate) const fn canonical_ip(ip: IpAddr) -> [u8; 16] {
  match ip {
    IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
    IpAddr::V6(v6) => v6.octets(),
  }
}

/// Returns `true` if two socket addresses identify the same wire IP address.
///
/// IPv4 addresses and their IPv4-mapped IPv6 equivalents compare equal. For
/// link-local IPv6 addresses (`fe80::/10`), the interface scope ID must match
/// (RFC 4007); for all other addresses the scope ID is ignored.
#[inline]
pub(crate) const fn same_ip(a: SocketAddr, b: SocketAddr) -> bool {
  let x = canonical_ip(a.ip());
  let y = canonical_ip(b.ip());
  if u128::from_ne_bytes(x) != u128::from_ne_bytes(y) {
    return false;
  }
  match (a, b) {
    (SocketAddr::V6(va), SocketAddr::V6(vb)) if va.ip().is_unicast_link_local() => {
      va.scope_id() == vb.scope_id()
    }
    _ => true,
  }
}

/// Returns `true` if two socket addresses identify the same wire endpoint.
#[inline]
pub(crate) const fn same_addr(a: SocketAddr, b: SocketAddr) -> bool {
  a.port() == b.port() && same_ip(a, b)
}

impl PartialEq for Path {
  #[inline]
  fn eq(&self, other: &Self) -> bool {
    same_addr(self.local, other.local) && same_addr(self.peer, other.peer)
  }
}

impl Eq for Path {}

mod sealed {
  pub trait Sealed {}
  impl Sealed for super::Client {}
  impl Sealed for super::Server {}
}

/// Type-level endpoint role for a QUIC connection (`Client` or `Server`).
///
/// This trait is sealed and cannot be implemented outside this crate.
pub trait Role: sealed::Sealed {
  /// `true` for [`Client`], `false` for [`Server`].
  const IS_CLIENT: bool;
}

/// Client role marker for a QUIC connection.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct Client;

/// Server role marker for a QUIC connection.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct Server;

impl Role for Client {
  const IS_CLIENT: bool = true;
}

impl Role for Server {
  const IS_CLIENT: bool = false;
}

/// Arrival metadata for an incoming UDP datagram.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct Arrival {
  at: Time,
  path: Path,
  ecn: EcnCodepoint,
}

impl Arrival {
  /// Creates arrival metadata for a datagram received at `at` on `path` with `ecn`.
  #[inline]
  pub const fn new(at: Time, path: Path, ecn: EcnCodepoint) -> Self {
    Self { at, path, ecn }
  }

  /// Returns the monotonic arrival timestamp of the datagram.
  #[inline]
  pub const fn at(&self) -> Time {
    self.at
  }

  /// Returns the local and peer socket addresses of the datagram.
  #[inline]
  pub const fn path(&self) -> Path {
    self.path
  }

  /// Returns the IP ECN codepoint observed on the datagram.
  #[inline]
  pub const fn ecn(&self) -> EcnCodepoint {
    self.ecn
  }
}

/// Outcome of processing an incoming datagram or buffered remainder.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum Handled {
  /// Every packet in the slice was processed or discarded; nothing awaits keys.
  Whole,
  /// At least one packet starting at this byte offset awaits encryption keys
  /// that may still arrive; the caller should retain `datagram[offset..]` and
  /// pass it back to `Connection::handle_rest` after installing keys or
  /// completing the handshake.
  Rest(usize),
}

/// Outbound datagram metadata returned by `Connection::poll_transmit`.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct Transmit {
  path: Path,
  len: usize,
  segment: Option<usize>,
  ecn: EcnCodepoint,
}

impl Transmit {
  #[cfg(any(feature = "alloc", feature = "std"))]
  #[inline]
  const fn new(path: Path, len: usize, segment: Option<usize>, ecn: EcnCodepoint) -> Self {
    Self {
      path,
      len,
      segment,
      ecn,
    }
  }

  /// Returns the network path to which the datagram must be sent.
  #[inline]
  pub const fn path(&self) -> Path {
    self.path
  }

  /// Returns the number of octets written into the caller's output buffer.
  #[inline]
  pub const fn len(&self) -> usize {
    self.len
  }

  /// Returns `true` if zero octets were written.
  #[inline]
  pub const fn is_empty(&self) -> bool {
    self.len == 0
  }

  /// Returns the GSO segment size when multiple datagrams were batched, or
  /// `None` for a single datagram.
  #[inline]
  pub const fn segment(&self) -> Option<usize> {
    self.segment
  }

  /// Returns the IP ECN codepoint to mark on the outgoing datagram(s).
  #[inline]
  pub const fn ecn(&self) -> EcnCodepoint {
    self.ecn
  }
}

/// Outcome of 0-RTT early data reported alongside peer transport parameters.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum EarlyData {
  /// No 0-RTT early data was attempted on this connection.
  NotSent,
  /// 0-RTT early data was accepted by the server.
  Accepted,
  /// 0-RTT early data was rejected by the server.
  Refused,
}

/// Initial parameters for dialing a new client QUIC connection.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct Target<'a> {
  our_id: ConnectionId,
  first_id: ConnectionId,
  path: Path,
  token: &'a [u8],
}

impl<'a> Target<'a> {
  /// Validates and constructs a client dial target.
  ///
  /// Returns `None` if `our_id` is shorter than 4 octets, `first_id` is shorter
  /// than 8 octets (RFC 9000 §7.2), or `token` exceeds 512 octets.
  #[inline]
  pub const fn new(
    our_id: ConnectionId,
    first_id: ConnectionId,
    path: Path,
    token: &'a [u8],
  ) -> Option<Self> {
    if our_id.len() < 4 || first_id.len() < 8 || token.len() > MAX_RETRY_TOKEN_LEN {
      return None;
    }
    Some(Self {
      our_id,
      first_id,
      path,
      token,
    })
  }

  /// Returns our initial local connection ID (`4..=20` octets).
  #[inline]
  pub const fn our_id(&self) -> ConnectionId {
    self.our_id
  }

  /// Returns the initial Destination Connection ID (`8..=20` octets).
  #[inline]
  pub const fn first_id(&self) -> ConnectionId {
    self.first_id
  }

  /// Returns the initial local and server socket addresses.
  #[inline]
  pub const fn path(&self) -> Path {
    self.path
  }

  /// Returns the optional cached address-validation token (`0..=512` octets).
  #[inline]
  pub const fn token(&self) -> &'a [u8] {
    self.token
  }
}

/// Connection-level events surfaced by [`Connection::poll_event`].
#[cfg(any(feature = "alloc", feature = "std"))]
#[cfg_attr(docsrs, doc(cfg(any(feature = "alloc", feature = "std"))))]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum Event {
  /// Next 1-RTT packet protection key generation is needed via
  /// [`Connection::bring_next_keys`].
  WantsKeys,
  /// Handshake has been confirmed (RFC 9001 §4.1.2).
  Confirmed,
  /// Local connection IDs are wanted or retired, or active peer stateless reset
  /// tokens changed.
  Ids,
  /// Active network path moved to a new [`Path`].
  Moved(Path),
  /// An application-requested `PING` was acknowledged.
  PingAcked,
  /// Stream or datagram state-change event.
  Stream(StreamEvent),
  /// Connection has left the open state (delivered once, after all prior events).
  Closed(Reason),
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[repr(u8)]
enum Handshake {
  First = 0,
  Keys = 1,
  Complete = 2,
  Confirmed = 3,
}

#[cfg(any(feature = "alloc", feature = "std"))]
const EVT_WANTS_KEYS: u8 = 1 << 0;
#[cfg(any(feature = "alloc", feature = "std"))]
const EVT_CONFIRMED: u8 = 1 << 1;
#[cfg(any(feature = "alloc", feature = "std"))]
const EVT_IDS: u8 = 1 << 2;

#[cfg(any(feature = "alloc", feature = "std"))]
const FLAG_KNOWS_PEER: u8 = 1 << 0;
#[cfg(any(feature = "alloc", feature = "std"))]
const FLAG_SAW_FIRST_INITIAL: u8 = 1 << 1;
#[cfg(any(feature = "alloc", feature = "std"))]
const FLAG_SERVER_FIRST_DGRAM: u8 = 1 << 2;
#[cfg(any(feature = "alloc", feature = "std"))]
const FLAG_SERVER_ENDED_INITIAL: u8 = 1 << 3;
#[cfg(any(feature = "alloc", feature = "std"))]
const FLAG_SKIP_SEEDED: u8 = 1 << 4;

/// Minimum remaining anti-amplification allowance required to arm an ACK
/// deadline so a blocked server never spins on an unsent ACK.
#[cfg(any(feature = "alloc", feature = "std"))]
const MIN_ACK_ALLOWS: u64 = 128;

/// Sans-I/O QUIC connection state machine (RFC 9000, RFC 9001, RFC 9002, RFC 9221).
#[cfg(any(feature = "alloc", feature = "std"))]
#[cfg_attr(docsrs, doc(cfg(any(feature = "alloc", feature = "std"))))]
pub struct Connection<Ro: Role, C: Crypto, B: AsRef<[u8]>, A: Allocator = Global> {
  packets: Packets<C, B, A>,
  own: Own,
  crypto: C,
  config: Config,
  state: Handshake,
  probes: [u8; 3],
  waits: [Option<Time>; 2],
  seen: Time,
  heard: Time,
  first: Seen,
  our_first_id: ConnectionId,
  token: Block<u8, A>,
  token_len: u16,
  first_one_rtt: Option<u64>,
  spin: Option<bool>,
  reason: Option<B>,
  events: u8,
  flags: u8,
  #[cfg(feature = "simulation")]
  marks: u128,
  #[cfg(feature = "simulation")]
  last_deadline: Option<Time>,
  role: PhantomData<Ro>,
}

// Compile-time size bound on `Connection` without key material (< 8,192 octets).
#[cfg(any(feature = "alloc", feature = "std"))]
mod size_check {
  use super::*;

  struct ZeroKey;
  struct ZeroCrypto;

  impl PacketKeys for ZeroKey {
    fn seal(&self, _: u64, _: &[u8], _: &mut [u8]) -> Result<(), Refused> {
      Err(Refused)
    }
    fn open(&self, _: u64, _: &[u8], _: &mut [u8]) -> Result<usize, Refused> {
      Err(Refused)
    }
    fn limits(&self) -> KeyLimits {
      KeyLimits::new(1, 1)
    }
  }

  impl HeaderKeys for ZeroKey {
    fn our_mask(&self, _: &[u8; 16]) -> [u8; 5] {
      [0; 5]
    }
    fn their_mask(&self, _: &[u8; 16]) -> [u8; 5] {
      [0; 5]
    }
  }

  impl Crypto for ZeroCrypto {
    type Packet = ZeroKey;
    type Header = ZeroKey;

    fn initial(&self, _: &ConnectionId, _: EndpointRole) -> (Self::Header, Self::Packet) {
      (ZeroKey, ZeroKey)
    }
    fn retry_tag(&self, _: &[u8]) -> [u8; TAG_LEN] {
      [0; TAG_LEN]
    }
    fn seal_token(&self, _: &[u8; 16], _: &mut [u8]) -> Result<(), Refused> {
      Err(Refused)
    }
    fn open_token(&self, _: &[u8; 16], _: &mut [u8]) -> Result<usize, Refused> {
      Err(Refused)
    }
    fn reset_token(&self, _: &ConnectionId) -> ResetToken {
      ResetToken::new([0; 16])
    }
  }

  const _: () = assert!(size_of::<Connection<Client, ZeroCrypto, &'static [u8]>>() < 8_192);
  const _: () = assert!(size_of::<Connection<Server, ZeroCrypto, &'static [u8]>>() < 8_192);
}

#[cfg(any(feature = "alloc", feature = "std"))]
impl<C: Crypto, B: AsRef<[u8]>, A: Allocator + Clone> Connection<Client, C, B, A> {
  /// Starts a new outbound client connection at `now` targeting `target`.
  ///
  /// Derives Initial keys from `target.first_id()`, copies any address-validation
  /// token for inclusion in Initial packets, and starts the handshake deadline
  /// from `now`. When `config.reserves()` is enabled, pre-reserves all packet,
  /// recovery, stream, and 512-octet token buffers upfront.
  pub fn connect_in(
    now: Time,
    config: &Config,
    crypto: C,
    target: Target<'_>,
    alloc: A,
  ) -> Result<Self, NoMemory> {
    let mut packets = if config.reserves() {
      Packets::with_reserved(
        true,
        config.limits(),
        config.version(),
        target.our_id.len() as u8,
        config.datagram_frame(),
        alloc.clone(),
      )?
    } else {
      Packets::new_in(
        true,
        config.limits(),
        config.version(),
        target.our_id.len() as u8,
        config.datagram_frame(),
        alloc.clone(),
      )
    };

    packets
      .received
      .data_mut()
      .set_ack_every(config.ack_every());
    packets
      .received
      .data_mut()
      .set_max_ack_delay(config.max_ack_delay());

    let mut token = Block::new_in(MAX_RETRY_TOKEN_LEN, alloc);
    if config.reserves() {
      token.take_all()?;
    } else if !target.token.is_empty() {
      token.ensure(target.token.len())?;
    }
    let token_len = target.token.len();
    if token_len > 0
      && let Some(dst) = token.as_mut().get_mut(..token_len)
    {
      dst.copy_from_slice(target.token);
    }

    let (hdr, pkt) = crypto.initial(&target.first_id, EndpointRole::Client);
    packets.levels.install_initial(hdr, pkt);

    let ids = Ids::new(target.our_id, target.first_id);
    let paths = Paths::new(true, config.may_move(), target.path, true);
    let end = End::new(
      now,
      config.idle(),
      config.keep_alive(),
      config.handshake_most(),
    );

    Ok(Self {
      packets,
      own: Own::new(ids, paths, end),
      crypto,
      config: *config,
      state: Handshake::First,
      probes: [0; 3],
      waits: [None; 2],
      seen: now,
      heard: now,
      first: Seen {
        first_id: target.first_id,
        retry_id: None,
        theirs: ConnectionId::EMPTY,
      },
      our_first_id: target.our_id,
      token,
      token_len: token_len as u16,
      first_one_rtt: None,
      spin: None,
      reason: None,
      events: 0,
      flags: 0,
      #[cfg(feature = "simulation")]
      marks: 0,
      #[cfg(feature = "simulation")]
      last_deadline: None,
      role: PhantomData,
    })
  }
}

#[cfg(any(feature = "alloc", feature = "std"))]
impl<C: Crypto, B: AsRef<[u8]>, A: Allocator + Clone> Connection<Server, C, B, A> {
  /// Starts a new server connection for an [`Accepted`] incoming attempt using
  /// local connection ID `our_id`.
  ///
  /// Derives Initial keys from `accepted.retry_id()` if a Retry occurred, or
  /// `accepted.first_id()` otherwise. Anchors the connection clock and
  /// handshake deadline at `accepted.at()`.
  pub fn accept_in(
    config: &Config,
    crypto: C,
    accepted: Accepted,
    our_id: ConnectionId,
    alloc: A,
  ) -> Result<Self, NoMemory> {
    let mut packets = if config.reserves() {
      Packets::with_reserved(
        false,
        config.limits(),
        config.version(),
        our_id.len() as u8,
        config.datagram_frame(),
        alloc.clone(),
      )?
    } else {
      Packets::new_in(
        false,
        config.limits(),
        config.version(),
        our_id.len() as u8,
        config.datagram_frame(),
        alloc.clone(),
      )
    };

    packets
      .received
      .data_mut()
      .set_ack_every(config.ack_every());
    packets
      .received
      .data_mut()
      .set_max_ack_delay(config.max_ack_delay());

    let initial_id = accepted.retry_id().unwrap_or(accepted.first_id());
    let (hdr, pkt) = crypto.initial(&initial_id, EndpointRole::Server);
    packets.levels.install_initial(hdr, pkt);

    let now = accepted.at();
    let ids = Ids::new(our_id, accepted.client_id());
    let paths = Paths::new(
      false,
      config.may_move(),
      accepted.path(),
      accepted.is_validated(),
    );
    let end = End::new(
      now,
      config.idle(),
      config.keep_alive(),
      config.handshake_most(),
    );

    Ok(Self {
      packets,
      own: Own::new(ids, paths, end),
      crypto,
      config: *config,
      state: Handshake::First,
      probes: [0; 3],
      waits: [None; 2],
      seen: now,
      heard: now,
      first: Seen {
        first_id: accepted.first_id(),
        retry_id: accepted.retry_id(),
        theirs: accepted.client_id(),
      },
      our_first_id: our_id,
      token: Block::new_in(0, alloc),
      token_len: 0,
      first_one_rtt: None,
      spin: None,
      reason: None,
      events: 0,
      flags: FLAG_SERVER_FIRST_DGRAM,
      #[cfg(feature = "simulation")]
      marks: 0,
      #[cfg(feature = "simulation")]
      last_deadline: None,
      role: PhantomData,
    })
  }
}

#[cfg(test)]
std::thread_local! {
  static PLANTED_MISTAKE: core::cell::Cell<u8> = const { core::cell::Cell::new(0) };
}

#[cfg(test)]
#[inline]
pub(super) fn set_planted_mistake(m: u8) {
  PLANTED_MISTAKE.with(|c| c.set(m));
}

#[cfg(test)]
#[inline]
pub(super) fn planted_mistake() -> u8 {
  PLANTED_MISTAKE.with(core::cell::Cell::get)
}

#[cfg(not(test))]
#[inline]
pub(super) const fn planted_mistake() -> u8 {
  0
}

#[cfg(any(feature = "alloc", feature = "std"))]
impl<Ro: Role, C: Crypto, B: AsRef<[u8]>, A: Allocator> Connection<Ro, C, B, A> {
  /// Returns the earliest timestamp at which [`handle_deadline`](Self::handle_deadline)
  /// or [`poll_transmit`](Self::poll_transmit) must next be invoked.
  pub fn deadline(&self) -> Option<Time> {
    let pto = self.packets.recovery.probe_timeout();
    match self.own.end.state() {
      EndState::Over => None,
      EndState::Closing | EndState::Draining => self.own.end.deadline(pto),
      EndState::Open => {
        let mut earliest: Option<Time> = None;
        let mut consider = |candidate: Option<Time>| {
          if let Some(t) = candidate {
            earliest = Some(match earliest {
              Some(cur) if cur <= t => cur,
              _ => t,
            });
          }
        };

        consider(self.own.end.deadline(pto));
        consider(self.packets.levels.deadline());
        consider(self.own.paths.deadline());
        consider(self.packets.recovery.deadline(&self.recovery_view()));

        if planted_mistake() == 4 || self.own.paths.allows(Spot::InUse) >= MIN_ACK_ALLOWS {
          if self.packets.levels.has(PacketType::Initial) {
            consider(self.packets.received.ack_deadline(Space::Initial));
          }
          if self.packets.levels.has(PacketType::Handshake) {
            consider(self.packets.received.ack_deadline(Space::Handshake));
          }
          if self.packets.levels.has(PacketType::OneRtt) {
            consider(self.packets.received.ack_deadline(Space::Data));
          }
        }

        consider(self.packets.pace());
        earliest
      }
    }
  }

  /// Advances connection timers to `now`.
  pub fn handle_deadline(&mut self, now: Time) {
    self.seen = self.seen.max(now);
    let now = self.seen;
    #[cfg(feature = "simulation")]
    {
      self.last_deadline = Some(now);
    }

    let pto = self.packets.recovery.probe_timeout();
    self.own.end.handle_deadline(now, pto);
    if self.own.end.state() != EndState::Open {
      return;
    }

    self.packets.levels.handle_deadline(now);

    // Fire any elapsed per-space loss timers, then at most one PTO event.
    for _ in 0..4 {
      let view = self.recovery_view();
      let Some(due) = self.packets.recovery.deadline(&view) else {
        break;
      };
      if now < due {
        break;
      }
      let back = Back {
        streams: &mut self.packets.streams,
        received: &mut self.packets.received,
        control: &mut self.own,
      };
      let owed = self.packets.recovery.handle_deadline(now, &view, back);
      if !owed.is_empty() {
        for space in Space::ALL {
          let n = owed.get(space);
          if n > 0
            && let Some(slot) = self.probes.get_mut(space.index())
          {
            *slot = (*slot).max(n);
          }
        }
        break;
      }
    }

    self.clear_stale_waits();
  }

  /// Returns the next pending connection event in priority order, with
  /// [`Event::Closed`] delivered last and at most once.
  pub fn poll_event(&mut self) -> Option<Event> {
    if (self.events & EVT_WANTS_KEYS) != 0 {
      self.events &= !EVT_WANTS_KEYS;
      return Some(Event::WantsKeys);
    }
    if (self.events & EVT_CONFIRMED) != 0 {
      self.events &= !EVT_CONFIRMED;
      return Some(Event::Confirmed);
    }
    if (self.events & EVT_IDS) != 0 {
      self.events &= !EVT_IDS;
      return Some(Event::Ids);
    }
    if let Some(ev) = self.packets.streams.poll_event() {
      return Some(Event::Stream(ev));
    }
    self.own.end.take_closed().map(Event::Closed)
  }

  /// Initiates an application-level close (`0x1d`) with `code` and `reason`.
  ///
  /// Returns `false` without mutating state if `code > 2^62 - 1` or the
  /// connection is no longer open.
  pub fn close(&mut self, now: Time, code: u64, reason: B) -> bool {
    if code > varint::MAX || self.own.end.state() != EndState::Open {
      return false;
    }
    self.seen = self.seen.max(now);
    let now = self.seen;
    self.reason = Some(reason);
    let pto = self.packets.recovery.probe_timeout();
    self
      .own
      .end
      .close(now, pto, Reason::OursApplication { code });
    true
  }

  /// Returns the currently active network [`Path`].
  #[inline]
  pub fn path(&self) -> &Path {
    self.own.paths.path(Spot::InUse).unwrap_or(&EMPTY_PATH)
  }

  /// Returns `true` once the connection has reached its terminal closed state
  /// and may be forgotten by the driver.
  #[inline]
  pub const fn is_over(&self) -> bool {
    matches!(self.own.end.state(), EndState::Over)
  }

  // ── Shared crate-internal helpers ──────────────────────────────────────────

  #[inline]
  pub(super) const fn flag(&self, bit: u8) -> bool {
    (self.flags & bit) != 0
  }

  #[inline]
  pub(super) fn set_flag(&mut self, bit: u8) {
    self.flags |= bit;
  }

  #[inline]
  pub(super) fn clear_flag(&mut self, bit: u8) {
    self.flags &= !bit;
  }

  #[inline]
  pub(super) fn clear_space_queues(&mut self, space: Space) {
    let idx = space.index();
    if let Some(slot) = self.probes.get_mut(idx) {
      *slot = 0;
    }
    if let Some(slot) = self.waits.get_mut(idx) {
      *slot = None;
    }
  }

  #[cfg(feature = "simulation")]
  #[inline]
  pub(super) fn token_slice(&self) -> &[u8] {
    let len = usize::from(self.token_len);
    self.token.as_slice().get(..len).unwrap_or(&[])
  }

  #[cfg(feature = "simulation")]
  #[inline]
  pub(super) fn reason_bytes(&self) -> &[u8] {
    match &self.reason {
      Some(b) => b.as_ref(),
      None => &[],
    }
  }

  #[inline]
  pub(super) fn has_send_keys_in_space(&self, space: Space) -> bool {
    match space {
      Space::Initial => self.packets.levels.has(PacketType::Initial),
      Space::Handshake => self.packets.levels.has(PacketType::Handshake),
      Space::Data => {
        self.packets.levels.has(PacketType::OneRtt)
          || (Ro::IS_CLIENT && self.packets.levels.has(PacketType::ZeroRtt))
      }
    }
  }

  #[inline]
  pub(super) fn recovery_view(&self) -> View {
    View {
      client: Ro::IS_CLIENT,
      confirmed: self.state == Handshake::Confirmed,
      keys: [
        self.has_send_keys_in_space(Space::Initial),
        self.has_send_keys_in_space(Space::Handshake),
        self.has_send_keys_in_space(Space::Data),
      ],
      waiting: self.waits,
      heard: self.heard,
      may_send: planted_mistake() == 12 || self.own.paths.allows(Spot::InUse) >= INITIAL_DATAGRAM,
    }
  }

  pub(super) fn close_transport(&mut self, now: Time, error: TransportError, frame: u64) {
    let pto = self.packets.recovery.probe_timeout();
    self
      .own
      .end
      .close(now, pto, Reason::OursTransport { error, frame });
  }

  pub(super) fn clear_stale_waits(&mut self) {
    for (idx, (kind, level)) in [
      (PacketType::Initial, Level::Initial),
      (PacketType::Handshake, Level::Handshake),
    ]
    .into_iter()
    .enumerate()
    {
      let waiting = self.packets.levels.has(kind)
        && (self.packets.streams.has_waiting(level) || self.packets.streams.has_new(level));
      if !waiting && let Some(slot) = self.waits.get_mut(idx) {
        *slot = None;
      }
    }
  }

  pub(super) fn update_waits(&mut self, now: Time) {
    for (idx, (kind, level)) in [
      (PacketType::Initial, Level::Initial),
      (PacketType::Handshake, Level::Handshake),
    ]
    .into_iter()
    .enumerate()
    {
      let waiting = self.packets.levels.has(kind)
        && (self.packets.streams.has_waiting(level) || self.packets.streams.has_new(level));
      if let Some(slot) = self.waits.get_mut(idx) {
        if !waiting {
          *slot = None;
        } else if slot.is_none() {
          *slot = Some(now);
        }
      }
    }
  }
}

#[cfg(any(feature = "alloc", feature = "std"))]
static EMPTY_PATH: Path = Path::new(
  SocketAddr::new(IpAddr::V4(core::net::Ipv4Addr::UNSPECIFIED), 0),
  SocketAddr::new(IpAddr::V4(core::net::Ipv4Addr::UNSPECIFIED), 0),
);

#[cfg(test)]
mod tests;
