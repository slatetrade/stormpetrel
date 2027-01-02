//! Leaf-path forwarders for `tests/no_panic.rs`. Gated behind
//! `test-no-panic`, doc-hidden, and exempt from semver.

use core::{net::SocketAddr, time::Duration};
use std::alloc::Global;

use crate::{
  cid::ConnectionId,
  connection::{
    build::{Ask, Why},
    item::{Control, Item as ConnItem, Lent},
    packet::{Arrived, Next, Opening, Packets},
  },
  frame::{Frame, StreamDir, decode_frame},
  keys::{
    MAX_TOKEN_LEN, Token, TokenAges, TokenFor,
    hollow::{Hollow, HollowKeys},
    levels::Levels,
    protect::{Purpose, Unopened},
    read_token,
    reset::{RESET_CHANCE_LEN, is_reset, last_octets, write_reset},
    retry::{check_retry, write_retry},
    write_token,
  },
  limits::Limits,
  packet::{InitialHeader, PacketType, ProtectedPacket, ShortHeader, VERSION_1, decode_packet},
  packet_number,
  received::{EcnCodepoint, Received, Space},
  recovery::{Fate, Recovery, Sent, Settle, Settled, View},
  stream::{
    Needed, Streams,
    types::{Item, Level, PeerLimits, StreamId},
  },
  time::Time,
};

/// Opaque pre-reserved `Recovery` wrapper constructed outside `#[no_panic]`
/// shims and passed by mutable reference through `black_box`.
pub struct NoPanicRecovery(Recovery<u32, Global>);

impl NoPanicRecovery {
  /// Constructs a pre-reserved instance so subsequent non-allocating calls
  /// can be verified panic-free at link time.
  pub fn new(client: bool, limits: Limits) -> Option<Self> {
    Recovery::with_reserved(client, limits, Global)
      .ok()
      .map(Self)
  }

  /// Reserves an item in `space` outside the `#[no_panic]` shim so `handle_ack`
  /// and `handle_deadline` exercise item settlement paths too.
  pub fn push_item(&mut self, space: u8, item: u32) -> bool {
    self.0.item(space_of(space), item)
  }
}

#[inline]
const fn space_of(code: u8) -> Space {
  match code & 3 {
    0 => Space::Initial,
    1 => Space::Handshake,
    _ => Space::Data,
  }
}

#[inline]
const fn ecn_of(code: u8) -> EcnCodepoint {
  match code & 3 {
    0 => EcnCodepoint::NotEct,
    1 => EcnCodepoint::Ect0,
    2 => EcnCodepoint::Ect1,
    _ => EcnCodepoint::Ce,
  }
}

struct NoPanicSettle<'a>(&'a mut u64);

impl Settle<u32> for NoPanicSettle<'_> {
  #[inline]
  fn item(&mut self, id: u32, fate: Fate) {
    let tag = match fate {
      Fate::Acked => 1u64,
      Fate::Lost => 2u64,
    };
    *self.0 = self.0.wrapping_add(u64::from(id)).wrapping_add(tag);
  }

  #[inline]
  fn packet(&mut self, packet: Settled) {
    *self.0 = self
      .0
      .wrapping_add(packet.number)
      .wrapping_add(u64::from(packet.size))
      .wrapping_add(u64::from(packet.path_probe));
  }
}

/// Forwards to `Received::is_new`, `Received::insert`, `Received::should_ack`,
/// `Received::ack_deadline`, `Received::rides`, `Received::open_ranges`,
/// `Received::set_ack_every`, `Received::encoded_len`, `Received::write`, and
/// `Received::ack_acked`.
#[inline]
pub fn received_insert_and_write(
  space: u8,
  now_ns: u64,
  pn0: u64,
  pn1: u64,
  flags: u8,
  room: usize,
  out: &mut [u8],
) -> usize {
  let eliciting = (flags & 1) != 0;
  let ecn = (flags >> 1) & 3;
  let least = usize::from((flags >> 3) & 31);
  let every = (flags >> 6) & 3;
  let mut rx = Received::new(space_of(space));
  rx.set_ack_every(every);
  let t0 = Time::from_nanos(now_ns);
  let t1 = t0.saturating_add(Duration::from_millis(2));
  let mut acc = usize::from(rx.is_new(pn0));
  acc = acc.wrapping_add(usize::from(rx.insert(t0, pn0, eliciting, ecn_of(ecn))));
  acc = acc.wrapping_add(usize::from(rx.insert(t1, pn1, eliciting, ecn_of(ecn))));
  acc = acc.wrapping_add(usize::from(rx.should_ack(t1)));
  acc = acc.wrapping_add(usize::from(rx.rides()));
  acc = acc.wrapping_add(rx.open_ranges());
  acc = acc.wrapping_add(rx.floor() as usize);
  acc = acc.wrapping_add(rx.encoded_len(t1, room));
  if let Some(dl) = rx.ack_deadline() {
    acc = acc.wrapping_add(dl.as_nanos() as usize);
  }
  if let Some((len, largest)) = rx.write(t1, room, least, out) {
    acc = acc.wrapping_add(len);
    if let Some(largest) = largest {
      acc = acc.wrapping_add(largest as usize);
      rx.ack_acked(largest);
    }
  }
  acc.wrapping_add(rx.open_ranges())
}

/// Forwards to non-allocating `Recovery::probe_timeout` and `Recovery::sent`.
#[inline]
pub fn recovery_sent(
  rec: &mut NoPanicRecovery,
  now_ns: u64,
  space: u8,
  size: u16,
  flags: u8,
) -> u64 {
  let now = Time::from_nanos(now_ns);
  let sp = space_of(space);
  let pn = rec.0.sent(
    now,
    sp,
    Sent {
      size,
      eliciting: (flags & 1) != 0,
      padded: (flags & 2) != 0,
      ecn: (flags & 4) != 0,
      path_probe: (flags & 8) != 0,
    },
  );
  pn.wrapping_add(rec.0.in_flight())
    .wrapping_add(rec.0.probe_timeout().as_nanos() as u64)
}

/// Forwards to `Recovery::handle_ack`.
#[inline]
pub fn recovery_handle_ack(
  rec: &mut NoPanicRecovery,
  now_ns: u64,
  space: u8,
  ack_wire: &[u8],
  delay_ns: u64,
  confirmed: bool,
) -> u64 {
  let Ok((_, Frame::Ack(ack))) = decode_frame(ack_wire) else {
    return 0;
  };
  let mut acc = 0u64;
  let res = rec.0.handle_ack(
    Time::from_nanos(now_ns),
    space_of(space),
    &ack,
    Duration::from_nanos(delay_ns),
    confirmed,
    NoPanicSettle(&mut acc),
  );
  let code = match res {
    Ok(()) => 1u64,
    Err(err) => err.code(),
  };
  acc
    .wrapping_add(code)
    .wrapping_add(rec.0.window())
    .wrapping_add(rec.0.in_flight())
    .wrapping_add(rec.0.rtt().as_nanos() as u64)
}

/// Forwards to `Recovery::deadline` and `Recovery::handle_deadline`.
#[inline]
pub fn recovery_handle_deadline(
  rec: &mut NoPanicRecovery,
  now_ns: u64,
  client: bool,
  confirmed: bool,
  keys: [bool; 3],
  has_waiting: bool,
  may_send: bool,
) -> u64 {
  let now = Time::from_nanos(now_ns);
  let view = View {
    client,
    confirmed,
    keys,
    waiting: if has_waiting {
      [Some(now), None]
    } else {
      [None, None]
    },
    heard: now,
    may_send,
  };
  let mut acc = rec.0.deadline(&view).map_or(0u64, Time::as_nanos);
  let owed = rec.0.handle_deadline(now, &view, NoPanicSettle(&mut acc));
  acc
    .wrapping_add(u64::from(owed.get(Space::Initial)))
    .wrapping_add(u64::from(owed.get(Space::Handshake)))
    .wrapping_add(u64::from(owed.get(Space::Data)))
    .wrapping_add(u64::from(rec.0.pto_count()))
}

/// Forwards to non-allocating `Recovery` lifecycle and configuration calls.
#[inline]
pub fn recovery_lifecycle_ops(
  rec: &mut NoPanicRecovery,
  space: u8,
  datagram: u64,
  delay_ms: u64,
  mode: u8,
) -> u64 {
  rec.0.set_datagram(datagram);
  rec
    .0
    .set_peer_max_ack_delay(Duration::from_millis(delay_ms));
  rec.0.idle();
  let sp = space_of(space);
  let skipped = rec.0.skip_next(sp);
  let mut acc = skipped
    .wrapping_add(rec.0.window())
    .wrapping_add(rec.0.in_flight())
    .wrapping_add(u64::from(rec.0.ecn_capable()))
    .wrapping_add(rec.0.probe_timeout().as_nanos() as u64)
    .wrapping_add(rec.0.min_rtt().map_or(0, |d| d.as_nanos() as u64));
  match mode & 3 {
    0 => rec.0.discard(sp, NoPanicSettle(&mut acc)),
    1 => rec.0.retry(NoPanicSettle(&mut acc)),
    2 => rec.0.cancel_pending(sp, NoPanicSettle(&mut acc)),
    _ => {
      let state = rec.0.new_path();
      acc = acc.wrapping_add(state.probe_timeout().as_nanos() as u64);
    }
  }
  acc
}

/// Forwards to `Recovery::new_path`, `PathState::probe_timeout`, and
/// `Recovery::restore_path`.
#[inline]
pub fn recovery_restore_path(rec: &mut NoPanicRecovery, now_ns: u64) -> u64 {
  let state = rec.0.new_path();
  let pto = state.probe_timeout().as_nanos() as u64;
  rec.0.restore_path(Time::from_nanos(now_ns), state);
  pto
    .wrapping_add(rec.0.window())
    .wrapping_add(rec.0.in_flight())
}

/// Opaque pre-reserved `Streams` wrapper constructed outside `#[no_panic]`
/// shims and passed by mutable reference through `black_box`.
pub struct NoPanicStreams(Streams<&'static [u8], Global>);

impl NoPanicStreams {
  /// Constructs a pre-reserved instance with peer limits applied and receive
  /// room pre-reserved so `receive`, `write_octets`, `write_control`, and
  /// `settle` run purely on non-allocating paths.
  pub fn new(is_client: bool, limits: Limits) -> Option<Self> {
    let mut s = Streams::with_reserved(is_client, limits, Global).ok()?;
    let _ = s.peer_limits(PeerLimits {
      initial_max_data: 65_536,
      initial_max_stream_data_bidi_local: 16_384,
      initial_max_stream_data_bidi_remote: 16_384,
      initial_max_stream_data_uni: 16_384,
      initial_max_streams_bidi: 4,
      initial_max_streams_uni: 4,
      max_datagram_frame_size: Some(1_200),
    });
    if let Ok(id) = s.open(StreamDir::Bidi) {
      let _ = s.send(id, b"no-panic stream payload".as_slice());
      let _ = s.finish(id);
    }
    let mut seed_out = [0u8; 256];
    let mut first = None;
    let _ = s.write_new(Level::Data, &mut seed_out, |it| {
      if first.is_none() {
        first = Some(it);
      }
      true
    });
    if let Some(it) = first {
      s.settle(it, Fate::Lost);
    }
    let _ = s.write_crypto(Level::Initial, b"no-panic crypto payload".as_slice());
    let _ = s.send_datagram(b"no-panic dgram".as_slice(), 1_200);
    let mut needed = Needed::default();
    if let Some(peer) = StreamId::from_parts(0, !is_client, StreamDir::Bidi) {
      let _ = s.make_room(&mut needed, peer, 0, 1_024);
    }
    let _ = s.make_room_crypto(&mut needed, Level::Initial, 0, 1_024);
    Some(Self(s))
  }
}

#[inline]
const fn level_of(code: u8) -> Level {
  match code & 3 {
    0 => Level::Initial,
    1 => Level::Handshake,
    _ => Level::Data,
  }
}

/// Forwards to non-allocating inbound stream and CRYPTO frame handling
/// (`receive`, `receive_crypto`, `handle_reset_stream`, `handle_max_*`,
/// `read`, and `consume`).
#[inline]
pub fn streams_receive(
  s: &mut NoPanicStreams,
  frame_wire: &[u8],
  level: u8,
  take_cap: usize,
) -> u64 {
  let Ok((_, frame)) = decode_frame(frame_wire) else {
    return 0;
  };
  let mut acc = 0u64;
  match frame {
    Frame::Stream(sf) => {
      let res = s.0.receive(&sf, |p| {
        let take = p.octets.len().min(take_cap);
        acc = acc.wrapping_add(take as u64).wrapping_add(u64::from(p.end));
        take
      });
      if let Err(e) = res {
        acc = acc.wrapping_add(e.code());
      }
      if let Some(id) = StreamId::new(sf.stream_id()) {
        if let Some(piece) = s.0.read(id) {
          acc = acc.wrapping_add(piece.octets.len() as u64);
        }
        acc = acc.wrapping_add(s.0.consume(id, take_cap) as u64);
      }
    }
    Frame::Crypto(cf) => {
      let lvl = level_of(level);
      let res = s.0.receive_crypto(lvl, &cf, |p| {
        let take = p.octets.len().min(take_cap);
        acc = acc.wrapping_add(take as u64);
        take
      });
      if let Err(e) = res {
        acc = acc.wrapping_add(e.code());
      }
      if let Some(piece) = s.0.read_crypto(lvl) {
        acc = acc.wrapping_add(piece.octets.len() as u64);
      }
      acc = acc.wrapping_add(s.0.consume_crypto(lvl, take_cap) as u64);
    }
    Frame::ResetStream(rf) => {
      if let Err(e) = s.0.handle_reset_stream(&rf) {
        acc = acc.wrapping_add(e.code());
      }
      if let Some(id) = StreamId::new(rf.stream_id()) {
        acc = acc.wrapping_add(u64::from(s.0.release(id)));
      }
    }
    Frame::MaxData(md) => s.0.handle_max_data(&md),
    Frame::MaxStreamData(msd) => {
      if let Err(e) = s.0.handle_max_stream_data(&msd) {
        acc = acc.wrapping_add(e.code());
      }
    }
    Frame::MaxStreams(ms) => s.0.handle_max_streams(&ms),
    _ => {}
  }
  acc.wrapping_add(s.0.live_streams() as u64)
}

/// Forwards to non-allocating `Streams::write_again`.
#[inline]
pub fn streams_write_octets(
  s: &mut NoPanicStreams,
  level: u8,
  allow_items: u8,
  out: &mut [u8],
) -> usize {
  let lvl = level_of(level);
  let mut left = allow_items;
  s.0.write_again(lvl, out, |_| {
    if left == 0 {
      return false;
    }
    left = left.saturating_sub(1);
    true
  })
}

/// Forwards to `Streams::write_control` and `Streams::write_datagram`.
#[inline]
pub fn streams_write_control(
  s: &mut NoPanicStreams,
  allow_items: u8,
  max_empty_packet: usize,
  out: &mut [u8],
) -> usize {
  let mut left = allow_items;
  let n1 = s.0.write_control(out, |_| {
    if left == 0 {
      return false;
    }
    left = left.saturating_sub(1);
    true
  });
  let rest = out.get_mut(n1..).unwrap_or(&mut []);
  let n2 = s.0.write_datagram(rest, max_empty_packet);
  n1.saturating_add(n2)
}

/// Forwards to `Streams::settle` across all `Item` variants and both `Fate`s.
#[inline]
pub fn streams_settle(
  s: &mut NoPanicStreams,
  kind: u8,
  a: u32,
  b: u32,
  len: u16,
  lost: bool,
) -> u64 {
  let fate = if lost { Fate::Lost } else { Fate::Acked };
  let item = match kind & 7 {
    0 => Item::Octets {
      chunk: a,
      at: b,
      len,
    },
    1 => Item::End(a),
    2 => Item::Reset(a),
    3 => Item::Stop(a),
    4 => Item::StreamWindow(a),
    5 => Item::Window,
    6 => Item::Streams(StreamDir::Bidi),
    _ => Item::Streams(StreamDir::Uni),
  };
  s.0.settle(item, fate);
  (s.0.live_streams() as u64).wrapping_add(u64::from(s.0.has_control()))
}

/// Opaque keys of a whole connection, over a library whose answers the compiler cannot foresee.
pub struct NoPanicKeys(Levels<Hollow>);

impl NoPanicKeys {
  /// Keys at the Initial and at the 1-RTT level, behind a handshake.
  pub fn new(first_change: u64) -> Self {
    let [now, next] = [HollowKeys::new(0), HollowKeys::new(1)];
    let mut levels = Levels::new();
    levels.install_initial(now, now);
    levels.install_data(now, now, next, first_change);
    levels.complete();
    levels.confirm();
    Self(levels)
  }
}

#[inline]
const fn kind_of(is_short: bool) -> PacketType {
  if is_short {
    PacketType::OneRtt
  } else {
    PacketType::Initial
  }
}

/// Forwards to the header encoders and to `Levels::seal`.
#[inline]
pub fn keys_seal(
  keys: &mut NoPanicKeys,
  now_ns: u64,
  is_short: bool,
  is_close: bool,
  number: u64,
  packet: &mut [u8],
) -> usize {
  let Ok(encoded) = packet_number::encode(number, None) else {
    return 0;
  };
  let id = ConnectionId::EMPTY;
  let written = if is_short {
    ShortHeader::new(id, false, false, encoded).encode(packet)
  } else {
    let room = packet.len().saturating_sub(13);
    InitialHeader::new(id, id, &[], room, encoded).encode(packet)
  };
  let Ok(written) = written else {
    return 0;
  };
  let purpose = if is_close {
    Purpose::Close
  } else {
    Purpose::Traffic
  };
  let sealed = keys.0.seal(
    Time::from_nanos(now_ns),
    kind_of(is_short),
    purpose,
    number,
    &written,
    packet,
  );
  match sealed {
    Ok(()) => written.pn_offset(),
    Err(error) => error.code() as usize,
  }
}

/// Forwards to `Levels::open`, and for a 1-RTT packet on to `DataKeys::acked`, as if it had
/// acknowledged itself.
#[inline]
pub fn keys_open(
  keys: &mut NoPanicKeys,
  now_ns: u64,
  pto_ns: u64,
  is_short: bool,
  at: usize,
  largest: Option<u64>,
  packet: &mut [u8],
) -> usize {
  let (now, pto) = (Time::from_nanos(now_ns), Duration::from_nanos(pto_ns));
  let opened = match keys
    .0
    .open(now, pto, kind_of(is_short), at, largest, packet)
  {
    Ok(opened) => opened,
    Err(Unopened::Broken(error)) => return error.code() as usize,
    Err(_) => return usize::MAX,
  };
  let Some(frames) = packet.get(opened.payload()) else {
    return 0;
  };
  let Some(data) = keys.0.data().filter(|_| is_short) else {
    return frames.len();
  };
  match data.acked(now, pto, opened.number(), opened.generation()) {
    Ok(()) => frames.len(),
    Err(error) => error.code() as usize,
  }
}

/// Forwards to the calls that move the 1-RTT keys on without a packet.
#[inline]
pub fn keys_move_on(keys: &mut NoPanicKeys, now_ns: u64, next: u64) -> usize {
  let now = Time::from_nanos(now_ns);
  let is_later = keys.0.deadline().is_some_and(|until| until > now);
  keys.0.handle_deadline(now);
  let Some(data) = keys.0.data() else {
    return 0;
  };
  data.want_change();
  usize::from(is_later)
    .wrapping_add(usize::from(data.take_next_owed()))
    .wrapping_add(usize::from(data.bring_next(HollowKeys::new(next))))
    .wrapping_add(1)
}

/// Forwards to `write_token`, for a Retry or for later.
#[inline]
pub fn token_write(
  salt: [u8; 16],
  ids: Option<(&[u8], &[u8])>,
  to: SocketAddr,
  date: u64,
  out: &mut [u8; MAX_TOKEN_LEN],
) -> usize {
  let purpose = match ids {
    Some((first_id, id)) => TokenFor::Retry {
      first_id: ConnectionId::from_slice(first_id).unwrap_or_default(),
      id: ConnectionId::from_slice(id).unwrap_or_default(),
    },
    None => TokenFor::Address,
  };
  write_token(&Hollow, &salt, &purpose, to, date, out).unwrap_or(0)
}

/// Forwards to `read_token`.
#[inline]
pub fn token_read(token: &[u8], from: SocketAddr, id: &[u8], date: u64, age_secs: u64) -> usize {
  let id = ConnectionId::from_slice(id).unwrap_or_default();
  let age = Duration::from_secs(age_secs);
  let ages = TokenAges::new().with_retry(age).with_address(age);
  match read_token(&Hollow, token, from, &id, date, ages) {
    None => 1,
    Some(Err(_)) => 2,
    Some(Ok(Token::Address { .. })) => 3,
    Some(Ok(Token::Retry { first_id })) => first_id.len().wrapping_add(4),
  }
}

/// Forwards to `write_retry` and `check_retry`.
#[inline]
pub fn retry_write_and_check(first_id: &[u8], id: &[u8], token: &[u8], out: &mut [u8]) -> usize {
  let first_id = ConnectionId::from_slice(first_id).unwrap_or_default();
  let id = ConnectionId::from_slice(id).unwrap_or_default();
  let len = write_retry(&Hollow, &first_id, first_id, id, token, out).unwrap_or(0);
  match decode_packet(out.get(..len).unwrap_or(&[]), 0) {
    Ok((_, ProtectedPacket::Retry(retry))) => {
      let is_taken = check_retry(&Hollow, &first_id, &retry).is_ok();
      len.wrapping_add(usize::from(is_taken))
    }
    _ => usize::MAX,
  }
}

/// Forwards to `write_reset`, `last_octets` and `is_reset`.
#[inline]
pub fn reset_write_and_find(
  id: &[u8],
  answered: usize,
  chance: &[u8; RESET_CHANCE_LEN],
  out: &mut [u8],
) -> usize {
  let id = ConnectionId::from_slice(id).unwrap_or_default();
  let len = write_reset(&Hollow, &id, answered, chance, out).unwrap_or(0);
  let is_found = last_octets(out).is_some_and(|last| is_reset(&last, &[last]));
  len.wrapping_add(usize::from(is_found)).wrapping_add(1)
}

/// How many random octets [`reset_write_and_find`] takes.
pub const RESET_CHANCE: usize = RESET_CHANCE_LEN;

struct NoPanicControl(u64);

impl Control for NoPanicControl {
  #[inline]
  fn front(&self, kind: PacketType, room: usize) -> Option<(ConnItem, Frame<'_>)> {
    if kind.is_one_rtt() && self.0 == 1 && room >= 1 {
      Some((ConnItem::Ping(7), Frame::Ping))
    } else {
      None
    }
  }

  #[inline]
  fn written(&mut self, _kind: PacketType) {
    self.0 = 0;
  }

  #[inline]
  fn settled(&mut self, _item: ConnItem, fate: Fate) {
    self.0 = self.0.wrapping_add(u64::from(fate == Fate::Acked));
  }

  #[inline]
  fn packet(&mut self, packet: Settled) {
    self.0 = self.0.wrapping_add(packet.number);
  }
}

/// Opaque pre-reserved `Packets` wrapper constructed outside `#[no_panic]` shims.
pub struct NoPanicPackets(Packets<Hollow, &'static [u8], Global>);

impl NoPanicPackets {
  /// Constructs pre-reserved packet-layer state with all encryption levels
  /// installed and receive room pre-allocated.
  pub fn new(is_client: bool) -> Option<Self> {
    let limits = Limits::new()
      .with_max_packets_in_flight(32)
      .with_max_items(64)
      .with_max_chunks(16)
      .with_max_datagrams(4)
      .with_max_local_bidi_streams(2)
      .with_max_local_uni_streams(2)
      .with_max_peer_bidi_streams(2)
      .with_max_peer_uni_streams(2);
    let mut p =
      Packets::with_reserved(is_client, limits, VERSION_1, 8, Some(1_200), Global).ok()?;
    let [k1, k2] = [HollowKeys::new(1), HollowKeys::new(2)];
    p.levels_mut().install_initial(k1, k1);
    p.levels_mut().install_handshake(k1, k1);
    p.levels_mut().install_data(k1, k1, k2, u64::MAX);
    p.levels_mut().complete();
    p.levels_mut().confirm();
    let _ = p.streams_mut().peer_limits(PeerLimits {
      initial_max_data: 65_536,
      initial_max_stream_data_bidi_local: 16_384,
      initial_max_stream_data_bidi_remote: 16_384,
      initial_max_stream_data_uni: 16_384,
      initial_max_streams_bidi: 4,
      initial_max_streams_uni: 4,
      max_datagram_frame_size: Some(1_200),
    });
    if let Ok(id) = p.streams_mut().open(StreamDir::Bidi) {
      let _ = p
        .streams_mut()
        .send(id, b"no-panic packet payload".as_slice());
    }
    let _ = p
      .streams_mut()
      .send_datagram(b"no-panic packet dgram".as_slice(), 1_200);
    let mut needed = Needed::default();
    if let Some(peer) = StreamId::from_parts(0, !is_client, StreamDir::Bidi) {
      let _ = p.streams_mut().make_room(&mut needed, peer, 0, 1_024);
    }
    let _ = p
      .streams_mut()
      .make_room_crypto(&mut needed, Level::Initial, 0, 1_024);
    Some(Self(p))
  }
}

/// Forwards to non-allocating `Packets::{begin, pad, seal, set_size, set_skip,
/// set_peer_ack_exponent, something_waits, empty_1rtt_payload_room, pace,
/// clear_pace}`.
#[inline]
pub fn packets_build_and_seal(
  p: &mut NoPanicPackets,
  now_ns: u64,
  mode: u8,
  out: &mut [u8],
) -> usize {
  let kind = match mode & 3 {
    0 => PacketType::Initial,
    1 => PacketType::Handshake,
    2 => PacketType::ZeroRtt,
    _ => PacketType::OneRtt,
  };
  let why = match (mode >> 2) & 3 {
    0 => Why::Room,
    1 => Why::AckAlone,
    _ => Why::Probe,
  };
  let to = ConnectionId::from_slice(&[0x22; 8]).unwrap_or_default();
  let from = ConnectionId::from_slice(&[0x11; 8]).unwrap_or_default();
  let ask = Ask {
    kind,
    to,
    from,
    token: &[],
    why,
    purpose: Purpose::Traffic,
    path_probe: (mode & 0x10) != 0,
    is_confirmed: (mode & 0x20) != 0,
    spin: (mode & 0x40) != 0,
    must_pad: (mode & 0x80) != 0,
  };
  let now = Time::from_nanos(now_ns);
  p.0.set_size(1_200);
  p.0.set_skip(8);
  p.0.set_peer_ack_exponent(mode & 31);
  let mut ctrl = NoPanicControl(u64::from((mode & 1) != 0));
  let mut acc = p.0.empty_1rtt_payload_room(to);
  acc = acc.wrapping_add(usize::from(p.0.something_waits(kind, &ctrl)));
  if p.0.pace().is_some() {
    p.0.clear_pace();
    acc = acc.wrapping_add(1);
  }
  if let Some(mut draft) = p.0.begin(&ask, out, 0) {
    p.0.pad(&mut draft, out.len(), out);
    let sealed = p.0.seal(now, &draft, false, &mut ctrl, out).is_ok();
    acc = acc
      .wrapping_add(draft.sealed_len())
      .wrapping_add(usize::from(sealed));
  }
  acc.wrapping_add(ctrl.0 as usize)
}

/// Forwards to `Packets::next`.
#[inline]
pub fn packets_next(p: &NoPanicPackets, rest: &[u8]) -> usize {
  match p.0.next(rest) {
    Some(Next::Packet(cut)) => cut.len.wrapping_add(cut.number_at).wrapping_add(1),
    Some(Next::Retry(n) | Next::Versions(n) | Next::Passed(n)) => n.wrapping_add(1),
    None => 0,
  }
}

/// Forwards to `Packets::open`.
#[inline]
pub fn packets_open(
  p: &mut NoPanicPackets,
  now_ns: u64,
  kind_bits: u8,
  number_at: usize,
  packet: &mut [u8],
) -> usize {
  let kind = match kind_bits & 3 {
    0 => PacketType::Initial,
    1 => PacketType::Handshake,
    2 => PacketType::ZeroRtt,
    _ => PacketType::OneRtt,
  };
  let cut = crate::connection::packet::Cut {
    kind,
    len: packet.len(),
    number_at,
    to: ConnectionId::EMPTY,
    from: None,
    has_token: false,
  };
  match p.0.open(Time::from_nanos(now_ns), &cut, packet) {
    Opening::Open {
      number,
      generation,
      payload,
    } => (number as usize)
      .wrapping_add(generation as usize)
      .wrapping_add(payload.len())
      .wrapping_add(1),
    Opening::Again => 2,
    Opening::NoKeys => 3,
    Opening::Refused => 4,
    Opening::Broken(e) => (e.code() as usize).wrapping_add(5),
  }
}

/// Forwards to `Packets::act_ack` for a decoded `ACK` frame.
#[inline]
pub fn packets_act_ack(
  p: &mut NoPanicPackets,
  now_ns: u64,
  kind_bits: u8,
  number: u64,
  generation: u64,
  frame_bytes: &[u8],
) -> usize {
  let Ok((_, Frame::Ack(ack))) = decode_frame(frame_bytes) else {
    return 0;
  };
  let kind = match kind_bits & 3 {
    0 => PacketType::Initial,
    1 => PacketType::Handshake,
    2 => PacketType::ZeroRtt,
    _ => PacketType::OneRtt,
  };
  let now = Time::from_nanos(now_ns);
  let arrived = Arrived {
    at: now,
    now,
    kind,
    number,
    generation,
    is_confirmed: (kind_bits & 4) != 0,
  };
  let mut ctrl = NoPanicControl(0);
  let acc = match p.0.act_ack(&arrived, &ack, &mut ctrl) {
    Ok(()) => 1usize,
    Err(e) => (e.code() as usize).wrapping_add(2),
  };
  acc.wrapping_add(ctrl.0 as usize)
}

/// Forwards to `Packets::act_frame` for a decoded non-`ACK`, non-`STOP_SENDING`
/// frame.
#[inline]
pub fn packets_act_frame(
  p: &mut NoPanicPackets,
  now_ns: u64,
  kind_bits: u8,
  number: u64,
  generation: u64,
  frame_bytes: &[u8],
) -> usize {
  let Ok((_, frame)) = decode_frame(frame_bytes) else {
    return 0;
  };
  let kind = match kind_bits & 3 {
    0 => PacketType::Initial,
    1 => PacketType::Handshake,
    2 => PacketType::ZeroRtt,
    _ => PacketType::OneRtt,
  };
  let now = Time::from_nanos(now_ns);
  let arrived = Arrived {
    at: now,
    now,
    kind,
    number,
    generation,
    is_confirmed: (kind_bits & 4) != 0,
  };
  match p.0.act_frame(&arrived, &frame, &mut |lent| match lent {
    Lent::Stream(sp) => sp.octets.len(),
    Lent::Crypto(cp) => cp.octets.len(),
    Lent::Datagram(d) | Lent::Token(d) | Lent::Reason(d) => d.len(),
  }) {
    Ok(b) => usize::from(b).wrapping_add(1),
    Err(e) => (e.code() as usize).wrapping_add(3),
  }
}

/// Forwards to `Packets::note`.
#[inline]
pub fn packets_note(
  p: &mut NoPanicPackets,
  now_ns: u64,
  kind_bits: u8,
  number: u64,
  asks: bool,
  ecn_bits: u8,
) -> usize {
  let kind = match kind_bits & 3 {
    0 => PacketType::Initial,
    1 => PacketType::Handshake,
    2 => PacketType::ZeroRtt,
    _ => PacketType::OneRtt,
  };
  let now = Time::from_nanos(now_ns);
  let arrived = Arrived {
    at: now,
    now,
    kind,
    number,
    generation: 0,
    is_confirmed: true,
  };
  p.0.note(&arrived, asks, ecn_of(ecn_bits));
  usize::from(p.0.received().should_ack(space_of(kind_bits), now)).wrapping_add(1)
}
