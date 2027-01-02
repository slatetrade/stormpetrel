//! Leaf-path forwarders for `tests/no_panic.rs`. Gated behind
//! `test-no-panic`, doc-hidden, and exempt from semver.

use core::{net::SocketAddr, time::Duration};
use std::alloc::Global;

use crate::{
  cid::ConnectionId,
  connection::{
    Client, Connection, EarlyData, Event, Path, Target,
    build::{Ask, Why},
    config::Config,
    end::{End, Reason},
    ids::{IdFrame, Ids},
    item::{Control, Item as ConnItem, Lent},
    mtu::{Change, Mtu},
    packet::{Arrived, Next, Opening, Packets},
    parameters::{Eight, Seen, peers, remembered},
    paths::{Origin, Outcome, Paths, Spot},
  },
  endpoint::{
    Handle,
    attempts::{AttemptLimits, Attempts, First, Judged, judge, write_refusal},
    nobody::{Nobody, destination},
    table::{Added, TOKENS_EACH, Table},
    used::{NoTokens, TwoPeriods, UsedTokens},
  },
  error::TransportError,
  frame::{Frame, NewConnectionIdFrame, StreamDir, decode_frame},
  keys::{
    MAX_TOKEN_LEN, ResetToken, Token, TokenAges, TokenFor,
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
    types::{Item, Level, PeerLimits, StreamId, WhenFull},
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
  acc = acc.wrapping_add(rx.encoded_len(t1, room));
  if let Some(dl) = rx.ack_deadline() {
    acc = acc.wrapping_add(dl.as_nanos() as usize);
  }
  if let Some((len, largest)) = rx.write(t1, room, least, out) {
    acc = acc.wrapping_add(len).wrapping_add(largest as usize);
    rx.ack_acked(largest);
  }
  acc.wrapping_add(rx.range_count())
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
    let _ = s.send_datagram(b"no-panic dgram".as_slice(), 1_200, WhenFull::Refuse);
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
        let consumed = s.0.consume(id, take_cap);
        acc = acc
          .wrapping_add(consumed.octets() as u64)
          .wrapping_add(u64::from(consumed.ended()));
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
    Frame::DataBlocked(db) => s.0.handle_data_blocked(&db),
    Frame::StreamDataBlocked(sdb) => {
      if let Err(e) = s.0.handle_stream_data_blocked(&sdb) {
        acc = acc.wrapping_add(e.code());
      }
    }
    Frame::StreamsBlocked(sb) => s.0.handle_streams_blocked(&sb),
    _ => {}
  }
  if let Err(e) = s.0.end_crypto(level_of(level)) {
    acc = acc.wrapping_add(e.code());
  }
  if let Some(max_dg) = s.0.largest_datagram(take_cap) {
    acc = acc.wrapping_add(max_dg as u64);
  }
  acc
    .wrapping_add(s.0.live_streams() as u64)
    .wrapping_add(s.0.open_sends() as u64)
    .wrapping_add(s.0.sent_datagrams())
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
  let item = match kind & 15 {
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
    7 => Item::Streams(StreamDir::Uni),
    8 => Item::DataBlocked,
    9 => Item::StreamDataBlocked(a),
    10 => Item::StreamsBlocked(StreamDir::Bidi),
    _ => Item::StreamsBlocked(StreamDir::Uni),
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

/// Opaque `Ids` wrapper for link-time `no_panic` verification.
pub struct NoPanicIds(Ids);

impl NoPanicIds {
  /// Constructs a pair of non-empty sequence-0 connection IDs with peer limit 3.
  pub fn new(ours: &[u8], theirs: &[u8]) -> Self {
    let mut ids = Ids::new(
      ConnectionId::from_slice(ours).unwrap_or(ConnectionId::EMPTY),
      ConnectionId::from_slice(theirs).unwrap_or(ConnectionId::EMPTY),
    );
    ids.peer_allows(3);
    Self(ids)
  }
}

/// Forwards to all per-packet / per-frame operations on `Ids`.
#[inline]
pub fn ids_packet_ops(
  ids: &mut NoPanicIds,
  seq: u64,
  rpt: u64,
  cid_bytes: &[u8],
  tok_bytes: [u8; 16],
  flags: u8,
) -> u64 {
  let cid = ConnectionId::from_slice(cid_bytes).unwrap_or(ConnectionId::EMPTY);
  let tok = ResetToken::new(tok_bytes);
  let mut acc = ids.0.wanted() as u64;

  if (flags & 1) != 0 {
    acc = acc.wrapping_add(u64::from(ids.0.bring(cid, tok)));
  }
  if (flags & 2) != 0
    && let Some(retired) = ids.0.take_retired()
  {
    acc = acc.wrapping_add(retired.len() as u64);
  }
  if (flags & 4) != 0 {
    acc = acc.wrapping_add(match ids.0.retired_by_peer(seq, &cid) {
      Ok(()) => 1,
      Err(e) => e.code(),
    });
  }
  if let Some(n) = ids.0.number_of_ours(&cid) {
    acc = acc.wrapping_add(n);
  }
  if (flags & 8) != 0 {
    ids.0.set_first_token(tok);
  }
  if let Ok(frame) = NewConnectionIdFrame::new(seq, rpt, cid, tok_bytes) {
    acc = acc.wrapping_add(match ids.0.from_peer(&frame) {
      Ok(()) => 1,
      Err(e) => e.code(),
    });
  }
  if let Some(taken) = ids.0.take() {
    acc = acc.wrapping_add(taken);
    if let Some(c) = ids.0.theirs(taken) {
      acc = acc.wrapping_add(c.len() as u64);
    }
    if ids.0.token(taken).is_some() {
      acc = acc.wrapping_add(1);
    }
    acc = acc.wrapping_add(u64::from(ids.0.asked_back(taken)));
    if (flags & 16) != 0 {
      acc = acc.wrapping_add(match ids.0.release(taken) {
        Ok(()) => 1,
        Err(e) => e.code(),
      });
    }
  }
  if let Some((what, _frame)) = ids.0.owed() {
    ids.0.sent(what);
    let fate = if (flags & 32) != 0 {
      Fate::Lost
    } else {
      Fate::Acked
    };
    ids.0.settled(what, fate);
    acc = acc.wrapping_add(match what {
      IdFrame::New(n) | IdFrame::Retire(n) => n.wrapping_add(1),
    });
  }
  acc
}

/// Forwards to `connection::parameters::peers`.
#[inline]
pub fn params_peers(
  is_client: bool,
  octets: &[u8],
  first_id: &[u8],
  retry_id: Option<&[u8]>,
  theirs: &[u8],
  then_octets: Option<&[u8]>,
) -> u64 {
  let seen = Seen {
    first_id: ConnectionId::from_slice(first_id).unwrap_or(ConnectionId::EMPTY),
    retry_id: retry_id.map(|b| ConnectionId::from_slice(b).unwrap_or(ConnectionId::EMPTY)),
    theirs: ConnectionId::from_slice(theirs).unwrap_or(ConnectionId::EMPTY),
  };
  let then: Option<Eight> = then_octets.and_then(remembered);
  match peers(is_client, octets, &seen, then.as_ref()) {
    Ok(tp) => tp
      .initial_max_data()
      .wrapping_add(tp.active_connection_id_limit())
      .wrapping_add(1),
    Err(err) => err.code().wrapping_add(1),
  }
}

/// Forwards to `connection::parameters::remembered`.
#[inline]
pub fn params_remembered(octets: &[u8]) -> u64 {
  match remembered(octets) {
    Some(eight) => eight
      .limits
      .initial_max_data
      .wrapping_add(eight.active_connection_id_limit)
      .wrapping_add(1),
    None => 0,
  }
}

/// Forwards to `Config::keeps`.
#[inline]
pub fn params_config_keeps(
  connection_window: u64,
  stream_window: u64,
  datagram_frame: Option<u64>,
  then: &[u8],
) -> bool {
  let limits = Limits::for_server()
    .with_connection_window(connection_window)
    .with_stream_window(stream_window);
  let cfg = Config::for_server()
    .with_limits(limits)
    .with_datagram_frame(datagram_frame);
  cfg.keeps(then)
}

/// Opaque `End` wrapper for link-time `no_panic` verification.
pub struct NoPanicEnd(End);

impl NoPanicEnd {
  /// Constructs a connection end tracker with standard defaults.
  pub fn new(now_ns: u64, idle_ms: u64, keep_alive_ms: Option<u64>, hs_ms: u64) -> Self {
    Self(End::new(
      Time::from_nanos(now_ns),
      Duration::from_millis(idle_ms),
      keep_alive_ms.map(Duration::from_millis),
      Duration::from_millis(hs_ms),
    ))
  }
}

/// Forwards to all per-packet / per-timer operations on `End`.
#[inline]
pub fn end_packet_ops(
  end: &mut NoPanicEnd,
  now_ns: u64,
  pto_ns: u64,
  mode: u8,
  room: usize,
  text: &[u8],
) -> u64 {
  let now = Time::from_nanos(now_ns);
  let pto = Duration::from_nanos(pto_ns);
  let mut acc = 0u64;

  match mode & 7 {
    0 => end.0.opened(now, (mode & 8) != 0),
    1 => end.0.sent(now, (mode & 8) != 0),
    2 => {
      end.0.peer_idle(Duration::from_millis(u64::from(mode)));
      end.0.completed();
      end.0.confirmed();
    }
    3 => {
      let reason = if (mode & 8) == 0 {
        Reason::OursApplication {
          code: u64::from(mode),
        }
      } else {
        Reason::OursTransport {
          error: crate::error::TransportError::ProtocolViolation,
          frame: 0x06,
        }
      };
      end.0.close(now, pto, reason);
    }
    4 => {
      let reason = if (mode & 8) == 0 {
        Reason::Reset
      } else {
        Reason::PeerApplication { code: 7 }
      };
      end.0.came(now, pto, reason);
    }
    5 => end.0.stop(Reason::Idle),
    _ => end.0.handle_deadline(now, pto),
  }

  if let Some(dl) = end.0.deadline(pto) {
    acc = acc.wrapping_add(dl.as_nanos());
  }
  if end.0.owes_close() {
    let kind = if (mode & 16) == 0 {
      PacketType::Initial
    } else {
      PacketType::OneRtt
    };
    if let Some(frame) = end.0.frame(kind, room, text) {
      acc = acc
        .wrapping_add(frame.error_code())
        .wrapping_add(frame.reason().len() as u64);
    }
    end.0.close_sent();
  }
  if end.0.owes_ping() {
    end.0.ping_sent();
    acc = acc.wrapping_add(1);
  }
  if end.0.take_closed().is_some() {
    acc = acc.wrapping_add(1);
  }
  acc.wrapping_add(end.0.state() as u64)
}

/// Opaque `Paths` wrapper constructed outside `#[no_panic]` shims and passed
/// by mutable reference through `black_box`.
pub struct NoPanicPaths(Paths);

impl NoPanicPaths {
  /// Constructs a `Paths` state machine for link-time panic-freedom verification.
  pub fn new(is_client: bool, may_move: bool, local: SocketAddr, peer: SocketAddr) -> Self {
    Self(Paths::new(
      is_client,
      may_move,
      Path::new(local, peer),
      false,
    ))
  }
}

/// Forwards to every per-datagram and per-packet `Paths` method.
#[inline]
pub fn paths_packet_ops(
  paths: &mut NoPanicPaths,
  now_ns: u64,
  local: SocketAddr,
  peer: SocketAddr,
  octets: usize,
  data: [u8; 8],
  op: u8,
) -> u64 {
  let now = Time::from_nanos(now_ns);
  let path = Path::new(local, peer);
  let spot = match op & 3 {
    0 => Spot::InUse,
    1 => Spot::Last,
    _ => Spot::Probed,
  };
  let mut acc = 0u64;
  match op >> 2 {
    0 => {
      acc = acc.wrapping_add(match paths.0.came(&path, octets) {
        Origin::Known(s) => s as u64,
        Origin::Elsewhere => 10,
        Origin::Refused => 20,
      });
    }
    1 => paths.0.went(spot, octets),
    2 => paths.0.validated(),
    3 => paths.0.confirmed(),
    4 => paths.0.forbid_moves(),
    5 => {
      acc = acc.wrapping_add(paths.0.question(&path, octets, data).unwrap_or(0));
    }
    6 => {
      if let Some(a) = paths.0.answer(now, &data) {
        acc = acc
          .wrapping_add(a.spot as u64)
          .wrapping_add(a.validation as u64)
          .wrapping_add(u64::from(a.last_forgotten))
          .wrapping_add(a.gone.unwrap_or(0));
      }
    }
    7 => {
      let existing = if paths.0.path(Spot::Last) == Some(&path) {
        paths.0.theirs(Spot::Last)
      } else if paths.0.path(Spot::Probed) == Some(&path) {
        paths.0.theirs(Spot::Probed)
      } else {
        None
      };
      let id = existing.unwrap_or_else(|| u64::from(op));
      let m = paths
        .0
        .moved(now, &path, octets, id, Duration::from_millis(500));
      acc = acc
        .wrapping_add(u64::from(m.is_back))
        .wrapping_add(u64::from(m.is_port_only))
        .wrapping_add(u64::from(m.left_validated))
        .wrapping_add(m.gone.unwrap_or(0));
    }
    8 => {
      if paths.0.may_change(&local) {
        let m = paths.0.local_changed(local, u64::from(op));
        acc = acc.wrapping_add(m.gone.unwrap_or(0));
      }
    }
    9 => {
      acc = acc.wrapping_add(paths.0.set_theirs(spot, Some(u64::from(op))).unwrap_or(0));
    }
    10 => {
      if let Some(s) = paths.0.owed_alone(now) {
        acc = acc.wrapping_add(s as u64);
        if let Some(ans) = paths.0.answer_owed(s) {
          acc = acc.wrapping_add(u64::from(ans[0]));
          paths.0.answered(s);
        }
        if paths.0.owes_question(now, s) {
          paths.0.asked(now, s, data, (op & 1) != 0);
        }
      }
    }
    _ => {
      acc = acc.wrapping_add(match paths.0.handle_deadline(now) {
        Outcome::Nothing => 0,
        Outcome::Back { gone } => 1u64.wrapping_add(gone.unwrap_or(0)),
        Outcome::LastGone { gone } => 2u64.wrapping_add(gone.unwrap_or(0)),
        Outcome::Lost => 3,
      });
    }
  }
  acc
    .wrapping_add(paths.0.allows(spot))
    .wrapping_add(u64::from(paths.0.may_move()))
    .wrapping_add(u64::from(paths.0.path(spot).is_some()))
    .wrapping_add(paths.0.theirs(spot).unwrap_or(0))
    .wrapping_add(paths.0.deadline().map_or(0, Time::as_nanos))
}

/// Opaque pre-allocated `Table` wrapper constructed outside `#[no_panic]` shims
/// and passed by mutable reference through `black_box`.
pub struct NoPanicTable(Table<Global>);

impl NoPanicTable {
  /// Allocates a fixed-capacity `Table` outside the `#[no_panic]` shim so all
  /// runtime lookup and mutation operations are verified panic-free at link time.
  pub fn new(most: u32, key: [u8; 16]) -> Option<Self> {
    Table::new_in(most, key, Global).ok().map(Self)
  }
}

/// Forwards to every post-construction `Table` operation.
#[inline]
pub fn table_packet_ops(
  table: &mut NoPanicTable,
  place: u32,
  generation: u32,
  peer: SocketAddr,
  id_bytes: &[u8],
  token_bytes: [u8; 16],
  op: u8,
) -> u64 {
  let handle = Handle::new(place, generation);
  let cid = ConnectionId::from_slice(id_bytes).unwrap_or(ConnectionId::EMPTY);
  let token = ResetToken::new(token_bytes);
  let mut acc = 0u64;
  match op & 0x0f {
    0 => {
      if let Some(h) = table.0.open() {
        acc = acc.wrapping_add(u64::from(h.place()));
      }
    }
    1 => acc = acc.wrapping_add(u64::from(table.0.close(handle))),
    2 => {
      acc = acc.wrapping_add(match table.0.add_id(handle, &cid) {
        Added::Yes => 1,
        Added::Taken => 2,
        Added::Full => 3,
        Added::Gone => 4,
      });
    }
    3 => acc = acc.wrapping_add(u64::from(table.0.remove_id(handle, &cid))),
    4 => {
      acc = acc.wrapping_add(match table.0.set_first(handle, peer, &cid) {
        Added::Yes => 1,
        Added::Taken => 2,
        Added::Full => 3,
        Added::Gone => 4,
      });
    }
    5 => {
      let arr: [Option<ResetToken>; TOKENS_EACH] = [Some(token), None, None];
      table.0.set_tokens(handle, arr);
    }
    6 => {
      if let Some(h) = table.0.find_id(id_bytes) {
        acc = acc.wrapping_add(u64::from(h.place()));
      }
    }
    7 => {
      if let Some(h) = table.0.find_first(peer, id_bytes) {
        acc = acc.wrapping_add(u64::from(h.place()));
      }
    }
    8 => {
      if let Some(h) = table.0.find_token(&token) {
        acc = acc.wrapping_add(u64::from(h.place()));
      }
    }
    9 => table.0.set_note(handle, place),
    _ => acc = acc.wrapping_add(u64::from(table.0.note(handle).unwrap_or(0))),
  }
  acc.wrapping_add(u64::from(table.0.live()))
}

/// Opaque pre-allocated `Attempts` wrapper constructed outside `#[no_panic]`
/// shims and passed by mutable reference through `black_box`.
pub struct NoPanicAttempts(Attempts<Global>);

impl NoPanicAttempts {
  /// Allocates a fixed-capacity `Attempts` queue outside the `#[no_panic]` shim.
  pub fn new(attempts: u32, datagrams: u8, octets: usize) -> Option<Self> {
    let limits = AttemptLimits::new()
      .with_attempts(attempts)
      .with_datagrams(datagrams)
      .with_octets(octets);
    Attempts::new_in(limits, Global).ok().map(Self)
  }
}

/// Opaque pre-allocated `TwoPeriods` wrapper constructed outside `#[no_panic]`
/// shims and passed by mutable reference through `black_box`.
pub struct NoPanicTwoPeriods(TwoPeriods<Global>);

impl NoPanicTwoPeriods {
  /// Allocates a fixed-capacity `TwoPeriods` filter outside the `#[no_panic]` shim.
  pub fn new(most: u32, period_secs: u64, key: [u8; 16]) -> Option<Self> {
    TwoPeriods::new_in(most, Duration::from_secs(period_secs), key, Global)
      .ok()
      .map(Self)
  }
}

/// Forwards to every post-construction `Attempts` method.
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn attempts_packet_ops(
  attempts: &mut NoPanicAttempts,
  now_ns: u64,
  local: SocketAddr,
  peer: SocketAddr,
  to_bytes: &[u8],
  from_bytes: &[u8],
  octets: usize,
  slot: u32,
  op: u8,
) -> u64 {
  let now = Time::from_nanos(now_ns);
  let path = Path::new(local, peer);
  let first = First {
    to: ConnectionId::from_slice(to_bytes).unwrap_or_default(),
    from: ConnectionId::from_slice(from_bytes).unwrap_or_default(),
  };
  let mut acc = u64::from(attempts.0.has_room(octets));
  match op & 0x07 {
    0 => {
      let judged = match (op >> 3) & 3 {
        0 => Judged::None,
        1 => Judged::Validated { first_id: None },
        2 => Judged::Validated {
          first_id: Some(first.from),
        },
        _ => Judged::Invalid,
      };
      if let Some(s) = attempts.0.begin(
        now,
        1_700_000_000,
        path,
        first,
        judged,
        octets,
        Handle::new(slot, 0),
      ) {
        acc = acc.wrapping_add(u64::from(s));
      }
    }
    1 => acc = acc.wrapping_add(u64::from(attempts.0.more(slot, octets))),
    2 => {
      if let Some(v) = attempts.0.view(slot) {
        acc = acc
          .wrapping_add(u64::from(v.is_validated()))
          .wrapping_add(u64::from(v.may_retry()))
          .wrapping_add(v.octets() as u64);
      }
    }
    3 => {
      if let Some(a) = attempts.0.take(slot) {
        acc = acc.wrapping_add(a.at().as_nanos());
      }
    }
    4 => {
      if let Some(h) = attempts.0.forget(slot) {
        acc = acc.wrapping_add(u64::from(h.place()));
      }
    }
    _ => {
      if let Some(h) = attempts.0.expire(now) {
        acc = acc.wrapping_add(u64::from(h.place()));
      }
    }
  }
  acc.wrapping_add(attempts.0.deadline().map_or(0, Time::as_nanos))
}

/// Forwards to `judge`, `TwoPeriods::take`, `NoTokens::take`, and `write_refusal`.
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn attempts_judge_and_refuse(
  used: &mut NoPanicTwoPeriods,
  token: &[u8],
  from: SocketAddr,
  to_bytes: &[u8],
  from_bytes: &[u8],
  now_ns: u64,
  date: u64,
  salt: [u8; 16],
  out: &mut [u8],
) -> usize {
  let now = Time::from_nanos(now_ns);
  let to = ConnectionId::from_slice(to_bytes).unwrap_or_default();
  let client = ConnectionId::from_slice(from_bytes).unwrap_or_default();
  let ages = TokenAges::new();
  let j = judge(&Hollow, token, from, &to, now, date, ages, &mut used.0);
  let j_code = match j {
    Judged::None => 1usize,
    Judged::Validated { first_id: None } => 2,
    Judged::Validated { first_id: Some(_) } => 3,
    Judged::Invalid => 4,
  };
  let t1 = usize::from(NoTokens.take(&salt, now));
  let t2 = usize::from(used.0.take(&salt, now));
  let first = First { to, from: client };
  let rlen = write_refusal(&Hollow, &first, TransportError::ConnectionRefused, out);
  j_code.wrapping_add(t1).wrapping_add(t2).wrapping_add(rlen)
}

/// Opaque `Mtu` wrapper constructed outside `#[no_panic]` shims and passed by
/// mutable reference through `black_box`.
pub struct NoPanicMtu(Mtu);

impl NoPanicMtu {
  /// Constructs an `Mtu` instance for link-time panic-freedom verification.
  pub const fn new(first: u64, most: u16) -> Self {
    Self(Mtu::new(first, most))
  }
}

/// Forwards to every per-packet and per-event `Mtu` method.
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn mtu_packet_ops(
  mtu: &mut NoPanicMtu,
  now_ns: u64,
  at_ns: u64,
  number: u64,
  size: u16,
  rtt_ms: u64,
  is_probe: bool,
  op: u8,
) -> u64 {
  let now = Time::from_nanos(now_ns);
  let at = Time::from_nanos(at_ns);
  let rtt = Duration::from_millis(rtt_ms);
  let mut acc = u64::from(mtu.0.size());
  match op & 0x07 {
    0 => mtu.0.peer_most(u64::from(size)),
    1 => mtu.0.back(number),
    2 => mtu.0.begin(is_probe),
    3 => {
      if let Some(s) = mtu.0.owed(now) {
        acc = acc.wrapping_add(u64::from(s));
        mtu.0.asked(now, number, s);
      }
    }
    4 => mtu.0.sent_full(),
    5 => mtu.0.acked(number, size, is_probe),
    6 => mtu.0.lost(number, at, size, is_probe, rtt),
    _ => {
      acc = acc.wrapping_add(match mtu.0.look(now) {
        Change::None => 0,
        Change::Grown => 1,
        Change::Fallen => 2,
      });
    }
  }
  acc.wrapping_add(u64::from(mtu.0.owed(now).unwrap_or(0)))
}

/// Opaque stranger-datagram responder for `#[no_panic]` link verification.
pub struct NoPanicNobody(Nobody);

impl Default for NoPanicNobody {
  #[inline]
  fn default() -> Self {
    Self::new()
  }
}

impl NoPanicNobody {
  /// Constructs a fresh stranger responder.
  #[inline]
  pub const fn new() -> Self {
    Self(Nobody::new())
  }
}

/// Forwards to `endpoint::nobody::destination`.
#[inline]
pub fn nobody_destination(datagram: &[u8], id_len: usize) -> usize {
  match destination(datagram, id_len) {
    Some(id) => id
      .len()
      .wrapping_add(usize::from(id.first().copied().unwrap_or(0)))
      .wrapping_add(1),
    None => 0,
  }
}

/// Forwards to `Nobody::answer` over the opaque `Hollow` crypto backend.
#[inline]
pub fn nobody_answer(
  nobody: &mut NoPanicNobody,
  now_ns: u64,
  datagram: &[u8],
  id_len: usize,
  seed: u8,
  out: &mut [u8],
) -> usize {
  let mut s = seed;
  nobody.0.answer(
    Time::from_nanos(now_ns),
    datagram,
    id_len,
    &Hollow,
    |buf| {
      for b in buf.iter_mut() {
        s = s.wrapping_mul(31).wrapping_add(17);
        *b = s;
      }
    },
    out,
  )
}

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
    let _ =
      p.streams_mut()
        .send_datagram(b"no-panic packet dgram".as_slice(), 1_200, WhenFull::Refuse);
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

/// Opaque pre-reserved client [`Connection`] wrapper constructed outside
/// `#[no_panic]` shims.
pub struct NoPanicConnection(Connection<Client, Hollow, &'static [u8], Global>);

impl NoPanicConnection {
  /// Constructs a pre-reserved client connection over [`Hollow`] keys.
  pub fn new(local: SocketAddr, peer: SocketAddr) -> Option<Self> {
    let cfg = Config::for_client().with_reserves(true);
    let our_id = ConnectionId::from_slice(&[0xc1; 8]).ok()?;
    let first_id = ConnectionId::from_slice(&[0xf1; 8]).ok()?;
    let target = Target::new(our_id, first_id, Path::new(local, peer), &[])?;
    let conn =
      Connection::connect_in(Time::from_nanos(1_000_000), &cfg, Hollow, target, Global).ok()?;
    Some(Self(conn))
  }
}

/// Forwards to non-allocating `Connection::{deadline, handle_deadline,
/// poll_event, path, is_over, close}`.
#[inline]
pub fn connection_timers_and_events(
  conn: &mut NoPanicConnection,
  now_ns: u64,
  close_code: u64,
  do_close: bool,
) -> u64 {
  let now = Time::from_nanos(now_ns);
  let mut acc = conn.0.deadline().map_or(0, Time::as_nanos);
  conn.0.handle_deadline(now);
  acc = acc.wrapping_add(u64::from(conn.0.path().local().port()));
  acc = acc.wrapping_add(u64::from(conn.0.is_over()));
  if do_close {
    acc = acc.wrapping_add(u64::from(conn.0.close(now, close_code, b"bye")));
  }
  if let Some(ev) = conn.0.poll_event() {
    let tag = match ev {
      Event::WantsKeys => 1u64,
      Event::Confirmed => 2,
      Event::Ids => 3,
      Event::Moved(_) => 4,
      Event::PingAcked => 5,
      Event::Stream(_) => 6,
      Event::Closed(_) => 7,
    };
    acc = acc.wrapping_add(tag);
  }
  acc.wrapping_add(1)
}

/// Forwards to non-allocating `Connection::{local_parameters, peer_parameters,
/// install_handshake, install_data, handshake_complete, bring_next_keys, fail}`.
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn connection_handshake_ops(
  conn: &mut NoPanicConnection,
  now_ns: u64,
  seed: u64,
  params_wire: &[u8],
  op: u8,
  alert: u8,
  out: &mut [u8],
) -> usize {
  let now = Time::from_nanos(now_ns);
  let mut acc = conn.0.local_parameters(seed, out).unwrap_or(0);
  match op & 7 {
    0 => {
      let early = match (op >> 3) & 3 {
        0 => EarlyData::NotSent,
        1 => EarlyData::Accepted,
        _ => EarlyData::Refused,
      };
      conn.0.peer_parameters(now, params_wire, early);
    }
    1 => conn
      .0
      .install_handshake(HollowKeys::new(10), HollowKeys::new(10)),
    2 => conn.0.install_data(
      HollowKeys::new(20),
      HollowKeys::new(20),
      HollowKeys::new(21),
      seed,
    ),
    3 => conn.0.handshake_complete(now),
    4 => acc = acc.wrapping_add(usize::from(conn.0.bring_next_keys(HollowKeys::new(22)))),
    _ => conn.0.fail(now, alert),
  }
  acc
    .wrapping_add(usize::from(conn.0.is_over()))
    .wrapping_add(1)
}
