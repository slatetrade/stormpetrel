//! Leaf-path forwarders for `tests/no_panic.rs`. Gated behind
//! `test-no-panic`, doc-hidden, and exempt from semver.

use core::{net::SocketAddr, time::Duration};
use std::alloc::Global;

use crate::{
  cid::ConnectionId,
  frame::{Frame, decode_frame},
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
  packet::{InitialHeader, PacketType, ProtectedPacket, ShortHeader, decode_packet},
  packet_number,
  received::{EcnCodepoint, Received, Space},
  recovery::{Fate, Recovery, Sent, View},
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

/// Forwards to `Received::is_new`, `Received::insert`, `Received::should_ack`,
/// `Received::ack_deadline`, `Received::write`, and `Received::ack_acked`.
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
  let ecn = flags >> 1;
  let mut rx = Received::new(space_of(space));
  let t0 = Time::from_nanos(now_ns);
  let t1 = t0.saturating_add(Duration::from_millis(2));
  let mut acc = usize::from(rx.is_new(pn0));
  acc = acc.wrapping_add(usize::from(rx.insert(t0, pn0, eliciting, ecn_of(ecn))));
  acc = acc.wrapping_add(usize::from(rx.insert(t1, pn1, eliciting, ecn_of(ecn))));
  acc = acc.wrapping_add(usize::from(rx.should_ack(t1)));
  if let Some(dl) = rx.ack_deadline() {
    acc = acc.wrapping_add(dl.as_nanos() as usize);
  }
  if let Some((len, largest)) = rx.write(t1, room, out) {
    acc = acc.wrapping_add(len).wrapping_add(largest as usize);
    rx.ack_acked(largest);
  }
  acc.wrapping_add(rx.range_count())
}

/// Forwards to `Recovery::sent`.
#[inline]
pub fn recovery_sent(
  rec: &mut NoPanicRecovery,
  now_ns: u64,
  space: u8,
  size: u16,
  flags: u8,
) -> u64 {
  let pn = rec.0.sent(
    Time::from_nanos(now_ns),
    space_of(space),
    Sent {
      size,
      eliciting: (flags & 1) != 0,
      padded: (flags & 2) != 0,
      ecn: (flags & 4) != 0,
      path_probe: (flags & 8) != 0,
    },
  );
  pn.wrapping_add(rec.0.in_flight())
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
  let mut settled = 0u64;
  let res = rec.0.handle_ack(
    Time::from_nanos(now_ns),
    space_of(space),
    &ack,
    Duration::from_nanos(delay_ns),
    confirmed,
    |id, fate| {
      let tag = match fate {
        Fate::Acked => 1u64,
        Fate::Lost => 2u64,
      };
      settled = settled.wrapping_add(u64::from(id)).wrapping_add(tag);
    },
  );
  let code = match res {
    Ok(()) => 1u64,
    Err(err) => err.code(),
  };
  settled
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
  let owed = rec.0.handle_deadline(now, &view, |id, _| {
    acc = acc.wrapping_add(u64::from(id));
  });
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
  let skipped = rec.0.skip_next(space_of(space));
  let mut acc = skipped
    .wrapping_add(rec.0.window())
    .wrapping_add(rec.0.in_flight())
    .wrapping_add(u64::from(rec.0.ecn_capable()))
    .wrapping_add(rec.0.min_rtt().map_or(0, |d| d.as_nanos() as u64));
  match mode & 3 {
    0 => rec.0.discard(space_of(space), |id, _| {
      acc = acc.wrapping_add(u64::from(id));
    }),
    1 => rec.0.retry(|id, _| {
      acc = acc.wrapping_add(u64::from(id));
    }),
    _ => rec.0.new_path(),
  }
  acc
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
