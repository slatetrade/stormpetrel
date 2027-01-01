//! Leaf-path forwarders for `tests/no_panic.rs`. Gated behind
//! `test-no-panic`, doc-hidden, and exempt from semver.

use core::time::Duration;
use std::alloc::Global;

use crate::{
  frame::{Frame, StreamDir, decode_frame},
  limits::Limits,
  received::{EcnCodepoint, Received, Space},
  recovery::{Fate, Recovery, Sent, View},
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
    2 => rec.0.cancel_pending(space_of(space), |id, _| {
      acc = acc.wrapping_add(u64::from(id));
    }),
    _ => rec.0.new_path(),
  }
  acc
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
