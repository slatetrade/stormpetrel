//! Fuzz harness hooks for private `recovery`, `received` and `keys` modules.
//! Gated behind `cfg(fuzzing)`, doc-hidden, and exempt from semver.

use core::{
  net::{IpAddr, Ipv6Addr, SocketAddr},
  time::Duration,
};
use std::{
  alloc::{Allocator, Global},
  collections::BTreeSet,
  vec::Vec,
};

use crate::{
  cid::{ConnectionId, MAX_CID_LEN},
  connection::{
    build::{Ask, Why},
    config::Config,
    end::{End, Reason, State as EndState},
    ids::{IdFrame, Ids},
    item::{Control, Item as ConnItem, Lent},
    packet::{Arrived, Next, Opening, Packets},
    parameters::{Eight, Seen, ours, peers, remembered},
  },
  endpoint::nobody::{MIN_VN_DATAGRAM_LEN, Nobody, destination},
  error::TransportError,
  frame::{AckRange, EcnCounts, Frame, StreamDir, decode_frame, decode_payload, encode_ack},
  keys::{
    Crypto, InvalidToken, KeyLimits, MAX_TOKEN_LEN, TAG_LEN, Token, TokenAges, TokenFor,
    levels::Levels,
    plain::{Plain, PlainPacket},
    protect::{Purpose, Unopened},
    read_token, write_token,
  },
  limits::{CongestionAlgorithm, Limits},
  packet::{
    InitialHeader, LongHeader, LongHeaderKind, PacketType, ProtectedPacket, ShortHeader, VERSION_1,
    VERSION_NEGOTIATION, decode_packet,
  },
  packet_number::{EncodedPacketNumber, PacketNumberLen},
  received::{EcnCodepoint, Received, Space},
  recovery::{Fate, PathState, Recovery, Room, Sent, Settled, View},
  stream::{
    Needed, Streams,
    types::{Item, Level, PeerLimits, Rank, StreamId, WhenFull},
  },
  time::Time,
  transport_params::EndpointRole,
};

#[inline]
const fn space_of(b: u8) -> Space {
  match b & 3 {
    0 => Space::Initial,
    1 => Space::Handshake,
    _ => Space::Data,
  }
}

#[inline]
const fn ecn_of(b: u8) -> EcnCodepoint {
  match b & 3 {
    0 => EcnCodepoint::NotEct,
    1 => EcnCodepoint::Ect0,
    2 => EcnCodepoint::Ect1,
    _ => EcnCodepoint::Ce,
  }
}

struct Cursor<'a> {
  data: &'a [u8],
  pos: usize,
}

impl<'a> Cursor<'a> {
  const fn new(data: &'a [u8]) -> Self {
    Self { data, pos: 0 }
  }

  fn u8(&mut self) -> Option<u8> {
    let &b = self.data.get(self.pos)?;
    self.pos = self.pos.saturating_add(1);
    Some(b)
  }

  fn u16(&mut self) -> Option<u16> {
    let hi = self.u8()?;
    let lo = self.u8()?;
    Some(u16::from_be_bytes([hi, lo]))
  }
}

struct FuzzTracker {
  live_items: BTreeSet<u32>,
  settled_items: BTreeSet<u32>,
  invariant_err: Option<&'static str>,
}

impl FuzzTracker {
  fn new() -> Self {
    Self {
      live_items: BTreeSet::new(),
      settled_items: BTreeSet::new(),
      invariant_err: None,
    }
  }

  fn settle(&mut self, id: u32) {
    if !self.live_items.remove(&id) {
      self.invariant_err = Some("settled an item that was not live");
    } else if !self.settled_items.insert(id) {
      self.invariant_err = Some("settled an item more than once");
    }
  }
}

/// Drives every operation of `Recovery` and `Received` from raw fuzz bytes,
/// verifying item-settlement and wire-decoding invariants.
pub fn fuzz_recovery(data: &[u8]) -> Result<(), &'static str> {
  let mut cur = Cursor::new(data);
  let Some(cfg) = cur.u8() else {
    return Ok(());
  };
  let client = (cfg & 1) != 0;
  let alg = if (cfg & 2) != 0 {
    CongestionAlgorithm::Cubic
  } else {
    CongestionAlgorithm::NewReno
  };
  let reserved = (cfg & 4) != 0;
  let max_pkts = usize::from(cfg >> 3).max(4);
  let limits = Limits::new()
    .with_congestion(alg)
    .with_max_packets_in_flight(max_pkts)
    .with_max_items(max_pkts.saturating_mul(2));

  let mut rec = if reserved {
    match Recovery::<u32, Global>::with_reserved(client, limits, Global) {
      Ok(r) => r,
      Err(_) => return Ok(()),
    }
  } else {
    Recovery::<u32, Global>::new(client, limits)
  };
  let mut rx = [
    Received::new(Space::Initial),
    Received::new(Space::Handshake),
    Received::new(Space::Data),
  ];

  let mut now_ns: u64 = 1_000_000;
  let mut confirmed = false;
  let mut keys = [true, (cfg & 8) != 0, (cfg & 16) != 0];
  let mut next_item = 1u32;
  let mut tracker = FuzzTracker::new();
  let mut sent_pns: [Vec<u64>; 3] = [Vec::new(), Vec::new(), Vec::new()];
  let mut saved_path: Option<PathState> = None;

  while let Some(op) = cur.u8() {
    let dt_ms = u64::from(op >> 4);
    now_ns = now_ns.saturating_add(dt_ms.saturating_mul(1_000_000));
    let now = Time::from_nanos(now_ns);

    match op & 0x0f {
      0..=2 => {
        // Send packet (with optional items).
        let Some(flags) = cur.u8() else { break };
        let Some(size) = cur.u16() else { break };
        let sp = space_of(flags);
        let eliciting = (flags & 0x04) != 0;
        let padded = (flags & 0x08) != 0;
        let ecn = (flags & 0x10) != 0;
        let path_probe = (flags & 0x20) != 0;
        let item_count = usize::from((flags >> 6) & 3);
        let in_flight = eliciting || padded;
        if in_flight {
          if item_count == 0 {
            if matches!(rec.room(now, sp, confirmed), Room::Full) {
              continue;
            }
          } else {
            let mut accepted = 0usize;
            for _ in 0..item_count {
              let id = next_item;
              if rec.item(sp, id) {
                next_item = next_item.saturating_add(1);
                accepted = accepted.saturating_add(1);
                tracker.live_items.insert(id);
              }
            }
            if accepted == 0 && matches!(rec.room(now, sp, confirmed), Room::Full) {
              continue;
            }
          }
        }
        let pn = rec.sent(
          now,
          sp,
          Sent {
            size,
            eliciting,
            padded,
            ecn,
            path_probe,
          },
        );
        if let Some(list) = sent_pns.get_mut(sp.index()) {
          list.push(pn);
        }
      }
      3..=5 => {
        // Build and process an ACK frame (from sent history or raw).
        let Some(sel) = cur.u8() else { break };
        let Some(mask) = cur.u16() else { break };
        let sp = space_of(sel);
        let delay = Duration::from_millis(u64::from(sel >> 2));
        let Some(pool) = sent_pns.get(sp.index()) else {
          continue;
        };
        if pool.is_empty() {
          continue;
        }
        let mut chosen: Vec<u64> = Vec::new();
        for (bit, &n) in pool.iter().rev().take(16).enumerate() {
          if (mask & (1u16 << (bit & 15))) != 0 {
            chosen.push(n);
          }
        }
        if chosen.is_empty()
          && let Some(&last) = pool.last()
        {
          chosen.push(last);
        }
        chosen.sort_unstable();
        chosen.dedup();
        let mut ranges: Vec<AckRange> = Vec::new();
        for &n in chosen.iter().rev() {
          if let Some(last) = ranges.last_mut()
            && last.smallest() == n.saturating_add(1)
            && let Ok(merged) = AckRange::new(n, last.largest())
          {
            *last = merged;
          } else if let Ok(single) = AckRange::new(n, n) {
            ranges.push(single);
          }
        }
        let ecn = if (sel & 0x80) != 0 {
          EcnCounts::new(
            u64::from(mask & 0x1f),
            u64::from((mask >> 5) & 3),
            u64::from((mask >> 7) & 7),
          )
          .ok()
        } else {
          None
        };
        let mut wire = [0u8; 256];
        if let Ok(len) = encode_ack(0, &ranges, ecn, &mut wire)
          && let Some(slice) = wire.get(..len)
          && let Ok((_, Frame::Ack(ack))) = decode_frame(slice)
        {
          let ack_now = if (sel & 0x40) != 0 {
            Time::from_nanos(now_ns.saturating_sub(5_000_000))
          } else {
            now
          };
          let _ = rec.handle_ack(ack_now, sp, &ack, delay, confirmed, |id, _| {
            tracker.settle(id)
          });
        }
      }
      6 => {
        let Some(b) = cur.u8() else { break };
        let sp = space_of(b);
        let r = rec.room(now, sp, confirmed);
        if matches!(r, Room::Octets(_)) && (b & 0x80) != 0 {
          rec.idle();
        }
      }
      7 => {
        let Some(b) = cur.u8() else { break };
        let _ = rec.probe(space_of(b), (b & 0x80) != 0, |id, _| tracker.settle(id));
      }
      8 => {
        let Some(b) = cur.u8() else { break };
        let may_send = (b & 1) != 0;
        let waiting = [((b & 2) != 0).then_some(now), ((b & 4) != 0).then_some(now)];
        let view = View {
          client,
          confirmed,
          keys,
          waiting,
          heard: now,
          may_send,
        };
        if let Some(due) = rec.deadline(&view) {
          let fire_at = if (b & 8) != 0 && due >= now {
            now_ns = due.as_nanos();
            due
          } else {
            now
          };
          let _ = rec.handle_deadline(fire_at, &view, |id, _| tracker.settle(id));
        }
      }
      9 => {
        let Some(b) = cur.u8() else { break };
        let sp = space_of(b);
        rec.discard(sp, |id, _| tracker.settle(id));
        if let Some(list) = sent_pns.get_mut(sp.index()) {
          list.clear();
        }
      }
      10 => {
        rec.retry(|id, _| tracker.settle(id));
        for list in &mut sent_pns {
          list.clear();
        }
      }
      11 => {
        if (op & 0x10) != 0
          && let Some(state) = saved_path
        {
          let _ = state.probe_timeout();
          rec.restore_path(now, state);
        } else {
          saved_path = Some(rec.new_path());
        }
        if rec.in_flight() != 0 {
          return Err("in_flight not zero after path change");
        }
      }
      12 => {
        let Some(d) = cur.u16() else { break };
        rec.set_datagram(u64::from(d));
        rec.set_peer_max_ack_delay(Duration::from_millis(u64::from(d & 0xff)));
        confirmed = confirmed || (d & 1) != 0;
        let [k0, k1, k2] = keys;
        keys = [(d & 2) != 0 || k0, (d & 4) != 0 || k1, (d & 8) != 0 || k2];
      }
      13 => {
        let Some(b) = cur.u8() else { break };
        let sp = space_of(b);
        if (b & 0x80) != 0 {
          let _ = rec.give_way(sp, |id, _| tracker.settle(id));
        } else if (b & 0x40) != 0 {
          rec.rest();
        } else {
          let _ = rec.skip_next(sp);
        }
        let _ = rec.probe_timeout();
      }
      14 | 15 => {
        // Exercise `Received`: is_new, insert, should_ack, ack_deadline, rides,
        // open_ranges, set_ack_every, encoded_len, write (with and without least), ack_acked.
        let Some(b) = cur.u8() else { break };
        let Some(pn_raw) = cur.u16() else { break };
        let sp = space_of(b);
        let eliciting = (b & 0x04) != 0;
        let ecn = ecn_of(b >> 3);
        let pn = u64::from(pn_raw);
        if let Some(tracker) = rx.get_mut(sp.index()) {
          if (b & 0x20) != 0 {
            tracker.set_ack_every((b & 3).saturating_add(1));
          }
          let was_new = tracker.is_new(pn);
          let inserted = tracker.insert(now, pn, eliciting, ecn);
          if was_new != inserted {
            return Err("Received::is_new disagreed with insert");
          }
          let _ = tracker.should_ack(now);
          let _ = tracker.ack_deadline();
          let _ = tracker.rides();
          let _ = tracker.open_ranges();
          let room = usize::from(b).saturating_add(1);
          let least = if (b & 0x40) != 0 {
            usize::from(b & 0x1f).min(26)
          } else {
            0
          };
          let planned = tracker.encoded_len(now, room);
          let mut out = [0u8; 256];
          match tracker.write(now, room, least, &mut out) {
            Some((written, largest)) => {
              if least == 0 && written != planned {
                return Err("Received::encoded_len disagreed with write(_, _, 0, _)");
              }
              if written < least || written > room {
                return Err("Received::write violated least or room bound");
              }
              let Some(slice) = out.get(..written) else {
                return Err("Received::write exceeded buffer");
              };
              let Ok((used, Frame::Ack(ack))) = decode_frame(slice) else {
                return Err("Received::write produced undecodable ACK");
              };
              if used != written || ack.largest_acked() != largest {
                return Err("Received::write decoded length or largest mismatch");
              }
              if (b & 0x80) != 0 {
                tracker.ack_acked(largest);
              }
            }
            None => {
              if least == 0 && planned != 0 {
                return Err("Received::encoded_len non-zero when write(_, _, 0, _) returned None");
              }
            }
          }
        }
      }
      _ => {}
    }

    if let Some(err) = tracker.invariant_err {
      return Err(err);
    }
    let _ = (
      rec.rtt(),
      rec.min_rtt(),
      rec.window(),
      rec.in_flight(),
      rec.ecn_capable(),
    );
  }

  for sp in Space::ALL {
    rec.discard(sp, |id, _| tracker.settle(id));
  }
  if let Some(err) = tracker.invariant_err {
    return Err(err);
  }
  if !tracker.live_items.is_empty() {
    return Err("leaked unsettled items after draining all spaces");
  }
  if rec.in_flight() != 0 {
    return Err("in_flight non-zero after draining all spaces");
  }
  Ok(())
}

#[inline]
const fn level_of(b: u8) -> Level {
  match b & 3 {
    0 => Level::Initial,
    1 => Level::Handshake,
    _ => Level::Data,
  }
}

#[cfg(feature = "simulation")]
#[inline]
fn check_streams<B, A: Allocator>(st: &Streams<B, A>) -> Result<(), &'static str> {
  st.check().map_err(|_| "Streams::check failed")
}

#[cfg(not(feature = "simulation"))]
#[inline]
fn check_streams<B, A: Allocator>(_st: &Streams<B, A>) -> Result<(), &'static str> {
  Ok(())
}

/// Fuzzes inbound peer frames decoded from arbitrary bytes against `Streams`.
pub fn fuzz_stream_frames(data: &[u8]) -> Result<(), &'static str> {
  let Some(&cfg) = data.first() else {
    return Ok(());
  };
  let rest = data.get(1..).unwrap_or(&[]);
  let is_client = (cfg & 1) != 0;
  let reserved = (cfg & 2) != 0;
  let limits = Limits::new()
    .with_max_local_bidi_streams(4)
    .with_max_local_uni_streams(4)
    .with_max_peer_bidi_streams(4)
    .with_max_peer_uni_streams(4)
    .with_max_chunks(32)
    .with_max_items(64)
    .with_max_crypto_octets(8_192)
    .with_max_datagrams(8)
    .with_connection_window(16_384)
    .with_stream_window(8_192);
  let mut st = if reserved {
    match Streams::<&'static [u8], Global>::with_reserved(is_client, limits, Global) {
      Ok(s) => s,
      Err(_) => return Ok(()),
    }
  } else {
    Streams::<&'static [u8], Global>::new_in(is_client, limits, Global)
  };
  let _ = st.peer_limits(PeerLimits {
    initial_max_data: 16_384,
    initial_max_stream_data_bidi_local: 8_192,
    initial_max_stream_data_bidi_remote: 8_192,
    initial_max_stream_data_uni: 8_192,
    initial_max_streams_bidi: 4,
    initial_max_streams_uni: 4,
    max_datagram_frame_size: Some(1_200),
  });
  // Open one local bidi stream so peer frames targeting a local stream also execute.
  let _ = st.open(StreamDir::Bidi);
  check_streams(&st)?;

  let level = level_of(cfg >> 2);
  let take_cap = usize::from(cfg >> 4).saturating_mul(64);
  let Ok(iter) = decode_payload(rest) else {
    return Ok(());
  };
  let mut out = [0u8; 256];
  for decoded in iter {
    let Ok(frame) = decoded else {
      break;
    };
    match frame {
      Frame::Stream(sf) => {
        if let Some(id) = StreamId::new(sf.stream_id()) {
          let mut needed = Needed::default();
          if st
            .make_room(&mut needed, id, sf.offset(), sf.data().len())
            .is_ok()
          {
            if st.receive(&sf, |p| p.octets.len().min(take_cap))
              == Err(TransportError::InternalError)
            {
              return Err("receive returned InternalError after make_room succeeded");
            }
            check_streams(&st)?;
          }
          if let Some(piece) = st.read(id) {
            let n = piece.octets.len().min(take_cap);
            let _ = st.consume(id, n);
            check_streams(&st)?;
          }
        }
      }
      Frame::Crypto(cf) => {
        let mut needed = Needed::default();
        if st
          .make_room_crypto(&mut needed, level, cf.offset(), cf.data().len())
          .is_ok()
        {
          if st.receive_crypto(level, &cf, |p| p.octets.len().min(take_cap))
            == Err(TransportError::InternalError)
          {
            return Err("receive_crypto returned InternalError after make_room_crypto succeeded");
          }
          check_streams(&st)?;
        }
        if let Some(piece) = st.read_crypto(level) {
          let n = piece.octets.len().min(take_cap);
          let _ = st.consume_crypto(level, n);
          check_streams(&st)?;
        }
      }
      Frame::ResetStream(rf) => {
        let mut needed = Needed::default();
        if let Some(id) = StreamId::new(rf.stream_id())
          && st.make_room_peer_stream(&mut needed, id).is_ok()
        {
          if st.handle_reset_stream(&rf) == Err(TransportError::InternalError) {
            return Err("handle_reset_stream returned InternalError after make_room_peer_stream");
          }
          check_streams(&st)?;
        }
      }
      Frame::StopSending(ssf) => {
        let mut needed = Needed::default();
        if let Some(id) = StreamId::new(ssf.stream_id())
          && st.make_room_peer_stream(&mut needed, id).is_ok()
        {
          if st.handle_stop_sending(&ssf) == Err(TransportError::InternalError) {
            return Err("handle_stop_sending returned InternalError after make_room_peer_stream");
          }
          check_streams(&st)?;
        }
      }
      Frame::MaxData(md) => {
        st.handle_max_data(&md);
        check_streams(&st)?;
      }
      Frame::MaxStreamData(msd) => {
        let mut needed = Needed::default();
        if let Some(id) = StreamId::new(msd.stream_id())
          && st.make_room_peer_stream(&mut needed, id).is_ok()
        {
          if st.handle_max_stream_data(&msd) == Err(TransportError::InternalError) {
            return Err(
              "handle_max_stream_data returned InternalError after make_room_peer_stream",
            );
          }
          check_streams(&st)?;
        }
      }
      Frame::MaxStreams(ms) => {
        st.handle_max_streams(&ms);
        check_streams(&st)?;
      }
      Frame::DataBlocked(db) => {
        st.handle_data_blocked(&db);
        check_streams(&st)?;
      }
      Frame::StreamDataBlocked(sdb) => {
        let mut needed = Needed::default();
        if let Some(id) = StreamId::new(sdb.stream_id())
          && st.make_room_peer_stream(&mut needed, id).is_ok()
        {
          if st.handle_stream_data_blocked(&sdb) == Err(TransportError::InternalError) {
            return Err(
              "handle_stream_data_blocked returned InternalError after make_room_peer_stream",
            );
          }
          check_streams(&st)?;
        }
      }
      Frame::StreamsBlocked(sb) => {
        st.handle_streams_blocked(&sb);
        check_streams(&st)?;
      }
      _ => {}
    }
    let _ = st.write_control(&mut out, |_| true);
    check_streams(&st)?;
    while st.poll_event().is_some() {
      check_streams(&st)?;
    }
  }
  Ok(())
}

/// Fuzzes caller operations and random packet settlement fates against `Streams`.
pub fn fuzz_stream_calls(data: &[u8]) -> Result<(), &'static str> {
  let mut cur = Cursor::new(data);
  let Some(cfg) = cur.u8() else {
    return Ok(());
  };
  let is_client = (cfg & 1) != 0;
  let reserved = (cfg & 2) != 0;
  let limits = Limits::new()
    .with_max_local_bidi_streams(4)
    .with_max_local_uni_streams(4)
    .with_max_peer_bidi_streams(4)
    .with_max_peer_uni_streams(4)
    .with_max_chunks(16)
    .with_max_items(32)
    .with_max_crypto_octets(4_096)
    .with_max_datagrams(4)
    .with_connection_window(8_192)
    .with_stream_window(4_096);
  let mut st = if reserved {
    match Streams::<Vec<u8>, Global>::with_reserved(is_client, limits, Global) {
      Ok(s) => s,
      Err(_) => return Ok(()),
    }
  } else {
    Streams::<Vec<u8>, Global>::new_in(is_client, limits, Global)
  };
  let _ = st.peer_limits(PeerLimits {
    initial_max_data: 8_192,
    initial_max_stream_data_bidi_local: 4_096,
    initial_max_stream_data_bidi_remote: 4_096,
    initial_max_stream_data_uni: 4_096,
    initial_max_streams_bidi: 4,
    initial_max_streams_uni: 4,
    max_datagram_frame_size: Some(1_200),
  });
  check_streams(&st)?;

  let mut opened: Vec<StreamId> = Vec::new();
  let mut in_flight: Vec<Item> = Vec::new();
  let mut out = [0u8; 512];

  while let Some(op) = cur.u8() {
    match op & 0x0f {
      0 => {
        let dir = if (op & 0x10) == 0 {
          StreamDir::Bidi
        } else {
          StreamDir::Uni
        };
        if let Ok(id) = st.open(dir) {
          opened.push(id);
        }
      }
      1 | 2 => {
        let Some(sel) = cur.u8() else { break };
        let Some(len_b) = cur.u8() else { break };
        if !opened.is_empty()
          && let Some(&id) = opened.get(usize::from(sel).checked_rem(opened.len()).unwrap_or(0))
        {
          let room = st.send_room(id);
          check_streams(&st)?;
          let want = usize::from(len_b).saturating_add(1);
          if u64::try_from(want).is_ok_and(|w| w <= room.octets()) {
            let _ = st.send(id, std::vec![sel; want]);
          }
        }
      }
      3 => {
        let Some(sel) = cur.u8() else { break };
        if !opened.is_empty()
          && let Some(&id) = opened.get(usize::from(sel).checked_rem(opened.len()).unwrap_or(0))
        {
          let _ = st.finish(id);
        }
      }
      4 => {
        let Some(sel) = cur.u8() else { break };
        if !opened.is_empty()
          && let Some(&id) = opened.get(usize::from(sel).checked_rem(opened.len()).unwrap_or(0))
        {
          let _ = st.reset(id, u64::from(sel));
        }
      }
      5 => {
        let Some(sel) = cur.u8() else { break };
        if !opened.is_empty()
          && let Some(&id) = opened.get(usize::from(sel).checked_rem(opened.len()).unwrap_or(0))
        {
          if (op & 0x10) == 0 {
            let _ = st.stop(id, u64::from(sel));
          } else {
            let _ = st.release(id);
          }
        }
      }
      6 => {
        let Some(sel) = cur.u8() else { break };
        if !opened.is_empty()
          && let Some(&id) = opened.get(usize::from(sel).checked_rem(opened.len()).unwrap_or(0))
        {
          if let Some(rank) = Rank::new(sel & 31) {
            st.set_rank(id, rank, (sel & 32) != 0);
            check_streams(&st)?;
          }
          st.set_window(id, u64::from(sel).saturating_mul(64));
          check_streams(&st)?;
          let _ = st.attach(id, u32::from(sel));
        }
      }
      7 => {
        let Some(b) = cur.u8() else { break };
        let lvl = level_of(b);
        let len = usize::from(b >> 2).saturating_add(1);
        let _ = st.write_crypto(lvl, std::vec![b; len]);
      }
      8 => {
        let Some(b) = cur.u8() else { break };
        let len = usize::from(b).saturating_add(1);
        let policy = if (op & 0x10) == 0 {
          WhenFull::Refuse
        } else {
          WhenFull::DropOldest
        };
        let _ = st.largest_datagram(1_200);
        let _ = st.send_datagram(std::vec![b; len], 1_200, policy);
      }
      9 | 10 => {
        let Some(b) = cur.u8() else { break };
        let lvl = level_of(b);
        let room = usize::from(b >> 2).saturating_mul(8).min(out.len());
        let mut cap = usize::from(op >> 4).saturating_add(1);
        if let Some(buf) = out.get_mut(..room) {
          let n1 = st.write_again(lvl, buf, |it| {
            if cap == 0 {
              return false;
            }
            cap = cap.saturating_sub(1);
            in_flight.push(it);
            true
          });
          check_streams(&st)?;
          if let Some(rem) = buf.get_mut(n1..) {
            let _ = st.write_new(lvl, rem, |it| {
              if cap == 0 {
                return false;
              }
              cap = cap.saturating_sub(1);
              in_flight.push(it);
              true
            });
          }
        }
      }
      11 => {
        let Some(b) = cur.u8() else { break };
        let room = usize::from(b).saturating_mul(2).min(out.len());
        if let Some(buf) = out.get_mut(..room) {
          let n = st.write_control(buf, |it| {
            in_flight.push(it);
            true
          });
          check_streams(&st)?;
          if let Some(rem) = buf.get_mut(n..) {
            let _ = st.write_datagram(rem, usize::from(b).saturating_mul(8));
          }
        }
      }
      12 | 13 => {
        let Some(b) = cur.u8() else { break };
        if !in_flight.is_empty() {
          let idx = usize::from(b).checked_rem(in_flight.len()).unwrap_or(0);
          let it = in_flight.swap_remove(idx);
          let fate = if (op & 1) == 0 {
            Fate::Acked
          } else {
            Fate::Lost
          };
          st.settle(it, fate);
        }
      }
      14 => {
        let Some(b) = cur.u8() else { break };
        let lvl = level_of(b);
        if (b & 0x80) != 0 {
          let _ = st.end_crypto(lvl);
        } else if (b & 0x40) != 0 {
          st.rest();
        } else {
          // Mirror connection order: settle all in-flight items first, then discard.
          for it in in_flight.drain(..) {
            st.settle(it, Fate::Acked);
            check_streams(&st)?;
          }
          st.discard(lvl);
        }
      }
      _ => {
        // Mirror connection order: settle all in-flight items first, then begin_again.
        for it in in_flight.drain(..) {
          st.settle(it, Fate::Acked);
          check_streams(&st)?;
        }
        st.begin_again();
        check_streams(&st)?;
        opened.clear();
        let _ = st.peer_limits(PeerLimits {
          initial_max_data: 8_192,
          initial_max_stream_data_bidi_local: 4_096,
          initial_max_stream_data_bidi_remote: 4_096,
          initial_max_stream_data_uni: 4_096,
          initial_max_streams_bidi: 4,
          initial_max_streams_uni: 4,
          max_datagram_frame_size: Some(1_200),
        });
      }
    }
    check_streams(&st)?;
    while st.poll_event().is_some() {
      check_streams(&st)?;
    }
  }

  for it in in_flight.drain(..) {
    st.settle(it, Fate::Acked);
    check_streams(&st)?;
  }
  while st.poll_event().is_some() {
    check_streams(&st)?;
  }
  Ok(())
}

const KEYS_ID: [u8; 4] = [0xc1, 0xc2, 0xc3, 0xc4];
const KEYS_PTO: Duration = Duration::from_millis(20);

/// One end of a connection of which there is nothing but the keys.
struct KeysEnd {
  levels: Levels<Plain>,
  plain: Plain,
  side: EndpointRole,
  first_change: u64,
  /// How far the handshake has come.
  steps: u8,
  /// The 1-RTT keys that the engine brings next.
  coming: PlainPacket,
  /// For each packet number space, the next number, and the largest one that has come.
  next: [u64; 3],
  largest: [Option<u64>; 3],
}

/// A packet that one end has sealed.
#[derive(Clone)]
struct KeysPacket {
  to: usize,
  kind: PacketType,
  at: usize,
  octets: Vec<u8>,
  number: u64,
  generation: u64,
  /// The largest number that it acknowledges.
  acks: Option<u64>,
}

const fn kind_of(b: u8) -> PacketType {
  match b & 3 {
    0 => PacketType::Initial,
    1 => PacketType::ZeroRtt,
    2 => PacketType::Handshake,
    _ => PacketType::OneRtt,
  }
}

const fn space_of_kind(kind: PacketType) -> usize {
  match kind {
    PacketType::Initial => 0,
    PacketType::Handshake => 1,
    PacketType::ZeroRtt | PacketType::OneRtt => 2,
  }
}

impl KeysEnd {
  fn new(plain: Plain, side: EndpointRole, first_change: u64) -> Self {
    let mut levels = Levels::new();
    let id = ConnectionId::from_slice(&KEYS_ID).unwrap_or_default();
    let (headers, packets) = plain.initial(&id, side);
    levels.install_initial(headers, packets);
    let (headers, packets) = plain.keys(PacketType::ZeroRtt, side, 1);
    levels.install_early(headers, packets);
    let (headers, packets) = plain.keys(PacketType::Handshake, side, 2);
    levels.install_handshake(headers, packets);
    let (_, now) = plain.keys(PacketType::OneRtt, side, 3);
    Self {
      levels,
      plain,
      side,
      first_change,
      steps: 0,
      coming: now.next_generation().next_generation(),
      next: [0; 3],
      largest: [None; 3],
    }
  }

  /// The handshake goes on: there are 1-RTT keys, then it is complete, and then confirmed.
  fn step(&mut self) {
    match self.steps {
      0 => {
        let (headers, now) = self.plain.keys(PacketType::OneRtt, self.side, 3);
        let next = now.next_generation();
        self
          .levels
          .install_data(headers, now, next, self.first_change);
      }
      1 => self.levels.complete(),
      _ => self.levels.confirm(),
    }
    self.steps = self.steps.saturating_add(1);
  }

  fn generation(&mut self) -> u64 {
    self.levels.data().map_or(0, |data| data.generation())
  }

  /// `None`: there are no keys for it, or they are used up.
  fn seal(
    &mut self,
    now: Time,
    to: usize,
    kind: PacketType,
    reserved: u8,
    filler: u8,
  ) -> Result<Option<KeysPacket>, &'static str> {
    let space = space_of_kind(kind);
    let (number, acks) = match (self.next.get_mut(space), self.largest.get(space)) {
      (Some(next), Some(largest)) => {
        let number = *next;
        *next = next.saturating_add(1);
        (number, *largest)
      }
      _ => return Err("no such space"),
    };
    let payload = std::vec![filler; usize::from(filler)];
    let len = payload.len().saturating_add(TAG_LEN);
    let id = ConnectionId::from_slice(&KEYS_ID).unwrap_or_default();
    // Four octets, so that a packet can be as late as it likes.
    let encoded = EncodedPacketNumber::new(PacketNumberLen::Four, number as u32);
    let mut octets = std::vec![0u8; len.saturating_add(40)];
    let long = |kind| LongHeader::new(kind, id, id, len, encoded).with_reserved_bits(reserved);
    let written = match kind {
      PacketType::Initial => InitialHeader::new(id, id, &[], len, encoded)
        .with_reserved_bits(reserved)
        .encode(&mut octets),
      PacketType::ZeroRtt => long(LongHeaderKind::ZeroRtt).encode(&mut octets),
      PacketType::Handshake => long(LongHeaderKind::Handshake).encode(&mut octets),
      PacketType::OneRtt => ShortHeader::new(id, false, false, encoded)
        .with_reserved_bits(reserved)
        .encode(&mut octets),
    };
    let Ok(written) = written else {
      return Err("a header did not fit");
    };
    octets.truncate(written.len().saturating_add(len));
    if let Some((_, behind)) = octets.split_at_mut_checked(written.len())
      && let Some(room) = behind.get_mut(..payload.len())
    {
      room.copy_from_slice(&payload);
    }
    match self
      .levels
      .seal(now, kind, Purpose::Traffic, number, &written, &mut octets)
    {
      Ok(()) => {}
      Err(TransportError::AeadLimitReached | TransportError::InternalError) => return Ok(None),
      Err(_) => return Err("an error that sealing does not have"),
    }
    let generation = if kind.is_one_rtt() {
      self.generation()
    } else {
      0
    };
    Ok(Some(KeysPacket {
      to,
      kind,
      at: written.pn_offset(),
      octets,
      number,
      generation,
      acks,
    }))
  }

  /// Opens a packet as it was sealed.
  fn receive(
    &mut self,
    now: Time,
    mut packet: KeysPacket,
    reserved: u8,
  ) -> Result<(), &'static str> {
    let space = space_of_kind(packet.kind);
    let largest = self.largest.get(space).copied().flatten();
    let before = self.generation();
    let opened = self.levels.open(
      now,
      KEYS_PTO,
      packet.kind,
      packet.at,
      largest,
      &mut packet.octets,
    );
    let opened = match opened {
      Ok(opened) if reserved == 0 => opened,
      Err(Unopened::Broken(TransportError::ProtocolViolation)) if reserved != 0 => return Ok(()),
      Err(Unopened::NoKeys) => return Ok(()),
      // It may be too old, or the next keys may not have come.
      Err(Unopened::Refused) if packet.kind.is_one_rtt() && packet.generation != before => {
        return Ok(());
      }
      _ => return Err("an honest packet was not opened, or a broken one was"),
    };
    if opened.number() != packet.number || opened.generation() != packet.generation {
      return Err("a packet was opened as another one");
    }
    let filler = packet.octets.get(opened.payload()).unwrap_or(&[]);
    if filler
      .iter()
      .any(|octet| usize::from(*octet) != filler.len())
    {
      return Err("a payload has changed");
    }
    if let Some(slot) = self.largest.get_mut(space) {
      *slot = (*slot).max(Some(packet.number));
    }
    if let Some(acks) = packet.acks
      && packet.kind.is_one_rtt()
      && let Some(data) = self.levels.data()
      && data
        .acked(now, KEYS_PTO, acks, opened.generation())
        .is_err()
    {
      return Err("an honest acknowledgement was refused");
    }
    Ok(())
  }
}

/// Drives the keys of both ends of a connection from raw fuzz bytes: honest packets, in any order
/// and more than once, damaged ones, and whole datagrams that the fuzzer has written.
pub fn fuzz_keys(data: &[u8]) -> Result<(), &'static str> {
  let mut cur = Cursor::new(data);
  let Some(cfg) = cur.u8() else {
    return Ok(());
  };
  let sealed = if (cfg & 1) != 0 { 64 } else { 1 << 23 };
  let plain = Plain::new(0).with_limits(KeyLimits::new(sealed, u64::MAX));
  let first_change = u64::from(cfg >> 2);
  let mut ends = [EndpointRole::Client, EndpointRole::Server]
    .map(|side| KeysEnd::new(plain, side, first_change));
  if (cfg & 2) != 0 {
    for end in &mut ends {
      end.step();
      end.step();
      end.step();
    }
  }
  let mut now_ns: u64 = 1_000_000;
  let mut shelf: Vec<(KeysPacket, u8)> = Vec::new();

  while let Some(op) = cur.u8() {
    now_ns = now_ns.saturating_add(u64::from(op >> 5).saturating_mul(3_000_000));
    let now = Time::from_nanos(now_ns);
    let side = usize::from((op >> 4) & 1);
    match op & 0x0f {
      // One end seals a packet, which is delivered at once or later.
      0..=5 => {
        let Some(what) = cur.u8() else { break };
        // Mostly 1-RTT, and seldom broken.
        let kind = if what < 0x80 {
          PacketType::OneRtt
        } else {
          kind_of(what)
        };
        let reserved = if (what & 0x7c) == 0x7c { 1 } else { 0 };
        let Some(end) = ends.get_mut(side) else { break };
        let to = side ^ 1;
        let Some(packet) = end.seal(now, to, kind, reserved, what >> 2)? else {
          continue;
        };
        if (what & 0x40) != 0 && shelf.len() < 64 {
          shelf.push((packet, reserved));
        } else if let Some(peer) = ends.get_mut(to) {
          peer.receive(now, packet, reserved)?;
          if reserved != 0 {
            return Ok(());
          }
        }
      }
      6 | 7 => {
        let Some(index) = cur.u8() else { break };
        let index = usize::from(index);
        let Some((packet, reserved)) = shelf.get(index).cloned() else {
          continue;
        };
        if (op & 1) != 0 {
          shelf.remove(index);
        }
        if let Some(peer) = ends.get_mut(packet.to) {
          peer.receive(now, packet, reserved)?;
          if reserved != 0 {
            return Ok(());
          }
        }
      }
      // A damaged one, or one that comes back to whoever has sent it.
      8 | 9 => {
        let (Some(index), Some(bit)) = (cur.u8(), cur.u16()) else {
          break;
        };
        let Some((mut packet, _)) = shelf.get(usize::from(index)).cloned() else {
          continue;
        };
        if (op & 1) != 0 {
          packet.to ^= 1;
        } else {
          let len = packet.octets.len();
          let at = usize::from(bit >> 3).checked_rem(len).unwrap_or(0);
          if let Some(octet) = packet.octets.get_mut(at) {
            *octet ^= 1 << (bit & 7);
          }
        }
        let Some(end) = ends.get_mut(packet.to) else {
          break;
        };
        let before = end.generation();
        let (kind, at) = (packet.kind, packet.at);
        let opened = end
          .levels
          .open(now, KEYS_PTO, kind, at, None, &mut packet.octets);
        if !matches!(opened, Err(Unopened::Refused | Unopened::NoKeys)) {
          return Err("a damaged packet was believed");
        }
        if end.generation() != before {
          return Err("a damaged packet has changed the keys");
        }
      }
      // A datagram that the fuzzer has written. It may find the checksum, and break any rule then.
      10 => {
        let Some(len) = cur.u8() else { break };
        let mut datagram: Vec<u8> = (0..len).map_while(|_| cur.u8()).collect();
        let mut rest = datagram.as_mut_slice();
        let Some(end) = ends.get_mut(side) else { break };
        while let Ok((used, packet)) = decode_packet(rest, KEYS_ID.len()) {
          let (kind, at) = (packet.packet_type(), packet.protected_offset());
          let Some((this, behind)) = rest.split_at_mut_checked(used) else {
            return Err("a packet is longer than its datagram");
          };
          rest = behind;
          let (Some(kind), Some(at)) = (kind, at) else {
            break;
          };
          let largest = end.largest.get(space_of_kind(kind)).copied().flatten();
          match end.levels.open(now, KEYS_PTO, kind, at, largest, this) {
            Ok(opened) if this.get(opened.payload()).is_none() => {
              return Err("a payload lies outside its packet");
            }
            Ok(_) | Err(Unopened::Broken(_)) => return Ok(()),
            Err(_) => {}
          }
        }
      }
      11 => {
        if let Some(end) = ends.get_mut(side) {
          end.levels.handle_deadline(now);
          if end.levels.deadline().is_some_and(|until| until <= now) {
            return Err("old keys have outlived their time");
          }
        }
      }
      12 => {
        if let Some(end) = ends.get_mut(side) {
          let coming = end.coming;
          if let Some(data) = end.levels.data()
            && data.take_next_owed()
          {
            if !data.bring_next(coming) {
              return Err("a key was owed that was there");
            }
            end.coming = coming.next_generation();
          }
        }
      }
      13 => {
        if let Some(data) = ends.get_mut(side).and_then(|end| end.levels.data()) {
          data.want_change();
        }
      }
      14 => {
        if let Some(end) = ends.get_mut(side) {
          end.step();
        }
      }
      _ => {
        // The 1-RTT keys stay as long as the connection.
        let kind = match cur.u8() {
          Some(b) if !kind_of(b).is_one_rtt() => kind_of(b),
          Some(_) => continue,
          None => break,
        };
        if let Some(end) = ends.get_mut(side) {
          end.levels.forget(kind);
        }
      }
    }

    #[cfg(feature = "simulation")]
    for end in &mut ends {
      end.levels.check().map_err(|broken| broken.reason())?;
      let _ = (end.levels.digest(), end.levels.marks());
    }
  }
  Ok(())
}

/// What `body` says, read by its offsets.
fn token_by_offsets(
  body: &[u8],
  salt: [u8; 16],
  from: SocketAddr,
  id: &ConnectionId,
  date: u64,
) -> Option<Result<Token, InvalidToken>> {
  let kind = body.first()?;
  let made = u64::from_be_bytes(body.get(1..9)?.try_into().ok()?);
  let ip: [u8; 16] = body.get(9..25)?.try_into().ok()?;
  let home = match from.ip() {
    IpAddr::V4(ip) => ip.to_ipv6_mapped(),
    IpAddr::V6(ip) => ip,
  };
  let is_here = Ipv6Addr::from(ip) == home;
  let holds = |age: u64| match date.checked_sub(made) {
    Some(since) => since <= age,
    None => made.checked_sub(date) <= Some(60),
  };
  match kind {
    1 => {
      let port = u16::from_be_bytes(body.get(25..27)?.try_into().ok()?);
      let first_len = usize::from(*body.get(27)?);
      let first_end = first_len.checked_add(28)?;
      let first_id = ConnectionId::from_slice(body.get(28..first_end)?).ok()?;
      let given_at = first_end.checked_add(1)?;
      let given_end = usize::from(*body.get(first_end)?).checked_add(given_at)?;
      let given = ConnectionId::from_slice(body.get(given_at..given_end)?).ok()?;
      if given_end != body.len() {
        return None;
      }
      let is_good = is_here && holds(15) && port == from.port() && given == *id;
      Some(if is_good {
        Ok(Token::Retry { first_id })
      } else {
        Err(InvalidToken)
      })
    }
    2 if body.len() == 25 && is_here && holds(1_209_600) => Some(Ok(Token::Address { salt })),
    _ => None,
  }
}

/// Reads a token whose content the fuzzer has written and that is sealed as if it were ours, and
/// the raw bytes as well, which nobody has sealed.
pub fn fuzz_token(data: &[u8]) -> Result<(), &'static str> {
  let mut cur = Cursor::new(data);
  let (Some(how), Some(ahead)) = (cur.u8(), cur.u16()) else {
    return Ok(());
  };
  let body = data.get(3..).unwrap_or(&[]);
  let plain = Plain::new(1);
  let salt = [how; 16];
  let ages = TokenAges::new();

  // The packet comes from where the token says, or from nearby.
  let field = |from: usize| body.get(from..).unwrap_or(&[]);
  let made = field(1)
    .first_chunk()
    .map_or(0, |at| u64::from_be_bytes(*at));
  let ip = field(9)
    .first_chunk()
    .map_or(Ipv6Addr::LOCALHOST, |ip: &[u8; 16]| Ipv6Addr::from(*ip));
  let port = field(25)
    .first_chunk()
    .map_or(0, |at| u16::from_be_bytes(*at));
  let ip = match how & 3 {
    0 | 1 => IpAddr::V6(ip),
    2 => IpAddr::V6(ip).to_canonical(),
    _ => IpAddr::V6(Ipv6Addr::LOCALHOST),
  };
  let from = SocketAddr::new(ip, port ^ u16::from((how & 0x1c) == 0x1c));
  let date = if (how & 0x20) != 0 {
    made.saturating_add(u64::from(ahead))
  } else {
    made.saturating_sub(u64::from(ahead))
  };
  let given = usize::from(field(27).first().copied().unwrap_or(0)).saturating_add(29);
  let id = ConnectionId::from_slice(field(given)).unwrap_or_default();

  let _ = read_token(&plain, data, from, &id, date, ages);

  let mut token = salt.to_vec();
  token.extend_from_slice(body);
  token.extend_from_slice(&[0; TAG_LEN]);
  let Some((_, sealed)) = token.split_at_mut_checked(salt.len()) else {
    return Ok(());
  };
  if plain.seal_token(&salt, sealed).is_err() {
    return Err("there was room for the tag");
  }
  let read = read_token(&plain, &token, from, &id, date, ages);
  if token.len() > MAX_TOKEN_LEN {
    return if read.is_none() {
      Ok(())
    } else {
      Err("a token that is too long was read")
    };
  }
  if read != token_by_offsets(body, salt, from, &id, date) {
    return Err("two readers of a token do not agree");
  }

  // What was read can be written again, octet for octet.
  let purpose = match read {
    Some(Ok(Token::Retry { first_id })) => TokenFor::Retry { first_id, id },
    Some(Ok(Token::Address { .. })) => TokenFor::Address,
    _ => return Ok(()),
  };
  let mut again = [0u8; MAX_TOKEN_LEN];
  match write_token(&plain, &salt, &purpose, from, made, &mut again) {
    Ok(len) if again.get(..len) == Some(token.as_slice()) => Ok(()),
    _ => Err("a token is written in another way than it is read"),
  }
}

/// Fuzzes the connection ID state machine.
pub fn fuzz_ids(data: &[u8]) -> Result<(), &'static str> {
  let mut cur = Cursor::new(data);
  let Some(cfg) = cur.u8() else {
    return Ok(());
  };
  let our_len = usize::from(cfg & 7).clamp(4, 8);
  let their_len = if (cfg & 8) != 0 {
    0
  } else {
    usize::from((cfg >> 4) & 7).clamp(1, 8)
  };
  let our0 = ConnectionId::from_slice([0xa0u8; 8].get(..our_len).unwrap_or(&[0xa0; 4]))
    .unwrap_or(ConnectionId::EMPTY);
  let their0 = ConnectionId::from_slice([0xb0u8; 8].get(..their_len).unwrap_or(&[]))
    .unwrap_or(ConnectionId::EMPTY);
  let mut ids = Ids::new(our0, their0);
  if (cfg & 0x80) != 0 {
    ids.set_first_token(crate::keys::ResetToken::new([0xfe; 16]));
  }
  let mut peer_seq_hint = 1u64;
  let mut next_cid_seed = 1u64;
  let mut peer_allows_called = false;

  #[cfg(feature = "simulation")]
  ids.check().map_err(|_| "Ids::check failed after new")?;

  while let Some(op) = cur.u8() {
    match op & 0x0f {
      0 => {
        let Some(lim) = cur.u8() else { break };
        if !peer_allows_called {
          ids.peer_allows(u64::from((lim & 0x0f).max(2)));
          peer_allows_called = true;
        }
      }
      1 => {
        let Some(b) = cur.u8() else { break };
        next_cid_seed = next_cid_seed.saturating_add(1);
        let mut raw = next_cid_seed.to_le_bytes();
        if let Some(first) = raw.first_mut() {
          *first ^= b;
        }
        let cid = ConnectionId::from_slice(&raw).unwrap_or(ConnectionId::EMPTY);
        let tok = crate::keys::ResetToken::new([b; 16]);
        let wanted_before = ids.wanted();
        let ok = ids.bring(cid, tok);
        if wanted_before == 0 && ok {
          return Err("bring succeeded when wanted() == 0");
        }
      }
      2 => {
        let _ = ids.take_retired();
      }
      3 => {
        let Some(num) = cur.u8() else { break };
        let Some(to_sel) = cur.u8() else { break };
        let to = if (to_sel & 1) == 0 {
          our0
        } else {
          ConnectionId::from_slice(&[to_sel; 8]).unwrap_or(our0)
        };
        let _ = ids.retired_by_peer(u64::from(num & 0x1f), &to);
      }
      4 => {
        let Some(b) = cur.u8() else { break };
        let mut raw = [b; 8];
        if let Some(first) = raw.first_mut() {
          *first |= 1;
        }
        let cid = if (b & 0x80) != 0 {
          ConnectionId::EMPTY
        } else {
          ConnectionId::from_slice(&raw).unwrap_or(ConnectionId::EMPTY)
        };
        let _ = ids.number_of_ours(&cid);
      }
      5 => {
        let _ = ids.wanted();
      }
      6 => {
        let Some(b) = cur.u8() else { break };
        next_cid_seed = next_cid_seed.saturating_add(1);
        let cid =
          ConnectionId::from_slice(&next_cid_seed.to_le_bytes()).unwrap_or(ConnectionId::EMPTY);
        let mut tok = [0u8; 16];
        for (i, slot) in tok.iter_mut().enumerate() {
          *slot = b.wrapping_add(i as u8);
        }
        let _ = ids.add_preferred(cid, crate::keys::ResetToken::new(tok));
      }
      7 | 8 => {
        let Some(seq_off) = cur.u8() else { break };
        let Some(rpt_off) = cur.u8() else { break };
        let Some(tag) = cur.u8() else { break };
        let seq = if (op & 1) == 0 {
          peer_seq_hint.saturating_add(u64::from(seq_off & 0x07))
        } else {
          u64::from(seq_off)
        };
        let rpt = seq.saturating_sub(u64::from(rpt_off & 0x07));
        peer_seq_hint = peer_seq_hint.max(seq);
        let mut cid_bytes = seq.to_le_bytes();
        if let Some(first) = cid_bytes.first_mut() {
          *first ^= tag;
        }
        let mut tok = [tag; 16];
        if let Some(dst) = tok.get_mut(..8) {
          dst.copy_from_slice(&seq.to_le_bytes());
        }
        if let Ok(cid) = ConnectionId::from_slice(&cid_bytes)
          && let Ok(frame) = crate::frame::NewConnectionIdFrame::new(seq, rpt, cid, tok)
        {
          let _ = ids.from_peer(&frame);
        }
      }
      9 => {
        let _ = ids.take();
      }
      10 => {
        let Some(n) = cur.u8() else { break };
        let num = u64::from(n & 0x3f);
        let _ = ids.theirs(num);
        let _ = ids.token(num);
        let _ = ids.asked_back(num);
      }
      11 => {
        let Some(n) = cur.u8() else { break };
        let _ = ids.release(u64::from(n & 0x3f));
      }
      12..=15 => {
        if let Some((what, _frame)) = ids.owed() {
          ids.sent(what);
          if (op & 1) != 0 {
            let fate = if (op & 2) == 0 {
              Fate::Acked
            } else {
              Fate::Lost
            };
            ids.settled(what, fate);
          }
        } else if let Some(n) = cur.u8() {
          let what = if (op & 1) == 0 {
            IdFrame::New(u64::from(n & 0x1f))
          } else {
            IdFrame::Retire(u64::from(n & 0x1f))
          };
          let fate = if (op & 2) == 0 {
            Fate::Acked
          } else {
            Fate::Lost
          };
          ids.settled(what, fate);
        }
      }
      _ => {}
    }

    #[cfg(feature = "simulation")]
    ids.check().map_err(|_| "Ids::check failed")?;
  }
  Ok(())
}

/// Fuzzes the connection close, drain, idle, and keep-alive state machine.
pub fn fuzz_end(data: &[u8]) -> Result<(), &'static str> {
  let mut cur = Cursor::new(data);
  let Some(cfg) = cur.u8() else {
    return Ok(());
  };
  let idle = if (cfg & 1) == 0 {
    Duration::ZERO
  } else {
    Duration::from_millis(u64::from(cfg >> 4).saturating_mul(500).max(1))
  };
  let keep_alive = ((cfg & 2) != 0).then(|| {
    Duration::from_millis(
      u64::from((cfg >> 2) & 3)
        .saturating_add(1)
        .saturating_mul(50),
    )
  });
  let hs_most = Duration::from_secs(u64::from((cfg >> 4) & 3).saturating_add(1));

  let mut now_ns = 1_000_000u64;
  let mut end = End::new(Time::from_nanos(now_ns), idle, keep_alive, hs_most);
  #[cfg(feature = "simulation")]
  end.check().map_err(|_| "End::check failed after new")?;

  let mut closed_seen = 0u32;
  let reason_text = b"closing: \xc3\xa9 \xf0\x9f\x98\x80 trailing bytes";

  while let Some(op) = cur.u8() {
    let dt_ms = u64::from(op >> 4).saturating_mul(50);
    now_ns = now_ns.saturating_add(dt_ms.saturating_mul(1_000_000));
    let now = Time::from_nanos(now_ns);
    let pto = Duration::from_millis(u64::from(cur.u8().unwrap_or(50)).saturating_add(1));

    match op & 0x0f {
      0 => end.peer_idle(Duration::from_millis(u64::from(dt_ms))),
      1 => end.completed(),
      2 => end.confirmed(),
      3 | 4 => end.opened(now, (op & 1) == 0),
      5 | 6 => end.sent(now, (op & 1) == 0),
      7 => {
        let r = if (op & 0x10) == 0 {
          Reason::OursApplication {
            code: u64::from(op),
          }
        } else {
          Reason::OursTransport {
            error: TransportError::ProtocolViolation,
            frame: 0x06,
          }
        };
        end.close(now, pto, r);
      }
      8 => {
        let r = match (op >> 4) & 3 {
          0 => Reason::Reset,
          1 => Reason::PeerApplication { code: 42 },
          _ => Reason::PeerTransport {
            error: TransportError::NoError,
            frame: 0,
          },
        };
        end.came(now, pto, r);
      }
      9 => end.stop(Reason::PathLost),
      10 => {
        if end.owes_close() {
          let kind = kind_of(op >> 4);
          let room = usize::from(op).saturating_add(1);
          if let Some(frame) = end.frame(kind, room, reason_text) {
            if let Ok(len) = Frame::ConnectionClose(frame).encoded_len()
              && len > room
            {
              return Err("End::frame exceeded requested room");
            }
            if frame.reason_str().is_none() {
              return Err("End::frame cut valid UTF-8 inside a character");
            }
          }
          end.close_sent();
        }
      }
      11 => {
        if end.owes_ping() {
          end.ping_sent();
        }
      }
      _ => {
        let dl = end.deadline(pto);
        if end.state() == EndState::Over && dl.is_some() {
          return Err("End::deadline returned Some in Over");
        }
        let fire = if (op & 0x10) != 0
          && let Some(t) = dl
          && t >= now
        {
          now_ns = t.as_nanos();
          t
        } else {
          now
        };
        end.handle_deadline(fire, pto);
      }
    }

    if end.take_closed().is_some() {
      closed_seen = closed_seen.saturating_add(1);
      if closed_seen > 1 {
        return Err("End::take_closed returned Some more than once");
      }
    }
    #[cfg(feature = "simulation")]
    end.check().map_err(|_| "End::check failed")?;
  }
  Ok(())
}

/// Fuzzes the connection path validation and migration state machine.
pub fn fuzz_paths(data: &[u8]) -> Result<(), &'static str> {
  use core::net::Ipv4Addr;

  use crate::connection::{
    Path,
    paths::{Paths, Spot},
  };

  let Some((&cfg, mut rest)) = data.split_first() else {
    return Ok(());
  };
  let is_client = (cfg & 1) != 0;
  let may_move = (cfg & 2) != 0;
  let is_validated = (cfg & 4) != 0;

  let make_addr = |tag: u8| -> SocketAddr {
    let port = 10_000u16.saturating_add(u16::from(tag & 0x0f));
    match (tag >> 4) & 3 {
      0 => SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, (tag & 3).saturating_add(1))),
        port,
      ),
      1 => SocketAddr::new(
        IpAddr::V6(Ipv4Addr::new(192, 0, 2, (tag & 3).saturating_add(1)).to_ipv6_mapped()),
        port,
      ),
      2 => SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(
          0x2001,
          0xdb8,
          0,
          0,
          0,
          0,
          0,
          u16::from((tag & 3).saturating_add(1)),
        )),
        port,
      ),
      _ => SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, (tag & 7).saturating_add(1))),
        port,
      ),
    }
  };
  let make_path = |l: u8, r: u8| Path::new(make_addr(l), make_addr(r));
  let make_spot = |b: u8| match b % 3 {
    0 => Spot::InUse,
    1 => Spot::Last,
    _ => Spot::Probed,
  };

  let mut paths = Paths::new(is_client, may_move, make_path(0x00, 0x01), is_validated);
  let mut now_ns = 1_000_000u64;
  let mut next_id = 1u64;
  let mut asked_ring = [[0u8; 8]; 8];
  let mut asked_len = 0usize;
  let mut asked_cursor = 0usize;

  while let Some((&op, tail)) = rest.split_first() {
    let a = tail.first().copied().unwrap_or(0);
    let b = tail.get(1).copied().unwrap_or(0);
    let step = if tail.len() >= 2 { 2 } else { tail.len() };
    rest = tail.get(step..).unwrap_or(&[]);

    now_ns = now_ns.saturating_add(u64::from(a).saturating_mul(20_000_000));
    let now = Time::from_nanos(now_ns);
    let spot = make_spot(b);
    let path = make_path(a & 0x1f, b & 0x3f);
    let octets = usize::from(a).saturating_mul(16);
    let payload = [a, b, op, a ^ b, 1, 2, 3, 4];

    match op & 0x0f {
      0 => {
        let _ = paths.came(&path, octets);
      }
      1 => paths.went(spot, octets),
      2 => {
        let _ = paths.allows(spot);
      }
      3 => paths.validated(),
      4 => paths.confirmed(),
      5 => paths.forbid_moves(),
      6 => {
        let _ = paths.question(&path, octets, payload);
      }
      7 => {
        let data = if (op & 0x10) != 0 && asked_len > 0 {
          asked_ring
            .get(usize::from(a) % asked_len)
            .copied()
            .unwrap_or(payload)
        } else {
          payload
        };
        let _ = paths.answer(now, &data);
      }
      8 => {
        let span = Duration::from_millis(u64::from(b).saturating_add(1).saturating_mul(10));
        let existing = if paths.path(Spot::Last) == Some(&path) {
          paths.theirs(Spot::Last)
        } else if paths.path(Spot::Probed) == Some(&path) {
          paths.theirs(Spot::Probed)
        } else {
          None
        };
        let id = if let Some(keep) = existing {
          keep
        } else {
          let v = next_id;
          next_id = next_id.saturating_add(1);
          v
        };
        let _ = paths.moved(now, &path, octets, id, span);
      }
      9 => {
        let local = make_addr(a);
        if paths.may_change(&local) {
          let _ = paths.local_changed(local, next_id);
          next_id = next_id.saturating_add(1);
        }
      }
      10 => {
        let num = if (op & 0x10) == 0 {
          Some(u64::from(a & 7))
        } else {
          None
        };
        let _ = paths.set_theirs(spot, num);
      }
      11 => {
        if let Some(s) = paths.owed_alone(now) {
          if paths.answer_owed(s).is_some() {
            paths.answered(s);
          }
          if paths.owes_question(now, s) {
            paths.asked(now, s, payload, (op & 0x20) != 0);
            if let Some(slot) = asked_ring.get_mut(asked_cursor & 7) {
              *slot = payload;
            }
            asked_cursor = asked_cursor.wrapping_add(1);
            if asked_len < 8 {
              asked_len = asked_len.saturating_add(1);
            }
          }
        }
      }
      12 => {
        paths.asked(now, spot, payload, (op & 0x20) != 0);
        if let Some(slot) = asked_ring.get_mut(asked_cursor & 7) {
          *slot = payload;
        }
        asked_cursor = asked_cursor.wrapping_add(1);
        if asked_len < 8 {
          asked_len = asked_len.saturating_add(1);
        }
      }
      13 => {
        paths.answered(spot);
      }
      14 => {
        let fire = if (op & 0x40) != 0 {
          paths.deadline().unwrap_or(now).max(now)
        } else {
          now
        };
        now_ns = fire.as_nanos();
        let _ = paths.handle_deadline(fire);
      }
      _ => {
        let _ = paths.path(spot);
        let _ = paths.theirs(spot);
        let _ = paths.may_move();
      }
    }

    #[cfg(feature = "simulation")]
    {
      if paths.check().is_err() {
        return Err("paths invariant broken");
      }
      let _ = paths.digest();
      let _ = paths.marks();
    }
  }
  Ok(())
}

/// Fuzzes the path MTU discovery and blackhole detection state machine.
pub fn fuzz_mtu(data: &[u8]) -> Result<(), &'static str> {
  use crate::connection::mtu::Mtu;

  let Some((&cfg, mut rest)) = data.split_first() else {
    return Ok(());
  };
  let most = 1_200u16.saturating_add(u16::from(cfg).saturating_mul(2));
  let mut cur_first = u64::from(cfg & 7);
  let mut mtu = Mtu::new(cur_first, most);
  let mut now_ns = 1_000_000u64;
  let mut next_pn = cur_first;
  let mut last_lost_pn: Option<u64> = None;
  let mut last_lost_at_ns = 0u64;

  while let Some((&op, tail)) = rest.split_first() {
    let a = tail.first().copied().unwrap_or(0);
    let b = tail.get(1).copied().unwrap_or(0);
    let step = if tail.len() >= 2 { 2 } else { tail.len() };
    rest = tail.get(step..).unwrap_or(&[]);

    now_ns = now_ns.saturating_add(u64::from(a).saturating_mul(500_000_000));
    let now = Time::from_nanos(now_ns);
    let sz = 1_180u16.saturating_add(u16::from(b).saturating_mul(2));

    match op & 0x07 {
      0 => mtu.peer_most(u64::from(sz)),
      1 => {
        next_pn = next_pn.saturating_add(1);
        cur_first = next_pn;
        last_lost_pn = None;
        last_lost_at_ns = 0;
        mtu.back(next_pn);
      }
      2 => mtu.begin((op & 8) != 0),
      3 => {
        if let Some(p_sz) = mtu.owed(now) {
          let pn = next_pn;
          next_pn = next_pn.saturating_add(1);
          mtu.asked(now, pn, p_sz);
        }
      }
      4 => mtu.sent_full(),
      5 => {
        let pn = next_pn.saturating_sub(u64::from(a & 7));
        mtu.acked(pn, sz, (op & 8) != 0);
      }
      6 => {
        let is_probe = (op & 8) != 0;
        let rtt = Duration::from_millis(u64::from(a & 0x3f).saturating_add(1));
        if is_probe {
          let pn = next_pn.saturating_sub(u64::from(a & 7));
          let sent_at =
            Time::from_nanos(now_ns.saturating_sub(u64::from(b).saturating_mul(1_000_000)));
          mtu.lost(pn, sent_at, sz, true, rtt);
        } else {
          let pn = match last_lost_pn {
            Some(prev) => prev
              .max(cur_first)
              .saturating_add(1)
              .saturating_add(u64::from(a & 3)),
            None => cur_first.saturating_add(u64::from(a & 3)),
          };
          if last_lost_pn.is_none_or(|prev| pn > prev) {
            let sent_at_ns = last_lost_at_ns
              .saturating_add(u64::from(b).saturating_mul(2_000_000))
              .min(now_ns);
            last_lost_pn = Some(pn);
            last_lost_at_ns = sent_at_ns;
            next_pn = next_pn.max(pn.saturating_add(1));
            mtu.lost(pn, Time::from_nanos(sent_at_ns), sz, false, rtt);
          }
        }
      }
      _ => {
        let _ = mtu.look(now);
      }
    }
    let _ = mtu.size();

    #[cfg(feature = "simulation")]
    {
      if mtu.check().is_err() {
        return Err("mtu invariant broken");
      }
      let _ = mtu.digest();
      let _ = mtu.marks();
    }
  }
  Ok(())
}

/// Fuzzes the endpoint connection ID and reset-token lookup table.
pub fn fuzz_table(data: &[u8]) -> Result<(), &'static str> {
  use core::net::Ipv4Addr;
  use std::alloc::Global;

  use crate::{
    endpoint::{
      Handle,
      table::{TOKENS_EACH, Table},
    },
    keys::ResetToken,
  };

  let Some((&cfg, mut rest)) = data.split_first() else {
    return Ok(());
  };
  let most = u32::from(cfg & 0x1f).saturating_add(1);
  let key = [cfg; 16];
  let Ok(mut table) = Table::new_in(most, key, Global) else {
    return Ok(());
  };

  let mut handles: [Option<Handle>; 16] = [None; 16];

  let make_addr = |tag: u8| -> SocketAddr {
    let port = 5_000u16.saturating_add(u16::from(tag & 0x07));
    if (tag & 8) == 0 {
      SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, (tag & 3).saturating_add(1))),
        port,
      )
    } else {
      SocketAddr::new(
        IpAddr::V6(Ipv4Addr::new(192, 0, 2, (tag & 3).saturating_add(1)).to_ipv6_mapped()),
        port,
      )
    }
  };

  while let Some((&op, tail)) = rest.split_first() {
    let a = tail.first().copied().unwrap_or(0);
    let b = tail.get(1).copied().unwrap_or(0);
    let step = if tail.len() >= 2 { 2 } else { tail.len() };
    rest = tail.get(step..).unwrap_or(&[]);

    let slot_idx = usize::from(a & 0x0f);
    let h = handles
      .get(slot_idx)
      .copied()
      .flatten()
      .unwrap_or_else(|| Handle::new(u32::from(a & 0x1f), u32::from(b & 3)));
    let id_len = usize::from(b & 7).saturating_add(1);
    let id_buf = [a, b, a ^ b, op, 1, 2, 3, 4];
    let id_slice = id_buf.get(..id_len).unwrap_or(&[]);
    let cid = ConnectionId::from_slice(id_slice).unwrap_or(ConnectionId::EMPTY);
    let peer = make_addr(b);
    let tok = ResetToken::new([a, b, a ^ b, 0x5a, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);

    match op & 0x0f {
      0 | 1 => {
        if let Some(opened) = table.open()
          && let Some(dst) = handles.get_mut(slot_idx)
        {
          *dst = Some(opened);
        }
      }
      2 => {
        let _ = table.close(h);
      }
      3 | 4 => {
        let _ = table.add_id(h, &cid);
      }
      5 => {
        let _ = table.remove_id(h, &cid);
      }
      6 | 7 => {
        let _ = table.set_first(h, peer, &cid);
      }
      8 => {
        let t2 = ResetToken::new([b; 16]);
        let arr: [Option<ResetToken>; TOKENS_EACH] = match op >> 4 {
          0 => [None, None, None],
          1 => [Some(tok), None, None],
          2 => [Some(tok), Some(t2), None],
          _ => [Some(tok), Some(t2), Some(tok)],
        };
        table.set_tokens(h, arr);
      }
      9 => {
        let _ = table.find_id(id_slice);
      }
      10 => {
        let _ = table.find_first(peer, id_slice);
      }
      11 => {
        let _ = table.find_token(&tok);
      }
      12 => {
        table.set_note(h, u32::from(b));
      }
      13 => {
        let _ = table.note(h);
      }
      _ => {
        let _ = table.live();
      }
    }

    #[cfg(feature = "simulation")]
    {
      if table.check().is_err() {
        return Err("table invariant broken");
      }
      let _ = table.digest();
      let _ = table.marks();
    }
  }
  Ok(())
}

/// Fuzzes endpoint stranger handling (Version Negotiation and stateless resets).
pub fn fuzz_nobody(data: &[u8]) -> Result<(), &'static str> {
  let mut cur = Cursor::new(data);
  let crypto = Plain::new(0x3a);
  let mut nobody = Nobody::new();
  let mut now_ns = 0u64;
  let mut out = [0u8; 600];

  while let Some(op) = cur.u8() {
    let dt_ms = u64::from(op & 0x1f);
    now_ns = now_ns.saturating_add(dt_ms.saturating_mul(1_000_000));
    let now = Time::from_nanos(now_ns);
    let Some(id_len_raw) = cur.u8() else { break };
    let id_len = usize::from(id_len_raw & 0x1f);
    let Some(out_cap_raw) = cur.u8() else { break };
    let out_cap = usize::from(out_cap_raw).saturating_mul(3).min(out.len());
    let Some(len_lo) = cur.u8() else { break };
    let mut dgram_len = usize::from(len_lo);
    if (op & 0x80) != 0 {
      dgram_len = dgram_len.saturating_add(MIN_VN_DATAGRAM_LEN);
    }
    let Some(seed) = cur.u8() else { break };

    // Build a bounded datagram from remaining fuzz bytes (padded with seed when >= 1200).
    let mut dgram = Vec::with_capacity(dgram_len);
    let take = dgram_len.min(64);
    for _ in 0..take {
      let Some(b) = cur.u8() else { break };
      dgram.push(b);
    }
    if dgram.len() < dgram_len {
      dgram.resize(dgram_len, seed);
    }

    let dest = destination(&dgram, id_len);
    if let Some(&first) = dgram.first()
      && (first & 0x80) == 0
      && id_len > MAX_CID_LEN
      && dest.is_some()
    {
      return Err("destination accepted short-header id_len > MAX_CID_LEN");
    }

    let mut draw_state = seed;
    let Some(out_slice) = out.get_mut(..out_cap) else {
      continue;
    };
    let written = nobody.answer(
      now,
      &dgram,
      id_len,
      &crypto,
      |buf| {
        for b in buf.iter_mut() {
          draw_state = draw_state.wrapping_mul(31).wrapping_add(17);
          *b = draw_state;
        }
      },
      out_slice,
    );
    if written > out_cap || written > dgram.len() {
      return Err("Nobody::answer exceeded output or input length");
    }
    if written > 0 {
      let Some(reply) = out_slice.get(..written) else {
        return Err("Nobody::answer slice out of bounds");
      };
      let Some(&first) = dgram.first() else {
        return Err("Nobody::answer replied to empty datagram");
      };
      if (first & 0x80) != 0 {
        let Ok((consumed, ProtectedPacket::VersionNegotiation(vn))) = decode_packet(reply, id_len)
        else {
          return Err("Nobody::answer produced invalid Version Negotiation");
        };
        if consumed != written {
          return Err("Nobody::answer VN trailing bytes");
        }
        let mut vers_count = 0usize;
        let mut saw_v1 = false;
        let mut first_ver = 0u32;
        for v in vn.supported_versions() {
          if vers_count == 0 {
            first_ver = v;
          }
          if v == VERSION_1 {
            saw_v1 = true;
          }
          vers_count = vers_count.saturating_add(1);
        }
        if vers_count != 2 || !saw_v1 || (first_ver & 0x0f0f_0f0f) != 0x0a0a_0a0a {
          return Err("Nobody::answer VN versions invalid");
        }
        if let Some(ver_bytes) = dgram.get(1..5)
          && let Ok(arr) = <[u8; 4]>::try_from(ver_bytes)
        {
          let client_ver = u32::from_be_bytes(arr);
          if client_ver == VERSION_NEGOTIATION || client_ver == VERSION_1 || first_ver == client_ver
          {
            return Err("Nobody::answer violated VN version rule");
          }
        }
      } else {
        if (first & 0x40) == 0 {
          return Err("Nobody::answer replied to short header without QUIC bit");
        }
        if written >= dgram.len() {
          return Err("Nobody::answer reset not strictly shorter than question");
        }
        if let Some(&r0) = reply.first()
          && (r0 & 0xc0) != 0x40
        {
          return Err("Nobody::answer reset first byte invalid");
        }
      }
    }

    #[cfg(feature = "simulation")]
    if nobody.check().is_err() {
      return Err("Nobody::check failed");
    }
  }
  Ok(())
}

/// Fuzzes server-side incoming connection attempts and token replay tracking.
pub fn fuzz_attempts(data: &[u8]) -> Result<(), &'static str> {
  use core::net::Ipv4Addr;
  use std::alloc::Global;

  use crate::{
    connection::Path,
    endpoint::{
      Handle,
      attempts::{AttemptLimits, Attempts, First, Judged, judge, write_refusal},
      used::{NoTokens, TwoPeriods, UsedTokens},
    },
  };

  let Some((&cfg, mut rest)) = data.split_first() else {
    return Ok(());
  };
  let max_att_u8 = (cfg & 0x0f).saturating_add(1);
  let max_att = u32::from(max_att_u8);
  let max_dg = ((cfg >> 4) & 0x03).saturating_add(1);
  let max_octets = usize::from(max_att_u8).saturating_mul(2_400);
  let limits = AttemptLimits::new()
    .with_attempts(max_att)
    .with_datagrams(max_dg)
    .with_octets(max_octets)
    .with_age(Duration::from_secs(10));
  let Ok(mut attempts) = Attempts::new_in(limits, Global) else {
    return Ok(());
  };
  let Ok(mut used) = TwoPeriods::new_in(16, Duration::from_secs(5), [cfg; 16], Global) else {
    return Ok(());
  };
  let plain = Plain::new(u64::from(cfg).saturating_add(1));
  let ages = TokenAges::new();

  let mut slots: [Option<u32>; 16] = [None; 16];
  let mut now_ns = 1_000_000u64;
  let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443);

  while let Some((&op, tail)) = rest.split_first() {
    let a = tail.first().copied().unwrap_or(0);
    let b = tail.get(1).copied().unwrap_or(0);
    let step = if tail.len() >= 2 { 2 } else { tail.len() };
    rest = tail.get(step..).unwrap_or(&[]);

    now_ns = now_ns.saturating_add(u64::from(a).saturating_mul(100_000_000));
    let now = Time::from_nanos(now_ns);
    let peer = SocketAddr::new(
      IpAddr::V4(Ipv4Addr::new(198, 51, 100, (a & 7).saturating_add(1))),
      5_000u16.saturating_add(u16::from(b & 7)),
    );
    let path = Path::new(local, peer);
    let to = ConnectionId::from_slice(&[a, b, 1, 2, 3, 4, 5, 6]).unwrap_or_default();
    let from = ConnectionId::from_slice(&[b, a, 7, 8, 9, 10, 11, 12]).unwrap_or_default();
    let first = First { to, from };
    let idx = usize::from(a & 0x0f);
    let slot = slots
      .get(idx)
      .copied()
      .flatten()
      .unwrap_or(u32::from(b & 0x1f));

    match op & 0x07 {
      0 | 1 => {
        let octets = usize::from(b).saturating_mul(16).saturating_add(1_200);
        let judged = match (op >> 3) & 3 {
          0 => Judged::None,
          1 => Judged::Validated { first_id: None },
          2 => Judged::Validated {
            first_id: Some(from),
          },
          _ => Judged::Invalid,
        };
        if let Some(s) = attempts.begin(
          now,
          1_700_000_000,
          path,
          first,
          judged,
          octets,
          Handle::new(u32::from(a), u32::from(b)),
        ) && let Some(dst) = slots.get_mut(idx)
        {
          *dst = Some(s);
        }
      }
      2 => {
        let _ = attempts.more(slot, usize::from(b).saturating_mul(16));
      }
      3 => {
        let _ = attempts.view(slot);
      }
      4 => {
        let _ = attempts.take(slot);
      }
      5 => {
        let _ = attempts.forget(slot);
      }
      6 => {
        let fire = if (op & 0x08) != 0 {
          attempts.deadline().unwrap_or(now).max(now)
        } else {
          now
        };
        now_ns = fire.as_nanos();
        let _ = attempts.expire(fire);
      }
      _ => {
        let mut salt = [0u8; 16];
        if let Some(first_two) = salt.get_mut(..2) {
          first_two.copy_from_slice(&[a & 7, b & 7]);
        }
        let _ = NoTokens.take(&salt, now);
        let _ = used.take(&salt, now);
        let mut tok = [0u8; MAX_TOKEN_LEN];
        let tlen = write_token(
          &plain,
          &salt,
          &TokenFor::Address,
          peer,
          1_700_000_000,
          &mut tok,
        )
        .unwrap_or(0);
        let _ = judge(
          &plain,
          tok.get(..tlen).unwrap_or(&[]),
          peer,
          &to,
          now,
          1_700_000_000,
          ages,
          &mut used,
        );
        let mut out = [0u8; 128];
        let _ = write_refusal(
          &plain,
          &first,
          TransportError::ConnectionRefused,
          out.get_mut(..usize::from(b).min(128)).unwrap_or(&mut []),
        );
      }
    }

    #[cfg(feature = "simulation")]
    {
      if attempts.check().is_err() {
        return Err("attempts invariant broken");
      }
      let _ = attempts.digest();
      let _ = attempts.marks();
    }
  }
  Ok(())
}

/// Fuzzes local/peer transport parameter construction and validation.
pub fn fuzz_params(data: &[u8]) -> Result<(), &'static str> {
  let Some((&flags, rest)) = data.split_first() else {
    return Ok(());
  };
  let is_client = (flags & 1) != 0;
  let has_retry = (flags & 2) != 0;
  let has_then = (flags & 4) != 0;

  let first_id = ConnectionId::from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])
    .unwrap_or(ConnectionId::EMPTY);
  let retry_id = has_retry.then(|| {
    ConnectionId::from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02])
      .unwrap_or(ConnectionId::EMPTY)
  });
  let theirs = ConnectionId::from_slice(&[0x01, 0x02, 0x03, 0x04]).unwrap_or(ConnectionId::EMPTY);
  let seen = Seen {
    first_id,
    retry_id,
    theirs,
  };

  let rem = remembered(rest);
  let then_ref = if has_then { rem.as_ref() } else { None };
  if let Ok(tp) = peers(is_client, rest, &seen, then_ref)
    && let Some(prev) = then_ref
    && !Eight::of(&tp).holds(prev)
  {
    return Err("peers accepted shrunk 0-RTT limits");
  }

  let cfg = if is_client {
    Config::for_client()
  } else {
    Config::for_server()
  }
  .with_idle(Duration::from_millis(u64::from(flags).saturating_mul(100)))
  .with_datagram_frame(((flags & 8) != 0).then_some(u64::from(flags).saturating_mul(16)))
  .with_may_move((flags & 16) == 0);
  let _ = cfg.keeps(rest);

  let our_id = ConnectionId::from_slice(&[0x55; 8]).unwrap_or(ConnectionId::EMPTY);
  let tok = crate::keys::ResetToken::new([0x77; 16]);
  let local = ours(&cfg, our_id, (!is_client).then_some((&seen, tok)));
  let role = if is_client {
    EndpointRole::Client
  } else {
    EndpointRole::Server
  };
  let mut wire = [0u8; 512];
  if let Ok(len) = crate::transport_params::encode(&local, role, u64::from(flags), &mut wire)
    && let Some(encoded) = wire.get(..len)
  {
    let peer_seen = Seen {
      first_id,
      retry_id,
      theirs: our_id,
    };
    let expected_then = (!is_client).then(|| Eight::of(&local));
    if peers(!is_client, encoded, &peer_seen, expected_then.as_ref()).is_err() {
      return Err("encoded local parameters rejected by peer validation");
    }
    if !is_client && !cfg.keeps(encoded) {
      return Err("Config::keeps rejected its own local parameters");
    }
  }
  Ok(())
}

/// Dispatches fuzz input to one of the eight standalone connection and endpoint
/// state machines chosen by the first byte.
pub fn fuzz_machines(data: &[u8]) -> Result<(), &'static str> {
  let Some((&which, rest)) = data.split_first() else {
    return Ok(());
  };
  match which & 7 {
    0 => fuzz_ids(rest),
    1 => fuzz_end(rest),
    2 => fuzz_paths(rest),
    3 => fuzz_mtu(rest),
    4 => fuzz_table(rest),
    5 => fuzz_nobody(rest),
    6 => fuzz_attempts(rest),
    _ => fuzz_params(rest),
  }
}

struct FuzzPacketControl {
  queue: Vec<(ConnItem, u8)>,
}

impl FuzzPacketControl {
  const fn new() -> Self {
    Self { queue: Vec::new() }
  }
}

impl Control for FuzzPacketControl {
  fn front(&self, kind: PacketType, room: usize) -> Option<(ConnItem, Frame<'_>)> {
    if !kind.is_one_rtt() {
      return None;
    }
    let &(item, tag) = self.queue.first()?;
    let frame = match tag & 3 {
      0 => Frame::HandshakeDone,
      1 => Frame::Ping,
      2 => Frame::PathChallenge(crate::frame::PathChallengeFrame::new([tag; 8])),
      _ => Frame::PathResponse(crate::frame::PathResponseFrame::new([tag; 8])),
    };
    let len = frame.encoded_len().ok()?;
    if len <= room {
      Some((item, frame))
    } else {
      None
    }
  }

  fn written(&mut self, _kind: PacketType) {
    if !self.queue.is_empty() {
      self.queue.remove(0);
    }
  }

  fn settled(&mut self, item: ConnItem, fate: Fate) {
    if fate == Fate::Lost && matches!(item, ConnItem::HandshakeDone) {
      self.queue.push((ConnItem::HandshakeDone, 0));
    }
  }

  fn packet(&mut self, _packet: Settled) {}
}

/// Fuzzes the packet layer (`Packets`): both raw inbound datagrams (verifying
/// digest non-mutation on unopened or faulted packets) and two-end outbound
/// assembly/sealing/delivery over `Plain` keys.
pub fn fuzz_packet(data: &[u8]) -> Result<(), &'static str> {
  let mut cur = Cursor::new(data);
  let Some(cfg) = cur.u8() else {
    return Ok(());
  };
  let is_client = (cfg & 1) != 0;
  let reserved = (cfg & 2) != 0;
  let our_id_len = (cfg >> 2) & 0x0f;
  let dgram_most = if (cfg & 0x40) != 0 { Some(1_200) } else { None };
  let limits = Limits::new()
    .with_max_packets_in_flight(32)
    .with_max_items(64)
    .with_max_chunks(16)
    .with_max_datagrams(8)
    .with_max_local_bidi_streams(4)
    .with_max_local_uni_streams(4)
    .with_max_peer_bidi_streams(4)
    .with_max_peer_uni_streams(4)
    .with_connection_window(16_384)
    .with_stream_window(8_192);

  let mut p = if reserved {
    match Packets::<Plain, Vec<u8>, Global>::with_reserved(
      is_client, limits, VERSION_1, our_id_len, dgram_most, Global,
    ) {
      Ok(p) => p,
      Err(_) => return Ok(()),
    }
  } else {
    Packets::<Plain, Vec<u8>, Global>::new_in(
      is_client, limits, VERSION_1, our_id_len, dgram_most, Global,
    )
  };
  let plain = Plain::new(0x1234);
  let role = if is_client {
    EndpointRole::Client
  } else {
    EndpointRole::Server
  };
  let (ih, ip) = plain.keys(PacketType::Initial, role, 1);
  let (hh, hp) = plain.keys(PacketType::Handshake, role, 2);
  let (dh, dp) = plain.keys(PacketType::OneRtt, role, 3);
  p.levels_mut().install_initial(ih, ip);
  p.levels_mut().install_handshake(hh, hp);
  p.levels_mut()
    .install_data(dh, dp, dp.next_generation(), 16);
  p.levels_mut().complete();
  p.levels_mut().confirm();
  let _ = p.streams_mut().peer_limits(PeerLimits {
    initial_max_data: 16_384,
    initial_max_stream_data_bidi_local: 8_192,
    initial_max_stream_data_bidi_remote: 8_192,
    initial_max_stream_data_uni: 8_192,
    initial_max_streams_bidi: 4,
    initial_max_streams_uni: 4,
    max_datagram_frame_size: Some(1_200),
  });

  let mut ctrl = FuzzPacketControl::new();
  let our_id = [0x11u8; 20]
    .get(..usize::from(our_id_len).min(20))
    .and_then(|s| ConnectionId::from_slice(s).ok())
    .unwrap_or_default();
  let peer_id = ConnectionId::from_slice(&[0x22; 8]).unwrap_or_default();
  let mut now_ns = 1_000_000u64;
  let mut out = [0u8; 1_280];

  while let Some(op) = cur.u8() {
    now_ns = now_ns.saturating_add(u64::from(op >> 4).saturating_mul(1_000_000));
    let now = Time::from_nanos(now_ns);
    match op & 0x0f {
      0..=3 => {
        // Feed a raw datagram slice from fuzz input.
        let Some(len_b) = cur.u8() else { break };
        let len = usize::from(len_b).min(cur.data.len().saturating_sub(cur.pos));
        let Some(slice) = cur.data.get(cur.pos..cur.pos.saturating_add(len)) else {
          break;
        };
        cur.pos = cur.pos.saturating_add(len);
        let mut buf = slice.to_vec();
        let mut off = 0usize;
        while let Some(rest) = buf.get(off..) {
          let Some(next) = p.next(rest) else {
            break;
          };
          match next {
            Next::Retry(n) | Next::Versions(n) | Next::Passed(n) => {
              if n == 0 {
                break;
              }
              off = off.saturating_add(n);
            }
            Next::Packet(cut) => {
              if cut.len == 0 {
                break;
              }
              #[cfg(feature = "simulation")]
              let before = p.digest_without_levels();
              let Some(pkt_buf) = buf.get_mut(off..off.saturating_add(cut.len)) else {
                break;
              };
              let opened = p.open(now, &cut, pkt_buf);
              match opened {
                Opening::Again | Opening::NoKeys | Opening::Refused | Opening::Broken(_) => {
                  #[cfg(feature = "simulation")]
                  if p.digest_without_levels() != before {
                    return Err("unopened packet mutated digest_without_levels");
                  }
                }
                Opening::Open {
                  number,
                  generation,
                  payload,
                } => {
                  let Some(plain_payload) = pkt_buf.get(payload) else {
                    break;
                  };
                  match p.read(cut.kind, plain_payload) {
                    Err(_) =>
                    {
                      #[cfg(feature = "simulation")]
                      if p.digest_without_levels() != before {
                        return Err("faulted packet mutated digest_without_levels");
                      }
                    }
                    Ok(reading) => {
                      let arrived = Arrived {
                        at: now,
                        now,
                        kind: cut.kind,
                        number,
                        generation,
                        is_confirmed: true,
                      };
                      let mut ok = true;
                      if let Ok(iter) = decode_payload(plain_payload) {
                        for frame in iter.flatten() {
                          if p
                            .act(&arrived, &frame, &mut ctrl, &mut |lent| match lent {
                              Lent::Stream(sp) => sp.octets.len(),
                              Lent::Crypto(cp) => cp.octets.len(),
                              Lent::Datagram(d) | Lent::Token(d) | Lent::Reason(d) => d.len(),
                            })
                            .is_err()
                          {
                            ok = false;
                            break;
                          }
                        }
                      }
                      if ok {
                        p.note(&arrived, reading.asks, EcnCodepoint::NotEct);
                      }
                    }
                  }
                }
              }
              off = off.saturating_add(cut.len);
            }
          }
        }
      }
      4..=6 => {
        // Queue outbound stream/crypto/datagram/control work.
        let Some(sub) = cur.u8() else { break };
        match sub & 3 {
          0 => {
            if let Ok(id) = p.streams_mut().open(StreamDir::Bidi) {
              let _ = p
                .streams_mut()
                .send(id, std::vec![sub; usize::from(sub >> 2).max(1)]);
            }
          }
          1 => {
            let _ = p
              .streams_mut()
              .write_crypto(Level::Initial, std::vec![sub; usize::from(sub >> 2).max(1)]);
          }
          2 => {
            let _ = p.streams_mut().send_datagram(
              std::vec![sub; usize::from(sub >> 2).min(200)],
              1_200,
              WhenFull::Refuse,
            );
          }
          _ => {
            if ctrl.queue.len() < 4 {
              ctrl.queue.push((ConnItem::Ping(u32::from(sub)), sub));
            }
          }
        }
      }
      7..=10 => {
        // Build and seal an outbound packet and verify Never invariants.
        let Some(flags) = cur.u8() else { break };
        let kind = match flags & 3 {
          0 => PacketType::Initial,
          1 => PacketType::Handshake,
          _ => PacketType::OneRtt,
        };
        let why = match (flags >> 2) & 3 {
          0 => Why::Room,
          1 => Why::AckAlone,
          _ => Why::Probe,
        };
        let cap = (usize::from(flags >> 4).saturating_add(4))
          .saturating_mul(64)
          .min(out.len());
        let ask = Ask {
          kind,
          to: peer_id,
          from: our_id,
          token: &[],
          why,
          purpose: Purpose::Traffic,
          path_probe: (flags & 0x10) != 0,
          is_confirmed: true,
          spin: (flags & 0x20) != 0,
          must_pad: (flags & 0x40) != 0,
        };
        if let Some(buf) = out.get_mut(..cap)
          && let Some(draft) = p.build(now, &ask, &mut ctrl, buf, 0)
        {
          if draft.end <= draft.at.saturating_add(draft.header.len()) {
            return Err("build produced a packet without a frame");
          }
          if draft.is_padded && !draft.has_place {
            return Err("padded a packet without a recovery place");
          }
          if draft.kind.is_one_rtt() && !draft.asks && draft.is_padded {
            return Err("padded an ACK-alone packet in Data");
          }
          if p.seal(now, &draft, false, &mut ctrl, buf).is_ok()
            && let Some(&first) = buf.first()
            && (first & 0x40) == 0
          {
            return Err("sent a packet with QUIC fixed bit 0");
          }
        }
      }
      11 => {
        let Some(n) = cur.u8() else { break };
        p.set_skip(n);
      }
      12 => {
        let Some(e) = cur.u8() else { break };
        p.set_peer_ack_exponent(e);
      }
      _ => {
        let _ = p.received_mut().insert(
          Space::Data,
          now,
          u64::from(op),
          (op & 1) != 0,
          ecn_of(op >> 1),
        );
      }
    }
    #[cfg(feature = "simulation")]
    if p.check().is_err() {
      return Err("Packets::check failed during fuzz_packet");
    }
  }
  Ok(())
}
