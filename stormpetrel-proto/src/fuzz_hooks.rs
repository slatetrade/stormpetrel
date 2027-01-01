//! Fuzz harness hooks for private `recovery` and `received` modules.
//! Gated behind `cfg(fuzzing)`, doc-hidden, and exempt from semver.

use core::time::Duration;
use std::{
  alloc::{Allocator, Global},
  collections::BTreeSet,
  vec::Vec,
};

use crate::{
  error::TransportError,
  frame::{AckRange, EcnCounts, Frame, StreamDir, decode_frame, decode_payload, encode_ack},
  limits::{CongestionAlgorithm, Limits},
  received::{EcnCodepoint, Received, Space},
  recovery::{Fate, Recovery, Room, Sent, View},
  stream::{
    Needed, Streams,
    types::{Item, Level, PeerLimits, Rank, StreamId},
  },
  time::Time,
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
          let _ = rec.handle_ack(now, sp, &ack, delay, confirmed, |id, _| tracker.settle(id));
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
        rec.new_path();
        if rec.in_flight() != 0 {
          return Err("in_flight not zero after new_path");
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
        let _ = rec.skip_next(space_of(b));
      }
      14 | 15 => {
        // Exercise `Received`: is_new, insert, should_ack, ack_deadline, write, ack_acked.
        let Some(b) = cur.u8() else { break };
        let Some(pn_raw) = cur.u16() else { break };
        let sp = space_of(b);
        let eliciting = (b & 0x04) != 0;
        let ecn = ecn_of(b >> 3);
        let pn = u64::from(pn_raw);
        if let Some(tracker) = rx.get_mut(sp.index()) {
          let was_new = tracker.is_new(pn);
          let inserted = tracker.insert(now, pn, eliciting, ecn);
          if was_new != inserted {
            return Err("Received::is_new disagreed with insert");
          }
          let _ = tracker.should_ack(now);
          let _ = tracker.ack_deadline();
          let room = usize::from(b).saturating_add(1);
          let mut out = [0u8; 256];
          if let Some((written, largest)) = tracker.write(now, room, &mut out) {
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
        let _ = st.send_datagram(std::vec![b; len], 1_200);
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
        // Mirror connection order: settle all in-flight items first, then discard.
        for it in in_flight.drain(..) {
          st.settle(it, Fate::Acked);
          check_streams(&st)?;
        }
        st.discard(lvl);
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
