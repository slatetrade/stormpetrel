use std::{
  alloc::Global,
  collections::{BTreeMap, BTreeSet},
  vec,
  vec::Vec,
};

use crate::{
  frame::{Frame, StreamDir, StreamFrame, decode_payload},
  limits::Limits,
  recovery::Fate,
  stream::{
    Needed, Streams,
    types::{Item, Level, StreamEvent, StreamId},
  },
};

use super::{Rng, peer_limits_for};

#[inline]
fn check_side(st: &Streams<Vec<u8>, Global>, seed: u64, who: &str, ctx: &str) {
  #[cfg(feature = "simulation")]
  st.check()
    .unwrap_or_else(|b| panic!("seed {seed} ({who}): Streams::check failed after {ctx}: {b:?}"));
  #[cfg(not(feature = "simulation"))]
  let _ = (st, seed, who, ctx);
}

struct InFlightPkt {
  from_client: bool,
  wire: Vec<u8>,
  items: Vec<Item>,
  deliver_at: u32,
  drop: bool,
  duplicate: bool,
}

struct SideData {
  to_send: BTreeMap<StreamId, (Vec<u8>, usize, bool)>,
  received: BTreeMap<StreamId, (Vec<u8>, bool)>,
  /// Octets previously shown by `on` (or `read`) and left unread so the
  /// application can later call `consume` directly without re-peeking `read`.
  shown_unread: BTreeMap<StreamId, Vec<u8>>,
  expected_recv: BTreeMap<StreamId, Vec<u8>>,
  send_aborted: BTreeSet<StreamId>,
  recv_aborted: BTreeSet<StreamId>,
  released: BTreeSet<StreamId>,
}

impl SideData {
  fn new() -> Self {
    Self {
      to_send: BTreeMap::new(),
      received: BTreeMap::new(),
      shown_unread: BTreeMap::new(),
      expected_recv: BTreeMap::new(),
      send_aborted: BTreeSet::new(),
      recv_aborted: BTreeSet::new(),
      released: BTreeSet::new(),
    }
  }
}

fn release_done(
  st: &mut Streams<Vec<u8>, Global>,
  side: &mut SideData,
  rng: &mut Rng,
  force_all: bool,
  seed: u64,
  who: &str,
) {
  let ids: Vec<StreamId> = side
    .to_send
    .keys()
    .chain(side.expected_recv.keys())
    .copied()
    .collect();
  for id in ids {
    if side.released.contains(&id) {
      continue;
    }
    let snap = st.inspect_stream(id);
    let send_done = side.to_send.get(&id).is_none_or(|(_, _, fin)| *fin)
      || (side.send_aborted.contains(&id) && snap.is_none_or(|sn| sn.send_ended));
    let recv_done = !side.expected_recv.contains_key(&id)
      || side.received.get(&id).is_some_and(|(_, saw_end)| *saw_end)
      || (side.recv_aborted.contains(&id) && snap.is_none_or(|sn| sn.recv_ended));
    if send_done && recv_done && (force_all || rng.pct(50)) {
      let _ = st.release(id);
      check_side(st, seed, who, "release");
      side.released.insert(id);
    }
  }
}

fn gen_payload(rng: &mut Rng, sid: StreamId, max_len: usize) -> Vec<u8> {
  let len = rng.usize(max_len + 1);
  let tag = (sid.get() as u8).wrapping_mul(31).wrapping_add(7);
  (0..len)
    .map(|i| tag.wrapping_add((i as u8).wrapping_mul(13)))
    .collect()
}

fn deliver_with_make_room(
  dst: &mut Streams<Vec<u8>, Global>,
  wire: &[u8],
  side: &mut SideData,
  rng: &mut Rng,
  seed: u64,
  who: &str,
) {
  if wire.is_empty() {
    return;
  }
  let frames: Vec<Frame<'_>> = decode_payload(wire)
    .expect("valid payload")
    .map(|r| r.expect("valid frame"))
    .collect();
  let mut needed = Needed::default();
  for f in &frames {
    match f {
      Frame::Stream(sf) => {
        let sid = StreamId::new(sf.stream_id()).unwrap();
        dst
          .make_room(&mut needed, sid, sf.offset(), sf.data().len())
          .unwrap();
      }
      Frame::ResetStream(rf) => {
        dst
          .make_room_peer_stream(&mut needed, StreamId::new(rf.stream_id()).unwrap())
          .unwrap();
      }
      Frame::StopSending(ss) => {
        dst
          .make_room_peer_stream(&mut needed, StreamId::new(ss.stream_id()).unwrap())
          .unwrap();
      }
      Frame::MaxStreamData(msd) => {
        dst
          .make_room_peer_stream(&mut needed, StreamId::new(msd.stream_id()).unwrap())
          .unwrap();
      }
      Frame::StreamDataBlocked(sdb) => {
        dst
          .make_room_peer_stream(&mut needed, StreamId::new(sdb.stream_id()).unwrap())
          .unwrap();
      }
      _ => {}
    }
  }
  for f in frames {
    match f {
      Frame::Stream(sf) => {
        dst
          .receive(&sf, |p| {
            let mode = rng.usize(3); // 0 = take none, 1 = take partial, 2 = take all
            let take = match mode {
              0 => 0,
              1 if p.octets.len() > 1 => 1 + rng.usize(p.octets.len() - 1),
              _ => p.octets.len(),
            };
            let entry = side
              .received
              .entry(p.stream)
              .or_insert_with(|| (Vec::new(), false));
            entry.0.extend_from_slice(&p.octets[..take]);
            if take < p.octets.len() {
              let shown = side.shown_unread.entry(p.stream).or_default();
              if shown.is_empty() {
                shown.extend_from_slice(&p.octets[take..]);
              }
            }
            if take == p.octets.len() && p.end {
              assert!(!entry.1, "stream {} end delivered twice", p.stream);
              entry.1 = true;
            }
            take
          })
          .expect("valid peer STREAM");
        check_side(dst, seed, who, "receive");
      }
      Frame::MaxData(md) => {
        dst.handle_max_data(&md);
        check_side(dst, seed, who, "handle_max_data");
      }
      Frame::MaxStreamData(msd) => {
        dst.handle_max_stream_data(&msd).unwrap();
        check_side(dst, seed, who, "handle_max_stream_data");
      }
      Frame::MaxStreams(ms) => {
        dst.handle_max_streams(&ms);
        check_side(dst, seed, who, "handle_max_streams");
      }
      Frame::ResetStream(rf) => {
        dst.handle_reset_stream(&rf).unwrap();
        if let Some(id) = StreamId::new(rf.stream_id()) {
          side.shown_unread.remove(&id);
        }
        check_side(dst, seed, who, "handle_reset_stream");
      }
      Frame::StopSending(ss) => {
        dst.handle_stop_sending(&ss).unwrap();
        check_side(dst, seed, who, "handle_stop_sending");
      }
      Frame::DataBlocked(db) => {
        dst.handle_data_blocked(&db);
        check_side(dst, seed, who, "handle_data_blocked");
      }
      Frame::StreamDataBlocked(sdb) => {
        dst.handle_stream_data_blocked(&sdb).unwrap();
        check_side(dst, seed, who, "handle_stream_data_blocked");
      }
      Frame::StreamsBlocked(sb) => {
        dst.handle_streams_blocked(&sb);
        check_side(dst, seed, who, "handle_streams_blocked");
      }
      _ => {}
    }
  }
}

fn drain_reads(
  dst: &mut Streams<Vec<u8>, Global>,
  side: &mut SideData,
  rng: &mut Rng,
  allow_defer: bool,
  seed: u64,
  who: &str,
) {
  let ids: Vec<StreamId> = side.expected_recv.keys().copied().collect();
  for id in ids {
    // Exercise an application that leaves one stream alone while working on others.
    if allow_defer && rng.pct(40) {
      continue;
    }
    // Exercise consuming previously shown octets directly without re-calling `read()`,
    // relying on `Consumed::ended()` when a FIN arrived in the meantime.
    if let Some(shown) = side.shown_unread.get_mut(&id)
      && !shown.is_empty()
      && rng.pct(50)
    {
      let want = if shown.len() > 1 && rng.pct(40) {
        1 + rng.usize(shown.len() - 1)
      } else {
        shown.len()
      };
      let c = dst.consume(id, want);
      check_side(dst, seed, who, "consume_direct");
      assert_eq!(c.octets(), want);
      let entry = side
        .received
        .entry(id)
        .or_insert_with(|| (Vec::new(), false));
      entry.0.extend_from_slice(&shown[..want]);
      shown.drain(..want);
      if c.ended() {
        assert!(
          !entry.1,
          "stream {id} end delivered twice via direct consume"
        );
        entry.1 = true;
        shown.clear();
        continue;
      }
      if allow_defer && rng.pct(50) {
        continue;
      }
    }

    while let Some(piece) = dst.read(id) {
      let plen = piece.octets.len();
      let pend = piece.end;
      if plen == 0 && pend {
        let entry = side
          .received
          .entry(id)
          .or_insert_with(|| (Vec::new(), false));
        let c = dst.consume(id, 0);
        assert_eq!(c.octets(), 0);
        assert!(c.ended());
        assert!(!entry.1, "stream {id} empty end delivered twice");
        entry.1 = true;
        side.shown_unread.remove(&id);
        check_side(dst, seed, who, "consume_empty");
        break;
      }
      let take = if plen > 1 && rng.pct(40) {
        1 + rng.usize(plen - 1)
      } else {
        plen
      };
      side
        .received
        .entry(id)
        .or_insert_with(|| (Vec::new(), false))
        .0
        .extend_from_slice(&piece.octets[..take]);
      if let Some(shown) = side.shown_unread.get_mut(&id) {
        let drop_n = take.min(shown.len());
        shown.drain(..drop_n);
      }
      if take < plen {
        let shown = side.shown_unread.entry(id).or_default();
        if shown.is_empty() {
          shown.extend_from_slice(&piece.octets[take..]);
        }
      }
      let c = dst.consume(id, take);
      assert_eq!(c.octets(), take);
      assert_eq!(c.ended(), take == plen && pend);
      if c.ended() {
        let entry = side
          .received
          .entry(id)
          .or_insert_with(|| (Vec::new(), false));
        assert!(!entry.1, "stream {id} end delivered twice via read");
        entry.1 = true;
        side.shown_unread.remove(&id);
      }
      check_side(dst, seed, who, "consume");
      if take < plen {
        break;
      }
    }
  }
}

fn feed_sends(
  st: &mut Streams<Vec<u8>, Global>,
  side: &mut SideData,
  rng: &mut Rng,
  seed: u64,
  who: &str,
) {
  let ids: Vec<StreamId> = side.to_send.keys().copied().collect();
  for id in ids {
    if side.send_aborted.contains(&id) {
      continue;
    }
    let Some((data, cursor, fin_done)) = side.to_send.get_mut(&id) else {
      continue;
    };
    if *fin_done {
      continue;
    }
    if *cursor < data.len() {
      let room = st.send_room(id).octets() as usize;
      check_side(st, seed, who, "send_room");
      if room > 0 {
        let rem = data.len() - *cursor;
        let piece_cap = 1 + rng.usize(512);
        let take = rem.min(room).min(piece_cap);
        let chunk = data[*cursor..*cursor + take].to_vec();
        if st.send(id, chunk).is_ok() {
          *cursor += take;
        }
        check_side(st, seed, who, "send");
      }
    }
    if *cursor == data.len() && !*fin_done {
      if st.finish(id).is_ok() {
        *fin_done = true;
      }
      check_side(st, seed, who, "finish");
    }
  }
}

fn maybe_stop_or_reset(
  st: &mut Streams<Vec<u8>, Global>,
  side: &mut SideData,
  rng: &mut Rng,
  seed: u64,
  who: &str,
) {
  // Prefer stopping a receive stream that currently has an out-of-order gap
  // (`recv_ready < recv_highest`) so `check()` exercises stopped-with-gap state.
  let recv_ids: Vec<StreamId> = side.expected_recv.keys().copied().collect();
  for id in recv_ids {
    if side.recv_aborted.contains(&id) || side.received.get(&id).is_some_and(|(_, end)| *end) {
      continue;
    }
    let Some(snap) = st.inspect_stream(id) else {
      continue;
    };
    if snap.recv_ended || snap.stopped_locally {
      continue;
    }
    let has_gap = snap.recv_ready < snap.recv_highest;
    if (has_gap && rng.pct(20)) || (!has_gap && side.recv_aborted.len() < 2 && rng.pct(1)) {
      if st.stop(id, 0x11) {
        side.recv_aborted.insert(id);
        side.shown_unread.remove(&id);
      }
      check_side(st, seed, who, if has_gap { "stop_gap" } else { "stop" });
      break;
    }
  }

  // Occasionally reset an active send stream before it finishes.
  if side.send_aborted.len() < 2 && rng.pct(2) {
    let send_ids: Vec<StreamId> = side.to_send.keys().copied().collect();
    if !send_ids.is_empty() {
      let id = send_ids[rng.usize(send_ids.len())];
      if !side.send_aborted.contains(&id)
        && side.to_send.get(&id).is_some_and(|(_, _, fin)| !*fin)
        && st.reset(id, 0x22)
      {
        side.send_aborted.insert(id);
      }
      check_side(st, seed, who, "reset");
    }
  }
}

fn drain_events(st: &mut Streams<Vec<u8>, Global>, side: &mut SideData, seed: u64, who: &str) {
  while let Some(ev) = st.poll_event() {
    check_side(st, seed, who, "poll_event");
    match ev {
      StreamEvent::Stopped { stream, .. } => {
        side.send_aborted.insert(stream);
      }
      StreamEvent::Reset { stream, .. } => {
        side.recv_aborted.insert(stream);
        side.shown_unread.remove(&stream);
      }
      _ => {}
    }
  }
}

fn run_pair_seed(seed: u64, reserved: bool) {
  let mut rng = Rng::new(seed);
  let limits = Limits::new()
    .with_max_local_bidi_streams(8)
    .with_max_local_uni_streams(8)
    .with_max_peer_bidi_streams(8)
    .with_max_peer_uni_streams(8)
    .with_connection_window(8_192)
    .with_stream_window(2_048)
    .with_max_send_octets(16_384)
    .with_max_chunks(256)
    .with_max_items(512)
    .with_stream_update_threshold(256)
    .with_connection_update_threshold(512);

  let (mut client, mut server) = if reserved {
    (
      Streams::with_reserved(true, limits, Global).unwrap(),
      Streams::with_reserved(false, limits, Global).unwrap(),
    )
  } else {
    (
      Streams::new_in(true, limits, Global),
      Streams::new_in(false, limits, Global),
    )
  };

  let pl = peer_limits_for(
    limits.connection_window(),
    limits.stream_window(),
    8,
    8,
    None,
  );
  client.peer_limits(pl).unwrap();
  check_side(&client, seed, "client", "peer_limits");
  server.peer_limits(pl).unwrap();
  check_side(&server, seed, "server", "peer_limits");

  let mut c_data = SideData::new();
  let mut s_data = SideData::new();
  let max_payload = if cfg!(miri) { 180 } else { 520 };

  // 8 streams of EACH kind in BOTH directions (32 streams total; 48 unidirectional flows).
  for _ in 0..8 {
    let cb = client.open(StreamDir::Bidi).unwrap();
    check_side(&client, seed, "client", "open_bidi");
    let payload_c2s = gen_payload(&mut rng, cb, max_payload);
    let payload_s2c = gen_payload(
      &mut rng,
      StreamId::new(cb.get() ^ 0x80).unwrap(),
      max_payload,
    );
    c_data.to_send.insert(cb, (payload_c2s.clone(), 0, false));
    s_data.expected_recv.insert(cb, payload_c2s);
    s_data.to_send.insert(cb, (payload_s2c.clone(), 0, false));
    c_data.expected_recv.insert(cb, payload_s2c);

    let cu = client.open(StreamDir::Uni).unwrap();
    check_side(&client, seed, "client", "open_uni");
    let payload_cu = gen_payload(&mut rng, cu, max_payload);
    c_data.to_send.insert(cu, (payload_cu.clone(), 0, false));
    s_data.expected_recv.insert(cu, payload_cu);

    let sb = server.open(StreamDir::Bidi).unwrap();
    check_side(&server, seed, "server", "open_bidi");
    let payload_s2c_b = gen_payload(&mut rng, sb, max_payload);
    let payload_c2s_b = gen_payload(
      &mut rng,
      StreamId::new(sb.get() ^ 0x80).unwrap(),
      max_payload,
    );
    s_data.to_send.insert(sb, (payload_s2c_b.clone(), 0, false));
    c_data.expected_recv.insert(sb, payload_s2c_b);
    c_data.to_send.insert(sb, (payload_c2s_b.clone(), 0, false));
    s_data.expected_recv.insert(sb, payload_c2s_b);

    let su = server.open(StreamDir::Uni).unwrap();
    check_side(&server, seed, "server", "open_uni");
    let payload_su = gen_payload(&mut rng, su, max_payload);
    s_data.to_send.insert(su, (payload_su.clone(), 0, false));
    c_data.expected_recv.insert(su, payload_su);
  }

  let mut net: Vec<InFlightPkt> = Vec::new();
  let mut tick = 0u32;

  for _step in 0..800 {
    tick += 1;
    // Allow peer-opened bidi streams to start sending once opened.
    feed_sends(&mut client, &mut c_data, &mut rng, seed, "client");
    feed_sends(&mut server, &mut s_data, &mut rng, seed, "server");

    if tick < 400 {
      maybe_stop_or_reset(&mut client, &mut c_data, &mut rng, seed, "client");
      maybe_stop_or_reset(&mut server, &mut s_data, &mut rng, seed, "server");
    }

    // Emit packets from both sides with random packet sizes and loss/duplication/reordering.
    for from_client in [true, false] {
      let (who, st) = if from_client {
        ("client", &mut client)
      } else {
        ("server", &mut server)
      };
      if !st.has_control() && !st.has_waiting(Level::Data) && !st.has_new(Level::Data) {
        continue;
      }
      let pkt_cap = 260 + rng.usize(940);
      let mut buf = vec![0u8; pkt_cap];
      let mut items = Vec::new();
      let mut pos = st.write_control(&mut buf, |it| {
        items.push(it);
        true
      });
      check_side(st, seed, who, "write_control");
      pos += st.write_again(Level::Data, &mut buf[pos..], |it| {
        items.push(it);
        true
      });
      check_side(st, seed, who, "write_again");
      pos += st.write_new(Level::Data, &mut buf[pos..], |it| {
        items.push(it);
        true
      });
      check_side(st, seed, who, "write_new");
      if pos > 0 {
        buf.truncate(pos);
        // After step 500 turn off loss so every seed finishes swiftly.
        let drop = tick < 500 && rng.pct(15);
        let duplicate = !drop && rng.pct(12);
        let delay = 1 + (rng.usize(5) as u32);
        net.push(InFlightPkt {
          from_client,
          wire: buf,
          items,
          deliver_at: tick + delay,
          drop,
          duplicate,
        });
      }
    }

    // Deliver or drop due packets in out-of-order fashion.
    let mut i = 0;
    while i < net.len() {
      if net[i].deliver_at <= tick {
        let pkt = net.swap_remove(i);
        let (src_who, dst_who, src, dst, dst_data) = if pkt.from_client {
          ("client", "server", &mut client, &mut server, &mut s_data)
        } else {
          ("server", "client", &mut server, &mut client, &mut c_data)
        };
        if pkt.drop {
          for it in pkt.items {
            src.settle(it, Fate::Lost);
            check_side(src, seed, src_who, "settle_lost");
          }
        } else {
          deliver_with_make_room(dst, &pkt.wire, dst_data, &mut rng, seed, dst_who);
          if pkt.duplicate {
            deliver_with_make_room(dst, &pkt.wire, dst_data, &mut rng, seed, dst_who);
          }
          for it in pkt.items {
            src.settle(it, Fate::Acked);
            check_side(src, seed, src_who, "settle_acked");
          }
        }
      } else {
        i += 1;
      }
    }

    let allow_defer = tick < 450;
    drain_reads(
      &mut client,
      &mut c_data,
      &mut rng,
      allow_defer,
      seed,
      "client",
    );
    drain_reads(
      &mut server,
      &mut s_data,
      &mut rng,
      allow_defer,
      seed,
      "server",
    );
    drain_events(&mut client, &mut c_data, seed, "client");
    drain_events(&mut server, &mut s_data, seed, "server");

    let all_sent_done = |side: &SideData| {
      side
        .to_send
        .iter()
        .all(|(id, (_, _, fin))| *fin || side.send_aborted.contains(id))
    };
    let quiet = net.is_empty()
      && !client.has_control()
      && !server.has_control()
      && !client.has_waiting(Level::Data)
      && !server.has_waiting(Level::Data)
      && !client.has_new(Level::Data)
      && !server.has_new(Level::Data)
      && all_sent_done(&c_data)
      && all_sent_done(&s_data);
    release_done(&mut client, &mut c_data, &mut rng, quiet, seed, "client");
    release_done(&mut server, &mut s_data, &mut rng, quiet, seed, "server");

    if quiet && client.live_streams() == 0 && server.live_streams() == 0 {
      break;
    }
  }

  // Every octet arrived once and in its exact place on every non-aborted stream,
  // and any stopped/reset stream delivered an exact prefix of its source data.
  for (side_name, data, peer_data) in [("client", &c_data, &s_data), ("server", &s_data, &c_data)] {
    for (&sid, expected) in &data.expected_recv {
      if data.recv_aborted.contains(&sid) || peer_data.send_aborted.contains(&sid) {
        if let Some((got, _)) = data.received.get(&sid) {
          assert!(
            expected.starts_with(got),
            "seed {seed}: {side_name} aborted stream {sid} delivered non-prefix"
          );
        }
        continue;
      }
      let (got, saw_end) = data
        .received
        .get(&sid)
        .unwrap_or_else(|| panic!("seed {seed}: {side_name} never received stream {sid}"));
      assert!(
        *saw_end,
        "seed {seed}: {side_name} stream {sid} missing end"
      );
      assert_eq!(
        got, expected,
        "seed {seed}: {side_name} stream {sid} data mismatch"
      );
    }
  }

  // Zero resources left taken on either side.
  for (name, st) in [("client", &client), ("server", &server)] {
    check_side(st, seed, name, "end");
    assert_eq!(st.live_chunks(), 0, "seed {seed}: {name} leaked chunks");
    assert_eq!(st.live_data_items(), 0, "seed {seed}: {name} leaked items");
    assert_eq!(st.live_blocks(), 0, "seed {seed}: {name} leaked blocks");
    assert_eq!(st.live_rows(), 0, "seed {seed}: {name} leaked rows");
    assert_eq!(st.live_streams(), 0, "seed {seed}: {name} leaked streams");
  }
}

#[test]
fn stop_with_gap_passes_check() {
  let limits = Limits::new()
    .with_max_peer_bidi_streams(2)
    .with_connection_window(16_384)
    .with_stream_window(8_192);
  let mut st: Streams<Vec<u8>, Global> = Streams::new_in(false, limits, Global);
  let sid = StreamId::new(0).unwrap();
  let mut needed = Needed::default();
  st.make_room(&mut needed, sid, 100, 50).unwrap();
  let gap_frame = StreamFrame::new(sid.get(), 100, &[0x7au8; 50], false).unwrap();
  st.receive(&gap_frame, |_| 0).unwrap();
  check_side(&st, 0, "server", "gap_receive");

  // Stopping a stream with an unread gap advances `read` to `highest` while
  // `ready` stays at 0; `check()` must accept this valid stopped state.
  assert!(st.stop(sid, 7));
  check_side(&st, 0, "server", "stop_with_gap");
}

#[test]
fn a_pair_ten_thousand_seeds() {
  let seeds = if cfg!(miri) { 4 } else { 10_000 };
  for seed in 0..seeds {
    run_pair_seed(seed, false);
  }
}

#[test]
fn a_pair_with_reserved_hundred_seeds() {
  let seeds = if cfg!(miri) { 2 } else { 100 };
  for seed in 0..seeds {
    run_pair_seed(100_000 + seed, true);
  }
}
