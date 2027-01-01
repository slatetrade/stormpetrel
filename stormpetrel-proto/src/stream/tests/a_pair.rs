use std::{
  alloc::Global,
  collections::{BTreeMap, BTreeSet},
  vec,
  vec::Vec,
};

use crate::{
  frame::{Frame, StreamDir, decode_payload},
  limits::Limits,
  recovery::Fate,
  stream::{
    Needed, Streams,
    types::{Item, Level, StreamId},
  },
};

use super::{Rng, peer_limits_for};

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
  expected_recv: BTreeMap<StreamId, Vec<u8>>,
  released: BTreeSet<StreamId>,
}

impl SideData {
  fn new() -> Self {
    Self {
      to_send: BTreeMap::new(),
      received: BTreeMap::new(),
      expected_recv: BTreeMap::new(),
      released: BTreeSet::new(),
    }
  }
}

fn release_done(
  st: &mut Streams<Vec<u8>, Global>,
  side: &mut SideData,
  rng: &mut Rng,
  force_all: bool,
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
    let send_done = side.to_send.get(&id).is_none_or(|(_, _, fin)| *fin);
    let recv_done = !side.expected_recv.contains_key(&id)
      || side.received.get(&id).is_some_and(|(_, saw_end)| *saw_end);
    if send_done && recv_done && (force_all || rng.pct(50)) {
      let _ = st.release(id);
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
          .make_room_peer_stream(StreamId::new(rf.stream_id()).unwrap())
          .unwrap();
      }
      Frame::StopSending(ss) => {
        dst
          .make_room_peer_stream(StreamId::new(ss.stream_id()).unwrap())
          .unwrap();
      }
      Frame::MaxStreamData(msd) => {
        dst
          .make_room_peer_stream(StreamId::new(msd.stream_id()).unwrap())
          .unwrap();
      }
      Frame::StreamDataBlocked(sdb) => {
        dst
          .make_room_peer_stream(StreamId::new(sdb.stream_id()).unwrap())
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
            if take == p.octets.len() && p.end {
              assert!(!entry.1, "stream {} end delivered twice", p.stream);
              entry.1 = true;
            }
            take
          })
          .expect("valid peer STREAM");
      }
      Frame::MaxData(md) => dst.handle_max_data(&md),
      Frame::MaxStreamData(msd) => dst.handle_max_stream_data(&msd).unwrap(),
      Frame::MaxStreams(ms) => dst.handle_max_streams(&ms),
      Frame::ResetStream(rf) => dst.handle_reset_stream(&rf).unwrap(),
      Frame::StopSending(ss) => dst.handle_stop_sending(&ss).unwrap(),
      Frame::DataBlocked(db) => dst.handle_data_blocked(&db),
      Frame::StreamDataBlocked(sdb) => dst.handle_stream_data_blocked(&sdb).unwrap(),
      Frame::StreamsBlocked(sb) => dst.handle_streams_blocked(&sb),
      _ => {}
    }
  }
}

fn drain_reads(dst: &mut Streams<Vec<u8>, Global>, side: &mut SideData, rng: &mut Rng) {
  let ids: Vec<StreamId> = side.expected_recv.keys().copied().collect();
  for id in ids {
    while let Some(piece) = dst.read(id) {
      let plen = piece.octets.len();
      let pend = piece.end;
      if plen == 0 && pend {
        let entry = side
          .received
          .entry(id)
          .or_insert_with(|| (Vec::new(), false));
        assert!(!entry.1, "stream {id} empty end delivered twice");
        entry.1 = true;
        let _ = dst.consume(id, 0);
        break;
      }
      let take = if plen > 1 && rng.pct(40) {
        1 + rng.usize(plen - 1)
      } else {
        plen
      };
      let entry = side
        .received
        .entry(id)
        .or_insert_with(|| (Vec::new(), false));
      entry.0.extend_from_slice(&piece.octets[..take]);
      if take == plen && pend {
        assert!(!entry.1, "stream {id} end delivered twice via read");
        entry.1 = true;
      }
      assert_eq!(dst.consume(id, take), take);
      if take < plen {
        break;
      }
    }
  }
}

fn feed_sends(st: &mut Streams<Vec<u8>, Global>, side: &mut SideData, rng: &mut Rng) {
  let ids: Vec<StreamId> = side.to_send.keys().copied().collect();
  for id in ids {
    let Some((data, cursor, fin_done)) = side.to_send.get_mut(&id) else {
      continue;
    };
    if *fin_done {
      continue;
    }
    if *cursor < data.len() {
      let room = st.send_room(id).octets() as usize;
      if room > 0 {
        let rem = data.len() - *cursor;
        let piece_cap = 1 + rng.usize(512);
        let take = rem.min(room).min(piece_cap);
        let chunk = data[*cursor..*cursor + take].to_vec();
        if st.send(id, chunk).is_ok() {
          *cursor += take;
        }
      }
    }
    if *cursor == data.len() && !*fin_done && st.finish(id).is_ok() {
      *fin_done = true;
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
  server.peer_limits(pl).unwrap();

  let mut c_data = SideData::new();
  let mut s_data = SideData::new();
  let max_payload = if cfg!(miri) { 180 } else { 520 };

  // 8 streams of EACH kind in BOTH directions (32 streams total; 48 unidirectional flows!).
  for _ in 0..8 {
    let cb = client.open(StreamDir::Bidi).unwrap();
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
    let payload_cu = gen_payload(&mut rng, cu, max_payload);
    c_data.to_send.insert(cu, (payload_cu.clone(), 0, false));
    s_data.expected_recv.insert(cu, payload_cu);

    let sb = server.open(StreamDir::Bidi).unwrap();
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
    let payload_su = gen_payload(&mut rng, su, max_payload);
    s_data.to_send.insert(su, (payload_su.clone(), 0, false));
    c_data.expected_recv.insert(su, payload_su);
  }

  let mut net: Vec<InFlightPkt> = Vec::new();
  let mut tick = 0u32;

  for _step in 0..800 {
    tick += 1;
    // Allow peer-opened bidi streams to start sending once opened.
    feed_sends(&mut client, &mut c_data, &mut rng);
    feed_sends(&mut server, &mut s_data, &mut rng);

    // Emit packets from both sides with random packet sizes and loss/duplication/reordering.
    for from_client in [true, false] {
      let st = if from_client {
        &mut client
      } else {
        &mut server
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
      pos += st.write_again(Level::Data, &mut buf[pos..], |it| {
        items.push(it);
        true
      });
      pos += st.write_new(Level::Data, &mut buf[pos..], |it| {
        items.push(it);
        true
      });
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
        let (src, dst, dst_data) = if pkt.from_client {
          (&mut client, &mut server, &mut s_data)
        } else {
          (&mut server, &mut client, &mut c_data)
        };
        if pkt.drop {
          for it in pkt.items {
            src.settle(it, Fate::Lost);
          }
        } else {
          deliver_with_make_room(dst, &pkt.wire, dst_data, &mut rng);
          if pkt.duplicate {
            deliver_with_make_room(dst, &pkt.wire, dst_data, &mut rng);
          }
          for it in pkt.items {
            src.settle(it, Fate::Acked);
          }
        }
      } else {
        i += 1;
      }
    }

    drain_reads(&mut client, &mut c_data, &mut rng);
    drain_reads(&mut server, &mut s_data, &mut rng);
    while let Some(ev) = client.poll_event() {
      let _ = ev;
    }
    while let Some(ev) = server.poll_event() {
      let _ = ev;
    }
    let quiet = net.is_empty()
      && c_data.to_send.values().all(|(_, _, fin)| *fin)
      && s_data.to_send.values().all(|(_, _, fin)| *fin);
    release_done(&mut client, &mut c_data, &mut rng, quiet);
    release_done(&mut server, &mut s_data, &mut rng, quiet);

    if quiet && client.live_streams() == 0 && server.live_streams() == 0 {
      break;
    }
  }

  // Every octet arrived once and in its exact place on BOTH sides!
  for (side_name, data) in [("client", &c_data), ("server", &s_data)] {
    for (&sid, expected) in &data.expected_recv {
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

  // Zero resources left taken on either side!
  for (name, st) in [("client", &client), ("server", &server)] {
    assert_eq!(st.live_chunks(), 0, "seed {seed}: {name} leaked chunks");
    assert_eq!(st.live_data_items(), 0, "seed {seed}: {name} leaked items");
    assert_eq!(st.live_blocks(), 0, "seed {seed}: {name} leaked blocks");
    assert_eq!(st.live_rows(), 0, "seed {seed}: {name} leaked rows");
    assert_eq!(st.live_streams(), 0, "seed {seed}: {name} leaked streams");
  }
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
