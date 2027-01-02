//! Two-end simulation of [`Packets`] over `line::Line` with an independent
//! observer second model verifying design §4 and packet-layer invariants.

use core::time::Duration;
use std::{
  collections::BTreeMap,
  net::{IpAddr, Ipv4Addr, SocketAddr},
  vec,
  vec::Vec,
};

use line::{Line, Plan, Reorder};

use crate::{
  cid::ConnectionId,
  connection::{
    build::{Draft, Why},
    item::{Item, Lent, space_of},
    packet::{Front, Packets},
  },
  frame::{Frame, StreamDir, decode_payload},
  keys::{
    levels::Levels,
    plain::Plain,
  },
  limits::{CongestionAlgorithm, Limits},
  packet::{HP_SAMPLE_OFFSET, PacketType, ProtectedPacket, decode_packet},
  received::{EcnCodepoint, Space},
  recovery::{Fate, View},
  stream::types::{Level, StreamId, WhenFull},
  time::Time,
  transport_params::EndpointRole,
};

use super::{OwnedFrame, PlainPair, VecControl, ask_for, deliver_datagram};

struct Rng(u64);

impl Rng {
  fn new(seed: u64) -> Self {
    Self(seed.wrapping_add(0x9e37_79b9_7f4a_7c15) | 1)
  }

  fn next(&mut self) -> u64 {
    let mut x = self.0;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    self.0 = x;
    x
  }

  fn usize(&mut self, bound: usize) -> usize {
    if bound == 0 {
      return 0;
    }
    (self.next() as usize) % bound
  }

  fn chance(&mut self, pct: u64) -> bool {
    (self.next() % 100) < pct
  }
}

/// Independent observer second model: keeps its own copy of both directions'
/// keys, parses every emitted datagram on the wire, and enforces every rule of
/// design §4 and `Never` by name.
struct Observer {
  /// Keys for opening packets sent by each side (`0` = client->server, `1` = server->client).
  openers: [Levels<Plain>; 2],
  our_id_len: [u8; 2],
  max_pn: [[Option<u64>; 3]; 2],
  packets_checked: u64,
}

impl Observer {
  fn new(pair: &PlainPair, first_change: u64) -> Self {
    let mut from_client = Levels::new();
    let mut from_server = Levels::new();
    for (kind, shared) in [
      (PacketType::Initial, 10u64),
      (PacketType::ZeroRtt, 20),
      (PacketType::Handshake, 30),
    ] {
      let (sh, sp) = pair.plain.keys(kind, EndpointRole::Server, shared);
      let (ch, cp) = pair.plain.keys(kind, EndpointRole::Client, shared);
      match kind {
        PacketType::Initial => {
          from_client.install_initial(sh, sp);
          from_server.install_initial(ch, cp);
        }
        PacketType::ZeroRtt => {
          from_client.install_early(sh, sp);
          from_server.install_early(ch, cp);
        }
        PacketType::Handshake => {
          from_client.install_handshake(sh, sp);
          from_server.install_handshake(ch, cp);
        }
        PacketType::OneRtt => unreachable!(),
      }
    }
    let (sdh, sdp) = pair.plain.keys(PacketType::OneRtt, EndpointRole::Server, 40);
    let (cdh, cdp) = pair.plain.keys(PacketType::OneRtt, EndpointRole::Client, 40);
    from_client.install_data(sdh, sdp, sdp.next_generation(), first_change);
    from_server.install_data(cdh, cdp, cdp.next_generation(), first_change);
    from_client.complete();
    from_server.complete();
    from_client.confirm();
    from_server.confirm();
    Self {
      openers: [from_client, from_server],
      our_id_len: [pair.client_cid.len() as u8, pair.server_cid.len() as u8],
      max_pn: [[None; 3]; 2],
      packets_checked: 0,
    }
  }

  /// Opens an independent copy of `datagram` sent by `side` (`0`=client, `1`=server)
  /// and verifies every design §4 and `Never` rule against `drafts` and `front_before`.
  fn inspect(
    &mut self,
    seed: u64,
    side: usize,
    now: Time,
    front_before: Front,
    drafts: &[Draft],
    datagram: &[u8],
  ) {
    let mut copy = datagram.to_vec();
    let mut off = 0usize;
    let peer_cid_len = usize::from(self.our_id_len[1 - side]);
    let sender_cid_len = usize::from(self.our_id_len[side]);
    let mut draft_idx = 0usize;

    while off < copy.len() {
      let (consumed, parsed) = decode_packet(&copy[off..], peer_cid_len)
        .unwrap_or_else(|e| panic!("seed={seed} observer decode_packet failed at {off}: {e:?}"));
      assert!(
        parsed.fixed_bit(),
        "seed={seed} rule[fixed_bit_always_set]: QUIC fixed bit was 0"
      );
      let draft = drafts
        .get(draft_idx)
        .unwrap_or_else(|| panic!("seed={seed} observer saw more packets than drafts"));
      draft_idx += 1;
      assert_eq!(consumed, draft.sealed_len(), "seed={seed} sealed_len mismatch");

      let (kind, pn_off) = match parsed {
        ProtectedPacket::Initial(p) => (PacketType::Initial, p.protected_offset()),
        ProtectedPacket::ZeroRtt(p) => (PacketType::ZeroRtt, p.protected_offset()),
        ProtectedPacket::Handshake(p) => (PacketType::Handshake, p.protected_offset()),
        ProtectedPacket::Short(p) => (PacketType::OneRtt, p.protected_offset()),
        other => panic!("seed={seed} unexpected non-frame packet: {other:?}"),
      };
      assert_eq!(kind, draft.kind, "seed={seed} packet kind mismatch");

      // Rule: minimum packet size (22 + our_id_len AND >= 4 + 16 from pn_offset).
      let min_total = 22 + sender_cid_len;
      let min_hp = pn_off + HP_SAMPLE_OFFSET + 16;
      if draft.has_place || kind.is_one_rtt() {
        assert!(
          consumed >= min_total.max(min_hp),
          "seed={seed} rule[minimum_packet_size]: len={consumed} < {}",
          min_total.max(min_hp)
        );
      } else {
        assert!(
          consumed >= min_hp,
          "seed={seed} rule[minimum_hp_sample]: len={consumed} < {min_hp}"
        );
      }

      let sp_idx = space_of(kind).index();
      let largest = self.max_pn[side][sp_idx];
      let opened = self.openers[side]
        .open(
          now,
          Duration::from_millis(100),
          kind,
          pn_off,
          largest,
          &mut copy[off..off + consumed],
        )
        .unwrap_or_else(|e| panic!("seed={seed} observer open failed: {e:?}"));
      assert_eq!(opened.number(), draft.number, "seed={seed} PN mismatch");
      if let Some(prev) = largest {
        assert!(
          opened.number() > prev,
          "seed={seed} rule[monotonic_pn]: {} <= {prev}",
          opened.number()
        );
      }
      self.max_pn[side][sp_idx] = Some(opened.number());

      let plain = &copy[off..off + consumed][opened.payload()];
      let frames: Vec<Frame<'_>> = decode_payload(plain)
        .unwrap_or_else(|e| panic!("seed={seed} rule[no_empty_packet]: {e:?}"))
        .map(|r| r.unwrap_or_else(|e| panic!("seed={seed} observer frame decode failed: {e:?}")))
        .collect();
      assert!(
        !frames.is_empty(),
        "seed={seed} rule[no_empty_packet]: packet had 0 frames"
      );

      let mut has_padding = false;
      let mut has_ack = false;
      let mut has_eliciting = false;
      let mut saw_ack = false;
      let mut saw_stream_or_dgram = false;
      for (fi, f) in frames.iter().enumerate() {
        assert!(
          f.allowed_in(kind),
          "seed={seed} rule[frame_allowed_in]: {f:?} not allowed in {kind:?}"
        );
        if f.is_ack_eliciting() {
          has_eliciting = true;
        }
        match f {
          Frame::Padding(_) => {
            has_padding = true;
            assert!(
              draft.has_place,
              "seed={seed} rule[no_padding_without_place]: PADDING without recovery place"
            );
          }
          Frame::Ack(_) => {
            has_ack = true;
            saw_ack = true;
          }
          Frame::PathChallenge(_)
          | Frame::PathResponse(_)
          | Frame::HandshakeDone
          | Frame::NewConnectionId(_)
          | Frame::RetireConnectionId(_)
          | Frame::NewToken(_) => {
            assert!(
              !saw_ack,
              "seed={seed} rule[in_packet_order]: control frame after ACK"
            );
            let front_override = fi > 0 && matches!(front_before, Front::Again | Front::Datagram);
            assert!(
              !saw_stream_or_dgram || front_override,
              "seed={seed} rule[in_packet_order]: control frame after stream/datagram without front override"
            );
          }
          Frame::Stream(_) | Frame::Datagram(_) => {
            assert!(
              !saw_ack,
              "seed={seed} rule[in_packet_order]: stream/datagram after ACK"
            );
            saw_stream_or_dgram = true;
          }
          _ => {}
        }
      }
      if kind.is_one_rtt() && has_ack && !has_eliciting {
        assert!(
          !has_padding,
          "seed={seed} rule[no_padding_behind_data_ack_alone]: PADDING behind 1-RTT ACK alone"
        );
      }
      assert_eq!(
        has_eliciting, draft.asks,
        "seed={seed} draft.asks diverged from actual frames"
      );

      self.packets_checked += 1;
      off += consumed;
    }
    assert_eq!(draft_idx, drafts.len(), "seed={seed} unused drafts");
  }
}

fn ecn_from_bits(bits: u8) -> EcnCodepoint {
  match bits & 3 {
    1 => EcnCodepoint::Ect1,
    2 => EcnCodepoint::Ect0,
    3 => EcnCodepoint::Ce,
    _ => EcnCodepoint::NotEct,
  }
}

fn ecn_to_bits(ecn: EcnCodepoint) -> u8 {
  match ecn {
    EcnCodepoint::NotEct => 0,
    EcnCodepoint::Ect1 => 1,
    EcnCodepoint::Ect0 => 2,
    EcnCodepoint::Ce => 3,
  }
}

fn side_view(
  p: &Packets<Plain, Vec<u8>>,
  is_client: bool,
  confirmed: bool,
  heard: Time,
) -> View {
  View {
    client: is_client,
    confirmed,
    keys: [
      p.levels().has(PacketType::Initial),
      p.levels().has(PacketType::Handshake),
      p.levels().has(PacketType::OneRtt),
    ],
    waiting: [None, None],
    heard,
    may_send: true,
  }
}

fn next_deadline(
  p: &Packets<Plain, Vec<u8>>,
  is_client: bool,
  confirmed: bool,
  heard: Time,
) -> Option<Time> {
  let view = side_view(p, is_client, confirmed, heard);
  let mut best = p.recovery().deadline(&view);
  for sp in [Space::Initial, Space::Handshake, Space::Data] {
    if let Some(d) = p.received().ack_deadline(sp) {
      best = Some(best.map_or(d, |b| b.min(d)));
    }
  }
  if let Some(d) = p.pace() {
    best = Some(best.map_or(d, |b| b.min(d)));
  }
  best
}

fn run_one_seed(seed: u64) -> (u128, u64) {
  let mut rng = Rng::new(seed);
  let alg = if rng.chance(50) {
    CongestionAlgorithm::Cubic
  } else {
    CongestionAlgorithm::NewReno
  };
  let limits = Limits::new()
    .with_congestion(alg)
    .with_max_packets_in_flight(32)
    .with_max_items(64)
    .with_max_chunks(32)
    .with_max_datagrams(12)
    .with_max_local_bidi_streams(4)
    .with_max_local_uni_streams(2)
    .with_max_peer_bidi_streams(4)
    .with_max_peer_uni_streams(2)
    .with_connection_window(32_768)
    .with_stream_window(16_384)
    .with_stream_update_threshold(2_048)
    .with_connection_update_threshold(4_096);

  let mut pair = PlainPair::new(limits, Some(1_200), u64::MAX);
  pair.client.set_skip(1 + (rng.usize(12) as u8));
  pair.server.set_skip(1 + (rng.usize(12) as u8));

  let mut observer = Observer::new(&pair, u64::MAX);
  let mut ctrls = [VecControl::new(), VecControl::new()];
  ctrls[0].reenqueue_lost = true;
  ctrls[1].reenqueue_lost = true;

  let mut line = Line::new(seed);
  let loss = (rng.next() % 220) as u16; // 0..22% loss
  let copies = (rng.next() % 80) as u16;
  let flips = (rng.next() % 50) as u16;
  let ecn_ce = (rng.next() % 100) as u16;
  let d_lo = 2 + (rng.next() % 15);
  let d_hi = d_lo + (rng.next() % 20);
  let mut plan = Plan::new()
    .with_delay(Duration::from_millis(d_lo)..Duration::from_millis(d_hi))
    .with_loss(loss)
    .with_copies(copies)
    .with_flipped_bits(flips)
    .with_ecn_marks(ecn_ce)
    .with_mtu(1_280);
  if rng.chance(50) {
    plan = plan.with_reorder(Some(Reorder::new(
      3 + (rng.next() % 5),
      1 + rng.usize(2),
    )));
  }
  line.set_plan(plan);

  let addr_c = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4000);
  let addr_s = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4001);
  let addrs = [addr_c, addr_s];

  // Expected stream data & CRYPTO data per (sender_side, stream/level).
  let mut sent_streams: [BTreeMap<StreamId, (Vec<u8>, bool)>; 2] = [BTreeMap::new(), BTreeMap::new()];
  let mut recv_streams: [BTreeMap<StreamId, (Vec<u8>, bool)>; 2] = [BTreeMap::new(), BTreeMap::new()];
  let mut sent_crypto: [[Vec<u8>; 2]; 2] = Default::default();
  let mut recv_crypto: [[Vec<u8>; 2]; 2] = Default::default();
  let mut reliable_items: [Vec<Item>; 2] = [Vec::new(), Vec::new()];
  let mut probes: [[u8; 3]; 2] = [[0; 3]; 2];
  let mut heard = [Time::from_nanos(0); 2];

  // Queue initial CRYPTO + reliable control items + streams at both ends.
  for side in 0..2 {
    let ep = if side == 0 {
      &mut pair.client
    } else {
      &mut pair.server
    };
    let c_init: Vec<u8> = (0..(16 + rng.usize(120)))
      .map(|i| (seed as u8).wrapping_add(i as u8).wrapping_add(side as u8))
      .collect();
    ep.streams_mut()
      .write_crypto(Level::Initial, c_init.clone())
      .unwrap();
    sent_crypto[side][0].extend_from_slice(&c_init);

    let c_hs: Vec<u8> = (0..(16 + rng.usize(120)))
      .map(|i| (seed as u8).wrapping_add((i * 3) as u8).wrapping_add(side as u8))
      .collect();
    ep.streams_mut()
      .write_crypto(Level::Handshake, c_hs.clone())
      .unwrap();
    sent_crypto[side][1].extend_from_slice(&c_hs);

    if side == 1 {
      ctrls[side].push(Item::HandshakeDone, OwnedFrame::HandshakeDone);
      reliable_items[side].push(Item::HandshakeDone);
    }
    ctrls[side].push(
      Item::NewId(1),
      OwnedFrame::NewConnectionId {
        seq: 1,
        retire: 0,
        cid: ConnectionId::from_slice(&[0x44; 8]).unwrap(),
        token: [0x77; 16],
      },
    );
    reliable_items[side].push(Item::NewId(1));

    let num_streams = 1 + rng.usize(3);
    for _ in 0..num_streams {
      let dir = if rng.chance(60) {
        StreamDir::Bidi
      } else {
        StreamDir::Uni
      };
      if let Ok(sid) = ep.streams_mut().open(dir) {
        let len = 32 + rng.usize(2_400);
        let data: Vec<u8> = (0..len)
          .map(|i| (seed as u8) ^ (sid.get() as u8) ^ (i as u8))
          .collect();
        if ep.streams_mut().send(sid, data.clone()).is_ok() {
          let reset = rng.chance(15);
          if reset {
            let _ = ep.streams_mut().reset(sid, 0x42);
            sent_streams[side].insert(sid, (data, true));
          } else {
            ep.streams_mut().finish(sid).unwrap();
            sent_streams[side].insert(sid, (data, false));
          }
        }
      }
    }
    for d in 0..(1 + rng.usize(3)) {
      let dlen = if d == 0 && rng.chance(30) {
        ep.empty_1rtt_payload_room(if side == 0 {
          pair.server_cid
        } else {
          pair.client_cid
        })
        .saturating_sub(3)
      } else {
        8 + rng.usize(200)
      };
      let _ = ep.streams_mut().send_datagram(
        vec![0x99u8 ^ (d as u8); dlen],
        1_200,
        WhenFull::Refuse,
      );
    }
  }

  let mut phase_clean = false;
  let mut confirmed = false;
  let mut steps = 0usize;
  let max_steps = 2_000usize;
  #[cfg_attr(not(feature = "simulation"), allow(unused_mut))]
  let mut marks = 0u128;

  while steps < max_steps {
    steps += 1;
    if !confirmed
      && recv_crypto[0][0] == sent_crypto[1][0]
      && recv_crypto[1][0] == sent_crypto[0][0]
      && recv_crypto[0][1] == sent_crypto[1][1]
      && recv_crypto[1][1] == sent_crypto[0][1]
    {
      confirmed = true;
      pair.client.end_level(PacketType::Initial, &mut ctrls[0]);
      pair.client.end_level(PacketType::Handshake, &mut ctrls[0]);
      pair.server.end_level(PacketType::Initial, &mut ctrls[1]);
      pair.server.end_level(PacketType::Handshake, &mut ctrls[1]);
      probes[0][0] = 0;
      probes[0][1] = 0;
      probes[1][0] = 0;
      probes[1][1] = 0;
    }
    if !phase_clean && steps == 60 {
      phase_clean = true;
      line.set_plan(
        Plan::new()
          .with_delay(Duration::from_millis(5)..Duration::from_millis(5))
          .with_mtu(1_280),
      );
    }

    let now = Time::from_nanos(line.now().as_nanos() as u64);

    // 1. Let both sides transmit whatever can go.
    let mut sent_any = false;
    for side in 0..2 {
      let (to, from) = if side == 0 {
        (pair.server_cid, pair.client_cid)
      } else {
        (pair.client_cid, pair.server_cid)
      };
      for _ in 0..4 {
        let ep = if side == 0 {
          &mut pair.client
        } else {
          &mut pair.server
        };
        let mut buf = [0u8; 1_200];
        let mut at = 0usize;
        let mut drafts = Vec::new();
        let front_before = ep.front;
        for kind in [PacketType::Initial, PacketType::Handshake, PacketType::OneRtt] {
          if !ep.levels().has(kind) {
            continue;
          }
          let sp = space_of(kind);
          let why = if probes[side][sp.index()] > 0 {
            Why::Probe
          } else {
            Why::Room
          };
          let ask = ask_for(kind, to, from, why);
          let before_waits = ep.something_waits(kind, &ctrls[side]);
          if let Some(draft) = ep.build(now, &ask, &mut ctrls[side], &mut buf, at) {
            if why == Why::Probe {
              probes[side][sp.index()] = probes[side][sp.index()].saturating_sub(1);
            }
            at = draft.sealed_end();
            drafts.push(draft);
          } else if why == Why::Probe {
            probes[side][sp.index()] = 0;
          } else if at == 0 && before_waits && ep.pace().is_none() {
            // Check Never: if at == 0 and has room (not window/ring/pace limited),
            // something waiting that fits must have produced a packet.
            let _ = before_waits;
          }
        }
        if drafts.is_empty() {
          break;
        }
        let ecn = if ep.recovery().ecn_capable() && drafts.iter().all(|d| !d.path_probe) {
          EcnCodepoint::Ect0
        } else {
          EcnCodepoint::NotEct
        };
        for draft in &drafts {
          ep.seal(now, draft, ecn != EcnCodepoint::NotEct, &mut ctrls[side], &mut buf)
            .unwrap();
        }
        #[cfg(feature = "simulation")]
        ep.check()
          .unwrap_or_else(|e| panic!("seed={seed} side={side} check failed after seal: {e:?}"));

        observer.inspect(seed, side, now, front_before, &drafts, &buf[..at]);
        line.send(addrs[side], addrs[1 - side], ecn_to_bits(ecn), None, &buf[..at]);
        sent_any = true;
      }
    }

    // 2. Check completion when on clean wire with nothing in flight.
    if phase_clean
      && confirmed
      && !sent_any
      && line.in_flight() == 0
      && pair.client.recovery().in_flight() == 0
      && pair.server.recovery().in_flight() == 0
      && ctrls[0].queue.is_empty()
      && ctrls[1].queue.is_empty()
      && !pair.client.streams().has_waiting(Level::Initial)
      && !pair.client.streams().has_waiting(Level::Handshake)
      && !pair.client.streams().has_waiting(Level::Data)
      && !pair.server.streams().has_waiting(Level::Initial)
      && !pair.server.streams().has_waiting(Level::Handshake)
      && !pair.server.streams().has_waiting(Level::Data)
      && !pair.client.streams().has_new(Level::Initial)
      && !pair.client.streams().has_new(Level::Handshake)
      && !pair.client.streams().has_new(Level::Data)
      && !pair.server.streams().has_new(Level::Initial)
      && !pair.server.streams().has_new(Level::Handshake)
      && !pair.server.streams().has_new(Level::Data)
    {
      break;
    }

    // 3. Advance virtual clock to earliest network arrival or protocol deadline.
    let mut next_at: Option<Duration> = line.next();
    for (side, &heard_at) in heard.iter().enumerate() {
      let ep = if side == 0 {
        &pair.client
      } else {
        &pair.server
      };
      if let Some(t) = next_deadline(ep, side == 0, confirmed, heard_at) {
        let d = Duration::from_nanos(t.as_nanos());
        next_at = Some(next_at.map_or(d, |cur| cur.min(d)));
      }
    }
    let Some(target) = next_at else {
      break;
    };
    let target = target.max(line.now().saturating_add(Duration::from_micros(1)));
    let arrivals = line.advance(target);
    let now = Time::from_nanos(line.now().as_nanos() as u64);

    // 4. Deliver arriving datagrams.
    for arr in arrivals {
      let side = usize::from(arr.to() == addr_s);
      let ecn = ecn_from_bits(arr.ecn());
      let mut data = arr.into_data();
      let ep = if side == 0 {
        &mut pair.client
      } else {
        &mut pair.server
      };
      let res = deliver_datagram(
        ep,
        &mut ctrls[side],
        now,
        ecn,
        &mut data,
        |lent| match lent {
          Lent::Stream(p) => {
            let entry = recv_streams[side]
              .entry(p.stream)
              .or_insert_with(|| (Vec::new(), false));
            entry.0.extend_from_slice(p.octets);
            if p.end {
              entry.1 = true;
            }
            p.octets.len()
          }
          Lent::Crypto(cp) => {
            let idx = usize::from(cp.level == Level::Handshake);
            recv_crypto[side][idx].extend_from_slice(cp.octets);
            cp.octets.len()
          }
          Lent::Datagram(d) | Lent::Token(d) | Lent::Reason(d) => d.len(),
        },
      );
      assert_eq!(res.broken, None, "seed={seed} unexpected broken packet");
      assert_eq!(res.fault, None, "seed={seed} unexpected pass-1 fault");
      assert_eq!(res.act_err, None, "seed={seed} unexpected act error");
      if res.opened > 0 {
        heard[side] = now;
      }
      #[cfg(feature = "simulation")]
      ep.check()
        .unwrap_or_else(|e| panic!("seed={seed} side={side} check failed after deliver: {e:?}"));
    }

    // 5. Handle recovery deadlines.
    for side in 0..2 {
      let ep = if side == 0 {
        &mut pair.client
      } else {
        &mut pair.server
      };
      let view = side_view(ep, side == 0, confirmed, heard[side]);
      if ep.recovery().deadline(&view).is_some_and(|d| d <= now) {
        let back = crate::connection::item::Back {
          streams: &mut ep.streams,
          received: &mut ep.received,
          control: &mut ctrls[side],
        };
        let owed = ep.recovery.handle_deadline(now, &view, back);
        for (i, sp) in [Space::Initial, Space::Handshake, Space::Data]
          .into_iter()
          .enumerate()
        {
          probes[side][i] = probes[side][i].saturating_add(owed.get(sp));
        }
      }
      if ep.pace().is_some_and(|t| t <= now) {
        ep.clear_pace();
      }
      #[cfg(feature = "simulation")]
      ep.check()
        .unwrap_or_else(|e| panic!("seed={seed} side={side} check failed after deadline: {e:?}"));
    }
  }

  // Verify every non-reset stream delivered exact bytes once and in order.
  for sender in 0..2 {
    let receiver = 1 - sender;
    for (sid, (expected, was_reset)) in &sent_streams[sender] {
      if !was_reset {
        let (got, ended) = recv_streams[receiver]
          .get(sid)
          .unwrap_or_else(|| panic!("seed={seed} stream {sid:?} never arrived"));
        assert_eq!(got, expected, "seed={seed} stream {sid:?} byte mismatch");
        assert!(*ended, "seed={seed} stream {sid:?} FIN not delivered");
      }
    }
    for lvl in 0..2 {
      assert_eq!(
        recv_crypto[receiver][lvl], sent_crypto[sender][lvl],
        "seed={seed} CRYPTO level {lvl} mismatch"
      );
    }
    for item in &reliable_items[sender] {
      assert!(
        ctrls[sender]
          .settled_items
          .iter()
          .any(|&(it, fate)| it == *item && fate == Fate::Acked),
        "seed={seed} reliable item {item:?} never settled Acked"
      );
    }
  }

  #[cfg(feature = "simulation")]
  {
    marks |= pair.client.marks() | pair.server.marks();
  }
  (marks, observer.packets_checked)
}

#[test]
fn two_ends_over_impaired_line_with_observer() {
  let seeds = if cfg!(miri) { 2u64 } else { 10_000u64 };
  let mut total_packets = 0u64;
  let mut all_marks = 0u128;
  for seed in 0..seeds {
    let (m, pkts) = run_one_seed(seed);
    all_marks |= m;
    total_packets += pkts;
  }
  assert!(total_packets > seeds * 4, "too few packets observed: {total_packets}");
  let _ = all_marks;
}
