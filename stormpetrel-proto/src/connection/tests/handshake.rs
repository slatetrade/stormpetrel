use core::{
  net::{IpAddr, Ipv4Addr, SocketAddr},
  time::Duration,
};
use std::{alloc::Global, vec, vec::Vec};

use crate::{
  AckRange, CongestionAlgorithm, ConnectionId, EncodedPacketNumber, EndpointRole, Frame,
  InitialHeader, KeyLimits, Limits, LongHeader, LongHeaderKind, NewConnectionIdFrame,
  NewTokenFrame, PacketNumberLen, PacketType, PreferredAddress, ShortHeader, StreamDir,
  StreamFrame, TransportError, TransportParameters, VERSION_1, VersionNegotiationHeader,
  connection::{
    Arrival, Client, Config, Connection, EarlyData, Event, Handled, Handshake, Path, Role, Server,
    Target, Transmit,
    end::{Reason, State as EndState},
    item::Lent,
    paths::Spot,
  },
  endpoint::Accepted,
  frame::{ConnectionCloseFrame, decode_payload, encode_ack},
  keys::{
    Crypto, TAG_LEN,
    plain::Plain,
    protect::seal_packet,
    reset::{RESET_CHANCE_LEN, write_reset},
    retry::write_retry,
  },
  packet::{ProtectedPacket, decode_datagram, decode_packet, decode_packet_for_version},
  packet_number,
  received::{EcnCodepoint, Space},
  recovery::INITIAL_DATAGRAM,
  stream::types::{CryptoError, Level},
  time::Time,
  transport_params,
};

const T0: Time = Time::from_nanos(1_000_000_000);
const HANDSHAKE_SECRET: u64 = 0x1010_2020_3030_4040;
const DATA_SECRET: u64 = 0x5050_6060_7070_8080;
const SERVER_HS_FLIGHT_LEN: usize = 1_400;
const CLIENT_HS_FLIGHT_LEN: usize = 64;

fn cid(seed: u8, len: usize) -> ConnectionId {
  let mut buf = [0u8; 20];
  for (i, b) in buf.iter_mut().take(len).enumerate() {
    *b = seed.wrapping_add(i as u8);
  }
  ConnectionId::from_slice(&buf[..len]).expect("valid cid")
}

fn client_addr() -> SocketAddr {
  SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 50_001)
}

fn server_addr() -> SocketAddr {
  SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443)
}

fn other_addr() -> SocketAddr {
  SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 60_009)
}

fn client_path() -> Path {
  Path::new(client_addr(), server_addr())
}

fn server_path() -> Path {
  Path::new(server_addr(), client_addr())
}

#[cfg(feature = "simulation")]
fn assert_check<Ro: Role, C: Crypto, B: AsRef<[u8]>>(conn: &Connection<Ro, C, B, Global>) {
  conn.check().expect("connection invariants hold");
}

#[cfg(not(feature = "simulation"))]
fn assert_check<Ro: Role, C: Crypto, B: AsRef<[u8]>>(_conn: &Connection<Ro, C, B, Global>) {}

fn assert_deadline_after<Ro: Role, C: Crypto, B: AsRef<[u8]>>(
  conn: &Connection<Ro, C, B, Global>,
  now: Time,
) {
  if let Some(dl) = conn.deadline() {
    assert!(
      dl > now,
      "deadline {dl:?} must lie strictly after now {now:?}"
    );
  }
}

fn drain_tx<Ro: Role, C: Crypto, B: AsRef<[u8]>>(
  conn: &mut Connection<Ro, C, B, Global>,
  now: Time,
) -> Vec<(Transmit, Vec<u8>)> {
  let mut seed = 0x3au8;
  let mut out = [0u8; 1_500];
  let mut sent = Vec::new();
  while let Some(tx) = conn.poll_transmit(
    now,
    |buf| {
      for b in buf.iter_mut() {
        seed = seed.wrapping_add(17);
        *b = seed;
      }
    },
    &mut out,
    1,
  ) {
    sent.push((tx, out[..tx.len()].to_vec()));
  }
  assert_check(conn);
  sent
}

fn drain_events<Ro: Role, C: Crypto, B: AsRef<[u8]>>(
  conn: &mut Connection<Ro, C, B, Global>,
) -> Vec<Event> {
  let mut out = Vec::new();
  while let Some(ev) = conn.poll_event() {
    out.push(ev);
  }
  out
}

#[allow(clippy::too_many_arguments)]
fn seal_initial_packet(
  crypto: &Plain,
  sender: EndpointRole,
  version: u32,
  initial_dcid: &ConnectionId,
  dcid: ConnectionId,
  scid: ConnectionId,
  token: &[u8],
  pn: u64,
  frames: &[u8],
  pad_to: usize,
) -> Vec<u8> {
  let (hdr_key, pkt_key) = crypto.initial(initial_dcid, sender);
  let enc_pn = packet_number::encode(pn, None).expect("pn");
  let min_payload = 4usize.saturating_sub(enc_pn.byte_len());
  let mut body = frames.to_vec();
  if body.len() < min_payload {
    body.resize(min_payload, 0);
  }
  let mut wire = vec![0u8; 2_048];
  let payload_len = body.len() + TAG_LEN;
  let hdr = InitialHeader::new(dcid, scid, token, payload_len, enc_pn)
    .with_version(version)
    .with_fixed_bit(true);
  let w0 = hdr.encode(&mut wire).expect("encode header");
  let total_min = w0.len() + body.len() + TAG_LEN;
  let target = total_min.max(pad_to);
  let extra_pad = target.saturating_sub(total_min);
  if extra_pad > 0 {
    body.resize(body.len() + extra_pad, 0);
  }
  let final_hdr = InitialHeader::new(dcid, scid, token, body.len() + TAG_LEN, enc_pn)
    .with_version(version)
    .with_fixed_bit(true);
  let written = final_hdr.encode(&mut wire).expect("encode final header");
  let end = written.len() + body.len();
  wire[written.len()..end].copy_from_slice(&body);
  let total = end + TAG_LEN;
  wire.truncate(total);
  seal_packet(&pkt_key, &hdr_key, pn, &written, &mut wire).expect("seal initial");
  wire
}

fn seal_handshake_packet(
  crypto: &Plain,
  sender: EndpointRole,
  version: u32,
  dcid: ConnectionId,
  scid: ConnectionId,
  pn: u64,
  frames: &[u8],
) -> Vec<u8> {
  let (hdr_key, pkt_key) = crypto.keys(PacketType::Handshake, sender, HANDSHAKE_SECRET);
  let enc_pn = packet_number::encode(pn, None).expect("pn");
  let min_payload = 4usize.saturating_sub(enc_pn.byte_len());
  let mut body = frames.to_vec();
  if body.len() < min_payload {
    body.resize(min_payload, 0);
  }
  let mut wire = vec![0u8; 2_048];
  let hdr = LongHeader::new(
    LongHeaderKind::Handshake,
    dcid,
    scid,
    body.len() + TAG_LEN,
    enc_pn,
  )
  .with_version(version)
  .with_fixed_bit(true);
  let written = hdr.encode(&mut wire).expect("encode handshake header");
  let end = written.len() + body.len();
  wire[written.len()..end].copy_from_slice(&body);
  wire.truncate(end + TAG_LEN);
  seal_packet(&pkt_key, &hdr_key, pn, &written, &mut wire).expect("seal handshake");
  wire
}

fn seal_short_packet(
  crypto: &Plain,
  sender: EndpointRole,
  dcid: ConnectionId,
  pn: u64,
  frames: &[u8],
) -> Vec<u8> {
  let (hdr_key, pkt_key) = crypto.keys(PacketType::OneRtt, sender, DATA_SECRET);
  let enc_pn = packet_number::encode(pn, None).expect("pn");
  let min_payload = 4usize.saturating_sub(enc_pn.byte_len());
  let mut body = frames.to_vec();
  if body.len() < min_payload {
    body.resize(min_payload, 0);
  }
  let mut wire = vec![0u8; 2_048];
  let hdr = ShortHeader::new(dcid, false, false, enc_pn).with_fixed_bit(true);
  let written = hdr.encode(&mut wire).expect("encode short header");
  let end = written.len() + body.len();
  wire[written.len()..end].copy_from_slice(&body);
  wire.truncate(end + TAG_LEN);
  seal_packet(&pkt_key, &hdr_key, pn, &written, &mut wire).expect("seal short");
  wire
}

struct Pair {
  client: Connection<Client, Plain, Vec<u8>, Global>,
  server: Connection<Server, Plain, Vec<u8>, Global>,
  c_crypto: Plain,
  s_crypto: Plain,
  client_id: ConnectionId,
  first_id: ConnectionId,
  server_id: ConnectionId,
  c_params: Vec<u8>,
  s_params: Vec<u8>,
  c_kept: Vec<(Arrival, Vec<u8>)>,
  s_kept: Vec<(Arrival, Vec<u8>)>,
  c_events: Vec<Event>,
  s_events: Vec<Event>,
  c_reasons: Vec<Vec<u8>>,
  s_reasons: Vec<Vec<u8>>,
  c_tokens: Vec<Vec<u8>>,
  c_hs_installed: bool,
  c_data_installed: bool,
  c_complete: bool,
  c_hs_rx: usize,
  s_hs_installed: bool,
  s_data_installed: bool,
  s_complete: bool,
  s_hs_rx: usize,
}

impl Pair {
  fn new(client_cfg: Config, server_cfg: Config) -> Self {
    Self::with_crypto(client_cfg, server_cfg, Plain::new(1), Plain::new(2), &[])
  }

  fn with_crypto(
    client_cfg: Config,
    server_cfg: Config,
    c_crypto: Plain,
    s_crypto: Plain,
    token: &[u8],
  ) -> Self {
    let client_id = cid(0xc0, 8);
    let first_id = cid(0xf0, 8);
    let server_id = cid(0x50, 8);
    let target = Target::new(client_id, first_id, client_path(), token).expect("valid target");
    let client = Connection::connect_in(T0, &client_cfg, c_crypto, target, Global).expect("client");
    let accepted = Accepted::new(server_path(), first_id, client_id, T0, 1_700_000_000);
    let server =
      Connection::accept_in(&server_cfg, s_crypto, accepted, server_id, Global).expect("server");
    let mut buf = [0u8; 256];
    let c_len = client.local_parameters(1, &mut buf).expect("client params");
    let c_params = buf[..c_len].to_vec();
    let s_len = server.local_parameters(2, &mut buf).expect("server params");
    let s_params = buf[..s_len].to_vec();
    Self {
      client,
      server,
      c_crypto,
      s_crypto,
      client_id,
      first_id,
      server_id,
      c_params,
      s_params,
      c_kept: Vec::new(),
      s_kept: Vec::new(),
      c_events: Vec::new(),
      s_events: Vec::new(),
      c_reasons: Vec::new(),
      s_reasons: Vec::new(),
      c_tokens: Vec::new(),
      c_hs_installed: false,
      c_data_installed: false,
      c_complete: false,
      c_hs_rx: 0,
      s_hs_installed: false,
      s_data_installed: false,
      s_complete: false,
      s_hs_rx: 0,
    }
  }

  fn deliver_to_server(&mut self, at: Time, ecn: EcnCodepoint, mut dgram: Vec<u8>) {
    let arrival = Arrival::new(at, server_path(), ecn);
    let mut saw_initial = false;
    let reasons = &mut self.s_reasons;
    let s_hs_rx = &mut self.s_hs_rx;
    let handled = self.server.handle_datagram(arrival, &mut dgram, |lent| {
      match lent {
        Lent::Crypto(cp) => match cp.level() {
          Level::Initial => saw_initial = true,
          Level::Handshake => *s_hs_rx = s_hs_rx.saturating_add(cp.octets().len()),
          Level::Data => {}
        },
        Lent::Reason(r) => reasons.push(r.to_vec()),
        _ => {}
      }
      0
    });
    if let Handled::Rest(off) = handled
      && self.s_kept.len() < 16
    {
      self.s_kept.push((arrival, dgram[off..].to_vec()));
    }
    if saw_initial && !self.s_hs_installed && self.server.own.end.state() == EndState::Open {
      self.s_hs_installed = true;
      self
        .server
        .peer_parameters(at, &self.c_params, EarlyData::NotSent);
      let _ = self.server.write_crypto(Level::Initial, vec![0x22; 128]);
      let (hh, hp) = self.s_crypto.keys(
        PacketType::Handshake,
        EndpointRole::Server,
        HANDSHAKE_SECRET,
      );
      self.server.install_handshake(hh, hp);
      let _ = self
        .server
        .write_crypto(Level::Handshake, vec![0x33; SERVER_HS_FLIGHT_LEN]);
      self.replay_server_kept(at);
    }
    if self.s_hs_rx >= CLIENT_HS_FLIGHT_LEN
      && !self.s_complete
      && self.server.own.end.state() == EndState::Open
    {
      if !self.s_data_installed {
        self.s_data_installed = true;
        let (dh, dp) = self
          .s_crypto
          .keys(PacketType::OneRtt, EndpointRole::Server, DATA_SECRET);
        let dp_next = dp.next_generation();
        self.server.install_data(dh, dp, dp_next, 500);
      }
      self.s_complete = true;
      self.server.handshake_complete(at);
      self.replay_server_kept(at);
    }
    self.s_events.extend(drain_events(&mut self.server));
    assert_check(&self.server);
  }

  fn replay_server_kept(&mut self, now: Time) {
    let old = core::mem::take(&mut self.s_kept);
    for (arr, mut buf) in old {
      let reasons = &mut self.s_reasons;
      let s_hs_rx = &mut self.s_hs_rx;
      let handled = self.server.handle_rest(now, arr, &mut buf, |lent| {
        match lent {
          Lent::Crypto(cp) if cp.level() == Level::Handshake => {
            *s_hs_rx = s_hs_rx.saturating_add(cp.octets().len());
          }
          Lent::Reason(r) => reasons.push(r.to_vec()),
          _ => {}
        }
        0
      });
      if let Handled::Rest(off) = handled {
        self.s_kept.push((arr, buf[off..].to_vec()));
      }
    }
  }

  fn deliver_to_client(&mut self, at: Time, ecn: EcnCodepoint, mut dgram: Vec<u8>) {
    let arrival = Arrival::new(at, client_path(), ecn);
    let mut saw_initial = false;
    let reasons = &mut self.c_reasons;
    let tokens = &mut self.c_tokens;
    let c_hs_rx = &mut self.c_hs_rx;
    let handled = self.client.handle_datagram(arrival, &mut dgram, |lent| {
      match lent {
        Lent::Crypto(cp) => match cp.level() {
          Level::Initial => saw_initial = true,
          Level::Handshake => *c_hs_rx = c_hs_rx.saturating_add(cp.octets().len()),
          Level::Data => {}
        },
        Lent::Reason(r) => reasons.push(r.to_vec()),
        Lent::Token(t) => tokens.push(t.to_vec()),
        _ => {}
      }
      0
    });
    if let Handled::Rest(off) = handled
      && self.c_kept.len() < 4
    {
      self.c_kept.push((arrival, dgram[off..].to_vec()));
    }
    if saw_initial && !self.c_hs_installed && self.client.own.end.state() == EndState::Open {
      self.c_hs_installed = true;
      let (hh, hp) = self.c_crypto.keys(
        PacketType::Handshake,
        EndpointRole::Client,
        HANDSHAKE_SECRET,
      );
      self.client.install_handshake(hh, hp);
      self.replay_client_kept(at);
    }
    if self.c_hs_rx >= SERVER_HS_FLIGHT_LEN
      && !self.c_complete
      && self.client.own.end.state() == EndState::Open
    {
      self.c_complete = true;
      self
        .client
        .peer_parameters(at, &self.s_params, EarlyData::NotSent);
      if !self.c_data_installed {
        self.c_data_installed = true;
        let (dh, dp) = self
          .c_crypto
          .keys(PacketType::OneRtt, EndpointRole::Client, DATA_SECRET);
        let dp_next = dp.next_generation();
        self.client.install_data(dh, dp, dp_next, 500);
      }
      let _ = self
        .client
        .write_crypto(Level::Handshake, vec![0x44; CLIENT_HS_FLIGHT_LEN]);
      self.client.handshake_complete(at);
      self.replay_client_kept(at);
    }
    self.c_events.extend(drain_events(&mut self.client));
    assert_check(&self.client);
  }

  fn replay_client_kept(&mut self, now: Time) {
    let old = core::mem::take(&mut self.c_kept);
    for (arr, mut buf) in old {
      let reasons = &mut self.c_reasons;
      let tokens = &mut self.c_tokens;
      let c_hs_rx = &mut self.c_hs_rx;
      let handled = self.client.handle_rest(now, arr, &mut buf, |lent| {
        match lent {
          Lent::Crypto(cp) if cp.level() == Level::Handshake => {
            *c_hs_rx = c_hs_rx.saturating_add(cp.octets().len());
          }
          Lent::Reason(r) => reasons.push(r.to_vec()),
          Lent::Token(t) => tokens.push(t.to_vec()),
          _ => {}
        }
        0
      });
      if let Handled::Rest(off) = handled {
        self.c_kept.push((arr, buf[off..].to_vec()));
      }
    }
  }

  fn drive_clean_handshake(&mut self) -> Time {
    self
      .client
      .write_crypto(Level::Initial, vec![0x11; 320])
      .expect("client hello");
    let mut now = T0;
    for _ in 0..8 {
      let c_out = drain_tx(&mut self.client, now);
      now = now.saturating_add(Duration::from_millis(10));
      for (tx, bytes) in c_out {
        self.deliver_to_server(now, tx.ecn(), bytes);
      }
      let s_out = drain_tx(&mut self.server, now);
      now = now.saturating_add(Duration::from_millis(10));
      for (tx, bytes) in s_out {
        self.deliver_to_client(now, tx.ecn(), bytes);
      }
      if self.client.state == Handshake::Confirmed && self.server.state == Handshake::Confirmed {
        let final_c = drain_tx(&mut self.client, now);
        now = now.saturating_add(Duration::from_millis(10));
        for (tx, bytes) in final_c {
          self.deliver_to_server(now, tx.ecn(), bytes);
        }
        let _ = drain_tx(&mut self.server, now);
        break;
      }
    }
    assert_eq!(self.client.state, Handshake::Confirmed);
    assert_eq!(self.server.state, Handshake::Confirmed);
    assert!(self.c_events.contains(&Event::Confirmed));
    assert!(self.s_events.contains(&Event::Confirmed));
    assert_check(&self.client);
    assert_check(&self.server);
    now
  }
}

// ── 15 named tests ───────────────────────────────────────────────────────────

#[test]
fn a_handshake_behind_a_full_window() {
  let mut pair = Pair::new(Config::for_client(), Config::for_server());
  pair
    .client
    .write_crypto(Level::Initial, vec![0x11; 300])
    .expect("client hello");

  let mut now = T0;
  let c1 = drain_tx(&mut pair.client, now);
  assert!(!c1.is_empty());
  now = now.saturating_add(Duration::from_millis(10));
  for (tx, bytes) in c1 {
    assert!(bytes.len() >= INITIAL_DATAGRAM as usize);
    pair.deliver_to_server(now, tx.ecn(), bytes);
  }

  // Saturate client's congestion window with unacknowledged Initial packets
  // before delivering server's Initial + Handshake flight.
  for _ in 0..12 {
    assert!(
      pair
        .client
        .packets
        .recovery
        .probe(Space::Initial, false, |_, _| {})
    );
    let _ = pair.client.packets.recovery.sent(
      now,
      Space::Initial,
      crate::recovery::Sent {
        size: 1_200,
        eliciting: true,
        padded: true,
        ecn: false,
        path_probe: false,
      },
    );
  }
  assert!(
    pair.client.packets.recovery.in_flight() >= pair.client.packets.recovery.window(),
    "client congestion window must be full"
  );

  // Deliver server flight; client's Handshake Finished is blocked by the full
  // window, so waits[Handshake] arms a PTO probe that bypasses the window.
  let s1 = drain_tx(&mut pair.server, now);
  assert!(!s1.is_empty());
  now = now.saturating_add(Duration::from_millis(10));
  for (tx, bytes) in s1 {
    pair.deliver_to_client(now, tx.ecn(), bytes);
  }
  let _ = drain_tx(&mut pair.client, now);

  for _ in 0..6 {
    if pair.client.state == Handshake::Confirmed && pair.server.state == Handshake::Confirmed {
      break;
    }
    let dl = pair
      .client
      .deadline()
      .or_else(|| pair.server.deadline())
      .expect("timer armed");
    now = now.max(dl);
    pair.client.handle_deadline(now);
    pair.server.handle_deadline(now);
    let c_out = drain_tx(&mut pair.client, now);
    now = now.saturating_add(Duration::from_millis(10));
    for (tx, bytes) in c_out {
      pair.deliver_to_server(now, tx.ecn(), bytes);
    }
    let s_out = drain_tx(&mut pair.server, now);
    now = now.saturating_add(Duration::from_millis(10));
    for (tx, bytes) in s_out {
      pair.deliver_to_client(now, tx.ecn(), bytes);
    }
  }
  assert_eq!(pair.client.state, Handshake::Confirmed);
  assert_eq!(pair.server.state, Handshake::Confirmed);
}

#[test]
fn the_first_two_datagrams_change_places() {
  let mut pair = Pair::new(Config::for_client(), Config::for_server());
  // Write a large server flight so the server emits at least 2 datagrams in flight 1.
  pair
    .client
    .write_crypto(Level::Initial, vec![0x11; 300])
    .expect("client hello");

  let mut now = T0;
  let c1 = drain_tx(&mut pair.client, now);
  now = now.saturating_add(Duration::from_millis(10));
  for (tx, bytes) in c1 {
    pair.deliver_to_server(now, tx.ecn(), bytes);
  }

  let s_flight = drain_tx(&mut pair.server, now);
  assert!(
    s_flight.len() >= 2,
    "expected at least 2 datagrams in server flight 1, got {}",
    s_flight.len()
  );

  // Deliver datagram 1 (Handshake continuation) BEFORE datagram 0 (Initial + Handshake head).
  let arr_early = now.saturating_add(Duration::from_millis(10));
  let arr_first = arr_early.saturating_add(Duration::from_millis(20));

  let mut d1 = s_flight[1].1.clone();
  let h1 = pair.client.handle_datagram(
    Arrival::new(arr_early, client_path(), s_flight[1].0.ecn()),
    &mut d1,
    |_| 0,
  );
  assert_eq!(
    h1,
    Handled::Rest(0),
    "early datagram must be kept from offset 0"
  );
  pair.c_kept.push((
    Arrival::new(arr_early, client_path(), s_flight[1].0.ecn()),
    d1,
  ));

  // Deliver datagram 0 20 ms later -> opens Initial, installs Handshake keys, replays d1 via handle_rest.
  pair.deliver_to_client(arr_first, s_flight[0].0.ecn(), s_flight[0].1.clone());
  for (tx, bytes) in s_flight.into_iter().skip(2) {
    pair.deliver_to_client(arr_first, tx.ecn(), bytes);
  }

  assert_eq!(pair.client.state, Handshake::Complete);
  assert_eq!(
    pair.client.packets.recovery.pto_count(),
    0,
    "reordered flight must complete without a PTO probe"
  );

  // Client transmits Handshake Finished + Handshake ACK carrying delay >= 20 ms from arr_early.
  let c2 = drain_tx(&mut pair.client, arr_first);
  assert!(!c2.is_empty());
  let mut saw_nonzero_hs_ack_delay = false;
  let (s_hs_hdr, s_hs_pkt) = pair.s_crypto.keys(
    PacketType::Handshake,
    EndpointRole::Server,
    HANDSHAKE_SECRET,
  );
  let mut probe_levels = crate::keys::levels::Levels::<Plain>::new();
  probe_levels.install_handshake(s_hs_hdr, s_hs_pkt);
  for (_, raw) in &c2 {
    let mut copy = raw.clone();
    let mut off = 0usize;
    while off < copy.len() {
      let Ok((len, pkt)) = decode_packet(&copy[off..], 8) else {
        break;
      };
      if let ProtectedPacket::Handshake(hs) = pkt {
        let prot_off = hs.protected_offset();
        let slice = &mut copy[off..off + len];
        if let Ok(opened) = probe_levels.open(
          arr_first,
          Duration::from_millis(100),
          PacketType::Handshake,
          prot_off,
          None,
          slice,
        ) && let Ok(iter) = decode_payload(&slice[opened.payload()])
        {
          for frame in iter.flatten() {
            if let Frame::Ack(ack) = frame
              && ack.ack_delay() > 0
            {
              saw_nonzero_hs_ack_delay = true;
            }
          }
        }
      }
      off += len;
    }
  }
  assert!(
    saw_nonzero_hs_ack_delay,
    "ACK for kept Handshake packet must include elapsed delay since original arrival"
  );

  // Finish confirmation in one more RTT, still zero PTOs.
  let t_srv = arr_first.saturating_add(Duration::from_millis(10));
  for (tx, bytes) in c2 {
    pair.deliver_to_server(t_srv, tx.ecn(), bytes);
  }
  let s2 = drain_tx(&mut pair.server, t_srv);
  let t_cli = t_srv.saturating_add(Duration::from_millis(10));
  for (tx, bytes) in s2 {
    pair.deliver_to_client(t_cli, tx.ecn(), bytes);
  }
  assert_eq!(pair.client.state, Handshake::Confirmed);
  assert_eq!(pair.server.state, Handshake::Confirmed);
  assert_eq!(pair.client.packets.recovery.pto_count(), 0);
  assert_eq!(pair.server.packets.recovery.pto_count(), 0);
}

#[test]
fn a_forged_retry_then_the_true_one() {
  let c_crypto = Plain::new(1);
  let s_crypto = Plain::new(2);
  let client_id = cid(0xc1, 8);
  let first_id = cid(0xf1, 8);
  let retry_id = cid(0x71, 8);
  let server_id = cid(0x51, 8);
  let retry_tok = b"valid-retry-token-42";

  let target = Target::new(client_id, first_id, client_path(), &[]).expect("target");
  let mut client = Connection::<Client, Plain, Vec<u8>, Global>::connect_in(
    T0,
    &Config::for_client(),
    c_crypto,
    target,
    Global,
  )
  .expect("client");
  let mut pbuf = [0u8; 256];
  let cp_len = client.local_parameters(1, &mut pbuf).expect("c params");
  let c_params = pbuf[..cp_len].to_vec();
  let client_hello = vec![0xab; 320];
  client
    .write_crypto(Level::Initial, client_hello.clone())
    .expect("hello");
  let first_flight = drain_tx(&mut client, T0);
  assert_eq!(first_flight.len(), 1);

  // 1. Forged Retry (corrupted tag) must be ignored and mutate no handshake state.
  let mut forged = [0u8; 256];
  let flen = write_retry(
    &s_crypto,
    &first_id,
    client_id,
    retry_id,
    retry_tok,
    &mut forged,
  )
  .expect("retry");
  forged[flen - 1] ^= 0xff;
  let t1 = T0.saturating_add(Duration::from_millis(5));
  let h = client.handle_datagram(
    Arrival::new(t1, client_path(), EcnCodepoint::NotEct),
    &mut forged[..flen],
    |_| 0,
  );
  assert_eq!(h, Handled::Whole);
  assert_eq!(client.first.retry_id, None);
  assert!(!client.is_over());

  // 2. Retry with SCID == first_id must also be ignored (RFC 9000 §17.2.5.2).
  let mut same_id = [0u8; 256];
  let slen = write_retry(
    &s_crypto,
    &first_id,
    client_id,
    first_id,
    retry_tok,
    &mut same_id,
  )
  .expect("same-id retry");
  let _ = client.handle_datagram(
    Arrival::new(t1, client_path(), EcnCodepoint::NotEct),
    &mut same_id[..slen],
    |_| 0,
  );
  assert_eq!(client.first.retry_id, None);

  // 3. True Retry is accepted: DCID switches to retry_id, SCID stays client_id,
  //    token is included, and ClientHello is re-sent verbatim.
  let mut real_retry = [0u8; 256];
  let rlen = write_retry(
    &s_crypto,
    &first_id,
    client_id,
    retry_id,
    retry_tok,
    &mut real_retry,
  )
  .expect("real retry");
  let t2 = T0.saturating_add(Duration::from_millis(10));
  let mut surfaced_token = false;
  let _ = client.handle_datagram(
    Arrival::new(t2, client_path(), EcnCodepoint::NotEct),
    &mut real_retry[..rlen],
    |lent| {
      if matches!(lent, Lent::Token(_)) {
        surfaced_token = true;
      }
      0
    },
  );
  assert!(
    !surfaced_token,
    "Retry token must never surface via Lent::Token"
  );
  assert_eq!(client.first.retry_id, Some(retry_id));

  // 4. A second genuine Retry MUST be ignored (RFC 9000 §17.2.5.2).
  let retry_id_2 = cid(0x72, 8);
  let mut second_retry = [0u8; 256];
  let r2len = write_retry(
    &s_crypto,
    &first_id,
    client_id,
    retry_id_2,
    b"second-tok",
    &mut second_retry,
  )
  .expect("second retry");
  let _ = client.handle_datagram(
    Arrival::new(t2, client_path(), EcnCodepoint::NotEct),
    &mut second_retry[..r2len],
    |_| 0,
  );
  assert_eq!(client.first.retry_id, Some(retry_id));

  // Verify post-Retry Initial carries retry_id as DCID, unchanged client_id as SCID,
  // retry_tok as token, and padded to >= 1,200 bytes.
  let post_retry = drain_tx(&mut client, t2);
  assert_eq!(post_retry.len(), 1);
  assert!(post_retry[0].1.len() >= INITIAL_DATAGRAM as usize);
  let (_, ProtectedPacket::Initial(init_pkt)) =
    decode_packet(&post_retry[0].1, 8).expect("initial after retry")
  else {
    panic!("expected Initial packet after Retry");
  };
  assert_eq!(init_pkt.dcid(), retry_id);
  assert_eq!(init_pkt.scid(), client_id);
  assert_eq!(init_pkt.token(), retry_tok);

  // Server accepts with `with_retry(retry_id)` (choosing distinct server_id SCID!)
  // and completes the handshake, verifying original_dcid + retry_scid + initial_scid.
  let accepted =
    Accepted::new(server_path(), first_id, client_id, t2, 1_700_000_000).with_retry(retry_id);
  let mut server = Connection::<Server, Plain, Vec<u8>, Global>::accept_in(
    &Config::for_server(),
    s_crypto,
    accepted,
    server_id,
    Global,
  )
  .expect("server");
  let sp_len = server.local_parameters(2, &mut pbuf).expect("s params");
  let s_params = pbuf[..sp_len].to_vec();

  let mut received_hello = Vec::new();
  let mut d = post_retry[0].1.clone();
  let _ = server.handle_datagram(
    Arrival::new(t2, server_path(), EcnCodepoint::NotEct),
    &mut d,
    |lent| {
      if let Lent::Crypto(cp) = lent {
        received_hello.extend_from_slice(cp.octets());
      }
      0
    },
  );
  assert_eq!(
    received_hello, client_hello,
    "post-Retry ClientHello must match verbatim"
  );

  server.peer_parameters(t2, &c_params, EarlyData::NotSent);
  server
    .write_crypto(Level::Initial, vec![0x22; 64])
    .expect("server hello");
  let (shh, shp) = s_crypto.keys(
    PacketType::Handshake,
    EndpointRole::Server,
    HANDSHAKE_SECRET,
  );
  server.install_handshake(shh, shp);
  server
    .write_crypto(Level::Handshake, vec![0x33; 128])
    .expect("server flight");
  let (sdh, sdp) = s_crypto.keys(PacketType::OneRtt, EndpointRole::Server, DATA_SECRET);
  server.install_data(sdh, sdp, sdp.next_generation(), 500);
  server.handshake_complete(t2);

  let s_out = drain_tx(&mut server, t2);
  let t3 = t2.saturating_add(Duration::from_millis(10));
  let mut kept = Vec::new();
  for (_, mut bytes) in s_out {
    let arr = Arrival::new(t3, client_path(), EcnCodepoint::NotEct);
    if let Handled::Rest(off) = client.handle_datagram(arr, &mut bytes, |_| 0) {
      kept.push((arr, bytes[off..].to_vec()));
    }
  }
  let (chh, chp) = c_crypto.keys(
    PacketType::Handshake,
    EndpointRole::Client,
    HANDSHAKE_SECRET,
  );
  client.install_handshake(chh, chp);
  client.peer_parameters(t3, &s_params, EarlyData::NotSent);
  let (cdh, cdp) = c_crypto.keys(PacketType::OneRtt, EndpointRole::Client, DATA_SECRET);
  client.install_data(cdh, cdp, cdp.next_generation(), 500);
  client
    .write_crypto(Level::Handshake, vec![0x44; 48])
    .expect("fin");
  client.handshake_complete(t3);
  for (arr, mut rest) in kept {
    let _ = client.handle_rest(t3, arr, &mut rest, |_| 0);
  }
  assert_eq!(client.state, Handshake::Confirmed);
  assert_check(&client);
  assert_check(&server);
}

#[test]
fn closed_by_its_first_packet() {
  // Subcase A: client's first Initial carries a CONNECTION_CLOSE frame.
  let c_crypto = Plain::new(1);
  let s_crypto = Plain::new(2);
  let client_id = cid(0xc2, 8);
  let first_id = cid(0xf2, 8);
  let server_id = cid(0x52, 8);
  let accepted = Accepted::new(server_path(), first_id, client_id, T0, 1_700_000_000);
  let mut server = Connection::<Server, Plain, Vec<u8>, Global>::accept_in(
    &Config::for_server(),
    s_crypto,
    accepted,
    server_id,
    Global,
  )
  .expect("server");

  let mut close_buf = [0u8; 32];
  let cc =
    ConnectionCloseFrame::transport(TransportError::ApplicationError.code(), 0, &[]).expect("cc");
  let cc_len = Frame::ConnectionClose(cc)
    .encode(&mut close_buf)
    .expect("enc cc");
  let mut pkt = seal_initial_packet(
    &c_crypto,
    EndpointRole::Client,
    VERSION_1,
    &first_id,
    first_id,
    client_id,
    &[],
    0,
    &close_buf[..cc_len],
    INITIAL_DATAGRAM as usize,
  );
  let handled = server.handle_datagram(
    Arrival::new(T0, server_path(), EcnCodepoint::NotEct),
    &mut pkt,
    |_| 0,
  );
  assert_eq!(handled, Handled::Whole);
  assert!(
    server.is_over(),
    "server must be Over immediately on first-packet close"
  );
  assert_eq!(server.deadline(), None);
  assert!(
    drain_tx(&mut server, T0).is_empty(),
    "server must send nothing"
  );
  assert_eq!(
    drain_events(&mut server),
    vec![Event::Closed(Reason::NotOpened)]
  );
  assert_eq!(
    server.poll_event(),
    None,
    "Closed must be announced at most once"
  );

  // Subcase B: server's first datagram fails AEAD authentication -> Over in silence.
  let accepted2 = Accepted::new(server_path(), first_id, client_id, T0, 1_700_000_000);
  let mut server2 = Connection::<Server, Plain, Vec<u8>, Global>::accept_in(
    &Config::for_server(),
    s_crypto,
    accepted2,
    server_id,
    Global,
  )
  .expect("server2");
  let mut bad = vec![0xc0u8; 1_200];
  let _ = server2.handle_datagram(
    Arrival::new(T0, server_path(), EcnCodepoint::NotEct),
    &mut bad,
    |_| 0,
  );
  assert!(server2.is_over());
  assert!(drain_tx(&mut server2, T0).is_empty());
  assert_eq!(
    drain_events(&mut server2),
    vec![Event::Closed(Reason::NotOpened)]
  );
}

#[test]
fn a_close_behind_a_full_window_and_a_full_ring() {
  let tiny_limits = Limits::new()
    .with_max_packets_in_flight(8)
    .with_max_items(8);
  let mut pair = Pair::new(
    Config::for_client().with_limits(tiny_limits),
    Config::for_server().with_limits(tiny_limits),
  );
  let now = pair.drive_clean_handshake();

  // Fill every packet slot in the Data recovery ring AND saturate the congestion window.
  for _ in 0..8 {
    assert!(
      pair
        .client
        .packets
        .recovery
        .probe(Space::Data, false, |_, _| {})
    );
    let _ = pair.client.packets.recovery.sent(
      now,
      Space::Data,
      crate::recovery::Sent {
        size: 1_452,
        eliciting: true,
        padded: false,
        ecn: false,
        path_probe: false,
      },
    );
  }
  assert!(pair.client.close(now, 42, b"full-ring-bye".to_vec()));
  let closed_tx = drain_tx(&mut pair.client, now);
  assert_eq!(
    closed_tx.len(),
    1,
    "CONNECTION_CLOSE must bypass full window and full packet ring"
  );
  assert_eq!(closed_tx[0].0.ecn(), EcnCodepoint::NotEct);

  // Deliver to server and verify application error code 42 + reason phrase arrive.
  let t1 = now.saturating_add(Duration::from_millis(10));
  pair.deliver_to_server(t1, closed_tx[0].0.ecn(), closed_tx[0].1.clone());
  assert!(
    pair
      .s_events
      .contains(&Event::Closed(Reason::PeerApplication { code: 42 }))
  );
  assert_eq!(pair.s_reasons, vec![b"full-ring-bye".to_vec()]);
}

#[test]
fn a_client_that_is_complete_keeps_its_handshake_keys() {
  let mut pair = Pair::new(Config::for_client(), Config::for_server());
  pair
    .client
    .write_crypto(Level::Initial, vec![0x11; 200])
    .expect("hello");
  let mut now = T0;
  let c1 = drain_tx(&mut pair.client, now);
  now = now.saturating_add(Duration::from_millis(10));
  for (tx, bytes) in c1 {
    pair.deliver_to_server(now, tx.ecn(), bytes);
  }
  let s1 = drain_tx(&mut pair.server, now);
  now = now.saturating_add(Duration::from_millis(10));
  for (tx, bytes) in s1 {
    pair.deliver_to_client(now, tx.ecn(), bytes);
  }

  // Client is now Complete (has sent/queued Finished and installed 1-RTT keys),
  // NOT yet Confirmed (server hasn't sent HANDSHAKE_DONE yet).
  assert_eq!(pair.client.state, Handshake::Complete);
  assert!(
    pair.client.packets.levels.has(PacketType::Handshake),
    "complete client must keep Handshake keys until confirmation"
  );

  // Drop client's first Finished flight; Handshake PTO must still retransmit Finished.
  let dropped_c2 = drain_tx(&mut pair.client, now);
  assert!(!dropped_c2.is_empty());
  assert!(
    !pair.client.packets.levels.has(PacketType::Initial),
    "client discards Initial keys after sending first Handshake packet"
  );

  // A 0-RTT ACK in Data space before any 1-RTT packet must not confirm the client.
  let mut zero_rtt_ack = [0u8; 32];
  let range = AckRange::new(0, 0).expect("range");
  let alen = encode_ack(0, &[range], None, &mut zero_rtt_ack).expect("enc ack");
  let ack_pkt = seal_short_packet(
    &pair.s_crypto,
    EndpointRole::Server,
    pair.client_id,
    10,
    &zero_rtt_ack[..alen],
  );
  // Mark a fake 0-RTT packet (pn 0) as sent while first_one_rtt is still None.
  if pair.client.first_one_rtt.is_none() {
    assert!(
      pair
        .client
        .packets
        .recovery
        .probe(Space::Data, false, |_, _| {})
    );
    let _ = pair.client.packets.recovery.sent(
      now,
      Space::Data,
      crate::recovery::Sent {
        size: 100,
        eliciting: true,
        padded: false,
        ecn: false,
        path_probe: false,
      },
    );
    pair.deliver_to_client(now, EcnCodepoint::NotEct, ack_pkt);
    assert_eq!(
      pair.client.state,
      Handshake::Complete,
      "ACK of 0-RTT packet must not confirm the client handshake"
    );
  }

  // Trigger Handshake PTO -> client retransmits Finished using retained Handshake keys.
  let dl = pair.client.deadline().expect("handshake PTO armed");
  now = dl;
  pair.client.handle_deadline(now);
  let retry_c2 = drain_tx(&mut pair.client, now);
  assert!(!retry_c2.is_empty());
  for (tx, bytes) in retry_c2 {
    assert!(bytes.len() <= INITIAL_DATAGRAM as usize);
    assert_eq!(tx.ecn(), EcnCodepoint::NotEct);
    pair.deliver_to_server(now, tx.ecn(), bytes);
  }

  // Server confirms and sends HANDSHAKE_DONE -> client confirms and discards Handshake keys.
  let s2 = drain_tx(&mut pair.server, now);
  now = now.saturating_add(Duration::from_millis(10));
  for (tx, bytes) in s2 {
    pair.deliver_to_client(now, tx.ecn(), bytes);
  }
  assert_eq!(pair.client.state, Handshake::Confirmed);
  assert!(
    !pair.client.packets.levels.has(PacketType::Handshake),
    "client must discard Handshake keys upon confirmation"
  );
}

#[test]
fn a_packet_without_a_frame() {
  let mut pair = Pair::new(Config::for_client(), Config::for_server());
  let now = pair.drive_clean_handshake();

  // Seal a 1-RTT packet with zero-length payload (no frames at all).
  let (hdr_key, pkt_key) =
    pair
      .s_crypto
      .keys(PacketType::OneRtt, EndpointRole::Server, DATA_SECRET);
  let enc_pn = packet_number::encode(99, None).expect("pn");
  // Need 4 bytes from pn_offset for HP sample, so use a 4-byte PN with 0 payload octets!
  let enc_pn4 = EncodedPacketNumber::new(PacketNumberLen::Four, 99);
  let _ = enc_pn;
  let mut wire = vec![0u8; 64];
  let written = ShortHeader::new(pair.client_id, false, false, enc_pn4)
    .with_fixed_bit(true)
    .encode(&mut wire)
    .expect("short header");
  wire.truncate(written.len() + TAG_LEN);
  seal_packet(&pkt_key, &hdr_key, 99, &written, &mut wire).expect("seal empty payload");

  pair.deliver_to_client(now, EcnCodepoint::NotEct, wire);
  assert!(
    pair
      .c_events
      .contains(&Event::Closed(Reason::OursTransport {
        error: TransportError::ProtocolViolation,
        frame: 0,
      }))
  );
}

#[test]
fn a_close_with_initial_keys_alone() {
  let mut pair = Pair::new(Config::for_client(), Config::for_server());
  pair
    .client
    .write_crypto(Level::Initial, vec![0x11; 200])
    .expect("hello");
  let c1 = drain_tx(&mut pair.client, T0);
  let t1 = T0.saturating_add(Duration::from_millis(10));
  for (tx, bytes) in c1 {
    pair.deliver_to_server(t1, tx.ecn(), bytes);
  }

  // Client closes with application code 9 while holding Initial keys alone.
  assert!(pair.client.close(t1, 9, b"secret-app-reason".to_vec()));
  let close_dgrams = drain_tx(&mut pair.client, t1);
  assert_eq!(close_dgrams.len(), 1);
  assert_eq!(
    close_dgrams[0].1.len(),
    INITIAL_DATAGRAM as usize,
    "client Initial close datagram must be padded to 1,200 octets"
  );

  // Server opens it (would discard if < 1,200 octets!), receives APPLICATION_ERROR (0x1c)
  // with empty reason, and drains to Over after 3*PTO.
  let t2 = t1.saturating_add(Duration::from_millis(10));
  pair.deliver_to_server(t2, close_dgrams[0].0.ecn(), close_dgrams[0].1.clone());
  assert!(
    pair
      .s_events
      .contains(&Event::Closed(Reason::PeerTransport {
        error: TransportError::ApplicationError,
        frame: 0,
      }))
  );
  assert!(
    pair.s_reasons.iter().all(Vec::is_empty),
    "application close at Initial level must carry no reason phrase"
  );
  let dl = pair.server.deadline().expect("draining deadline");
  pair.server.handle_deadline(dl);
  assert!(pair.server.is_over());
}

#[test]
fn an_initial_ping_each_29_seconds() {
  for idle in [Duration::from_secs(30), Duration::ZERO] {
    let hs_most = Duration::from_secs(60);
    let server_cfg = Config::for_server()
      .with_idle(idle)
      .with_handshake_most(hs_most);
    let client_cfg = Config::for_client()
      .with_idle(idle)
      .with_handshake_most(hs_most);
    let mut pair = Pair::new(client_cfg, server_cfg);

    pair
      .client
      .write_crypto(Level::Initial, vec![0x11; 100])
      .expect("hello");
    let c1 = drain_tx(&mut pair.client, T0);
    for (tx, bytes) in c1 {
      let mut d = bytes;
      let _ = pair
        .server
        .handle_datagram(Arrival::new(T0, server_path(), tx.ecn()), &mut d, |_| 0);
    }

    // Send authentic Initial PINGs at t=29s and t=58s, plus forged-address PINGs at t=15s and t=45s.
    let ping = [0x01u8];
    for (idx, secs) in [(1u64, 15u64), (2, 29), (3, 45), (4, 58)] {
      let at = T0.saturating_add(Duration::from_secs(secs));
      let mut pkt = seal_initial_packet(
        &pair.c_crypto,
        EndpointRole::Client,
        VERSION_1,
        &pair.first_id,
        pair.first_id,
        pair.client_id,
        &[],
        idx,
        &ping,
        INITIAL_DATAGRAM as usize,
      );
      let path = if secs == 15 || secs == 45 {
        Path::new(server_addr(), other_addr())
      } else {
        server_path()
      };
      let _ = pair.server.handle_datagram(
        Arrival::new(at, path, EcnCodepoint::NotEct),
        &mut pkt,
        |_| 0,
      );
      pair.server.handle_deadline(at);
      assert!(
        !pair.server.is_over(),
        "must stay open before handshake_most at {secs}s"
      );
    }

    // At exactly handshake_most (60s), uncompleted server ends silently with HandshakeTimeout.
    let end_t = T0.saturating_add(hs_most);
    pair.server.handle_deadline(end_t);
    assert!(pair.server.is_over());
    assert!(drain_tx(&mut pair.server, end_t).is_empty());
    assert_eq!(
      drain_events(&mut pair.server),
      vec![Event::Closed(Reason::HandshakeTimeout)]
    );
  }

  // A client that has completed the handshake but is not yet confirmed must not
  // time out at handshake_most.
  let mut pair = Pair::new(
    Config::for_client()
      .with_idle(Duration::ZERO)
      .with_handshake_most(Duration::from_secs(10)),
    Config::for_server(),
  );
  pair
    .client
    .write_crypto(Level::Initial, vec![0x11; 100])
    .expect("hello");
  let c1 = drain_tx(&mut pair.client, T0);
  for (tx, bytes) in c1 {
    pair.deliver_to_server(T0, tx.ecn(), bytes);
  }
  let s1 = drain_tx(&mut pair.server, T0);
  for (tx, bytes) in s1 {
    pair.deliver_to_client(T0, tx.ecn(), bytes);
  }
  assert_eq!(pair.client.state, Handshake::Complete);
  let past_hs = T0.saturating_add(Duration::from_secs(20));
  pair.client.handle_deadline(past_hs);
  assert!(
    !pair.client.is_over(),
    "completed client must disarm handshake_most even before confirmation"
  );
  assert_check(&pair.client);
}

#[test]
fn an_id_is_asked_back_and_there_is_no_other() {
  let mut pair = Pair::new(Config::for_client(), Config::for_server());
  let now = pair.drive_clean_handshake();

  // 1. Client supplies CID #1 (Unused on server).
  let c1 = cid(0x81, 8);
  let t1 = [0x81u8; 16];
  let ncid1 = NewConnectionIdFrame::new(1, 0, c1, t1).expect("ncid1");
  let mut fbuf = [0u8; 64];
  let flen = Frame::NewConnectionId(ncid1)
    .encode(&mut fbuf)
    .expect("enc");
  let p1 = seal_short_packet(
    &pair.c_crypto,
    EndpointRole::Client,
    pair.server_id,
    50,
    &fbuf[..flen],
  );
  pair.deliver_to_server(now, EcnCodepoint::NotEct, p1);

  // Place CID #1 in use on Spot::Probed so zero Unused spares remain while Spot::InUse holds #0.
  let probe_path = Path::new(server_addr(), other_addr());
  let _ = pair.server.own.paths.question(&probe_path, 1_200, [7; 8]);
  let taken = pair.server.own.ids.take().expect("take cid 1");
  assert_eq!(taken, 1);
  assert_eq!(
    pair.server.own.paths.set_theirs(Spot::Probed, Some(1)),
    None
  );
  assert_check(&pair.server);

  // 2. Client repeats CID #1 with retire_prior_to = 1: asks #0 back while #1 is already
  //    seen and in use, leaving NO spare CID for Spot::InUse.
  let ncid1_repeat = NewConnectionIdFrame::new(1, 1, c1, t1).expect("ncid1 repeat");
  let flen2 = Frame::NewConnectionId(ncid1_repeat)
    .encode(&mut fbuf)
    .expect("enc");
  let p2 = seal_short_packet(
    &pair.c_crypto,
    EndpointRole::Client,
    pair.server_id,
    51,
    &fbuf[..flen2],
  );
  pair.deliver_to_server(now, EcnCodepoint::NotEct, p2);

  // Server MUST keep #0 on Spot::InUse (NOT release or retire it!) and keep sending to client_id.
  assert_eq!(pair.server.own.paths.theirs(Spot::InUse), Some(0));
  assert!(pair.server.own.ids.asked_back(0));
  assert_eq!(pair.server.own.ids.theirs(0), Some(pair.client_id));
  assert_eq!(
    pair.server.own.ids.owed(),
    None,
    "must not retire #0 while still in use"
  );
  assert_check(&pair.server);

  // 3. Client now provides a fresh CID #2 -> server rotates Spot::InUse from #0 to #2
  //    and queues RETIRE_CONNECTION_ID(0).
  let c2 = cid(0x82, 8);
  let t2 = [0x82u8; 16];
  let ncid2 = NewConnectionIdFrame::new(2, 1, c2, t2).expect("ncid2");
  let flen3 = Frame::NewConnectionId(ncid2)
    .encode(&mut fbuf)
    .expect("enc");
  let p3 = seal_short_packet(
    &pair.c_crypto,
    EndpointRole::Client,
    pair.server_id,
    52,
    &fbuf[..flen3],
  );
  let t_next = now.saturating_add(Duration::from_millis(10));
  pair.deliver_to_server(t_next, EcnCodepoint::NotEct, p3);

  assert_eq!(pair.server.own.paths.theirs(Spot::InUse), Some(2));
  assert_eq!(pair.server.own.ids.theirs(0), None);
  let tx = drain_tx(&mut pair.server, t_next);
  assert!(!tx.is_empty());
  let (_, ProtectedPacket::Short(sp)) = decode_packet(&tx[0].1, 8).expect("short") else {
    panic!("expected 1-RTT short header");
  };
  assert_eq!(sp.dcid(), c2, "new packet must use replacement CID #2");
}

#[test]
fn no_parameters_at_all() {
  // Client completing without peer_parameters -> closes with 0x016d (missing_extension).
  let mut pair = Pair::new(Config::for_client(), Config::for_server());
  pair
    .client
    .write_crypto(Level::Initial, vec![0x11; 100])
    .expect("hello");
  let _ = drain_tx(&mut pair.client, T0);
  pair.client.handshake_complete(T0);
  assert_eq!(
    drain_events(&mut pair.client),
    vec![Event::Closed(Reason::OursTransport {
      error: TransportError::CryptoError(0x6d),
      frame: 0x06,
    })]
  );
  let close_tx = drain_tx(&mut pair.client, T0);
  assert_eq!(close_tx.len(), 1);

  // Server completing without peer_parameters -> also closes with 0x016d.
  let c1 = seal_initial_packet(
    &pair.c_crypto,
    EndpointRole::Client,
    VERSION_1,
    &pair.first_id,
    pair.first_id,
    pair.client_id,
    &[],
    0,
    &[0x01],
    INITIAL_DATAGRAM as usize,
  );
  let mut d = c1;
  let _ = pair.server.handle_datagram(
    Arrival::new(T0, server_path(), EcnCodepoint::NotEct),
    &mut d,
    |_| 0,
  );
  pair.server.handshake_complete(T0);
  assert_eq!(
    drain_events(&mut pair.server),
    vec![Event::Closed(Reason::OursTransport {
      error: TransportError::CryptoError(0x6d),
      frame: 0x06,
    })]
  );
}

#[test]
fn version_negotiation_behind_a_retry() {
  let c_crypto = Plain::new(1);
  let s_crypto = Plain::new(2);
  let client_id = cid(0xc3, 8);
  let first_id = cid(0xf3, 8);
  let retry_id = cid(0x73, 8);

  // Subcase A: VN BEFORE any Retry with unsupported versions -> silent NoVersion.
  let t = Target::new(client_id, first_id, client_path(), &[]).expect("target");
  let mut c_vn = Connection::<Client, Plain, Vec<u8>, Global>::connect_in(
    T0,
    &Config::for_client(),
    c_crypto,
    t,
    Global,
  )
  .expect("client");
  let mut vn_buf = [0u8; 128];
  let vn_len =
    VersionNegotiationHeader::new(client_id.as_bytes(), first_id.as_bytes(), &[0x1a2a_3a4a])
      .encode(&mut vn_buf)
      .expect("vn");
  let _ = c_vn.handle_datagram(
    Arrival::new(T0, client_path(), EcnCodepoint::NotEct),
    &mut vn_buf[..vn_len],
    |_| 0,
  );
  assert!(c_vn.is_over());
  assert_eq!(
    drain_events(&mut c_vn),
    vec![Event::Closed(Reason::NoVersion)]
  );

  // Subcase B: VN containing our version, wrong CIDs, or version 0 is ignored.
  let mut c_ok = Connection::<Client, Plain, Vec<u8>, Global>::connect_in(
    T0,
    &Config::for_client(),
    c_crypto,
    t,
    Global,
  )
  .expect("client");
  for (dcid, scid, versions) in [
    (client_id.as_bytes(), first_id.as_bytes(), &[VERSION_1][..]),
    (first_id.as_bytes(), first_id.as_bytes(), &[0x1a2a_3a4a][..]),
    (
      client_id.as_bytes(),
      client_id.as_bytes(),
      &[0x1a2a_3a4a][..],
    ),
  ] {
    let mut buf = [0u8; 128];
    let n = VersionNegotiationHeader::new(dcid, scid, versions)
      .encode(&mut buf)
      .expect("vn");
    let _ = c_ok.handle_datagram(
      Arrival::new(T0, client_path(), EcnCodepoint::NotEct),
      &mut buf[..n],
      |_| 0,
    );
    assert!(!c_ok.is_over(), "invalid/matching VN must be ignored");
  }
  // A raw wire VN packet advertising version 0 is malformed and must be ignored.
  let mut zero_vn = [0u8; 128];
  let zn = VersionNegotiationHeader::new(client_id.as_bytes(), first_id.as_bytes(), &[0x1a2a_3a4a])
    .encode(&mut zero_vn)
    .expect("vn");
  zero_vn[zn - 4..zn].copy_from_slice(&0u32.to_be_bytes());
  let _ = c_ok.handle_datagram(
    Arrival::new(T0, client_path(), EcnCodepoint::NotEct),
    &mut zero_vn[..zn],
    |_| 0,
  );
  assert!(!c_ok.is_over(), "VN containing version 0 must be ignored");

  // Subcase C: VN arriving BEHIND a Retry MUST be ignored (RFC 9000 §6.2).
  let mut retry_buf = [0u8; 256];
  let rlen = write_retry(
    &s_crypto,
    &first_id,
    client_id,
    retry_id,
    b"tok",
    &mut retry_buf,
  )
  .expect("retry");
  let _ = c_ok.handle_datagram(
    Arrival::new(T0, client_path(), EcnCodepoint::NotEct),
    &mut retry_buf[..rlen],
    |_| 0,
  );
  assert_eq!(c_ok.first.retry_id, Some(retry_id));

  let vn_len2 =
    VersionNegotiationHeader::new(client_id.as_bytes(), first_id.as_bytes(), &[0x1a2a_3a4a])
      .encode(&mut vn_buf)
      .expect("vn2");
  let _ = c_ok.handle_datagram(
    Arrival::new(T0, client_path(), EcnCodepoint::NotEct),
    &mut vn_buf[..vn_len2],
    |_| 0,
  );
  assert!(!c_ok.is_over(), "VN behind a Retry must be ignored");
  assert_eq!(c_ok.poll_event(), None);
}

#[test]
fn two_ends_of_another_version() {
  const ALT_VERSION: u32 = 0x1a2a_3a4a;
  let mut pair = Pair::new(
    Config::for_client().with_version(ALT_VERSION),
    Config::for_server().with_version(ALT_VERSION),
  );
  pair
    .client
    .write_crypto(Level::Initial, vec![0x11; 200])
    .expect("hello");
  let c1 = drain_tx(&mut pair.client, T0);
  assert!(!c1.is_empty());
  let (_, pkt) = decode_packet(&c1[0].1, 8).expect("decode alt version");
  assert_eq!(pkt.version(), Some(ALT_VERSION));

  // A VERSION_1 packet is ignored by the ALT_VERSION server (not opened, not closed).
  let mut v1_pkt = seal_initial_packet(
    &pair.c_crypto,
    EndpointRole::Client,
    VERSION_1,
    &pair.first_id,
    pair.first_id,
    pair.client_id,
    &[],
    0,
    &[0x01],
    INITIAL_DATAGRAM as usize,
  );
  // First feed a genuine ALT_VERSION packet so server stays open.
  let t1 = T0.saturating_add(Duration::from_millis(10));
  for (tx, bytes) in c1 {
    pair.deliver_to_server(t1, tx.ecn(), bytes);
  }
  let _ = pair.server.handle_datagram(
    Arrival::new(t1, server_path(), EcnCodepoint::NotEct),
    &mut v1_pkt,
    |_| 0,
  );
  assert!(
    !pair.server.is_over(),
    "wrong-version packet must be silently skipped"
  );

  // Complete full handshake under ALT_VERSION.
  let mut now = t1;
  for _ in 0..6 {
    let s_out = drain_tx(&mut pair.server, now);
    for (_, bytes) in &s_out {
      let mut off = 0usize;
      while off < bytes.len() {
        let (consumed, p) =
          decode_packet_for_version(&bytes[off..], 8, ALT_VERSION).expect("decode alt");
        if let Some(v) = p.version() {
          assert_eq!(v, ALT_VERSION);
        }
        off += consumed;
      }
    }
    now = now.saturating_add(Duration::from_millis(10));
    for (tx, bytes) in s_out {
      pair.deliver_to_client(now, tx.ecn(), bytes);
    }
    let c_out = drain_tx(&mut pair.client, now);
    now = now.saturating_add(Duration::from_millis(10));
    for (tx, bytes) in c_out {
      pair.deliver_to_server(now, tx.ecn(), bytes);
    }
    if pair.client.state == Handshake::Confirmed && pair.server.state == Handshake::Confirmed {
      break;
    }
  }
  assert_eq!(pair.client.state, Handshake::Confirmed);
  assert_eq!(pair.server.state, Handshake::Confirmed);
}

#[test]
fn a_handshake_packet_with_a_fault_validates_the_address() {
  let mut pair = Pair::new(Config::for_client(), Config::for_server());
  pair
    .client
    .write_crypto(Level::Initial, vec![0x11; 200])
    .expect("hello");
  let c1 = drain_tx(&mut pair.client, T0);
  let t1 = T0.saturating_add(Duration::from_millis(10));
  for (tx, bytes) in c1 {
    pair.deliver_to_server(t1, tx.ecn(), bytes);
  }
  // Exhaust server's 3x anti-amplification budget completely.
  let _ = drain_tx(&mut pair.server, t1);
  pair.server.own.paths.went(
    Spot::InUse,
    pair.server.own.paths.allows(Spot::InUse) as usize,
  );
  assert_eq!(pair.server.own.paths.allows(Spot::InUse), 0);

  // Client sends an authenticated Handshake packet containing a forbidden frame
  // (HANDSHAKE_DONE is disallowed in Handshake packets -> PROTOCOL_VIOLATION).
  let mut faulty_hs = seal_handshake_packet(
    &pair.c_crypto,
    EndpointRole::Client,
    VERSION_1,
    pair.server_id,
    pair.client_id,
    0,
    &[0x1e], // HANDSHAKE_DONE in Handshake -> PROTOCOL_VIOLATION
  );
  let t2 = t1.saturating_add(Duration::from_millis(10));
  let _ = pair.server.handle_datagram(
    Arrival::new(t2, server_path(), EcnCodepoint::NotEct),
    &mut faulty_hs,
    |_| 0,
  );
  assert_eq!(
    pair.server.own.paths.allows(Spot::InUse),
    u64::MAX,
    "authenticated Handshake packet must validate address even when a frame faults"
  );
  let close_tx = drain_tx(&mut pair.server, t2);
  assert_eq!(
    close_tx.len(),
    1,
    "validated server must immediately emit CONNECTION_CLOSE"
  );
  assert!(drain_events(&mut pair.server).iter().any(|e| matches!(
    e,
    Event::Closed(Reason::OursTransport {
      error: TransportError::ProtocolViolation,
      ..
    })
  )));
}

#[test]
fn a_line_that_throws_marked_packets_away() {
  let mut pair = Pair::new(Config::for_client(), Config::for_server());
  pair
    .client
    .write_crypto(Level::Initial, vec![0x11; 300])
    .expect("hello");

  let mut now = T0;
  let mut marked_dropped = 0usize;
  let mut unmarked_delivered = 0usize;

  for _ in 0..40 {
    let c_out = drain_tx(&mut pair.client, now);
    now = now.saturating_add(Duration::from_millis(10));
    for (tx, bytes) in c_out {
      if tx.ecn() != EcnCodepoint::NotEct {
        marked_dropped += 1;
      } else {
        unmarked_delivered += 1;
        pair.deliver_to_server(now, tx.ecn(), bytes);
      }
    }

    let s_out = drain_tx(&mut pair.server, now);
    now = now.saturating_add(Duration::from_millis(10));
    for (tx, bytes) in s_out {
      if tx.ecn() != EcnCodepoint::NotEct {
        marked_dropped += 1;
      } else {
        unmarked_delivered += 1;
        pair.deliver_to_client(now, tx.ecn(), bytes);
      }
    }

    if pair.client.state == Handshake::Confirmed && pair.server.state == Handshake::Confirmed {
      break;
    }

    let next_dl = match (pair.client.deadline(), pair.server.deadline()) {
      (Some(a), Some(b)) => Some(a.min(b)),
      (a, b) => a.or(b),
    };
    let Some(dl) = next_dl else {
      break;
    };
    now = now.max(dl);
    pair.client.handle_deadline(now);
    pair.server.handle_deadline(now);
  }

  assert!(marked_dropped > 0, "normal flights must try ECN first");
  assert!(
    unmarked_delivered > 0,
    "PTO probes must be sent NotEct and arrive"
  );
  assert_eq!(pair.client.state, Handshake::Confirmed);
  assert_eq!(pair.server.state, Handshake::Confirmed);

  // Drive a third ECN-marked flight that is dropped so ECN turns off after the 3rd PTO.
  // Verify once recovery sees 3 consecutive PTOs on marked flights, ECN disables cleanly.
  let mut ecn_off_client = false;
  for _ in 0..8 {
    if !pair.client.packets.recovery.ecn_capable() {
      ecn_off_client = true;
      break;
    }
    pair.client.own.wants_ping = true;
    let out = drain_tx(&mut pair.client, now);
    for (tx, _) in out {
      if tx.ecn() != EcnCodepoint::NotEct {
        marked_dropped += 1;
      }
    }
    if let Some(dl) = pair.client.deadline() {
      now = now.max(dl);
      pair.client.handle_deadline(now);
      let probes = drain_tx(&mut pair.client, now);
      for (tx, _) in probes {
        assert_eq!(
          tx.ecn(),
          EcnCodepoint::NotEct,
          "every PTO probe must be NotEct"
        );
      }
    }
  }
  assert!(marked_dropped > 0, "marked flights were dropped");
  assert!(
    ecn_off_client,
    "ECN must turn off after three PTOs with no marked ACK"
  );
}

// ── 4x4 State Table (Handshake x End) ────────────────────────────────────────

fn build_client_in_state(hs: Handshake, end: EndState) -> (Pair, Time) {
  let mut pair = Pair::new(Config::for_client(), Config::for_server());
  let mut now = T0;

  match hs {
    Handshake::First => {
      pair
        .client
        .write_crypto(Level::Initial, vec![0x11; 100])
        .expect("hello");
      let _ = drain_tx(&mut pair.client, now);
    }
    Handshake::Keys => {
      pair
        .client
        .write_crypto(Level::Initial, vec![0x11; 100])
        .expect("hello");
      let c1 = drain_tx(&mut pair.client, now);
      now = now.saturating_add(Duration::from_millis(10));
      for (tx, bytes) in c1 {
        pair.deliver_to_server(now, tx.ecn(), bytes);
      }
      // Deliver only a minimal server Initial PING so client transitions First -> Keys.
      let srv_init = seal_initial_packet(
        &pair.s_crypto,
        EndpointRole::Server,
        VERSION_1,
        &pair.first_id,
        pair.client_id,
        pair.server_id,
        &[],
        0,
        &[0x01],
        0,
      );
      now = now.saturating_add(Duration::from_millis(10));
      let mut d = srv_init;
      let _ = pair.client.handle_datagram(
        Arrival::new(now, client_path(), EcnCodepoint::NotEct),
        &mut d,
        |_| 0,
      );
      assert_eq!(pair.client.state, Handshake::Keys);
    }
    Handshake::Complete => {
      pair
        .client
        .write_crypto(Level::Initial, vec![0x11; 100])
        .expect("hello");
      let c1 = drain_tx(&mut pair.client, now);
      now = now.saturating_add(Duration::from_millis(10));
      for (tx, bytes) in c1 {
        pair.deliver_to_server(now, tx.ecn(), bytes);
      }
      let s1 = drain_tx(&mut pair.server, now);
      now = now.saturating_add(Duration::from_millis(10));
      for (tx, bytes) in s1 {
        pair.deliver_to_client(now, tx.ecn(), bytes);
      }
      assert_eq!(pair.client.state, Handshake::Complete);
    }
    Handshake::Confirmed => {
      now = pair.drive_clean_handshake();
      assert_eq!(pair.client.state, Handshake::Confirmed);
    }
  }

  match end {
    EndState::Open => {}
    EndState::Closing => {
      assert!(pair.client.close(now, 7, b"closing".to_vec()));
      assert_eq!(pair.client.own.end.state(), EndState::Closing);
    }
    EndState::Draining => {
      let mut cc_buf = [0u8; 32];
      let cc = ConnectionCloseFrame::transport(TransportError::NoError.code(), 0, &[]).expect("cc");
      let cc_len = Frame::ConnectionClose(cc).encode(&mut cc_buf).expect("enc");
      let pkt = if hs == Handshake::Confirmed {
        seal_short_packet(
          &pair.s_crypto,
          EndpointRole::Server,
          pair.client_id,
          90,
          &cc_buf[..cc_len],
        )
      } else {
        seal_initial_packet(
          &pair.s_crypto,
          EndpointRole::Server,
          VERSION_1,
          &pair.first_id,
          pair.client_id,
          pair.server_id,
          &[],
          90,
          &cc_buf[..cc_len],
          0,
        )
      };
      pair.deliver_to_client(now, EcnCodepoint::NotEct, pkt);
      assert_eq!(pair.client.own.end.state(), EndState::Draining);
    }
    EndState::Over => {
      pair.client.own.end.stop(Reason::Idle);
      assert!(pair.client.is_over());
    }
  }

  (pair, now)
}

#[test]
fn state_table_four_handshake_by_four_end_states() {
  for hs in [
    Handshake::First,
    Handshake::Keys,
    Handshake::Complete,
    Handshake::Confirmed,
  ] {
    for end in [
      EndState::Open,
      EndState::Closing,
      EndState::Draining,
      EndState::Over,
    ] {
      let (mut pair, now) = build_client_in_state(hs, end);
      assert_check(&pair.client);

      // local_parameters always succeeds with a 256B buffer and returns None for tiny buffer.
      let mut pbuf = [0u8; 256];
      assert!(pair.client.local_parameters(9, &mut pbuf).is_some());
      assert_eq!(pair.client.local_parameters(9, &mut pbuf[..2]), None);

      // path() and is_over() match state.
      assert_eq!(*pair.client.path(), client_path());
      assert_eq!(pair.client.is_over(), end == EndState::Over);

      // close with out-of-range code (> 2^62 - 1) always returns false without mutating.
      assert!(!pair.client.close(now, crate::varint::MAX + 1, vec![]));

      // poll_transmit with out < 1200 or segments == 0 returns None.
      let mut tiny = [0u8; 64];
      assert!(
        pair
          .client
          .poll_transmit(now, |_| {}, &mut tiny, 1)
          .is_none()
      );
      let mut full = [0u8; 1_200];
      assert!(
        pair
          .client
          .poll_transmit(now, |_| {}, &mut full, 0)
          .is_none()
      );

      // Non-Open states reject write_crypto and bring_next_keys, and Over emits nothing.
      if end != EndState::Open {
        assert_eq!(
          pair.client.write_crypto(Level::Data, vec![1]),
          Err((vec![1], CryptoError::Discarded))
        );
        let (_, dp) = pair
          .c_crypto
          .keys(PacketType::OneRtt, EndpointRole::Client, DATA_SECRET);
        assert!(!pair.client.bring_next_keys(dp));
        assert!(!pair.client.close(now, 1, vec![]));
      }
      if end == EndState::Over {
        assert_eq!(pair.client.deadline(), None);
        assert!(drain_tx(&mut pair.client, now).is_empty());
      }

      // Incoming fixed-bit-0 garbage is passed over in every cell, while an
      // early 1-RTT packet (0x41) is kept only while Open before handshake completion.
      let mut fixed_zero = [0x00u8; 64];
      assert_eq!(
        pair.client.handle_datagram(
          Arrival::new(now, client_path(), EcnCodepoint::NotEct),
          &mut fixed_zero,
          |_| 0,
        ),
        Handled::Whole
      );
      let mut early_one_rtt = [0x41u8; 64];
      let expected_early =
        if end == EndState::Open && matches!(hs, Handshake::First | Handshake::Keys) {
          Handled::Rest(0)
        } else {
          Handled::Whole
        };
      assert_eq!(
        pair.client.handle_datagram(
          Arrival::new(now, client_path(), EcnCodepoint::NotEct),
          &mut early_one_rtt,
          |_| 0,
        ),
        expected_early
      );
      assert_eq!(
        pair.client.handle_rest(
          now,
          Arrival::new(now, client_path(), EcnCodepoint::NotEct),
          &mut fixed_zero,
          |_| 0,
        ),
        Handled::Whole
      );

      // Draining and Over advance cleanly at deadline to Over.
      if matches!(end, EndState::Closing | EndState::Draining) {
        let dl = pair.client.deadline().expect("3*PTO timer");
        pair.client.handle_deadline(dl);
        assert!(pair.client.is_over());
        assert_eq!(pair.client.deadline(), None);
      }
      assert_check(&pair.client);
    }
  }
}

// ── Protocol invariants & specification edge coverage ────────────────────────

#[test]
fn client_initial_keys_discarded_strictly_after_sealing_coalesced_initial_and_handshake() {
  let mut pair = Pair::new(Config::for_client(), Config::for_server());
  pair
    .client
    .write_crypto(Level::Initial, vec![0x11; 100])
    .expect("hello");
  let c1 = drain_tx(&mut pair.client, T0);
  let t1 = T0.saturating_add(Duration::from_millis(10));
  for (tx, bytes) in c1 {
    pair.deliver_to_server(t1, tx.ecn(), bytes);
  }
  let s1 = drain_tx(&mut pair.server, t1);
  let t2 = t1.saturating_add(Duration::from_millis(10));
  for (tx, bytes) in s1 {
    pair.deliver_to_client(t2, tx.ecn(), bytes);
  }
  // Client now holds Initial (with due ACK) + Handshake (with Finished) + 1-RTT.
  assert!(pair.client.packets.levels.has(PacketType::Initial));
  assert!(pair.client.packets.levels.has(PacketType::Handshake));

  let c2 = drain_tx(&mut pair.client, t2);
  assert!(!c2.is_empty());
  // First datagram coalesces Initial ACK + Handshake Finished and is padded to 1,200B.
  let mut saw_initial = false;
  let mut saw_handshake = false;
  let mut first_dcid = None;
  for item in decode_datagram(&c2[0].1, 8) {
    let p = item.expect("valid coalesced packet");
    match p {
      ProtectedPacket::Initial(i) => {
        saw_initial = true;
        first_dcid = Some(i.dcid());
      }
      ProtectedPacket::Handshake(h) => {
        saw_handshake = true;
        if let Some(d) = first_dcid {
          assert_eq!(h.dcid(), d, "coalesced packets must share DCID");
        }
      }
      _ => {}
    }
  }
  assert!(
    saw_initial && saw_handshake,
    "Initial and Handshake must coalesce and seal cleanly"
  );
  assert!(
    !pair.client.packets.levels.has(PacketType::Initial),
    "Initial keys must be discarded immediately after sealing the first Handshake packet"
  );
  // Both coalesced packets must open on the server (proving Initial was sealed before discard!).
  let t3 = t2.saturating_add(Duration::from_millis(10));
  for (tx, bytes) in c2 {
    pair.deliver_to_server(t3, tx.ecn(), bytes);
  }
  assert_eq!(pair.server.state, Handshake::Confirmed);
}

#[test]
fn unopened_datagram_does_not_advance_heard_or_idle_timer() {
  let mut pair = Pair::new(
    Config::for_client().with_idle(Duration::from_secs(10)),
    Config::for_server().with_idle(Duration::from_secs(10)),
  );
  let now = pair.drive_clean_handshake();
  let heard_before = pair.server.heard;
  let dl_before = pair.server.deadline().expect("idle deadline");

  // Send a corrupted 1-RTT packet 5 seconds later.
  let t_bad = now.saturating_add(Duration::from_secs(5));
  let mut bad = seal_short_packet(
    &pair.c_crypto,
    EndpointRole::Client,
    pair.server_id,
    200,
    &[0x01],
  );
  let last = bad.len() - 1;
  bad[last] ^= 0xff;
  let _ = pair.server.handle_datagram(
    Arrival::new(t_bad, server_path(), EcnCodepoint::NotEct),
    &mut bad,
    |_| 0,
  );
  assert_eq!(
    pair.server.heard, heard_before,
    "unopened datagram must not move heard"
  );
  assert_eq!(
    pair.server.deadline(),
    Some(dl_before),
    "unopened datagram must not move idle deadline"
  );

  // Send a valid packet, then replay an exact duplicate 4 seconds later -> idle deadline stays put.
  let t_ok = now.saturating_add(Duration::from_secs(1));
  let valid = seal_short_packet(
    &pair.c_crypto,
    EndpointRole::Client,
    pair.server_id,
    201,
    &[0x01],
  );
  let mut copy1 = valid.clone();
  let _ = pair.server.handle_datagram(
    Arrival::new(t_ok, server_path(), EcnCodepoint::NotEct),
    &mut copy1,
    |_| 0,
  );
  let _ = drain_tx(&mut pair.server, t_ok);
  let dl_after_valid = pair.server.deadline().expect("updated idle deadline");
  let heard_after_valid = pair.server.heard;

  let t_dup = t_ok.saturating_add(Duration::from_secs(4));
  let mut copy2 = valid;
  let _ = pair.server.handle_datagram(
    Arrival::new(t_dup, server_path(), EcnCodepoint::NotEct),
    &mut copy2,
    |_| 0,
  );
  assert_eq!(
    pair.server.heard, heard_after_valid,
    "duplicate must not move heard"
  );
  assert_eq!(
    pair.server.deadline(),
    Some(dl_after_valid),
    "duplicate must not extend idle timer"
  );
}

#[test]
fn server_blocked_by_anti_amplification_has_no_overdue_deadline() {
  let mut pair = Pair::new(Config::for_client(), Config::for_server());
  pair
    .client
    .write_crypto(Level::Initial, vec![0x11; 200])
    .expect("hello");
  let c1 = drain_tx(&mut pair.client, T0);
  // Feed client's 1,200B Initial -> server gets 3,600B allowance.
  for (tx, bytes) in c1 {
    pair.deliver_to_server(T0, tx.ecn(), bytes);
  }
  // Queue a large Handshake flight so server exhausts 3,600B allowance.
  pair
    .server
    .write_crypto(Level::Handshake, vec![0x33; 4_000])
    .expect("large flight");
  let sent = drain_tx(&mut pair.server, T0);
  let total_sent: usize = sent.iter().map(|(_, b)| b.len()).sum();
  assert!(
    total_sent <= 3_600,
    "server must stay within 3x anti-amplification"
  );

  // Exhaust remaining allowance to 0 (< MIN_ACK_ALLOWS and < INITIAL_DATAGRAM).
  pair.server.own.paths.went(
    Spot::InUse,
    pair.server.own.paths.allows(Spot::InUse) as usize,
  );
  assert_eq!(pair.server.own.paths.allows(Spot::InUse), 0);

  // Recovery PTO must stay suppressed while allows < 1,200: advancing well past
  // the initial PTO must neither arm probes nor leave an overdue deadline.
  let t_pto = T0.saturating_add(Duration::from_secs(3));
  pair.server.handle_deadline(t_pto);
  assert!(drain_tx(&mut pair.server, t_pto).is_empty());
  assert_eq!(pair.server.probes, [0, 0, 0]);
  assert_deadline_after(&pair.server, t_pto);

  // A pending delayed ACK deadline must also stay suppressed while allows < 128
  // so an unvalidated blocked server never spins on an unsent ACK.
  let (dh, dp) = pair
    .s_crypto
    .keys(PacketType::OneRtt, EndpointRole::Server, DATA_SECRET);
  let dp_next = dp.next_generation();
  pair.server.install_data(dh, dp, dp_next, 500);
  assert!(
    pair
      .server
      .packets
      .received
      .insert(Space::Data, t_pto, 99, true, EcnCodepoint::NotEct)
  );
  assert!(
    pair
      .server
      .packets
      .received
      .ack_deadline(Space::Data)
      .is_some()
  );
  let t_ack = t_pto.saturating_add(Duration::from_millis(100));
  pair.server.handle_deadline(t_ack);
  assert!(drain_tx(&mut pair.server, t_ack).is_empty());
  assert_deadline_after(&pair.server, t_ack);
  assert_check(&pair.server);
}

#[test]
fn kept_early_datagram_credits_anti_amplification_once() {
  let mut pair = Pair::new(Config::for_client(), Config::for_server());
  // Build a 1,200B coalesced datagram: [Initial(hello), 1-RTT(PING)] arriving before server completes.
  let c_init = seal_initial_packet(
    &pair.c_crypto,
    EndpointRole::Client,
    VERSION_1,
    &pair.first_id,
    pair.first_id,
    pair.client_id,
    &[],
    0,
    &[0x01],
    1_170,
  );
  let c_1rtt = seal_short_packet(
    &pair.c_crypto,
    EndpointRole::Client,
    pair.first_id,
    0,
    &[0x01],
  );
  let mut dgram = Vec::with_capacity(c_init.len() + c_1rtt.len());
  dgram.extend_from_slice(&c_init);
  dgram.extend_from_slice(&c_1rtt);
  let dgram_len = dgram.len();
  assert!(dgram_len >= INITIAL_DATAGRAM as usize);

  let arr = Arrival::new(T0, server_path(), EcnCodepoint::NotEct);
  let h = pair.server.handle_datagram(arr, &mut dgram, |_| 0);
  let Handled::Rest(off) = h else {
    panic!("expected 1-RTT tail to be kept as Rest");
  };
  let allows_after_first = pair.server.own.paths.allows(Spot::InUse);
  assert_eq!(allows_after_first, (dgram_len as u64) * 3);

  // Replay kept tail via handle_rest -> anti-amplification budget MUST NOT increase!
  let _ = pair.server.handle_rest(
    T0.saturating_add(Duration::from_millis(5)),
    arr,
    &mut dgram[off..],
    |_| 0,
  );
  assert_eq!(
    pair.server.own.paths.allows(Spot::InUse),
    allows_after_first,
    "handle_rest must never re-credit anti-amplification bytes"
  );
}

#[test]
fn stateless_reset_detected_on_unopened_first_packet_and_silent_drain() {
  let mut pair = Pair::new(Config::for_client(), Config::for_server());
  let now = pair.drive_clean_handshake();

  // Build a genuine stateless reset packet matching the server's advertised token.
  let mut reset_pkt = [0u8; 64];
  let chance = [0x5au8; RESET_CHANCE_LEN];
  let rlen =
    write_reset(&pair.s_crypto, &pair.server_id, 64, &chance, &mut reset_pkt).expect("write reset");
  assert!(rlen >= 21);

  let mut d = reset_pkt[..rlen].to_vec();
  let h = pair.client.handle_datagram(
    Arrival::new(now, client_path(), EcnCodepoint::NotEct),
    &mut d,
    |_| 0,
  );
  assert_eq!(h, Handled::Whole);
  assert_eq!(pair.client.own.end.state(), EndState::Draining);
  assert!(
    drain_tx(&mut pair.client, now).is_empty(),
    "stateless reset must enter draining silently"
  );
  assert_eq!(
    drain_events(&mut pair.client),
    vec![Event::Closed(Reason::Reset)]
  );
}

#[test]
fn protocol_edges_coalesced_crypto_end_role_frames_and_params() {
  // 1. Target::new rejects short our_id (< 4), short first_id (< 8), and > 512B token.
  assert!(Target::new(cid(1, 3), cid(2, 8), client_path(), &[]).is_none());
  assert!(Target::new(cid(1, 4), cid(2, 7), client_path(), &[]).is_none());
  assert!(Target::new(cid(1, 4), cid(2, 8), client_path(), &[0u8; 513]).is_none());
  assert!(Target::new(cid(1, 4), cid(2, 8), client_path(), &[0u8; 512]).is_some());

  // 2. Retry with token > 512 octets ends with Reason::LongToken.
  let c_crypto = Plain::new(1);
  let s_crypto = Plain::new(2);
  let target = Target::new(cid(0xc4, 8), cid(0xf4, 8), client_path(), &[]).expect("target");
  let mut c_long = Connection::<Client, Plain, Vec<u8>, Global>::connect_in(
    T0,
    &Config::for_client(),
    c_crypto,
    target,
    Global,
  )
  .expect("client");
  let mut long_retry = [0u8; 700];
  let lrlen = write_retry(
    &s_crypto,
    &cid(0xf4, 8),
    cid(0xc4, 8),
    cid(0x74, 8),
    &[0xaa; 513],
    &mut long_retry,
  )
  .expect("long retry");
  let _ = c_long.handle_datagram(
    Arrival::new(T0, client_path(), EcnCodepoint::NotEct),
    &mut long_retry[..lrlen],
    |_| 0,
  );
  assert!(c_long.is_over());
  assert_eq!(
    drain_events(&mut c_long),
    vec![Event::Closed(Reason::LongToken)]
  );

  // 3. Server receiving HANDSHAKE_DONE or NEW_TOKEN closes with PROTOCOL_VIOLATION.
  for bad_frame in [
    Frame::HandshakeDone,
    Frame::NewToken(NewTokenFrame::new(b"t").unwrap()),
  ] {
    let mut pair = Pair::new(Config::for_client(), Config::for_server());
    let now = pair.drive_clean_handshake();
    let mut fbuf = [0u8; 32];
    let flen = bad_frame.encode(&mut fbuf).expect("enc");
    let pkt = seal_short_packet(
      &pair.c_crypto,
      EndpointRole::Client,
      pair.server_id,
      77,
      &fbuf[..flen],
    );
    pair.deliver_to_server(now, EcnCodepoint::NotEct, pkt);
    assert!(pair.s_events.iter().any(|e| matches!(
      e,
      Event::Closed(Reason::OursTransport {
        error: TransportError::ProtocolViolation,
        ..
      })
    )));
  }

  // 4. Client discards server Initial with non-zero token without closing (RFC 9000 §17.2.2).
  let mut pair = Pair::new(Config::for_client(), Config::for_server());
  let mut tok_init = seal_initial_packet(
    &pair.s_crypto,
    EndpointRole::Server,
    VERSION_1,
    &pair.first_id,
    pair.client_id,
    pair.server_id,
    b"illegal-server-token",
    0,
    &[0x01],
    0,
  );
  let _ = pair.client.handle_datagram(
    Arrival::new(T0, client_path(), EcnCodepoint::NotEct),
    &mut tok_init,
    |_| 0,
  );
  assert_eq!(pair.client.state, Handshake::First);
  assert!(!pair.client.is_over());

  // 5. Server discards undersized (< 1,200B) Initial without closing after first packet opened.
  pair
    .client
    .write_crypto(Level::Initial, vec![0x11; 100])
    .expect("hello");
  let c1 = drain_tx(&mut pair.client, T0);
  for (tx, bytes) in c1 {
    pair.deliver_to_server(T0, tx.ecn(), bytes);
  }
  let mut short_init = seal_initial_packet(
    &pair.c_crypto,
    EndpointRole::Client,
    VERSION_1,
    &pair.first_id,
    pair.first_id,
    pair.client_id,
    &[],
    5,
    &[0x01],
    0,
  );
  assert!(short_init.len() < INITIAL_DATAGRAM as usize);
  let _ = pair.server.handle_datagram(
    Arrival::new(T0, server_path(), EcnCodepoint::NotEct),
    &mut short_init,
    |_| 0,
  );
  assert!(!pair.server.is_over());

  // 6. Decryption failure on first coalesced packet still opens a valid second packet,
  //    and closing on the first coalesced packet skips the second packet.
  let mut pair2 = Pair::new(Config::for_client(), Config::for_server());
  let now2 = pair2.drive_clean_handshake();
  let mut bad_init = seal_initial_packet(
    &pair2.s_crypto,
    EndpointRole::Server,
    VERSION_1,
    &pair2.first_id,
    pair2.client_id,
    pair2.server_id,
    &[],
    9,
    &[0x01],
    64,
  );
  let bl = bad_init.len() - 1;
  bad_init[bl] ^= 0xff;
  let good_1rtt = seal_short_packet(
    &pair2.s_crypto,
    EndpointRole::Server,
    pair2.client_id,
    60,
    &[0x01],
  );
  let mut coal = Vec::new();
  coal.extend_from_slice(&bad_init);
  coal.extend_from_slice(&good_1rtt);
  let heard_before = pair2.client.heard;
  let t_coal = now2.saturating_add(Duration::from_millis(25));
  pair2.deliver_to_client(t_coal, EcnCodepoint::NotEct, coal);
  assert_eq!(
    pair2.client.heard, t_coal,
    "second coalesced packet must open after bad first"
  );
  assert_ne!(heard_before, t_coal);

  // 7. fail(now, alert) closes with CRYPTO_ERROR(alert) and frame type 0x06.
  pair2.client.fail(t_coal, 0x2a);
  assert!(
    drain_events(&mut pair2.client).contains(&Event::Closed(Reason::OursTransport {
      error: TransportError::CryptoError(0x2a),
      frame: 0x06,
    }))
  );

  // 8. peer_parameters with mismatched initial_source_connection_id or duplicate param ->
  //    TRANSPORT_PARAMETER_ERROR (0x08).
  let mut pair3 = Pair::new(Config::for_client(), Config::for_server());
  let c_init = seal_initial_packet(
    &pair3.c_crypto,
    EndpointRole::Client,
    VERSION_1,
    &pair3.first_id,
    pair3.first_id,
    pair3.client_id,
    &[],
    0,
    &[0x01],
    INITIAL_DATAGRAM as usize,
  );
  let mut d = c_init;
  let _ = pair3.server.handle_datagram(
    Arrival::new(T0, server_path(), EcnCodepoint::NotEct),
    &mut d,
    |_| 0,
  );
  let bad_tp = TransportParameters::new().with_initial_source_connection_id(Some(cid(0x99, 8)));
  let mut tp_buf = [0u8; 128];
  let tp_len =
    transport_params::encode(&bad_tp, EndpointRole::Client, 1, &mut tp_buf).expect("enc tp");
  pair3
    .server
    .peer_parameters(T0, &tp_buf[..tp_len], EarlyData::NotSent);
  assert_eq!(
    drain_events(&mut pair3.server),
    vec![Event::Closed(Reason::OursTransport {
      error: TransportError::TransportParameterError,
      frame: 0x06,
    })]
  );

  // 9. Client accepts server preferred_address and disable_active_migration cleanly.
  let mut pair4 = Pair::new(
    Config::for_client().with_may_move(false),
    Config::for_server().with_may_move(false),
  );
  let mut lp = [0u8; 256];
  let lp_len = pair4.client.local_parameters(3, &mut lp).expect("lp");
  let decoded_lp =
    transport_params::decode(&lp[..lp_len], EndpointRole::Client).expect("decode lp");
  assert!(decoded_lp.disable_active_migration());

  let pref = PreferredAddress::new(
    core::net::SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 99), 443),
    core::net::SocketAddrV6::new(core::net::Ipv6Addr::LOCALHOST, 443, 0, 0),
    cid(0x61, 8),
    [0x61; 16],
  )
  .expect("pref");
  let mut srv_init = seal_initial_packet(
    &pair4.s_crypto,
    EndpointRole::Server,
    VERSION_1,
    &pair4.first_id,
    pair4.client_id,
    pair4.server_id,
    &[],
    0,
    &[0x01],
    0,
  );
  let _ = pair4.client.handle_datagram(
    Arrival::new(T0, client_path(), EcnCodepoint::NotEct),
    &mut srv_init,
    |_| 0,
  );
  let pref_tp = TransportParameters::new()
    .with_original_destination_connection_id(Some(pair4.first_id))
    .with_initial_source_connection_id(Some(pair4.server_id))
    .with_stateless_reset_token(Some([0x11; 16]))
    .with_preferred_address(Some(pref));
  let pref_len =
    transport_params::encode(&pref_tp, EndpointRole::Server, 4, &mut tp_buf).expect("enc pref");
  pair4
    .client
    .peer_parameters(T0, &tp_buf[..pref_len], EarlyData::NotSent);
  assert!(!pair4.client.is_over());
  assert_eq!(pair4.client.own.ids.theirs(1), Some(cid(0x61, 8)));

  // 10. AEAD seal limit exhaustion terminates immediately with AEAD_LIMIT_REACHED.
  let tiny_aead = Plain::new(1).with_limits(KeyLimits::new(1, 2));
  let mut pair5 = Pair::with_crypto(
    Config::for_client(),
    Config::for_server(),
    tiny_aead,
    Plain::new(2),
    &[],
  );
  pair5
    .client
    .write_crypto(Level::Initial, vec![0x11; 2_000])
    .expect("large hello");
  let _ = drain_tx(&mut pair5.client, T0);
  assert!(pair5.client.is_over());
  assert_eq!(
    drain_events(&mut pair5.client),
    vec![Event::Closed(Reason::OursTransport {
      error: TransportError::AeadLimitReached,
      frame: 0,
    })]
  );

  // 11. Peer using zero-length CID completes handshake cleanly.
  let c_empty = Plain::new(1);
  let s_empty = Plain::new(2);
  let t_empty = Target::new(cid(0xc5, 8), cid(0xf5, 8), client_path(), &[]).expect("target");
  let mut cli_e = Connection::<Client, Plain, Vec<u8>, Global>::connect_in(
    T0,
    &Config::for_client(),
    c_empty,
    t_empty,
    Global,
  )
  .expect("cli_e");
  let mut srv_init_empty = seal_initial_packet(
    &s_empty,
    EndpointRole::Server,
    VERSION_1,
    &cid(0xf5, 8),
    cid(0xc5, 8),
    ConnectionId::EMPTY,
    &[],
    0,
    &[0x01],
    0,
  );
  let _ = cli_e.handle_datagram(
    Arrival::new(T0, client_path(), EcnCodepoint::NotEct),
    &mut srv_init_empty,
    |_| 0,
  );
  let empty_tp = TransportParameters::new()
    .with_original_destination_connection_id(Some(cid(0xf5, 8)))
    .with_initial_source_connection_id(Some(ConnectionId::EMPTY));
  let elen =
    transport_params::encode(&empty_tp, EndpointRole::Server, 5, &mut tp_buf).expect("enc empty");
  cli_e.peer_parameters(T0, &tp_buf[..elen], EarlyData::NotSent);
  assert!(!cli_e.is_over());
  assert_eq!(cli_e.own.ids.theirs(0), Some(ConnectionId::EMPTY));
  assert_check(&cli_e);
}

#[test]
fn closing_to_draining_on_peer_close_behind_other_frames_and_ack_in_front() {
  let mut pair = Pair::new(Config::for_client(), Config::for_server());
  let now = pair.drive_clean_handshake();

  // Deliver a valid ack-eliciting packet to client so client has a due ACK, then close.
  let ping_pkt = seal_short_packet(
    &pair.s_crypto,
    EndpointRole::Server,
    pair.client_id,
    70,
    &[0x01],
  );
  pair.deliver_to_client(now, EcnCodepoint::NotEct, ping_pkt);
  assert!(pair.client.close(now, 33, b"bye".to_vec()));
  let close_tx = drain_tx(&mut pair.client, now);
  assert_eq!(close_tx.len(), 1);
  assert_eq!(pair.client.own.end.state(), EndState::Closing);

  // Verify the close packet places ACK ahead of CONNECTION_CLOSE and works on server.
  let (dh, dp) = pair
    .s_crypto
    .keys(PacketType::OneRtt, EndpointRole::Server, DATA_SECRET);
  let mut lv = crate::keys::levels::Levels::<Plain>::new();
  lv.install_data(dh, dp, dp.next_generation(), 100);
  lv.complete();
  lv.confirm();
  let mut copy = close_tx[0].1.clone();
  let opened = lv
    .open(
      now,
      Duration::from_millis(100),
      PacketType::OneRtt,
      1 + pair.server_id.len(),
      None,
      &mut copy,
    )
    .expect("open close");
  let frames: Vec<_> = decode_payload(&copy[opened.payload()])
    .expect("payload")
    .collect::<Result<Vec<_>, _>>()
    .expect("frames");
  assert!(frames.iter().any(
    |f| matches!(f, Frame::ConnectionClose(cc) if cc.is_application() && cc.error_code() == 33)
  ));
  if let Some(ack_pos) = frames.iter().position(|f| matches!(f, Frame::Ack(_))) {
    let cc_pos = frames
      .iter()
      .position(|f| matches!(f, Frame::ConnectionClose(_)))
      .expect("cc");
    assert!(ack_pos < cc_pos, "ACK must precede CONNECTION_CLOSE");
  }

  // While client is Closing, send a server packet with PING + CONNECTION_CLOSE ->
  // client moves Closing -> Draining and stops sending further closes.
  let mut payload = vec![0x01u8]; // PING
  let cc = ConnectionCloseFrame::application(99, b"peer-bye").expect("cc");
  let mut ccb = [0u8; 32];
  let ccl = Frame::ConnectionClose(cc).encode(&mut ccb).expect("enc");
  payload.extend_from_slice(&ccb[..ccl]);
  let s_close = seal_short_packet(
    &pair.s_crypto,
    EndpointRole::Server,
    pair.client_id,
    71,
    &payload,
  );
  pair.deliver_to_client(
    now.saturating_add(Duration::from_millis(5)),
    EcnCodepoint::NotEct,
    s_close,
  );
  assert_eq!(pair.client.own.end.state(), EndState::Draining);
  assert!(
    drain_tx(
      &mut pair.client,
      now.saturating_add(Duration::from_millis(10))
    )
    .is_empty()
  );
  let _ = StreamFrame::new(0, 0, &[], false);
  let _ = StreamDir::Bidi;
}

#[test]
fn server_with_initial_and_handshake_keys_grows_window_on_continuous_stream() {
  fn run_stream(alg: CongestionAlgorithm, keep_early_keys: bool) -> (u64, u64, usize) {
    let total_bytes = if cfg!(miri) { 36 * 1024 } else { 64 * 1024 };
    let limits = Limits::new()
      .with_congestion(alg)
      .with_connection_window(256 * 1024)
      .with_stream_window(256 * 1024)
      .with_max_local_bidi_streams(4)
      .with_max_peer_bidi_streams(4);
    let mut pair = Pair::new(
      Config::for_client().with_limits(limits),
      Config::for_server().with_limits(limits),
    );
    let mut now = pair.drive_clean_handshake();

    if keep_early_keys {
      let (ih, ip) = pair.s_crypto.initial(&pair.first_id, EndpointRole::Server);
      pair.server.packets.levels.install_initial(ih, ip);
      let (hh, hp) = pair.s_crypto.keys(
        PacketType::Handshake,
        EndpointRole::Server,
        HANDSHAKE_SECRET,
      );
      pair.server.packets.levels.install_handshake(hh, hp);
      assert!(pair.server.packets.levels.has(PacketType::Initial));
      assert!(pair.server.packets.levels.has(PacketType::Handshake));
      assert!(pair.server.packets.levels.has(PacketType::OneRtt));
    }

    let sid = pair
      .server
      .packets
      .streams
      .open(StreamDir::Bidi)
      .expect("open server bidi stream");
    pair
      .server
      .packets
      .streams
      .send(sid, vec![0xab; total_bytes])
      .expect("queue continuous stream");
    let initial_win = pair.server.packets.recovery.window();

    let mut rx_bytes = 0usize;
    for _ in 0..96 {
      // Emit one paced burst per round (stopping at the pacer rather than
      // filling the window) so an erroneous `recovery.idle()` on empty
      // Initial/Handshake levels stalls paced window growth.
      let s_flight = drain_tx(&mut pair.server, now);
      if s_flight.is_empty() {
        break;
      }
      let arr_t = now.saturating_add(Duration::from_millis(10));
      for (tx, mut bytes) in s_flight {
        let _ = pair.client.handle_datagram(
          Arrival::new(arr_t, client_path(), tx.ecn()),
          &mut bytes,
          |lent| match lent {
            Lent::Stream(p) => {
              rx_bytes = rx_bytes.saturating_add(p.octets().len());
              p.octets().len()
            }
            _ => 0,
          },
        );
      }

      let ack_t = arr_t.saturating_add(Duration::from_millis(1));
      let mut c_acks = drain_tx(&mut pair.client, ack_t);
      if c_acks.is_empty()
        && let Some(dl) = pair.client.deadline()
        && dl <= ack_t.saturating_add(Duration::from_millis(30))
      {
        pair.client.handle_deadline(dl);
        c_acks = drain_tx(&mut pair.client, dl);
      }
      now = ack_t.saturating_add(Duration::from_millis(10));
      for (tx, mut bytes) in c_acks {
        let _ = pair.server.handle_datagram(
          Arrival::new(now, server_path(), tx.ecn()),
          &mut bytes,
          |_| 0,
        );
      }
      if rx_bytes >= total_bytes {
        break;
      }
    }

    (initial_win, pair.server.packets.recovery.window(), rx_bytes)
  }

  let expected_bytes = if cfg!(miri) { 36 * 1024 } else { 64 * 1024 };
  for alg in [CongestionAlgorithm::Cubic, CongestionAlgorithm::NewReno] {
    let (init_with, win_with, rx_with) = run_stream(alg, true);
    let (init_without, win_without, rx_without) = run_stream(alg, false);
    assert_eq!(init_with, init_without);
    assert_eq!(rx_with, expected_bytes);
    assert_eq!(rx_without, expected_bytes);
    assert!(
      win_with > init_with,
      "window must grow while streaming with Initial and Handshake keys still present ({alg:?}): {win_with} <= {init_with}"
    );
    assert_eq!(
      win_with, win_without,
      "window growth with idle Initial and Handshake keys must match 1-RTT alone ({alg:?})"
    );
  }
}

#[test]
fn verify_all_ten_handshake_mistakes_and_idle_ruling_turn_red() {
  struct ResetGuard;
  impl Drop for ResetGuard {
    fn drop(&mut self) {
      crate::connection::set_planted_mistake(0);
    }
  }

  let cases: [(u8, &str, fn()); 12] = [
    (
      1,
      "mistake 1: client confirmed by early-data ACK",
      a_client_that_is_complete_keeps_its_handshake_keys,
    ),
    (
      2,
      "mistake 2: Initial keys discarded before datagram sealed",
      client_initial_keys_discarded_strictly_after_sealing_coalesced_initial_and_handshake,
    ),
    (
      3,
      "mistake 3: heard moves on unopened datagram",
      unopened_datagram_does_not_advance_heard_or_idle_timer,
    ),
    (
      4,
      "mistake 4b: anti-amplification server has overdue ACK deadline",
      server_blocked_by_anti_amplification_has_no_overdue_deadline,
    ),
    (
      12,
      "mistake 4a: anti-amplification server fires PTO while blocked",
      server_blocked_by_anti_amplification_has_no_overdue_deadline,
    ),
    (
      5,
      "mistake 5: kept early datagram credits 3x twice",
      kept_early_datagram_credits_anti_amplification_once,
    ),
    (
      6,
      "mistake 6: ACK of kept packet reports zero delay",
      the_first_two_datagrams_change_places,
    ),
    (
      7,
      "mistake 7: peer CID released while still held by path in use",
      an_id_is_asked_back_and_there_is_no_other,
    ),
    (
      8,
      "mistake 8: client Initial close unpadded (60 octets)",
      a_close_with_initial_keys_alone,
    ),
    (
      9,
      "mistake 9: PTO probe marked ECT(0)",
      a_line_that_throws_marked_packets_away,
    ),
    (
      10,
      "mistake 10: client never calls end.completed()",
      an_initial_ping_each_29_seconds,
    ),
    (
      11,
      "ruling: empty Initial/Handshake build calls recovery.idle()",
      server_with_initial_and_handshake_keys_grows_window_on_continuous_stream,
    ),
  ];

  for (id, name, test_fn) in cases {
    let _guard = ResetGuard;
    crate::connection::set_planted_mistake(id);
    let res = std::panic::catch_unwind(test_fn);
    crate::connection::set_planted_mistake(0);
    assert!(
      res.is_err(),
      "{name} (id={id}) MUST fail its test, but passed!"
    );
  }
}
