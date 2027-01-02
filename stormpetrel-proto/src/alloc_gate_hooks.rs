//! Internal hooks exercising Q2 state machines over a caller-supplied
//! `Allocator`, and the keys without any, for the zero-global-allocation arena
//! gate test. Doc-hidden and exempt from semver.

use core::{
  net::{IpAddr, Ipv4Addr, SocketAddr},
  time::Duration,
};
use std::alloc::{Allocator, Global};

use crate::{
  cid::ConnectionId,
  connection::{
    Arrival, Client, Connection, EarlyData, Event, Handled, Path, Server, Target,
    build::{Ask, Why},
    config::Config,
    item::{Control, Item as ConnItem, Lent},
    packet::{Arrived, Packets},
  },
  endpoint::Accepted,
  error::TransportError,
  frame::{
    AckRange, CryptoFrame, EcnCounts, Frame, ResetStreamFrame, StreamDir, StreamFrame,
    decode_frame, encode_ack,
  },
  keys::{
    Crypto, MAX_TOKEN_LEN, Token, TokenAges, TokenFor,
    hollow::{Hollow, HollowKeys},
    levels::Levels,
    protect::Purpose,
    read_token,
    reset::{MIN_RESET_LEN, RESET_CHANCE_LEN, is_reset, last_octets, write_reset},
    retry::{check_retry, write_retry},
    write_token,
  },
  limits::{CongestionAlgorithm, Limits},
  packet::{PacketType, ProtectedPacket, ShortHeader, VERSION_1, decode_packet},
  packet_number,
  received::{EcnCodepoint, Received, Space},
  recovery::{Fate, Recovery, Sent, Settled, View},
  stream::{
    Needed, Streams,
    types::{CryptoError, Item, Level, PeerLimits, StreamId, WhenFull},
  },
  time::Time,
};

const MS: u64 = 1_000_000;
const TWO_MS: u64 = 2 * MS;
const TEN_MS: u64 = 10 * MS;
const TWO_HUNDRED_MS: u64 = 200 * MS;

/// Runs a full Q2 recovery + received-packet lifecycle over `alloc` (both
/// pre-reserved via `with_reserved` and lazily growing via `new_in`), without
/// touching the global allocator.
///
/// Returns `Ok(reserved_bound_octets)` on success, or `Err(reason)` if any
/// invariant or allocation failed.
pub fn exercise_q2_in<A: Allocator + Clone>(alloc: A) -> Result<usize, &'static str> {
  let limits = Limits::new()
    .with_congestion(CongestionAlgorithm::Cubic)
    .with_max_packets_in_flight(32)
    .with_max_items(64);
  let bound = limits.recovery_memory::<u32>().octets();

  // 1. Pre-reserved recovery over the caller's allocator.
  let mut rec = Recovery::<u32, A>::with_reserved(true, limits, alloc.clone())
    .map_err(|_| "with_reserved failed on static arena")?;
  drive_recovery(&mut rec)?;

  // 2. Lazily growing recovery over the caller's allocator.
  let mut lazy = Recovery::<u32, A>::new_in(false, limits, alloc);
  drive_recovery(&mut lazy)?;

  // 3. Received packet tracking (stack-only, zero allocations).
  let mut rx = Received::new(Space::Data);
  let mut ack_buf = [0u8; 64];
  for pn in 0..40u64 {
    let t = Time::from_nanos(pn.saturating_mul(TWO_MS));
    if !rx.insert(t, pn, true, EcnCodepoint::Ect0) {
      return Err("Received::insert rejected fresh packet");
    }
    #[cfg(feature = "simulation")]
    if rx.check().is_err() {
      return Err("Received::check failed during arena gate");
    }
    if rx.should_ack(t)
      && let Some((written, largest)) = rx.write(t, ack_buf.len(), 0, &mut ack_buf)
    {
      if written == 0 {
        return Err("Received::write wrote 0 bytes");
      }
      rx.ack_acked(largest);
    }
  }
  #[cfg(feature = "simulation")]
  {
    let _ = rx.digest();
    let _ = rx.marks();
  }

  Ok(bound)
}

/// Exercises full 16-octet-item recovery rings across all three spaces over
/// `alloc`, returning `(recovery_bound_16, recovery_bound_12, max_memory)`.
pub fn exercise_16b_full_rings_in<A: Allocator + Clone>(
  alloc: A,
) -> Result<(usize, usize, usize), &'static str> {
  let limits = Limits::new()
    .with_max_packets_in_flight(64)
    .with_max_items(256);
  let bound_16 = limits.recovery_memory::<[u8; 16]>().octets();
  let bound_12 = limits.recovery_memory::<Item>().octets();
  let max_mem = limits.max_memory::<[usize; 4]>().octets();

  let mut rec = Recovery::<[u8; 16], A>::with_reserved(true, limits, alloc)
    .map_err(|_| "with_reserved failed for 16-octet item rings")?;

  for space in Space::ALL {
    let pkt_cap = if space == Space::Data {
      limits.max_packets_in_flight()
    } else {
      limits.handshake_packet_cap()
    };
    let item_cap = if space == Space::Data {
      limits.data_item_cap()
    } else {
      limits.handshake_item_cap()
    };
    let per_pkt = (item_cap.checked_div(pkt_cap).unwrap_or(1)).min(255);
    for idx in 0..pkt_cap {
      for k in 0..per_pkt {
        let payload = [
          (idx & 0xff) as u8,
          (k & 0xff) as u8,
          0,
          0,
          0,
          0,
          0,
          0,
          0,
          0,
          0,
          0,
          0,
          0,
          0,
          0,
        ];
        if !rec.item(space, payload) {
          return Err("full-ring item reservation failed unexpectedly");
        }
      }
      let _ = rec.sent(
        Time::from_nanos((idx as u64).saturating_mul(MS)),
        space,
        Sent {
          size: 1_200,
          eliciting: true,
          padded: false,
          ecn: false,
          path_probe: false,
        },
      );
    }
  }
  #[cfg(feature = "simulation")]
  if rec.check().is_err() {
    return Err("Recovery::check failed on full 16-octet item rings");
  }
  Ok((bound_16, bound_12, max_mem))
}

/// Runs a full Q3 stream, CRYPTO, flow-control, retransmission, and datagram
/// lifecycle over `alloc` (both pre-reserved via `with_reserved` and lazily
/// growing via `new_in`), without touching the global allocator.
///
/// Returns `Ok(reserved_bound_octets)` on success, or `Err(reason)` if any
/// invariant or allocation failed.
pub fn exercise_q3_in<A: Allocator + Clone>(alloc: A) -> Result<usize, &'static str> {
  let limits = Limits::new()
    .with_max_local_bidi_streams(2)
    .with_max_local_uni_streams(2)
    .with_max_peer_bidi_streams(2)
    .with_max_peer_uni_streams(2)
    .with_max_chunks(8)
    .with_max_items(64)
    .with_max_crypto_octets(4_096)
    .with_max_datagrams(4)
    .with_connection_window(8_192)
    .with_stream_window(4_096)
    .with_stream_update_threshold(64)
    .with_connection_update_threshold(64);
  let bound = limits.max_memory::<&'static [u8]>().octets();

  let mut reserved = Streams::<&'static [u8], A>::with_reserved(true, limits, alloc.clone())
    .map_err(|_| "Streams::with_reserved failed on static arena")?;
  drive_streams(&mut reserved, true)?;

  let mut lazy = Streams::<&'static [u8], A>::new_in(false, limits, alloc);
  drive_streams(&mut lazy, false)?;

  Ok(bound)
}

fn drive_streams<A: Allocator>(
  st: &mut Streams<&'static [u8], A>,
  is_client: bool,
) -> Result<(), &'static str> {
  st.peer_limits(PeerLimits {
    initial_max_data: 8_192,
    initial_max_stream_data_bidi_local: 4_096,
    initial_max_stream_data_bidi_remote: 4_096,
    initial_max_stream_data_uni: 4_096,
    initial_max_streams_bidi: 2,
    initial_max_streams_uni: 2,
    max_datagram_frame_size: Some(1_200),
  })
  .map_err(|_| "peer_limits failed")?;

  let local = st.open(StreamDir::Bidi).map_err(|_| "open failed")?;
  st.send(local, b"static-arena-payload".as_slice())
    .map_err(|_| "send failed")?;
  st.finish(local).map_err(|_| "finish failed")?;

  let mut wire = [0u8; 256];
  let mut items = [Item::Window; 16];
  let mut item_len = 0usize;
  let written = st.write_new(Level::Data, &mut wire, |it| {
    if let Some(slot) = items.get_mut(item_len) {
      *slot = it;
      item_len = item_len.saturating_add(1);
      true
    } else {
      false
    }
  });
  if written == 0 || item_len == 0 {
    return Err("write_new produced no output");
  }

  // Lose first item, retransmit via write_again, then acknowledge all items.
  if let Some(&first) = items.first() {
    st.settle(first, Fate::Lost);
    let retrans = st.write_again(Level::Data, &mut wire, |_| true);
    if retrans == 0 {
      return Err("write_again produced no output");
    }
  }
  for &it in items.get(..item_len).unwrap_or(&[]) {
    st.settle(it, Fate::Acked);
  }

  // Receive out-of-order + in-order on a peer stream, then reset another peer stream.
  let peer_id =
    StreamId::from_parts(0, !is_client, StreamDir::Bidi).ok_or("peer stream id invalid")?;
  let mut needed = Needed::default();
  st.make_room(&mut needed, peer_id, 0, 16)
    .map_err(|_| "make_room failed")?;
  let tail = StreamFrame::new(peer_id.get(), 8, b"89abcdef", true).map_err(|_| "tail frame")?;
  st.receive(&tail, |p| p.octets.len())
    .map_err(|_| "receive tail failed")?;
  let head = StreamFrame::new(peer_id.get(), 0, b"01234567", false).map_err(|_| "head frame")?;
  let mut got = 0usize;
  st.receive(&head, |p| {
    got = got.saturating_add(p.octets.len());
    p.octets.len()
  })
  .map_err(|_| "receive head failed")?;
  if got != 16 {
    return Err("reassembled byte count mismatch");
  }

  let peer_uni =
    StreamId::from_parts(0, !is_client, StreamDir::Uni).ok_or("peer uni stream id invalid")?;
  st.make_room_peer_stream(&mut needed, peer_uni)
    .map_err(|_| "make_room_peer_stream failed")?;
  let rst = ResetStreamFrame::new(peer_uni.get(), 1, 64).map_err(|_| "reset frame")?;
  st.handle_reset_stream(&rst)
    .map_err(|_| "handle_reset_stream failed")?;

  let _ = st.write_control(&mut wire, |_| true);
  let _ = st.release(peer_uni);
  let _ = st.release(local);
  if st.largest_datagram(1_200).is_none() {
    return Err("largest_datagram returned None after peer_limits");
  }
  st.send_datagram(b"dgram".as_slice(), 1_200, WhenFull::Refuse)
    .map_err(|_| "send_datagram failed")?;
  let _ = st.write_datagram(&mut wire, 1_200);
  if st.sent_datagrams() == 0 {
    return Err("sent_datagrams remained 0 after write_datagram");
  }
  let _ = st.open_sends();
  let _ = st.end_crypto(Level::Initial);
  st.rest();
  while st.poll_event().is_some() {}

  #[cfg(feature = "simulation")]
  {
    st.check().map_err(|_| "Streams::check failed")?;
    let _ = st.digest();
    let _ = st.marks();
  }
  st.discard(Level::Initial);
  st.begin_again();
  #[cfg(feature = "simulation")]
  st.check()
    .map_err(|_| "Streams::check failed after begin_again")?;
  Ok(())
}

fn drive_recovery<A: Allocator>(rec: &mut Recovery<u32, A>) -> Result<(), &'static str> {
  let info = Sent {
    size: 1_200,
    eliciting: true,
    padded: false,
    ecn: true,
    path_probe: false,
  };
  let mut ack_buf = [0u8; 64];
  let mut settled = 0u32;

  for i in 0..16u32 {
    let t = Time::from_nanos(u64::from(i).saturating_add(1).saturating_mul(TEN_MS));
    let _ = rec.room(t, Space::Data, true);
    if !rec.item(Space::Data, i.saturating_add(1)) {
      return Err("Recovery::item failed within limits");
    }
    let _ = rec.sent(t, Space::Data, info);
    #[cfg(feature = "simulation")]
    if rec.check().is_err() {
      return Err("Recovery::check failed after sent");
    }
  }

  // Acknowledge packets 12..=15 -> settles 12..=15 as Acked and 0..=11 as Lost.
  let range = AckRange::new(12, 15).map_err(|_| "invalid ack range")?;
  let ecn = EcnCounts::new(4, 0, 0).ok();
  let ack_len = encode_ack(0, &[range], ecn, &mut ack_buf).map_err(|_| "encode_ack failed")?;
  let ack_slice = ack_buf.get(..ack_len).ok_or("ack slice out of bounds")?;
  let (_, Frame::Ack(ack)) = decode_frame(ack_slice).map_err(|_| "decode_frame failed")? else {
    return Err("expected ACK frame");
  };
  rec
    .handle_ack(
      Time::from_nanos(TWO_HUNDRED_MS),
      Space::Data,
      &ack,
      Duration::from_millis(1),
      true,
      |_, _| {
        settled = settled.saturating_add(1);
      },
    )
    .map_err(|_| "handle_ack failed")?;

  let view = View {
    client: true,
    confirmed: true,
    keys: [false, false, true],
    waiting: [None, None],
    heard: Time::from_nanos(TWO_HUNDRED_MS),
    may_send: true,
  };
  if let Some(due) = rec.deadline(&view) {
    let _ = rec.handle_deadline(due, &view, |_, _| {
      settled = settled.saturating_add(1);
    });
  }
  if !rec.probe(Space::Data, false, |_, _| {
    settled = settled.saturating_add(1);
  }) {
    return Err("probe reported no room on non-empty ring");
  }
  rec.discard(Space::Data, |_, _| {
    settled = settled.saturating_add(1);
  });
  if settled != 16 || rec.in_flight() != 0 {
    return Err("items not settled cleanly in arena gate");
  }
  #[cfg(feature = "simulation")]
  {
    rec.check().map_err(|_| "Recovery::check failed at end")?;
    let _ = rec.digest();
    let _ = rec.marks();
  }
  Ok(())
}

/// Returns `true` when `Recovery::probe` reports `false` on an empty ring
/// whose allocator refuses allocation.
pub fn probe_refuses_when_empty_ring_oom<A: Allocator + Clone>(alloc: A) -> bool {
  let mut rec = Recovery::<u32, A>::new_in(true, Limits::new(), alloc);
  let mut settled = 0usize;
  let ok = rec.probe(Space::Data, false, |_, _| {
    settled = settled.saturating_add(1);
  });
  !ok && settled == 0 && rec.in_flight() == 0
}

/// Seals a 1-RTT packet at one end and opens it at the other. Returns the generation of its keys.
fn pass(
  from: &mut Levels<Hollow>,
  to: &mut Levels<Hollow>,
  now: Time,
  number: u64,
) -> Result<u64, &'static str> {
  let mut packet = [0u8; 64];
  let encoded = packet_number::encode(number, None).map_err(|_| "number too large")?;
  let written = ShortHeader::new(ConnectionId::EMPTY, false, false, encoded)
    .encode(&mut packet)
    .map_err(|_| "header too long")?;
  let (kind, purpose) = (PacketType::OneRtt, Purpose::Traffic);
  from
    .seal(now, kind, purpose, number, &written, &mut packet)
    .map_err(|_| "Levels::seal failed")?;
  let (pto, largest) = (Duration::from_millis(1), number.checked_sub(1));
  let opened = to
    .open(now, pto, kind, written.pn_offset(), largest, &mut packet)
    .map_err(|_| "Levels::open failed")?;
  Ok(opened.generation())
}

/// Seals and opens packets while the keys change, and writes and reads a token, a Retry and a
/// reset. None of it knows an allocator.
///
/// Returns how often the keys have changed, or `Err(reason)` if anything went wrong.
pub fn exercise_keys() -> Result<u64, &'static str> {
  let keys = HollowKeys::new;
  let mut ends = [Levels::<Hollow>::new(), Levels::<Hollow>::new()];
  for end in &mut ends {
    end.install_data(keys(99), keys(0), keys(1), u64::MAX);
    end.complete();
    end.confirm();
  }
  let [us, them] = &mut ends;
  let mut generation = 0;
  for number in 0..32u64 {
    let now = Time::from_nanos(number.saturating_mul(TEN_MS));
    let sent = pass(us, them, now, number)?;
    generation = pass(them, us, now, number)?;
    if sent != generation {
      return Err("the other end has not followed");
    }
    let data = us.data().ok_or("no 1-RTT keys")?;
    data
      .acked(now, Duration::from_millis(1), number, generation)
      .map_err(|_| "DataKeys::acked failed")?;
    data.want_change();
    for end in [&mut *us, &mut *them] {
      end.handle_deadline(now);
      if let Some(data) = end.data()
        && data.take_next_owed()
        && !data.bring_next(keys(generation.saturating_add(1)))
      {
        return Err("DataKeys::bring_next refused a key that was missing");
      }
      #[cfg(feature = "simulation")]
      {
        end.check().map_err(|_| "Levels::check failed")?;
        let _ = (end.digest(), end.marks());
      }
    }
  }

  let id = ConnectionId::from_slice(&[7; 8]).map_err(|_| "invalid connection ID")?;
  let home = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
  let first_id = ConnectionId::from_slice(&[8; 8]).map_err(|_| "invalid connection ID")?;
  let mut token = [0u8; MAX_TOKEN_LEN];
  let purpose = TokenFor::Retry { first_id, id };
  let len = write_token(&Hollow, &[3; 16], &purpose, home, 1, &mut token)
    .map_err(|_| "write_token failed")?;
  let token = token.get(..len).ok_or("token out of bounds")?;
  let read = read_token(&Hollow, token, home, &id, 1, TokenAges::new());
  if read != Some(Ok(Token::Retry { first_id })) {
    return Err("read_token failed");
  }

  let mut out = [0u8; 256];
  let len = write_retry(&Hollow, &first_id, first_id, id, token, &mut out)
    .map_err(|_| "write_retry failed")?;
  let retry = out.get(..len).ok_or("Retry out of bounds")?;
  let Ok((_, ProtectedPacket::Retry(retry))) = decode_packet(retry, 0) else {
    return Err("write_retry wrote something else");
  };
  check_retry(&Hollow, &first_id, &retry).map_err(|_| "check_retry failed")?;

  let len = write_reset(&Hollow, &id, 1_200, &[0x55; RESET_CHANCE_LEN], &mut out)
    .filter(|len| *len >= MIN_RESET_LEN)
    .ok_or("write_reset failed")?;
  let last = out
    .get(..len)
    .and_then(last_octets)
    .ok_or("reset too short")?;
  if !is_reset(&last, &[Hollow.reset_token(&id)]) {
    return Err("is_reset failed");
  }
  Ok(generation)
}

/// Exercises receive-pool paired-block growth (`rows`/`row_next` and
/// `blocks`/`block_next`) under single-allocation refusals.
///
/// Whenever `make_room` returns `Ok(())`, `receive` must never return
/// `TransportError::InternalError`, and once every stream ends and is released,
/// no stream, row, or receive block may remain live.
pub fn exercise_recv_refusal_in<A: Allocator + Clone>(alloc: A) -> Result<(), &'static str> {
  run_recv_refusal_scenario(alloc.clone(), 4, 1)?;
  run_recv_refusal_scenario(alloc, 4, 2)?;
  Ok(())
}

fn run_recv_refusal_scenario<A: Allocator + Clone>(
  alloc: A,
  stream_count: u64,
  blocks_per_stream: u64,
) -> Result<(), &'static str> {
  let limits = Limits::new()
    .with_max_local_bidi_streams(0)
    .with_max_local_uni_streams(0)
    .with_max_peer_bidi_streams(0)
    .with_max_peer_uni_streams(8)
    .with_max_chunks(4)
    .with_max_items(16)
    .with_max_crypto_octets(4_096)
    .with_max_datagrams(0)
    .with_connection_window(131_072)
    .with_stream_window(32_768);
  let mut st = Streams::<&'static [u8], A>::new_in(false, limits, alloc);
  let payload = [0x5au8; 16];

  let mut s = 0u64;
  while s < stream_count {
    let sid = StreamId::from_parts(s, true, StreamDir::Uni).ok_or("bad stream id")?;
    let mut b = 0u64;
    while b < blocks_per_stream {
      let off = b.saturating_add(1).saturating_mul(4_096);
      let sf = StreamFrame::new(sid.get(), off, &payload, false).map_err(|_| "bad frame")?;
      let mut made = false;
      let mut tries = 0u8;
      while tries < 4 {
        let mut needed = Needed::default();
        if st.make_room(&mut needed, sid, off, payload.len()).is_ok() {
          made = true;
          break;
        }
        tries = tries.saturating_add(1);
      }
      if !made {
        return Err("make_room failed after retry");
      }
      match st.receive(&sf, |_| 0) {
        Ok(()) => {}
        Err(TransportError::InternalError) => {
          return Err("receive returned InternalError after make_room succeeded");
        }
        Err(_) => return Err("unexpected transport error from receive"),
      }
      #[cfg(feature = "simulation")]
      if st.check().is_err() {
        return Err("Streams::check failed after receive");
      }
      b = b.saturating_add(1);
    }
    s = s.saturating_add(1);
  }

  let final_size = blocks_per_stream.saturating_add(1).saturating_mul(4_096);
  let mut s = 0u64;
  while s < stream_count {
    let sid = StreamId::from_parts(s, true, StreamDir::Uni).ok_or("bad stream id")?;
    let rst = ResetStreamFrame::new(sid.get(), 1, final_size).map_err(|_| "bad reset")?;
    st.handle_reset_stream(&rst)
      .map_err(|_| "handle_reset_stream failed")?;
    let _ = st.release(sid);
    s = s.saturating_add(1);
  }

  if st.live_streams() != 0 {
    return Err("live_streams remained non-zero after all streams ended");
  }
  if st.live_stream_blocks() != 0 {
    return Err("live_stream_blocks remained non-zero when no stream lives");
  }
  if st.live_rows() != 0 {
    return Err("live_rows remained non-zero when no stream lives");
  }
  #[cfg(feature = "simulation")]
  if st.check().is_err() {
    return Err("Streams::check failed after cleanup");
  }
  Ok(())
}

/// Exercises `Streams::rest()` over `Global` using only stack scratch buffers
/// so an external counting global allocator can verify exact live octets at
/// each lifecycle point (`0` initially, `> 0` while active, `0` behind `rest`,
/// `> 0` on reuse, `0` behind second `rest`, unchanged on `with_reserved`).
pub fn exercise_streams_rest_lifecycle(mut sample: impl FnMut(usize)) -> Result<(), &'static str> {
  let limits = Limits::new()
    .with_max_local_bidi_streams(2)
    .with_max_local_uni_streams(2)
    .with_max_peer_bidi_streams(2)
    .with_max_peer_uni_streams(2)
    .with_max_chunks(8)
    .with_max_items(32)
    .with_max_crypto_octets(4_096)
    .with_max_datagrams(4)
    .with_connection_window(8_192)
    .with_stream_window(4_096)
    .with_stream_update_threshold(64)
    .with_connection_update_threshold(64);
  let peer_pl = PeerLimits {
    initial_max_data: 8_192,
    initial_max_stream_data_bidi_local: 4_096,
    initial_max_stream_data_bidi_remote: 4_096,
    initial_max_stream_data_uni: 4_096,
    initial_max_streams_bidi: 4,
    initial_max_streams_uni: 4,
    max_datagram_frame_size: Some(1_200),
  };

  let mut st: Streams<&'static [u8], Global> = Streams::new_in(true, limits, Global);
  sample(0);
  st.peer_limits(peer_pl).map_err(|_| "peer_limits failed")?;

  let run_cycle = |st: &mut Streams<&'static [u8], Global>,
                   peer_seq: u64,
                   active_slot: usize,
                   rest_slot: usize,
                   sample: &mut dyn FnMut(usize)|
   -> Result<(), &'static str> {
    let lb = st.open(StreamDir::Bidi).map_err(|_| "open bidi failed")?;
    let lu = st.open(StreamDir::Uni).map_err(|_| "open uni failed")?;
    st.send(lb, b"bidi-send-payload".as_slice())
      .map_err(|_| "send bidi failed")?;
    st.send(lu, b"uni-send-payload".as_slice())
      .map_err(|_| "send uni failed")?;
    st.finish(lb).map_err(|_| "finish bidi failed")?;
    st.finish(lu).map_err(|_| "finish uni failed")?;

    let _ = st.write_crypto(Level::Initial, b"initial-crypto".as_slice());
    let _ = st.write_crypto(Level::Handshake, b"handshake-crypto".as_slice());
    let _ = st.write_crypto(Level::Data, b"data-crypto".as_slice());

    let mut wire = [0u8; 512];
    let mut items = [Item::Window; 32];
    let mut ilen = 0usize;
    for lvl in Level::ALL {
      let _ = st.write_new(lvl, &mut wire, |it| {
        if let Some(slot) = items.get_mut(ilen) {
          *slot = it;
          ilen = ilen.saturating_add(1);
          true
        } else {
          false
        }
      });
    }
    // Lose all written items once so all three wait rings allocate, then retransmit and ACK.
    for &it in items.get(..ilen).unwrap_or(&[]) {
      st.settle(it, Fate::Lost);
    }
    let mut re_items = [Item::Window; 32];
    let mut rlen = 0usize;
    for lvl in Level::ALL {
      let _ = st.write_again(lvl, &mut wire, |it| {
        if let Some(slot) = re_items.get_mut(rlen) {
          *slot = it;
          rlen = rlen.saturating_add(1);
          true
        } else {
          false
        }
      });
    }

    // Receive out-of-order on peer bidi, peer uni, local bidi, and CRYPTO so blocks/rows allocate.
    let mut needed = Needed::default();
    let pb = StreamId::from_parts(peer_seq, false, StreamDir::Bidi).ok_or("bad pb")?;
    let pu = StreamId::from_parts(peer_seq, false, StreamDir::Uni).ok_or("bad pu")?;
    for sid in [lb, pb, pu] {
      st.make_room(&mut needed, sid, 16, 16)
        .map_err(|_| "make_room ooo")?;
      let sf_hi = StreamFrame::new(sid.get(), 16, b"0123456789abcdef", true).map_err(|_| "sf")?;
      st.receive(&sf_hi, |_| 0).map_err(|_| "recv ooo")?;
    }
    let crypto_lvl = if peer_seq == 0 {
      Level::Initial
    } else {
      Level::Handshake
    };
    st.make_room_crypto(&mut needed, crypto_lvl, 8, 8)
      .map_err(|_| "make_room_crypto")?;
    let cf_hi = CryptoFrame::new(8, b"89abcdef").map_err(|_| "cf")?;
    st.receive_crypto(crypto_lvl, &cf_hi, |_| 0)
      .map_err(|_| "recv crypto ooo")?;
    st.send_datagram(b"datagram-payload".as_slice(), 1_200, WhenFull::Refuse)
      .map_err(|_| "send_datagram")?;
    sample(active_slot);

    // Drain and settle everything to idle.
    for &it in re_items.get(..rlen).unwrap_or(&[]) {
      st.settle(it, Fate::Acked);
    }
    for sid in [lb, pb, pu] {
      st.make_room(&mut needed, sid, 0, 16)
        .map_err(|_| "make_room head")?;
      let sf_lo = StreamFrame::new(sid.get(), 0, b"fedcba9876543210", false).map_err(|_| "sf")?;
      st.receive(&sf_lo, |p| p.octets.len())
        .map_err(|_| "recv head")?;
    }
    let _ = st.reset(pb, 0);
    st.make_room_crypto(&mut needed, crypto_lvl, 0, 8)
      .map_err(|_| "make_room_crypto head")?;
    let cf_lo = CryptoFrame::new(0, b"01234567").map_err(|_| "cf")?;
    st.receive_crypto(crypto_lvl, &cf_lo, |p| p.octets.len())
      .map_err(|_| "recv crypto head")?;
    let _ = st.write_datagram(&mut wire, 1_200);
    for sid in [lb, lu, pb, pu] {
      let _ = st.release(sid);
    }
    // Drain control twice: first to ack RESET_STREAM (allowing pb to reclaim),
    // second to drain any MAX_STREAMS queued upon stream reclamation.
    for _ in 0..2 {
      let mut ctrl_items = [Item::Window; 16];
      let mut clen = 0usize;
      let _ = st.write_control(&mut wire, |it| {
        if let Some(slot) = ctrl_items.get_mut(clen) {
          *slot = it;
          clen = clen.saturating_add(1);
          true
        } else {
          false
        }
      });
      for &it in ctrl_items.get(..clen).unwrap_or(&[]) {
        st.settle(it, Fate::Acked);
      }
    }
    while st.poll_event().is_some() {}
    if st.live_streams() != 0
      || st.live_chunks() != 0
      || st.live_blocks() != 0
      || st.live_rows() != 0
      || st.has_control()
      || st.has_datagrams()
    {
      return Err("streams not idle before rest");
    }
    st.rest();
    #[cfg(feature = "simulation")]
    if st.check().is_err() {
      return Err("Streams::check failed after rest");
    }
    sample(rest_slot);
    Ok(())
  };

  run_cycle(&mut st, 0, 1, 2, &mut sample)?;
  run_cycle(&mut st, 1, 3, 4, &mut sample)?;
  drop(st);

  // Pre-reserved instance keeps its memory across rest().
  let mut reserved: Streams<&'static [u8], Global> =
    Streams::with_reserved(true, limits, Global).map_err(|_| "with_reserved failed")?;
  sample(5);
  reserved.rest();
  sample(6);
  drop(reserved);
  sample(7);
  Ok(())
}

struct GateControl;

impl Control for GateControl {
  fn front(&self, _kind: PacketType, _room: usize) -> Option<(ConnItem, Frame<'_>)> {
    None
  }

  fn written(&mut self, _kind: PacketType) {}

  fn settled(&mut self, _item: ConnItem, _fate: Fate) {}

  fn packet(&mut self, _packet: Settled) {}
}

/// Exercises `Receipts`'s on-demand early `Block<Received>` lifecycle using the
/// global allocator so a counting global allocator can verify that:
/// 1. Construction allocates 0 bytes for early `Received`.
/// 2. The first Initial/Handshake packet allocates the 2-slot early block.
/// 3. `end_level(Handshake)` frees the entire early block back to 0 live bytes.
/// 4. Post-handshake queries (`ack_deadline`, `should_ack`, `rides`, `build`)
///    stay at 0 bytes and never re-allocate it.
pub fn exercise_no_received_behind_the_handshake(
  mut observe: impl FnMut(&'static str),
) -> Result<(), &'static str> {
  let limits = Limits::new();
  let mut p: Packets<Hollow, &'static [u8]> =
    Packets::new_in(true, limits, VERSION_1, 8, None, std::alloc::Global);
  observe("after_new");

  // Read and note one Initial PING packet -> allocates the 2-slot early block.
  let init_reading = p
    .read(PacketType::Initial, &[0x01])
    .map_err(|_| "initial read failed")?;
  if !init_reading.asks {
    return Err("PING must be ack-eliciting");
  }
  let t1 = Time::from_nanos(MS);
  p.note(
    &Arrived {
      at: t1,
      now: t1,
      kind: PacketType::Initial,
      number: 0,
      generation: 0,
      is_confirmed: false,
    },
    true,
    EcnCodepoint::NotEct,
  );
  observe("after_initial");

  // Read and note one Handshake PING packet -> reuses existing 2-slot early block.
  let hs_reading = p
    .read(PacketType::Handshake, &[0x01])
    .map_err(|_| "handshake read failed")?;
  if !hs_reading.asks {
    return Err("handshake PING must be ack-eliciting");
  }
  let t2 = Time::from_nanos(TWO_MS);
  p.note(
    &Arrived {
      at: t2,
      now: t2,
      kind: PacketType::Handshake,
      number: 0,
      generation: 0,
      is_confirmed: false,
    },
    true,
    EcnCodepoint::NotEct,
  );
  observe("after_handshake");

  let mut ctrl = GateControl;
  p.end_level(PacketType::Initial, &mut ctrl);
  observe("after_end_initial");

  p.end_level(PacketType::Handshake, &mut ctrl);
  observe("after_end_handshake");

  // Queries on discarded early spaces must answer cleanly with 0 allocations.
  if p.received().should_ack(Space::Initial, t2)
    || p.received().should_ack(Space::Handshake, t2)
    || p.received().rides(Space::Initial)
    || p.received().rides(Space::Handshake)
    || p.received().ack_deadline(Space::Initial).is_some()
    || p.received().ack_deadline(Space::Handshake).is_some()
  {
    return Err("early space still active after end_level(Handshake)");
  }
  let ask = Ask {
    kind: PacketType::Handshake,
    to: ConnectionId::EMPTY,
    from: ConnectionId::EMPTY,
    token: &[],
    why: Why::AckAlone,
    purpose: Purpose::Traffic,
    path_probe: false,
    is_confirmed: true,
    spin: false,
    must_pad: false,
  };
  let mut out = [0u8; 256];
  if p.build(t2, &ask, &mut ctrl, &mut out, 0).is_some() {
    return Err("discarded handshake space should not emit an ACK");
  }
  observe("after_queries");
  Ok(())
}

static GATE_CLIENT_HELLO: [u8; 200] = [0x11; 200];
static GATE_SERVER_INIT: [u8; 96] = [0x22; 96];
static GATE_SERVER_HS: [u8; 600] = [0x33; 600];
static GATE_CLIENT_FIN: [u8; 48] = [0x44; 48];

struct StackKept {
  arrivals: [Option<Arrival>; 2],
  lens: [usize; 2],
  bufs: [[u8; 1_500]; 2],
  count: usize,
}

impl StackKept {
  const fn new() -> Self {
    Self {
      arrivals: [None, None],
      lens: [0; 2],
      bufs: [[0u8; 1_500]; 2],
      count: 0,
    }
  }

  fn push(&mut self, arrival: Arrival, data: &[u8]) {
    if self.count >= 2 || data.len() > 1_500 {
      return;
    }
    let idx = self.count;
    if let Some(arr_slot) = self.arrivals.get_mut(idx)
      && let Some(len_slot) = self.lens.get_mut(idx)
      && let Some(buf_slot) = self.bufs.get_mut(idx)
      && let Some(dst) = buf_slot.get_mut(..data.len())
    {
      dst.copy_from_slice(data);
      *arr_slot = Some(arrival);
      *len_slot = data.len();
      self.count = self.count.saturating_add(1);
    }
  }
}

/// Runs a complete two-end `Connection` handshake (plus Retry token handling)
/// over `alloc` using only stack scratch buffers and static `CRYPTO` slices,
/// without touching the global allocator.
///
/// Designed to run both with zero refusals (verifying zero global allocations)
/// and with single-allocation refusal at every attempt `k` (verifying graceful
/// recovery with zero panics and intact `check()` invariants).
pub fn exercise_connection_refusal_in<A: Allocator + Clone>(alloc: A) -> Result<(), &'static str> {
  let c_id = ConnectionId::from_slice(&[0xc1; 8]).map_err(|_| "c_id")?;
  let f_id = ConnectionId::from_slice(&[0xf1; 8]).map_err(|_| "f_id")?;
  let s_id = ConnectionId::from_slice(&[0x51; 8]).map_err(|_| "s_id")?;
  let r_id = ConnectionId::from_slice(&[0x91; 8]).map_err(|_| "r_id")?;

  let c_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41_000);
  let s_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4_433);
  let c_path = Path::new(c_addr, s_addr);
  let s_path = Path::new(s_addr, c_addr);
  let t0 = Time::from_nanos(1_000_000_000);

  let c_cfg = Config::for_client();
  let s_cfg = Config::for_server();

  // Subcase 1: client initial token copy under allocator refusal.
  if let Some(target_tok) = Target::new(c_id, f_id, c_path, b"init-retry-token")
    && let Ok(c_tok) = Connection::<Client, Hollow, &'static [u8], A>::connect_in(
      t0,
      &c_cfg,
      Hollow,
      target_tok,
      alloc.clone(),
    )
  {
    #[cfg(feature = "simulation")]
    c_tok
      .check()
      .map_err(|_| "client check failed after token connect_in")?;
    drop(c_tok);
  }

  // Subcase 2: Retry packet token allocation under allocator refusal.
  if let Some(target_retry) = Target::new(c_id, f_id, c_path, &[])
    && let Ok(mut c_retry) = Connection::<Client, Hollow, &'static [u8], A>::connect_in(
      t0,
      &c_cfg,
      Hollow,
      target_retry,
      alloc.clone(),
    )
  {
    let mut retry_buf = [0u8; 256];
    let rlen = write_retry(
      &Hollow,
      &f_id,
      c_id,
      r_id,
      b"retry-token-body",
      &mut retry_buf,
    )
    .map_err(|_| "write_retry failed")?;
    if let Some(slice) = retry_buf.get_mut(..rlen) {
      let _ = c_retry.handle_datagram(Arrival::new(t0, c_path, EcnCodepoint::NotEct), slice, |_| 0);
    }
    #[cfg(feature = "simulation")]
    c_retry
      .check()
      .map_err(|_| "client check failed after retry")?;
    drop(c_retry);
  }

  // Subcase 3: full client <-> server handshake with PTO recovery on refused allocations.
  let target = Target::new(c_id, f_id, c_path, &[]).ok_or("target")?;
  let Ok(mut client) = Connection::<Client, Hollow, &'static [u8], A>::connect_in(
    t0,
    &c_cfg,
    Hollow,
    target,
    alloc.clone(),
  ) else {
    return Ok(());
  };
  let accepted = Accepted::new(s_path, f_id, c_id, t0, 1_700_000_000);
  let Ok(mut server) = Connection::<Server, Hollow, &'static [u8], A>::accept_in(
    &s_cfg, Hollow, accepted, s_id, alloc,
  ) else {
    return Ok(());
  };

  let mut c_params = [0u8; 256];
  let c_params_len = client
    .local_parameters(1, &mut c_params)
    .ok_or("client local_parameters")?;
  let mut s_params = [0u8; 256];
  let s_params_len = server
    .local_parameters(2, &mut s_params)
    .ok_or("server local_parameters")?;

  let mut c_hello_sent = false;
  let mut s_hs_installed = false;
  let mut s_init_sent = false;
  let mut s_hs_sent = false;
  let mut s_complete = false;
  let mut s_init_rx = 0usize;
  let mut s_hs_rx = 0usize;

  let mut c_hs_installed = false;
  let mut c_data_installed = false;
  let mut c_fin_sent = false;
  let mut c_complete = false;
  let mut c_init_rx = 0usize;
  let mut c_hs_rx = 0usize;

  let mut c_confirmed = false;
  let mut s_confirmed = false;
  let mut c_kept = StackKept::new();
  let mut s_kept = StackKept::new();

  let mut now = t0;
  let mut wire = [0u8; 1_500];
  let mut step = 0u32;
  while step < 40 {
    step = step.saturating_add(1);

    if !c_hello_sent {
      match client.write_crypto(Level::Initial, &GATE_CLIENT_HELLO) {
        Ok(()) => c_hello_sent = true,
        Err((_, CryptoError::NoMemory)) => {}
        Err(_) => return Err("unexpected client hello crypto error"),
      }
    }

    // Client -> Server
    let mut tx_count = 0u8;
    while tx_count < 4 {
      tx_count = tx_count.saturating_add(1);
      let Some(tx) = client.poll_transmit(now, |b| b.fill(0x55), &mut wire, 1) else {
        break;
      };
      let arr_t = now.saturating_add(Duration::from_millis(10));
      let arr = Arrival::new(arr_t, s_path, tx.ecn());
      let Some(pkt) = wire.get_mut(..tx.len()) else {
        return Err("client tx len out of bounds");
      };
      let handled = server.handle_datagram(arr, pkt, |lent| {
        if let Lent::Crypto(cp) = lent {
          match cp.level() {
            Level::Initial => s_init_rx = s_init_rx.saturating_add(cp.octets().len()),
            Level::Handshake => s_hs_rx = s_hs_rx.saturating_add(cp.octets().len()),
            Level::Data => {}
          }
        }
        0
      });
      if let Handled::Rest(off) = handled
        && let Some(tail) = pkt.get(off..)
      {
        s_kept.push(arr, tail);
      }
    }

    now = now.saturating_add(Duration::from_millis(10));

    if s_init_rx >= GATE_CLIENT_HELLO.len() && !s_hs_installed {
      s_hs_installed = true;
      if let Some(cp) = c_params.get(..c_params_len) {
        server.peer_parameters(now, cp, EarlyData::NotSent);
      }
    }
    if s_hs_installed && !s_init_sent {
      match server.write_crypto(Level::Initial, &GATE_SERVER_INIT) {
        Ok(()) => {
          s_init_sent = true;
          server.install_handshake(HollowKeys::new(11), HollowKeys::new(11));
          let old = core::mem::replace(&mut s_kept, StackKept::new());
          let mut k = 0usize;
          while k < old.count {
            if let Some(Some(ka)) = old.arrivals.get(k)
              && let Some(&kl) = old.lens.get(k)
              && let Some(kb) = old.bufs.get(k)
              && let Some(src) = kb.get(..kl)
            {
              let mut tmp = [0u8; 1_500];
              if let Some(dst) = tmp.get_mut(..kl) {
                dst.copy_from_slice(src);
                let h = server.handle_rest(now, *ka, dst, |lent| {
                  if let Lent::Crypto(cp) = lent
                    && cp.level() == Level::Handshake
                  {
                    s_hs_rx = s_hs_rx.saturating_add(cp.octets().len());
                  }
                  0
                });
                if let Handled::Rest(off) = h
                  && let Some(rem) = dst.get(off..)
                {
                  s_kept.push(*ka, rem);
                }
              }
            }
            k = k.saturating_add(1);
          }
        }
        Err((_, CryptoError::NoMemory)) => {}
        Err(_) => return Err("unexpected server initial crypto error"),
      }
    }
    if s_init_sent && !s_hs_sent {
      match server.write_crypto(Level::Handshake, &GATE_SERVER_HS) {
        Ok(()) => s_hs_sent = true,
        Err((_, CryptoError::NoMemory)) => {}
        Err(_) => return Err("unexpected server hs crypto error"),
      }
    }
    if s_hs_rx >= GATE_CLIENT_FIN.len() && !s_complete {
      s_complete = true;
      server.install_data(
        HollowKeys::new(22),
        HollowKeys::new(22),
        HollowKeys::new(23),
        500,
      );
      server.handshake_complete(now);
      let old = core::mem::replace(&mut s_kept, StackKept::new());
      let mut k = 0usize;
      while k < old.count {
        if let Some(Some(ka)) = old.arrivals.get(k)
          && let Some(&kl) = old.lens.get(k)
          && let Some(kb) = old.bufs.get(k)
          && let Some(src) = kb.get(..kl)
        {
          let mut tmp = [0u8; 1_500];
          if let Some(dst) = tmp.get_mut(..kl) {
            dst.copy_from_slice(src);
            let _ = server.handle_rest(now, *ka, dst, |_| 0);
          }
        }
        k = k.saturating_add(1);
      }
    }

    // Server -> Client
    let mut tx_count = 0u8;
    while tx_count < 4 {
      tx_count = tx_count.saturating_add(1);
      let Some(tx) = server.poll_transmit(now, |b| b.fill(0x55), &mut wire, 1) else {
        break;
      };
      let arr_t = now.saturating_add(Duration::from_millis(10));
      let arr = Arrival::new(arr_t, c_path, tx.ecn());
      let Some(pkt) = wire.get_mut(..tx.len()) else {
        return Err("server tx len out of bounds");
      };
      let handled = client.handle_datagram(arr, pkt, |lent| {
        if let Lent::Crypto(cp) = lent {
          match cp.level() {
            Level::Initial => c_init_rx = c_init_rx.saturating_add(cp.octets().len()),
            Level::Handshake => c_hs_rx = c_hs_rx.saturating_add(cp.octets().len()),
            Level::Data => {}
          }
        }
        0
      });
      if let Handled::Rest(off) = handled
        && let Some(tail) = pkt.get(off..)
      {
        c_kept.push(arr, tail);
      }
    }

    now = now.saturating_add(Duration::from_millis(10));

    if c_init_rx >= GATE_SERVER_INIT.len() && !c_hs_installed {
      c_hs_installed = true;
      client.install_handshake(HollowKeys::new(11), HollowKeys::new(11));
      let old = core::mem::replace(&mut c_kept, StackKept::new());
      let mut k = 0usize;
      while k < old.count {
        if let Some(Some(ka)) = old.arrivals.get(k)
          && let Some(&kl) = old.lens.get(k)
          && let Some(kb) = old.bufs.get(k)
          && let Some(src) = kb.get(..kl)
        {
          let mut tmp = [0u8; 1_500];
          if let Some(dst) = tmp.get_mut(..kl) {
            dst.copy_from_slice(src);
            let h = client.handle_rest(now, *ka, dst, |lent| {
              if let Lent::Crypto(cp) = lent
                && cp.level() == Level::Handshake
              {
                c_hs_rx = c_hs_rx.saturating_add(cp.octets().len());
              }
              0
            });
            if let Handled::Rest(off) = h
              && let Some(rem) = dst.get(off..)
            {
              c_kept.push(*ka, rem);
            }
          }
        }
        k = k.saturating_add(1);
      }
    }
    if c_hs_rx >= GATE_SERVER_HS.len() && !c_fin_sent {
      if !c_data_installed {
        c_data_installed = true;
        if let Some(sp) = s_params.get(..s_params_len) {
          client.peer_parameters(now, sp, EarlyData::NotSent);
        }
        client.install_data(
          HollowKeys::new(22),
          HollowKeys::new(22),
          HollowKeys::new(23),
          500,
        );
      }
      match client.write_crypto(Level::Handshake, &GATE_CLIENT_FIN) {
        Ok(()) => {
          c_fin_sent = true;
          c_complete = true;
          client.handshake_complete(now);
          let old = core::mem::replace(&mut c_kept, StackKept::new());
          let mut k = 0usize;
          while k < old.count {
            if let Some(Some(ka)) = old.arrivals.get(k)
              && let Some(&kl) = old.lens.get(k)
              && let Some(kb) = old.bufs.get(k)
              && let Some(src) = kb.get(..kl)
            {
              let mut tmp = [0u8; 1_500];
              if let Some(dst) = tmp.get_mut(..kl) {
                dst.copy_from_slice(src);
                let _ = client.handle_rest(now, *ka, dst, |_| 0);
              }
            }
            k = k.saturating_add(1);
          }
        }
        Err((_, CryptoError::NoMemory)) => {}
        Err(_) => return Err("unexpected client fin crypto error"),
      }
    }
    let _ = c_complete;

    while let Some(ev) = client.poll_event() {
      if ev == Event::Confirmed {
        c_confirmed = true;
      }
    }
    while let Some(ev) = server.poll_event() {
      if ev == Event::Confirmed {
        s_confirmed = true;
      }
    }
    #[cfg(feature = "simulation")]
    {
      client
        .check()
        .map_err(|_| "client check failed during arena handshake")?;
      server
        .check()
        .map_err(|_| "server check failed during arena handshake")?;
    }

    if c_confirmed && s_confirmed {
      return Ok(());
    }

    // Advance to the next timer if both sides are quiet (e.g., PTO after a
    // dropped packet whose receive reservation encountered `NoMemory`).
    let next_dl = match (client.deadline(), server.deadline()) {
      (Some(a), Some(b)) => Some(a.min(b)),
      (a, b) => a.or(b),
    };
    if let Some(dl) = next_dl
      && step >= 4
    {
      now = now.max(dl);
      client.handle_deadline(now);
      server.handle_deadline(now);
    }
  }

  if c_confirmed && s_confirmed {
    Ok(())
  } else {
    Err("arena handshake did not reach Confirmed on both ends")
  }
}
