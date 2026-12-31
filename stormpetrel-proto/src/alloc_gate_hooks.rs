//! Internal hooks exercising Q2 state machines over a caller-supplied
//! `Allocator`, and the keys without any, for the zero-global-allocation arena
//! gate test. Doc-hidden and exempt from semver.

use core::{
  net::{IpAddr, Ipv4Addr, SocketAddr},
  time::Duration,
};
use std::alloc::Allocator;

use crate::{
  cid::ConnectionId,
  frame::{AckRange, EcnCounts, Frame, decode_frame, encode_ack},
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
  packet::{PacketType, ProtectedPacket, ShortHeader, decode_packet},
  packet_number,
  received::{EcnCodepoint, Received, Space},
  recovery::{Recovery, Sent, View},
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
      && let Some((written, largest)) = rx.write(t, ack_buf.len(), &mut ack_buf)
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
  rec.probe(Space::Data, false, |_, _| {
    settled = settled.saturating_add(1);
  });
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
