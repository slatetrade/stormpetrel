mod a_pair;
mod a_second_model;
mod every_row;
mod one_place;
mod ranks;
mod streams_plus;
mod what_a_peer_can_hold;

use std::{alloc::Global, vec::Vec};

use crate::{
  frame::{Frame, StreamDir, decode_payload},
  limits::Limits,
  stream::{
    Streams,
    types::{Level, PeerLimits, StreamId},
  },
};

/// Deterministic SplitMix64 PRNG shared across seeded Q3 test suites.
pub(super) struct Rng(u64);

impl Rng {
  pub(super) const fn new(seed: u64) -> Self {
    Self(seed.wrapping_add(0x9e37_79b9_7f4a_7c15))
  }

  pub(super) fn next_u64(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
  }

  pub(super) fn usize(&mut self, bound: usize) -> usize {
    if bound <= 1 {
      return 0;
    }
    (self.next_u64() as usize) % bound
  }

  pub(super) fn pct(&mut self, p: u64) -> bool {
    (self.next_u64() % 100) < p
  }
}

/// Convenience peer limits with generous windows for focused tests.
pub(super) fn peer_limits_for(
  conn_win: u64,
  stream_win: u64,
  bidi: u64,
  uni: u64,
  dgram: Option<u64>,
) -> PeerLimits {
  PeerLimits {
    initial_max_data: conn_win,
    initial_max_stream_data_bidi_local: stream_win,
    initial_max_stream_data_bidi_remote: stream_win,
    initial_max_stream_data_uni: stream_win,
    initial_max_streams_bidi: bidi,
    initial_max_streams_uni: uni,
    max_datagram_frame_size: dgram,
  }
}

/// Builds a pair of `Streams` wired with each other's initial limits.
pub(super) fn make_pair(limits: Limits) -> (Streams<Vec<u8>, Global>, Streams<Vec<u8>, Global>) {
  let mut c = Streams::with_reserved(true, limits, Global).expect("reserve client");
  let mut s = Streams::with_reserved(false, limits, Global).expect("reserve server");
  let pl = peer_limits_for(
    limits.connection_window(),
    limits.stream_window(),
    u64::from(limits.max_peer_bidi_streams()),
    u64::from(limits.max_peer_uni_streams()),
    Some(1_200),
  );
  c.peer_limits(pl).expect("client peer_limits");
  s.peer_limits(pl).expect("server peer_limits");
  (c, s)
}

/// Decodes every frame in `wire` and delivers it to `dst`, collecting any
/// stream/CRYPTO bytes via `on_stream` and `on_crypto`.
pub(super) fn deliver_payload(
  dst: &mut Streams<Vec<u8>, Global>,
  level: Level,
  wire: &[u8],
  mut on_stream: impl FnMut(StreamId, Option<u32>, &[u8], bool) -> usize,
  mut on_crypto: impl FnMut(Level, &[u8]) -> usize,
) -> Result<(), crate::TransportError> {
  if wire.is_empty() {
    return Ok(());
  }
  let iter = decode_payload(wire).expect("valid encoded payload");
  for res in iter {
    let frame = res.expect("valid encoded frame");
    match frame {
      Frame::Stream(sf) => {
        dst.receive(&sf, |p| on_stream(p.stream, p.number, p.octets, p.end))?;
      }
      Frame::Crypto(cf) => {
        dst.receive_crypto(level, &cf, |p| on_crypto(p.level, p.octets))?;
      }
      Frame::ResetStream(rf) => dst.handle_reset_stream(&rf)?,
      Frame::StopSending(ss) => dst.handle_stop_sending(&ss)?,
      Frame::MaxData(md) => dst.handle_max_data(&md),
      Frame::MaxStreamData(msd) => dst.handle_max_stream_data(&msd)?,
      Frame::MaxStreams(ms) => dst.handle_max_streams(&ms),
      Frame::DataBlocked(db) => dst.handle_data_blocked(&db),
      Frame::StreamDataBlocked(sdb) => dst.handle_stream_data_blocked(&sdb)?,
      Frame::StreamsBlocked(sb) => dst.handle_streams_blocked(&sb),
      Frame::Datagram(_) => {}
      other => panic!("unexpected frame in Q3 stream payload: {other:?}"),
    }
  }
  Ok(())
}

/// Helper verifying `StreamId` construction, parity, and directionality.
#[test]
fn stream_id_and_rank_basics() {
  for (raw, client, dir, idx) in [
    (0u64, true, StreamDir::Bidi, 0u64),
    (1, false, StreamDir::Bidi, 0),
    (2, true, StreamDir::Uni, 0),
    (3, false, StreamDir::Uni, 0),
    (4, true, StreamDir::Bidi, 1),
    (7, false, StreamDir::Uni, 1),
    ((1u64 << 62) - 1, false, StreamDir::Uni, (1u64 << 60) - 1),
  ] {
    let id = StreamId::new(raw).expect("valid");
    assert_eq!(id.get(), raw);
    assert_eq!(id.is_client_initiated(), client);
    assert_eq!(id.is_server_initiated(), !client);
    assert_eq!(id.dir(), dir);
    assert_eq!(id.is_bidi(), dir.is_bidi());
    assert_eq!(id.is_uni(), dir.is_uni());
    assert_eq!(id.index(), idx);
    assert_eq!(StreamId::from_parts(idx, client, dir), Some(id));
  }
  assert_eq!(StreamId::new(1u64 << 62), None);
  assert_eq!(
    StreamId::from_parts(1u64 << 60, true, StreamDir::Bidi),
    None
  );
  assert_eq!(crate::Rank::new(0), Some(crate::Rank::HIGHEST));
  assert_eq!(crate::Rank::new(31), Some(crate::Rank::LOWEST));
  assert_eq!(crate::Rank::new(32), None);
}
