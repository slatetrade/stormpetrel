mod crypto;
mod limits;
mod receive;
mod reset;
mod send;

use std::{alloc::Global, vec, vec::Vec};

use crate::{
  frame::{Frame, decode_payload},
  stream::{
    Streams,
    types::{Item, Level, StreamEvent, StreamId},
  },
};

pub(super) fn drain_events(s: &mut Streams<Vec<u8>, Global>) -> Vec<StreamEvent> {
  let mut out = Vec::new();
  while let Some(e) = s.poll_event() {
    out.push(e);
  }
  out
}

pub(super) fn take_control(s: &mut Streams<Vec<u8>, Global>) -> (Vec<u8>, Vec<Item>) {
  let mut buf = vec![0u8; 512];
  let mut items = Vec::new();
  let n = s.write_control(&mut buf, |it| {
    items.push(it);
    true
  });
  buf.truncate(n);
  (buf, items)
}

pub(super) fn decode_frames(wire: &[u8]) -> Vec<Frame<'_>> {
  if wire.is_empty() {
    return Vec::new();
  }
  decode_payload(wire)
    .expect("valid payload")
    .map(|r| r.expect("valid frame"))
    .collect()
}

pub(super) fn write_new_pkt(
  s: &mut Streams<Vec<u8>, Global>,
  level: Level,
  room: usize,
) -> (Vec<u8>, Vec<Item>) {
  let mut buf = vec![0u8; room];
  let mut items = Vec::new();
  let n = s.write_new(level, &mut buf, |it| {
    items.push(it);
    true
  });
  buf.truncate(n);
  (buf, items)
}

pub(super) fn write_again_pkt(
  s: &mut Streams<Vec<u8>, Global>,
  level: Level,
  room: usize,
) -> (Vec<u8>, Vec<Item>) {
  let mut buf = vec![0u8; room];
  let mut items = Vec::new();
  let n = s.write_again(level, &mut buf, |it| {
    items.push(it);
    true
  });
  buf.truncate(n);
  (buf, items)
}

pub(super) fn read_all_buffered(s: &mut Streams<Vec<u8>, Global>, id: StreamId) -> (Vec<u8>, bool) {
  let mut out = Vec::new();
  let mut saw_end = false;
  while let Some(piece) = s.read(id) {
    let n = piece.octets.len();
    let end = piece.end;
    out.extend_from_slice(piece.octets);
    let _ = s.consume(id, n);
    if end {
      saw_end = true;
      break;
    }
    if n == 0 {
      break;
    }
  }
  (out, saw_end)
}

pub(super) fn sent_stream_ids(s: &mut Streams<Vec<u8>, Global>, room: usize) -> Vec<StreamId> {
  let (wire, _) = write_new_pkt(s, Level::Data, room);
  decode_frames(&wire)
    .into_iter()
    .map(|f| match f {
      Frame::Stream(sf) => StreamId::new(sf.stream_id()).expect("valid stream id"),
      other => panic!("expected STREAM frame, got {other:?}"),
    })
    .collect()
}

#[inline]
pub(super) fn check_invariants(st: &Streams<Vec<u8>, Global>) {
  #[cfg(feature = "simulation")]
  st.check().unwrap();
  #[cfg(not(feature = "simulation"))]
  let _ = st;
}
