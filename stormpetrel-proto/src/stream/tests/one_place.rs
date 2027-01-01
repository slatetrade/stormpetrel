use std::{
  alloc::Global,
  collections::{BTreeMap, BTreeSet},
  vec,
  vec::Vec,
};

use proptest::prelude::*;

use crate::{
  frame::StreamDir,
  limits::Limits,
  recovery::Fate,
  stream::{
    Streams,
    types::{Item, Level, StreamId},
  },
};

use super::peer_limits_for;

#[derive(Debug, Clone)]
enum Op {
  Send { stream: u8, len: u16 },
  Finish { stream: u8 },
  Reset { stream: u8, code: u8 },
  WriteAgain { room: u16, limit: u8 },
  WriteNew { room: u16, limit: u8 },
  Settle { idx: u8, ack: bool },
}

fn op_strategy() -> impl Strategy<Value = Op> {
  prop_oneof![
    (0u8..4, 1u16..2_400).prop_map(|(stream, len)| Op::Send { stream, len }),
    (0u8..4).prop_map(|stream| Op::Finish { stream }),
    (0u8..4, 0u8..16).prop_map(|(stream, code)| Op::Reset { stream, code }),
    (32u16..1_500, 0u8..8).prop_map(|(room, limit)| Op::WriteAgain { room, limit }),
    (32u16..1_500, 0u8..8).prop_map(|(room, limit)| Op::WriteNew { room, limit }),
    (0u8..32, any::<bool>()).prop_map(|(idx, ack)| Op::Settle { idx, ack }),
  ]
}

/// Checks the core invariant of design §3 behind EVERY call:
/// For every live stream that has not been reset:
/// 1. Every unacknowledged octet is in EXACTLY ONE of:
///    - unsent `[sent_end..queued_end)`
///    - one in-flight `Item::Octets`
///    - one waiting `Item::Octets` in `wait[Data]`
///      with zero overlaps and exact count equal to `open_octets`.
/// 2. Every live chunk's `open` equals its unsent + in-flight + waiting octets.
/// 3. `live_data_items` equals total in-flight + waiting `Item::Octets`.
fn assert_one_place(
  st: &Streams<Vec<u8>, Global>,
  ids: &[StreamId],
  in_flight: &[Item],
  acked_ranges: &BTreeMap<StreamId, BTreeSet<u64>>,
) {
  // Collect waiting items from wait[Data].
  let mut waiting = Vec::new();
  st.for_each_waiting_item(Level::Data, |it, _| waiting.push(it));

  // Count total data items (in_flight + waiting) across non-reset streams.
  let mut total_data_items = 0usize;
  let mut chunk_counted: BTreeMap<u32, u32> = BTreeMap::new();
  let mut stream_ranges: BTreeMap<u32, Vec<(u64, u64)>> = BTreeMap::new();

  for &it in in_flight.iter().chain(waiting.iter()) {
    if let Item::Octets { chunk, at, len } = it {
      total_data_items += 1;
      let (owner, chunk_at, chunk_len, chunk_sent, chunk_open) =
        st.inspect_chunk(chunk).expect("item names live chunk");
      assert!(at + u32::from(len) <= chunk_sent);
      assert!(chunk_sent <= chunk_len);
      assert!(chunk_open > 0);
      *chunk_counted.entry(chunk).or_insert(0) += u32::from(len);
      let start = chunk_at + u64::from(at);
      let end = start + u64::from(len);
      stream_ranges.entry(owner).or_default().push((start, end));
    }
  }
  assert_eq!(
    st.live_data_items(),
    total_data_items,
    "live_data_items drift"
  );

  // Verify every live chunk's open == unsent_in_chunk + in_flight + waiting.
  for (&chunk, &in_items) in &chunk_counted {
    let (_, _, chunk_len, chunk_sent, chunk_open) = st.inspect_chunk(chunk).unwrap();
    let unsent = chunk_len - chunk_sent;
    assert_eq!(
      chunk_open,
      unsent + in_items,
      "chunk {chunk} open={chunk_open} != unsent({unsent}) + in_items({in_items})"
    );
  }

  // For each stream, verify the partition of [0..queued_end) into:
  // acked ⊔ unsent ⊔ in-flight ⊔ waiting, with NO octet in two places!
  for &id in ids {
    let Some(snap) = st.inspect_stream(id) else {
      continue;
    };
    if snap.reset_code.is_some() {
      // Reset stream has no unsent octets left.
      assert_eq!(snap.queued_end, snap.sent_end);
      continue;
    }
    let mut intervals = stream_ranges.remove(&snap.place).unwrap_or_default();
    if snap.sent_end < snap.queued_end {
      intervals.push((snap.sent_end, snap.queued_end));
    }
    intervals.sort_by_key(|&(a, _)| a);
    let mut covered_open = 0u64;
    let acked = acked_ranges.get(&id);
    for w in intervals.windows(2) {
      assert!(
        w[0].1 <= w[1].0,
        "stream {id}: overlapping octet ranges {:?} and {:?}",
        w[0],
        w[1]
      );
    }
    for (a, b) in &intervals {
      covered_open += b - a;
      if let Some(set) = acked {
        for off in *a..*b {
          assert!(
            !set.contains(&off),
            "stream {id}: offset {off} both acked and open"
          );
        }
      }
    }
    assert_eq!(
      covered_open, snap.open_octets,
      "stream {id}: covered_open({covered_open}) != open_octets({})",
      snap.open_octets
    );
    let acked_count = acked.map_or(0u64, |set| set.len() as u64);
    assert_eq!(
      acked_count + covered_open,
      snap.queued_end,
      "stream {id}: acked({acked_count}) + open({covered_open}) != queued_end({})",
      snap.queued_end
    );
  }
}

fn cases() -> u32 {
  if cfg!(miri) { 2 } else { 192 }
}

fn max_ops() -> usize {
  if cfg!(miri) { 21 } else { 80 }
}

proptest! {
  #![proptest_config(ProptestConfig {
    cases: cases(),
    ..ProptestConfig::default()
  })]

  #[test]
  fn one_place_holds_behind_every_call(ops in prop::collection::vec(op_strategy(), 1..max_ops())) {
    let limits = Limits::new()
      .with_max_local_uni_streams(4)
      .with_max_chunks(128)
      .with_max_items(256)
      .with_max_send_octets(256 * 1024);
    let mut st: Streams<Vec<u8>, Global> = Streams::with_reserved(true, limits, Global).unwrap();
    st.peer_limits(peer_limits_for(256 * 1024, 64 * 1024, 4, 4, None)).unwrap();

    let mut ids = Vec::new();
    for _ in 0..4 {
      ids.push(st.open(StreamDir::Uni).unwrap());
    }

    let mut in_flight: Vec<Item> = Vec::new();
    let mut acked: BTreeMap<StreamId, BTreeSet<u64>> = BTreeMap::new();
    let mut place_to_id: BTreeMap<u32, StreamId> = BTreeMap::new();
    for &id in &ids {
      let snap = st.inspect_stream(id).unwrap();
      place_to_id.insert(snap.place, id);
    }

    for op in ops {
      match op {
        Op::Send { stream, len } => {
          let id = ids[usize::from(stream) % ids.len()];
          let _ = st.send(id, vec![0x5a; usize::from(len)]);
        }
        Op::Finish { stream } => {
          let id = ids[usize::from(stream) % ids.len()];
          let _ = st.finish(id);
        }
        Op::Reset { stream, code } => {
          let id = ids[usize::from(stream) % ids.len()];
          let _ = st.reset(id, u64::from(code));
        }
        Op::WriteAgain { room, limit } => {
          let mut out = vec![0u8; usize::from(room)];
          let mut budget = usize::from(limit);
          let _ = st.write_again(Level::Data, &mut out, |it| {
            if budget == 0 {
              return false;
            }
            budget -= 1;
            in_flight.push(it);
            true
          });
        }
        Op::WriteNew { room, limit } => {
          let mut out = vec![0u8; usize::from(room)];
          let mut budget = usize::from(limit);
          let _ = st.write_new(Level::Data, &mut out, |it| {
            if budget == 0 {
              return false;
            }
            budget -= 1;
            in_flight.push(it);
            true
          });
        }
        Op::Settle { idx, ack } => {
          if !in_flight.is_empty() {
            let pos = usize::from(idx) % in_flight.len();
            let it = in_flight.swap_remove(pos);
            let fate = if ack { Fate::Acked } else { Fate::Lost };
            if fate == Fate::Acked
              && let Item::Octets { chunk, at, len } = it
              && let Some((owner, chunk_at, _, _, _)) = st.inspect_chunk(chunk)
              && let Some(&id) = place_to_id.get(&owner)
              && st.inspect_stream(id).is_some_and(|sn| sn.reset_code.is_none())
            {
              let start = chunk_at + u64::from(at);
              let end = start + u64::from(len);
              let set = acked.entry(id).or_default();
              for off in start..end {
                prop_assert!(set.insert(off), "offset {off} acknowledged twice");
              }
            }
            st.settle(it, fate);
          }
        }
      }
      // Also drain any control items cleanly so control ring stays exercised.
      let mut ctrl_out = [0u8; 256];
      let _ = st.write_control(&mut ctrl_out, |it| {
        in_flight.push(it);
        true
      });
      assert_one_place(&st, &ids, &in_flight, &acked);
    }

    // Drain everything to completion: zero leaks!
    for &id in &ids {
      let _ = st.finish(id);
      let _ = st.release(id);
    }
    for _ in 0..256 {
      let mut out = [0u8; 1_200];
      let _ = st.write_control(&mut out, |it| {
        in_flight.push(it);
        true
      });
      let _ = st.write_again(Level::Data, &mut out, |it| {
        in_flight.push(it);
        true
      });
      let _ = st.write_new(Level::Data, &mut out, |it| {
        in_flight.push(it);
        true
      });
      while let Some(it) = in_flight.pop() {
        st.settle(it, Fate::Acked);
      }
      while st.poll_event().is_some() {}
    }
    prop_assert_eq!(st.live_chunks(), 0);
    prop_assert_eq!(st.live_data_items(), 0);
    prop_assert_eq!(st.live_streams(), 0);
  }
}
