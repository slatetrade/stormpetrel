use super::*;
use crate::{
  received::{EcnCodepoint, Received, Space},
  time::Time,
};

#[cfg(any(feature = "alloc", feature = "std"))]
use core::time::Duration;

#[cfg(any(feature = "alloc", feature = "std"))]
use crate::{
  frame::{
    AckRange, EcnCounts, Frame, ResetStreamFrame, StreamDir, StreamFrame, decode_frame, encode_ack,
  },
  limits::{CongestionAlgorithm, Limits},
  recovery::{Fate, Recovery, Room, Sent, View},
  stream::{
    Needed, Streams,
    types::{Item, Level, PeerLimits, StreamId},
  },
};

const MS: u64 = 1_000_000;

#[cfg(any(feature = "alloc", feature = "std"))]
fn decode_ack(ranges: &[(u64, u64)], ecn: Option<EcnCounts>) -> std::vec::Vec<u8> {
  let ack_ranges: std::vec::Vec<AckRange> = ranges
    .iter()
    .map(|&(lo, hi)| AckRange::new(lo, hi).unwrap())
    .collect();
  let mut buf = [0u8; 256];
  let n = encode_ack(0, &ack_ranges, ecn, &mut buf).unwrap();
  buf[..n].to_vec()
}

#[test]
fn received_check_digest_and_marks() {
  let mut rx = Received::new(Space::Data);
  rx.check().unwrap();
  let d0 = rx.digest();
  assert_eq!(rx.marks(), 0);

  // Trigger out-of-order/gap ACK and ECN-CE marks.
  assert!(rx.insert(Time::from_nanos(10 * MS), 100, true, EcnCodepoint::Ce));
  rx.check().unwrap();
  let m1 = rx.marks();
  assert_ne!(m1 & MARK_RECEIVED_ECN_CE, 0);
  assert_ne!(m1 & MARK_RECEIVED_OUT_OF_ORDER_ACK, 0);
  assert_eq!(rx.marks(), 0, "marks() must clear after read");
  let d1 = rx.digest();
  assert_ne!(d0, d1);

  // Trigger below-window refusal mark, passed-over mark, cut mark, and held-back mark.
  assert!(rx.insert(Time::from_nanos(20 * MS), 2_000, true, EcnCodepoint::NotEct));
  assert!(!rx.insert(Time::from_nanos(21 * MS), 0, false, EcnCodepoint::NotEct));
  rx.check().unwrap();
  let mut buf = [0u8; 64];
  // Room 10 fits only the newest range [2000..=2000] plus ECN counts when
  // another range is open, exercising both `received.cut` and `received.passed_over`.
  assert!(rx.insert(Time::from_nanos(22 * MS), 1_998, true, EcnCodepoint::NotEct));
  let (_, cut_item) = rx
    .write(Time::from_nanos(23 * MS), 10, 0, &mut buf)
    .unwrap();
  assert!(cut_item.is_none());
  let m2 = rx.marks();
  assert_ne!(m2 & MARK_RECEIVED_BELOW_WINDOW, 0);
  assert_ne!(m2 & MARK_RECEIVED_CUT, 0);
  assert_ne!(m2 & MARK_RECEIVED_PASSED_OVER, 0);

  // Trigger held-back mark when a late packet arrives after a whole frame.
  let mut hb = Received::new(Space::Data);
  for pn in [1u64, 2, 3, 5] {
    assert!(hb.insert(Time::from_nanos(MS), pn, true, EcnCodepoint::NotEct));
  }
  let (_, Some(largest)) = hb.write(Time::from_nanos(2 * MS), 64, 0, &mut buf).unwrap() else {
    panic!("expected whole frame");
  };
  assert!(hb.insert(Time::from_nanos(3 * MS), 4, true, EcnCodepoint::NotEct));
  hb.ack_acked(largest);
  hb.check().unwrap();
  assert_ne!(hb.marks() & MARK_RECEIVED_HELD_BACK, 0);

  // Deterministic digest across two independent instances.
  let mut a = Received::new(Space::Data);
  let mut b = Received::new(Space::Data);
  for (t, pn, el, ecn) in [
    (MS, 0, true, EcnCodepoint::NotEct),
    (2 * MS, 5, true, EcnCodepoint::Ect0),
    (3 * MS, 2, false, EcnCodepoint::Ce),
  ] {
    a.insert(Time::from_nanos(t), pn, el, ecn);
    b.insert(Time::from_nanos(t), pn, el, ecn);
    assert_eq!(a.digest(), b.digest());
  }
  assert_eq!(a.digest(), b.digest());
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn recovery_digest_is_identical_across_lazy_and_reserved_capacities() {
  let limits = Limits::new()
    .with_congestion(CongestionAlgorithm::Cubic)
    .with_max_packets_in_flight(64)
    .with_max_items(128);
  let mut lazy = Recovery::<u32>::new(true, limits);
  let mut reserved = Recovery::<u32>::with_reserved(true, limits, std::alloc::Global).unwrap();

  assert_eq!(lazy.digest(), reserved.digest());
  lazy.check().unwrap();
  reserved.check().unwrap();

  let info = Sent {
    size: 1_200,
    eliciting: true,
    padded: false,
    ecn: true,
    path_probe: false,
  };
  for i in 0..8u32 {
    let t = Time::from_nanos(u64::from(i + 1) * 10 * MS);
    assert!(lazy.item(Space::Data, i + 1));
    assert!(reserved.item(Space::Data, i + 1));
    let pn_l = lazy.sent(t, Space::Data, info);
    let pn_r = reserved.sent(t, Space::Data, info);
    assert_eq!(pn_l, pn_r);
    lazy.check().unwrap();
    reserved.check().unwrap();
    assert_eq!(lazy.digest(), reserved.digest());
  }

  // ACK packets 5..=7 -> triggers packet-threshold loss on 0..=4 and congestion event.
  let wire = decode_ack(&[(5, 7)], Some(EcnCounts::new(3, 0, 0).unwrap()));
  let (_, Frame::Ack(ack)) = decode_frame(&wire).unwrap() else {
    unreachable!();
  };
  let now = Time::from_nanos(120 * MS);
  lazy
    .handle_ack(
      now,
      Space::Data,
      &ack,
      Duration::from_millis(2),
      true,
      |_, _| {},
    )
    .unwrap();
  reserved
    .handle_ack(
      now,
      Space::Data,
      &ack,
      Duration::from_millis(2),
      true,
      |_, _| {},
    )
    .unwrap();
  lazy.check().unwrap();
  reserved.check().unwrap();
  assert_eq!(lazy.digest(), reserved.digest());
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn recovery_all_marks_are_reachable_and_named() {
  let mut seen: u128 = 0;

  // Received marks (0, 1, 2, 114, 115, 116).
  let mut rx = Received::new(Space::Data);
  let mut ack_buf = [0u8; 64];
  rx.insert(Time::from_nanos(MS), 10, true, EcnCodepoint::Ce);
  rx.insert(Time::from_nanos(2 * MS), 2_000, true, EcnCodepoint::NotEct);
  rx.insert(Time::from_nanos(3 * MS), 0, false, EcnCodepoint::NotEct);
  rx.insert(Time::from_nanos(4 * MS), 1_998, true, EcnCodepoint::NotEct);
  let (_, cut_item) = rx
    .write(Time::from_nanos(5 * MS), 10, 0, &mut ack_buf)
    .unwrap();
  assert!(cut_item.is_none());
  let (_, Some(largest)) = rx
    .write(Time::from_nanos(6 * MS), 64, 0, &mut ack_buf)
    .unwrap()
  else {
    panic!("expected whole frame");
  };
  rx.insert(Time::from_nanos(7 * MS), 1_999, true, EcnCodepoint::NotEct);
  rx.ack_acked(largest);
  seen |= rx.marks();

  // Recovery marks (3..17).
  let limits = Limits::new()
    .with_congestion(CongestionAlgorithm::Cubic)
    .with_max_packets_in_flight(32)
    .with_max_items(64);
  let mut rec = Recovery::<u32>::with_reserved(true, limits, std::alloc::Global).unwrap();
  let info = Sent {
    size: 1_200,
    eliciting: true,
    padded: false,
    ecn: true,
    path_probe: false,
  };

  // 1. Optimistic ACK rejection on skipped packet number.
  let skipped = rec.skip_next(Space::Data);
  let bad_ack = decode_ack(&[(skipped, skipped)], None);
  let (_, Frame::Ack(ack)) = decode_frame(&bad_ack).unwrap() else {
    unreachable!();
  };
  assert!(
    rec
      .handle_ack(
        Time::from_nanos(5 * MS),
        Space::Data,
        &ack,
        Duration::ZERO,
        true,
        |_, _| {}
      )
      .is_err()
  );

  // 2. Establish RTT sample, then trigger packet-threshold loss + CUBIC epoch start
  //    + fast convergence + ECN-CE congestion + pacer throttle.
  let pn1 = rec.sent(Time::from_nanos(10 * MS), Space::Data, info);
  let ack1 = decode_ack(&[(pn1, pn1)], Some(EcnCounts::new(1, 0, 0).unwrap()));
  let (_, Frame::Ack(a1)) = decode_frame(&ack1).unwrap() else {
    unreachable!();
  };
  rec
    .handle_ack(
      Time::from_nanos(40 * MS),
      Space::Data,
      &a1,
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();

  // Send 5 packets spaced out so pn2 is lost by packet threshold, pn5 acked -> CC event 1.
  let pn2 = rec.sent(Time::from_nanos(50 * MS), Space::Data, info);
  let pn3 = rec.sent(Time::from_nanos(60 * MS), Space::Data, info);
  let pn4 = rec.sent(Time::from_nanos(70 * MS), Space::Data, info);
  let pn5 = rec.sent(Time::from_nanos(80 * MS), Space::Data, info);
  let ack5 = decode_ack(&[(pn5, pn5)], Some(EcnCounts::new(2, 0, 0).unwrap()));
  let (_, Frame::Ack(a5)) = decode_frame(&ack5).unwrap() else {
    unreachable!();
  };
  rec
    .handle_ack(
      Time::from_nanos(110 * MS),
      Space::Data,
      &a5,
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();

  // Advance to loss timer so pn3/pn4 expire by time threshold.
  let view = View {
    client: true,
    confirmed: true,
    keys: [false, false, true],
    waiting: [None, None],
    heard: Time::from_nanos(110 * MS),
    may_send: true,
  };
  if let Some(due) = rec.deadline(&view) {
    let _ = rec.handle_deadline(due, &view, |_, _| {});
  }
  let _ = (pn2, pn3, pn4);

  // Send a post-recovery flight utilizing the reduced window (7 * 1200 = 8400)
  // and ack it -> enters CUBIC congestion avoidance (epoch_start).
  let mut ca_lo = 0u64;
  let mut ca_hi = 0u64;
  for k in 0..7u64 {
    let pn = rec.sent(Time::from_nanos(200 * MS), Space::Data, info);
    if k == 0 {
      ca_lo = pn;
    }
    ca_hi = pn;
  }
  let ack6 = decode_ack(&[(ca_lo, ca_hi)], Some(EcnCounts::new(9, 0, 0).unwrap()));
  let (_, Frame::Ack(a6)) = decode_frame(&ack6).unwrap() else {
    unreachable!();
  };
  rec
    .handle_ack(
      Time::from_nanos(230 * MS),
      Space::Data,
      &a6,
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();

  // Send another packet and report ECN-CE -> triggers ecn_ce_congestion + cubic_fast_convergence
  // (window < w_max).
  let pn7 = rec.sent(Time::from_nanos(240 * MS), Space::Data, info);
  let ack7 = decode_ack(&[(pn7, pn7)], Some(EcnCounts::new(9, 0, 1).unwrap()));
  let (_, Frame::Ack(a7)) = decode_frame(&ack7).unwrap() else {
    unreachable!();
  };
  rec
    .handle_ack(
      Time::from_nanos(270 * MS),
      Space::Data,
      &a7,
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();

  // Drain pacer burst to hit Room::Pace: grow cwnd above 10*1200 in slow start
  // with 100 ms RTT via a full 10-packet flight (so pacer burst cap = 10*1200
  // < cwnd = 20*1200), then send 10 datagrams in the same instant so tokens hit
  // 0 while cwnd still has room.
  let mut rec_pace = Recovery::<u32>::with_reserved(true, limits, std::alloc::Global).unwrap();
  let mut pace_lo = 0u64;
  let mut pace_hi = 0u64;
  for k in 0..10u64 {
    let pn = rec_pace.sent(Time::from_nanos(200 * MS), Space::Data, info);
    if k == 0 {
      pace_lo = pn;
    }
    pace_hi = pn;
  }
  let wire = decode_ack(&[(pace_lo, pace_hi)], None);
  let (_, Frame::Ack(a)) = decode_frame(&wire).unwrap() else {
    unreachable!();
  };
  rec_pace
    .handle_ack(
      Time::from_nanos(300 * MS),
      Space::Data,
      &a,
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();
  let burst_t = Time::from_nanos(1_000 * MS);
  let mut throttled = false;
  for _ in 0..20 {
    match rec_pace.room(burst_t, Space::Data, true) {
      Room::Pace(_) => {
        throttled = true;
        break;
      }
      Room::Octets(_) => {
        let _ = rec_pace.sent(burst_t, Space::Data, info);
      }
      Room::Window | Room::Full => break,
    }
  }
  assert!(throttled, "expected pacer to throttle burst");
  seen |= rec.marks() | rec_pace.marks();

  // Persistent congestion + ECN failure + PTO fired + probe steal + probe eviction.
  let small_limits = Limits::new()
    .with_congestion(CongestionAlgorithm::Cubic)
    .with_max_packets_in_flight(32)
    .with_max_items(64);
  let mut rec2 = Recovery::<u32>::with_reserved(true, small_limits, std::alloc::Global).unwrap();
  // Establish RTT first.
  let p0 = rec2.sent(Time::from_nanos(10 * MS), Space::Data, info);
  let ack0 = decode_ack(&[(p0, p0)], Some(EcnCounts::new(1, 0, 0).unwrap()));
  let (_, Frame::Ack(a0)) = decode_frame(&ack0).unwrap() else {
    unreachable!();
  };
  rec2
    .handle_ack(
      Time::from_nanos(30 * MS),
      Space::Data,
      &a0,
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();

  // Two packets separated by 10 seconds -> both lost when 4th packet is acked (without ECN -> ecn_failed!).
  let _ = rec2.sent(Time::from_nanos(100 * MS), Space::Data, info);
  let _ = rec2.sent(Time::from_nanos(10_100 * MS), Space::Data, info);
  let _ = rec2.sent(Time::from_nanos(10_110 * MS), Space::Data, info);
  let p_hi = rec2.sent(Time::from_nanos(10_120 * MS), Space::Data, info);
  let ack_hi = decode_ack(&[(p_hi, p_hi)], None);
  let (_, Frame::Ack(ahi)) = decode_frame(&ack_hi).unwrap() else {
    unreachable!();
  };
  rec2
    .handle_ack(
      Time::from_nanos(10_150 * MS),
      Space::Data,
      &ahi,
      Duration::ZERO,
      true,
      |_, _| {},
    )
    .unwrap();

  // Fill packet ring completely (cap = 32), then call probe(waits = false) to evict oldest AND steal items!
  for k in 0..32u32 {
    assert!(rec2.item(Space::Data, k + 1));
    let _ = rec2.sent(
      Time::from_nanos((11_000 + u64::from(k)) * MS),
      Space::Data,
      info,
    );
  }
  assert_eq!(rec2.ring_packets_len(Space::Data), 32);
  assert!(rec2.probe(Space::Data, false, |_, _| {}));

  // Fire PTO.
  let view2 = View {
    client: true,
    confirmed: true,
    keys: [false, false, true],
    waiting: [None, None],
    heard: Time::from_nanos(11_010 * MS),
    may_send: true,
  };
  let due = rec2.deadline(&view2).expect("pto deadline");
  let owed = rec2.handle_deadline(due, &view2, |_, _| {});
  assert!(!owed.is_empty());

  // New path & Retry resets.
  rec2.new_path();
  rec2.retry(|_, _| {});
  rec2.check().unwrap();
  seen |= rec2.marks();

  // Stream marks (17..27).
  let stream_limits = Limits::new()
    .with_max_local_bidi_streams(4)
    .with_max_local_uni_streams(4)
    .with_max_peer_bidi_streams(4)
    .with_max_peer_uni_streams(4)
    .with_stream_window(4_096)
    .with_connection_window(8_192)
    .with_stream_update_threshold(64)
    .with_connection_update_threshold(64)
    .with_max_chunks(32)
    .with_max_items(64)
    .with_max_datagrams(8);
  let mut st = Streams::<&'static [u8], std::alloc::Global>::with_reserved(
    false,
    stream_limits,
    std::alloc::Global,
  )
  .unwrap();
  st.peer_limits(PeerLimits {
    initial_max_data: 8_192,
    initial_max_stream_data_bidi_local: 4_096,
    initial_max_stream_data_bidi_remote: 4_096,
    initial_max_stream_data_uni: 4_096,
    initial_max_streams_bidi: 4,
    initial_max_streams_uni: 4,
    max_datagram_frame_size: Some(1_200),
  })
  .unwrap();

  // Peer skips stream 0 and sends FIN at offset 10 on stream 4 -> implicit_open + fin_before_last_bytes.
  let id4 = StreamId::new(4).unwrap();
  let mut needed = Needed::default();
  st.make_room(&mut needed, id4, 10, 4).unwrap();
  let sf = StreamFrame::new(4, 10, b"tail", true).unwrap();
  st.receive(&sf, |p| p.octets.len()).unwrap();
  st.check().unwrap();

  // Peer resets implicitly opened stream 0 at final_size=100 -> reset_credits_window + flow_window_update_queued.
  let id0 = StreamId::new(0).unwrap();
  st.handle_reset_stream(&ResetStreamFrame::new(0, 7, 100).unwrap())
    .unwrap();
  assert!(st.reset(id0, 0));
  let mut wire = [0u8; 256];
  let mut ctrl_items: std::vec::Vec<Item> = std::vec::Vec::new();
  let _ = st.write_control(&mut wire, |it| {
    ctrl_items.push(it);
    true
  });
  for it in ctrl_items {
    st.settle(it, Fate::Acked);
  }
  while st.poll_event().is_some() {}
  assert!(st.release(id0));
  st.check().unwrap();

  // Local send + Lost + write_again -> retransmit_written.
  let local = st.open(StreamDir::Bidi).unwrap();
  st.send(local, b"hello world".as_slice()).unwrap();
  let mut data_items: std::vec::Vec<Item> = std::vec::Vec::new();
  let n = st.write_new(Level::Data, &mut wire, |it| {
    data_items.push(it);
    true
  });
  assert!(n > 0 && !data_items.is_empty());
  for it in &data_items {
    st.settle(*it, Fate::Lost);
  }
  assert!(st.write_again(Level::Data, &mut wire, |_| true) > 0);
  for it in data_items {
    st.settle(it, Fate::Acked);
  }

  // Oversized datagram dropped after smaller max_empty_packet.
  st.send_datagram(b"0123456789abcdef".as_slice(), 100)
    .unwrap();
  assert_eq!(st.write_datagram(&mut wire, 4), 0);

  // CRYPTO discard and 0-RTT begin_again.
  st.discard(Level::Initial);
  st.begin_again();
  st.check().unwrap();
  seen |= st.marks();

  // Every named mark of these three in `MARKS` must have been exercised. The keys and the
  // connection/endpoint state machines look after their own.
  for (bit, name) in MARKS.iter().enumerate().filter(|(_, name)| {
    name.starts_with("received.") || name.starts_with("recovery.") || name.starts_with("stream.")
  }) {
    assert_ne!(
      seen & (1u128 << bit),
      0,
      "simulation mark bit {bit} ({name}) was never hit"
    );
  }
}

#[test]
fn reserved_marks_layout() {
  assert_eq!(MARKS.len(), 117);
  assert!(MARKS[..34].iter().all(|name| !name.is_empty()));
  assert!(MARKS[114..].iter().all(|name| !name.is_empty()));
  for (i, a) in MARKS.iter().enumerate() {
    if a.is_empty() {
      continue;
    }
    for (j, b) in MARKS.iter().enumerate().skip(i + 1) {
      assert_ne!(a, b, "duplicate mark name `{a}` at slots {i} and {j}");
    }
  }
}

#[cfg(any(feature = "alloc", feature = "std"))]
#[test]
fn streams_digest_is_identical_across_lazy_and_reserved_capacities() {
  let limits = Limits::new()
    .with_max_local_bidi_streams(4)
    .with_max_local_uni_streams(4)
    .with_max_peer_bidi_streams(4)
    .with_max_peer_uni_streams(4)
    .with_stream_window(4_096)
    .with_connection_window(8_192)
    .with_max_chunks(32)
    .with_max_items(64)
    .with_max_datagrams(8);
  let mut lazy =
    Streams::<&'static [u8], std::alloc::Global>::new_in(true, limits, std::alloc::Global);
  let mut reserved =
    Streams::<&'static [u8], std::alloc::Global>::with_reserved(true, limits, std::alloc::Global)
      .unwrap();
  assert_eq!(lazy.digest(), reserved.digest());

  let pl = PeerLimits {
    initial_max_data: 8_192,
    initial_max_stream_data_bidi_local: 4_096,
    initial_max_stream_data_bidi_remote: 4_096,
    initial_max_stream_data_uni: 4_096,
    initial_max_streams_bidi: 4,
    initial_max_streams_uni: 4,
    max_datagram_frame_size: Some(1_200),
  };
  lazy.peer_limits(pl).unwrap();
  reserved.peer_limits(pl).unwrap();
  assert_eq!(lazy.digest(), reserved.digest());

  let s_l = lazy.open(StreamDir::Bidi).unwrap();
  let s_r = reserved.open(StreamDir::Bidi).unwrap();
  assert_eq!(s_l, s_r);
  lazy.send(s_l, b"deterministic payload".as_slice()).unwrap();
  reserved
    .send(s_r, b"deterministic payload".as_slice())
    .unwrap();
  let mut buf_l = [0u8; 256];
  let mut buf_r = [0u8; 256];
  let mut items_l = std::vec::Vec::new();
  let mut items_r = std::vec::Vec::new();
  let nl = lazy.write_new(Level::Data, &mut buf_l, |it| {
    items_l.push(it);
    true
  });
  let nr = reserved.write_new(Level::Data, &mut buf_r, |it| {
    items_r.push(it);
    true
  });
  assert_eq!(nl, nr);
  assert_eq!(&buf_l[..nl], &buf_r[..nr]);
  assert_eq!(lazy.digest(), reserved.digest());
  lazy.check().unwrap();
  reserved.check().unwrap();
}

#[test]
fn broken_reports_reason() {
  let err = Broken::new("example invariant");
  assert_eq!(err.reason(), "example invariant");
  assert!(std::format!("{err}").contains("example invariant"));
}
