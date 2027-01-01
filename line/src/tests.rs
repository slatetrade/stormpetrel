use super::*;

fn addr(s: &str) -> SocketAddr {
  s.parse().unwrap()
}

#[test]
fn default_plan_arrives_in_order_after_10ms() {
  let mut line = Line::new(1);
  let a = addr("192.0.2.1:1000");
  let b = addr("192.0.2.2:2000");
  for n in 0u8..10 {
    line.send(a, b, 0b10, None, &[n; 12]);
  }
  assert_eq!(line.next(), Some(Duration::from_millis(10)));
  assert!(line.advance(Duration::from_millis(9)).is_empty());
  let got = line.advance(Duration::from_millis(10));
  assert_eq!(got.len(), 10);
  for (idx, arrival) in got.iter().enumerate() {
    assert_eq!(arrival.from(), a);
    assert_eq!(arrival.to(), b);
    assert_eq!(arrival.ecn(), 0b10);
    assert_eq!(arrival.stride(), None);
    assert_eq!(arrival.data(), &[idx as u8; 12]);
  }
  let report = line.report();
  assert_eq!(
    (report.sent(), report.lost(), report.delivered()),
    (10, 0, 10)
  );
}

#[test]
fn same_seed_same_fingerprint_and_other_seed_differs() {
  let run = |seed| {
    let mut line = Line::new(seed);
    line.set_plan(
      Plan::new()
        .with_delay(Duration::from_millis(5)..Duration::from_millis(80))
        .with_loss(150)
        .with_copies(50)
        .with_flipped_bits(20)
        .with_ecn_marks(200),
    );
    let a = addr("192.0.2.1:1000");
    let b = addr("192.0.2.2:2000");
    for n in 0u16..200 {
      line.send(a, b, 0b10, None, &n.to_be_bytes());
    }
    while let Some(at) = line.next() {
      let _ = line.advance(at);
    }
    line.report().fingerprint()
  };
  assert_eq!(run(42), run(42));
  assert_ne!(run(42), run(43));
}

#[test]
fn loss_200_per_mille_within_expected_band() {
  let mut line = Line::new(7);
  line.set_plan(Plan::new().with_loss(200));
  let a = addr("192.0.2.1:1000");
  let b = addr("192.0.2.2:2000");
  for _ in 0..10_000 {
    line.send(a, b, 0, None, b"hello");
  }
  let _ = line.advance(Duration::from_secs(1));
  let report = line.report();
  assert_eq!(report.sent(), 10_000);
  assert!(
    (1_850..=2_150).contains(&report.lost()),
    "lost = {}",
    report.lost()
  );
  assert_eq!(report.lost() + report.delivered(), 10_000);
}

#[test]
fn max_queue_bounds_in_flight_datagrams() {
  let mut line = Line::new(5);
  line.set_plan(Plan::new().with_max_queue(Some(4)));
  let a = addr("192.0.2.1:1000");
  let b = addr("192.0.2.2:2000");
  for n in 0u8..10 {
    line.send(a, b, 0, None, &[n; 16]);
  }
  assert_eq!(line.in_flight(), 4);
  let got = line.advance(Duration::from_millis(10));
  assert_eq!(got.len(), 4);
  let report = line.report();
  assert_eq!(report.sent(), 10);
  assert_eq!(report.lost(), 6);
  assert_eq!(report.queue_dropped(), 6);
  assert_eq!(report.delivered(), 4);
}

#[test]
fn reorder_every_16th_arrives_8_later() {
  let mut line = Line::new(3);
  line.set_plan(Plan::new().with_reorder(Some(Reorder::new(16, 8))));
  let a = addr("192.0.2.1:1000");
  let b = addr("192.0.2.2:2000");
  for n in 1u8..=32 {
    line.send(a, b, 0, None, &[n]);
  }
  let mut order = Vec::new();
  while let Some(at) = line.next() {
    for arr in line.advance(at) {
      order.push(arr.data()[0]);
    }
  }
  assert_eq!(order.len(), 32);
  // Packet 16 arrives right after packet 24 (8 subsequent packets passed).
  let pos16 = order.iter().position(|&x| x == 16).unwrap();
  let pos24 = order.iter().position(|&x| x == 24).unwrap();
  assert_eq!(pos16, pos24 + 1);
  // Packet 32 had no 8 subsequent packets, so it flushes via fallback deadline at the end.
  assert_eq!(*order.last().unwrap(), 32);
}

#[test]
fn gro_joins_same_length_and_sender_and_shorter_ends_run() {
  let mut line = Line::new(9);
  line.set_plan(Plan::new().with_gro(8));
  let a = addr("192.0.2.1:1000");
  let c = addr("192.0.2.3:3000");
  let b = addr("192.0.2.2:2000");

  line.send(a, b, 0, None, &[1; 100]);
  line.send(a, b, 0, None, &[2; 100]);
  line.send(a, b, 0, None, &[3; 100]);
  line.send(a, b, 0, None, &[4; 40]);
  line.send(a, b, 0, None, &[5; 100]);
  line.send(c, b, 0, None, &[6; 100]);

  let got = line.advance(Duration::from_millis(10));
  assert_eq!(got.len(), 3);
  assert_eq!(got[0].from(), a);
  assert_eq!(got[0].stride(), Some(100));
  assert_eq!(got[0].data().len(), 340);
  assert_eq!(got[1].from(), a);
  assert_eq!(got[1].stride(), None);
  assert_eq!(got[1].data(), &[5; 100]);
  assert_eq!(got[2].from(), c);
  assert_eq!(got[2].stride(), None);
  assert_eq!(got[2].data(), &[6; 100]);
}

#[test]
fn mtu_drops_1453_and_delivers_1452() {
  let mut line = Line::new(11);
  let a = addr("192.0.2.1:1000");
  let b = addr("192.0.2.2:2000");
  line.send(a, b, 0, None, &[0xaa; 1_453]);
  line.send(a, b, 0, None, &[0xbb; 1_452]);
  let got = line.advance(Duration::from_millis(10));
  assert_eq!(got.len(), 1);
  assert_eq!(got[0].data().len(), 1_452);
  assert_eq!(line.report().lost(), 1);
  assert_eq!(line.report().delivered(), 1);
}

#[test]
fn move_address_rebinds_and_drops_old() {
  let mut line = Line::new(13);
  let old = addr("192.0.2.1:1000");
  let new = addr("192.0.2.1:2000");
  let server = addr("192.0.2.2:443");

  line.move_address(old, new);
  line.send(old, server, 0, None, b"hi");
  line.send(server, old, 0, None, b"lost");
  line.send(server, new, 0, None, b"reached");

  let got = line.advance(Duration::from_millis(10));
  assert_eq!(got.len(), 2);
  assert_eq!(
    (got[0].from(), got[0].to(), got[0].data()),
    (new, server, &b"hi"[..])
  );
  assert_eq!(
    (got[1].from(), got[1].to(), got[1].data()),
    (server, old, &b"reached"[..])
  );
  assert_eq!(line.report().lost(), 1);
  assert_eq!(line.report().delivered(), 2);
}

#[test]
fn plan_between_and_gso_split() {
  let mut line = Line::new(17);
  let a = addr("192.0.2.1:1000");
  let b = addr("192.0.2.2:2000");
  line.set_plan_between(a, b, Plan::new().with_down(true));
  line.send(a, b, 0, Some(10), &[0u8; 25]);
  line.send(b, a, 0b10, Some(10), &[1u8; 25]);
  let got = line.advance(Duration::from_millis(10));
  assert_eq!(got.len(), 3);
  assert_eq!(got[0].data().len(), 10);
  assert_eq!(got[1].data().len(), 10);
  assert_eq!(got[2].data().len(), 5);
  assert_eq!(line.report().sent(), 6);
  assert_eq!(line.report().lost(), 3);
  assert_eq!(line.report().delivered(), 3);
}

#[test]
fn reorder_fallback_across_directions_is_deterministic() {
  let a = addr("192.0.2.1:1000");
  let b = addr("192.0.2.2:2000");

  let run_once = || {
    let mut line = Line::new(99);
    line.set_plan(Plan::new().with_reorder(Some(Reorder::new(1, 2))));
    line.send(a, b, 0, None, b"a-to-b");
    line.send(b, a, 0, None, b"b-to-a");
    let due = line.next().expect("both held packets have fallback");
    let arrivals = line.advance(due);
    let order: Vec<(SocketAddr, SocketAddr, Vec<u8>)> = arrivals
      .into_iter()
      .map(|arr| (arr.from(), arr.to(), arr.into_data()))
      .collect();
    (order, line.report().fingerprint())
  };

  let (expected_order, expected_fp) = run_once();
  assert_eq!(expected_order.len(), 2);
  for _ in 1..64 {
    let (order, fp) = run_once();
    assert_eq!(order, expected_order);
    assert_eq!(fp, expected_fp);
  }
}

#[test]
fn rate_serializes_back_to_back_datagrams_and_late_bursts_delay_whole_groups() {
  let a = addr("192.0.2.1:1000");
  let b = addr("192.0.2.2:2000");

  // 1,000,000 octets/s -> each 1,000-octet datagram takes 1 ms to serialize.
  let mut line = Line::new(7);
  line.set_plan(
    Plan::new()
      .with_delay(Duration::from_millis(5)..Duration::from_millis(5))
      .with_rate(1_000_000),
  );
  line.send(a, b, 0, None, &[1u8; 1_000]);
  line.send(a, b, 0, None, &[2u8; 1_000]);
  line.send(a, b, 0, None, &[3u8; 1_000]);

  assert_eq!(line.next(), Some(Duration::from_millis(6)));
  assert_eq!(line.advance(Duration::from_millis(6)).len(), 1);
  assert_eq!(line.next(), Some(Duration::from_millis(7)));
  assert_eq!(line.advance(Duration::from_millis(7)).len(), 1);
  assert_eq!(line.next(), Some(Duration::from_millis(8)));
  assert_eq!(line.advance(Duration::from_millis(8)).len(), 1);

  // Late bursts delay every packet of a chosen burst by `by`, allowing the next
  // non-delayed burst to overtake it.
  let mut burst_line = Line::new(42);
  burst_line.set_plan(
    Plan::new()
      .with_delay(Duration::from_millis(5)..Duration::from_millis(5))
      .with_late_bursts(4, 500, Duration::from_millis(20)),
  );
  let mut saw_early = 0usize;
  let mut saw_late = 0usize;
  for group in 0..20u8 {
    let base = burst_line.now();
    for k in 0..4u8 {
      burst_line.send(a, b, 0, None, &[group, k]);
    }
    let early = burst_line.advance(base + Duration::from_millis(6));
    let late = burst_line.advance(base + Duration::from_millis(30));
    assert!(
      (early.len() == 4 && late.is_empty()) || (early.is_empty() && late.len() == 4),
      "each burst must arrive wholly early or wholly late"
    );
    if early.len() == 4 {
      saw_early += 1;
    } else {
      saw_late += 1;
    }
  }
  assert!(saw_early > 0 && saw_late > 0);
}
