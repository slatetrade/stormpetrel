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
fn baseline_fingerprints_unchanged_when_rate_and_lost_rows_off() {
  let a = addr("192.0.2.1:1000");
  let b = addr("192.0.2.2:2000");

  // 1. Default lossless plan, seed 1.
  let mut line1 = Line::new(1);
  for n in 0u8..10 {
    line1.send(a, b, 0b10, None, &[n; 12]);
  }
  while let Some(at) = line1.next() {
    let _ = line1.advance(at);
  }
  assert_eq!(line1.report().fingerprint(), 0x5423_7c53_3020_34e7);

  // 2. Mixed impairments, seed 42.
  let mut line2 = Line::new(42);
  line2.set_plan(
    Plan::new()
      .with_delay(Duration::from_millis(5)..Duration::from_millis(80))
      .with_loss(150)
      .with_copies(50)
      .with_flipped_bits(20)
      .with_ecn_marks(200),
  );
  for n in 0u16..200 {
    line2.send(a, b, 0b10, None, &n.to_be_bytes());
  }
  while let Some(at) = line2.next() {
    let _ = line2.advance(at);
  }
  assert_eq!(line2.report().fingerprint(), 0x3a68_2f80_5c68_2532);

  // 3. Periodic reorder, seed 3.
  let mut line3 = Line::new(3);
  line3.set_plan(Plan::new().with_reorder(Some(Reorder::new(16, 8))));
  for n in 1u8..=32 {
    line3.send(a, b, 0, None, &[n]);
  }
  while let Some(at) = line3.next() {
    let _ = line3.advance(at);
  }
  assert_eq!(line3.report().fingerprint(), 0x7693_d5e1_5ef6_1c06);
}

#[test]
fn rate_serializes_with_28_octet_overhead_before_delay() {
  let a = addr("192.0.2.1:1000");
  let b = addr("192.0.2.2:2000");

  // 1,000,000 B/s: each 972 B payload + 28 B header = 1,000 B -> exactly 1 ms serialization.
  let mut line = Line::new(1);
  line.set_plan(
    Plan::new()
      .with_delay(Duration::from_millis(10)..Duration::from_millis(10))
      .with_rate(1_000_000, 100_000),
  );
  for n in 0u8..5 {
    line.send(a, b, 0, None, &[n; 972]);
  }

  let mut arrived = Vec::new();
  while let Some(at) = line.next() {
    for arr in line.advance(at) {
      arrived.push((at, arr.data()[0]));
    }
  }
  assert_eq!(
    arrived,
    vec![
      (Duration::from_millis(11), 0),
      (Duration::from_millis(12), 1),
      (Duration::from_millis(13), 2),
      (Duration::from_millis(14), 3),
      (Duration::from_millis(15), 4),
    ]
  );

  // Serialization happens BEFORE variable propagation delay: with a wide
  // jitter range, a later packet that received a shorter propagation delay
  // still overtakes an earlier one, and queue occupancy is evaluated at send
  // time rather than after propagation delay.
  let mut jitter = Line::new(77);
  jitter.set_plan(
    Plan::new()
      .with_delay(Duration::from_millis(5)..Duration::from_millis(50))
      .with_rate(1_000_000, 10_000),
  );
  for n in 0u8..10 {
    jitter.send(a, b, 0, None, &[n; 972]);
  }
  let mut arrivals = Vec::new();
  while let Some(at) = jitter.next() {
    for arr in jitter.advance(at) {
      arrivals.push((at, arr.data()[0]));
    }
  }
  assert_eq!(arrivals.len(), 10);
  for &(at, idx) in &arrivals {
    let depart = Duration::from_millis(u64::from(idx) + 1);
    assert!(at >= depart + Duration::from_millis(5));
    assert!(at < depart + Duration::from_millis(50));
  }
  assert!(
    arrivals.windows(2).any(|w| w[0].1 > w[1].1),
    "jitter applied after serialization should reorder some packets"
  );
}

#[test]
fn rate_buffer_counts_octets_not_datagrams_and_reports_queue_dropped() {
  let a = addr("192.0.2.1:1000");
  let b = addr("192.0.2.2:2000");

  // Waiting buffer of 3,000 octets:
  // 1) 20 tiny datagrams (100 B payload -> 128 B wire): 1 on wire + 19 waiting
  //    (19 * 128 = 2,432 B <= 3,000 B) -> all 20 accepted, 0 dropped.
  let mut small = Line::new(2);
  small.set_plan(
    Plan::new()
      .with_delay(Duration::from_millis(20)..Duration::from_millis(20))
      .with_rate(1_000_000, 3_000),
  );
  for n in 0u8..20 {
    small.send(a, b, 0, None, &[n; 100]);
  }
  while let Some(at) = small.next() {
    let _ = small.advance(at);
  }
  let r_small = small.report();
  assert_eq!(
    (
      r_small.sent(),
      r_small.lost(),
      r_small.queue_dropped(),
      r_small.delivered()
    ),
    (20, 0, 0, 20)
  );

  // 2) 10 large datagrams (1,400 B payload -> 1,428 B wire): 1 leaves wire
  //    immediately, 2 wait (2 * 1,428 = 2,856 B <= 3,000 B), 7 tail-dropped.
  let mut large = Line::new(3);
  large.set_plan(
    Plan::new()
      .with_delay(Duration::from_millis(20)..Duration::from_millis(20))
      .with_rate(1_000_000, 3_000),
  );
  for n in 0u8..10 {
    large.send(a, b, 0, None, &[n; 1_400]);
  }
  let _ = large.advance(Duration::from_micros(1_500));
  large.send(a, b, 0, None, &[99; 1_400]);
  while let Some(at) = large.next() {
    let _ = large.advance(at);
  }
  let r_large = large.report();
  assert_eq!(
    (
      r_large.sent(),
      r_large.lost(),
      r_large.queue_dropped(),
      r_large.delivered()
    ),
    (11, 7, 7, 4)
  );

  // 3) Rate 0 disables rate limiting and buffer drops even with tiny buffer.
  let mut off = Line::new(4);
  off.set_plan(Plan::new().with_rate(0, 10));
  for n in 0u8..10 {
    off.send(a, b, 0, None, &[n; 1_400]);
  }
  let got = off.advance(Duration::from_millis(10));
  assert_eq!(got.len(), 10);
  assert_eq!(off.report().queue_dropped(), 0);
}

#[test]
fn lost_rows_drops_exact_run_length() {
  let a = addr("192.0.2.1:1000");
  let b = addr("192.0.2.2:2000");

  for &(per_mille, length) in &[(20u16, 8u8), (30u16, 5u8), (100u16, 1u8)] {
    let mut line = Line::new(500 + u64::from(length));
    line.set_plan(Plan::new().with_lost_rows(per_mille, length));
    let total = 2_000u16;
    for n in 0..total {
      line.send(a, b, 0, None, &n.to_be_bytes());
    }
    let mut got = vec![false; usize::from(total)];
    while let Some(at) = line.next() {
      for arr in line.advance(at) {
        let idx = u16::from_be_bytes([arr.data()[0], arr.data()[1]]) as usize;
        got[idx] = true;
      }
    }
    let report = line.report();
    assert_eq!(report.sent(), u64::from(total));
    assert_eq!(report.lost() + report.delivered(), u64::from(total));
    assert!(report.lost() > 0, "expected at least one lost burst");

    let mut i = 0usize;
    let mut saw_exact = false;
    while i < got.len() {
      if got[i] {
        i += 1;
        continue;
      }
      let start = i;
      while i < got.len() && !got[i] {
        i += 1;
      }
      let run_len = i - start;
      if i < got.len() {
        assert_eq!(
          run_len % usize::from(length),
          0,
          "lost run of {run_len} is not a multiple of {length} at start={start}"
        );
        if run_len == usize::from(length) {
          saw_exact = true;
        }
      }
    }
    assert!(saw_exact, "expected at least one exact run of {length}");
  }
}

#[test]
fn rate_serializes_back_to_back_datagrams_and_late_bursts_delay_whole_groups() {
  let a = addr("192.0.2.1:1000");
  let b = addr("192.0.2.2:2000");

  // 1,000,000 octets/s -> each 972-octet payload (+ 28 B IPv4/UDP) takes 1 ms to serialize.
  let mut line = Line::new(7);
  line.set_plan(
    Plan::new()
      .with_delay(Duration::from_millis(5)..Duration::from_millis(5))
      .with_rate(1_000_000, usize::MAX),
  );
  line.send(a, b, 0, None, &[1u8; 972]);
  line.send(a, b, 0, None, &[2u8; 972]);
  line.send(a, b, 0, None, &[3u8; 972]);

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

#[test]
fn ten_named_bad_lines_have_consistent_rates_rtts_and_plans() {
  assert_eq!(BAD_LINES.len(), 10);
  let names: Vec<&str> = BAD_LINES.iter().map(|l| l.name).collect();
  assert_eq!(
    names,
    vec![
      "wire", "home", "shallow", "deep", "mobile", "far", "lossy", "rows", "mixed", "space"
    ]
  );
  for line in BAD_LINES {
    assert_eq!(bad_line(line.name), Some(line));
    assert_eq!(line.rate_bps, line.mbps * 125_000);
    assert_eq!(line.one_way_min + line.one_way_max, line.rtt());
    assert!(line.buffer_bytes > 0);
    let plan = line.plan();
    assert_eq!(plan.rate, line.rate_bps);
    assert_eq!(plan.rate_buffer, line.buffer_bytes);
    assert_eq!(plan.loss, line.loss_per_mille);
  }
  assert_eq!(bad_line("nonexistent"), None);
  assert_eq!(bad_line("wire").unwrap().bulk_bytes(), WIRE_BULK_BYTES);
  assert_eq!(bad_line("home").unwrap().bulk_bytes(), STD_BULK_BYTES);
}
