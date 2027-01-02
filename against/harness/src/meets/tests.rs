// Baseline tests of `quinn-proto` against `quinn-proto` over `line/` with
// real TLS (`rustls`), included once per build (`v011` and `main_git`).

#[test]
fn round_trips_1_20_135_ms_100_seeds() {
  for rtt_ms in [1u64, 20, 135] {
    let rtt = Duration::from_millis(rtt_ms);
    let mut confirm_us = Vec::with_capacity(100);
    let mut c_dgrams_sum = 0u64;
    let mut c_bytes_sum = 0u64;
    let mut s_dgrams_sum = 0u64;
    let mut s_bytes_sum = 0u64;

    for seed in 0u64..100 {
      let mut cfg = MeetConfig::new(0x1000 + rtt_ms * 1_000 + seed, rtt);
      cfg.max_sim = Duration::from_secs(10);
      let mut s = MeetSession::new(cfg.clone());
      s.drive_until(cfg.max_sim, |sess| sess.is_confirmed());

      assert!(
        s.client_connected,
        "seed={seed} rtt={rtt_ms}ms client not connected"
      );
      assert!(
        s.server_connected,
        "seed={seed} rtt={rtt_ms}ms server not connected"
      );
      assert_eq!(s.client_lost, None);
      assert_eq!(s.server_lost, None);
      assert_eq!(s.client_conn.stats().frame_rx.handshake_done, 1);

      let (c_ekm, s_ekm) = s.export_keying_materials();
      assert_eq!(c_ekm, s_ekm, "EKM mismatch at seed={seed}");

      let (c_bi, c_uni, s_bi, s_uni) = s.count_openable_streams();
      assert_eq!(c_bi, cfg.bidi_streams);
      assert_eq!(c_uni, cfg.uni_streams);
      assert_eq!(s_bi, cfg.bidi_streams);
      assert_eq!(s_uni, cfg.uni_streams);

      let c_dgram_max = s.client_conn.datagrams().max_size();
      let (_, sc) = s.server_slot.as_mut().unwrap();
      let s_dgram_max = sc.datagrams().max_size();
      assert!(
        c_dgram_max.is_some_and(|m| m > 0),
        "client datagram max_size"
      );
      assert!(
        s_dgram_max.is_some_and(|m| m > 0),
        "server datagram max_size"
      );

      let c_rtt = s.client_conn.rtt();
      let s_rtt = sc.rtt();
      assert!(
        c_rtt.abs_diff(rtt) <= Duration::from_millis(1),
        "client rtt {c_rtt:?} vs {rtt:?}"
      );
      assert!(
        s_rtt.abs_diff(rtt) <= Duration::from_millis(1),
        "server rtt {s_rtt:?} vs {rtt:?}"
      );
      assert_eq!(s.client_conn.stats().path.lost_packets, 0);
      assert_eq!(sc.stats().path.lost_packets, 0);

      let confirmed = s.confirmed_at.expect("confirmed_at");
      confirm_us.push(confirmed.as_micros() as u64);
      c_dgrams_sum += s.client_tx_datagrams;
      c_bytes_sum += s.client_tx_bytes;
      s_dgrams_sum += s.server_tx_datagrams;
      s_bytes_sum += s.server_tx_bytes;
    }

    confirm_us.sort_unstable();
    eprintln!(
      "[meets-baseline] {ENGINE_NAME} rtt={rtt_ms}ms seeds=100 \
       confirm_us(min/med/max)={}/{}/{} \
       avg_client_tx={:.2}dgrams/{:.0}B avg_server_tx={:.2}dgrams/{:.0}B",
      confirm_us[0],
      confirm_us[50],
      confirm_us[99],
      c_dgrams_sum as f64 / 100.0,
      c_bytes_sum as f64 / 100.0,
      s_dgrams_sum as f64 / 100.0,
      s_bytes_sum as f64 / 100.0,
    );
  }
}

#[test]
fn reordered_server_first_two_datagrams_with_large_cert() {
  let rtt = Duration::from_millis(20);
  let seed = 0x2000_0001;

  // In-order large-cert baseline.
  let mut base_cfg = MeetConfig::new(seed, rtt);
  base_cfg.large_cert = true;
  let mut base = MeetSession::new(base_cfg.clone());
  base.drive_until(base_cfg.max_sim, |s| s.is_confirmed());
  assert!(base.is_confirmed());
  let base_confirm = base.confirmed_at.unwrap();

  // Swapped first two server datagrams.
  let mut swap_cfg = MeetConfig::new(seed, rtt);
  swap_cfg.large_cert = true;
  swap_cfg.swap_server_first_two = true;
  let mut swapped = MeetSession::new(swap_cfg.clone());
  swapped.drive_until(swap_cfg.max_sim, |s| s.is_confirmed());

  assert!(
    swapped.server_swap_done,
    "server first flight must span >= 2 datagrams"
  );
  assert!(swapped.is_confirmed());
  assert!(swapped.client_conn.stats().frame_rx.handshake_done >= 1);
  let c_lost = swapped.client_conn.stats().path.lost_packets;
  let (_, sc) = swapped.server_slot.as_ref().unwrap();
  let s_lost = sc.stats().path.lost_packets;
  let swap_confirm = swapped.confirmed_at.unwrap();
  if ENGINE_NAME == "quinn_main" {
    assert_eq!(c_lost, 0);
    assert_eq!(s_lost, 0);
    assert!(
      swap_confirm <= base_confirm + rtt,
      "swapped confirm {swap_confirm:?} exceeded base {base_confirm:?} + {rtt:?}"
    );
  }

  eprintln!(
    "[meets-baseline] {ENGINE_NAME} reorder_server_first_two \
     in_order_us={} swapped_us={} c_lost={} s_lost={} server_tx={}dgrams/{}B",
    base_confirm.as_micros(),
    swap_confirm.as_micros(),
    c_lost,
    s_lost,
    swapped.server_tx_datagrams,
    swapped.server_tx_bytes,
  );
}

#[test]
fn reordered_client_finished_behind_3000_octet_stream() {
  let rtt = Duration::from_millis(20);
  let seed = 0x2000_0002;

  let base_cfg = MeetConfig::new(seed, rtt);
  let mut base = MeetSession::new(base_cfg.clone());
  base.drive_until(base_cfg.max_sim, |s| s.is_confirmed());
  let base_confirm = base.confirmed_at.unwrap();

  let mut swap_cfg = MeetConfig::new(seed, rtt);
  swap_cfg.swap_client_finished_stream = true;
  let mut swapped = MeetSession::new(swap_cfg.clone());
  swapped.drive_until(swap_cfg.max_sim, |s| {
    s.is_confirmed() && s.server_stream_fin
  });

  assert!(
    swapped.client_swap_done,
    "client Finished + 3000B stream must span >= 2 datagrams"
  );
  assert!(swapped.is_confirmed());
  assert!(swapped.server_stream_fin);
  assert_eq!(swapped.server_stream_bytes.len(), STREAM_PAYLOAD_LEN);
  assert!(
    swapped
      .server_stream_bytes
      .iter()
      .all(|&b| b == STREAM_PAYLOAD_BYTE)
  );
  let c_lost = swapped.client_conn.stats().path.lost_packets;
  let (_, sc) = swapped.server_slot.as_ref().unwrap();
  let s_lost = sc.stats().path.lost_packets;
  let swap_confirm = swapped.confirmed_at.unwrap();
  if ENGINE_NAME == "quinn_main" {
    assert_eq!(c_lost, 0);
    assert_eq!(s_lost, 0);
    assert!(
      swap_confirm <= base_confirm + rtt,
      "swapped client Finished confirm {swap_confirm:?} exceeded base {base_confirm:?} + {rtt:?}"
    );
  }

  eprintln!(
    "[meets-baseline] {ENGINE_NAME} reorder_client_finished \
     in_order_us={} swapped_us={} c_lost={} s_lost={} stream_rx={}B",
    base_confirm.as_micros(),
    swap_confirm.as_micros(),
    c_lost,
    s_lost,
    swapped.server_stream_bytes.len(),
  );
}

#[test]
fn ten_percent_loss_1000_seeds() {
  let rtt = Duration::from_millis(20);
  let mut confirm_ms = Vec::with_capacity(1_000);

  for seed in 0u64..1_000 {
    let mut cfg = MeetConfig::new(0x3000_0000 + seed, rtt);
    cfg.loss_per_mille = 100;
    cfg.client_idle = Duration::from_secs(60);
    cfg.server_idle = Duration::from_secs(60);
    cfg.max_sim = Duration::from_secs(60);

    let mut s = MeetSession::new(cfg.clone());
    s.drive_until(cfg.max_sim, |sess| sess.is_confirmed());
    assert!(
      s.is_confirmed(),
      "10% loss seed={seed} did not confirm within 60s (sim_now={:?}, c_lost={:?}, s_lost={:?})",
      s.sim_now(),
      s.client_lost,
      s.server_lost
    );
    assert!(s.client_conn.stats().frame_rx.handshake_done >= 1);
    confirm_ms.push(s.confirmed_at.unwrap().as_millis() as u64);
  }

  confirm_ms.sort_unstable();
  eprintln!(
    "[meets-baseline] {ENGINE_NAME} loss_10pct seeds=1000 \
     confirm_ms(min/med/p95/max)={}/{}/{}/{}",
    confirm_ms[0], confirm_ms[500], confirm_ms[950], confirm_ms[999],
  );
}

#[test]
fn server_retry_handshake() {
  for rtt_ms in [1u64, 20, 135] {
    let rtt = Duration::from_millis(rtt_ms);
    let mut cfg = MeetConfig::new(0x4000 + rtt_ms, rtt);
    cfg.require_retry = true;
    cfg.max_sim = Duration::from_secs(10);

    let mut s = MeetSession::new(cfg.clone());
    s.drive_until(cfg.max_sim, |sess| sess.is_confirmed());

    assert_eq!(s.retries, 1, "expected exactly one Retry");
    assert!(s.is_confirmed());
    assert_eq!(s.client_conn.stats().frame_rx.handshake_done, 1);

    let (c_ekm, s_ekm) = s.export_keying_materials();
    assert_eq!(c_ekm, s_ekm);
    let (c_bi, c_uni, s_bi, s_uni) = s.count_openable_streams();
    assert_eq!((c_bi, c_uni, s_bi, s_uni), (100, 100, 100, 100));

    let (_, sc) = s.server_slot.as_ref().unwrap();
    assert!(s.client_conn.rtt().abs_diff(rtt) <= Duration::from_millis(1));
    assert!(sc.rtt().abs_diff(rtt) <= Duration::from_millis(1));
    assert_eq!(s.client_conn.stats().path.lost_packets, 0);
    assert_eq!(sc.stats().path.lost_packets, 0);

    eprintln!(
      "[meets-baseline] {ENGINE_NAME} retry rtt={rtt_ms}ms \
       confirm_us={} client_tx={}dgrams/{}B server_tx={}dgrams/{}B",
      s.confirmed_at.unwrap().as_micros(),
      s.client_tx_datagrams,
      s.client_tx_bytes,
      s.server_tx_datagrams,
      s.server_tx_bytes,
    );
  }
}

#[test]
fn key_updates_three_times_both_directions_over_ten_seconds() {
  for client_initiates in [true, false] {
    let mut cfg = MeetConfig::new(
      if client_initiates { 0x5001 } else { 0x5002 },
      Duration::from_millis(20),
    );
    cfg.keep_alive = Some(Duration::from_millis(50));
    cfg.max_sim = Duration::from_secs(15);

    let mut s = MeetSession::new(cfg);
    s.drive_until(Duration::from_secs(2), |sess| sess.is_confirmed());
    assert!(s.is_confirmed());
    let start = s.sim_now();

    let mut prev_c_pings = s.client_conn.stats().frame_rx.ping;
    let mut prev_s_pings = s.server_slot.as_ref().unwrap().1.stats().frame_rx.ping;

    for step in 1u64..=3 {
      let target = start + Duration::from_secs(step * 2);
      s.advance_to(target);
      if client_initiates {
        s.client_conn.force_key_update();
        s.client_conn.ping();
      } else {
        let (_, sc) = s.server_slot.as_mut().unwrap();
        sc.force_key_update();
        sc.ping();
      }
      let after = target + Duration::from_secs(1);
      s.advance_to(after);

      assert_eq!(s.client_lost, None);
      assert_eq!(s.server_lost, None);
      let c_pings = s.client_conn.stats().frame_rx.ping;
      let s_pings = s.server_slot.as_ref().unwrap().1.stats().frame_rx.ping;
      assert!(
        c_pings > prev_c_pings,
        "client rx ping count did not advance"
      );
      assert!(
        s_pings > prev_s_pings,
        "server rx ping count did not advance"
      );
      prev_c_pings = c_pings;
      prev_s_pings = s_pings;
    }

    let end = start + Duration::from_secs(10);
    s.advance_to(end);
    assert_eq!(s.client_lost, None);
    assert_eq!(s.server_lost, None);
    let final_c_pings = s.client_conn.stats().frame_rx.ping;
    let final_s_pings = s.server_slot.as_ref().unwrap().1.stats().frame_rx.ping;
    assert!(final_c_pings > prev_c_pings);
    assert!(final_s_pings > prev_s_pings);

    eprintln!(
      "[meets-baseline] {ENGINE_NAME} key_updates initiator={} \
       client_rx_pings={} server_rx_pings={}",
      if client_initiates { "client" } else { "server" },
      final_c_pings,
      final_s_pings,
    );
  }
}

#[test]
fn refused_certificate_ends_server_with_crypto_error_unknown_ca() {
  let mut cfg = MeetConfig::new(0x6001, Duration::from_millis(20));
  cfg.untrusted_client = true;
  cfg.max_sim = Duration::from_secs(10);

  let mut s = MeetSession::new(cfg.clone());
  s.drive_until(cfg.max_sim, |sess| {
    sess.client_lost.is_some() && sess.server_lost.is_some()
  });

  assert!(!s.client_connected);
  assert!(!s.server_connected);

  // AlertDescription::UnknownCa == 48 (0x30) -> QUIC CRYPTO_ERROR 0x0130.
  let expected_code = qp::TransportErrorCode::crypto(48);
  match s.client_lost.as_ref() {
    Some(qp::ConnectionError::TransportError(err)) => {
      assert_eq!(err.code, expected_code, "client TLS error code mismatch");
    }
    other => panic!("expected client TransportError(CRYPTO_ERROR(48)), got {other:?}"),
  }
  match s.server_lost.as_ref() {
    Some(qp::ConnectionError::ConnectionClosed(close)) => {
      assert_eq!(
        close.error_code, expected_code,
        "server peer close code mismatch"
      );
    }
    other => panic!("expected server ConnectionClosed(CRYPTO_ERROR(48)), got {other:?}"),
  }

  eprintln!(
    "[meets-baseline] {ENGINE_NAME} refused_cert alert=48 \
     client_tx={}dgrams server_tx={}dgrams",
    s.client_tx_datagrams, s.server_tx_datagrams,
  );
}

#[test]
fn close_in_every_state_both_ends() {
  let code = qp::VarInt::from_u32(7);
  let reason = Bytes::from_static(b"bye-code-7");

  // 1. Client closes before its first transmit: quinn emits a single Initial
  //    datagram with CONNECTION_CLOSE, neither side connects, and client drains.
  let (c1_client_tx, c1_server_opened, c1_server_tx) = {
    let cfg = MeetConfig::new(0x7001, Duration::from_millis(20));
    let mut s = MeetSession::new(cfg);
    s.client_conn.close(s.now(), code, reason.clone());
    s.drive_until(Duration::from_secs(10), |sess| {
      sess.client_conn.is_drained()
    });
    assert!(!s.client_connected);
    assert!(!s.server_connected);
    assert_eq!(s.client_tx_datagrams, 1);
    assert!(s.client_conn.is_drained());
    let tx_at_drain = s.client_tx_datagrams;
    let later = s.sim_now() + Duration::from_secs(2);
    s.advance_to(later);
    assert_eq!(
      s.client_tx_datagrams, tx_at_drain,
      "no packets behind drain"
    );
    (
      s.client_tx_datagrams,
      s.server_slot.is_some(),
      s.server_tx_datagrams,
    )
  };

  // 2. Client closes right after sending Initial (before handshake completes):
  //    server sees transport APPLICATION_ERROR with empty reason.
  {
    let cfg = MeetConfig::new(0x7002, Duration::from_millis(20));
    let mut s = MeetSession::new(cfg);
    s.flush_sends();
    assert!(s.client_tx_datagrams >= 1);
    s.client_conn.close(s.now(), code, reason.clone());
    s.drive_until(Duration::from_secs(10), |sess| {
      sess.server_lost.is_some() && sess.client_conn.is_drained()
    });
    match s.server_lost.as_ref() {
      Some(qp::ConnectionError::ConnectionClosed(close)) => {
        assert_eq!(close.error_code, qp::TransportErrorCode::APPLICATION_ERROR);
        assert!(
          close.reason.is_empty(),
          "pre-1-RTT close must hide reason phrase"
        );
      }
      other => panic!("expected server ConnectionClosed(APPLICATION_ERROR), got {other:?}"),
    }
    assert!(s.client_conn.is_drained());
    let tx_at_drain = s.client_tx_datagrams;
    let later = s.sim_now() + Duration::from_secs(2);
    s.advance_to(later);
    assert_eq!(
      s.client_tx_datagrams, tx_at_drain,
      "no packets behind drain"
    );
  }

  // 3. Server closes immediately on accept (after processing ClientHello):
  //    client sees either transport APPLICATION_ERROR with empty reason or
  //    application close(7, "bye-code-7"), depending on which packet it opens first.
  let c3_kind = {
    let cfg = MeetConfig::new(0x7003, Duration::from_millis(20));
    let mut s = MeetSession::new(cfg);
    s.drive_until(Duration::from_secs(1), |sess| sess.server_slot.is_some());
    let now = s.now();
    s.server_slot
      .as_mut()
      .unwrap()
      .1
      .close(now, code, reason.clone());
    s.drive_until(Duration::from_secs(10), |sess| {
      sess.client_lost.is_some() && sess.server_slot.as_ref().unwrap().1.is_drained()
    });
    let kind = match s.client_lost.as_ref() {
      Some(qp::ConnectionError::ConnectionClosed(close)) => {
        assert_eq!(close.error_code, qp::TransportErrorCode::APPLICATION_ERROR);
        assert!(
          close.reason.is_empty(),
          "pre-1-RTT close must hide reason phrase"
        );
        "transport_app_error"
      }
      Some(qp::ConnectionError::ApplicationClosed(close)) => {
        assert_eq!(close.error_code, code);
        assert_eq!(close.reason, reason);
        "app_code_7"
      }
      other => panic!("expected client ConnectionClosed or ApplicationClosed, got {other:?}"),
    };
    assert!(s.server_slot.as_ref().unwrap().1.is_drained());
    let tx_at_drain = s.server_tx_datagrams;
    let later = s.sim_now() + Duration::from_secs(2);
    s.advance_to(later);
    assert_eq!(
      s.server_tx_datagrams, tx_at_drain,
      "no packets behind drain"
    );
    kind
  };

  // 4. Client closes after confirmation: server sees ApplicationClosed(7, "bye-code-7").
  {
    let cfg = MeetConfig::new(0x7004, Duration::from_millis(20));
    let mut s = MeetSession::new(cfg);
    s.drive_until(Duration::from_secs(2), |sess| sess.is_confirmed());
    assert!(s.is_confirmed());
    s.client_conn.close(s.now(), code, reason.clone());
    s.drive_until(Duration::from_secs(10), |sess| {
      sess.server_lost.is_some() && sess.client_conn.is_drained()
    });
    match s.server_lost.as_ref() {
      Some(qp::ConnectionError::ApplicationClosed(close)) => {
        assert_eq!(close.error_code, code);
        assert_eq!(close.reason, reason);
      }
      other => panic!("expected server ApplicationClosed(7), got {other:?}"),
    }
    assert!(s.client_conn.is_drained());
    let tx_at_drain = s.client_tx_datagrams;
    let later = s.sim_now() + Duration::from_secs(2);
    s.advance_to(later);
    assert_eq!(s.client_tx_datagrams, tx_at_drain);
  }

  // 5. Server closes after confirmation: client sees ApplicationClosed(7, "bye-code-7").
  {
    let cfg = MeetConfig::new(0x7005, Duration::from_millis(20));
    let mut s = MeetSession::new(cfg);
    s.drive_until(Duration::from_secs(2), |sess| sess.is_confirmed());
    assert!(s.is_confirmed());
    let now = s.now();
    s.server_slot
      .as_mut()
      .unwrap()
      .1
      .close(now, code, reason.clone());
    s.drive_until(Duration::from_secs(10), |sess| {
      sess.client_lost.is_some() && sess.server_slot.as_ref().unwrap().1.is_drained()
    });
    match s.client_lost.as_ref() {
      Some(qp::ConnectionError::ApplicationClosed(close)) => {
        assert_eq!(close.error_code, code);
        assert_eq!(close.reason, reason);
      }
      other => panic!("expected client ApplicationClosed(7), got {other:?}"),
    }
    assert!(s.server_slot.as_ref().unwrap().1.is_drained());
    let tx_at_drain = s.server_tx_datagrams;
    let later = s.sim_now() + Duration::from_secs(2);
    s.advance_to(later);
    assert_eq!(s.server_tx_datagrams, tx_at_drain);
  }

  eprintln!(
    "[meets-baseline] {ENGINE_NAME} close_all_states \
     c1_tx={c1_client_tx} c1_server_opened={c1_server_opened} c1_server_tx={c1_server_tx} \
     c3_client_saw={c3_kind} ok"
  );
}

// ── Cross-implementation tests (`stormpetrel-proto` <-> `quinn-proto`) ──────

fn assert_datagram_max_size_fits(got: Option<usize>, announced: Option<u64>, label: &str) {
  match announced {
    None => assert_eq!(got, None, "{label}: expected None datagram max_size"),
    Some(limit) => {
      let lim = usize::try_from(limit).expect("small datagram limit");
      let m = got.unwrap_or_else(|| panic!("{label}: expected Some datagram max_size"));
      assert!(
        m <= lim && m >= lim.saturating_sub(9),
        "{label}: quinn datagram max_size {m} does not fit announced {lim}"
      );
    }
  }
}

fn max_e5_closing_tx(rx_since_close: u64) -> u64 {
  let replies = (1..=rx_since_close).filter(|k| k.is_power_of_two()).count() as u64;
  1 + replies
}

#[test]
fn our_client_vs_quinn_server_round_trips_1_20_135_ms_100_seeds() {
  for rtt_ms in [1u64, 20, 135] {
    let rtt = Duration::from_millis(rtt_ms);
    let mut confirm_us = Vec::with_capacity(100);
    let mut base_confirm_us = Vec::with_capacity(100);
    let mut our_dgrams_sum = 0u64;
    let mut our_bytes_sum = 0u64;
    let mut q_dgrams_sum = 0u64;
    let mut q_bytes_sum = 0u64;
    let mut b_c_dgrams_sum = 0u64;
    let mut b_c_bytes_sum = 0u64;
    let mut b_s_dgrams_sum = 0u64;
    let mut b_s_bytes_sum = 0u64;

    for seed in 0u64..100 {
      let full_seed = 0x1100_0000 + rtt_ms * 1_000 + seed;

      // Same-line `quinn`-vs-`quinn` reference for confirmation time and wire volume.
      let mut base_cfg = MeetConfig::new(full_seed, rtt);
      base_cfg.max_sim = Duration::from_secs(10);
      let mut base = MeetSession::new(base_cfg.clone());
      base.drive_until(base_cfg.max_sim, |sess| sess.is_confirmed());
      assert!(base.is_confirmed());
      let base_confirm = base.confirmed_at.expect("base confirmed_at");
      base_confirm_us.push(base_confirm.as_micros() as u64);
      b_c_dgrams_sum += base.client_tx_datagrams;
      b_c_bytes_sum += base.client_tx_bytes;
      b_s_dgrams_sum += base.server_tx_datagrams;
      b_s_bytes_sum += base.server_tx_bytes;

      let mut cfg = CrossConfig::new(full_seed, rtt);
      cfg.max_sim = Duration::from_secs(10);
      let mut s = OurClientSession::new(cfg.clone());
      s.drive_until(cfg.max_sim, |sess| sess.is_confirmed());

      assert!(
        s.is_confirmed(),
        "our-client seed={seed} rtt={rtt_ms}ms did not confirm \
         (our_done={} our_conf={} q_conn={} our_closed={:?} q_lost={:?})",
        s.our.is_handshake_completed(),
        s.our.is_confirmed(),
        s.server_connected,
        s.our.closed_reason(),
        s.server_lost
      );
      assert_eq!(s.our.closed_reason(), None);
      assert_eq!(s.server_lost, None);

      let (c_ekm, s_ekm) = s.export_keying_materials();
      assert_eq!(c_ekm, s_ekm, "EKM mismatch at seed={seed}");

      let (_, sc) = s.server_slot.as_mut().expect("quinn server");
      let (s_bi, s_uni) = count_quinn_streams(sc);
      assert_eq!(s_bi, cfg.our_peer_bidi, "quinn server bidi stream limit");
      assert_eq!(s_uni, cfg.our_peer_uni, "quinn server uni stream limit");
      assert_datagram_max_size_fits(
        sc.datagrams().max_size(),
        cfg.our_datagram_frame,
        "our-client->quinn-server",
      );

      let s_rtt = sc.rtt();
      assert!(
        s_rtt.abs_diff(rtt) <= Duration::from_millis(1),
        "quinn server rtt {s_rtt:?} vs {rtt:?}"
      );
      assert_eq!(sc.stats().path.lost_packets, 0);

      let confirmed = s.confirmed_at.expect("confirmed_at");
      assert!(
        confirmed <= base_confirm + rtt,
        "our-client confirm {confirmed:?} exceeded quinn-vs-quinn {base_confirm:?} + {rtt:?}"
      );
      confirm_us.push(confirmed.as_micros() as u64);
      our_dgrams_sum += s.our.tx_datagrams();
      our_bytes_sum += s.our.tx_bytes();
      q_dgrams_sum += s.server_tx_datagrams;
      q_bytes_sum += s.server_tx_bytes;

      // Exercise delayed 1-RTT ACKs from our client so ACK-delay units are verified on wire.
      if seed == 0 {
        let gap = rtt + Duration::from_millis(100);
        for _ in 0..4 {
          s.server_slot.as_mut().unwrap().1.ping();
          let target = s.sim_now() + gap;
          s.advance_to(target);
        }
        let (_, sc) = s.server_slot.as_ref().unwrap();
        let after_rtt = sc.rtt();
        assert!(
          after_rtt.abs_diff(rtt) <= Duration::from_millis(1),
          "quinn server rtt after delayed 1-RTT ACKs: {after_rtt:?} vs {rtt:?}"
        );
        assert_eq!(sc.stats().path.lost_packets, 0);
      }
    }

    // Verify `datagram_frame = None` advertises no datagram support to quinn.
    {
      let mut cfg = CrossConfig::new(0x1109_0000 + rtt_ms, rtt);
      cfg.our_datagram_frame = None;
      let mut s = OurClientSession::new(cfg.clone());
      s.drive_until(cfg.max_sim, |sess| sess.is_confirmed());
      assert!(s.is_confirmed());
      let (_, sc) = s.server_slot.as_mut().unwrap();
      assert_datagram_max_size_fits(sc.datagrams().max_size(), None, "our-client-no-dgram");
    }

    confirm_us.sort_unstable();
    base_confirm_us.sort_unstable();
    eprintln!(
      "[meets] {ENGINE_NAME} role=our_client rtt={rtt_ms}ms seeds=100 \
       confirm_us(min/med/max)={}/{}/{} base_med_us={} \
       avg_client_tx={:.2}dgrams/{:.0}B avg_server_tx={:.2}dgrams/{:.0}B \
       base_avg_client_tx={:.2}dgrams/{:.0}B base_avg_server_tx={:.2}dgrams/{:.0}B",
      confirm_us[0],
      confirm_us[50],
      confirm_us[99],
      base_confirm_us[50],
      our_dgrams_sum as f64 / 100.0,
      our_bytes_sum as f64 / 100.0,
      q_dgrams_sum as f64 / 100.0,
      q_bytes_sum as f64 / 100.0,
      b_c_dgrams_sum as f64 / 100.0,
      b_c_bytes_sum as f64 / 100.0,
      b_s_dgrams_sum as f64 / 100.0,
      b_s_bytes_sum as f64 / 100.0,
    );
  }
}

#[test]
fn quinn_client_vs_our_server_round_trips_1_20_135_ms_100_seeds() {
  for rtt_ms in [1u64, 20, 135] {
    let rtt = Duration::from_millis(rtt_ms);
    let mut confirm_us = Vec::with_capacity(100);
    let mut base_confirm_us = Vec::with_capacity(100);
    let mut q_dgrams_sum = 0u64;
    let mut q_bytes_sum = 0u64;
    let mut our_dgrams_sum = 0u64;
    let mut our_bytes_sum = 0u64;
    let mut b_c_dgrams_sum = 0u64;
    let mut b_c_bytes_sum = 0u64;
    let mut b_s_dgrams_sum = 0u64;
    let mut b_s_bytes_sum = 0u64;

    for seed in 0u64..100 {
      let full_seed = 0x1200_0000 + rtt_ms * 1_000 + seed;

      let mut base_cfg = MeetConfig::new(full_seed, rtt);
      base_cfg.max_sim = Duration::from_secs(10);
      let mut base = MeetSession::new(base_cfg.clone());
      base.drive_until(base_cfg.max_sim, |sess| sess.is_confirmed());
      assert!(base.is_confirmed());
      let base_confirm = base.confirmed_at.expect("base confirmed_at");
      base_confirm_us.push(base_confirm.as_micros() as u64);
      b_c_dgrams_sum += base.client_tx_datagrams;
      b_c_bytes_sum += base.client_tx_bytes;
      b_s_dgrams_sum += base.server_tx_datagrams;
      b_s_bytes_sum += base.server_tx_bytes;

      let mut cfg = CrossConfig::new(full_seed, rtt);
      cfg.max_sim = Duration::from_secs(10);
      let mut s = OurServerSession::new(cfg.clone());
      s.drive_until(cfg.max_sim, |sess| sess.is_confirmed());

      assert!(
        s.is_confirmed(),
        "our-server seed={seed} rtt={rtt_ms}ms did not confirm \
         (q_conn={} q_hd={} q_lost={:?} our_closed={:?})",
        s.client_connected,
        s.client_conn.stats().frame_rx.handshake_done,
        s.client_lost,
        s.our.as_ref().and_then(|o| o.closed_reason())
      );
      let server = s.our.as_ref().expect("our server");
      assert_eq!(server.closed_reason(), None);
      assert_eq!(s.client_lost, None);
      assert_eq!(s.client_conn.stats().frame_rx.handshake_done, 1);

      let (c_ekm, s_ekm) = s.export_keying_materials();
      assert_eq!(c_ekm, s_ekm, "EKM mismatch at seed={seed}");

      let (c_bi, c_uni) = count_quinn_streams(&mut s.client_conn);
      assert_eq!(c_bi, cfg.our_peer_bidi, "quinn client bidi stream limit");
      assert_eq!(c_uni, cfg.our_peer_uni, "quinn client uni stream limit");
      assert_datagram_max_size_fits(
        s.client_conn.datagrams().max_size(),
        cfg.our_datagram_frame,
        "quinn-client->our-server",
      );

      let c_rtt = s.client_conn.rtt();
      assert!(
        c_rtt.abs_diff(rtt) <= Duration::from_millis(1),
        "quinn client rtt {c_rtt:?} vs {rtt:?}"
      );
      assert_eq!(s.client_conn.stats().path.lost_packets, 0);

      let confirmed = s.confirmed_at.expect("confirmed_at");
      assert!(
        confirmed <= base_confirm + rtt,
        "our-server confirm {confirmed:?} exceeded quinn-vs-quinn {base_confirm:?} + {rtt:?}"
      );
      confirm_us.push(confirmed.as_micros() as u64);
      q_dgrams_sum += s.client_tx_datagrams;
      q_bytes_sum += s.client_tx_bytes;
      our_dgrams_sum += s.our.as_ref().unwrap().tx_datagrams();
      our_bytes_sum += s.our.as_ref().unwrap().tx_bytes();

      // Exercise delayed 1-RTT ACKs from our server so ACK-delay units are verified on wire.
      if seed == 0 {
        let gap = rtt + Duration::from_millis(100);
        for _ in 0..4 {
          s.client_conn.ping();
          let target = s.sim_now() + gap;
          s.advance_to(target);
        }
        let after_rtt = s.client_conn.rtt();
        assert!(
          after_rtt.abs_diff(rtt) <= Duration::from_millis(1),
          "quinn client rtt after delayed 1-RTT ACKs: {after_rtt:?} vs {rtt:?}"
        );
        assert_eq!(s.client_conn.stats().path.lost_packets, 0);
      }
    }

    // Verify `datagram_frame = None` advertises no datagram support to quinn.
    {
      let mut cfg = CrossConfig::new(0x1209_0000 + rtt_ms, rtt);
      cfg.our_datagram_frame = None;
      let mut s = OurServerSession::new(cfg.clone());
      s.drive_until(cfg.max_sim, |sess| sess.is_confirmed());
      assert!(s.is_confirmed());
      assert_datagram_max_size_fits(
        s.client_conn.datagrams().max_size(),
        None,
        "our-server-no-dgram",
      );
    }

    confirm_us.sort_unstable();
    base_confirm_us.sort_unstable();
    eprintln!(
      "[meets] {ENGINE_NAME} role=our_server rtt={rtt_ms}ms seeds=100 \
       confirm_us(min/med/max)={}/{}/{} base_med_us={} \
       avg_client_tx={:.2}dgrams/{:.0}B avg_server_tx={:.2}dgrams/{:.0}B \
       base_avg_client_tx={:.2}dgrams/{:.0}B base_avg_server_tx={:.2}dgrams/{:.0}B",
      confirm_us[0],
      confirm_us[50],
      confirm_us[99],
      base_confirm_us[50],
      q_dgrams_sum as f64 / 100.0,
      q_bytes_sum as f64 / 100.0,
      our_dgrams_sum as f64 / 100.0,
      our_bytes_sum as f64 / 100.0,
      b_c_dgrams_sum as f64 / 100.0,
      b_c_bytes_sum as f64 / 100.0,
      b_s_dgrams_sum as f64 / 100.0,
      b_s_bytes_sum as f64 / 100.0,
    );
  }
}

#[test]
fn our_client_vs_quinn_server_reordered_first_two_datagrams() {
  let rtt = Duration::from_millis(20);
  let seed = 0x2100_0001;

  let mut base_cfg = CrossConfig::new(seed, rtt);
  base_cfg.large_cert = true;
  let mut base = OurClientSession::new(base_cfg.clone());
  base.drive_until(base_cfg.max_sim, |s| s.is_confirmed());
  assert!(base.is_confirmed());
  let base_confirm = base.confirmed_at.expect("in-order confirm");

  let mut swap_cfg = CrossConfig::new(seed, rtt);
  swap_cfg.large_cert = true;
  swap_cfg.swap_server_first_two = true;
  let mut swapped = OurClientSession::new(swap_cfg.clone());
  swapped.drive_until(swap_cfg.max_sim, |s| s.is_confirmed());

  assert!(
    swapped.server_swap_done,
    "quinn server first flight must span >= 2 datagrams"
  );
  assert!(
    swapped.our.max_kept() >= 1,
    "our client must keep the early second datagram"
  );
  assert!(swapped.is_confirmed());
  let (_, sc) = swapped.server_slot.as_ref().unwrap();
  assert_eq!(
    sc.stats().path.lost_packets,
    0,
    "no server packet may be lost"
  );
  assert_eq!(
    swapped.our.tx_datagrams(),
    base.our.tx_datagrams(),
    "no probe datagram may go from our client"
  );
  let swap_confirm = swapped.confirmed_at.expect("swapped confirm");
  assert!(
    swap_confirm <= base_confirm + rtt,
    "swapped confirm {swap_confirm:?} exceeded base {base_confirm:?} + {rtt:?}"
  );

  eprintln!(
    "[meets] {ENGINE_NAME} role=our_client reorder_server_first_two \
     in_order_us={} swapped_us={} max_kept={} our_tx={}/{} q_lost=0",
    base_confirm.as_micros(),
    swap_confirm.as_micros(),
    swapped.our.max_kept(),
    swapped.our.tx_datagrams(),
    base.our.tx_datagrams(),
  );
}

#[test]
fn quinn_client_vs_our_server_reordered_client_finished_behind_3000_octet_stream() {
  let rtt = Duration::from_millis(20);
  let seed = 0x2200_0002;

  let base_cfg = CrossConfig::new(seed, rtt);
  let mut base = OurServerSession::new(base_cfg.clone());
  base.drive_until(base_cfg.max_sim, |s| s.is_confirmed());
  assert!(base.is_confirmed());
  let base_confirm = base.confirmed_at.expect("in-order confirm");

  let mut swap_cfg = CrossConfig::new(seed, rtt);
  swap_cfg.swap_client_finished_stream = true;
  let mut swapped = OurServerSession::new(swap_cfg.clone());
  swapped.drive_until(swap_cfg.max_sim, |s| {
    s.is_confirmed() && s.our.as_ref().is_some_and(|o| o.stream_fin())
  });

  assert!(
    swapped.client_swap_done,
    "quinn client Finished + 3000B stream must span >= 2 datagrams"
  );
  assert!(swapped.is_confirmed());
  assert!(swapped.client_conn.stats().frame_rx.handshake_done >= 1);
  let server = swapped.our.as_ref().expect("our server");
  assert!(
    server.max_kept() >= 1,
    "our server must keep the early 1-RTT stream datagram"
  );
  assert!(server.stream_fin(), "our server must observe stream FIN");
  assert_eq!(server.stream_rx().len(), STREAM_PAYLOAD_LEN);
  assert!(
    server.stream_rx().iter().all(|&b| b == STREAM_PAYLOAD_BYTE),
    "all 3,000 stream octets must match"
  );
  assert_eq!(
    swapped.client_conn.stats().path.lost_packets,
    0,
    "no client packet may be lost"
  );
  let swap_confirm = swapped.confirmed_at.expect("swapped confirm");
  assert!(
    swap_confirm <= base_confirm + rtt,
    "swapped client Finished confirm {swap_confirm:?} exceeded base {base_confirm:?} + {rtt:?}"
  );

  eprintln!(
    "[meets] {ENGINE_NAME} role=our_server reorder_client_finished \
     in_order_us={} swapped_us={} max_kept={} stream_rx={}B q_lost=0",
    base_confirm.as_micros(),
    swap_confirm.as_micros(),
    server.max_kept(),
    server.stream_rx().len(),
  );
}

#[test]
fn our_client_vs_quinn_server_ten_percent_loss_1000_seeds() {
  let rtt = Duration::from_millis(20);
  let mut confirm_ms = Vec::with_capacity(1_000);

  for seed in 0u64..1_000 {
    let mut cfg = CrossConfig::new(0x3100_0000 + seed, rtt);
    cfg.loss_per_mille = 100;
    cfg.our_idle = Duration::from_secs(60);
    cfg.quinn_idle = Duration::from_secs(60);
    cfg.handshake_most = Duration::from_secs(60);
    cfg.max_sim = Duration::from_secs(60);

    let mut s = OurClientSession::new(cfg.clone());
    s.drive_until(cfg.max_sim, |sess| sess.is_confirmed());
    assert!(
      s.is_confirmed(),
      "our-client 10% loss seed={seed} did not confirm within 60s \
       (sim_now={:?}, our_closed={:?}, q_lost={:?})",
      s.sim_now(),
      s.our.closed_reason(),
      s.server_lost
    );
    confirm_ms.push(s.confirmed_at.unwrap().as_millis() as u64);
  }

  confirm_ms.sort_unstable();
  eprintln!(
    "[meets] {ENGINE_NAME} role=our_client loss_10pct seeds=1000 \
     confirm_ms(min/med/p95/max)={}/{}/{}/{}",
    confirm_ms[0], confirm_ms[500], confirm_ms[950], confirm_ms[999],
  );
}

#[test]
fn quinn_client_vs_our_server_ten_percent_loss_1000_seeds() {
  let rtt = Duration::from_millis(20);
  let mut confirm_ms = Vec::with_capacity(1_000);

  for seed in 0u64..1_000 {
    let mut cfg = CrossConfig::new(0x3200_0000 + seed, rtt);
    cfg.loss_per_mille = 100;
    cfg.our_idle = Duration::from_secs(60);
    cfg.quinn_idle = Duration::from_secs(60);
    cfg.handshake_most = Duration::from_secs(60);
    cfg.max_sim = Duration::from_secs(60);

    let mut s = OurServerSession::new(cfg.clone());
    s.drive_until(cfg.max_sim, |sess| sess.is_confirmed());
    assert!(
      s.is_confirmed(),
      "our-server 10% loss seed={seed} did not confirm within 60s \
       (sim_now={:?}, q_lost={:?}, our_closed={:?})",
      s.sim_now(),
      s.client_lost,
      s.our.as_ref().and_then(|o| o.closed_reason())
    );
    assert!(s.client_conn.stats().frame_rx.handshake_done >= 1);
    confirm_ms.push(s.confirmed_at.unwrap().as_millis() as u64);
  }

  confirm_ms.sort_unstable();
  eprintln!(
    "[meets] {ENGINE_NAME} role=our_server loss_10pct seeds=1000 \
     confirm_ms(min/med/p95/max)={}/{}/{}/{}",
    confirm_ms[0], confirm_ms[500], confirm_ms[950], confirm_ms[999],
  );
}

#[test]
fn our_client_vs_quinn_server_retry_1_20_135_ms() {
  for rtt_ms in [1u64, 20, 135] {
    let rtt = Duration::from_millis(rtt_ms);
    let seed = 0x4100 + rtt_ms;

    let mut base_cfg = MeetConfig::new(seed, rtt);
    base_cfg.require_retry = true;
    base_cfg.max_sim = Duration::from_secs(10);
    let mut base = MeetSession::new(base_cfg.clone());
    base.drive_until(base_cfg.max_sim, |sess| sess.is_confirmed());
    assert!(base.is_confirmed());
    let base_confirm = base.confirmed_at.expect("base retry confirm");

    let mut cfg = CrossConfig::new(seed, rtt);
    cfg.require_retry = true;
    cfg.max_sim = Duration::from_secs(10);
    let mut s = OurClientSession::new(cfg.clone());
    s.drive_until(cfg.max_sim, |sess| sess.is_confirmed());

    assert_eq!(s.retries, 1, "expected exactly one Retry");
    assert!(s.is_confirmed());
    assert_eq!(s.our.closed_reason(), None);
    assert_eq!(s.server_lost, None);

    let (c_ekm, s_ekm) = s.export_keying_materials();
    assert_eq!(c_ekm, s_ekm);

    let (_, sc) = s.server_slot.as_mut().unwrap();
    let (s_bi, s_uni) = count_quinn_streams(sc);
    assert_eq!((s_bi, s_uni), (cfg.our_peer_bidi, cfg.our_peer_uni));
    assert_datagram_max_size_fits(
      sc.datagrams().max_size(),
      cfg.our_datagram_frame,
      "our-client-retry",
    );
    assert!(sc.rtt().abs_diff(rtt) <= Duration::from_millis(1));
    assert_eq!(sc.stats().path.lost_packets, 0);

    let confirmed = s.confirmed_at.expect("retry confirm");
    assert!(
      confirmed <= base_confirm + rtt,
      "our-client retry confirm {confirmed:?} exceeded quinn-vs-quinn {base_confirm:?} + {rtt:?}"
    );

    eprintln!(
      "[meets] {ENGINE_NAME} role=our_client retry rtt={rtt_ms}ms \
       confirm_us={} base_us={} client_tx={}dgrams/{}B server_tx={}dgrams/{}B",
      confirmed.as_micros(),
      base_confirm.as_micros(),
      s.our.tx_datagrams(),
      s.our.tx_bytes(),
      s.server_tx_datagrams,
      s.server_tx_bytes,
    );
  }
}

#[test]
fn our_client_vs_quinn_server_key_updates_over_ten_seconds() {
  let rtt = Duration::from_millis(20);
  let mut cfg = CrossConfig::new(0x5101, rtt);
  cfg.install_data_chance = 0;
  cfg.our_keep_alive = Some(Duration::from_millis(50));
  cfg.quinn_keep_alive = Some(Duration::from_millis(50));
  cfg.max_sim = Duration::from_secs(15);

  let mut s = OurClientSession::new(cfg);
  s.drive_until(Duration::from_secs(2), |sess| sess.is_confirmed());
  assert!(s.is_confirmed());
  let start = s.sim_now();

  let mut prev_q_rx_pings = s.server_slot.as_ref().unwrap().1.stats().frame_rx.ping;
  let mut prev_q_tx_pings = s.server_slot.as_ref().unwrap().1.stats().frame_tx.ping;
  let mut prev_q_rx_acks = s.server_slot.as_ref().unwrap().1.stats().frame_rx.acks;
  let mut prev_our_rx = s.our.rx_datagrams();

  for step in 1u64..=3 {
    let target = start + Duration::from_secs(step * 2);
    s.advance_to(target);
    if step == 1 {
      // Our own automatic update behind 10 packets (`chance = 0`) must have fired.
      assert!(
        s.our.key_updates_supplied() >= 1,
        "expected our automatic key update behind 10 packets before forced update"
      );
    }
    let updates_before = s.our.key_updates_supplied();
    {
      let (_, sc) = s.server_slot.as_mut().unwrap();
      sc.force_key_update();
      sc.ping();
    }
    let after = target + Duration::from_secs(1);
    s.advance_to(after);

    assert_eq!(s.our.closed_reason(), None);
    assert!(!s.our.is_over());
    assert_eq!(s.server_lost, None);
    let (_, sc) = s.server_slot.as_ref().unwrap();
    let q_rx_pings = sc.stats().frame_rx.ping;
    let q_tx_pings = sc.stats().frame_tx.ping;
    let q_rx_acks = sc.stats().frame_rx.acks;
    let our_rx = s.our.rx_datagrams();
    assert!(
      q_rx_pings > prev_q_rx_pings,
      "step={step}: quinn server rx ping count did not advance ({q_rx_pings} <= {prev_q_rx_pings})"
    );
    assert!(
      q_tx_pings > prev_q_tx_pings,
      "step={step}: quinn server tx ping count did not advance"
    );
    assert!(
      q_rx_acks > prev_q_rx_acks,
      "step={step}: quinn server rx ack count did not advance"
    );
    assert!(
      our_rx > prev_our_rx,
      "step={step}: our client rx datagram count did not advance"
    );
    assert!(
      s.our.key_updates_supplied() > updates_before,
      "step={step}: our client did not supply next keys after peer key update"
    );
    assert_eq!(sc.stats().path.lost_packets, 0);
    prev_q_rx_pings = q_rx_pings;
    prev_q_tx_pings = q_tx_pings;
    prev_q_rx_acks = q_rx_acks;
    prev_our_rx = our_rx;
  }

  let end = start + Duration::from_secs(10);
  s.advance_to(end);
  assert_eq!(s.our.closed_reason(), None);
  assert!(!s.our.is_over());
  assert_eq!(s.server_lost, None);
  let (_, sc) = s.server_slot.as_ref().unwrap();
  assert!(sc.stats().frame_rx.ping > prev_q_rx_pings);
  assert!(sc.stats().frame_tx.ping > prev_q_tx_pings);
  assert!(sc.stats().frame_rx.acks > prev_q_rx_acks);
  assert!(s.our.rx_datagrams() > prev_our_rx);
  assert!(s.our.key_updates_supplied() >= 4);
  assert_eq!(sc.stats().path.lost_packets, 0);
  assert!(
    sc.rtt().abs_diff(rtt) <= Duration::from_millis(1),
    "quinn server rtt after 10s key updates: {:?} vs {rtt:?}",
    sc.rtt()
  );

  eprintln!(
    "[meets] {ENGINE_NAME} role=our_client key_updates_10s \
     q_rx_pings={} q_tx_pings={} our_key_updates={} our_rx_dgrams={}",
    sc.stats().frame_rx.ping,
    sc.stats().frame_tx.ping,
    s.our.key_updates_supplied(),
    s.our.rx_datagrams(),
  );
}

#[test]
fn quinn_client_vs_our_server_key_updates_over_ten_seconds() {
  let rtt = Duration::from_millis(20);
  let mut cfg = CrossConfig::new(0x5202, rtt);
  cfg.install_data_chance = 0;
  cfg.our_keep_alive = Some(Duration::from_millis(50));
  cfg.quinn_keep_alive = Some(Duration::from_millis(50));
  cfg.max_sim = Duration::from_secs(15);

  let mut s = OurServerSession::new(cfg);
  s.drive_until(Duration::from_secs(2), |sess| sess.is_confirmed());
  assert!(s.is_confirmed());
  let start = s.sim_now();

  let mut prev_q_rx_pings = s.client_conn.stats().frame_rx.ping;
  let mut prev_q_tx_pings = s.client_conn.stats().frame_tx.ping;
  let mut prev_q_rx_acks = s.client_conn.stats().frame_rx.acks;
  let mut prev_our_rx = s.our.as_ref().unwrap().rx_datagrams();

  for step in 1u64..=3 {
    let target = start + Duration::from_secs(step * 2);
    s.advance_to(target);
    if step == 1 {
      assert!(
        s.our.as_ref().unwrap().key_updates_supplied() >= 1,
        "expected our server automatic key update behind 10 packets before forced update"
      );
    }
    let updates_before = s.our.as_ref().unwrap().key_updates_supplied();
    s.client_conn.force_key_update();
    s.client_conn.ping();
    let after = target + Duration::from_secs(1);
    s.advance_to(after);

    let server = s.our.as_ref().unwrap();
    assert_eq!(server.closed_reason(), None);
    assert!(!server.is_over());
    assert_eq!(s.client_lost, None);
    let q_rx_pings = s.client_conn.stats().frame_rx.ping;
    let q_tx_pings = s.client_conn.stats().frame_tx.ping;
    let q_rx_acks = s.client_conn.stats().frame_rx.acks;
    let our_rx = server.rx_datagrams();
    assert!(
      q_rx_pings > prev_q_rx_pings,
      "step={step}: quinn client rx ping count did not advance ({q_rx_pings} <= {prev_q_rx_pings})"
    );
    assert!(
      q_tx_pings > prev_q_tx_pings,
      "step={step}: quinn client tx ping count did not advance"
    );
    assert!(
      q_rx_acks > prev_q_rx_acks,
      "step={step}: quinn client rx ack count did not advance"
    );
    assert!(
      our_rx > prev_our_rx,
      "step={step}: our server rx datagram count did not advance"
    );
    assert!(
      server.key_updates_supplied() > updates_before,
      "step={step}: our server did not supply next keys after peer key update"
    );
    assert_eq!(s.client_conn.stats().path.lost_packets, 0);
    prev_q_rx_pings = q_rx_pings;
    prev_q_tx_pings = q_tx_pings;
    prev_q_rx_acks = q_rx_acks;
    prev_our_rx = our_rx;
  }

  let end = start + Duration::from_secs(10);
  s.advance_to(end);
  let server = s.our.as_ref().unwrap();
  assert_eq!(server.closed_reason(), None);
  assert!(!server.is_over());
  assert_eq!(s.client_lost, None);
  assert!(s.client_conn.stats().frame_rx.ping > prev_q_rx_pings);
  assert!(s.client_conn.stats().frame_tx.ping > prev_q_tx_pings);
  assert!(s.client_conn.stats().frame_rx.acks > prev_q_rx_acks);
  assert!(server.rx_datagrams() > prev_our_rx);
  assert!(server.key_updates_supplied() >= 4);
  assert_eq!(s.client_conn.stats().path.lost_packets, 0);
  assert!(
    s.client_conn.rtt().abs_diff(rtt) <= Duration::from_millis(1),
    "quinn client rtt after 10s key updates: {:?} vs {rtt:?}",
    s.client_conn.rtt()
  );

  eprintln!(
    "[meets] {ENGINE_NAME} role=our_server key_updates_10s \
     q_rx_pings={} q_tx_pings={} our_key_updates={} our_rx_dgrams={}",
    s.client_conn.stats().frame_rx.ping,
    s.client_conn.stats().frame_tx.ping,
    server.key_updates_supplied(),
    server.rx_datagrams(),
  );
}

#[test]
fn our_client_vs_quinn_server_refused_certificate() {
  let mut cfg = CrossConfig::new(0x6101, Duration::from_millis(20));
  cfg.untrusted_client = true;
  cfg.max_sim = Duration::from_secs(10);

  let mut s = OurClientSession::new(cfg.clone());
  s.drive_until(cfg.max_sim, |sess| {
    sess.our.closed_reason().is_some() && sess.server_lost.is_some()
  });

  assert!(!s.our.is_handshake_completed());
  assert!(!s.server_connected);
  assert_eq!(
    s.our.closed_reason(),
    Some(OurReason::OursTransport {
      error: TransportError::CryptoError(48),
      frame: 0x06,
    })
  );
  match s.server_lost.as_ref() {
    Some(qp::ConnectionError::ConnectionClosed(close)) => {
      assert_eq!(close.error_code, qp::TransportErrorCode::crypto(48));
    }
    other => panic!("expected quinn server ConnectionClosed(CRYPTO_ERROR(48)), got {other:?}"),
  }

  eprintln!(
    "[meets] {ENGINE_NAME} role=our_client refused_cert alert=48 \
     our_tx={} q_tx={}",
    s.our.tx_datagrams(),
    s.server_tx_datagrams,
  );
}

#[test]
fn quinn_client_vs_our_server_refused_certificate() {
  let mut cfg = CrossConfig::new(0x6202, Duration::from_millis(20));
  cfg.untrusted_client = true;
  cfg.max_sim = Duration::from_secs(10);

  let mut s = OurServerSession::new(cfg.clone());
  s.drive_until(cfg.max_sim, |sess| {
    sess.client_lost.is_some()
      && sess
        .our
        .as_ref()
        .is_some_and(|o| o.closed_reason().is_some())
  });

  assert!(!s.client_connected);
  let server = s.our.as_ref().expect("our server");
  assert!(!server.is_handshake_completed());
  match s.client_lost.as_ref() {
    Some(qp::ConnectionError::TransportError(err)) => {
      assert_eq!(err.code, qp::TransportErrorCode::crypto(48));
    }
    other => panic!("expected quinn client TransportError(CRYPTO_ERROR(48)), got {other:?}"),
  }
  match server.closed_reason() {
    Some(OurReason::PeerTransport {
      error: TransportError::CryptoError(48),
      ..
    }) => {}
    other => panic!("expected our server PeerTransport(CryptoError(48)), got {other:?}"),
  }

  eprintln!(
    "[meets] {ENGINE_NAME} role=our_server refused_cert alert=48 \
     q_tx={} our_tx={}",
    s.client_tx_datagrams,
    server.tx_datagrams(),
  );
}

#[test]
fn close_in_every_state_against_quinn() {
  let q_code = qp::VarInt::from_u32(7);
  let q_reason = Bytes::from_static(b"bye-code-7");
  let our_code = 7u64;
  let our_reason = b"bye-code-7";

  // 1a. Ours (client) closes when nothing has gone and nothing has come (E15).
  {
    let cfg = CrossConfig::new(0x7101, Duration::from_millis(20));
    let mut s = OurClientSession::new(cfg);
    assert_eq!(s.our.tx_datagrams(), 0);
    assert_eq!(s.our.rx_datagrams(), 0);
    assert!(s.our.close(s.now_time(), our_code, our_reason));
    assert!(s.our.is_over(), "E15 client must be over immediately");
    assert_eq!(
      s.our.closed_reason(),
      Some(OurReason::OursApplication { code: our_code })
    );
    s.flush_sends();
    s.advance_to(Duration::from_secs(2));
    assert_eq!(s.our.tx_datagrams(), 0, "E15 client must never transmit");
  }

  // 1b. Ours (server) closes when nothing has gone and nothing has come (E15).
  {
    let cfg = CrossConfig::new(0x7102, Duration::from_millis(20));
    let fx = TlsFixture::new(cfg.seed);
    let our_cfg = build_our_config(false, &cfg);
    let accepted = Accepted::new(
      Path::new(SERVER_ADDR, CLIENT_ADDR),
      ConnectionId::from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap(),
      ConnectionId::from_slice(&[9, 10, 11, 12, 13, 14, 15, 16]).unwrap(),
      sim_to_time(Duration::ZERO),
      WALL_DATE_SECS,
    );
    let mut server = OurServer::accept_unstarted(
      &our_cfg,
      fx.server_tls,
      OUR_RESET_SECRET,
      cfg.seed,
      cfg.install_data_chance,
      accepted,
    );
    assert!(server.close(sim_to_time(Duration::ZERO), our_code, our_reason));
    assert!(server.is_over(), "E15 server must be over immediately");
    assert!(!server.has_tls());
    assert_eq!(
      server.closed_reason(),
      Some(OurReason::OursApplication { code: our_code })
    );
    let mut buf = [0u8; 2_048];
    assert!(
      server
        .poll_transmit(sim_to_time(Duration::ZERO), &mut buf)
        .is_none()
    );
    assert_eq!(server.tx_datagrams(), 0, "E15 server must never transmit");
  }

  // 2a. Ours (client) closes in `First` (after sending Initial, before any reply).
  {
    let cfg = CrossConfig::new(0x7103, Duration::from_millis(20));
    let mut s = OurClientSession::new(cfg);
    s.flush_sends();
    assert!(s.our.tx_datagrams() >= 1);
    assert_eq!(s.our.rx_datagrams(), 0);
    let t_close = s.sim_now();
    let tx_before = s.our.tx_datagrams();
    let rx_before = s.our.rx_datagrams();
    assert!(s.our.close(s.now_time(), our_code, our_reason));
    let expected_over = time_to_sim(s.our.deadline().expect("closing deadline"));
    assert!(expected_over > t_close + Duration::from_millis(50));
    assert!(expected_over <= t_close + Duration::from_secs(5));
    s.flush_sends();
    s.drive_until(t_close + Duration::from_secs(10), |sess| {
      sess.server_lost.is_some() && sess.our.is_over()
    });
    match s.server_lost.as_ref() {
      Some(qp::ConnectionError::ConnectionClosed(close)) => {
        assert_eq!(close.error_code, qp::TransportErrorCode::APPLICATION_ERROR);
        assert!(close.reason.is_empty());
      }
      other => panic!("2a expected quinn ConnectionClosed(APPLICATION_ERROR), got {other:?}"),
    }
    assert!(s.our.is_over());
    let over_at = s.sim_now();
    assert!(over_at >= expected_over && over_at <= expected_over + Duration::from_millis(1));
    let tx_since = s.our.tx_datagrams() - tx_before;
    let rx_since = s.our.rx_datagrams() - rx_before;
    assert!(tx_since >= 1 && tx_since <= max_e5_closing_tx(rx_since));
    let tx_at_over = s.our.tx_datagrams();
    s.advance_to(over_at + Duration::from_secs(2));
    assert_eq!(s.our.tx_datagrams(), tx_at_over);
  }

  // 2b. Ours (client) closes in `Keys` (large cert: Handshake keys installed, TLS incomplete).
  {
    let mut cfg = CrossConfig::new(0x7104, Duration::from_millis(20));
    cfg.large_cert = true;
    let mut s = OurClientSession::new(cfg);
    s.drive_until(Duration::from_secs(2), |sess| {
      sess.our.has_handshake_keys() && !sess.our.is_handshake_completed()
    });
    assert!(s.our.has_handshake_keys());
    assert!(!s.our.is_handshake_completed());
    assert!(!s.our.is_confirmed());
    let t_close = s.sim_now();
    let tx_before = s.our.tx_datagrams();
    let rx_before = s.our.rx_datagrams();
    assert!(s.our.close(s.now_time(), our_code, our_reason));
    let expected_over = time_to_sim(s.our.deadline().expect("closing deadline"));
    assert!(expected_over > t_close + Duration::from_millis(50));
    assert!(expected_over <= t_close + Duration::from_secs(5));
    s.flush_sends();
    s.drive_until(t_close + Duration::from_secs(10), |sess| {
      sess.server_lost.is_some() && sess.our.is_over()
    });
    match s.server_lost.as_ref() {
      Some(qp::ConnectionError::ConnectionClosed(close)) => {
        assert_eq!(close.error_code, qp::TransportErrorCode::APPLICATION_ERROR);
        assert!(close.reason.is_empty());
      }
      other => panic!("2b expected quinn ConnectionClosed(APPLICATION_ERROR), got {other:?}"),
    }
    assert!(s.our.is_over());
    let over_at = s.sim_now();
    assert!(over_at >= expected_over && over_at <= expected_over + Duration::from_millis(1));
    let tx_since = s.our.tx_datagrams() - tx_before;
    let rx_since = s.our.rx_datagrams() - rx_before;
    assert!(tx_since >= 1 && tx_since <= max_e5_closing_tx(rx_since));
    let tx_at_over = s.our.tx_datagrams();
    s.advance_to(over_at + Duration::from_secs(2));
    assert_eq!(s.our.tx_datagrams(), tx_at_over);
  }

  // 3a. Ours (server) closes in `Keys` (after ClientHello, before client Finished).
  let c3a_kind = {
    let cfg = CrossConfig::new(0x7105, Duration::from_millis(20));
    let mut s = OurServerSession::new(cfg);
    s.drive_until(Duration::from_secs(2), |sess| sess.our.is_some());
    let t_close = s.sim_now();
    let now_time = s.now_time();
    let (tx_before, rx_before, expected_over) = {
      let server = s.our.as_mut().expect("our server");
      assert!(server.has_one_rtt_keys());
      assert!(!server.is_handshake_completed());
      assert!(!server.is_confirmed());
      let tx_b = server.tx_datagrams();
      let rx_b = server.rx_datagrams();
      assert!(server.close(now_time, our_code, our_reason));
      let exp = time_to_sim(server.deadline().expect("closing deadline"));
      (tx_b, rx_b, exp)
    };
    assert!(expected_over > t_close + Duration::from_millis(50));
    assert!(expected_over <= t_close + Duration::from_secs(5));
    s.flush_sends();
    s.drive_until(t_close + Duration::from_secs(10), |sess| {
      sess.client_lost.is_some() && sess.our.as_ref().is_some_and(|o| o.is_over())
    });
    let kind = match s.client_lost.as_ref() {
      Some(qp::ConnectionError::ConnectionClosed(close)) => {
        assert_eq!(close.error_code, qp::TransportErrorCode::APPLICATION_ERROR);
        assert!(close.reason.is_empty());
        "transport_app_error"
      }
      Some(qp::ConnectionError::ApplicationClosed(close)) => {
        assert_eq!(close.error_code, q_code);
        assert_eq!(close.reason, q_reason);
        "app_code_7"
      }
      other => panic!("3a expected quinn ConnectionClosed or ApplicationClosed, got {other:?}"),
    };
    let server = s.our.as_ref().unwrap();
    assert!(server.is_over());
    let over_at = s.sim_now();
    assert!(over_at >= expected_over && over_at <= expected_over + Duration::from_millis(1));
    let tx_since = server.tx_datagrams() - tx_before;
    let rx_since = server.rx_datagrams() - rx_before;
    assert!(tx_since >= 1 && tx_since <= max_e5_closing_tx(rx_since));
    let tx_at_over = server.tx_datagrams();
    s.advance_to(over_at + Duration::from_secs(2));
    assert_eq!(s.our.as_ref().unwrap().tx_datagrams(), tx_at_over);
    kind
  };

  // 3b. Ours (client) closes in `Complete` (after handshake_complete, before Confirmed).
  let c3b_kind = {
    let cfg = CrossConfig::new(0x7106, Duration::from_millis(20));
    let mut s = OurClientSession::new(cfg);
    s.drive_until(Duration::from_secs(2), |sess| {
      sess.our.is_handshake_completed() && !sess.our.is_confirmed()
    });
    assert!(s.our.is_handshake_completed());
    assert!(!s.our.is_confirmed());
    let t_close = s.sim_now();
    let tx_before = s.our.tx_datagrams();
    let rx_before = s.our.rx_datagrams();
    assert!(s.our.close(s.now_time(), our_code, our_reason));
    let expected_over = time_to_sim(s.our.deadline().expect("closing deadline"));
    assert!(expected_over > t_close + Duration::from_millis(50));
    assert!(expected_over <= t_close + Duration::from_secs(5));
    s.flush_sends();
    s.drive_until(t_close + Duration::from_secs(10), |sess| {
      sess.server_lost.is_some() && sess.our.is_over()
    });
    let kind = match s.server_lost.as_ref() {
      Some(qp::ConnectionError::ConnectionClosed(close)) => {
        assert_eq!(close.error_code, qp::TransportErrorCode::APPLICATION_ERROR);
        assert!(close.reason.is_empty());
        "transport_app_error"
      }
      Some(qp::ConnectionError::ApplicationClosed(close)) => {
        assert_eq!(close.error_code, q_code);
        assert_eq!(close.reason, q_reason);
        "app_code_7"
      }
      other => panic!("3b expected quinn ConnectionClosed or ApplicationClosed, got {other:?}"),
    };
    assert!(s.our.is_over());
    let over_at = s.sim_now();
    assert!(over_at >= expected_over && over_at <= expected_over + Duration::from_millis(1));
    let tx_since = s.our.tx_datagrams() - tx_before;
    let rx_since = s.our.rx_datagrams() - rx_before;
    assert!(tx_since >= 1 && tx_since <= max_e5_closing_tx(rx_since));
    let tx_at_over = s.our.tx_datagrams();
    s.advance_to(over_at + Duration::from_secs(2));
    assert_eq!(s.our.tx_datagrams(), tx_at_over);
    kind
  };

  // 4a. Ours (client) closes in `Confirmed`.
  {
    let cfg = CrossConfig::new(0x7107, Duration::from_millis(20));
    let mut s = OurClientSession::new(cfg);
    s.drive_until(Duration::from_secs(2), |sess| sess.is_confirmed());
    assert!(s.is_confirmed());
    let t_close = s.sim_now();
    let tx_before = s.our.tx_datagrams();
    let rx_before = s.our.rx_datagrams();
    assert!(s.our.close(s.now_time(), our_code, our_reason));
    let expected_over = time_to_sim(s.our.deadline().expect("closing deadline"));
    assert!(expected_over > t_close + Duration::from_millis(50));
    assert!(expected_over <= t_close + Duration::from_secs(5));
    s.flush_sends();
    s.drive_until(t_close + Duration::from_secs(10), |sess| {
      sess.server_lost.is_some() && sess.our.is_over()
    });
    match s.server_lost.as_ref() {
      Some(qp::ConnectionError::ApplicationClosed(close)) => {
        assert_eq!(close.error_code, q_code);
        assert_eq!(close.reason, q_reason);
      }
      other => panic!("4a expected quinn ApplicationClosed(7), got {other:?}"),
    }
    assert!(s.our.is_over());
    let over_at = s.sim_now();
    assert!(over_at >= expected_over && over_at <= expected_over + Duration::from_millis(1));
    let tx_since = s.our.tx_datagrams() - tx_before;
    let rx_since = s.our.rx_datagrams() - rx_before;
    assert!(tx_since >= 1 && tx_since <= max_e5_closing_tx(rx_since));
    let tx_at_over = s.our.tx_datagrams();
    s.advance_to(over_at + Duration::from_secs(2));
    assert_eq!(s.our.tx_datagrams(), tx_at_over);
  }

  // 4b. Ours (server) closes in `Confirmed`.
  {
    let cfg = CrossConfig::new(0x7108, Duration::from_millis(20));
    let mut s = OurServerSession::new(cfg);
    s.drive_until(Duration::from_secs(2), |sess| sess.is_confirmed());
    assert!(s.is_confirmed());
    let t_close = s.sim_now();
    let now_time = s.now_time();
    let (tx_before, rx_before, expected_over) = {
      let server = s.our.as_mut().unwrap();
      let tx_b = server.tx_datagrams();
      let rx_b = server.rx_datagrams();
      assert!(server.close(now_time, our_code, our_reason));
      let exp = time_to_sim(server.deadline().expect("closing deadline"));
      (tx_b, rx_b, exp)
    };
    assert!(expected_over > t_close + Duration::from_millis(50));
    assert!(expected_over <= t_close + Duration::from_secs(5));
    s.flush_sends();
    s.drive_until(t_close + Duration::from_secs(10), |sess| {
      sess.client_lost.is_some() && sess.our.as_ref().is_some_and(|o| o.is_over())
    });
    match s.client_lost.as_ref() {
      Some(qp::ConnectionError::ApplicationClosed(close)) => {
        assert_eq!(close.error_code, q_code);
        assert_eq!(close.reason, q_reason);
      }
      other => panic!("4b expected quinn ApplicationClosed(7), got {other:?}"),
    }
    let server = s.our.as_ref().unwrap();
    assert!(server.is_over());
    let over_at = s.sim_now();
    assert!(over_at >= expected_over && over_at <= expected_over + Duration::from_millis(1));
    let tx_since = server.tx_datagrams() - tx_before;
    let rx_since = server.rx_datagrams() - rx_before;
    assert!(tx_since >= 1 && tx_since <= max_e5_closing_tx(rx_since));
    let tx_at_over = server.tx_datagrams();
    s.advance_to(over_at + Duration::from_secs(2));
    assert_eq!(s.our.as_ref().unwrap().tx_datagrams(), tx_at_over);
  }

  // 5. Quinn's client closes in front of its first datagram (E7).
  {
    let cfg = CrossConfig::new(0x7109, Duration::from_millis(20));
    let mut s = OurServerSession::new(cfg);
    s.client_conn.close(s.now_inst(), q_code, q_reason.clone());
    s.drive_until(Duration::from_secs(10), |sess| {
      sess.client_conn.is_drained() && sess.our.is_some()
    });
    let server = s.our.as_ref().expect("our server created from Initial");
    assert_eq!(server.closed_reason(), Some(OurReason::NotOpened));
    assert!(server.is_over(), "E7 server must be over immediately");
    assert!(!server.has_tls(), "E7 server must create no TLS state");
    assert_eq!(server.tx_datagrams(), 0, "E7 server must send nothing");
    let later = s.sim_now() + Duration::from_secs(2);
    s.advance_to(later);
    assert_eq!(s.our.as_ref().unwrap().tx_datagrams(), 0);
  }

  // 6a. Quinn's client closes before its handshake is complete (after our server opened it).
  {
    let cfg = CrossConfig::new(0x710a, Duration::from_millis(20));
    let mut s = OurServerSession::new(cfg);
    s.drive_until(Duration::from_secs(1), |sess| sess.our.is_some());
    assert!(!s.client_connected);
    s.client_conn.close(s.now_inst(), q_code, q_reason.clone());
    s.drive_until(Duration::from_secs(10), |sess| {
      sess
        .our
        .as_ref()
        .is_some_and(|o| o.closed_reason().is_some())
    });
    let t_drain = s.sim_now();
    let (tx_before, expected_over) = {
      let server = s.our.as_ref().unwrap();
      match server.closed_reason() {
        Some(OurReason::PeerTransport {
          error: TransportError::ApplicationError,
          ..
        }) => {}
        other => {
          panic!("6a expected our server PeerTransport(ApplicationError), got {other:?}")
        }
      }
      assert!(server.peer_close_reason().is_empty());
      (
        server.tx_datagrams(),
        time_to_sim(server.deadline().expect("draining deadline")),
      )
    };
    assert!(expected_over > t_drain + Duration::from_millis(50));
    assert!(expected_over <= t_drain + Duration::from_secs(5));
    s.drive_until(t_drain + Duration::from_secs(10), |sess| {
      sess.our.as_ref().is_some_and(|o| o.is_over())
    });
    let over_at = s.sim_now();
    let server = s.our.as_ref().unwrap();
    assert!(server.is_over());
    assert!(over_at >= expected_over && over_at <= expected_over + Duration::from_millis(1));
    assert!(
      server.tx_datagrams() - tx_before <= 1,
      "E6 allows at most one NO_ERROR reply in Draining"
    );
    let tx_at_over = server.tx_datagrams();
    s.advance_to(over_at + Duration::from_secs(2));
    assert_eq!(s.our.as_ref().unwrap().tx_datagrams(), tx_at_over);
  }

  // 6b. Quinn's server closes before its handshake is complete.
  {
    let cfg = CrossConfig::new(0x710b, Duration::from_millis(20));
    let mut s = OurClientSession::new(cfg);
    s.drive_until(Duration::from_secs(1), |sess| sess.server_slot.is_some());
    assert!(!s.server_connected);
    let now_inst = s.now_inst();
    s.server_slot
      .as_mut()
      .unwrap()
      .1
      .close(now_inst, q_code, q_reason.clone());
    s.drive_until(Duration::from_secs(10), |sess| {
      sess.our.closed_reason().is_some()
    });
    let t_drain = s.sim_now();
    match s.our.closed_reason() {
      Some(OurReason::PeerTransport {
        error: TransportError::ApplicationError,
        ..
      }) => {}
      other => panic!("6b expected our client PeerTransport(ApplicationError), got {other:?}"),
    }
    assert!(s.our.peer_close_reason().is_empty());
    let tx_before = s.our.tx_datagrams();
    let expected_over = time_to_sim(s.our.deadline().expect("draining deadline"));
    assert!(expected_over > t_drain + Duration::from_millis(50));
    assert!(expected_over <= t_drain + Duration::from_secs(5));
    s.drive_until(t_drain + Duration::from_secs(10), |sess| sess.our.is_over());
    let over_at = s.sim_now();
    assert!(s.our.is_over());
    assert!(over_at >= expected_over && over_at <= expected_over + Duration::from_millis(1));
    assert!(
      s.our.tx_datagrams() - tx_before <= 1,
      "E6 allows at most one NO_ERROR reply in Draining"
    );
    let tx_at_over = s.our.tx_datagrams();
    s.advance_to(over_at + Duration::from_secs(2));
    assert_eq!(s.our.tx_datagrams(), tx_at_over);
  }

  // 7a. Quinn's client closes when complete.
  {
    let cfg = CrossConfig::new(0x710c, Duration::from_millis(20));
    let mut s = OurServerSession::new(cfg);
    s.drive_until(Duration::from_secs(2), |sess| sess.is_confirmed());
    assert!(s.is_confirmed());
    s.client_conn.close(s.now_inst(), q_code, q_reason.clone());
    s.drive_until(Duration::from_secs(10), |sess| {
      sess
        .our
        .as_ref()
        .is_some_and(|o| o.closed_reason().is_some())
    });
    let t_drain = s.sim_now();
    let (tx_before, expected_over) = {
      let server = s.our.as_ref().unwrap();
      assert_eq!(
        server.closed_reason(),
        Some(OurReason::PeerApplication { code: our_code })
      );
      assert_eq!(server.peer_close_reason(), our_reason);
      (
        server.tx_datagrams(),
        time_to_sim(server.deadline().expect("draining deadline")),
      )
    };
    assert!(expected_over > t_drain + Duration::from_millis(50));
    assert!(expected_over <= t_drain + Duration::from_secs(5));
    s.drive_until(t_drain + Duration::from_secs(10), |sess| {
      sess.our.as_ref().is_some_and(|o| o.is_over())
    });
    let over_at = s.sim_now();
    let server = s.our.as_ref().unwrap();
    assert!(server.is_over());
    assert!(over_at >= expected_over && over_at <= expected_over + Duration::from_millis(1));
    assert!(server.tx_datagrams() - tx_before <= 1);
    let tx_at_over = server.tx_datagrams();
    s.advance_to(over_at + Duration::from_secs(2));
    assert_eq!(s.our.as_ref().unwrap().tx_datagrams(), tx_at_over);
  }

  // 7b. Quinn's server closes when complete.
  {
    let cfg = CrossConfig::new(0x710d, Duration::from_millis(20));
    let mut s = OurClientSession::new(cfg);
    s.drive_until(Duration::from_secs(2), |sess| sess.is_confirmed());
    assert!(s.is_confirmed());
    let now_inst = s.now_inst();
    s.server_slot
      .as_mut()
      .unwrap()
      .1
      .close(now_inst, q_code, q_reason.clone());
    s.drive_until(Duration::from_secs(10), |sess| {
      sess.our.closed_reason().is_some()
    });
    let t_drain = s.sim_now();
    assert_eq!(
      s.our.closed_reason(),
      Some(OurReason::PeerApplication { code: our_code })
    );
    assert_eq!(s.our.peer_close_reason(), our_reason);
    let tx_before = s.our.tx_datagrams();
    let expected_over = time_to_sim(s.our.deadline().expect("draining deadline"));
    assert!(expected_over > t_drain + Duration::from_millis(50));
    assert!(expected_over <= t_drain + Duration::from_secs(5));
    s.drive_until(t_drain + Duration::from_secs(10), |sess| sess.our.is_over());
    let over_at = s.sim_now();
    assert!(s.our.is_over());
    assert!(over_at >= expected_over && over_at <= expected_over + Duration::from_millis(1));
    assert!(s.our.tx_datagrams() - tx_before <= 1);
    let tx_at_over = s.our.tx_datagrams();
    s.advance_to(over_at + Duration::from_secs(2));
    assert_eq!(s.our.tx_datagrams(), tx_at_over);
  }

  eprintln!(
    "[meets] {ENGINE_NAME} close_in_every_state_against_quinn \
     c3a={c3a_kind} c3b={c3b_kind} all 13 cases ok"
  );
}
