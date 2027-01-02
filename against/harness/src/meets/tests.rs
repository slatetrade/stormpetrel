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
