// Whole-handshake cost harness for `quinn-proto` (`v011` and `main_git`),
// included inside each version module beside `driver_impl.rs`.

mod hs_bench {
  use std::{
    hint::black_box,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
  };

  use bytes::BytesMut;
  use line::{Line, Plan};

  use super::{
    FixedTimeSource, PlainHmacKey, bits_to_ecn, ecn_to_bits, make_rustls_client,
    make_rustls_server, new_endpoint, qp, tx_datagram_count,
  };
  use crate::{
    counting::{self, Bucket},
    handshake_cost::{
      CLIENT_ADDR, HANDSHAKE_BASE_SEED, HandshakeMetrics, IDLE_TIMER_THRESHOLD, REST_CONNECTIONS,
      SERVER_ADDR, SETTLE_CAP,
    },
    tls_fixture::TlsFixture,
  };

  fn hs_seed_bytes(seed: u64, salt: u8) -> [u8; 32] {
    let mut out = [salt; 32];
    out[..8].copy_from_slice(&seed.to_le_bytes());
    out[8..16].copy_from_slice(&seed.rotate_left(19).to_le_bytes());
    out
  }

  fn build_hs_transport() -> Arc<qp::TransportConfig> {
    let mut t = qp::TransportConfig::default();
    t.initial_mtu(1_200);
    t.min_mtu(1_200);
    t.mtu_discovery_config(None);
    t.enable_segmentation_offload(false);
    t.max_idle_timeout(Some(
      qp::IdleTimeout::try_from(Duration::from_secs(30)).expect("valid idle timeout"),
    ));
    Arc::new(t)
  }

  fn build_hs_endpoints(
    fx: &TlsFixture,
    seed: u64,
  ) -> (qp::Endpoint, qp::Endpoint, qp::ClientConfig) {
    let transport = build_hs_transport();

    let mut c_ep_cfg = qp::EndpointConfig::new(Arc::new(PlainHmacKey));
    c_ep_cfg.max_udp_payload_size(1_452).expect("client mtu");
    c_ep_cfg.rng_seed(Some(hs_seed_bytes(seed, 0x11)));

    let mut s_ep_cfg = qp::EndpointConfig::new(Arc::new(PlainHmacKey));
    s_ep_cfg.max_udp_payload_size(1_452).expect("server mtu");
    s_ep_cfg.rng_seed(Some(hs_seed_bytes(seed, 0x22)));

    let mut client_cfg = make_rustls_client(fx);
    client_cfg.transport_config(transport.clone());

    let mut server_cfg = make_rustls_server(fx);
    server_cfg.transport_config(transport);
    server_cfg.time_source(Arc::new(FixedTimeSource));

    let client_ep = new_endpoint(Arc::new(c_ep_cfg), None, false, hs_seed_bytes(seed, 0x11));
    let server_ep = new_endpoint(
      Arc::new(s_ep_cfg),
      Some(Arc::new(server_cfg)),
      false,
      hs_seed_bytes(seed, 0x22),
    );
    (client_ep, server_ep, client_cfg)
  }

  enum ClientOp<'a> {
    Connect {
      ep: &'a mut qp::Endpoint,
      now: Instant,
      cfg: qp::ClientConfig,
      slot: &'a mut Option<(qp::ConnectionHandle, qp::Connection)>,
    },
    PollTransmit {
      conn: &'a mut qp::Connection,
      now: Instant,
      tx_buf: &'a mut Vec<u8>,
      tx_out: &'a mut Option<qp::Transmit>,
    },
    PollTimeout {
      conn: &'a mut qp::Connection,
      out: &'a mut Option<Instant>,
    },
    HandleTimeout {
      ep: &'a mut qp::Endpoint,
      ch: qp::ConnectionHandle,
      conn: &'a mut qp::Connection,
      now: Instant,
      connected: &'a mut bool,
    },
    Recv {
      ep: &'a mut qp::Endpoint,
      ch: qp::ConnectionHandle,
      conn: &'a mut qp::Connection,
      now: Instant,
      from: SocketAddr,
      ecn: u8,
      raw: &'a [u8],
      resp_buf: &'a mut Vec<u8>,
      connected: &'a mut bool,
      resp_out: &'a mut Option<qp::Transmit>,
    },
  }

  enum ServerOp<'a> {
    Recv {
      ep: &'a mut qp::Endpoint,
      slot: &'a mut Option<(qp::ConnectionHandle, qp::Connection)>,
      now: Instant,
      from: SocketAddr,
      ecn: u8,
      raw: &'a [u8],
      resp_buf: &'a mut Vec<u8>,
      connected: &'a mut bool,
      resp_out: &'a mut Option<qp::Transmit>,
    },
    PollTransmit {
      conn: &'a mut qp::Connection,
      now: Instant,
      tx_buf: &'a mut Vec<u8>,
      tx_out: &'a mut Option<qp::Transmit>,
    },
    PollTimeout {
      conn: &'a mut qp::Connection,
      out: &'a mut Option<Instant>,
    },
    HandleTimeout {
      ep: &'a mut qp::Endpoint,
      sh: qp::ConnectionHandle,
      conn: &'a mut qp::Connection,
      now: Instant,
      connected: &'a mut bool,
    },
  }

  fn drain_client_events(
    ep: &mut qp::Endpoint,
    ch: qp::ConnectionHandle,
    conn: &mut qp::Connection,
    connected: &mut bool,
  ) {
    while let Some(ev) = conn.poll_endpoint_events() {
      if let Some(cev) = ep.handle_event(ch, ev) {
        conn.handle_event(cev);
      }
    }
    while let Some(ev) = conn.poll() {
      match ev {
        qp::Event::Connected => *connected = true,
        qp::Event::ConnectionLost { reason } => {
          panic!("quinn client unexpectedly lost connection during handshake: {reason:?}");
        }
        _ => {}
      }
    }
  }

  fn drain_server_events(
    ep: &mut qp::Endpoint,
    sh: qp::ConnectionHandle,
    conn: &mut qp::Connection,
    connected: &mut bool,
  ) {
    while let Some(ev) = conn.poll_endpoint_events() {
      if let Some(cev) = ep.handle_event(sh, ev) {
        conn.handle_event(cev);
      }
    }
    while let Some(ev) = conn.poll() {
      match ev {
        qp::Event::Connected => *connected = true,
        qp::Event::ConnectionLost { reason } => {
          panic!("quinn server unexpectedly lost connection during handshake: {reason:?}");
        }
        _ => {}
      }
    }
  }

  #[inline(never)]
  fn quinn_client_body(op: ClientOp<'_>) {
    counting::in_bucket(Bucket::Client, || match op {
      ClientOp::Connect { ep, now, cfg, slot } => {
        let pair = ep
          .connect(now, cfg, SERVER_ADDR, "localhost")
          .expect("quinn client connect");
        *slot = Some(pair);
      }
      ClientOp::PollTransmit {
        conn,
        now,
        tx_buf,
        tx_out,
      } => {
        tx_buf.clear();
        *tx_out = conn.poll_transmit(now, 1, tx_buf);
      }
      ClientOp::PollTimeout { conn, out } => {
        *out = conn.poll_timeout();
      }
      ClientOp::HandleTimeout {
        ep,
        ch,
        conn,
        now,
        connected,
      } => {
        conn.handle_timeout(now);
        drain_client_events(ep, ch, conn, connected);
      }
      ClientOp::Recv {
        ep,
        ch,
        conn,
        now,
        from,
        ecn,
        raw,
        resp_buf,
        connected,
        resp_out,
      } => {
        resp_buf.clear();
        let data = BytesMut::from(raw);
        match ep.handle(now, from, None, bits_to_ecn(ecn), data, resp_buf) {
          Some(qp::DatagramEvent::ConnectionEvent(h, ev)) => {
            debug_assert_eq!(h, ch);
            conn.handle_event(ev);
          }
          Some(qp::DatagramEvent::Response(tx)) => {
            *resp_out = Some(tx);
          }
          Some(qp::DatagramEvent::NewConnection(_)) | None => {}
        }
        drain_client_events(ep, ch, conn, connected);
      }
    });
  }

  #[inline(never)]
  fn quinn_server_body(op: ServerOp<'_>) {
    counting::in_bucket(Bucket::Server, || match op {
      ServerOp::Recv {
        ep,
        slot,
        now,
        from,
        ecn,
        raw,
        resp_buf,
        connected,
        resp_out,
      } => {
        resp_buf.clear();
        let data = BytesMut::from(raw);
        match ep.handle(now, from, None, bits_to_ecn(ecn), data, resp_buf) {
          Some(qp::DatagramEvent::NewConnection(inc)) => {
            let (h, c) = ep.accept(inc, now, resp_buf, None).expect("quinn accept");
            *slot = Some((h, c));
          }
          Some(qp::DatagramEvent::ConnectionEvent(h, ev)) => {
            if let Some((sh, sc)) = slot.as_mut() {
              debug_assert_eq!(h, *sh);
              sc.handle_event(ev);
            }
          }
          Some(qp::DatagramEvent::Response(tx)) => {
            *resp_out = Some(tx);
          }
          None => {}
        }
        if let Some((sh, sc)) = slot.as_mut() {
          drain_server_events(ep, *sh, sc, connected);
        }
      }
      ServerOp::PollTransmit {
        conn,
        now,
        tx_buf,
        tx_out,
      } => {
        tx_buf.clear();
        *tx_out = conn.poll_transmit(now, 1, tx_buf);
      }
      ServerOp::PollTimeout { conn, out } => {
        *out = conn.poll_timeout();
      }
      ServerOp::HandleTimeout {
        ep,
        sh,
        conn,
        now,
        connected,
      } => {
        conn.handle_timeout(now);
        drain_server_events(ep, sh, conn, connected);
      }
    });
  }

  /// Non-inlined, closure-free Callgrind toggle boundary for client handshake work.
  #[inline(never)]
  fn quinn_client_hs_step(op: ClientOp<'_>) {
    quinn_client_body(op);
    black_box(());
  }

  /// Non-inlined, closure-free Callgrind toggle boundary for server handshake work.
  #[inline(never)]
  fn quinn_server_hs_step(op: ServerOp<'_>) {
    quinn_server_body(op);
    black_box(());
  }

  #[inline]
  fn run_client(measured: bool, op: ClientOp<'_>) {
    if measured {
      quinn_client_hs_step(op);
    } else {
      quinn_client_body(op);
    }
  }

  #[inline]
  fn run_server(measured: bool, op: ServerOp<'_>) {
    if measured {
      quinn_server_hs_step(op);
    } else {
      quinn_server_body(op);
    }
  }

  struct OneQuinnOutcome {
    client: (qp::ConnectionHandle, qp::Connection),
    server: (qp::ConnectionHandle, qp::Connection),
    confirm_sim: Duration,
    confirm_c_tx_dgrams: u64,
    confirm_c_tx_bytes: u64,
    confirm_s_tx_dgrams: u64,
    confirm_s_tx_bytes: u64,
    settled_sim: Duration,
    settled_c_tx_dgrams: u64,
    settled_c_tx_bytes: u64,
    settled_s_tx_dgrams: u64,
    settled_s_tx_bytes: u64,
    line_sent: u64,
    line_delivered: u64,
    fingerprint: u64,
  }

  #[allow(clippy::too_many_arguments)]
  fn drive_one_quinn_handshake(
    measured: bool,
    arm_post_confirm: bool,
    seed: u64,
    base: Instant,
    client_addr: SocketAddr,
    c_ep: &mut qp::Endpoint,
    s_ep: &mut qp::Endpoint,
    client_cfg: qp::ClientConfig,
    tx_buf: &mut Vec<u8>,
    resp_buf: &mut Vec<u8>,
  ) -> OneQuinnOutcome {
    TlsFixture::reset_rng(seed);
    let mut line = Line::new(seed);
    line.set_plan(Plan::new().with_mtu(1_452));

    let mut client_slot: Option<(qp::ConnectionHandle, qp::Connection)> = None;
    run_client(
      measured,
      ClientOp::Connect {
        ep: c_ep,
        now: base,
        cfg: client_cfg,
        slot: &mut client_slot,
      },
    );
    let (ch, mut c_conn) = client_slot.expect("quinn client connected");
    let mut server_slot: Option<(qp::ConnectionHandle, qp::Connection)> = None;

    let mut client_connected = false;
    let mut server_connected = false;
    let mut c_tx_dgrams = 0u64;
    let mut c_tx_bytes = 0u64;
    let mut s_tx_dgrams = 0u64;
    let mut s_tx_bytes = 0u64;

    let mut confirmed_at: Option<Duration> = None;
    let mut confirm_c_tx_dgrams = 0u64;
    let mut confirm_c_tx_bytes = 0u64;
    let mut confirm_s_tx_dgrams = 0u64;
    let mut confirm_s_tx_bytes = 0u64;

    let max_sim = Duration::from_secs(10);
    for _ in 0..10_000 {
      let now = base + line.now();

      // Flush client transmits.
      loop {
        let mut tx = None;
        run_client(
          measured,
          ClientOp::PollTransmit {
            conn: &mut c_conn,
            now,
            tx_buf,
            tx_out: &mut tx,
          },
        );
        let Some(tx) = tx else {
          break;
        };
        c_tx_dgrams += tx_datagram_count(&tx);
        c_tx_bytes += tx.size as u64;
        line.send(
          client_addr,
          tx.destination,
          ecn_to_bits(tx.ecn),
          tx.segment_size,
          &tx_buf[..tx.size],
        );
      }

      // Flush server transmits.
      if let Some((_, sc)) = server_slot.as_mut() {
        loop {
          let mut tx = None;
          run_server(
            measured,
            ServerOp::PollTransmit {
              conn: sc,
              now,
              tx_buf,
              tx_out: &mut tx,
            },
          );
          let Some(tx) = tx else {
            break;
          };
          s_tx_dgrams += tx_datagram_count(&tx);
          s_tx_bytes += tx.size as u64;
          line.send(
            SERVER_ADDR,
            tx.destination,
            ecn_to_bits(tx.ecn),
            tx.segment_size,
            &tx_buf[..tx.size],
          );
        }
      }

      let both_confirmed =
        client_connected && server_connected && c_conn.stats().frame_rx.handshake_done >= 1;
      if both_confirmed && confirmed_at.is_none() {
        confirmed_at = Some(line.now());
        confirm_c_tx_dgrams = c_tx_dgrams;
        confirm_c_tx_bytes = c_tx_bytes;
        confirm_s_tx_dgrams = s_tx_dgrams;
        confirm_s_tx_bytes = s_tx_bytes;
        if arm_post_confirm {
          counting::arm_post_handshake();
        }
      }

      let mut c_to_inst = None;
      run_client(
        measured,
        ClientOp::PollTimeout {
          conn: &mut c_conn,
          out: &mut c_to_inst,
        },
      );
      let c_to = c_to_inst.map(|t| t.saturating_duration_since(base));

      let mut s_to_inst = None;
      if let Some((_, sc)) = server_slot.as_mut() {
        run_server(
          measured,
          ServerOp::PollTimeout {
            conn: sc,
            out: &mut s_to_inst,
          },
        );
      }
      let s_to = s_to_inst.map(|t| t.saturating_duration_since(base));

      let mut next_at = line.next();
      for cand in [c_to, s_to].into_iter().flatten() {
        next_at = Some(match next_at {
          Some(cur) => cur.min(cand),
          None => cand,
        });
      }

      if let Some(cat) = confirmed_at {
        let quiet_timers =
          next_at.is_none_or(|t| t.saturating_sub(line.now()) >= IDLE_TIMER_THRESHOLD);
        if line.next().is_none() && (quiet_timers || line.now() >= cat + SETTLE_CAP) {
          break;
        }
      }

      let Some(target) = next_at else {
        break;
      };
      let limit = confirmed_at.map_or(max_sim, |cat| cat + SETTLE_CAP);
      if target > limit {
        break;
      }

      let arrivals = line.advance(target.max(line.now()));
      let now = base + line.now();

      if c_to.is_some_and(|t| t <= line.now()) {
        run_client(
          measured,
          ClientOp::HandleTimeout {
            ep: c_ep,
            ch,
            conn: &mut c_conn,
            now,
            connected: &mut client_connected,
          },
        );
      }
      if s_to.is_some_and(|t| t <= line.now())
        && let Some((sh, sc)) = server_slot.as_mut()
      {
        run_server(
          measured,
          ServerOp::HandleTimeout {
            ep: s_ep,
            sh: *sh,
            conn: sc,
            now,
            connected: &mut server_connected,
          },
        );
      }

      for arr in arrivals {
        if arr.to() == SERVER_ADDR {
          let mut resp = None;
          run_server(
            measured,
            ServerOp::Recv {
              ep: s_ep,
              slot: &mut server_slot,
              now,
              from: arr.from(),
              ecn: arr.ecn(),
              raw: arr.data(),
              resp_buf,
              connected: &mut server_connected,
              resp_out: &mut resp,
            },
          );
          if let Some(tx) = resp {
            s_tx_dgrams += tx_datagram_count(&tx);
            s_tx_bytes += tx.size as u64;
            line.send(
              SERVER_ADDR,
              tx.destination,
              ecn_to_bits(tx.ecn),
              tx.segment_size,
              &resp_buf[..tx.size],
            );
          }
        } else {
          let mut resp = None;
          run_client(
            measured,
            ClientOp::Recv {
              ep: c_ep,
              ch,
              conn: &mut c_conn,
              now,
              from: arr.from(),
              ecn: arr.ecn(),
              raw: arr.data(),
              resp_buf,
              connected: &mut client_connected,
              resp_out: &mut resp,
            },
          );
          if let Some(tx) = resp {
            c_tx_dgrams += tx_datagram_count(&tx);
            c_tx_bytes += tx.size as u64;
            line.send(
              client_addr,
              tx.destination,
              ecn_to_bits(tx.ecn),
              tx.segment_size,
              &resp_buf[..tx.size],
            );
          }
        }
      }
    }

    let server = server_slot.expect("quinn server created");
    assert!(
      client_connected && server_connected && c_conn.stats().frame_rx.handshake_done >= 1,
      "quinn handshake did not confirm within virtual clock limit"
    );
    assert!(
      line.next().is_none(),
      "quinn handshake left datagrams in flight after settlement"
    );
    let rep = line.report();
    OneQuinnOutcome {
      client: (ch, c_conn),
      server,
      confirm_sim: confirmed_at.expect("confirmed timestamp"),
      confirm_c_tx_dgrams,
      confirm_c_tx_bytes,
      confirm_s_tx_dgrams,
      confirm_s_tx_bytes,
      settled_sim: line.now(),
      settled_c_tx_dgrams: c_tx_dgrams,
      settled_c_tx_bytes: c_tx_bytes,
      settled_s_tx_dgrams: s_tx_dgrams,
      settled_s_tx_bytes: s_tx_bytes,
      line_sent: rep.sent(),
      line_delivered: rep.delivered(),
      fingerprint: rep.fingerprint(),
    }
  }

  pub(super) fn handshake_metrics(engine: &'static str) -> HandshakeMetrics {
    let fx = TlsFixture::new(HANDSHAKE_BASE_SEED);
    let mut tx_buf = Vec::with_capacity(2_048);
    let mut resp_buf = Vec::with_capacity(2_048);
    let base = Instant::now();

    // Warm-up handshake outside counting.
    {
      let (mut c_ep, mut s_ep, client_cfg) = build_hs_endpoints(&fx, HANDSHAKE_BASE_SEED ^ 0xffff);
      let warm = drive_one_quinn_handshake(
        false,
        false,
        HANDSHAKE_BASE_SEED ^ 0xffff,
        base,
        CLIENT_ADDR,
        &mut c_ep,
        &mut s_ep,
        client_cfg,
        &mut tx_buf,
        &mut resp_buf,
      );
      drop(warm);
    }

    // 1. Single measured handshake: wire counts, handshake allocs, post-confirm allocs, peak.
    let (mut c_ep, mut s_ep, client_cfg) = build_hs_endpoints(&fx, HANDSHAKE_BASE_SEED);
    counting::reset();
    let one = drive_one_quinn_handshake(
      false,
      true,
      HANDSHAKE_BASE_SEED,
      base,
      CLIENT_ADDR,
      &mut c_ep,
      &mut s_ep,
      client_cfg,
      &mut tx_buf,
      &mut resp_buf,
    );
    counting::disarm_post_handshake();
    let c_snap = counting::snapshot(Bucket::Client);
    let s_snap = counting::snapshot(Bucket::Server);
    let conn_struct = std::mem::size_of::<qp::Connection>();

    let OneQuinnOutcome {
      client: one_c,
      server: one_s,
      confirm_sim,
      confirm_c_tx_dgrams,
      confirm_c_tx_bytes,
      confirm_s_tx_dgrams,
      confirm_s_tx_bytes,
      settled_sim,
      settled_c_tx_dgrams,
      settled_c_tx_bytes,
      settled_s_tx_dgrams,
      settled_s_tx_bytes,
      line_sent,
      line_delivered,
      fingerprint,
    } = one;
    drop(one_c);
    drop(one_s);
    drop(c_ep);
    drop(s_ep);

    // 2. Confirmed-at-rest memory across REST_CONNECTIONS live settled connections.
    let (mut c_ep, mut s_ep, client_cfg) = build_hs_endpoints(&fx, HANDSHAKE_BASE_SEED);
    // Prime one-time endpoint internal structures before resetting counters.
    {
      let prime = drive_one_quinn_handshake(
        false,
        false,
        HANDSHAKE_BASE_SEED ^ 0xeeee,
        base,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 9_999),
        &mut c_ep,
        &mut s_ep,
        client_cfg.clone(),
        &mut tx_buf,
        &mut resp_buf,
      );
      drop(prime);
    }

    counting::reset();
    let mut clients: Vec<(qp::ConnectionHandle, qp::Connection)> =
      Vec::with_capacity(REST_CONNECTIONS);
    let mut servers: Vec<(qp::ConnectionHandle, qp::Connection)> =
      Vec::with_capacity(REST_CONNECTIONS);
    for idx in 0..REST_CONNECTIONS {
      let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 10_000 + idx as u16);
      let epoch = base + Duration::from_millis(100 * ((idx as u64) + 1));
      let out = drive_one_quinn_handshake(
        false,
        false,
        HANDSHAKE_BASE_SEED.wrapping_add(idx as u64),
        epoch,
        addr,
        &mut c_ep,
        &mut s_ep,
        client_cfg.clone(),
        &mut tx_buf,
        &mut resp_buf,
      );
      clients.push(out.client);
      servers.push(out.server);
    }

    let c_live_before = counting::snapshot(Bucket::Client).live;
    let s_live_before = counting::snapshot(Bucket::Server).live;

    counting::in_bucket(Bucket::Client, || clients.clear());
    counting::in_bucket(Bucket::Server, || servers.clear());

    let c_live_after = counting::snapshot(Bucket::Client).live;
    let s_live_after = counting::snapshot(Bucket::Server).live;

    let c_conn_heap = c_live_before.saturating_sub(c_live_after) / REST_CONNECTIONS;
    let s_conn_heap = s_live_before.saturating_sub(s_live_after) / REST_CONNECTIONS;
    let c_ep_marginal = c_live_after / REST_CONNECTIONS;
    let s_ep_marginal = s_live_after / REST_CONNECTIONS;

    drop(c_ep);
    drop(s_ep);

    HandshakeMetrics {
      engine,
      reserves: false,
      confirm_sim_ns: confirm_sim.as_nanos() as u64,
      confirm_client_tx_datagrams: confirm_c_tx_dgrams,
      confirm_client_tx_bytes: confirm_c_tx_bytes,
      confirm_server_tx_datagrams: confirm_s_tx_dgrams,
      confirm_server_tx_bytes: confirm_s_tx_bytes,
      settled_sim_ns: settled_sim.as_nanos() as u64,
      settled_client_tx_datagrams: settled_c_tx_dgrams,
      settled_client_tx_bytes: settled_c_tx_bytes,
      settled_server_tx_datagrams: settled_s_tx_dgrams,
      settled_server_tx_bytes: settled_s_tx_bytes,
      settled_line_sent: line_sent,
      settled_line_delivered: line_delivered,
      settled_fingerprint: fingerprint,
      client_hs_allocs: c_snap.total_allocs,
      client_hs_bytes: c_snap.total_bytes,
      client_hs_tls_allocs: None,
      client_hs_tls_bytes: None,
      client_hs_quic_allocs: None,
      client_hs_quic_bytes: None,
      server_hs_allocs: s_snap.total_allocs,
      server_hs_bytes: s_snap.total_bytes,
      server_hs_tls_allocs: None,
      server_hs_tls_bytes: None,
      server_hs_quic_allocs: None,
      server_hs_quic_bytes: None,
      client_post_confirm_allocs: c_snap.post_hs_allocs,
      client_post_confirm_bytes: c_snap.post_hs_bytes,
      server_post_confirm_allocs: s_snap.post_hs_allocs,
      server_post_confirm_bytes: s_snap.post_hs_bytes,
      client_peak_bytes: c_snap.peak.saturating_add(conn_struct),
      server_peak_bytes: s_snap.peak.saturating_add(conn_struct),
      rest_conns: REST_CONNECTIONS,
      client_rest_total_bytes: conn_struct + c_conn_heap,
      client_rest_struct_bytes: conn_struct,
      client_rest_heap_bytes: c_conn_heap,
      client_rest_quic_bytes: None,
      client_rest_tls_bytes: None,
      client_rest_ep_marginal_bytes: Some(c_ep_marginal),
      server_rest_total_bytes: conn_struct + s_conn_heap,
      server_rest_struct_bytes: conn_struct,
      server_rest_heap_bytes: s_conn_heap,
      server_rest_quic_bytes: None,
      server_rest_tls_bytes: None,
      server_rest_ep_marginal_bytes: Some(s_ep_marginal),
    }
  }

  pub(super) fn handshake_count(iterations: usize) -> u64 {
    let fx = TlsFixture::new(HANDSHAKE_BASE_SEED);
    let mut tx_buf = Vec::with_capacity(2_048);
    let mut resp_buf = Vec::with_capacity(2_048);
    let base = Instant::now();

    // Warm up once outside the Callgrind toggle functions.
    {
      let (mut c_ep, mut s_ep, client_cfg) = build_hs_endpoints(&fx, HANDSHAKE_BASE_SEED ^ 0xffff);
      let warm = drive_one_quinn_handshake(
        false,
        false,
        HANDSHAKE_BASE_SEED ^ 0xffff,
        base,
        CLIENT_ADDR,
        &mut c_ep,
        &mut s_ep,
        client_cfg,
        &mut tx_buf,
        &mut resp_buf,
      );
      black_box(warm.fingerprint);
      drop(warm);
    }

    let mut acc = 0u64;
    for idx in 0..iterations {
      let seed = HANDSHAKE_BASE_SEED.wrapping_add(idx as u64);
      let (mut c_ep, mut s_ep, client_cfg) = build_hs_endpoints(&fx, seed);
      let out = drive_one_quinn_handshake(
        true,
        false,
        seed,
        base,
        CLIENT_ADDR,
        &mut c_ep,
        &mut s_ep,
        client_cfg,
        &mut tx_buf,
        &mut resp_buf,
      );
      acc ^= out.fingerprint;
      drop(out);
    }
    black_box(acc)
  }
}

pub fn handshake_metrics(engine: &'static str) -> crate::handshake_cost::HandshakeMetrics {
  hs_bench::handshake_metrics(engine)
}

pub fn handshake_count(iterations: usize) -> u64 {
  hs_bench::handshake_count(iterations)
}
