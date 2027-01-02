//! Standalone runner printing the ten-line x four-load baseline tables for
//! both `quinn-proto =0.11.19` and `quinn-proto` `main` over `line/`.

#[path = "../bulk.rs"]
mod bulk;
#[allow(dead_code)]
#[path = "../tls_fixture.rs"]
mod tls_fixture;

use std::{collections::BTreeMap, time::Instant};

use bulk::{ALL_LINES, ALL_LOADS, CellSummary, print_tables, run_cell};

mod v011 {
  use quinn_v011 as qp;

  fn new_endpoint(
    cfg: std::sync::Arc<qp::EndpointConfig>,
    server: Option<std::sync::Arc<qp::ServerConfig>>,
    allow_mtud: bool,
    seed: [u8; 32],
  ) -> qp::Endpoint {
    qp::Endpoint::new(cfg, server, allow_mtud, Some(seed))
  }

  fn make_rustls_client(fx: &crate::tls_fixture::TlsFixture) -> qp::ClientConfig {
    let q = qp::crypto::rustls::QuicClientConfig::try_from(fx.client_tls.clone())
      .expect("v011 rustls client config");
    qp::ClientConfig::new(std::sync::Arc::new(q))
  }

  fn make_rustls_server(fx: &crate::tls_fixture::TlsFixture) -> qp::ServerConfig {
    let q = qp::crypto::rustls::QuicServerConfig::try_from(fx.server_tls.clone())
      .expect("v011 rustls server config");
    qp::ServerConfig::new(std::sync::Arc::new(q), std::sync::Arc::new(PlainTokenKey))
  }

  include!("../quinn_end.rs");
}

mod main_git {
  use quinn_main as qp;

  fn new_endpoint(
    cfg: std::sync::Arc<qp::EndpointConfig>,
    server: Option<std::sync::Arc<qp::ServerConfig>>,
    allow_mtud: bool,
    _seed: [u8; 32],
  ) -> qp::Endpoint {
    qp::Endpoint::new(cfg, server, allow_mtud)
  }

  fn make_rustls_client(fx: &crate::tls_fixture::TlsFixture) -> qp::ClientConfig {
    let q = qp::crypto::rustls::QuicClientConfig::try_from(fx.client_tls.clone())
      .expect("main rustls client config");
    qp::ClientConfig::new(std::sync::Arc::new(q))
  }

  fn make_rustls_server(fx: &crate::tls_fixture::TlsFixture) -> qp::ServerConfig {
    let q = qp::crypto::rustls::QuicServerConfig::try_from(fx.server_tls.clone())
      .expect("main rustls server config");
    qp::ServerConfig::new(std::sync::Arc::new(q), std::sync::Arc::new(PlainTokenKey))
  }

  include!("../quinn_end.rs");
}

fn main() {
  let started = Instant::now();
  let mut results: BTreeMap<(&'static str, &'static str), (CellSummary, CellSummary)> =
    BTreeMap::new();

  for (load_idx, &load) in ALL_LOADS.iter().enumerate() {
    for (line_idx, spec) in ALL_LINES.iter().enumerate() {
      let base_seed = 0xba00_0000u64 + ((load_idx as u64) << 16) + ((line_idx as u64) << 8);
      let a = run_cell(spec, load, base_seed, v011::QuinnEnd::new_pair);
      let b = run_cell(spec, load, base_seed, main_git::QuinnEnd::new_pair);
      results.insert((load.name(), spec.name), (a, b));
    }
  }

  print_tables("quinn_0_11_19", "quinn_main", &results);
  let _ = std::io::Write::flush(&mut std::io::stdout());
  eprintln!(
    "\n[bad-lines] completed all {} lines x {} loads for both builds in {:.2}s",
    ALL_LINES.len(),
    ALL_LOADS.len(),
    started.elapsed().as_secs_f64()
  );
}

#[cfg(test)]
mod tests {
  use std::{cell::Cell, net::SocketAddr, rc::Rc, time::Duration};

  use super::{
    bulk::{
      ALL_LINES, ALL_LOADS, BulkEnd, EndConfig, EndStats, Load, OutDatagram, ReadOutcome,
      StreamDir, run_once,
    },
    main_git, v011,
  };

  fn line_by_name(name: &str) -> &'static super::bulk::BadLine {
    ALL_LINES
      .iter()
      .find(|l| l.name == name)
      .unwrap_or_else(|| panic!("unknown line {name}"))
  }

  /// Wrapper verifying that every virtual timestamp passed to an endpoint is
  /// monotonic, starts at zero, and matches the peer's clock on every joint
  /// transmit step (catching any end whose clock runs ahead of the line).
  struct ClockSpy<E> {
    inner: E,
    is_client: bool,
    started: bool,
    last_now: Duration,
    shared_step_now: Rc<Cell<Duration>>,
  }

  impl<E> ClockSpy<E> {
    fn new(inner: E, is_client: bool, shared_step_now: Rc<Cell<Duration>>) -> Self {
      Self {
        inner,
        is_client,
        started: false,
        last_now: Duration::ZERO,
        shared_step_now,
      }
    }

    fn record_now(&mut self, now: Duration) {
      if !self.started {
        assert_eq!(
          now,
          Duration::ZERO,
          "initial endpoint clock must start at zero, got {now:?}"
        );
        self.started = true;
      }
      assert!(
        now >= self.last_now,
        "endpoint clock moved backwards: {now:?} < {:?}",
        self.last_now
      );
      self.last_now = now;
    }
  }

  impl<E: BulkEnd> BulkEnd for ClockSpy<E> {
    fn on_datagram(&mut self, now: Duration, from: SocketAddr, ecn: u8, data: &[u8]) {
      self.record_now(now);
      self.inner.on_datagram(now, from, ecn, data);
    }

    fn poll_transmit(&mut self, now: Duration, scratch: &mut Vec<u8>) -> Option<OutDatagram> {
      self.record_now(now);
      if self.is_client {
        self.shared_step_now.set(now);
      } else {
        assert_eq!(
          now,
          self.shared_step_now.get(),
          "server clock {now:?} diverged from client clock {:?} on same step",
          self.shared_step_now.get()
        );
      }
      self.inner.poll_transmit(now, scratch)
    }

    fn deadline(&mut self) -> Option<Duration> {
      self.inner.deadline()
    }

    fn on_timeout(&mut self, now: Duration) {
      self.record_now(now);
      self.inner.on_timeout(now);
    }

    fn is_connected(&self) -> bool {
      self.inner.is_connected()
    }

    fn failed(&self) -> Option<&str> {
      self.inner.failed()
    }

    fn open_stream(&mut self, dir: StreamDir) -> Option<u64> {
      self.inner.open_stream(dir)
    }

    fn accept_stream(&mut self, dir: StreamDir) -> Option<u64> {
      self.inner.accept_stream(dir)
    }

    fn write_stream(&mut self, stream: u64, data: &[u8]) -> usize {
      self.inner.write_stream(stream, data)
    }

    fn finish_stream(&mut self, stream: u64) {
      self.inner.finish_stream(stream);
    }

    fn read_stream(&mut self, stream: u64, buf: &mut [u8]) -> ReadOutcome {
      self.inner.read_stream(stream, buf)
    }

    fn send_datagram(&mut self, data: &[u8]) -> bool {
      self.inner.send_datagram(data)
    }

    fn recv_datagram(&mut self) -> Option<Vec<u8>> {
      self.inner.recv_datagram()
    }

    fn stats(&self) -> EndStats {
      self.inner.stats()
    }

    fn rtt(&self) -> Option<Duration> {
      self.inner.rtt()
    }
  }

  #[test]
  fn wire_and_home_down_match_hand_bounds_and_repeat_identically() {
    let wire = line_by_name("wire");
    let home = line_by_name("home");

    for (name, make_pair) in [(
      "quinn_0_11_19",
      v011::QuinnEnd::new_pair as fn(EndConfig) -> (v011::QuinnEnd, v011::QuinnEnd),
    )] {
      let (c1, s1) = make_pair(EndConfig::new(0x101));
      let r1 = run_once(wire, Load::Down, 0x101, c1, s1);
      let (c2, s2) = make_pair(EndConfig::new(0x101));
      let r2 = run_once(wire, Load::Down, 0x101, c2, s2);
      assert_eq!(r1, r2, "{name} wire down must repeat identically");
      let wire_ms = r1.elapsed.as_secs_f64() * 1_000.0;
      assert!(
        (255.0..=285.0).contains(&wire_ms),
        "{name} wire down {wire_ms:.2} ms outside hand-reckoned band"
      );

      let (c3, s3) = make_pair(EndConfig::new(0x102));
      let h1 = run_once(home, Load::Down, 0x102, c3, s3);
      let (c4, s4) = make_pair(EndConfig::new(0x102));
      let h2 = run_once(home, Load::Down, 0x102, c4, s4);
      assert_eq!(h1, h2, "{name} home down must repeat identically");
      let home_ms = h1.elapsed.as_secs_f64() * 1_000.0;
      assert!(
        (320.0..=420.0).contains(&home_ms),
        "{name} home down {home_ms:.2} ms outside hand-reckoned band"
      );
    }

    let (c1, s1) = main_git::QuinnEnd::new_pair(EndConfig::new(0x101));
    let r1 = run_once(wire, Load::Down, 0x101, c1, s1);
    let (c2, s2) = main_git::QuinnEnd::new_pair(EndConfig::new(0x101));
    let r2 = run_once(wire, Load::Down, 0x101, c2, s2);
    assert_eq!(r1, r2, "quinn_main wire down must repeat identically");
    let wire_ms = r1.elapsed.as_secs_f64() * 1_000.0;
    assert!(
      (255.0..=285.0).contains(&wire_ms),
      "quinn_main wire down {wire_ms:.2} ms outside hand-reckoned band"
    );

    let (c3, s3) = main_git::QuinnEnd::new_pair(EndConfig::new(0x102));
    let h1 = run_once(home, Load::Down, 0x102, c3, s3);
    let (c4, s4) = main_git::QuinnEnd::new_pair(EndConfig::new(0x102));
    let h2 = run_once(home, Load::Down, 0x102, c4, s4);
    assert_eq!(h1, h2, "quinn_main home down must repeat identically");
    let home_ms = h1.elapsed.as_secs_f64() * 1_000.0;
    assert!(
      (320.0..=420.0).contains(&home_ms),
      "quinn_main home down {home_ms:.2} ms outside hand-reckoned band"
    );
  }

  #[test]
  fn random_line_repeats_identically_across_all_four_loads() {
    let mobile = line_by_name("mobile");
    for &load in ALL_LOADS {
      let seed = 0x2000 + load as u64;
      let (c1, s1) = main_git::QuinnEnd::new_pair(EndConfig::new(seed));
      let r1 = run_once(mobile, load, seed, c1, s1);
      let (c2, s2) = main_git::QuinnEnd::new_pair(EndConfig::new(seed));
      let r2 = run_once(mobile, load, seed, c2, s2);
      assert_eq!(
        r1,
        r2,
        "quinn_main mobile {} must repeat identically",
        load.name()
      );
      if load == Load::Many {
        assert!(r1.many_p50.unwrap() <= r1.many_max.unwrap());
        assert_eq!(r1.many_max.unwrap(), r1.elapsed);
      }
      if load == Load::Beside {
        assert!(r1.dgrams_sent > 0);
        assert!(r1.dgrams_received > 0);
        assert!(r1.dgram_lat_p50.unwrap() >= mobile.one_way_min);
        assert!(r1.dgram_lat_p99.unwrap() >= r1.dgram_lat_p50.unwrap());
      }
    }
  }

  #[test]
  fn clock_alignment_keeps_both_ends_locked_to_line_clock() {
    let home = line_by_name("home");
    let seed = 0x3001;
    let shared = Rc::new(Cell::new(Duration::ZERO));
    let (c, s) = main_git::QuinnEnd::new_pair(EndConfig::new(seed));
    let res = run_once(
      home,
      Load::Beside,
      seed,
      ClockSpy::new(c, true, shared.clone()),
      ClockSpy::new(s, false, shared),
    );

    // On clean `home` (20 ms propagation RTT, 1 BDP buffer), neither endpoint
    // should perceive an RTT below the physical 20 ms round trip, nor wildly
    // inflated by clock drift.
    let c_rtt = res.client_rtt.expect("client rtt");
    let s_rtt = res.server_rtt.expect("server rtt");
    assert!(
      c_rtt >= home.rtt() && c_rtt <= Duration::from_millis(80),
      "unexpected client rtt {c_rtt:?} on home"
    );
    assert!(
      s_rtt >= home.rtt() && s_rtt <= Duration::from_millis(80),
      "unexpected server rtt {s_rtt:?} on home"
    );
    assert!(res.dgrams_received > 0);
    assert!(
      res.dgram_lat_p50.unwrap() >= home.one_way_min,
      "datagram p50 {:?} below physical one-way delay {:?}",
      res.dgram_lat_p50,
      home.one_way_min
    );
    assert!(res.dgram_lat_p99.unwrap() >= res.dgram_lat_p50.unwrap());
  }

  #[test]
  fn space_100_seeds_quinn_main_measurement() {
    let line_idx = ALL_LINES
      .iter()
      .position(|l| l.name == "space")
      .expect("space line");
    let spec = &ALL_LINES[line_idx];
    let base_seed = 0xba00_0000u64 + ((line_idx as u64) << 8);
    let started = std::time::Instant::now();
    let mut runs = Vec::with_capacity(100);
    for i in 0..100u64 {
      let seed = base_seed.wrapping_add(i);
      let (client, server) = main_git::QuinnEnd::new_pair(EndConfig::new(seed));
      runs.push(run_once(spec, Load::Down, seed, client, server));
    }
    let mut ms: Vec<f64> = runs
      .iter()
      .map(|r| r.elapsed.as_secs_f64() * 1_000.0)
      .collect();
    ms.sort_by(|a, b| a.total_cmp(b));
    let med = (ms[49] + ms[50]) / 2.0;
    let p25 = (ms[24] + ms[25]) / 2.0;
    let p75 = (ms[74] + ms[75]) / 2.0;
    let iqr = p75 - p25;
    let ci_lo = ms[39];
    let ci_hi = ms[60];
    let min = ms[0];
    let max = ms[99];
    let mut s_lost: Vec<u64> = runs.iter().map(|r| r.server_stats.lost_packets).collect();
    s_lost.sort_unstable();
    let med_s_lost = (s_lost[49] + s_lost[50]) / 2;
    let mut l_lost: Vec<u64> = runs.iter().map(|r| r.line_lost).collect();
    l_lost.sort_unstable();
    let med_l_lost = (l_lost[49] + l_lost[50]) / 2;
    let mut s_dgrams: Vec<u64> = runs.iter().map(|r| r.server_stats.tx_datagrams).collect();
    s_dgrams.sort_unstable();
    let med_s_dgrams = (s_dgrams[49] + s_dgrams[50]) / 2;
    let mut c_dgrams: Vec<u64> = runs.iter().map(|r| r.client_stats.tx_datagrams).collect();
    c_dgrams.sort_unstable();
    let med_c_dgrams = (c_dgrams[49] + c_dgrams[50]) / 2;
    let line = format!(
      "SPACE_100_QUINN_MAIN: n=100 med={med:.2}ms p25={p25:.2}ms p75={p75:.2}ms iqr={iqr:.2}ms ci95=[{ci_lo:.2},{ci_hi:.2}]ms min={min:.2}ms max={max:.2}ms s_lost={med_s_lost} line_lost={med_l_lost} c_dgrams={med_c_dgrams} s_dgrams={med_s_dgrams} wall={:.2}s",
      started.elapsed().as_secs_f64()
    );
    eprintln!("{line}");
    panic!("MEASUREMENT_OUTPUT: {line}");
  }
}
