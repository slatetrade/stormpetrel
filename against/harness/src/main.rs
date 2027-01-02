//! `against` — benchmark harness driving `quinn-proto =0.11.19`,
//! `quinn-proto` `main`, `s2n-quic-core`, and `stormpetrel-proto` over the
//! deterministic in-memory `line` crate.

mod codec;
mod counting;
mod handshake_cost;
mod our_crypto;
#[cfg(test)]
mod our_end;
mod tls_fixture;

use std::hint::black_box;

use codec::{CodecEngine, CodecRow};

/// Structured metrics printed by `--metrics <engine> <row>`.
pub struct Metrics {
  pub family: &'static str,
  pub engine: &'static str,
  pub row: &'static str,
  pub client_tx_datagrams: u64,
  pub client_rx_datagrams: u64,
  pub server_tx_datagrams: u64,
  pub server_rx_datagrams: u64,
  pub line_sent: u64,
  pub line_lost: u64,
  pub line_delivered: u64,
  pub client_allocs_post_hs: u64,
  pub client_bytes_post_hs: u64,
  pub client_peak_bytes: usize,
  pub server_allocs_post_hs: u64,
  pub server_bytes_post_hs: u64,
  pub server_peak_bytes: usize,
  pub idle_per_conn_bytes: Option<usize>,
  pub sim_time_ns: u64,
  pub wall_time_ns: u64,
  pub ops: u64,
  pub fingerprint: u64,
}

impl Metrics {
  fn to_json(&self) -> String {
    let idle = match self.idle_per_conn_bytes {
      Some(v) => v.to_string(),
      None => "null".to_owned(),
    };
    format!(
      "{{\"family\":\"{}\",\"engine\":\"{}\",\"row\":\"{}\",\
       \"client_tx_datagrams\":{},\"client_rx_datagrams\":{},\
       \"server_tx_datagrams\":{},\"server_rx_datagrams\":{},\
       \"line_sent\":{},\"line_lost\":{},\"line_delivered\":{},\
       \"client_allocs_post_hs\":{},\"client_bytes_post_hs\":{},\"client_peak_bytes\":{},\
       \"server_allocs_post_hs\":{},\"server_bytes_post_hs\":{},\"server_peak_bytes\":{},\
       \"idle_per_conn_bytes\":{},\"sim_time_ns\":{},\"wall_time_ns\":{},\
       \"ops\":{},\"fingerprint\":{}}}",
      self.family,
      self.engine,
      self.row,
      self.client_tx_datagrams,
      self.client_rx_datagrams,
      self.server_tx_datagrams,
      self.server_rx_datagrams,
      self.line_sent,
      self.line_lost,
      self.line_delivered,
      self.client_allocs_post_hs,
      self.client_bytes_post_hs,
      self.client_peak_bytes,
      self.server_allocs_post_hs,
      self.server_bytes_post_hs,
      self.server_peak_bytes,
      idle,
      self.sim_time_ns,
      self.wall_time_ns,
      self.ops,
      self.fingerprint,
    )
  }
}

mod v011 {
  use quinn_v011 as qp;

  type CidArg<'a> = &'a qp::ConnectionId;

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

  #[cfg(test)]
  fn make_rustls_client_raw(cfg: std::sync::Arc<rustls::ClientConfig>) -> qp::ClientConfig {
    let q = qp::crypto::rustls::QuicClientConfig::try_from(cfg).expect("v011 rustls client config");
    qp::ClientConfig::new(std::sync::Arc::new(q))
  }

  fn make_rustls_server(fx: &crate::tls_fixture::TlsFixture) -> qp::ServerConfig {
    let q = qp::crypto::rustls::QuicServerConfig::try_from(fx.server_tls.clone())
      .expect("v011 rustls server config");
    qp::ServerConfig::new(std::sync::Arc::new(q), std::sync::Arc::new(PlainTokenKey))
  }

  include!("plain_crypto.rs");
  include!("driver_impl.rs");
  include!("quinn_hs_bench.rs");

  #[cfg(test)]
  const ENGINE_NAME: &str = "quinn_0_11_19";

  #[cfg(test)]
  mod meets {
    use super::*;
    include!("meets.rs");
    include!("meets/tests.rs");
  }
}

mod main_git {
  use quinn_main as qp;

  type CidArg<'a> = qp::ConnectionId;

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

  #[cfg(test)]
  fn make_rustls_client_raw(cfg: std::sync::Arc<rustls::ClientConfig>) -> qp::ClientConfig {
    let q = qp::crypto::rustls::QuicClientConfig::try_from(cfg).expect("main rustls client config");
    qp::ClientConfig::new(std::sync::Arc::new(q))
  }

  fn make_rustls_server(fx: &crate::tls_fixture::TlsFixture) -> qp::ServerConfig {
    let q = qp::crypto::rustls::QuicServerConfig::try_from(fx.server_tls.clone())
      .expect("main rustls server config");
    qp::ServerConfig::new(std::sync::Arc::new(q), std::sync::Arc::new(PlainTokenKey))
  }

  include!("plain_crypto.rs");
  include!("driver_impl.rs");
  include!("quinn_hs_bench.rs");

  #[cfg(test)]
  const ENGINE_NAME: &str = "quinn_main";

  #[cfg(test)]
  mod meets {
    use super::*;
    include!("meets.rs");
    include!("meets/tests.rs");
  }
}

const CONN_ROWS: &[&str] = &[
  "handshake",
  "bulk",
  "bulk_batched",
  "bulk_small_writes",
  "bulk_lossy",
  "bulk_reordered",
  "exchanges",
  "streams_1000",
  "datagrams",
  "datagrams_batched",
  "idle_1000",
  "handshake_rustls",
  "bulk_rustls",
];

const CODEC_ROWS: &[(&str, &[&str])] = &[
  (
    "quic_long_header",
    &[
      "stormpetrel",
      "s2n_quic_core",
      "quinn_0_11_19",
      "quinn_main",
    ],
  ),
  (
    "quic_short_header",
    &[
      "stormpetrel",
      "s2n_quic_core",
      "quinn_0_11_19",
      "quinn_main",
    ],
  ),
  (
    "quic_coalesced_3",
    &[
      "stormpetrel",
      "s2n_quic_core",
      "quinn_0_11_19",
      "quinn_main",
    ],
  ),
  ("quic_packet_read", &["stormpetrel", "s2n_quic_core"]),
  ("quic_packet_write", &["stormpetrel", "s2n_quic_core"]),
  (
    "quic_params_read",
    &[
      "stormpetrel",
      "s2n_quic_core",
      "quinn_0_11_19",
      "quinn_main",
    ],
  ),
  (
    "quic_params_write",
    &[
      "stormpetrel",
      "s2n_quic_core",
      "quinn_0_11_19",
      "quinn_main",
    ],
  ),
];

fn list_all() {
  for engine in ["quinn_0_11_19", "quinn_main"] {
    for row in CONN_ROWS {
      println!("conn {engine} {row}");
    }
  }
  for (row, engines) in CODEC_ROWS {
    for engine in *engines {
      println!("codec {engine} {row}");
    }
  }
}

fn main() {
  let args: Vec<String> = std::env::args().skip(1).collect();
  match args.as_slice() {
    [flag] if flag == "--list" => list_all(),
    [flag, engine, row] if flag == "--metrics" => {
      counting::enable();
      let metrics = if let Some(cr) = CodecRow::parse(row) {
        let ce =
          CodecEngine::parse(engine).unwrap_or_else(|| panic!("unknown codec engine: {engine}"));
        codec::run_metrics(ce, cr)
      } else {
        match engine.as_str() {
          "quinn_0_11_19" => {
            let r = v011::Row::parse(row).unwrap_or_else(|| panic!("unknown row: {row}"));
            v011::run("quinn_0_11_19", r)
          }
          "quinn_main" => {
            let r = main_git::Row::parse(row).unwrap_or_else(|| panic!("unknown row: {row}"));
            main_git::run("quinn_main", r)
          }
          _ => panic!("unknown engine: {engine}"),
        }
      };
      println!("{}", metrics.to_json());
    }
    [flag, engine, row, it_flag, n_str] if flag == "--count" && it_flag == "--iterations" => {
      let iterations: usize = n_str.parse().expect("positive integer --iterations");
      if let Some(cr) = CodecRow::parse(row) {
        let ce =
          CodecEngine::parse(engine).unwrap_or_else(|| panic!("unknown codec engine: {engine}"));
        codec::run_count(ce, cr, iterations);
      } else {
        for _ in 0..iterations {
          let m = match engine.as_str() {
            "quinn_0_11_19" => {
              let r = v011::Row::parse(row).unwrap_or_else(|| panic!("unknown row: {row}"));
              v011::run("quinn_0_11_19", r)
            }
            "quinn_main" => {
              let r = main_git::Row::parse(row).unwrap_or_else(|| panic!("unknown row: {row}"));
              main_git::run("quinn_main", r)
            }
            _ => panic!("unknown engine: {engine}"),
          };
          black_box(m.fingerprint);
        }
        println!("{engine} {row} {iterations}");
      }
    }
    [flag, engine] if flag == "--handshake-metrics" => {
      counting::enable();
      let metrics = match engine.as_str() {
        "stormpetrel" => handshake_cost::run_stormpetrel_metrics("stormpetrel", false),
        "stormpetrel_reserved" => {
          handshake_cost::run_stormpetrel_metrics("stormpetrel_reserved", true)
        }
        "quinn_0_11_19" => v011::handshake_metrics("quinn_0_11_19"),
        "quinn_main" => main_git::handshake_metrics("quinn_main"),
        _ => panic!("unknown handshake engine: {engine}"),
      };
      println!("{}", metrics.to_json());
    }
    [flag, engine, it_flag, n_str] if flag == "--handshake-count" && it_flag == "--iterations" => {
      let iterations: usize = n_str.parse().expect("positive integer --iterations");
      let fp = match engine.as_str() {
        "stormpetrel" => handshake_cost::run_stormpetrel_count(false, iterations),
        "stormpetrel_reserved" => handshake_cost::run_stormpetrel_count(true, iterations),
        "quinn_0_11_19" => v011::handshake_count(iterations),
        "quinn_main" => main_git::handshake_count(iterations),
        _ => panic!("unknown handshake engine: {engine}"),
      };
      black_box(fp);
      println!("{engine} handshake_cost {iterations}");
    }
    _ => {
      eprintln!(
        "usage: against --list | --metrics <engine> <row> | --count <engine> <row> --iterations <n> | --handshake-metrics <engine> | --handshake-count <engine> --iterations <n>"
      );
      std::process::exit(2);
    }
  }
}
