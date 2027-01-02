//! Deterministic simulation test suite for the QUIC handshake (`vopr`).

use std::time::Duration;

use stormpetrel_proto::Reason;
use vopr::{EndpointOutcome, Scenario, Simulator, SpecialFault};

#[test]
fn ten_thousand_fixed_seeds() {
  const TOTAL_SEEDS: u64 = 10_000;
  let mut confirmed_both = 0u64;
  let mut closed_runs = 0u64;
  let mut retry_confirmed = 0u64;
  let mut vn_closed = 0u64;
  let mut reset_closed = 0u64;
  let mut silent_timeout = 0u64;

  for seed in 0..TOTAL_SEEDS {
    let scenario = Scenario::from_seed(seed);
    let report = Simulator::new(seed, scenario.clone())
      .run()
      .unwrap_or_else(|e| panic!("seed {seed} failed: {e}"));

    if report.client_outcome() == EndpointOutcome::Confirmed
      && report.server_outcome() == EndpointOutcome::Confirmed
    {
      confirmed_both += 1;
      if scenario.special() == SpecialFault::GenuineRetry {
        retry_confirmed += 1;
      }
    } else {
      closed_runs += 1;
      if scenario.special() == SpecialFault::VersionNegotiation {
        assert_eq!(
          report.client_outcome(),
          EndpointOutcome::Closed(Reason::NoVersion),
          "seed {seed}: expected NoVersion"
        );
        vn_closed += 1;
      } else if scenario.special() == SpecialFault::StatelessReset
        && report.client_outcome() == EndpointOutcome::Closed(Reason::Reset)
      {
        reset_closed += 1;
      } else if scenario.special() == SpecialFault::SilentServer {
        assert_eq!(
          report.client_outcome(),
          EndpointOutcome::Closed(Reason::HandshakeTimeout),
          "seed {seed}: expected HandshakeTimeout on silent server"
        );
        silent_timeout += 1;
      }
    }

    // Verify cross-run determinism (identical digests, outcomes, and line fingerprint).
    if seed % 10 == 0 {
      let replay = Simulator::new(seed, scenario)
        .run()
        .unwrap_or_else(|e| panic!("seed {seed} replay failed: {e}"));
      assert_eq!(
        report, replay,
        "seed {seed}: second run produced different digests or outcomes"
      );
    }
  }

  assert!(confirmed_both > 7_500, "confirmed_both={confirmed_both}");
  assert!(closed_runs > 500, "closed_runs={closed_runs}");
  assert!(retry_confirmed > 300, "retry_confirmed={retry_confirmed}");
  assert!(vn_closed > 150, "vn_closed={vn_closed}");
  assert!(reset_closed > 100, "reset_closed={reset_closed}");
  assert!(silent_timeout > 150, "silent_timeout={silent_timeout}");
}

#[test]
fn thirty_thousand_lossy_handshakes() {
  const TOTAL_RUNS: u64 = 30_000;
  const FOUR_SECONDS: Duration = Duration::from_secs(4);
  let mut under_4s = 0u64;
  let mut max_elapsed = Duration::ZERO;
  let mut total_ms = 0u128;

  for idx in 0..TOTAL_RUNS {
    let seed = 0x1000_0000u64.wrapping_add(idx);
    let scenario = Scenario::loss_model(seed);
    let report = Simulator::new(seed, scenario)
      .run()
      .unwrap_or_else(|e| panic!("loss-model run {idx} (seed {seed}) failed: {e}"));

    assert_eq!(
      report.client_outcome(),
      EndpointOutcome::Confirmed,
      "loss-model run {idx} hung or closed on client"
    );
    assert_eq!(
      report.server_outcome(),
      EndpointOutcome::Confirmed,
      "loss-model run {idx} hung or closed on server"
    );
    let elapsed = report.elapsed();
    if elapsed < FOUR_SECONDS {
      under_4s += 1;
    }
    if elapsed > max_elapsed {
      max_elapsed = elapsed;
    }
    total_ms += elapsed.as_millis();
  }

  let required = (TOTAL_RUNS * 99) / 100;
  let mean_ms = total_ms / u128::from(TOTAL_RUNS);
  assert!(
    under_4s >= required,
    "expected at least {required}/{TOTAL_RUNS} (99%) handshakes below 4 s, got {under_4s} (mean={mean_ms}ms, max={max_elapsed:?})"
  );
}
