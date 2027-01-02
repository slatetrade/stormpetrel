//! Deterministic simulation harness (`vopr`) for `stormpetrel-proto`.
//!
//! Runs client and server [`Connection`] instances over [`Plain`] keys and
//! [`Line`] with a scripted TLS handshake, bounded early-packet buffers,
//! deterministic fault injection (packet loss, reordering, duplication,
//! single-bit corruption, ECN marking, standing/jumping virtual clocks,
//! silent peers, forged and genuine Retry, Version Negotiation, and stateless
//! resets), and per-step invariant and digest verification.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::{
  alloc::{Allocator, Global},
  collections::VecDeque,
  net::{IpAddr, Ipv4Addr, SocketAddr},
  time::Duration,
};

use line::{Line, Plan, Reorder};
use stormpetrel_proto::{
  Accepted, Arrival, Client, Config, Connection, ConnectionId, Crypto, EarlyData, EcnCodepoint,
  EndpointRole, Event, Handled, Lent, Level, PacketType, Path, Reason, RetryHeader, Server,
  TAG_LEN, Target, Time, VERSION_1, VersionNegotiationHeader,
  keys::plain::{Plain, PlainPacket},
  packet::decode_packet,
};

const BASE_TIME_NS: u64 = 1_000_000_000;
const WALL_DATE_SECS: u64 = 1_700_000_000;
const CLIENT_KEPT_CAP: usize = 4;
const SERVER_KEPT_CAP: usize = 16;
const MAX_STEPS: u64 = 20_000;
const TX_BUF_LEN: usize = 1_500;

/// Terminal state observed for one simulated endpoint.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum EndpointOutcome {
  /// The endpoint confirmed the handshake and remained open.
  Confirmed,
  /// The endpoint ended with the given reason (announced once via `Event::Closed`).
  Closed(Reason),
}

/// Fault scenario injected during Phase 1 of a simulation run.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum SpecialFault {
  /// Standard handshake under network/clock faults; must confirm in Phase 2.
  None,
  /// Server performs a genuine Retry exchange before accepting; must confirm.
  GenuineRetry,
  /// Peer stops responding completely until `handshake_most` expires.
  SilentServer,
  /// Client receives a valid Version Negotiation offering only an unknown version.
  VersionNegotiation,
  /// Client receives a genuine stateless reset after learning the server's token.
  StatelessReset,
  /// Client initiates an application close mid-handshake.
  ClientClose,
  /// Server reports a fatal TLS alert mid-handshake.
  ServerAlert,
}

/// Configuration for one deterministic simulation run.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Scenario {
  delay_min: Duration,
  delay_max: Duration,
  loss_per_mille: u16,
  copies_per_mille: u16,
  flipped_bits_per_mille: u16,
  ecn_marks_per_mille: u16,
  reorder: Option<Reorder>,
  clock_faults: bool,
  forged_packets: bool,
  special: SpecialFault,
  client_hello_len: usize,
  server_init_len: usize,
  server_hs_len: usize,
  client_fin_len: usize,
  fault_window: Duration,
  handshake_most: Duration,
  idle: Duration,
}

impl Scenario {
  /// Generates a diverse fault-injection scenario deterministically from `seed`.
  pub fn from_seed(seed: u64) -> Self {
    let mut rng = SplitMix64::new(seed ^ 0x517c_c1b7_2722_0a95);
    let special = match rng.range_u64(100) {
      0..=5 => SpecialFault::GenuineRetry,
      6..=8 => SpecialFault::SilentServer,
      9..=11 => SpecialFault::VersionNegotiation,
      12..=14 => SpecialFault::StatelessReset,
      15..=16 => SpecialFault::ClientClose,
      17..=18 => SpecialFault::ServerAlert,
      _ => SpecialFault::None,
    };

    let delay_min_ms = 5 + rng.range_u64(55);
    let jitter_ms = rng.range_u64(30);
    let loss_per_mille = match rng.range_u64(5) {
      0 => 0,
      _ => rng.range_u64(250) as u16,
    };
    let copies_per_mille = if rng.range_u64(3) == 0 {
      rng.range_u64(120) as u16
    } else {
      0
    };
    let flipped_bits_per_mille = if rng.range_u64(3) == 0 {
      rng.range_u64(60) as u16
    } else {
      0
    };
    let ecn_marks_per_mille = if rng.range_u64(3) == 0 {
      rng.range_u64(200) as u16
    } else {
      0
    };
    let reorder = if rng.range_u64(2) == 0 {
      Some(Reorder::new(
        2 + rng.range_u64(5),
        1 + rng.range_u64(3) as usize,
      ))
    } else {
      None
    };
    let client_hello_len = 300 + rng.range_u64(1_501) as usize;
    let server_init_len = 96 + rng.range_u64(205) as usize;
    let server_hs_len = 800 + rng.range_u64(5_201) as usize;
    let client_fin_len = 48 + rng.range_u64(129) as usize;
    let fault_window_ms = 400 + rng.range_u64(1_600);
    let handshake_most = match special {
      SpecialFault::SilentServer
      | SpecialFault::VersionNegotiation
      | SpecialFault::StatelessReset
      | SpecialFault::ClientClose
      | SpecialFault::ServerAlert => Duration::from_secs(4),
      SpecialFault::None | SpecialFault::GenuineRetry => Duration::from_secs(20),
    };

    Self {
      delay_min: Duration::from_millis(delay_min_ms),
      delay_max: Duration::from_millis(delay_min_ms + jitter_ms),
      loss_per_mille,
      copies_per_mille,
      flipped_bits_per_mille,
      ecn_marks_per_mille,
      reorder,
      clock_faults: rng.range_u64(2) == 0,
      forged_packets: rng.range_u64(2) == 0,
      special,
      client_hello_len,
      server_init_len,
      server_hs_len,
      client_fin_len,
      fault_window: Duration::from_millis(fault_window_ms),
      handshake_most,
      idle: Duration::from_secs(10),
    }
  }

  /// Generates a lossy-network handshake scenario (2% to 30% packet loss for
  /// a burst window then clean, realistic flight lengths, no fatal faults) from
  /// `seed`.
  pub fn loss_model(seed: u64) -> Self {
    const LOSS_LEVELS: [u16; 5] = [20, 50, 100, 200, 300];
    const OWD_MS: [u64; 4] = [1, 10, 50, 100];
    const JIT_MS: [u64; 3] = [0, 0, 2];
    const FAULT_WINDOW_MS: [u64; 3] = [200, 500, 1_500];

    let mut rng = SplitMix64::new(seed ^ 0xa076_1d64_78bd_642f);
    let delay_ms = OWD_MS[rng.range_u64(OWD_MS.len() as u64) as usize];
    let jitter_ms = JIT_MS[rng.range_u64(JIT_MS.len() as u64) as usize];
    let loss_per_mille = LOSS_LEVELS[rng.range_u64(LOSS_LEVELS.len() as u64) as usize];
    let fault_window_ms = FAULT_WINDOW_MS[rng.range_u64(FAULT_WINDOW_MS.len() as u64) as usize];
    let client_hello_len = 300 + rng.range_u64(1_501) as usize;
    let server_init_len = 120 + rng.range_u64(1_281) as usize;
    let server_hs_len = 800 + rng.range_u64(5_201) as usize;
    let client_fin_len = 48 + rng.range_u64(1_753) as usize;

    Self {
      delay_min: Duration::from_millis(delay_ms),
      delay_max: Duration::from_millis(delay_ms + jitter_ms),
      loss_per_mille,
      copies_per_mille: 0,
      flipped_bits_per_mille: 0,
      ecn_marks_per_mille: 0,
      reorder: None,
      clock_faults: false,
      forged_packets: false,
      special: SpecialFault::None,
      client_hello_len,
      server_init_len,
      server_hs_len,
      client_fin_len,
      fault_window: Duration::from_millis(fault_window_ms),
      handshake_most: Duration::from_secs(30),
      idle: Duration::from_secs(30),
    }
  }

  /// Returns the configured special fault for this scenario.
  #[inline]
  pub const fn special(&self) -> SpecialFault {
    self.special
  }

  /// Returns the Phase 1 packet loss rate in parts per thousand.
  #[inline]
  pub const fn loss_per_mille(&self) -> u16 {
    self.loss_per_mille
  }

  fn faulty_plan(&self) -> Plan {
    Plan::new()
      .with_delay(self.delay_min..self.delay_max)
      .with_loss(self.loss_per_mille)
      .with_copies(self.copies_per_mille)
      .with_flipped_bits(self.flipped_bits_per_mille)
      .with_ecn_marks(self.ecn_marks_per_mille)
      .with_reorder(self.reorder)
  }

  fn clean_plan(&self) -> Plan {
    Plan::new().with_delay(self.delay_min..self.delay_min)
  }
}

/// Deterministic summary produced by [`Simulator::run`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct RunReport {
  client_outcome: EndpointOutcome,
  server_outcome: EndpointOutcome,
  client_digest: u64,
  server_digest: u64,
  client_marks: u128,
  server_marks: u128,
  line_fingerprint: u64,
  elapsed: Duration,
  steps: u64,
}

impl RunReport {
  /// Final outcome observed on the client.
  #[inline]
  pub const fn client_outcome(&self) -> EndpointOutcome {
    self.client_outcome
  }

  /// Final outcome observed on the server.
  #[inline]
  pub const fn server_outcome(&self) -> EndpointOutcome {
    self.server_outcome
  }

  /// Final deterministic digest of the client connection state.
  #[inline]
  pub const fn client_digest(&self) -> u64 {
    self.client_digest
  }

  /// Final deterministic digest of the server connection state (0 if server was never accepted).
  #[inline]
  pub const fn server_digest(&self) -> u64 {
    self.server_digest
  }

  /// Accumulated simulation mark bitmask from the client connection.
  #[inline]
  pub const fn client_marks(&self) -> u128 {
    self.client_marks
  }

  /// Accumulated simulation mark bitmask from the server connection.
  #[inline]
  pub const fn server_marks(&self) -> u128 {
    self.server_marks
  }

  /// Deterministic network delivery fingerprint from `line::Line`.
  #[inline]
  pub const fn line_fingerprint(&self) -> u64 {
    self.line_fingerprint
  }

  /// Virtual duration elapsed until both ends settled.
  #[inline]
  pub const fn elapsed(&self) -> Duration {
    self.elapsed
  }

  /// Number of simulation steps executed.
  #[inline]
  pub const fn steps(&self) -> u64 {
    self.steps
  }
}

/// Deterministic handshake simulator generic over the allocator `A`.
pub struct Simulator<A: Allocator + Clone = Global> {
  seed: u64,
  scenario: Scenario,
  alloc: A,
}

impl Simulator<Global> {
  /// Creates a new simulator using the global allocator.
  pub const fn new(seed: u64, scenario: Scenario) -> Self {
    Self::new_in(seed, scenario, Global)
  }
}

impl<A: Allocator + Clone> Simulator<A> {
  /// Creates a new simulator backed by `alloc`.
  pub const fn new_in(seed: u64, scenario: Scenario, alloc: A) -> Self {
    Self {
      seed,
      scenario,
      alloc,
    }
  }

  /// Executes Phase 1 (faulty) followed by Phase 2 (clean) until both endpoints
  /// confirm or close, verifying `check()`, strict post-poll deadline progress,
  /// and single-announcement `Closed` invariants after every step.
  pub fn run(self) -> Result<RunReport, String> {
    let mut rng = SplitMix64::new(self.seed ^ 0x9e37_79b9_7f4a_7c15);
    let client_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 42_000);
    let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 443);
    let c_path = Path::new(client_addr, server_addr);
    let s_path = Path::new(server_addr, client_addr);

    let client_id = make_cid(rng.next_u64(), 8);
    let first_id = make_cid(rng.next_u64(), 8);
    let server_id = make_cid(rng.next_u64(), 8);
    let retry_id = make_cid(rng.next_u64(), 8);
    let retry_token = b"vopr-retry-token-v1";

    let hs_secret = rng.next_u64();
    let data_secret = rng.next_u64();
    let c_crypto = Plain::new(rng.next_u64());
    let s_crypto = Plain::new(rng.next_u64());

    let c_cfg = Config::for_client()
      .with_handshake_most(self.scenario.handshake_most)
      .with_idle(self.scenario.idle);
    let s_cfg = Config::for_server()
      .with_handshake_most(self.scenario.handshake_most)
      .with_idle(self.scenario.idle);

    let t0 = to_time(Duration::ZERO);
    let target = Target::new(client_id, first_id, c_path, &[]).ok_or("invalid Target")?;
    let mut client = Connection::<Client, Plain, Vec<u8>, A>::connect_in(
      t0,
      &c_cfg,
      c_crypto,
      target,
      self.alloc.clone(),
    )
    .map_err(|_| "client connect_in NoMemory".to_string())?;

    let mut server: Option<Connection<Server, Plain, Vec<u8>, A>> = None;

    let mut c_params_buf = [0u8; 256];
    let c_params_len = client
      .local_parameters(rng.next_u64(), &mut c_params_buf)
      .ok_or("client local_parameters failed")?;
    let c_params = c_params_buf[..c_params_len].to_vec();

    let mut s_params: Vec<u8> = Vec::new();

    let mut line = Line::new(self.seed);
    line.set_plan(self.scenario.faulty_plan());
    let mut in_clean_phase = false;

    // Scripted TLS progress counters.
    let mut c_init_rx = 0usize;
    let mut c_hs_rx = 0usize;
    let mut c_hs_installed = false;
    let mut c_complete = false;
    let mut c_next_pkt_key: Option<PlainPacket> = None;

    let mut s_init_rx = 0usize;
    let mut s_hs_rx = 0usize;
    let mut s_hs_installed = false;
    let mut s_complete = false;
    let mut s_next_pkt_key: Option<PlainPacket> = None;

    let mut c_kept: VecDeque<(Arrival, Vec<u8>)> = VecDeque::new();
    let mut s_kept: VecDeque<(Arrival, Vec<u8>)> = VecDeque::new();

    let mut c_confirmed = false;
    let mut s_confirmed = false;
    let mut c_closed: Option<Reason> = None;
    let mut s_closed: Option<Reason> = None;

    let mut injected_mid_forged = false;
    let mut injected_special = false;

    // Client begins handshake by queueing ClientHello.
    client
      .write_crypto(Level::Initial, vec![0x11; self.scenario.client_hello_len])
      .map_err(|(_, e)| format!("client write_crypto Initial failed: {e:?}"))?;

    // Inject initial forged Retry / VN / reset before client receives anything.
    if self.scenario.forged_packets {
      let mut bad_retry = build_retry(&s_crypto, &first_id, client_id, retry_id, b"forged");
      if let Some(last) = bad_retry.last_mut() {
        *last ^= 0xff;
      }
      line.send(server_addr, client_addr, 0, None, &bad_retry);

      // Two forged VNs: one listing VERSION_1 twice (so a single wire bit-flip
      // cannot erase our version and turn it into a valid NoVersion), and one
      // carrying a mismatched SCID.
      let mut bad_vn = [0u8; 128];
      if let Ok(vn_len) = VersionNegotiationHeader::new(
        client_id.as_bytes(),
        first_id.as_bytes(),
        &[VERSION_1, VERSION_1, 0x1a2a_3a4a],
      )
      .encode(&mut bad_vn)
      {
        line.send(server_addr, client_addr, 0, None, &bad_vn[..vn_len]);
      }
      if let Ok(vn_len) =
        VersionNegotiationHeader::new(client_id.as_bytes(), server_id.as_bytes(), &[0x1a2a_3a4a])
          .encode(&mut bad_vn)
      {
        line.send(server_addr, client_addr, 0, None, &bad_vn[..vn_len]);
      }

      let forged_reset = build_stateless_reset(rng.next_u64(), [0xde; 16]);
      line.send(server_addr, client_addr, 0, None, &forged_reset);
    }

    if self.scenario.special == SpecialFault::VersionNegotiation {
      injected_special = true;
      let mut vn = [0u8; 128];
      let vn_len = VersionNegotiationHeader::new(
        client_id.as_bytes(),
        first_id.as_bytes(),
        &[0x1a2a_3a4a, 0x2b3b_4b5b],
      )
      .encode(&mut vn)
      .map_err(|e| format!("vn encode: {e:?}"))?;
      // Deliver cleanly to client before anything opens.
      let mut vn_slice = vn[..vn_len].to_vec();
      let _ = client.handle_datagram(
        Arrival::new(t0, c_path, EcnCodepoint::NotEct),
        &mut vn_slice,
        |_| 0,
      );
      drain_client_events(
        &mut client,
        &mut c_confirmed,
        &mut c_closed,
        &mut c_kept,
        &mut c_next_pkt_key,
      )?;
      client
        .check()
        .map_err(|b| format!("client check after VN: {b}"))?;
    }

    // Initial transmit from client at t0.
    let mut tx_buf = [0u8; TX_BUF_LEN];
    flush_client(
      &mut client,
      t0,
      &mut rng,
      &mut line,
      &mut tx_buf,
      &mut c_confirmed,
      &mut c_closed,
      &mut c_kept,
      &mut c_next_pkt_key,
    )?;

    let mut steps = 0u64;
    while steps < MAX_STEPS {
      steps = steps.saturating_add(1);

      let c_done = c_confirmed || (client.is_over() && c_closed.is_some());
      let s_done = self.scenario.special == SpecialFault::SilentServer
        || match server.as_ref() {
          Some(srv) => s_confirmed || (srv.is_over() && s_closed.is_some()),
          None => c_closed.is_some(),
        };
      if c_done && s_done {
        break;
      }

      if !in_clean_phase && line.now() >= self.scenario.fault_window {
        in_clean_phase = true;
        line.set_plan(self.scenario.clean_plan());
      }

      // Compute next virtual timestamp from line arrival + active deadlines.
      let mut next_dur = line.next();
      if let Some(dl) = client.deadline() {
        let d = from_time(dl);
        next_dur = Some(match next_dur {
          Some(cur) => cur.min(d),
          None => d,
        });
      }
      if self.scenario.special != SpecialFault::SilentServer
        && let Some(srv) = server.as_ref()
        && let Some(dl) = srv.deadline()
      {
        let d = from_time(dl);
        next_dur = Some(match next_dur {
          Some(cur) => cur.min(d),
          None => d,
        });
      }

      let Some(mut target_dur) = next_dur else {
        break;
      };
      if !in_clean_phase && self.scenario.clock_faults {
        match rng.range_u64(16) {
          0 => {
            // Standing clock: re-poll at current timestamp before advancing.
            target_dur = line.now();
          }
          1 => {
            // Jumping clock: leap ahead by 20..=150 ms.
            target_dur = target_dur.saturating_add(Duration::from_millis(20 + rng.range_u64(131)));
          }
          _ => {}
        }
      }

      let arrivals = line.advance(target_dur);
      let now = to_time(line.now());

      // Deliver every arriving datagram.
      for arr in arrivals {
        let to = arr.to();
        let ecn = bits_to_ecn(arr.ecn());
        let mut data = arr.into_data();

        if to == client_addr {
          let arrival = Arrival::new(now, c_path, ecn);
          let handled = client.handle_datagram(arrival, &mut data, |lent| {
            if let Lent::Crypto(cp) = lent {
              match cp.level() {
                Level::Initial => c_init_rx = c_init_rx.saturating_add(cp.octets().len()),
                Level::Handshake => c_hs_rx = c_hs_rx.saturating_add(cp.octets().len()),
                Level::Data => {}
              }
            }
            0
          });
          if let Handled::Rest(off) = handled
            && c_kept.len() < CLIENT_KEPT_CAP
            && let Some(tail) = data.get(off..)
          {
            c_kept.push_back((arrival, tail.to_vec()));
          }

          if c_init_rx >= self.scenario.server_init_len && !c_hs_installed && !client.is_over() {
            c_hs_installed = true;
            let (hh, hp) = c_crypto.keys(PacketType::Handshake, EndpointRole::Client, hs_secret);
            client.install_handshake(hh, hp);
            replay_kept(&mut client, now, &mut c_kept, &mut c_init_rx, &mut c_hs_rx);
          }

          if c_hs_rx >= self.scenario.server_hs_len && !c_complete && !client.is_over() {
            c_complete = true;
            client.peer_parameters(now, &s_params, EarlyData::NotSent);
            let (dh, dp) = c_crypto.keys(PacketType::OneRtt, EndpointRole::Client, data_secret);
            let dp_next = dp.next_generation();
            c_next_pkt_key = Some(dp_next);
            client.install_data(dh, dp, dp_next, rng.next_u64());
            let _ = client.write_crypto(Level::Handshake, vec![0x44; self.scenario.client_fin_len]);
            client.handshake_complete(now);
            replay_kept(&mut client, now, &mut c_kept, &mut c_init_rx, &mut c_hs_rx);

            if !injected_special && self.scenario.special == SpecialFault::StatelessReset {
              injected_special = true;
              let tok = *s_crypto.reset_token(&server_id).octets();
              let reset_pkt = build_stateless_reset(rng.next_u64(), tok);
              line.send(server_addr, client_addr, 0, None, &reset_pkt);
            } else if !injected_special && self.scenario.special == SpecialFault::ClientClose {
              injected_special = true;
              let _ = client.close(now, 7, b"vopr-client-close".to_vec());
            }
          }

          drain_client_events(
            &mut client,
            &mut c_confirmed,
            &mut c_closed,
            &mut c_kept,
            &mut c_next_pkt_key,
          )?;
          client
            .check()
            .map_err(|b| format!("seed {}: client check after rx: {b}", self.seed))?;
        } else if to == server_addr {
          if self.scenario.special == SpecialFault::SilentServer {
            continue;
          }

          if server.is_none() {
            let accepted = if self.scenario.special == SpecialFault::GenuineRetry {
              // GenuineRetry mode: send Retry to token-less Initial; accept once token arrives.
              let has_valid_token = match decode_packet(&data, 8) {
                Ok((_, stormpetrel_proto::ProtectedPacket::Initial(init))) => {
                  init.token() == retry_token
                }
                _ => false,
              };
              if !has_valid_token {
                let retry_pkt = build_retry(&s_crypto, &first_id, client_id, retry_id, retry_token);
                line.send(server_addr, client_addr, 0, None, &retry_pkt);
                continue;
              }
              Accepted::new(s_path, first_id, client_id, now, WALL_DATE_SECS).with_retry(retry_id)
            } else {
              Accepted::new(s_path, first_id, client_id, now, WALL_DATE_SECS)
            };
            let srv = Connection::<Server, Plain, Vec<u8>, A>::accept_in(
              &s_cfg,
              s_crypto,
              accepted,
              server_id,
              self.alloc.clone(),
            )
            .map_err(|_| "server accept_in NoMemory".to_string())?;
            s_params = encode_local_params(&srv, rng.next_u64())?;
            server = Some(srv);
          }

          let mut drop_not_opened_server = false;
          if let Some(srv) = server.as_mut() {
            let arrival = Arrival::new(now, s_path, ecn);
            let handled = srv.handle_datagram(arrival, &mut data, |lent| {
              if let Lent::Crypto(cp) = lent {
                match cp.level() {
                  Level::Initial => s_init_rx = s_init_rx.saturating_add(cp.octets().len()),
                  Level::Handshake => s_hs_rx = s_hs_rx.saturating_add(cp.octets().len()),
                  Level::Data => {}
                }
              }
              0
            });
            if let Handled::Rest(off) = handled
              && s_kept.len() < SERVER_KEPT_CAP
              && let Some(tail) = data.get(off..)
            {
              s_kept.push_back((arrival, tail.to_vec()));
            }

            if s_init_rx >= self.scenario.client_hello_len && !s_hs_installed && !srv.is_over() {
              s_hs_installed = true;
              srv.peer_parameters(now, &c_params, EarlyData::NotSent);
              if !injected_special && self.scenario.special == SpecialFault::ServerAlert {
                injected_special = true;
                srv.fail(now, 0x2a);
              } else {
                let _ = srv.write_crypto(Level::Initial, vec![0x22; self.scenario.server_init_len]);
                let (hh, hp) =
                  s_crypto.keys(PacketType::Handshake, EndpointRole::Server, hs_secret);
                srv.install_handshake(hh, hp);
                let _ = srv.write_crypto(Level::Handshake, vec![0x33; self.scenario.server_hs_len]);
                replay_kept(srv, now, &mut s_kept, &mut s_init_rx, &mut s_hs_rx);
              }
            }

            if s_hs_rx >= self.scenario.client_fin_len && !s_complete && !srv.is_over() {
              s_complete = true;
              let (dh, dp) = s_crypto.keys(PacketType::OneRtt, EndpointRole::Server, data_secret);
              let dp_next = dp.next_generation();
              s_next_pkt_key = Some(dp_next);
              srv.install_data(dh, dp, dp_next, rng.next_u64());
              srv.handshake_complete(now);
              replay_kept(srv, now, &mut s_kept, &mut s_init_rx, &mut s_hs_rx);
            }

            drain_server_events(
              srv,
              &mut s_confirmed,
              &mut s_closed,
              &mut s_kept,
              &mut s_next_pkt_key,
            )?;
            srv
              .check()
              .map_err(|b| format!("seed {}: server check after rx: {b}", self.seed))?;

            // If the very first datagram to a freshly accepted server was corrupted
            // on the wire, the server terminates silently with `NotOpened`; forget
            // that failed attempt so the client's next valid Initial is accepted.
            if s_closed == Some(Reason::NotOpened) && srv.is_over() && !s_hs_installed {
              drop_not_opened_server = true;
            }
          }
          if drop_not_opened_server {
            server = None;
            s_closed = None;
            s_init_rx = 0;
            s_hs_rx = 0;
            s_kept.clear();
          }
        }
      }

      // Process deadlines and flush outbound datagrams, verifying strict deadline > now.
      client.handle_deadline(now);
      flush_client(
        &mut client,
        now,
        &mut rng,
        &mut line,
        &mut tx_buf,
        &mut c_confirmed,
        &mut c_closed,
        &mut c_kept,
        &mut c_next_pkt_key,
      )?;
      if let Some(dl) = client.deadline()
        && dl <= now
      {
        return Err(format!(
          "seed {}: client deadline {dl:?} did not advance past {now:?}",
          self.seed
        ));
      }
      client
        .check()
        .map_err(|b| format!("seed {}: client check after step: {b}", self.seed))?;

      if self.scenario.special != SpecialFault::SilentServer
        && let Some(srv) = server.as_mut()
      {
        srv.handle_deadline(now);
        flush_server(
          srv,
          now,
          &mut rng,
          &mut line,
          &mut tx_buf,
          &mut s_confirmed,
          &mut s_closed,
          &mut s_kept,
          &mut s_next_pkt_key,
        )?;
        if let Some(dl) = srv.deadline()
          && dl <= now
        {
          return Err(format!(
            "seed {}: server deadline {dl:?} did not advance past {now:?}",
            self.seed
          ));
        }
        srv
          .check()
          .map_err(|b| format!("seed {}: server check after step: {b}", self.seed))?;
      }

      // Mid-handshake forged Retry and forged stateless reset must be ignored.
      if !injected_mid_forged && self.scenario.forged_packets && steps >= 2 {
        injected_mid_forged = true;
        let mut forged_retry = build_retry(&s_crypto, &first_id, client_id, retry_id, b"late");
        if let Some(last) = forged_retry.last_mut() {
          *last ^= 0x55;
        }
        line.send(server_addr, client_addr, 0, None, &forged_retry);
        let forged_reset = build_stateless_reset(rng.next_u64(), [0xef; 16]);
        line.send(server_addr, client_addr, 0, None, &forged_reset);
      }
    }

    let client_outcome = match (c_confirmed, c_closed) {
      (_, Some(reason)) => EndpointOutcome::Closed(reason),
      (true, None) => EndpointOutcome::Confirmed,
      (false, None) => {
        return Err(format!(
          "seed {}: client neither Confirmed nor Closed after {steps} steps (elapsed {:?}, is_over={})",
          self.seed,
          line.now(),
          client.is_over()
        ));
      }
    };

    let server_outcome = match (server.as_ref(), s_confirmed, s_closed) {
      (None, _, _) => EndpointOutcome::Closed(Reason::NotOpened),
      (Some(_), _, Some(reason)) => EndpointOutcome::Closed(reason),
      (Some(_), true, None) => EndpointOutcome::Confirmed,
      (Some(srv), false, None) => {
        if self.scenario.special == SpecialFault::SilentServer {
          EndpointOutcome::Closed(Reason::HandshakeTimeout)
        } else {
          return Err(format!(
            "seed {}: server neither Confirmed nor Closed after {steps} steps (elapsed {:?}, is_over={})",
            self.seed,
            line.now(),
            srv.is_over()
          ));
        }
      }
    };

    if matches!(
      self.scenario.special,
      SpecialFault::None | SpecialFault::GenuineRetry
    ) && (client_outcome != EndpointOutcome::Confirmed
      || server_outcome != EndpointOutcome::Confirmed)
    {
      return Err(format!(
        "seed {}: expected both Confirmed under {:?}, got client={client_outcome:?}, server={server_outcome:?}",
        self.seed, self.scenario.special
      ));
    }

    Ok(RunReport {
      client_outcome,
      server_outcome,
      client_digest: client.digest(),
      server_digest: server.as_ref().map_or(0, Connection::digest),
      client_marks: client.marks(),
      server_marks: server.as_mut().map_or(0, Connection::marks),
      line_fingerprint: line.report().fingerprint(),
      elapsed: line.now(),
      steps,
    })
  }
}

fn replay_kept<Ro: stormpetrel_proto::Role, A: Allocator>(
  conn: &mut Connection<Ro, Plain, Vec<u8>, A>,
  now: Time,
  kept: &mut VecDeque<(Arrival, Vec<u8>)>,
  init_rx: &mut usize,
  hs_rx: &mut usize,
) {
  let count = kept.len();
  for _ in 0..count {
    let Some((arr, mut buf)) = kept.pop_front() else {
      break;
    };
    let handled = conn.handle_rest(now, arr, &mut buf, |lent| {
      if let Lent::Crypto(cp) = lent {
        match cp.level() {
          Level::Initial => *init_rx = init_rx.saturating_add(cp.octets().len()),
          Level::Handshake => *hs_rx = hs_rx.saturating_add(cp.octets().len()),
          Level::Data => {}
        }
      }
      0
    });
    if let Handled::Rest(off) = handled
      && let Some(tail) = buf.get(off..)
    {
      kept.push_back((arr, tail.to_vec()));
    }
  }
}

#[allow(clippy::too_many_arguments)]
fn flush_client<A: Allocator>(
  client: &mut Connection<Client, Plain, Vec<u8>, A>,
  now: Time,
  rng: &mut SplitMix64,
  line: &mut Line,
  tx_buf: &mut [u8; TX_BUF_LEN],
  confirmed: &mut bool,
  closed: &mut Option<Reason>,
  kept: &mut VecDeque<(Arrival, Vec<u8>)>,
  next_key: &mut Option<PlainPacket>,
) -> Result<(), String> {
  let mut guard = 0u32;
  while let Some(tx) = client.poll_transmit(now, |b| rng.fill_bytes(b), tx_buf, 1) {
    guard = guard.saturating_add(1);
    if guard > 64 {
      return Err("client poll_transmit exceeded 64 datagrams in one call".to_string());
    }
    let ecn = ecn_to_bits(tx.ecn());
    line.send(
      tx.path().local(),
      tx.path().peer(),
      ecn,
      tx.segment(),
      &tx_buf[..tx.len()],
    );
  }
  drain_client_events(client, confirmed, closed, kept, next_key)
}

#[allow(clippy::too_many_arguments)]
fn flush_server<A: Allocator>(
  server: &mut Connection<Server, Plain, Vec<u8>, A>,
  now: Time,
  rng: &mut SplitMix64,
  line: &mut Line,
  tx_buf: &mut [u8; TX_BUF_LEN],
  confirmed: &mut bool,
  closed: &mut Option<Reason>,
  kept: &mut VecDeque<(Arrival, Vec<u8>)>,
  next_key: &mut Option<PlainPacket>,
) -> Result<(), String> {
  let mut guard = 0u32;
  while let Some(tx) = server.poll_transmit(now, |b| rng.fill_bytes(b), tx_buf, 1) {
    guard = guard.saturating_add(1);
    if guard > 64 {
      return Err("server poll_transmit exceeded 64 datagrams in one call".to_string());
    }
    let ecn = ecn_to_bits(tx.ecn());
    line.send(
      tx.path().local(),
      tx.path().peer(),
      ecn,
      tx.segment(),
      &tx_buf[..tx.len()],
    );
  }
  drain_server_events(server, confirmed, closed, kept, next_key)
}

fn drain_client_events<A: Allocator>(
  client: &mut Connection<Client, Plain, Vec<u8>, A>,
  confirmed: &mut bool,
  closed: &mut Option<Reason>,
  kept: &mut VecDeque<(Arrival, Vec<u8>)>,
  next_key: &mut Option<PlainPacket>,
) -> Result<(), String> {
  while let Some(ev) = client.poll_event() {
    match ev {
      Event::Confirmed => {
        *confirmed = true;
        kept.clear();
      }
      Event::WantsKeys => {
        if let Some(prev) = *next_key {
          let fresh = prev.next_generation();
          *next_key = Some(fresh);
          let _ = client.bring_next_keys(fresh);
        }
      }
      Event::Closed(reason) => {
        if closed.is_some() {
          return Err(format!(
            "client emitted Closed twice: {closed:?} then {reason:?}"
          ));
        }
        *closed = Some(reason);
      }
      _ => {}
    }
  }
  Ok(())
}

fn drain_server_events<A: Allocator>(
  server: &mut Connection<Server, Plain, Vec<u8>, A>,
  confirmed: &mut bool,
  closed: &mut Option<Reason>,
  kept: &mut VecDeque<(Arrival, Vec<u8>)>,
  next_key: &mut Option<PlainPacket>,
) -> Result<(), String> {
  while let Some(ev) = server.poll_event() {
    match ev {
      Event::Confirmed => {
        *confirmed = true;
        kept.clear();
      }
      Event::WantsKeys => {
        if let Some(prev) = *next_key {
          let fresh = prev.next_generation();
          *next_key = Some(fresh);
          let _ = server.bring_next_keys(fresh);
        }
      }
      Event::Closed(reason) => {
        if closed.is_some() {
          return Err(format!(
            "server emitted Closed twice: {closed:?} then {reason:?}"
          ));
        }
        *closed = Some(reason);
      }
      _ => {}
    }
  }
  Ok(())
}

fn encode_local_params<Ro: stormpetrel_proto::Role, A: Allocator>(
  conn: &Connection<Ro, Plain, Vec<u8>, A>,
  seed: u64,
) -> Result<Vec<u8>, String> {
  let mut buf = [0u8; 256];
  let len = conn
    .local_parameters(seed, &mut buf)
    .ok_or_else(|| "local_parameters buffer too small".to_string())?;
  Ok(buf[..len].to_vec())
}

fn build_retry(
  crypto: &Plain,
  first_id: &ConnectionId,
  client_id: ConnectionId,
  retry_id: ConnectionId,
  token: &[u8],
) -> Vec<u8> {
  let mut out = [0u8; 256];
  let len = RetryHeader::new(client_id, retry_id, token, [0u8; TAG_LEN])
    .encode(&mut out)
    .expect("retry header encode");
  let body_len = len - TAG_LEN;
  let mut pseudo = Vec::with_capacity(1 + first_id.len() + body_len);
  pseudo.push(first_id.len() as u8);
  pseudo.extend_from_slice(first_id.as_bytes());
  pseudo.extend_from_slice(&out[..body_len]);
  let tag = crypto.retry_tag(&pseudo);
  out[body_len..len].copy_from_slice(&tag);
  out[..len].to_vec()
}

fn build_stateless_reset(seed: u64, token: [u8; 16]) -> Vec<u8> {
  let mut rng = SplitMix64::new(seed);
  let mut out = vec![0u8; 43];
  rng.fill_bytes(&mut out[..27]);
  out[0] = (out[0] & 0x3f) | 0x40;
  out[27..43].copy_from_slice(&token);
  out
}

fn make_cid(seed: u64, len: usize) -> ConnectionId {
  let bytes = seed.to_le_bytes();
  let mut raw = [0u8; 20];
  for (i, slot) in raw.iter_mut().take(len).enumerate() {
    *slot = bytes[i % 8] ^ ((i as u8).wrapping_mul(31));
  }
  ConnectionId::from_slice(&raw[..len]).expect("valid CID length")
}

#[inline]
const fn to_time(d: Duration) -> Time {
  Time::from_nanos(BASE_TIME_NS.saturating_add(d.as_nanos() as u64))
}

#[inline]
const fn from_time(t: Time) -> Duration {
  Duration::from_nanos(t.as_nanos().saturating_sub(BASE_TIME_NS))
}

#[inline]
const fn ecn_to_bits(ecn: EcnCodepoint) -> u8 {
  match ecn {
    EcnCodepoint::NotEct => 0b00,
    EcnCodepoint::Ect1 => 0b01,
    EcnCodepoint::Ect0 => 0b10,
    EcnCodepoint::Ce => 0b11,
  }
}

#[inline]
const fn bits_to_ecn(bits: u8) -> EcnCodepoint {
  match bits & 0b11 {
    0b01 => EcnCodepoint::Ect1,
    0b10 => EcnCodepoint::Ect0,
    0b11 => EcnCodepoint::Ce,
    _ => EcnCodepoint::NotEct,
  }
}

struct SplitMix64(u64);

impl SplitMix64 {
  const fn new(seed: u64) -> Self {
    Self(seed)
  }

  fn next_u64(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
  }

  fn range_u64(&mut self, upper: u64) -> u64 {
    if upper <= 1 {
      return 0;
    }
    self.next_u64() % upper
  }

  fn fill_bytes(&mut self, out: &mut [u8]) {
    for chunk in out.chunks_mut(8) {
      let bytes = self.next_u64().to_le_bytes();
      for (dst, &src) in chunk.iter_mut().zip(bytes.iter()) {
        *dst = src;
      }
    }
  }
}
