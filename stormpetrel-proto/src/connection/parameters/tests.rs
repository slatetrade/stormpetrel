use core::time::Duration;

use super::{Eight, Planted, Seen, THEIR_IDS, ours, ours_planted, peers, peers_planted, remembered};
use crate::{
  cid::ConnectionId,
  connection::config::Config,
  error::TransportError,
  keys::ResetToken,
  limits::Limits,
  packet::VERSION_1,
  transport_params::{
    self, DEFAULT_ACK_DELAY_EXPONENT, DEFAULT_MAX_UDP_PAYLOAD_SIZE, EndpointRole,
    MAX_MAX_ACK_DELAY, TransportParameters,
  },
  varint,
};

fn cid(seed: u8, len: usize) -> ConnectionId {
  let mut buf = [0u8; 20];
  for (i, b) in buf.iter_mut().take(len).enumerate() {
    *b = seed.wrapping_add(i as u8);
  }
  ConnectionId::from_slice(&buf[..len]).unwrap()
}

fn encode_tp(tp: &TransportParameters, role: EndpointRole, seed: u64) -> std::vec::Vec<u8> {
  let mut out = [0u8; 512];
  let len = transport_params::encode(tp, role, seed, &mut out).unwrap();
  out[..len].to_vec()
}

#[test]
fn config_defaults_and_border_clamping() {
  let c = Config::for_client();
  assert_eq!(c.limits(), Limits::for_client());
  assert!(!c.reserves());
  assert_eq!(c.idle(), Duration::from_secs(30));
  assert_eq!(c.keep_alive(), None);
  assert_eq!(c.handshake_most(), Duration::from_secs(10));
  assert_eq!(c.most_datagram(), 1_452);
  assert_eq!(c.ack_every(), 2);
  assert_eq!(c.max_ack_delay(), Duration::from_millis(25));
  assert_eq!(c.datagram_frame(), None);
  assert!(c.may_move());
  assert_eq!(c.version(), VERSION_1);

  let s = Config::for_server();
  assert_eq!(s.limits(), Limits::for_server());

  // Idle rounding and borders: 0 stays 0, sub-ms rounds up to 1 ms, capped at varint::MAX ms.
  assert_eq!(c.with_idle(Duration::ZERO).idle(), Duration::ZERO);
  assert_eq!(c.with_idle(Duration::from_nanos(1)).idle(), Duration::from_millis(1));
  assert_eq!(c.with_idle(Duration::from_micros(999)).idle(), Duration::from_millis(1));
  assert_eq!(c.with_idle(Duration::from_millis(1)).idle(), Duration::from_millis(1));
  assert_eq!(
    c.with_idle(Duration::from_nanos(1_000_001)).idle(),
    Duration::from_millis(2)
  );
  assert_eq!(
    c.with_idle(Duration::MAX).idle(),
    Duration::from_millis(varint::MAX)
  );

  // Keep-alive: None stays None, Some(< 1 ms) raises to 1 ms.
  assert_eq!(c.with_keep_alive(None).keep_alive(), None);
  assert_eq!(
    c.with_keep_alive(Some(Duration::ZERO)).keep_alive(),
    Some(Duration::from_millis(1))
  );
  assert_eq!(
    c.with_keep_alive(Some(Duration::from_micros(500))).keep_alive(),
    Some(Duration::from_millis(1))
  );
  assert_eq!(
    c.with_keep_alive(Some(Duration::from_secs(5))).keep_alive(),
    Some(Duration::from_secs(5))
  );

  // handshake_most: clamped to [1 s, 10 min], no "never".
  assert_eq!(
    c.with_handshake_most(Duration::ZERO).handshake_most(),
    Duration::from_secs(1)
  );
  assert_eq!(
    c.with_handshake_most(Duration::from_millis(999)).handshake_most(),
    Duration::from_secs(1)
  );
  assert_eq!(
    c.with_handshake_most(Duration::from_secs(601)).handshake_most(),
    Duration::from_secs(600)
  );
  assert_eq!(
    c.with_handshake_most(Duration::MAX).handshake_most(),
    Duration::from_secs(600)
  );

  // most_datagram: clamped to [1200, 9000].
  assert_eq!(c.with_most_datagram(0).most_datagram(), 1_200);
  assert_eq!(c.with_most_datagram(1_199).most_datagram(), 1_200);
  assert_eq!(c.with_most_datagram(9_001).most_datagram(), 9_000);
  assert_eq!(c.with_most_datagram(4_096).most_datagram(), 4_096);

  // ack_every: clamped to [1, 10].
  assert_eq!(c.with_ack_every(0).ack_every(), 1);
  assert_eq!(c.with_ack_every(11).ack_every(), 10);
  assert_eq!(c.with_ack_every(5).ack_every(), 5);

  // max_ack_delay: rounded up to whole ms, clamped to 16,383 ms.
  assert_eq!(c.with_max_ack_delay(Duration::ZERO).max_ack_delay(), Duration::ZERO);
  assert_eq!(
    c.with_max_ack_delay(Duration::from_nanos(1)).max_ack_delay(),
    Duration::from_millis(1)
  );
  assert_eq!(
    c.with_max_ack_delay(Duration::from_secs(30)).max_ack_delay(),
    Duration::from_millis(u64::from(MAX_MAX_ACK_DELAY))
  );

  // datagram_frame: None and Some(0) are None; capped at 65,535.
  assert_eq!(c.with_datagram_frame(None).datagram_frame(), None);
  assert_eq!(c.with_datagram_frame(Some(0)).datagram_frame(), None);
  assert_eq!(c.with_datagram_frame(Some(1)).datagram_frame(), Some(1));
  assert_eq!(c.with_datagram_frame(Some(100_000)).datagram_frame(), Some(65_535));

  // reserves, may_move, with_version.
  assert!(c.with_reserves(true).reserves());
  assert!(!c.with_may_move(false).may_move());
  assert_eq!(c.with_version(0x6b33_43cf).version(), 0x6b33_43cf);
}

#[test]
fn peers_cid_matrix_both_roles_with_and_without_retry() {
  #[derive(Copy, Clone, Eq, PartialEq)]
  enum CidCase {
    Absent,
    Right,
    Wrong,
    Empty,
  }
  let cases = [CidCase::Absent, CidCase::Right, CidCase::Wrong, CidCase::Empty];
  let first_id = cid(0x10, 8);
  let retry_id = cid(0x20, 8);
  let theirs_non_empty = cid(0x30, 8);
  let wrong_id = cid(0x99, 8);

  let pick = |case: CidCase, expected: Option<ConnectionId>| -> Option<ConnectionId> {
    match case {
      CidCase::Absent => None,
      CidCase::Right => expected,
      CidCase::Wrong => Some(wrong_id),
      CidCase::Empty => Some(ConnectionId::EMPTY),
    }
  };

  for &is_client in &[true, false] {
    let peer_role = if is_client {
      EndpointRole::Server
    } else {
      EndpointRole::Client
    };
    for &with_retry in &[false, true] {
      for &theirs_is_empty in &[false, true] {
        let seen = Seen {
          first_id,
          retry_id: with_retry.then_some(retry_id),
          theirs: if theirs_is_empty {
            ConnectionId::EMPTY
          } else {
            theirs_non_empty
          },
        };

        for &init_case in &cases {
          if is_client {
            for &orig_case in &cases {
              for &retry_case in &cases {
                let init_val = pick(init_case, Some(seen.theirs));
                let orig_val = pick(orig_case, Some(seen.first_id));
                let retry_val = match retry_case {
                  CidCase::Absent => None,
                  CidCase::Right => seen.retry_id,
                  CidCase::Wrong => Some(wrong_id),
                  CidCase::Empty => Some(ConnectionId::EMPTY),
                };

                let tp = TransportParameters::new()
                  .with_initial_source_connection_id(init_val)
                  .with_original_destination_connection_id(orig_val)
                  .with_retry_source_connection_id(retry_val);
                let wire = encode_tp(&tp, peer_role, 42);
                let expected_ok = init_val == Some(seen.theirs)
                  && orig_val == Some(seen.first_id)
                  && retry_val == seen.retry_id;
                let res = peers(is_client, &wire, &seen, None);
                if expected_ok {
                  assert_eq!(res, Ok(tp));
                } else {
                  assert_eq!(res, Err(TransportError::TransportParameterError));
                }
              }
            }
          } else {
            // Peer is Client: server-only parameters are forbidden by decode anyway;
            // test all initial_source_connection_id cases.
            let init_val = pick(init_case, Some(seen.theirs));
            let tp = TransportParameters::new().with_initial_source_connection_id(init_val);
            let wire = encode_tp(&tp, peer_role, 42);
            let res = peers(is_client, &wire, &seen, None);
            if init_val == Some(seen.theirs) {
              assert_eq!(res, Ok(tp));
            } else {
              assert_eq!(res, Err(TransportError::TransportParameterError));
            }
          }
        }
      }
    }
  }
}

#[test]
fn peers_rejects_client_sending_server_only_parameters_and_corrupt_bytes() {
  let seen = Seen {
    first_id: cid(1, 8),
    retry_id: None,
    theirs: cid(2, 8),
  };
  // Encode a server parameter block (containing original_destination_connection_id)
  // and pass it to `peers(is_client = false, ...)` expecting Client role.
  let server_tp = TransportParameters::new()
    .with_initial_source_connection_id(Some(seen.theirs))
    .with_original_destination_connection_id(Some(seen.first_id));
  let wire = encode_tp(&server_tp, EndpointRole::Server, 1);
  assert_eq!(
    peers(false, &wire, &seen, None),
    Err(TransportError::TransportParameterError)
  );
  // Truncated / malformed bytes.
  assert_eq!(
    peers(true, &[0x04, 0x05, 0x01], &seen, None),
    Err(TransportError::TransportParameterError)
  );
}

#[test]
fn all_6561_limit_combinations_on_peers_and_config_keeps() {
  // Baseline current server parameters (matching Config::for_server customized below).
  let limits = Limits::for_server()
    .with_connection_window(10_000)
    .with_stream_window(4_000)
    .with_max_peer_bidi_streams(20)
    .with_max_peer_uni_streams(20);
  let cfg = Config::for_server()
    .with_limits(limits)
    .with_datagram_frame(Some(1_200));

  let seen = Seen {
    first_id: cid(1, 8),
    retry_id: None,
    theirs: cid(2, 8),
  };
  let now_tp = ours(&cfg, seen.theirs, Some((&seen, ResetToken::new([0x44; 16]))));
  let now_eight = Eight::of(&now_tp);
  let now_wire = encode_tp(&now_tp, EndpointRole::Server, 7);

  // Vary all 8 limits in `then` across {smaller, equal, larger} relative to `now`.
  // `now` holds `then` iff for every one of the 8 dimensions `then <= now` (choice != 2).
  let data_vals = [9_999u64, 10_000, 10_001];
  let stream_vals = [3_999u64, 4_000, 4_001];
  let count_vals = [19u64, 20, 21];
  let cid_vals = [THEIR_IDS - 1, THEIR_IDS, THEIR_IDS + 1];
  let dgram_vals = [Some(1_199u64), Some(1_200), Some(1_201)];

  let mut total = 0usize;
  let mut accepted = 0usize;
  let mut buf = [0u8; 256];

  for code in 0..6_561usize {
    let mut x = code;
    let mut d = [0usize; 8];
    for slot in &mut d {
      *slot = x % 3;
      x /= 3;
    }

    let then_tp = TransportParameters::new()
      .with_initial_max_data(data_vals[d[0]])
      .unwrap()
      .with_initial_max_stream_data_bidi_local(stream_vals[d[1]])
      .unwrap()
      .with_initial_max_stream_data_bidi_remote(stream_vals[d[2]])
      .unwrap()
      .with_initial_max_stream_data_uni(stream_vals[d[3]])
      .unwrap()
      .with_initial_max_streams_bidi(count_vals[d[4]])
      .unwrap()
      .with_initial_max_streams_uni(count_vals[d[5]])
      .unwrap()
      .with_active_connection_id_limit(cid_vals[d[6]])
      .unwrap()
      .with_max_datagram_frame_size(dgram_vals[d[7]])
      .unwrap();
    let then_eight = Eight::of(&then_tp);
    let expected = d.iter().all(|&v| v != 2);

    assert_eq!(now_eight.holds(&then_eight), expected, "code={code} d={d:?}");

    // Check `peers` on client receiving `now_wire` against remembered `then_eight`.
    let peer_res = peers(true, &now_wire, &seen, Some(&then_eight));
    if expected {
      assert!(peer_res.is_ok(), "code={code} d={d:?}");
      accepted += 1;
    } else {
      assert_eq!(
        peer_res,
        Err(TransportError::ProtocolViolation),
        "code={code} d={d:?}"
      );
    }

    // Check `Config::keeps` on server comparing `cfg` against encoded `then_tp`.
    let len = transport_params::encode(&then_tp, EndpointRole::Server, code as u64, &mut buf)
      .unwrap();
    assert_eq!(
      cfg.keeps(&buf[..len]),
      expected,
      "Config::keeps mismatch at code={code} d={d:?}"
    );
    total += 1;
  }

  assert_eq!(total, 6_561);
  assert_eq!(accepted, 256);

  // Also test absent vs Some(0) vs Some(1200) for max_datagram_frame_size in both directions.
  let cfg_no_dg = cfg.with_datagram_frame(None);
  let tp_none = TransportParameters::new();
  let tp_zero = TransportParameters::new()
    .with_max_datagram_frame_size(Some(0))
    .unwrap();
  let tp_1200 = TransportParameters::new()
    .with_max_datagram_frame_size(Some(1_200))
    .unwrap();
  assert!(cfg_no_dg.keeps(&encode_tp(&tp_none, EndpointRole::Server, 1)));
  assert!(cfg_no_dg.keeps(&encode_tp(&tp_zero, EndpointRole::Server, 2)));
  assert!(!cfg_no_dg.keeps(&encode_tp(&tp_1200, EndpointRole::Server, 3)));
  assert!(cfg.keeps(&encode_tp(&tp_none, EndpointRole::Server, 4)));
  assert!(cfg.keeps(&encode_tp(&tp_zero, EndpointRole::Server, 5)));
  assert!(cfg.keeps(&encode_tp(&tp_1200, EndpointRole::Server, 6)));
  assert!(!cfg.keeps(&[0x04, 0x05, 0x01]));
}

struct Rng(u64);

impl Rng {
  const fn new(seed: u64) -> Self {
    Self(seed)
  }

  fn next(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
  }
}

#[test]
fn ours_roundtrips_to_peers_10000_configs() {
  let count = if cfg!(miri) { 64 } else { 10_000 };
  let mut rng = Rng::new(0x1234_5678_9abc_def0);
  let mut buf = [0u8; 512];

  for i in 0..count {
    let is_server = (i & 1) == 0;
    let base_limits = if is_server {
      Limits::for_server()
    } else {
      Limits::for_client()
    };
    let limits = base_limits
      .with_connection_window(rng.next() % (1 << 30))
      .with_stream_window(rng.next() % (1 << 28))
      .with_max_peer_bidi_streams((rng.next() % 10_000) as u32)
      .with_max_peer_uni_streams((rng.next() % 10_000) as u32);

    let idle = match rng.next() % 5 {
      0 => Duration::ZERO,
      1 => Duration::from_nanos((rng.next() % 999_999) + 1),
      2 => Duration::from_millis(rng.next() % 120_000),
      3 => Duration::from_secs(rng.next() % 86_400),
      _ => Duration::MAX,
    };
    let max_ack_delay = match rng.next() % 4 {
      0 => Duration::ZERO,
      1 => Duration::from_nanos((rng.next() % 999_999) + 1),
      2 => Duration::from_millis(rng.next() % 20_000),
      _ => Duration::from_secs(100),
    };
    let dgram = match rng.next() % 4 {
      0 => None,
      1 => Some(0),
      2 => Some((rng.next() % 65_535) + 1),
      _ => Some(100_000),
    };
    let may_move = (rng.next() & 1) != 0;

    let cfg = if is_server {
      Config::for_server()
    } else {
      Config::for_client()
    }
    .with_limits(limits)
    .with_idle(idle)
    .with_max_ack_delay(max_ack_delay)
    .with_datagram_frame(dgram)
    .with_may_move(may_move)
    .with_most_datagram((rng.next() % 12_000) as u16)
    .with_ack_every((rng.next() % 20) as u8)
    .with_handshake_most(Duration::from_millis(rng.next() % 700_000))
    .with_keep_alive(((rng.next() & 1) != 0).then(|| Duration::from_micros(rng.next() % 5_000_000)));

    let our_id = cid((i & 0xff) as u8, 8);
    let first_id = cid(((i + 1) & 0xff) as u8, 8);
    let retry_id = ((rng.next() & 1) != 0).then(|| cid(((i + 2) & 0xff) as u8, 8));
    let peer_id = cid(((i + 3) & 0xff) as u8, 8);
    let token = ResetToken::new([(i & 0xff) as u8; 16]);

    let server_seen = Seen {
      first_id,
      retry_id,
      theirs: peer_id,
    };
    let tp = ours(
      &cfg,
      our_id,
      is_server.then_some((&server_seen, token)),
    );
    let sender_role = if is_server {
      EndpointRole::Server
    } else {
      EndpointRole::Client
    };
    let len = transport_params::encode(&tp, sender_role, rng.next(), &mut buf).unwrap();

    let receiver_seen = Seen {
      first_id,
      retry_id,
      theirs: our_id,
    };
    let decoded = peers(is_server, &buf[..len], &receiver_seen, None).unwrap();

    assert_eq!(decoded.initial_max_data(), cfg.limits().connection_window());
    assert_eq!(
      decoded.initial_max_stream_data_bidi_local(),
      cfg.limits().stream_window()
    );
    assert_eq!(
      decoded.initial_max_stream_data_bidi_remote(),
      cfg.limits().stream_window()
    );
    assert_eq!(
      decoded.initial_max_stream_data_uni(),
      cfg.limits().stream_window()
    );
    assert_eq!(
      decoded.initial_max_streams_bidi(),
      u64::from(cfg.limits().max_peer_bidi_streams())
    );
    assert_eq!(
      decoded.initial_max_streams_uni(),
      u64::from(cfg.limits().max_peer_uni_streams())
    );
    assert_eq!(decoded.max_idle_timeout(), cfg.idle().as_millis() as u64);
    assert_eq!(
      u64::from(decoded.max_ack_delay()),
      cfg.max_ack_delay().as_millis() as u64
    );
    assert_eq!(decoded.ack_delay_exponent(), DEFAULT_ACK_DELAY_EXPONENT);
    assert_eq!(decoded.max_udp_payload_size(), DEFAULT_MAX_UDP_PAYLOAD_SIZE);
    assert_eq!(decoded.max_datagram_frame_size(), cfg.datagram_frame());
    assert_eq!(decoded.disable_active_migration(), !cfg.may_move());
    assert_eq!(decoded.active_connection_id_limit(), THEIR_IDS);
    assert_eq!(decoded.initial_source_connection_id(), Some(our_id));
    assert_eq!(decoded.preferred_address(), None);
    if is_server {
      assert_eq!(decoded.original_destination_connection_id(), Some(first_id));
      assert_eq!(decoded.retry_source_connection_id(), retry_id);
      assert_eq!(decoded.stateless_reset_token(), Some(token.octets()));
      assert!(cfg.keeps(&buf[..len]));
      assert_eq!(remembered(&buf[..len]), Some(Eight::of(&decoded)));
    } else {
      assert_eq!(decoded.original_destination_connection_id(), None);
      assert_eq!(decoded.retry_source_connection_id(), None);
      assert_eq!(decoded.stateless_reset_token(), None);
    }
  }
}

#[test]
fn remembered_decodes_valid_and_rejects_malformed() {
  let tp = TransportParameters::new()
    .with_initial_max_data(123_456)
    .unwrap()
    .with_active_connection_id_limit(4)
    .unwrap()
    .with_max_datagram_frame_size(Some(1_300))
    .unwrap();
  let wire = encode_tp(&tp, EndpointRole::Server, 99);
  assert_eq!(remembered(&wire), Some(Eight::of(&tp)));
  assert_eq!(remembered(&[0x04, 0x10, 0x01]), None);
}

// ── All 6 named mistakes + planted-fault verification ────────────────────────

fn run_mistake_01(planted: Option<Planted>) -> Result<(), &'static str> {
  let seen = Seen {
    first_id: cid(1, 8),
    retry_id: None,
    theirs: cid(2, 8),
  };
  let tp = TransportParameters::new()
    .with_original_destination_connection_id(Some(seen.first_id))
    .with_initial_source_connection_id(Some(seen.theirs))
    .with_retry_source_connection_id(Some(cid(3, 8)));
  let wire = encode_tp(&tp, EndpointRole::Server, 1);
  if peers_planted(true, &wire, &seen, None, planted)
    != Err(TransportError::TransportParameterError)
  {
    return Err("retry_source_connection_id without a Retry was passed over");
  }
  Ok(())
}

fn run_mistake_02(planted: Option<Planted>) -> Result<(), &'static str> {
  let seen = Seen {
    first_id: cid(1, 8),
    retry_id: Some(cid(3, 8)),
    theirs: cid(2, 8),
  };
  let tp = TransportParameters::new()
    .with_original_destination_connection_id(Some(seen.first_id))
    .with_initial_source_connection_id(Some(seen.theirs));
  let wire = encode_tp(&tp, EndpointRole::Server, 2);
  if peers_planted(true, &wire, &seen, None, planted)
    != Err(TransportError::TransportParameterError)
  {
    return Err("missing retry_source_connection_id behind a Retry was passed over");
  }
  Ok(())
}

fn run_mistake_03(planted: Option<Planted>) -> Result<(), &'static str> {
  let seen = Seen {
    first_id: cid(1, 8),
    retry_id: None,
    theirs: cid(2, 8),
  };
  let old_tp = TransportParameters::new()
    .with_active_connection_id_limit(5)
    .unwrap();
  let new_tp = TransportParameters::new()
    .with_original_destination_connection_id(Some(seen.first_id))
    .with_initial_source_connection_id(Some(seen.theirs))
    .with_active_connection_id_limit(4)
    .unwrap();
  let wire = encode_tp(&new_tp, EndpointRole::Server, 3);
  let old_eight = Eight::of(&old_tp);
  if peers_planted(true, &wire, &seen, Some(&old_eight), planted)
    != Err(TransportError::ProtocolViolation)
  {
    return Err("active_connection_id_limit was allowed to shrink");
  }
  if Eight::of(&new_tp).holds_planted(&old_eight, planted == Some(Planted::AllowCidLimitShrink), false)
  {
    return Err("Eight::holds allowed active_connection_id_limit to shrink");
  }
  Ok(())
}

fn run_mistake_04(planted: Option<Planted>) -> Result<(), &'static str> {
  let seen = Seen {
    first_id: cid(1, 8),
    retry_id: None,
    theirs: cid(2, 8),
  };
  let old_tp = TransportParameters::new()
    .with_max_datagram_frame_size(Some(1_200))
    .unwrap();
  let new_tp = TransportParameters::new()
    .with_original_destination_connection_id(Some(seen.first_id))
    .with_initial_source_connection_id(Some(seen.theirs));
  let wire = encode_tp(&new_tp, EndpointRole::Server, 4);
  let old_eight = Eight::of(&old_tp);
  if peers_planted(true, &wire, &seen, Some(&old_eight), planted)
    != Err(TransportError::ProtocolViolation)
  {
    return Err("absent max_datagram_frame_size counted as unchanged");
  }
  if Eight::of(&new_tp).holds_planted(
    &old_eight,
    false,
    planted == Some(Planted::GoneDatagramUnchanged),
  ) {
    return Err("Eight::holds treated gone max_datagram_frame_size as unchanged");
  }
  Ok(())
}

fn run_mistake_05(planted: Option<Planted>) -> Result<(), &'static str> {
  let cfg = Config::for_client().with_idle_planted(
    Duration::from_micros(500),
    planted == Some(Planted::IdleSubMsBecomesNone),
  );
  if cfg.idle() != Duration::from_millis(1) {
    return Err("idle time below 1 ms became none");
  }
  Ok(())
}

fn run_mistake_06(planted: Option<Planted>) -> Result<(), &'static str> {
  let first_id = cid(1, 8);
  let retry_id = cid(3, 8);
  let our_id = cid(2, 8);
  let seen = Seen {
    first_id,
    retry_id: Some(retry_id),
    theirs: cid(4, 8),
  };
  let tp = ours_planted(
    &Config::for_server(),
    our_id,
    Some((&seen, ResetToken::new([0x55; 16]))),
    planted,
  );
  if tp.original_destination_connection_id() != Some(first_id) {
    return Err("server sent Retry ID as original_destination_connection_id");
  }
  if tp.retry_source_connection_id() != Some(retry_id) {
    return Err("server omitted retry_source_connection_id");
  }
  Ok(())
}

#[test]
fn mistake_01_retry_source_cid_without_retry_is_rejected() {
  run_mistake_01(None).unwrap();
}

#[test]
fn mistake_02_missing_retry_source_cid_behind_retry_is_rejected() {
  run_mistake_02(None).unwrap();
}

#[test]
fn mistake_03_active_cid_limit_cannot_shrink() {
  run_mistake_03(None).unwrap();
}

#[test]
fn mistake_04_gone_max_datagram_frame_size_fails_holds() {
  run_mistake_04(None).unwrap();
}

#[test]
fn mistake_05_sub_millisecond_idle_rounds_up_to_1ms() {
  run_mistake_05(None).unwrap();
}

#[test]
fn mistake_06_server_sends_first_id_not_retry_id_as_original_dcid() {
  run_mistake_06(None).unwrap();
}

#[test]
fn each_planted_mistake_turns_its_test_red() {
  assert!(run_mistake_01(Some(Planted::IgnoreExtraRetryId)).is_err());
  assert!(run_mistake_02(Some(Planted::IgnoreMissingRetryId)).is_err());
  assert!(run_mistake_03(Some(Planted::AllowCidLimitShrink)).is_err());
  assert!(run_mistake_04(Some(Planted::GoneDatagramUnchanged)).is_err());
  assert!(run_mistake_05(Some(Planted::IdleSubMsBecomesNone)).is_err());
  assert!(run_mistake_06(Some(Planted::ServerUsesRetryIdAsFirst)).is_err());
}
