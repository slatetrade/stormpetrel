use core::{
  net::{IpAddr, Ipv4Addr, SocketAddr},
  time::Duration,
};
use std::{
  alloc::{Allocator, Global},
  collections::{HashMap, VecDeque},
};

use super::{
  AttemptLimits, Attempts, DEFAULT_ATTEMPT_AGE, DEFAULT_ATTEMPT_DATAGRAMS, DEFAULT_ATTEMPTS,
  DEFAULT_ATTEMPTS_OCTETS, First, Judged, judge, write_refusal,
};
use crate::{
  block::Reserved,
  cid::ConnectionId,
  connection::Path,
  endpoint::{
    Handle,
    used::{DEFAULT_USED_MOST, NoTokens, TwoPeriods, UsedTokens},
  },
  error::{NoMemory, TransportError},
  frame::{Frame, decode_frame},
  keys::{
    Crypto, MAX_TOKEN_LEN, Refused, ResetToken, TAG_LEN, TokenAges, TokenFor,
    levels::Levels,
    plain::{Plain, PlainHeader, PlainPacket},
    write_token,
  },
  packet::{PacketType, ProtectedPacket, decode_packet},
  time::Time,
  transport_params::EndpointRole,
};

#[cfg(feature = "simulation")]
use crate::simulation::{
  MARK_ATTEMPTS_EXPIRED, MARK_ATTEMPTS_FORGOTTEN, MARK_ATTEMPTS_MORE_REJECTED,
  MARK_ATTEMPTS_REJECTED_NO_ROOM, MARK_ATTEMPTS_RETRY_VALIDATED, MARKS,
};

/// Crypto wrapper whose `initial()` panics to prove `judge` never derives
/// Initial keys.
struct NoInitialCrypto(Plain);

impl Crypto for NoInitialCrypto {
  type Packet = PlainPacket;
  type Header = PlainHeader;

  fn initial(&self, _id: &ConnectionId, _side: EndpointRole) -> (PlainHeader, PlainPacket) {
    panic!("judge must never derive Initial packet keys");
  }

  fn retry_tag(&self, pseudo_packet: &[u8]) -> [u8; TAG_LEN] {
    self.0.retry_tag(pseudo_packet)
  }

  fn seal_token(&self, salt: &[u8; 16], octets: &mut [u8]) -> Result<(), Refused> {
    self.0.seal_token(salt, octets)
  }

  fn open_token(&self, salt: &[u8; 16], octets: &mut [u8]) -> Result<usize, Refused> {
    self.0.open_token(salt, octets)
  }

  fn reset_token(&self, id: &ConnectionId) -> ResetToken {
    self.0.reset_token(id)
  }
}

fn cid(bytes: &[u8]) -> ConnectionId {
  ConnectionId::from_slice(bytes).unwrap()
}

fn v4(last: u8, port: u16) -> SocketAddr {
  SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)), port)
}

fn t_s(secs: u64) -> Time {
  Time::from_nanos(secs.saturating_mul(1_000_000_000))
}

#[cfg(feature = "simulation")]
fn check_ok<A: Allocator>(attempts: &Attempts<A>) {
  assert_eq!(attempts.check(), Ok(()));
}

#[cfg(not(feature = "simulation"))]
fn check_ok<A: Allocator>(_attempts: &Attempts<A>) {}

// ── AttemptLimits defaults & memory budget ───────────────────────────────────

#[test]
fn attempt_limits_defaults_and_upfront_memory_budget() {
  let d = AttemptLimits::new();
  assert_eq!(d.attempts(), DEFAULT_ATTEMPTS);
  assert_eq!(d.datagrams(), DEFAULT_ATTEMPT_DATAGRAMS);
  assert_eq!(d.octets(), DEFAULT_ATTEMPTS_OCTETS);
  assert_eq!(d.age(), DEFAULT_ATTEMPT_AGE);
  assert_eq!(DEFAULT_USED_MOST, 65_536);

  let budget = Attempts::<Global>::memory(d, Reserved::NOTHING);
  assert_eq!(budget.pieces(), 1);
  assert!(budget.octets() <= (d.attempts() as usize) * 192);

  let two_budget = TwoPeriods::<Global>::memory(64, Reserved::NOTHING);
  assert_eq!(two_budget.pieces(), 2);

  assert!(matches!(
    Attempts::new_in(AttemptLimits::new().with_attempts(u32::MAX), Global),
    Err(NoMemory)
  ));
}

// ── Table rows: judge, begin, more, view, take, forget, expire, write_refusal ─

#[test]
fn row_judge_retry_address_replay_invalid_and_no_initial_keys() {
  let plain = Plain::new(42);
  let no_init = NoInitialCrypto(plain);
  let foreign = Plain::new(99);
  let ages = TokenAges::new()
    .with_retry(Duration::from_secs(15))
    .with_address(Duration::from_secs(60));
  let client = v4(10, 5000);
  let other_port = v4(10, 5001);
  let other_ip = v4(11, 5000);
  let odcid = cid(&[1, 2, 3, 4, 5, 6, 7, 8]);
  let retry_scid = cid(&[9, 8, 7, 6, 5, 4, 3, 2]);
  let date = 1_700_000_000u64;

  // Empty token -> None without calling UsedTokens or initial().
  let mut used = TwoPeriods::new_in(16, Duration::from_secs(60), [7; 16], Global).unwrap();
  assert_eq!(
    judge(&no_init, &[], client, &odcid, t_s(0), date, ages, &mut used),
    Judged::None
  );

  // Valid Retry token -> Validated { first_id: Some(odcid) }.
  let mut tok = [0u8; MAX_TOKEN_LEN];
  let salt_r = [0x11; 16];
  let rlen = write_token(
    &plain,
    &salt_r,
    &TokenFor::Retry {
      first_id: odcid,
      id: retry_scid,
    },
    client,
    date,
    &mut tok,
  )
  .unwrap();
  assert_eq!(
    judge(
      &no_init,
      &tok[..rlen],
      client,
      &retry_scid,
      t_s(1),
      date + 5,
      ages,
      &mut used,
    ),
    Judged::Validated {
      first_id: Some(odcid)
    }
  );

  // Retry token with wrong port, wrong IP, wrong DCID, or expired -> Invalid!
  assert_eq!(
    judge(
      &no_init,
      &tok[..rlen],
      other_port,
      &retry_scid,
      t_s(1),
      date + 5,
      ages,
      &mut used,
    ),
    Judged::Invalid
  );
  assert_eq!(
    judge(
      &no_init,
      &tok[..rlen],
      other_ip,
      &retry_scid,
      t_s(1),
      date + 5,
      ages,
      &mut used,
    ),
    Judged::Invalid
  );
  assert_eq!(
    judge(
      &no_init,
      &tok[..rlen],
      client,
      &odcid,
      t_s(1),
      date + 5,
      ages,
      &mut used,
    ),
    Judged::Invalid
  );
  assert_eq!(
    judge(
      &no_init,
      &tok[..rlen],
      client,
      &retry_scid,
      t_s(1),
      date + 20,
      ages,
      &mut used,
    ),
    Judged::Invalid
  );

  // Foreign-key token (cannot be opened) -> None (not Invalid).
  let flen = write_token(
    &foreign,
    &[0x22; 16],
    &TokenFor::Retry {
      first_id: odcid,
      id: retry_scid,
    },
    client,
    date,
    &mut tok,
  )
  .unwrap();
  assert_eq!(
    judge(
      &no_init,
      &tok[..flen],
      client,
      &retry_scid,
      t_s(1),
      date + 1,
      ages,
      &mut used,
    ),
    Judged::None
  );

  // Valid Address token (NEW_TOKEN): validated once, then replay returns None;
  // NoTokens always returns None; expired/wrong-IP Address token returns None.
  let salt_a = [0x33; 16];
  let alen = write_token(&plain, &salt_a, &TokenFor::Address, client, date, &mut tok).unwrap();
  assert_eq!(
    judge(
      &no_init,
      &tok[..alen],
      client,
      &odcid,
      t_s(2),
      date + 1,
      ages,
      &mut NoTokens,
    ),
    Judged::None
  );
  // Different port on same IP still works for Address token (RFC 9000 §8.1.3).
  assert_eq!(
    judge(
      &no_init,
      &tok[..alen],
      other_port,
      &odcid,
      t_s(2),
      date + 1,
      ages,
      &mut used,
    ),
    Judged::Validated { first_id: None }
  );
  // Replaying same Address token -> None!
  assert_eq!(
    judge(
      &no_init,
      &tok[..alen],
      client,
      &odcid,
      t_s(3),
      date + 2,
      ages,
      &mut used,
    ),
    Judged::None
  );
  // Wrong IP or expired Address token -> None (never Invalid).
  let salt_a2 = [0x34; 16];
  let alen2 = write_token(&plain, &salt_a2, &TokenFor::Address, client, date, &mut tok).unwrap();
  assert_eq!(
    judge(
      &no_init,
      &tok[..alen2],
      other_ip,
      &odcid,
      t_s(3),
      date + 1,
      ages,
      &mut used,
    ),
    Judged::None
  );
  assert_eq!(
    judge(
      &no_init,
      &tok[..alen2],
      client,
      &odcid,
      t_s(3),
      date + 120,
      ages,
      &mut used,
    ),
    Judged::None
  );
}

#[test]
fn row_attempts_lifecycle_retry_address_none_and_limits() {
  let limits = AttemptLimits::new()
    .with_attempts(3)
    .with_datagrams(2)
    .with_octets(5_000)
    .with_age(Duration::from_secs(10));
  let mut q = Attempts::new_in(limits, Global).unwrap();
  let path = Path::new(v4(1, 443), v4(2, 5000));
  let odcid = cid(&[1; 8]);
  let retry_scid = cid(&[2; 8]);
  let client_scid = cid(&[3; 8]);

  // Invalid judged never begins an attempt.
  assert_eq!(
    q.begin(
      t_s(1),
      100,
      path,
      First {
        to: retry_scid,
        from: client_scid
      },
      Judged::Invalid,
      1_200,
      Handle::new(0, 0),
    ),
    None
  );

  // 1. Retry validated: retry_id = first.to, first_id = orig, may_retry = false.
  let s1 = q
    .begin(
      t_s(1),
      101,
      path,
      First {
        to: retry_scid,
        from: client_scid,
      },
      Judged::Validated {
        first_id: Some(odcid),
      },
      1_200,
      Handle::new(1, 0),
    )
    .unwrap();
  let v1 = q.view(s1).unwrap();
  assert!(v1.is_validated());
  assert!(!v1.may_retry());
  assert_eq!(v1.at(), t_s(1));
  assert_eq!(v1.octets(), 1_200);
  assert_eq!(v1.path(), path);

  // 2. Address validated: validated, may_retry = false, no retry_id.
  let s2 = q
    .begin(
      t_s(2),
      102,
      path,
      First {
        to: odcid,
        from: client_scid,
      },
      Judged::Validated { first_id: None },
      1_200,
      Handle::new(2, 0),
    )
    .unwrap();
  let v2 = q.view(s2).unwrap();
  assert!(v2.is_validated());
  assert!(!v2.may_retry());

  // 3. No token: unvalidated, may_retry = true.
  let s3 = q
    .begin(
      t_s(3),
      103,
      path,
      First {
        to: odcid,
        from: client_scid,
      },
      Judged::None,
      1_200,
      Handle::new(3, 0),
    )
    .unwrap();
  let v3 = q.view(s3).unwrap();
  assert!(!v3.is_validated());
  assert!(v3.may_retry());

  // Attempt cap reached (3/3).
  assert!(!q.has_room(1_200));

  // more(): allows 2nd datagram up to octet limit (3600 + 1200 = 4800 <= 5000), rejects 3rd.
  assert!(q.more(s1, 1_200));
  assert_eq!(q.view(s1).unwrap().octets(), 2_400);
  assert!(!q.more(s1, 100)); // per-attempt datagram limit (2) reached
  assert!(!q.more(s2, 300)); // total octets 4800 + 300 = 5100 > 5000

  // take(s1): returns Accepted with Retry info and arrival time t_s(1).
  let a1 = q.take(s1).unwrap();
  assert_eq!(a1.first_id(), odcid);
  assert_eq!(a1.retry_id(), Some(retry_scid));
  assert_eq!(a1.client_id(), client_scid);
  assert!(a1.is_validated());
  assert_eq!(a1.at(), t_s(1));
  assert_eq!(a1.date(), 101);
  assert_eq!(q.view(s1), None);

  // take(s2): returns Accepted validated without Retry.
  let a2 = q.take(s2).unwrap();
  assert_eq!(a2.first_id(), odcid);
  assert_eq!(a2.retry_id(), None);
  assert!(a2.is_validated());

  // deadline() is now s3's deadline (3 + 10 = 13s).
  assert_eq!(q.deadline(), Some(t_s(13)));
  assert_eq!(q.expire(t_s(12)), None);
  assert_eq!(q.expire(t_s(13)), Some(Handle::new(3, 0)));
  assert_eq!(q.deadline(), None);
  assert!(q.has_room(5_000));
  check_ok(&q);
}

#[test]
fn row_write_refusal_seals_decodable_initial_close_including_20_byte_cids() {
  let plain = Plain::new(123);
  for (to_bytes, from_bytes, err) in [
    (&[1u8; 8][..], &[2u8; 8][..], TransportError::ConnectionRefused),
    (&[0xaa; 20][..], &[0xbb; 20][..], TransportError::InvalidToken),
  ] {
    let first = First {
      to: cid(to_bytes),
      from: cid(from_bytes),
    };

    // Short buffer returns 0.
    let mut tiny = [0u8; 16];
    assert_eq!(write_refusal(&plain, &first, err, &mut tiny), 0);

    let mut buf = [0u8; 128];
    let len = write_refusal(&plain, &first, err, &mut buf);
    assert!(len > 0);
    // Exact fit succeeds; one byte shorter returns 0.
    let mut exact = [0u8; 128];
    assert_eq!(write_refusal(&plain, &first, err, &mut exact[..len - 1]), 0);
    assert_eq!(write_refusal(&plain, &first, err, &mut exact[..len]), len);

    // Client opens server's Initial using first.to!
    let (hdr_keys, pkt_keys) = plain.initial(&first.to, EndpointRole::Client);
    let mut levels = Levels::<Plain>::new();
    levels.install_initial(hdr_keys, pkt_keys);
    let (_, pkt) = decode_packet(&buf[..len], 0).unwrap();
    let ProtectedPacket::Initial(init) = pkt else {
      panic!("expected Initial packet");
    };
    // DCID and SCID are swapped!
    assert_eq!(init.dcid(), first.from);
    assert_eq!(init.scid(), first.to);
    assert!(init.token().is_empty());

    let mut work = [0u8; 128];
    work[..len].copy_from_slice(&buf[..len]);
    let opened = levels
      .open(
        t_s(0),
        Duration::ZERO,
        PacketType::Initial,
        init.protected_offset(),
        None,
        &mut work[..len],
      )
      .expect("client Initial keys open refusal packet");
    assert_eq!(opened.number(), 0);
    let payload = &work[opened.payload()];
    let (_, frame) = decode_frame(payload).unwrap();
    let Frame::ConnectionClose(close) = frame else {
      panic!("expected CONNECTION_CLOSE");
    };
    assert!(!close.is_application());
    assert_eq!(close.error_code(), err.code());
    assert_eq!(close.frame_type(), Some(0));
    assert!(close.reason().is_empty());
  }
}

#[test]
fn flood_of_one_hundred_thousand_first_packets_bounds_memory_and_clears_after_age() {
  let flood: u32 = if cfg!(miri) { 64 } else { 100_000 };
  let limits = AttemptLimits::new()
    .with_attempts(32)
    .with_datagrams(4)
    .with_octets(32 * 1_200)
    .with_age(Duration::from_secs(10));
  let mut q = Attempts::new_in(limits, Global).unwrap();
  let path = Path::new(v4(1, 443), v4(9, 6000));
  let first = First {
    to: cid(&[1; 8]),
    from: cid(&[2; 8]),
  };

  let mut accepted_into_queue = 0u32;
  for i in 0..flood {
    let at = Time::from_nanos(u64::from(i));
    if q.has_room(1_200) {
      let s = q.begin(at, 1_700_000_000, path, first, Judged::None, 1_200, Handle::new(i, 0));
      assert!(s.is_some());
      accepted_into_queue += 1;
    }
  }
  assert_eq!(accepted_into_queue, 32);
  assert!(!q.has_room(1_200));

  // Behind `age`, every single place expires cleanly.
  let after_age = Time::from_nanos(u64::from(flood)).saturating_add(limits.age());
  let mut expired = 0u32;
  while q.expire(after_age).is_some() {
    expired += 1;
  }
  assert_eq!(expired, 32);
  assert_eq!(q.deadline(), None);
  assert!(q.has_room(32 * 1_200));
  check_ok(&q);
}

#[test]
fn two_periods_rotation_capacity_and_two_period_clear() {
  let mut tp = TwoPeriods::new_in(3, Duration::from_secs(10), [9; 16], Global).unwrap();
  assert!(tp.take(&[1; 16], t_s(0)));
  assert!(!tp.take(&[1; 16], t_s(0)));
  assert!(tp.take(&[2; 16], t_s(5)));
  assert!(tp.take(&[3; 16], t_s(9)));
  // Current period full (3/3): 4th distinct salt is refused.
  assert!(!tp.take(&[4; 16], t_s(9)));

  // Rotate one period (t = 10s): old salts stay rejected in previous; fresh slots open.
  assert!(!tp.take(&[3; 16], t_s(10)));
  assert!(tp.take(&[4; 16], t_s(10)));

  // Rotate another period (t = 20s): [1..3] forgotten, [4] still rejected in previous.
  assert!(!tp.take(&[4; 16], t_s(20)));
  assert!(tp.take(&[1; 16], t_s(20)));

  // Jump two full periods (t = 45s): both tables cleared.
  assert!(tp.take(&[1; 16], t_s(45)));
  assert!(tp.take(&[4; 16], t_s(45)));
}

// ── Regression tests for named mistakes ──────────────────────────────────────

#[test]
fn mistake_01_limits_enforced_before_admission() {
  // Limits must reject excess attempts immediately before admitting past the cap.
  let limits = AttemptLimits::new().with_attempts(2).with_octets(1_200);
  let mut q = Attempts::new_in(limits, Global).unwrap();
  let path = Path::new(v4(1, 443), v4(2, 5000));
  let first = First {
    to: cid(&[1; 8]),
    from: cid(&[2; 8]),
  };
  assert!(
    q.begin(
      t_s(0),
      100,
      path,
      first,
      Judged::None,
      1_200,
      Handle::new(0, 0),
    )
    .is_some()
  );
  assert_eq!(
    q.begin(
      t_s(0),
      100,
      path,
      first,
      Judged::None,
      1_200,
      Handle::new(1, 0),
    ),
    None
  );
  check_ok(&q);
}

#[test]
fn mistake_02_arrival_timestamp_preserved_on_take() {
  // Accepted::at() must remain the attempt's arrival time, not the time of take().
  let mut q = Attempts::new_in(AttemptLimits::new().with_attempts(2), Global).unwrap();
  let path = Path::new(v4(1, 443), v4(2, 5000));
  let first = First {
    to: cid(&[1; 8]),
    from: cid(&[2; 8]),
  };
  let slot = q
    .begin(
      t_s(42),
      1_700_000_042,
      path,
      first,
      Judged::None,
      1_200,
      Handle::new(0, 0),
    )
    .expect("begin failed");
  let acc = q.take(slot).expect("take failed");
  assert_eq!(acc.at(), t_s(42));
  check_ok(&q);
}

#[test]
fn mistake_03_token_rejected_across_period_boundary() {
  // A token taken right before a period boundary must remain rejected right after it.
  let mut tp = TwoPeriods::new_in(8, Duration::from_secs(10), [3; 16], Global).unwrap();
  assert!(tp.take(&[0xaa; 16], t_s(9)));
  assert!(!tp.take(&[0xaa; 16], t_s(10)));
}

#[test]
fn mistake_04a_octets_returned_on_take() {
  let limits = AttemptLimits::new()
    .with_attempts(2)
    .with_octets(1_200)
    .with_age(Duration::from_secs(5));
  let mut q = Attempts::new_in(limits, Global).unwrap();
  let path = Path::new(v4(1, 443), v4(2, 5000));
  let first = First {
    to: cid(&[1; 8]),
    from: cid(&[2; 8]),
  };
  let slot = q
    .begin(
      t_s(0),
      100,
      path,
      first,
      Judged::None,
      1_200,
      Handle::new(0, 0),
    )
    .expect("begin failed");
  assert!(q.take(slot).is_some());
  assert!(q.has_room(1_200));
  check_ok(&q);
}

#[test]
fn mistake_04b_octets_returned_on_forget() {
  let limits = AttemptLimits::new()
    .with_attempts(2)
    .with_octets(1_200)
    .with_age(Duration::from_secs(5));
  let mut q = Attempts::new_in(limits, Global).unwrap();
  let path = Path::new(v4(1, 443), v4(2, 5000));
  let first = First {
    to: cid(&[1; 8]),
    from: cid(&[2; 8]),
  };
  let slot = q
    .begin(
      t_s(0),
      100,
      path,
      first,
      Judged::None,
      1_200,
      Handle::new(0, 0),
    )
    .expect("begin failed");
  assert!(q.forget(slot).is_some());
  assert!(q.has_room(1_200));
  check_ok(&q);
}

#[test]
fn mistake_04c_octets_returned_on_expire() {
  let limits = AttemptLimits::new()
    .with_attempts(2)
    .with_octets(1_200)
    .with_age(Duration::from_secs(5));
  let mut q = Attempts::new_in(limits, Global).unwrap();
  let path = Path::new(v4(1, 443), v4(2, 5000));
  let first = First {
    to: cid(&[1; 8]),
    from: cid(&[2; 8]),
  };
  let _ = q
    .begin(
      t_s(0),
      100,
      path,
      first,
      Judged::None,
      1_200,
      Handle::new(0, 0),
    )
    .expect("begin failed");
  assert!(q.expire(t_s(5)).is_some());
  assert!(q.has_room(1_200));
  check_ok(&q);
}

#[test]
fn mistake_05_judge_preserves_port_for_retry_token() {
  // judge() must include the client port when checking a Retry token.
  let plain = Plain::new(77);
  let ages = TokenAges::new();
  let mut tok = [0u8; MAX_TOKEN_LEN];
  let odcid = cid(&[1; 8]);
  let retry_scid = cid(&[2; 8]);
  let orig_addr = v4(5, 5000);
  let diff_port = v4(5, 5001);
  let len = write_token(
    &plain,
    &[5; 16],
    &TokenFor::Retry {
      first_id: odcid,
      id: retry_scid,
    },
    orig_addr,
    1_700_000_000,
    &mut tok,
  )
  .unwrap();
  let mut used = NoTokens;
  assert_eq!(
    judge(
      &plain,
      &tok[..len],
      orig_addr,
      &retry_scid,
      t_s(0),
      1_700_000_001,
      ages,
      &mut used,
    ),
    Judged::Validated {
      first_id: Some(odcid),
    }
  );
  assert_eq!(
    judge(
      &plain,
      &tok[..len],
      diff_port,
      &retry_scid,
      t_s(0),
      1_700_000_001,
      ages,
      &mut used,
    ),
    Judged::Invalid
  );
}

// ── Simulation marks & canonical digest ──────────────────────────────────────

#[cfg(feature = "simulation")]
#[test]
fn all_five_attempts_marks_are_reachable_and_named() {
  let limits = AttemptLimits::new()
    .with_attempts(2)
    .with_datagrams(1)
    .with_octets(2_400)
    .with_age(Duration::from_secs(5));
  let mut q = Attempts::new_in(limits, Global).unwrap();
  let path = Path::new(v4(1, 443), v4(2, 5000));
  let first = First {
    to: cid(&[1; 8]),
    from: cid(&[2; 8]),
  };

  let s1 = q
    .begin(
      t_s(0),
      100,
      path,
      first,
      Judged::Validated {
        first_id: Some(cid(&[9; 8])),
      },
      1_200,
      Handle::new(0, 0),
    )
    .unwrap();
  let s2 = q
    .begin(t_s(1), 101, path, first, Judged::None, 1_200, Handle::new(1, 0))
    .unwrap();
  // rejected_no_room
  assert_eq!(
    q.begin(t_s(1), 101, path, first, Judged::None, 1_200, Handle::new(2, 0)),
    None
  );
  // more_rejected
  assert!(!q.more(s1, 100));
  // forgotten
  assert_eq!(q.forget(s2), Some(Handle::new(1, 0)));
  // expired
  assert_eq!(q.expire(t_s(5)), Some(Handle::new(0, 0)));

  let seen = q.marks();
  assert_eq!(q.marks(), 0);
  let all = MARK_ATTEMPTS_REJECTED_NO_ROOM
    | MARK_ATTEMPTS_MORE_REJECTED
    | MARK_ATTEMPTS_EXPIRED
    | MARK_ATTEMPTS_RETRY_VALIDATED
    | MARK_ATTEMPTS_FORGOTTEN;
  assert_eq!(seen & all, all);

  for bit in [
    MARK_ATTEMPTS_REJECTED_NO_ROOM,
    MARK_ATTEMPTS_MORE_REJECTED,
    MARK_ATTEMPTS_EXPIRED,
    MARK_ATTEMPTS_RETRY_VALIDATED,
    MARK_ATTEMPTS_FORGOTTEN,
  ] {
    let idx = bit.trailing_zeros() as usize;
    assert!(MARKS[idx].starts_with("attempts."), "idx={idx}");
  }
}

#[cfg(feature = "simulation")]
#[test]
fn digest_is_deterministic_and_sensitive_to_state() {
  let limits = AttemptLimits::new().with_attempts(4);
  let mut a = Attempts::new_in(limits, Global).unwrap();
  let mut b = Attempts::new_in(limits, Global).unwrap();
  assert_eq!(a.digest(), b.digest());

  let path = Path::new(v4(1, 443), v4(2, 5000));
  let first = First {
    to: cid(&[1; 8]),
    from: cid(&[2; 8]),
  };
  let sa = a
    .begin(t_s(1), 100, path, first, Judged::None, 1_200, Handle::new(0, 0))
    .unwrap();
  assert_ne!(a.digest(), b.digest());
  let sb = b
    .begin(t_s(1), 100, path, first, Judged::None, 1_200, Handle::new(0, 0))
    .unwrap();
  assert_eq!(sa, sb);
  assert_eq!(a.digest(), b.digest());
}

#[cfg(feature = "simulation")]
#[test]
fn digest_distinguishes_free_list_order() {
  let limits = AttemptLimits::new().with_attempts(3);
  let mut a = Attempts::new_in(limits, Global).unwrap();
  let mut b = Attempts::new_in(limits, Global).unwrap();
  let path = Path::new(v4(1, 443), v4(2, 5000));
  let first = First {
    to: cid(&[1; 8]),
    from: cid(&[2; 8]),
  };

  let mut slots_a = [0u32; 3];
  let mut slots_b = [0u32; 3];
  for i in 0..3u32 {
    slots_a[i as usize] = a
      .begin(
        t_s(u64::from(i)),
        100,
        path,
        first,
        Judged::None,
        1_200,
        Handle::new(i, 0),
      )
      .unwrap();
    slots_b[i as usize] = b
      .begin(
        t_s(u64::from(i)),
        100,
        path,
        first,
        Judged::None,
        1_200,
        Handle::new(i, 0),
      )
      .unwrap();
  }

  // Return the three slots in two orders with the same head (`0`) but different
  // tails (`0 -> 1 -> 2` vs `0 -> 2 -> 1`).
  for slot in [slots_a[2], slots_a[1], slots_a[0]] {
    assert!(a.forget(slot).is_some());
  }
  for slot in [slots_b[1], slots_b[2], slots_b[0]] {
    assert!(b.forget(slot).is_some());
  }
  check_ok(&a);
  check_ok(&b);

  assert_ne!(a.digest(), b.digest());

  // The next two begin() calls hand out different slot pairs because of the
  // free-list tail order.
  let a_pair = (
    a.begin(t_s(10), 100, path, first, Judged::None, 1_200, Handle::new(10, 0))
      .unwrap(),
    a.begin(t_s(11), 100, path, first, Judged::None, 1_200, Handle::new(11, 0))
      .unwrap(),
  );
  let b_pair = (
    b.begin(t_s(10), 100, path, first, Judged::None, 1_200, Handle::new(10, 0))
      .unwrap(),
    b.begin(t_s(11), 100, path, first, Judged::None, 1_200, Handle::new(11, 0))
      .unwrap(),
  );
  assert_ne!(a_pair, b_pair);
  assert_eq!(a_pair.0, b_pair.0);
  assert_ne!(a_pair.1, b_pair.1);
}

// ── Independent second model (10,000 seeds × 200 steps) ──────────────────────

struct Rng(u64);

impl Rng {
  fn next(&mut self) -> u64 {
    let mut x = self.0;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    self.0 = x;
    x
  }

  fn range(&mut self, upper: u64) -> u64 {
    self.next() % upper
  }
}

struct ModelAttempt {
  path: Path,
  at: Time,
  date: u64,
  first_id: ConnectionId,
  client_id: ConnectionId,
  retry_id: Option<ConnectionId>,
  is_validated: bool,
  may_retry: bool,
  octets: usize,
  datagrams: u8,
  handle: Handle,
}

struct ReferenceAttempts {
  limits: AttemptLimits,
  order: VecDeque<u32>,
  map: HashMap<u32, ModelAttempt>,
  total_octets: usize,
}

impl ReferenceAttempts {
  fn new(limits: AttemptLimits) -> Self {
    Self {
      limits,
      order: VecDeque::new(),
      map: HashMap::new(),
      total_octets: 0,
    }
  }

  fn has_room(&self, octets: usize) -> bool {
    (self.map.len() as u32) < self.limits.attempts()
      && self.limits.datagrams() > 0
      && self
        .total_octets
        .checked_add(octets)
        .is_some_and(|s| s <= self.limits.octets())
  }

  #[allow(clippy::too_many_arguments)]
  fn begin(
    &mut self,
    at: Time,
    date: u64,
    path: Path,
    first: First,
    judged: Judged,
    octets: usize,
    handle: Handle,
    real_slot: Option<u32>,
  ) {
    if !self.has_room(octets) || matches!(judged, Judged::Invalid) {
      assert!(real_slot.is_none());
      return;
    }
    let slot = real_slot.expect("real begin must succeed when model has room");
    assert!(!self.map.contains_key(&slot));
    let (is_validated, may_retry, first_id, retry_id) = match judged {
      Judged::None => (false, true, first.to, None),
      Judged::Validated { first_id: None } => (true, false, first.to, None),
      Judged::Validated {
        first_id: Some(orig),
      } => (true, false, orig, Some(first.to)),
      Judged::Invalid => unreachable!(),
    };
    self.order.push_back(slot);
    self.map.insert(
      slot,
      ModelAttempt {
        path,
        at,
        date,
        first_id,
        client_id: first.from,
        retry_id,
        is_validated,
        may_retry,
        octets,
        datagrams: 1,
        handle,
      },
    );
    self.total_octets += octets;
  }

  fn more(&mut self, slot: u32, octets: usize) -> bool {
    let Some(e) = self.map.get_mut(&slot) else {
      return false;
    };
    if e.datagrams >= self.limits.datagrams() {
      return false;
    }
    let Some(sum) = self.total_octets.checked_add(octets) else {
      return false;
    };
    if sum > self.limits.octets() {
      return false;
    }
    e.datagrams += 1;
    e.octets += octets;
    self.total_octets = sum;
    true
  }

  fn take(&mut self, slot: u32) -> Option<crate::endpoint::Accepted> {
    let e = self.map.remove(&slot)?;
    self.order.retain(|&s| s != slot);
    self.total_octets -= e.octets;
    let mut acc = crate::endpoint::Accepted::new(e.path, e.first_id, e.client_id, e.at, e.date);
    if let Some(r) = e.retry_id {
      acc = acc.with_retry(r);
    } else if e.is_validated {
      acc = acc.with_validated();
    }
    Some(acc)
  }

  fn forget(&mut self, slot: u32) -> Option<Handle> {
    let e = self.map.remove(&slot)?;
    self.order.retain(|&s| s != slot);
    self.total_octets -= e.octets;
    Some(e.handle)
  }

  fn deadline(&self) -> Option<Time> {
    let &head = self.order.front()?;
    let e = self.map.get(&head)?;
    Some(e.at.saturating_add(self.limits.age()))
  }

  fn expire(&mut self, now: Time) -> Option<Handle> {
    if self.deadline().is_some_and(|dl| now >= dl) {
      let head = *self.order.front()?;
      self.forget(head)
    } else {
      None
    }
  }
}

#[test]
fn second_model_equivalence_over_ten_thousand_seeds() {
  let seeds: u64 = if cfg!(miri) { 64 } else { 10_000 };
  let steps: usize = if cfg!(miri) { 40 } else { 200 };

  for seed in 1..=seeds {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x517c_c1b7_2722_0a95);
    let max_att = (rng.range(6) + 1) as u32;
    let max_dg = (rng.range(4) + 1) as u8;
    let max_oct = (rng.range(8_000) + 1_200) as usize;
    let age = Duration::from_secs(rng.range(8) + 1);
    let limits = AttemptLimits::new()
      .with_attempts(max_att)
      .with_datagrams(max_dg)
      .with_octets(max_oct)
      .with_age(age);

    let mut real = Attempts::new_in(limits, Global).unwrap();
    let mut model = ReferenceAttempts::new(limits);
    let mut now_ns = 1_000_000u64;
    let mut next_h = 0u32;

    for step in 0..steps {
      now_ns = now_ns.saturating_add(rng.range(1_500_000_000));
      let now = Time::from_nanos(now_ns);
      let slot = rng.range(u64::from(max_att) + 2) as u32;
      let octets = (rng.range(2_000) + 100) as usize;

      match rng.range(8) {
        0..=2 => {
          let path = Path::new(v4(1, 443), v4((rng.range(8) + 2) as u8, 5000));
          let first = First {
            to: cid(&[step as u8, 1, 2, 3, 4, 5, 6, 7]),
            from: cid(&[seed as u8, 8, 7, 6, 5, 4, 3, 2]),
          };
          let judged = match rng.range(4) {
            0 => Judged::None,
            1 => Judged::Validated { first_id: None },
            2 => Judged::Validated {
              first_id: Some(cid(&[9; 8])),
            },
            _ => Judged::Invalid,
          };
          let h = Handle::new(next_h, 0);
          next_h += 1;
          assert_eq!(real.has_room(octets), model.has_room(octets));
          let rs = real.begin(now, 1_700_000_000 + step as u64, path, first, judged, octets, h);
          model.begin(now, 1_700_000_000 + step as u64, path, first, judged, octets, h, rs);
        }
        3 => {
          assert_eq!(real.more(slot, octets), model.more(slot, octets));
        }
        4 => {
          let rv = real.view(slot);
          let mv = model.map.get(&slot);
          assert_eq!(rv.is_some(), mv.is_some());
          if let (Some(r), Some(m)) = (rv, mv) {
            assert_eq!(r.path(), m.path);
            assert_eq!(r.is_validated(), m.is_validated);
            assert_eq!(r.may_retry(), m.may_retry);
            assert_eq!(r.at(), m.at);
            assert_eq!(r.octets(), m.octets);
          }
        }
        5 => {
          assert_eq!(real.take(slot), model.take(slot));
        }
        6 => {
          assert_eq!(real.forget(slot), model.forget(slot));
        }
        _ => {
          let fire = if rng.range(2) == 0 {
            model.deadline().unwrap_or(now).max(now)
          } else {
            now
          };
          now_ns = fire.as_nanos();
          assert_eq!(real.expire(fire), model.expire(fire));
        }
      }

      check_ok(&real);
      assert_eq!(real.deadline(), model.deadline());
    }
  }
}
