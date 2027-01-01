use core::time::Duration;

use crate::{
  connection::end::{End, Reason, State},
  error::TransportError,
  packet::PacketType,
  time::Time,
};

fn ms(v: u64) -> Duration {
  Duration::from_millis(v)
}

fn s(v: u64) -> Duration {
  Duration::from_secs(v)
}

fn t_ms(v: u64) -> Time {
  Time::from_nanos(v.saturating_mul(1_000_000))
}

fn t_s(v: u64) -> Time {
  Time::from_nanos(v.saturating_mul(1_000_000_000))
}

#[cfg(feature = "simulation")]
fn check_ok(end: &End) {
  assert_eq!(end.check(), Ok(()));
}

#[cfg(not(feature = "simulation"))]
fn check_ok(_end: &End) {}

#[test]
fn closing_and_draining_suppress_earlier_handshake_idle_and_keep_alive_timers() {
  // Closing: 3*PTO = 15s is later than keep-alive (1s), handshake_most (1.5s), and idle (2s).
  let mut closing = End::new(t_s(0), s(2), Some(s(1)), ms(1_500));
  closing.opened(t_s(0), true);
  closing.close(t_s(0), s(5), Reason::OursApplication { code: 9 });
  assert_eq!(closing.state(), State::Closing);
  assert_eq!(closing.deadline(s(5)), Some(t_s(15)));

  // Passing keep-alive, handshake_most, and idle deadlines must not fire any of them.
  closing.handle_deadline(t_s(2), s(5));
  assert_eq!(closing.state(), State::Closing);
  assert!(!closing.owes_ping());
  assert_eq!(
    closing.take_closed(),
    Some(Reason::OursApplication { code: 9 })
  );
  check_ok(&closing);

  // Draining: same suppression of earlier keep-alive, handshake_most, and idle timers.
  let mut draining = End::new(t_s(0), s(2), Some(s(1)), ms(1_500));
  draining.confirmed();
  draining.came(
    t_s(0),
    s(5),
    Reason::PeerTransport {
      error: TransportError::NoError,
      frame: 0,
    },
  );
  assert_eq!(draining.state(), State::Draining);
  assert_eq!(draining.deadline(s(5)), Some(t_s(15)));
  draining.handle_deadline(t_s(3), s(5));
  assert_eq!(draining.state(), State::Draining);
  assert!(!draining.owes_ping());
  check_ok(&draining);
}

#[test]
fn closing_and_draining_expire_at_three_pto_to_silent_over() {
  for enter_closing in [true, false] {
    let mut end = End::new(t_s(0), s(30), Some(s(5)), s(10));
    end.opened(t_s(1), true);
    if enter_closing {
      end.close(t_s(2), ms(400), Reason::OursApplication { code: 12 });
      assert_eq!(end.state(), State::Closing);
    } else {
      end.came(t_s(2), ms(400), Reason::PeerApplication { code: 12 });
      assert_eq!(end.state(), State::Draining);
    }

    // 1 ns before 3*PTO (3.2s): still active.
    let just_before = Time::from_nanos(3_200_000_000 - 1);
    end.handle_deadline(just_before, ms(400));
    assert_ne!(end.state(), State::Over);

    // At exact 3*PTO: transitions to Over, emits no frame, leaves no timer armed.
    end.handle_deadline(t_ms(3_200), ms(400));
    assert_eq!(end.state(), State::Over);
    assert!(!end.owes_close());
    assert!(!end.owes_ping());
    assert_eq!(end.deadline(ms(400)), None);
    for kind in [
      PacketType::Initial,
      PacketType::Handshake,
      PacketType::ZeroRtt,
      PacketType::OneRtt,
    ] {
      assert_eq!(end.frame(kind, 128, b"bye"), None);
    }

    // Further activity after Over cannot re-arm close or deadlines.
    end.opened(t_s(4), true);
    end.sent(t_s(5), true);
    end.close(t_s(6), ms(400), Reason::OursApplication { code: 99 });
    end.came(t_s(7), ms(400), Reason::Reset);
    assert_eq!(end.state(), State::Over);
    assert!(!end.owes_close());
    assert_eq!(end.deadline(ms(400)), None);
    check_ok(&end);
  }
}

#[test]
fn aead_limit_stop_enters_over_immediately_without_closing_flight() {
  let mut end = End::new(t_s(0), s(30), Some(s(5)), s(10));
  end.completed();
  end.confirmed();
  end.sent(t_s(1), true);
  end.opened(t_s(2), true);

  let reason = Reason::OursTransport {
    error: TransportError::AeadLimitReached,
    frame: 0,
  };
  end.stop(reason);
  assert_eq!(end.state(), State::Over);
  assert!(!end.owes_close());
  assert!(!end.owes_ping());
  assert_eq!(end.deadline(ms(200)), None);
  for kind in [
    PacketType::Initial,
    PacketType::Handshake,
    PacketType::ZeroRtt,
    PacketType::OneRtt,
  ] {
    assert_eq!(end.frame(kind, 128, b""), None);
  }
  assert_eq!(end.take_closed(), Some(reason));
  assert_eq!(end.take_closed(), None);
  check_ok(&end);
}

#[test]
fn closing_retains_unsent_close_until_three_pto_expiry() {
  let mut end = End::new(t_s(0), s(30), None, s(10));
  end.opened(t_s(1), true);
  end.close(t_s(2), ms(300), Reason::OursApplication { code: 5 });
  assert_eq!(end.state(), State::Closing);
  assert!(end.owes_close());

  // Never call close_sent(); owed close persists until 3*PTO (2.9s).
  end.handle_deadline(t_ms(2_899), ms(300));
  assert_eq!(end.state(), State::Closing);
  assert!(end.owes_close());

  end.handle_deadline(t_ms(2_900), ms(300));
  assert_eq!(end.state(), State::Over);
  assert!(!end.owes_close());
  assert_eq!(end.deadline(ms(300)), None);
  check_ok(&end);
}

#[test]
fn closing_to_draining_stops_all_further_close_retransmissions() {
  let mut end = End::new(t_s(0), s(30), None, s(10));
  end.opened(t_s(1), true);
  end.close(t_s(2), s(1), Reason::OursApplication { code: 7 });
  assert!(end.owes_close());

  // Receiving peer CONNECTION_CLOSE transitions to Draining and clears owes_close.
  end.came(
    t_ms(2_100),
    s(1),
    Reason::PeerTransport {
      error: TransportError::NoError,
      frame: 0,
    },
  );
  assert_eq!(end.state(), State::Draining);
  assert!(!end.owes_close());

  // Subsequent incoming packets on the active path must never re-arm close.
  for i in 1u64..=16 {
    end.opened(t_ms(2_100 + i), true);
    assert!(!end.owes_close(), "draining re-armed close on packet {i}");
  }
  check_ok(&end);
}

#[test]
fn insufficient_room_returns_none_and_leaves_close_owed() {
  let mut end = End::new(t_s(0), s(30), Some(s(2)), s(10));
  end.completed();
  end.confirmed();
  end.sent(t_s(1), true);
  end.close(t_s(2), ms(200), Reason::OursApplication { code: 0x42 });
  assert!(end.owes_close());
  assert!(!end.owes_ping());

  // Buffer too small for the close frame returns None and keeps close owed.
  assert_eq!(end.frame(PacketType::OneRtt, 2, b"reason"), None);
  assert!(end.owes_close());
  assert!(!end.owes_ping());

  // Once enough room is available, the close frame builds cleanly.
  let frame = end
    .frame(PacketType::OneRtt, 64, b"reason")
    .expect("close frame fits");
  assert!(frame.is_application());
  assert_eq!(frame.error_code(), 0x42);
  assert_eq!(frame.reason(), b"reason");
  check_ok(&end);
}

#[test]
fn idle_timeout_negotiated_symmetrically_both_directions() {
  let pto = ms(100);

  // Ours smaller than peer's -> ours wins.
  let mut a = End::new(t_s(0), s(4), None, s(60));
  a.completed();
  a.peer_idle(s(10));
  assert_eq!(a.deadline(pto), Some(t_s(4)));

  // Peer's smaller than ours -> peer's wins.
  let mut b = End::new(t_s(0), s(10), None, s(60));
  b.completed();
  b.peer_idle(s(4));
  assert_eq!(b.deadline(pto), Some(t_s(4)));

  // One zero, one non-zero -> non-zero wins in either role.
  let mut c = End::new(t_s(0), s(6), None, s(60));
  c.completed();
  c.peer_idle(Duration::ZERO);
  assert_eq!(c.deadline(pto), Some(t_s(6)));

  let mut d = End::new(t_s(0), Duration::ZERO, None, s(60));
  d.completed();
  d.peer_idle(s(6));
  assert_eq!(d.deadline(pto), Some(t_s(6)));

  check_ok(&a);
  check_ok(&b);
  check_ok(&c);
  check_ok(&d);
}

#[test]
fn zero_pto_still_computes_and_expires_negotiated_idle_timeout() {
  let mut end = End::new(t_s(0), s(5), None, s(60));
  end.completed();
  end.peer_idle(s(3));
  assert_eq!(end.deadline(Duration::ZERO), Some(t_s(3)));

  end.handle_deadline(t_ms(2_999), Duration::ZERO);
  assert_eq!(end.state(), State::Open);

  end.handle_deadline(t_s(3), Duration::ZERO);
  assert_eq!(end.state(), State::Over);
  assert!(!end.owes_close());
  assert_eq!(end.take_closed(), Some(Reason::Idle));
  assert_eq!(end.deadline(Duration::ZERO), None);
  check_ok(&end);
}

#[test]
fn both_zero_idle_never_expires_even_after_long_silence() {
  let mut end = End::new(t_s(0), Duration::ZERO, None, s(10));
  end.completed();
  end.peer_idle(Duration::ZERO);
  assert_eq!(end.deadline(ms(200)), None);

  end.handle_deadline(t_s(1_000_000), ms(200));
  assert_eq!(end.state(), State::Open);
  assert_eq!(end.take_closed(), None);
  check_ok(&end);
}

#[test]
fn idle_below_three_pto_stays_open_past_agreed_and_closes_at_three_pto() {
  let pto = ms(1_500); // 3*PTO = 4.5s > agreed 2s
  let mut end = End::new(t_s(0), s(10), None, s(60));
  end.completed();
  end.peer_idle(s(2));
  assert_eq!(end.deadline(pto), Some(t_ms(4_500)));

  // Past raw negotiated 2s and 1 ms before 3*PTO: still Open.
  end.handle_deadline(t_s(2), pto);
  assert_eq!(end.state(), State::Open);
  end.handle_deadline(t_ms(4_499), pto);
  assert_eq!(end.state(), State::Open);

  // At 3*PTO: silently Over with Idle.
  end.handle_deadline(t_ms(4_500), pto);
  assert_eq!(end.state(), State::Over);
  assert!(!end.owes_close());
  assert_eq!(end.take_closed(), Some(Reason::Idle));
  check_ok(&end);
}
