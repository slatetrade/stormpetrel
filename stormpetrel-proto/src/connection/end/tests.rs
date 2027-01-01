use core::time::Duration;

use super::{End, Planted, Reason, State};
use crate::{error::TransportError, frame::Frame, packet::PacketType, time::Time, varint};

#[cfg(feature = "simulation")]
use crate::simulation::{
  MARK_END_CLOSE_WITHOUT_ACTIVITY_OVER, MARK_END_CLOSING_EXPONENTIAL_REPLY,
  MARK_END_CLOSING_TO_DRAINING, MARK_END_HANDSHAKE_TIMEOUT, MARK_END_KEEP_ALIVE_OWED, MARKS,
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

// ── State transition table rows ──────────────────────────────────────────────

#[test]
fn row_close_without_activity_goes_straight_to_over() {
  let mut end = End::new(t_s(1), s(30), Some(s(5)), s(10));
  end.close(t_s(1), ms(300), Reason::OursApplication { code: 7 });
  assert_eq!(end.state(), State::Over);
  assert!(!end.owes_close());
  assert!(!end.owes_ping());
  assert_eq!(end.deadline(ms(300)), None);
  assert_eq!(end.take_closed(), Some(Reason::OursApplication { code: 7 }));
  assert_eq!(end.take_closed(), None);
  check_ok(&end);
}

#[test]
fn row_close_from_open_after_sent_or_opened_enters_closing_for_three_pto() {
  for via_sent in [true, false] {
    let mut end = End::new(t_s(1), s(30), Some(s(5)), s(10));
    if via_sent {
      end.sent(t_s(2), true);
    } else {
      end.opened(t_s(2), true);
    }
    end.close(t_s(3), ms(400), Reason::OursApplication { code: 42 });
    assert_eq!(end.state(), State::Closing);
    assert!(end.owes_close());
    assert!(!end.owes_ping());
    // 3 + 3 * 0.4s = 4.2s
    assert_eq!(end.deadline(ms(400)), Some(t_ms(4_200)));
    // Changing PTO later does not shift Closing deadline.
    assert_eq!(end.deadline(ms(9_000)), Some(t_ms(4_200)));
    assert_eq!(
      end.take_closed(),
      Some(Reason::OursApplication { code: 42 })
    );
    assert_eq!(end.take_closed(), None);

    // Subsequent close() in Closing is ignored; first reason stays.
    end.close(
      t_s(4),
      ms(5_000),
      Reason::OursTransport {
        error: TransportError::InternalError,
        frame: 1,
      },
    );
    assert_eq!(end.state(), State::Closing);
    assert_eq!(end.deadline(ms(400)), Some(t_ms(4_200)));

    // Before expiry: still Closing.
    end.handle_deadline(t_ms(4_199), ms(400));
    assert_eq!(end.state(), State::Closing);

    // At expiry: Over, nothing owed, no deadline.
    end.handle_deadline(t_ms(4_200), ms(400));
    assert_eq!(end.state(), State::Over);
    assert!(!end.owes_close());
    assert_eq!(end.deadline(ms(400)), None);
    assert_eq!(end.take_closed(), None);
    check_ok(&end);
  }
}

#[test]
fn row_came_peer_close_from_open_enters_draining_with_single_no_error_answer() {
  for peer_reason in [
    Reason::PeerApplication { code: 99 },
    Reason::PeerTransport {
      error: TransportError::ProtocolViolation,
      frame: 0x06,
    },
  ] {
    let mut end = End::new(t_s(0), s(30), Some(s(5)), s(10));
    end.confirmed();
    end.came(t_s(2), ms(250), peer_reason);
    assert_eq!(end.state(), State::Draining);
    assert!(end.owes_close());
    assert!(!end.owes_ping());
    assert_eq!(end.deadline(ms(250)), Some(t_ms(2_750)));
    assert_eq!(end.take_closed(), Some(peer_reason));
    assert_eq!(end.take_closed(), None);

    for kind in [
      PacketType::Initial,
      PacketType::Handshake,
      PacketType::ZeroRtt,
      PacketType::OneRtt,
    ] {
      let frame = end
        .frame(kind, 64, b"ignored")
        .expect("draining answer fits");
      assert!(!frame.is_application());
      assert_eq!(frame.error_code(), TransportError::NoError.code());
      assert_eq!(frame.frame_type(), Some(0));
      assert!(frame.reason().is_empty());
    }

    end.close_sent();
    assert!(!end.owes_close());

    // Further incoming packets, peer closes, or local closes in Draining never re-arm close.
    for i in 0..16 {
      end.opened(t_ms(2_100 + i), true);
      assert!(!end.owes_close());
    }
    end.came(t_ms(2_200), ms(5_000), Reason::Reset);
    end.close(t_ms(2_300), ms(5_000), Reason::OursApplication { code: 1 });
    assert_eq!(end.state(), State::Draining);
    assert_eq!(end.deadline(ms(250)), Some(t_ms(2_750)));

    end.handle_deadline(t_ms(2_750), ms(250));
    assert_eq!(end.state(), State::Over);
    assert_eq!(end.deadline(ms(250)), None);
    check_ok(&end);
  }
}

#[test]
fn row_came_reset_from_open_enters_draining_silently() {
  let mut end = End::new(t_s(0), s(30), Some(s(5)), s(10));
  end.sent(t_s(1), true);
  end.came(t_s(2), ms(300), Reason::Reset);
  assert_eq!(end.state(), State::Draining);
  assert!(!end.owes_close());
  assert_eq!(end.frame(PacketType::OneRtt, 64, b"x"), None);
  assert_eq!(end.deadline(ms(300)), Some(t_ms(2_900)));
  assert_eq!(end.take_closed(), Some(Reason::Reset));
  assert_eq!(end.take_closed(), None);
  end.handle_deadline(t_ms(2_900), ms(300));
  assert_eq!(end.state(), State::Over);
  assert_eq!(end.deadline(ms(300)), None);
  check_ok(&end);
}

#[test]
fn row_came_in_closing_moves_to_draining_keeping_reason_and_deadline() {
  for incoming in [
    Reason::PeerApplication { code: 5 },
    Reason::PeerTransport {
      error: TransportError::NoError,
      frame: 0,
    },
    Reason::Reset,
  ] {
    let mut end = End::new(t_s(0), s(30), None, s(10));
    end.opened(t_s(1), true);
    let first = Reason::OursTransport {
      error: TransportError::FlowControlError,
      frame: 0x08,
    };
    end.close(t_s(2), ms(500), first);
    assert_eq!(end.state(), State::Closing);
    assert!(end.owes_close());
    assert_eq!(end.deadline(ms(500)), Some(t_ms(3_500)));

    // Peer close or reset arrives later with a much larger PTO.
    end.came(t_s(3), ms(10_000), incoming);
    assert_eq!(end.state(), State::Draining);
    assert!(!end.owes_close());
    // Original 3*PTO deadline from close() is preserved.
    assert_eq!(end.deadline(ms(10_000)), Some(t_ms(3_500)));
    // First reason stays intact.
    assert_eq!(end.take_closed(), Some(first));
    assert_eq!(end.take_closed(), None);
    check_ok(&end);
  }
}

#[test]
fn row_stop_ends_every_active_state_preserving_first_reason() {
  // Open -> Over
  let mut e1 = End::new(t_s(0), s(30), Some(s(5)), s(10));
  e1.confirmed();
  e1.handle_deadline(t_s(5), ms(100));
  assert!(e1.owes_ping());
  e1.stop(Reason::PathLost);
  assert_eq!(e1.state(), State::Over);
  assert!(!e1.owes_ping());
  assert!(!e1.owes_close());
  assert_eq!(e1.deadline(ms(100)), None);
  assert_eq!(e1.take_closed(), Some(Reason::PathLost));
  e1.stop(Reason::NoVersion);
  assert_eq!(e1.take_closed(), None);
  check_ok(&e1);

  // Closing -> Over preserves initial close reason
  let mut e2 = End::new(t_s(0), s(30), None, s(10));
  e2.sent(t_s(1), true);
  e2.close(
    t_s(1),
    ms(200),
    Reason::OursTransport {
      error: TransportError::AeadLimitReached,
      frame: 0,
    },
  );
  e2.stop(Reason::Idle);
  assert_eq!(e2.state(), State::Over);
  assert!(!e2.owes_close());
  assert_eq!(e2.deadline(ms(200)), None);
  assert_eq!(
    e2.take_closed(),
    Some(Reason::OursTransport {
      error: TransportError::AeadLimitReached,
      frame: 0,
    })
  );
  check_ok(&e2);

  // Draining -> Over preserves peer reason
  let mut e3 = End::new(t_s(0), s(30), None, s(10));
  e3.came(t_s(1), ms(200), Reason::PeerApplication { code: 3 });
  e3.stop(Reason::LongToken);
  assert_eq!(e3.state(), State::Over);
  assert!(!e3.owes_close());
  assert_eq!(e3.deadline(ms(200)), None);
  assert_eq!(e3.take_closed(), Some(Reason::PeerApplication { code: 3 }));
  check_ok(&e3);

  // Additional silent reasons from Open
  for r in [Reason::NoVersion, Reason::LongToken, Reason::NotOpened] {
    let mut e = End::new(t_s(0), s(30), None, s(10));
    e.stop(r);
    assert_eq!(e.state(), State::Over);
    assert_eq!(e.take_closed(), Some(r));
    check_ok(&e);
  }
}

#[test]
fn row_opened_in_closing_exponential_reply_only_on_path_in_use() {
  let mut end = End::new(t_s(0), s(30), None, s(10));
  end.opened(t_s(1), true);
  end.close(t_s(2), s(1), Reason::OursApplication { code: 1 });
  assert!(end.owes_close());
  end.close_sent();
  assert!(!end.owes_close());

  let mut replies = 0u32;
  for n in 1u64..=32 {
    // Packets from other paths must not advance count or trigger a close reply.
    end.opened(t_ms(2_000 + n), false);
    assert!(!end.owes_close());

    end.opened(t_ms(2_100 + n), true);
    let expected = n.is_power_of_two();
    assert_eq!(end.owes_close(), expected, "packet #{n}");
    if expected {
      replies += 1;
      end.close_sent();
    }
  }
  // 1, 2, 4, 8, 16, 32 -> 6 replies for 32 packets (never 1-to-1).
  assert_eq!(replies, 6);
  check_ok(&end);
}

#[test]
fn row_opened_and_sent_idle_reset_semantics() {
  let mut end = End::new(t_s(0), s(10), None, s(60));
  end.completed();
  let pto = ms(100);
  assert_eq!(end.deadline(pto), Some(t_s(10)));

  // Non-ack-eliciting send (ACK-only) does NOT reset idle timer.
  end.sent(t_s(4), false);
  assert_eq!(end.deadline(pto), Some(t_s(10)));

  // First ack-eliciting send since last opened resets idle timer.
  end.sent(t_s(5), true);
  assert_eq!(end.deadline(pto), Some(t_s(15)));

  // Second ack-eliciting send without intervening opened does NOT move idle timer.
  end.sent(t_s(8), true);
  assert_eq!(end.deadline(pto), Some(t_s(15)));

  // Opened from another path still resets idle timer in Open and re-arms first sent(asks).
  end.opened(t_s(9), false);
  assert_eq!(end.deadline(pto), Some(t_s(19)));

  // First ack-eliciting send after opened resets idle timer once again.
  end.sent(t_s(12), true);
  assert_eq!(end.deadline(pto), Some(t_s(22)));
  end.sent(t_s(16), true);
  assert_eq!(end.deadline(pto), Some(t_s(22)));

  // Expires at 22s -> Over(Idle); later opened/sent cannot revive.
  end.handle_deadline(t_s(22), pto);
  assert_eq!(end.state(), State::Over);
  assert_eq!(end.take_closed(), Some(Reason::Idle));
  end.opened(t_s(23), true);
  end.sent(t_s(24), true);
  assert_eq!(end.state(), State::Over);
  assert_eq!(end.deadline(pto), None);
  check_ok(&end);
}

#[test]
fn row_idle_negotiation_zero_disable_and_three_pto_floor() {
  // Both zero => disabled.
  let mut e = End::new(t_s(0), Duration::ZERO, None, s(10));
  e.completed();
  e.peer_idle(Duration::ZERO);
  assert_eq!(e.deadline(ms(200)), None);

  // Only ours non-zero.
  let mut e = End::new(t_s(0), s(8), None, s(60));
  e.completed();
  e.peer_idle(Duration::ZERO);
  assert_eq!(e.deadline(ms(200)), Some(t_s(8)));

  // Only peer non-zero.
  let mut e = End::new(t_s(0), Duration::ZERO, None, s(60));
  e.completed();
  e.peer_idle(s(6));
  assert_eq!(e.deadline(ms(200)), Some(t_s(6)));

  // Both non-zero => min, floored at 3*PTO, recomputed per call.
  let mut e = End::new(t_s(0), s(10), None, s(60));
  e.completed();
  e.peer_idle(s(4));
  assert_eq!(e.deadline(ms(500)), Some(t_s(4)));
  // 3 * 2s = 6s > 4s => floor applies.
  assert_eq!(e.deadline(s(2)), Some(t_s(6)));
  // PTO=0 still honors agreed 4s.
  assert_eq!(e.deadline(Duration::ZERO), Some(t_s(4)));
  check_ok(&e);
}

#[test]
fn row_simultaneous_handshake_and_idle_deadlines_pick_earlier_reason() {
  // Handshake earlier than idle.
  let mut e1 = End::new(t_s(0), s(10), None, s(5));
  e1.handle_deadline(t_s(20), ms(100));
  assert_eq!(e1.state(), State::Over);
  assert_eq!(e1.take_closed(), Some(Reason::HandshakeTimeout));

  // Idle earlier than handshake.
  let mut e2 = End::new(t_s(0), s(4), None, s(10));
  e2.handle_deadline(t_s(20), ms(100));
  assert_eq!(e2.state(), State::Over);
  assert_eq!(e2.take_closed(), Some(Reason::Idle));

  // Exact tie -> HandshakeTimeout (both due at the same instant).
  let mut e3 = End::new(t_s(0), s(5), None, s(5));
  e3.handle_deadline(t_s(5), ms(100));
  assert_eq!(e3.state(), State::Over);
  assert_eq!(e3.take_closed(), Some(Reason::HandshakeTimeout));
}

#[test]
fn row_keep_alive_confirmation_pending_and_unresponsive_peer() {
  let pto = ms(100);
  let mut end = End::new(t_s(0), s(10), Some(s(4)), s(60));
  end.completed();

  // Before confirmation: no keep-alive deadline; only idle at 10s.
  assert_eq!(end.deadline(pto), Some(t_s(10)));
  end.handle_deadline(t_s(4), pto);
  assert!(!end.owes_ping());

  // After confirmation: min(4s, 10s/2) = 4s behind last_opened (0s).
  end.confirmed();
  assert_eq!(end.deadline(pto), Some(t_s(4)));
  end.handle_deadline(t_s(4), pto);
  assert!(end.owes_ping());

  // While owed and unsent, remains pending; deadline advances to idle (10s).
  assert_eq!(end.deadline(pto), Some(t_s(10)));
  end.handle_deadline(t_s(5), pto);
  assert!(end.owes_ping());

  // Sending PING + ack-eliciting packet clears owes_ping and resets idle once to 5+10=15s.
  end.ping_sent();
  assert!(!end.owes_ping());
  end.sent(t_s(5), true);
  assert_eq!(end.deadline(pto), Some(t_s(15)));

  // No second keep-alive PING is scheduled before a peer packet opens; PTO probes do not hold idle.
  end.handle_deadline(t_s(10), pto);
  assert!(!end.owes_ping());
  end.sent(t_s(11), true);
  assert_eq!(end.deadline(pto), Some(t_s(15)));

  // Peer finally responds at 12s -> idle moves to 22s and keep-alive resumes at 12+4=16s.
  end.opened(t_s(12), true);
  assert_eq!(end.deadline(pto), Some(t_s(16)));
  end.handle_deadline(t_s(16), pto);
  assert!(end.owes_ping());

  // If a peer packet opens while a PING is owed, the owed PING is cancelled cleanly.
  end.opened(t_s(17), true);
  assert!(!end.owes_ping());
  assert_eq!(end.deadline(pto), Some(t_s(21)));

  // Now peer goes silent forever -> PING sent at 21s, idle expires at 31s.
  end.handle_deadline(t_s(21), pto);
  assert!(end.owes_ping());
  end.ping_sent();
  end.sent(t_s(21), true);
  end.handle_deadline(t_s(31), pto);
  assert_eq!(end.state(), State::Over);
  assert_eq!(end.take_closed(), Some(Reason::Idle));
  check_ok(&end);
}

#[test]
fn row_duration_max_and_time_max_saturate_without_overflow() {
  let near_max = Time::from_nanos(u64::MAX - 10);
  let mut end = End::new(near_max, Duration::MAX, Some(Duration::MAX), Duration::MAX);
  end.completed();
  end.confirmed();
  end.peer_idle(Duration::MAX);
  assert_eq!(
    end.deadline(Duration::MAX),
    Some(Time::from_nanos(u64::MAX))
  );
  end.handle_deadline(near_max, Duration::MAX);
  assert_eq!(end.state(), State::Open);
  end.sent(near_max, true);
  end.close(near_max, Duration::MAX, Reason::OursApplication { code: 0 });
  assert_eq!(end.state(), State::Closing);
  assert_eq!(
    end.deadline(Duration::MAX),
    Some(Time::from_nanos(u64::MAX))
  );
  check_ok(&end);
}

// ── Frame table and UTF-8 / varint truncation ────────────────────────────────

#[test]
fn frame_table_all_packet_types_and_close_kinds() {
  // 1. OursApplication
  let mut e_app = End::new(t_s(0), s(30), None, s(10));
  e_app.sent(t_s(0), true);
  e_app.close(t_s(0), ms(100), Reason::OursApplication { code: 0x1234 });

  for kind in [PacketType::Initial, PacketType::Handshake] {
    let f = e_app.frame(kind, 128, b"secret reason").expect("fits");
    assert!(!f.is_application());
    assert_eq!(f.error_code(), TransportError::ApplicationError.code());
    assert_eq!(f.frame_type(), Some(0));
    assert!(f.reason().is_empty());
  }
  for kind in [PacketType::ZeroRtt, PacketType::OneRtt] {
    let f = e_app.frame(kind, 128, b"app reason").expect("fits");
    assert!(f.is_application());
    assert_eq!(f.error_code(), 0x1234);
    assert_eq!(f.frame_type(), None);
    assert_eq!(f.reason(), b"app reason");
  }
  assert_eq!(e_app.frame(PacketType::VersionNegotiation, 128, b"x"), None);
  assert_eq!(e_app.frame(PacketType::Retry, 128, b"x"), None);

  // 2. OursTransport (including TLS CRYPTO_ERROR 0x0178 ALPN alert)
  for (err, ft) in [
    (TransportError::CryptoError(0x78), 0x06u64),
    (TransportError::ProtocolViolation, 0x1cu64),
    (TransportError::InternalError, 0u64),
  ] {
    let mut e_tr = End::new(t_s(0), s(30), None, s(10));
    e_tr.opened(t_s(0), true);
    e_tr.close(
      t_s(0),
      ms(100),
      Reason::OursTransport {
        error: err,
        frame: ft,
      },
    );
    for kind in [
      PacketType::Initial,
      PacketType::Handshake,
      PacketType::ZeroRtt,
      PacketType::OneRtt,
    ] {
      let f = e_tr.frame(kind, 128, b"unused").expect("fits");
      assert!(!f.is_application());
      assert_eq!(f.error_code(), err.code());
      assert_eq!(f.frame_type(), Some(ft));
      assert!(f.reason().is_empty());
      let enc_len = Frame::ConnectionClose(f).encoded_len().unwrap();
      assert!(e_tr.frame(kind, enc_len, b"unused").is_some());
      assert!(e_tr.frame(kind, enc_len - 1, b"unused").is_none());
    }
  }

  // 3. Open, Over, and invalid varint codes return None.
  let e_open = End::new(t_s(0), s(30), None, s(10));
  assert_eq!(e_open.frame(PacketType::OneRtt, 128, b"x"), None);

  let mut e_bad = End::new(t_s(0), s(30), None, s(10));
  e_bad.sent(t_s(0), true);
  e_bad.close(
    t_s(0),
    ms(100),
    Reason::OursApplication {
      code: varint::MAX + 1,
    },
  );
  assert_eq!(e_bad.frame(PacketType::OneRtt, 128, b"x"), None);
}

#[test]
fn frame_truncation_varint_boundaries_and_utf8_borders() {
  let mut end = End::new(t_s(0), s(30), None, s(10));
  end.sent(t_s(0), true);
  end.close(t_s(0), ms(100), Reason::OursApplication { code: 0 });

  // Fixed overhead for code=0 is 1 (type) + 1 (code) = 2 bytes; min empty frame is 3 bytes.
  assert_eq!(end.frame(PacketType::OneRtt, 0, b"hello"), None);
  assert_eq!(end.frame(PacketType::OneRtt, 2, b"hello"), None);
  let f3 = end.frame(PacketType::OneRtt, 3, b"hello").expect("3 bytes");
  assert_eq!(f3.reason(), b"");
  assert_eq!(Frame::ConnectionClose(f3).encoded_len().unwrap(), 3);

  // Varint length boundary at 63 vs 64 bytes (1-byte vs 2-byte length prefix).
  let ascii80 = [b'a'; 80];
  let f66 = end.frame(PacketType::OneRtt, 66, &ascii80).unwrap();
  assert_eq!(f66.reason().len(), 63);
  assert_eq!(Frame::ConnectionClose(f66).encoded_len().unwrap(), 66);

  // room = 67 (avail = 65): 64 bytes would need 2+64=66 > 65, so max fitting is 63.
  let f67 = end.frame(PacketType::OneRtt, 67, &ascii80).unwrap();
  assert_eq!(f67.reason().len(), 63);
  assert_eq!(Frame::ConnectionClose(f67).encoded_len().unwrap(), 66);

  // room = 68 (avail = 66): 64 bytes fits exactly (2 + 2 + 64 = 68).
  let f68 = end.frame(PacketType::OneRtt, 68, &ascii80).unwrap();
  assert_eq!(f68.reason().len(), 64);
  assert_eq!(Frame::ConnectionClose(f68).encoded_len().unwrap(), 68);

  // Varint length boundary at 16_383 vs 16_384 bytes (2-byte vs 4-byte length prefix).
  let ascii_big = [b'b'; 16_400];
  for (room, expected_len) in [
    (16_387, 16_383), // avail 16_385: 2 + 16_383 = 16_385
    (16_388, 16_383), // avail 16_386: 16_384 needs 16_388, so 16_383
    (16_389, 16_383), // avail 16_387: 16_384 needs 16_388, so 16_383
    (16_390, 16_384), // avail 16_388: 4 + 16_384 = 16_388
  ] {
    let f = end.frame(PacketType::OneRtt, room, &ascii_big).unwrap();
    assert_eq!(f.reason().len(), expected_len, "room={room}");
    assert!(Frame::ConnectionClose(f).encoded_len().unwrap() <= room);
  }

  // Multi-byte UTF-8 (1-, 2-, 3-, and 4-byte characters): every room yields valid UTF-8.
  let text = "a\u{00e9}\u{20ac}\u{1f980}z"; // lengths: 1 + 2 + 3 + 4 + 1 = 11 bytes
  let bytes = text.as_bytes();
  for room in 0..=20 {
    match end.frame(PacketType::OneRtt, room, bytes) {
      None => assert!(room < 3),
      Some(f) => {
        let enc_len = Frame::ConnectionClose(f).encoded_len().unwrap();
        assert!(enc_len <= room, "room={room} enc_len={enc_len}");
        let s = f
          .reason_str()
          .expect("truncated reason must remain valid UTF-8");
        assert!(text.starts_with(s));
        // Must be maximal valid prefix within room.
        if let Some(next_ch) = text[s.len()..].chars().next() {
          let next_len = s.len() + next_ch.len_utf8();
          let next_total = 2 + varint::len_of(next_len as u64) + next_len;
          assert!(next_total > room, "room={room} could fit more: {s:?}");
        }
      }
    }
  }
}

// ── Required named tests ─────────────────────────────────────────────────────

#[test]
fn a_ping_each_29_seconds_holds_no_handshake() {
  let idle = s(30);
  let hs_most = s(100);
  let pto = ms(100);
  let mut end = End::new(t_s(0), idle, None, hs_most);

  // Every 29 seconds a packet opens (e.g., an Initial PING), keeping idle alive.
  for step in 1u64..=3 {
    let now = t_s(step * 29);
    end.handle_deadline(now, pto);
    assert_eq!(end.state(), State::Open, "must still be open at {now:?}");
    end.opened(now, true);
    // Idle was pushed out to step*29 + 30, well past 100s on step=3 (87+30=117s),
    // yet handshake deadline stays anchored at 100s.
    assert_eq!(end.deadline(pto), Some(t_s(100)));
  }

  // Just before handshake_most: still open.
  end.handle_deadline(t_ms(99_999), pto);
  assert_eq!(end.state(), State::Open);

  // At handshake_most (100s): over with HandshakeTimeout.
  end.handle_deadline(t_s(100), pto);
  assert_eq!(end.state(), State::Over);
  assert_eq!(end.take_closed(), Some(Reason::HandshakeTimeout));
  assert_eq!(end.deadline(pto), None);
  check_ok(&end);
}

#[test]
fn a_peer_with_an_idle_time_of_1_ms() {
  let pto = ms(200);
  let min_gap = ms(300); // 1.5 * PTO = half of the 3 * PTO idle floor
  let mut end = End::new(t_s(0), s(30), Some(s(5)), s(10));
  end.completed();
  end.confirmed();
  end.peer_idle(ms(1));

  let mut now = t_s(0);
  let mut last_ping: Option<Time> = None;
  for _ in 0..5 {
    let dl = end.deadline(pto).expect("keep-alive deadline present");
    assert!(dl >= now.saturating_add(min_gap));
    now = dl;
    end.handle_deadline(now, pto);
    assert!(end.owes_ping());
    if let Some(prev) = last_ping {
      assert!(now.as_nanos().saturating_sub(prev.as_nanos()) >= min_gap.as_nanos() as u64);
    }
    last_ping = Some(now);
    end.ping_sent();
    end.sent(now, true);
    // Peer replies immediately, starting the next interval from `now`.
    end.opened(now, true);
  }
  check_ok(&end);
}

// ── Named mistakes + planted-mistake verification ────────────────────────────

fn run_mistake_01(planted: Option<Planted>) -> Result<(), &'static str> {
  let mut end = End::new(t_s(0), s(30), None, s(10));
  end.set_planted(planted);
  end.opened(t_s(1), true);
  end.close(t_s(2), s(1), Reason::OursApplication { code: 1 });
  end.close_sent();

  // Packet 1 -> owes close; send it.
  end.opened(t_ms(2_001), true);
  if !end.owes_close() {
    return Err("packet 1 must owe close");
  }
  end.close_sent();

  // Packet 2 -> owes close; send it.
  end.opened(t_ms(2_002), true);
  if !end.owes_close() {
    return Err("packet 2 must owe close");
  }
  end.close_sent();

  // Packet 3 must NOT owe close (exponential backoff: 1, 2, 4, 8...).
  end.opened(t_ms(2_003), true);
  if end.owes_close() {
    return Err("packet 3 unexpectedly owed close (count reset on close_sent)");
  }
  Ok(())
}

fn run_mistake_02(planted: Option<Planted>) -> Result<(), &'static str> {
  let mut end = End::new(t_s(0), s(30), None, s(10));
  end.set_planted(planted);
  end.sent(t_s(1), true);
  end.close(t_s(2), ms(200), Reason::OursApplication { code: 1 });
  // Closing ends at 2s + 600ms = 2.6s even if PTO grows to 5s later.
  if end.deadline(s(5)) != Some(t_ms(2_600)) {
    return Err("closing deadline shifted when PTO changed");
  }
  end.handle_deadline(t_ms(2_600), s(5));
  if end.state() != State::Over {
    return Err("closing did not end at original 3*PTO");
  }
  Ok(())
}

fn run_mistake_03(planted: Option<Planted>) -> Result<(), &'static str> {
  let mut e1 = End::new(t_s(0), s(10), None, s(60));
  e1.set_planted(planted);
  e1.completed();
  e1.peer_idle(Duration::ZERO);
  if e1.deadline(ms(100)) != Some(t_s(10)) {
    return Err("peer_idle(0) disabled our non-zero idle timeout");
  }

  let mut e2 = End::new(t_s(0), Duration::ZERO, None, s(60));
  e2.set_planted(planted);
  e2.completed();
  e2.peer_idle(s(8));
  if e2.deadline(ms(100)) != Some(t_s(8)) {
    return Err("our_idle(0) disabled peer non-zero idle timeout");
  }
  Ok(())
}

fn run_mistake_04a(planted: Option<Planted>) -> Result<(), &'static str> {
  // Keep-alive must respect peer's smaller idle timeout, not ours alone.
  let mut end = End::new(t_s(0), s(30), Some(s(10)), s(60));
  end.set_planted(planted);
  end.completed();
  end.confirmed();
  end.peer_idle(s(4));
  if end.deadline(ms(100)) != Some(t_s(2)) {
    return Err("keep-alive used half of our idle instead of agreed idle");
  }
  Ok(())
}

fn run_mistake_04b(planted: Option<Planted>) -> Result<(), &'static str> {
  // Keep-alive must apply the 3*PTO floor before halving.
  let mut end = End::new(t_s(0), s(30), Some(s(10)), s(60));
  end.set_planted(planted);
  end.completed();
  end.confirmed();
  end.peer_idle(ms(10));
  // 3 * 200ms = 600ms => half = 300ms.
  if end.deadline(ms(200)) != Some(t_ms(300)) {
    return Err("keep-alive ignored 3*PTO floor before halving");
  }
  Ok(())
}

fn run_mistake_04c(planted: Option<Planted>) -> Result<(), &'static str> {
  // Without an idle timeout, keep-alive uses the given interval, not 0.
  let mut end = End::new(t_s(0), Duration::ZERO, Some(s(7)), s(60));
  end.set_planted(planted);
  end.completed();
  end.confirmed();
  end.peer_idle(Duration::ZERO);
  if end.deadline(ms(100)) != Some(t_s(7)) {
    return Err("keep-alive without idle timeout did not use given duration");
  }
  Ok(())
}

fn run_mistake_05(planted: Option<Planted>) -> Result<(), &'static str> {
  // opened() must never move the handshake deadline.
  let mut end = End::new(t_s(0), s(30), None, s(10));
  end.set_planted(planted);
  end.opened(t_s(8), true);
  if end.deadline(ms(100)) != Some(t_s(10)) {
    return Err("opened moved handshake deadline");
  }
  Ok(())
}

fn run_mistake_06(planted: Option<Planted>) -> Result<(), &'static str> {
  // completed() must disarm the handshake deadline.
  let mut end = End::new(t_s(0), s(30), None, s(10));
  end.set_planted(planted);
  end.completed();
  if end.deadline(ms(100)) != Some(t_s(30)) {
    return Err("handshake deadline remained active after completed()");
  }
  end.handle_deadline(t_s(12), ms(100));
  if end.state() != State::Open {
    return Err("handshake timed out after completed()");
  }
  Ok(())
}

fn run_mistake_07(planted: Option<Planted>) -> Result<(), &'static str> {
  // A stateless reset in Closing must not overwrite the first reason.
  let mut end = End::new(t_s(0), s(30), None, s(10));
  end.set_planted(planted);
  end.sent(t_s(1), true);
  let first = Reason::OursApplication { code: 77 };
  end.close(t_s(2), ms(200), first);
  end.came(t_s(2), ms(200), Reason::Reset);
  if end.take_closed() != Some(first) {
    return Err("reset in Closing overwrote the first reason");
  }
  Ok(())
}

fn run_mistake_08(planted: Option<Planted>) -> Result<(), &'static str> {
  // Text truncation must not slice inside a multi-byte UTF-8 character.
  let mut end = End::new(t_s(0), s(30), None, s(10));
  end.set_planted(planted);
  end.sent(t_s(0), true);
  end.close(t_s(0), ms(100), Reason::OursApplication { code: 0 });
  // Fixed=2, len_prefix=1; room=5 allows at most 2 bytes of text.
  // "a\u{1f980}" is [b'a', 0xF0, 0x9F, 0xA6, 0x80]; byte 2 is continuation 0x9F -> must back up to "a".
  let f = end
    .frame(PacketType::OneRtt, 5, "a\u{1f980}".as_bytes())
    .ok_or("frame should fit")?;
  if f.reason_str() != Some("a") {
    return Err("text was cut inside a multi-byte UTF-8 character");
  }
  Ok(())
}

#[test]
fn mistake_01_closing_reply_count_not_reset_on_close_sent() {
  run_mistake_01(None).unwrap();
}

#[test]
fn mistake_02_closing_three_pto_not_recomputed_on_later_calls() {
  run_mistake_02(None).unwrap();
}

#[test]
fn mistake_03_zero_idle_on_one_side_does_not_disable_other() {
  run_mistake_03(None).unwrap();
}

#[test]
fn mistake_04_keep_alive_uses_floored_agreed_idle_or_given_when_none() {
  run_mistake_04a(None).unwrap();
  run_mistake_04b(None).unwrap();
  run_mistake_04c(None).unwrap();
}

#[test]
fn mistake_05_opened_does_not_move_handshake_deadline() {
  run_mistake_05(None).unwrap();
}

#[test]
fn mistake_06_handshake_deadline_disarms_after_completed() {
  run_mistake_06(None).unwrap();
}

#[test]
fn mistake_07_reset_in_closing_keeps_first_reason() {
  run_mistake_07(None).unwrap();
}

#[test]
fn mistake_08_reason_truncation_respects_utf8_char_boundary() {
  run_mistake_08(None).unwrap();
}

#[test]
fn each_planted_mistake_turns_its_test_red() {
  assert!(run_mistake_01(Some(Planted::ResetClosingCountOnSend)).is_err());
  assert!(run_mistake_02(Some(Planted::RecomputeCloseDrainPto)).is_err());
  assert!(run_mistake_03(Some(Planted::ZeroIdleOverridesOther)).is_err());
  assert!(run_mistake_04a(Some(Planted::KeepAliveHalfOfOursOnly)).is_err());
  assert!(run_mistake_04b(Some(Planted::KeepAliveWithoutPtoFloor)).is_err());
  assert!(run_mistake_04c(Some(Planted::KeepAliveZeroWithoutIdle)).is_err());
  assert!(run_mistake_05(Some(Planted::OpenedMovesHandshakeDeadline)).is_err());
  assert!(run_mistake_06(Some(Planted::HandshakeDeadlineAfterCompleted)).is_err());
  assert!(run_mistake_07(Some(Planted::ResetInClosingChangesReason)).is_err());
  assert!(run_mistake_08(Some(Planted::CutInsideUtf8Char)).is_err());
}

// ── Simulation marks & canonical digest ──────────────────────────────────────

#[cfg(feature = "simulation")]
#[test]
fn all_five_end_marks_are_reachable_and_named() {
  let mut seen: u128 = 0;

  // 1. close without activity -> Over
  let mut e1 = End::new(t_s(0), s(30), None, s(10));
  e1.close(t_s(0), ms(100), Reason::OursApplication { code: 0 });
  seen |= e1.marks();
  assert_eq!(e1.marks(), 0);

  // 2. closing exponential reply (2nd packet) + 3. closing -> draining
  let mut e2 = End::new(t_s(0), s(30), None, s(10));
  e2.opened(t_s(1), true);
  e2.close(t_s(2), s(1), Reason::OursApplication { code: 1 });
  e2.close_sent();
  e2.opened(t_ms(2_010), true);
  e2.close_sent();
  e2.opened(t_ms(2_020), true);
  e2.came(t_ms(2_030), s(1), Reason::Reset);
  seen |= e2.marks();

  // 4. handshake timeout
  let mut e3 = End::new(t_s(0), s(30), None, s(5));
  e3.handle_deadline(t_s(5), ms(100));
  seen |= e3.marks();

  // 5. keep-alive owed
  let mut e4 = End::new(t_s(0), s(30), Some(s(2)), s(10));
  e4.completed();
  e4.confirmed();
  e4.handle_deadline(t_s(2), ms(100));
  seen |= e4.marks();

  let all = MARK_END_CLOSE_WITHOUT_ACTIVITY_OVER
    | MARK_END_CLOSING_EXPONENTIAL_REPLY
    | MARK_END_CLOSING_TO_DRAINING
    | MARK_END_HANDSHAKE_TIMEOUT
    | MARK_END_KEEP_ALIVE_OWED;
  assert_eq!(seen & all, all);

  for bit in [
    MARK_END_CLOSE_WITHOUT_ACTIVITY_OVER,
    MARK_END_CLOSING_EXPONENTIAL_REPLY,
    MARK_END_CLOSING_TO_DRAINING,
    MARK_END_HANDSHAKE_TIMEOUT,
    MARK_END_KEEP_ALIVE_OWED,
  ] {
    let idx = bit.trailing_zeros() as usize;
    assert!(MARKS[idx].starts_with("end."), "idx={idx}");
  }
}

#[cfg(feature = "simulation")]
#[test]
fn digest_is_deterministic_and_sensitive_to_state() {
  let mut a = End::new(t_s(1), s(10), Some(s(3)), s(20));
  let mut b = End::new(t_s(1), s(10), Some(s(3)), s(20));
  assert_eq!(a.digest(), b.digest());

  a.opened(t_s(2), true);
  assert_ne!(a.digest(), b.digest());
  b.opened(t_s(2), true);
  assert_eq!(a.digest(), b.digest());

  a.close(t_s(3), ms(200), Reason::OursApplication { code: 1 });
  assert_ne!(a.digest(), b.digest());
  b.close(t_s(3), ms(200), Reason::OursApplication { code: 2 });
  assert_ne!(a.digest(), b.digest());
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

#[derive(Copy, Clone, Eq, PartialEq)]
enum ModelState {
  Open,
  Closing,
  Draining,
  Over,
}

struct ReferenceEnd {
  state: ModelState,
  our_idle: Duration,
  peer_idle: Duration,
  keep_alive: Option<Duration>,
  handshake_at: Time,
  completed: bool,
  confirmed: bool,
  has_opened: bool,
  has_sent: bool,
  last_opened: Time,
  idle_since: Time,
  sent_since_open: bool,
  close_owed: bool,
  ping_owed: bool,
  ping_sent_since_open: bool,
  closing_opened: u64,
  end_at: Option<Time>,
  reason: Option<Reason>,
  closed_taken: bool,
}

impl ReferenceEnd {
  fn new(now: Time, idle: Duration, keep_alive: Option<Duration>, hs_most: Duration) -> Self {
    Self {
      state: ModelState::Open,
      our_idle: idle,
      peer_idle: Duration::ZERO,
      keep_alive,
      handshake_at: now.saturating_add(hs_most),
      completed: false,
      confirmed: false,
      has_opened: false,
      has_sent: false,
      last_opened: now,
      idle_since: now,
      sent_since_open: false,
      close_owed: false,
      ping_owed: false,
      ping_sent_since_open: false,
      closing_opened: 0,
      end_at: None,
      reason: None,
      closed_taken: false,
    }
  }

  fn state(&self) -> State {
    match self.state {
      ModelState::Open => State::Open,
      ModelState::Closing => State::Closing,
      ModelState::Draining => State::Draining,
      ModelState::Over => State::Over,
    }
  }

  fn effective_idle(&self, pto: Duration) -> Option<Duration> {
    let agreed = match (self.our_idle.is_zero(), self.peer_idle.is_zero()) {
      (true, true) => return None,
      (false, true) => self.our_idle,
      (true, false) => self.peer_idle,
      (false, false) => self.our_idle.min(self.peer_idle),
    };
    Some(agreed.max(pto.saturating_mul(3)))
  }

  fn handshake_dl(&self) -> Option<Time> {
    if self.completed {
      None
    } else {
      Some(self.handshake_at)
    }
  }

  fn idle_dl(&self, pto: Duration) -> Option<Time> {
    self
      .effective_idle(pto)
      .map(|d| self.idle_since.saturating_add(d))
  }

  fn ka_dl(&self, pto: Duration) -> Option<Time> {
    if !self.confirmed || self.ping_owed || self.ping_sent_since_open {
      return None;
    }
    let given = self.keep_alive?;
    let interval = match self.effective_idle(pto) {
      Some(eff) => given.min(eff / 2),
      None => given,
    };
    Some(self.last_opened.saturating_add(interval))
  }

  fn deadline(&self, pto: Duration) -> Option<Time> {
    match self.state {
      ModelState::Open => [self.handshake_dl(), self.idle_dl(pto), self.ka_dl(pto)]
        .into_iter()
        .flatten()
        .min(),
      ModelState::Closing | ModelState::Draining => self.end_at,
      ModelState::Over => None,
    }
  }

  fn peer_idle(&mut self, theirs: Duration) {
    self.peer_idle = theirs;
  }

  fn completed(&mut self) {
    self.completed = true;
  }

  fn confirmed(&mut self) {
    self.confirmed = true;
  }

  fn opened(&mut self, now: Time, on_path: bool) {
    self.has_opened = true;
    match self.state {
      ModelState::Open => {
        self.last_opened = now;
        self.idle_since = now;
        self.sent_since_open = false;
        self.ping_owed = false;
        self.ping_sent_since_open = false;
      }
      ModelState::Closing => {
        if on_path {
          self.closing_opened = self.closing_opened.saturating_add(1);
          if self.closing_opened.is_power_of_two() {
            self.close_owed = true;
          }
        }
      }
      ModelState::Draining | ModelState::Over => {}
    }
  }

  fn sent(&mut self, now: Time, asks: bool) {
    self.has_sent = true;
    if self.state == ModelState::Open && asks && !self.sent_since_open {
      self.idle_since = now;
      self.sent_since_open = true;
    }
  }

  fn close(&mut self, now: Time, pto: Duration, reason: Reason) {
    if self.state != ModelState::Open {
      return;
    }
    if self.reason.is_none() {
      self.reason = Some(reason);
    }
    self.ping_owed = false;
    if !self.has_sent && !self.has_opened {
      self.state = ModelState::Over;
      self.close_owed = false;
      self.end_at = None;
    } else {
      self.state = ModelState::Closing;
      self.close_owed = true;
      self.closing_opened = 0;
      self.end_at = Some(now.saturating_add(pto.saturating_mul(3)));
    }
  }

  fn came(&mut self, now: Time, pto: Duration, reason: Reason) {
    match self.state {
      ModelState::Open => {
        if self.reason.is_none() {
          self.reason = Some(reason);
        }
        self.ping_owed = false;
        self.state = ModelState::Draining;
        self.end_at = Some(now.saturating_add(pto.saturating_mul(3)));
        self.close_owed = !matches!(reason, Reason::Reset);
      }
      ModelState::Closing => {
        self.state = ModelState::Draining;
        self.close_owed = false;
      }
      ModelState::Draining | ModelState::Over => {}
    }
  }

  fn stop(&mut self, reason: Reason) {
    if self.state == ModelState::Over {
      return;
    }
    if self.reason.is_none() {
      self.reason = Some(reason);
    }
    self.state = ModelState::Over;
    self.close_owed = false;
    self.ping_owed = false;
    self.end_at = None;
  }

  fn close_sent(&mut self) {
    self.close_owed = false;
  }

  fn ping_sent(&mut self) {
    if self.ping_owed {
      self.ping_owed = false;
      self.ping_sent_since_open = true;
    }
  }

  fn handle_deadline(&mut self, now: Time, pto: Duration) {
    match self.state {
      ModelState::Open => {
        let hs = self.handshake_dl();
        let idle = self.idle_dl(pto);
        let hs_due = hs.is_some_and(|t| now >= t);
        let idle_due = idle.is_some_and(|t| now >= t);
        if hs_due && idle_due {
          if hs.unwrap() <= idle.unwrap() {
            self.stop(Reason::HandshakeTimeout);
          } else {
            self.stop(Reason::Idle);
          }
          return;
        }
        if hs_due {
          self.stop(Reason::HandshakeTimeout);
          return;
        }
        if idle_due {
          self.stop(Reason::Idle);
          return;
        }
        if self.ka_dl(pto).is_some_and(|t| now >= t) {
          self.ping_owed = true;
        }
      }
      ModelState::Closing | ModelState::Draining => {
        if self.end_at.is_some_and(|t| now >= t) {
          self.state = ModelState::Over;
          self.close_owed = false;
          self.end_at = None;
        }
      }
      ModelState::Over => {}
    }
  }

  fn take_closed(&mut self) -> Option<Reason> {
    if self.state == ModelState::Open || self.closed_taken {
      return None;
    }
    self.closed_taken = true;
    self.reason
  }
}

#[test]
fn second_model_equivalence_over_ten_thousand_seeds() {
  let seeds: u64 = if cfg!(miri) { 64 } else { 10_000 };
  let steps: usize = if cfg!(miri) { 40 } else { 200 };
  let sample_text = "close-\u{00e9}-\u{20ac}-\u{1f980}-reason".as_bytes();

  for seed in 1..=seeds {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0xd1b5_4a32_d192_ed03);
    let mut now_ns = rng.range(1_000_000_000);
    let our_idle = if rng.range(5) == 0 {
      Duration::ZERO
    } else {
      ms(rng.range(4_000) + 1)
    };
    let keep_alive = if rng.range(3) == 0 {
      None
    } else {
      Some(ms(rng.range(2_000) + 1))
    };
    let hs_most = ms(rng.range(5_000) + 1);

    let mut real = End::new(Time::from_nanos(now_ns), our_idle, keep_alive, hs_most);
    let mut model = ReferenceEnd::new(Time::from_nanos(now_ns), our_idle, keep_alive, hs_most);
    let mut pto = ms(rng.range(500) + 1);

    for step in 0..steps {
      let dt_ns = rng.range(400_000_000);
      now_ns = now_ns.saturating_add(dt_ns);
      let now = Time::from_nanos(now_ns);
      if rng.range(6) == 0 {
        pto = ms(rng.range(800));
      }

      match rng.range(15) {
        0 => {
          let theirs = if rng.range(4) == 0 {
            Duration::ZERO
          } else {
            ms(rng.range(4_000) + 1)
          };
          real.peer_idle(theirs);
          model.peer_idle(theirs);
        }
        1 => {
          real.completed();
          model.completed();
        }
        2 => {
          real.confirmed();
          model.confirmed();
        }
        3 | 4 => {
          let on_path = rng.range(4) != 0;
          real.opened(now, on_path);
          model.opened(now, on_path);
        }
        5 | 6 => {
          let asks = rng.range(3) != 0;
          real.sent(now, asks);
          model.sent(now, asks);
        }
        7 => {
          let reason = if rng.range(2) == 0 {
            Reason::OursApplication {
              code: rng.range(1024),
            }
          } else {
            Reason::OursTransport {
              error: TransportError::ProtocolViolation,
              frame: rng.range(32),
            }
          };
          real.close(now, pto, reason);
          model.close(now, pto, reason);
        }
        8 => {
          let reason = match rng.range(3) {
            0 => Reason::PeerApplication {
              code: rng.range(1024),
            },
            1 => Reason::PeerTransport {
              error: TransportError::NoError,
              frame: 0,
            },
            _ => Reason::Reset,
          };
          real.came(now, pto, reason);
          model.came(now, pto, reason);
        }
        9 => {
          let reason = match rng.range(4) {
            0 => Reason::PathLost,
            1 => Reason::NoVersion,
            2 => Reason::LongToken,
            _ => Reason::NotOpened,
          };
          real.stop(reason);
          model.stop(reason);
        }
        10 => {
          real.close_sent();
          model.close_sent();
        }
        11 => {
          real.ping_sent();
          model.ping_sent();
        }
        12 | 13 => {
          // Sometimes jump directly to deadline to exercise exact boundary firing.
          let fire_at = if rng.range(2) == 0 {
            model.deadline(pto).unwrap_or(now).max(now)
          } else {
            now
          };
          now_ns = fire_at.as_nanos();
          real.handle_deadline(fire_at, pto);
          model.handle_deadline(fire_at, pto);
        }
        _ => {
          let r_closed = real.take_closed();
          let m_closed = model.take_closed();
          assert_eq!(r_closed, m_closed, "seed={seed} step={step}");
        }
      }

      check_ok(&real);
      assert_eq!(real.state(), model.state(), "seed={seed} step={step}");
      assert_eq!(
        real.owes_close(),
        model.close_owed,
        "seed={seed} step={step}"
      );
      assert_eq!(real.owes_ping(), model.ping_owed, "seed={seed} step={step}");
      assert_eq!(
        real.deadline(pto),
        model.deadline(pto),
        "seed={seed} step={step}"
      );

      if real.owes_close() {
        let kind = match rng.range(4) {
          0 => PacketType::Initial,
          1 => PacketType::Handshake,
          2 => PacketType::ZeroRtt,
          _ => PacketType::OneRtt,
        };
        let room = rng.range(64) as usize;
        if let Some(f) = real.frame(kind, room, sample_text) {
          let enc = Frame::ConnectionClose(f).encoded_len().unwrap();
          assert!(enc <= room, "seed={seed} step={step} enc={enc} room={room}");
          assert!(f.reason_str().is_some(), "seed={seed} step={step}");
        }
      }
    }
  }
}
