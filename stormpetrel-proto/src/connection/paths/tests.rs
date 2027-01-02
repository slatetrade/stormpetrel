use core::{
  net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
  time::Duration,
};
use std::vec::Vec;

use super::{ANSWERS_MOST, Answered, Moved, Origin, Outcome, Paths, Spot, Validation};
use crate::{
  connection::{Path, same_addr, same_ip},
  time::Time,
};

#[cfg(feature = "simulation")]
use crate::simulation::{
  MARK_PATHS_CLIENT_PACKET_TO_OLD_LOCAL, MARK_PATHS_PROBED_KEPT_UNDER_FLOOD,
  MARK_PATHS_SMALL_ANSWER_ADDRESS_ONLY, MARK_PATHS_VALIDATION_BACK_TO_LAST,
  MARK_PATHS_VALIDATION_LOST, MARKS,
};

fn v4(last: u8, port: u16) -> SocketAddr {
  SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)), port)
}

fn v4_mapped(last: u8, port: u16, flow: u32, scope: u32) -> SocketAddr {
  SocketAddr::V6(SocketAddrV6::new(
    Ipv4Addr::new(192, 0, 2, last).to_ipv6_mapped(),
    port,
    flow,
    scope,
  ))
}

fn v6(last: u16, port: u16) -> SocketAddr {
  SocketAddr::new(
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last)),
    port,
  )
}

fn p(local_last: u8, local_port: u16, peer_last: u8, peer_port: u16) -> Path {
  Path::new(v4(local_last, local_port), v4(peer_last, peer_port))
}

fn ms(v: u64) -> Duration {
  Duration::from_millis(v)
}

fn t_ms(v: u64) -> Time {
  Time::from_nanos(v.saturating_mul(1_000_000))
}

#[cfg(feature = "simulation")]
fn check_ok(paths: &Paths) {
  assert_eq!(paths.check(), Ok(()));
}

#[cfg(not(feature = "simulation"))]
fn check_ok(_paths: &Paths) {}

// ── State transition table rows ──────────────────────────────────────────────

#[test]
fn row_new_initial_validation_and_amplification_budget() {
  let path = p(1, 443, 2, 5000);

  // Client: always Whole, allows u64::MAX, peer ID 0, Last & Probed empty.
  let c = Paths::new(true, true, path, false);
  assert_eq!(c.path(Spot::InUse), Some(&path));
  assert_eq!(c.path(Spot::Last), None);
  assert_eq!(c.path(Spot::Probed), None);
  assert_eq!(c.theirs(Spot::InUse), Some(0));
  assert_eq!(c.allows(Spot::InUse), u64::MAX);
  assert_eq!(c.allows(Spot::Last), 0);
  assert_eq!(c.allows(Spot::Probed), 0);
  assert_eq!(c.deadline(), None);
  check_ok(&c);

  // Server, validated (e.g. Retry token): Whole, allows u64::MAX.
  let sv = Paths::new(false, true, path, true);
  assert_eq!(sv.allows(Spot::InUse), u64::MAX);
  assert_eq!(sv.theirs(Spot::InUse), Some(0));
  check_ok(&sv);

  // Server, unvalidated: Unknown, 3x anti-amplification budget starts at 0.
  let mut su = Paths::new(false, true, path, false);
  assert_eq!(su.allows(Spot::InUse), 0);
  assert_eq!(su.came(&path, 1_200), Origin::Known(Spot::InUse));
  assert_eq!(su.allows(Spot::InUse), 3_600);
  su.went(Spot::InUse, 1_200);
  assert_eq!(su.allows(Spot::InUse), 2_400);
  su.went(Spot::InUse, 5_000); // saturates at 0
  assert_eq!(su.allows(Spot::InUse), 0);
  // Counted in 64 bits on every target, and saturating there without overflow.
  su.came(&path, usize::MAX);
  let came = 1_200u64.saturating_add(u64::try_from(usize::MAX).unwrap_or(u64::MAX));
  assert_eq!(su.allows(Spot::InUse), came.saturating_mul(3) - 6_200);
  su.validated();
  assert_eq!(su.allows(Spot::InUse), u64::MAX);
  check_ok(&su);
}

#[test]
fn row_came_known_client_old_local_and_refused_or_elsewhere() {
  let p_a = p(1, 5000, 10, 443);
  let p_b = p(1, 5000, 20, 443);
  let p_client_old_local = Path::new(v4(1, 5001), v4(10, 443));

  // Client: same peer on another local address counts as Known(InUse); other peer Refused.
  let mut c = Paths::new(true, true, p_a, true);
  c.confirmed();
  assert_eq!(c.came(&p_a, 500), Origin::Known(Spot::InUse));
  assert_eq!(c.came(&p_client_old_local, 500), Origin::Known(Spot::InUse));
  assert_eq!(c.came(&p_b, 500), Origin::Refused);
  // IPv4-mapped IPv6 canonicalizes to the same path.
  let p_a_mapped = Path::new(v4_mapped(1, 5000, 7, 2), v4_mapped(10, 443, 9, 3));
  assert_eq!(c.came(&p_a_mapped, 500), Origin::Known(Spot::InUse));
  check_ok(&c);

  // Server: unknown address Refused before confirmed, Elsewhere after confirmed.
  // disable_active_migration binds the receiver's active moves only, so forbid_moves
  // is a no-op at a server while still forbidding active moves at a client.
  let mut s = Paths::new(false, true, p_a, false);
  assert!(!s.may_move());
  assert_eq!(s.came(&p_b, 1_200), Origin::Refused);
  s.confirmed();
  assert!(s.may_move());
  assert_eq!(s.came(&p_b, 1_200), Origin::Elsewhere);
  s.forbid_moves();
  assert!(s.may_move());
  assert_eq!(s.came(&p_b, 1_200), Origin::Elsewhere);

  c.forbid_moves();
  assert!(!c.may_move());

  let mut s_no_move = Paths::new(false, false, p_a, true);
  s_no_move.confirmed();
  assert!(!s_no_move.may_move());
  assert_eq!(s_no_move.came(&p_b, 1_200), Origin::Refused);
  check_ok(&s);
  check_ok(&s_no_move);
}

#[test]
fn row_question_dedup_cap_probed_occupancy_and_eviction() {
  let p_in = p(1, 443, 2, 5000);
  let p_probe1 = p(1, 443, 3, 5001);
  let p_probe2 = p(1, 443, 4, 5002);
  let mut s = Paths::new(false, true, p_in, true);
  s.confirmed();

  // Unknown path takes empty Probed with came=octets, Unknown, no ID.
  assert_eq!(s.question(&p_probe1, 100, [1; 8]), None);
  assert_eq!(s.path(Spot::Probed), Some(&p_probe1));
  assert_eq!(s.theirs(Spot::Probed), None);
  assert_eq!(s.allows(Spot::Probed), 300);
  assert_eq!(s.answer_owed(Spot::Probed), Some([1; 8]));

  // Duplicate 8 bytes on same path are ignored; distinct 8 bytes are queued in FIFO order.
  assert_eq!(s.question(&p_probe1, 100, [1; 8]), None);
  assert_eq!(s.question(&p_probe1, 100, [2; 8]), None);

  // While Probed has waiting answers, another unknown path cannot evict it.
  assert_eq!(s.question(&p_probe2, 1_200, [9; 8]), None);
  assert_eq!(s.path(Spot::Probed), Some(&p_probe1));

  // Assign a peer ID to Probed and drain its queued answers in FIFO order.
  assert_eq!(s.set_theirs(Spot::Probed, Some(7)), None);
  assert_eq!(s.answer_owed(Spot::Probed), Some([1; 8]));
  s.answered(Spot::Probed);
  assert_eq!(s.answer_owed(Spot::Probed), Some([2; 8]));
  s.answered(Spot::Probed);
  assert_eq!(s.answer_owed(Spot::Probed), None);

  // Now Probed has no answer waiting -> p_probe2 takes Probed and returns evicted ID 7.
  assert_eq!(s.question(&p_probe2, 400, [9; 8]), Some(7));
  assert_eq!(s.path(Spot::Probed), Some(&p_probe2));
  assert_eq!(s.theirs(Spot::Probed), None);
  assert_eq!(s.allows(Spot::Probed), 1_200);
  assert_eq!(s.answer_owed(Spot::Probed), Some([9; 8]));

  // Total ANSWERS_MOST (16) cap holds across all spots combined.
  for i in 0u8..30 {
    assert_eq!(s.question(&p_in, 100, [0xaa, i, 0, 0, 0, 0, 0, 0]), None);
  }
  let mut count = 0usize;
  while s.answer_owed(Spot::Probed).is_some() {
    s.answered(Spot::Probed);
    count += 1;
  }
  while s.answer_owed(Spot::InUse).is_some() {
    s.answered(Spot::InUse);
    count += 1;
  }
  assert_eq!(count, ANSWERS_MOST);
  check_ok(&s);
}

#[test]
fn row_answer_small_to_address_whole_to_whole_and_forgetting_idle_last() {
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let span = ms(1_000);
  let mut s = Paths::new(false, true, p_a, true);
  s.confirmed();

  // Move from validated A to unknown B with 200 octets (allows = 600 < 1200).
  let m = s.moved(t_ms(0), &p_b, 200, 1, span);
  assert_eq!(
    m,
    Moved {
      is_back: false,
      is_port_only: false,
      left_validated: true,
      gone: None,
    }
  );
  assert_eq!(s.path(Spot::InUse), Some(&p_b));
  assert_eq!(s.path(Spot::Last), Some(&p_a));
  assert_eq!(s.allows(Spot::InUse), 600);
  assert_eq!(s.owed_alone(t_ms(0)), Some(Spot::InUse));
  assert!(s.owes_question(t_ms(0), Spot::InUse));
  assert!(s.owes_question(t_ms(0), Spot::Last));

  // Send a small challenge on InUse and a whole challenge on Last.
  s.asked(t_ms(0), Spot::InUse, [0x11; 8], false);
  s.asked(t_ms(0), Spot::Last, [0x22; 8], true);

  // Unknown response payload is ignored.
  assert_eq!(s.answer(t_ms(50), &[0xff; 8]), None);

  // Small challenge answered -> Validation::Address, allows lifts to u64::MAX, new round starts at now!
  assert_eq!(
    s.answer(t_ms(100), &[0x11; 8]),
    Some(Answered {
      spot: Spot::InUse,
      validation: Validation::Address,
      last_forgotten: false,
      gone: None,
    })
  );
  assert_eq!(s.allows(Spot::InUse), u64::MAX);
  assert!(s.owes_question(t_ms(100), Spot::InUse));
  // Send whole challenge on InUse.
  s.asked(t_ms(100), Spot::InUse, [0x33; 8], true);

  // Last's round ends first via answer; Last stays because InUse is not Whole yet.
  assert_eq!(
    s.answer(t_ms(150), &[0x22; 8]),
    Some(Answered {
      spot: Spot::Last,
      validation: Validation::Whole,
      last_forgotten: false,
      gone: None,
    })
  );
  assert_eq!(s.path(Spot::Last), Some(&p_a));
  assert!(!s.owes_question(t_ms(1_500), Spot::Last));

  // Whole challenge on InUse answered -> InUse becomes Whole AND idle Last is forgotten with gone = Some(0)!
  assert_eq!(
    s.answer(t_ms(200), &[0x33; 8]),
    Some(Answered {
      spot: Spot::InUse,
      validation: Validation::Whole,
      last_forgotten: true,
      gone: Some(0),
    })
  );
  assert_eq!(s.path(Spot::Last), None);
  assert_eq!(s.deadline(), None);
  check_ok(&s);
}

#[test]
fn answer_in_use_first_then_last_forgets_last_and_reports_gone() {
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let mut s = Paths::new(false, true, p_a, true);
  s.confirmed();
  s.moved(t_ms(0), &p_b, 1_200, 1, ms(1_000));
  s.asked(t_ms(0), Spot::InUse, [0x11; 8], true);
  s.asked(t_ms(0), Spot::Last, [0x22; 8], true);

  // InUse finishes Whole first; Last still has an active round so Last stays until answered.
  assert_eq!(
    s.answer(t_ms(100), &[0x11; 8]),
    Some(Answered {
      spot: Spot::InUse,
      validation: Validation::Whole,
      last_forgotten: false,
      gone: None,
    })
  );
  assert_eq!(s.path(Spot::Last), Some(&p_a));

  // Answering Last ends its round; since InUse is Whole, Last is forgotten and ID 0 is gone.
  assert_eq!(
    s.answer(t_ms(200), &[0x22; 8]),
    Some(Answered {
      spot: Spot::Last,
      validation: Validation::Whole,
      last_forgotten: true,
      gone: Some(0),
    })
  );
  assert_eq!(s.path(Spot::Last), None);
  assert_eq!(s.deadline(), None);
  check_ok(&s);
}

#[test]
fn answer_last_first_then_in_use_forgets_last_and_reports_gone() {
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let mut s = Paths::new(false, true, p_a, true);
  s.confirmed();
  s.moved(t_ms(0), &p_b, 1_200, 1, ms(1_000));
  s.asked(t_ms(0), Spot::InUse, [0x11; 8], true);
  s.asked(t_ms(0), Spot::Last, [0x22; 8], true);

  // Last finishes first; InUse is still Unknown so Last is kept as fallback.
  assert_eq!(
    s.answer(t_ms(100), &[0x22; 8]),
    Some(Answered {
      spot: Spot::Last,
      validation: Validation::Whole,
      last_forgotten: false,
      gone: None,
    })
  );
  assert_eq!(s.path(Spot::Last), Some(&p_a));

  // InUse finishes Whole second; idle Last is forgotten and ID 0 is gone.
  assert_eq!(
    s.answer(t_ms(200), &[0x11; 8]),
    Some(Answered {
      spot: Spot::InUse,
      validation: Validation::Whole,
      last_forgotten: true,
      gone: Some(0),
    })
  );
  assert_eq!(s.path(Spot::Last), None);
  assert_eq!(s.deadline(), None);
  check_ok(&s);
}

#[test]
fn answer_forgets_last_with_shared_peer_id_reports_gone_none() {
  // Both orders with a shared peer ID 0 (NAT rebinding under same local CID):
  // Last is forgotten (last_forgotten = true), yet gone MUST be None because InUse still holds 0.
  for in_use_first in [true, false] {
    let p_a = p(1, 443, 2, 5000);
    let p_a_port = p(1, 443, 2, 5001);
    let mut s = Paths::new(false, true, p_a, true);
    s.confirmed();
    s.moved(t_ms(0), &p_a_port, 1_200, 0, ms(1_000));
    s.asked(t_ms(0), Spot::InUse, [0x11; 8], true);
    s.asked(t_ms(0), Spot::Last, [0x22; 8], true);

    if in_use_first {
      assert_eq!(
        s.answer(t_ms(50), &[0x11; 8]),
        Some(Answered {
          spot: Spot::InUse,
          validation: Validation::Whole,
          last_forgotten: false,
          gone: None,
        })
      );
      assert_eq!(
        s.answer(t_ms(100), &[0x22; 8]),
        Some(Answered {
          spot: Spot::Last,
          validation: Validation::Whole,
          last_forgotten: true,
          gone: None,
        })
      );
    } else {
      assert_eq!(
        s.answer(t_ms(50), &[0x22; 8]),
        Some(Answered {
          spot: Spot::Last,
          validation: Validation::Whole,
          last_forgotten: false,
          gone: None,
        })
      );
      assert_eq!(
        s.answer(t_ms(100), &[0x11; 8]),
        Some(Answered {
          spot: Spot::InUse,
          validation: Validation::Whole,
          last_forgotten: true,
          gone: None,
        })
      );
    }
    assert_eq!(s.path(Spot::Last), None);
    assert_eq!(s.theirs(Spot::InUse), Some(0));
    check_ok(&s);
  }
}

#[test]
fn row_moved_to_last_probed_port_only_and_shared_id_release() {
  let p_a = p(1, 443, 2, 5000);
  let p_a_port = p(1, 443, 2, 5001);
  let p_c = p(1, 443, 3, 5002);
  let span = ms(1_000);

  let mut s = Paths::new(false, true, p_a, true);
  s.confirmed();

  // Port-only rebinding reusing same peer ID 0 across InUse and Last.
  let m1 = s.moved(t_ms(0), &p_a_port, 1_200, 0, span);
  assert_eq!(
    m1,
    Moved {
      is_back: false,
      is_port_only: true,
      left_validated: true,
      gone: None,
    }
  );
  assert_eq!(s.theirs(Spot::InUse), Some(0));
  assert_eq!(s.theirs(Spot::Last), Some(0));

  // Move back to Last (p_a): is_back=true, is_port_only=true, Last emptied, ID 0 still on InUse so gone=None.
  let m2 = s.moved(t_ms(100), &p_a, 1_200, 0, span);
  assert_eq!(
    m2,
    Moved {
      is_back: true,
      is_port_only: true,
      left_validated: false,
      gone: None,
    }
  );
  assert_eq!(s.path(Spot::InUse), Some(&p_a));
  assert_eq!(s.path(Spot::Last), None);
  assert_eq!(s.deadline(), None);

  // Question from p_c populates Probed; moving to Probed preserves Probed's came credit and pending answers.
  s.question(&p_c, 500, [0x44; 8]);
  assert_eq!(s.came(&p_c, 200), Origin::Known(Spot::Probed)); // total came=700, allows=2100
  let m3 = s.moved(t_ms(200), &p_c, 200, 1, span);
  assert_eq!(
    m3,
    Moved {
      is_back: false,
      is_port_only: false,
      left_validated: true,
      gone: None,
    }
  );
  assert_eq!(s.path(Spot::InUse), Some(&p_c));
  assert_eq!(s.path(Spot::Probed), None);
  assert_eq!(s.allows(Spot::InUse), 2_100); // not double-counted
  assert_eq!(s.answer_owed(Spot::InUse), Some([0x44; 8]));
  check_ok(&s);
}

#[test]
fn row_round_three_questions_and_timeout_outcomes() {
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let span = ms(1_000);

  // 1. Both InUse and Last expire together -> InUse looked at first -> Outcome::Back.
  let mut s = Paths::new(false, true, p_a, true);
  s.confirmed();
  s.moved(t_ms(0), &p_b, 1_200, 1, span);

  for k in 0u64..3 {
    let due = t_ms(k * 1_000);
    assert_eq!(s.deadline(), Some(due));
    assert!(s.owes_question(due, Spot::InUse));
    assert!(s.owes_question(due, Spot::Last));
    s.asked(due, Spot::InUse, [k as u8; 8], true);
    s.asked(due, Spot::Last, [0x80 | k as u8; 8], true);
    assert!(!s.owes_question(due, Spot::InUse));
  }
  // After 3 questions, no more questions owed; deadline is 3 * span.
  assert!(!s.owes_question(t_ms(2_999), Spot::InUse));
  assert_eq!(s.deadline(), Some(t_ms(3_000)));
  assert_eq!(s.handle_deadline(t_ms(2_999)), Outcome::Nothing);
  assert_eq!(
    s.handle_deadline(t_ms(3_000)),
    Outcome::Back { gone: Some(1) }
  );
  assert_eq!(s.path(Spot::InUse), Some(&p_a));
  assert_eq!(s.path(Spot::Last), None);
  assert_eq!(s.deadline(), None);
  // Late answer to expired round no longer validates anything.
  assert_eq!(s.answer(t_ms(3_100), &[0u8; 8]), None);
  check_ok(&s);

  // 2. Last times out while InUse already Whole -> Outcome::LastGone { gone: Some(0) }.
  let mut s2 = Paths::new(false, true, p_a, true);
  s2.confirmed();
  s2.moved(t_ms(0), &p_b, 1_200, 1, span);
  s2.asked(t_ms(0), Spot::InUse, [1; 8], true);
  s2.answer(t_ms(10), &[1; 8]);
  assert_eq!(
    s2.handle_deadline(t_ms(3_000)),
    Outcome::LastGone { gone: Some(0) }
  );
  assert_eq!(s2.path(Spot::Last), None);
  assert_eq!(s2.deadline(), None);
  check_ok(&s2);

  // 3. InUse times out without Last -> Outcome::Lost.
  let mut s3 = Paths::new(false, true, p_a, false);
  s3.confirmed();
  // Move from unvalidated p_a to p_b -> no Last saved.
  let m = s3.moved(t_ms(0), &p_b, 1_200, 1, span);
  assert!(!m.left_validated);
  assert_eq!(m.gone, Some(0));
  assert_eq!(s3.path(Spot::Last), None);
  assert_eq!(s3.handle_deadline(t_ms(3_000)), Outcome::Lost);
  assert_eq!(s3.deadline(), None);
  check_ok(&s3);
}

#[test]
fn row_local_changed_and_may_change_rules() {
  let p_a = Path::new(v4(1, 5000), v4(10, 443));
  let mut c = Paths::new(true, true, p_a, false);

  // Before confirmation: may_change is false.
  assert!(!c.may_change(&v4(1, 5001)));
  c.confirmed();

  // Same address (including IPv4-mapped IPv6 form): may_change is false.
  assert!(!c.may_change(&v4(1, 5000)));
  assert!(!c.may_change(&v4_mapped(1, 5000, 0, 0)));

  // Different port on same IP: may_change is true, is_port_only is true.
  assert!(c.may_change(&v4(1, 5001)));
  let m1 = c.local_changed(v4(1, 5001), 1);
  assert_eq!(
    m1,
    Moved {
      is_back: false,
      is_port_only: true,
      left_validated: false,
      gone: Some(0),
    }
  );
  assert_eq!(
    c.path(Spot::InUse),
    Some(&Path::new(v4(1, 5001), v4(10, 443)))
  );
  assert_eq!(c.theirs(Spot::InUse), Some(1));
  assert_eq!(c.allows(Spot::InUse), u64::MAX);
  assert_eq!(c.deadline(), None);

  // Different IP: is_port_only is false.
  let new_v6 = v6(2, 5001);
  assert!(c.may_change(&new_v6));
  let m2 = c.local_changed(new_v6, 2);
  assert_eq!(
    m2,
    Moved {
      is_back: false,
      is_port_only: false,
      left_validated: false,
      gone: Some(1),
    }
  );

  // After forbid_moves: may_change is false.
  c.forbid_moves();
  assert!(!c.may_change(&v4(1, 5002)));

  // Server: may_change is always false.
  let mut s = Paths::new(false, true, p_a, true);
  s.confirmed();
  assert!(!s.may_change(&v4(1, 5002)));
  check_ok(&c);
  check_ok(&s);
}

// ── Required named test ──────────────────────────────────────────────────────

#[test]
fn a_move_with_something_in_flight_and_less_than_400_octets() {
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let span = ms(1_000);
  let mut s = Paths::new(false, true, p_a, true);
  s.confirmed();

  // First packet from new address has 399 octets -> allows = 1,197 < 1,200 (no whole datagram).
  let m = s.moved(t_ms(0), &p_b, 399, 1, span);
  assert!(m.left_validated);
  assert_eq!(s.allows(Spot::InUse), 1_197);
  assert_eq!(s.owed_alone(t_ms(0)), Some(Spot::InUse));
  assert!(s.owes_question(t_ms(0), Spot::InUse));

  // Spend the full 1,197-octet budget on the small probe + in-flight packet -> allows = 0 (< 64).
  s.went(Spot::InUse, 1_197);
  s.asked(t_ms(0), Spot::InUse, [0xaa; 8], false);
  // Drain Last's questions so only InUse's blocked round controls deadline.
  s.asked(t_ms(0), Spot::Last, [0xbb; 8], true);
  s.answer(t_ms(10), &[0xbb; 8]);
  assert_eq!(s.allows(Spot::InUse), 0);

  // At t=1s and t=2s: question stays owed, but owed_alone skips InUse (< 64) and
  // deadline() is STILL present at 3*span (3s), never a passed question time!
  assert!(s.owes_question(t_ms(1_000), Spot::InUse));
  assert_eq!(s.owed_alone(t_ms(1_000)), None);
  assert_eq!(s.deadline(), Some(t_ms(3_000)));
  assert_eq!(s.handle_deadline(t_ms(2_999)), Outcome::Nothing);

  // At t=3s: the round ends and falls back to Last!
  assert_eq!(
    s.handle_deadline(t_ms(3_000)),
    Outcome::Back { gone: Some(1) }
  );
  assert_eq!(s.path(Spot::InUse), Some(&p_a));
  assert_eq!(s.deadline(), None);
  check_ok(&s);
}

// ── Regression tests for named mistakes ──────────────────────────────────────

#[test]
fn mistake_01_unvalidated_former_path_is_not_kept() {
  // Former path must not be kept in Last if it was never validated (two moves in a row).
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let p_c = p(1, 443, 4, 5002);
  let mut s = Paths::new(false, true, p_a, true);
  s.confirmed();
  let m1 = s.moved(t_ms(0), &p_b, 1_200, 1, ms(1_000));
  assert!(m1.left_validated);
  assert_eq!(s.path(Spot::Last), Some(&p_a));

  // Second move before B is validated: Last must remain A, and B's ID 1 must be gone.
  let m2 = s.moved(t_ms(100), &p_c, 1_200, 2, ms(1_000));
  assert!(!m2.left_validated);
  assert_eq!(s.path(Spot::Last), Some(&p_a));
  assert_eq!(m2.gone, Some(1));
  check_ok(&s);
}

#[test]
fn mistake_02_answer_counts_regardless_of_receiving_path() {
  // An answer counts by its 8 octets regardless of which path received the datagram.
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let mut s = Paths::new(false, true, p_a, true);
  s.confirmed();
  s.moved(t_ms(0), &p_b, 1_200, 1, ms(1_000));
  s.asked(t_ms(0), Spot::InUse, [0x11; 8], true);
  s.asked(t_ms(0), Spot::Last, [0x22; 8], true);

  // Datagram arrives on Last carrying InUse's PATH_RESPONSE.
  let _ = s.came(&p_a, 100);
  assert_eq!(
    s.answer(t_ms(50), &[0x11; 8]),
    Some(Answered {
      spot: Spot::InUse,
      validation: Validation::Whole,
      last_forgotten: false,
      gone: None,
    })
  );

  // Datagram arrives on InUse carrying Last's PATH_RESPONSE.
  let _ = s.came(&p_b, 100);
  assert_eq!(
    s.answer(t_ms(60), &[0x22; 8]),
    Some(Answered {
      spot: Spot::Last,
      validation: Validation::Whole,
      last_forgotten: true,
      gone: Some(0),
    })
  );
  check_ok(&s);
}

#[test]
fn mistake_03_small_question_only_validates_address() {
  // A small (< 1200) question only validates Address, never Whole.
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let mut s = Paths::new(false, true, p_a, true);
  s.confirmed();
  s.moved(t_ms(0), &p_b, 200, 1, ms(1_000));
  s.asked(t_ms(0), Spot::InUse, [0x55; 8], false);
  assert_eq!(
    s.answer(t_ms(50), &[0x55; 8]),
    Some(Answered {
      spot: Spot::InUse,
      validation: Validation::Address,
      last_forgotten: false,
      gone: None,
    })
  );
  assert!(s.owes_question(t_ms(50), Spot::InUse));
  check_ok(&s);
}

#[test]
fn mistake_04_forged_address_does_not_evict_waiting_answers() {
  // A forged address must not evict Probed while it still has answers waiting.
  let p_a = p(1, 443, 2, 5000);
  let p_honest = p(1, 443, 3, 5001);
  let p_forged = p(1, 443, 4, 5002);
  let mut s = Paths::new(false, true, p_a, true);
  s.confirmed();
  s.question(&p_honest, 1_200, [0x77; 8]);
  s.question(&p_forged, 1_200, [0x88; 8]);
  assert_eq!(s.path(Spot::Probed), Some(&p_honest));
  assert_eq!(s.answer_owed(Spot::Probed), Some([0x77; 8]));
  check_ok(&s);
}

#[test]
fn mistake_05_deadline_skips_amplification_blocked_questions() {
  // deadline() must not return a passed question time while budget < 64 blocks sending.
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let mut s = Paths::new(false, true, p_a, true);
  s.confirmed();
  s.moved(t_ms(0), &p_b, 10, 1, ms(1_000)); // allows = 30 < 64
  // Finish Last's round so only InUse remains.
  s.asked(t_ms(0), Spot::Last, [0x11; 8], true);
  s.answer(t_ms(10), &[0x11; 8]);
  assert_eq!(s.deadline(), Some(t_ms(3_000)));
  check_ok(&s);
}

#[test]
fn mistake_06_datagram_octets_counted_in_came() {
  // Octets of a datagram must count in came() even before anything opens.
  let p_a = p(1, 443, 2, 5000);
  let mut s = Paths::new(false, true, p_a, false);
  let _ = s.came(&p_a, 1_200);
  assert_eq!(s.allows(Spot::InUse), 3_600);
  check_ok(&s);
}

#[test]
fn mistake_07_old_validated_path_is_asked_on_move() {
  // Moving away from a validated path must start a question round on Last.
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let mut s = Paths::new(false, true, p_a, true);
  s.confirmed();
  s.moved(t_ms(0), &p_b, 1_200, 1, ms(1_000));
  assert!(s.owes_question(t_ms(0), Spot::Last));
  check_ok(&s);
}

#[test]
fn mistake_08_shared_peer_id_not_released_early() {
  // A peer ID shared between InUse and Last must not be reported as gone until neither holds it.
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 2, 5001);
  let p_c = p(1, 443, 3, 5002);
  let mut s = Paths::new(false, true, p_a, true);
  s.confirmed();
  // Both InUse (p_b) and Last (p_a) share peer ID 0.
  s.moved(t_ms(0), &p_b, 1_200, 0, ms(1_000));
  // Unvalidated p_b moves to p_c with ID 1; Last still holds 0 so gone MUST be None.
  let m = s.moved(t_ms(10), &p_c, 1_200, 1, ms(1_000));
  assert_eq!(m.gone, None);
  check_ok(&s);
}

#[test]
fn mistake_09_local_changed_returns_former_peer_id() {
  // local_changed must report the old peer ID as gone.
  let p_a = Path::new(v4(1, 5000), v4(10, 443));
  let mut c = Paths::new(true, true, p_a, true);
  c.confirmed();
  let m = c.local_changed(v4(1, 5001), 1);
  assert_eq!(m.gone, Some(0));
  check_ok(&c);
}

#[test]
fn mistake_10a_may_change_rejects_same_address() {
  // may_change must be false for the local address already in use.
  let p_a = Path::new(v4(1, 5000), v4(10, 443));
  let mut c = Paths::new(true, true, p_a, true);
  c.confirmed();
  assert!(!c.may_change(&v4(1, 5000)));
  check_ok(&c);
}

#[test]
fn mistake_10b_may_change_rejects_before_confirmation() {
  // may_change must be false before handshake confirmation.
  let p_a = Path::new(v4(1, 5000), v4(10, 443));
  let c = Paths::new(true, true, p_a, true);
  assert!(!c.may_change(&v4(1, 5001)));
  check_ok(&c);
}

#[test]
fn mistake_11_client_accepts_server_packets_to_old_local_address() {
  // A client must accept packets from the server arriving on its former local address.
  let p_new = Path::new(v4(1, 5001), v4(10, 443));
  let p_old = Path::new(v4(1, 5000), v4(10, 443));
  let mut c = Paths::new(true, true, p_new, true);
  c.confirmed();
  assert_eq!(c.came(&p_old, 1_200), Origin::Known(Spot::InUse));
  check_ok(&c);
}

#[test]
fn small_answer_keeps_outstanding_whole_question_in_both_orders() {
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let span = ms(1_000);

  // Order 1: small answer arrives before whole answer (same packet or later).
  let mut s = Paths::new(false, true, p_a, true);
  s.confirmed();
  s.moved(t_ms(0), &p_b, 100, 1, span);
  assert!(s.owes_question(t_ms(0), Spot::InUse));
  s.asked(t_ms(0), Spot::InUse, [1; 8], false);

  // Peer sends enough octets to allow a 1,200-octet whole probe at slot 1.
  assert_eq!(s.came(&p_b, 500), Origin::Known(Spot::InUse));
  assert!(s.owes_question(t_ms(1_000), Spot::InUse));
  s.asked(t_ms(1_000), Spot::InUse, [2; 8], true);

  let small_res = s.answer(t_ms(1_050), &[1; 8]);
  assert_eq!(
    small_res,
    Some(Answered {
      spot: Spot::InUse,
      validation: Validation::Address,
      last_forgotten: false,
      gone: None,
    })
  );
  // The whole question sent in the prior round stays live in the new round.
  assert!(!s.owes_question(t_ms(1_050), Spot::InUse));
  assert!(s.owes_question(t_ms(2_050), Spot::InUse));
  let whole_res = s.answer(t_ms(1_050), &[2; 8]);
  assert_eq!(
    whole_res,
    Some(Answered {
      spot: Spot::InUse,
      validation: Validation::Whole,
      last_forgotten: false,
      gone: None,
    })
  );
  check_ok(&s);

  // Two outstanding whole questions carried over leave at most one new slot.
  let mut s_two = Paths::new(false, true, p_a, true);
  s_two.confirmed();
  s_two.moved(t_ms(0), &p_b, 100, 1, span);
  s_two.asked(t_ms(0), Spot::InUse, [1; 8], false);
  s_two.came(&p_b, 1_200);
  s_two.asked(t_ms(1_000), Spot::InUse, [2; 8], true);
  s_two.asked(t_ms(2_000), Spot::InUse, [3; 8], true);
  let r1 = s_two.answer(t_ms(2_100), &[1; 8]).unwrap();
  assert_eq!(r1.validation, Validation::Address);
  assert!(!s_two.owes_question(t_ms(3_100), Spot::InUse));
  assert!(s_two.owes_question(t_ms(4_100), Spot::InUse));
  let r2 = s_two.answer(t_ms(2_100), &[3; 8]).unwrap();
  assert_eq!(r2.validation, Validation::Whole);
  check_ok(&s_two);

  // Order 2: whole answer arrives first; path validates immediately and small
  // answer behind it is ignored.
  let mut s_rev = Paths::new(false, true, p_a, true);
  s_rev.confirmed();
  s_rev.moved(t_ms(0), &p_b, 100, 1, span);
  s_rev.asked(t_ms(0), Spot::InUse, [1; 8], false);
  s_rev.came(&p_b, 500);
  s_rev.asked(t_ms(1_000), Spot::InUse, [2; 8], true);
  let r_whole = s_rev.answer(t_ms(1_050), &[2; 8]).unwrap();
  assert_eq!(r_whole.validation, Validation::Whole);
  assert_eq!(s_rev.answer(t_ms(1_050), &[1; 8]), None);
  check_ok(&s_rev);
}

#[test]
fn question_and_answer_on_last_keeps_owed_answer_on_probed() {
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let p_c = p(1, 443, 4, 5002);
  let span = ms(1_000);

  // Probed empty: Last carries its waiting answer and peer ID into Probed.
  let mut s = Paths::new(false, true, p_a, true);
  s.confirmed();
  s.moved(t_ms(0), &p_b, 1_200, 1, span);
  s.asked(t_ms(0), Spot::InUse, [1; 8], true);
  s.asked(t_ms(0), Spot::Last, [2; 8], true);
  let _ = s.answer(t_ms(50), &[1; 8]).unwrap();
  assert!(s.path(Spot::Last).is_some());

  // One packet from the old path carries both a PATH_CHALLENGE and the
  // matching PATH_RESPONSE that ends Last's round.
  assert_eq!(s.question(&p_a, 1_200, [9; 8]), None);
  assert_eq!(s.answer_owed(Spot::Last), Some([9; 8]));
  let ans = s.answer(t_ms(100), &[2; 8]).unwrap();
  assert_eq!(
    ans,
    Answered {
      spot: Spot::Last,
      validation: Validation::Whole,
      last_forgotten: true,
      gone: None,
    }
  );
  assert_eq!(s.path(Spot::Last), None);
  assert_eq!(s.path(Spot::Probed), Some(&p_a));
  assert_eq!(s.theirs(Spot::Probed), Some(0));
  assert_eq!(s.answer_owed(Spot::Probed), Some([9; 8]));
  assert_eq!(s.owed_alone(t_ms(100)), Some(Spot::Probed));
  check_ok(&s);

  // Probed occupied with an ID but no waiting answer: Last replaces Probed and
  // Probed's former ID is reported gone.
  let mut s2 = Paths::new(false, true, p_a, true);
  s2.confirmed();
  assert_eq!(s2.question(&p_c, 200, [7; 8]), None);
  assert_eq!(s2.set_theirs(Spot::Probed, Some(2)), None);
  s2.answered(Spot::Probed);
  s2.moved(t_ms(0), &p_b, 1_200, 1, span);
  s2.asked(t_ms(0), Spot::InUse, [1; 8], true);
  s2.asked(t_ms(0), Spot::Last, [2; 8], true);
  let _ = s2.answer(t_ms(50), &[1; 8]).unwrap();
  assert_eq!(s2.question(&p_a, 1_200, [9; 8]), None);
  let ans2 = s2.answer(t_ms(100), &[2; 8]).unwrap();
  assert_eq!(
    ans2,
    Answered {
      spot: Spot::Last,
      validation: Validation::Whole,
      last_forgotten: true,
      gone: Some(2),
    }
  );
  assert_eq!(s2.path(Spot::Probed), Some(&p_a));
  assert_eq!(s2.theirs(Spot::Probed), Some(0));
  assert_eq!(s2.answer_owed(Spot::Probed), Some([9; 8]));
  check_ok(&s2);

  // Probed already has a waiting answer: keep Probed, drop Last and its answer.
  let mut s3 = Paths::new(false, true, p_a, true);
  s3.confirmed();
  assert_eq!(s3.question(&p_c, 200, [7; 8]), None);
  s3.moved(t_ms(0), &p_b, 1_200, 1, span);
  s3.asked(t_ms(0), Spot::InUse, [1; 8], true);
  s3.asked(t_ms(0), Spot::Last, [2; 8], true);
  let _ = s3.answer(t_ms(50), &[1; 8]).unwrap();
  assert_eq!(s3.question(&p_a, 1_200, [9; 8]), None);
  let ans3 = s3.answer(t_ms(100), &[2; 8]).unwrap();
  assert_eq!(
    ans3,
    Answered {
      spot: Spot::Last,
      validation: Validation::Whole,
      last_forgotten: true,
      gone: Some(0),
    }
  );
  assert_eq!(s3.path(Spot::Probed), Some(&p_c));
  assert_eq!(s3.answer_owed(Spot::Probed), Some([7; 8]));
  check_ok(&s3);
}

#[test]
fn client_question_to_old_local_address_is_ignored_while_came_still_accepts() {
  let local_a = v4(1, 5000);
  let local_b = v4(1, 5001);
  let peer = v4(10, 443);
  let p_a = Path::new(local_a, peer);
  let p_b = Path::new(local_b, peer);

  let mut c = Paths::new(true, true, p_a, true);
  c.confirmed();
  let _ = c.local_changed(local_b, 1);

  // Packet to former local address still opens and counts, but its challenge is
  // not answered because the old local address is gone.
  assert_eq!(c.came(&p_a, 300), Origin::Known(Spot::InUse));
  assert_eq!(c.question(&p_a, 300, [1; 8]), None);
  assert_eq!(c.answer_owed(Spot::InUse), None);

  // Challenge arriving on the current local address is queued normally.
  assert_eq!(c.question(&p_b, 300, [2; 8]), None);
  assert_eq!(c.answer_owed(Spot::InUse), Some([2; 8]));
  check_ok(&c);
}

#[test]
fn client_local_changed_drops_queued_answers_from_former_local_address() {
  let local_a = v4(1, 5000);
  let local_b = v4(1, 5001);
  let peer = v4(10, 443);
  let p_a = Path::new(local_a, peer);

  let mut c = Paths::new(true, true, p_a, true);
  c.confirmed();
  assert_eq!(c.question(&p_a, 300, [1; 8]), None);
  assert_eq!(c.answer_owed(Spot::InUse), Some([1; 8]));

  let _ = c.local_changed(local_b, 1);
  assert_eq!(c.answer_owed(Spot::InUse), None);
  check_ok(&c);
}

#[test]
fn path_challenge_retransmit_span_is_at_least_pto() {
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let active_pto = ms(250);
  let initial_pto = ms(1_000);
  let span = active_pto.max(initial_pto);

  let mut s = Paths::new(false, true, p_a, true);
  s.confirmed();
  s.moved(t_ms(0), &p_b, 1_200, 1, span);

  // First challenges are due immediately on both InUse and Last.
  assert!(s.owes_question(t_ms(0), Spot::InUse));
  assert!(s.owes_question(t_ms(0), Spot::Last));
  s.asked(t_ms(0), Spot::InUse, [1; 8], true);
  s.asked(t_ms(0), Spot::Last, [10; 8], true);

  // Retransmission interval must not be shorter than span = max(active_pto, initial_pto).
  assert_eq!(s.deadline(), Some(t_ms(1_000)));
  assert!(!s.owes_question(t_ms(250), Spot::InUse));
  assert!(!s.owes_question(t_ms(999), Spot::InUse));
  assert!(!s.owes_question(t_ms(999), Spot::Last));
  assert!(s.owes_question(t_ms(1_000), Spot::InUse));
  assert!(s.owes_question(t_ms(1_000), Spot::Last));

  s.asked(t_ms(1_000), Spot::InUse, [2; 8], true);
  s.asked(t_ms(1_000), Spot::Last, [11; 8], true);
  assert_eq!(s.deadline(), Some(t_ms(2_000)));
  assert!(!s.owes_question(t_ms(1_999), Spot::InUse));
  assert!(!s.owes_question(t_ms(1_999), Spot::Last));
  assert!(s.owes_question(t_ms(2_000), Spot::InUse));
  assert!(s.owes_question(t_ms(2_000), Spot::Last));

  s.asked(t_ms(2_000), Spot::InUse, [3; 8], true);
  s.asked(t_ms(2_000), Spot::Last, [12; 8], true);
  assert_eq!(s.deadline(), Some(t_ms(3_000)));
  assert_eq!(s.handle_deadline(t_ms(2_999)), Outcome::Nothing);
  assert!(!s.owes_question(t_ms(2_999), Spot::InUse));
  check_ok(&s);
}

#[test]
fn a_server_is_not_bound_by_disable_active_migration() {
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let mut s = Paths::new(false, true, p_a, true);
  s.confirmed();
  assert!(s.may_move());
  assert_eq!(s.came(&p_b, 1_200), Origin::Elsewhere);

  // Receiving disable_active_migration from the client restricts active moves
  // only; a server never migrates actively, so client migration stays open.
  s.forbid_moves();
  assert!(s.may_move());
  assert_eq!(s.came(&p_b, 1_200), Origin::Elsewhere);
  check_ok(&s);

  // A client receiving disable_active_migration IS bound and stops moving.
  let mut c = Paths::new(true, true, Path::new(v4(2, 5000), v4(1, 443)), true);
  c.confirmed();
  assert!(c.may_move());
  assert!(c.may_change(&v4(2, 5001)));
  c.forbid_moves();
  assert!(!c.may_move());
  assert!(!c.may_change(&v4(2, 5001)));
  check_ok(&c);
}

#[test]
fn a_question_on_the_path_that_is_left_is_still_answered() {
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let p_c = p(1, 443, 4, 5002);
  let span = ms(1_000);

  let mut s = Paths::new(false, true, p_a, true);
  s.confirmed();

  // Move from A (ID 0) to B (ID 1), queue a PATH_CHALLENGE on B, then move back to A.
  let m1 = s.moved(t_ms(0), &p_b, 1_200, 1, span);
  assert!(m1.left_validated);
  assert_eq!(m1.gone, None);
  assert_eq!(s.question(&p_b, 1_200, [0xab; 8]), None);
  assert_eq!(s.answer_owed(Spot::InUse), Some([0xab; 8]));

  let m2 = s.moved(t_ms(50), &p_a, 1_200, 0, span);
  assert!(m2.is_back);
  assert_eq!(m2.gone, None);
  assert_eq!(s.path(Spot::InUse), Some(&p_a));
  assert_eq!(s.path(Spot::Last), None);
  assert_eq!(s.path(Spot::Probed), Some(&p_b));
  assert_eq!(s.theirs(Spot::Probed), Some(1));
  assert_eq!(s.answer_owed(Spot::Probed), Some([0xab; 8]));
  assert_eq!(s.owed_alone(t_ms(50)), Some(Spot::Probed));
  check_ok(&s);

  // Sending B's answer leaves Probed replaceable, releasing B's ID 1 once evicted.
  s.answered(Spot::Probed);
  assert_eq!(s.answer_owed(Spot::Probed), None);
  assert_eq!(s.question(&p_c, 1_200, [0xcd; 8]), Some(1));
  assert_eq!(s.path(Spot::Probed), Some(&p_c));
  check_ok(&s);

  // When Probed already holds a waiting answer, moving back drops the left path
  // and releases its peer ID instead of clobbering Probed.
  let mut s2 = Paths::new(false, true, p_a, true);
  s2.confirmed();
  assert_eq!(s2.question(&p_c, 1_200, [0x77; 8]), None);
  let _ = s2.moved(t_ms(0), &p_b, 1_200, 1, span);
  assert_eq!(s2.question(&p_b, 1_200, [0x88; 8]), None);
  let back = s2.moved(t_ms(50), &p_a, 1_200, 0, span);
  assert!(back.is_back);
  assert_eq!(back.gone, Some(1));
  assert_eq!(s2.path(Spot::Probed), Some(&p_c));
  assert_eq!(s2.answer_owed(Spot::Probed), Some([0x77; 8]));
  check_ok(&s2);
}

#[test]
fn a_move_onto_probed_turns_all_three_places_round() {
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let p_c = p(1, 443, 4, 5002);
  let span = ms(1_000);

  let mut s = Paths::new(false, true, p_a, true);
  s.confirmed();

  // Move to B (ID 1) and validate B while Last (A, ID 0) still has an active round.
  let _ = s.moved(t_ms(0), &p_b, 1_200, 1, span);
  s.asked(t_ms(0), Spot::InUse, [0x11; 8], true);
  let _ = s.answer(t_ms(10), &[0x11; 8]).unwrap();

  // Put C on Probed (ID 2), and queue waiting answers on ALL THREE places.
  assert_eq!(s.question(&p_c, 1_200, [0xcc; 8]), None);
  assert_eq!(s.set_theirs(Spot::Probed, Some(2)), None);
  assert_eq!(s.question(&p_b, 1_200, [0xbb; 8]), None);
  assert_eq!(s.question(&p_a, 1_200, [0xaa; 8]), None);
  check_ok(&s);

  // Move onto Probed (C, ID 2): InUse(B)->Last, Last(A)->Probed, Probed(C)->InUse.
  let m = s.moved(t_ms(20), &p_c, 1_200, 2, span);
  assert!(!m.is_back);
  assert!(m.left_validated);
  assert_eq!(m.gone, None);

  assert_eq!(s.path(Spot::InUse), Some(&p_c));
  assert_eq!(s.theirs(Spot::InUse), Some(2));
  assert_eq!(s.answer_owed(Spot::InUse), Some([0xcc; 8]));
  assert!(s.owes_question(t_ms(20), Spot::InUse));

  assert_eq!(s.path(Spot::Last), Some(&p_b));
  assert_eq!(s.theirs(Spot::Last), Some(1));
  assert_eq!(s.answer_owed(Spot::Last), Some([0xbb; 8]));
  assert!(s.owes_question(t_ms(20), Spot::Last));

  assert_eq!(s.path(Spot::Probed), Some(&p_a));
  assert_eq!(s.theirs(Spot::Probed), Some(0));
  assert_eq!(s.answer_owed(Spot::Probed), Some([0xaa; 8]));
  assert!(!s.owes_question(t_ms(20), Spot::Probed));
  assert_eq!(s.allows(Spot::Probed), u64::MAX);
  check_ok(&s);

  // Drain all three answers and verify none were duplicated or lost.
  s.answered(Spot::InUse);
  assert_eq!(s.answer_owed(Spot::InUse), None);
  s.answered(Spot::Last);
  assert_eq!(s.answer_owed(Spot::Last), None);
  s.answered(Spot::Probed);
  assert_eq!(s.answer_owed(Spot::Probed), None);
  check_ok(&s);
}

#[test]
fn an_idle_last_goes_behind_a_move_onto_probed() {
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let p_c = p(1, 443, 4, 5002);
  let span = ms(1_000);

  let mut s = Paths::new(false, true, p_a, true);
  s.confirmed();
  check_ok(&s);

  // 1. Move from validated A (ID 0) to B (ID 1).
  let m1 = s.moved(t_ms(0), &p_b, 1_200, 1, span);
  assert!(m1.left_validated);
  assert_eq!(m1.gone, None);
  check_ok(&s);

  // 2. Ask both InUse (B) and Last (A); answer B so B becomes Whole.
  s.asked(t_ms(0), Spot::InUse, [0x11; 8], true);
  s.asked(t_ms(0), Spot::Last, [0x22; 8], true);
  let a1 = s.answer(t_ms(10), &[0x11; 8]).unwrap();
  assert_eq!(a1.spot, Spot::InUse);
  assert_eq!(a1.validation, Validation::Whole);
  assert!(!a1.last_forgotten);
  check_ok(&s);

  // 3. Queue a challenge on Last (A), then finish Last's round: A moves into
  //    Probed with its answer and validation clamped to Address.
  assert_eq!(s.question(&p_a, 1_200, [0x99; 8]), None);
  let a2 = s.answer(t_ms(20), &[0x22; 8]).unwrap();
  assert_eq!(a2.spot, Spot::Last);
  assert!(a2.last_forgotten);
  assert_eq!(a2.gone, None);
  assert_eq!(s.path(Spot::Probed), Some(&p_a));
  assert_eq!(s.theirs(Spot::Probed), Some(0));
  assert_eq!(s.answer_owed(Spot::Probed), Some([0x99; 8]));
  check_ok(&s);

  // 4. Move from validated B (ID 1) to C (ID 2).
  let m2 = s.moved(t_ms(30), &p_c, 1_200, 2, span);
  assert!(m2.left_validated);
  assert_eq!(m2.gone, None);
  check_ok(&s);

  // 5. Answer Last (B) before InUse (C) validates: Last (B) becomes idle.
  s.asked(t_ms(30), Spot::Last, [0x33; 8], true);
  let a3 = s.answer(t_ms(40), &[0x33; 8]).unwrap();
  assert_eq!(a3.spot, Spot::Last);
  assert!(!a3.last_forgotten);
  assert_eq!(a3.gone, None);
  assert_eq!(s.path(Spot::Last), Some(&p_b));
  check_ok(&s);

  // 6. Move onto Probed (A, ID 0): because Probed is at most Address, a round
  //    starts on InUse (A), idle Last (B) remains valid behind it, and C goes.
  let m3 = s.moved(t_ms(50), &p_a, 1_200, 0, span);
  assert!(!m3.is_back);
  assert!(!m3.left_validated);
  assert_eq!(m3.gone, Some(2));
  assert_eq!(s.path(Spot::InUse), Some(&p_a));
  assert_eq!(s.path(Spot::Last), Some(&p_b));
  assert_eq!(s.path(Spot::Probed), None);
  assert_eq!(s.answer_owed(Spot::InUse), Some([0x99; 8]));
  assert!(s.owes_question(t_ms(50), Spot::InUse));
  assert!(s.deadline().is_some());
  check_ok(&s);

  // 7. Complete InUse (A)'s round: idle Last (B, ID 1) is forgotten cleanly.
  s.asked(t_ms(50), Spot::InUse, [0x44; 8], true);
  let a4 = s.answer(t_ms(60), &[0x44; 8]).unwrap();
  assert_eq!(
    a4,
    Answered {
      spot: Spot::InUse,
      validation: Validation::Whole,
      last_forgotten: true,
      gone: Some(1),
    }
  );
  assert_eq!(s.path(Spot::Last), None);
  assert_eq!(s.deadline(), None);
  check_ok(&s);
}

#[test]
fn mistake_12a_answer_forgetting_last_reports_flag_and_gone_in_use_first() {
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let mut s = Paths::new(false, true, p_a, true);
  s.confirmed();
  s.moved(t_ms(0), &p_b, 1_200, 1, ms(1_000));
  s.asked(t_ms(0), Spot::InUse, [0x11; 8], true);
  s.asked(t_ms(0), Spot::Last, [0x22; 8], true);
  let _ = s.answer(t_ms(50), &[0x11; 8]);
  let second = s
    .answer(t_ms(60), &[0x22; 8])
    .expect("second answer should match");
  assert!(second.last_forgotten);
  assert_eq!(second.gone, Some(0));
  check_ok(&s);
}

#[test]
fn mistake_12b_answer_forgetting_last_reports_flag_and_gone_last_first() {
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let mut s = Paths::new(false, true, p_a, true);
  s.confirmed();
  s.moved(t_ms(0), &p_b, 1_200, 1, ms(1_000));
  s.asked(t_ms(0), Spot::InUse, [0x11; 8], true);
  s.asked(t_ms(0), Spot::Last, [0x22; 8], true);
  let _ = s.answer(t_ms(50), &[0x22; 8]);
  let second = s
    .answer(t_ms(60), &[0x11; 8])
    .expect("second answer should match");
  assert!(second.last_forgotten);
  assert_eq!(second.gone, Some(0));
  check_ok(&s);
}

// ── Simulation marks & canonical digest ──────────────────────────────────────

#[cfg(feature = "simulation")]
#[test]
fn all_five_paths_marks_are_reachable_and_named() {
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let p_c = p(1, 443, 4, 5002);
  let mut seen: u128 = 0;

  // 1. small answer -> Address + 2. Back to Last + 4. Probed kept under flood
  let mut s = Paths::new(false, true, p_a, true);
  s.confirmed();
  s.question(&p_b, 1_200, [1; 8]);
  s.question(&p_c, 1_200, [2; 8]); // kept under flood
  s.moved(t_ms(0), &p_c, 200, 1, ms(1_000));
  s.asked(t_ms(0), Spot::InUse, [3; 8], false);
  s.answer(t_ms(0), &[3; 8]); // small answer
  s.handle_deadline(t_ms(3_000)); // Back to Last
  seen |= s.marks();
  assert_eq!(s.marks(), 0);

  // 3. Lost (no Last)
  let mut s2 = Paths::new(false, true, p_a, false);
  s2.confirmed();
  s2.moved(t_ms(0), &p_b, 1_200, 1, ms(1_000));
  s2.handle_deadline(t_ms(3_000));
  seen |= s2.marks();

  // 5. Client packet to old local address
  let mut c = Paths::new(true, true, Path::new(v4(1, 5001), v4(10, 443)), true);
  c.confirmed();
  let _ = c.came(&Path::new(v4(1, 5000), v4(10, 443)), 100);
  seen |= c.marks();

  let all = MARK_PATHS_SMALL_ANSWER_ADDRESS_ONLY
    | MARK_PATHS_VALIDATION_BACK_TO_LAST
    | MARK_PATHS_VALIDATION_LOST
    | MARK_PATHS_PROBED_KEPT_UNDER_FLOOD
    | MARK_PATHS_CLIENT_PACKET_TO_OLD_LOCAL;
  assert_eq!(seen & all, all);

  for bit in [
    MARK_PATHS_SMALL_ANSWER_ADDRESS_ONLY,
    MARK_PATHS_VALIDATION_BACK_TO_LAST,
    MARK_PATHS_VALIDATION_LOST,
    MARK_PATHS_PROBED_KEPT_UNDER_FLOOD,
    MARK_PATHS_CLIENT_PACKET_TO_OLD_LOCAL,
  ] {
    let idx = bit.trailing_zeros() as usize;
    assert!(MARKS[idx].starts_with("paths."), "idx={idx}");
  }
}

#[cfg(feature = "simulation")]
#[test]
fn digest_is_canonical_across_ipv4_and_ipv4_mapped_ipv6() {
  let a = Paths::new(false, true, Path::new(v4(1, 443), v4(2, 5000)), false);
  let b = Paths::new(
    false,
    true,
    Path::new(v4_mapped(1, 443, 12, 3), v4_mapped(2, 5000, 99, 7)),
    false,
  );
  assert_eq!(a.digest(), b.digest());
}

#[test]
fn a_late_clock_says_what_a_punctual_one_says() {
  fn drain(paths: &mut Paths, now: Time) -> Vec<Outcome> {
    let mut out = Vec::new();
    loop {
      let o = paths.handle_deadline(now);
      check_ok(paths);
      if o == Outcome::Nothing {
        return out;
      }
      out.push(o);
    }
  }

  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let p_c = p(1, 443, 4, 5002);
  let span = ms(1_000);

  let setup = || {
    let mut s = Paths::new(false, true, p_a, true);
    s.confirmed();
    let _ = s.moved(t_ms(0), &p_b, 1_200, 1, span);
    let _ = s.moved(t_ms(1_000), &p_c, 1_200, 2, span);
    s
  };

  let mut punctual = setup();
  let mut p_out = drain(&mut punctual, t_ms(3_000));
  p_out.extend(drain(&mut punctual, t_ms(4_000)));
  assert_eq!(p_out, [Outcome::LastGone { gone: Some(0) }, Outcome::Lost]);
  assert_eq!(punctual.path(Spot::InUse), Some(&p_c));
  assert_eq!(punctual.path(Spot::Last), None);

  let mut late = setup();
  let l_out = drain(&mut late, t_ms(4_000));
  assert_eq!(l_out, p_out);
  assert_eq!(late.path(Spot::InUse), Some(&p_c));
  assert_eq!(late.path(Spot::Last), None);
  #[cfg(feature = "simulation")]
  assert_eq!(punctual.digest(), late.digest());

  // Tie case: both rounds end at the same instant -> InUse is told first (Back).
  let setup_tie = || {
    let mut s = Paths::new(false, true, p_a, true);
    s.confirmed();
    let _ = s.moved(t_ms(0), &p_b, 1_200, 1, span);
    s
  };
  let mut p_tie = setup_tie();
  let mut l_tie = setup_tie();
  assert_eq!(
    drain(&mut p_tie, t_ms(3_000)),
    [Outcome::Back { gone: Some(1) }]
  );
  assert_eq!(
    drain(&mut l_tie, t_ms(4_000)),
    [Outcome::Back { gone: Some(1) }]
  );
  #[cfg(feature = "simulation")]
  assert_eq!(p_tie.digest(), l_tie.digest());

  // Seed loop: punctual 1s ticks vs random late jumps produce the same outcomes and digest.
  let seeds: u64 = if cfg!(miri) { 32 } else { 2_000 };
  for seed in 0..seeds {
    let mut rng = Rng((seed + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x517c_c1b7_2722_0a95);
    let span1_s = 1 + rng.range(4);
    let has_move2 = rng.range(4) != 0;
    let move2_at_s = rng.range(3 * span1_s);
    let span2_s = 1 + rng.range(4);
    let max_t = (3 * span1_s).max(move2_at_s + 3 * span2_s) + 2;

    let build = || {
      let mut s = Paths::new(false, true, p_a, true);
      s.confirmed();
      let _ = s.moved(t_ms(0), &p_b, 1_200, 1, ms(span1_s * 1_000));
      if has_move2 {
        let _ = s.moved(
          t_ms(move2_at_s * 1_000),
          &p_c,
          1_200,
          2,
          ms(span2_s * 1_000),
        );
      }
      s
    };

    let mut a = build();
    let mut oa = Vec::new();
    for tick in move2_at_s..=max_t {
      oa.extend(drain(&mut a, t_ms(tick * 1_000)));
    }

    let mut b = build();
    let mut ob = Vec::new();
    let mut cur = move2_at_s;
    while cur < max_t {
      cur = (cur + 1 + rng.range(6)).min(max_t);
      ob.extend(drain(&mut b, t_ms(cur * 1_000)));
    }

    assert_eq!(oa, ob, "seed={seed}: late clock diverged from punctual");
    #[cfg(feature = "simulation")]
    assert_eq!(a.digest(), b.digest(), "seed={seed}: digest diverged");
  }
}

#[test]
fn link_local_addresses_on_two_links_are_two_paths() {
  let ll = |last: u16, port: u16, scope: u32, flow: u32| {
    SocketAddr::V6(SocketAddrV6::new(
      Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, last),
      port,
      flow,
      scope,
    ))
  };

  let local_z2 = ll(1, 443, 2, 0);
  let local_z3 = ll(1, 443, 3, 0);
  let peer_z2 = ll(2, 5000, 2, 0);
  let peer_z3 = ll(2, 5000, 3, 0);
  let peer_z2_p2 = ll(2, 5001, 2, 99);
  let peer_z3_p2 = ll(2, 5001, 3, 0);

  let p_z2 = Path::new(local_z2, peer_z2);
  let p_z3 = Path::new(local_z2, peer_z3);
  let p_local_z3 = Path::new(local_z3, peer_z2);
  let p_z2_p2 = Path::new(local_z2, peer_z2_p2);
  let p_z3_p2 = Path::new(local_z2, peer_z3_p2);

  assert_ne!(p_z2, p_z3);
  assert_ne!(p_z2, p_local_z3);
  assert!(!same_ip(peer_z2, peer_z3));
  assert!(!same_addr(peer_z2, peer_z3));

  // A question from the other link waits in its own place (Probed), not on InUse.
  let mut s = Paths::new(false, true, p_z2, true);
  s.confirmed();
  assert_eq!(s.question(&p_z3, 1_200, [0xaa; 8]), None);
  assert_eq!(s.answer_owed(Spot::InUse), None);
  assert_eq!(s.path(Spot::Probed), Some(&p_z3));
  assert_eq!(s.answer_owed(Spot::Probed), Some([0xaa; 8]));
  check_ok(&s);

  // Moving to the other link is not port-only; changing port on the same link is.
  let m_other_link = s.moved(t_ms(0), &p_z3_p2, 1_200, 1, ms(1_000));
  assert!(!m_other_link.is_port_only);
  assert_eq!(s.path(Spot::InUse), Some(&p_z3_p2));
  check_ok(&s);

  let mut s_same = Paths::new(false, true, p_z2, true);
  s_same.confirmed();
  let m_same_link = s_same.moved(t_ms(0), &p_z2_p2, 1_200, 1, ms(1_000));
  assert!(m_same_link.is_port_only);
  check_ok(&s_same);

  // Client local_changed across links is not port-only; across ports on the same link is.
  let mut c = Paths::new(true, true, Path::new(ll(1, 5000, 2, 0), peer_z2), true);
  c.confirmed();
  let mc1 = c.local_changed(ll(1, 5000, 3, 0), 1);
  assert!(!mc1.is_port_only);
  let mc2 = c.local_changed(ll(1, 5001, 3, 77), 2);
  assert!(mc2.is_port_only);
  check_ok(&c);

  #[cfg(feature = "simulation")]
  {
    let d_z2 = Paths::new(false, true, p_z2, false).digest();
    let d_z3 = Paths::new(false, true, p_z3, false).digest();
    let d_z2_flow = Paths::new(
      false,
      true,
      Path::new(ll(1, 443, 2, 55), ll(2, 5000, 2, 88)),
      false,
    )
    .digest();
    assert_ne!(d_z2, d_z3);
    assert_eq!(d_z2, d_z2_flow);
  }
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

#[derive(Clone)]
struct ModelRound {
  since: Time,
  span: Duration,
  sent: Vec<([u8; 8], bool)>,
  next_slot: u8,
}

impl ModelRound {
  fn new(now: Time, span: Duration) -> Self {
    Self {
      since: now,
      span,
      sent: Vec::new(),
      next_slot: 0,
    }
  }

  fn due(&self, slot: u8) -> Time {
    self
      .since
      .saturating_add(self.span.saturating_mul(u32::from(slot)))
  }

  fn end(&self) -> Time {
    self.since.saturating_add(self.span.saturating_mul(3))
  }
}

#[derive(Clone)]
struct ModelPlace {
  path: Path,
  validation: Validation,
  came: u64,
  went: u64,
  theirs: Option<u64>,
  round: Option<ModelRound>,
}

struct ReferencePaths {
  is_client: bool,
  allow_moves: bool,
  confirmed: bool,
  forbidden: bool,
  in_use: ModelPlace,
  last: Option<ModelPlace>,
  probed: Option<ModelPlace>,
  answers: Vec<(Spot, [u8; 8])>,
}

impl ReferencePaths {
  fn new(is_client: bool, may_move: bool, path: Path, is_validated: bool) -> Self {
    Self {
      is_client,
      allow_moves: may_move,
      confirmed: false,
      forbidden: false,
      in_use: ModelPlace {
        path,
        validation: if is_client || is_validated {
          Validation::Whole
        } else {
          Validation::Unknown
        },
        came: 0,
        went: 0,
        theirs: Some(0),
        round: None,
      },
      last: None,
      probed: None,
      answers: Vec::new(),
    }
  }

  fn may_move(&self) -> bool {
    self.confirmed && self.allow_moves && !self.forbidden
  }

  fn may_change(&self, local: &SocketAddr) -> bool {
    self.is_client && self.may_move() && !same_addr(*local, self.in_use.path.local())
  }

  fn place(&self, spot: Spot) -> Option<&ModelPlace> {
    match spot {
      Spot::InUse => Some(&self.in_use),
      Spot::Last => self.last.as_ref(),
      Spot::Probed => self.probed.as_ref(),
    }
  }

  fn place_mut(&mut self, spot: Spot) -> Option<&mut ModelPlace> {
    match spot {
      Spot::InUse => Some(&mut self.in_use),
      Spot::Last => self.last.as_mut(),
      Spot::Probed => self.probed.as_mut(),
    }
  }

  fn find_exact_spot(&self, path: &Path) -> Option<Spot> {
    if self.in_use.path == *path {
      return Some(Spot::InUse);
    }
    if self.last.as_ref().is_some_and(|p| p.path == *path) {
      return Some(Spot::Last);
    }
    if self.probed.as_ref().is_some_and(|p| p.path == *path) {
      return Some(Spot::Probed);
    }
    None
  }

  fn find_spot(&self, path: &Path) -> Option<Spot> {
    if let Some(spot) = self.find_exact_spot(path) {
      return Some(spot);
    }
    if self.is_client && same_addr(path.peer(), self.in_use.path.peer()) {
      return Some(Spot::InUse);
    }
    None
  }

  fn gone_if_unused(&self, cand: Option<u64>) -> Option<u64> {
    let n = cand?;
    for s in [Spot::InUse, Spot::Last, Spot::Probed] {
      if self.place(s).and_then(|p| p.theirs) == Some(n) {
        return None;
      }
    }
    Some(n)
  }

  fn forbid_moves(&mut self) {
    if self.is_client {
      self.forbidden = true;
    }
  }

  fn remap_all_answers(&mut self, map: [Option<Spot>; 3]) {
    let mut next = Vec::with_capacity(self.answers.len());
    for &(spot, data) in &self.answers {
      if let Some(dst) = map[spot as usize] {
        next.push((dst, data));
      }
    }
    self.answers = next;
  }

  fn leave_place(
    &mut self,
    left: Option<ModelPlace>,
    left_spot: Spot,
    probed_has_answers: bool,
    mut map: [Option<Spot>; 3],
  ) -> Option<u64> {
    let left_has_answers = self.answers.iter().any(|(s, _)| *s == left_spot);
    let left_theirs = left.as_ref().and_then(|p| p.theirs);
    let gone_cand = if let Some(mut place) = left
      && left_has_answers
      && !probed_has_answers
    {
      let old_probed = self.probed.as_ref().and_then(|p| p.theirs);
      place.round = None;
      if place.validation == Validation::Whole {
        place.validation = Validation::Address;
      }
      self.probed = Some(place);
      map[left_spot as usize] = Some(Spot::Probed);
      if map[Spot::Probed as usize] == Some(Spot::Probed) {
        map[Spot::Probed as usize] = None;
      }
      old_probed
    } else {
      map[left_spot as usize] = None;
      left_theirs
    };
    self.remap_all_answers(map);
    self.gone_if_unused(gone_cand)
  }

  fn maybe_forget_idle_last(&mut self) -> (bool, Option<u64>) {
    if self.in_use.validation == Validation::Whole
      && self.last.as_ref().is_some_and(|l| l.round.is_none())
    {
      let left = self.last.take();
      let probed_has_answers =
        self.probed.is_some() && self.answers.iter().any(|(s, _)| *s == Spot::Probed);
      let gone = self.leave_place(
        left,
        Spot::Last,
        probed_has_answers,
        [Some(Spot::InUse), None, Some(Spot::Probed)],
      );
      return (true, gone);
    }
    (false, None)
  }

  fn allows(&self, spot: Spot) -> u64 {
    let Some(p) = self.place(spot) else {
      return 0;
    };
    if self.is_client || p.validation != Validation::Unknown {
      return u64::MAX;
    }
    p.came.saturating_mul(3).saturating_sub(p.went)
  }

  fn came(&mut self, path: &Path, octets: usize) -> Origin {
    if let Some(spot) = self.find_spot(path) {
      if let Some(p) = self.place_mut(spot) {
        p.came = p.came.saturating_add(octets as u64);
      }
      return Origin::Known(spot);
    }
    if self.is_client || !self.may_move() {
      Origin::Refused
    } else {
      Origin::Elsewhere
    }
  }

  fn went(&mut self, spot: Spot, octets: usize) {
    if let Some(p) = self.place_mut(spot) {
      p.went = p.went.saturating_add(octets as u64);
    }
  }

  fn validated(&mut self) {
    self.in_use.validation = Validation::Whole;
    self.in_use.round = None;
    let _ = self.maybe_forget_idle_last();
  }

  fn question(&mut self, path: &Path, octets: usize, data: [u8; 8]) -> Option<u64> {
    if let Some(spot) = self.find_exact_spot(path) {
      if !self.answers.iter().any(|(s, d)| *s == spot && *d == data)
        && self.answers.len() < ANSWERS_MOST
      {
        self.answers.push((spot, data));
      }
      return None;
    }
    if self.is_client {
      return None;
    }
    if self.probed.is_some() && self.answers.iter().any(|(s, _)| *s == Spot::Probed) {
      return None;
    }
    if self.answers.len() >= ANSWERS_MOST {
      return None;
    }
    let old = self.probed.as_ref().and_then(|p| p.theirs);
    self.probed = Some(ModelPlace {
      path: *path,
      validation: Validation::Unknown,
      came: octets as u64,
      went: 0,
      theirs: None,
      round: None,
    });
    self.answers.push((Spot::Probed, data));
    self.gone_if_unused(old)
  }

  fn answer(&mut self, now: Time, data: &[u8; 8]) -> Option<Answered> {
    if let Some(ref r) = self.in_use.round
      && r.sent.iter().any(|(d, _)| d == data)
    {
      let is_whole = r.sent.iter().any(|(d, w)| d == data && *w);
      if is_whole {
        self.in_use.validation = Validation::Whole;
        self.in_use.round = None;
        let (last_forgotten, gone) = self.maybe_forget_idle_last();
        return Some(Answered {
          spot: Spot::InUse,
          validation: Validation::Whole,
          last_forgotten,
          gone,
        });
      }
      let span = r.span;
      let kept: Vec<([u8; 8], bool)> = r.sent.iter().copied().filter(|(_, w)| *w).collect();
      let kept_len = kept.len() as u8;
      self.in_use.validation = Validation::Address;
      self.in_use.round = Some(ModelRound {
        since: now,
        span,
        sent: kept,
        next_slot: kept_len,
      });
      return Some(Answered {
        spot: Spot::InUse,
        validation: Validation::Address,
        last_forgotten: false,
        gone: None,
      });
    }
    if let Some(ref mut last) = self.last
      && let Some(ref r) = last.round
      && r.sent.iter().any(|(d, _)| d == data)
    {
      let val = last.validation;
      last.round = None;
      let (last_forgotten, gone) = self.maybe_forget_idle_last();
      return Some(Answered {
        spot: Spot::Last,
        validation: val,
        last_forgotten,
        gone,
      });
    }
    None
  }

  fn set_theirs(&mut self, spot: Spot, num: Option<u64>) -> Option<u64> {
    let old = self.place(spot)?.theirs;
    if let Some(p) = self.place_mut(spot) {
      p.theirs = num;
    }
    self.gone_if_unused(old)
  }

  fn moved(&mut self, now: Time, path: &Path, octets: usize, theirs: u64, span: Duration) -> Moved {
    let is_port_only = same_ip(self.in_use.path.local(), path.local())
      && same_ip(self.in_use.path.peer(), path.peer());
    if self.in_use.path == *path {
      let gone = self.set_theirs(Spot::InUse, Some(theirs));
      return Moved {
        is_back: false,
        is_port_only,
        left_validated: false,
        gone,
      };
    }
    if self.last.as_ref().is_some_and(|l| l.path == *path) {
      let left = self.in_use.clone();
      let mut restored = self.last.take().unwrap();
      restored.round = None;
      restored.theirs = Some(theirs);
      self.in_use = restored;
      let probed_has_answers =
        self.probed.is_some() && self.answers.iter().any(|(s, _)| *s == Spot::Probed);
      let gone = self.leave_place(
        Some(left),
        Spot::InUse,
        probed_has_answers,
        [None, Some(Spot::InUse), Some(Spot::Probed)],
      );
      return Moved {
        is_back: true,
        is_port_only,
        left_validated: false,
        gone,
      };
    }
    if self.is_client {
      let old_in = self.in_use.theirs;
      self.in_use.path = *path;
      self.in_use.validation = Validation::Whole;
      self.in_use.came = octets as u64;
      self.in_use.went = 0;
      self.in_use.round = None;
      self.in_use.theirs = Some(theirs);
      return Moved {
        is_back: false,
        is_port_only,
        left_validated: false,
        gone: self.gone_if_unused(old_in),
      };
    }
    let from_probed = self.probed.as_ref().is_some_and(|pr| pr.path == *path);
    let old_in = self.in_use.clone();
    let left_validated = old_in.validation == Validation::Whole;
    let (probed_has_answers, probed_dst) = if from_probed {
      let mut next = self.probed.take().unwrap();
      next.theirs = Some(theirs);
      next.round = Some(ModelRound::new(now, span));
      self.in_use = next;
      (false, Some(Spot::InUse))
    } else {
      let has = self.probed.is_some() && self.answers.iter().any(|(s, _)| *s == Spot::Probed);
      self.in_use = ModelPlace {
        path: *path,
        validation: Validation::Unknown,
        came: octets as u64,
        went: 0,
        theirs: Some(theirs),
        round: Some(ModelRound::new(now, span)),
      };
      (has, Some(Spot::Probed))
    };
    let gone = if left_validated {
      let left = self.last.take();
      let mut new_last = old_in;
      new_last.round = Some(ModelRound::new(now, span));
      self.last = Some(new_last);
      self.leave_place(
        left,
        Spot::Last,
        probed_has_answers,
        [Some(Spot::Last), None, probed_dst],
      )
    } else {
      self.leave_place(
        Some(old_in),
        Spot::InUse,
        probed_has_answers,
        [None, Some(Spot::Last), probed_dst],
      )
    };
    Moved {
      is_back: false,
      is_port_only,
      left_validated,
      gone,
    }
  }

  fn local_changed(&mut self, local: SocketAddr, theirs: u64) -> Moved {
    let is_port_only = same_ip(self.in_use.path.local(), local);
    let new_path = Path::new(local, self.in_use.path.peer());
    let old = self.in_use.theirs;
    if self.last.as_ref().is_some_and(|l| l.path == new_path) {
      self.answers.retain(|(s, _)| *s != Spot::Last);
      self.last = None;
    }
    if self.probed.as_ref().is_some_and(|pr| pr.path == new_path) {
      self.answers.retain(|(s, _)| *s != Spot::Probed);
      self.probed = None;
    }
    self.in_use.path = new_path;
    self.in_use.validation = Validation::Whole;
    self.in_use.came = 0;
    self.in_use.went = 0;
    self.in_use.round = None;
    self.in_use.theirs = Some(theirs);
    self.answers.retain(|(s, _)| *s != Spot::InUse);
    let _ = self.maybe_forget_idle_last();
    Moved {
      is_back: false,
      is_port_only,
      left_validated: false,
      gone: self.gone_if_unused(old),
    }
  }

  fn answer_owed(&self, spot: Spot) -> Option<[u8; 8]> {
    self
      .answers
      .iter()
      .find(|(s, _)| *s == spot)
      .map(|(_, d)| *d)
  }

  fn answered(&mut self, spot: Spot) {
    if let Some(idx) = self.answers.iter().position(|(s, _)| *s == spot) {
      self.answers.remove(idx);
    }
  }

  fn owes_question(&self, now: Time, spot: Spot) -> bool {
    if self.is_client {
      return false;
    }
    let Some(r) = self.place(spot).and_then(|p| p.round.as_ref()) else {
      return false;
    };
    r.next_slot < 3 && r.sent.len() < 3 && now >= r.due(r.next_slot)
  }

  fn asked(&mut self, now: Time, spot: Spot, data: [u8; 8], is_whole: bool) {
    if self.is_client {
      return;
    }
    let Some(r) = self.place_mut(spot).and_then(|p| p.round.as_mut()) else {
      return;
    };
    if r.sent.len() >= 3 {
      return;
    }
    r.sent.push((data, is_whole));
    let mut next = r.next_slot + 1;
    while next < 3 && r.due(next) <= now {
      next += 1;
    }
    r.next_slot = next.min(3);
  }

  fn owed_alone(&self, now: Time) -> Option<Spot> {
    let a = self.allows(Spot::InUse);
    if (64..1_200).contains(&a)
      && (self.answer_owed(Spot::InUse).is_some() || self.owes_question(now, Spot::InUse))
    {
      return Some(Spot::InUse);
    }
    if self.last.is_some()
      && self.allows(Spot::Last) >= 64
      && (self.answer_owed(Spot::Last).is_some() || self.owes_question(now, Spot::Last))
    {
      return Some(Spot::Last);
    }
    if self.probed.is_some()
      && self.allows(Spot::Probed) >= 64
      && (self.answer_owed(Spot::Probed).is_some() || self.owes_question(now, Spot::Probed))
    {
      return Some(Spot::Probed);
    }
    None
  }

  fn deadline(&self) -> Option<Time> {
    let mut best: Option<Time> = None;
    for spot in [Spot::InUse, Spot::Last] {
      let Some(r) = self.place(spot).and_then(|p| p.round.as_ref()) else {
        continue;
      };
      let end = r.end();
      best = Some(best.map_or(end, |c| c.min(end)));
      if self.allows(spot) >= 64 && r.next_slot < 3 && r.sent.len() < 3 {
        let due = r.due(r.next_slot);
        best = Some(best.map_or(due, |c| c.min(due)));
      }
    }
    best
  }

  fn handle_deadline(&mut self, now: Time) -> Outcome {
    let in_use_end = self.in_use.round.as_ref().map(|r| r.end());
    let last_end = self
      .last
      .as_ref()
      .and_then(|l| l.round.as_ref())
      .map(|r| r.end());
    let in_use_over = in_use_end.is_some_and(|e| now >= e);
    let last_over = last_end.is_some_and(|e| now >= e);

    if last_over && !(in_use_over && in_use_end <= last_end) {
      let old = self.last.take().and_then(|l| l.theirs);
      self.answers.retain(|(s, _)| *s != Spot::Last);
      return Outcome::LastGone {
        gone: self.gone_if_unused(old),
      };
    }
    if in_use_over {
      if let Some(mut restored) = self.last.take() {
        let old = self.in_use.theirs;
        restored.round = None;
        self.in_use = restored;
        self.answers.retain(|(s, _)| *s != Spot::InUse);
        for (s, _) in &mut self.answers {
          if *s == Spot::Last {
            *s = Spot::InUse;
          }
        }
        return Outcome::Back {
          gone: self.gone_if_unused(old),
        };
      }
      self.in_use.round = None;
      return Outcome::Lost;
    }
    Outcome::Nothing
  }
}

#[test]
fn second_model_equivalence_over_ten_thousand_seeds() {
  let seeds: u64 = if cfg!(miri) { 64 } else { 10_000 };
  let steps: usize = if cfg!(miri) { 40 } else { 200 };
  let pool_paths = [
    p(1, 443, 10, 5000),
    p(1, 443, 10, 5001),
    p(1, 443, 11, 5000),
    p(1, 443, 12, 5002),
    Path::new(v4_mapped(1, 443, 5, 1), v4_mapped(10, 5000, 9, 2)),
    Path::new(v4(1, 444), v4(10, 5000)),
  ];
  let pool_locals = [v4(1, 443), v4(1, 444), v4_mapped(1, 443, 3, 0), v6(7, 443)];
  let pool_tokens: [[u8; 8]; 8] = [
    [1; 8], [2; 8], [3; 8], [4; 8], [5; 8], [6; 8], [7; 8], [8; 8],
  ];

  for seed in 1..=seeds {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0xbf58_476d_1ce4_e5b9);
    let is_client = rng.range(4) == 0;
    let may_move = rng.range(5) != 0;
    let is_validated = rng.range(2) == 0;

    let mut real = Paths::new(is_client, may_move, pool_paths[0], is_validated);
    let mut model = ReferencePaths::new(is_client, may_move, pool_paths[0], is_validated);
    let mut now_ns = 1_000_000u64;
    let mut next_id = 1u64;

    for step in 0..steps {
      now_ns = now_ns.saturating_add(rng.range(400_000_000));
      let now = Time::from_nanos(now_ns);
      let path = pool_paths[rng.range(pool_paths.len() as u64) as usize];
      let spot = match rng.range(3) {
        0 => Spot::InUse,
        1 => Spot::Last,
        _ => Spot::Probed,
      };
      let octets = (rng.range(1_500) + 1) as usize;
      let tok = pool_tokens[rng.range(pool_tokens.len() as u64) as usize];

      match rng.range(16) {
        0 | 1 => {
          assert_eq!(
            real.came(&path, octets),
            model.came(&path, octets),
            "seed={seed} step={step}"
          );
        }
        2 => {
          real.went(spot, octets);
          model.went(spot, octets);
        }
        3 => {
          real.validated();
          model.validated();
        }
        4 => {
          real.confirmed();
          model.confirmed = true;
        }
        5 => {
          if rng.range(4) == 0 {
            real.forbid_moves();
            model.forbid_moves();
          }
        }
        6 | 7 => {
          assert_eq!(
            real.question(&path, octets, tok),
            model.question(&path, octets, tok),
            "seed={seed} step={step}"
          );
        }
        8 => {
          assert_eq!(
            real.answer(now, &tok),
            model.answer(now, &tok),
            "seed={seed} step={step}"
          );
        }
        9 => {
          let span = ms(rng.range(1_500) + 1);
          let existing = if real.path(Spot::Last) == Some(&path) {
            real.theirs(Spot::Last)
          } else if real.path(Spot::Probed) == Some(&path) {
            real.theirs(Spot::Probed)
          } else {
            None
          };
          let id = if let Some(keep) = existing {
            keep
          } else if rng.range(4) == 0 {
            0
          } else {
            let v = next_id;
            next_id += 1;
            v
          };
          assert_eq!(
            real.moved(now, &path, octets, id, span),
            model.moved(now, &path, octets, id, span),
            "seed={seed} step={step}"
          );
        }
        10 => {
          let local = pool_locals[rng.range(pool_locals.len() as u64) as usize];
          assert_eq!(real.may_change(&local), model.may_change(&local));
          if real.may_change(&local) {
            let id = next_id;
            next_id += 1;
            assert_eq!(
              real.local_changed(local, id),
              model.local_changed(local, id),
              "seed={seed} step={step}"
            );
          }
        }
        11 => {
          let num = if rng.range(3) == 0 {
            None
          } else {
            Some(rng.range(4))
          };
          assert_eq!(
            real.set_theirs(spot, num),
            model.set_theirs(spot, num),
            "seed={seed} step={step}"
          );
        }
        12 => {
          real.answered(spot);
          model.answered(spot);
        }
        13 => {
          let is_whole = rng.range(2) == 0;
          real.asked(now, spot, tok, is_whole);
          model.asked(now, spot, tok, is_whole);
        }
        14 | 15 => {
          let fire = if rng.range(2) == 0 {
            model.deadline().unwrap_or(now).max(now)
          } else {
            now
          };
          now_ns = fire.as_nanos();
          assert_eq!(
            real.handle_deadline(fire),
            model.handle_deadline(fire),
            "seed={seed} step={step}"
          );
        }
        _ => {}
      }

      check_ok(&real);
      assert_eq!(real.may_move(), model.may_move(), "seed={seed} step={step}");
      assert_eq!(real.deadline(), model.deadline(), "seed={seed} step={step}");
      assert_eq!(
        real.owed_alone(now),
        model.owed_alone(now),
        "seed={seed} step={step}"
      );
      for s in [Spot::InUse, Spot::Last, Spot::Probed] {
        assert_eq!(
          real.path(s),
          model.place(s).map(|p| &p.path),
          "seed={seed} step={step}"
        );
        assert_eq!(
          real.theirs(s),
          model.place(s).and_then(|p| p.theirs),
          "seed={seed} step={step}"
        );
        assert_eq!(real.allows(s), model.allows(s), "seed={seed} step={step}");
        assert_eq!(
          real.answer_owed(s),
          model.answer_owed(s),
          "seed={seed} step={step}"
        );
        assert_eq!(
          real.owes_question(now, s),
          model.owes_question(now, s),
          "seed={seed} step={step}"
        );
      }
    }
  }
}

#[cfg(feature = "simulation")]
#[test]
fn random_walk_two_million_events_keeps_invariants_and_releases_each_id_once() {
  let steps: usize = if cfg!(miri) { 2_000 } else { 2_000_000 };
  let addrs = [
    p(1, 443, 10, 5000),
    p(1, 443, 11, 5001),
    p(1, 443, 12, 5002),
    p(1, 443, 13, 5003),
    p(1, 443, 14, 5004),
  ];
  let octets_pool = [40usize, 60, 400, 1_200];

  let held_ids = |paths: &Paths| -> ([u64; 3], usize) {
    let mut ids = [0u64; 3];
    let mut len = 0usize;
    for spot in [Spot::InUse, Spot::Last, Spot::Probed] {
      if let Some(id) = paths.theirs(spot)
        && !ids.iter().take(len).any(|&x| x == id)
      {
        ids[len] = id;
        len += 1;
      }
    }
    (ids, len)
  };

  let verify_gone = |step: usize,
                     before: ([u64; 3], usize),
                     added: Option<u64>,
                     after: ([u64; 3], usize),
                     gone: Option<u64>| {
    let mut pool = [0u64; 4];
    let mut plen = before.1;
    pool[..plen].copy_from_slice(&before.0[..plen]);
    if let Some(id) = added
      && !pool.iter().take(plen).any(|&x| x == id)
    {
      pool[plen] = id;
      plen += 1;
    }

    for &id in after.0.iter().take(after.1) {
      assert!(
        pool.iter().take(plen).any(|&x| x == id),
        "step={step}: unexpected peer ID {id} appeared"
      );
    }

    let mut dropped: Option<u64> = None;
    for &id in pool.iter().take(plen) {
      if !after.0.iter().take(after.1).any(|&x| x == id) {
        assert!(
          dropped.is_none(),
          "step={step}: more than one peer ID dropped ({dropped:?} and {id})"
        );
        dropped = Some(id);
      }
    }

    assert_eq!(
      gone, dropped,
      "step={step}: reported gone={gone:?} disagrees with dropped={dropped:?}"
    );
  };

  let mut rng = Rng(0x517c_c1b7_2722_0a95);
  let mut paths = Paths::new(false, true, addrs[0], true);
  paths.confirmed();
  let mut now_ns = 1_000_000u64;
  let mut next_id = 1u64;
  let mut next_tok = 1u64;
  let mut asked_ring = [[0u8; 8]; 16];
  let mut asked_len = 0usize;
  let mut asked_cursor = 0usize;

  for step in 0..steps {
    now_ns = now_ns.saturating_add(rng.range(50_000_000) + 1_000_000);
    let now = Time::from_nanos(now_ns);
    let roll = rng.range(100);
    let before = held_ids(&paths);
    let mut added: Option<u64> = None;
    let mut gone: Option<u64> = None;
    let mut lost = false;

    if roll < 25 {
      // Incoming PATH_CHALLENGE from one of the five addresses.
      let path = addrs[rng.range(addrs.len() as u64) as usize];
      let octets = octets_pool[rng.range(octets_pool.len() as u64) as usize];
      let tok = next_tok.to_le_bytes();
      next_tok = next_tok.wrapping_add(1);
      let _ = paths.came(&path, octets);
      gone = paths.question(&path, octets, tok);
    } else if roll < 45 {
      // Non-probing packet with highest number triggering moved().
      let path = addrs[rng.range(addrs.len() as u64) as usize];
      let octets = octets_pool[rng.range(octets_pool.len() as u64) as usize];
      let _ = paths.came(&path, octets);
      let existing = [Spot::InUse, Spot::Last, Spot::Probed]
        .into_iter()
        .find(|&s| paths.path(s) == Some(&path))
        .and_then(|s| paths.theirs(s));
      let id = if let Some(keep) = existing {
        keep
      } else {
        let v = next_id;
        next_id = next_id.saturating_add(1);
        added = Some(v);
        v
      };
      let span = ms(100 + rng.range(900));
      gone = paths.moved(now, &path, octets, id, span).gone;
    } else if roll < 65 {
      // Transmit owed answers/questions on an occupied spot if budget >= 64.
      let mut occupied = [Spot::InUse; 3];
      let mut occ_len = 0usize;
      for s in [Spot::InUse, Spot::Last, Spot::Probed] {
        if paths.path(s).is_some() {
          occupied[occ_len] = s;
          occ_len += 1;
        }
      }
      let spot = occupied[rng.range(occ_len as u64) as usize];
      let room = paths.allows(spot);
      if room >= 64 {
        let size = if room >= 1_200 { 1_200 } else { 50 };
        if spot == Spot::Probed && paths.theirs(Spot::Probed).is_none() {
          let v = next_id;
          next_id = next_id.saturating_add(1);
          added = Some(v);
          gone = paths.set_theirs(Spot::Probed, Some(v));
        }
        if paths.answer_owed(spot).is_some() {
          paths.answered(spot);
        }
        if paths.owes_question(now, spot) {
          let tok = next_tok.to_le_bytes();
          next_tok = next_tok.wrapping_add(1);
          paths.asked(now, spot, tok, size >= 1_200);
          asked_ring[asked_cursor & 15] = tok;
          asked_cursor = asked_cursor.wrapping_add(1);
          if asked_len < 16 {
            asked_len += 1;
          }
        }
        paths.went(spot, size);
      }
    } else if roll < 90 {
      // Peer echoes a recently sent PATH_CHALLENGE.
      if asked_len > 0 {
        let tok = asked_ring[rng.range(asked_len as u64) as usize];
        if let Some(ans) = paths.answer(now, &tok) {
          gone = ans.gone;
        }
      }
    } else {
      // Advance time and fire handle_deadline.
      if rng.range(2) == 0 {
        now_ns = now_ns.saturating_add(3_000_000_000);
      } else if let Some(dl) = paths.deadline() {
        now_ns = now_ns.max(dl.as_nanos());
      }
      let fire = Time::from_nanos(now_ns);
      match paths.handle_deadline(fire) {
        Outcome::Nothing => {}
        Outcome::Back { gone: g } | Outcome::LastGone { gone: g } => gone = g,
        Outcome::Lost => lost = true,
      }
    }

    assert_eq!(
      paths.check(),
      Ok(()),
      "step={step}: Paths::check() failed after event"
    );
    let after = held_ids(&paths);
    verify_gone(step, before, added, after, gone);

    if lost {
      paths = Paths::new(false, true, addrs[0], true);
      paths.confirmed();
      next_id = 1;
      asked_len = 0;
      asked_cursor = 0;
    }
  }
}
