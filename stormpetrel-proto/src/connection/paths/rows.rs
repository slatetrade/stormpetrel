use core::{
  net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6},
  time::Duration,
};

use crate::{
  connection::{
    Path,
    paths::{ANSWERS_MOST, Answered, Origin, Outcome, Paths, Spot, Validation},
  },
  time::Time,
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

#[test]
fn pre_confirmation_unexpected_ip_or_port_refused_for_both_roles() {
  let init = p(1, 443, 10, 5000);
  let wrong_port = p(1, 443, 10, 5001);
  let wrong_ip = p(1, 443, 11, 5000);

  for is_client in [true, false] {
    let mut paths = Paths::new(is_client, true, init, false);
    let allows_before = paths.allows(Spot::InUse);
    assert_eq!(paths.came(&wrong_port, 1_200), Origin::Refused);
    assert_eq!(paths.came(&wrong_ip, 1_200), Origin::Refused);
    assert_eq!(paths.path(Spot::InUse), Some(&init));
    assert_eq!(paths.path(Spot::Last), None);
    assert_eq!(paths.path(Spot::Probed), None);
    assert_eq!(paths.theirs(Spot::InUse), Some(0));
    assert_eq!(paths.allows(Spot::InUse), allows_before);
    assert_eq!(paths.deadline(), None);
    assert_eq!(paths.answer_owed(Spot::InUse), None);
    check_ok(&paths);
  }
}

#[test]
fn client_refuses_unknown_peer_without_creating_path_or_answering_challenge() {
  let server_a = p(1, 5000, 10, 443);
  let unknown_b = p(1, 5000, 20, 443);
  let mut client = Paths::new(true, true, server_a, true);
  client.confirmed();

  assert_eq!(client.came(&unknown_b, 1_200), Origin::Refused);
  assert_eq!(client.question(&unknown_b, 1_200, [0xaa; 8]), None);
  assert_eq!(client.path(Spot::InUse), Some(&server_a));
  assert_eq!(client.path(Spot::Last), None);
  assert_eq!(client.path(Spot::Probed), None);
  assert_eq!(client.answer_owed(Spot::InUse), None);
  assert_eq!(client.answer_owed(Spot::Last), None);
  assert_eq!(client.answer_owed(Spot::Probed), None);
  assert_eq!(client.deadline(), None);
  check_ok(&client);
}

#[test]
fn probing_flood_reuses_known_paths_and_never_evicts_in_use_or_last() {
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let p_first_probe = p(1, 443, 4, 5002);
  let mut server = Paths::new(false, true, p_a, true);
  server.confirmed();
  let _ = server.moved(t_ms(0), &p_b, 1_200, 1, ms(1_000));
  assert_eq!(server.question(&p_first_probe, 1_200, [0x01; 8]), None);

  // Flood 100 distinct unknown addresses with datagrams and PATH_CHALLENGEs.
  for i in 0u16..100 {
    let flood = p(1, 443, 20 + (i % 200) as u8, 6000 + i);
    assert_eq!(server.came(&flood, 1_200), Origin::Elsewhere);
    assert_eq!(
      server.question(&flood, 1_200, [(i as u8).wrapping_add(2); 8]),
      None
    );
  }

  // InUse, Last, and waiting Probed remain completely intact and lookup by address works.
  assert_eq!(server.path(Spot::InUse), Some(&p_b));
  assert_eq!(server.path(Spot::Last), Some(&p_a));
  assert_eq!(server.path(Spot::Probed), Some(&p_first_probe));
  assert_eq!(server.answer_owed(Spot::Probed), Some([0x01; 8]));
  assert_eq!(server.came(&p_b, 100), Origin::Known(Spot::InUse));
  assert_eq!(server.came(&p_a, 100), Origin::Known(Spot::Last));
  assert_eq!(
    server.came(&p_first_probe, 100),
    Origin::Known(Spot::Probed)
  );
  check_ok(&server);
}

#[test]
fn validating_path_preserves_queued_and_future_responses_and_stops_challenges() {
  // Case 1: validation via answered whole PATH_CHALLENGE.
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let mut s1 = Paths::new(false, true, p_a, true);
  s1.confirmed();
  let _ = s1.moved(t_ms(0), &p_b, 1_200, 1, ms(1_000));
  s1.asked(t_ms(0), Spot::InUse, [0xaa; 8], true);
  assert_eq!(s1.question(&p_b, 1_200, [0x11; 8]), None);
  assert_eq!(s1.answer_owed(Spot::InUse), Some([0x11; 8]));

  let ans = s1.answer(t_ms(50), &[0xaa; 8]).expect("whole answer");
  assert_eq!(ans.spot, Spot::InUse);
  assert_eq!(ans.validation, Validation::Whole);
  // Existing queued response is preserved, redundant challenges stop, future responses queue.
  assert!(!s1.owes_question(t_ms(50), Spot::InUse));
  assert!(!s1.owes_question(t_ms(5_000), Spot::InUse));
  assert_eq!(s1.answer_owed(Spot::InUse), Some([0x11; 8]));
  assert_eq!(s1.question(&p_b, 1_200, [0x22; 8]), None);
  s1.answered(Spot::InUse);
  assert_eq!(s1.answer_owed(Spot::InUse), Some([0x22; 8]));
  s1.answered(Spot::InUse);
  assert_eq!(s1.answer_owed(Spot::InUse), None);
  check_ok(&s1);

  // Case 2: validation via validated() on initial server path preserves queued response.
  let mut s2 = Paths::new(false, true, p_a, false);
  assert_eq!(s2.question(&p_a, 1_200, [0x33; 8]), None);
  s2.validated();
  assert_eq!(s2.allows(Spot::InUse), u64::MAX);
  assert_eq!(s2.answer_owed(Spot::InUse), Some([0x33; 8]));
  assert_eq!(s2.question(&p_a, 1_200, [0x44; 8]), None);
  s2.answered(Spot::InUse);
  assert_eq!(s2.answer_owed(Spot::InUse), Some([0x44; 8]));
  check_ok(&s2);
}

#[test]
fn lost_challenge_retransmits_preserving_credit_and_later_response_validates() {
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let span = ms(1_000);
  let mut server = Paths::new(false, true, p_a, true);
  server.confirmed();

  // Move with 500 octets -> allows = 1,500.
  let _ = server.moved(t_ms(0), &p_b, 500, 1, span);
  assert_eq!(server.allows(Spot::InUse), 1_500);
  assert!(server.owes_question(t_ms(0), Spot::InUse));
  server.went(Spot::InUse, 1_200);
  server.asked(t_ms(0), Spot::InUse, [0x10; 8], true);
  assert_eq!(server.allows(Spot::InUse), 300);

  // Additional incoming bytes before retry raise credit to 1,500; timeout triggers retry
  // without discarding accumulated credit.
  assert_eq!(server.came(&p_b, 400), Origin::Known(Spot::InUse));
  assert_eq!(server.allows(Spot::InUse), 1_500);
  assert!(!server.owes_question(t_ms(999), Spot::InUse));
  assert!(server.owes_question(t_ms(1_000), Spot::InUse));
  assert_eq!(server.allows(Spot::InUse), 1_500);

  server.went(Spot::InUse, 1_200);
  server.asked(t_ms(1_000), Spot::InUse, [0x20; 8], true);
  assert_eq!(server.allows(Spot::InUse), 300);

  // Peer answers the retransmitted challenge -> path validates and limit lifts.
  let ans = server
    .answer(t_ms(1_100), &[0x20; 8])
    .expect("retransmitted challenge answered");
  assert_eq!(ans.spot, Spot::InUse);
  assert_eq!(ans.validation, Validation::Whole);
  assert_eq!(server.allows(Spot::InUse), u64::MAX);
  check_ok(&server);
}

#[test]
fn expired_round_disarms_timer_and_rejects_late_answer_on_back_and_lost() {
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let span = ms(1_000);

  // Case 1: Back to Last -> timer disarms and late answers for all 3 challenges fail.
  let mut s1 = Paths::new(false, true, p_a, true);
  s1.confirmed();
  let _ = s1.moved(t_ms(0), &p_b, 1_200, 1, span);
  for k in 0u64..3 {
    s1.asked(t_ms(k * 1_000), Spot::InUse, [0x10 + k as u8; 8], true);
  }
  assert_eq!(
    s1.handle_deadline(t_ms(3_000)),
    Outcome::Back { gone: Some(1) }
  );
  assert_eq!(s1.deadline(), None);
  for k in 0u8..3 {
    assert_eq!(s1.answer(t_ms(3_100), &[0x10 + k; 8]), None);
  }
  check_ok(&s1);

  // Case 2: Lost (no Last) -> timer disarms and late answers for all 3 challenges fail.
  let mut s2 = Paths::new(false, true, p_a, false);
  s2.confirmed();
  let _ = s2.moved(t_ms(0), &p_b, 1_200, 1, span);
  for k in 0u64..3 {
    s2.asked(t_ms(k * 1_000), Spot::InUse, [0x20 + k as u8; 8], true);
  }
  assert_eq!(s2.handle_deadline(t_ms(3_000)), Outcome::Lost);
  assert_eq!(s2.deadline(), None);
  for k in 0u8..3 {
    assert_eq!(s2.answer(t_ms(3_100), &[0x20 + k; 8]), None);
  }
  check_ok(&s2);
}

#[test]
fn elsewhere_came_creates_no_path_or_challenge_until_authenticated() {
  let p_a = p(1, 443, 2, 5000);
  let p_unknown = p(1, 443, 9, 5009);
  let mut server = Paths::new(false, true, p_a, true);
  server.confirmed();

  assert_eq!(server.came(&p_unknown, 1_200), Origin::Elsewhere);
  assert_eq!(server.path(Spot::InUse), Some(&p_a));
  assert_eq!(server.path(Spot::Last), None);
  assert_eq!(server.path(Spot::Probed), None);
  assert_eq!(server.deadline(), None);
  assert_eq!(server.owed_alone(t_ms(0)), None);
  assert!(!server.owes_question(t_ms(0), Spot::InUse));
  assert_eq!(server.answer_owed(Spot::Probed), None);
  check_ok(&server);
}

#[test]
fn deadline_tracks_earliest_across_in_use_and_last_and_disarms() {
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let span = ms(1_000);
  let mut server = Paths::new(false, true, p_a, true);
  server.confirmed();

  // Move with 200B (allows 600 < 1200); send small challenge on InUse, whole on Last at t=0.
  let _ = server.moved(t_ms(0), &p_b, 200, 1, span);
  server.asked(t_ms(0), Spot::InUse, [0x11; 8], false);
  server.asked(t_ms(0), Spot::Last, [0x22; 8], true);
  assert_eq!(server.deadline(), Some(t_ms(1_000)));

  // Small answer at t=400ms starts a new round on InUse (next question at 400ms, then 1400ms),
  // while Last's next question remains at 1000ms.
  let small = server.answer(t_ms(400), &[0x11; 8]).expect("small answer");
  assert_eq!(small.validation, Validation::Address);
  assert_eq!(server.deadline(), Some(t_ms(400)));

  // After InUse sends its whole probe at 400ms (next due 1400ms), deadline tracks Last's 1000ms.
  server.asked(t_ms(400), Spot::InUse, [0x33; 8], true);
  assert_eq!(server.deadline(), Some(t_ms(1_000)));

  // Answering both rounds disarms the timer completely.
  let _ = server.answer(t_ms(500), &[0x22; 8]).expect("last answered");
  assert_eq!(server.deadline(), Some(t_ms(1_400)));
  let whole = server
    .answer(t_ms(600), &[0x33; 8])
    .expect("whole answered");
  assert_eq!(
    whole,
    Answered {
      spot: Spot::InUse,
      validation: Validation::Whole,
      last_forgotten: true,
      gone: Some(0),
    }
  );
  assert_eq!(server.deadline(), None);
  check_ok(&server);
}

#[test]
fn owed_alone_blocked_only_when_all_paths_limited_and_unblocks_on_any_came() {
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let p_c = p(1, 443, 4, 5002);
  let mut server = Paths::new(false, true, p_a, false);
  server.confirmed();

  // Move from unvalidated p_a to p_b with 10B (allows 30 < 64), and queue a probe on p_c with 10B.
  let _ = server.moved(t_ms(0), &p_b, 10, 1, ms(1_000));
  assert_eq!(server.question(&p_c, 10, [0x77; 8]), None);
  assert_eq!(server.allows(Spot::InUse), 30);
  assert_eq!(server.allows(Spot::Probed), 30);
  // Every tracked path is amplification-limited -> owed_alone reports None.
  assert_eq!(server.owed_alone(t_ms(0)), None);

  // Receiving 100B on Probed lifts only Probed above 64 -> connection becomes sendable on Probed.
  assert_eq!(server.came(&p_c, 100), Origin::Known(Spot::Probed));
  assert_eq!(server.allows(Spot::InUse), 30);
  assert_eq!(server.allows(Spot::Probed), 330);
  assert_eq!(server.owed_alone(t_ms(0)), Some(Spot::Probed));
  check_ok(&server);
}

#[test]
fn amplification_credit_saturates_on_add_mul_and_sub() {
  let path = p(1, 443, 2, 5000);
  let mut server = Paths::new(false, true, path, false);
  assert_eq!(
    server.came(&path, usize::MAX / 2),
    Origin::Known(Spot::InUse)
  );
  assert_eq!(
    server.came(&path, usize::MAX / 2),
    Origin::Known(Spot::InUse)
  );
  assert_eq!(server.allows(Spot::InUse), u64::MAX);

  server.went(Spot::InUse, usize::MAX);
  assert_eq!(server.allows(Spot::InUse), 0);
  server.went(Spot::InUse, 1_200);
  assert_eq!(server.allows(Spot::InUse), 0);
  check_ok(&server);
}

#[test]
fn initial_path_without_round_disarmed_and_ignores_challenge_transitions() {
  let path = p(1, 443, 2, 5000);
  for (is_client, is_validated) in [(true, false), (false, true)] {
    let mut paths = Paths::new(is_client, true, path, is_validated);
    assert_eq!(paths.deadline(), None);
    assert!(!paths.owes_question(t_ms(0), Spot::InUse));

    paths.asked(t_ms(0), Spot::InUse, [0x55; 8], true);
    assert_eq!(paths.answer(t_ms(50), &[0x55; 8]), None);
    assert_eq!(paths.handle_deadline(t_ms(10_000)), Outcome::Nothing);
    assert_eq!(paths.deadline(), None);
    assert_eq!(paths.allows(Spot::InUse), u64::MAX);
    check_ok(&paths);
  }
}

#[test]
fn pending_validation_work_iff_challenge_or_response_owed() {
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let p_c = p(1, 443, 4, 5002);
  let mut server = Paths::new(false, true, p_a, false);
  server.confirmed();

  // Idle path: no pending validation work.
  assert_eq!(server.owed_alone(t_ms(0)), None);
  assert_eq!(server.answer_owed(Spot::Probed), None);

  // Queue PATH_RESPONSE on Probed -> pending work reported iff answer queued.
  assert_eq!(server.question(&p_c, 100, [0x11; 8]), None);
  assert_eq!(server.owed_alone(t_ms(0)), Some(Spot::Probed));
  server.answered(Spot::Probed);
  assert_eq!(server.owed_alone(t_ms(0)), None);

  // Move to unvalidated p_b (allows 600 < 1200) -> pending work iff challenge or response owed.
  let _ = server.moved(t_ms(0), &p_b, 200, 1, ms(1_000));
  assert!(server.owes_question(t_ms(0), Spot::InUse));
  assert_eq!(server.owed_alone(t_ms(0)), Some(Spot::InUse));
  server.asked(t_ms(0), Spot::InUse, [0x22; 8], false);
  assert!(!server.owes_question(t_ms(0), Spot::InUse));
  assert_eq!(server.owed_alone(t_ms(0)), None);

  assert_eq!(server.question(&p_b, 100, [0x33; 8]), None);
  assert_eq!(server.owed_alone(t_ms(0)), Some(Spot::InUse));
  server.answered(Spot::InUse);
  assert_eq!(server.owed_alone(t_ms(0)), None);
  check_ok(&server);
}

#[test]
fn validated_path_stays_validated_across_repeat_calls_and_deadlines() {
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let mut server = Paths::new(false, true, p_a, true);
  server.confirmed();

  let _ = server.moved(t_ms(0), &p_b, 1_200, 1, ms(1_000));
  server.asked(t_ms(0), Spot::InUse, [0xaa; 8], true);
  server.asked(t_ms(0), Spot::Last, [0xbb; 8], true);
  assert_eq!(
    server.answer(t_ms(10), &[0xaa; 8]).map(|a| a.validation),
    Some(Validation::Whole)
  );
  assert_eq!(
    server
      .answer(t_ms(20), &[0xbb; 8])
      .map(|a| a.last_forgotten),
    Some(true)
  );

  // Repeated validated(), duplicate answer(), and far-future deadlines preserve Whole state.
  server.validated();
  assert_eq!(server.answer(t_ms(30), &[0xaa; 8]), None);
  assert_eq!(server.handle_deadline(t_ms(100_000)), Outcome::Nothing);
  assert_eq!(server.allows(Spot::InUse), u64::MAX);
  assert_eq!(server.deadline(), None);
  assert_eq!(server.path(Spot::InUse), Some(&p_b));
  check_ok(&server);
}

#[test]
fn v4_and_v4_mapped_v6_local_and_peer_accepted_before_confirmation() {
  let local_v4 = v4(1, 443);
  let peer_v4 = v4(2, 5000);
  let variants = [
    Path::new(local_v4, peer_v4),
    Path::new(v4_mapped(1, 443, 1, 2), peer_v4),
    Path::new(local_v4, v4_mapped(2, 5000, 3, 4)),
    Path::new(v4_mapped(1, 443, 5, 6), v4_mapped(2, 5000, 7, 8)),
  ];

  // Unconfirmed server: every mapped form maps to InUse and credits its budget.
  let mut server = Paths::new(false, true, variants[0], false);
  for (idx, path) in variants.iter().enumerate() {
    assert_eq!(server.came(path, 100), Origin::Known(Spot::InUse));
    assert_eq!(server.allows(Spot::InUse), ((idx + 1) as u64) * 300);
  }
  check_ok(&server);

  // Unconfirmed client: every mapped form maps to InUse without dropping packets.
  let mut client = Paths::new(true, true, variants[0], false);
  for path in &variants {
    assert_eq!(client.came(path, 100), Origin::Known(Spot::InUse));
  }
  check_ok(&client);
}

#[test]
fn reusing_removed_4_tuple_starts_fresh_round_and_ignores_stale_answers() {
  let p_a = p(1, 443, 2, 5000);
  let p_b = p(1, 443, 3, 5001);
  let span = ms(1_000);
  let mut server = Paths::new(false, true, p_a, true);
  server.confirmed();

  // Move A -> B, validate B, and expire/forget A from Last.
  let _ = server.moved(t_ms(0), &p_b, 1_200, 1, span);
  server.asked(t_ms(0), Spot::InUse, [0x11; 8], true);
  server.asked(t_ms(0), Spot::Last, [0x22; 8], true);
  let _ = server.answer(t_ms(10), &[0x11; 8]).expect("B validated");
  assert_eq!(
    server.handle_deadline(t_ms(3_000)),
    Outcome::LastGone { gone: Some(0) }
  );
  assert_eq!(server.path(Spot::Last), None);

  // Re-migrating to A's 4-tuple creates a fresh Unknown entry isolated from A's old round.
  let m = server.moved(t_ms(3_100), &p_a, 200, 2, span);
  assert!(!m.is_back);
  assert!(m.left_validated);
  assert_eq!(server.allows(Spot::InUse), 600);
  assert!(server.owes_question(t_ms(3_100), Spot::InUse));
  // Stale challenge payload [0x22; 8] from A's removed instance must not validate fresh A.
  assert_eq!(server.answer(t_ms(3_200), &[0x22; 8]), None);
  assert_eq!(server.allows(Spot::InUse), 600);
  check_ok(&server);
}

#[test]
fn thousand_source_port_migration_flood_bounds_paths_and_releases_ids() {
  let p_a = p(1, 443, 2, 5000);
  let span = ms(1_000);
  let mut server = Paths::new(false, true, p_a, true);
  server.confirmed();

  // Rotate non-probing migrations across 2,000 distinct source ports.
  let mut prev_id: Option<u64> = None;
  for i in 0u64..2_000 {
    let flood_path = p(1, 443, 2, 10_000 + i as u16);
    let id = i + 1;
    let m = server.moved(t_ms(i), &flood_path, 1_200, id, span);
    assert!(m.is_port_only);
    if i == 0 {
      assert!(m.left_validated);
      assert_eq!(m.gone, None);
    } else {
      assert!(!m.left_validated);
      assert_eq!(m.gone, prev_id);
    }
    prev_id = Some(id);
    if i % 64 == 0 {
      check_ok(&server);
    }
  }

  // Last remains anchored to initial validated p_a (ID 0); InUse holds only the latest port.
  let latest = p(1, 443, 2, 11_999);
  assert_eq!(server.path(Spot::Last), Some(&p_a));
  assert_eq!(server.theirs(Spot::Last), Some(0));
  assert_eq!(server.path(Spot::InUse), Some(&latest));
  assert_eq!(server.theirs(Spot::InUse), Some(2_000));
  assert_eq!(server.path(Spot::Probed), None);

  // Flooding PATH_CHALLENGEs stays bounded at ANSWERS_MOST across all tracked paths.
  for i in 0u64..32 {
    let _ = server.question(&latest, 100, i.to_le_bytes());
  }
  let mut queued = 0usize;
  for spot in [Spot::InUse, Spot::Last, Spot::Probed] {
    while server.answer_owed(spot).is_some() {
      server.answered(spot);
      queued += 1;
    }
  }
  assert_eq!(queued, ANSWERS_MOST);
  check_ok(&server);
}
