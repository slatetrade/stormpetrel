use crate::{
  cid::ConnectionId,
  connection::ids::{Fate, IdFrame, Ids, OUR_IDS, RETIRED_MOST, THEIR_IDS},
  error::TransportError,
  frame::{Frame, NewConnectionIdFrame},
  keys::ResetToken,
};

fn cid(seed: u64) -> ConnectionId {
  let mut bytes = seed.to_le_bytes();
  bytes[0] ^= 0xa5;
  ConnectionId::from_slice(&bytes).unwrap()
}

fn tok(seed: u64) -> ResetToken {
  let mut bytes = [0u8; 16];
  bytes[..8].copy_from_slice(&seed.to_le_bytes());
  bytes[8..].copy_from_slice(&seed.wrapping_mul(0xbf58_476d_1ce4_e5b9).to_be_bytes());
  ResetToken::new(bytes)
}

fn ncid(seq: u64, rpt: u64, id: ConnectionId, token: ResetToken) -> NewConnectionIdFrame {
  NewConnectionIdFrame::new(seq, rpt, id, *token.octets()).unwrap()
}

#[cfg(feature = "simulation")]
fn check_ok(ids: &Ids) {
  assert_eq!(ids.check(), Ok(()));
}

#[cfg(not(feature = "simulation"))]
fn check_ok(_ids: &Ids) {}

#[test]
fn advancing_retire_prior_to_retires_sparse_unused_switches_active_and_bounds_large_jump() {
  let mut ids = Ids::new(cid(1), cid(100));
  // Receive sparse, out-of-order peer CIDs: 3, 5, 2.
  assert_eq!(ids.from_peer(&ncid(3, 0, cid(103), tok(103))), Ok(()));
  assert_eq!(ids.from_peer(&ncid(5, 0, cid(105), tok(105))), Ok(()));
  assert_eq!(ids.from_peer(&ncid(2, 0, cid(102), tok(102))), Ok(()));

  // Advancing retire_prior_to to 5 retires unused 2 and 3, keeps 5 and 6,
  // and marks active 0 as asked back without freeing it.
  assert_eq!(ids.from_peer(&ncid(6, 5, cid(106), tok(106))), Ok(()));
  assert!(ids.asked_back(0));
  assert_eq!(ids.theirs(0), Some(cid(100)));
  assert_eq!(ids.theirs(2), None);
  assert_eq!(ids.theirs(3), None);
  assert_eq!(ids.theirs(5), Some(cid(105)));
  assert_eq!(ids.theirs(6), Some(cid(106)));

  // Switch active sending to the lowest available replacement (5) and release 0.
  assert_eq!(ids.take(), Some(5));
  assert_eq!(ids.release(0), Ok(()));
  assert_eq!(ids.theirs(0), None);

  // RETIRE_CONNECTION_ID frames are queued in ascending order: 0, 2, 3.
  for expected in [0u64, 2, 3] {
    let (what, frame) = ids.owed().expect("retire frame expected");
    assert_eq!(what, IdFrame::Retire(expected));
    assert!(matches!(frame, Frame::RetireConnectionId(r) if r.sequence_number() == expected));
    ids.sent(what);
    ids.settled(what, Fate::Acked);
  }
  assert_eq!(ids.owed(), None);
  check_ok(&ids);

  // A large jump (2^60) finishes in O(active) work and rejects past the seen window.
  let jump = 1u64 << 60;
  assert_eq!(
    ids.from_peer(&ncid(jump, jump, cid(900), tok(900))),
    Err(TransportError::ConnectionIdLimitError)
  );
  check_ok(&ids);
}

#[test]
fn reordered_and_locally_retired_new_cid_never_restored_and_retires_once() {
  // Part A: reordered unseen CID below retire_prior_to is not stored and retires once.
  let mut ids = Ids::new(cid(1), cid(100));
  assert_eq!(ids.from_peer(&ncid(3, 3, cid(103), tok(103))), Ok(()));
  assert_eq!(ids.from_peer(&ncid(1, 0, cid(101), tok(101))), Ok(()));
  assert_eq!(ids.theirs(1), None);
  let (what, _) = ids.owed().expect("retire 1 queued");
  assert_eq!(what, IdFrame::Retire(1));
  ids.sent(what);
  ids.settled(what, Fate::Acked);
  assert_eq!(ids.owed(), None);
  // Retransmission of retired seq 1 is ignored with no second RETIRE.
  assert_eq!(ids.from_peer(&ncid(1, 0, cid(101), tok(101))), Ok(()));
  assert_eq!(ids.theirs(1), None);
  assert_eq!(ids.owed(), None);
  check_ok(&ids);

  // Part B: retransmission of a locally retired peer CID (retire_prior_to still 0)
  // is ignored without restoring it or queuing a duplicate RETIRE.
  let mut local = Ids::new(cid(2), cid(200));
  assert_eq!(local.from_peer(&ncid(1, 0, cid(201), tok(201))), Ok(()));
  assert_eq!(local.take(), Some(1));
  assert_eq!(local.release(1), Ok(()));
  let (w1, _) = local.owed().expect("retire 1 queued");
  assert_eq!(w1, IdFrame::Retire(1));
  local.sent(w1);
  local.settled(w1, Fate::Acked);
  assert_eq!(local.owed(), None);

  assert_eq!(local.from_peer(&ncid(1, 0, cid(201), tok(201))), Ok(()));
  assert_eq!(local.theirs(1), None);
  assert_eq!(local.owed(), None);
  check_ok(&local);
}

#[test]
fn active_peer_cid_limit_frees_non_consecutive_release_and_enforces_cap() {
  const _: () = assert!(THEIR_IDS >= 2);
  let mut ids = Ids::new(cid(1), cid(100));
  for seq in 1..(THEIR_IDS as u64) {
    assert_eq!(
      ids.from_peer(&ncid(seq, 0, cid(100 + seq), tok(100 + seq))),
      Ok(())
    );
  }
  // Full at THEIR_IDS = 5 active peer CIDs.
  assert_eq!(
    ids.from_peer(&ncid(THEIR_IDS as u64, 0, cid(300), tok(300))),
    Err(TransportError::ConnectionIdLimitError)
  );

  // Non-consecutive retirement: take 1 and 2, release 2 while 0, 1, 3, 4 remain active.
  assert_eq!(ids.take(), Some(1));
  assert_eq!(ids.take(), Some(2));
  assert_eq!(ids.release(2), Ok(()));
  assert_eq!(ids.theirs(2), None);
  assert_eq!(ids.theirs(1), Some(cid(101)));

  // One slot is free now so seq 5 fits, and seq 6 exceeds the limit again.
  let next = THEIR_IDS as u64;
  assert_eq!(ids.from_peer(&ncid(next, 0, cid(300), tok(300))), Ok(()));
  assert_eq!(ids.theirs(next), Some(cid(300)));
  assert_eq!(
    ids.from_peer(&ncid(next + 1, 0, cid(301), tok(301))),
    Err(TransportError::ConnectionIdLimitError)
  );
  check_ok(&ids);
}

#[test]
fn exact_duplicate_new_cid_at_limit_ignored_and_counts_once() {
  let mut ids = Ids::new(cid(1), cid(100));
  ids.set_first_token(tok(100));

  // Populate THEIR_IDS - 1 active CIDs (0, 1, 2, 3).
  for seq in 1..((THEIR_IDS - 1) as u64) {
    assert_eq!(
      ids.from_peer(&ncid(seq, 0, cid(100 + seq), tok(100 + seq))),
      Ok(())
    );
  }
  // Exact duplicates must not consume additional slots.
  assert_eq!(ids.from_peer(&ncid(0, 0, cid(100), tok(100))), Ok(()));
  assert_eq!(ids.from_peer(&ncid(1, 0, cid(101), tok(101))), Ok(()));

  // The THEIR_IDS-th distinct CID (seq 4) still fits.
  let last = (THEIR_IDS - 1) as u64;
  assert_eq!(
    ids.from_peer(&ncid(last, 0, cid(100 + last), tok(100 + last))),
    Ok(())
  );

  // At exact full capacity, exact duplicates stay Ok(()) and leave CIDs active.
  assert_eq!(ids.from_peer(&ncid(0, 0, cid(100), tok(100))), Ok(()));
  assert_eq!(ids.from_peer(&ncid(1, 0, cid(101), tok(101))), Ok(()));
  assert_eq!(
    ids.from_peer(&ncid(last, 0, cid(100 + last), tok(100 + last))),
    Ok(())
  );
  for seq in 0..(THEIR_IDS as u64) {
    assert_eq!(ids.theirs(seq), Some(cid(100 + seq)));
  }

  // One additional distinct CID exceeds active_connection_id_limit.
  assert_eq!(
    ids.from_peer(&ncid(THEIR_IDS as u64, 0, cid(400), tok(400))),
    Err(TransportError::ConnectionIdLimitError)
  );
  check_ok(&ids);
}

#[test]
fn local_cid_tracks_seq_zero_issues_monotonically_and_caps_at_peer_limit() {
  let our0 = cid(10);
  let our1 = cid(11);
  let our2 = cid(12);
  let our3 = cid(13);
  let mut ids = Ids::new(our0, cid(200));

  assert_eq!(ids.number_of_ours(&our0), Some(0));
  assert_eq!(ids.wanted(), 0);
  assert_eq!(ids.owed(), None);

  // Peer limit 2 < OUR_IDS (3) caps active local CIDs at 2.
  const _: () = assert!(OUR_IDS >= 3);
  ids.peer_allows(2);
  assert_eq!(ids.wanted(), 1);
  assert!(ids.bring(our1, tok(11)));
  assert_eq!(ids.wanted(), 0);
  assert!(!ids.bring(our2, tok(12)));

  let (w1, f1) = ids.owed().expect("New(1) owed");
  assert_eq!(w1, IdFrame::New(1));
  assert!(
    matches!(f1, Frame::NewConnectionId(n) if n.sequence_number() == 1 && n.retire_prior_to() == 0 && n.cid() == our1)
  );
  ids.sent(w1);

  // Retiring seq 0 frees one slot; replacement must receive monotonic seq 2.
  assert_eq!(ids.retired_by_peer(0, &our1), Ok(()));
  assert_eq!(ids.take_retired(), Some(our0));
  assert_eq!(ids.wanted(), 1);
  assert!(ids.bring(our2, tok(12)));
  assert_eq!(ids.number_of_ours(&our2), Some(2));
  let (w2, f2) = ids.owed().expect("New(2) owed");
  assert_eq!(w2, IdFrame::New(2));
  assert!(
    matches!(f2, Frame::NewConnectionId(n) if n.sequence_number() == 2 && n.retire_prior_to() == 0 && n.cid() == our2)
  );
  ids.sent(w2);

  // Retiring seq 1 produces monotonic seq 3.
  assert_eq!(ids.retired_by_peer(1, &our2), Ok(()));
  assert_eq!(ids.take_retired(), Some(our1));
  assert!(ids.bring(our3, tok(13)));
  assert_eq!(ids.number_of_ours(&our3), Some(3));
  check_ok(&ids);
}

#[test]
fn sent_unacked_retire_frames_count_toward_retired_most_bound() {
  let mut ids = Ids::new(cid(1), cid(100));
  // Queue and mark as Sent (unacknowledged) exactly RETIRED_MOST retire frames.
  for seq in 1..=(RETIRED_MOST as u64) {
    assert_eq!(
      ids.from_peer(&ncid(seq, seq, cid(100 + seq), tok(100 + seq))),
      Ok(())
    );
    if seq == 1 {
      assert_eq!(ids.release(0), Ok(()));
    }
    while let Some((what, _)) = ids.owed() {
      ids.sent(what);
    }
  }
  assert_eq!(ids.owed(), None);

  // Still RETIRED_MOST unacked retires in flight -> retiring another must fail.
  let overflow = RETIRED_MOST as u64 + 1;
  assert_eq!(
    ids.from_peer(&ncid(overflow, overflow, cid(500), tok(500))),
    Err(TransportError::ConnectionIdLimitError)
  );

  // Acking one sent RETIRE frees a slot so the next retirement succeeds.
  ids.settled(IdFrame::Retire(0), Fate::Acked);
  assert_eq!(
    ids.from_peer(&ncid(overflow, overflow, cid(500), tok(500))),
    Ok(())
  );
  check_ok(&ids);
}

#[test]
fn retire_local_cid_replaces_ignores_duplicate_and_refuses_last_active() {
  let our0 = cid(10);
  let our1 = cid(11);
  let our2 = cid(12);
  let mut ids = Ids::new(our0, cid(200));
  ids.peer_allows(2);
  assert!(ids.bring(our1, tok(11)));
  ids.sent(IdFrame::New(1));

  // Valid RETIRE removes seq 0 and yields our0 via take_retired.
  assert_eq!(ids.retired_by_peer(0, &our1), Ok(()));
  assert_eq!(ids.number_of_ours(&our0), None);
  assert_eq!(ids.take_retired(), Some(our0));

  // Duplicate RETIRE for seq 0 is ignored.
  assert_eq!(ids.retired_by_peer(0, &our1), Ok(()));
  assert_eq!(ids.take_retired(), None);

  // Cannot retire the last remaining active local CID (which must carry the packet).
  assert_eq!(
    ids.retired_by_peer(1, &our1),
    Err(TransportError::ProtocolViolation)
  );
  assert_eq!(ids.number_of_ours(&our1), Some(1));

  // Supplying the replacement up to peer limit queues New(2).
  assert_eq!(ids.wanted(), 1);
  assert!(ids.bring(our2, tok(12)));
  assert_eq!(ids.owed().map(|(w, _)| w), Some(IdFrame::New(2)));
  check_ok(&ids);
}

#[test]
fn peer_cid_rotation_across_dense_sparse_and_window_wraparound() {
  let mut ids = Ids::new(cid(1), cid(1_000));
  let mut active = 0u64;

  // Rotate past both the 8-slot peer array and the 64-bit seen bitmap.
  for round in 0u64..40 {
    let base = round * 2 + 1;
    // Deliver out of order: base + 1 before base.
    let s_hi = base + 1;
    let s_lo = base;
    assert_eq!(
      ids.from_peer(&ncid(s_hi, 0, cid(10_000 + s_hi), tok(10_000 + s_hi))),
      Ok(())
    );
    assert_eq!(
      ids.from_peer(&ncid(s_lo, 0, cid(10_000 + s_lo), tok(10_000 + s_lo))),
      Ok(())
    );

    // take() picks lowest unused (s_lo), then s_hi, then None when no spare remains.
    let next1 = ids.take().expect("lowest spare");
    assert_eq!(next1, s_lo);
    assert_eq!(ids.release(active), Ok(()));
    assert_eq!(ids.theirs(active), None);
    active = next1;

    let next2 = ids.take().expect("second spare");
    assert_eq!(next2, s_hi);
    assert_eq!(ids.take(), None);
    assert_eq!(ids.release(active), Ok(()));
    active = next2;

    // Active peer CID is always preserved; unknown future seq returns None.
    assert_eq!(ids.theirs(active), Some(cid(10_000 + active)));
    assert_eq!(ids.theirs(active + 100), None);

    while let Some((what, _)) = ids.owed() {
      ids.sent(what);
      ids.settled(what, Fate::Acked);
    }
    check_ok(&ids);
  }
}

#[test]
fn smaller_retire_prior_to_on_newer_seq_never_lowers_threshold() {
  let mut ids = Ids::new(cid(1), cid(100));
  assert_eq!(ids.from_peer(&ncid(4, 4, cid(104), tok(104))), Ok(()));
  // Newer frame with smaller retire_prior_to = 1 must not decrease threshold below 4.
  assert_eq!(ids.from_peer(&ncid(5, 1, cid(105), tok(105))), Ok(()));
  assert_eq!(ids.theirs(5), Some(cid(105)));

  // Unseen seq 2 (>= 1, but < 4) must still retire immediately without being stored.
  assert_eq!(ids.from_peer(&ncid(2, 0, cid(102), tok(102))), Ok(()));
  assert_eq!(ids.theirs(2), None);
  assert_eq!(ids.owed().map(|(w, _)| w), Some(IdFrame::Retire(2)));
  check_ok(&ids);
}

#[test]
fn pinned_peer_cid_stays_available_until_release_then_retires_once() {
  let mut ids = Ids::new(cid(1), cid(100));
  ids.set_first_token(tok(100));

  // Adding a spare does not gratuitously rotate or release active seq 0.
  assert_eq!(ids.from_peer(&ncid(1, 0, cid(101), tok(101))), Ok(()));
  assert_eq!(ids.theirs(0), Some(cid(100)));
  assert_eq!(ids.token(0), Some(tok(100)));
  assert!(!ids.asked_back(0));
  assert_eq!(ids.owed(), None);

  // retire_prior_to = 2 retires unused seq 1 immediately but keeps active seq 0 pinned.
  assert_eq!(ids.from_peer(&ncid(2, 2, cid(102), tok(102))), Ok(()));
  assert!(ids.asked_back(0));
  assert_eq!(ids.theirs(0), Some(cid(100)));
  assert_eq!(ids.token(0), Some(tok(100)));
  let (w1, _) = ids.owed().expect("Retire(1) queued");
  assert_eq!(w1, IdFrame::Retire(1));
  ids.sent(w1);
  ids.settled(w1, Fate::Acked);
  // Seq 0 is still pinned, so no Retire(0) yet.
  assert_eq!(ids.owed(), None);

  // After switching to replacement seq 2 and releasing seq 0, Retire(0) is emitted once.
  assert_eq!(ids.take(), Some(2));
  assert_eq!(ids.release(0), Ok(()));
  assert_eq!(ids.theirs(0), None);
  assert_eq!(ids.token(0), None);
  let (w0, _) = ids.owed().expect("Retire(0) queued");
  assert_eq!(w0, IdFrame::Retire(0));
  ids.sent(w0);
  ids.settled(w0, Fate::Acked);
  assert_eq!(ids.owed(), None);

  // Calling release(0) again is a no-op and never emits a second RETIRE_CONNECTION_ID.
  assert_eq!(ids.release(0), Ok(()));
  assert_eq!(ids.owed(), None);
  check_ok(&ids);
}
