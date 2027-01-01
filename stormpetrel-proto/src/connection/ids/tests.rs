use std::{
  collections::{BTreeMap, BTreeSet, VecDeque},
  vec::Vec,
};

use super::{Fate, IdFrame, Ids, OUR_IDS, RETIRED_MOST, THEIR_IDS};
use crate::{
  cid::ConnectionId,
  error::TransportError,
  frame::{Frame, NewConnectionIdFrame},
  keys::ResetToken,
  varint,
};

fn cid(seed: u64) -> ConnectionId {
  let mut b = seed.to_le_bytes();
  b[0] ^= 0x5a;
  ConnectionId::from_slice(&b).unwrap()
}

fn tok(seed: u64) -> ResetToken {
  let mut b = [0u8; 16];
  b[..8].copy_from_slice(&seed.to_le_bytes());
  b[8..].copy_from_slice(&seed.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_be_bytes());
  ResetToken::new(b)
}

fn ncid(seq: u64, rpt: u64, id: ConnectionId, token: ResetToken) -> NewConnectionIdFrame {
  NewConnectionIdFrame::new(seq, rpt, id, *token.octets()).unwrap()
}

#[cfg(feature = "simulation")]
fn check_ok(ids: &Ids) {
  ids.check().unwrap();
}

#[cfg(not(feature = "simulation"))]
fn check_ok(_ids: &Ids) {}

// ── Table 1: retired_by_peer ─────────────────────────────────────────────────

#[test]
fn retired_by_peer_row1_never_brought_or_still_new_is_protocol_violation() {
  let our0 = cid(10);
  let mut ids = Ids::new(our0, cid(20));
  assert_eq!(
    ids.retired_by_peer(1, &our0),
    Err(TransportError::ProtocolViolation)
  );
  assert_eq!(
    ids.retired_by_peer(99, &our0),
    Err(TransportError::ProtocolViolation)
  );

  ids.peer_allows(3);
  assert!(ids.bring(cid(11), tok(11)));
  // Sequence 1 is still `New` (never sent).
  assert_eq!(
    ids.retired_by_peer(1, &our0),
    Err(TransportError::ProtocolViolation)
  );
  check_ok(&ids);
}

#[test]
fn retired_by_peer_row2_packet_destination_id_is_protocol_violation() {
  let our0 = cid(10);
  let our1 = cid(11);
  let mut ids = Ids::new(our0, cid(20));
  ids.peer_allows(3);
  assert!(ids.bring(our1, tok(11)));
  let (what, _) = ids.owed().unwrap();
  assert_eq!(what, IdFrame::New(1));
  ids.sent(what);

  // Retiring the packet's own destination CID is a protocol violation.
  assert_eq!(
    ids.retired_by_peer(0, &our0),
    Err(TransportError::ProtocolViolation)
  );
  assert_eq!(
    ids.retired_by_peer(1, &our1),
    Err(TransportError::ProtocolViolation)
  );
  check_ok(&ids);
}

#[test]
fn retired_by_peer_row3_live_id_retired_and_queued_for_take_retired() {
  let our0 = cid(10);
  let our1 = cid(11);
  let mut ids = Ids::new(our0, cid(20));
  ids.peer_allows(2);
  assert_eq!(ids.wanted(), 1);
  assert!(ids.bring(our1, tok(11)));
  assert_eq!(ids.wanted(), 0);
  assert_eq!(ids.number_of_ours(&our0), Some(0));
  assert_eq!(ids.number_of_ours(&our1), Some(1));

  let (what, frame) = ids.owed().unwrap();
  assert_eq!(what, IdFrame::New(1));
  match frame {
    Frame::NewConnectionId(f) => {
      assert_eq!(f.sequence_number(), 1);
      assert_eq!(f.retire_prior_to(), 0);
      assert_eq!(f.cid(), our1);
      assert_eq!(f.stateless_reset_token(), tok(11).octets());
    }
    other => panic!("unexpected frame: {other:?}"),
  }
  ids.sent(what);

  assert_eq!(ids.retired_by_peer(0, &our1), Ok(()));
  assert_eq!(ids.number_of_ours(&our0), None);
  // While `take_retired` has an entry, `wanted()` is 0.
  assert_eq!(ids.wanted(), 0);
  assert!(!ids.bring(cid(12), tok(12)));
  assert_eq!(ids.take_retired(), Some(our0));
  assert_eq!(ids.take_retired(), None);
  assert_eq!(ids.wanted(), 1);
  check_ok(&ids);
}

#[test]
fn retired_by_peer_row4_already_retired_is_ignored() {
  let our0 = cid(10);
  let our1 = cid(11);
  let mut ids = Ids::new(our0, cid(20));
  ids.peer_allows(2);
  assert!(ids.bring(our1, tok(11)));
  ids.sent(IdFrame::New(1));
  assert_eq!(ids.retired_by_peer(0, &our1), Ok(()));
  assert_eq!(ids.take_retired(), Some(our0));

  // Duplicate retirement of sequence 0 is a no-op.
  assert_eq!(ids.retired_by_peer(0, &our1), Ok(()));
  assert_eq!(ids.retired_by_peer(0, &our0), Ok(()));
  assert_eq!(ids.take_retired(), None);
  check_ok(&ids);
}

// ── Table 2: from_peer ───────────────────────────────────────────────────────

#[test]
fn from_peer_row1_empty_peer_cid_is_protocol_violation() {
  let mut ids = Ids::new(cid(1), ConnectionId::EMPTY);
  assert_eq!(
    ids.from_peer(&ncid(1, 0, cid(101), tok(101))),
    Err(TransportError::ProtocolViolation)
  );
  assert_eq!(
    ids.add_preferred(cid(101), tok(101)),
    Err(TransportError::ProtocolViolation)
  );
  check_ok(&ids);
}

#[test]
fn from_peer_row2_conflicting_cid_or_token_is_protocol_violation() {
  let mut ids = Ids::new(cid(1), cid(100));
  ids.set_first_token(tok(100));
  assert_eq!(ids.from_peer(&ncid(1, 0, cid(101), tok(101))), Ok(()));

  // Same seq, different CID.
  assert_eq!(
    ids.from_peer(&ncid(1, 0, cid(102), tok(101))),
    Err(TransportError::ProtocolViolation)
  );
  // Same seq, different token.
  assert_eq!(
    ids.from_peer(&ncid(1, 0, cid(101), tok(102))),
    Err(TransportError::ProtocolViolation)
  );
  // Different seq, same CID.
  assert_eq!(
    ids.from_peer(&ncid(2, 0, cid(101), tok(102))),
    Err(TransportError::ProtocolViolation)
  );
  // Different seq, same token.
  assert_eq!(
    ids.from_peer(&ncid(2, 0, cid(102), tok(101))),
    Err(TransportError::ProtocolViolation)
  );
  // Different seq, collides with seq 0's CID or token.
  assert_eq!(
    ids.from_peer(&ncid(2, 0, cid(100), tok(102))),
    Err(TransportError::ProtocolViolation)
  );
  assert_eq!(
    ids.from_peer(&ncid(2, 0, cid(102), tok(100))),
    Err(TransportError::ProtocolViolation)
  );
  check_ok(&ids);
}

#[test]
fn from_peer_row3_advancing_retire_prior_to_retires_unused_and_asks_back_in_use() {
  let mut ids = Ids::new(cid(1), cid(100));
  assert_eq!(ids.from_peer(&ncid(1, 0, cid(101), tok(101))), Ok(()));
  assert_eq!(ids.from_peer(&ncid(2, 0, cid(102), tok(102))), Ok(()));
  assert_eq!(ids.take(), Some(1)); // 0 and 1 are InUse; 2 is Unused.

  assert_eq!(ids.from_peer(&ncid(3, 3, cid(103), tok(103))), Ok(()));
  // 0 and 1 stay InUse as AskedBack; 2 was Unused so it is freed and RETIRE(2) is owed.
  assert!(ids.asked_back(0));
  assert!(ids.asked_back(1));
  assert_eq!(ids.theirs(0), Some(cid(100)));
  assert_eq!(ids.theirs(1), Some(cid(101)));
  assert_eq!(ids.theirs(2), None);
  assert_eq!(ids.theirs(3), Some(cid(103)));

  let (what, frame) = ids.owed().unwrap();
  assert_eq!(what, IdFrame::Retire(2));
  assert!(matches!(frame, Frame::RetireConnectionId(r) if r.sequence_number() == 2));
  check_ok(&ids);
}

#[test]
fn from_peer_row4_already_seen_is_ignored() {
  let mut ids = Ids::new(cid(1), cid(100));
  ids.set_first_token(tok(100));
  assert_eq!(ids.from_peer(&ncid(1, 0, cid(101), tok(101))), Ok(()));
  // Exact duplicate of live seq 1 and seq 0.
  assert_eq!(ids.from_peer(&ncid(1, 0, cid(101), tok(101))), Ok(()));
  assert_eq!(ids.from_peer(&ncid(0, 0, cid(100), tok(100))), Ok(()));

  // Duplicate of already-retired seq 1 is ignored without re-queuing RETIRE(1).
  assert_eq!(ids.from_peer(&ncid(2, 2, cid(102), tok(102))), Ok(()));
  let (what, _) = ids.owed().unwrap();
  assert_eq!(what, IdFrame::Retire(1));
  ids.sent(what);
  ids.settled(what, Fate::Acked);
  assert_eq!(ids.owed(), None);

  assert_eq!(ids.from_peer(&ncid(1, 0, cid(101), tok(101))), Ok(()));
  assert_eq!(ids.owed(), None);
  check_ok(&ids);
}

#[test]
fn from_peer_row5_gap_64_or_more_above_lowest_unseen_is_cid_limit_error() {
  let mut ids = Ids::new(cid(1), cid(100));
  // Lowest unseen is 1; 64 is within window (64 - 1 = 63 < 64), 65 is not (65 - 1 = 64).
  assert_eq!(ids.from_peer(&ncid(64, 0, cid(164), tok(164))), Ok(()));
  assert_eq!(
    ids.from_peer(&ncid(65, 0, cid(165), tok(165))),
    Err(TransportError::ConnectionIdLimitError)
  );
  check_ok(&ids);
}

#[test]
fn from_peer_row6_unseen_below_retire_below_retires_immediately() {
  let mut ids = Ids::new(cid(1), cid(100));
  // Skip seq 1, receive seq 2 with retire_prior_to = 2.
  assert_eq!(ids.from_peer(&ncid(2, 2, cid(102), tok(102))), Ok(()));
  assert_eq!(ids.owed(), None);
  assert!(ids.asked_back(0));

  // Late arrival of unseen seq 1 below retire_below=2 queues RETIRE(1) without storing it.
  assert_eq!(ids.from_peer(&ncid(1, 0, cid(101), tok(101))), Ok(()));
  assert_eq!(ids.theirs(1), None);
  let (what, _) = ids.owed().unwrap();
  assert_eq!(what, IdFrame::Retire(1));
  ids.sent(what);
  ids.settled(what, Fate::Acked);
  // Retransmission of seq 1 is now seen and ignored.
  assert_eq!(ids.from_peer(&ncid(1, 0, cid(101), tok(101))), Ok(()));
  assert_eq!(ids.owed(), None);
  check_ok(&ids);
}

#[test]
fn from_peer_row7_exceeding_their_ids_is_cid_limit_error() {
  let mut ids = Ids::new(cid(1), cid(100));
  for s in 1..(THEIR_IDS as u64) {
    assert_eq!(
      ids.from_peer(&ncid(s, 0, cid(100 + s), tok(100 + s))),
      Ok(())
    );
  }
  assert_eq!(
    ids.from_peer(&ncid(THEIR_IDS as u64, 0, cid(200), tok(200))),
    Err(TransportError::ConnectionIdLimitError)
  );
  check_ok(&ids);
}

#[test]
fn from_peer_row8_stores_unused_and_take_picks_lowest() {
  let mut ids = Ids::new(cid(1), cid(100));
  assert_eq!(ids.from_peer(&ncid(5, 0, cid(105), tok(105))), Ok(()));
  assert_eq!(ids.from_peer(&ncid(2, 0, cid(102), tok(102))), Ok(()));
  assert_eq!(ids.from_peer(&ncid(4, 0, cid(104), tok(104))), Ok(()));

  assert_eq!(ids.take(), Some(2));
  assert_eq!(ids.take(), Some(4));
  assert_eq!(ids.take(), Some(5));
  assert_eq!(ids.take(), None);
  check_ok(&ids);
}

// ── Additional protocol behavior tests ───────────────────────────────────────

#[test]
fn ci_010_and_ci_019_local_cid_issuance_and_duplicate_rejection() {
  let our0 = cid(10);
  let mut ids = Ids::new(our0, cid(20));
  assert_eq!(ids.wanted(), 0);
  assert!(!ids.bring(cid(11), tok(11)));

  ids.peer_allows(10); // capped at OUR_IDS = 3
  assert_eq!(ids.wanted(), OUR_IDS - 1);
  // Empty and duplicate local CIDs are rejected without mutating state.
  assert!(!ids.bring(ConnectionId::EMPTY, tok(11)));
  assert!(!ids.bring(our0, tok(11)));
  assert_eq!(ids.wanted(), OUR_IDS - 1);

  assert!(ids.bring(cid(11), tok(11)));
  assert!(!ids.bring(cid(11), tok(12)));
  assert!(ids.bring(cid(12), tok(12)));
  assert_eq!(ids.wanted(), 0);
  assert!(!ids.bring(cid(13), tok(13)));
  check_ok(&ids);
}

#[test]
fn ci_011_unacked_retire_queue_bounded_at_retired_most() {
  let mut ids = Ids::new(cid(1), cid(100));
  for s in 1..=(RETIRED_MOST as u64) {
    assert_eq!(
      ids.from_peer(&ncid(s, s, cid(100 + s), tok(100 + s))),
      Ok(())
    );
    if s == 1 {
      // Seq 0 became AskedBack; release it to enqueue RETIRE(0).
      assert_eq!(ids.release(0), Ok(()));
    }
    // Each iteration (for s >= 2) retired the previous Unused seq (s-1).
  }
  // RETIRE(0..RETIRED_MOST) = 10 unacked retires are now pending.
  assert_eq!(
    ids.from_peer(&ncid(
      RETIRED_MOST as u64 + 1,
      RETIRED_MOST as u64 + 1,
      cid(500),
      tok(500)
    )),
    Err(TransportError::ConnectionIdLimitError)
  );
  // Acking one RETIRE frees space for the next.
  let (what, _) = ids.owed().unwrap();
  assert_eq!(what, IdFrame::Retire(0));
  ids.sent(what);
  ids.settled(what, Fate::Acked);
  assert_eq!(
    ids.from_peer(&ncid(
      RETIRED_MOST as u64 + 1,
      RETIRED_MOST as u64 + 1,
      cid(500),
      tok(500)
    )),
    Ok(())
  );
  check_ok(&ids);
}

#[test]
fn ci_016_stateless_reset_token_exposed_only_while_in_use() {
  let mut ids = Ids::new(cid(1), cid(100));
  assert_eq!(ids.token(0), None);
  ids.set_first_token(tok(100));
  assert_eq!(ids.token(0), Some(tok(100)));

  assert_eq!(ids.from_peer(&ncid(1, 0, cid(101), tok(101))), Ok(()));
  // Unused peer CID's token is not exposed until taken for active use.
  assert_eq!(ids.theirs(1), Some(cid(101)));
  assert_eq!(ids.token(1), None);

  assert_eq!(ids.take(), Some(1));
  assert_eq!(ids.token(1), Some(tok(101)));

  // AskedBack is still in use on a path until released.
  assert_eq!(ids.from_peer(&ncid(2, 2, cid(102), tok(102))), Ok(()));
  assert!(ids.asked_back(1));
  assert_eq!(ids.token(1), Some(tok(101)));

  // After release, token is no longer exposed.
  assert_eq!(ids.release(1), Ok(()));
  assert_eq!(ids.token(1), None);
  assert_eq!(ids.token(varint::MAX + 1), None);
  check_ok(&ids);
}

#[test]
fn ci_026_smaller_retire_prior_to_does_not_decrease_threshold() {
  let mut ids = Ids::new(cid(1), cid(100));
  assert_eq!(ids.from_peer(&ncid(3, 3, cid(103), tok(103))), Ok(()));
  // Smaller retire_prior_to = 1 on reordered seq 2 still treats seq 2 as below retire_below=3.
  assert_eq!(ids.from_peer(&ncid(2, 1, cid(102), tok(102))), Ok(()));
  assert_eq!(ids.theirs(2), None);
  assert_eq!(ids.owed().map(|(w, _)| w), Some(IdFrame::Retire(2)));
  check_ok(&ids);
}

#[test]
fn ci_028_zero_length_peer_cid_reusable_and_never_retires() {
  let mut ids = Ids::new(cid(1), ConnectionId::EMPTY);
  assert_eq!(ids.theirs(0), Some(ConnectionId::EMPTY));
  assert_eq!(ids.token(0), None);
  assert_eq!(ids.take(), Some(0));
  assert_eq!(ids.take(), Some(0));
  assert_eq!(ids.release(0), Ok(()));
  assert_eq!(ids.owed(), None);
  assert_eq!(ids.theirs(0), Some(ConnectionId::EMPTY));

  // Client switches peer seq 0 to empty via set_first after server Initial.
  let mut client_ids = Ids::new(cid(2), cid(99));
  client_ids.set_first(ConnectionId::EMPTY);
  assert_eq!(client_ids.take(), Some(0));
  assert_eq!(client_ids.release(0), Ok(()));
  assert_eq!(client_ids.owed(), None);
  assert_eq!(
    client_ids.from_peer(&ncid(1, 0, cid(101), tok(101))),
    Err(TransportError::ProtocolViolation)
  );
  check_ok(&ids);
  check_ok(&client_ids);
}

#[test]
fn the_token_beside_an_empty_id_is_kept() {
  // Server peer CID starts empty; set_first_token keeps the token and check allows it.
  let mut ids = Ids::new(cid(1), ConnectionId::EMPTY);
  assert_eq!(ids.token(0), None);
  ids.set_first_token(tok(100));
  assert_eq!(ids.token(0), Some(tok(100)));
  assert_eq!(ids.take(), Some(0));
  assert_eq!(ids.token(0), Some(tok(100)));
  check_ok(&ids);

  // Client switches peer seq 0 to empty via set_first, then learns the reset token.
  let mut client = Ids::new(cid(2), cid(99));
  client.set_first(ConnectionId::EMPTY);
  assert_eq!(client.token(0), None);
  client.set_first_token(tok(200));
  assert_eq!(client.token(0), Some(tok(200)));
  check_ok(&client);

  // set_first still clears any token that was stored before it (both to empty and non-empty).
  let mut cleared_empty = Ids::new(cid(3), cid(88));
  cleared_empty.set_first_token(tok(300));
  assert_eq!(cleared_empty.token(0), Some(tok(300)));
  cleared_empty.set_first(ConnectionId::EMPTY);
  assert_eq!(cleared_empty.token(0), None);
  check_ok(&cleared_empty);

  let mut cleared_non_empty = Ids::new(cid(4), cid(88));
  cleared_non_empty.set_first_token(tok(301));
  assert_eq!(cleared_non_empty.token(0), Some(tok(301)));
  cleared_non_empty.set_first(cid(77));
  assert_eq!(cleared_non_empty.token(0), None);
  check_ok(&cleared_non_empty);
}

#[test]
fn preferred_address_registers_seq_1_and_detects_conflicts() {
  let mut ids = Ids::new(cid(1), cid(100));
  ids.set_first_token(tok(100));
  assert_eq!(ids.add_preferred(cid(101), tok(101)), Ok(()));
  assert_eq!(ids.theirs(1), Some(cid(101)));
  // Duplicate seq 1 with identical values is ignored.
  assert_eq!(ids.from_peer(&ncid(1, 0, cid(101), tok(101))), Ok(()));
  // Conflicting seq 1 is rejected.
  assert_eq!(
    ids.from_peer(&ncid(1, 0, cid(102), tok(101))),
    Err(TransportError::ProtocolViolation)
  );
  assert_eq!(ids.take(), Some(1));
  assert_eq!(ids.token(1), Some(tok(101)));
  check_ok(&ids);
}

#[test]
fn owed_orders_retires_before_new_by_rising_number_and_handles_spurious_loss() {
  let mut ids = Ids::new(cid(10), cid(100));
  ids.peer_allows(3);
  assert!(ids.bring(cid(11), tok(11)));
  assert!(ids.bring(cid(12), tok(12)));

  // Queue RETIRE(3) then RETIRE(1).
  assert_eq!(ids.from_peer(&ncid(4, 4, cid(104), tok(104))), Ok(()));
  assert_eq!(ids.from_peer(&ncid(3, 0, cid(103), tok(103))), Ok(()));
  assert_eq!(ids.from_peer(&ncid(1, 0, cid(101), tok(101))), Ok(()));

  // RETIREs come first by rising number, then New by rising number.
  let (w1, _) = ids.owed().unwrap();
  assert_eq!(w1, IdFrame::Retire(1));
  ids.sent(w1);

  let (w2, _) = ids.owed().unwrap();
  assert_eq!(w2, IdFrame::Retire(3));
  ids.sent(w2);

  let (w3, _) = ids.owed().unwrap();
  assert_eq!(w3, IdFrame::New(1));
  ids.sent(w3);

  let (w4, _) = ids.owed().unwrap();
  assert_eq!(w4, IdFrame::New(2));
  ids.sent(w4);
  assert_eq!(ids.owed(), None);

  // Spurious loss on New(1) followed by Acked removes it from owed.
  ids.settled(IdFrame::New(1), Fate::Lost);
  assert_eq!(ids.owed().map(|(w, _)| w), Some(IdFrame::New(1)));
  ids.settled(IdFrame::New(1), Fate::Acked);
  assert_eq!(ids.owed(), None);

  // Duplicate Lost after Acked does not resurrect New(1).
  ids.settled(IdFrame::New(1), Fate::Lost);
  assert_eq!(ids.owed(), None);
  check_ok(&ids);
}

// ── Regression tests for named mistakes and edge cases ───────────────────────

#[test]
fn bring_refuses_duplicate_reset_token_among_live_ids() {
  let our0 = cid(10);
  let mut ids = Ids::new(our0, cid(100));
  ids.peer_allows(3);

  // Slot 0 carries no reset token, so a zero token on seq 1 is permitted.
  let zero_tok = ResetToken::new([0u8; 16]);
  assert!(ids.bring(cid(11), zero_tok));
  // Duplicate token against live seq 1 must be refused without mutating state.
  assert!(!ids.bring(cid(12), zero_tok));
  assert_eq!(ids.wanted(), 1);
  assert!(ids.bring(cid(12), tok(77)));
  assert_eq!(ids.wanted(), 0);

  // Retire seq 2 and drain it; reusing tok(77) on a new ID is now allowed.
  ids.sent(IdFrame::New(1));
  ids.sent(IdFrame::New(2));
  assert_eq!(ids.retired_by_peer(2, &our0), Ok(()));
  assert_eq!(ids.take_retired(), Some(cid(12)));
  assert!(ids.bring(cid(13), tok(77)));
  assert_eq!(ids.wanted(), 0);
  check_ok(&ids);
}

#[test]
fn three_numbers_held_then_new_5_to_9_with_retire_prior_to_5_all_taken() {
  let mut ids = Ids::new(cid(1), cid(100));
  for s in 1..=4u64 {
    assert_eq!(
      ids.from_peer(&ncid(s, 0, cid(100 + s), tok(100 + s))),
      Ok(())
    );
  }
  // Hold three numbers: 0 (already InUse), plus 1 and 2 via take().
  assert_eq!(ids.take(), Some(1));
  assert_eq!(ids.take(), Some(2));

  // In one packet: NEW(5) through NEW(9), each with retire_prior_to = 5.
  for s in 5..=9u64 {
    assert_eq!(
      ids.from_peer(&ncid(s, 5, cid(100 + s), tok(100 + s))),
      Ok(()),
      "NEW({s}) with retire_prior_to=5 must be accepted"
    );
  }

  for s in 0..=2u64 {
    assert!(ids.asked_back(s));
    assert_eq!(ids.theirs(s), Some(cid(100 + s)));
  }
  assert_eq!(ids.theirs(3), None);
  assert_eq!(ids.theirs(4), None);
  for s in 5..=9u64 {
    assert_eq!(ids.theirs(s), Some(cid(100 + s)));
  }
  assert_eq!(ids.owed().map(|(w, _)| w), Some(IdFrame::Retire(3)));
  ids.sent(IdFrame::Retire(3));
  assert_eq!(ids.owed().map(|(w, _)| w), Some(IdFrame::Retire(4)));
  check_ok(&ids);
}

#[test]
fn mistake_01_limit_checked_after_retiring() {
  let mut ids = Ids::new(cid(1), cid(100));
  for s in 1..(THEIR_IDS as u64) {
    assert_eq!(
      ids.from_peer(&ncid(s, 0, cid(100 + s), tok(100 + s))),
      Ok(())
    );
  }
  // At full limit (5 active), seq 5 with retire_prior_to = 2 retires seq 1 and asks back seq 0
  // before checking the active limit.
  assert_eq!(ids.from_peer(&ncid(5, 2, cid(105), tok(105))), Ok(()));
  assert_eq!(ids.theirs(5), Some(cid(105)));
  check_ok(&ids);
}

#[test]
fn mistake_02_retired_id_frame_never_resent_after_loss() {
  let our0 = cid(10);
  let our1 = cid(11);
  let mut ids = Ids::new(our0, cid(100));
  ids.peer_allows(3);
  assert!(ids.bring(our1, tok(11)));
  ids.sent(IdFrame::New(1));
  assert_eq!(ids.retired_by_peer(1, &our0), Ok(()));
  ids.settled(IdFrame::New(1), Fate::Lost);
  assert_eq!(ids.owed(), None);
  check_ok(&ids);
}

#[test]
fn mistake_03_retire_for_never_sent_number_is_rejected() {
  let our0 = cid(10);
  let mut ids = Ids::new(our0, cid(100));
  ids.peer_allows(3);
  assert!(ids.bring(cid(11), tok(11)));
  assert_eq!(
    ids.retired_by_peer(1, &our0),
    Err(TransportError::ProtocolViolation)
  );
  check_ok(&ids);
}

#[test]
fn mistake_04_same_token_under_two_numbers_is_rejected() {
  let mut ids = Ids::new(cid(1), cid(100));
  assert_eq!(ids.from_peer(&ncid(1, 0, cid(101), tok(777))), Ok(()));
  assert_eq!(
    ids.from_peer(&ncid(2, 0, cid(102), tok(777))),
    Err(TransportError::ProtocolViolation)
  );
  check_ok(&ids);
}

#[test]
fn mistake_05_retire_prior_to_max_varint_is_constant_time() {
  let mut ids = Ids::new(cid(1), cid(100));
  assert_eq!(
    ids.from_peer(&ncid(varint::MAX, varint::MAX, cid(999), tok(999))),
    Err(TransportError::ConnectionIdLimitError)
  );
  check_ok(&ids);
}

#[test]
fn mistake_06_in_use_id_is_not_freed_in_from_peer() {
  let mut ids = Ids::new(cid(1), cid(100));
  assert_eq!(ids.from_peer(&ncid(1, 1, cid(101), tok(101))), Ok(()));
  assert_eq!(ids.theirs(0), Some(cid(100)));
  assert!(ids.asked_back(0));
  assert_eq!(ids.owed(), None);
  check_ok(&ids);
}

// ── Simulation marks & canonical digest ──────────────────────────────────────

#[cfg(feature = "simulation")]
#[test]
fn all_five_ids_marks_are_reachable_and_named() {
  let mut seen: u128 = 0;

  let our0 = cid(10);
  let mut ids = Ids::new(our0, cid(100));
  ids.peer_allows(3);
  assert!(ids.bring(cid(11), tok(11)));
  // 1. protocol_violation (retire never sent).
  assert_eq!(
    ids.retired_by_peer(1, &our0),
    Err(TransportError::ProtocolViolation)
  );
  // 2. our_frame_retransmitted.
  let (w, _) = ids.owed().unwrap();
  ids.sent(w);
  ids.settled(w, Fate::Lost);
  // 3. retired_in_use_asked_back.
  assert_eq!(ids.from_peer(&ncid(2, 2, cid(102), tok(102))), Ok(()));
  // 4. from_peer_below_retire.
  assert_eq!(ids.from_peer(&ncid(1, 0, cid(101), tok(101))), Ok(()));
  // 5. peer_limit_exceeded (gap >= 64).
  assert_eq!(
    ids.from_peer(&ncid(200, 0, cid(200), tok(200))),
    Err(TransportError::ConnectionIdLimitError)
  );

  ids.check().unwrap();
  seen |= ids.marks();
  assert_eq!(ids.marks(), 0);

  let mut count = 0usize;
  for (bit, name) in crate::simulation::MARKS
    .iter()
    .enumerate()
    .filter(|(_, name)| name.starts_with("ids."))
  {
    assert_ne!(
      seen & (1u128 << bit),
      0,
      "ids mark bit {bit} ({name}) was never hit"
    );
    count += 1;
  }
  assert_eq!(count, 5);
}

#[cfg(feature = "simulation")]
#[test]
fn digest_is_slot_order_independent() {
  // Insert peer seqs 1 and 2 in opposite orders; digests must match.
  let mut a = Ids::new(cid(1), cid(100));
  a.from_peer(&ncid(1, 0, cid(101), tok(101))).unwrap();
  a.from_peer(&ncid(2, 0, cid(102), tok(102))).unwrap();

  let mut b = Ids::new(cid(1), cid(100));
  b.from_peer(&ncid(2, 0, cid(102), tok(102))).unwrap();
  b.from_peer(&ncid(1, 0, cid(101), tok(101))).unwrap();

  assert_eq!(a.digest(), b.digest());
}

// ── Independent second model (10,000 seeds x 200 steps) ──────────────────────

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
enum ModelOurState {
  New,
  Sent,
  Acked,
  Lost,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
enum ModelPeerState {
  Unused,
  InUse,
  AskedBack,
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
enum ModelRetireState {
  Owed,
  Sent,
}

struct SecondModel {
  ours: BTreeMap<u64, (ConnectionId, ResetToken, ModelOurState)>,
  next_our: u64,
  our_limit: usize,
  retired_ours: VecDeque<ConnectionId>,
  theirs: BTreeMap<u64, (ConnectionId, Option<ResetToken>, ModelPeerState)>,
  seen: BTreeSet<u64>,
  retire_below: u64,
  retires: BTreeMap<u64, ModelRetireState>,
  peer_empty: bool,
}

impl SecondModel {
  fn new(ours0: ConnectionId, theirs0: ConnectionId) -> Self {
    let mut ours = BTreeMap::new();
    ours.insert(0, (ours0, ResetToken::new([0; 16]), ModelOurState::Acked));
    let mut theirs = BTreeMap::new();
    theirs.insert(0, (theirs0, None, ModelPeerState::InUse));
    let mut seen = BTreeSet::new();
    seen.insert(0);
    Self {
      ours,
      next_our: 1,
      our_limit: 0,
      retired_ours: VecDeque::new(),
      theirs,
      seen,
      retire_below: 0,
      retires: BTreeMap::new(),
      peer_empty: theirs0.is_empty(),
    }
  }

  fn lowest_unseen(&self) -> u64 {
    let mut n = 0u64;
    while self.seen.contains(&n) {
      n += 1;
    }
    n
  }

  fn peer_allows(&mut self, limit: u64) {
    self.our_limit = (limit.min(OUR_IDS as u64)) as usize;
  }

  fn wanted(&self) -> usize {
    if !self.retired_ours.is_empty() {
      return 0;
    }
    self.our_limit.saturating_sub(self.ours.len())
  }

  fn bring(&mut self, id: ConnectionId, token: ResetToken) -> bool {
    if self.wanted() == 0
      || id.is_empty()
      || self.next_our > varint::MAX
      || self.ours.values().any(|(c, _, _)| *c == id)
      || self
        .ours
        .iter()
        .any(|(&n, &(_, t, _))| n != 0 && t == token)
    {
      return false;
    }
    let n = self.next_our;
    self.next_our += 1;
    self.ours.insert(n, (id, token, ModelOurState::New));
    true
  }

  fn take_retired(&mut self) -> Option<ConnectionId> {
    self.retired_ours.pop_front()
  }

  fn retired_by_peer(&mut self, number: u64, to: &ConnectionId) -> Result<(), TransportError> {
    if number >= self.next_our {
      return Err(TransportError::ProtocolViolation);
    }
    if let Some(&(id, _, state)) = self.ours.get(&number) {
      if state == ModelOurState::New || id == *to {
        return Err(TransportError::ProtocolViolation);
      }
      self.ours.remove(&number);
      self.retired_ours.push_back(id);
    }
    Ok(())
  }

  fn number_of_ours(&self, id: &ConnectionId) -> Option<u64> {
    self
      .ours
      .iter()
      .find(|(_, (c, _, _))| c == id)
      .map(|(&n, _)| n)
  }

  fn set_first_token(&mut self, token: ResetToken) {
    if self.peer_empty {
      return;
    }
    if let Some(entry) = self.theirs.get_mut(&0) {
      entry.1 = Some(token);
    }
  }

  fn add_preferred(&mut self, id: ConnectionId, token: ResetToken) -> Result<(), TransportError> {
    let Ok(frame) = NewConnectionIdFrame::new(1, 0, id, *token.octets()) else {
      return Err(TransportError::ProtocolViolation);
    };
    self.from_peer(&frame)
  }

  #[allow(clippy::wrong_self_convention)]
  fn from_peer(&mut self, frame: &NewConnectionIdFrame) -> Result<(), TransportError> {
    if self.peer_empty {
      return Err(TransportError::ProtocolViolation);
    }
    let seq = frame.sequence_number();
    let rpt = frame.retire_prior_to();
    let id = frame.cid();
    let token = ResetToken::new(*frame.stateless_reset_token());

    for (&n, &(c, t, _)) in &self.theirs {
      if n == seq {
        if c != id || t != Some(token) {
          return Err(TransportError::ProtocolViolation);
        }
      } else if c == id || t == Some(token) {
        return Err(TransportError::ProtocolViolation);
      }
    }

    if rpt > self.retire_below {
      let unused_below: Vec<u64> = self
        .theirs
        .iter()
        .filter(|&(&n, &(_, _, st))| n < rpt && st == ModelPeerState::Unused)
        .map(|(&n, _)| n)
        .collect();
      let new_retires = unused_below
        .iter()
        .filter(|n| !self.retires.contains_key(n))
        .count();
      if self.retires.len() + new_retires > RETIRED_MOST {
        return Err(TransportError::ConnectionIdLimitError);
      }
      self.retire_below = rpt;
      for n in unused_below {
        self.theirs.remove(&n);
        self.retires.entry(n).or_insert(ModelRetireState::Owed);
      }
      for (&n, (_, _, st)) in &mut self.theirs {
        if n < rpt && *st == ModelPeerState::InUse {
          *st = ModelPeerState::AskedBack;
        }
      }
    }

    if self.seen.contains(&seq) {
      return Ok(());
    }
    if seq >= self.lowest_unseen() + 64 {
      return Err(TransportError::ConnectionIdLimitError);
    }
    if seq < self.retire_below {
      if !self.retires.contains_key(&seq) && self.retires.len() >= RETIRED_MOST {
        return Err(TransportError::ConnectionIdLimitError);
      }
      self.retires.entry(seq).or_insert(ModelRetireState::Owed);
      self.seen.insert(seq);
      return Ok(());
    }
    let non_asked = self
      .theirs
      .values()
      .filter(|&&(_, _, st)| st != ModelPeerState::AskedBack)
      .count();
    if non_asked >= THEIR_IDS || self.theirs.len() >= 8 {
      return Err(TransportError::ConnectionIdLimitError);
    }
    self.seen.insert(seq);
    self
      .theirs
      .insert(seq, (id, Some(token), ModelPeerState::Unused));
    Ok(())
  }

  fn theirs(&self, number: u64) -> Option<ConnectionId> {
    self.theirs.get(&number).map(|&(c, _, _)| c)
  }

  fn token(&self, number: u64) -> Option<ResetToken> {
    self.theirs.get(&number).and_then(|&(c, t, st)| {
      if st != ModelPeerState::Unused && !c.is_empty() {
        t
      } else {
        None
      }
    })
  }

  fn take(&mut self) -> Option<u64> {
    if self.peer_empty {
      return Some(0);
    }
    let n = self
      .theirs
      .iter()
      .find(|&(_, &(_, _, st))| st == ModelPeerState::Unused)
      .map(|(&n, _)| n)?;
    if let Some(entry) = self.theirs.get_mut(&n) {
      entry.2 = ModelPeerState::InUse;
    }
    Some(n)
  }

  fn asked_back(&self, number: u64) -> bool {
    matches!(
      self.theirs.get(&number),
      Some(&(_, _, ModelPeerState::AskedBack))
    )
  }

  fn release(&mut self, number: u64) -> Result<(), TransportError> {
    if self.peer_empty && number == 0 {
      return Ok(());
    }
    let Some(&(_, _, st)) = self.theirs.get(&number) else {
      return Ok(());
    };
    if st == ModelPeerState::Unused {
      return Ok(());
    }
    if !self.retires.contains_key(&number) && self.retires.len() >= RETIRED_MOST {
      return Err(TransportError::ConnectionIdLimitError);
    }
    self.retires.entry(number).or_insert(ModelRetireState::Owed);
    self.theirs.remove(&number);
    Ok(())
  }

  fn owed(&self) -> Option<(IdFrame, Frame<'static>)> {
    if let Some(&n) = self
      .retires
      .iter()
      .find(|&(_, &st)| st == ModelRetireState::Owed)
      .map(|(n, _)| n)
    {
      let f = crate::frame::RetireConnectionIdFrame::new(n).ok()?;
      return Some((IdFrame::Retire(n), Frame::RetireConnectionId(f)));
    }
    if let Some((&n, &(c, t, _))) = self
      .ours
      .iter()
      .find(|&(_, &(_, _, st))| matches!(st, ModelOurState::New | ModelOurState::Lost))
    {
      let f = NewConnectionIdFrame::new(n, 0, c, *t.octets()).ok()?;
      return Some((IdFrame::New(n), Frame::NewConnectionId(f)));
    }
    None
  }

  fn sent(&mut self, what: IdFrame) {
    match what {
      IdFrame::Retire(n) => {
        if self.retires.get(&n) == Some(&ModelRetireState::Owed) {
          self.retires.insert(n, ModelRetireState::Sent);
        }
      }
      IdFrame::New(n) => {
        if let Some(entry) = self.ours.get_mut(&n)
          && matches!(entry.2, ModelOurState::New | ModelOurState::Lost)
        {
          entry.2 = ModelOurState::Sent;
        }
      }
    }
  }

  fn settled(&mut self, what: IdFrame, fate: Fate) {
    match what {
      IdFrame::Retire(n) => {
        if let Some(&st) = self.retires.get(&n) {
          match fate {
            Fate::Acked => {
              self.retires.remove(&n);
            }
            Fate::Lost => {
              if st == ModelRetireState::Sent {
                self.retires.insert(n, ModelRetireState::Owed);
              }
            }
          }
        }
      }
      IdFrame::New(n) => {
        if let Some(entry) = self.ours.get_mut(&n) {
          match fate {
            Fate::Acked => entry.2 = ModelOurState::Acked,
            Fate::Lost => {
              if entry.2 == ModelOurState::Sent {
                entry.2 = ModelOurState::Lost;
              }
            }
          }
        }
      }
    }
  }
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
fn second_model_matches_10000_seeds_200_steps() {
  let seeds = if cfg!(miri) { 32 } else { 10_000 };
  let steps = if cfg!(miri) { 60 } else { 200 };

  for seed in 0..seeds {
    let mut rng = Rng::new(
      (seed as u64)
        .wrapping_add(1)
        .wrapping_mul(0x517c_c1b7_2722_0a95),
    );
    let peer_empty = (rng.next() % 10) == 0;
    let our0 = cid(1);
    let their0 = if peer_empty {
      ConnectionId::EMPTY
    } else {
      cid(1_000)
    };
    let mut real = Ids::new(our0, their0);
    let mut model = SecondModel::new(our0, their0);
    if (rng.next() % 2) == 0 {
      let t = tok(90_000 + (rng.next() % 5));
      real.set_first_token(t);
      model.set_first_token(t);
    }
    let mut known_our_cids: Vec<ConnectionId> = std::vec![our0];
    let mut known_our_tokens: Vec<ResetToken> = Vec::new();
    let mut known_peer_nums: Vec<u64> = std::vec![0];
    let mut sent_frames: Vec<IdFrame> = Vec::new();
    let mut next_cid_tag = 2u64;
    let mut max_peer_seq = 0u64;
    let mut peer_allows_called = false;

    check_ok(&real);

    for _step in 0..steps {
      let op = rng.next() % 14;
      match op {
        0 => {
          if !peer_allows_called {
            let lim = (rng.next() % 5) + 1;
            real.peer_allows(lim);
            model.peer_allows(lim);
            peer_allows_called = true;
          }
        }
        1 => {
          let use_dup = (rng.next() % 6) == 0;
          let c = if use_dup {
            known_our_cids[(rng.next() as usize) % known_our_cids.len()]
          } else {
            next_cid_tag += 1;
            cid(next_cid_tag)
          };
          let t = if !known_our_tokens.is_empty() && (rng.next() % 6) == 0 {
            known_our_tokens[(rng.next() as usize) % known_our_tokens.len()]
          } else {
            tok(next_cid_tag + 50_000)
          };
          let r = real.bring(c, t);
          let m = model.bring(c, t);
          assert_eq!(r, m, "seed={seed} bring");
          if r {
            known_our_cids.push(c);
            known_our_tokens.push(t);
          }
        }
        2 => {
          assert_eq!(
            real.take_retired(),
            model.take_retired(),
            "seed={seed} take_retired"
          );
        }
        3 => {
          let num = rng.next() % (model.next_our + 2);
          let to = known_our_cids[(rng.next() as usize) % known_our_cids.len()];
          assert_eq!(
            real.retired_by_peer(num, &to),
            model.retired_by_peer(num, &to),
            "seed={seed} retired_by_peer"
          );
        }
        4 => {
          let c = known_our_cids[(rng.next() as usize) % known_our_cids.len()];
          assert_eq!(real.number_of_ours(&c), model.number_of_ours(&c));
        }
        5 => {
          assert_eq!(real.wanted(), model.wanted());
        }
        6 => {
          let c = cid(2_000 + (rng.next() % 4));
          let t = tok(2_000 + (rng.next() % 4));
          assert_eq!(real.add_preferred(c, t), model.add_preferred(c, t));
          if model.theirs(1).is_some() && !known_peer_nums.contains(&1) {
            known_peer_nums.push(1);
          }
        }
        7 | 8 => {
          let base = model.lowest_unseen();
          let seq = match rng.next() % 5 {
            0 => base,
            1 => base + (rng.next() % 5),
            2 => max_peer_seq.saturating_sub(rng.next() % 4),
            3 => base + (rng.next() % 70),
            _ => max_peer_seq + 1,
          };
          let rpt = if seq == 0 {
            0
          } else {
            let lo = model.retire_below.min(seq);
            match rng.next() % 4 {
              0 => lo,
              1 => seq,
              2 => seq.saturating_sub(rng.next() % 4),
              _ => rng.next() % (seq + 1),
            }
          };
          // Occasionally reuse an existing CID or token to test conflict and duplicate paths.
          let (c, t) = if (rng.next() % 5) == 0
            && let Some(&(ec, Some(et), _)) = model.theirs.get(&seq)
          {
            match rng.next() % 3 {
              0 => (ec, et),
              1 => (cid(80_000 + rng.next() % 100), et),
              _ => (ec, tok(80_000 + rng.next() % 100)),
            }
          } else if (rng.next() % 8) == 0 {
            (cid(1_000 + (seq % 12)), tok(1_000 + (seq % 12)))
          } else {
            (cid(10_000 + seq), tok(10_000 + seq))
          };
          let frame = ncid(seq, rpt, c, t);
          let r = real.from_peer(&frame);
          let m = model.from_peer(&frame);
          assert_eq!(r, m, "seed={seed} from_peer seq={seq} rpt={rpt}");
          if r.is_ok() {
            max_peer_seq = max_peer_seq.max(seq);
            if !known_peer_nums.contains(&seq) {
              known_peer_nums.push(seq);
            }
          }
        }
        9 => {
          let r = real.take();
          let m = model.take();
          assert_eq!(r, m, "seed={seed} take");
        }
        10 => {
          let num = known_peer_nums[(rng.next() as usize) % known_peer_nums.len()];
          assert_eq!(real.release(num), model.release(num), "seed={seed} release");
        }
        11 => {
          let r = real.owed();
          let m = model.owed();
          assert_eq!(r, m, "seed={seed} owed");
          if let Some((what, _)) = r {
            real.sent(what);
            model.sent(what);
            sent_frames.push(what);
          }
        }
        12 => {
          if !sent_frames.is_empty() {
            let idx = (rng.next() as usize) % sent_frames.len();
            let what = sent_frames.swap_remove(idx);
            let fate = if (rng.next() & 1) == 0 {
              Fate::Acked
            } else {
              Fate::Lost
            };
            real.settled(what, fate);
            model.settled(what, fate);
          }
        }
        _ => {
          assert_eq!(real.wanted(), model.wanted(), "seed={seed} wanted");
          assert_eq!(real.owed(), model.owed(), "seed={seed} owed query");
          for &num in known_peer_nums.iter().rev().take(8) {
            assert_eq!(
              real.theirs(num),
              model.theirs(num),
              "seed={seed} theirs({num})"
            );
            assert_eq!(
              real.token(num),
              model.token(num),
              "seed={seed} token({num})"
            );
            assert_eq!(
              real.asked_back(num),
              model.asked_back(num),
              "seed={seed} asked_back({num})"
            );
          }
        }
      }

      check_ok(&real);
      assert_eq!(real.wanted(), model.wanted(), "seed={seed} post wanted");
    }
  }
}
