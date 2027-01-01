use core::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6};
use std::{
  alloc::{Allocator, Global},
  collections::HashMap,
  vec::Vec,
};

use super::{Added, IDS_EACH, TOKENS_EACH, Table, WHAT_FREE, WHAT_ID, home_slot, next_slot};
use crate::{
  block::Reserved,
  cid::ConnectionId,
  connection::canonical_ip,
  endpoint::Handle,
  error::NoMemory,
  keys::ResetToken,
};

#[cfg(feature = "simulation")]
use crate::simulation::{
  MARK_TABLE_BACKWARD_SHIFT_MOVED, MARK_TABLE_FIRST_REPLACED, MARK_TABLE_FULL_OPEN_REJECTED,
  MARK_TABLE_PROBE_COLLISION_STEP, MARK_TABLE_STALE_HANDLE_REJECTED, MARKS,
};

fn probe_len_id<A: Allocator>(t: &Table<A>, id: &[u8]) -> usize {
  let len = t.slots.len();
  if len == 0 {
    return 0;
  }
  let hash = t.hash_id(id);
  let slots = t.slots.as_slice();
  let places = t.places.as_slice();
  let mut cur = home_slot(hash, len);
  let mut steps = 0usize;
  for _ in 0..len {
    steps = steps.saturating_add(1);
    let Some(slot) = slots.get(cur) else {
      break;
    };
    if slot.what == WHAT_FREE {
      break;
    }
    if slot.what == WHAT_ID
      && slot.hash == hash
      && let Some(place) = places.get(slot.place as usize)
      && place.is_live()
      && place.matches_id(id)
    {
      break;
    }
    cur = next_slot(cur, len);
  }
  steps
}

fn cid(bytes: &[u8]) -> ConnectionId {
  ConnectionId::from_slice(bytes).unwrap()
}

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

#[cfg(feature = "simulation")]
fn check_ok<A: Allocator>(table: &Table<A>) {
  assert_eq!(table.check(), Ok(()));
}

#[cfg(not(feature = "simulation"))]
fn check_ok<A: Allocator>(_table: &Table<A>) {}

// ── Allocation budget, OOM, and zero post-new_in allocation ──────────────────

#[test]
fn memory_budget_upfront_only_and_overflow_refusal() {
  let most = 32u32;
  let budget = Table::<Global>::memory(most, Reserved::NOTHING);
  assert_eq!(budget.pieces(), 2);
  assert!(budget.octets() <= (most as usize) * 392);

  let mut table = Table::new_in(most, [0x11; 16], Global).expect("table allocates");
  // Upfront Blocks took their entire bound in new_in and cannot grow further.
  assert_eq!(table.slots.len(), table.slots.most());
  assert_eq!(table.places.len(), table.places.most());

  for i in 0..most {
    let h = table.open().unwrap();
    let b = i.to_le_bytes();
    assert_eq!(table.add_id(h, &cid(&[b[0], b[1], b[2], b[3], 1])), Added::Yes);
    assert_eq!(
      table.set_first(h, v4((i % 250) as u8, 5000 + i as u16), &cid(&[b[0], 9, 8, 7, 6, 5, 4, 3])),
      Added::Yes
    );
    table.set_tokens(h, [Some(ResetToken::new([i as u8; 16])), None, None]);
    table.set_note(h, i);
    assert_eq!(table.note(h), Some(i));
    assert!(table.close(h));
  }
  assert_eq!(table.slots.len(), (most as usize) * 14);
  assert_eq!(table.places.len(), most as usize);
  check_ok(&table);

  // Overflowing capacity returns Err(NoMemory) cleanly.
  assert!(matches!(Table::new_in(u32::MAX, [0; 16], Global), Err(NoMemory)));

  // Capacity 0 works without allocating or panicking.
  let mut empty = Table::new_in(0, [0; 16], Global).unwrap();
  assert_eq!(empty.open(), None);
  assert_eq!(empty.find_id(b"abcd"), None);
  assert_eq!(empty.find_first(v4(1, 443), b"abcdefgh"), None);
  assert_eq!(empty.find_token(&ResetToken::new([0; 16])), None);
  assert_eq!(empty.live(), 0);
  check_ok(&empty);
}

// ── Core operations and routing rules ────────────────────────────────────────

#[test]
fn row_ids_unique_full_remove_and_stale_handle() {
  let mut t = Table::new_in(4, [0x22; 16], Global).unwrap();
  let h1 = t.open().unwrap();
  let h2 = t.open().unwrap();
  assert_eq!(t.live(), 2);

  // 4..=20-byte IDs and 0-byte IDs all work.
  let id4 = cid(&[1, 2, 3, 4]);
  let id8 = cid(&[1, 2, 3, 4, 5, 6, 7, 8]);
  let id20 = cid(&[0xaa; 20]);
  let id_extra = cid(&[9, 9, 9, 9]);

  assert_eq!(t.add_id(h1, &id4), Added::Yes);
  assert_eq!(t.add_id(h1, &id4), Added::Taken);
  assert_eq!(t.add_id(h2, &id4), Added::Taken);
  assert_eq!(t.add_id(h1, &id8), Added::Yes);
  assert_eq!(t.add_id(h1, &id20), Added::Yes);
  assert_eq!(t.add_id(h1, &id_extra), Added::Full);

  assert_eq!(t.find_id(id4.as_bytes()), Some(h1));
  assert_eq!(t.find_id(id8.as_bytes()), Some(h1));
  assert_eq!(t.find_id(id20.as_bytes()), Some(h1));

  // h2 cannot remove h1's ID.
  assert!(!t.remove_id(h2, &id4));
  assert_eq!(t.find_id(id4.as_bytes()), Some(h1));

  // h1 removes id4 -> h2 can now claim id4; h1 can claim id_extra.
  assert!(t.remove_id(h1, &id4));
  assert!(!t.remove_id(h1, &id4));
  assert_eq!(t.find_id(id4.as_bytes()), None);
  assert_eq!(t.add_id(h2, &id4), Added::Yes);
  assert_eq!(t.add_id(h1, &id_extra), Added::Yes);
  assert_eq!(t.find_id(id4.as_bytes()), Some(h2));

  // Closing h1 drops all of h1's IDs without disturbing h2's IDs.
  assert!(t.close(h1));
  assert!(!t.close(h1));
  assert_eq!(t.find_id(id8.as_bytes()), None);
  assert_eq!(t.find_id(id20.as_bytes()), None);
  assert_eq!(t.find_id(id_extra.as_bytes()), None);
  assert_eq!(t.find_id(id4.as_bytes()), Some(h2));

  // Reusing h1's place bumps generation; old h1 cannot evict new h3's ID.
  let h3 = t.open().unwrap();
  assert_eq!(h3.place(), h1.place());
  assert_ne!(h3, h1);
  assert_eq!(t.add_id(h3, &id8), Added::Yes);
  assert!(!t.remove_id(h1, &id8));
  assert_eq!(t.add_id(h1, &cid(&[7, 7, 7, 7])), Added::Gone);
  assert_eq!(t.find_id(id8.as_bytes()), Some(h3));
  check_ok(&t);
}

#[test]
fn row_first_route_lifetime_dedup_and_tokens() {
  let mut t = Table::new_in(4, [0x33; 16], Global).unwrap();
  let h1 = t.open().unwrap();
  let h2 = t.open().unwrap();
  let first_id = cid(&[1, 2, 3, 4, 5, 6, 7, 8]);
  let peer = v4(10, 5000);
  let peer_mapped = v4_mapped(10, 5000, 11, 2);

  assert_eq!(t.set_first(h1, peer, &first_id), Added::Yes);
  // Idempotent on same handle; Taken on other handle.
  assert_eq!(t.set_first(h1, peer_mapped, &first_id), Added::Yes);
  assert_eq!(t.set_first(h2, peer, &first_id), Added::Taken);
  assert_eq!(t.set_first(h2, peer_mapped, &first_id), Added::Taken);
  assert_eq!(t.find_first(peer, first_id.as_bytes()), Some(h1));
  assert_eq!(t.find_first(peer_mapped, first_id.as_bytes()), Some(h1));

  // Tokens: up to 3, duplicates deduped, replaced cleanly, removed on close.
  let tok1 = ResetToken::new([1; 16]);
  let tok2 = ResetToken::new([2; 16]);
  let tok3 = ResetToken::new([3; 16]);
  t.set_tokens(h1, [Some(tok1), Some(tok1), Some(tok2)]);
  assert_eq!(t.find_token(&tok1), Some(h1));
  assert_eq!(t.find_token(&tok2), Some(h1));
  assert_eq!(t.find_token(&tok3), None);

  t.set_tokens(h1, [Some(tok3), None, None]);
  assert_eq!(t.find_token(&tok1), None);
  assert_eq!(t.find_token(&tok2), None);
  assert_eq!(t.find_token(&tok3), Some(h1));

  // Note is per-handle and cleared on reuse.
  assert_eq!(t.note(h1), Some(0));
  t.set_note(h1, 0xdead_beef);
  assert_eq!(t.note(h1), Some(0xdead_beef));

  // Close removes first route and tokens; a new handle can now claim the same first route.
  assert!(t.close(h1));
  assert_eq!(t.note(h1), None);
  assert_eq!(t.find_first(peer, first_id.as_bytes()), None);
  assert_eq!(t.find_token(&tok3), None);
  assert_eq!(t.set_first(h2, peer, &first_id), Added::Yes);
  assert_eq!(t.find_first(peer, first_id.as_bytes()), Some(h2));
  check_ok(&t);
}

#[test]
fn one_hundred_thousand_connections_probe_length_below_64() {
  let count: u32 = if cfg!(miri) { 32 } else { 100_000 };
  let mut t = Table::new_in(count, [0x42; 16], Global).unwrap();
  let mut handles = Vec::with_capacity(count as usize);

  for i in 0..count {
    let h = t.open().unwrap();
    let b = i.to_le_bytes();
    assert_eq!(t.add_id(h, &cid(&[b[0], b[1], b[2], b[3], 1, 0, 0, 0])), Added::Yes);
    assert_eq!(t.add_id(h, &cid(&[b[0], b[1], b[2], b[3], 2, 0, 0, 0])), Added::Yes);
    assert_eq!(t.add_id(h, &cid(&[b[0], b[1], b[2], b[3], 3, 0, 0, 0])), Added::Yes);
    let peer = SocketAddr::new(
      IpAddr::V4(Ipv4Addr::new(10, (i >> 16) as u8, (i >> 8) as u8, i as u8)),
      10_000u16.wrapping_add((i & 0x7fff) as u16),
    );
    assert_eq!(t.set_first(h, peer, &cid(&[b[0], b[1], b[2], b[3], 9, 9, 9, 9])), Added::Yes);
    t.set_tokens(
      h,
      [
        Some(ResetToken::new([b[0], b[1], b[2], b[3], 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])),
        Some(ResetToken::new([b[0], b[1], b[2], b[3], 11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])),
        Some(ResetToken::new([b[0], b[1], b[2], b[3], 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])),
      ],
    );
    handles.push(h);
  }
  assert_eq!(t.live(), count);

  // Churn half the connections out and replace them with fresh entries.
  for i in (0..count).step_by(2) {
    assert!(t.close(handles[i as usize]));
  }
  for i in (0..count).step_by(2) {
    let h = t.open().unwrap();
    let j = i + count;
    let b = j.to_le_bytes();
    assert_eq!(t.add_id(h, &cid(&[b[0], b[1], b[2], b[3], 1, 0, 0, 0])), Added::Yes);
    assert_eq!(t.add_id(h, &cid(&[b[0], b[1], b[2], b[3], 2, 0, 0, 0])), Added::Yes);
    assert_eq!(t.add_id(h, &cid(&[b[0], b[1], b[2], b[3], 3, 0, 0, 0])), Added::Yes);
    let peer = SocketAddr::new(
      IpAddr::V4(Ipv4Addr::new(11, (j >> 16) as u8, (j >> 8) as u8, j as u8)),
      20_000u16.wrapping_add((j & 0x7fff) as u16),
    );
    assert_eq!(t.set_first(h, peer, &cid(&[b[0], b[1], b[2], b[3], 9, 9, 9, 9])), Added::Yes);
    t.set_tokens(
      h,
      [
        Some(ResetToken::new([b[0], b[1], b[2], b[3], 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])),
        Some(ResetToken::new([b[0], b[1], b[2], b[3], 21, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])),
        Some(ResetToken::new([b[0], b[1], b[2], b[3], 22, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])),
      ],
    );
    handles[i as usize] = h;
  }

  let mut max_present = 0usize;
  let mut max_absent = 0usize;
  for i in 0..count {
    let idx = if i % 2 == 0 { i + count } else { i };
    let b = idx.to_le_bytes();
    let present = [b[0], b[1], b[2], b[3], 1, 0, 0, 0];
    assert_eq!(t.find_id(&present), Some(handles[i as usize]));
    max_present = max_present.max(probe_len_id(&t, &present));

    let absent = [b[0], b[1], b[2], b[3], 0xff, 0xee, 0xdd, 0xcc];
    assert_eq!(t.find_id(&absent), None);
    max_absent = max_absent.max(probe_len_id(&t, &absent));
  }
  assert!(max_present < 64, "max_present={max_present}");
  assert!(max_absent < 64, "max_absent={max_absent}");
}

// ── Regression tests for named mistakes ──────────────────────────────────────

#[test]
fn mistake_01_deletion_backward_shifts_displaced_entries() {
  // Deleting an entry must backward-shift displaced entries behind it.
  let mut t = Table::new_in(4, [0x55; 16], Global).unwrap();
  let h = t.open().unwrap();
  let slot_len = 4 * 14;
  // Find two distinct IDs mapping to the exact same home slot.
  let first = [0u8, 0, 0, 0, 1];
  let target_home = home_slot(t.hash_id(&first), slot_len);
  let mut second = [0u8; 5];
  let mut found = false;
  for k in 1u32..10_000 {
    let b = k.to_le_bytes();
    let cand = [b[0], b[1], b[2], b[3], 1];
    if home_slot(t.hash_id(&cand), slot_len) == target_home {
      second = cand;
      found = true;
      break;
    }
  }
  assert!(found, "failed to find colliding home slot");
  let c1 = cid(&first);
  let c2 = cid(&second);
  assert_eq!(t.add_id(h, &c1), Added::Yes);
  assert_eq!(t.add_id(h, &c2), Added::Yes);
  assert!(t.remove_id(h, &c1));
  assert_eq!(t.find_id(&second), Some(h));
  check_ok(&t);
}

#[test]
fn mistake_02_table_stays_at_or_below_half_load() {
  // Table load factor must stay <= 50% (14 slots/conn), keeping probe lengths < 64.
  let count: u32 = if cfg!(miri) { 16 } else { 20_000 };
  let mut t = Table::new_in(count, [0x77; 16], Global).unwrap();
  assert!(t.slots.len() >= (count as usize) * 14);
  for i in 0..count {
    let h = t.open().expect("open failed");
    let b = i.to_le_bytes();
    let _ = t.add_id(h, &cid(&[b[0], b[1], b[2], b[3], 1, 0, 0, 0]));
    let _ = t.add_id(h, &cid(&[b[0], b[1], b[2], b[3], 2, 0, 0, 0]));
    let _ = t.add_id(h, &cid(&[b[0], b[1], b[2], b[3], 3, 0, 0, 0]));
    let peer = SocketAddr::new(
      IpAddr::V4(Ipv4Addr::new(10, (i >> 16) as u8, (i >> 8) as u8, i as u8)),
      5000 + (i & 0x3fff) as u16,
    );
    let _ = t.set_first(h, peer, &cid(&[b[0], b[1], b[2], b[3], 9, 9, 9, 9]));
    t.set_tokens(
      h,
      [
        Some(ResetToken::new([b[0], b[1], b[2], b[3], 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])),
        Some(ResetToken::new([b[0], b[1], b[2], b[3], 11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])),
        Some(ResetToken::new([b[0], b[1], b[2], b[3], 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])),
      ],
    );
  }
  for i in 0..count {
    let b = i.to_le_bytes();
    assert!(probe_len_id(&t, &[b[0], b[1], b[2], b[3], 1, 0, 0, 0]) < 64);
  }
}

#[test]
fn mistake_03_close_bumps_handle_generation() {
  // Closing a handle must raise its generation so stale handles cannot act on reused places.
  let mut t = Table::new_in(2, [0x66; 16], Global).unwrap();
  let h1 = t.open().expect("open 1 failed");
  assert!(t.close(h1));
  let h2 = t.open().expect("open 2 failed");
  assert_ne!(h1, h2);
  assert_eq!(t.add_id(h1, &cid(&[1, 2, 3, 4])), Added::Gone);
  assert_eq!(t.note(h1), None);
  check_ok(&t);
}

#[test]
fn mistake_04_ipv4_and_ipv4_mapped_ipv6_match_identically() {
  // IPv4 and its IPv4-mapped IPv6 form must match identically in set_first / find_first.
  let mut t = Table::new_in(4, [0x88; 16], Global).unwrap();
  let h = t.open().expect("open failed");
  let id = cid(&[1, 2, 3, 4, 5, 6, 7, 8]);
  assert_eq!(t.set_first(h, v4(42, 4433), &id), Added::Yes);
  assert_eq!(t.find_first(v4_mapped(42, 4433, 5, 9), id.as_bytes()), Some(h));
  check_ok(&t);
}

#[test]
fn mistake_05_set_tokens_evicts_old_tokens() {
  // Replacing reset tokens via set_tokens must remove tokens that are no longer active.
  let mut t = Table::new_in(4, [0x99; 16], Global).unwrap();
  let h = t.open().expect("open failed");
  let old_tok = ResetToken::new([0xaa; 16]);
  let new_tok = ResetToken::new([0xbb; 16]);
  t.set_tokens(h, [Some(old_tok), None, None]);
  t.set_tokens(h, [Some(new_tok), None, None]);
  assert_eq!(t.find_token(&old_tok), None);
  assert_eq!(t.find_token(&new_tok), Some(h));
  check_ok(&t);
}

#[test]
fn mistake_06_second_set_first_evicts_previous_entry() {
  // Calling set_first twice on the same handle must remove the previous first entry.
  let mut t = Table::new_in(4, [0xaa; 16], Global).unwrap();
  let h = t.open().expect("open failed");
  let id1 = cid(&[1, 1, 1, 1, 1, 1, 1, 1]);
  let id2 = cid(&[2, 2, 2, 2, 2, 2, 2, 2]);
  assert_eq!(t.set_first(h, v4(1, 5000), &id1), Added::Yes);
  assert_eq!(t.set_first(h, v4(2, 5001), &id2), Added::Yes);
  assert_eq!(t.find_first(v4(1, 5000), id1.as_bytes()), None);
  assert_eq!(t.find_first(v4(2, 5001), id2.as_bytes()), Some(h));
  check_ok(&t);
}

// ── Simulation marks & canonical digest ──────────────────────────────────────

#[cfg(feature = "simulation")]
#[test]
fn all_five_table_marks_are_reachable_and_named() {
  let mut t = Table::new_in(2, [0x55; 16], Global).unwrap();
  let mut seen: u128 = 0;

  let h1 = t.open().unwrap();
  let h2 = t.open().unwrap();
  // 1. full_open_rejected
  assert_eq!(t.open(), None);
  // 4. first_replaced
  assert_eq!(t.set_first(h1, v4(1, 5000), &cid(&[1; 8])), Added::Yes);
  assert_eq!(t.set_first(h1, v4(2, 5001), &cid(&[2; 8])), Added::Yes);

  // 3. backward_shift_moved + 5. probe_collision_step
  let slot_len = 2 * 14;
  let first = [0u8, 0, 0, 0, 1];
  let target = home_slot(t.hash_id(&first), slot_len);
  let mut second = [0u8; 5];
  for k in 1u32..10_000 {
    let b = k.to_le_bytes();
    let cand = [b[0], b[1], b[2], b[3], 1];
    if home_slot(t.hash_id(&cand), slot_len) == target {
      second = cand;
      break;
    }
  }
  assert_eq!(t.add_id(h1, &cid(&first)), Added::Yes);
  assert_eq!(t.add_id(h2, &cid(&second)), Added::Yes);
  assert!(t.remove_id(h1, &cid(&first)));

  // 2. stale_handle_rejected
  assert!(t.close(h1));
  assert!(!t.close(h1));

  seen |= t.marks();
  assert_eq!(t.marks(), 0);

  let all = MARK_TABLE_FULL_OPEN_REJECTED
    | MARK_TABLE_STALE_HANDLE_REJECTED
    | MARK_TABLE_BACKWARD_SHIFT_MOVED
    | MARK_TABLE_FIRST_REPLACED
    | MARK_TABLE_PROBE_COLLISION_STEP;
  assert_eq!(seen & all, all);

  for bit in [
    MARK_TABLE_FULL_OPEN_REJECTED,
    MARK_TABLE_STALE_HANDLE_REJECTED,
    MARK_TABLE_BACKWARD_SHIFT_MOVED,
    MARK_TABLE_FIRST_REPLACED,
    MARK_TABLE_PROBE_COLLISION_STEP,
  ] {
    let idx = bit.trailing_zeros() as usize;
    assert!(MARKS[idx].starts_with("table."), "idx={idx}");
  }
}

#[cfg(feature = "simulation")]
#[test]
fn digest_is_deterministic_and_canonical_across_ipv4_mapping() {
  let mut a = Table::new_in(4, [0x12; 16], Global).unwrap();
  let mut b = Table::new_in(4, [0x12; 16], Global).unwrap();
  let ha = a.open().unwrap();
  let hb = b.open().unwrap();
  let id = cid(&[1, 2, 3, 4, 5, 6, 7, 8]);
  assert_eq!(a.set_first(ha, v4(1, 5000), &id), Added::Yes);
  assert_eq!(b.set_first(hb, v4_mapped(1, 5000, 9, 4), &id), Added::Yes);
  assert_eq!(a.digest(), b.digest());
}

#[cfg(feature = "simulation")]
#[test]
fn digest_distinguishes_shared_token_lookup_winner() {
  let key = [0x34; 16];
  let tok = ResetToken::new([0x5a; 16]);

  let mut t1 = Table::new_in(8, key, Global).unwrap();
  let a1 = t1.open().unwrap();
  let b1 = t1.open().unwrap();
  t1.set_tokens(a1, [Some(tok), None, None]);
  t1.set_tokens(b1, [Some(tok), None, None]);

  let mut t2 = Table::new_in(8, key, Global).unwrap();
  let a2 = t2.open().unwrap();
  let b2 = t2.open().unwrap();
  t2.set_tokens(b2, [Some(tok), None, None]);
  t2.set_tokens(a2, [Some(tok), None, None]);

  assert_eq!(a1, a2);
  assert_eq!(b1, b2);
  assert_eq!(t1.find_token(&tok), Some(a1));
  assert_eq!(t2.find_token(&tok), Some(b2));
  assert_ne!(t1.digest(), t2.digest());

  // After closing A in both tables, both resolve `tok` to B and agree on digest.
  assert!(t1.close(a1));
  assert!(t2.close(a2));
  assert_eq!(t1.find_token(&tok), Some(b1));
  assert_eq!(t2.find_token(&tok), Some(b2));
  assert_eq!(t1.digest(), t2.digest());
}

// ── Independent second model: three HashMaps (10,000 seeds × 200 steps) ──────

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

struct ModelPlace {
  live: bool,
  ids: Vec<ConnectionId>,
  first: Option<([u8; 16], u16, ConnectionId)>,
  tokens: Vec<[u8; 16]>,
  note: u32,
}

struct ReferenceTable {
  most: u32,
  live: u32,
  places: HashMap<Handle, ModelPlace>,
  by_id: HashMap<ConnectionId, Handle>,
  by_first: HashMap<([u8; 16], u16, ConnectionId), Handle>,
  by_token: HashMap<[u8; 16], Handle>,
}

impl ReferenceTable {
  fn new(most: u32) -> Self {
    Self {
      most,
      live: 0,
      places: HashMap::new(),
      by_id: HashMap::new(),
      by_first: HashMap::new(),
      by_token: HashMap::new(),
    }
  }

  fn open(&mut self, real_handle: Option<Handle>) {
    if self.live == self.most {
      assert!(real_handle.is_none());
      return;
    }
    let h = real_handle.expect("model has room so open must succeed");
    assert!(!self.places.contains_key(&h));
    self.places.insert(
      h,
      ModelPlace {
        live: true,
        ids: Vec::new(),
        first: None,
        tokens: Vec::new(),
        note: 0,
      },
    );
    self.live += 1;
  }

  fn close(&mut self, h: Handle) -> bool {
    let Some(p) = self.places.get_mut(&h) else {
      return false;
    };
    if !p.live {
      return false;
    }
    p.live = false;
    for id in p.ids.drain(..) {
      self.by_id.remove(&id);
    }
    if let Some(first) = p.first.take() {
      self.by_first.remove(&first);
    }
    for tok in p.tokens.drain(..) {
      self.by_token.remove(&tok);
    }
    self.live -= 1;
    true
  }

  fn add_id(&mut self, h: Handle, id: &ConnectionId) -> Added {
    if !self.places.get(&h).is_some_and(|p| p.live) {
      return Added::Gone;
    }
    if self.by_id.contains_key(id) {
      return Added::Taken;
    }
    let p = self.places.get_mut(&h).unwrap();
    if p.ids.len() >= IDS_EACH {
      return Added::Full;
    }
    p.ids.push(*id);
    self.by_id.insert(*id, h);
    Added::Yes
  }

  fn remove_id(&mut self, h: Handle, id: &ConnectionId) -> bool {
    let Some(p) = self.places.get_mut(&h) else {
      return false;
    };
    if !p.live {
      return false;
    }
    let Some(pos) = p.ids.iter().position(|x| x == id) else {
      return false;
    };
    p.ids.swap_remove(pos);
    self.by_id.remove(id);
    true
  }

  fn set_first(&mut self, h: Handle, peer: SocketAddr, id: &ConnectionId) -> Added {
    if !self.places.get(&h).is_some_and(|p| p.live) {
      return Added::Gone;
    }
    let key = (canonical_ip(peer.ip()), peer.port(), *id);
    if let Some(&owner) = self.by_first.get(&key) {
      if owner == h {
        return Added::Yes;
      }
      return Added::Taken;
    }
    let p = self.places.get_mut(&h).unwrap();
    if let Some(old) = p.first.take() {
      self.by_first.remove(&old);
    }
    p.first = Some(key);
    self.by_first.insert(key, h);
    Added::Yes
  }

  fn set_tokens(&mut self, h: Handle, tokens: [Option<ResetToken>; TOKENS_EACH]) {
    let Some(p) = self.places.get_mut(&h) else {
      return;
    };
    if !p.live {
      return;
    }
    for old in p.tokens.drain(..) {
      self.by_token.remove(&old);
    }
    for tok in tokens.into_iter().flatten() {
      let raw = *tok.octets();
      if !p.tokens.contains(&raw) {
        p.tokens.push(raw);
        self.by_token.insert(raw, h);
      }
    }
  }

  fn find_id(&self, id: &ConnectionId) -> Option<Handle> {
    self.by_id.get(id).copied()
  }

  fn find_first(&self, peer: SocketAddr, id: &ConnectionId) -> Option<Handle> {
    let key = (canonical_ip(peer.ip()), peer.port(), *id);
    self.by_first.get(&key).copied()
  }

  fn find_token(&self, tok: &ResetToken) -> Option<Handle> {
    self.by_token.get(tok.octets()).copied()
  }

  fn note(&self, h: Handle) -> Option<u32> {
    self.places.get(&h).filter(|p| p.live).map(|p| p.note)
  }

  fn set_note(&mut self, h: Handle, note: u32) {
    if let Some(p) = self.places.get_mut(&h)
      && p.live
    {
      p.note = note;
    }
  }
}

#[test]
fn second_model_three_hashmaps_over_ten_thousand_seeds() {
  let seeds: u64 = if cfg!(miri) { 64 } else { 10_000 };
  let steps: usize = if cfg!(miri) { 40 } else { 200 };

  for seed in 1..=seeds {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x94d0_49bb_1331_11eb);
    let most = (rng.range(8) + 1) as u32;
    let key = seed.to_le_bytes();
    let key16 = [
      key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7], 1, 2, 3, 4, 5, 6, 7, 8,
    ];
    let mut real = Table::new_in(most, key16, Global).unwrap();
    let mut model = ReferenceTable::new(most);
    let mut known_handles: Vec<Handle> = Vec::new();
    let mut next_tok = 1u64;

    for step in 0..steps {
      let id_tag = rng.range(16) as u8;
      let id = cid(&[id_tag, id_tag ^ 0x5a, 3, 4, 5, 6]);
      let peer = if rng.range(2) == 0 {
        v4((rng.range(4) + 1) as u8, 5000 + rng.range(4) as u16)
      } else {
        v4_mapped((rng.range(4) + 1) as u8, 5000 + rng.range(4) as u16, 1, 2)
      };
      let h = if known_handles.is_empty() || rng.range(10) == 0 {
        Handle::new(rng.range(u64::from(most) + 2) as u32, rng.range(4) as u32)
      } else {
        known_handles[rng.range(known_handles.len() as u64) as usize]
      };

      match rng.range(12) {
        0 | 1 => {
          let opened = real.open();
          model.open(opened);
          if let Some(oh) = opened {
            known_handles.push(oh);
          }
        }
        2 => {
          assert_eq!(real.close(h), model.close(h), "seed={seed} step={step}");
        }
        3 | 4 => {
          assert_eq!(real.add_id(h, &id), model.add_id(h, &id), "seed={seed} step={step}");
        }
        5 => {
          assert_eq!(
            real.remove_id(h, &id),
            model.remove_id(h, &id),
            "seed={seed} step={step}"
          );
        }
        6 | 7 => {
          assert_eq!(
            real.set_first(h, peer, &id),
            model.set_first(h, peer, &id),
            "seed={seed} step={step}"
          );
        }
        8 => {
          // Use fresh unique reset tokens so the 3-HashMap model has unique token ownership.
          let n = rng.range(4) as usize;
          let mut arr = [None; TOKENS_EACH];
          for slot in arr.iter_mut().take(n) {
            let mut raw = [0u8; 16];
            raw[..8].copy_from_slice(&next_tok.to_le_bytes());
            raw[8..].copy_from_slice(&seed.to_le_bytes());
            next_tok += 1;
            *slot = Some(ResetToken::new(raw));
          }
          real.set_tokens(h, arr);
          model.set_tokens(h, arr);
        }
        9 => {
          let val = rng.range(10_000) as u32;
          real.set_note(h, val);
          model.set_note(h, val);
        }
        10 => {
          assert_eq!(real.note(h), model.note(h), "seed={seed} step={step}");
        }
        _ => {
          assert_eq!(
            real.find_id(id.as_bytes()),
            model.find_id(&id),
            "seed={seed} step={step}"
          );
          assert_eq!(
            real.find_first(peer, id.as_bytes()),
            model.find_first(peer, &id),
            "seed={seed} step={step}"
          );
        }
      }

      check_ok(&real);
      assert_eq!(real.live(), model.live, "seed={seed} step={step}");

      // Spot-check all live tokens in model are found in real.
      for (&tok_raw, &owner) in &model.by_token {
        assert_eq!(
          real.find_token(&ResetToken::new(tok_raw)),
          Some(owner),
          "seed={seed} step={step}"
        );
      }
    }
  }
}
