use std::{collections::VecDeque, vec::Vec};

use proptest::prelude::*;

use super::*;

#[test]
fn a_ring_stops_at_its_bound() {
  let mut ring = Ring::new_in(3, Global);
  assert!(!ring.push_back(0), "nobody has asked");
  assert!(ring.has_places(3));
  assert!(!ring.has_places(4));
  for item in 1..=3 {
    assert!(ring.push_back(item));
  }
  assert!(!ring.has_places(1));
  assert!(ring.has_places(0));
  assert!(!ring.push_back(4));
  assert!(!ring.insert(0, 4));
  assert_eq!(ring.pop_front(), Some(1));
  assert!(ring.has_places(1));
  assert!(ring.insert(0, 5));
  let all: Vec<i32> = core::iter::from_fn(|| ring.pop_front()).collect();
  assert_eq!(all, [5, 2, 3]);
  assert!(ring.is_empty());

  let mut none = Ring::<u8>::new_in(0, Global);
  assert!(none.has_places(0));
  assert!(!none.has_places(1));
  assert_eq!(none.pop_front(), None);
}

#[test]
fn a_full_wrapped_ring_does_not_rotate_when_asked() {
  let mut ring = Ring::new_in(8, Global);
  assert!(ring.take_all().is_ok());
  for item in 0..8u32 {
    assert!(ring.push_back(item));
  }
  for expected in 0..3u32 {
    assert_eq!(ring.pop_front(), Some(expected));
  }
  assert_eq!(ring.head, 3);
  for item in 8..11u32 {
    assert!(ring.push_back(item));
  }
  assert_eq!(ring.len(), 8);
  assert_eq!(ring.head, 3);

  assert!(!ring.has_places(1));
  assert_eq!(ring.head, 3, "full ring must not rotate when refused");
  for i in 0..8u32 {
    assert_eq!(ring.get(i as usize), Some(&(i + 3)));
  }

  // pop_back unwinds wrapped tail items cleanly and resets head when empty.
  for expected in (3..11u32).rev() {
    assert_eq!(ring.pop_back(), Some(expected));
  }
  assert_eq!(ring.pop_back(), None);
  assert!(ring.is_empty());
  assert_eq!(ring.head, 0);

  // Pre-reserved ring keeps backing storage across release(); lazy ring frees it.
  ring.release();
  assert_eq!(ring.capacity(), 8);

  let mut lazy = Ring::new_in(8, Global);
  assert!(lazy.has_places(4));
  assert!(lazy.push_back(42u32));
  assert!(lazy.capacity() >= 4);
  lazy.release();
  assert_eq!(lazy.len(), 0);
  assert_eq!(lazy.capacity(), 0);
  assert!(lazy.has_places(1));
  assert!(lazy.push_back(7));
  assert_eq!(lazy.pop_front(), Some(7));
}

#[derive(Debug, Clone)]
enum Step {
  Push,
  Insert(prop::sample::Index),
  Pop,
  Change(prop::sample::Index),
  Ask(usize),
  TakeAll,
}

proptest! {
  #![proptest_config(ProptestConfig {
    cases: if cfg!(miri) { 8 } else { 256 },
    failure_persistence: None,
    ..ProptestConfig::default()
  })]

  #[test]
  fn a_ring_does_what_a_deque_does(
    most in 0usize..=20,
    steps in prop::collection::vec(
      prop_oneof![
        5 => Just(Step::Push),
        3 => any::<prop::sample::Index>().prop_map(Step::Insert),
        5 => Just(Step::Pop),
        1 => any::<prop::sample::Index>().prop_map(Step::Change),
        1 => (0usize..=24).prop_map(Step::Ask),
        1 => Just(Step::TakeAll),
      ],
      1..=100,
    ),
  ) {
    let mut ring = Ring::new_in(most, Global);
    let mut deque = VecDeque::new();
    for (number, step) in (0u32..).zip(steps) {
      match step {
        Step::Push => {
          let has_place = ring.has_places(1);
          prop_assert_eq!(has_place, deque.len() < most);
          prop_assert_eq!(ring.push_back(number), has_place);
          if has_place {
            deque.push_back(number);
          }
        }
        Step::Insert(at) => {
          let at = at.index(deque.len() + 1);
          let has_place = ring.has_places(1);
          prop_assert_eq!(ring.insert(at, number), has_place);
          if has_place {
            deque.insert(at, number);
          }
        }
        Step::Pop => prop_assert_eq!(ring.pop_front(), deque.pop_front()),
        Step::Change(at) => {
          let at = at.index(deque.len() + 1);
          prop_assert_eq!(ring.get_mut(at).map(|item| *item = number), deque.get_mut(at).map(|item| *item = number));
        }
        Step::TakeAll => {
          prop_assert_eq!(ring.take_all(), Ok(()));
          prop_assert_eq!(ring.items.len(), most);
        }
        Step::Ask(more) => prop_assert_eq!(ring.has_places(more), deque.len() + more <= most),
      }
      prop_assert_eq!(ring.len(), deque.len());
      prop_assert_eq!(ring.is_empty(), deque.is_empty());
      for at in 0..=deque.len() {
        prop_assert_eq!(ring.get(at), deque.get(at));
      }
      prop_assert!(ring.items.len() <= most);
    }
  }
}
