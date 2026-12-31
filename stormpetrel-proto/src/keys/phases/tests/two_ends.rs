//! Two ends that change their keys over a line that loses, doubles, delays and damages packets,
//! with probe timeouts that differ by a factor of nine and an engine that is late with its keys.
//!
//! Beside each end runs a second model, which knows the generation of every packet from whoever
//! has sealed it, and nothing of phases, numbers and tags. After each step the two agree: on what
//! opens, on the generation, on when we change and on when the old keys go. No honest end is ever
//! told that it has broken a rule.

use std::{
  collections::{BTreeMap, BTreeSet},
  vec::Vec,
};

use super::*;
use crate::keys::testing::Rng;

/// What the model knows about one end.
struct Model {
  generation: u64,
  /// The old key is there, and until when.
  old: Option<Option<Time>>,
  has_next: bool,
  is_used_by_peer: bool,
  is_wanted: bool,
  sealed: u64,
  first: Option<u64>,
  free_from: Option<Time>,
}

impl Model {
  /// Only the peer's change says at once when the old key goes.
  fn change(&mut self, old: Option<Time>) {
    *self = Self {
      generation: self.generation + 1,
      old: Some(old),
      has_next: false,
      is_used_by_peer: old.is_some(),
      is_wanted: false,
      sealed: 0,
      first: None,
      free_from: None,
    };
  }

  fn expire(&mut self, now: Time) {
    if self.old.flatten().is_some_and(|until| now >= until) {
      self.old = None;
    }
  }
}

struct Side {
  end: End,
  model: Model,
  pto: Duration,
  limit: u64,
  first_change: u64,
  /// It is not one of ours, and makes its first change as soon as the handshake is confirmed,
  /// without an acknowledgement (RFC 9001 §6.1).
  is_hasty: bool,
  /// How long the engine takes to bring a key, and when it does.
  delay: Duration,
  brings_at: Option<Time>,
  /// The numbers that have come, and the largest one of ours that the peer has acknowledged.
  come: BTreeSet<u64>,
  acked: Option<u64>,
}

/// What the sender knows about a packet.
#[derive(Clone)]
struct Truth {
  generation: u64,
  number: u64,
  /// The largest number that it acknowledges.
  acks: Option<u64>,
}

#[derive(Clone)]
struct Flight {
  to: usize,
  at: usize,
  packet: Vec<u8>,
  /// `None`: nobody has sealed it like that.
  truth: Option<Truth>,
}

/// How often each thing has happened that a run is there for.
#[derive(Default)]
struct Seen {
  changes: u64,
  old: u64,
  next: u64,
  too_old: u64,
  not_there_yet: u64,
  forged: u64,
  used_up: u64,
  #[cfg(feature = "simulation")]
  marks: u128,
}

fn run(seed: u64, steps: u64, seen: &mut Seen) {
  let mut rng = Rng::new(seed);
  let millis = |n| Duration::from_millis(n);
  let limit = rng.pick(&[24, 64, 1 << 23]);
  let plain = Plain::new(0).with_limits(KeyLimits::new(limit, u64::MAX));
  let mut sides = [EndpointRole::Client, EndpointRole::Server].map(|side| {
    let first_change = rng.pick(&[10, 40, NEVER]);
    let mut end = End::new(plain, side, first_change);
    // A server's handshake is confirmed when it is complete, a client hears of it later.
    end.is_confirmed = side.is_server();
    Side {
      end,
      model: Model {
        generation: 0,
        old: None,
        has_next: true,
        is_used_by_peer: false,
        is_wanted: false,
        sealed: 0,
        first: None,
        free_from: None,
      },
      pto: millis(rng.pick(&[20, 60, 180])),
      limit,
      first_change,
      is_hasty: rng.per_mille(300),
      delay: millis(rng.pick(&[0, 0, 5, 40, 300])),
      brings_at: None,
      come: BTreeSet::new(),
      acked: None,
    }
  });
  let loss = rng.pick(&[0, 20, 200]);
  let spread = rng.pick(&[5, 20, 40]);
  let gap = rng.pick(&[1, 3, 10]);
  let wishes = rng.pick(&[0, 10, 100, 500]);
  let mut now = 0;
  let mut line: BTreeMap<(Time, u64), Flight> = BTreeMap::new();
  let mut order = 0;

  for step in 0..steps {
    now += rng.below(gap + 1);
    if step == steps / 10 {
      sides[0].end.is_confirmed = true;
    }
    let from = rng.below(2) as usize;
    let sent = send(&mut sides[from], ms(now), rng.per_mille(wishes), seen);
    #[cfg(feature = "simulation")]
    {
      seen.marks |= sides[from].end.keys.take_marks();
    }
    let Some((sealed, truth)) = sent else {
      // Nothing more can be sealed, and the connection would end here.
      return;
    };
    let mut flight = Flight {
      to: 1 - from,
      at: sealed.at,
      packet: sealed.packet,
      truth: Some(truth),
    };
    let mut put = |flight: &Flight, after: u64| {
      order += 1;
      line.insert((ms(now + 10 + after), order), flight.clone());
    };
    if !rng.per_mille(loss) {
      put(&flight, rng.below(spread + 1));
    }
    if rng.per_mille(50) {
      put(&flight, rng.below(spread + 1));
    }
    if rng.per_mille(100) {
      // Somebody on the way damages it, makes one up, or sends it back.
      flight.truth = None;
      match rng.below(4) {
        0 => flight.to = from,
        1 => {
          let len = rng.below(60) as usize;
          flight.packet = rng.octets(len);
        }
        2 => {
          let len = flight.packet.len();
          flight.packet.truncate(len - 1);
        }
        _ => {
          let octet = rng.below(flight.packet.len() as u64) as usize;
          flight.packet[octet] ^= 1 << rng.below(8);
        }
      }
      put(&flight, rng.below(spread + 1));
    }

    while let Some(((at, _), _)) = line.first_key_value()
      && *at <= ms(now)
    {
      let ((at, _), flight) = line.pop_first().unwrap();
      let to = flight.to;
      receive(&mut sides[to], at, flight, seen);
      agree(&sides[to]);
      #[cfg(feature = "simulation")]
      {
        seen.marks |= sides[to].end.keys.take_marks();
      }
    }
    agree(&sides[from]);
  }
}

/// It is `now` on this side: old keys go, and the engine brings a key when it gets to it.
fn wait(side: &mut Side, now: Time) {
  side.model.expire(now);
  if !side.model.has_next && side.brings_at.is_none() {
    side.brings_at = Some(now.saturating_add(side.delay));
  }
  if side.brings_at.is_some_and(|at| now >= at) {
    side.brings_at = None;
    assert!(side.end.keys.take_next_owed());
    assert!(side.end.keys.bring_next(side.end.coming));
    side.end.coming = side.end.coming.next_generation();
    side.model.has_next = true;
  }
}

fn send(side: &mut Side, now: Time, is_wish: bool, seen: &mut Seen) -> Option<(Sealed, Truth)> {
  wait(side, now);
  // A driver looks at the clock before it sends. Before it hands a datagram over it need not.
  side.end.keys.handle_deadline(now);
  let model = &mut side.model;
  if is_wish {
    side.end.keys.want_change();
    model.is_wanted = true;
  }
  let is_used_up = model.sealed >= side.limit - (side.limit / 16).min(16);
  let is_wanted = model.is_wanted
    || model.sealed >= side.limit / 2
    || (model.generation == 0 && model.sealed >= side.first_change);
  let may = side.end.is_confirmed
    && model.has_next
    && model
      .free_from
      .is_some_and(|from| now >= from || is_used_up);
  if is_wanted && may {
    model.change(None);
    seen.changes += 1;
  } else if is_used_up {
    seen.used_up += 1;
    let over = Some(TransportError::AeadLimitReached);
    assert_eq!(side.end.try_seal(now, Purpose::Traffic).err(), over);
    return None;
  }

  let number = side.end.number;
  let Unsealed {
    written,
    mut packet,
  } = unsealed(
    PacketType::OneRtt,
    packet_number::encode(number, side.acked).unwrap(),
    0,
    &number.to_be_bytes(),
  );
  side
    .end
    .keys
    .seal(
      now,
      side.end.is_confirmed,
      Purpose::Traffic,
      number,
      &written,
      &mut packet,
    )
    .unwrap();
  side.end.number += 1;
  model.sealed += 1;
  model.first = model.first.or(Some(number));
  if side.is_hasty && model.generation == 0 && model.free_from.is_none() {
    side.end.keys.free_from = Some(now);
    model.free_from = Some(now);
  }
  Some((
    Sealed {
      number,
      at: written.pn_offset(),
      packet,
    },
    Truth {
      generation: model.generation,
      number,
      acks: side.come.last().copied(),
    },
  ))
}

fn receive(side: &mut Side, now: Time, flight: Flight, seen: &mut Seen) {
  wait(side, now);
  let largest = side.come.last().copied();
  let mut packet = flight.packet;
  let before = state(&side.end.keys);
  let keys = &mut side.end.keys;
  let opened = keys.open(now, side.pto, flight.at, largest, &mut packet);
  let Some(truth) = flight.truth else {
    seen.forged += 1;
    assert!(
      matches!(opened, Err(Unopened::Refused | Unopened::TooShort)),
      "{opened:?}"
    );
    // The old keys may have gone by the clock.
    let mut after = state(&side.end.keys);
    if side.model.old.is_none() {
      after.1[1] = before.1[1];
      after.3 = before.3;
    }
    assert_eq!(after, before);
    return;
  };

  let model = &mut side.model;
  let until = now.saturating_add(side.pto * 3);
  let is_there = match truth.generation {
    g if g == model.generation => {
      if !model.is_used_by_peer {
        model.is_used_by_peer = true;
        if let Some(old) = &mut model.old {
          *old = Some(until);
        }
      }
      true
    }
    g if g == model.generation + 1 && model.has_next => {
      model.change(Some(until));
      seen.next += 1;
      true
    }
    g if g == model.generation + 1 => {
      seen.not_there_yet += 1;
      false
    }
    g if g + 1 == model.generation && model.old.is_some() => {
      seen.old += 1;
      true
    }
    g => {
      assert!(g < model.generation, "the peer is two changes ahead");
      seen.too_old += 1;
      false
    }
  };
  if !is_there {
    assert_eq!(opened, Err(Unopened::Refused));
    return;
  }
  let opened = opened.unwrap();
  assert_eq!(
    (opened.number(), opened.generation()),
    (truth.number, truth.generation)
  );
  assert_eq!(packet[opened.payload()], truth.number.to_be_bytes());
  if !side.come.insert(truth.number) {
    return;
  }

  if let Some(acks) = truth.acks {
    side
      .end
      .keys
      .acked(now, side.pto, acks, opened.generation())
      .unwrap();
    side.acked = side.acked.max(Some(acks));
    if model.first.is_some_and(|first| acks >= first) && model.free_from.is_none() {
      model.free_from = Some(if model.generation == 0 { now } else { until });
    }
  }
}

fn agree(side: &Side) {
  let (keys, model) = (&side.end.keys, &side.model);
  assert_eq!(keys.generation(), model.generation);
  assert_eq!(keys.next.is_some(), model.has_next);
  assert_eq!(keys.old.as_ref().map(|(_, until)| *until), model.old);
  assert_eq!(keys.free_from, model.free_from);
  assert_eq!(
    (keys.now.sealed(), keys.now.first()),
    (model.sealed, model.first)
  );
  #[cfg(feature = "simulation")]
  keys.check().unwrap();
}

#[test]
fn two_ends_always_find_the_right_key() {
  let (seeds, steps) = if cfg!(miri) { (12, 120) } else { (3_000, 600) };
  let mut seen = Seen::default();
  for seed in 0..seeds {
    run(seed, steps, &mut seen);
  }
  if cfg!(miri) {
    return;
  }
  // A test in which nothing happens would find nothing.
  let counts = [
    seen.changes,
    seen.old,
    seen.next,
    seen.too_old,
    seen.not_there_yet,
    seen.forged,
    seen.used_up,
  ];
  assert!(counts.iter().all(|count| *count >= 100), "{counts:?}");
  #[cfg(feature = "simulation")]
  for (bit, name) in crate::simulation::MARKS.iter().enumerate() {
    let is_ours = name.starts_with("keys.") && *name != "keys.too_many_failed";
    assert!(!is_ours || seen.marks & (1 << bit) != 0, "{name}");
  }
}
