use std::vec::Vec;

use super::*;
use crate::{
  keys::{
    plain::{Plain, PlainHeader, PlainPacket},
    protect::seal_packet,
    testing::{Unsealed, ms, unsealed},
  },
  packet::PacketType,
  packet_number,
  transport_params::EndpointRole,
};

mod two_ends;

const PTO: Duration = Duration::from_millis(60);
const NEVER: u64 = u64::MAX;

type Keys = DataKeys<PlainPacket, PlainHeader>;

fn generation(plain: Plain, side: EndpointRole, generation: u64) -> (PlainHeader, PlainPacket) {
  let (headers, packets) = plain.keys(PacketType::OneRtt, side, 9);
  let packets = (0..generation).fold(packets, |packets, _| packets.next_generation());
  (headers, packets)
}

/// Everything in the state that a packet could change. The keys themselves are known by their
/// generation.
type State = (
  [Option<u64>; 6],
  [Option<Time>; 2],
  [bool; 4],
  Option<Option<Time>>,
);

fn state(keys: &Keys) -> State {
  let span = keys.opened;
  (
    [
      Some(keys.generation),
      Some(keys.now.sealed()),
      keys.now.first(),
      keys.opened_before,
      span.map(|span| span.lowest),
      span.map(|span| span.highest),
    ],
    [keys.free_from, keys.deadline()],
    [
      keys.next.is_some(),
      keys.is_wanted,
      keys.is_next_owed,
      keys.phase(),
    ],
    keys.old.as_ref().map(|(_, until)| *until),
  )
}

/// One end, with the numbers that a connection would keep for it.
struct End {
  keys: Keys,
  /// The generation that the engine brings next.
  coming: PlainPacket,
  is_confirmed: bool,
  number: u64,
}

struct Sealed {
  number: u64,
  at: usize,
  packet: Vec<u8>,
}

impl End {
  fn new(plain: Plain, side: EndpointRole, first_change: u64) -> Self {
    let (headers, now) = generation(plain, side, 0);
    let next = now.next_generation();
    Self {
      keys: DataKeys::new(headers, now, next, first_change),
      coming: next.next_generation(),
      is_confirmed: true,
      number: 0,
    }
  }

  fn pair() -> [Self; 2] {
    [EndpointRole::Client, EndpointRole::Server].map(|side| Self::new(Plain::new(0), side, NEVER))
  }

  fn try_seal(&mut self, now: Time, purpose: Purpose) -> Result<Sealed, TransportError> {
    let number = self.number;
    let Unsealed {
      written,
      mut packet,
    } = unsealed(
      PacketType::OneRtt,
      packet_number::encode(number, None).unwrap(),
      0,
      b"frames",
    );
    self.keys.seal(
      now,
      self.is_confirmed,
      purpose,
      number,
      &written,
      &mut packet,
    )?;
    self.number += 1;
    Ok(Sealed {
      number,
      at: written.pn_offset(),
      packet,
    })
  }

  fn seal(&mut self, now: Time) -> Sealed {
    self.try_seal(now, Purpose::Traffic).unwrap()
  }

  fn open(&mut self, now: Time, sealed: &Sealed) -> Result<Opened, Unopened> {
    let largest = sealed.number.checked_sub(1);
    let mut packet = sealed.packet.clone();
    let opened = self.keys.open(now, PTO, sealed.at, largest, &mut packet);
    if let Ok(opened) = &opened {
      assert_eq!(opened.number(), sealed.number);
      assert_eq!(packet[opened.payload()], b"frames"[..]);
    }
    opened
  }

  /// The engine hears that a generation is missing, and brings it.
  fn bring(&mut self) {
    if self.keys.take_next_owed() {
      assert!(self.keys.bring_next(self.coming));
      self.coming = self.coming.next_generation();
    }
  }

  /// Changes its keys, as the caller would have it.
  fn change(&mut self, now: Time) -> Sealed {
    let before = self.keys.generation();
    self.keys.want_change();
    let sealed = self.seal(now);
    assert_eq!(self.keys.generation(), before + 1);
    self.bring();
    sealed
  }
}

/// `a` has changed, `b` has followed, and each has heard of the other.
fn changed_once(now: Time) -> [End; 2] {
  let [mut a, mut b] = End::pair();
  let first = a.seal(now);
  assert_eq!(b.open(now, &first).unwrap().generation(), 0);
  a.keys.acked(now, PTO, first.number, 0).unwrap();
  let second = a.change(now);
  assert_eq!(b.open(now, &second).unwrap().generation(), 1);
  b.bring();
  let answer = b.seal(now);
  assert_eq!(a.open(now, &answer).unwrap().generation(), 1);
  a.keys.acked(now, PTO, second.number, 1).unwrap();
  [a, b]
}

const KEY_UPDATE_ERROR: Unopened = Unopened::Broken(TransportError::KeyUpdateError);

#[test]
fn our_change_waits_for_confirmation_an_acknowledgement_and_the_next_key() {
  let [mut a, _] = End::pair();
  a.is_confirmed = false;
  a.keys.want_change();
  assert_eq!(a.seal(ms(1)).number, 0);
  a.keys.acked(ms(2), PTO, 0, 0).unwrap();
  a.seal(ms(2));
  assert_eq!(a.keys.generation(), 0, "not confirmed");
  a.is_confirmed = true;
  a.seal(ms(2));
  assert_eq!(a.keys.generation(), 1);

  let [mut a, _] = End::pair();
  a.keys.want_change();
  a.seal(ms(1));
  a.seal(ms(1_000_000));
  assert_eq!(a.keys.generation(), 0, "nothing is acknowledged");
  a.keys.acked(ms(1_000_000), PTO, 1, 0).unwrap();
  let next = a.keys.next.take();
  a.seal(ms(1_000_000));
  assert_eq!(a.keys.generation(), 0, "the next key is missing");
  a.keys.next = next;
  // The first change need not wait: there are no older keys that somebody still has.
  a.seal(ms(1_000_000));
  assert_eq!(a.keys.generation(), 1);
}

#[test]
fn a_later_change_waits_three_probe_timeouts_behind_the_acknowledgement() {
  let [mut a, _] = changed_once(ms(100));
  a.keys.want_change();
  // An acknowledgement that comes again does not begin the time anew.
  a.keys.acked(ms(200), PTO, a.number - 1, 1).unwrap();
  a.seal(ms(279));
  assert_eq!(a.keys.generation(), 1);
  a.seal(ms(280));
  assert_eq!(a.keys.generation(), 2);
  assert!(!a.keys.is_wanted, "one wish is one change");
}

#[test]
fn an_acknowledgement_of_older_packets_confirms_nothing() {
  let [mut a, _] = End::pair();
  a.seal(ms(1));
  a.keys.acked(ms(1), PTO, 0, 0).unwrap();
  let first = a.change(ms(1));
  a.keys.acked(ms(2), PTO, first.number - 1, 0).unwrap();
  a.keys.acked(ms(2), PTO, first.number - 1, 1).unwrap();
  assert_eq!(a.keys.free_from, None);
  a.keys.acked(ms(2), PTO, first.number, 1).unwrap();
  assert_eq!(a.keys.free_from, Some(ms(182)));
}

#[test]
fn the_first_change_comes_after_the_number_that_was_drawn() {
  let mut a = End::new(Plain::new(0), EndpointRole::Client, 10);
  for _ in 0..10 {
    a.seal(ms(1));
    a.keys.acked(ms(1), PTO, 0, 0).unwrap();
    assert_eq!(a.keys.generation(), 0);
  }
  a.seal(ms(1));
  assert_eq!(a.keys.generation(), 1);
  a.bring();
  // And no other one by that number.
  a.keys.acked(ms(1), PTO, 10, 1).unwrap();
  for _ in 0..100 {
    a.seal(ms(10_000));
  }
  assert_eq!(a.keys.generation(), 1);
}

#[test]
fn keys_change_when_half_of_their_packets_are_sealed_and_each_key_counts_anew() {
  let plain = Plain::new(0).with_limits(KeyLimits::new(64, 1));
  let mut a = End::new(plain, EndpointRole::Client, NEVER);
  let mut now = 1;
  for generation in 0..5 {
    for sealed in 0..32 {
      let packet = a.seal(ms(now));
      assert_eq!(a.keys.generation(), generation, "{sealed}");
      a.keys
        .acked(ms(now), PTO, packet.number, generation)
        .unwrap();
    }
    now += 180;
    a.bring();
  }
  assert_eq!(a.number, 160);
}

#[test]
fn keys_that_are_used_up_change_without_the_wait() {
  let plain = Plain::new(0).with_limits(KeyLimits::new(64, 1));
  let mut a = End::new(plain, EndpointRole::Client, 1);
  a.seal(ms(1));
  a.keys.acked(ms(1), PTO, 0, 0).unwrap();
  a.seal(ms(1));
  a.bring();
  assert_eq!(a.keys.generation(), 1);
  a.keys.acked(ms(1), PTO, 1, 1).unwrap();
  // 64 less the four that are kept, all in one moment.
  for _ in 1..60 {
    a.seal(ms(1));
  }
  assert_eq!((a.keys.generation(), a.keys.now.sealed()), (1, 60));
  a.seal(ms(1));
  assert_eq!((a.keys.generation(), a.keys.now.sealed()), (2, 1));
}

#[test]
fn keys_that_cannot_change_end_and_leave_room_to_say_so() {
  let plain = Plain::new(0).with_limits(KeyLimits::new(64, 1));
  let mut a = End::new(plain, EndpointRole::Client, NEVER);
  for _ in 0..60 {
    a.seal(ms(1));
  }
  let over = Some(TransportError::AeadLimitReached);
  assert_eq!(a.try_seal(ms(1), Purpose::Traffic).err(), over);
  for _ in 0..4 {
    a.try_seal(ms(1), Purpose::Close).unwrap();
  }
  assert_eq!(a.try_seal(ms(1), Purpose::Close).err(), over);
  assert_eq!(a.keys.generation(), 0);
}

#[test]
fn a_packet_of_each_generation_finds_its_key() {
  let [mut a, mut b] = End::pair();
  let zero: Vec<Sealed> = (0..4).map(|_| a.seal(ms(1))).collect();
  b.open(ms(1), &zero[0]).unwrap();
  a.keys.acked(ms(1), PTO, 0, 0).unwrap();
  let one = [a.change(ms(1)), a.seal(ms(1)), a.seal(ms(1))];

  // The first one of the new generation that comes is not its first.
  assert_eq!(b.open(ms(2), &one[1]).unwrap().generation(), 1);
  assert_eq!(b.open(ms(2), &zero[2]).unwrap().generation(), 0);
  assert_eq!(b.open(ms(2), &one[0]).unwrap().generation(), 1);
  assert_eq!(b.open(ms(2), &zero[1]).unwrap().generation(), 0);
  assert_eq!(b.open(ms(2), &one[2]).unwrap().generation(), 1);

  // The next one has the phase of the old one, and a higher number.
  b.bring();
  let heard = b.seal(ms(2));
  a.open(ms(2), &heard).unwrap();
  a.keys.acked(ms(2), PTO, one[2].number, 1).unwrap();
  let two = a.change(ms(182));
  assert_eq!(b.open(ms(3), &two).unwrap().generation(), 2);
  // One change later the first generation is gone.
  assert_eq!(b.open(ms(3), &zero[3]), Err(Unopened::Refused));
}

#[test]
fn until_the_peer_has_used_the_new_key_everything_else_is_the_old_one() {
  let [mut a, mut b] = End::pair();
  a.seal(ms(1));
  a.keys.acked(ms(1), PTO, 0, 0).unwrap();
  a.change(ms(1));
  // A very long time later, since nothing says that the peer has heard of it.
  for _ in 0..3 {
    let late = b.seal(ms(1_000_000));
    assert_eq!(a.open(ms(1_000_000), &late).unwrap().generation(), 0);
    a.keys.handle_deadline(ms(1_000_000));
    assert_eq!(a.keys.deadline(), None);
  }
}

#[test]
fn old_keys_go_three_probe_timeouts_after_the_new_ones_are_used() {
  // Once by the clock, and once without anybody having looked at it.
  for by_the_clock in [true, false] {
    let [mut a, mut b] = End::pair();
    let late = [a.seal(ms(1)), a.seal(ms(1)), a.seal(ms(1))];
    a.keys.acked(ms(1), PTO, 0, 0).unwrap();
    let new = a.change(ms(1));
    b.open(ms(5), &new).unwrap();
    assert_eq!(b.keys.deadline(), Some(ms(185)));
    b.keys.handle_deadline(ms(184));
    assert_eq!(b.open(ms(184), &late[0]).unwrap().generation(), 0);
    // Another packet of the new ones does not put it off.
    b.open(ms(184), &a.seal(ms(184))).unwrap();
    assert_eq!(b.keys.deadline(), Some(ms(185)));
    if by_the_clock {
      b.keys.handle_deadline(ms(185));
      assert!(b.keys.old.is_none());
      assert_eq!(b.keys.deadline(), None);
    }
    b.bring();
    assert_eq!(b.open(ms(185), &late[1]), Err(Unopened::Refused));
    assert!(b.keys.old.is_none());
  }
}

#[test]
fn at_the_end_that_has_changed_they_go_three_probe_timeouts_after_the_answer() {
  let [mut a, mut b] = End::pair();
  let late = b.seal(ms(1));
  let first = a.seal(ms(1));
  a.keys.acked(ms(1), PTO, first.number, 0).unwrap();
  let new = a.change(ms(1));
  b.open(ms(1), &new).unwrap();
  let answer = b.seal(ms(1));
  assert_eq!(a.keys.deadline(), None);
  a.open(ms(7), &answer).unwrap();
  assert_eq!(a.keys.deadline(), Some(ms(187)));
  assert_eq!(a.open(ms(186), &late).unwrap().generation(), 0);
}

#[test]
fn what_does_not_open_changes_nothing() {
  let [mut a, mut b] = changed_once(ms(1));
  a.keys.want_change();
  let next = a.seal(ms(1_000));
  assert_eq!(a.keys.generation(), 2);
  for sealed in [&a.seal(ms(1_000)), &next] {
    for octet in 0..sealed.packet.len() {
      let mut damaged = Sealed {
        packet: sealed.packet.clone(),
        ..*sealed
      };
      damaged.packet[octet] ^= 1 << (octet % 8);
      let before = state(&b.keys);
      assert_eq!(
        b.open(ms(2), &damaged),
        Err(Unopened::Refused),
        "octet {octet}"
      );
      assert_eq!(state(&b.keys), before, "octet {octet}");
    }
  }
  assert_eq!(b.open(ms(2), &next).unwrap().generation(), 2);
}

#[test]
fn a_peer_may_change_first_without_a_word_from_us_but_not_a_second_time() {
  let [mut a, mut b] = End::pair();
  // `b` has said nothing at all, and `a` only knows that the handshake is confirmed.
  a.keys.free_from = Some(ms(0));
  let one = a.change(ms(1));
  assert_eq!(b.open(ms(1), &one).unwrap().generation(), 1);
  b.bring();
  a.keys.free_from = Some(ms(0));
  let two = a.change(ms(1));
  assert_eq!(b.open(ms(1), &two), Err(KEY_UPDATE_ERROR));

  // With one packet in between it may have an acknowledgement.
  let [mut a, mut b] = End::pair();
  a.keys.free_from = Some(ms(0));
  b.open(ms(1), &a.change(ms(1))).unwrap();
  b.bring();
  b.seal(ms(1));
  a.keys.free_from = Some(ms(0));
  assert!(b.open(ms(1), &a.change(ms(1))).is_ok());
}

#[test]
fn an_acknowledgement_in_an_old_packet_for_a_new_one_ends_the_connection() {
  let [mut a, _] = End::pair();
  a.seal(ms(1));
  a.keys.acked(ms(1), PTO, 0, 0).unwrap();
  let new = a.change(ms(1));
  assert_eq!(a.keys.acked(ms(2), PTO, new.number - 1, 0), Ok(()));
  assert_eq!(
    a.keys.acked(ms(2), PTO, new.number, 0),
    Err(TransportError::KeyUpdateError)
  );
}

/// A packet that a broken peer seals with the keys of `generation`, whatever its number and the
/// `bits` in its first octet are.
fn forged(generation: u64, bits: u8, number: u64) -> Sealed {
  let (headers, packets) = self::generation(Plain::new(0), EndpointRole::Client, generation);
  let Unsealed {
    written,
    mut packet,
  } = unsealed(
    PacketType::OneRtt,
    packet_number::encode(number, None).unwrap(),
    0,
    b"frames",
  );
  packet[0] |= bits;
  seal_packet(&packets, &headers, number, &written, &mut packet).unwrap();
  Sealed {
    number,
    at: written.pn_offset(),
    packet,
  }
}

#[test]
fn a_higher_number_never_has_an_older_key() {
  let fresh = || {
    let mut b = End::new(Plain::new(0), EndpointRole::Server, NEVER);
    b.seal(ms(1));
    b
  };
  let zero = |number| forged(0, 0, number);
  let one = |number| forged(1, KEY_PHASE, number);

  // The old key above the lowest number of the new one, though below its highest and its first.
  let mut b = fresh();
  b.open(ms(1), &one(50)).unwrap();
  b.open(ms(1), &zero(30)).unwrap();
  b.open(ms(1), &one(40)).unwrap();
  b.open(ms(1), &zero(39)).unwrap();
  assert_eq!(b.open(ms(1), &zero(45)), Err(KEY_UPDATE_ERROR));

  // The new key below a number of the old one.
  let mut b = fresh();
  b.open(ms(1), &one(50)).unwrap();
  b.open(ms(1), &zero(45)).unwrap();
  assert_eq!(b.open(ms(1), &one(44)), Err(KEY_UPDATE_ERROR));
  b.open(ms(1), &one(46)).unwrap();

  // The next key below a number of the one in use.
  let mut b = fresh();
  b.open(ms(1), &zero(50)).unwrap();
  assert_eq!(b.open(ms(1), &one(49)), Err(KEY_UPDATE_ERROR));
  b.open(ms(1), &one(51)).unwrap();
}

#[test]
fn a_missing_key_is_a_refusal_even_if_the_one_in_its_place_opens_the_packet() {
  let mut b = End::new(Plain::new(0), EndpointRole::Server, NEVER);
  b.open(ms(1), &forged(1, KEY_PHASE, 5)).unwrap();
  b.seal(ms(1));
  b.keys.handle_deadline(ms(1_000));
  assert!(b.keys.next.is_none() && b.keys.old.is_none());

  let before = state(&b.keys);
  // Sealed with the key in use, under the other phase; the second one with a reserved bit too.
  for bits in [0, 0x08] {
    let wrong = forged(1, bits, 6);
    let mut packet = wrong.packet.clone();
    let header = uncover(&b.keys.headers, wrong.at, Some(5), &mut packet).unwrap();
    assert_eq!(
      open_payload(b.keys.now.keys(), header, &mut packet).is_ok(),
      bits == 0
    );
    assert_eq!(b.open(ms(1_000), &wrong), Err(Unopened::Refused));
  }
  assert_eq!(b.open(ms(1_000), &forged(2, 0, 7)), Err(Unopened::Refused));
  assert_eq!(state(&b.keys), before);

  // The key comes, and the next packet opens.
  b.bring();
  let opened = b.open(ms(1_000), &forged(2, 0, 8)).unwrap();
  assert_eq!(opened.generation(), 2);
}

#[test]
fn the_engine_is_asked_once_for_each_generation_and_one_too_many_is_dropped() {
  let [mut a, _] = End::pair();
  assert!(!a.keys.take_next_owed());
  let far = generation(Plain::new(0), EndpointRole::Client, 7).1;
  assert!(!a.keys.bring_next(far));
  a.seal(ms(1));
  a.keys.acked(ms(1), PTO, 0, 0).unwrap();
  a.keys.want_change();
  a.seal(ms(1));
  assert!(a.keys.take_next_owed());
  assert!(!a.keys.take_next_owed());
  assert!(a.keys.bring_next(a.coming));
  assert!(!a.keys.bring_next(far));
  assert!(!a.keys.take_next_owed());

  // Whoever brings it without being asked is not asked any more.
  let [_, mut b] = changed_once(ms(1));
  b.keys.want_change();
  b.keys.free_from = Some(ms(1));
  b.seal(ms(1));
  assert!(b.keys.bring_next(b.coming));
  assert!(!b.keys.take_next_owed());
}

#[test]
fn the_phase_is_written_by_whoever_knows_the_generation() {
  let [mut a, _] = changed_once(ms(1));
  for (generation, now) in [(1, ms(1)), (2, ms(1_000)), (3, ms(2_000))] {
    if generation > 1 {
      a.change(now);
      a.keys.acked(now, PTO, a.number - 1, generation).unwrap();
    }
    let sealed = a.seal(now);
    let mut packet = sealed.packet.clone();
    let (their_headers, _) = self::generation(Plain::new(0), EndpointRole::Server, 0);
    let header = uncover(&their_headers, sealed.at, Some(sealed.number), &mut packet).unwrap();
    assert_eq!(header.phase, generation % 2 == 1);
  }
}

#[test]
fn a_long_header_gets_no_phase() {
  let [mut a, _] = End::pair();
  let Unsealed {
    written,
    mut packet,
  } = unsealed(
    PacketType::Handshake,
    packet_number::encode(0, None).unwrap(),
    0,
    b"frames",
  );
  let before = packet.clone();
  assert_eq!(
    a.keys
      .seal(ms(1), true, Purpose::Traffic, 0, &written, &mut packet),
    Err(TransportError::InternalError)
  );
  assert_eq!(packet, before);
}

#[cfg(feature = "simulation")]
#[test]
fn check_finds_what_cannot_be() {
  let broken = |spoil: fn(&mut Keys)| {
    let [mut a, _] = changed_once(ms(1));
    a.keys.check().unwrap();
    spoil(&mut a.keys);
    a.keys.check().unwrap_err().reason()
  };
  let reasons = [
    broken(|keys| {
      keys.opened = Some(Span {
        lowest: 9,
        highest: 8,
      })
    }),
    broken(|keys| keys.opened_before = Some(99)),
    broken(|keys| keys.generation = 0),
    broken(|keys| keys.opened = None),
    broken(|keys| (keys.opened, keys.old) = (None, None)),
    broken(|keys| {
      keys.now = InUse::new(*keys.now.keys(), None);
      keys.free_from = Some(ms(1));
    }),
    broken(|keys| (keys.next, keys.old) = (None, None)),
  ];
  for (index, reason) in reasons.iter().enumerate() {
    assert!(!reasons[..index].contains(reason), "{reason}");
  }
}
