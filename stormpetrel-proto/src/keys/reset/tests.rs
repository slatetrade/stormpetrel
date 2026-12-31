use std::vec::Vec;

use super::*;
use crate::{
  keys::{
    TAG_LEN,
    plain::Plain,
    testing::{Rng, Unsealed, id, unsealed},
  },
  packet::PacketType,
  packet_number,
  transport_params::EndpointRole,
};

const PLAIN: Plain = Plain::new(5);

fn chance(rng: &mut Rng) -> [u8; RESET_CHANCE_LEN] {
  rng.octets(RESET_CHANCE_LEN).try_into().unwrap()
}

#[test]
fn a_reset_is_shorter_than_what_it_answers_and_looks_like_a_packet() {
  let mut rng = Rng::new(1);
  let to = id(&[6; 8]);
  let mut lengths = std::collections::BTreeSet::new();
  let rounds = if cfg!(miri) { 1 } else { 20 };
  for answered in 0..=1_500 {
    for _ in 0..rounds {
      let mut out = [0xee; 80];
      let chance = chance(&mut rng);
      let Some(len) = write_reset(&PLAIN, &to, answered, &chance, &mut out) else {
        assert!(answered < 22, "{answered}");
        continue;
      };
      assert!((21..=60).contains(&len) && len < answered, "{answered}");
      // One that answers a short packet is one octet shorter, no more.
      assert!(answered > 43 || len == answered - 1, "{answered}");
      if answered > 60 {
        lengths.insert(len);
      }
      let (front, behind) = out.split_at(len);
      assert!(behind.iter().all(|octet| *octet == 0xee));
      let (random, token) = front.split_last_chunk::<16>().unwrap();
      assert_eq!(ResetToken::new(*token), PLAIN.reset_token(&to));
      assert_eq!(random[0] >> 6, 0b01);
      assert_eq!(random[0] & 0x3f, chance[1] & 0x3f);
      assert_eq!(random[1..], chance[2..len - 15]);
    }
  }
  if !cfg!(miri) {
    assert!(lengths.into_iter().eq(42..=60));
  }
}

#[test]
fn there_is_no_reset_without_an_id_or_without_room() {
  let chance = [0xff; RESET_CHANCE_LEN];
  let mut out = [0; 60];
  assert_eq!(
    write_reset(&PLAIN, &ConnectionId::EMPTY, 1_200, &chance, &mut out),
    None
  );
  let to = id(&[1]);
  assert_eq!(write_reset(&PLAIN, &to, 1_200, &chance, &mut out), Some(60));
  assert_eq!(
    write_reset(&PLAIN, &to, 1_200, &chance, &mut out[..59]),
    None
  );
}

#[test]
fn two_endpoints_that_answer_each_other_fall_silent() {
  let mut rng = Rng::new(2);
  for start in [21, 22, 43, 60, 1_200, 65_527] {
    let mut len = start;
    let mut answers = 0;
    loop {
      let mut out = [0; 60];
      // The ID that the other end reads in it is random.
      let to = ConnectionId::from_slice(&rng.octets(8)).unwrap();
      let Some(next) = write_reset(&PLAIN, &to, len, &chance(&mut rng), &mut out) else {
        break;
      };
      len = next;
      answers += 1;
      // From 60 octets down to 21, one by one.
      assert!(answers <= 40, "{start}: they never stop");
    }
    assert!(len <= 21, "{start}: {len}");
  }
}

#[test]
fn a_reset_is_recognised_by_its_last_octets_alone() {
  let mut rng = Rng::new(3);
  let known: Vec<ResetToken> = (0..4u8)
    .map(|octet| PLAIN.reset_token(&id(&[octet; 8])))
    .collect();
  for len in 0..100 {
    let mut datagram = rng.octets(len);
    assert_eq!(last_octets(&datagram).is_some(), len >= 21);
    if let Some(last) = last_octets(&datagram) {
      assert!(!is_reset(&last, &known));
    }
    for token in &known {
      if let Some(end) = datagram.last_chunk_mut::<16>() {
        *end = *token.octets();
        let last = last_octets(&datagram);
        assert_eq!(last.is_some_and(|last| is_reset(&last, &known)), len >= 21);
      }
    }
  }
  let last = last_octets(&[0; 21]).unwrap();
  assert!(!is_reset(&last, &[]));
}

#[test]
fn a_datagram_that_begins_with_a_long_header_can_be_a_reset() {
  let token = PLAIN.reset_token(&id(&[1; 8]));
  let number = packet_number::encode(0, None).unwrap();
  let Unsealed { mut packet, .. } = unsealed(PacketType::Initial, number, 0, &[0; 1_000]);
  *packet.last_chunk_mut::<16>().unwrap() = *token.octets();
  assert!(is_reset(&last_octets(&packet).unwrap(), &[token]));
}

/// The octets are taken before the first packet is opened, because that destroys them.
#[test]
fn a_failed_opening_takes_nothing_from_what_was_read_before_it() {
  use crate::keys::PacketKeys;

  let token = PLAIN.reset_token(&id(&[1; 8]));
  let mut datagram = std::vec![0x40; 50];
  *datagram.last_chunk_mut::<16>().unwrap() = *token.octets();
  let last = last_octets(&datagram).unwrap();
  let (_, packets) = PLAIN.keys(PacketType::OneRtt, EndpointRole::Client, 1);
  let (header, payload) = datagram.split_at_mut(10);
  assert!(packets.open(0, header, payload).is_err());
  assert!(!is_reset(&last_octets(&datagram).unwrap(), &[token]));
  assert!(is_reset(&last, &[token]));
}

#[test]
fn two_tokens_are_equal_if_all_their_octets_are() {
  let token = ResetToken::new(core::array::from_fn(|index| index as u8));
  assert_eq!(token, ResetToken::new(*token.octets()));
  for bit in 0..TAG_LEN * 8 {
    let mut octets = *token.octets();
    octets[bit / 8] ^= 1 << (bit % 8);
    assert_ne!(token, ResetToken::new(octets), "bit {bit}");
  }
}

#[test]
fn debug_does_not_show_a_token() {
  let text = std::format!("{:?}", ResetToken::new([0xab; 16]));
  assert_eq!(text, "ResetToken(..)");
}
