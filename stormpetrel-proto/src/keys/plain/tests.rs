use std::vec::Vec;

use super::*;
use crate::keys::testing::{KINDS, Rng, id};

const SIDES: [EndpointRole; 2] = [EndpointRole::Client, EndpointRole::Server];

#[test]
fn a_packet_opens_with_its_own_key_number_and_header_and_with_no_other() {
  let plain = Plain::new(0);
  let (_, sender) = plain.keys(PacketType::OneRtt, EndpointRole::Client, 1);
  let sender = sender.next_generation();
  let mut sealed = *b"a payload and the room for a tag";
  sender.seal(7, b"header", &mut sealed).unwrap();
  // It stays as it is, and a tag stands behind it.
  assert_eq!(sealed[..16], b"a payload and th"[..]);

  let mut opened = Vec::new();
  for kind in KINDS {
    for side in SIDES {
      for shared in [1, 2] {
        let (_, first) = plain.keys(kind, side, shared);
        let mut keys = first;
        for generation in 0..3 {
          for (number, header) in [(7, b"header"), (8, b"header"), (7, b"Header")] {
            let mut packet = sealed;
            let result = keys.open(number, header, &mut packet);
            if result == Ok(16) {
              assert_eq!(packet, sealed);
              opened.push((kind, side, shared, generation, number, *header));
            } else {
              assert_eq!((result, packet), (Err(Refused), [WRECKED; 32]));
            }
          }
          keys = keys.next_generation();
        }
      }
    }
  }
  let expected = (
    PacketType::OneRtt,
    EndpointRole::Server,
    1,
    1,
    7,
    *b"header",
  );
  assert_eq!(opened, [expected]);
}

#[test]
fn every_damaged_octet_is_found() {
  let (_, keys) = Plain::new(0).keys(PacketType::Handshake, EndpointRole::Client, 1);
  let (_, peer) = Plain::new(0).keys(PacketType::Handshake, EndpointRole::Server, 1);
  let mut rng = Rng::new(1);
  for len in 0..40 {
    let mut sealed = rng.octets(len + TAG_LEN);
    keys.seal(1, b"", &mut sealed).unwrap();
    assert_eq!(peer.open(1, b"", &mut sealed.clone()), Ok(len));
    for bit in 0..sealed.len() * 8 {
      let mut damaged = sealed.clone();
      damaged[bit / 8] ^= 1 << (bit % 8);
      assert_eq!(peer.open(1, b"", &mut damaged), Err(Refused));
    }
  }
  assert_eq!(keys.seal(1, b"", &mut [0; 15]), Err(Refused));
  assert_eq!(keys.open(1, b"", &mut [0; 15]), Err(Refused));
}

#[test]
fn one_side_takes_off_the_mask_that_the_other_has_put_on() {
  let plain = Plain::new(0);
  let sample = [3; 16];
  let mut masks = Vec::new();
  for kind in KINDS {
    let [(client, _), (server, _)] = SIDES.map(|side| plain.keys(kind, side, 1));
    assert_eq!(client.our_mask(&sample), server.their_mask(&sample));
    assert_eq!(server.our_mask(&sample), client.their_mask(&sample));
    masks.extend([client.our_mask(&sample), server.our_mask(&sample)]);
  }
  let count = masks.len();
  masks.sort_unstable();
  masks.dedup();
  assert_eq!(masks.len(), count);
}

#[test]
fn whoever_knows_the_first_id_has_the_initial_keys_and_the_tag_of_a_retry() {
  let (client, server) = (Plain::new(1), Plain::new(2));
  let first = id(&[1; 8]);
  let (_, sender) = client.initial(&first, EndpointRole::Client);
  let (_, receiver) = server.initial(&first, EndpointRole::Server);
  let (_, other) = server.initial(&id(&[2; 8]), EndpointRole::Server);
  let mut sealed = [0; 20];
  sender.seal(0, b"", &mut sealed).unwrap();
  assert_eq!(other.open(0, b"", &mut sealed.clone()), Err(Refused));
  assert_eq!(receiver.open(0, b"", &mut sealed), Ok(4));
  assert_eq!(client.retry_tag(b"packet"), server.retry_tag(b"packet"));
  assert_ne!(client.retry_tag(b"packet"), client.retry_tag(b"Packet"));
}

#[test]
fn a_reset_token_belongs_to_one_secret_and_one_id() {
  let ids = [id(&[1; 8]), id(&[1; 9]), id(&[2; 8])];
  let mut tokens = Vec::new();
  for secret in 0..3 {
    for id in &ids {
      let token = *Plain::new(secret).reset_token(id).octets();
      assert_eq!(token, *Plain::new(secret).reset_token(id).octets());
      tokens.push(token);
    }
  }
  tokens.sort_unstable();
  tokens.dedup();
  assert_eq!(tokens.len(), 9);
}

/// The numbers must not depend on the host, or a run could not be told to be the same run.
#[test]
fn every_host_comes_to_the_same_checksum() {
  let stir = Stir::new(1, 2).octets(b"stormpetrel");
  let [low, high] = [0, 8].map(|from| {
    let octets: [u8; 8] = stir.finish()[from..from + 8].try_into().unwrap();
    u64::from_le_bytes(octets)
  });
  assert_eq!((low, high), (0xa6a3_c284_14ca_1034, 0x1091_005b_2006_802c));
}
