use std::vec::Vec;

use super::*;
use crate::{
  keys::{
    plain::Plain,
    testing::{Rng, id},
  },
  packet::{ProtectedPacket, decode_packet},
};

/// Two values that share no secret, as those of a client and a server.
const SERVER: Plain = Plain::new(1);
const CLIENT: Plain = Plain::new(2);

fn written(first_id: &ConnectionId, id: ConnectionId, token: &[u8]) -> Vec<u8> {
  let client_id = ConnectionId::from_slice(&[4; 5]).unwrap();
  let mut out = std::vec![0; 2_000];
  let len = write_retry(&SERVER, first_id, client_id, id, token, &mut out).unwrap();
  out.truncate(len);
  out
}

fn check(first_id: &ConnectionId, packet: &[u8]) -> Result<(), RetryFault> {
  match decode_packet(packet, 0) {
    Ok((_, ProtectedPacket::Retry(retry))) => check_retry(&CLIENT, first_id, &retry),
    _ => Err(RetryFault::Dropped),
  }
}

#[test]
fn a_client_takes_the_retry_that_answers_its_packet() {
  for first in [8, 20] {
    for given in [0, 8, 20] {
      for token in [1, 101, MAX_RETRY_TOKEN_LEN] {
        let (first_id, given) = (id(&[1; 20][..first]), id(&[2; 20][..given]));
        let packet = written(&first_id, given, &std::vec![3; token]);
        assert_eq!(check(&first_id, &packet), Ok(()));
        let (_, ProtectedPacket::Retry(retry)) = decode_packet(&packet, 0).unwrap() else {
          panic!("not a Retry");
        };
        assert_eq!((retry.scid(), retry.token().len()), (given, token));
        assert_eq!(retry.dcid(), id(&[4; 5]));
      }
    }
  }
}

#[test]
fn the_tag_goes_over_the_first_id_and_every_octet() {
  let first_id = id(&[1; 8]);
  let packet = written(&first_id, id(&[2; 8]), b"token");
  // As RFC 9001 §5.8 draws it.
  let (front, tag) = packet.split_last_chunk::<16>().unwrap();
  let pseudo: Vec<u8> = [&[8][..], first_id.as_bytes(), front].concat();
  assert_eq!(*tag, SERVER.retry_tag(&pseudo));

  for other in [id(&[1; 7]), id(&[1; 9]), id(&[1, 1, 1, 1, 1, 1, 1, 2])] {
    assert_eq!(check(&other, &packet), Err(RetryFault::Dropped));
  }
  for bit in 0..packet.len() * 8 {
    let mut changed = packet.clone();
    changed[bit / 8] ^= 1 << (bit % 8);
    assert_eq!(
      check(&first_id, &changed),
      Err(RetryFault::Dropped),
      "bit {bit}"
    );
  }
}

#[test]
fn a_retry_that_gives_the_same_id_again_is_thrown_away() {
  let first_id = id(&[1; 8]);
  let packet = written(&first_id, first_id, b"token");
  assert_eq!(check(&first_id, &packet), Err(RetryFault::Dropped));
}

#[test]
fn only_the_server_can_end_an_attempt_with_a_token_that_is_too_long() {
  let first_id = id(&[1; 8]);
  let long = std::vec![3; MAX_RETRY_TOKEN_LEN + 1];
  let mut packet = written(&first_id, id(&[2; 8]), &long);
  assert_eq!(check(&first_id, &packet), Err(RetryFault::TokenTooLong));
  *packet.last_mut().unwrap() ^= 1;
  assert_eq!(check(&first_id, &packet), Err(RetryFault::Dropped));
}

#[test]
fn a_retry_that_is_longer_than_any_frame_is_thrown_away() {
  let first_id = id(&[1; 20]);
  let whole = 7 + 5 + 8;
  let mut token = Rng::new(5).octets(MAX_RETRY_LEN - whole);
  let packet = written(&first_id, id(&[2; 8]), &token);
  assert_eq!(packet.len(), MAX_RETRY_LEN + TAG_LEN);
  assert_eq!(check(&first_id, &packet), Err(RetryFault::TokenTooLong));

  token.push(0);
  let client_id = id(&[4; 5]);
  let mut out = [0; 2_000];
  assert_eq!(
    write_retry(&SERVER, &first_id, client_id, id(&[2; 8]), &token, &mut out),
    Err(PacketError::InvalidLength)
  );
  // One that somebody else has written.
  let header = RetryHeader::new(client_id, id(&[2; 8]), &token, [0; TAG_LEN]);
  let len = header.encode(&mut out).unwrap();
  assert_eq!(check(&first_id, &out[..len]), Err(RetryFault::Dropped));
}

#[test]
fn a_retry_that_cannot_be_written_is_an_error() {
  let ids = [id(&[1; 8]), id(&[2; 8]), id(&[3; 8])];
  let write =
    |token: &[u8], out: &mut [u8]| write_retry(&SERVER, &ids[0], ids[1], ids[2], token, out);
  assert_eq!(write(b"", &mut [0; 100]), Err(PacketError::EmptyRetryToken));
  let whole = 7 + 16 + 5 + TAG_LEN;
  assert_eq!(write(b"token", &mut [0; 100]), Ok(whole));
  assert!(matches!(
    write(b"token", &mut std::vec![0; whole - 1]),
    Err(PacketError::Buffer(_))
  ));
}
