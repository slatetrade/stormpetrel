use std::vec::Vec;

use super::*;
use crate::keys::{
  plain::Plain,
  testing::{Rng, id},
};

const DATE: u64 = 1_798_700_000;

fn addr(text: &str) -> SocketAddr {
  text.parse().unwrap()
}

fn write(plain: &Plain, purpose: &TokenFor, to: SocketAddr, date: u64) -> Vec<u8> {
  let salt = [0x5a; 16];
  let mut out = [0; MAX_TOKEN_LEN];
  let len = write_token(plain, &salt, purpose, to, date, &mut out).unwrap();
  assert_eq!(out[..16], salt);
  out[..len].to_vec()
}

fn read(
  plain: &Plain,
  token: &[u8],
  from: SocketAddr,
  to: &ConnectionId,
  date: u64,
) -> Option<Result<Token, InvalidToken>> {
  read_token(plain, token, from, to, date, TokenAges::new())
}

/// A token for a Retry, and one for later, with everything that they were made with.
struct Both {
  plain: Plain,
  first_id: ConnectionId,
  given: ConnectionId,
  home: SocketAddr,
  retry: Vec<u8>,
  address: Vec<u8>,
}

impl Both {
  fn new() -> Self {
    let plain = Plain::new(7);
    let (first_id, given) = (id(&[1, 2, 3, 4, 5, 6, 7, 8]), id(&[9; 20]));
    let home = addr("192.0.2.1:50000");
    let purpose = TokenFor::Retry {
      first_id,
      id: given,
    };
    Self {
      retry: write(&plain, &purpose, home, DATE),
      address: write(&plain, &TokenFor::Address, home, DATE),
      plain,
      first_id,
      given,
      home,
    }
  }

  fn good_retry(&self) -> Option<Result<Token, InvalidToken>> {
    Some(Ok(Token::Retry {
      first_id: self.first_id,
    }))
  }
}

const GOOD_ADDRESS: Option<Result<Token, InvalidToken>> =
  Some(Ok(Token::Address { salt: [0x5a; 16] }));
const INVALID: Option<Result<Token, InvalidToken>> = Some(Err(InvalidToken));

#[test]
fn a_token_says_what_it_was_made_with() {
  for (first, given) in [(0, 0), (8, 0), (0, 20), (20, 20), (8, 8)] {
    let plain = Plain::new(7);
    let home = addr("[2001:db8::1]:443");
    let (first_id, given) = (id(&[1; 20][..first]), id(&[2; 20][..given]));
    let purpose = TokenFor::Retry {
      first_id,
      id: given,
    };
    let token = write(&plain, &purpose, home, DATE);
    assert_eq!(token.len(), 61 + first_id.len() + given.len());
    assert_eq!(
      read(&plain, &token, home, &given, DATE),
      Some(Ok(Token::Retry { first_id }))
    );
  }
  assert_eq!(MAX_TOKEN_LEN, 101);

  let both = Both::new();
  assert_eq!(both.address.len(), 57);
  assert_eq!(
    read(&both.plain, &both.address, both.home, &both.given, DATE),
    GOOD_ADDRESS
  );
}

#[test]
fn a_token_that_is_changed_anywhere_is_no_token_and_no_error() {
  let both = Both::new();
  for token in [&both.retry, &both.address] {
    for bit in 0..token.len() * 8 {
      let mut changed = token.clone();
      changed[bit / 8] ^= 1 << (bit % 8);
      assert_eq!(
        read(&both.plain, &changed, both.home, &both.given, DATE),
        None,
        "bit {bit}"
      );
    }
    for len in 0..token.len() {
      assert_eq!(
        read(&both.plain, &token[..len], both.home, &both.given, DATE),
        None
      );
    }
    let mut longer = token.clone();
    longer.push(0);
    assert_eq!(
      read(&both.plain, &longer, both.home, &both.given, DATE),
      None
    );
  }
  let mut rng = Rng::new(3);
  for len in (0..200).chain([1_200, 65_000]) {
    let foreign = rng.octets(len);
    assert_eq!(
      read(&both.plain, &foreign, both.home, &both.given, DATE),
      None
    );
  }
}

#[test]
fn the_token_of_a_retry_holds_for_one_address_one_port_one_id_and_fifteen_seconds() {
  let both = Both::new();
  let from =
    |from: &str, to: &ConnectionId, date| read(&both.plain, &both.retry, addr(from), to, date);
  let good = both.good_retry();
  assert_eq!(from("192.0.2.1:50000", &both.given, DATE), good);
  assert_eq!(from("192.0.2.2:50000", &both.given, DATE), INVALID);
  assert_eq!(from("192.0.2.1:50001", &both.given, DATE), INVALID);
  assert_eq!(from("192.0.2.1:50000", &both.first_id, DATE), INVALID);
  assert_eq!(from("192.0.2.1:50000", &id(&[9; 19]), DATE), INVALID);

  assert_eq!(from("192.0.2.1:50000", &both.given, DATE + 15), good);
  assert_eq!(from("192.0.2.1:50000", &both.given, DATE + 16), INVALID);
  assert_eq!(from("192.0.2.1:50000", &both.given, DATE - 60), good);
  assert_eq!(from("192.0.2.1:50000", &both.given, DATE - 61), INVALID);
  assert_eq!(from("192.0.2.1:50000", &both.given, 0), INVALID);
  assert_eq!(from("192.0.2.1:50000", &both.given, u64::MAX), INVALID);
}

#[test]
fn a_token_for_later_holds_for_one_ip_address_and_two_weeks_and_is_never_an_error() {
  let both = Both::new();
  let from = |from: &str, date| read(&both.plain, &both.address, addr(from), &both.given, date);
  let weeks = 14 * 24 * 60 * 60;
  assert_eq!(from("192.0.2.1:1", DATE), GOOD_ADDRESS);
  assert_eq!(from("192.0.2.2:50000", DATE), None);
  assert_eq!(from("192.0.2.1:1", DATE + weeks), GOOD_ADDRESS);
  assert_eq!(from("192.0.2.1:1", DATE + weeks + 1), None);
  assert_eq!(from("192.0.2.1:1", DATE - 60), GOOD_ADDRESS);
  assert_eq!(from("192.0.2.1:1", DATE - 61), None);
}

#[test]
fn the_ages_are_options() {
  let both = Both::new();
  let ages = TokenAges::new()
    .with_retry(Duration::from_secs(1))
    .with_address(Duration::from_millis(2_900));
  assert_eq!(ages.retry(), Duration::from_secs(1));
  assert_eq!(ages.address(), Duration::from_millis(2_900));
  assert_eq!(TokenAges::default(), TokenAges::new());
  let read =
    |token: &[u8], date| read_token(&both.plain, token, both.home, &both.given, date, ages);
  assert_eq!(read(&both.retry, DATE + 1), both.good_retry());
  assert_eq!(read(&both.retry, DATE + 2), INVALID);
  assert_eq!(read(&both.address, DATE + 2), GOOD_ADDRESS);
  assert_eq!(read(&both.address, DATE + 3), None);
}

#[test]
fn a_client_is_the_same_on_a_socket_for_both_families() {
  let both = Both::new();
  for (made, comes) in [
    ("192.0.2.1:50000", "[::ffff:192.0.2.1]:50000"),
    ("[::ffff:192.0.2.1]:50000", "192.0.2.1:50000"),
  ] {
    let purpose = TokenFor::Retry {
      first_id: both.first_id,
      id: both.given,
    };
    let retry = write(&both.plain, &purpose, addr(made), DATE);
    let address = write(&both.plain, &TokenFor::Address, addr(made), DATE);
    let read = |token: &[u8]| read(&both.plain, token, addr(comes), &both.given, DATE);
    assert_eq!(read(&retry), both.good_retry());
    assert_eq!(read(&address), GOOD_ADDRESS);
  }
  // Neither the flow label nor the scope is a part of the address.
  let with = |flow, scope| {
    let ip = "fe80::1".parse().unwrap();
    SocketAddr::V6(core::net::SocketAddrV6::new(ip, 443, flow, scope))
  };
  let address = write(&both.plain, &TokenFor::Address, with(1, 2), DATE);
  assert_eq!(
    read(&both.plain, &address, with(3, 4), &both.given, DATE),
    GOOD_ADDRESS
  );
  // An address with the same last octets is another one.
  assert_eq!(
    read(
      &both.plain,
      &both.address,
      addr("[::192.0.2.1]:50000"),
      &both.given,
      DATE
    ),
    None
  );
}

#[test]
fn neither_kind_is_taken_for_the_other() {
  let both = Both::new();
  // A client keeps the token of a Retry for its next connection, which goes to a new ID. That is
  // forbidden, and it hears of it.
  let later = id(&[3; 8]);
  let retry = read(&both.plain, &both.retry, both.home, &later, DATE + 2);
  assert_eq!(retry, INVALID);
  // One for later says that it is one, also in a packet that answers a Retry.
  let address = read(&both.plain, &both.address, both.home, &both.given, DATE);
  assert_eq!(address, GOOD_ADDRESS);
}

#[test]
fn a_secret_can_be_changed_and_a_foreign_one_makes_a_client_without_a_token() {
  let both = Both::new();
  let read = |plain: Plain, token: &[u8]| read(&plain, token, both.home, &both.given, DATE);
  let changed = Plain::new(8).with_old_secret(7);
  assert_eq!(read(changed, &both.retry), both.good_retry());
  assert_eq!(read(changed, &both.address), GOOD_ADDRESS);
  let foreign = Plain::new(8);
  assert_eq!(read(foreign, &both.retry), None);
  assert_eq!(read(foreign, &both.address), None);
}

/// Seals `body` as if we had written it.
fn sealed(plain: &Plain, body: &[u8]) -> Vec<u8> {
  let salt = [1; 16];
  let mut octets = body.to_vec();
  octets.extend([0; TAG_LEN]);
  plain.seal_token(&salt, &mut octets).unwrap();
  salt.into_iter().chain(octets).collect()
}

#[test]
fn what_another_version_of_us_has_sealed_is_no_error() {
  let both = Both::new();
  let read = |body: &[u8]| {
    let token = sealed(&both.plain, body);
    read(&both.plain, &token, both.home, &both.given, DATE)
  };
  let whole = |token: &[u8]| token[16..token.len() - TAG_LEN].to_vec();
  // Those of the other test were made of the clear octets, for the keys seal nothing.
  let (retry, address) = (whole(&both.retry), whole(&both.address));
  assert_eq!(read(&retry), both.good_retry());
  assert!(matches!(read(&address), Some(Ok(Token::Address { .. }))));
  for body in [&retry, &address] {
    for len in 0..body.len() {
      assert_eq!(read(&body[..len]), None, "{len}");
    }
    let mut longer = body.clone();
    longer.push(0);
    assert_eq!(read(&longer), None);
    for kind in [0, 3, 255] {
      let mut other = body.clone();
      other[0] = kind;
      assert_eq!(read(&other), None);
    }
  }
  // An ID of 21 octets.
  let mut long_id = retry[..27].to_vec();
  long_id.push(21);
  long_id.extend([0; 22]);
  assert_eq!(read(&long_id), None);
}

#[test]
fn a_library_that_does_not_seal_makes_no_token() {
  struct Silent;
  impl Crypto for Silent {
    type Packet = crate::keys::plain::PlainPacket;
    type Header = crate::keys::plain::PlainHeader;

    fn initial(
      &self,
      id: &ConnectionId,
      side: crate::transport_params::EndpointRole,
    ) -> (Self::Header, Self::Packet) {
      Plain::new(0).initial(id, side)
    }

    fn retry_tag(&self, _: &[u8]) -> [u8; TAG_LEN] {
      [0; TAG_LEN]
    }

    fn seal_token(&self, _: &[u8; 16], _: &mut [u8]) -> Result<(), Refused> {
      Err(Refused)
    }

    fn open_token(&self, _: &[u8; 16], octets: &mut [u8]) -> Result<usize, Refused> {
      Ok(octets.len() + 1)
    }

    fn reset_token(&self, id: &ConnectionId) -> crate::keys::ResetToken {
      Plain::new(0).reset_token(id)
    }
  }
  let both = Both::new();
  let mut out = [0; MAX_TOKEN_LEN];
  assert_eq!(
    write_token(
      &Silent,
      &[1; 16],
      &TokenFor::Address,
      both.home,
      DATE,
      &mut out
    ),
    Err(Refused)
  );
  // Nor is a length believed that cannot be.
  let ages = TokenAges::new();
  assert_eq!(
    read_token(&Silent, &both.address, both.home, &both.given, DATE, ages),
    None
  );
}

#[test]
fn debug_shows_no_salt() {
  let text = std::format!("{:?}", GOOD_ADDRESS.unwrap().unwrap());
  assert_eq!(text, "Address { .. }");
  let first_id = id(&[0xab]);
  let text = std::format!("{:?}", Token::Retry { first_id });
  assert_eq!(text, "Retry { first_id: ConnectionId(ab) }");
}
