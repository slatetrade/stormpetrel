//! The keys of `stormpetrel-proto` over a real library: the examples of RFC 9001, Appendix A, at
//! both ends, keys that change, and tokens and resets that somebody else cannot make.

use core::net::SocketAddr;

use stormpetrel_proto::{
  __keys::{self, Keys, RESET_CHANCE_LEN},
  ConnectionId, Crypto, EncodedPacketNumber, EndpointRole, InitialHeader, InvalidToken,
  MAX_TOKEN_LEN, PacketNumberLen, PacketType, ProtectedPacket, RetryHeader, ShortHeader, Time,
  Token, TokenAges, TokenFor, WrittenHeader,
  packet::decode_packet,
  read_token, write_token,
};

use crate::{
  over_ring::{OverRing, Suite, derive, headers, initial_secrets, next_secret, packets},
  rfc9001 as vectors,
};

const NOW: Time = Time::from_nanos(1);

fn hex(text: &str) -> Vec<u8> {
  let digits: Vec<u8> = text
    .chars()
    .map(|digit| digit.to_digit(16).unwrap() as u8)
    .collect();
  let (pairs, rest) = digits.as_chunks::<2>();
  assert!(rest.is_empty());
  pairs.iter().map(|[high, low]| (high << 4) | low).collect()
}

fn id(text: &str) -> ConnectionId {
  ConnectionId::from_slice(&hex(text)).unwrap()
}

fn server_secrets() -> OverRing {
  OverRing(vec![[1; 32]])
}

/// The ID that the client of the appendix has chosen.
const FIRST_ID: &str = "8394c8f03e515708";

#[test]
fn a_1_the_initial_keys() {
  let [client, server] = initial_secrets(&id(FIRST_ID));
  for (secret, [expected, key, iv, hp]) in [
    (
      client,
      [
        vectors::CLIENT_SECRET,
        vectors::CLIENT_KEY,
        vectors::CLIENT_IV,
        vectors::CLIENT_HP,
      ],
    ),
    (
      server,
      [
        vectors::SERVER_SECRET,
        vectors::SERVER_KEY,
        vectors::SERVER_IV,
        vectors::SERVER_HP,
      ],
    ),
  ] {
    assert_eq!(secret, hex(expected)[..]);
    let derived = derive(Suite::Aes128Gcm, &secret);
    assert_eq!(derived.key, hex(key));
    assert_eq!(derived.iv, hex(iv)[..]);
    assert_eq!(derived.hp, hex(hp));
  }
}

/// Seals `payload` behind `written` at `side`, compares it with `expected`, and opens it at the
/// other side.
fn seal_and_open_initial(
  side: EndpointRole,
  number: u64,
  written: WrittenHeader,
  mut packet: Vec<u8>,
  header: &str,
  payload: &[u8],
  expected: &str,
) {
  let crypto = server_secrets();
  let other = match side {
    EndpointRole::Client => EndpointRole::Server,
    EndpointRole::Server => EndpointRole::Client,
  };
  let [mut ours, mut theirs] = [side, other].map(|side| {
    let mut keys = Keys::<OverRing>::new();
    keys.install_initial(crypto.initial(&id(FIRST_ID), side));
    keys
  });
  assert_eq!(packet[..written.len()], hex(header));
  packet[written.len()..][..payload.len()].copy_from_slice(payload);
  let kind = PacketType::Initial;
  ours.seal(NOW, kind, number, &written, &mut packet).unwrap();
  assert_eq!(packet, hex(expected));

  let (used, came) = decode_packet(&packet, 0).unwrap();
  let (came_kind, at) = (came.packet_type(), came.protected_offset().unwrap());
  assert_eq!((used, came_kind), (packet.len(), Some(kind)));
  let opened = theirs.open(NOW, kind, at, None, &mut packet).ok().unwrap();
  assert_eq!((opened.number, opened.generation), (number, 0));
  assert_eq!(packet[opened.payload], *payload);
  assert_eq!(packet[..written.len()], hex(header));
}

#[test]
fn a_2_the_packet_of_the_client() {
  let mut payload = hex(vectors::CLIENT_CRYPTO);
  payload.resize(1_162, 0);
  let mut packet = vec![0; 1_200];
  let number = EncodedPacketNumber::new(PacketNumberLen::Four, 2);
  let written = InitialHeader::new(id(FIRST_ID), ConnectionId::EMPTY, &[], 1_178, number)
    .encode(&mut packet)
    .unwrap();
  seal_and_open_initial(
    EndpointRole::Client,
    2,
    written,
    packet,
    vectors::CLIENT_HEADER,
    &payload,
    vectors::CLIENT_PACKET,
  );
}

#[test]
fn a_3_the_packet_of_the_server() {
  let payload = hex(vectors::SERVER_PAYLOAD);
  let mut packet = vec![0; 135];
  let number = EncodedPacketNumber::new(PacketNumberLen::Two, 1);
  let written = InitialHeader::new(
    ConnectionId::EMPTY,
    id("f067a5502a4262b5"),
    &[],
    payload.len() + 16,
    number,
  )
  .encode(&mut packet)
  .unwrap();
  seal_and_open_initial(
    EndpointRole::Server,
    1,
    written,
    packet,
    vectors::SERVER_HEADER,
    &payload,
    vectors::SERVER_PACKET,
  );
}

#[test]
fn a_4_the_retry() {
  let crypto = server_secrets();
  let first_id = id(FIRST_ID);
  let packet = hex(vectors::RETRY_PACKET);
  let takes = |first_id: &ConnectionId, packet: &[u8]| {
    let Ok((_, ProtectedPacket::Retry(retry))) = decode_packet(packet, 0) else {
      return false;
    };
    __keys::takes_retry(&crypto, first_id, &retry)
  };
  assert!(takes(&first_id, &packet));
  assert!(!takes(&id("8394c8f03e515709"), &packet));
  for octet in 0..packet.len() {
    let mut damaged = packet.clone();
    damaged[octet] ^= 1;
    assert!(!takes(&first_id, &damaged), "octet {octet}");
  }

  // The server of the appendix has set the four unused bits, and ours does not.
  let given = id("f067a5502a4262b5");
  let mut ours = [0; 64];
  let len = __keys::write_retry(
    &crypto,
    &first_id,
    ConnectionId::EMPTY,
    given,
    b"token",
    &mut ours,
  )
  .unwrap();
  let ours = &ours[..len];
  assert!(takes(&first_id, ours));
  let mut pseudo = vec![8];
  pseudo.extend(first_id.as_bytes());
  let mut theirs = [0; 64];
  let len = RetryHeader::new(ConnectionId::EMPTY, given, b"token", [0; 16])
    .with_unused_bits(0x0f)
    .encode(&mut theirs)
    .unwrap();
  pseudo.extend(&theirs[..len - 16]);
  theirs[len - 16..len].copy_from_slice(&crypto.retry_tag(&pseudo));
  assert_eq!(theirs[..len], packet);
  assert_eq!(ours[1..len - 16], packet[1..len - 16]);
}

#[test]
fn a_5_a_short_header_with_cha_cha_20() {
  let suite = Suite::ChaCha20Poly1305;
  let secret: [u8; 32] = hex(vectors::SHORT_SECRET).try_into().unwrap();
  let derived = derive(suite, &secret);
  assert_eq!(derived.key, hex(vectors::SHORT_KEY));
  assert_eq!(derived.iv, hex(vectors::SHORT_IV)[..]);
  assert_eq!(derived.hp, hex(vectors::SHORT_HP));
  let next = next_secret(&secret);
  assert_eq!(next, hex(vectors::SHORT_KU)[..]);

  let [mut ours, mut theirs] = [(); 2].map(|()| {
    let mut keys = Keys::<OverRing>::new();
    keys.install_data(
      headers(suite, &secret, &secret),
      packets(suite, &secret, &secret),
      packets(suite, &next, &next),
    );
    keys
  });
  let number = 654_360_564;
  let mut packet = vec![0; 21];
  let encoded = EncodedPacketNumber::new(PacketNumberLen::Three, number as u32);
  let written = ShortHeader::new(ConnectionId::EMPTY, false, false, encoded)
    .encode(&mut packet)
    .unwrap();
  assert_eq!(packet[..4], hex(vectors::SHORT_HEADER));
  packet[4] = 0x01;
  let kind = PacketType::OneRtt;
  ours.seal(NOW, kind, number, &written, &mut packet).unwrap();
  assert_eq!(packet, hex(vectors::SHORT_PACKET));

  let opened = theirs
    .open(NOW, kind, 1, Some(number - 1), &mut packet)
    .ok()
    .unwrap();
  assert_eq!((opened.number, opened.generation), (number, 0));
  assert_eq!(packet[opened.payload], [0x01]);
}

/// One end of a connection, and the secrets of its two directions.
struct End {
  keys: Keys<OverRing>,
  suite: Suite,
  ours: [u8; 32],
  theirs: [u8; 32],
  generation: u64,
}

impl End {
  fn new(suite: Suite, ours: [u8; 32], theirs: [u8; 32]) -> Self {
    let mut keys = Keys::new();
    let (next_ours, next_theirs) = (next_secret(&ours), next_secret(&theirs));
    keys.install_data(
      headers(suite, &ours, &theirs),
      packets(suite, &ours, &theirs),
      packets(suite, &next_ours, &next_theirs),
    );
    Self {
      keys,
      suite,
      ours: next_ours,
      theirs: next_theirs,
      generation: 1,
    }
  }

  fn seal(&mut self, now: Time, number: u64) -> Vec<u8> {
    let encoded = EncodedPacketNumber::new(PacketNumberLen::Two, number as u32);
    let mut packet = vec![0; 3 + 8 + 16];
    let written = ShortHeader::new(ConnectionId::EMPTY, false, false, encoded)
      .encode(&mut packet)
      .unwrap();
    packet[3..11].copy_from_slice(&number.to_be_bytes());
    self
      .keys
      .seal(now, PacketType::OneRtt, number, &written, &mut packet)
      .unwrap();
    packet
  }

  /// Returns the generation of the keys that have opened it.
  fn open(&mut self, now: Time, number: u64, packet: &[u8]) -> Option<u64> {
    let mut packet = packet.to_vec();
    let largest = number.checked_sub(1);
    let opened = self
      .keys
      .open(now, PacketType::OneRtt, 1, largest, &mut packet);
    let opened = match opened {
      Ok(opened) => opened,
      Err(None) => return None,
      Err(Some(error)) => panic!("{error}"),
    };
    assert_eq!(packet[opened.payload], number.to_be_bytes());
    if let Some(missing) = self.keys.missing() {
      self.bring(missing);
    }
    Some(opened.generation)
  }

  fn bring(&mut self, missing: u64) {
    self.generation += 1;
    assert_eq!(missing, self.generation);
    self.ours = next_secret(&self.ours);
    self.theirs = next_secret(&self.theirs);
    let next = packets(self.suite, &self.ours, &self.theirs);
    assert!(self.keys.bring_next(next));
  }
}

#[test]
fn both_ends_change_their_keys_over_a_real_library() {
  for suite in [Suite::Aes128Gcm, Suite::ChaCha20Poly1305] {
    let mut a = End::new(suite, [1; 32], [2; 32]);
    let mut b = End::new(suite, [2; 32], [1; 32]);
    let mut late: Vec<(u64, Vec<u8>)> = Vec::new();
    for number in 0..40u64 {
      let now = Time::from_nanos(number * 10_000_000);
      // Each packet of `a` has the keys behind those of the one before it.
      let packet = a.seal(now, number);
      let generation = b.open(now, number, &packet);
      assert_eq!(generation, Some(number));
      if let Some(missing) = a.keys.missing() {
        a.bring(missing);
      }
      let mut damaged = packet.clone();
      damaged[(number as usize) % packet.len()] ^= 0x10;
      assert_eq!(b.open(now, number, &damaged), None);
      // What `b` has sealed before it has heard of the change comes behind the answer.
      let answer = b.seal(now, 2 * number);
      assert_eq!(a.open(now, 2 * number, &answer), Some(number));
      a.keys.acked(now, number, number).unwrap();
      a.keys.want_change();
      if let Some((of, packet)) = late.pop() {
        assert_eq!(a.open(now, of, &packet), Some(number - 1));
      }
      let of = 2 * number + 1;
      late.push((of, b.seal(now, of)));
    }
  }
}

#[test]
fn a_token_over_a_real_library() {
  let crypto = server_secrets();
  let home: SocketAddr = "192.0.2.1:50000".parse().unwrap();
  let (first_id, given) = (id(FIRST_ID), id("f067a5502a4262b5"));
  let read = |crypto: &OverRing, token: &[u8], date| {
    read_token(crypto, token, home, &given, date, TokenAges::new())
  };
  let write = |salt: u8, purpose: &TokenFor| {
    let mut out = [0; MAX_TOKEN_LEN];
    let len = write_token(&crypto, &[salt; 16], purpose, home, 1_000, &mut out).unwrap();
    out[..len].to_vec()
  };
  let retry = write(
    1,
    &TokenFor::Retry {
      first_id,
      id: given,
    },
  );
  let address = write(2, &TokenFor::Address);
  assert_eq!(
    read(&crypto, &retry, 1_001),
    Some(Ok(Token::Retry { first_id }))
  );
  assert_eq!(read(&crypto, &retry, 1_016), Some(Err(InvalidToken)));
  let good = Some(Ok(Token::Address { salt: [2; 16] }));
  assert_eq!(read(&crypto, &address, 100_000), good);

  for token in [&retry, &address] {
    // Nobody reads in it where the client is.
    let ip = [192, 0, 2, 1];
    assert!(!token.windows(4).any(|octets| octets == ip));
    for octet in 0..token.len() {
      let mut changed = token.clone();
      changed[octet] ^= 1;
      assert_eq!(read(&crypto, &changed, 1_000), None, "octet {octet}");
    }
  }

  // The secret is changed, and later the old one is forgotten.
  let changed = OverRing(vec![[2; 32], [1; 32]]);
  assert_eq!(read(&changed, &address, 1_000), good);
  let forgotten = OverRing(vec![[2; 32]]);
  assert_eq!(read(&forgotten, &address, 1_000), None);
  assert_eq!(read(&forgotten, &retry, 1_000), None);
}

#[test]
fn a_reset_over_a_real_library() {
  let crypto = server_secrets();
  let ids = [id(FIRST_ID), id("8394c8f03e515709"), id("83")];
  let tokens = ids.map(|id| crypto.reset_token(&id));
  let mut out = [0; 60];
  for (index, id) in ids.iter().enumerate() {
    let chance = [0x77; RESET_CHANCE_LEN];
    let len = __keys::reset(&crypto, id, 1_200, &chance, &mut out).unwrap();
    for (other, token) in tokens.iter().enumerate() {
      assert_eq!(
        __keys::ends_with_one_of(&out[..len], &[*token]),
        other == index
      );
    }
    assert!(__keys::ends_with_one_of(&out[..len], &tokens));
    // The machine that takes over has the same secret, and nothing else.
    assert_eq!(server_secrets().reset_token(id), tokens[index]);
  }
}
