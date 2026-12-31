//! What `stormpetrel-proto` asks of a cryptographic library, over ring.

use ring::{
  aead::{
    AES_128_GCM, AES_256_GCM, Aad, Algorithm, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey,
    quic::{self, HeaderProtectionKey},
  },
  hkdf::{HKDF_SHA256, KeyType, Prk, Salt},
  hmac,
};
use stormpetrel_proto::{
  ConnectionId, Crypto, EndpointRole, HeaderKeys, KeyLimits, PacketKeys, RETRY_KEY, RETRY_NONCE,
  Refused, ResetToken, TAG_LEN,
};

/// RFC 9001 §5.2.
const INITIAL_SALT: [u8; 20] = [
  0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
  0xcc, 0xbb, 0x7f, 0x0a,
];

struct Len(usize);

impl KeyType for Len {
  fn len(&self) -> usize {
    self.0
  }
}

/// HKDF-Expand-Label of TLS 1.3 with SHA-256 and without a context (RFC 8446 §7.1).
pub(crate) fn expand_label<const N: usize>(secret: &Prk, label: &str) -> [u8; N] {
  let mut out = [0; N];
  let len = (N as u16).to_be_bytes();
  let label_len = [(b"tls13 ".len() + label.len()) as u8];
  let info = [&len[..], &label_len, b"tls13 ", label.as_bytes(), &[0]];
  let okm = secret.expand(&info, Len(N)).unwrap();
  okm.fill(&mut out).unwrap();
  out
}

/// The secrets that a client and a server make of the client's first ID (RFC 9001 §5.2).
pub(crate) fn initial_secrets(id: &ConnectionId) -> [[u8; 32]; 2] {
  let common = Salt::new(HKDF_SHA256, &INITIAL_SALT).extract(id.as_bytes());
  [
    expand_label(&common, "client in"),
    expand_label(&common, "server in"),
  ]
}

/// The secret of the next generation (RFC 9001 §6.1).
pub(crate) fn next_secret(secret: &[u8; 32]) -> [u8; 32] {
  expand_label(&Prk::new_less_safe(HKDF_SHA256, secret), "quic ku")
}

#[derive(Copy, Clone)]
pub(crate) enum Suite {
  Aes128Gcm,
  ChaCha20Poly1305,
}

/// Key, nonce and header key of one direction (RFC 9001 §5.1).
pub(crate) struct Derived {
  pub(crate) key: Vec<u8>,
  pub(crate) iv: [u8; 12],
  pub(crate) hp: Vec<u8>,
}

pub(crate) fn derive(suite: Suite, secret: &[u8; 32]) -> Derived {
  let secret = Prk::new_less_safe(HKDF_SHA256, secret);
  let iv = expand_label(&secret, "quic iv");
  match suite {
    Suite::Aes128Gcm => Derived {
      key: expand_label::<16>(&secret, "quic key").to_vec(),
      iv,
      hp: expand_label::<16>(&secret, "quic hp").to_vec(),
    },
    Suite::ChaCha20Poly1305 => Derived {
      key: expand_label::<32>(&secret, "quic key").to_vec(),
      iv,
      hp: expand_label::<32>(&secret, "quic hp").to_vec(),
    },
  }
}

struct Direction {
  key: LessSafeKey,
  iv: [u8; 12],
}

impl Direction {
  fn new(suite: Suite, secret: &[u8; 32]) -> Self {
    let algorithm = match suite {
      Suite::Aes128Gcm => &AES_128_GCM,
      Suite::ChaCha20Poly1305 => &CHACHA20_POLY1305,
    };
    let Derived { key, iv, .. } = derive(suite, secret);
    Self {
      key: less_safe(algorithm, &key),
      iv,
    }
  }

  fn nonce(&self, number: u64) -> Nonce {
    let mut nonce = self.iv;
    for (to, from) in nonce[4..].iter_mut().zip(number.to_be_bytes()) {
      *to ^= from;
    }
    Nonce::assume_unique_for_key(nonce)
  }
}

fn less_safe(algorithm: &'static Algorithm, key: &[u8]) -> LessSafeKey {
  LessSafeKey::new(UnboundKey::new(algorithm, key).unwrap())
}

/// Seals everything before the last 16 octets, and writes the tag there.
fn seal(key: &LessSafeKey, nonce: Nonce, aad: &[u8], octets: &mut [u8]) -> Result<(), Refused> {
  let (body, room) = octets.split_last_chunk_mut::<TAG_LEN>().ok_or(Refused)?;
  let tag = key
    .seal_in_place_separate_tag(nonce, Aad::from(aad), body)
    .map_err(|_| Refused)?;
  room.copy_from_slice(tag.as_ref());
  Ok(())
}

fn open(key: &LessSafeKey, nonce: Nonce, aad: &[u8], octets: &mut [u8]) -> Result<usize, Refused> {
  key
    .open_in_place(nonce, Aad::from(aad), octets)
    .map(|opened| opened.len())
    .map_err(|_| Refused)
}

pub(crate) struct RingPackets {
  ours: Direction,
  theirs: Direction,
}

impl PacketKeys for RingPackets {
  fn seal(&self, number: u64, header: &[u8], payload: &mut [u8]) -> Result<(), Refused> {
    seal(&self.ours.key, self.ours.nonce(number), header, payload)
  }

  fn open(&self, number: u64, header: &[u8], payload: &mut [u8]) -> Result<usize, Refused> {
    open(&self.theirs.key, self.theirs.nonce(number), header, payload)
  }

  fn limits(&self) -> KeyLimits {
    KeyLimits::new(1 << 23, 1 << 36)
  }
}

pub(crate) struct RingHeaders {
  ours: HeaderProtectionKey,
  theirs: HeaderProtectionKey,
}

impl HeaderKeys for RingHeaders {
  fn our_mask(&self, sample: &[u8; 16]) -> [u8; 5] {
    self.ours.new_mask(sample).unwrap()
  }

  fn their_mask(&self, sample: &[u8; 16]) -> [u8; 5] {
    self.theirs.new_mask(sample).unwrap()
  }
}

pub(crate) fn packets(suite: Suite, ours: &[u8; 32], theirs: &[u8; 32]) -> RingPackets {
  RingPackets {
    ours: Direction::new(suite, ours),
    theirs: Direction::new(suite, theirs),
  }
}

pub(crate) fn headers(suite: Suite, ours: &[u8; 32], theirs: &[u8; 32]) -> RingHeaders {
  let key = |secret| {
    let algorithm = match suite {
      Suite::Aes128Gcm => &quic::AES_128,
      Suite::ChaCha20Poly1305 => &quic::CHACHA20,
    };
    HeaderProtectionKey::new(algorithm, &derive(suite, secret).hp).unwrap()
  };
  RingHeaders {
    ours: key(ours),
    theirs: key(theirs),
  }
}

/// The secrets of a server. The first one seals, and all of them open.
pub(crate) struct OverRing(pub(crate) Vec<[u8; 32]>);

impl OverRing {
  fn token_key(secret: &[u8; 32], salt: &[u8; 16]) -> LessSafeKey {
    let key = Prk::new_less_safe(HKDF_SHA256, secret);
    let mut octets = [0; 32];
    let info: [&[u8]; 2] = [b"token", salt];
    let okm = key.expand(&info, Len(32)).unwrap();
    okm.fill(&mut octets).unwrap();
    less_safe(&AES_256_GCM, &octets)
  }
}

/// Each key seals once, for no salt comes twice.
fn no_nonce() -> Nonce {
  Nonce::assume_unique_for_key([0; 12])
}

impl Crypto for OverRing {
  type Packet = RingPackets;
  type Header = RingHeaders;

  fn initial(&self, id: &ConnectionId, side: EndpointRole) -> (RingHeaders, RingPackets) {
    let [client, server] = initial_secrets(id);
    let (ours, theirs) = match side {
      EndpointRole::Client => (client, server),
      EndpointRole::Server => (server, client),
    };
    let suite = Suite::Aes128Gcm;
    (
      headers(suite, &ours, &theirs),
      packets(suite, &ours, &theirs),
    )
  }

  fn retry_tag(&self, pseudo_packet: &[u8]) -> [u8; TAG_LEN] {
    let key = less_safe(&AES_128_GCM, &RETRY_KEY);
    let mut tag = [0; TAG_LEN];
    let nonce = Nonce::assume_unique_for_key(RETRY_NONCE);
    seal(&key, nonce, pseudo_packet, &mut tag).unwrap();
    tag
  }

  fn seal_token(&self, salt: &[u8; 16], octets: &mut [u8]) -> Result<(), Refused> {
    let secret = self.0.first().ok_or(Refused)?;
    seal(&Self::token_key(secret, salt), no_nonce(), &[], octets)
  }

  fn open_token(&self, salt: &[u8; 16], octets: &mut [u8]) -> Result<usize, Refused> {
    let sealed = octets.to_vec();
    for secret in &self.0 {
      octets.copy_from_slice(&sealed);
      if let Ok(len) = open(&Self::token_key(secret, salt), no_nonce(), &[], octets) {
        return Ok(len);
      }
    }
    Err(Refused)
  }

  fn reset_token(&self, id: &ConnectionId) -> ResetToken {
    let key = hmac::Key::new(hmac::HMAC_SHA256, &self.0[0]);
    let tag = hmac::sign(&key, id.as_bytes());
    ResetToken::new(*tag.as_ref().first_chunk().unwrap())
  }
}
