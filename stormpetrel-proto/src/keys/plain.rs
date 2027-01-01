//! Keys for simulations, fuzzers and tests. **They protect nothing.**
//!
//! A payload stays as it is, and its tag is a checksum over the key, the number, the header and
//! the payload. So a wrong key, a wrong number and a damaged octet are refused as in reality, a
//! run costs little and comes again from its seed, and a fuzzer gets to what lies behind the
//! opening.

use crate::{
  cid::ConnectionId,
  keys::{Crypto, HeaderKeys, KeyLimits, PacketKeys, Refused, ResetToken, TAG_LEN},
  packet::PacketType,
  transport_params::EndpointRole,
};

/// What a payload is overwritten with that does not open. A real library leaves nothing of use
/// there either.
const WRECKED: u8 = 0xdb;

/// Stirs numbers together, 16 octets at a time. The result is the same on every host.
#[derive(Copy, Clone)]
struct Stir(u64, u64);

impl Stir {
  const fn new(what_for: u64, secret: u64) -> Self {
    Self(0x9e37_79b9_7f4a_7c15, 0xd6e8_feb8_6659_fd93)
      .word(what_for)
      .word(secret)
  }

  /// Each step can be undone, so two inputs that differ in one word never end alike.
  const fn word(self, word: u64) -> Self {
    let mut a = (self.0 ^ word).wrapping_mul(0xff51_afd7_ed55_8ccd);
    a ^= a >> 32;
    let b = (self.1.rotate_left(23) ^ a).wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    Self(a, b ^ (b >> 29))
  }

  fn octets(self, octets: &[u8]) -> Self {
    let (words, rest) = octets.as_chunks::<8>();
    let mut last = [0u8; 8];
    for (to, from) in last.iter_mut().zip(rest) {
      *to = *from;
    }
    words
      .iter()
      .fold(self.word(octets.len() as u64), |stir, word| {
        stir.word(u64::from_le_bytes(*word))
      })
      .word(u64::from_le_bytes(last))
  }

  const fn finish(self) -> [u8; 16] {
    let Self(a, b) = self.word(0).word(0);
    (((a as u128) << 64) | b as u128).to_le_bytes()
  }
}

const fn side_code(side: EndpointRole) -> u64 {
  match side {
    EndpointRole::Client => 0,
    EndpointRole::Server => 1,
  }
}

const fn other(side: EndpointRole) -> EndpointRole {
  match side {
    EndpointRole::Client => EndpointRole::Server,
    EndpointRole::Server => EndpointRole::Client,
  }
}

const fn kind_code(kind: PacketType) -> u64 {
  match kind {
    PacketType::Initial => 0,
    PacketType::ZeroRtt => 1,
    PacketType::Handshake => 2,
    PacketType::OneRtt => 3,
  }
}

/// Writes the checksum of everything before the last 16 octets into them.
fn put_tag(stir: Stir, octets: &mut [u8]) -> Result<(), Refused> {
  let (body, tag) = octets.split_last_chunk_mut::<TAG_LEN>().ok_or(Refused)?;
  *tag = stir.octets(body).finish();
  Ok(())
}

/// Returns how many octets lie before a checksum that is right.
fn has_tag(stir: Stir, octets: &[u8]) -> Result<usize, Refused> {
  let (body, tag) = octets.split_last_chunk::<TAG_LEN>().ok_or(Refused)?;
  if *tag == stir.octets(body).finish() {
    Ok(body.len())
  } else {
    Err(Refused)
  }
}

/// A [`Crypto`] without any secret. **It protects nothing**, and is for simulations, fuzzers and
/// tests alone.
#[derive(Copy, Clone)]
pub struct Plain {
  secret: u64,
  old_secret: Option<u64>,
  limits: KeyLimits,
}

impl Plain {
  /// `secret` stands for the secret of an endpoint: another one does not open its tokens, and does
  /// not reset its connections.
  #[inline]
  pub const fn new(secret: u64) -> Self {
    Self {
      secret,
      old_secret: None,
      limits: KeyLimits::new(1 << 23, 1 << 52),
    }
  }

  /// Opens tokens of an endpoint with this secret too.
  #[must_use]
  #[inline]
  pub const fn with_old_secret(mut self, secret: u64) -> Self {
    self.old_secret = Some(secret);
    self
  }

  /// Sets how often each key may be used, so that a run reaches the end of one. Those of
  /// AES-128-GCM by default.
  #[must_use]
  #[inline]
  pub const fn with_limits(mut self, limits: KeyLimits) -> Self {
    self.limits = limits;
    self
  }

  /// Returns the keys of `side` at any level: what TLS would bring forth, for a connection on
  /// which both sides have agreed on `shared`.
  #[inline]
  pub const fn keys(
    &self,
    kind: PacketType,
    side: EndpointRole,
    shared: u64,
  ) -> (PlainHeader, PlainPacket) {
    (
      PlainHeader { shared, kind, side },
      PlainPacket {
        shared,
        kind,
        side,
        generation: 0,
        limits: self.limits,
      },
    )
  }
}

impl Crypto for Plain {
  type Packet = PlainPacket;
  type Header = PlainHeader;

  fn initial(&self, id: &ConnectionId, side: EndpointRole) -> (PlainHeader, PlainPacket) {
    let [a, b, c, d, e, f, g, h, ..] = Stir::new(1, 0).octets(id.as_bytes()).finish();
    let shared = u64::from_le_bytes([a, b, c, d, e, f, g, h]);
    self.keys(PacketType::Initial, side, shared)
  }

  fn retry_tag(&self, pseudo_packet: &[u8]) -> [u8; TAG_LEN] {
    Stir::new(2, 0).octets(pseudo_packet).finish()
  }

  fn seal_token(&self, salt: &[u8; 16], octets: &mut [u8]) -> Result<(), Refused> {
    put_tag(Stir::new(3, self.secret).octets(salt), octets)
  }

  fn open_token(&self, salt: &[u8; 16], octets: &mut [u8]) -> Result<usize, Refused> {
    let opened = [Some(self.secret), self.old_secret]
      .into_iter()
      .flatten()
      .find_map(|secret| has_tag(Stir::new(3, secret).octets(salt), octets).ok());
    if opened.is_none() {
      octets.fill(WRECKED);
    }
    opened.ok_or(Refused)
  }

  fn reset_token(&self, id: &ConnectionId) -> ResetToken {
    ResetToken::new(Stir::new(4, self.secret).octets(id.as_bytes()).finish())
  }
}

/// The keys of [`Plain`] for packets. **They protect nothing.**
#[derive(Copy, Clone)]
pub struct PlainPacket {
  shared: u64,
  kind: PacketType,
  side: EndpointRole,
  generation: u64,
  limits: KeyLimits,
}

impl PlainPacket {
  /// Returns the next generation of these keys.
  #[must_use]
  #[inline]
  pub const fn next_generation(&self) -> Self {
    Self {
      generation: self.generation.wrapping_add(1),
      ..*self
    }
  }

  /// What `sender` puts under a packet. Early data goes from the client to the server alone.
  fn stir(&self, sender: EndpointRole, number: u64, header: &[u8]) -> Result<Stir, Refused> {
    if self.kind.is_zero_rtt() && sender.is_server() {
      return Err(Refused);
    }
    Ok(
      Stir::new(5, self.shared)
        .word(kind_code(self.kind))
        .word(side_code(sender))
        .word(self.generation)
        .word(number)
        .octets(header),
    )
  }
}

impl PacketKeys for PlainPacket {
  fn seal(&self, number: u64, header: &[u8], payload: &mut [u8]) -> Result<(), Refused> {
    put_tag(self.stir(self.side, number, header)?, payload)
  }

  fn open(&self, number: u64, header: &[u8], payload: &mut [u8]) -> Result<usize, Refused> {
    let opened = self
      .stir(other(self.side), number, header)
      .and_then(|stir| has_tag(stir, payload));
    if opened.is_err() {
      payload.fill(WRECKED);
    }
    opened
  }

  fn limits(&self) -> KeyLimits {
    self.limits
  }
}

/// The keys of [`Plain`] for headers. **They protect nothing.**
#[derive(Copy, Clone)]
pub struct PlainHeader {
  shared: u64,
  kind: PacketType,
  side: EndpointRole,
}

impl PlainHeader {
  fn mask(&self, sender: EndpointRole, sample: &[u8; 16]) -> [u8; 5] {
    let [a, b, c, d, e, ..] = Stir::new(6, self.shared)
      .word(kind_code(self.kind))
      .word(side_code(sender))
      .octets(sample)
      .finish();
    [a, b, c, d, e]
  }
}

impl HeaderKeys for PlainHeader {
  fn our_mask(&self, sample: &[u8; 16]) -> [u8; 5] {
    self.mask(self.side, sample)
  }

  fn their_mask(&self, sample: &[u8; 16]) -> [u8; 5] {
    self.mask(other(self.side), sample)
  }
}

#[cfg(test)]
mod tests;
