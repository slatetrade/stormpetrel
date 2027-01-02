//! `stormpetrel_proto::Crypto` implementation backed by `rustls::quic` and `ring`.

#![allow(dead_code)]

use std::{fmt, sync::Arc};

use ring::{aead, hmac};
use rustls::quic::{
  DirectionalKeys, HeaderProtectionKey, Keys, PacketKey, PacketKeySet, Version as QuicVersion,
};
use stormpetrel_proto::{
  ConnectionId, Crypto, EndpointRole, HeaderKeys, KeyLimits, PacketKeys, RETRY_KEY, RETRY_NONCE,
  Refused, ResetToken, TAG_LEN,
};

use crate::counting;

/// Header protection key pair wrapping `rustls::quic::HeaderProtectionKey`.
pub struct OurHeaderKeys {
  local: Option<Box<dyn HeaderProtectionKey>>,
  remote: Option<Box<dyn HeaderProtectionKey>>,
}

impl fmt::Debug for OurHeaderKeys {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("OurHeaderKeys(..)")
  }
}

/// Extracts the 5-octet header protection mask from `key` for `sample`.
///
/// Passes a short-header sentinel first octet (`0x03`, selecting 5 mask bits
/// and a 4-octet packet number) and four zero octets into `encrypt_in_place`;
/// XORing back `0x03` yields the low five bits of `mask[0]` alongside the four
/// packet-number mask octets.
fn mask_from(key: &dyn HeaderProtectionKey, sample: &[u8; 16]) -> [u8; 5] {
  let mut first = 0x03u8;
  let mut number = [0u8; 4];
  key
    .encrypt_in_place(sample, &mut first, &mut number)
    .expect("16-octet sample and 4-octet packet number");
  [first ^ 0x03, number[0], number[1], number[2], number[3]]
}

impl HeaderKeys for OurHeaderKeys {
  fn our_mask(&self, sample: &[u8; 16]) -> [u8; 5] {
    self
      .local
      .as_deref()
      .map_or([0; 5], |key| mask_from(key, sample))
  }

  fn their_mask(&self, sample: &[u8; 16]) -> [u8; 5] {
    self
      .remote
      .as_deref()
      .map_or([0; 5], |key| mask_from(key, sample))
  }
}

/// Packet protection key pair wrapping `rustls::quic::PacketKey`.
pub struct OurPacketKeys {
  local: Option<Box<dyn PacketKey>>,
  remote: Option<Box<dyn PacketKey>>,
}

impl fmt::Debug for OurPacketKeys {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("OurPacketKeys(..)")
  }
}

impl PacketKeys for OurPacketKeys {
  fn seal(&self, number: u64, header: &[u8], payload: &mut [u8]) -> Result<(), Refused> {
    let key = self.local.as_deref().ok_or(Refused)?;
    if payload.len() < TAG_LEN {
      return Err(Refused);
    }
    let split = payload.len() - TAG_LEN;
    let (body, tag_out) = payload.split_at_mut(split);
    let tag = key
      .encrypt_in_place(number, header, body)
      .map_err(|_| Refused)?;
    if tag.as_ref().len() != TAG_LEN {
      return Err(Refused);
    }
    tag_out.copy_from_slice(tag.as_ref());
    Ok(())
  }

  fn open(&self, number: u64, header: &[u8], payload: &mut [u8]) -> Result<usize, Refused> {
    let key = self.remote.as_deref().ok_or(Refused)?;
    let plain = key
      .decrypt_in_place(number, header, payload)
      .map_err(|_| Refused)?;
    Ok(plain.len())
  }

  fn limits(&self) -> KeyLimits {
    let sealed = self
      .local
      .as_deref()
      .map_or(0, |k| k.confidentiality_limit());
    let failed = self
      .remote
      .as_deref()
      .map_or(u64::MAX, |k| k.integrity_limit());
    KeyLimits::new(sealed, failed)
  }
}

/// Splits a bidirectional `rustls::quic::Keys` into header and packet keys.
pub fn from_keys(keys: Keys) -> (OurHeaderKeys, OurPacketKeys) {
  (
    OurHeaderKeys {
      local: Some(keys.local.header),
      remote: Some(keys.remote.header),
    },
    OurPacketKeys {
      local: Some(keys.local.packet),
      remote: Some(keys.remote.packet),
    },
  )
}

/// Wraps updated 1-RTT packet keys from `rustls::quic::Secrets::next_packet_keys`.
pub fn from_packet_key_set(keys: PacketKeySet) -> OurPacketKeys {
  OurPacketKeys {
    local: Some(keys.local),
    remote: Some(keys.remote),
  }
}

/// Wraps unidirectional local (client 0-RTT) keys.
pub fn from_directional_local(keys: DirectionalKeys) -> (OurHeaderKeys, OurPacketKeys) {
  (
    OurHeaderKeys {
      local: Some(keys.header),
      remote: None,
    },
    OurPacketKeys {
      local: Some(keys.packet),
      remote: None,
    },
  )
}

/// Wraps unidirectional remote (server 0-RTT) keys.
pub fn from_directional_remote(keys: DirectionalKeys) -> (OurHeaderKeys, OurPacketKeys) {
  (
    OurHeaderKeys {
      local: None,
      remote: Some(keys.header),
    },
    OurPacketKeys {
      local: None,
      remote: Some(keys.packet),
    },
  )
}

struct OurCryptoInner {
  retry_key: aead::LessSafeKey,
  reset_key: hmac::Key,
}

/// `stormpetrel_proto::Crypto` over `rustls::quic` and `ring`.
#[derive(Clone)]
pub struct OurCrypto(Arc<OurCryptoInner>);

impl fmt::Debug for OurCrypto {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("OurCrypto(..)")
  }
}

impl OurCrypto {
  /// Creates an instance with `reset_secret` as the HMAC-SHA256 key for
  /// stateless reset tokens.
  pub fn new(reset_secret: &[u8]) -> Self {
    let unbound =
      aead::UnboundKey::new(&aead::AES_128_GCM, &RETRY_KEY).expect("RETRY_KEY is 16 octets");
    Self(Arc::new(OurCryptoInner {
      retry_key: aead::LessSafeKey::new(unbound),
      reset_key: hmac::Key::new(hmac::HMAC_SHA256, reset_secret),
    }))
  }
}

impl Crypto for OurCrypto {
  type Packet = OurPacketKeys;
  type Header = OurHeaderKeys;

  fn initial(&self, id: &ConnectionId, side: EndpointRole) -> (Self::Header, Self::Packet) {
    counting::in_tls_scope(|| {
      let suite = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
        .tls13()
        .expect("TLS 1.3 AES-128-GCM suite");
      let quic = suite.quic.expect("QUIC algorithm");
      let rside = match side {
        EndpointRole::Client => rustls::Side::Client,
        EndpointRole::Server => rustls::Side::Server,
      };
      let keys = Keys::initial(QuicVersion::V1, suite, quic, id.as_bytes(), rside);
      from_keys(keys)
    })
  }

  fn retry_tag(&self, pseudo_packet: &[u8]) -> [u8; TAG_LEN] {
    let nonce = aead::Nonce::assume_unique_for_key(RETRY_NONCE);
    let mut empty = [];
    let tag = self
      .0
      .retry_key
      .seal_in_place_separate_tag(nonce, aead::Aad::from(pseudo_packet), &mut empty)
      .expect("AES-128-GCM retry tag");
    tag.as_ref().try_into().expect("16-octet AEAD tag")
  }

  fn seal_token(&self, _salt: &[u8; 16], _octets: &mut [u8]) -> Result<(), Refused> {
    Err(Refused)
  }

  fn open_token(&self, _salt: &[u8; 16], _octets: &mut [u8]) -> Result<usize, Refused> {
    Err(Refused)
  }

  fn reset_token(&self, id: &ConnectionId) -> ResetToken {
    let tag = hmac::sign(&self.0.reset_key, id.as_bytes());
    let octets: [u8; 16] = tag.as_ref()[..16]
      .try_into()
      .expect("HMAC-SHA256 output is 32 octets");
    ResetToken::new(octets)
  }
}

#[cfg(test)]
mod tests {
  use rustls::{
    SupportedCipherSuite,
    crypto::ring::cipher_suite::{
      TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
    },
    pki_types::ServerName,
    quic::{
      ClientConnection, HeaderProtectionKey, KeyChange, Keys, PacketKey, ServerConnection,
      Version as QuicVersion,
    },
  };
  use stormpetrel_proto::{
    ConnectionId, Crypto, EndpointRole, HeaderKeys, KeyLimits, PacketKeys, Refused, TAG_LEN,
  };

  use super::{
    OurCrypto, OurHeaderKeys, OurPacketKeys, from_directional_local, from_directional_remote,
    from_keys, from_packet_key_set,
  };
  use crate::tls_fixture::TlsFixture;

  fn apply_mask(mask: [u8; 5], first: &mut u8, pn: &mut [u8]) {
    let bits = if *first & 0x80 != 0 { 0x0f } else { 0x1f };
    let pn_len = ((*first & 0x03) as usize) + 1;
    *first ^= mask[0] & bits;
    for i in 0..pn_len {
      pn[i] ^= mask[1 + i];
    }
  }

  fn assert_masks_equal(ours: [u8; 5], rustls_key: &dyn HeaderProtectionKey, sample: &[u8; 16]) {
    for &base_first in &[0xc0u8, 0xe0u8, 0x40u8, 0x44u8] {
      for pn_bits in 0u8..4 {
        let pn_len = (pn_bits as usize) + 1;
        let orig_first = base_first | pn_bits;
        let orig_pn = [0x12u8, 0x34, 0x56, 0x78];

        let mut f_ours = orig_first;
        let mut p_ours = orig_pn;
        apply_mask(ours, &mut f_ours, &mut p_ours[..pn_len]);

        let mut f_rustls = orig_first;
        let mut p_rustls = orig_pn;
        rustls_key
          .encrypt_in_place(sample, &mut f_rustls, &mut p_rustls[..pn_len])
          .expect("rustls encrypt_in_place");

        assert_eq!(f_ours, f_rustls, "first octet mismatch for {orig_first:#x}");
        assert_eq!(
          &p_ours[..pn_len],
          &p_rustls[..pn_len],
          "pn mismatch for len {pn_len}"
        );

        // Verify unmasking via rustls decrypt_in_place restores exact original bytes.
        rustls_key
          .decrypt_in_place(sample, &mut f_ours, &mut p_ours[..pn_len])
          .expect("rustls decrypt_in_place");
        assert_eq!(f_ours, orig_first);
        assert_eq!(&p_ours[..pn_len], &orig_pn[..pn_len]);
      }
    }
  }

  fn assert_packet_interop(
    our_keys: &OurPacketKeys,
    peer_rustls_local: &dyn PacketKey,
    peer_rustls_remote: &dyn PacketKey,
  ) {
    let header = b"\xc3\x00\x00\x00\x01\x08abcdefgh\x00\x00\x00\x05";
    let plaintext = b"stormpetrel-rustls-quic-interop-payload-0123456789";

    for pn in [0u64, 1, 42, 0x0123_4567] {
      // 1. OurPacketKeys::seal -> rustls PacketKey::decrypt_in_place
      let mut buf = Vec::with_capacity(plaintext.len() + TAG_LEN);
      buf.extend_from_slice(plaintext);
      buf.resize(plaintext.len() + TAG_LEN, 0);
      our_keys.seal(pn, header, &mut buf).expect("our seal");

      let mut bad_tag = buf.clone();
      *bad_tag.last_mut().unwrap() ^= 0x01;
      assert!(
        peer_rustls_remote
          .decrypt_in_place(pn, header, &mut bad_tag)
          .is_err()
      );

      let mut opened_buf = buf.clone();
      let opened = peer_rustls_remote
        .decrypt_in_place(pn, header, &mut opened_buf)
        .expect("rustls open of our seal");
      assert_eq!(opened, plaintext);

      // 2. rustls PacketKey::encrypt_in_place -> OurPacketKeys::open
      let mut rbuf = plaintext.to_vec();
      let tag = peer_rustls_local
        .encrypt_in_place(pn, header, &mut rbuf)
        .expect("rustls seal");
      rbuf.extend_from_slice(tag.as_ref());

      let mut bad_our = rbuf.clone();
      bad_our[0] ^= 0x80;
      assert_eq!(our_keys.open(pn, header, &mut bad_our), Err(Refused));

      let len = our_keys
        .open(pn, header, &mut rbuf)
        .expect("our open of rustls seal");
      assert_eq!(&rbuf[..len], plaintext);
    }

    // Too-short payload refused cleanly.
    let mut short = [0u8; TAG_LEN - 1];
    assert_eq!(our_keys.seal(99, header, &mut short), Err(Refused));
    assert_eq!(our_keys.open(99, header, &mut short), Err(Refused));
  }

  fn assert_header_interop(
    our_hdr: &OurHeaderKeys,
    our_rustls_local: &dyn HeaderProtectionKey,
    our_rustls_remote: &dyn HeaderProtectionKey,
  ) {
    for sample in [[0x00u8; 16], [0xffu8; 16], *b"0123456789abcdef"] {
      assert_masks_equal(our_hdr.our_mask(&sample), our_rustls_local, &sample);
      assert_masks_equal(our_hdr.their_mask(&sample), our_rustls_remote, &sample);
    }
  }

  #[allow(deprecated)]
  fn handshake_rustls_keys(
    suite: SupportedCipherSuite,
    seed: u64,
  ) -> (
    (Keys, Keys),
    (Keys, Keys),
    (rustls::quic::Secrets, rustls::quic::Secrets),
  ) {
    let fx = TlsFixture::new_with_suite(seed, suite);
    let client_params = vec![0x01, 0x01, 0x0a]; // dummy TP bytes for pure TLS handshake
    let server_params = vec![0x01, 0x01, 0x0a];
    let mut client = ClientConnection::new(
      fx.client_tls,
      QuicVersion::V1,
      ServerName::try_from("localhost").unwrap(),
      client_params,
    )
    .expect("rustls quic client");
    let mut server =
      ServerConnection::new(fx.server_tls, QuicVersion::V1, server_params).expect("rustls server");

    let mut c_hs = None;
    let mut s_hs = None;
    let mut c_1rtt = None;
    let mut s_1rtt = None;

    for _ in 0..16 {
      let mut c_out = Vec::new();
      while let Some(kc) = client.write_hs(&mut c_out) {
        if !c_out.is_empty() {
          server.read_hs(&c_out).expect("server read_hs");
          c_out.clear();
        }
        match kc {
          KeyChange::Handshake { keys } => c_hs = Some(keys),
          KeyChange::OneRtt { keys, next } => c_1rtt = Some((keys, next)),
        }
      }
      if !c_out.is_empty() {
        server.read_hs(&c_out).expect("server read_hs");
      }

      let mut s_out = Vec::new();
      while let Some(kc) = server.write_hs(&mut s_out) {
        if !s_out.is_empty() {
          client.read_hs(&s_out).expect("client read_hs");
          s_out.clear();
        }
        match kc {
          KeyChange::Handshake { keys } => s_hs = Some(keys),
          KeyChange::OneRtt { keys, next } => s_1rtt = Some((keys, next)),
        }
      }
      if !s_out.is_empty() {
        client.read_hs(&s_out).expect("client read_hs");
      }

      if !client.is_handshaking() && !server.is_handshaking() {
        break;
      }
    }

    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert_eq!(
      client.negotiated_cipher_suite().expect("client suite"),
      suite
    );
    assert_eq!(
      server.negotiated_cipher_suite().expect("server suite"),
      suite
    );

    let (c_1k, c_next) = c_1rtt.expect("client 1-rtt");
    let (s_1k, s_next) = s_1rtt.expect("server 1-rtt");
    (
      (c_hs.expect("client hs"), s_hs.expect("server hs")),
      (c_1k, s_1k),
      (c_next, s_next),
    )
  }

  #[test]
  fn initial_keys_retry_tag_reset_token_and_tokens_refused() {
    let crypto = OurCrypto::new(b"test-stateless-reset-secret-key!");
    let dcid = ConnectionId::from_slice(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]).unwrap();

    let aes128 = TLS13_AES_128_GCM_SHA256.tls13().unwrap();
    let quic = aes128.quic.unwrap();

    // Verify both roles at Initial level against rustls directly.
    for (role, our_rside, peer_rside) in [
      (
        EndpointRole::Client,
        rustls::Side::Client,
        rustls::Side::Server,
      ),
      (
        EndpointRole::Server,
        rustls::Side::Server,
        rustls::Side::Client,
      ),
    ] {
      let (our_hdr, our_pkt) = crypto.initial(&dcid, role);
      let same_rustls = Keys::initial(QuicVersion::V1, aes128, quic, dcid.as_bytes(), our_rside);
      let peer_rustls = Keys::initial(QuicVersion::V1, aes128, quic, dcid.as_bytes(), peer_rside);

      assert_eq!(
        our_pkt.limits(),
        KeyLimits::new(
          same_rustls.local.packet.confidentiality_limit(),
          same_rustls.remote.packet.integrity_limit(),
        )
      );
      assert_packet_interop(
        &our_pkt,
        peer_rustls.local.packet.as_ref(),
        peer_rustls.remote.packet.as_ref(),
      );
      assert_header_interop(
        &our_hdr,
        same_rustls.local.header.as_ref(),
        same_rustls.remote.header.as_ref(),
      );
    }

    // RFC 9001 Appendix A.4 Retry integrity tag vector.
    let retry_without_tag: &[u8] = &[
      0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5,
      0x74, 0x6f, 0x6b, 0x65, 0x6e,
    ];
    let mut pseudo = Vec::with_capacity(1 + dcid.len() + retry_without_tag.len());
    pseudo.push(dcid.len() as u8);
    pseudo.extend_from_slice(dcid.as_bytes());
    pseudo.extend_from_slice(retry_without_tag);
    let expected_tag: [u8; TAG_LEN] = [
      0x04, 0xa2, 0x65, 0xba, 0x2e, 0xff, 0x4d, 0x82, 0x90, 0x58, 0xfb, 0x3f, 0x0f, 0x24, 0x96,
      0xba,
    ];
    assert_eq!(crypto.retry_tag(&pseudo), expected_tag);

    // Reset tokens are deterministic per CID and distinct across CIDs.
    let cid_a = ConnectionId::from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
    let cid_b = ConnectionId::from_slice(&[1, 2, 3, 4, 5, 6, 7, 9]).unwrap();
    assert_eq!(crypto.reset_token(&cid_a), crypto.reset_token(&cid_a));
    assert_ne!(crypto.reset_token(&cid_a), crypto.reset_token(&cid_b));

    // Token sealing/opening is unused here and returns Err(Refused).
    let mut buf = [0u8; 32];
    assert_eq!(crypto.seal_token(&[7; 16], &mut buf), Err(Refused));
    assert_eq!(crypto.open_token(&[7; 16], &mut buf), Err(Refused));

    // Unidirectional 0-RTT wrappers refuse the inactive direction and interop on the active one.
    let c_init = Keys::initial(
      QuicVersion::V1,
      aes128,
      quic,
      dcid.as_bytes(),
      rustls::Side::Client,
    );
    let s_init = Keys::initial(
      QuicVersion::V1,
      aes128,
      quic,
      dcid.as_bytes(),
      rustls::Side::Server,
    );
    let (local_hdr, local_pkt) = from_directional_local(c_init.local);
    let (remote_hdr, remote_pkt) = from_directional_remote(s_init.remote);
    let mut one_way = vec![0x42u8; 12 + TAG_LEN];
    local_pkt.seal(7, b"hdr", &mut one_way).expect("local seal");
    assert_eq!(local_pkt.open(7, b"hdr", &mut one_way), Err(Refused));
    assert_eq!(remote_pkt.seal(7, b"hdr", &mut one_way), Err(Refused));
    let opened_len = remote_pkt
      .open(7, b"hdr", &mut one_way)
      .expect("remote open");
    assert_eq!(&one_way[..opened_len], &[0x42u8; 12]);
    assert_eq!(
      local_hdr.our_mask(&[0x55; 16]),
      remote_hdr.their_mask(&[0x55; 16])
    );
  }

  #[test]
  fn all_levels_both_roles_all_three_suites_interop_and_masks() {
    let suites = [
      TLS13_AES_128_GCM_SHA256,
      TLS13_AES_256_GCM_SHA384,
      TLS13_CHACHA20_POLY1305_SHA256,
    ];

    for (idx, suite) in suites.into_iter().enumerate() {
      let seed = 0x5017_0000 + (idx as u64);

      // ── Role 1: Our client keys <-> raw rustls server keys (same handshake) ──
      {
        let ((c_hs, s_hs), (c_1rtt, s_1rtt), (mut c_next, mut s_next)) =
          handshake_rustls_keys(suite, seed);

        // Handshake level
        let c_hs_limits = KeyLimits::new(
          c_hs.local.packet.confidentiality_limit(),
          c_hs.remote.packet.integrity_limit(),
        );
        let (c_hs_h, c_hs_p) = from_keys(c_hs);
        assert_eq!(c_hs_p.limits(), c_hs_limits);
        assert_packet_interop(
          &c_hs_p,
          s_hs.local.packet.as_ref(),
          s_hs.remote.packet.as_ref(),
        );
        // Client local header key matches server remote header key, and vice versa.
        assert_header_interop(
          &c_hs_h,
          s_hs.remote.header.as_ref(),
          s_hs.local.header.as_ref(),
        );

        // 1-RTT generation 0
        let c_1_limits = KeyLimits::new(
          c_1rtt.local.packet.confidentiality_limit(),
          c_1rtt.remote.packet.integrity_limit(),
        );
        let (c_1_h, c_1_p) = from_keys(c_1rtt);
        assert_eq!(c_1_p.limits(), c_1_limits);
        assert_packet_interop(
          &c_1_p,
          s_1rtt.local.packet.as_ref(),
          s_1rtt.remote.packet.as_ref(),
        );
        assert_header_interop(
          &c_1_h,
          s_1rtt.remote.header.as_ref(),
          s_1rtt.local.header.as_ref(),
        );

        // 1-RTT key updates (generations 1 and 2)
        for _gen in 1..=2 {
          let c_upd_our = from_packet_key_set(c_next.next_packet_keys());
          let s_upd_raw = s_next.next_packet_keys();
          assert_packet_interop(
            &c_upd_our,
            s_upd_raw.local.as_ref(),
            s_upd_raw.remote.as_ref(),
          );
        }
      }

      // ── Role 2: Our server keys <-> raw rustls client keys (same handshake) ──
      {
        let ((c_hs, s_hs), (c_1rtt, s_1rtt), (mut c_next, mut s_next)) =
          handshake_rustls_keys(suite, seed + 100);

        // Handshake level
        let s_hs_limits = KeyLimits::new(
          s_hs.local.packet.confidentiality_limit(),
          s_hs.remote.packet.integrity_limit(),
        );
        let (s_hs_h, s_hs_p) = from_keys(s_hs);
        assert_eq!(s_hs_p.limits(), s_hs_limits);
        assert_packet_interop(
          &s_hs_p,
          c_hs.local.packet.as_ref(),
          c_hs.remote.packet.as_ref(),
        );
        assert_header_interop(
          &s_hs_h,
          c_hs.remote.header.as_ref(),
          c_hs.local.header.as_ref(),
        );

        // 1-RTT generation 0
        let s_1_limits = KeyLimits::new(
          s_1rtt.local.packet.confidentiality_limit(),
          s_1rtt.remote.packet.integrity_limit(),
        );
        let (s_1_h, s_1_p) = from_keys(s_1rtt);
        assert_eq!(s_1_p.limits(), s_1_limits);
        assert_packet_interop(
          &s_1_p,
          c_1rtt.local.packet.as_ref(),
          c_1rtt.remote.packet.as_ref(),
        );
        assert_header_interop(
          &s_1_h,
          c_1rtt.remote.header.as_ref(),
          c_1rtt.local.header.as_ref(),
        );

        // 1-RTT key updates (generations 1 and 2)
        for _gen in 1..=2 {
          let s_upd_our = from_packet_key_set(s_next.next_packet_keys());
          let c_upd_raw = c_next.next_packet_keys();
          assert_packet_interop(
            &s_upd_our,
            c_upd_raw.local.as_ref(),
            c_upd_raw.remote.as_ref(),
          );
        }
      }
    }
  }
}
