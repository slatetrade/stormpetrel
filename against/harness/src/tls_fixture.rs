//! Deterministic `rustls` fixture (fixed Ed25519 certificate chain, fixed
//! clock, and seeded RNG provider) for `handshake_rustls` and `bulk_rustls`.

use std::{
  sync::{Arc, Mutex},
  time::Duration,
};

use rustls::{
  RootCertStore,
  crypto::{GetRandomFailed, SecureRandom},
  pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime},
  time_provider::TimeProvider,
};

/// Fixed RFC 8410 Ed25519 PKCS#8 v1 private key DER (deterministic test key).
const FIXED_ED25519_PKCS8: [u8; 48] = [
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
  0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x10,
  0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f, 0x1e,
];

/// Second fixed RFC 8410 Ed25519 PKCS#8 v1 private key DER for an unrelated root CA.
#[cfg(test)]
const FIXED_OTHER_ED25519_PKCS8: [u8; 48] = [
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
  0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18, 0x29, 0x3a, 0x4b, 0x5c, 0x6d, 0x7e, 0x8f, 0x90,
  0x91, 0x82, 0x73, 0x64, 0x55, 0x46, 0x37, 0x28, 0x19, 0x0a, 0xfb, 0xec, 0xdd, 0xce, 0xbf, 0xae,
];

/// Fixed wall clock for certificate validation (`2026-06-01T00:00:00Z`).
#[derive(Debug)]
struct FixedClock;

impl TimeProvider for FixedClock {
  fn current_time(&self) -> Option<UnixTime> {
    Some(UnixTime::since_unix_epoch(Duration::from_secs(
      1_780_272_000,
    )))
  }
}

#[derive(Debug)]
struct SeededRandom(Mutex<u64>);

impl SeededRandom {
  fn reset(&self, seed: u64) {
    *self.0.lock().expect("rng lock") = seed;
  }
}

impl SecureRandom for SeededRandom {
  fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
    let mut guard = self.0.lock().map_err(|_| GetRandomFailed)?;
    let mut state = *guard;
    for chunk in buf.chunks_mut(8) {
      state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
      let mut z = state;
      z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
      z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
      let word = (z ^ (z >> 31)).to_le_bytes();
      let n = chunk.len();
      chunk.copy_from_slice(&word[..n]);
    }
    *guard = state;
    Ok(())
  }
}

static SEEDED_RNG: SeededRandom = SeededRandom(Mutex::new(0x5eed_cafe_beef_0001));

/// Deterministic `rustls` client and server configurations sharing a seeded
/// provider and fixed self-signed Ed25519 certificate for `"localhost"`.
pub struct TlsFixture {
  pub client_tls: Arc<rustls::ClientConfig>,
  pub server_tls: Arc<rustls::ServerConfig>,
  #[cfg(test)]
  pub server_cert_der_len: usize,
}

fn build_cert(
  key_pkcs8: &[u8],
  extra_sans: usize,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
  let key_pair = rcgen::KeyPair::try_from(key_pkcs8).expect("fixed ed25519 pkcs8");
  let mut names = Vec::with_capacity(1 + extra_sans);
  names.push("localhost".to_owned());
  for i in 0..extra_sans {
    names.push(format!("alt-{i:03}.example.test"));
  }
  let mut params = rcgen::CertificateParams::new(names).expect("certificate params");
  params.serial_number = Some(rcgen::SerialNumber::from(1u64));
  params.not_before = rcgen::date_time_ymd(2025, 1, 1);
  params.not_after = rcgen::date_time_ymd(2035, 1, 1);
  let cert = params.self_signed(&key_pair).expect("self-signed cert");
  let cert_der: CertificateDer<'static> = cert.der().clone().into_owned();
  let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pkcs8.to_vec()));
  (cert_der, key_der)
}

fn build_fixture(
  seed: u64,
  extra_sans: usize,
  only_suite: Option<rustls::SupportedCipherSuite>,
) -> TlsFixture {
  SEEDED_RNG.reset(seed);

  let (cert_der, key_der) = build_cert(&FIXED_ED25519_PKCS8, extra_sans);
  #[cfg(test)]
  let server_cert_der_len = cert_der.len();

  #[allow(deprecated)]
  let mut provider = rustls::crypto::ring::default_provider();
  provider.secure_random = &SEEDED_RNG;
  if let Some(suite) = only_suite {
    let aes128 = rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256;
    if suite == aes128 {
      provider.cipher_suites = vec![suite];
    } else {
      // rustls::quic requires AES-128-GCM-SHA256 in the provider for Initial
      // packets; placing `suite` first causes both peers to negotiate it.
      provider.cipher_suites = vec![suite, aes128];
    }
  }
  let provider = Arc::new(provider);
  let clock: Arc<dyn TimeProvider> = Arc::new(FixedClock);

  let mut roots = RootCertStore::empty();
  roots.add(cert_der.clone()).expect("add root cert");

  let mut client_tls = rustls::ClientConfig::builder_with_details(provider.clone(), clock.clone())
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("tls13")
    .with_root_certificates(roots)
    .with_no_client_auth();
  client_tls.alpn_protocols = vec![b"bench".to_vec()];

  let mut server_tls = rustls::ServerConfig::builder_with_details(provider, clock)
    .with_protocol_versions(&[&rustls::version::TLS13])
    .expect("tls13")
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .expect("server cert");
  server_tls.alpn_protocols = vec![b"bench".to_vec()];

  TlsFixture {
    client_tls: Arc::new(client_tls),
    server_tls: Arc::new(server_tls),
    #[cfg(test)]
    server_cert_der_len,
  }
}

impl TlsFixture {
  /// Resets the shared deterministic RNG to `seed`.
  pub fn reset_rng(seed: u64) {
    SEEDED_RNG.reset(seed);
  }

  /// Builds the fixture and resets the seeded RNG to `seed`.
  pub fn new(seed: u64) -> Self {
    build_fixture(seed, 0, None)
  }

  /// Builds a fixture whose server certificate exceeds 2,000 DER octets (via
  /// additional SAN entries) so the server's first flight spans multiple
  /// QUIC datagrams.
  #[cfg(test)]
  pub fn new_large_cert(seed: u64) -> Self {
    let fx = build_fixture(seed, 90, None);
    assert!(
      fx.server_cert_der_len >= 2_000,
      "large cert must be at least 2,000 octets, got {}",
      fx.server_cert_der_len
    );
    fx
  }

  /// Builds a fixture restricted to a single TLS 1.3 cipher suite.
  #[cfg(test)]
  pub fn new_with_suite(seed: u64, suite: rustls::SupportedCipherSuite) -> Self {
    build_fixture(seed, 0, Some(suite))
  }

  /// Builds a client TLS config that trusts an unrelated root CA and therefore
  /// refuses the server certificate from [`TlsFixture::new`] with
  /// `AlertDescription::UnknownCa` (48).
  #[cfg(test)]
  pub fn untrusted_client_tls() -> Arc<rustls::ClientConfig> {
    let key_pair =
      rcgen::KeyPair::try_from(FIXED_OTHER_ED25519_PKCS8.as_slice()).expect("other ed25519 pkcs8");
    let mut params = rcgen::CertificateParams::new(vec!["untrusted.invalid".to_owned()])
      .expect("unrelated ca params");
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, "untrusted-other-ca");
    params.distinguished_name = dn;
    params.serial_number = Some(rcgen::SerialNumber::from(2u64));
    params.not_before = rcgen::date_time_ymd(2025, 1, 1);
    params.not_after = rcgen::date_time_ymd(2035, 1, 1);
    let other_cert: CertificateDer<'static> = params
      .self_signed(&key_pair)
      .expect("unrelated self-signed ca")
      .der()
      .clone()
      .into_owned();
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.secure_random = &SEEDED_RNG;
    let provider = Arc::new(provider);
    let clock: Arc<dyn TimeProvider> = Arc::new(FixedClock);

    let mut roots = RootCertStore::empty();
    roots.add(other_cert).expect("add unrelated root cert");

    let mut client_tls = rustls::ClientConfig::builder_with_details(provider, clock)
      .with_protocol_versions(&[&rustls::version::TLS13])
      .expect("tls13")
      .with_root_certificates(roots)
      .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"bench".to_vec()];
    Arc::new(client_tls)
  }
}
