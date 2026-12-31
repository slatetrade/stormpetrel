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
}

impl TlsFixture {
  /// Builds the fixture and resets the seeded RNG to `seed`.
  pub fn new(seed: u64) -> Self {
    SEEDED_RNG.reset(seed);

    let key_pair =
      rcgen::KeyPair::try_from(&PrivatePkcs8KeyDer::from(FIXED_ED25519_PKCS8.as_slice()))
        .expect("fixed ed25519 pkcs8");
    let mut params =
      rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("certificate params");
    params.serial_number = Some(rcgen::SerialNumber::from(1u64));
    params.not_before = rcgen::date_time_ymd(2025, 1, 1);
    params.not_after = rcgen::date_time_ymd(2035, 1, 1);
    let cert = params.self_signed(&key_pair).expect("self-signed cert");
    let cert_der: CertificateDer<'static> = cert.der().clone().into_owned();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(FIXED_ED25519_PKCS8.to_vec()));

    let mut provider = rustls::crypto::ring::default_provider();
    provider.secure_random = &SEEDED_RNG;
    let provider = Arc::new(provider);
    let clock: Arc<dyn TimeProvider> = Arc::new(FixedClock);

    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).expect("add root cert");

    let mut client_tls =
      rustls::ClientConfig::builder_with_details(provider.clone(), clock.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"bench".to_vec()];

    let mut server_tls = rustls::ServerConfig::builder_with_details(provider.clone(), clock)
      .with_protocol_versions(&[&rustls::version::TLS13])
      .expect("tls13")
      .with_no_client_auth()
      .with_single_cert(vec![cert_der], key_der)
      .expect("server cert");
    server_tls.alpn_protocols = vec![b"bench".to_vec()];

    Self {
      client_tls: Arc::new(client_tls),
      server_tls: Arc::new(server_tls),
    }
  }
}
