// Cleartext deterministic crypto implementation for `quinn-proto`.
//
// Included once per `quinn-proto` version module (`v011`, `main_git`), where
// `qp` is the version's `quinn_proto` crate and `CidArg<'a>` abstracts the
// `&ConnectionId` vs `ConnectionId` parameter difference.
//
// Handshake message sizes match a realistic TLS 1.3 QUIC exchange:
// - Client Initial flight: 300 octets (carrying client `TransportParameters`).
// - Server Initial flight: 100 octets (transitions to Handshake keys).
// - Server Handshake flight: 2,500 octets (carrying server `TransportParameters`
//   and padding matching a two-certificate chain; transitions to 1-RTT keys).
// - Client Handshake Finished: 36 octets (transitions client to 1-RTT keys).
//
// Packet protection uses a 16-octet deterministic checksum tag; header
// protection uses an all-zero mask so protocol logic alone is measured.

const CLIENT_HELLO_LEN: usize = 300;
const SERVER_HELLO_LEN: usize = 100;
const SERVER_HANDSHAKE_LEN: usize = 2_500;
const CLIENT_FINISHED_LEN: usize = 36;
const TAG_LEN: usize = 16;

fn mix_slice(h1: &mut u64, h2: &mut u64, slice: &[u8]) {
  const PRIME_A: u64 = 0x0000_0100_0000_01b3;
  const PRIME_B: u64 = 0x9e37_79b9_7f4a_7c15;
  let mut chunks = slice.chunks_exact(16);
  for c in &mut chunks {
    let w1 = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
    let w2 = u64::from_le_bytes([c[8], c[9], c[10], c[11], c[12], c[13], c[14], c[15]]);
    *h1 = (*h1 ^ w1).wrapping_mul(PRIME_A);
    *h2 = h2.wrapping_add(w2).wrapping_mul(PRIME_B);
  }
  for &b in chunks.remainder() {
    *h1 = (*h1 ^ u64::from(b)).wrapping_mul(PRIME_A);
    *h2 = h2.wrapping_add(u64::from(b)).wrapping_mul(PRIME_B);
  }
}

fn checksum16(domain: u64, aad: &[u8], data: &[u8]) -> [u8; TAG_LEN] {
  let mut h1: u64 = 0xcbf2_9ce4_8422_2325 ^ domain ^ (aad.len() as u64);
  let mut h2: u64 = 0x517c_c1b7_2722_0a95 ^ domain.rotate_left(17) ^ (data.len() as u64);
  mix_slice(&mut h1, &mut h2, aad);
  h1 ^= 0xff;
  h2 ^= 0x55;
  mix_slice(&mut h1, &mut h2, data);
  let mut out = [0u8; TAG_LEN];
  out[..8].copy_from_slice(&h1.to_le_bytes());
  out[8..].copy_from_slice(&h2.to_le_bytes());
  out
}

struct PlainHeaderKey;

impl qp::crypto::HeaderKey for PlainHeaderKey {
  fn decrypt(&self, _pn_offset: usize, _packet: &mut [u8]) {}
  fn encrypt(&self, _pn_offset: usize, _packet: &mut [u8]) {}
  fn sample_size(&self) -> usize {
    16
  }
}

struct PlainPacketKey {
  epoch: u64,
}

impl qp::crypto::PacketKey for PlainPacketKey {
  fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
    let body_end = buf.len() - TAG_LEN;
    let tag = checksum16(
      self.epoch ^ packet,
      &buf[..header_len],
      &buf[header_len..body_end],
    );
    buf[body_end..].copy_from_slice(&tag);
  }

  fn decrypt(
    &self,
    packet: u64,
    header: &[u8],
    payload: &mut bytes::BytesMut,
  ) -> Result<(), qp::crypto::CryptoError> {
    if payload.len() < TAG_LEN {
      return Err(qp::crypto::CryptoError);
    }
    let body_end = payload.len() - TAG_LEN;
    let expected = checksum16(self.epoch ^ packet, header, &payload[..body_end]);
    if payload[body_end..] != expected {
      return Err(qp::crypto::CryptoError);
    }
    payload.truncate(body_end);
    Ok(())
  }

  fn tag_len(&self) -> usize {
    TAG_LEN
  }

  fn confidentiality_limit(&self) -> u64 {
    u64::MAX
  }

  fn integrity_limit(&self) -> u64 {
    u64::MAX
  }
}

fn plain_keys(epoch: u64) -> qp::crypto::Keys {
  qp::crypto::Keys {
    header: qp::crypto::KeyPair {
      local: Box::new(PlainHeaderKey),
      remote: Box::new(PlainHeaderKey),
    },
    packet: qp::crypto::KeyPair {
      local: Box::new(PlainPacketKey { epoch }),
      remote: Box::new(PlainPacketKey { epoch }),
    },
  }
}

pub struct PlainHmacKey;

impl qp::crypto::HmacKey for PlainHmacKey {
  fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
    let tag = checksum16(0x484d_4143, b"hmac", data);
    signature_out[..TAG_LEN].copy_from_slice(&tag);
  }

  fn signature_len(&self) -> usize {
    TAG_LEN
  }

  fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), qp::crypto::CryptoError> {
    let tag = checksum16(0x484d_4143, b"hmac", data);
    if signature == tag {
      Ok(())
    } else {
      Err(qp::crypto::CryptoError)
    }
  }
}

pub struct PlainTokenKey;

struct PlainAeadKey(u64);

impl qp::crypto::HandshakeTokenKey for PlainTokenKey {
  fn aead_from_hkdf(&self, random_bytes: &[u8]) -> Box<dyn qp::crypto::AeadKey> {
    let tag = checksum16(0x544f_4b4e, b"hkdf", random_bytes);
    let seed = u64::from_le_bytes(tag[..8].try_into().expect("8 bytes"));
    Box::new(PlainAeadKey(seed))
  }
}

impl qp::crypto::AeadKey for PlainAeadKey {
  fn seal(&self, data: &mut Vec<u8>, additional_data: &[u8]) -> Result<(), qp::crypto::CryptoError> {
    let tag = checksum16(self.0, additional_data, data);
    data.extend_from_slice(&tag);
    Ok(())
  }

  fn open<'a>(
    &self,
    data: &'a mut [u8],
    additional_data: &[u8],
  ) -> Result<&'a mut [u8], qp::crypto::CryptoError> {
    if data.len() < TAG_LEN {
      return Err(qp::crypto::CryptoError);
    }
    let split = data.len() - TAG_LEN;
    let expected = checksum16(self.0, additional_data, &data[..split]);
    if data[split..] != expected {
      return Err(qp::crypto::CryptoError);
    }
    Ok(&mut data[..split])
  }
}

fn encode_padded_flight(params: &qp::transport_parameters::TransportParameters, total_len: usize) -> Vec<u8> {
  let mut raw_params = Vec::with_capacity(128);
  params.write(&mut raw_params);
  let len = u32::try_from(raw_params.len()).expect("params len fits u32");
  let min_len = 4 + raw_params.len();
  let mut out = vec![0u8; total_len.max(min_len)];
  out[..4].copy_from_slice(&len.to_be_bytes());
  out[4..4 + raw_params.len()].copy_from_slice(&raw_params);
  out
}

fn decode_padded_flight(
  side: qp::Side,
  msg: &[u8],
) -> Result<qp::transport_parameters::TransportParameters, qp::TransportError> {
  if msg.len() < 4 {
    return Err(qp::transport_parameters::Error::Malformed.into());
  }
  let len = u32::from_be_bytes([msg[0], msg[1], msg[2], msg[3]]) as usize;
  if 4 + len > msg.len() {
    return Err(qp::transport_parameters::Error::Malformed.into());
  }
  let mut slice = &msg[4..4 + len];
  qp::transport_parameters::TransportParameters::read(side, &mut slice)
    .map_err(qp::TransportError::from)
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum Phase {
  ClientStart,
  ClientWaitServerHello,
  ClientNeedHsKeys,
  ClientWaitServerFinished,
  ClientSendFinished,
  ServerWaitClientHello,
  ServerSendInitial,
  ServerSendHandshake,
  ServerWaitClientFinished,
  Done,
}

struct PlainSession {
  side: qp::Side,
  phase: Phase,
  local_params: Vec<u8>,
  peer_params: Option<qp::transport_parameters::TransportParameters>,
  rx_buf: Vec<u8>,
  handshake_data_ready: bool,
  key_update_epoch: u64,
}

impl PlainSession {
  fn new_client(params: &qp::transport_parameters::TransportParameters) -> Self {
    Self {
      side: qp::Side::Client,
      phase: Phase::ClientStart,
      local_params: encode_padded_flight(params, CLIENT_HELLO_LEN),
      peer_params: None,
      rx_buf: Vec::new(),
      handshake_data_ready: false,
      key_update_epoch: 10,
    }
  }

  fn new_server(params: &qp::transport_parameters::TransportParameters) -> Self {
    Self {
      side: qp::Side::Server,
      phase: Phase::ServerWaitClientHello,
      local_params: encode_padded_flight(params, SERVER_HANDSHAKE_LEN),
      peer_params: None,
      rx_buf: Vec::new(),
      handshake_data_ready: false,
      key_update_epoch: 10,
    }
  }
}

impl qp::crypto::Session for PlainSession {
  fn initial_keys(&self, _dst_cid: CidArg<'_>, _side: qp::Side) -> qp::crypto::Keys {
    plain_keys(1)
  }

  fn handshake_data(&self) -> Option<Box<dyn std::any::Any>> {
    self
      .handshake_data_ready
      .then(|| Box::new(()) as Box<dyn std::any::Any>)
  }

  fn peer_identity(&self) -> Option<Box<dyn std::any::Any>> {
    None
  }

  fn early_crypto(
    &self,
  ) -> Option<(Box<dyn qp::crypto::HeaderKey>, Box<dyn qp::crypto::PacketKey>)> {
    None
  }

  fn early_data_accepted(&self) -> Option<bool> {
    None
  }

  fn is_handshaking(&self) -> bool {
    self.phase != Phase::Done
  }

  fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, qp::TransportError> {
    self.rx_buf.extend_from_slice(buf);
    match self.phase {
      Phase::ServerWaitClientHello => {
        if self.rx_buf.len() >= CLIENT_HELLO_LEN {
          let tp = decode_padded_flight(qp::Side::Server, &self.rx_buf[..CLIENT_HELLO_LEN])?;
          self.rx_buf.drain(..CLIENT_HELLO_LEN);
          self.peer_params = Some(tp);
          self.handshake_data_ready = true;
          self.phase = Phase::ServerSendInitial;
          return Ok(true);
        }
      }
      Phase::ClientWaitServerHello => {
        if self.rx_buf.len() >= SERVER_HELLO_LEN {
          self.rx_buf.drain(..SERVER_HELLO_LEN);
          self.phase = Phase::ClientNeedHsKeys;
        }
      }
      Phase::ClientWaitServerFinished => {
        if self.rx_buf.len() >= SERVER_HANDSHAKE_LEN {
          let tp = decode_padded_flight(qp::Side::Client, &self.rx_buf[..SERVER_HANDSHAKE_LEN])?;
          self.rx_buf.drain(..SERVER_HANDSHAKE_LEN);
          self.peer_params = Some(tp);
          self.handshake_data_ready = true;
          self.phase = Phase::ClientSendFinished;
          return Ok(true);
        }
      }
      Phase::ServerWaitClientFinished => {
        if self.rx_buf.len() >= CLIENT_FINISHED_LEN {
          self.rx_buf.drain(..CLIENT_FINISHED_LEN);
          self.phase = Phase::Done;
        }
      }
      _ => {}
    }
    Ok(false)
  }

  fn transport_parameters(
    &self,
  ) -> Result<Option<qp::transport_parameters::TransportParameters>, qp::TransportError> {
    Ok(self.peer_params)
  }

  fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<qp::crypto::Keys> {
    match self.phase {
      Phase::ClientStart => {
        buf.extend_from_slice(&self.local_params);
        self.phase = Phase::ClientWaitServerHello;
        None
      }
      Phase::ClientNeedHsKeys => {
        self.phase = Phase::ClientWaitServerFinished;
        Some(plain_keys(2))
      }
      Phase::ClientSendFinished => {
        buf.extend_from_slice(&[0xfe; CLIENT_FINISHED_LEN]);
        self.phase = Phase::Done;
        Some(plain_keys(3))
      }
      Phase::ServerSendInitial => {
        buf.extend_from_slice(&[0x5e; SERVER_HELLO_LEN]);
        self.phase = Phase::ServerSendHandshake;
        Some(plain_keys(2))
      }
      Phase::ServerSendHandshake => {
        buf.extend_from_slice(&self.local_params);
        self.phase = Phase::ServerWaitClientFinished;
        Some(plain_keys(3))
      }
      _ => None,
    }
  }

  fn next_1rtt_keys(&mut self) -> Option<qp::crypto::KeyPair<Box<dyn qp::crypto::PacketKey>>> {
    let epoch = self.key_update_epoch;
    self.key_update_epoch = self.key_update_epoch.wrapping_add(1);
    Some(qp::crypto::KeyPair {
      local: Box::new(PlainPacketKey { epoch }),
      remote: Box::new(PlainPacketKey { epoch }),
    })
  }

  fn is_valid_retry(&self, _orig_dst_cid: CidArg<'_>, header: &[u8], payload: &[u8]) -> bool {
    if payload.len() < TAG_LEN {
      return false;
    }
    let split = payload.len() - TAG_LEN;
    checksum16(0x5245_5452, header, &payload[..split]) == payload[split..]
  }

  fn export_keying_material(
    &self,
    output: &mut [u8],
    label: &[u8],
    context: &[u8],
  ) -> Result<(), qp::crypto::ExportKeyingMaterialError> {
    let tag = checksum16(self.side as u64, label, context);
    for (i, slot) in output.iter_mut().enumerate() {
      *slot = tag[i % TAG_LEN];
    }
    Ok(())
  }
}

pub struct PlainClientConfig;

impl qp::crypto::ClientConfig for PlainClientConfig {
  fn start_session(
    self: std::sync::Arc<Self>,
    _version: u32,
    _server_name: &str,
    params: &qp::transport_parameters::TransportParameters,
  ) -> Result<Box<dyn qp::crypto::Session>, qp::ConnectError> {
    Ok(Box::new(PlainSession::new_client(params)))
  }
}

pub struct PlainServerConfig;

impl qp::crypto::ServerConfig for PlainServerConfig {
  fn initial_keys(
    &self,
    _version: u32,
    _dst_cid: CidArg<'_>,
  ) -> Result<qp::crypto::Keys, qp::crypto::UnsupportedVersion> {
    Ok(plain_keys(1))
  }

  fn retry_tag(&self, _version: u32, _orig_dst_cid: CidArg<'_>, packet: &[u8]) -> [u8; 16] {
    checksum16(0x5245_5452, packet, &[])
  }

  fn start_session(
    self: std::sync::Arc<Self>,
    _version: u32,
    params: &qp::transport_parameters::TransportParameters,
  ) -> Box<dyn qp::crypto::Session> {
    Box::new(PlainSession::new_server(params))
  }
}
