// `BulkEnd` implementation backed by `quinn-proto` with real TLS (`rustls`).
//
// Included once per `quinn-proto` version module (`v011` and `main_git`),
// where `qp`, `new_endpoint`, `make_rustls_client`, and `make_rustls_server`
// are provided by the enclosing module.

use std::{
  collections::HashMap,
  net::SocketAddr,
  sync::Arc,
  time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use bytes::{Bytes, BytesMut};

use crate::{
  bulk::{BulkEnd, EndConfig, EndStats, OutDatagram, ReadOutcome, SERVER_ADDR, StreamDir},
  tls_fixture::TlsFixture,
};

struct FixedTimeSource;

impl qp::TimeSource for FixedTimeSource {
  fn now(&self) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_780_272_000)
  }
}

fn mix_tag(domain: u64, aad: &[u8], data: &[u8]) -> [u8; 16] {
  const PRIME_A: u64 = 0x0000_0100_0000_01b3;
  const PRIME_B: u64 = 0x9e37_79b9_7f4a_7c15;
  let mut h1: u64 = 0xcbf2_9ce4_8422_2325 ^ domain ^ (aad.len() as u64);
  let mut h2: u64 = 0x517c_c1b7_2722_0a95 ^ domain.rotate_left(17) ^ (data.len() as u64);
  for &b in aad {
    h1 = (h1 ^ u64::from(b)).wrapping_mul(PRIME_A);
    h2 = h2.wrapping_add(u64::from(b)).wrapping_mul(PRIME_B);
  }
  h1 ^= 0xff;
  h2 ^= 0x55;
  for &b in data {
    h1 = (h1 ^ u64::from(b)).wrapping_mul(PRIME_A);
    h2 = h2.wrapping_add(u64::from(b)).wrapping_mul(PRIME_B);
  }
  let mut out = [0u8; 16];
  out[..8].copy_from_slice(&h1.to_le_bytes());
  out[8..].copy_from_slice(&h2.to_le_bytes());
  out
}

pub struct PlainHmacKey;

impl qp::crypto::HmacKey for PlainHmacKey {
  fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
    signature_out[..16].copy_from_slice(&mix_tag(0x484d_4143, b"hmac", data));
  }

  fn signature_len(&self) -> usize {
    16
  }

  fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), qp::crypto::CryptoError> {
    if signature == mix_tag(0x484d_4143, b"hmac", data) {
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
    let tag = mix_tag(0x544f_4b4e, b"hkdf", random_bytes);
    let seed = u64::from_le_bytes(tag[..8].try_into().expect("8 bytes"));
    Box::new(PlainAeadKey(seed))
  }
}

impl qp::crypto::AeadKey for PlainAeadKey {
  fn seal(
    &self,
    data: &mut Vec<u8>,
    additional_data: &[u8],
  ) -> Result<(), qp::crypto::CryptoError> {
    let tag = mix_tag(self.0, additional_data, data);
    data.extend_from_slice(&tag);
    Ok(())
  }

  fn open<'a>(
    &self,
    data: &'a mut [u8],
    additional_data: &[u8],
  ) -> Result<&'a mut [u8], qp::crypto::CryptoError> {
    if data.len() < 16 {
      return Err(qp::crypto::CryptoError);
    }
    let split = data.len() - 16;
    if data[split..] != mix_tag(self.0, additional_data, &data[..split]) {
      return Err(qp::crypto::CryptoError);
    }
    Ok(&mut data[..split])
  }
}

fn ecn_to_bits(ecn: Option<qp::EcnCodepoint>) -> u8 {
  match ecn {
    None => 0,
    Some(qp::EcnCodepoint::Ect1) => 0b01,
    Some(qp::EcnCodepoint::Ect0) => 0b10,
    Some(qp::EcnCodepoint::Ce) => 0b11,
  }
}

fn bits_to_ecn(bits: u8) -> Option<qp::EcnCodepoint> {
  qp::EcnCodepoint::from_bits(bits)
}

fn seed_bytes(seed: u64, salt: u8) -> [u8; 32] {
  let mut out = [salt; 32];
  out[..8].copy_from_slice(&seed.to_le_bytes());
  out[8..16].copy_from_slice(&seed.rotate_left(19).to_le_bytes());
  out
}

fn build_transport(cfg: &EndConfig) -> Arc<qp::TransportConfig> {
  let mut t = qp::TransportConfig::default();
  t.initial_mtu(cfg.max_udp_payload);
  t.min_mtu(cfg.max_udp_payload);
  t.mtu_discovery_config(None);
  t.enable_segmentation_offload(false);
  t.max_idle_timeout(Some(
    qp::IdleTimeout::try_from(cfg.idle_timeout).expect("valid idle timeout"),
  ));
  t.receive_window(qp::VarInt::from_u64(cfg.conn_window).expect("conn_window"));
  t.stream_receive_window(qp::VarInt::from_u64(cfg.stream_window).expect("stream_window"));
  t.send_window(cfg.conn_window);
  t.max_concurrent_bidi_streams(qp::VarInt::from_u32(cfg.max_bidi_streams));
  t.max_concurrent_uni_streams(qp::VarInt::from_u32(cfg.max_uni_streams));
  t.datagram_receive_buffer_size(Some(cfg.datagram_buf));
  t.datagram_send_buffer_size(cfg.datagram_buf);
  Arc::new(t)
}

fn to_qp_dir(dir: StreamDir) -> qp::Dir {
  match dir {
    StreamDir::Bi => qp::Dir::Bi,
    StreamDir::Uni => qp::Dir::Uni,
  }
}

pub struct QuinnEnd {
  base: Instant,
  ep: qp::Endpoint,
  slot: Option<(qp::ConnectionHandle, qp::Connection)>,
  resp_buf: Vec<u8>,
  pending_resp: Option<OutDatagram>,
  connected: bool,
  failed: Option<String>,
  streams: HashMap<u64, qp::StreamId>,
  tx_datagrams: u64,
  tx_bytes: u64,
}

impl QuinnEnd {
  pub fn new_pair(cfg: EndConfig) -> (Self, Self) {
    let base = Instant::now();
    let fx = TlsFixture::new(cfg.seed);
    let transport = build_transport(&cfg);

    let mut c_ep_cfg = qp::EndpointConfig::new(Arc::new(PlainHmacKey));
    c_ep_cfg
      .max_udp_payload_size(cfg.max_udp_payload)
      .expect("client mtu");
    c_ep_cfg.rng_seed(Some(seed_bytes(cfg.seed, 0x11)));

    let mut s_ep_cfg = qp::EndpointConfig::new(Arc::new(PlainHmacKey));
    s_ep_cfg
      .max_udp_payload_size(cfg.max_udp_payload)
      .expect("server mtu");
    s_ep_cfg.rng_seed(Some(seed_bytes(cfg.seed, 0x22)));

    let mut client_cfg = make_rustls_client(&fx);
    client_cfg.transport_config(transport.clone());

    let mut server_cfg = make_rustls_server(&fx);
    server_cfg.transport_config(transport);
    server_cfg.time_source(Arc::new(FixedTimeSource));

    let mut client_ep = new_endpoint(Arc::new(c_ep_cfg), None, false, seed_bytes(cfg.seed, 0x11));
    let server_ep = new_endpoint(
      Arc::new(s_ep_cfg),
      Some(Arc::new(server_cfg)),
      false,
      seed_bytes(cfg.seed, 0x22),
    );

    let (ch, cc) = client_ep
      .connect(base, client_cfg, SERVER_ADDR, "localhost")
      .expect("client connect");

    let client = Self {
      base,
      ep: client_ep,
      slot: Some((ch, cc)),
      resp_buf: Vec::with_capacity(2_048),
      pending_resp: None,
      connected: false,
      failed: None,
      streams: HashMap::new(),
      tx_datagrams: 0,
      tx_bytes: 0,
    };
    let server = Self {
      base,
      ep: server_ep,
      slot: None,
      resp_buf: Vec::with_capacity(2_048),
      pending_resp: None,
      connected: false,
      failed: None,
      streams: HashMap::new(),
      tx_datagrams: 0,
      tx_bytes: 0,
    };
    (client, server)
  }

  fn drain_events(&mut self) {
    if let Some((h, conn)) = self.slot.as_mut() {
      while let Some(ev) = conn.poll_endpoint_events() {
        if let Some(cev) = self.ep.handle_event(*h, ev) {
          conn.handle_event(cev);
        }
      }
      while let Some(ev) = conn.poll() {
        match ev {
          qp::Event::Connected => self.connected = true,
          qp::Event::ConnectionLost { reason } => {
            if self.failed.is_none() {
              self.failed = Some(format!("{reason:?}"));
            }
          }
          _ => {}
        }
      }
    }
  }
}

impl BulkEnd for QuinnEnd {
  fn on_datagram(&mut self, now: Duration, from: SocketAddr, ecn: u8, data: &[u8]) {
    let at = self.base + now;
    self.resp_buf.clear();
    let payload = BytesMut::from(data);
    match self.ep.handle(
      at,
      from,
      None,
      bits_to_ecn(ecn),
      payload,
      &mut self.resp_buf,
    ) {
      Some(qp::DatagramEvent::NewConnection(inc)) => {
        self.resp_buf.clear();
        let (h, c) = self
          .ep
          .accept(inc, at, &mut self.resp_buf, None)
          .expect("server accept");
        self.slot = Some((h, c));
      }
      Some(qp::DatagramEvent::ConnectionEvent(h, ev)) => {
        if let Some((sh, sc)) = self.slot.as_mut() {
          debug_assert_eq!(h, *sh);
          sc.handle_event(ev);
        }
      }
      Some(qp::DatagramEvent::Response(tx)) => {
        let bytes = self.resp_buf[..tx.size].to_vec();
        self.tx_datagrams += 1;
        self.tx_bytes += bytes.len() as u64;
        self.pending_resp = Some(OutDatagram {
          to: tx.destination,
          ecn: ecn_to_bits(tx.ecn),
          segment: tx.segment_size,
          data: bytes,
        });
      }
      None => {}
    }
    self.drain_events();
  }

  fn poll_transmit(&mut self, now: Duration, scratch: &mut Vec<u8>) -> Option<OutDatagram> {
    if let Some(resp) = self.pending_resp.take() {
      return Some(resp);
    }
    let at = self.base + now;
    let (_, conn) = self.slot.as_mut()?;
    scratch.clear();
    let tx = conn.poll_transmit(at, 1, scratch)?;
    let data = scratch[..tx.size].to_vec();
    let count = match tx.segment_size {
      Some(seg) if seg > 0 => tx.size.div_ceil(seg) as u64,
      _ => 1,
    };
    self.tx_datagrams += count;
    self.tx_bytes += data.len() as u64;
    Some(OutDatagram {
      to: tx.destination,
      ecn: ecn_to_bits(tx.ecn),
      segment: tx.segment_size,
      data,
    })
  }

  fn deadline(&mut self) -> Option<Duration> {
    let (_, conn) = self.slot.as_mut()?;
    conn
      .poll_timeout()
      .map(|t| t.saturating_duration_since(self.base))
  }

  fn on_timeout(&mut self, now: Duration) {
    let at = self.base + now;
    if let Some((_, conn)) = self.slot.as_mut() {
      conn.handle_timeout(at);
    }
    self.drain_events();
  }

  fn is_connected(&self) -> bool {
    self.connected
  }

  fn failed(&self) -> Option<&str> {
    self.failed.as_deref()
  }

  fn open_stream(&mut self, dir: StreamDir) -> Option<u64> {
    let (_, conn) = self.slot.as_mut()?;
    let sid = conn.streams().open(to_qp_dir(dir))?;
    let id = u64::from(sid);
    self.streams.insert(id, sid);
    Some(id)
  }

  fn accept_stream(&mut self, dir: StreamDir) -> Option<u64> {
    let (_, conn) = self.slot.as_mut()?;
    let sid = conn.streams().accept(to_qp_dir(dir))?;
    let id = u64::from(sid);
    self.streams.insert(id, sid);
    Some(id)
  }

  fn write_stream(&mut self, stream: u64, data: &[u8]) -> usize {
    let sid = *self.streams.get(&stream).expect("known stream id");
    let (_, conn) = self.slot.as_mut().expect("active connection");
    match conn.send_stream(sid).write(data) {
      Ok(n) => n,
      Err(qp::WriteError::Blocked) => 0,
      Err(e) => panic!("write_stream({stream}) error: {e:?}"),
    }
  }

  fn finish_stream(&mut self, stream: u64) {
    let sid = *self.streams.get(&stream).expect("known stream id");
    let (_, conn) = self.slot.as_mut().expect("active connection");
    conn.send_stream(sid).finish().expect("finish_stream");
  }

  fn read_stream(&mut self, stream: u64, buf: &mut [u8]) -> ReadOutcome {
    let sid = *self.streams.get(&stream).expect("known stream id");
    let (_, conn) = self.slot.as_mut().expect("active connection");
    let mut total = 0usize;
    let mut finished = false;
    if let Ok(mut chunks) = conn.recv_stream(sid).read(true) {
      while total < buf.len() {
        match chunks.next(buf.len() - total) {
          Ok(Some(chunk)) => {
            let n = chunk.bytes.len();
            buf[total..total + n].copy_from_slice(&chunk.bytes);
            total += n;
          }
          Ok(None) => {
            finished = true;
            break;
          }
          Err(qp::ReadError::Blocked) => break,
          Err(e) => panic!("read_stream({stream}) error: {e:?}"),
        }
      }
    }
    ReadOutcome {
      bytes: total,
      finished,
    }
  }

  fn send_datagram(&mut self, data: &[u8]) -> bool {
    let Some((_, conn)) = self.slot.as_mut() else {
      return false;
    };
    match conn.datagrams().send(Bytes::copy_from_slice(data), false) {
      Ok(()) => true,
      Err(qp::SendDatagramError::Disabled | qp::SendDatagramError::TooLarge) => {
        panic!("send_datagram unexpectedly disabled or too large");
      }
      Err(_) => false,
    }
  }

  fn recv_datagram(&mut self) -> Option<Vec<u8>> {
    let (_, conn) = self.slot.as_mut()?;
    conn.datagrams().recv().map(|b| b.to_vec())
  }

  fn stats(&self) -> EndStats {
    let lost_packets = self
      .slot
      .as_ref()
      .map_or(0, |(_, c)| c.stats().path.lost_packets);
    EndStats {
      tx_datagrams: self.tx_datagrams,
      tx_bytes: self.tx_bytes,
      lost_packets,
    }
  }

  fn rtt(&self) -> Option<Duration> {
    self.slot.as_ref().map(|(_, c)| c.rtt())
  }
}
