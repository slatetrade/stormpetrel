//! Codec microbenchmarks comparing `stormpetrel-proto` directly beside
//! `s2n-quic-core` and both `quinn-proto` versions (`0.11.19` and `main`).
//!
//! Rows:
//! - `quic_long_header` (stormpetrel, s2n_quic_core, quinn_0_11_19, quinn_main)
//! - `quic_short_header` (stormpetrel, s2n_quic_core, quinn_0_11_19, quinn_main)
//! - `quic_coalesced_3` (stormpetrel, s2n_quic_core, quinn_0_11_19, quinn_main)
//! - `quic_packet_read` (stormpetrel, s2n_quic_core)
//! - `quic_packet_write` (stormpetrel, s2n_quic_core)
//! - `quic_params_read` (stormpetrel, s2n_quic_core, quinn_0_11_19, quinn_main)
//! - `quic_params_write` (stormpetrel, s2n_quic_core, quinn_0_11_19, quinn_main)
//!
//! Not every row does the same work on each side:
//! - In the three header rows `quinn-proto` owns the datagram's buffer, which is
//!   made and freed for each one, and only its first decoding step is public.
//!   `stormpetrel-proto` borrows the datagram, and in `quic_long_header` and
//!   `quic_short_header` it also decodes the packet number.
//! - In `quic_params_write` the parameters of `quinn-proto` come from `read`, so
//!   they have neither the shuffled order nor the reserved parameter of its own
//!   constructor. `stormpetrel-proto` writes both.

use std::{hint::black_box, net::SocketAddr, ops::RangeInclusive, time::Instant};

use bytes::BytesMut;
use s2n_codec::{
  DecoderBuffer, DecoderBufferMut, DecoderValue, DecoderValueMut, Encoder, EncoderBuffer,
  EncoderValue,
};
use s2n_quic_core::{
  connection::id::{ConnectionInfo, UnboundedId, Validator},
  crypto::{
    HandshakeHeaderKey, InitialHeaderKey, Key as S2nKey, OneRttHeaderKey, OneRttKey,
    ZeroRttHeaderKey,
    header_crypto::{HeaderKey, HeaderProtectionMask},
    packet_protection, scatter,
    tls::CipherSuite,
  },
  frame::{self as s2n_frame, Frame as S2nFrame, FrameMut as S2nFrameMut, ack::AckRanges},
  inet::SocketAddress as S2nSocketAddr,
  packet::{
    KeyPhase as S2nKeyPhase, ProtectedPacket as S2nProtectedPacket,
    number::PacketNumberSpace as S2nSpace,
    short::{Short as S2nShort, SpinBit as S2nSpinBit},
  },
  transport::parameters::{
    AckDelayExponent, ActiveConnectionIdLimit, ClientTransportParameters, InitialMaxData,
    InitialMaxStreamDataBidiLocal, InitialMaxStreamDataBidiRemote, InitialMaxStreamDataUni,
    InitialMaxStreamsBidi, InitialMaxStreamsUni, InitialSourceConnectionId, MaxAckDelay,
    MaxDatagramFrameSize, MaxIdleTimeout, MaxUdpPayloadSize, MigrationSupport,
  },
  varint::VarInt as S2nVarInt,
};
use stormpetrel_proto::{
  AckRange, ConnectionId, EncodedPacketNumber, EndpointRole, Frame, InitialHeader, LongHeader,
  LongHeaderKind, PacketNumberLen, ShortHeader, StreamFrame, TransportParameters, VERSION_1,
  frame::{decode_payload, encode_ack},
  packet::{decode_datagram, decode_packet},
  packet_number, transport_params,
};

use crate::{
  Metrics,
  counting::{self, Bucket},
};

pub const BATCH: usize = 64;

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum CodecRow {
  LongHeader,
  ShortHeader,
  Coalesced3,
  PacketRead,
  PacketWrite,
  ParamsRead,
  ParamsWrite,
}

impl CodecRow {
  pub fn parse(name: &str) -> Option<Self> {
    match name {
      "quic_long_header" => Some(Self::LongHeader),
      "quic_short_header" => Some(Self::ShortHeader),
      "quic_coalesced_3" => Some(Self::Coalesced3),
      "quic_packet_read" => Some(Self::PacketRead),
      "quic_packet_write" => Some(Self::PacketWrite),
      "quic_params_read" => Some(Self::ParamsRead),
      "quic_params_write" => Some(Self::ParamsWrite),
      _ => None,
    }
  }

  pub fn name(self) -> &'static str {
    match self {
      Self::LongHeader => "quic_long_header",
      Self::ShortHeader => "quic_short_header",
      Self::Coalesced3 => "quic_coalesced_3",
      Self::PacketRead => "quic_packet_read",
      Self::PacketWrite => "quic_packet_write",
      Self::ParamsRead => "quic_params_read",
      Self::ParamsWrite => "quic_params_write",
    }
  }
}

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum CodecEngine {
  Stormpetrel,
  S2nQuicCore,
  Quinn011,
  QuinnMain,
}

impl CodecEngine {
  pub fn parse(name: &str) -> Option<Self> {
    match name {
      "stormpetrel" => Some(Self::Stormpetrel),
      "s2n_quic_core" => Some(Self::S2nQuicCore),
      "quinn_0_11_19" => Some(Self::Quinn011),
      "quinn_main" => Some(Self::QuinnMain),
      _ => None,
    }
  }

  pub fn name(self) -> &'static str {
    match self {
      Self::Stormpetrel => "stormpetrel",
      Self::S2nQuicCore => "s2n_quic_core",
      Self::Quinn011 => "quinn_0_11_19",
      Self::QuinnMain => "quinn_main",
    }
  }
}

struct FixedLenValidator(usize);

impl Validator for FixedLenValidator {
  fn validate(&self, _info: &ConnectionInfo<'_>, buffer: &[u8]) -> Option<usize> {
    (buffer.len() >= self.0).then_some(self.0)
  }
}

struct ZeroHeaderKey;

impl HeaderKey for ZeroHeaderKey {
  fn opening_header_protection_mask(&self, _sample: &[u8]) -> HeaderProtectionMask {
    [0u8; 5]
  }
  fn opening_sample_len(&self) -> usize {
    16
  }
  fn sealing_header_protection_mask(&self, _sample: &[u8]) -> HeaderProtectionMask {
    [0u8; 5]
  }
  fn sealing_sample_len(&self) -> usize {
    16
  }
}

impl InitialHeaderKey for ZeroHeaderKey {}
impl HandshakeHeaderKey for ZeroHeaderKey {}
impl ZeroRttHeaderKey for ZeroHeaderKey {}
impl OneRttHeaderKey for ZeroHeaderKey {}

struct ZeroPacketKey;

impl S2nKey for ZeroPacketKey {
  fn decrypt(
    &self,
    _packet_number: u64,
    _header: &[u8],
    _payload: &mut [u8],
  ) -> Result<(), packet_protection::Error> {
    Ok(())
  }

  fn encrypt(
    &mut self,
    _packet_number: u64,
    _header: &[u8],
    payload: &mut scatter::Buffer<'_>,
  ) -> Result<(), packet_protection::Error> {
    payload.flatten();
    Ok(())
  }

  fn tag_len(&self) -> usize {
    0
  }

  fn aead_confidentiality_limit(&self) -> u64 {
    u64::MAX
  }

  fn aead_integrity_limit(&self) -> u64 {
    u64::MAX
  }

  fn cipher_suite(&self) -> CipherSuite {
    CipherSuite::Unknown
  }
}

impl OneRttKey for ZeroPacketKey {
  fn derive_next_key(&self) -> Self {
    Self
  }
}

#[derive(Debug)]
struct SliceAckRanges<'a>(&'a [RangeInclusive<S2nVarInt>]);

impl<'a> AckRanges for SliceAckRanges<'a> {
  type Iter = core::iter::Cloned<core::slice::Iter<'a, RangeInclusive<S2nVarInt>>>;
  fn ack_ranges(&self) -> Self::Iter {
    self.0.iter().cloned()
  }
}

fn s2n_varint(v: u64) -> S2nVarInt {
  S2nVarInt::new(v).expect("valid varint")
}

struct Fixtures {
  long_hdr: Vec<u8>,
  short_hdr: Vec<u8>,
  coalesced_3: Vec<u8>,
  full_packet: Vec<u8>,
  params_wire: Vec<u8>,
  params: TransportParameters,
}

fn build_fixtures() -> Fixtures {
  let dcid = ConnectionId::from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]).unwrap();
  let scid = ConnectionId::from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02]).unwrap();

  let mut long_buf = [0u8; 128];
  let w = InitialHeader::new(
    dcid,
    scid,
    &[0x99; 16],
    48,
    EncodedPacketNumber::new(PacketNumberLen::Two, 0x0042),
  )
  .encode(&mut long_buf)
  .unwrap();
  let long_hdr = long_buf[..w.len() + 48].to_vec();

  let mut short_buf = [0u8; 64];
  let w = ShortHeader::new(
    dcid,
    true,
    false,
    EncodedPacketNumber::new(PacketNumberLen::Two, 0x1234),
  )
  .encode(&mut short_buf)
  .unwrap();
  let short_hdr = short_buf[..w.len() + 32].to_vec();

  let mut c_buf = [0u8; 512];
  let mut pos = 0usize;
  let w1 = InitialHeader::new(
    dcid,
    scid,
    &[],
    48,
    EncodedPacketNumber::new(PacketNumberLen::Two, 1),
  )
  .encode(&mut c_buf[pos..])
  .unwrap();
  pos += w1.len() + 48;
  let w2 = LongHeader::new(
    LongHeaderKind::Handshake,
    dcid,
    scid,
    64,
    EncodedPacketNumber::new(PacketNumberLen::Two, 2),
  )
  .encode(&mut c_buf[pos..])
  .unwrap();
  pos += w2.len() + 64;
  let w3 = ShortHeader::new(
    dcid,
    true,
    false,
    EncodedPacketNumber::new(PacketNumberLen::Two, 3),
  )
  .encode(&mut c_buf[pos..])
  .unwrap();
  pos += w3.len() + 48;
  let coalesced_3 = c_buf[..pos].to_vec();

  let ranges = [
    AckRange::new(100, 108).unwrap(),
    AckRange::new(90, 96).unwrap(),
    AckRange::new(80, 86).unwrap(),
    AckRange::new(70, 76).unwrap(),
  ];
  let stream_data = [0x5au8; 1_150];
  let stream = Frame::Stream(StreamFrame::new(4, 65_536, &stream_data, false).unwrap());
  let mut p_buf = [0u8; 1_452];
  let wh = ShortHeader::new(
    dcid,
    true,
    false,
    EncodedPacketNumber::new(PacketNumberLen::Two, 0x1234),
  )
  .encode(&mut p_buf)
  .unwrap();
  let mut ppos = wh.len();
  ppos += encode_ack(25, &ranges, None, &mut p_buf[ppos..]).unwrap();
  ppos += stream.encode(&mut p_buf[ppos..]).unwrap();
  let full_packet = p_buf[..ppos].to_vec();

  let params = TransportParameters::new()
    .with_max_idle_timeout(30_000)
    .unwrap()
    .with_max_udp_payload_size(1_452)
    .unwrap()
    .with_initial_max_data(4_194_304)
    .unwrap()
    .with_initial_max_stream_data_bidi_local(1_048_576)
    .unwrap()
    .with_initial_max_stream_data_bidi_remote(1_048_576)
    .unwrap()
    .with_initial_max_stream_data_uni(1_048_576)
    .unwrap()
    .with_initial_max_streams_bidi(128)
    .unwrap()
    .with_initial_max_streams_uni(128)
    .unwrap()
    .with_ack_delay_exponent(3)
    .unwrap()
    .with_max_ack_delay(25)
    .unwrap()
    .with_active_connection_id_limit(4)
    .unwrap()
    .with_initial_source_connection_id(Some(dcid))
    .with_max_datagram_frame_size(Some(1_452))
    .unwrap();
  let mut tp_buf = [0u8; 256];
  let tp_len = transport_params::encode(
    &params,
    EndpointRole::Client,
    0x0123_4567_89ab_cdef,
    &mut tp_buf,
  )
  .unwrap();
  let params_wire = tp_buf[..tp_len].to_vec();

  Fixtures {
    long_hdr,
    short_hdr,
    coalesced_3,
    full_packet,
    params_wire,
    params,
  }
}

#[inline(never)]
fn run_loop(engine: CodecEngine, row: CodecRow, fx: &Fixtures, iters: usize) -> u64 {
  match (engine, row) {
    (CodecEngine::Stormpetrel, CodecRow::LongHeader) => {
      let mut acc = 0u64;
      for _ in 0..iters {
        let s = black_box(fx.long_hdr.as_slice());
        let (_, p) = decode_packet(s, 8).unwrap();
        let u = p.decode_unprotected(s).unwrap();
        let pn = packet_number::decode(Some(0x0040), u.truncated_pn(), u.pn_len());
        acc = acc.wrapping_add(pn).wrapping_add(u.payload().len() as u64);
      }
      acc
    }
    (CodecEngine::Stormpetrel, CodecRow::ShortHeader) => {
      let mut acc = 0u64;
      for _ in 0..iters {
        let s = black_box(fx.short_hdr.as_slice());
        let (_, p) = decode_packet(s, 8).unwrap();
        let u = p.decode_unprotected(s).unwrap();
        let pn = packet_number::decode(Some(0x1230), u.truncated_pn(), u.pn_len());
        acc = acc.wrapping_add(pn).wrapping_add(u.payload().len() as u64);
      }
      acc
    }
    (CodecEngine::Stormpetrel, CodecRow::Coalesced3) => {
      let mut acc = 0u64;
      for _ in 0..iters {
        for pkt in decode_datagram(black_box(fx.coalesced_3.as_slice()), 8) {
          acc = acc.wrapping_add(pkt.unwrap().raw().len() as u64);
        }
      }
      acc
    }
    (CodecEngine::Stormpetrel, CodecRow::PacketRead) => {
      let mut acc = 0u64;
      for _ in 0..iters {
        let s = black_box(fx.full_packet.as_slice());
        let (_, p) = decode_packet(s, 8).unwrap();
        let u = p.decode_unprotected(s).unwrap();
        acc = acc.wrapping_add(packet_number::decode(
          Some(0x1230),
          u.truncated_pn(),
          u.pn_len(),
        ));
        for f in decode_payload(u.payload()).unwrap() {
          match f.unwrap() {
            Frame::Ack(a) => {
              for r in a.ranges() {
                acc = acc.wrapping_add(r.smallest()).wrapping_add(r.largest());
              }
            }
            Frame::Stream(st) => {
              acc = acc
                .wrapping_add(st.stream_id())
                .wrapping_add(st.offset())
                .wrapping_add(st.data().len() as u64);
            }
            _ => {}
          }
        }
      }
      acc
    }
    (CodecEngine::Stormpetrel, CodecRow::PacketWrite) => {
      let cid =
        ConnectionId::from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]).unwrap();
      let hdr = ShortHeader::new(
        cid,
        true,
        false,
        EncodedPacketNumber::new(PacketNumberLen::Two, 0x1234),
      );
      let ranges = [
        AckRange::new(100, 108).unwrap(),
        AckRange::new(90, 96).unwrap(),
        AckRange::new(80, 86).unwrap(),
        AckRange::new(70, 76).unwrap(),
      ];
      let data = [0x5au8; 1_150];
      let stream = Frame::Stream(StreamFrame::new(4, 65_536, &data, false).unwrap());
      let mut out = [0u8; 1_452];
      let mut acc = 0u64;
      for _ in 0..iters {
        let buf = black_box(&mut out);
        let wh = hdr.encode(buf).unwrap();
        let mut pos = wh.len();
        pos += encode_ack(25, &ranges, None, &mut buf[pos..]).unwrap();
        pos += stream.encode(&mut buf[pos..]).unwrap();
        acc = acc.wrapping_add(pos as u64);
      }
      acc
    }
    (CodecEngine::Stormpetrel, CodecRow::ParamsRead) => {
      let mut acc = 0u64;
      for _ in 0..iters {
        let tp =
          transport_params::decode(black_box(fx.params_wire.as_slice()), EndpointRole::Client)
            .unwrap();
        acc = acc
          .wrapping_add(tp.initial_max_data())
          .wrapping_add(tp.max_udp_payload_size());
      }
      acc
    }
    (CodecEngine::Stormpetrel, CodecRow::ParamsWrite) => {
      let mut out = [0u8; 256];
      let mut acc = 0u64;
      for _ in 0..iters {
        let n = transport_params::encode(
          black_box(&fx.params),
          EndpointRole::Client,
          0x0123_4567_89ab_cdef,
          black_box(&mut out),
        )
        .unwrap();
        acc = acc.wrapping_add(n as u64);
      }
      acc
    }

    (CodecEngine::S2nQuicCore, CodecRow::LongHeader) => {
      let addr: S2nSocketAddr = SocketAddr::from(([127, 0, 0, 1], 443)).into();
      let info = ConnectionInfo::new(&addr);
      let validator = FixedLenValidator(8);
      let largest = S2nSpace::Initial.new_packet_number(s2n_varint(0x0040));
      let mut scratch = fx.long_hdr.clone();
      let mut acc = 0u64;
      for _ in 0..iters {
        scratch.copy_from_slice(black_box(&fx.long_hdr));
        let (pkt, _) =
          S2nProtectedPacket::decode(DecoderBufferMut::new(&mut scratch), &info, &validator)
            .unwrap();
        if let S2nProtectedPacket::Initial(init) = pkt {
          let u = init.unprotect(&ZeroHeaderKey, largest).unwrap();
          acc = acc.wrapping_add(u.packet_number.as_u64());
        }
      }
      acc
    }
    (CodecEngine::S2nQuicCore, CodecRow::ShortHeader) => {
      let addr: S2nSocketAddr = SocketAddr::from(([127, 0, 0, 1], 443)).into();
      let info = ConnectionInfo::new(&addr);
      let validator = FixedLenValidator(8);
      let largest = S2nSpace::ApplicationData.new_packet_number(s2n_varint(0x1230));
      let mut scratch = fx.short_hdr.clone();
      let mut acc = 0u64;
      for _ in 0..iters {
        scratch.copy_from_slice(black_box(&fx.short_hdr));
        let (pkt, _) =
          S2nProtectedPacket::decode(DecoderBufferMut::new(&mut scratch), &info, &validator)
            .unwrap();
        if let S2nProtectedPacket::Short(short) = pkt {
          let u = short.unprotect(&ZeroHeaderKey, largest).unwrap();
          acc = acc.wrapping_add(u.packet_number.as_u64());
        }
      }
      acc
    }
    (CodecEngine::S2nQuicCore, CodecRow::Coalesced3) => {
      let addr: S2nSocketAddr = SocketAddr::from(([127, 0, 0, 1], 443)).into();
      let info = ConnectionInfo::new(&addr);
      let validator = FixedLenValidator(8);
      let mut scratch = fx.coalesced_3.clone();
      let mut acc = 0u64;
      for _ in 0..iters {
        scratch.copy_from_slice(black_box(&fx.coalesced_3));
        let mut buf = DecoderBufferMut::new(&mut scratch);
        while !buf.is_empty() {
          let (_pkt, rest) = S2nProtectedPacket::decode(buf, &info, &validator).unwrap();
          acc = acc.wrapping_add(1);
          buf = rest;
        }
      }
      acc
    }
    (CodecEngine::S2nQuicCore, CodecRow::PacketRead) => {
      let addr: S2nSocketAddr = SocketAddr::from(([127, 0, 0, 1], 443)).into();
      let info = ConnectionInfo::new(&addr);
      let validator = FixedLenValidator(8);
      let largest = S2nSpace::ApplicationData.new_packet_number(s2n_varint(0x1230));
      let mut scratch = fx.full_packet.clone();
      let mut acc = 0u64;
      for _ in 0..iters {
        scratch.copy_from_slice(black_box(&fx.full_packet));
        let (pkt, _) =
          S2nProtectedPacket::decode(DecoderBufferMut::new(&mut scratch), &info, &validator)
            .unwrap();
        if let S2nProtectedPacket::Short(short) = pkt {
          let u = short
            .unprotect(&ZeroHeaderKey, largest)
            .unwrap()
            .decrypt(&ZeroPacketKey)
            .unwrap();
          acc = acc.wrapping_add(u.packet_number.as_u64());
          let mut pbuf = u.payload;
          while !pbuf.is_empty() {
            let (frame, rest) = S2nFrameMut::decode_mut(pbuf).unwrap();
            match frame {
              S2nFrame::Ack(ack) => {
                for r in ack.ack_ranges.ack_ranges() {
                  acc = acc
                    .wrapping_add(r.start().as_u64())
                    .wrapping_add(r.end().as_u64());
                }
              }
              S2nFrame::Stream(st) => {
                acc = acc
                  .wrapping_add(st.stream_id.as_u64())
                  .wrapping_add(st.offset.as_u64())
                  .wrapping_add(st.data.as_less_safe_slice().len() as u64);
              }
              _ => {}
            }
            pbuf = rest;
          }
        }
      }
      acc
    }
    (CodecEngine::S2nQuicCore, CodecRow::PacketWrite) => {
      let dcid = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
      let largest = S2nSpace::ApplicationData.new_packet_number(s2n_varint(0x1230));
      let pn = S2nSpace::ApplicationData
        .new_packet_number(s2n_varint(0x1234))
        .truncate(largest)
        .unwrap();
      let ranges = [
        s2n_varint(100)..=s2n_varint(108),
        s2n_varint(90)..=s2n_varint(96),
        s2n_varint(80)..=s2n_varint(86),
        s2n_varint(70)..=s2n_varint(76),
      ];
      let ack = s2n_frame::Ack {
        ack_delay: s2n_varint(25),
        ack_ranges: SliceAckRanges(&ranges),
        ecn_counts: None,
      };
      let data = [0x5au8; 1_150];
      let stream = s2n_frame::Stream {
        stream_id: s2n_varint(4),
        offset: s2n_varint(65_536),
        is_last_frame: false,
        is_fin: false,
        data: &data[..],
      };
      let mut payload_buf = [0u8; 1_452];
      let mut pkt_buf = [0u8; 1_452];
      let mut acc = 0u64;
      for _ in 0..iters {
        let mut p_enc = EncoderBuffer::new(black_box(&mut payload_buf));
        ack.encode(&mut p_enc);
        stream.encode(&mut p_enc);
        let plen = p_enc.len();
        let mut h_enc = EncoderBuffer::new(black_box(&mut pkt_buf));
        let pkt = S2nShort {
          spin_bit: S2nSpinBit::One,
          key_phase: S2nKeyPhase::Zero,
          destination_connection_id: &dcid[..],
          packet_number: pn,
          payload: &payload_buf[..plen],
        };
        pkt.encode(&mut h_enc);
        acc = acc.wrapping_add(h_enc.len() as u64);
      }
      acc
    }
    (CodecEngine::S2nQuicCore, CodecRow::ParamsRead) => {
      let mut acc = 0u64;
      for _ in 0..iters {
        let (tp, _) =
          ClientTransportParameters::decode(DecoderBuffer::new(black_box(&fx.params_wire)))
            .unwrap();
        acc = acc
          .wrapping_add(tp.initial_max_data.as_u64())
          .wrapping_add(tp.max_udp_payload_size.as_u64());
      }
      acc
    }
    (CodecEngine::S2nQuicCore, CodecRow::ParamsWrite) => {
      let scid = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
      let ctp = ClientTransportParameters {
        max_idle_timeout: MaxIdleTimeout::new(s2n_varint(30_000)).unwrap(),
        max_udp_payload_size: MaxUdpPayloadSize::new(s2n_varint(1_452)).unwrap(),
        initial_max_data: InitialMaxData::new(s2n_varint(4_194_304)).unwrap(),
        initial_max_stream_data_bidi_local: InitialMaxStreamDataBidiLocal::new(s2n_varint(
          1_048_576,
        ))
        .unwrap(),
        initial_max_stream_data_bidi_remote: InitialMaxStreamDataBidiRemote::new(s2n_varint(
          1_048_576,
        ))
        .unwrap(),
        initial_max_stream_data_uni: InitialMaxStreamDataUni::new(s2n_varint(1_048_576)).unwrap(),
        initial_max_streams_bidi: InitialMaxStreamsBidi::new(s2n_varint(128)).unwrap(),
        initial_max_streams_uni: InitialMaxStreamsUni::new(s2n_varint(128)).unwrap(),
        ack_delay_exponent: AckDelayExponent::new(3).unwrap(),
        max_ack_delay: MaxAckDelay::new(s2n_varint(25)).unwrap(),
        migration_support: MigrationSupport::Enabled,
        active_connection_id_limit: ActiveConnectionIdLimit::new(s2n_varint(4)).unwrap(),
        initial_source_connection_id: Some(
          InitialSourceConnectionId::new(UnboundedId::try_from_bytes(&scid).unwrap()).unwrap(),
        ),
        max_datagram_frame_size: MaxDatagramFrameSize::new(s2n_varint(1_452)).unwrap(),
        ..Default::default()
      };
      let mut out = [0u8; 256];
      let mut acc = 0u64;
      for _ in 0..iters {
        let mut enc = EncoderBuffer::new(black_box(&mut out));
        ctp.encode(&mut enc);
        acc = acc.wrapping_add(enc.len() as u64);
      }
      acc
    }

    (CodecEngine::Quinn011, CodecRow::LongHeader) => {
      let parser = quinn_v011::FixedLengthConnectionIdParser::new(8);
      let mut acc = 0u64;
      for _ in 0..iters {
        let buf = BytesMut::from(black_box(fx.long_hdr.as_slice()));
        let (pd, _) = quinn_v011::PartialDecode::new(buf, &parser, &[VERSION_1], true).unwrap();
        acc = acc
          .wrapping_add(pd.len() as u64)
          .wrapping_add(pd.dst_cid().len() as u64);
      }
      acc
    }
    (CodecEngine::Quinn011, CodecRow::ShortHeader) => {
      let parser = quinn_v011::FixedLengthConnectionIdParser::new(8);
      let mut acc = 0u64;
      for _ in 0..iters {
        let buf = BytesMut::from(black_box(fx.short_hdr.as_slice()));
        let (pd, _) = quinn_v011::PartialDecode::new(buf, &parser, &[VERSION_1], true).unwrap();
        acc = acc
          .wrapping_add(pd.len() as u64)
          .wrapping_add(pd.dst_cid().len() as u64);
      }
      acc
    }
    (CodecEngine::Quinn011, CodecRow::Coalesced3) => {
      let parser = quinn_v011::FixedLengthConnectionIdParser::new(8);
      let mut acc = 0u64;
      for _ in 0..iters {
        let mut cur = Some(BytesMut::from(black_box(fx.coalesced_3.as_slice())));
        while let Some(buf) = cur {
          let (pd, rest) =
            quinn_v011::PartialDecode::new(buf, &parser, &[VERSION_1], true).unwrap();
          acc = acc.wrapping_add(pd.len() as u64);
          cur = rest;
        }
      }
      acc
    }
    (CodecEngine::Quinn011, CodecRow::ParamsRead) => {
      let mut acc = 0u64;
      for _ in 0..iters {
        let mut slice = black_box(fx.params_wire.as_slice());
        let tp = quinn_v011::transport_parameters::TransportParameters::read(
          quinn_v011::Side::Server,
          &mut slice,
        )
        .unwrap();
        black_box(tp);
        acc = acc.wrapping_add((fx.params_wire.len() - slice.len()) as u64);
      }
      acc
    }
    (CodecEngine::Quinn011, CodecRow::ParamsWrite) => {
      let mut slice = fx.params_wire.as_slice();
      let tp = quinn_v011::transport_parameters::TransportParameters::read(
        quinn_v011::Side::Server,
        &mut slice,
      )
      .unwrap();
      let mut out = Vec::with_capacity(256);
      let mut acc = 0u64;
      for _ in 0..iters {
        out.clear();
        black_box(&tp).write(&mut out);
        acc = acc.wrapping_add(out.len() as u64);
      }
      acc
    }

    (CodecEngine::QuinnMain, CodecRow::LongHeader) => {
      let parser = quinn_main::FixedLengthConnectionIdParser::new(8);
      let mut acc = 0u64;
      for _ in 0..iters {
        let buf = BytesMut::from(black_box(fx.long_hdr.as_slice()));
        let (pd, _) = quinn_main::PartialDecode::new(buf, &parser, &[VERSION_1], true).unwrap();
        acc = acc
          .wrapping_add(pd.len() as u64)
          .wrapping_add(pd.dst_cid().len() as u64);
      }
      acc
    }
    (CodecEngine::QuinnMain, CodecRow::ShortHeader) => {
      let parser = quinn_main::FixedLengthConnectionIdParser::new(8);
      let mut acc = 0u64;
      for _ in 0..iters {
        let buf = BytesMut::from(black_box(fx.short_hdr.as_slice()));
        let (pd, _) = quinn_main::PartialDecode::new(buf, &parser, &[VERSION_1], true).unwrap();
        acc = acc
          .wrapping_add(pd.len() as u64)
          .wrapping_add(pd.dst_cid().len() as u64);
      }
      acc
    }
    (CodecEngine::QuinnMain, CodecRow::Coalesced3) => {
      let parser = quinn_main::FixedLengthConnectionIdParser::new(8);
      let mut acc = 0u64;
      for _ in 0..iters {
        let mut cur = Some(BytesMut::from(black_box(fx.coalesced_3.as_slice())));
        while let Some(buf) = cur {
          let (pd, rest) =
            quinn_main::PartialDecode::new(buf, &parser, &[VERSION_1], true).unwrap();
          acc = acc.wrapping_add(pd.len() as u64);
          cur = rest;
        }
      }
      acc
    }
    (CodecEngine::QuinnMain, CodecRow::ParamsRead) => {
      let mut acc = 0u64;
      for _ in 0..iters {
        let mut slice = black_box(fx.params_wire.as_slice());
        let tp = quinn_main::transport_parameters::TransportParameters::read(
          quinn_main::Side::Server,
          &mut slice,
        )
        .unwrap();
        black_box(tp);
        acc = acc.wrapping_add((fx.params_wire.len() - slice.len()) as u64);
      }
      acc
    }
    (CodecEngine::QuinnMain, CodecRow::ParamsWrite) => {
      let mut slice = fx.params_wire.as_slice();
      let tp = quinn_main::transport_parameters::TransportParameters::read(
        quinn_main::Side::Server,
        &mut slice,
      )
      .unwrap();
      let mut out = Vec::with_capacity(256);
      let mut acc = 0u64;
      for _ in 0..iters {
        out.clear();
        black_box(&tp).write(&mut out);
        acc = acc.wrapping_add(out.len() as u64);
      }
      acc
    }

    (
      CodecEngine::Quinn011 | CodecEngine::QuinnMain,
      CodecRow::PacketRead | CodecRow::PacketWrite,
    ) => {
      panic!(
        "quinn-proto frame codec is private; packet_read/packet_write run on stormpetrel and s2n_quic_core"
      );
    }
  }
}

pub fn run_count(engine: CodecEngine, row: CodecRow, iterations: usize) {
  let fx = build_fixtures();
  let total = iterations * BATCH;
  let acc = run_loop(engine, row, &fx, total);
  black_box(acc);
  println!("{} {} {iterations}", engine.name(), row.name());
}

pub fn run_metrics(engine: CodecEngine, row: CodecRow) -> Metrics {
  let fx = build_fixtures();
  // Warm up once outside the allocation window.
  black_box(run_loop(engine, row, &fx, 4));
  counting::reset();
  counting::arm_post_handshake();
  let wall_start = Instant::now();
  let acc = counting::in_bucket(Bucket::Codec, || run_loop(engine, row, &fx, BATCH));
  let wall_time_ns = wall_start.elapsed().as_nanos() as u64;
  counting::disarm_post_handshake();
  black_box(acc);

  let snap = counting::snapshot(Bucket::Codec);
  Metrics {
    family: "codec",
    engine: engine.name(),
    row: row.name(),
    client_tx_datagrams: 0,
    client_rx_datagrams: 0,
    server_tx_datagrams: 0,
    server_rx_datagrams: 0,
    line_sent: 0,
    line_lost: 0,
    line_delivered: 0,
    client_allocs_post_hs: snap.post_hs_allocs,
    client_bytes_post_hs: snap.post_hs_bytes,
    client_peak_bytes: snap.peak,
    server_allocs_post_hs: 0,
    server_bytes_post_hs: 0,
    server_peak_bytes: 0,
    idle_per_conn_bytes: None,
    sim_time_ns: 0,
    wall_time_ns,
    ops: BATCH as u64,
    fingerprint: acc,
  }
}
