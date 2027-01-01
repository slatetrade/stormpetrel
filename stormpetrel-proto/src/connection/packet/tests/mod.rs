//! Unit tests for packet-layer coordination (`connection/{item,packet,build}.rs`).

mod every_row;
mod two_ends;

use std::{alloc::Global, collections::VecDeque, vec, vec::Vec};

use crate::{
  cid::ConnectionId,
  connection::{
    build::{Ask, Draft, Why},
    item::{Control, Item, Lent},
    packet::{Arrived, Cut, Fault, Next, Opening, Packets, Reading},
  },
  error::TransportError,
  frame::{
    ConnectionCloseFrame, Frame, NewConnectionIdFrame, NewTokenFrame, PathChallengeFrame,
    PathResponseFrame, RetireConnectionIdFrame, decode_payload,
  },
  keys::{
    plain::{Plain, PlainPacket},
    protect::Purpose,
  },
  limits::Limits,
  packet::{PacketType, VERSION_1},
  received::EcnCodepoint,
  recovery::{Fate, Settled},
  stream::types::PeerLimits,
  time::Time,
};

pub(super) const MS: u64 = 1_000_000;

/// Owned connection-level control frame stored inside [`VecControl`].
#[derive(Debug, Clone, Eq, PartialEq)]
pub(super) enum OwnedFrame {
  HandshakeDone,
  Ping,
  PathChallenge([u8; 8]),
  PathResponse([u8; 8]),
  NewToken(Vec<u8>),
  NewConnectionId {
    seq: u64,
    retire: u64,
    cid: ConnectionId,
    token: [u8; 16],
  },
  RetireConnectionId(u64),
}

impl OwnedFrame {
  pub(super) fn as_frame(&self) -> Frame<'_> {
    match self {
      Self::HandshakeDone => Frame::HandshakeDone,
      Self::Ping => Frame::Ping,
      Self::PathChallenge(d) => Frame::PathChallenge(PathChallengeFrame::new(*d)),
      Self::PathResponse(d) => Frame::PathResponse(PathResponseFrame::new(*d)),
      Self::NewToken(t) => Frame::NewToken(NewTokenFrame::new(t).expect("non-empty token")),
      Self::NewConnectionId {
        seq,
        retire,
        cid,
        token,
      } => Frame::NewConnectionId(
        NewConnectionIdFrame::new(*seq, *retire, *cid, *token).expect("valid ncid"),
      ),
      Self::RetireConnectionId(seq) => {
        Frame::RetireConnectionId(RetireConnectionIdFrame::new(*seq).expect("valid seq"))
      }
    }
  }
}

/// Queue-backed [`Control`] implementation for packet-layer tests.
#[derive(Debug, Default)]
pub(super) struct VecControl {
  pub(super) queue: VecDeque<(Item, OwnedFrame)>,
  pub(super) allow_long_headers: bool,
  pub(super) reenqueue_lost: bool,
  pub(super) settled_items: Vec<(Item, Fate)>,
  pub(super) settled_packets: Vec<Settled>,
  pub(super) written_count: usize,
}

impl VecControl {
  pub(super) fn new() -> Self {
    Self::default()
  }

  pub(super) fn push(&mut self, item: Item, frame: OwnedFrame) {
    self.queue.push_back((item, frame));
  }
}

impl Control for VecControl {
  fn front(&self, kind: PacketType, room: usize) -> Option<(Item, Frame<'_>)> {
    if !self.allow_long_headers && !kind.is_one_rtt() {
      return None;
    }
    let (item, owned) = self.queue.front()?;
    let frame = owned.as_frame();
    let len = frame.encoded_len().ok()?;
    if len <= room {
      Some((*item, frame))
    } else {
      None
    }
  }

  fn written(&mut self, _kind: PacketType) {
    let _ = self.queue.pop_front();
    self.written_count += 1;
  }

  fn settled(&mut self, item: Item, fate: Fate) {
    self.settled_items.push((item, fate));
    if self.reenqueue_lost && fate == Fate::Lost {
      match item {
        Item::HandshakeDone => self.push(Item::HandshakeDone, OwnedFrame::HandshakeDone),
        Item::Token => self.push(Item::Token, OwnedFrame::NewToken(vec![0xaa; 12])),
        Item::NewId(seq) => self.push(
          Item::NewId(seq),
          OwnedFrame::NewConnectionId {
            seq,
            retire: 0,
            cid: ConnectionId::from_slice(&[0x44; 8]).unwrap(),
            token: [0x77; 16],
          },
        ),
        Item::RetireId(seq) => self.push(Item::RetireId(seq), OwnedFrame::RetireConnectionId(seq)),
        _ => {}
      }
    }
  }

  fn packet(&mut self, packet: Settled) {
    self.settled_packets.push(packet);
  }
}

/// Pair of `Packets<Plain, Vec<u8>>` endpoints with matching keys at every level.
pub(super) struct PlainPair {
  pub(super) client: Packets<Plain, Vec<u8>, Global>,
  pub(super) server: Packets<Plain, Vec<u8>, Global>,
  pub(super) client_cid: ConnectionId,
  pub(super) server_cid: ConnectionId,
  pub(super) plain: Plain,
  pub(super) client_data_next: PlainPacket,
  pub(super) server_data_next: PlainPacket,
}

impl PlainPair {
  pub(super) fn new(limits: Limits, datagram_most: Option<u64>, first_change: u64) -> Self {
    let client_cid = ConnectionId::from_slice(&[0x11; 8]).unwrap();
    let server_cid = ConnectionId::from_slice(&[0x22; 8]).unwrap();
    Self::with_cids(limits, VERSION_1, client_cid, server_cid, datagram_most, first_change)
  }

  pub(super) fn with_cids(
    limits: Limits,
    version: u32,
    client_cid: ConnectionId,
    server_cid: ConnectionId,
    datagram_most: Option<u64>,
    first_change: u64,
  ) -> Self {
    use crate::transport_params::EndpointRole;

    let mut client = Packets::new_in(
      true,
      limits,
      version,
      client_cid.len() as u8,
      datagram_most,
      Global,
    );
    let mut server = Packets::new_in(
      false,
      limits,
      version,
      server_cid.len() as u8,
      datagram_most,
      Global,
    );
    let plain = Plain::new(0x55aa);
    for (kind, shared) in [
      (PacketType::Initial, 10u64),
      (PacketType::ZeroRtt, 20),
      (PacketType::Handshake, 30),
    ] {
      let (ch, cp) = plain.keys(kind, EndpointRole::Client, shared);
      let (sh, sp) = plain.keys(kind, EndpointRole::Server, shared);
      match kind {
        PacketType::Initial => {
          client.levels_mut().install_initial(ch, cp);
          server.levels_mut().install_initial(sh, sp);
        }
        PacketType::ZeroRtt => {
          client.levels_mut().install_early(ch, cp);
          server.levels_mut().install_early(sh, sp);
        }
        PacketType::Handshake => {
          client.levels_mut().install_handshake(ch, cp);
          server.levels_mut().install_handshake(sh, sp);
        }
        PacketType::OneRtt => unreachable!(),
      }
    }
    let (cdh, cdp) = plain.keys(PacketType::OneRtt, EndpointRole::Client, 40);
    let (sdh, sdp) = plain.keys(PacketType::OneRtt, EndpointRole::Server, 40);
    let cdp1 = cdp.next_generation();
    let sdp1 = sdp.next_generation();
    let cdp2 = cdp1.next_generation();
    let sdp2 = sdp1.next_generation();
    client.levels_mut().install_data(cdh, cdp, cdp1, first_change);
    server.levels_mut().install_data(sdh, sdp, sdp1, first_change);
    client.levels_mut().complete();
    server.levels_mut().complete();
    client.levels_mut().confirm();
    server.levels_mut().confirm();

    let peer_limits = PeerLimits {
      initial_max_data: limits.connection_window(),
      initial_max_stream_data_bidi_local: limits.stream_window(),
      initial_max_stream_data_bidi_remote: limits.stream_window(),
      initial_max_stream_data_uni: limits.stream_window(),
      initial_max_streams_bidi: limits.max_peer_bidi_streams().max(8) as u64,
      initial_max_streams_uni: limits.max_peer_uni_streams().max(8) as u64,
      max_datagram_frame_size: datagram_most,
    };
    client.streams_mut().peer_limits(peer_limits).unwrap();
    server.streams_mut().peer_limits(peer_limits).unwrap();

    Self {
      client,
      server,
      client_cid,
      server_cid,
      plain,
      client_data_next: cdp2,
      server_data_next: sdp2,
    }
  }
}

pub(super) fn ask_for<'a>(
  kind: PacketType,
  to: ConnectionId,
  from: ConnectionId,
  why: Why,
) -> Ask<'a> {
  Ask {
    kind,
    to,
    from,
    token: &[],
    why,
    purpose: Purpose::Traffic,
    path_probe: false,
    is_confirmed: true,
    spin: false,
    must_pad: false,
  }
}

/// Summary of delivering one packet from a datagram.
#[derive(Debug, Default)]
pub(super) struct Delivered {
  pub(super) opened: usize,
  pub(super) again: usize,
  pub(super) no_keys: usize,
  pub(super) refused: usize,
  pub(super) passed: usize,
  pub(super) conn_frames: Vec<u64>,
  pub(super) closed: Option<(bool, u64, Vec<u8>)>,
  pub(super) datagrams: Vec<Vec<u8>>,
  pub(super) fault: Option<Fault>,
  pub(super) act_err: Option<(TransportError, u64)>,
  pub(super) broken: Option<TransportError>,
  pub(super) readings: Vec<Reading>,
}

/// Processes every packet in `datagram` through `next -> open -> read -> act -> note`,
/// checking `digest_without_levels` invariance on every unopened or faulted packet.
pub(super) fn deliver_datagram(
  dst: &mut Packets<Plain, Vec<u8>, Global>,
  ctrl: &mut VecControl,
  now: Time,
  ecn: EcnCodepoint,
  datagram: &mut [u8],
  mut on_lent: impl FnMut(Lent<'_>) -> usize,
) -> Delivered {
  let mut out = Delivered::default();
  let mut off = 0usize;
  while let Some(rest) = datagram.get(off..) {
    let Some(next) = dst.next(rest) else {
      break;
    };
    match next {
      Next::Retry(n) | Next::Versions(n) | Next::Passed(n) => {
        out.passed += 1;
        off += n;
      }
      Next::Packet(cut) => {
        #[cfg(feature = "simulation")]
        let before = dst.digest_without_levels();
        let pkt = &mut datagram[off..off + cut.len];
        match dst.open(now, &cut, pkt) {
          Opening::Again => {
            #[cfg(feature = "simulation")]
            assert_eq!(dst.digest_without_levels(), before);
            out.again += 1;
          }
          Opening::NoKeys => {
            #[cfg(feature = "simulation")]
            assert_eq!(dst.digest_without_levels(), before);
            out.no_keys += 1;
          }
          Opening::Refused => {
            #[cfg(feature = "simulation")]
            assert_eq!(dst.digest_without_levels(), before);
            out.refused += 1;
          }
          Opening::Broken(e) => {
            #[cfg(feature = "simulation")]
            assert_eq!(dst.digest_without_levels(), before);
            out.broken = Some(e);
            break;
          }
          Opening::Open {
            number,
            generation,
            payload,
          } => {
            let plain = &pkt[payload];
            match dst.read(cut.kind, plain) {
              Err(f) => {
                #[cfg(feature = "simulation")]
                assert_eq!(dst.digest_without_levels(), before);
                out.fault = Some(f);
                break;
              }
              Ok(reading) => {
                out.readings.push(reading);
                let arrived = Arrived {
                  at: now,
                  now,
                  kind: cut.kind,
                  number,
                  generation,
                  is_confirmed: true,
                };
                let mut deferred_close: Option<(bool, u64, Vec<u8>)> = None;
                let mut failed = false;
                for frame_res in decode_payload(plain).expect("pass 1 validated payload") {
                  let frame = frame_res.expect("pass 1 validated frame");
                  let ftype = crate::connection::packet::frame_type_id(&frame);
                  match dst.act(&arrived, &frame, ctrl, &mut |lent| {
                    if let Lent::Datagram(d) = lent {
                      out.datagrams.push(d.to_vec());
                    }
                    on_lent(lent)
                  }) {
                    Ok(true) => {}
                    Ok(false) => {
                      out.conn_frames.push(ftype);
                      if let Frame::ConnectionClose(cc) = frame {
                        deferred_close = Some((
                          cc.is_application(),
                          cc.error_code(),
                          cc.reason().to_vec(),
                        ));
                      }
                    }
                    Err(e) => {
                      out.act_err = Some((e, ftype));
                      failed = true;
                      break;
                    }
                  }
                }
                if failed {
                  break;
                }
                dst.note(&arrived, reading.asks, ecn);
                out.opened += 1;
                if let Some(close) = deferred_close {
                  let _ = on_lent(Lent::Reason(&close.2));
                  out.closed = Some(close);
                  break;
                }
              }
            }
          }
        }
        off += cut.len;
      }
    }
  }
  out
}

pub(super) fn build_and_seal_one(
  src: &mut Packets<Plain, Vec<u8>, Global>,
  ctrl: &mut VecControl,
  now: Time,
  ask: &Ask<'_>,
  buf: &mut [u8],
) -> Option<Draft> {
  let draft = src.build(now, ask, ctrl, buf, 0)?;
  src.seal(now, &draft, false, ctrl, buf).unwrap();
  Some(draft)
}

#[allow(dead_code)]
pub(super) fn dummy_close_frame() -> ConnectionCloseFrame<'static> {
  ConnectionCloseFrame::transport(0, 0, b"").unwrap()
}

#[allow(dead_code)]
pub(super) fn cut_len(cut: &Cut) -> usize {
  cut.len
}
