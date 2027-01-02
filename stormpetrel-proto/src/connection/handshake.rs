//! TLS handshake lifecycle, transport parameters, Retry, Version Negotiation,
//! and key installation for [`Connection`] (RFC 9000 §§6–8, §18; RFC 9001 §§4–8).

use core::time::Duration;
use std::alloc::Allocator;

use crate::{
  connection::{
    Connection, EVT_CONFIRMED, EVT_IDS, EarlyData, FLAG_KNOWS_PEER, Handshake, Role,
    end::{Reason, State as EndState},
    item::Back,
    own::Owing,
    parameters,
  },
  error::TransportError,
  keys::{
    Crypto, ResetToken,
    retry::{RetryFault, check_retry},
  },
  packet::{PacketType, ProtectedPacket, decode_packet_for_version},
  received::Space,
  stream::types::{CryptoError, Level, PeerLimits},
  time::Time,
  transport_params::{self, EndpointRole},
};

#[cfg(feature = "simulation")]
use crate::simulation::MARK_HANDSHAKE_RETRY_ACCEPTED;

/// TLS alert `missing_extension` (109 = `0x6d`, RFC 9001 §8.2).
const TLS_ALERT_MISSING_EXTENSION: u8 = 0x6d;

/// Frame type identifier for `CRYPTO` (`0x06`, RFC 9000 §19.6).
const CRYPTO_FRAME_TYPE: u64 = 0x06;

impl<Ro: Role, C: Crypto, B: AsRef<[u8]>, A: Allocator> Connection<Ro, C, B, A> {
  /// Encodes our local QUIC transport parameters into `out`, using `seed` to
  /// permute parameter order and emit a reserved GREASE parameter (RFC 9000 §18).
  ///
  /// Returns `None` if `out` is too small.
  pub fn local_parameters(&self, seed: u64, out: &mut [u8]) -> Option<usize> {
    let (sender, server) = if Ro::IS_CLIENT {
      (EndpointRole::Client, None)
    } else {
      (
        EndpointRole::Server,
        Some((&self.first, self.crypto.reset_token(&self.our_first_id))),
      )
    };
    let tp = parameters::ours(&self.config, self.our_first_id, server);
    transport_params::encode(&tp, sender, seed, out).ok()
  }

  /// Validates and applies the peer's transport parameters delivered by TLS.
  ///
  /// Only the first call takes effect; invalid parameters close the connection
  /// with `TRANSPORT_PARAMETER_ERROR` (or `PROTOCOL_VIOLATION`) and frame type
  /// `CRYPTO` (`0x06`).
  pub fn peer_parameters(&mut self, now: Time, octets: &[u8], _early: EarlyData) {
    self.seen = self.seen.max(now);
    let now = self.seen;
    if self.flag(FLAG_KNOWS_PEER) || self.own.end.state() != EndState::Open {
      return;
    }
    self.set_flag(FLAG_KNOWS_PEER);

    let tp = match parameters::peers(Ro::IS_CLIENT, octets, &self.first, None) {
      Ok(tp) => tp,
      Err(error) => {
        self.close_transport(now, error, CRYPTO_FRAME_TYPE);
        return;
      }
    };

    self
      .packets
      .recovery
      .set_peer_max_ack_delay(Duration::from_millis(u64::from(tp.max_ack_delay())));
    self
      .packets
      .set_peer_ack_exponent(tp.ack_delay_exponent());

    let limits = PeerLimits::from_transport_params(&tp);
    if let Err(err) = self.packets.streams.peer_limits(limits) {
      self.close_transport(now, err, CRYPTO_FRAME_TYPE);
      return;
    }

    self
      .own
      .end
      .peer_idle(Duration::from_millis(tp.max_idle_timeout()));
    self.own.ids.peer_allows(tp.active_connection_id_limit());
    if self.own.ids.wanted() > 0 {
      self.events |= EVT_IDS;
    }

    if Ro::IS_CLIENT {
      if let Some(tok) = tp.stateless_reset_token() {
        self.own.ids.set_first_token(ResetToken::new(*tok));
        self.events |= EVT_IDS;
      }
      if let Some(pref) = tp.preferred_address()
        && let Err(err) = self
          .own
          .ids
          .add_preferred(pref.cid(), ResetToken::new(*pref.stateless_reset_token()))
      {
        self.close_transport(now, err, CRYPTO_FRAME_TYPE);
        return;
      }
    }

    if tp.disable_active_migration() {
      self.own.paths.forbid_moves();
    }
  }

  /// Installs Handshake encryption keys and marks the end of the Initial
  /// `CRYPTO` stream (RFC 9001 §4.1.3).
  ///
  /// Closes the connection with `PROTOCOL_VIOLATION` if Initial `CRYPTO` bytes
  /// remain unconsumed by TLS.
  pub fn install_handshake(&mut self, headers: C::Header, packets: C::Packet) {
    if self.own.end.state() != EndState::Open {
      return;
    }
    if let Err(err) = self.packets.streams.end_crypto(Level::Initial) {
      self.close_transport(self.seen, err, CRYPTO_FRAME_TYPE);
      return;
    }
    self.packets.levels.install_handshake(headers, packets);
  }

  /// Installs the first two generations of 1-RTT packet protection keys.
  ///
  /// `chance` chooses the packet threshold (`10..=1000`) for the first
  /// automatic key update.
  pub fn install_data(
    &mut self,
    headers: C::Header,
    now: C::Packet,
    next: C::Packet,
    chance: u64,
  ) {
    if self.own.end.state() != EndState::Open {
      return;
    }
    let first_change = 10u64.saturating_add(chance.checked_rem(991).unwrap_or(0));
    self
      .packets
      .levels
      .install_data(headers, now, next, first_change);
  }

  /// Marks the TLS handshake complete at `now` (RFC 9001 §4.1.1).
  ///
  /// Only the first call takes effect. Closes with TLS alert
  /// `missing_extension` (`0x016d`) if [`peer_parameters`](Self::peer_parameters)
  /// was never delivered (RFC 9001 §8.2), or `PROTOCOL_VIOLATION` if Handshake
  /// `CRYPTO` data remains unconsumed. A server confirms immediately and queues
  /// `HANDSHAKE_DONE`.
  pub fn handshake_complete(&mut self, now: Time) {
    self.seen = self.seen.max(now);
    let now = self.seen;
    if self.own.end.state() != EndState::Open
      || matches!(self.state, Handshake::Complete | Handshake::Confirmed)
    {
      return;
    }
    if !self.flag(FLAG_KNOWS_PEER) {
      self.close_transport(
        now,
        TransportError::CryptoError(TLS_ALERT_MISSING_EXTENSION),
        CRYPTO_FRAME_TYPE,
      );
      return;
    }
    if let Err(err) = self.packets.streams.end_crypto(Level::Handshake) {
      self.close_transport(now, err, CRYPTO_FRAME_TYPE);
      return;
    }

    self.packets.levels.complete();
    if !(super::planted_mistake() == 10 && Ro::IS_CLIENT) {
      self.own.end.completed();
    }
    self.state = Handshake::Complete;

    if !Ro::IS_CLIENT {
      self.own.done = Owing::Owed;
      self.confirm();
    }
  }

  /// Queues outbound TLS handshake octets at `level`.
  pub fn write_crypto(&mut self, level: Level, octets: B) -> Result<(), (B, CryptoError)> {
    if self.own.end.state() != EndState::Open {
      return Err((octets, CryptoError::Discarded));
    }
    self.packets.streams.write_crypto(level, octets)
  }

  /// Reports a fatal TLS alert (`0x0100 + alert`), closing the connection with
  /// `CRYPTO_ERROR` and frame type `CRYPTO` (`0x06`, RFC 9001 §4.8).
  pub fn fail(&mut self, now: Time, alert: u8) {
    self.seen = self.seen.max(now);
    let now = self.seen;
    self.close_transport(now, TransportError::CryptoError(alert), CRYPTO_FRAME_TYPE);
  }

  /// Supplies the next 1-RTT packet protection key generation in response to
  /// [`Event::WantsKeys`](super::Event::WantsKeys).
  pub fn bring_next_keys(&mut self, next: C::Packet) -> bool {
    if self.own.end.state() != EndState::Open {
      return false;
    }
    self
      .packets
      .levels
      .data()
      .is_some_and(|d| d.bring_next(next))
  }

  // ── Internal handshake transitions ─────────────────────────────────────────

  pub(super) fn confirm(&mut self) {
    if self.state != Handshake::Complete {
      return;
    }
    self.state = Handshake::Confirmed;
    self.packets.levels.confirm();
    self.own.end.confirmed();
    self.own.paths.confirmed();
    self.packets.end_level(PacketType::Handshake, &mut self.own);
    self.clear_space_queues(Space::Handshake);
    self.events |= EVT_CONFIRMED;
  }

  pub(super) fn handle_retry(&mut self, raw: &[u8]) {
    if self.first.retry_id.is_some() {
      return;
    }
    let Ok((_, ProtectedPacket::Retry(retry))) =
      decode_packet_for_version(raw, usize::from(self.packets.our_id_len), self.config.version())
    else {
      return;
    };
    if retry.dcid() != self.our_first_id {
      return;
    }
    match check_retry(&self.crypto, &self.first.first_id, &retry) {
      Err(RetryFault::Dropped) => return,
      Err(RetryFault::TokenTooLong) => {
        self.own.end.stop(Reason::LongToken);
        return;
      }
      Ok(()) => {}
    }

    let tok = retry.token();
    if self.token.ensure(tok.len()).is_err() {
      return;
    }
    if let Some(dst) = self.token.as_mut().get_mut(..tok.len()) {
      dst.copy_from_slice(tok);
    }
    self.token_len = tok.len() as u16;

    let retry_scid = retry.scid();
    self.first.retry_id = Some(retry_scid);
    self.own.ids.set_first(retry_scid);

    let (hdr, pkt) = self.crypto.initial(&retry_scid, EndpointRole::Client);
    self.packets.levels.install_initial(hdr, pkt);

    let back = Back {
      streams: &mut self.packets.streams,
      received: &mut self.packets.received,
      control: &mut self.own,
    };
    self.packets.recovery.retry(back);
    self.clear_space_queues(Space::Initial);
    #[cfg(feature = "simulation")]
    {
      self.marks |= MARK_HANDSHAKE_RETRY_ACCEPTED;
    }
  }

  pub(super) fn handle_version_negotiation(&mut self, raw: &[u8]) {
    if self.first.retry_id.is_some() {
      return;
    }
    let Ok((_, ProtectedPacket::VersionNegotiation(vn))) =
      decode_packet_for_version(raw, usize::from(self.packets.our_id_len), self.config.version())
    else {
      return;
    };
    if vn.dcid() != self.our_first_id.as_bytes() || vn.scid() != self.first.first_id.as_bytes() {
      return;
    }
    let mut count = 0usize;
    let mut has_ours = false;
    for v in vn.supported_versions() {
      count = count.saturating_add(1);
      if v == 0 {
        return;
      }
      if v == self.config.version() {
        has_ours = true;
      }
    }
    if count == 0 || has_ours {
      return;
    }
    self.own.end.stop(Reason::NoVersion);
  }
}
