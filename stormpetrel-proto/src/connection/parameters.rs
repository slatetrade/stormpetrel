//! Local transport parameter construction and peer transport parameter
//! validation (RFC 9000 §7.3, §7.4, §18.2; RFC 9221 §3).

use crate::{
  cid::ConnectionId,
  connection::config::Config,
  error::TransportError,
  keys::ResetToken,
  stream::types::PeerLimits,
  transport_params::{self, EndpointRole, MAX_MAX_ACK_DELAY, TransportParameters},
  varint,
};

/// Peer active connection ID limit we advertise (`active_connection_id_limit`):
/// three paths plus two spares in reserve.
const THEIR_IDS: u64 = 5;

/// The eight transport parameter limits that govern 0-RTT early data
/// compatibility (RFC 9000 §7.4.1, RFC 9221 §3).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct Eight {
  pub(crate) limits: PeerLimits,
  pub(crate) active_connection_id_limit: u64,
}

const _: () = assert!(size_of::<Eight>() <= 80);

impl Eight {
  /// Extracts the eight 0-RTT-governing limits from decoded transport parameters.
  #[inline]
  pub(crate) const fn of(parameters: &TransportParameters) -> Self {
    Self {
      limits: PeerLimits::from_transport_params(parameters),
      active_connection_id_limit: parameters.active_connection_id_limit(),
    }
  }

  #[inline]
  const fn holds_impl(
    &self,
    then: &Self,
    allow_cid_shrink: bool,
    gone_datagram_unchanged: bool,
  ) -> bool {
    let datagram_ok = if gone_datagram_unchanged && self.limits.max_datagram_frame_size.is_none() {
      true
    } else {
      let cur = match self.limits.max_datagram_frame_size {
        Some(v) => v,
        None => 0,
      };
      let prev = match then.limits.max_datagram_frame_size {
        Some(v) => v,
        None => 0,
      };
      cur >= prev
    };

    self.limits.initial_max_data >= then.limits.initial_max_data
      && self.limits.initial_max_stream_data_bidi_local
        >= then.limits.initial_max_stream_data_bidi_local
      && self.limits.initial_max_stream_data_bidi_remote
        >= then.limits.initial_max_stream_data_bidi_remote
      && self.limits.initial_max_stream_data_uni >= then.limits.initial_max_stream_data_uni
      && self.limits.initial_max_streams_bidi >= then.limits.initial_max_streams_bidi
      && self.limits.initial_max_streams_uni >= then.limits.initial_max_streams_uni
      && (allow_cid_shrink || self.active_connection_id_limit >= then.active_connection_id_limit)
      && datagram_ok
  }

  /// Returns `true` if none of the eight limits in `self` is smaller than in `then`.
  ///
  /// An absent `max_datagram_frame_size` counts as `0`.
  #[inline]
  pub(crate) const fn holds(&self, then: &Self) -> bool {
    self.holds_impl(then, false, false)
  }

  #[cfg(test)]
  pub(crate) const fn holds_planted(
    &self,
    then: &Self,
    allow_cid_shrink: bool,
    gone_datagram_unchanged: bool,
  ) -> bool {
    self.holds_impl(then, allow_cid_shrink, gone_datagram_unchanged)
  }
}

/// Connection IDs observed on handshake packets, used to authenticate transport
/// parameter CID fields (RFC 9000 §7.3).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) struct Seen {
  /// Destination connection ID from the client's first Initial packet.
  pub(crate) first_id: ConnectionId,
  /// Source connection ID from the server's Retry packet, if a Retry occurred.
  pub(crate) retry_id: Option<ConnectionId>,
  /// Source connection ID from the peer's first Initial packet that opened.
  pub(crate) theirs: ConnectionId,
}

/// Test-only fault injection switches for `parameters` verification.
#[cfg(test)]
#[derive(Copy, Clone, Eq, PartialEq)]
pub(crate) enum Planted {
  IgnoreExtraRetryId,
  IgnoreMissingRetryId,
  AllowCidLimitShrink,
  GoneDatagramUnchanged,
  IdleSubMsBecomesNone,
  ServerUsesRetryIdAsFirst,
}

fn ours_impl(
  config: &Config,
  our_id: ConnectionId,
  server: Option<(&Seen, ResetToken)>,
  use_retry_as_first: bool,
) -> TransportParameters {
  let lim = config.limits();
  let idle_ms = config.idle().as_millis().min(u128::from(varint::MAX)) as u64;
  let max_ack_ms = config
    .max_ack_delay()
    .as_millis()
    .min(u128::from(MAX_MAX_ACK_DELAY)) as u16;

  let mut tp = TransportParameters::new()
    .with_disable_active_migration(!config.may_move())
    .with_initial_source_connection_id(Some(our_id));

  if let Ok(next) = tp.with_max_idle_timeout(idle_ms) {
    tp = next;
  }
  if let Ok(next) = tp.with_initial_max_data(lim.connection_window()) {
    tp = next;
  }
  if let Ok(next) = tp.with_initial_max_stream_data_bidi_local(lim.stream_window()) {
    tp = next;
  }
  if let Ok(next) = tp.with_initial_max_stream_data_bidi_remote(lim.stream_window()) {
    tp = next;
  }
  if let Ok(next) = tp.with_initial_max_stream_data_uni(lim.stream_window()) {
    tp = next;
  }
  if let Ok(next) = tp.with_initial_max_streams_bidi(u64::from(lim.max_peer_bidi_streams())) {
    tp = next;
  }
  if let Ok(next) = tp.with_initial_max_streams_uni(u64::from(lim.max_peer_uni_streams())) {
    tp = next;
  }
  if let Ok(next) = tp.with_max_ack_delay(max_ack_ms) {
    tp = next;
  }
  if let Ok(next) = tp.with_active_connection_id_limit(THEIR_IDS) {
    tp = next;
  }
  if let Ok(next) = tp.with_max_datagram_frame_size(config.datagram_frame()) {
    tp = next;
  }

  if let Some((seen, reset_token)) = server {
    let orig_id = if use_retry_as_first {
      seen.retry_id.unwrap_or(seen.first_id)
    } else {
      seen.first_id
    };
    tp = tp
      .with_original_destination_connection_id(Some(orig_id))
      .with_retry_source_connection_id(seen.retry_id)
      .with_stateless_reset_token(Some(*reset_token.octets()));
  }

  tp
}

/// Builds our outbound [`TransportParameters`] from `config`, `our_id`, and
/// (for a server) the observed handshake CIDs and stateless reset token.
pub(crate) fn ours(
  config: &Config,
  our_id: ConnectionId,
  server: Option<(&Seen, ResetToken)>,
) -> TransportParameters {
  ours_impl(config, our_id, server, false)
}

#[cfg(test)]
pub(crate) fn ours_planted(
  config: &Config,
  our_id: ConnectionId,
  server: Option<(&Seen, ResetToken)>,
  planted: Option<Planted>,
) -> TransportParameters {
  ours_impl(
    config,
    our_id,
    server,
    planted == Some(Planted::ServerUsesRetryIdAsFirst),
  )
}

#[derive(Copy, Clone)]
struct Faults {
  ignore_extra_retry: bool,
  ignore_missing_retry: bool,
  allow_cid_shrink: bool,
  gone_datagram_unchanged: bool,
}

impl Faults {
  const NONE: Self = Self {
    ignore_extra_retry: false,
    ignore_missing_retry: false,
    allow_cid_shrink: false,
    gone_datagram_unchanged: false,
  };
}

fn peers_impl(
  is_client: bool,
  octets: &[u8],
  seen: &Seen,
  then: Option<&Eight>,
  faults: Faults,
) -> Result<TransportParameters, TransportError> {
  let peer_role = if is_client {
    EndpointRole::Server
  } else {
    EndpointRole::Client
  };
  let tp = transport_params::decode(octets, peer_role)
    .map_err(|err| err.to_transport().unwrap_or(TransportError::TransportParameterError))?;

  if tp.initial_source_connection_id() != Some(seen.theirs) {
    return Err(TransportError::TransportParameterError);
  }

  if is_client {
    if tp.original_destination_connection_id() != Some(seen.first_id) {
      return Err(TransportError::TransportParameterError);
    }

    let retry_ok = match (seen.retry_id, tp.retry_source_connection_id()) {
      (Some(expected), Some(got)) => expected == got,
      (Some(_), None) => faults.ignore_missing_retry,
      (None, Some(_)) => faults.ignore_extra_retry,
      (None, None) => true,
    };
    if !retry_ok {
      return Err(TransportError::TransportParameterError);
    }
  }

  if let Some(prev) = then {
    let cur = Eight::of(&tp);
    if !cur.holds_impl(prev, faults.allow_cid_shrink, faults.gone_datagram_unchanged) {
      return Err(TransportError::ProtocolViolation);
    }
  }

  Ok(tp)
}

/// Decodes and validates the peer's transport parameters against the handshake
/// CIDs in `seen` and, when 0-RTT early data was accepted, against the
/// remembered limits in `then` (RFC 9000 §7.3, §7.4.1).
pub(crate) fn peers(
  is_client: bool,
  octets: &[u8],
  seen: &Seen,
  then: Option<&Eight>,
) -> Result<TransportParameters, TransportError> {
  peers_impl(is_client, octets, seen, then, Faults::NONE)
}

#[cfg(test)]
pub(crate) fn peers_planted(
  is_client: bool,
  octets: &[u8],
  seen: &Seen,
  then: Option<&Eight>,
  planted: Option<Planted>,
) -> Result<TransportParameters, TransportError> {
  let faults = Faults {
    ignore_extra_retry: planted == Some(Planted::IgnoreExtraRetryId),
    ignore_missing_retry: planted == Some(Planted::IgnoreMissingRetryId),
    allow_cid_shrink: planted == Some(Planted::AllowCidLimitShrink),
    gone_datagram_unchanged: planted == Some(Planted::GoneDatagramUnchanged),
  };
  peers_impl(is_client, octets, seen, then, faults)
}

/// Decodes remembered server transport parameters from an earlier connection
/// into the eight 0-RTT-governing limits, or `None` if malformed.
pub(crate) fn remembered(octets: &[u8]) -> Option<Eight> {
  let tp = transport_params::decode(octets, EndpointRole::Server).ok()?;
  Some(Eight::of(&tp))
}

#[cfg(test)]
mod tests;
