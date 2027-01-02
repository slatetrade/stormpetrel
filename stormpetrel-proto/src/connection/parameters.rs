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

  /// Returns `true` if none of the eight limits in `self` is smaller than in `then`.
  ///
  /// An absent `max_datagram_frame_size` counts as `0`.
  #[inline]
  pub(crate) const fn holds(&self, then: &Self) -> bool {
    let cur = match self.limits.max_datagram_frame_size {
      Some(v) => v,
      None => 0,
    };
    let prev = match then.limits.max_datagram_frame_size {
      Some(v) => v,
      None => 0,
    };

    self.limits.initial_max_data >= then.limits.initial_max_data
      && self.limits.initial_max_stream_data_bidi_local
        >= then.limits.initial_max_stream_data_bidi_local
      && self.limits.initial_max_stream_data_bidi_remote
        >= then.limits.initial_max_stream_data_bidi_remote
      && self.limits.initial_max_stream_data_uni >= then.limits.initial_max_stream_data_uni
      && self.limits.initial_max_streams_bidi >= then.limits.initial_max_streams_bidi
      && self.limits.initial_max_streams_uni >= then.limits.initial_max_streams_uni
      && self.active_connection_id_limit >= then.active_connection_id_limit
      && cur >= prev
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

/// Builds our outbound [`TransportParameters`] from `config`, `our_id`, and
/// (for a server) the observed handshake CIDs and stateless reset token.
pub(crate) fn ours(
  config: &Config,
  our_id: ConnectionId,
  server: Option<(&Seen, ResetToken)>,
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
    tp = tp
      .with_original_destination_connection_id(Some(seen.retry_id.unwrap_or(our_id)))
      .with_retry_source_connection_id(seen.retry_id)
      .with_stateless_reset_token(Some(*reset_token.octets()));
  }

  tp
}

/// Decodes and validates the peer's transport parameters against the handshake
/// CIDs in `seen`. When `is_client` is `true` and 0-RTT early data was
/// accepted, checks the server's parameters against the remembered limits in
/// `then` (RFC 9000 §7.3, §7.4.1). A server does not look at `then`; it checks
/// its own limits with [`Config::keeps`].
pub(crate) fn peers(
  is_client: bool,
  octets: &[u8],
  seen: &Seen,
  then: Option<&Eight>,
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
      (None, None) => true,
      _ => false,
    };
    if !retry_ok {
      return Err(TransportError::TransportParameterError);
    }

    if let Some(prev) = then {
      let cur = Eight::of(&tp);
      if !cur.holds(prev) {
        return Err(TransportError::ProtocolViolation);
      }
    }
  }

  Ok(tp)
}

/// Decodes remembered server transport parameters from an earlier connection
/// into the eight 0-RTT-governing limits, or `None` if malformed.
pub(crate) fn remembered(octets: &[u8]) -> Option<Eight> {
  let tp = transport_params::decode(octets, EndpointRole::Server).ok()?;
  Some(Eight::of(&tp))
}

#[cfg(test)]
mod tests;
