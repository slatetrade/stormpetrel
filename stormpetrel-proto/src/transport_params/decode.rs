//! QUIC transport parameter decoder (RFC 9000 §7.4, §18; RFC 9221 §3).

use core::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use crate::{
  cid::{ConnectionId, MAX_CID_LEN},
  error::TruncatedDetail,
  frame::MAX_STREAMS_LIMIT,
  transport_params::{
    EndpointRole, MAX_ACK_DELAY_EXPONENT, MAX_MAX_ACK_DELAY, MIN_ACTIVE_CONNECTION_ID_LIMIT,
    MIN_MAX_UDP_PAYLOAD_SIZE, PARAM_ACK_DELAY_EXPONENT, PARAM_ACTIVE_CONNECTION_ID_LIMIT,
    PARAM_DISABLE_ACTIVE_MIGRATION, PARAM_INITIAL_MAX_DATA,
    PARAM_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL, PARAM_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
    PARAM_INITIAL_MAX_STREAM_DATA_UNI, PARAM_INITIAL_MAX_STREAMS_BIDI,
    PARAM_INITIAL_MAX_STREAMS_UNI, PARAM_INITIAL_SOURCE_CONNECTION_ID, PARAM_MAX_ACK_DELAY,
    PARAM_MAX_DATAGRAM_FRAME_SIZE, PARAM_MAX_IDLE_TIMEOUT, PARAM_MAX_UDP_PAYLOAD_SIZE,
    PARAM_ORIGINAL_DESTINATION_CONNECTION_ID, PARAM_PREFERRED_ADDRESS,
    PARAM_RETRY_SOURCE_CONNECTION_ID, PARAM_STATELESS_RESET_TOKEN, PreferredAddress,
    TransportParameters, TransportParamsError,
  },
};

const UNKNOWN_INLINE_CAP: usize = 4;
const UNKNOWN_OVERFLOW_CAP: usize = 60;
const UNKNOWN_CACHE_CAP: usize = UNKNOWN_INLINE_CAP + UNKNOWN_OVERFLOW_CAP;

/// Decodes and validates a `quic_transport_parameters` extension sent by
/// `sender` (RFC 9000 §7.4, §18; RFC 9221 §3).
///
/// Unknown parameter identifiers are ignored (RFC 9000 §7.4.2). Duplicate
/// identifiers are rejected with [`TransportParamsError::DuplicateParameter`]
/// without heap allocation across all known parameters and the first 64
/// distinct unknown parameters; unknown parameters beyond the first 64 that
/// do not repeat one of those 64 are skipped so decoding remains bounded in
/// work per parameter (RFC 9000 §7.4). Missing connection ID parameters are
/// not rejected here because their `Option` fields preserve absence (for
/// example in remembered 0-RTT parameters); handshake validation compares and
/// enforces them per RFC 9000 §7.3.
pub fn decode(
  input: &[u8],
  sender: EndpointRole,
) -> Result<TransportParameters, TransportParamsError> {
  decode_inner(input, sender, |_| {})
}

#[cfg(test)]
pub(super) fn decode_counting<F: FnMut(usize)>(
  input: &[u8],
  sender: EndpointRole,
  on_unknown_comparisons: F,
) -> Result<TransportParameters, TransportParamsError> {
  decode_inner(input, sender, on_unknown_comparisons)
}

fn decode_inner<F: FnMut(usize)>(
  input: &[u8],
  sender: EndpointRole,
  mut on_unknown_comparisons: F,
) -> Result<TransportParameters, TransportParamsError> {
  let mut params = TransportParameters::new();
  let mut seen_known: u32 = 0;
  let mut unknown_inline = [0u64; UNKNOWN_INLINE_CAP];
  let mut unknown_overflow: Option<[u64; UNKNOWN_OVERFLOW_CAP]> = None;
  let mut seen_unknown_len: usize = 0;

  let mut rest = input;
  while !rest.is_empty() {
    let id = take_varint(&mut rest)?;
    let len_u64 = take_varint(&mut rest)?;
    let value = take_bytes(&mut rest, len_u64)?;

    if let Some(bit) = known_bit(id) {
      let mask = 1u32.wrapping_shl(bit);
      if (seen_known & mask) != 0 {
        return Err(TransportParamsError::DuplicateParameter(id));
      }
      seen_known |= mask;
    } else {
      // Unknown parameter: check against the first 64 distinct unknown IDs
      // (4 inline + 60 lazily initialized) and ignore additional distinct IDs
      // once full so a peer cannot force quadratic work (RFC 9000 §7.4, §7.4.2).
      let mut comparisons = 0usize;
      let inline_len = seen_unknown_len.min(UNKNOWN_INLINE_CAP);
      if let Some(cached) = unknown_inline.get(..inline_len) {
        for &prev in cached {
          comparisons = comparisons.saturating_add(1);
          if prev == id {
            on_unknown_comparisons(comparisons);
            return Err(TransportParamsError::DuplicateParameter(id));
          }
        }
      }
      if seen_unknown_len < UNKNOWN_INLINE_CAP {
        on_unknown_comparisons(comparisons);
        if let Some(slot) = unknown_inline.get_mut(seen_unknown_len) {
          *slot = id;
          seen_unknown_len = seen_unknown_len.saturating_add(1);
        }
      } else {
        let (extra, duplicate) =
          check_and_insert_unknown_overflow(id, &mut unknown_overflow, &mut seen_unknown_len);
        on_unknown_comparisons(comparisons.saturating_add(extra));
        if duplicate {
          return Err(TransportParamsError::DuplicateParameter(id));
        }
      }
      continue;
    }

    match id {
      PARAM_ORIGINAL_DESTINATION_CONNECTION_ID => {
        if sender == EndpointRole::Client {
          return Err(TransportParamsError::ClientSentServerOnly(id));
        }
        let cid =
          ConnectionId::from_slice(value).map_err(|_| TransportParamsError::InvalidValue(id))?;
        params.original_destination_connection_id = Some(cid);
      }
      PARAM_MAX_IDLE_TIMEOUT => {
        params.max_idle_timeout = decode_exact_varint(value, id)?;
      }
      PARAM_STATELESS_RESET_TOKEN => {
        if sender == EndpointRole::Client {
          return Err(TransportParamsError::ClientSentServerOnly(id));
        }
        let token =
          <[u8; 16]>::try_from(value).map_err(|_| TransportParamsError::InvalidValue(id))?;
        params.stateless_reset_token = Some(token);
      }
      PARAM_MAX_UDP_PAYLOAD_SIZE => {
        let v = decode_exact_varint(value, id)?;
        if v < MIN_MAX_UDP_PAYLOAD_SIZE {
          return Err(TransportParamsError::InvalidValue(id));
        }
        params.max_udp_payload_size = v;
      }
      PARAM_INITIAL_MAX_DATA => {
        params.initial_max_data = decode_exact_varint(value, id)?;
      }
      PARAM_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => {
        params.initial_max_stream_data_bidi_local = decode_exact_varint(value, id)?;
      }
      PARAM_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => {
        params.initial_max_stream_data_bidi_remote = decode_exact_varint(value, id)?;
      }
      PARAM_INITIAL_MAX_STREAM_DATA_UNI => {
        params.initial_max_stream_data_uni = decode_exact_varint(value, id)?;
      }
      PARAM_INITIAL_MAX_STREAMS_BIDI => {
        let v = decode_exact_varint(value, id)?;
        if v > MAX_STREAMS_LIMIT {
          return Err(TransportParamsError::InvalidValue(id));
        }
        params.initial_max_streams_bidi = v;
      }
      PARAM_INITIAL_MAX_STREAMS_UNI => {
        let v = decode_exact_varint(value, id)?;
        if v > MAX_STREAMS_LIMIT {
          return Err(TransportParamsError::InvalidValue(id));
        }
        params.initial_max_streams_uni = v;
      }
      PARAM_ACK_DELAY_EXPONENT => {
        let v = decode_exact_varint(value, id)?;
        if v > u64::from(MAX_ACK_DELAY_EXPONENT) {
          return Err(TransportParamsError::InvalidValue(id));
        }
        params.ack_delay_exponent =
          u8::try_from(v).map_err(|_| TransportParamsError::InvalidValue(id))?;
      }
      PARAM_MAX_ACK_DELAY => {
        let v = decode_exact_varint(value, id)?;
        if v > u64::from(MAX_MAX_ACK_DELAY) {
          return Err(TransportParamsError::InvalidValue(id));
        }
        params.max_ack_delay =
          u16::try_from(v).map_err(|_| TransportParamsError::InvalidValue(id))?;
      }
      PARAM_DISABLE_ACTIVE_MIGRATION => {
        if !value.is_empty() {
          return Err(TransportParamsError::InvalidValue(id));
        }
        params.disable_active_migration = true;
      }
      PARAM_PREFERRED_ADDRESS => {
        if sender == EndpointRole::Client {
          return Err(TransportParamsError::ClientSentServerOnly(id));
        }
        params.preferred_address = Some(decode_preferred_address(value)?);
      }
      PARAM_ACTIVE_CONNECTION_ID_LIMIT => {
        let v = decode_exact_varint(value, id)?;
        if v < MIN_ACTIVE_CONNECTION_ID_LIMIT {
          return Err(TransportParamsError::InvalidValue(id));
        }
        params.active_connection_id_limit = v;
      }
      PARAM_INITIAL_SOURCE_CONNECTION_ID => {
        let cid =
          ConnectionId::from_slice(value).map_err(|_| TransportParamsError::InvalidValue(id))?;
        params.initial_source_connection_id = Some(cid);
      }
      PARAM_RETRY_SOURCE_CONNECTION_ID => {
        if sender == EndpointRole::Client {
          return Err(TransportParamsError::ClientSentServerOnly(id));
        }
        let cid =
          ConnectionId::from_slice(value).map_err(|_| TransportParamsError::InvalidValue(id))?;
        params.retry_source_connection_id = Some(cid);
      }
      PARAM_MAX_DATAGRAM_FRAME_SIZE => {
        let v = decode_exact_varint(value, id)?;
        params.max_datagram_frame_size = Some(v);
      }
      _ => {}
    }
  }

  // RFC 9000 §18.2: a server that chooses a zero-length connection ID MUST NOT
  // provide a preferred address.
  if params.preferred_address.is_some()
    && matches!(params.initial_source_connection_id, Some(cid) if cid.is_empty())
  {
    return Err(TransportParamsError::ZeroCidWithPreferredAddress);
  }

  Ok(params)
}

#[cold]
#[inline(never)]
fn check_and_insert_unknown_overflow(
  id: u64,
  unknown_overflow: &mut Option<[u64; UNKNOWN_OVERFLOW_CAP]>,
  seen_unknown_len: &mut usize,
) -> (usize, bool) {
  let mut comparisons = 0usize;
  let over_len = seen_unknown_len.saturating_sub(UNKNOWN_INLINE_CAP);
  if let Some(ref overflow) = *unknown_overflow
    && let Some(cached) = overflow.get(..over_len)
  {
    for &prev in cached {
      comparisons = comparisons.saturating_add(1);
      if prev == id {
        return (comparisons, true);
      }
    }
  }
  if *seen_unknown_len < UNKNOWN_CACHE_CAP {
    let overflow = unknown_overflow.get_or_insert([0u64; UNKNOWN_OVERFLOW_CAP]);
    if let Some(slot) = overflow.get_mut(over_len) {
      *slot = id;
      *seen_unknown_len = seen_unknown_len.saturating_add(1);
    }
  }
  (comparisons, false)
}

#[inline]
const fn known_bit(id: u64) -> Option<u32> {
  match id {
    0x00..=0x10 => Some(id as u32),
    PARAM_MAX_DATAGRAM_FRAME_SIZE => Some(17),
    _ => None,
  }
}

#[inline]
fn decode_exact_varint(value: &[u8], id: u64) -> Result<u64, TransportParamsError> {
  match *value {
    [b0] if b0 < 0x40 => Ok(u64::from(b0)),
    [b0, b1] if (b0 >> 6) == 1 => Ok(u64::from(u16::from_be_bytes([b0 & 0x3f, b1]))),
    [b0, b1, b2, b3] if (b0 >> 6) == 2 => {
      Ok(u64::from(u32::from_be_bytes([b0 & 0x3f, b1, b2, b3])))
    }
    [b0, b1, b2, b3, b4, b5, b6, b7] if (b0 >> 6) == 3 => {
      Ok(u64::from_be_bytes([b0 & 0x3f, b1, b2, b3, b4, b5, b6, b7]))
    }
    _ => Err(TransportParamsError::InvalidValue(id)),
  }
}

#[cold]
fn decode_preferred_address(value: &[u8]) -> Result<PreferredAddress, TransportParamsError> {
  let err = TransportParamsError::InvalidValue(PARAM_PREFERRED_ADDRESS);
  // 4 (IPv4) + 2 (port) + 16 (IPv6) + 2 (port) + 1 (cid_len) + cid(1..=20) + 16 (token) = 42..=61.
  let v4_bytes = value
    .get(0..4)
    .and_then(|s| <[u8; 4]>::try_from(s).ok())
    .ok_or(err)?;
  let v4_port_bytes = value
    .get(4..6)
    .and_then(|s| <[u8; 2]>::try_from(s).ok())
    .ok_or(err)?;
  let v6_bytes = value
    .get(6..22)
    .and_then(|s| <[u8; 16]>::try_from(s).ok())
    .ok_or(err)?;
  let v6_port_bytes = value
    .get(22..24)
    .and_then(|s| <[u8; 2]>::try_from(s).ok())
    .ok_or(err)?;
  let &cid_len_u8 = value.get(24).ok_or(err)?;
  let cid_len = usize::from(cid_len_u8);
  if cid_len == 0 || cid_len > MAX_CID_LEN {
    return Err(err);
  }
  let expected_total = 41usize.saturating_add(cid_len);
  if value.len() != expected_total {
    return Err(err);
  }
  let cid_end = 25usize.saturating_add(cid_len);
  let cid_slice = value.get(25..cid_end).ok_or(err)?;
  let cid = ConnectionId::from_slice(cid_slice).map_err(|_| err)?;
  let token_slice = value.get(cid_end..expected_total).ok_or(err)?;
  let stateless_reset_token = <[u8; 16]>::try_from(token_slice).map_err(|_| err)?;

  let ipv4 = SocketAddrV4::new(Ipv4Addr::from(v4_bytes), u16::from_be_bytes(v4_port_bytes));
  let ipv6 = SocketAddrV6::new(
    Ipv6Addr::from(v6_bytes),
    u16::from_be_bytes(v6_port_bytes),
    0,
    0,
  );
  PreferredAddress::new(ipv4, ipv6, cid, stateless_reset_token)
}

#[inline]
fn take_varint(rest: &mut &[u8]) -> Result<u64, TransportParamsError> {
  let (&first, after_first) = rest
    .split_first()
    .ok_or(TransportParamsError::Truncated(TruncatedDetail::new(1)))?;
  if first < 0x40 {
    *rest = after_first;
    return Ok(u64::from(first));
  }
  take_varint_multibyte(rest, first)
}

#[inline]
fn take_varint_multibyte(rest: &mut &[u8], first: u8) -> Result<u64, TransportParamsError> {
  match first >> 6 {
    1 => {
      let Some((&[b0, b1], tail)) = rest.split_first_chunk::<2>() else {
        return Err(TransportParamsError::Truncated(TruncatedDetail::new(
          2usize.saturating_sub(rest.len()),
        )));
      };
      *rest = tail;
      Ok(u64::from(u16::from_be_bytes([b0 & 0x3f, b1])))
    }
    2 => {
      let Some((&[b0, b1, b2, b3], tail)) = rest.split_first_chunk::<4>() else {
        return Err(TransportParamsError::Truncated(TruncatedDetail::new(
          4usize.saturating_sub(rest.len()),
        )));
      };
      *rest = tail;
      Ok(u64::from(u32::from_be_bytes([b0 & 0x3f, b1, b2, b3])))
    }
    _ => {
      let Some((&[b0, b1, b2, b3, b4, b5, b6, b7], tail)) = rest.split_first_chunk::<8>() else {
        return Err(TransportParamsError::Truncated(TruncatedDetail::new(
          8usize.saturating_sub(rest.len()),
        )));
      };
      *rest = tail;
      Ok(u64::from_be_bytes([b0 & 0x3f, b1, b2, b3, b4, b5, b6, b7]))
    }
  }
}

#[inline]
fn take_bytes<'a>(rest: &mut &'a [u8], len_u64: u64) -> Result<&'a [u8], TransportParamsError> {
  let len = usize::try_from(len_u64).map_err(|_| {
    let missing = len_u64.saturating_sub(rest.len() as u64);
    TransportParamsError::Truncated(TruncatedDetail::new(
      usize::try_from(missing).unwrap_or(usize::MAX).max(1),
    ))
  })?;
  let Some((value, tail)) = rest.split_at_checked(len) else {
    return Err(TransportParamsError::Truncated(TruncatedDetail::new(
      len.saturating_sub(rest.len()),
    )));
  };
  *rest = tail;
  Ok(value)
}
