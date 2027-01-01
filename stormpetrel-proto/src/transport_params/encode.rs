//! QUIC transport parameter encoder with seeded permutation and reserved
//! parameter emission (RFC 9000 §18.1–§18.2, RFC 9221 §3).

use crate::{
  error::BufferTooSmallDetail,
  transport_params::{
    DEFAULT_ACK_DELAY_EXPONENT, DEFAULT_ACTIVE_CONNECTION_ID_LIMIT, DEFAULT_MAX_ACK_DELAY,
    DEFAULT_MAX_UDP_PAYLOAD_SIZE, EndpointRole, PARAM_ACK_DELAY_EXPONENT,
    PARAM_ACTIVE_CONNECTION_ID_LIMIT, PARAM_DISABLE_ACTIVE_MIGRATION, PARAM_INITIAL_MAX_DATA,
    PARAM_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL, PARAM_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
    PARAM_INITIAL_MAX_STREAM_DATA_UNI, PARAM_INITIAL_MAX_STREAMS_BIDI,
    PARAM_INITIAL_MAX_STREAMS_UNI, PARAM_INITIAL_SOURCE_CONNECTION_ID, PARAM_MAX_ACK_DELAY,
    PARAM_MAX_DATAGRAM_FRAME_SIZE, PARAM_MAX_IDLE_TIMEOUT, PARAM_MAX_UDP_PAYLOAD_SIZE,
    PARAM_ORIGINAL_DESTINATION_CONNECTION_ID, PARAM_PREFERRED_ADDRESS,
    PARAM_RETRY_SOURCE_CONNECTION_ID, PARAM_STATELESS_RESET_TOKEN, PreferredAddress,
    TransportParameters, TransportParamsError,
  },
  varint,
};

/// Maximum number of parameters emitted in one block: 18 known + 1 reserved.
const MAX_EMITTED_PARAMS: usize = 19;

#[derive(Copy, Clone)]
enum ParamSlot {
  OriginalDestinationCid,
  MaxIdleTimeout,
  StatelessResetToken,
  MaxUdpPayloadSize,
  InitialMaxData,
  InitialMaxStreamDataBidiLocal,
  InitialMaxStreamDataBidiRemote,
  InitialMaxStreamDataUni,
  InitialMaxStreamsBidi,
  InitialMaxStreamsUni,
  AckDelayExponent,
  MaxAckDelay,
  DisableActiveMigration,
  PreferredAddress,
  ActiveConnectionIdLimit,
  InitialSourceCid,
  RetrySourceCid,
  MaxDatagramFrameSize,
  Reserved,
}

struct ReservedParam {
  id: u64,
  len: usize,
  value: [u8; 8],
}

/// Validates `params` for `sender` and computes the exact encoded byte length
/// (including the deterministically generated RFC 9000 §18.1 reserved parameter
/// derived from `seed`).
///
/// The exact octets produced for a given `seed` may change from one version to
/// the next. The emitted reserved parameter identifier and value expose enough
/// of the internal generator to recover `seed`, so `seed` must be a random
/// value used for nothing else.
pub fn encoded_len(
  params: &TransportParameters,
  sender: EndpointRole,
  seed: u64,
) -> Result<usize, TransportParamsError> {
  validate_for_encode(params, sender)?;
  let mut rng = seed;
  let reserved = derive_reserved(&mut rng);
  let mut total = varint::len_of(reserved.id)
    .wrapping_add(1)
    .wrapping_add(reserved.len);

  if let Some(cid) = params.original_destination_connection_id {
    total = total.wrapping_add(2usize.wrapping_add(cid.len()));
  }
  if params.max_idle_timeout != 0 {
    total = total.wrapping_add(known_varint_param_len(params.max_idle_timeout));
  }
  if params.stateless_reset_token.is_some() {
    total = total.wrapping_add(18);
  }
  if params.max_udp_payload_size != DEFAULT_MAX_UDP_PAYLOAD_SIZE {
    total = total.wrapping_add(known_varint_param_len(params.max_udp_payload_size));
  }
  if params.initial_max_data != 0 {
    total = total.wrapping_add(known_varint_param_len(params.initial_max_data));
  }
  if params.initial_max_stream_data_bidi_local != 0 {
    total = total.wrapping_add(known_varint_param_len(
      params.initial_max_stream_data_bidi_local,
    ));
  }
  if params.initial_max_stream_data_bidi_remote != 0 {
    total = total.wrapping_add(known_varint_param_len(
      params.initial_max_stream_data_bidi_remote,
    ));
  }
  if params.initial_max_stream_data_uni != 0 {
    total = total.wrapping_add(known_varint_param_len(params.initial_max_stream_data_uni));
  }
  if params.initial_max_streams_bidi != 0 {
    total = total.wrapping_add(known_varint_param_len(params.initial_max_streams_bidi));
  }
  if params.initial_max_streams_uni != 0 {
    total = total.wrapping_add(known_varint_param_len(params.initial_max_streams_uni));
  }
  if params.ack_delay_exponent != DEFAULT_ACK_DELAY_EXPONENT {
    total = total.wrapping_add(known_varint_param_len(u64::from(params.ack_delay_exponent)));
  }
  if params.max_ack_delay != DEFAULT_MAX_ACK_DELAY {
    total = total.wrapping_add(known_varint_param_len(u64::from(params.max_ack_delay)));
  }
  if params.disable_active_migration {
    total = total.wrapping_add(2);
  }
  if let Some(ref addr) = params.preferred_address {
    // 1 (id) + 1 (len <= 61) + 41 (fixed fields) + cid.len()
    total = total.wrapping_add(43usize.wrapping_add(addr.cid().len()));
  }
  if params.active_connection_id_limit != DEFAULT_ACTIVE_CONNECTION_ID_LIMIT {
    total = total.wrapping_add(known_varint_param_len(params.active_connection_id_limit));
  }
  if let Some(cid) = params.initial_source_connection_id {
    total = total.wrapping_add(2usize.wrapping_add(cid.len()));
  }
  if let Some(cid) = params.retry_source_connection_id {
    total = total.wrapping_add(2usize.wrapping_add(cid.len()));
  }
  if let Some(dgram) = params.max_datagram_frame_size {
    total = total.wrapping_add(known_varint_param_len(dgram));
  }
  Ok(total)
}

/// Encodes `params` for `sender` into `out`, returning bytes written.
///
/// Emits every non-default or present parameter in a deterministic permutation
/// determined by `seed`, together with one RFC 9000 §18.1 reserved parameter
/// (`31 * N + 27`). Writes nothing on error (including
/// [`TransportParamsError::Buffer`]).
///
/// The exact octets produced for a given `seed` may change from one version to
/// the next. The emitted reserved parameter identifier and value expose enough
/// of the internal generator to recover `seed`, so `seed` must be a random
/// value used for nothing else.
pub fn encode(
  params: &TransportParameters,
  sender: EndpointRole,
  seed: u64,
  out: &mut [u8],
) -> Result<usize, TransportParamsError> {
  validate_for_encode(params, sender)?;

  let mut slots = [ParamSlot::Reserved; MAX_EMITTED_PARAMS];
  let mut slot_cur = slots.as_mut_slice();
  let mut push = |slot: ParamSlot| {
    if let Some((dst, rest)) = core::mem::take(&mut slot_cur).split_first_mut() {
      *dst = slot;
      slot_cur = rest;
    }
  };

  let mut rng = seed;
  let reserved = derive_reserved(&mut rng);
  let mut needed = varint::len_of(reserved.id)
    .wrapping_add(1)
    .wrapping_add(reserved.len);

  if let Some(cid) = params.original_destination_connection_id {
    push(ParamSlot::OriginalDestinationCid);
    needed = needed.wrapping_add(2usize.wrapping_add(cid.len()));
  }
  if params.max_idle_timeout != 0 {
    push(ParamSlot::MaxIdleTimeout);
    needed = needed.wrapping_add(known_varint_param_len(params.max_idle_timeout));
  }
  if params.stateless_reset_token.is_some() {
    push(ParamSlot::StatelessResetToken);
    needed = needed.wrapping_add(18);
  }
  if params.max_udp_payload_size != DEFAULT_MAX_UDP_PAYLOAD_SIZE {
    push(ParamSlot::MaxUdpPayloadSize);
    needed = needed.wrapping_add(known_varint_param_len(params.max_udp_payload_size));
  }
  if params.initial_max_data != 0 {
    push(ParamSlot::InitialMaxData);
    needed = needed.wrapping_add(known_varint_param_len(params.initial_max_data));
  }
  if params.initial_max_stream_data_bidi_local != 0 {
    push(ParamSlot::InitialMaxStreamDataBidiLocal);
    needed = needed.wrapping_add(known_varint_param_len(
      params.initial_max_stream_data_bidi_local,
    ));
  }
  if params.initial_max_stream_data_bidi_remote != 0 {
    push(ParamSlot::InitialMaxStreamDataBidiRemote);
    needed = needed.wrapping_add(known_varint_param_len(
      params.initial_max_stream_data_bidi_remote,
    ));
  }
  if params.initial_max_stream_data_uni != 0 {
    push(ParamSlot::InitialMaxStreamDataUni);
    needed = needed.wrapping_add(known_varint_param_len(params.initial_max_stream_data_uni));
  }
  if params.initial_max_streams_bidi != 0 {
    push(ParamSlot::InitialMaxStreamsBidi);
    needed = needed.wrapping_add(known_varint_param_len(params.initial_max_streams_bidi));
  }
  if params.initial_max_streams_uni != 0 {
    push(ParamSlot::InitialMaxStreamsUni);
    needed = needed.wrapping_add(known_varint_param_len(params.initial_max_streams_uni));
  }
  if params.ack_delay_exponent != DEFAULT_ACK_DELAY_EXPONENT {
    push(ParamSlot::AckDelayExponent);
    needed = needed.wrapping_add(known_varint_param_len(u64::from(params.ack_delay_exponent)));
  }
  if params.max_ack_delay != DEFAULT_MAX_ACK_DELAY {
    push(ParamSlot::MaxAckDelay);
    needed = needed.wrapping_add(known_varint_param_len(u64::from(params.max_ack_delay)));
  }
  if params.disable_active_migration {
    push(ParamSlot::DisableActiveMigration);
    needed = needed.wrapping_add(2);
  }
  if let Some(ref addr) = params.preferred_address {
    push(ParamSlot::PreferredAddress);
    needed = needed.wrapping_add(43usize.wrapping_add(addr.cid().len()));
  }
  if params.active_connection_id_limit != DEFAULT_ACTIVE_CONNECTION_ID_LIMIT {
    push(ParamSlot::ActiveConnectionIdLimit);
    needed = needed.wrapping_add(known_varint_param_len(params.active_connection_id_limit));
  }
  if let Some(cid) = params.initial_source_connection_id {
    push(ParamSlot::InitialSourceCid);
    needed = needed.wrapping_add(2usize.wrapping_add(cid.len()));
  }
  if let Some(cid) = params.retry_source_connection_id {
    push(ParamSlot::RetrySourceCid);
    needed = needed.wrapping_add(2usize.wrapping_add(cid.len()));
  }
  if let Some(dgram) = params.max_datagram_frame_size {
    push(ParamSlot::MaxDatagramFrameSize);
    needed = needed.wrapping_add(known_varint_param_len(dgram));
  }
  push(ParamSlot::Reserved);
  let count = MAX_EMITTED_PARAMS.saturating_sub(slot_cur.len());

  let have = out.len();
  let Some(mut cursor) = out.get_mut(..needed) else {
    return Err(TransportParamsError::Buffer(BufferTooSmallDetail::new(
      needed, have,
    )));
  };

  // Fisher-Yates shuffle consuming four 16-bit draws per splitmix64 step.
  let mut i = count.saturating_sub(1);
  let mut entropy = 0u64;
  let mut avail = 0u32;
  while i > 0 {
    if avail == 0 {
      entropy = splitmix64(&mut rng);
      avail = 4;
    }
    let r16 = (entropy & 0xffff) as u32;
    entropy = entropy.wrapping_shr(16);
    avail = avail.wrapping_sub(1);
    let bound = (i as u32).wrapping_add(1);
    let j = (r16.wrapping_mul(bound) >> 16) as usize;
    if j < i
      && let Some((head, tail)) = slots.split_at_mut_checked(i)
      && let (Some(slot_j), Some(slot_i)) = (head.get_mut(j), tail.first_mut())
    {
      core::mem::swap(slot_i, slot_j);
    }
    i = i.wrapping_sub(1);
  }

  for &slot in slots.get(..count).unwrap_or(&[]) {
    write_slot(params, slot, &reserved, &mut cursor);
  }
  Ok(needed.saturating_sub(cursor.len()))
}

fn validate_for_encode(
  params: &TransportParameters,
  sender: EndpointRole,
) -> Result<(), TransportParamsError> {
  if sender == EndpointRole::Client {
    if params.original_destination_connection_id.is_some() {
      return Err(TransportParamsError::ClientSentServerOnly(
        PARAM_ORIGINAL_DESTINATION_CONNECTION_ID,
      ));
    }
    if params.stateless_reset_token.is_some() {
      return Err(TransportParamsError::ClientSentServerOnly(
        PARAM_STATELESS_RESET_TOKEN,
      ));
    }
    if params.preferred_address.is_some() {
      return Err(TransportParamsError::ClientSentServerOnly(
        PARAM_PREFERRED_ADDRESS,
      ));
    }
    if params.retry_source_connection_id.is_some() {
      return Err(TransportParamsError::ClientSentServerOnly(
        PARAM_RETRY_SOURCE_CONNECTION_ID,
      ));
    }
  } else if params.preferred_address.is_some()
    && matches!(params.initial_source_connection_id, Some(cid) if cid.is_empty())
  {
    return Err(TransportParamsError::ZeroCidWithPreferredAddress);
  }
  Ok(())
}

#[inline]
fn derive_reserved(rng: &mut u64) -> ReservedParam {
  // Derive one reserved identifier `31 * N + 27` (RFC 9000 §18.1) using a
  // 25-bit N so the ID fits in <= 4 varint bytes and never collides with any
  // defined parameter ID.
  let word = splitmix64(rng);
  let n = word & 0x01ff_ffff;
  let reserved_id = n.wrapping_mul(31).wrapping_add(27);
  let reserved_len = ((word >> 25) & 0x07) as usize;
  let reserved_value = splitmix64(rng).to_be_bytes();
  ReservedParam {
    id: reserved_id,
    len: reserved_len,
    value: reserved_value,
  }
}

#[inline]
fn splitmix64(state: &mut u64) -> u64 {
  *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
  let mut z = *state;
  z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
  z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
  z ^ (z >> 31)
}

/// Encoded byte length of a known varint parameter (`id <= 0x3f`, 1-byte
/// length varint `1/2/4/8`, and canonical varint value).
#[inline]
const fn known_varint_param_len(value: u64) -> usize {
  2usize.wrapping_add(varint::len_of(value))
}

#[inline]
fn write_slot(
  params: &TransportParameters,
  slot: ParamSlot,
  reserved: &ReservedParam,
  cursor: &mut &mut [u8],
) {
  match slot {
    ParamSlot::OriginalDestinationCid => {
      let cid = params
        .original_destination_connection_id
        .unwrap_or_default();
      put_known_bytes_param(
        cursor,
        PARAM_ORIGINAL_DESTINATION_CONNECTION_ID as u8,
        cid.as_bytes(),
      );
    }
    ParamSlot::MaxIdleTimeout => {
      put_varint_param(
        cursor,
        PARAM_MAX_IDLE_TIMEOUT as u8,
        params.max_idle_timeout,
      );
    }
    ParamSlot::StatelessResetToken => {
      let token = params.stateless_reset_token.unwrap_or([0u8; 16]);
      put_known_bytes_param(cursor, PARAM_STATELESS_RESET_TOKEN as u8, &token);
    }
    ParamSlot::MaxUdpPayloadSize => {
      put_varint_param(
        cursor,
        PARAM_MAX_UDP_PAYLOAD_SIZE as u8,
        params.max_udp_payload_size,
      );
    }
    ParamSlot::InitialMaxData => {
      put_varint_param(
        cursor,
        PARAM_INITIAL_MAX_DATA as u8,
        params.initial_max_data,
      );
    }
    ParamSlot::InitialMaxStreamDataBidiLocal => {
      put_varint_param(
        cursor,
        PARAM_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL as u8,
        params.initial_max_stream_data_bidi_local,
      );
    }
    ParamSlot::InitialMaxStreamDataBidiRemote => {
      put_varint_param(
        cursor,
        PARAM_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE as u8,
        params.initial_max_stream_data_bidi_remote,
      );
    }
    ParamSlot::InitialMaxStreamDataUni => {
      put_varint_param(
        cursor,
        PARAM_INITIAL_MAX_STREAM_DATA_UNI as u8,
        params.initial_max_stream_data_uni,
      );
    }
    ParamSlot::InitialMaxStreamsBidi => {
      put_varint_param(
        cursor,
        PARAM_INITIAL_MAX_STREAMS_BIDI as u8,
        params.initial_max_streams_bidi,
      );
    }
    ParamSlot::InitialMaxStreamsUni => {
      put_varint_param(
        cursor,
        PARAM_INITIAL_MAX_STREAMS_UNI as u8,
        params.initial_max_streams_uni,
      );
    }
    ParamSlot::AckDelayExponent => {
      put_varint_param(
        cursor,
        PARAM_ACK_DELAY_EXPONENT as u8,
        u64::from(params.ack_delay_exponent),
      );
    }
    ParamSlot::MaxAckDelay => {
      put_varint_param(
        cursor,
        PARAM_MAX_ACK_DELAY as u8,
        u64::from(params.max_ack_delay),
      );
    }
    ParamSlot::DisableActiveMigration => {
      if let Some((dst, rest)) = core::mem::take(cursor).split_first_chunk_mut::<2>() {
        *dst = [PARAM_DISABLE_ACTIVE_MIGRATION as u8, 0];
        *cursor = rest;
      }
    }
    ParamSlot::PreferredAddress => {
      if let Some(ref addr) = params.preferred_address {
        put_preferred_address(cursor, addr);
      }
    }
    ParamSlot::ActiveConnectionIdLimit => {
      put_varint_param(
        cursor,
        PARAM_ACTIVE_CONNECTION_ID_LIMIT as u8,
        params.active_connection_id_limit,
      );
    }
    ParamSlot::InitialSourceCid => {
      let cid = params.initial_source_connection_id.unwrap_or_default();
      put_known_bytes_param(
        cursor,
        PARAM_INITIAL_SOURCE_CONNECTION_ID as u8,
        cid.as_bytes(),
      );
    }
    ParamSlot::RetrySourceCid => {
      let cid = params.retry_source_connection_id.unwrap_or_default();
      put_known_bytes_param(
        cursor,
        PARAM_RETRY_SOURCE_CONNECTION_ID as u8,
        cid.as_bytes(),
      );
    }
    ParamSlot::MaxDatagramFrameSize => {
      put_varint_param(
        cursor,
        PARAM_MAX_DATAGRAM_FRAME_SIZE as u8,
        params.max_datagram_frame_size.unwrap_or(0),
      );
    }
    ParamSlot::Reserved => {
      put_reserved_param(cursor, reserved);
    }
  }
}

#[inline]
fn put_varint_param(cursor: &mut &mut [u8], id: u8, value: u64) {
  if value <= 0x3f {
    if let Some((dst, rest)) = core::mem::take(cursor).split_first_chunk_mut::<3>() {
      *dst = [id, 1, value as u8];
      *cursor = rest;
    }
  } else if value <= 0x3fff {
    if let Some((dst, rest)) = core::mem::take(cursor).split_first_chunk_mut::<4>() {
      let [v0, v1] = ((value as u16) | 0x4000).to_be_bytes();
      *dst = [id, 2, v0, v1];
      *cursor = rest;
    }
  } else if value <= 0x3fff_ffff {
    if let Some((dst, rest)) = core::mem::take(cursor).split_first_chunk_mut::<6>() {
      let [v0, v1, v2, v3] = ((value as u32) | 0x8000_0000).to_be_bytes();
      *dst = [id, 4, v0, v1, v2, v3];
      *cursor = rest;
    }
  } else if let Some((dst, rest)) = core::mem::take(cursor).split_first_chunk_mut::<10>() {
    let [v0, v1, v2, v3, v4, v5, v6, v7] = (value | 0xc000_0000_0000_0000).to_be_bytes();
    *dst = [id, 8, v0, v1, v2, v3, v4, v5, v6, v7];
    *cursor = rest;
  }
}

#[inline]
fn put_known_bytes_param(cursor: &mut &mut [u8], id: u8, bytes: &[u8]) {
  let len = bytes.len();
  if let Some((hdr, rest)) = core::mem::take(cursor).split_first_chunk_mut::<2>() {
    *hdr = [id, len as u8];
    if let Some((dst, tail)) = rest.split_at_mut_checked(len) {
      dst.copy_from_slice(bytes);
      *cursor = tail;
    }
  }
}

#[inline]
fn put_reserved_param(cursor: &mut &mut [u8], reserved: &ReservedParam) {
  let id = reserved.id;
  if id <= 0x3f {
    if let Some((dst, rest)) = core::mem::take(cursor).split_first_chunk_mut::<2>() {
      *dst = [id as u8, reserved.len as u8];
      *cursor = rest;
    }
  } else if id <= 0x3fff {
    if let Some((dst, rest)) = core::mem::take(cursor).split_first_chunk_mut::<3>() {
      let [v0, v1] = ((id as u16) | 0x4000).to_be_bytes();
      *dst = [v0, v1, reserved.len as u8];
      *cursor = rest;
    }
  } else if id <= 0x3fff_ffff {
    if let Some((dst, rest)) = core::mem::take(cursor).split_first_chunk_mut::<5>() {
      let [v0, v1, v2, v3] = ((id as u32) | 0x8000_0000).to_be_bytes();
      *dst = [v0, v1, v2, v3, reserved.len as u8];
      *cursor = rest;
    }
  } else if let Some((dst, rest)) = core::mem::take(cursor).split_first_chunk_mut::<9>() {
    let [v0, v1, v2, v3, v4, v5, v6, v7] = (id | 0xc000_0000_0000_0000).to_be_bytes();
    *dst = [v0, v1, v2, v3, v4, v5, v6, v7, reserved.len as u8];
    *cursor = rest;
  }
  if let Some(src) = reserved.value.get(..reserved.len)
    && let Some((dst, tail)) = core::mem::take(cursor).split_at_mut_checked(src.len())
  {
    dst.copy_from_slice(src);
    *cursor = tail;
  }
}

#[cold]
fn put_preferred_address(cursor: &mut &mut [u8], addr: &PreferredAddress) {
  let cid = addr.cid();
  let cid_bytes = cid.as_bytes();
  let body_len = 41usize.wrapping_add(cid_bytes.len()) as u8;
  let [a0, a1, a2, a3] = addr.ipv4().ip().octets();
  let [p40, p41] = addr.ipv4().port().to_be_bytes();
  let [
    b0,
    b1,
    b2,
    b3,
    b4,
    b5,
    b6,
    b7,
    b8,
    b9,
    b10,
    b11,
    b12,
    b13,
    b14,
    b15,
  ] = addr.ipv6().ip().octets();
  let [p60, p61] = addr.ipv6().port().to_be_bytes();
  if let Some((hdr, rest)) = core::mem::take(cursor).split_first_chunk_mut::<27>() {
    *hdr = [
      PARAM_PREFERRED_ADDRESS as u8,
      body_len,
      a0,
      a1,
      a2,
      a3,
      p40,
      p41,
      b0,
      b1,
      b2,
      b3,
      b4,
      b5,
      b6,
      b7,
      b8,
      b9,
      b10,
      b11,
      b12,
      b13,
      b14,
      b15,
      p60,
      p61,
      cid_bytes.len() as u8,
    ];
    if let Some((dst_cid, rest)) = rest.split_at_mut_checked(cid_bytes.len()) {
      dst_cid.copy_from_slice(cid_bytes);
      if let Some((dst_tok, tail)) = rest.split_first_chunk_mut::<16>() {
        *dst_tok = *addr.stateless_reset_token();
        *cursor = tail;
      }
    }
  }
}
