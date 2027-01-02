//! Two-step QUIC packet header decoder and coalesced datagram iterator.

use crate::{
  cid::{CidTooLong, MAX_CID_LEN},
  error::TruncatedDetail,
  packet::{
    PacketError, ProtectedInitial, ProtectedLong, ProtectedPacket, ProtectedShort,
    RETRY_INTEGRITY_TAG_LEN, RetryPacket, UnknownVersionPacket, UnprotectedHeader, VERSION_1,
    VERSION_NEGOTIATION, VersionNegotiationPacket,
  },
  packet_number::PacketNumberLen,
  varint::{self, VarintError},
};

/// Step 1: decodes the unprotected header fields of the leading QUIC packet in
/// `input`, returning `(bytes_consumed, packet)`.
///
/// For short-header (1-RTT) packets, `local_cid_len` specifies the length of
/// the receiver's own Destination Connection ID (`0..=20`).
///
/// Long-header Initial, 0-RTT, and Handshake packets consume exactly the number
/// of bytes declared by their header plus `Length` field so subsequent
/// coalesced packets remain in `input[bytes_consumed..]`. Short, Retry,
/// Version Negotiation, and unknown-version packets have no length field and
/// consume all of `input`.
#[inline]
pub fn decode_packet(
  input: &[u8],
  local_cid_len: usize,
) -> Result<(usize, ProtectedPacket<'_>), PacketError> {
  decode_packet_for_version(input, local_cid_len, VERSION_1)
}

/// Step-1 decoder recognizing long headers of `spoken_version` (using the QUIC
/// version 1 long-header layout) while still classifying version `0` as Version
/// Negotiation and any other version as `UnknownVersion`.
#[inline]
pub(crate) fn decode_packet_for_version(
  input: &[u8],
  local_cid_len: usize,
  spoken_version: u32,
) -> Result<(usize, ProtectedPacket<'_>), PacketError> {
  let &first_byte = input.first().ok_or(TruncatedDetail::new(1))?;
  if (first_byte & 0x80) == 0 {
    return decode_short_packet(input, local_cid_len);
  }
  decode_long_packet(input, spoken_version)
}

/// Returns an iterator over coalesced QUIC packets in a single UDP datagram
/// (RFC 9000 §12.2).
///
/// Each step yields `Ok(packet)` for a well-formed packet header, or `Err(err)`
/// once if a packet is damaged, after which the iterator terminates cleanly
/// with `None`.
#[inline]
pub const fn decode_datagram(datagram: &[u8], local_cid_len: usize) -> DatagramIter<'_> {
  DatagramIter {
    remaining: datagram,
    local_cid_len,
  }
}

/// Borrowing iterator over coalesced QUIC packets in a UDP datagram.
#[derive(Debug, Copy, Clone)]
pub struct DatagramIter<'a> {
  remaining: &'a [u8],
  local_cid_len: usize,
}

impl<'a> DatagramIter<'a> {
  /// Returns the unconsumed trailing bytes of the datagram.
  #[inline]
  pub const fn remaining(&self) -> &'a [u8] {
    self.remaining
  }
}

impl<'a> Iterator for DatagramIter<'a> {
  type Item = Result<ProtectedPacket<'a>, PacketError>;

  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    if self.remaining.is_empty() {
      return None;
    }
    match decode_packet_split(self.remaining, self.local_cid_len) {
      Ok((packet, tail)) => {
        self.remaining = tail;
        Some(Ok(packet))
      }
      Err(err) => {
        self.remaining = &[];
        Some(Err(err))
      }
    }
  }
}

impl core::iter::FusedIterator for DatagramIter<'_> {}

/// Step 2 for long headers (Initial, 0-RTT, Handshake): reads reserved bits,
/// packet number length, truncated packet number, and payload slice from the
/// header-unprotected first byte and remainder.
#[inline]
pub fn decode_unprotected_long(
  first_byte: u8,
  protected_part: &[u8],
  protected_offset: usize,
) -> Result<UnprotectedHeader<'_>, PacketError> {
  if (first_byte & 0x80) == 0 {
    return Err(PacketError::InvalidHeaderForm);
  }
  decode_unprotected_inner(first_byte, protected_part, protected_offset, false)
}

/// Step 2 for short headers (1-RTT): reads spin bit, reserved bits, key phase,
/// packet number length, truncated packet number, and payload slice from the
/// header-unprotected first byte and remainder.
#[inline]
pub fn decode_unprotected_short(
  first_byte: u8,
  protected_part: &[u8],
  protected_offset: usize,
) -> Result<UnprotectedHeader<'_>, PacketError> {
  if (first_byte & 0x80) != 0 {
    return Err(PacketError::InvalidHeaderForm);
  }
  decode_unprotected_inner(first_byte, protected_part, protected_offset, true)
}

#[inline]
pub(crate) fn decode_unprotected_inner(
  first_byte: u8,
  protected_part: &[u8],
  protected_offset: usize,
  is_short: bool,
) -> Result<UnprotectedHeader<'_>, PacketError> {
  let fixed_bit = (first_byte & 0x40) != 0;
  let (reserved_bits, spin_bit, key_phase) = if is_short {
    (
      (first_byte >> 3) & 0x03,
      Some((first_byte & 0x20) != 0),
      Some((first_byte & 0x04) != 0),
    )
  } else {
    ((first_byte >> 2) & 0x03, None, None)
  };
  let pn_len = PacketNumberLen::from_wire_bits(first_byte & 0x03);
  let (truncated_pn, payload) = split_pn(protected_part, pn_len)?;
  let payload_offset = protected_offset
    .checked_add(pn_len.as_usize())
    .ok_or(PacketError::InvalidLength)?;
  Ok(UnprotectedHeader {
    fixed_bit,
    reserved_bits,
    spin_bit,
    key_phase,
    pn_len,
    truncated_pn,
    payload_offset,
    payload,
  })
}

#[inline]
fn decode_short_packet(
  input: &[u8],
  local_cid_len: usize,
) -> Result<(usize, ProtectedPacket<'_>), PacketError> {
  if local_cid_len > MAX_CID_LEN {
    return Err(PacketError::CidTooLong(CidTooLong::new(local_cid_len)));
  }
  let protected_offset = local_cid_len.saturating_add(1);
  let min_len = protected_offset.saturating_add(1);
  if input.len() < min_len {
    return Err(PacketError::Truncated(TruncatedDetail::new(
      min_len.saturating_sub(input.len()),
    )));
  }
  Ok((
    input.len(),
    ProtectedPacket::Short(ProtectedShort {
      protected_offset,
      raw: input,
    }),
  ))
}

#[inline(never)]
fn decode_long_packet(
  input: &[u8],
  spoken_version: u32,
) -> Result<(usize, ProtectedPacket<'_>), PacketError> {
  let (packet, tail) = decode_long(input, spoken_version)?;
  Ok((input.len().saturating_sub(tail.len()), packet))
}

#[inline]
fn decode_packet_split(
  input: &[u8],
  local_cid_len: usize,
) -> Result<(ProtectedPacket<'_>, &[u8]), PacketError> {
  let &first_byte = input.first().ok_or(TruncatedDetail::new(1))?;
  if (first_byte & 0x80) == 0 {
    return decode_short(input, local_cid_len);
  }
  decode_long(input, VERSION_1)
}

#[inline]
fn decode_short(
  input: &[u8],
  local_cid_len: usize,
) -> Result<(ProtectedPacket<'_>, &[u8]), PacketError> {
  if local_cid_len > MAX_CID_LEN {
    return Err(PacketError::CidTooLong(CidTooLong::new(local_cid_len)));
  }
  let protected_offset = local_cid_len.saturating_add(1);
  let min_len = protected_offset.saturating_add(1);
  if input.len() < min_len {
    return Err(PacketError::Truncated(TruncatedDetail::new(
      min_len.saturating_sub(input.len()),
    )));
  }
  Ok((
    ProtectedPacket::Short(ProtectedShort {
      protected_offset,
      raw: input,
    }),
    &[],
  ))
}

#[inline]
fn decode_long(
  input: &[u8],
  spoken_version: u32,
) -> Result<(ProtectedPacket<'_>, &[u8]), PacketError> {
  // Byte 0 (1) + Version (4) + DCID Len (1) = 6 bytes minimum before DCID.
  let Some((&[first_byte, v0, v1, v2, v3, dcid_len_u8], after_head)) =
    input.split_first_chunk::<6>()
  else {
    return Err(truncated_long_head(input.len()));
  };
  let version = u32::from_be_bytes([v0, v1, v2, v3]);
  if version == VERSION_NEGOTIATION || version != spoken_version {
    return decode_other_version(input, version, dcid_len_u8, after_head);
  }

  let dcid_len = usize::from(dcid_len_u8);
  if dcid_len > MAX_CID_LEN {
    return Err(PacketError::CidTooLong(CidTooLong::new(dcid_len)));
  }
  let Some((_, after_dcid)) = after_head.split_at_checked(dcid_len) else {
    return Err(PacketError::Truncated(TruncatedDetail::new(
      dcid_len.saturating_sub(after_head.len()),
    )));
  };
  let Some((&scid_len_u8, after_scid_len)) = after_dcid.split_first() else {
    return Err(PacketError::Truncated(TruncatedDetail::new(1)));
  };
  let scid_len = usize::from(scid_len_u8);
  if scid_len > MAX_CID_LEN {
    return Err(PacketError::CidTooLong(CidTooLong::new(scid_len)));
  }
  let Some((_, rest)) = after_scid_len.split_at_checked(scid_len) else {
    return Err(PacketError::Truncated(TruncatedDetail::new(
      scid_len.saturating_sub(after_scid_len.len()),
    )));
  };

  let long_type = (first_byte >> 4) & 0x03;
  match long_type {
    // Initial (0x00)
    0x00 => {
      let (tok_len_u64, after_tok_len) = decode_varint_cursor(rest)?;
      let tok_len = usize::try_from(tok_len_u64).map_err(|_| PacketError::InvalidLength)?;
      let Some((token, after_token)) = after_tok_len.split_at_checked(tok_len) else {
        return Err(PacketError::Truncated(TruncatedDetail::new(
          tok_len.saturating_sub(after_tok_len.len()),
        )));
      };
      let (protected_offset, raw, tail) = split_length_packet(input, after_token)?;
      Ok((
        ProtectedPacket::Initial(ProtectedInitial {
          token,
          protected_offset,
          raw,
        }),
        tail,
      ))
    }
    // 0-RTT (0x01) and Handshake (0x02)
    0x01 | 0x02 => {
      let (protected_offset, raw, tail) = split_length_packet(input, rest)?;
      let long = ProtectedLong {
        protected_offset,
        raw,
      };
      if long_type == 0x01 {
        Ok((ProtectedPacket::ZeroRtt(long), tail))
      } else {
        Ok((ProtectedPacket::Handshake(long), tail))
      }
    }
    // Retry (0x03)
    _ => decode_retry(input, rest),
  }
}

#[cold]
#[inline(never)]
fn truncated_long_head(len: usize) -> PacketError {
  if len < 5 {
    PacketError::Truncated(TruncatedDetail::new(5usize.saturating_sub(len)))
  } else {
    PacketError::Truncated(TruncatedDetail::new(1))
  }
}

#[cold]
#[inline(never)]
fn decode_other_version<'a>(
  input: &'a [u8],
  version: u32,
  dcid_len_u8: u8,
  after_head: &'a [u8],
) -> Result<(ProtectedPacket<'a>, &'a [u8]), PacketError> {
  let dcid_len = usize::from(dcid_len_u8);
  let Some((_, after_dcid)) = after_head.split_at_checked(dcid_len) else {
    return Err(PacketError::Truncated(TruncatedDetail::new(
      dcid_len.saturating_sub(after_head.len()),
    )));
  };
  let Some((&scid_len_u8, after_scid_len)) = after_dcid.split_first() else {
    return Err(PacketError::Truncated(TruncatedDetail::new(1)));
  };
  let scid_len = usize::from(scid_len_u8);
  let Some((_, tail)) = after_scid_len.split_at_checked(scid_len) else {
    return Err(PacketError::Truncated(TruncatedDetail::new(
      scid_len.saturating_sub(after_scid_len.len()),
    )));
  };
  if version == VERSION_NEGOTIATION {
    if tail.is_empty() || (tail.len() & 3) != 0 {
      return Err(PacketError::InvalidVersionNegotiation);
    }
    for &chunk in tail.as_chunks::<4>().0 {
      if chunk == [0, 0, 0, 0] {
        return Err(PacketError::InvalidVersionNegotiation);
      }
    }
    return Ok((
      ProtectedPacket::VersionNegotiation(VersionNegotiationPacket {
        dcid_len: dcid_len_u8,
        scid_len: scid_len_u8,
        raw: input,
      }),
      &[],
    ));
  }
  Ok((
    ProtectedPacket::UnknownVersion(UnknownVersionPacket {
      version,
      dcid_len: dcid_len_u8,
      scid_len: scid_len_u8,
      raw: input,
    }),
    &[],
  ))
}

#[cold]
#[inline(never)]
fn decode_retry<'a>(
  input: &'a [u8],
  rest: &'a [u8],
) -> Result<(ProtectedPacket<'a>, &'a [u8]), PacketError> {
  if rest.len() < RETRY_INTEGRITY_TAG_LEN {
    return Err(PacketError::Truncated(TruncatedDetail::new(
      RETRY_INTEGRITY_TAG_LEN.saturating_sub(rest.len()),
    )));
  }
  let token_len = rest.len().saturating_sub(RETRY_INTEGRITY_TAG_LEN);
  if token_len == 0 {
    return Err(PacketError::EmptyRetryToken);
  }
  let Some((token, tag_slice)) = rest.split_at_checked(token_len) else {
    return Err(PacketError::Truncated(TruncatedDetail::new(1)));
  };
  let integrity_tag =
    <&[u8; RETRY_INTEGRITY_TAG_LEN]>::try_from(tag_slice).map_err(|_| TruncatedDetail::new(1))?;
  Ok((
    ProtectedPacket::Retry(RetryPacket {
      token,
      integrity_tag,
      raw: input,
    }),
    &[],
  ))
}

#[inline]
fn split_length_packet<'a>(
  input: &'a [u8],
  len_slice: &'a [u8],
) -> Result<(usize, &'a [u8], &'a [u8]), PacketError> {
  let (payload_len_u64, after_len) = decode_varint_cursor(len_slice)?;
  let payload_len = usize::try_from(payload_len_u64).map_err(|_| PacketError::InvalidLength)?;
  let protected_offset = input.len().saturating_sub(after_len.len());
  let packet_end = protected_offset
    .checked_add(payload_len)
    .ok_or(PacketError::InvalidLength)?;
  let Some((raw, tail)) = input.split_at_checked(packet_end) else {
    return Err(PacketError::Truncated(TruncatedDetail::new(
      packet_end.saturating_sub(input.len()),
    )));
  };
  Ok((protected_offset, raw, tail))
}

#[inline]
fn split_pn(protected_part: &[u8], pn_len: PacketNumberLen) -> Result<(u32, &[u8]), PacketError> {
  match pn_len {
    PacketNumberLen::One => match protected_part {
      [b0, payload @ ..] => Ok((u32::from(*b0), payload)),
      _ => Err(PacketError::Truncated(TruncatedDetail::new(1))),
    },
    PacketNumberLen::Two => match protected_part {
      [b0, b1, payload @ ..] => Ok((u32::from_be_bytes([0, 0, *b0, *b1]), payload)),
      _ => Err(PacketError::Truncated(TruncatedDetail::new(
        2usize.saturating_sub(protected_part.len()),
      ))),
    },
    PacketNumberLen::Three => match protected_part {
      [b0, b1, b2, payload @ ..] => Ok((u32::from_be_bytes([0, *b0, *b1, *b2]), payload)),
      _ => Err(PacketError::Truncated(TruncatedDetail::new(
        3usize.saturating_sub(protected_part.len()),
      ))),
    },
    PacketNumberLen::Four => match protected_part {
      [b0, b1, b2, b3, payload @ ..] => Ok((u32::from_be_bytes([*b0, *b1, *b2, *b3]), payload)),
      _ => Err(PacketError::Truncated(TruncatedDetail::new(
        4usize.saturating_sub(protected_part.len()),
      ))),
    },
  }
}

#[inline]
fn decode_varint_cursor(input: &[u8]) -> Result<(u64, &[u8]), PacketError> {
  let Some((&first, rest)) = input.split_first() else {
    return Err(PacketError::Truncated(TruncatedDetail::new(1)));
  };
  if first < 0x40 {
    return Ok((u64::from(first), rest));
  }
  if first < 0x80 {
    let Some((&b1, tail)) = rest.split_first() else {
      return Err(PacketError::Truncated(TruncatedDetail::new(1)));
    };
    return Ok((u64::from(u16::from_be_bytes([first & 0x3f, b1])), tail));
  }
  decode_varint_wide(input)
}

#[cold]
#[inline(never)]
fn decode_varint_wide(input: &[u8]) -> Result<(u64, &[u8]), PacketError> {
  let (width, val) = map_varint(varint::decode(input))?;
  let Some((_, tail)) = input.split_at_checked(width) else {
    return Err(PacketError::Truncated(TruncatedDetail::new(1)));
  };
  Ok((val, tail))
}

#[inline]
fn map_varint(r: Result<(usize, u64), VarintError>) -> Result<(usize, u64), PacketError> {
  match r {
    Ok(v) => Ok(v),
    Err(VarintError::Truncated(t)) => Err(PacketError::Truncated(t)),
    Err(e) => Err(PacketError::Varint(e)),
  }
}
