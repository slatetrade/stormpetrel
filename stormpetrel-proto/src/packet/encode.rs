//! QUIC packet header encoders.
//!
//! Every encoder validates its fields and computes the full required output
//! length before writing a single octet, returning
//! [`PacketError::Buffer`] without modifying `out` when space is insufficient.

use crate::{
  cid::{CidTooLong, ConnectionId},
  error::BufferTooSmallDetail,
  packet::{
    HP_SAMPLE_LEN, HP_SAMPLE_OFFSET, PacketError, RETRY_INTEGRITY_TAG_LEN, VERSION_1,
    VERSION_NEGOTIATION,
  },
  packet_number::EncodedPacketNumber,
  varint,
};

/// Minimum wire `Length` (packet number + encrypted payload + AEAD tag) so a
/// 16-octet header-protection sample exists 4 octets past the packet number
/// start (RFC 9001 §5.4.2).
const MIN_LONG_HEADER_LENGTH: u64 = HP_SAMPLE_OFFSET.saturating_add(HP_SAMPLE_LEN) as u64;

/// Result of encoding a header-protected QUIC packet header (Initial, 0-RTT,
/// Handshake, or Short).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct WrittenHeader {
  len: usize,
  pn_offset: usize,
}

impl WrittenHeader {
  /// Returns the total number of header bytes written (including the packet number).
  #[inline]
  pub const fn len(&self) -> usize {
    self.len
  }

  /// Returns `false` (every QUIC packet header is at least 2 bytes long).
  #[inline]
  pub const fn is_empty(&self) -> bool {
    self.len == 0
  }

  /// Returns the byte offset within the written header where the Packet Number
  /// field begins.
  #[inline]
  pub const fn pn_offset(&self) -> usize {
    self.pn_offset
  }
}

/// Long-header packet kind for [`LongHeader`] (0-RTT or Handshake).
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum LongHeaderKind {
  /// 0-RTT packet (`Long Packet Type = 0x01`, RFC 9000 §17.2.3).
  ZeroRtt,
  /// Handshake packet (`Long Packet Type = 0x02`, RFC 9000 §17.2.4).
  Handshake,
}

impl LongHeaderKind {
  #[inline]
  const fn type_bits(self) -> u8 {
    match self {
      Self::ZeroRtt => 0x10,
      Self::Handshake => 0x20,
    }
  }
}

/// Parameters for encoding an unprotected QUIC version 1 Initial packet header
/// (RFC 9000 §17.2.2).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct InitialHeader<'a> {
  version: u32,
  dcid: ConnectionId,
  scid: ConnectionId,
  token: &'a [u8],
  payload_len: usize,
  pn: EncodedPacketNumber,
  fixed_bit: bool,
  reserved_bits: u8,
}

impl<'a> InitialHeader<'a> {
  /// Creates an Initial header specification for QUIC version 1 with
  /// `fixed_bit = true` and `reserved_bits = 0`.
  ///
  /// `payload_len` is the length in bytes of the encrypted payload plus AEAD
  /// tag following the Packet Number field; the wire `Length` field is written
  /// as `pn.byte_len() + payload_len`, which must be at least 20 octets so a
  /// header-protection sample can be taken (RFC 9001 §5.4.2).
  #[inline]
  pub const fn new(
    dcid: ConnectionId,
    scid: ConnectionId,
    token: &'a [u8],
    payload_len: usize,
    pn: EncodedPacketNumber,
  ) -> Self {
    Self {
      version: VERSION_1,
      dcid,
      scid,
      token,
      payload_len,
      pn,
      fixed_bit: true,
      reserved_bits: 0,
    }
  }

  /// Overrides the 32-bit QUIC version field (RFC 9000 §17.2).
  #[inline]
  #[must_use]
  pub const fn with_version(mut self, version: u32) -> Self {
    self.version = version;
    self
  }

  /// Overrides the Fixed Bit (`0x40`) for diagnostic or round-trip tests.
  #[inline]
  #[must_use]
  pub const fn with_fixed_bit(mut self, fixed_bit: bool) -> Self {
    self.fixed_bit = fixed_bit;
    self
  }

  /// Overrides the 2-bit Reserved Bits field (`reserved & 0x03`).
  #[inline]
  #[must_use]
  pub const fn with_reserved_bits(mut self, reserved_bits: u8) -> Self {
    self.reserved_bits = reserved_bits & 0x03;
    self
  }

  /// Computes the exact header byte length (including the packet number).
  pub fn encoded_len(&self) -> Result<usize, PacketError> {
    let tok_len_u64 = u64::try_from(self.token.len()).map_err(|_| PacketError::InvalidLength)?;
    if tok_len_u64 > varint::MAX {
      return Err(PacketError::InvalidLength);
    }
    let wire_len_u64 = self.wire_length()?;
    let prefix = 7usize // first_byte(1) + version(4) + dcid_len(1) + scid_len(1)
      .checked_add(self.dcid.len())
      .and_then(|v| v.checked_add(self.scid.len()))
      .and_then(|v| v.checked_add(varint::len_of(tok_len_u64)))
      .and_then(|v| v.checked_add(self.token.len()))
      .and_then(|v| v.checked_add(varint::len_of(wire_len_u64)))
      .ok_or(PacketError::InvalidLength)?;
    prefix
      .checked_add(self.pn.byte_len())
      .ok_or(PacketError::InvalidLength)
  }

  /// Encodes the Initial header (including the unprotected packet number) into `out`.
  ///
  /// Writes nothing on error.
  pub fn encode(&self, out: &mut [u8]) -> Result<WrittenHeader, PacketError> {
    let tok_len = u64::try_from(self.token.len()).map_err(|_| PacketError::InvalidLength)?;
    if tok_len > varint::MAX {
      return Err(PacketError::InvalidLength);
    }
    let wire_len = self.wire_length()?;
    let pn_offset = 7usize
      .checked_add(self.dcid.len())
      .and_then(|v| v.checked_add(self.scid.len()))
      .and_then(|v| v.checked_add(varint::len_of(tok_len)))
      .and_then(|v| v.checked_add(self.token.len()))
      .and_then(|v| v.checked_add(varint::len_of(wire_len)))
      .ok_or(PacketError::InvalidLength)?;
    let needed = pn_offset
      .checked_add(self.pn.byte_len())
      .ok_or(PacketError::InvalidLength)?;
    let have = out.len();
    let Some(mut cursor) = out.get_mut(..needed) else {
      return Err(PacketError::Buffer(BufferTooSmallDetail::new(needed, have)));
    };

    let first_byte = 0x80u8
      | if self.fixed_bit { 0x40 } else { 0 }
      | ((self.reserved_bits & 0x03) << 2)
      | self.pn.len().wire_bits();

    put_u8(&mut cursor, first_byte);
    put_slice(&mut cursor, &self.version.to_be_bytes());
    put_cid(&mut cursor, self.dcid);
    put_cid(&mut cursor, self.scid);
    put_varint(&mut cursor, tok_len);
    put_slice(&mut cursor, self.token);
    put_varint(&mut cursor, wire_len);
    let _ = self.pn.encode_bytes(cursor);
    Ok(WrittenHeader {
      len: needed,
      pn_offset,
    })
  }

  fn wire_length(&self) -> Result<u64, PacketError> {
    let pn_len = u64::try_from(self.pn.byte_len()).map_err(|_| PacketError::InvalidLength)?;
    let pay_len = u64::try_from(self.payload_len).map_err(|_| PacketError::InvalidLength)?;
    let total = pn_len
      .checked_add(pay_len)
      .ok_or(PacketError::InvalidLength)?;
    if !(MIN_LONG_HEADER_LENGTH..=varint::MAX).contains(&total) {
      return Err(PacketError::InvalidLength);
    }
    Ok(total)
  }
}

/// Parameters for encoding an unprotected QUIC version 1 0-RTT or Handshake
/// packet header (RFC 9000 §17.2.3–§17.2.4).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct LongHeader {
  kind: LongHeaderKind,
  version: u32,
  dcid: ConnectionId,
  scid: ConnectionId,
  payload_len: usize,
  pn: EncodedPacketNumber,
  fixed_bit: bool,
  reserved_bits: u8,
}

impl LongHeader {
  /// Creates a 0-RTT or Handshake header specification for QUIC version 1 with
  /// `fixed_bit = true` and `reserved_bits = 0`.
  ///
  /// `payload_len` is the length in bytes of the encrypted payload plus AEAD
  /// tag following the Packet Number field; `pn.byte_len() + payload_len` must
  /// be at least 20 octets so a header-protection sample can be taken
  /// (RFC 9001 §5.4.2).
  #[inline]
  pub const fn new(
    kind: LongHeaderKind,
    dcid: ConnectionId,
    scid: ConnectionId,
    payload_len: usize,
    pn: EncodedPacketNumber,
  ) -> Self {
    Self {
      kind,
      version: VERSION_1,
      dcid,
      scid,
      payload_len,
      pn,
      fixed_bit: true,
      reserved_bits: 0,
    }
  }

  /// Overrides the 32-bit QUIC version field (RFC 9000 §17.2).
  #[inline]
  #[must_use]
  pub const fn with_version(mut self, version: u32) -> Self {
    self.version = version;
    self
  }

  /// Overrides the Fixed Bit (`0x40`).
  #[inline]
  #[must_use]
  pub const fn with_fixed_bit(mut self, fixed_bit: bool) -> Self {
    self.fixed_bit = fixed_bit;
    self
  }

  /// Overrides the 2-bit Reserved Bits field (`reserved & 0x03`).
  #[inline]
  #[must_use]
  pub const fn with_reserved_bits(mut self, reserved_bits: u8) -> Self {
    self.reserved_bits = reserved_bits & 0x03;
    self
  }

  /// Computes the exact header byte length (including the packet number).
  pub fn encoded_len(&self) -> Result<usize, PacketError> {
    let wire_len = self.wire_length()?;
    7usize
      .checked_add(self.dcid.len())
      .and_then(|v| v.checked_add(self.scid.len()))
      .and_then(|v| v.checked_add(varint::len_of(wire_len)))
      .and_then(|v| v.checked_add(self.pn.byte_len()))
      .ok_or(PacketError::InvalidLength)
  }

  /// Encodes the long header (including the unprotected packet number) into `out`.
  ///
  /// Writes nothing on error.
  pub fn encode(&self, out: &mut [u8]) -> Result<WrittenHeader, PacketError> {
    let wire_len = self.wire_length()?;
    let pn_offset = 7usize
      .checked_add(self.dcid.len())
      .and_then(|v| v.checked_add(self.scid.len()))
      .and_then(|v| v.checked_add(varint::len_of(wire_len)))
      .ok_or(PacketError::InvalidLength)?;
    let needed = pn_offset
      .checked_add(self.pn.byte_len())
      .ok_or(PacketError::InvalidLength)?;
    let have = out.len();
    let Some(mut cursor) = out.get_mut(..needed) else {
      return Err(PacketError::Buffer(BufferTooSmallDetail::new(needed, have)));
    };

    let first_byte = 0x80u8
      | if self.fixed_bit { 0x40 } else { 0 }
      | self.kind.type_bits()
      | ((self.reserved_bits & 0x03) << 2)
      | self.pn.len().wire_bits();

    put_u8(&mut cursor, first_byte);
    put_slice(&mut cursor, &self.version.to_be_bytes());
    put_cid(&mut cursor, self.dcid);
    put_cid(&mut cursor, self.scid);
    put_varint(&mut cursor, wire_len);
    let _ = self.pn.encode_bytes(cursor);
    Ok(WrittenHeader {
      len: needed,
      pn_offset,
    })
  }

  fn wire_length(&self) -> Result<u64, PacketError> {
    let pn_len = u64::try_from(self.pn.byte_len()).map_err(|_| PacketError::InvalidLength)?;
    let pay_len = u64::try_from(self.payload_len).map_err(|_| PacketError::InvalidLength)?;
    let total = pn_len
      .checked_add(pay_len)
      .ok_or(PacketError::InvalidLength)?;
    if !(MIN_LONG_HEADER_LENGTH..=varint::MAX).contains(&total) {
      return Err(PacketError::InvalidLength);
    }
    Ok(total)
  }
}

/// Parameters for encoding an unprotected QUIC version 1 short-header (1-RTT)
/// packet header (RFC 9000 §17.3.1).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct ShortHeader {
  dcid: ConnectionId,
  spin_bit: bool,
  key_phase: bool,
  pn: EncodedPacketNumber,
  fixed_bit: bool,
  reserved_bits: u8,
}

impl ShortHeader {
  /// Creates a 1-RTT short header specification with `fixed_bit = true` and
  /// `reserved_bits = 0`.
  #[inline]
  pub const fn new(
    dcid: ConnectionId,
    spin_bit: bool,
    key_phase: bool,
    pn: EncodedPacketNumber,
  ) -> Self {
    Self {
      dcid,
      spin_bit,
      key_phase,
      pn,
      fixed_bit: true,
      reserved_bits: 0,
    }
  }

  /// Overrides the Fixed Bit (`0x40`).
  #[inline]
  #[must_use]
  pub const fn with_fixed_bit(mut self, fixed_bit: bool) -> Self {
    self.fixed_bit = fixed_bit;
    self
  }

  /// Overrides the 2-bit Reserved Bits field (`reserved & 0x03`).
  #[inline]
  #[must_use]
  pub const fn with_reserved_bits(mut self, reserved_bits: u8) -> Self {
    self.reserved_bits = reserved_bits & 0x03;
    self
  }

  /// Returns the exact header byte length (`1 + dcid.len() + pn.byte_len()`).
  #[inline]
  pub const fn encoded_len(&self) -> usize {
    1usize
      .saturating_add(self.dcid.len())
      .saturating_add(self.pn.byte_len())
  }

  /// Encodes the short header (including the unprotected packet number) into `out`.
  ///
  /// Short headers have no payload length field; when applying header
  /// protection, the caller must place enough payload and AEAD tag octets after
  /// the start of the packet number field to leave at least 20 octets for the
  /// 4-octet sample offset plus 16-octet sample (RFC 9001 §5.4.2).
  ///
  /// Writes nothing on error.
  #[inline]
  pub fn encode(&self, out: &mut [u8]) -> Result<WrittenHeader, PacketError> {
    let dcid = self.dcid.as_bytes();
    let pn_offset = 1usize.wrapping_add(dcid.len());
    let needed = pn_offset.wrapping_add(self.pn.byte_len());
    let have = out.len();
    let Some(cursor) = out.get_mut(..needed) else {
      return Err(PacketError::Buffer(BufferTooSmallDetail::new(needed, have)));
    };
    let first_byte = if self.fixed_bit { 0x40u8 } else { 0 }
      | if self.spin_bit { 0x20 } else { 0 }
      | ((self.reserved_bits & 0x03) << 3)
      | if self.key_phase { 0x04 } else { 0 }
      | self.pn.len().wire_bits();

    if let Some((first, rest)) = cursor.split_first_mut() {
      *first = first_byte;
      if let Some((dst_cid, pn_buf)) = rest.split_at_mut_checked(dcid.len()) {
        dst_cid.copy_from_slice(dcid);
        let _ = self.pn.encode_bytes(pn_buf);
      }
    }
    Ok(WrittenHeader {
      len: needed,
      pn_offset,
    })
  }
}

/// Parameters for encoding a QUIC version 1 Retry packet (RFC 9000 §17.2.5).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct RetryHeader<'a> {
  version: u32,
  dcid: ConnectionId,
  scid: ConnectionId,
  token: &'a [u8],
  integrity_tag: [u8; RETRY_INTEGRITY_TAG_LEN],
  fixed_bit: bool,
  unused_bits: u8,
}

impl<'a> RetryHeader<'a> {
  /// Creates a Retry packet specification for QUIC version 1 with
  /// `fixed_bit = true` and `unused_bits = 0`.
  #[inline]
  pub const fn new(
    dcid: ConnectionId,
    scid: ConnectionId,
    token: &'a [u8],
    integrity_tag: [u8; RETRY_INTEGRITY_TAG_LEN],
  ) -> Self {
    Self {
      version: VERSION_1,
      dcid,
      scid,
      token,
      integrity_tag,
      fixed_bit: true,
      unused_bits: 0,
    }
  }

  /// Sets the 4-bit Unused field (`unused & 0x0f`, RFC 9000 §17.2.5).
  #[inline]
  #[must_use]
  pub const fn with_unused_bits(mut self, unused_bits: u8) -> Self {
    self.unused_bits = unused_bits & 0x0f;
    self
  }

  /// Overrides the Fixed Bit (`0x40`).
  #[inline]
  #[must_use]
  pub const fn with_fixed_bit(mut self, fixed_bit: bool) -> Self {
    self.fixed_bit = fixed_bit;
    self
  }

  /// Computes the exact Retry packet byte length.
  pub fn encoded_len(&self) -> Result<usize, PacketError> {
    if self.token.is_empty() {
      return Err(PacketError::EmptyRetryToken);
    }
    7usize
      .checked_add(self.dcid.len())
      .and_then(|v| v.checked_add(self.scid.len()))
      .and_then(|v| v.checked_add(self.token.len()))
      .and_then(|v| v.checked_add(RETRY_INTEGRITY_TAG_LEN))
      .ok_or(PacketError::InvalidLength)
  }

  /// Encodes the complete Retry packet into `out`, returning bytes written.
  ///
  /// Writes nothing on error.
  pub fn encode(&self, out: &mut [u8]) -> Result<usize, PacketError> {
    let needed = self.encoded_len()?;
    let have = out.len();
    let Some(mut cursor) = out.get_mut(..needed) else {
      return Err(PacketError::Buffer(BufferTooSmallDetail::new(needed, have)));
    };
    let first_byte = 0xb0u8 | if self.fixed_bit { 0x40 } else { 0 } | (self.unused_bits & 0x0f);

    put_u8(&mut cursor, first_byte);
    put_slice(&mut cursor, &self.version.to_be_bytes());
    put_cid(&mut cursor, self.dcid);
    put_cid(&mut cursor, self.scid);
    put_slice(&mut cursor, self.token);
    put_slice(&mut cursor, &self.integrity_tag);
    Ok(needed)
  }
}

/// Parameters for encoding a Version Negotiation packet (RFC 8999 §6, RFC 9000 §17.2.1).
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct VersionNegotiationHeader<'a> {
  unused_bits: u8,
  dcid: &'a [u8],
  scid: &'a [u8],
  versions: &'a [u32],
}

impl<'a> VersionNegotiationHeader<'a> {
  /// Creates a Version Negotiation packet specification.
  ///
  /// Sets bit `0x40` of the 7-bit Unused field by default per RFC 9000 §17.2.1.
  #[inline]
  pub const fn new(dcid: &'a [u8], scid: &'a [u8], versions: &'a [u32]) -> Self {
    Self {
      unused_bits: 0x40,
      dcid,
      scid,
      versions,
    }
  }

  /// Sets the 7-bit Unused field (`unused & 0x7f`).
  #[inline]
  #[must_use]
  pub const fn with_unused_bits(mut self, unused_bits: u8) -> Self {
    self.unused_bits = unused_bits & 0x7f;
    self
  }

  /// Computes the exact Version Negotiation packet byte length.
  pub fn encoded_len(&self) -> Result<usize, PacketError> {
    if self.dcid.len() > 255 {
      return Err(PacketError::CidTooLong(CidTooLong::new(self.dcid.len())));
    }
    if self.scid.len() > 255 {
      return Err(PacketError::CidTooLong(CidTooLong::new(self.scid.len())));
    }
    if self.versions.is_empty() || self.versions.contains(&VERSION_NEGOTIATION) {
      return Err(PacketError::InvalidVersionNegotiation);
    }
    let versions_len = self
      .versions
      .len()
      .checked_mul(4)
      .ok_or(PacketError::InvalidLength)?;
    7usize
      .checked_add(self.dcid.len())
      .and_then(|v| v.checked_add(self.scid.len()))
      .and_then(|v| v.checked_add(versions_len))
      .ok_or(PacketError::InvalidLength)
  }

  /// Encodes the complete Version Negotiation packet into `out`, returning bytes written.
  ///
  /// Writes nothing on error.
  pub fn encode(&self, out: &mut [u8]) -> Result<usize, PacketError> {
    let needed = self.encoded_len()?;
    let have = out.len();
    let Some(mut cursor) = out.get_mut(..needed) else {
      return Err(PacketError::Buffer(BufferTooSmallDetail::new(needed, have)));
    };
    let first_byte = 0x80u8 | (self.unused_bits & 0x7f);

    put_u8(&mut cursor, first_byte);
    put_slice(&mut cursor, &VERSION_NEGOTIATION.to_be_bytes());
    put_u8(&mut cursor, self.dcid.len() as u8);
    put_slice(&mut cursor, self.dcid);
    put_u8(&mut cursor, self.scid.len() as u8);
    put_slice(&mut cursor, self.scid);
    for &ver in self.versions {
      put_slice(&mut cursor, &ver.to_be_bytes());
    }
    Ok(needed)
  }
}

#[inline]
fn put_u8(cursor: &mut &mut [u8], byte: u8) {
  if let Some((slot, rest)) = core::mem::take(cursor).split_first_mut() {
    *slot = byte;
    *cursor = rest;
  }
}

#[inline]
fn put_slice(cursor: &mut &mut [u8], src: &[u8]) {
  if let Some((dst, rest)) = core::mem::take(cursor).split_at_mut_checked(src.len()) {
    dst.copy_from_slice(src);
    *cursor = rest;
  }
}

#[inline]
fn put_cid(cursor: &mut &mut [u8], cid: ConnectionId) {
  let bytes = cid.as_bytes();
  put_u8(cursor, bytes.len() as u8);
  put_slice(cursor, bytes);
}

#[inline]
fn put_varint(cursor: &mut &mut [u8], value: u64) {
  if value <= 0x3f {
    if let Some((slot, rest)) = core::mem::take(cursor).split_first_mut() {
      *slot = value as u8;
      *cursor = rest;
    }
  } else if value <= 0x3fff {
    if let Some((dst, rest)) = core::mem::take(cursor).split_first_chunk_mut::<2>() {
      *dst = ((value as u16) | 0x4000).to_be_bytes();
      *cursor = rest;
    }
  } else if value <= 0x3fff_ffff {
    if let Some((dst, rest)) = core::mem::take(cursor).split_first_chunk_mut::<4>() {
      *dst = ((value as u32) | 0x8000_0000).to_be_bytes();
      *cursor = rest;
    }
  } else if let Some((dst, rest)) = core::mem::take(cursor).split_first_chunk_mut::<8>() {
    *dst = (value | 0xc000_0000_0000_0000).to_be_bytes();
    *cursor = rest;
  }
}
