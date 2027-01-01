//! QUIC frame encoders (shortest canonical wire form, writing nothing if the
//! output buffer is too small).

use crate::{
  error::BufferTooSmallDetail,
  frame::{AckFrame, AckRange, EcnCounts, Frame, FrameError, StreamDir, StreamFrame},
  varint::{self, VarintError},
};

/// Upper bound of ACK ranges staged in one validation-and-encode pass on the
/// stack (`1 + 8 + 8 + 1 + 8 + 3*16 + 24 = 98 <= 128` worst-case bytes).
const SMALL_ACK_RANGE_CAP: usize = 4;
const SMALL_ACK_STACK_CAP: usize = 128;

/// Computes the exact shortest wire length of an `ACK` frame constructed from
/// `ack_delay`, descending non-overlapping `ranges`, and optional `ecn` counts.
///
/// Validates `ranges` (non-empty, each `smallest <= largest <= varint::MAX`,
/// strictly descending with at least a 1-packet gap between adjacent ranges).
pub fn ack_encoded_len(
  ack_delay: u64,
  ranges: &[AckRange],
  ecn: Option<EcnCounts>,
) -> Result<usize, FrameError> {
  if ack_delay > varint::MAX {
    return Err(FrameError::Varint(VarintError::TooLarge));
  }
  let first = ranges.first().ok_or(FrameError::InvalidAckRange)?;
  if first.smallest() > first.largest() || first.largest() > varint::MAX {
    return Err(FrameError::InvalidAckRange);
  }
  let additional = ranges.len().saturating_sub(1);
  let additional_u64 = u64::try_from(additional).map_err(|_| FrameError::InvalidAckRange)?;
  if additional_u64 > varint::MAX {
    return Err(FrameError::InvalidAckRange);
  }
  let first_range = first.largest().saturating_sub(first.smallest());

  let mut len = 1usize // type 0x02 or 0x03
    .checked_add(varint::len_of(first.largest()))
    .and_then(|v| v.checked_add(varint::len_of(ack_delay)))
    .and_then(|v| v.checked_add(varint::len_of(additional_u64)))
    .and_then(|v| v.checked_add(varint::len_of(first_range)))
    .ok_or(FrameError::InvalidAckRange)?;

  let mut prev_smallest = first.smallest();
  for range in ranges.get(1..).unwrap_or(&[]) {
    if range.smallest() > range.largest() || range.largest() > varint::MAX {
      return Err(FrameError::InvalidAckRange);
    }
    let gap = prev_smallest
      .checked_sub(range.largest())
      .and_then(|v| v.checked_sub(2))
      .ok_or(FrameError::InvalidAckRange)?;
    let range_len = range.largest().saturating_sub(range.smallest());
    len = len
      .checked_add(varint::len_of(gap))
      .and_then(|v| v.checked_add(varint::len_of(range_len)))
      .ok_or(FrameError::InvalidAckRange)?;
    prev_smallest = range.smallest();
  }

  if let Some(counts) = ecn {
    if counts.ect0() > varint::MAX || counts.ect1() > varint::MAX || counts.ecn_ce() > varint::MAX {
      return Err(FrameError::Varint(VarintError::TooLarge));
    }
    len = len
      .checked_add(varint::len_of(counts.ect0()))
      .and_then(|v| v.checked_add(varint::len_of(counts.ect1())))
      .and_then(|v| v.checked_add(varint::len_of(counts.ecn_ce())))
      .ok_or(FrameError::InvalidAckRange)?;
  }
  Ok(len)
}

/// Encodes an `ACK` frame (`0x02` or `0x03`, RFC 9000 §19.3) from descending
/// [`AckRange`] values into `out`, returning bytes written.
///
/// Writes nothing on error (including [`FrameError::Buffer`]).
#[inline]
pub fn encode_ack(
  ack_delay: u64,
  ranges: &[AckRange],
  ecn: Option<EcnCounts>,
  out: &mut [u8],
) -> Result<usize, FrameError> {
  if ranges.len() <= SMALL_ACK_RANGE_CAP {
    return encode_ack_small(ack_delay, ranges, ecn, out);
  }
  encode_ack_large(ack_delay, ranges, ecn, out)
}

#[inline]
fn encode_ack_small(
  ack_delay: u64,
  ranges: &[AckRange],
  ecn: Option<EcnCounts>,
  out: &mut [u8],
) -> Result<usize, FrameError> {
  if ack_delay > varint::MAX {
    return Err(FrameError::Varint(VarintError::TooLarge));
  }
  let first = ranges.first().ok_or(FrameError::InvalidAckRange)?;
  if first.smallest() > first.largest() || first.largest() > varint::MAX {
    return Err(FrameError::InvalidAckRange);
  }
  let additional = ranges.len().saturating_sub(1);
  let first_range = first.largest().saturating_sub(first.smallest());

  let mut tmp = [0u8; SMALL_ACK_STACK_CAP];
  let mut cursor = tmp.as_mut_slice();
  put_u8(&mut cursor, if ecn.is_some() { 0x03 } else { 0x02 });
  put_varint(&mut cursor, first.largest());
  put_varint(&mut cursor, ack_delay);
  put_u8(&mut cursor, additional as u8);
  put_varint(&mut cursor, first_range);

  let mut prev_smallest = first.smallest();
  for range in ranges.get(1..).unwrap_or(&[]) {
    if range.smallest() > range.largest() || range.largest() > varint::MAX {
      return Err(FrameError::InvalidAckRange);
    }
    let gap = prev_smallest
      .checked_sub(range.largest())
      .and_then(|v| v.checked_sub(2))
      .ok_or(FrameError::InvalidAckRange)?;
    let range_len = range.largest().saturating_sub(range.smallest());
    put_varint(&mut cursor, gap);
    put_varint(&mut cursor, range_len);
    prev_smallest = range.smallest();
  }

  if let Some(counts) = ecn {
    if counts.ect0() > varint::MAX || counts.ect1() > varint::MAX || counts.ecn_ce() > varint::MAX {
      return Err(FrameError::Varint(VarintError::TooLarge));
    }
    put_varint(&mut cursor, counts.ect0());
    put_varint(&mut cursor, counts.ect1());
    put_varint(&mut cursor, counts.ecn_ce());
  }

  let written = SMALL_ACK_STACK_CAP.saturating_sub(cursor.len());
  let have = out.len();
  let Some(src) = tmp.get(..written) else {
    return Err(FrameError::InvalidAckRange);
  };
  let Some(dst) = out.get_mut(..src.len()) else {
    return Err(FrameError::Buffer(BufferTooSmallDetail::new(written, have)));
  };
  dst.copy_from_slice(src);
  Ok(written)
}

#[cold]
fn encode_ack_large(
  ack_delay: u64,
  ranges: &[AckRange],
  ecn: Option<EcnCounts>,
  out: &mut [u8],
) -> Result<usize, FrameError> {
  let needed = ack_encoded_len(ack_delay, ranges, ecn)?;
  let have = out.len();
  let Some(mut cursor) = out.get_mut(..needed) else {
    return Err(FrameError::Buffer(BufferTooSmallDetail::new(needed, have)));
  };
  let first = ranges.first().ok_or(FrameError::InvalidAckRange)?;
  let additional_u64 =
    u64::try_from(ranges.len().saturating_sub(1)).map_err(|_| FrameError::InvalidAckRange)?;
  let first_range = first.largest().saturating_sub(first.smallest());

  put_u8(&mut cursor, if ecn.is_some() { 0x03 } else { 0x02 });
  put_varint(&mut cursor, first.largest());
  put_varint(&mut cursor, ack_delay);
  put_varint(&mut cursor, additional_u64);
  put_varint(&mut cursor, first_range);

  let mut prev_smallest = first.smallest();
  for range in ranges.get(1..).unwrap_or(&[]) {
    let gap = prev_smallest
      .checked_sub(range.largest())
      .and_then(|v| v.checked_sub(2))
      .ok_or(FrameError::InvalidAckRange)?;
    let range_len = range.largest().saturating_sub(range.smallest());
    put_varint(&mut cursor, gap);
    put_varint(&mut cursor, range_len);
    prev_smallest = range.smallest();
  }

  if let Some(counts) = ecn {
    put_varint(&mut cursor, counts.ect0());
    put_varint(&mut cursor, counts.ect1());
    put_varint(&mut cursor, counts.ecn_ce());
  }
  Ok(needed)
}

fn ack_frame_encoded_len(ack: &AckFrame<'_>) -> Result<usize, FrameError> {
  let additional_u64 =
    u64::try_from(ack.additional_ranges).map_err(|_| FrameError::InvalidAckRange)?;
  let mut len = 1usize
    .checked_add(varint::len_of(ack.largest_acked))
    .and_then(|v| v.checked_add(varint::len_of(ack.ack_delay)))
    .and_then(|v| v.checked_add(varint::len_of(additional_u64)))
    .and_then(|v| v.checked_add(varint::len_of(ack.first_ack_range)))
    .ok_or(FrameError::InvalidAckRange)?;

  let mut iter = ack.ranges();
  let first = iter.next().ok_or(FrameError::InvalidAckRange)?;
  let mut prev_smallest = first.smallest();
  for range in iter {
    let gap = prev_smallest
      .checked_sub(range.largest())
      .and_then(|v| v.checked_sub(2))
      .ok_or(FrameError::InvalidAckRange)?;
    let range_len = range.largest().saturating_sub(range.smallest());
    len = len
      .checked_add(varint::len_of(gap))
      .and_then(|v| v.checked_add(varint::len_of(range_len)))
      .ok_or(FrameError::InvalidAckRange)?;
    prev_smallest = range.smallest();
  }
  if let Some(counts) = ack.ecn {
    len = len
      .checked_add(varint::len_of(counts.ect0()))
      .and_then(|v| v.checked_add(varint::len_of(counts.ect1())))
      .and_then(|v| v.checked_add(varint::len_of(counts.ecn_ce())))
      .ok_or(FrameError::InvalidAckRange)?;
  }
  Ok(len)
}

pub(crate) fn frame_encoded_len(frame: &Frame<'_>) -> Result<usize, FrameError> {
  match frame {
    Frame::Padding(n) => {
      if *n == 0 {
        Err(FrameError::ZeroPadding)
      } else {
        Ok(*n)
      }
    }
    Frame::Ping | Frame::HandshakeDone => Ok(1),
    Frame::Ack(ack) => ack_frame_encoded_len(ack),
    Frame::ResetStream(f) => Ok(
      1usize
        .saturating_add(varint::len_of(f.stream_id()))
        .saturating_add(varint::len_of(f.error_code()))
        .saturating_add(varint::len_of(f.final_size())),
    ),
    Frame::StopSending(f) => Ok(
      1usize
        .saturating_add(varint::len_of(f.stream_id()))
        .saturating_add(varint::len_of(f.error_code())),
    ),
    Frame::Crypto(f) => {
      let data_len = u64::try_from(f.data().len()).map_err(|_| FrameError::OffsetOverflow)?;
      1usize
        .checked_add(varint::len_of(f.offset()))
        .and_then(|v| v.checked_add(varint::len_of(data_len)))
        .and_then(|v| v.checked_add(f.data().len()))
        .ok_or(FrameError::OffsetOverflow)
    }
    Frame::NewToken(f) => {
      let tok_len =
        u64::try_from(f.token().len()).map_err(|_| FrameError::Varint(VarintError::TooLarge))?;
      1usize
        .checked_add(varint::len_of(tok_len))
        .and_then(|v| v.checked_add(f.token().len()))
        .ok_or(FrameError::Varint(VarintError::TooLarge))
    }
    Frame::Stream(f) => {
      let off_len = if f.offset() == 0 {
        0
      } else {
        varint::len_of(f.offset())
      };
      let len_field = if f.has_length() {
        let data_len = u64::try_from(f.data().len()).map_err(|_| FrameError::OffsetOverflow)?;
        varint::len_of(data_len)
      } else {
        0
      };
      1usize
        .checked_add(varint::len_of(f.stream_id()))
        .and_then(|v| v.checked_add(off_len))
        .and_then(|v| v.checked_add(len_field))
        .and_then(|v| v.checked_add(f.data().len()))
        .ok_or(FrameError::OffsetOverflow)
    }
    Frame::MaxData(f) => Ok(1usize.saturating_add(varint::len_of(f.max_data()))),
    Frame::MaxStreamData(f) => Ok(
      1usize
        .saturating_add(varint::len_of(f.stream_id()))
        .saturating_add(varint::len_of(f.max_stream_data())),
    ),
    Frame::MaxStreams(f) => Ok(1usize.saturating_add(varint::len_of(f.max_streams()))),
    Frame::DataBlocked(f) => Ok(1usize.saturating_add(varint::len_of(f.max_data()))),
    Frame::StreamDataBlocked(f) => Ok(
      1usize
        .saturating_add(varint::len_of(f.stream_id()))
        .saturating_add(varint::len_of(f.max_stream_data())),
    ),
    Frame::StreamsBlocked(f) => Ok(1usize.saturating_add(varint::len_of(f.max_streams()))),
    Frame::NewConnectionId(f) => Ok(
      1usize
        .saturating_add(varint::len_of(f.sequence_number()))
        .saturating_add(varint::len_of(f.retire_prior_to()))
        .saturating_add(1)
        .saturating_add(f.cid().len())
        .saturating_add(16),
    ),
    Frame::RetireConnectionId(f) => Ok(1usize.saturating_add(varint::len_of(f.sequence_number()))),
    Frame::PathChallenge(_) | Frame::PathResponse(_) => Ok(9),
    Frame::ConnectionClose(f) => {
      let ft_len = match f.frame_type() {
        Some(ft) => varint::len_of(ft),
        None => 0,
      };
      let reason_len =
        u64::try_from(f.reason().len()).map_err(|_| FrameError::Varint(VarintError::TooLarge))?;
      1usize
        .checked_add(varint::len_of(f.error_code()))
        .and_then(|v| v.checked_add(ft_len))
        .and_then(|v| v.checked_add(varint::len_of(reason_len)))
        .and_then(|v| v.checked_add(f.reason().len()))
        .ok_or(FrameError::Varint(VarintError::TooLarge))
    }
    Frame::Datagram(f) => {
      let len_field = if f.has_length() {
        let data_len =
          u64::try_from(f.data().len()).map_err(|_| FrameError::Varint(VarintError::TooLarge))?;
        varint::len_of(data_len)
      } else {
        0
      };
      1usize
        .checked_add(len_field)
        .and_then(|v| v.checked_add(f.data().len()))
        .ok_or(FrameError::Varint(VarintError::TooLarge))
    }
  }
}

#[inline]
pub(crate) fn encode_stream(f: &StreamFrame<'_>, out: &mut [u8]) -> Result<usize, FrameError> {
  let has_offset = f.offset() != 0;
  let has_length = f.has_length();
  let data = f.data();
  let data_len_u64 = u64::try_from(data.len()).map_err(|_| FrameError::OffsetOverflow)?;
  let off_len = if has_offset {
    varint::len_of(f.offset())
  } else {
    0
  };
  let len_field = if has_length {
    varint::len_of(data_len_u64)
  } else {
    0
  };
  let needed = 1usize
    .checked_add(varint::len_of(f.stream_id()))
    .and_then(|v| v.checked_add(off_len))
    .and_then(|v| v.checked_add(len_field))
    .and_then(|v| v.checked_add(data.len()))
    .ok_or(FrameError::OffsetOverflow)?;
  let have = out.len();
  let Some(mut cursor) = out.get_mut(..needed) else {
    return Err(FrameError::Buffer(BufferTooSmallDetail::new(needed, have)));
  };

  let ty = 0x08u8
    | if has_offset { 0x04 } else { 0 }
    | if has_length { 0x02 } else { 0 }
    | if f.fin() { 0x01 } else { 0 };
  put_u8(&mut cursor, ty);
  put_varint(&mut cursor, f.stream_id());
  if has_offset {
    put_varint(&mut cursor, f.offset());
  }
  if has_length {
    put_varint(&mut cursor, data_len_u64);
  }
  put_slice(&mut cursor, data);
  Ok(needed)
}

pub(crate) fn encode_frame(frame: &Frame<'_>, out: &mut [u8]) -> Result<usize, FrameError> {
  if let Frame::Stream(f) = frame {
    return encode_stream(f, out);
  }
  let needed = frame_encoded_len(frame)?;
  let have = out.len();
  let Some(mut cursor) = out.get_mut(..needed) else {
    return Err(FrameError::Buffer(BufferTooSmallDetail::new(needed, have)));
  };

  match frame {
    Frame::Padding(_) => {
      cursor.fill(0);
      Ok(needed)
    }
    Frame::Ping => {
      put_u8(&mut cursor, 0x01);
      Ok(needed)
    }
    Frame::Ack(ack) => {
      let additional_u64 =
        u64::try_from(ack.additional_ranges).map_err(|_| FrameError::InvalidAckRange)?;
      put_u8(&mut cursor, if ack.ecn.is_some() { 0x03 } else { 0x02 });
      put_varint(&mut cursor, ack.largest_acked);
      put_varint(&mut cursor, ack.ack_delay);
      put_varint(&mut cursor, additional_u64);
      put_varint(&mut cursor, ack.first_ack_range);
      let mut iter = ack.ranges();
      let first = iter.next().ok_or(FrameError::InvalidAckRange)?;
      let mut prev_smallest = first.smallest();
      for range in iter {
        let gap = prev_smallest
          .checked_sub(range.largest())
          .and_then(|v| v.checked_sub(2))
          .ok_or(FrameError::InvalidAckRange)?;
        let range_len = range.largest().saturating_sub(range.smallest());
        put_varint(&mut cursor, gap);
        put_varint(&mut cursor, range_len);
        prev_smallest = range.smallest();
      }
      if let Some(counts) = ack.ecn {
        put_varint(&mut cursor, counts.ect0());
        put_varint(&mut cursor, counts.ect1());
        put_varint(&mut cursor, counts.ecn_ce());
      }
      Ok(needed)
    }
    Frame::ResetStream(f) => {
      put_u8(&mut cursor, 0x04);
      put_varint(&mut cursor, f.stream_id());
      put_varint(&mut cursor, f.error_code());
      put_varint(&mut cursor, f.final_size());
      Ok(needed)
    }
    Frame::StopSending(f) => {
      put_u8(&mut cursor, 0x05);
      put_varint(&mut cursor, f.stream_id());
      put_varint(&mut cursor, f.error_code());
      Ok(needed)
    }
    Frame::Crypto(f) => {
      let data_len = u64::try_from(f.data().len()).map_err(|_| FrameError::OffsetOverflow)?;
      put_u8(&mut cursor, 0x06);
      put_varint(&mut cursor, f.offset());
      put_varint(&mut cursor, data_len);
      put_slice(&mut cursor, f.data());
      Ok(needed)
    }
    Frame::NewToken(f) => {
      let tok_len =
        u64::try_from(f.token().len()).map_err(|_| FrameError::Varint(VarintError::TooLarge))?;
      put_u8(&mut cursor, 0x07);
      put_varint(&mut cursor, tok_len);
      put_slice(&mut cursor, f.token());
      Ok(needed)
    }
    Frame::Stream(_) => Ok(needed),
    Frame::MaxData(f) => {
      put_u8(&mut cursor, 0x10);
      put_varint(&mut cursor, f.max_data());
      Ok(needed)
    }
    Frame::MaxStreamData(f) => {
      put_u8(&mut cursor, 0x11);
      put_varint(&mut cursor, f.stream_id());
      put_varint(&mut cursor, f.max_stream_data());
      Ok(needed)
    }
    Frame::MaxStreams(f) => {
      let ty = match f.dir() {
        StreamDir::Bidi => 0x13,
        StreamDir::Uni => 0x12,
      };
      put_u8(&mut cursor, ty);
      put_varint(&mut cursor, f.max_streams());
      Ok(needed)
    }
    Frame::DataBlocked(f) => {
      put_u8(&mut cursor, 0x14);
      put_varint(&mut cursor, f.max_data());
      Ok(needed)
    }
    Frame::StreamDataBlocked(f) => {
      put_u8(&mut cursor, 0x15);
      put_varint(&mut cursor, f.stream_id());
      put_varint(&mut cursor, f.max_stream_data());
      Ok(needed)
    }
    Frame::StreamsBlocked(f) => {
      let ty = match f.dir() {
        StreamDir::Bidi => 0x16,
        StreamDir::Uni => 0x17,
      };
      put_u8(&mut cursor, ty);
      put_varint(&mut cursor, f.max_streams());
      Ok(needed)
    }
    Frame::NewConnectionId(f) => {
      let cid_len = u8::try_from(f.cid().len())
        .map_err(|_| FrameError::InvalidConnectionIdLen(f.cid().len()))?;
      put_u8(&mut cursor, 0x18);
      put_varint(&mut cursor, f.sequence_number());
      put_varint(&mut cursor, f.retire_prior_to());
      put_u8(&mut cursor, cid_len);
      put_slice(&mut cursor, f.cid().as_bytes());
      put_slice(&mut cursor, f.stateless_reset_token());
      Ok(needed)
    }
    Frame::RetireConnectionId(f) => {
      put_u8(&mut cursor, 0x19);
      put_varint(&mut cursor, f.sequence_number());
      Ok(needed)
    }
    Frame::PathChallenge(f) => {
      put_u8(&mut cursor, 0x1a);
      put_slice(&mut cursor, f.data());
      Ok(needed)
    }
    Frame::PathResponse(f) => {
      put_u8(&mut cursor, 0x1b);
      put_slice(&mut cursor, f.data());
      Ok(needed)
    }
    Frame::ConnectionClose(f) => {
      let ty = if f.is_application() { 0x1d } else { 0x1c };
      let reason_len =
        u64::try_from(f.reason().len()).map_err(|_| FrameError::Varint(VarintError::TooLarge))?;
      put_u8(&mut cursor, ty);
      put_varint(&mut cursor, f.error_code());
      if let Some(ft) = f.frame_type() {
        put_varint(&mut cursor, ft);
      }
      put_varint(&mut cursor, reason_len);
      put_slice(&mut cursor, f.reason());
      Ok(needed)
    }
    Frame::HandshakeDone => {
      put_u8(&mut cursor, 0x1e);
      Ok(needed)
    }
    Frame::Datagram(f) => {
      let ty = if f.has_length() { 0x31 } else { 0x30 };
      put_u8(&mut cursor, ty);
      if f.has_length() {
        let data_len =
          u64::try_from(f.data().len()).map_err(|_| FrameError::Varint(VarintError::TooLarge))?;
        put_varint(&mut cursor, data_len);
      }
      put_slice(&mut cursor, f.data());
      Ok(needed)
    }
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
