//! QUIC frame decoder and packet payload iterator.

use crate::{
  cid::{ConnectionId, MAX_CID_LEN},
  error::TruncatedDetail,
  frame::{
    AckFrame, ConnectionCloseFrame, CryptoFrame, DataBlockedFrame, DatagramFrame, EcnCounts, Frame,
    FrameError, MAX_STREAMS_LIMIT, MaxDataFrame, MaxStreamDataFrame, MaxStreamsFrame,
    NewConnectionIdFrame, NewTokenFrame, PathChallengeFrame, PathResponseFrame, ResetStreamFrame,
    RetireConnectionIdFrame, StopSendingFrame, StreamDataBlockedFrame, StreamDir, StreamFrame,
    StreamsBlockedFrame,
  },
  varint,
};

/// Returns an iterator over the frames of a decrypted QUIC packet payload
/// (RFC 9000 §12.4).
///
/// Rejects an empty payload immediately with [`FrameError::EmptyPayload`]
/// (`PROTOCOL_VIOLATION`). Consecutive `PADDING` bytes (`0x00`) are merged
/// into a single [`Frame::Padding`] item.
#[inline]
pub fn decode_payload(payload: &[u8]) -> Result<FrameIter<'_>, FrameError> {
  if payload.is_empty() {
    return Err(FrameError::EmptyPayload);
  }
  Ok(FrameIter { remaining: payload })
}

/// Borrowing iterator over the frames in a QUIC packet payload.
#[derive(Debug, Copy, Clone)]
pub struct FrameIter<'a> {
  remaining: &'a [u8],
}

impl<'a> FrameIter<'a> {
  /// Returns the unconsumed trailing payload bytes.
  #[inline]
  pub const fn remaining(&self) -> &'a [u8] {
    self.remaining
  }
}

impl<'a> Iterator for FrameIter<'a> {
  type Item = Result<Frame<'a>, FrameError>;

  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    if self.remaining.is_empty() {
      return None;
    }
    match decode_frame(self.remaining) {
      Ok((consumed, frame)) => {
        self.remaining = self.remaining.get(consumed..).unwrap_or(&[]);
        Some(Ok(frame))
      }
      Err(err) => {
        self.remaining = &[];
        Some(Err(err))
      }
    }
  }
}

impl core::iter::FusedIterator for FrameIter<'_> {}

/// Decodes one QUIC frame from the front of `input`, returning `(consumed, frame)`.
///
/// If `input` starts with `0x00`, merges the entire leading run of `0x00`
/// octets into one [`Frame::Padding`] item. Enforces shortest-form encoding on
/// the Frame Type varint (RFC 9000 §12.4) and every frame-local RFC 9000 §19 /
/// RFC 9221 §4 validation rule.
pub fn decode_frame(input: &[u8]) -> Result<(usize, Frame<'_>), FrameError> {
  let (&first, rest) = input.split_first().ok_or(TruncatedDetail::new(1))?;
  // Fast path for PADDING (0x00): merge consecutive 0x00 bytes into one frame.
  // A non-minimal encoding of 0x00 (e.g. 0x40 0x00) has first != 0x00 and
  // falls through to the minimal-varint check below.
  if first == 0x00 {
    let mut run = 0usize;
    for &b in input {
      if b != 0x00 {
        break;
      }
      run = run.saturating_add(1);
    }
    return Ok((run, Frame::Padding(run)));
  }

  let (mut cur, frame_type) = if first < 0x40 {
    (rest, u64::from(first))
  } else {
    let mut c = input;
    let ft = take_varint_multi(&mut c, first)?;
    let type_width = input.len().saturating_sub(c.len());
    if type_width != varint::len_of(ft) {
      return Err(FrameError::NonMinimalFrameType(ft));
    }
    (c, ft)
  };

  let frame = match frame_type {
    // PING (0x01)
    0x01 => Frame::Ping,
    // ACK (0x02..=0x03)
    0x02 | 0x03 => return decode_ack(input.len(), cur, frame_type == 0x03),
    // RESET_STREAM (0x04)
    0x04 => {
      let stream_id = take_varint_cur(&mut cur)?;
      let error_code = take_varint_cur(&mut cur)?;
      let final_size = take_varint_cur(&mut cur)?;
      Frame::ResetStream(ResetStreamFrame {
        stream_id,
        error_code,
        final_size,
      })
    }
    // STOP_SENDING (0x05)
    0x05 => {
      let stream_id = take_varint_cur(&mut cur)?;
      let error_code = take_varint_cur(&mut cur)?;
      Frame::StopSending(StopSendingFrame {
        stream_id,
        error_code,
      })
    }
    // CRYPTO (0x06)
    0x06 => {
      let offset = take_varint_cur(&mut cur)?;
      let len_u64 = take_varint_cur(&mut cur)?;
      let end_offset = offset
        .checked_add(len_u64)
        .ok_or(FrameError::OffsetOverflow)?;
      if end_offset > varint::MAX {
        return Err(FrameError::OffsetOverflow);
      }
      let data = take_varint_bytes_cur(&mut cur, len_u64)?;
      Frame::Crypto(CryptoFrame { offset, data })
    }
    // NEW_TOKEN (0x07)
    0x07 => {
      let len_u64 = take_varint_cur(&mut cur)?;
      if len_u64 == 0 {
        return Err(FrameError::EmptyToken);
      }
      let token = take_varint_bytes_cur(&mut cur, len_u64)?;
      Frame::NewToken(NewTokenFrame { token })
    }
    // STREAM (0x08..=0x0f)
    0x08..=0x0f => {
      let has_offset = (frame_type & 0x04) != 0;
      let has_length = (frame_type & 0x02) != 0;
      let fin = (frame_type & 0x01) != 0;
      let stream_id = take_varint_cur(&mut cur)?;
      let offset = if has_offset {
        take_varint_cur(&mut cur)?
      } else {
        0
      };
      let data = if has_length {
        let len_u64 = take_varint_cur(&mut cur)?;
        let end_offset = offset
          .checked_add(len_u64)
          .ok_or(FrameError::OffsetOverflow)?;
        if end_offset > varint::MAX {
          return Err(FrameError::OffsetOverflow);
        }
        take_varint_bytes_cur(&mut cur, len_u64)?
      } else {
        let data = cur;
        cur = &[];
        let len_u64 = u64::try_from(data.len()).map_err(|_| FrameError::OffsetOverflow)?;
        let end_offset = offset
          .checked_add(len_u64)
          .ok_or(FrameError::OffsetOverflow)?;
        if end_offset > varint::MAX {
          return Err(FrameError::OffsetOverflow);
        }
        data
      };
      Frame::Stream(StreamFrame {
        stream_id,
        offset,
        fin,
        has_length,
        data,
      })
    }
    // MAX_DATA (0x10)
    0x10 => {
      let max_data = take_varint_cur(&mut cur)?;
      Frame::MaxData(MaxDataFrame { max_data })
    }
    // MAX_STREAM_DATA (0x11)
    0x11 => {
      let stream_id = take_varint_cur(&mut cur)?;
      let max_stream_data = take_varint_cur(&mut cur)?;
      Frame::MaxStreamData(MaxStreamDataFrame {
        stream_id,
        max_stream_data,
      })
    }
    // MAX_STREAMS (0x12..=0x13)
    0x12 | 0x13 => {
      let dir = if frame_type == 0x12 {
        StreamDir::Bidi
      } else {
        StreamDir::Uni
      };
      let max_streams = take_varint_cur(&mut cur)?;
      if max_streams > MAX_STREAMS_LIMIT {
        return Err(FrameError::MaxStreamsExceeded(max_streams));
      }
      Frame::MaxStreams(MaxStreamsFrame { dir, max_streams })
    }
    // DATA_BLOCKED (0x14)
    0x14 => {
      let max_data = take_varint_cur(&mut cur)?;
      Frame::DataBlocked(DataBlockedFrame { max_data })
    }
    // STREAM_DATA_BLOCKED (0x15)
    0x15 => {
      let stream_id = take_varint_cur(&mut cur)?;
      let max_stream_data = take_varint_cur(&mut cur)?;
      Frame::StreamDataBlocked(StreamDataBlockedFrame {
        stream_id,
        max_stream_data,
      })
    }
    // STREAMS_BLOCKED (0x16..=0x17)
    0x16 | 0x17 => {
      let dir = if frame_type == 0x16 {
        StreamDir::Bidi
      } else {
        StreamDir::Uni
      };
      let max_streams = take_varint_cur(&mut cur)?;
      if max_streams > MAX_STREAMS_LIMIT {
        return Err(FrameError::MaxStreamsExceeded(max_streams));
      }
      Frame::StreamsBlocked(StreamsBlockedFrame { dir, max_streams })
    }
    // NEW_CONNECTION_ID (0x18)
    0x18 => {
      let sequence_number = take_varint_cur(&mut cur)?;
      let retire_prior_to = take_varint_cur(&mut cur)?;
      if retire_prior_to > sequence_number {
        return Err(FrameError::InvalidRetirePriorTo);
      }
      let (&len_byte, rest) = cur.split_first().ok_or(TruncatedDetail::new(1))?;
      cur = rest;
      let cid_len = usize::from(len_byte);
      if cid_len == 0 || cid_len > MAX_CID_LEN {
        return Err(FrameError::InvalidConnectionIdLen(cid_len));
      }
      let cid_bytes = take_slice_cur(&mut cur, cid_len)?;
      let cid = ConnectionId::from_slice(cid_bytes)
        .map_err(|_| FrameError::InvalidConnectionIdLen(cid_len))?;
      let (&stateless_reset_token, rest) = cur.split_first_chunk::<16>().ok_or_else(|| {
        FrameError::Truncated(TruncatedDetail::new(16usize.saturating_sub(cur.len())))
      })?;
      cur = rest;
      Frame::NewConnectionId(NewConnectionIdFrame {
        sequence_number,
        retire_prior_to,
        cid,
        stateless_reset_token,
      })
    }
    // RETIRE_CONNECTION_ID (0x19)
    0x19 => {
      let sequence_number = take_varint_cur(&mut cur)?;
      Frame::RetireConnectionId(RetireConnectionIdFrame { sequence_number })
    }
    // PATH_CHALLENGE (0x1a)
    0x1a => {
      let (&data, rest) = cur.split_first_chunk::<8>().ok_or_else(|| {
        FrameError::Truncated(TruncatedDetail::new(8usize.saturating_sub(cur.len())))
      })?;
      cur = rest;
      Frame::PathChallenge(PathChallengeFrame { data })
    }
    // PATH_RESPONSE (0x1b)
    0x1b => {
      let (&data, rest) = cur.split_first_chunk::<8>().ok_or_else(|| {
        FrameError::Truncated(TruncatedDetail::new(8usize.saturating_sub(cur.len())))
      })?;
      cur = rest;
      Frame::PathResponse(PathResponseFrame { data })
    }
    // CONNECTION_CLOSE (0x1c transport, 0x1d application)
    0x1c | 0x1d => {
      let is_application = frame_type == 0x1d;
      let error_code = take_varint_cur(&mut cur)?;
      let offending_frame_type = if is_application {
        None
      } else {
        Some(take_varint_cur(&mut cur)?)
      };
      let reason_len = take_varint_cur(&mut cur)?;
      let reason = take_varint_bytes_cur(&mut cur, reason_len)?;
      Frame::ConnectionClose(ConnectionCloseFrame {
        is_application,
        error_code,
        frame_type: offending_frame_type,
        reason,
      })
    }
    // HANDSHAKE_DONE (0x1e)
    0x1e => Frame::HandshakeDone,
    // DATAGRAM (0x30 without length, 0x31 with length; RFC 9221 §4)
    0x30 => {
      let data = cur;
      cur = &[];
      Frame::Datagram(DatagramFrame {
        has_length: false,
        data,
      })
    }
    0x31 => {
      let len_u64 = take_varint_cur(&mut cur)?;
      let data = take_varint_bytes_cur(&mut cur, len_u64)?;
      Frame::Datagram(DatagramFrame {
        has_length: true,
        data,
      })
    }
    _ => return Err(FrameError::UnknownFrameType(frame_type)),
  };
  Ok((input.len().saturating_sub(cur.len()), frame))
}

fn decode_ack<'a>(
  input_len: usize,
  mut cur: &'a [u8],
  has_ecn: bool,
) -> Result<(usize, Frame<'a>), FrameError> {
  let largest_acked = take_varint_cur(&mut cur)?;
  let ack_delay = take_varint_cur(&mut cur)?;
  let ack_range_count_u64 = take_varint_cur(&mut cur)?;
  let first_ack_range = take_varint_cur(&mut cur)?;

  let mut prev_smallest = largest_acked
    .checked_sub(first_ack_range)
    .ok_or(FrameError::InvalidAckRange)?;

  // Each additional range encodes at least two 1-byte varints (gap + range length).
  // `ack_range_count_u64` is a QUIC varint (< 2^62), so `2 * count` fits in `u64`,
  // and `count > remaining / 2` guarantees `2 * count - remaining >= 1`.
  let remaining = cur.len();
  let max_possible = remaining >> 1;
  if ack_range_count_u64 > (max_possible as u64) {
    let needed_bytes = ack_range_count_u64
      .saturating_mul(2)
      .saturating_sub(remaining as u64);
    let needed = usize::try_from(needed_bytes).unwrap_or(usize::MAX);
    return Err(FrameError::Truncated(TruncatedDetail::new(needed)));
  }
  let additional_ranges =
    usize::try_from(ack_range_count_u64).map_err(|_| TruncatedDetail::new(1))?;

  let ranges_slice = cur;
  for _ in 0..additional_ranges {
    let (gap, range_len) = if let [g, l, rest @ ..] = cur
      && (*g | *l) < 0x40
    {
      cur = rest;
      (u64::from(*g), u64::from(*l))
    } else {
      let g = take_varint_cur(&mut cur)?;
      let l = take_varint_cur(&mut cur)?;
      (g, l)
    };
    let largest = prev_smallest
      .checked_sub(gap)
      .and_then(|v| v.checked_sub(2))
      .ok_or(FrameError::InvalidAckRange)?;
    let smallest = largest
      .checked_sub(range_len)
      .ok_or(FrameError::InvalidAckRange)?;
    prev_smallest = smallest;
  }
  let ranges_len = ranges_slice.len().saturating_sub(cur.len());
  let raw_ranges = ranges_slice
    .get(..ranges_len)
    .ok_or(TruncatedDetail::new(1))?;

  let ecn = if has_ecn {
    let ect0 = take_varint_cur(&mut cur)?;
    let ect1 = take_varint_cur(&mut cur)?;
    let ecn_ce = take_varint_cur(&mut cur)?;
    Some(EcnCounts { ect0, ect1, ecn_ce })
  } else {
    None
  };

  Ok((
    input_len.saturating_sub(cur.len()),
    Frame::Ack(AckFrame {
      largest_acked,
      ack_delay,
      first_ack_range,
      additional_ranges,
      raw_ranges,
      ecn,
    }),
  ))
}

#[inline]
fn take_varint_cur(cur: &mut &[u8]) -> Result<u64, FrameError> {
  let (&first, rest) = cur.split_first().ok_or(TruncatedDetail::new(1))?;
  if first < 0x40 {
    *cur = rest;
    return Ok(u64::from(first));
  }
  take_varint_multi(cur, first)
}

#[inline]
fn take_varint_multi(cur: &mut &[u8], first: u8) -> Result<u64, FrameError> {
  match first >> 6 {
    1 => {
      let (&[b0, b1], rest) = cur.split_first_chunk::<2>().ok_or_else(|| {
        FrameError::Truncated(TruncatedDetail::new(2usize.saturating_sub(cur.len())))
      })?;
      *cur = rest;
      Ok(u64::from(u16::from_be_bytes([b0 & 0x3f, b1])))
    }
    2 => {
      let (&[b0, b1, b2, b3], rest) = cur.split_first_chunk::<4>().ok_or_else(|| {
        FrameError::Truncated(TruncatedDetail::new(4usize.saturating_sub(cur.len())))
      })?;
      *cur = rest;
      Ok(u64::from(u32::from_be_bytes([b0 & 0x3f, b1, b2, b3])))
    }
    _ => {
      let (&[b0, b1, b2, b3, b4, b5, b6, b7], rest) =
        cur.split_first_chunk::<8>().ok_or_else(|| {
          FrameError::Truncated(TruncatedDetail::new(8usize.saturating_sub(cur.len())))
        })?;
      *cur = rest;
      Ok(u64::from_be_bytes([b0 & 0x3f, b1, b2, b3, b4, b5, b6, b7]))
    }
  }
}

#[inline]
fn take_slice_cur<'a>(cur: &mut &'a [u8], len: usize) -> Result<&'a [u8], FrameError> {
  let Some((head, rest)) = cur.split_at_checked(len) else {
    return Err(FrameError::Truncated(TruncatedDetail::new(
      len.saturating_sub(cur.len()),
    )));
  };
  *cur = rest;
  Ok(head)
}

#[inline]
fn take_varint_bytes_cur<'a>(cur: &mut &'a [u8], len_u64: u64) -> Result<&'a [u8], FrameError> {
  let len = usize::try_from(len_u64).map_err(|_| {
    let remaining = cur.len() as u64;
    let missing = len_u64.saturating_sub(remaining);
    FrameError::Truncated(TruncatedDetail::new(
      usize::try_from(missing).unwrap_or(usize::MAX).max(1),
    ))
  })?;
  take_slice_cur(cur, len)
}
