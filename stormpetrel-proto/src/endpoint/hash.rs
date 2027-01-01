//! Keyed SipHash-c-d for endpoint lookup tables and token deduplication.

#[inline(always)]
fn sip_round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
  *v0 = v0.wrapping_add(*v1);
  *v1 = v1.rotate_left(13);
  *v1 ^= *v0;
  *v0 = v0.rotate_left(32);
  *v2 = v2.wrapping_add(*v3);
  *v3 = v3.rotate_left(16);
  *v3 ^= *v2;
  *v0 = v0.wrapping_add(*v3);
  *v3 = v3.rotate_left(21);
  *v3 ^= *v0;
  *v2 = v2.wrapping_add(*v1);
  *v1 = v1.rotate_left(17);
  *v1 ^= *v2;
  *v2 = v2.rotate_left(32);
}

#[inline(always)]
fn compress<const C: usize>(m: u64, v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
  *v3 ^= m;
  for _ in 0..C {
    sip_round(v0, v1, v2, v3);
  }
  *v0 ^= m;
}

/// Computes SipHash-`C`-`D` with `key` over all byte slices in `parts`
/// concatenated as one message.
pub(crate) fn sip<const C: usize, const D: usize>(key: &[u8; 16], parts: &[&[u8]]) -> u64 {
  let [
    a0,
    a1,
    a2,
    a3,
    a4,
    a5,
    a6,
    a7,
    b0,
    b1,
    b2,
    b3,
    b4,
    b5,
    b6,
    b7,
  ] = *key;
  let k0 = u64::from_le_bytes([a0, a1, a2, a3, a4, a5, a6, a7]);
  let k1 = u64::from_le_bytes([b0, b1, b2, b3, b4, b5, b6, b7]);

  let mut v0 = k0 ^ 0x736f_6d65_7073_6575;
  let mut v1 = k1 ^ 0x646f_7261_6e64_6f6d;
  let mut v2 = k0 ^ 0x6c79_6765_6e65_7261;
  let mut v3 = k1 ^ 0x7465_6462_7974_6573;

  let mut tail = [0u8; 8];
  let mut tail_len: usize = 0;
  let mut total_low: u8 = 0;

  for &part in parts {
    total_low = total_low.wrapping_add((part.len() & 0xff) as u8);
    let mut rem = part;

    if tail_len > 0 {
      let need = 8usize.saturating_sub(tail_len);
      if let Some((head, rest)) = rem.split_at_checked(need) {
        if let Some(dst) = tail.get_mut(tail_len..8) {
          dst.copy_from_slice(head);
        }
        compress::<C>(u64::from_le_bytes(tail), &mut v0, &mut v1, &mut v2, &mut v3);
        tail = [0u8; 8];
        tail_len = 0;
        rem = rest;
      } else {
        let end = tail_len.saturating_add(rem.len());
        if let Some(dst) = tail.get_mut(tail_len..end) {
          dst.copy_from_slice(rem);
        }
        tail_len = end;
        continue;
      }
    }

    while let Some((chunk, rest)) = rem.split_first_chunk::<8>() {
      compress::<C>(
        u64::from_le_bytes(*chunk),
        &mut v0,
        &mut v1,
        &mut v2,
        &mut v3,
      );
      rem = rest;
    }

    if !rem.is_empty() {
      if let Some(dst) = tail.get_mut(..rem.len()) {
        dst.copy_from_slice(rem);
      }
      tail_len = rem.len();
    }
  }

  if let Some(last_byte) = tail.last_mut() {
    *last_byte = total_low;
  }
  compress::<C>(u64::from_le_bytes(tail), &mut v0, &mut v1, &mut v2, &mut v3);

  v2 ^= 0xff;
  for _ in 0..D {
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
  }

  v0 ^ v1 ^ v2 ^ v3
}

#[cfg(test)]
mod tests;
