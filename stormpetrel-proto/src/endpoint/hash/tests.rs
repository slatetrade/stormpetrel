use core::hash::Hasher;
use std::{collections::hash_map::DefaultHasher, vec::Vec};

use super::sip;

struct Rng(u64);

impl Rng {
  const fn new(seed: u64) -> Self {
    Self(seed)
  }

  fn next_u64(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
  }

  fn fill(&mut self, buf: &mut [u8]) {
    for chunk in buf.chunks_mut(8) {
      let bytes = self.next_u64().to_le_bytes();
      for (dst, &src) in chunk.iter_mut().zip(bytes.iter()) {
        *dst = src;
      }
    }
  }
}

fn split_into_parts<'a>(rng: &mut Rng, msg: &'a [u8]) -> Vec<&'a [u8]> {
  let n_parts = (rng.next_u64() as usize % 6) + 1;
  let mut cuts = Vec::with_capacity(n_parts + 1);
  cuts.push(0);
  for _ in 1..n_parts {
    let cut = if msg.is_empty() {
      0
    } else {
      rng.next_u64() as usize % (msg.len() + 1)
    };
    cuts.push(cut);
  }
  cuts.push(msg.len());
  cuts.sort_unstable();
  cuts.windows(2).map(|w| &msg[w[0]..w[1]]).collect()
}

#[test]
fn sip_2_4_reference_vector() {
  let key: [u8; 16] = core::array::from_fn(|i| i as u8);
  let msg: [u8; 15] = core::array::from_fn(|i| i as u8);
  let expected = 0xa129_ca61_49be_45e5;
  assert_eq!(sip::<2, 4>(&key, &[&msg]), expected);
  assert_eq!(
    sip::<2, 4>(
      &key,
      &[&msg[..0], &msg[..3], &msg[3..8], &msg[8..9], &msg[9..]]
    ),
    expected
  );

  let empty_1_3 = DefaultHasher::new().finish();
  assert_eq!(sip::<1, 3>(&[0u8; 16], &[]), empty_1_3);
  assert_eq!(sip::<1, 3>(&[0u8; 16], &[&[]]), empty_1_3);
  assert_eq!(sip::<1, 3>(&[0u8; 16], &[&[], &[], &[]]), empty_1_3);
}

#[test]
fn sip_1_3_matches_std_default_hasher_10000_texts() {
  let mut rng = Rng::new(0x1313_1313_abcd_ef01);
  let key = [0u8; 16];
  let mut buf = Vec::new();

  let count = if cfg!(miri) { 200usize } else { 10_000 };
  for i in 0..count {
    let len = if i < 64 {
      i
    } else if i % 100 == 0 {
      250 + (rng.next_u64() as usize % 32)
    } else {
      rng.next_u64() as usize % 65
    };
    buf.resize(len, 0);
    rng.fill(&mut buf);

    let mut std_h = DefaultHasher::new();
    std_h.write(&buf);
    let expected = std_h.finish();

    assert_eq!(
      sip::<1, 3>(&key, &[&buf]),
      expected,
      "single-part mismatch at i={i}, len={len}"
    );
    let parts = split_into_parts(&mut rng, &buf);
    assert_eq!(
      sip::<1, 3>(&key, &parts),
      expected,
      "multi-part mismatch at i={i}, len={len}"
    );
  }
}

#[test]
#[allow(deprecated)]
fn sip_2_4_matches_core_sip_hasher_10000_texts() {
  let mut rng = Rng::new(0x2424_2424_9876_5432);
  let mut buf = Vec::new();

  let count = if cfg!(miri) { 200usize } else { 10_000 };
  for i in 0..count {
    let mut key = [0u8; 16];
    rng.fill(&mut key);
    let k0 = u64::from_le_bytes(key[..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(key[8..].try_into().unwrap());

    let len = if i < 64 {
      i
    } else if i % 100 == 0 {
      250 + (rng.next_u64() as usize % 32)
    } else {
      rng.next_u64() as usize % 65
    };
    buf.resize(len, 0);
    rng.fill(&mut buf);

    let mut ref_h = core::hash::SipHasher::new_with_keys(k0, k1);
    ref_h.write(&buf);
    let expected = ref_h.finish();

    assert_eq!(
      sip::<2, 4>(&key, &[&buf]),
      expected,
      "single-part mismatch at i={i}, len={len}"
    );
    let parts = split_into_parts(&mut rng, &buf);
    assert_eq!(
      sip::<2, 4>(&key, &parts),
      expected,
      "multi-part mismatch at i={i}, len={len}"
    );
  }
}
