//! Side-tagged thread-local counting global allocator for `against`.
//!
//! Tracks live memory, peak memory, and post-handshake allocation counts and
//! bytes independently for the client endpoint, the server endpoint, and codec
//! benchmark windows without interference from the simulated network `line`.

use std::{
  alloc::{GlobalAlloc, Layout, System},
  cell::Cell,
  sync::atomic::{AtomicBool, Ordering},
};

/// Whether allocation accounting is active in this process.
///
/// Only `--metrics` enables this flag; `--count` leaves it `false` so
/// [`SideCountingAlloc`] forwards directly to [`System`] after one relaxed load
/// without copying thread-local state.
static ENABLED: AtomicBool = AtomicBool::new(false);

/// Enables allocation and memory accounting for this process.
#[inline]
pub fn enable() {
  ENABLED.store(true, Ordering::Relaxed);
}

#[inline]
fn is_enabled() -> bool {
  ENABLED.load(Ordering::Relaxed)
}

/// Active accounting bucket on the benchmark thread.
#[derive(Copy, Clone, Eq, PartialEq)]
#[repr(u8)]
pub enum Bucket {
  /// Harness / simulated network overhead (excluded from endpoint totals).
  Other = 0,
  /// Client endpoint & connection.
  Client = 1,
  /// Server endpoint & connection.
  Server = 2,
  /// Codec measured loop (used to enforce zero allocations for `stormpetrel`).
  Codec = 3,
}

#[derive(Copy, Clone, Default)]
struct BucketStats {
  live: usize,
  peak: usize,
  total_allocs: u64,
  total_bytes: u64,
  tls_allocs: u64,
  tls_bytes: u64,
  post_hs_allocs: u64,
  post_hs_bytes: u64,
}

#[derive(Copy, Clone)]
struct State {
  active: Bucket,
  post_hs_armed: bool,
  in_tls: bool,
  buckets: [BucketStats; 4],
}

impl State {
  const fn new() -> Self {
    Self {
      active: Bucket::Other,
      post_hs_armed: false,
      in_tls: false,
      buckets: [BucketStats {
        live: 0,
        peak: 0,
        total_allocs: 0,
        total_bytes: 0,
        tls_allocs: 0,
        tls_bytes: 0,
        post_hs_allocs: 0,
        post_hs_bytes: 0,
      }; 4],
    }
  }
}

thread_local! {
  static STATE: Cell<State> = const { Cell::new(State::new()) };
}

pub struct SideCountingAlloc;

// SAFETY: every method forwards directly to `std::alloc::System` with identical
// arguments and updates only thread-local counters via `try_with` when enabled,
// never allocating or re-entering the allocator.
unsafe impl GlobalAlloc for SideCountingAlloc {
  unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
    if is_enabled() {
      record_alloc(layout.size());
    }
    // SAFETY: delegated to `System` with identical preconditions.
    unsafe { System.alloc(layout) }
  }

  unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
    if is_enabled() {
      record_alloc(layout.size());
    }
    // SAFETY: delegated to `System` with identical preconditions.
    unsafe { System.alloc_zeroed(layout) }
  }

  unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
    if is_enabled() {
      record_realloc(layout.size(), new_size);
    }
    // SAFETY: delegated to `System` with identical preconditions.
    unsafe { System.realloc(ptr, layout, new_size) }
  }

  unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
    if is_enabled() {
      record_dealloc(layout.size());
    }
    // SAFETY: delegated to `System` with identical preconditions.
    unsafe { System.dealloc(ptr, layout) }
  }
}

#[inline]
fn record_alloc(bytes: usize) {
  let _ = STATE.try_with(|cell| {
    let mut s = cell.get();
    let idx = s.active as usize;
    let b = &mut s.buckets[idx];
    b.live = b.live.saturating_add(bytes);
    if b.live > b.peak {
      b.peak = b.live;
    }
    if idx != Bucket::Other as usize {
      b.total_allocs = b.total_allocs.saturating_add(1);
      b.total_bytes = b.total_bytes.saturating_add(bytes as u64);
      if s.in_tls {
        b.tls_allocs = b.tls_allocs.saturating_add(1);
        b.tls_bytes = b.tls_bytes.saturating_add(bytes as u64);
      }
      if s.post_hs_armed {
        b.post_hs_allocs = b.post_hs_allocs.saturating_add(1);
        b.post_hs_bytes = b.post_hs_bytes.saturating_add(bytes as u64);
      }
    }
    cell.set(s);
  });
}

#[inline]
fn record_realloc(old_size: usize, new_size: usize) {
  let _ = STATE.try_with(|cell| {
    let mut s = cell.get();
    let idx = s.active as usize;
    let b = &mut s.buckets[idx];
    if new_size >= old_size {
      let delta = new_size - old_size;
      b.live = b.live.saturating_add(delta);
      if b.live > b.peak {
        b.peak = b.live;
      }
      if idx != Bucket::Other as usize {
        b.total_allocs = b.total_allocs.saturating_add(1);
        b.total_bytes = b.total_bytes.saturating_add(new_size as u64);
        if s.in_tls {
          b.tls_allocs = b.tls_allocs.saturating_add(1);
          b.tls_bytes = b.tls_bytes.saturating_add(new_size as u64);
        }
        if s.post_hs_armed {
          b.post_hs_allocs = b.post_hs_allocs.saturating_add(1);
          b.post_hs_bytes = b.post_hs_bytes.saturating_add(new_size as u64);
        }
      }
    } else {
      b.live = b.live.saturating_sub(old_size - new_size);
    }
    cell.set(s);
  });
}

#[inline]
fn record_dealloc(bytes: usize) {
  let _ = STATE.try_with(|cell| {
    let mut s = cell.get();
    let idx = s.active as usize;
    let b = &mut s.buckets[idx];
    b.live = b.live.saturating_sub(bytes);
    cell.set(s);
  });
}

#[global_allocator]
static ALLOC: SideCountingAlloc = SideCountingAlloc;

/// Snapshot of one side's allocation and memory counters.
#[derive(Copy, Clone, Debug, Default)]
pub struct Snapshot {
  pub live: usize,
  pub peak: usize,
  pub total_allocs: u64,
  pub total_bytes: u64,
  pub tls_allocs: u64,
  pub tls_bytes: u64,
  pub post_hs_allocs: u64,
  pub post_hs_bytes: u64,
}

/// Resets all buckets and disarms post-handshake counting.
pub fn reset() {
  if !is_enabled() {
    return;
  }
  STATE.with(|cell| cell.set(State::new()));
}

/// Arms post-handshake allocation counting (keeps current live & peak intact).
pub fn arm_post_handshake() {
  if !is_enabled() {
    return;
  }
  STATE.with(|cell| {
    let mut s = cell.get();
    s.post_hs_armed = true;
    for b in &mut s.buckets {
      b.post_hs_allocs = 0;
      b.post_hs_bytes = 0;
    }
    cell.set(s);
  });
}

/// Disarms post-handshake allocation counting.
pub fn disarm_post_handshake() {
  if !is_enabled() {
    return;
  }
  STATE.with(|cell| {
    let mut s = cell.get();
    s.post_hs_armed = false;
    cell.set(s);
  });
}

/// Runs `f` while attributing allocations to `bucket`, restoring the prior
/// bucket even on unwind.
#[inline]
pub fn in_bucket<R>(bucket: Bucket, f: impl FnOnce() -> R) -> R {
  struct Guard(Option<Bucket>);
  impl Drop for Guard {
    #[inline]
    fn drop(&mut self) {
      if let Some(prev) = self.0 {
        STATE.with(|cell| {
          let mut s = cell.get();
          s.active = prev;
          cell.set(s);
        });
      }
    }
  }
  let prev = if is_enabled() {
    Some(STATE.with(|cell| {
      let mut s = cell.get();
      let prev = s.active;
      s.active = bucket;
      cell.set(s);
      prev
    }))
  } else {
    None
  };
  let _guard = Guard(prev);
  f()
}

/// Marks allocations made inside `f` as originating from TLS/cryptography
/// while keeping live/peak accounting on the active side bucket.
#[inline]
pub fn in_tls_scope<R>(f: impl FnOnce() -> R) -> R {
  struct Guard(Option<bool>);
  impl Drop for Guard {
    #[inline]
    fn drop(&mut self) {
      if let Some(prev) = self.0 {
        STATE.with(|cell| {
          let mut s = cell.get();
          s.in_tls = prev;
          cell.set(s);
        });
      }
    }
  }
  let prev = if is_enabled() {
    Some(STATE.with(|cell| {
      let mut s = cell.get();
      let prev = s.in_tls;
      s.in_tls = true;
      cell.set(s);
      prev
    }))
  } else {
    None
  };
  let _guard = Guard(prev);
  f()
}

/// Reads the current snapshot for `bucket`.
pub fn snapshot(bucket: Bucket) -> Snapshot {
  if !is_enabled() {
    return Snapshot::default();
  }
  STATE.with(|cell| {
    let b = cell.get().buckets[bucket as usize];
    Snapshot {
      live: b.live,
      peak: b.peak,
      total_allocs: b.total_allocs,
      total_bytes: b.total_bytes,
      tls_allocs: b.tls_allocs,
      tls_bytes: b.tls_bytes,
      post_hs_allocs: b.post_hs_allocs,
      post_hs_bytes: b.post_hs_bytes,
    }
  })
}
