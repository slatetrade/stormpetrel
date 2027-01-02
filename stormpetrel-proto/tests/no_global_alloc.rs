//! Zero-global-allocation gate: runs Q2 recovery and received-packet tracking
//! over a bump arena backed by a static byte array, and the keys, which know no
//! allocator, while a counting global allocator observes every global
//! allocation on the test thread and asserts that the count is 0.

#[cfg(any(feature = "alloc", feature = "std"))]
mod gate {
  use core::{
    cell::{Cell, UnsafeCell},
    ptr::{self, NonNull},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
  };
  use std::{
    alloc::{AllocError, Allocator, GlobalAlloc, Layout, System},
    sync::Mutex,
  };

  struct CountingGlobal;

  static COUNTING_ENABLED: AtomicBool = AtomicBool::new(false);
  static GLOBAL_ALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
  static GLOBAL_LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);

  std::thread_local! {
    static COUNTING_THIS_THREAD: Cell<bool> = const { Cell::new(false) };
    static TRACK_LIVE_THIS_THREAD: Cell<bool> = const { Cell::new(false) };
    static THREAD_LIVE_BYTES: Cell<isize> = const { Cell::new(0) };
  }

  #[inline]
  fn is_counting_here() -> bool {
    COUNTING_ENABLED.load(Ordering::Acquire)
      && COUNTING_THIS_THREAD.try_with(Cell::get).unwrap_or(false)
  }

  #[inline]
  fn record_alloc(size: usize) {
    if is_counting_here() {
      GLOBAL_ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
      GLOBAL_LIVE_BYTES.fetch_add(size, Ordering::Relaxed);
    }
  }

  #[inline]
  fn record_dealloc(size: usize) {
    if is_counting_here() {
      GLOBAL_LIVE_BYTES.fetch_sub(size, Ordering::Relaxed);
    }
  }

  #[inline]
  fn record_realloc(old_size: usize, new_size: usize) {
    if is_counting_here() {
      GLOBAL_ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
      if new_size >= old_size {
        GLOBAL_LIVE_BYTES.fetch_add(new_size - old_size, Ordering::Relaxed);
      } else {
        GLOBAL_LIVE_BYTES.fetch_sub(old_size - new_size, Ordering::Relaxed);
      }
    }
  }

  #[inline]
  fn record_live_delta(delta: isize) {
    if TRACK_LIVE_THIS_THREAD.try_with(Cell::get).unwrap_or(false) {
      let _ = THREAD_LIVE_BYTES.try_with(|c| c.set(c.get().saturating_add(delta)));
    }
  }

  // SAFETY: forwards every allocation call directly to `std::alloc::System`,
  // recording only atomic counters when enabled on the test thread.
  unsafe impl GlobalAlloc for CountingGlobal {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
      record_alloc(layout.size());
      record_live_delta(layout.size() as isize);
      // SAFETY: delegated to `System` with identical preconditions.
      unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
      record_dealloc(layout.size());
      record_live_delta(-(layout.size() as isize));
      // SAFETY: delegated to `System` with identical preconditions.
      unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
      record_alloc(layout.size());
      record_live_delta(layout.size() as isize);
      // SAFETY: delegated to `System` with identical preconditions.
      unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
      record_realloc(layout.size(), new_size);
      record_live_delta((new_size as isize) - (layout.size() as isize));
      // SAFETY: delegated to `System` with identical preconditions.
      unsafe { System.realloc(ptr, layout, new_size) }
    }
  }

  #[global_allocator]
  static GLOBAL: CountingGlobal = CountingGlobal;

  const ARENA_ALIGN: usize = 16;
  const ARENA_BYTES: usize = 524_288;

  #[repr(align(16))]
  struct StaticStorage(UnsafeCell<[u8; ARENA_BYTES]>);

  // SAFETY: accessed only from the single test function below while holding
  // exclusive control over the static bump cursor.
  unsafe impl Sync for StaticStorage {}

  static STORAGE: StaticStorage = StaticStorage(UnsafeCell::new([0u8; ARENA_BYTES]));
  static STORAGE_LOCK: Mutex<()> = Mutex::new(());

  #[derive(Copy, Clone)]
  struct StaticArena<'a> {
    base: *mut u8,
    cap: usize,
    cursor: &'a Cell<usize>,
    allocs: &'a Cell<usize>,
    attempts: &'a Cell<usize>,
    fail_on: Option<usize>,
    refuse_all: Option<&'a Cell<bool>>,
    max_bytes: Option<&'a Cell<usize>>,
    fail_mod: Option<(usize, usize)>,
  }

  // SAFETY: `StaticArena` returns disjoint, properly aligned slices inside the
  // static `STORAGE` buffer (`UnsafeCell<[u8; ARENA_BYTES]>`), preserving strict
  // provenance from `STORAGE.0.get()`.
  unsafe impl Allocator for StaticArena<'_> {
    fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
      if layout.size() == 0 {
        let ptr = NonNull::new(ptr::without_provenance_mut(layout.align())).ok_or(AllocError)?;
        return Ok(NonNull::slice_from_raw_parts(ptr, 0));
      }
      let attempt = self.attempts.get();
      self.attempts.set(attempt + 1);
      if self.refuse_all.is_some_and(Cell::get)
        || self.max_bytes.is_some_and(|m| layout.size() > m.get())
        || self.fail_on == Some(attempt)
        || self.fail_mod.is_some_and(|(m, r)| attempt % m == r)
      {
        return Err(AllocError);
      }
      let align = layout.align();
      if align > ARENA_ALIGN {
        return Err(AllocError);
      }
      let cur = self.cursor.get();
      let start = cur.checked_next_multiple_of(align).ok_or(AllocError)?;
      let end = start.checked_add(layout.size()).ok_or(AllocError)?;
      if end > self.cap {
        return Err(AllocError);
      }
      self.cursor.set(end);
      self.allocs.set(self.allocs.get() + 1);
      // SAFETY: `start <= end <= self.cap` within `STORAGE`, and `align <= 16`
      // divides the 16-byte alignment of `STORAGE`.
      let ptr = unsafe { self.base.add(start) };
      let nn = NonNull::new(ptr).ok_or(AllocError)?;
      Ok(NonNull::slice_from_raw_parts(nn, layout.size()))
    }

    unsafe fn deallocate(&self, _ptr: NonNull<u8>, _layout: Layout) {
      // Bump arena reclaims memory when reset between runs.
    }

    unsafe fn grow(
      &self,
      ptr: NonNull<u8>,
      old_layout: Layout,
      new_layout: Layout,
    ) -> Result<NonNull<[u8]>, AllocError> {
      let fresh = self.allocate(new_layout)?;
      let copy_len = old_layout.size().min(new_layout.size());
      if copy_len > 0 {
        // SAFETY: `fresh` is newly bumped and disjoint from `ptr`, and both are
        // valid for `copy_len` bytes.
        unsafe {
          ptr::copy_nonoverlapping(ptr.as_ptr(), fresh.as_ptr().cast::<u8>(), copy_len);
        }
      }
      Ok(fresh)
    }
  }

  #[test]
  fn q2_runs_over_static_array_arena_with_zero_global_allocations() {
    let _guard = STORAGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cursor = Cell::new(0usize);
    let allocs = Cell::new(0usize);
    let attempts = Cell::new(0usize);
    let arena = StaticArena {
      base: STORAGE.0.get().cast::<u8>(),
      cap: ARENA_BYTES,
      cursor: &cursor,
      allocs: &allocs,
      attempts: &attempts,
      fail_on: None,
      refuse_all: None,
      max_bytes: None,
      fail_mod: None,
    };

    GLOBAL_ALLOC_CALLS.store(0, Ordering::SeqCst);
    COUNTING_THIS_THREAD.with(|flag| flag.set(true));
    COUNTING_ENABLED.store(true, Ordering::SeqCst);

    let res = stormpetrel_proto::__alloc_gate::exercise_q2_in(arena);
    let keys = stormpetrel_proto::__alloc_gate::exercise_keys();

    COUNTING_ENABLED.store(false, Ordering::SeqCst);
    COUNTING_THIS_THREAD.with(|flag| flag.set(false));
    let global_calls = GLOBAL_ALLOC_CALLS.load(Ordering::SeqCst);

    let bound = res.expect("Q2 static-arena exercise succeeded");
    assert_eq!(keys, Ok(31), "each packet but the first has new keys");
    assert_eq!(
      global_calls, 0,
      "expected 0 global allocator calls when running over static-array arena, saw {global_calls}"
    );
    assert!(
      allocs.get() > 0,
      "arena allocator was never invoked (test would be vacuous)"
    );
    assert!(bound > 0 && cursor.get() <= ARENA_BYTES);

    // Reset arena cursor and verify Q3 streams + CRYPTO + datagrams with 0 global allocs.
    cursor.set(0);
    allocs.set(0);
    GLOBAL_ALLOC_CALLS.store(0, Ordering::SeqCst);
    COUNTING_THIS_THREAD.with(|flag| flag.set(true));
    COUNTING_ENABLED.store(true, Ordering::SeqCst);

    let res_q3 = stormpetrel_proto::__alloc_gate::exercise_q3_in(arena);

    COUNTING_ENABLED.store(false, Ordering::SeqCst);
    COUNTING_THIS_THREAD.with(|flag| flag.set(false));
    let global_calls_q3 = GLOBAL_ALLOC_CALLS.load(Ordering::SeqCst);

    let bound_q3 = res_q3.expect("Q3 static-arena exercise succeeded");
    assert_eq!(
      global_calls_q3, 0,
      "expected 0 global allocator calls in Q3 over static-array arena, saw {global_calls_q3}"
    );
    assert!(
      allocs.get() > 0,
      "arena allocator was never invoked for Q3 (test would be vacuous)"
    );
    assert!(bound_q3 > 0 && cursor.get() <= ARENA_BYTES);

    // Reset arena cursor and verify full 16-octet-item recovery rings fit within
    // `max_memory()` and strictly exceed a 12-octet item estimate.
    cursor.set(0);
    allocs.set(0);
    GLOBAL_ALLOC_CALLS.store(0, Ordering::SeqCst);
    COUNTING_THIS_THREAD.with(|flag| flag.set(true));
    COUNTING_ENABLED.store(true, Ordering::SeqCst);

    let res_16 = stormpetrel_proto::__alloc_gate::exercise_16b_full_rings_in(arena);

    COUNTING_ENABLED.store(false, Ordering::SeqCst);
    COUNTING_THIS_THREAD.with(|flag| flag.set(false));
    let global_calls_16 = GLOBAL_ALLOC_CALLS.load(Ordering::SeqCst);

    let (bound_16, bound_12, max_mem) = res_16.expect("16-octet full-ring exercise succeeded");
    assert_eq!(global_calls_16, 0);
    assert_eq!(allocs.get(), 6);
    assert!(
      cursor.get() <= bound_16,
      "actual {} exceeded 16-octet recovery_memory {}",
      cursor.get(),
      bound_16
    );
    assert!(
      cursor.get() <= max_mem,
      "actual {} exceeded max_memory {}",
      cursor.get(),
      max_mem
    );
    assert!(
      cursor.get() > bound_12,
      "actual {} must exceed 12-octet estimate {}",
      cursor.get(),
      bound_12
    );
  }

  #[test]
  fn probe_returns_false_when_empty_ring_allocator_refuses() {
    let cursor = Cell::new(0usize);
    let allocs = Cell::new(0usize);
    let attempts = Cell::new(0usize);
    let empty_arena = StaticArena {
      base: ptr::without_provenance_mut(ARENA_ALIGN),
      cap: 0,
      cursor: &cursor,
      allocs: &allocs,
      attempts: &attempts,
      fail_on: None,
      refuse_all: None,
      max_bytes: None,
      fail_mod: None,
    };
    assert!(stormpetrel_proto::__alloc_gate::probe_refuses_when_empty_ring_oom(empty_arena));
    assert_eq!(allocs.get(), 0);
  }

  #[test]
  fn recv_make_room_survives_every_kth_allocation_refusal() {
    let _guard = STORAGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cursor = Cell::new(0usize);
    let allocs = Cell::new(0usize);
    let attempts = Cell::new(0usize);
    let base_arena = StaticArena {
      base: STORAGE.0.get().cast::<u8>(),
      cap: ARENA_BYTES,
      cursor: &cursor,
      allocs: &allocs,
      attempts: &attempts,
      fail_on: None,
      refuse_all: None,
      max_bytes: None,
      fail_mod: None,
    };
    stormpetrel_proto::__alloc_gate::exercise_recv_refusal_in(base_arena)
      .expect("baseline run without refusals must pass");
    let total_attempts = attempts.get();
    assert!(
      total_attempts > 10,
      "expected paired-block growths, saw {total_attempts}"
    );

    for k in 0..total_attempts {
      cursor.set(0);
      allocs.set(0);
      attempts.set(0);
      let refusing = StaticArena {
        fail_on: Some(k),
        ..base_arena
      };
      if let Err(err) = stormpetrel_proto::__alloc_gate::exercise_recv_refusal_in(refusing) {
        panic!("refusing allocation k={k} of {total_attempts} failed: {err}");
      }
    }
  }

  #[test]
  fn streams_rest_releases_all_octets_to_zero_on_counting_allocator() {
    let _guard = STORAGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut samples = [usize::MAX; 8];
    GLOBAL_ALLOC_CALLS.store(0, Ordering::SeqCst);
    GLOBAL_LIVE_BYTES.store(0, Ordering::SeqCst);
    COUNTING_THIS_THREAD.with(|flag| flag.set(true));
    COUNTING_ENABLED.store(true, Ordering::SeqCst);

    let res = stormpetrel_proto::__alloc_gate::exercise_streams_rest_lifecycle(|slot| {
      if let Some(dst) = samples.get_mut(slot) {
        *dst = GLOBAL_LIVE_BYTES.load(Ordering::SeqCst);
      }
    });

    COUNTING_ENABLED.store(false, Ordering::SeqCst);
    COUNTING_THIS_THREAD.with(|flag| flag.set(false));

    res.expect("Streams rest lifecycle failed");
    assert_eq!(samples[0], 0, "lazy Streams::new_in must start at 0 octets");
    assert!(
      samples[1] > 0,
      "active Streams must allocate backing memory"
    );
    assert_eq!(
      samples[2], 0,
      "rest() must return all octets when idle (left {} octets)",
      samples[2]
    );
    assert!(
      samples[3] > 0,
      "reused Streams after rest() must allocate cleanly"
    );
    assert_eq!(
      samples[4], 0,
      "second rest() must return all octets to 0 (left {} octets)",
      samples[4]
    );
    assert!(samples[5] > 0, "with_reserved must allocate up front");
    assert_eq!(
      samples[6], samples[5],
      "rest() must keep pre-reserved memory intact"
    );
    assert_eq!(samples[7], 0, "dropping reserved Streams frees all octets");
  }

  #[test]
  fn no_received_behind_the_handshake() {
    let mut after_new = -1isize;
    let mut after_initial = -1isize;
    let mut after_handshake = -1isize;
    let mut after_end_initial = -1isize;
    let mut after_end_handshake = -1isize;
    let mut after_queries = -1isize;

    THREAD_LIVE_BYTES.with(|c| c.set(0));
    TRACK_LIVE_THIS_THREAD.with(|c| c.set(true));

    let res = stormpetrel_proto::__alloc_gate::exercise_no_received_behind_the_handshake(|stage| {
      let live = THREAD_LIVE_BYTES.with(Cell::get);
      match stage {
        "after_new" => after_new = live,
        "after_initial" => after_initial = live,
        "after_handshake" => after_handshake = live,
        "after_end_initial" => after_end_initial = live,
        "after_end_handshake" => after_end_handshake = live,
        "after_queries" => after_queries = live,
        _ => {}
      }
    });

    TRACK_LIVE_THIS_THREAD.with(|c| c.set(false));

    res.expect("no_received_behind_the_handshake lifecycle succeeded");
    assert_eq!(after_new, 0, "new_in must not allocate early Receipts");
    assert!(
      after_initial >= 1_000,
      "first Initial packet must allocate 2-slot early Receipts block, saw {after_initial} B"
    );
    assert_eq!(
      after_handshake, after_initial,
      "Handshake must reuse already-allocated early Receipts block"
    );
    assert_eq!(
      after_end_initial, after_initial,
      "ending Initial keeps early block alive for Handshake"
    );
    assert_eq!(
      after_end_handshake, 0,
      "ending Handshake must release early Receipts block back to 0 live bytes, saw {after_end_handshake} B"
    );
    assert_eq!(
      after_queries, 0,
      "post-handshake queries on discarded spaces must allocate 0 bytes"
    );
  }

  #[test]
  fn connection_handshake_survives_zero_global_alloc_and_every_kth_refusal() {
    let _guard = STORAGE_LOCK.lock().unwrap();
    let cursor = Cell::new(0usize);
    let allocs = Cell::new(0usize);
    let attempts = Cell::new(0usize);
    let base_arena = StaticArena {
      base: STORAGE.0.get().cast::<u8>(),
      cap: ARENA_BYTES,
      cursor: &cursor,
      allocs: &allocs,
      attempts: &attempts,
      fail_on: None,
      refuse_all: None,
      max_bytes: None,
      fail_mod: None,
    };

    GLOBAL_ALLOC_CALLS.store(0, Ordering::SeqCst);
    COUNTING_THIS_THREAD.with(|flag| flag.set(true));
    COUNTING_ENABLED.store(true, Ordering::SeqCst);

    let baseline = stormpetrel_proto::__alloc_gate::exercise_connection_refusal_in(base_arena);

    COUNTING_ENABLED.store(false, Ordering::SeqCst);
    COUNTING_THIS_THREAD.with(|flag| flag.set(false));
    let global_calls = GLOBAL_ALLOC_CALLS.load(Ordering::SeqCst);

    baseline.expect("baseline Connection handshake over static arena must succeed");
    assert_eq!(
      global_calls, 0,
      "expected 0 global allocator calls during Connection handshake, saw {global_calls}"
    );
    let total_attempts = attempts.get();
    assert!(
      total_attempts > 10,
      "expected arena allocations during Connection handshake, saw {total_attempts}"
    );

    let limit = if cfg!(miri) {
      total_attempts.min(8)
    } else {
      total_attempts
    };
    for k in 0..limit {
      cursor.set(0);
      allocs.set(0);
      attempts.set(0);
      let refusing = StaticArena {
        fail_on: Some(k),
        ..base_arena
      };
      if let Err(err) = stormpetrel_proto::__alloc_gate::exercise_connection_refusal_in(refusing) {
        panic!("Connection refusal at allocation k={k} of {total_attempts} failed: {err}");
      }
    }
  }

  #[test]
  fn a_limit_is_told_without_any_memory() {
    let _guard = STORAGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cursor = Cell::new(0usize);
    let allocs = Cell::new(0usize);
    let attempts = Cell::new(0usize);
    let refuse_all = Cell::new(false);
    let arena = StaticArena {
      base: STORAGE.0.get().cast::<u8>(),
      cap: ARENA_BYTES,
      cursor: &cursor,
      allocs: &allocs,
      attempts: &attempts,
      fail_on: None,
      refuse_all: Some(&refuse_all),
      max_bytes: None,
      fail_mod: None,
    };
    stormpetrel_proto::__alloc_gate::exercise_limit_told_without_memory(arena, || {
      refuse_all.set(true);
    })
    .expect("MAX_STREAMS(2) must be told without any memory after rest()");
  }

  #[test]
  fn a_lost_limit_comes_again_beside_a_blocked_open() {
    let _guard = STORAGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cursor = Cell::new(0usize);
    let allocs = Cell::new(0usize);
    let attempts = Cell::new(0usize);
    let refuse_all = Cell::new(false);
    let max_bytes = Cell::new(usize::MAX);
    let arena = StaticArena {
      base: STORAGE.0.get().cast::<u8>(),
      cap: ARENA_BYTES,
      cursor: &cursor,
      allocs: &allocs,
      attempts: &attempts,
      fail_on: None,
      refuse_all: Some(&refuse_all),
      max_bytes: Some(&max_bytes),
      fail_mod: None,
    };
    stormpetrel_proto::__alloc_gate::exercise_lost_limit_beside_blocked_open(
      arena,
      |v| refuse_all.set(v),
      |m| max_bytes.set(m),
    )
    .expect("lost MAX_STREAMS(2) and STREAMS_BLOCKED(0) must both be written");
    assert!(stormpetrel_proto::__alloc_gate::stream_item_size() <= 12);
  }

  #[test]
  fn rest_gives_the_ring_back_while_a_limit_is_in_flight() {
    let _guard = STORAGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut samples = [usize::MAX; 4];
    GLOBAL_ALLOC_CALLS.store(0, Ordering::SeqCst);
    GLOBAL_LIVE_BYTES.store(0, Ordering::SeqCst);
    COUNTING_THIS_THREAD.with(|flag| flag.set(true));
    COUNTING_ENABLED.store(true, Ordering::SeqCst);

    let res = stormpetrel_proto::__alloc_gate::exercise_rest_while_limit_in_flight(|slot| {
      if let Some(dst) = samples.get_mut(slot) {
        *dst = GLOBAL_LIVE_BYTES.load(Ordering::SeqCst);
      }
    });

    COUNTING_ENABLED.store(false, Ordering::SeqCst);
    COUNTING_THIS_THREAD.with(|flag| flag.set(false));

    res.expect("rest() while MAX_STREAMS is in flight failed");
    assert!(samples[0] > 0, "expected allocated memory before rest()");
    assert_eq!(
      samples[1], 0,
      "rest() must return all octets while MAX_STREAMS is in flight (left {} octets)",
      samples[1]
    );
    assert_eq!(
      samples[2], 0,
      "re-queuing lost MAX_STREAMS must allocate 0 octets (used {} octets)",
      samples[2]
    );
    assert_eq!(
      samples[3], 0,
      "second rest() with queued MAX_STREAMS must hold 0 octets (left {} octets)",
      samples[3]
    );
  }

  #[test]
  fn every_limit_arrives_in_the_end() {
    let _guard = STORAGE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let seeds: u64 = if cfg!(miri) { 16 } else { 128 };
    let cursor = Cell::new(0usize);
    let allocs = Cell::new(0usize);
    let attempts = Cell::new(0usize);
    for seed in 0..seeds {
      cursor.set(0);
      allocs.set(0);
      attempts.set(0);
      let arena = StaticArena {
        base: STORAGE.0.get().cast::<u8>(),
        cap: ARENA_BYTES,
        cursor: &cursor,
        allocs: &allocs,
        attempts: &attempts,
        fail_on: None,
        refuse_all: None,
        max_bytes: None,
        fail_mod: Some((8, (seed as usize) % 8)),
      };
      if let Err(err) =
        stormpetrel_proto::__alloc_gate::exercise_every_limit_arrives_seed(seed, arena)
      {
        panic!("seed {seed} failed: {err}");
      }
      assert!(
        cursor.get() < ARENA_BYTES,
        "seed {seed} exhausted static arena ({} bytes)",
        cursor.get()
      );
    }
  }
}
