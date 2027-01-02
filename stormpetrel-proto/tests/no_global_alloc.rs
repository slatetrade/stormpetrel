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
  use std::alloc::{AllocError, Allocator, GlobalAlloc, Layout, System};

  struct CountingGlobal;

  static COUNTING_ENABLED: AtomicBool = AtomicBool::new(false);
  static GLOBAL_ALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);

  std::thread_local! {
    static COUNTING_THIS_THREAD: Cell<bool> = const { Cell::new(false) };
    static TRACK_LIVE_THIS_THREAD: Cell<bool> = const { Cell::new(false) };
    static THREAD_LIVE_BYTES: Cell<isize> = const { Cell::new(0) };
  }

  #[inline]
  fn record_if_counting() {
    if COUNTING_ENABLED.load(Ordering::Acquire)
      && COUNTING_THIS_THREAD.try_with(Cell::get).unwrap_or(false)
    {
      GLOBAL_ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
    }
  }

  #[inline]
  fn record_live_delta(delta: isize) {
    if TRACK_LIVE_THIS_THREAD.try_with(Cell::get).unwrap_or(false) {
      let _ = THREAD_LIVE_BYTES.try_with(|c| c.set(c.get().saturating_add(delta)));
    }
  }

  // SAFETY: forwards every allocation call directly to `std::alloc::System`,
  // recording only an atomic counter when enabled on the test thread.
  unsafe impl GlobalAlloc for CountingGlobal {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
      record_if_counting();
      record_live_delta(layout.size() as isize);
      // SAFETY: delegated to `System` with identical preconditions.
      unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
      record_live_delta(-(layout.size() as isize));
      // SAFETY: delegated to `System` with identical preconditions.
      unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
      record_if_counting();
      record_live_delta(layout.size() as isize);
      // SAFETY: delegated to `System` with identical preconditions.
      unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
      record_if_counting();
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

  #[derive(Copy, Clone)]
  struct StaticArena<'a> {
    base: *mut u8,
    cap: usize,
    cursor: &'a Cell<usize>,
    allocs: &'a Cell<usize>,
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
    let cursor = Cell::new(0usize);
    let allocs = Cell::new(0usize);
    let arena = StaticArena {
      base: STORAGE.0.get().cast::<u8>(),
      cap: ARENA_BYTES,
      cursor: &cursor,
      allocs: &allocs,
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
    let empty_arena = StaticArena {
      base: ptr::without_provenance_mut(ARENA_ALIGN),
      cap: 0,
      cursor: &cursor,
      allocs: &allocs,
    };
    assert!(stormpetrel_proto::__alloc_gate::probe_refuses_when_empty_ring_oom(empty_arena));
    assert_eq!(allocs.get(), 0);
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
    assert_eq!(
      after_new, 0,
      "new_in must allocate 0 bytes for inline Receipts"
    );
    assert_eq!(
      after_initial, 0,
      "first Initial packet must allocate 0 bytes for inline Receipts, saw {after_initial} B"
    );
    assert_eq!(
      after_handshake, 0,
      "first Handshake packet must allocate 0 bytes for inline Receipts, saw {after_handshake} B"
    );
    assert_eq!(
      after_end_initial, 0,
      "ending Initial must allocate 0 bytes, saw {after_end_initial} B"
    );
    assert_eq!(
      after_end_handshake, 0,
      "ending Handshake must allocate 0 bytes, saw {after_end_handshake} B"
    );
    assert_eq!(
      after_queries, 0,
      "post-handshake queries on discarded spaces must allocate 0 bytes"
    );
  }
}
