//! A counting global allocator for per-phase heap diagnostics. A binary opts in with
//! `#[global_allocator] static A: heap::Counting = heap::Counting;`. The counts are live heap
//! bytes requested through the allocator, not resident memory: whole-process peak RSS stays the
//! measurement (`/usr/bin/time -l`), and these only attribute it to phases.
//!
//! Blocks of at least [`DIRECT`] bytes are mapped and unmapped directly, so a freed large buffer
//! stops counting as resident at once (macOS malloc keeps freed large blocks resident in its
//! cache, which made the process high-water mark the sum of every phase's buffers).
//!
//! [`Frozen`] runs one parse in a bump arena of its own and unmaps the arena with the result:
//! a tree of small blocks (a parsed JSON document) otherwise leaves its malloc regions resident
//! after it is freed.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{
    AtomicBool, AtomicUsize,
    Ordering::{Acquire, Relaxed, Release},
};

pub struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn grow(n: usize) {
    let now = CURRENT.fetch_add(n, Relaxed) + n;
    PEAK.fetch_max(now, Relaxed);
}

/// Blocks this large (and at most page-aligned) bypass malloc.
pub const DIRECT: usize = 1 << 20;

fn direct(layout: &Layout) -> bool {
    layout.size() >= DIRECT && layout.align() <= 4096
}

/// Fresh zeroed pages, or null.
unsafe fn map(size: usize) -> *mut u8 {
    // SAFETY: an anonymous private mapping with no address hint has no preconditions.
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    if p == libc::MAP_FAILED {
        std::ptr::null_mut()
    } else {
        p.cast()
    }
}

/// Live arenas as `[lo, hi)` address ranges (`0, 0` is a free slot); [`ARENAS`] counts them.
const ARENA_SLOTS: usize = 8;
static ARENA_RANGES: [(AtomicUsize, AtomicUsize); ARENA_SLOTS] =
    [const { (AtomicUsize::new(0), AtomicUsize::new(0)) }; ARENA_SLOTS];
static ARENAS: AtomicUsize = AtomicUsize::new(0);
static ARENA_LOCK: AtomicBool = AtomicBool::new(false);

struct ArenaLock;
impl ArenaLock {
    fn acquire() -> Self {
        while ARENA_LOCK
            .compare_exchange_weak(false, true, Acquire, Relaxed)
            .is_err()
        {
            std::hint::spin_loop();
        }
        Self
    }
}
impl Drop for ArenaLock {
    fn drop(&mut self) {
        ARENA_LOCK.store(false, Release);
    }
}

std::thread_local! {
    /// This thread's bump position and end while it runs a [`Frozen::new`] parse, else `(0, 0)`.
    static BUMP: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

/// Whether `p` lies in a live arena (its blocks are freed only by unmapping the arena).
fn in_arena(p: *mut u8) -> bool {
    if ARENAS.load(Acquire) == 0 {
        return false;
    }
    let _lock = ArenaLock::acquire();
    ARENA_RANGES.iter().any(|(lo, hi)| {
        let p = p as usize;
        p >= lo.load(Relaxed) && p < hi.load(Relaxed)
    })
}

/// A block from this thread's arena, or null when it runs none or the arena is full.
fn bump(layout: &Layout) -> *mut u8 {
    BUMP.try_with(|b| {
        let (cur, end) = b.get();
        if cur == 0 {
            return std::ptr::null_mut();
        }
        let Some(aligned) = cur.checked_add(layout.align() - 1) else {
            return std::ptr::null_mut();
        };
        let start = aligned & !(layout.align() - 1);
        match start.checked_add(layout.size()) {
            Some(next) if next <= end => {
                b.set((next, end));
                start as *mut u8
            }
            _ => std::ptr::null_mut(),
        }
    })
    .unwrap_or(std::ptr::null_mut())
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let b = bump(&layout);
        if !b.is_null() {
            grow(layout.size());
            return b;
        }
        let p = if direct(&layout) {
            unsafe { map(layout.size()) }
        } else {
            unsafe { System.alloc(layout) }
        };
        if !p.is_null() {
            grow(layout.size());
        }
        p
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // fresh mapped pages (an arena's included: it never reuses a block) are already zero
        let b = bump(&layout);
        if !b.is_null() {
            grow(layout.size());
            return b;
        }
        let p = if direct(&layout) {
            unsafe { map(layout.size()) }
        } else {
            unsafe { System.alloc_zeroed(layout) }
        };
        if !p.is_null() {
            grow(layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if in_arena(ptr) {
            // returned with the whole arena
        } else if direct(&layout) {
            // SAFETY: `ptr` came from `map(layout.size())` (the same size class decides both).
            let rc = unsafe { libc::munmap(ptr.cast(), layout.size()) };
            assert_eq!(rc, 0, "munmap of a direct block failed");
        } else {
            unsafe { System.dealloc(ptr, layout) };
        }
        CURRENT.fetch_sub(layout.size(), Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller guarantees `layout.align()` is valid and `new_size` fits it.
        let new = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        let p = if in_arena(ptr) || direct(&layout) || direct(&new) {
            let q = unsafe { self.alloc(new) };
            if !q.is_null() {
                // SAFETY: both blocks are live and at least `min` bytes long.
                unsafe { std::ptr::copy_nonoverlapping(ptr, q, layout.size().min(new_size)) };
                unsafe { self.dealloc(ptr, layout) };
            }
            return q;
        } else {
            unsafe { System.realloc(ptr, layout, new_size) }
        };
        if !p.is_null() {
            if new_size >= layout.size() {
                grow(new_size - layout.size());
            } else {
                CURRENT.fetch_sub(layout.size() - new_size, Relaxed);
            }
        }
        p
    }
}

/// A value whose allocations were made in an arena of their own (blocks made while building it
/// are bump-allocated in one reserved mapping, never reused), which is unmapped when the value is
/// dropped. Read-only: nothing can move a block out of it.
pub struct Frozen<T> {
    value: std::mem::ManuallyDrop<T>,
    /// `(slot, base, size)` of the arena, or `None` when every slot was taken (then `value` was
    /// built with the ordinary allocator).
    arena: Option<(usize, usize, usize)>,
}

impl<T> Frozen<T> {
    /// Runs `f` on this thread with its allocations in a new arena of `reserve` bytes (address
    /// space; only touched pages become resident). Allocations past `reserve` fall back to the
    /// ordinary allocator. If `f` panics, the arena stays mapped and occupies a slot because a
    /// panic payload may retain an arena allocation. At most eight such arenas can be retained;
    /// later calls fall back to the ordinary allocator.
    ///
    /// # Safety
    /// `f` keeps no block it allocates except through its return value (no globals, thread
    /// locals or other threads), and must not run a nested `Frozen::new`. For the entire
    /// lifetime of the returned `Frozen`, its value must not allow arena-backed allocations to
    /// escape, including through interior mutability, and all such allocations must be dropped
    /// with the value. A panic payload may retain allocations; on unwind its arena is retained
    /// to keep those allocations valid.
    pub unsafe fn new(reserve: usize, f: impl FnOnce() -> T) -> Self {
        BUMP.with(|b| assert_eq!(b.get().0, 0, "nested Frozen::new"));
        let reserve = reserve.checked_next_multiple_of(1 << 14).unwrap_or(0);
        // SAFETY: as in `map`; a zero or unrepresentable reserve falls back to malloc.
        let base = if reserve == 0 {
            0
        } else {
            unsafe { map(reserve) as usize }
        };
        let end = base.checked_add(reserve);
        let slot = if base == 0 {
            None
        } else if let Some(end) = end {
            let _lock = ArenaLock::acquire();
            let slot = ARENA_RANGES
                .iter()
                .position(|(lo, _)| lo.load(Relaxed) == 0);
            if let Some(slot) = slot {
                let (lo, hi) = &ARENA_RANGES[slot];
                lo.store(base, Relaxed);
                hi.store(end, Relaxed);
                ARENAS.fetch_add(1, Release);
            }
            slot.map(|slot| (slot, end))
        } else {
            None
        };
        let arena = match slot {
            Some((s, end)) => {
                BUMP.with(|b| b.set((base, end)));
                Some((s, base, reserve))
            }
            None => {
                if base != 0 {
                    // SAFETY: mapped above and never handed out.
                    let rc = unsafe { libc::munmap(base as *mut libc::c_void, reserve) };
                    assert_eq!(rc, 0, "munmap of an unused arena failed");
                }
                None
            }
        };
        struct Stop;
        impl Drop for Stop {
            fn drop(&mut self) {
                BUMP.with(|b| b.set((0, 0)));
            }
        }
        let value = {
            let _stop = Stop;
            f()
        };
        Self {
            value: std::mem::ManuallyDrop::new(value),
            arena,
        }
    }
}

impl<T> std::ops::Deref for Frozen<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T> Drop for Frozen<T> {
    fn drop(&mut self) {
        // SAFETY: dropped once, here; its arena blocks become no-op frees.
        unsafe { std::mem::ManuallyDrop::drop(&mut self.value) };
        if let Some((slot, base, size)) = self.arena {
            {
                let _lock = ArenaLock::acquire();
                let (lo, hi) = &ARENA_RANGES[slot];
                lo.store(0, Relaxed);
                hi.store(0, Relaxed);
                ARENAS.fetch_sub(1, Release);
            }
            // SAFETY: the arena's blocks all belonged to `value` (the contract of `new`), which
            // is gone.
            let rc = unsafe { libc::munmap(base as *mut libc::c_void, size) };
            assert_eq!(rc, 0, "munmap of an arena failed");
        }
    }
}

/// Returns free memory to the system, so memory freed by one phase stops counting as resident
/// before the next allocates: asks malloc for maximal pressure relief (macOS
/// `malloc_zone_pressure_relief` over every zone). Direct blocks need nothing: they are unmapped
/// when freed.
pub fn release() {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn malloc_zone_pressure_relief(zone: *mut std::ffi::c_void, goal: usize) -> usize;
        }
        // SAFETY: a null zone examines every zone and a zero goal asks for maximal relief
        // (malloc/malloc.h, macOS 10.7+); the call only unmaps free pages.
        unsafe { malloc_zone_pressure_relief(std::ptr::null_mut(), 0) };
    }
}

/// Live heap bytes now.
pub fn current() -> usize {
    CURRENT.load(Relaxed)
}

/// The largest live heap since the last [`take_peak`] (or since start), in bytes; resets it to the
/// current value. Zero everywhere when the binary did not install [`Counting`].
pub fn take_peak() -> usize {
    let now = CURRENT.load(Relaxed);
    PEAK.swap(now, Relaxed).max(now)
}

static MARKS: std::sync::Mutex<Vec<(String, usize)>> = std::sync::Mutex::new(Vec::new());

/// Records `name` with the live-heap peak since the previous mark (see [`take_peak`]).
pub fn mark(name: &str) {
    let peak = take_peak();
    MARKS
        .lock()
        .expect("heap marks lock")
        .push((name.to_string(), peak));
}

/// Takes every mark recorded so far, in order.
pub fn take_marks() -> Vec<(String, usize)> {
    std::mem::take(&mut *MARKS.lock().expect("heap marks lock"))
}
