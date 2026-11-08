//! A counting global allocator for per-phase heap diagnostics. A binary opts in with
//! `#[global_allocator] static A: heap::Counting = heap::Counting;`. The counts are live heap
//! bytes requested through the allocator, not resident memory: whole-process peak RSS stays the
//! measurement (`/usr/bin/time -l`), and these only attribute it to phases.
//!
//! Blocks of at least [`DIRECT`] bytes are mapped and unmapped directly, so a freed large buffer
//! stops counting as resident at once (macOS malloc keeps freed large blocks resident in its
//! cache, which made the process high-water mark the sum of every phase's buffers).

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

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

/// Freed direct blocks kept for reuse until [`release`]: (size, address), at most `CACHE` of them.
const CACHE: usize = 64;
static FREE: std::sync::Mutex<([(usize, usize); CACHE], usize)> =
    std::sync::Mutex::new(([(0, 0); CACHE], 0));

/// A cached block of exactly `size` bytes, if any.
fn take_cached(size: usize) -> *mut u8 {
    let mut f = FREE.lock().unwrap_or_else(|e| e.into_inner());
    let (blocks, n) = &mut *f;
    match blocks[..*n].iter().position(|&(s, _)| s == size) {
        Some(i) => {
            let (_, addr) = blocks[i];
            *n -= 1;
            blocks[i] = blocks[*n];
            addr as *mut u8
        }
        None => std::ptr::null_mut(),
    }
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

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = if direct(&layout) {
            let c = take_cached(layout.size());
            if c.is_null() {
                unsafe { map(layout.size()) }
            } else {
                c
            }
        } else {
            unsafe { System.alloc(layout) }
        };
        if !p.is_null() {
            grow(layout.size());
        }
        p
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // fresh mapped pages are already zero; a cached block is cleared
        let p = if direct(&layout) {
            let c = take_cached(layout.size());
            if c.is_null() {
                unsafe { map(layout.size()) }
            } else {
                // SAFETY: the cached block is `layout.size()` writable bytes.
                unsafe { std::ptr::write_bytes(c, 0, layout.size()) };
                c
            }
        } else {
            unsafe { System.alloc_zeroed(layout) }
        };
        if !p.is_null() {
            grow(layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if direct(&layout) {
            let mut f = FREE.lock().unwrap_or_else(|e| e.into_inner());
            let (blocks, n) = &mut *f;
            if *n < CACHE {
                blocks[*n] = (layout.size(), ptr as usize);
                *n += 1;
            } else {
                drop(f);
                // SAFETY: `ptr` came from `map(layout.size())` (the same size class decides both).
                let rc = unsafe { libc::munmap(ptr.cast(), layout.size()) };
                assert_eq!(rc, 0, "munmap of a direct block failed");
            }
        } else {
            unsafe { System.dealloc(ptr, layout) };
        }
        CURRENT.fetch_sub(layout.size(), Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller guarantees `layout.align()` is valid and `new_size` fits it.
        let new = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        let p = if direct(&layout) || direct(&new) {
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

/// Returns free memory to the system, so memory freed by one phase stops counting as resident
/// before the next allocates: unmaps the cached direct blocks, then asks malloc for maximal
/// pressure relief (macOS `malloc_zone_pressure_relief` over every zone).
pub fn release() {
    let cached: Vec<(usize, usize)> = {
        let mut f = FREE.lock().unwrap_or_else(|e| e.into_inner());
        let (blocks, n) = &mut *f;
        let out = blocks[..*n].to_vec();
        *n = 0;
        out
    };
    for (size, addr) in cached {
        // SAFETY: every cached block came from `map(size)` and is no longer referenced.
        let rc = unsafe { libc::munmap(addr as *mut libc::c_void, size) };
        assert_eq!(rc, 0, "munmap of a cached block failed");
    }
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
