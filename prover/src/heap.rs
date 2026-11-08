//! A counting global allocator for per-phase heap diagnostics. A binary opts in with
//! `#[global_allocator] static A: heap::Counting = heap::Counting;`. The counts are live heap
//! bytes requested through the allocator, not resident memory: whole-process peak RSS stays the
//! measurement (`/usr/bin/time -l`), and these only attribute it to phases.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

pub struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn grow(n: usize) {
    let now = CURRENT.fetch_add(n, Relaxed) + n;
    PEAK.fetch_max(now, Relaxed);
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            grow(layout.size());
        }
        p
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            grow(layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        CURRENT.fetch_sub(layout.size(), Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let p = unsafe { System.realloc(ptr, layout, new_size) };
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

/// Returns the allocator's free pages to the system, so memory freed by one phase stops counting
/// as resident before the next allocates (macOS `malloc_zone_pressure_relief` over every zone;
/// a no-op elsewhere).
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
