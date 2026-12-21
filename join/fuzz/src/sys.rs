//! An allocator that counts, so a target can hold a parser to a bound on
//! memory. libFuzzer's own limit is one number for the whole process and
//! needs a sanitizer to see single allocations.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct Counting;

#[global_allocator]
static ALLOCATOR: Counting = Counting;

// Per thread, so tests that run side by side do not count each other. Neither
// has a destructor, so the allocator can use them at any point of a thread.
thread_local! {
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

/// Adds to this thread's live bytes. Never allocates.
fn count(bytes: isize) {
    let live = LIVE.get().saturating_add(bytes);
    LIVE.set(live);
    PEAK.set(PEAK.get().max(live));
}

/// A layout's size. Layouts are never larger than `isize::MAX`.
fn size(bytes: usize) -> isize {
    isize::try_from(bytes).unwrap_or(isize::MAX)
}

// SAFETY: every call goes to `System` with the caller's own arguments, and
// its result is returned unchanged. The counting touches no allocation.
unsafe impl GlobalAlloc for Counting {
    // SAFETY: the caller's contract is `GlobalAlloc::alloc`'s, passed on.
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(size(layout.size()));
        // SAFETY: the caller keeps `alloc`'s contract.
        unsafe { System.alloc(layout) }
    }

    // SAFETY: the caller's contract is `GlobalAlloc::alloc_zeroed`'s, passed on.
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        count(size(layout.size()));
        // SAFETY: the caller keeps `alloc_zeroed`'s contract.
        unsafe { System.alloc_zeroed(layout) }
    }

    // SAFETY: the caller's contract is `GlobalAlloc::dealloc`'s, passed on.
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        count(-size(layout.size()));
        // SAFETY: the caller keeps `dealloc`'s contract.
        unsafe { System.dealloc(ptr, layout) }
    }

    // SAFETY: the caller's contract is `GlobalAlloc::realloc`'s, passed on.
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        count(size(new_size) - size(layout.size()));
        // SAFETY: the caller keeps `realloc`'s contract.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

/// Runs `f` and gives its result with the most bytes it held at once, over
/// what this thread already held.
pub fn peak<R>(f: impl FnOnce() -> R) -> (R, usize) {
    let before = LIVE.get();
    PEAK.set(before);
    let result = f();
    let held = PEAK.get().saturating_sub(before);
    (result, usize::try_from(held).unwrap_or(0))
}
