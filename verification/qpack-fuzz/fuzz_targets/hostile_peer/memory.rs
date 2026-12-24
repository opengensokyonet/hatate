//! The memory that the endpoint holds. The allocator marks what is allocated
//! while the endpoint runs, so that the target's own copies, and what the peer
//! has on its streams, do not count.
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

thread_local! {
    static RUNNING: Cell<bool> = const { Cell::new(false) };
    static LIVE: Cell<usize> = const { Cell::new(0) };
    static LARGEST: Cell<usize> = const { Cell::new(0) };
}

/// The system's allocator, with a mark before each allocation.
pub struct Marking;

/// The layout with room for the mark, and where in it the allocation starts.
fn with_mark(layout: Layout) -> Option<(Layout, usize)> {
    let start = layout.align().max(16);
    let size = layout.size().checked_add(start)?;
    Some((Layout::from_size_align(size, start).ok()?, start))
}

impl Marking {
    /// # Safety
    ///
    /// As for [`GlobalAlloc::alloc`].
    unsafe fn place(layout: Layout, zeroed: bool, marked: bool) -> *mut u8 {
        let Some((whole, start)) = with_mark(layout) else {
            return core::ptr::null_mut();
        };
        // SAFETY: `whole` is not empty; the mark lies in the first `start`
        // octets, which are at least 16 and a multiple of 8.
        unsafe {
            let base = if zeroed {
                System.alloc_zeroed(whole)
            } else {
                System.alloc(whole)
            };
            if base.is_null() {
                return base;
            }
            let place = base.add(start);
            place.cast::<u64>().sub(1).write(u64::from(marked));
            if marked {
                LIVE.set(LIVE.get() + layout.size());
                if RUNNING.get() {
                    LARGEST.set(LARGEST.get().max(layout.size()));
                }
            }
            place
        }
    }
}

// SAFETY: each allocation is one of the system's with 16 octets or more before
// it, and is given back with the layout it was made with.
unsafe impl GlobalAlloc for Marking {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as the caller promises.
        unsafe { Self::place(layout, false, RUNNING.get()) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as the caller promises.
        unsafe { Self::place(layout, true, RUNNING.get()) }
    }

    unsafe fn dealloc(&self, place: *mut u8, layout: Layout) {
        let (whole, start) = with_mark(layout).expect("it was allocated");
        // SAFETY: `place` came from `Self::place` with this layout.
        unsafe {
            if place.cast::<u64>().sub(1).read() != 0 {
                LIVE.set(LIVE.get() - layout.size());
            }
            System.dealloc(place.sub(start), whole);
        }
    }

    /// Keeps the mark: what the peer writes does not become the endpoint's.
    unsafe fn realloc(&self, place: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // SAFETY: the caller promises that `size` is valid for the alignment,
        // and both allocations are at least as long as what is copied.
        unsafe {
            let marked = place.cast::<u64>().sub(1).read() != 0;
            let layout_now = Layout::from_size_align_unchecked(size, layout.align());
            let moved = Self::place(layout_now, false, marked);
            if !moved.is_null() {
                moved.copy_from_nonoverlapping(place, layout.size().min(size));
                self.dealloc(place, layout);
            }
            moved
        }
    }
}

/// Runs a step of the endpoint.
pub fn running<T>(step: impl FnOnce() -> T) -> T {
    RUNNING.set(true);
    let result = step();
    RUNNING.set(false);
    result
}

/// How many octets the endpoint holds.
pub fn live() -> usize {
    LIVE.get()
}

/// The largest allocation of the endpoint since this was asked last.
pub fn take_largest() -> usize {
    LARGEST.take()
}
