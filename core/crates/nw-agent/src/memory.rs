//! Wiping memory as it is given back.
//!
//! An unlocked vault's keys are wiped when they are dropped, by the types that hold them. What
//! the keys decrypt is not kept in such types: an item's name is a `String`, and so is its
//! password for as long as someone is looking at it, and so is every copy made on the way,
//! to sort a list or to write a reply. When those are dropped their memory goes back to the
//! allocator as it is, and stays readable there until something else happens to be written over
//! it: by whoever can read the process's memory, in a swap file, and in the picture of memory
//! that hibernating writes to disk.
//!
//! So every program that hosts the vault allocates through [`Wiping`], which overwrites each
//! block with zeros before the system's allocator gets it back. Locking the vault drops what
//! was decrypted, and with that it is gone. This crate declares it as the global allocator,
//! which makes it so for whatever links to the crate, the apps and `nw` alike.
//!
//! It does not reach memory that is still in use, memory on the stack, or memory that is not
//! Rust's to free: what a desktop's toolkit copies into its text controls is the toolkit's.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    ptr,
    sync::atomic::{Ordering, compiler_fence},
};

/// An allocator that overwrites every block with zeros before `A` gets it back.
pub struct Wiping<A = System>(pub A);

/// Everything that links to this crate hosts the vault, or talks to what does in lines that
/// carry its secrets. One declaration here covers them all, and none can be built without it.
#[global_allocator]
static MEMORY: Wiping = Wiping(System);

/// Overwrites the `size` bytes at `block` with zeros.
///
/// A block that is about to be freed is one the compiler would rather not write to: nothing
/// reads it again. Volatile writes are ones it has to make all the same, and the fence keeps
/// them before whatever follows.
///
/// # Safety
///
/// `block` must be valid for writes of `size` bytes.
unsafe fn wipe(block: *mut u8, size: usize) {
    const WORD: usize = size_of::<usize>();
    let mut at = block;
    let mut left = size;
    // SAFETY: every write is inside the `size` bytes the caller vouches for. `left` counts
    // down what is still to be written from `at`, and the words are written only once `at`
    // is aligned for them.
    unsafe {
        while left > 0 && at.align_offset(WORD) != 0 {
            ptr::write_volatile(at, 0);
            at = at.add(1);
            left -= 1;
        }
        while left >= WORD {
            ptr::write_volatile(at.cast::<usize>(), 0);
            at = at.add(WORD);
            left -= WORD;
        }
        while left > 0 {
            ptr::write_volatile(at, 0);
            at = at.add(1);
            left -= 1;
        }
    }
    compiler_fence(Ordering::SeqCst);
}

// SAFETY: every block comes from `A` and goes back to `A` with the layout it was asked for
// with, so `A`'s own guarantees carry over. What is added is a write to a block that is
// still allocated, over exactly its size.
unsafe impl<A: GlobalAlloc> GlobalAlloc for Wiping<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract is `A`'s.
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's contract is `A`'s.
        unsafe { self.0.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        #[cfg(test)]
        tests::WIPED.fetch_add(1, Ordering::Relaxed);
        // SAFETY: the caller hands back a block of `layout`, which is still allocated here.
        unsafe {
            wipe(block, layout.size());
            self.0.dealloc(block, layout);
        }
    }

    /// An allocator that resizes a block may move it, and frees the old one itself, as it
    /// is. So a block is resized here the long way: a new one, a copy, and the old one wiped
    /// and handed back.
    unsafe fn realloc(&self, block: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: the caller vouches that `new_size` is not zero and makes a valid layout
        // with the alignment the block has, and that `block` is one of `layout`. The copy
        // is of no more than either block holds, and the two do not overlap.
        unsafe {
            let resized = Layout::from_size_align_unchecked(new_size, layout.align());
            let new = self.0.alloc(resized);
            if !new.is_null() {
                ptr::copy_nonoverlapping(block, new, layout.size().min(new_size));
                wipe(block, layout.size());
                self.0.dealloc(block, layout);
            }
            new
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, atomic::AtomicUsize};

    use super::*;

    /// How many blocks have been wiped and handed back, by any [`Wiping`] in this program.
    pub(super) static WIPED: AtomicUsize = AtomicUsize::new(0);

    /// Stands in for the system's allocator, and looks at each block as it gets it back:
    /// how large it is, and whether everything in it is zero.
    #[derive(Default)]
    struct Looking {
        got_back: Mutex<Vec<(usize, bool)>>,
    }

    // SAFETY: it is the system's allocator, which only gets a block after it has been read.
    unsafe impl GlobalAlloc for Looking {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY: the caller's contract is the system allocator's.
            unsafe { System.alloc(layout) }
        }

        unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
            // SAFETY: the block is still allocated, and was written to all over before.
            let wiped = (0..layout.size()).all(|at| unsafe { block.add(at).read() } == 0);
            self.got_back.lock().unwrap().push((layout.size(), wiped));
            // SAFETY: the caller's contract is the system allocator's.
            unsafe { System.dealloc(block, layout) }
        }
    }

    /// A block of `layout` with something in every byte.
    fn filled(memory: &Wiping<Looking>, layout: Layout) -> *mut u8 {
        // SAFETY: the layout is not empty, and the block is written within its size.
        unsafe {
            let block = memory.alloc(layout);
            assert!(!block.is_null());
            for at in 0..layout.size() {
                block.add(at).write(0xa5);
            }
            block
        }
    }

    #[test]
    fn a_block_is_all_zeros_when_the_allocator_gets_it_back() {
        // Of every size around the words it is wiped in, and starting on any byte.
        for align in [1, 2, 8, 64] {
            for size in (1..=67).chain([4096, 4097, 100_003]) {
                let memory = Wiping(Looking::default());
                let layout = Layout::from_size_align(size, align).unwrap();
                let block = filled(&memory, layout);
                // SAFETY: the block is one of `layout` from this allocator.
                unsafe { memory.dealloc(block, layout) };
                assert_eq!(*memory.0.got_back.lock().unwrap(), [(size, true)]);
            }
        }
    }

    #[test]
    fn a_block_that_is_resized_keeps_what_it_held_and_leaves_nothing_behind() {
        for (from, to) in [(24, 4000), (4000, 24), (33, 33), (1, 9)] {
            let memory = Wiping(Looking::default());
            let layout = Layout::from_size_align(from, 1).unwrap();
            let block = filled(&memory, layout);
            // SAFETY: the block is one of `layout`, and the new size is not zero.
            let resized = unsafe { memory.realloc(block, layout, to) };
            assert!(!resized.is_null());
            // What the block held is in the new one, as far as that goes.
            // SAFETY: the new block holds `to` bytes, of which the first `from` were copied.
            assert!((0..from.min(to)).all(|at| unsafe { resized.add(at).read() } == 0xa5));
            // The old one went back wiped, whichever way the size went.
            assert_eq!(*memory.0.got_back.lock().unwrap(), [(from, true)]);
            // SAFETY: the new block is one of this layout from this allocator.
            unsafe { memory.dealloc(resized, Layout::from_size_align(to, 1).unwrap()) };
            assert_eq!(
                *memory.0.got_back.lock().unwrap(),
                [(from, true), (to, true)]
            );
        }
    }

    /// How long wiping takes, beside the system's allocator alone. Run it with
    /// `cargo test -p nw-agent --release -- --ignored --nocapture what_wiping_costs`.
    #[test]
    #[ignore = "a measurement, not a check"]
    fn what_wiping_costs() {
        use std::time::Instant;
        fn spent<A: GlobalAlloc>(memory: &A, size: usize, times: usize) -> f64 {
            let layout = Layout::from_size_align(size, 8).unwrap();
            let began = Instant::now();
            for _ in 0..times {
                // SAFETY: the layout is not empty, and each block goes back as it came.
                unsafe {
                    let block = memory.alloc(layout);
                    // Touched, as a block that was used is.
                    block.write(1);
                    block.add(size - 1).write(1);
                    std::hint::black_box(block);
                    memory.dealloc(block, layout);
                }
            }
            began.elapsed().as_secs_f64() / times as f64
        }
        for (size, times) in [
            (32, 2_000_000),
            (4096, 200_000),
            (1 << 20, 2_000),
            (64 << 20, 20),
        ] {
            let plain = spent(&System, size, times);
            let wiping = spent(&Wiping(System), size, times);
            println!(
                "{size:>9} bytes: {:>10.1} ns as it is, {:>12.1} ns wiped ({:.2} GB/s)",
                plain * 1e9,
                wiping * 1e9,
                size as f64 / (wiping - plain).max(1e-12) / 1e9
            );
        }
    }

    #[test]
    fn what_this_program_frees_goes_through_it() {
        // The declaration in this crate is what a program that links to it allocates
        // through, this test program among them: dropping a string wipes its buffer. Other
        // tests free memory at the same time, so the count only ever grows past this one.
        let _: &Wiping = &MEMORY;
        let held = String::from("something decrypted, for as long as it is looked at");
        let before = WIPED.load(Ordering::Relaxed);
        drop(held);
        assert!(WIPED.load(Ordering::Relaxed) > before);
    }
}
