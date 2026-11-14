// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE RELAYED HOP'S COST, MEASURED THROUGH THE DOOR'S OWN TABLE. The harness is
//! `support/relay_door.rs`, over the bench's own scripted host (`support/host.rs`,
//! `support/conditional.rs`); this root adds the counting allocator and the thread clock. Answer
//! checksums depend on the cases run before (task ids come from the host's counters): compare two
//! builds with the same filter.
//!
//! `cargo bench -p busbar-plane-a2a --bench relay [-- <filter>]`
//! - `BUSBAR_BENCH_ITERS=n`: units per timed batch (default 2000).
//! - `BUSBAR_BENCH_SITES=1`: one extra unit per case printing every allocation's call site.
//! - `BUSBAR_BENCH_PROF=<case>:<n>`: run one case n times and exit (for a profiler).
//! - `BUSBAR_BENCH_DUMP=1`: print every reply and arena span the checksummed unit wrote.
//! - `BUSBAR_BENCH_DEBUG=1`: print a piece that did not answer READY.

use std::alloc::{GlobalAlloc, Layout, System};

#[path = "support/conditional.rs"]
mod conditional;
#[path = "support/host.rs"]
mod host;
#[path = "support/relay_door.rs"]
mod relay_door;

/// The counting allocator's switches and totals, per thread.
mod counting {
    use std::cell::Cell;
    use std::sync::atomic::{AtomicBool, Ordering};

    thread_local! {
        static ON: Cell<bool> = const { Cell::new(false) };
        static ALLOCS: Cell<u64> = const { Cell::new(0) };
        static BYTES: Cell<u64> = const { Cell::new(0) };
        static LIVE: Cell<i64> = const { Cell::new(0) };
    }
    /// Print each counted allocation's call site.
    static SITES: AtomicBool = AtomicBool::new(false);
    /// A call site is being printed (its own allocations are not).
    static IN_SITE: AtomicBool = AtomicBool::new(false);

    /// Zero the totals and start counting this thread's allocations.
    pub(crate) fn start() {
        ALLOCS.with(|c| c.set(0));
        BYTES.with(|c| c.set(0));
        LIVE.with(|c| c.set(0));
        ON.with(|c| c.set(true));
    }

    /// Stop counting: allocations, bytes allocated, and bytes still held.
    pub(crate) fn stop() -> (u64, u64, i64) {
        ON.with(|c| c.set(false));
        (
            ALLOCS.with(Cell::get),
            BYTES.with(Cell::get),
            LIVE.with(Cell::get),
        )
    }

    /// Pause (`false`) or resume (`true`) counting without touching the totals.
    pub(crate) fn counting(on: bool) {
        ON.with(|c| c.set(on));
    }

    /// Print (or stop printing) each allocation's call site.
    pub(crate) fn sites(on: bool) {
        SITES.store(on, Ordering::Relaxed);
        ON.with(|c| c.set(on));
    }

    /// Count an allocation of `size` bytes that replaced `freed`.
    pub(crate) fn note(size: usize, freed: usize) {
        let _ = ON.try_with(|on| {
            if !on.get() {
                return;
            }
            let _ = ALLOCS.try_with(|c| c.set(c.get() + 1));
            let _ = BYTES.try_with(|c| c.set(c.get() + size as u64));
            let _ = LIVE.try_with(|c| c.set(c.get() + size as i64 - freed as i64));
            if SITES.load(Ordering::Relaxed) && !IN_SITE.swap(true, Ordering::Acquire) {
                print_site(size);
                IN_SITE.store(false, Ordering::Release);
            }
        });
    }

    /// Print the call site of an allocation of `size` bytes: its innermost non-library frame and
    /// the plane's frames above it.
    fn print_site(size: usize) {
        let bt = std::backtrace::Backtrace::force_capture().to_string();
        let names: Vec<&str> = bt
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with("at "))
            .filter_map(|l| l.split_once(": ").map(|(_, n)| n))
            .collect();
        let inner = names
            .iter()
            .find(|n| {
                !n.contains("alloc::")
                    && !n.contains("std::")
                    && !n.contains("core::")
                    && !n.contains("relay::")
                    && !n.contains("__rust")
                    && !n.contains("backtrace")
            })
            .copied()
            .unwrap_or("?");
        let plane: Vec<&str> = names
            .iter()
            .filter(|n| n.contains("busbar_plane_a2a"))
            .take(8)
            .copied()
            .collect();
        eprintln!(
            "  alloc {size:>6} B  {}",
            [vec![inner], plane].concat().join("  <  ")
        );
    }

    /// Count a free of `size` bytes.
    pub(crate) fn note_free(size: usize) {
        let _ = ON.try_with(|on| {
            if on.get() {
                let _ = LIVE.try_with(|c| c.set(c.get() - size as i64));
            }
        });
    }
}

/// The system allocator, counted.
struct Counting;

// SAFETY: every operation forwards its arguments unchanged to `System`; the bookkeeping touches
// only const-initialised thread-local `Cell`s and atomics (no allocation outside the guarded
// site printer, no destructor).
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        counting::note(l.size(), 0);
        // SAFETY: forwarded unchanged.
        unsafe { System.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        counting::note(l.size(), 0);
        // SAFETY: forwarded unchanged.
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        counting::note(n, l.size());
        // SAFETY: forwarded unchanged.
        unsafe { System.realloc(p, l, n) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        counting::note_free(l.size());
        // SAFETY: forwarded unchanged.
        unsafe { System.dealloc(p, l) }
    }
}

/// Every allocation of the bench, counted.
#[global_allocator]
static GLOBAL: Counting = Counting;

/// C's `struct timespec` on the 64-bit targets the bench runs on.
#[repr(C)]
struct Timespec {
    sec: i64,
    nsec: i64,
}

extern "C" {
    fn clock_gettime(id: i32, ts: *mut Timespec) -> i32;
}

/// `CLOCK_THREAD_CPUTIME_ID`.
#[cfg(target_os = "macos")]
const THREAD_CPU: i32 = 16;
/// `CLOCK_THREAD_CPUTIME_ID`.
#[cfg(not(target_os = "macos"))]
const THREAD_CPU: i32 = 3;

/// This thread's CPU time, in nanoseconds.
fn thread_ns() -> u64 {
    let mut ts = Timespec { sec: 0, nsec: 0 };
    // SAFETY: `ts` is a valid, writable timespec; the call only writes it.
    unsafe { clock_gettime(THREAD_CPU, &mut ts) };
    ts.sec as u64 * 1_000_000_000 + ts.nsec as u64
}

fn main() {
    relay_door::run();
}
