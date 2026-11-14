// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE RELAYED HOP'S COST, MEASURED THROUGH THE DOOR'S OWN TABLE. The harness is
//! `support/relay_door.rs`, a child of `tests/support/push_lifecycle_cases.rs` (whose scripted host
//! it drives), reached through `tests/unit_lifetime.rs`; this target adds the counting allocator and
//! the thread clock. Answer checksums depend on the cases run before (task ids come from the host's
//! counters): compare two builds with the same filter.
//!
//! `cargo bench -p busbar-plane-a2a --bench relay [-- <filter>]`
//! - `BUSBAR_BENCH_ITERS=n`: units per timed batch (default 2000).
//! - `BUSBAR_BENCH_SITES=1`: one extra unit per case printing every allocation's call site.
//! - `BUSBAR_BENCH_PROF=<case>:<n>`: run one case n times and exit (for a profiler).
//! - `BUSBAR_BENCH_DUMP=1`: print every reply and arena span the checksummed unit wrote.
//! - `BUSBAR_BENCH_DEBUG=1`: print a piece that did not answer READY.

#![allow(missing_docs)]

#[path = "../tests/unit_lifetime.rs"]
#[allow(dead_code, unused_imports, unused_macros, clippy::all)]
mod unit_lifetime;

use std::alloc::{GlobalAlloc, Layout, System};

/// The counting allocator's switches and totals, per thread.
mod counting {
    use std::cell::Cell;
    use std::sync::atomic::{AtomicBool, Ordering};

    thread_local! {
        pub(crate) static ON: Cell<bool> = const { Cell::new(false) };
        static ALLOCS: Cell<u64> = const { Cell::new(0) };
        static BYTES: Cell<u64> = const { Cell::new(0) };
        static LIVE: Cell<i64> = const { Cell::new(0) };
    }
    static SITES: AtomicBool = AtomicBool::new(false);
    static IN_SITE: AtomicBool = AtomicBool::new(false);

    pub(crate) fn start() {
        ALLOCS.with(|c| c.set(0));
        BYTES.with(|c| c.set(0));
        LIVE.with(|c| c.set(0));
        ON.with(|c| c.set(true));
    }

    pub(crate) fn stop() -> (u64, u64, i64) {
        ON.with(|c| c.set(false));
        (
            ALLOCS.with(Cell::get),
            BYTES.with(Cell::get),
            LIVE.with(Cell::get),
        )
    }

    pub(crate) fn counting(on: bool) {
        ON.with(|c| c.set(on));
    }

    pub(crate) fn sites(on: bool) {
        SITES.store(on, Ordering::Relaxed);
        ON.with(|c| c.set(on));
    }

    pub(crate) fn note(size: usize, freed: usize) {
        let _ = ON.try_with(|on| {
            if !on.get() {
                return;
            }
            let _ = ALLOCS.try_with(|c| c.set(c.get() + 1));
            let _ = BYTES.try_with(|c| c.set(c.get() + size as u64));
            let _ = LIVE.try_with(|c| c.set(c.get() + size as i64 - freed as i64));
            if SITES.load(Ordering::Relaxed) && !IN_SITE.swap(true, Ordering::Acquire) {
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
                IN_SITE.store(false, Ordering::Release);
            }
        });
    }

    pub(crate) fn note_free(size: usize) {
        let _ = ON.try_with(|on| {
            if on.get() {
                let _ = LIVE.try_with(|c| c.set(c.get() - size as i64));
            }
        });
    }
}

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

#[global_allocator]
static GLOBAL: Counting = Counting;

#[repr(C)]
struct Timespec {
    sec: i64,
    nsec: i64,
}
extern "C" {
    fn clock_gettime(id: i32, ts: *mut Timespec) -> i32;
}
#[cfg(target_os = "macos")]
const THREAD_CPU: i32 = 16;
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
    unit_lifetime::bench::run(&unit_lifetime::bench::Counters {
        start: counting::start,
        counting: counting::counting,
        stop: counting::stop,
        sites: counting::sites,
        clock: thread_ns,
    });
}
