// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE RECORDS SCRATCH HAS A PER-PIECE ALLOCATION BUDGET, AND ITS CUSTODY HOLDS.
//!
//! The counting-allocator tests core carried for this plane (`crates/busbar-plane-a2a/tests/
//! alloc_gate.rs`) were removed when the plane moved to its own repo. This is that test brought
//! back in the same form: a per-thread counter behind a counting `#[global_allocator]` that forwards
//! to `System` (this crate's unit-test binary has no other), one warm piece outside the window, the
//! measured numbers in every failure message, and committed budgets. A raise is the regression
//! unless the commit says in words why. It sits beside `record_scratch_custody.rs` (in-crate, as
//! the crate's only public item is the door) because a piece's records calls are reached through
//! [`Via`], which is crate-private.
//!
//! WHAT IS MEASURED: one piece on the instance (its [`Via`], one records call answered into an
//! 8 KiB lend, the piece's end), the second on the same instance; the first is warm and outside
//! the window. The counter sees heap calls only (`alloc`, `alloc_zeroed`, `realloc`); a scratch
//! grown and zero-filled per piece shows in `bytes` and `largest`.
//!
//! WHAT CUSTODY MEANS HERE: every byte the host may have written into a lend is wiped at the
//! piece's end (the host may write anywhere in what it was lent, not just the answer it reports),
//! on every exit: an answer, a short answer re-issued larger, a failure, `Pending`.

// The counting allocator and the service-table fixture are the only unsafe code here.
#![allow(unsafe_code)]

type Host = KindHost<busbar_contract::plugin::markers::PlaneKind>;

use super::*;
use crate::tests::raw_custody_probe::{Probe, SECRET};
use busbar_contract::abi::host::service::{HostSlots, SERVICES};
use busbar_contract::abi::mechanism::ticket::{HostCtx, HostTables};
use busbar_contract::abi::sdk::conn::Host as KindHost;
use busbar_contract::abi::sdk::test_support::zeroed;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

// ── the counter ──────────────────────────────────────────────────────────────────────────────

thread_local! {
    /// Whether this thread's allocations are being counted.
    static ARMED: Cell<bool> = const { Cell::new(false) };
    /// `alloc` + `alloc_zeroed` + `realloc` calls.
    static ALLOCS: Cell<u64> = const { Cell::new(0) };
    /// `realloc` calls alone.
    static REALLOCS: Cell<u64> = const { Cell::new(0) };
    /// `layout.size()` of each, `new_size` for a `realloc`.
    static BYTES: Cell<u64> = const { Cell::new(0) };
    /// `alloc_zeroed` sizes only.
    static ZEROED: Cell<u64> = const { Cell::new(0) };
    /// The largest single size.
    static LARGEST: Cell<u64> = const { Cell::new(0) };
}

/// The system allocator, counting the armed thread's heap calls.
struct Counting;

fn note(size: usize, zeroed: bool, realloc: bool) {
    // `try_with`: an allocation during thread teardown must never panic inside the allocator.
    let _ = ARMED.try_with(|armed| {
        if !armed.get() {
            return;
        }
        let size = size as u64;
        let _ = ALLOCS.try_with(|c| c.set(c.get() + 1));
        if realloc {
            let _ = REALLOCS.try_with(|c| c.set(c.get() + 1));
        }
        let _ = BYTES.try_with(|c| c.set(c.get() + size));
        if zeroed {
            let _ = ZEROED.try_with(|c| c.set(c.get() + size));
        }
        let _ = LARGEST.try_with(|c| c.set(c.get().max(size)));
    });
}

// SAFETY: every call is forwarded verbatim to the system allocator; the counters are thread-local
// `Cell`s of plain values, touched only on the allocating thread, and never read or write the memory
// being handed out.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(layout.size(), false, false);
        // SAFETY: forwarded as given.
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note(layout.size(), true, false);
        // SAFETY: forwarded as given.
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarded as given.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note(new_size, false, true);
        // SAFETY: forwarded as given.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

/// What one measured span cost on this thread.
#[derive(Debug, Clone, Copy)]
struct Cost {
    allocs: u64,
    reallocs: u64,
    bytes: u64,
    zeroed: u64,
    largest: u64,
}

/// The heap calls `f` makes on this thread.
fn measure<T>(f: impl FnOnce() -> T) -> (T, Cost) {
    for c in [&ALLOCS, &REALLOCS, &BYTES, &ZEROED, &LARGEST] {
        c.with(|c| c.set(0));
    }
    ARMED.with(|a| a.set(true));
    let out = f();
    ARMED.with(|a| a.set(false));
    let cost = Cost {
        allocs: ALLOCS.with(Cell::get),
        reallocs: REALLOCS.with(Cell::get),
        bytes: BYTES.with(Cell::get),
        zeroed: ZEROED.with(Cell::get),
        largest: LARGEST.with(Cell::get),
    };
    (out, cost)
}

// ── the instance and its pieces ──────────────────────────────────────────────────────────────

/// `Via::issue` requires services, but these tests answer through its closure alone.
fn unused_scratch_services() -> Services {
    let slots = HostSlots {
        size: std::mem::size_of::<HostSlots>() as u32,
        slots: SERVICES,
        ..zeroed()
    };
    let tables = HostTables {
        size: std::mem::size_of::<HostTables>() as u32,
        _reserved: 0,
        ctx: HostCtx::NONE,
        wake: None,
        conns: std::ptr::null(),
        services: &slots,
        io: std::ptr::null(),
    };
    // SAFETY: as `record_scratch_custody.rs`: both complete, aligned tables remain initialized and
    // unchanged throughout this call, and `Services::test_from_raw` copies the table before these
    // locals expire.
    unsafe { Services::test_from_raw(&tables) }
        .expect("the complete service table is present, with every slot unsupported")
}

const TICKET: Ticket = Ticket {
    slot: 9,
    generation: 1,
};

/// One piece's records calls on `plane`, as the door opens a piece.
fn piece<'h>(plane: &'h A2aDoor, host: &'h Host, services: Services) -> Via<'h> {
    Via::new(host, Some(services), TICKET, 0, &plane.grown).pooled(&plane.scratch)
}

/// The lend size of one records answer.
const ANSWER: usize = 8 * 1024;

/// A host write over the whole lend: `0xA5`, the canary at its very end (where a wipe sized to
/// a reported answer never reaches).
fn host_writes(lend: &mut [u8]) {
    lend.fill(0xA5);
    let at = lend.len() - SECRET.len();
    lend[at..].copy_from_slice(SECRET);
}

#[test]
fn a_records_piece_on_a_warm_instance_allocates_no_scratch() {
    let plane = A2aDoor::default();
    let host = Host::NONE;
    let services = unused_scratch_services();
    let run = || {
        let mut via = piece(&plane, &host, services);
        let read: Result<usize, Halt> = via.issue((ANSWER, 0), |_, _, lend, _| {
            lend.fill(0x5a);
            Poll::Ready(Ok(100))
        });
        drop(via);
        read
    };
    assert_eq!(run(), Ok(100), "the warm piece");
    let (read, cost) = measure(run);
    assert_eq!(read, Ok(100), "the measured piece");
    eprintln!("[alloc] a2a records piece, {ANSWER}-byte lend: {cost:?}");
    assert!(
        cost.largest < 4_096 && cost.bytes < ANSWER as u64 && cost.zeroed <= 1_024,
        "a records piece on a warm instance is over its budget (largest < 4096, bytes < {ANSWER}, \
         zeroed <= 1024): measured {cost:?}"
    );
}

#[test]
fn every_lent_byte_is_wiped_at_the_pieces_end_not_just_the_reported_answer() {
    let plane = A2aDoor::default();
    let host = Host::NONE;
    let services = unused_scratch_services();
    let probe = Probe::start();
    let mut via = piece(&plane, &host, services);
    let read: Result<usize, Halt> = via.issue((ANSWER, 0), |_, _, lend, _| {
        host_writes(lend);
        // The host reports 100 bytes of answer; it wrote all 8 KiB.
        Poll::Ready(Ok(100))
    });
    assert_eq!(read, Ok(100));
    drop(via);
    probe.checkpoint();
    drop(probe);
    the_next_piece_is_lent_zeroed(&plane, &host, services, ANSWER);
}

#[test]
fn a_short_answer_re_issued_larger_is_wiped_over_the_larger_lend() {
    let plane = A2aDoor::default();
    let host = Host::NONE;
    let services = unused_scratch_services();
    let probe = Probe::start();
    let mut via = piece(&plane, &host, services);
    let mut issued = 0;
    let read: Result<usize, Halt> = via.issue((4_096, 0), |_, _, lend, _| {
        issued += 1;
        host_writes(lend);
        if issued == 1 {
            assert_eq!(lend.len(), 4_096);
            Poll::Ready(Err(ServiceError::Short {
                bytes: 16_384,
                items: 0,
            }))
        } else {
            assert_eq!(
                lend.len(),
                16_384,
                "re-issued at the size the short answer named"
            );
            Poll::Ready(Ok(50))
        }
    });
    assert_eq!((read, issued), (Ok(50), 2));
    drop(via);
    probe.checkpoint();
    drop(probe);
    the_next_piece_is_lent_zeroed(&plane, &host, services, 16_384);
}

#[test]
fn a_failed_or_pending_answer_is_wiped_over_its_lend() {
    for pending in [false, true] {
        let plane = A2aDoor::default();
        let host = Host::NONE;
        let services = unused_scratch_services();
        let probe = Probe::start();
        let mut via = piece(&plane, &host, services);
        let read: Result<usize, Halt> = via.issue((ANSWER, 0), |_, _, lend, _| {
            host_writes(lend);
            if pending {
                Poll::Pending
            } else {
                Poll::Ready(Err(ServiceError::Broken))
            }
        });
        assert!(read.is_err(), "pending={pending}");
        drop(via);
        probe.checkpoint();
        drop(probe);
        the_next_piece_is_lent_zeroed(&plane, &host, services, ANSWER);
    }
}

/// The next piece on the instance is lent `len` bytes that are all zero.
fn the_next_piece_is_lent_zeroed(plane: &A2aDoor, host: &Host, services: Services, len: usize) {
    let mut via = piece(plane, host, services);
    let read: Result<(), Halt> = via.issue((len, 0), |_, _, lend, _| {
        assert!(
            lend.iter().all(|b| *b == 0),
            "a piece is lent a scratch another piece's host wrote into"
        );
        Poll::Ready(Ok(()))
    });
    assert_eq!(read, Ok(()));
}

// ── A2: a custody field is decoded into one guarded allocation ───────────────────────────────

fn field(len: usize) -> (Vec<u8>, Vec<u8>) {
    let body: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
    let mut wire = Vec::new();
    ::prost::encoding::encode_varint(len as u64, &mut wire);
    wire.extend_from_slice(&body);
    (wire, body)
}

/// Dev's decode: zero-fill `len`, then copy over it.
fn resize_then_copy(wire: &[u8]) -> Vec<u8> {
    use ::prost::bytes::Buf;
    let mut buf = wire;
    let len = ::prost::encoding::decode_varint(&mut buf).unwrap() as usize;
    let mut out = vec![0; len];
    buf.copy_to_slice(&mut out);
    out
}

fn merge(buf: &mut impl ::prost::bytes::Buf) -> Vec<u8> {
    let mut value = Vec::new();
    crate::proto::custody::prost::encoding::bytes::merge(
        ::prost::encoding::WireType::LengthDelimited,
        &mut value,
        buf,
        ::prost::encoding::DecodeContext::default(),
    )
    .expect("a whole field");
    value
}

#[test]
fn a_custody_field_from_a_split_buffer_is_one_allocation_of_its_length() {
    use ::prost::bytes::Buf;
    let (wire, body) = field(4_095);
    let (a, b) = wire.split_at(wire.len() / 2);
    let mut chained = a.chain(b);
    let (value, cost) = measure(|| merge(&mut chained));
    assert_eq!(value, body);
    eprintln!("[alloc] a2a custody merge, 4095-byte split field: {cost:?}");
    assert!(
        cost.allocs == 1 && cost.bytes == 4_095 && cost.reallocs == 0,
        "a custody field must be decoded into one guarded allocation of exactly its length, \
         with no intermediate copy: measured {cost:?}"
    );
}

#[test]
fn a_custody_field_decodes_the_bytes_the_zero_fill_decode_did() {
    use ::prost::bytes::Buf;
    for len in [0, 1, 4_095, 65_536] {
        let (wire, body) = field(len);
        assert_eq!(resize_then_copy(&wire), body);
        assert_eq!(merge(&mut &wire[..]), body, "contiguous, {len} bytes");
        for split in [1, wire.len() / 2, wire.len() - 1] {
            let (a, b) = wire.split_at(split);
            assert_eq!(
                merge(&mut a.chain(b)),
                body,
                "chained at {split}, {len} bytes"
            );
        }
    }
}
