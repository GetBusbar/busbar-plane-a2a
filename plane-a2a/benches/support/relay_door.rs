// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE RELAYED HOP'S COST, DRIVEN THROUGH THE DOOR'S OWN TABLE over the bench's scripted host
//! ([`crate::host`]: records, random bytes, signing and the conditional publication a task opening
//! crosses). `benches/relay.rs` owns the counting allocator and the clock.
//!
//! One iteration is one whole relayed unit: `arrive`, the kernel's ATTEMPT piece, the caller's
//! body, and the far end's answer (each followed by `more` re-calls until written), over
//! host-lent buffers reused across iterations as the kernel reuses its own. Allocations and
//! thread CPU are counted only inside the door's crossings (the host's service callbacks run
//! inside them and are counted too; they are the same before and after any door change).

use busbar_contract::abi::mechanism::call::{Field, OutHead, Outcome, Span, FLAG_RESUME};
use busbar_contract::abi::mechanism::lifecycle::{slot as life, ReleaseIn};
use busbar_contract::abi::mechanism::ticket::Ticket;
use busbar_contract::abi::plane::{
    slot, ArriveIn, ArriveOut, OnPieceIn, OnPieceOut, OutField, RecordWrite, UnitCount,
    FROM_CALLER, FROM_FAR_END, FROM_KERNEL, PIECE_HAS_STATUS, PIECE_LAST,
};
use busbar_contract::abi::sdk::door::abi_str;

use crate::counting;
use crate::host::{
    apply, connect, head, lifecycle, octets, open, ops, out_head, script, store, str_of, ticket, z,
    Door, AGENT_CLAIM, ALICE, CARD,
};

/// What the harness measures, around the door's crossings only.
struct Meter {
    /// Count allocations inside crossings.
    counting: bool,
    /// Thread CPU spent inside crossings.
    cpu_ns: u64,
}

impl Meter {
    /// Run one crossing `f`, timing it and (when on) counting its allocations.
    fn cross<T>(&mut self, f: impl FnOnce() -> T) -> T {
        let t = crate::thread_ns();
        if self.counting {
            counting::counting(true);
        }
        let r = f();
        if self.counting {
            counting::counting(false);
        }
        self.cpu_ns += crate::thread_ns() - t;
        r
    }
}

/// The lent buffers of one `on_piece`, reused across calls.
struct Lent {
    reply: Vec<u8>,
    fields: Vec<OutField>,
    arena: Vec<u8>,
    records: Vec<RecordWrite>,
    units: Vec<UnitCount>,
    extensions: Vec<u8>,
    /// An FNV-1a fold of what the door wrote, when `check` is on.
    sum: u64,
    check: bool,
}

impl Lent {
    /// Fresh buffers, the reply `cap` bytes.
    fn new(cap: usize) -> Self {
        Self {
            reply: vec![0; cap],
            fields: vec![z(); 16],
            arena: vec![0; 1 << 14],
            records: vec![z(); 16],
            units: vec![z(); 8],
            extensions: Vec::new(),
            sum: 0xcbf2_9ce4_8422_2325,
            check: false,
        }
    }

    /// Fold `bytes` into the checksum, when `check` is on.
    fn fold(&mut self, bytes: &[u8]) {
        if self.check {
            for b in bytes {
                self.sum = (self.sum ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3);
            }
        }
    }
}

/// One piece as the kernel pushes it.
#[derive(Clone, Copy)]
struct Given<'a> {
    from: u32,
    flags: u32,
    attempt: u32,
    member: &'a [u8],
    status: u32,
    bytes: &'a [u8],
}

impl Given<'_> {
    /// The caller's whole body.
    fn caller(bytes: &[u8]) -> Given<'_> {
        Given {
            from: FROM_CALLER,
            flags: PIECE_LAST,
            attempt: 0,
            member: b"",
            status: 0,
            bytes,
        }
    }

    /// A re-call after `more = 1` from `from`: no bytes, no flags, no attempt.
    fn more(from: u32) -> Given<'static> {
        Given {
            from,
            flags: 0,
            attempt: 0,
            member: b"",
            status: 0,
            bytes: b"",
        }
    }

    /// The kernel's ATTEMPT naming `member`.
    fn attempt(member: &[u8]) -> Given<'_> {
        Given {
            from: FROM_KERNEL,
            flags: 0,
            attempt: 1,
            member,
            status: 0,
            bytes: b"",
        }
    }

    /// The far end's whole answer, `bytes` at HTTP `status`, in one last piece.
    fn far_end(status: u32, bytes: &[u8]) -> Given<'_> {
        Given {
            from: FROM_FAR_END,
            flags: PIECE_HAS_STATUS | PIECE_LAST,
            attempt: 0,
            member: b"",
            status,
            bytes,
        }
    }
}

/// The extensions an answer carried, copied, its lease (if any) released.
fn copied_extensions(door: &Door, answer_head: &OutHead) -> Vec<u8> {
    let ext = answer_head.extensions;
    if ext.len == 0 {
        return Vec::new();
    }
    // SAFETY: copied while the answer's lease is live, before RELEASE.
    let bytes = unsafe { std::slice::from_raw_parts(ext.ptr, ext.len) }.to_vec();
    if answer_head.lease != 0 {
        let input = ReleaseIn {
            head: head::<ReleaseIn>(life::RELEASE, Ticket::NONE),
            lease: answer_head.lease,
        };
        let mut output = out_head::<OutHead>();
        let f = lifecycle().release.expect("release");
        // SAFETY: the door's own RELEASE over the exact live lease this instance returned.
        let result = unsafe {
            f(
                door.instance,
                std::ptr::from_ref(&input).cast(),
                std::ptr::from_mut(&mut output).cast(),
            )
        };
        assert_eq!(result.outcome(), Outcome::Ready, "the lease is released");
    }
    bytes
}

/// `arrive` of case `c`'s call as `unit`.
fn arrive_on(door: &Door, unit: u64, c: &Case, meter: &mut Meter) -> Outcome {
    let mut i: ArriveIn = z();
    i.head = head::<ArriveIn>(slot::ARRIVE, Ticket::NONE);
    i.unit = unit;
    i.claim = AGENT_CLAIM;
    i.target = str_of(c.target.as_bytes());
    i.method = str_of(b"POST");
    i.body = octets(c.call);
    (i.fields, i.fields_len) = (JSON.as_ptr(), JSON.len());
    let mut units = [z::<UnitCount>(); 8];
    (i.units_buf, i.units_cap) = (units.as_mut_ptr(), units.len());
    let mut o: ArriveOut = z();
    o.head = out_head::<ArriveOut>();
    let f = ops().arrive.expect("arrive");
    // SAFETY: the door's own slot over an `in` and an `out` laid out as its ABI states, live for
    // the call.
    let ret = meter.cross(|| unsafe {
        f(
            door.instance,
            std::ptr::from_ref(&i).cast(),
            std::ptr::from_mut(&mut o).cast(),
        )
    });
    assert_eq!(o.refusal_status, 0, "{}: the arrival is admitted", c.name);
    ret.outcome()
}

/// One piece through the host's conditional publication, then `more` re-calls until the door
/// has written all it has.
fn piece(door: &Door, unit: u64, given: Given<'_>, lent: &mut Lent, meter: &mut Meter) -> Outcome {
    let f = ops().on_piece.expect("on_piece");
    let mut g = given;
    for _ in 0..4096 {
        let mut i: OnPieceIn = z();
        i.head = head::<OnPieceIn>(slot::ON_PIECE, ticket(unit));
        i.unit = unit;
        (i.from, i.flags, i.attempt_no) = (g.from, g.flags, g.attempt);
        i.status_code = g.status;
        i.member = str_of(g.member);
        i.bytes = octets(g.bytes);
        i.caller_ref = str_of(ALICE);
        (i.reply_buf, i.reply_cap) = (lent.reply.as_mut_ptr(), lent.reply.len());
        (i.fields_buf, i.fields_cap) = (lent.fields.as_mut_ptr(), lent.fields.len());
        (i.arena_buf, i.arena_cap) = (lent.arena.as_mut_ptr(), lent.arena.len());
        (i.records_buf, i.records_cap) = (lent.records.as_mut_ptr(), lent.records.len());
        (i.units_buf, i.units_cap) = (lent.units.as_mut_ptr(), lent.units.len());
        lent.extensions = script(|s| s.conditional.begin(ticket(unit)));
        i.head.extensions = octets(&lent.extensions);
        let mut o: OnPieceOut;
        let outcome = loop {
            o = z();
            o.head = out_head::<OnPieceOut>();
            // SAFETY: as `arrive_on`; every lent buffer outlives the call.
            let outcome = meter
                .cross(|| unsafe {
                    f(
                        door.instance,
                        std::ptr::from_ref(&i).cast(),
                        std::ptr::from_mut(&mut o).cast(),
                    )
                })
                .outcome();
            let ext = copied_extensions(door, &o.head);
            let short = outcome == Outcome::Failed
                && (o.fields_needed as usize > lent.fields.len()
                    || o.arena_needed as usize > lent.arena.len()
                    || o.records_needed as usize > lent.records.len()
                    || o.units_needed as usize > lent.units.len());
            match script(|s| s.conditional.returned(ticket(unit), outcome, short, &ext)) {
                Some(next) => {
                    lent.extensions = next;
                    i.head.extensions = octets(&lent.extensions);
                    i.head.flags |= FLAG_RESUME;
                }
                None => break outcome,
            }
        };
        if outcome != Outcome::Ready {
            if std::env::var_os("BUSBAR_BENCH_DEBUG").is_some() {
                eprintln!(
                    "piece from={} outcome={outcome:?} fields_needed={} arena_needed={}",
                    g.from, o.fields_needed, o.arena_needed
                );
            }
            return outcome;
        }
        apply(&lent.records[..o.records_written as usize], &lent.arena);
        if lent.check {
            fold_answer(lent, &o);
        }
        if o.more == 0 {
            return outcome;
        }
        g = Given::more(given.from);
    }
    Outcome::Fault
}

/// Fold everything one READY `on_piece` wrote: the reply window, the arena spans its fields and
/// records name, its units, its status and flags.
fn fold_answer(lent: &mut Lent, o: &OnPieceOut) {
    let emitted = (o.emitted as usize).min(lent.reply.len());
    let reply = std::mem::take(&mut lent.reply);
    lent.fold(&reply[..emitted]);
    lent.reply = reply;
    let spans: Vec<Span> = lent.fields[..(o.fields_written as usize).min(16)]
        .iter()
        .flat_map(|f| [f.name, f.value])
        .chain(
            lent.records[..(o.records_written as usize).min(16)]
                .iter()
                .flat_map(|r| [r.key, r.value]),
        )
        .collect();
    let arena = std::mem::take(&mut lent.arena);
    let dump = std::env::var_os("BUSBAR_BENCH_DUMP").is_some();
    if dump {
        eprintln!(
            "reply[{}] {}",
            o.reply_status,
            String::from_utf8_lossy(&lent.reply[..emitted])
        );
    }
    for s in spans {
        let bytes = &arena[s.offset as usize..(s.offset + s.len) as usize];
        if dump {
            eprintln!("  arena {}", String::from_utf8_lossy(bytes));
        }
        lent.fold(bytes);
    }
    lent.arena = arena;
    let units: Vec<u8> = lent.units[..(o.units_written as usize).min(8)]
        .iter()
        .flat_map(|u| [u64::from(u.class), u.amount])
        .flat_map(u64::to_le_bytes)
        .collect();
    lent.fold(&units);
    lent.fold(&o.reply_status.to_le_bytes());
    lent.fold(&o.flags.to_le_bytes());
}

/// One case: its name, the target its arrival claims, the caller's body, the far end's answer,
/// and the reply buffer's size.
struct Case {
    name: &'static str,
    target: &'static str,
    call: &'static [u8],
    answer: &'static [u8],
    cap: usize,
}

/// One whole relayed unit.
fn relay(door: &Door, unit: u64, c: &Case, lent: &mut Lent, meter: &mut Meter) {
    assert_eq!(
        arrive_on(door, unit, c, meter),
        Outcome::Ready,
        "{}",
        c.name
    );
    for (what, given) in [
        ("attempt", Given::attempt(b"vendor")),
        ("caller", Given::caller(c.call)),
        ("far end", Given::far_end(200, c.answer)),
    ] {
        assert_eq!(
            piece(door, unit, given, lent, meter),
            Outcome::Ready,
            "{} {what}",
            c.name
        );
    }
}

/// The caller's head: a JSON body.
const JSON: &[Field] = &[Field {
    name: abi_str("content-type"),
    value: abi_str("application/json"),
}];

/// A `message/send` of one short text part.
const SEND: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"role":"user","messageId":"m-1","contextId":"ctx-7","parts":[{"kind":"text","text":"What is the weather in Lisbon tomorrow?"}]}}}"#;
/// The agent answers a completed task, with one artifact and the history.
const TASK_ANSWER: &[u8] = br#"{"jsonrpc":"2.0","id":1,"result":{"kind":"task","id":"task-1","contextId":"ctx-7","status":{"state":"completed","timestamp":"2026-11-13T10:00:00Z"},"artifacts":[{"artifactId":"a-1","name":"forecast","parts":[{"kind":"text","text":"Sunny, 21C, light wind from the north-west."}]}],"history":[{"role":"user","messageId":"m-1","contextId":"ctx-7","parts":[{"kind":"text","text":"What is the weather in Lisbon tomorrow?"}]}]}}"#;
/// The agent answers a message.
const MESSAGE_ANSWER: &[u8] = br#"{"jsonrpc":"2.0","id":1,"result":{"kind":"message","role":"agent","messageId":"r-1","contextId":"ctx-7","parts":[{"kind":"text","text":"Sunny, 21C, light wind from the north-west."}]}}"#;
/// The agent answers a JSON-RPC error.
const ERROR_ANSWER: &[u8] =
    br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"Invalid params"}}"#;
/// The extended-card read addressed to the agent: a task-less relayed hop.
const CARD_READ: &[u8] =
    br#"{"jsonrpc":"2.0","id":1,"method":"agent/getAuthenticatedExtendedCard"}"#;

/// `s`, for the rest of the run.
fn leak(s: String) -> &'static [u8] {
    s.into_bytes().leak()
}

/// At least `n` bytes of JSON-escaped prose.
fn prose(n: usize) -> String {
    let line = "The quick brown fox jumps over the lazy dog; \\\"quoted\\\" text.\\n";
    let mut s = String::with_capacity(n + line.len());
    while s.len() < n {
        s.push_str(line);
    }
    s
}

/// A `message/send` whose text is `n` bytes of prose.
fn big_send(n: usize) -> &'static [u8] {
    leak(format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"message/send","params":{{"message":{{"role":"user","messageId":"m-1","contextId":"ctx-7","parts":[{{"kind":"text","text":"{}"}}]}}}}}}"#,
        prose(n)
    ))
}

/// A completed task whose artifact is `n` bytes of prose.
fn big_answer(n: usize) -> &'static [u8] {
    leak(format!(
        r#"{{"jsonrpc":"2.0","id":1,"result":{{"kind":"task","id":"task-1","contextId":"ctx-7","status":{{"state":"completed"}},"artifacts":[{{"artifactId":"a-1","parts":[{{"kind":"text","text":"{}"}}]}}]}}}}"#,
        prose(n)
    ))
}

/// Every case, in the order they run.
fn cases() -> Vec<Case> {
    let case = |name, call, answer, cap| Case {
        name,
        target: "/a2a/agents/vendor",
        call,
        answer,
        cap,
    };
    let card = leak(format!(r#"{{"jsonrpc":"2.0","id":1,"result":{CARD}}}"#));
    vec![
        case("card_read", CARD_READ, card, 1 << 16),
        case("send_task", SEND, TASK_ANSWER, 1 << 16),
        case("send_message", SEND, MESSAGE_ANSWER, 1 << 16),
        case("send_error", SEND, ERROR_ANSWER, 1 << 16),
        case("send_task_cap64", SEND, TASK_ANSWER, 64),
        case("send_8k_call", big_send(8 << 10), MESSAGE_ANSWER, 1 << 16),
        case("send_16k_answer", SEND, big_answer(16 << 10), 1 << 16),
        case("send_256k_answer", SEND, big_answer(256 << 10), 1 << 16),
    ]
}

/// Runs every case (or those whose name contains the first non-flag argument) and prints, per
/// relayed unit: allocations, bytes allocated, bytes still held afterwards, thread CPU inside
/// the door (least of 7 batches) and the answer checksum.
pub(crate) fn run() {
    let filter: Option<String> = std::env::args().skip(1).find(|a| !a.starts_with('-'));
    let iters: u64 = std::env::var("BUSBAR_BENCH_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2000);
    let door = open();
    assert_eq!(
        connect(&door, "vendor"),
        200,
        "connect holds the agent's card"
    );
    let held = store().clone();
    // The host's state is reset after every unit, outside the measured crossings, so a unit
    // never pays for the ones before it.
    let reset = || {
        (*store()).clone_from(&held);
        script(|s| s.conditional = Default::default());
    };
    let mut unit = 0_u64;
    let mut next = || {
        unit = unit % 1_000_000 + 1;
        2_000 + unit
    };
    let mut meter = Meter {
        counting: false,
        cpu_ns: 0,
    };
    let cases = cases();
    if let Ok(spec) = std::env::var("BUSBAR_BENCH_PROF") {
        let (name, n) = spec.split_once(':').expect("<case>:<n>");
        let n: u64 = n.parse().expect("a count");
        let c = cases.iter().find(|c| c.name == name).expect("a case");
        let mut lent = Lent::new(c.cap);
        for _ in 0..n {
            relay(&door, next(), c, &mut lent, &mut meter);
            reset();
        }
        return;
    }
    let titles = ["case", "allocs", "bytes", "held", "cpu ns", "answer sum"];
    println!(
        "{:<20} {:>9} {:>11} {:>10} {:>11} {:>18}",
        titles[0], titles[1], titles[2], titles[3], titles[4], titles[5]
    );
    for c in &cases {
        if filter.as_deref().is_some_and(|f| !c.name.contains(f)) {
            continue;
        }
        let mut lent = Lent::new(c.cap);
        for _ in 0..64 {
            relay(&door, next(), c, &mut lent, &mut meter);
            reset();
        }
        if std::env::var_os("BUSBAR_BENCH_SITES").is_some() {
            eprintln!("== {}", c.name);
            counting::sites(true);
            meter.counting = true;
            relay(&door, next(), c, &mut lent, &mut meter);
            meter.counting = false;
            counting::sites(false);
            reset();
        }
        let n = 200_u64;
        counting::start();
        counting::counting(false);
        meter.counting = true;
        for _ in 0..n {
            relay(&door, next(), c, &mut lent, &mut meter);
            reset();
        }
        meter.counting = false;
        let (allocs, bytes, still) = counting::stop();
        let mut best = u64::MAX;
        for _ in 0..7 {
            meter.cpu_ns = 0;
            for _ in 0..iters {
                relay(&door, next(), c, &mut lent, &mut meter);
                reset();
            }
            best = best.min(meter.cpu_ns / iters);
        }
        let mut one = Lent::new(c.cap);
        one.check = true;
        relay(&door, next(), c, &mut one, &mut meter);
        reset();
        println!(
            "{:<20} {:>9.1} {:>11.0} {:>10.0} {best:>11}   {:016x}",
            c.name,
            allocs as f64 / n as f64,
            bytes as f64 / n as f64,
            still as f64 / n as f64,
            one.sum
        );
    }
}
