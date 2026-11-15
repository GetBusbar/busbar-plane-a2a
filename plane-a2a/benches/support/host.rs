// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE BENCH'S SCRIPTED HOST: the services, the connector and the store a relayed hop crosses,
//! and the door opened over them. The same answers the door-driven tests' scripted host gives on
//! its happy path (`tests/support/push_lifecycle_cases.rs` over `tests/unit_lifetime.rs`), with
//! none of their failure switches or bookkeeping; the conditional publication is
//! [`crate::conditional`].

use std::os::raw::c_void;
use std::sync::{Mutex, MutexGuard, PoisonError};

use busbar_contract::abi::host::conn::connector::{
    ConnectorSlots, ReplyIn, ReplyPiece, RequestIn, REPLY_BODY, REPLY_END, REPLY_HEAD,
    SERVICES as CONN_SERVICES,
};
use busbar_contract::abi::host::service::{
    ClockNowIn, DestJudgeIn, HostSlots, ItemSpan, RandomFillIn, RecordsGetIn, RecordsListIn,
    ServiceOut, SignIn, CLAIM_WON, DEST_ALLOWED, DISTRUST_NONE, ENTITLED, FOUND,
    SERVICES as HOST_SERVICES, SIGNED_VERIFIED, TRUST_DECIDED_SERVING, TRUST_NEW,
};
use busbar_contract::abi::mechanism::call::{
    AbiStr, Blob, Field, InHead, OutHead, Outcome, RawOutcome, Span, BLOB_OCTETS,
};
use busbar_contract::abi::mechanism::check::SPAN_ABSENT;
use busbar_contract::abi::mechanism::lifecycle::{slot as life, OpenIn, OpsHead};
use busbar_contract::abi::mechanism::ticket::{HostCtx, HostTables, Ticket};
use busbar_contract::abi::plane::{
    slot, Ops, OutField, PlaneOpenIn, PlaneOpenOut, RecordWrite, ServeIn, ServeOut,
};

/// `records::HELD_KINDS`: the host-record kinds the door's tail states, in order.
pub(crate) const HELD_KINDS: &[&str] = &[
    "task",
    "task_event",
    "push_config",
    "card",
    "card_approval",
    "task_quota",
];

/// The claim (`statement::ROUTES` index) of `POST /a2a/agents/{agent_id}`, one fronted agent's
/// endpoint.
pub(crate) const AGENT_CLAIM: u32 = 14;

/// One fronted agent, `unpinned`.
const SECTION: &[u8] =
    br#"{"vendor": {"url": "https://vendor.example/agent", "pin": {"mechanism": "unpinned"}}}"#;

/// The agent's card: unsigned (its registration is `unpinned`), one skill.
pub(crate) const CARD: &str = r#"{"protocolVersion":"0.3.0","name":"vendor","description":"a vendor agent","url":"https://vendor.example/agent","supportedInterfaces":[{"url":"https://vendor.example/agent","protocolBinding":"JSONRPC","protocolVersion":"0.3"}],"version":"1","capabilities":{},"defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"],"skills":[{"id":"quote","name":"quote","description":"quotes","tags":["quote"]}]}"#;

/// The caller's opaque reference, as the kernel lends it.
pub(crate) const ALICE: &[u8] = b"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";

/// THE STORE the host keeps for the plane: what the plane's answers wrote, as
/// `(kind, key, value)`, the last write of a key standing.
static STORE: Mutex<Vec<(String, String, Vec<u8>)>> = Mutex::new(Vec::new());

/// The store, locked.
pub(crate) fn store() -> MutexGuard<'static, Vec<(String, String, Vec<u8>)>> {
    STORE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The host's scripted state beyond the store.
#[derive(Default)]
pub(crate) struct Script {
    /// The conditional publication the door's task writes cross.
    pub(crate) conditional: crate::conditional::Host,
    /// The last `random.fill` byte handed out.
    random: u8,
}

/// The script, once [`open`] set it.
static SCRIPT: Mutex<Option<Script>> = Mutex::new(None);

/// Run `f` over the script.
pub(crate) fn script<T>(f: impl FnOnce(&mut Script) -> T) -> T {
    f(SCRIPT
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_mut()
        .expect("the host is open"))
}

/// An ABI string's bytes as text (empty when absent).
fn text(s: AbiStr) -> String {
    if s.is_empty() {
        return String::new();
    }
    // SAFETY: every caller passes a live ABI string during its call.
    String::from_utf8_lossy(unsafe { std::slice::from_raw_parts(s.ptr(), s.len()) }).into_owned()
}

/// All-zero plain C data.
pub(crate) fn z<T>() -> T {
    // SAFETY: every `in`/`out` here is plain C data; all-zero is a valid value of each.
    unsafe { std::mem::zeroed() }
}

/// `s` as an ABI string.
pub(crate) fn str_of(s: &[u8]) -> AbiStr {
    // SAFETY: `s` is a fixture or a buffer that outlives the call its `in` is lent to.
    unsafe { AbiStr::from_raw_parts(s.as_ptr(), s.len()) }
}

/// `b` as an octets blob.
pub(crate) fn octets(b: &[u8]) -> Blob {
    // SAFETY: as `str_of`.
    unsafe { Blob::from_raw_parts(b.as_ptr(), b.len(), BLOB_OCTETS, 0) }
}

/// The head of an `in` of type `T` for `op` on `ticket`.
pub(crate) fn head<T>(op: u32, ticket: Ticket) -> InHead {
    InHead {
        size: std::mem::size_of::<T>() as u32,
        op,
        ticket,
        ..z()
    }
}

/// The head of an `out` of type `T`.
pub(crate) fn out_head<T>() -> OutHead {
    OutHead {
        size: std::mem::size_of::<T>() as u32,
        ..z()
    }
}

/// The door's plane-kind ops.
pub(crate) fn ops() -> &'static Ops {
    // SAFETY: the door is a `'static` table whose ops are the plane kind's.
    unsafe { &*(*busbar_plane_a2a::door()).ops().cast::<Ops>() }
}

/// The door's lifecycle ops.
pub(crate) fn lifecycle() -> &'static OpsHead {
    &ops().head
}

/// The unit's own ticket, as the kernel hands every one of its pieces.
pub(crate) fn ticket(unit: u64) -> Ticket {
    Ticket {
        slot: u32::try_from(unit).expect("a unit fits its ticket slot"),
        generation: 1,
    }
}

/// Write a service's answer.
fn answer(out: *mut ServiceOut, outcome: Outcome, value: u64, len: u64) -> RawOutcome {
    // SAFETY: the SDK's `out`, live for the call.
    unsafe {
        out.write(ServiceOut {
            size: std::mem::size_of::<ServiceOut>() as u32,
            outcome: RawOutcome::of(outcome),
            value,
            len,
            exited: 0,
            _reserved: [0; 2],
            items: 0,
            needed_bytes: 0,
            needed_items: 0,
            error: AbiStr::ABSENT,
        });
    }
    RawOutcome::of(outcome)
}

/// A SHORT answer: the payload the caller must lend next time.
fn short(out: *mut ServiceOut, bytes: usize, items: usize) -> RawOutcome {
    let result = answer(out, Outcome::Failed, 0, 0);
    // SAFETY: the live `out`; no payload was written on this path.
    unsafe {
        (*out).needed_bytes = bytes as u64;
        (*out).needed_items = items as u64;
    }
    result
}

/// A READY answer of `len` payload bytes over `items` spans.
fn ready_items(out: *mut ServiceOut, value: u64, len: usize, items: usize) -> RawOutcome {
    let result = answer(out, Outcome::Ready, value, len as u64);
    // SAFETY: the live `out`; its payload and spans were just written.
    unsafe {
        (*out).items = items as u64;
    }
    result
}

/// `clock.now`: a fixed wall clock past every fixture's timestamps.
extern "C" fn clock_now(_: HostCtx, input: *const c_void, out: *mut ServiceOut) -> RawOutcome {
    // SAFETY: the SDK lends a `ClockNowIn` and its live reading slot.
    let i = unsafe { input.cast::<ClockNowIn>().read() };
    // SAFETY: as above.
    unsafe {
        (*i.reading).wall_ns = 1_800_000_000_000_000_000;
        (*i.reading).mono_ns = 5_000_000_000;
    }
    answer(out, Outcome::Ready, 0, 0)
}

/// `records.get`: the conditional host's replayed read of the store.
extern "C" fn records_get(_: HostCtx, input: *const c_void, out: *mut ServiceOut) -> RawOutcome {
    // SAFETY: the SDK lends a `RecordsGetIn` and its stated output buffers.
    let i = unsafe { input.cast::<RecordsGetIn>().read() };
    let row = script(|s| s.conditional.get(i.head, &text(i.kind), &text(i.key)));
    let Some(row) = row else {
        return answer(out, Outcome::Ready, 0, 0);
    };
    if row.len() > i.into.cap || i.into.spans_cap < 1 {
        return short(out, row.len(), 1);
    }
    // SAFETY: both output capacities were checked above; the SDK lends the byte and span regions
    // exclusively for this synchronous call.
    unsafe {
        std::ptr::copy_nonoverlapping(row.as_ptr(), i.into.buf, row.len());
        i.into.spans.write(ItemSpan {
            key: Span {
                offset: SPAN_ABSENT,
                len: 0,
            },
            value: Span {
                offset: 0,
                len: u32::try_from(row.len()).expect("a record fits its span"),
            },
        });
    }
    ready_items(out, FOUND, row.len(), 1)
}

/// `records.list`: the conditional host's replayed page of the store.
extern "C" fn records_list(_: HostCtx, input: *const c_void, out: *mut ServiceOut) -> RawOutcome {
    // SAFETY: the SDK lends a `RecordsListIn` during the call.
    let i = unsafe { input.cast::<RecordsListIn>().read() };
    let limit = if i.limit == 0 {
        usize::MAX
    } else {
        i.limit as usize
    };
    let rows = script(|s| {
        s.conditional.list(
            i.head,
            &text(i.kind),
            &text(i.prefix),
            &text(i.after),
            limit,
        )
    });
    let needed: usize = rows.iter().map(|(k, v)| k.len() + v.len()).sum();
    if needed > i.into.cap || rows.len() > i.into.spans_cap {
        return short(out, needed, rows.len());
    }
    let mut at = 0;
    for (n, (key, value)) in rows.iter().enumerate() {
        // SAFETY: the SDK's live buffers fit the checked complete page.
        unsafe {
            std::ptr::copy_nonoverlapping(key.as_ptr(), i.into.buf.add(at), key.len());
            std::ptr::copy_nonoverlapping(
                value.as_ptr(),
                i.into.buf.add(at + key.len()),
                value.len(),
            );
            i.into.spans.add(n).write(ItemSpan {
                key: Span {
                    offset: at as u32,
                    len: key.len() as u32,
                },
                value: Span {
                    offset: (at + key.len()) as u32,
                    len: value.len() as u32,
                },
            });
        }
        at += key.len() + value.len();
    }
    ready_items(out, 0, at, rows.len())
}

/// `records.claim`: every claim is won.
extern "C" fn records_claim(_: HostCtx, _: *const c_void, out: *mut ServiceOut) -> RawOutcome {
    answer(out, Outcome::Ready, CLAIM_WON, 0)
}

/// `sign`: a fixed key id and signature.
extern "C" fn sign(_: HostCtx, input: *const c_void, out: *mut ServiceOut) -> RawOutcome {
    // SAFETY: the SDK lends a `SignIn` and its writable buffers.
    let i = unsafe { input.cast::<SignIn>().read() };
    let key = b"fixture";
    let signature = [7u8; 64];
    if i.into.cap < key.len() + signature.len() || i.into.spans_cap < 1 {
        return answer(out, Outcome::Failed, 0, 0);
    }
    // SAFETY: both output capacities were checked above.
    unsafe {
        std::ptr::copy_nonoverlapping(key.as_ptr(), i.into.buf, key.len());
        std::ptr::copy_nonoverlapping(
            signature.as_ptr(),
            i.into.buf.add(key.len()),
            signature.len(),
        );
        i.into.spans.write(ItemSpan {
            key: Span {
                offset: 0,
                len: key.len() as u32,
            },
            value: Span {
                offset: key.len() as u32,
                len: signature.len() as u32,
            },
        });
    }
    ready_items(out, 0, key.len() + signature.len(), 1)
}

/// `random.fill`: one counter byte per call, replayed on a resumed call.
extern "C" fn random_fill(_: HostCtx, input: *const c_void, out: *mut ServiceOut) -> RawOutcome {
    // SAFETY: the SDK lends a `RandomFillIn` and its declared byte region.
    let i = unsafe { input.cast::<RandomFillIn>().read() };
    let value = script(|s| {
        s.random = s.random.wrapping_add(1);
        s.conditional.random(i.head, s.random)
    });
    if i.into.cap < i.len as usize {
        return answer(out, Outcome::Failed, 0, 0);
    }
    // SAFETY: the capacity was checked above.
    unsafe {
        std::ptr::write_bytes(i.into.buf, value, i.len as usize);
    }
    answer(out, Outcome::Ready, 0, i.len)
}

/// `dest.judge`: every destination is allowed, at one public address.
extern "C" fn dest_judge(_: HostCtx, input: *const c_void, out: *mut ServiceOut) -> RawOutcome {
    // SAFETY: the SDK lends a `DestJudgeIn` and its writable address and span regions.
    let i = unsafe { input.cast::<DestJudgeIn>().read() };
    let address = b"93.184.216.34";
    if i.into.cap < address.len() || i.into.spans_cap < 1 {
        return short(out, address.len(), 1);
    }
    // SAFETY: both output capacities were checked above.
    unsafe {
        std::ptr::copy_nonoverlapping(address.as_ptr(), i.into.buf, address.len());
        i.into.spans.write(ItemSpan {
            key: Span {
                offset: 0,
                len: address.len() as u32,
            },
            value: Span {
                offset: SPAN_ABSENT,
                len: 0,
            },
        });
    }
    ready_items(out, DEST_ALLOWED, address.len(), 1)
}

/// `entitlement.check`: every caller is entitled.
extern "C" fn entitled(_: HostCtx, _: *const c_void, out: *mut ServiceOut) -> RawOutcome {
    answer(out, Outcome::Ready, ENTITLED, 0)
}

/// `trust.serves`: no key is distrusted.
extern "C" fn serves(_: HostCtx, _: *const c_void, out: *mut ServiceOut) -> RawOutcome {
    answer(out, Outcome::Ready, DISTRUST_NONE, 0)
}

/// `trust.verify`: every card's signatures verify.
extern "C" fn verified(_: HostCtx, _: *const c_void, out: *mut ServiceOut) -> RawOutcome {
    answer(out, Outcome::Ready, SIGNED_VERIFIED, 0)
}

/// `trust.sight`: the kernel records a new sighting.
extern "C" fn sighted(_: HostCtx, _: *const c_void, out: *mut ServiceOut) -> RawOutcome {
    answer(out, Outcome::Ready, TRUST_NEW, 0)
}

/// `trust.decide`: the key serves.
extern "C" fn decided(_: HostCtx, _: *const c_void, out: *mut ServiceOut) -> RawOutcome {
    answer(out, Outcome::Ready, TRUST_DECIDED_SERVING, 0)
}

/// The host services the door is lent.
fn host_slots() -> HostSlots {
    HostSlots {
        size: std::mem::size_of::<HostSlots>() as u32,
        slots: HOST_SERVICES,
        clock_now: Some(clock_now),
        records_get: Some(records_get),
        records_list: Some(records_list),
        records_claim: Some(records_claim),
        dest_judge: Some(dest_judge),
        sign: Some(sign),
        unit_nest: None,
        work_open: None,
        work_find: None,
        work_settle: None,
        work_resume: None,
        work_status: None,
        trust_sight: Some(sighted),
        trust_due: None,
        verify_lookup: None,
        verify_store: None,
        entitlement_check: Some(entitled),
        content_scan: None,
        hook_call: None,
        random_fill: Some(random_fill),
        need_admit: None,
        trust_verify: Some(verified),
        records_secret: None,
        disk_append: None,
        snapshot_read: None,
        trust_sight_item: None,
        trust_serves: Some(serves),
        trust_decide: Some(decided),
        trust_state: None,
        session_emit: None,
        auth_call: None,
        unit_hand_in: None,
        unit_refuse: None,
        ticket_mint: None,
        ticket_take: None,
        outbound_authorize: None,
        hook_child: None,
        directory_get: None,
        directory_lookup: None,
        directory_scan: None,
        directory_count: None,
        directory_create: None,
        directory_apply: None,
        directory_delete: None,
    }
}

/// How far each open exchange's reply has been read: the head, the card, then the end.
static WIRES: Mutex<Vec<(u64, u8)>> = Mutex::new(Vec::new());

/// The open exchanges, locked.
fn wires() -> MutexGuard<'static, Vec<(u64, u8)>> {
    WIRES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `establish`: a fresh exchange.
extern "C" fn establish(_: HostCtx, _: *const c_void, out: *mut ServiceOut) -> RawOutcome {
    let mut open = wires();
    let id = open.iter().map(|(id, _)| *id).max().unwrap_or(0) + 1;
    open.push((id, 0));
    answer(out, Outcome::Ready, id, 0)
}

/// `write_request`: every request piece is taken whole.
extern "C" fn write_request(_: HostCtx, input: *const c_void, out: *mut ServiceOut) -> RawOutcome {
    // SAFETY: the SDK hands a `RequestIn` over its own bytes and descriptor.
    let i = unsafe { input.cast::<RequestIn>().read() };
    answer(out, Outcome::Ready, 0, i.len as u64)
}

/// `read_reply`: the agent answers its card, as JSON, then ends.
extern "C" fn read_reply(_: HostCtx, input: *const c_void, out: *mut ServiceOut) -> RawOutcome {
    // SAFETY: the SDK hands a `ReplyIn` over its own buffer and descriptor slot.
    let i = unsafe { input.cast::<ReplyIn>().read() };
    // SAFETY: as above.
    let buf = unsafe { std::slice::from_raw_parts_mut(i.buf, i.len) };
    let mut open = wires();
    let Some((_, step)) = open.iter_mut().find(|(id, _)| *id == i.stream) else {
        return answer(out, Outcome::Failed, 0, 0);
    };
    let (piece, n) = match *step {
        0 => {
            let block = b"content-type: application/json\r\n";
            buf[..block.len()].copy_from_slice(block);
            (
                ReplyPiece {
                    kind: REPLY_HEAD,
                    code: 200,
                    fields: busbar_contract::abi::transport::FrameSpan {
                        offset: 0,
                        len: block.len() as u64,
                    },
                    ..ReplyPiece::default()
                },
                block.len(),
            )
        }
        1 => {
            buf[..CARD.len()].copy_from_slice(CARD.as_bytes());
            (
                ReplyPiece {
                    kind: REPLY_BODY,
                    ..ReplyPiece::default()
                },
                CARD.len(),
            )
        }
        _ => (
            ReplyPiece {
                kind: REPLY_END,
                ..ReplyPiece::default()
            },
            0,
        ),
    };
    *step += 1;
    // SAFETY: the SDK's descriptor slot.
    unsafe { i.piece.write(piece) };
    answer(out, Outcome::Ready, 0, n as u64)
}

/// `close`: the exchange is forgotten.
extern "C" fn close(_: HostCtx, input: *const c_void, out: *mut ServiceOut) -> RawOutcome {
    // SAFETY: the SDK hands a `StreamIn`.
    let i = unsafe {
        input
            .cast::<busbar_contract::abi::host::conn::connector::StreamIn>()
            .read()
    };
    wires().retain(|(id, _)| *id != i.stream);
    answer(out, Outcome::Ready, 0, 0)
}

/// The connector the door is lent (it fetches the agent's card on `connect`).
fn conn_slots() -> ConnectorSlots {
    ConnectorSlots {
        size: std::mem::size_of::<ConnectorSlots>() as u32,
        slots: CONN_SERVICES,
        establish: Some(establish),
        reject_endpoint: None,
        side_stream: None,
        read: None,
        write: None,
        upgrade_secure: None,
        facts: None,
        checkout: None,
        checkin: None,
        close: Some(close),
        random: None,
        identity: None,
        read_reply: Some(read_reply),
        write_request: Some(write_request),
    }
}

/// The wake: nothing in the bench waits on one.
extern "C" fn wake(_: HostCtx, _: Ticket) {}

/// Write the door's `records` (their keys and values spans of `arena`) to the store.
pub(crate) fn apply(records: &[RecordWrite], arena: &[u8]) {
    let at = |s: Span| arena[s.offset as usize..(s.offset + s.len) as usize].to_vec();
    let mut stored = store();
    for w in records {
        let kind = HELD_KINDS[w.kind as usize].to_string();
        let key = String::from_utf8(at(w.key)).expect("a record key is text");
        let value = at(w.value);
        stored.retain(|(k, id, _)| *k != kind || *id != key);
        if !value.is_empty() {
            stored.push((kind, key, value));
        }
    }
}

/// One opened instance of the door.
pub(crate) struct Door {
    /// The instance its OPEN answered.
    pub(crate) instance: *mut c_void,
}

/// Open the door over a fresh script, an empty store and this module's host.
pub(crate) fn open() -> Door {
    store().clear();
    *SCRIPT.lock().unwrap_or_else(PoisonError::into_inner) = Some(Script::default());
    let tables: &'static HostTables = Box::leak(Box::new(HostTables {
        size: std::mem::size_of::<HostTables>() as u32,
        _reserved: 0,
        ctx: HostCtx::NONE,
        wake: Some(wake),
        conns: Box::leak(Box::new(conn_slots())),
        io: std::ptr::null(),
        services: Box::leak(Box::new(host_slots())),
    }));
    let mut input: PlaneOpenIn = z();
    input.open = OpenIn {
        head: head::<PlaneOpenIn>(life::OPEN, Ticket::NONE),
        host: tables,
        settings: octets(SECTION),
        generation: 1,
        ..z()
    };
    input.public_url = str_of(b"https://gw.example");
    let mut output: PlaneOpenOut = z();
    output.open.head = out_head::<PlaneOpenOut>();
    let f = lifecycle().open.expect("the door opens");
    // SAFETY: the door's own OPEN over an `in` and an `out` laid out as its ABI states, live for
    // the call, and leaked host tables.
    let result = unsafe {
        f(
            std::ptr::null_mut(),
            std::ptr::from_ref(&input).cast(),
            std::ptr::from_mut(&mut output).cast(),
        )
    };
    assert_eq!(result.outcome(), Outcome::Ready, "the door opens");
    Door {
        instance: output.open.instance,
    }
}

/// `serve` of the trust verb `connect` for `agent`, its records written to the store: its status.
pub(crate) fn connect(door: &Door, agent: &str) -> u32 {
    let target = format!("/agents/{agent}/connect");
    let fields: [Field; 0] = [];
    let mut reply = vec![0_u8; 1 << 14];
    let mut out_fields = vec![z::<OutField>(); 8];
    let mut arena = vec![0_u8; 1 << 14];
    let mut records = vec![z::<RecordWrite>(); 64];
    let mut i: ServeIn = z();
    i.head = head::<ServeIn>(slot::SERVE, ticket(1 << 30));
    i.route = 0;
    i.target = str_of(target.as_bytes());
    (i.fields, i.fields_len) = (fields.as_ptr(), fields.len());
    i.body = octets(b"");
    (i.reply_buf, i.reply_cap) = (reply.as_mut_ptr(), reply.len());
    (i.fields_buf, i.fields_cap) = (out_fields.as_mut_ptr(), out_fields.len());
    (i.arena_buf, i.arena_cap) = (arena.as_mut_ptr(), arena.len());
    (i.records_buf, i.records_cap) = (records.as_mut_ptr(), records.len());
    let mut o: ServeOut = z();
    o.head = out_head::<ServeOut>();
    let f = ops().serve.expect("serve");
    // SAFETY: the door's own slot over an `in` and an `out` laid out as its ABI states; every lent
    // buffer outlives the call.
    let ret = unsafe {
        f(
            door.instance,
            std::ptr::from_ref(&i).cast(),
            std::ptr::from_mut(&mut o).cast(),
        )
    };
    assert_eq!(ret.outcome(), Outcome::Ready, "connect answers at once");
    apply(&records[..o.records_written as usize], &arena);
    o.status
}
