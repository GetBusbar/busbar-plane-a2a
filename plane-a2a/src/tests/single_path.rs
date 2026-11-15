// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SINGLE-PATH, THE PLANE'S HALF: one addressed arrival and its first attempt, driven through the
//! door's own `arrive` and `on_piece` slots over a host whose services answer as the kernel's do,
//! with [`crate::stage_probe`] counting what the plane derives and asks on the way. Core's Approve
//! decides the grant and the trust verdict; the plane asks again only what can change between
//! arrival and attempt.

use super::*;
use crate::stage_probe::{self, Derive};
use busbar_contract::abi::host::conn::connector::{ConnectorSlots, SERVICES as CONN_SERVICES};
use busbar_contract::abi::host::service::{
    self as svc, ClockNowIn, EntitlementCheckIn, HostSlots, ServiceOut,
};
use busbar_contract::abi::mechanism::call::{AbiStr, Blob, Field, InHead, RawOutcome, BLOB_OCTETS};
use busbar_contract::abi::mechanism::lifecycle::{slot as life, OpenIn, OpenOut};
use busbar_contract::abi::mechanism::ticket::{HostCtx, HostTables};
use busbar_contract::abi::plane::slot as plane_slot;
use busbar_contract::abi::sdk::door::{blank_in, blank_out, Entry};
use busbar_contract::abi::sdk::test_support::zeroed;
use std::cell::{Cell, RefCell};
use std::ffi::c_void;
use std::mem::size_of;

/// The host's wall clock, in milliseconds: it never moves, so a held look stays fresh.
const WALL_MS: u64 = 1_800_000_000_000;

/// The one fronted agent, `unpinned`.
const SECTION: &[u8] =
    br#"{"vendor": {"url": "https://vendor.example/agent", "pin": {"mechanism": "unpinned"}}}"#;

/// The agent's held card: one skill, JSON-RPC at its registered URL.
const CARD: &str = r#"{"protocolVersion":"0.3.0","name":"vendor","description":"a vendor agent","url":"https://vendor.example/agent","supportedInterfaces":[{"url":"https://vendor.example/agent","protocolBinding":"JSONRPC","protocolVersion":"0.3"}],"version":"1","capabilities":{},"defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"],"skills":[{"id":"quote","name":"quote","description":"quotes","tags":["quote"]}]}"#;

/// The extended-card read addressed to the agent: a task-less relayed hop.
const CARD_READ: &[u8] =
    br#"{"jsonrpc":"2.0","id":1,"method":"agent/getAuthenticatedExtendedCard"}"#;

/// The same read asking for a skill the agent's card does not declare.
const UNFIT_READ: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"agent/getAuthenticatedExtendedCard","params":{"metadata":{"skill":"absent"}}}"#;

/// The caller's opaque reference, as the kernel lends it.
const CALLER: &[u8] = b"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";

/// The agent route: `POST /a2a/agents/{agent_id}`.
const AGENT_ROUTE: (&str, &str) = ("POST", "/a2a/agents/{agent_id}");

thread_local! {
    /// The door the next OPEN takes.
    static OPENING: RefCell<Option<A2aDoor>> = const { RefCell::new(None) };
    /// Every `entitlement.check` target the plane asked, in order.
    static ASKED: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    /// Whether the caller's key still stands (every entitlement answers it).
    static LIVE: Cell<bool> = const { Cell::new(true) };
    /// The kernel trust book's verdict on the agent.
    static DISTRUST: Cell<u64> = const { Cell::new(svc::DISTRUST_NONE) };
    /// How many times the host's clock was read.
    static CLOCKS: Cell<u32> = const { Cell::new(0) };
}

#[allow(unsafe_code)]
fn answer(out: *mut ServiceOut, outcome: Outcome, value: u64) -> RawOutcome {
    let raw = RawOutcome::of(outcome);
    // SAFETY: every slot below is handed the SDK's live, writable `out` for the call.
    unsafe {
        out.write(ServiceOut {
            size: size_of::<ServiceOut>() as u32,
            outcome: raw,
            value,
            ..ServiceOut::ZERO
        });
    }
    raw
}

/// `clock.now`: the fixed wall clock.
#[allow(unsafe_code)]
extern "C" fn clock_now(_: HostCtx, input: *const c_void, out: *mut ServiceOut) -> RawOutcome {
    CLOCKS.with(|c| c.set(c.get() + 1));
    // SAFETY: the SDK hands a `ClockNowIn` whose reading slot it owns, live for the call.
    unsafe {
        let i = input.cast::<ClockNowIn>().read();
        (*i.reading).wall_ns = WALL_MS * 1_000_000;
        (*i.reading).mono_ns = 1_000_000_000;
    }
    answer(out, Outcome::Ready, 0)
}

/// `entitlement.check`: noted, and answered with the key's liveness.
#[allow(unsafe_code)]
extern "C" fn entitled(_: HostCtx, input: *const c_void, out: *mut ServiceOut) -> RawOutcome {
    // SAFETY: the SDK hands an `EntitlementCheckIn` over its own target text, live for the call.
    let target = unsafe {
        let i = &*input.cast::<EntitlementCheckIn>();
        String::from_utf8_lossy(std::slice::from_raw_parts(i.target.ptr, i.target.len)).into_owned()
    };
    ASKED.with(|asked| asked.borrow_mut().push(target));
    let value = if LIVE.with(Cell::get) {
        svc::ENTITLED
    } else {
        svc::NOT_ENTITLED
    };
    answer(out, Outcome::Ready, value)
}

/// `trust.serves`: the trust book's verdict.
extern "C" fn serves(_: HostCtx, _: *const c_void, out: *mut ServiceOut) -> RawOutcome {
    answer(out, Outcome::Ready, DISTRUST.with(Cell::get))
}

/// `dest.judge`: every destination is admitted.
extern "C" fn judged(_: HostCtx, _: *const c_void, out: *mut ServiceOut) -> RawOutcome {
    answer(out, Outcome::Ready, svc::DEST_ALLOWED)
}

fn text(s: &[u8]) -> AbiStr {
    AbiStr {
        ptr: s.as_ptr(),
        len: s.len(),
    }
}

fn octets(b: &[u8]) -> Blob {
    Blob {
        ptr: b.as_ptr(),
        len: b.len(),
        fmt: BLOB_OCTETS,
        flags: 0,
    }
}

/// An all-zero plain C value.
#[allow(unsafe_code)]
fn z<T>() -> T {
    // SAFETY: used only for the ABI's plain `#[repr(C)]` buffers, for which all-zero is valid.
    unsafe { std::mem::zeroed() }
}

/// The unit's own ticket.
fn ticket(unit: u64) -> Ticket {
    Ticket {
        slot: u32::try_from(unit).unwrap(),
        generation: 1,
    }
}

/// The OPEN that adopts the door this test built.
struct Adopt;
impl SafeSlot for Adopt {
    type Kind = busbar_contract::plugin::markers::PlaneKind;
    type In = OpenIn;
    type Out = OpenOut;
    type State = A2aDoor;
    fn call(
        instance: Instance<'_, A2aDoor, busbar_contract::plugin::markers::PlaneKind>,
        _: Lent<'_, OpenIn>,
        _: Out<'_, OpenOut>,
    ) -> Outcome {
        instance.open(OPENING.with(|door| door.borrow_mut().take().expect("a door to open")));
        Outcome::Ready
    }
}

/// What one `on_piece` answered.
#[derive(Debug)]
struct Piece {
    outcome: Outcome,
    status: u32,
    flags: u32,
    body: String,
}

/// The counting host's tables, boxed so the door's snapshots and every crossing read live ones.
struct Held {
    _slots: Box<HostSlots>,
    _conns: Box<ConnectorSlots>,
    tables: Box<HostTables>,
}

impl Held {
    fn new() -> Self {
        ASKED.with(|asked| asked.borrow_mut().clear());
        LIVE.with(|live| live.set(true));
        DISTRUST.with(|d| d.set(svc::DISTRUST_NONE));
        CLOCKS.with(|c| c.set(0));
        let slots = Box::new(HostSlots {
            size: size_of::<HostSlots>() as u32,
            slots: svc::SERVICES,
            clock_now: Some(clock_now),
            entitlement_check: Some(entitled),
            trust_serves: Some(serves),
            dest_judge: Some(judged),
            ..zeroed()
        });
        let conns = Box::new(ConnectorSlots {
            size: size_of::<ConnectorSlots>() as u32,
            slots: CONN_SERVICES,
            ..zeroed()
        });
        let tables = Box::new(HostTables {
            size: size_of::<HostTables>() as u32,
            _reserved: 0,
            ctx: HostCtx::NONE,
            wake: None,
            conns: &*conns,
            services: &*slots,
            io: std::ptr::null(),
        });
        Self {
            _slots: slots,
            _conns: conns,
            tables,
        }
    }

    /// A door over these tables, with nothing published yet.
    #[allow(unsafe_code)]
    fn door(&self) -> A2aDoor {
        A2aDoor {
            // SAFETY: complete tables of static callbacks, boxed and kept by `self`; the
            // snapshots copy their slots and retain no loan.
            host: Some(unsafe { Host::test_from_raw(&self.tables) }),
            // SAFETY: as above.
            services: unsafe { Services::test_from_raw(&self.tables) },
            ..Default::default()
        }
    }
}

/// One opened instance over the counting host, its agent's card held and freshly looked at, and
/// its trust verdict served.
struct Fixture {
    instance: *mut c_void,
    _host: Held,
}

impl Fixture {
    #[allow(unsafe_code)]
    fn open() -> Self {
        let host = Held::new();
        let plane = host.door();
        let cfg = agents_section(SECTION).expect("the section reads");
        let spec = statement::agents_snapshot_spec(None, &["vendor"]);
        let _ = plane.generations.publish_with(1, &spec, cfg);
        PlaneLife::published(&plane, 1);
        plane.cards.hold(
            "vendor",
            1,
            serde_json::from_str(CARD).expect("the card reads"),
        );
        plane.cards_warmed.insert((), true);
        let mut standing = crate::card_trust::TrustStanding::default();
        standing.ledger.last_checked_ms = Some(WALL_MS);
        plane.trust.insert("vendor".into(), standing);
        OPENING.with(|door| *door.borrow_mut() = Some(plane));
        let input: OpenIn = blank_in();
        let mut opened: OpenOut = blank_out();
        // SAFETY: an instance-less OPEN mints the SDK allocation this fixture closes on drop.
        let outcome = unsafe {
            <Safe<Adopt> as Entry>::enter(std::ptr::null_mut(), life::OPEN, &input, &mut opened)
        };
        assert_eq!(outcome, Outcome::Ready, "the door opens");
        Self {
            instance: opened.instance,
            _host: host,
        }
    }

    /// `arrive` of `body` at `target` on the agent route: its outcome and refusal status.
    fn arrive(&self, unit: u64, target: &str, body: &[u8]) -> (Outcome, u32) {
        self.arrive_at(unit, AGENT_ROUTE, target, &[], body)
    }

    /// [`Self::arrive`] with the head `fields`.
    fn arrive_with(
        &self,
        unit: u64,
        target: &str,
        fields: &[(&str, &str)],
        body: &[u8],
    ) -> (Outcome, u32) {
        self.arrive_at(unit, AGENT_ROUTE, target, fields, body)
    }

    /// `arrive` of `body` at `target` on the route `(verb, route)`, with the head `fields`: its
    /// outcome and refusal status.
    #[allow(unsafe_code)]
    fn arrive_at(
        &self,
        unit: u64,
        (verb, route): (&str, &str),
        target: &str,
        fields: &[(&str, &str)],
        body: &[u8],
    ) -> (Outcome, u32) {
        let claim = statement::ROUTES
            .iter()
            .position(|r| r.verb == verb && r.target == route)
            .expect("the door routes the agent endpoint");
        let mut units = [z::<UnitCount>(); 8];
        let fields: Vec<Field> = fields
            .iter()
            .map(|(name, value)| Field {
                name: text(name.as_bytes()),
                value: text(value.as_bytes()),
            })
            .collect();
        let mut i: ArriveIn = blank_in();
        i.head = InHead {
            size: size_of::<ArriveIn>() as u32,
            op: plane_slot::ARRIVE,
            ticket: Ticket::NONE,
            ..i.head
        };
        i.unit = unit;
        i.claim = u32::try_from(claim).unwrap();
        i.target = text(target.as_bytes());
        i.method = text(verb.as_bytes());
        i.body = octets(body);
        (i.fields, i.fields_len) = (fields.as_ptr(), fields.len());
        (i.units_buf, i.units_cap) = (units.as_mut_ptr(), units.len());
        let mut o: ArriveOut = blank_out();
        o.head.size = size_of::<ArriveOut>() as u32;
        // SAFETY: the live instance this fixture opened; every loan in `i` outlives the call.
        let outcome = unsafe {
            <Safe<Arrive> as Entry>::enter(self.instance, plane_slot::ARRIVE, &i, &mut o)
        };
        (outcome, o.refusal_status)
    }

    /// The kernel's first ATTEMPT of `unit`, naming `member`.
    #[allow(unsafe_code)]
    fn attempt(&self, unit: u64, member: &[u8]) -> Piece {
        let mut reply = vec![0_u8; 1 << 16];
        let mut fields = vec![z::<OutField>(); 16];
        let mut arena = vec![0_u8; 1 << 14];
        let mut records = vec![z::<RecordWrite>(); 16];
        let mut units = vec![z::<UnitCount>(); 8];
        let mut i: OnPieceIn = blank_in();
        i.head = InHead {
            size: size_of::<OnPieceIn>() as u32,
            op: plane_slot::ON_PIECE,
            ticket: ticket(unit),
            ..i.head
        };
        i.unit = unit;
        (i.from, i.flags, i.attempt_no) = (FROM_KERNEL, 0, 1);
        i.member = text(member);
        i.bytes = octets(b"");
        i.caller_ref = text(CALLER);
        (i.reply_buf, i.reply_cap) = (reply.as_mut_ptr(), reply.len());
        (i.fields_buf, i.fields_cap) = (fields.as_mut_ptr(), fields.len());
        (i.arena_buf, i.arena_cap) = (arena.as_mut_ptr(), arena.len());
        (i.records_buf, i.records_cap) = (records.as_mut_ptr(), records.len());
        (i.units_buf, i.units_cap) = (units.as_mut_ptr(), units.len());
        let mut o: OnPieceOut = blank_out();
        o.head.size = size_of::<OnPieceOut>() as u32;
        // SAFETY: the live instance this fixture opened; every loan in `i` outlives the call.
        let outcome = unsafe {
            <Safe<OnPiece> as Entry>::enter(self.instance, plane_slot::ON_PIECE, &i, &mut o)
        };
        if outcome == Outcome::Pending {
            // A pending piece keeps its loans: never free what the door may still read.
            std::mem::forget((reply, fields, arena, records, units));
            panic!("the attempt pended: nothing here should");
        }
        let emitted = usize::try_from(o.emitted).unwrap().min(reply.len());
        Piece {
            outcome,
            status: o.reply_status,
            flags: o.flags,
            body: String::from_utf8_lossy(&reply[..emitted]).into_owned(),
        }
    }
}

impl Drop for Fixture {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        let input: InHead = blank_in();
        let mut out: OutHead = blank_out();
        // SAFETY: no crossing is in flight; CLOSE consumes this fixture's one SDK allocation.
        unsafe {
            <Safe<plane_life::Close<A2aDoor>> as Entry>::enter(
                self.instance,
                life::CLOSE,
                &input,
                &mut out,
            );
        }
    }
}

/// SP-AP4: core's Approve judges the trust facts an addressed arrival states, so the arrival asks
/// the trust book nothing; the attempt asks it once, and verify-on-call reads that answer when no
/// card look ran in between (floor 2 per unit: core's and the attempt's).
#[test]
fn a2a_trust_judged_by_core_at_arrival_and_once_at_the_attempt() {
    let door = Fixture::open();
    stage_probe::reset();
    let (arrived, refused) = door.arrive(7, "/a2a/agents/vendor", CARD_READ);
    assert_eq!(
        (arrived, refused),
        (Outcome::Ready, 0),
        "the card read is admitted"
    );
    assert_eq!(
        stage_probe::count(Derive::TrustVerdict),
        0,
        "arrive states the trust facts and leaves the verdict to core's Approve"
    );
    stage_probe::reset();
    let attempt = door.attempt(7, b"vendor");
    assert_eq!(attempt.outcome, Outcome::Ready, "{attempt:?}");
    assert_eq!(
        stage_probe::count(Derive::TrustVerdict),
        1,
        "one attempt-time verdict; verify-on-call reuses it when no look was due"
    );
}

/// SP-AP3: core's Approve (`granted_to`) decided `agent:<member>` on a directly routed unit, so
/// the attempt asks only whether the caller's key still stands, once.
#[test]
fn a2a_scope_decided_once_standing_rechecked() {
    let door = Fixture::open();
    let (arrived, _) = door.arrive(8, "/a2a/agents/vendor", CARD_READ);
    assert_eq!(arrived, Outcome::Ready);
    stage_probe::reset();
    ASKED.with(|asked| asked.borrow_mut().clear());
    let attempt = door.attempt(8, b"vendor");
    assert_eq!(attempt.outcome, Outcome::Ready, "{attempt:?}");
    assert_eq!(
        stage_probe::count(Derive::ScopeCheck),
        0,
        "no plugin scope check"
    );
    assert_eq!(
        stage_probe::count(Derive::StandingCheck),
        1,
        "one standing re-resolution after ingress"
    );
    ASKED.with(|asked| {
        assert_eq!(
            *asked.borrow(),
            [svc::ENTITLEMENT_STANDING.to_string()],
            "the host was asked standing only"
        );
    });
}

/// SP-AP3: a key revoked between ingress and the attempt is refused `not_live` (`401`), and nothing
/// is sent to the agent.
#[test]
fn a_key_revoked_before_the_attempt_is_refused_not_live_and_nothing_is_sent() {
    let door = Fixture::open();
    let (arrived, _) = door.arrive(9, "/a2a/agents/vendor", CARD_READ);
    assert_eq!(arrived, Outcome::Ready);
    LIVE.with(|live| live.set(false));
    let attempt = door.attempt(9, b"vendor");
    assert_eq!(
        attempt.status,
        agent_arrival::STATUS_NOT_LIVE,
        "{attempt:?}"
    );
    assert!(attempt.body.contains("this key is not live"), "{attempt:?}");
    assert_eq!(
        attempt.flags & EMIT_TO_FAR_END,
        0,
        "nothing goes to the agent: {attempt:?}"
    );
}

/// SP-AP4: an agent quarantined between arrival and attempt is refused at the attempt, its words
/// the trust book's, and nothing is sent to it.
#[test]
fn an_agent_quarantined_between_arrival_and_attempt_is_refused_and_not_dispatched() {
    let door = Fixture::open();
    let (arrived, _) = door.arrive(10, "/a2a/agents/vendor", CARD_READ);
    assert_eq!(arrived, Outcome::Ready);
    DISTRUST.with(|d| d.set(svc::DISTRUST_QUARANTINED));
    let attempt = door.attempt(10, b"vendor");
    assert_eq!(
        attempt.status,
        crate::card_trust::UNTRUSTED_STATUS,
        "{attempt:?}"
    );
    assert_eq!(
        attempt.flags & EMIT_TO_FAR_END,
        0,
        "nothing goes to the agent: {attempt:?}"
    );
}

/// SP-AP4: with no arrival pre-judge, an agent the trust book does not serve is still refused by
/// core for its trust (the arrival states the facts), never by the catalogue for its card; one it
/// serves is refused by the catalogue.
#[test]
fn an_untrusted_agent_whose_card_does_not_fit_is_left_to_cores_trust_refusal() {
    let door = Fixture::open();
    DISTRUST.with(|d| d.set(svc::DISTRUST_QUARANTINED));
    assert_eq!(
        door.arrive(11, "/a2a/agents/vendor", UNFIT_READ),
        (Outcome::Ready, 0),
        "the trust facts are stated; core's Approve refuses"
    );
    DISTRUST.with(|d| d.set(svc::DISTRUST_NONE));
    let (_, refused) = door.arrive(12, "/a2a/agents/vendor", UNFIT_READ);
    assert_eq!(
        refused,
        crate::skill::STATUS_UNFIT,
        "the catalogue's refusal"
    );
}

/// SP-P5: the request's task shape is read once, at arrival, and carried on the unit: the arrival's
/// card fit and the attempt's read it (one shape, two fits).
#[test]
fn a2a_task_shape_read_once_per_unit() {
    let door = Fixture::open();
    stage_probe::reset();
    let (arrived, _) = door.arrive(13, "/a2a/agents/vendor", CARD_READ);
    assert_eq!(arrived, Outcome::Ready);
    let attempt = door.attempt(13, b"vendor");
    assert_eq!(attempt.outcome, Outcome::Ready, "{attempt:?}");
    assert_eq!(
        stage_probe::count(Derive::TaskShape),
        1,
        "one shape per unit, read at arrival"
    );
}

/// SP-P6: an arrival's request line is judged once and its body measured once: the JSON-RPC line
/// relays the caller's own body, measured before anything read it.
#[test]
fn a2a_head_and_body_size_judged_once_on_the_jsonrpc_line() {
    let door = Fixture::open();
    stage_probe::reset();
    let (arrived, _) = door.arrive(14, "/a2a/agents/vendor", CARD_READ);
    assert_eq!(arrived, Outcome::Ready);
    assert_eq!(
        stage_probe::count(Derive::HeadCheck),
        1,
        "one head judgement"
    );
    assert_eq!(stage_probe::count(Derive::BodySize), 1, "one body measure");
}

/// SP-P6: on the HTTP+JSON line the head is judged before the body is composed and never again;
/// the composed envelope, a different body, is measured on its own.
#[test]
fn a2a_head_judged_once_on_the_rest_line() {
    let door = Fixture::open();
    stage_probe::reset();
    let route = ("GET", "/a2a/extendedAgentCard");
    let _ = door.arrive_at(15, route, "/a2a/extendedAgentCard", &[], b"");
    assert_eq!(
        stage_probe::count(Derive::HeadCheck),
        1,
        "one head judgement"
    );
    assert_eq!(
        stage_probe::count(Derive::BodySize),
        2,
        "the caller's body, then the envelope it composed"
    );
}

/// SP-P6: a body past the admission limit is still refused before anything reads it, and a head
/// that names an unsupported version is still refused in its own words.
#[test]
fn an_oversized_body_and_an_unspoken_version_are_still_refused() {
    let door = Fixture::open();
    let big = vec![b' '; agent_arrival::MAX_REQUEST_BYTES + 1];
    let (_, refused) = door.arrive(16, "/a2a/agents/vendor", &big);
    assert_eq!(
        refused,
        agent_arrival::STATUS_BAD_REQUEST,
        "the size refusal"
    );
    let (_, refused) = door.arrive_with(
        17,
        "/a2a/agents/vendor",
        &[(agent_arrival::H_VERSION, "9.9")],
        CARD_READ,
    );
    assert_eq!(
        refused,
        agent_arrival::STATUS_BAD_REQUEST,
        "the version refusal"
    );
}

/// SP-P10 (interim, until the piece input states the host's clock): one piece crosses to the
/// host's clock once, however many of its steps ask the time, and every step reads that one
/// reading.
#[test]
fn a2a_host_clock_read_once_per_piece() {
    let host = Held::new();
    let plane = host.door();
    stage_probe::reset();
    let reach = Reach::new(&plane, ticket(20));
    let seconds = reach.now();
    let ms = reach.now_ms();
    let verified = reach.clock_ms();
    assert_eq!(
        stage_probe::count(Derive::HostClock),
        1,
        "one crossing per piece"
    );
    assert_eq!(CLOCKS.with(Cell::get), 1, "the host was asked once");
    assert_eq!(seconds, Some(WALL_MS / 1_000));
    assert_eq!(ms, Some(WALL_MS));
    assert_eq!(
        verified,
        Poll::Ready(Ok(WALL_MS)),
        "one reading, every step"
    );
    let next = Reach::new(&plane, ticket(20));
    assert_eq!(next.now_ms(), Some(WALL_MS));
    assert_eq!(
        CLOCKS.with(Cell::get),
        2,
        "the next piece reads the clock afresh"
    );
}

/// SP-P7: an HTTP+JSON arrival parses the caller's body once; the envelope it composes is decided
/// as the value it was built as, never serialized and read back.
#[test]
fn a2a_rest_body_parsed_once_per_arrival() {
    let door = Fixture::open();
    stage_probe::reset();
    let body = br#"{"message":{"messageId":"m-1","role":"ROLE_USER","parts":[{"text":"hi"}]}}"#;
    let route = ("POST", "/a2a/message:send");
    let (arrived, refused) = door.arrive_at(18, route, "/a2a/message:send", &[], body);
    assert_eq!(
        (arrived, refused),
        (Outcome::Ready, 0),
        "the send is admitted"
    );
    assert_eq!(
        stage_probe::count(Derive::RequestParse),
        1,
        "the body, once"
    );
}

/// SP-P7: a gRPC arrival decodes its request message once and parses no JSON: the envelope it
/// composes is decided as the value it was built as.
#[test]
fn a2a_framed_message_decoded_once_and_never_parsed_as_json() {
    use prost::Message as _;
    let door = Fixture::open();
    use crate::proto::pb;
    let message = crate::tests::proto_custody_support::initialized::<pb::SendMessageRequest>(
        |__custody_message| {
            __custody_message.message = Some(crate::tests::proto_custody_support::initialized::<
                pb::Message,
            >(|__custody_message| {
                __custody_message.message_id = "m-2".into();
                __custody_message.role = pb::Role::User as i32;
            }));
        },
    )
    .encode_to_vec();
    stage_probe::reset();
    let route = ("POST", "/lf.a2a.v1.A2AService/{method}");
    let target = "/lf.a2a.v1.A2AService/SendMessage";
    let (arrived, refused) = door.arrive_at(19, route, target, &[], &message);
    assert_eq!(
        (arrived, refused),
        (Outcome::Ready, 0),
        "the send is admitted"
    );
    assert_eq!(
        stage_probe::count(Derive::ProtoDecode),
        1,
        "the message, once"
    );
    assert_eq!(
        stage_probe::count(Derive::RequestParse),
        0,
        "no JSON read back"
    );
}
