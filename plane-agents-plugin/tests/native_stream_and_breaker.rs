// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the site promises of a delegated stream, a task's life and a tripped agent (PS-8; the site's
//! docs/a2a.mdx "Task records", "Delegating work to a registered agent", "What a tripped agent returns"),
//! proven at the admitted plugin boundary: this crate's own dropped-in image, driven the way core drives it.
//! The test plays core (the grant, the trust book, the walk, the store) and the agent (`FarEnd`), one piece at a
//! time, so "the agent waits on the caller's read" is literal: the next event is handed in only after the
//! caller's bytes are looked at.
//!
//! 1. `message/stream` is live: each event reaches the caller before the agent sends the next; the answer is
//!    committed to a stream at the first event, so a hop failing before it is still core's to fail over (502),
//!    and one failing after it ends the stream and the task `failed`.
//! 2. A stream runs at most 600 seconds: the plane states the ceiling to core (`D_SESSION_CEILING_S`), and a
//!    stream core cuts there is closed with its task, never left `submitted`.
//! 3. A task is a host record, not memory: one instance records a streamed task at its first event, and the next
//!    instance (a restart) reads the record and picks the task up at its agent.
//! 4. A finished task's record is kept 300 seconds (`ttl_s`, the store expires it); an active one has none; at
//!    most 4,096 finished tasks are kept, oldest first.
//! 5. A fresh submission to a tripped agent is refused before any request goes out, 503 with core's text, an
//!    error naming the task, and the task reads `rejected`.

#[macro_use]
#[path = "support/gate.rs"]
mod gate;
mod support;
#[path = "support/unstamped.rs"]
mod unstamped;

#[path = "support/state_records.rs"]
mod state_records;

use busbar_plugin_abi::fail::refused;
use busbar_plugin_abi::plane::{self, tag, EntitleAns, LookupHit, RefusalRec};
use busbar_plugin_abi::records::{Reply, Writer};
use busbar_plugin_test::PlaneOut;
use gate::{ask, head, Ask, Book, FarEnd, CALL_EXCHANGE, GATE};
use serde_json::{json, Value};
use support::{harness, request, CANONICAL};

const ROOT_RPC: u32 = 5;
const ROOT_REST: u32 = 6;
const MESSAGE: &[u8] =
    br#"{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hello"}]}}"#;
const STREAM_RPC: &[u8] = br#"{"jsonrpc":"2.0","id":7,"method":"SendStreamingMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hello"}]}}}"#;
const SEND_RPC: &[u8] = br#"{"jsonrpc":"2.0","id":7,"method":"SendMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hello"}]}}}"#;
/// The agent's own id for the task it opens.
const FAR: &str = "far-1";

/// Everything the plane says to core and to the caller. An effect no case expects fails loudly.
#[derive(Default)]
struct Caller {
    statuses: Vec<u16>,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
    ends: usize,
    forwards: Vec<bool>,
    facts: Vec<u32>,
    grants: Vec<(u32, String)>,
    lookups: Vec<(u32, u32, Vec<u8>)>,
    stores: Vec<(u32, u64, Vec<u8>, Vec<u8>)>,
    deletes: Vec<Vec<u8>>,
    usage: Vec<(String, u64)>,
    attempts: Vec<(u32, u32, u64, String)>,
    audits: Vec<(u32, String, String)>,
    asks: Vec<Ask>,
    handles: Vec<String>,
}

impl Caller {
    fn take(&mut self, item: PlaneOut<'_>) {
        match item {
            PlaneOut::Handle(id) => self.handles.push(id.to_owned()),
            PlaneOut::Trust {
                check,
                op,
                party,
                item,
            } => self.asks.push((
                check,
                op,
                party.to_owned(),
                item.map(|(name, digest)| (name.to_owned(), digest)),
            )),
            PlaneOut::Respond { status } => self.statuses.push(status),
            PlaneOut::Header(name, value) => self.headers.push((name.to_owned(), value.to_vec())),
            PlaneOut::Body(bytes) => self.body.extend_from_slice(bytes),
            PlaneOut::End => self.ends += 1,
            PlaneOut::Forward { stream } => self.forwards.push(stream),
            PlaneOut::Want(key, _) => assert_eq!(key, plane::W_UPSTREAM),
            PlaneOut::Fact(key, _) => {
                assert_eq!(key, plane::F_TASK_ID);
                self.facts.push(key);
            }
            PlaneOut::Entitle { check, grant } => self.grants.push((check, grant.to_owned())),
            PlaneOut::Lookup { flags, limit, key } => {
                self.lookups.push((flags, limit, key.to_vec()))
            }
            // A STORE with an empty value is a tombstone: the record is gone.
            PlaneOut::Store { key, value, .. } if value.is_empty() => {
                self.deletes.push(key.to_vec())
            }
            PlaneOut::Store {
                flags,
                ttl_s,
                key,
                value,
            } => self
                .stores
                .push((flags, ttl_s, key.to_vec(), unstamped::unstamped(key, value))),
            PlaneOut::Delete { key, .. } => self.deletes.push(key.to_vec()),
            PlaneOut::Usage { class, amount, .. } => self.usage.push((class.to_owned(), amount)),
            PlaneOut::Attempt {
                verdict,
                class,
                retry_after_s,
                reason,
            } => self
                .attempts
                .push((verdict, class, retry_after_s, reason.to_owned())),
            PlaneOut::Audit {
                verdict,
                action,
                resource,
            } => self
                .audits
                .push((verdict, action.to_owned(), resource.to_owned())),
            _ => panic!("an effect no case of this suite expects"),
        }
    }

    /// The task records the plane stated (`task/<id>`), in order: key, ttl, value.
    fn records(&self) -> Vec<(String, u64, String)> {
        self.stores
            .iter()
            .filter(|(flags, ..)| *flags == plane::LK_CALLER)
            .filter_map(|(_, ttl, key, value)| {
                let key = std::str::from_utf8(key).ok()?.strip_prefix("task/")?;
                Some((key.to_owned(), *ttl, String::from_utf8(value.clone()).ok()?))
            })
            .collect()
    }

    /// The task-chain entries the plane stated (`task_event/<id>`).
    fn chain(&self, id: &str) -> usize {
        self.stores
            .iter()
            .filter(|(flags, ttl, key, value)| {
                *flags == plane::LK_CALLER | plane::LK_CHAIN
                    && *ttl == 0
                    && key == format!("task_event/{id}").as_bytes()
                    && !value.is_empty()
            })
            .count()
    }

    /// The one task busbar minted, read from its first record.
    fn minted(&self) -> String {
        let (id, ..) = self
            .records()
            .into_iter()
            .next()
            .expect("the task's record");
        assert_eq!(id.len(), 22, "busbar's own id: {id}");
        assert_ne!(id, FAR, "the agent's id never stands as the task's");
        id
    }

    /// The events the caller has read so far, each one JSON text.
    fn events(&self) -> Vec<Value> {
        String::from_utf8(self.body.clone())
            .expect("an event stream is text")
            .split("\n\n")
            .filter(|event| !event.is_empty())
            .map(|event| {
                let data = event.strip_prefix("data: ").expect("one data line");
                serde_json::from_str(data).expect("an event's JSON")
            })
            .collect()
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn entitlement(granted: u32) -> Reply {
    let mut answer = Reply::new();
    answer
        .put_pod(tag::ENTITLE_ANS, &EntitleAns { check: 1, granted })
        .expect("entitlement answer");
    answer
}

/// Core's record of the caller's task `id`: its value as the plane stored it.
fn task_hit(id: &str, value: &str) -> Reply {
    let key = format!("task/{id}");
    let mut tail = key.as_bytes().to_vec();
    tail.extend_from_slice(value.as_bytes());
    let mut answer = Reply::new();
    answer
        .put_pod_tail(
            tag::LOOKUP_HIT,
            &LookupHit {
                lookup: 0,
                key_len: u32::try_from(key.len()).expect("a short key"),
            },
            &tail,
        )
        .expect("lookup answer");
    answer
}

/// Core's REFUSAL: its status and text.
fn refusal(status: u32, text: &str) -> Reply {
    let mut answer = Reply::new();
    answer
        .put_pod_tail(
            tag::REFUSAL,
            &RefusalRec {
                status,
                code: refused::R_NO_ROUTE,
            },
            text.as_bytes(),
        )
        .expect("refusal");
    answer
}

/// One server-sent event as the agent writes it (CRLF, a blank line after it): `frame`, in a JSON-RPC result on
/// that binding.
fn event(rpc: bool, frame: &Value) -> Vec<u8> {
    let json = if rpc {
        json!({"jsonrpc": "2.0", "id": 7, "result": frame})
    } else {
        frame.clone()
    };
    let mut wire = b"data: ".to_vec();
    wire.extend_from_slice(&serde_json::to_vec(&json).expect("JSON"));
    wire.extend_from_slice(b"\r\n\r\n");
    wire
}

/// The agent's task in `state` (the ProtoJSON token).
fn opened(state: &str) -> Value {
    json!({"task": {"id": FAR, "contextId": "c1", "status": {"state": state}}})
}

/// The agent's status update moving its task to `state`.
fn moved(state: &str, last: bool) -> Value {
    json!({"statusUpdate": {"taskId": FAR, "contextId": "c1", "status": {"state": state}, "final": last}})
}

/// The payload of one relayed event (a JSON-RPC result on that binding).
fn payload(rpc: bool, event: &Value) -> &Value {
    if rpc {
        &event["result"]
    } else {
        event
    }
}

/// A fresh submission on `rpc`'s binding (a stream, or a send), granted by core and served by the trust book:
/// evaluates to the session, FORWARDed and waiting for core to dial.
macro_rules! submitted {
    ($port:expr, $rpc:expr, $stream:expr, $out:expr) => {{
        let (port, rpc, stream, out) = (&$port, $rpc, $stream, &mut $out);
        let req = match (rpc, stream) {
            (true, _) => request(ROOT_RPC, "POST", "/a2a"),
            (false, true) => request(ROOT_REST, "POST", "/a2a/message:stream"),
            (false, false) => request(ROOT_REST, "POST", "/a2a/message:send"),
        };
        let body = match (rpc, stream) {
            (true, true) => STREAM_RPC,
            (true, false) => SEND_RPC,
            (false, _) => MESSAGE,
        };
        let mut session = port
            .request(&req, body, &mut |item| out.take(item))
            .expect("request");
        assert_eq!(out.grants, [(1, "agent:vendor".to_owned())]);
        out.grants.clear();
        crate::state_piece!(
            port,
            &mut session,
            plane::FROM_CORE,
            0,
            plane::P_ENTITLE,
            entitlement(1).as_bytes(),
            &mut |item| out.take(item),
        )
        .expect("grant");
        assert_eq!(
            out.asks,
            [ask(GATE)],
            "the book is asked before any FORWARD"
        );
        out.asks.clear();
        gate!(port, session, Book::Approved, &mut |item| out.take(item));
        assert_eq!(out.forwards, [stream]);
        session
    }};
}

/// Core dials the agent: the card look on exchange 0, then the call on its own exchange. Evaluates to the far end.
macro_rules! dialled {
    ($port:expr, $session:expr) => {{
        let mut far = FarEnd::default();
        look!($port, $session, "/peer", Book::Approved, far);
        assert!(far.call().body.is_some(), "the call reaches the agent");
        far
    }};
}

/// One piece of the agent's answer on the call exchange.
macro_rules! agent {
    ($port:expr, $session:expr, $out:expr, $flags:expr, $bytes:expr) => {
        crate::state_piece!(
            $port,
            &mut $session,
            plane::FROM_UPSTREAM,
            CALL_EXCHANGE,
            $flags,
            $bytes,
            &mut |item| $out.take(item),
        )
        .expect("the agent's piece")
    };
}

/// One answer of core's.
macro_rules! from_core {
    ($port:expr, $session:expr, $out:expr, $flags:expr, $bytes:expr) => {
        crate::state_piece!(
            $port,
            &mut $session,
            plane::FROM_CORE,
            0,
            $flags,
            $bytes,
            &mut |item| $out.take(item),
        )
        .expect("core's answer")
    };
}

// ---- 1. message/stream is live ------------------------------------------------------------------------------

#[test]
fn a_stream_reaches_its_caller_event_by_event_before_the_agent_sends_the_next() {
    for rpc in [false, true] {
        let host = harness();
        let port =
            state_records::with_records(host.open_plane("ps8-live", CANONICAL).expect("open"));
        let mut out = Caller::default();
        let mut session = submitted!(port, rpc, true, out);
        let _far = dialled!(port, session);
        agent!(
            port,
            session,
            out,
            plane::P_HEAD,
            head(200, "text/event-stream").as_bytes()
        );
        assert!(
            out.statuses.is_empty(),
            "the answer is committed to a stream at its first event, not at the agent's head"
        );
        let first = event(rpc, &opened("TASK_STATE_WORKING"));
        agent!(port, session, out, plane::P_BODY, &first);
        // The agent has sent one event and waits: the caller already holds it.
        assert_eq!(out.statuses, [200]);
        assert_eq!(
            out.headers,
            [("content-type".to_owned(), b"text/event-stream".to_vec())]
        );
        let read = out.events();
        assert_eq!(read.len(), 1, "the first event, and only it");
        let ours = payload(rpc, &read[0])["task"]["id"]
            .as_str()
            .expect("the task's id")
            .to_owned();
        assert_ne!(ours, FAR);
        assert_eq!(
            payload(rpc, &read[0])["task"]["status"]["state"],
            "TASK_STATE_WORKING"
        );
        assert_eq!(out.ends, 0);
        let second = event(rpc, &moved("TASK_STATE_COMPLETED", true));
        agent!(port, session, out, plane::P_BODY, &second);
        assert_eq!(out.events().len(), 2, "the second event as it arrives");
        agent!(port, session, out, plane::P_END, &[]);
        port.end(session, &mut |item| out.take(item)).expect("end");
        assert_eq!(out.ends, 1);
        assert_eq!(out.statuses, [200], "one answer");
        assert!(!contains(&out.body, FAR.as_bytes()));
        assert!(out.attempts.is_empty());
        host.assert_needs_declared("ps8-live");
    }
}

#[test]
fn a_hop_failing_before_the_first_event_answers_502() {
    for rpc in [false, true] {
        let host = harness();
        let port =
            state_records::with_records(host.open_plane("ps8-early", CANONICAL).expect("open"));
        let mut out = Caller::default();
        let mut session = submitted!(port, rpc, true, out);
        let _far = dialled!(port, session);
        agent!(
            port,
            session,
            out,
            plane::P_HEAD,
            head(200, "text/event-stream").as_bytes()
        );
        // The hop breaks before any event: nothing reached the caller, so core's walk ends it (no member left)
        // with its 502.
        from_core!(
            port,
            session,
            out,
            plane::P_EXHAUSTED,
            refusal(502, "the upstream failed before its reply ended").as_bytes()
        );
        port.end(session, &mut |item| out.take(item)).expect("end");
        assert_eq!(out.statuses, [502], "the caller's answer is the 502 alone");
        assert_eq!(out.ends, 1);
        let body: Value = serde_json::from_slice(&out.body).expect("one JSON error");
        assert_eq!(
            body["error"]["message"],
            "the upstream failed before its reply ended"
        );
        assert!(
            !contains(&out.body, b"text/event-stream"),
            "no stream began"
        );
        host.assert_needs_declared("ps8-early");
    }
}

#[test]
fn a_hop_failing_after_the_first_event_ends_the_stream_and_the_task_failed() {
    for rpc in [false, true] {
        let host = harness();
        let port =
            state_records::with_records(host.open_plane("ps8-late", CANONICAL).expect("open"));
        let mut out = Caller::default();
        let mut session = submitted!(port, rpc, true, out);
        let _far = dialled!(port, session);
        agent!(
            port,
            session,
            out,
            plane::P_HEAD,
            head(200, "text/event-stream").as_bytes()
        );
        agent!(
            port,
            session,
            out,
            plane::P_BODY,
            &event(rpc, &opened("TASK_STATE_WORKING"))
        );
        // Half an event, then the hop breaks: core states P_ERROR on the call exchange.
        agent!(port, session, out, plane::P_BODY, b"data: {\"statusUp");
        agent!(
            port,
            session,
            out,
            plane::P_ERROR,
            refusal(502, "the upstream failed before its reply ended").as_bytes()
        );
        port.end(session, &mut |item| out.take(item)).expect("end");
        assert_eq!(out.statuses, [200]);
        assert_eq!(out.ends, 1, "the stream is ended");
        let read = out.events();
        assert_eq!(
            read.len(),
            2,
            "the event before the break, then the failure"
        );
        let failure = &read[1]["error"];
        assert_eq!(
            failure["message"],
            "the upstream failed before its reply ended"
        );
        if rpc {
            assert_eq!(read[1]["id"], 7, "the failure answers the request");
        }
        assert!(
            !contains(&out.body, b"statusUp\n"),
            "half an event is never relayed"
        );
        let ours = out.minted();
        let records = out.records();
        assert_eq!(
            records.last().expect("the task's last record"),
            &(ours.clone(), 300, format!("vendor\nfailed\n{FAR}")),
            "the task ends failed and is kept as a finished task: {records:?}"
        );
        assert!(out.chain(&ours) >= 2, "its chain says working, then failed");
        host.assert_needs_declared("ps8-late");
    }
}

// ---- 2. a stream runs at most 600 seconds -------------------------------------------------------------------

#[test]
fn the_plane_states_a_600_second_stream_ceiling_to_core() {
    let host = harness();
    let port =
        state_records::with_records(host.open_plane("ps8-ceiling", CANONICAL).expect("open"));
    // Core bounds the stream by exactly this (its unit deadline for a streamed answer); unstated, core would
    // use the deployment's upstream request timeout instead, a number that is not the plane's.
    assert_eq!(port.session_ceiling_s(), Some(600));
}

#[test]
fn a_stream_cut_at_its_ceiling_is_closed_with_its_task_never_left_submitted() {
    for rpc in [false, true] {
        let host = harness();
        let port =
            state_records::with_records(host.open_plane("ps8-cut", CANONICAL).expect("open"));
        let mut out = Caller::default();
        let mut session = submitted!(port, rpc, true, out);
        let _far = dialled!(port, session);
        agent!(
            port,
            session,
            out,
            plane::P_HEAD,
            head(200, "text/event-stream").as_bytes()
        );
        agent!(
            port,
            session,
            out,
            plane::P_BODY,
            &event(rpc, &opened("TASK_STATE_SUBMITTED"))
        );
        // The 600 seconds pass with the agent silent: core's deadline cuts the far end, and the plane is told
        // as for any break after the caller's answer began. No real time passes in this test.
        agent!(
            port,
            session,
            out,
            plane::P_ERROR,
            refusal(502, "the upstream failed before its reply ended").as_bytes()
        );
        port.end(session, &mut |item| out.take(item)).expect("end");
        assert_eq!(out.ends, 1, "the caller's stream is closed");
        let ours = out.minted();
        let (_, ttl, value) = out.records().pop().expect("the task's last record");
        assert_eq!(
            value,
            format!("vendor\nfailed\n{FAR}"),
            "closed, not left submitted"
        );
        assert_eq!(ttl, 300);
        assert!(out.chain(&ours) >= 2);
        host.assert_needs_declared("ps8-cut");
    }
}

// ---- 3. a task survives a restart ---------------------------------------------------------------------------

#[test]
fn an_in_flight_task_is_recorded_and_a_restarted_instance_picks_it_up() {
    // The first instance: a stream whose task is still working when the process goes away.
    let first = harness();
    let port =
        state_records::with_records(first.open_plane("ps8-before", CANONICAL).expect("open"));
    let mut out = Caller::default();
    let mut session = submitted!(port, false, true, out);
    let _far = dialled!(port, session);
    agent!(
        port,
        session,
        out,
        plane::P_HEAD,
        head(200, "text/event-stream").as_bytes()
    );
    agent!(
        port,
        session,
        out,
        plane::P_BODY,
        &event(false, &opened("TASK_STATE_WORKING"))
    );
    // In flight: the caller holds the task's id, and the store holds the task and its provenance.
    let records = out.records();
    assert_eq!(
        records.len(),
        1,
        "the task is recorded at its first event: {records:?}"
    );
    let (ours, ttl, value) = records[0].clone();
    assert_eq!(value, format!("vendor\nworking\n{FAR}"));
    assert_eq!(ttl, 0, "an active task has no expiry");
    assert_eq!(out.chain(&ours), 1, "its provenance: one event");
    assert_eq!(out.facts, [plane::F_TASK_ID]);
    // The process stops mid-stream: the session is dropped, never ended.
    drop(session);
    drop(port);
    drop(first);

    // The next instance holds no memory of it: only the durable record core reads back.
    let second = harness();
    let port =
        state_records::with_records(second.open_plane("ps8-after", CANONICAL).expect("open"));
    let mut out = Caller::default();
    let path = format!("/a2a/tasks/{ours}");
    let mut session = port
        .request(&request(ROOT_REST, "GET", &path), b"", &mut |item| {
            out.take(item)
        })
        .expect("get the task");
    assert_eq!(
        out.lookups,
        [(plane::LK_CALLER, 1, format!("task/{ours}").into_bytes())]
    );
    out.lookups.clear();
    from_core!(
        port,
        session,
        out,
        plane::P_LOOKUP,
        task_hit(&ours, &value).as_bytes()
    );
    assert_eq!(out.asks, [ask(GATE)]);
    out.asks.clear();
    gate!(port, session, Book::Approved, &mut |item| out.take(item));
    assert_eq!(out.forwards, [false]);
    let far = dialled!(port, session);
    assert_eq!(
        far.call().path.as_deref(),
        Some(format!("/peer/tasks/{FAR}").as_str()),
        "the task is picked up at its agent, under the agent's own id"
    );
    let done = serde_json::to_vec(
        &json!({"id": FAR, "contextId": "c1", "status": {"state": "TASK_STATE_COMPLETED"}}),
    )
    .expect("JSON");
    agent!(
        port,
        session,
        out,
        plane::P_HEAD,
        head(200, "application/json").as_bytes()
    );
    agent!(port, session, out, plane::P_BODY | plane::P_END, &done);
    port.end(session, &mut |item| out.take(item)).expect("end");
    assert_eq!(out.statuses, [200]);
    let read: Value = serde_json::from_slice(&out.body).expect("the task");
    assert_eq!(read["id"], ours.as_str());
    assert_eq!(
        out.records(),
        [(ours.clone(), 300, format!("vendor\ncompleted\n{FAR}"))]
    );
    assert_eq!(out.chain(&ours), 1, "one more event: completed");
    second.assert_needs_declared("ps8-after");
}

// ---- 4. retention ------------------------------------------------------------------------------------------

/// One fresh send, answered with the agent's task in `state`: the records the plane stated for it.
macro_rules! sent {
    ($port:expr, $out:expr, $state:expr) => {{
        let mut session = submitted!($port, false, false, $out);
        let _far = dialled!($port, session);
        let answer = serde_json::to_vec(
            &json!({"task": {"id": FAR, "contextId": "c1", "status": {"state": $state}}}),
        )
        .expect("JSON");
        agent!(
            $port,
            session,
            $out,
            plane::P_HEAD,
            head(200, "application/json").as_bytes()
        );
        agent!($port, session, $out, plane::P_BODY | plane::P_END, &answer);
        $port
            .end(session, &mut |item| $out.take(item))
            .expect("end");
    }};
}

#[test]
fn a_finished_task_is_kept_300_seconds_and_an_active_one_never_expires() {
    let host = harness();
    let port = state_records::with_records(host.open_plane("ps8-ttl", CANONICAL).expect("open"));
    for (state, word, ttl) in [
        ("TASK_STATE_COMPLETED", "completed", 300),
        ("TASK_STATE_FAILED", "failed", 300),
        ("TASK_STATE_INPUT_REQUIRED", "input-required", 0),
        ("TASK_STATE_WORKING", "working", 0),
    ] {
        let mut out = Caller::default();
        sent!(port, out, state);
        let records = out.records();
        assert_eq!(records.len(), 1, "{records:?}");
        assert_eq!(records[0].2, format!("vendor\n{word}\n{FAR}"));
        // The store answers the record until `ttl_s` has passed since this write and as missing after it (a
        // read just under 300 s finds it, one just after does not); 0 is no expiry.
        assert_eq!(records[0].1, ttl, "{word}");
    }
    host.assert_needs_declared("ps8-ttl");
}

#[test]
fn at_most_4096_finished_tasks_are_kept_and_the_oldest_goes_first() {
    let host = harness();
    let port = state_records::with_records(host.open_plane("ps8-cap", CANONICAL).expect("open"));
    let mut minted = Vec::with_capacity(4097);
    let mut deleted = Vec::new();
    for _ in 0..4097 {
        let mut out = Caller::default();
        sent!(port, out, "TASK_STATE_COMPLETED");
        minted.push(out.minted());
        deleted.append(&mut out.deletes);
    }
    assert_eq!(
        deleted,
        [format!("task/{}", minted[0]).into_bytes()],
        "with 4,097 finished tasks the oldest is gone and the newest 4,096 remain"
    );
    host.assert_needs_declared("ps8-cap");
}

// ---- 5. a tripped agent ------------------------------------------------------------------------------------

/// The contrast case 5 is drawn against: an agent the trust book does not serve is refused by the plane before
/// any FORWARD (403, its state named); no submission was admitted, so no task is made.
#[test]
fn an_agent_the_book_does_not_serve_is_refused_before_any_forward_and_makes_no_task() {
    for book in Book::refused() {
        let host = harness();
        let port =
            state_records::with_records(host.open_plane("ps8-unserved", CANONICAL).expect("open"));
        let mut out = Caller::default();
        let mut session = port
            .request(
                &request(ROOT_REST, "POST", "/a2a/message:send"),
                MESSAGE,
                &mut |item| out.take(item),
            )
            .expect("request");
        out.grants.clear();
        from_core!(
            port,
            session,
            out,
            plane::P_ENTITLE,
            entitlement(1).as_bytes()
        );
        assert_eq!(out.asks, [ask(GATE)]);
        let mut far = FarEnd::default();
        gate!(port, session, book, &mut |item| far.take(item));
        port.end(session, &mut |item| far.take(item)).expect("end");
        far.assert_refused(book.state(), 0);
        assert!(out.stores.is_empty() && out.forwards.is_empty());
        host.assert_needs_declared("ps8-unserved");
    }
}

#[test]
fn a_fresh_submission_to_a_tripped_agent_is_refused_unsent_with_503_and_reads_rejected() {
    const TEXT: &str = "no upstream is available for this request";
    for rpc in [false, true] {
        let host = harness();
        let port =
            state_records::with_records(host.open_plane("ps8-tripped", CANONICAL).expect("open"));
        let mut out = Caller::default();
        let mut session = submitted!(port, rpc, false, out);
        out.audits.clear();
        // The breaker is open: core's walk has no member to try and refuses before any socket. The agent is
        // never dialled (no `upstream`, no exchange, no card look).
        from_core!(
            port,
            session,
            out,
            plane::P_EXHAUSTED,
            refusal(503, TEXT).as_bytes()
        );
        port.end(session, &mut |item| out.take(item)).expect("end");
        assert_eq!(out.statuses, [503], "core's status is the caller's");
        assert_eq!(
            out.headers,
            [("content-type".to_owned(), b"application/json".to_vec())],
            "the Retry-After is core's, from the breaker's remaining cooldown, stamped on this head"
        );
        assert!(out.attempts.is_empty(), "no request went out");
        let body: Value = serde_json::from_slice(&out.body).expect("one JSON error");
        assert_eq!(body["error"]["message"], TEXT);
        let details = if rpc {
            // The implementation-defined server error: A2A's -32004 is UnsupportedOperation, which a breaker
            // refusal is not.
            assert_eq!(body["error"]["code"], -32000);
            assert!(body.get("result").is_none());
            &body["error"]["data"]
        } else {
            assert_eq!(body["error"]["code"], 503);
            &body["error"]["details"]
        };
        assert_eq!(details[0]["reason"], "UNAVAILABLE");
        let ours = out.minted();
        assert_eq!(
            details[1],
            json!({
                "@type": "type.googleapis.com/google.rpc.ResourceInfo",
                "resourceType": "a2a.busbar/task",
                "resourceName": ours.as_str(),
                "description": "about_task",
            }),
            "the refusal names the task"
        );
        assert_eq!(
            out.records(),
            [(ours.clone(), 300, "vendor\nrejected\n".to_owned())],
            "the task ends rejected, not failed, and is kept as a finished task"
        );
        assert_eq!(out.chain(&ours), 1);
        assert_eq!(out.facts, [plane::F_TASK_ID]);

        // The caller polls the task: busbar answers it from the caller's record, and still reaches no agent.
        let mut read = Caller::default();
        let path = format!("/a2a/tasks/{ours}");
        let get =
            format!(r#"{{"jsonrpc":"2.0","id":9,"method":"GetTask","params":{{"id":"{ours}"}}}}"#);
        let req = if rpc {
            request(ROOT_RPC, "POST", "/a2a")
        } else {
            request(ROOT_REST, "GET", &path)
        };
        let body: &[u8] = if rpc { get.as_bytes() } else { b"" };
        let mut session = port
            .request(&req, body, &mut |item| read.take(item))
            .expect("get the task");
        assert_eq!(
            read.lookups,
            [(plane::LK_CALLER, 1, format!("task/{ours}").into_bytes())]
        );
        read.lookups.clear();
        from_core!(
            port,
            session,
            read,
            plane::P_LOOKUP,
            task_hit(&ours, "vendor\nrejected\n").as_bytes()
        );
        port.end(session, &mut |item| read.take(item)).expect("end");
        assert_eq!(read.statuses, [200]);
        assert!(
            read.forwards.is_empty() && read.asks.is_empty(),
            "no agent is asked"
        );
        let task: Value = serde_json::from_slice(&read.body).expect("the task");
        if rpc {
            assert_eq!(task["id"], 9);
            assert_eq!(task["result"]["id"], ours.as_str());
            assert_eq!(task["result"]["status"]["state"], "TASK_STATE_REJECTED");
        } else {
            assert_eq!(task["id"], ours.as_str());
            assert_eq!(task["kind"], "task");
            assert_eq!(task["status"]["state"], "rejected");
        }
        host.assert_needs_declared("ps8-tripped");
    }
}

#[test]
fn every_delivered_stream_state_is_persisted_before_the_next_piece() {
    for rpc in [false, true] {
        let host = harness();
        let port =
            state_records::with_records(host.open_plane("event-states", CANONICAL).expect("open"));
        let mut out = Caller::default();
        let mut session = submitted!(port, rpc, true, out);
        let _far = dialled!(port, session);
        agent!(
            port,
            session,
            out,
            plane::P_HEAD,
            head(200, "text/event-stream").as_bytes()
        );
        let states = [
            "TASK_STATE_WORKING",
            "TASK_STATE_INPUT_REQUIRED",
            "TASK_STATE_WORKING",
            "TASK_STATE_COMPLETED",
        ];
        for (i, state) in states.into_iter().enumerate() {
            let frame = if i == 0 {
                opened(state)
            } else {
                moved(state, i == 3)
            };
            agent!(port, session, out, plane::P_BODY, &event(rpc, &frame));
            assert_eq!(
                out.records().len(),
                i + 1,
                "each event writes its state before another piece"
            );
        }
        let ours = out.minted();
        assert_eq!(out.chain(&ours), 4);
        let records = out.records();
        for ((_, ttl, value), state) in
            records
                .iter()
                .zip(["working", "input-required", "working", "completed"])
        {
            assert_eq!(*ttl, if state == "completed" { 300 } else { 0 });
            assert_eq!(value, &format!("vendor\n{state}\n{FAR}"));
        }
        agent!(port, session, out, plane::P_END, &[]);
        assert_eq!(
            out.records().len(),
            4,
            "end does not duplicate the last transition"
        );
        port.end(session, &mut |item| out.take(item)).expect("end");
    }
}

#[test]
fn unary_task_metadata_after_a_large_artifact_is_persisted() {
    for rpc in [false, true] {
        let host = harness();
        let port = state_records::with_records(
            host.open_plane("whole-unary-state", CANONICAL)
                .expect("open"),
        );
        let mut out = Caller::default();
        let mut session = submitted!(port, rpc, false, out);
        let _far = dialled!(port, session);
        agent!(
            port,
            session,
            out,
            plane::P_HEAD,
            head(200, "application/json").as_bytes()
        );
        // The id and state are beyond the former bounded head; the whole JSON has no SSE lines.
        let task = format!(
            r#"{{"artifacts":[{{"artifactId":"large","parts":[{{"text":"{}"}}]}}],"id":"{FAR}","contextId":"c1","status":{{"state":"TASK_STATE_COMPLETED"}}}}"#,
            "a".repeat(300 * 1024)
        );
        let reply = if rpc {
            format!(r#"{{"jsonrpc":"2.0","id":7,"result":{task}}}"#)
        } else {
            task
        };
        agent!(port, session, out, plane::P_BODY, reply.as_bytes());
        agent!(port, session, out, plane::P_END, &[]);
        let ours = out.minted();
        assert_eq!(
            out.records(),
            [(ours.clone(), 300, format!("vendor\ncompleted\n{FAR}"))]
        );
        assert_eq!(out.chain(&ours), 1);
        port.end(session, &mut |item| out.take(item)).expect("end");
    }
}

#[test]
fn an_incomplete_final_event_cannot_erase_the_last_complete_state() {
    let host = harness();
    let port = state_records::with_records(
        host.open_plane("partial-event-state", CANONICAL)
            .expect("open"),
    );
    let mut out = Caller::default();
    let mut session = submitted!(port, true, true, out);
    let _far = dialled!(port, session);
    agent!(
        port,
        session,
        out,
        plane::P_HEAD,
        head(200, "text/event-stream").as_bytes()
    );
    agent!(
        port,
        session,
        out,
        plane::P_BODY,
        &event(true, &opened("TASK_STATE_WORKING"))
    );
    let ours = out.minted();
    let padding = format!(": {}\r\n\r\n", "p".repeat(300 * 1024));
    agent!(port, session, out, plane::P_BODY, padding.as_bytes());
    agent!(
        port,
        session,
        out,
        plane::P_BODY,
        &event(true, &moved("TASK_STATE_INPUT_REQUIRED", false))
    );
    let mut partial = event(true, &moved("TASK_STATE_COMPLETED", true));
    partial.truncate(partial.len() - 16);
    partial.extend(std::iter::repeat_n(b'x', 100 * 1024));
    agent!(port, session, out, plane::P_BODY, &partial);
    agent!(port, session, out, plane::P_END, &[]);
    assert_eq!(
        out.records().last(),
        Some(&(ours.clone(), 0, format!("vendor\ninput-required\n{FAR}")))
    );
    assert_eq!(out.chain(&ours), 2);
    port.end(session, &mut |item| out.take(item)).expect("end");
}

#[test]
fn an_unfinished_same_binding_event_cannot_grow_past_the_response_limit() {
    const MAX: usize = 16 * 1024 * 1024;
    for rpc in [false, true] {
        let host = harness();
        let port = state_records::with_records(
            host.open_plane("bounded-stream", CANONICAL).expect("open"),
        );
        let mut out = Caller::default();
        let mut session = submitted!(port, rpc, true, out);
        let _far = dialled!(port, session);
        agent!(
            port,
            session,
            out,
            plane::P_HEAD,
            head(200, "text/event-stream").as_bytes()
        );
        let incomplete = vec![b' '; MAX];
        agent!(port, session, out, plane::P_BODY, &incomplete);
        assert_eq!(out.ends, 0, "exactly at the limit may still finish");
        agent!(port, session, out, plane::P_BODY, b"x");
        assert_eq!(out.ends, 1, "one oversized event ends immediately");
        assert!(contains(&out.body, b"more than busbar reads"));
        let delivered = out.body.len();
        agent!(port, session, out, plane::P_BODY, b"ignored");
        assert_eq!(out.body.len(), delivered);
    }
}

#[path = "support/state_cas.rs"]
mod state_cas;
