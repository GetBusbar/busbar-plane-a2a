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
//!    most 4,096 finished tasks are kept, oldest first (core evicts: LK_RETAIN, D_RETAIN_MAX).
//! 5. A fresh submission to a tripped agent is refused before any request goes out, 503 with core's text, an
//!    error naming the task, and the task reads `rejected`.

#[macro_use]
#[path = "support/gate.rs"]
mod gate;
mod support;
#[path = "support/unstamped.rs"]
mod unstamped;

use busbar_plugin_abi::fail::refused;
use busbar_plugin_abi::plane::{self, tag, EntitleAns, LookupHit, RefusalRec};
use busbar_plugin_abi::records::{Reply, Writer};
use busbar_plugin_abi::types::{Bytes, Pair, Str};
use busbar_plugin_test::{PlaneOut, TargetIn};
use gate::{ask, head, Ask, Book, FarEnd, CALL_EXCHANGE, GATE};
use serde_json::{json, Value};
use support::{harness, request, CANONICAL};

/// The task id fact the plane declares (`D_FACT_KEY` `task_id`, the third of its keys).
const TASK_ID: u32 = plane::FACT_KEY_FIRST + 2;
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
    facts: Vec<String>,
    grants: Vec<(u32, String)>,
    lookups: Vec<(u32, u32, Vec<u8>)>,
    stores: Vec<(u32, u64, Vec<u8>, Vec<u8>)>,
    deletes: Vec<Vec<u8>>,
    usage: Vec<(String, u64, u32, u32)>,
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
            PlaneOut::Fact(key, value) => {
                assert_eq!(key, TASK_ID);
                self.facts.push(format!("{value:?}"));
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
                .push((flags, ttl_s, key.to_vec(), value.to_vec())),
            PlaneOut::Delete { key, .. } => self.deletes.push(key.to_vec()),
            PlaneOut::Usage {
                class,
                amount,
                scale,
                source,
            } => self.usage.push((class.to_owned(), amount, scale, source)),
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
            .filter(|(flags, ..)| *flags & !plane::LK_RETAIN == plane::LK_CALLER)
            .filter_map(|(_, ttl, key, value)| {
                let id = std::str::from_utf8(key).ok()?.strip_prefix("task/")?;
                Some((
                    id.to_owned(),
                    *ttl,
                    String::from_utf8(unstamped::unstamped(key, value)).ok()?,
                ))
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

    /// Every USAGE of the `tasks` class the plane stated: amount, scale, source.
    fn tasks(&self) -> Vec<(u64, u32, u32)> {
        self.usage
            .iter()
            .filter(|(class, ..)| class == "tasks")
            .map(|(_, amount, scale, source)| (*amount, *scale, *source))
            .collect()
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
        port.piece(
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
        $port
            .piece(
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
        $port
            .piece(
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
        let port = host.open_plane("ps8-live", CANONICAL).expect("open");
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
fn a_stream_records_each_delivered_transition_in_order() {
    for rpc in [false, true] {
        let host = harness();
        let port = host.open_plane("ps8-transitions", CANONICAL).expect("open");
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
        let first = event(rpc, &json!({"task": {"id": FAR, "contextId": FAR}}));
        agent!(port, session, out, plane::P_BODY, &first);
        let ours = out.minted();
        assert_eq!(
            out.records(),
            [(ours.clone(), 0, format!("vendor\n\n{FAR}"))]
        );
        assert_eq!(out.chain(&ours), 0);
        let read = out.events();
        assert_eq!(payload(rpc, &read[0])["task"]["id"], ours.as_str());
        assert_eq!(payload(rpc, &read[0])["task"]["contextId"], ours.as_str());

        let update =
            |id, state| json!({"statusUpdate": {"taskId": id, "status": {"state": state}}});
        let mut batch = event(rpc, &update(FAR, "TASK_STATE_SUBMITTED"));
        let working = String::from_utf8(event(rpc, &update(FAR, "TASK_STATE_WORKING")))
            .expect("event text")
            .replacen("\"status\":{", "\"status\":{\r\ndata: ", 1);
        batch.extend_from_slice(working.as_bytes());
        batch.extend(event(rpc, &moved("TASK_STATE_WORKING", false)));
        batch.extend(event(rpc, &moved("TASK_STATE_SUBMITTED", false)));
        batch.extend(event(rpc, &update("other-task", "TASK_STATE_FAILED")));
        let input = event(rpc, &update(FAR, "TASK_STATE_INPUT_REQUIRED"));
        let (partial, blank) = input.split_at(input.len() - 2);
        batch.extend_from_slice(partial);
        agent!(port, session, out, plane::P_BODY, &batch);
        assert_eq!(out.records().len(), 3, "two transitions in one callback");
        assert_eq!(out.chain(&ours), 2);
        assert_eq!(out.events().len(), 6);

        agent!(port, session, out, plane::P_BODY, blank);
        assert_eq!(out.records().len(), 4);
        assert_eq!(out.chain(&ours), 3);
        agent!(
            port,
            session,
            out,
            plane::P_BODY,
            &event(rpc, &update(FAR, "TASK_STATE_WORKING"))
        );
        assert_eq!(out.records().len(), 5);

        let mut terminal = event(rpc, &update(FAR, "TASK_STATE_COMPLETED"));
        if rpc {
            terminal.truncate(terminal.len() - 2);
            agent!(port, session, out, plane::P_BODY, &terminal);
            assert_eq!(out.records().len(), 5, "the final event awaits the end");
        } else {
            terminal.extend(event(rpc, &moved("TASK_STATE_WORKING", false)));
            agent!(port, session, out, plane::P_BODY, &terminal);
            assert_eq!(out.records().len(), 6, "a terminal task cannot move again");
        }
        agent!(port, session, out, plane::P_END, &[]);
        port.end(session, &mut |item| out.take(item)).expect("end");
        assert_eq!(out.ends, 1);
        assert_eq!(out.facts, [format!("Text({ours:?})")]);
        let transitions = [
            ("task.submitted", "submitted"),
            ("task.working", "working"),
            ("task.interrupted", "input-required"),
            ("task.resumed", "working"),
            ("task.terminal", "completed"),
        ];
        let key = format!("task/{ours}");
        let chain = format!("task_event/{ours}");
        assert_eq!(out.stores.len(), 1 + 2 * transitions.len());
        for (stores, (kind, state)) in out.stores[1..].chunks_exact(2).zip(transitions) {
            let (flags, ttl, stored, value) = &stores[0];
            let terminal = state == "completed";
            assert_eq!(*ttl, if terminal { 300 } else { 0 });
            assert_eq!(
                *flags,
                plane::LK_CALLER | if terminal { plane::LK_RETAIN } else { 0 }
            );
            assert_eq!(stored.as_slice(), key.as_bytes());
            assert_eq!(
                unstamped::unstamped(stored, value),
                format!("vendor\n{state}\n{FAR}").as_bytes()
            );

            let (flags, ttl, stored, value) = &stores[1];
            assert_eq!((*flags, *ttl), (plane::LK_CALLER | plane::LK_CHAIN, 0));
            assert_eq!(stored.as_slice(), chain.as_bytes());
            let mut fields = Vec::new();
            for field in [kind, ours.as_str(), "vendor", state] {
                fields.extend_from_slice(&u32::try_from(field.len()).expect("short").to_be_bytes());
                fields.extend_from_slice(field.as_bytes());
            }
            assert!(value.ends_with(&fields), "{kind}: {value:?}");
        }
        let read = out.events();
        let terminal = &payload(rpc, &read[8])["statusUpdate"];
        assert_eq!(terminal["taskId"], ours.as_str());
        assert_eq!(terminal["status"]["state"], "TASK_STATE_COMPLETED");
        host.assert_needs_declared("ps8-transitions");
    }
}

#[test]
fn a_hop_failing_before_the_first_event_or_whole_task_answers_502() {
    for (rpc, stream) in [(false, true), (true, true), (false, false), (true, false)] {
        let host = harness();
        let port = host.open_plane("ps8-early", CANONICAL).expect("open");
        let mut out = Caller::default();
        let mut session = submitted!(port, rpc, stream, out);
        let far = dialled!(port, session);
        let sent = far.call().body.as_ref().expect("request body").len();
        let (content_type, partial) = if stream {
            ("text/event-stream", &b"data: {"[..])
        } else {
            ("application/json", &b"{"[..])
        };
        agent!(
            port,
            session,
            out,
            plane::P_HEAD,
            head(200, content_type).as_bytes()
        );
        agent!(port, session, out, plane::P_BODY, partial);
        let failure = refusal(502, "the upstream failed before its reply ended");
        for _ in 0..2 {
            agent!(port, session, out, plane::P_ERROR, failure.as_bytes());
        }
        let message = if stream {
            assert!(out.statuses.is_empty());
            assert_eq!(
                out.attempts,
                [(
                    plane::ATT_RETRY,
                    plane::FC_SERVER,
                    0,
                    "the exchange with the agent failed".to_owned()
                )]
            );
            from_core!(port, session, out, plane::P_EXHAUSTED, failure.as_bytes());
            "the upstream failed before its reply ended"
        } else {
            assert!(
                out.attempts.is_empty(),
                "the peer already accepted the submission"
            );
            "the agent accepted the message but its reply was interrupted"
        };
        port.end(session, &mut |item| out.take(item)).expect("end");
        assert_eq!(out.statuses, [502], "the caller's answer is the 502 alone");
        assert_eq!(
            out.usage
                .iter()
                .map(|(class, amount, ..)| (class.clone(), *amount))
                .collect::<Vec<_>>(),
            [
                ("a2a.request_bytes".to_owned(), sent as u64),
                ("a2a.response_bytes".to_owned(), partial.len() as u64)
            ]
        );
        assert_eq!(out.ends, 1);
        let body: Value = serde_json::from_slice(&out.body).expect("one JSON error");
        assert_eq!(body["error"]["message"], message);
        assert!(
            !contains(&out.body, b"text/event-stream"),
            "no stream began"
        );
        host.assert_needs_declared("ps8-early");
    }
}

#[test]
fn a_retry_after_an_incomplete_event_relays_and_records_the_new_stream() {
    let host = harness();
    let port = host.open_plane("ps8-retry", CANONICAL).expect("open");
    let mut out = Caller::default();
    let mut session = submitted!(port, false, true, out);
    let _far = dialled!(port, session);
    let streaming = head(200, "text/event-stream");
    agent!(port, session, out, plane::P_HEAD, streaming.as_bytes());
    let abandoned = format!("data: {{\"task\":{{\"id\":\"{}", "abandoned".repeat(32));
    agent!(port, session, out, plane::P_BODY, abandoned.as_bytes());
    agent!(port, session, out, plane::P_ERROR, &[]);
    assert!(out.statuses.is_empty());
    assert!(out.body.is_empty());
    assert!(out.records().is_empty());
    assert_eq!(out.attempts.len(), 1);
    assert_eq!(out.attempts[0].0, plane::ATT_RETRY);

    let mut retry = FarEnd::default();
    port.upstream(
        &mut session,
        &TargetIn {
            attempt: 1,
            flags: 0,
            protocol: "a2a",
            member: "",
            base_path: "/peer",
            upstream: "vendor",
            provider: "",
            params: &[],
            admission: &[],
        },
        &mut |item| retry.take(item),
    )
    .expect("the agent is retried on exchange 0");
    assert_eq!(retry.exchanges.len(), 1);
    assert_eq!(retry.exchanges[0].body.as_deref(), Some(MESSAGE));
    let complete = event(false, &opened("TASK_STATE_COMPLETED"));
    assert!(
        abandoned.len() > complete.len(),
        "the old search cursor is past the new event"
    );
    for (flags, bytes) in [
        (plane::P_HEAD, streaming.as_bytes()),
        (plane::P_BODY, complete.as_slice()),
    ] {
        port.piece(
            &mut session,
            plane::FROM_UPSTREAM,
            0,
            flags,
            bytes,
            &mut |item| out.take(item),
        )
        .expect("the retried stream");
    }
    assert_eq!(out.statuses, [200]);
    let id = out.minted();
    assert_eq!(
        out.events(),
        [
            json!({"task": {"id": id, "contextId": "c1", "status": {"state": "TASK_STATE_COMPLETED"}}})
        ]
    );
    assert_eq!(
        out.records(),
        [(id, 300, format!("vendor\ncompleted\n{FAR}"))]
    );
    port.piece(
        &mut session,
        plane::FROM_UPSTREAM,
        0,
        plane::P_END,
        &[],
        &mut |item| out.take(item),
    )
    .expect("the retried stream ends");
    port.end(session, &mut |item| out.take(item)).expect("end");
    assert_eq!(out.ends, 1);
    assert_eq!(
        out.usage
            .iter()
            .map(|(class, amount, ..)| (class.clone(), *amount))
            .collect::<Vec<_>>(),
        // The retried stream's first whole event names the fresh task: counted once (`tasks`, 11f9be7); the
        // abandoned fragment named none.
        [
            ("tasks".to_owned(), 1),
            ("a2a.request_bytes".to_owned(), (2 * MESSAGE.len()) as u64),
            (
                "a2a.response_bytes".to_owned(),
                (abandoned.len() + complete.len()) as u64
            ),
        ]
    );
    host.assert_needs_declared("ps8-retry");
}

#[test]
fn a_hop_failing_after_the_first_event_ends_the_stream_and_the_task_failed() {
    for rpc in [false, true] {
        let host = harness();
        let port = host.open_plane("ps8-late", CANONICAL).expect("open");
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
        // The terminal event is missing its blank line when the hop breaks.
        let mut terminal = event(rpc, &moved("TASK_STATE_COMPLETED", true));
        terminal.truncate(terminal.len() - 2);
        agent!(port, session, out, plane::P_BODY, &terminal);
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
            !contains(&out.body, b"TASK_STATE_COMPLETED"),
            "an unfinished event is never relayed"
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

/// XD-MIDSTREAM: the agent's reply broke off after the caller's stream began (core's REFUSAL 502 R_NO_ROUTE,
/// "the upstream failed before its reply ended"). That is the agent's response gone bad, A2A's
/// `InvalidAgentResponse` (-32006, 502), not a refusal of busbar's own: the one error event names a
/// `google.rpc.ErrorInfo` under `a2a-protocol.org` on HTTP+JSON (`error.details`) as on JSON-RPC
/// (`error.data`), the shape the xdialect stream and subscribe cases end a failed stream with.
#[test]
fn a_hop_failing_after_the_first_event_ends_the_stream_on_an_invalid_agent_response() {
    for rpc in [false, true] {
        let host = harness();
        let port = host.open_plane("ps8-late-error", CANONICAL).expect("open");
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
            failure["message"], "the upstream failed before its reply ended",
            "{failure}"
        );
        let info = if rpc {
            assert_eq!(failure["code"], -32006, "{failure}");
            &failure["data"][0]
        } else {
            assert_eq!(failure["code"], 502, "{failure}");
            &failure["details"][0]
        };
        assert_eq!(info["domain"], "a2a-protocol.org", "{failure}");
        assert_eq!(info["reason"], "INVALID_AGENT_RESPONSE", "{failure}");
        host.assert_needs_declared("ps8-late-error");
    }
}

// ---- 2. a stream runs at most 600 seconds -------------------------------------------------------------------

#[test]
fn the_plane_states_a_600_second_stream_ceiling_to_core() {
    let host = harness();
    let port = host.open_plane("ps8-ceiling", CANONICAL).expect("open");
    // Core bounds the stream by exactly this (its unit deadline for a streamed answer); unstated, core would
    // use the deployment's upstream request timeout instead, a number that is not the plane's.
    assert_eq!(port.session_ceiling_s(), Some(600));
}

#[test]
fn a_stream_cut_at_its_ceiling_is_closed_with_its_task_never_left_submitted() {
    for rpc in [false, true] {
        let host = harness();
        let port = host.open_plane("ps8-cut", CANONICAL).expect("open");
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
    let port = first.open_plane("ps8-before", CANONICAL).expect("open");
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
    let (ours, ttl, _) = records[0].clone();
    let stored_key = format!("task/{ours}");
    let (_, _, _, value) = out
        .stores
        .iter()
        .find(|(_, _, key, _)| key == stored_key.as_bytes())
        .expect("task STORE");
    let value = std::str::from_utf8(value).expect("task record");
    let at = value
        .strip_prefix("vendor\nworking\x1f")
        .and_then(|s| s.strip_suffix("\x1fc1\nfar-1"))
        .expect("state, context and upstream ID in the emitted record");
    assert!(at.parse::<u64>().is_ok(), "the stored status time: {at}");
    let lookup = task_hit(&ours, value);
    assert_eq!(ttl, 0, "an active task has no expiry");
    assert_eq!(out.chain(&ours), 1, "its provenance: one event");
    assert_eq!(out.facts, [format!("Text({ours:?})")]);
    // The process stops mid-stream: the session is dropped, never ended.
    drop(session);
    drop(port);
    drop(first);

    // The next instance holds no memory of it: only the durable record core reads back.
    let second = harness();
    let port = second.open_plane("ps8-after", CANONICAL).expect("open");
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
    from_core!(port, session, out, plane::P_LOOKUP, lookup.as_bytes());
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
    let done = serde_json::to_vec(&json!({"id": FAR, "status": {"state": "TASK_STATE_COMPLETED"}}))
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
    let (_, _, _, value) = out
        .stores
        .iter()
        .find(|(_, _, key, _)| key == stored_key.as_bytes())
        .expect("completed task STORE");
    assert!(
        value.ends_with(b"\x1fc1\nfar-1"),
        "the restored context survives a reply that omits it"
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
    let port = host.open_plane("ps8-ttl", CANONICAL).expect("open");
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

/// Core keeps the 4,096 finished tasks: the plane states the bound (`D_RETAIN_MAX`) and stores every finished
/// task's record with `LK_RETAIN`; core evicts the oldest-written in the same commit as the write that passes it
/// (kernel proof: `plugin_records::tests::retain::at_most_4096_finished_tasks_are_kept_and_the_oldest_goes_first`).
/// The plane deletes nothing itself.
#[test]
fn at_most_4096_finished_tasks_are_kept_and_the_oldest_goes_first() {
    let host = harness();
    let port = host.open_plane("ps8-cap", CANONICAL).expect("open");
    assert_eq!(port.retain_max(), Some(4096));
    for _ in 0..4097 {
        let mut out = Caller::default();
        sent!(port, out, "TASK_STATE_COMPLETED");
        assert!(
            out.deletes.is_empty(),
            "the plane deletes no task: core evicts"
        );
        let finished: Vec<_> = out
            .stores
            .iter()
            .filter(|(_, ttl, key, _)| *ttl == 300 && key.starts_with(b"task/"))
            .collect();
        assert_eq!(finished.len(), 1, "one finished record per task");
        assert_eq!(finished[0].0, plane::LK_CALLER | plane::LK_RETAIN);
    }
    host.assert_needs_declared("ps8-cap");
}

// ---- 5. a tripped agent ------------------------------------------------------------------------------------

#[test]
fn the_plane_requests_that_agents_stay_eligible_below_the_trip_threshold() {
    let host = harness();
    let port = host.open_plane("ps8-trip-only", CANONICAL).expect("open");
    assert_ne!(port.facts() & plane::FB_TRIP_ONLY, 0);
}

/// The contrast case 5 is drawn against: an agent the trust book does not serve is refused by the plane before
/// any FORWARD (403, its state named); no submission was admitted, so no task is made.
#[test]
fn an_agent_the_book_does_not_serve_is_refused_before_any_forward_and_makes_no_task() {
    for book in Book::refused() {
        let host = harness();
        let port = host.open_plane("ps8-unserved", CANONICAL).expect("open");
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
    let v1_header = [Pair {
        name: Str::new("A2A-Version"),
        value: Bytes::new(b"1.0"),
    }];
    for (rpc, mount, query, headers, state) in [
        (false, "/a2a", "", &[][..], "rejected"),
        (
            false,
            "/a2a",
            "A2A-Version=1.0",
            &[][..],
            "TASK_STATE_REJECTED",
        ),
        (false, "/a2a/v1", "", v1_header.as_slice(), "rejected"),
        (true, "/a2a", "", &[][..], "TASK_STATE_REJECTED"),
    ] {
        let host = harness();
        let port = host.open_plane("ps8-tripped", CANONICAL).expect("open");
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
        // A refusal is not an A2A error: on HTTP+JSON (AIP-193) it names no ErrorInfo, so the task it ended is
        // the one detail; JSON-RPC keeps the ErrorInfo first.
        let named = if rpc {
            assert_eq!(details[0]["reason"], "UNAVAILABLE");
            1
        } else {
            assert_eq!(body["error"]["status"], "UNAVAILABLE");
            0
        };
        assert_eq!(details.as_array().map(Vec::len), Some(named + 1));
        let ours = out.minted();
        assert_eq!(
            details[named],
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
        assert_eq!(out.facts, [format!("Text({ours:?})")]);

        // The caller polls the task: busbar answers it from the caller's record, and still reaches no agent.
        let mut read = Caller::default();
        let path = format!("{mount}/tasks/{ours}");
        let get =
            format!(r#"{{"jsonrpc":"2.0","id":9,"method":"GetTask","params":{{"id":"{ours}"}}}}"#);
        let mut req = if rpc {
            request(ROOT_RPC, "POST", mount)
        } else {
            request(ROOT_REST, "GET", &path)
        };
        req.query = query;
        req.headers = headers;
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
        let task = if rpc {
            assert_eq!(task["id"], 9);
            &task["result"]
        } else {
            &task
        };
        assert_eq!(task["id"], ours.as_str());
        assert_eq!(task["status"]["state"], state, "{path}?{query}");
        if state == "rejected" {
            assert_eq!(task["kind"], "task");
        }
        host.assert_needs_declared("ps8-tripped");
    }
}

// ---- 6. a task is a counted unit ---------------------------------------------------------------------------

/// The one USAGE a fresh task states: `tasks` = 1, scale 0, reported by the plane.
const ONE_TASK: (u64, u32, u32) = (1, 0, plane::SRC_REPORTED);

/// GENERIC UNITS: `tasks` is a unit an operator can price, limit and budget. A fresh task the agent accepts is
/// counted once, as the running total 1 (USAGE is cumulative), when the agent's answer first names it: a stream
/// at its first event (later events and the end state no more), a unary answer when it ends. An answer that
/// names no task (the agent answered with a message) makes none.
#[test]
fn a_fresh_task_reports_one_task_once() {
    for rpc in [false, true] {
        // A stream: counted at the first event that names the task, and never again.
        let host = harness();
        let port = host.open_plane("tasks-stream", CANONICAL).expect("open");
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
        assert!(out.tasks().is_empty(), "no task is named yet");
        agent!(
            port,
            session,
            out,
            plane::P_BODY,
            &event(rpc, &opened("TASK_STATE_WORKING"))
        );
        assert_eq!(out.tasks(), [ONE_TASK], "counted at the first event");
        agent!(
            port,
            session,
            out,
            plane::P_BODY,
            &event(rpc, &moved("TASK_STATE_COMPLETED", true))
        );
        agent!(port, session, out, plane::P_END, &[]);
        port.end(session, &mut |item| out.take(item)).expect("end");
        assert_eq!(out.tasks(), [ONE_TASK], "one task, stated once");
        assert_eq!(out.facts.len(), 1, "one task id fact");
        host.assert_needs_declared("tasks-stream");

        // A unary send: counted when the answer that names the task ends.
        let host = harness();
        let port = host.open_plane("tasks-send", CANONICAL).expect("open");
        let mut out = Caller::default();
        let mut session = submitted!(port, rpc, false, out);
        let _far = dialled!(port, session);
        let task = opened("TASK_STATE_COMPLETED");
        let answer = if rpc {
            json!({"jsonrpc": "2.0", "id": 7, "result": task})
        } else {
            task
        };
        agent!(
            port,
            session,
            out,
            plane::P_HEAD,
            head(200, "application/json").as_bytes()
        );
        agent!(
            port,
            session,
            out,
            plane::P_BODY | plane::P_END,
            &serde_json::to_vec(&answer).expect("JSON")
        );
        port.end(session, &mut |item| out.take(item)).expect("end");
        assert_eq!(out.statuses, [200]);
        assert_eq!(out.tasks(), [ONE_TASK]);
        assert_eq!(out.facts.len(), 1, "one task id fact");
        host.assert_needs_declared("tasks-send");

        // A send the agent answers with a message: no task was made, so none is counted.
        let host = harness();
        let port = host.open_plane("tasks-message", CANONICAL).expect("open");
        let mut out = Caller::default();
        let mut session = submitted!(port, rpc, false, out);
        let _far = dialled!(port, session);
        let message = json!({"message": {"messageId": "r1", "role": "ROLE_AGENT", "parts": [{"text": "hi"}]}});
        let answer = if rpc {
            json!({"jsonrpc": "2.0", "id": 7, "result": message})
        } else {
            message
        };
        agent!(
            port,
            session,
            out,
            plane::P_HEAD,
            head(200, "application/json").as_bytes()
        );
        agent!(
            port,
            session,
            out,
            plane::P_BODY | plane::P_END,
            &serde_json::to_vec(&answer).expect("JSON")
        );
        port.end(session, &mut |item| out.take(item)).expect("end");
        assert!(out.tasks().is_empty(), "an answer naming no task made none");
        assert!(out.facts.is_empty());
        host.assert_needs_declared("tasks-message");
    }
}

/// A message continuing a task the caller holds opens no task: the agent is reached under its own id for it, the
/// task's record moves, and no `tasks` is stated.
#[test]
fn a_continued_task_reports_no_task() {
    const CONTINUE_REST: &[u8] =
        br#"{"message":{"messageId":"m2","role":"ROLE_USER","taskId":"t1","parts":[{"text":"more"}]}}"#;
    const CONTINUE_RPC: &[u8] = br#"{"jsonrpc":"2.0","id":7,"method":"SendMessage","params":{"message":{"messageId":"m2","role":"ROLE_USER","taskId":"t1","parts":[{"text":"more"}]}}}"#;
    for rpc in [false, true] {
        let host = harness();
        let port = host.open_plane("tasks-continued", CANONICAL).expect("open");
        let mut out = Caller::default();
        let (req, body) = if rpc {
            (request(ROOT_RPC, "POST", "/a2a"), CONTINUE_RPC)
        } else {
            (
                request(ROOT_REST, "POST", "/a2a/message:send"),
                CONTINUE_REST,
            )
        };
        let mut session = port
            .request(&req, body, &mut |item| out.take(item))
            .expect("request");
        assert_eq!(out.lookups, [(plane::LK_CALLER, 1, b"task/t1".to_vec())]);
        out.lookups.clear();
        from_core!(
            port,
            session,
            out,
            plane::P_LOOKUP,
            task_hit("t1", &format!("vendor\nworking\n{FAR}")).as_bytes()
        );
        assert_eq!(out.asks, [ask(GATE)]);
        out.asks.clear();
        gate!(port, session, Book::Approved, &mut |item| out.take(item));
        assert_eq!(out.forwards, [false]);
        let _far = dialled!(port, session);
        let task = opened("TASK_STATE_COMPLETED");
        let answer = if rpc {
            json!({"jsonrpc": "2.0", "id": 7, "result": task})
        } else {
            task
        };
        agent!(
            port,
            session,
            out,
            plane::P_HEAD,
            head(200, "application/json").as_bytes()
        );
        agent!(
            port,
            session,
            out,
            plane::P_BODY | plane::P_END,
            &serde_json::to_vec(&answer).expect("JSON")
        );
        port.end(session, &mut |item| out.take(item)).expect("end");
        assert_eq!(out.statuses, [200]);
        assert!(
            out.facts.is_empty(),
            "a continued task's id is the caller's already"
        );
        assert!(out.tasks().is_empty(), "a continued task is not a new one");
        assert!(
            out.usage
                .iter()
                .any(|(class, ..)| class == "a2a.response_bytes"),
            "the exchange itself is still metered"
        );
        host.assert_needs_declared("tasks-continued");
    }
}

/// A fresh submission refused before it reached the agent (a tripped agent: core's walk refuses it unsent) ends
/// `rejected` under a task id of busbar's, but the agent accepted no task, so no `tasks` is stated.
#[test]
fn a_submission_rejected_before_the_agent_reports_no_task() {
    for (rpc, stream) in [(false, false), (true, false), (false, true), (true, true)] {
        let host = harness();
        let port = host.open_plane("tasks-rejected", CANONICAL).expect("open");
        let mut out = Caller::default();
        let mut session = submitted!(port, rpc, stream, out);
        from_core!(
            port,
            session,
            out,
            plane::P_EXHAUSTED,
            refusal(503, "no upstream is available for this request").as_bytes()
        );
        port.end(session, &mut |item| out.take(item)).expect("end");
        assert_eq!(out.statuses, [503]);
        assert_eq!(out.facts.len(), 1, "the rejected task is named");
        assert!(out.tasks().is_empty(), "a rejected submission made no task");
        assert!(out.usage.is_empty(), "nothing reached the agent");
        host.assert_needs_declared("tasks-rejected");
    }
}
