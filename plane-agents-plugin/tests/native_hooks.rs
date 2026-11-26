// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Request-stage hooks at the native plane boundary (core #460; docs/a2a.md "Hooks", docs/hooks.md "The other
//! two planes"): on `RQ_PROJECT` the request answer carries the PJ_* size facts and one CONVERSATION, the method
//! as the target and `params` (a message's `parts` included) as the arguments; a hook's veto is answered at the
//! hook's own status; a hook's rewrite replaces the params the agent is sent, or is refused R_INVALID and core
//! keeps the original (IF 8.6 `rewrite`).

#[macro_use]
#[path = "support/gate.rs"]
mod gate;
mod support;

use busbar_plugin_abi::fail::{fact, refused};
use busbar_plugin_abi::plane::{self, tag, EntitleAns, LookupHit, RefusalRec};
use busbar_plugin_abi::records::{Reply, Writer};
use busbar_plugin_test::{PlaneOut, PortError};
use gate::{ask, Book, FarEnd};
use support::{harness, request, CANONICAL};

const AGENT_RPC: u32 = 3;
const AGENT_REST: u32 = 4;

/// The PJ_* keys a one-turn projection answers.
const SIZE_FACTS: [u32; 7] = [
    fact::PJ_TOTAL_CHARS,
    fact::PJ_MESSAGE_COUNT,
    fact::PJ_SYSTEM_CHARS,
    fact::PJ_STREAM,
    fact::PJ_TEXT_COMPLETE,
    plane::FACT_KEY_FIRST,
    plane::FACT_KEY_FIRST + 1,
];

/// The params of the submission the tests send, as the caller wrote them (compact, so the projection's text is
/// these exact bytes).
const PARAMS: &str =
    r#"{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"call 555-0100 ☃"}]}}"#;

fn rpc_body(method: &str, params: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":"c1","method":"{method}","params":{params}}}"#)
}

/// The CONVERSATION a hook screens: one user turn whose content is `params` as JSON text.
fn conversation_of(params: &str) -> Vec<u8> {
    let mut quoted = String::new();
    for c in params.chars() {
        match c {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            c => quoted.push(c),
        }
    }
    format!(r#"{{"messages":[{{"role":"user","content":"{quoted}"}}]}}"#).into_bytes()
}

/// What a request (or rewrite) answer carried: its intents, the projection's facts and conversations.
#[derive(Default)]
struct Answer {
    grants: Vec<String>,
    lookups: usize,
    facts: Vec<(u32, String)>,
    /// The PROJECT_FIELDs (name, value): the plane's declared `tool_count`, in a request answer only.
    fields: Vec<(String, String)>,
    conversations: Vec<Vec<u8>>,
    handles: Vec<String>,
}

impl Answer {
    fn take(&mut self, out: PlaneOut<'_>) {
        match out {
            PlaneOut::Handle(id) => self.handles.push(id.to_owned()),
            PlaneOut::Entitle { grant, .. } => self.grants.push(grant.to_owned()),
            PlaneOut::Lookup { .. } => self.lookups += 1,
            PlaneOut::Fact(key, value) => self.facts.push((key, format!("{value:?}"))),
            PlaneOut::ProjectField(key, value) => {
                self.fields.push((key.to_owned(), value.to_owned()))
            }
            PlaneOut::Conversation(bytes) => self.conversations.push(bytes.to_vec()),
            _ => panic!(
                "a request answer carries its intent and, on RQ_PROJECT, the projection only"
            ),
        }
    }

    /// The projection's numeric facts for `params`: the five PJ_* size facts, then the plane's own message and
    /// part counts (`submitted` = (messages, parts): a submission's, (0, 0) for a task verb).
    fn sized(&self, params: &str, stream: bool, submitted: (usize, usize)) {
        // The safe host exposes FactRef through PlaneOut, but does not re-export its variants.
        let values = [
            params.chars().count(),
            1,
            0,
            usize::from(stream),
            1,
            submitted.0,
            submitted.1,
        ];
        let expected: Vec<_> = SIZE_FACTS
            .into_iter()
            .zip(values)
            .map(|(key, value)| (key, format!("U({value})")))
            .collect();
        assert_eq!(self.facts, expected, "the seven numeric projection facts");
    }

    /// A request answer's projection names the one method as its one tool (the declared `tool_count` field).
    fn one_tool(&self) {
        assert_eq!(
            self.fields,
            [("tool_count".to_owned(), "1".to_owned())],
            "the projection's tool count"
        );
    }
}

fn granted() -> Reply {
    let mut answer = Reply::new();
    answer
        .put_pod(
            tag::ENTITLE_ANS,
            &EntitleAns {
                check: 1,
                granted: 1,
            },
        )
        .expect("grant");
    answer
}

fn held_task() -> Reply {
    let mut answer = Reply::new();
    answer
        .put_pod_tail(
            tag::LOOKUP_HIT,
            &LookupHit {
                lookup: 0,
                key_len: 7,
            },
            b"task/t1vendor\nworking\nfar-t1",
        )
        .expect("caller task");
    answer
}

/// Core's FROM_CORE `$answer` (with `$flags`) admits `$session`: the plane asks the trust book about the agent's
/// card (and nothing else); the book's `DISTRUST_NONE` forwards it (FORWARD + W_UPSTREAM + the applied audit).
macro_rules! forward {
    ($port:expr, $session:expr, $flags:expr, $answer:expr) => {{
        let mut asked = Vec::new();
        $port
            .piece(
                &mut $session,
                plane::FROM_CORE,
                0,
                $flags,
                $answer.as_bytes(),
                &mut |item| match item {
                    PlaneOut::Trust {
                        check,
                        op,
                        party,
                        item,
                    } => asked.push((
                        check,
                        op,
                        party.to_owned(),
                        item.map(|(name, digest)| (name.to_owned(), digest)),
                    )),
                    _ => panic!(
                        "core's answer admits the call and asks the trust book, nothing else"
                    ),
                },
            )
            .expect("admitted");
        assert_eq!(
            asked,
            [ask(gate::GATE)],
            "the trust book is asked before anything is forwarded"
        );
        let mut forwards = 0;
        gate!($port, $session, Book::Approved, &mut |item| match item {
            PlaneOut::Forward { .. } => forwards += 1,
            PlaneOut::Want(..) | PlaneOut::Audit { .. } => {}
            _ => panic!("the book's word forwards the request and does nothing else"),
        });
        assert_eq!(forwards, 1, "the request is forwarded");
    }};
}

/// The body `$session` sends the agent: core dials, the card is looked at on exchange 0, and the call goes out on
/// its own exchange once the book serves the card it just sighted.
macro_rules! sent {
    ($port:expr, $session:expr) => {{
        let mut far = FarEnd::default();
        look!($port, $session, "/peer", Book::Approved, far);
        far.call().body.clone().expect("the call carries a body")
    }};
}

/// `$method` with `$body` on `$route`/`$path` and request flags `$flags`: evaluates to the session and what the
/// request answer carried.
macro_rules! asked {
    ($port:expr, $route:expr, $path:expr, $flags:expr, $body:expr) => {{
        let mut req = request($route, "POST", $path);
        req.flags = $flags;
        let mut answer = Answer::default();
        let session = $port
            .request(&req, $body, &mut |item| answer.take(item))
            .expect("request");
        (session, answer)
    }};
}

/// A JSON-RPC submission to `vendor`, granted and forwarded: evaluates to the session and the request answer.
macro_rules! forwarded_send {
    ($port:expr, $flags:expr, $body:expr) => {{
        let (mut session, answer) = asked!($port, AGENT_RPC, "/a2a/agents/vendor", $flags, $body);
        assert_eq!(answer.grants, ["agent:vendor"]);
        forward!($port, session, plane::P_ENTITLE, granted());
        (session, answer)
    }};
}

#[test]
fn rq_project_answers_pj_facts_and_one_conversation() {
    let host = harness();
    let port = host.open_plane("hooks-project", CANONICAL).expect("open");
    let body = rpc_body("SendMessage", PARAMS);

    let (session, answer) = forwarded_send!(port, plane::RQ_PROJECT, body.as_bytes());
    answer.sized(PARAMS, false, (1, 1));
    answer.one_tool();
    assert_eq!(answer.conversations, [conversation_of(PARAMS)]);
    port.end(session, &mut |_| {}).expect("end");

    // Without RQ_PROJECT no hook needs the projection, and none is answered.
    let (session, answer) = forwarded_send!(port, 0, body.as_bytes());
    assert!(answer.facts.is_empty(), "no PJ_* fact without RQ_PROJECT");
    assert!(
        answer.conversations.is_empty(),
        "no CONVERSATION without RQ_PROJECT"
    );
    port.end(session, &mut |_| {}).expect("end");

    // A streamed submission and a task verb are projected on their params as well.
    let stream = rpc_body("SendStreamingMessage", PARAMS);
    let (session, answer) = forwarded_send!(port, plane::RQ_PROJECT, stream.as_bytes());
    answer.sized(PARAMS, true, (1, 1));
    answer.one_tool();
    assert_eq!(answer.conversations, [conversation_of(PARAMS)]);
    port.end(session, &mut |_| {}).expect("end");

    let get = rpc_body("GetTask", r#"{"id":"t1"}"#);
    let (session, answer) = asked!(
        port,
        AGENT_RPC,
        "/a2a/agents/vendor",
        plane::RQ_PROJECT,
        get.as_bytes()
    );
    assert_eq!(answer.lookups, 1);
    answer.sized(r#"{"id":"t1"}"#, false, (0, 0));
    answer.one_tool();
    assert_eq!(answer.conversations, [conversation_of(r#"{"id":"t1"}"#)]);
    port.end(session, &mut |_| {}).expect("end");
    host.assert_needs_declared("hooks-project");
}

#[test]
fn a_prompt_granted_gate_screens_message_parts() {
    let host = harness();
    let port = host.open_plane("hooks-parts", CANONICAL).expect("open");

    // JSON-RPC: the arguments are `params`, the message's parts text inside them.
    let body = rpc_body("SendMessage", PARAMS);
    let (session, answer) = forwarded_send!(port, plane::RQ_PROJECT, body.as_bytes());
    let [conversation] = answer.conversations.as_slice() else {
        panic!("one CONVERSATION");
    };
    assert!(
        String::from_utf8_lossy(conversation).contains("call 555-0100 ☃"),
        "the gate screens the message's parts text"
    );
    port.end(session, &mut |_| {}).expect("end");

    // HTTP+JSON: the body is the params.
    let (session, answer) = asked!(
        port,
        AGENT_REST,
        "/a2a/agents/vendor/message:send",
        plane::RQ_PROJECT,
        PARAMS.as_bytes()
    );
    assert_eq!(answer.grants, ["agent:vendor"]);
    answer.sized(PARAMS, false, (1, 1));
    assert_eq!(answer.conversations, [conversation_of(PARAMS)]);
    port.end(session, &mut |_| {}).expect("end");
    host.assert_needs_declared("hooks-parts");
}

#[test]
fn a_gate_veto_is_answered_at_the_hooks_status() {
    // DES-a2a-rq C4 (AGREED 2026-11-17): a core refusal is JSON-RPC -32000 at the refusal's status; gRPC's status
    // is keyed on the refusal's HTTP status (401 -> 16, 403 and a policy 4xx -> 7, 429 -> 8, 503 -> 14), never on
    // the REFUSAL code, which the plane cannot tell apart from an entitlement's.
    let host = harness();
    let port = host.open_plane("hooks-veto", CANONICAL).expect("open");
    let text = "pii-screen: a phone number is not sent to this agent";
    for (status, grpc) in [(451, "7"), (403, "7"), (401, "16"), (429, "8"), (503, "14")] {
        let mut refusal = Reply::new();
        refusal
            .put_pod_tail(
                tag::REFUSAL,
                &RefusalRec {
                    status,
                    code: refused::R_POLICY,
                },
                text.as_bytes(),
            )
            .expect("refusal record");
        for (route, path) in [
            (AGENT_RPC, "/a2a/agents/vendor"),
            (AGENT_REST, "/a2a/agents/vendor/message:send"),
            (AGENT_RPC, "/lf.a2a.v1.A2AService/SendMessage"),
        ] {
            let grpc_route = path.starts_with("/lf.");
            let req = request(route, "POST", path);
            let mut statuses = Vec::new();
            let mut body = Vec::new();
            let mut grpc_status = Vec::new();
            port.render(
                &req,
                plane::RENDER_REFUSAL,
                refusal.as_bytes(),
                &mut |item| match item {
                    PlaneOut::Respond { status } => statuses.push(status),
                    PlaneOut::Body(bytes) => body.extend_from_slice(bytes),
                    PlaneOut::Header("grpc-status", value) => grpc_status.push(value.to_vec()),
                    PlaneOut::Header(..) | PlaneOut::Trailers | PlaneOut::End => {}
                    _ => panic!("a refusal is rendered and nothing else"),
                },
            )
            .expect("render");
            let body = String::from_utf8_lossy(&body);
            if grpc_route {
                assert_eq!(statuses, [200], "gRPC states the refusal in its trailers");
                assert_eq!(grpc_status, [grpc.as_bytes().to_vec()], "{status} on gRPC");
                continue;
            }
            assert_eq!(
                statuses,
                [u16::try_from(status).unwrap()],
                "the veto is answered at the hook's status"
            );
            assert!(body.contains(text), "the hook's message is the refusal's");
            if route == AGENT_RPC {
                assert!(body.contains(r#""code":-32000"#), "JSON-RPC -32000: {body}");
            } else {
                assert!(
                    body.contains(&format!(r#""code":{status}"#)),
                    "HTTP+JSON names the status: {body}"
                );
            }
            assert!(
                !body.contains("-32004"),
                "a veto is not UnsupportedOperation"
            );
        }
    }
    host.assert_needs_declared("hooks-veto");
}

#[test]
fn bodyless_task_reads_project_their_jsonrpc_params() {
    // DES-a2a-rq C3: an HTTP+JSON request without a body is projected on the JSON-RPC-equivalent params from its
    // path and query (`id` first, then the query in URL order: no sort, BLD-9), so a hook sees the same thing on every binding.
    let host = harness();
    let port = host.open_plane("hooks-bodyless", CANONICAL).expect("open");
    for (method, path, query, params) in [
        (
            "GET",
            "/a2a/agents/vendor/tasks/t1",
            "historyLength=2",
            r#"{"id":"t1","historyLength":2}"#,
        ),
        (
            "GET",
            "/a2a/agents/vendor/tasks/t1:subscribe",
            "",
            r#"{"id":"t1"}"#,
        ),
        (
            "POST",
            "/a2a/agents/vendor/tasks/t1:cancel",
            "",
            r#"{"id":"t1"}"#,
        ),
    ] {
        let mut req = request(AGENT_REST, method, path);
        req.flags = plane::RQ_PROJECT;
        req.query = query;
        let mut answer = Answer::default();
        let session = port
            .request(&req, b"", &mut |item| answer.take(item))
            .expect("request");
        assert_eq!(answer.lookups, 1, "{path}");
        answer.sized(params, path.ends_with(":subscribe"), (0, 0));
        answer.one_tool();
        assert_eq!(answer.conversations, [conversation_of(params)], "{path}");
        port.end(session, &mut |_| {}).expect("end");
    }
    host.assert_needs_declared("hooks-bodyless");
}

#[test]
fn a_bodyless_rewrite_is_a_noop_when_unchanged_and_r_invalid_when_changed() {
    // DES-a2a-rq C3: a bodyless request's params are its path and query, which a rewrite does not re-encode.
    let host = harness();
    let port = host
        .open_plane("hooks-bodyless-rewrite", CANONICAL)
        .expect("open");
    for (conversation, refused_with) in [
        // The same params in another key order: unchanged, an Ok no-op that re-answers the size facts.
        (conversation_of(r#"{"historyLength":2,"id":"t1"}"#), None),
        (
            conversation_of(r#"{"historyLength":5,"id":"t1"}"#),
            Some(7045),
        ),
        (
            conversation_of(r#"{"historyLength":2,"id":"t9"}"#),
            Some(7045),
        ),
    ] {
        let mut req = request(AGENT_REST, "GET", "/a2a/agents/vendor/tasks/t1");
        req.flags = plane::RQ_PROJECT;
        req.query = "historyLength=2";
        let mut session = port.request(&req, b"", &mut |_| {}).expect("request");
        forward!(port, session, plane::P_LOOKUP, held_task());
        let mut facts = Answer::default();
        let result = port.rewrite(&mut session, &conversation, &mut |item| facts.take(item));
        match refused_with {
            None => {
                result.expect("an unchanged rewrite is a no-op");
                facts.sized(r#"{"id":"t1","historyLength":2}"#, false, (0, 0));
                assert!(
                    facts.fields.is_empty(),
                    "a rewrite answer states no PROJECT_FIELD"
                );
            }
            Some(number) => {
                let Err(PortError::Refused { code, error, .. }) = result else {
                    panic!("a changed bodyless rewrite is REFUSED: {result:?}");
                };
                assert_eq!(code, refused::R_INVALID);
                assert_eq!(error.map(|e| e.number), Some(number));
            }
        }
        assert!(
            sent!(port, session).is_empty(),
            "the request stays bodyless"
        );
        port.end(session, &mut |_| {}).expect("end");
    }
    host.assert_needs_declared("hooks-bodyless-rewrite");
}

#[test]
fn rewrite_applies_or_refuses_r_invalid() {
    let host = harness();
    let port = host.open_plane("hooks-rewrite", CANONICAL).expect("open");
    let body = rpc_body("SendMessage", PARAMS);
    let redacted =
        r#"{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"call [phone] ☃"}]}}"#;

    // Applied: the agent is sent the hook's params and every other member of the request as the caller wrote
    // it, and the answer re-projects the size facts.
    let (mut session, _) = forwarded_send!(port, plane::RQ_PROJECT, body.as_bytes());
    let mut facts = Answer::default();
    port.rewrite(&mut session, &conversation_of(redacted), &mut |item| {
        facts.take(item)
    })
    .expect("the rewrite applies");
    facts.sized(redacted, false, (1, 1));
    assert!(
        facts.fields.is_empty(),
        "a rewrite answer states no PROJECT_FIELD"
    );
    assert!(
        facts.conversations.is_empty(),
        "core holds the hook's conversation itself"
    );
    assert_eq!(
        sent!(port, session),
        rpc_body("SendMessage", redacted).into_bytes()
    );
    port.end(session, &mut |_| {}).expect("end");

    // HTTP+JSON: the rewritten params are the body.
    let (mut session, _) = asked!(
        port,
        AGENT_REST,
        "/a2a/agents/vendor/message:send",
        plane::RQ_PROJECT,
        PARAMS.as_bytes()
    );
    forward!(port, session, plane::P_ENTITLE, granted());
    port.rewrite(&mut session, &conversation_of(redacted), &mut |_| {})
        .expect("the rewrite applies");
    assert_eq!(sent!(port, session), redacted.as_bytes());
    port.end(session, &mut |_| {}).expect("end");

    // Refused R_INVALID, and the session keeps the original: what core keeps when a rewrite does not fit.
    let moved_task = conversation_of(
        r#"{"message":{"messageId":"m1","taskId":"t9","role":"ROLE_USER","parts":[]}}"#,
    );
    let set_callback = conversation_of(
        r#"{"message":{"messageId":"m1","role":"ROLE_USER","parts":[]},"configuration":{"pushNotificationConfig":{"url":"https://hook.example/cb"}}}"#,
    );
    let refusals: [(&[u8], u16); 5] = [
        // No params object: a placeholder string is not the params.
        (
            br#"{"messages":[{"role":"user","content":"[REDACTED]"}]}"#,
            7045,
        ),
        // A rewrite does not move the request onto a task the caller's record never named.
        (&moved_task, 7045),
        // A rewrite does not set a push callback core never judged.
        (&set_callback, 7045),
        // Not JSON, or not the messages list.
        (b"not json", 7046),
        (br#"{"turns":[]}"#, 7046),
    ];
    for (conversation, number) in refusals {
        let (mut session, _) = forwarded_send!(port, plane::RQ_PROJECT, body.as_bytes());
        let err = port
            .rewrite(&mut session, conversation, &mut |_| {
                panic!("a refused rewrite answers nothing")
            })
            .expect_err("the rewrite does not fit");
        let PortError::Refused { code, error, .. } = err else {
            panic!("a rewrite that does not fit is REFUSED: {err:?}");
        };
        assert_eq!(code, refused::R_INVALID);
        assert_eq!(error.map(|e| e.number), Some(number));
        assert_eq!(
            sent!(port, session),
            body.as_bytes(),
            "the original is kept"
        );
        port.end(session, &mut |_| {}).expect("end");
    }

    // A message continuing a held task is rewritten too, and keeps naming that task.
    let continuing = r#"{"message":{"messageId":"m2","taskId":"t1","role":"ROLE_USER","parts":[{"text":"555-0100"}]}}"#;
    let kept = r#"{"message":{"messageId":"m2","taskId":"t1","role":"ROLE_USER","parts":[{"text":"[phone]"}]}}"#;
    let (mut session, answer) = asked!(
        port,
        AGENT_RPC,
        "/a2a/agents/vendor",
        plane::RQ_PROJECT,
        rpc_body("SendMessage", continuing).as_bytes()
    );
    assert_eq!(answer.lookups, 1);
    forward!(port, session, plane::P_LOOKUP, held_task());
    port.rewrite(&mut session, &conversation_of(kept), &mut |_| {})
        .expect("the rewrite applies");
    // The agent is sent its own id for the task the message continues, never busbar's.
    // (The splice rewrites the document, so it is compared as JSON, not as bytes.)
    let spliced = rpc_body(
        "SendMessage",
        &kept.replace("\"taskId\":\"t1\"", "\"taskId\":\"far-t1\""),
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&sent!(port, session)).expect("JSON"),
        serde_json::from_str::<serde_json::Value>(&spliced).expect("JSON")
    );
    port.end(session, &mut |_| {}).expect("end");
    host.assert_needs_declared("hooks-rewrite");
}

/// A2T-CALLGATE, the negative the hook suite lacked: a hook's verdict on the params (here a redaction that
/// applies) never reaches an agent whose card the trust book does not serve. Not served at the gate: the caller is
/// refused with nothing sent, and the request, answered, can no longer be rewritten. Served at the gate but the
/// card just looked at is distrusted (check 3): the far end received the one card look and none of the hook's
/// params, redacted or not.
#[test]
fn a_hook_rewrite_never_reaches_a_distrusted_agent() {
    let redacted =
        r#"{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"call [phone] ☃"}]}}"#;
    let body = rpc_body("SendMessage", PARAMS);
    for book in Book::refused() {
        // Not served at the gate.
        let host = harness();
        let port = host
            .open_plane("hooks-distrusted-gate", CANONICAL)
            .expect("open");
        let (mut session, answer) = asked!(
            port,
            AGENT_RPC,
            "/a2a/agents/vendor",
            plane::RQ_PROJECT,
            body.as_bytes()
        );
        assert_eq!(answer.grants, ["agent:vendor"]);
        let mut asked = 0;
        port.piece(
            &mut session,
            plane::FROM_CORE,
            0,
            plane::P_ENTITLE,
            granted().as_bytes(),
            &mut |item| match item {
                PlaneOut::Trust { check, .. } => {
                    assert_eq!(check, gate::GATE);
                    asked += 1;
                }
                _ => panic!("the grant asks the trust book and nothing else"),
            },
        )
        .expect("admitted");
        assert_eq!(asked, 1);
        let mut far = FarEnd::default();
        gate!(port, session, book, &mut |item| far.take(item));
        let err = port
            .rewrite(&mut session, &conversation_of(redacted), &mut |_| {
                panic!("a refused call answers no rewrite")
            })
            .expect_err("an answered request holds no submission to rewrite");
        assert!(
            matches!(err, PortError::Refused { code, .. } if code == refused::R_INVALID),
            "{err:?}"
        );
        port.end(session, &mut |item| far.take(item)).expect("end");
        far.assert_refused(book.state(), 0);
        host.assert_needs_declared("hooks-distrusted-gate");

        // Served at the gate, distrusted once the card was looked at.
        let host = harness();
        let port = host
            .open_plane("hooks-distrusted-look", CANONICAL)
            .expect("open");
        let (mut session, _) = forwarded_send!(port, plane::RQ_PROJECT, body.as_bytes());
        let mut facts = Answer::default();
        port.rewrite(&mut session, &conversation_of(redacted), &mut |item| {
            facts.take(item)
        })
        .expect("the rewrite applies while the call is forwarded");
        facts.sized(redacted, false, (1, 1));
        let mut far = FarEnd::default();
        look!(port, session, "/peer", book, far);
        port.end(session, &mut |item| far.take(item)).expect("end");
        far.assert_refused(book.state(), 1);
        assert!(
            far.exchanges
                .iter()
                .all(|exchange| exchange.body.as_deref() == Some(&[][..])),
            "no byte of the params, original or redacted, reached the far end"
        );
        host.assert_needs_declared("hooks-distrusted-look");
    }
}
