// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! #17 historical core/client/auth assertions at the admitted native boundary. These tests drive
//! the upstream's answers as ABI records; they do not stand in for core authentication, trust,
//! record isolation, retry policy or a published-binary deployment conformance run.

mod support;

use busbar_plugin_abi::plane::{self, tag, EntitleAns, LookupHit, RefusalRec};
use busbar_plugin_abi::records::{tag as generic, Reply, U32Rec, Writer};
use busbar_plugin_test::PlaneOut;
use support::{harness, request, Observed, CANONICAL};

const ROOT_RPC: u32 = 5;
const ROOT_REST: u32 = 6;
const AGENT_REST: u32 = 4;
const MESSAGE: &[u8] =
    br#"{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hello"}]}}"#;
const SEND_RPC: &[u8] = br#"{"jsonrpc":"2.0","id":7,"method":"SendMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hello"}]}}}"#;

#[derive(Default)]
struct Relay {
    statuses: Vec<u16>,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
    ends: usize,
    forwards: Vec<bool>,
    wants: Vec<u32>,
    facts: Vec<u32>,
    grants: Vec<(u32, String)>,
    lookups: Vec<(u32, u32, Vec<u8>)>,
    stores: Vec<(u32, u64, Vec<u8>, Vec<u8>)>,
    usage: Vec<(String, u64, u32, u32)>,
    attempts: Vec<(u32, u32, u64, String)>,
    audits: Vec<(u32, String, String)>,
}

impl Relay {
    fn take(&mut self, item: PlaneOut<'_>) {
        match item {
            PlaneOut::Respond { status } => self.statuses.push(status),
            PlaneOut::Header(name, value) => self.headers.push((name.to_owned(), value.to_vec())),
            PlaneOut::Body(bytes) => self.body.extend_from_slice(bytes),
            PlaneOut::End => self.ends += 1,
            PlaneOut::Forward { stream } => self.forwards.push(stream),
            PlaneOut::Want(key, _) => {
                assert_eq!(key, plane::W_UPSTREAM);
                self.wants.push(key);
            }
            PlaneOut::Fact(key, _) => {
                assert_eq!(key, plane::F_TASK_ID);
                self.facts.push(key);
            }
            PlaneOut::Entitle { check, grant } => self.grants.push((check, grant.to_owned())),
            PlaneOut::Lookup { flags, limit, key } => {
                self.lookups.push((flags, limit, key.to_vec()))
            }
            PlaneOut::Store {
                flags,
                ttl_s,
                key,
                value,
            } => self
                .stores
                .push((flags, ttl_s, key.to_vec(), value.to_vec())),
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
            _ => panic!("unexpected native effect in a relay assertion"),
        }
    }

    fn forwarded(&self, stream: bool) {
        assert_eq!(self.forwards, [stream]);
        assert_eq!(self.wants, [plane::W_UPSTREAM]);
        assert_eq!(
            self.audits,
            [(
                plane::AUDIT_APPLIED,
                "agent.call".to_owned(),
                "vendor".to_owned()
            )]
        );
        assert!(self.statuses.is_empty());
        assert!(self.body.is_empty());
        assert_eq!(self.ends, 0);
    }

    fn response(&self, status: u16, content_type: &str, body: &[u8]) {
        assert_eq!(self.statuses, [status]);
        assert_eq!(
            self.headers,
            [("content-type".to_owned(), content_type.as_bytes().to_vec())]
        );
        assert_eq!(self.body, body);
        assert_eq!(self.ends, 1);
        assert!(self.grants.is_empty());
        assert!(self.lookups.is_empty());
    }

    fn task(&self, id: &str, state: &str, ttl: u64) {
        let record = self
            .stores
            .iter()
            .find(|(_, _, key, _)| key == format!("task/{id}").as_bytes())
            .expect("caller task record");
        assert_eq!(record.0, plane::LK_CALLER);
        assert_eq!(record.1, ttl);
        assert_eq!(record.3, format!("vendor\n{state}").as_bytes());
        let chain = self
            .stores
            .iter()
            .find(|(_, _, key, _)| key == format!("task_event/{id}").as_bytes())
            .expect("caller task event");
        assert_eq!(chain.0, plane::LK_CALLER | plane::LK_CHAIN);
        assert_eq!(chain.1, 0);
        assert!(!chain.3.is_empty());
        assert_eq!(
            self.stores.len(),
            2,
            "one task record and one state transition"
        );
    }
}

fn entitlement(granted: u32) -> Reply {
    let mut answer = Reply::new();
    answer
        .put_pod(tag::ENTITLE_ANS, &EntitleAns { check: 1, granted })
        .expect("entitlement answer");
    answer
}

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
                key_len: u32::try_from(key.len()).unwrap(),
            },
            &tail,
        )
        .expect("lookup answer");
    answer
}

fn head(status: u32, content_type: &str) -> Reply {
    let mut answer = Reply::new();
    answer
        .put_pod(generic::H_STATUS, &U32Rec { value: status })
        .expect("status");
    answer
        .put_pair(generic::PAIR, "content-type", content_type.as_bytes())
        .expect("content type");
    answer
}

#[test]
fn auth_required_task_and_its_explanation_survive_both_bindings() {
    // AUTH-INTASK-001/002/003: the upstream fixture asks for authorization. The gateway must
    // preserve its task, its state and its nonempty explanation rather than fabricate success.
    for rpc in [false, true] {
        let host = harness();
        let port = host
            .open_plane("native-auth-required", CANONICAL)
            .expect("open");
        let req = if rpc {
            request(ROOT_RPC, "POST", "/a2a")
        } else {
            request(ROOT_REST, "POST", "/a2a/message:send")
        };
        let mut out = Relay::default();
        let mut session = port
            .request(&req, if rpc { SEND_RPC } else { MESSAGE }, &mut |item| {
                out.take(item)
            })
            .expect("request");
        assert_eq!(out.grants, [(1, "a2a_agent:vendor".to_owned())]);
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
        out.forwarded(false);
        let task = serde_json::json!({"id":"task-auth", "contextId":"ctx-auth", "status":{"state":"TASK_STATE_AUTH_REQUIRED", "timestamp":"2026-11-16T12:00:00Z", "message":{"messageId":"auth-explanation", "role":"ROLE_AGENT", "parts":[{"text":"Authorize access to the calendar out of band."}]} }});
        let payload = serde_json::json!({"task":task});
        let reply = if rpc {
            serde_json::json!({"jsonrpc":"2.0", "id":7, "result":payload})
        } else {
            payload
        };
        let bytes = serde_json::to_vec(&reply).unwrap();
        port.piece(
            &mut session,
            plane::FROM_UPSTREAM,
            0,
            plane::P_HEAD,
            head(200, "application/json").as_bytes(),
            &mut |item| out.take(item),
        )
        .expect("head");
        for chunk in bytes.chunks(17) {
            port.piece(
                &mut session,
                plane::FROM_UPSTREAM,
                0,
                plane::P_BODY,
                chunk,
                &mut |item| out.take(item),
            )
            .expect("body chunk");
        }
        port.piece(
            &mut session,
            plane::FROM_UPSTREAM,
            0,
            plane::P_END,
            &[],
            &mut |item| out.take(item),
        )
        .expect("upstream end");
        port.end(session, &mut |item| out.take(item)).expect("end");
        out.response(200, "application/json", &bytes);
        out.task("task-auth", "auth-required", 0);
        assert_eq!(out.facts, [plane::F_TASK_ID]);
        assert!(out.attempts.is_empty());
        let observed: serde_json::Value = serde_json::from_slice(&out.body).unwrap();
        let task = &observed[if rpc { "result" } else { "task" }];
        let task = if rpc { &task["task"] } else { task };
        assert_eq!(task["id"], "task-auth");
        assert_eq!(task["status"]["state"], "TASK_STATE_AUTH_REQUIRED");
        assert!(!task["status"]["message"]["parts"][0]["text"]
            .as_str()
            .unwrap()
            .is_empty());
        host.assert_needs_declared("native-auth-required");
    }
}

#[test]
fn cancel_roundtrip_records_terminal_state_once_on_both_bindings() {
    // core.cancel_semantics / core.cancel_is_idempotent: relay the peer's canceled task on
    // repeated cancellation. Existing caller records, not an untrusted path hint, select it.
    for rpc in [false, true] {
        let host = harness();
        let port = host.open_plane("native-cancel", CANONICAL).expect("open");
        for held in ["working", "canceled"] {
            let mut out = Relay::default();
            let req = if rpc {
                request(ROOT_RPC, "POST", "/a2a")
            } else {
                request(ROOT_REST, "POST", "/a2a/tasks/t1:cancel")
            };
            let body = if rpc {
                &br#"{"jsonrpc":"2.0","id":7,"method":"CancelTask","params":{"id":"t1"}}"#[..]
            } else {
                b""
            };
            let mut session = port
                .request(&req, body, &mut |item| out.take(item))
                .expect("cancel request");
            assert_eq!(out.lookups, [(plane::LK_CALLER, 1, b"task/t1".to_vec())]);
            out.lookups.clear();
            port.piece(
                &mut session,
                plane::FROM_CORE,
                0,
                plane::P_LOOKUP,
                task_hit("t1", &format!("vendor\n{held}")).as_bytes(),
                &mut |item| out.take(item),
            )
            .expect("task owner");
            out.forwarded(false);
            let task = serde_json::json!({"id":"t1", "contextId":"c1", "status":{"state":"TASK_STATE_CANCELED", "timestamp":"2026-11-16T12:00:01Z"}});
            let reply = if rpc {
                serde_json::json!({"jsonrpc":"2.0", "id":7, "result":task})
            } else {
                task
            };
            let bytes = serde_json::to_vec(&reply).unwrap();
            port.piece(
                &mut session,
                plane::FROM_UPSTREAM,
                0,
                plane::P_HEAD,
                head(200, "application/json").as_bytes(),
                &mut |item| out.take(item),
            )
            .expect("head");
            port.piece(
                &mut session,
                plane::FROM_UPSTREAM,
                0,
                plane::P_BODY | plane::P_END,
                &bytes,
                &mut |item| out.take(item),
            )
            .expect("canceled task");
            port.end(session, &mut |item| out.take(item)).expect("end");
            out.response(200, "application/json", &bytes);
            assert!(out.facts.is_empty(), "cancel does not create a new task");
            if held == "working" {
                out.task("t1", "canceled", 300);
            } else {
                assert!(
                    out.stores.is_empty(),
                    "repeated state is not another transition"
                );
            }
            host.assert_needs_declared("native-cancel");
        }
    }
}

#[test]
fn split_sse_preserves_task_artifacts_and_terminal_frame_on_both_bindings() {
    // Historical streaming probes: the task opens the stream, artifact bytes survive and the
    // terminal state closes it. This supplements parser tests with the actual native piece path.
    for rpc in [false, true] {
        let host = harness();
        let port = host.open_plane("native-sse", CANONICAL).expect("open");
        let req = if rpc {
            request(ROOT_RPC, "POST", "/a2a")
        } else {
            request(ROOT_REST, "POST", "/a2a/message:stream")
        };
        let body = if rpc {
            &br#"{"jsonrpc":"2.0","id":7,"method":"SendStreamingMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER","parts":[]}}}"#[..]
        } else {
            MESSAGE
        };
        let mut out = Relay::default();
        let mut session = port
            .request(&req, body, &mut |item| out.take(item))
            .expect("stream request");
        assert_eq!(out.grants, [(1, "a2a_agent:vendor".to_owned())]);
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
        out.forwarded(true);
        let frames = [
            serde_json::json!({"task":{"id":"stream-task", "contextId":"stream-context", "status":{"state":"TASK_STATE_WORKING"}}}),
            serde_json::json!({"artifactUpdate":{"taskId":"stream-task", "contextId":"stream-context", "artifact":{"artifactId":"a1", "parts":[{"text":"artifact ☃\nfinal"}]}, "lastChunk":true}}),
            serde_json::json!({"statusUpdate":{"taskId":"stream-task", "contextId":"stream-context", "status":{"state":"TASK_STATE_COMPLETED", "timestamp":"2026-11-16T12:00:02Z"}, "final":true}}),
        ];
        let mut bytes = Vec::new();
        for frame in frames {
            let event = if rpc {
                serde_json::json!({"jsonrpc":"2.0", "id":7, "result":frame})
            } else {
                frame
            };
            bytes.extend_from_slice(b"data: ");
            bytes.extend_from_slice(&serde_json::to_vec(&event).unwrap());
            bytes.extend_from_slice(b"\r\n\r\n");
        }
        port.piece(
            &mut session,
            plane::FROM_UPSTREAM,
            0,
            plane::P_HEAD,
            head(200, "text/event-stream").as_bytes(),
            &mut |item| out.take(item),
        )
        .expect("SSE head");
        for chunk in bytes.chunks(7) {
            port.piece(
                &mut session,
                plane::FROM_UPSTREAM,
                0,
                plane::P_BODY,
                chunk,
                &mut |item| out.take(item),
            )
            .expect("split SSE");
        }
        assert_eq!(out.ends, 0, "no premature end between event fragments");
        assert!(
            out.stores.is_empty(),
            "partial fragments do not create task records"
        );
        port.piece(
            &mut session,
            plane::FROM_UPSTREAM,
            0,
            plane::P_END,
            &[],
            &mut |item| out.take(item),
        )
        .expect("stream end");
        port.end(session, &mut |item| out.take(item)).expect("end");
        out.response(200, "text/event-stream", &bytes);
        out.task("stream-task", "completed", 300);
        assert_eq!(out.facts, [plane::F_TASK_ID]);
        assert!(out.attempts.is_empty());
        assert_eq!(
            out.usage
                .iter()
                .find(|(class, _, _, _)| class == "a2a.response_bytes")
                .expect("response usage")
                .1,
            u64::try_from(bytes.len()).unwrap()
        );
        host.assert_needs_declared("native-sse");
    }
}

#[test]
fn denied_agent_grants_never_forward_send_or_list_on_either_binding() {
    for (route, method, path, body) in [
        (ROOT_RPC, "POST", "/a2a", SEND_RPC),
        (
            ROOT_RPC,
            "POST",
            "/a2a",
            &br#"{"jsonrpc":"2.0","id":7,"method":"ListTasks","params":{}}"#[..],
        ),
        (ROOT_REST, "POST", "/a2a/message:send", MESSAGE),
        (ROOT_REST, "GET", "/a2a/tasks", &b""[..]),
    ] {
        let host = harness();
        let port = host
            .open_plane("native-denied-grant", CANONICAL)
            .expect("open");
        let mut out = Observed::default();
        let mut session = port
            .request(&request(route, method, path), body, &mut |item| {
                out.take(item)
            })
            .expect("request");
        assert_eq!(out.grants, [(1, "a2a_agent:vendor".to_owned())]);
        out.grants.clear();
        port.piece(
            &mut session,
            plane::FROM_CORE,
            0,
            plane::P_ENTITLE,
            entitlement(0).as_bytes(),
            &mut |item| out.take(item),
        )
        .expect("denied");
        port.end(session, &mut |item| out.take(item)).expect("end");
        let rpc = route == ROOT_RPC;
        let answer = out.json(if rpc { 200 } else { 403 });
        assert_eq!(answer["error"]["code"], if rpc { -32600 } else { 403 });
        assert_eq!(
            answer["error"][if rpc { "data" } else { "details" }][0]["reason"],
            "PERMISSION_DENIED"
        );
        assert!(out.lookups.is_empty());
        host.assert_needs_declared("native-denied-grant");
    }
}

#[test]
fn a_task_record_cannot_override_the_named_agent() {
    let host = harness();
    let port = host.open_plane("native-task-hint", br#"{"format":2,"public_url":null,"agents":{"vendor":{"pin":"cert_spki"},"other":{"pin":"cert_spki"}}}"#).expect("open");
    let mut normalized = Vec::new();
    for owner in [None, Some("other\nworking"), Some("removed\nworking")] {
        let mut out = Relay::default();
        let mut session = port
            .request(
                &request(AGENT_REST, "GET", "/agents/vendor/tasks/t1"),
                b"",
                &mut |item| out.take(item),
            )
            .expect("request");
        assert_eq!(out.lookups, [(plane::LK_CALLER, 1, b"task/t1".to_vec())]);
        out.lookups.clear();
        let answer = owner.map_or_else(Reply::new, |value| task_hit("t1", value));
        port.piece(
            &mut session,
            plane::FROM_CORE,
            0,
            plane::P_LOOKUP,
            answer.as_bytes(),
            &mut |item| out.take(item),
        )
        .expect("lookup");
        port.end(session, &mut |item| out.take(item)).expect("end");
        assert_eq!(out.statuses, [404]);
        assert_eq!(out.ends, 1);
        assert!(out.forwards.is_empty());
        assert!(out.grants.is_empty());
        assert!(out.stores.is_empty());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&out.body).unwrap()["error"]["details"][0]
                ["reason"],
            "TASK_NOT_FOUND"
        );
        normalized.push(out.body);
    }
    assert_eq!(
        normalized[0], normalized[1],
        "wrong registered agent is indistinguishable from a miss"
    );
    assert_eq!(
        normalized[0], normalized[2],
        "a removed agent does not reveal a task"
    );
    host.assert_needs_declared("native-task-hint");
}

#[test]
fn refused_upstream_credentials_are_hard_failures_without_client_bytes() {
    // auth.client_stops_on_401: classify the member credential failure exactly once, leaving
    // core to decide whether another member exists. Never relay a rejected peer's payload.
    for status in [401, 403] {
        let host = harness();
        let port = host
            .open_plane("native-peer-auth", CANONICAL)
            .expect("open");
        let mut out = Relay::default();
        let mut session = port
            .request(
                &request(ROOT_REST, "POST", "/a2a/message:send"),
                MESSAGE,
                &mut |item| out.take(item),
            )
            .expect("request");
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
        out.forwarded(false);
        port.piece(
            &mut session,
            plane::FROM_UPSTREAM,
            0,
            plane::P_HEAD,
            head(status, "application/json").as_bytes(),
            &mut |item| out.take(item),
        )
        .expect("auth failure");
        port.piece(
            &mut session,
            plane::FROM_UPSTREAM,
            0,
            plane::P_BODY | plane::P_END,
            b"upstream-only-credential-detail",
            &mut |item| out.take(item),
        )
        .expect("failed body is suppressed");
        assert_eq!(
            out.attempts,
            [(
                plane::ATT_HARD,
                plane::FC_AUTH,
                0,
                format!("the agent answered {status}")
            )]
        );
        assert!(out.statuses.is_empty());
        assert!(out.body.is_empty());
        assert_eq!(out.ends, 0);
        assert!(out.stores.is_empty());
        assert!(out.usage.is_empty());
        let mut refusal = Reply::new();
        refusal
            .put_pod_tail(
                tag::REFUSAL,
                &RefusalRec {
                    status: 503,
                    code: busbar_plugin_abi::fail::refused::R_DENIED,
                },
                b"no available agent",
            )
            .expect("exhausted");
        port.piece(
            &mut session,
            plane::FROM_CORE,
            0,
            plane::P_EXHAUSTED,
            refusal.as_bytes(),
            &mut |item| out.take(item),
        )
        .expect("core exhaustion");
        port.end(session, &mut |item| out.take(item)).expect("end");
        assert_eq!(out.statuses, [503]);
        assert_eq!(out.ends, 1);
        let body: serde_json::Value = serde_json::from_slice(&out.body).unwrap();
        assert_eq!(body["error"]["message"], "no available agent");
        assert_eq!(body["error"]["details"][0]["reason"], "UNAVAILABLE");
        assert!(!String::from_utf8_lossy(&out.body).contains("upstream-only"));
        host.assert_needs_declared("native-peer-auth");
    }
}

#[test]
fn malformed_and_future_state_peer_answers_leave_the_instance_usable() {
    // client.handles_malformed_response / client.handles_unknown_task_state assert survival,
    // not an invented HTTP relay error. Hostile-peer probes were characterizations, not new
    // validation policy: REST keeps the original bytes, while only recognized states get events.
    let host = harness();
    let port = host
        .open_plane("native-peer-survival", CANONICAL)
        .expect("open");
    for bytes in [
        &br#"{"task":{"id":"t1","status":{"state":"# [..],
        br#"{"task":{"id":"future-task","contextId":"future-context","status":{"state":"TASK_STATE_FROM_THE_FUTURE"},"metadata":{"id":"opaque-id","timestamp":"opaque-time"}}}"#,
        br#"{"message":{"messageId":"reply-1","role":"ROLE_AGENT","parts":[{"text":"ordinary request after hostile responses"}]}}"#,
    ] {
        let mut out = Relay::default();
        let mut session = port.request(&request(ROOT_REST, "POST", "/a2a/message:send"), MESSAGE, &mut |item| out.take(item)).expect("next request");
        assert_eq!(out.grants, [(1, "a2a_agent:vendor".to_owned())]);
        out.grants.clear();
        port.piece(&mut session, plane::FROM_CORE, 0, plane::P_ENTITLE, entitlement(1).as_bytes(), &mut |item| out.take(item)).expect("grant");
        out.forwarded(false);
        port.piece(&mut session, plane::FROM_UPSTREAM, 0, plane::P_HEAD, head(200, "application/json").as_bytes(), &mut |item| out.take(item)).expect("peer head");
        port.piece(&mut session, plane::FROM_UPSTREAM, 0, plane::P_BODY | plane::P_END, bytes, &mut |item| out.take(item)).expect("peer response does not fault the instance");
        port.end(session, &mut |item| out.take(item)).expect("end");
        out.response(200, "application/json", bytes);
        assert!(out.attempts.is_empty());
        assert!(out.stores.iter().all(|(flags, _, _, _)| flags & plane::LK_CHAIN == 0), "unrecognized state never fabricates a state transition");
    }
    host.assert_needs_declared("native-peer-survival");
}
