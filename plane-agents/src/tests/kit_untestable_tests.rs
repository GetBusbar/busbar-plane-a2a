// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Unit proofs for the A2A 1.0 MUST requirements that the pinned `a2a-tck` cannot test even
//! against its own reference SUT (`conformance/kit-untestable.tsv`).

use super::*;
use crate::route::{self, ADMISSIONS, KIND_AGENT};
use crate::route_record::{Callers, Money, Scope};
use crate::sunk::Sunk as Reply;
use busbar_plugin_sdk::host::{Host, HostFns};
use busbar_plugin_sdk::plane::{tag, EntitleAns, Respond, StoreRec};
use busbar_plugin_sdk::records::{tag as generic, RecPutRec, Records, U32Rec, Writer};

static HOST: Host = Host::new(
    0,
    HostFns {
        now: None,
        mono: None,
        random: None,
        crypto: None,
        log: None,
        log_level: None,
        grow: None,
        deployment: None,
        service: None,
    },
);

fn head_200(content_type: &str) -> Reply {
    let mut head = Reply::new();
    head.put_pod(generic::H_STATUS, &U32Rec { value: 200, _r: 0 })
        .expect("head status");
    head.put_pair(generic::PAIR, "content-type", content_type.as_bytes())
        .expect("content-type");
    head
}

/// Every value `out` stores or commits under `key`, in order.
fn rows_written(out: &Reply, key: &str) -> Vec<Vec<u8>> {
    let mut rows = Vec::new();
    for record in Records::new(out.as_bytes()).flatten() {
        if record.tag == tag::STORE {
            let (store, tail) = record.pod_tail::<StoreRec>().expect("store record");
            let (name, value) = tail.split_at(store.key_len as usize);
            if name == key.as_bytes() {
                rows.push(value.to_vec());
            }
        } else if record.tag == tag::COMMIT {
            let (_, ops) = record.pod_tail::<plane::CommitRec>().expect("commit");
            for op in Records::new(ops).flatten() {
                if op.tag == generic::REC_PUT {
                    let (_, row) = op.pod_tail::<RecPutRec>().expect("put");
                    rows.extend(row.strip_prefix(key.as_bytes()).map(<[u8]>::to_vec));
                }
            }
        }
    }
    rows
}

/// The tags in `out` that ask core for a gate or send the call on, in order.
fn gates(out: &Reply) -> Vec<u16> {
    const GATES: [u16; 5] = [
        tag::ENTITLE,
        tag::LOOKUP,
        tag::TRUST,
        tag::FORWARD,
        tag::UP_NEW,
    ];
    Records::new(out.as_bytes())
        .flatten()
        .map(|record| record.tag)
        .filter(|found| GATES.contains(found))
        .collect()
}

/// A null status message is no message: translation must not invent an empty one.
#[test]
fn a_null_status_message_is_never_answered_as_an_empty_one() {
    const UPSTREAM: &[u8] = br#"{"jsonrpc":"2.0","id":9,"result":{"kind":"task","id":"far-9","contextId":"c","status":{"state":"working","message":null}}}"#;
    let from = Leg::new(Binding::JsonRpc, false);
    let to = Leg::new(Binding::JsonRpc, true);
    let mut answer = leg::Answer::new(Op::Send, from, to, Some("9"));
    assert!(!answer.head(200, Some("application/json"), &[]));
    let mut events = Vec::new();
    answer.body(UPSTREAM, &mut events);
    let leg::End::Whole { body, .. } = answer.end() else {
        panic!("expected unary response");
    };
    let v: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
    let status = &v["result"]["task"]["status"];
    assert_eq!(status["state"], "TASK_STATE_WORKING", "{v}");
    assert!(status["message"].is_null(), "{v}");
}

/// Losing the stream says nothing about the task: its agent never said that it ended.
#[test]
fn a_broken_stream_keeps_the_state_the_agent_last_stated() {
    const EVENT: &str = "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"statusUpdate\":{\"taskId\":\"far-1\",\"contextId\":\"ctx-1\",\"status\":{\"state\":\"TASK_STATE_WORKING\"}}}}\n\n";
    let mut call = Call {
        binding: Binding::JsonRpc,
        v1: true,
        op: Op::Stream,
        agent: Some("vendor".to_owned()),
        rpc_id: Some("1".to_owned()),
        ids: Some(task::Ids::fresh("ours-1".to_owned())),
        ..Call::default()
    };
    let head = head_200("text/event-stream");
    let mut out = Reply::new();
    from_upstream(&HOST, &mut call, plane::P_HEAD, head.as_bytes(), &mut out).expect("head");
    from_upstream(&HOST, &mut call, plane::P_BODY, EVENT.as_bytes(), &mut out).expect("event");
    from_upstream(&HOST, &mut call, plane::P_ERROR, &[], &mut out).expect("broken stream");
    assert!(call.cut, "the stream was cut after its first event");

    let rows = rows_written(&out, "task/ours-1");
    assert!(!rows.is_empty(), "the task is recorded");
    for row in &rows {
        let held = task::held(row).expect("valid held task record");
        assert_eq!(held.state, Some("working"));
    }
    assert_eq!(call.held_state, Some("working"));
}

/// `AUTH-INTASK-001`
#[test]
fn auth_required_is_tracked_as_an_active_task_across_bindings() {
    const TASK: &str = r#"{"id":"far-auth-1","contextId":"ctx-auth","status":{"state":"TASK_STATE_AUTH_REQUIRED","message":{"messageId":"m-auth","role":"ROLE_AGENT","parts":[{"text":"Authorize at https://idp.example/consent"}]}}}"#;
    let cases = [
        (
            Binding::JsonRpc,
            format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"task":{TASK}}}}}"#),
        ),
        (Binding::Rest, format!(r#"{{"task":{TASK}}}"#)),
        (
            Binding::Grpc,
            format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"task":{TASK}}}}}"#),
        ),
    ];
    for (binding, body) in cases {
        let mut call = Call {
            binding,
            v1: true,
            op: Op::Send,
            agent: Some("vendor".to_owned()),
            rpc_id: (binding != Binding::Rest).then(|| "1".to_owned()),
            ids: Some(task::Ids::fresh("ours-auth".to_owned())),
            ..Call::default()
        };
        let head = head_200("application/json");
        let mut out = Reply::new();
        from_upstream(&HOST, &mut call, plane::P_HEAD, head.as_bytes(), &mut out).expect("head");
        from_upstream(&HOST, &mut call, plane::P_BODY, body.as_bytes(), &mut out).expect("body");
        from_upstream(&HOST, &mut call, plane::P_END, &[], &mut out).expect("end");

        let mut stored_task = None;
        for record in Records::new(out.as_bytes()).flatten() {
            if record.tag != tag::STORE {
                continue;
            }
            let (store, tail) = record.pod_tail::<StoreRec>().expect("store record");
            let key = &tail[..store.key_len as usize];
            if key == b"task/ours-auth" {
                stored_task = Some((store.ttl_s, tail[store.key_len as usize..].to_vec()));
            }
        }
        let (ttl_s, value) = stored_task.unwrap_or_else(|| panic!("{binding:?}: task stored"));
        assert_eq!(ttl_s, 0, "{binding:?}: auth-required task must not expire");
        let held = task::held(&value).expect("valid held task record");
        assert_eq!(held.agent, "vendor");
        assert_eq!(held.state, Some("auth-required"));
        assert_eq!(held.far.as_deref(), Some("far-auth-1"));
        assert_eq!(held.context.as_deref(), Some("ctx-auth"));
        assert!(!task::is_terminal("auth-required"));
    }
}

/// `AUTH-INTASK-002`
#[test]
fn task_state_transitions_to_auth_required_and_resumes_on_all_bindings() {
    assert_eq!(
        task::event_kind(Some("working"), "auth-required"),
        "task.interrupted"
    );
    assert_eq!(
        task::event_kind(Some("auth-required"), "working"),
        "task.resumed"
    );
    let from = Leg::new(Binding::JsonRpc, true);
    let stream = concat!(
        "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"statusUpdate\":{\"taskId\":\"far-1\",\"contextId\":\"ctx-1\",\"status\":{\"state\":\"TASK_STATE_WORKING\"}}}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"statusUpdate\":{\"taskId\":\"far-1\",\"contextId\":\"ctx-1\",\"status\":{\"state\":\"TASK_STATE_AUTH_REQUIRED\"}}}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"statusUpdate\":{\"taskId\":\"far-1\",\"contextId\":\"ctx-1\",\"status\":{\"state\":\"TASK_STATE_WORKING\"}}}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"statusUpdate\":{\"taskId\":\"far-1\",\"contextId\":\"ctx-1\",\"status\":{\"state\":\"TASK_STATE_COMPLETED\"}}}}\n\n",
    );
    for (to, expected_states) in [
        (
            Leg::new(Binding::JsonRpc, true),
            [
                "TASK_STATE_WORKING",
                "TASK_STATE_AUTH_REQUIRED",
                "TASK_STATE_WORKING",
                "TASK_STATE_COMPLETED",
            ],
        ),
        (
            Leg::new(Binding::Rest, true),
            [
                "TASK_STATE_WORKING",
                "TASK_STATE_AUTH_REQUIRED",
                "TASK_STATE_WORKING",
                "TASK_STATE_COMPLETED",
            ],
        ),
        (
            Leg::new(Binding::JsonRpc, false),
            ["working", "auth-required", "working", "completed"],
        ),
    ] {
        let mut answer = leg::Answer::new(Op::Stream, from, to, Some("7"));
        assert!(answer.head(200, Some("text/event-stream"), &[]));
        let mut events = Vec::new();
        answer.body(stream.as_bytes(), &mut events);
        assert_eq!(events.len(), 4, "{to:?}");
        for (raw, want) in events.iter().zip(expected_states) {
            let payload = raw
                .strip_prefix(b"data: ")
                .expect("SSE data line")
                .trim_ascii_end();
            let v: serde_json::Value = serde_json::from_slice(payload).expect("event JSON");
            let state = if to.binding == Binding::JsonRpc && to.v1 {
                v["result"]["statusUpdate"]["status"]["state"].as_str()
            } else if to.binding == Binding::Rest {
                v["statusUpdate"]["status"]["state"].as_str()
            } else {
                v["result"]["status"]["state"].as_str()
            };
            assert_eq!(state, Some(want), "{to:?}");
        }
    }

    // gRPC streaming preserves the same TASK_STATE_AUTH_REQUIRED transition and resumption.
    let mut call = Call {
        binding: Binding::Grpc,
        v1: true,
        op: Op::Stream,
        ids: Some(task::Ids::held("ours-1".to_owned(), "far-1".to_owned())),
        ..Call::default()
    };
    call.grpc_pending.extend_from_slice(stream.as_bytes());
    let mut out = Reply::new();
    grpc_events(&HOST, &mut call, &mut out).expect("grpc stream");
    let states: Vec<String> = Records::new(out.as_bytes())
        .flatten()
        .filter(|r| r.tag == tag::BODY)
        .map(|r| {
            let payload = grpc::unframe_one(r.body).expect("framed gRPC message");
            let decoded = grpc::answer_message(Op::Stream, payload).expect("StreamResponse");
            decoded["statusUpdate"]["status"]["state"]
                .as_str()
                .expect("state")
                .to_owned()
        })
        .collect();
    assert_eq!(
        states,
        [
            "TASK_STATE_WORKING",
            "TASK_STATE_AUTH_REQUIRED",
            "TASK_STATE_WORKING",
            "TASK_STATE_COMPLETED",
        ]
    );
}

/// `AUTH-INTASK-003`
#[test]
fn auth_required_status_message_is_preserved_across_all_bindings() {
    const EXPLANATION: &str = "OAuth consent required at https://auth.example/authorize?req=42";
    let upstream = format!(
        r#"{{"jsonrpc":"2.0","id":9,"result":{{"task":{{"id":"far-9","contextId":"ctx-9","status":{{"state":"TASK_STATE_AUTH_REQUIRED","message":{{"messageId":"msg-9","role":"ROLE_AGENT","taskId":"far-9","parts":[{{"text":"{EXPLANATION}"}}]}}}}}}}}}}"#
    );
    let from = Leg::new(Binding::JsonRpc, true);
    for to in [
        Leg::new(Binding::JsonRpc, true),
        Leg::new(Binding::Rest, true),
        Leg::new(Binding::JsonRpc, false),
        Leg::new(Binding::Rest, false),
    ] {
        let mut answer = leg::Answer::new(Op::Send, from, to, Some("9"));
        assert!(!answer.head(200, Some("application/json"), &[]));
        let mut events = Vec::new();
        answer.body(upstream.as_bytes(), &mut events);
        let leg::End::Whole { body, .. } = answer.end() else {
            panic!("{to:?}: expected unary response");
        };
        let mut ids = task::Ids::fresh("ours-9".to_owned());
        let rewritten = task::to_caller(&body, &mut ids, None).expect("rewritten JSON");
        let v: serde_json::Value = serde_json::from_slice(&rewritten).expect("JSON");
        let task_val = match (to.binding, to.v1) {
            (Binding::JsonRpc, true) => &v["result"]["task"],
            (Binding::Rest, true) => &v["task"],
            (Binding::JsonRpc, false) => &v["result"],
            (Binding::Rest, false) => &v,
            (Binding::Grpc, _) => unreachable!(),
        };
        assert_eq!(task_val["id"], "ours-9", "{to:?}");
        assert_eq!(
            task_val["status"]["message"]["parts"][0]["text"], EXPLANATION,
            "{to:?}"
        );
    }

    let mut ids = task::Ids::fresh("ours-9".to_owned());
    let rewritten = task::to_caller(upstream.as_bytes(), &mut ids, None).expect("rewritten");
    let proto_bytes = grpc::answer(Op::Send, &rewritten).expect("gRPC SendMessageResponse");
    let decoded = grpc::answer_message(Op::Send, &proto_bytes).expect("decoded gRPC response");
    assert_eq!(decoded["task"]["id"].as_str(), Some("ours-9"));
    assert_eq!(
        decoded["task"]["status"]["state"].as_str(),
        Some("TASK_STATE_AUTH_REQUIRED")
    );
    assert_eq!(
        decoded["task"]["status"]["message"]["parts"][0]["text"].as_str(),
        Some(EXPLANATION)
    );
}

/// `AUTH-INTASK-004`
#[test]
fn auth_required_relays_oob_instructions_without_reading_or_storing_credentials() {
    for secret_header in [
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "x-admin-token",
    ] {
        assert!(
            !crate::HEAD_READ.contains(&secret_header),
            "credential carrier `{secret_header}` must never be in HEAD_READ"
        );
    }
    let (key_len, bytes) = task::record_bound(
        "ours-oob",
        "vendor",
        Some("auth-required"),
        "far-oob",
        Some(1234),
        Some("ctx-oob"),
        Some("tenant-a"),
    );
    let stored = std::str::from_utf8(&bytes[key_len..]).expect("utf-8 task record");
    assert!(!stored.contains("Bearer"), "no bearer token in task record");
    let parsed = task::held(&bytes[key_len..]).expect("held record");
    assert_eq!(parsed.state, Some("auth-required"));
    assert_eq!(parsed.far.as_deref(), Some("far-oob"));
    assert_eq!(parsed.tenant.as_deref(), Some("tenant-a"));
}

/// `AUTH-INTASK-004`
#[test]
fn a_credential_in_an_auth_required_answer_reaches_the_caller_and_no_record() {
    const SECRET: &str = "SECRET-1";
    const TASK: &str = r#"{"id":"far-oob","contextId":"ctx-oob","status":{"state":"TASK_STATE_AUTH_REQUIRED","message":{"messageId":"m-oob","role":"ROLE_AGENT","parts":[{"text":"Send Bearer SECRET-1"}]}}}"#;
    const EVENTS: &str = concat!(
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"statusUpdate\":{\"taskId\":\"far-oob\",\"contextId\":\"ctx-oob\",\"status\":{\"state\":\"TASK_STATE_WORKING\"}}}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"statusUpdate\":{\"taskId\":\"far-oob\",\"contextId\":\"ctx-oob\",\"status\":{\"state\":\"TASK_STATE_AUTH_REQUIRED\",\"message\":{\"messageId\":\"m-oob\",\"role\":\"ROLE_AGENT\",\"parts\":[{\"text\":\"Send Bearer SECRET-1\"}]}}}}}\n\n",
    );
    let rpc = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"task":{TASK}}}}}"#);
    let rest = format!(r#"{{"task":{TASK}}}"#);
    for (binding, op, body) in [
        (Binding::JsonRpc, Op::Send, rpc.as_str()),
        (Binding::Rest, Op::Send, rest.as_str()),
        (Binding::Grpc, Op::Send, rpc.as_str()),
        (Binding::JsonRpc, Op::Stream, EVENTS),
    ] {
        let content_type = if op == Op::Stream {
            "text/event-stream"
        } else {
            "application/json"
        };
        let mut call = Call {
            binding,
            v1: true,
            op,
            agent: Some("vendor".to_owned()),
            rpc_id: (binding != Binding::Rest).then(|| "1".to_owned()),
            ids: Some(task::Ids::fresh("ours-oob".to_owned())),
            ..Call::default()
        };
        let head = head_200(content_type);
        let mut out = Reply::new();
        from_upstream(&HOST, &mut call, plane::P_HEAD, head.as_bytes(), &mut out).expect("head");
        from_upstream(&HOST, &mut call, plane::P_BODY, body.as_bytes(), &mut out).expect("body");
        from_upstream(&HOST, &mut call, plane::P_END, &[], &mut out).expect("end");

        let mut relayed = Vec::new();
        let mut kept = Vec::new();
        for record in Records::new(out.as_bytes()).flatten() {
            match record.tag {
                tag::BODY => relayed.extend_from_slice(record.body),
                tag::STORE | tag::COMMIT => {
                    let text = String::from_utf8_lossy(record.body);
                    assert!(!text.contains(SECRET), "{binding:?} {op:?}: {text}");
                    kept.push(record.tag);
                }
                _ => {}
            }
        }
        let relayed = String::from_utf8_lossy(&relayed);
        assert!(relayed.contains(SECRET), "{binding:?} {op:?}: {relayed}");
        assert!(kept.contains(&tag::STORE), "{binding:?} {op:?}");
        assert_eq!(
            kept.contains(&tag::COMMIT),
            op == Op::Stream,
            "{binding:?} {op:?}: only the stream moves a recorded task"
        );
        let rows = rows_written(&out, "task/ours-oob");
        let last = rows.last().expect("the task is recorded");
        assert_eq!(
            task::held(last).expect("valid held task record").state,
            Some("auth-required"),
            "{binding:?} {op:?}"
        );
    }
}

/// `AUTH-SCOPE-001`
#[test]
fn every_task_operation_meets_its_gate_first_and_goes_no_further_when_refused() {
    use super::parse_once_tests::{req, Seeded};
    const MESSAGE: &str =
        r#"{"message":{"messageId":"m","role":"ROLE_USER","parts":[{"text":"hi"}]}}"#;
    const NAMED: &str = r#"{"id":"t1"}"#;
    let a2a = super::trust_gate_tests::a2a("cert_spki", "5s");
    let mut denied = Reply::new();
    denied
        .put_pod(
            tag::ENTITLE_ANS,
            &EntitleAns {
                check: 1,
                granted: 0,
            },
        )
        .expect("entitle refusal");
    let absent = Reply::new();
    for (method, params, gate) in [
        ("SendMessage", MESSAGE, tag::ENTITLE),
        ("SendStreamingMessage", MESSAGE, tag::ENTITLE),
        ("GetTask", NAMED, tag::LOOKUP),
        ("CancelTask", NAMED, tag::LOOKUP),
        ("SubscribeToTask", NAMED, tag::LOOKUP),
    ] {
        let (flags, refusal) = if gate == tag::ENTITLE {
            (plane::P_ENTITLE, &denied)
        } else {
            (plane::P_LOOKUP, &absent)
        };
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
        let post = req(route::AGENT_RPC, "/a2a/agents/vendor");
        let mut asked = Reply::new();
        let mut call = a2a
            .read_call(&Seeded, &post, body.as_bytes(), &mut asked)
            .expect("read");
        assert_eq!(gates(&asked), [gate], "{method}: one gate and nothing else");
        for record in Records::new(asked.as_bytes()).flatten() {
            if record.tag == tag::LOOKUP {
                let (lookup, key) = record.pod_tail::<plane::LookupRec>().expect("lookup");
                assert_ne!(lookup.flags & plane::LK_CALLER, 0, "{method}");
                assert_eq!(key, b"task/t1", "{method}");
            }
        }

        let mut refused = Reply::new();
        a2a.core_answer(
            &mut call,
            flags,
            refusal.as_bytes(),
            &mut refused,
            &unhashed,
            unexpected_push_nonce,
        )
        .expect("refusal handled");
        assert_eq!(call.stage, Stage::Answered, "{method}");
        assert!(gates(&refused).is_empty(), "{method}: nothing is sent on");
    }
}

/// `AUTH-SCOPE-001`
#[test]
fn every_operation_requires_entitle_before_forwarding_across_bindings() {
    let a2a = super::trust_gate_tests::a2a("cert_spki", "5s");
    let mut denied = Reply::new();
    denied
        .put_pod(
            tag::ENTITLE_ANS,
            &EntitleAns {
                check: 1,
                granted: 0,
            },
        )
        .expect("entitle refusal");
    for binding in [Binding::JsonRpc, Binding::Rest, Binding::Grpc] {
        let mut call = Call {
            binding,
            v1: true,
            op: Op::Send,
            rpc_id: (binding == Binding::JsonRpc).then(|| "1".to_owned()),
            agent: Some("vendor".to_owned()),
            stage: Stage::Entitling,
            ..Call::default()
        };
        let mut out = Reply::new();
        a2a.core_answer(
            &mut call,
            plane::P_ENTITLE,
            denied.as_bytes(),
            &mut out,
            &unhashed,
            unexpected_push_nonce,
        )
        .expect("entitle handled");
        assert_eq!(call.stage, Stage::Answered, "{binding:?}");
        let records: Vec<_> = Records::new(out.as_bytes()).flatten().collect();
        assert!(
            !records
                .iter()
                .any(|r| matches!(r.tag, tag::TRUST | tag::FORWARD)),
            "{binding:?}: refused call must never reach TRUST or FORWARD"
        );
        match binding {
            Binding::JsonRpc | Binding::Rest => {
                let status = records
                    .iter()
                    .find(|r| r.tag == tag::RESPOND)
                    .and_then(|r| r.pod::<Respond>().ok())
                    .map(|r| r.status);
                assert_eq!(status, Some(403), "{binding:?}");
            }
            Binding::Grpc => {
                let grpc_status = records
                    .iter()
                    .filter(|r| r.tag == generic::PAIR)
                    .filter_map(|r| r.pair().ok())
                    .find(|(k, _)| *k == "grpc-status")
                    .map(|(_, v)| v);
                assert_eq!(grpc_status, Some(b"7".as_slice()), "gRPC PERMISSION_DENIED");
            }
        }
    }
}

/// `AUTH-SCOPE-003`
#[test]
fn foreign_and_absent_tasks_return_identical_not_found_on_grpc() {
    let foreign = RpcFail::task_not_found("tid-of-alice");
    let absent = RpcFail::task_not_found("tid-never-was");
    let render = |fail: &RpcFail| {
        let mut out = Reply::new();
        grpc::refuse(&mut out, fail).expect("grpc refuse");
        let pairs: Vec<(String, String)> = Records::new(out.as_bytes())
            .flatten()
            .filter(|r| r.tag == generic::PAIR)
            .map(|r| {
                let (k, v) = r.pair().expect("pair");
                (k.to_owned(), String::from_utf8_lossy(v).into_owned())
            })
            .collect();
        pairs
    };
    let a = render(&foreign);
    let b = render(&absent);
    fn grpc_status(pairs: &[(String, String)]) -> Option<&str> {
        pairs
            .iter()
            .find(|(k, _)| k == "grpc-status")
            .map(|(_, v)| v.as_str())
    }
    assert_eq!(grpc_status(&a), Some("5"));
    assert_eq!(grpc_status(&b), Some("5"));
    let msg = |pairs: &[(String, String)], id: &str| {
        pairs
            .iter()
            .find(|(k, _)| k == "grpc-message")
            .expect("grpc-message")
            .1
            .replace(id, "<id>")
    };
    assert_eq!(msg(&a, "tid-of-alice"), msg(&b, "tid-never-was"));
}

/// `AUTH-SCOPE-003`
#[test]
fn a_task_held_with_another_agent_and_an_absent_one_answer_alike_on_grpc() {
    let a2a = super::trust_gate_tests::a2a("cert_spki", "5s");
    let mut asked = Reply::new();
    let push = a2a
        .lookup_task(Op::GetTask, "t1", &mut asked)
        .expect("lookup asked");
    assert!(push.is_none(), "a read reserves no push");
    let lookup = Records::new(asked.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::LOOKUP)
        .expect("a LOOKUP");
    let (head, key) = lookup.pod_tail::<plane::LookupRec>().expect("lookup");
    assert_ne!(head.flags & plane::LK_CALLER, 0, "scoped to the caller");
    assert_eq!(key, b"task/t1");

    let mut hit = Reply::new();
    hit.put_pod_tail(
        tag::LOOKUP_HIT,
        &plane::LookupHit {
            lookup: 0,
            key_len: key.len() as u32,
        },
        b"task/t1vendor\nworking\nfar-1",
    )
    .expect("lookup hit");
    let answer = |agent: &str, found: &[u8]| {
        let mut call = Call {
            binding: Binding::Grpc,
            v1: true,
            op: Op::GetTask,
            agent: Some(agent.to_owned()),
            task: Some("t1".to_owned()),
            stage: Stage::Looking,
            ..Call::default()
        };
        let mut out = Reply::new();
        a2a.core_answer(
            &mut call,
            plane::P_LOOKUP,
            found,
            &mut out,
            &unhashed,
            unexpected_push_nonce,
        )
        .expect("lookup handled");
        out
    };
    let absent = answer("another", &[]);
    let foreign = answer("another", hit.as_bytes());
    assert_eq!(foreign.as_bytes(), absent.as_bytes());
    assert!(gates(&absent).is_empty(), "nothing is sent on");
    let status = Records::new(absent.as_bytes())
        .flatten()
        .filter(|r| r.tag == generic::PAIR)
        .filter_map(|r| r.pair().ok())
        .find(|(name, _)| *name == "grpc-status")
        .map(|(_, value)| value);
    assert_eq!(status, Some(b"5".as_slice()), "gRPC NOT_FOUND");
    // The same row is served to a call naming its own agent, so only the mismatch hid it.
    let own = answer("vendor", hit.as_bytes());
    assert_eq!(gates(&own), [tag::TRUST]);
}

/// `BIND-EQUIV-001`
#[test]
fn all_eleven_operations_exist_across_jsonrpc_rest_and_grpc() {
    let rpc_methods = [
        ("SendMessage", "{}"),
        ("SendStreamingMessage", "{}"),
        ("GetTask", r#"{"id":"t"}"#),
        ("ListTasks", "{}"),
        ("CancelTask", r#"{"id":"t"}"#),
        ("SubscribeToTask", r#"{"id":"t"}"#),
        (
            "CreateTaskPushNotificationConfig",
            r#"{"taskId":"t","url":"https://cb.example/a"}"#,
        ),
        (
            "GetTaskPushNotificationConfig",
            r#"{"taskId":"t","id":"c"}"#,
        ),
        ("ListTaskPushNotificationConfigs", r#"{"taskId":"t"}"#),
        (
            "DeleteTaskPushNotificationConfig",
            r#"{"taskId":"t","id":"c"}"#,
        ),
        ("GetExtendedAgentCard", "{}"),
    ];
    let rest_routes = [
        ("POST", "/message:send"),
        ("POST", "/message:stream"),
        ("GET", "/tasks/t"),
        ("GET", "/tasks"),
        ("POST", "/tasks/t:cancel"),
        ("POST", "/tasks/t:subscribe"),
        ("POST", "/tasks/t/pushNotificationConfigs"),
        ("GET", "/tasks/t/pushNotificationConfigs/c"),
        ("GET", "/tasks/t/pushNotificationConfigs"),
        ("DELETE", "/tasks/t/pushNotificationConfigs/c"),
        ("GET", "/extendedAgentCard"),
    ];
    let grpc_paths = [
        "/lf.a2a.v1.A2AService/SendMessage",
        "/lf.a2a.v1.A2AService/SendStreamingMessage",
        "/lf.a2a.v1.A2AService/GetTask",
        "/lf.a2a.v1.A2AService/ListTasks",
        "/lf.a2a.v1.A2AService/CancelTask",
        "/lf.a2a.v1.A2AService/SubscribeToTask",
        "/lf.a2a.v1.A2AService/CreateTaskPushNotificationConfig",
        "/lf.a2a.v1.A2AService/GetTaskPushNotificationConfig",
        "/lf.a2a.v1.A2AService/ListTaskPushNotificationConfigs",
        "/lf.a2a.v1.A2AService/DeleteTaskPushNotificationConfig",
        "/lf.a2a.v1.A2AService/GetExtendedAgentCard",
    ];
    let rpc_ops: Vec<Op> = rpc_methods
        .iter()
        .map(|(m, p)| {
            let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{m}","params":{p}}}"#);
            proto::parse_rpc(&json::parse(body.as_bytes()).expect("json"))
                .expect("rpc op")
                .op
        })
        .collect();
    let rest_ops: Vec<Op> = rest_routes
        .iter()
        .map(|(m, p)| proto::parse_rest(m, p).expect("rest op").op)
        .collect();
    let grpc_ops: Vec<Op> = grpc_paths
        .iter()
        .map(|p| {
            let method = grpc::method(p).expect("grpc method");
            proto::op_of(method).expect("grpc op")
        })
        .collect();
    assert_eq!(rpc_ops.len(), 11);
    assert_eq!(rpc_ops, rest_ops);
    assert_eq!(rpc_ops, grpc_ops);
}

/// `BIND-EQUIV-002`
#[test]
fn same_task_answer_yields_equivalent_result_on_jsonrpc_rest_and_grpc() {
    const UPSTREAM: &[u8] = br#"{"jsonrpc":"2.0","id":5,"result":{"task":{"id":"far-5","contextId":"ctx-5","status":{"state":"TASK_STATE_COMPLETED"},"artifacts":[{"artifactId":"art-5","parts":[{"text":"equivalent payload"}]}]}}}"#;
    let from = Leg::new(Binding::JsonRpc, true);

    let extract = |binding: Binding| -> (String, String, String, String) {
        let mut ids = task::Ids::fresh("ours-5".to_owned());
        if binding == Binding::Grpc {
            let rewritten = task::to_caller(UPSTREAM, &mut ids, None).expect("rewritten");
            let proto_bytes = grpc::answer(Op::Send, &rewritten).expect("grpc answer");
            let v = grpc::answer_message(Op::Send, &proto_bytes).expect("decoded grpc");
            let t = &v["task"];
            return (
                t["id"].as_str().unwrap_or_default().to_owned(),
                t["contextId"].as_str().unwrap_or_default().to_owned(),
                t["status"]["state"].as_str().unwrap_or_default().to_owned(),
                t["artifacts"][0]["parts"][0]["text"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            );
        }
        let mut answer = leg::Answer::new(Op::Send, from, Leg::new(binding, true), Some("5"));
        assert!(!answer.head(200, Some("application/json"), &[]));
        let mut events = Vec::new();
        answer.body(UPSTREAM, &mut events);
        let leg::End::Whole { body, .. } = answer.end() else {
            panic!("{binding:?}: unary");
        };
        let rewritten = task::to_caller(&body, &mut ids, None).expect("rewritten");
        let v: serde_json::Value = serde_json::from_slice(&rewritten).expect("JSON");
        let t = if binding == Binding::JsonRpc {
            &v["result"]["task"]
        } else {
            &v["task"]
        };
        (
            t["id"].as_str().unwrap_or_default().to_owned(),
            t["contextId"].as_str().unwrap_or_default().to_owned(),
            t["status"]["state"].as_str().unwrap_or_default().to_owned(),
            t["artifacts"][0]["parts"][0]["text"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
        )
    };

    let rpc = extract(Binding::JsonRpc);
    let rest = extract(Binding::Rest);
    let grpc_res = extract(Binding::Grpc);
    assert_eq!(
        rpc,
        (
            "ours-5".to_owned(),
            "ctx-5".to_owned(),
            "TASK_STATE_COMPLETED".to_owned(),
            "equivalent payload".to_owned(),
        )
    );
    assert_eq!(rpc, rest);
    assert_eq!(rpc, grpc_res);
}

/// `BIND-EQUIV-004`
#[test]
fn all_three_bindings_share_identical_holder_auth_and_admission() {
    let binding_routes = [
        route::ROOT_RPC,
        route::AGENT_RPC,
        route::ROOT_REST,
        route::AGENT_REST,
        route::GRPC,
    ];
    for id in binding_routes {
        let (_, _, class, pattern) = route::TABLE
            .iter()
            .find(|(r, ..)| *r == id)
            .expect("binding route in TABLE");
        assert_eq!(*class, route::HOLDER, "{pattern}");
        let (_, admission) = ADMISSIONS
            .iter()
            .find(|(r, _)| *r == id)
            .expect("binding route in ADMISSIONS");
        assert_eq!(admission.scope, Scope::Walk(KIND_AGENT), "{pattern}");
        assert_eq!(admission.money, Money::Unit, "{pattern}");
        assert_eq!(admission.callers, Callers::Distinct, "{pattern}");
    }
    let bytes = crate::card::own("https://gw.example").expect("card");
    let card: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON");
    let bindings: Vec<&str> = card["supportedInterfaces"]
        .as_array()
        .expect("supportedInterfaces")
        .iter()
        .filter_map(|i| i["protocolBinding"].as_str())
        .collect();
    assert_eq!(bindings, ["JSONRPC", "HTTP+JSON", "GRPC"]);
}

/// `GRPC-SVC-003`
#[test]
fn grpc_uses_http2_protocol_and_tls_port_for_https_public_url() {
    let bytes = crate::card::own("https://gw.example").expect("https card");
    let card: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON");
    let grpc_iface = card["supportedInterfaces"]
        .as_array()
        .expect("supportedInterfaces")
        .iter()
        .find(|i| i["protocolBinding"] == "GRPC")
        .expect("GRPC interface");
    assert_eq!(grpc_iface["url"], "gw.example:443");
    assert_eq!(card["capabilities"]["pushNotifications"], true);

    let mut call = Call {
        binding: Binding::JsonRpc,
        v1: true,
        op: Op::GetTask,
        rpc_id: Some("1".to_owned()),
        body: br#"{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"t1"}}"#.to_vec(),
        far: Some(Leg::new(Binding::Grpc, true)),
        ..Call::default()
    };
    let mut out = Reply::new();
    encode_call(&mut call, "", &mut out, true).expect("encode grpc call");
    let protocol = Records::new(out.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::T_PROTOCOL)
        .and_then(|r| r.text().ok());
    assert_eq!(protocol, Some(GRPC_PROTOCOL));
    let up_body = Records::new(out.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::UP_BODY)
        .expect("gRPC request body")
        .body;
    assert_eq!(up_body[0], 0, "uncompressed 5-byte gRPC frame header");
    let payload = grpc::unframe_one(up_body).expect("valid gRPC length-prefixed frame");
    assert!(!payload.is_empty());
}

/// `VER-CLIENT-001`
#[test]
fn outbound_agent_calls_always_send_a2a_version_header() {
    let legs = [
        (Leg::new(Binding::JsonRpc, true), b"1.0".as_slice()),
        (Leg::new(Binding::Rest, true), b"1.0".as_slice()),
        (Leg::new(Binding::Grpc, true), b"1.0".as_slice()),
        (Leg::new(Binding::JsonRpc, false), b"0.3".as_slice()),
        (Leg::new(Binding::Rest, false), b"0.3".as_slice()),
    ];
    for (far, expected_version) in legs {
        let mut call = Call {
            binding: Binding::JsonRpc,
            v1: true,
            op: Op::GetTask,
            rpc_id: Some("1".to_owned()),
            body: br#"{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"t1"}}"#.to_vec(),
            far: Some(far),
            ..Call::default()
        };
        let mut out = Reply::new();
        encode_call(&mut call, "/agent", &mut out, true).expect("encode outbound");
        let versions: Vec<&[u8]> = Records::new(out.as_bytes())
            .flatten()
            .filter(|r| r.tag == generic::PAIR)
            .filter_map(|r| r.pair().ok())
            .filter(|(k, _)| k.eq_ignore_ascii_case("a2a-version"))
            .map(|(_, v)| v)
            .collect();
        assert_eq!(versions, [expected_version], "{far:?}");
    }
}

/// `VER-CLIENT-002`
#[test]
fn patch_versions_do_not_affect_negotiation_and_are_omitted_on_wire() {
    for v1 in [b"1.0".as_slice(), b"1.0.0", b"1.0.42", b"1.2.9"] {
        assert!(rest_version(Some(v1), "").expect("1.x HTTP"));
        assert!(
            crate::dialect::grpc_version(Some(v1)).is_none(),
            "1.x gRPC accepted"
        );
    }
    for v03 in [b"0.3".as_slice(), b"0.3.0", b"0.3.9"] {
        assert!(!rest_version(Some(v03), "").expect("0.x HTTP"));
    }
    for leg in [
        Leg::new(Binding::JsonRpc, true),
        Leg::new(Binding::Rest, true),
        Leg::new(Binding::Grpc, true),
    ] {
        assert_eq!(leg.version(), b"1.0");
    }
    for leg in [
        Leg::new(Binding::JsonRpc, false),
        Leg::new(Binding::Rest, false),
    ] {
        assert_eq!(leg.version(), b"0.3");
    }
    let bytes = crate::card::own("https://gw.example").expect("card");
    let card: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON");
    for iface in card["supportedInterfaces"].as_array().expect("interfaces") {
        assert_eq!(iface["protocolVersion"], "1.0");
    }
}

/// `VER-SERVER-001`
#[test]
fn server_processes_requests_with_requested_a2a_version_semantics() {
    assert!(rest_version(Some(b"1.0"), "").expect("1.0 header"));
    assert!(!rest_version(Some(b"0.3"), "").expect("0.3 header"));
    assert!(rest_version(None, "a2a-version=1.0").expect("1.0 query"));
    assert!(rest_version(Some(b"1.0"), "a2a-version=0.3").expect("header beats query"));
    for unsupported in [b"2.0".as_slice(), b"9.1", b"invalid"] {
        let fail = rest_version(Some(unsupported), "").expect_err("unsupported HTTP version");
        assert_eq!(fail.code, -32009);
        assert_eq!(fail.reason, "VERSION_NOT_SUPPORTED");
        let grpc_fail =
            crate::dialect::grpc_version(Some(unsupported)).expect("unsupported gRPC version");
        assert_eq!(grpc_fail.code, -32009);
        assert_eq!(grpc_fail.reason, "VERSION_NOT_SUPPORTED");
    }

    // Same upstream task renders in 1.0 semantics for a 1.0 caller and 0.3 semantics for a 0.3 caller.
    const UPSTREAM: &[u8] = br#"{"jsonrpc":"2.0","id":3,"result":{"task":{"id":"t3","contextId":"c3","status":{"state":"TASK_STATE_WORKING"}}}}"#;
    let from = Leg::new(Binding::JsonRpc, true);
    let render = |v1: bool| -> serde_json::Value {
        let mut answer = leg::Answer::new(Op::Send, from, Leg::new(Binding::Rest, v1), Some("3"));
        assert!(!answer.head(200, Some("application/json"), &[]));
        let mut events = Vec::new();
        answer.body(UPSTREAM, &mut events);
        let leg::End::Whole { body, .. } = answer.end() else {
            panic!("unary");
        };
        serde_json::from_slice(&body).expect("JSON")
    };
    let v10 = render(true);
    assert_eq!(v10["task"]["status"]["state"], "TASK_STATE_WORKING");
    assert!(v10["task"].get("kind").is_none());
    let v03 = render(false);
    assert_eq!(v03["kind"], "task");
    assert_eq!(v03["status"]["state"], "working");
}
