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
use busbar_plugin_sdk::records::{tag as generic, Records, U32Rec, Writer};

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

/// `AUTH-INTASK-001`: an operation returning `TASK_STATE_AUTH_REQUIRED` is tracked as an active,
/// non-expiring caller-scoped Task across JSON-RPC, HTTP+JSON, and gRPC.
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

/// `AUTH-INTASK-002`: a task transitions into `TASK_STATE_AUTH_REQUIRED` as an interrupted
/// non-terminal state across JSON-RPC, HTTP+JSON, gRPC, and 0.3 translation, and resumes cleanly.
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

/// `AUTH-INTASK-003`: a `TASK_STATE_AUTH_REQUIRED` status message explaining the required
/// authorization is preserved intact across JSON-RPC, HTTP+JSON, gRPC, and 0.3 translation.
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

/// `AUTH-INTASK-004`: the plane never reads client credential headers and never stores credentials
/// in task records while relaying out-of-band authorization instructions on an auth-required task.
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

/// `AUTH-SCOPE-001`: refused `ENTITLE` blocks access across JSON-RPC (403), HTTP+JSON (403),
/// and gRPC (`PERMISSION_DENIED`, status 7) without ever reaching `TRUST` or `FORWARD`.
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

/// `AUTH-SCOPE-003`: on gRPC as on HTTP, a foreign caller's task and an absent task produce the
/// exact same `NOT_FOUND` (`grpc-status: 5`) refusal and `TASK_NOT_FOUND` `ErrorInfo`.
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

/// `BIND-EQUIV-001`: all 11 A2A 1.0 operations resolve to the exact same `Op` set across
/// JSON-RPC, HTTP+JSON, and gRPC (`lf.a2a.v1.A2AService/*`).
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

/// `BIND-EQUIV-002`: the same upstream Task answer renders to semantically equivalent task id,
/// contextId, status state, and artifact content on JSON-RPC, HTTP+JSON, and gRPC.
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

/// `BIND-EQUIV-004`: JSON-RPC, HTTP+JSON, and gRPC routes declare identical holder authentication
/// and agent-scoped admission, and Busbar's AgentCard advertises all three bindings under the
/// same mount without divergent per-binding security schemes.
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

/// `GRPC-SVC-003`: gRPC advertises TLS port 443 for an `https://` public URL, declares the `grpc`
/// HTTP/2 transport protocol on outbound exchanges, and uses 5-byte length-prefixed gRPC framing.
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

/// `VER-CLIENT-001`: every outbound agent call across JSON-RPC, HTTP+JSON, and gRPC (1.0 and 0.3)
/// emits the `A2A-Version` header (`1.0` or `0.3`).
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

/// `VER-CLIENT-002`: patch numbers do not affect version negotiation on HTTP+JSON or gRPC, and
/// outbound requests and v1.0 AgentCard interfaces emit `Major.Minor` without patch numbers.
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

/// `VER-SERVER-001`: incoming requests are processed using the semantics of the requested
/// `A2A-Version` (header precedence over query, 1.0 vs 0.3 wire rendering, and
/// `VERSION_NOT_SUPPORTED` for unsupported major versions).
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
