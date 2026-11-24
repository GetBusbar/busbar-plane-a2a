// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The hostile-client half of the former Python battery (#17), ported to the plane's own protocol layer: what
//! a malformed, oversized, mis-spelled or mis-addressed request is answered with. Each test names the battery
//! check it carries (`testing/a2a-harness/a2aht/tests_adversarial.py`, `tests_core.py`,
//! `testing/a2a-supplement/a2asup/checks_*.py`, deleted in 457b298). Pure functions, no host.

use sonic_rs::JsonValueTrait;

use crate::proto::{error_body, message_task, parse_rest, Binding, Op, Parsed, RpcFail};
use crate::task::{heard, Seen};

/// One JSON-RPC request body, read and understood as `request` does.
fn parse_rpc(body: &[u8]) -> Result<Parsed, RpcFail> {
    let root = crate::json::parse(body).map_err(|e| RpcFail::unread(&e))?;
    crate::proto::parse_rpc(&root)
}

/// The task an HTTP+JSON message body continues.
fn rest_message_task(body: &[u8]) -> Option<String> {
    let root = crate::json::parse(body).ok()?;
    message_task(&root, false)
        .expect("valid selector")
        .map(str::to_owned)
}

/// What one answer says about its task.
fn seen_in(body: &[u8]) -> Seen {
    heard(body, &[]).0
}

/// The id a create's answer is recorded under.
fn task_id_of(body: &[u8]) -> Option<String> {
    let (seen, loose) = heard(body, &[]);
    seen.id.or(loose)
}

fn rpc(method: &str, params: &str) -> Vec<u8> {
    format!(r#"{{"jsonrpc":"2.0","id":7,"method":"{method}","params":{params}}}"#).into_bytes()
}

fn id_text(f: &RpcFail) -> Option<String> {
    f.id.as_ref().map(|v| sonic_rs::to_string(v).unwrap())
}

fn json(body: &[u8]) -> serde_json::Value {
    serde_json::from_slice(body).expect("an error body is JSON")
}

/// `adv.empty_body`: an empty POST is a parse error with a null id, never a server error.
#[test]
fn an_empty_body_is_a_parse_error() {
    let f = parse_rpc(b"").expect_err("empty");
    assert_eq!(f.code, -32700);
    assert!(f.http < 500);
    assert!(f.id.is_none());
}

/// `adv.malformed_json`: a body cut off mid-document is -32700, never -32603.
#[test]
fn a_truncated_body_is_a_parse_error() {
    let f = parse_rpc(
        br#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"parts":["#,
    )
    .expect_err("truncated");
    assert_eq!(f.code, -32700);
    assert!(f.http < 500);
}

/// A JSON-RPC request is one object: a batch, a scalar or null is -32600 INVALID_REQUEST.
#[test]
fn a_body_that_is_not_one_object_is_an_invalid_request() {
    for body in [
        &br#"[{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"t"}}]"#[..],
        b"[]",
        b"\"SendMessage\"",
        b"42",
        b"null",
        b"true",
    ] {
        let f = parse_rpc(body).expect_err("not one object");
        assert_eq!(f.code, -32600, "{}", String::from_utf8_lossy(body));
        assert_eq!(f.reason, "INVALID_REQUEST");
        assert!(f.http < 500);
    }
}

/// `adv.wrong_jsonrpc_envelope`: no method, or a method that is not a string, is -32600 and still echoes the id.
#[test]
fn a_request_without_a_string_method_is_invalid_and_echoes_its_id() {
    for body in [
        &br#"{"jsonrpc":"2.0","id":"abc","params":{}}"#[..],
        br#"{"jsonrpc":"2.0","id":"abc","method":5,"params":{}}"#,
        br#"{"jsonrpc":"2.0","id":"abc","method":null}"#,
        br#"{"jsonrpc":"2.0","id":"abc","method":["SendMessage"]}"#,
    ] {
        let f = parse_rpc(body).expect_err("no method");
        assert_eq!(f.code, -32600, "{}", String::from_utf8_lossy(body));
        assert_eq!(id_text(&f).as_deref(), Some("\"abc\""));
    }
}

/// `adv.wrong_jsonrpc_envelope` (b): a request lacking the `jsonrpc` member is understood as an invalid
/// request locally, retaining its valid correlation id without forwarding it to an agent.
#[test]
fn a_request_without_the_jsonrpc_member_is_still_understood() {
    let f = parse_rpc(br#"{"id":1,"method":"GetTask","params":{"id":"t1"}}"#)
        .expect_err("missing JSON-RPC version");
    assert_eq!(f.code, -32600);
    assert_eq!(id_text(&f).as_deref(), Some("1"));
}

#[test]
fn conformance_rpc_version_must_be_the_exact_string_2_0() {
    for version in [
        r#""aaa""#,
        r#""1.0""#,
        r#""2.0 ""#,
        "2.0",
        "null",
        "true",
        "{}",
        "[]",
    ] {
        let body = format!(
            r#"{{"jsonrpc":{version},"id":"request-1","method":"tasks/get","params":{{"id":"t1"}}}}"#
        );
        let f = parse_rpc(body.as_bytes()).expect_err("invalid JSON-RPC version");
        assert_eq!(f.code, -32600, "{version}");
        assert_eq!(id_text(&f).as_deref(), Some("\"request-1\""));
    }
    let parsed = parse_rpc(&rpc("tasks/get", r#"{"id":"t1"}"#)).expect("JSON-RPC 2.0");
    assert_eq!(parsed.op, Op::GetTask);
    assert_eq!(parsed.task.as_deref(), Some("t1"));
}

#[test]
fn conformance_rpc_invalid_id_is_rejected_with_null_correlation() {
    for id in ["true", "false", "[]", "[1]", "{}", r#"{"bad":"type"}"#] {
        for method in ["tasks/get", "tasks/unknown"] {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}","params":{{"id":"t1"}}}}"#
            );
            let f = parse_rpc(body.as_bytes()).expect_err("invalid request id");
            assert_eq!(f.code, -32600, "{id}, {method}");
            assert_eq!(id_text(&f), None);
            let response = json(&error_body(Binding::JsonRpc, f.id.as_ref(), &f));
            assert_eq!(response["jsonrpc"], "2.0");
            assert_eq!(response["id"], serde_json::Value::Null);
            assert_eq!(response["error"]["code"], -32600);
        }
    }
}

#[test]
fn conformance_rpc_valid_ids_are_preserved_on_success() {
    for id in [r#""s-1""#, "0", "-5", "1.5", "null", r#""""#] {
        let body =
            format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"tasks/get","params":{{"id":"t1"}}}}"#);
        let parsed = parse_rpc(body.as_bytes()).expect("valid request id");
        assert_eq!(
            parsed
                .rpc_id
                .as_ref()
                .map(|v| sonic_rs::to_string(v).unwrap())
                .as_deref(),
            Some(id)
        );
    }
    let parsed = parse_rpc(br#"{"jsonrpc":"2.0","method":"tasks/get","params":{"id":"t1"}}"#)
        .expect("notification");
    assert_eq!(
        parsed.rpc_id.map(|v| sonic_rs::to_string(&v).unwrap()),
        None
    );
}

/// `adv.wrong_jsonrpc_envelope` (a) and the error envelope: whatever JSON value the id was, the error body
/// echoes it unchanged under `jsonrpc: "2.0"`; a request with no id gets a null one.
#[test]
fn every_id_shape_is_echoed_in_the_error_body() {
    for id in [r#""s-1""#, "0", "-5", "1.5", "null", r#""""#] {
        let body =
            format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"tasks/launch","params":{{}}}}"#);
        let f = parse_rpc(body.as_bytes()).expect_err("unknown method");
        assert_eq!(f.code, -32601);
        let v = json(&error_body(Binding::JsonRpc, f.id.as_ref(), &f));
        assert_eq!(v["jsonrpc"], "2.0");
        let want: serde_json::Value = serde_json::from_str(id).unwrap();
        assert_eq!(v["id"], want, "id {id}");
    }
    let f = parse_rpc(br#"{"jsonrpc":"2.0","method":"tasks/launch"}"#).expect_err("unknown");
    let v = json(&error_body(Binding::JsonRpc, f.id.as_ref(), &f));
    assert!(v["id"].is_null());
}

/// `adv.method_case_sensitivity`: method names are case-sensitive. Only the two spec spellings are methods;
/// any other casing is -32601 with the id echoed, never a crash or a silent alias.
#[test]
fn method_names_are_case_sensitive() {
    for method in [
        "sendMessage",
        "sendmessage",
        "SENDMESSAGE",
        "Message/Send",
        "MESSAGE/SEND",
        "gettask",
        "Tasks/Get",
        " SendMessage",
        "SendMessage ",
    ] {
        let f = parse_rpc(&rpc(method, r#"{"id":"t"}"#)).expect_err(method);
        assert_eq!(f.code, -32601, "{method:?}");
        assert_eq!(id_text(&f).as_deref(), Some("7"), "{method:?}");
    }
    assert_eq!(
        parse_rpc(&rpc("SendMessage", "{}")).expect("v1.0").op,
        Op::Send
    );
    assert_eq!(
        parse_rpc(&rpc("message/send", "{}")).expect("v0.3").op,
        Op::Send
    );
}

/// `adv.deep_nesting`: 2000 levels of nesting are refused as a parse error (the JSON parser's depth bound), not a
/// stack overflow, on every path that reads a body: JSON-RPC, a REST message, and the response scan.
#[test]
fn deep_nesting_is_refused_without_overflowing() {
    let depth = 2000;
    let nested = format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{{"message":{{"parts":[{{"data":{nested}}}]}}}}}}"#
    );
    let f = parse_rpc(body.as_bytes()).expect_err("too deep");
    assert_eq!(f.code, -32700);
    assert!(f.http < 500);
    let rest = format!(r#"{{"message":{{"taskId":"t1","parts":[{{"data":{nested}}}]}}}}"#);
    assert_eq!(rest_message_task(rest.as_bytes()), None);
    assert_eq!(task_id_of(body.as_bytes()), None);
    // The next request is unaffected.
    assert_eq!(
        parse_rpc(&rpc("SendMessage", "{}")).expect("next").op,
        Op::Send
    );
}

/// `adv.deep_nesting`, the plane's other readers of an untrusted body (#23): 2000 levels of nesting are
/// refused, never parsed into a stack overflow, by the push-callback scan of a request, the task scan of an
/// agent's answer (the whole body and each SSE event) and the rendering of an agent's answer for a gRPC
/// caller. A document nested within the bound is still read.
#[test]
fn deep_nesting_is_refused_on_every_other_body_the_plane_reads() {
    let depth = 2000;
    let nested = format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    let rest = format!(r#"{{"message":{{"taskId":"t1","parts":[{{"data":{nested}}}]}}}}"#);
    let read = crate::json::parse(rest.as_bytes());
    match crate::push::callback(Op::Send, Binding::Rest, || &read) {
        Some(Err(f)) => {
            assert_eq!(f.code, -32700);
            assert!(f.http < 500);
        }
        other => panic!(
            "an over-deep body is a parse error, got {:?}",
            other.map(|r| r.map_err(|f| f.code))
        ),
    }

    let answer = |data: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":{{"id":"t1","status":{{"state":"working"}},"metadata":{{"x":{data}}}}}}}"#
        )
    };
    let deep = answer(&nested);
    assert_eq!(seen_in(deep.as_bytes()), Seen::default());
    let event = format!("data: {deep}\n\n");
    assert_eq!(seen_in(event.as_bytes()), Seen::default());
    assert_eq!(task_id_of(event.as_bytes()), None);
    let f = crate::grpc::answer(Op::Send, deep.as_bytes()).expect_err("too deep");
    assert_eq!(f.http, 500);

    // 100 levels inside a three-level answer: within the bound, read as before.
    let shallow = answer(&format!("{}{}", "[".repeat(100), "]".repeat(100)));
    let seen = seen_in(shallow.as_bytes());
    assert_eq!(seen.id.as_deref(), Some("t1"));
    assert_eq!(seen.state, Some("working"));
    let event = format!("data: {shallow}\n\n");
    assert_eq!(task_id_of(event.as_bytes()).as_deref(), Some("t1"));
}

/// `adv.unknown_fields_ignored`: unknown members at every level are ignored by the plane (the body is forwarded
/// as sent); the operation and task are still found.
#[test]
fn unknown_fields_are_ignored() {
    let p = parse_rpc(
        br#"{"jsonrpc":"2.0","id":1,"method":"GetTask","x-extra":{"a":[1,2]},
            "params":{"id":"t1","historyLength":2,"x-unknown":true}}"#,
    )
    .expect("parsed");
    assert_eq!((p.op, p.task.as_deref()), (Op::GetTask, Some("t1")));
}

/// `core.client_supplied_task_id_rejected`: a message that continues a task names that task on both bindings,
/// so the plane asks core for the caller's record of it (a miss is TASK_NOT_FOUND) instead of creating one.
#[test]
fn a_message_continuing_a_task_names_it_on_both_bindings() {
    let p = parse_rpc(&rpc(
        "SendMessage",
        r#"{"message":{"role":"ROLE_USER","messageId":"m1","taskId":"invented","parts":[]}}"#,
    ))
    .expect("parsed");
    assert_eq!((p.op, p.task.as_deref()), (Op::Send, Some("invented")));
    let p = parse_rpc(&rpc(
        "message/stream",
        r#"{"message":{"role":"user","messageId":"m1","taskId":"invented","parts":[]}}"#,
    ))
    .expect("parsed");
    assert_eq!((p.op, p.task.as_deref()), (Op::Stream, Some("invented")));
    assert_eq!(
        rest_message_task(br#"{"message":{"messageId":"m1","taskId":"invented","parts":[]}}"#)
            .as_deref(),
        Some("invented")
    );
    // A new conversation names no task.
    let p = parse_rpc(&rpc(
        "SendMessage",
        r#"{"message":{"messageId":"m1","parts":[]}}"#,
    ))
    .expect("parsed");
    assert_eq!(p.task, None);
}

/// `adv.response_to_nothing`, `BIND-EQUIV-003`: an absent task is TASK_NOT_FOUND on both bindings: JSON-RPC
/// -32001, HTTP+JSON 404, both with the `a2a-protocol.org` ErrorInfo.
#[test]
fn an_absent_task_is_task_not_found_on_both_bindings() {
    let f = RpcFail::task_not_found("ghost");
    let v = json(&error_body(Binding::JsonRpc, None, &f));
    assert_eq!(v["error"]["code"], -32001);
    assert_eq!(v["error"]["data"][0]["reason"], "TASK_NOT_FOUND");
    assert_eq!(v["error"]["data"][0]["domain"], "a2a-protocol.org");
    let r = json(&error_body(Binding::Rest, None, &f));
    assert_eq!(r["error"]["code"], 404);
    assert_eq!(r["error"]["status"], "NOT_FOUND");
    assert_eq!(r["error"]["details"][0]["reason"], "TASK_NOT_FOUND");
    assert_eq!(r["error"]["details"][0]["domain"], "a2a-protocol.org");
}

/// `AUTH-SCOPE-003`: another principal's task and a task that never existed must be indistinguishable. The
/// plane's lookup is caller-scoped, so both are a miss and both render through the same refusal: code,
/// status, reason and message agree modulo the id.
#[test]
fn a_foreign_task_and_an_absent_one_read_the_same() {
    let foreign = RpcFail::task_not_found("tid-of-alice");
    let absent = RpcFail::task_not_found("tid-never-was");
    assert_eq!(
        (foreign.code, foreign.reason, foreign.http),
        (absent.code, absent.reason, absent.http)
    );
    assert_eq!(
        foreign.message.replace("tid-of-alice", "<id>"),
        absent.message.replace("tid-never-was", "<id>")
    );
    for binding in [Binding::JsonRpc, Binding::Rest] {
        let a = String::from_utf8(error_body(binding, None, &foreign))
            .unwrap()
            .replace("tid-of-alice", "<id>");
        let b = String::from_utf8(error_body(binding, None, &absent))
            .unwrap()
            .replace("tid-never-was", "<id>");
        assert_eq!(a, b, "{binding:?}");
    }
}

/// `BIND-EQUIV-001`: the same operations are implemented on both bindings, and every task verb names its task.
#[test]
fn every_operation_exists_on_both_bindings() {
    let rpc_ops: Vec<Op> = [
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
    ]
    .iter()
    .map(|(m, p)| {
        let parsed = parse_rpc(&rpc(m, p)).unwrap_or_else(|f| panic!("{m}: {}", f.message));
        if parsed.op.needs_task() {
            assert_eq!(parsed.task.as_deref(), Some("t"), "{m}");
        }
        parsed.op
    })
    .collect();
    let rest_ops: Vec<Op> = [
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
    ]
    .iter()
    .map(|(m, p)| {
        let parsed = parse_rest(m, p).unwrap_or_else(|f| panic!("{m} {p}: {}", f.message));
        if parsed.op.needs_task() {
            assert_eq!(parsed.task.as_deref(), Some("t"), "{m} {p}");
        }
        parsed.op
    })
    .collect();
    assert_eq!(rpc_ops, rest_ops);
}

/// `core.push_capability_is_honest`, `adv.response_to_nothing`: the v1.0 push-config verbs (a2a.proto v1.0.0)
/// carry the task as `taskId`; `id`, where present, is the CONFIG's id. The list verb is
/// `ListTaskPushNotificationConfigs`. The plane must find the task, not take the config id for it.
#[test]
fn the_v1_push_config_verbs_name_their_task_by_task_id() {
    let cases = [
        (
            "CreateTaskPushNotificationConfig",
            r#"{"taskId":"t-9","id":"cfg-1","url":"https://cb.example/a"}"#,
            Op::PushSet,
        ),
        (
            "CreateTaskPushNotificationConfig",
            r#"{"taskId":"t-9","url":"https://cb.example/a"}"#,
            Op::PushSet,
        ),
        (
            "GetTaskPushNotificationConfig",
            r#"{"taskId":"t-9","id":"cfg-1"}"#,
            Op::PushGet,
        ),
        (
            "ListTaskPushNotificationConfigs",
            r#"{"taskId":"t-9","pageSize":10}"#,
            Op::PushList,
        ),
        (
            "DeleteTaskPushNotificationConfig",
            r#"{"taskId":"t-9","id":"cfg-1"}"#,
            Op::PushDelete,
        ),
    ];
    for (method, params, op) in cases {
        let p = parse_rpc(&rpc(method, params))
            .unwrap_or_else(|f| panic!("{method} {params}: {} {}", f.code, f.message));
        assert_eq!(p.op, op, "{method}");
        assert_eq!(p.task.as_deref(), Some("t-9"), "{method} {params}");
    }
}

/// The v0.3 push-config verbs: `set` carries a TaskPushNotificationConfig (`taskId`); `get`, `list` and `delete`
/// carry the task as `id` (with `pushNotificationConfigId` for the config).
#[test]
fn the_v0_3_push_config_verbs_name_their_task() {
    let cases = [
        (
            "tasks/pushNotificationConfig/set",
            r#"{"taskId":"t-3","pushNotificationConfig":{"id":"cfg-1","url":"https://cb.example/a"}}"#,
            Op::PushSet,
        ),
        (
            "tasks/pushNotificationConfig/get",
            r#"{"id":"t-3","pushNotificationConfigId":"cfg-1"}"#,
            Op::PushGet,
        ),
        (
            "tasks/pushNotificationConfig/list",
            r#"{"id":"t-3"}"#,
            Op::PushList,
        ),
        (
            "tasks/pushNotificationConfig/delete",
            r#"{"id":"t-3","pushNotificationConfigId":"cfg-1"}"#,
            Op::PushDelete,
        ),
    ];
    for (method, params, op) in cases {
        let p = parse_rpc(&rpc(method, params))
            .unwrap_or_else(|f| panic!("{method} {params}: {} {}", f.code, f.message));
        assert_eq!(p.op, op, "{method}");
        assert_eq!(p.task.as_deref(), Some("t-3"), "{method} {params}");
    }
}

/// A push verb with no task at all is still -32602 with the id echoed, whichever spelling.
#[test]
fn a_push_verb_without_a_task_is_invalid_params() {
    for (method, params) in [
        ("ListTaskPushNotificationConfigs", "{}"),
        ("GetTaskPushNotificationConfig", r#"{"taskId":""}"#),
        (
            "tasks/pushNotificationConfig/set",
            r#"{"pushNotificationConfig":{}}"#,
        ),
    ] {
        let f = parse_rpc(&rpc(method, params)).expect_err(method);
        assert_eq!(f.code, -32602, "{method} {params}");
        assert_eq!(id_text(&f).as_deref(), Some("7"));
    }
}

/// `hostile.event_for_unknown_task`, `client.handles_malformed_response`: a malformed or truncated agent answer
/// yields no task id (nothing is recorded), and never a panic.
#[test]
fn a_malformed_answer_records_no_task() {
    for body in [
        &b""[..],
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"id\":",
        b"data: {\"result\":{\"id\":\n\n",
        b"\xff\xfe\x00",
        br#"{"jsonrpc":"2.0","id":1,"result":{"id":42}}"#,
        br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"x"}}"#,
    ] {
        assert_eq!(task_id_of(body), None, "{}", String::from_utf8_lossy(body));
    }
}

/// A non-string task reference (`id: 5`, `taskId: {}`) is not taken for a task.
#[test]
fn a_task_reference_that_is_not_a_string_is_not_a_task() {
    let f = parse_rpc(&rpc("GetTask", r#"{"id":5}"#)).expect_err("numeric id");
    assert_eq!(f.code, -32602);
    let p = parse_rpc(&rpc("SendMessage", r#"{"message":{"taskId":{"a":1}}}"#)).expect("parsed");
    assert_eq!(p.task, None);
    assert!(rest_message_task(br#"{"message":{"taskId":7}}"#).is_none());
    let v: sonic_rs::Value = sonic_rs::from_str(r#"{"id":5}"#).unwrap();
    assert!(v.get("id").and_then(|x| x.as_str()).is_none());
}
