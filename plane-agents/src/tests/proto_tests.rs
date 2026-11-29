// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The protocol layer: which operation a request is (both spellings, both bindings), which task and agent it
//! names, and what an A2A error looks like on the wire. Pure functions, no host.

use crate::proto::{error_body, locate, message_task, parse_rest, Binding, Op, Parsed, RpcFail};

fn parse_rpc(body: &[u8]) -> Result<Parsed, RpcFail> {
    let root = crate::json::parse(body).map_err(|e| RpcFail::unread(&e))?;
    crate::proto::parse_rpc(&root)
}

fn task_id_of(body: &[u8]) -> Option<String> {
    let (seen, loose) = crate::task::heard(body, &[]);
    seen.id.or(loose)
}

fn rpc(method: &str, params: &str) -> Vec<u8> {
    format!(r#"{{"jsonrpc":"2.0","id":7,"method":"{method}","params":{params}}}"#).into_bytes()
}

#[test]
fn both_spellings_of_a_method_are_one_operation() {
    let pairs = [
        ("message/send", "SendMessage", Op::Send),
        ("message/stream", "SendStreamingMessage", Op::Stream),
        ("tasks/get", "GetTask", Op::GetTask),
        ("tasks/cancel", "CancelTask", Op::CancelTask),
        ("tasks/resubscribe", "SubscribeToTask", Op::Subscribe),
        (
            "tasks/pushNotificationConfig/set",
            "CreateTaskPushNotificationConfig",
            Op::PushSet,
        ),
        (
            "tasks/pushNotificationConfig/get",
            "GetTaskPushNotificationConfig",
            Op::PushGet,
        ),
        (
            "tasks/pushNotificationConfig/list",
            "ListTaskPushNotificationConfig",
            Op::PushList,
        ),
        (
            "tasks/pushNotificationConfig/delete",
            "DeleteTaskPushNotificationConfig",
            Op::PushDelete,
        ),
        (
            "agent/getAuthenticatedExtendedCard",
            "GetExtendedAgentCard",
            Op::ExtendedCard,
        ),
    ];
    for (old, new, op) in pairs {
        let a = parse_rpc(&rpc(old, r#"{"id":"t1"}"#)).expect(old);
        let b = parse_rpc(&rpc(new, r#"{"id":"t1","taskId":"t1"}"#)).expect(new);
        assert_eq!(a.op, op, "{old}");
        assert_eq!(b.op, op, "{new}");
        // On a 1.0 push-config verb `id` is the config's own, never the task's.
        if op.is_push_config() {
            let fail = parse_rpc(&rpc(new, r#"{"id":"t1"}"#)).expect_err(new);
            assert_eq!(fail.code, -32602, "{new}");
            let named = parse_rpc(&rpc(
                new,
                r#"{"name":"tasks/t1/pushNotificationConfigs/c"}"#,
            ));
            assert_eq!(named.expect(new).task.as_deref(), Some("t1"), "{new}");
        }
    }
    let list = parse_rpc(&rpc("ListTasks", "{}")).expect("ListTasks");
    assert_eq!(list.op, Op::ListTasks);
}

#[test]
fn a_json_rpc_request_declares_its_method_once() {
    let valid = parse_rpc(&rpc("ListTasks", r#"{"metadata":{"method":"label"}}"#))
        .expect("the method inside params is application data");
    assert_eq!(valid.op, Op::ListTasks);

    for (body, id) in [
        (
            br#"{"jsonrpc":"2.0","id":"sample","method":"ListTasks","metho\u0064":"ListTasks"}"#.as_slice(),
            Some("sample"),
        ),
        (
            br#"{"jsonrpc":"2.0","id":"sample","id":"other","method":"ListTasks","method":"ListTasks"}"#,
            None,
        ),
        (
            br#"{"jsonrpc":"2.0","id":{},"method":"ListTasks","method":"ListTasks"}"#,
            None,
        ),
    ] {
        let fail = parse_rpc(body).expect_err("a repeated method cannot select an operation");
        assert_eq!(fail.reason, "INVALID_REQUEST");
        assert_eq!(fail.id.as_ref().and_then(|value| value.as_str()), id);
        if id.is_none() {
            assert!(fail.id.is_none());
        }
    }
}

#[test]
fn a_submission_uses_only_the_canonical_direct_message_selector() {
    let params = r#"{"message":{"taskId":"draft","metadata":{"task_id":"label"},"parts":[{"data":{"task_id":3}}]}}"#;
    for method in [
        "message/send",
        "SendMessage",
        "message/stream",
        "SendStreamingMessage",
    ] {
        let parsed = parse_rpc(&rpc(method, params)).expect("canonical task selector");
        assert_eq!(parsed.task.as_deref(), Some("draft"));
        let fail = parse_rpc(&rpc(method, r#"{"message":{"task_id":null}}"#))
            .expect_err("a direct noncanonical member is invalid");
        assert_eq!(fail.reason, "INVALID_PARAMS");
        assert_eq!(fail.id.as_ref().and_then(|value| value.as_u64()), Some(7));
    }

    let rest = crate::json::parse(params.as_bytes()).expect("REST params");
    assert_eq!(message_task(&rest, false), Ok(Some("draft")));
    let rest = crate::json::parse(br#"{"message":{"taskId":"draft","task\u005fid":null}}"#)
        .expect("REST params");
    assert!(message_task(&rest, false).is_err());
}

#[test]
fn repeated_submission_containers_agree_on_the_task() {
    let same = br#"{"jsonrpc":"2.0","method":"SendMessage","params":{"message":{"taskId":"draft","taskId":"draft"},"message":{"taskId":"draft"}}}"#;
    let parsed = parse_rpc(same).expect("the canonical selectors agree");
    assert_eq!(parsed.task.as_deref(), Some("draft"));

    for body in [
        br#"{"jsonrpc":"2.0","method":"SendMessage","params":{"message":{},"message":{"task_id":null}}}"#.as_slice(),
        br#"{"jsonrpc":"2.0","method":"SendMessage","params":{"message":{}},"params":{"message":{"task_id":null}}}"#,
        br#"{"jsonrpc":"2.0","method":"SendMessage","params":{"message":{"taskId":"draft"}},"params":{"message":{}}}"#,
    ] {
        let fail = parse_rpc(body).expect_err("all occurrences participate in selector admission");
        assert_eq!(fail.reason, "INVALID_PARAMS");
    }
}

#[test]
fn a_request_repeating_params_is_refused() {
    let repeated = br#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"parts":[{"text":"hidden"}]}},"params":{"message":{"parts":[{"text":"shown"}]}}}"#;
    assert!(
        parse_rpc(repeated).is_err(),
        "a hook reads one params while the agent may read the other"
    );
}

#[test]
fn a_task_is_named_by_id_or_by_a_tasks_resource_name() {
    let by_id = parse_rpc(&rpc("tasks/get", r#"{"id":"abc"}"#)).expect("id");
    assert_eq!(by_id.task.as_deref(), Some("abc"));
    let by_name = parse_rpc(&rpc("GetTask", r#"{"name":"tasks/xyz"}"#)).expect("name");
    assert_eq!(by_name.task.as_deref(), Some("xyz"));
    let nested = parse_rpc(&rpc(
        "GetTaskPushNotificationConfig",
        r#"{"name":"tasks/xyz/pushNotificationConfigs/c1"}"#,
    ))
    .expect("nested");
    assert_eq!(nested.task.as_deref(), Some("xyz"));
}

#[test]
fn a_task_verb_without_a_task_is_invalid_params() {
    let f = parse_rpc(&rpc("tasks/cancel", "{}")).expect_err("no task");
    assert_eq!(f.code, -32602);
    assert_eq!(
        f.id.as_ref().map(|v| crate::json::to_string(v).unwrap()),
        Some("7".into())
    );
}

#[test]
fn an_unknown_method_is_32601_and_echoes_the_id() {
    let f = parse_rpc(&rpc("tasks/launch", "{}")).expect_err("unknown");
    assert_eq!(f.code, -32601);
    assert_eq!(f.http, 404);
    assert_eq!(
        f.id.as_ref().map(|v| crate::json::to_string(v).unwrap()),
        Some("7".into())
    );
}

#[test]
fn malformed_json_is_32700_with_a_null_id() {
    let f = parse_rpc(b"{not json").expect_err("malformed");
    assert_eq!(f.code, -32700);
    assert!(f.id.is_none());
    let body = error_body(Binding::JsonRpc, f.id.as_ref(), &f);
    let v: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(v["jsonrpc"], "2.0");
    assert!(v["id"].is_null());
    assert_eq!(v["error"]["code"], -32700);
}

#[test]
fn a_protocol_error_carries_its_error_info_detail() {
    let f = RpcFail::task_not_found("t9");
    let body = error_body(Binding::JsonRpc, None, &f);
    let v: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(v["error"]["code"], -32001);
    let d = &v["error"]["data"][0];
    assert_eq!(d["@type"], "type.googleapis.com/google.rpc.ErrorInfo");
    assert_eq!(d["reason"], "TASK_NOT_FOUND");
    assert_eq!(d["domain"], "a2a-protocol.org");
    let rest = error_body(Binding::Rest, None, &f);
    let r: serde_json::Value = serde_json::from_slice(&rest).expect("json");
    assert_eq!(r["error"]["code"], 404);
    assert_eq!(r["error"]["status"], "NOT_FOUND");
    assert_eq!(r["error"]["details"][0]["reason"], "TASK_NOT_FOUND");
}

#[test]
fn a_generic_rest_conflict_keeps_its_existing_status_word() {
    let fail = RpcFail::refused(409, "conflict");
    let rest = error_body(Binding::Rest, None, &fail);
    let body: serde_json::Value = serde_json::from_slice(&rest).expect("json");
    assert_eq!(body["error"]["code"], 409);
    assert_eq!(body["error"]["status"], "INTERNAL");
}

#[test]
fn the_http_json_routes_map_to_operations() {
    let cases = [
        ("POST", "/message:send", Op::Send, None),
        ("POST", "/message:stream", Op::Stream, None),
        ("GET", "/tasks", Op::ListTasks, None),
        ("GET", "/tasks/abc", Op::GetTask, Some("abc")),
        ("POST", "/tasks/abc:cancel", Op::CancelTask, Some("abc")),
        ("POST", "/tasks/abc:subscribe", Op::Subscribe, Some("abc")),
        ("GET", "/tasks/abc:subscribe", Op::Subscribe, Some("abc")),
        (
            "POST",
            "/tasks/abc/pushNotificationConfigs",
            Op::PushSet,
            Some("abc"),
        ),
        (
            "GET",
            "/tasks/abc/pushNotificationConfigs",
            Op::PushList,
            Some("abc"),
        ),
        (
            "GET",
            "/tasks/abc/pushNotificationConfigs/c1",
            Op::PushGet,
            Some("abc"),
        ),
        (
            "DELETE",
            "/tasks/abc/pushNotificationConfigs/c1",
            Op::PushDelete,
            Some("abc"),
        ),
        ("GET", "/extendedAgentCard", Op::ExtendedCard, None),
    ];
    for (method, path, op, task) in cases {
        let p = parse_rest(method, path).unwrap_or_else(|_| panic!("{method} {path}"));
        assert_eq!(p.op, op, "{method} {path}");
        assert_eq!(p.task.as_deref(), task, "{method} {path}");
    }
    assert!(parse_rest("GET", "/nothing").is_err());
    assert!(parse_rest("GET", "/message:send").is_err());
}

#[test]
fn a_path_names_its_agent_and_the_rest_after_the_mount() {
    let l = locate("/a2a/agents/foo/.well-known/agent-card.json");
    assert_eq!(l.agent, Some("foo"));
    let l = locate("/a2a/agents/foo");
    assert_eq!((l.agent, l.rest), (Some("foo"), ""));
    let l = locate("/a2a/agents/foo/");
    assert_eq!((l.agent, l.rest), (Some("foo"), "/"));
    let l = locate("/a2a/agents/foo/message:send");
    assert_eq!((l.agent, l.rest), (Some("foo"), "/message:send"));
    // The per-agent endpoint is under the mount only, and an empty name names no agent.
    let l = locate("/agents/foo");
    assert_eq!((l.agent, l.rest), (None, ""));
    let l = locate("/a2a/agents/");
    assert_eq!((l.agent, l.rest), (None, "/agents/"));
    let l = locate("/a2a/tasks/1");
    assert_eq!((l.agent, l.rest), (None, "/tasks/1"));
    let l = locate("/a2a");
    assert_eq!((l.agent, l.rest), (None, ""));
    let l = locate("/.well-known/agent-card.json");
    assert_eq!((l.agent, l.rest), (None, ""));
}

#[test]
fn the_task_a_response_created_is_found_in_every_shape() {
    let shapes: [&[u8]; 5] = [
        br#"{"jsonrpc":"2.0","id":1,"result":{"kind":"task","id":"t-1","status":{"state":"submitted"}}}"#,
        br#"{"jsonrpc":"2.0","id":1,"result":{"task":{"id":"t-2"}}}"#,
        br#"{"id":"t-3","status":{"state":"TASK_STATE_SUBMITTED"}}"#,
        br#"{"task":{"id":"t-4"}}"#,
        b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"task\",\"id\":\"t-5\"}}\n\n",
    ];
    let want = ["t-1", "t-2", "t-3", "t-4", "t-5"];
    for (shape, id) in shapes.iter().zip(want) {
        assert_eq!(task_id_of(shape).as_deref(), Some(id));
    }
    assert_eq!(
        task_id_of(br#"{"jsonrpc":"2.0","id":1,"result":{"kind":"message","messageId":"m"}}"#),
        None
    );
}

#[test]
fn a_rest_refusal_is_aip193_with_no_error_info() {
    for (http, word) in [
        (503, "UNAVAILABLE"),
        (401, "UNAUTHENTICATED"),
        (403, "PERMISSION_DENIED"),
        (404, "NOT_FOUND"),
        (429, "RESOURCE_EXHAUSTED"),
    ] {
        let fail = RpcFail::refused(http, "no upstream is available for this request");
        let body = error_body(Binding::Rest, None, &fail);
        let v: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(v["error"]["code"], http);
        assert_eq!(v["error"]["status"], word);
        assert_eq!(
            v["error"]["message"],
            "no upstream is available for this request"
        );
        assert!(v["error"].get("details").is_none(), "{http}: {v}");
    }
}

// A2A 1.0 section 11.6 defines google.rpc.ErrorInfo reasons only for A2A-specific errors (-32001..-32009).
#[test]
fn only_an_a2a_error_names_an_error_info_on_rest() {
    let fail = |code: i64, reason: &'static str, http: u16| RpcFail {
        code,
        reason,
        message: "x".to_owned(),
        http,
        id: None,
    };
    let not_a2a = [
        (RpcFail::parse_error("x"), "INVALID_ARGUMENT"),
        (
            RpcFail::unread(&crate::json::Unread::TooDeep),
            "INVALID_ARGUMENT",
        ),
        (RpcFail::invalid_request("x"), "INVALID_ARGUMENT"),
        (RpcFail::method_not_found("x"), "NOT_FOUND"),
        (RpcFail::invalid_params("x"), "INVALID_ARGUMENT"),
        (RpcFail::invalid_params_detail("x"), "INVALID_ARGUMENT"),
        (fail(-32603, "INTERNAL", 500), "INTERNAL"),
    ];
    for (f, word) in &not_a2a {
        let v: serde_json::Value =
            serde_json::from_slice(&error_body(Binding::Rest, None, f)).expect("json");
        assert_eq!(v["error"]["code"], f.http, "{}: {v}", f.code);
        assert_eq!(v["error"]["status"], *word, "{}: {v}", f.code);
        assert_eq!(v["error"]["message"], f.message.as_str(), "{}: {v}", f.code);
        assert!(v["error"].get("details").is_none(), "{}: {v}", f.code);
        let rpc: serde_json::Value =
            serde_json::from_slice(&error_body(Binding::JsonRpc, None, f)).expect("json");
        assert_eq!(
            rpc["error"]["data"][0]["reason"], f.reason,
            "{}: {rpc}",
            f.code
        );
    }
    let a2a = [
        RpcFail::task_not_found("t9"),
        RpcFail::task_not_cancelable(),
        RpcFail::push_not_supported("x"),
        RpcFail::unsupported_operation(400, "x"),
        RpcFail::content_type_not_supported("text/plain"),
        fail(-32006, "INVALID_AGENT_RESPONSE", 502),
        RpcFail::extended_card_not_configured("x"),
        fail(-32008, "EXTENSION_SUPPORT_REQUIRED", 400),
        RpcFail::version_not_supported("x"),
    ];
    let words = [
        "NOT_FOUND",
        "FAILED_PRECONDITION",
        "UNIMPLEMENTED",
        "UNIMPLEMENTED",
        "INVALID_ARGUMENT",
        "INTERNAL",
        "FAILED_PRECONDITION",
        "FAILED_PRECONDITION",
        "UNIMPLEMENTED",
    ];
    for (f, word) in a2a.iter().zip(words) {
        let v: serde_json::Value =
            serde_json::from_slice(&error_body(Binding::Rest, None, f)).expect("json");
        assert_eq!(v["error"]["status"], word, "{}: {v}", f.code);
        assert_eq!(v["error"]["code"], f.http);
        let details = v["error"]["details"].as_array().expect("details");
        assert_eq!(details.len(), 1, "{}: {v}", f.code);
        assert_eq!(
            details[0]["@type"],
            "type.googleapis.com/google.rpc.ErrorInfo"
        );
        assert_eq!(details[0]["reason"], f.reason, "{}: {v}", f.code);
        assert_eq!(details[0]["domain"], "a2a-protocol.org");
    }
}

#[test]
fn a_rest_a2a_error_keeps_its_error_info() {
    let body = error_body(Binding::Rest, None, &RpcFail::task_not_found("t9"));
    let v: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(v["error"]["code"], 404);
    assert_eq!(v["error"]["status"], "NOT_FOUND");
    let d = &v["error"]["details"][0];
    assert_eq!(d["@type"], "type.googleapis.com/google.rpc.ErrorInfo");
    assert_eq!(d["reason"], "TASK_NOT_FOUND");
    assert_eq!(d["domain"], "a2a-protocol.org");
}

#[test]
fn no_other_spelling_of_task_id_passes_the_ownership_lookup() {
    for key in [
        "TaskID",
        "taskid",
        "TASKID",
        "task_id",
        "Task_Id",
        "ta\u{17f}kId",
        "tas\u{212a}Id",
    ] {
        let params = format!(r#"{{"message":{{"{key}":"7"}}}}"#);
        let fail = parse_rpc(&rpc("message/send", &params)).expect_err(key);
        assert_eq!(fail.code, -32602, "{key}");
    }
    for key in ["taskIds", "task", "id", "referenceTaskIds"] {
        let params = format!(r#"{{"message":{{"{key}":"7"}}}}"#);
        let parsed = parse_rpc(&rpc("message/send", &params)).expect(key);
        assert_eq!(parsed.task, None, "{key}");
    }
}

#[test]
fn an_empty_task_id_is_a_new_submission() {
    for method in ["message/send", "SendMessage"] {
        let parsed = parse_rpc(&rpc(method, r#"{"message":{"taskId":""}}"#)).expect(method);
        assert_eq!(parsed.task, None, "{method}");
    }
}
