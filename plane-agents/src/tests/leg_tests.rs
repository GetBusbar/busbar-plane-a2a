// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The client legs' pure maps (docs/a2a.md "Reaching an agent over the binding its card declares"): which leg a
//! card declares, which one a call goes out on, every relayed call spelled on every leg byte for byte as the XD-5
//! cases' far ends take it (`vendor_spec/xdialect/cases`, whose request units these lengths are), and the agents'
//! answers read back into each relay form.

use super::*;

const JSONRPC_V03: Leg = Leg::new(Binding::JsonRpc, false);
const JSONRPC_V10: Leg = Leg::new(Binding::JsonRpc, true);
const REST_V03: Leg = Leg::new(Binding::Rest, false);
const REST_V10: Leg = Leg::new(Binding::Rest, true);
const GRPC_V10: Leg = Leg::new(Binding::Grpc, true);

const SEND_V03_RPC: &str = r#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"kind":"message","messageId":"m-1","contextId":"ctx-1","role":"user","parts":[{"kind":"text","text":"hello"}]},"configuration":{"blocking":false}}}"#;
const SEND_V10_RPC: &str = r#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"m-1","contextId":"ctx-1","role":"ROLE_USER","parts":[{"text":"hello"}]},"configuration":{"returnImmediately":true}}}"#;
const SEND_V03_REST: &str = r#"{"message":{"kind":"message","messageId":"m-1","contextId":"ctx-1","role":"user","parts":[{"kind":"text","text":"hello"}]},"configuration":{"blocking":false}}"#;
const SEND_V10_REST: &str = r#"{"message":{"messageId":"m-1","contextId":"ctx-1","role":"ROLE_USER","parts":[{"text":"hello"}]},"configuration":{"returnImmediately":true}}"#;

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).expect("text")
}

#[test]
fn a_1_0_card_declares_its_supported_interfaces_in_order() {
    let card = br#"{"supportedInterfaces":[{"url":"g","protocolBinding":"GRPC","protocolVersion":"1.0"},{"url":"r","protocolBinding":"HTTP+JSON","protocolVersion":"0.3"},{"url":"j","protocolBinding":"jsonrpc"}]}"#;
    let word = declared(card);
    assert_eq!(
        legs(word).collect::<Vec<_>>(),
        [GRPC_V10, REST_V03, JSONRPC_V10]
    );
}

#[test]
fn a_0_3_card_declares_its_preferred_transport_then_its_additional_interfaces() {
    let card = br#"{"protocolVersion":"0.3.0","url":"u","preferredTransport":"HTTP+JSON","additionalInterfaces":[{"url":"u","transport":"JSONRPC"},{"url":"g","transport":"GRPC"}]}"#;
    // A2A 0.3.0's own gRPC binding (package a2a.v1) is declared but not kept: busbar has no client for it.
    assert_eq!(
        legs(declared(card)).collect::<Vec<_>>(),
        [REST_V03, JSONRPC_V03]
    );
    // No preferredTransport is JSON-RPC (A2A 0.3.0 section 5.6).
    let card = br#"{"protocolVersion":"0.3.0","url":"u"}"#;
    assert_eq!(legs(declared(card)).collect::<Vec<_>>(), [JSONRPC_V03]);
}

#[test]
fn the_caller_s_own_leg_then_the_relay_form_then_the_card_s_first() {
    let card = br#"{"supportedInterfaces":[{"url":"g","protocolBinding":"GRPC","protocolVersion":"1.0"},{"url":"j","protocolBinding":"JSONRPC","protocolVersion":"1.0"}]}"#;
    let word = declared(card);
    assert_eq!(reach(word, GRPC_V10, JSONRPC_V10), Reach::Over(GRPC_V10));
    assert_eq!(
        reach(word, JSONRPC_V10, JSONRPC_V10),
        Reach::Over(JSONRPC_V10)
    );
    assert_eq!(reach(word, REST_V03, REST_V03), Reach::Over(GRPC_V10));
    // A card that declares no interface: the call goes out as it came. One whose interfaces busbar speaks none of:
    // nothing is dialled.
    assert_eq!(
        reach(declared(br#"{"name":"x"}"#), REST_V03, REST_V03),
        Reach::Undeclared
    );
    assert_eq!(reach(0, REST_V03, REST_V03), Reach::Undeclared);
    let none = declared(
        br#"{"supportedInterfaces":[{"url":"s","protocolBinding":"SLIMRPC","protocolVersion":"1.0"}]}"#,
    );
    assert_eq!(reach(none, REST_V03, REST_V03), Reach::Unreachable);
}

#[test]
fn a_send_is_spelled_on_every_leg_as_the_case_far_ends_take_it() {
    for (relay, body, tail) in [
        (JSONRPC_V03, SEND_V03_RPC, ""),
        (JSONRPC_V10, SEND_V10_RPC, ""),
        (REST_V03, SEND_V03_REST, "/v1/message:send"),
        (REST_V10, SEND_V10_REST, "/message:send"),
    ] {
        let rpc_id = (relay.binding == Binding::JsonRpc).then_some("1");
        let on =
            |to: Leg| request(Op::Send, relay, to, body.as_bytes(), tail, rpc_id).expect("spelled");
        let sent = on(JSONRPC_V03);
        assert_eq!((sent.method, sent.path.as_str()), ("POST", ""));
        assert_eq!(text(&sent.body), SEND_V03_RPC);
        assert_eq!(sent.body.len(), 216);
        let sent = on(JSONRPC_V10);
        assert_eq!(text(&sent.body), SEND_V10_RPC);
        assert_eq!(sent.body.len(), 197);
        let sent = on(REST_V03);
        assert_eq!(
            (sent.method, sent.path.as_str()),
            ("POST", "/v1/message:send")
        );
        assert_eq!(text(&sent.body), SEND_V03_REST);
        assert_eq!(sent.body.len(), 158);
        let sent = on(REST_V10);
        assert_eq!((sent.method, sent.path.as_str()), ("POST", "/message:send"));
        assert_eq!(text(&sent.body), SEND_V10_REST);
        assert_eq!(sent.body.len(), 140);
        let sent = on(GRPC_V10);
        assert_eq!(sent.path, "/lf.a2a.v1.A2AService/SendMessage");
        assert_eq!(sent.content_type, Some("application/grpc"));
        // The XD-5 case's own message: SendMessageRequest{message{m-1, ctx-1, ROLE_USER, [text hello]}}, framed.
        let mut message = vec![0x12, 0x17, 0x0a, 3];
        message.extend_from_slice(b"m-1");
        message.extend_from_slice(&[0x12, 5]);
        message.extend_from_slice(b"ctx-1");
        message.extend_from_slice(&[0x20, 1, 0x2a, 7, 0x0a, 5]);
        message.extend_from_slice(b"hello");
        message.extend_from_slice(&[0x1a, 2, 0x20, 1]); // Explicit non-blocking configuration.
        assert_eq!(sent.body, grpc::frame(&message));
    }
}

#[test]
fn a_task_verb_names_its_task_by_path_on_http_json_and_by_params_elsewhere() {
    let get = |to: Leg| {
        request(
            Op::GetTask,
            JSONRPC_V10,
            to,
            br#"{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"far-task-1"}}"#,
            "",
            Some("1"),
        )
        .expect("spelled")
    };
    assert_eq!(
        text(&get(JSONRPC_V03).body),
        r#"{"jsonrpc":"2.0","id":1,"method":"tasks/get","params":{"id":"far-task-1"}}"#
    );
    assert_eq!(get(JSONRPC_V03).body.len(), 74);
    assert_eq!(get(JSONRPC_V10).body.len(), 72);
    let rest = get(REST_V03);
    assert_eq!(
        (rest.method, rest.path.as_str()),
        ("GET", "/v1/tasks/far-task-1")
    );
    assert!(rest.body.is_empty() && rest.content_type.is_none());
    let rest = get(REST_V10);
    assert_eq!(
        (rest.method, rest.path.as_str()),
        ("GET", "/tasks/far-task-1")
    );

    let cancel = |to: Leg| {
        request(
            Op::CancelTask,
            REST_V10,
            to,
            b"",
            "/tasks/far-task-1:cancel",
            None,
        )
        .expect("spelled")
    };
    assert_eq!(
        text(&cancel(JSONRPC_V03).body),
        r#"{"jsonrpc":"2.0","id":1,"method":"tasks/cancel","params":{"id":"far-task-1"}}"#
    );
    assert_eq!(cancel(JSONRPC_V03).body.len(), 77);
    assert_eq!(cancel(JSONRPC_V10).body.len(), 75);
    let rest = cancel(REST_V03);
    assert_eq!(
        (rest.method, rest.path.as_str()),
        ("POST", "/v1/tasks/far-task-1:cancel")
    );
    assert!(rest.body.is_empty());
    let grpc = cancel(GRPC_V10);
    assert_eq!(grpc.path, "/lf.a2a.v1.A2AService/CancelTask");
    let mut message = vec![0x12, 10];
    message.extend_from_slice(b"far-task-1");
    assert_eq!(grpc.body, grpc::frame(&message));

    let subscribe = request(
        Op::Subscribe,
        JSONRPC_V03,
        REST_V10,
        br#"{"jsonrpc":"2.0","id":3,"method":"tasks/resubscribe","params":{"id":"far task"}}"#,
        "",
        Some("3"),
    )
    .expect("spelled");
    assert_eq!(
        (subscribe.method, subscribe.path.as_str()),
        ("POST", "/tasks/far%20task:subscribe")
    );
}

#[test]
fn a_send_s_configuration_maps_blocking_to_return_immediately() {
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"kind":"message","messageId":"m","role":"agent","parts":[{"kind":"file","file":{"uri":"https://f/x","mimeType":"text/plain","name":"x"}},{"kind":"data","data":{"a":1}}]},"configuration":{"blocking":true,"historyLength":2}}}"#;
    let sent = request(Op::Send, JSONRPC_V03, REST_V10, body, "", Some("1")).expect("spelled");
    assert_eq!(
        text(&sent.body),
        r#"{"message":{"messageId":"m","role":"ROLE_AGENT","parts":[{"url":"https://f/x","filename":"x","mediaType":"text/plain"},{"data":{"a":1}}]},"configuration":{"returnImmediately":false,"historyLength":2}}"#
    );
    let back = request(
        Op::Send,
        REST_V10,
        JSONRPC_V03,
        &sent.body,
        "/message:send",
        None,
    )
    .expect("spelled back");
    assert_eq!(
        text(&back.body),
        r#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"kind":"message","messageId":"m","role":"agent","parts":[{"kind":"file","file":{"uri":"https://f/x","mimeType":"text/plain","name":"x"}},{"kind":"data","data":{"a":1}}]},"configuration":{"blocking":true,"historyLength":2}}}"#
    );
}

fn whole(op: Op, from: Leg, to: Leg, status: u16, body: &[u8]) -> (u16, serde_json::Value) {
    let mut answer = Answer::new(op, from, to, Some("7"));
    assert!(!answer.head(status, Some("application/json"), &[]));
    let mut events = Vec::new();
    answer.body(body, &mut events);
    assert!(events.is_empty());
    match answer.end() {
        End::Whole { status, body, .. } => (
            status,
            serde_json::from_slice(&body).expect("the relayed answer is JSON"),
        ),
        End::Events(_) | End::GrpcFailure(_) => panic!("a whole JSON answer"),
    }
}

#[test]
fn an_answer_is_read_back_into_every_relay_form() {
    let v10 = br#"{"jsonrpc":"2.0","id":1,"result":{"task":{"id":"far-task-1","contextId":"ctx-1","status":{"state":"TASK_STATE_COMPLETED"},"artifacts":[{"artifactId":"a-1","parts":[{"text":"hi back"}]}]}}}"#;
    let (status, answered) = whole(Op::Send, JSONRPC_V10, JSONRPC_V03, 200, v10);
    assert_eq!(status, 200);
    assert_eq!(
        answered,
        serde_json::json!({"jsonrpc": "2.0", "id": 7, "result": {"kind": "task", "id": "far-task-1", "contextId": "ctx-1", "status": {"state": "completed"}, "artifacts": [{"artifactId": "a-1", "parts": [{"kind": "text", "text": "hi back"}]}]}})
    );
    let v03 = br#"{"kind":"task","id":"far-task-1","contextId":"ctx-1","status":{"state":"completed"},"artifacts":[{"artifactId":"a-1","parts":[{"kind":"text","text":"hi back"}]}]}"#;
    let (_, answered) = whole(Op::Send, REST_V03, REST_V10, 200, v03);
    assert_eq!(
        answered,
        serde_json::json!({"task": {"id": "far-task-1", "contextId": "ctx-1", "status": {"state": "TASK_STATE_COMPLETED"}, "artifacts": [{"artifactId": "a-1", "parts": [{"text": "hi back"}]}]}})
    );
    // A GetTask answer is the task itself in both versions.
    let (_, answered) = whole(Op::GetTask, REST_V03, JSONRPC_V10, 200, v03);
    assert_eq!(
        answered["result"]["status"]["state"],
        "TASK_STATE_COMPLETED"
    );
    assert!(answered["result"].get("kind").is_none());
}

#[test]
fn an_agent_s_error_is_the_caller_s_a2a_error() {
    let rest = br#"{"error":{"code":409,"status":"FAILED_PRECONDITION","message":"done already","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"TASK_NOT_CANCELABLE","domain":"a2a-protocol.org"}]}}"#;
    let (status, answered) = whole(Op::CancelTask, REST_V10, JSONRPC_V03, 409, rest);
    assert_eq!(status, 409);
    assert_eq!(answered["id"], 7);
    assert_eq!(answered["error"]["code"], -32002);
    assert_eq!(answered["error"]["message"], "done already");
    let rpc = br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"no such task"}}"#;
    let (status, answered) = whole(Op::GetTask, JSONRPC_V03, REST_V10, 200, rpc);
    assert_eq!(status, 404);
    assert_eq!(answered["error"]["code"], 404);
    assert_eq!(answered["error"]["details"][0]["reason"], "TASK_NOT_FOUND");
}

#[test]
fn a_grpc_agent_s_status_is_the_caller_s_a2a_error() {
    let mut answer = Answer::new(Op::GetTask, GRPC_V10, JSONRPC_V10, Some("7"));
    let mut head = busbar_plugin_abi::records::Reply::new();
    busbar_plugin_abi::records::Writer::put_pair(&mut head, generic::PAIR, "grpc-status", b"5")
        .expect("status");
    busbar_plugin_abi::records::Writer::put_pair(
        &mut head,
        generic::PAIR,
        "grpc-message",
        b"no%20such%20task",
    )
    .expect("message");
    assert!(!answer.head(200, Some("application/grpc"), head.as_bytes()));
    let End::Whole { status, body, .. } = answer.end() else {
        panic!("a whole answer");
    };
    assert_eq!(status, 404);
    let answered: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
    assert_eq!(answered["error"]["code"], -32001);
    assert_eq!(answered["error"]["message"], "no such task");
}

#[test]
fn a_stream_is_read_back_event_by_event() {
    let mut answer = Answer::new(Op::Stream, REST_V03, JSONRPC_V10, Some("7"));
    assert!(answer.head(200, Some("text/event-stream; charset=utf-8"), &[]));
    let mut events = Vec::new();
    answer.body(
        b"data: {\"kind\":\"status-update\",\"taskId\":\"t\",\"contextId\":\"c\",\"status\":{\"state\":\"input-required\"},\"final\":true}\r\n\r\ndata: {\"kind\":\"artifact-upd",
        &mut events,
    );
    assert_eq!(events.len(), 1);
    assert_eq!(
        text(&events[0]),
        "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"statusUpdate\":{\"taskId\":\"t\",\"contextId\":\"c\",\"status\":{\"state\":\"TASK_STATE_INPUT_REQUIRED\"}}}}\n\n"
    );
    events.clear();
    answer.body(
        b"ate\",\"taskId\":\"t\",\"artifact\":{\"artifactId\":\"a\",\"parts\":[{\"kind\":\"text\",\"text\":\"x\"}]},\"lastChunk\":true}\n\n",
        &mut events,
    );
    assert_eq!(
        text(&events[0]),
        "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"artifactUpdate\":{\"taskId\":\"t\",\"artifact\":{\"artifactId\":\"a\",\"parts\":[{\"text\":\"x\"}]},\"lastChunk\":true}}}\n\n"
    );
    let End::Events(rest) = answer.end() else {
        panic!("a stream");
    };
    assert!(rest.is_empty());

    // A 1.0 stream to a 0.3 caller states `final` where the agent did not.
    let mut answer = Answer::new(Op::Subscribe, JSONRPC_V10, REST_V03, None);
    assert!(answer.head(200, Some("text/event-stream"), &[]));
    let mut events = Vec::new();
    answer.body(
        b"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"statusUpdate\":{\"taskId\":\"t\",\"contextId\":\"c\",\"status\":{\"state\":\"TASK_STATE_COMPLETED\"}}}}\n\n",
        &mut events,
    );
    assert_eq!(
        text(&events[0]),
        "data: {\"statusUpdate\":{\"kind\":\"status-update\",\"taskId\":\"t\",\"contextId\":\"c\",\"status\":{\"state\":\"completed\"},\"final\":true}}\n\n"
    );
}

#[test]
fn a_grpc_stream_is_read_back_message_by_message_and_its_status_last() {
    // StreamResponse { status_update (3): TaskStatusUpdateEvent { task_id "t", context_id "c", status { WORKING } } }.
    let mut update = vec![0x0a, 1, b't', 0x12, 1, b'c', 0x1a, 2, 0x08, 2];
    let mut message = vec![0x1a, u8::try_from(update.len()).expect("short")];
    message.append(&mut update);
    let framed = grpc::frame(&message);
    let mut answer = Answer::new(Op::Subscribe, GRPC_V10, JSONRPC_V03, Some("7"));
    assert!(answer.head(200, Some("application/grpc"), &[]));
    let mut events = Vec::new();
    answer.body(&framed[..4], &mut events);
    assert!(events.is_empty(), "half a message is held");
    answer.body(&framed[4..], &mut events);
    assert_eq!(
        text(&events[0]),
        "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"kind\":\"status-update\",\"taskId\":\"t\",\"contextId\":\"c\",\"status\":{\"state\":\"working\"},\"final\":false}}\n\n"
    );
    let mut trailers = busbar_plugin_abi::records::Reply::new();
    busbar_plugin_abi::records::Writer::put_pair(
        &mut trailers,
        generic::PAIR,
        "grpc-status",
        b"14",
    )
    .expect("status");
    answer.trailers(trailers.as_bytes());
    let End::GrpcFailure(last) = answer.end() else {
        panic!("classified terminal failure for session bookkeeping");
    };
    assert_eq!(last.reason, "UNAVAILABLE");
    assert_eq!(last.http, 503);
}

#[test]
fn busbar_s_callback_registration_is_spelled_on_the_agent_s_leg() {
    let rest = mirror(REST_V03, "far-1", "https://busbar.example/a2a/push", "tok").expect("mirror");
    assert_eq!(rest.path, "/v1/tasks/far-1/pushNotificationConfigs");
    let body: serde_json::Value = serde_json::from_slice(&rest.body).expect("JSON");
    assert_eq!(
        body["pushNotificationConfig"]["url"],
        "https://busbar.example/a2a/push"
    );
    let rpc = mirror(
        JSONRPC_V10,
        "far-1",
        "https://busbar.example/a2a/push",
        "tok",
    )
    .expect("mirror");
    let body: serde_json::Value = serde_json::from_slice(&rpc.body).expect("JSON");
    assert_eq!(body["method"], "CreateTaskPushNotificationConfig");
    let grpc = mirror(GRPC_V10, "far-1", "https://busbar.example/a2a/push", "tok").expect("mirror");
    assert_eq!(
        grpc.path,
        "/lf.a2a.v1.A2AService/CreateTaskPushNotificationConfig"
    );
    assert_eq!(grpc.body[0], 0, "one uncompressed message");
}

#[test]
fn translated_task_answers_reject_missing_or_wrong_payloads() {
    for op in [Op::Send, Op::GetTask, Op::CancelTask] {
        for from in [REST_V03, REST_V10, JSONRPC_V03, JSONRPC_V10] {
            for payload in [
                "null",
                "42",
                "[]",
                "{}",
                r#"{"task":null}"#,
                r#"{"task":{}}"#,
            ] {
                let body = if from.binding == Binding::JsonRpc {
                    format!(r#"{{"jsonrpc":"2.0","id":1,"result":{payload}}}"#)
                } else {
                    payload.to_owned()
                };
                let (status, answer) = whole(op, from, JSONRPC_V10, 200, body.as_bytes());
                assert_eq!(status, 502, "{op:?} {from:?}: {body}");
                assert!(answer.get("error").is_some());
            }
        }
    }
    // A 1.0 send requires its oneof wrapper, while task reads return bare tasks.
    let bare = br#"{"id":"t","status":{"state":"TASK_STATE_COMPLETED"}}"#;
    assert_eq!(whole(Op::Send, REST_V10, JSONRPC_V03, 200, bare).0, 502);
    assert_eq!(whole(Op::GetTask, REST_V10, JSONRPC_V03, 200, bare).0, 200);
    let ambiguous =
        br#"{"task":{"id":"t","status":{"state":"TASK_STATE_COMPLETED"}},"message":{}}"#;
    assert_eq!(
        whole(Op::Send, REST_V10, JSONRPC_V03, 200, ambiguous).0,
        502
    );
}

#[test]
fn empty_non_task_returns_do_not_require_task_fields() {
    for op in [Op::PushDelete, Op::PushSet, Op::PushGet, Op::PushList] {
        for payload in ["null", "{}", "[]"] {
            assert_eq!(
                whole(op, REST_V10, JSONRPC_V10, 200, payload.as_bytes()).0,
                200
            );
        }
    }
}

#[test]
fn translated_grpc_answers_require_final_status_even_after_complete_messages() {
    let task = grpc::answer(
        Op::GetTask,
        br#"{"jsonrpc":"2.0","id":1,"result":{"id":"t","status":{"state":"TASK_STATE_COMPLETED"}}}"#,
    ).expect("valid task");
    for status in [None, Some("0"), Some("5")] {
        let mut answer = Answer::new(Op::GetTask, GRPC_V10, JSONRPC_V10, Some("7"));
        answer.head(200, Some("application/grpc"), &[]);
        answer.body(&grpc::frame(&task), &mut Vec::new());
        let mut trailers = busbar_plugin_abi::records::Reply::new();
        if let Some(status) = status {
            busbar_plugin_abi::records::Writer::put_pair(
                &mut trailers,
                generic::PAIR,
                "grpc-status",
                status.as_bytes(),
            )
            .expect("status");
        }
        answer.trailers(trailers.as_bytes());
        let End::Whole {
            status: http, body, ..
        } = answer.end()
        else {
            panic!("whole");
        };
        assert_eq!(
            http,
            match status {
                None => 502,
                Some("0") => 200,
                _ => 404,
            }
        );
        let body: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
        assert_eq!(body.get("result").is_some(), status == Some("0"));
    }
    let mut answer = Answer::new(Op::Subscribe, GRPC_V10, REST_V10, None);
    assert!(answer.head(200, Some("application/grpc"), &[]));
    let End::GrpcFailure(fail) = answer.end() else {
        panic!("terminal failure for session bookkeeping");
    };
    assert!(fail.message.contains("omitted grpc-status"));
}

#[test]
fn missing_grpc_status_does_not_mask_http_transport_refusals() {
    let mut answer = Answer::new(Op::GetTask, GRPC_V10, JSONRPC_V10, Some("7"));
    answer.head(503, Some("text/plain"), &[]);
    let End::Whole { status, body, .. } = answer.end() else {
        panic!("whole");
    };
    assert_eq!(status, 503);
    assert!(!text(&body).contains("omitted grpc-status"));
}

#[test]
fn legacy_rest_accepts_proto_wrappers_and_bare_legacy_payloads() {
    for state in [r#""working""#, r#""TASK_STATE_WORKING""#, "2", "null"] {
        let task = format!(r#"{{"id":"t","status":{{"state":{state}}}}}"#);
        let wrapped = format!(r#"{{"task":{task}}}"#);
        assert_eq!(
            whole(Op::Send, REST_V03, JSONRPC_V10, 200, wrapped.as_bytes()).0,
            200
        );
        for op in [Op::GetTask, Op::CancelTask] {
            // Task reads return a bare Task in both pinned REST protos.
            for from in [REST_V03, REST_V10] {
                assert_eq!(whole(op, from, JSONRPC_V10, 200, task.as_bytes()).0, 200);
                assert_eq!(whole(op, from, JSONRPC_V10, 200, wrapped.as_bytes()).0, 502);
            }
        }
    }
    for task in [
        r#"{"id":"t","status":{}}"#,
        r#"{"kind":"task","id":"t","status":{"state":"unknown"}}"#,
    ] {
        let wrapped = format!(r#"{{"task":{task}}}"#);
        assert_eq!(
            whole(Op::Send, REST_V03, JSONRPC_V10, 200, wrapped.as_bytes()).0,
            200
        );
    }
    let bare = r#"{"kind":"status-update","taskId":"t","status":{"state":"working"}}"#;
    let wrapped = format!(r#"{{"statusUpdate":{bare}}}"#);
    for op in [Op::Stream, Op::Subscribe] {
        for payload in [bare, wrapped.as_str()] {
            let mut answer = Answer::new(op, REST_V03, JSONRPC_V10, Some("7"));
            assert!(answer.head(200, Some("text/event-stream"), &[]));
            let mut events = Vec::new();
            answer.body(format!("data: {payload}\n\n").as_bytes(), &mut events);
            assert_eq!(events.len(), 1);
            let data = sse_data(&events[0]).expect("data");
            let body: serde_json::Value = serde_json::from_slice(&data).expect("JSON");
            assert_eq!(body["result"]["statusUpdate"]["taskId"], "t");
        }
    }
    let message = br#"{"message":{"messageId":"m","role":"agent","parts":[]}}"#;
    assert_eq!(whole(Op::Send, REST_V03, JSONRPC_V10, 200, message).0, 200);
}

#[test]
fn translated_tasks_keep_previously_accepted_missing_status_defaults() {
    for from in [REST_V03, REST_V10, JSONRPC_V03, JSONRPC_V10] {
        for op in [Op::Send, Op::GetTask, Op::CancelTask] {
            let bare = if !from.v1 {
                r#"{"kind":"task","id":"t"}"#
            } else {
                r#"{"id":"t"}"#
            };
            let wrapped = format!(r#"{{"task":{bare}}}"#);
            let payload = if op == Op::Send && (from.v1 || from.binding == Binding::Rest) {
                wrapped.as_str()
            } else {
                bare
            };
            let rpc = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{payload}}}"#);
            let body = if from.binding == Binding::JsonRpc {
                rpc.as_str()
            } else {
                payload
            };
            let (status, value) = whole(op, from, JSONRPC_V10, 200, body.as_bytes());
            assert_eq!(status, 200, "{op:?} {from:?}: {body}");
            assert_eq!(
                value["result"][if op == Op::Send { "task" } else { "id" }],
                if op == Op::Send {
                    serde_json::json!({"id":"t"})
                } else {
                    serde_json::json!("t")
                }
            );
        }
    }
}

#[test]
fn translated_stream_limit_is_per_event_across_host_pieces() {
    let mut event = b"data: {\"task\":{\"id\":\"t\"}}".to_vec();
    event.resize(HELD_MAX - 2, b' ');
    event.extend_from_slice(b"\n\n");
    let tail = b"data: {\"task\":{\"id\":\"next\"}}\n\n";
    let mut answer = Answer::new(Op::Subscribe, REST_V10, JSONRPC_V10, Some("7"));
    assert!(answer.head(200, Some("text/event-stream"), &[]));
    let mut events = Vec::new();
    answer.body(&event[..event.len() - 1], &mut events);
    assert!(events.is_empty());
    let mut rest = vec![*event.last().unwrap()];
    rest.extend_from_slice(tail);
    answer.body(&rest, &mut events);
    assert_eq!(events.len(), 2);
    for (event, id) in events.iter().zip(["t", "next"]) {
        let data = sse_data(event).expect("data");
        let value: serde_json::Value = serde_json::from_slice(&data).expect("JSON");
        assert_eq!(value["result"]["task"]["id"], id);
    }
    assert!(answer.held.is_empty());
}

#[test]
fn grpc_payload_limit_excludes_the_five_framing_bytes() {
    let mut message = vec![0x0a, 3, 0x0a, 1, b't'];
    // Unknown length-delimited field 99: protobuf preserves compatibility by skipping it.
    message.extend_from_slice(&[0x9a, 0x06]);
    let padding = HELD_MAX - message.len() - 4;
    let mut n = padding;
    while n >= 128 {
        message.push((n as u8 & 127) | 128);
        n >>= 7;
    }
    message.push(n as u8);
    message.resize(HELD_MAX, 0);
    let mut answer = Answer::new(Op::Subscribe, GRPC_V10, JSONRPC_V10, Some("7"));
    assert!(answer.head(200, Some("application/grpc"), &[]));
    let mut events = Vec::new();
    answer.body(&grpc::frame(&message), &mut events);
    assert_eq!(events.len(), 1);
    let data = sse_data(&events[0]).expect("data");
    let value: serde_json::Value = serde_json::from_slice(&data).expect("JSON");
    assert_eq!(value["result"]["task"]["id"], "t");
}

#[test]
fn translated_legacy_rest_responses_use_the_rest_payload_envelope() {
    // 0.3 REST §§7.1/7.2 wrap payloads; 0.3 JSON-RPC keeps the bare tagged result.
    let task = br#"{"jsonrpc":"2.0","id":1,"result":{"kind":"task","id":"t","status":{"state":"completed"}}}"#;
    let message = br#"{"jsonrpc":"2.0","id":1,"result":{"kind":"message","messageId":"m","role":"agent","parts":[{"kind":"text","text":"hello"}]}}"#;
    for (body, member) in [(task.as_slice(), "task"), (message.as_slice(), "message")] {
        let (_, rest) = whole(Op::Send, JSONRPC_V03, REST_V03, 200, body);
        let (_, rpc) = whole(Op::Send, JSONRPC_V03, JSONRPC_V03, 200, body);
        assert_eq!(rest[member], rpc["result"]);
        assert_eq!(rest.as_object().expect("REST envelope").len(), 1);
        let (_, modern) = whole(Op::Send, JSONRPC_V03, REST_V10, 200, body);
        assert!(modern[member].is_object());
        assert!(modern[member].get("kind").is_none());
    }
    for op in [Op::GetTask, Op::CancelTask] {
        let (_, rest) = whole(op, JSONRPC_V03, REST_V03, 200, task);
        assert_eq!(rest["id"], "t");
        assert!(rest.get("task").is_none());
    }
    for (tag, member, payload) in [
        (
            "task",
            "task",
            serde_json::json!({"id":"t","status":{"state":"working"}}),
        ),
        (
            "message",
            "message",
            serde_json::json!({"messageId":"m","role":"agent","parts":[]}),
        ),
        (
            "status-update",
            "statusUpdate",
            serde_json::json!({"taskId":"t","status":{"state":"completed"},"final":true}),
        ),
        (
            "artifact-update",
            "artifactUpdate",
            serde_json::json!({"taskId":"t","artifact":{"artifactId":"a","parts":[]}}),
        ),
    ] {
        let mut payload = payload;
        payload["kind"] = tag.into();
        let event = format!(
            "data: {}\n\n",
            serde_json::json!({"jsonrpc":"2.0","id":1,"result":payload})
        );
        for op in [Op::Stream, Op::Subscribe] {
            let mut answer = Answer::new(op, JSONRPC_V03, REST_V03, Some("7"));
            assert!(answer.head(200, Some("text/event-stream"), &[]));
            let mut events = Vec::new();
            answer.body(event.as_bytes(), &mut events);
            assert_eq!(events.len(), 1);
            let data = text(&events[0])
                .strip_prefix("data: ")
                .expect("SSE data")
                .trim();
            let shown: serde_json::Value = serde_json::from_str(data).expect("event JSON");
            assert_eq!(shown[member], payload);
            assert_eq!(shown.as_object().expect("REST event envelope").len(), 1);
        }
    }
}

#[test]
fn translated_sse_discards_unterminated_eof_payload() {
    let mut answer = Answer::new(Op::Stream, REST_V03, JSONRPC_V10, Some("7"));
    assert!(answer.head(200, Some("text/event-stream"), &[]));
    let mut events = Vec::new();
    answer.body(
        b"data: {\"kind\":\"task\",\"id\":\"t\",\"status\":{\"state\":\"completed\"}}\n",
        &mut events,
    );
    assert!(events.is_empty());
    let End::Events(events) = answer.end() else {
        panic!("stream");
    };
    assert!(events.is_empty());
}

#[test]
fn grpc_error_info_refines_only_consistent_a2a_statuses() {
    use base64::prelude::{Engine as _, BASE64_STANDARD, BASE64_STANDARD_NO_PAD};
    use busbar_plugin_abi::records::{Reply, Writer};
    fn field(tag: u8, bytes: &[u8]) -> Vec<u8> {
        let mut out = vec![tag << 3 | 2];
        let mut len = bytes.len();
        while len >= 128 {
            out.push((len as u8 & 127) | 128);
            len >>= 7;
        }
        out.push(len as u8);
        out.extend_from_slice(bytes);
        out
    }
    let encoded = |status: u8, ty: &str, domain: &str, reason: &str| {
        let mut info = field(1, reason.as_bytes());
        info.extend(field(2, domain.as_bytes()));
        let mut any = field(1, ty.as_bytes());
        any.extend(field(2, &info));
        let mut rich = vec![8, status];
        rich.extend(field(3, &any));
        rich
    };
    let ty = proto::ERROR_INFO_TYPE;
    let domain = proto::ERROR_INFO_DOMAIN;
    for (status, reason, expected, fallback) in [
        (3, "CONTENT_TYPE_NOT_SUPPORTED", -32005, -32602),
        (9, "EXTENDED_AGENT_CARD_NOT_CONFIGURED", -32007, -32002),
        (9, "EXTENSION_SUPPORT_REQUIRED", -32008, -32002),
        (12, "VERSION_NOT_SUPPORTED", -32009, -32004),
        (13, "INVALID_AGENT_RESPONSE", -32006, -32603),
    ] {
        let rich = encoded(status, ty, domain, reason);
        let cases = [
            (rich.clone(), expected, false),
            (BASE64_STANDARD.encode(&rich).into_bytes(), expected, false),
            (
                BASE64_STANDARD_NO_PAD.encode(&rich).into_bytes(),
                expected,
                false,
            ),
            (
                encoded(status, "other.Type", domain, reason),
                fallback,
                false,
            ),
            (encoded(status, ty, "other.domain", reason), fallback, false),
            (
                encoded(status, ty, domain, "UNKNOWN_REASON"),
                fallback,
                false,
            ),
            (encoded(status + 1, ty, domain, reason), fallback, false),
            (
                encoded(status, ty, domain, "TASK_NOT_FOUND"),
                fallback,
                false,
            ),
            (b"invalid!".to_vec(), fallback, false),
            (rich.clone(), fallback, true),
        ];
        for (details, expected, duplicate) in cases {
            for in_head in [true, false] {
                let mut trailers = Reply::new();
                trailers
                    .put_pair(generic::PAIR, "grpc-status", status.to_string().as_bytes())
                    .unwrap();
                trailers
                    .put_pair(generic::PAIR, "grpc-message", b"agent%20refusal")
                    .unwrap();
                trailers
                    .put_pair(generic::PAIR, "grpc-status-details-bin", &details)
                    .unwrap();
                if duplicate {
                    trailers
                        .put_pair(generic::PAIR, "grpc-status-details-bin", &details)
                        .unwrap();
                }
                let mut answer = Answer::new(Op::Send, GRPC_V10, JSONRPC_V10, Some("7"));
                if in_head {
                    answer.head(200, Some("application/grpc"), trailers.as_bytes());
                } else {
                    answer.head(200, Some("application/grpc"), &[]);
                    answer.trailers(trailers.as_bytes());
                }
                let End::Whole { body, .. } = answer.end() else {
                    panic!("whole")
                };
                let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(body["error"]["code"], expected, "{reason}, head={in_head}");
                assert_eq!(body["error"]["message"], "agent refusal");
            }
        }
    }
}

#[test]
fn exact_limit_bare_cr_frame_drains_before_the_next_event() {
    let mut event = b"data: {\"task\":{\"id\":\"t\"}}".to_vec();
    event.resize(HELD_MAX - 2, b' ');
    event.extend_from_slice(b"\r\r");
    let mut answer = Answer::new(Op::Subscribe, REST_V10, JSONRPC_V10, Some("7"));
    assert!(answer.head(200, Some("text/event-stream"), &[]));
    let mut events = Vec::new();
    answer.body(&event, &mut events);
    assert!(events.is_empty(), "final CR can still be followed by LF");
    answer.body(b"data: {\"task\":{\"id\":\"next\"}}\n\n", &mut events);
    assert_eq!(events.len(), 2);
    assert!(!answer.stopped());
    for (event, id) in events.iter().zip(["t", "next"]) {
        let data = sse_data(event).expect("data");
        let body: serde_json::Value = serde_json::from_slice(&data).expect("JSON");
        assert_eq!(body["result"]["task"]["id"], id);
    }
}

#[test]
fn explicit_card_versions_must_match_a_supported_major_and_minor() {
    for version in [
        "2.0", "0.2", "0.4", "1.1", "10.0", "1", "", "1.0.bad", "1.0.0.0",
    ] {
        let card = format!(
            r#"{{"supportedInterfaces":[{{"protocolBinding":"JSONRPC","protocolVersion":"{version}"}}]}}"#
        );
        assert_eq!(
            reach(declared(card.as_bytes()), JSONRPC_V10, JSONRPC_V10),
            Reach::Unreachable,
            "{version}"
        );
        let card = format!(r#"{{"url":"u","protocolVersion":"{version}"}}"#);
        assert_eq!(
            reach(declared(card.as_bytes()), JSONRPC_V03, JSONRPC_V03),
            Reach::Unreachable,
            "legacy {version}"
        );
    }
    for version in ["null", "true", "42", "{}", "[]"] {
        let card = format!(
            r#"{{"supportedInterfaces":[{{"protocolBinding":"JSONRPC","protocolVersion":{version}}}]}}"#
        );
        assert_eq!(
            reach(declared(card.as_bytes()), JSONRPC_V10, JSONRPC_V10),
            Reach::Unreachable,
            "typed {version}"
        );
        let card = format!(r#"{{"url":"u","protocolVersion":{version}}}"#);
        assert_eq!(
            reach(declared(card.as_bytes()), JSONRPC_V03, JSONRPC_V03),
            Reach::Unreachable,
            "legacy typed {version}"
        );
    }
    for (version, expected) in [
        ("0.3", JSONRPC_V03),
        ("0.3.0", JSONRPC_V03),
        ("0.3.42", JSONRPC_V03),
        ("1.0", JSONRPC_V10),
        ("1.0.7", JSONRPC_V10),
    ] {
        let card = format!(
            r#"{{"supportedInterfaces":[{{"protocolBinding":"JSONRPC","protocolVersion":"{version}"}}]}}"#
        );
        assert_eq!(
            legs(declared(card.as_bytes())).collect::<Vec<_>>(),
            [expected]
        );
    }
    let card = br#"{"supportedInterfaces":[{"protocolBinding":"GRPC","protocolVersion":"2.0"},{"protocolBinding":"HTTP+JSON","protocolVersion":"0.3.0"},{"protocolBinding":"JSONRPC","protocolVersion":"1.0"}]}"#;
    assert_eq!(
        legs(declared(card)).collect::<Vec<_>>(),
        [REST_V03, JSONRPC_V10]
    );
    assert_eq!(
        reach(declared(card), GRPC_V10, GRPC_V10),
        Reach::Over(REST_V03)
    );
    assert_eq!(
        legs(declared(
            br#"{"supportedInterfaces":[{"protocolBinding":"JSONRPC"}]}"#
        ))
        .collect::<Vec<_>>(),
        [JSONRPC_V10]
    );
    assert_eq!(
        legs(declared(br#"{"url":"u"}"#)).collect::<Vec<_>>(),
        [JSONRPC_V03]
    );
}

#[test]
fn translated_sse_ignores_only_the_streams_initial_split_bom() {
    let event = b"data: {\"kind\":\"task\",\"id\":\"far\",\"status\":{\"state\":\"working\"}}\n\n";
    let mut bytes = b"\xef\xbb\xbf".to_vec();
    bytes.extend_from_slice(event);
    for split in 0..=bytes.len() {
        let mut answer = Answer::new(Op::Stream, REST_V03, JSONRPC_V10, Some("7"));
        assert!(answer.head(200, Some("text/event-stream"), &[]));
        let mut events = Vec::new();
        answer.body(&bytes[..split], &mut events);
        answer.body(&bytes[split..], &mut events);
        assert_eq!(events.len(), 1, "split {split}");
        assert!(text(&events[0]).contains("\"id\":\"far\""));
        // A later BOM is a field-name character, not a second stream prefix.
        answer.body(&bytes, &mut events);
        assert_eq!(events.len(), 1, "later BOM must not be normalized");
    }
}

#[test]
fn translated_send_defaults_follow_the_source_binding_contract() {
    for (from, to, expected) in [
        (JSONRPC_V10, JSONRPC_V03, Some(true)),
        (REST_V10, REST_V03, Some(true)),
        (JSONRPC_V10, REST_V03, Some(true)),
        (REST_V10, JSONRPC_V03, Some(true)),
        (REST_V03, JSONRPC_V10, Some(true)),
        (REST_V03, REST_V10, Some(true)),
        (JSONRPC_V03, JSONRPC_V10, None),
        (JSONRPC_V03, REST_V10, None),
        (REST_V03, JSONRPC_V03, Some(false)),
        (REST_V03, REST_V03, None),
        (JSONRPC_V10, REST_V10, None),
    ] {
        for configuration in [
            "",
            ",\"configuration\":{}",
            ",\"configuration\":{\"historyLength\":2}",
        ] {
            let params =
                format!("{{\"message\":{{\"messageId\":\"m\",\"parts\":[]}}{configuration}}}");
            let body = if from.binding == Binding::Rest {
                params
            } else {
                format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"params\":{params}}}")
            };
            let sent = request(Op::Send, from, to, body.as_bytes(), "", Some("1")).unwrap();
            let root = json::parse(&sent.body).unwrap();
            let params = if to.binding == Binding::Rest {
                &root
            } else {
                root.get("params").unwrap()
            };
            let flag = if to.v1 {
                "returnImmediately"
            } else {
                "blocking"
            };
            assert_eq!(
                params
                    .get("configuration")
                    .and_then(|c| c.get(flag))
                    .and_then(Value::as_bool),
                expected,
                "{from:?} -> {to:?}: {body}"
            );
            if configuration.contains("historyLength") {
                assert_eq!(
                    params
                        .get("configuration")
                        .and_then(|c| c.get("historyLength"))
                        .and_then(Value::as_u64),
                    Some(2)
                );
            }
        }
    }
}

#[test]
fn translated_send_explicit_flags_override_defaults_in_both_directions() {
    for (from, to) in [
        (JSONRPC_V03, REST_V10),
        (REST_V03, JSONRPC_V10),
        (JSONRPC_V10, REST_V03),
        (REST_V10, JSONRPC_V03),
    ] {
        for flag in [false, true] {
            let name = if from.v1 {
                "returnImmediately"
            } else {
                "blocking"
            };
            let params = format!("{{\"message\":{{}},\"configuration\":{{\"{name}\":{flag}}}}}");
            let body = if from.binding == Binding::Rest {
                params
            } else {
                format!("{{\"params\":{params}}}")
            };
            let sent = request(Op::Send, from, to, body.as_bytes(), "", None).unwrap();
            let root = json::parse(&sent.body).unwrap();
            let params = if to.binding == Binding::Rest {
                &root
            } else {
                root.get("params").unwrap()
            };
            let target = if to.v1 {
                "returnImmediately"
            } else {
                "blocking"
            };
            assert_eq!(
                params
                    .get("configuration")
                    .and_then(|c| c.get(target))
                    .and_then(Value::as_bool),
                Some(!flag)
            );
        }
    }
}

#[test]
fn defaulted_null_flags_emit_one_member_and_leave_opaque_values_unchanged() {
    for (flag, expected) in [
        ("", false),
        (",\"blocking\":null", false),
        (",\"blocking\":false", false),
        (",\"blocking\":true", true),
    ] {
        let body = format!(
            r#"{{"message":{{"parts":[{{"kind":"data","data":{{"blocking":null,"returnImmediately":true}}}}]}},"metadata":{{"blocking":null}},"configuration":{{"acceptedOutputModes":["blocking:null"],"historyLength":2{flag}}}}}"#
        );
        let sent = request(
            Op::Send,
            REST_V03,
            JSONRPC_V03,
            body.as_bytes(),
            "/v1/message:send",
            Some("1"),
        )
        .expect("translated send");
        let root = json::parse(&sent.body).expect("JSON-RPC");
        let params = root.get("params").unwrap();
        let config = params.get("configuration").unwrap();
        assert_eq!(
            config
                .as_object()
                .unwrap()
                .iter()
                .filter(|(name, _)| name == "blocking")
                .count(),
            1,
            "{flag}"
        );
        assert_eq!(config.get("blocking").as_bool(), Some(expected), "{flag}");
        assert_eq!(config.get("historyLength").as_u64(), Some(2));
        assert_eq!(
            config.get("acceptedOutputModes").get(0).as_str(),
            Some("blocking:null")
        );
        assert!(params.get("metadata").get("blocking").is_null());
        let data = params.get("message").get("parts").get(0).get("data");
        assert!(data.get("blocking").is_null());
        assert_eq!(data.get("returnImmediately").as_bool(), Some(true));
    }
    // No default is invented when the source JSON-RPC schema has none.
    let sent = request(Op::Send, JSONRPC_V03, REST_V10, br#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{},"configuration":{}}}"#, "", Some("1")).unwrap();
    let root = json::parse(&sent.body).unwrap();
    assert!(root.get("configuration").get("returnImmediately").is_none());
}

#[test]
fn mixed_wait_flags_prefer_the_source_dialects_field() {
    for (from, expected) in [(REST_V03, true), (REST_V10, false)] {
        let body = br#"{"message":{},"configuration":{"historyLength":2,"blocking":true,"returnImmediately":true}}"#;
        let sent = request(
            Op::Send,
            from,
            JSONRPC_V03,
            body,
            "/message:send",
            Some("1"),
        )
        .unwrap();
        let root = json::parse(&sent.body).unwrap();
        let config = root.get("params").get("configuration");
        assert_eq!(
            config
                .as_object()
                .unwrap()
                .iter()
                .filter(|(name, _)| name == "blocking")
                .count(),
            1
        );
        assert_eq!(config.get("blocking").as_bool(), Some(expected));
        assert!(config.get("returnImmediately").is_none());
        assert_eq!(config.get("historyLength").as_u64(), Some(2));
    }
}

#[test]
fn repeated_identical_selected_wait_flags_are_emitted_once() {
    for (from, field, expected) in [
        (REST_V03, "blocking", true),
        (REST_V10, "returnImmediately", false),
    ] {
        let body = format!(
            r#"{{"message":{{}},"configuration":{{"historyLength":2,"{field}":true,"{field}":true,"acceptedOutputModes":["text/plain"]}}}}"#
        );
        let sent = request(
            Op::Send,
            from,
            JSONRPC_V03,
            body.as_bytes(),
            "/message:send",
            Some("1"),
        )
        .unwrap();
        let root = json::parse(&sent.body).unwrap();
        let config = root.get("params").get("configuration");
        let names: Vec<_> = config
            .as_object()
            .unwrap()
            .iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(names, ["historyLength", "blocking", "acceptedOutputModes"]);
        assert_eq!(config.get("blocking").as_bool(), Some(expected));
    }
}
