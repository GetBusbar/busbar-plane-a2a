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

const SEND_V03_RPC: &str = r#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"kind":"message","messageId":"m-1","contextId":"ctx-1","role":"user","parts":[{"kind":"text","text":"hello"}]}}}"#;
const SEND_V10_RPC: &str = r#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"m-1","contextId":"ctx-1","role":"ROLE_USER","parts":[{"text":"hello"}]}}}"#;
const SEND_V03_REST: &str = r#"{"message":{"kind":"message","messageId":"m-1","contextId":"ctx-1","role":"user","parts":[{"kind":"text","text":"hello"}]}}"#;
const SEND_V10_REST: &str = r#"{"message":{"messageId":"m-1","contextId":"ctx-1","role":"ROLE_USER","parts":[{"text":"hello"}]}}"#;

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
        assert_eq!(sent.body.len(), 181);
        let sent = on(JSONRPC_V10);
        assert_eq!(text(&sent.body), SEND_V10_RPC);
        assert_eq!(sent.body.len(), 154);
        let sent = on(REST_V03);
        assert_eq!(
            (sent.method, sent.path.as_str()),
            ("POST", "/v1/message:send")
        );
        assert_eq!(text(&sent.body), SEND_V03_REST);
        assert_eq!(sent.body.len(), 123);
        let sent = on(REST_V10);
        assert_eq!((sent.method, sent.path.as_str()), ("POST", "/message:send"));
        assert_eq!(text(&sent.body), SEND_V10_REST);
        assert_eq!(sent.body.len(), 97);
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
        End::Events(_) => panic!("a whole answer"),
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
        "data: {\"kind\":\"status-update\",\"taskId\":\"t\",\"contextId\":\"c\",\"status\":{\"state\":\"completed\"},\"final\":true}\n\n"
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
    let End::Events(last) = answer.end() else {
        panic!("a stream");
    };
    let last: serde_json::Value = serde_json::from_slice(
        last[0]
            .strip_prefix(b"data: ")
            .and_then(|e| e.strip_suffix(b"\n\n"))
            .expect("an event"),
    )
    .expect("JSON");
    assert_eq!(last["error"]["data"][0]["reason"], "UNAVAILABLE");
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
fn output_facts_cover_task_status_history_and_all_artifact_parts() {
    let input = br#"{"jsonrpc":"2.0","id":1,"result":{"task":{"id":"t","status":{"state":"TASK_STATE_COMPLETED","message":{"parts":[{"text":"status secret"}]}},"history":[{"parts":[{"text":"history secret"}]}],"artifacts":[{"name":"report","description":"classified","parts":[{"text":"artifact secret"},{"data":{"account":"secret"}},{"raw":"c2VjcmV0","mediaType":"text/plain","filename":"inline.txt"},{"url":"https://agent/secret","filename":"remote.txt"}]}]}}}"#;
    let mut answer = Answer::new(Op::Send, JSONRPC_V10, JSONRPC_V10, Some("1"));
    answer.screen_output();
    assert!(!answer.head(200, Some("application/json"), &[]));
    let mut events = Vec::new();
    answer.body(input, &mut events);
    assert!(events.is_empty());
    assert!(answer.take_output().unwrap().bytes.is_empty());
    assert!(matches!(answer.end(), End::Whole { status: 200, .. }));
    let output = answer.take_output().expect("screened answer");
    assert!(
        output.unread,
        "file bytes and references are explicitly unread"
    );
    assert_eq!(output.bytes.last(), Some(&b'\n'));
    let facts: serde_json::Value = serde_json::from_slice(&output.bytes).unwrap();
    assert_eq!(facts["state"], "completed");
    assert_eq!(facts["message"]["parts"][0]["text"], "status secret");
    assert_eq!(facts["history"][0]["parts"][0]["text"], "history secret");
    assert_eq!(facts["artifacts"][0]["parts"][0]["text"], "artifact secret");
    assert_eq!(
        facts["artifacts"][0]["parts"][1]["value"]["account"],
        "secret"
    );
    assert_eq!(facts["artifacts"][0]["parts"][2]["kind"], "file_inline");
    assert_eq!(facts["artifacts"][0]["parts"][3]["kind"], "file_reference");
    assert!(
        answer.take_output().unwrap().bytes.is_empty(),
        "facts are deltas"
    );
}

#[test]
fn output_parts_never_silently_drop_unknown_or_ambiguous_content() {
    for part in [
        r#"{"kind":"future","secret":"hidden"}"#,
        r#"{"text":"safe","raw":"c2VjcmV0"}"#,
        r#"{"file":{"uri":"https://secret","bytes":"c2VjcmV0"}}"#,
    ] {
        let read: Value = sonic_rs::from_str(part).unwrap();
        assert!(matches!(output_part(&read), crate::output::Part::Unread));
    }
}

#[test]
fn output_stream_documents_concatenate_and_each_projection_is_a_delta() {
    let mut answer = Answer::new(Op::Stream, REST_V03, REST_V10, None);
    answer.screen_output();
    assert!(answer.head(200, Some("text/event-stream"), &[]));
    let mut all = Vec::new();
    for text in ["first", "second"] {
        let event = format!("data: {{\"kind\":\"message\",\"parts\":[{{\"kind\":\"text\",\"text\":\"{text}\"}}]}}\n\n");
        let mut events = Vec::new();
        answer.body(event.as_bytes(), &mut events);
        assert_eq!(events.len(), 1);
        let output = answer.take_output().unwrap();
        assert!(!output.unread);
        let facts: serde_json::Value = serde_json::from_slice(&output.bytes).unwrap();
        assert_eq!(facts["message"]["parts"][0]["text"], text);
        all.extend(output.bytes);
    }
    let documents: Vec<_> = serde_json::Deserializer::from_slice(&all)
        .into_iter::<serde_json::Value>()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(documents.len(), 2);
}

#[test]
fn an_unscreened_answer_never_allocates_output_facts() {
    let mut answer = Answer::new(Op::GetTask, REST_V03, REST_V10, None);
    assert!(!answer.head(200, Some("application/json"), &[]));
    answer.body(
        br#"{"id":"t","status":{"state":"completed"}}"#,
        &mut Vec::new(),
    );
    assert!(matches!(answer.end(), End::Whole { status: 200, .. }));
    assert!(answer.take_output().is_none());
}

#[test]
fn output_gate_stream_end_has_its_own_document() {
    let mut answer = Answer::new(Op::Stream, REST_V03, REST_V10, None);
    answer.screen_output();
    assert!(answer.head(200, Some("text/event-stream"), &[]));
    let mut events = Vec::new();
    answer.body(
        br#"data: {"kind":"message","parts":[{"kind":"text","text":"secret"}]}

"#,
        &mut events,
    );
    assert_eq!(events.len(), 1);
    let first = answer.take_output().unwrap();
    let facts: serde_json::Value = serde_json::from_slice(&first.bytes).unwrap();
    assert_eq!(facts["message"]["parts"][0]["text"], "secret");
    assert!(matches!(answer.end(), End::Events(events) if events.is_empty()));
    let end = answer.take_output().unwrap();
    let facts: serde_json::Value = serde_json::from_slice(&end.bytes).unwrap();
    assert_eq!(facts["kind"], "end");
    assert!(!end.unread);
}

#[test]
fn output_gate_malformed_task_collections_are_unread() {
    for payload in [
        r#"{"task":{"status":{"state":"TASK_STATE_COMPLETED"},"history":{"parts":[{"text":"secret"}]}}}"#,
        r#"{"task":{"status":{"state":"TASK_STATE_COMPLETED"},"artifacts":{"parts":[{"text":"secret"}]}}}"#,
        r#"{"task":{"status":{"state":"TASK_STATE_COMPLETED"},"history":null}}"#,
        r#"{"task":{"status":{"state":"TASK_STATE_COMPLETED"},"artifacts":false}}"#,
        r#"{"task":{"status":{"state":"TASK_STATE_COMPLETED"},"history":[],"artifacts":[]},"message":{"parts":[{"text":"secret"}]}}"#,
    ] {
        let input = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{payload}}}"#);
        let mut answer = Answer::new(Op::Send, JSONRPC_V10, JSONRPC_V10, Some("1"));
        answer.screen_output();
        assert!(!answer.head(200, Some("application/json"), &[]));
        answer.body(input.as_bytes(), &mut Vec::new());
        assert!(matches!(answer.end(), End::Whole { .. }));
        let output = answer.take_output().unwrap();
        assert!(
            output.unread,
            "unrepresented collection or answer arm: {payload}"
        );
    }
}

#[test]
fn each_served_request_can_be_read_back_from_its_wire_alone() {
    for target in [JSONRPC_V03, REST_V03, JSONRPC_V10, REST_V10, GRPC_V10] {
        let sent = {
            let input = SEND_V03_RPC.as_bytes().to_vec();
            request(Op::Send, JSONRPC_V03, target, &input, "", Some("1")).expect("write request")
        };
        let back = request(
            Op::Send,
            target,
            JSONRPC_V03,
            &sent.body,
            &sent.path,
            Some("1"),
        )
        .expect("read only target wire");
        assert_eq!(text(&back.body), SEND_V03_RPC);
    }
}

#[test]
fn unsupported_grpc_version_refuses_before_reading_a_message() {
    let old = Leg::new(Binding::Grpc, false);
    for (from, to) in [(old, REST_V10), (REST_V10, old)] {
        let err = request(Op::Send, from, to, b"", "", None).expect_err("unsupported binding");
        assert_eq!(err.reason, "VERSION_NOT_SUPPORTED");
    }
}

#[test]
fn registration_round_trips_through_each_binding_with_only_target_bytes() {
    let callback = "https://busbar.example/a2a/push";
    let expected = br#"{"jsonrpc":"2.0","id":1,"method":"tasks/pushNotificationConfig/set","params":{"taskId":"far-1","pushNotificationConfig":{"id":"busbar-far-1","url":"https://busbar.example/a2a/push","authentication":{"schemes":["Bearer"],"credentials":"tok"}}}}"#;
    for target in [JSONRPC_V03, REST_V03, JSONRPC_V10, REST_V10, GRPC_V10] {
        let sent = mirror(target, "far-1", callback, "tok").expect("registration");
        let back = request(
            Op::PushSet,
            target,
            JSONRPC_V03,
            &sent.body,
            &sent.path,
            None,
        )
        .expect("read registration");
        assert_eq!(back.body, expected, "{target:?}");
    }
}

#[test]
fn each_answer_writer_renders_ir_with_the_source_bytes_withheld() {
    let root = {
        let input = br#"{"kind":"message","messageId":"m","role":"user","parts":[{"kind":"text","text":"hello"}]}"#.to_vec();
        crate::json::parse(&input).expect("message")
    };
    let expected = br#"{"kind":"message","messageId":"m","role":"agent","parts":[{"kind":"text","text":"hello"}]}"#;
    for target in [JSONRPC_V03, REST_V03, JSONRPC_V10, REST_V10, GRPC_V10] {
        let codec = crate::dialect::codec(target).expect("served");
        let mut message = ir::read_message(&root);
        let role = message
            .0
            .iter_mut()
            .find_map(|field| match field {
                ir::MessageField::Role(role) => Some(role),
                _ => None,
            })
            .expect("role");
        *role = ir::Role::Agent;
        let bytes = (codec.answer)(Op::Send, ir::Event::Message(message), "5").expect("encode");
        let mut answer = Answer::new(Op::Send, target, REST_V03, None);
        answer.head(200, None, &[]);
        answer.body(&bytes, &mut Vec::new());
        let End::Whole {
            body, status: 200, ..
        } = answer.end()
        else {
            panic!("successful unary reply")
        };
        assert_eq!(body, expected, "{target:?}");
    }
}

#[test]
fn protobuf_refuses_unrepresentable_roles_and_part_oneofs() {
    for params in [
        br#"{"message":{"role":"future-role","parts":[{"text":"hello"}]}}"#.as_slice(),
        br#"{"message":{"role":"ROLE_USER","parts":[{"text":"hello","url":"https://example.com/f"}]}}"#,
    ] {
        let err = request(Op::Send, REST_V10, GRPC_V10, params, "", None)
            .expect_err("unrepresentable on the agent's interface");
        assert_eq!((err.code, err.reason), (-32602, "INVALID_PARAMS"));
        assert!(err.message.starts_with("the request cannot be stated on the agent's gRPC interface: "));
    }
}

#[test]
fn same_leg_gate_preserves_event_fields_and_projects_all_data_lines() {
    let mut answer = Answer::new(Op::Stream, JSONRPC_V10, JSONRPC_V10, Some("7"));
    answer.screen_output();
    answer.head(200, Some("text/event-stream"), &[]);
    let event = b"id: resume-here\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\r\ndata: \"result\":{\"message\":{\"parts\":[{\"text\":\"visible\"}]}}}\r\n\r\n";
    let mut events = Vec::new();
    answer.body(&event[..12], &mut events);
    assert!(events.is_empty());
    assert!(answer.take_output().unwrap().bytes.is_empty());
    answer.body(&event[12..], &mut events);
    assert_eq!(events, [event.to_vec()]);
    let output = answer.take_output().unwrap();
    assert!(output.unread, "sideband SSE fields also reach the client");
    let facts: serde_json::Value = serde_json::from_slice(&output.bytes).unwrap();
    assert_eq!(facts["message"]["parts"][0]["text"], "visible");
}

#[test]
fn same_leg_unknown_fields_and_malformed_json_are_explicitly_unread() {
    for bytes in [
        br#"{"result":{"message":{"parts":[{"text":"visible","extension":"opaque"}]}}}"#.as_slice(),
        br#"{"result":{"task":{"status":{"state":"working"},"metadata":{"opaque":true}}}}"#,
        br#"{"error":{"code":-32003,"message":"refused","data":{"opaque":true}}}"#,
        b"invalid upstream JSON",
    ] {
        let mut answer = Answer::new(Op::GetTask, JSONRPC_V10, JSONRPC_V10, Some("7"));
        answer.screen_output();
        answer.head(200, Some("application/json"), &[]);
        answer.body(bytes, &mut Vec::new());
        let End::Whole { body, .. } = answer.end() else {
            panic!("whole reply")
        };
        assert_eq!(body, bytes);
        assert!(answer.take_output().unwrap().unread);
    }
}

#[test]
fn unread_siblings_leave_recognized_text_in_the_same_window() {
    let payload = br#"{"result":{"task":{"status":{"state":"working"},"history":false,"artifacts":[{"parts":[{"text":"artifact text","raw":"AAAA"}]}]},"message":{"parts":[{"text":"message text"}]}}}"#;
    let mut answer = Answer::new(Op::Send, JSONRPC_V10, JSONRPC_V10, Some("1"));
    answer.screen_output();
    answer.head(200, Some("application/json"), &[]);
    answer.body(payload, &mut Vec::new());
    answer.end();
    let output = answer.take_output().unwrap();
    assert!(output.unread);
    let lines = serde_json::Deserializer::from_slice(&output.bytes)
        .into_iter::<serde_json::Value>()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert!(lines.iter().any(|line| line["kind"] == "task"
        && line["artifacts"][0]["parts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|part| part["text"] == "artifact text")));
    assert!(lines
        .iter()
        .any(|line| line["kind"] == "message"
            && line["message"]["parts"][0]["text"] == "message text"));
}

#[test]
fn gated_whole_reply_keeps_its_media_type_and_marks_opaque_media_unread() {
    let mut answer = Answer::new(Op::Stream, REST_V10, REST_V10, None);
    answer.screen_output();
    assert!(!answer.head(200, Some("application/octet-stream"), &[]));
    answer.body(
        br#"{"task":{"status":{"state":"working"}}}"#,
        &mut Vec::new(),
    );
    let End::Whole { content_type, .. } = answer.end() else {
        panic!("whole reply")
    };
    assert_eq!(content_type, "application/octet-stream");
    assert!(answer.take_output().unwrap().unread);
}
