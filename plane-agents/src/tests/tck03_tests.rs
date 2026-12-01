// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Unit tests for A2A 0.3 wire behavior: JSON-RPC 200 error envelopes, SSE stream errors, and ProtoJSON REST sends.

use crate::json::{self, Value};
use busbar_plugin_sdk::plane::{tag, Respond};
use busbar_plugin_sdk::records::Records;

use super::parse_once_tests::{plane, req, Seeded};
use super::{encode_call, Call};
use crate::proto::{Binding, Op, RpcFail};
use crate::route;
use crate::sunk::Sunk as Reply;
use crate::task::Ids;

fn answered(out: &Reply) -> (Option<u32>, Option<Value>) {
    let status = Records::new(out.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::RESPOND)
        .and_then(|r| r.pod::<Respond>().ok().map(|r| r.status));
    let body = Records::new(out.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::BODY)
        .and_then(|r| json::from_slice(r.body).ok());
    (status, body)
}

fn code(body: Option<&Value>) -> Option<i64> {
    body.and_then(|b| b.get("error"))
        .and_then(|e| e.get("code"))
        .and_then(|c| c.as_i64())
}

#[test]
fn an_a2a_0_3_json_rpc_envelope_error_is_answered_200() {
    let a2a = plane();
    let rpc = "/a2a/agents/vendor";
    for (body, status, expected) in [
        (
            &br#"{"jsonrpc":"aaa","method":"message/send","params":{}}"#[..],
            200,
            -32600,
        ),
        (br#"{"jsonrpc":"2.0","params":{}}"#, 200, -32600),
        (
            br#"{"jsonrpc":"2.0","method":"message/ssend","params":{}}"#,
            200,
            -32601,
        ),
        (
            br#"{"jsonrpc":"2.0","method":"message/send","params":{},"id":{"bad":"type"}}"#,
            200,
            -32600,
        ),
        (
            br#"{"jsonrpc":"2.0","id":1,"method":"SendMessagee","params":{}}"#,
            200,
            -32601,
        ),
        (
            br#"[{"jsonrpc":"2.0","id":1,"method":"message/send"}]"#,
            200,
            -32600,
        ),
    ] {
        let mut out = Reply::new();
        let call = a2a
            .read_call(&Seeded, &req(route::AGENT_RPC, rpc), body, &mut out)
            .expect("read");
        let shown = String::from_utf8_lossy(body);
        assert!(call.responded, "{shown}");
        let (got, answer) = answered(&out);
        assert_eq!(got, Some(status), "{shown}");
        assert_eq!(code(answer.as_ref()), Some(expected), "{shown}");
    }
}

#[test]
fn an_a2a_0_3_json_rpc_refusal_is_answered_200() {
    let call = |op: Op| Call {
        binding: Binding::JsonRpc,
        op,
        rpc_id: Some("7".to_owned()),
        rpc03: true,
        ..Call::default()
    };
    for fail in [
        RpcFail::task_not_found("t"),
        RpcFail::invalid_params("p"),
        RpcFail::method_not_found("m"),
        RpcFail::invalid_request("r"),
    ] {
        let mut out = Reply::new();
        call(Op::GetTask).refuse(&mut out, &fail).expect("answered");
        let (status, body) = answered(&out);
        assert_eq!(status, Some(200), "{}", fail.code);
        assert_eq!(code(body.as_ref()), Some(fail.code));
    }

    let mut out = Reply::new();
    call(Op::Subscribe)
        .refuse(&mut out, &RpcFail::task_not_found("t"))
        .expect("answered");
    assert_eq!(answered(&out).0, Some(200));
    let event = Records::new(out.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::BODY)
        .expect("the stream's event")
        .body;
    let shown = String::from_utf8_lossy(event);
    let data = event
        .strip_prefix(b"data: ")
        .and_then(|e| e.strip_suffix(b"\n\n"))
        .expect(&shown);
    let error: Value = json::from_slice(data).expect("the event is the JSON-RPC error");
    assert_eq!(code(Some(&error)), Some(-32001), "{shown}");
    assert_eq!(
        error
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str),
        Some("task not found"),
        "{shown}"
    );

    let mut out = Reply::new();
    call(Op::Send)
        .refuse(&mut out, &RpcFail::refused(403, "not granted"))
        .expect("answered");
    assert_eq!(answered(&out).0, Some(403));
}

#[test]
fn an_a2a_0_3_http_json_send_in_protojson_is_read() {
    let proto = br#"{"message":{"message_id":"m-1","role":"ROLE_USER","content":[{"text":"hi"},{"file":{"mime_type":"text/plain","file_with_uri":"https://example.com/a.txt"}},{"file":{"mime_type":"text/plain","file_with_uri":"","file_with_bytes":"aGk="}},{"data":{"data":{"k":1}}}]},"configuration":{"accepted_output_modes":["text/plain"],"history_length":2,"blocking":true}}"#;
    let expected = r#"{"message":{"kind":"message","messageId":"m-1","role":"user","parts":[{"kind":"text","text":"hi"},{"kind":"file","file":{"mimeType":"text/plain","uri":"https://example.com/a.txt"}},{"kind":"file","file":{"mimeType":"text/plain","bytes":"aGk="}},{"kind":"data","data":{"k":1}}]},"configuration":{"acceptedOutputModes":["text/plain"],"historyLength":2,"blocking":true}}"#;
    // A body already in the 0.3 JSON data model is held as it came.
    let model = br#"{"message":{"kind":"message","messageId":"m","role":"user","parts":[{"kind":"text","text":"x"}]}}"#;
    let a2a = plane();
    for (body, held) in [(&proto[..], expected.as_bytes()), (model, model)] {
        let mut out = Reply::new();
        let call = a2a
            .read_call(
                &Seeded,
                &req(route::AGENT_REST, "/a2a/agents/vendor/v1/message:send"),
                body,
                &mut out,
            )
            .expect("read");
        let shown = String::from_utf8_lossy(out.as_bytes());
        assert!(!call.responded, "{shown}");
        assert_eq!(
            String::from_utf8_lossy(&call.body),
            String::from_utf8_lossy(held)
        );
    }
}

#[test]
fn an_a2a_0_3_http_json_protojson_send_is_forwarded_as_protojson() {
    let a2a = plane();
    let proto = br#"{"message":{"message_id":"m-1","role":"ROLE_USER","content":[{"text":"hi"},{"file":{"mime_type":"text/plain","file_with_uri":"https://example.com/a.txt"}},{"file":{"mime_type":"text/plain","file_with_uri":"","file_with_bytes":"aGk="}},{"data":{"data":{"k":1}}}]},"configuration":{"accepted_output_modes":["text/plain"],"history_length":2,"blocking":true}}"#;
    let mut read_out = Reply::new();
    let mut call = a2a
        .read_call(
            &Seeded,
            &req(route::AGENT_REST, "/a2a/agents/vendor/v1/message:send"),
            proto,
            &mut read_out,
        )
        .expect("read");
    assert!(!call.responded);
    call.upstream_body = call
        .prepare_body(&call.body, call.read.as_ref())
        .expect("prepare");
    let mut out = Reply::new();
    encode_call(&mut call, "", &mut out, true).expect("encode");
    let wire = Records::new(out.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::UP_BODY)
        .expect("UP_BODY")
        .body;
    let sent: Value = json::from_slice(wire).expect("JSON");
    let msg = sent.get("message").expect("message");
    assert!(
        msg.get("kind").is_none(),
        "ProtoJSON message must not carry kind: {sent}"
    );
    assert!(
        msg.get("parts").is_none(),
        "ProtoJSON message must use content: {sent}"
    );
    assert_eq!(msg.get("role").and_then(|v| v.as_str()), Some("ROLE_USER"));
    assert_eq!(msg.get("message_id").and_then(|v| v.as_str()), Some("m-1"));
    let content = msg
        .get("content")
        .and_then(|v| v.as_array())
        .expect("content array");
    assert_eq!(content.len(), 4);
    assert_eq!(content[0].get("text").and_then(|v| v.as_str()), Some("hi"));
    assert_eq!(
        content[1]
            .get("file")
            .and_then(|f| f.get("file_with_uri"))
            .and_then(|v| v.as_str()),
        Some("https://example.com/a.txt")
    );
    assert_eq!(
        content[2]
            .get("file")
            .and_then(|f| f.get("file_with_bytes"))
            .and_then(|v| v.as_str()),
        Some("aGk=")
    );
    assert_eq!(
        content[3]
            .get("data")
            .and_then(|d| d.get("data"))
            .and_then(|d| d.get("k"))
            .and_then(|v| v.as_i64()),
        Some(1)
    );
    let cfg = sent.get("configuration").expect("configuration");
    assert_eq!(cfg.get("history_length").and_then(|v| v.as_i64()), Some(2));

    // Continued task: task_id is rewritten to the agent's id and still forwarded in ProtoJSON.
    let cont = br#"{"message":{"message_id":"m-2","task_id":"ours-1","role":"ROLE_USER","content":[{"text":"more"}]}}"#;
    let mut read_out = Reply::new();
    let mut call = a2a
        .read_call(
            &Seeded,
            &req(route::AGENT_REST, "/a2a/agents/vendor/v1/message:send"),
            cont,
            &mut read_out,
        )
        .expect("read");
    call.ids = Some(Ids::held("ours-1".to_owned(), "far-1".to_owned()));
    call.upstream_body = call
        .prepare_body(&call.body, call.read.as_ref())
        .expect("prepare");
    let mut out = Reply::new();
    encode_call(&mut call, "", &mut out, true).expect("encode");
    let wire = Records::new(out.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::UP_BODY)
        .expect("UP_BODY")
        .body;
    let sent: Value = json::from_slice(wire).expect("JSON");
    let msg = sent.get("message").expect("message");
    assert!(msg.get("kind").is_none());
    assert_eq!(msg.get("task_id").and_then(|v| v.as_str()), Some("far-1"));
    assert_eq!(msg.get("role").and_then(|v| v.as_str()), Some("ROLE_USER"));

    // Body already in the 0.3 JSON data model stays in that model (zero-copy UP_BODY_UNCHANGED).
    let model = br#"{"message":{"kind":"message","messageId":"m","role":"user","parts":[{"kind":"text","text":"x"}]}}"#;
    let mut read_out = Reply::new();
    let mut call = a2a
        .read_call(
            &Seeded,
            &req(route::AGENT_REST, "/a2a/agents/vendor/v1/message:send"),
            model,
            &mut read_out,
        )
        .expect("read");
    let mut out = Reply::new();
    encode_call(&mut call, "", &mut out, true).expect("encode");
    assert!(
        Records::new(out.as_bytes())
            .flatten()
            .any(|r| r.tag == tag::UP_BODY_UNCHANGED),
        "unmodified 0.3 model body emits UP_BODY_UNCHANGED"
    );
    assert!(
        !Records::new(out.as_bytes())
            .flatten()
            .any(|r| r.tag == tag::UP_BODY),
        "UP_BODY_UNCHANGED must not be paired with UP_BODY"
    );
}

// A2A 0.3 REST clients map HTTP 409 back to -32002 via `"error": "TaskNotCancelableError"`.
#[test]
fn an_a2a_0_3_http_json_task_not_cancelable_refusal_names_error_type() {
    let mut call03 = Call {
        binding: Binding::Rest,
        v1: false,
        op: Op::CancelTask,
        ..Call::default()
    };
    let mut out03 = Reply::new();
    call03
        .refuse(&mut out03, &RpcFail::task_not_cancelable())
        .expect("refuse 0.3");
    let (status03, body03) = answered(&out03);
    assert_eq!(status03, Some(409));
    let body03 = body03.expect("JSON body");
    assert_eq!(
        body03.get("error").and_then(|v| v.as_str()),
        Some("TaskNotCancelableError"),
        "A2A 0.3 REST 409 must name TaskNotCancelableError: {body03}"
    );

    let mut call10 = Call {
        binding: Binding::Rest,
        v1: true,
        op: Op::CancelTask,
        ..Call::default()
    };
    let mut out10 = Reply::new();
    call10
        .refuse(&mut out10, &RpcFail::task_not_cancelable())
        .expect("refuse 1.0");
    let (status10, body10) = answered(&out10);
    assert_eq!(status10, Some(409));
    let body10 = body10.expect("JSON body");
    assert_eq!(
        body10
            .get("error")
            .and_then(|e| e.get("status"))
            .and_then(|v| v.as_str()),
        Some("FAILED_PRECONDITION"),
        "A2A 1.0 REST 409 must keep google.rpc.Status: {body10}"
    );
}
