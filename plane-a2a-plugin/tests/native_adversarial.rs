// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! #17: hostile inputs through the admitted image and native plane port, retaining full wire assertions.
//! The pure parser battery remains in place, including its independent REST/response-scan depth checks.

mod support;

use busbar_plugin_abi::plane;
use support::{harness, request, Observed, CANONICAL};

const ROOT_RPC: u32 = 5;
const ROOT_REST: u32 = 6;

fn error(body: &[u8]) -> serde_json::Value {
    let host = harness();
    let port = host
        .open_plane("native-adversarial", CANONICAL)
        .expect("open");
    let mut out = Observed::default();
    let session = port
        .request(&request(ROOT_RPC, "POST", "/a2a"), body, &mut |item| {
            out.take(item)
        })
        .expect("the malformed request is answered, not a host fault");
    port.end(session, &mut |item| out.take(item)).expect("end");
    host.assert_needs_declared("native-adversarial");
    out.json(200)
}

#[test]
fn empty_and_truncated_json_keep_the_parse_error_and_null_id() {
    for body in [
        &b""[..],
        b"{not json",
        br#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"parts":["#,
    ] {
        let answer = error(body);
        assert_eq!(answer["jsonrpc"], "2.0");
        assert_eq!(answer["error"]["code"], -32700);
        assert!(answer["id"].is_null());
    }
}

#[test]
fn batches_scalars_and_null_keep_invalid_request() {
    for body in [
        &br#"[{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"t"}}]"#[..],
        b"[]",
        b"\"SendMessage\"",
        b"42",
        b"null",
        b"true",
    ] {
        let answer = error(body);
        assert_eq!(answer["error"]["code"], -32600);
        assert_eq!(answer["error"]["data"][0]["reason"], "INVALID_REQUEST");
    }
}

#[test]
fn missing_or_nonstring_methods_echo_the_request_id() {
    for body in [
        &br#"{"jsonrpc":"2.0","id":"abc","params":{}}"#[..],
        br#"{"jsonrpc":"2.0","id":"abc","method":5,"params":{}}"#,
        br#"{"jsonrpc":"2.0","id":"abc","method":null}"#,
        br#"{"jsonrpc":"2.0","id":"abc","method":["SendMessage"]}"#,
    ] {
        let answer = error(body);
        assert_eq!(answer["error"]["code"], -32600);
        assert_eq!(answer["id"], "abc");
    }
}

#[test]
fn unknown_methods_echo_every_existing_id_shape() {
    for id in [r#""s-1""#, "0", "-5", "1.5", "null", r#""""#] {
        let body =
            format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"tasks/launch","params":{{}}}}"#);
        let answer = error(body.as_bytes());
        assert_eq!(answer["jsonrpc"], "2.0");
        assert_eq!(answer["error"]["code"], -32601);
        assert_eq!(
            answer["id"],
            serde_json::from_str::<serde_json::Value>(id).unwrap()
        );
    }
    assert!(error(br#"{"jsonrpc":"2.0","method":"tasks/launch"}"#)["id"].is_null());
}

#[test]
fn method_case_and_whitespace_are_not_silent_aliases() {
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
        let body =
            format!(r#"{{"jsonrpc":"2.0","id":7,"method":"{method}","params":{{"id":"t"}}}}"#);
        let answer = error(body.as_bytes());
        assert_eq!(answer["error"]["code"], -32601, "{method:?}");
        assert_eq!(answer["id"], 7, "{method:?}");
    }
}

#[test]
fn missing_task_lookups_are_caller_scoped_on_both_bindings() {
    let host = harness();
    let port = host
        .open_plane("native-task-scope", CANONICAL)
        .expect("open");
    let mut normalized = Vec::new();
    for task in ["tid-of-alice", "tid-never-was"] {
        for is_rpc in [true, false] {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":7,"method":"GetTask","params":{{"id":"{task}"}}}}"#
            );
            let path = format!("/a2a/tasks/{task}");
            let req = if is_rpc {
                request(ROOT_RPC, "POST", "/a2a")
            } else {
                request(ROOT_REST, "GET", &path)
            };
            let mut out = Observed::default();
            let mut session = port
                .request(
                    &req,
                    if is_rpc { body.as_bytes() } else { b"" },
                    &mut |item| out.take(item),
                )
                .expect("request");
            assert_eq!(out.lookups.len(), 1);
            let (flags, limit, key) = out.lookups.pop().unwrap();
            assert_eq!(flags, plane::LK_CALLER);
            assert_eq!(limit, 1);
            assert_eq!(key, format!("task/{task}").as_bytes());
            assert!(out.statuses.is_empty());
            port.piece(
                &mut session,
                plane::FROM_CORE,
                0,
                plane::P_LOOKUP,
                &[],
                &mut |item| out.take(item),
            )
            .expect("lookup miss");
            port.end(session, &mut |item| out.take(item)).expect("end");
            let answer = out.json(if is_rpc { 200 } else { 404 });
            assert_eq!(answer["error"]["code"], if is_rpc { -32001 } else { 404 });
            normalized.push(
                serde_json::to_string(&answer)
                    .unwrap()
                    .replace(task, "<id>"),
            );
            let detail = &answer["error"][if is_rpc { "data" } else { "details" }][0];
            assert_eq!(detail["reason"], "TASK_NOT_FOUND");
            assert_eq!(detail["domain"], "a2a-protocol.org");
            if is_rpc {
                assert_eq!(answer["id"], 7);
            } else {
                assert_eq!(answer["error"]["status"], "NOT_FOUND");
            }
        }
    }
    assert_eq!(
        normalized[0], normalized[2],
        "foreign and absent RPC tasks are indistinguishable"
    );
    assert_eq!(
        normalized[1], normalized[3],
        "foreign and absent REST tasks are indistinguishable"
    );
    host.assert_needs_declared("native-task-scope");
}

#[test]
fn deeply_nested_rpc_is_refused_on_a_two_mib_native_stack_and_the_next_request_survives() {
    // Deliberately bounded independently of RUST_MIN_STACK. This is the actual admitted-plugin call
    // chain, supplementing the existing parser test without enlarging or replacing its payload.
    std::thread::Builder::new().stack_size(2 * 1024 * 1024).spawn(|| {
        let host = harness();
        let port = host.open_plane("native-depth", CANONICAL).expect("open");
        let nested = format!("{}{}", "[".repeat(2000), "]".repeat(2000));
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{{"message":{{"parts":[{{"data":{nested}}}]}}}}}}"#);
        let req = request(ROOT_RPC, "POST", "/a2a");
        let mut out = Observed::default();
        let session = port.request(&req, body.as_bytes(), &mut |item| out.take(item)).expect("depth refusal");
        port.end(session, &mut |item| out.take(item)).expect("end");
        assert_eq!(out.json(200)["error"]["code"], -32700);
        let mut next = Observed::default();
        let session = port.request(&req, br#"{"jsonrpc":"2.0","id":7,"method":"SendMessage","params":{}}"#, &mut |item| next.take(item)).expect("next request survives");
        assert!(next.statuses.is_empty());
        assert!(next.body.is_empty());
        assert_eq!(next.grants.len(), 1);
        assert_eq!(next.grants[0].1, "a2a_agent:vendor");
        port.end(session, &mut |item| next.take(item)).expect("end next");
        host.assert_needs_declared("native-depth");
    }).expect("start bounded native stack").join().expect("native stack test");
}

#[test]
fn accepted_envelopes_and_task_continuations_keep_the_caller_lookup() {
    let host = harness();
    let port = host.open_plane("native-envelope", CANONICAL).expect("open");
    for body in [
        &br#"{"id":1,"method":"GetTask","params":{"id":"t1"}}"#[..],
        br#"{"jsonrpc":"2.0","id":1,"method":"GetTask","x-extra":{"a":[1,2]},"params":{"id":"t1","historyLength":2,"x-unknown":true}}"#,
        br#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","messageId":"m1","taskId":"t1","parts":[]}}}"#,
        br#"{"jsonrpc":"2.0","id":1,"method":"message/stream","params":{"message":{"role":"user","messageId":"m1","taskId":"t1","parts":[]}}}"#,
    ] {
        let mut out = Observed::default();
        let session = port.request(&request(ROOT_RPC, "POST", "/a2a"), body, &mut |item| out.take(item)).expect("recognized request");
        assert_eq!(out.lookups, [(plane::LK_CALLER, 1, b"task/t1".to_vec())]);
        assert!(out.statuses.is_empty());
        assert!(out.body.is_empty());
        assert!(out.grants.is_empty());
        port.end(session, &mut |item| out.take(item)).expect("end");
    }
    let mut out = Observed::default();
    let session = port
        .request(
            &request(ROOT_REST, "POST", "/a2a/message:send"),
            br#"{"message":{"messageId":"m1","taskId":"t1","parts":[]}}"#,
            &mut |item| out.take(item),
        )
        .expect("REST continuation");
    assert_eq!(out.lookups, [(plane::LK_CALLER, 1, b"task/t1".to_vec())]);
    assert!(out.statuses.is_empty());
    assert!(out.body.is_empty());
    assert!(out.grants.is_empty());
    port.end(session, &mut |item| out.take(item))
        .expect("end REST");
    host.assert_needs_declared("native-envelope");
}
