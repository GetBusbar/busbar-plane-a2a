// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! #17: hostile inputs through the admitted image and native plane port, retaining full wire assertions.
//! The pure parser battery remains in place, including its independent REST/response-scan depth checks.

#[macro_use]
#[path = "support/gate.rs"]
mod gate;
#[path = "support/observed.rs"]
mod observed;
mod support;

use busbar_plugin_abi::plane;
use gate::{Book, FarEnd};
use observed::Observed;
use support::{harness, request, CANONICAL};

const ROOT_RPC: u32 = 5;
const ROOT_REST: u32 = 6;

/// The answer to `body`: a refusal is the status the error vocabulary binds to its code (docs/a2a.md), never a 200.
fn error(body: &[u8], status: u16) -> serde_json::Value {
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
    out.json(status)
}

#[test]
fn empty_and_truncated_json_keep_the_parse_error_and_null_id() {
    for body in [
        &b""[..],
        b"{not json",
        br#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"parts":["#,
    ] {
        let answer = error(body, 400);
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
        let answer = error(body, 400);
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
        let answer = error(body, 400);
        assert_eq!(answer["error"]["code"], -32600);
        assert_eq!(answer["id"], "abc");
    }
}

#[test]
fn unknown_methods_echo_every_existing_id_shape() {
    for id in [r#""s-1""#, "0", "-5", "1.5", "null", r#""""#] {
        let body =
            format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"tasks/launch","params":{{}}}}"#);
        let answer = error(body.as_bytes(), 404);
        assert_eq!(answer["jsonrpc"], "2.0");
        assert_eq!(answer["error"]["code"], -32601);
        assert_eq!(
            answer["id"],
            serde_json::from_str::<serde_json::Value>(id).unwrap()
        );
    }
    assert!(error(br#"{"jsonrpc":"2.0","method":"tasks/launch"}"#, 404)["id"].is_null());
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
        let answer = error(body.as_bytes(), 404);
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
            assert_eq!(
                out.handles,
                [task],
                "the caller record is keyed by the task id"
            );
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
            let answer = out.json(404);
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
        assert_eq!(out.json(400)["error"]["code"], -32700);
        let mut next = Observed::default();
        let session = port.request(&req, br#"{"jsonrpc":"2.0","id":7,"method":"SendMessage","params":{}}"#, &mut |item| next.take(item)).expect("next request survives");
        assert!(next.statuses.is_empty());
        assert!(next.body.is_empty());
        assert_eq!(next.grants.len(), 1);
        assert_eq!(next.grants[0].1, "agent:vendor");
        port.end(session, &mut |item| next.take(item)).expect("end next");
        host.assert_needs_declared("native-depth");
    }).expect("start bounded native stack").join().expect("native stack test");
}

#[test]
fn invalid_rpc_envelopes_are_refused_before_caller_lookup() {
    for (body, code) in [
        (
            br#"{"id":1,"method":"GetTask","params":{"id":"t1"}}"#.as_slice(),
            -32600,
        ),
        (
            br#"{"jsonrpc":"1.0","id":1,"method":"GetTask","params":{"id":"t1"}}"#.as_slice(),
            -32600,
        ),
        (
            br#"{"jsonrpc":"2.0","id":true,"method":"GetTask","params":{"id":"t1"}}"#.as_slice(),
            -32600,
        ),
        (
            br#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":[]}"#.as_slice(),
            -32602,
        ),
    ] {
        let answer = error(body, 400);
        assert_eq!(answer["error"]["code"], code);
    }
}

#[test]
fn accepted_envelopes_and_task_continuations_keep_the_caller_lookup() {
    let host = harness();
    let port = host.open_plane("native-envelope", CANONICAL).expect("open");
    for body in [
        &br#"{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"t1"}}"#[..],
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

#[test]
fn native_grpc_refusal_keeps_the_exact_trailers_only_wire_contract() {
    use busbar_plugin_abi::records::{Reply, Writer};
    use busbar_plugin_test::PlaneOut;

    let host = harness();
    let port = host
        .open_plane("native-grpc-refusal", CANONICAL)
        .expect("open");
    let mut refusal = Reply::new();
    refusal
        .put_pod_tail(
            plane::tag::REFUSAL,
            &plane::RefusalRec {
                status: 403,
                code: busbar_plugin_abi::fail::refused::R_DENIED,
            },
            b"denied",
        )
        .expect("refusal record");
    let req = request(ROOT_RPC, "POST", "/lf.a2a.v1.A2AService/SendMessage");
    let mut order = Vec::new();
    let mut headers = Vec::new();
    port.render(
        &req,
        plane::RENDER_REFUSAL,
        refusal.as_bytes(),
        &mut |item| match item {
            PlaneOut::Respond { status } => {
                assert_eq!(status, 200);
                order.push("respond");
            }
            PlaneOut::Header(name, value) => {
                headers.push((name.to_owned(), value.to_vec()));
                order.push("header");
            }
            PlaneOut::Trailers => order.push("trailers"),
            PlaneOut::End => order.push("end"),
            _ => panic!("a trailers-only refusal must not emit a body, message or side effect"),
        },
    )
    .expect("native refusal renderer");
    assert_eq!(
        order,
        ["respond", "header", "trailers", "header", "header", "header", "end"]
    );
    assert_eq!(headers, [
        ("content-type".to_owned(), b"application/grpc".to_vec()),
        ("grpc-status".to_owned(), b"7".to_vec()),
        ("grpc-message".to_owned(), b"denied".to_vec()),
        ("grpc-status-details-bin".to_owned(), b"CAcSBmRlbmllZBpRCih0eXBlLmdvb2dsZWFwaXMuY29tL2dvb2dsZS5ycGMuRXJyb3JJbmZvEiUKEVBFUk1JU1NJT05fREVOSUVEEhBhMmEtcHJvdG9jb2wub3Jn".to_vec()),
    ]);
    host.assert_needs_declared("native-grpc-refusal");
}

#[test]
fn native_grpc_refusal_keeps_frozen_status_mapping_and_message_escaping() {
    use busbar_plugin_abi::records::{Reply, Writer};
    use busbar_plugin_test::PlaneOut;

    let host = harness();
    let port = host
        .open_plane("native-grpc-mapping", CANONICAL)
        .expect("open");
    let req = request(ROOT_RPC, "POST", "/lf.a2a.v1.A2AService/SendMessage");
    for (http, expected) in [
        (401, "16"),
        (403, "7"),
        (404, "12"),
        (429, "8"),
        (451, "7"),
        (503, "14"),
    ] {
        let mut refusal = Reply::new();
        refusal
            .put_pod_tail(
                plane::tag::REFUSAL,
                &plane::RefusalRec {
                    status: http,
                    code: busbar_plugin_abi::fail::refused::R_DENIED,
                },
                "a b%é".as_bytes(),
            )
            .expect("refusal record");
        let mut status = None;
        let mut message = None;
        let mut ends = 0;
        port.render(
            &req,
            plane::RENDER_REFUSAL,
            refusal.as_bytes(),
            &mut |item| match item {
                PlaneOut::Respond { status } => assert_eq!(status, 200),
                PlaneOut::Header("grpc-status", value) => {
                    assert!(status.is_none());
                    status = Some(value.to_vec());
                }
                PlaneOut::Header("grpc-message", value) => {
                    assert!(message.is_none());
                    message = Some(value.to_vec());
                }
                PlaneOut::Header("content-type", value) => assert_eq!(value, b"application/grpc"),
                PlaneOut::Header("grpc-status-details-bin", value) => assert!(!value.is_empty()),
                PlaneOut::Trailers => {}
                PlaneOut::End => ends += 1,
                _ => panic!("unexpected native gRPC refusal output"),
            },
        )
        .expect("native renderer");
        assert_eq!(status.as_deref(), Some(expected.as_bytes()));
        assert_eq!(message.as_deref(), Some(&b"a%20b%25%C3%A9"[..]));
        assert_eq!(ends, 1);
    }
    host.assert_needs_declared("native-grpc-mapping");
}

const SEND: &[u8] = br#"{"jsonrpc":"2.0","id":7,"method":"SendMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hello"}]}}}"#;

fn granted() -> busbar_plugin_abi::records::Reply {
    use busbar_plugin_abi::records::Writer;

    let mut answer = busbar_plugin_abi::records::Reply::new();
    answer
        .put_pod(
            plane::tag::ENTITLE_ANS,
            &plane::EntitleAns {
                check: 1,
                granted: 1,
            },
        )
        .expect("grant");
    answer
}

/// A Send to `vendor`, granted by core: evaluates to the session, the plane having asked the trust book (and
/// nothing else) about the agent's card, the book's word still owed.
macro_rules! admitted_send {
    ($port:expr) => {{
        let mut out = Observed::default();
        let mut session = $port
            .request(&request(ROOT_RPC, "POST", "/a2a"), SEND, &mut |item| {
                out.take(item)
            })
            .expect("request");
        assert_eq!(out.grants, [(1, "agent:vendor".to_owned())]);
        let mut asked = Vec::new();
        $port
            .piece(
                &mut session,
                plane::FROM_CORE,
                0,
                plane::P_ENTITLE,
                granted().as_bytes(),
                &mut |item| match item {
                    busbar_plugin_test::PlaneOut::Trust { check, .. } => asked.push(check),
                    _ => panic!("the grant asks the trust book and nothing else"),
                },
            )
            .expect("grant");
        assert_eq!(asked, [gate::GATE]);
        session
    }};
}

/// The book serves the card: the call is forwarded.
macro_rules! forwarded_send {
    ($port:expr) => {{
        let mut session = admitted_send!($port);
        let mut forwards = 0;
        gate!($port, session, Book::Approved, &mut |item| match item {
            busbar_plugin_test::PlaneOut::Forward { .. } => forwards += 1,
            busbar_plugin_test::PlaneOut::Want(..) | busbar_plugin_test::PlaneOut::Audit { .. } => {
            }
            _ => panic!("the book's word forwards the call and does nothing else"),
        });
        assert_eq!(forwards, 1);
        session
    }};
}

/// A2T-CALLGATE, hostile far end: an agent that answers its card with an error page, a document that is no card,
/// a card far larger than a card may be, or a server error is never served. The first three refuse the caller
/// (nothing is sighted, the book is not asked about a card that was not read); the server error is core's to
/// retry or give up on, as for any call. In every case the far end received the one card look and never the
/// call, and the instance serves the next call whose agent answers a good card.
#[test]
fn a_hostile_card_is_never_served_and_the_next_call_still_is() {
    let oversized = vec![b'{'; 300 * 1024];
    let hostile: [(u32, &[u8], Option<&str>); 4] = [
        (
            404,
            br#"{"error":"no card here"}"#,
            Some("the agent answered its card with 404"),
        ),
        (200, b"<html>not a card</html>", None),
        (200, &oversized[..], Some("larger than a card may be")),
        (500, b"upstream-only-detail", None),
    ];
    let host = harness();
    let port = host
        .open_plane("native-hostile-card", CANONICAL)
        .expect("open");
    for (status, card, why) in hostile {
        let mut session = forwarded_send!(port);
        let mut far = FarEnd::default();
        look_with!(port, session, "/peer", Book::Approved, far, status, card);
        port.end(session, &mut |item| far.take(item)).expect("end");
        assert_eq!(
            far.exchanges.len(),
            1,
            "{status}: the card look and never the call"
        );
        assert!(
            far.sights.is_empty() && far.asks.is_empty(),
            "{status}: nothing is sighted"
        );
        if status == 500 {
            assert_eq!(
                far.attempts,
                [(
                    plane::ATT_RETRY,
                    plane::FC_SERVER,
                    0,
                    "the agent's card could not be fetched".to_owned()
                )],
                "a server error is core's to retry"
            );
            assert!(far.statuses.is_empty() && far.body.is_empty() && far.ends == 0);
            continue;
        }
        far.assert_refused("error", 1);
        let body = String::from_utf8_lossy(&far.body);
        assert!(why.is_none_or(|why| body.contains(why)), "{status}: {body}");
        assert!(
            !body.contains("upstream-only"),
            "{status}: the agent's bytes are not relayed"
        );
    }
    let mut session = forwarded_send!(port);
    let mut far = FarEnd::default();
    look!(port, session, "/peer", Book::Approved, far);
    assert!(
        far.call().body.is_some(),
        "a good card is served after the hostile ones"
    );
    host.assert_needs_declared("native-hostile-card");
}

/// A2T-CALLGATE, the negative this suite lacked: with the trust book answering pending or quarantined, the far end
/// receives no call byte. At the gate it receives nothing at all; once the card was looked at and the book distrusts
/// what was sighted, exactly the card look. The caller reads the agent's state, never a fingerprint.
#[test]
fn a_distrusted_agent_receives_no_call_byte_beyond_the_card_look() {
    for book in Book::refused() {
        let host = harness();
        let port = host
            .open_plane("native-distrusted", CANONICAL)
            .expect("open");

        let mut session = admitted_send!(port);
        let mut far = FarEnd::default();
        gate!(port, session, book, &mut |item| far.take(item));
        port.end(session, &mut |item| far.take(item)).expect("end");
        far.assert_refused(book.state(), 0);

        let mut session = forwarded_send!(port);
        let mut far = FarEnd::default();
        look!(port, session, "/peer", book, far);
        port.end(session, &mut |item| far.take(item)).expect("end");
        far.assert_refused(book.state(), 1);
        host.assert_needs_declared("native-distrusted");
    }
}

#[test]
fn extended_card_capability_refusal_is_version_specific() {
    for (method, code, reason) in [
        ("GetExtendedAgentCard", -32004, "UNSUPPORTED_OPERATION"),
        (
            "agent/getAuthenticatedExtendedCard",
            -32007,
            "EXTENDED_AGENT_CARD_NOT_CONFIGURED",
        ),
    ] {
        let body = serde_json::json!({"jsonrpc":"2.0","id":"card","method":method});
        let answer = error(body.to_string().as_bytes(), 400);
        assert_eq!(answer["error"]["code"], code);
        assert_eq!(answer["error"]["data"][0]["reason"], reason);
        assert_eq!(answer["id"], "card");
    }
    for (path, reason) in [
        ("/a2a/extendedAgentCard", "UNSUPPORTED_OPERATION"),
        ("/a2a/v1/card", "EXTENDED_AGENT_CARD_NOT_CONFIGURED"),
    ] {
        let host = harness();
        let port = host.open_plane("extended-card", CANONICAL).expect("open");
        let mut req = request(ROOT_REST, "GET", path);
        req.query = "a2a-version=1.0";
        let mut out = Observed::default();
        let session = port
            .request(&req, &[], &mut |item| out.take(item))
            .expect("request");
        port.end(session, &mut |item| out.take(item)).expect("end");
        let answer = out.json(400);
        assert_eq!(answer["error"]["details"][0]["reason"], reason);
    }
}

#[test]
fn grpc_extended_card_without_capability_is_unimplemented() {
    use busbar_plugin_test::PlaneOut;
    let host = harness();
    let port = host
        .open_plane("extended-card-grpc", CANONICAL)
        .expect("open");
    let req = request(
        ROOT_RPC,
        "POST",
        "/lf.a2a.v1.A2AService/GetExtendedAgentCard",
    );
    let mut status = None;
    let mut ends = 0;
    let mut take = |item| match item {
        PlaneOut::Respond { status } => assert_eq!(status, 200),
        PlaneOut::Header("grpc-status", value) => status = Some(value.to_vec()),
        PlaneOut::Header(_, _) | PlaneOut::Trailers => {}
        PlaneOut::End => ends += 1,
        _ => panic!("an unsupported card must not forward or mutate"),
    };
    let session = port
        .request(&req, &[0, 0, 0, 0, 0], &mut take)
        .expect("request");
    port.end(session, &mut take).expect("end");
    assert_eq!(status.as_deref(), Some(&b"12"[..]));
    assert_eq!(ends, 1);
}

#[test]
fn rest_rejects_unsupported_explicit_versions_in_headers_and_queries() {
    use busbar_plugin_abi::types::{Bytes, Pair, Str};
    let host = harness();
    let port = host
        .open_plane("native-rest-version", CANONICAL)
        .expect("open");
    for version in ["2.0", "10.0", "0.4", "1garbage", "1", "1.", "1.0.extra"] {
        for header in [true, false] {
            let headers = [Pair {
                name: Str::new("A2A-Version"),
                value: Bytes::new(version.as_bytes()),
            }];
            let query = format!("A2A-Version={version}");
            let mut req = request(ROOT_REST, "GET", "/a2a/extendedAgentCard");
            if header {
                req.headers = &headers;
            } else {
                req.query = &query;
            }
            let mut out = Observed::default();
            let session = port
                .request(&req, b"", &mut |item| out.take(item))
                .expect("protocol refusal");
            port.end(session, &mut |item| out.take(item)).unwrap();
            let body = out.json(400);
            assert_eq!(
                body["error"]["details"][0]["reason"], "VERSION_NOT_SUPPORTED",
                "{version}, header={header}"
            );
        }
    }
}

#[test]
fn legacy_rest_paths_and_rpc_methods_keep_their_documented_version_precedence() {
    use busbar_plugin_abi::types::{Bytes, Pair, Str};
    let host = harness();
    let port = host
        .open_plane("native-version-precedence", CANONICAL)
        .unwrap();
    let headers = [Pair {
        name: Str::new("A2A-Version"),
        value: Bytes::new(b"2.0"),
    }];
    for (route, method, path, body, reason) in [
        (
            ROOT_REST,
            "GET",
            "/a2a/v1/card",
            b"".as_slice(),
            "EXTENDED_AGENT_CARD_NOT_CONFIGURED",
        ),
        (
            ROOT_RPC,
            "POST",
            "/a2a",
            br#"{"jsonrpc":"2.0","id":7,"method":"GetExtendedAgentCard"}"#.as_slice(),
            "UNSUPPORTED_OPERATION",
        ),
    ] {
        let mut req = request(route, method, path);
        req.headers = &headers;
        let mut out = Observed::default();
        let session = port
            .request(&req, body, &mut |item| out.take(item))
            .unwrap();
        port.end(session, &mut |item| out.take(item)).unwrap();
        let answer = out.json(400);
        let details = if route == ROOT_RPC {
            &answer["error"]["data"]
        } else {
            &answer["error"]["details"]
        };
        assert_eq!(details[0]["reason"], reason);
    }
}
