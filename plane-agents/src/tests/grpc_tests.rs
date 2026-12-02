// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::sunk::Sunk as Reply;
use busbar_plugin_sdk::plane::tag;
use busbar_plugin_sdk::records::Records;

#[test]
fn c_plane_trailers_refusal_has_no_body() {
    let mut out = Reply::new();
    super::refuse(&mut out, &crate::proto::RpcFail::refused(403, "denied")).expect("refusal");
    let details = Records::new(out.as_bytes())
        .flatten()
        .find_map(|r| {
            r.pair()
                .ok()
                .filter(|(name, _)| *name == "grpc-status-details-bin")
                .map(|(_, value)| value)
        })
        .expect("status details");
    // google.rpc.Status(7, "denied", Any(ErrorInfo(PERMISSION_DENIED, a2a-protocol.org))).
    assert_eq!(details, b"CAcSBmRlbmllZBpRCih0eXBlLmdvb2dsZWFwaXMuY29tL2dvb2dsZS5ycGMuRXJyb3JJbmZvEiUKEVBFUk1JU1NJT05fREVOSUVEEhBhMmEtcHJvdG9jb2wub3Jn");
    let tags: Vec<_> = Records::new(out.as_bytes())
        .map(|r| r.expect("record").tag)
        .collect();
    assert_eq!(
        tags,
        [
            tag::RESPOND,
            busbar_plugin_sdk::records::tag::PAIR,
            tag::TRAILERS,
            busbar_plugin_sdk::records::tag::PAIR,
            busbar_plugin_sdk::records::tag::PAIR,
            busbar_plugin_sdk::records::tag::PAIR,
            tag::END
        ]
    );
}

#[test]
fn c_plane_trailers_status_matches_frozen_mapping() {
    for (http, code) in [
        (401, 16),
        (403, 7),
        (404, 12),
        (429, 8),
        (451, 7),
        (503, 14),
        (504, 4),
    ] {
        assert_eq!(
            super::code(&crate::proto::RpcFail::refused(http, "denied")),
            code
        );
    }
    assert_eq!(super::message("a b%é"), "a%20b%25%C3%A9");
}

#[test]
fn a_status_alone_picks_the_error_it_stands_for() {
    for (status, code, http) in [
        (3, -32602, 400),
        (5, -32001, 404),
        (9, -32002, 409),
        (12, -32004, 400),
        (13, -32603, 500),
    ] {
        let fail = super::status_fail(status, "refused").expect("a failure");
        assert_eq!((fail.code, fail.http), (code, http), "{status}");
    }
    for (status, http) in [(4, 504), (7, 403), (8, 429), (14, 503), (16, 401)] {
        let fail = super::status_fail(status, "refused").expect("a failure");
        assert_eq!(fail.code, crate::proto::CODE_REFUSED, "{status}");
        assert_eq!(fail.http, http, "{status}");
        assert_eq!(super::code(&fail), status, "a refusal keeps its status");
    }
    assert!(super::status_fail(0, "").is_none());
}

#[test]
fn rpc_errors_supply_canonical_grpc_reasons() {
    for (code, status, reason) in [
        (-32005, 3, "CONTENT_TYPE_NOT_SUPPORTED"),
        (-32007, 9, "EXTENDED_AGENT_CARD_NOT_CONFIGURED"),
        (-32008, 9, "EXTENSION_SUPPORT_REQUIRED"),
        (-32009, 12, "VERSION_NOT_SUPPORTED"),
        (-32601, 12, "METHOD_NOT_FOUND"),
        (-32500, 13, "INTERNAL"),
    ] {
        let bytes = format!(
            r#"{{"error":{{"code":{code},"message":"refused","data":[{{"reason":"UPSTREAM_REASON"}}]}}}}"#
        );
        let fail =
            super::answer(crate::proto::Op::Send, bytes.as_bytes()).expect_err("an error answer");
        assert_eq!(
            (fail.code, super::code(&fail), fail.reason),
            (code, status, reason)
        );
        assert_eq!(fail.message, "refused");
    }
}

/// A2A v1.0 section 5.4 (GRPC-ERR-002): each A2A error's gRPC status.
#[test]
fn tck_a2a_errors_keep_the_spec_grpc_status() {
    use crate::proto::RpcFail;
    let of = |code: i64| {
        let mut fail = RpcFail::refused(500, "x");
        fail.code = code;
        super::code(&fail)
    };
    for (code, status) in [
        (-32001, 5),
        (-32002, 9),
        (-32003, 12),
        (-32004, 12),
        (-32005, 3),
        (-32006, 13),
        (-32007, 9),
        (-32008, 9),
        (-32009, 12),
    ] {
        assert_eq!(of(code), status, "{code}");
    }
    assert_eq!(super::code(&RpcFail::push_not_supported("x")), 12);
}

#[test]
fn a_legacy_method_name_is_no_grpc_method() {
    use crate::proto::Op;
    assert_eq!(super::op("SendMessage"), Some(Op::Send));
    for name in ["message/send", "tasks/get", "tasks/list", "Nope"] {
        assert_eq!(super::op(name), None, "{name}");
        let path = format!("{}{name}", super::SERVICE);
        let fail = super::compose(&path, &super::frame(&[])).expect_err(name);
        assert_eq!(fail.code, -32601, "{name}");
    }
}

#[test]
fn an_answer_that_names_no_task_or_artifact_is_invalid() {
    use crate::proto::Op;
    for (op, result) in [
        (Op::GetTask, "{}"),
        (Op::CancelTask, r#"{"id":""}"#),
        (Op::Send, r#"{"task":{}}"#),
        (Op::Send, "{}"),
        (Op::Stream, r#"{"task":{"id":7}}"#),
        (
            Op::Stream,
            r#"{"artifactUpdate":{"taskId":"t","contextId":"c"}}"#,
        ),
    ] {
        let body = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#);
        let fail = super::answer(op, body.as_bytes()).expect_err(result);
        assert_eq!(fail.reason, "INVALID_AGENT_RESPONSE", "{result}");
    }
}

#[test]
fn a_null_optional_member_is_its_default() {
    use crate::proto::Op;
    let answer = br#"{"jsonrpc":"2.0","id":1,"result":{"task":{"id":"t","contextId":null,"status":{"state":"TASK_STATE_COMPLETED"},"artifacts":[{"artifactId":"a","name":null,"description":null,"parts":[{"text":"x","filename":null,"mediaType":null}]}]}}}"#;
    let bytes = super::answer(Op::Send, answer).expect("nulls are absent");
    let back = super::answer_message(Op::Send, &bytes).expect("a task");
    assert_eq!(
        back["task"]["artifacts"][0]["parts"][0]["text"].as_str(),
        Some("x")
    );

    let list = br#"{"tasks":[],"nextPageToken":null,"pageSize":null,"totalSize":null}"#;
    assert!(super::answer(Op::ListTasks, list).is_ok());
    let request = br#"{"message":{"messageId":"m","contextId":null,"role":"ROLE_USER","parts":[{"text":"x"}]},"configuration":{"returnImmediately":null}}"#;
    assert!(super::request_frame(Op::Send, request).is_ok());
}

#[test]
fn an_integer_past_2_53_is_the_nearest_double() {
    use crate::proto::Op;
    for number in [
        "1766448000000000000",
        "-9007199254740993",
        "18446744073709551615",
    ] {
        let answer = format!(
            r#"{{"result":{{"message":{{"messageId":"m","role":"ROLE_AGENT","parts":[{{"text":"x"}}],"metadata":{{"n":{number}}}}}}}}}"#
        );
        let bytes = super::answer(Op::Send, answer.as_bytes()).expect(number);
        let back = super::answer_message(Op::Send, &bytes).expect(number);
        let nearest: f64 = number.parse().expect("a number");
        assert_eq!(
            back["message"]["metadata"]["n"].as_f64(),
            Some(nearest),
            "{number}"
        );
    }
}

#[path = "grpc_bound_tests.rs"]
mod grpc_bound_tests;
