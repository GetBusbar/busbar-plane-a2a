// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! An A2A 1.0 call's params are checked against the A2A 1.0 `lf.a2a.v1` proto by the plane itself, before anything
//! is asked of core or relayed to the agent (docs/a2a.md "The error vocabulary"), as the 0.3 ones are against the 0.3
//! schema (params03_tests): a `SendMessage` or `SendStreamingMessage` whose `message` lacks a REQUIRED member (a
//! non-empty `messageId`, a `ROLE_USER`/`ROLE_AGENT` `role`, a non-empty `parts` array of parts), and a `GetTask`
//! whose `historyLength` is not a non-negative int32, are InvalidParams (-32602) on JSON-RPC, INVALID_ARGUMENT
//! (`400`) on HTTP+JSON and gRPC status 3 on gRPC.

use busbar_plugin_sdk::plane::{tag, Respond};
use busbar_plugin_sdk::records::Records;
use sonic_rs::{JsonValueTrait, Value};

use super::parse_once_tests::{plane, Seeded};
use super::Head;
use crate::grpc_model::pb;
use crate::route;
use crate::sunk::Sunk as Reply;

const RPC: &str = "/a2a/agents/vendor";
const REST_SEND: &str = "/a2a/agents/vendor/message:send";
const REST_STREAM: &str = "/a2a/agents/vendor/message:stream";
const GRPC_SEND: &str = "/lf.a2a.v1.A2AService/SendMessage";
const GRPC_STREAM: &str = "/lf.a2a.v1.A2AService/SendStreamingMessage";
const GRPC_GET: &str = "/lf.a2a.v1.A2AService/GetTask";

/// A valid 1.0 message's members; each case below breaks one.
const MESSAGE_ID: &str = r#""messageId":"m-1""#;
const ROLE: &str = r#""role":"ROLE_USER""#;
const PARTS: &str = r#""parts":[{"text":"hi"}]"#;

const V1: &[(&str, &[u8])] = &[("a2a-version", b"1.0")];
const GRPC: &[(&str, &[u8])] = &[("content-type", b"application/grpc")];

/// A request on `route` with `method`, `path`, `query` and `headers`.
struct At<'a> {
    route: u32,
    method: &'a str,
    path: &'a str,
    query: &'a str,
    headers: &'a [(&'a str, &'a [u8])],
}

impl<'a> Head<'a> for At<'a> {
    fn route(&self) -> u32 {
        self.route
    }
    fn flags(&self) -> u32 {
        0
    }
    fn method(&self) -> &'a str {
        self.method
    }
    fn path(&self) -> &'a str {
        self.path
    }
    fn query(&self) -> &'a str {
        self.query
    }
    fn headers(&self) -> impl Iterator<Item = (&'a str, &'a [u8])> {
        self.headers.iter().copied()
    }
}

fn post<'a>(route: u32, path: &'a str, headers: &'a [(&'a str, &'a [u8])]) -> At<'a> {
    At {
        route,
        method: "POST",
        path,
        query: "",
        headers,
    }
}

fn rpc(method: &str, params: &str) -> Vec<u8> {
    format!(r#"{{"jsonrpc":"2.0","id":7,"method":"{method}","params":{params}}}"#).into_bytes()
}

/// A message's params with `members` as its members.
fn message(members: &[&str]) -> String {
    format!(r#"{{"message":{{{}}}}}"#, members.join(","))
}

/// Every `SendMessageRequest` the 1.0 proto refuses: no Message, or a Message missing a REQUIRED member.
fn invalid_params() -> Vec<String> {
    vec![
        r#""not an object""#.to_owned(),
        "[]".to_owned(),
        "{}".to_owned(),
        r#"{"message":"text"}"#.to_owned(),
        r#"{"message":{}}"#.to_owned(),
        // no messageId, an empty one, one that is not a string
        message(&[ROLE, PARTS]),
        message(&[r#""messageId":"""#, ROLE, PARTS]),
        message(&[r#""messageId":7"#, ROLE, PARTS]),
        // no role, ROLE_UNSPECIFIED, a 0.3 spelling, an unknown one
        message(&[MESSAGE_ID, PARTS]),
        message(&[MESSAGE_ID, r#""role":"ROLE_UNSPECIFIED""#, PARTS]),
        message(&[MESSAGE_ID, r#""role":0"#, PARTS]),
        message(&[MESSAGE_ID, r#""role":"user""#, PARTS]),
        message(&[MESSAGE_ID, r#""role":"ROLE_SYSTEM""#, PARTS]),
        // no parts, none, not an array, a part that is not an object, two oneof members, a member of the wrong type
        message(&[MESSAGE_ID, ROLE]),
        message(&[MESSAGE_ID, ROLE, r#""parts":[]"#]),
        message(&[MESSAGE_ID, ROLE, r#""parts":"invalid""#]),
        message(&[MESSAGE_ID, ROLE, r#""parts":["text"]"#]),
        message(&[
            MESSAGE_ID,
            ROLE,
            r#""parts":[{"text":"a","url":"https://example.com/a"}]"#,
        ]),
        message(&[MESSAGE_ID, ROLE, r#""parts":[{"text":"a","data":{"k":1}}]"#]),
        message(&[MESSAGE_ID, ROLE, r#""parts":[{"text":5}]"#]),
    ]
}

/// Messages the proto admits (ProtoJSON's proto field names, an enum by number, null optional members, members it
/// does not name, every part kind): still relayed.
fn valid_params() -> Vec<String> {
    vec![
        message(&[MESSAGE_ID, ROLE, PARTS]),
        message(&[MESSAGE_ID, r#""role":"ROLE_AGENT""#, PARTS]),
        message(&[r#""message_id":"m-1""#, ROLE, PARTS]),
        message(&[MESSAGE_ID, r#""role":1"#, PARTS]),
        message(&[
            MESSAGE_ID,
            ROLE,
            PARTS,
            r#""taskId":null,"contextId":null,"metadata":null"#,
        ]),
        message(&[
            MESSAGE_ID,
            ROLE,
            PARTS,
            r#""_extra_field":"not in the proto""#,
        ]),
        message(&[
            MESSAGE_ID,
            ROLE,
            r#""parts":[{"raw":"aGk=","mediaType":"text/plain"},{"url":"https://example.com/a"},{"data":{"k":1}},{"data":null},{"text":"a","url":null}]"#,
        ]),
    ]
}

/// The status the call answered and the body it answered, if it answered.
fn answered(out: &Reply) -> (Option<u32>, Option<Value>) {
    let status = Records::new(out.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::RESPOND)
        .and_then(|r| r.pod::<Respond>().ok().map(|r| r.status));
    let body = Records::new(out.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::BODY)
        .and_then(|r| sonic_rs::from_slice(r.body).ok());
    (status, body)
}

/// Read `body` sent to `at`: the call must be answered here, nothing asked of core or relayed. The output is
/// returned for the binding's own assertion.
fn answered_here(at: &At<'_>, body: &[u8]) -> Reply {
    let a2a = plane();
    let mut out = Reply::new();
    let call = a2a.read_call(&Seeded, at, body, &mut out).expect("read");
    let shown = String::from_utf8_lossy(body);
    assert!(
        call.responded,
        "refused, never relayed: {} {shown}",
        at.path
    );
    let tags: Vec<u16> = Records::new(out.as_bytes())
        .flatten()
        .map(|r| r.tag)
        .collect();
    assert!(
        !tags.contains(&tag::ENTITLE),
        "nothing asked of core: {shown}"
    );
    assert!(!tags.contains(&tag::FORWARD), "nothing relayed: {shown}");
    out
}

/// A JSON-RPC 1.0 call answered InvalidParams (-32602).
fn refused_rpc(at: &At<'_>, body: &[u8]) {
    let out = answered_here(at, body);
    let (_, answer) = answered(&out);
    let shown = String::from_utf8_lossy(body);
    let code = answer
        .as_ref()
        .and_then(|b| b.get("error"))
        .and_then(|e| e.get("code"))
        .and_then(|c| c.as_i64());
    assert_eq!(code, Some(-32602), "{shown}: {answer:?}");
}

/// An HTTP+JSON 1.0 call answered INVALID_ARGUMENT, `400`.
fn refused_rest(at: &At<'_>, body: &[u8]) {
    let out = answered_here(at, body);
    let (status, answer) = answered(&out);
    let shown = String::from_utf8_lossy(body);
    assert_eq!(status, Some(400), "{shown}");
    let text = answer.unwrap_or_default().to_string();
    assert!(text.contains("INVALID_ARGUMENT"), "{shown}: {text}");
}

/// A gRPC call answered gRPC status 3, INVALID_ARGUMENT.
fn refused_grpc(at: &At<'_>, body: &[u8]) {
    let out = answered_here(at, body);
    assert!(
        out.as_bytes()
            .windows(b"grpc-status3".len())
            .any(|w| w == b"grpc-status3"),
        "{}: grpc-status 3",
        at.path
    );
}

/// Read `body` sent to `at`; the call must go on (not answered here).
fn admitted(at: &At<'_>, body: &[u8]) {
    let a2a = plane();
    let mut out = Reply::new();
    let call = a2a.read_call(&Seeded, at, body, &mut out).expect("read");
    let shown = String::from_utf8_lossy(out.as_bytes());
    assert!(
        !call.responded,
        "{} {}: {shown}",
        at.path,
        String::from_utf8_lossy(body)
    );
}

/// On JSON-RPC every 1.0 send whose params the proto refuses is InvalidParams, and a valid one still goes on.
#[test]
fn an_a2a_1_0_json_rpc_message_with_invalid_params_is_invalid_params() {
    // Each call is read through the plane's request seam ([`Head`]).
    assert_eq!(Head::method(&post(route::AGENT_RPC, RPC, &[])), "POST");
    for method in ["SendMessage", "SendStreamingMessage"] {
        for params in invalid_params() {
            refused_rpc(&post(route::AGENT_RPC, RPC, &[]), &rpc(method, &params));
        }
        refused_rpc(
            &post(route::AGENT_RPC, RPC, &[]),
            format!(r#"{{"jsonrpc":"2.0","id":7,"method":"{method}"}}"#).as_bytes(),
        );
        for params in valid_params() {
            admitted(&post(route::AGENT_RPC, RPC, &[]), &rpc(method, &params));
        }
    }
}

/// The same params on A2A 1.0's HTTP+JSON send routes (the body is the `SendMessageRequest`, a call naming
/// `A2A-Version: 1.0`) are INVALID_ARGUMENT, `400`; valid ones go on.
#[test]
fn an_a2a_1_0_http_json_message_with_invalid_params_is_invalid_argument() {
    // Each call is read through the plane's request seam ([`Head`]).
    assert_eq!(
        Head::path(&post(route::AGENT_REST, REST_SEND, V1)),
        REST_SEND
    );
    for path in [REST_SEND, REST_STREAM] {
        for params in invalid_params().into_iter().filter(|p| p.starts_with('{')) {
            refused_rest(&post(route::AGENT_REST, path, V1), params.as_bytes());
        }
        for params in valid_params() {
            admitted(&post(route::AGENT_REST, path, V1), params.as_bytes());
        }
    }
}

fn framed(message: &impl prost::Message) -> Vec<u8> {
    crate::grpc::frame(&message.encode_to_vec())
}

fn grpc_message(id: &str, role: pb::Role, parts: Vec<pb::Part>) -> pb::SendMessageRequest {
    pb::SendMessageRequest {
        message: Some(pb::Message {
            message_id: id.to_owned(),
            role: role as i32,
            parts,
            ..pb::Message::default()
        }),
        ..pb::SendMessageRequest::default()
    }
}

fn text(t: &str) -> pb::Part {
    pb::Part {
        content: Some(pb::part::Content::Text(t.to_owned())),
        ..pb::Part::default()
    }
}

/// On gRPC the decoded `SendMessageRequest` is judged the same way: an empty `message_id`, a `ROLE_UNSPECIFIED`
/// role or no parts is status 3; a full message goes on.
#[test]
fn an_a2a_1_0_grpc_message_missing_a_required_member_is_invalid_argument() {
    // Each call is read through the plane's request seam ([`Head`]).
    assert_eq!(Head::path(&post(route::GRPC, GRPC_SEND, GRPC)), GRPC_SEND);
    for path in [GRPC_SEND, GRPC_STREAM] {
        for bad in [
            grpc_message("", pb::Role::User, vec![text("hi")]),
            grpc_message("m-1", pb::Role::Unspecified, vec![text("hi")]),
            grpc_message("m-1", pb::Role::User, Vec::new()),
        ] {
            refused_grpc(&post(route::GRPC, path, GRPC), &framed(&bad));
        }
        for good in [
            grpc_message("m-1", pb::Role::User, vec![text("hi")]),
            grpc_message("m-1", pb::Role::Agent, vec![text("a"), text("b")]),
        ] {
            admitted(&post(route::GRPC, path, GRPC), &framed(&good));
        }
    }
}

/// A 1.0 `GetTask` whose `historyLength` is negative or not an int32 is InvalidParams on JSON-RPC, on HTTP+JSON
/// (`GET /tasks/{id}?historyLength=`) and on gRPC; `0`, the int32 maximum and none are accepted.
#[test]
fn an_a2a_1_0_get_task_with_a_negative_history_length_is_invalid_params() {
    // Each call is read through the plane's request seam ([`Head`]).
    assert_eq!(Head::method(&post(route::AGENT_RPC, RPC, &[])), "POST");
    for bad in ["-1", r#""two""#, "1.5", "2147483648", r#""-3""#] {
        let params = format!(r#"{{"id":"t1","historyLength":{bad}}}"#);
        refused_rpc(&post(route::AGENT_RPC, RPC, &[]), &rpc("GetTask", &params));
    }
    for good in ["0", "2147483647", "null", r#""4""#] {
        let params = format!(r#"{{"id":"t1","historyLength":{good}}}"#);
        admitted(&post(route::AGENT_RPC, RPC, &[]), &rpc("GetTask", &params));
    }
    admitted(
        &post(route::AGENT_RPC, RPC, &[]),
        &rpc("GetTask", r#"{"id":"t1"}"#),
    );

    let get = |query| At {
        route: route::AGENT_REST,
        method: "GET",
        path: "/a2a/agents/vendor/tasks/t1",
        query,
        headers: V1,
    };
    for bad in ["historyLength=-1", "historyLength=two"] {
        refused_rest(&get(bad), b"");
    }
    for good in ["historyLength=0", "historyLength=2147483647", ""] {
        admitted(&get(good), b"");
    }

    let grpc_get = |history_length| pb::GetTaskRequest {
        id: "t1".to_owned(),
        history_length,
        ..pb::GetTaskRequest::default()
    };
    refused_grpc(
        &post(route::GRPC, GRPC_GET, GRPC),
        &framed(&grpc_get(Some(-1))),
    );
    for good in [None, Some(0), Some(5)] {
        admitted(&post(route::GRPC, GRPC_GET, GRPC), &framed(&grpc_get(good)));
    }
}

#[test]
fn gateway_rejects_unsupported_part_media_on_each_binding() {
    let params = message(&[
        MESSAGE_ID,
        ROLE,
        r#""parts":[{"text":"ok"},{"raw":"dGNr","mediaType":"application/x-unsupported-tck-type"}]"#,
    ]);
    for (method, rest, grpc) in [
        ("SendMessage", "/a2a/message:send", GRPC_SEND),
        ("SendStreamingMessage", "/a2a/message:stream", GRPC_STREAM),
    ] {
        let out = answered_here(&post(route::ROOT_RPC, "/a2a", &[]), &rpc(method, &params));
        let (_, body) = answered(&out);
        let body = body.expect("JSON-RPC error");
        assert_eq!(body["error"]["code"].as_i64(), Some(-32005));
        assert_eq!(body["id"].as_i64(), Some(7));

        let out = answered_here(&post(route::ROOT_REST, rest, V1), params.as_bytes());
        let (status, body) = answered(&out);
        assert_eq!(status, Some(415));
        assert_eq!(
            body.expect("REST error")["error"]["status"].as_str(),
            Some("INVALID_ARGUMENT")
        );

        let part = pb::Part {
            media_type: "application/x-unsupported-tck-type".to_owned(),
            content: Some(pb::part::Content::Raw(b"tck".to_vec())),
            ..pb::Part::default()
        };
        refused_grpc(
            &post(route::GRPC, grpc, GRPC),
            &framed(&grpc_message("m", pb::Role::User, vec![text("ok"), part])),
        );
    }
}
