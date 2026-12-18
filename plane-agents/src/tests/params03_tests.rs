// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! An A2A 0.3 call's params are checked against the A2A 0.3 schema by the plane itself, before anything is asked
//! of core or relayed to the agent (docs/a2a.md "The error vocabulary"): a `message/send` or `message/stream` whose
//! params are not a `MessageSendParams` holding a `Message` (a string `messageId`, a `user`/`agent` `role`, a
//! non-empty `parts` array of `text`/`file`/`data` parts), and a `tasks/get` whose `historyLength` is not a
//! non-negative integer, are InvalidParams (-32602). These are the cases a2a-tck 0.3 sends
//! (`mandatory/jsonrpc/test_json_rpc_compliance.py::test_rejects_invalid_params`,
//! `test_rejects_invalid_json_rpc_requests`, `mandatory/protocol/test_message_send_method.py::
//! test_message_send_invalid_params`, `optional/features/test_invalid_business_logic.py`,
//! `optional/quality/test_edge_cases.py`).

use busbar_plugin_sdk::plane::{tag, Respond};
use busbar_plugin_sdk::records::Records;
use sonic_rs::{JsonValueTrait, Value};

use super::parse_once_tests::{plane, Seeded};
use super::Head;
use crate::route;
use crate::sunk::Sunk as Reply;

const RPC: &str = "/a2a/agents/vendor";
const REST_SEND: &str = "/a2a/agents/vendor/v1/message:send";
const REST_STREAM: &str = "/a2a/agents/vendor/v1/message:stream";

/// A valid 0.3 message's members; each case below breaks one.
const MESSAGE_ID: &str = r#""messageId":"m-1""#;
const ROLE: &str = r#""role":"user""#;
const PARTS: &str = r#""parts":[{"kind":"text","text":"hi"}]"#;

/// A request on `route` with `method`, `path` and `query`.
struct At<'a> {
    route: u32,
    method: &'a str,
    path: &'a str,
    query: &'a str,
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
        std::iter::empty()
    }
}

/// The status the call answered and the body it answered (a stream's one `data: ` event's JSON), if it answered.
fn answered(out: &Reply) -> (Option<u32>, Option<Value>) {
    let status = Records::new(out.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::RESPOND)
        .and_then(|r| r.pod::<Respond>().ok().map(|r| r.status));
    let body = Records::new(out.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::BODY)
        .and_then(|r| {
            let data = r
                .body
                .strip_prefix(b"data: ")
                .and_then(|e| e.strip_suffix(b"\n\n"))
                .unwrap_or(r.body);
            sonic_rs::from_slice(data).ok()
        });
    (status, body)
}

fn code(body: Option<&Value>) -> Option<i64> {
    body.and_then(|b| b.get("error"))
        .and_then(|e| e.get("code"))
        .and_then(|c| c.as_i64())
}

fn rpc(method: &str, params: &str) -> Vec<u8> {
    format!(r#"{{"jsonrpc":"2.0","id":7,"method":"{method}","params":{params}}}"#).into_bytes()
}

/// A message's params with `members` as its members.
fn message(members: &[&str]) -> String {
    format!(
        r#"{{"message":{{"kind":"message",{}}}}}"#,
        members.join(",")
    )
}

/// Every malformed `MessageSendParams` the kit sends, and the schema's other required members.
fn invalid_params() -> Vec<String> {
    let mut cases = vec![
        // params not an object, or no Message object in it
        r#""not an object""#.to_owned(),
        "[]".to_owned(),
        r#"{"":"not_a_dict"}"#.to_owned(),
        r#"{"message":"text"}"#.to_owned(),
        r#"{"message":{"kind":"message"}}"#.to_owned(),
        // parts not an array, as test_rejects_invalid_params sends it
        r#"{"message":{"parts":"invalid"}}"#.to_owned(),
    ];
    cases.extend([
        message(&[ROLE, PARTS]),
        message(&[r#""messageId":7"#, ROLE, PARTS]),
        message(&[MESSAGE_ID, PARTS]),
        message(&[MESSAGE_ID, r#""role":"system""#, PARTS]),
        message(&[MESSAGE_ID, ROLE]),
        message(&[MESSAGE_ID, ROLE, r#""parts":[]"#]),
        message(&[MESSAGE_ID, ROLE, r#""parts":"invalid""#]),
        message(&[MESSAGE_ID, ROLE, r#""parts":["text"]"#]),
        message(&[
            MESSAGE_ID,
            ROLE,
            r#""parts":[{"type":"unsupported_type","text":"This should be rejected"}]"#,
        ]),
        message(&[MESSAGE_ID, ROLE, r#""parts":[{"kind":"image","text":"x"}]"#]),
        message(&[MESSAGE_ID, ROLE, r#""parts":[{"kind":"text"}]"#]),
        message(&[MESSAGE_ID, ROLE, r#""parts":[{"kind":"file"}]"#]),
        message(&[MESSAGE_ID, ROLE, r#""parts":[{"kind":"data","data":"x"}]"#]),
        message(&[
            MESSAGE_ID,
            ROLE,
            r#""parts":[{"kind":"text","text":"ok"},{"kind":"text"}]"#,
        ]),
    ]);
    cases
}

/// Messages the schema admits, the kit's null optional members and extra members among them: still relayed.
fn valid_params() -> Vec<String> {
    vec![
        message(&[MESSAGE_ID, ROLE, PARTS]),
        message(&[MESSAGE_ID, r#""role":"agent""#, PARTS]),
        // no `kind` on the message (the plane does not ask for more than the kit's cases need)
        format!("{{\"message\":{{{MESSAGE_ID},{ROLE},{PARTS}}}}}"),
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
            r#""_extra_field":"not in the spec""#,
        ]),
        message(&[
            MESSAGE_ID,
            ROLE,
            r#""parts":[{"kind":"file","file":{"name":"t.txt","uri":"invalid://url.com/file.txt"}},{"kind":"data","data":{"k":1}}]"#,
        ]),
    ]
}

/// Read `body` sent to `at`; the call must answer InvalidParams in the binding's spelling of it, asking nothing.
fn refused(at: &At<'_>, body: &[u8], status: u32) {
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
    let (got, answer) = answered(&out);
    assert_eq!(got, Some(status), "{} {shown}", at.path);
    let answer = answer.unwrap_or_default();
    if status == 200 {
        assert_eq!(code(Some(&answer)), Some(-32602), "{shown}: {answer:?}");
    } else {
        let text = answer.to_string();
        assert!(text.contains("INVALID_ARGUMENT"), "{shown}: {text}");
    }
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

fn post(route: u32, path: &str) -> At<'_> {
    At {
        route,
        method: "POST",
        path,
        query: "",
    }
}

/// a2a-tck 0.3 `test_rejects_invalid_params`, `test_rejects_invalid_json_rpc_requests` (params `{"":"not_a_dict"}`),
/// `test_message_send_invalid_params`, `test_missing_required_message_fields`, `test_empty_message_parts`,
/// `test_empty_arrays`, `test_unsupported_part_kind`: on JSON-RPC every one is InvalidParams, answered `200` (a
/// stream verb's as its one event), and a valid message still goes on.
#[test]
fn an_a2a_0_3_json_rpc_message_with_invalid_params_is_invalid_params() {
    // Each call is read through the plane's request seam ([`Head`]).
    assert_eq!(Head::method(&post(route::AGENT_RPC, RPC)), "POST");
    for method in ["message/send", "message/stream"] {
        for params in invalid_params() {
            refused(&post(route::AGENT_RPC, RPC), &rpc(method, &params), 200);
        }
        // No params at all is no MessageSendParams either.
        refused(
            &post(route::AGENT_RPC, RPC),
            format!(r#"{{"jsonrpc":"2.0","id":7,"method":"{method}"}}"#).as_bytes(),
            200,
        );
        for params in valid_params() {
            admitted(&post(route::AGENT_RPC, RPC), &rpc(method, &params));
        }
    }
}

/// The same params on A2A 0.3's HTTP+JSON send routes (the body is the `MessageSendParams`, in the 0.3 JSON data
/// model or the ProtoJSON busbar respells into it) are InvalidParams, as HTTP+JSON states it (`400`).
#[test]
fn an_a2a_0_3_http_json_message_with_invalid_params_is_invalid_params() {
    // Each call is read through the plane's request seam ([`Head`]).
    assert_eq!(Head::path(&post(route::AGENT_REST, REST_SEND)), REST_SEND);
    for path in [REST_SEND, REST_STREAM] {
        for params in invalid_params().into_iter().filter(|p| p.starts_with('{')) {
            refused(&post(route::AGENT_REST, path), params.as_bytes(), 400);
        }
        // ProtoJSON: no message_id, and empty `content`.
        for proto in [
            r#"{"message":{"role":"ROLE_USER","content":[{"text":"hi"}]}}"#,
            r#"{"message":{"message_id":"m-1","role":"ROLE_USER","content":[]}}"#,
        ] {
            refused(&post(route::AGENT_REST, path), proto.as_bytes(), 400);
        }
        for params in valid_params() {
            admitted(&post(route::AGENT_REST, path), params.as_bytes());
        }
        admitted(
            &post(route::AGENT_REST, path),
            br#"{"message":{"message_id":"m-1","role":"ROLE_USER","content":[{"text":"hi"}]}}"#,
        );
    }
}

/// a2a-tck 0.3 `test_boundary_values`: a negative `historyLength` on `tasks/get` is InvalidParams; `0` and a large
/// one are accepted. On JSON-RPC and on 0.3's HTTP+JSON `GET /v1/tasks/{id}?historyLength=`.
#[test]
fn an_a2a_0_3_get_task_with_a_negative_history_length_is_invalid_params() {
    // Each call is read through the plane's request seam ([`Head`]).
    assert_eq!(Head::method(&post(route::AGENT_RPC, RPC)), "POST");
    for bad in ["-1", r#""two""#, "1.5"] {
        let params = format!(r#"{{"id":"t1","historyLength":{bad}}}"#);
        refused(
            &post(route::AGENT_RPC, RPC),
            &rpc("tasks/get", &params),
            200,
        );
    }
    for good in ["0", "2147483647", "null"] {
        let params = format!(r#"{{"id":"t1","historyLength":{good}}}"#);
        admitted(&post(route::AGENT_RPC, RPC), &rpc("tasks/get", &params));
    }
    admitted(
        &post(route::AGENT_RPC, RPC),
        &rpc("tasks/get", r#"{"id":"t1"}"#),
    );

    let get = |query| At {
        route: route::AGENT_REST,
        method: "GET",
        path: "/a2a/agents/vendor/v1/tasks/t1",
        query,
    };
    for bad in ["historyLength=-1", "historyLength=two"] {
        refused(&get(bad), b"", 400);
    }
    for good in ["historyLength=0", "historyLength=2147483647", ""] {
        admitted(&get(good), b"");
    }
}
