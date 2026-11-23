// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The wire faults the A2A TCK (a2aproject/a2a-tck 5996b79, run CF-RUN5) found in the plane, each pinned through
//! the admitted image and its native port:
//! - a gRPC request body is one length-prefixed message (gRPC over HTTP/2): the plane reads the message, not the
//!   prefix, so a `GetTask` reaches its task and a miss is `NOT_FOUND`, never `INTERNAL`;
//! - a JSON-RPC client that joins `/` to the card's `/a2a` url posts to `/a2a/`: that is the JSON-RPC endpoint,
//!   answered (and refused) in JSON-RPC's shape, `-32001` for a missing task and `"jsonrpc":"2.0"` on every error;
//! - a request whose `content-type` is not JSON is `ContentTypeNotSupported`: 415, `-32005`.

mod support;

use busbar_plugin_abi::fail::refused;
use busbar_plugin_abi::plane::{self, tag, RefusalRec};
use busbar_plugin_abi::records::{Reply, Writer};
use busbar_plugin_abi::types::{Bytes, Pair, Str};
use busbar_plugin_test::suites::PlaneIn;
use busbar_plugin_test::PlaneOut;
use support::{harness, request, CANONICAL};

const AGENT_REST: u32 = 4;
const ROOT_RPC: u32 = 5;
const ROOT_REST: u32 = 6;
const GRPC: u32 = 10;

/// `GetTaskRequest { id: "t-1" }` (field 2, length-delimited), as protobuf bytes.
const GET_TASK_T1: &[u8] = &[0x12, 3, b't', b'-', b'1'];

/// `message` as gRPC frames it on the wire: the compression flag `0`, its length (four bytes, big-endian), then it.
fn framed(message: &[u8]) -> Vec<u8> {
    let mut out = vec![0];
    out.extend_from_slice(&u32::try_from(message.len()).unwrap().to_be_bytes());
    out.extend_from_slice(message);
    out
}

fn pair<'a>(name: &'a str, value: &'a [u8]) -> Pair<'a> {
    Pair {
        name: Str::new(name),
        value: Bytes::new(value),
    }
}

/// Everything the plane said, kept whole.
#[derive(Default)]
struct Seen {
    statuses: Vec<u32>,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
    ends: usize,
    lookups: Vec<Vec<u8>>,
    handles: Vec<String>,
    grants: Vec<String>,
}

impl Seen {
    fn take(&mut self, item: PlaneOut<'_>) {
        match item {
            PlaneOut::Respond { status } => self.statuses.push(u32::from(status)),
            PlaneOut::Header(name, value) => self.headers.push((name.to_owned(), value.to_vec())),
            PlaneOut::Body(bytes) => self.body.extend_from_slice(bytes),
            PlaneOut::End => self.ends += 1,
            PlaneOut::Lookup { key, .. } => self.lookups.push(key.to_vec()),
            PlaneOut::Handle(id) => self.handles.push(id.to_owned()),
            PlaneOut::Entitle { grant, .. } => self.grants.push(grant.to_owned()),
            _ => {}
        }
    }

    fn header(&self, name: &str) -> Option<String> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
    }

    fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).expect("the answer is JSON")
    }
}

/// `req` with `body`; then, when the plane looked a task up, core's answer that the caller holds none.
fn run(name: &str, req: &PlaneIn<'_>, body: &[u8]) -> Seen {
    let host = harness();
    let port = host.open_plane(name, CANONICAL).expect("open");
    let mut seen = Seen::default();
    let mut session = port
        .request(req, body, &mut |item| seen.take(item))
        .expect("the request is answered, not a host fault");
    if !seen.lookups.is_empty() {
        port.piece(
            &mut session,
            plane::FROM_CORE,
            0,
            plane::P_LOOKUP,
            &[],
            &mut |item| seen.take(item),
        )
        .expect("lookup miss");
    }
    port.end(session, &mut |item| seen.take(item)).expect("end");
    host.assert_needs_declared(name);
    seen
}

#[test]
fn tck_grpc_get_task_reads_the_framed_message_and_a_miss_is_not_found() {
    // GRPC-ERR-001, CORE-GET-002: the TCK's gRPC client frames the message; the plane read the prefix's 0 as a
    // protobuf tag ("invalid tag value: 0") and answered INTERNAL for every gRPC call.
    let req = request(GRPC, "POST", "/lf.a2a.v1.A2AService/GetTask");
    let seen = run("tck-grpc-get", &req, &framed(GET_TASK_T1));
    assert_eq!(seen.handles, ["t-1"], "the framed message names its task");
    assert_eq!(seen.lookups, [b"task/t-1".to_vec()]);
    assert_eq!(
        seen.statuses,
        [200],
        "gRPC states its error in the trailers"
    );
    assert_eq!(
        seen.header("grpc-status").as_deref(),
        Some("5"),
        "NOT_FOUND"
    );
    assert_eq!(seen.ends, 1);
}

#[test]
fn tck_grpc_a_body_that_is_not_one_uncompressed_message_is_invalid_argument() {
    let short = framed(GET_TASK_T1);
    let mut compressed = framed(GET_TASK_T1);
    compressed[0] = 1;
    let mut two = framed(GET_TASK_T1);
    two.extend_from_slice(&framed(GET_TASK_T1));
    for body in [
        GET_TASK_T1.to_vec(),
        short[..short.len() - 1].to_vec(),
        compressed,
        two,
        Vec::new(),
    ] {
        let req = request(GRPC, "POST", "/lf.a2a.v1.A2AService/GetTask");
        let seen = run("tck-grpc-frame", &req, &body);
        assert!(seen.lookups.is_empty(), "{body:?}: nothing is looked up");
        assert_eq!(
            seen.header("grpc-status").as_deref(),
            Some("3"),
            "{body:?}: INVALID_ARGUMENT"
        );
    }
}

#[test]
fn tck_jsonrpc_posted_to_the_mount_with_a_trailing_slash_is_json_rpc() {
    // JSONRPC-SSE-001/002, JSONRPC-ERR-001/002/003, JSONRPC-FMT-001: the TCK's JSON-RPC client posts to
    // `<card url>/`; the plane took `/a2a/` for an HTTP+JSON route and answered in HTTP+JSON's shape.
    let body = br#"{"jsonrpc":"2.0","id":7,"method":"GetTask","params":{"id":"t-1"}}"#;
    for (route, path) in [(ROOT_REST, "/a2a/"), (AGENT_REST, "/a2a/agents/vendor/")] {
        let seen = run("tck-rpc-slash", &request(route, "POST", path), body);
        assert_eq!(
            seen.handles,
            ["t-1"],
            "{path}: the JSON-RPC request names its task"
        );
        assert_eq!(seen.statuses, [404], "{path}");
        let answer = seen.json();
        assert_eq!(answer["jsonrpc"], "2.0", "{path}: {answer}");
        assert_eq!(answer["id"], 7, "{path}: {answer}");
        assert_eq!(answer["error"]["code"], -32001, "{path}: {answer}");
        assert_eq!(
            answer["error"]["data"][0]["reason"], "TASK_NOT_FOUND",
            "{path}"
        );
        assert!(answer["error"].get("details").is_none(), "{path}: {answer}");
        assert!(answer["error"].get("status").is_none(), "{path}: {answer}");
    }
    // An unknown method there is JSON-RPC's -32601, never HTTP+JSON's "no such method: POST /".
    let seen = run(
        "tck-rpc-slash",
        &request(ROOT_REST, "POST", "/a2a/"),
        br#"{"jsonrpc":"2.0","id":8,"method":"tasks/launch"}"#,
    );
    let answer = seen.json();
    assert_eq!(answer["jsonrpc"], "2.0", "{answer}");
    assert_eq!(answer["error"]["code"], -32601, "{answer}");
    assert_eq!(answer["id"], 8, "{answer}");
}

#[test]
fn tck_a_core_refusal_at_the_slashed_mount_is_rendered_as_json_rpc() {
    let host = harness();
    let port = host
        .open_plane("tck-render-slash", CANONICAL)
        .expect("open");
    let mut refusal = Reply::new();
    refusal
        .put_pod_tail(
            tag::REFUSAL,
            &RefusalRec {
                status: 403,
                code: refused::R_DENIED,
            },
            b"denied",
        )
        .expect("refusal record");
    let mut seen = Seen::default();
    port.render(
        &request(ROOT_REST, "POST", "/a2a/"),
        plane::RENDER_REFUSAL,
        refusal.as_bytes(),
        &mut |item| seen.take(item),
    )
    .expect("render");
    assert_eq!(seen.statuses, [403]);
    let answer = seen.json();
    assert_eq!(answer["jsonrpc"], "2.0", "{answer}");
    assert_eq!(answer["error"]["code"], -32000, "{answer}");
    host.assert_needs_declared("tck-render-slash");
}

#[test]
fn tck_a_body_that_is_not_json_by_its_content_type_is_content_type_not_supported() {
    // HTTP_JSON-STATUS-001 (415), JSONRPC-SSE-002 (-32005): text/plain was taken as JSON and, past the parse,
    // refused for the agent's state (403) or as a parse error (-32700).
    let plain = [pair("content-type", b"text/plain")];
    let rpc = br#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"role":"ROLE_USER","parts":[{"text":"ct"}],"messageId":"m-1"}}}"#;
    let seen = run(
        "tck-content-type",
        &PlaneIn {
            headers: &plain,
            ..request(ROOT_RPC, "POST", "/a2a")
        },
        b"{'jsonrpc': '2.0'}",
    );
    assert_eq!(seen.statuses, [415]);
    let answer = seen.json();
    assert_eq!(answer["jsonrpc"], "2.0", "{answer}");
    assert_eq!(answer["error"]["code"], -32005, "{answer}");
    assert_eq!(
        answer["error"]["data"][0]["reason"],
        "CONTENT_TYPE_NOT_SUPPORTED"
    );
    assert!(seen.grants.is_empty(), "nothing is asked of core for it");

    let rest = br#"{"message":{"role":"ROLE_USER","parts":[{"text":"ct"}],"messageId":"m-2"}}"#;
    let seen = run(
        "tck-content-type",
        &PlaneIn {
            headers: &plain,
            ..request(ROOT_REST, "POST", "/a2a/message:send")
        },
        rest,
    );
    assert_eq!(seen.statuses, [415]);
    let answer = seen.json();
    assert_eq!(answer["error"]["code"], 415, "{answer}");
    assert_eq!(
        answer["error"]["details"][0]["reason"],
        "CONTENT_TYPE_NOT_SUPPORTED"
    );
    assert!(seen.grants.is_empty(), "nothing is asked of core for it");

    // JSON, with or without parameters and in any case, is served as before.
    for value in [
        &b"application/json"[..],
        b"application/json; charset=utf-8",
        b"Application/JSON",
        b"application/a2a+json",
    ] {
        let json = [pair("content-type", value)];
        let seen = run(
            "tck-content-type",
            &PlaneIn {
                headers: &json,
                ..request(ROOT_RPC, "POST", "/a2a")
            },
            rpc,
        );
        assert!(seen.statuses.is_empty(), "{value:?}: not refused");
        assert_eq!(
            seen.grants.len(),
            1,
            "{value:?}: the call asks for its grant"
        );
    }
}
