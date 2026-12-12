// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Targeted unit tests for Single-Ask ABI (`D_SINGLE_ASK`) adoption in `plane-agents`.

use busbar_plugin_sdk::host::{Host, HostFns};
use busbar_plugin_sdk::plane::{self, tag, CandidateTarget};
use busbar_plugin_sdk::records::{tag as generic, Records, U32Rec, Writer};
use busbar_plugin_sdk::typed::plane::Piece;
use busbar_plugin_sdk::types::{Bytes, Slice, Str};

use super::parse_once_tests::{plane, req, Seeded};
use super::trust_gate_tests::a2a;
use super::{
    encode_call, exchange_zero, from_upstream, request_closed, rewrite_submission, Call, Head,
    Look, Stage,
};
use crate::connect::Connect;
use crate::dialect::{BrowserLine, RunExchange, RunSubmission};
use crate::migrate::Mechanism;
use crate::proto::{Binding, Op};
use crate::route;
use crate::sunk::Sunk as Reply;
use crate::task;

#[cfg(feature = "golden")]
extern "C" fn grow_out(
    _ctx: busbar_plugin_sdk::host::Ctx<'_>,
    out: &mut busbar_plugin_sdk::types::RawOut,
    need: usize,
) -> bool {
    busbar_plugin_sdk::plugin::__rt::host::grow(out, need)
}

static HOST: Host = Host::new(
    0,
    HostFns {
        now: None,
        mono: None,
        random: None,
        crypto: None,
        log: None,
        log_level: None,
        #[cfg(feature = "golden")]
        grow: Some(grow_out),
        #[cfg(not(feature = "golden"))]
        grow: None,
        deployment: None,
        service: None,
    },
);

fn head_with(status: u32, content_type: &str) -> Reply {
    let mut head = Reply::new();
    head.put_pod(
        generic::H_STATUS,
        &U32Rec {
            value: status,
            _r: 0,
        },
    )
    .expect("head status");
    head.put_pair(generic::PAIR, "content-type", content_type.as_bytes())
        .expect("content-type");
    head
}

fn coalesce(head: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + head.len() + body.len());
    out.extend_from_slice(
        &u32::try_from(head.len())
            .expect("head fits u32")
            .to_le_bytes(),
    );
    out.extend_from_slice(head);
    out.extend_from_slice(body);
    out
}

fn encode_candidate(protocol: &str, upstream: &str, base_path: &str) -> Reply {
    let target = plane::Target {
        attempt: 1,
        flags: 0,
        protocol: Str::new(protocol),
        member: Str::new(upstream),
        base_path: Str::new(base_path),
        upstream: Str::new(upstream),
        provider: Str::new("a2a"),
        params: Slice::EMPTY,
        admission: Bytes::EMPTY,
    };
    let mut buf = Reply::new();
    plane::encode_candidate_target(&mut *buf, &target).expect("encode candidate");
    buf
}

struct ConnectHead<'a> {
    path: &'a str,
    candidate: Option<CandidateTarget<'a>>,
}

impl<'a> Head<'a> for ConnectHead<'a> {
    fn route(&self) -> u32 {
        route::ADMIN_CONNECT
    }
    fn flags(&self) -> u32 {
        if self.candidate.is_some() {
            plane::RQ_INLINE_TARGET
        } else {
            0
        }
    }
    fn method(&self) -> &'a str {
        "POST"
    }
    fn path(&self) -> &'a str {
        self.path
    }
    fn query(&self) -> &'a str {
        ""
    }
    fn headers(&self) -> impl Iterator<Item = (&'a str, &'a [u8])> {
        std::iter::empty()
    }
    fn candidate_target(&self) -> Option<CandidateTarget<'a>> {
        self.candidate
    }
}

#[cfg(feature = "golden")]
#[test]
fn single_ask_describe_advertises_d_single_ask() {
    use busbar_plugin_sdk::plugin::__rt::{host::OutLease, image::Admitted};
    use busbar_plugin_sdk::types::Status;

    let image = Admitted::linked(&crate::PLUGIN).expect("linked plane");
    let mut lease = OutLease::new(vec![0; 1 << 16], 1 << 16).expect("answer storage");
    assert_eq!(image.describe(&HOST, &mut lease), Status::OK);
    let hits: Vec<usize> = lease.with_answer(|bytes| {
        Records::new(bytes)
            .map(|r| r.expect("framed"))
            .filter(|r| r.tag == tag::D_SINGLE_ASK)
            .map(|r| r.body.len())
            .collect()
    });
    assert_eq!(
        hits,
        vec![0],
        "D_SINGLE_ASK must be advertised once with empty body"
    );
}

#[test]
fn single_ask_local_request_refusal_and_metadata_close_session() {
    let a2a = plane();
    let mut out = Reply::new();
    let call = a2a
        .read_call(
            &Seeded,
            &req(route::AGENT_RPC, "/a2a/agents/unknown"),
            br#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"m","role":"ROLE_USER","parts":[{"text":"hi"}]}}}"#,
            &mut out,
        )
        .expect("unknown agent refused");
    assert!(
        request_closed(&call),
        "local refusal must retire session in request via FINISH_CLOSED"
    );

    let mut out = Reply::new();
    let call = a2a
        .read_call(
            &Seeded,
            &req(
                route::RESOURCE_METADATA,
                crate::card::RESOURCE_METADATA_PATH,
            ),
            &[],
            &mut out,
        )
        .expect("resource metadata answered");
    assert!(
        request_closed(&call),
        "local metadata reply must retire session in request via FINISH_CLOSED"
    );

    let mut out = Reply::new();
    let call = a2a
        .read_call(
            &Seeded,
            &req(route::AGENT_RPC, "/a2a/agents/vendor"),
            br#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"m","role":"ROLE_USER","parts":[{"text":"hi"}]}}}"#,
            &mut out,
        )
        .expect("entitle emitted");
    assert!(
        !request_closed(&call),
        "ENTITLE request must remain open for P_ENTITLE"
    );
}

#[test]
fn single_ask_connect_inline_candidate_and_mismatch_fallback() {
    let a2a = a2a("cert_spki", "5s");
    let matching_raw = encode_candidate("a2a", "vendor", "/agent");
    let matching_rec = Records::new(matching_raw.as_bytes())
        .next()
        .expect("record")
        .expect("valid");
    let matching_cand =
        plane::decode_candidate_target(matching_rec.body).expect("decode matching candidate");

    let mut inline_out = Reply::new();
    let call = a2a
        .read_call(
            &Seeded,
            &ConnectHead {
                path: "/agents/vendor/connect",
                candidate: Some(matching_cand),
            },
            &[],
            &mut inline_out,
        )
        .expect("inline connect");
    assert!(!request_closed(&call));
    let tags: Vec<u16> = Records::new(inline_out.as_bytes())
        .flatten()
        .map(|r| r.tag)
        .collect();
    assert!(tags.contains(&tag::FORWARD));
    assert!(tags.contains(&generic::H_METHOD));
    assert!(tags.contains(&generic::H_PATH));
    let path = Records::new(inline_out.as_bytes())
        .flatten()
        .find(|r| r.tag == generic::H_PATH)
        .and_then(|r| r.text().ok());
    assert_eq!(path, Some("/agent/.well-known/agent-card.json"));

    // Mismatched candidate omits inline upstream records and falls back cleanly to exchange_zero.
    let mismatch_raw = encode_candidate("a2a", "other", "/other");
    let mismatch_rec = Records::new(mismatch_raw.as_bytes())
        .next()
        .expect("record")
        .expect("valid");
    let mismatch_cand =
        plane::decode_candidate_target(mismatch_rec.body).expect("decode mismatch candidate");

    let mut mismatch_out = Reply::new();
    let mut call = a2a
        .read_call(
            &Seeded,
            &ConnectHead {
                path: "/agents/vendor/connect",
                candidate: Some(mismatch_cand),
            },
            &[],
            &mut mismatch_out,
        )
        .expect("mismatch connect");
    assert!(
        !Records::new(mismatch_out.as_bytes())
            .flatten()
            .any(|r| r.tag == generic::H_METHOD || r.tag == generic::H_PATH),
        "mismatched candidate must not emit inline upstream records"
    );
    let mut fallback_out = Reply::new();
    exchange_zero(&mut call, "/fallback", &mut fallback_out).expect("fallback upstream");
    let fallback_path = Records::new(fallback_out.as_bytes())
        .flatten()
        .find(|r| r.tag == generic::H_PATH)
        .and_then(|r| r.text().ok());
    assert_eq!(fallback_path, Some("/fallback/.well-known/agent-card.json"));
}

#[test]
fn single_ask_upstream_emits_up_body_unchanged_only_when_unmodified() {
    let body =
        br#"{"jsonrpc":"2.0","id":7,"method":"message/send","params":{"message":{"role":"user"}}}"#;
    let mut call = Call {
        binding: Binding::JsonRpc,
        op: Op::Send,
        rpc_id: Some("7".to_owned()),
        agent: Some("vendor".to_owned()),
        body: body.to_vec(),
        stage: Stage::Forwarded,
        ..Call::default()
    };

    // Exchange 0 with untouched body emits UP_BODY_UNCHANGED.
    let mut out = Reply::new();
    encode_call(&mut call, "/rpc", &mut out, true).expect("encode unchanged");
    let tags: Vec<u16> = Records::new(out.as_bytes())
        .flatten()
        .map(|r| r.tag)
        .collect();
    assert!(tags.contains(&tag::UP_BODY_UNCHANGED));
    assert!(!tags.contains(&tag::UP_BODY));
    assert_eq!(call.sent_bytes, body.len() as u64);

    // Exchange 1 (opening = false, after live card fetch) must emit UP_BODY, never UP_BODY_UNCHANGED.
    let mut ex1_out = Reply::new();
    encode_call(&mut call, "/rpc", &mut ex1_out, false).expect("encode exchange 1");
    let ex1_tags: Vec<u16> = Records::new(ex1_out.as_bytes())
        .flatten()
        .map(|r| r.tag)
        .collect();
    assert!(ex1_tags.contains(&tag::UP_BODY));
    assert!(!ex1_tags.contains(&tag::UP_BODY_UNCHANGED));

    // After Plane::rewrite mutates the body, exchange 0 must emit UP_BODY, never UP_BODY_UNCHANGED.
    let candidate = br#"{"messages":[{"content":{"message":{"role":"user"}}}]}"#;
    rewrite_submission(&mut call, candidate, &mut Reply::new()).expect("rewrite applied");
    assert!(call.rewrote);
    let mut rewritten_out = Reply::new();
    encode_call(&mut call, "/rpc", &mut rewritten_out, true).expect("encode rewritten");
    let rw_tags: Vec<u16> = Records::new(rewritten_out.as_bytes())
        .flatten()
        .map(|r| r.tag)
        .collect();
    assert!(rw_tags.contains(&tag::UP_BODY));
    assert!(!rw_tags.contains(&tag::UP_BODY_UNCHANGED));
}

#[test]
fn single_ask_coalesced_relayed_unchanged_and_rewritten_parity() {
    let a2a = a2a("cert_spki", "5s");
    let head = head_with(200, "application/json");

    // 1. Unmodified canonical JSON-RPC message reply: coalesced emits CL_BODY_UNCHANGED + FINISH_CLOSED.
    let msg_body = br#"{"id":1,"jsonrpc":"2.0","result":{"message":{"messageId":"m1","parts":[{"text":"hello"}],"role":"ROLE_AGENT"}}}"#;
    let combined = coalesce(head.as_bytes(), msg_body);
    let mut call = Call {
        binding: Binding::JsonRpc,
        v1: true,
        op: Op::Send,
        agent: Some("vendor".to_owned()),
        rpc_id: Some("1".to_owned()),
        ids: Some(task::Ids::fresh("ours-1".to_owned())),
        stage: Stage::Forwarded,
        ..Call::default()
    };
    let mut out = Reply::new();
    let closed = a2a
        .read_piece(
            &HOST,
            &mut call,
            Piece {
                from: plane::FROM_UPSTREAM,
                exchange: 0,
                flags: plane::P_HEAD | plane::P_BODY | plane::P_END,
                bytes: &combined,
            },
            &mut out,
        )
        .expect("coalesced unchanged");
    assert!(closed, "completed unary RPC reply must close session");
    let tags: Vec<u16> = Records::new(out.as_bytes())
        .flatten()
        .map(|r| r.tag)
        .collect();
    assert!(tags.contains(&tag::RESPOND));
    assert!(tags.contains(&tag::CL_BODY_UNCHANGED));
    assert!(!tags.contains(&tag::BODY));
    assert!(tags.contains(&tag::END));

    // 2. Task-creating reply rewritten from far-1 to ours-1: matches split byte-for-byte.
    let task_body = br#"{"jsonrpc":"2.0","id":1,"result":{"task":{"id":"far-1","contextId":"ctx-1","status":{"state":"TASK_STATE_COMPLETED"}}}}"#;
    let combined_task = coalesce(head.as_bytes(), task_body);
    let make_task_call = || Call {
        binding: Binding::JsonRpc,
        v1: true,
        op: Op::Send,
        agent: Some("vendor".to_owned()),
        rpc_id: Some("1".to_owned()),
        ids: Some(task::Ids::fresh("ours-1".to_owned())),
        stage: Stage::Forwarded,
        ..Call::default()
    };
    let mut split_call = make_task_call();
    let mut split_out = Reply::new();
    from_upstream(
        &HOST,
        &mut split_call,
        plane::P_HEAD,
        head.as_bytes(),
        &mut split_out,
    )
    .expect("split head");
    from_upstream(
        &HOST,
        &mut split_call,
        plane::P_BODY,
        task_body,
        &mut split_out,
    )
    .expect("split body");
    from_upstream(&HOST, &mut split_call, plane::P_END, &[], &mut split_out).expect("split end");

    let mut coalesced_call = make_task_call();
    let mut coalesced_out = Reply::new();
    let closed = a2a
        .read_piece(
            &HOST,
            &mut coalesced_call,
            Piece {
                from: plane::FROM_UPSTREAM,
                exchange: 0,
                flags: plane::P_HEAD | plane::P_BODY | plane::P_END,
                bytes: &combined_task,
            },
            &mut coalesced_out,
        )
        .expect("coalesced rewritten");
    assert!(closed, "fresh task STORE reply has no pending CAS commit");
    assert_eq!(coalesced_out.as_bytes(), split_out.as_bytes());
    assert!(Records::new(coalesced_out.as_bytes())
        .flatten()
        .any(|r| r.tag == tag::BODY));
    assert!(!Records::new(coalesced_out.as_bytes())
        .flatten()
        .any(|r| r.tag == tag::CL_BODY_UNCHANGED));

    // 3. Streaming SSE piece without P_END keeps session open (never FINISH_CLOSED mid-stream).
    let sse_head = head_with(200, "text/event-stream");
    let sse_chunk =
        b"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"statusUpdate\":{\"taskId\":\"far-1\",\"status\":{\"state\":\"TASK_STATE_WORKING\"}}}}\n\n";
    let sse_combined = coalesce(sse_head.as_bytes(), sse_chunk);
    let mut stream_call = Call {
        binding: Binding::JsonRpc,
        v1: true,
        op: Op::Stream,
        agent: Some("vendor".to_owned()),
        rpc_id: Some("1".to_owned()),
        ids: Some(task::Ids::fresh("ours-1".to_owned())),
        stage: Stage::Forwarded,
        ..Call::default()
    };
    let mut stream_out = Reply::new();
    let closed = a2a
        .read_piece(
            &HOST,
            &mut stream_call,
            Piece {
                from: plane::FROM_UPSTREAM,
                exchange: 0,
                flags: plane::P_HEAD | plane::P_BODY,
                bytes: &sse_combined,
            },
            &mut stream_out,
        )
        .expect("coalesced sse start");
    assert!(!closed, "streaming SSE without P_END must stay open");

    // 4. Existing-task CAS COMMIT keeps session open until P_COMMITTED arrives.
    let key = "task/ours-2";
    let previous = format!("{key}vendor\nworking\x1f41\x1fctx-2\nfar-2");
    let update_body = br#"{"jsonrpc":"2.0","id":2,"result":{"task":{"id":"far-2","contextId":"ctx-2","status":{"state":"TASK_STATE_COMPLETED"}}}}"#;
    let combined_update = coalesce(head.as_bytes(), update_body);
    let mut cas_call = Call {
        binding: Binding::JsonRpc,
        v1: true,
        op: Op::GetTask,
        agent: Some("vendor".to_owned()),
        task: Some("ours-2".to_owned()),
        rpc_id: Some("2".to_owned()),
        ids: Some(task::Ids::held("ours-2".to_owned(), "far-2".to_owned())),
        held_state: Some("working"),
        held_context: Some("ctx-2".to_owned()),
        held_record: Some(previous.into_bytes()),
        stage: Stage::Forwarded,
        ..Call::default()
    };
    let mut cas_out = Reply::new();
    let closed = a2a
        .read_piece(
            &HOST,
            &mut cas_call,
            Piece {
                from: plane::FROM_UPSTREAM,
                exchange: 0,
                flags: plane::P_HEAD | plane::P_BODY | plane::P_END,
                bytes: &combined_update,
            },
            &mut cas_out,
        )
        .expect("coalesced cas update");
    assert!(
        !closed,
        "pending CAS COMMIT must keep session open for P_COMMITTED"
    );
    assert!(!cas_call.pending_records.is_empty());
}

#[test]
fn single_ask_coalesced_look_upstream_and_connect_piece_parity() {
    let a2a = a2a("cert_spki", "5s");
    let head = head_with(200, "application/json");
    let card = br#"{"name":"Vendor","version":"1.0"}"#;
    let combined = coalesce(head.as_bytes(), card);
    let fixed_hash = |_: &[u8]| Ok([0xabu8; 32]);

    let make_look_call = || Call {
        agent: Some("vendor".to_owned()),
        stage: Stage::Forwarded,
        look: Some(Look::call(Mechanism::CertSpki)),
        ..Call::default()
    };
    let mut split_call = make_look_call();
    let mut split_out = Reply::new();
    a2a.look_upstream(
        &mut split_call,
        plane::P_HEAD,
        head.as_bytes(),
        &mut split_out,
        &fixed_hash,
    )
    .expect("split head");
    a2a.look_upstream(
        &mut split_call,
        plane::P_BODY | plane::P_END,
        card,
        &mut split_out,
        &fixed_hash,
    )
    .expect("split body+end");

    let mut coalesced_call = make_look_call();
    let mut coalesced_out = Reply::new();
    a2a.look_upstream(
        &mut coalesced_call,
        plane::P_HEAD | plane::P_BODY | plane::P_END,
        &combined,
        &mut coalesced_out,
        &fixed_hash,
    )
    .expect("coalesced look");
    assert_eq!(coalesced_out.as_bytes(), split_out.as_bytes());
    assert!(Records::new(coalesced_out.as_bytes())
        .flatten()
        .any(|r| r.tag == tag::SIGHT));

    // Coalesced connect_piece on 404 card error matches split and retires session.
    let err_head = head_with(404, "text/plain");
    let err_combined = coalesce(err_head.as_bytes(), b"missing");
    let make_connect_call = || Call {
        agent: Some("vendor".to_owned()),
        stage: Stage::Connecting,
        connect: Some(
            Connect::start(&mut Reply::new(), "vendor")
                .expect("start")
                .pinned(Mechanism::CertSpki),
        ),
        ..Call::default()
    };
    let mut split_conn = make_connect_call();
    let mut split_conn_out = Reply::new();
    from_upstream(
        &HOST,
        &mut split_conn,
        plane::P_HEAD,
        err_head.as_bytes(),
        &mut split_conn_out,
    )
    .expect("split conn head");
    from_upstream(
        &HOST,
        &mut split_conn,
        plane::P_BODY | plane::P_END,
        b"missing",
        &mut split_conn_out,
    )
    .expect("split conn end");

    let mut coal_conn = make_connect_call();
    let mut coal_conn_out = Reply::new();
    let closed = a2a
        .read_piece(
            &HOST,
            &mut coal_conn,
            Piece {
                from: plane::FROM_UPSTREAM,
                exchange: 0,
                flags: plane::P_HEAD | plane::P_BODY | plane::P_END,
                bytes: &err_combined,
            },
            &mut coal_conn_out,
        )
        .expect("coalesced conn");
    assert!(closed, "completed connect failure must close session");
    assert_eq!(coal_conn_out.as_bytes(), split_conn_out.as_bytes());
}

#[test]
fn single_ask_coalesced_ag_ui_run_exchange_matches_split() {
    let run_wire = include_bytes!("../dialect/ag_ui/fixtures/run.json");
    let events_wire = include_bytes!("../dialect/ag_ui/fixtures/events.sse");
    let head = head_with(200, "text/event-stream; charset=utf-8");
    let combined = coalesce(head.as_bytes(), events_wire);

    let mut req_unchanged = Reply::new();
    let mut coalesced = RunExchange::open_with(
        RunSubmission::parse(run_wire).expect("run"),
        BrowserLine::Run,
        "/backend",
        true,
        true,
        &mut req_unchanged,
    )
    .expect("open unchanged");
    assert!(Records::new(req_unchanged.as_bytes())
        .flatten()
        .any(|r| r.tag == tag::UP_BODY_UNCHANGED));
    assert!(!Records::new(req_unchanged.as_bytes())
        .flatten()
        .any(|r| r.tag == tag::UP_BODY));

    let mut split = RunExchange::open_with(
        RunSubmission::parse(run_wire).expect("run"),
        BrowserLine::Run,
        "/backend",
        true,
        false,
        &mut Reply::new(),
    )
    .expect("open split");

    let mut split_out = Reply::new();
    split
        .piece(plane::P_HEAD, head.as_bytes(), &mut split_out)
        .expect("split head");
    assert!(!split.is_closed());
    split
        .piece(plane::P_BODY | plane::P_END, events_wire, &mut split_out)
        .expect("split body+end");
    assert!(split.is_closed());

    let mut coalesced_out = Reply::new();
    coalesced
        .piece(
            plane::P_HEAD | plane::P_BODY | plane::P_END,
            &combined,
            &mut coalesced_out,
        )
        .expect("coalesced run");
    assert!(coalesced.is_closed());
    assert_eq!(coalesced_out.as_bytes(), split_out.as_bytes());
}

#[path = "session_edge_tests.rs"]
mod session_edge_tests;
