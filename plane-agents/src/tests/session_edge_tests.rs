// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Edge cases of one session: ambiguous requests, refusal framing, late state and answers in an unexpected form.

use busbar_plugin_sdk::host::{Host, HostFns};
use busbar_plugin_sdk::plane::{self, tag, Respond};
use busbar_plugin_sdk::records::{tag as generic, Records, U32Rec, Writer};

use super::super::parse_once_tests::{plane, req, Seeded};
use super::super::{
    connect_answered, encode_call, from_upstream, record_task, reject, rewrite_submission, Call,
    Head, PendingRecord, Stage,
};
use crate::leg::{self, Leg};
use crate::proto::{Binding, Op};
use crate::sunk::Sunk as Reply;
use crate::{dialect::BrowserLine, json, route, task};

static HOST: Host = Host::new(
    0,
    HostFns {
        now: None,
        mono: None,
        random: None,
        crypto: None,
        log: None,
        log_level: None,
        grow: None,
        deployment: None,
        service: None,
    },
);

const RPC: &str = "/a2a/agents/vendor";

struct Rest<'a> {
    method: &'a str,
    path: &'a str,
    query: &'a str,
}

impl<'a> Head<'a> for Rest<'a> {
    fn route(&self) -> u32 {
        route::AGENT_REST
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
        std::iter::once(("a2a-version", b"1.0".as_slice()))
    }
}

fn tags(out: &Reply) -> Vec<u16> {
    Records::new(out.as_bytes())
        .flatten()
        .map(|r| r.tag)
        .collect()
}

fn status(out: &Reply) -> Option<u32> {
    Records::new(out.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::RESPOND)
        .and_then(|r| r.pod::<Respond>().ok().map(|r| r.status))
}

fn pair(out: &Reply, name: &str) -> Option<String> {
    Records::new(out.as_bytes())
        .flatten()
        .filter(|r| r.tag == generic::PAIR)
        .filter_map(|r| r.pair().ok())
        .find(|(key, _)| *key == name)
        .map(|(_, value)| String::from_utf8_lossy(value).into_owned())
}

fn body(out: &Reply) -> String {
    let bytes: Vec<u8> = Records::new(out.as_bytes())
        .flatten()
        .filter(|r| r.tag == tag::BODY)
        .flat_map(|r| r.body.to_vec())
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn audits(out: &Reply) -> Vec<u32> {
    Records::new(out.as_bytes())
        .flatten()
        .filter(|r| r.tag == tag::AUDIT)
        .filter_map(|r| r.pod_tail::<plane::AuditRec>().ok().map(|(a, _)| a.verdict))
        .collect()
}

fn head_of(status: u32, content_type: &str) -> Reply {
    let mut head = Reply::new();
    head.put_pod(
        generic::H_STATUS,
        &U32Rec {
            value: status,
            _r: 0,
        },
    )
    .expect("status");
    head.put_pair(generic::PAIR, "content-type", content_type.as_bytes())
        .expect("content-type");
    head
}

/// The whole of one agent answer, in three pieces.
fn answered(call: &mut Call, status: u32, content_type: &str, body: &[u8]) -> Reply {
    let head = head_of(status, content_type);
    let mut out = Reply::new();
    for (flags, bytes) in [
        (plane::P_HEAD, head.as_bytes()),
        (plane::P_BODY, body),
        (plane::P_END, b"".as_slice()),
    ] {
        from_upstream(&HOST, call, flags, bytes, &mut out).expect("a piece");
    }
    out
}

fn forwarded(binding: Binding, op: Op) -> Call {
    Call {
        binding,
        v1: true,
        op,
        agent: Some("vendor".to_owned()),
        rpc_id: (binding != Binding::Rest).then(|| "1".to_owned()),
        ids: Some(task::Ids::fresh("ours-1".to_owned())),
        stage: Stage::Forwarded,
        ..Call::default()
    }
}

#[test]
fn a_request_that_repeats_a_member_is_refused_on_every_leg() {
    let message = r#"{"messageId":"m","role":"ROLE_USER","parts":[{"text":"a","text":"b"}]}"#;
    let parts = r#"{"messageId":"m","role":"ROLE_USER","parts":[{"text":"a"}],"parts":[{"text":"b"},{"text":"c"}]}"#;
    let mut bodies: Vec<String> = [message, parts]
        .iter()
        .flat_map(|message| {
            ["SendMessage", "SendStreamingMessage"].map(|method| {
                format!(
                    r#"{{"jsonrpc":"2.0","id":7,"method":"{method}","params":{{"message":{message}}}}}"#
                )
            })
        })
        .collect();
    bodies.push(
        r#"{"jsonrpc":"2.0","id":7,"method":"CreateTaskPushNotificationConfig","params":{"taskId":"t","url":"https://a.example/","url":"https://b.example/"}}"#
            .to_owned(),
    );
    for sent in bodies {
        let mut out = Reply::new();
        let call = plane()
            .read_call(
                &Seeded,
                &req(route::AGENT_RPC, RPC),
                sent.as_bytes(),
                &mut out,
            )
            .expect("read");
        assert!(call.responded, "{sent}");
        assert!(
            body(&out).contains("repeats a member name"),
            "{}",
            body(&out)
        );
    }
}

#[test]
fn a_legacy_body_that_hides_a_member_in_its_other_spelling_is_not_relayed() {
    let path = "/a2a/agents/vendor/v1/message:send";
    for sent in [
        r#"{"message":{"messageId":"m","role":"user","content":[{"text":"a"}],"parts":[{"kind":"text","text":"b"}]}}"#,
        r#"{"message":{"messageId":"m","role":"user","parts":[{"kind":"text","text":"b"}]},"configuration":{"push_notification":{"url":"https://a.example/"}}}"#,
    ] {
        let mut out = Reply::new();
        let call = plane()
            .read_call(
                &Seeded,
                &req(route::AGENT_REST, path),
                sent.as_bytes(),
                &mut out,
            )
            .expect("read");
        // An inline callback is judged once the caller is entitled, and never forwarded.
        assert!(call.responded || call.callback.is_some(), "{sent}");
        assert!(!tags(&out).contains(&tag::FORWARD));
    }
}

#[test]
fn a_bad_streaming_call_is_refused_as_the_stream_it_asked_for() {
    for (method, content_type) in [
        ("message/stream", "text/event-stream"),
        ("message/send", "application/json"),
    ] {
        let sent = format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"{method}","params":{{"message":{{"taskId":7}}}}}}"#
        );
        let mut out = Reply::new();
        let call = plane()
            .read_call(
                &Seeded,
                &req(route::AGENT_RPC, RPC),
                sent.as_bytes(),
                &mut out,
            )
            .expect("read");
        assert!(call.responded);
        assert_eq!(pair(&out, "content-type").as_deref(), Some(content_type));
    }
}

#[test]
fn a_request_id_of_any_size_is_echoed_as_written() {
    const ID: &str = "123456789012345678901234567890";
    let refused =
        format!(r#"{{"jsonrpc":"2.0","id":{ID},"method":"GetTask","params":{{"id":5}}}}"#);
    let mut out = Reply::new();
    plane()
        .read_call(
            &Seeded,
            &req(route::AGENT_RPC, RPC),
            refused.as_bytes(),
            &mut out,
        )
        .expect("read");
    assert!(
        body(&out).contains(&format!(r#""id":{ID}"#)),
        "{}",
        body(&out)
    );

    let read = format!(r#"{{"jsonrpc":"2.0","id":{ID},"method":"GetTask","params":{{"id":"t"}}}}"#);
    let call = plane()
        .read_call(
            &Seeded,
            &req(route::AGENT_RPC, RPC),
            read.as_bytes(),
            &mut Reply::new(),
        )
        .expect("read");
    assert_eq!(call.rpc_id.as_deref(), Some(ID));
    let echoed = call.rpc_id_value().expect("an id");
    assert_eq!(json::to_string(&echoed).expect("JSON"), ID);
}

#[test]
fn a_query_no_hook_is_lent_is_not_sent_on() {
    let path = "/a2a/agents/vendor/tasks/t:cancel";
    for (sent, tail) in [
        ("{}", "/tasks/t:cancel"),
        ("", "/tasks/t:cancel?note=secret&historyLength=4"),
    ] {
        let head = Rest {
            method: "POST",
            path,
            query: "note=secret&historyLength=4",
        };
        let call = plane()
            .read_call(&Seeded, &head, sent.as_bytes(), &mut Reply::new())
            .expect("read");
        assert_eq!(call.tail, tail, "{sent:?}");
    }
    let head = Rest {
        method: "GET",
        path: "/a2a/agents/vendor/tasks/t",
        query: "note=secret&historyLength=4",
    };
    let call = plane()
        .read_call(&Seeded, &head, b"{}", &mut Reply::new())
        .expect("read");
    assert_eq!(call.tail, "/tasks/t?historyLength=4");
}

#[test]
fn an_unreached_submission_states_its_refusal_to_the_output_gate() {
    for screened in [false, true] {
        let mut call = Call {
            screen_output: screened,
            ..forwarded(Binding::JsonRpc, Op::Send)
        };
        let mut out = Reply::new();
        reject(&HOST, &mut call, &[], &mut out).expect("rejected");
        assert_eq!(status(&out), Some(503));
        let outputs = tags(&out).into_iter().filter(|t| *t == tag::OUTPUT).count();
        assert_eq!(outputs, usize::from(screened));
    }
}

#[test]
fn a_screened_answer_is_never_stated_unchanged() {
    const ANSWER: &[u8] = br#"{"id":1,"jsonrpc":"2.0","result":{"message":{"messageId":"m1","parts":[{"text":"hello"}],"role":"ROLE_AGENT"}}}"#;
    let head = head_of(200, "application/json");
    let mut whole = u32::try_from(head.as_bytes().len())
        .expect("short")
        .to_le_bytes()
        .to_vec();
    whole.extend_from_slice(head.as_bytes());
    whole.extend_from_slice(ANSWER);
    for screened in [false, true] {
        let mut call = Call {
            screen_output: screened,
            ..forwarded(Binding::JsonRpc, Op::Send)
        };
        let mut out = Reply::new();
        from_upstream(
            &HOST,
            &mut call,
            plane::P_HEAD | plane::P_BODY | plane::P_END,
            &whole,
            &mut out,
        )
        .expect("one coalesced piece");
        assert_eq!(tags(&out).contains(&tag::CL_BODY_UNCHANGED), !screened);
        assert_eq!(tags(&out).contains(&tag::BODY), screened);
    }
}

#[test]
fn a_json_answer_to_a_grpc_stream_is_its_only_message() {
    const TASK: &[u8] = br#"{"jsonrpc":"2.0","id":1,"result":{"task":{"id":"far-1","contextId":"c","status":{"state":"TASK_STATE_COMPLETED"}}}}"#;
    let mut call = forwarded(Binding::Grpc, Op::Stream);
    let out = answered(&mut call, 200, "application/json", TASK);
    assert_eq!(pair(&out, "grpc-status").as_deref(), Some("0"));
    let tags = tags(&out);
    assert!(tags.contains(&tag::BODY), "the message is relayed");
    assert!(tags.contains(&tag::STORE), "the task is recorded");

    let mut call = forwarded(Binding::Grpc, Op::Stream);
    let out = answered(&mut call, 200, "application/json", b"{\"jsonrpc\":");
    assert_eq!(pair(&out, "grpc-status").as_deref(), Some("13"));
}

#[test]
fn a_translated_refusal_of_a_stream_is_one_document() {
    let mut call = Call {
        far: Some(Leg::new(Binding::Rest, true)),
        answer: Some(leg::Answer::new(
            Op::Stream,
            Leg::new(Binding::Rest, true),
            Leg::new(Binding::JsonRpc, true),
            Some("1"),
        )),
        ..forwarded(Binding::JsonRpc, Op::Stream)
    };
    let out = answered(
        &mut call,
        404,
        "application/json",
        br#"{"error":{"code":404,"message":"gone","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"TASK_NOT_FOUND","domain":"a2a-protocol.org"}]}}"#,
    );
    assert_eq!(status(&out), Some(200));
    assert_eq!(
        pair(&out, "content-type").as_deref(),
        Some("application/json")
    );
    let answer: serde_json::Value = serde_json::from_str(&body(&out)).expect("a JSON document");
    assert_eq!(answer["error"]["code"], -32001);
}

#[test]
fn a_context_write_keeps_the_newest_states_time() {
    let previous = b"task/publicvendor\nworking\nfar".to_vec();
    let mut call = Call {
        op: Op::Subscribe,
        task: Some("public".to_owned()),
        ids: Some(task::Ids::held("public".to_owned(), "far".to_owned())),
        held_state: Some("submitted"),
        held_at: Some(41),
        pending_state: Some("working"),
        context_basis: Some(previous.clone()),
        held_record: Some(previous),
        ..forwarded(Binding::JsonRpc, Op::Subscribe)
    };
    call.pending_records.insert(
        0x8000_0001,
        PendingRecord {
            id: "public".to_owned(),
            agent: "vendor".to_owned(),
            from_state: Some("submitted"),
            state: Some("working"),
            moved: Some("working"),
            context: None,
            chain_context: String::new(),
            key_len: 0,
            record: Vec::new(),
            at: 99,
        },
    );
    let seen = task::Seen {
        id: Some("far".to_owned()),
        context: Some("ctx".to_owned()),
        state: None,
    };
    let mut out = Reply::new();
    record_task(&HOST, &mut call, &mut out, seen, None).expect("recorded");
    assert!(tags(&out).contains(&tag::COMMIT));
    let written = String::from_utf8_lossy(out.as_bytes()).into_owned();
    assert!(written.contains("\u{1f}99\u{1f}ctx"), "{written:?}");
}

#[test]
fn a_connect_is_audited_by_what_it_found() {
    for (status, report, verdict) in [
        (
            200,
            br#"{"state":"pending"}"#.as_slice(),
            plane::AUDIT_APPLIED,
        ),
        (200, br#"{"state":"approved"}"#, plane::AUDIT_APPLIED),
        (200, br#"{"state":"error"}"#, plane::AUDIT_REJECTED),
        (502, br#"{"error":{}}"#, plane::AUDIT_REJECTED),
    ] {
        let mut out = Reply::new();
        connect_answered(&mut Call::default(), status, report, &mut out).expect("answered");
        assert_eq!(audits(&out), [verdict]);
    }
}

#[test]
fn a_translated_call_is_translated_once() {
    let mut call = Call {
        binding: Binding::JsonRpc,
        v1: true,
        op: Op::Send,
        rpc_id: Some("1".to_owned()),
        agent: Some("vendor".to_owned()),
        body: br#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"m","role":"ROLE_USER","parts":[{"text":"hi"}]}}}"#.to_vec(),
        ..Call::default()
    };
    let card = json::parse(
        br#"{"supportedInterfaces":[{"url":"https://a.example/agent/v2","protocolBinding":"HTTP+JSON","protocolVersion":"1.0"}]}"#,
    )
    .expect("card");
    call.take_leg(leg::declared(&card), &leg::Paths::of(&card))
        .expect("a leg");
    let parses = || json::PARSES.with(std::cell::Cell::get);
    let before = parses();
    let mut first = Reply::new();
    encode_call(&mut call, "/agent", &mut first, true).expect("the first attempt");
    assert_eq!(
        parses(),
        before,
        "the first attempt sends what was translated"
    );
    let mut second = Reply::new();
    encode_call(&mut call, "/agent", &mut second, true).expect("a retry");
    assert_eq!(first.as_bytes(), second.as_bytes());
}

const RUN: &str = r#"{"threadId":"t","runId":"r","messages":[{"id":"m","role":"user","content":"SSN"}],"context":[{"description":"d","value":"SSN"}],"state":{"kept":1}}"#;

fn running() -> Call {
    Call {
        browser_line: Some(BrowserLine::Run),
        stage: Stage::Forwarded,
        body: RUN.as_bytes().to_vec(),
        ..Call::default()
    }
}

#[test]
fn a_rewrite_replaces_every_member_it_states() {
    let mut call = running();
    let rewrite = br#"{"messages":[{"id":"m","role":"user","content":"***"}],"context":[{"description":"d","value":"***"}],"forwardedProps":{"added":true}}"#;
    let mut out = Reply::new();
    rewrite_submission(&mut call, rewrite, &mut out).expect("applied");
    let sent: serde_json::Value = serde_json::from_slice(call.body_bytes()).expect("JSON");
    assert_eq!(sent["messages"][0]["content"], "***");
    assert_eq!(sent["context"][0]["value"], "***");
    assert_eq!(sent["state"]["kept"], 1, "a member left out stays");
    assert_eq!(sent["forwardedProps"]["added"], true);
    assert_eq!(sent["runId"], "r");
    assert!(call.admitted_run.is_some());

    let mut call = running();
    assert!(rewrite_submission(&mut call, br#"{"context":[]}"#, &mut Reply::new()).is_err());
    assert_eq!(call.body_bytes(), RUN.as_bytes());
}

#[test]
fn an_a2a_rewrite_of_a_runs_member_is_not_silently_dropped() {
    let mut call = Call {
        binding: Binding::JsonRpc,
        v1: true,
        op: Op::Send,
        stage: Stage::Forwarded,
        body: br#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"m","role":"ROLE_USER","parts":[{"text":"hi"}]}}}"#.to_vec(),
        ..Call::default()
    };
    let rewrite = br#"{"messages":[{"role":"user","content":{"message":{"messageId":"m","role":"ROLE_USER","parts":[{"text":"x"}]}}}],"context":[]}"#;
    assert!(rewrite_submission(&mut call, rewrite, &mut Reply::new()).is_err());
}
