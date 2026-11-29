// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies each request JSON body is parsed once and reused when preparing the upstream body.

use busbar_plugin_sdk::host::CryptoErr;

use super::{Call, Head, Seeds, Stage, TASK_REWRITE_REFUSAL};
use crate::proto::{Binding, Op};
use crate::sunk::Sunk as Reply;
use crate::task::MINT_BYTES;
use crate::{json, route, A2a};

fn parses() -> usize {
    json::PARSES.with(std::cell::Cell::get)
}

pub(super) fn plane() -> A2a {
    super::trust_gate_tests::a2a("cert_spki", "0s")
}

pub(super) struct Post<'a> {
    route: u32,
    path: &'a str,
}

impl<'a> Head<'a> for Post<'a> {
    fn route(&self) -> u32 {
        self.route
    }
    fn flags(&self) -> u32 {
        0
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
}

pub(super) struct Seeded;

impl Seeds for Seeded {
    fn mono_ns(&self) -> u64 {
        1
    }
    fn mint(&self) -> Result<[u8; MINT_BYTES], CryptoErr> {
        Ok([7; MINT_BYTES])
    }
}

pub(super) fn req(route: u32, path: &str) -> Post<'_> {
    Post { route, path }
}

const RPC: &str = "/a2a/agents/vendor";
const SEND: &[u8] = br#"{"jsonrpc":"2.0","id":7,"method":"message/send","params":{"message":{"messageId":"m-1","role":"user","parts":[{"kind":"text","text":"hello there"}]}}}"#;

fn corpus() -> Vec<(u32, &'static str, &'static [u8], bool)> {
    let rest = "/a2a/agents/vendor/message:send";
    let stream = "/a2a/agents/vendor/message:stream";
    let v03 = "/a2a/agents/vendor/v1/message:send";
    vec![
        (route::AGENT_RPC, RPC, SEND, false),
        (route::AGENT_RPC, RPC, br#"{"jsonrpc":"2.0","id":7,"method":"message/stream","params":{"message":{"messageId":"m-1","role":"user","parts":[{"kind":"text","text":"hi"}]}}}"#, false),
        (route::AGENT_RPC, RPC, br#"{"jsonrpc":"2.0","id":"a","method":"SendMessage","params":{"message":{"messageId":"m-1","role":"ROLE_USER","parts":[{"text":"hi"}]}}}"#, false),
        (route::AGENT_RPC, RPC, br#"{"jsonrpc":"2.0","id":7,"method":"SendStreamingMessage","params":{"message":{"messageId":"m-1","role":"ROLE_USER","parts":[{"text":"hi"}]}}}"#, false),
        (route::AGENT_RPC, RPC, br#"{"jsonrpc":"2.0","id":7,"method":"message/send","params":{"message":{"messageId":"m-1","taskId":"t1","role":"user","parts":[{"kind":"text","text":"hi"}]}}}"#, true),
        (route::AGENT_RPC, RPC, br#"{"jsonrpc":"2.0","id":7,"method":"SendMessage","params":{"message":{"messageId":"m-1","taskId":"t1","role":"ROLE_USER","parts":[{"text":"hi"}]}}}"#, true),
        (route::AGENT_RPC, RPC, br#"{"jsonrpc":"2.0","id":7,"method":"tasks/get","params":{"id":"t1"}}"#, true),
        (route::AGENT_REST, rest, br#"{"message":{"role":"ROLE_USER"}}"#, false),
        (route::AGENT_REST, stream, br#"{"message":{"taskId":"t1","role":"ROLE_USER"}}"#, true),
        (route::AGENT_REST, v03, br#"{"message":{"messageId":"m-1","role":"user","parts":[{"kind":"text","text":"hi"}]}}"#, false),
        (route::AGENT_RPC, RPC, br#"{"jsonrpc":"2.0","id":7,"method":"message/send","params":"#, false),
        (route::AGENT_RPC, RPC, b"", false),
        (route::AGENT_REST, rest, b"not json", false),
    ]
}

fn drive(a2a: &A2a, route: u32, path: &str, body: &[u8], named: bool, limit: Option<usize>) {
    let mut out = Reply::new();
    let mut call = a2a
        .read_call(&Seeded, &req(route, path), body, &mut out)
        .expect("read");
    if call.responded {
        return;
    }
    if named && call.ids.is_none() {
        call.ids = Some(crate::task::Ids::held(
            "t1".to_owned(),
            "agent task".to_owned(),
        ));
    }
    call.test_rewrite_limit = limit;
    call.stage = Stage::Trusting;
    let expected = call.prepare_body(&call.body, None);
    let mut go_out = Reply::new();
    a2a.go(&mut call, &mut go_out).expect("go");
    let shown = String::from_utf8_lossy(body);
    match expected {
        Ok(prepared) => {
            assert_eq!(call.upstream_body, prepared, "{shown}");
            assert!(!call.responded, "{shown}");
        }
        Err(_) => {
            assert!(call.responded, "{shown}");
            assert!(String::from_utf8_lossy(go_out.as_bytes()).contains(TASK_REWRITE_REFUSAL));
        }
    }
}

#[test]
fn go_prepares_what_a_fresh_read_of_the_body_prepares() {
    let a2a = plane();
    for (route, path, body, named) in corpus() {
        for limit in [None, Some(1), Some(64)] {
            drive(&a2a, route, path, body, named, limit);
        }
    }
}

#[test]
fn a_read_handed_in_prepares_what_no_read_prepares() {
    for binding in [Binding::JsonRpc, Binding::Rest, Binding::Grpc] {
        for op in [Op::Send, Op::Stream, Op::GetTask] {
            for named in [false, true] {
                for (_, _, body, _) in corpus() {
                    for limit in [None, Some(1)] {
                        let call = Call {
                            binding,
                            op,
                            ids: Some(if named {
                                crate::task::Ids::held("t1".to_owned(), "agent task".to_owned())
                            } else {
                                crate::task::Ids::fresh("ours".to_owned())
                            }),
                            test_rewrite_limit: limit,
                            ..Call::default()
                        };
                        let read = json::parse(body);
                        let fresh = format!("{:?}", call.prepare_body(body, None));
                        let given = format!("{:?}", call.prepare_body(body, Some(&read)));
                        assert_eq!(fresh, given);
                    }
                }
            }
        }
    }
}

#[test]
fn a_send_reads_its_body_once_from_request_to_go() {
    let a2a = plane();
    assert_eq!(Head::method(&req(route::AGENT_RPC, RPC)), "POST");
    drive(&a2a, route::AGENT_RPC, RPC, SEND, false, None);

    let mut out = Reply::new();
    let p0 = parses();
    let mut call = a2a
        .read_call(&Seeded, &req(route::AGENT_RPC, RPC), SEND, &mut out)
        .expect("read");
    let p1 = parses();
    call.stage = Stage::Trusting;
    let mut go_out = Reply::new();
    a2a.go(&mut call, &mut go_out).expect("go");
    let p2 = parses();
    assert!(!call.responded, "the valid send is forwarded");
    assert_eq!(
        call.upstream_body
            .as_deref()
            .unwrap_or(call.body.as_slice()),
        SEND,
        "a send without task replacements preserves its admitted bytes"
    );
    println!(
        "documents read: request {} + go {} = {}",
        p1 - p0,
        p2 - p1,
        p2 - p0
    );
    assert_eq!(p2 - p0, 1, "the body is read once, not again by go");
}

#[test]
fn go_releases_parsed_request_dom_before_upstream_rtt() {
    let a2a = plane();
    let mut out = Reply::new();
    let mut call = a2a
        .read_call(&Seeded, &req(route::AGENT_RPC, RPC), SEND, &mut out)
        .expect("read");
    assert!(
        call.read.is_some(),
        "request should cache the parsed DOM until go() prepares the upstream body"
    );
    call.stage = Stage::Trusting;
    let mut go_out = Reply::new();
    a2a.go(&mut call, &mut go_out).expect("go");
    assert!(!call.responded, "the valid send is forwarded");
    assert!(
        call.read.is_none(),
        "go() must release the parsed request DOM before upstream RTT or streaming"
    );
}

#[test]
fn request_path_modules_carry_busbar_request_path_marker_in_lib_rs() {
    // The marker, then the attribute that denies the lints, then the module it covers.
    let marked = |src: &str| -> Vec<String> {
        src.split("// busbar:request-path\n")
            .skip(1)
            .map(|after| {
                let (attribute, rest) = after.split_once("\n)]\n").expect("a deny block");
                assert!(attribute.contains("clippy::disallowed_methods"));
                let line = rest.lines().next().expect("a module");
                line.trim_start_matches("mod ")
                    .trim_end_matches(';')
                    .to_owned()
            })
            .collect()
    };
    assert_eq!(
        marked(include_str!("../lib.rs")),
        [
            "attempt",
            "content",
            "grpc_model",
            "ledger",
            "wkt",
            "output",
            "route_record",
            "wire",
        ]
    );
    assert_eq!(
        marked(include_str!("../dialect/mod.rs")),
        ["params_v03", "params_v10"]
    );
}

#[test]
fn event_len_memchr_matches_window_oracle() {
    fn oracle(bytes: &[u8], searched: usize) -> Option<usize> {
        let from = searched.saturating_sub(2);
        for (i, pair) in bytes.get(from..)?.windows(2).enumerate() {
            match pair {
                b"\n\n" => return Some(from + i + 2),
                b"\n\r" | b"\r\r" => {
                    let end = from + i + 2;
                    return Some(end + usize::from(bytes.get(end) == Some(&b'\n')));
                }
                _ => {}
            }
        }
        None
    }

    for sample in [
        b"".as_slice(),
        b"data: x",
        b"data: x\n",
        b"data: x\r\n",
        b"data: x\n\ndata: y\n\n",
        b"data: x\r\n\r\ndata: y",
        b"data: x\r\rdata: y",
        b"data: x\r\r\ndata: y",
        b"data: x\n\rdata: y",
        b"data: x\n\r\ndata: y",
        b"\n\n",
        b"\r\r\n",
    ] {
        for searched in 0..=sample.len() + 3 {
            assert_eq!(
                super::event_len(sample, searched),
                oracle(sample, searched),
                "sample={sample:?} searched={searched}"
            );
        }
    }
}
