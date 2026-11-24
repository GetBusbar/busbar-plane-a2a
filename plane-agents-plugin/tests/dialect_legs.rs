// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CLIENT LEGS (card A2A-DIALECT-LEGS, PM ruling XD-5: docs win). docs/a2a.md "What the plane is": Busbar
//! reaches each registered agent "at that agent's own `url`, over the binding its verified card declares". The call
//! a caller makes on one binding and version is sent to the agent on the binding and version the card it just
//! verified declares (JSON-RPC, HTTP+JSON or gRPC; A2A 0.3 or 1.0), and the agent's answer reaches the caller in
//! the caller's own binding and version, under Busbar's task id. A gRPC call naming A2A 0.3 is refused
//! `VersionNotSupported`; A2A 0.3's HTTP+JSON paths (`/v1/...`) are served at Busbar's door.
//!
//! Every call here walks the whole gate (CANONICAL is `reverify_ttl: 0s`): the trust book is asked, the agent's
//! card is fetched on exchange 0, sighted, the book asked again, and only then does the call go out, on exchange
//! 1, in the leg the card just looked at declares. The cells these mirror are the XD-5 table
//! (`vendor_spec/xdialect/cells.tsv`).

mod support;

#[path = "support/state_records.rs"]
mod state_records;

use busbar_plugin_abi::plane::{self, tag, EntitleAns, LookupHit, TrustAns};
use busbar_plugin_abi::records::{tag as generic, Reply, U32Rec, Writer};
use busbar_plugin_abi::types::{Bytes, Pair, Str};
use busbar_plugin_test::{PlaneOut, TargetIn};
use support::{harness, request, CANONICAL};

const AGENT_RPC: u32 = 3;
const AGENT_REST: u32 = 4;
const GRPC: u32 = 10;
/// The exchange the call goes out on once the look took exchange 0.
const CALL: u32 = 1;
/// The trust book's checks: the gate, then its word on the card the look just sighted.
const GATE: u32 = 1;
const RESIGHT: u32 = 3;

/// A2A 1.0 cards declaring one interface each (A2A 1.0 section 8.3), and 0.3 cards (A2A 0.3.0 section 5.5).
const CARD_HTTP_JSON_V10: &[u8] = br#"{"name":"vendor","description":"d","version":"1","capabilities":{"streaming":true},"defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"],"skills":[],"supportedInterfaces":[{"url":"https://vendor.example/peer","protocolBinding":"HTTP+JSON","protocolVersion":"1.0"}]}"#;
const CARD_JSONRPC_V10: &[u8] = br#"{"name":"vendor","description":"d","version":"1","capabilities":{"streaming":true},"defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"],"skills":[],"supportedInterfaces":[{"url":"https://vendor.example/peer","protocolBinding":"JSONRPC","protocolVersion":"1.0"}]}"#;
const CARD_GRPC_V10: &[u8] = br#"{"name":"vendor","description":"d","version":"1","capabilities":{"streaming":true},"defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"],"skills":[],"supportedInterfaces":[{"url":"vendor.example:443","protocolBinding":"GRPC","protocolVersion":"1.0"}]}"#;
const CARD_GRPC_AND_JSONRPC_V10: &[u8] = br#"{"name":"vendor","description":"d","version":"1","capabilities":{"streaming":true},"defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"],"skills":[],"supportedInterfaces":[{"url":"vendor.example:443","protocolBinding":"GRPC","protocolVersion":"1.0"},{"url":"https://vendor.example/peer","protocolBinding":"JSONRPC","protocolVersion":"1.0"}]}"#;
const CARD_UNKNOWN_ONLY: &[u8] = br#"{"name":"vendor","description":"d","version":"1","capabilities":{},"defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"],"skills":[],"supportedInterfaces":[{"url":"https://vendor.example/peer","protocolBinding":"SLIMRPC","protocolVersion":"1.0"}]}"#;
const CARD_JSONRPC_V03: &[u8] = br#"{"name":"vendor","description":"d","version":"1","protocolVersion":"0.3.0","url":"https://vendor.example/peer","preferredTransport":"JSONRPC","capabilities":{"streaming":true},"defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"],"skills":[]}"#;
const CARD_HTTP_JSON_V03: &[u8] = br#"{"name":"vendor","description":"d","version":"1","protocolVersion":"0.3.0","url":"https://vendor.example/peer","preferredTransport":"HTTP+JSON","capabilities":{"streaming":true},"defaultInputModes":["text/plain"],"defaultOutputModes":["text/plain"],"skills":[]}"#;

/// The XD-5 `send` case's message, in each version's own spelling (A2A 1.0 ProtoJSON; A2A 0.3.0 `kind`-tagged).
const SEND_V10_RPC: &[u8] = br#"{"jsonrpc":"2.0","id":7,"method":"SendMessage","params":{"message":{"messageId":"m-1","contextId":"ctx-1","role":"ROLE_USER","parts":[{"text":"hello"}]}}}"#;
const SEND_V10_PARAMS: &[u8] =
    br#"{"message":{"messageId":"m-1","contextId":"ctx-1","role":"ROLE_USER","parts":[{"text":"hello"}]}}"#;
const SEND_V03_RPC: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"kind":"message","messageId":"m-1","contextId":"ctx-1","role":"user","parts":[{"kind":"text","text":"hello"}]}}}"#;
const SEND_V03_PARAMS: &[u8] = br#"{"message":{"kind":"message","messageId":"m-1","contextId":"ctx-1","role":"user","parts":[{"kind":"text","text":"hello"}]}}"#;
/// What a v1.0 JSON-RPC agent is sent for the `send` case, byte for byte (without an explicit configuration).
const SENT_V10_RPC: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"m-1","contextId":"ctx-1","role":"ROLE_USER","parts":[{"text":"hello"}]}}}"#;

/// The agent's completed task, in each version's spelling.
const TASK_V10: &str = r#"{"id":"far-task-1","contextId":"ctx-1","status":{"state":"TASK_STATE_COMPLETED"},"artifacts":[{"artifactId":"a-1","parts":[{"text":"hi back"}]}]}"#;
const TASK_V03: &str = r#"{"kind":"task","id":"far-task-1","contextId":"ctx-1","status":{"state":"completed"},"artifacts":[{"artifactId":"a-1","parts":[{"kind":"text","text":"hi back"}]}]}"#;

fn pair<'a>(name: &'a str, value: &'a [u8]) -> Pair<'a> {
    Pair {
        name: Str::new(name),
        value: Bytes::new(value),
    }
}

fn granted() -> Reply {
    let mut answer = Reply::new();
    answer
        .put_pod(
            tag::ENTITLE_ANS,
            &EntitleAns {
                check: 1,
                granted: 1,
            },
        )
        .expect("entitlement answer");
    answer
}

fn trust(check: u32, verdict: u32) -> Reply {
    let mut answer = Reply::new();
    answer
        .put_pod_tail(tag::TRUST_ANS, &TrustAns { check, verdict }, &[])
        .expect("trust answer");
    answer
}

fn task_hit(id: &str, value: &str) -> Reply {
    let key = format!("task/{id}");
    let mut tail = key.as_bytes().to_vec();
    tail.extend_from_slice(value.as_bytes());
    let mut answer = Reply::new();
    answer
        .put_pod_tail(
            tag::LOOKUP_HIT,
            &LookupHit {
                lookup: 0,
                key_len: u32::try_from(key.len()).expect("a short key"),
            },
            &tail,
        )
        .expect("lookup answer");
    answer
}

/// An upstream head: its status and its header lines.
fn head(status: u32, headers: &[(&str, &str)]) -> Reply {
    let mut answer = Reply::new();
    answer
        .put_pod(
            generic::H_STATUS,
            &U32Rec {
                value: status,
                _r: 0,
            },
        )
        .expect("status");
    for (name, value) in headers {
        answer
            .put_pair(generic::PAIR, name, value.as_bytes())
            .expect("header");
    }
    answer
}

/// A gRPC far end's trailers (`grpc-status` and its message), as one `P_TRAILERS` piece.
fn grpc_trailers(status: &str) -> Reply {
    let mut answer = Reply::new();
    answer
        .put_pair(generic::PAIR, "grpc-status", status.as_bytes())
        .expect("grpc-status");
    answer
}

/// One gRPC length-prefixed message (uncompressed).
fn framed(message: &[u8]) -> Vec<u8> {
    let mut out = vec![0];
    out.extend_from_slice(&u32::try_from(message.len()).expect("small").to_be_bytes());
    out.extend_from_slice(message);
    out
}

/// One length-delimited protobuf field.
fn field(number: u8, bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![number << 3 | 2, u8::try_from(bytes.len()).expect("short")];
    out.extend_from_slice(bytes);
    out
}

/// One request the far end received.
#[derive(Default, Debug)]
struct Exchange {
    number: u32,
    carrier: u32,
    method: Option<String>,
    path: Option<String>,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

impl Exchange {
    fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Lines {
    #[default]
    Client,
    Upstream,
    Trailers,
}

/// Everything the plane said, by kind.
#[derive(Default)]
struct Seen {
    lines: Lines,
    exchanges: Vec<Exchange>,
    grants: usize,
    lookups: usize,
    asks: Vec<u32>,
    sights: usize,
    forwards: Vec<bool>,
    statuses: Vec<u16>,
    headers: Vec<(String, Vec<u8>)>,
    trailers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
    msgs: Vec<Vec<u8>>,
    ends: usize,
    stores: Vec<(u32, Vec<u8>, Vec<u8>)>,
    task_ttls: Vec<u64>,
    usage: Vec<(String, u64)>,
    attempts: Vec<(u32, String)>,
    audits: Vec<(u32, String, String)>,
}

impl Seen {
    fn exchange(&mut self) -> &mut Exchange {
        if self.exchanges.is_empty() {
            self.exchanges.push(Exchange::default());
        }
        self.exchanges.last_mut().expect("an exchange")
    }

    fn take(&mut self, item: PlaneOut<'_>) {
        match item {
            PlaneOut::Entitle { .. } => self.grants += 1,
            PlaneOut::Lookup { .. } => self.lookups += 1,
            PlaneOut::Trust { check, .. } => self.asks.push(check),
            PlaneOut::Sight { .. } => self.sights += 1,
            PlaneOut::Forward { stream } => self.forwards.push(stream),
            PlaneOut::UpCarrier { carrier, .. } => {
                self.lines = Lines::Upstream;
                self.exchanges.push(Exchange {
                    number: 0,
                    carrier,
                    ..Exchange::default()
                });
            }
            PlaneOut::UpNew {
                exchange, carrier, ..
            } => {
                self.lines = Lines::Upstream;
                self.exchanges.push(Exchange {
                    number: exchange,
                    carrier,
                    ..Exchange::default()
                });
            }
            PlaneOut::UpMethod(method) => {
                self.lines = Lines::Upstream;
                self.exchange().method = Some(method.to_owned());
            }
            PlaneOut::UpPath(path) => self.exchange().path = Some(path.to_owned()),
            PlaneOut::UpBody(bytes) => self.exchange().body.extend_from_slice(bytes),
            PlaneOut::Header(name, value) => match self.lines {
                Lines::Upstream => self
                    .exchange()
                    .headers
                    .push((name.to_owned(), value.to_vec())),
                Lines::Client => self.headers.push((name.to_owned(), value.to_vec())),
                Lines::Trailers => self.trailers.push((name.to_owned(), value.to_vec())),
            },
            PlaneOut::Respond { status } => {
                self.lines = Lines::Client;
                self.statuses.push(status);
            }
            PlaneOut::Trailers => self.lines = Lines::Trailers,
            PlaneOut::Body(bytes) => self.body.extend_from_slice(bytes),
            PlaneOut::Msg { bytes, .. } => self.msgs.push(bytes.to_vec()),
            PlaneOut::End => self.ends += 1,
            PlaneOut::Store {
                flags,
                ttl_s,
                key,
                value,
            } => {
                if flags == plane::LK_CALLER && key.starts_with(b"task/") {
                    self.task_ttls.push(ttl_s);
                }
                self.stores.push((flags, key.to_vec(), value.to_vec()));
            }
            PlaneOut::Usage { class, amount, .. } => self.usage.push((class.to_owned(), amount)),
            PlaneOut::Attempt {
                verdict, reason, ..
            } => self.attempts.push((verdict, reason.to_owned())),
            PlaneOut::Audit {
                verdict,
                action,
                resource,
            } => self
                .audits
                .push((verdict, action.to_owned(), resource.to_owned())),
            _ => {}
        }
    }

    /// The call as it went out after the look (exchange 0 was the card).
    fn call(&self) -> &Exchange {
        assert_eq!(
            self.exchanges.len(),
            2,
            "the card look, then the call: {:?}",
            self.exchanges
        );
        let call = &self.exchanges[1];
        assert_eq!(call.number, CALL, "the call has its own exchange");
        call
    }

    /// The caller's answer as JSON.
    fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|e| {
            panic!(
                "the caller's answer is JSON ({e}): {}",
                String::from_utf8_lossy(&self.body)
            )
        })
    }

    /// The caller's answer as server-sent events, each event's data as JSON.
    fn events(&self) -> Vec<serde_json::Value> {
        String::from_utf8(self.body.clone())
            .expect("text")
            .split("\n\n")
            .filter(|event| !event.trim().is_empty())
            .map(|event| {
                let data = event
                    .lines()
                    .find_map(|line| line.strip_prefix("data:"))
                    .expect("a data line");
                serde_json::from_str(data.trim()).expect("an event's JSON")
            })
            .collect()
    }

    /// Busbar's id for the task the call created, read from the record the plane made.
    fn minted(&self) -> String {
        self.stores
            .iter()
            .find_map(|(flags, key, _)| {
                (*flags == plane::LK_CALLER)
                    .then(|| std::str::from_utf8(key).ok()?.strip_prefix("task/"))
                    .flatten()
                    .map(str::to_owned)
            })
            .expect("the created task's record")
    }

    fn response_bytes(&self) -> u64 {
        self.usage
            .iter()
            .find(|(class, _)| class == "a2a.response_bytes")
            .map(|(_, amount)| *amount)
            .expect("the response bytes are reported")
    }
}

/// One plane, one call: `$req` with `$body`, granted (or, naming a task, found in the caller's records as `$held`),
/// served at the gate, its card `$card` fetched on exchange 0, sighted, served again, and the call sent on exchange
/// 1. Evaluates to the session (the answer is fed next) and everything said so far.
macro_rules! called {
    ($port:expr, $req:expr, $body:expr, $held:expr, $card:expr $(,)?) => {{
        let port = &$port;
        let held: Option<(&str, &str)> = $held;
        let card: &[u8] = $card;
        let mut seen = Seen::default();
        let mut session = port
            .request(&$req, $body, &mut |item| seen.take(item))
            .expect("the request");
        match held {
            None => {
                assert_eq!(seen.grants, 1, "the caller's grant is asked");
                crate::state_piece!(
                    port,
                    &mut session,
                    plane::FROM_CORE,
                    0,
                    plane::P_ENTITLE,
                    granted().as_bytes(),
                    &mut |item| seen.take(item),
                )
                .expect("granted");
            }
            Some((ours, value)) => {
                assert_eq!(seen.lookups, 1, "the caller's record of the task is asked");
                crate::state_piece!(
                    port,
                    &mut session,
                    plane::FROM_CORE,
                    0,
                    plane::P_LOOKUP,
                    task_hit(ours, value).as_bytes(),
                    &mut |item| seen.take(item),
                )
                .expect("found");
            }
        }
        assert_eq!(seen.asks, [GATE], "the trust book is asked before anything");
        crate::state_piece!(
            port,
            &mut session,
            plane::FROM_CORE,
            0,
            plane::P_TRUST,
            trust(GATE, plane::DISTRUST_NONE).as_bytes(),
            &mut |item| seen.take(item),
        )
        .expect("served at the gate");
        assert_eq!(seen.forwards.len(), 1, "forwarded once served");
        port.upstream(
            &mut session,
            &TargetIn {
                attempt: 0,
                flags: 0,
                dialect: "a2a",
                model: "",
                base_path: "/peer",
                upstream: "vendor",
                provider: "",
                params: &[],
                admission: &[],
            },
            &mut |item| seen.take(item),
        )
        .expect("exchange 0");
        assert_eq!(
            seen.exchanges[0].path.as_deref(),
            Some("/peer/.well-known/agent-card.json"),
            "exchange 0 is the card look"
        );
        crate::state_piece!(
            port,
            &mut session,
            plane::FROM_UPSTREAM,
            0,
            plane::P_HEAD,
            head(200, &[("content-type", "application/json")]).as_bytes(),
            &mut |item| seen.take(item),
        )
        .expect("the card's head");
        crate::state_piece!(
            port,
            &mut session,
            plane::FROM_UPSTREAM,
            0,
            plane::P_BODY | plane::P_END,
            card,
            &mut |item| seen.take(item),
        )
        .expect("the card");
        assert_eq!(seen.sights, 1, "the card is sighted");
        assert_eq!(seen.asks, [GATE, RESIGHT]);
        crate::state_piece!(
            port,
            &mut session,
            plane::FROM_CORE,
            0,
            plane::P_TRUST,
            trust(RESIGHT, plane::DISTRUST_NONE).as_bytes(),
            &mut |item| seen.take(item),
        )
        .expect("the sighted card is served");
        (session, seen)
    }};
}

/// The agent answers the call: `$head`, then each of `$pieces` (flags and bytes), then the end.
macro_rules! answer {
    ($port:expr, $session:expr, $seen:expr, $head:expr, $pieces:expr $(,)?) => {{
        let port = &$port;
        let head: &Reply = &$head;
        let pieces: &[(u32, &[u8])] = $pieces;
        crate::state_piece!(
            port,
            &mut $session,
            plane::FROM_UPSTREAM,
            CALL,
            plane::P_HEAD,
            head.as_bytes(),
            &mut |item| $seen.take(item),
        )
        .expect("the agent's head");
        for (flags, bytes) in pieces {
            crate::state_piece!(
                port,
                &mut $session,
                plane::FROM_UPSTREAM,
                CALL,
                *flags,
                bytes,
                &mut |item| $seen.take(item),
            )
            .expect("the agent's answer");
        }
        crate::state_piece!(
            port,
            &mut $session,
            plane::FROM_UPSTREAM,
            CALL,
            plane::P_END,
            &[],
            &mut |item| $seen.take(item),
        )
        .expect("the agent's end");
    }};
}

#[test]
fn a_json_rpc_caller_reaches_an_http_json_only_agent_over_http_json() {
    // cells.tsv jsonrpc-v10 -> http_json-v10 SendMessage.
    let host = harness();
    let port = state_records::with_records(
        host.open_plane("legs-rpc-to-rest", CANONICAL)
            .expect("open"),
    );
    let req = request(AGENT_RPC, "POST", "/a2a/agents/vendor");
    let (mut session, mut seen) = called!(port, req, SEND_V10_RPC, None, CARD_HTTP_JSON_V10);
    let call = seen.call();
    assert_eq!(call.carrier, plane::CARRIER_DEFAULT);
    assert_eq!(call.method.as_deref(), Some("POST"));
    assert_eq!(call.path.as_deref(), Some("/peer/message:send"));
    assert_eq!(
        call.body, SEND_V10_PARAMS,
        "the HTTP+JSON body is the params"
    );
    assert_eq!(call.header("a2a-version"), Some(&b"1.0"[..]));
    let agent = format!(r#"{{"task":{TASK_V10}}}"#);
    answer!(
        port,
        session,
        seen,
        &head(200, &[("content-type", "application/json")]),
        &[(plane::P_BODY, agent.as_bytes())],
    );
    port.end(session, &mut |item| seen.take(item)).expect("end");
    assert_eq!(seen.statuses, [200]);
    let ours = seen.minted();
    let answered = seen.json();
    assert_eq!(answered["jsonrpc"], "2.0");
    assert_eq!(answered["id"], 7, "the caller's own JSON-RPC id");
    assert_eq!(answered["result"]["task"]["id"], ours.as_str());
    assert_eq!(
        answered["result"]["task"]["status"]["state"],
        "TASK_STATE_COMPLETED"
    );
    assert_eq!(
        answered["result"]["task"]["artifacts"][0]["parts"][0]["text"],
        "hi back"
    );
    assert!(!String::from_utf8_lossy(&seen.body).contains("far-task-1"));
    assert_eq!(
        seen.response_bytes(),
        agent.len() as u64,
        "billed as the agent answered"
    );
    host.assert_needs_declared("legs-rpc-to-rest");
}

#[test]
fn an_a2a_0_3_caller_reaches_a_1_0_json_rpc_agent_in_1_0() {
    // cells.tsv jsonrpc-v03 -> jsonrpc-v10 SendMessage: the 0.3 <-> 1.0 mapping.
    let host = harness();
    let port =
        state_records::with_records(host.open_plane("legs-v03-to-v10", CANONICAL).expect("open"));
    let req = request(AGENT_RPC, "POST", "/a2a/agents/vendor");
    let (mut session, mut seen) = called!(port, req, SEND_V03_RPC, None, CARD_JSONRPC_V10);
    let call = seen.call();
    assert_eq!(call.path.as_deref(), Some("/peer"));
    assert_eq!(
        String::from_utf8_lossy(&call.body),
        String::from_utf8_lossy(SENT_V10_RPC),
        "the agent is sent A2A 1.0"
    );
    assert_eq!(call.header("a2a-version"), Some(&b"1.0"[..]));
    let agent = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"task":{TASK_V10}}}}}"#);
    answer!(
        port,
        session,
        seen,
        &head(200, &[("content-type", "application/json")]),
        &[(plane::P_BODY, agent.as_bytes())],
    );
    port.end(session, &mut |item| seen.take(item)).expect("end");
    let ours = seen.minted();
    let answered = seen.json();
    assert_eq!(answered["id"], 1);
    let task = &answered["result"];
    assert_eq!(task["kind"], "task", "the caller reads A2A 0.3");
    assert_eq!(task["id"], ours.as_str());
    assert_eq!(task["status"]["state"], "completed");
    assert_eq!(
        task["artifacts"][0]["parts"][0],
        serde_json::json!({"kind": "text", "text": "hi back"})
    );
    host.assert_needs_declared("legs-v03-to-v10");
}

#[test]
fn a_1_0_http_json_caller_reaches_an_a2a_0_3_json_rpc_agent_in_0_3() {
    // cells.tsv http_json-v10 -> jsonrpc-v03 SendMessage: binding and version both differ.
    let host = harness();
    let port = state_records::with_records(
        host.open_plane("legs-rest-to-v03", CANONICAL)
            .expect("open"),
    );
    let headers = [pair("A2A-Version", b"1.0")];
    let mut req = request(AGENT_REST, "POST", "/a2a/agents/vendor/message:send");
    req.headers = &headers;
    let (mut session, mut seen) = called!(port, req, SEND_V10_PARAMS, None, CARD_JSONRPC_V03);
    let call = seen.call();
    assert_eq!(call.method.as_deref(), Some("POST"));
    assert_eq!(call.path.as_deref(), Some("/peer"));
    assert_eq!(
        String::from_utf8_lossy(&call.body),
        String::from_utf8_lossy(SEND_V03_RPC)
            .replace("}]}}}", "}]},\"configuration\":{\"blocking\":true}}}"),
        "the 1.0 default remains blocking on the 0.3 agent"
    );
    let agent = format!(r#"{{"jsonrpc":"2.0","id":1,"result":{TASK_V03}}}"#);
    answer!(
        port,
        session,
        seen,
        &head(200, &[("content-type", "application/json")]),
        &[(plane::P_BODY, agent.as_bytes())],
    );
    port.end(session, &mut |item| seen.take(item)).expect("end");
    let ours = seen.minted();
    let answered = seen.json();
    assert!(
        answered.get("jsonrpc").is_none(),
        "HTTP+JSON has no envelope"
    );
    assert_eq!(answered["task"]["id"], ours.as_str());
    assert_eq!(answered["task"]["status"]["state"], "TASK_STATE_COMPLETED");
    assert_eq!(
        answered["task"]["artifacts"][0]["parts"][0],
        serde_json::json!({"text": "hi back"})
    );
    assert!(answered["task"].get("kind").is_none());
    host.assert_needs_declared("legs-rest-to-v03");
}

#[test]
fn the_a2a_0_3_http_json_paths_are_served_at_busbars_door() {
    // cells.tsv http_json-v03 -> http_json-v03 SendMessage and GetTask: A2A 0.3.0 section 3.2's `/v1/...` paths.
    let host = harness();
    let port =
        state_records::with_records(host.open_plane("legs-v03-paths", CANONICAL).expect("open"));
    let req = request(AGENT_REST, "POST", "/a2a/agents/vendor/v1/message:send");
    let (mut session, mut seen) = called!(port, req, SEND_V03_PARAMS, None, CARD_HTTP_JSON_V03);
    let call = seen.call();
    assert_eq!(call.method.as_deref(), Some("POST"));
    assert_eq!(call.path.as_deref(), Some("/peer/v1/message:send"));
    assert_eq!(call.body, SEND_V03_PARAMS);
    let agent = format!(r#"{{"task":{TASK_V03}}}"#);
    answer!(
        port,
        session,
        seen,
        &head(200, &[("content-type", "application/json")]),
        &[(plane::P_BODY, agent.as_bytes())],
    );
    port.end(session, &mut |item| seen.take(item)).expect("end");
    let ours = seen.minted();
    let answered = seen.json();
    assert_eq!(answered["task"]["kind"], "task");
    assert_eq!(answered["task"]["id"], ours.as_str());
    assert_eq!(answered["task"]["status"]["state"], "completed");

    let req = request(AGENT_REST, "GET", "/a2a/agents/vendor/v1/tasks/t1");
    let (mut session, mut seen) = called!(
        port,
        req,
        b"",
        Some(("t1", "vendor\nworking\nfar-t1")),
        CARD_HTTP_JSON_V03,
    );
    let call = seen.call();
    assert_eq!(call.method.as_deref(), Some("GET"));
    assert_eq!(
        call.path.as_deref(),
        Some("/peer/v1/tasks/far-t1"),
        "the agent's own id"
    );
    let agent = r#"{"kind":"task","id":"far-t1","contextId":"c1","status":{"state":"completed"}}"#;
    answer!(
        port,
        session,
        seen,
        &head(200, &[("content-type", "application/json")]),
        &[(plane::P_BODY, agent.as_bytes())],
    );
    port.end(session, &mut |item| seen.take(item)).expect("end");
    let answered = seen.json();
    assert_eq!(answered["id"], "t1", "busbar's id");
    assert_eq!(answered["status"]["state"], "completed");
    host.assert_needs_declared("legs-v03-paths");
}

#[test]
fn a_grpc_only_agent_is_reached_over_grpc() {
    // cells.tsv http_json-v10 -> grpc-v10 GetTask: the call rides the gRPC carrier as lf.a2a.v1 protobuf.
    let host = harness();
    let port = state_records::with_records(
        host.open_plane("legs-rest-to-grpc", CANONICAL)
            .expect("open"),
    );
    let headers = [pair("A2A-Version", b"1.0")];
    let mut req = request(AGENT_REST, "GET", "/a2a/agents/vendor/tasks/t1");
    req.headers = &headers;
    let (mut session, mut seen) = called!(
        port,
        req,
        b"",
        Some(("t1", "vendor\nworking\nfar-t1")),
        CARD_GRPC_V10,
    );
    let call = seen.call();
    assert_eq!(call.carrier, plane::CARRIER_GRPC, "the call rides gRPC");
    assert_eq!(call.method.as_deref(), Some("POST"));
    assert_eq!(
        call.path.as_deref(),
        Some("/peer/lf.a2a.v1.A2AService/GetTask")
    );
    assert_eq!(call.header("content-type"), Some(&b"application/grpc"[..]));
    assert_eq!(call.header("a2a-version"), Some(&b"1.0"[..]));
    // GetTaskRequest { id: "far-t1" } (field 2), one uncompressed message.
    assert_eq!(call.body, framed(&field(2, b"far-t1")));
    // Task { id: "far-t1", context_id: "c1", status: TaskStatus { state: TASK_STATE_COMPLETED } }.
    let mut task = field(1, b"far-t1");
    task.extend(field(2, b"c1"));
    task.extend(field(3, &[0x08, 3]));
    let message = framed(&task);
    let trailers = grpc_trailers("0");
    answer!(
        port,
        session,
        seen,
        &head(200, &[("content-type", "application/grpc")]),
        &[
            (plane::P_BODY, &message[..3]),
            (plane::P_BODY, &message[3..]),
            (plane::P_TRAILERS, trailers.as_bytes()),
        ],
    );
    port.end(session, &mut |item| seen.take(item)).expect("end");
    assert_eq!(seen.statuses, [200]);
    let answered = seen.json();
    assert_eq!(answered["id"], "t1", "busbar's id");
    assert_eq!(answered["contextId"], "c1");
    assert_eq!(answered["status"]["state"], "TASK_STATE_COMPLETED");
    assert_eq!(seen.response_bytes(), message.len() as u64);
    host.assert_needs_declared("legs-rest-to-grpc");
}

#[test]
fn a_grpc_call_naming_a2a_0_3_is_refused_version_not_supported() {
    // cells.tsv grpc-v03 -> *: refused by design, `400 VERSION_NOT_SUPPORTED`, audited `agent.call`. Busbar serves
    // lf.a2a.v1 (A2A 1.0) only; A2A 0.3.0's own gRPC binding (package a2a.v1) is never translated.
    let host = harness();
    let port =
        state_records::with_records(host.open_plane("legs-grpc-v03", CANONICAL).expect("open"));
    let headers = [pair("a2a-version", b"0.3")];
    let mut req = request(GRPC, "POST", "/lf.a2a.v1.A2AService/SendMessage");
    req.headers = &headers;
    // SendMessageRequest { message: Message { message_id "m-1", context_id "ctx-1", role USER, parts [text hello] } }.
    let mut message = field(1, b"m-1");
    message.extend(field(2, b"ctx-1"));
    message.extend([0x20, 1]);
    message.extend(field(5, &field(1, b"hello")));
    let body = field(2, &message);
    let mut seen = Seen::default();
    let session = port
        .request(&req, &body, &mut |item| seen.take(item))
        .expect("the request");
    port.end(session, &mut |item| seen.take(item)).expect("end");
    assert_eq!(seen.grants, 0, "nothing is asked of core");
    assert!(
        seen.forwards.is_empty() && seen.exchanges.is_empty(),
        "nothing is dialled"
    );
    assert_eq!(seen.statuses, [200], "gRPC states its refusal in trailers");
    let trailer = |name: &str| {
        seen.trailers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
    };
    assert_eq!(
        trailer("grpc-status").as_deref(),
        Some("12"),
        "UNIMPLEMENTED"
    );
    let words = trailer("grpc-message").expect("a message");
    assert!(words.contains("0.3"), "{words}");
    assert!(words.contains("gRPC"), "{words}");
    assert!(seen
        .trailers
        .iter()
        .any(|(n, _)| n == "grpc-status-details-bin"));
    assert_eq!(
        seen.audits,
        [(
            plane::AUDIT_REJECTED,
            "agent.call".to_owned(),
            "vendor".to_owned()
        )]
    );
    assert_eq!(seen.ends, 1);
    host.assert_needs_declared("legs-grpc-v03");
}

#[test]
fn a_stream_from_an_a2a_0_3_http_json_agent_reaches_a_1_0_json_rpc_caller() {
    // cells.tsv jsonrpc-v10 -> http_json-v03 SendStreamingMessage: each event mapped as it arrives.
    let host = harness();
    let port =
        state_records::with_records(host.open_plane("legs-stream", CANONICAL).expect("open"));
    let req = request(AGENT_RPC, "POST", "/a2a/agents/vendor");
    let body = br#"{"jsonrpc":"2.0","id":7,"method":"SendStreamingMessage","params":{"message":{"messageId":"m-1","contextId":"ctx-1","role":"ROLE_USER","parts":[{"text":"hello"}]}}}"#;
    let (mut session, mut seen) = called!(port, req, body, None, CARD_HTTP_JSON_V03);
    let call = seen.call();
    assert_eq!(call.path.as_deref(), Some("/peer/v1/message:stream"));
    assert_eq!(call.header("accept"), Some(&b"text/event-stream"[..]));
    assert_eq!(call.body, SEND_V03_PARAMS, "the agent is sent A2A 0.3");
    let first = "data: {\"kind\":\"task\",\"id\":\"far-task-1\",\"contextId\":\"ctx-1\",\"status\":{\"state\":\"working\"}}\n\n";
    let last = "data: {\"kind\":\"status-update\",\"taskId\":\"far-task-1\",\"contextId\":\"ctx-1\",\"status\":{\"state\":\"completed\"},\"final\":true}\n\n";
    let stream = format!("{first}{last}");
    let (a, b) = stream.as_bytes().split_at(first.len() + 9);
    answer!(
        port,
        session,
        seen,
        &head(200, &[("content-type", "text/event-stream")]),
        &[(plane::P_BODY, a), (plane::P_BODY, b)],
    );
    port.end(session, &mut |item| seen.take(item)).expect("end");
    assert_eq!(seen.statuses, [200]);
    assert_eq!(
        seen.headers,
        [("content-type".to_owned(), b"text/event-stream".to_vec())]
    );
    let ours = seen.minted();
    let events = seen.events();
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0]["id"], 7);
    assert_eq!(events[0]["result"]["task"]["id"], ours.as_str());
    assert_eq!(
        events[0]["result"]["task"]["status"]["state"],
        "TASK_STATE_WORKING"
    );
    let update = &events[1]["result"]["statusUpdate"];
    assert_eq!(update["taskId"], ours.as_str());
    assert_eq!(update["status"]["state"], "TASK_STATE_COMPLETED");
    assert!(update.get("final").is_none() && update.get("kind").is_none());
    host.assert_needs_declared("legs-stream");
}

#[test]
fn an_http_json_agents_error_reaches_a_json_rpc_caller_as_its_a2a_error() {
    // An HTTP+JSON agent's google.rpc.Status TASK_NOT_FOUND is the JSON-RPC caller's -32001 (A2A 1.0 section 5.4).
    let host = harness();
    let port = state_records::with_records(host.open_plane("legs-error", CANONICAL).expect("open"));
    let req = request(AGENT_RPC, "POST", "/a2a/agents/vendor");
    let body = br#"{"jsonrpc":"2.0","id":7,"method":"GetTask","params":{"id":"t1"}}"#;
    let (mut session, mut seen) = called!(
        port,
        req,
        body,
        Some(("t1", "vendor\nworking\nfar-t1")),
        CARD_HTTP_JSON_V10,
    );
    let call = seen.call();
    assert_eq!(call.method.as_deref(), Some("GET"));
    assert_eq!(call.path.as_deref(), Some("/peer/tasks/far-t1"));
    assert!(call.body.is_empty());
    let agent = br#"{"error":{"code":404,"status":"NOT_FOUND","message":"no such task","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"TASK_NOT_FOUND","domain":"a2a-protocol.org"}]}}"#;
    answer!(
        port,
        session,
        seen,
        &head(404, &[("content-type", "application/json")]),
        &[(plane::P_BODY, &agent[..])],
    );
    port.end(session, &mut |item| seen.take(item)).expect("end");
    let answered = seen.json();
    assert_eq!(answered["jsonrpc"], "2.0");
    assert_eq!(answered["id"], 7);
    assert_eq!(answered["error"]["code"], -32001);
    assert_eq!(answered["error"]["data"][0]["reason"], "TASK_NOT_FOUND");
    host.assert_needs_declared("legs-error");
}

#[test]
fn a_caller_whose_own_binding_the_card_declares_is_relayed_on_it_unchanged() {
    // The card declares gRPC first and JSON-RPC 1.0 too: a JSON-RPC 1.0 caller is relayed on JSON-RPC, as it came.
    let host = harness();
    let port = state_records::with_records(host.open_plane("legs-own", CANONICAL).expect("open"));
    let req = request(AGENT_RPC, "POST", "/a2a/agents/vendor");
    let (session, seen) = called!(port, req, SEND_V10_RPC, None, CARD_GRPC_AND_JSONRPC_V10);
    let call = seen.call();
    assert_eq!(call.carrier, plane::CARRIER_DEFAULT);
    assert_eq!(call.path.as_deref(), Some("/peer"));
    assert_eq!(call.body, SEND_V10_RPC);
    drop(session);
    host.assert_needs_declared("legs-own");
}

#[test]
fn an_agent_whose_card_declares_no_binding_busbar_speaks_is_never_dialled() {
    // A card that declares only a binding busbar has no client for: the call is refused, nothing is sent for it.
    let host = harness();
    let port =
        state_records::with_records(host.open_plane("legs-unknown", CANONICAL).expect("open"));
    let req = request(AGENT_RPC, "POST", "/a2a/agents/vendor");
    let (session, mut seen) = called!(port, req, SEND_V10_RPC, None, CARD_UNKNOWN_ONLY);
    port.end(session, &mut |item| seen.take(item)).expect("end");
    assert_eq!(
        seen.exchanges.len(),
        1,
        "only the card look: {:?}",
        seen.exchanges
    );
    assert_eq!(seen.statuses, [502]);
    let answered = seen.json();
    assert_eq!(answered["id"], 7);
    let text = answered["error"]["message"].as_str().expect("a message");
    assert!(text.contains("declares no binding"), "{text}");
    assert_eq!(
        seen.audits.last(),
        Some(&(
            plane::AUDIT_REJECTED,
            "agent.call".to_owned(),
            "vendor".to_owned()
        )),
        "the call is audited rejected once its card is read"
    );
    host.assert_needs_declared("legs-unknown");
}

#[test]
fn translated_http_refusals_keep_the_grpc_status_classification() {
    for method in ["GetTask", "SubscribeToTask"] {
        for (http, expected) in [
            (400, "3"),
            (401, "16"),
            (402, "7"),
            (403, "7"),
            (404, "12"),
            (409, "7"),
            (415, "7"),
            (422, "7"),
            (429, "8"),
            (451, "7"),
            (503, "14"),
        ] {
            let host = harness();
            let port = state_records::with_records(
                host.open_plane("legs-grpc-policy", CANONICAL)
                    .expect("open"),
            );
            let headers = [pair("a2a-version", b"1.0")];
            let path = format!("/lf.a2a.v1.A2AService/{method}");
            let mut req = request(GRPC, "POST", &path);
            req.headers = &headers;
            let body = framed(&field(2, b"t1"));
            let (mut session, mut seen) = called!(
                port,
                req,
                &body,
                Some(("t1", "vendor\nworking\nfar-t1")),
                CARD_HTTP_JSON_V10,
            );
            answer!(
                port,
                session,
                seen,
                &head(http, &[("content-type", "application/json")]),
                &[(plane::P_BODY, &br#"{"error":{"message":"denied"}}"#[..])],
            );
            port.end(session, &mut |item| seen.take(item)).expect("end");
            let attempt = match http {
                401 | 403 => Some(plane::ATT_HARD),
                429 | 503 => Some(plane::ATT_RETRY),
                _ => None,
            };
            if let Some(verdict) = attempt {
                assert!(seen.attempts.iter().any(|entry| entry.0 == verdict));
                assert!(seen.statuses.is_empty() && seen.trailers.is_empty());
                continue;
            }
            let statuses: Vec<_> = seen
                .trailers
                .iter()
                .filter(|(name, _)| name == "grpc-status")
                .map(|(_, value)| value.as_slice())
                .collect();
            assert_eq!(statuses, [expected.as_bytes()], "{method} HTTP {http}");
            assert!(
                seen.body.is_empty() && seen.msgs.is_empty(),
                "a refusal carries no message"
            );
            assert_eq!(seen.statuses, [200]);
            assert_eq!(seen.ends, 1);
            host.assert_needs_declared("legs-grpc-policy");
        }
    }
}

#[test]
fn local_rest_lists_use_the_same_version_selection_as_relayed_calls() {
    for (path, query, header, state) in [
        (
            "/a2a/agents/vendor/tasks",
            "a2a-version=1.0",
            None,
            "TASK_STATE_WORKING",
        ),
        (
            "/a2a/agents/vendor/tasks",
            "",
            Some("1.0"),
            "TASK_STATE_WORKING",
        ),
        ("/a2a/agents/vendor/v1/tasks", "", Some("1.0"), "working"),
        ("/a2a/agents/vendor/tasks", "", None, "working"),
    ] {
        let host = harness();
        let port = state_records::with_records(
            host.open_plane("local-list-version", CANONICAL)
                .expect("open"),
        );
        let headers: Vec<_> = header
            .into_iter()
            .map(|v| pair("a2a-version", v.as_bytes()))
            .collect();
        let mut req = request(AGENT_REST, "GET", path);
        req.query = query;
        req.headers = &headers;
        let mut seen = Seen::default();
        let mut session = port
            .request(&req, b"", &mut |item| seen.take(item))
            .expect("request");
        crate::state_piece!(
            port,
            &mut session,
            plane::FROM_CORE,
            0,
            plane::P_ENTITLE,
            granted().as_bytes(),
            &mut |item| seen.take(item)
        )
        .expect("grant");
        crate::state_piece!(
            port,
            &mut session,
            plane::FROM_CORE,
            0,
            plane::P_LOOKUP,
            task_hit("t1", "vendor\nworking\nfar-t1").as_bytes(),
            &mut |item| seen.take(item)
        )
        .expect("list");
        assert_eq!(
            seen.json()["tasks"][0]["status"]["state"],
            state,
            "{path}?{query}"
        );
        assert!(seen.forwards.is_empty());
        assert_eq!(seen.ends, 1);
        port.end(session, &mut |item| seen.take(item)).expect("end");
    }
}

#[test]
fn grpc_stream_end_failures_finalize_creates_on_every_caller_binding() {
    for route in [AGENT_RPC, AGENT_REST, GRPC] {
        for creates in [true, false] {
            for state in [2u8, 3] {
                // working, completed
                for ending in ["nonzero", "missing", "truncated"] {
                    let host = harness();
                    let port = state_records::with_records(
                        host.open_plane("grpc-end-state", CANONICAL).expect("open"),
                    );
                    let headers = [pair("a2a-version", b"1.0")];
                    let method = if creates {
                        "SendStreamingMessage"
                    } else {
                        "SubscribeToTask"
                    };
                    let path = match route {
                        AGENT_RPC => "/a2a/agents/vendor".to_owned(),
                        AGENT_REST if creates => "/a2a/agents/vendor/message:stream".to_owned(),
                        AGENT_REST => "/a2a/agents/vendor/tasks/t1:subscribe".to_owned(),
                        _ => format!("/lf.a2a.v1.A2AService/{method}"),
                    };
                    let mut req = request(route, "POST", &path);
                    req.headers = &headers;
                    let body = match route {
                        AGENT_RPC if creates => SEND_V10_RPC.to_vec(),
                        AGENT_RPC => br#"{"jsonrpc":"2.0","id":7,"method":"SubscribeToTask","params":{"id":"t1"}}"#.to_vec(),
                        AGENT_REST if creates => SEND_V10_PARAMS.to_vec(),
                        AGENT_REST => Vec::new(),
                        _ if creates => {
                            let mut message = field(1, b"m1");
                            message.extend([0x20, 1]); // ROLE_USER
                            message.extend(field(5, &field(1, b"hello")));
                            framed(&field(2, &message))
                        }
                        _ => framed(&field(2, b"t1")),
                    };
                    let body = if route == AGENT_RPC && creates {
                        String::from_utf8(body)
                            .expect("JSON")
                            .replace("SendMessage", "SendStreamingMessage")
                            .into_bytes()
                    } else {
                        body
                    };
                    let held = (!creates).then_some(("t1", "vendor\nworking\nfar-t1"));
                    let (mut session, mut seen) = called!(port, req, &body, held, CARD_GRPC_V10);
                    let mut task = field(1, b"far-t1");
                    task.extend(field(2, b"ctx-1"));
                    task.extend(field(3, &[0x08, state]));
                    let event = framed(&field(1, &task));
                    let trailers = grpc_trailers(if ending == "truncated" { "0" } else { "13" });
                    let mut pieces = vec![(plane::P_BODY, event.as_slice())];
                    if ending == "truncated" {
                        pieces.push((plane::P_BODY, &[0, 0, 0][..]));
                    }
                    if ending != "missing" {
                        pieces.push((plane::P_TRAILERS, trailers.as_bytes()));
                    }
                    answer!(
                        port,
                        session,
                        seen,
                        &head(200, &[("content-type", "application/grpc")]),
                        &pieces
                    );
                    assert_eq!(
                        seen.ends, 1,
                        "one terminal response: {route}/{creates}/{state}/{ending}"
                    );
                    let records: Vec<_> = seen
                        .stores
                        .iter()
                        .filter(|(flags, _, _)| *flags == plane::LK_CALLER)
                        .collect();
                    let expected: &[&str] = match (creates, state) {
                        (true, 2) => &["working", "failed"],
                        (_, 3) => &["completed"],
                        _ => &[],
                    };
                    let states: Vec<_> = records
                        .iter()
                        .map(|(_, _, value)| {
                            std::str::from_utf8(value)
                                .expect("record")
                                .split('\n')
                                .nth(1)
                                .expect("state")
                                .split('\u{1f}')
                                .next()
                                .unwrap()
                        })
                        .collect();
                    assert_eq!(states, expected, "{route}/{creates}/{state}/{ending}");
                    let expected_ttls: &[u64] = match (creates, state) {
                        (true, 2) => &[0, 300],
                        (_, 3) => &[300],
                        _ => &[],
                    };
                    assert_eq!(seen.task_ttls, expected_ttls);
                    let chains: Vec<_> = seen
                        .stores
                        .iter()
                        .filter(|(flags, _, _)| *flags == plane::LK_CALLER | plane::LK_CHAIN)
                        .collect();
                    assert_eq!(chains.len(), expected.len());
                    for ((_, _, value), expected) in chains.iter().zip(expected) {
                        let mut rest = value.as_slice();
                        let mut fields = Vec::new();
                        while !rest.is_empty() {
                            let len =
                                u32::from_be_bytes(rest[..4].try_into().expect("length")) as usize;
                            fields.push(std::str::from_utf8(&rest[4..4 + len]).expect("field"));
                            rest = &rest[4 + len..];
                        }
                        assert_eq!(fields.len(), 5);
                        assert_eq!(fields[4], *expected, "chain state");
                    }
                    if route == GRPC {
                        assert!(seen
                            .trailers
                            .iter()
                            .any(|(k, v)| k == "grpc-status" && v != b"0"));
                    } else {
                        let events = seen.events();
                        assert_eq!(events.len(), 2);
                        assert!(events[1].get("error").is_some());
                    }
                    port.end(session, &mut |item| seen.take(item)).expect("end");
                }
            }
        }
    }
}

#[test]
fn locally_held_tasks_and_push_lists_use_the_rest_query_version() {
    for modern in [false, true] {
        for push in [false, true] {
            let host = harness();
            let port = state_records::with_records(
                host.open_plane("local-held-version", CANONICAL)
                    .expect("open"),
            );
            let path = if push {
                "/a2a/agents/vendor/tasks/t1/pushNotificationConfigs"
            } else {
                "/a2a/agents/vendor/tasks/t1"
            };
            let mut req = request(AGENT_REST, "GET", path);
            req.query = if modern { "a2a-version=1.0" } else { "" };
            let mut seen = Seen::default();
            let mut session = port
                .request(&req, b"", &mut |item| seen.take(item))
                .expect("request");
            let held = if push {
                "vendor\nworking\nfar-t1"
            } else {
                "vendor\nrejected\n"
            };
            crate::state_piece!(
                port,
                &mut session,
                plane::FROM_CORE,
                0,
                plane::P_LOOKUP,
                task_hit("t1", held).as_bytes(),
                &mut |item| seen.take(item)
            )
            .expect("lookup");
            let value = seen.json();
            if push {
                assert_eq!(
                    value,
                    if modern {
                        serde_json::json!({"configs": []})
                    } else {
                        serde_json::json!([])
                    }
                );
            } else {
                assert_eq!(
                    value["status"]["state"],
                    if modern {
                        "TASK_STATE_REJECTED"
                    } else {
                        "rejected"
                    }
                );
                assert_eq!(value.get("kind").is_none(), modern);
            }
            assert!(seen.forwards.is_empty());
            assert_eq!(seen.ends, 1);
            port.end(session, &mut |item| seen.take(item)).expect("end");
        }
    }
}
