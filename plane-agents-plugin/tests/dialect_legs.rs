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

use busbar_plugin_abi::fail::refused;
use busbar_plugin_abi::plane::{self, tag, EntitleAns, LookupHit, RefusalRec, TrustAns};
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
const SEND_V10_RPC: &[u8] = br#"{"jsonrpc":"2.0","id":7,"method":"SendMessage","params":{"message":{"messageId":"m-1","contextId":"ctx-1","role":"ROLE_USER","parts":[{"text":"hello"}]},"configuration":{"returnImmediately":true}}}"#;
const SEND_V10_PARAMS: &[u8] =
    br#"{"message":{"messageId":"m-1","contextId":"ctx-1","role":"ROLE_USER","parts":[{"text":"hello"}]},"configuration":{"returnImmediately":true}}"#;
const SEND_V03_RPC: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"kind":"message","messageId":"m-1","contextId":"ctx-1","role":"user","parts":[{"kind":"text","text":"hello"}]},"configuration":{"blocking":false}}}"#;
const SEND_V03_PARAMS: &[u8] = br#"{"message":{"kind":"message","messageId":"m-1","contextId":"ctx-1","role":"user","parts":[{"kind":"text","text":"hello"}]},"configuration":{"blocking":false}}"#;
/// What a v1.0 JSON-RPC agent is sent for the `send` case, byte for byte (197 bytes, the case's request units).
const SENT_V10_RPC: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"m-1","contextId":"ctx-1","role":"ROLE_USER","parts":[{"text":"hello"}]},"configuration":{"returnImmediately":true}}}"#;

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
    /// The protocol word (T_PROTOCOL) the exchange named right after its opener, if it named one.
    protocol: Option<String>,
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
    lookups: Vec<(u32, u32, Vec<u8>)>,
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
    usage: Vec<(String, u64)>,
    attempts: Vec<(u32, String)>,
    audits: Vec<(u32, String, String)>,
}

impl Seen {
    /// The response body as a gRPC caller reads it: whole uncompressed length-prefixed messages and
    /// nothing else (the payload of each, without its five-byte prefix).
    fn grpc_messages(&self) -> Vec<Vec<u8>> {
        let mut rest = self.body.as_slice();
        let mut messages = Vec::new();
        while let Some((prefix, tail)) = rest.split_first_chunk::<5>() {
            assert_eq!(prefix[0], 0, "an uncompressed gRPC message");
            let len = u32::from_be_bytes([prefix[1], prefix[2], prefix[3], prefix[4]]) as usize;
            assert!(tail.len() >= len, "a whole gRPC message");
            messages.push(tail[..len].to_vec());
            rest = &tail[len..];
        }
        assert!(rest.is_empty(), "the body is whole gRPC messages");
        messages
    }

    fn exchange(&mut self) -> &mut Exchange {
        if self.exchanges.is_empty() {
            self.exchanges.push(Exchange::default());
        }
        self.exchanges.last_mut().expect("an exchange")
    }

    fn take(&mut self, item: PlaneOut<'_>) {
        match item {
            PlaneOut::Entitle { .. } => self.grants += 1,
            PlaneOut::Lookup { flags, limit, key } => {
                self.lookups.push((flags, limit, key.to_vec()))
            }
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
            PlaneOut::UpProtocol(word) => self.exchange().protocol = Some(word.to_owned()),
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
                flags, key, value, ..
            } => self.stores.push((flags, key.to_vec(), value.to_vec())),
            PlaneOut::Ledger { thing, count } => self.usage.push((thing.to_owned(), count)),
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
                (*flags & !plane::LK_RETAIN == plane::LK_CALLER)
                    .then(|| std::str::from_utf8(key).ok()?.strip_prefix("task/"))
                    .flatten()
                    .map(str::to_owned)
            })
            .expect("the created task's record")
    }

    /// The response bytes the LEDGER rows add up to.
    fn response_bytes(&self) -> u64 {
        let rows = self
            .usage
            .iter()
            .filter(|(thing, _)| thing == "a2a.response_bytes");
        assert!(
            rows.clone().next().is_some(),
            "the response bytes are reported"
        );
        rows.map(|(_, count)| *count).sum()
    }

    /// The LEDGER rows summed per thing, in the order each thing was first stated.
    fn summed(&self) -> Vec<(String, u64)> {
        let mut sums: Vec<(String, u64)> = Vec::new();
        for (thing, count) in &self.usage {
            match sums.iter_mut().find(|(t, _)| t == thing) {
                Some((_, sum)) => *sum += count,
                None => sums.push((thing.clone(), *count)),
            }
        }
        sums
    }
}

/// Inputs between opening and ending a native session. The wire recorder observes the same
/// borrowed bytes and selected target that the host delivers.
enum SessionInput<'a> {
    Piece {
        from: u32,
        exchange: u32,
        flags: u32,
        bytes: &'a [u8],
    },
    Upstream(TargetIn<'a>),
}

impl<'a> SessionInput<'a> {
    fn core(flags: u32, reply: &'a Reply) -> Self {
        Self::Piece {
            from: plane::FROM_CORE,
            exchange: 0,
            flags,
            bytes: reply.as_bytes(),
        }
    }

    fn answer(exchange: u32, flags: u32, bytes: &'a [u8]) -> Self {
        Self::Piece {
            from: plane::FROM_UPSTREAM,
            exchange,
            flags,
            bytes,
        }
    }
}

macro_rules! deliver {
    ($port:expr, $session:expr, $seen:expr, $input:expr $(, $observe:expr)?) => {{
        let input = $input;
        $(($observe)(&input);)?
        match input {
            SessionInput::Piece { from, exchange, flags, bytes } => $port.piece(
                &mut $session, from, exchange, flags, bytes, &mut |item| $seen.take(item),
            ),
            SessionInput::Upstream(target) =>
                $port.upstream(&mut $session, &target, &mut |item| $seen.take(item)),
        }
    }};
}

/// One plane, one call: `$req` with `$body`, granted (or, naming a task, found in the caller's records as `$held`),
/// served at the gate, its card `$card` fetched on exchange 0, sighted, served again, and the call sent on exchange
/// 1. Evaluates to the session (the answer is fed next) and everything said so far.
macro_rules! called {
    ($port:expr, $req:expr, $body:expr, $held:expr, $card:expr $(, $observe:expr)? $(,)?) => {{
        let port = &$port;
        let held: Option<(&str, &str)> = $held;
        let card: &[u8] = $card;
        let mut seen = Seen::default();
        let mut session = port
            .request(&$req, $body, &mut |item| seen.take(item))
            .expect("the request");
        let mut feed = |seen: &mut Seen, input: SessionInput<'_>| {
            deliver!(port, session, seen, input $(, $observe)?).expect("session input");
        };
        match held {
            None => {
                assert_eq!(seen.grants, 1, "the caller's grant is asked");
                feed(&mut seen, SessionInput::core(plane::P_ENTITLE, &granted()));
            }
            Some((ours, value)) => {
                let key = format!("task/{ours}").into_bytes();
                assert_eq!(seen.lookups, [(plane::LK_CALLER, 1, key)], "the caller's exact task");
                feed(&mut seen, SessionInput::core(plane::P_LOOKUP, &task_hit(ours, value)));
            }
        }
        assert_eq!(seen.asks, [GATE], "the trust book is asked before anything");
        let verdict = trust(GATE, plane::DISTRUST_NONE);
        feed(&mut seen, SessionInput::core(plane::P_TRUST, &verdict));
        assert_eq!(seen.forwards.len(), 1, "forwarded once served");
        let target = TargetIn {
            attempt: 0,
            flags: 0,
            protocol: "a2a",
            member: "",
            base_path: "/peer",
            upstream: "vendor",
            provider: "",
            params: &[],
            admission: &[],
        };
        feed(&mut seen, SessionInput::Upstream(target));
        let look = &seen.exchanges[0];
        assert_eq!(look.number, 0);
        assert_eq!(look.carrier, plane::CARRIER_DEFAULT);
        assert_eq!(look.method.as_deref(), Some("GET"));
        assert_eq!(
            look.path.as_deref(),
            Some("/peer/.well-known/agent-card.json"),
            "exchange 0 is the card look"
        );
        let card_head = head(200, &[("content-type", "application/json")]);
        feed(&mut seen, SessionInput::answer(0, plane::P_HEAD, card_head.as_bytes()));
        feed(&mut seen, SessionInput::answer(0, plane::P_BODY | plane::P_END, card));
        assert_eq!(seen.sights, 1, "the card is sighted");
        assert_eq!(seen.asks, [GATE, RESIGHT]);
        let verdict = trust(RESIGHT, plane::DISTRUST_NONE);
        feed(&mut seen, SessionInput::core(plane::P_TRUST, &verdict));
        (session, seen)
    }};
}

/// The agent answers the call: `$head`, then each of `$pieces` (flags and bytes), then the end.
macro_rules! answer {
    ($port:expr, $session:expr, $seen:expr, $head:expr, $pieces:expr $(,)?) => {{
        let port = &$port;
        let head: &Reply = &$head;
        let pieces: &[(u32, &[u8])] = $pieces;
        port.piece(
            &mut $session,
            plane::FROM_UPSTREAM,
            CALL,
            plane::P_HEAD,
            head.as_bytes(),
            &mut |item| $seen.take(item),
        )
        .expect("the agent's head");
        for (flags, bytes) in pieces {
            port.piece(
                &mut $session,
                plane::FROM_UPSTREAM,
                CALL,
                *flags,
                bytes,
                &mut |item| $seen.take(item),
            )
            .expect("the agent's answer");
        }
        port.piece(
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
    let port = host
        .open_plane("legs-rpc-to-rest", CANONICAL)
        .expect("open");
    let req = request(AGENT_RPC, "POST", "/a2a/agents/vendor");
    let (mut session, mut seen) = called!(port, req, SEND_V10_RPC, None, CARD_HTTP_JSON_V10);
    let call = seen.call();
    assert_eq!(call.carrier, plane::CARRIER_DEFAULT);
    assert_eq!(call.protocol, None, "an HTTP leg names no protocol");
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
    let port = host.open_plane("legs-v03-to-v10", CANONICAL).expect("open");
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
    assert!(
        answered.get("error").is_none(),
        "success has no error member"
    );
    let task = answered.get("result").expect("success carries a result");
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
    let port = host
        .open_plane("legs-rest-to-v03", CANONICAL)
        .expect("open");
    let headers = [pair("A2A-Version", b"1.0")];
    let mut req = request(AGENT_REST, "POST", "/a2a/agents/vendor/message:send");
    req.headers = &headers;
    let (mut session, mut seen) = called!(port, req, SEND_V10_PARAMS, None, CARD_JSONRPC_V03);
    let call = seen.call();
    assert_eq!(call.method.as_deref(), Some("POST"));
    assert_eq!(call.path.as_deref(), Some("/peer"));
    assert_eq!(
        String::from_utf8_lossy(&call.body),
        String::from_utf8_lossy(SEND_V03_RPC),
        "the agent is sent A2A 0.3 JSON-RPC (216 bytes, the case's request units)"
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
    let port = host.open_plane("legs-v03-paths", CANONICAL).expect("open");
    let req = request(AGENT_REST, "POST", "/a2a/agents/vendor/v1/message:send");
    let (mut session, mut seen) = called!(port, req, SEND_V03_PARAMS, None, CARD_HTTP_JSON_V03);
    let call = seen.call();
    assert_eq!(call.method.as_deref(), Some("POST"));
    assert_eq!(call.path.as_deref(), Some("/peer/v1/message:send"));
    assert_eq!(call.body, SEND_V03_PARAMS);
    answer!(
        port,
        session,
        seen,
        &head(200, &[("content-type", "application/json")]),
        &[(plane::P_BODY, TASK_V03.as_bytes())],
    );
    port.end(session, &mut |item| seen.take(item)).expect("end");
    let ours = seen.minted();
    let answered = seen.json();
    assert_eq!(answered["kind"], "task");
    assert_eq!(answered["id"], ours.as_str());
    assert_eq!(answered["status"]["state"], "completed");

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
    let port = host
        .open_plane("legs-rest-to-grpc", CANONICAL)
        .expect("open");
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
    // The gRPC leg names its protocol on the default carrier (T_PROTOCOL; the carrier number is retired): core
    // dials it over the transport that declares `grpc`.
    assert_eq!(
        call.carrier,
        plane::CARRIER_DEFAULT,
        "no protocol carrier number"
    );
    assert_eq!(
        call.protocol.as_deref(),
        Some("grpc"),
        "the call rides gRPC"
    );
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
fn a_grpc_caller_receives_unavailable_from_a_grpc_agent() {
    // GetTaskRequest and SubscribeToTaskRequest both carry the caller's task id in field 2.
    let request_body = framed(&field(2, b"t1"));
    let mut task = field(1, b"far-t1");
    task.extend(field(2, b"c1"));
    task.extend(field(3, &[0x08, 2])); // TaskStatus { state: TASK_STATE_WORKING }
    let event = framed(&field(1, &task)); // StreamResponse { task }

    for (method, send_event) in [
        ("GetTask", false),
        ("SubscribeToTask", false),
        ("SubscribeToTask", true),
    ] {
        let host = harness();
        let port = host
            .open_plane("legs-grpc-unavailable", CANONICAL)
            .expect("open");
        let headers = [pair("content-type", b"application/grpc")];
        let path = format!("/lf.a2a.v1.A2AService/{method}");
        let mut req = request(GRPC, "POST", &path);
        req.headers = &headers;
        let (mut session, mut seen) = called!(
            port,
            req,
            &request_body,
            Some(("t1", "vendor\nworking\nfar-t1")),
            CARD_GRPC_V10,
        );
        // The gRPC leg names its protocol on the default carrier (T_PROTOCOL; CARRIER_GRPC is retired).
        assert_eq!(seen.call().carrier, plane::CARRIER_DEFAULT);
        assert_eq!(seen.call().protocol.as_deref(), Some("grpc"));
        assert_eq!(seen.call().body, framed(&field(2, b"far-t1")));

        let trailers = grpc_trailers("14");
        let mut pieces = Vec::new();
        if send_event {
            pieces.push((plane::P_BODY, event.as_slice()));
        }
        pieces.push((plane::P_TRAILERS, trailers.as_bytes()));
        answer!(
            port,
            session,
            seen,
            &head(200, &[("content-type", "application/grpc")]),
            &pieces,
        );
        port.end(session, &mut |item| seen.take(item)).expect("end");

        assert_eq!(seen.statuses, [200]);
        assert!(seen.msgs.is_empty());
        assert_eq!(seen.grpc_messages().len(), usize::from(send_event));
        let statuses: Vec<_> = seen
            .trailers
            .iter()
            .filter(|(name, _)| name == "grpc-status")
            .map(|(_, value)| value.as_slice())
            .collect();
        assert_eq!(statuses, [b"14".as_slice()]);
        assert_eq!(seen.ends, 1);
        host.assert_needs_declared("legs-grpc-unavailable");
    }
}

#[test]
fn an_interrupted_unary_reply_only_retries_task_operations_after_acceptance() {
    let get = br#"{"jsonrpc":"2.0","id":7,"method":"GetTask","params":{"id":"t1"}}"#;
    let cancel = br#"{"jsonrpc":"2.0","id":7,"method":"CancelTask","params":{"id":"t1"}}"#;
    let task = Some(("t1", "vendor\nworking\nfar-t1"));
    for card in [CARD_JSONRPC_V10, CARD_HTTP_JSON_V10] {
        for (request_body, held) in [
            (get.as_slice(), task),
            (cancel.as_slice(), task),
            (SEND_V10_RPC, None),
        ] {
            let host = harness();
            let port = host
                .open_plane("legs-interrupted-unary", CANONICAL)
                .expect("open");
            let req = request(AGENT_RPC, "POST", "/a2a/agents/vendor");
            let (mut session, mut seen) = called!(port, req, request_body, held, card);
            answer!(
                port,
                session,
                seen,
                &head(202, &[("content-type", "application/json")]),
                &[
                    (plane::P_BODY, b"{"),
                    (plane::P_ERROR, &[]),
                    (plane::P_ERROR, &[])
                ]
            );
            if held.is_some() {
                assert_eq!(seen.attempts.len(), 1);
                assert_eq!(seen.attempts[0].0, plane::ATT_RETRY);
                assert!(seen.statuses.is_empty());
                assert_eq!(seen.ends, 0);
            } else {
                assert!(seen.attempts.is_empty());
                assert_eq!(seen.statuses, [502]);
                assert_eq!(seen.json()["error"]["code"], -32006);
                assert_eq!(seen.ends, 1);
                assert_eq!(seen.response_bytes(), 1);
            }
            port.end(session, &mut |item| seen.take(item)).expect("end");
            host.assert_needs_declared("legs-interrupted-unary");
        }
    }
}

#[test]
fn grpc_streams_retry_before_data_and_bill_a_definitive_error_once() {
    let headers = [pair("content-type", b"application/grpc")];
    let mut req = request(GRPC, "POST", "/lf.a2a.v1.A2AService/SubscribeToTask");
    req.headers = &headers;
    let body = framed(&field(2, b"t1"));
    let streaming = head(200, &[("content-type", "text/event-stream")]);
    let comment = b": heartbeat\r\n\r\n";
    for (card, event) in [
        (CARD_JSONRPC_V10, &b"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32001,\"message\":\"missing\"}}\n\n"[..]),
        (CARD_HTTP_JSON_V10, &b"data: {\"error\":{\"message\":\"missing\",\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"domain\":\"a2a-protocol.org\",\"reason\":\"TASK_NOT_FOUND\"}]}}\n\n"[..]),
    ] {
        for transport_error in [true, false] {
            let host = harness();
            let port = host.open_plane("legs-grpc-first-event", CANONICAL).expect("open");
            let (mut session, mut seen) = called!(port, req, &body, Some(("t1", "vendor\nworking\nfar-t1")), card);
            let sent = seen.call().body.len() as u64;
            let split = event.len() - 1;
            for (flags, bytes) in [
                (plane::P_HEAD, streaming.as_bytes()),
                (plane::P_BODY, comment.as_slice()),
                (plane::P_BODY, &event[..split]),
            ] {
                deliver!(port, session, seen, SessionInput::answer(CALL, flags, bytes)).expect("pre-event piece");
            }
            assert!(seen.statuses.is_empty());
            assert!(seen.msgs.is_empty() && seen.body.is_empty());
            if transport_error {
                deliver!(port, session, seen, SessionInput::answer(CALL, plane::P_ERROR, &[])).expect("transport failure");
                assert_eq!(seen.attempts.len(), 1);
                assert_eq!(seen.attempts[0].0, plane::ATT_RETRY);
                assert!(seen.statuses.is_empty());
                assert!(seen.trailers.is_empty());
                assert_eq!(seen.ends, 0);
            } else {
                for (flags, bytes) in [
                    (plane::P_BODY | plane::P_END, &event[split..]),
                    (plane::P_END, &[][..]),
                    (plane::P_ERROR, &[][..]),
                ] {
                    deliver!(port, session, seen, SessionInput::answer(CALL, flags, bytes)).expect("terminal piece");
                }
                assert_eq!(seen.statuses, [200]);
                assert!(seen.msgs.is_empty() && seen.body.is_empty());
                assert!(seen.attempts.is_empty());
                assert_eq!(seen.trailers[0], ("grpc-status".to_owned(), b"5".to_vec()));
                assert_eq!(seen.ends, 1);
                assert_eq!(seen.summed(), [
                    ("a2a.request_bytes".to_owned(), sent),
                    ("a2a.response_bytes".to_owned(), (comment.len() + event.len()) as u64)
                ]);
            }
            port.end(session, &mut |item| seen.take(item)).expect("end");
            host.assert_needs_declared("legs-grpc-first-event");
        }
    }
}

#[test]
fn a_grpc_stream_cut_finishes_once_and_records_the_last_task_state() {
    let headers = [pair("content-type", b"application/grpc")];
    let mut req = request(GRPC, "POST", "/lf.a2a.v1.A2AService/SendStreamingMessage");
    req.headers = &headers;
    let mut message = field(1, b"m-1");
    message.extend(field(2, b"ctx-1"));
    message.extend([0x20, 1]);
    message.extend(field(5, &field(1, b"hello")));
    let body = framed(&field(2, &message));
    let mut failure = Reply::new();
    failure
        .put_pod_tail(
            tag::REFUSAL,
            &RefusalRec {
                status: 502,
                code: refused::R_NO_ROUTE,
            },
            b"the upstream disconnected",
        )
        .expect("the upstream refusal");

    let working = TASK_V10.replace("TASK_STATE_COMPLETED", "TASK_STATE_WORKING");
    let rejected = TASK_V10.replace("TASK_STATE_COMPLETED", "TASK_STATE_REJECTED");
    for (card, rpc) in [(CARD_JSONRPC_V10, true), (CARD_HTTP_JSON_V10, false)] {
        let event = |task: &str| {
            if rpc {
                format!("data: {{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"task\":{task}}}}}\n\n")
            } else {
                format!("data: {{\"task\":{task}}}\n\n")
            }
        };
        let first = event(&working);
        let terminal = event(TASK_V10);
        let later = event(&rejected);
        // A complete JSON line in the same piece as a forwarded event still needs its blank line.
        let unfinished = terminal.strip_suffix('\n').expect("the event's blank line");
        let later = later.strip_suffix('\n').expect("the event's blank line");
        for (initial, rest, state, messages) in [
            (format!("{first}{unfinished}"), String::new(), "failed", 1),
            (first, format!("{terminal}{later}"), "completed", 2),
        ] {
            let host = harness();
            let port = host.open_plane("legs-grpc-cut", CANONICAL).expect("open");
            let (mut session, mut seen) = called!(port, req, &body, None, card);
            let sent = seen.call().body.len() as u64;
            answer!(
                port,
                session,
                seen,
                &head(200, &[("content-type", "text/event-stream")]),
                &[
                    (plane::P_BODY, initial.as_bytes()),
                    (plane::P_BODY, rest.as_bytes()),
                    (plane::P_ERROR, failure.as_bytes()),
                    (plane::P_ERROR, failure.as_bytes()),
                ],
            );
            port.end(session, &mut |item| seen.take(item)).expect("end");
            assert_eq!(seen.statuses, [200]);
            assert!(seen.msgs.is_empty());
            assert_eq!(seen.grpc_messages().len(), messages);
            assert!(seen.attempts.is_empty());
            assert_eq!(seen.ends, 1);
            assert_eq!(seen.trailers.len(), 3);
            assert_eq!(seen.trailers[0], ("grpc-status".to_owned(), b"13".to_vec()));
            assert_eq!(
                seen.trailers[1],
                (
                    "grpc-message".to_owned(),
                    b"the%20upstream%20disconnected".to_vec()
                )
            );
            // The fresh task its first event names is counted once (`tasks`, 11f9be7), before the bytes.
            assert_eq!(
                seen.summed(),
                [
                    ("tasks".to_owned(), 1),
                    ("a2a.request_bytes".to_owned(), sent),
                    (
                        "a2a.response_bytes".to_owned(),
                        (initial.len() + rest.len()) as u64
                    )
                ]
            );

            let ours = seen.minted();
            let key = format!("task/{ours}");
            let (flags, _, value) = seen
                .stores
                .iter()
                .rev()
                .find(|(_, stored, _)| stored == key.as_bytes())
                .expect("the last task record");
            assert_eq!(*flags, plane::LK_CALLER | plane::LK_RETAIN);
            assert!(value.starts_with(format!("vendor\n{state}\x1f").as_bytes()));
            let key = format!("task_event/{ours}");
            let chain: Vec<_> = seen
                .stores
                .iter()
                .filter(|(flags, stored, _)| {
                    *flags == plane::LK_CALLER | plane::LK_CHAIN && stored == key.as_bytes()
                })
                .map(|(_, _, value)| value)
                .collect();
            assert_eq!(chain.len(), 2);
            assert!(chain[0].ends_with(b"working"));
            assert!(chain[1].ends_with(state.as_bytes()));
            host.assert_needs_declared("legs-grpc-cut");
        }
    }
}

#[test]
fn a_grpc_call_naming_a2a_0_3_is_refused_version_not_supported() {
    // cells.tsv grpc-v03 -> *: refused by design, `400 VERSION_NOT_SUPPORTED`, audited `agent.call`. Busbar serves
    // lf.a2a.v1 (A2A 1.0) only; A2A 0.3.0's own gRPC binding (package a2a.v1) is never translated.
    let host = harness();
    let port = host.open_plane("legs-grpc-v03", CANONICAL).expect("open");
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
    let port = host.open_plane("legs-stream", CANONICAL).expect("open");
    let req = request(AGENT_RPC, "POST", "/a2a/agents/vendor");
    let body = br#"{"jsonrpc":"2.0","id":7,"method":"SendStreamingMessage","params":{"message":{"messageId":"m-1","contextId":"ctx-1","role":"ROLE_USER","parts":[{"text":"hello"}]}}}"#;
    let (mut session, mut seen) = called!(port, req, body, None, CARD_HTTP_JSON_V03);
    let call = seen.call();
    assert_eq!(call.path.as_deref(), Some("/peer/v1/message:stream"));
    assert_eq!(call.header("accept"), Some(&b"text/event-stream"[..]));
    assert_eq!(call.body, br#"{"message":{"kind":"message","messageId":"m-1","contextId":"ctx-1","role":"user","parts":[{"kind":"text","text":"hello"}]}}"#);
    let first = "data: {\"kind\":\"task\",\"id\":\"far-task-1\",\"contextId\":\"ctx-1\",\"status\":{\"state\":\"working\"}}\n\n";
    let last = "data: {\"kind\":\"status-update\",\"taskId\":\"far-task-1\",\"contextId\":\"ctx-1\",\"status\":{\"state\":\"completed\"},\"final\":true}\n\n";
    let stream = format!("{first}{last}");
    let (a, b) = stream.as_bytes().split_at(first.len() + 9);
    let reply_head = head(200, &[("content-type", "text/event-stream")]);
    let mut piece = |seen: &mut Seen, flags, bytes: &[u8]| {
        port.piece(
            &mut session,
            plane::FROM_UPSTREAM,
            CALL,
            flags,
            bytes,
            &mut |item| seen.take(item),
        )
        .expect("the stream piece");
    };
    piece(&mut seen, plane::P_HEAD, reply_head.as_bytes());
    piece(&mut seen, plane::P_BODY, a);
    assert!(
        seen.body.ends_with(b"\n\n"),
        "the first event can be dispatched"
    );
    let first_events = seen.events();
    assert_eq!(first_events.len(), 1);
    assert_eq!(
        first_events[0]["result"]["task"]["status"]["state"],
        "TASK_STATE_WORKING"
    );
    assert_eq!(seen.ends, 0);
    piece(&mut seen, plane::P_BODY, b);
    assert!(
        seen.body.ends_with(b"\n\n"),
        "the second event can be dispatched"
    );
    assert_eq!(seen.events().len(), 2);
    piece(&mut seen, plane::P_END, &[]);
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
    let port = host.open_plane("legs-error", CANONICAL).expect("open");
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
    let port = host.open_plane("legs-own", CANONICAL).expect("open");
    let req = request(AGENT_RPC, "POST", "/a2a/agents/vendor");
    let (session, seen) = called!(port, req, SEND_V10_RPC, None, CARD_GRPC_AND_JSONRPC_V10);
    let call = seen.call();
    assert_eq!(call.carrier, plane::CARRIER_DEFAULT);
    assert_eq!(call.protocol, None, "an HTTP leg names no protocol");
    assert_eq!(call.path.as_deref(), Some("/peer"));
    assert_eq!(call.body, SEND_V10_RPC);
    drop(session);
    host.assert_needs_declared("legs-own");
}

#[test]
fn an_agent_whose_card_declares_no_binding_busbar_speaks_is_never_dialled() {
    // A card that declares only a binding busbar has no client for: the call is refused, nothing is sent for it.
    let host = harness();
    let port = host.open_plane("legs-unknown", CANONICAL).expect("open");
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

#[path = "support/ir_recording.rs"]
mod ir_recording;
