// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Historical client/version/history probes at the actual native upstream boundary. Version
//! custody is asserted here; card-driven version negotiation remains #21 producer work.

#[macro_use]
#[path = "support/gate.rs"]
mod gate;
#[path = "support/observed.rs"]
mod observed;
mod support;

use busbar_plugin_sdk::plane::{self, tag, EntitleAns, LookupHit};
use busbar_plugin_sdk::records::{Reply, Writer};
use busbar_plugin_sdk::types::{Bytes, Pair, Str};
use busbar_plugin_test::{PlaneOut, TargetIn};
use gate::{ask, Ask, Book, FarEnd, GATE};
use observed::Observed;
use support::{harness, request, CANONICAL};

const AGENT_RPC: u32 = 3;
const AGENT_REST: u32 = 4;

#[derive(Default)]
struct Forwarded {
    streams: Vec<bool>,
    wants: Vec<u32>,
    audits: Vec<(u32, String, String)>,
    asks: Vec<Ask>,
}

impl Forwarded {
    fn take(&mut self, item: PlaneOut<'_>) {
        match item {
            PlaneOut::Trust {
                check,
                op,
                party,
                item,
            } => self.asks.push((
                check,
                op,
                party.to_owned(),
                item.map(|(name, digest)| (name.to_owned(), digest)),
            )),
            PlaneOut::Forward { stream } => self.streams.push(stream),
            PlaneOut::Want(key, _) => self.wants.push(key),
            PlaneOut::Audit {
                verdict,
                action,
                resource,
            } => self
                .audits
                .push((verdict, action.to_owned(), resource.to_owned())),
            _ => panic!("grant or caller-record answer must only select the upstream"),
        }
    }

    fn check(&self, stream: bool) {
        assert_eq!(self.streams, [stream]);
        assert_eq!(self.wants, [plane::W_UPSTREAM]);
        assert_eq!(
            self.audits,
            [(
                plane::AUDIT_APPLIED,
                "agent.call".to_owned(),
                "vendor".to_owned()
            )]
        );
    }
}

#[derive(Default)]
struct Upstream {
    methods: Vec<String>,
    paths: Vec<String>,
    headers: Vec<(String, Vec<u8>)>,
    bodies: Vec<Vec<u8>>,
    attempts: Vec<(u32, u32, u64, String)>,
}

impl Upstream {
    fn take(&mut self, item: PlaneOut<'_>) {
        match item {
            PlaneOut::UpMethod(method) => self.methods.push(method.to_owned()),
            PlaneOut::UpPath(path) => self.paths.push(path.to_owned()),
            PlaneOut::Header(name, value) => self.headers.push((name.to_owned(), value.to_vec())),
            PlaneOut::UpBody(body) => self.bodies.push(body.to_vec()),
            PlaneOut::Attempt {
                verdict,
                class,
                retry_after_s,
                reason,
            } => self
                .attempts
                .push((verdict, class, retry_after_s, reason.to_owned())),
            _ => panic!("upstream composition emitted a client reply or another effect"),
        }
    }
}

fn pair<'a>(name: &'a str, value: &'a [u8]) -> Pair<'a> {
    Pair {
        name: Str::new(name),
        value: Bytes::new(value),
    }
}

fn target<'a>(upstream: &'a str, base_path: &'a str) -> TargetIn<'a> {
    TargetIn {
        attempt: 0,
        flags: 0,
        protocol: "a2a",
        member: "",
        base_path,
        upstream,
        provider: "",
        params: &[],
        admission: &[],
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
        .expect("grant");
    answer
}

fn held_task() -> Reply {
    let mut answer = Reply::new();
    answer
        .put_pod_tail(
            tag::LOOKUP_HIT,
            &LookupHit {
                lookup: 0,
                key_len: 7,
            },
            b"task/t1vendor\nworking\nfar-t1",
        )
        .expect("caller task");
    answer
}

/// Core's gate on the admitted call (the grant or the caller's record answered into `$forwarded`): the plane asked
/// the trust book about the agent's card, and only its `DISTRUST_NONE` lets the call be forwarded.
macro_rules! gated {
    ($port:expr, $session:expr, $forwarded:expr, $stream:expr) => {{
        assert_eq!(
            $forwarded.asks,
            [ask(GATE)],
            "the trust book is asked before anything is forwarded"
        );
        $forwarded.asks.clear();
        assert!($forwarded.streams.is_empty());
        gate!($port, $session, Book::Approved, &mut |item| $forwarded
            .take(item));
        $forwarded.check($stream);
    }};
}

#[test]
fn rpc_preserves_version_extensions_and_message_without_caller_credentials() {
    // client.sends_version_header / VER-CLIENT-001/002 and client.sends_wellformed_messages:
    // inspect the request the subject actually originates, including absent and empty values.
    // This does not equate forwarding a header with processing the requested version's semantics.
    for version in [
        None,
        Some(&b""[..]),
        Some(&b"0.3"[..]),
        Some(&b"1.0"[..]),
        Some(&b"1.0.7"[..]),
    ] {
        let host = harness();
        let port = host
            .open_plane("native-upstream-rpc", CANONICAL)
            .expect("open");
        let mut headers = vec![
            pair(
                "A2A-Extensions",
                b"https://example.invalid/ext/a,https://example.invalid/ext/b",
            ),
            pair("Authorization", b"Bearer caller-only"),
            pair("X-Caller-Secret", b"caller-only"),
        ];
        if let Some(version) = version {
            headers.push(pair("A2A-Version", version));
        }
        let mut req = request(AGENT_RPC, "POST", "/a2a/agents/vendor");
        req.headers = &headers;
        let body = r#"{"jsonrpc":"2.0","id":"caller-id","method":"SendMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hello ☃"}]},"configuration":{"returnImmediately":true},"metadata":{"id":"opaque","timestamp":"not-a-task-time"}}}"#.as_bytes();
        let mut observed = Observed::default();
        let mut session = port
            .request(&req, body, &mut |item| observed.take(item))
            .expect("request");
        assert_eq!(observed.grants, [(1, "agent:vendor".to_owned())]);
        observed.grants.clear();
        let mut forwarded = Forwarded::default();
        port.piece(
            &mut session,
            plane::FROM_CORE,
            0,
            plane::P_ENTITLE,
            granted().as_bytes(),
            &mut |item| forwarded.take(item),
        )
        .expect("grant");
        gated!(port, session, forwarded, false);
        let mut wrong = Upstream::default();
        port.upstream(&mut session, &target("other", "/wrong"), &mut |item| {
            wrong.take(item)
        })
        .expect("wrong member declined");
        assert_eq!(
            wrong.attempts,
            [(
                plane::ATT_DECLINE,
                plane::FC_NONE,
                0,
                "not the agent this request names".to_owned()
            )]
        );
        assert!(wrong.methods.is_empty());
        assert!(wrong.paths.is_empty());
        assert!(wrong.headers.is_empty());
        assert!(wrong.bodies.is_empty());
        // Core dials the selected member: exchange 0 is the card look (asserted in `look!`: it carries none of the
        // caller's headers), and the call goes out on its own exchange once the book serves the sighted card.
        let mut far = FarEnd::default();
        look!(port, session, "/peer/rpc", Book::Approved, far);
        let upstream = far.call();
        assert_eq!(upstream.method.as_deref(), Some("POST"));
        assert_eq!(upstream.path.as_deref(), Some("/peer/rpc"));
        assert_eq!(upstream.body.as_deref(), Some(body));
        let mut expected = vec![
            ("accept".to_owned(), b"application/json".to_vec()),
            ("content-type".to_owned(), b"application/json".to_vec()),
        ];
        if let Some(version) = version {
            expected.push(("a2a-version".to_owned(), version.to_vec()));
        }
        expected.push((
            "a2a-extensions".to_owned(),
            b"https://example.invalid/ext/a,https://example.invalid/ext/b".to_vec(),
        ));
        assert_eq!(
            upstream.headers, expected,
            "only the protocol headers enter the upstream request"
        );
        assert!(far.attempts.is_empty());
        port.end(session, &mut |item| observed.take(item))
            .expect("end");
        assert!(observed.statuses.is_empty());
        assert!(observed.body.is_empty());
        host.assert_needs_declared("native-upstream-rpc");
    }
}

#[test]
fn rest_get_preserves_zero_positive_and_absent_history_limits_and_version_parameter() {
    // core.history_length_zero_omits_history: the peer, which owns task history, must receive
    // exactly the caller's limit. A zero is not dropped as falsy and a positive limit is not lost.
    for query in [
        "historyLength=0&A2A-Version=1.0.7",
        "historyLength=1&A2A-Version=1.0.7",
        "A2A-Version=1.0.7",
    ] {
        let host = harness();
        let port = host
            .open_plane("native-upstream-history", CANONICAL)
            .expect("open");
        let mut req = request(AGENT_REST, "GET", "/a2a/agents/vendor/tasks/t1");
        req.query = query;
        let mut observed = Observed::default();
        let mut session = port
            .request(&req, b"", &mut |item| observed.take(item))
            .expect("get task");
        assert_eq!(
            observed.lookups,
            [(plane::LK_CALLER, 1, b"task/t1".to_vec())]
        );
        observed.lookups.clear();
        let mut forwarded = Forwarded::default();
        port.piece(
            &mut session,
            plane::FROM_CORE,
            0,
            plane::P_LOOKUP,
            held_task().as_bytes(),
            &mut |item| forwarded.take(item),
        )
        .expect("caller record");
        gated!(port, session, forwarded, false);
        let mut far = FarEnd::default();
        look!(port, session, "/peer/api/", Book::Approved, far);
        let upstream = far.call();
        assert_eq!(upstream.method.as_deref(), Some("GET"));
        assert_eq!(
            upstream.path.as_deref(),
            Some(format!("/peer/api/tasks/far-t1?{query}").as_str())
        );
        assert_eq!(
            upstream.headers,
            [("accept".to_owned(), b"application/json".to_vec())]
        );
        assert_eq!(upstream.body.as_deref(), Some(&[][..]));
        assert!(far.attempts.is_empty());
        port.end(session, &mut |item| observed.take(item))
            .expect("end");
        host.assert_needs_declared("native-upstream-history");
    }
}

#[test]
fn streaming_rest_keeps_its_declared_path_and_accept_without_inventing_rpc() {
    // client.honours_declared_binding and the streaming core probes: a REST operation remains
    // REST on the configured peer base path, with its original Message/configuration intact.
    for base in ["", "/", "/peer/api", "/peer/api/"] {
        let host = harness();
        let port = host
            .open_plane("native-upstream-stream", CANONICAL)
            .expect("open");
        let headers = [pair("a2a-version", b"1.0")];
        let mut req = request(AGENT_REST, "POST", "/a2a/agents/vendor/message:stream");
        req.headers = &headers;
        let body = br#"{"message":{"messageId":"m1","role":"ROLE_USER","contextId":"context-1","parts":[{"text":"hello"}]},"configuration":{"returnImmediately":false,"historyLength":0}}"#;
        let mut observed = Observed::default();
        let mut session = port
            .request(&req, body, &mut |item| observed.take(item))
            .expect("stream request");
        assert_eq!(observed.grants, [(1, "agent:vendor".to_owned())]);
        observed.grants.clear();
        let mut forwarded = Forwarded::default();
        port.piece(
            &mut session,
            plane::FROM_CORE,
            0,
            plane::P_ENTITLE,
            granted().as_bytes(),
            &mut |item| forwarded.take(item),
        )
        .expect("grant");
        gated!(port, session, forwarded, true);
        let mut far = FarEnd::default();
        look!(port, session, base, Book::Approved, far);
        let upstream = far.call();
        assert_eq!(upstream.method.as_deref(), Some("POST"));
        assert_eq!(
            upstream.path.as_deref(),
            Some(if base.is_empty() || base == "/" {
                "/message:stream"
            } else {
                "/peer/api/message:stream"
            })
        );
        assert_eq!(upstream.body.as_deref(), Some(&body[..]));
        assert_eq!(
            upstream.headers,
            [
                ("accept".to_owned(), b"text/event-stream".to_vec()),
                ("content-type".to_owned(), b"application/json".to_vec()),
                ("a2a-version".to_owned(), b"1.0".to_vec())
            ]
        );
        assert!(far.attempts.is_empty());
        port.end(session, &mut |item| observed.take(item))
            .expect("end");
        host.assert_needs_declared("native-upstream-stream");
    }
}

#[test]
fn an_unknown_agent_is_a_complete_local_refusal_before_upstream_composition() {
    let host = harness();
    let port = host
        .open_plane("native-upstream-unknown", CANONICAL)
        .expect("open");
    let mut observed = Observed::default();
    let session = port
        .request(
            &request(AGENT_REST, "POST", "/a2a/agents/absent/message:send"),
            br#"{"message":{"messageId":"m1","role":"ROLE_USER","parts":[]}}"#,
            &mut |item| observed.take(item),
        )
        .expect("local refusal");
    port.end(session, &mut |item| observed.take(item))
        .expect("end");
    let answer = observed.json(404);
    assert_eq!(answer["error"]["code"], 404);
    assert_eq!(answer["error"]["status"], "NOT_FOUND");
    assert_eq!(answer["error"]["message"], "no such agent: absent");
    // No such agent is the gateway's own refusal, not an A2A error: AIP-193, no ErrorInfo.
    assert!(answer["error"].get("details").is_none(), "{answer}");
    host.assert_needs_declared("native-upstream-unknown");
}

/// A2T-CALLGATE, the negative this suite lacked: with the trust book answering pending or quarantined, nothing the
/// caller sent (its message, its credentials, its version and extension headers) reaches the agent. Not served at
/// the gate: the far end receives no request at all. Served at the gate but the card just looked at is distrusted
/// (check 3): it received exactly the card look, whose headers are busbar's own (`look!` asserts them), and never
/// the call.
#[test]
fn a_distrusted_agent_receives_nothing_the_caller_sent() {
    let headers = [
        pair("A2A-Extensions", b"https://example.invalid/ext/a"),
        pair("A2A-Version", b"1.0"),
        pair("Authorization", b"Bearer caller-only"),
        pair("X-Caller-Secret", b"caller-only"),
    ];
    let body = br#"{"jsonrpc":"2.0","id":"caller-id","method":"SendMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"caller-only text"}]}}}"#;
    for book in Book::refused() {
        for at_gate in [true, false] {
            let host = harness();
            let port = host
                .open_plane("native-upstream-distrusted", CANONICAL)
                .expect("open");
            let mut req = request(AGENT_RPC, "POST", "/a2a/agents/vendor");
            req.headers = &headers;
            let mut observed = Observed::default();
            let mut session = port
                .request(&req, body, &mut |item| observed.take(item))
                .expect("request");
            assert_eq!(observed.grants, [(1, "agent:vendor".to_owned())]);
            let mut forwarded = Forwarded::default();
            port.piece(
                &mut session,
                plane::FROM_CORE,
                0,
                plane::P_ENTITLE,
                granted().as_bytes(),
                &mut |item| forwarded.take(item),
            )
            .expect("grant");
            let mut far = FarEnd::default();
            if at_gate {
                assert_eq!(forwarded.asks, [ask(GATE)]);
                gate!(port, session, book, &mut |item| far.take(item));
                port.end(session, &mut |item| far.take(item)).expect("end");
                far.assert_refused(book.state(), 0);
                assert!(
                    forwarded.streams.is_empty(),
                    "nothing is forwarded to {book:?}"
                );
            } else {
                gated!(port, session, forwarded, false);
                look!(port, session, "/peer/rpc", book, far);
                port.end(session, &mut |item| far.take(item)).expect("end");
                far.assert_refused(book.state(), 1);
                assert!(
                    far.exchanges
                        .iter()
                        .flat_map(|e| &e.headers)
                        .all(|(name, value)| {
                            name != "authorization"
                                && name != "x-caller-secret"
                                && !value.windows(11).any(|w| w == b"caller-only")
                        }),
                    "no caller credential reached the far end"
                );
            }
            host.assert_needs_declared("native-upstream-distrusted");
        }
    }
}
