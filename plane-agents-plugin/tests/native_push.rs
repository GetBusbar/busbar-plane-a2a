// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Push notifications, delivered (docs/a2a.md "Push notifications"; the site's docs/a2a.mdx "Push notifications",
//! C16 and C117's PUSH-DELIVER cases), proved at the admitted native boundary with the plugin test host. Core is
//! played step by step: the caller's own task record, the destination judge, the host's signature, the trust book
//! and the agent's answers are canned records, and every effect the plane states is logged in order.
//!
//! What the plane promises and these tests hold it to:
//! - a caller sets a push config on a task Busbar holds as live (every binding's set verb); the caller's URL and
//!   credential never reach the agent: Busbar registers its own callback, `<public_url>/a2a/push`, with the agent
//!   under a per-task token, and every byte sent to the agent is scanned for the caller's canaries;
//! - an `http` callback is refused by scheme whatever the judge answers, and no setting relaxes it;
//! - the callback is judged at registration and again for every delivery: a host that turns private between the
//!   two is refused then, and nothing is queued;
//! - an event the agent pushes is one PUSH to the caller's webhook, composed from Busbar's own ids, never the
//!   agent's; the plane states it once and never again (its retries, at most three attempts, are core's queue's);
//! - the token is `<agent's task id>.<64 lower-case hex>` from the host's signature; a wrong token, another task's
//!   token, or the token of a task that has ended is refused 401 and costs nothing further (no judge, no push);
//! - Busbar's card says `pushNotifications: true` only with an `https` `public_url`.

use base64::Engine as _;
use busbar_plugin_abi::plane::{
    self, tag, JudgeAns, LookupHit, SignedRec, TrustAns, SIGN_JWS_DETACHED,
};
use busbar_plugin_abi::records::{tag as generic, Reply, U32Rec, Writer};
use busbar_plugin_abi::types::{Bytes, Pair, Str};
use busbar_plugin_test::suites::harness::Harness;
use busbar_plugin_test::suites::PlaneIn;
use busbar_plugin_test::{FakeNeeds, PlaneOut, TargetIn};

const CARD_ROOT: u32 = 1;
const ROOT_RPC: u32 = 5;
const ROOT_REST: u32 = 6;
/// Busbar's own callback endpoint, `POST /a2a/push` (public: the agent presents the per-task token).
const PUSH_IN: u32 = 11;

/// One pinned registration looked at before every call, behind an `https` `public_url`: Busbar has an address the
/// agent can call back.
const PUBLISHED: &[u8] = br#"{"format":2,"public_url":"https://gw.example","agents":{"vendor":{"pin":"cert_spki","reverify_ttl":"0s"}}}"#;
/// The same behind a plain-`http` `public_url` (a loopback deployment): no callback can be registered.
const PLAIN: &[u8] = br#"{"format":2,"public_url":"http://gw.example","agents":{"vendor":{"pin":"cert_spki","reverify_ttl":"0s"}}}"#;

/// The caller's webhook and credential: canaries that must never reach the agent.
const HOOK: &str = "https://hooks.example.com/cb";
const HOOK_HOST: &[u8] = b"hooks.example.com";
const SECRET: &[u8] = b"caller-secret-7f3a";
/// The agent's address and its own task ids: what must never reach the caller's webhook.
const BACKEND: &str = "/backend";
/// The domain the token signs ahead of the task id (docs/a2a.md "The callback token").
const DOMAIN: &[u8] = b"busbar-a2a-push-token\0";
/// The agent card the look reads (pinned by the connection: any JSON card).
const CARD: &[u8] = br#"{"name":"Vendor","version":"1.0"}"#;

/// The verified subject of a request, as core's auth answer states it: one `ID_SUBJECT` record.
const SUBJECT: &[u8] = &[
    0x50, 0, 0, 0, 5, 0, 0, 0, b'a', b'l', b'i', b'c', b'e', 0, 0, 0,
];

/// Every effect the plane states, in order, owned.
#[derive(Default)]
struct Log {
    evs: Vec<(&'static str, Vec<u8>)>,
    /// Header pairs go to the agent between an upstream method and the client's answer.
    upstream: bool,
}

impl Log {
    fn take(&mut self, out: PlaneOut<'_>) {
        let ev: (&'static str, Vec<u8>) = match out {
            PlaneOut::Respond { status } => {
                self.upstream = false;
                ("respond", status.to_string().into_bytes())
            }
            PlaneOut::Header(name, value) => {
                let mut d = format!("{name}: ").into_bytes();
                d.extend_from_slice(value);
                (if self.upstream { "up_header" } else { "header" }, d)
            }
            PlaneOut::Body(bytes) => ("body", bytes.to_vec()),
            PlaneOut::End => ("end", Vec::new()),
            PlaneOut::Forward { stream } => ("forward", stream.to_string().into_bytes()),
            PlaneOut::Entitle { grant, .. } => ("entitle", grant.as_bytes().to_vec()),
            PlaneOut::Lookup { key, .. } => ("lookup", key.to_vec()),
            PlaneOut::Store { key, value, .. } => {
                let mut d = key.to_vec();
                d.push(b'=');
                d.extend_from_slice(value);
                ("store", d)
            }
            PlaneOut::Judge { dest, .. } => ("judge", dest.as_bytes().to_vec()),
            PlaneOut::Sign { flags, payload, .. } => {
                assert_eq!(
                    flags, SIGN_JWS_DETACHED,
                    "the token is a detached signature"
                );
                ("sign", payload.to_vec())
            }
            PlaneOut::Trust { check, .. } => ("trust", check.to_string().into_bytes()),
            PlaneOut::Sight { party, .. } => ("sight", party.as_bytes().to_vec()),
            PlaneOut::Push { recs, .. } => {
                let mut d = Vec::new();
                for rec in recs {
                    let rec = rec.expect("the push is framed records");
                    match rec.tag {
                        generic::H_METHOD => {
                            d.extend_from_slice(b"method ");
                            d.extend_from_slice(rec.text().expect("a method").as_bytes());
                        }
                        tag::PUSH_URL => {
                            d.extend_from_slice(b"url ");
                            d.extend_from_slice(rec.text().expect("a url").as_bytes());
                        }
                        generic::PAIR => {
                            let (name, value) = rec.pair().expect("a header");
                            d.extend_from_slice(format!("header {name}: ").as_bytes());
                            d.extend_from_slice(value);
                        }
                        tag::BODY => {
                            d.extend_from_slice(b"body ");
                            d.extend_from_slice(rec.body);
                        }
                        // busbar-plugin-abi PUSH_REF and PUSH_TRUST (PUSH-CORE; the ABI pin predates them).
                        0x0167 => {
                            d.extend_from_slice(b"ref ");
                            d.extend_from_slice(rec.text().expect("a reference").as_bytes());
                        }
                        0x0166 => d.extend_from_slice(b"pinned"),
                        other => panic!("a push carries record {other:#x}"),
                    }
                    d.push(b'\n');
                }
                ("push", d)
            }
            PlaneOut::Attempt { reason, .. } => ("attempt", reason.as_bytes().to_vec()),
            PlaneOut::Audit { action, .. } => ("audit", action.as_bytes().to_vec()),
            PlaneOut::UpNew { exchange, .. } => {
                self.upstream = true;
                ("up_new", exchange.to_string().into_bytes())
            }
            PlaneOut::UpMethod(method) => {
                self.upstream = true;
                ("up_method", method.as_bytes().to_vec())
            }
            PlaneOut::UpPath(path) => ("up_path", path.as_bytes().to_vec()),
            PlaneOut::UpBody(bytes) => ("up_body", bytes.to_vec()),
            PlaneOut::Usage { class, amount, .. } => {
                ("usage", format!("{class}={amount}").into_bytes())
            }
            _ => ("other", Vec::new()),
        };
        self.evs.push(ev);
    }

    fn of<'s>(&'s self, kind: &'s str) -> impl Iterator<Item = &'s [u8]> + 's {
        self.evs
            .iter()
            .filter(move |(k, _)| *k == kind)
            .map(|(_, d)| d.as_slice())
    }

    fn count(&self, kind: &str) -> usize {
        self.of(kind).count()
    }

    fn texts(&self, kind: &str) -> Vec<String> {
        self.of(kind)
            .map(|d| String::from_utf8_lossy(d).into_owned())
            .collect()
    }

    fn statuses(&self) -> Vec<u16> {
        self.texts("respond")
            .iter()
            .map(|t| t.parse().expect("a status"))
            .collect()
    }

    fn body(&self) -> Vec<u8> {
        self.of("body").flatten().copied().collect()
    }

    /// Every byte the agent was sent: methods, paths, header pairs and bodies.
    fn to_agent(&self) -> Vec<u8> {
        let mut all = Vec::new();
        for (kind, d) in &self.evs {
            if matches!(*kind, "up_method" | "up_path" | "up_header" | "up_body") {
                all.extend_from_slice(d);
                all.push(b'\n');
            }
        }
        all
    }

    /// Whether any effect, of any kind, carries `needle`.
    fn holds(&self, needle: &[u8]) -> bool {
        self.evs.iter().any(|(_, d)| contains(d, needle))
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn harness() -> Harness {
    Harness::admit(&busbar_plane_agents::PLUGIN, FakeNeeds::new())
        .expect("the native host admits the A2A image")
}

fn request<'a>(route: u32, method: &'a str, path: &'a str) -> PlaneIn<'a> {
    PlaneIn {
        route,
        flags: 0,
        auth: 1,
        method,
        path,
        query: "",
        headers: &[],
        identity: SUBJECT,
        request_id: 1,
        carrier: 0,
        work: "",
        ticket_record: &[],
    }
}

/// The agent's `POST /a2a/push`: public, no identity, the token as `Authorization: Bearer`.
fn pushed<'a>(headers: &'a [Pair<'a>]) -> PlaneIn<'a> {
    PlaneIn {
        route: PUSH_IN,
        flags: 0,
        auth: plane::CALLER_PUBLIC,
        method: "POST",
        path: "/a2a/push",
        query: "",
        headers,
        identity: &[],
        request_id: 2,
        carrier: 0,
        work: "",
        ticket_record: &[],
    }
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

fn header<'a>(name: &'a str, value: &'a str) -> Pair<'a> {
    Pair {
        name: Str::new(name),
        value: Bytes::new(value.as_bytes()),
    }
}

fn target<'a>(base_path: &'a str) -> TargetIn<'a> {
    TargetIn {
        attempt: 0,
        flags: 0,
        dialect: "a2a",
        model: "",
        base_path,
        upstream: "vendor",
        provider: "",
        params: &[],
        admission: &[],
    }
}

/// The caller's own record of task `id`: `vendor`, `state`, the agent's id `far`.
fn held(id: &str, state: &str, far: &str) -> Reply {
    let key = format!("task/{id}");
    let mut tail = key.as_bytes().to_vec();
    tail.extend_from_slice(format!("vendor\n{state}\n{far}").as_bytes());
    let mut r = Reply::new();
    r.put_pod_tail(
        tag::LOOKUP_HIT,
        &LookupHit {
            lookup: 0,
            key_len: u32::try_from(key.len()).expect("short key"),
        },
        &tail,
    )
    .expect("lookup hit");
    r
}

/// Core's destination guard on the callback (JUDGE check 1).
fn judged(verdict: u32) -> Reply {
    let mut r = Reply::new();
    r.put_pod(tag::JUDGE_ANS, &JudgeAns { check: 1, verdict })
        .expect("judge answer");
    r
}

/// The host's detached signature (64 bytes of `byte`) under SIGN check 1.
fn signed(byte: u8) -> Reply {
    let mut nested = Reply::new();
    nested
        .put_text(tag::SG_PROTECTED, "eyJhbGciOiJFZERTQSJ9")
        .expect("protected");
    nested
        .put_text(
            tag::SG_SIGNATURE,
            &base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([byte; 64]),
        )
        .expect("signature");
    let mut r = Reply::new();
    r.put_pod_tail(
        tag::SIGNED,
        &SignedRec {
            check: 1,
            status: 0,
        },
        nested.as_bytes(),
    )
    .expect("signed");
    r
}

/// The token a signature of 64 `byte`s gives the agent's task `far`.
fn token_of(far: &str, byte: u8) -> String {
    let mut token = format!("{far}.");
    for _ in 0..32 {
        token.push_str(&format!("{byte:02x}"));
    }
    token
}

fn trusted(check: u32) -> Reply {
    let mut r = Reply::new();
    r.put_pod_tail(
        tag::TRUST_ANS,
        &TrustAns {
            check,
            verdict: plane::DISTRUST_NONE,
        },
        &[],
    )
    .expect("trust answer");
    r
}

fn head(status: u32) -> Reply {
    let mut r = Reply::new();
    r.put_pod(
        generic::H_STATUS,
        &U32Rec {
            value: status,
            _r: 0,
        },
    )
    .expect("status");
    r.put_pair(generic::PAIR, "content-type", b"application/json")
        .expect("content type");
    r
}

/// One `piece` into the session, its effects into the log.
macro_rules! piece {
    ($port:expr, $session:ident, $from:expr, $exchange:expr, $flags:expr, $bytes:expr, $log:ident) => {
        $port
            .piece(&mut $session, $from, $exchange, $flags, $bytes, &mut |o| {
                $log.take(o)
            })
            .expect("the plane takes the piece")
    };
}

/// The set verb (HTTP+JSON, v0.3 shape) for task `task`, with the caller's credential.
fn set_body(url: &str) -> Vec<u8> {
    format!(
        r#"{{"taskId":"t","pushNotificationConfig":{{"id":"cb-1","url":"{url}","authentication":{{"schemes":["Bearer"],"credentials":"{}"}}}}}}"#,
        String::from_utf8_lossy(SECRET)
    )
    .into_bytes()
}

/// A whole set on `task` (the agent's id `far`), the host signing with `byte`, the agent accepting Busbar's
/// callback: the log of every effect, ending with the caller's answer.
macro_rules! register {
    ($port:expr, $task:expr, $far:expr, $byte:expr) => {{
    let (port, task, far, byte): (&_, &str, &str, u8) = (&$port, $task, $far, $byte);
    let mut log = Log::default();
    let path = format!("/a2a/tasks/{task}/pushNotificationConfigs");
    let body = set_body(HOOK);
    let mut session = port
        .request(&request(ROOT_REST, "POST", &path), &body, &mut |o| {
            log.take(o)
        })
        .expect("request");
    assert_eq!(log.count("lookup"), 1, "the caller's own task is found first");
    piece!(
        port,
        session,
        plane::FROM_CORE,
        0,
        plane::P_LOOKUP,
        held(task, "working", far).as_bytes(),
        log
    );
    assert_eq!(log.texts("judge"), [HOOK], "the callback is judged once");
    piece!(
        port,
        session,
        plane::FROM_CORE,
        0,
        plane::P_JUDGED,
        judged(plane::DEST_ALLOWED).as_bytes(),
        log
    );
    let mut payload = DOMAIN.to_vec();
    payload.extend_from_slice(task.as_bytes());
    assert_eq!(
        log.of("sign").collect::<Vec<_>>(),
        [payload.as_slice()],
        "the token is the host's signature over the domain and Busbar's task id"
    );
    piece!(
        port,
        session,
        plane::FROM_CORE,
        0,
        plane::P_SIGNED,
        signed(byte).as_bytes(),
        log
    );
    assert_eq!(log.texts("trust"), ["1"], "the agent's card is asked first");
    assert_eq!(log.count("forward"), 0, "nothing goes out before the book");
    piece!(
        port,
        session,
        plane::FROM_CORE,
        0,
        plane::P_TRUST,
        trusted(1).as_bytes(),
        log
    );
    assert_eq!(log.count("forward"), 1, "the agent is reached for Busbar's callback");
    port.upstream(&mut session, &target(BACKEND), &mut |o| log.take(o))
        .expect("exchange 0");
    // `reverify_ttl: 0s`: exchange 0 looks at the card, then the registration goes out on its own exchange.
    piece!(
        port,
        session,
        plane::FROM_UPSTREAM,
        0,
        plane::P_HEAD,
        head(200).as_bytes(),
        log
    );
    piece!(
        port,
        session,
        plane::FROM_UPSTREAM,
        0,
        plane::P_BODY | plane::P_END,
        CARD,
        log
    );
    assert_eq!(log.texts("trust"), ["1", "3"], "the sighted card is asked again");
    piece!(
        port,
        session,
        plane::FROM_CORE,
        0,
        plane::P_TRUST,
        trusted(3).as_bytes(),
        log
    );
    assert_eq!(log.texts("up_new"), ["1"], "the registration has its own exchange");
    piece!(
        port,
        session,
        plane::FROM_UPSTREAM,
        1,
        plane::P_HEAD,
        head(200).as_bytes(),
        log
    );
    piece!(
        port,
        session,
        plane::FROM_UPSTREAM,
        1,
        plane::P_BODY | plane::P_END,
        b"{}",
        log
    );
    port.end(session, &mut |o| log.take(o)).expect("end");
    log
    }};
}

/// The agent pushes `body` with `token`: the log of the push session up to the judge's question (if any).
struct Push {
    log: Log,
}

macro_rules! push_event {
    ($port:expr, $token:expr, $body:expr, $verdict:expr) => {{
        let (port, token, body, verdict): (&_, &str, &[u8], u32) =
            (&$port, $token, $body, $verdict);
        let mut log = Log::default();
        let auth = bearer(token);
        let headers = [header("authorization", &auth)];
        let mut session = port
            .request(&pushed(&headers), body, &mut |o| log.take(o))
            .expect("request");
        if log.count("judge") == 1 {
            piece!(
                port,
                session,
                plane::FROM_CORE,
                0,
                plane::P_JUDGED,
                judged(verdict).as_bytes(),
                log
            );
        }
        port.end(session, &mut |o| log.take(o)).expect("end");
        Push { log }
    }};
}

impl Push {
    /// Refused with `status` and the one sentence, at no further cost: nothing judged, queued or stored.
    fn refused(&self, status: u16) {
        assert_eq!(self.log.statuses(), [status], "{}", self.text());
        assert_eq!(self.log.count("judge"), 0, "a refused push asks nothing");
        assert_eq!(self.log.count("push"), 0, "a refused push queues nothing");
        assert_eq!(self.log.count("store"), 0, "a refused push records nothing");
        let body: serde_json::Value =
            serde_json::from_slice(&self.log.body()).expect("a JSON refusal");
        assert!(body["error"]["message"].is_string(), "{body}");
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.log.body()).into_owned()
    }
}

/// C16/C117: a set on the caller's live task registers Busbar's own callback with the agent, under the per-task
/// token, and answers the caller with its config (the url, never the credential). The agent is sent Busbar's
/// address and token only: every byte it receives is scanned for the caller's webhook and credential. An event
/// the agent then pushes with that token is one POST to the caller's webhook, with the caller's credential, the
/// state the agent reported and Busbar's task id, never the agent's id or address.
#[test]
fn native_push_a_set_registers_busbars_callback_and_an_event_is_one_post_to_the_callers_webhook() {
    let host = harness();
    let port = host.open_plane("push-deliver", PUBLISHED).expect("open");
    let log = register!(port, "t1", "far-1", 7);

    let to_agent = log.to_agent();
    assert!(!to_agent.is_empty(), "the agent was sent the registration");
    for canary in [HOOK_HOST, SECRET] {
        assert!(
            !contains(&to_agent, canary),
            "the agent received the caller's `{}`: {}",
            String::from_utf8_lossy(canary),
            String::from_utf8_lossy(&to_agent)
        );
    }
    let token = token_of("far-1", 7);
    for busbars in [b"https://gw.example/a2a/push".as_slice(), token.as_bytes()] {
        assert!(
            contains(&to_agent, busbars),
            "the agent is given Busbar's callback and token, not `{}`: {}",
            String::from_utf8_lossy(busbars),
            String::from_utf8_lossy(&to_agent)
        );
    }
    assert!(
        log.texts("up_path")
            .iter()
            .any(|p| p == "/backend/tasks/far-1/pushNotificationConfigs"),
        "the registration names the agent's own task id: {:?}",
        log.texts("up_path")
    );
    assert!(
        !contains(&to_agent, b"t1/") && !contains(&to_agent, b"\"t1\""),
        "Busbar's task id never reaches the agent"
    );
    assert_eq!(log.statuses(), [200], "the caller's set is answered");
    let answer: serde_json::Value = serde_json::from_slice(&log.body()).expect("JSON");
    assert!(
        contains(&log.body(), HOOK.as_bytes()),
        "the caller reads back its url: {answer}"
    );
    assert!(
        !log.holds(SECRET),
        "the caller's credential is echoed or stated nowhere"
    );

    let event = br#"{
        "id":"far-1","contextId":"far-1","kind":"task",
        "status":{"state":"input-required","message":{"parts":[{"kind":"text","text":"private status"}]}},
        "artifacts":[{"name":"private report","parts":[{"kind":"data","data":{"answer":"private result"}}]}]
    }"#;
    let push = push_event!(port, &token, event, plane::DEST_ALLOWED);
    assert_eq!(
        push.log.texts("judge"),
        [HOOK],
        "the callback is judged again for the delivery"
    );
    assert_eq!(push.log.statuses(), [202], "{}", push.text());
    let queued = push.log.texts("push");
    assert_eq!(queued.len(), 1, "one event is one push: {queued:?}");
    let onward = &queued[0];
    assert!(onward.contains("method POST\n"), "{onward}");
    assert!(onward.contains(&format!("url {HOOK}\n")), "{onward}");
    assert!(
        onward.contains("ref t1\n"),
        "the outcome is reported under Busbar's own task id: {onward}"
    );
    assert!(
        !onward.contains("pinned"),
        "no CA configured: the public roots: {onward}"
    );
    assert!(
        onward.contains(&format!(
            "header authorization: Bearer {}\n",
            String::from_utf8_lossy(SECRET)
        )),
        "the caller's credential rides the delivery: {onward}"
    );
    let body = onward
        .lines()
        .find_map(|line| line.strip_prefix("body "))
        .expect("a body");
    let note: serde_json::Value = serde_json::from_str(body).expect("a JSON notification");
    assert_eq!(note["id"], "t1", "Busbar's task id: {note}");
    assert_eq!(note["status"]["state"], "input-required", "{note}");
    assert!(note["status"]["timestamp"].is_string(), "{note}");
    for leak in [
        "far-1",
        BACKEND,
        "private status",
        "private report",
        "private result",
    ] {
        assert!(
            !body.contains(leak),
            "the agent's `{leak}` reached the webhook: {body}"
        );
    }
}

/// C16: an `http` callback is refused by scheme whatever the destination judge answers (an operator allowance
/// included): nothing is signed, registered, sent to the agent or queued.
#[test]
fn native_push_an_http_callback_is_refused_by_scheme_whatever_the_judge_answers() {
    let host = harness();
    let port = host.open_plane("push-http", PUBLISHED).expect("open");
    for verdict in [
        plane::DEST_ALLOWED,
        plane::DEST_PLAINTEXT,
        plane::DEST_SCHEME,
    ] {
        let mut log = Log::default();
        let body = set_body("http://hooks.example.com/cb");
        let mut session = port
            .request(
                &request(ROOT_REST, "POST", "/a2a/tasks/t1/pushNotificationConfigs"),
                &body,
                &mut |o| log.take(o),
            )
            .expect("request");
        piece!(
            port,
            session,
            plane::FROM_CORE,
            0,
            plane::P_LOOKUP,
            held("t1", "working", "far-1").as_bytes(),
            log
        );
        piece!(
            port,
            session,
            plane::FROM_CORE,
            0,
            plane::P_JUDGED,
            judged(verdict).as_bytes(),
            log
        );
        port.end(session, &mut |o| log.take(o)).expect("end");
        let status = log.statuses();
        assert!(
            status.len() == 1 && (400..500).contains(&status[0]),
            "verdict {verdict}: {status:?}"
        );
        assert!(
            contains(&log.body(), b"must be https"),
            "verdict {verdict}: refused by scheme: {}",
            String::from_utf8_lossy(&log.body())
        );
        for kind in ["sign", "forward", "up_method", "push", "store"] {
            assert_eq!(
                log.count(kind),
                0,
                "verdict {verdict}: the plane stated {kind}"
            );
        }
        assert!(
            !log.holds(SECRET),
            "verdict {verdict}: the credential went somewhere"
        );
    }
}

/// C16: a callback whose host resolves private is refused at registration, in the judge's words, before anything
/// is signed or sent to the agent.
#[test]
fn native_push_a_private_callback_is_refused_at_registration() {
    let host = harness();
    let port = host
        .open_plane("push-private-set", PUBLISHED)
        .expect("open");
    let mut log = Log::default();
    let body = set_body(HOOK);
    let mut session = port
        .request(
            &request(ROOT_REST, "POST", "/a2a/tasks/t1/pushNotificationConfigs"),
            &body,
            &mut |o| log.take(o),
        )
        .expect("request");
    piece!(
        port,
        session,
        plane::FROM_CORE,
        0,
        plane::P_LOOKUP,
        held("t1", "working", "far-1").as_bytes(),
        log
    );
    piece!(
        port,
        session,
        plane::FROM_CORE,
        0,
        plane::P_JUDGED,
        judged(plane::DEST_INTERNAL).as_bytes(),
        log
    );
    port.end(session, &mut |o| log.take(o)).expect("end");
    let status = log.statuses();
    assert!(
        status.len() == 1 && (400..500).contains(&status[0]),
        "{status:?}"
    );
    assert!(
        contains(&log.body(), b"INTERNAL"),
        "{}",
        String::from_utf8_lossy(&log.body())
    );
    for kind in ["sign", "forward", "up_method", "push"] {
        assert_eq!(log.count(kind), 0, "the plane stated {kind}");
    }
}

/// C16: the guard runs again on every delivery: a callback that passed at registration and resolves private at
/// delivery is not queued. The agent's push itself is accepted (202): the agent did its part.
#[test]
fn native_push_a_callback_turned_private_is_refused_at_delivery() {
    let host = harness();
    let port = host
        .open_plane("push-private-deliver", PUBLISHED)
        .expect("open");
    register!(port, "t1", "far-1", 7);
    let event = br#"{"id":"far-1","kind":"task","status":{"state":"input-required"}}"#;
    let push = push_event!(port, &token_of("far-1", 7), event, plane::DEST_INTERNAL);
    assert_eq!(push.log.texts("judge"), [HOOK], "judged again at delivery");
    assert_eq!(push.log.statuses(), [202], "{}", push.text());
    assert_eq!(
        push.log.count("push"),
        0,
        "a private callback is never queued"
    );
    assert!(
        !push.log.holds(SECRET),
        "the credential is never stated for a refused host"
    );
}

/// C16 "at most three attempts in all", the plane's half: one event is stated as one PUSH, once; the same report
/// again moves nothing and queues nothing. The plane never re-sends: every further attempt is core's push queue's,
/// bounded by its retry policy (NEEDS: core's `PUSH_ATTEMPTS` is 8, not the site's 3).
#[test]
fn native_push_an_event_is_pushed_once_and_never_again_by_the_plane() {
    let host = harness();
    let port = host.open_plane("push-once", PUBLISHED).expect("open");
    register!(port, "t1", "far-1", 7);
    let token = token_of("far-1", 7);
    let interrupted = br#"{"id":"far-1","kind":"task","status":{"state":"input-required"}}"#;
    let first = push_event!(port, &token, interrupted, plane::DEST_ALLOWED);
    assert_eq!(first.log.count("push"), 1, "{}", first.text());
    for _ in 0..3 {
        let again = push_event!(port, &token, interrupted, plane::DEST_ALLOWED);
        assert_eq!(again.log.statuses(), [202], "{}", again.text());
        assert_eq!(again.log.count("judge"), 0, "the same state moves nothing");
        assert_eq!(
            again.log.count("push"),
            0,
            "the same state is never pushed again"
        );
    }
}

/// The token is the task's capability and nothing more: another task's token, a forged one, or a token whose task
/// has ended is refused 401 with the one sentence, and costs nothing further.
#[test]
fn native_push_a_token_is_bound_to_its_task_and_dies_with_it() {
    let host = harness();
    let port = host.open_plane("push-token", PUBLISHED).expect("open");
    register!(port, "t1", "far-1", 7);
    register!(port, "t2", "far-2", 9);
    let event = |far: &str, state: &str| {
        format!(r#"{{"id":"{far}","kind":"task","status":{{"state":"{state}"}}}}"#).into_bytes()
    };

    // Task 1's signature presented for task 2, a forged signature, no token at all.
    let crossed = format!("far-2.{}", &token_of("far-1", 7)["far-1.".len()..]);
    push_event!(
        port,
        &crossed,
        &event("far-2", "working"),
        plane::DEST_ALLOWED
    )
    .refused(401);
    push_event!(
        port,
        &token_of("far-1", 8),
        &event("far-1", "working"),
        plane::DEST_ALLOWED
    )
    .refused(401);
    let mut log = Log::default();
    let session = port
        .request(&pushed(&[]), &event("far-1", "working"), &mut |o| {
            log.take(o)
        })
        .expect("request");
    port.end(session, &mut |o| log.take(o)).expect("end");
    Push { log }.refused(401);

    // Task 1 ends: its terminal report is delivered, and then its token is dead.
    let token = token_of("far-1", 7);
    let done = push_event!(
        port,
        &token,
        &event("far-1", "completed"),
        plane::DEST_ALLOWED
    );
    assert_eq!(done.log.statuses(), [202], "{}", done.text());
    assert_eq!(
        done.log.count("push"),
        1,
        "the terminal report is delivered"
    );
    let after = push_event!(
        port,
        &token,
        &event("far-1", "working"),
        plane::DEST_ALLOWED
    );
    after.refused(401);
    assert!(
        after
            .text()
            .contains("addressed by the push token busbar registered with the agent"),
        "{}",
        after.text()
    );
    // Task 2's token still serves task 2.
    let other = push_event!(
        port,
        &token_of("far-2", 9),
        &event("far-2", "input-required"),
        plane::DEST_ALLOWED
    );
    assert_eq!(other.log.count("push"), 1, "{}", other.text());
}

/// The push callback is CALLER_PUBLIC on the admitted image, never ANYONE: core reads no busbar credential there and
/// ignores a presented one, so the agent's own bearer (busbar's per-task token, which no busbar auth instance knows)
/// is never verified by core, refused with core's 401 or stripped: it reaches the plane as sent, under
/// `PlaneReq.auth` CALLER_PUBLIC with no identity, and the plane alone judges it. A foreign bearer is therefore
/// answered by the plane's own push-token refusal, and the registered one is delivered. Busbar's card and the RFC
/// 9728 document are public the same way.
#[test]
fn native_push_the_callback_is_public_so_the_agents_own_bearer_is_judged_by_the_plane() {
    const RESOURCE_METADATA: u32 = 13;
    let host = harness();
    let port = host.open_plane("push-public", PUBLISHED).expect("open");
    for route in [PUSH_IN, CARD_ROOT, RESOURCE_METADATA] {
        assert_eq!(
            port.route_caller(route),
            Some(plane::CALLER_PUBLIC),
            "route {route}"
        );
    }
    assert_eq!(pushed(&[]).auth, plane::CALLER_PUBLIC);
    assert!(pushed(&[]).identity.is_empty());
    register!(port, "t1", "far-1", 7);
    let event = br#"{"id":"far-1","kind":"task","status":{"state":"working"}}"#;

    // A bearer busbar never issued: the plane saw it (core ignored it) and refuses it in its own words.
    let foreign = push_event!(port, "not-a-busbar-token", event, plane::DEST_ALLOWED);
    foreign.refused(401);
    assert!(
        foreign
            .text()
            .contains("addressed by the push token busbar registered with the agent"),
        "{}",
        foreign.text()
    );

    // The token busbar registered, presented as the agent's own bearer: delivered.
    let delivered = push_event!(port, &token_of("far-1", 7), event, plane::DEST_ALLOWED);
    assert_eq!(delivered.log.statuses(), [202], "{}", delivered.text());
    assert_eq!(delivered.log.count("push"), 1, "{}", delivered.text());
}

/// The endpoint bounds what a token may cost: a body over 64 KiB is 413, a body that is not JSON is 400, and past
/// 60 pushes in the task's 60-second window the answer is 429 with `Retry-After: 60`.
#[test]
fn native_push_the_push_endpoint_bounds_size_shape_and_volume() {
    let host = harness();
    let port = host.open_plane("push-bounds", PUBLISHED).expect("open");
    register!(port, "t1", "far-1", 7);
    let token = token_of("far-1", 7);
    push_event!(
        port,
        &token,
        &vec![b' '; 64 * 1024 + 1],
        plane::DEST_ALLOWED
    )
    .refused(413);
    push_event!(port, &token, b"not json", plane::DEST_ALLOWED).refused(400);
    // Two of the window's 60 are spent above; a report with no state moves nothing and is 202.
    for n in 2..60 {
        let quiet = push_event!(port, &token, b"{}", plane::DEST_ALLOWED);
        assert_eq!(quiet.log.statuses(), [202], "push {n}: {}", quiet.text());
    }
    let over = push_event!(port, &token, b"{}", plane::DEST_ALLOWED);
    over.refused(429);
    assert!(
        over.log
            .texts("header")
            .iter()
            .any(|h| h == "retry-after: 60"),
        "{:?}",
        over.log.texts("header")
    );
}

/// The read verbs answer from Busbar's own registration, never the agent, and never echo the credential; a
/// delete retires the token.
#[test]
fn native_push_get_list_and_delete_answer_from_busbar_and_never_echo_the_credential() {
    let host = harness();
    let port = host.open_plane("push-read", PUBLISHED).expect("open");
    register!(port, "t1", "far-1", 7);
    for (method, path) in [
        ("GET", "/a2a/tasks/t1/pushNotificationConfigs"),
        ("GET", "/a2a/tasks/t1/pushNotificationConfigs/cb-1"),
        ("DELETE", "/a2a/tasks/t1/pushNotificationConfigs/cb-1"),
    ] {
        let mut log = Log::default();
        let mut session = port
            .request(&request(ROOT_REST, method, path), &[], &mut |o| log.take(o))
            .expect("request");
        piece!(
            port,
            session,
            plane::FROM_CORE,
            0,
            plane::P_LOOKUP,
            held("t1", "working", "far-1").as_bytes(),
            log
        );
        port.end(session, &mut |o| log.take(o)).expect("end");
        assert_eq!(
            log.statuses(),
            [200],
            "{method} {path}: {}",
            String::from_utf8_lossy(&log.body())
        );
        for kind in ["forward", "up_method", "judge", "push"] {
            assert_eq!(
                log.count(kind),
                0,
                "{method} {path}: the plane stated {kind}"
            );
        }
        assert!(
            !log.holds(SECRET),
            "{method} {path}: the credential was echoed"
        );
        if method == "GET" {
            assert!(
                contains(&log.body(), HOOK.as_bytes()),
                "{method} {path}: {}",
                String::from_utf8_lossy(&log.body())
            );
        }
    }
    let event = br#"{"id":"far-1","kind":"task","status":{"state":"working"}}"#;
    push_event!(port, &token_of("far-1", 7), event, plane::DEST_ALLOWED).refused(401);
}

/// The JSON-RPC set (v1.0 spelling) takes the same path: the caller's url and credential never reach the agent.
#[test]
fn native_push_the_json_rpc_set_never_hands_the_agent_the_callers_callback() {
    let host = harness();
    let port = host.open_plane("push-rpc", PUBLISHED).expect("open");
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":3,"method":"CreateTaskPushNotificationConfig","params":{{"taskId":"t1","id":"cb-1","url":"{HOOK}","authentication":{{"scheme":"Bearer","credentials":"{}"}}}}}}"#,
        String::from_utf8_lossy(SECRET)
    );
    let mut log = Log::default();
    let mut session = port
        .request(
            &request(ROOT_RPC, "POST", "/a2a"),
            body.as_bytes(),
            &mut |o| log.take(o),
        )
        .expect("request");
    piece!(
        port,
        session,
        plane::FROM_CORE,
        0,
        plane::P_LOOKUP,
        held("t1", "working", "far-1").as_bytes(),
        log
    );
    piece!(
        port,
        session,
        plane::FROM_CORE,
        0,
        plane::P_JUDGED,
        judged(plane::DEST_ALLOWED).as_bytes(),
        log
    );
    assert_eq!(
        log.count("sign"),
        1,
        "{:?}",
        log.evs.iter().map(|e| e.0).collect::<Vec<_>>()
    );
    piece!(
        port,
        session,
        plane::FROM_CORE,
        0,
        plane::P_SIGNED,
        signed(7).as_bytes(),
        log
    );
    piece!(
        port,
        session,
        plane::FROM_CORE,
        0,
        plane::P_TRUST,
        trusted(1).as_bytes(),
        log
    );
    port.upstream(&mut session, &target(BACKEND), &mut |o| log.take(o))
        .expect("exchange 0");
    piece!(
        port,
        session,
        plane::FROM_UPSTREAM,
        0,
        plane::P_HEAD,
        head(200).as_bytes(),
        log
    );
    piece!(
        port,
        session,
        plane::FROM_UPSTREAM,
        0,
        plane::P_BODY | plane::P_END,
        CARD,
        log
    );
    piece!(
        port,
        session,
        plane::FROM_CORE,
        0,
        plane::P_TRUST,
        trusted(3).as_bytes(),
        log
    );
    piece!(
        port,
        session,
        plane::FROM_UPSTREAM,
        1,
        plane::P_HEAD,
        head(200).as_bytes(),
        log
    );
    piece!(
        port,
        session,
        plane::FROM_UPSTREAM,
        1,
        plane::P_BODY | plane::P_END,
        br#"{"jsonrpc":"2.0","id":1,"result":{}}"#,
        log
    );
    port.end(session, &mut |o| log.take(o)).expect("end");
    let to_agent = log.to_agent();
    assert!(
        contains(&to_agent, b"CreateTaskPushNotificationConfig"),
        "{}",
        String::from_utf8_lossy(&to_agent)
    );
    assert!(
        contains(&to_agent, b"\"far-1\""),
        "{}",
        String::from_utf8_lossy(&to_agent)
    );
    for canary in [HOOK_HOST, SECRET] {
        assert!(
            !contains(&to_agent, canary),
            "the agent received `{}`",
            String::from_utf8_lossy(canary)
        );
    }
    assert_eq!(log.statuses(), [200]);
    let answer: serde_json::Value = serde_json::from_slice(&log.body()).expect("JSON");
    assert_eq!(answer["id"], 3, "{answer}");
    assert_eq!(answer["result"]["url"], HOOK, "{answer}");
    assert_eq!(answer["result"]["taskId"], "t1", "{answer}");
    assert!(answer["result"].get("authentication").is_none(), "{answer}");
}

/// Busbar's card advertises push notifications only where the agent can call Busbar back: an `https`
/// `public_url`.
#[test]
fn native_push_the_card_states_push_notifications_only_with_an_https_public_url() {
    let host = harness();
    for (config, expected) in [(PUBLISHED, true), (PLAIN, false)] {
        let port = host.open_plane("push-card", config).expect("open");
        let mut log = Log::default();
        let session = port
            .request(
                &PlaneIn {
                    auth: plane::CALLER_PUBLIC,
                    identity: &[],
                    ..request(CARD_ROOT, "GET", "/.well-known/agent-card.json")
                },
                &[],
                &mut |o| log.take(o),
            )
            .expect("request");
        port.end(session, &mut |o| log.take(o)).expect("end");
        let card: serde_json::Value = serde_json::from_slice(&log.body()).expect("a card");
        assert_eq!(
            card["capabilities"]["pushNotifications"],
            expected,
            "{}",
            String::from_utf8_lossy(config)
        );
    }
}
