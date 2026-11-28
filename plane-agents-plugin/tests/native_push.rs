// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Push notifications, delivered (docs/a2a.md "Push notifications"; the site's docs/a2a.mdx "Push notifications",
//! C16 and C117's PUSH-DELIVER cases), proved at the admitted native boundary with the plugin test host. Core is
//! played step by step: the caller's own task record, the destination judge, the host's randomness, the trust book
//! and the agent's answers are canned records, and every effect the plane states is logged in order.
//!
//! What the plane promises and these tests hold it to:
//! - a caller sets a push config on a task Busbar holds as live (every binding's set verb); the caller's URL and
//!   credential never reach the agent: Busbar registers its own callback, `<public_url>/a2a/push`, with the agent
//!   under a per-task token in the config's own `token` member, and every byte sent to the agent is scanned for
//!   the caller's canaries;
//! - an `http` callback is refused by scheme whatever the judge answers, and no setting relaxes it;
//! - the callback is judged at registration and again for every delivery: a host that turns private between the
//!   two is refused then, and nothing is queued;
//! - the set hands the caller's URL and credential to core once, as a held PUSH target (INTERFACE-MOVE row 9);
//!   an event the agent pushes is one held PUSH naming that target's reference, composed from Busbar's own ids,
//!   never the agent's, with no address, header or credential; the plane states it once and never again (its
//!   retries, at most three attempts, are core's queue's);
//! - the token is `<agent's task id>.<64 lower-case hex>` of 256 random bits, nothing signed, presented back in
//!   `X-A2A-Notification-Token` (never `Authorization`); a wrong token, another task's token, or the token of a
//!   task that has ended is refused 401 and costs nothing further (no judge, no push);
//! - Busbar's card says `pushNotifications: true` only with an `https` `public_url`.

use busbar_plugin_abi::plane::{self, tag, JudgeAns, LookupHit, PushAns, TrustAns};
use busbar_plugin_abi::records::{tag as generic, Records, Reply, U32Rec, Writer};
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
/// The reference core answers the set's held PUSH target with (32 lower-case hex digits).
const TARGET_REF: &str = "0123456789abcdef0123456789abcdef";
/// The agent's address and its own task ids: what must never reach the caller's webhook.
const BACKEND: &str = "/backend";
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
    lookups: Vec<(u32, u32, Vec<u8>)>,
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
            PlaneOut::Lookup {
                flags, limit, key, ..
            } => {
                self.lookups.push((flags, limit, key.to_vec()));
                ("lookup", key.to_vec())
            }
            PlaneOut::Store { key, value, .. } => {
                let mut d = key.to_vec();
                d.push(b'=');
                d.extend_from_slice(value);
                ("store", d)
            }
            PlaneOut::Judge { dest, .. } => ("judge", dest.as_bytes().to_vec()),
            // INTERFACE-MOVE row 8: SIGN left the plane ABI. A record of its retired number (0x011F) is a plane fault
            // at the adapter, so the port call fails and the `.expect` on it refuses the test; nothing is ever logged
            // under "sign", and the counts of it below stay zero by construction.
            PlaneOut::Trust { check, .. } => ("trust", check.to_string().into_bytes()),
            PlaneOut::Sight { party, .. } => ("sight", party.as_bytes().to_vec()),
            // An addressed push (its own URL, method and headers): a DATA unit never states one (core refuses it,
            // BUSBAR-7120 PUSH_URL_ON_DATA_UNIT); logged apart so a test can count it.
            PlaneOut::Push { recs, .. } => ("push_addressed", nested(recs)),
            // INTERFACE-MOVE row 9: the held push (PUSH_REF `<reference>.<task>`, BODY) and the held target a set
            // states (SET: method, url, CA?, task, headers; PT_DELETE: the task alone).
            PlaneOut::PushHeld { recs, .. } => ("push", nested(recs)),
            PlaneOut::PushTarget {
                check, flags, recs, ..
            } => {
                let mut d = format!("check {check} flags {flags}\n").into_bytes();
                d.extend_from_slice(&nested(recs));
                ("target", d)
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
            PlaneOut::Ledger {
                thing,
                total_micros,
            } => (
                "usage",
                format!(
                    "{thing}={}",
                    total_micros / busbar_plugin_abi::records::ledger::MICROS
                )
                .into_bytes(),
            ),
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

/// A push's or a held target's nested records, one line each: `method`, `url`, `pinned` (the CA handle), `ref`,
/// `header <name>: <value>`, `body`.
fn nested(recs: Records<'_>) -> Vec<u8> {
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
            tag::PUSH_REF => {
                d.extend_from_slice(b"ref ");
                d.extend_from_slice(rec.text().expect("a reference").as_bytes());
            }
            tag::PUSH_TRUST => {
                let trust = rec.pod::<U32Rec>().expect("PUSH_TRUST handle");
                d.extend_from_slice(format!("pinned {}", trust.value).as_bytes());
            }
            other => panic!("a push carries record {other:#x}"),
        }
        d.push(b'\n');
    }
    d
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

/// The agent's `POST /a2a/push`: public, no identity, the token in `X-A2A-Notification-Token`.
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
        protocol: "a2a",
        member: "",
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

/// The first value of member `name` at any depth of `value`.
fn member<'v>(value: &'v serde_json::Value, name: &str) -> Option<&'v serde_json::Value> {
    match value {
        serde_json::Value::Object(map) => map
            .get(name)
            .or_else(|| map.values().find_map(|inner| member(inner, name))),
        serde_json::Value::Array(items) => items.iter().find_map(|inner| member(inner, name)),
        _ => None,
    }
}

/// The token Busbar registered with the agent in `log`: the `token` member of the registration it sent (no
/// `authentication`: the token is never a credential the agent would put in `Authorization`).
fn registered_token(log: &Log) -> String {
    let registration = log
        .of("up_body")
        .filter_map(|body| serde_json::from_slice::<serde_json::Value>(body).ok())
        .find(|body| body.to_string().contains("/a2a/push"))
        .expect("Busbar's registration was sent to the agent");
    assert!(
        member(&registration, "authentication").is_none(),
        "the token is not handed over as a credential: {registration}"
    );
    let token = member(&registration, "token")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_else(|| panic!("the registration carries the token: {registration}"));
    let (_, hex) = token.rsplit_once('.').expect("<far>.<hex>");
    assert_eq!(hex.len(), 64, "256 bits as 64 hex digits: {token}");
    assert!(
        hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "{token}"
    );
    token.to_owned()
}

/// `token` with its last hex digit changed: the same shape, another secret.
fn forged(token: &str) -> String {
    let (head, last) = token.split_at(token.len() - 1);
    format!("{head}{}", if last == "0" { "1" } else { "0" })
}

/// Core holds the set's PUSH_TARGET (stated under `check`) and answers its reference [`TARGET_REF`] (P_PUSH).
fn target_held(check: u32) -> Reply {
    let mut r = Reply::new();
    r.put_pod_tail(
        tag::PUSH_TARGET,
        &PushAns { check, status: 0 },
        TARGET_REF.as_bytes(),
    )
    .expect("target answer");
    r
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

/// A whole set on `task` (the agent's id `far`), the token minted from the host's randomness on the judge's
/// verdict, the agent accepting Busbar's callback: the log of every effect, ending with the caller's answer, and
/// the token Busbar registered.
macro_rules! register {
    ($port:expr, $task:expr, $far:expr) => {
        register!($port, $task, $far, "working")
    };
    ($port:expr, $task:expr, $far:expr, $state:expr) => {{
    let (port, task, far): (&_, &str, &str) = (&$port, $task, $far);
    let mut log = Log::default();
    let path = format!("/a2a/tasks/{task}/pushNotificationConfigs");
    let body = set_body(HOOK);
    let mut session = port
        .request(&request(ROOT_REST, "POST", &path), &body, &mut |o| {
            log.take(o)
        })
        .expect("request");
    assert_eq!(log.lookups, [(plane::LK_CALLER, 1, format!("task/{task}").into_bytes())]);
    piece!(
        port,
        session,
        plane::FROM_CORE,
        0,
        plane::P_LOOKUP,
        held(task, $state, far).as_bytes(),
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
    assert_eq!(log.count("sign"), 0, "core is asked to sign nothing for a push token");
    assert_eq!(log.texts("trust"), ["1"], "the agent's card is asked first");
    assert_eq!(log.count("forward"), 0, "nothing goes out before the book");
    // INTERFACE-MOVE row 9: the set is stated to core as one held PUSH target (a SET), and core answers its
    // reference (P_PUSH) before the trust book's word.
    let targets = log.texts("target");
    assert_eq!(targets.len(), 1, "the set states its held PUSH target: {targets:?}");
    assert!(targets[0].starts_with("check 1 flags 0\n"), "a SET: {}", targets[0]);
    piece!(
        port,
        session,
        plane::FROM_CORE,
        0,
        plane::P_PUSH,
        target_held(1).as_bytes(),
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
    let token = registered_token(&log);
    (log, token)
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
        let headers = [header("x-a2a-notification-token", token)];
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
/// the agent then pushes with that token is one held push (INTERFACE-MOVE row 9): the reference of the target the
/// set handed to core (the caller's webhook and credential, in core's custody), the state the agent reported and
/// Busbar's task id, never the agent's id or address, and never the caller's credential.
#[test]
fn native_push_a_set_registers_busbars_callback_and_an_event_is_one_post_to_the_callers_webhook() {
    let host = harness();
    let port = host.open_plane("push-deliver", PUBLISHED).expect("open");
    let (log, token) = register!(port, "t1", "far-1");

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
    // The caller's credential is handed to core once, in the held PUSH target the set states (core's custody),
    // and is echoed or stated nowhere else.
    let target = log.texts("target");
    assert_eq!(
        target,
        [format!(
            "check 1 flags 0\nmethod POST\nurl {HOOK}\nref t1\nheader content-type: application/json\nheader \
             authorization: Bearer {}\n",
            String::from_utf8_lossy(SECRET)
        )],
        "the SET: the caller's url, the task, the headers every delivery presents; no CA configured"
    );
    for (kind, d) in &log.evs {
        assert!(
            *kind == "target" || !contains(d, SECRET),
            "the caller's credential is stated in a `{kind}`"
        );
    }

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
    assert_eq!(
        push.log.count("push_addressed"),
        0,
        "the callback is a DATA unit: no push with its own address (BUSBAR-7120)"
    );
    let queued = push.log.texts("push");
    assert_eq!(queued.len(), 1, "one event is one push: {queued:?}");
    let onward = &queued[0];
    // INTERFACE-MOVE row 9: the held push names the target's reference and Busbar's own task id, then the body;
    // no address, no method, no header: the caller's credential never rides it.
    let lines: Vec<&str> = onward.lines().collect();
    assert_eq!(lines.len(), 2, "reference, body and nothing else: {onward}");
    assert_eq!(
        lines[0],
        format!("ref {TARGET_REF}.t1"),
        "the outcome is reported under Busbar's own task id: {onward}"
    );
    assert!(lines[1].starts_with("body "), "{onward}");
    assert!(
        !push.log.holds(SECRET),
        "the caller's credential rides no push"
    );
    let body = onward
        .lines()
        .find_map(|line| line.strip_prefix("body "))
        .expect("a body");
    let note: serde_json::Value = serde_json::from_str(body).expect("a JSON notification");
    assert_eq!(note["id"], "t1", "Busbar's task id: {note}");
    assert_eq!(note["contextId"], "t1", "a legacy task is its own context");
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

/// C16: a set on the caller's own task refuses HTTP before JUDGE, signing, registration or delivery.
#[test]
fn native_push_an_http_callback_is_refused_after_lookup_before_judge() {
    let host = harness();
    let port = host.open_plane("push-http", PUBLISHED).expect("open");
    for (owned, status) in [(false, 404), (true, 400)] {
        let mut log = Log::default();
        let body = set_body("http://hooks.example.com/cb");
        let mut session = port
            .request(
                &request(ROOT_REST, "POST", "/a2a/tasks/t1/pushNotificationConfigs"),
                &body,
                &mut |o| log.take(o),
            )
            .expect("request");
        assert_eq!(log.count("lookup"), 1);
        assert!(log.statuses().is_empty());
        let lookup = if owned {
            held("t1", "working", "far-1")
        } else {
            Reply::new()
        };
        piece!(
            port,
            session,
            plane::FROM_CORE,
            0,
            plane::P_LOOKUP,
            lookup.as_bytes(),
            log
        );
        port.end(session, &mut |o| log.take(o)).expect("end");
        assert_eq!(log.statuses(), [status]);
        assert_eq!(
            contains(&log.body(), b"must be https"),
            owned,
            "{}",
            String::from_utf8_lossy(&log.body())
        );
        for kind in ["judge", "sign", "forward", "up_method", "push", "store"] {
            assert_eq!(log.count(kind), 0, "the plane stated {kind}");
        }
        assert!(!log.holds(SECRET));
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
    let (_, token) = register!(port, "t1", "far-1");
    let event = br#"{"id":"far-1","kind":"task","status":{"state":"input-required"}}"#;
    let push = push_event!(port, &token, event, plane::DEST_INTERNAL);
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
    let (_, token) = register!(port, "t1", "far-1");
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
    let (_, token) = register!(port, "t1", "far-1");
    let (_, other_token) = register!(port, "t2", "far-2");
    assert_ne!(token, other_token, "each registration draws its own secret");
    let event = |far: &str, state: &str| {
        format!(r#"{{"id":"{far}","kind":"task","status":{{"state":"{state}"}}}}"#).into_bytes()
    };

    // Task 1's secret presented for task 2, a forged secret, no token at all.
    let crossed = format!("far-2.{}", &token["far-1.".len()..]);
    push_event!(
        port,
        &crossed,
        &event("far-2", "working"),
        plane::DEST_ALLOWED
    )
    .refused(401);
    push_event!(
        port,
        &forged(&token),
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

    // Task 1's own valid token with a body about task 2: taken, so the agent does not retry, and it moves nothing
    // (no judge, no delivery). Task 2's report below still moves it, so its state was not touched either.
    let about_other = push_event!(
        port,
        &token,
        &event("far-2", "input-required"),
        plane::DEST_ALLOWED
    );
    assert_eq!(about_other.log.statuses(), [202], "{}", about_other.text());
    assert_eq!(about_other.log.count("judge"), 0, "nothing is judged");
    assert_eq!(about_other.log.count("push"), 0, "nothing is delivered");

    // Task 1 ends: its terminal report is delivered, and then its token is dead.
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
        &other_token,
        &event("far-2", "input-required"),
        plane::DEST_ALLOWED
    );
    assert_eq!(other.log.count("push"), 1, "{}", other.text());
}

/// The push callback is CALLER_PUBLIC on the admitted image, never ANYONE: core reads no busbar credential there, and
/// the agent presents busbar's per-task token (which no busbar auth instance knows) in A2A's own
/// `X-A2A-Notification-Token` field, which no auth kind carries: it reaches the plane as sent, under `PlaneReq.auth`
/// CALLER_PUBLIC with no identity, and the plane alone judges it. A foreign token is answered by the plane's own
/// push-token refusal, the registered one in `Authorization` alone is not read (that field is core's), and the
/// registered one in its own field is delivered. Busbar's card and the RFC 9728 document are public the same way.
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
    let (_, token) = register!(port, "t1", "far-1");
    // A report that moves the task (it is held `working`): the same state again is never pushed (see
    // native_push_an_event_is_pushed_once_and_never_again_by_the_plane), so only a move shows the delivery.
    let event = br#"{"id":"far-1","kind":"task","status":{"state":"input-required"}}"#;

    // A token busbar never issued: the plane saw it and refuses it in its own words.
    let foreign = push_event!(port, "not-a-busbar-token", event, plane::DEST_ALLOWED);
    foreign.refused(401);
    assert!(
        foreign
            .text()
            .contains("addressed by the push token busbar registered with the agent"),
        "{}",
        foreign.text()
    );

    // The registered token as an `Authorization` bearer only: not the field the plane reads, so refused.
    let mut log = Log::default();
    let bearer = format!("Bearer {token}");
    let headers = [header("authorization", &bearer)];
    let session = port
        .request(&pushed(&headers), event, &mut |o| log.take(o))
        .expect("request");
    port.end(session, &mut |o| log.take(o)).expect("end");
    Push { log }.refused(401);

    // The token busbar registered, in its own field: delivered.
    let delivered = push_event!(port, &token, event, plane::DEST_ALLOWED);
    assert_eq!(delivered.log.statuses(), [202], "{}", delivered.text());
    assert_eq!(delivered.log.count("push"), 1, "{}", delivered.text());
}

/// The endpoint bounds what a token may cost: a body over 64 KiB is 413, a body that is not JSON is 400, and past
/// 60 pushes in the task's 60-second window the answer is 429 with `Retry-After: 60`.
#[test]
fn native_push_the_push_endpoint_bounds_size_shape_and_volume() {
    let host = harness();
    let port = host.open_plane("push-bounds", PUBLISHED).expect("open");
    let (_, token) = register!(port, "t1", "far-1");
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
    let (_, token) = register!(port, "t1", "far-1");
    let headers = [Pair {
        name: Str::new("A2A-Version"),
        value: Bytes::new(b"1.0"),
    }];
    for (method, path, query, headers) in [
        (
            "GET",
            "/a2a/tasks/t1/pushNotificationConfigs",
            "A2A-Version=1.0",
            &[][..],
        ),
        (
            "GET",
            "/a2a/v1/tasks/t1/pushNotificationConfigs",
            "",
            headers.as_slice(),
        ),
        (
            "GET",
            "/a2a/tasks/t1/pushNotificationConfigs/cb-1",
            "",
            &[][..],
        ),
        (
            "DELETE",
            "/a2a/tasks/t1/pushNotificationConfigs/cb-1",
            "",
            &[][..],
        ),
    ] {
        let mut log = Log::default();
        let mut req = request(ROOT_REST, method, path);
        req.query = query;
        req.headers = headers;
        let mut session = port
            .request(&req, &[], &mut |o| log.take(o))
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
        // INTERFACE-MOVE row 9: a delete deletes the held PUSH target with the config (PT_DELETE, the task alone);
        // a read states none.
        let deleted: Vec<String> = if method == "DELETE" {
            vec![format!("check 1 flags {}\nref t1\n", plane::PT_DELETE)]
        } else {
            Vec::new()
        };
        assert_eq!(log.texts("target"), deleted, "{method} {path}");
        if method == "GET" {
            assert!(
                contains(&log.body(), HOOK.as_bytes()),
                "{method} {path}: {}",
                String::from_utf8_lossy(&log.body())
            );
        }
        if path.ends_with("/pushNotificationConfigs") {
            let response: serde_json::Value = serde_json::from_slice(&log.body()).expect("configs");
            if query.is_empty() {
                assert_eq!(response[0]["pushNotificationConfig"]["id"], "cb-1");
            } else {
                assert_eq!(response["configs"][0]["id"], "cb-1");
            }
        }
    }
    let event = br#"{"id":"far-1","kind":"task","status":{"state":"working"}}"#;
    push_event!(port, &token, event, plane::DEST_ALLOWED).refused(401);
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
        0,
        "{:?}",
        log.evs.iter().map(|e| e.0).collect::<Vec<_>>()
    );
    // INTERFACE-MOVE row 9 (c481628, 0dc0bda): the set states its held PUSH target, and core answers its reference
    // (P_PUSH) before the trust book's word; a set whose P_PUSH never came is refused when the word arrives.
    let targets = log.texts("target");
    assert_eq!(
        targets.len(),
        1,
        "the set states its held PUSH target: {targets:?}"
    );
    piece!(
        port,
        session,
        plane::FROM_CORE,
        0,
        plane::P_PUSH,
        target_held(1).as_bytes(),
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
    assert!(
        registered_token(&log).starts_with("far-1."),
        "the v1.0 registration carries the token in its own member"
    );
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

#[test]
fn native_push_uses_the_configured_ca_and_the_registered_task_context() {
    let mut bag: serde_json::Value = serde_json::from_slice(PUBLISHED).expect("published config");
    // The native binder assigns handle 1 to the authored material at /push/ca.
    bag["push"] = serde_json::json!({"ca": "fixture trust material"});
    let bag = serde_json::to_vec(&bag).expect("encode config");
    let host = harness();
    let port = host.open_plane("push-trust-context", &bag).expect("open");
    let (registered, token) = register!(port, "t1", "far-1", "working\x1f80\x1fconversation-2");
    // The operator CA is named once, in the held PUSH target the set states (INTERFACE-MOVE row 9): core delivers
    // every push for it trusting only that CA. The held push itself names the reference alone.
    let targets = registered.texts("target");
    let [target] = targets.as_slice() else {
        panic!("one held target");
    };
    assert_eq!(
        target
            .lines()
            .filter(|line| line.starts_with("pinned "))
            .collect::<Vec<_>>(),
        ["pinned 1"]
    );
    let event = br#"{"id":"far-1","contextId":"backend-only","kind":"task","status":{"state":"input-required"}}"#;
    let pushed = push_event!(port, &token, event, plane::DEST_ALLOWED);
    let queued = pushed.log.texts("push");
    let [delivery] = queued.as_slice() else {
        panic!("one delivery");
    };
    assert!(
        !delivery.lines().any(|line| line.starts_with("pinned ")),
        "the held push names no CA: {delivery}"
    );
    let body = delivery
        .lines()
        .find_map(|line| line.strip_prefix("body "))
        .expect("body");
    let task: serde_json::Value = serde_json::from_str(body).expect("notification");
    assert_eq!(task["contextId"], "conversation-2");
}

/// INTERFACE-MOVE row 9 (DATA-PUSH-HELD-TARGET): the plane declares held push (D_HELD_PUSH, once, empty), so core
/// assembles the held targets of this instance; without it every PUSH_TARGET and held PUSH is R_UNSUPPORTED and the
/// agent's callback could deliver nothing.
#[test]
fn native_push_the_plane_declares_held_push() {
    let harness =
        Harness::admit_linked(&busbar_plane_agents::PLUGIN, FakeNeeds::new()).expect("admitted");
    let described = harness
        .registry()
        .described(harness.identity())
        .expect("the admitted image has a describe");
    let held: Vec<&Vec<u8>> = described
        .items
        .iter()
        .filter(|(t, _)| *t == tag::D_HELD_PUSH)
        .map(|(_, body)| body)
        .collect();
    assert_eq!(held.len(), 1, "D_HELD_PUSH is stated once");
    assert!(held[0].is_empty(), "D_HELD_PUSH has no body");
}
