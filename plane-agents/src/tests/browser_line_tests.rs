// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The AG-UI browser lines (docs/a2a.md "Browser callers addressing an agent"): a granted run to an `ag-ui` agent is
//! forwarded and posted to it as its RunAgentInput over SSE; the useChat line posts the translated run; an A2A agent
//! on a browser line, a bad body, an unlisted origin and an A2A route naming an `ag-ui` agent are refused with
//! nothing dialled; the browser is answered in its own JSON error shape; and `end` bills a run the browser left.
//! Driven through the linked plugin with canned core answers, as core drives it.

use std::sync::Arc;

use busbar_plugin_abi::fail::refused;
use busbar_plugin_abi::host::{Host, HostFns};
use busbar_plugin_abi::host_side::{entry, host_vt};
use busbar_plugin_abi::plane::{
    self, pack, slot, tag, AttemptRec, AuditRec, EntitleAns, PlaneReq, RefusalRec, Respond,
};
use busbar_plugin_abi::plugin::__rt::{
    host::{OpenAnswer, OutLease, Session},
    image::Admitted,
    kind,
};
use busbar_plugin_abi::records::{tag as generic, Records, Reply, U32Rec, Writer};
use busbar_plugin_abi::types::{Bytes, Pair, Slice, Status, Str};
use sonic_rs::{JsonValueTrait, Value};

use crate::dialect::BrowserLine;
use crate::route;
use crate::{CLASS_REQUEST_BYTES, CLASS_RESPONSE_BYTES};

/// Two registrations: `ui` speaks ag-ui, `vendor` A2A. Both admit the one browser origin.
const BAG: &[u8] = br#"{"format":2,"public_url":null,"agents":{"ui":{"pin":"cert_spki","protocol":"ag-ui","browser_origins":["https://app.example"]},"vendor":{"pin":"cert_spki","browser_origins":["https://app.example"]}}}"#;
const ORIGIN: &str = "https://app.example";
const RUN: &[u8] = include_bytes!("../dialect/ag_ui/fixtures/run.json");
const CHAT: &[u8] = include_bytes!("../dialect/ag_ui/fixtures/use-chat.json");
const CHAT_FILE: &[u8] = include_bytes!("../dialect/ag_ui/fixtures/use-chat-file.json");
const EVENTS: &[u8] = include_bytes!("../dialect/ag_ui/fixtures/events.sse");

type Plane = Session<kind::Plane>;

/// One native entry's answer records: `call` runs inside the entry guard on a fresh lease.
fn answer(entry_slot: usize, call: impl FnOnce(&mut OutLease<'_>) -> Status) -> Vec<u8> {
    let mut backing = vec![0; 1 << 16];
    entry::guard_fixed(1, entry_slot as u8, &mut backing, |out| {
        assert_eq!(call(out), Status::OK);
        out.with_answer(<[u8]>::to_vec)
    })
    .expect("native entry")
}

fn plane_req<'a>(route: u32, path: &'a str, flags: u32, headers: &'a [Pair<'a>]) -> PlaneReq<'a> {
    PlaneReq {
        route,
        flags,
        auth: plane::CALLER_HOLDER,
        _r: 0,
        method: Str::new("POST"),
        path: Str::new(path),
        query: Str::EMPTY,
        headers: Slice::new(headers),
        identity: Bytes::EMPTY,
        request_id: 1,
        carrier: 0,
        work: Str::EMPTY,
        ticket_record: Bytes::EMPTY,
    }
}

fn origin(value: &str) -> [Pair<'_>; 1] {
    [Pair {
        name: Str::new("Origin"),
        value: Bytes::new(value.as_bytes()),
    }]
}

/// Open the plane on [`BAG`] and send it one request: the request's answer and its session.
fn request(req: &PlaneReq<'_>, body: &[u8]) -> (Vec<u8>, Plane) {
    request_on(&host_vt::HOST, req, body)
}

/// A host that lends no service at all: in particular no randomness.
static BARE_HOST: Host = Host::new(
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

/// [`request`] on `host`.
fn request_on(host: &'static Host, req: &PlaneReq<'_>, body: &[u8]) -> (Vec<u8>, Plane) {
    let image = Admitted::linked(&crate::PLUGIN).expect("the linked plane");
    let mut opened = OutLease::new(vec![0; 1 << 16], 1 << 16).expect("open lease");
    let OpenAnswer::Done(Status::OK, Some(instance)) =
        image.open::<kind::Plane>(host, BAG.to_vec(), 0, &mut opened)
    else {
        panic!("open the linked plane")
    };
    let instance = Arc::new(instance);
    let mut session = None;
    let records = answer(slot::request, |out| {
        let (status, opened) = pack::request(0, req, Bytes::new(body), |call| {
            instance.open_session(slot::request, call, out)
        });
        session = opened;
        status
    });
    (records, session.expect("a session"))
}

/// The route and path of `line` naming `agent`.
fn line_path(line: BrowserLine, agent: &str) -> (u32, String) {
    match line {
        BrowserLine::Run => (BrowserLine::RUN_ID, format!("/a2a/ag-ui/{agent}")),
        BrowserLine::Chat => (
            BrowserLine::CHAT_ID,
            format!("/a2a/ui-message-stream/{agent}"),
        ),
    }
}

/// A browser request on `line` to `agent` from `from`.
fn browser_from(
    line: BrowserLine,
    agent: &str,
    from: &str,
    flags: u32,
    body: &[u8],
) -> (Vec<u8>, Plane) {
    let (route, path) = line_path(line, agent);
    let headers = origin(from);
    request(&plane_req(route, &path, flags, &headers), body)
}

/// A browser request on `line` to `agent` from the admitted origin.
fn browser(line: BrowserLine, agent: &str, flags: u32, body: &[u8]) -> (Vec<u8>, Plane) {
    browser_from(line, agent, ORIGIN, flags, body)
}

fn piece(s: &mut Plane, from: u32, flags: u32, bytes: &[u8]) -> Vec<u8> {
    answer(slot::piece, |out| {
        pack::piece(0, from, 0, flags, Bytes::new(bytes), |call| {
            s.call(slot::piece, call, out)
        })
    })
}

/// Core's attempt naming `agent` under `protocol`.
fn upstream(s: &mut Plane, protocol: &str, agent: &str) -> Vec<u8> {
    let target = plane::Target {
        attempt: 0,
        flags: 0,
        protocol: Str::new(protocol),
        member: Str::EMPTY,
        base_path: Str::new("/run"),
        upstream: Str::new(agent),
        provider: Str::EMPTY,
        params: Slice::EMPTY,
        admission: Bytes::EMPTY,
    };
    answer(slot::upstream, |out| {
        pack::upstream(0, &target, |call| s.call(slot::upstream, call, out))
    })
}

fn end(s: Plane) -> Vec<u8> {
    answer(slot::end, |out| {
        pack::end(0, |call| s.end(slot::end, call, out))
    })
}

/// Core's ENTITLE_ANS for check 1.
fn entitled(granted: u32) -> Vec<u8> {
    let mut r = Reply::new();
    r.put_pod(tag::ENTITLE_ANS, &EntitleAns { check: 1, granted })
        .expect("fits");
    r.as_bytes().to_vec()
}

/// A browser run granted by core: the grant's answer, and the session.
fn granted(line: BrowserLine, agent: &str, body: &[u8]) -> (Vec<u8>, Plane) {
    let (asked, mut s) = browser(line, agent, 0, body);
    assert_eq!(count(&asked, tag::ENTITLE), 1, "the grant is asked");
    let answered = piece(&mut s, plane::FROM_CORE, plane::P_ENTITLE, &entitled(1));
    (answered, s)
}

fn head(media: &str) -> Vec<u8> {
    let mut records = Reply::new();
    records
        .put_pod(generic::H_STATUS, &U32Rec { value: 200, _r: 0 })
        .expect("fits");
    records
        .put_pair(generic::PAIR, "content-type", media.as_bytes())
        .expect("fits");
    records.as_bytes().to_vec()
}

fn count(records: &[u8], wanted: u16) -> usize {
    Records::new(records)
        .flatten()
        .filter(|r| r.tag == wanted)
        .count()
}

fn bodies(records: &[u8], wanted: u16) -> Vec<Vec<u8>> {
    Records::new(records)
        .flatten()
        .filter(|r| r.tag == wanted)
        .map(|r| r.body.to_vec())
        .collect()
}

/// The HTTP status the browser was answered with.
fn status(records: &[u8]) -> Option<u32> {
    Records::new(records)
        .flatten()
        .find(|r| r.tag == tag::RESPOND)
        .and_then(|r| r.pod::<Respond>().ok().map(|r| r.status))
}

/// The body the browser was answered with, read.
fn answered_json(records: &[u8]) -> Value {
    let body = bodies(records, tag::BODY).concat();
    sonic_rs::from_slice(&body).expect("the body is JSON")
}

/// The string member `name` of `value`.
fn text<'v>(value: &'v Value, name: &str) -> Option<&'v str> {
    value.get(name).and_then(|v| v.as_str())
}

/// The browser error's `message` (empty when it has none).
fn message(error: &Value) -> &str {
    text(error, "message").unwrap_or_default()
}

/// The attempt verdicts stated.
fn verdicts(records: &[u8]) -> Vec<u32> {
    Records::new(records)
        .flatten()
        .filter(|r| r.tag == tag::ATTEMPT)
        .filter_map(|r| r.pod_tail::<AttemptRec>().ok().map(|(a, _)| a.verdict))
        .collect()
}

/// `(thing, count)` of every LEDGER row stated; no retired USAGE is.
fn usage(records: &[u8]) -> Vec<(String, u64)> {
    let recs: Vec<_> = Records::new(records).flatten().collect();
    assert!(!recs.iter().any(|r| r.tag == 0x0118), "no retired USAGE");
    recs.iter()
        .filter(|r| r.tag == crate::ledger::LEDGER)
        .filter_map(|r| crate::ledger::row(r.body).map(|(t, n)| (t.to_owned(), n)))
        .collect()
}

fn has_pair(records: &[u8], name: &str, value: &[u8]) -> bool {
    Records::new(records)
        .flatten()
        .filter(|r| r.tag == generic::PAIR)
        .any(|r| {
            r.pair()
                .is_ok_and(|(n, v)| n.eq_ignore_ascii_case(name) && v == value)
        })
}

const LINES: [(BrowserLine, &[u8]); 2] = [(BrowserLine::Run, RUN), (BrowserLine::Chat, CHAT)];

/// B, C: a granted run to an `ag-ui` agent is forwarded to it (the `agent.call` FORWARD; core's Verify step is the
/// trust gate): no card look, no TRUST_SERVES, and the browser is not answered.
#[test]
fn a_granted_ag_ui_run_is_forwarded_not_refused() {
    for (line, input) in LINES {
        let (answered, _s) = granted(line, "ui", input);
        assert_eq!(count(&answered, tag::FORWARD), 1, "{line:?}");
        assert_eq!(
            status(&answered),
            None,
            "{line:?}: the browser is not answered"
        );
        assert_eq!(
            count(&answered, tag::TRUST),
            0,
            "{line:?}: an ag-ui agent has no card"
        );
        assert_eq!(
            count(&answered, tag::AUDIT),
            1,
            "{line:?}: the agent.call audit"
        );
    }
}

/// C: a browser line never speaks A2A. A granted run to an A2A agent is refused 400 naming its protocol (stated
/// only after the grant), audited rejected, and nothing is forwarded.
#[test]
fn a_granted_run_to_an_a2a_agent_is_still_400() {
    for (line, input) in LINES {
        let (answered, _s) = granted(line, "vendor", input);
        assert_eq!(status(&answered), Some(400), "{line:?}");
        let refusal = answered_json(&answered);
        assert!(message(&refusal).contains("a2a"), "{line:?}: {refusal}");
        assert!(
            refusal.get("jsonrpc").is_none(),
            "{line:?}: the browser shape"
        );
        assert_eq!(count(&answered, tag::FORWARD), 0, "{line:?}");
        assert_eq!(count(&answered, tag::TRUST), 0, "{line:?}");
        assert_eq!(
            count(&answered, tag::AUDIT),
            1,
            "{line:?}: audited rejected"
        );
    }
}

/// B: a body that is not a valid RunAgentInput (or a useChat request with text parts only) is refused 400, naming
/// what is wrong, before anything is asked of core.
#[test]
fn an_invalid_run_input_is_refused_before_entitle() {
    for (line, input) in [
        (BrowserLine::Run, br#"{"threadId":"t"}"#.as_slice()),
        (BrowserLine::Run, b"not json"),
        (
            BrowserLine::Run,
            br#"{"threadId":"t","runId":"r","messages":"none"}"#,
        ),
        (BrowserLine::Run, CHAT),
        (BrowserLine::Chat, CHAT_FILE),
        (BrowserLine::Chat, RUN),
        (BrowserLine::Chat, br#"{"id":"chat 1","messages":[]}"#),
    ] {
        let (asked, _s) = browser(line, "ui", 0, input);
        let shown = String::from_utf8_lossy(input);
        assert_eq!(status(&asked), Some(400), "{line:?} {shown}");
        assert_eq!(count(&asked, tag::ENTITLE), 0, "{line:?} {shown}");
        assert_eq!(count(&asked, tag::FORWARD), 0, "{line:?} {shown}");
        assert_eq!(
            audits(&asked),
            [plane::AUDIT_REJECTED],
            "{line:?} {shown}: audited rejected"
        );
        let refusal = answered_json(&asked);
        assert!(!message(&refusal).is_empty(), "{line:?} {shown}: {refusal}");
    }
}

/// B: the origin check precedes everything: an unlisted origin is 403, audited rejected, and core is asked nothing.
#[test]
fn an_unlisted_origin_is_403_without_entitle() {
    for (line, input) in LINES {
        for hostile in ["https://evil.example", "https://app.example.evil.example"] {
            let (asked, _s) = browser_from(line, "ui", hostile, 0, input);
            assert_eq!(status(&asked), Some(403), "{line:?} {hostile}");
            assert_eq!(count(&asked, tag::ENTITLE), 0, "{line:?} {hostile}");
            assert_eq!(
                audits(&asked),
                [plane::AUDIT_REJECTED],
                "{line:?} {hostile}: audited rejected"
            );
        }
    }
}

/// B: a useChat run whose run id cannot be drawn (the host lends no randomness) is 503, audited rejected, and core
/// is asked nothing.
#[test]
fn a_use_chat_call_without_randomness_is_503_audited() {
    let (route, path) = line_path(BrowserLine::Chat, "ui");
    let headers = origin(ORIGIN);
    let (asked, _s) = request_on(&BARE_HOST, &plane_req(route, &path, 0, &headers), CHAT);
    assert_eq!(status(&asked), Some(503));
    assert_eq!(count(&asked, tag::ENTITLE), 0);
    assert_eq!(count(&asked, tag::FORWARD), 0);
    assert_eq!(audits(&asked), [plane::AUDIT_REJECTED]);
}

/// Every AUDIT stated: `(verdict, action, resource)`, as core reads the record (the action is the first
/// `action_len` bytes of the tail, the resource the rest).
fn audit_rows(records: &[u8]) -> Vec<(u32, Vec<u8>, Vec<u8>)> {
    Records::new(records)
        .flatten()
        .filter(|r| r.tag == tag::AUDIT)
        .filter_map(|r| {
            r.pod_tail::<AuditRec>().ok().map(|(a, tail)| {
                let at = usize::try_from(a.action_len)
                    .unwrap_or(usize::MAX)
                    .min(tail.len());
                (a.verdict, tail[..at].to_vec(), tail[at..].to_vec())
            })
        })
        .collect()
}

/// Designer 2 (13:34) point 2, designer 2B (14:09) point 2: the row each refusal before the grant states carries
/// the plane's fixed fields only. With a hostile Origin, an extra header and a body all carrying attacker text,
/// the origin 403 (an unlisted and a repeated Origin), the invalid-body 400s (a RunAgentInput and a useChat
/// request) and the no-randomness 503 each state exactly one AUDIT row, rejected, whose action is the closed
/// word `agent.call` and whose resource is exactly the configured agent name `ui`: no Origin, header or body
/// byte reaches either.
#[test]
fn a_refusal_before_the_grant_audits_only_the_closed_action_and_the_agent_name() {
    const EVIL: &str = "https://evil.example/ORIGIN-BYTES";
    const MARKERS: [&[u8]; 5] = [
        b"evil",
        b"ORIGIN-BYTES",
        b"x-attacker",
        b"HEADER-BYTES",
        b"BODY-BYTES",
    ];
    let pair = |name: &'static str, value: &'static str| Pair {
        name: Str::new(name),
        value: Bytes::new(value.as_bytes()),
    };
    let extra = pair("X-Attacker", "HEADER-BYTES");
    let hostile = [pair("Origin", EVIL), extra];
    let repeated = [pair("Origin", ORIGIN), pair("Origin", EVIL), extra];
    let admitted = [pair("Origin", ORIGIN), extra];
    let run_body: &[u8] = br#"{"threadId":"t","runId":"BODY-BYTES","messages":"none"}"#;
    // Invalid as a useChat request: a role the line does not translate (an empty conversation is a valid chat).
    let chat_body: &[u8] =
        br#"{"id":"BODY-BYTES","messages":[{"id":"m1","role":"wizard","parts":[]}]}"#;
    let cases: [(&str, &'static Host, BrowserLine, &[Pair<'_>], &[u8], u32); 7] = [
        (
            "unlisted origin, run",
            &host_vt::HOST,
            BrowserLine::Run,
            &hostile,
            run_body,
            403,
        ),
        (
            "unlisted origin, chat",
            &host_vt::HOST,
            BrowserLine::Chat,
            &hostile,
            chat_body,
            403,
        ),
        (
            "repeated origin, run",
            &host_vt::HOST,
            BrowserLine::Run,
            &repeated,
            run_body,
            403,
        ),
        (
            "repeated origin, chat",
            &host_vt::HOST,
            BrowserLine::Chat,
            &repeated,
            chat_body,
            403,
        ),
        (
            "invalid RunAgentInput",
            &host_vt::HOST,
            BrowserLine::Run,
            &admitted,
            run_body,
            400,
        ),
        (
            "invalid useChat request",
            &host_vt::HOST,
            BrowserLine::Chat,
            &admitted,
            chat_body,
            400,
        ),
        (
            "no randomness",
            &BARE_HOST,
            BrowserLine::Chat,
            &admitted,
            chat_body,
            503,
        ),
    ];
    for (case, host, line, headers, body, refused_with) in cases {
        let (route, path) = line_path(line, "ui");
        let (asked, _s) = request_on(host, &plane_req(route, &path, 0, headers), body);
        assert_eq!(status(&asked), Some(refused_with), "{case}");
        assert_eq!(count(&asked, tag::ENTITLE), 0, "{case}: before the grant");
        assert_eq!(
            audit_rows(&asked),
            [(
                plane::AUDIT_REJECTED,
                super::CALL_ACTION.as_bytes().to_vec(),
                b"ui".to_vec()
            )],
            "{case}: one rejected row of the closed action and the configured agent name"
        );
        for record in Records::new(&asked)
            .flatten()
            .filter(|r| r.tag == tag::AUDIT)
        {
            for marker in MARKERS {
                assert!(
                    !record.body.windows(marker.len()).any(|w| w == marker),
                    "{case}: no request byte ({}) reaches the audit record",
                    String::from_utf8_lossy(marker)
                );
            }
        }
    }
}

/// D: only the ag-ui target of the agent the run names is dialled; any other attempt is declined unsent.
#[test]
fn an_attempt_whose_target_protocol_is_not_ag_ui_is_declined() {
    for (protocol, agent) in [("a2a", "ui"), ("", "ui"), ("ag-ui", "vendor")] {
        let (_, mut s) = granted(BrowserLine::Run, "ui", RUN);
        let attempt = upstream(&mut s, protocol, agent);
        assert_eq!(
            verdicts(&attempt),
            [plane::ATT_DECLINE],
            "{protocol} {agent}"
        );
        assert_eq!(count(&attempt, tag::UP_BODY), 0, "{protocol} {agent}");
    }
}

/// D: the attempt POSTs the browser's RunAgentInput, byte for byte, accepting an event stream.
#[test]
fn the_upstream_attempt_posts_the_run_input_as_sse() {
    let (_, mut s) = granted(BrowserLine::Run, "ui", RUN);
    let attempt = upstream(&mut s, "ag-ui", "ui");
    assert!(verdicts(&attempt).is_empty());
    assert_eq!(bodies(&attempt, tag::UP_BODY), [RUN.to_vec()]);
    assert_eq!(bodies(&attempt, generic::H_METHOD), [b"POST".to_vec()]);
    assert!(has_pair(&attempt, "accept", b"text/event-stream"));
    assert!(has_pair(&attempt, "content-type", b"application/json"));
    // Every attempt opens afresh with the same input.
    let again = upstream(&mut s, "ag-ui", "ui");
    assert_eq!(bodies(&again, tag::UP_BODY), [RUN.to_vec()]);
}

/// B, D: the useChat line posts the run it translates to: the chat id is the thread, the run id is fresh.
#[test]
fn a_use_chat_call_posts_a_translated_run_input() {
    let (_, mut s) = granted(BrowserLine::Chat, "ui", CHAT);
    let attempt = upstream(&mut s, "ag-ui", "ui");
    let sent = bodies(&attempt, tag::UP_BODY);
    assert_eq!(sent.len(), 1);
    let input: Value = sonic_rs::from_slice(&sent[0]).expect("the run input is JSON");
    assert_eq!(text(&input, "threadId"), Some("chat-1"));
    let run_id = text(&input, "runId").expect("a run id");
    let hex = run_id.strip_prefix("run-").expect("run-<hex>");
    assert_eq!(hex.len(), 16, "{run_id}");
    assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()), "{run_id}");
    let messages = input.get("messages").expect("messages");
    assert!(messages.is_array() && messages.get(1).is_none());
    let first = messages.get(0).expect("one message");
    assert_eq!(text(first, "role"), Some("user"));
    assert_eq!(text(first, "content"), Some("Hello"));
    assert!(crate::RunSubmission::parse(&sent[0]).is_ok());
    assert!(has_pair(&attempt, "accept", b"text/event-stream"));
}

/// F: a browser that leaves mid-stream is still billed: `end` states the bytes sent and received so far.
#[test]
fn end_bills_a_cancelled_run() {
    let (_, mut s) = granted(BrowserLine::Run, "ui", RUN);
    upstream(&mut s, "ag-ui", "ui");
    piece(
        &mut s,
        plane::FROM_UPSTREAM,
        plane::P_HEAD,
        &head("text/event-stream"),
    );
    let cut = EVENTS
        .windows(b"TEXT_MESSAGE_END".len())
        .position(|w| w == b"TEXT_MESSAGE_END")
        .expect("a frame to cut before");
    let part = &EVENTS[..cut];
    assert!(!part.is_empty());
    let relayed = piece(&mut s, plane::FROM_UPSTREAM, plane::P_BODY, part);
    assert_eq!(
        count(&relayed, tag::RESPOND),
        1,
        "the run is committed at its first frame"
    );
    // LEDGER rows add up: what the session stated, through `end`, sums to its totals.
    let mut billed = usage(&relayed);
    billed.extend(usage(&end(s)));
    assert_eq!(
        sum(&billed, CLASS_REQUEST_BYTES),
        Some(RUN.len() as u64),
        "{billed:?}"
    );
    assert_eq!(
        sum(&billed, CLASS_RESPONSE_BYTES),
        Some(part.len() as u64),
        "{billed:?}"
    );
}

/// The sum of the rows stated for `thing` (LEDGER is additive: core sums every row of the request).
fn sum(stated: &[(String, u64)], thing: &str) -> Option<u64> {
    stated
        .iter()
        .filter(|(t, _)| t == thing)
        .map(|(_, count)| *count)
        .reduce(|a, b| a + b)
}

/// F (money): a session core drops without calling `end` (abort, timeout, shutdown) is billed from the LEDGER rows
/// already answered, so every relayed piece states what grew. (The run line: the fixture stream answers the run it
/// names; the useChat line's run id is random, and its exchange is covered in exchange_tests.)
#[test]
fn a_run_dropped_without_end_is_billed_what_was_relayed() {
    let (_, mut s) = granted(BrowserLine::Run, "ui", RUN);
    upstream(&mut s, "ag-ui", "ui");
    piece(
        &mut s,
        plane::FROM_UPSTREAM,
        plane::P_HEAD,
        &head("text/event-stream"),
    );
    let cut = EVENTS
        .windows(b"TEXT_MESSAGE_END".len())
        .position(|w| w == b"TEXT_MESSAGE_END")
        .expect("a frame to cut before");
    let (first, second) = EVENTS[..cut].split_at(cut / 2);
    let mut billed = usage(&piece(&mut s, plane::FROM_UPSTREAM, plane::P_BODY, first));
    billed.extend(usage(&piece(
        &mut s,
        plane::FROM_UPSTREAM,
        plane::P_BODY,
        second,
    )));
    drop(s);
    assert_eq!(
        sum(&billed, CLASS_REQUEST_BYTES),
        Some(RUN.len() as u64),
        "{billed:?}"
    );
    assert_eq!(
        sum(&billed, CLASS_RESPONSE_BYTES),
        Some(cut as u64),
        "{billed:?}"
    );
}

/// F: a run that finished stated its usage at its END; `end` never states it twice.
#[test]
fn end_never_bills_a_finished_run_twice() {
    let (_, mut s) = granted(BrowserLine::Run, "ui", RUN);
    upstream(&mut s, "ag-ui", "ui");
    piece(
        &mut s,
        plane::FROM_UPSTREAM,
        plane::P_HEAD,
        &head("text/event-stream"),
    );
    let finished = piece(
        &mut s,
        plane::FROM_UPSTREAM,
        plane::P_BODY | plane::P_END,
        EVENTS,
    );
    assert_eq!(usage(&finished).len(), 2);
    assert!(usage(&end(s)).is_empty());
}

/// D: core's walk gave up before the browser was answered: the browser gets its JSON error, never an A2A envelope,
/// and no task record or chain is stated (an AG-UI run is not an A2A task).
#[test]
fn exhaustion_answers_the_browser_error_shape() {
    let (_, mut s) = granted(BrowserLine::Run, "ui", RUN);
    upstream(&mut s, "ag-ui", "ui");
    let mut refusal = Reply::new();
    refusal
        .put_pod_tail(
            tag::REFUSAL,
            &RefusalRec {
                code: refused::R_NO_ROUTE,
                status: 503,
            },
            b"no upstream is available for this request",
        )
        .expect("fits");
    let answered = piece(
        &mut s,
        plane::FROM_CORE,
        plane::P_EXHAUSTED,
        refusal.as_bytes(),
    );
    assert_eq!(status(&answered), Some(503));
    let error = answered_json(&answered);
    assert_eq!(message(&error), "no upstream is available for this request");
    assert!(error.get("jsonrpc").is_none(), "{error}");
    assert!(error.get("error").is_none(), "{error}");
    assert_eq!(count(&answered, tag::STORE), 0);
}

/// The verdict of every AUDIT stated.
fn audits(records: &[u8]) -> Vec<u32> {
    Records::new(records)
        .flatten()
        .filter(|r| r.tag == tag::AUDIT)
        .filter_map(|r| r.pod_tail::<AuditRec>().ok().map(|(a, _)| a.verdict))
        .collect()
}

const A2A_SEND: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hello"}]}}}"#;
const A2A_REST: &[u8] =
    br#"{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hello"}]}}"#;

/// The A2A calls naming `agent`: JSON-RPC and HTTP+JSON sends.
fn a2a_calls(agent: &str) -> [(u32, String, &'static [u8]); 2] {
    [
        (route::AGENT_RPC, format!("/a2a/agents/{agent}"), A2A_SEND),
        (
            route::AGENT_REST,
            format!("/a2a/agents/{agent}/message:send"),
            A2A_REST,
        ),
    ]
}

/// C, condition 5: an A2A route naming an `ag-ui` agent says nothing about the agent's protocol before the grant. The
/// grant is asked exactly as for an A2A agent, and an ungranted caller gets the same grant refusal either way.
#[test]
fn an_a2a_call_to_an_ag_ui_agent_reveals_nothing_before_the_grant() {
    for agent in ["ui", "vendor"] {
        for (route, path, body) in a2a_calls(agent) {
            let (asked, mut s) = request(&plane_req(route, &path, 0, &[]), body);
            assert_eq!(status(&asked), None, "{path}: nothing is answered yet");
            assert_eq!(count(&asked, tag::ENTITLE), 1, "{path}: the grant is asked");
            let shown = String::from_utf8_lossy(&bodies(&asked, tag::BODY).concat()).into_owned();
            assert!(!shown.contains("ag-ui"), "{path}: {shown}");

            let refused = piece(&mut s, plane::FROM_CORE, plane::P_ENTITLE, &entitled(0));
            assert_eq!(status(&refused), Some(403), "{path}");
            let refusal =
                String::from_utf8_lossy(&bodies(&refused, tag::BODY).concat()).into_owned();
            assert!(!refusal.contains("ag-ui"), "{path}: {refusal}");
            assert!(!refusal.contains("/a2a/ag-ui/"), "{path}: {refusal}");
            assert_eq!(count(&refused, tag::TRUST), 0, "{path}");
            assert_eq!(count(&refused, tag::FORWARD), 0, "{path}");
        }
    }
}

/// C: granted, an A2A route naming an `ag-ui` agent is refused 400 pointing at its browser line, audited rejected,
/// and the agent is never dialled as A2A: no trust asked, no FORWARD.
#[test]
fn an_a2a_call_to_an_ag_ui_agent_is_refused_undialled() {
    for (route, path, body) in a2a_calls("ui") {
        let (_, mut s) = request(&plane_req(route, &path, 0, &[]), body);
        let answered = piece(&mut s, plane::FROM_CORE, plane::P_ENTITLE, &entitled(1));
        assert_eq!(status(&answered), Some(400), "{path}");
        let refusal = String::from_utf8_lossy(&bodies(&answered, tag::BODY).concat()).into_owned();
        assert!(
            refusal.contains("speaks ag-ui") && refusal.contains("/a2a/ag-ui/ui"),
            "{path}: {refusal}"
        );
        assert_eq!(audits(&answered), [plane::AUDIT_REJECTED], "{path}");
        assert_eq!(count(&answered, tag::TRUST), 0, "{path}");
        assert_eq!(count(&answered, tag::FORWARD), 0, "{path}");
    }
}

/// C: the operator's `connect` of an `ag-ui` agent reports it has no card, audited rejected, with nothing fetched.
#[test]
fn connect_reports_an_ag_ui_agent_has_no_card() {
    let (connected, _s) = request(
        &plane_req(route::ADMIN_CONNECT, "/agents/ui/connect", 0, &[]),
        b"",
    );
    assert_eq!(status(&connected), Some(400));
    assert_eq!(count(&connected, tag::FORWARD), 0);
    assert_eq!(count(&connected, tag::TRUST), 0);
    assert_eq!(audits(&connected), [plane::AUDIT_REJECTED]);
    let report = String::from_utf8_lossy(&bodies(&connected, tag::BODY).concat()).into_owned();
    assert!(report.contains("no card"), "{report}");
}

/// B: with RQ_PROJECT the run states its conversation for the route's hooks.
#[test]
fn with_rq_project_the_run_states_a_conversation() {
    for (line, input) in LINES {
        let (asked, _s) = browser(line, "ui", plane::RQ_PROJECT, input);
        assert_eq!(count(&asked, tag::ENTITLE), 1, "{line:?}");
        let conversation = bodies(&asked, generic::CONVERSATION);
        assert_eq!(conversation.len(), 1, "{line:?}");
        let read: Value = sonic_rs::from_slice(&conversation[0]).expect("JSON");
        let messages = read.get("messages").expect("messages");
        assert!(messages.is_array() && messages.get(1).is_none(), "{line:?}");
        let first = messages.get(0).expect("one message");
        assert_eq!(text(first, "content"), Some("Hello"), "{line:?}");
    }
}

/// One native entry's status and answer records (a refusal is a status, not a panic).
fn answer_with(
    entry_slot: usize,
    call: impl FnOnce(&mut OutLease<'_>) -> Status,
) -> (Status, Vec<u8>) {
    let mut backing = vec![0; 1 << 16];
    entry::guard_fixed(1, entry_slot as u8, &mut backing, |out| {
        let status = call(out);
        (status, out.with_answer(<[u8]>::to_vec))
    })
    .expect("native entry")
}

/// A hook's rewrite of the session's projected conversation.
fn rewrite(s: &mut Plane, conversation: &[u8]) -> (Status, Vec<u8>) {
    answer_with(slot::rewrite, |out| {
        pack::rewrite(0, Bytes::new(conversation), |call| {
            s.call(slot::rewrite, call, out)
        })
    })
}

/// The body the next attempt posts to the `ui` agent.
fn posted(s: &mut Plane) -> Vec<u8> {
    bodies(&upstream(s, "ag-ui", "ui"), tag::UP_BODY).concat()
}

/// An event stream answering the run `input` names: started, one text message, finished.
fn events_for(input: &[u8]) -> Vec<u8> {
    let read: Value = sonic_rs::from_slice(input).expect("the run input is JSON");
    let thread = text(&read, "threadId").expect("a thread id");
    let run = text(&read, "runId").expect("a run id");
    format!(
        "data: {{\"type\":\"RUN_STARTED\",\"threadId\":\"{thread}\",\"runId\":\"{run}\"}}\n\n\
         data: {{\"type\":\"TEXT_MESSAGE_START\",\"messageId\":\"a1\",\"role\":\"assistant\"}}\n\n\
         data: {{\"type\":\"TEXT_MESSAGE_CONTENT\",\"messageId\":\"a1\",\"delta\":\"Hi\"}}\n\n\
         data: {{\"type\":\"TEXT_MESSAGE_END\",\"messageId\":\"a1\"}}\n\n\
         data: {{\"type\":\"RUN_FINISHED\",\"threadId\":\"{thread}\",\"runId\":\"{run}\"}}\n\n"
    )
    .into_bytes()
}

/// `with_messages` swaps the RunAgentInput's `messages` value and keeps every other byte as the browser wrote it; a
/// body with no `messages` member gives nothing.
#[test]
fn with_messages_replaces_only_the_messages() {
    let replaced = super::with_messages(RUN, r#"[{"id":"m9","role":"user","content":"Bye"}]"#)
        .expect("the run has messages");
    assert_eq!(
        replaced,
        // Every other byte as the browser wrote it, the fixture's trailing newline included.
        b"{\"threadId\":\"thread-1\",\"runId\":\"run-1\",\"messages\":[{\"id\":\"m9\",\"role\":\"user\",\"content\":\"Bye\"}],\"tools\":[],\"context\":[],\"state\":{},\"forwardedProps\":{}}\n"
    );
    let spaced = br#"{ "runId" : "r",  "messages" : [ 1 ] , "x":{"messages":2} }"#;
    assert_eq!(
        super::with_messages(spaced, "[]").expect("messages"),
        br#"{ "runId" : "r",  "messages" : [] , "x":{"messages":2} }"#
    );
    assert_eq!(super::with_messages(br#"{"threadId":"t"}"#, "[]"), None);
    assert_eq!(super::with_messages(b"not json", "[]"), None);
}

/// A hook's rewrite of a browser run: the next attempt posts the run with the rewrite's messages (its ids, tools and
/// state as the browser sent them), and the run's facts are stated again.
#[test]
fn a_rewrite_of_a_browser_run_replaces_its_messages() {
    let (_, mut s) = granted(BrowserLine::Run, "ui", RUN);
    let messages = r#"[{"id":"m1","role":"user","content":"[REDACTED]"}]"#;
    let (status, facts) = rewrite(&mut s, format!(r#"{{"messages":{messages}}}"#).as_bytes());
    assert_eq!(status, Status::OK);
    assert!(
        count(&facts, generic::FACT) > 0,
        "the rewritten run's facts are stated"
    );
    let sent = posted(&mut s);
    assert_eq!(
        sent,
        super::with_messages(RUN, messages).expect("the run has messages")
    );
    assert!(crate::RunSubmission::parse(&sent).is_ok());
}

/// A rewrite that is not a messages list, or whose messages do not make a valid RunAgentInput, is refused and core
/// keeps the original: the next attempt posts the run as the browser sent it.
#[test]
fn an_unfit_rewrite_of_a_browser_run_is_refused_and_the_run_kept() {
    for conversation in [
        b"not json".as_slice(),
        br#"{"turns":[]}"#,
        br#"{"messages":{"role":"user"}}"#,
        br#"{"messages":[{"id":"m1","role":"wizard","content":"x"}]}"#,
    ] {
        let (_, mut s) = granted(BrowserLine::Run, "ui", RUN);
        let shown = String::from_utf8_lossy(conversation);
        let (status, _) = rewrite(&mut s, conversation);
        assert_ne!(status, Status::OK, "{shown}");
        assert_eq!(posted(&mut s), RUN, "{shown}");
    }
}

/// B: an ungranted browser caller gets core's grant refusal (403) and nothing else: no FORWARD, no trust asked, and
/// nothing about the agent's protocol, on either line and for an `ag-ui` and an A2A agent alike.
#[test]
fn an_ungranted_browser_run_is_403_and_never_forwarded() {
    for (line, input) in LINES {
        for agent in ["ui", "vendor"] {
            let (asked, mut s) = browser(line, agent, 0, input);
            assert_eq!(count(&asked, tag::ENTITLE), 1, "{line:?} {agent}");
            let refused = piece(&mut s, plane::FROM_CORE, plane::P_ENTITLE, &entitled(0));
            assert_eq!(status(&refused), Some(403), "{line:?} {agent}");
            assert_eq!(count(&refused, tag::FORWARD), 0, "{line:?} {agent}");
            assert_eq!(count(&refused, tag::TRUST), 0, "{line:?} {agent}");
            let error = answered_json(&refused);
            let said = message(&error);
            assert!(
                !said.contains("ag-ui") && !said.contains("a2a"),
                "{line:?} {agent}: {error}"
            );
            assert!(error.get("jsonrpc").is_none(), "{line:?} {agent}: {error}");
        }
    }
}

/// E, output gates: with RQ_OUTPUT every answer that carries client bytes carries the OUTPUT projection too, on the
/// run line and on the useChat line (where the projection is still the AG-UI frame's).
#[test]
fn with_rq_output_every_body_carries_output() {
    for (line, input) in LINES {
        let (asked, mut s) = browser(line, "ui", plane::RQ_OUTPUT, input);
        assert_eq!(count(&asked, tag::ENTITLE), 1, "{line:?}");
        piece(&mut s, plane::FROM_CORE, plane::P_ENTITLE, &entitled(1));
        let attempt = upstream(&mut s, "ag-ui", "ui");
        let events = events_for(&bodies(&attempt, tag::UP_BODY).concat());
        piece(
            &mut s,
            plane::FROM_UPSTREAM,
            plane::P_HEAD,
            &head("text/event-stream"),
        );
        let (first, rest) = events.split_at(events.len() / 2);
        for (flags, bytes) in [(plane::P_BODY, first), (plane::P_BODY | plane::P_END, rest)] {
            let answered = piece(&mut s, plane::FROM_UPSTREAM, flags, bytes);
            if count(&answered, tag::BODY) > 0 {
                assert!(count(&answered, tag::OUTPUT) > 0, "{line:?}");
            }
        }
    }
}

/// Condition 2: the agent's RUN_ERROR text never reaches the browser or the OUTPUT projection, on either line, and
/// no agent response header is relayed (the browser's head is the status and the stream's media only).
#[test]
fn an_agents_error_text_and_headers_never_reach_the_browser() {
    const SECRET: &str = "db-password=hunter2";
    for (line, input) in LINES {
        let (_, mut s) = browser(line, "ui", plane::RQ_OUTPUT, input);
        piece(&mut s, plane::FROM_CORE, plane::P_ENTITLE, &entitled(1));
        let attempt = upstream(&mut s, "ag-ui", "ui");
        let sent: Value =
            sonic_rs::from_slice(&bodies(&attempt, tag::UP_BODY).concat()).expect("JSON");
        let thread = text(&sent, "threadId").expect("thread");
        let run = text(&sent, "runId").expect("run");
        let mut agent_head = Reply::new();
        agent_head
            .put_pod(generic::H_STATUS, &U32Rec { value: 200, _r: 0 })
            .expect("fits");
        for (name, value) in [
            ("content-type", "text/event-stream"),
            ("set-cookie", "session=agent"),
            ("x-agent-internal", SECRET),
            ("access-control-allow-origin", "*"),
        ] {
            agent_head
                .put_pair(generic::PAIR, name, value.as_bytes())
                .expect("fits");
        }
        let head_answer = piece(
            &mut s,
            plane::FROM_UPSTREAM,
            plane::P_HEAD,
            agent_head.as_bytes(),
        );
        let failed = format!(
            "data: {{\"type\":\"RUN_STARTED\",\"threadId\":\"{thread}\",\"runId\":\"{run}\"}}\n\n\
             data: {{\"type\":\"RUN_ERROR\",\"message\":\"{SECRET}\"}}\n\n"
        );
        let answered = piece(
            &mut s,
            plane::FROM_UPSTREAM,
            plane::P_BODY | plane::P_END,
            failed.as_bytes(),
        );
        for records in [&head_answer, &answered] {
            for name in [
                "set-cookie",
                "x-agent-internal",
                "access-control-allow-origin",
            ] {
                assert!(
                    !Records::new(records)
                        .flatten()
                        .filter(|r| r.tag == generic::PAIR)
                        .any(|r| r.pair().is_ok_and(|(n, _)| n.eq_ignore_ascii_case(name))),
                    "{line:?}: {name} relayed"
                );
            }
        }
        for key in [tag::BODY, tag::OUTPUT] {
            let shown = String::from_utf8_lossy(&bodies(&answered, key).concat()).into_owned();
            assert!(!shown.contains(SECRET), "{line:?}: {shown}");
        }
        let shown = String::from_utf8_lossy(&bodies(&answered, tag::BODY).concat()).into_owned();
        assert!(shown.contains("agent run failed"), "{line:?}: {shown}");
    }
}

/// Condition 4: the plane adds no CORS header of its own (core's `cors` responder owns them): neither a hostile
/// origin's 403 nor a served run carries any `access-control-*` header from the plane.
#[test]
fn the_plane_adds_no_cors_headers() {
    let cors = |records: &[u8]| {
        Records::new(records)
            .flatten()
            .filter(|r| r.tag == generic::PAIR)
            .any(|r| {
                r.pair()
                    .is_ok_and(|(n, _)| n.to_ascii_lowercase().starts_with("access-control-"))
            })
    };
    for (line, input) in LINES {
        let (hostile, _s) = browser_from(line, "ui", "https://evil.example", 0, input);
        assert_eq!(status(&hostile), Some(403), "{line:?}");
        assert!(!cors(&hostile), "{line:?}");
        let (_, mut s) = granted(line, "ui", input);
        let attempt = upstream(&mut s, "ag-ui", "ui");
        let events = events_for(&bodies(&attempt, tag::UP_BODY).concat());
        piece(
            &mut s,
            plane::FROM_UPSTREAM,
            plane::P_HEAD,
            &head("text/event-stream"),
        );
        let served = piece(
            &mut s,
            plane::FROM_UPSTREAM,
            plane::P_BODY | plane::P_END,
            &events,
        );
        assert_eq!(count(&served, tag::RESPOND), 1, "{line:?}");
        assert!(!cors(&served), "{line:?}");
    }
}

/// C: core's sighting probe naming an `ag-ui` agent is declined (ATTEMPT ATT_DECLINE alone, the probe answer core
/// reads as "no verdict"), never an error core would count against a served agent: it publishes no card, so
/// nothing is fetched and nothing is sighted.
#[test]
fn a_sighting_probe_of_an_ag_ui_agent_is_declined() {
    let image = Admitted::linked(&crate::PLUGIN).expect("the linked plane");
    let mut opened = OutLease::new(vec![0; 1 << 16], 1 << 16).expect("open lease");
    let OpenAnswer::Done(Status::OK, Some(instance)) =
        image.open::<kind::Plane>(&host_vt::HOST, BAG.to_vec(), 0, &mut opened)
    else {
        panic!("open the linked plane")
    };
    let instance = Arc::new(instance);
    let target = plane::Target {
        attempt: 0,
        flags: plane::TGT_SIGHT,
        protocol: Str::new("ag-ui"),
        member: Str::EMPTY,
        base_path: Str::new("/run"),
        upstream: Str::new("ui"),
        provider: Str::EMPTY,
        params: Slice::EMPTY,
        admission: Bytes::EMPTY,
    };
    let mut session = None;
    let (status, records) = answer_with(slot::probe, |out| {
        let (status, opened) = pack::probe(0, &target, |call| {
            instance.open_session(slot::probe, call, out)
        });
        session = opened;
        status
    });
    assert_eq!(status, Status::OK, "a decline, not an error");
    assert!(session.is_some(), "the probe session core drops");
    assert_eq!(verdicts(&records), [plane::ATT_DECLINE]);
    assert_eq!(count(&records, generic::H_PATH), 0, "nothing is fetched");
    assert_eq!(count(&records, generic::H_METHOD), 0, "nothing is fetched");
    assert_eq!(count(&records, tag::UP_BODY), 0, "nothing is fetched");
    assert_eq!(count(&records, tag::SIGHT), 0, "nothing is sighted");
}

/// Condition 3: the thread and run ids a browser names are untrusted text. On the run line, as on the useChat line,
/// each is 1 to 256 printable ASCII bytes without spaces; any other is refused 400 before core is asked anything.
#[test]
fn a_run_whose_ids_break_the_id_rule_is_refused_before_entitle() {
    let long = "t".repeat(257);
    let fits = "t".repeat(256);
    let run = |thread: &str, run: &str| {
        format!(
            r#"{{"threadId":"{thread}","runId":"{run}","messages":[{{"id":"m1","role":"user","content":"Hello"}}],"tools":[],"context":[],"state":{{}},"forwardedProps":{{}}}}"#
        )
    };
    for body in [
        run(&long, "run-1"),
        run("thread-1", &long),
        run("thread 1", "run-1"),
        run("thread-1", "run\\u00001"),
        run("thread-1", "run-\\u00e9"),
        run("", "run-1"),
    ] {
        let (asked, _s) = browser(BrowserLine::Run, "ui", 0, body.as_bytes());
        assert_eq!(status(&asked), Some(400), "{body}");
        assert_eq!(count(&asked, tag::ENTITLE), 0, "{body}");
        assert_eq!(audits(&asked), [plane::AUDIT_REJECTED], "{body}");
    }
    let (asked, _s) = browser(BrowserLine::Run, "ui", 0, run(&fits, &fits).as_bytes());
    assert_eq!(status(&asked), None, "ids at the limit are served");
    assert_eq!(count(&asked, tag::ENTITLE), 1);
}
