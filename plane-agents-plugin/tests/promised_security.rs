// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the website promises about the A2A plane's security and money, proved (or shown false) at the admitted
//! native boundary with the plugin test host. The website is the spec (site 6faa57f, PRODUCT.md section 2); each
//! claim is quoted, then the tests that prove it are named. A claim this plane cannot keep at the head stays red
//! here, with its row in NEEDS.tsv (ARCH-X03).
//!
//! **C15** (docs/a2a.mdx:326-341): "A fronted agent's card is the backend's card rewritten on the way out, and the
//! rewrite is not cosmetic: **Every endpoint member is rewritten to Busbar's address.** ... if the backend
//! authority still appears anywhere after the rewrite, Busbar refuses to serve the card. **The backend's security
//! schemes are replaced, not merged.** ... The served card advertises exactly one scheme, `busbarA2aInbound` ...
//! **The vendor's signature is removed, and Busbar's replaces it.**"
//! Existing: `suites::the_plane_never_relays_a_card_or_a_client_set_push_callback` and
//! `push_tests::a_card_fetch_is_refused_and_never_relayed` prove the backend's own card never leaves the plane
//! as sent; `plane-agents/src/fronted.rs` serves it rewritten (ARCH-X03, which turned this red green; its unit cases are
//! `fronted_tests`). Proof: [`c15_a_fronted_agents_card_is_served_rewritten`].
//!
//! **C16** (docs/a2a.mdx:470-492): "**The callback must be `https`.** ... an `http://` callback is refused by
//! scheme, before its host is judged ... There is no configuration that relaxes this" ... "the guard runs again on
//! every delivery attempt rather than trusting a callback because it passed once." ... "**A failed delivery is
//! retried, at most three attempts in all**, 250 ms then 500 ms apart with up to 20% jitter".
//! Existing: `push_tests::each_verdict_is_refused_in_its_own_words`,
//! `push_tests::a_granted_message_with_a_callback_is_judged_and_never_forwarded`,
//! `push_tests::a_push_config_set_on_the_callers_task_is_judged_and_never_forwarded`. Green here:
//! [`c16_an_http_callback_is_refused_whatever_core_answers`]. The delivery half is FALSE at the head: the plane takes
//! no push config at all (`push.rs`: "Busbar-side delivery ... is not in this build", every config -32003, no PUSH
//! intent), and core's push queue retries up to `PUSH_ATTEMPTS = 8` on a 1 s..60 s backoff (busbar-kernel
//! `retry/mod.rs:66,72`), not three at 250/500 ms; busbar-plugin-test `c_a2a_push_url.rs` is still ignored. Red:
//! [`c16_an_allowed_https_callback_is_taken_for_delivery`].
//!
//! **C53** (docs/a2a.mdx:366-368, :522-524): "**Admits and charges** the call against the caller's key, budget group
//! and rate limits, in the same admission step an LLM request goes through. Before the work, so an over-budget
//! caller is refused rather than served and billed." ... "charged and rate-limited against its key exactly as on any
//! other protocol, one request at a time under the resource `agent:<name>`."
//! Existing: `route_record_tests::a_call_walks_agent_with_a_unit_and_a_card_is_free` (every call route opens a unit
//! judged under the kind `agent`), `session::grant_kind_entitle_asks_the_declared_agent_kind`,
//! `native_relay::g2_a_tripped_agent_refuses_a_fresh_submission_with_core_s_503_and_creates_no_task` (a 503, not a
//! budget). Green here: [`c53_an_over_budget_call_never_starts_a_task`].
//!
//! **C74** (docs/a2a.mdx:452-460): "A fresh submission is walked over the members at admission, primary first, and
//! goes to a later member only when that member's approved card fingerprint matches the primary's. A member with
//! nothing approved never matches." ... "an accepted task stays with the member that accepted it: a verb naming that
//! task is refused rather than moved."
//! Existing: `trust_gate_tests::every_verdict_but_none_refuses_the_call_and_forwards_nothing`,
//! `trust_gate_tests::a_re_verification_that_does_not_verify_refuses_the_call`,
//! `native_relay::a_task_record_cannot_override_the_named_agent`. Green here:
//! [`c74_an_unapproved_member_gets_nothing_and_a_held_task_stays_with_its_member`]. The restriction holds because no
//! failover exists: every call is pinned to the agent it names (`W_UPSTREAM`, core never reroutes) and migrate drops
//! a 1.5.5 `agents.pools` block (`migrate.rs`, `"pools" => {}`); that gap is a NEEDS row, not a red here.
//!
//! **C31**, the A2A half (docs/security.md:288-290; docs/a2a.mdx:295-297): "The exception is the A2A agent-card
//! fetch ... this one fetch follows up to three redirects. Every hop is guarded from scratch ... the hop count is
//! bounded so a redirect loop is refused rather than followed." ... "**Redirects are not followed by the
//! transport.** Each hop comes back and goes through the whole guard again from the beginning, bounded at three
//! redirects".
//! Following is core's (busbar-kernel `auth/sight_redirect.rs`: `MAX_REDIRECTS = 3`, same origin only, TGT_SIGHT
//! only); busbar-plugin-test `c_a2a_card_redirect.rs` proves `next_hop`'s count, and its `card_redirect_core_arms`
//! (each hop re-guarded) is ignored because `next_hop` has no production caller: FALSE at the engine head. The plane's
//! half is green here: [`c31_the_plane_never_follows_a_card_redirect_itself`].

#[path = "support/state_records.rs"]
mod state_records;

use busbar_plugin_abi::fail::refused;
use busbar_plugin_abi::need::egress;
use busbar_plugin_abi::plane::{
    self, tag, EntitleAns, JudgeAns, LookupHit, RefusalRec, SignedRec, TrustAns,
};
use busbar_plugin_abi::records::{tag as generic, Reply, U32Rec, Writer};
use busbar_plugin_test::suites::harness::Harness;
use busbar_plugin_test::suites::PlaneIn;
use busbar_plugin_test::{FakeNeeds, PlaneOut, TargetIn};

const CARD: u32 = 2;
const AGENT_REST: u32 = 4;
const ROOT_RPC: u32 = 5;
const ROOT_REST: u32 = 6;

/// One registration, pinned by its TLS key.
const CANONICAL: &[u8] =
    br#"{"format":2,"public_url":null,"agents":{"vendor":{"pin":"cert_spki"}}}"#;
/// The same with core's `public_url` bound: Busbar has an address to rewrite a card to.
const PUBLISHED: &[u8] =
    br#"{"format":2,"public_url":"https://gw.example","agents":{"vendor":{"pin":"cert_spki"}}}"#;
/// The same agent registered twice (two regions of one deployment).
const TWO_MEMBERS: &[u8] = br#"{"format":2,"public_url":null,"agents":{"planner-eu":{"pin":"cert_spki"},"planner-us":{"pin":"cert_spki"}}}"#;

const MESSAGE: &[u8] =
    br#"{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hello"}]}}"#;
const SEND_RPC: &[u8] = br#"{"jsonrpc":"2.0","id":7,"method":"SendMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hello"}]}}}"#;

/// The verified subject of a request, as core's auth answer states it: one `ID_SUBJECT` record.
const SUBJECT: &[u8] = &[
    0x50, 0, 0, 0, 5, 0, 0, 0, b'a', b'l', b'i', b'c', b'e', 0, 0, 0,
];

/// Every effect the plane states, in order: its kind and its content as bytes (numbers as text).
#[derive(Default)]
struct Log {
    evs: Vec<(&'static str, Vec<u8>)>,
}

impl Log {
    fn take(&mut self, out: PlaneOut<'_>) {
        let ev: (&'static str, Vec<u8>) = match out {
            PlaneOut::Respond { status } => ("respond", status.to_string().into_bytes()),
            PlaneOut::Header(name, value) => {
                let mut d = format!("{name}: ").into_bytes();
                d.extend_from_slice(value);
                ("header", d)
            }
            PlaneOut::Body(bytes) => ("body", bytes.to_vec()),
            PlaneOut::End => ("end", Vec::new()),
            PlaneOut::Forward { stream } => ("forward", stream.to_string().into_bytes()),
            PlaneOut::Want(key, value) => ("want", format!("{key}={value:?}").into_bytes()),
            PlaneOut::Fact(key, value) => ("fact", format!("{key}={value:?}").into_bytes()),
            PlaneOut::Entitle { check, grant } => {
                ("entitle", format!("{check} {grant}").into_bytes())
            }
            PlaneOut::Lookup { flags, key, .. } => {
                let mut d = format!("{flags} ").into_bytes();
                d.extend_from_slice(key);
                ("lookup", d)
            }
            PlaneOut::Store {
                flags, key, value, ..
            } => {
                let mut d = format!("{flags} ").into_bytes();
                d.extend_from_slice(key);
                d.push(b'=');
                d.extend_from_slice(value);
                ("store", d)
            }
            PlaneOut::Judge {
                check,
                class,
                flags,
                dest,
            } => (
                "judge",
                format!("{check} {class} {flags} {dest}").into_bytes(),
            ),
            PlaneOut::Trust {
                check, op, party, ..
            } => ("trust", format!("{check} {op} {party}").into_bytes()),
            PlaneOut::TrustVerify { check, party, .. } => {
                ("trust_verify", format!("{check} {party}").into_bytes())
            }
            PlaneOut::Sight { party, .. } => ("sight", party.as_bytes().to_vec()),
            PlaneOut::Sign { check, payload, .. } => {
                let mut d = format!("{check} ").into_bytes();
                d.extend_from_slice(payload);
                ("sign", d)
            }
            PlaneOut::Push { ttl_s, .. } => ("push", ttl_s.to_string().into_bytes()),
            PlaneOut::Attempt {
                verdict,
                class,
                reason,
                ..
            } => (
                "attempt",
                format!("{verdict} {class} {reason}").into_bytes(),
            ),
            PlaneOut::Audit {
                verdict,
                action,
                resource,
            } => (
                "audit",
                format!("{verdict} {action} {resource}").into_bytes(),
            ),
            PlaneOut::UpNew { exchange, .. } => ("up_new", exchange.to_string().into_bytes()),
            PlaneOut::UpMethod(method) => ("up_method", method.as_bytes().to_vec()),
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

    /// The client body, every BODY piece in order.
    fn body(&self) -> Vec<u8> {
        self.of("body").flatten().copied().collect()
    }

    /// Everything the client is sent: its headers and its body.
    fn to_client(&self) -> Vec<u8> {
        let mut all: Vec<u8> = self.of("header").flatten().copied().collect();
        all.extend(self.body());
        all
    }

    /// Whether any effect, of any kind, carries `needle`.
    fn holds(&self, needle: &[u8]) -> bool {
        self.evs.iter().any(|(_, d)| contains(d, needle))
    }

    /// No work began: nothing was forwarded, dialled, recorded, billed or queued.
    fn no_work(&self, why: &str) {
        for kind in [
            "forward",
            "want",
            "store",
            "fact",
            "push",
            "up_new",
            "up_method",
            "up_path",
            "up_body",
            "attempt",
            "usage",
            "sight",
            "trust",
        ] {
            assert_eq!(self.count(kind), 0, "{why}: the plane stated {kind}");
        }
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// The `check` a TRUST or TRUST_VERIFY effect names (its first word).
fn check_of(detail: &[u8]) -> u32 {
    String::from_utf8_lossy(detail)
        .split(' ')
        .next()
        .and_then(|w| w.parse().ok())
        .expect("a check number")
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

fn target<'a>(upstream: &'a str, base_path: &'a str, flags: u32) -> TargetIn<'a> {
    TargetIn {
        attempt: 0,
        flags,
        dialect: "a2a",
        model: "",
        base_path,
        upstream,
        provider: "",
        params: &[],
        admission: &[],
    }
}

/// Core's ENTITLE_ANS for check 1: the caller holds the grant.
fn granted() -> Reply {
    let mut r = Reply::new();
    r.put_pod(
        tag::ENTITLE_ANS,
        &EntitleAns {
            check: 1,
            granted: 1,
        },
    )
    .expect("entitlement");
    r
}

/// The trust book's TRUST_ANS under `check`.
fn trusted(check: u32, verdict: u32) -> Reply {
    let mut r = Reply::new();
    r.put_pod_tail(tag::TRUST_ANS, &TrustAns { check, verdict }, &[])
        .expect("trust answer");
    r
}

/// Core's destination guard on the callback (JUDGE check 1).
fn judged(verdict: u32) -> Reply {
    let mut r = Reply::new();
    r.put_pod(tag::JUDGE_ANS, &JudgeAns { check: 1, verdict })
        .expect("judge answer");
    r
}

/// The caller's own record of task `id`: `<agent>\n<state>\n<agent's task id>`.
fn held(id: &str, value: &str) -> Reply {
    let key = format!("task/{id}");
    let mut tail = key.as_bytes().to_vec();
    tail.extend_from_slice(value.as_bytes());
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

/// One REFUSAL, as core states its decision.
fn refusal(status: u32, code: u32, text: &str) -> Reply {
    let mut r = Reply::new();
    r.put_pod_tail(tag::REFUSAL, &RefusalRec { status, code }, text.as_bytes())
        .expect("refusal");
    r
}

/// An upstream head: its status and header pairs.
fn head(status: u32, pairs: &[(&str, &[u8])]) -> Reply {
    let mut r = Reply::new();
    r.put_pod(
        generic::H_STATUS,
        &U32Rec {
            value: status,
            _r: 0,
        },
    )
    .expect("status");
    for &(name, value) in pairs {
        r.put_pair(generic::PAIR, name, value).expect("header");
    }
    r
}

/// One `piece` into the session, its effects into the log.
macro_rules! piece {
    ($port:expr, $session:ident, $from:expr, $exchange:expr, $flags:expr, $bytes:expr, $log:ident) => {
        crate::state_piece!(
            $port,
            &mut $session,
            $from,
            $exchange,
            $flags,
            $bytes,
            &mut |o| { $log.take(o) }
        )
        .expect("the plane takes the piece")
    };
}

/// One whole upstream answer on `exchange`: head, body, end.
macro_rules! answer {
    ($port:expr, $session:ident, $exchange:expr, $head:expr, $body:expr, $log:ident) => {{
        piece!(
            $port,
            $session,
            plane::FROM_UPSTREAM,
            $exchange,
            plane::P_HEAD,
            $head.as_bytes(),
            $log
        );
        let body: &[u8] = $body;
        if !body.is_empty() {
            piece!(
                $port,
                $session,
                plane::FROM_UPSTREAM,
                $exchange,
                plane::P_BODY,
                body,
                $log
            );
        }
        piece!(
            $port,
            $session,
            plane::FROM_UPSTREAM,
            $exchange,
            plane::P_END,
            &[],
            $log
        );
    }};
}

/// Every `url` member at any depth of `value`.
fn urls<'v>(value: &'v serde_json::Value, out: &mut Vec<&'v str>) {
    match value {
        serde_json::Value::Array(items) => items.iter().for_each(|item| urls(item, out)),
        serde_json::Value::Object(members) => {
            for (name, member) in members {
                match member.as_str() {
                    Some(text) if name == "url" => out.push(text),
                    _ => urls(member, out),
                }
            }
        }
        _ => {}
    }
}

/// C15: a fronted agent's card, served to an authenticated caller, is the backend's card rewritten: every endpoint
/// is Busbar's, the one scheme is `busbarA2aInbound`, and nothing of the backend's address, schemes or signature is
/// left, byte-searched. Core is played as far as such a request may need it: every grant held, every trust question
/// answered as an approved card that verifies, a task lookup a miss, every exchange the plane opens answered by the
/// backend's own card, and the host holding a signing key.
#[test]
fn c15_a_fronted_agents_card_is_served_rewritten() {
    const BACKEND: &[u8] = b"backend.vendor.example";
    const BACKEND_SCHEME: &[u8] = b"vendorOAuth";
    const VENDOR_SIGNATURE: &[u8] = b"VENDOR-SIGNATURE-BYTES";
    const VENDOR_CARD: &[u8] = br#"{"name":"Vendor","version":"1.0","url":"https://backend.vendor.example/a2a","supportedInterfaces":[{"url":"https://backend.vendor.example/a2a","protocolBinding":"JSONRPC"}],"securitySchemes":{"vendorOAuth":{"oauth2SecurityScheme":{"flows":{"clientCredentials":{"tokenUrl":"https://backend.vendor.example/token","scopes":{}}}}}},"security":[{"vendorOAuth":[]}],"signatures":[{"protected":"eyJhbGciOiJFZERTQSJ9","signature":"VENDOR-SIGNATURE-BYTES"}]}"#;
    let host = harness();
    let port =
        state_records::with_records(host.open_plane("promised-c15", PUBLISHED).expect("open"));
    let mut log = Log::default();
    let mut session = port
        .request(
            &request(
                CARD,
                "GET",
                "/a2a/agents/vendor/.well-known/agent-card.json",
            ),
            b"",
            &mut |o| log.take(o),
        )
        .expect("the card request");
    const BUSBAR_PROTECTED: &str = "eyJhbGciOiJFZERTQSIsImtpZCI6ImJ1c2Jhci1hMmEtY2FyZC0xIn0";
    const BUSBAR_SIGNATURE: &str = "BUSBAR-SIGNATURE";
    let card_head = head(200, &[("content-type", b"application/json")]);
    let mut signed = 0usize;
    let mut asked = [0usize; 4];
    let mut fed: Vec<u32> = Vec::new();
    for _ in 0..16 {
        if log.count("end") > 0 {
            break;
        }
        let now = [
            log.count("entitle"),
            log.count("trust"),
            log.count("trust_verify"),
            log.count("lookup"),
        ];
        if now[0] > asked[0] {
            asked[0] = now[0];
            piece!(
                port,
                session,
                plane::FROM_CORE,
                0,
                plane::P_ENTITLE,
                granted().as_bytes(),
                log
            );
            continue;
        }
        if now[1] > asked[1] || now[2] > asked[2] {
            let mut answer = Reply::new();
            for detail in log.of("trust").skip(asked[1]) {
                let verdict = TrustAns {
                    check: check_of(detail),
                    verdict: plane::DISTRUST_NONE,
                };
                answer
                    .put_pod_tail(tag::TRUST_ANS, &verdict, &[])
                    .expect("trust answer");
            }
            for detail in log.of("trust_verify").skip(asked[2]) {
                let verdict = TrustAns {
                    check: check_of(detail),
                    verdict: plane::SIGNED_VERIFIED,
                };
                answer
                    .put_pod_tail(tag::TRUST_ANS, &verdict, &[])
                    .expect("verify answer");
            }
            asked[1] = now[1];
            asked[2] = now[2];
            piece!(
                port,
                session,
                plane::FROM_CORE,
                0,
                plane::P_TRUST,
                answer.as_bytes(),
                log
            );
            continue;
        }
        if now[3] > asked[3] {
            asked[3] = now[3];
            piece!(
                port,
                session,
                plane::FROM_CORE,
                0,
                plane::P_LOOKUP,
                Reply::new().as_bytes(),
                log
            );
            continue;
        }
        // The host holds a signing key: each SIGN is answered with Busbar's signature.
        if log.count("sign") > signed {
            let mut answer = Reply::new();
            for detail in log.of("sign").skip(signed) {
                let mut nested = Reply::new();
                nested
                    .put_text(tag::SG_PROTECTED, BUSBAR_PROTECTED)
                    .expect("protected");
                nested
                    .put_text(tag::SG_SIGNATURE, BUSBAR_SIGNATURE)
                    .expect("signature");
                answer
                    .put_pod_tail(
                        tag::SIGNED,
                        &SignedRec {
                            check: check_of(detail),
                            status: 0,
                        },
                        nested.as_bytes(),
                    )
                    .expect("signed");
            }
            signed = log.count("sign");
            piece!(
                port,
                session,
                plane::FROM_CORE,
                0,
                plane::P_SIGNED,
                answer.as_bytes(),
                log
            );
            continue;
        }
        if log.count("forward") > 0 && fed.is_empty() {
            fed.push(0);
            port.upstream(&mut session, &target("vendor", "/backend", 0), &mut |o| {
                log.take(o)
            })
            .expect("the backend is dialled");
            answer!(port, session, 0, card_head, VENDOR_CARD, log);
            continue;
        }
        let opened: Vec<u32> = log
            .texts("up_new")
            .iter()
            .filter_map(|t| t.parse().ok())
            .filter(|exchange| !fed.contains(exchange))
            .collect();
        if opened.is_empty() {
            break;
        }
        for exchange in opened {
            fed.push(exchange);
            answer!(port, session, exchange, card_head, VENDOR_CARD, log);
        }
    }
    port.end(session, &mut |o| log.take(o)).expect("end");

    // What leaves for the client never names the backend, its schemes or its signature.
    let served = log.to_client();
    for leak in [BACKEND, BACKEND_SCHEME, VENDOR_SIGNATURE] {
        assert!(
            !contains(&served, leak),
            "the served card carries `{}`",
            String::from_utf8_lossy(leak)
        );
    }
    // And a card is served.
    assert_eq!(
        log.statuses(),
        [200],
        "C15: no fronted agent's card is served: {}",
        String::from_utf8_lossy(&log.body())
    );
    let card: serde_json::Value = serde_json::from_slice(&log.body()).expect("the card is JSON");
    let schemes: Vec<&str> = card["securitySchemes"]
        .as_object()
        .expect("the card states its security schemes")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(schemes, ["busbarA2aInbound"], "replaced, not merged");
    let mut endpoints = Vec::new();
    urls(&card, &mut endpoints);
    assert!(!endpoints.is_empty(), "the card names an endpoint");
    for endpoint in endpoints {
        assert!(
            endpoint.starts_with("https://gw.example/"),
            "an endpoint is not Busbar's: {endpoint}"
        );
    }
    // The vendor's signature is removed and Busbar's replaces it, over exactly the document served.
    assert_eq!(
        card["signatures"],
        serde_json::json!([{"protected": BUSBAR_PROTECTED, "signature": BUSBAR_SIGNATURE}]),
        "Busbar's signature, and no other"
    );
    let asked_to_sign: Vec<&[u8]> = log.of("sign").collect();
    assert_eq!(asked_to_sign.len(), 1, "one signature asked");
    let payload = &asked_to_sign[0][asked_to_sign[0]
        .iter()
        .position(|b| *b == b' ')
        .map_or(0, |at| at + 1)..];
    let mut unsigned = card.clone();
    if let Some(members) = unsigned.as_object_mut() {
        members.remove("signatures");
    }
    let payload: serde_json::Value =
        serde_json::from_slice(payload).expect("the signed payload is JSON");
    assert_eq!(
        payload, unsigned,
        "what is signed is the card served, without its signatures"
    );
}

/// C16, the set half: an `http://` callback is refused, never forwarded, never stored and never queued, whatever
/// core's guard answers, an operator allowance included (no configuration relaxes it). The guard is asked once, for
/// the URL as the caller wrote it, with private reach refused; the caller's credential reaches nothing.
#[test]
fn c16_an_http_callback_is_refused_whatever_core_answers() {
    const HTTP_PUSH: &[u8] = br#"{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hello"}]},"configuration":{"pushNotificationConfig":{"url":"http://hooks.example.com/cb","authentication":{"schemes":["Bearer"],"credentials":"caller-secret"}}}}"#;
    let question = format!(
        "1 {} {} http://hooks.example.com/cb",
        egress::OPEN_WEB,
        plane::JUDGE_RESOLVE | plane::JUDGE_REFUSE_PRIVATE
    );
    for verdict in [
        plane::DEST_PLAINTEXT,
        plane::DEST_SCHEME,
        plane::DEST_ALLOWED,
    ] {
        let host = harness();
        let port = state_records::with_records(
            host.open_plane("promised-c16-http", CANONICAL)
                .expect("open"),
        );
        let mut log = Log::default();
        let mut session = port
            .request(
                &request(AGENT_REST, "POST", "/a2a/agents/vendor/message:send"),
                HTTP_PUSH,
                &mut |o| log.take(o),
            )
            .expect("request");
        assert_eq!(log.texts("entitle"), ["1 agent:vendor"]);
        piece!(
            port,
            session,
            plane::FROM_CORE,
            0,
            plane::P_ENTITLE,
            granted().as_bytes(),
            log
        );
        assert_eq!(log.texts("judge"), [question.clone()], "one guard question");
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
            "verdict {verdict}: refused, got {status:?}"
        );
        let body: serde_json::Value = serde_json::from_slice(&log.body()).expect("JSON refusal");
        assert!(body["error"].is_object(), "verdict {verdict}: {body}");
        if verdict != plane::DEST_ALLOWED {
            assert!(
                contains(&log.body(), b"must be https"),
                "verdict {verdict}: refused by scheme: {body}"
            );
        }
        log.no_work(&format!("verdict {verdict}"));
        assert_eq!(log.count("judge"), 1, "verdict {verdict}: asked once");
        assert!(
            !log.holds(b"caller-secret"),
            "verdict {verdict}: the caller's credential went somewhere"
        );
    }
}

/// C16, the delivery half: an `https` callback core's guard allows is taken (the set answers 2xx), and neither the
/// caller's URL nor its credential is handed to the agent: Busbar relays to it, through core's guard on every
/// delivery. FALSE at the head (NEEDS, ARCH-X03): every push config is refused -32003, so nothing is ever delivered,
/// and core's queue (not the plane) would retry 8 times, not 3.
#[test]
fn c16_an_allowed_https_callback_is_taken_for_delivery() {
    const SET: &[u8] = br#"{"url":"https://hooks.example.com/cb","authentication":{"schemes":["Bearer"],"credentials":"caller-secret"}}"#;
    let host = harness();
    let port = state_records::with_records(
        host.open_plane("promised-c16-deliver", CANONICAL)
            .expect("open"),
    );
    let mut log = Log::default();
    let mut session = port
        .request(
            &request(ROOT_REST, "POST", "/a2a/tasks/t1/pushNotificationConfigs"),
            SET,
            &mut |o| log.take(o),
        )
        .expect("request");
    assert_eq!(
        log.count("lookup"),
        1,
        "the caller's own task is found first"
    );
    piece!(
        port,
        session,
        plane::FROM_CORE,
        0,
        plane::P_LOOKUP,
        held("t1", "vendor\nworking\nfar-1").as_bytes(),
        log
    );
    assert_eq!(log.count("judge"), 1, "the callback is judged");
    piece!(
        port,
        session,
        plane::FROM_CORE,
        0,
        plane::P_JUDGED,
        judged(plane::DEST_ALLOWED).as_bytes(),
        log
    );
    port.end(session, &mut |o| log.take(o)).expect("end");
    for kind in ["up_path", "up_body"] {
        for sent in log.of(kind) {
            assert!(
                !contains(sent, b"hooks.example.com") && !contains(sent, b"caller-secret"),
                "the caller's callback reached the agent"
            );
        }
    }
    let status = log.statuses();
    assert!(
        status.len() == 1 && (200..300).contains(&status[0]),
        "C16 FALSE at the head: an allowed https callback is refused, so no delivery exists (NEEDS ARCH-X03): \
         {status:?} {}",
        String::from_utf8_lossy(&log.body())
    );
}

/// C53: an over-budget call never starts a task. Core's budget refusal (402, R_BUDGET) is rendered with no FORWARD
/// when core refuses before any session or before the grant is answered; when it refuses after the plane named the
/// agent (core prices the unit after FORWARD), nothing is dialled, recorded, stated as a task or billed.
#[test]
fn c53_an_over_budget_call_never_starts_a_task() {
    const BUDGET: &str = "budget exhausted";
    let over = || refusal(402, refused::R_BUDGET, BUDGET);
    for (route, path, body) in [
        (ROOT_REST, "/a2a/message:send", MESSAGE),
        (ROOT_RPC, "/a2a", SEND_RPC),
    ] {
        let host = harness();
        let port =
            state_records::with_records(host.open_plane("promised-c53", CANONICAL).expect("open"));

        // Core's admission refuses before any session: the plane only renders it.
        let mut log = Log::default();
        port.render(
            &request(route, "POST", path),
            plane::RENDER_REFUSAL,
            over().as_bytes(),
            &mut |o| log.take(o),
        )
        .expect("render");
        assert_eq!(log.statuses(), [402], "{path}: rendered");
        assert!(contains(&log.body(), BUDGET.as_bytes()), "{path}");
        log.no_work(&format!("{path}: rendered"));

        // Core answers the budget refusal while the plane waits on the grant.
        let mut log = Log::default();
        let mut session = port
            .request(&request(route, "POST", path), body, &mut |o| log.take(o))
            .expect("request");
        assert_eq!(log.texts("entitle"), ["1 agent:vendor"], "{path}");
        piece!(
            port,
            session,
            plane::FROM_CORE,
            0,
            plane::P_EXHAUSTED,
            over().as_bytes(),
            log
        );
        port.end(session, &mut |o| log.take(o)).expect("end");
        assert_eq!(log.statuses(), [402], "{path}: before the grant");
        log.no_work(&format!("{path}: before the grant"));

        // The plane named the agent; core's money step refuses before any hop.
        let mut log = Log::default();
        let mut session = port
            .request(&request(route, "POST", path), body, &mut |o| log.take(o))
            .expect("request");
        piece!(
            port,
            session,
            plane::FROM_CORE,
            0,
            plane::P_ENTITLE,
            granted().as_bytes(),
            log
        );
        assert_eq!(
            log.texts("trust"),
            [format!("1 {} vendor", plane::TRUST_SERVES)],
            "{path}"
        );
        piece!(
            port,
            session,
            plane::FROM_CORE,
            0,
            plane::P_TRUST,
            trusted(1, plane::DISTRUST_NONE).as_bytes(),
            log
        );
        assert_eq!(log.count("forward"), 1, "{path}: the agent is named");
        let mut after = Log::default();
        piece!(
            port,
            session,
            plane::FROM_CORE,
            0,
            plane::P_EXHAUSTED,
            over().as_bytes(),
            after
        );
        port.end(session, &mut |o| after.take(o)).expect("end");
        assert_eq!(after.statuses(), [402], "{path}: after the forward");
        assert!(contains(&after.body(), BUDGET.as_bytes()), "{path}");
        for kind in [
            "store",
            "fact",
            "push",
            "up_new",
            "up_method",
            "up_path",
            "up_body",
            "attempt",
            "usage",
        ] {
            assert_eq!(
                after.count(kind),
                0,
                "{path}: an over-budget call stated {kind}"
            );
        }
    }
}

/// C74: a member whose card is not at its approved fingerprint (drifted, never approved, quarantined) receives no
/// fresh submission; an accepted call is pinned to the member it names, and a later message on a held task goes to
/// the member that holds it even when core's walk offers another (healthier) member, which is declined undialled.
#[test]
fn c74_an_unapproved_member_gets_nothing_and_a_held_task_stays_with_its_member() {
    const CONTINUE: &[u8] = br#"{"message":{"messageId":"m2","role":"ROLE_USER","taskId":"t1","parts":[{"text":"more"}]}}"#;
    let pinned = format!("{}=Text(\"planner-eu\")", plane::W_UPSTREAM);
    let declined = format!(
        "{} {} not the agent this request names",
        plane::ATT_DECLINE,
        plane::FC_NONE
    );
    let host = harness();
    let port =
        state_records::with_records(host.open_plane("promised-c74", TWO_MEMBERS).expect("open"));

    for verdict in [
        plane::DISTRUST_CHANGED,
        plane::DISTRUST_NOT_APPROVED,
        plane::DISTRUST_UNSIGHTED,
        plane::DISTRUST_QUARANTINED,
    ] {
        let mut log = Log::default();
        let mut session = port
            .request(
                &request(AGENT_REST, "POST", "/a2a/agents/planner-us/message:send"),
                MESSAGE,
                &mut |o| log.take(o),
            )
            .expect("request");
        piece!(
            port,
            session,
            plane::FROM_CORE,
            0,
            plane::P_ENTITLE,
            granted().as_bytes(),
            log
        );
        assert_eq!(
            log.texts("trust"),
            [format!("1 {} planner-us", plane::TRUST_SERVES)]
        );
        piece!(
            port,
            session,
            plane::FROM_CORE,
            0,
            plane::P_TRUST,
            trusted(1, verdict).as_bytes(),
            log
        );
        port.end(session, &mut |o| log.take(o)).expect("end");
        assert_eq!(log.statuses(), [403], "verdict {verdict}");
        for kind in [
            "forward",
            "want",
            "up_new",
            "up_method",
            "up_path",
            "up_body",
            "store",
        ] {
            assert_eq!(log.count(kind), 0, "verdict {verdict}: stated {kind}");
        }
        assert_eq!(
            log.texts("audit"),
            [format!("{} agent.call planner-us", plane::AUDIT_REJECTED)],
            "verdict {verdict}"
        );
    }

    // A fresh submission: pinned to the member it names; another member core offers is declined undialled.
    let mut log = Log::default();
    let mut session = port
        .request(
            &request(AGENT_REST, "POST", "/a2a/agents/planner-eu/message:send"),
            MESSAGE,
            &mut |o| log.take(o),
        )
        .expect("request");
    piece!(
        port,
        session,
        plane::FROM_CORE,
        0,
        plane::P_ENTITLE,
        granted().as_bytes(),
        log
    );
    piece!(
        port,
        session,
        plane::FROM_CORE,
        0,
        plane::P_TRUST,
        trusted(1, plane::DISTRUST_NONE).as_bytes(),
        log
    );
    assert_eq!(log.texts("want"), [pinned.clone()], "fresh: pinned");
    let mut other = Log::default();
    port.upstream(&mut session, &target("planner-us", "/us", 0), &mut |o| {
        other.take(o)
    })
    .expect("the other member");
    assert_eq!(other.texts("attempt"), [declined.clone()], "fresh");
    for kind in ["up_new", "up_method", "up_path", "up_body"] {
        assert_eq!(other.count(kind), 0, "fresh: the other member got {kind}");
    }
    let mut own = Log::default();
    port.upstream(&mut session, &target("planner-eu", "/eu", 0), &mut |o| {
        own.take(o)
    })
    .expect("its member");
    assert!(own.count("up_path") > 0, "fresh: its member is dialled");
    for path in own.texts("up_path") {
        assert!(path.starts_with("/eu/"), "fresh: {path}");
    }
    port.end(session, &mut |o| log.take(o)).expect("end");

    // A message on a held task: only the caller's record names the member; it stays there.
    let mut log = Log::default();
    let mut session = port
        .request(
            &request(ROOT_REST, "POST", "/a2a/message:send"),
            CONTINUE,
            &mut |o| log.take(o),
        )
        .expect("request");
    assert_eq!(
        log.texts("lookup"),
        [format!("{} task/t1", plane::LK_CALLER)],
        "held: the caller's own record"
    );
    piece!(
        port,
        session,
        plane::FROM_CORE,
        0,
        plane::P_LOOKUP,
        held("t1", "planner-eu\nworking\nfar-1").as_bytes(),
        log
    );
    assert_eq!(
        log.texts("trust"),
        [format!("1 {} planner-eu", plane::TRUST_SERVES)]
    );
    piece!(
        port,
        session,
        plane::FROM_CORE,
        0,
        plane::P_TRUST,
        trusted(1, plane::DISTRUST_NONE).as_bytes(),
        log
    );
    assert_eq!(log.texts("want"), [pinned], "held: pinned");
    let mut other = Log::default();
    port.upstream(&mut session, &target("planner-us", "/us", 0), &mut |o| {
        other.take(o)
    })
    .expect("the healthier member");
    assert_eq!(other.texts("attempt"), [declined], "held");
    for kind in ["up_new", "up_method", "up_path", "up_body"] {
        assert_eq!(other.count(kind), 0, "held: the other member got {kind}");
    }
    let mut own = Log::default();
    port.upstream(&mut session, &target("planner-eu", "/eu", 0), &mut |o| {
        own.take(o)
    })
    .expect("its member");
    assert!(own.count("up_path") > 0, "held: its member is dialled");
    for path in own.texts("up_path") {
        assert!(path.starts_with("/eu/"), "held: {path}");
    }
    port.end(session, &mut |o| log.take(o)).expect("end");
}

/// C31, the plane's half: the plane never follows a redirect itself. A 3xx core hands it on the card fetch (one core
/// did not follow: a fourth, a cross-origin one, or one to an address the guard refused) is a failed look: the call is
/// refused, nothing is sighted, the target is never dialled and no second exchange is opened. A sighting probe given
/// the same sights nothing.
#[test]
fn c31_the_plane_never_follows_a_card_redirect_itself() {
    const PRIVATE: &[u8] = b"https://10.0.0.5/.well-known/agent-card.json";
    for status in [301u32, 302, 303, 307, 308] {
        let host = harness();
        let port =
            state_records::with_records(host.open_plane("promised-c31", CANONICAL).expect("open"));
        let redirect = head(status, &[("location", PRIVATE)]);

        // The call's look at the card.
        let mut log = Log::default();
        let mut session = port
            .request(
                &request(ROOT_REST, "POST", "/a2a/message:send"),
                MESSAGE,
                &mut |o| log.take(o),
            )
            .expect("request");
        piece!(
            port,
            session,
            plane::FROM_CORE,
            0,
            plane::P_ENTITLE,
            granted().as_bytes(),
            log
        );
        piece!(
            port,
            session,
            plane::FROM_CORE,
            0,
            plane::P_TRUST,
            trusted(1, plane::DISTRUST_NONE).as_bytes(),
            log
        );
        assert_eq!(log.count("forward"), 1, "{status}");
        let mut hop = Log::default();
        port.upstream(&mut session, &target("vendor", "/a2a", 0), &mut |o| {
            hop.take(o)
        })
        .expect("the card fetch");
        assert_eq!(
            hop.texts("up_path"),
            ["/a2a/.well-known/agent-card.json"],
            "{status}: one hop, the card"
        );
        let mut after = Log::default();
        answer!(port, session, 0, redirect, &[], after);
        port.end(session, &mut |o| after.take(o)).expect("end");
        assert_eq!(after.statuses(), [403], "{status}: the call is refused");
        assert!(
            contains(
                &after.body(),
                format!("answered its card with {status}").as_bytes()
            ),
            "{status}: {}",
            String::from_utf8_lossy(&after.body())
        );
        for kind in [
            "up_new",
            "up_method",
            "up_path",
            "up_body",
            "sight",
            "trust_verify",
            "store",
        ] {
            assert_eq!(after.count(kind), 0, "{status}: the plane stated {kind}");
        }
        assert!(!after.holds(b"10.0.0.5"), "{status}: the target leaked");
        assert_eq!(
            after.texts("audit"),
            [format!("{} agent.call vendor", plane::AUDIT_REJECTED)],
            "{status}"
        );

        // Core's sighting probe.
        let mut probe = Log::default();
        let mut session = port
            .probe(&target("vendor", "/a2a", plane::TGT_SIGHT), &mut |o| {
                probe.take(o)
            })
            .expect("the sighting probe");
        assert_eq!(
            probe.texts("up_path"),
            ["/a2a/.well-known/agent-card.json"],
            "{status}: probe"
        );
        let mut after = Log::default();
        answer!(port, session, 0, redirect, &[], after);
        port.end(session, &mut |o| after.take(o)).expect("end");
        for kind in [
            "respond",
            "sight",
            "up_new",
            "up_method",
            "up_path",
            "trust",
            "trust_verify",
        ] {
            assert_eq!(after.count(kind), 0, "{status}: probe stated {kind}");
        }
    }
}
