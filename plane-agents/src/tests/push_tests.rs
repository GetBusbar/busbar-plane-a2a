// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the plane never relays (#19, #20): a push callback a client sets (IF 8.6 `dest.judge` row, 12.9,
//! C-A2A-PUSH-URL plugin arm) and a fronted agent's own card (IF 12.14 round 21, 12.10 round 14). A callback is
//! read by the plane, judged by core (JUDGE OPEN_WEB, RESOLVE | REFUSE_PRIVATE) and refused in the verdict's own
//! words; no request carrying one is FORWARDed, so the caller's URL and credential never reach the agent.

use crate::sunk::Sunk as Reply;
use busbar_plugin_sdk::host::CryptoErr;
use busbar_plugin_sdk::need::egress;
use busbar_plugin_sdk::plane::{
    self, tag, EntitleAns, JudgeAns, JudgeRec, LookupHit, PushRec, TrustAns,
};
use busbar_plugin_sdk::records::{tag as generic, Records, Writer};

use super::{answered_here, Call, Stage};
use crate::proto::{parse_rest, Binding, Op, Parsed, RpcFail};
use crate::push::{self, Callback};
use crate::A2a;

#[test]
fn named_config_checks_both_the_parent_and_the_child() {
    for (v1, params, ok) in [
        (true, r#"{"taskId":"a","id":"c"}"#, true),
        (
            true,
            r#"{"taskId":"a","name":"tasks/b/pushNotificationConfigs/c"}"#,
            false,
        ),
        (true, r#"{"taskId":"a","id":null}"#, false),
        (true, r#"{"taskId":"a"}"#, false),
        (false, r#"{"id":"a"}"#, true),
        (
            false,
            r#"{"id":"a","name":"tasks/a/pushNotificationConfigs/"}"#,
            false,
        ),
        (
            false,
            r#"{"id":"a","pushNotificationConfigId":null}"#,
            false,
        ),
    ] {
        let root =
            crate::json::parse(format!(r#"{{"params":{params}}}"#).as_bytes()).expect("request");
        let selected = push::named_config(
            Op::PushGet,
            v1,
            Binding::JsonRpc,
            Some(&root),
            "",
            Some("a"),
        );
        assert_eq!(selected.transpose().is_ok(), ok, "{params}");
    }
}

/// One JSON-RPC request body, read and understood as `request` does.
fn parse_rpc(body: &[u8]) -> Result<Parsed, RpcFail> {
    let root = crate::json::parse(body).map_err(|e| RpcFail::unread(&e))?;
    crate::proto::parse_rpc(&root)
}

/// The push callback `body` sets, read as `request` reads it.
fn callback(op: Op, binding: Binding, body: &[u8]) -> Option<Result<String, RpcFail>> {
    let read = crate::json::parse(body);
    push::callback(op, binding, || &read)
}

const CANONICAL: &[u8] =
    br#"{"format": 2, "public_url": null, "agents": {"vendor": {"pin": "cert_spki"}}}"#;
const PUBLISHED: &[u8] = br#"{"format": 2, "public_url": "https://gw.example.com", "agents": {"vendor": {"pin": "cert_spki"}}}"#;
const CALLBACK: &str = "https://hooks.example.com/a2a/cb";
/// The retired host-signing intent's number (INTERFACE-MOVE row 8: SIGN left the plane ABI; the tag is on the
/// retired list and never reused). The plane must state no record of it.
const SIGN_RETIRED: u16 = 0x011F;

fn a2a() -> A2a {
    configured(CANONICAL)
}

fn configured(bag: &[u8]) -> A2a {
    let s = crate::migrate::settle(bag).expect("the canonical bag settles");
    A2a {
        agents: crate::registrations(&s.agents).expect("the registrations are read"),
        card: crate::Published::at(s.public_url.as_deref(), reference_sha256)
            .expect("published card"),
        resource_metadata: None,
        converted: None,
        push_ca: None,
        push_lookups: Default::default(),
        push_budgets: Default::default(),
        push_installs: Default::default(),
    }
}

fn rpc(method: &str, params: &str) -> Vec<u8> {
    format!(r#"{{"jsonrpc":"2.0","id":7,"method":"{method}","params":{params}}}"#).into_bytes()
}

fn tags(out: &Reply) -> Vec<u16> {
    Records::new(out.as_bytes())
        .flatten()
        .map(|r| r.tag)
        .collect()
}

fn response_json(out: &Reply) -> serde_json::Value {
    let body = Records::new(out.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::BODY)
        .expect("the client got a body");
    // An A2A 0.3 JSON-RPC stream verb's error is the stream's one event (`data: <error>`).
    let json = body
        .body
        .strip_prefix(b"data: ")
        .map_or(body.body, |event| event.trim_ascii_end());
    serde_json::from_slice(json).expect("the body is JSON")
}

/// The error the client was answered with (HTTP+JSON shape).
fn client_error(out: &Reply) -> serde_json::Value {
    response_json(out)["error"].clone()
}

fn granted() -> Reply {
    let mut r = Reply::new();
    r.put_pod(
        tag::ENTITLE_ANS,
        &EntitleAns {
            check: 1,
            granted: 1,
        },
    )
    .expect("fits");
    r
}

fn hit(task: &str, agent: &str) -> Reply {
    let key = format!("task/{task}");
    let mut tail = key.clone().into_bytes();
    tail.extend_from_slice(agent.as_bytes());
    let mut r = Reply::new();
    r.put_pod_tail(
        tag::LOOKUP_HIT,
        &LookupHit {
            lookup: 0,
            key_len: u32::try_from(key.len()).expect("short"),
        },
        &tail,
    )
    .expect("fits");
    r
}

fn judged(verdict: u32) -> Reply {
    let mut r = Reply::new();
    r.put_pod(tag::JUDGE_ANS, &JudgeAns { check: 1, verdict })
        .expect("fits");
    r
}

fn with_callback(op: Op, stage: Stage) -> Call {
    Call {
        binding: Binding::Rest,
        op,
        task: op.needs_task().then(|| "t1".to_owned()),
        agent: Some("vendor".to_owned()),
        stage,
        callback: Some(Callback::read(CALLBACK).expect("a well-formed callback")),
        ..Call::default()
    }
}

// ------------------------------------------------------------------------------------------------
// #20: a card is never relayed.
// ------------------------------------------------------------------------------------------------

/// Where core bound no `public_url`, both card routes are refused 404 by the plane itself: it never FORWARDs, so the
/// agent's own card, its URLs and security schemes, never reaches a client (with one, the card is served rewritten:
/// `fronted_tests`).
#[test]
fn a_card_fetch_is_refused_and_never_relayed() {
    let f = answered_here(Op::Card, false).expect("a card fetch is answered here");
    assert_eq!(f.http, 404);
    assert!(!f.message.contains("vendor"));
}

/// The 1.0 card disables this capability, while 0.3 retains its existing refusal.
#[test]
fn the_extended_card_is_refused_in_every_spelling() {
    for (op, v1) in [
        (
            parse_rpc(&rpc("GetExtendedAgentCard", "{}"))
                .expect("v1")
                .op,
            true,
        ),
        (
            parse_rpc(&rpc("agent/getAuthenticatedExtendedCard", "{}"))
                .expect("v0.3")
                .op,
            false,
        ),
        (
            parse_rest("GET", "/extendedAgentCard").expect("rest").op,
            true,
        ),
        (parse_rest("GET", "/v1/card").expect("rest").op, false),
    ] {
        let f = answered_here(op, v1).expect("the extended card is answered here");
        let expected = if v1 {
            (-32004, "UNSUPPORTED_OPERATION")
        } else {
            (-32007, "EXTENDED_AGENT_CARD_NOT_CONFIGURED")
        };
        assert_eq!((f.code, f.reason), expected);
        assert_eq!(f.http, 400);
    }
}

// ------------------------------------------------------------------------------------------------
// #19: a push callback is judged and never relayed.
// ------------------------------------------------------------------------------------------------

/// Push configs are answered by busbar and never relayed: get, list and delete find the caller's own task record
/// first, then answer from busbar's registration for it (none here: a get and a delete are refused in A2A's
/// shape, a list is empty), with no FORWARD, no JUDGE and nothing stored; a set goes through the judge; no verb
/// is refused before its lookup.
#[test]
fn push_config_reads_answer_from_busbar_and_never_relay() {
    for op in [
        Op::Send,
        Op::Stream,
        Op::GetTask,
        Op::ListTasks,
        Op::CancelTask,
        Op::Subscribe,
        Op::PushSet,
        Op::PushGet,
        Op::PushList,
        Op::PushDelete,
    ] {
        assert!(answered_here(op, false).is_none(), "{op:?}");
    }
    let a2a = a2a();
    for (op, status) in [
        (Op::PushGet, 400),
        (Op::PushList, 200),
        (Op::PushDelete, 400),
    ] {
        let mut s = Call {
            callback: None,
            ..with_callback(op, Stage::Looking)
        };
        let mut out = Reply::new();
        a2a.core_answer(
            &mut s,
            plane::P_LOOKUP,
            hit("t1", "vendor\nworking\nfar-1").as_bytes(),
            &mut out,
            &super::unhashed,
            super::unexpected_push_nonce,
        )
        .expect("answered");
        let t = tags(&out);
        for never in [tag::FORWARD, tag::JUDGE, tag::STORE, tag::TRUST] {
            assert!(!t.contains(&never), "{op:?}: {t:?}");
        }
        let respond = Records::new(out.as_bytes())
            .flatten()
            .find(|r| r.tag == tag::RESPOND)
            .and_then(|r| r.pod::<plane::Respond>().ok())
            .expect("answered by busbar");
        assert_eq!(respond.status, status, "{op:?}");
        assert_eq!(s.stage, Stage::Answered, "{op:?}");
    }
}

/// Every spelling of a client-set callback is found: the set verb (v0.3 nested, v1.0 flat or `config`, both
/// bindings) and an inline `configuration.pushNotificationConfig` on a message, a duplicate member included.
#[test]
fn every_spelling_of_a_client_set_callback_is_found() {
    let cred = r#""authentication":{"schemes":["Bearer"],"credentials":"caller-secret"}"#;
    let message = r#""message":{"messageId":"m1","role":"user","parts":[]}"#;
    let rpc_cases = [
        (
            Op::PushSet,
            format!(r#"{{"taskId":"t1","pushNotificationConfig":{{"url":"{CALLBACK}",{cred}}}}}"#),
        ),
        (
            Op::PushSet,
            format!(r#"{{"taskId":"t1","url":"{CALLBACK}",{cred}}}"#),
        ),
        (
            Op::PushSet,
            format!(r#"{{"taskId":"t1","config":{{"url":"{CALLBACK}"}}}}"#),
        ),
        (
            Op::Send,
            format!(
                r#"{{{message},"configuration":{{"pushNotificationConfig":{{"url":"{CALLBACK}",{cred}}}}}}}"#
            ),
        ),
        (
            Op::Stream,
            format!(
                r#"{{{message},"configuration":{{"pushNotificationConfig":{{"url":"{CALLBACK}"}}}}}}"#
            ),
        ),
    ];
    for (op, params) in &rpc_cases {
        let body = rpc("method", params);
        let found = callback(*op, Binding::JsonRpc, &body);
        assert_eq!(
            found.and_then(Result::ok).as_deref(),
            Some(CALLBACK),
            "{op:?} {params}"
        );
    }
    let rest_cases = [
        (Op::PushSet, format!(r#"{{"url":"{CALLBACK}",{cred}}}"#)),
        (
            Op::PushSet,
            format!(r#"{{"pushNotificationConfig":{{"url":"{CALLBACK}"}}}}"#),
        ),
        (
            Op::Send,
            format!(
                r#"{{{message},"configuration":{{"pushNotificationConfig":{{"url":"{CALLBACK}"}}}}}}"#
            ),
        ),
    ];
    for (op, body) in &rest_cases {
        let found = callback(*op, Binding::Rest, body.as_bytes());
        assert_eq!(
            found.and_then(Result::ok).as_deref(),
            Some(CALLBACK),
            "{op:?} {body}"
        );
    }
    // A parser that keeps the last duplicate member must not see a callback this one missed.
    let dup = format!(
        r#"{{{message},"configuration":{{}},"configuration":{{"pushNotificationConfig":{{"url":"{CALLBACK}"}}}}}}"#
    );
    assert!(callback(Op::Send, Binding::Rest, dup.as_bytes()).is_some());
}

/// No config, a null one, or a verb that cannot carry one: nothing to judge, the request goes on.
#[test]
fn a_request_without_a_callback_is_left_alone() {
    let plain = br#"{"message":{"messageId":"m1","role":"user","parts":[]}}"#;
    assert!(callback(Op::Send, Binding::Rest, plain).is_none());
    let null = br#"{"message":{"messageId":"m1","parts":[]},"configuration":{"pushNotificationConfig":null,"blocking":true}}"#;
    assert!(callback(Op::Send, Binding::Rest, null).is_none());
    assert!(callback(
        Op::GetTask,
        Binding::JsonRpc,
        &rpc("GetTask", r#"{"id":"t1"}"#)
    )
    .is_none());
}

/// A config that names no usable url, or a body the plane cannot read, is refused (never relayed for the agent
/// to read differently).
#[test]
fn a_config_without_a_url_or_an_unreadable_body_is_refused() {
    let no_url = callback(
        Op::PushSet,
        Binding::JsonRpc,
        &rpc(
            "tasks/pushNotificationConfig/set",
            r#"{"taskId":"t1","pushNotificationConfig":{}}"#,
        ),
    );
    assert_eq!(no_url.and_then(Result::err).map(|f| f.code), Some(-32602));
    let not_object = br#"{"message":{"messageId":"m1","parts":[]},"configuration":{"pushNotificationConfig":"https://x.example"}}"#;
    assert!(matches!(
        callback(Op::Send, Binding::Rest, not_object),
        Some(Err(_))
    ));
    let garbage = callback(Op::Send, Binding::Rest, b"{\"message\": ");
    assert_eq!(garbage.and_then(Result::err).map(|f| f.code), Some(-32700));
}

/// The plane's own scheme/userinfo read before core judges (IF 8.6): a userinfo, no scheme, no host, a
/// backslash or an over-long URL is refused here, and a refusal never repeats a userinfo.
#[test]
fn a_callback_is_read_before_core_judges_it() {
    assert!(Callback::read(CALLBACK).is_ok());
    let userinfo =
        Callback::read("https://user:hunter2@hooks.example.com/cb").expect_err("userinfo");
    assert!(userinfo.contains("malformed"), "{userinfo}");
    assert!(!userinfo.contains("hunter2"), "{userinfo}");
    for bad in [
        "hooks.example.com/cb",
        "://hooks.example.com/cb",
        "https://evil.example\\@10.0.0.1/cb",
    ] {
        assert!(Callback::read(bad).is_err(), "{bad}");
    }
    let no_host = Callback::read("https:///cb").expect_err("no host");
    assert!(no_host.contains("no host"), "{no_host}");
    let prefix = "https://hooks.example.com/";
    let at_limit = format!("{prefix}{}", "x".repeat(2048 - prefix.len()));
    assert!(Callback::read(&at_limit).is_ok());
    for suffix in ["x".to_owned(), "x".repeat(3000)] {
        let long = format!("{at_limit}{suffix}");
        assert_eq!(
            Callback::read(&long).expect_err("URL over the limit"),
            "push callback URL is malformed: exceeds 2048 bytes"
        );
    }
}

/// Each verdict core answers is refused in its own words (today's texts); DEST_ALLOWED is not a refusal.
#[test]
fn each_verdict_is_refused_in_its_own_words() {
    let cb = |url: &str| Callback::read(url).expect("well formed");
    let text = |url: &str, verdict: u32| cb(url).refusal(verdict).expect("refused");
    assert!(cb(CALLBACK).refusal(plane::DEST_ALLOWED).is_none());
    let plain = text("http://hooks.example.com/cb", plane::DEST_PLAINTEXT);
    assert!(
        plain.contains("scheme `http`") && plain.contains("must be https"),
        "{plain}"
    );
    assert!(text("ftp://hooks.example.com/cb", plane::DEST_SCHEME).contains("scheme `ftp`"));
    for verdict in [plane::DEST_INTERNAL, plane::DEST_METADATA] {
        let t = text("https://10.0.0.5:8080/cb", verdict);
        assert!(t.contains("INTERNAL address 10.0.0.5"), "{t}");
    }
    let obf = text("https://0x7f000001/cb", plane::DEST_OBFUSCATED);
    assert!(
        obf.contains("alternate IPv4 encoding") && obf.contains("0x7f000001"),
        "{obf}"
    );
    for verdict in [plane::DEST_UNRESOLVABLE, plane::DEST_NO_ADDRESSES] {
        let t = text("https://nowhere.invalid/cb", verdict);
        assert!(t.contains("resolved to no addresses"), "{t}");
    }
    assert!(text(CALLBACK, plane::DEST_NO_HOST).contains("malformed"));
    assert!(text(CALLBACK, 99).contains("unrecognized verdict"));
}

/// After the grant, a message carrying a callback states one JUDGE (OPEN_WEB, RESOLVE | REFUSE_PRIVATE, the URL)
/// instead of FORWARD; a refused verdict answers the client in its words, an allowed one with -32003; neither
/// FORWARDs nor STOREs.
#[test]
fn a_granted_message_with_a_callback_is_judged_and_never_forwarded() {
    let a2a = a2a();
    let mut s = with_callback(Op::Send, Stage::Entitling);
    let mut out = Reply::new();
    a2a.core_answer(
        &mut s,
        plane::P_ENTITLE,
        granted().as_bytes(),
        &mut out,
        &super::unhashed,
        super::unexpected_push_nonce,
    )
    .expect("answered");
    assert!(!tags(&out).contains(&tag::FORWARD));
    let judge = Records::new(out.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::JUDGE)
        .expect("one JUDGE");
    let (rec, dest) = judge.pod_tail::<JudgeRec>().expect("a JudgeRec");
    assert_eq!(rec.class, egress::OPEN_WEB);
    assert_eq!(
        rec.flags,
        plane::JUDGE_RESOLVE | plane::JUDGE_REFUSE_PRIVATE
    );
    assert_eq!(dest, CALLBACK.as_bytes());
    assert_eq!(s.stage, Stage::Judging);

    let mut refused = Reply::new();
    let mut internal = s;
    a2a.core_answer(
        &mut internal,
        plane::P_JUDGED,
        judged(plane::DEST_INTERNAL).as_bytes(),
        &mut refused,
        &super::unhashed,
        super::unexpected_push_nonce,
    )
    .expect("answered");
    let t = tags(&refused);
    assert!(t.contains(&tag::RESPOND) && t.contains(&tag::END), "{t:?}");
    assert!(
        !t.contains(&tag::FORWARD) && !t.contains(&tag::STORE),
        "{t:?}"
    );
    let e = client_error(&refused);
    assert_eq!(e["code"], 400);
    assert!(
        e["message"].as_str().unwrap_or("").contains("INTERNAL"),
        "{e}"
    );
    // InvalidParams is no A2A-specific error: HTTP+JSON names no ErrorInfo for it (A2A 1.0 s11.6).
    assert_eq!(e["status"], "INVALID_ARGUMENT", "{e}");
    assert!(e.get("details").is_none(), "{e}");

    let mut s = with_callback(Op::Send, Stage::Judging);
    let mut allowed = Reply::new();
    a2a.core_answer(
        &mut s,
        plane::P_JUDGED,
        judged(plane::DEST_ALLOWED).as_bytes(),
        &mut allowed,
        &super::unhashed,
        super::unexpected_push_nonce,
    )
    .expect("answered");
    let t = tags(&allowed);
    assert!(
        !t.contains(&tag::FORWARD) && !t.contains(&tag::STORE),
        "{t:?}"
    );
    assert_eq!(
        client_error(&allowed)["details"][0]["reason"],
        "PUSH_NOTIFICATION_NOT_SUPPORTED"
    );
}

/// The set verb: the caller's own task record is found first, then the callback is judged, never forwarded.
#[test]
fn a_push_config_set_on_the_callers_task_is_judged_and_never_forwarded() {
    let a2a = a2a();
    let mut s = looking_push_set(&a2a, CALLBACK);
    let mut out = Reply::new();
    a2a.core_answer(
        &mut s,
        plane::P_LOOKUP,
        hit("t1", "vendor").as_bytes(),
        &mut out,
        &super::unhashed,
        super::unexpected_push_nonce,
    )
    .expect("answered");
    let t = tags(&out);
    assert!(!t.contains(&tag::FORWARD), "{t:?}");
    assert!(t.contains(&tag::JUDGE), "{t:?}");
    assert_eq!(s.stage, Stage::Judging);
}

fn looking_push_set(a2a: &A2a, url: &str) -> Call {
    looking_push_set_for(a2a, "t1", url)
}

fn looking_push_set_for(a2a: &A2a, ours: &str, url: &str) -> Call {
    Call {
        task: Some(ours.to_owned()),
        push_lookup: a2a
            .lookup_task(Op::PushSet, ours, &mut Reply::new())
            .expect("scoped lookup"),
        callback: Some(Callback::read(url).expect("a well-formed callback")),
        ..with_callback(Op::PushSet, Stage::Looking)
    }
}

fn admit_push_set(a2a: &A2a, url: &str) -> Call {
    let mut s = looking_push_set(a2a, url);
    let out = push_lookup_answer(a2a, &mut s, "vendor\nworking\nfar-1");
    assert_eq!(s.stage, Stage::Judging);
    assert!(tags(&out).contains(&tag::JUDGE));
    s
}

fn push_lookup_answer(a2a: &A2a, s: &mut Call, record: &str) -> Reply {
    let hit = hit(s.task.as_deref().expect("task"), record);
    let mut out = Reply::new();
    a2a.core_answer(
        s,
        plane::P_LOOKUP,
        hit.as_bytes(),
        &mut out,
        &super::unhashed,
        super::unexpected_push_nonce,
    )
    .expect("lookup answered");
    out
}

fn assert_missing_push_delete(a2a: &A2a, task: &str, record: &str) {
    let mut call = Call {
        task: Some(task.to_owned()),
        ..with_callback(Op::PushDelete, Stage::Looking)
    };
    let out = push_lookup_answer(a2a, &mut call, record);
    assert_eq!(response_status(&out), 400);
    let error = client_error(&out);
    // InvalidParams is no A2A-specific error: HTTP+JSON names no ErrorInfo for it (A2A 1.0 s11.6).
    assert_eq!(error["status"], "INVALID_ARGUMENT", "{error}");
    assert!(error.get("details").is_none(), "{error}");
    assert_eq!(
        error["message"],
        format!("task {task} has no push notification config")
    );
}

/// The set is past its lookup and awaits core's verdict on its callback: its task is reserved and nothing is installed.
/// This is the one window a set has before its config is held (the token is minted on the verdict itself, with no
/// signature to wait for); a test installs with `push_minted`, as the verdict does.
fn awaiting_verdict(s: &Call) {
    assert_eq!(s.stage, Stage::Judging);
    assert!(s.push_reservation.is_some());
}

fn push_state(a2a: &A2a, mac: u8, state: &str) -> push::Inbound {
    let auth = format!("Bearer {}", push::token("far-1", &[mac; 32]));
    let body = format!(r#"{{"id":"far-1","kind":"task","status":{{"state":"{state}"}}}}"#);
    push::inbound(
        a2a.agents.values().map(|agent| &agent.pushes),
        &a2a.push_lookups,
        &a2a.push_budgets,
        Some(auth.as_bytes()),
        body.as_bytes(),
        (1, 1),
        &reference_sha256,
    )
}

fn response_status(out: &Reply) -> u32 {
    Records::new(out.as_bytes())
        .flatten()
        .find(|record| record.tag == tag::RESPOND)
        .expect("response")
        .pod::<plane::Respond>()
        .expect("response status")
        .status
}

/// The reference SHA-256 a test hashes with in place of the host's crypto.
fn reference_sha256(bytes: &[u8]) -> Result<[u8; 32], busbar_plugin_sdk::fail::Fail> {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    Ok(digest.as_ref().try_into().expect("a SHA-256 is 32 bytes"))
}

/// The agent pushes a `working` event for its task `far-1` under `token`.
fn pushed_under(a2a: &A2a, token: &str) -> push::Inbound {
    let auth = format!("Bearer {token}");
    push::inbound(
        a2a.agents.values().map(|agent| &agent.pushes),
        &a2a.push_lookups,
        &a2a.push_budgets,
        Some(auth.as_bytes()),
        br#"{"id":"far-1","kind":"task","status":{"state":"working"}}"#,
        (1, 1),
        &reference_sha256,
    )
}

/// B4-A2A-PUSH-SIGN (pm/designs/PLANE-SIGN.md): a push-config set mints its token from the host's random bytes
/// alone. Core is asked to sign nothing (a DATA unit's answer may not state SIGN), the registration is held on the
/// judge verdict without waiting for any P_SIGNED reply, the plane keeps only the SHA-256 of the secret, and the
/// callback endpoint takes the minted token and refuses any other of the same shape.
#[test]
fn a_push_set_mints_a_random_token_unsigned_and_holds_only_its_hash() {
    let a2a = configured(PUBLISHED);
    let mut s = admit_push_set(&a2a, CALLBACK);
    let secret = [0x5a; push::NONCE_LEN];
    let mut out = Reply::new();
    a2a.core_answer(
        &mut s,
        plane::P_JUDGED,
        judged(plane::DEST_ALLOWED).as_bytes(),
        &mut out,
        &reference_sha256,
        || Ok(secret),
    )
    .expect("verdict processed");

    // (a) No SIGN record: core never signs for a DATA unit.
    let emitted = tags(&out);
    assert!(
        !emitted.contains(&SIGN_RETIRED),
        "a push-config set must not ask core to sign: {emitted:?}"
    );
    // (b) Registered on the verdict itself: no P_SIGNED reply is awaited.
    assert_eq!(
        s.stage,
        Stage::Trusting,
        "the set waits on nothing but the trust book"
    );
    let book = &a2a.agents["vendor"].pushes;
    assert!(
        book.view("far-1", "t1").is_some(),
        "the config is held without a signature"
    );
    let token = s
        .mirror_of
        .as_ref()
        .map(|(_, _, token)| token.clone())
        .expect("the token busbar registers with the agent");
    assert_eq!(token, push::token("far-1", &secret));

    // (c) The held value is the secret's SHA-256, never the secret.
    let held = book.held_mac("far-1").expect("a token is held");
    assert_ne!(held, secret, "the token secret itself must not be stored");
    assert_eq!(held, reference_sha256(&secret).expect("hashed"));

    // (d) A wrong token of the right length, or the stored hash presented as a token, is refused.
    let mut wrong = secret;
    wrong[31] ^= 1;
    for presented in [push::token("far-1", &wrong), push::token("far-1", &held)] {
        assert!(
            matches!(
                pushed_under(&a2a, &presented),
                push::Inbound::Refused { status: 401, .. }
            ),
            "{presented}"
        );
    }
    assert!(matches!(
        pushed_under(&a2a, &token),
        push::Inbound::Taken(_)
    ));
}

/// Binding test 2 of the B4-A2A-PUSH-SIGN review (the property `repeated_push_sets_sign_distinct_registration_inputs`
/// held, re-expressed): a second set on the same task draws a new secret from the host's randomness, and that
/// rotation retires the first: the first token is 401 from then on, the second is taken.
#[test]
fn repeated_push_sets_mint_distinct_tokens_from_the_host_randomness() {
    let a2a = configured(PUBLISHED);
    let tokens = [0x24, 0x42].map(|byte| {
        let mut s = admit_push_set(&a2a, CALLBACK);
        let mut out = Reply::new();
        let secret = [byte; push::NONCE_LEN];
        a2a.core_answer(
            &mut s,
            plane::P_JUDGED,
            judged(plane::DEST_ALLOWED).as_bytes(),
            &mut out,
            &reference_sha256,
            || Ok(secret),
        )
        .expect("minted");
        assert_eq!(s.stage, Stage::Trusting);
        assert!(!tags(&out).contains(&SIGN_RETIRED));
        let (_, _, token) = s.mirror_of.clone().expect("the token busbar registers");
        assert_eq!(token, push::token("far-1", &secret));
        let body = String::from_utf8(s.mirror.clone().expect("the registration")).expect("JSON");
        assert!(body.contains(&format!(r#""token":"{token}""#)), "{body}");
        assert!(!body.contains("authentication"), "{body}");
        token
    });
    assert_ne!(tokens[0], tokens[1]);
    // Rotation: the second set replaced the first registration, so only the second token addresses the task.
    let book = &a2a.agents["vendor"].pushes;
    assert_eq!(book.len(), 1, "one config per task");
    assert_eq!(
        book.held_mac("far-1"),
        Some(reference_sha256(&[0x42; push::NONCE_LEN]).expect("hashed")),
        "the held hash is the second secret's"
    );
    assert!(
        matches!(
            pushed_under(&a2a, &tokens[0]),
            push::Inbound::Refused { status: 401, .. }
        ),
        "the first token is refused once the config is set again"
    );
    assert!(
        matches!(pushed_under(&a2a, &tokens[1]), push::Inbound::Taken(_)),
        "the second token is taken"
    );
}

#[test]
fn failed_push_token_mint_preserves_the_held_registration() {
    let a2a = configured(PUBLISHED);
    let mut original = admit_push_set(&a2a, CALLBACK);
    a2a.push_minted(
        &mut original,
        Some([7; 32]),
        &mut Reply::new(),
        &reference_sha256,
    )
    .expect("existing registration");
    super::finish_set(&mut original, &mut Reply::new()).expect("the original set finished");
    let book = &a2a.agents["vendor"].pushes;
    let before = book.view("far-1", "t1").expect("config held");

    let mut replacement = admit_push_set(&a2a, "https://hooks.example.com/replacement");
    let mut out = Reply::new();
    a2a.core_answer(
        &mut replacement,
        plane::P_JUDGED,
        judged(plane::DEST_ALLOWED).as_bytes(),
        &mut out,
        &super::unhashed,
        || Err(CryptoErr::Rng),
    )
    .expect("verdict processed");

    assert_eq!(response_status(&out), 503);
    assert_eq!(replacement.stage, Stage::Answered);
    assert_eq!(book.view("far-1", "t1").as_ref(), Some(&before));
    assert_eq!(book.len(), 1);
    assert!(replacement.mirror.is_none());
    assert!(replacement.push_reservation.is_none());
    let emitted = tags(&out);
    for tag in [
        SIGN_RETIRED,
        tag::STORE,
        tag::TRUST,
        tag::FORWARD,
        tag::UP_NEW,
    ] {
        assert!(!emitted.contains(&tag), "{emitted:?}");
    }
    assert!(matches!(
        push_state(&a2a, 7, "input-required"),
        push::Inbound::Taken(Some(_))
    ));
}

#[test]
fn a_push_set_reserves_its_task_through_the_mirror_end() {
    let a2a = configured(PUBLISHED);
    let mut active = admit_push_set(&a2a, CALLBACK);
    let assert_busy = || {
        for op in [Op::PushSet, Op::PushDelete] {
            let mut waiting = if op == Op::PushSet {
                looking_push_set(&a2a, CALLBACK)
            } else {
                with_callback(op, Stage::Looking)
            };
            let out = push_lookup_answer(&a2a, &mut waiting, "vendor\nworking\nfar-1");
            assert_eq!(response_status(&out), 503, "{op:?}");
            assert!(!tags(&out).contains(&tag::JUDGE), "{op:?}");
        }
    };
    assert_busy();
    a2a.push_minted(
        &mut active,
        Some([7; 32]),
        &mut Reply::new(),
        &reference_sha256,
    )
    .expect("registration held");
    let mut out = Reply::new();
    super::mirror_piece(&mut active, plane::P_HEAD, &mut out).expect("caller answered");
    assert_eq!(response_status(&out), 200);

    assert_busy();
    let book = &a2a.agents["vendor"].pushes;
    assert_eq!(book.view("far-1", "t1").expect("config held").url, CALLBACK);
    assert!(
        book.reserve("far-2", &a2a.push_lookups.begin("t2")).is_ok(),
        "another task is free"
    );

    super::mirror_piece(&mut active, plane::P_END, &mut Reply::new()).expect("mirror ended");
    assert!(active.push_reservation.is_none());
    let retry = admit_push_set(&a2a, CALLBACK);
    drop(retry);
    assert!(book
        .delete("far-1", "t1", Some("t1"))
        .expect("slot released"));
}

#[test]
fn a_colliding_task_cannot_replace_or_retire_the_existing_registration() {
    const RECORD: &str = "vendor\nworking\nfar-1";
    for reverse in [false, true] {
        let a2a = configured(PUBLISHED);
        let book = &a2a.agents["vendor"].pushes;
        let left = looking_push_set_for(&a2a, "task-left", CALLBACK);
        let right = looking_push_set_for(&a2a, "task-right", "https://hooks.example.com/right");
        let (mut first, mut second) = if reverse {
            (right, left)
        } else {
            (left, right)
        };
        let (owner, other) = (first.task.clone().unwrap(), second.task.clone().unwrap());
        let accepted = push_lookup_answer(&a2a, &mut first, RECORD);
        assert!(tags(&accepted).contains(&tag::JUDGE));
        awaiting_verdict(&first);

        let conflicts = |call: &mut Call| {
            let out = push_lookup_answer(&a2a, call, RECORD);
            assert_eq!(response_status(&out), 503);
            assert_eq!(call.stage, Stage::Answered);
            assert!(call.mirror.is_none() && call.push_reservation.is_none());
            let emitted = tags(&out);
            for intent in [
                tag::JUDGE,
                SIGN_RETIRED,
                tag::TRUST,
                tag::FORWARD,
                tag::UP_NEW,
            ] {
                assert!(!emitted.contains(&intent), "{emitted:?}");
            }
            let error = client_error(&out);
            for private in [owner.as_str(), other.as_str(), "far-1", "hooks.example.com"] {
                assert!(!error["message"].as_str().unwrap().contains(private));
            }
            error
        };
        let refusal = conflicts(&mut second);
        book.observe(&a2a.push_lookups, "far-1", &other, "completed");
        assert_missing_push_delete(&a2a, &other, RECORD);

        let mut out = Reply::new();
        a2a.push_minted(&mut first, Some([7; 32]), &mut out, &reference_sha256)
            .expect("the first task installed its registration");
        assert!(tags(&out).contains(&tag::TRUST));
        super::mirror_piece(&mut first, plane::P_HEAD, &mut Reply::new()).expect("mirror head");
        let mut retry = looking_push_set_for(&a2a, &other, CALLBACK);
        assert_eq!(conflicts(&mut retry), refusal);
        let before = book.view("far-1", &owner).expect("held config");
        assert_missing_push_delete(&a2a, &other, RECORD);
        assert_eq!(book.view("far-1", &owner).as_ref(), Some(&before));
        super::mirror_piece(&mut first, plane::P_END, &mut Reply::new()).expect("mirror end");

        let mut retry = looking_push_set_for(&a2a, &other, CALLBACK);
        assert_eq!(conflicts(&mut retry), refusal);
        assert_missing_push_delete(&a2a, &other, RECORD);
        for op in [Op::PushGet, Op::PushList] {
            let mut call = Call {
                task: Some(other.clone()),
                ..with_callback(op, Stage::Looking)
            };
            let response = push_lookup_answer(&a2a, &mut call, RECORD);
            if op == Op::PushList {
                assert_eq!(response_status(&response), 200);
                assert_eq!(response_json(&response), serde_json::json!([]));
            } else {
                assert_eq!(response_status(&response), 400);
            }
        }
        book.observe(&a2a.push_lookups, "far-1", &other, "completed");
        assert_eq!(book.view("far-1", &owner), Some(before.clone()));
        assert_eq!(book.len(), 1);
        let push::Inbound::Taken(Some(onward)) = push_state(&a2a, 7, "input-required") else {
            panic!("the first task's token should still deliver");
        };
        assert_eq!(onward.callback().url(), before.url);
    }
}

#[test]
fn cancelling_the_first_set_before_install_releases_the_slot() {
    let a2a = configured(PUBLISHED);
    let first = admit_push_set(&a2a, CALLBACK);
    awaiting_verdict(&first);
    let mut second = looking_push_set_for(&a2a, "t2", CALLBACK);
    drop(first);
    assert!(a2a.agents["vendor"].pushes.is_idle());
    let out = push_lookup_answer(&a2a, &mut second, "vendor\nworking\nfar-1");
    assert!(tags(&out).contains(&tag::JUDGE));
    assert_eq!(second.stage, Stage::Judging);
}

#[test]
fn a_colliding_task_can_register_after_the_config_is_deleted_or_the_task_ends() {
    for completed in [false, true] {
        let a2a = configured(PUBLISHED);
        let mut first = admit_push_set(&a2a, CALLBACK);
        a2a.push_minted(
            &mut first,
            Some([7; 32]),
            &mut Reply::new(),
            &reference_sha256,
        )
        .expect("first config held");
        let book = &a2a.agents["vendor"].pushes;
        if completed {
            assert!(matches!(
                push_state(&a2a, 7, "completed"),
                push::Inbound::Taken(Some(_))
            ));
            assert!(book.view("far-1", "t1").is_none());
            let mut second = looking_push_set_for(&a2a, "t2", CALLBACK);
            let out = push_lookup_answer(&a2a, &mut second, "vendor\nworking\nfar-1");
            assert_eq!(
                response_status(&out),
                503,
                "the mirror still holds the slot"
            );
        }
        super::mirror_piece(&mut first, plane::P_END, &mut Reply::new()).expect("mirror end");
        if !completed {
            assert!(book.delete("far-1", "t1", None).expect("config deleted"));
        }

        let mut second = looking_push_set_for(&a2a, "t2", CALLBACK);
        let out = push_lookup_answer(&a2a, &mut second, "vendor\nworking\nfar-1");
        assert!(tags(&out).contains(&tag::JUDGE));
        awaiting_verdict(&second);
        a2a.push_minted(
            &mut second,
            Some([9; 32]),
            &mut Reply::new(),
            &reference_sha256,
        )
        .expect("second config held");
        assert_eq!(book.view("far-1", "t2").expect("second config").id, "t2");
        assert!(matches!(
            push_state(&a2a, 7, "input-required"),
            push::Inbound::Refused { status: 401, .. }
        ));
        assert!(matches!(
            push_state(&a2a, 9, "input-required"),
            push::Inbound::Taken(Some(_))
        ));
    }
}

#[test]
fn two_agents_can_hold_registrations_for_the_same_far_id() {
    let a2a = configured(
        br#"{"format":2,"public_url":"https://gw.example.com","agents":{"vendor":{"pin":"cert_spki"},"travel":{"pin":"cert_spki"}}}"#,
    );
    let mut first = admit_push_set(&a2a, CALLBACK);
    let other_url = "https://hooks.example.com/travel";
    let mut second = looking_push_set_for(&a2a, "t2", other_url);
    second.agent = Some("travel".to_owned());
    let out = push_lookup_answer(&a2a, &mut second, "travel\nworking\nfar-1");
    assert!(tags(&out).contains(&tag::JUDGE));
    for (call, mac, expected_url) in [(&mut first, 7, CALLBACK), (&mut second, 9, other_url)] {
        awaiting_verdict(call);
        a2a.push_minted(call, Some([mac; 32]), &mut Reply::new(), &reference_sha256)
            .expect("the agent's config is held");
        let push::Inbound::Taken(Some(onward)) = push_state(&a2a, mac, "input-required") else {
            panic!("each agent's token should deliver");
        };
        assert_eq!(onward.callback().url(), expected_url);
    }
    assert_eq!(a2a.pushes_held(), 2);
}

#[test]
fn push_install_enforces_instance_capacity_across_agent_books() {
    let a2a = configured(
        br#"{"format":2,"public_url":"https://gw.example.com","agents":{"vendor":{"pin":"cert_spki"},"travel":{"pin":"cert_spki"}}}"#,
    );
    let reserved = |agent: &str, ours: &str, far: &str| {
        let lookup = a2a.push_lookups.begin(ours);
        let reservation = a2a.agents[agent]
            .pushes
            .reserve(far, &lookup)
            .expect("a live task is reserved");
        Call {
            task: Some(ours.to_owned()),
            agent: Some(agent.to_owned()),
            ids: Some(crate::task::Ids::held(ours.to_owned(), far.to_owned())),
            push_reservation: Some(reservation),
            ..with_callback(Op::PushSet, Stage::Judging)
        }
    };
    for index in 0..push::HELD_MAX - 1 {
        let mut s = reserved("vendor", &format!("ours-{index}"), &format!("far-{index}"));
        a2a.push_minted(&mut s, Some([1; 32]), &mut Reply::new(), &reference_sha256)
            .expect("fill an available slot");
    }
    assert_eq!(a2a.pushes_held(), push::HELD_MAX - 1);

    // Both sets await their verdict while the instance has one slot left.
    let mut first = reserved("vendor", "ours-vendor", "far-vendor");
    let mut second = reserved("travel", "ours-travel", "far-travel");
    awaiting_verdict(&first);
    awaiting_verdict(&second);
    a2a.push_minted(
        &mut first,
        Some([2; 32]),
        &mut Reply::new(),
        &reference_sha256,
    )
    .expect("the final slot is installed");
    assert_eq!(first.stage, Stage::Trusting);

    let mut out = Reply::new();
    a2a.push_minted(&mut second, Some([3; 32]), &mut out, &reference_sha256)
        .expect("the second set is answered");
    assert_eq!(response_status(&out), 503);
    assert!(second.mirror.is_none());
    assert!(!tags(&out).contains(&tag::TRUST));
    assert!(a2a.agents["travel"].pushes.is_idle());
    assert_eq!(a2a.pushes_held(), push::HELD_MAX);

    let mut replacement = reserved("vendor", "ours-0", "far-0");
    let replacement_url = "https://hooks.example.com/replacement";
    replacement.callback = Some(Callback::read(replacement_url).expect("callback"));
    awaiting_verdict(&replacement);
    a2a.push_minted(
        &mut replacement,
        Some([4; 32]),
        &mut Reply::new(),
        &reference_sha256,
    )
    .expect("a replacement is installed at capacity");
    assert_eq!(replacement.stage, Stage::Trusting);
    assert_eq!(
        a2a.agents["vendor"]
            .pushes
            .view("far-0", "ours-0")
            .expect("the replacement is held")
            .url,
        replacement_url
    );
    assert_eq!(a2a.pushes_held(), push::HELD_MAX);
}

#[test]
fn rotating_a_push_config_keeps_observations_and_uses_the_replacement_delivery_settings() {
    enum Observation {
        PriorPush,
        PushDuringSigning,
        RelayDuringSigning,
    }
    const LEGACY: &str = "vendor\nworking\nfar-1";
    const KNOWN: &str = "vendor\nworking\u{1f}10\u{1f}known-context\nfar-1";
    const BACKFILLED: &str = "vendor\nworking\u{1f}10\u{1f}backfilled-context\nfar-1";
    const REPLACEMENT: &str = "https://hooks.example.com/replacement";
    let config = |url: &str, id: &str, credential: &str| {
        let body = format!(
            r#"{{"url":"{url}","id":"{id}","authentication":{{"scheme":"Bearer","credentials":"{credential}"}}}}"#
        );
        push::set_fields(Binding::Rest, &crate::json::parse(body.as_bytes())).expect("config")
    };

    for (observation, initial_record, replacement_record, context) in [
        (Observation::PriorPush, KNOWN, LEGACY, "known-context"),
        (
            Observation::PushDuringSigning,
            LEGACY,
            BACKFILLED,
            "backfilled-context",
        ),
        (
            Observation::RelayDuringSigning,
            KNOWN,
            LEGACY,
            "known-context",
        ),
    ] {
        let a2a = configured(PUBLISHED);
        let mut first = looking_push_set(&a2a, CALLBACK);
        first.v1 = true;
        first.push_set = Some(config(CALLBACK, "first", "old-credential"));
        let out = push_lookup_answer(&a2a, &mut first, initial_record);
        assert!(tags(&out).contains(&tag::JUDGE));
        awaiting_verdict(&first);
        a2a.push_minted(
            &mut first,
            Some([7; 32]),
            &mut Reply::new(),
            &reference_sha256,
        )
        .expect("original config held");
        super::finish_set(&mut first, &mut Reply::new()).expect("first set finished");

        let observe_push = || {
            assert!(matches!(
                push_state(&a2a, 7, "input-required"),
                push::Inbound::Taken(Some(_))
            ));
        };
        if matches!(observation, Observation::PriorPush) {
            observe_push();
        }

        let mut replacement = looking_push_set(&a2a, REPLACEMENT);
        replacement.push_set = Some(config(REPLACEMENT, "rotated", "new-credential"));
        let out = push_lookup_answer(&a2a, &mut replacement, replacement_record);
        assert!(tags(&out).contains(&tag::JUDGE));
        awaiting_verdict(&replacement);
        let book = &a2a.agents["vendor"].pushes;
        let original = book.view("far-1", "t1").expect("original config");
        assert_missing_push_delete(&a2a, "t2", LEGACY);
        assert_eq!(book.view("far-1", "t1").as_ref(), Some(&original));
        match observation {
            Observation::PriorPush => {}
            Observation::PushDuringSigning => observe_push(),
            Observation::RelayDuringSigning => a2a.push_observe(&Call {
                op: Op::GetTask,
                agent: Some("vendor".to_owned()),
                ids: Some(crate::task::Ids::held("t1".to_owned(), "far-1".to_owned())),
                delivered_state: Some("input-required"),
                ..Call::default()
            }),
        }
        let mut stated = Reply::new();
        a2a.push_minted(
            &mut replacement,
            Some([9; 32]),
            &mut stated,
            &reference_sha256,
        )
        .expect("replacement config held");
        // The replacement's delivery settings are its held PUSH target's (INTERFACE-MOVE row 9): its URL and the
        // new credential go to core in the SET, and the delivery names the reference core answered.
        let targets = stated_targets(&stated);
        assert_eq!(targets.len(), 1, "{:?}", tags(&stated));
        assert!(targets[0]
            .1
            .contains(&(tag::PUSH_URL, REPLACEMENT.to_owned())));
        assert!(targets[0].1.contains(&(
            generic::PAIR,
            "authorization: Bearer new-credential".to_owned()
        )));
        answer_target(&a2a, &mut replacement, &stated, 0);
        super::mirror_piece(&mut replacement, plane::P_HEAD, &mut Reply::new())
            .expect("mirror head");
        let rotated = book.view("far-1", "t1").expect("replacement");
        assert_eq!(rotated.id, "rotated");
        assert_missing_push_delete(&a2a, "t2", LEGACY);
        assert_eq!(book.view("far-1", "t1").as_ref(), Some(&rotated));
        super::mirror_piece(&mut replacement, plane::P_END, &mut Reply::new()).expect("mirror end");
        assert_missing_push_delete(&a2a, "t2", LEGACY);
        assert_eq!(book.view("far-1", "t1").as_ref(), Some(&rotated));
        assert!(matches!(
            push_state(&a2a, 7, "input-required"),
            push::Inbound::Refused { status: 401, .. }
        ));
        assert!(matches!(
            push_state(&a2a, 9, "input-required"),
            push::Inbound::Taken(None)
        ));
        let push::Inbound::Taken(Some(onward)) = push_state(&a2a, 9, "working") else {
            panic!("resumed working should deliver through the replacement config");
        };
        assert_eq!(onward.callback().url(), REPLACEMENT);

        let out = held_push_of(&onward);
        let (_, nested) = Records::new(out.as_bytes())
            .flatten()
            .find(|record| record.tag == tag::PUSH)
            .expect("PUSH")
            .pod_tail::<PushRec>()
            .expect("push records");
        // The held push names the replacement's target and the task; the credential rides no push.
        assert_eq!(
            nested_records(nested)[0],
            (tag::PUSH_REF, format!("{TARGET_REF}.t1"))
        );
        assert!(!Records::new(nested)
            .flatten()
            .any(|record| record.tag == generic::PAIR));
        let body = Records::new(nested)
            .flatten()
            .find(|record| record.tag == tag::BODY)
            .expect("notification body");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(body.body).expect("notification JSON"),
            serde_json::json!({
                "id": "t1",
                "contextId": context,
                "kind": "task",
                "status": {"state": "working", "timestamp": "1970-01-01T00:00:01Z"},
            })
        );
    }
}

#[test]
fn completion_during_rotation_invalidates_the_old_token_and_refuses_the_replacement() {
    for during_lookup in [false, true] {
        let a2a = configured(PUBLISHED);
        let mut first = admit_push_set(&a2a, CALLBACK);
        a2a.push_minted(
            &mut first,
            Some([7; 32]),
            &mut Reply::new(),
            &reference_sha256,
        )
        .expect("original config held");
        super::finish_set(&mut first, &mut Reply::new()).expect("first set finished");

        let mut replacement = looking_push_set(&a2a, CALLBACK);
        if !during_lookup {
            let out = push_lookup_answer(&a2a, &mut replacement, "vendor\nworking\nfar-1");
            assert!(tags(&out).contains(&tag::JUDGE));
            awaiting_verdict(&replacement);
        }
        assert!(matches!(
            push_state(&a2a, 7, "completed"),
            push::Inbound::Taken(Some(_))
        ));
        let out = if during_lookup {
            push_lookup_answer(&a2a, &mut replacement, "vendor\nworking\nfar-1")
        } else {
            let mut out = Reply::new();
            a2a.push_minted(&mut replacement, Some([9; 32]), &mut out, &reference_sha256)
                .expect("signing answer handled");
            out
        };
        assert_eq!(response_status(&out), 400);
        assert!(replacement.mirror.is_none());
        let emitted = tags(&out);
        for intent in [tag::JUDGE, tag::TRUST, tag::FORWARD, tag::UP_NEW] {
            assert!(!emitted.contains(&intent), "{emitted:?}");
        }
        assert!(a2a.agents["vendor"].pushes.is_idle());
        for mac in [7, 9] {
            assert!(matches!(
                push_state(&a2a, mac, "working"),
                push::Inbound::Refused { status: 401, .. }
            ));
        }
    }
}

#[test]
fn terminal_state_during_scoped_lookup_retires_only_outstanding_sets_for_the_task() {
    let a2a = configured(PUBLISHED);
    let mut pending = looking_push_set(&a2a, CALLBACK);
    let mut missing = looking_push_set(&a2a, CALLBACK);
    let other = a2a.push_lookups.begin("t2");
    drop(looking_push_set(&a2a, CALLBACK));
    a2a.push_observe(&Call {
        op: Op::GetTask,
        agent: Some("vendor".to_owned()),
        ids: Some(crate::task::Ids::held("t1".to_owned(), "far-1".to_owned())),
        held_state: Some("completed"),
        ..Call::default()
    });

    let mut out = Reply::new();
    a2a.core_answer(
        &mut missing,
        plane::P_LOOKUP,
        &[],
        &mut out,
        &super::unhashed,
        super::unexpected_push_nonce,
    )
    .expect("scope miss");
    assert_eq!(response_status(&out), 404);

    let mut out = Reply::new();
    a2a.core_answer(
        &mut pending,
        plane::P_LOOKUP,
        hit("t1", "vendor\nworking\nfar-1").as_bytes(),
        &mut out,
        &super::unhashed,
        super::unexpected_push_nonce,
    )
    .expect("scoped record returned");
    assert_eq!(response_status(&out), 400);
    assert!(!tags(&out).contains(&tag::JUDGE));
    assert!(!a2a.push_lookups.watching("t1"));
    let book = &a2a.agents["vendor"].pushes;
    assert!(book.is_idle());
    assert!(book.reserve("far-2", &other).is_ok());
}

#[test]
fn a_terminal_observation_retires_a_pending_first_registration() {
    let a2a = configured(PUBLISHED);
    let mut pending = admit_push_set(&a2a, CALLBACK);
    let book = &a2a.agents["vendor"].pushes;
    awaiting_verdict(&pending);
    assert!(book.view("far-1", "t1").is_none());

    a2a.push_observe(&Call {
        op: Op::GetTask,
        agent: Some("vendor".to_owned()),
        ids: Some(crate::task::Ids::held("t1".to_owned(), "far-1".to_owned())),
        delivered_state: Some("completed"),
        ..Call::default()
    });

    let mut out = Reply::new();
    a2a.push_minted(&mut pending, Some([7; 32]), &mut out, &reference_sha256)
        .expect("ended task refused");
    assert_eq!(response_status(&out), 400);
    assert!(book.is_idle());
    assert!(pending.mirror.is_none());
    assert!(!tags(&out).contains(&tag::TRUST));
}

/// The control: the same granted message without a callback is FORWARDed once the trust book serves the agent's
/// card (the harness sees a forward); the grant alone asks the book and forwards nothing.
#[test]
fn a_granted_message_without_a_callback_is_forwarded() {
    let a2a = a2a();
    let mut s = Call {
        callback: None,
        ..with_callback(Op::Send, Stage::Entitling)
    };
    let mut out = Reply::new();
    a2a.core_answer(
        &mut s,
        plane::P_ENTITLE,
        granted().as_bytes(),
        &mut out,
        &super::unhashed,
        super::unexpected_push_nonce,
    )
    .expect("answered");
    let t = tags(&out);
    assert!(
        t.contains(&tag::TRUST) && !t.contains(&tag::FORWARD),
        "{t:?}"
    );
    assert!(!t.contains(&tag::JUDGE), "{t:?}");
    let mut served = Reply::new();
    served
        .put_pod_tail(
            tag::TRUST_ANS,
            &TrustAns {
                check: super::CHECK_GATE,
                verdict: plane::DISTRUST_NONE,
            },
            &[],
        )
        .expect("fits");
    let mut out = Reply::new();
    a2a.core_answer(
        &mut s,
        plane::P_TRUST,
        served.as_bytes(),
        &mut out,
        &super::unhashed,
        super::unexpected_push_nonce,
    )
    .expect("answered");
    let t = tags(&out);
    assert!(t.contains(&tag::FORWARD), "{t:?}");
    assert!(!t.contains(&tag::JUDGE), "{t:?}");
}

/// A card that says `pushNotifications: false` (an `http` `public_url`) makes every push-config verb answer
/// PushNotificationNotSupported (-32003, A2A 3.3.4), not TaskNotFound; an `https` card serves them.
#[test]
fn every_push_config_verb_is_not_supported_when_the_card_says_false() {
    let bag = br#"{"format": 2, "public_url": "http://gw.example.com", "agents": {"vendor": {"pin": "cert_spki"}}}"#;
    let http = configured(bag);
    for op in [Op::PushSet, Op::PushGet, Op::PushList, Op::PushDelete] {
        let fail = http
            .push_unsupported(op)
            .unwrap_or_else(|| panic!("{op:?} is refused"));
        assert_eq!(fail.code, -32003, "{op:?}");
        assert_eq!(fail.reason, "PUSH_NOTIFICATION_NOT_SUPPORTED", "{op:?}");
    }
    assert!(http.push_unsupported(Op::GetTask).is_none());
    assert!(a2a().push_unsupported(Op::PushGet).is_none());
}

/// The same card makes a message carrying an inline push config answer PushNotificationNotSupported (-32003) on
/// every spelling and binding (a2a TCK CORE-CAP-001, JSONRPC-SSE-002), never the callback's scheme refusal
/// (InvalidParams): the gateway serves no push notification at all.
#[test]
fn an_inline_push_config_is_not_supported_when_the_card_says_false() {
    use super::parse_once_tests::{req, Seeded};
    use crate::route;
    // Every case is read through the plane's request seam ([`super::Head`]).
    assert_eq!(
        super::Head::method(&req(route::AGENT_RPC, "/a2a/agents/vendor")),
        "POST"
    );
    let bag = br#"{"format": 2, "public_url": "http://gw.example.com", "agents": {"vendor": {"pin": "cert_spki"}}}"#;
    let http = configured(bag);
    let message =
        r#""message":{"messageId":"m1","role":"user","parts":[{"kind":"text","text":"hi"}]}"#;
    let v1_message = r#""message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hi"}]}"#;
    let config =
        r#""configuration":{"pushNotificationConfig":{"url":"http://client.example/hook"}}"#;
    let rpc_path = "/a2a/agents/vendor";
    let cases: Vec<(u32, &str, Vec<u8>)> = vec![
        (
            route::AGENT_RPC,
            rpc_path,
            rpc("message/send", &format!("{{{message},{config}}}")),
        ),
        (
            route::AGENT_RPC,
            rpc_path,
            rpc("message/stream", &format!("{{{message},{config}}}")),
        ),
        (
            route::AGENT_RPC,
            rpc_path,
            rpc("SendMessage", &format!("{{{v1_message},{config}}}")),
        ),
        (
            route::AGENT_RPC,
            rpc_path,
            rpc(
                "SendStreamingMessage",
                &format!("{{{v1_message},{config}}}"),
            ),
        ),
    ];
    for (route, path, body) in cases {
        let mut out = Reply::new();
        let call = http
            .read_call(&Seeded, &req(route, path), &body, &mut out)
            .expect("read");
        let shown = String::from_utf8_lossy(&body);
        assert!(call.responded, "{shown}");
        assert!(!tags(&out).contains(&tag::FORWARD), "{shown}");
        assert!(!tags(&out).contains(&tag::JUDGE), "{shown}");
        assert_eq!(client_error(&out)["code"], -32003, "{shown}");
    }
    let rest = format!("{{{v1_message},{config}}}");
    let mut out = Reply::new();
    let call = http
        .read_call(
            &Seeded,
            &req(route::AGENT_REST, "/a2a/agents/vendor/message:send"),
            rest.as_bytes(),
            &mut out,
        )
        .expect("read");
    assert!(call.responded);
    let e = client_error(&out);
    assert!(
        e["details"]
            .to_string()
            .contains("PUSH_NOTIFICATION_NOT_SUPPORTED"),
        "{e}"
    );
}

/// The agent pushes `body` for its task under `token` (in `X-A2A-Notification-Token`) at monotonic `now_ns`.
fn pushed_at(a2a: &A2a, token: &str, body: &[u8], now_ns: u64) -> push::Inbound {
    push::inbound(
        a2a.agents.values().map(|agent| &agent.pushes),
        &a2a.push_lookups,
        &a2a.push_budgets,
        Some(token.as_bytes()),
        body,
        (now_ns, 1),
        &reference_sha256,
    )
}

/// A set on busbar's task `ours` (the agent's `far`) held under `secret` at monotonic `now_ns`, finished, its held PUSH
/// target answered by core.
fn held_set(a2a: &A2a, ours: &str, far: &str, secret: u8, now_ns: u64) {
    let mut s = looking_push_set_for(a2a, ours, CALLBACK);
    let out = push_lookup_answer(a2a, &mut s, &format!("vendor\nworking\n{far}"));
    assert!(tags(&out).contains(&tag::JUDGE));
    awaiting_verdict(&s);
    s.now_ns = now_ns;
    let mut stated = Reply::new();
    a2a.push_minted(
        &mut s,
        Some([secret; push::NONCE_LEN]),
        &mut stated,
        &reference_sha256,
    )
    .expect("config held");
    answer_target(a2a, &mut s, &stated, 0);
    super::finish_set(&mut s, &mut Reply::new()).expect("set finished");
}

/// Busbar's task id an onward delivery names: the `id` of the notification it queues.
fn onward_task(onward: &push::Onward) -> String {
    let mut out = Reply::new();
    onward.put(&mut out).expect("onward notification");
    let (_, nested) = Records::new(out.as_bytes())
        .flatten()
        .find(|record| record.tag == tag::PUSH)
        .expect("PUSH")
        .pod_tail::<PushRec>()
        .expect("push records");
    let body = Records::new(nested)
        .flatten()
        .find(|record| record.tag == tag::BODY)
        .expect("notification body");
    let note: serde_json::Value = serde_json::from_slice(body.body).expect("notification JSON");
    note["id"].as_str().expect("an id").to_owned()
}

/// Binding test 3 of the B4-A2A-PUSH-SIGN review: a registration whose task never reaches a terminal state still
/// expires. docs/a2a.md states the bound: 24 hours after its set, on the instance's monotonic clock, the held hash
/// is forgotten and the token is 401, whether the agent pushed in the meantime or never did; an expired registration
/// no longer holds a slot.
#[test]
fn a_registration_whose_task_never_ends_expires_a_day_after_its_set() {
    const DAY_NS: u64 = 86_400 * 1_000_000_000;
    const SET_AT: u64 = 5_000_000_000;
    let working = br#"{"id":"far-1","kind":"task","status":{"state":"working"}}"#;
    let token = push::token("far-1", &[7; push::NONCE_LEN]);

    // Pushed to until the bound, refused at it: the task is still `working`, never terminal.
    let a2a = configured(PUBLISHED);
    held_set(&a2a, "t1", "far-1", 7, SET_AT);
    let book = &a2a.agents["vendor"].pushes;
    assert!(matches!(
        pushed_at(&a2a, &token, working, SET_AT + DAY_NS - 1),
        push::Inbound::Taken(None)
    ));
    assert!(
        matches!(
            pushed_at(&a2a, &token, working, SET_AT + DAY_NS),
            push::Inbound::Refused { status: 401, .. }
        ),
        "a day after its set the token is dead"
    );
    assert!(
        book.view("far-1", "t1").is_none(),
        "the config is forgotten"
    );
    assert!(book.held_mac("far-1").is_none(), "the held hash is gone");
    assert_eq!(a2a.pushes_held(), 0);

    // Never pushed at all: the next set anywhere on the instance finds it expired and it holds no slot.
    let a2a = configured(PUBLISHED);
    held_set(&a2a, "t1", "far-1", 7, SET_AT);
    held_set(&a2a, "t2", "far-2", 9, SET_AT + DAY_NS);
    let book = &a2a.agents["vendor"].pushes;
    assert!(
        book.view("far-1", "t1").is_none(),
        "an idle registration expires unpushed"
    );
    assert!(book.held_mac("far-1").is_none());
    assert_eq!(a2a.pushes_held(), 1, "only the fresh set is held");
    assert!(matches!(
        pushed_at(&a2a, &token, working, SET_AT + DAY_NS),
        push::Inbound::Refused { status: 401, .. }
    ));
    // A set again restarts the bound with a fresh token.
    held_set(&a2a, "t1", "far-1", 8, SET_AT + DAY_NS);
    let fresh = push::token("far-1", &[8; push::NONCE_LEN]);
    assert!(matches!(
        pushed_at(&a2a, &fresh, working, SET_AT + 2 * DAY_NS - 1),
        push::Inbound::Taken(None)
    ));
}

/// Binding test 4 of the B4-A2A-PUSH-SIGN review: a valid token for task A presented with a body about task B is
/// taken (202, so the agent does not retry-loop) and moves nothing: neither A nor B changes state, and nothing is
/// delivered for either. Each task then moves under its own token, as a delivery for itself alone.
#[test]
fn a_valid_token_for_one_task_with_a_body_about_another_moves_nothing() {
    let a2a = configured(PUBLISHED);
    held_set(&a2a, "t1", "far-1", 7, 1);
    held_set(&a2a, "t2", "far-2", 9, 1);
    let first = push::token("far-1", &[7; push::NONCE_LEN]);
    let second = push::token("far-2", &[9; push::NONCE_LEN]);
    let about = |far: &str| {
        format!(r#"{{"id":"{far}","kind":"task","status":{{"state":"input-required"}}}}"#)
            .into_bytes()
    };
    for (token, other) in [(&first, "far-2"), (&second, "far-1")] {
        assert!(
            matches!(
                pushed_at(&a2a, token, &about(other), 1),
                push::Inbound::Taken(None)
            ),
            "{token} about {other}"
        );
    }
    // Neither task moved: `input-required` is still a move for each, delivered under its own id.
    for (token, far, ours) in [(&first, "far-1", "t1"), (&second, "far-2", "t2")] {
        let push::Inbound::Taken(Some(onward)) = pushed_at(&a2a, token, &about(far), 1) else {
            panic!("{far} had not moved, so its own report moves it");
        };
        assert_eq!(onward_task(&onward), ours);
    }
}

/// Binding change 4 of the B4-A2A-PUSH-SIGN review: a refused callback (401) is operator-visible, one count on the
/// plane's own counter per refusal with no label, and neither the presented token, its secret, its SHA-256 nor the
/// held hash appears in the answer (status, headers, error text, metric labels) or in any log line.
mod refused_callbacks {
    use std::sync::Mutex;

    use crate::sunk::Sunk as Reply;
    use busbar_plugin_sdk::host::{Ctx, Host, HostFns};
    use busbar_plugin_sdk::plane::tag;
    use busbar_plugin_sdk::records::{metric, tag as generic, MetricObs, Records};
    use busbar_plugin_sdk::types::Str;

    use super::{configured, held_set, reference_sha256, response_status, PUBLISHED};
    use crate::push;

    static LOGGED: Mutex<Vec<String>> = Mutex::new(Vec::new());

    extern "C" fn log(_: Ctx<'_>, _level: u32, _error: u32, text: Str<'_>) {
        if let Ok(mut lines) = LOGGED.lock() {
            lines.push(text.get().to_owned());
        }
    }
    extern "C" fn every_level(_: Ctx<'_>) -> u32 {
        7
    }
    extern "C" fn mono(_: Ctx<'_>) -> u64 {
        2
    }
    extern "C" fn now(_: Ctx<'_>) -> u64 {
        1_000_000_000
    }

    /// A host that keeps every log line the plane writes.
    static LOGGING: Host = Host::new(
        0,
        HostFns {
            now: Some(now),
            mono: Some(mono),
            random: None,
            crypto: None,
            log: Some(log),
            log_level: Some(every_level),
            grow: None,
            deployment: None,
            service: None,
        },
    );

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
    }

    /// The agent's `POST /a2a/push` presenting `value` in `X-A2A-Notification-Token`, answered into a reply.
    fn pushed(a2a: &crate::A2a, value: &str) -> Reply {
        let mut out = Reply::new();
        a2a.push_in(
            &LOGGING,
            Some(value.as_bytes()),
            0,
            br#"{"id":"far-1","kind":"task","status":{"state":"working"}}"#,
            &mut out,
            &reference_sha256,
        )
        .expect("answered");
        out
    }

    /// The counter observations an answer carries: (op, value, whether it carries no label).
    fn counted(out: &Reply) -> Vec<(u32, f64, bool)> {
        Records::new(out.as_bytes())
            .flatten()
            .filter(|record| record.tag == generic::METRIC)
            .map(|record| {
                let (obs, labels) = record.pod_tail::<MetricObs>().expect("a metric");
                (obs.op, obs.value, labels.is_empty())
            })
            .collect()
    }

    #[test]
    fn a_refused_push_is_counted_and_states_neither_the_token_nor_its_hash() {
        let a2a = configured(PUBLISHED);
        held_set(&a2a, "t1", "far-1", 7, 1);
        let held = a2a.agents["vendor"]
            .pushes
            .held_mac("far-1")
            .expect("a hash is held");
        let mut wrong = [7; push::NONCE_LEN];
        wrong[0] ^= 1;
        for presented in [
            push::token("far-1", &wrong),
            push::token("far-1", &held),
            push::token("far-9", &[7; push::NONCE_LEN]),
            "not-a-busbar-token".to_owned(),
        ] {
            let out = pushed(&a2a, &presented);
            assert_eq!(response_status(&out), 401, "{presented}");
            assert_eq!(
                counted(&out),
                [(metric::MX_ADD, 1.0, true)],
                "each 401 is counted once, with no label: {presented}"
            );
            let mut secrets = vec![presented.clone(), hex(&held)];
            let mut raw = vec![held.to_vec()];
            if let Some((_, secret)) = presented.rsplit_once('.') {
                secrets.push(secret.to_owned());
                let bytes: Vec<u8> = (0..secret.len() / 2)
                    .filter_map(|i| u8::from_str_radix(&secret[2 * i..2 * i + 2], 16).ok())
                    .collect();
                let digest = reference_sha256(&bytes).expect("hashed");
                secrets.push(hex(&digest));
                raw.push(digest.to_vec());
            }
            let logged = LOGGED.lock().map(|l| l.join("\n")).unwrap_or_default();
            for needle in secrets.iter().map(|s| s.as_bytes().to_vec()).chain(raw) {
                let shown = String::from_utf8_lossy(&needle).into_owned();
                assert!(
                    !contains(out.as_bytes(), &needle),
                    "the refusal states `{shown}`"
                );
                assert!(
                    !contains(logged.as_bytes(), &needle),
                    "a log line states `{shown}`"
                );
            }
            let records: Vec<u16> = Records::new(out.as_bytes())
                .flatten()
                .map(|record| record.tag)
                .collect();
            for intent in [tag::JUDGE, tag::PUSH] {
                assert!(!records.contains(&intent), "{records:?}");
            }
        }

        // The registered token is taken (202) and counts no refusal.
        let taken = pushed(&a2a, &push::token("far-1", &[7; push::NONCE_LEN]));
        assert_eq!(response_status(&taken), 202);
        assert!(counted(&taken).is_empty());
    }
}

// ------------------------------------------------------------------------------------------------
// INTERFACE-MOVE row 9 (DATA-PUSH-HELD-TARGET): the caller's set is stated to core as a held PUSH target; the
// agent's callback (a DATA unit, the anonymous caller) pushes by naming that target's reference only.
// ------------------------------------------------------------------------------------------------

/// The caller's credential in the set: a canary that must reach core's custody once (the SET) and no push.
const CANARY: &str = "red-canary-9c1d";
/// The reference core answers a SET with (32 lower-case hex digits).
const TARGET_REF: &str = "0123456789abcdef0123456789abcdef";
/// A refused PUSH_TARGET (any non-zero generic REFUSED code).
const TARGET_REFUSED: u32 = 1;

/// One nested record as these tests read it: a header pair as `name: value`, a body or text as text, a CA
/// handle as its number.
fn nested_records(tail: &[u8]) -> Vec<(u16, String)> {
    Records::new(tail)
        .flatten()
        .map(|rec| {
            let shown = match rec.tag {
                generic::PAIR => {
                    let (name, value) = rec.pair().expect("a header pair");
                    format!("{name}: {}", String::from_utf8_lossy(value))
                }
                tag::PUSH_TRUST => rec
                    .pod::<busbar_plugin_sdk::records::U32Rec>()
                    .map(|handle| handle.value.to_string())
                    .expect("a CA handle"),
                _ => String::from_utf8_lossy(rec.body).into_owned(),
            };
            (rec.tag, shown)
        })
        .collect()
}

/// The PUSH_TARGET records `out` states: each one's head and its nested records.
fn stated_targets(out: &Reply) -> Vec<(plane::PushTargetRec, Vec<(u16, String)>)> {
    Records::new(out.as_bytes())
        .flatten()
        .filter(|rec| rec.tag == tag::PUSH_TARGET)
        .map(|rec| {
            let (head, tail) = rec
                .pod_tail::<plane::PushTargetRec>()
                .expect("a PUSH_TARGET head");
            (head, nested_records(tail))
        })
        .collect()
}

/// One stated PUSH record: its nested records (tag, text), and the whole record's bytes.
type Stated = (Vec<(u16, String)>, Vec<u8>);

/// The PUSH records `out` states: each one's nested records, and the whole record's bytes.
fn stated_pushes(out: &Reply) -> Vec<Stated> {
    Records::new(out.as_bytes())
        .flatten()
        .filter(|rec| rec.tag == tag::PUSH)
        .map(|rec| {
            let (_, tail) = rec.pod_tail::<PushRec>().expect("a PUSH head");
            (nested_records(tail), tail.to_vec())
        })
        .collect()
}

/// Core's P_PUSH answer to the PUSH_TARGET stated under `check`: `status`, and (done) the target's reference.
fn target_answered(check: u32, status: u32, reference: &str) -> Reply {
    let mut r = Reply::new();
    r.put_pod_tail(
        tag::PUSH_TARGET,
        &plane::PushAns { check, status },
        reference.as_bytes(),
    )
    .expect("fits");
    r
}

/// A set on `t1` (the agent's `far-1`) naming the caller's credential [`CANARY`], judged allowed, its token
/// minted from `secret`: the call and what the plane stated on the verdict.
fn judged_set(a2a: &A2a, secret: u8) -> (Call, Reply) {
    let mut s = admit_push_set(a2a, CALLBACK);
    let body = format!(
        r#"{{"url":"{CALLBACK}","authentication":{{"scheme":"Bearer","credentials":"{CANARY}"}}}}"#
    );
    s.push_set = Some(
        push::set_fields(Binding::Rest, &crate::json::parse(body.as_bytes())).expect("config"),
    );
    let mut out = Reply::new();
    a2a.core_answer(
        &mut s,
        plane::P_JUDGED,
        judged(plane::DEST_ALLOWED).as_bytes(),
        &mut out,
        &reference_sha256,
        || Ok([secret; push::NONCE_LEN]),
    )
    .expect("verdict processed");
    (s, out)
}

/// Core answers the set's PUSH_TARGET (stated in `stated`) with `status` and [`TARGET_REF`]: what the plane
/// stated then.
fn answer_target(a2a: &A2a, s: &mut Call, stated: &Reply, status: u32) -> Reply {
    let targets = stated_targets(stated);
    assert_eq!(
        targets.len(),
        1,
        "one PUSH_TARGET per set: {:?}",
        tags(stated)
    );
    let reference = if status == 0 { TARGET_REF } else { "" };
    let mut out = Reply::new();
    a2a.core_answer(
        s,
        plane::P_PUSH,
        target_answered(targets[0].0.check, status, reference).as_bytes(),
        &mut out,
        &super::unhashed,
        super::unexpected_push_nonce,
    )
    .expect("target answer processed");
    out
}

/// What the plane states for one delivery the agent's push moves on.
fn held_push_of(onward: &push::Onward) -> Reply {
    let mut out = Reply::new();
    onward.put(&mut out).expect("the delivery is stated");
    out
}

/// Red (3): the caller's set is stated to core as one held PUSH target, a SET: POST to the caller's URL, the task
/// as its PUSH_REF, the headers every delivery presents (the caller's credential among them, handed to core's
/// custody here and nowhere else). Core answers one reference; the push the agent's callback then moves on names
/// that reference and the task, and nothing else.
#[test]
fn a_set_states_a_held_push_target_and_the_push_names_its_reference() {
    let a2a = configured(PUBLISHED);
    let (mut s, out) = judged_set(&a2a, 7);
    let targets = stated_targets(&out);
    assert_eq!(
        targets.len(),
        1,
        "the set states its target to core: {:?}",
        tags(&out)
    );
    let (head, recs) = &targets[0];
    assert_eq!(head.flags, 0, "a SET");
    assert_eq!(
        head.ttl_s, 86_400,
        "a target lives as long as its registration"
    );
    assert_eq!(
        recs,
        &[
            (generic::H_METHOD, "POST".to_owned()),
            (tag::PUSH_URL, CALLBACK.to_owned()),
            (tag::PUSH_REF, "t1".to_owned()),
            (generic::PAIR, "content-type: application/json".to_owned()),
            (generic::PAIR, format!("authorization: Bearer {CANARY}")),
        ]
    );
    let answered = answer_target(&a2a, &mut s, &out, 0);
    assert!(
        !tags(&answered).contains(&tag::RESPOND),
        "a held target answers nothing yet: the set still waits on the trust book"
    );
    assert_eq!(s.stage, Stage::Trusting);
    let push::Inbound::Taken(Some(onward)) = push_state(&a2a, 7, "input-required") else {
        panic!("the agent's push moves the task");
    };
    let pushes = stated_pushes(&held_push_of(&onward));
    assert_eq!(pushes.len(), 1, "one event is one push");
    let (recs, _) = &pushes[0];
    assert_eq!(
        recs.iter().map(|(tag, _)| *tag).collect::<Vec<_>>(),
        [tag::PUSH_REF, tag::BODY],
        "the held push: {recs:?}"
    );
    assert_eq!(recs[0].1, format!("{TARGET_REF}.t1"));
}

/// Red (1): a push stated for the agent's callback (a DATA unit) carries no address and no header: no PUSH_URL,
/// no H_METHOD, no PAIR. Core refuses an addressed push there (BUSBAR-7120) and drops the session.
#[test]
fn a_data_units_push_carries_no_url_and_no_header() {
    let a2a = configured(PUBLISHED);
    let (mut s, out) = judged_set(&a2a, 7);
    if !stated_targets(&out).is_empty() {
        answer_target(&a2a, &mut s, &out, 0);
    }
    let push::Inbound::Taken(Some(onward)) = push_state(&a2a, 7, "input-required") else {
        panic!("the agent's push moves the task");
    };
    for (recs, _) in stated_pushes(&held_push_of(&onward)) {
        for (tag, shown) in &recs {
            assert!(
                ![
                    tag::PUSH_URL,
                    generic::H_METHOD,
                    generic::PAIR,
                    tag::PUSH_TRUST
                ]
                .contains(tag),
                "a DATA unit's push states {tag:#x} `{shown}`"
            );
        }
    }
}

/// Red (2): the caller's Authorization never rides a push. It is handed to core once, in the SET, and appears in
/// no push record, before or after core answered the target.
#[test]
fn the_callers_authorization_appears_in_no_push_record() {
    let a2a = configured(PUBLISHED);
    let (mut s, out) = judged_set(&a2a, 7);
    let in_target = stated_targets(&out)
        .iter()
        .flat_map(|(_, recs)| recs.iter())
        .any(|(_, shown)| shown.contains(CANARY));
    assert!(
        in_target,
        "the credential goes to core's custody in the SET"
    );
    for answered in [false, true] {
        if answered {
            answer_target(&a2a, &mut s, &out, 0);
        }
        let push::Inbound::Taken(Some(onward)) = push_state(
            &a2a,
            7,
            if answered {
                "working"
            } else {
                "input-required"
            },
        ) else {
            panic!("the agent's push moves the task");
        };
        let stated = held_push_of(&onward);
        assert!(
            !stated
                .as_bytes()
                .windows(CANARY.len())
                .any(|w| w == CANARY.as_bytes()),
            "the caller's credential rides a push (target answered: {answered})"
        );
        for (recs, _) in stated_pushes(&stated) {
            assert!(
                !recs
                    .iter()
                    .any(|(_, shown)| shown.contains("authorization")),
                "{recs:?}"
            );
        }
    }
}

/// Before core answered the target there is nothing to name: the agent's push is taken and moves its task, and
/// no push is stated at all (never one with the caller's address).
#[test]
fn a_push_before_the_target_is_answered_states_nothing() {
    let a2a = configured(PUBLISHED);
    let (_s, _out) = judged_set(&a2a, 7);
    let push::Inbound::Taken(Some(onward)) = push_state(&a2a, 7, "input-required") else {
        panic!("the agent's push moves the task");
    };
    assert!(
        stated_pushes(&held_push_of(&onward)).is_empty(),
        "no target held: no push"
    );
}

/// A target core refuses refuses the set (503) and holds nothing: no registration, nothing sent to the agent.
#[test]
fn a_refused_target_refuses_the_set_and_holds_nothing() {
    let a2a = configured(PUBLISHED);
    let (mut s, out) = judged_set(&a2a, 7);
    assert_eq!(stated_targets(&out).len(), 1, "{:?}", tags(&out));
    let answered = answer_target(&a2a, &mut s, &out, TARGET_REFUSED);
    assert_eq!(response_status(&answered), 503);
    assert_eq!(s.stage, Stage::Answered);
    assert!(s.mirror.is_none() && s.push_reservation.is_none());
    assert!(a2a.agents["vendor"].pushes.view("far-1", "t1").is_none());
    assert!(matches!(
        push_state(&a2a, 7, "input-required"),
        push::Inbound::Refused { status: 401, .. }
    ));
}

/// The delete verb removes the held target where A2A deletes the config: one PUSH_TARGET PT_DELETE naming the
/// task alone, beside the caller's answer.
#[test]
fn deleting_a_config_deletes_its_held_target() {
    let a2a = configured(PUBLISHED);
    let (mut s, out) = judged_set(&a2a, 7);
    if !stated_targets(&out).is_empty() {
        answer_target(&a2a, &mut s, &out, 0);
    }
    super::finish_set(&mut s, &mut Reply::new()).expect("the set finished");
    let mut call = Call {
        task: Some("t1".to_owned()),
        ..with_callback(Op::PushDelete, Stage::Looking)
    };
    let out = push_lookup_answer(&a2a, &mut call, "vendor\nworking\nfar-1");
    assert_eq!(response_status(&out), 200);
    let targets = stated_targets(&out);
    assert_eq!(
        targets.len(),
        1,
        "the held target is deleted: {:?}",
        tags(&out)
    );
    let (head, recs) = &targets[0];
    assert_eq!(head.flags, plane::PT_DELETE);
    assert_eq!(recs, &[(tag::PUSH_REF, "t1".to_owned())]);
}

/// INTERFACE-MOVE row 9 ruling (b): the callback URL stays whole in the caller's own get/list answer, and reaches
/// no error text and no debug text beyond its origin (scheme and authority): a path or a query may carry a secret.
#[test]
fn the_callback_url_reaches_no_error_or_debug_text_beyond_its_origin() {
    const SECRET: &str = "sig=SECRET-Q-77";
    const ORIGIN: &str = "https://hooks.example.com";
    let whole = format!("{ORIGIN}/a2a/cb?{SECRET}");
    let malformed = Callback::read(&format!("{whole} x")).expect_err("a space is malformed");
    assert!(malformed.contains("malformed"), "{malformed}");
    assert!(
        malformed.contains(ORIGIN),
        "the origin is named: {malformed}"
    );
    assert!(
        !malformed.contains(SECRET),
        "the refusal repeats the query: {malformed}"
    );
    assert!(
        !malformed.contains("/a2a/cb"),
        "the refusal repeats the path: {malformed}"
    );
    let callback = Callback::read(&whole).expect("well formed");
    assert_eq!(
        callback.url(),
        whole,
        "the caller's own answer keeps it whole"
    );
    for verdict in [
        plane::DEST_NO_HOST,
        plane::DEST_SCHEME,
        plane::DEST_PLAINTEXT,
        plane::DEST_OBFUSCATED,
        plane::DEST_UNRESOLVABLE,
        plane::DEST_NO_ADDRESSES,
        plane::DEST_INTERNAL,
        plane::DEST_METADATA,
        99,
    ] {
        let text = callback.refusal(verdict).unwrap_or_default();
        assert!(!text.contains(SECRET), "verdict {verdict}: {text}");
    }
    let shown = format!("{callback:?}");
    assert!(!shown.contains(SECRET), "Debug repeats the query: {shown}");
}

/// Ruling (g): a set whose target answer (P_PUSH) never came before the trust book's word is refused (503), with
/// nothing forwarded to the agent and nothing held: it must not answer the caller success while nothing can be
/// delivered.
#[test]
fn a_set_whose_target_answer_never_came_is_refused_when_the_trust_word_arrives() {
    let a2a = configured(PUBLISHED);
    let (mut s, out) = judged_set(&a2a, 7);
    assert_eq!(stated_targets(&out).len(), 1, "{:?}", tags(&out));
    let mut served = Reply::new();
    served
        .put_pod_tail(
            tag::TRUST_ANS,
            &TrustAns {
                check: super::CHECK_GATE,
                verdict: plane::DISTRUST_NONE,
            },
            &[],
        )
        .expect("fits");
    let mut answered = Reply::new();
    a2a.core_answer(
        &mut s,
        plane::P_TRUST,
        served.as_bytes(),
        &mut answered,
        &super::unhashed,
        super::unexpected_push_nonce,
    )
    .expect("trust word processed");
    let sent = tags(&answered);
    assert!(
        sent.contains(&tag::RESPOND),
        "the set is answered, not left to the agent: {sent:?}"
    );
    assert_eq!(response_status(&answered), 503);
    assert!(!sent.contains(&tag::FORWARD), "{sent:?}");
    assert!(s.mirror.is_none() && s.push_reservation.is_none());
    assert!(a2a.agents["vendor"].pushes.view("far-1", "t1").is_none());
}

#[test]
fn disabled_push_is_refused_before_its_task_parameters_are_read() {
    use super::parse_once_tests::{req, Seeded};
    let http = configured(br#"{"format":2,"public_url":"http://gw.example.com","agents":{}}"#);
    for method in [
        "CreateTaskPushNotificationConfig",
        "GetTaskPushNotificationConfig",
        "ListTaskPushNotificationConfigs",
        "DeleteTaskPushNotificationConfig",
    ] {
        let mut out = Reply::new();
        http.read_call(
            &Seeded,
            &req(crate::route::ROOT_RPC, "/a2a"),
            &rpc(method, r#"{"task_id":"t"}"#),
            &mut out,
        )
        .expect("read");
        let body = response_json(&out);
        assert_eq!(body["error"]["code"], -32003, "{method}");
        assert_eq!(body["id"], 7);
    }
}

#[test]
fn the_root_card_etag_tracks_the_published_representation() {
    use super::parse_once_tests::{req, Seeded};
    let etag = |url: &str| {
        let bag = serde_json::json!({"format":2,"public_url":url,"agents":{}});
        let plane = configured(bag.to_string().as_bytes());
        let mut out = Reply::new();
        plane
            .read_call(
                &Seeded,
                &req(crate::route::CARD_ROOT, "/.well-known/agent-card.json"),
                b"",
                &mut out,
            )
            .expect("card");
        Records::new(out.as_bytes())
            .flatten()
            .filter(|r| r.tag == generic::PAIR)
            .filter_map(|r| r.pair().ok())
            .find(|(name, _)| *name == "etag")
            .map(|(_, value)| value.to_vec())
            .expect("card ETag")
    };
    let tag = etag("https://one.example");
    assert!(tag.starts_with(b"\"") && tag.ends_with(b"\""));
    assert_eq!(tag, etag("https://one.example"));
    assert_ne!(tag, etag("https://two.example"));
}

#[path = "push_token_lifetime_tests.rs"]
mod push_token_lifetime_tests;
