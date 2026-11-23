// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the plane never relays (#19, #20): a push callback a client sets (IF 8.6 `dest.judge` row, 12.9,
//! C-A2A-PUSH-URL plugin arm) and a fronted agent's own card (IF 12.14 round 21, 12.10 round 14). A callback is
//! read by the plane, judged by core (JUDGE OPEN_WEB, RESOLVE | REFUSE_PRIVATE) and refused in the verdict's own
//! words; no request carrying one is FORWARDed, so the caller's URL and credential never reach the agent.

use busbar_plugin_abi::host::CryptoErr;
use busbar_plugin_abi::need::egress;
use busbar_plugin_abi::plane::{
    self, tag, EntitleAns, JudgeAns, JudgeRec, LookupHit, SignRec, TrustAns,
};
use busbar_plugin_abi::records::{Records, Reply, Writer};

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

fn a2a() -> A2a {
    configured(CANONICAL)
}

fn configured(bag: &[u8]) -> A2a {
    let s = crate::migrate::settle(bag).expect("the canonical bag settles");
    A2a {
        agents: crate::registrations(&s.agents).expect("the registrations are read"),
        card: s.public_url.as_deref().and_then(|url| {
            Some(crate::Published {
                card: crate::card::own(url)?,
                callback: push::callback_at(url),
                agents_at: crate::card::agents_at(url)?,
            })
        }),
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

/// The error the client was answered with (HTTP+JSON shape).
fn client_error(out: &Reply) -> serde_json::Value {
    let body = Records::new(out.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::BODY)
        .expect("the client got a body");
    let v: serde_json::Value = serde_json::from_slice(body.body).expect("the body is JSON");
    v["error"].clone()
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
    assert_eq!(e["details"][0]["reason"], "INVALID_PARAMS");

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
    Call {
        push_lookup: a2a
            .lookup_task(Op::PushSet, "t1", &mut Reply::new())
            .expect("scoped lookup"),
        callback: Some(Callback::read(url).expect("a well-formed callback")),
        ..with_callback(Op::PushSet, Stage::Looking)
    }
}

fn admit_push_set(a2a: &A2a, url: &str) -> Call {
    let mut s = looking_push_set(a2a, url);
    let mut out = Reply::new();
    a2a.core_answer(
        &mut s,
        plane::P_LOOKUP,
        hit("t1", "vendor\nworking\nfar-1").as_bytes(),
        &mut out,
        &super::unhashed,
        super::unexpected_push_nonce,
    )
    .expect("admitted");
    assert_eq!(s.stage, Stage::Judging);
    assert!(tags(&out).contains(&tag::JUDGE));
    s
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

#[test]
fn repeated_push_sets_sign_distinct_registration_inputs() {
    let a2a = configured(PUBLISHED);
    let payloads = [0x24, 0x42].map(|byte| {
        let mut s = admit_push_set(&a2a, CALLBACK);
        let mut out = Reply::new();
        let nonce = [byte; 32];
        a2a.core_answer(
            &mut s,
            plane::P_JUDGED,
            judged(plane::DEST_ALLOWED).as_bytes(),
            &mut out,
            &super::unhashed,
            || Ok(nonce),
        )
        .expect("minting");
        assert_eq!(s.stage, Stage::Minting);
        let (sign, payload) = Records::new(out.as_bytes())
            .flatten()
            .find(|record| record.tag == tag::SIGN)
            .expect("SIGN")
            .pod_tail::<SignRec>()
            .expect("a detached signing request");
        assert_eq!(sign.flags, plane::SIGN_JWS_DETACHED);
        let mut expected = b"busbar-a2a-push-token/v1\0t1".to_vec();
        expected.extend_from_slice(&nonce);
        assert_eq!(payload, expected.as_slice());
        a2a.push_minted(&mut s, Some([byte; 32]), &mut Reply::new())
            .expect("registration held after signing");
        payload.to_vec()
    });
    assert_ne!(payloads[0], payloads[1]);
}

#[test]
fn failed_push_token_mint_preserves_the_held_registration() {
    let a2a = configured(PUBLISHED);
    let mut original = admit_push_set(&a2a, CALLBACK);
    a2a.push_minted(&mut original, Some([7; 32]), &mut Reply::new())
        .expect("existing registration");
    super::finish_set(&mut original, &mut Reply::new()).expect("the original set finished");
    let book = &a2a.agents["vendor"].pushes;
    let before = book.view("far-1", "t1").expect("config held");

    for nonce in [Err(CryptoErr::Rng), Ok([8; 32])] {
        let mut replacement = admit_push_set(&a2a, "https://hooks.example.com/replacement");
        let mut out = Reply::new();
        let signing_requested = nonce.is_ok();
        a2a.core_answer(
            &mut replacement,
            plane::P_JUDGED,
            judged(plane::DEST_ALLOWED).as_bytes(),
            &mut out,
            &super::unhashed,
            || nonce,
        )
        .expect("verdict processed");
        if signing_requested {
            assert!(tags(&out).contains(&tag::SIGN));
            out = Reply::new();
            a2a.core_answer(
                &mut replacement,
                plane::P_SIGNED,
                &[],
                &mut out,
                &super::unhashed,
                super::unexpected_push_nonce,
            )
            .expect("missing signature refused");
        }

        assert_eq!(response_status(&out), 503);
        assert_eq!(replacement.stage, Stage::Answered);
        assert_eq!(book.view("far-1", "t1").as_ref(), Some(&before));
        assert_eq!(book.len(), 1);
        assert!(replacement.mirror.is_none());
        assert!(replacement.push_reservation.is_none());
        let emitted = tags(&out);
        for tag in [tag::SIGN, tag::STORE, tag::TRUST, tag::FORWARD, tag::UP_NEW] {
            assert!(!emitted.contains(&tag), "{emitted:?}");
        }
    }
}

#[test]
fn a_push_set_reserves_its_task_through_the_mirror_end() {
    let a2a = configured(PUBLISHED);
    let mut active = admit_push_set(&a2a, CALLBACK);
    a2a.push_minted(&mut active, Some([7; 32]), &mut Reply::new())
        .expect("registration held");
    let mut out = Reply::new();
    super::mirror_piece(&mut active, plane::P_HEAD, &mut out).expect("caller answered");
    assert_eq!(response_status(&out), 200);

    for op in [Op::PushSet, Op::PushDelete] {
        let mut waiting = if op == Op::PushSet {
            looking_push_set(&a2a, CALLBACK)
        } else {
            with_callback(op, Stage::Looking)
        };
        let mut out = Reply::new();
        a2a.core_answer(
            &mut waiting,
            plane::P_LOOKUP,
            hit("t1", "vendor\nworking\nfar-1").as_bytes(),
            &mut out,
            &super::unhashed,
            super::unexpected_push_nonce,
        )
        .expect("answered");
        assert_eq!(response_status(&out), 503, "{op:?}");
        assert!(!tags(&out).contains(&tag::JUDGE), "{op:?}");
    }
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
        a2a.push_minted(&mut s, Some([1; 32]), &mut Reply::new())
            .expect("fill an available slot");
    }
    assert_eq!(a2a.pushes_held(), push::HELD_MAX - 1);

    // Both sets are ready for a signature while the instance has one slot left.
    let mint = |s: &mut Call| {
        let mut out = Reply::new();
        a2a.push_judged(s, plane::DEST_ALLOWED, &mut out, || Ok([2; 32]))
            .expect("callback accepted");
        assert_eq!(s.stage, Stage::Minting);
        assert!(tags(&out).contains(&tag::SIGN));
    };
    let mut first = reserved("vendor", "ours-vendor", "far-vendor");
    let mut second = reserved("travel", "ours-travel", "far-travel");
    mint(&mut first);
    mint(&mut second);
    a2a.push_minted(&mut first, Some([2; 32]), &mut Reply::new())
        .expect("the final slot is installed");
    assert_eq!(first.stage, Stage::Trusting);

    let mut out = Reply::new();
    a2a.push_minted(&mut second, Some([3; 32]), &mut out)
        .expect("the second set is answered");
    assert_eq!(response_status(&out), 503);
    assert!(second.mirror.is_none());
    assert!(!tags(&out).contains(&tag::TRUST));
    assert!(a2a.agents["travel"].pushes.is_idle());
    assert_eq!(a2a.pushes_held(), push::HELD_MAX);

    let mut replacement = reserved("vendor", "ours-0", "far-0");
    let replacement_url = "https://hooks.example.com/replacement";
    replacement.callback = Some(Callback::read(replacement_url).expect("callback"));
    mint(&mut replacement);
    a2a.push_minted(&mut replacement, Some([4; 32]), &mut Reply::new())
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
    a2a.push_judged(&mut pending, plane::DEST_ALLOWED, &mut Reply::new(), || {
        Ok([7; 32])
    })
    .expect("waiting for the signer");
    assert_eq!(pending.stage, Stage::Minting);
    assert!(book.view("far-1", "t1").is_none());

    a2a.push_observe(&Call {
        op: Op::GetTask,
        agent: Some("vendor".to_owned()),
        ids: Some(crate::task::Ids::held("t1".to_owned(), "far-1".to_owned())),
        delivered_state: Some("completed"),
        ..Call::default()
    });

    let mut out = Reply::new();
    a2a.push_minted(&mut pending, Some([7; 32]), &mut out)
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
