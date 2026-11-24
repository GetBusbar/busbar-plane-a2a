// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the plane never relays (#19, #20): a push callback a client sets (IF 8.6 `dest.judge` row, 12.9,
//! C-A2A-PUSH-URL plugin arm) and a fronted agent's own card (IF 12.14 round 21, 12.10 round 14). A callback is
//! read by the plane, judged by core (JUDGE OPEN_WEB, RESOLVE | REFUSE_PRIVATE) and refused in the verdict's own
//! words; no request carrying one is FORWARDed, so the caller's URL and credential never reach the agent.

use busbar_plugin_abi::need::egress;
use busbar_plugin_abi::plane::{self, tag, EntitleAns, JudgeAns, JudgeRec, LookupHit, TrustAns};
use busbar_plugin_abi::records::{Records, Reply, Writer};

use super::{answered_here, Call, Stage};
use crate::proto::{parse_rest, Binding, Op, Parsed, RpcFail};
use crate::push::{self, Callback};
use crate::A2a;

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
const CALLBACK: &str = "https://hooks.example.com/a2a/cb";

fn a2a() -> A2a {
    let s = crate::migrate::settle(CANONICAL).expect("the canonical bag settles");
    A2a {
        agents: crate::registrations(&s.agents).expect("the registrations are read"),
        card: None,
        resource_metadata: None,
        converted: None,
        push_ca: None,
        finished: Default::default(),
        push_lookups: Default::default(),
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
    let f = answered_here(Op::Card).expect("a card fetch is answered here");
    assert_eq!(f.http, 404);
    assert!(!f.message.contains("vendor"));
}

/// The common legacy fallback remains not-configured; request admission selects the 1.0 unsupported refusal.
#[test]
fn the_extended_card_legacy_fallback_remains_not_configured() {
    let ops = [
        parse_rpc(&rpc("GetExtendedAgentCard", "{}"))
            .expect("v1.0")
            .op,
        parse_rpc(&rpc("agent/getAuthenticatedExtendedCard", "{}"))
            .expect("v0.3")
            .op,
        parse_rest("GET", "/extendedAgentCard").expect("rest").op,
    ];
    for op in ops {
        let f = answered_here(op).expect("the extended card is answered here");
        assert_eq!(f.code, -32007, "{op:?}");
        assert_eq!(f.reason, "EXTENDED_AGENT_CARD_NOT_CONFIGURED");
        assert!(f.http < 500);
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
        assert!(answered_here(op).is_none(), "{op:?}");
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
    let long = format!("https://hooks.example.com/{}", "a".repeat(3000));
    assert!(Callback::read(&long).is_err());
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
    let mut s = with_callback(Op::PushSet, Stage::Looking);
    s.push_lookup = Some(a2a.push_lookups.begin("t1"));
    let mut out = Reply::new();
    a2a.core_answer(
        &mut s,
        plane::P_LOOKUP,
        hit("t1", "vendor").as_bytes(),
        &mut out,
        &super::unhashed,
    )
    .expect("answered");
    let t = tags(&out);
    assert!(!t.contains(&tag::FORWARD), "{t:?}");
    assert!(t.contains(&tag::JUDGE), "{t:?}");
    assert_eq!(s.stage, Stage::Judging);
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
    let plain = crate::migrate::settle(bag).expect("the bag settles");
    let http = A2a {
        agents: crate::registrations(&plain.agents).expect("the registrations are read"),
        card: plain.public_url.as_deref().and_then(|url| {
            Some(crate::Published {
                card: crate::card::own(url)?,
                callback: push::callback_at(url),
                agents_at: crate::card::agents_at(url)?,
            })
        }),
        resource_metadata: None,
        converted: None,
        push_ca: None,
        finished: Default::default(),
        push_lookups: Default::default(),
        push_installs: Default::default(),
    };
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

fn push_lifetime_gateway() -> A2a {
    let mut gateway = a2a();
    gateway.card = Some(crate::Published {
        card: crate::card::own("https://gw.example.com").expect("card"),
        callback: push::callback_at("https://gw.example.com"),
        agents_at: crate::card::agents_at("https://gw.example.com").expect("agent address"),
    });
    gateway
}

// Interleave the host callbacks without threads: these callbacks may remain pending across other sessions.
fn pending_push_set(a2a: &A2a, ours: &str, far: &str) -> Call {
    let mut s = Call {
        task: Some(ours.to_owned()),
        ..with_callback(Op::PushSet, Stage::Looking)
    };
    s.push_lookup = Some(a2a.push_lookups.begin(ours));
    a2a.core_answer(
        &mut s,
        plane::P_LOOKUP,
        hit(ours, &format!("vendor\nworking\n{far}")).as_bytes(),
        &mut Reply::new(),
        &super::unhashed,
    )
    .expect("scoped task lookup");
    if s.stage == Stage::Judging {
        a2a.push_judged(&mut s, plane::DEST_ALLOWED, &mut Reply::new())
            .expect("judge");
    }
    s
}

fn observe_completed(a2a: &A2a, ours: &str, far: &str) {
    a2a.push_observe(&Call {
        op: Op::GetTask,
        agent: Some("vendor".to_owned()),
        ids: Some(crate::task::Ids::held(ours.to_owned(), far.to_owned())),
        held_state: Some("completed"),
        ..Call::default()
    });
}

#[test]
fn a_terminal_observation_retires_an_inflight_first_push_set() {
    let a2a = push_lifetime_gateway();
    let mut pending = pending_push_set(&a2a, "t1", "far-1");
    observe_completed(&a2a, "t1", "far-1");
    let mut out = Reply::new();
    a2a.push_minted(&mut pending, Some([7; 32]), &mut out)
        .expect("late signature");
    assert!(a2a.agents["vendor"].pushes.view("far-1", "t1").is_none());
    assert_eq!(client_error(&out)["details"][0]["reason"], "INVALID_PARAMS");
}

#[test]
fn a_terminal_token_callback_retires_an_inflight_replacement() {
    let a2a = push_lifetime_gateway();
    let callback = Callback::read(CALLBACK).expect("callback");
    a2a.agents["vendor"].pushes.hold(
        "far-1",
        push::Reg::new(
            "t1",
            Some([7; 32]),
            &push::SetCfg::default(),
            &callback,
            false,
            Some("working"),
        ),
    );
    let mut pending = pending_push_set(&a2a, "t1", "far-1");
    let authorization = format!("Bearer {}", push::token("far-1", &[7; 32]));
    let answer = push::inbound(
        a2a.agents.values().map(|agent| &agent.pushes),
        &a2a.push_lookups,
        Some(authorization.as_bytes()),
        br#"{"id":"far-1","status":{"state":"completed"}}"#,
        100,
    );
    assert!(matches!(answer, push::Inbound::Taken(Some(_))));
    a2a.push_minted(&mut pending, Some([8; 32]), &mut Reply::new())
        .expect("late signature");
    assert!(a2a.agents["vendor"].pushes.view("far-1", "t1").is_none());
}

#[test]
fn same_backend_task_id_cannot_replace_a_different_busbar_tasks_registration() {
    let a2a = push_lifetime_gateway();
    let mut first = pending_push_set(&a2a, "t1", "shared-far");
    a2a.push_minted(&mut first, Some([7; 32]), &mut Reply::new())
        .expect("first install");
    drop(first);
    let mut foreign = pending_push_set(&a2a, "t2", "shared-far");
    if foreign.stage != Stage::Answered {
        a2a.push_minted(&mut foreign, Some([8; 32]), &mut Reply::new())
            .expect("foreign install");
    }
    assert!(a2a.agents["vendor"]
        .pushes
        .view("shared-far", "t1")
        .is_some());
    assert!(a2a.agents["vendor"]
        .pushes
        .view("shared-far", "t2")
        .is_none());
}

#[test]
fn overlapping_push_sets_serialize_and_abort_releases_the_slot() {
    let a2a = push_lifetime_gateway();
    let first = pending_push_set(&a2a, "t1", "far-1");
    let second = pending_push_set(&a2a, "t1", "far-1");
    assert_eq!(
        second.stage,
        Stage::Answered,
        "one set owns the pending slot"
    );
    drop(first);
    let mut retry = pending_push_set(&a2a, "t1", "far-1");
    assert_ne!(retry.stage, Stage::Answered, "abort releases ownership");
    a2a.push_minted(&mut retry, Some([8; 32]), &mut Reply::new())
        .expect("retry install");
    assert!(a2a.agents["vendor"].pushes.view("far-1", "t1").is_some());
}

#[test]
fn an_owning_delete_cannot_race_a_pending_push_replacement() {
    let a2a = push_lifetime_gateway();
    let mut first = pending_push_set(&a2a, "t1", "far-1");
    a2a.push_minted(&mut first, Some([7; 32]), &mut Reply::new())
        .expect("first install");
    drop(first);
    let pending = pending_push_set(&a2a, "t1", "far-1");
    let mut delete = Call {
        op: Op::PushDelete,
        task: Some("t1".to_owned()),
        agent: Some("vendor".to_owned()),
        ids: Some(crate::task::Ids::held("t1".to_owned(), "far-1".to_owned())),
        ..Call::default()
    };
    let mut out = Reply::new();
    a2a.push_held(&mut delete, &mut out)
        .expect("delete answered");
    assert!(a2a.agents["vendor"].pushes.view("far-1", "t1").is_some());
    assert_eq!(client_error(&out)["details"][0]["reason"], "UNAVAILABLE");
    drop(pending);
    let mut out = Reply::new();
    a2a.push_held(&mut delete, &mut out)
        .expect("delete after abort");
    assert!(a2a.agents["vendor"].pushes.view("far-1", "t1").is_none());
}

#[test]
fn push_capacity_is_checked_when_tokens_finish_across_agent_books() {
    let mut a2a = a2a();
    let bag = crate::migrate::settle(
        br#"{"format":2,"public_url":"https://gw.example.com","agents":{"vendor":{"pin":"cert_spki"},"travel":{"pin":"cert_spki"}}}"#,
    ).expect("settings");
    a2a.agents = crate::registrations(&bag.agents).expect("agents");
    a2a.card = Some(crate::Published {
        card: crate::card::own("https://gw.example.com").expect("card"),
        callback: push::callback_at("https://gw.example.com"),
        agents_at: crate::card::agents_at("https://gw.example.com").expect("agent address"),
    });
    let callback = Callback::read(CALLBACK).expect("callback");
    for index in 0..push::HELD_MAX - 1 {
        let ours = format!("ours-{index}");
        a2a.agents["vendor"].pushes.hold(
            &format!("far-{index}"),
            push::Reg::new(
                &ours,
                None,
                &push::SetCfg::default(),
                &callback,
                false,
                None,
            ),
        );
    }
    let ready = |agent: &str, ours: &str, far: &str| {
        let mut s = Call {
            task: Some(ours.to_owned()),
            agent: Some(agent.to_owned()),
            ids: Some(crate::task::Ids::held(ours.to_owned(), far.to_owned())),
            ..with_callback(Op::PushSet, Stage::Judging)
        };
        let lookup = a2a.push_lookups.begin(ours);
        s.push_reservation = Some(
            a2a.agents[agent]
                .pushes
                .reserve(far, &lookup)
                .expect("reserved"),
        );
        a2a.push_judged(&mut s, plane::DEST_ALLOWED, &mut Reply::new())
            .expect("judged");
        assert_eq!(s.stage, Stage::Minting);
        s
    };
    let mut first = ready("vendor", "new-vendor", "new-far-vendor");
    let mut second = ready("travel", "new-travel", "new-far-travel");
    a2a.push_minted(&mut first, Some([1; 32]), &mut Reply::new())
        .expect("first token");
    let mut out = Reply::new();
    a2a.push_minted(&mut second, Some([2; 32]), &mut out)
        .expect("second token");
    assert_eq!(a2a.pushes_held(), push::HELD_MAX);
    assert!(a2a.agents["travel"].pushes.is_empty());
    assert!(second.mirror.is_none());
    assert!(!tags(&out).contains(&tag::TRUST));
    let status = Records::new(out.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::RESPOND)
        .expect("response")
        .pod::<plane::Respond>()
        .expect("status")
        .status;
    assert_eq!(status, 503);

    let mut replacement = ready("vendor", "ours-0", "far-0");
    replacement.callback =
        Some(Callback::read("https://hooks.example.com/replaced").expect("callback"));
    a2a.push_minted(&mut replacement, Some([3; 32]), &mut Reply::new())
        .expect("replacement");
    assert_eq!(replacement.stage, Stage::Trusting);
    assert_eq!(a2a.pushes_held(), push::HELD_MAX);
    assert_eq!(
        a2a.agents["vendor"]
            .pushes
            .view("far-0", "ours-0")
            .expect("held")
            .url,
        "https://hooks.example.com/replaced"
    );
}

#[test]
fn terminal_during_scoped_lookup_invalidates_only_the_waiting_generation() {
    let gateway = push_lifetime_gateway();
    let mut waiting = Call {
        push_lookup: Some(gateway.push_lookups.begin("t1")),
        ..with_callback(Op::PushSet, Stage::Looking)
    };
    observe_completed(&gateway, "t1", "far-1");
    let mut out = Reply::new();
    gateway
        .core_answer(
            &mut waiting,
            plane::P_LOOKUP,
            hit("t1", "vendor\nworking\nfar-1").as_bytes(),
            &mut out,
            &super::unhashed,
        )
        .expect("delayed lookup");
    assert_eq!(waiting.stage, Stage::Answered);
    assert!(!tags(&out).contains(&tag::JUDGE));
    assert!(!gateway.push_lookups.watching("t1"));
    assert!(gateway.agents["vendor"].pushes.is_idle());
    // No permanent tombstone: a fresh scoped lookup is the authoritative source of liveness.
    let fresh = pending_push_set(&gateway, "t1", "far-1");
    assert_eq!(fresh.stage, Stage::Minting);
}

#[test]
fn failed_token_signing_refuses_without_replacing_an_existing_config() {
    use busbar_plugin_abi::records::tag as generic;
    for signature in [None, Some((1, "")), Some((0, "AQ"))] {
        let a2a = push_lifetime_gateway();
        let mut first = pending_push_set(&a2a, "t1", "far-1");
        a2a.push_minted(&mut first, Some([7; 32]), &mut Reply::new())
            .unwrap();
        drop(first);
        let mut pending = pending_push_set(&a2a, "t1", "far-1");
        pending.callback = Some(Callback::read("https://replacement.example/cb").unwrap());
        let mut answer = Reply::new();
        if let Some((status, signature)) = signature {
            let mut nested = Reply::new();
            nested
                .put_text(plane::tag::SG_SIGNATURE, signature)
                .unwrap();
            answer
                .put_pod_tail(
                    plane::tag::SIGNED,
                    &plane::SignedRec { check: 1, status },
                    nested.as_bytes(),
                )
                .unwrap();
        }
        let mut out = Reply::new();
        a2a.core_answer(
            &mut pending,
            plane::P_SIGNED,
            answer.as_bytes(),
            &mut out,
            &super::unhashed,
        )
        .unwrap();
        let status = Records::new(out.as_bytes())
            .flatten()
            .find(|r| r.tag == tag::RESPOND)
            .unwrap()
            .pod::<plane::Respond>()
            .unwrap()
            .status;
        assert_eq!(status, 503);
        assert_eq!(
            a2a.agents["vendor"].pushes.view("far-1", "t1").unwrap().url,
            CALLBACK
        );
        let authorization = format!("Bearer {}", push::token("far-1", &[7; 32]));
        assert!(matches!(
            push::inbound(
                a2a.agents.values().map(|agent| &agent.pushes),
                &a2a.push_lookups,
                Some(authorization.as_bytes()),
                br#"{"id":"far-1","status":{"state":"working"}}"#,
                100
            ),
            push::Inbound::Taken(_)
        ));
        assert!(!Records::new(out.as_bytes())
            .flatten()
            .any(|r| r.tag == tag::TRUST || r.tag == generic::REC_PUT));
    }
}
