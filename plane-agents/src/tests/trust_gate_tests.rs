// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The trust gate on the delegation path (docs/a2a.md "Re-verification is on the call, on Busbar's clock";
//! docs/tool-and-agent-trust.md "Verify-on-call", "Fail-closed"): before any FORWARD of a caller's call the plane
//! asks core's trust book TRUST(TRUST_SERVES) for the agent's `card` at its last sighting, and only
//! `DISTRUST_NONE` states the FORWARD. Once the agent's last verification is older than its `reverify_ttl` (0 =
//! every call), exchange 0 is the card fetch: verified by the pin, sighted, the book asked again, and only then is
//! the call sent. The plane is driven here with canned core answers.

use crate::sunk::Sunk as Reply;
use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::plane::{
    self, tag, AuditRec, EntitleAns, LookupHit, TrustAns, TrustItemState, TrustRec, UpNew,
};
use busbar_plugin_sdk::records::{tag as generic, Records, Writer};

use super::{
    exchange_zero, rewrite_submission, Call, Look, Stage, Step, CALL_EXCHANGE, CHECK_GATE,
    CHECK_RESIGHTED, CHECK_VERIFY, ERR_REWRITE_NOT_APPLIED, TASK_REWRITE_REFUSAL,
};
use crate::connect::Connect;
use crate::migrate::Mechanism;
use crate::proto::{Binding, Op};
use crate::A2a;

const SECOND: u64 = 1_000_000_000;
/// The call's one monotonic reading in these tests.
const NOW: u64 = 1_000 * SECOND;
/// What the caller's call sends the agent.
const BODY: &[u8] =
    br#"{"jsonrpc":"2.0","id":7,"method":"message/send","params":{"message":{"role":"user"}}}"#;
/// A card the agent serves over a pinned connection.
const CARD: &[u8] = br#"{"name":"Vendor","version":"1.0"}"#;
/// A signed-shaped card (core judges the signature; the plane only states it).
const SIGNED: &[u8] =
    br#"{"name":"Vendor","version":"1.0","signatures":[{"protected":"e30","signature":"c2ln"}]}"#;

/// The plane with one registration, `vendor`, pinned by `pin` and re-verified every `reverify_ttl`.
pub(super) fn a2a(pin: &str, reverify_ttl: &str) -> A2a {
    let bag = format!(
        r#"{{"format": 2, "public_url": null, "agents": {{"vendor": {{"pin": "{pin}", "reverify_ttl": "{reverify_ttl}"}}}}}}"#
    );
    let s = crate::migrate::settle(bag.as_bytes()).expect("the bag settles");
    A2a {
        agents: crate::registrations(&s.agents).expect("the registrations are read"),
        card: None,
        resource_metadata: None,
        converted: None,
        push_ca: None,
        push_lookups: Default::default(),
        push_budgets: Default::default(),
        push_installs: Default::default(),
    }
}

/// When the plane last verified `vendor`'s card (0 = never).
fn verified(a2a: &A2a) -> u64 {
    a2a.agents["vendor"]
        .verified
        .lock()
        .expect("verified card")
        .at
}

#[test]
fn delayed_equal_or_failed_readings_preserve_the_newest_verified_interfaces() {
    let a2a = a2a("cert_spki", "5s");
    let agent = &a2a.agents["vendor"];
    agent.passed(NOW, 1);
    agent.passed(NOW + SECOND, 2);
    agent.passed(NOW, 3);
    agent.passed(NOW + SECOND, 4);
    agent.passed(0, 5);
    assert_eq!(agent.cached_legs(NOW + SECOND), Some(2));
    assert_eq!(agent.cached_legs(NOW), None);
    assert_eq!(agent.cached_legs(NOW + 6 * SECOND), None);
}

/// A JSON-RPC `message/send` to `vendor`, taken at the reading `now`, waiting on core's ENTITLE answer.
fn entitling(now: u64) -> Call {
    Call {
        binding: Binding::JsonRpc,
        op: Op::Send,
        rpc_id: Some("7".to_owned()),
        agent: Some("vendor".to_owned()),
        body: BODY.to_vec(),
        stage: Stage::Entitling,
        now_ns: now,
        ..Call::default()
    }
}

fn granted() -> Vec<u8> {
    let mut r = Reply::new();
    r.put_pod(
        tag::ENTITLE_ANS,
        &EntitleAns {
            check: 1,
            granted: 1,
        },
    )
    .expect("fits");
    r.as_bytes().to_vec()
}

/// Core's TRUST_ANS under `check` with `verdict`.
fn trust(check: u32, verdict: u32) -> Vec<u8> {
    let mut r = Reply::new();
    r.put_pod_tail(tag::TRUST_ANS, &TrustAns { check, verdict }, &[])
        .expect("fits");
    r.as_bytes().to_vec()
}

fn tags(out: &Reply) -> Vec<u16> {
    Records::new(out.as_bytes())
        .flatten()
        .map(|r| r.tag)
        .collect()
}

fn count(out: &Reply, wanted: u16) -> usize {
    tags(out).into_iter().filter(|t| *t == wanted).count()
}

/// The one TRUST intent in `out`: its check, its op, the party it names and the item pairs it carries.
fn trust_intent(out: &Reply) -> (u32, u32, String, Vec<(String, Vec<u8>)>) {
    let rec = Records::new(out.as_bytes())
        .flatten()
        .find(|rec| rec.tag == tag::TRUST)
        .expect("a TRUST intent");
    let (head, tail) = rec.pod_tail::<TrustRec>().expect("a TrustRec");
    let mut party = String::new();
    let mut items = Vec::new();
    for piece in Records::new(tail).flatten() {
        match piece.tag {
            tag::TR_PARTY => party = String::from_utf8_lossy(piece.body).into_owned(),
            tag::TR_ITEM => {
                let (name, digest) = piece.pair().expect("an item pair");
                items.push((name.to_owned(), digest.to_vec()));
            }
            _ => {}
        }
    }
    (head.check, head.op, party, items)
}

/// The client body the plane answered with, as text.
fn answered(out: &Reply) -> String {
    Records::new(out.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::BODY)
        .map(|r| String::from_utf8_lossy(r.body).into_owned())
        .expect("the caller is answered")
}

#[test]
fn cancel_answers_locally_for_a_terminal_task_in_the_callers_scope() {
    let a2a = a2a("cert_spki", "0s");
    let request = |op, binding, v1, agent: Option<&str>, row: Option<&str>| {
        let mut s = Call {
            binding,
            v1,
            op,
            rpc_id: Some("7".to_owned()),
            agent: agent.map(str::to_owned),
            task: Some("t1".to_owned()),
            stage: Stage::Looking,
            ..Call::default()
        };
        let mut lookup = Reply::new();
        if let Some(row) = row {
            lookup
                .put_pod_tail(
                    tag::LOOKUP_HIT,
                    &LookupHit {
                        lookup: 0,
                        key_len: 7,
                    },
                    format!("task/t1{row}").as_bytes(),
                )
                .expect("a scoped lookup result");
        }
        let mut out = Reply::new();
        a2a.core_answer(
            &mut s,
            plane::P_LOOKUP,
            lookup.as_bytes(),
            &mut out,
            &not_hashed,
            super::unexpected_push_nonce,
        )
        .expect("answered");
        out
    };
    let cancel = |binding, v1, agent, row| request(Op::CancelTask, binding, v1, agent, row);
    let status = |out: &Reply| {
        Records::new(out.as_bytes())
            .flatten()
            .find(|r| r.tag == tag::RESPOND)
            .and_then(|r| r.pod::<plane::Respond>().ok())
            .expect("a local response")
            .status
    };
    for row in ["vendor\ncompleted\nfar-1", "vendor\nTASK_STATE_CANCELED"] {
        for (binding, v1) in [
            (Binding::JsonRpc, false),
            (Binding::JsonRpc, true),
            (Binding::Rest, true),
        ] {
            let out = cancel(binding, v1, Some("vendor"), Some(row));
            assert_eq!(
                status(&out),
                if binding == Binding::JsonRpc {
                    200
                } else {
                    409
                }
            );
            assert_eq!(count(&out, tag::TRUST), 0);
            assert_eq!(count(&out, tag::FORWARD), 0);
            let body: serde_json::Value = serde_json::from_str(&answered(&out)).expect("JSON");
            match binding {
                Binding::JsonRpc => {
                    assert_eq!(body["id"], 7);
                    assert_eq!(body["error"]["code"], -32002);
                    assert_eq!(body["error"]["data"][0]["reason"], "TASK_NOT_CANCELABLE");
                }
                Binding::Rest => {
                    assert_eq!(body["error"]["code"], 409);
                    assert_eq!(body["error"]["status"], "FAILED_PRECONDITION");
                    assert_eq!(body["error"]["details"][0]["reason"], "TASK_NOT_CANCELABLE");
                }
                Binding::Grpc => unreachable!(),
            }
        }
    }
    for row in ["vendor\nrejected", "vendor\ncompleted\nfar"] {
        let out = request(
            Op::Subscribe,
            Binding::JsonRpc,
            true,
            Some("vendor"),
            Some(row),
        );
        let body: serde_json::Value = serde_json::from_str(&answered(&out)).expect("JSON");
        assert_eq!(body["error"]["code"], -32004);
        assert_eq!(count(&out, tag::TRUST), 0);
        assert_eq!(count(&out, tag::FORWARD), 0);
    }
    let missing = cancel(Binding::JsonRpc, true, Some("vendor"), None);
    assert_eq!(
        status(&missing),
        200,
        "a JSON-RPC 1.0 caller reads TaskNotFound at 200"
    );
    for (agent, row) in [
        (Some("another"), "vendor\ncompleted\nfar-1"),
        (None, "unregistered\ncompleted\nfar-1"),
    ] {
        let out = cancel(Binding::JsonRpc, true, agent, Some(row));
        assert_eq!(out.as_bytes(), missing.as_bytes());
    }
    let live = cancel(
        Binding::JsonRpc,
        true,
        Some("vendor"),
        Some("vendor\nworking\nfar-1"),
    );
    assert_eq!(tags(&live), vec![tag::TRUST]);
}

/// The verdicts of the AUDIT rows in `out`.
fn audits(out: &Reply) -> Vec<u32> {
    Records::new(out.as_bytes())
        .flatten()
        .filter(|r| r.tag == tag::AUDIT)
        .filter_map(|r| r.pod_tail::<AuditRec>().ok().map(|(a, _)| a.verdict))
        .collect()
}

/// A step that must hash nothing.
fn not_hashed(_: &[u8]) -> Result<[u8; 32], Fail> {
    panic!("nothing is hashed here")
}

/// The reference SHA-256 in place of the host's (pure-std test helper, zero crypto crates).
fn reference(card: &[u8]) -> Result<[u8; 32], Fail> {
    let digest = ring::digest::digest(&ring::digest::SHA256, card);
    <[u8; 32]>::try_from(digest.as_ref()).map_err(|_| Fail::unsupported())
}

/// The call granted and the trust book asked: returns what the grant's answer wrote.
fn gate(a2a: &A2a, s: &mut Call) -> Reply {
    let mut out = Reply::new();
    a2a.core_answer(
        s,
        plane::P_ENTITLE,
        &granted(),
        &mut out,
        &not_hashed,
        super::unexpected_push_nonce,
    )
    .expect("answered");
    out
}

/// The book's word on the gate: returns what the plane wrote.
fn gate_answer(a2a: &A2a, s: &mut Call, verdict: u32) -> Reply {
    let mut out = Reply::new();
    a2a.core_answer(
        s,
        plane::P_TRUST,
        &trust(CHECK_GATE, verdict),
        &mut out,
        &not_hashed,
        super::unexpected_push_nonce,
    )
    .expect("answered");
    out
}

/// Exchange 0 encoded for the agent at base `/a2a`.
fn encode(s: &mut Call) -> Reply {
    let mut out = Reply::new();
    exchange_zero(s, "/a2a", &mut out).expect("encoded");
    out
}

fn text_of(out: &Reply, wanted: u16) -> Option<String> {
    Records::new(out.as_bytes())
        .flatten()
        .find(|r| r.tag == wanted)
        .map(|r| String::from_utf8_lossy(r.body).into_owned())
}

/// The agent's card arrives whole (status `status`): returns what the plane wrote at its end.
fn card_arrives(
    a2a: &A2a,
    s: &mut Call,
    status: u16,
    card: &[u8],
    sha256: crate::push::Sha256<'_>,
) -> Reply {
    s.look.as_mut().expect("a look is in progress").status = status;
    let mut out = Reply::new();
    a2a.look_fetched(s, plane::P_BODY | plane::P_END, card, &mut out, sha256)
        .expect("the card is read");
    out
}

/// A call whose look at a cert_spki agent's card runs to the book's word on the sighting.
fn looked(a2a: &A2a, now: u64, resighted: u32) -> (Call, Reply) {
    let mut s = entitling(now);
    gate(a2a, &mut s);
    gate_answer(a2a, &mut s, plane::DISTRUST_NONE);
    let fetch = encode(&mut s);
    assert_eq!(text_of(&fetch, generic::H_METHOD).as_deref(), Some("GET"));
    assert_eq!(
        text_of(&fetch, generic::H_PATH).as_deref(),
        Some("/a2a/.well-known/agent-card.json"),
        "exchange 0 is the card fetch"
    );
    let sighted = card_arrives(a2a, &mut s, 200, CARD, &reference);
    assert_eq!(tags(&sighted), vec![tag::SIGHT, tag::TRUST]);
    let (check, op, party, items) = trust_intent(&sighted);
    assert_eq!(
        (check, op, party.as_str()),
        (CHECK_RESIGHTED, plane::TRUST_SERVES, "vendor")
    );
    assert_eq!(items, vec![("card".to_owned(), Vec::new())]);
    let mut out = Reply::new();
    a2a.core_answer(
        &mut s,
        plane::P_TRUST,
        &trust(CHECK_RESIGHTED, resighted),
        &mut out,
        &not_hashed,
        super::unexpected_push_nonce,
    )
    .expect("answered");
    (s, out)
}

/// The call that goes out after a look: UP_NEW on the call's exchange, then the call as exchange 0 would carry it.
fn assert_call_sent(out: &Reply) {
    let up = Records::new(out.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::UP_NEW)
        .expect("the call is sent on a new exchange");
    let up = up.pod::<UpNew>().expect("an UpNew");
    assert_eq!(up.exchange, CALL_EXCHANGE);
    assert_eq!(
        (up.carrier, up.outbound),
        (plane::CARRIER_DEFAULT, plane::OUTBOUND_DEFAULT)
    );
    assert_eq!(text_of(out, generic::H_METHOD).as_deref(), Some("POST"));
    assert_eq!(text_of(out, generic::H_PATH).as_deref(), Some("/a2a"));
    let body = Records::new(out.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::UP_BODY)
        .expect("the call's body");
    assert_eq!(body.body, BODY);
    assert_eq!(
        count(out, tag::FORWARD),
        0,
        "FORWARD is stated once, before the look"
    );
}

/// The gate: after the grant the book is asked about the agent's card at its last sighting, and nothing is
/// forwarded yet.
#[test]
fn a_granted_call_asks_the_trust_book_before_any_forward() {
    let a2a = a2a("cert_spki", "5s");
    let mut s = entitling(NOW);
    let out = gate(&a2a, &mut s);
    assert_eq!(
        tags(&out),
        vec![tag::TRUST],
        "the trust book is asked, nothing else"
    );
    let (check, op, party, items) = trust_intent(&out);
    assert_eq!(
        (check, op, party.as_str()),
        (CHECK_GATE, plane::TRUST_SERVES, "vendor")
    );
    assert_eq!(
        items,
        vec![("card".to_owned(), Vec::new())],
        "the card at its last sighting"
    );
    assert_eq!(s.stage, Stage::Trusting);
}

/// Any verdict but DISTRUST_NONE: the caller is refused naming the agent's state, with no FORWARD and nothing
/// dialled.
#[test]
fn every_verdict_but_none_refuses_the_call_and_forwards_nothing() {
    for (verdict, state) in [
        (plane::DISTRUST_UNSIGHTED, "pending"),
        (plane::DISTRUST_NOT_APPROVED, "pending"),
        (plane::DISTRUST_CHANGED, "quarantined"),
        (plane::DISTRUST_QUARANTINED, "quarantined"),
        (plane::DISTRUST_UNKNOWN, "pending"),
        (plane::DISTRUST_UNKNOWN_ITEM, "pending"),
    ] {
        let a2a = a2a("cert_spki", "5s");
        let mut s = entitling(NOW);
        let asked = gate(&a2a, &mut s);
        assert_eq!(count(&asked, tag::FORWARD), 0, "verdict {verdict}");
        let out = gate_answer(&a2a, &mut s, verdict);
        assert_eq!(
            count(&out, tag::FORWARD),
            0,
            "verdict {verdict}: no FORWARD"
        );
        assert_eq!(count(&out, tag::UP_NEW), 0, "verdict {verdict}: no hop");
        assert_eq!(
            count(&out, tag::RESPOND),
            1,
            "verdict {verdict}: the caller is answered"
        );
        let body = answered(&out);
        assert!(
            body.contains(&format!("fronted agent `vendor` is not serving ({state})")),
            "verdict {verdict}: {body}"
        );
        assert!(
            !body.contains("sha256"),
            "verdict {verdict}: no fingerprint: {body}"
        );
        assert_eq!(
            audits(&out),
            vec![plane::AUDIT_REJECTED],
            "verdict {verdict}"
        );
        assert_eq!(s.stage, Stage::Answered);
        assert!(s.look.is_none(), "verdict {verdict}: no card is fetched");
        // Whatever the agent does next, nothing reaches it for this call.
        assert_eq!(verified(&a2a), 0);
    }
}

/// DISTRUST_NONE on a fresh verification states the FORWARD, pinned to the agent, and exchange 0 is the call.
#[test]
fn none_on_a_fresh_verification_states_the_forward() {
    let a2a = a2a("cert_spki", "5s");
    a2a.agents["vendor"].passed(NOW - SECOND, 0);
    let mut s = entitling(NOW);
    gate(&a2a, &mut s);
    let out = gate_answer(&a2a, &mut s, plane::DISTRUST_NONE);
    assert_eq!(count(&out, tag::FORWARD), 1);
    assert_eq!(
        count(&out, tag::TRUST),
        0,
        "FORWARD is never beside an intent"
    );
    assert_eq!(count(&out, tag::RESPOND), 0);
    assert_eq!(s.stage, Stage::Forwarded);
    assert!(s.look.is_none(), "a verification 1s old is reused under 5s");
    let call = encode(&mut s);
    assert_eq!(text_of(&call, generic::H_METHOD).as_deref(), Some("POST"));
    assert_eq!(text_of(&call, generic::H_PATH).as_deref(), Some("/a2a"));
}

const HELD_RPC: &[u8] = br#"{"jsonrpc":"2.0","id":7,"method":"message/send","params":{"message":{"taskId":"t1","role":"user"}}}"#;
const PREPARED_RPC: &[u8] = br#"{"jsonrpc":"2.0","id":7,"method":"message/send","params":{"message":{"taskId":"agent task","role":"user"}}}"#;

fn held_at_trust_gate(binding: Binding, body: &[u8], limit: usize) -> Call {
    Call {
        binding,
        body: body.to_vec(),
        task: Some("t1".to_owned()),
        ids: Some(crate::task::Ids::held(
            "t1".to_owned(),
            "agent task".to_owned(),
        )),
        stage: Stage::Trusting,
        test_rewrite_limit: Some(limit),
        ..entitling(NOW)
    }
}

#[test]
fn a_noncanonical_selector_in_a_hook_candidate_keeps_the_admitted_bodies() {
    let candidate = br#"{"messages":[{"content":{"message":{"taskId":"t1","task_id":null}}}]}"#;
    for (binding, held) in [
        (Binding::JsonRpc, HELD_RPC),
        (Binding::Rest, br#"{"message":{"taskId":"t1"}}"#.as_slice()),
        (
            Binding::Grpc,
            br#"{"jsonrpc":"2.0","method":"SendMessage","params":{"message":{"taskId":"t1"}}}"#,
        ),
    ] {
        let mut call = held_at_trust_gate(binding, held, 1024);
        let prepared = call.prepare_body(held, None).expect("admitted body");
        assert!(prepared.is_some());
        call.upstream_body = prepared.clone();
        call.stage = Stage::Forwarded;

        let mut out = Reply::new();
        let fail = rewrite_submission(&mut call, candidate, &mut out).expect_err("not applied");
        assert_eq!(fail.error(), ERR_REWRITE_NOT_APPLIED);
        assert!(out.as_bytes().is_empty());
        assert_eq!(call.body, held);
        assert_eq!(call.upstream_body, prepared);
    }
}

#[test]
fn the_trust_gate_refuses_over_budget_rewrites_before_forward_or_card_fetch() {
    for cached in [false, true] {
        let a2a = a2a("cert_spki", "5s");
        if cached {
            a2a.agents["vendor"].passed(NOW - SECOND, 0);
        }
        for (binding, body) in [
            (Binding::JsonRpc, HELD_RPC),
            (Binding::Rest, br#"{"message":{"taskId":"t1","role":"user"}}"#.as_slice()),
            (Binding::Grpc, br#"{"jsonrpc":"2.0","id":7,"method":"SendMessage","params":{"message":{"taskId":"t1","role":"ROLE_USER"}}}"#.as_slice()),
        ] {
            let mut s = held_at_trust_gate(binding, body, body.len());
            let out = gate_answer(&a2a, &mut s, plane::DISTRUST_NONE);
            assert_eq!(count(&out, tag::RESPOND), 1);
            assert_eq!(count(&out, tag::FORWARD), 0);
            assert_eq!(count(&out, tag::UP_NEW), 0);
            assert_eq!(count(&out, tag::UP_BODY), 0);
            assert_eq!(audits(&out), vec![plane::AUDIT_REJECTED]);
            assert_eq!(s.stage, Stage::Answered);
            assert!(!s.dialled);
            assert_eq!(s.sent_bytes, 0);
            assert!(s.look.is_none());
            assert!(s.upstream_body.is_none());

            let status = Records::new(out.as_bytes())
                .flatten()
                .find(|r| r.tag == tag::RESPOND)
                .expect("refusal")
                .pod::<plane::Respond>()
                .expect("response status")
                .status;
            if binding == Binding::Grpc {
                assert_eq!(status, 200);
                let grpc_status = Records::new(out.as_bytes())
                    .flatten()
                    .filter(|r| r.tag == generic::PAIR)
                    .filter_map(|r| r.pair().ok())
                    .find(|(name, _)| *name == "grpc-status");
                assert_eq!(grpc_status, Some(("grpc-status", b"3".as_slice())));
            } else {
                assert_eq!(status, if binding == Binding::JsonRpc { 200 } else { 400 });
                let text = answered(&out);
                assert!(text.contains(TASK_REWRITE_REFUSAL));
                assert!(!text.contains("agent task"));
            }
        }
    }
}

#[test]
fn a_failed_hook_rewrite_keeps_the_accepted_request_for_both_exchanges() {
    let over = br#"{"messages":[{"content":{"message":{"taskId":"t1","role":"user","referenceTaskIds":["t1","t1"]}}}]}"#;
    let conflicted =
        br#"{"messages":[{"content":{"message":{"taskId":"t1","taskId":"t2","role":"user"}}}]}"#;
    let card = br#"{"name":"Vendor","supportedInterfaces":[{"protocolBinding":"HTTP+JSON","protocolVersion":"1.0"}]}"#;
    for cached in [false, true] {
        let a2a = a2a("cert_spki", "5s");
        if cached {
            a2a.agents["vendor"].passed(NOW - SECOND, 0);
        }
        let mut s = held_at_trust_gate(Binding::JsonRpc, HELD_RPC, PREPARED_RPC.len());
        let admitted = gate_answer(&a2a, &mut s, plane::DISTRUST_NONE);
        assert_eq!(count(&admitted, tag::FORWARD), 1);
        assert_eq!(s.body, HELD_RPC);
        assert_eq!(s.upstream_body.as_deref(), Some(PREPARED_RPC));

        for candidate in [over.as_slice(), conflicted.as_slice()] {
            let mut hook = Reply::new();
            let fail = rewrite_submission(&mut s, candidate, &mut hook).expect_err("not applied");
            assert_eq!(fail.error(), ERR_REWRITE_NOT_APPLIED);
            assert_eq!(s.body, HELD_RPC);
            assert_eq!(s.upstream_body.as_deref(), Some(PREPARED_RPC));
        }

        let out = encode(&mut s);
        if cached {
            assert_eq!(
                text_of(&out, tag::UP_BODY).as_deref(),
                std::str::from_utf8(PREPARED_RPC).ok()
            );
            let retry = encode(&mut s);
            assert_eq!(text_of(&retry, tag::UP_BODY), text_of(&out, tag::UP_BODY));
        } else {
            assert_eq!(text_of(&out, tag::UP_BODY).as_deref(), Some(""));
            assert!(!s.dialled);
            card_arrives(&a2a, &mut s, 200, card, &reference);
            let mut out = Reply::new();
            a2a.core_answer(
                &mut s,
                plane::P_TRUST,
                &trust(CHECK_RESIGHTED, plane::DISTRUST_NONE),
                &mut out,
                &not_hashed,
                super::unexpected_push_nonce,
            )
            .expect("encode the call on exchange 1");
            assert_eq!(count(&out, tag::UP_NEW), 1);
            assert_eq!(
                text_of(&out, generic::H_PATH).as_deref(),
                Some("/a2a/message:send")
            );
            let body: serde_json::Value =
                serde_json::from_str(&text_of(&out, tag::UP_BODY).expect("translated body"))
                    .expect("JSON");
            assert_eq!(body["message"]["taskId"], "agent task");
            assert!(body["message"].get("referenceTaskIds").is_none());
        }
    }
}

#[test]
fn an_applied_hook_clears_a_prepared_copy_when_the_candidate_needs_no_rewrite() {
    let a2a = a2a("cert_spki", "5s");
    a2a.agents["vendor"].passed(NOW - SECOND, 0);
    let mut s = entitling(NOW);
    s.body = br#"{"jsonrpc":"2.0","id":7,"method":"message/send","params":{"message":{"referenceTaskIds":["t1"]}}}"#.to_vec();
    gate(&a2a, &mut s);
    let out = gate_answer(&a2a, &mut s, plane::DISTRUST_NONE);
    assert_eq!(count(&out, tag::FORWARD), 1);
    assert!(s.upstream_body.is_some());

    let candidate = br#"{"messages":[{"content":{"message":{"role":"user"}}}]}"#;
    rewrite_submission(&mut s, candidate, &mut Reply::new()).expect("applied");
    assert_eq!(s.body, BODY);
    assert!(s.upstream_body.is_none());
    let out = encode(&mut s);
    assert_eq!(
        text_of(&out, tag::UP_BODY).as_deref(),
        std::str::from_utf8(BODY).ok()
    );
}

#[test]
fn a_bodyless_rest_call_preserves_its_suffix_and_query_when_the_task_is_encoded() {
    let a2a = a2a("cert_spki", "5s");
    a2a.agents["vendor"].passed(NOW - SECOND, 0);
    let mut s = held_at_trust_gate(Binding::Rest, b"", 0);
    s.op = Op::Subscribe;
    s.http_method = "POST";
    s.tail = "/v1/tasks/t1:subscribe?historyLength=2".to_owned();
    let out = gate_answer(&a2a, &mut s, plane::DISTRUST_NONE);
    assert_eq!(count(&out, tag::FORWARD), 1);
    assert!(s.upstream_body.is_none());
    let out = encode(&mut s);
    assert_eq!(text_of(&out, tag::UP_BODY).as_deref(), Some(""));
    assert_eq!(
        text_of(&out, generic::H_PATH).as_deref(),
        Some("/a2a/v1/tasks/agent%20task:subscribe?historyLength=2")
    );
}

/// `reverify_ttl: 0s` fetches the card before every call: the look runs again on the next call even though the
/// last one verified it.
#[test]
fn a_zero_reverify_ttl_fetches_the_card_before_every_call() {
    let a2a = a2a("cert_spki", "0s");
    for round in 0..3 {
        let (s, out) = looked(&a2a, NOW + round, plane::DISTRUST_NONE);
        assert_call_sent(&out);
        assert_eq!(s.look.as_ref().map(|l| l.step), Some(Step::Passed));
        assert_eq!(s.look.as_ref().map(|l| l.card.capacity()), Some(0));
        assert_eq!(verified(&a2a), NOW + round);
    }
}

/// A verification is reused while it is younger than `reverify_ttl`, and looked at again once it is not; a clock
/// that failed (0) or moved backwards reads as due.
#[test]
fn a_verification_is_reused_within_its_ttl_and_looked_at_once_it_ages() {
    let a2a = a2a("cert_spki", "5s");
    let (_, out) = looked(&a2a, NOW, plane::DISTRUST_NONE);
    assert_call_sent(&out);
    assert_eq!(verified(&a2a), NOW);
    for (now, due) in [
        (NOW + 4 * SECOND, false),
        (NOW + 5 * SECOND, true),
        (NOW - SECOND, true),
        (0, true),
    ] {
        let mut s = entitling(now);
        gate(&a2a, &mut s);
        gate_answer(&a2a, &mut s, plane::DISTRUST_NONE);
        assert_eq!(s.look.is_some(), due, "at {now}");
    }
    assert_eq!(
        verified(&a2a),
        NOW,
        "only a passed look records a verification"
    );
}

/// The sighting just made is judged before the call: a moved card is refused and nothing is sent.
#[test]
fn a_card_the_book_no_longer_serves_after_the_look_is_refused() {
    let a2a = a2a("cert_spki", "0s");
    let (s, out) = looked(&a2a, NOW, plane::DISTRUST_CHANGED);
    assert_eq!(count(&out, tag::UP_NEW), 0);
    assert_eq!(count(&out, tag::UP_BODY), 0);
    assert!(answered(&out).contains("is not serving (quarantined)"));
    assert_eq!(audits(&out), vec![plane::AUDIT_REJECTED]);
    assert_eq!(s.stage, Stage::Answered);
    assert_eq!(verified(&a2a), 0);
}

/// A jws_issuer_key agent's card is put to core's verification first; a verdict other than SIGNED_VERIFIED is a
/// failed look: nothing is sighted and the call is refused with no hop.
#[test]
fn a_re_verification_that_does_not_verify_refuses_the_call() {
    for verdict in [
        plane::SIGNED_NONE,
        plane::SIGNED_NOT_BY_ROOT,
        plane::SIGNED_ALGORITHM,
        plane::SIGNED_MALFORMED_ROOT,
        99,
    ] {
        let a2a = a2a("jws_issuer_key", "0s");
        let mut s = entitling(NOW);
        gate(&a2a, &mut s);
        gate_answer(&a2a, &mut s, plane::DISTRUST_NONE);
        encode(&mut s);
        let asked = card_arrives(&a2a, &mut s, 200, SIGNED, &not_hashed);
        assert_eq!(
            tags(&asked),
            vec![tag::TRUST],
            "verification first and alone"
        );
        let (check, op, party, _) = trust_intent(&asked);
        assert_eq!(
            (check, op, party.as_str()),
            (CHECK_VERIFY, plane::TRUST_VERIFY, "vendor")
        );
        let mut out = Reply::new();
        a2a.core_answer(
            &mut s,
            plane::P_TRUST,
            &trust(CHECK_VERIFY, verdict),
            &mut out,
            &not_hashed,
            super::unexpected_push_nonce,
        )
        .expect("answered");
        assert_eq!(
            count(&out, tag::SIGHT),
            0,
            "verdict {verdict}: nothing is sighted"
        );
        assert_eq!(count(&out, tag::UP_NEW), 0, "verdict {verdict}: no hop");
        assert!(
            answered(&out).contains("is not serving (error)"),
            "verdict {verdict}"
        );
        assert_eq!(verified(&a2a), 0);
    }
}

/// A verified signature goes on to the sighting and the book's word, and then the call.
#[test]
fn a_verified_card_is_sighted_and_judged_before_the_call() {
    let a2a = a2a("jws_issuer_key", "0s");
    let mut s = entitling(NOW);
    gate(&a2a, &mut s);
    gate_answer(&a2a, &mut s, plane::DISTRUST_NONE);
    encode(&mut s);
    card_arrives(&a2a, &mut s, 200, SIGNED, &not_hashed);
    let mut sighted = Reply::new();
    a2a.core_answer(
        &mut s,
        plane::P_TRUST,
        &trust(CHECK_VERIFY, plane::SIGNED_VERIFIED),
        &mut sighted,
        &reference,
        super::unexpected_push_nonce,
    )
    .expect("answered");
    assert_eq!(tags(&sighted), vec![tag::SIGHT, tag::TRUST]);
    assert_eq!(trust_intent(&sighted).1, plane::TRUST_SERVES);
    let mut out = Reply::new();
    a2a.core_answer(
        &mut s,
        plane::P_TRUST,
        &trust(CHECK_RESIGHTED, plane::DISTRUST_NONE),
        &mut out,
        &not_hashed,
        super::unexpected_push_nonce,
    )
    .expect("answered");
    assert_call_sent(&out);
    assert_eq!(verified(&a2a), NOW);
}

/// A card that could not be fetched, is not JSON, carries no signature for a jws agent, or belongs to an unpinned
/// agent is a failed look: refused, nothing sighted, no hop.
#[test]
fn a_failed_fetch_or_an_unverifiable_card_refuses_the_call() {
    for (pin, status, card) in [
        ("cert_spki", 404, CARD),
        ("cert_spki", 200, b"not json".as_slice()),
        ("jws_issuer_key", 200, CARD),
        ("unpinned", 200, CARD),
    ] {
        let a2a = a2a(pin, "0s");
        let mut s = entitling(NOW);
        gate(&a2a, &mut s);
        gate_answer(&a2a, &mut s, plane::DISTRUST_NONE);
        encode(&mut s);
        let out = card_arrives(&a2a, &mut s, status, card, &not_hashed);
        assert_eq!(count(&out, tag::SIGHT), 0, "{pin} {status}");
        assert_eq!(count(&out, tag::TRUST), 0, "{pin} {status}");
        assert_eq!(count(&out, tag::UP_NEW), 0, "{pin} {status}");
        assert!(
            answered(&out).contains("is not serving (error)"),
            "{pin} {status}"
        );
        assert_eq!(s.stage, Stage::Answered);
    }
}

/// Core's TGT_SIGHT probe runs the same fetch, verification and SIGHT, asks no TRUST_SERVES and sends nothing;
/// a sighted card counts as this instance's verification.
#[test]
fn a_sighting_probe_verifies_and_sights_the_card() {
    let probing = || Call {
        agent: Some("vendor".to_owned()),
        now_ns: NOW,
        stage: Stage::Forwarded,
        look: Some(Look::probe(Mechanism::JwsIssuerKey)),
        ..Call::default()
    };
    let plane = a2a("jws_issuer_key", "5s");
    let mut s = probing();
    let fetch = encode(&mut s);
    assert_eq!(
        text_of(&fetch, generic::H_PATH).as_deref(),
        Some("/a2a/.well-known/agent-card.json")
    );
    let asked = card_arrives(&plane, &mut s, 200, SIGNED, &not_hashed);
    assert_eq!(trust_intent(&asked).1, plane::TRUST_VERIFY);
    let mut out = Reply::new();
    plane
        .core_answer(
            &mut s,
            plane::P_TRUST,
            &trust(CHECK_VERIFY, plane::SIGNED_VERIFIED),
            &mut out,
            &reference,
            super::unexpected_push_nonce,
        )
        .expect("answered");
    assert_eq!(
        tags(&out),
        vec![tag::SIGHT],
        "a probe sights and sends nothing"
    );
    assert_eq!(verified(&plane), NOW);

    // A probe whose card does not verify sights nothing and answers no one.
    let plane = a2a("jws_issuer_key", "5s");
    let mut s = probing();
    encode(&mut s);
    card_arrives(&plane, &mut s, 200, SIGNED, &not_hashed);
    let mut out = Reply::new();
    plane
        .core_answer(
            &mut s,
            plane::P_TRUST,
            &trust(CHECK_VERIFY, plane::SIGNED_NOT_BY_ROOT),
            &mut out,
            &not_hashed,
            super::unexpected_push_nonce,
        )
        .expect("answered");
    assert!(out.as_bytes().is_empty(), "{:?}", tags(&out));
    assert_eq!(verified(&plane), 0);
}

/// NEEDS 452: `connect` knows the agent's pin, and a SIGNED_VERIFIED verdict goes on to SIGHT and TRUST_STATE
/// instead of ending the verb; a failed verification ends it with an `error` report, audited as rejected.
#[test]
fn connect_goes_on_from_a_verified_card_and_audits_a_failed_one_as_rejected() {
    let a2a = a2a("jws_issuer_key", "5s");
    let connecting = |a2a: &A2a| {
        let mut connect = Connect::start(&mut Reply::new(), "vendor")
            .expect("starts")
            .pinned(a2a.agents["vendor"].pin);
        connect.head(200);
        connect.body(SIGNED);
        let mut out = Reply::new();
        assert_eq!(
            connect.finish(&mut out, not_hashed).expect("finished"),
            None
        );
        assert_eq!(trust_intent(&out).1, plane::TRUST_VERIFY);
        Call {
            agent: Some("vendor".to_owned()),
            stage: Stage::Connecting,
            connect: Some(connect),
            ..Call::default()
        }
    };

    let mut s = connecting(&a2a);
    let mut out = Reply::new();
    a2a.core_answer(
        &mut s,
        plane::P_TRUST,
        &trust(2, plane::SIGNED_VERIFIED),
        &mut out,
        &reference,
        super::unexpected_push_nonce,
    )
    .expect("answered");
    assert_eq!(tags(&out), vec![tag::SIGHT, tag::TRUST]);
    assert_eq!(trust_intent(&out).1, plane::TRUST_STATE);
    assert_eq!(
        s.stage,
        Stage::Connecting,
        "the verb waits for the book's word"
    );
    let mut items = Reply::new();
    items
        .put_pod_tail(
            tag::TR_ITEM_STATE,
            &TrustItemState {
                verdict: plane::DISTRUST_NOT_APPROVED,
                flags: 0,
                name_len: 4,
                _r: 0,
            },
            b"card",
        )
        .expect("fits");
    let mut state = Reply::new();
    state
        .put_pod_tail(
            tag::TRUST_ANS,
            &TrustAns {
                check: 1,
                verdict: plane::DISTRUST_NOT_APPROVED,
            },
            items.as_bytes(),
        )
        .expect("fits");
    let mut report = Reply::new();
    a2a.core_answer(
        &mut s,
        plane::P_TRUST,
        state.as_bytes(),
        &mut report,
        &not_hashed,
        super::unexpected_push_nonce,
    )
    .expect("answered");
    assert!(answered(&report).contains(r#""state":"pending""#));
    assert_eq!(audits(&report), vec![plane::AUDIT_APPLIED]);

    let mut s = connecting(&a2a);
    let mut out = Reply::new();
    a2a.core_answer(
        &mut s,
        plane::P_TRUST,
        &trust(2, plane::SIGNED_NOT_BY_ROOT),
        &mut out,
        &not_hashed,
        super::unexpected_push_nonce,
    )
    .expect("answered");
    assert_eq!(count(&out, tag::SIGHT), 0);
    assert!(answered(&out).contains(r#""state":"error""#));
    assert_eq!(audits(&out), vec![plane::AUDIT_REJECTED]);
}

/// `reverify_ttl` reads `<n><s|m|h|d>` (a bare number is seconds); one that is not a duration, or does not fit,
/// refuses the config; absent is the documented 5s.
#[test]
fn reverify_ttl_is_read_as_a_duration() {
    for (ttl, ns) in [
        ("0", 0),
        ("0s", 0),
        ("5s", 5 * SECOND),
        ("7", 7 * SECOND),
        ("2m", 120 * SECOND),
        ("1h", 3_600 * SECOND),
        ("1d", 86_400 * SECOND),
    ] {
        assert_eq!(
            a2a("cert_spki", ttl).agents["vendor"].reverify_ns,
            ns,
            "{ttl}"
        );
    }
    let bag = br#"{"format": 2, "public_url": null, "agents": {"vendor": {"pin": "cert_spki"}}}"#;
    let s = crate::migrate::settle(bag).expect("settles");
    let agents = crate::registrations(&s.agents).expect("read");
    assert_eq!(agents["vendor"].reverify_ns, 5 * SECOND);
    let bag = br#"{"format": 2, "public_url": null, "agents": {"vendor": {"pin": "cert_spki", "reverify_ttl": "99999999999999999999d"}}}"#;
    let s = crate::migrate::settle(bag).expect("settles: the cadence is the plane's to read");
    assert!(crate::registrations(&s.agents).is_err());
}
