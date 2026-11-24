// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The trust gate on the delegation path (docs/a2a.md "Re-verification is on the call, on Busbar's clock";
//! docs/tool-and-agent-trust.md "Verify-on-call", "Fail-closed"): before any FORWARD of a caller's call the plane
//! asks core's trust book TRUST(TRUST_SERVES) for the agent's `card` at its last sighting, and only
//! `DISTRUST_NONE` states the FORWARD. Once the agent's last verification is older than its `reverify_ttl` (0 =
//! every call), exchange 0 is the card fetch: verified by the pin, sighted, the book asked again, and only then is
//! the call sent. The plane is driven here with canned core answers.

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::plane::{
    self, tag, AuditRec, EntitleAns, TrustAns, TrustItemState, TrustRec, UpNew,
};
use busbar_plugin_abi::records::{tag as generic, Records, Reply, Writer};

use super::{
    exchange_zero, Call, Look, Stage, Step, CALL_EXCHANGE, CHECK_GATE, CHECK_RESIGHTED,
    CHECK_VERIFY,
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
fn a2a(pin: &str, reverify_ttl: &str) -> A2a {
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
        finished: Default::default(),
        push_lookups: Default::default(),
        push_installs: Default::default(),
    }
}

/// When the plane last verified `vendor`'s card (0 = never).
fn verified(a2a: &A2a) -> u64 {
    a2a.agents["vendor"]
        .verified
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .at_ns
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

/// The reference SHA-256 in place of the host's (ring, a dev-dependency only).
fn reference(card: &[u8]) -> Result<[u8; 32], Fail> {
    let digest = ring::digest::digest(&ring::digest::SHA256, card);
    <[u8; 32]>::try_from(digest.as_ref()).map_err(|_| Fail::unsupported())
}

/// The call granted and the trust book asked: returns what the grant's answer wrote.
fn gate(a2a: &A2a, s: &mut Call) -> Reply {
    let mut out = Reply::new();
    a2a.core_answer(s, plane::P_ENTITLE, &granted(), &mut out, &not_hashed)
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
    sha256: &dyn Fn(&[u8]) -> Result<[u8; 32], Fail>,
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
    looked(&a2a, NOW - SECOND, plane::DISTRUST_NONE);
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

/// `reverify_ttl: 0s` fetches the card before every call: the look runs again on the next call even though the
/// last one verified it.
#[test]
fn a_zero_reverify_ttl_fetches_the_card_before_every_call() {
    let a2a = a2a("cert_spki", "0s");
    for round in 0..3 {
        let (s, out) = looked(&a2a, NOW + round, plane::DISTRUST_NONE);
        assert_call_sent(&out);
        assert_eq!(s.look.as_ref().map(|l| l.step), Some(Step::Passed));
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

#[test]
fn native_sse_discards_incomplete_eof_but_whole_json_survives() {
    let mut call = super::Call {
        op: crate::proto::Op::Stream,
        ids: Some(crate::task::Ids::fresh("ours".into())),
        withheld: b"data: {\"id\":\"far\",\"status\":{\"state\":\"completed\"}}\n".to_vec(),
        ..Default::default()
    };
    let mut out = Reply::new();
    super::relay_withheld(0, &mut call, &mut out).expect("EOF");
    assert!(out.as_bytes().is_empty());
    assert!(call.ids.as_ref().unwrap().far.is_none());
    call.op = crate::proto::Op::Send;
    call.withheld = br#"{"kind":"message","messageId":"m","parts":[]}"#.to_vec();
    super::relay_withheld(0, &mut call, &mut out).expect("whole JSON");
    assert!(Records::new(out.as_bytes())
        .flatten()
        .any(|r| r.tag == tag::BODY));
}

const CACHE_RPC: &[u8] =
    br#"{"supportedInterfaces":[{"protocolBinding":"JSONRPC","protocolVersion":"1.0"}]}"#;
const CACHE_REST: &[u8] =
    br#"{"supportedInterfaces":[{"protocolBinding":"HTTP+JSON","protocolVersion":"1.0"}]}"#;

// Prepare both looks before resolving either: host callbacks from separate requests can interleave.
fn cache_waiting(a2a: &A2a, now: u64, card: &[u8]) -> Call {
    let mut s = entitling(now);
    gate(a2a, &mut s);
    gate_answer(a2a, &mut s, plane::DISTRUST_NONE);
    assert!(s.look.is_some());
    card_arrives(a2a, &mut s, 200, card, &reference);
    s
}

fn cache_pass(a2a: &A2a, s: &mut Call) {
    a2a.core_answer(
        s,
        plane::P_TRUST,
        &trust(CHECK_RESIGHTED, plane::DISTRUST_NONE),
        &mut Reply::new(),
        &not_hashed,
    )
    .expect("passing trust callback");
}

fn cache_reused(a2a: &A2a, now: u64) -> Call {
    let mut s = entitling(now);
    gate(a2a, &mut s);
    gate_answer(a2a, &mut s, plane::DISTRUST_NONE);
    assert!(s.look.is_none(), "the snapshot remains within its TTL");
    s
}

fn cache_probe(a2a: &A2a, now: u64, card: &[u8]) {
    let mut s = Call {
        agent: Some("vendor".into()),
        now_ns: now,
        stage: Stage::Forwarded,
        look: Some(Look::probe(Mechanism::CertSpki)),
        ..Call::default()
    };
    let out = card_arrives(a2a, &mut s, 200, card, &reference);
    assert_eq!(tags(&out), vec![tag::SIGHT]);
    assert_eq!(s.look.as_ref().unwrap().step, Step::Done);
}

#[test]
fn older_successful_look_cannot_replace_newer_cached_interfaces() {
    let a2a = a2a("cert_spki", "5s");
    let mut old = cache_waiting(&a2a, NOW, CACHE_RPC);
    let mut new = cache_waiting(&a2a, NOW + SECOND, CACHE_REST);
    cache_pass(&a2a, &mut new);
    cache_pass(&a2a, &mut old);
    assert_eq!(
        old.far,
        Some(crate::leg::Leg::new(Binding::JsonRpc, true)),
        "the older request still uses its own verified card"
    );
    assert_eq!(verified(&a2a), NOW + SECOND);
    assert_eq!(
        cache_reused(&a2a, NOW + 2 * SECOND).far,
        Some(crate::leg::Leg::new(Binding::Rest, true))
    );
}

#[test]
fn probes_publish_the_same_ordered_cache_snapshot_as_calls() {
    let a2a = a2a("cert_spki", "5s");
    let mut new = cache_waiting(&a2a, NOW + SECOND, CACHE_REST);
    cache_pass(&a2a, &mut new);
    cache_probe(&a2a, NOW, CACHE_RPC);
    assert_eq!(
        cache_reused(&a2a, NOW + 2 * SECOND).far,
        Some(crate::leg::Leg::new(Binding::Rest, true))
    );
    cache_probe(&a2a, NOW + 3 * SECOND, CACHE_RPC);
    assert_eq!(verified(&a2a), NOW + 3 * SECOND);
    assert_eq!(
        cache_reused(&a2a, NOW + 4 * SECOND).far,
        Some(crate::leg::Leg::new(Binding::JsonRpc, true))
    );
}

#[test]
fn zero_rollback_and_tied_look_times_never_replace_a_valid_snapshot() {
    for candidate in [0, NOW - SECOND, NOW] {
        let a2a = a2a("cert_spki", "5s");
        // These requests began before either completed, including an equal clock reading.
        let mut candidate_call = cache_waiting(&a2a, candidate, CACHE_RPC);
        let mut first = cache_waiting(&a2a, NOW, CACHE_REST);
        cache_pass(&a2a, &mut first);
        cache_pass(&a2a, &mut candidate_call);
        cache_probe(&a2a, candidate, CACHE_RPC);
        assert_eq!(verified(&a2a), NOW);
        assert_eq!(
            cache_reused(&a2a, NOW + SECOND).far,
            Some(crate::leg::Leg::new(Binding::Rest, true)),
            "candidate {candidate}"
        );
        for now in [0, NOW - SECOND, NOW + 5 * SECOND] {
            let mut due = entitling(now);
            gate(&a2a, &mut due);
            gate_answer(&a2a, &mut due, plane::DISTRUST_NONE);
            assert!(
                due.look.is_some(),
                "clock failure, rollback and expiry force a look"
            );
        }
    }
}

#[test]
fn zero_clock_probe_does_not_create_a_reusable_snapshot() {
    let a2a = a2a("cert_spki", "5s");
    cache_probe(&a2a, 0, CACHE_RPC);
    assert_eq!(verified(&a2a), 0);
    let mut s = entitling(NOW);
    gate(&a2a, &mut s);
    gate_answer(&a2a, &mut s, plane::DISTRUST_NONE);
    assert!(s.look.is_some());
}
