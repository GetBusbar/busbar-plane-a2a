// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::migrate::Mechanism;
use crate::sunk::Sunk as Reply;
use busbar_plugin_sdk::plane::{tag, TrustAns, TrustItemState, TrustRec};
use busbar_plugin_sdk::records::{Records, Writer};

/// The reference SHA-256 the unit tests hash with in place of the host's (pure-std test
/// helper, zero crypto crates): the known answer below pins the bytes the plane hashes.
fn reference(card: &[u8]) -> Result<[u8; 32], Fail> {
    let digest = ring::digest::digest(&ring::digest::SHA256, card);
    <[u8; 32]>::try_from(digest.as_ref()).map_err(|_| Fail::from(CryptoErr::Rng))
}

/// A card that is not sighted is never hashed.
fn not_hashed(_: &[u8]) -> Result<[u8; 32], Fail> {
    panic!("a card that is not sighted is hashed")
}

#[test]
fn the_path_names_one_agent() {
    assert_eq!(agent_of("/agents/billing/connect"), Some("billing"));
    assert_eq!(
        agent_of("/api/v1/admin/agents/billing/connect"),
        Some("billing")
    );
    assert_eq!(agent_of("/agents/agents/connect"), Some("agents"));
    assert_eq!(agent_of("/agents//connect"), None);
    assert_eq!(agent_of("/agents/a/b/connect"), None);
    assert_eq!(agent_of("/agents/billing"), None);
    assert_eq!(agent_of("/health"), None);
}

#[test]
fn a_card_past_the_bound_is_not_fingerprinted() {
    let mut connect = Connect {
        agent: "billing".into(),
        ..Connect::default()
    };
    connect.head(200);
    connect.body(&vec![b' '; CARD_MAX]);
    connect.body(b"{}");
    let mut out = Reply::new();
    let (status, body) = connect.finish(&mut out, not_hashed).unwrap().unwrap();
    assert_eq!(status, 502);
    assert!(String::from_utf8(body).unwrap().contains("larger"));
    assert!(
        out.as_bytes().is_empty(),
        "nothing is told to the trust book"
    );
}

#[test]
fn a_new_fetch_uses_only_the_new_card_after_an_incomplete_attempt() {
    let oversized = vec![b' '; CARD_MAX + 1];
    let card = br#"{"name":"Billing","version":"1.0"}"#;
    let digest = reference(card).expect("card digest");
    for abandoned in [&b"{\"name\":\"Abandoned"[..], oversized.as_slice()] {
        let mut connect = Connect::start(&mut Reply::new(), "billing")
            .expect("starts")
            .pinned(Mechanism::CertSpki);
        connect.encode("/a2a", &mut Reply::new()).expect("fetch");
        connect.head(200);
        connect.body(abandoned);

        connect.encode("/a2a", &mut Reply::new()).expect("retry");
        assert_eq!(connect.status, 0, "the new head has yet to arrive");
        connect.head(200);
        connect.body(card);
        let mut out = Reply::new();
        assert_eq!(connect.finish(&mut out, reference).expect("finished"), None);
        assert_eq!(tags(out.as_bytes()), [tag::SIGHT, tag::TRUST]);
        assert_eq!(trust_intent(out.as_bytes()).0, plane::TRUST_STATE);
        let report = connect
            .trust(&state_answer(plane::DISTRUST_NONE, Some(digest)))
            .expect("the report");
        let report = json(&report);
        assert_eq!(text(&report, "agent"), Some("billing"));
        assert_eq!(text(&report, "pin_mechanism"), Some("cert_spki"));
        assert_eq!(text(&report, "fingerprint"), Some(hex(&digest).as_str()));
        assert_eq!(text(&report, "state"), Some("approved"));
    }
}

#[test]
fn a_card_that_was_not_served_is_reported_and_not_sighted() {
    let mut connect = Connect {
        agent: "billing".into(),
        ..Connect::default()
    };
    connect.head(404);
    connect.body(b"{}");
    let mut out = Reply::new();
    let (status, _) = connect.finish(&mut out, not_hashed).unwrap().unwrap();
    assert_eq!(status, 502);
    assert!(out.as_bytes().is_empty());
}

/// A connect for `billing` pinned by `pin` that has fetched `card` whole.
fn fetched(pin: Option<Mechanism>, card: &[u8]) -> Connect {
    let mut connect = Connect {
        agent: "billing".into(),
        pin,
        ..Connect::default()
    };
    connect.head(200);
    connect.body(card);
    connect
}

/// A signed-shaped card: what the plane hands core is the card without `signatures`.
const SIGNED: &[u8] =
    br#"{"version":"1.0","name":"Billing","signatures":[{"protected":"e30","signature":"c2ln"}]}"#;
const SIGNED_PAYLOAD: &[u8] = br#"{"name":"Billing","version":"1.0"}"#;

fn tags(bytes: &[u8]) -> Vec<u16> {
    Records::new(bytes).flatten().map(|rec| rec.tag).collect()
}

/// The one TRUST intent in `bytes`: its op and its tail.
fn trust_intent(bytes: &[u8]) -> (u32, Vec<(u16, Vec<u8>)>) {
    let rec = Records::new(bytes)
        .flatten()
        .find(|rec| rec.tag == tag::TRUST)
        .expect("a TRUST intent");
    let (head, tail) = rec.pod_tail::<TrustRec>().unwrap();
    let pieces = Records::new(tail)
        .flatten()
        .map(|piece| (piece.tag, piece.body.to_vec()))
        .collect();
    (head.op, pieces)
}

/// Core's TRUST_ANS under `check` with `verdict` and `tail`.
fn answer_of(check: u32, verdict: u32, tail: &[u8]) -> Vec<u8> {
    let mut out = Reply::new();
    out.put_pod_tail(tag::TRUST_ANS, &TrustAns { check, verdict }, tail)
        .unwrap();
    out.as_bytes().to_vec()
}

/// The TRUST_STATE answer for the card: `verdict`, approved at `approved` when given.
fn state_answer(verdict: u32, approved: Option<[u8; 32]>) -> Vec<u8> {
    let mut item_tail = ITEM.as_bytes().to_vec();
    let mut flags = 0;
    if let Some(approved) = approved {
        item_tail.extend_from_slice(&approved);
        flags |= plane::TS_APPROVED;
    }
    let mut items = Reply::new();
    items
        .put_pod_tail(
            tag::TR_ITEM_STATE,
            &TrustItemState {
                verdict,
                flags,
                name_len: 4,
                _r: 0,
            },
            &item_tail,
        )
        .unwrap();
    answer_of(CHECK, verdict, items.as_bytes())
}

fn json(report: &[u8]) -> sonic_rs::Value {
    sonic_rs::from_slice(report).unwrap()
}

fn text<'a>(report: &'a sonic_rs::Value, name: &str) -> Option<&'a str> {
    report.get(name).and_then(|value| value.as_str())
}

#[test]
fn an_invalid_card_is_rejected_before_hashing_or_sighting() {
    for pin in [
        None,
        Some(Mechanism::Unpinned),
        Some(Mechanism::CertSpki),
        Some(Mechanism::Mtls),
        Some(Mechanism::JwsIssuerKey),
    ] {
        for (card, expected) in [
            (b"[".as_slice(), card_verify::NOT_JSON),
            (b"[]".as_slice(), card_verify::NOT_OBJECT),
            (br#""closed""#.as_slice(), card_verify::NOT_OBJECT),
        ] {
            let mut connect = fetched(pin, card);
            let mut out = Reply::new();
            let (status, body) = connect.finish(&mut out, not_hashed).unwrap().unwrap();
            assert_eq!(status, 502);
            assert_eq!(text(&json(&body)["error"], "message"), Some(expected));
            assert!(out.as_bytes().is_empty());
        }
    }
}

#[test]
fn a_cert_spki_or_mtls_card_is_sighted_and_the_trust_book_asked() {
    for pin in [Mechanism::CertSpki, Mechanism::Mtls] {
        let mut connect = fetched(Some(pin), br#"{"name":"Billing","version":"1.0"}"#);
        let mut out = Reply::new();
        assert_eq!(connect.finish(&mut out, reference).unwrap(), None);
        assert_eq!(tags(out.as_bytes()), vec![tag::SIGHT, tag::TRUST]);
        assert_eq!(trust_intent(out.as_bytes()).0, plane::TRUST_STATE);
        let digest = connect.digest.unwrap();
        // The fingerprint is the SHA-256 of the card's bytes exactly as the agent sent them.
        let expected = "ba6e061c608500e1b13f8ee9b736e6a4ab0aa8d63b38ee2824a32812000fd358";
        assert_eq!(hex(&digest), expected);
    }
}

#[test]
fn a_jws_agents_card_is_put_to_verification_first_and_nothing_else() {
    let mut connect = fetched(Some(Mechanism::JwsIssuerKey), SIGNED);
    let mut out = Reply::new();
    assert_eq!(connect.finish(&mut out, not_hashed).unwrap(), None);
    assert_eq!(
        tags(out.as_bytes()),
        vec![tag::TRUST],
        "no SIGHT before the verdict"
    );
    let (op, pieces) = trust_intent(out.as_bytes());
    assert_eq!(op, plane::TRUST_VERIFY);
    assert_eq!(
        pieces,
        vec![
            (tag::TR_PARTY, b"billing".to_vec()),
            (tag::TR_PAYLOAD, SIGNED_PAYLOAD.to_vec()),
            (
                tag::TR_SIGNATURES,
                br#"[{"protected":"e30","signature":"c2ln"}]"#.to_vec()
            ),
        ]
    );
    assert_eq!(
        connect.digest, None,
        "no fingerprint is taken before the verdict"
    );
}

#[test]
fn an_agent_whose_pin_the_verb_was_not_told_is_held_to_verification() {
    let mut connect = fetched(None, SIGNED);
    let mut out = Reply::new();
    assert_eq!(connect.finish(&mut out, not_hashed).unwrap(), None);
    assert_eq!(tags(out.as_bytes()), vec![tag::TRUST]);
    assert_eq!(trust_intent(out.as_bytes()).0, plane::TRUST_VERIFY);
}

#[test]
fn a_jws_agents_unsigned_card_is_a_failed_sighting_without_asking() {
    let mut connect = fetched(Some(Mechanism::JwsIssuerKey), br#"{"name":"Billing"}"#);
    let mut out = Reply::new();
    let (status, body) = connect.finish(&mut out, not_hashed).unwrap().unwrap();
    assert_eq!(
        status, 200,
        "a card that could not be authenticated is still a 200"
    );
    assert!(
        out.as_bytes().is_empty(),
        "nothing is told to the trust book"
    );
    let report = json(&body);
    assert_eq!(text(&report, "state"), Some("error"));
    assert_eq!(text(&report, "failure"), Some(crate::card_verify::UNSIGNED));
    assert_eq!(text(&report, "fingerprint"), None);
}

#[test]
fn a_verdict_other_than_verified_is_an_error_and_nothing_is_sighted() {
    for verdict in [
        plane::SIGNED_NONE,
        plane::SIGNED_TOO_MANY,
        plane::SIGNED_MALFORMED_HEADER,
        plane::SIGNED_ALGORITHM,
        plane::SIGNED_CRITICAL,
        plane::SIGNED_MALFORMED_SIGNATURE,
        plane::SIGNED_NOT_BY_ROOT,
        plane::SIGNED_MALFORMED_ROOT,
        99,
    ] {
        let mut connect = fetched(Some(Mechanism::JwsIssuerKey), SIGNED);
        connect.finish(&mut Reply::new(), not_hashed).unwrap();
        let mut out = Reply::new();
        let report = connect
            .answer(
                &mut out,
                &answer_of(CHECK_VERIFY, verdict, b"HS256"),
                not_hashed,
            )
            .unwrap()
            .expect("the verb is answered");
        assert!(
            out.as_bytes().is_empty(),
            "verdict {verdict}: nothing is sighted"
        );
        let report = json(&report);
        assert_eq!(text(&report, "state"), Some("error"), "verdict {verdict}");
        let failure = text(&report, "failure").unwrap_or_default();
        assert!(
            !failure.is_empty(),
            "verdict {verdict}: the failure is named"
        );
        assert_eq!(text(&report, "fingerprint"), None, "verdict {verdict}");
        use sonic_rs::JsonValueTrait;
        assert_eq!(
            report.get("approvable").and_then(|v| v.as_bool()),
            Some(false)
        );
    }
    let mut connect = fetched(Some(Mechanism::JwsIssuerKey), SIGNED);
    connect.finish(&mut Reply::new(), not_hashed).unwrap();
    let report = connect
        .answer(
            &mut Reply::new(),
            &answer_of(CHECK_VERIFY, plane::SIGNED_NOT_BY_ROOT, &[]),
            not_hashed,
        )
        .unwrap()
        .unwrap();
    assert!(text(&json(&report), "failure")
        .unwrap_or_default()
        .contains("not_by_root"));
}

#[test]
fn a_verified_card_is_then_sighted_and_its_state_asked() {
    let mut connect = fetched(Some(Mechanism::JwsIssuerKey), SIGNED);
    connect.finish(&mut Reply::new(), not_hashed).unwrap();
    let mut out = Reply::new();
    let verified = answer_of(CHECK_VERIFY, plane::SIGNED_VERIFIED, &[]);
    assert_eq!(
        connect.answer(&mut out, &verified, reference).unwrap(),
        None
    );
    assert_eq!(tags(out.as_bytes()), vec![tag::SIGHT, tag::TRUST]);
    assert_eq!(trust_intent(out.as_bytes()).0, plane::TRUST_STATE);
    let digest = connect
        .digest
        .expect("the fingerprint is taken once verified");
    assert_eq!(digest, reference(SIGNED).unwrap());

    let report = connect
        .answer(
            &mut Reply::new(),
            &state_answer(plane::DISTRUST_NOT_APPROVED, None),
            not_hashed,
        )
        .unwrap()
        .expect("the report");
    let report = json(&report);
    assert_eq!(text(&report, "state"), Some("pending"));
    assert_eq!(text(&report, "fingerprint"), Some(hex(&digest).as_str()));
    use sonic_rs::JsonValueTrait;
    assert_eq!(
        report.get("approvable").and_then(|v| v.as_bool()),
        Some(true)
    );
}

#[test]
fn a_state_answer_while_verification_is_owed_is_not_a_report() {
    let mut connect = fetched(Some(Mechanism::JwsIssuerKey), SIGNED);
    connect.finish(&mut Reply::new(), not_hashed).unwrap();
    let mut out = Reply::new();
    let early = state_answer(plane::DISTRUST_NONE, None);
    assert_eq!(connect.answer(&mut out, &early, not_hashed).unwrap(), None);
    assert!(out.as_bytes().is_empty());
}

#[test]
fn an_unpinned_agent_is_never_sighted_and_reported_pending_not_approvable() {
    let mut connect = fetched(Some(Mechanism::Unpinned), SIGNED);
    let mut out = Reply::new();
    let (status, body) = connect.finish(&mut out, reference).unwrap().unwrap();
    assert_eq!(status, 200);
    assert!(
        !tags(out.as_bytes()).contains(&tag::SIGHT),
        "an unpinned card is never sighted"
    );
    assert!(out.as_bytes().is_empty());
    let report = json(&body);
    assert_eq!(text(&report, "state"), Some("pending"));
    use sonic_rs::JsonValueTrait;
    assert_eq!(
        report.get("approvable").and_then(|v| v.as_bool()),
        Some(false)
    );
}

#[test]
fn a_card_that_drifted_from_its_approval_reports_quarantined() {
    let mut connect = fetched(
        Some(Mechanism::CertSpki),
        br#"{"name":"Billing","version":"2.0"}"#,
    );
    connect.finish(&mut Reply::new(), reference).unwrap();
    let report = connect
        .answer(
            &mut Reply::new(),
            &state_answer(plane::DISTRUST_CHANGED, Some([7; 32])),
            not_hashed,
        )
        .unwrap()
        .expect("the report");
    assert_eq!(text(&json(&report), "state"), Some("quarantined"));
    // An approval of another digest is quarantine whatever verdict the book stated beside it.
    let mut connect = fetched(
        Some(Mechanism::CertSpki),
        br#"{"name":"Billing","version":"2.0"}"#,
    );
    connect.finish(&mut Reply::new(), reference).unwrap();
    let report = connect
        .answer(
            &mut Reply::new(),
            &state_answer(plane::DISTRUST_NONE, Some([7; 32])),
            not_hashed,
        )
        .unwrap()
        .unwrap();
    assert_eq!(text(&json(&report), "state"), Some("quarantined"));
}

#[test]
fn a_card_the_host_cannot_hash_is_not_sighted() {
    let mut connect = Connect {
        agent: "billing".into(),
        pin: Some(Mechanism::CertSpki),
        ..Connect::default()
    };
    connect.head(200);
    connect.body(br#"{"name":"Billing","version":"1.0"}"#);
    let mut out = Reply::new();
    let failed = connect.finish(&mut out, |_| Err(Fail::from(CryptoErr::Rng)));
    assert!(failed.is_err(), "the verb fails when the host cannot hash");
    assert!(
        out.as_bytes().is_empty(),
        "nothing is told to the trust book"
    );
    assert_eq!(connect.digest, None);
}

#[test]
fn the_report_states_the_trust_books_word() {
    assert_eq!(state_word(plane::DISTRUST_NONE), "approved");
    assert_eq!(state_word(plane::DISTRUST_NOT_APPROVED), "pending");
    assert_eq!(state_word(plane::DISTRUST_UNSIGHTED), "pending");
    assert_eq!(state_word(plane::DISTRUST_UNKNOWN), "pending");
    // A drift is quarantine: the documented states are pending|approved|quarantined|suspended|error.
    assert_eq!(state_word(plane::DISTRUST_CHANGED), "quarantined");
    assert_eq!(state_word(plane::DISTRUST_QUARANTINED), "quarantined");
}
