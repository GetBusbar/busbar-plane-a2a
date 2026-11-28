// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `connect` admin verb: fetch one registered agent's card, have core verify it against the
//! operator's out-of-band root, tell core's trust book what was seen, and report the card's
//! fingerprint and what the trust book says of it. It approves nothing: approving a fingerprint is
//! the operator's second act, on core's admin API (the trust book is core's; approve is never a
//! plane verb, IF 12.14).
//!
//! The sequence, one admin request:
//! 1. `request`: FORWARD pinned to the agent (`W_UPSTREAM`), stated as the operator's sighting
//!    fetch (`W_SIGHT`). Core dials it as it dials any call to that agent (the configured url, pin,
//!    client identity and credential are core's), but as a sighting (`TGT_SIGHT`): an agent the
//!    trust book holds and the operator has not approved yet is reached for its card, in one plain
//!    HTTP request and reply. Without `W_SIGHT` an unapproved agent is refused, like any call to it.
//! 2. `upstream`: exchange 0 is `GET <base>/.well-known/agent-card.json`.
//! 3. `piece(FROM_UPSTREAM)`: the card is held (up to [`CARD_MAX`]); nothing is relayed.
//! 4. after checking that the card is a JSON object, proceed by the agent's pin (docs/a2a.md "What Busbar verifies"):
//!    - `jws_issuer_key`: TRUST(TRUST_VERIFY) and nothing else ([`crate::card_verify`]); only a
//!      `SIGNED_VERIFIED` answer goes on to step 5. Any other verdict, or a card with no
//!      signatures, is a failed sighting: nothing is sighted and the report is `error` with its
//!      `failure`.
//!    - `cert_spki`, `mtls`: core's dial held the connection to the pinned key: on to step 5.
//!    - `unpinned`: there is no root, so nothing to approve: never sighted, reported `pending` and
//!      not approvable.
//! 5. SIGHT (the agent offered one item, `card`, with this digest) and TRUST(TRUST_STATE).
//! 6. `piece(FROM_CORE, P_TRUST)`: the report is answered.

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::{CryptoErr, Digest, Hash, Host, HostExt};
use busbar_plugin_sdk::plane::{self, tag, SightRec, TrustAns, TrustItemState, TrustRec};
use busbar_plugin_sdk::records::{tag as generic, Records, Reply, Writer};
use sonic_rs::JsonValueTrait;

use crate::card_verify::{self, Asked};
use crate::migrate::Mechanism;

/// The audit action of the verb.
pub(crate) const AUDIT_ACTION: &str = "a2a.connect";
/// The protocol's discovery path under an agent's endpoint.
pub(crate) const CARD_PATH: &str = "/.well-known/agent-card.json";
/// The most of a card the verb holds. A larger card is reported, not fingerprinted.
pub(crate) const CARD_MAX: usize = 256 * 1024;
/// The one item an agent offers the trust book: its card.
pub(crate) const ITEM: &str = "card";
/// The `check` word of the verb's TRUST(TRUST_STATE) intent.
const CHECK: u32 = 1;
/// The `check` word of the verb's TRUST(TRUST_VERIFY) intent.
const CHECK_VERIFY: u32 = 2;
/// The report's state for a card that failed verification (a failed sighting).
const ERROR: &str = "error";

/// Where a connect stands with core.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Nothing asked of core yet (or nothing will be).
    #[default]
    Fetching,
    /// TRUST(TRUST_VERIFY) stated; its verdict is owed.
    Verifying,
    /// SIGHT and TRUST(TRUST_STATE) stated; the trust book's word is owed.
    Sighted,
}

/// A connect in progress (one per admin request).
#[derive(Debug, Default)]
pub(crate) struct Connect {
    agent: String,
    status: u16,
    card: Vec<u8>,
    /// The discovery fields displayed in the eventual report.
    report_card: sonic_rs::Value,
    /// The card ran past [`CARD_MAX`].
    over: bool,
    /// The card's fingerprint, taken only once it may be sighted.
    digest: Option<[u8; 32]>,
    /// The agent's configured pin. `None`: the verb was not told it, and the card is held to the
    /// strictest, a signature verified against core's root.
    pin: Option<Mechanism>,
    stage: Stage,
}

/// The agent a connect path names: `/agents/<name>/connect`, relative to the admin ops mount.
pub(crate) fn agent_of(path: &str) -> Option<&str> {
    // The verb arrives relative to the admin ops mount or under it: the name is the segment
    // after the first `/agents/`.
    let (_, rest) = path.split_once("/agents/")?;
    let name = rest.strip_suffix("/connect")?;
    (!name.is_empty() && !name.contains('/')).then_some(name)
}

/// The SHA-256 of a card through the host's crypto (IF 5.1 `digest`): the plane names no crypto
/// crate, so the fingerprint comes from the one FIPS-switchable facade the host links. A host
/// that cannot hash fails the verb; a digest of any other length is a host bug (`Rng`). The host writes into
/// the plane's own buffer (INTERFACE-MOVE row 22, DIGEST-INTO): no digest is returned by value.
pub(crate) fn sha256(h: &Host, card: &[u8]) -> Result<[u8; 32], Fail> {
    let mut digest = Digest::empty();
    h.digest_into(Hash::Sha256, card, &mut digest)?;
    <[u8; 32]>::try_from(digest.as_slice()).map_err(|_| Fail::from(CryptoErr::Rng))
}

fn hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    out
}

/// The word the report states for the trust book's verdict on the card: one of the documented
/// states (pending, approved, quarantined, suspended, error).
fn state_word(verdict: u32) -> &'static str {
    match verdict {
        plane::DISTRUST_NONE => "approved",
        // A card that drifted from its approval is quarantined.
        plane::DISTRUST_CHANGED | plane::DISTRUST_QUARANTINED => "quarantined",
        // Seen and not approved, or not yet known to the book: the operator's approval is owed.
        _ => "pending",
    }
}

/// The pin mechanism's word, as the registration spells it.
fn pin_word(pin: Mechanism) -> &'static str {
    match pin {
        Mechanism::JwsIssuerKey => "jws_issuer_key",
        Mechanism::CertSpki => "cert_spki",
        Mechanism::Mtls => "mtls",
        Mechanism::Unpinned => "unpinned",
    }
}

/// The report's `failure` for a TRUST_VERIFY verdict other than `SIGNED_VERIFIED`, naming the
/// verdict. `named`: the algorithm or critical member the signature named (core-cut).
fn verdict_failure(verdict: u32, named: &[u8]) -> String {
    let (word, why) = match verdict {
        plane::SIGNED_NONE => ("none", "core found no signature on the card"),
        plane::SIGNED_TOO_MANY => (
            "too_many",
            "the card carries more signatures than core checks",
        ),
        plane::SIGNED_MALFORMED_HEADER => (
            "malformed_header",
            "a signature's protected header is malformed",
        ),
        plane::SIGNED_ALGORITHM => (
            "algorithm",
            "a signature names an algorithm the agent's root does not verify",
        ),
        plane::SIGNED_CRITICAL => (
            "critical",
            "a signature names a critical member core does not understand",
        ),
        plane::SIGNED_MALFORMED_SIGNATURE => ("malformed_signature", "a signature is malformed"),
        plane::SIGNED_NOT_BY_ROOT => (
            "not_by_root",
            "the card is not signed by the agent's out-of-band root",
        ),
        plane::SIGNED_MALFORMED_ROOT => (
            "malformed_root",
            "core holds no usable out-of-band root for the agent",
        ),
        _ => (
            "unknown",
            "core answered a verdict this plane does not know",
        ),
    };
    let mut failure = format!("the card's signature was not verified ({word}): {why}");
    if matches!(verdict, plane::SIGNED_ALGORITHM | plane::SIGNED_CRITICAL) && !named.is_empty() {
        failure.push_str(": ");
        failure.push_str(&String::from_utf8_lossy(named));
    }
    failure
}

/// Core's TRUST_ANS under `check` in `bytes`: its verdict and tail.
fn answer_to(bytes: &[u8], check: u32) -> Option<(u32, &[u8])> {
    Records::new(bytes)
        .flatten()
        .filter(|rec| rec.tag == tag::TRUST_ANS)
        .filter_map(|rec| rec.pod_tail::<TrustAns>().ok())
        .find(|(ans, _)| ans.check == check)
        .map(|(ans, tail)| (ans.verdict, tail))
}

impl Connect {
    /// Begin: FORWARD pinned to `agent`, stated as the operator's sighting fetch (`W_SIGHT`).
    pub(crate) fn start<W: Writer>(out: &mut W, agent: &str) -> Result<Connect, Fail> {
        crate::wire::forward(out, agent, false)?;
        out.put_fact(plane::W_SIGHT, 1)?;
        Ok(Connect {
            agent: agent.to_owned(),
            ..Connect::default()
        })
    }

    /// The agent's configured pin: it decides what the card must prove before it is sighted.
    pub(crate) fn pinned(mut self, pin: Mechanism) -> Connect {
        self.pin = Some(pin);
        self
    }

    pub(crate) fn agent(&self) -> &str {
        &self.agent
    }

    /// Exchange 0: fetch the card afresh. `base` is the agent's configured base path.
    pub(crate) fn encode<W: Writer>(&mut self, base: &str, out: &mut W) -> Result<(), Fail> {
        self.status = 0;
        self.card.clear();
        self.report_card = sonic_rs::Value::default();
        self.over = false;
        let mut path = String::with_capacity(base.len() + CARD_PATH.len());
        path.push_str(base.trim_end_matches('/'));
        path.push_str(CARD_PATH);
        out.put_text(generic::H_METHOD, "GET")?;
        out.put_text(generic::H_PATH, &path)?;
        out.put_pair(generic::PAIR, "accept", b"application/json")?;
        out.put(tag::UP_BODY, &[])?;
        Ok(())
    }

    /// The status the agent answered the fetch with.
    pub(crate) fn head(&mut self, status: u16) {
        self.status = status;
    }

    /// One piece of the card.
    pub(crate) fn body(&mut self, bytes: &[u8]) {
        let room = CARD_MAX.saturating_sub(self.card.len());
        if bytes.len() > room {
            self.over = true;
        }
        self.card.extend_from_slice(&bytes[..bytes.len().min(room)]);
    }

    /// The card has ended. A card that was fetched whole and is a JSON object is put to core by the
    /// agent's pin (`Ok(None)`: the report follows core's answer, [`Connect::answer`]); anything
    /// else is reported now (`Ok(Some(status, body))`). `sha256` hashes the card (the host's,
    /// [`sha256`]); it is called only for a card that is sighted or unpinned, and when it fails
    /// nothing is told to the trust book.
    pub(crate) fn finish<W: Writer>(
        &mut self,
        out: &mut W,
        sha256: impl FnOnce(&[u8]) -> Result<[u8; 32], Fail>,
    ) -> Result<Option<(u16, Vec<u8>)>, Fail> {
        if !(200..300).contains(&self.status) {
            return Ok(Some((
                502,
                self.failure(&format!("the agent answered its card with {}", self.status)),
            )));
        }
        if self.over {
            return Ok(Some((
                502,
                self.failure("the agent's card is larger than a card may be"),
            )));
        }
        let parsed = match crate::json::parse(&self.card) {
            Ok(card) if card.is_object() => card,
            Ok(_) => return Ok(Some((502, self.failure(card_verify::NOT_OBJECT)))),
            Err(_) => return Ok(Some((502, self.failure(card_verify::NOT_JSON)))),
        };
        let field = |name: &str| parsed.get(name).and_then(|value| value.as_str());
        self.report_card = sonic_rs::json!({
            "name": field("name"),
            "version": field("version"),
            "protocolVersion": field("protocolVersion"),
            "url": field("url"),
        });
        match self.pin {
            // No root: nothing to approve, so nothing is sighted (core holds no sighting to
            // approve). The fingerprint is reported for the operator's information.
            Some(Mechanism::Unpinned) => {
                self.digest = Some(sha256(&self.card)?);
                Ok(Some((200, self.report("pending", None))))
            }
            // Core's dial held the connection to the pinned key: the card came from the agent.
            Some(Mechanism::CertSpki | Mechanism::Mtls) => {
                self.sight(out, sha256(&self.card)?)?;
                Ok(None)
            }
            // A signature against core's root, first and alone.
            Some(Mechanism::JwsIssuerKey) | None => {
                match card_verify::ask(out, &self.agent, &self.card, &parsed, CHECK_VERIFY)? {
                    Asked::Put => {
                        self.stage = Stage::Verifying;
                        Ok(None)
                    }
                    // A card with no signatures is a failed sighting without asking.
                    Asked::Refused(why) => Ok(Some((200, self.report(ERROR, Some(why))))),
                }
            }
        }
    }

    /// SIGHT: this plane saw the agent offer its card with this digest (a digest that drifts from
    /// the approved one quarantines the agent in the trust book); then TRUST(TRUST_STATE).
    fn sight<W: Writer>(&mut self, out: &mut W, digest: [u8; 32]) -> Result<(), Fail> {
        self.digest = Some(digest);
        let mut tail = Reply::new();
        tail.put_text(tag::TR_PARTY, &self.agent)?;
        tail.put(tag::TR_CATALOG, &digest)?;
        tail.put_pair(tag::TR_ITEM, ITEM, &digest)?;
        out.put_pod_tail(tag::SIGHT, &SightRec { flags: 0, _r: 0 }, tail.as_bytes())?;
        let mut party = Reply::new();
        party.put_text(tag::TR_PARTY, &self.agent)?;
        out.put_pod_tail(
            tag::TRUST,
            &TrustRec {
                check: CHECK,
                op: plane::TRUST_STATE,
            },
            party.as_bytes(),
        )?;
        self.stage = Stage::Sighted;
        Ok(())
    }

    /// Core's answer (`piece(FROM_CORE, P_TRUST)`). A `SIGNED_VERIFIED` verdict on the card goes on
    /// to SIGHT and TRUST(TRUST_STATE) (`Ok(None)`: the report follows); otherwise the report
    /// when these records end the verb ([`Connect::trust`]). `sha256` as in [`Connect::finish`].
    pub(crate) fn answer<W: Writer>(
        &mut self,
        out: &mut W,
        bytes: &[u8],
        sha256: impl FnOnce(&[u8]) -> Result<[u8; 32], Fail>,
    ) -> Result<Option<Vec<u8>>, Fail> {
        if self.stage == Stage::Verifying
            && answer_to(bytes, CHECK_VERIFY)
                .is_some_and(|(verdict, _)| verdict == plane::SIGNED_VERIFIED)
        {
            self.sight(out, sha256(&self.card)?)?;
            return Ok(None);
        }
        Ok(self.trust(bytes))
    }

    /// The report core's answer ends the verb with. `None`: these records hold no such answer
    /// (a `SIGNED_VERIFIED` verdict does not end it: [`Connect::answer`] goes on).
    pub(crate) fn trust(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        match self.stage {
            Stage::Fetching => None,
            Stage::Verifying => {
                let (verdict, named) = answer_to(bytes, CHECK_VERIFY)?;
                // A failed verification is a failed sighting: it serves nothing.
                (verdict != plane::SIGNED_VERIFIED)
                    .then(|| self.report(ERROR, Some(&verdict_failure(verdict, named))))
            }
            Stage::Sighted => self.state(bytes),
        }
    }

    /// The report of a TRUST_STATE answer on the sighted card.
    fn state(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        let digest = self.digest.as_ref()?;
        let (agent_verdict, tail) = answer_to(bytes, CHECK)?;
        // The card's own verdict when the book lists it; else the agent's.
        let mut verdict = agent_verdict;
        let mut approved: Option<[u8; 32]> = None;
        for item in Records::new(tail).flatten() {
            if item.tag != tag::TR_ITEM_STATE {
                continue;
            }
            let Ok((head, tail)) = item.pod_tail::<TrustItemState>() else {
                continue;
            };
            let Some(name) = usize::try_from(head.name_len)
                .ok()
                .and_then(|n| tail.get(..n))
            else {
                continue;
            };
            if name != ITEM.as_bytes() {
                continue;
            }
            verdict = head.verdict;
            if head.flags & plane::TS_APPROVED != 0 {
                approved = tail
                    .get(name.len()..name.len() + 32)
                    .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok());
            }
        }
        // An approval of another digest is not an approval of this card: it drifted.
        let state = match approved {
            Some(approved) if &approved != digest => "quarantined",
            _ => state_word(verdict),
        };
        Some(self.report(state, None))
    }

    /// The agent connect report: `fingerprint` once the card may be
    /// fingerprinted, `approvable` only for a sighted card, `failure` for a failed sighting.
    fn report(&self, state: &str, failure: Option<&str>) -> Vec<u8> {
        let body = sonic_rs::json!({
            "agent": self.agent,
            "fingerprint": self.digest.as_ref().map(hex),
            "state": state,
            "pin_mechanism": self.pin.map(pin_word),
            "approvable": self.stage == Stage::Sighted,
            "failure": failure,
            "card": self.report_card,
        });
        sonic_rs::to_vec(&body).unwrap_or_default()
    }

    fn failure(&self, why: &str) -> Vec<u8> {
        let body = sonic_rs::json!({
            "error": { "code": "agent_unreachable", "message": why },
            "agent": self.agent,
        });
        sonic_rs::to_vec(&body).unwrap_or_default()
    }
}

/// The answer to a connect that names no registered agent: the admin envelope's 404.
pub(crate) fn unknown(agent: &str) -> Vec<u8> {
    let body = sonic_rs::json!({
        "error": {
            "code": "unknown_resource",
            "message": format!("no agent named `{agent}` is registered"),
        },
    });
    sonic_rs::to_vec(&body).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrate::Mechanism;

    /// The reference SHA-256 the unit tests hash with in place of the host's (`ring`, a
    /// dev-dependency only): the known answer below pins the bytes the plane hashes.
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
    const SIGNED: &[u8] = br#"{"version":"1.0","name":"Billing","signatures":[{"protected":"e30","signature":"c2ln"}]}"#;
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
}
