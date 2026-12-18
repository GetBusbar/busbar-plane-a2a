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
use busbar_plugin_sdk::host::{CryptoErr, Digest, Hash, HostExt};
use busbar_plugin_sdk::plane;
use busbar_plugin_sdk::typed::plane::{Answer, Answers, Sink, Staged};
use sonic_rs::JsonValueTrait;

use crate::card_verify::{self, Asked};
use crate::migrate::Mechanism;
use crate::wire::OutSink;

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
pub(crate) fn sha256(h: &impl HostExt, card: &[u8]) -> Result<[u8; 32], Fail> {
    let mut digest = Digest::empty();
    h.digest_into(Hash::Sha256, card, &mut digest)?;
    <[u8; 32]>::try_from(digest.as_slice()).map_err(|_| Fail::from(CryptoErr::Rng))
}

pub(crate) fn hex(digest: &[u8; 32]) -> String {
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
fn answer_to(bytes: &[u8], check: u32) -> Option<(u32, Answers<'_>)> {
    Answers::new(bytes)
        .flatten()
        .find_map(|answer| match answer {
            Answer::TrustAns {
                check: at,
                verdict,
                nested,
            } if at == check => Some((verdict, nested)),
            _ => None,
        })
}

impl Connect {
    /// Begin: FORWARD pinned to `agent`, stated as the operator's sighting fetch (`W_SIGHT`).
    pub(crate) fn start(out: &mut dyn OutSink, agent: &str) -> Result<Connect, Fail> {
        crate::wire::forward(out, agent, false)?;
        out.fact(plane::W_SIGHT, 1)?;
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
    pub(crate) fn encode(&mut self, base: &str, out: &mut dyn OutSink) -> Result<(), Fail> {
        self.status = 0;
        self.card.clear();
        self.report_card = sonic_rs::Value::default();
        self.over = false;
        let mut path = String::with_capacity(base.len() + CARD_PATH.len());
        path.push_str(base.trim_end_matches('/'));
        path.push_str(CARD_PATH);
        out.method("GET")?;
        out.path(&path)?;
        out.pair("accept", b"application/json")?;
        out.up_body(&[])?;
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
    pub(crate) fn finish(
        &mut self,
        out: &mut dyn OutSink,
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
    fn sight(&mut self, out: &mut dyn OutSink, digest: [u8; 32]) -> Result<(), Fail> {
        self.digest = Some(digest);
        let mut tail = Staged::new();
        tail.tr_party(&self.agent)?;
        tail.tr_catalog(&digest)?;
        tail.tr_item(ITEM, &digest)?;
        out.sight(0, &tail)?;
        let mut party = Staged::new();
        party.tr_party(&self.agent)?;
        out.trust(CHECK, plane::TRUST_STATE, &party)?;
        self.stage = Stage::Sighted;
        Ok(())
    }

    /// Core's answer (`piece(FROM_CORE, P_TRUST)`). A `SIGNED_VERIFIED` verdict on the card goes on
    /// to SIGHT and TRUST(TRUST_STATE) (`Ok(None)`: the report follows); otherwise the report
    /// when these records end the verb ([`Connect::trust`]). `sha256` as in [`Connect::finish`].
    pub(crate) fn answer(
        &mut self,
        out: &mut dyn OutSink,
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
                    .then(|| self.report(ERROR, Some(&verdict_failure(verdict, named.as_bytes()))))
            }
            Stage::Sighted => self.state(bytes),
        }
    }

    /// The report of a TRUST_STATE answer on the sighted card.
    fn state(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        let digest = self.digest.as_ref()?;
        let (agent_verdict, items) = answer_to(bytes, CHECK)?;
        // The card's own verdict when the book lists it; else the agent's.
        let mut verdict = agent_verdict;
        let mut approved: Option<[u8; 32]> = None;
        for item in items.flatten() {
            let Answer::TrustItem {
                verdict: item_verdict,
                flags,
                name,
                digests,
            } = item
            else {
                continue;
            };
            if name != ITEM.as_bytes() {
                continue;
            }
            verdict = item_verdict;
            if flags & plane::TS_APPROVED != 0 {
                approved = digests
                    .get(..32)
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
#[path = "tests/connect_tests.rs"]
mod tests;
