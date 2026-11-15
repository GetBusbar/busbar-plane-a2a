// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Admin `connect` verb: fetches one agent's card via `W_SIGHT`, verifies it per pin policy,
//! sights its digest to core's trust book, and returns the fingerprint/state report (approval is core's admin API).

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::{CryptoErr, Digest, Hash, HostExt};
use busbar_plugin_sdk::json::{self as sdk_json, json as sdk_json_value};
use busbar_plugin_sdk::plane;
use busbar_plugin_sdk::spans::{resolve_pointer, Resolved};
use busbar_plugin_sdk::typed::plane::{Answer, Answers, Sink, Staged};

use crate::card_verify::{self, Asked};
use crate::migrate::Mechanism;
use crate::wire::OutSink;

pub(crate) const AUDIT_ACTION: &str = "a2a.connect";
pub(crate) const CARD_PATH: &str = "/.well-known/agent-card.json";
pub(crate) const CARD_MAX: usize = 256 * 1024;
pub(crate) const ITEM: &str = "card";
const CHECK: u32 = 1;
const CHECK_VERIFY: u32 = 2;
const ERROR: &str = "error";

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Stage {
    #[default]
    Fetching,
    Verifying,
    Sighted,
}

#[derive(Debug, Default)]
pub(crate) struct Connect {
    agent: String,
    status: u16,
    card: Vec<u8>,
    report_card: sdk_json::Value,
    over: bool,
    digest: Option<[u8; 32]>,
    pin: Mechanism,
    stage: Stage,
}

pub(crate) fn agent_of(path: &str) -> Option<&str> {
    let (_, rest) = path.split_once("/agents/")?;
    let name = rest.strip_suffix("/connect")?;
    (!name.is_empty() && !name.contains('/')).then_some(name)
}

// Hashes via the host's FIPS-switchable crypto facade so the plane links no crypto crate.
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

fn state_word(verdict: u32) -> &'static str {
    match verdict {
        plane::DISTRUST_NONE => "approved",
        plane::DISTRUST_CHANGED | plane::DISTRUST_QUARANTINED => "quarantined",
        _ => "pending",
    }
}

fn pin_word(pin: Mechanism) -> &'static str {
    match pin {
        Mechanism::JwsIssuerKey => "jws_issuer_key",
        Mechanism::CertSpki => "cert_spki",
        Mechanism::Mtls => "mtls",
        Mechanism::Unpinned => "unpinned",
    }
}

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

/// Finds `TRUST_ANS` for `check` and returns `(verdict, nested)`.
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
    /// Emits `FORWARD` pinned to `agent` tagged as a sighting fetch (`W_SIGHT`).
    pub(crate) fn start(out: &mut dyn OutSink, agent: &str) -> Result<Connect, Fail> {
        crate::wire::forward(out, agent, false)?;
        out.fact(plane::W_SIGHT, 1)?;
        Ok(Connect {
            agent: agent.to_owned(),
            ..Connect::default()
        })
    }

    /// Configures the pin that the fetched card must verify against.
    pub(crate) fn pinned(mut self, pin: Mechanism) -> Connect {
        self.pin = pin;
        self
    }

    pub(crate) fn agent(&self) -> &str {
        &self.agent
    }

    /// Encodes exchange 0 to fetch the agent card at `base` + `CARD_PATH`.
    pub(crate) fn encode(&mut self, base: &str, out: &mut dyn OutSink) -> Result<(), Fail> {
        self.status = 0;
        self.card.clear();
        self.report_card = sdk_json::Value::default();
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

    pub(crate) fn head(&mut self, status: u16) {
        self.status = status;
    }

    pub(crate) fn body(&mut self, bytes: &[u8]) {
        let room = CARD_MAX.saturating_sub(self.card.len());
        if bytes.len() > room {
            self.over = true;
        }
        self.card.extend_from_slice(&bytes[..bytes.len().min(room)]);
    }

    // Returns `Ok(None)` when awaiting core's trust verdict/state, or `Ok(Some((status, body)))` if complete.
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
        let first_iface = parsed
            .get("supportedInterfaces")
            .and_then(|value| value.as_array())
            .and_then(|ifaces| ifaces.first());
        let iface_field = |name: &str| {
            first_iface
                .and_then(|iface| iface.get(name))
                .and_then(|value| value.as_str())
        };
        self.report_card = sdk_json_value!({
            "name": field("name"),
            "version": field("version"),
            "protocolVersion": field("protocolVersion").or_else(|| iface_field("protocolVersion")),
            "url": field("url").or_else(|| iface_field("url")),
        });
        match self.pin {
            // Unpinned has no root to approve: never sight, report fingerprint as pending.
            Mechanism::Unpinned => {
                self.digest = Some(sha256(&self.card)?);
                Ok(Some((200, self.report("pending", None))))
            }
            // Core's TLS dial already verified the pinned connection key.
            Mechanism::CertSpki | Mechanism::Mtls => {
                self.sight(out, sha256(&self.card)?)?;
                Ok(None)
            }
            Mechanism::JwsIssuerKey => {
                match card_verify::ask(out, &self.agent, &self.card, &parsed, CHECK_VERIFY)? {
                    Asked::Put => {
                        self.stage = Stage::Verifying;
                        Ok(None)
                    }
                    Asked::Refused(why) => Ok(Some((200, self.report(ERROR, Some(why))))),
                }
            }
        }
    }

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

    pub(crate) fn trust(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        match self.stage {
            Stage::Fetching => None,
            Stage::Verifying => {
                let (verdict, named) = answer_to(bytes, CHECK_VERIFY)?;
                (verdict != plane::SIGNED_VERIFIED)
                    .then(|| self.report(ERROR, Some(&verdict_failure(verdict, named.as_bytes()))))
            }
            Stage::Sighted => self.state(bytes),
        }
    }

    fn state(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        let digest = self.digest.as_ref()?;
        let (agent_verdict, items) = answer_to(bytes, CHECK)?;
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
        // Drift check: an approval for a different digest quarantines this card.
        let state = match approved {
            Some(approved) if &approved != digest => "quarantined",
            _ => state_word(verdict),
        };
        Some(self.report(state, None))
    }

    fn report(&self, state: &str, failure: Option<&str>) -> Vec<u8> {
        let body = sdk_json_value!({
            "agent": self.agent,
            "fingerprint": self.digest.as_ref().map(hex),
            "state": state,
            "pin_mechanism": pin_word(self.pin),
            "approvable": self.stage == Stage::Sighted,
            "failure": failure,
            "card": self.report_card,
        });
        sdk_json::to_vec(&body).unwrap_or_default()
    }

    /// What is answered when core gave up reaching the agent.
    pub(crate) fn unreached(&self, why: &str) -> (u16, Vec<u8>) {
        (502, self.failure(why))
    }

    fn failure(&self, why: &str) -> Vec<u8> {
        let body = sdk_json_value!({
            "error": { "code": "agent_unreachable", "message": why },
            "agent": self.agent,
        });
        sdk_json::to_vec(&body).unwrap_or_default()
    }
}

/// Whether an answer of this verb says the card was not read, for its audit row. A card that awaits approval was.
pub(crate) fn failed(status: u16, report: &[u8]) -> bool {
    !(200..300).contains(&status)
        || matches!(
            resolve_pointer(report, "/state"),
            Resolved::Found(span) if span.of(report) == b"\"error\""
        )
}

pub(crate) fn unknown(agent: &str) -> Vec<u8> {
    let body = sdk_json_value!({
        "error": {
            "code": "unknown_resource",
            "message": format!("no agent named `{agent}` is registered"),
        },
    });
    sdk_json::to_vec(&body).unwrap_or_default()
}

#[cfg(test)]
#[path = "tests/connect_tests.rs"]
mod tests;
