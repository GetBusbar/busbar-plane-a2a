// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `connect` admin verb: fetch one registered agent's card, tell core's trust book what was
//! seen, and report the card's fingerprint and what the trust book says of it. It approves
//! nothing: approving a fingerprint is the operator's second act, on core's admin API (the trust
//! book is core's; approve is never a plane verb, IF 12.14).
//!
//! The sequence, one admin request:
//! 1. `request`: FORWARD pinned to the agent (`W_UPSTREAM`). Core dials it as it dials any call to
//!    that agent: the configured url, pin, client identity and credential are core's.
//! 2. `upstream`: exchange 0 is `GET <base>/.well-known/agent-card.json`.
//! 3. `piece(FROM_UPSTREAM)`: the card is held (up to [`CARD_MAX`]); nothing is relayed.
//! 4. at the end of the card: SIGHT (the agent offered one item, `card`, with this digest) and
//!    TRUST(TRUST_STATE) for the agent.
//! 5. `piece(FROM_CORE, P_TRUST)`: the report is answered.

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::{CryptoErr, Hash, Host, HostExt};
use busbar_plugin_abi::plane::{self, tag, SightRec, TrustAns, TrustItemState, TrustRec};
use busbar_plugin_abi::records::{tag as generic, Records, Reply, Writer};

/// The audit action of the verb.
pub(crate) const AUDIT_ACTION: &str = "a2a.connect";
/// The protocol's discovery path under an agent's endpoint.
pub(crate) const CARD_PATH: &str = "/.well-known/agent-card.json";
/// The most of a card the verb holds. A larger card is reported, not fingerprinted.
pub(crate) const CARD_MAX: usize = 256 * 1024;
/// The one item an agent offers the trust book: its card.
pub(crate) const ITEM: &str = "card";
/// The `check` word of the verb's one TRUST intent.
const CHECK: u32 = 1;

/// A connect in progress (one per admin request).
#[derive(Debug, Default)]
pub(crate) struct Connect {
    agent: String,
    status: u16,
    card: Vec<u8>,
    /// The card ran past [`CARD_MAX`].
    over: bool,
    digest: Option<[u8; 32]>,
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
/// that cannot hash fails the verb; a digest of any other length is a host bug (`Rng`).
pub(crate) fn sha256(h: &Host, card: &[u8]) -> Result<[u8; 32], Fail> {
    let digest = h.digest(Hash::Sha256, card)?;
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

/// The word the report states for the trust book's verdict on the card.
fn state_word(verdict: u32) -> &'static str {
    match verdict {
        plane::DISTRUST_NONE => "approved",
        plane::DISTRUST_CHANGED => "changed",
        plane::DISTRUST_QUARANTINED => "quarantined",
        // Seen and not approved, or not yet known to the book: the operator's approval is owed.
        _ => "pending",
    }
}

impl Connect {
    /// Begin: FORWARD pinned to `agent`.
    pub(crate) fn start<W: Writer>(out: &mut W, agent: &str) -> Result<Connect, Fail> {
        crate::wire::forward(out, agent, false)?;
        Ok(Connect {
            agent: agent.to_owned(),
            ..Connect::default()
        })
    }

    pub(crate) fn agent(&self) -> &str {
        &self.agent
    }

    /// Exchange 0: the card fetch. `base` is the agent's configured base path.
    pub(crate) fn encode<W: Writer>(&self, base: &str, out: &mut W) -> Result<(), Fail> {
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

    /// The card has ended. A card that was fetched whole and is JSON is sighted and the trust
    /// book asked (`Ok(None)`: the report follows core's answer); anything else is reported now
    /// (`Ok(Some(status, body))`), and nothing is told to the trust book. `sha256` hashes the card
    /// (the host's, [`sha256`]); it is called only for a card that is sighted, and when it fails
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
        if sonic_rs::from_slice::<sonic_rs::Value>(&self.card).is_err() {
            return Ok(Some((502, self.failure("the agent's card is not JSON"))));
        }
        let digest: [u8; 32] = sha256(&self.card)?;
        self.digest = Some(digest);
        // SIGHT: this plane saw the agent offer its card with this digest. A digest that drifts
        // from the approved one quarantines the agent in the trust book.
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
        Ok(None)
    }

    /// Core's answer to the TRUST intent: the report. `None`: these records hold no answer to it.
    pub(crate) fn trust(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        let digest = self.digest.as_ref()?;
        for rec in Records::new(bytes).flatten() {
            if rec.tag != tag::TRUST_ANS {
                continue;
            }
            let Ok((ans, tail)) = rec.pod_tail::<TrustAns>() else {
                continue;
            };
            if ans.check != CHECK {
                continue;
            }
            // The card's own verdict when the book lists it; else the agent's.
            let mut verdict = ans.verdict;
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
            // An approval of another digest is not an approval of this card.
            let state = match approved {
                Some(approved) if &approved != digest => "changed",
                _ => state_word(verdict),
            };
            return Some(self.report(state, digest));
        }
        None
    }

    fn report(&self, state: &str, digest: &[u8; 32]) -> Vec<u8> {
        let card: sonic_rs::Value = sonic_rs::from_slice(&self.card).unwrap_or_default();
        let field = |name: &str| -> sonic_rs::Value {
            use sonic_rs::JsonValueTrait;
            card.get(name)
                .and_then(|value| value.as_str())
                .map(sonic_rs::Value::from)
                .unwrap_or_default()
        };
        let body = sonic_rs::json!({
            "agent": self.agent,
            "fingerprint": hex(digest),
            "state": state,
            "card": {
                "name": field("name"),
                "version": field("version"),
                "protocolVersion": field("protocolVersion"),
                "url": field("url"),
            },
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

    #[test]
    fn a_whole_card_is_sighted_and_the_trust_book_asked() {
        let mut connect = Connect {
            agent: "billing".into(),
            ..Connect::default()
        };
        connect.head(200);
        connect.body(br#"{"name":"Billing","version":"1.0"}"#);
        let mut out = Reply::new();
        assert_eq!(connect.finish(&mut out, reference).unwrap(), None);
        let tags: Vec<u16> = Records::new(out.as_bytes())
            .flatten()
            .map(|rec| rec.tag)
            .collect();
        assert_eq!(tags, vec![tag::SIGHT, tag::TRUST]);
        let digest = connect.digest.unwrap();
        assert_eq!(hex(&digest).len(), 64);
        // The fingerprint is the SHA-256 of the card's bytes exactly as the agent sent them.
        let expected = "ba6e061c608500e1b13f8ee9b736e6a4ab0aa8d63b38ee2824a32812000fd358";
        assert_eq!(hex(&digest), expected);
    }

    #[test]
    fn a_card_the_host_cannot_hash_is_not_sighted() {
        let mut connect = Connect {
            agent: "billing".into(),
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
        assert_eq!(state_word(plane::DISTRUST_CHANGED), "changed");
        assert_eq!(state_word(plane::DISTRUST_QUARANTINED), "quarantined");
    }
}
