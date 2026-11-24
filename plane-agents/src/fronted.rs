// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A FRONTED AGENT'S CARD, served to a caller holding the agent's grant at `/a2a/agents/{agent_id}` and at the
//! well-known path under it (docs/a2a.md "What Busbar publishes", "The scheme Busbar advertises", "What Busbar
//! signs, and what it does not"). It is the backend's card as the call's look fetched it and the agent's pin
//! verified it, rewritten on the way out and never relayed as the agent sent it:
//! - every string at every depth that is a URL on a backend host (members busbar does not model included) becomes
//!   the agent's busbar address, and a card that still names a backend host or authority anywhere afterwards is
//!   refused;
//! - only the JSON-RPC interfaces are kept, the one binding busbar serves at a fronted agent's address; a card that
//!   offers none is refused;
//! - the backend's security schemes and requirements are replaced, never merged, by exactly one scheme,
//!   [`SCHEME`], a `Bearer` on the `authorization` header;
//! - the vendor's `signatures` are dropped; busbar's replaces them when the host holds a signing key, and a card is
//!   served unsigned only when it holds none.
//!
//! The served bytes are the rewritten card's RFC 8785 canonical JSON ([`card_verify::payload`]): exactly what
//! busbar signs, so a client verifies the signature over the document it was given.

use busbar_plugin_abi::fail::{refused, Fail};
use busbar_plugin_abi::plane::{self, tag, SignRec, SignedRec};
use busbar_plugin_abi::records::{Records, Writer};
use sonic_rs::{
    json, JsonContainerTrait, JsonType, JsonValueMutTrait, JsonValueTrait, Object, Value,
};

use crate::card_verify;

/// The one security scheme every card busbar serves advertises.
pub(crate) const SCHEME: &str = "busbarA2aInbound";
/// What the scheme says a caller presents (website docs/a2a.mdx "What Busbar serves at /a2a/agents/planner").
const SCHEME_DESCRIPTION: &str = "A busbar credential of kind `a2a_inbound`, presented on the `authorization` \
     header. busbar authorises it against this fronted agent and meters the task against the presenting key's \
     budget.";
/// The one binding busbar serves at a fronted agent's address.
const JSONRPC: &str = "JSONRPC";
/// v1.0's ordered interface list and the member naming each entry's binding.
const SUPPORTED: &str = "supportedInterfaces";
const SUPPORTED_BINDING: &str = "protocolBinding";
/// v0.3's further interfaces and the member naming each entry's transport.
const ADDITIONAL: &str = "additionalInterfaces";
const ADDITIONAL_BINDING: &str = "transport";
/// v0.3's main endpoint and its transport.
const URL: &str = "url";
const PREFERRED: &str = "preferredTransport";
/// The members that describe how to reach and trust the backend: replaced, never carried over.
const REPLACED: [&str; 4] = [
    "securitySchemes",
    "security",
    "securityRequirements",
    "signatures",
];

/// The card names no endpoint of its own, so there is no backend address to sweep it of.
pub(crate) const NO_ENDPOINT: &str = "the agent's card names no endpoint of its own";
/// No interface the card offers is JSON-RPC, the one binding served at a fronted agent's address.
pub(crate) const NO_BINDING: &str = "the agent's card offers no JSON-RPC interface, the one binding busbar serves at a fronted agent's address";
/// A backend host or authority is still in the card after the rewrite.
pub(crate) const BACKEND_SURVIVES: &str =
    "the agent's backend address still appears in its card after the rewrite";

/// The rewritten card, as served and as signed: its canonical JSON with `at`, the agent's busbar address, in every
/// endpoint member. `Err` names why the card is not served at all.
pub(crate) fn rewrite(card: &[u8], at: &str) -> Result<Vec<u8>, &'static str> {
    let mut card = crate::json::parse(card).map_err(|_| card_verify::NOT_JSON)?;
    if card.get_type() != JsonType::Object {
        return Err(card_verify::NOT_OBJECT);
    }
    // Explicit protocol versions take precedence over interface fields on mixed cards.
    let modern = match card.get("protocolVersion").and_then(|v| v.as_str()) {
        Some(version) if version.trim().starts_with("0.3") => false,
        Some(version) if version.trim().starts_with("1.") => true,
        _ => card.get(SUPPORTED).is_some_and(Value::is_array),
    };
    let authorities = backends(&card);
    if authorities.is_empty() {
        return Err(NO_ENDPOINT);
    }
    let hosts: Vec<String> = authorities.iter().map(|a| host(a).to_owned()).collect();

    // v1.0's ordered list decides when the card states one; else v0.3's main endpoint and its further interfaces.
    let offered = match keep_jsonrpc(&mut card, SUPPORTED, SUPPORTED_BINDING, at) {
        Some(offered) => offered,
        None => {
            let main = card.get(URL).is_some()
                && card
                    .get(PREFERRED)
                    .and_then(|t| t.as_str())
                    .is_none_or(|t| t.eq_ignore_ascii_case(JSONRPC));
            let further =
                keep_jsonrpc(&mut card, ADDITIONAL, ADDITIONAL_BINDING, at).unwrap_or(false);
            main || further
        }
    };
    if !offered {
        return Err(NO_BINDING);
    }
    if let Some(members) = card.as_object_mut() {
        if members.contains_key(&URL) {
            members.insert(URL, at);
        }
        if members.contains_key(&PREFERRED) {
            members.insert(PREFERRED, JSONRPC);
        }
        for member in REPLACED {
            members.remove(&member);
        }
    }
    sweep(&mut card, &hosts, at);
    if let Some(members) = card.as_object_mut() {
        let mut http = Object::new();
        http.insert("scheme", "Bearer");
        http.insert("description", SCHEME_DESCRIPTION);
        let mut schemes = Object::new();
        let mut required = Object::new();
        if modern {
            schemes.insert(SCHEME, json!({"httpAuthSecurityScheme": http}));
            required.insert(SCHEME, json!({"list": []}));
            members.insert("securityRequirements", json!([{"schemes": required}]));
        } else {
            http.insert("type", "http");
            schemes.insert(SCHEME, http);
            required.insert(SCHEME, json!([]));
            members.insert("security", json!([required]));
        }
        members.insert("securitySchemes", schemes);
        // Extended-card operations terminate at this gateway, never at the backend.
        // Normalize both spellings on mixed cards without changing other capabilities.
        if !modern || members.contains_key(&"supportsAuthenticatedExtendedCard") {
            members.insert("supportsAuthenticatedExtendedCard", false);
        }
        if modern && !members.get(&"capabilities").is_some_and(Value::is_object) {
            members.insert("capabilities", Object::new());
        }
        if let Some(capabilities) = members
            .get_mut(&"capabilities")
            .and_then(Value::as_object_mut)
        {
            if modern || capabilities.contains_key(&"extendedAgentCard") {
                capabilities.insert("extendedAgentCard", false);
            }
        }
    }

    let text = sonic_rs::to_vec(&card).map_err(|_| card_verify::NOT_JSON)?;
    let served = card_verify::payload(&text)?;
    // Busbar's own address is the one place a backend host may legitimately share text (one host, two ports).
    let shown = String::from_utf8_lossy(&served)
        .to_ascii_lowercase()
        .replace(&at.to_ascii_lowercase(), "");
    if authorities
        .iter()
        .chain(hosts.iter())
        .any(|backend| shown.contains(backend.as_str()))
    {
        return Err(BACKEND_SURVIVES);
    }
    Ok(served)
}

/// SIGN the rewritten card: a detached JWS by the host's key over exactly the bytes served (core picks the key,
/// the algorithm and the kid; the plane never holds a key).
pub(crate) fn ask_signature<W: Writer>(out: &mut W, card: &[u8], check: u32) -> Result<(), Fail> {
    out.put_pod_tail(
        tag::SIGN,
        &SignRec {
            check,
            flags: plane::SIGN_JWS_DETACHED,
        },
        card,
    )?;
    Ok(())
}

/// Core's word on [`ask_signature`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Signature {
    /// Signed: the JWS's protected header and signature, base64url.
    By {
        protected: String,
        signature: String,
    },
    /// The host holds no signing key: the card is served unsigned.
    NoKey,
    /// A key that would not sign: the card is refused, so a missing signature always means "no key".
    Refused(u32),
}

/// The SIGNED answer under `check` in `bytes`; `None` when it carries none.
pub(crate) fn signature_in(bytes: &[u8], check: u32) -> Option<Signature> {
    let (head, nested) = Records::new(bytes)
        .flatten()
        .filter(|rec| rec.tag == tag::SIGNED)
        .filter_map(|rec| rec.pod_tail::<SignedRec>().ok())
        .find(|(head, _)| head.check == check)?;
    match head.status {
        0 => {}
        refused::R_UNSUPPORTED => return Some(Signature::NoKey),
        status => return Some(Signature::Refused(status)),
    }
    let mut protected = None;
    let mut signature = None;
    for rec in Records::new(nested).flatten() {
        match rec.tag {
            tag::SG_PROTECTED => protected = rec.text().ok().map(str::to_owned),
            tag::SG_SIGNATURE => signature = rec.text().ok().map(str::to_owned),
            _ => {}
        }
    }
    Some(match (protected, signature) {
        (Some(protected), Some(signature)) => Signature::By {
            protected,
            signature,
        },
        // A signed answer missing a piece is no signature: never served as if the host held no key.
        _ => Signature::Refused(refused::R_INVALID),
    })
}

/// The served card with busbar's signature as its `signatures` member; `None` when `card` is not the object
/// [`rewrite`] made or the signature does not serialize.
pub(crate) fn signed(card: &[u8], protected: &str, signature: &str) -> Option<Vec<u8>> {
    let (b'{', b'}') = (*card.first()?, *card.last()?) else {
        return None;
    };
    if card.len() < 2 {
        return None;
    }
    let list = sonic_rs::to_vec(&json!([{"protected": protected, "signature": signature}])).ok()?;
    let mut out = Vec::with_capacity(card.len() + list.len() + 16);
    out.extend_from_slice(&card[..card.len() - 1]);
    if card.len() > 2 {
        out.push(b',');
    }
    out.extend_from_slice(b"\"signatures\":");
    out.extend_from_slice(&list);
    out.push(b'}');
    Some(out)
}

/// The authorities (`host[:port]`, lowercase) of the endpoints the card names as its own: v0.3's `url`, and each
/// `url` of `supportedInterfaces` and `additionalInterfaces`.
fn backends(card: &Value) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut urls: Vec<&str> = card.get(URL).and_then(|u| u.as_str()).into_iter().collect();
    for list in [SUPPORTED, ADDITIONAL] {
        if let Some(entries) = card.get(list).and_then(|l| l.as_array()) {
            urls.extend(
                entries
                    .iter()
                    .filter_map(|entry| entry.get(URL).and_then(|u| u.as_str())),
            );
        }
    }
    for url in urls {
        if let Some(authority) = authority(url) {
            if !found.contains(&authority) {
                found.push(authority);
            }
        }
    }
    found
}

/// Keep only the JSON-RPC entries of the interface list `list` (each entry's binding named by `binding`) and give
/// each the address `at`. `None`: the card has no such list; `Some(offered)`: whether a JSON-RPC entry is left.
fn keep_jsonrpc(card: &mut Value, list: &str, binding: &str, at: &str) -> Option<bool> {
    let entries = card.as_object_mut()?.get_mut(&list)?.as_array_mut()?;
    entries.retain(|entry| {
        entry
            .get(binding)
            .and_then(|b| b.as_str())
            .is_some_and(|b| b.eq_ignore_ascii_case(JSONRPC))
    });
    for entry in entries.iter_mut() {
        if let Some(fields) = entry.as_object_mut() {
            fields.insert(URL, at);
        }
    }
    Some(!entries.is_empty())
}

/// Every string at every depth that is a URL on one of `hosts` becomes `at`.
fn sweep(value: &mut Value, hosts: &[String], at: &str) {
    match value.get_type() {
        JsonType::String => {
            let backend = value
                .as_str()
                .and_then(authority)
                .is_some_and(|a| hosts.iter().any(|h| h.as_str() == host(&a)));
            if backend {
                *value = Value::from(at);
            }
        }
        JsonType::Array => {
            if let Some(entries) = value.as_array_mut() {
                for entry in entries.iter_mut() {
                    sweep(entry, hosts, at);
                }
            }
        }
        JsonType::Object => {
            if let Some(members) = value.as_object_mut() {
                for (_, member) in members.iter_mut() {
                    sweep(member, hosts, at);
                }
            }
        }
        _ => {}
    }
}

/// A URL's authority, `host[:port]` lowercased with any userinfo dropped; `None` when `text` is no absolute URL
/// (`<scheme>://<authority>...`) with a non-empty authority.
fn authority(text: &str) -> Option<String> {
    let (scheme, rest) = text.split_once("://")?;
    let mut chars = scheme.chars();
    if !chars.next()?.is_ascii_alphabetic()
        || !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    (!authority.is_empty()).then(|| authority.to_ascii_lowercase())
}

/// The host of an authority, its port dropped (an IPv6 literal keeps its brackets).
fn host(authority: &str) -> &str {
    if authority.starts_with('[') {
        return authority
            .find(']')
            .map_or(authority, |end| &authority[..=end]);
    }
    authority
        .rsplit_once(':')
        .filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit()))
        .map_or(authority, |(host, _)| host)
}
