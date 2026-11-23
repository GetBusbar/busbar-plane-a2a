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

use std::collections::HashSet;
use std::net::Ipv6Addr;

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
/// A declared gRPC address cannot be identified for redaction.
pub(crate) const INVALID_GRPC_ENDPOINT: &str =
    "the agent's card names a gRPC endpoint with no identifiable authority";
/// The host of an absolute endpoint cannot be identified for redaction.
const INVALID_ENDPOINT: &str = "the agent's card names an endpoint with no identifiable host";
/// No interface the card offers is JSON-RPC, the one binding served at a fronted agent's address.
pub(crate) const NO_BINDING: &str =
    "the agent's card offers no JSON-RPC interface, the one binding busbar serves at a fronted agent's address";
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
    let hosts = BackendHosts::from_card(&card)?;
    let further = keep_jsonrpc(&mut card, ADDITIONAL, ADDITIONAL_BINDING, at).unwrap_or(false);
    let modern = keep_jsonrpc(&mut card, SUPPORTED, SUPPORTED_BINDING, at);
    let offered = modern.unwrap_or_else(|| {
        let main = card.get(URL).is_some()
            && card
                .get(PREFERRED)
                .and_then(|t| t.as_str())
                .is_none_or(|t| t.eq_ignore_ascii_case(JSONRPC));
        main || further
    });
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
        if let Some(skills) = members.get_mut(&"skills").and_then(|v| v.as_array_mut()) {
            for skill in skills.iter_mut().filter_map(|skill| skill.as_object_mut()) {
                // Skills inherit the gateway's card-level requirement.
                skill.retain(|key, _| !matches!(key, "security" | "securityRequirements"));
            }
        }
        // Neither the 0.3 nor the 1.0 extended-card operation is served for a fronted agent.
        members.remove(&"supportsAuthenticatedExtendedCard");
        if let Some(capabilities) = members
            .get_mut(&"capabilities")
            .and_then(|v| v.as_object_mut())
        {
            capabilities.remove(&"extendedAgentCard");
        }
        install_security(members, modern.is_some());
    }
    redact(&mut card, &hosts, at, AbsoluteUrl::parse(at).as_ref())?;
    let text = sonic_rs::to_vec(&card).map_err(|_| card_verify::NOT_JSON)?;
    card_verify::payload(&text)
}

/// Install the gateway scheme in the same dialect that determined interface eligibility.
fn install_security(members: &mut Object, modern: bool) {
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

/// Rewrite whole backend URLs and check both string values and member names before signing.
fn redact(
    value: &mut Value,
    hosts: &BackendHosts,
    at: &str,
    public: Option<&AbsoluteUrl<'_>>,
) -> Result<(), &'static str> {
    match value.get_type() {
        JsonType::String => {
            if let Some(text) = value.as_str() {
                if text == at {
                    return Ok(());
                }
                if !text.contains(char::is_whitespace)
                    && AbsoluteUrl::parse(text)
                        .is_some_and(|url| hosts.contains_authority(url.authority))
                {
                    *value = Value::from(at);
                } else if hosts.mentioned_in(text, public) {
                    return Err(BACKEND_SURVIVES);
                }
            }
        }
        JsonType::Array => {
            if let Some(entries) = value.as_array_mut() {
                for entry in entries.iter_mut() {
                    redact(entry, hosts, at, public)?;
                }
            }
        }
        JsonType::Object => {
            if let Some(members) = value.as_object_mut() {
                for (name, member) in members.iter_mut() {
                    if hosts.mentioned_in(name, public) {
                        return Err(BACKEND_SURVIVES);
                    }
                    redact(member, hosts, at, public)?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

struct AbsoluteUrl<'a> {
    scheme: &'a str,
    authority: &'a str,
    tail: &'a str,
}

impl<'a> AbsoluteUrl<'a> {
    fn parse(text: &'a str) -> Option<Self> {
        let (scheme, rest) = text.split_once("://")?;
        if !scheme.as_bytes().first()?.is_ascii_alphabetic()
            || !scheme
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.'))
        {
            return None;
        }
        let (authority, tail) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
        (!authority.is_empty()).then_some(Self {
            scheme,
            authority,
            tail,
        })
    }

    fn same_public_url(&self, public: &Self) -> bool {
        self.scheme.eq_ignore_ascii_case(public.scheme)
            && self.authority.eq_ignore_ascii_case(public.authority)
            && self.tail == public.tail
    }
}

/// Keep DNS names (including IPv4) and IPv6 addresses in sets so lookup cost is independent
/// of the number of interfaces. Ports never limit which URLs a backend host can identify.
#[derive(Default)]
struct BackendHosts {
    names: HashSet<String>,
    ipv6: HashSet<Ipv6Addr>,
}

impl BackendHosts {
    fn from_card(card: &Value) -> Result<Self, &'static str> {
        let mut hosts = Self::default();
        hosts.add_endpoint(card, PREFERRED)?;
        for (list, binding) in [
            (SUPPORTED, SUPPORTED_BINDING),
            (ADDITIONAL, ADDITIONAL_BINDING),
        ] {
            if let Some(entries) = card.get(list).and_then(|v| v.as_array()) {
                for entry in entries {
                    hosts.add_endpoint(entry, binding)?;
                }
            }
        }
        if hosts.names.is_empty() && hosts.ipv6.is_empty() {
            return Err(NO_ENDPOINT);
        }
        Ok(hosts)
    }

    fn add_endpoint(&mut self, entry: &Value, binding: &str) -> Result<(), &'static str> {
        let Some(address) = entry.get(URL).and_then(|v| v.as_str()) else {
            return Ok(());
        };
        let grpc = entry
            .get(binding)
            .and_then(|v| v.as_str())
            .is_some_and(|b| b.eq_ignore_ascii_case("GRPC"));
        let authority = match AbsoluteUrl::parse(address) {
            Some(url) => url
                .authority
                .rsplit_once('@')
                .map_or(url.authority, |(_, host)| host),
            None if grpc && !address.is_empty() => address,
            None => return Ok(()),
        };
        match Host::parse(authority) {
            Some(Host::Name(name)) => {
                self.names.insert(name.to_ascii_lowercase());
            }
            Some(Host::Ipv6(ip)) => {
                self.ipv6.insert(ip);
            }
            None if grpc => return Err(INVALID_GRPC_ENDPOINT),
            None => return Err(INVALID_ENDPOINT),
        }
        Ok(())
    }

    fn contains_name(&self, name: &str) -> bool {
        if name.bytes().any(|c| c.is_ascii_uppercase()) {
            self.names.contains(&name.to_ascii_lowercase())
        } else {
            self.names.contains(name)
        }
    }

    fn contains_authority(&self, authority: &str) -> bool {
        match Host::parse(
            authority
                .rsplit_once('@')
                .map_or(authority, |(_, host)| host),
        ) {
            Some(Host::Name(name)) => self.contains_name(name),
            Some(Host::Ipv6(ip)) => self.ipv6.contains(&ip),
            None => false,
        }
    }

    fn mentioned_in(&self, text: &str, public: Option<&AbsoluteUrl<'_>>) -> bool {
        text.split(|c: char| {
            c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '<' | '>' | '(' | ')')
        })
        .any(|word| self.mentioned_in_word(word, public))
    }

    fn mentioned_in_word(&self, word: &str, public: Option<&AbsoluteUrl<'_>>) -> bool {
        let Some((before, _)) = word.split_once("://") else {
            return self.mentions_address(word);
        };
        // Include a URL after a prose label such as "endpoint=https://...".
        let start = before.rfind(['=', '[']).map_or(0, |i| i + 1);
        let (label, candidate) = word.split_at(start);
        if self.mentions_address(label) {
            return true;
        }
        let candidate = candidate.trim_end_matches(['.', ',', ';']);
        let candidate = if label.ends_with('[') {
            candidate.strip_suffix(']').unwrap_or(candidate)
        } else {
            candidate
        };
        let Some(url) = AbsoluteUrl::parse(candidate) else {
            return self.mentions_address(candidate);
        };
        if public.is_some_and(|p| url.same_public_url(p)) {
            return false;
        }
        if self.mentions_address(url.authority) || self.contains_authority(url.authority) {
            return true;
        }
        // A link in a documentation query can percent-encode the separators before
        // its host. Inspect that spelling too, while keeping the published URL intact.
        self.mentions_in_url_tail(url.tail)
            || (url.tail.contains('%')
                && self.mentions_in_url_tail(&crate::grpc::unpercent(url.tail.as_bytes())))
    }

    fn mentions_in_url_tail(&self, tail: &str) -> bool {
        // A single DNS label like "rpc" in a public URL's path is just a path
        // component. Check other address-shaped components and the entire query/fragment.
        let (path, suffix) = tail.split_at(tail.find(['?', '#']).unwrap_or(tail.len()));
        let mut previous_empty = false;
        for segment in path.strip_prefix('/').unwrap_or(path).split('/') {
            let simple_label = !segment.is_empty() && segment.chars().all(label_character);
            if (!simple_label || previous_empty) && self.mentions_address(segment) {
                return true;
            }
            previous_empty = segment.is_empty();
        }
        self.mentions_address(suffix)
    }

    fn mentions_address(&self, text: &str) -> bool {
        let names = text.split(|c| !label_character(c) && c != '.');
        names
            .filter(|s| !s.is_empty())
            .any(|s| self.contains_name(s.trim_end_matches('.')))
            || (!self.ipv6.is_empty()
                && text
                    .split(|c: char| !label_character(c) && !matches!(c, ':' | '.'))
                    .any(|token| {
                        token.contains(':')
                            && token
                                .trim_end_matches('.')
                                .parse::<Ipv6Addr>()
                                .is_ok_and(|ip| self.ipv6.contains(&ip))
                    }))
    }
}

fn label_character(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '-' | '_')
}

enum Host<'a> {
    Name(&'a str),
    Ipv6(Ipv6Addr),
}

impl<'a> Host<'a> {
    fn parse(authority: &'a str) -> Option<Self> {
        let (host, suffix) = if let Some(address) = authority.strip_prefix('[') {
            let (ip, suffix) = address.split_once(']')?;
            (Self::Ipv6(ip.parse().ok()?), suffix)
        } else {
            let (name, suffix) = authority.split_at(authority.find(':').unwrap_or(authority.len()));
            let name = name.strip_suffix('.').unwrap_or(name);
            if !name.split('.').all(|label| {
                !label.is_empty()
                    && label.chars().all(label_character)
                    && !label.starts_with('-')
                    && !label.ends_with('-')
            }) {
                return None;
            }
            (Self::Name(name), suffix)
        };
        if !suffix.is_empty() {
            let port = suffix.strip_prefix(':')?;
            if !port.bytes().all(|b| b.is_ascii_digit()) || port.parse::<u16>().is_err() {
                return None;
            }
        }
        Some(host)
    }
}
