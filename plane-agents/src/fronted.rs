// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Rewrites a verified fronted agent's card for `/a2a/agents/{agent_id}` as unsigned RFC 8785 canonical JSON.
//! Restricts interfaces to JSON-RPC, replaces security schemes with `busbarA2aInbound`, strips signatures, and fails closed if any backend host survives.

use std::collections::HashSet;
use std::net::Ipv6Addr;

use crate::card_verify;
use crate::json::{json, JsonType, Object, Value};

pub(crate) const SCHEME: &str = "busbarA2aInbound";
const SCHEME_DESCRIPTION: &str = "A busbar credential of kind `a2a_inbound`, presented on the `authorization` \
     header. busbar authorises it against this fronted agent and meters the task against the presenting key's \
     budget.";
const JSONRPC: &str = "JSONRPC";
const SUPPORTED: &str = "supportedInterfaces";
const SUPPORTED_BINDING: &str = "protocolBinding";
const ADDITIONAL: &str = "additionalInterfaces";
const ADDITIONAL_BINDING: &str = "transport";
const URL: &str = "url";
const PREFERRED: &str = "preferredTransport";
const PUSH: &str = "pushNotifications";
const REPLACED: [&str; 4] = [
    "securitySchemes",
    "security",
    "securityRequirements",
    "signatures",
];

pub(crate) const NO_ENDPOINT: &str = "the agent's card names no endpoint of its own";
pub(crate) const INVALID_GRPC_ENDPOINT: &str =
    "the agent's card names a gRPC endpoint with no identifiable authority";
const INVALID_ENDPOINT: &str = "the agent's card names an endpoint with no identifiable host";
pub(crate) const NO_BINDING: &str =
    "the agent's card offers no JSON-RPC interface, the one binding busbar serves at a fronted agent's address";
pub(crate) const BACKEND_SURVIVES: &str =
    "the agent's backend address still appears in its card after the rewrite";

pub(crate) fn rewrite(mut card: Value, at: &str) -> Result<Vec<u8>, &'static str> {
    if card.get_type() != JsonType::Object {
        return Err(card_verify::NOT_OBJECT);
    }
    let hosts = BackendHosts::from_card(&card)?;
    let push_served = at
        .get(..8)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"));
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
        if members.contains_key(URL) {
            members.insert(URL, at);
        }
        if members.contains_key(PREFERRED) {
            members.insert(PREFERRED, JSONRPC);
        }
        for member in REPLACED {
            members.remove(member);
        }
        if let Some(skills) = members.get_mut("skills").and_then(|v| v.as_array_mut()) {
            for skill in skills.iter_mut().filter_map(|skill| skill.as_object_mut()) {
                // Skills inherit the gateway's card-level requirement.
                skill.retain(|key, _| !matches!(key, "security" | "securityRequirements"));
            }
        }
        // Neither the 0.3 nor the 1.0 extended-card operation is served for a fronted agent.
        members.remove("supportsAuthenticatedExtendedCard");
        if let Some(capabilities) = members
            .get_mut("capabilities")
            .and_then(|v| v.as_object_mut())
        {
            capabilities.remove("extendedAgentCard");
            // Without an https callback every push verb is refused, whatever the backend itself supports.
            if !push_served && capabilities.contains_key(PUSH) {
                capabilities.insert(PUSH, false);
            }
        }
    }
    redact(&mut card, &hosts, at, AbsoluteUrl::parse(at).as_ref())?;
    // After the sweep: the gateway's own words name no backend, though a backend host may be one of those words.
    if let Some(members) = card.as_object_mut() {
        install_security(members, modern.is_some());
    }
    card_verify::payload(&card)
}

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

fn keep_jsonrpc(card: &mut Value, list: &str, binding: &str, at: &str) -> Option<bool> {
    // An empty list declares nothing, as `leg::declared` reads it.
    let entries = card
        .as_object_mut()?
        .get_mut(list)?
        .as_array_mut()
        .filter(|entries| !entries.is_empty())?;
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
                    if name == "capabilities" {
                        redact_capabilities(member, hosts, at, public)?;
                    } else {
                        redact(member, hosts, at, public)?;
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

// `capabilities.extensions[].uri` is an extension identifier (A2A 1.0 s4.6.1), not an endpoint address:
// preserve it verbatim so callers can opt in via `A2A-Extensions` without collapsing distinct extensions.
fn redact_capabilities(
    value: &mut Value,
    hosts: &BackendHosts,
    at: &str,
    public: Option<&AbsoluteUrl<'_>>,
) -> Result<(), &'static str> {
    let Some(members) = value.as_object_mut() else {
        return redact(value, hosts, at, public);
    };
    for (name, member) in members.iter_mut() {
        if hosts.mentioned_in(name, public) {
            return Err(BACKEND_SURVIVES);
        }
        if name == "extensions" {
            if let Some(entries) = member.as_array_mut() {
                for entry in entries.iter_mut() {
                    if let Some(ext) = entry.as_object_mut() {
                        for (ext_key, ext_val) in ext.iter_mut() {
                            if hosts.mentioned_in(ext_key, public) {
                                return Err(BACKEND_SURVIVES);
                            }
                            if ext_key == "uri" && ext_val.is_str() {
                                continue;
                            }
                            redact(ext_val, hosts, at, public)?;
                        }
                    } else {
                        redact(entry, hosts, at, public)?;
                    }
                }
                continue;
            }
        }
        redact(member, hosts, at, public)?;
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
            if let Some(raw) = card.get(list).filter(|v| !v.is_null()) {
                let Some(entries) = raw.as_array() else {
                    return Err(INVALID_ENDPOINT);
                };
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
            None if address.is_empty() => return Ok(()),
            None if grpc => address,
            // A relative reference names no host.
            None if address.starts_with(['/', '?', '#', '.']) => return Ok(()),
            // `host[:port][/path]` without a scheme: the host is the backend's all the same.
            None => {
                let authority = address.split(['/', '?', '#']).next().unwrap_or(address);
                authority
                    .rsplit_once('@')
                    .map_or(authority, |(_, host)| host)
            }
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
        if url.authority.contains('%') {
            let decoded = crate::grpc::unpercent(url.authority.as_bytes());
            if self.mentions_address(&decoded) || self.contains_authority(&decoded) {
                return true;
            }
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

    // A run of label characters, with whatever punctuation or script it is written against: `*.rpc.example`, `_rpc_`,
    // or a host set directly beside CJK text.
    fn names_backend(&self, run: &str) -> bool {
        let trimmed = |run: &str| {
            self.contains_name(run.trim_matches('.'))
                || self.contains_name(run.trim_matches(['.', '-', '_']))
        };
        trimmed(run) || (!run.is_ascii() && run.split(|c: char| !c.is_ascii()).any(trimmed))
    }

    fn mentions_address(&self, text: &str) -> bool {
        let names = text.split(|c| !label_character(c) && c != '.');
        names
            .filter(|s| !s.is_empty())
            .any(|s| self.names_backend(s))
            || (!self.ipv6.is_empty()
                && text
                    .split(|c: char| !label_character(c) && !matches!(c, ':' | '.'))
                    .any(|token| self.mentions_ipv6_token(token)))
    }

    fn mentions_ipv6_token(&self, token: &str) -> bool {
        if !token.contains(':') {
            return false;
        }
        let check = |cand: &str| {
            cand.contains(':')
                && cand
                    .trim_end_matches('.')
                    .parse::<Ipv6Addr>()
                    .is_ok_and(|ip| self.ipv6.contains(&ip))
        };
        if check(token) {
            return true;
        }
        // Handle an IPv6 address adjacent to a prose colon or port separator (e.g. `addr:2001:db8::1` or `2001:db8::1:`).
        let trimmed = token.trim_matches(':');
        if trimmed != token && check(trimmed) {
            return true;
        }
        for (idx, _) in token.match_indices(':') {
            let after = &token[idx + 1..];
            if check(after) || check(after.trim_end_matches(':')) {
                return true;
            }
            let before = &token[..idx];
            if check(before) {
                return true;
            }
        }
        false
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
