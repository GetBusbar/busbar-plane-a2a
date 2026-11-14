// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The cards busbar serves: busbar's own card at the well-known path, and a fronted agent's card
//! with every URL rewritten through busbar.

// busbar:request-path
#![cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]

use serde_json::{json, Map, Value};

/// The security-scheme NAME busbar advertises on every card it serves.
pub const INBOUND_SCHEME_NAME: &str = "busbarA2aInbound";

/// The HTTP header an inbound A2A caller presents its busbar credential on.
pub const INBOUND_HEADER: &str = "authorization";

/// The RFC 7235 authentication scheme a caller presents on [`INBOUND_HEADER`].
pub const INBOUND_AUTH_SCHEME: &str = "Bearer";

/// The credential kind an inbound A2A caller presents.
pub const CREDENTIAL_KIND_A2A_INBOUND: &str = "a2a_inbound";

/// THE BINDINGS BUSBAR SERVES AT THE PLANE'S OWN MOUNT, in the card's spelling (the plane's
/// wire-format names upper-cased, the canonical one first).
pub const SERVABLE_BINDINGS: &[&str] = &[BINDING_JSONRPC, BINDING_HTTP_JSON, GRPC_BINDING];

/// THE BINDINGS BUSBAR SERVES AT ONE FRONTED AGENT'S ADDRESS (`/a2a/agents/{id}`): the JSON-RPC
/// envelope alone.
pub const AGENT_ADDRESS_BINDINGS: &[&str] = &[BINDING_JSONRPC];

use crate::binding::{BINDING_GRPC as GRPC_BINDING, BINDING_HTTP_JSON, BINDING_JSONRPC};

/// The one protocol version the gRPC line serves: its route is v1.0's `lf.a2a.v1` service, and
/// v0.3's `a2a.v1` package is not routed, so the card never offers gRPC at v0.3.
const GRPC_VERSION: &str = crate::local::Dialect::V10.version();

/// The `cache-control` busbar's own card is served with.
pub const OWN_CARD_CACHE_CONTROL: &str = "public, max-age=3600";

/// The media type busbar's own card is served as.
pub const OWN_CARD_MEDIA_TYPE: &str = "application/json; charset=utf-8";

/// SIGNS A CARD'S SIGNING INPUT: the key id the signature is under, and the signature bytes.
pub trait Signer {
    /// The key id signatures are made under; `None` when the deployment holds no signing key.
    fn kid(&mut self) -> Option<String>;
    /// The signature over `input`; `None` when no signature could be made.
    fn sign(&mut self, input: &[u8]) -> Option<Vec<u8>>;
}

/// Unpadded base64url (RFC 7515 section 2), over the contract's one base64 alphabet: the encoding's
/// own buffer, its two alphabet bytes swapped and its padding dropped in place.
#[must_use]
pub fn b64url(bytes: &[u8]) -> String {
    let mut encoded = busbar_contract::media::base64_encode(bytes).into_bytes();
    for b in &mut encoded {
        match *b {
            b'+' => *b = b'-',
            b'/' => *b = b'_',
            _ => {}
        }
    }
    while encoded.last() == Some(&b'=') {
        encoded.pop();
    }
    String::from_utf8(encoded).unwrap_or_default()
}

/// SIGN `card` with busbar's key: the card with busbar's signature under `signatures`, any earlier
/// one replaced.
pub fn sign_card(card: &Value, signer: &mut dyn Signer) -> Result<Value, String> {
    let Some(kid) = signer.kid() else {
        return Ok(card.clone());
    };
    let mut text = crate::a2a::card::signing_payload(card).map_err(|e| {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: the refusal names why the card has no signing payload"
        )]
        let words: String = format!("cannot sign the agent card: {e}");
        words
    })?;
    let payload_b64 = b64url(text.as_bytes());
    // The protected header in RFC 8785 form (`alg` sorts before `kid`), written over the payload's
    // spent buffer.
    text.clear();
    text.push_str(r#"{"alg":"EdDSA","kid":"#);
    crate::a2a::canonical::write_string(&kid, &mut text);
    text.push('}');
    let mut signing_input = b64url(text.as_bytes());
    let protected_len = signing_input.len();
    signing_input.push('.');
    signing_input.push_str(&payload_b64);
    let Some(signature) = signer.sign(signing_input.as_bytes()) else {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: the refusal says the host holds no card-signing key"
        )]
        let words = "cannot sign the agent card: the host holds no card-signing key".to_string();
        return Err(words);
    };
    let Some(fields) = card.as_object() else {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: the refusal says the card is not a JSON object"
        )]
        let words = "cannot sign the agent card: the card is not a JSON object".to_string();
        return Err(words);
    };
    let mut out: Map<String, Value> = fields.clone();
    out.insert(
        "signatures".to_string(),
        json!([{
            "protected": &signing_input[..protected_len],
            "signature": b64url(&signature),
        }]),
    );
    Ok(Value::Object(out))
}

/// THE ADDRESS A gRPC CLIENT IS GIVEN: the AUTHORITY of `public_url` (`host:port`), not a URL.
#[must_use]
pub fn grpc_endpoint(public_url: &str) -> Option<String> {
    let u = url::Url::parse(public_url).ok()?;
    let host = u.host_str()?;
    Some(match u.port_or_known_default() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    })
}

/// The URL a served card publishes for one binding: gRPC (`grpc`) takes the authority, every other
/// binding the busbar address `http_endpoint` its HTTP bindings answer at.
fn binding_url(grpc: bool, public_url: &str, http_endpoint: &str) -> Option<String> {
    if grpc {
        return grpc_endpoint(public_url);
    }
    Some(http_endpoint.to_string())
}

/// THE PATH busbar mounts a fronted agent on, absolute.
#[must_use]
pub fn agent_endpoint(public_url: &str, agent_id: &str) -> Option<String> {
    crate::a2a::public::absolute(
        public_url,
        &crate::mounted_route(&crate::ROUTE_AGENT.replace("{agent_id}", agent_id)),
    )
}

/// The sentence that describes busbar's inbound credential, in either card version's spelling: it
/// names [`CREDENTIAL_KIND_A2A_INBOUND`] and [`INBOUND_HEADER`] (the assertion below holds the three together).
const INBOUND_DESCRIPTION: &str = "A busbar credential of kind `a2a_inbound`, presented on the \
     `authorization` header. busbar authorises it against this fronted agent and meters the task \
     against the presenting key's budget.";

/// Whether `needle` occurs in `hay`, read at compile time.
const fn names(hay: &str, needle: &str) -> bool {
    let (hay, needle) = (hay.as_bytes(), needle.as_bytes());
    let mut at = 0;
    while at + needle.len() <= hay.len() {
        let mut i = 0;
        while i < needle.len() && hay[at + i] == needle[i] {
            i += 1;
        }
        if i == needle.len() {
            return true;
        }
        at += 1;
    }
    false
}

// The description names the credential kind and the header it is presented on.
const _: () = assert!(
    names(INBOUND_DESCRIPTION, CREDENTIAL_KIND_A2A_INBOUND)
        && names(INBOUND_DESCRIPTION, INBOUND_HEADER)
);

/// THE ONE DESCRIPTION of how a caller authenticates to this plane (proto `SecurityScheme`, a oneof
/// whose variant key names the mechanism).
fn inbound_security_schemes() -> Map<String, Value> {
    let mut schemes = Map::new();
    schemes.insert(
        INBOUND_SCHEME_NAME.to_string(),
        json!({
            "httpAuthSecurityScheme": {
                "scheme": INBOUND_AUTH_SCHEME,
                "description": INBOUND_DESCRIPTION,
            }
        }),
    );
    schemes
}

/// The same scheme in v0.3's spelling (v0.3.0 `types.ts` `HTTPAuthSecurityScheme`:
fn inbound_security_schemes_v03() -> Map<String, Value> {
    let mut schemes = Map::new();
    schemes.insert(
        INBOUND_SCHEME_NAME.to_string(),
        json!({
            "type": "http",
            "scheme": INBOUND_AUTH_SCHEME,
            "description": INBOUND_DESCRIPTION,
        }),
    );
    schemes
}

/// Proto `AgentCard.security_requirements`: this scheme, no scopes.
fn inbound_security_requirement() -> Value {
    json!([{ "schemes": { INBOUND_SCHEME_NAME: { "list": [] } } }])
}

/// THE INTERFACES BUSBAR PUBLISHES: every binding it serves, at every protocol version it admits
/// on that binding (gRPC at [`GRPC_VERSION`] only), newest version first.
fn published_interfaces(public_url: &str) -> Option<Vec<Value>> {
    let http_endpoint = crate::a2a::public::absolute(public_url, crate::MOUNT_PATH)?;
    let mut out = Vec::new();
    for binding in SERVABLE_BINDINGS {
        let url = binding_url(
            binding.eq_ignore_ascii_case(GRPC_BINDING),
            public_url,
            &http_endpoint,
        )?;
        for version in crate::agent_arrival::SUPPORTED_VERSIONS.iter().rev() {
            if *binding == GRPC_BINDING && *version != GRPC_VERSION {
                continue;
            }
            out.push(json!({
                "url": url,
                "protocolBinding": binding,
                "protocolVersion": version,
            }));
        }
    }
    Some(out)
}

/// BUSBAR'S OWN CARD AS A DOCUMENT, before signing, with `skills`: the public card carries none (no
/// fronted agent is enumerated from an unauthenticated path), the extended card the caller's.
#[must_use]
pub fn self_card_document(public_url: &str, skills: Vec<Value>) -> Option<Value> {
    let interfaces = published_interfaces(public_url)?;
    // The built members are moved in at their places (a member a `json!` names is serialized
    // again, a deep copy).
    let mut card = json!({
        "name": "busbar",
        "description":
            "An AI gateway. Agents reach the agents busbar fronts through this endpoint; busbar \
             authorises, meters and records every task. The agents themselves are not listed on \
             the public card — an authenticated caller is shown the ones it may reach.",
        "version": crate::plane_door::VERSION,
        "provider": { "organization": "busbar", "url": "https://getbusbar.com" },
        "supportedInterfaces": null,
        "defaultInputModes": ["text/plain", "application/json"],
        "defaultOutputModes": ["text/plain", "application/json"],
        "capabilities": {
            "streaming": true,
            "pushNotifications": true,
            "extendedAgentCard": true,
        },
        "skills": null,
        "securitySchemes": null,
        "securityRequirements": null,
    });
    card["supportedInterfaces"] = Value::Array(interfaces);
    card["skills"] = Value::Array(skills);
    card["securitySchemes"] = Value::Object(inbound_security_schemes());
    card["securityRequirements"] = inbound_security_requirement();
    Some(card)
}

/// Why a fronted agent's card could not be served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServeError {
    /// The cached backend card is not a JSON object, or the public base is not a URL.
    Unbuildable(String),
    /// The backend offers no interface busbar can serve at the agent's address.
    NoServableBinding,
    /// The backend authority still appears after the rewrite.
    BackendLeak(Vec<String>),
}

/// Keep each interface entry once, in the order first offered: two entries a rewrite pointed at the
/// same address on the same binding are one interface.
fn dedup(interfaces: &mut Vec<Value>) {
    let mut kept: Vec<Value> = Vec::with_capacity(interfaces.len());
    for iface in interfaces.drain(..) {
        if !kept.contains(&iface) {
            kept.push(iface);
        }
    }
    *interfaces = kept;
}

/// REWRITE a fronted agent's backend card into the card busbar serves (before signing).
pub fn rewrite_card(
    backend_card: &Value,
    backend_url: &str,
    public_url: &str,
    agent_id: &str,
) -> Result<Value, ServeError> {
    let Some(obj) = backend_card.as_object() else {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: the refusal says the held card is not a JSON object"
        )]
        let why = "the card is not a JSON object".to_string();
        return Err(ServeError::Unbuildable(why));
    };
    let Some(endpoint) = agent_endpoint(public_url, agent_id) else {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: the refusal names the `public_url` that is no URL"
        )]
        let why = format!("`public_url` is not a URL (`{public_url}`)");
        return Err(ServeError::Unbuildable(why));
    };
    // Every comparison with the backend host ignores ASCII case, and a URL host is ASCII.
    let backend = url::Url::parse(backend_url).ok();
    let backend_host = backend.as_ref().and_then(url::Url::host_str);
    let can_serve = |b: &str| {
        AGENT_ADDRESS_BINDINGS
            .iter()
            .any(|f| f.eq_ignore_ascii_case(b))
    };

    let mut out = obj.clone();

    let v10 = out.get("supportedInterfaces").is_some_and(Value::is_array);
    let mut offered = false;
    let mut servable = false;
    if let Some(Value::Array(interfaces)) = out.get_mut("supportedInterfaces") {
        offered |= !interfaces.is_empty();
        interfaces.retain(|iface| {
            let binding = match iface.get("protocolBinding") {
                Some(Value::String(b)) => can_serve(b),
                _ => true,
            };
            // Only advertise explicit versions the mounted endpoint accepts. An omitted version
            // remains omitted; this does not add whole-card schema validation.
            let version = iface.get("protocolVersion").is_none_or(|version| {
                version
                    .as_str()
                    .is_some_and(crate::agent_arrival::supports_version)
            });
            binding && version
        });
        servable |= !interfaces.is_empty();
        for iface in interfaces.iter_mut() {
            let grpc = iface
                .get("protocolBinding")
                .and_then(Value::as_str)
                .is_some_and(|b| b.eq_ignore_ascii_case(GRPC_BINDING));
            if let Some(iface) = iface.as_object_mut() {
                if iface.contains_key("url") {
                    let url = binding_url(grpc, public_url, &endpoint).ok_or_else(|| {
                        #[expect(
                            clippy::disallowed_methods,
                            reason = "error: the refusal names the `public_url` that is no URL"
                        )]
                        let why: String = format!("`public_url` is not a URL (`{public_url}`)");
                        ServeError::Unbuildable(why)
                    })?;
                    iface.insert("url".to_string(), Value::String(url));
                }
            }
        }
        dedup(interfaces);
    }

    if let Some(Value::Array(interfaces)) = out.get_mut("additionalInterfaces") {
        offered |= !v10 && !interfaces.is_empty();
        interfaces.retain(|iface| match iface.get("transport") {
            Some(Value::String(t)) => can_serve(t),
            _ => true,
        });
        servable |= !v10 && !interfaces.is_empty();
        for iface in interfaces.iter_mut().filter_map(Value::as_object_mut) {
            if iface.contains_key("url") {
                iface.insert("url".to_string(), Value::String(endpoint.clone()));
            }
        }
        dedup(interfaces);
    }
    if !v10 && (out.contains_key("url") || out.contains_key("preferredTransport")) {
        offered = true;
        servable |= match out.get("preferredTransport") {
            Some(Value::String(t)) => can_serve(t),
            Some(_) => false,
            None => true,
        };
    }
    if offered && !servable {
        return Err(ServeError::NoServableBinding);
    }
    if out.contains_key("preferredTransport") {
        out.insert(
            "preferredTransport".to_string(),
            Value::String(AGENT_ADDRESS_BINDINGS[0].to_string()),
        );
    }
    if out.contains_key("url") {
        out.insert("url".to_string(), Value::String(endpoint.clone()));
    }
    out.remove("signatures");
    out.remove("security");
    out.remove("securityRequirements");

    if !v10 && (out.contains_key("url") || out.contains_key("preferredTransport")) {
        out.insert(
            "securitySchemes".to_string(),
            Value::Object(inbound_security_schemes_v03()),
        );
        out.insert("security".to_string(), json!([{ INBOUND_SCHEME_NAME: [] }]));
    } else {
        out.insert(
            "securitySchemes".to_string(),
            Value::Object(inbound_security_schemes()),
        );
        out.insert(
            "securityRequirements".to_string(),
            inbound_security_requirement(),
        );
    }

    if !matches!(out.get("capabilities"), Some(Value::Object(_))) {
        out.insert("capabilities".to_string(), json!({}));
    }
    let mut served = Value::Object(out);
    if let Some(host) = backend_host {
        rewrite_backend_urls(&mut served, host, &endpoint);
        if mentions_backend(&served, host, &endpoint) {
            // busbar:expect(bp::fresh_buffer, reason = "error: the refusal lists every path that still names the backend")
            let mut remaining = Vec::new();
            collect_mentions(&served, host, &endpoint, &mut remaining);
            return Err(ServeError::BackendLeak(remaining));
        }
    }
    Ok(served)
}

/// ONE FRONTED AGENT A CALLER IS ENTITLED TO, as the extended card needs it.
pub struct EntitledAgent<'a> {
    /// The operator's id for the agent: the id the caller addresses.
    pub agent_id: &'a str,
    /// The real backend endpoint; never published, scanned for.
    pub backend_url: &'a str,
    /// The backend's card as held, for its name, description and modes.
    pub card: Option<&'a Value>,
}

/// BUSBAR'S EXTENDED CARD (before signing): busbar's own card with one skill per agent the caller
/// is entitled to, each identified by busbar's agent id; an agent whose card names its backend in
/// text busbar cannot rewrite is omitted.
#[must_use]
pub fn extended_card_document(public_url: &str, entitled: &[EntitledAgent<'_>]) -> Option<Value> {
    let skills = entitled.iter().filter_map(agent_skill).collect();
    self_card_document(public_url, skills)
}

/// One entitled agent as a skill, or `None` where publishing it would name the backend.
fn agent_skill(agent: &EntitledAgent<'_>) -> Option<Value> {
    let parsed = agent
        .card
        .and_then(crate::a2a::agent_card::parse)
        .unwrap_or_default();
    let skill = json!({
        "id": agent.agent_id,
        "name": if parsed.name.is_empty() { agent.agent_id } else { parsed.name.as_str() },
        "description": parsed.description,
        "tags": ["agent"],
        "inputModes": parsed.default_input_modes,
        "outputModes": parsed.default_output_modes,
    });
    let backend = url::Url::parse(agent.backend_url).ok()?;
    let host = backend.host_str()?;
    (!mentions_backend(&skill, host, "")).then_some(skill)
}

/// Replace every URL-shaped string whose host is the backend's with busbar's endpoint, at every
/// depth (member names are never rewritten).
fn rewrite_backend_urls(v: &mut Value, backend_host: &str, endpoint: &str) {
    match v {
        Value::String(s) => {
            if url::Url::parse(s).ok().is_some_and(|u| {
                u.host_str()
                    .is_some_and(|h| h.eq_ignore_ascii_case(backend_host))
            }) {
                s.clear();
                s.push_str(endpoint);
            }
        }
        Value::Array(a) => a
            .iter_mut()
            .for_each(|x| rewrite_backend_urls(x, backend_host, endpoint)),
        Value::Object(o) => o
            .values_mut()
            .for_each(|x| rewrite_backend_urls(x, backend_host, endpoint)),
        _ => {}
    }
}

/// Whether `text` names the backend `host` (lowercase): an occurrence bounded by characters no
/// hostname continues with (so `notexample.com`, `example.community` and `10.0.0.15` do not name
/// `example.com` or `10.0.0.1`).
fn names_host(text: &str, host: &str) -> bool {
    let b = text.as_bytes();
    let label = |c: u8| c.is_ascii_alphanumeric() || c == b'-';
    let one_label = !host.contains(['.', ':']);
    if host.is_empty() {
        return false;
    }
    b.windows(host.len())
        .enumerate()
        .filter(|(_, bytes)| bytes.eq_ignore_ascii_case(host.as_bytes()))
        .any(|(at, _)| {
            let end = at + host.len();
            let before = at.checked_sub(1).map(|i| b[i]);
            let after = b.get(end).copied();

            let longer_before =
                before.is_some_and(|c| label(c) || (c == b'.' && at >= 2 && label(b[at - 2])));
            let longer_after = after.is_some_and(|c| {
                label(c) || (c == b'.' && b.get(end + 1).is_some_and(|n| label(*n)))
            });
            if longer_before || longer_after {
                return false;
            }
            if !one_label {
                return true;
            }
            let authority = b[..at].ends_with(b"//") || before == Some(b'@');
            let ported = after == Some(b':') && b.get(end + 1).is_some_and(u8::is_ascii_digit);
            authority || ported
        })
}

/// Whether any string in `v` other than busbar's own endpoint (`ours`, exact), or any member
/// name, names the backend host ([`names_host`]): [`collect_mentions`] would find one.
fn mentions_backend(v: &Value, host: &str, ours: &str) -> bool {
    match v {
        Value::String(s) => s != ours && names_host(s, host),
        Value::Array(a) => a.iter().any(|x| mentions_backend(x, host, ours)),
        Value::Object(o) => o
            .iter()
            .any(|(k, x)| names_host(k, host) || mentions_backend(x, host, ours)),
        _ => false,
    }
}

/// Every remaining mention of the backend host ([`names_host`]), with its JSON path; busbar's own
/// endpoint (`ours`, exact) is never a mention.
fn collect_mentions(v: &Value, backend_host: &str, ours: &str, out: &mut Vec<String>) {
    fn walk(v: &Value, host: &str, ours: &str, path: &mut String, out: &mut Vec<String>) {
        match v {
            Value::String(s) => {
                if s != ours && names_host(s, host) {
                    // busbar:expect(bp::clone_alloc, reason = "error: the leak refusal keeps the path of each mention")
                    let mention = path.clone();
                    out.push(mention);
                }
            }
            Value::Array(a) => {
                for (i, x) in a.iter().enumerate() {
                    use std::fmt::Write;
                    let old = path.len();
                    write!(path, "[{i}]").expect("writing to a String cannot fail");
                    walk(x, host, ours, path, out);
                    path.truncate(old);
                }
            }
            Value::Object(o) => {
                for (k, x) in o {
                    if names_host(k, host) {
                        #[expect(
                            clippy::disallowed_methods,
                            reason = "error: the leak refusal names the member that names the backend"
                        )]
                        let mention = format!("{path}.{k} (member NAME)");
                        out.push(mention);
                    }
                    let old = path.len();
                    path.push('.');
                    path.push_str(k);
                    walk(x, host, ours, path, out);
                    path.truncate(old);
                }
            }
            _ => {}
        }
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the leak refusal's paths are rooted at `$`"
    )]
    let mut path = "$".to_string();
    walk(v, backend_host, ours, &mut path, out);
}

#[cfg(test)]
#[path = "tests/served_card_tests.rs"]
mod tests;
