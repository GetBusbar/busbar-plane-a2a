// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The two hashes taken over an agent card, and the per-skill digests.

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

use std::collections::btree_map::Entry;
use std::collections::BTreeMap;

use busbar_contract::abi::sdk::digest::sha256_tagged;
use serde_json::Value;

use super::canonical::{canonicalize, CanonicalError};

/// What went wrong reading or hashing a card. Each arm is a case where continuing would produce an
/// approval an operator could not reason about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CardError {
    /// The document is not a JSON object, so it is not a card at all.
    NotAnObject,
    /// A present skill set is neither the proto default nor an array of skills.
    InvalidSkills,
    /// The document cannot be canonicalized, so no reproducible hash exists for it.
    Canonical(CanonicalError),
    /// A skill carries no `id`, so there is nothing for an operator to approve it BY. An index would
    /// be worse than an error: re-ordering the array would silently move every approval.
    SkillWithoutId,
    /// Two skills share one `id`. Whichever won would decide what "approved `plan` at this digest"
    /// meant, so the ambiguity is refused rather than resolved.
    DuplicateSkillId(String),
}

impl std::fmt::Display for CardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CardError::NotAnObject => write!(f, "agent card is not a JSON object"),
            CardError::InvalidSkills => write!(f, "agent card skills must be an array"),
            CardError::Canonical(e) => write!(f, "agent card cannot be canonicalized: {e}"),
            CardError::SkillWithoutId => {
                write!(
                    f,
                    "agent card declares a skill with no `id` to approve it by"
                )
            }
            CardError::DuplicateSkillId(id) => write!(
                f,
                "agent card declares the skill id `{id}` twice; which one an approval refers to is \
                 ambiguous"
            ),
        }
    }
}

impl From<CanonicalError> for CardError {
    fn from(e: CanonicalError) -> Self {
        CardError::Canonical(e)
    }
}

thread_local! {
    /// The canonical form a card or skill is hashed from, reused across hashes on this thread.
    static CANONICAL: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

/// The tagged SHA-256 of `value`'s canonical form, written into this thread's reused buffer.
fn canonical_digest(value: &Value) -> Result<String, CanonicalError> {
    CANONICAL.with_borrow_mut(|canonical| {
        canonical.clear();
        canonicalize(value, canonical)?;
        Ok(sha256_tagged(canonical.as_bytes()))
    })
}

/// THE PINNED FINGERPRINT: a hash of the canonical WHOLE card, signatures included.
pub fn fingerprint(card: &Value) -> Result<String, CardError> {
    if !card.is_object() {
        return Err(CardError::NotAnObject);
    }
    canonical_digest(card).map_err(CardError::from)
}

/// THE JWS PAYLOAD: the canonical card with `signatures` removed, because a signature cannot cover itself.
pub fn signing_payload(card: &Value) -> Result<String, CardError> {
    let obj = card.as_object().ok_or(CardError::NotAnObject)?;
    let message = if obj.get("supportedInterfaces").is_some_and(Value::is_array) {
        CARD
    } else {
        &[]
    };
    let mut out = String::new();
    write_message(card, message, true, &mut out)?;
    Ok(out)
}

/// How one member of an agent card's messages reads under proto3 field presence (A2A v1.0 §5.7),
/// by its ProtoJSON name. A member a message's table does not name is `REQUIRED`, `optional`, or
/// not declared, and is kept as it is.
#[derive(Clone, Copy)]
enum Member {
    /// Implicit presence (neither `REQUIRED` nor `optional`): omitted at its default (`""`,
    /// `false`, `0`, `[]`, `{}`).
    Implicit,
    /// A repeated message field, each entry that message; omitted when empty unless `REQUIRED`
    /// (`true`).
    List(Message, bool),
    /// A map whose values are that message: omitted when empty.
    Map(Message),
    /// A singular message field (explicit presence): kept when present, read inside.
    Of(Message),
}

/// One proto message of the card: its members that are not simply kept.
type Message = &'static [(&'static str, Member)];

/// `AgentCard` (`signatures` is removed before this is read).
const CARD: Message = &[
    ("supportedInterfaces", Member::List(INTERFACE, true)),
    ("capabilities", Member::Of(CAPABILITIES)),
    ("securitySchemes", Member::Map(SCHEME)),
    ("securityRequirements", Member::List(REQUIREMENT, false)),
    ("skills", Member::List(SKILL, true)),
];
/// `AgentInterface`.
const INTERFACE: Message = &[("tenant", Member::Implicit)];
/// `AgentCapabilities` (`streaming`, `pushNotifications`, `extendedAgentCard` are `optional`).
const CAPABILITIES: Message = &[("extensions", Member::List(EXTENSION, false))];
/// `AgentExtension` (`params` is a `Struct`, a message: kept when present).
const EXTENSION: Message = &[
    ("uri", Member::Implicit),
    ("description", Member::Implicit),
    ("required", Member::Implicit),
];
/// `AgentSkill`.
const SKILL: Message = &[
    ("examples", Member::Implicit),
    ("inputModes", Member::Implicit),
    ("outputModes", Member::Implicit),
    ("securityRequirements", Member::List(REQUIREMENT, false)),
];
/// `SecurityRequirement`.
const REQUIREMENT: Message = &[("schemes", Member::Map(STRING_LIST))];
/// `StringList`.
const STRING_LIST: Message = &[("list", Member::Implicit)];
/// `SecurityScheme` (a oneof of messages).
const SCHEME: Message = &[
    ("apiKeySecurityScheme", Member::Of(DESCRIBED)),
    ("httpAuthSecurityScheme", Member::Of(HTTP_AUTH)),
    ("oauth2SecurityScheme", Member::Of(OAUTH2)),
    ("openIdConnectSecurityScheme", Member::Of(DESCRIBED)),
    ("mtlsSecurityScheme", Member::Of(DESCRIBED)),
];
/// `APIKeySecurityScheme`, `OpenIdConnectSecurityScheme`, `MutualTlsSecurityScheme`: only `description` is implicit.
const DESCRIBED: Message = &[("description", Member::Implicit)];
/// `HTTPAuthSecurityScheme`.
const HTTP_AUTH: Message = &[
    ("description", Member::Implicit),
    ("bearerFormat", Member::Implicit),
];
/// `OAuth2SecurityScheme`.
const OAUTH2: Message = &[
    ("description", Member::Implicit),
    ("flows", Member::Of(FLOWS)),
    ("oauth2MetadataUrl", Member::Implicit),
];
/// `OAuthFlows` (a oneof of messages).
const FLOWS: Message = &[
    ("authorizationCode", Member::Of(AUTHORIZATION_CODE)),
    ("clientCredentials", Member::Of(REFRESHED)),
    ("implicit", Member::Of(IMPLICIT_FLOW)),
    ("password", Member::Of(PASSWORD_FLOW)),
    ("deviceCode", Member::Of(REFRESHED)),
];
/// `AuthorizationCodeOAuthFlow`.
const AUTHORIZATION_CODE: Message = &[
    ("refreshUrl", Member::Implicit),
    ("pkceRequired", Member::Implicit),
];
/// `ClientCredentialsOAuthFlow`, `DeviceCodeOAuthFlow`: only `refreshUrl` is implicit.
const REFRESHED: Message = &[("refreshUrl", Member::Implicit)];
/// `ImplicitOAuthFlow` (no member is `REQUIRED`).
const IMPLICIT_FLOW: Message = &[
    ("authorizationUrl", Member::Implicit),
    ("refreshUrl", Member::Implicit),
    ("scopes", Member::Implicit),
];
/// `PasswordOAuthFlow` (no member is `REQUIRED`).
const PASSWORD_FLOW: Message = &[
    ("tokenUrl", Member::Implicit),
    ("refreshUrl", Member::Implicit),
    ("scopes", Member::Implicit),
];

/// Whether `v` is a proto default as ProtoJSON writes one.
fn is_default(v: &Value) -> bool {
    match v {
        Value::String(s) => s.is_empty(),
        Value::Bool(b) => !b,
        Value::Number(n) => n.as_f64() == Some(0.0),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        Value::Null => false,
    }
}

/// Canonicalize borrowed card fields while omitting the proto defaults in their message schema.
fn write_message(
    value: &Value,
    message: Message,
    root: bool,
    out: &mut String,
) -> Result<(), CanonicalError> {
    use super::canonical::{write_string, write_value};
    let Some(obj) = value.as_object() else {
        return write_value(value, out);
    };
    let mut fields: Vec<_> = obj.iter().collect();
    fields.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
    out.push('{');
    let mut separator = "";
    for (name, value) in fields {
        if root && name == "signatures" {
            continue;
        }
        let member = message
            .iter()
            .find(|(key, _)| *key == name.as_str())
            .map(|(_, m)| *m);
        if matches!(
            member,
            Some(Member::Implicit | Member::List(_, false) | Member::Map(_))
        ) && is_default(value)
        {
            continue;
        }
        out.push_str(separator);
        separator = ",";
        write_string(name, out);
        out.push(':');
        match member {
            Some(Member::Of(inner)) => write_message(value, inner, false, out)?,
            Some(Member::List(inner, _)) if value.is_array() => {
                out.push('[');
                for (index, item) in value.as_array().into_iter().flatten().enumerate() {
                    if index != 0 {
                        out.push(',');
                    }
                    write_message(item, inner, false, out)?;
                }
                out.push(']');
            }
            Some(Member::Map(inner)) if value.is_object() => {
                let mut entries: Vec<_> = value.as_object().into_iter().flatten().collect();
                entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
                out.push('{');
                for (index, (key, item)) in entries.into_iter().enumerate() {
                    if index != 0 {
                        out.push(',');
                    }
                    write_string(key, out);
                    out.push(':');
                    write_message(item, inner, false, out)?;
                }
                out.push('}');
            }
            _ => write_value(value, out)?,
        }
    }
    out.push('}');
    Ok(())
}

/// The capability set the plane-neutral machine compares: skill id to a digest of that skill's canonical form.
pub fn skill_digests(card: &Value) -> Result<BTreeMap<String, String>, CardError> {
    let skills = match card
        .as_object()
        .ok_or(CardError::NotAnObject)?
        .get("skills")
    {
        None | Some(Value::Null) => &[][..],
        Some(Value::Array(skills)) => skills.as_slice(),
        Some(_) => return Err(CardError::InvalidSkills),
    };
    let mut out = BTreeMap::new();
    for skill in skills {
        let id = skill
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or(CardError::SkillWithoutId)?;
        let digest = canonical_digest(skill)?;
        match out.entry(id.to_string()) {
            // The refusal takes the id the map already holds: no second copy.
            Entry::Occupied(held) => {
                return Err(CardError::DuplicateSkillId(held.remove_entry().0))
            }
            Entry::Vacant(slot) => {
                slot.insert(digest);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
#[path = "tests/card_tests.rs"]
mod tests;
