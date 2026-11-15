// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! RFC 8785 (JCS) canonicalization for A2A `AgentCardSignature` verification via core's `TRUST(TRUST_VERIFY)`.

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::plane;
use busbar_plugin_sdk::spans::{resolve_pointer, Resolved};
use busbar_plugin_sdk::typed::plane::{Sink, Staged};

use crate::json::{JsonType, JsonValueTrait, Value};
use crate::wire::OutSink;

const SIGNATURES: &str = "signatures";

pub(crate) const NOT_JSON: &str = "the agent's card is not JSON";
pub(crate) const NOT_OBJECT: &str = "the agent's card is not a JSON object";
pub(crate) const DUPLICATE: &str =
    "the agent's card names one member twice, so what was signed is ambiguous";
pub(crate) const NUMBER: &str = "the agent's card holds a number that has no canonical form";
pub(crate) const UNSIGNED: &str =
    "the agent's card carries no signatures; an agent pinned by jws_issuer_key must sign its card";
pub(crate) const NOT_ARRAY: &str = "the agent's card `signatures` member is not an array";

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Asked {
    Put,
    Refused(&'static str),
}

// RFC 8785 canonical JSON without top-level `signatures` (applying A2A v1.0 §8.4.1 default omission on 1.0 cards).
pub(crate) fn payload(card: &Value) -> Result<Vec<u8>, &'static str> {
    if !card.is_object() {
        return Err(NOT_OBJECT);
    }
    let schema = if card.get("supportedInterfaces").is_array() {
        Field::ModernCard
    } else {
        Field::LegacyCard
    };
    let mut out = String::new();
    canonical(&mut out, card, schema)?;
    Ok(out.into_bytes())
}

fn signatures<'a>(parsed: &Value, card: &'a [u8]) -> Result<&'a [u8], &'static str> {
    let member = parsed.get(SIGNATURES).ok_or(UNSIGNED)?;
    let Some(array) = member.as_array() else {
        return Err(NOT_ARRAY);
    };
    if array.is_empty() {
        return Err(UNSIGNED);
    }
    match resolve_pointer(card, "/signatures") {
        Resolved::Found(span) => Ok(span.of(card)),
        _ => Err(NOT_JSON),
    }
}

pub(crate) fn ask(
    out: &mut dyn OutSink,
    agent: &str,
    card: &[u8],
    parsed: &Value,
    check: u32,
) -> Result<Asked, Fail> {
    let signed = match payload(parsed) {
        Ok(signed) => signed,
        Err(why) => return Ok(Asked::Refused(why)),
    };
    let signatures = match signatures(parsed, card) {
        Ok(signatures) => signatures,
        Err(why) => return Ok(Asked::Refused(why)),
    };
    let mut tail = Staged::new();
    tail.tr_party(agent)?;
    tail.tr_payload(&signed)?;
    tail.tr_signatures(signatures)?;
    out.trust(check, plane::TRUST_VERIFY, &tail)?;
    Ok(Asked::Put)
}

/// The 1.0 AgentCard fields whose children or implicit defaults matter for §8.4.1.
/// Required values and explicitly present optional scalars are written verbatim. Unknown
/// members and google.protobuf.Struct contents have no AgentCard field rules.
#[derive(Clone, Copy)]
enum Field {
    Json,
    Optional,
    LegacyCard,
    ModernCard,
    Interface,
    Capabilities,
    Extension,
    Skill,
    Requirement,
    StringList,
    SecurityScheme,
    DescribedScheme,
    HttpScheme,
    OAuthScheme,
    Flows,
    AuthorizationCode,
    TokenFlow,
    ImplicitFlow,
    PasswordFlow,
    String,
    Bool,
    RequiredArray(&'static Self),
    Repeated(&'static Self),
    Map(&'static Self),
}

impl Field {
    fn member(self, name: &str) -> Self {
        use Field::*;
        match (self, name) {
            (ModernCard, "supportedInterfaces") => RequiredArray(&Interface),
            (ModernCard, "skills") => RequiredArray(&Skill),
            (ModernCard, "capabilities") => Capabilities,
            (ModernCard, "documentationUrl" | "iconUrl" | "provider")
            | (Capabilities, "streaming" | "pushNotifications" | "extendedAgentCard")
            | (Extension, "params") => Optional,
            (ModernCard, "securitySchemes") => Map(&SecurityScheme),
            (ModernCard | Skill, "securityRequirements") => Repeated(&Requirement),
            (Interface, "tenant") | (Extension, "uri" | "description") => String,
            (Capabilities, "extensions") => Repeated(&Extension),
            (Extension, "required") => Bool,
            (Skill, "examples" | "inputModes" | "outputModes") | (StringList, "list") => {
                Repeated(&Json)
            }
            (Requirement, "schemes") => Map(&StringList),
            (Map(entry), _) => *entry,
            (
                SecurityScheme,
                "apiKeySecurityScheme" | "openIdConnectSecurityScheme" | "mtlsSecurityScheme",
            ) => DescribedScheme,
            (SecurityScheme, "httpAuthSecurityScheme") => HttpScheme,
            (SecurityScheme, "oauth2SecurityScheme") => OAuthScheme,
            (DescribedScheme | HttpScheme | OAuthScheme, "description")
            | (HttpScheme, "bearerFormat")
            | (OAuthScheme, "oauth2MetadataUrl") => String,
            (OAuthScheme, "flows") => Flows,
            (Flows, "authorizationCode") => AuthorizationCode,
            (Flows, "clientCredentials" | "deviceCode") => TokenFlow,
            (Flows, "implicit") => ImplicitFlow,
            (Flows, "password") => PasswordFlow,
            (AuthorizationCode | TokenFlow | ImplicitFlow | PasswordFlow, "refreshUrl")
            | (ImplicitFlow, "authorizationUrl")
            | (PasswordFlow, "tokenUrl") => String,
            (AuthorizationCode, "pkceRequired") => Bool,
            (ImplicitFlow | PasswordFlow, "scopes") => Map(&Json),
            _ => Json,
        }
    }

    fn item(self) -> Self {
        match self {
            Self::Repeated(item) | Self::RequiredArray(item) => *item,
            _ => Self::Json,
        }
    }

    fn implicit_default(self, value: &Value) -> bool {
        // ProtoJSON null leaves a declared field unset. Map keys and Struct members are data.
        if value.is_null() {
            return matches!(
                self,
                Self::Optional
                    | Self::String
                    | Self::Bool
                    | Self::Repeated(_)
                    | Self::Map(_)
                    | Self::DescribedScheme
                    | Self::HttpScheme
                    | Self::OAuthScheme
                    | Self::AuthorizationCode
                    | Self::TokenFlow
                    | Self::ImplicitFlow
                    | Self::PasswordFlow
            );
        }
        match self {
            Self::Repeated(_) => value.as_array().is_some_and(|array| array.is_empty()),
            Self::Map(_) => value.as_object().is_some_and(|map| map.is_empty()),
            Self::String => value.as_str() == Some(""),
            Self::Bool => value.as_bool() == Some(false),
            _ => false,
        }
    }
}

/// Write JCS in one pass over the parsed tree, applying the card's field rules at each member.
fn canonical(out: &mut String, value: &Value, field: Field) -> Result<(), &'static str> {
    match value.get_type() {
        JsonType::Null => out.push_str("null"),
        JsonType::Boolean => out.push_str(if value.as_bool() == Some(true) {
            "true"
        } else {
            "false"
        }),
        JsonType::Number => number(out, value.as_f64().ok_or(NUMBER)?)?,
        JsonType::String => string(out, value.as_str().unwrap_or_default()),
        JsonType::Array => {
            out.push('[');
            for (i, item) in value
                .as_array()
                .into_iter()
                .flat_map(|a| a.iter())
                .enumerate()
            {
                if i > 0 {
                    out.push(',');
                }
                canonical(out, item, field.item())?;
            }
            out.push(']');
        }
        JsonType::Object => {
            let mut members: Vec<(&str, &Value)> = Vec::new();
            members.extend(
                value
                    .as_object()
                    .into_iter()
                    .flat_map(|object| object.iter()),
            );
            members.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            if members.windows(2).any(|pair| pair[0].0 == pair[1].0) {
                return Err(DUPLICATE);
            }
            out.push('{');
            let mut first = true;
            for (name, member) in members {
                if matches!(field, Field::LegacyCard | Field::ModernCard) && name == SIGNATURES {
                    continue;
                }
                let child = field.member(name);
                if child.implicit_default(member) {
                    continue;
                }
                if !first {
                    out.push(',');
                }
                first = false;
                string(out, name);
                out.push(':');
                canonical(out, member, child)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

// RFC 8785 §3.2.2.2 string escaping.
fn string(out: &mut String, text: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if u32::from(c) < 0x20 => {
                let code = u32::from(c);
                out.push_str("\\u00");
                for nibble in [code >> 4, code & 0x0f] {
                    out.push(char::from(HEX[usize::try_from(nibble).unwrap_or_default()]));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

// RFC 8785 §3.2.2.3 (ECMAScript `Number.prototype.toString` formatting for finite IEEE 754 doubles).
fn number(out: &mut String, value: f64) -> Result<(), &'static str> {
    if !value.is_finite() {
        return Err(NUMBER);
    }
    if value == 0.0 {
        out.push('0');
        return Ok(());
    }
    if value < 0.0 {
        out.push('-');
    }
    // Rust's `{:e}` is the shortest digit string that round-trips: `d[.ddd]e<exp>`.
    let shortest = format!("{:e}", value.abs());
    let (mantissa, exponent) = shortest.split_once('e').ok_or(NUMBER)?;
    let exponent: i64 = exponent.parse().map_err(|_| NUMBER)?;
    let mut digits = String::with_capacity(mantissa.len());
    digits.extend(mantissa.chars().filter(|c| *c != '.'));
    let k = i64::try_from(digits.len()).map_err(|_| NUMBER)?;
    // The decimal point sits after `n` digits.
    let n = exponent + 1;
    let zeros = |out: &mut String, count: i64| {
        for _ in 0..count {
            out.push('0');
        }
    };
    if k <= n && n <= 21 {
        out.push_str(&digits);
        zeros(out, n - k);
    } else if 0 < n && n <= 21 {
        let point = usize::try_from(n).map_err(|_| NUMBER)?;
        out.push_str(&digits[..point]);
        out.push('.');
        out.push_str(&digits[point..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        zeros(out, -n);
        out.push_str(&digits);
    } else {
        out.push_str(&digits[..1]);
        if k > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        out.push(if n > 0 { '+' } else { '-' });
        out.push_str(&(n - 1).abs().to_string());
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/card_verify_tests.rs"]
mod tests;
