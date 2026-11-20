// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! An agent card's signatures, put to core's verification (docs/a2a.md "What Busbar verifies"; A2A v1.0
//! `AgentCardSignature`: a detached JWS over the card's RFC 8785 canonical JSON without its `signatures`
//! member). What is signed is the plane's to say; whether it is signed by the operator's out-of-band root is
//! core's: the plane states TRUST(TRUST_VERIFY) with the payload and the signatures and never sees the root,
//! never picks the algorithm and never decides authenticity.

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::plane::{self, tag, TrustRec};
use busbar_plugin_abi::records::{Reply, Writer};
use sonic_rs::{JsonContainerTrait, JsonType, JsonValueTrait, Value};

/// The card member that holds its signatures, and is not itself signed.
const SIGNATURES: &str = "signatures";

/// The card is not one JSON document within the plane's nesting bound.
pub(crate) const NOT_JSON: &str = "the agent's card is not JSON";
/// The card is JSON but not an object.
pub(crate) const NOT_OBJECT: &str = "the agent's card is not a JSON object";
/// One object names a member twice: which of the two was signed is not knowable.
pub(crate) const DUPLICATE: &str =
    "the agent's card names one member twice, so what was signed is ambiguous";
/// A number that has no canonical form (RFC 8785 3.2.2.3: finite IEEE 754 doubles only).
pub(crate) const NUMBER: &str = "the agent's card holds a number that has no canonical form";
/// No `signatures` member, or an empty one.
pub(crate) const UNSIGNED: &str =
    "the agent's card carries no signatures; an agent pinned by jws_issuer_key must sign its card";
/// `signatures` is not an array.
pub(crate) const NOT_ARRAY: &str = "the agent's card `signatures` member is not an array";

/// What [`ask`] did.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Asked {
    /// TRUST(TRUST_VERIFY) is stated; core's answer follows.
    Put,
    /// Nothing was stated: the card cannot be verified, for this reason. It is a failed sighting.
    Refused(&'static str),
}

/// The bytes the card's signatures sign: its RFC 8785 canonical JSON without its top-level `signatures`
/// member (members sorted by their UTF-16 code units, no insignificant whitespace, strings escaped only where
/// JSON requires, numbers in their ECMAScript form).
pub(crate) fn payload(card: &[u8]) -> Result<Vec<u8>, &'static str> {
    let card = crate::json::parse(card).map_err(|_| NOT_JSON)?;
    if card.get_type() != JsonType::Object {
        return Err(NOT_OBJECT);
    }
    let mut out = String::new();
    canonical(&mut out, &card, Some(SIGNATURES))?;
    Ok(out.into_bytes())
}

/// The card's `signatures` array, as the agent wrote it.
pub(crate) fn signatures(card: &[u8]) -> Result<Vec<u8>, &'static str> {
    let parsed = crate::json::parse(card).map_err(|_| NOT_JSON)?;
    let Some(member) = parsed.as_object().and_then(|card| card.get(&SIGNATURES)) else {
        return Err(if parsed.get_type() == JsonType::Object {
            UNSIGNED
        } else {
            NOT_OBJECT
        });
    };
    let Some(array) = member.as_array() else {
        return Err(NOT_ARRAY);
    };
    if array.is_empty() {
        return Err(UNSIGNED);
    }
    let raw = sonic_rs::get_from_slice(card, [SIGNATURES]).map_err(|_| NOT_JSON)?;
    Ok(raw.as_raw_str().as_bytes().to_vec())
}

/// State TRUST(TRUST_VERIFY) for `agent`'s `card` under `check`: TR_PARTY the agent, TR_PAYLOAD
/// [`payload`], TR_SIGNATURES [`signatures`]. Nothing is stated for a card that cannot be verified
/// ([`Asked::Refused`]): a card with no signatures is a failed sighting without asking.
pub(crate) fn ask<W: Writer>(
    out: &mut W,
    agent: &str,
    card: &[u8],
    check: u32,
) -> Result<Asked, Fail> {
    let signed = match payload(card) {
        Ok(signed) => signed,
        Err(why) => return Ok(Asked::Refused(why)),
    };
    let signatures = match signatures(card) {
        Ok(signatures) => signatures,
        Err(why) => return Ok(Asked::Refused(why)),
    };
    let mut tail = Reply::new();
    tail.put_text(tag::TR_PARTY, agent)?;
    tail.put(tag::TR_PAYLOAD, &signed)?;
    tail.put(tag::TR_SIGNATURES, &signatures)?;
    out.put_pod_tail(
        tag::TRUST,
        &TrustRec {
            check,
            op: plane::TRUST_VERIFY,
        },
        tail.as_bytes(),
    )?;
    Ok(Asked::Put)
}

/// Write `value` in its canonical form, leaving out the member named `skip` of this object (not of any
/// nested one).
fn canonical(out: &mut String, value: &Value, skip: Option<&str>) -> Result<(), &'static str> {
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
                canonical(out, item, None)?;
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
                if Some(name) == skip {
                    continue;
                }
                if !first {
                    out.push(',');
                }
                first = false;
                string(out, name);
                out.push(':');
                canonical(out, member, None)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// A JSON string as RFC 8785 3.2.2.2 writes it: `"` and `\` escaped, the five short control escapes, every
/// other control character as a lowercase `\u00xx`, everything else as itself.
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

/// A number as RFC 8785 3.2.2.3 writes it: the ECMAScript `Number.prototype.toString` of the IEEE 754 double
/// (shortest round-trip digits; plain notation for exponents from -6 to 20, else `d.ddde±n`; `-0` as `0`).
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
        out.push(if n - 1 >= 0 { '+' } else { '-' });
        out.push_str(&(n - 1).abs().to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_plugin_abi::records::Records;

    fn canonical_of(text: &str) -> String {
        let value: Value = sonic_rs::from_str(text).unwrap();
        let mut out = String::new();
        canonical(&mut out, &value, None).unwrap();
        out
    }

    #[test]
    fn the_payload_is_the_card_sorted_and_compact_without_its_signatures() {
        let card = br#"{ "version": "1", "name": "billing agent",
            "signatures": [{"protected": "e30", "signature": "c2ln"}],
            "capabilities": {}, "skills": [], "defaultInputModes": ["text/plain"] }"#;
        let signed = payload(card).unwrap();
        assert_eq!(
            String::from_utf8(signed).unwrap(),
            r#"{"capabilities":{},"defaultInputModes":["text/plain"],"name":"billing agent","skills":[],"version":"1"}"#
        );
        // Only the card's own `signatures` member is left out, never a nested one.
        let nested = br#"{"b":{"signatures":1},"a":2,"signatures":[]}"#;
        assert_eq!(
            String::from_utf8(payload(nested).unwrap()).unwrap(),
            r#"{"a":2,"b":{"signatures":1}}"#
        );
    }

    #[test]
    fn strings_are_escaped_as_rfc_8785_writes_them() {
        // RFC 8785 3.2.2.2's example string, read from its JSON escapes.
        assert_eq!(
            canonical_of(r#""€$\u000f\u000aA'B\"\\\\\"\/""#),
            "\"€$\\u000f\\nA'B\\\"\\\\\\\\\\\"/\""
        );
        assert_eq!(
            canonical_of(r#""\u0008\t\f\r\u007f""#),
            "\"\\b\\t\\f\\r\u{7f}\""
        );
    }

    #[test]
    fn members_sort_by_utf16_code_units() {
        // RFC 8785 3.2.3's own example: the UTF-16 order puts U+1F600 (a surrogate pair) before U+FB33.
        let sorted = canonical_of(
            r#"{"€":"Euro Sign","\r":"Carriage Return","דּ":"Hebrew Letter Dalet With Dagesh","1":"One","😀":"Emoji: Grinning Face","\u0080":"Control","ö":"Latin Small Letter O With Diaeresis"}"#,
        );
        let names = [
            "\r",
            "1",
            "\u{80}",
            "\u{f6}",
            "\u{20ac}",
            "\u{1f600}",
            "\u{fb33}",
        ];
        let mut at = 0;
        for name in names {
            let mut quoted = String::new();
            string(&mut quoted, name);
            let found = sorted[at..].find(&quoted).expect("in order");
            at += found + quoted.len();
        }
    }

    #[test]
    fn numbers_take_their_ecmascript_form() {
        for (text, canonical) in [
            ("0", "0"),
            ("-0", "0"),
            ("1", "1"),
            ("1.0", "1"),
            ("-1.5", "-1.5"),
            ("100", "100"),
            ("1e21", "1e+21"),
            ("1e20", "100000000000000000000"),
            ("123456789012345680000", "123456789012345680000"),
            ("0.000001", "0.000001"),
            ("1e-7", "1e-7"),
            ("4.35", "4.35"),
            ("0.002", "0.002"),
            ("1.5e300", "1.5e+300"),
            ("9007199254740993", "9007199254740992"),
            ("333333333.33333329", "333333333.3333333"),
            ("5e-324", "5e-324"),
            ("1.7976931348623157e308", "1.7976931348623157e+308"),
        ] {
            assert_eq!(canonical_of(text), canonical, "{text}");
        }
    }

    #[test]
    fn a_member_named_twice_is_refused() {
        assert_eq!(payload(br#"{"name":"a","name":"b"}"#), Err(DUPLICATE));
        assert_eq!(payload(br#"{"x":{"k":1,"k":1}}"#), Err(DUPLICATE));
    }

    #[test]
    fn a_card_with_no_signatures_cannot_be_asked_about() {
        assert_eq!(signatures(br#"{"name":"a"}"#), Err(UNSIGNED));
        assert_eq!(
            signatures(br#"{"name":"a","signatures":[]}"#),
            Err(UNSIGNED)
        );
        assert_eq!(
            signatures(br#"{"signatures":{"protected":"e30"}}"#),
            Err(NOT_ARRAY)
        );
        assert_eq!(signatures(b"[]"), Err(NOT_OBJECT));
        assert_eq!(payload(b"[]"), Err(NOT_OBJECT));
        let mut out = Reply::new();
        assert_eq!(
            ask(&mut out, "billing", br#"{"name":"a"}"#, 7).unwrap(),
            Asked::Refused(UNSIGNED)
        );
        assert!(out.as_bytes().is_empty(), "nothing is stated");
    }

    #[test]
    fn ask_states_one_trust_verify_with_the_payload_and_the_signatures_as_written() {
        let card = br#"{"name":"a","signatures":[ {"protected":"e30","signature":"c2ln"} ]}"#;
        let mut out = Reply::new();
        assert_eq!(ask(&mut out, "billing", card, 7).unwrap(), Asked::Put);
        let recs: Vec<_> = Records::new(out.as_bytes()).flatten().collect();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].tag, tag::TRUST);
        let (rec, tail) = recs[0].pod_tail::<TrustRec>().unwrap();
        assert_eq!((rec.check, rec.op), (7, plane::TRUST_VERIFY));
        let mut seen = Vec::new();
        for piece in Records::new(tail).flatten() {
            seen.push((piece.tag, piece.body.to_vec()));
        }
        assert_eq!(
            seen,
            vec![
                (tag::TR_PARTY, b"billing".to_vec()),
                (tag::TR_PAYLOAD, br#"{"name":"a"}"#.to_vec()),
                (
                    tag::TR_SIGNATURES,
                    br#"[ {"protected":"e30","signature":"c2ln"} ]"#.to_vec()
                ),
            ]
        );
    }
}
