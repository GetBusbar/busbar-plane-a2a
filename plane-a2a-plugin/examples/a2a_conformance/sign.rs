// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The suite's two signatures, each made by the party it stands in for.
//!
//! THE ISSUER'S. busbar refuses to approve a registration with no authenticity root, and the TLS
//! roots need a certificate the platform trusts; a JWS-signed card (A2A 8.4) is the root a vendor
//! with no PKI relationship offers. The vendor front signs the backend's card with an Ed25519 key it
//! generates (detached JWS over the RFC 8785 canonical card, `signatures` removed), and the operator
//! pins that key (`pin.mechanism: jws_issuer_key`). busbar verifies the whole thing itself.
//!
//! THE OPERATOR'S. busbar's A2A mount is an audience-checked ingress: it refuses any key whose `a`
//! claim is not exactly `<public_url>/a2a`. This suite generated the deployment's signing key
//! (`busbar --generate-signing-key`), so it holds the authorization server's role and signs one
//! audience-bound key with it, in busbar's own token format: `bbk_` + base64url(claims JSON) + `.` +
//! base64url(Ed25519 signature over those bytes). Every check inside busbar runs untouched.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde_json::Value;

/// The DER SubjectPublicKeyInfo prefix of an Ed25519 key (RFC 8410).
const ED25519_KEY_INFO_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// busbar's key prefix (`governance::signing::TOKEN_PREFIX`).
const TOKEN_PREFIX: &str = "bbk_";

pub(crate) struct Issuer {
    pair: Ed25519KeyPair,
}

impl Issuer {
    pub(crate) fn generate() -> Result<Self, String> {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .map_err(|_| "no Ed25519 issuer key could be generated".to_owned())?;
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|_| "the generated issuer key does not read back".to_owned())?;
        Ok(Self { pair })
    }

    /// The issuer key as the operator pins it: base64 DER SubjectPublicKeyInfo.
    pub(crate) fn key_info(&self) -> String {
        let mut der = ED25519_KEY_INFO_PREFIX.to_vec();
        der.extend_from_slice(self.pair.public_key().as_ref());
        STANDARD.encode(der)
    }

    /// Replace `card`'s `signatures` with this issuer's one detached JWS over the rest of it.
    pub(crate) fn sign_card(&self, card: &mut Value) -> Result<(), String> {
        let Some(map) = card.as_object_mut() else {
            return Err("the backend's card is not a JSON object".to_owned());
        };
        map.remove("signatures");
        let mut canonical = String::new();
        jcs(card, &mut canonical)?;
        let payload = URL_SAFE_NO_PAD.encode(canonical.as_bytes());
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","kid":"conformance-vendor"}"#);
        let signature = self.pair.sign(format!("{header}.{payload}").as_bytes());
        let entry = serde_json::json!([{
            "protected": header,
            "signature": URL_SAFE_NO_PAD.encode(signature.as_ref()),
        }]);
        if let Some(map) = card.as_object_mut() {
            map.insert("signatures".to_owned(), entry);
        }
        Ok(())
    }
}

/// RFC 8785 canonical JSON of `v`, appended to `out`: members sorted by their UTF-16 code units,
/// no whitespace, strings in JSON's shortest escaping. A card carries integers only; any other
/// number is refused rather than guessed at.
fn jcs(v: &Value, out: &mut String) -> Result<(), String> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else {
                return Err(format!(
                    "the card carries the non-integer number {n}, which this suite does not canonicalize"
                ));
            }
        }
        Value::String(s) => out.push_str(&serde_json::to_string(s).map_err(|e| e.to_string())?),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                jcs(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut names: Vec<&String> = map.keys().collect();
            names.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, name) in names.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(name).map_err(|e| e.to_string())?);
                out.push(':');
                if let Some(member) = map.get(name.as_str()) {
                    jcs(member, out)?;
                }
            }
            out.push('}');
        }
    }
    Ok(())
}

fn seed_of(hex: &str) -> Result<[u8; 32], String> {
    let text = hex.trim().as_bytes();
    if text.len() != 64 {
        return Err(format!(
            "busbar's signing key is {} characters, not the 64 hex characters of an Ed25519 seed",
            text.len()
        ));
    }
    let mut seed = [0u8; 32];
    for (slot, pair) in seed.iter_mut().zip(text.chunks(2)) {
        let digits = std::str::from_utf8(pair).map_err(|_| "busbar's signing key is not text")?;
        *slot = u8::from_str_radix(digits, 16).map_err(|_| "busbar's signing key is not hex")?;
    }
    Ok(seed)
}

/// `plain` (a key busbar minted over its admin API), re-signed with the deployment's signing key
/// for `audience`: the same subject, expiry, key id and generation, plus the `a` claim.
pub(crate) fn audience_key(
    signing_key_hex: &str,
    plain: &str,
    audience: &str,
) -> Result<String, String> {
    let pair = Ed25519KeyPair::from_seed_unchecked(&seed_of(signing_key_hex)?)
        .map_err(|_| "busbar's signing key is not an Ed25519 seed".to_owned())?;
    let body = plain
        .strip_prefix(TOKEN_PREFIX)
        .ok_or("the minted key is not a busbar key (no bbk_ prefix)")?;
    let payload = URL_SAFE_NO_PAD
        .decode(body.split('.').next().unwrap_or_default())
        .map_err(|_| "the minted key's claims are not base64url".to_owned())?;
    let claims: Value = serde_json::from_slice(&payload)
        .map_err(|e| format!("the minted key's claims are not JSON: {e}"))?;
    let (Some(sub), Some(exp), Some(kid)) =
        (claims.get("sub"), claims.get("exp"), claims.get("kid"))
    else {
        return Err(format!(
            "the minted key's claims lack sub, exp or kid: {claims}"
        ));
    };
    let mut text = format!(r#"{{"sub":{sub},"exp":{exp},"kid":{kid}"#);
    if let Some(generation) = claims.get("g") {
        text.push_str(&format!(r#","g":{generation}"#));
    }
    text.push_str(&format!(r#","a":{}}}"#, Value::String(audience.to_owned())));
    let signature = pair.sign(text.as_bytes());
    Ok(format!(
        "{TOKEN_PREFIX}{}.{}",
        URL_SAFE_NO_PAD.encode(text.as_bytes()),
        URL_SAFE_NO_PAD.encode(signature.as_ref())
    ))
}
