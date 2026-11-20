// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The suite's signature and its one secret, each made by the party it stands in for.
//!
//! THE ISSUER'S. busbar refuses to approve a registration with no authenticity root, and the TLS
//! roots need a certificate the platform trusts; a JWS-signed card (A2A 8.4) is the root a vendor
//! with no PKI relationship offers. The vendor front signs the backend's card with an Ed25519 key it
//! generates (detached JWS over the RFC 8785 canonical card, `signatures` removed), and the operator
//! pins that key (`pin.mechanism: jws_issuer_key`). busbar verifies the whole thing itself.
//!
//! THE OPERATOR'S. The admin API is reached with the deployment's operator token (the
//! `admin-tokens` provider holds only its SHA-256), generated here per run and never written out.
//! The caller's audience-bound key is minted by busbar itself over that API (`audience` on
//! `POST /api/v1/admin/keys`): this suite signs no key.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde_json::Value;

/// The DER SubjectPublicKeyInfo prefix of an Ed25519 key (RFC 8410).
const ED25519_KEY_INFO_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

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

/// `bytes` random bytes from the system's generator, as lowercase hex: the operator token.
pub(crate) fn random_hex(bytes: usize) -> Result<String, String> {
    let mut buf = vec![0u8; bytes];
    ring::rand::SecureRandom::fill(&SystemRandom::new(), &mut buf)
        .map_err(|_| "the system's random generator failed".to_owned())?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}
