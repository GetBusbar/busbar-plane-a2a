// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE OUTBOUND DELEGATION CREDENTIAL, as the `agents:` grammar spells it: a secret reference plus its lease policy, held by busbar and scoped to one registration.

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

use busbar_contract::secret_ref::SecretRef;

/// Where a leased credential is placed on the outbound request.
///
/// An enum rather than a free-form header name because "put this secret wherever the config says"
/// is how a credential ends up in a query string, and a query string is in every access log on the
/// path.
#[derive(Clone, Debug, PartialEq, Eq, Default, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialPlacement {
    /// `Authorization: Bearer <secret>`.
    #[default]
    #[serde(rename = "bearer")]
    AuthorizationHeader,
    /// A named header carrying the secret verbatim (`X-API-Key: <secret>`), which is what several
    /// A2A vendors' `APIKey` security scheme means in practice.
    Header(String),
}

/// THE TWO SPELLINGS the section grammar states (`busbar_contract::section`, `placement:`):
impl<'de> serde::Deserialize<'de> for CredentialPlacement {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Placement;
        impl<'de> serde::de::Visitor<'de> for Placement {
            type Value = CredentialPlacement;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("`bearer` or `{header: <name>}`")
            }
            fn visit_str<E: serde::de::Error>(self, word: &str) -> Result<Self::Value, E> {
                match word {
                    "bearer" => Ok(CredentialPlacement::AuthorizationHeader),
                    other => Err(E::unknown_variant(other, &["bearer", "header"])),
                }
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                use serde::de::Error as _;
                let Some(key) = map.next_key::<String>()? else {
                    return Err(A::Error::invalid_length(0, &self));
                };
                let placement = match key.as_str() {
                    "header" => CredentialPlacement::Header(map.next_value()?),
                    "bearer" => {
                        map.next_value::<serde::de::IgnoredAny>()?;
                        CredentialPlacement::AuthorizationHeader
                    }
                    other => return Err(A::Error::unknown_variant(other, &["bearer", "header"])),
                };
                if map.next_key::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(A::Error::custom(
                        "`placement:` names one placement, not several",
                    ));
                }
                Ok(placement)
            }
            fn visit_enum<A: serde::de::EnumAccess<'de>>(
                self,
                data: A,
            ) -> Result<Self::Value, A::Error> {
                use serde::de::{Error as _, VariantAccess as _};
                let (word, variant) = data.variant::<String>()?;
                match word.as_str() {
                    "bearer" => variant
                        .unit_variant()
                        .map(|()| CredentialPlacement::AuthorizationHeader),
                    "header" => variant.newtype_variant().map(CredentialPlacement::Header),
                    other => Err(A::Error::unknown_variant(other, &["bearer", "header"])),
                }
            }
        }
        deserializer.deserialize_any(Placement)
    }
}

/// The HANDLE plus its lease policy, as the registration holds it. Operator INTENT, so it is
/// overlay state — and the reason `config_validate::secret_refs` now walks the `agents:` arm.
///
/// Consumer configuration retains opaque secret custody and cannot be serialized.
#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboundCredential {
    /// The reference resolved at delegation time. NOT the secret.
    pub secret: SecretRef,
    /// Where the resolved value is placed on the outbound request.
    #[serde(default)]
    pub placement: CredentialPlacement,
    /// How long a minted lease is usable, in milliseconds. Zero is refused at parse: a lease that
    /// has expired before it is used is a credential that can never be presented, and an operator
    /// who wrote `0` meant something they did not get.
    pub lease_ttl_ms: u64,
}
