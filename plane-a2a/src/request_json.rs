// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Owned request JSON can contain a callback credential anywhere in its extensions.

use std::ops::{Deref, DerefMut};

use serde_json::Value;
use zeroize::Zeroize;

use crate::proto::custody::{Decode, Guard, Seed, Wipe};

#[path = "request_json_decode.rs"]
mod decode;

#[cfg(test)]
thread_local! {
    /// What a parse reports to under test: [`crate::stage_probe`]'s count once its `reset`
    /// installs it. Unset it does nothing, so this file still compiles where it is borrowed
    /// without the probe (`tests/typed_custody.rs`).
    pub(crate) static ON_PARSE: std::cell::Cell<fn()> =
        const { std::cell::Cell::new(unwatched as fn()) };
}

/// The parse hook before anything watches it.
#[cfg(test)]
fn unwatched() {}

/// Report one parse to [`ON_PARSE`].
#[cfg(test)]
fn parsed() {
    ON_PARSE.with(|hook| hook.get()());
}

pub(crate) fn valid(bytes: &[u8]) -> bool {
    decode::validate(bytes)
}

/// Read a JSON document with the established last-member-wins object semantics.
pub(crate) fn parse(bytes: &[u8]) -> Result<RequestJson, serde_json::Error> {
    #[cfg(test)]
    parsed();
    decode::parse(bytes, true)
}

pub(crate) fn parse_str(text: &str) -> Result<RequestJson, serde_json::Error> {
    parse(text.as_bytes())
}

/// Decode owned wire JSON without leaving decoded strings in serde_json's private scratch.
pub(crate) fn from_slice<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
) -> Result<T, serde_json::Error> {
    #[cfg(test)]
    parsed();
    let document = decode::parse(bytes, false)?;
    T::deserialize(&*document)
}

pub(crate) fn from_str<T: serde::de::DeserializeOwned>(text: &str) -> Result<T, serde_json::Error> {
    from_slice(text.as_bytes())
}

/// A parsed request and every clone of it wipe their strings when their owner ends.
#[derive(Clone, Default, serde::Serialize)]
#[serde(transparent)]
pub(crate) struct RequestJson(Value);

impl Wipe for Value {
    fn wipe(&mut self) {
        wipe(self);
    }
}

impl<'de> Decode<'de> for Value {
    fn decode<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        use serde::Deserialize as _;
        RequestJson::deserialize(de).map(RequestJson::into_value)
    }
}

impl<'de> serde::Deserialize<'de> for RequestJson {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        use serde::de::{self, MapAccess, SeqAccess, Visitor};
        struct Document;
        impl<'de> Visitor<'de> for Document {
            type Value = RequestJson;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any valid JSON value")
            }
            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(RequestJson(Value::Bool(value)))
            }
            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(RequestJson(Value::Number(value.into())))
            }
            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(RequestJson(Value::Number(value.into())))
            }
            fn visit_i128<E: de::Error>(self, value: i128) -> Result<Self::Value, E> {
                let de = serde::de::value::I128Deserializer::new(value);
                serde::Deserialize::deserialize(de)
                    .map(Value::Number)
                    .map(RequestJson)
            }
            fn visit_u128<E: de::Error>(self, value: u128) -> Result<Self::Value, E> {
                let de = serde::de::value::U128Deserializer::new(value);
                serde::Deserialize::deserialize(de)
                    .map(Value::Number)
                    .map(RequestJson)
            }
            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
                Ok(RequestJson(
                    serde_json::Number::from_f64(value).map_or(Value::Null, Value::Number),
                ))
            }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(RequestJson(Value::String(value.to_owned())))
            }
            fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(RequestJson(Value::String(value)))
            }
            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RequestJson::default())
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(RequestJson::default())
            }
            fn visit_some<D: serde::Deserializer<'de>>(
                self,
                de: D,
            ) -> Result<Self::Value, D::Error> {
                serde::Deserialize::deserialize(de)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut values = Guard::new(Vec::new());
                while let Some(value) = seq.next_element_seed(Seed::<Value>::new())? {
                    values.push(value);
                }
                Ok(RequestJson(Value::Array(values.take())))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut document = RequestJson(Value::Object(serde_json::Map::new()));
                let values = document.as_object_mut().expect("object constructed above");
                while let Some(key) = map.next_key_seed(Seed::<String>::new())? {
                    let mut key = Guard::new(key);
                    let value = map.next_value_seed(Seed::<Value>::new())?;
                    if let Some(previous) = values.get_mut(&*key) {
                        previous.wipe();
                        *previous = value;
                    } else {
                        values.insert(key.take(), value);
                    }
                }
                Ok(document)
            }
        }
        de.deserialize_any(Document)
    }
}

impl RequestJson {
    pub(crate) fn new(value: Value) -> Self {
        Self(value)
    }

    /// Transfer into another guarded owner or the SDK invocation's final owner.
    pub(crate) fn into_value(mut self) -> Value {
        std::mem::take(&mut self.0)
    }
}

/// A JSON-RPC request another line's call composed (the HTTP+JSON line's, the gRPC line's): the
/// envelope's bytes, what the hop relays in place of the caller's body, and the value those bytes
/// spell, what the arrival decides. Built together, so the arrival never reads its own composition
/// back (SINGLE-PATH SP-P7).
pub(crate) struct Composed {
    /// The envelope, as `busbar_contract::jsonrpc::request_bytes` wrote it.
    pub(crate) bytes: Vec<u8>,
    /// The value `bytes` spell.
    pub(crate) value: RequestJson,
}

impl Composed {
    /// `bytes`, the envelope `busbar_contract::jsonrpc::request_bytes` wrote for `id`, `method`
    /// and `params`, with the value they spell: its members in the order they are written
    /// (`id`, `jsonrpc`, `method`, `params`).
    pub(crate) fn request(bytes: Vec<u8>, id: Value, method: &str, params: RequestJson) -> Self {
        let mut envelope = serde_json::Map::new();
        envelope.insert("id".to_string(), id);
        envelope.insert("jsonrpc".to_string(), Value::from("2.0"));
        envelope.insert("method".to_string(), Value::from(method));
        envelope.insert("params".to_string(), params.into_value());
        Self {
            bytes,
            value: RequestJson::new(Value::Object(envelope)),
        }
    }
}

/// An arrival's optional request, including the local/refused path that keeps no hop.
pub(crate) struct OptionalRequest(Option<Value>);

impl OptionalRequest {
    pub(crate) fn new(value: Option<Value>) -> Self {
        Self(value)
    }
}

impl Deref for OptionalRequest {
    type Target = Option<Value>;
    fn deref(&self) -> &Option<Value> {
        &self.0
    }
}

impl DerefMut for OptionalRequest {
    fn deref_mut(&mut self) -> &mut Option<Value> {
        &mut self.0
    }
}

impl Drop for OptionalRequest {
    fn drop(&mut self) {
        if let Some(value) = &mut self.0 {
            wipe(value);
        }
    }
}

impl std::fmt::Debug for RequestJson {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RequestJson([REDACTED])")
    }
}

impl Deref for RequestJson {
    type Target = Value;
    fn deref(&self) -> &Value {
        &self.0
    }
}

impl DerefMut for RequestJson {
    fn deref_mut(&mut self) -> &mut Value {
        &mut self.0
    }
}

pub(crate) fn wipe_string(value: &mut String) {
    #[cfg(test)]
    crate::tests::request_custody_probe::observe(false, value);

    value.as_mut_str().zeroize();
    #[cfg(test)]
    crate::tests::request_custody_probe::observe(true, value);
    value.zeroize();
}

fn wipe(value: &mut Value) {
    match value {
        Value::String(text) => wipe_string(text),
        Value::Array(values) => values.iter_mut().for_each(wipe),
        Value::Object(values) => {
            for (mut key, mut value) in std::mem::take(values) {
                wipe_string(&mut key);
                wipe(&mut value);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

impl Drop for RequestJson {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

#[cfg(test)]
#[path = "tests/request_json_tests.rs"]
mod tests;
