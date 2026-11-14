// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Owned request JSON can contain a callback credential anywhere in its extensions.

use std::ops::{Deref, DerefMut};

use serde_json::Value;

use crate::proto::custody::{Decode, Guard, Seed, Wipe};

#[path = "request_json_decode.rs"]
mod decode;

#[cfg(test)]
thread_local! {
    /// What a parse reports to under test: [`crate::stage_probe`]'s count once its `reset`
    /// installs it. Unset it does nothing, so this file still compiles where it is borrowed
    /// without the probe.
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

/// [`Value::pointer`] without its per-token allocations: serde_json unescapes every reference
/// token with two `str::replace` calls (two `String`s per token) even when the token holds no
/// `~`. A pointer with no `~` walks the same objects and array indices borrowed; one with a `~`
/// is serde_json's own walk.
pub(crate) fn pointer<'v>(value: &'v Value, pointer: &str) -> Option<&'v Value> {
    if pointer.is_empty() {
        return Some(value);
    }
    if !pointer.starts_with('/') {
        return None;
    }
    if pointer.contains('~') {
        return value.pointer(pointer);
    }
    pointer
        .split('/')
        .skip(1)
        .try_fold(value, |target, token| match target {
            Value::Object(map) => map.get(token),
            Value::Array(list) => array_index(token).and_then(|at| list.get(at)),
            _ => None,
        })
}

/// An array reference token's index, read as serde_json's pointer reads it: no sign and no
/// leading zero.
fn array_index(token: &str) -> Option<usize> {
    if token.starts_with('+') || (token.starts_with('0') && token.len() != 1) {
        return None;
    }
    token.parse().ok()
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

/// [`parse`], every array and object nested `prune_at` deep or deeper judged but kept empty
/// (`decode::parse_to`): for a reader that looks no deeper, the same document at a fraction of
/// the work, and nothing deeper ever materialized.
pub(crate) fn parse_to(bytes: &[u8], prune_at: usize) -> Result<RequestJson, serde_json::Error> {
    decode::parse_to(bytes, prune_at)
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

/// [`from_slice`] into a [`RequestJson`], without the second tree: `from_slice` reads the
/// document, then copies every node of it into a new one through the `&Value` deserializer.
/// That copy is the identity on every node but a number, which it re-reads as serde_json's
/// `&Value` hands a number on (an arbitrary-precision lexeme that is no exact `u64`/`i64`/`u128`/
/// `i128`/`f64` arrives as serde_json's number map); so each number alone is passed through that
/// same deserialization, in place. Same document, same refusals, one tree.
pub(crate) fn from_slice_request(bytes: &[u8]) -> Result<RequestJson, serde_json::Error> {
    #[cfg(test)]
    parsed();
    let mut document = decode::parse(bytes, false)?;
    renumber(&mut document)?;
    Ok(document)
}

/// Pass every number in `value` through [`RequestJson`]'s own deserialization from `&Value`.
fn renumber(value: &mut Value) -> Result<(), serde_json::Error> {
    use serde::Deserialize as _;
    match value {
        Value::Number(_) => {
            let number = std::mem::take(value);
            *value = RequestJson::deserialize(&number)?.into_value();
        }
        Value::Array(values) => values.iter_mut().try_for_each(renumber)?,
        Value::Object(members) => members.values_mut().try_for_each(renumber)?,
        Value::Null | Value::Bool(_) | Value::String(_) => {}
    }
    Ok(())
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

/// WIPE `bytes`: one bulk zero fill the compiler may not remove ([`zeroize::optimization_barrier`]
/// observes the wiped memory afterwards, as the zeroize crate documents for non-volatile wipes).
/// The same guarantee as `Zeroize` on a byte slice, whose volatile writes go one byte at a time:
/// wiping the 64-256 KiB records scratches one relayed task-opening unit lends the host took
/// ~1.1 ms of its ~1.3 ms that way (`benches/relay.rs`, `send_task`), ~20 us as one fill.
pub(crate) fn wipe_bytes(bytes: &mut [u8]) {
    bytes.fill(0);
    zeroize::optimization_barrier(bytes);
}

/// [`wipe_bytes`] the spare capacity past `bytes`' length, as `Zeroize` on a `Vec` does (a host may
/// have written anywhere in a buffer it was lent).
pub(crate) fn wipe_spare(bytes: &mut Vec<u8>) {
    let spare = bytes.spare_capacity_mut();
    spare.fill(std::mem::MaybeUninit::new(0));
    zeroize::optimization_barrier(spare);
}

pub(crate) fn wipe_string(value: &mut String) {
    #[cfg(test)]
    crate::tests::request_custody_probe::observe(false, value);

    // The String's own allocation, wiped in place as bytes (one bulk fill, not one volatile
    // write per byte) and kept by `value`, as `Zeroize` on a String keeps it.
    let mut bytes = std::mem::take(value).into_bytes();
    wipe_bytes(&mut bytes);
    #[cfg(test)]
    {
        *value = String::from_utf8(bytes).expect("zero bytes are UTF-8");
        crate::tests::request_custody_probe::observe(true, value);
        bytes = std::mem::take(value).into_bytes();
    }
    wipe_spare(&mut bytes);
    bytes.clear();
    *value = String::from_utf8(bytes).unwrap_or_default();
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
