// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Depth-bounded JSON parser and duplicate-key-preserving DOM for untrusted requests, upstream
//! responses, and SSE events, backed by `busbar_plugin_sdk::json`.

use std::borrow::Cow;
use std::fmt;
use std::ops::Index;

use busbar_plugin_sdk::json::Number;
use busbar_plugin_sdk::spans::{self, Span};
use serde::de::{self, Deserialize, MapAccess, SeqAccess, Visitor};
use serde::ser::{Serialize, SerializeMap, Serializer};

#[cfg(test)]
pub(crate) use busbar_plugin_sdk::json::to_vec;
pub(crate) use busbar_plugin_sdk::json::{
    exceeds_max_depth, to_string, Error, JsonType, MAX_JSON_DEPTH,
};

pub(crate) type Array = Vec<Value>;

#[derive(Debug, Clone, Copy)]
pub(crate) enum Num {
    Pos(u64),
    Neg(i64),
    Float(f64),
}

impl PartialEq for Num {
    fn eq(&self, other: &Self) -> bool {
        match (*self, *other) {
            (Self::Pos(a), Self::Pos(b)) => a == b,
            (Self::Neg(a), Self::Neg(b)) => a == b,
            (Self::Float(a), Self::Float(b)) => a == b,
            _ => false,
        }
    }
}

impl Serialize for Num {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match *self {
            Self::Pos(v) => serializer.serialize_u64(v),
            Self::Neg(v) => serializer.serialize_i64(v),
            Self::Float(v) => serializer.serialize_f64(v),
        }
    }
}

impl<'de> Deserialize<'de> for Num {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct NumVisitor;

        impl Visitor<'_> for NumVisitor {
            type Value = Num;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON number")
            }

            fn visit_i64<E>(self, v: i64) -> Result<Num, E> {
                Ok(if v >= 0 {
                    Num::Pos(v as u64)
                } else {
                    Num::Neg(v)
                })
            }

            fn visit_u64<E>(self, v: u64) -> Result<Num, E> {
                Ok(Num::Pos(v))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Num, E> {
                if v.is_finite() {
                    Ok(Num::Float(v))
                } else {
                    Err(E::custom("JSON number out of range"))
                }
            }
        }

        deserializer.deserialize_any(NumVisitor)
    }
}

/// Ordered object preserving duplicate keys from the wire so callers can detect or rewrite every
/// occurrence; serializes entries sorted by key (stable sort preserves duplicate order).
#[derive(Debug, Default, Clone)]
pub(crate) struct Object(Vec<(String, Value)>);

impl Object {
    pub(crate) fn new() -> Self {
        Self(Vec::new())
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v))
    }

    pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = (&str, &mut Value)> {
        self.0.iter_mut().map(|(k, v)| (k.as_str(), v))
    }

    pub(crate) fn get(&self, key: &str) -> Option<&Value> {
        self.0
            .iter()
            .rev()
            .find_map(|(k, v)| (k == key).then_some(v))
    }

    pub(crate) fn get_mut(&mut self, key: &str) -> Option<&mut Value> {
        self.0
            .iter_mut()
            .rev()
            .find_map(|(k, v)| (k == key).then_some(v))
    }

    pub(crate) fn contains_key(&self, key: &str) -> bool {
        self.0.iter().any(|(k, _)| k == key)
    }

    /// Gives every member named `from` the name `to`, in place.
    pub(crate) fn rename(&mut self, from: &str, to: &str) {
        for (key, _) in &mut self.0 {
            if key == from {
                to.clone_into(key);
            }
        }
    }

    pub(crate) fn insert(&mut self, key: impl Into<String>, value: impl Into<Value>) {
        let key = key.into();
        let mut value = Some(value.into());
        self.0.retain_mut(|(k, v)| {
            if *k != key {
                return true;
            }
            match value.take() {
                Some(first) => {
                    *v = first;
                    true
                }
                None => false,
            }
        });
        if let Some(value) = value {
            self.0.push((key, value));
        }
    }

    pub(crate) fn remove(&mut self, key: &str) -> Option<Value> {
        let mut removed = None;
        self.0.retain_mut(|(k, v)| {
            if k.as_str() != key {
                return true;
            }
            removed = Some(std::mem::take(v));
            false
        });
        removed
    }

    pub(crate) fn retain(&mut self, mut f: impl FnMut(&str, &mut Value) -> bool) {
        self.0.retain_mut(|(k, v)| f(k.as_str(), v));
    }
}

impl PartialEq for Object {
    fn eq(&self, other: &Self) -> bool {
        if self.0.len() != other.0.len() {
            return false;
        }
        // Values compare once per level: a second comparison here would double at every depth.
        let mut a: Vec<(&str, &Value)> = self.0.iter().map(|(k, v)| (k.as_str(), v)).collect();
        let mut b: Vec<(&str, &Value)> = other.0.iter().map(|(k, v)| (k.as_str(), v)).collect();
        a.sort_by(|x, y| x.0.cmp(y.0));
        b.sort_by(|x, y| x.0.cmp(y.0));
        a == b
    }
}

impl Serialize for Object {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut entries: Vec<(&str, &Value)> =
            self.0.iter().map(|(k, v)| (k.as_str(), v)).collect();
        entries.sort_by(|a, b| a.0.cmp(b.0));
        let mut map = serializer.serialize_map(Some(entries.len()))?;
        for (k, v) in entries {
            map.serialize_entry(k, v)?;
        }
        map.end()
    }
}

#[derive(Debug, Default, Clone, PartialEq)]
pub(crate) enum Value {
    #[default]
    Null,
    Bool(bool),
    Number(Num),
    /// A number kept as its sender spelled it: a request id is echoed, never re-encoded.
    Exact(Number),
    String(String),
    Array(Array),
    Object(Object),
}

static NULL: Value = Value::Null;

impl Value {
    pub(crate) fn new_object() -> Self {
        Self::Object(Object::new())
    }

    pub(crate) fn get_type(&self) -> JsonType {
        match self {
            Self::Null => JsonType::Null,
            Self::Bool(_) => JsonType::Boolean,
            Self::Number(_) | Self::Exact(_) => JsonType::Number,
            Self::String(_) => JsonType::String,
            Self::Array(_) => JsonType::Array,
            Self::Object(_) => JsonType::Object,
        }
    }

    pub(crate) fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    pub(crate) fn is_number(&self) -> bool {
        matches!(self, Self::Number(_) | Self::Exact(_))
    }

    pub(crate) fn is_str(&self) -> bool {
        matches!(self, Self::String(_))
    }

    pub(crate) fn is_array(&self) -> bool {
        matches!(self, Self::Array(_))
    }

    pub(crate) fn is_object(&self) -> bool {
        matches!(self, Self::Object(_))
    }

    pub(crate) fn as_bool(&self) -> Option<bool> {
        match *self {
            Self::Bool(b) => Some(b),
            _ => None,
        }
    }

    pub(crate) fn as_u64(&self) -> Option<u64> {
        match *self {
            Self::Number(Num::Pos(v)) => Some(v),
            _ => None,
        }
    }

    pub(crate) fn as_i64(&self) -> Option<i64> {
        match *self {
            Self::Number(Num::Pos(v)) => i64::try_from(v).ok(),
            Self::Number(Num::Neg(v)) => Some(v),
            _ => None,
        }
    }

    pub(crate) fn as_f64(&self) -> Option<f64> {
        match *self {
            Self::Number(Num::Pos(v)) => Some(v as f64),
            Self::Number(Num::Neg(v)) => Some(v as f64),
            Self::Number(Num::Float(v)) => Some(v),
            _ => None,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&Array> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    pub(crate) fn as_array_mut(&mut self) -> Option<&mut Array> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    pub(crate) fn as_object(&self) -> Option<&Object> {
        match self {
            Self::Object(o) => Some(o),
            _ => None,
        }
    }

    pub(crate) fn as_object_mut(&mut self) -> Option<&mut Object> {
        match self {
            Self::Object(o) => Some(o),
            _ => None,
        }
    }

    pub(crate) fn get<I: JsonIndex>(&self, index: I) -> Option<&Value> {
        index.index_into(self)
    }

    pub(crate) fn get_mut(&mut self, key: &str) -> Option<&mut Value> {
        self.as_object_mut()?.get_mut(key)
    }
}

pub(crate) trait JsonIndex {
    fn index_into<'a>(&self, v: &'a Value) -> Option<&'a Value>;
}

impl JsonIndex for str {
    fn index_into<'a>(&self, v: &'a Value) -> Option<&'a Value> {
        v.as_object()?.get(self)
    }
}

impl JsonIndex for usize {
    fn index_into<'a>(&self, v: &'a Value) -> Option<&'a Value> {
        v.as_array()?.get(*self)
    }
}

impl<T: JsonIndex + ?Sized> JsonIndex for &T {
    fn index_into<'a>(&self, v: &'a Value) -> Option<&'a Value> {
        (**self).index_into(v)
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match to_string(self) {
            Ok(text) => f.write_str(&text),
            Err(_) => Err(fmt::Error),
        }
    }
}

impl Index<&str> for Value {
    type Output = Value;

    fn index(&self, key: &str) -> &Self::Output {
        self.get(key).unwrap_or(&NULL)
    }
}

impl Index<usize> for Value {
    type Output = Value;

    fn index(&self, index: usize) -> &Self::Output {
        self.as_array()
            .and_then(|items| items.get(index))
            .unwrap_or(&NULL)
    }
}

pub(crate) trait JsonValueTrait {
    fn is_str(&self) -> bool;
    fn is_array(&self) -> bool;
    fn is_object(&self) -> bool;
    fn as_bool(&self) -> Option<bool>;
    fn as_i64(&self) -> Option<i64>;
    fn as_str(&self) -> Option<&str>;
}

impl JsonValueTrait for Option<&Value> {
    fn is_str(&self) -> bool {
        self.is_some_and(Value::is_str)
    }

    fn is_array(&self) -> bool {
        self.is_some_and(Value::is_array)
    }

    fn is_object(&self) -> bool {
        self.is_some_and(Value::is_object)
    }

    fn as_bool(&self) -> Option<bool> {
        (*self).and_then(Value::as_bool)
    }

    fn as_i64(&self) -> Option<i64> {
        (*self).and_then(Value::as_i64)
    }

    fn as_str(&self) -> Option<&str> {
        (*self).and_then(Value::as_str)
    }
}

impl From<bool> for Value {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Self::String(v.to_owned())
    }
}

impl From<String> for Value {
    fn from(v: String) -> Self {
        Self::String(v)
    }
}

impl From<i64> for Value {
    fn from(v: i64) -> Self {
        match u64::try_from(v) {
            Ok(u) => Self::Number(Num::Pos(u)),
            Err(_) => Self::Number(Num::Neg(v)),
        }
    }
}

impl From<Object> for Value {
    fn from(v: Object) -> Self {
        Self::Object(v)
    }
}

impl From<busbar_plugin_sdk::json::Value> for Value {
    fn from(value: busbar_plugin_sdk::json::Value) -> Self {
        match value {
            busbar_plugin_sdk::json::Value::Null => Self::Null,
            busbar_plugin_sdk::json::Value::Bool(b) => Self::Bool(b),
            busbar_plugin_sdk::json::Value::Number(n) => {
                if let Some(u) = n.as_u64() {
                    Self::Number(Num::Pos(u))
                } else if let Some(i) = n.as_i64() {
                    Self::Number(Num::Neg(i))
                } else if let Some(f) = n.as_f64() {
                    Self::Number(Num::Float(f))
                } else {
                    Self::Null
                }
            }
            busbar_plugin_sdk::json::Value::String(s) => Self::String(s),
            busbar_plugin_sdk::json::Value::Array(items) => {
                Self::Array(items.into_iter().map(Self::from).collect())
            }
            busbar_plugin_sdk::json::Value::Object(map) => Self::Object(Object(
                map.into_iter().map(|(k, v)| (k, Self::from(v))).collect(),
            )),
        }
    }
}

impl Serialize for Value {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(b) => serializer.serialize_bool(*b),
            Self::Number(n) => n.serialize(serializer),
            Self::Exact(n) => n.serialize(serializer),
            Self::String(s) => serializer.serialize_str(s),
            Self::Array(items) => items.serialize(serializer),
            Self::Object(object) => object.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for Value {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ValueVisitor;

        impl<'de> Visitor<'de> for ValueVisitor {
            type Value = Value;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON value")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
                Ok(Value::Bool(v))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
                Ok(Value::from(v))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
                Ok(Value::Number(Num::Pos(v)))
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
                if v.is_finite() {
                    Ok(Value::Number(Num::Float(v)))
                } else {
                    Err(E::custom("JSON number out of range"))
                }
            }

            fn visit_str<E>(self, v: &str) -> Result<Value, E> {
                Ok(Value::String(v.to_owned()))
            }

            fn visit_string<E>(self, v: String) -> Result<Value, E> {
                Ok(Value::String(v))
            }

            fn visit_none<E>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }

            fn visit_unit<E>(self) -> Result<Value, E> {
                Ok(Value::Null)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element()? {
                    items.push(item);
                }
                Ok(Value::Array(items))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
                let mut members = Vec::new();
                while let Some((key, value)) = map.next_entry::<String, Value>()? {
                    members.push((key, value));
                }
                Ok(Value::Object(Object(members)))
            }
        }

        deserializer.deserialize_any(ValueVisitor)
    }
}

macro_rules! json {
    ($($tt:tt)*) => {
        crate::json::Value::from(busbar_plugin_sdk::json::json!($($tt)*))
    };
}
pub(crate) use json;

#[derive(Debug)]
pub(crate) enum Unread {
    TooDeep,
    Invalid(Error),
}

impl fmt::Display for Unread {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooDeep => write!(f, "JSON nesting exceeds {MAX_JSON_DEPTH}"),
            Self::Invalid(e) => write!(f, "{e}"),
        }
    }
}

pub(crate) fn parse(bytes: &[u8]) -> Result<Value, Unread> {
    #[cfg(test)]
    PARSES.with(|n| n.set(n.get() + 1));
    if exceeds_max_depth(bytes, MAX_JSON_DEPTH) {
        return Err(Unread::TooDeep);
    }
    busbar_plugin_sdk::json::parse_foreign(bytes).map_err(Unread::Invalid)
}

pub(crate) fn from_slice(bytes: &[u8]) -> Result<Value, Error> {
    busbar_plugin_sdk::json::parse_foreign(bytes)
}

pub(crate) fn from_str(text: &str) -> Result<Value, Error> {
    busbar_plugin_sdk::json::parse_foreign(text.as_bytes())
}

/// `value`, read from `text`, with a number binary64 would respell (`1e2`, an integer past 64 bits) kept as written.
pub(crate) fn exact(value: Value, text: &str) -> Value {
    if !matches!(value, Value::Number(Num::Float(_))) {
        return value;
    }
    busbar_plugin_sdk::json::parse_str::<Number>(text.trim()).map_or(value, Value::Exact)
}

/// `value`, read from the top-level member `name` of `doc`, as [`exact`] keeps it.
pub(crate) fn exact_member(value: Value, doc: &[u8], name: &str) -> Value {
    if !matches!(value, Value::Number(Num::Float(_))) {
        return value;
    }
    match last_member(doc, 0, name).and_then(|span| std::str::from_utf8(span.of(doc)).ok()) {
        Some(text) => exact(value, text),
        None => value,
    }
}

/// A JSON-RPC id held as its JSON text.
pub(crate) fn id_value(text: &str) -> Option<Value> {
    from_str(text).ok().map(|value| exact(value, text))
}

struct Anything;

impl<'de> Deserialize<'de> for Anything {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Walk;

        impl<'de> Visitor<'de> for Walk {
            type Value = Anything;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON value")
            }

            fn visit_bool<E>(self, _: bool) -> Result<Anything, E> {
                Ok(Anything)
            }

            fn visit_i64<E>(self, _: i64) -> Result<Anything, E> {
                Ok(Anything)
            }

            fn visit_u64<E>(self, _: u64) -> Result<Anything, E> {
                Ok(Anything)
            }

            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Anything, E> {
                if v.is_finite() {
                    Ok(Anything)
                } else {
                    Err(E::custom("JSON number out of range"))
                }
            }

            fn visit_str<E>(self, _: &str) -> Result<Anything, E> {
                Ok(Anything)
            }

            fn visit_unit<E>(self) -> Result<Anything, E> {
                Ok(Anything)
            }

            fn visit_none<E>(self) -> Result<Anything, E> {
                Ok(Anything)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Anything, A::Error> {
                while seq.next_element::<Anything>()?.is_some() {}
                Ok(Anything)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Anything, A::Error> {
                while map.next_entry::<Anything, Anything>()?.is_some() {}
                Ok(Anything)
            }
        }

        deserializer.deserialize_any(Walk)
    }
}

/// Depth-bounded zero-DOM JSON validator matching [`parse`] acceptance without allocating a tree.
/// `busbar_plugin_sdk::json::parse_foreign` enforces `MAX_JSON_DEPTH` before deserializing.
pub(crate) fn valid(bytes: &[u8]) -> bool {
    busbar_plugin_sdk::json::parse_foreign::<Anything>(bytes).is_ok()
}

struct UniqueMembers;

impl<'de> Deserialize<'de> for UniqueMembers {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Walk;

        impl<'de> Visitor<'de> for Walk {
            type Value = UniqueMembers;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON value whose objects repeat no member name")
            }

            fn visit_bool<E>(self, _: bool) -> Result<UniqueMembers, E> {
                Ok(UniqueMembers)
            }

            fn visit_i64<E>(self, _: i64) -> Result<UniqueMembers, E> {
                Ok(UniqueMembers)
            }

            fn visit_u64<E>(self, _: u64) -> Result<UniqueMembers, E> {
                Ok(UniqueMembers)
            }

            fn visit_f64<E>(self, _: f64) -> Result<UniqueMembers, E> {
                Ok(UniqueMembers)
            }

            fn visit_str<E>(self, _: &str) -> Result<UniqueMembers, E> {
                Ok(UniqueMembers)
            }

            fn visit_unit<E>(self) -> Result<UniqueMembers, E> {
                Ok(UniqueMembers)
            }

            fn visit_none<E>(self) -> Result<UniqueMembers, E> {
                Ok(UniqueMembers)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<UniqueMembers, A::Error> {
                while seq.next_element::<UniqueMembers>()?.is_some() {}
                Ok(UniqueMembers)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<UniqueMembers, A::Error> {
                let mut names = Vec::new();
                while let Some((name, _)) = map.next_entry::<String, UniqueMembers>()? {
                    names.push(name);
                }
                if repeats(&mut names) {
                    return Err(de::Error::custom("a repeated member name"));
                }
                Ok(UniqueMembers)
            }
        }

        deserializer.deserialize_any(Walk)
    }
}

fn repeats<T: Ord>(names: &mut [T]) -> bool {
    names.sort_unstable();
    names.windows(2).any(|pair| pair[0] == pair[1])
}

/// Whether `bytes` is one JSON document in which no object, at any depth, repeats a member name. Builds no DOM.
pub(crate) fn unique_members(bytes: &[u8]) -> bool {
    busbar_plugin_sdk::json::parse_foreign::<UniqueMembers>(bytes).is_ok()
}

/// Whether an object anywhere in `value` repeats a member name. Recursion is bounded by [`parse`]'s max depth.
pub(crate) fn repeated_keys(value: &Value) -> bool {
    match value {
        Value::Object(object) => {
            let mut names: Vec<&str> = object.iter().map(|(name, _)| name).collect();
            repeats(&mut names) || object.iter().any(|(_, inner)| repeated_keys(inner))
        }
        Value::Array(items) => items.iter().any(repeated_keys),
        _ => false,
    }
}

pub(crate) fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while matches!(b.get(i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
        i += 1;
    }
    i
}

pub(crate) fn is_object_bytes(b: &[u8]) -> bool {
    b.get(skip_ws(b, 0)) == Some(&b'{')
}

pub(crate) fn is_array_bytes(b: &[u8]) -> bool {
    b.get(skip_ws(b, 0)) == Some(&b'[')
}

/// Decodes a validated JSON string span, borrowing when no backslash escape is present.
pub(crate) fn decode_string(raw: &[u8]) -> Option<Cow<'_, str>> {
    if raw.len() < 2 || raw.first() != Some(&b'"') || raw.last() != Some(&b'"') {
        return None;
    }
    let inner = &raw[1..raw.len() - 1];
    if memchr::memchr(b'\\', inner).is_none() {
        return std::str::from_utf8(inner).ok().map(Cow::Borrowed);
    }
    busbar_plugin_sdk::json::parse_foreign::<String>(raw)
        .ok()
        .map(Cow::Owned)
}

/// Last-occurrence member span in the JSON object at `at` (matches [`Object::get`]).
pub(crate) fn last_member(doc: &[u8], at: usize, key: &str) -> Option<Span> {
    let mut found = None;
    spans::scan(doc, at, |m| {
        if m.is(key) {
            found = Some(m.value());
        }
    })?;
    found
}

/// Member span in the JSON object at `at` if and only if `key` appears exactly once.
pub(crate) fn unique_member(doc: &[u8], at: usize, key: &str) -> Option<Span> {
    let mut found = None;
    let mut duplicate = false;
    spans::scan(doc, at, |m| {
        if m.is(key) {
            if found.is_some() {
                duplicate = true;
            } else {
                found = Some(m.value());
            }
        }
    })?;
    if duplicate {
        return None;
    }
    found
}

pub(crate) fn try_for_each_array<E>(
    doc: &[u8],
    at: usize,
    mut f: impl FnMut(Span) -> Result<(), E>,
) -> Result<Option<()>, E> {
    let open = skip_ws(doc, at);
    if doc.get(open) != Some(&b'[') {
        return Ok(None);
    }
    let mut i = skip_ws(doc, open + 1);
    if doc.get(i) == Some(&b']') {
        return Ok(Some(()));
    }
    loop {
        let Some(end) = spans::value_end(doc, i) else {
            return Ok(None);
        };
        f(Span::new(i, end))?;
        i = skip_ws(doc, end);
        match doc.get(i) {
            Some(b',') => i = skip_ws(doc, i + 1),
            Some(b']') => return Ok(Some(())),
            _ => return Ok(None),
        }
    }
}

pub(crate) fn for_each_array(doc: &[u8], at: usize, mut f: impl FnMut(Span)) -> Option<()> {
    match try_for_each_array::<std::convert::Infallible>(doc, at, |span| {
        f(span);
        Ok(())
    }) {
        Ok(res) => res,
        Err(never) => match never {},
    }
}

pub(crate) fn array_len(doc: &[u8], at: usize) -> Option<usize> {
    let mut count = 0usize;
    for_each_array(doc, at, |_| count += 1)?;
    Some(count)
}

pub(crate) fn quote_bytes_into(out: &mut Vec<u8>, text: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b'"');
    let bytes = text.as_bytes();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        let esc: &[u8] = match b {
            b'"' => b"\\\"",
            b'\\' => b"\\\\",
            0x08 => b"\\b",
            0x0c => b"\\f",
            b'\n' => b"\\n",
            b'\r' => b"\\r",
            b'\t' => b"\\t",
            0x00..=0x1f => {
                out.extend_from_slice(&bytes[start..i]);
                out.extend_from_slice(&[
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[usize::from(b >> 4)],
                    HEX[usize::from(b & 0x0f)],
                ]);
                start = i + 1;
                continue;
            }
            _ => continue,
        };
        out.extend_from_slice(&bytes[start..i]);
        out.extend_from_slice(esc);
        start = i + 1;
    }
    out.extend_from_slice(&bytes[start..]);
    out.push(b'"');
}

pub(crate) fn format_u64(mut n: u64, buf: &mut [u8; 20]) -> &str {
    let mut pos = buf.len();
    loop {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    std::str::from_utf8(&buf[pos..]).unwrap_or("0")
}

/// Emits a validated JSON number span as [`Num`]'s `Serialize` impl does, except that an integer keeps its digits
/// however long it is (an id past 64 bits would otherwise leave changed).
pub(crate) fn write_canonical_number(raw: &[u8], out: &mut Vec<u8>) -> Option<()> {
    let digits = raw.strip_prefix(b"-").unwrap_or(raw);
    if raw != b"-0" && !digits.is_empty() && digits.iter().all(u8::is_ascii_digit) {
        out.extend_from_slice(raw);
        return Some(());
    }
    let num: Num = busbar_plugin_sdk::json::parse_foreign(raw).ok()?;
    busbar_plugin_sdk::json::to_writer(&mut *out, &num).ok()?;
    Some(())
}

#[cfg(test)]
thread_local! {
    pub(crate) static PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(crate) fn members<'a>(value: &'a Value, key: &'a str) -> impl Iterator<Item = &'a Value> {
    value
        .as_object()
        .into_iter()
        .flat_map(Object::iter)
        .filter_map(move |(name, value)| (name == key).then_some(value))
}

#[cfg(test)]
mod tests {
    use super::{parse, Unread, MAX_JSON_DEPTH};

    fn nested(depth: usize) -> String {
        format!("{}{}", "[".repeat(depth), "]".repeat(depth))
    }

    #[test]
    fn the_bound_is_the_sdks_and_is_inclusive() {
        assert!(parse(nested(MAX_JSON_DEPTH).as_bytes()).is_ok());
        let refused = parse(nested(MAX_JSON_DEPTH + 1).as_bytes()).expect_err("one past the bound");
        assert!(matches!(refused, Unread::TooDeep));
        assert_eq!(refused.to_string(), "JSON nesting exceeds 128");
    }

    #[test]
    fn brackets_inside_strings_are_not_nesting() {
        let text = format!(r#"{{"a":"{}\"{}"}}"#, "[".repeat(1000), "{".repeat(1000));
        assert!(parse(text.as_bytes()).is_ok());
    }

    #[test]
    fn a_document_that_is_not_json_is_invalid_not_too_deep() {
        assert!(matches!(parse(b"{\"a\":"), Err(Unread::Invalid(_))));
    }

    #[test]
    fn valid_matches_parse_across_depths_escapes_and_numbers() {
        let deep_ok = nested(MAX_JSON_DEPTH);
        let deep_bad = nested(MAX_JSON_DEPTH + 1);
        let cases: &[&[u8]] = &[
            b"{}",
            b"[]",
            b"null",
            b"true",
            b"false",
            b"0",
            b"-0",
            b"18446744073709551615",
            b"-9223372036854775808",
            b"1e309",
            b"\"hello \\u0041 \\\"world\\\"\"",
            b"{\"a\":1,\"a\":2}",
            b"{\"a\":1} trailing",
            b"",
            b"{\"a\":",
            deep_ok.as_bytes(),
            deep_bad.as_bytes(),
        ];
        for &raw in cases {
            assert_eq!(
                super::valid(raw),
                parse(raw).is_ok(),
                "mismatch for {}",
                String::from_utf8_lossy(raw)
            );
        }
    }

    #[test]
    fn format_u64_and_quote_bytes_match_std_and_sdk() {
        for n in [0u64, 1, 9, 10, 42, 999, 1_767_225_600, u64::MAX] {
            let mut buf = [0u8; 20];
            assert_eq!(super::format_u64(n, &mut buf), n.to_string());
        }
        let mut samples = vec![
            String::new(),
            "plain-id".to_owned(),
            "say \"hi\" \\ path\t\r\n\u{08}\u{0c} ☃".to_owned(),
        ];
        for b in 0u8..0x20 {
            samples.push(format!("a{}b", char::from(b)));
        }
        for sample in samples {
            let mut out = Vec::new();
            super::quote_bytes_into(&mut out, &sample);
            assert_eq!(
                String::from_utf8(out).unwrap(),
                busbar_plugin_sdk::json::to_string(&sample).unwrap()
            );
        }
    }

    #[test]
    fn write_canonical_number_matches_num_serializer() {
        for raw in [
            "0",
            "-0",
            "1",
            "-42",
            "18446744073709551615",
            "-9223372036854775808",
            "1.5",
            "1e2",
            "1.0",
            "0.0001",
        ] {
            let value = parse(raw.as_bytes()).expect("number");
            let expected = super::to_vec(&value).expect("serialize");
            let mut actual = Vec::new();
            super::write_canonical_number(raw.as_bytes(), &mut actual).expect("canonical");
            assert_eq!(actual, expected, "number {raw}");
        }
    }

    #[test]
    fn replacing_or_removing_a_repeated_key_is_linear() {
        const REPEATS: usize = 200_000;
        let text = format!(r#"{{{}"url":1}}"#, r#""url":1,"#.repeat(REPEATS - 1));
        for (remove, left) in [(false, 1), (true, 0)] {
            let mut value = parse(text.as_bytes()).expect("an object");
            assert_eq!(value.as_object().map(super::Object::len), Some(REPEATS));
            let (done, finished) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let object = value.as_object_mut().expect("an object");
                if remove {
                    object.remove("url");
                } else {
                    object.insert("url", "x");
                }
                let _ = done.send(object.len());
            });
            assert_eq!(
                finished.recv_timeout(std::time::Duration::from_secs(5)),
                Ok(left),
                "remove: {remove}"
            );
        }
    }

    #[test]
    fn comparing_nested_objects_is_linear_in_depth() {
        fn nested_object(leaf: &str) -> super::Value {
            let mut value = super::Value::from(leaf);
            for _ in 0..64 {
                let mut outer = super::Value::new_object();
                let fields = outer.as_object_mut().expect("an object");
                fields.insert("k", value);
                value = outer;
            }
            value
        }

        let (left, right) = (nested_object("x"), nested_object("y"));
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(left == right);
        });
        assert_eq!(
            finished.recv_timeout(std::time::Duration::from_secs(5)),
            Ok(false)
        );
    }
}
