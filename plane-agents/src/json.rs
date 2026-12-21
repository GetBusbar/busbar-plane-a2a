// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Depth-bounded JSON parser and duplicate-key-preserving DOM for untrusted requests, upstream
//! responses, and SSE events, backed by `busbar_plugin_sdk::json`.

use std::fmt;
use std::ops::Index;

use serde::de::{self, Deserialize, MapAccess, SeqAccess, Visitor};
use serde::ser::{Serialize, SerializeMap, Serializer};

pub(crate) use busbar_plugin_sdk::json::{
    exceeds_max_depth, to_string, to_vec, Error, JsonType, MAX_JSON_DEPTH,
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

    pub(crate) fn insert(&mut self, key: impl Into<String>, value: impl Into<Value>) {
        let key = key.into();
        let value = value.into();
        let mut slot = None;
        let mut i = 0;
        while i < self.0.len() {
            if self.0[i].0 == key {
                if slot.is_none() {
                    slot = Some(i);
                    i += 1;
                } else {
                    self.0.remove(i);
                }
            } else {
                i += 1;
            }
        }
        if let Some(idx) = slot {
            self.0[idx].1 = value;
        } else {
            self.0.push((key, value));
        }
    }

    pub(crate) fn remove(&mut self, key: &str) -> Option<Value> {
        let mut removed = None;
        let mut i = 0;
        while i < self.0.len() {
            if self.0[i].0 == key {
                removed = Some(self.0.remove(i).1);
            } else {
                i += 1;
            }
        }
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
        if self.0 == other.0 {
            return true;
        }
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
            Self::Number(_) => JsonType::Number,
            Self::String(_) => JsonType::String,
            Self::Array(_) => JsonType::Array,
            Self::Object(_) => JsonType::Object,
        }
    }

    pub(crate) fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    pub(crate) fn is_number(&self) -> bool {
        matches!(self, Self::Number(_))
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
}
