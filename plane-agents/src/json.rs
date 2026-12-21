// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Depth-bounded JSON parser for untrusted requests, upstream responses, and SSE events.
//! Rejects nesting past `MAX_JSON_DEPTH` before `sonic_rs` parses to prevent stack overflow.

use std::fmt;

use sonic_rs::{JsonContainerTrait, Object, Value};

pub(crate) use busbar_plugin_sdk::json::{exceeds_max_depth, MAX_JSON_DEPTH};

#[derive(Debug)]
pub(crate) enum Unread {
    TooDeep,
    Invalid(sonic_rs::Error),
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
    sonic_rs::from_slice(bytes).map_err(Unread::Invalid)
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
