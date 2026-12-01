// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ONE READER of an untrusted JSON document in this plane: a caller's request, an agent's answer, and each
//! SSE event of one (#23). The nesting depth is bounded before sonic-rs reads a byte, so a hostile document is
//! refused, never parsed into a stack overflow that aborts the process.
//!
//! The bound and the scan are the sdk's (`json::MAX_JSON_DEPTH` and `json::exceeds_max_depth`: strings and
//! their escapes skipped, a stray close saturating at zero).

use std::fmt;

use sonic_rs::{JsonContainerTrait, Object, Value};

pub(crate) use busbar_plugin_sdk::json::{exceeds_max_depth, MAX_JSON_DEPTH};

/// Why a document was not read.
#[derive(Debug)]
pub(crate) enum Unread {
    /// It nests deeper than [`MAX_JSON_DEPTH`].
    TooDeep,
    /// It is not one JSON document.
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

/// Read one untrusted JSON document.
///
/// # Errors
/// [`Unread::TooDeep`] for nesting beyond [`MAX_JSON_DEPTH`] (checked before parsing), [`Unread::Invalid`] for
/// a document that is not JSON.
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
    /// How many documents this thread has read (tests count what a request reads).
    pub(crate) static PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Every occurrence of a decoded member name in the parsed object.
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
