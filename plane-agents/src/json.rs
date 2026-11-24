// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ONE READER of an untrusted JSON document in this plane: a caller's request, an agent's answer, and each
//! SSE event of one (#23). The nesting depth is bounded before sonic-rs reads a byte, so a hostile document is
//! refused, never parsed into a stack overflow that aborts the process.
//!
//! The bound and the scan are the contract's (`busbar_contract::spans::MAX_JSON_DEPTH` and
//! `exceeds_max_depth`: strings and their escapes skipped, a stray close saturating at zero). A plugin names
//! busbar-plugin-abi and no other busbar crate (IF section 15 rule 1), so they are restated here.

use std::fmt;

use sonic_rs::{JsonContainerTrait, Value};

/// The deepest `{`/`[` nesting read: the contract's `MAX_JSON_DEPTH`.
pub(crate) const MAX_JSON_DEPTH: usize = 128;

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
    if exceeds_max_depth(bytes, MAX_JSON_DEPTH) {
        return Err(Unread::TooDeep);
    }
    sonic_rs::from_slice(bytes).map_err(Unread::Invalid)
}

/// Whether each selected direct member occurs at most once, comparing decoded names.
/// This does not recurse into values or reject unrelated members: opaque JSON stays opaque.
pub(crate) fn unique_fields(value: &Value, names: &[&str]) -> bool {
    let Some(object) = value.as_object() else {
        return true;
    };
    names.iter().all(|name| {
        object
            .iter()
            .filter(|(key, _)| key == name)
            .nth(1)
            .is_none()
    })
}

/// Does `bytes` nest `{`/`[` deeper than `max`? Brackets inside strings are not nesting.
fn exceeds_max_depth(bytes: &[u8], max: usize) -> bool {
    let mut depth: usize = 0;
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > max {
                    return true;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::{parse, Unread, MAX_JSON_DEPTH};

    fn nested(depth: usize) -> String {
        format!("{}{}", "[".repeat(depth), "]".repeat(depth))
    }

    #[test]
    fn the_bound_is_the_contracts_and_is_inclusive() {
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

#[cfg(test)]
mod selected_field_tests {
    use super::{parse, unique_fields};

    #[test]
    fn selected_names_may_be_absent_or_present_once() {
        let value = parse(br#"{"label":"one","count":2}"#).expect("JSON");
        assert!(unique_fields(&value, &["label", "missing"]));
    }

    #[test]
    fn repeated_selected_names_are_not_unique() {
        let value = parse(br#"{"label":"one","label":"one"}"#).expect("JSON");
        assert!(!unique_fields(&value, &["label"]));
    }

    #[test]
    fn selected_names_compare_after_json_decoding() {
        let value = parse(br#"{"label":"one","la\u0062el":"one"}"#).expect("JSON");
        assert!(!unique_fields(&value, &["label"]));
    }

    #[test]
    fn unrelated_and_nested_members_are_not_inspected() {
        let value = parse(br#"{"label":"one","other":1,"other":2,"data":{"label":1,"label":2}}"#)
            .expect("JSON");
        assert!(unique_fields(&value, &["label"]));
    }
}
