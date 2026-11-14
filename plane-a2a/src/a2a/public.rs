// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DEPLOYMENT'S PUBLIC BASE, READ ONE WAY: the absolute URLs this plane publishes (its audience, its protected-resource metadata document, its rewritten card endpoints) all come from the operator's `public_url` through [`absolute`].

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

/// One reading of `public_url`: parse it, replace the path wholesale, drop query and fragment.
pub fn absolute(public_url: &str, path: &str) -> Option<String> {
    let mut u = url::Url::parse(public_url).ok()?;
    if !matches!(u.scheme(), "http" | "https") || u.host_str().is_none() {
        return None;
    }
    u.set_path(path);
    u.set_query(None);
    u.set_fragment(None);
    // The URL's own serialization, moved out.
    Some(u.into())
}

#[cfg(test)]
#[path = "tests/public_tests.rs"]
mod public_tests;
