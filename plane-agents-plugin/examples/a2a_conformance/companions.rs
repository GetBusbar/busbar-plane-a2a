// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Companion plugin packs loaded beside this plane when booting the test-harness build.

pub const LISTED: &str = include_str!("../../../testing/conformance/plugins");

pub fn companions(text: &str) -> Vec<&str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

pub fn pack_var(repo: &str) -> String {
    format!(
        "BUSBAR_CONFORMANCE_PACK_{}",
        repo.to_ascii_uppercase().replace('-', "_")
    )
}

pub fn archive(repo: &str) -> String {
    format!("{repo}.tar.gz")
}

pub fn plugins_block(dir: &str, pins: &[(String, String)]) -> String {
    let fetch: String = pins
        .iter()
        .map(|(repo, sha256)| {
            format!(
                "    - url: \"https://plugins.example/{}\"\n      sha256: \"{sha256}\"\n",
                archive(repo)
            )
        })
        .collect();
    let dir = serde_json::Value::from(dir);
    format!("plugins:\n  enabled: true\n  dir: {dir}\n  fetch:\n{fetch}")
}
