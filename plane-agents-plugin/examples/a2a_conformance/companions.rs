// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The companion packs the plugin-CI subject boots core's test-harness build with: every repository
//! `testing/conformance/plugins` lists, each handed over by the conformance job as
//! `BUSBAR_CONFORMANCE_PACK_<REPO>` (busbar-release `gate.rs` `companions` / `pack_var`), dropped in
//! beside this plane and pinned in `plugins.fetch`. Core alone links no store, no secret source, no
//! admin-token provider and no outbound HTTP carrier, so the subject's settings name each of them as
//! a companion.

/// The list as committed: the one the job reads, so the subject drops in exactly what the job hands over.
pub const LISTED: &str = include_str!("../../../testing/conformance/plugins");

/// `testing/conformance/plugins`: one repository per line; whole-line `#` comments.
pub fn companions(text: &str) -> Vec<&str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

/// The variable the job hands a companion's pack over in.
pub fn pack_var(repo: &str) -> String {
    format!(
        "BUSBAR_CONFORMANCE_PACK_{}",
        repo.to_ascii_uppercase().replace('-', "_")
    )
}

/// The archive name a pack is dropped in under, in `plugins.dir`.
pub fn archive(repo: &str) -> String {
    format!("{repo}.tar.gz")
}

/// The `plugins:` block that drops the harness-signed packs in, each by its complete-archive pin:
/// `(repository, sha256)`, this plane first, then each companion. Nothing is `allow_unsigned`.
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
