// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DOCS DO NOT ADVERTISE A PIN MECHANISM THE CODE REFUSES (design mcp-issuer §5): the
//! `pin.mechanism` row of core's `docs/a2a.md`, at the core rev this plane pins, against the
//! plane's own `PIN_MECHANISMS`. Every mechanism the plane declares appears in the row's
//! mechanism cells, and a mechanism token the plane does not declare appears only in a cell that
//! marks it refused. A core doc regression fails here at the next routine pin bump.

/// The pinned core checkout's `docs/<page>`, found through `cargo metadata`: the `busbar-contract`
/// manifest lies at `crates/busbar-contract/Cargo.toml` in cargo's checkout of core.
fn pinned_core_doc(page: &str) -> String {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let out = std::process::Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--locked"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("cargo metadata runs");
    assert!(
        out.status.success(),
        "cargo metadata: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let meta: serde_json::Value = serde_json::from_slice(&out.stdout).expect("metadata JSON");
    let manifest = meta["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .find(|p| p["name"] == "busbar-contract")
        .and_then(|p| p["manifest_path"].as_str())
        .expect("busbar-contract is a dependency")
        .to_string();
    let root = std::path::Path::new(&manifest)
        .ancestors()
        .nth(3)
        .expect("the core checkout root")
        .to_path_buf();
    let path = root.join("docs").join(page);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("the pinned core's {} must exist: {e}", path.display()))
}

/// The pin mechanisms any busbar plane spells; a row naming one this plane does not declare must
/// mark it refused.
const EVERY_SPELLED_MECHANISM: &[&str] = &[
    "jws_issuer_key",
    "pinned_pubkey",
    "cert_spki",
    "mtls",
    "local_program",
    "unpinned",
];

#[test]
fn the_pinned_core_docs_list_every_declared_mechanism_and_no_other_unmarked() {
    let doc = pinned_core_doc("a2a.md");
    let row = doc
        .lines()
        .find(|l| l.trim_start().starts_with("| `pin.mechanism` |"))
        .expect("docs/a2a.md carries a `pin.mechanism` row");
    let raw: Vec<&str> = row.split('|').collect();
    let cells: Vec<&str> = raw
        .iter()
        .map(|c| c.trim().trim_end_matches('\\').trim().trim_matches('`'))
        .collect();
    let declared: Vec<&str> = super::mechanism_tokens();
    assert!(!declared.is_empty());
    for token in &declared {
        assert!(
            cells.contains(token),
            "docs/a2a.md's `pin.mechanism` row is missing the declared `{token}`: {row}"
        );
    }
    for token in EVERY_SPELLED_MECHANISM
        .iter()
        .filter(|t| !declared.contains(*t))
    {
        let quoted = format!("`{token}`");
        for cell in raw.iter().filter(|c| c.contains(&quoted)) {
            assert!(
                cell.contains("refused"),
                "docs/a2a.md advertises `{token}`, which this plane does not accept: {row}"
            );
        }
    }
}
