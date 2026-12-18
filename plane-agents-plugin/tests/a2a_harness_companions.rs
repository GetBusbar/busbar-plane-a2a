// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin-CI subject boots core's test-harness build, which links no store, no secret source, no
//! admin-token provider and no outbound HTTP carrier. Every module the subject's settings name
//! (`store: { module: memory }`, `signing_key: { file: ... }`, the `admin-tokens` identity provider) and
//! the HTTP carrier the agent is dialled over must be a companion pack the job hands over and the subject
//! drops in; a missing one is a subject that boots under no registration form (pipeline 70779:
//! "store.module has no admitted bootstrap image for module `memory`").

/// The list the conformance job reads (busbar-release gate.rs `companions`).
const LISTED: &str = include_str!("../../testing/conformance/plugins");

/// What the subject's settings (examples/a2a_conformance/main.rs `config`) need from a companion.
const NEEDED: [(&str, &str); 5] = [
    ("busbar-store-memory", "store: { module: memory }"),
    ("busbar-secret-file", "auth.signing_key: { file: ... }"),
    (
        "busbar-auth-admin-tokens",
        "identity-providers admin-tokens",
    ),
    (
        "busbar-transport-http",
        "the http carrier the agent is dialled over",
    ),
    (
        "busbar-transport-grpc",
        "the framed-messages carrier a gRPC agent is dialled over (T_PROTOCOL grpc)",
    ),
];

/// One repository per line; whole-line `#` comments.
fn listed() -> Vec<&'static str> {
    LISTED
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

#[test]
fn every_module_the_subject_names_is_a_listed_companion() {
    let listed = listed();
    for (repo, why) in NEEDED {
        assert!(
            listed.contains(&repo),
            "testing/conformance/plugins does not list {repo} ({why}); listed: {listed:?}"
        );
    }
}

#[test]
fn the_subject_drops_in_every_listed_companion_not_a_fixed_set() {
    let main = include_str!("../examples/a2a_conformance/main.rs");
    assert!(
        main.contains("companions::companions(companions::LISTED)"),
        "the harness build must drop in every companion the list names"
    );
    assert!(
        !main.contains("named(\"BUSBAR_CONFORMANCE_PACK_BUSBAR_SECRET_FILE\")"),
        "the harness build still drops in one fixed companion"
    );
}

#[path = "../examples/a2a_conformance/companions.rs"]
mod companions;

#[test]
fn the_driver_reads_the_list_the_job_reads() {
    assert_eq!(companions::companions(companions::LISTED), listed());
    assert_eq!(
        companions::pack_var("busbar-store-memory"),
        "BUSBAR_CONFORMANCE_PACK_BUSBAR_STORE_MEMORY"
    );
}

#[test]
fn every_dropped_in_pack_is_pinned() {
    let pins: Vec<(String, String)> = std::iter::once("busbar-plane-a2a")
        .chain(listed())
        .enumerate()
        .map(|(n, repo)| (repo.to_owned(), format!("{n:064x}")))
        .collect();
    let block = companions::plugins_block("/p", &pins);
    for (repo, sha) in &pins {
        assert!(
            block.contains(&format!(
                "https://plugins.example/{repo}.tar.gz\"\n      sha256: \"{sha}\""
            )),
            "{repo} is not pinned in {block}"
        );
    }
    assert!(!block.contains("allow_unsigned"));
}
