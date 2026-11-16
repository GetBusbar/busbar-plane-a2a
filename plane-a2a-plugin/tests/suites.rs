// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The kind's conformance (IF section 14, through `busbar-plugin-test` only, no unsafe): the plane suite over the
//! plugin's own static and, in CI, its release cdylib through admit (`BUSBAR_PLUGIN_CDYLIB`); the migrate suite
//! (round 31: `open` is the migration, keyed on the plane's own `format` marker); and C-ERRORS' plane arm.

use busbar_plugin_abi::fail::refused;
use busbar_plugin_test::errors;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::{self, MigrateExpect};

/// The canonical bag: one registration, in the current shape. Core writes `public_url` at D_PUBLIC_URL_PATH.
const CANONICAL: &[u8] =
    br#"{"format": 2, "public_url": null, "agents": {"vendor": {"pin": "cert_spki"}}}"#;

/// What an operator wrote in 1.5.x: `agents:` entries carrying url, pin and a leased credential.
const OLDER: &[u8] = br#"{"vendor": {"url": "https://agent.example.com/a2a",
    "pin": {"mechanism": "cert_spki", "key": "sha256:AAAA"}}}"#;

#[test]
fn the_plane_suite() {
    suites::plane(&busbar_plane_a2a::PLUGIN, CANONICAL, FakeNeeds::new(), &[]);
}

#[test]
fn a_canonical_bag_opens_with_nothing_to_write_back() {
    suites::migrate(
        &busbar_plane_a2a::PLUGIN,
        CANONICAL,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}

#[test]
fn an_older_bag_converts_and_hands_its_urls_to_core() {
    suites::migrate(
        &busbar_plane_a2a::PLUGIN,
        OLDER,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(
                br#"{"format": 2, "agents": {"vendor": {"pin": "cert_spki"}}}"#,
            ),
            core_cfg: &[(
                busbar_plugin_abi::records::core_cfg::UPSTREAM,
                "vendor",
                br#"{"url": "https://agent.example.com/a2a", "tls": {"pin_spki": ["sha256:AAAA"]}}"#,
            )],
        },
    );
}

#[test]
fn settings_newer_than_the_plugin_are_refused() {
    suites::migrate(
        &busbar_plane_a2a::PLUGIN,
        br#"{"format": 3, "agents": {}}"#,
        FakeNeeds::new(),
        MigrateExpect::Refused(refused::R_VERSION),
    );
}

#[test]
fn the_declared_error_numbers_are_the_diagnostics_file() {
    let file = errors::diagnostics(
        include_bytes!("../../docs/diagnostics.json"),
        "busbar-plane-a2a",
    )
    .expect("docs/diagnostics.json is well formed");
    assert_eq!(file, busbar_plane_a2a::ERRORS);
}
