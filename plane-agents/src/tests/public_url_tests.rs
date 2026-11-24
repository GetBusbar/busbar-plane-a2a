// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! IF round 14 (D_PUBLIC_URL_PATH): core writes its top-level `public_url` (a string, or null when unset) at
//! `/public_url` in every bag before `check` and `open`. That member is core's, never an agent, and the canonical
//! settings never carry it back.

use crate::migrate::settle;

#[test]
fn a_bag_holding_only_cores_public_url_converts_to_nothing() {
    for (bag, want) in [
        (r#"{"public_url": null}"#, None),
        (
            r#"{"public_url": "https://gw.example"}"#,
            Some("https://gw.example"),
        ),
    ] {
        let s = settle(bag.as_bytes()).expect("settles");
        assert!(s.agents.is_empty());
        assert_eq!(s.public_url.as_deref(), want, "{bag}");
        // CONFIG is always returned: the canonical bag with no registration, and never core's member.
        let config: serde_json::Value =
            serde_json::from_slice(s.config.as_deref().expect("normalized CONFIG")).expect("json");
        assert_eq!(config["format"], 2);
        assert_eq!(config["agents"], serde_json::json!({}));
        assert!(config.get("public_url").is_none());
    }
}

#[test]
fn a_canonical_bag_reads_cores_public_url() {
    let s = settle(
        br#"{"format": 2, "public_url": "https://gw.example", "agents": {"vendor": {"pin": "cert_spki"}}}"#,
    )
    .expect("settles");
    assert_eq!(s.public_url.as_deref(), Some("https://gw.example"));
    assert_eq!(s.agents.keys().collect::<Vec<_>>(), ["vendor"]);
}
