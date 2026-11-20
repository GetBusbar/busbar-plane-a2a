// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! IF round 14 (D_PUBLIC_URL_PATH): core writes its top-level `public_url` (a string, or null when unset) at
//! `/public_url` in every bag before `check` and `open`, a 1.5.x bag included. That member is core's, never an
//! agent: a 1.5.5 config must still convert, and the canonical settings it converts to never carry it.

use crate::migrate::settle;

const VENDOR: &str = r#""vendor": {"url": "https://agent.example.com/a2a",
    "pin": {"mechanism": "cert_spki", "key": "sha256:AAAA"}}"#;

#[test]
fn a_1_5_bag_carrying_cores_public_url_still_converts() {
    for public_url in ["null", r#""https://gw.example""#] {
        for bag in [
            format!(r#"{{{VENDOR}, "public_url": {public_url}}}"#),
            format!(r#"{{"agents": {{{VENDOR}}}, "public_url": {public_url}}}"#),
        ] {
            let s = settle(bag.as_bytes()).unwrap_or_else(|e| panic!("{bag}: {e:?}"));
            assert_eq!(
                s.agents.keys().collect::<Vec<_>>(),
                ["vendor"],
                "{bag}: public_url is not an agent"
            );
            // The agent's dial facts convert into its registration in CONFIG, never an UPSTREAM fragment.
            assert!(s.upstreams.is_empty(), "{bag}: no UPSTREAM fragment");
            let config: serde_json::Value =
                serde_json::from_slice(s.config.as_deref().expect("converted")).expect("json");
            assert_eq!(
                config["agents"]["vendor"]["url"], "https://agent.example.com/a2a",
                "{bag}: the url converts into the registration"
            );
            assert!(
                config.get("public_url").is_none(),
                "{bag}: core's value is not written back"
            );
            let want = (public_url != "null").then(|| "https://gw.example".to_owned());
            assert_eq!(s.public_url, want, "{bag}");
        }
    }
}

#[test]
fn a_bag_holding_only_cores_public_url_converts_to_nothing() {
    let s = settle(br#"{"public_url": null}"#).expect("settles");
    assert!(s.agents.is_empty());
    assert!(s.upstreams.is_empty());
    // CONFIG is always returned: the canonical bag with no registration, and never core's member.
    let config: serde_json::Value =
        serde_json::from_slice(s.config.as_deref().expect("normalized CONFIG")).expect("json");
    assert_eq!(config["format"], 2);
    assert_eq!(config["agents"], serde_json::json!({}));
    assert!(config.get("public_url").is_none());
}
