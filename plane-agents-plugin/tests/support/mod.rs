// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Shared observations for the native plane assertions. Unexpected effects fail loudly.

use busbar_plugin_test::suites::{harness::Harness, PlaneIn};
use busbar_plugin_test::FakeNeeds;

/// One pinned registration whose card is looked at before every call (`reverify_ttl: 0s`, docs/a2a.md
/// "Re-verification is on the call"): every call walks the whole gate, so no test depends on a clock.
pub const CANONICAL: &[u8] =
    br#"{"format":2,"public_url":null,"agents":{"vendor":{"pin":"cert_spki","reverify_ttl":"0s"}}}"#;
const SUBJECT: &[u8] = &[
    0x50, 0, 0, 0, 5, 0, 0, 0, b'a', b'l', b'i', b'c', b'e', 0, 0, 0,
];

pub fn harness() -> Harness {
    Harness::admit(&busbar_plane_agents::PLUGIN, FakeNeeds::new())
        .expect("the native host admits the A2A image")
}

pub fn request<'a>(route: u32, method: &'a str, path: &'a str) -> PlaneIn<'a> {
    PlaneIn {
        route,
        flags: 0,
        // PlaneReq.auth is the admitted caller class: every route here, the admin verb too, is a holder's.
        auth: busbar_plugin_abi::plane::CALLER_HOLDER,
        method,
        path,
        query: "",
        headers: &[],
        identity: SUBJECT,
        request_id: 1,
        carrier: 0,
        work: "",
        ticket_record: &[],
    }
}
