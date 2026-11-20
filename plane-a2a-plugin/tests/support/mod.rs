// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Shared observations for the native plane assertions. Unexpected effects fail loudly.

use busbar_plugin_test::suites::{harness::Harness, PlaneIn};
use busbar_plugin_test::FakeNeeds;

/// One pinned registration whose card is looked at before every call (`reverify_ttl: 0s`, docs/a2a.md
/// "Re-verification is on the call"): every call walks the whole gate, so no test depends on a clock.
pub const CANONICAL: &[u8] =
    br#"{"format":2,"public_url":null,"agents":{"vendor":{"pin":"cert_spki","reverify_ttl":"0s"}}}"#;
pub const ADMIN_HEALTH: u32 = 8;
const SUBJECT: &[u8] = &[
    0x50, 0, 0, 0, 5, 0, 0, 0, b'a', b'l', b'i', b'c', b'e', 0, 0, 0,
];

pub fn harness() -> Harness {
    Harness::admit(&busbar_plane_a2a::PLUGIN, FakeNeeds::new())
        .expect("the native host admits the A2A image")
}

pub fn request<'a>(route: u32, method: &'a str, path: &'a str) -> PlaneIn<'a> {
    PlaneIn {
        route,
        flags: 0,
        auth: if route == ADMIN_HEALTH { 32 } else { 1 },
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

/// What the plane stored under `key`, with a task record's status time and context (kept after a unit separator in
/// its state field, `<state>\x1f<seconds>\x1f<context>`) checked and removed, so a test reads the record's
/// `<agent>\n<state>\n<agent's task id>` as before. Any other value is returned as it is.
#[allow(dead_code)]
pub fn unstamped(key: &[u8], value: &[u8]) -> Vec<u8> {
    if !key.starts_with(b"task/") {
        return value.to_vec();
    }
    let Some(first) = value.iter().position(|b| *b == b'\n') else {
        return value.to_vec();
    };
    let Some(len) = value[first + 1..].iter().position(|b| *b == b'\n') else {
        return value.to_vec();
    };
    let field = &value[first + 1..first + 1 + len];
    let mut parts = field.splitn(3, |b| *b == 0x1f);
    let state = parts.next().unwrap_or_default();
    let Some(at) = parts.next() else {
        return value.to_vec();
    };
    assert!(
        !at.is_empty() && at.iter().all(u8::is_ascii_digit) && parts.next().is_some(),
        "a task record keeps its status time and context: {field:?}"
    );
    let mut out = value[..=first].to_vec();
    out.extend_from_slice(state);
    out.extend_from_slice(&value[first + 1 + len..]);
    out
}
