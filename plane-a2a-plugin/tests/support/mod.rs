// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Shared observations for the native plane assertions. Unexpected effects fail loudly.

use busbar_plugin_test::suites::{harness::Harness, PlaneIn};
use busbar_plugin_test::{FakeNeeds, PlaneOut};

pub const CANONICAL: &[u8] =
    br#"{"format":2,"public_url":null,"agents":{"vendor":{"pin":"cert_spki"}}}"#;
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

#[derive(Default)]
pub struct Observed {
    pub statuses: Vec<u16>,
    pub body: Vec<u8>,
    pub ends: usize,
    pub lookups: Vec<(u32, u32, Vec<u8>)>,
    pub grants: Vec<(u32, String)>,
    pub audits: Vec<(u32, String, String)>,
}

impl Observed {
    pub fn take(&mut self, out: PlaneOut<'_>) {
        match out {
            PlaneOut::Respond { status } => self.statuses.push(status),
            PlaneOut::Header(name, value) => {
                assert_eq!(name, "content-type");
                assert_eq!(value, b"application/json");
            }
            PlaneOut::Body(bytes) => self.body.extend_from_slice(bytes),
            PlaneOut::End => self.ends += 1,
            PlaneOut::Lookup { flags, limit, key } => {
                self.lookups.push((flags, limit, key.to_vec()));
            }
            PlaneOut::Entitle { check, grant } => self.grants.push((check, grant.to_owned())),
            PlaneOut::Audit {
                verdict,
                action,
                resource,
            } => {
                self.audits
                    .push((verdict, action.to_owned(), resource.to_owned()));
            }
            _ => panic!(
                "unexpected plane effect: no forwarding, mutation, push or unserved intent allowed"
            ),
        }
    }

    pub fn json(&self, status: u16) -> serde_json::Value {
        assert_eq!(self.statuses, [status]);
        assert_eq!(self.ends, 1);
        assert!(self.lookups.is_empty(), "all lookups must be answered");
        assert!(self.grants.is_empty(), "all entitlements must be answered");
        serde_json::from_slice(&self.body).expect("the native response is JSON")
    }
}
