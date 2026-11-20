// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plane effects a native assertion observes. Unexpected effects fail loudly. Included (by path) only
//! by the test binaries that assert answers, so no binary carries it unused.

use busbar_plugin_test::PlaneOut;

#[derive(Default)]
pub struct Observed {
    pub statuses: Vec<u16>,
    pub body: Vec<u8>,
    pub ends: usize,
    pub lookups: Vec<(u32, u32, Vec<u8>)>,
    pub grants: Vec<(u32, String)>,
    pub audits: Vec<(u32, String, String)>,
    /// The caller references a request names (a task id, for an anonymous caller's record).
    pub handles: Vec<String>,
}

impl Observed {
    pub fn take(&mut self, out: PlaneOut<'_>) {
        match out {
            PlaneOut::Handle(id) => self.handles.push(id.to_owned()),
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
