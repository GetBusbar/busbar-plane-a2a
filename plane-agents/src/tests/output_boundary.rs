// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Inspect the linked plugin's actual answer records while its output capability is unpublished.

use std::sync::Arc;

use busbar_plugin_abi::host::{Host, HostFns};
use busbar_plugin_abi::plane::{self, pack, slot, tag};
use busbar_plugin_abi::plugin::__rt::{
    host::{OpenAnswer, OutLease},
    image::Admitted,
    kind,
};
use busbar_plugin_abi::records::Records;
use busbar_plugin_abi::types::{Bytes, Slice, Status, Str};

static HOST: Host = Host::new(
    0,
    HostFns {
        now: None,
        mono: None,
        random: None,
        crypto: None,
        log: None,
        log_level: None,
        grow: None,
        deployment: None,
        service: None,
    },
);

fn documents(out: &OutLease<'_>) -> Vec<serde_json::Value> {
    out.with_answer(|bytes| {
        Records::new(bytes)
            .map(|r| r.expect("answer record"))
            .filter(|r| r.tag == tag::OUTPUT)
            .map(|r| {
                assert_eq!(r.body.last(), Some(&b'\n'));
                serde_json::from_slice(r.body).expect("JSON line")
            })
            .collect()
    })
}

#[test]
fn request_and_lookup_refusals_state_one_output_only_when_screened() {
    let image = Admitted::linked(&crate::PLUGIN).unwrap();
    let mut out = OutLease::new(vec![0; 65536], 65536).unwrap();
    let bag = include_bytes!("../../tests/goldens/format-2/bag.json");
    let OpenAnswer::Done(Status::OK, Some(instance)) =
        image.open::<kind::Plane>(&HOST, bag.to_vec(), 0, &mut out)
    else {
        panic!("open the linked plane")
    };
    let instance = Arc::new(instance);
    for flags in [0, plane::RQ_OUTPUT] {
        let req = plane::PlaneReq {
            route: crate::route::ROOT_RPC,
            flags,
            auth: plane::AUTH_PRINCIPAL,
            _r: 0,
            method: Str::new("POST"),
            path: Str::new("/a2a"),
            query: Str::EMPTY,
            headers: Slice::EMPTY,
            identity: Bytes::EMPTY,
            request_id: 1,
            carrier: 0,
            work: Str::EMPTY,
            ticket_record: Bytes::EMPTY,
        };
        for (body, lookup, code) in [
            (
                br#"{"jsonrpc":"2.0","id":7,"method":"unknown","params":{}}"#.as_slice(),
                false,
                -32601,
            ),
            (
                br#"{"jsonrpc":"2.0","id":7,"method":"tasks/get","params":{"id":"ours"}}"#
                    .as_slice(),
                true,
                -32001,
            ),
        ] {
            let (status, session) = pack::request(0, &req, Bytes::new(body), |call| {
                instance.open_session(slot::request, call, &mut out)
            });
            assert_eq!(status, Status::OK);
            let mut session = session.unwrap();
            if lookup {
                assert!(
                    documents(&out).is_empty(),
                    "lookup intent has no client output"
                );
                let status = pack::piece(
                    0,
                    plane::FROM_CORE,
                    0,
                    plane::P_LOOKUP,
                    Bytes::EMPTY,
                    |call| session.call(slot::piece, call, &mut out),
                );
                assert_eq!(status, Status::OK);
            }
            let facts = documents(&out);
            if flags == 0 {
                assert!(facts.is_empty());
            } else {
                assert_eq!(facts.len(), 1);
                assert_eq!(facts[0]["kind"], "error");
                assert_eq!(facts[0]["code"], code);
            }
            assert_eq!(
                pack::end(0, |call| session.end(slot::end, call, &mut out)),
                Status::OK
            );
        }
    }
}
