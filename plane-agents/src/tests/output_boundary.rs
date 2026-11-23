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

/// The `PlaneReq.auth` core hands a request on `ROOT_RPC`: the mask its caller class stands for (the route states
/// class HOLDER and no mask; `route1::caller_mask` is the loader's one rule). The plane reads none of it.
fn holder_mask() -> u32 {
    busbar_plugin_abi::vocab::route1::caller_mask(crate::route::HOLDER, 0)
}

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
    // Each entry answers into its own lease: an entry appends to the lease it is lent, so a lease
    // reused across entries would still hold an earlier entry's OUTPUT records.
    let lease = || OutLease::new(vec![0; 65536], 65536).expect("answer lease");
    for flags in [0, plane::RQ_OUTPUT] {
        let req = plane::PlaneReq {
            route: crate::route::ROOT_RPC,
            flags,
            auth: holder_mask(),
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
            let mut answer = lease();
            let (status, session) = pack::request(0, &req, Bytes::new(body), |call| {
                instance.open_session(slot::request, call, &mut answer)
            });
            assert_eq!(status, Status::OK);
            let mut session = session.unwrap();
            if lookup {
                assert!(
                    documents(&answer).is_empty(),
                    "lookup intent has no client output"
                );
                drop(answer);
                answer = lease();
                let status = pack::piece(
                    0,
                    plane::FROM_CORE,
                    0,
                    plane::P_LOOKUP,
                    Bytes::EMPTY,
                    |call| session.call(slot::piece, call, &mut answer),
                );
                assert_eq!(status, Status::OK);
            }
            let facts = documents(&answer);
            if flags == 0 {
                assert!(facts.is_empty());
            } else {
                assert_eq!(facts.len(), 1);
                assert_eq!(facts[0]["kind"], "error");
                assert_eq!(facts[0]["code"], code);
            }
            drop(answer);
            let mut ended = lease();
            assert_eq!(
                pack::end(0, |call| session.end(slot::end, call, &mut ended)),
                Status::OK
            );
        }
    }
}

fn piece(
    session: &mut busbar_plugin_abi::plugin::__rt::host::Session<kind::Plane>,
    from: u32,
    exchange: u32,
    flags: u32,
    bytes: &[u8],
) -> Vec<u8> {
    let mut backing = vec![0; 65536];
    busbar_plugin_abi::host_side::entry::guard_fixed(1, slot::piece as u8, &mut backing, |out| {
        let status = pack::piece(0, from, exchange, flags, Bytes::new(bytes), |call| {
            session.call(slot::piece, call, out)
        });
        assert_eq!(status, Status::OK);
        out.with_answer(<[u8]>::to_vec)
    })
    .expect("native entry")
}

fn bodies(records: &[u8], tag: u16) -> Vec<&[u8]> {
    Records::new(records)
        .map(|r| r.unwrap())
        .filter(|r| r.tag == tag)
        .map(|r| r.body)
        .collect()
}

#[test]
fn gate_refusal_after_a_released_window_ends_send_and_resubscribe_in_dialect() {
    use busbar_plugin_abi::fail::refused::R_POLICY;
    use busbar_plugin_abi::host_side::{entry, host_vt};
    use busbar_plugin_abi::records::{tag as generic, Reply, U32Rec, Writer};

    let bag = br#"{"format":2,"public_url":null,"agents":{"vendor":{"pin":"cert_spki","reverify_ttl":"0s"}}}"#;
    let image = Admitted::linked(&crate::PLUGIN).unwrap();
    let mut out = OutLease::new(vec![0; 65536], 65536).unwrap();
    let OpenAnswer::Done(Status::OK, Some(instance)) =
        image.open::<kind::Plane>(&host_vt::HOST, bag.to_vec(), 0, &mut out)
    else {
        panic!("open the linked plane")
    };
    let instance = Arc::new(instance);
    let mut backing = vec![0; 65536];
    let req = plane::PlaneReq {
        route: crate::route::ROOT_RPC,
        flags: plane::RQ_OUTPUT,
        auth: holder_mask(),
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
    let head = |content_type: &str| {
        let mut records = Reply::new();
        records
            .put_pod(generic::H_STATUS, &U32Rec { value: 200, _r: 0 })
            .unwrap();
        records
            .put_pair(generic::PAIR, "content-type", content_type.as_bytes())
            .unwrap();
        records
    };
    let trust = |check| {
        let mut records = Reply::new();
        records
            .put_pod(
                tag::TRUST_ANS,
                &plane::TrustAns {
                    check,
                    verdict: plane::DISTRUST_NONE,
                },
            )
            .unwrap();
        records
    };

    const STREAM: &[u8] = br#"{"jsonrpc":"2.0","id":7,"method":"message/stream","params":{"message":{"role":"user","parts":[{"kind":"text","text":"hello"}]}}}"#;
    const SUBSCRIBE: &[u8] =
        br#"{"jsonrpc":"2.0","id":7,"method":"tasks/resubscribe","params":{"id":"ours"}}"#;
    for (subscribe, request) in [(false, STREAM), (true, SUBSCRIBE)] {
        let (status, session) = entry::guard_fixed(1, slot::request as u8, &mut backing, |out| {
            pack::request(0, &req, Bytes::new(request), |call| {
                instance.open_session(slot::request, call, out)
            })
        })
        .expect("request entry");
        assert_eq!(status, Status::OK);
        let mut session = session.unwrap();

        let mut access = Reply::new();
        let flags = if subscribe {
            let key = b"task/ours";
            access
                .put_pod_tail(
                    tag::LOOKUP_HIT,
                    &plane::LookupHit {
                        lookup: 0,
                        key_len: key.len() as u32,
                    },
                    b"task/oursvendor\nworking\nfar",
                )
                .unwrap();
            plane::P_LOOKUP
        } else {
            access
                .put_pod(
                    tag::ENTITLE_ANS,
                    &plane::EntitleAns {
                        check: 1,
                        granted: 1,
                    },
                )
                .unwrap();
            plane::P_ENTITLE
        };
        let access = piece(&mut session, plane::FROM_CORE, 0, flags, access.as_bytes());
        assert_eq!(bodies(&access, tag::TRUST).len(), 1);
        let forward = piece(
            &mut session,
            plane::FROM_CORE,
            0,
            plane::P_TRUST,
            trust(1).as_bytes(),
        );
        assert_eq!(bodies(&forward, tag::FORWARD).len(), 1);
        let target = plane::Target {
            attempt: 0,
            flags: 0,
            dialect: Str::new("a2a"),
            model: Str::EMPTY,
            base_path: Str::new("/agent"),
            upstream: Str::new("vendor"),
            provider: Str::EMPTY,
            params: Slice::EMPTY,
            admission: Bytes::EMPTY,
        };
        assert_eq!(
            pack::upstream(0, &target, |call| session.call(
                slot::upstream,
                call,
                &mut out
            )),
            Status::OK
        );
        piece(
            &mut session,
            plane::FROM_UPSTREAM,
            0,
            plane::P_HEAD,
            head("application/json").as_bytes(),
        );
        piece(
            &mut session,
            plane::FROM_UPSTREAM,
            0,
            plane::P_BODY | plane::P_END,
            br#"{"name":"Vendor","version":"1.0"}"#,
        );
        let call = piece(
            &mut session,
            plane::FROM_CORE,
            0,
            plane::P_TRUST,
            trust(3).as_bytes(),
        );
        assert_eq!(bodies(&call, tag::UP_NEW).len(), 1);
        let start = piece(
            &mut session,
            plane::FROM_UPSTREAM,
            1,
            plane::P_HEAD,
            head("text/event-stream").as_bytes(),
        );
        assert!(bodies(&start, tag::OUTPUT).is_empty());

        let first = b"data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"kind\":\"task\",\"id\":\"far\",\"status\":{\"state\":\"working\"}}}\r\n\r\n";
        let second = b"data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"kind\":\"status-update\",\"taskId\":\"far\",\"status\":{\"state\":\"working\"}}}\n\n";
        let good = piece(
            &mut session,
            plane::FROM_UPSTREAM,
            1,
            plane::P_BODY,
            &[first.as_slice(), second].concat(),
        );
        assert_eq!(bodies(&good, tag::BODY).len(), 2);
        let docs = bodies(&good, tag::OUTPUT);
        assert_eq!(docs.len(), 1);
        let lines = serde_json::Deserializer::from_slice(docs[0])
            .into_iter::<serde_json::Value>()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["kind"], "task");
        assert_eq!(lines[1]["kind"], "status");

        let artifact = b"data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"kind\":\"artifact-update\",\"taskId\":\"far\",\"artifact\":{\"parts\":[{\"kind\":\"text\",\"text\":\"hold-this-artifact\"}]}}}\n\n";
        let held = piece(
            &mut session,
            plane::FROM_UPSTREAM,
            1,
            plane::P_BODY,
            artifact,
        );
        let docs = bodies(&held, tag::OUTPUT);
        assert_eq!(docs.len(), 1);
        let facts: serde_json::Value = serde_json::from_slice(docs[0]).unwrap();
        assert_eq!(facts["artifact"]["parts"][0]["text"], "hold-this-artifact");

        let mut refusal = Reply::new();
        refusal
            .put_pod_tail(
                tag::REFUSAL,
                &plane::RefusalRec {
                    code: R_POLICY,
                    status: 403,
                },
                b"output refused",
            )
            .unwrap();
        let last = piece(
            &mut session,
            plane::FROM_UPSTREAM,
            1,
            plane::P_ERROR,
            refusal.as_bytes(),
        );
        assert_eq!(bodies(&last, tag::END).len(), 1);
        let wire = bodies(&last, tag::BODY);
        assert_eq!(wire.len(), 1);
        let error: serde_json::Value =
            serde_json::from_slice(wire[0].strip_prefix(b"data: ").unwrap()).unwrap();
        assert_eq!(error["id"], 7);
        assert_eq!(error["error"]["code"], -32004);
        let docs = bodies(&last, tag::OUTPUT);
        assert_eq!(docs.len(), 1);
        let facts: serde_json::Value = serde_json::from_slice(docs[0]).unwrap();
        assert_eq!(facts["code"], -32004);
        assert!(!last
            .windows(b"hold-this-artifact".len())
            .any(|s| s == b"hold-this-artifact"));
        assert_eq!(
            pack::end(0, |call| session.end(slot::end, call, &mut out)),
            Status::OK
        );
    }
}
