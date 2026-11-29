// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::sunk::Sunk as Reply;
use busbar_plugin_sdk::records::{metric, tag as generic, FactRec, MetricObs, Records};

#[test]
fn submitted_parts_are_observed_once_with_or_without_a_hook() {
    let body = br#"{"message":{"parts":[{"text":"hello"},{"data":{"parts":[1,2]}}]}}"#;
    let read = json::parse(body);
    let call = Call {
        binding: Binding::Rest,
        op: Op::Send,
        ..Call::default()
    };
    for flags in [0, plane::RQ_PROJECT] {
        let mut out = Reply::new();
        project(flags, &call, body, || &read, &mut out).expect("submission");
        let mut facts = Vec::new();
        let mut counters = Vec::new();
        for rec in Records::new(out.as_bytes()) {
            let rec = rec.expect("valid record");
            match rec.tag {
                generic::FACT => {
                    let fact = rec.pod::<FactRec>().expect("numeric fact");
                    if fact.key >= plane::FACT_KEY_FIRST {
                        facts.push((fact.key, fact.value));
                    }
                }
                generic::METRIC => {
                    let (obs, labels) = rec.pod_tail::<MetricObs>().expect("counter");
                    assert_eq!(obs.op, metric::MX_ADD);
                    assert!(labels.is_empty());
                    counters.push((obs.id, obs.value));
                }
                crate::ledger::LEDGER => panic!("submitted content is not a ledger thing"),
                _ => {}
            }
        }
        let messages = plane::FACT_KEY_FIRST;
        let parts = messages + 1;
        assert_eq!(counters, [(messages, 1.0), (parts, 2.0)]);
        if flags == 0 {
            assert!(facts.is_empty());
        } else {
            assert_eq!(facts, [(messages, 1), (parts, 2)]);
        }
    }
}
