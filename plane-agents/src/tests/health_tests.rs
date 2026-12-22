// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for the admin `health` verb reporting task event-chain integrity from `CHAIN_STATE`.

use std::collections::BTreeMap;

use crate::sunk::Sunk as Reply;
use busbar_plugin_sdk::plane::{
    self, tag, ChainState, LookupHit, LookupRec, CALLER_HOLDER, ROUTE_ADMIN,
};
use busbar_plugin_sdk::records::{Records, Writer};

use super::{Call, Stage};
use crate::health::{Health, TASKS_MAX};
use crate::{route, A2a};

const CANONICAL: &[u8] =
    br#"{"format": 2, "public_url": null, "agents": {"vendor": {"pin": "cert_spki"}}}"#;
const CORE_ROUND_LIMIT: usize = 64;

fn a2a() -> A2a {
    let s = crate::migrate::settle(CANONICAL).expect("the canonical bag settles");
    A2a {
        agents: crate::registrations(&s.agents).expect("the registrations are read"),
        card: None,
        resource_metadata: None,
        converted: None,
        push_ca: None,
        push_lookups: Default::default(),
        push_budgets: Default::default(),
        push_installs: Default::default(),
    }
}

#[derive(Clone, Copy)]
struct Chain {
    len: u64,
    broken_at: u64,
}

#[derive(Default)]
struct Core {
    chains: BTreeMap<String, Chain>,
    rounds: Vec<usize>,
    silent: Vec<String>,
}

impl Core {
    fn with(mut self, task: &str, len: u64, broken_at: u64) -> Core {
        self.chains
            .insert(task.to_owned(), Chain { len, broken_at });
        self
    }

    fn answer(&mut self, out: &Reply) -> Reply {
        let mut ans = Reply::new();
        let mut states = Vec::new();
        let mut asked = 0;
        for (lookup, rec) in Records::new(out.as_bytes()).enumerate() {
            let rec = rec.expect("a valid record");
            assert_eq!(rec.tag, tag::LOOKUP, "health asks only LOOKUPs");
            asked += 1;
            let (head, key) = rec.pod_tail::<LookupRec>().expect("a LOOKUP");
            if head.flags & plane::LK_PREFIX != 0 {
                assert_eq!(head.flags, plane::LK_PREFIX | plane::LK_CALLER);
                assert_eq!(key, b"task/");
                assert_eq!(head.limit, TASKS_MAX + 1);
                assert_eq!(lookup, 0);
                for task in self.chains.keys().take(head.limit as usize) {
                    let key = format!("task/{task}");
                    let mut tail = key.clone().into_bytes();
                    tail.extend_from_slice(b"vendor\nworking");
                    ans.put_pod_tail(
                        tag::LOOKUP_HIT,
                        &LookupHit {
                            lookup: 0,
                            key_len: u32::try_from(key.len()).expect("short"),
                        },
                        &tail,
                    )
                    .expect("fits");
                }
                continue;
            }
            assert_eq!(head.flags, plane::LK_CALLER | plane::LK_CHAIN);
            assert_eq!(head.limit, 0);
            let (chain_key, after) = key.split_at(key.len() - 8);
            let after = u64::from_le_bytes(after.try_into().expect("eight bytes"));
            assert_eq!(after, 0);
            let task = std::str::from_utf8(chain_key)
                .expect("text")
                .strip_prefix("task_event/")
                .expect("the task_event chain");
            let chain = self.chains[task];
            if !self.silent.iter().any(|id| id.as_str() == task) {
                states.push(ChainState {
                    lookup: u32::try_from(lookup).expect("short batch"),
                    _r: 0,
                    len: chain.len,
                    broken_at: chain.broken_at,
                });
            }
        }
        for state in states.iter().rev() {
            ans.put_pod(tag::CHAIN_STATE, state).expect("fits");
        }
        self.rounds.push(asked);
        ans
    }
}

fn run(core: &mut Core) -> serde_json::Value {
    run_with(core, |_| {})
}

fn run_with(core: &mut Core, mut after_answer: impl FnMut(&mut Core)) -> serde_json::Value {
    let mut out = Reply::new();
    let mut health = Health::start(&mut out).expect("starts");
    for _ in 0..CORE_ROUND_LIMIT {
        let ans = core.answer(&out);
        after_answer(core);
        out = Reply::new();
        if let Some(body) = health.step(ans.as_bytes(), &mut out).expect("steps") {
            assert!(out.as_bytes().is_empty(), "the last step asks nothing");
            return serde_json::from_slice(&body).expect("the report is JSON");
        }
    }
    panic!("the health read did not end");
}

#[test]
fn a_long_intact_chain_takes_one_state_lookup() {
    let mut core = Core::default().with("t1", 1_000_000, 0);
    let report = run(&mut core);
    assert_eq!(core.rounds, [1, 1]);
    assert_eq!(report["healthy"], true);
    assert_eq!(report["tasks"], 1);
    assert_eq!(report["intact"], 1);
    assert_eq!(report["chain_breaks"], serde_json::json!([]));
}

#[test]
fn each_health_request_reads_the_current_chain_snapshot() {
    let mut core = Core::default().with("a", 250, 0).with("b", 301, 0);
    let first = run_with(&mut core, |core| {
        if core.rounds == [1, 2] {
            let chain = core.chains.get_mut("a").expect("chain");
            chain.len += 1;
            chain.broken_at = chain.len;
            core.silent.push("b".to_owned());
        }
    });
    assert_eq!(first["healthy"], true);
    assert_eq!(first["intact"], 2);
    let report = run(&mut core);
    assert_eq!(core.rounds, [1, 2, 1, 2]);
    assert_eq!(report["healthy"], false);
    assert_eq!(report["intact"], 0);
    assert_eq!(
        report["chain_breaks"],
        serde_json::json!([{"task": "a", "len": 251, "broken_at": 251, "break_at_tail": true, "missing_tail": true}])
    );
    assert_eq!(report["unread"], serde_json::json!(["b"]));
}

#[test]
fn indexed_states_are_matched_in_task_order_and_faults_are_unread() {
    let mut out = Reply::new();
    let mut health = Health::start(&mut out).expect("starts");
    let mut listing = Reply::new();
    for task in ["i", "a", "b", "d", "h", "g", "b", "e", "c", "f"] {
        let key = format!("task/{task}");
        listing
            .put_pod_tail(
                tag::LOOKUP_HIT,
                &LookupHit {
                    lookup: 0,
                    key_len: u32::try_from(key.len()).expect("short"),
                },
                key.as_bytes(),
            )
            .expect("fits");
    }
    out = Reply::new();
    assert!(health
        .step(listing.as_bytes(), &mut out)
        .expect("steps")
        .is_none());
    assert_eq!(Records::new(out.as_bytes()).count(), 9);

    let mut ans = Reply::new();
    // Slot 1 is silent. A valid state cannot recover either malformed slot.
    for (lookup, len, broken_at, reserved) in [
        (8, 7, 3, 0), // Out of order, break before the tail.
        (7, 0, 0, 1), // Invalid reserved field.
        (6, 0, 1, 0), // Impossible position.
        (9, 0, 0, 0), // Beyond the actual batch, even though under its capacity.
        (5, 5, 0, 0),
        (5, 5, 0, 0), // Duplicate.
        (4, 5, 0, 0),
        (2, 0, 0, 0), // Intact empty chain.
        (0, 1, 1, 0), // Break at the tail.
    ] {
        ans.put_pod(
            tag::CHAIN_STATE,
            &ChainState {
                lookup,
                _r: reserved,
                len,
                broken_at,
            },
        )
        .expect("fits");
    }
    ans.put(tag::CHAIN_STATE, &4u32.to_le_bytes())
        .expect("fits");
    ans.put(tag::CHAIN_STATE, &3u32.to_le_bytes())
        .expect("fits");
    ans.put_pod(
        tag::CHAIN_STATE,
        &ChainState {
            lookup: 3,
            _r: 0,
            len: 0,
            broken_at: 0,
        },
    )
    .expect("fits");
    out = Reply::new();
    let body = health
        .step(ans.as_bytes(), &mut out)
        .expect("steps")
        .expect("finished");
    assert!(out.as_bytes().is_empty());
    let report: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
    assert_eq!(report["healthy"], false);
    assert_eq!(report["tasks"], 9);
    assert_eq!(report["intact"], 1);
    assert_eq!(
        report["unread"],
        serde_json::json!(["b", "d", "e", "f", "g", "h"])
    );
    assert_eq!(
        report["chain_breaks"],
        serde_json::json!([
            {"task": "a", "len": 1, "broken_at": 1, "break_at_tail": true, "missing_tail": true},
            {"task": "i", "len": 7, "broken_at": 3, "break_at_tail": false, "missing_tail": false}
        ])
    );
}

#[test]
fn a_malformed_chain_state_leaves_its_slot_unread_around_a_valid_one() {
    let mut out = Reply::new();
    let mut health = Health::start(&mut out).expect("starts");
    let mut listing = Reply::new();
    for task in ["a", "b"] {
        let key = format!("task/{task}");
        listing
            .put_pod_tail(
                tag::LOOKUP_HIT,
                &LookupHit {
                    lookup: 0,
                    key_len: u32::try_from(key.len()).expect("short"),
                },
                key.as_bytes(),
            )
            .expect("fits");
    }
    out = Reply::new();
    assert!(health
        .step(listing.as_bytes(), &mut out)
        .expect("steps")
        .is_none());
    assert_eq!(Records::new(out.as_bytes()).count(), 2);

    let state = |lookup, reserved| ChainState {
        lookup,
        _r: reserved,
        len: 3,
        broken_at: 0,
    };
    let mut ans = Reply::new();
    // Slot 0 ("a"): a valid state, then the same slot with a nonzero reserved field.
    ans.put_pod(tag::CHAIN_STATE, &state(0, 0)).expect("fits");
    ans.put_pod(tag::CHAIN_STATE, &state(0, 1)).expect("fits");
    // Slot 1 ("b"): a record too short to be a state that still names its slot, then a valid state.
    ans.put(tag::CHAIN_STATE, &1u32.to_le_bytes())
        .expect("fits");
    ans.put_pod(tag::CHAIN_STATE, &state(1, 0)).expect("fits");
    out = Reply::new();
    let body = health
        .step(ans.as_bytes(), &mut out)
        .expect("steps")
        .expect("finished");
    assert!(out.as_bytes().is_empty());
    let report: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
    assert_eq!(report["healthy"], false);
    assert_eq!(report["tasks"], 2);
    assert_eq!(report["intact"], 0);
    assert_eq!(report["unread"], serde_json::json!(["a", "b"]));
    assert_eq!(report["chain_breaks"], serde_json::json!([]));
}

#[test]
fn an_unreadable_task_listing_is_not_healthy() {
    let mut out = Reply::new();
    let mut health = Health::start(&mut out).expect("starts");
    let mut listing = Reply::new();
    listing
        .put(tag::LOOKUP_HIT, &[0, 0])
        .expect("a record too short to be a hit");
    out = Reply::new();
    let body = health
        .step(listing.as_bytes(), &mut out)
        .expect("steps")
        .expect("finished");
    let report: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
    assert_eq!(report["healthy"], false);
}

#[test]
fn a_planted_break_is_reported_from_chain_state() {
    let mut core = Core::default().with("t1", 1_000_000, 500_000);
    let report = run(&mut core);
    assert_eq!(report["healthy"], false);
    assert_eq!(report["intact"], 0);
    assert_eq!(
        report["chain_breaks"],
        serde_json::json!([{"task": "t1", "len": 1_000_000, "broken_at": 500_000, "break_at_tail": false, "missing_tail": false}])
    );
    assert_eq!(core.rounds, [1, 1]);
}

#[test]
fn missing_and_invalid_tail_entries_have_the_same_positional_result() {
    let mut core = Core::default()
        .with("invalid", 1_000_000, 1_000_000)
        .with("missing", 1_000_000, 1_000_000);
    let report = run(&mut core);
    assert_eq!(report["healthy"], false);
    assert_eq!(
        report["chain_breaks"],
        serde_json::json!([
            {"task": "invalid", "len": 1_000_000, "broken_at": 1_000_000, "break_at_tail": true, "missing_tail": true},
            {"task": "missing", "len": 1_000_000, "broken_at": 1_000_000, "break_at_tail": true, "missing_tail": true}
        ])
    );
}

#[test]
fn only_the_broken_chain_among_several_is_named() {
    let mut core = Core::default()
        .with("a", 3, 0)
        .with("b", 250, 120)
        .with("c", 100, 0)
        .with("d", 0, 0);
    let report = run(&mut core);
    assert_eq!(report["tasks"], 4);
    assert_eq!(report["intact"], 3);
    assert_eq!(report["healthy"], false);
    let breaks = report["chain_breaks"].as_array().expect("a list");
    assert_eq!(breaks.len(), 1);
    assert_eq!(breaks[0]["task"], "b");
    assert_eq!(breaks[0]["broken_at"], 120);
}

#[test]
fn a_chain_with_no_state_is_unread_not_intact() {
    let mut core = Core::default().with("a", 5, 0);
    core.silent.push("a".to_owned());
    let report = run(&mut core);
    assert_eq!(report["healthy"], false);
    assert_eq!(report["intact"], 0);
    assert_eq!(report["unread"], serde_json::json!(["a"]));
}

#[test]
fn no_tasks_is_healthy() {
    let mut core = Core::default();
    let report = run(&mut core);
    assert_eq!(core.rounds, [1]);
    assert_eq!(report["healthy"], true);
    assert_eq!(report["tasks"], 0);
}

#[test]
fn health_batches_every_sampled_task_and_reports_truncation() {
    for (count, rounds) in [
        (16, vec![1, 16]),
        (17, vec![1, 16, 1]),
        (70, vec![1, 16, 16, 16, 16, 6]),
        (TASKS_MAX, [vec![1], vec![16; 16]].concat()),
        (TASKS_MAX + 1, [vec![1], vec![16; 16]].concat()),
    ] {
        let mut core = Core::default();
        let sampled = count.min(TASKS_MAX);
        let last = format!("task-{:03}", sampled - 1);
        for i in 0..sampled - 1 {
            core = core.with(&format!("task-{i:03}"), 0, 0);
        }
        core = core.with(&last, 1, 1);
        if count > sampled {
            core = core.with("zz-overflow", 1, 1);
        }
        let report = run(&mut core);
        assert_eq!(core.rounds, rounds);
        assert_eq!(report["tasks"], sampled);
        assert_eq!(report["intact"], sampled - 1);
        assert_eq!(report["chain_breaks"][0]["task"], last);
        assert_eq!(report["truncated"], count > TASKS_MAX);
    }
}

#[test]
fn a_task_id_is_quoted_in_the_report() {
    let id = r#"a"b\c"#;
    let report = run(&mut Core::default().with(id, 4, 2));
    assert_eq!(report["chain_breaks"][0]["task"], id);
}

#[test]
fn the_plane_answers_the_verb_with_the_report_and_an_audit_row() {
    let a2a = a2a();
    let mut core = Core::default().with("t1", 7, 4);
    let mut out = Reply::new();
    let health = Health::start(&mut out).expect("starts");
    let mut s = Call {
        stage: Stage::Healthing,
        health: Some(health),
        ..Call::default()
    };
    for _ in 0..CORE_ROUND_LIMIT {
        let ans = core.answer(&out);
        out = Reply::new();
        a2a.core_answer(
            &mut s,
            plane::P_LOOKUP,
            ans.as_bytes(),
            &mut out,
            &super::unhashed,
            super::unexpected_push_nonce,
        )
        .expect("answered");
        let tags: Vec<u16> = Records::new(out.as_bytes())
            .flatten()
            .map(|r| r.tag)
            .collect();
        assert!(
            !tags
                .iter()
                .any(|t| matches!(*t, tag::STORE | tag::DELETE | tag::FORWARD | tag::COMMIT)),
            "{tags:?}"
        );
        if s.stage == Stage::Answered {
            assert!(tags.contains(&tag::RESPOND), "{tags:?}");
            assert!(tags.contains(&tag::AUDIT), "{tags:?}");
            let body = Records::new(out.as_bytes())
                .flatten()
                .find(|r| r.tag == tag::BODY)
                .expect("a body");
            let report: serde_json::Value = serde_json::from_slice(body.body).expect("JSON");
            assert_eq!(report["chain_breaks"][0]["broken_at"], 4);
            return;
        }
    }
    panic!("the verb never answered");
}

#[test]
fn the_verb_is_a_route_admin_operator_route_with_its_openapi_entry() {
    let (id, methods, pattern) = route::ADMIN
        .iter()
        .copied()
        .find(|(id, _, _)| *id == route::ADMIN_HEALTH)
        .expect("health is an admin route");
    assert_eq!(methods, route::GET);
    assert_eq!(pattern, "/health");
    assert!(route::TABLE.iter().all(|(other, ..)| *other != id));
    assert_eq!(ROUTE_ADMIN, 2);
    // On ROUTE_ADMIN, HOLDER resolves to the operator admin auth chain in core.
    assert_eq!(route::HOLDER, CALLER_HOLDER);
    let fragment: serde_json::Value =
        serde_json::from_str(crate::ADMIN_OPENAPI).expect("the fragment is JSON");
    assert!(fragment["/health"]["get"].is_object());
    let schema = &fragment["components"]["schemas"]["A2aChainHealth"];
    assert!(schema.is_object());
    let breaks = &schema["properties"]["chain_breaks"]["items"];
    assert_eq!(breaks["properties"]["break_at_tail"]["type"], "boolean");
    assert_eq!(breaks["properties"]["missing_tail"]["deprecated"], true);
    assert_eq!(
        breaks["required"],
        serde_json::json!(["task", "len", "broken_at", "break_at_tail", "missing_tail"])
    );
}
