// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `health` admin verb over the task event chains (C-PLANE-CHAIN plane-agents arm, IF 8.6 / 12.5): a fake of
//! core's chain read (LOOKUP `LK_CHAIN` in pages of `limit`, then one CHAIN_STATE) answers the plane, and the
//! plane's health reports a planted break and a missing tail from CHAIN_STATE, never computing a hash itself.

use std::collections::BTreeMap;

use busbar_plugin_abi::plane::{
    self, tag, ChainState, LookupHit, LookupRec, AUTH_OPERATOR, ROUTE_ADMIN,
};
use busbar_plugin_abi::records::{Records, Reply, Writer};

use super::{Call, Stage};
use crate::health::{Health, PAGE, TASKS_MAX};
use crate::{route, A2a};

const CANONICAL: &[u8] =
    br#"{"format": 2, "public_url": null, "agents": {"vendor": {"pin": "cert_spki"}}}"#;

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

/// How one chain stands in the fake core's store.
#[derive(Clone, Copy)]
struct Chain {
    len: u64,
    broken_at: u64,
}

/// A fake core: the tasks one subject holds and their chains, answering LOOKUPs as the ABI says.
#[derive(Default)]
struct Core {
    chains: BTreeMap<String, Chain>,
    /// Every chain LOOKUP's `after`, in order.
    afters: Vec<u64>,
    /// Chains for which core states no CHAIN_STATE.
    silent: Vec<String>,
}

impl Core {
    fn with(mut self, task: &str, len: u64, broken_at: u64) -> Core {
        self.chains
            .insert(task.to_owned(), Chain { len, broken_at });
        self
    }

    /// Answer every LOOKUP in `out` (the plane's last answer) the way core does.
    fn answer(&mut self, out: &Reply) -> Reply {
        let mut ans = Reply::new();
        let mut asked = 0;
        for rec in Records::new(out.as_bytes()).flatten() {
            assert_eq!(rec.tag, tag::LOOKUP, "health asks only LOOKUPs");
            asked += 1;
            let (head, key) = rec.pod_tail::<LookupRec>().expect("a LOOKUP");
            if head.flags & plane::LK_PREFIX != 0 {
                assert_eq!(head.flags, plane::LK_PREFIX | plane::LK_CALLER);
                assert_eq!(key, b"task/");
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
            assert_eq!(head.limit, PAGE);
            let (chain_key, after) = key.split_at(key.len() - 8);
            let after = u64::from_le_bytes(after.try_into().expect("eight bytes"));
            self.afters.push(after);
            let task = std::str::from_utf8(chain_key)
                .expect("text")
                .strip_prefix("task_event/")
                .expect("the task_event chain")
                .to_owned();
            let chain = self.chains[&task];
            // Hits stop before the first entry that fails or is missing.
            let stop = if chain.broken_at == 0 {
                chain.len
            } else {
                chain.broken_at - 1
            };
            let last = stop.min(after + u64::from(head.limit));
            for seq in after + 1..=last {
                let mut key = chain_key.to_vec();
                key.extend_from_slice(&seq.to_be_bytes());
                let mut tail = key.clone();
                tail.extend_from_slice(b"entry");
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
            if !self.silent.contains(&task) {
                ans.put_pod(
                    tag::CHAIN_STATE,
                    &ChainState {
                        lookup: 0,
                        _r: 0,
                        len: chain.len,
                        broken_at: chain.broken_at,
                    },
                )
                .expect("fits");
            }
        }
        assert_eq!(asked, 1, "one LOOKUP per turn");
        ans
    }
}

/// Run a health read to its end against `core`; the report JSON.
fn run(core: &mut Core) -> serde_json::Value {
    run_with(core, |_| {})
}

fn run_with(core: &mut Core, mut after_answer: impl FnMut(&mut Core)) -> serde_json::Value {
    let mut out = Reply::new();
    let mut health = Health::start(&mut out).expect("starts");
    for _ in 0..10_000 {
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

/// 1,000 appends read back in pages of 100: every entry reached, CHAIN_STATE `broken_at == 0`, reported intact.
#[test]
fn an_intact_chain_is_paged_through_and_reported_healthy() {
    let mut core = Core::default().with("t1", 1000, 0);
    let report = run(&mut core);
    assert_eq!(core.afters, (0..10).map(|p| p * 100).collect::<Vec<u64>>());
    assert_eq!(report["healthy"], true);
    assert_eq!(report["tasks"], 1);
    assert_eq!(report["intact"], 1);
    assert_eq!(report["chain_breaks"], serde_json::json!([]));
}

#[test]
fn a_growing_chain_stops_at_its_first_length_and_the_next_task_has_its_own_bound() {
    let page = u64::from(PAGE);
    let mut core = Core::default()
        .with("a", 2 * page, 0)
        .with("b", 3 * page, 0);
    let report = run_with(&mut core, |core| {
        if core.afters == [0] {
            core.chains.get_mut("a").expect("chain").len = 3 * page;
        }
    });
    assert_eq!(core.afters, vec![0, page, 0, page, 2 * page]);
    assert_eq!(report["healthy"], true);
    assert_eq!(report["intact"], 2);
}

#[test]
fn a_later_page_can_report_a_break_or_a_missing_state() {
    let page = u64::from(PAGE);
    let mut core = Core::default()
        .with("a", 2 * page, 0)
        .with("b", 2 * page, 0);
    let report = run_with(&mut core, |core| {
        if core.afters == [0] {
            let chain = core.chains.get_mut("a").expect("chain");
            chain.len += 1;
            chain.broken_at = chain.len;
        }
        if core.afters == [0, page, 0] {
            core.silent.push("b".to_owned());
        }
    });
    assert_eq!(core.afters, vec![0, page, 0, page]);
    assert_eq!(report["healthy"], false);
    assert_eq!(report["intact"], 0);
    assert_eq!(report["chain_breaks"][0]["broken_at"], 2 * page + 1);
    assert_eq!(report["chain_breaks"][0]["missing_tail"], true);
    assert_eq!(report["unread"], serde_json::json!(["b"]));
}

/// One byte of entry 500 flipped: core's hits stop at 499 and CHAIN_STATE says `broken_at == 500`; health reports
/// that, with the chain's length, and not as a missing tail.
#[test]
fn a_planted_break_is_reported_from_chain_state() {
    let mut core = Core::default().with("t1", 1000, 500);
    let report = run(&mut core);
    assert_eq!(report["healthy"], false);
    assert_eq!(report["intact"], 0);
    assert_eq!(
        report["chain_breaks"],
        serde_json::json!([{"task": "t1", "len": 1000, "broken_at": 500, "missing_tail": false}])
    );
    // CHAIN_STATE describes the whole chain, so the first page already reports the break.
    assert_eq!(core.afters, vec![0]);
}

/// The tail entry deleted: `broken_at == len`, reported as a missing tail.
#[test]
fn a_missing_tail_is_reported() {
    let mut core = Core::default().with("t1", 1000, 1000);
    let report = run(&mut core);
    assert_eq!(report["healthy"], false);
    assert_eq!(
        report["chain_breaks"],
        serde_json::json!([{"task": "t1", "len": 1000, "broken_at": 1000, "missing_tail": true}])
    );
}

/// Every task is read; only the broken one is named, the others counted intact; a short chain takes one page.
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

/// A chain core states no CHAIN_STATE for is reported unread, never as intact.
#[test]
fn a_chain_with_no_state_is_unread_not_intact() {
    let mut core = Core::default().with("a", 5, 0);
    core.silent.push("a".to_owned());
    let report = run(&mut core);
    assert_eq!(report["healthy"], false);
    assert_eq!(report["intact"], 0);
    assert_eq!(report["unread"], serde_json::json!(["a"]));
}

/// No task held: healthy, nothing read.
#[test]
fn no_tasks_is_healthy() {
    let report = run(&mut Core::default());
    assert_eq!(report["healthy"], true);
    assert_eq!(report["tasks"], 0);
}

#[test]
fn health_reports_truncation_only_when_an_extra_task_exists() {
    let mut core = Core::default();
    for i in 0..TASKS_MAX {
        core = core.with(&format!("task-{i:03}"), 0, 0);
    }
    let report = run(&mut core);
    assert_eq!(report["truncated"], false);
    assert_eq!(report["tasks"], TASKS_MAX);
    assert_eq!(report["intact"], TASKS_MAX);
    assert_eq!(core.afters.len(), TASKS_MAX as usize);

    core.afters.clear();
    core = core.with("zz-overflow", 1, 1);
    let report = run(&mut core);
    assert_eq!(report["truncated"], true);
    assert_eq!(report["tasks"], TASKS_MAX);
    assert_eq!(report["intact"], TASKS_MAX);
    assert_eq!(core.afters.len(), TASKS_MAX as usize);
}

/// A task id with quotes cannot break the report's JSON.
#[test]
fn a_task_id_is_quoted_in_the_report() {
    let id = r#"a"b\c"#;
    let report = run(&mut Core::default().with(id, 4, 2));
    assert_eq!(report["chain_breaks"][0]["task"], id);
}

/// Through the plane: the verb's answer is a 200 JSON body and an audit row, and the read writes nothing.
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
    for _ in 0..100 {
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

/// The verb is an operator route on the admin router: ROUTE_ADMIN with exactly AUTH_OPERATOR, a GET, a path
/// relative to the instance's ops mount, and an id apart from the data routes'; its OpenAPI fragment names it.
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
    assert_eq!(AUTH_OPERATOR, 32);
    let fragment: serde_json::Value =
        serde_json::from_str(crate::ADMIN_OPENAPI).expect("the fragment is JSON");
    assert!(fragment["/health"]["get"].is_object());
    assert!(fragment["components"]["schemas"]["A2aChainHealth"].is_object());
}
