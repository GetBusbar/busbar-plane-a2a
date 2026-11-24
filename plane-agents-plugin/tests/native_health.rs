// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-PLANE-CHAIN through the admitted image and native plane port. Core replies carry one indexed
//! CHAIN_STATE per successful chain lookup and no chain entries.

#[path = "support/observed.rs"]
mod observed;
mod support;

use busbar_plugin_abi::plane::{self, tag, ChainState, LookupHit};
use busbar_plugin_abi::records::{Reply, Writer};
use observed::Observed;
use std::collections::BTreeMap;
use support::{harness, request, CANONICAL};

/// The `health` admin verb's route id (`route::ADMIN_HEALTH`).
const ADMIN_HEALTH: u32 = 8;

const CORE_ROUND_LIMIT: usize = 64;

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
    /// The number of lookups in each round, starting with the task listing.
    rounds: Vec<usize>,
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
    fn answer(&mut self, out: &mut Observed) -> Reply {
        let mut ans = Reply::new();
        let mut states = Vec::new();
        let asked = out.lookups.len();
        for (lookup, (flags, limit, key)) in out.lookups.drain(..).enumerate() {
            if flags & plane::LK_PREFIX != 0 {
                assert_eq!(flags, plane::LK_PREFIX | plane::LK_CALLER);
                assert_eq!(key.as_slice(), b"task/");
                assert_eq!(limit, 257, "256 tasks plus the truncation sentinel");
                assert_eq!(asked, 1, "one task listing before the chain reads");
                for task in self.chains.keys().take(limit as usize) {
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
            assert_eq!(flags, plane::LK_CALLER | plane::LK_CHAIN);
            assert_eq!(limit, 0);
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

/// Run a health read to its end against `core`; the report JSON.
fn run(core: &mut Core) -> serde_json::Value {
    let host = harness();
    let port = host.open_plane("native-health", CANONICAL).expect("open");
    let mut out = Observed::default();
    let mut session = port
        .request(&request(ADMIN_HEALTH, "GET", "/health"), &[], &mut |item| {
            out.take(item)
        })
        .expect("health request");
    for _ in 0..CORE_ROUND_LIMIT {
        let ans = core.answer(&mut out);
        port.piece(
            &mut session,
            plane::FROM_CORE,
            0,
            plane::P_LOOKUP,
            ans.as_bytes(),
            &mut |item| out.take(item),
        )
        .expect("health lookup answer");
        if out.ends != 0 {
            assert!(out.lookups.is_empty(), "the last step asks nothing");
            assert_eq!(
                out.audits,
                [(
                    plane::AUDIT_APPLIED,
                    "a2a.health".to_owned(),
                    "task_event".to_owned()
                )]
            );
            port.end(session, &mut |item| out.take(item))
                .expect("end health");
            host.assert_needs_declared("native-health");
            return out.json(200);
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
fn each_health_request_reads_the_current_chain_snapshot() {
    let mut core = Core::default().with("a", 1_000_000, 0).with("b", 9, 0);
    assert_eq!(run(&mut core)["intact"], 2);
    let chain = core.chains.get_mut("a").expect("chain");
    chain.len += 1;
    chain.broken_at = chain.len;
    let report = run(&mut core);
    assert_eq!(core.rounds, [1, 2, 1, 2]);
    assert_eq!(report["healthy"], false);
    assert_eq!(report["intact"], 1);
    assert_eq!(
        report["chain_breaks"],
        serde_json::json!([{"task": "a", "len": 1_000_001, "broken_at": 1_000_001, "break_at_tail": true, "missing_tail": true}])
    );
}

/// Every task is read and only the broken one is named.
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

#[test]
fn mixed_indexed_states_are_reported_in_task_order() {
    let mut core = Core::default()
        .with("a", 1, 1)
        .with("b", 7, 0)
        .with("c", 0, 0)
        .with("d", 1, 2)
        .with("e", 300, 299);
    core.silent.push("b".to_owned());
    let report = run(&mut core);
    assert_eq!(core.rounds, [1, 5]);
    assert_eq!(report["healthy"], false);
    assert_eq!(report["tasks"], 5);
    assert_eq!(report["intact"], 1);
    assert_eq!(report["unread"], serde_json::json!(["b", "d"]));
    assert_eq!(
        report["chain_breaks"],
        serde_json::json!([
            {"task": "a", "len": 1, "broken_at": 1, "break_at_tail": true, "missing_tail": true},
            {"task": "e", "len": 300, "broken_at": 299, "break_at_tail": false, "missing_tail": false}
        ])
    );
}

/// No task held: healthy, nothing read.
#[test]
fn no_tasks_is_healthy() {
    let mut core = Core::default();
    let report = run(&mut core);
    assert_eq!(core.rounds, [1]);
    assert_eq!(report["healthy"], true);
    assert_eq!(report["tasks"], 0);
}

/// A task id with quotes cannot break the report's JSON.
#[test]
fn a_task_id_is_quoted_in_the_report() {
    let id = r#"a"b\c"#;
    let report = run(&mut Core::default().with(id, 4, 2));
    assert_eq!(report["chain_breaks"][0]["task"], id);
}

/// The emitted report and audit are checked on every run; no mutation or forwarding is accepted.
#[test]
fn the_plane_answers_the_verb_with_the_report_and_an_audit_row() {
    let report = run(&mut Core::default().with("t1", 7, 4));
    assert_eq!(report["chain_breaks"][0]["broken_at"], 4);
}

#[test]
fn health_is_declared_as_an_operator_only_admin_get() {
    let host = harness();
    let port = host
        .open_plane("native-health-routes", CANONICAL)
        .expect("open");
    let health = port
        .routes()
        .iter()
        .find(|route| route.route == ADMIN_HEALTH)
        .expect("health route");
    assert_eq!(health.methods, 1);
    assert_eq!(&*health.pattern, "/health");
    assert_eq!(health.flags, plane::ROUTE_ADMIN);
    // The image states class HOLDER and no mask; the loader derives core's admission from the class and the
    // ROUTE_ADMIN flag: the operator's (`busbar_ports::plane::route_who::OPERATOR`, 32), never a data holder's
    // principal (1).
    assert_eq!(port.route_caller(ADMIN_HEALTH), Some(plane::CALLER_HOLDER));
    assert_eq!(health.auth, 32, "the operator's admission");
    assert_eq!(
        port.routes()
            .iter()
            .filter(|route| route.route == ADMIN_HEALTH)
            .count(),
        1
    );
    let fragment: serde_json::Value =
        serde_json::from_str(port.admin_openapi().expect("admin OpenAPI")).expect("JSON");
    assert!(fragment["/health"]["get"].is_object());
    assert!(fragment["components"]["schemas"]["A2aChainHealth"].is_object());
    host.assert_needs_declared("native-health-routes");
}

/// A2T-CALLGATE, the negative this suite lacked: health is an operator verb over core's records. It is not a call
/// to an agent, so it never asks the trust book about an agent's card, sights nothing, forwards nothing and opens
/// no exchange with any far end, whatever state a card is in (every effect that is not a LOOKUP, the report or
/// its audit row is counted, and none may occur).
#[test]
fn health_never_consults_the_trust_book_or_dials_an_agent() {
    use busbar_plugin_test::PlaneOut;

    let mut core = Core::default().with("t1", 3, 0);
    let host = harness();
    let port = host
        .open_plane("native-health-no-dial", CANONICAL)
        .expect("open");
    let mut out = Observed::default();
    let mut gated = 0;
    let mut session = port
        .request(&request(ADMIN_HEALTH, "GET", "/health"), &[], &mut |item| {
            out.take(item)
        })
        .expect("health request");
    for _ in 0..CORE_ROUND_LIMIT {
        let ans = core.answer(&mut out);
        port.piece(
            &mut session,
            plane::FROM_CORE,
            0,
            plane::P_LOOKUP,
            ans.as_bytes(),
            &mut |item| match item {
                PlaneOut::Trust { .. }
                | PlaneOut::TrustVerify { .. }
                | PlaneOut::Sight { .. }
                | PlaneOut::Forward { .. }
                | PlaneOut::Want(..)
                | PlaneOut::UpNew { .. }
                | PlaneOut::UpMethod(_)
                | PlaneOut::UpPath(_)
                | PlaneOut::UpBody(_) => gated += 1,
                other => out.take(other),
            },
        )
        .expect("health lookup answer");
        if out.ends != 0 {
            break;
        }
    }
    port.end(session, &mut |item| out.take(item)).expect("end");
    assert_eq!(
        gated, 0,
        "no trust, forward or upstream effect on the health verb"
    );
    assert_eq!(out.json(200)["healthy"], true);
    host.assert_needs_declared("native-health-no-dial");
}

#[test]
fn health_batches_every_sampled_task_and_reports_truncation() {
    for (count, rounds) in [
        (16, vec![1, 16]),
        (17, vec![1, 16, 1]),
        (CORE_ROUND_LIMIT + 6, vec![1, 16, 16, 16, 16, 6]),
        (256, [vec![1], vec![16; 16]].concat()),
        (257, [vec![1], vec![16; 16]].concat()),
    ] {
        let mut core = Core::default();
        let sampled = count.min(256);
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
        assert_eq!(report["truncated"], count > 256);
    }
}
