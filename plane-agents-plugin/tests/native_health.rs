// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! C-PLANE-CHAIN through the admitted image and native plane port. The core replies carry global
//! CHAIN_STATE; page limits restrict hits only. Every existing health report/cursor assertion is retained.

#[path = "support/observed.rs"]
mod observed;
mod support;

use busbar_plugin_abi::plane::{self, tag, ChainState, LookupHit, LookupRec};
use busbar_plugin_abi::records::{Reply, Writer};
use observed::Observed;
use std::collections::BTreeMap;
use support::{harness, request, ADMIN_HEALTH, CANONICAL};

const PAGE: u32 = 100;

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
    fn answer(&mut self, out: &mut Observed) -> Reply {
        let mut ans = Reply::new();
        let mut asked = 0;
        for (flags, limit, key) in out.lookups.drain(..) {
            asked += 1;
            let head = LookupRec { flags, limit };
            let key = key.as_slice();
            if head.flags & plane::LK_PREFIX != 0 {
                assert_eq!(head.flags, plane::LK_PREFIX | plane::LK_CALLER);
                assert_eq!(key, b"task/");
                assert_eq!(head.limit, 257, "256 tasks plus the truncation sentinel");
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
    let host = harness();
    let port = host.open_plane("native-health", CANONICAL).expect("open");
    let mut out = Observed::default();
    let mut session = port
        .request(&request(ADMIN_HEALTH, "GET", "/health"), &[], &mut |item| {
            out.take(item)
        })
        .expect("health request");
    for _ in 0..10_000 {
        let ans = core.answer(&mut out);
        port.piece(
            &mut session,
            plane::FROM_CORE,
            0,
            plane::P_LOOKUP,
            ans.as_bytes(),
            &mut |item| out.take(item),
        )
        .expect("health page");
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
    assert_eq!(health.auth, plane::AUTH_OPERATOR);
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
    for _ in 0..10_000 {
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
        .expect("health page");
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
fn only_a_returned_sentinel_marks_the_task_listing_truncated() {
    for (count, truncated) in [(256, false), (257, true)] {
        let mut core = Core::default();
        for i in 0..count {
            core = core.with(&format!("task-{i:03}"), 0, 0);
        }
        let report = run(&mut core);
        assert_eq!(report["tasks"], 256);
        assert_eq!(report["truncated"], truncated);
        assert_eq!(core.afters.len(), 256);
    }
}
