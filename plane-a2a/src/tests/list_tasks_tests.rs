// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `ListTasks` is answered here (docs/a2a.md "ListTasks"): an agent's own task list names every caller's tasks
//! under the agent's own ids, and since A2A-TASKIDS a task id is the whole capability to read or cancel a task
//! (for an anonymous caller the only one), so Busbar never relays it. The caller's grant is asked first, then core
//! LOOKUPs the task records in the caller's own scope, and the answer is built from them. A fake of core answers
//! the plane: it keeps each caller's records apart, as core's caller scope does, and refuses a caller-scoped
//! LOOKUP of a session that states no caller reference (the anonymous caller without a handle), which reads as a
//! miss.

use busbar_plugin_abi::plane::{
    self, tag, AuditRec, EntitleAns, LookupHit, LookupRec, Respond, TrustAns,
};
use busbar_plugin_abi::records::{Records, Reply, Writer};
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

use super::{unhashed, Call, Stage, CHECK_GATE};
use crate::proto::{Binding, Op};
use crate::{task, A2a};

/// The audit action of a ListTasks (docs/a2a.md "ListTasks", "Audit").
const ACTION: &str = "a2a.list_tasks";

/// The plane with two registrations, `billing` and `travel`.
fn a2a() -> A2a {
    let bag = br#"{"format": 2, "public_url": null, "agents": {"billing": {"pin": "cert_spki"}, "travel": {"pin": "cert_spki"}}}"#;
    let s = crate::migrate::settle(bag).expect("the bag settles");
    A2a {
        agents: crate::registrations(&s.agents).expect("the registrations are read"),
        card: None,
        converted: None,
    }
}

/// Busbar's 22-character id for a task, minted from `seed` the way a create mints one from the host's bytes.
fn ours(seed: u8) -> String {
    let id = task::mint(&[seed; task::MINT_BYTES]);
    assert_eq!(id.len(), 22);
    id
}

/// A ListTasks to `agent` on `binding`, waiting on core's ENTITLE answer.
fn listing(binding: Binding, agent: &str) -> Call {
    Call {
        binding,
        op: Op::ListTasks,
        rpc_id: (binding == Binding::JsonRpc).then(|| "7".to_owned()),
        agent: Some(agent.to_owned()),
        stage: Stage::Entitling,
        ..Call::default()
    }
}

fn entitled(granted: u32) -> Vec<u8> {
    let mut r = Reply::new();
    r.put_pod(tag::ENTITLE_ANS, &EntitleAns { check: 1, granted })
        .expect("fits");
    r.as_bytes().to_vec()
}

fn trust_none() -> Vec<u8> {
    let mut r = Reply::new();
    r.put_pod_tail(
        tag::TRUST_ANS,
        &TrustAns {
            check: CHECK_GATE,
            verdict: plane::DISTRUST_NONE,
        },
        &[],
    )
    .expect("fits");
    r.as_bytes().to_vec()
}

fn count(out: &[u8], wanted: u16) -> usize {
    Records::new(out)
        .flatten()
        .filter(|r| r.tag == wanted)
        .count()
}

/// The HTTP status the caller was answered with.
fn status(out: &[u8]) -> Option<u32> {
    Records::new(out)
        .flatten()
        .find(|r| r.tag == tag::RESPOND)
        .and_then(|r| r.pod::<Respond>().ok().map(|r| r.status))
}

/// The body the caller was answered with, as bytes.
fn body_bytes(out: &[u8]) -> Vec<u8> {
    Records::new(out)
        .flatten()
        .find(|r| r.tag == tag::BODY)
        .map(|r| r.body.to_vec())
        .expect("the caller is answered")
}

fn body(out: &[u8]) -> Value {
    sonic_rs::from_slice(&body_bytes(out)).expect("the body is JSON")
}

/// Every AUDIT row in `out`: its verdict, its action and its resource.
fn audits(out: &[u8]) -> Vec<(u32, String, String)> {
    Records::new(out)
        .flatten()
        .filter(|r| r.tag == tag::AUDIT)
        .filter_map(|r| r.pod_tail::<AuditRec>().ok())
        .map(|(head, tail)| {
            let at = usize::try_from(head.action_len).expect("fits");
            let (action, resource) = tail.split_at(at);
            (
                head.verdict,
                String::from_utf8_lossy(action).into_owned(),
                String::from_utf8_lossy(resource).into_owned(),
            )
        })
        .collect()
}

/// A fake of core's records: each caller's task records apart, as core's caller scope keeps them.
#[derive(Default)]
struct Core {
    /// `(caller, key length, key then value)`.
    records: Vec<(&'static str, usize, Vec<u8>)>,
}

impl Core {
    /// `caller` holds busbar's task `ours` on `agent`, in `state`, the agent's own id being `far`. The record is
    /// the one the plane writes (`task::record`).
    fn holds(
        &mut self,
        caller: &'static str,
        ours: &str,
        agent: &str,
        state: Option<&str>,
        far: &str,
    ) {
        let (key_len, record) = task::record(ours, agent, state, far);
        self.records.push((caller, key_len, record));
    }

    /// Core's answer to the plane's LOOKUPs in `out`, for `caller` (None: the anonymous caller with no handle,
    /// whose caller-scoped LOOKUP core refuses, the store never asked: it reads as a miss).
    fn answer(&self, out: &[u8], caller: Option<&str>) -> Vec<u8> {
        let mut ans = Reply::new();
        for rec in Records::new(out).flatten().filter(|r| r.tag == tag::LOOKUP) {
            let (head, key) = rec.pod_tail::<LookupRec>().expect("a LOOKUP");
            assert_ne!(
                head.flags & plane::LK_CALLER,
                0,
                "only the caller's own records"
            );
            let Some(caller) = caller else { continue };
            let mut hits = 0;
            for (owner, key_len, record) in &self.records {
                if *owner != caller || !record[..*key_len].starts_with(key) {
                    continue;
                }
                if hits == head.limit {
                    break;
                }
                hits += 1;
                ans.put_pod_tail(
                    tag::LOOKUP_HIT,
                    &LookupHit {
                        lookup: 0,
                        key_len: u32::try_from(*key_len).expect("short"),
                    },
                    record,
                )
                .expect("fits");
            }
        }
        ans.as_bytes().to_vec()
    }
}

/// Drive a granted ListTasks the whole way: the grant, then whatever the old relay would have been told by the
/// trust book (an agent that serves), then core's answer to the plane's LOOKUP. Returns everything the plane
/// wrote, in order. The agent is never asked: no FORWARD is ever stated.
fn drive(a2a: &A2a, s: &mut Call, core: &Core, caller: Option<&str>) -> Vec<u8> {
    let mut all = Vec::new();
    let mut out = Reply::new();
    a2a.core_answer(s, plane::P_ENTITLE, &entitled(1), &mut out, &unhashed)
        .expect("answered");
    all.extend_from_slice(out.as_bytes());
    let asked = out.as_bytes().to_vec();
    let mut out = Reply::new();
    a2a.core_answer(s, plane::P_TRUST, &trust_none(), &mut out, &unhashed)
        .expect("answered");
    all.extend_from_slice(out.as_bytes());
    assert_eq!(
        count(&all, tag::FORWARD),
        0,
        "ListTasks is never relayed: the agent's list names every caller's tasks"
    );
    assert_eq!(count(&all, tag::TRUST), 0, "no agent is asked about");
    let lookup = Records::new(&asked)
        .flatten()
        .find(|r| r.tag == tag::LOOKUP)
        .and_then(|r| {
            r.pod_tail::<LookupRec>()
                .ok()
                .map(|(h, k)| (h.flags, h.limit, k.to_vec()))
        })
        .expect("the plane LOOKUPs the caller's task records");
    assert_eq!(lookup.0, plane::LK_PREFIX | plane::LK_CALLER);
    assert_eq!(
        lookup.1, 257,
        "one more than the bound: the bound is judged in one read"
    );
    assert_eq!(lookup.2, b"task/");
    let ans = core.answer(&asked, caller);
    let mut out = Reply::new();
    a2a.core_answer(s, plane::P_LOOKUP, &ans, &mut out, &unhashed)
        .expect("answered");
    all.extend_from_slice(out.as_bytes());
    assert_eq!(count(&all, tag::FORWARD), 0);
    assert_eq!(count(&all, tag::UP_NEW), 0, "nothing is dialled");
    assert_eq!(
        count(&all, tag::HANDLE),
        0,
        "a list names no task as its handle"
    );
    assert_eq!(s.stage, Stage::Answered);
    all
}

/// The listed tasks: `(id, state)`.
fn listed(result: &Value) -> Vec<(String, String)> {
    result
        .get("tasks")
        .and_then(|t| t.as_array())
        .expect("a tasks array")
        .iter()
        .map(|t| {
            let id = t.get("id").and_then(|v| v.as_str()).expect("an id");
            let state = t
                .get("status")
                .and_then(|s| s.get("state"))
                .and_then(|v| v.as_str())
                .expect("a state");
            (id.to_owned(), state.to_owned())
        })
        .collect()
}

/// (a) Two callers each create a task on the same agent. Caller A's ListTasks never reaches the agent and answers
/// exactly A's one task under Busbar's 22-character id; B's id and every agent's id are absent from every byte.
#[test]
fn list_tasks_answers_the_callers_own_tasks_and_never_relays() {
    let a2a = a2a();
    let (mine, theirs) = (ours(1), ours(2));
    let mut core = Core::default();
    core.holds("alice", &mine, "billing", Some("working"), "agent-task-A");
    core.holds("bob", &theirs, "billing", Some("working"), "agent-task-B");
    for binding in [Binding::JsonRpc, Binding::Rest] {
        let mut s = listing(binding, "billing");
        let all = drive(&a2a, &mut s, &core, Some("alice"));
        assert_eq!(status(&all), Some(200), "{binding:?}");
        let bytes = body_bytes(&all);
        for absent in [theirs.as_bytes(), b"agent-task-A", b"agent-task-B"] {
            assert!(
                !bytes.windows(absent.len()).any(|w| w == absent),
                "{binding:?}: {} leaked",
                String::from_utf8_lossy(absent)
            );
        }
        let answer = body(&all);
        let result = match binding {
            Binding::JsonRpc => {
                assert_eq!(answer.get("jsonrpc").and_then(|v| v.as_str()), Some("2.0"));
                assert_eq!(answer.get("id").and_then(|v| v.as_i64()), Some(7));
                answer.get("result").expect("a result").clone()
            }
            _ => answer.clone(),
        };
        assert_eq!(
            listed(&result),
            [(mine.clone(), "working".to_owned())],
            "{binding:?}"
        );
        let task = &result
            .get("tasks")
            .and_then(|t| t.as_array())
            .expect("tasks")[0];
        for absent in ["contextId", "history", "artifacts", "metadata"] {
            assert!(task.get(absent).is_none(), "{binding:?}: {absent}");
        }
        assert!(task.get("status").and_then(|s| s.get("message")).is_none());
        assert_eq!(result.get("totalSize").and_then(|v| v.as_u64()), Some(1));
        assert_eq!(result.get("pageSize").and_then(|v| v.as_u64()), Some(50));
        assert_eq!(
            result.get("nextPageToken").and_then(|v| v.as_str()),
            Some("")
        );
        assert_eq!(
            audits(&all),
            [(
                plane::AUDIT_APPLIED,
                ACTION.to_owned(),
                "billing".to_owned()
            )],
            "{binding:?}"
        );
    }
}

/// (b) The grant refused: 403, one rejected `a2a.list_tasks` row before the answer, nothing looked up and no
/// agent asked about.
#[test]
fn list_tasks_refused_grant_is_403_with_a_rejected_row_and_no_lookup() {
    let a2a = a2a();
    for binding in [Binding::JsonRpc, Binding::Rest] {
        let mut s = listing(binding, "billing");
        let mut out = Reply::new();
        a2a.core_answer(&mut s, plane::P_ENTITLE, &entitled(0), &mut out, &unhashed)
            .expect("answered");
        let out = out.as_bytes();
        assert_eq!(status(out), Some(403), "{binding:?}");
        assert_eq!(s.stage, Stage::Answered);
        assert_eq!(count(out, tag::LOOKUP), 0, "{binding:?}");
        assert_eq!(count(out, tag::TRUST), 0, "{binding:?}");
        assert_eq!(count(out, tag::FORWARD), 0, "{binding:?}");
        assert_eq!(
            audits(out),
            [(
                plane::AUDIT_REJECTED,
                ACTION.to_owned(),
                "billing".to_owned()
            )],
            "{binding:?}"
        );
        let first_audit = Records::new(out)
            .flatten()
            .position(|r| r.tag == tag::AUDIT);
        let respond = Records::new(out)
            .flatten()
            .position(|r| r.tag == tag::RESPOND);
        assert!(
            first_audit < respond,
            "the row is written before the answer"
        );
        let text = String::from_utf8_lossy(&body_bytes(out)).into_owned();
        assert!(text.contains("agent:billing"), "{text}");
    }
}

/// (c) The caller's tasks on another agent are not in the list of this one.
#[test]
fn list_tasks_lists_only_the_named_agents_tasks() {
    let a2a = a2a();
    let (on_billing, on_travel) = (ours(3), ours(4));
    let mut core = Core::default();
    core.holds("alice", &on_billing, "billing", Some("completed"), "far-1");
    core.holds("alice", &on_travel, "travel", Some("working"), "far-2");
    let mut s = listing(Binding::Rest, "billing");
    let all = drive(&a2a, &mut s, &core, Some("alice"));
    let answer = body(&all);
    assert_eq!(listed(&answer), [(on_billing, "completed".to_owned())]);
    assert_eq!(answer.get("totalSize").and_then(|v| v.as_u64()), Some(1));
    let bytes = body_bytes(&all);
    assert!(!bytes
        .windows(on_travel.len())
        .any(|w| w == on_travel.as_bytes()));
}

/// (d) Paging: sorted by id, 50 a page by default, `nextPageToken` set while tasks remain and empty on the last
/// page; `totalSize` counts every matching task.
#[test]
fn list_tasks_pages_by_id_fifty_by_default() {
    let a2a = a2a();
    let mut core = Core::default();
    let mut ids: Vec<String> = (10..70).map(ours).collect();
    for id in ids.iter().rev() {
        core.holds("alice", id, "billing", None, "far");
    }
    ids.sort();
    let mut s = listing(Binding::Rest, "billing");
    let all = drive(&a2a, &mut s, &core, Some("alice"));
    let answer = body(&all);
    let page: Vec<String> = listed(&answer).into_iter().map(|(id, _)| id).collect();
    assert_eq!(page, ids[..50]);
    assert_eq!(answer.get("totalSize").and_then(|v| v.as_u64()), Some(60));
    assert_eq!(answer.get("pageSize").and_then(|v| v.as_u64()), Some(50));
    let token = answer
        .get("nextPageToken")
        .and_then(|v| v.as_str())
        .expect("a token");
    assert!(!token.is_empty(), "tasks remain");
    // A task no state was seen for reads as the unknown state of the request's protocol version.
    assert!(listed(&answer).iter().all(|(_, state)| state == "unknown"));
}

/// (d) The bound: more than 256 tasks held for this caller, across all agents, is UNSUPPORTED_OPERATION, never a
/// truncated list, with one rejected row before the answer.
#[test]
fn list_tasks_over_the_bound_is_refused_never_truncated() {
    let a2a = a2a();
    let mut core = Core::default();
    for n in 0..=256u16 {
        let mut random = [7u8; task::MINT_BYTES];
        random[..2].copy_from_slice(&n.to_be_bytes());
        let id = task::mint(&random);
        // Most on another agent: the bound spans all agents.
        let agent = if n < 3 { "billing" } else { "travel" };
        core.holds("alice", &id, agent, Some("working"), "far");
    }
    for binding in [Binding::JsonRpc, Binding::Rest] {
        let mut s = listing(binding, "billing");
        let all = drive(&a2a, &mut s, &core, Some("alice"));
        assert_eq!(status(&all), Some(400), "{binding:?}");
        let answer = body(&all);
        let error = answer.get("error").expect("an error");
        match binding {
            Binding::JsonRpc => {
                assert_eq!(error.get("code").and_then(|v| v.as_i64()), Some(-32004));
            }
            _ => assert_eq!(error.get("code").and_then(|v| v.as_u64()), Some(400)),
        }
        assert!(answer.get("result").is_none());
        assert_eq!(
            audits(&all),
            [(
                plane::AUDIT_REJECTED,
                ACTION.to_owned(),
                "billing".to_owned()
            )],
            "{binding:?}"
        );
    }
}

/// (e) An anonymous caller states no handle for a list, so core gives its caller-scoped LOOKUP no scope (the
/// store is never asked): its list is empty, and it is never the agent's list.
#[test]
fn list_tasks_anonymous_caller_lists_nothing_and_never_the_agents_list() {
    let a2a = a2a();
    let mut core = Core::default();
    core.holds(
        "anonymous",
        &ours(5),
        "billing",
        Some("working"),
        "far-anon",
    );
    let mut s = listing(Binding::JsonRpc, "billing");
    let all = drive(&a2a, &mut s, &core, None);
    assert_eq!(status(&all), Some(200));
    let answer = body(&all);
    let result = answer.get("result").expect("a result");
    assert!(listed(result).is_empty());
    assert_eq!(result.get("totalSize").and_then(|v| v.as_u64()), Some(0));
    assert_eq!(
        result.get("nextPageToken").and_then(|v| v.as_str()),
        Some("")
    );
}
