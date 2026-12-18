// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `ListTasks` is answered here (docs/a2a.md "ListTasks"): an agent's own task list names every caller's tasks
//! under the agent's own ids, and since A2A-TASKIDS a task id is the whole capability to read or cancel a task
//! (for an anonymous caller the only one), so Busbar never relays it. The caller's grant is asked first, then core
//! LOOKUPs the task records in the caller's own scope, and the answer is built from them. A fake of core answers
//! the plane: it keeps each caller's records apart, as core's caller scope does, and refuses a caller-scoped
//! LOOKUP of a session that states no caller reference (the anonymous caller without a handle), which reads as a
//! miss.

use crate::sunk::Sunk as Reply;
use busbar_plugin_sdk::plane::{
    self, tag, AuditRec, EntitleAns, LookupHit, LookupRec, Respond, TrustAns,
};
use busbar_plugin_sdk::records::{tag as generic, Records, Writer};
use prost::Message;
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

use super::{unhashed, Call, Stage, CHECK_GATE};
use crate::grpc_model::pb;
use crate::list;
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
        resource_metadata: None,
        converted: None,
        push_ca: None,
        push_lookups: Default::default(),
        push_budgets: Default::default(),
        push_installs: Default::default(),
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
    /// Records core appends after the hits, as written (a malformed LOOKUP_HIT, say).
    tail: Vec<u8>,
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
        let mut ans = ans.as_bytes().to_vec();
        ans.extend_from_slice(&self.tail);
        ans
    }
}

/// Drive a granted ListTasks the whole way: the grant, then whatever the old relay would have been told by the
/// trust book (an agent that serves), then core's answer to the plane's LOOKUP. Returns everything the plane
/// wrote, in order. The agent is never asked: no FORWARD is ever stated.
fn drive(a2a: &A2a, s: &mut Call, core: &Core, caller: Option<&str>) -> Vec<u8> {
    let mut all = Vec::new();
    let mut out = Reply::new();
    a2a.core_answer(
        s,
        plane::P_ENTITLE,
        &entitled(1),
        &mut out,
        &unhashed,
        super::unexpected_push_nonce,
    )
    .expect("answered");
    all.extend_from_slice(out.as_bytes());
    let asked = out.as_bytes().to_vec();
    let mut out = Reply::new();
    a2a.core_answer(
        s,
        plane::P_TRUST,
        &trust_none(),
        &mut out,
        &unhashed,
        super::unexpected_push_nonce,
    )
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
    a2a.core_answer(
        s,
        plane::P_LOOKUP,
        &ans,
        &mut out,
        &unhashed,
        super::unexpected_push_nonce,
    )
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
        a2a.core_answer(
            &mut s,
            plane::P_ENTITLE,
            &entitled(0),
            &mut out,
            &unhashed,
            super::unexpected_push_nonce,
        )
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
        let expected = if binding == Binding::JsonRpc {
            200
        } else {
            400
        };
        assert_eq!(status(&all), Some(expected), "{binding:?}");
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

/// A LOOKUP_HIT core wrote but the plane cannot read (its key runs past its record) is a task record the bound
/// cannot judge: dropped, it would leave 256 readable records plus one unread answered as a list within the bound,
/// and one readable record plus one unread answered as a whole list. Either way the list is refused, with one
/// rejected row before the answer, never answered over what could be read.
#[test]
fn list_tasks_with_an_unreadable_task_record_is_refused_never_truncated() {
    let mut unreadable = Reply::new();
    unreadable
        .put_pod_tail(
            tag::LOOKUP_HIT,
            &LookupHit {
                lookup: 0,
                key_len: 4096,
            },
            b"task/cut",
        )
        .expect("fits");
    let a2a = a2a();
    for readable in [1u16, 256] {
        let mut core = Core {
            tail: unreadable.as_bytes().to_vec(),
            ..Core::default()
        };
        for n in 0..readable {
            let mut random = [9u8; task::MINT_BYTES];
            random[..2].copy_from_slice(&n.to_be_bytes());
            let id = task::mint(&random);
            let agent = if n == 0 { "billing" } else { "travel" };
            core.holds("alice", &id, agent, Some("working"), "far");
        }
        for binding in [Binding::JsonRpc, Binding::Rest] {
            let mut s = listing(binding, "billing");
            let all = drive(&a2a, &mut s, &core, Some("alice"));
            assert_eq!(status(&all), Some(500), "{readable} {binding:?}");
            let answer = body(&all);
            assert!(answer.get("error").is_some(), "{readable} {binding:?}");
            assert!(answer.get("result").is_none(), "{readable} {binding:?}");
            assert_eq!(
                audits(&all),
                [(
                    plane::AUDIT_REJECTED,
                    ACTION.to_owned(),
                    "billing".to_owned()
                )],
                "{readable} {binding:?}"
            );
        }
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

/// The JSON-RPC code of a refusal.
fn code(fail: &crate::proto::RpcFail) -> i64 {
    fail.code
}

/// (d) Paging resumes after its token: the second page is the rest, in id order, and its token is empty.
#[test]
fn list_tasks_resumes_after_its_own_token() {
    let a2a = a2a();
    let mut core = Core::default();
    let mut ids: Vec<String> = (10..70).map(ours).collect();
    for id in &ids {
        core.holds("alice", id, "billing", Some("working"), "far");
    }
    ids.sort();
    let mut s = listing(Binding::Rest, "billing");
    let first = body(&drive(&a2a, &mut s, &core, Some("alice")));
    let token = first
        .get("nextPageToken")
        .and_then(|v| v.as_str())
        .expect("a token")
        .to_owned();
    let mut s = listing(Binding::Rest, "billing");
    s.list = list::query_rest(&format!("pageToken={token}&agent=billing")).expect("issued");
    let second = body(&drive(&a2a, &mut s, &core, Some("alice")));
    let page: Vec<String> = listed(&second).into_iter().map(|(id, _)| id).collect();
    assert_eq!(page, ids[50..]);
    assert_eq!(second.get("totalSize").and_then(|v| v.as_u64()), Some(60));
    assert_eq!(
        second.get("nextPageToken").and_then(|v| v.as_str()),
        Some("")
    );
    // A smaller page: exactly that many, and a token while tasks remain.
    let mut s = listing(Binding::Rest, "billing");
    s.list = list::query_rest("pageSize=7").expect("in range");
    let small = body(&drive(&a2a, &mut s, &core, Some("alice")));
    let page: Vec<String> = listed(&small).into_iter().map(|(id, _)| id).collect();
    assert_eq!(page, ids[..7]);
    assert_eq!(small.get("pageSize").and_then(|v| v.as_u64()), Some(7));
    assert_ne!(
        small.get("nextPageToken").and_then(|v| v.as_str()),
        Some("")
    );
}

/// (d) `pageSize` is 1 to 100, default 50; anything else is INVALID_PARAMS.
#[test]
fn list_tasks_page_size_is_one_to_one_hundred() {
    for ok in ["pageSize=1", "pageSize=100", "", "pageSize="] {
        assert!(list::query_rest(ok).is_ok(), "{ok}");
    }
    assert_eq!(
        list::query_rest("")
            .map(|q| q.page_size)
            .map_err(|f| f.code),
        Ok(50)
    );
    for bad in ["pageSize=0", "pageSize=101", "pageSize=-1", "pageSize=ten"] {
        let fail = list::query_rest(bad).expect_err(bad);
        assert_eq!(code(&fail), -32602, "{bad}");
        assert!(fail.message.contains("pageSize"), "{bad}");
    }
    for bad in [
        r#"{"pageSize":0}"#,
        r#"{"pageSize":2.5}"#,
        r#"{"pageSize":true}"#,
    ] {
        let params: Value = sonic_rs::from_str(bad).expect("json");
        assert_eq!(
            list::query_json(Some(&params)).map_err(|f| f.code),
            Err(-32602),
            "{bad}"
        );
    }
    let params: Value = sonic_rs::from_str(r#"{"pageSize":100}"#).expect("json");
    assert_eq!(
        list::query_json(Some(&params))
            .map(|q| q.page_size)
            .map_err(|f| f.code),
        Ok(100)
    );
    let not_object: Value = sonic_rs::from_str("[1]").expect("json");
    assert_eq!(
        list::query_json(Some(&not_object)).map_err(|f| f.code),
        Err(-32602)
    );
}

/// (d) A `pageToken` Busbar did not issue is INVALID_PARAMS: a bare task id, other text, or not a string.
#[test]
fn list_tasks_a_page_token_busbar_did_not_issue_is_refused() {
    let id = ours(1);
    for bad in [format!("pageToken={id}"), "pageToken=%%%".to_owned()] {
        let fail = list::query_rest(&bad).expect_err(&bad);
        assert_eq!(code(&fail), -32602, "{bad}");
        assert!(fail.message.contains("pageToken"), "{bad}");
    }
    let params: Value = sonic_rs::from_str(r#"{"pageToken":7}"#).expect("json");
    assert_eq!(
        list::query_json(Some(&params)).map_err(|f| f.code),
        Err(-32602)
    );
    // An empty token is the first page.
    assert_eq!(
        list::query_rest("pageToken=")
            .map(|q| q.after)
            .map_err(|f| f.code),
        Ok(None)
    );
}

/// (d) The spec filters are applied, not refused: what is malformed is INVALID_PARAMS, what is empty or false
/// filters nothing (A2A 3.1.4).
#[test]
fn list_tasks_accepts_the_spec_filters_and_judges_malformed_ones() {
    for ok in [
        "contextId=ctx-1",
        "contextId=",
        "statusTimestampAfter=2025-10-27T10:00:00Z",
        "statusTimestampAfter=2025-10-27T10%3A00%3A00%2B01%3A00",
        "includeArtifacts=true",
        "includeArtifacts=false",
    ] {
        assert!(list::query_rest(ok).is_ok(), "{ok}");
    }
    for json in [
        r#"{"contextId":"ctx-1"}"#,
        r#"{"statusTimestampAfter":"2025-10-27T10:00:00Z"}"#,
        r#"{"includeArtifacts":true}"#,
        r#"{"historyLength":3}"#,
        r#"{"contextId":null,"statusTimestampAfter":null}"#,
    ] {
        let params: Value = sonic_rs::from_str(json).expect("json");
        assert!(list::query_json(Some(&params)).is_ok(), "{json}");
    }
    for bad in [
        "statusTimestampAfter=yesterday",
        "statusTimestampAfter=2025-13-40T10:00:00Z",
        "includeArtifacts=yes",
        "historyLength=-1",
        "historyLength=x",
    ] {
        assert_eq!(
            list::query_rest(bad).map_err(|f| f.code),
            Err(-32602),
            "{bad}"
        );
    }
    let params: Value = sonic_rs::from_str(r#"{"contextId":7}"#).expect("json");
    assert_eq!(
        list::query_json(Some(&params)).map_err(|f| f.code),
        Err(-32602)
    );
}

/// A record as the plane writes it once it keeps a task's status time and context (the state field carries
/// `<state>\x1f<seconds>\x1f<context>`), built by hand so the fake of core holds what the plane stores.
fn stamped(core: &mut Core, caller: &'static str, ours: &str, state: &str, at: u64, context: &str) {
    let key = task::record_key(ours);
    let value = format!("billing\n{state}\u{1f}{at}\u{1f}{context}\nfar-{ours}");
    let mut record = key.clone().into_bytes();
    record.extend_from_slice(value.as_bytes());
    core.records.push((caller, key.len(), record));
}

/// CORE-LIST-001: only the caller's own tasks, filtered by `contextId` (the TCK isolates its tasks by it); another
/// caller's task in the same context is never listed.
#[test]
fn list_tasks_filters_by_context_id_within_the_callers_own_tasks() {
    let a2a = a2a();
    let (one, two, other, theirs) = (ours(50), ours(51), ours(52), ours(53));
    let mut core = Core::default();
    stamped(&mut core, "alice", &one, "working", 1_000, "ctx-1");
    stamped(&mut core, "alice", &two, "completed", 1_001, "ctx-1");
    stamped(&mut core, "alice", &other, "working", 1_002, "ctx-2");
    stamped(&mut core, "bob", &theirs, "working", 1_003, "ctx-1");
    for binding in [Binding::Rest, Binding::JsonRpc] {
        let mut s = listing(binding, "billing");
        s.list = match binding {
            Binding::Rest => list::query_rest("contextId=ctx-1"),
            _ => list::query_json(
                sonic_rs::from_str::<Value>(r#"{"contextId":"ctx-1"}"#)
                    .ok()
                    .as_ref(),
            ),
        }
        .expect("a filter");
        let answer = body(&drive(&a2a, &mut s, &core, Some("alice")));
        let result = answer.get("result").unwrap_or(&answer);
        let mut ids: Vec<String> = listed(result).into_iter().map(|(id, _)| id).collect();
        ids.sort();
        let mut want = vec![one.clone(), two.clone()];
        want.sort();
        assert_eq!(ids, want, "{binding:?}");
        assert_eq!(result.get("totalSize").and_then(|v| v.as_u64()), Some(2));
        for task in result
            .get("tasks")
            .and_then(|t| t.as_array())
            .expect("tasks")
        {
            assert_eq!(
                task.get("contextId").and_then(|v| v.as_str()),
                Some("ctx-1"),
                "{binding:?}"
            );
        }
    }
    // An empty contextId filters nothing: the caller's three tasks.
    let mut s = listing(Binding::Rest, "billing");
    s.list = list::query_rest("contextId=").expect("empty");
    let answer = body(&drive(&a2a, &mut s, &core, Some("alice")));
    assert_eq!(listed(&answer).len(), 3);
}

/// CORE-LIST-003: tasks are sorted by status timestamp, most recent first (id breaks a tie); each carries its
/// `status.timestamp`; `statusTimestampAfter` keeps only tasks that moved strictly after it.
#[test]
fn list_tasks_sorts_by_status_time_descending_and_filters_by_it() {
    let a2a = a2a();
    let (old, mid, new, tie) = (ours(60), ours(61), ours(62), ours(63));
    let mut core = Core::default();
    // 2025-10-27T10:00:00Z is 1761559200.
    stamped(&mut core, "alice", &old, "working", 1_761_559_100, "c");
    stamped(&mut core, "alice", &mid, "working", 1_761_559_200, "c");
    stamped(&mut core, "alice", &new, "working", 1_761_559_300, "c");
    stamped(&mut core, "alice", &tie, "working", 1_761_559_300, "c");
    let mut s = listing(Binding::Rest, "billing");
    let answer = body(&drive(&a2a, &mut s, &core, Some("alice")));
    let mut newest = [new.clone(), tie.clone()];
    newest.sort();
    let want = [
        newest[0].clone(),
        newest[1].clone(),
        mid.clone(),
        old.clone(),
    ];
    let got: Vec<String> = listed(&answer).into_iter().map(|(id, _)| id).collect();
    assert_eq!(got, want);
    let first = &answer
        .get("tasks")
        .and_then(|t| t.as_array())
        .expect("tasks")[0];
    assert_eq!(
        first
            .get("status")
            .and_then(|s| s.get("timestamp"))
            .and_then(|v| v.as_str()),
        Some("2025-10-27T10:01:40Z")
    );

    // Strictly after: the task at exactly the instant is not listed.
    let mut s = listing(Binding::Rest, "billing");
    s.list = list::query_rest("statusTimestampAfter=2025-10-27T10%3A00%3A00Z").expect("a time");
    let answer = body(&drive(&a2a, &mut s, &core, Some("alice")));
    let got: Vec<String> = listed(&answer).into_iter().map(|(id, _)| id).collect();
    assert_eq!(got, [newest[0].clone(), newest[1].clone()]);
    assert_eq!(answer.get("totalSize").and_then(|v| v.as_u64()), Some(2));

    // Paging keeps the order: pages of one walk the whole list, the last page's token is empty.
    let mut walked = Vec::new();
    let mut token = String::new();
    let mut requests = 0;
    loop {
        requests += 1;
        assert!(requests <= want.len(), "one request per expected task");
        let mut s = listing(Binding::Rest, "billing");
        s.list = list::query_rest(&format!("pageSize=1&pageToken={token}")).expect("page");
        let page = body(&drive(&a2a, &mut s, &core, Some("alice")));
        walked.extend(listed(&page).into_iter().map(|(id, _)| id));
        token = page
            .get("nextPageToken")
            .and_then(|v| v.as_str())
            .expect("a token member, always present")
            .to_owned();
        if token.is_empty() {
            break;
        }
    }
    assert_eq!(walked, want);
}

/// CORE-LIST-005: no artifacts in a task of the list, whether `includeArtifacts` is false, absent or true (Busbar
/// keeps none; `GetTask` relays them).
#[test]
fn list_tasks_never_carries_artifacts_and_accepts_the_flag() {
    let a2a = a2a();
    let one = ours(70);
    let mut core = Core::default();
    stamped(&mut core, "alice", &one, "completed", 1_000, "c");
    for query in ["", "includeArtifacts=false", "includeArtifacts=true"] {
        let mut s = listing(Binding::Rest, "billing");
        s.list = list::query_rest(query).expect(query);
        let answer = body(&drive(&a2a, &mut s, &core, Some("alice")));
        let task = &answer
            .get("tasks")
            .and_then(|t| t.as_array())
            .expect("tasks")[0];
        assert!(task.get("artifacts").is_none(), "{query}");
    }
}

/// On the gRPC line the listed task carries its context and status timestamp.
#[test]
fn list_tasks_on_grpc_carries_context_and_status_time() {
    let a2a = a2a();
    let mine = ours(80);
    let mut core = Core::default();
    stamped(&mut core, "alice", &mine, "working", 1_761_559_200, "ctx-9");
    let mut s = listing(Binding::Grpc, "billing");
    s.v1 = true;
    let all = drive(&a2a, &mut s, &core, Some("alice"));
    let message = Records::new(&all)
        .flatten()
        .find(|r| r.tag == tag::BODY)
        .and_then(|r| crate::grpc::unframe_one(r.body).ok().map(<[u8]>::to_vec))
        .expect("one message");
    let answer = <pb::ListTasksResponse as prost::Message>::decode(message.as_slice())
        .expect("a ListTasksResponse");
    assert_eq!(answer.tasks[0].context_id, "ctx-9");
    assert_eq!(
        answer.tasks[0]
            .status
            .as_ref()
            .and_then(|st| st.timestamp)
            .map(|t| t.seconds),
        Some(1_761_559_200)
    );
}

/// (d) `status` is applied: only tasks last seen in that state, in either spelling; the unspecified state filters
/// nothing, and a word that names no state is refused.
#[test]
fn list_tasks_applies_the_status_filter() {
    let a2a = a2a();
    let (done, busy, unseen) = (ours(20), ours(21), ours(22));
    let mut core = Core::default();
    core.holds("alice", &done, "billing", Some("completed"), "f1");
    core.holds("alice", &busy, "billing", Some("working"), "f2");
    core.holds("alice", &unseen, "billing", None, "f3");
    for query in ["status=TASK_STATE_COMPLETED", "status=completed"] {
        let mut s = listing(Binding::Rest, "billing");
        s.list = list::query_rest(query).expect(query);
        let answer = body(&drive(&a2a, &mut s, &core, Some("alice")));
        assert_eq!(listed(&answer), [(done.clone(), "completed".to_owned())]);
        assert_eq!(answer.get("totalSize").and_then(|v| v.as_u64()), Some(1));
    }
    let params: Value = sonic_rs::from_str(r#"{"status":"TASK_STATE_WORKING"}"#).expect("json");
    let mut s = listing(Binding::JsonRpc, "billing");
    s.list = list::query_json(Some(&params)).expect("a state");
    let answer = body(&drive(&a2a, &mut s, &core, Some("alice")));
    let result = answer.get("result").expect("a result");
    assert_eq!(listed(result), [(busy, "working".to_owned())]);
    assert_eq!(
        list::query_rest("status=TASK_STATE_UNSPECIFIED")
            .map(|q| q.status)
            .map_err(|f| f.code),
        Ok(None)
    );
    assert_eq!(
        list::query_rest("status=bogus").map_err(|f| f.code),
        Err(-32602)
    );
}

/// A refused parameter is judged after the grant: without the grant the caller reads the usual 403; with it, the
/// refusal, one rejected row first, and nothing looked up.
#[test]
fn list_tasks_judges_its_parameters_after_the_grant() {
    let a2a = a2a();
    let refused = list::query_rest("pageSize=0").expect_err("refused");
    let mut s = listing(Binding::JsonRpc, "billing");
    s.list_refused = Some(refused.clone());
    let mut out = Reply::new();
    a2a.core_answer(
        &mut s,
        plane::P_ENTITLE,
        &entitled(0),
        &mut out,
        &unhashed,
        super::unexpected_push_nonce,
    )
    .expect("answered");
    assert_eq!(status(out.as_bytes()), Some(403));

    let mut s = listing(Binding::JsonRpc, "billing");
    s.list_refused = Some(refused);
    let mut out = Reply::new();
    a2a.core_answer(
        &mut s,
        plane::P_ENTITLE,
        &entitled(1),
        &mut out,
        &unhashed,
        super::unexpected_push_nonce,
    )
    .expect("answered");
    let out = out.as_bytes();
    assert_eq!(
        status(out),
        Some(200),
        "a JSON-RPC 1.0 caller reads InvalidParams at 200"
    );
    assert_eq!(count(out, tag::LOOKUP), 0);
    let answer = body(out);
    assert_eq!(
        answer
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(|v| v.as_i64()),
        Some(-32602)
    );
    assert_eq!(
        audits(out),
        [(
            plane::AUDIT_REJECTED,
            ACTION.to_owned(),
            "billing".to_owned()
        )]
    );
}

fn list_grpc_frame(message: &[u8]) -> Vec<u8> {
    let mut frame = vec![0];
    frame.extend_from_slice(&u32::try_from(message.len()).expect("short").to_be_bytes());
    frame.extend_from_slice(message);
    frame
}

fn request_grpc_list(a2a: &A2a, frame: &[u8]) -> (Call, Reply) {
    let mut s = Call {
        binding: Binding::Grpc,
        agent: Some("billing".to_owned()),
        ..Call::default()
    };
    let mut out = Reply::new();
    a2a.list_grpc(&mut s, frame, &mut out)
        .expect("request processed");
    (s, out)
}

fn answer_grpc_list_grant(a2a: &A2a, s: &mut Call, granted: bool) -> Reply {
    let mut out = Reply::new();
    a2a.core_answer(
        s,
        plane::P_ENTITLE,
        &entitled(u32::from(granted)),
        &mut out,
        &unhashed,
        super::unexpected_push_nonce,
    )
    .expect("grant answered");
    out
}

fn grpc_status(out: &Reply, expected: &[u8]) {
    assert!(Records::new(out.as_bytes())
        .flatten()
        .filter(|rec| rec.tag == generic::PAIR)
        .filter_map(|rec| rec.pair().ok())
        .any(|(name, value)| name == "grpc-status" && value == expected));
}

#[test]
fn grpc_list_preserves_valid_filters() {
    let a2a = a2a();
    for (size, expected) in [(None, 50), (Some(12), 12)] {
        let message = pb::ListTasksRequest {
            page_size: size,
            status: pb::TaskState::Working as i32,
            context_id: "billing-quarter".to_owned(),
            status_timestamp_after: Some(crate::wkt::Timestamp {
                seconds: 1_776_542_400,
                nanos: 500_000_000,
            }),
            ..Default::default()
        };
        let (mut s, out) = request_grpc_list(&a2a, &list_grpc_frame(&message.encode_to_vec()));
        assert_eq!(count(out.as_bytes(), tag::ENTITLE), 1);
        assert_eq!(count(out.as_bytes(), tag::RESPOND), 0);
        assert!(s.v1);
        assert_eq!(s.list.page_size, expected);
        assert_eq!(s.list.status, Some("working"));
        assert_eq!(s.list.context.as_deref(), Some("billing-quarter"));
        assert_eq!(s.list.changed_after, Some((1_776_542_400, 500_000_000)));

        let out = answer_grpc_list_grant(&a2a, &mut s, true);
        assert_eq!(count(out.as_bytes(), tag::LOOKUP), 1);
    }
}

#[test]
fn grpc_list_filter_errors_follow_the_grant() {
    let a2a = a2a();
    let requests = [
        pb::ListTasksRequest {
            page_size: Some(0),
            ..Default::default()
        },
        pb::ListTasksRequest {
            page_size: Some(-1),
            ..Default::default()
        },
        pb::ListTasksRequest {
            page_size: Some(101),
            ..Default::default()
        },
        pb::ListTasksRequest {
            status: i32::MAX,
            ..Default::default()
        },
        pb::ListTasksRequest {
            status_timestamp_after: Some(crate::wkt::Timestamp {
                seconds: 0,
                nanos: 1_000_000_000,
            }),
            ..Default::default()
        },
    ];
    for request in requests {
        let frame = list_grpc_frame(&request.encode_to_vec());
        for (granted, expected) in [(false, &b"7"[..]), (true, &b"3"[..])] {
            let (mut s, out) = request_grpc_list(&a2a, &frame);
            assert_eq!(count(out.as_bytes(), tag::ENTITLE), 1);
            assert_eq!(count(out.as_bytes(), tag::RESPOND), 0);
            assert_eq!(count(out.as_bytes(), tag::LOOKUP), 0);

            let out = answer_grpc_list_grant(&a2a, &mut s, granted);
            grpc_status(&out, expected);
            assert_eq!(count(out.as_bytes(), tag::LOOKUP), 0);
            assert_eq!(
                audits(out.as_bytes()),
                [(
                    plane::AUDIT_REJECTED,
                    ACTION.to_owned(),
                    "billing".to_owned()
                )]
            );
        }
    }
}

#[test]
fn malformed_grpc_list_messages_are_refused_before_entitlement() {
    let a2a = a2a();
    let truncated_protobuf = list_grpc_frame(&[0x20]); // Page size field tag without its value.
    for frame in [&[0, 0, 0, 0, 1][..], truncated_protobuf.as_slice()] {
        let (_, out) = request_grpc_list(&a2a, frame);
        grpc_status(&out, b"3");
        assert_eq!(count(out.as_bytes(), tag::ENTITLE), 0);
        assert_eq!(count(out.as_bytes(), tag::LOOKUP), 0);
    }
}

/// A v1.0 request reads its states in v1.0's spelling, `TASK_STATE_UNSPECIFIED` for one Busbar has seen none of.
#[test]
fn list_tasks_spells_states_as_the_request_version_does() {
    let a2a = a2a();
    let (busy, unseen) = (ours(30), ours(31));
    let mut core = Core::default();
    core.holds("alice", &busy, "billing", Some("input-required"), "f1");
    core.holds("alice", &unseen, "billing", None, "f2");
    let mut s = listing(Binding::Rest, "billing");
    s.v1 = true;
    let answer = body(&drive(&a2a, &mut s, &core, Some("alice")));
    let mut expected = vec![
        (busy, "TASK_STATE_INPUT_REQUIRED".to_owned()),
        (unseen, "TASK_STATE_UNSPECIFIED".to_owned()),
    ];
    expected.sort();
    assert_eq!(listed(&answer), expected);
}

/// On the gRPC line the list is one `ListTasksResponse` message and an OK status, built from the records as on
/// the other lines.
#[test]
fn list_tasks_on_grpc_is_one_message_and_an_ok_status() {
    let a2a = a2a();
    let (mine, theirs) = (ours(40), ours(41));
    let mut core = Core::default();
    core.holds("alice", &mine, "billing", Some("completed"), "far-A");
    core.holds("bob", &theirs, "billing", Some("working"), "far-B");
    let mut s = listing(Binding::Grpc, "billing");
    s.v1 = true;
    let all = drive(&a2a, &mut s, &core, Some("alice"));
    assert_eq!(status(&all), Some(200));
    let trailers: Vec<(String, String)> = Records::new(&all)
        .flatten()
        .filter(|r| r.tag == generic::PAIR)
        .filter_map(|r| r.pair().ok())
        .map(|(name, value)| (name.to_owned(), String::from_utf8_lossy(value).into_owned()))
        .collect();
    let message = Records::new(&all)
        .flatten()
        .find(|r| r.tag == tag::BODY)
        .and_then(|r| crate::grpc::unframe_one(r.body).ok().map(<[u8]>::to_vec))
        .unwrap_or_else(|| panic!("one message; the caller was answered {trailers:?}"));
    assert_eq!(count(&all, tag::BODY), 1);
    let answer = <pb::ListTasksResponse as prost::Message>::decode(message.as_slice())
        .expect("a ListTasksResponse");
    assert_eq!(answer.tasks.len(), 1);
    assert_eq!(answer.tasks[0].id, mine);
    assert_eq!(
        answer.tasks[0].status.as_ref().map(|st| st.state),
        Some(pb::TaskState::Completed as i32)
    );
    assert_eq!(answer.total_size, 1);
    assert!(!message
        .windows(theirs.len())
        .any(|w| w == theirs.as_bytes()));
    let ok = Records::new(&all)
        .flatten()
        .filter(|r| r.tag == generic::PAIR)
        .filter_map(|r| r.pair().ok())
        .any(|(name, value)| name == "grpc-status" && value == b"0");
    assert!(ok, "an OK status");
    assert_eq!(
        audits(&all),
        [(
            plane::AUDIT_APPLIED,
            ACTION.to_owned(),
            "billing".to_owned()
        )]
    );
}
