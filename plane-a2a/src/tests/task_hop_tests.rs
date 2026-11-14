// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The task a relayed hop is for, over the test's host records: opened as the served engine's unary
//! hop opens it (addressed, resumed or minted), and settled on the far end's answer.

use busbar_contract::abi::host::service::{DEST_ALLOWED, DEST_INTERNAL, DEST_PLAINTEXT};
use serde_json::json;

use super::*;
use crate::records::{KIND_TASK, KIND_TASK_EVENT};
use crate::tasks::get;
use crate::tasks::tests::{event_key, submitted, Book, ALICE, BOB};
use crate::tests::capture::Capture;
use crate::TaskEventRow;

#[path = "task_retention_diagnostic_cases.rs"]
mod task_retention_diagnostic_cases;

/// The host records, the random bytes the kernel hands out, and the destination judge's verdict.
struct Desk {
    book: Book,
    random: [u8; MINT_BYTES],
    draws: usize,
    verdict: u64,
    refuse_publication: bool,
    /// Every publication that writes a quota row conflicts, and its retries run out.
    quota_conflicts: bool,
    /// How a deferred release's drain publication is answered.
    release: Release,
    /// The instance's refused-open drain hint.
    owed: Option<tasks::OwedHint>,
    /// How many task-kind listings were made.
    lists: usize,
    /// The instance's quota lane, as one ticket.
    lane: Option<DeskLane>,
}

/// How the double answers a publication that clears a deferred release.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Release {
    Applied,
    Blocked,
    /// Applied, but the receipt is lost.
    Indeterminate,
}

/// One ticket's quota lane over a [`Desk`]: its journal, the lane, and the clock.
struct DeskLane {
    journal: crate::conditional_publication::Journal,
    lane: std::sync::Arc<crate::task_quota::QuotaLane>,
    ticket: busbar_contract::abi::mechanism::ticket::Ticket,
    now_ns: u64,
    /// The lane point's sequence in this run; a re-run starts again at `0`.
    seq: u32,
}

impl Records for Desk {
    fn get(&mut self, kind: &str, key: &str) -> Result<Option<Vec<u8>>, Halt> {
        self.book.get(kind, key)
    }
    fn list(&mut self, kind: &str, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, Halt> {
        if kind == KIND_TASK {
            self.lists += 1;
        }
        self.book.list(kind, prefix)
    }
    fn retry_quota(&mut self) -> Result<bool, Halt> {
        if self.quota_conflicts {
            return Err(Halt::Failed(
                crate::conditional_publication::QUOTA_DEADLINE.into(),
            ));
        }
        Ok(false)
    }
    fn quota_lane(&mut self) -> Result<crate::task_quota::LaneHeld, Halt> {
        let Some(lane) = self.lane.as_mut() else {
            return Ok(crate::task_quota::LaneHeld::none());
        };
        let seq = lane.seq;
        lane.seq += 1;
        lane.journal
            .lane(seq, lane.now_ns, &lane.lane, lane.ticket)?;
        Ok(crate::task_quota::LaneHeld::held(
            lane.lane.clone(),
            lane.ticket,
        ))
    }
    fn owed_due(&mut self, now: u64) -> bool {
        self.owed.as_ref().is_some_and(|owed| owed.due(now))
    }
    fn owed_deferred(&mut self) {
        if let Some(owed) = &self.owed {
            owed.deferred();
        }
    }
    fn observe_chain_life(&mut self, kind: &str, scope: &str) -> Result<Option<Vec<u8>>, Halt> {
        self.book.observe_chain_life(kind, scope)
    }
    fn publish(
        &mut self,
        predicates: &[tasks::Predicate],
        chains: &[tasks::ChainLife],
        writes: &[Write],
    ) -> Result<bool, Halt> {
        if self.refuse_publication {
            return Err(Halt::Failed("store refused publication".into()));
        }
        if self.quota_conflicts
            && writes
                .iter()
                .any(|write| write.kind == crate::records::KIND_TASK_QUOTA)
        {
            return Ok(false);
        }
        let releasing = predicates.iter().any(|predicate| {
            predicate.kind == KIND_TASK
                && predicate
                    .expected
                    .as_deref()
                    .and_then(|bytes| serde_json::from_slice::<tasks::HeldTask>(bytes).ok())
                    .is_some_and(|held| held.release_owed)
        });
        match (releasing, self.release) {
            (true, Release::Blocked) => Ok(false),
            (true, Release::Indeterminate) => {
                self.book.publish(predicates, chains, writes)?;
                Err(Halt::Failed("the receipt was lost".into()))
            }
            _ => self.book.publish(predicates, chains, writes),
        }
    }
}

impl Reach for Desk {
    fn judge(&mut self, _dest: &str) -> Result<u64, Halt> {
        Ok(self.verdict)
    }
}

impl Mint for Desk {
    fn random(&mut self, buf: &mut [u8]) -> Result<(), Halt> {
        self.draws += 1;
        buf.copy_from_slice(&self.random[..buf.len()]);
        Ok(())
    }
}

const MEMBER: &str = "planner";
const MINTED: &str = "a2a-planner-0102030405060708";

/// Alice holds `t1`, Bob `t2`.
fn desk() -> Desk {
    let mut book = Book::default();
    submitted(&mut book, ALICE, "t1", 100);
    submitted(&mut book, BOB, "t2", 100);
    Desk {
        book,
        random: [1, 2, 3, 4, 5, 6, 7, 8],
        draws: 0,
        verdict: DEST_ALLOWED,
        refuse_publication: false,
        quota_conflicts: false,
        release: Release::Applied,
        owed: None,
        lists: 0,
        lane: None,
    }
}

fn send(params: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": 7, "method": "SendMessage", "params": params })
}

/// Open `envelope` for `caller` at 300 and apply its writes.
fn opened(desk: &mut Desk, envelope: &Value, caller: &str) -> Opened {
    opened_with(desk, envelope, caller, &|_| None)
}

fn opened_with(
    desk: &mut Desk,
    envelope: &Value,
    caller: &str,
    backends: &dyn Fn(&str) -> Option<String>,
) -> Opened {
    let mut out = Vec::new();
    let req = Request {
        envelope,
        relayed: None,
        relayed_bytes: None,
        caller,
        member: MEMBER,
        addressed: None,
        now: 300,
        sweep: true,
    };
    let opened = open(desk, &req, &json!(7), backends, &mut out).unwrap();
    desk.book.apply(&out);
    opened
}

fn hop(opened: Opened) -> (TaskHop, Option<Vec<u8>>) {
    match opened {
        Opened::Hop { task, instead, .. } => (*task, instead),
        refused => panic!("refused: {refused:?}"),
    }
}

fn event(desk: &Desk, task: &str, seq: u64) -> TaskEventRow {
    serde_json::from_slice(
        desk.book
            .value(KIND_TASK_EVENT, &event_key(ALICE, task, seq))
            .expect("the event"),
    )
    .unwrap()
}

#[test]
fn a_fresh_request_mints_busbars_id_and_opens_the_task_dispatched_to_the_agent() {
    let mut desk = desk();
    let (task, instead) = hop(opened(
        &mut desk,
        &send(json!({ "message": { "messageId": "m" } })),
        ALICE,
    ));
    assert_eq!(
        task,
        TaskHop {
            task_id: MINTED.into(),
            context_id: MINTED.into(),
            addressed: false,
            skill: None,
            references: Vec::new(),
        }
    );
    assert_eq!(instead, None);
    assert_eq!(desk.draws, 1);
    let held = get(&mut desk.book, ALICE, MINTED, 300).unwrap().unwrap();
    assert_eq!(held.row.state, "submitted");
    assert_eq!(held.row.agent_id, MEMBER);
    assert_eq!(held.row.principal, ALICE);
    assert_eq!(held.next_seq, 3);
    let (genesis, dispatch) = (event(&desk, MINTED, 1), event(&desk, MINTED, 2));
    assert_eq!(genesis.kind, "task.submitted");
    assert_eq!(dispatch.kind, "task.delegated");
    assert_eq!(dispatch.prev_hash, genesis.hash);
}

#[test]
fn quota_capacity_refusal_is_explicit_and_creates_no_task_events_or_inline_config() {
    let mut desk = desk();
    desk.book.apply(&[Write {
        kind: crate::records::KIND_TASK_QUOTA,
        key: "active/v1".into(),
        value: br#"{"version":1,"epoch":1,"active":4096}"#.to_vec(),
    }]);
    let before = desk.book.clone();
    let result = opened(
        &mut desk,
        &send(json!({
            "message": { "messageId": "new" },
            "configuration": { "pushNotificationConfig": { "url": "https://hook.example/new" } }
        })),
        ALICE,
    );
    let (status, code, message) = refusal_of(result);
    assert_eq!((status, code), (STATUS_UNAVAILABLE, CODE_INTERNAL));
    assert_eq!(message, crate::task_quota::CAPACITY_REFUSAL);
    assert_eq!(desk.book, before);
}

#[test]
fn a_fresh_request_keeps_the_callers_context() {
    let mut desk = desk();
    let (task, _) = hop(opened(
        &mut desk,
        &send(json!({ "message": { "contextId": "conv-9" } })),
        ALICE,
    ));
    assert_eq!(task.task_id, MINTED);
    assert_eq!(task.context_id, "conv-9");
}

#[test]
fn a_request_naming_a_task_the_caller_holds_reuses_it_and_opens_nothing() {
    let mut desk = desk();
    let before = desk.book.clone();
    let get_task =
        json!({ "jsonrpc": "2.0", "id": 7, "method": "GetTask", "params": { "id": "t1" } });
    let (task, _) = hop(opened(&mut desk, &get_task, ALICE));
    assert_eq!(task.task_id, "t1");
    assert_eq!(task.context_id, "ctx-1");
    assert!(task.addressed);
    assert_eq!(desk.draws, 0);
    assert_eq!(
        desk.book.value(KIND_TASK, "a11ce/t1"),
        before.value(KIND_TASK, "a11ce/t1")
    );
}

#[test]
fn a_task_another_caller_holds_is_not_addressed_and_is_refused_not_found() {
    let mut desk = desk();
    let get_task =
        json!({ "jsonrpc": "2.0", "id": 7, "method": "GetTask", "params": { "id": "t2" } });
    let (status, code, _) = refusal_of(opened(&mut desk, &get_task, ALICE));
    assert_eq!((status, code), (404, -32001));
    assert_eq!(desk.draws, 0, "no fresh task is minted");
}

#[test]
fn an_interrupted_task_on_the_agent_under_the_callers_context_resumes_as_working() {
    let mut desk = desk();
    let mut out = Vec::new();
    let at = Stamp {
        caller: ALICE,
        request_id: "r",
        now: 150,
    };
    tasks::tests::dispatch(&mut desk.book, &at, "t1", MEMBER, &mut out).unwrap();
    desk.book.apply(&out);
    out.clear();
    tasks::transition(&mut desk.book, &at, "t1", TaskState::Working, &mut out).unwrap();
    desk.book.apply(&out);
    out.clear();
    tasks::transition(
        &mut desk.book,
        &at,
        "t1",
        TaskState::InputRequired,
        &mut out,
    )
    .unwrap();
    desk.book.apply(&out);
    let (task, _) = hop(opened(
        &mut desk,
        &send(json!({ "message": { "contextId": "ctx-1" } })),
        ALICE,
    ));
    assert_eq!(task.task_id, "t1");
    assert!(!task.addressed);
    assert_eq!(desk.draws, 0);
    let held = get(&mut desk.book, ALICE, "t1", 300).unwrap().unwrap();
    assert_eq!(held.row.state, "working");
}

#[test]
fn a_task_that_cannot_be_recorded_is_refused_503_in_the_engines_words() {
    let mut desk = desk();
    desk.refuse_publication = true;
    let before = desk.book.clone();
    let Opened::Unrecorded { reply, audit } = opened(&mut desk, &send(json!({})), ALICE) else {
        panic!("not refused");
    };
    assert_eq!(audit, crate::statement::AUDIT_TASK_UNRECORDED);
    assert_eq!(reply.status, 503);
    assert_eq!(
        desk.book, before,
        "refused publication creates no row or event"
    );
    let body: Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(
        body,
        json!({ "jsonrpc": "2.0", "id": 7,
            "error": { "code": -32603, "message": "the task could not be recorded" } })
    );
}

#[test]
fn a_held_task_id_whose_far_end_id_is_known_is_sent_on_as_the_far_ends() {
    let mut desk = desk();
    let back = |id: &str| (id == "t1" || id == "t2").then(|| format!("far-{id}"));
    let cancel =
        json!({ "jsonrpc": "2.0", "id": 7, "method": "CancelTask", "params": { "id": "t1" } });
    let (_, instead) = hop(opened_with(&mut desk, &cancel, ALICE, &back));
    let sent: Value = serde_json::from_slice(&instead.expect("translated")).unwrap();
    assert_eq!(sent["params"]["id"], "far-t1");

    let foreign =
        json!({ "jsonrpc": "2.0", "id": 7, "method": "CancelTask", "params": { "id": "t2" } });
    assert!(matches!(
        opened_with(&mut desk, &foreign, ALICE, &back),
        Opened::Refused(_)
    ));
}

fn settled(desk: &mut Desk, task: &TaskHop, how: &TaskSettled) -> usize {
    let mut out = Vec::new();
    let before = desk.book.publications.len();
    settle_on_answer(
        &mut desk.book,
        task,
        how,
        ALICE,
        400,
        &mut out,
        &Latches::default(),
    )
    .unwrap();
    desk.book.apply(&out);
    assert!(out.is_empty(), "acknowledged records are not emitted again");
    // Count task row/event records; durable quota records travel in the same publication.
    desk.book.publications[before..]
        .iter()
        .flatten()
        .filter(|write| write.kind != crate::records::KIND_TASK_QUOTA)
        .count()
}

#[test]
fn the_answer_records_the_reported_state_and_a_failed_hop_ends_the_task_failed() {
    let mut desk = desk();
    let (task, _) = hop(opened(&mut desk, &send(json!({})), ALICE));
    let submitted_again = TaskSettled::Reported {
        state: TaskState::Submitted,
        backend_id: None,
    };
    assert_eq!(settled(&mut desk, &task, &submitted_again), 0);
    let completed = TaskSettled::Reported {
        state: TaskState::Completed,
        backend_id: Some("b".into()),
    };
    assert_eq!(settled(&mut desk, &task, &completed), 2);
    let row = get(&mut desk.book, ALICE, MINTED, 400)
        .unwrap()
        .unwrap()
        .row;
    assert_eq!(row.state, "completed");

    let (other, _) = hop(opened(
        &mut desk,
        &send(json!({ "message": { "contextId": "c2" } })),
        BOB,
    ));
    let mut out = Vec::new();
    settle_on_answer(
        &mut desk.book,
        &other,
        &TaskSettled::Failed,
        BOB,
        400,
        &mut out,
        &Latches::default(),
    )
    .unwrap();
    desk.book.apply(&out);
    let row = get(&mut desk.book, BOB, &other.task_id, 400)
        .unwrap()
        .unwrap()
        .row;
    assert_eq!(row.state, "failed");
}

/// A message carrying `config` inline as v0.3 spells it.
fn with_callback(config: Value) -> Value {
    send(json!({
        "message": { "messageId": "m" },
        "configuration": { "pushNotificationConfig": config },
    }))
}

/// The refusal an opening answered: its status, code and message.
fn refusal_of(opened: Opened) -> (u32, i64, String) {
    let (Opened::Refused(reply) | Opened::Unrecorded { reply, .. }) = opened else {
        panic!("not refused: {opened:?}");
    };
    let doc: Value = serde_json::from_slice(&reply.body).unwrap();
    (
        reply.status,
        doc["error"]["code"].as_i64().unwrap(),
        doc["error"]["message"].as_str().unwrap().to_string(),
    )
}

/// A callback the floor refuses refuses the request `400` (InvalidParams) in the floor's words,
/// before anything is opened: no id is minted and nothing is written (the engine's inline guard).
#[test]
fn an_inline_callback_the_floor_refuses_refuses_the_request_before_anything_opens() {
    for (url, verdict, words) in [
        ("http://hook.example/cb", DEST_PLAINTEXT, "must be https"),
        (
            "https://10.0.0.7/cb",
            DEST_INTERNAL,
            "INTERNAL address 10.0.0.7",
        ),
        ("https://hook.example/cb", DEST_INTERNAL, "INTERNAL address"),
    ] {
        let mut desk = desk();
        desk.verdict = verdict;
        let mut out = Vec::new();
        let envelope = with_callback(json!({ "url": url }));
        let req = Request {
            envelope: &envelope,
            relayed: None,
            relayed_bytes: None,
            caller: ALICE,
            member: MEMBER,
            addressed: None,
            now: 300,
            sweep: true,
        };
        let opened = open(&mut desk, &req, &json!(7), &|_| None, &mut out).unwrap();
        let (status, code, message) = refusal_of(opened);
        assert_eq!((status, code), (400, -32602), "{url}");
        assert!(message.contains(words), "{url}: {message}");
        assert!(out.is_empty(), "{url}: nothing is written");
        assert_eq!(desk.draws, 0, "{url}: no id is minted");
    }
}

/// A credential busbar cannot present refuses the request `400` too, never delivered bare.
#[test]
fn an_inline_credential_busbar_cannot_present_refuses_the_request() {
    let mut desk = desk();
    let envelope = with_callback(json!({
        "url": "https://hook.example/cb",
        "authentication": { "credentials": "s3cret" },
    }));
    let (status, code, message) = refusal_of(opened(&mut desk, &envelope, ALICE));
    assert_eq!((status, code), (400, -32602));
    assert!(message.contains("must name a `scheme`"), "{message}");
    assert!(
        !message.contains("s3cret"),
        "the credential is never quoted back"
    );
}

/// A callback that passes is the push callback on the task the request opens, and its credential
/// rides back for the door to hold; the chain gains no event for it.
#[test]
fn an_inline_callback_that_passes_is_the_opened_tasks_callback() {
    let mut desk = desk();
    let envelope = with_callback(json!({
        "url": "https://hook.example/cb?k=v",
        "authentication": { "schemes": ["Bearer"], "credentials": "tok" },
    }));
    let Opened::Hop { task, callback, .. } = opened(&mut desk, &envelope, ALICE) else {
        panic!("refused");
    };
    assert!(
        callback.is_none(),
        "credential ownership is durable, not held by the hop"
    );
    let callback = local::held_config(&mut desk.book, ALICE, &task.task_id)
        .unwrap()
        .expect("durable callback");
    assert_eq!(callback.url, "https://hook.example/cb?k=v");
    assert_eq!(
        callback
            .authentication
            .as_ref()
            .map(|a| crate::push::tests::sealed_bytes(
                a.authorization("https://hook.example/cb?k=v")
            )),
        Some(b"Bearer tok".to_vec())
    );
    let held = get(&mut desk.book, ALICE, &task.task_id, 300)
        .unwrap()
        .unwrap();
    assert!(
        held.row.push_callback.is_empty(),
        "deletion cannot resurrect a redundant row URL"
    );
    assert_eq!(held.next_seq, 3, "submitted and delegated, nothing more");
}

/// A request addressing a task the caller holds registers the callback as THAT task's push config,
/// leaving its row and its chain where they were (no event is chained, and no row is rewritten).
#[test]
fn an_inline_callback_on_an_addressed_task_is_its_push_config_without_an_event() {
    let mut desk = desk();
    let before = get(&mut desk.book, ALICE, "t1", 300).unwrap().unwrap();
    let envelope = send(json!({
        "id": "t1",
        "configuration": { "pushNotificationConfig": { "url": "https://hook.example/t1" } },
    }));
    let (task, _) = hop(opened(&mut desk, &envelope, ALICE));
    assert_eq!(task.task_id, "t1");
    let after = get(&mut desk.book, ALICE, "t1", 300).unwrap().unwrap();
    assert_eq!(after, before, "the row and the chain's position are kept");
    let cfg = crate::local::held_config(&mut desk.book, ALICE, "t1")
        .unwrap()
        .expect("the push config");
    assert_eq!(cfg.url, "https://hook.example/t1");
}

/// A request with no inline callback carries none back, and opens a task with none.
#[test]
fn a_request_with_no_inline_callback_registers_none() {
    let mut desk = desk();
    let Opened::Hop { task, callback, .. } = opened(
        &mut desk,
        &send(json!({ "message": { "messageId": "m" } })),
        ALICE,
    ) else {
        panic!("refused");
    };
    assert_eq!(callback, None);
    let held = get(&mut desk.book, ALICE, &task.task_id, 300)
        .unwrap()
        .unwrap();
    assert_eq!(held.row.push_callback, "");
}

/// A `backends` answer that knows a far-end id for every busbar id asked about, so the only thing
/// standing between a caller and a translation is the ownership read.
fn far(id: &str) -> Option<String> {
    Some(format!("far-{id}"))
}

/// What `ALICE`'s request opens over a fresh desk (Alice holds `t1`, Bob `t2`): the task it is for
/// and the bytes sent on instead of hers, if any.
fn alice_sends(envelope: &Value) -> (TaskHop, Option<Vec<u8>>) {
    hop(opened_with(&mut desk(), envelope, ALICE, &far))
}

/// EVERY SPELLING OF THE ADDRESSING MEMBER, for the non-owner: the boundary must not depend on
/// which of the three names a caller reached for.
#[test]
fn no_spelling_of_the_task_member_crosses_the_boundary() {
    for (member, method) in [
        ("id", "tasks/pushNotificationConfig/get"),
        ("taskId", "GetTaskPushNotificationConfig"),
        ("task_id", "GetTaskPushNotificationConfig"),
    ] {
        let naming = |id: &str| {
            json!({
                "jsonrpc": "2.0", "id": 7, "method": method,
                "params": { member: id }
            })
        };
        let (task, instead) = alice_sends(&naming("t1"));
        assert!(task.addressed, "`{member}` addresses the owner's task");
        let sent: Value = serde_json::from_slice(
            &instead.unwrap_or_else(|| panic!("`{member}` must still translate for the owner")),
        )
        .unwrap();
        assert_eq!(sent["params"][member], "far-t1", "{member}");

        let (task, instead) = alice_sends(&naming("t2"));
        assert!(
            !task.addressed,
            "`{member}`: another caller's task is not addressed"
        );
        assert_eq!(
            instead, None,
            "`{member}` must not translate for a caller that does not hold the task"
        );
        let (_, never) = alice_sends(&naming("never-was"));
        assert_eq!(never, instead, "{member}");
    }
}

/// THE WRITE THROUGH THE SECOND TURN. `params.message.taskId` is how a caller continues a
/// conversation: the owner's second turn reaches its own open task, and an intruder's pointed at
/// another caller's task is refused, never sent on, exactly as one pointed at a task that never
/// was.
#[test]
fn the_second_turns_task_id_cannot_be_pointed_at_another_principals_conversation() {
    let turn = |id: &str| {
        send(json!({ "message": { "role": "ROLE_USER", "messageId": "m-9", "taskId": id } }))
    };

    let (task, mine) = alice_sends(&turn("t1"));
    assert_eq!(
        task.task_id, "t1",
        "the owner's second turn addresses its task"
    );
    let mine: Value =
        serde_json::from_slice(&mine.expect("the owner's second turn is translated")).unwrap();
    assert_eq!(mine.pointer("/params/message/taskId").unwrap(), "far-t1");

    let refused = |id: &str| match opened_with(&mut desk(), &turn(id), ALICE, &far) {
        Opened::Refused(reply) => reply,
        opened => panic!("a second turn at `{id}` must be refused: {opened:?}"),
    };
    let (at_bobs, at_nothing) = (refused("t2"), refused("never-was"));
    assert_eq!(at_bobs.status, 404, "another caller's task is not joined");
    assert_eq!(
        at_bobs, at_nothing,
        "a second turn at another caller's task is indistinguishable from one at a task that does not exist"
    );
}

/// EVERY SPELLING OF THE INLINE CALLBACK IS FOUND, so every spelling is judged by the floor: v0.3's
/// `pushNotificationConfig`, v1.0's flat `taskPushNotificationConfig` and its nested one.
#[test]
fn every_spelling_of_the_callback_is_found_so_every_spelling_is_guarded() {
    let spellings = |url: &str| {
        [
            (
                "v0.3",
                json!({"params": {"configuration": {
                    "pushNotificationConfig": {"url": url}}}}),
            ),
            (
                "v1.0, flat",
                json!({"params": {"configuration": {
                    "taskPushNotificationConfig": {"id": "c", "url": url}}}}),
            ),
            (
                "v1.0, nested",
                json!({"params": {"configuration": {"taskPushNotificationConfig": {
                    "name": "tasks/1", "pushNotificationConfig": {"url": url}}}}}),
            ),
        ]
    };
    for (label, envelope) in spellings("https://hook.example/a") {
        assert_eq!(
            inline_config(&envelope).and_then(|c| c.get("url")),
            Some(&json!("https://hook.example/a")),
            "the {label} spelling must be FOUND, because what is not found is not guarded"
        );
        let mut desk = desk();
        let Opened::Hop { task, callback, .. } = opened(&mut desk, &envelope, ALICE) else {
            panic!("the {label} spelling was refused");
        };
        assert!(callback.is_none());
        assert_eq!(
            local::held_config(&mut desk.book, ALICE, &task.task_id)
                .unwrap()
                .map(|mut c| std::mem::take(&mut c.url))
                .as_deref(),
            Some("https://hook.example/a"),
            "{label}"
        );
    }

    for (label, envelope) in spellings("http://hook.example/a") {
        let mut desk = desk();

        desk.verdict = DEST_PLAINTEXT;
        let (status, code, message) = refusal_of(opened(&mut desk, &envelope, ALICE));
        assert_eq!((status, code), (400, -32602), "{label}");
        assert!(message.contains("must be https"), "{label}: {message}");
    }

    for envelope in [
        json!({"params": {}}),
        json!({"params": {"configuration": {}}}),
        json!({"params": {"configuration": {"taskPushNotificationConfig": {"id": "c"}}}}),
        json!({"params": {"configuration": {"taskPushNotificationConfig": {"id": "c", "url": ""}}}}),
    ] {
        assert!(inline_config(&envelope).is_none(), "{envelope}");
    }
}

/// A far end that issued the SAME id busbar did needs no translation: the caller's bytes go on
/// unchanged, never re-serialized (and the pair would not occupy a slot).
#[test]
fn a_far_end_id_equal_to_busbars_needs_no_translation() {
    let mut desk = desk();
    let same = |id: &str| (id == "t1").then(|| "t1".to_string());
    let get_task =
        json!({ "jsonrpc": "2.0", "id": 7, "method": "GetTask", "params": { "id": "t1" } });
    let (_, instead) = hop(opened_with(&mut desk, &get_task, ALICE, &same));
    assert_eq!(instead, None, "the caller's bytes go on unchanged");
}

/// Open `envelope` for Alice at 300: what opened, and the record writes the opening made (applied).
fn opened_writing(desk: &mut Desk, envelope: &Value) -> (Opened, Vec<Write>) {
    let mut out = Vec::new();
    let req = Request {
        envelope,
        relayed: None,
        relayed_bytes: None,
        caller: ALICE,
        member: MEMBER,
        addressed: None,
        now: 300,
        sweep: true,
    };
    let opened = open(desk, &req, &json!(7), &|_| None, &mut out).unwrap();
    desk.book.apply(&out);
    (opened, out)
}

/// End the refused hop's `task` failed, as the door ends it on the refused piece, on the unit's own
/// ticket: [`settle_on_answer`] on `TaskSettled::Failed` over the host's records
/// (`plane_door::settle_task`).
fn ended_on_refusal(d: &mut Desk, task: &TaskHop) -> Vec<Write> {
    let mut out = Vec::new();
    settle_on_answer(
        &mut d.book,
        task,
        &TaskSettled::Failed,
        ALICE,
        300,
        &mut out,
        &Latches::default(),
    )
    .unwrap();
    out
}

/// A HOP REFUSED FOR AN UNAVAILABLE CREDENTIAL ENDS ITS TASK WITHOUT LOSING ANOTHER WRITER'S CHANGE
/// (the engine's `end_task`, origin/predev `crates/busbar-a2a/src/a2a/receive.rs:3485-3500`:
/// `TASKS.transition` under the task's own lock, `crates/busbar-kernel/src/plane/handle_engine.rs:
/// 711-736`).
#[test]
fn a_refused_hops_task_end_keeps_a_concurrent_writers_change() {
    let mut d = desk();
    let get_task =
        json!({ "jsonrpc": "2.0", "id": 7, "method": "GetTask", "params": { "id": "t1" } });
    let (addressed, _) = opened_writing(&mut d, &get_task);
    let Opened::Hop { task, .. } = addressed else {
        panic!("refused");
    };
    let next = get(&mut d.book, ALICE, "t1", 300)
        .unwrap()
        .unwrap()
        .next_seq;

    let mut theirs = Vec::new();
    let other = Stamp {
        caller: ALICE,
        request_id: "another-unit",
        now: 300,
    };
    crate::tasks::transition(&mut d.book, &other, "t1", TaskState::Working, &mut theirs)
        .unwrap()
        .expect("it moved");
    d.book.apply(&theirs);
    let their_event = d
        .book
        .value(KIND_TASK_EVENT, &event_key(ALICE, "t1", next))
        .cloned()
        .expect("their event");

    let ours = ended_on_refusal(&mut d, &task);
    d.book.apply(&ours);

    assert_eq!(
        d.book
            .value(KIND_TASK_EVENT, &event_key(ALICE, "t1", next))
            .cloned(),
        Some(their_event),
        "the other writer's event stands"
    );
    let failed = event(&d, "t1", next + 1);
    assert_eq!(failed.state, "failed", "the failure is the next event");
    let held = get(&mut d.book, ALICE, "t1", 300).unwrap().unwrap();
    assert_eq!(held.row.state, "failed");

    assert_eq!(held.next_seq, next + 2);
}

/// Put `caller`'s `task` on [`MEMBER`] and walk it through `states` at 150.
fn walk(desk: &mut Desk, caller: &str, task: &str, states: &[TaskState]) {
    let at = Stamp {
        caller,
        request_id: "r",
        now: 150,
    };
    let mut out = Vec::new();
    tasks::tests::dispatch(&mut desk.book, &at, task, MEMBER, &mut out).unwrap();
    desk.book.apply(&out);
    for state in states {
        let mut out = Vec::new();
        tasks::transition(&mut desk.book, &at, task, *state, &mut out).unwrap();
        desk.book.apply(&out);
    }
}

/// Ported from busbar-a2a a2a/tests/relay_stream_tests.rs::an_interrupt_from_the_backend_is_relayed_transparently_and_pauses_the_task.
#[test]
fn an_interrupt_from_the_backend_is_relayed_transparently_and_pauses_the_task() {
    use crate::relay::{From as Side, HopRelay, Piece, PieceAnswer};
    let mut desk = desk();
    let (task, _) = hop(opened(
        &mut desk,
        &send(json!({ "message": { "contextId": "ctx-abc" } })),
        ALICE,
    ));
    let mut r = HopRelay::new(json!(7), "1.0");
    r.for_task(task.clone());
    let piece = |from, bytes, status, last| Piece {
        from,
        bytes,
        status,
        last,
    };
    let url = "https://vendor.example/a2a";
    assert!(matches!(
        r.on_piece(piece(Side::Kernel(Some(url)), &[], None, false)),
        PieceAnswer::Attempt(_)
    ));
    let ask = br#"{"jsonrpc":"2.0","id":7,"method":"SendMessage","params":{}}"#;
    assert!(matches!(
        r.on_piece(piece(Side::Caller, ask, None, true)),
        PieceAnswer::ToFarEnd(_) | PieceAnswer::ToFarEndLent
    ));
    let far = json!({
        "jsonrpc": "2.0", "id": 7,
        "result": {
            "id": "B1", "contextId": "BC", "kind": "task",
            "status": {
                "state": "input-required",
                "message": { "role": "agent", "parts": [{ "kind": "text", "text": "WHICH REGION?" }] }
            }
        }
    })
    .to_string();
    let PieceAnswer::ToCaller(reply) =
        r.on_piece(piece(Side::FarEnd, far.as_bytes(), Some(200), true))
    else {
        panic!("no answer");
    };
    assert_eq!(reply.status, 200, "an interrupt is not a failure");
    let body: Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(body["result"]["status"]["state"], "input-required");
    assert_eq!(
        body["result"]["status"]["message"]["parts"][0]["text"], "WHICH REGION?",
        "the backend's question must reach the caller"
    );
    assert_eq!(
        body["result"]["id"], MINTED,
        "busbar's id, not the backend's"
    );
    assert_eq!(
        body["result"]["contextId"], "ctx-abc",
        "the caller's context, unchanged"
    );

    for how in r.take_settled() {
        settled(&mut desk, &task, &how);
    }
    let row = get(&mut desk.book, ALICE, MINTED, 400)
        .unwrap()
        .unwrap()
        .row;
    let state = TaskState::parse(&row.state).unwrap();
    assert_eq!(state, TaskState::InputRequired);
    assert!(
        !state.is_terminal() && state.is_interrupted(),
        "a paused task is live: the retention sweep must never treat it as collectable"
    );
}

/// Ported from busbar-a2a a2a/tests/relay_stream_tests.rs::a_context_id_belonging_to_another_principal_does_not_resume_that_task.
#[test]
fn a_context_id_belonging_to_another_principal_does_not_resume_that_task() {
    let mut desk = desk();

    walk(
        &mut desk,
        BOB,
        "t2",
        &[TaskState::Working, TaskState::InputRequired],
    );
    let (task, _) = hop(opened(
        &mut desk,
        &send(json!({ "message": { "contextId": "ctx-1" } })),
        ALICE,
    ));
    assert_eq!(
        task.task_id, MINTED,
        "Alice must NOT resume Bob's paused task by naming its contextId: a fresh one is minted"
    );
    assert_eq!(desk.draws, 1);
    let bobs = get(&mut desk.book, BOB, "t2", 300).unwrap().unwrap().row;
    assert_eq!(bobs.state, "input-required", "Bob's task was not touched");
}

/// Ported from busbar-a2a a2a/tests/relay_stream_tests.rs::a_completed_task_is_not_resumed_by_reusing_its_context_id.
#[test]
fn a_completed_task_is_not_resumed_by_reusing_its_context_id() {
    let mut desk = desk();
    walk(
        &mut desk,
        ALICE,
        "t1",
        &[TaskState::Working, TaskState::Completed],
    );
    let (task, _) = hop(opened(
        &mut desk,
        &send(json!({ "message": { "contextId": "ctx-1" } })),
        ALICE,
    ));
    assert_ne!(
        task.task_id, "t1",
        "completed work must not be resurrected by re-using its contextId"
    );
    assert_eq!(task.task_id, MINTED);
    let done = get(&mut desk.book, ALICE, "t1", 300).unwrap().unwrap().row;
    assert_eq!(done.state, "completed");
}

/// Ported from busbar-a2a a2a/tests/relay_stream_tests.rs::a_streamed_artifact_advances_the_durable_resume_cursor.
#[test]
fn a_streamed_artifact_advances_the_durable_resume_cursor() {
    let mut desk = desk();
    let (task, _) = hop(opened(&mut desk, &send(json!({})), ALICE));
    let artifact = TaskSettled::Event {
        state: None,
        artifact: true,
        backend_id: Some("B1".into()),
    };
    settled(&mut desk, &task, &artifact);
    settled(&mut desk, &task, &artifact);
    let mid = get(&mut desk.book, ALICE, MINTED, 400)
        .unwrap()
        .unwrap()
        .row;
    assert_eq!(
        mid.artifact_cursor, 2,
        "each artifact chunk advances the durable cursor"
    );
    let terminal = TaskSettled::Event {
        state: Some(TaskState::Completed),
        artifact: false,
        backend_id: Some("B1".into()),
    };
    settled(&mut desk, &task, &terminal);
    let row = get(&mut desk.book, ALICE, MINTED, 400)
        .unwrap()
        .unwrap()
        .row;
    assert_eq!(row.artifact_cursor, 2);
    assert_eq!(
        row.state, "completed",
        "the terminal event lands on the task"
    );
}

/// A HOP THAT LEFT AND HEARD NOTHING BACK ENDS THE TASK IT OPENED WITHOUT LOSING ANOTHER WRITER'S
/// CHANGE (the engine's `refuse_hop` on `RelayRefusal::Transport`, origin/predev
/// `crates/busbar-a2a/src/a2a/receive.rs:3325` and its `fail_task` arm `:3463-3471`, then
/// `end_task` `:3485-3500`: `TASKS.transition` under the task's own lock,
/// `crates/busbar-kernel/src/plane/handle_engine.rs:711-736`).
#[test]
fn a_hop_that_heard_nothing_back_ends_its_task_keeping_a_concurrent_writers_change() {
    let mut d = desk();
    let (fresh, _) = opened_writing(&mut d, &send(json!({})));
    let Opened::Hop { task, .. } = fresh else {
        panic!("refused");
    };
    let id = task.task_id.clone();
    let next = get(&mut d.book, ALICE, &id, 300).unwrap().unwrap().next_seq;

    let mut theirs = Vec::new();
    let other = Stamp {
        caller: ALICE,
        request_id: "another-unit",
        now: 300,
    };
    crate::tasks::transition(&mut d.book, &other, &id, TaskState::Working, &mut theirs)
        .unwrap()
        .expect("it moved");
    d.book.apply(&theirs);
    let their_event = d
        .book
        .value(KIND_TASK_EVENT, &event_key(ALICE, &id, next))
        .cloned()
        .expect("their event");

    let ours = ended_on_refusal(&mut d, &task);
    d.book.apply(&ours);

    assert_eq!(
        d.book
            .value(KIND_TASK_EVENT, &event_key(ALICE, &id, next))
            .cloned(),
        Some(their_event),
        "the other writer's event stands"
    );
    let failed = event(&d, &id, next + 1);
    assert_eq!(failed.state, "failed", "the failure is the next event");
    let held = get(&mut d.book, ALICE, &id, 300).unwrap().unwrap();
    assert_eq!(held.row.state, "failed");

    assert_eq!(held.next_seq, next + 2);
}

/// Settle `how` on Alice's task as BOB, who holds no such task: the store refuses the write.
fn refused_settle(how: &TaskSettled) -> (Result<Option<TaskRow>, Halt>, usize, Vec<String>) {
    let mut desk = desk();
    let (task, _) = hop(opened(&mut desk, &send(json!({})), ALICE));
    let (sent, heard) = std::sync::mpsc::channel();
    let mut out = Vec::new();
    let before = desk.book.publications.len();
    let answer = tracing::subscriber::with_default(Capture(sent), || {
        settle_on_answer(
            &mut desk.book,
            &task,
            how,
            BOB,
            400,
            &mut out,
            &Latches::default(),
        )
    });
    let lines = heard.try_iter().map(|(_, line)| line).collect();
    assert!(
        out.is_empty(),
        "guarded records never use ordinary output writes"
    );
    let committed = desk.book.publications[before..].iter().map(Vec::len).sum();
    (answer, committed, lines)
}

/// **A REFUSED CURSOR WRITE IS SURFACED, AND THE ANSWER STANDS.** Ported from origin/predev
/// `crates/busbar-a2a/src/a2a/tests/relay_stream_tests.rs:824`
/// `a_resume_cursor_the_store_refuses_is_surfaced` (`receive.rs:3180-3204`
/// `advance_resume_cursor`): the diagnostic, naming the task, in predev's words.
#[test]
fn a_resume_cursor_the_store_refuses_is_surfaced_and_the_answer_stands() {
    let artifact = TaskSettled::Event {
        state: None,
        artifact: true,
        backend_id: None,
    };
    let (answer, staged, lines) = refused_settle(&artifact);
    assert!(matches!(answer, Ok(None)), "the answer stands");
    assert_eq!(staged, 0, "a refused write stages nothing");
    let banner = crate::diagnostics::A2A_RELAYED_OUTCOME_UNRECORDED
        .banner()
        .to_string();
    assert!(
        lines.iter().any(|l| l.contains(&banner)
            && l.contains(MINTED)
            && l.contains("resume cursor could not be recorded")),
        "the refused cursor write is logged under {banner}, naming the task: {lines:?}"
    );
}

/// **A REFUSED STATE TRANSITION IS SURFACED, AND THE ANSWER STANDS**, each arm under predev's code
/// and words: the unary hop's reported state (`receive.rs:3239`), a streamed event's state with the
/// state named (`:2965`), and a task that could not be ended `failed` (`:3508`).
#[test]
fn a_transition_the_store_refuses_is_surfaced_and_the_answer_stands() {
    let reported = TaskSettled::Reported {
        state: TaskState::Completed,
        backend_id: None,
    };
    let streamed = TaskSettled::Event {
        state: Some(TaskState::Working),
        artifact: false,
        backend_id: None,
    };
    let arms: [(
        &TaskSettled,
        &busbar_contract::diagnostic::Diagnostic,
        &[&str],
    ); 3] = [
        (
            &reported,
            &crate::diagnostics::A2A_RELAYED_OUTCOME_UNRECORDED,
            &["the relayed task's outcome could not be recorded"],
        ),
        (
            &streamed,
            &crate::diagnostics::A2A_RELAYED_OUTCOME_UNRECORDED,
            &[
                "a streamed task transition could not be recorded",
                "state=working",
            ],
        ),
        (
            &TaskSettled::Failed,
            &crate::diagnostics::A2A_FAILURE_UNRECORDED,
            &["a failed task could not be recorded as failed"],
        ),
    ];
    for (how, diag, words) in arms {
        let (answer, staged, lines) = refused_settle(how);
        assert!(matches!(answer, Ok(None)), "the answer stands: {how:?}");
        assert_eq!(staged, 0, "a refused write stages nothing: {how:?}");
        let banner = diag.banner().to_string();
        assert!(
            lines.iter().any(|l| l.contains(&banner)
                && l.contains(MINTED)
                && words.iter().all(|w| l.contains(w))),
            "{how:?} is logged under {banner} naming the task and {words:?}: {lines:?}"
        );
    }
}

/// **WARNING ONCE, THEN DEBUG**, per condition, as the diagnostic catalog declares: the first
/// refusal of a kind is logged at WARN and every one after it at DEBUG; a different kind has its
/// own latch.
#[test]
fn a_refused_write_is_a_warning_the_first_time_and_debug_after() {
    use tracing::Level;
    let latches = Latches::default();
    let (sent, heard) = std::sync::mpsc::channel();
    tracing::subscriber::with_default(Capture(sent), || {
        WriteRefused::Cursor.report(&latches, "t1", "no such task");
        WriteRefused::Cursor.report(&latches, "t1", "no such task");
        WriteRefused::Cursor.report(&latches, "t2", "no such task");
        WriteRefused::Relayed.report(&latches, "t1", "no such task");
    });
    let levels: Vec<Level> = heard.try_iter().map(|(level, _)| level).collect();
    assert_eq!(
        levels,
        [Level::WARN, Level::DEBUG, Level::DEBUG, Level::WARN],
        "warning on the first refusal of a kind, debug on the rest"
    );
}

/// THE ENGINE'S ANSWER SHOULD THE STORE REFUSE THE OPENING'S WRITES (the kernel then ends the unit
/// `durability_unavailable`, and the door's `refusal` renders this in place of the kernel's words),
/// stated by the opening that staged them, echoing the request id: a fresh task's is predev's `503`
/// `-32603` "the task could not be recorded" (`busbar-a2a` `receive.rs:2032-2049`); a resumed
/// task's is `503` `-32603` "this task cannot be resumed": a storage failure is retryable.
#[test]
fn an_opening_states_the_engines_answer_should_the_store_refuse_its_writes() {
    let unrecorded = |opened: Opened| match opened {
        Opened::Hop { unrecorded, .. } => unrecorded,
        refused => panic!("refused: {refused:?}"),
    };

    let mut desk = desk();
    let fresh = unrecorded(opened(
        &mut desk,
        &send(json!({ "message": { "messageId": "m" } })),
        ALICE,
    ))
    .expect("a fresh task's opening states its answer");
    assert_eq!(fresh.status, 503);
    assert_eq!(
        fresh.envelope(),
        json!({ "jsonrpc": "2.0", "id": 7,
            "error": { "code": -32603, "message": "the task could not be recorded" } })
    );

    let mut desk = self::desk();
    let mut out = Vec::new();
    let at = Stamp {
        caller: ALICE,
        request_id: "r",
        now: 150,
    };
    tasks::tests::dispatch(&mut desk.book, &at, "t1", MEMBER, &mut out).unwrap();
    for state in [TaskState::Working, TaskState::InputRequired] {
        desk.book.apply(&out);
        out.clear();
        tasks::transition(&mut desk.book, &at, "t1", state, &mut out).unwrap();
    }
    desk.book.apply(&out);
    let resumed = unrecorded(opened(
        &mut desk,
        &send(json!({ "message": { "contextId": "ctx-1" } })),
        ALICE,
    ))
    .expect("a resumed task's opening states its answer");
    assert_eq!(resumed.status, 503);
    assert_eq!(
        resumed.envelope(),
        json!({ "jsonrpc": "2.0", "id": 7, "error": {
            "code": -32603,
            "message": "this task cannot be resumed",
        } })
    );

    let mut desk = self::desk();
    let addressed = unrecorded(opened(
        &mut desk,
        &send(json!({
            "id": "t1",
            "configuration": { "pushNotificationConfig": { "url": "https://hook.example/t1" } },
        })),
        ALICE,
    ));
    assert_eq!(
        addressed, None,
        "the engine sent an addressed task's hop whether or not its callback was recorded"
    );
}

/// A GetTask, CancelTask or second-turn SendMessage naming a task the caller does NOT hold is
/// refused locally with A2A's `TaskNotFoundError` (`-32001`, `404`), and nothing is opened: no id
/// is minted, nothing is written, and nothing is relayed.
#[test]
fn a_task_verb_naming_a_task_the_caller_does_not_hold_is_refused_task_not_found() {
    let requests = |id: &str| {
        [
            json!({ "jsonrpc": "2.0", "id": 7, "method": "GetTask", "params": { "id": id } }),
            json!({ "jsonrpc": "2.0", "id": 7, "method": "tasks/get", "params": { "id": id } }),
            json!({ "jsonrpc": "2.0", "id": 7, "method": "CancelTask", "params": { "id": id } }),
            json!({ "jsonrpc": "2.0", "id": 7, "method": "tasks/cancel", "params": { "id": id } }),
            send(json!({ "message": { "messageId": "m", "taskId": id } })),
        ]
    };
    for (foreign, missing) in requests("t2").into_iter().zip(requests("never-was")) {
        let mut bodies = Vec::new();
        for envelope in [foreign, missing] {
            let mut d = desk();
            let before = d.book.clone();
            let mut out = Vec::new();
            let req = Request {
                envelope: &envelope,
                relayed: None,
                relayed_bytes: None,
                caller: ALICE,
                member: MEMBER,
                addressed: None,
                now: 300,
                sweep: true,
            };
            let opened = open(&mut d, &req, &json!(7), &far, &mut out).unwrap();
            let Opened::Refused(reply) = opened else {
                panic!("{envelope}: a task the caller does not hold must be refused, not opened: {opened:?}");
            };
            assert_eq!(reply.status, 404, "{envelope}");
            let doc: Value = serde_json::from_slice(&reply.body).unwrap();
            assert_eq!(
                (&doc["id"], &doc["error"]["code"], &doc["error"]["message"]),
                (
                    &json!(7),
                    &json!(-32001),
                    &json!(crate::local::NO_SUCH_TASK)
                ),
                "{envelope}"
            );
            assert_eq!(
                doc["error"]["data"][0]["reason"], "TASK_NOT_FOUND",
                "{envelope}: A2A's ErrorInfo for the code"
            );
            assert!(out.is_empty(), "{envelope}: nothing is written: {out:?}");
            assert_eq!(d.draws, 0, "{envelope}: no id is minted");
            assert_eq!(d.book, before, "{envelope}: the store is untouched");
            bodies.push(reply.body.clone());
        }
        assert_eq!(
            bodies[0], bodies[1],
            "another caller's task reads exactly as a missing one"
        );
    }
}

/// A SECOND TURN (`params.message.taskId`, A2A v1.0 `Message.task_id`) naming a task the caller
/// holds ADDRESSES that task: its identity is reused, nothing is minted or opened, and a pooled
/// request is pinned to the member holding it.
#[test]
fn a_second_turn_naming_a_held_task_in_its_message_addresses_that_task() {
    let mut d = desk();
    let mut out = Vec::new();
    let at = Stamp {
        caller: ALICE,
        request_id: "r",
        now: 150,
    };
    tasks::tests::dispatch(&mut d.book, &at, "t1", "planner-b", &mut out).unwrap();
    d.book.apply(&out);
    let before = d.book.clone();
    let turn = send(json!({ "message": { "messageId": "m-2", "taskId": "t1" } }));
    let members = ["planner-a".to_string(), "planner-b".to_string()];
    assert_eq!(
        holder(&mut d, &turn, ALICE, 300, &members).unwrap(),
        Some("planner-b".to_string()),
        "the continuation is pinned to the member holding its task"
    );
    let (task, _) = hop(opened(&mut d, &turn, ALICE));
    assert_eq!(task.task_id, "t1", "the held task is the one continued");
    assert_eq!(task.context_id, "ctx-1");
    assert!(task.addressed);
    assert_eq!(d.draws, 0, "no id is minted");
    assert_eq!(d.book, before, "nothing is opened");
}

/// The writes opening `envelope` for Alice makes at 300, NOT applied: what the piece's answer
/// carries out while other units may land theirs first.
fn writes_of(desk: &mut Desk, envelope: &Value) -> Vec<Write> {
    let mut out = Vec::new();
    let req = Request {
        envelope,
        relayed: None,
        relayed_bytes: None,
        caller: ALICE,
        member: MEMBER,
        addressed: None,
        now: 300,
        sweep: true,
    };
    let opened = open(desk, &req, &json!(7), &|_| None, &mut out).unwrap();
    assert!(matches!(opened, Opened::Hop { .. }), "{opened:?}");
    out
}

/// AN INLINE CALLBACK ON AN ADDRESSED TASK IS A PUSH-CONFIG SET, last writer wins: two sets read
/// the same task and land in turn, with another unit's move of the task landing between their read
/// and their writes.
#[test]
fn two_inline_callbacks_on_an_addressed_task_leave_the_later_and_never_regress_the_task() {
    let mut d = desk();
    let set = |url: &str| {
        send(json!({
            "id": "t1",
            "configuration": { "pushNotificationConfig": { "id": "c1", "url": url } },
        }))
    };
    let next = get(&mut d.book, ALICE, "t1", 300)
        .unwrap()
        .unwrap()
        .next_seq;
    let first = writes_of(&mut d, &set("https://hook.example/a"));
    let second = writes_of(&mut d, &set("https://hook.example/b"));

    let mut theirs = Vec::new();
    let other = Stamp {
        caller: ALICE,
        request_id: "another-unit",
        now: 300,
    };
    tasks::transition(&mut d.book, &other, "t1", TaskState::Working, &mut theirs)
        .unwrap()
        .expect("it moved");
    d.book.apply(&theirs);
    d.book.apply(&first);
    d.book.apply(&second);

    let held = get(&mut d.book, ALICE, "t1", 300).unwrap().unwrap();
    assert_eq!(held.row.state, "working", "the other writer's move stands");
    assert_eq!(
        held.next_seq,
        next + 1,
        "the chain's position never goes back"
    );
    let mut after = Vec::new();
    tasks::transition(&mut d.book, &other, "t1", TaskState::Completed, &mut after)
        .expect("the task still moves")
        .expect("it moved");
    let cfg = crate::local::held_config(&mut d.book, ALICE, "t1")
        .unwrap()
        .expect("the set is held as the task's push config");
    assert_eq!(cfg.id, "c1");
    assert_eq!(cfg.url, "https://hook.example/b", "the later set wins");
}

/// A CANCEL OF A TASK BUSBAR HOLDS AS TERMINAL is answered by busbar, never relayed: A2A's
/// `TaskNotCancelableError` (`-32002`, `400`) in the plane's words, nothing written.
#[test]
fn a_cancel_of_a_task_held_as_terminal_is_refused_not_cancelable() {
    for method in ["CancelTask", "tasks/cancel"] {
        let mut d = desk();
        let mut out = Vec::new();
        let at = Stamp {
            caller: ALICE,
            request_id: "r",
            now: 150,
        };
        tasks::transition(&mut d.book, &at, "t1", TaskState::Completed, &mut out).unwrap();
        d.book.apply(&out);
        let before = d.book.clone();
        let cancel =
            json!({ "jsonrpc": "2.0", "id": 7, "method": method, "params": { "id": "t1" } });
        let (status, code, message) = refusal_of(opened(&mut d, &cancel, ALICE));
        assert_eq!((status, code), (400, -32002), "{method}");
        assert_eq!(message, TASK_NOT_CANCELABLE, "{method}");
        assert_eq!(d.book, before, "{method}: nothing is written");

        let read =
            json!({ "jsonrpc": "2.0", "id": 7, "method": "GetTask", "params": { "id": "t1" } });
        let (task, _) = hop(opened(&mut d, &read, ALICE));
        assert!(task.addressed, "a read of a terminal task is relayed");
    }
}

/// A TASK VERB WHOSE `params` NAME NO TASK AS A STRING (absent, a number, `null`, no `params` at
/// all) is refused `400`, invalid params (`-32602`), before anything is opened: no id is minted,
/// nothing is written, nothing is relayed.
#[test]
fn a_task_verb_naming_no_task_is_refused_invalid_params_and_opens_nothing() {
    for method in [
        "GetTask",
        "tasks/get",
        "CancelTask",
        "tasks/cancel",
        "SubscribeToTask",
        "tasks/resubscribe",
    ] {
        for envelope in [
            json!({ "jsonrpc": "2.0", "id": 7, "method": method, "params": {} }),
            json!({ "jsonrpc": "2.0", "id": 7, "method": method, "params": { "id": 5 } }),
            json!({ "jsonrpc": "2.0", "id": 7, "method": method, "params": { "id": null } }),
            json!({ "jsonrpc": "2.0", "id": 7, "method": method }),
        ] {
            let mut d = desk();
            let before = d.book.clone();
            let (status, code, message) = refusal_of(opened(&mut d, &envelope, ALICE));
            assert_eq!((status, code), (400, -32602), "{envelope}");
            assert_eq!(message, TASK_UNNAMED, "{envelope}");
            assert_eq!(d.draws, 0, "{envelope}: no id is minted");
            assert_eq!(d.book, before, "{envelope}: nothing is written");
        }
    }
}

/// Open `envelope` for Alice at `now`, its writes applied.
fn opened_at(d: &mut Desk, envelope: &Value, now: u64) -> Opened {
    let mut out = Vec::new();
    let req = Request {
        envelope,
        relayed: None,
        relayed_bytes: None,
        caller: ALICE,
        member: MEMBER,
        addressed: None,
        now,
        sweep: true,
    };
    let opened = open(d, &req, &json!(7), &|_| None, &mut out).unwrap();
    d.book.apply(&out);
    opened
}

/// Move Alice's `task` to `completed` at `now`.
fn complete(d: &mut Desk, task: &str, now: u64) {
    let mut out = Vec::new();
    let at = Stamp {
        caller: ALICE,
        request_id: "r",
        now,
    };
    tasks::transition(&mut d.book, &at, task, TaskState::Completed, &mut out)
        .unwrap()
        .expect("it moved");
    d.book.apply(&out);
}

/// How many task rows the store holds.
fn held_tasks(d: &mut Desk) -> usize {
    d.book.list(KIND_TASK, "").unwrap().len()
}

/// UNDER SUBMIT-ONLY TRAFFIC THE SETTLED TASKS ARE RETIRED AND THE STORE STAYS BOUNDED: each fresh
/// submit carries the retention sweep, so a task finished past its window is tombstoned with its
/// chain by the next submit, and a run of submits that each finish keeps only the window's worth.
#[test]
fn submit_only_traffic_retires_settled_tasks_and_keeps_the_store_bounded() {
    let mut d = desk();
    complete(&mut d, "t1", 100);
    let late = 101 + tasks::TERMINAL_TTL_SECS;
    hop(opened_at(
        &mut d,
        &send(json!({ "message": { "messageId": "m" } })),
        late,
    ));
    assert!(
        d.book
            .value(KIND_TASK, &tasks::task_key(ALICE, "t1"))
            .is_none(),
        "the settled task past its window is retired by the submit"
    );
    assert!(
        d.book
            .value(KIND_TASK_EVENT, &event_key(ALICE, "t1", 1))
            .is_none(),
        "its chain goes with it"
    );
    assert!(
        d.book
            .value(KIND_TASK, &tasks::task_key(BOB, "t2"))
            .is_some(),
        "an active task is never swept"
    );

    let step = 10;
    for i in 1..=200u64 {
        let now = late + i * step;
        d.random = i.to_be_bytes();
        let (task, _) = hop(opened_at(
            &mut d,
            &send(json!({ "message": { "messageId": "m" } })),
            now,
        ));
        complete(&mut d, &task.task_id, now);
    }
    let window = usize::try_from(tasks::TERMINAL_TTL_SECS / step).unwrap();
    let held = held_tasks(&mut d);
    assert!(
        held <= window + 4,
        "submit-only traffic keeps the window's worth of settled tasks, not every one: {held}"
    );
    assert!(
        d.book
            .value(KIND_TASK, &tasks::task_key(BOB, "t2"))
            .is_some(),
        "the active task outlives every sweep"
    );
}

/// A READ NEVER SWEEPS: a `GetTask` of a settled task past its window answers it as missing and
/// writes nothing, and a second turn of a held task retires nothing either; only a fresh submit
/// carries the sweep.
#[test]
fn a_read_or_an_addressed_turn_never_sweeps() {
    let mut d = desk();
    complete(&mut d, "t1", 100);
    let late = 101 + tasks::TERMINAL_TTL_SECS;
    let before = d.book.clone();
    let read = json!({ "jsonrpc": "2.0", "id": 7, "method": "GetTask", "params": { "id": "t1" } });
    let (status, _, _) = refusal_of(opened_at(&mut d, &read, late));
    assert_eq!(status, 404, "a task past its window reads as missing");
    assert_eq!(d.book, before, "the read wrote nothing");

    let mut d = desk();
    submitted(&mut d.book, ALICE, "t3", 100);
    complete(&mut d, "t1", 100);
    let turn = send(json!({ "message": { "messageId": "m", "taskId": "t3" } }));
    let (task, _) = hop(opened_at(&mut d, &turn, late));
    assert!(task.addressed);
    assert!(
        d.book
            .value(KIND_TASK, &tasks::task_key(ALICE, "t1"))
            .is_some(),
        "an addressed turn retires nothing"
    );
}

#[path = "inline_push_custody.rs"]
mod inline_push_custody;

#[path = "task_hop_open_failures.rs"]
mod task_hop_open_failures;

#[test]
fn streamed_submitted_does_not_regress_state_or_lose_its_artifact() {
    let mut desk = desk();
    let (task, _) = hop(opened(&mut desk, &send(json!({})), ALICE));
    assert_eq!(
        settled(
            &mut desk,
            &task,
            &TaskSettled::Reported {
                state: TaskState::Working,
                backend_id: None,
            }
        ),
        2,
        "the anti-regression witness begins with an actually working task"
    );
    let event = TaskSettled::Event {
        state: Some(TaskState::Submitted),
        artifact: false,
        backend_id: None,
    };
    assert_eq!(settled(&mut desk, &task, &event), 0);
    let event = TaskSettled::Event {
        state: Some(TaskState::Submitted),
        artifact: true,
        backend_id: None,
    };
    assert_eq!(settled(&mut desk, &task, &event), 2);
    let row = get(&mut desk.book, ALICE, MINTED, 400)
        .unwrap()
        .unwrap()
        .row;
    assert_eq!(row.state, "working");
    assert_eq!(row.artifact_cursor, 1);
}

/// Settle `task` for Alice on its agent's `state` at 400, applying the writes.
fn settle_desk(desk: &mut Desk, task: &TaskHop, state: TaskState) -> Result<Option<TaskRow>, Halt> {
    let mut out = Vec::new();
    let settled = settle_on_answer(
        desk,
        task,
        &TaskSettled::Reported {
            state,
            backend_id: None,
        },
        ALICE,
        400,
        &mut out,
        &Latches::default(),
    );
    desk.book.apply(&out);
    settled
}

/// The instance-wide and Alice's active-task counts.
fn counts(desk: &Desk) -> (u64, u64) {
    let read = |key: &str| {
        desk.book
            .value(crate::records::KIND_TASK_QUOTA, key)
            .map_or(0, |bytes| {
                serde_json::from_slice::<Value>(bytes).unwrap()["active"]
                    .as_u64()
                    .unwrap()
            })
    };
    (read("active/v1"), read(&format!("1/{ALICE}")))
}

/// Set the instance-wide and Alice's active-task counts.
fn set_counts(desk: &mut Desk, (total, alice): (u64, u64)) {
    let count = |n: u64| format!(r#"{{"version":1,"epoch":1,"active":{n}}}"#).into_bytes();
    desk.book.apply(&[
        Write {
            kind: crate::records::KIND_TASK_QUOTA,
            key: "active/v1".into(),
            value: count(total),
        },
        Write {
            kind: crate::records::KIND_TASK_QUOTA,
            key: format!("1/{ALICE}"),
            value: count(alice),
        },
    ]);
}

/// Alice's held task `task`, as stored.
fn held_row(desk: &Desk, task: &str) -> tasks::HeldTask {
    serde_json::from_slice(
        desk.book
            .value(KIND_TASK, &tasks::task_key(ALICE, task))
            .expect("the task"),
    )
    .unwrap()
}

/// Open a fresh submit for Alice at `now` without the retention sweep, with the ticket's drain
/// decision `latch`.
fn open_unswept(desk: &mut Desk, now: u64, latch: &mut Option<bool>) -> Opened {
    let envelope = send(json!({}));
    let mut out = Vec::new();
    let req = Request {
        envelope: &envelope,
        relayed: None,
        relayed_bytes: None,
        caller: ALICE,
        member: MEMBER,
        addressed: None,
        now,
        sweep: false,
    };
    let opened = open_latched(desk, &req, &json!(7), &|_| None, &mut out, latch).unwrap();
    desk.book.apply(&out);
    opened
}

/// RED today: the settle's lost quota release left the task active and the host faulted the
/// owed answer. The settle now records the terminal row with its release owed (no counter
/// change), the answer stands, and the next submit's sweep drains it: `-1` and the flag cleared
/// in one commit. A drain whose receipt is lost after applying is never applied twice.
#[test]
fn a_settle_that_loses_its_release_defers_it_and_the_next_sweep_drains_it() {
    for lost_receipt in [false, true] {
        let mut desk = desk();
        let start = counts(&desk);
        let (task, _) = hop(opened(&mut desk, &send(json!({})), ALICE));
        let held = counts(&desk);
        assert_eq!(held, (start.0 + 1, start.1 + 1));

        desk.quota_conflicts = true;
        let moved = settle_desk(&mut desk, &task, TaskState::Completed)
            .expect("the answer stands")
            .expect("the task moved");
        assert_eq!(moved.state, "completed");
        let stored = held_row(&desk, MINTED);
        assert_eq!(stored.row.state, "completed");
        assert!(stored.release_owed, "the release is owed");
        assert_eq!(counts(&desk), held, "no counter moved");

        desk.quota_conflicts = false;
        if lost_receipt {
            desk.release = Release::Indeterminate;
        }
        desk.random[0] = 9;
        let (next, _) = hop(opened(&mut desk, &send(json!({})), ALICE));
        desk.release = Release::Applied;
        assert!(!held_row(&desk, MINTED).release_owed, "drained");
        assert_eq!(counts(&desk), held, "the new task's +1 and the drained -1");

        assert!(settle_desk(&mut desk, &next, TaskState::Completed)
            .unwrap()
            .is_some());
        assert_eq!(counts(&desk), start, "both counts are back");

        let published = desk.book.publications.len();
        desk.random[0] = 10;
        let (_, _) = hop(opened(&mut desk, &send(json!({})), ALICE));
        assert_eq!(
            desk.book.publications.len(),
            published + 1,
            "a drained row is not released again"
        );
        assert_eq!(counts(&desk), (start.0 + 1, start.1 + 1));
    }
}

/// Fill the instance and Alice's quota to the last two slots, then open two tasks whose settles
/// defer their releases: both counts are full with two flagged rows.
fn two_deferred(desk: &mut Desk) -> [String; 2] {
    let max = crate::task_quota::MAX_ACTIVE;
    set_counts(desk, (max - 2, max - 2));
    let ids = [1u8, 2].map(|n| {
        desk.random[0] = n;
        let (task, _) = hop(opened_unswept_hop(desk));
        task
    });
    desk.quota_conflicts = true;
    for task in &ids {
        assert!(settle_desk(desk, task, TaskState::Completed)
            .unwrap()
            .is_some());
    }
    desk.quota_conflicts = false;
    assert_eq!(counts(desk), (max, max));
    ids.map(|task| {
        assert!(held_row(desk, &task.task_id).release_owed);
        task.task_id
    })
}

fn opened_unswept_hop(desk: &mut Desk) -> Opened {
    open_unswept(desk, 300, &mut None)
}

/// RED first: with flagged rows filling the quota, the next open was refused and nothing drained
/// them. A refused open now drains on the same submit (one listing, one release per flagged
/// row) and retries once; the retry is admitted. The retention gate plays no part.
#[test]
fn a_refused_open_drains_deferred_releases_and_retries_on_the_same_submit() {
    let max = crate::task_quota::MAX_ACTIVE;
    let mut desk = desk();
    desk.owed = Some(crate::tasks::OwedHint::default());
    let owed = two_deferred(&mut desk);
    let lists = desk.lists;
    desk.random[0] = 3;
    let mut latch = None;
    let opened = open_unswept(&mut desk, 300, &mut latch);
    let (task, _) = hop(opened);
    assert_eq!(latch, Some(true));
    assert_eq!(desk.lists, lists + 1, "one listing");
    for id in &owed {
        let stored = held_row(&desk, id);
        assert!(!stored.release_owed, "{id} drained");
        assert_eq!(stored.row.state, "completed");
    }
    assert!(held_row(&desk, &task.task_id).row.state != "completed");
    assert_eq!(counts(&desk), (max - 1, max - 1));
}

/// A principal genuinely full: the first refusal after a restart drains (and finds nothing); the
/// second inside the interval makes no listing.
#[test]
fn a_full_principal_lists_once_per_interval() {
    let max = crate::task_quota::MAX_ACTIVE;
    let mut desk = desk();
    desk.owed = Some(crate::tasks::OwedHint::default());
    set_counts(&mut desk, (max, max));
    let lists = desk.lists;
    for (now, listed) in [(300, 1), (310, 1)] {
        let (status, _, message) = refusal_of(open_unswept(&mut desk, now, &mut None));
        assert_eq!(
            (status, message.as_str()),
            (503, crate::task_quota::CAPACITY_REFUSAL)
        );
        assert_eq!(desk.lists, lists + listed, "at {now}");
    }
}

/// A drain commit lost to another node: the open answers the capacity `503` with its rejected
/// `a2a.task.capacity` audit row, which the host accepts after a lost commit.
#[test]
fn a_blocked_drain_answers_the_audited_capacity_refusal() {
    let mut desk = desk();
    desk.owed = Some(crate::tasks::OwedHint::default());
    let owed = two_deferred(&mut desk);
    desk.release = Release::Blocked;
    desk.random[0] = 3;
    let opened = open_unswept(&mut desk, 300, &mut None);
    let Opened::Unrecorded { audit, .. } = &opened else {
        panic!("refused: {opened:?}");
    };
    assert_eq!(*audit, crate::statement::AUDIT_TASK_CAPACITY);
    let (status, code, message) = refusal_of(opened);
    assert_eq!(
        (status, code, message.as_str()),
        (503, -32603, crate::task_quota::CAPACITY_REFUSAL)
    );
    for id in &owed {
        assert!(held_row(&desk, id).release_owed, "{id} still owed");
    }
}
