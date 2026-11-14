// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::records::KIND_TASK_QUOTA;

#[path = "task_quota_initialization_tests.rs"]
mod initialization_tests;

const GLOBAL: &str = "active/v1";

fn total(book: &Book) -> u64 {
    let value: serde_json::Value =
        serde_json::from_slice(book.value(KIND_TASK_QUOTA, GLOBAL).unwrap()).unwrap();
    value["active"].as_u64().unwrap()
}

fn principal_count(book: &Book, caller: &str) -> u64 {
    book.value(KIND_TASK_QUOTA, &format!("1/{caller}"))
        .map(|bytes| {
            serde_json::from_slice::<serde_json::Value>(bytes).unwrap()["active"]
                .as_u64()
                .unwrap()
        })
        .unwrap_or(0)
}

fn without_quota(count: u64) -> Book {
    let mut book = Book::default();
    book.apply(&[Write {
        kind: KIND_TASK_QUOTA,
        key: GLOBAL.into(),
        value: Vec::new(),
    }]);
    for index in 0..count {
        let mut held = row(&format!("existing-{index}"), 100);
        held.principal = ALICE.into();
        book.hold(
            ALICE,
            &HeldTask {
                row: held,
                next_seq: 1,
                release_owed: false,
            },
        );
    }
    book
}

fn initialized(count: u64) -> Book {
    let mut book = without_quota(count);
    book.apply(&[
        Write {
            kind: KIND_TASK_QUOTA,
            key: GLOBAL.into(),
            value: format!(r#"{{"version":1,"epoch":1,"active":{count}}}"#).into_bytes(),
        },
        Write {
            kind: KIND_TASK_QUOTA,
            key: format!("1/{ALICE}"),
            value: format!(r#"{{"version":1,"epoch":1,"active":{count}}}"#).into_bytes(),
        },
    ]);
    book
}

fn finish_open(call: &mut Call, caller: &str, id: &str) -> Result<TaskRow, Halt> {
    for _ in 0..32 {
        call.replay();
        match open_configured(call, &step(caller, 200), row(id, 200), "planner", None) {
            Err(Halt::Pending) => {
                call.commit(true);
            }
            result => return result,
        }
    }
    panic!("bounded quota bootstrap failed to finish");
}

#[test]
fn quota_two_principals_cannot_both_take_the_last_global_slot() {
    let host = Rc::new(RefCell::new(initialized(crate::task_quota::MAX_ACTIVE - 1)));
    let mut alice = Call::new(&host);
    let mut bob = Call::new(&host);
    for (call, caller, id) in [(&mut alice, ALICE, "alice-new"), (&mut bob, BOB, "bob-new")] {
        assert_eq!(
            open_configured(call, &step(caller, 200), row(id, 200), "planner", None),
            Err(Halt::Pending)
        );
    }
    assert!(alice.commit(true));
    assert!(!bob.commit(true));
    assert!(finish_open(&mut alice, ALICE, "alice-new").is_ok());
    assert!(
        matches!(finish_open(&mut bob, BOB, "bob-new"), Err(Halt::Failed(message)) if message.contains("capacity"))
    );
    let book = host.borrow();
    assert_eq!(total(&book), crate::task_quota::MAX_ACTIVE);
    assert_eq!(principal_count(&book, ALICE), crate::task_quota::MAX_ACTIVE);
    assert_eq!(principal_count(&book, BOB), 0);
    assert!(book.value(KIND_TASK, &task_key(BOB, "bob-new")).is_none());
    assert!(book
        .value(KIND_PUSH_CONFIG, &task_key(BOB, "bob-new"))
        .is_none());
    assert!(book
        .value(KIND_TASK_EVENT, &event_key(BOB, "bob-new", 1))
        .is_none());
}

#[test]
fn quota_reads_straddling_a_same_principal_admission_retry_the_snapshot() {
    let host = Rc::new(RefCell::new(initialized(1)));
    let mut call = Call::new(&host);
    call.before_get = Some((KIND_TASK_QUOTA.into(), format!("1/{ALICE}"), |book| {
        open_configured(
            book,
            &step(ALICE, 200),
            row("competing", 200),
            "planner",
            None,
        )
        .unwrap();
    }));
    assert_eq!(
        open_configured(
            &mut call,
            &step(ALICE, 200),
            row("new", 200),
            "planner",
            None
        ),
        Err(Halt::Pending)
    );
    assert_eq!(total(&host.borrow()), 2);
    assert!(call.commit(true));
    assert!(finish_open(&mut call, ALICE, "new").is_ok());
    assert_eq!(total(&host.borrow()), 3);
    assert_eq!(principal_count(&host.borrow(), ALICE), 3);
}

#[test]
fn quota_last_task_terminal_between_reads_replans_instead_of_reporting_corruption() {
    let host = Rc::new(RefCell::new(initialized(1)));
    let mut call = Call::new(&host);
    call.before_get = Some((KIND_TASK_QUOTA.into(), format!("1/{ALICE}"), |book| {
        transition(
            book,
            &step(ALICE, 200),
            "existing-0",
            TaskState::Completed,
            &mut Vec::new(),
        )
        .unwrap();
    }));
    let mut plan = |held: &TaskRow| {
        if held.state == "completed" {
            Ok(None)
        } else {
            plan_transition(TaskState::Completed, 200)(held).map(Some)
        }
    };
    assert_eq!(
        change(
            &mut call,
            &step(ALICE, 200),
            "existing-0",
            &mut plan,
            &mut Vec::new()
        ),
        Err(Halt::Pending)
    );
    let completed = host.borrow().clone();
    let guard = call.offered();
    assert_eq!(guard.writes.len(), 1);
    assert_eq!(guard.writes[0].kind, KIND_TASK);
    assert_eq!(
        Some(&guard.writes[0].value),
        completed.value(KIND_TASK, &task_key(ALICE, "existing-0"))
    );
    assert!(call.commit(true));
    call.replay();
    assert_eq!(
        change(
            &mut call,
            &step(ALICE, 200),
            "existing-0",
            &mut plan,
            &mut Vec::new()
        ),
        Ok(None)
    );
    assert_eq!(host.borrow().rows, completed.rows);
    assert_eq!(host.borrow().lives, completed.lives);
    assert_eq!(total(&host.borrow()), 0);
    assert_eq!(principal_count(&host.borrow(), ALICE), 0);
}

#[test]
fn quota_lost_genesis_receipt_replays_without_double_charge() {
    let host = Rc::new(RefCell::new(Book::default()));
    let mut call = Call::new(&host);
    assert_eq!(
        open_configured(
            &mut call,
            &step(ALICE, 200),
            row("new", 200),
            "planner",
            Some(b"config".to_vec())
        ),
        Err(Halt::Pending)
    );
    let exact = call.offered().clone();
    assert!(call.commit(false));
    assert_eq!(total(&host.borrow()), 1);
    call.replay();
    assert_eq!(
        open_configured(
            &mut call,
            &step(ALICE, 200),
            row("new", 200),
            "planner",
            Some(b"config".to_vec())
        ),
        Err(Halt::Pending)
    );
    assert_eq!(call.offered(), &exact);
    assert!(call.commit(true));
    call.replay();
    assert!(open_configured(
        &mut call,
        &step(ALICE, 200),
        row("new", 200),
        "planner",
        Some(b"config".to_vec())
    )
    .is_ok());
    assert_eq!(total(&host.borrow()), 1);
    assert_eq!(principal_count(&host.borrow(), ALICE), 1);
    assert_eq!(
        host.borrow_mut().list(KIND_TASK_EVENT, "").unwrap().len(),
        2
    );
}

#[test]
fn quota_terminal_and_genesis_race_preserves_both_counts_in_either_order() {
    for terminal_first in [true, false] {
        let host = Rc::new(RefCell::new(initialized(crate::task_quota::MAX_ACTIVE - 1)));
        let mut terminal = Call::new(&host);
        let mut genesis = Call::new(&host);
        assert_eq!(
            transition(
                &mut terminal,
                &step(ALICE, 200),
                "existing-0",
                TaskState::Completed,
                &mut Vec::new()
            ),
            Err(Halt::Pending)
        );
        assert_eq!(
            open_configured(
                &mut genesis,
                &step(BOB, 200),
                row("new", 200),
                "planner",
                None
            ),
            Err(Halt::Pending)
        );
        if terminal_first {
            assert!(terminal.commit(true));
            assert!(!genesis.commit(true));
        } else {
            assert!(genesis.commit(true));
            assert!(!terminal.commit(true));
        }
        assert!(finish_open(&mut genesis, BOB, "new").is_ok());
        for _ in 0..4 {
            terminal.replay();
            match transition(
                &mut terminal,
                &step(ALICE, 200),
                "existing-0",
                TaskState::Completed,
                &mut Vec::new(),
            ) {
                Err(Halt::Pending) => {
                    terminal.commit(true);
                }
                result => {
                    assert!(result.is_ok());
                    break;
                }
            }
        }
        assert_eq!(total(&host.borrow()), crate::task_quota::MAX_ACTIVE - 1);
        assert_eq!(
            principal_count(&host.borrow(), ALICE),
            crate::task_quota::MAX_ACTIVE - 2
        );
        assert_eq!(principal_count(&host.borrow(), BOB), 1);
        assert_eq!(
            get(&mut *host.borrow_mut(), ALICE, "existing-0", 200)
                .unwrap()
                .unwrap()
                .row
                .state,
            "completed"
        );
    }
}

#[test]
fn quota_bootstrap_restarts_and_stale_initializer_cannot_overwrite_ready_counts() {
    let host = Rc::new(RefCell::new(without_quota(0)));
    let mut abandoned = Call::new(&host);
    assert_eq!(
        open_configured(
            &mut abandoned,
            &step(BOB, 200),
            row("new", 200),
            "planner",
            None
        ),
        Err(Halt::Pending)
    );
    assert!(abandoned.commit(true)); // durable initializing barrier
    abandoned.replay();
    assert_eq!(
        open_configured(
            &mut abandoned,
            &step(BOB, 200),
            row("new", 200),
            "planner",
            None
        ),
        Err(Halt::Pending)
    );
    // Lose the callback before activation; another caller resumes the durable empty gate.
    let stale = abandoned.offered().clone();
    drop(abandoned);
    let mut restarted = Call::new(&host);
    assert!(finish_open(&mut restarted, BOB, "new").is_ok());
    assert_eq!(total(&host.borrow()), 1);
    assert_eq!(principal_count(&host.borrow(), ALICE), 0);
    assert_eq!(principal_count(&host.borrow(), BOB), 1);
    let before = host.borrow().clone();
    assert!(!host
        .borrow_mut()
        .publish(&stale.predicates, &stale.chains, &stale.writes)
        .unwrap());
    assert_eq!(*host.borrow(), before);
}

struct Unattested(Book);

impl Records for Unattested {
    fn get(&mut self, kind: &str, key: &str) -> Result<Option<Vec<u8>>, Halt> {
        self.0.get(kind, key)
    }
    fn list(&mut self, kind: &str, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, Halt> {
        self.0.list(kind, prefix)
    }
    fn observe_chain_life(&mut self, kind: &str, scope: &str) -> Result<Option<Vec<u8>>, Halt> {
        self.0.observe_chain_life(kind, scope)
    }
    fn publish(
        &mut self,
        predicates: &[Predicate],
        chains: &[ChainLife],
        writes: &[Write],
    ) -> Result<bool, Halt> {
        self.0.publish(predicates, chains, writes)
    }
}

#[test]
fn quota_bootstrap_without_host_quiescence_proof_fails_closed() {
    for initializing in [false, true] {
        let mut book = without_quota(0);
        if initializing {
            book.apply(&[Write {
                kind: KIND_TASK_QUOTA,
                key: GLOBAL.into(),
                value: br#"{"version":1,"epoch":1,"active":null}"#.to_vec(),
            }]);
        }
        let before = book.clone();
        let mut records = Unattested(book);
        assert!(matches!(
            open_configured(
                &mut records,
                &step(BOB, 200),
                row("new", 200),
                "planner",
                None
            ),
            Err(Halt::Failed(_))
        ));
        assert_eq!(records.0, before);
    }
}

#[test]
fn quota_initializing_gate_also_blocks_task_owned_config_without_host_proof() {
    let mut book = without_quota(1);
    book.apply(&[Write {
        kind: KIND_TASK_QUOTA,
        key: GLOBAL.into(),
        value: br#"{"version":1,"epoch":1,"active":null}"#.to_vec(),
    }]);
    let before = book.clone();
    let mut records = Unattested(book);
    assert!(write_config(
        &mut records,
        &step(ALICE, 200),
        "existing-0",
        None,
        b"private config".to_vec(),
    )
    .is_err());
    assert_eq!(records.0, before);
}

struct IncompleteListing(Book);

impl Records for IncompleteListing {
    fn quota_bootstrap_allowed(&mut self) -> Result<bool, Halt> {
        Ok(true)
    }
    fn get(&mut self, kind: &str, key: &str) -> Result<Option<Vec<u8>>, Halt> {
        self.0.get(kind, key)
    }
    fn list(&mut self, kind: &str, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, Halt> {
        if kind == KIND_TASK {
            return Err(Halt::Failed(
                "record listing exceeds the bounded scan capacity".into(),
            ));
        }
        self.0.list(kind, prefix)
    }
    fn observe_chain_life(&mut self, kind: &str, scope: &str) -> Result<Option<Vec<u8>>, Halt> {
        self.0.observe_chain_life(kind, scope)
    }
    fn publish(
        &mut self,
        predicates: &[Predicate],
        chains: &[ChainLife],
        writes: &[Write],
    ) -> Result<bool, Halt> {
        self.0.publish(predicates, chains, writes)
    }
}

#[test]
fn quota_failed_bounded_listing_never_activates_partial_accounting() {
    let mut records = IncompleteListing(without_quota(1));
    assert!(open_configured(
        &mut records,
        &step(BOB, 200),
        row("new", 200),
        "planner",
        None
    )
    .is_err());
    assert!(records.0.value(KIND_TASK_QUOTA, GLOBAL).is_none());
    assert!(records.0.value(KIND_TASK, &task_key(BOB, "new")).is_none());
    assert!(records
        .0
        .value(KIND_TASK_QUOTA, &format!("1/{ALICE}"))
        .is_none());
}

#[test]
fn quota_initialized_store_needs_no_bootstrap_capability_after_restart() {
    let mut records = without_quota(0);
    assert!(open_configured(
        &mut records,
        &step(ALICE, 200),
        row("new", 200),
        "planner",
        None
    )
    .is_ok());
    assert_eq!(total(&records), 1);
    let mut restarted = Unattested(records);
    assert_eq!(restore(&mut restarted).unwrap().active, 1);
    assert!(transition(
        &mut restarted,
        &step(ALICE, 201),
        "new",
        TaskState::Completed,
        &mut Vec::new()
    )
    .is_ok());
    assert_eq!(total(&restarted.0), 0);
    assert_eq!(principal_count(&restarted.0, ALICE), 0);
    assert!(restarted
        .0
        .value(KIND_TASK_QUOTA, &format!("1/{ALICE}"))
        .is_none());
}

#[test]
fn quota_corrupt_metadata_or_task_identity_never_resets_capacity() {
    for (kind, key, bytes) in [
        (
            KIND_TASK_QUOTA,
            GLOBAL.to_string(),
            br#"{"version":2,"epoch":1,"active":0}"#.to_vec(),
        ),
        (
            KIND_TASK_QUOTA,
            format!("1/{ALICE}"),
            br#"{"version":1,"epoch":1,"active":99}"#.to_vec(),
        ),
    ] {
        let mut book = Book::default();
        book.apply(&[Write {
            kind,
            key,
            value: bytes,
        }]);
        let before = book.clone();
        assert!(open_configured(
            &mut book,
            &step(ALICE, 200),
            row("new", 200),
            "planner",
            None
        )
        .is_err());
        assert_eq!(book, before);
    }
    let mut book = without_quota(1);
    let mut mismatch = row("mismatch", 100);
    mismatch.principal = BOB.into();
    book.hold(
        ALICE,
        &HeldTask {
            row: mismatch,
            next_seq: 1,
            release_owed: false,
        },
    );
    assert!(open_configured(&mut book, &step(BOB, 200), row("new", 200), "planner", None).is_err());
    assert!(book.value(KIND_TASK, &task_key(BOB, "new")).is_none());
    assert!(book.value(KIND_TASK_QUOTA, GLOBAL).is_none());
}

/// Distinct task identities share the quota CAS. Every conflict below is definitive;
/// no command is lost, repeated or refused by the healthy conditional store.
#[test]
fn quota_eight_concurrent_opens_finish_without_false_store_failure() {
    let host = Rc::new(RefCell::new(initialized(0)));
    let mut calls: Vec<_> = (0..8).map(|_| Call::new(&host)).collect();
    let mut finished: Vec<Option<Result<TaskRow, Halt>>> = (0..8).map(|_| None).collect();
    for _ in 0..16 {
        for (index, call) in calls.iter_mut().enumerate() {
            if finished[index].is_some() {
                continue;
            }
            call.replay();
            let result = open_configured(
                call,
                &step(ALICE, 200),
                row(&format!("concurrent-{index}"), 200),
                "planner",
                None,
            );
            if result != Err(Halt::Pending) {
                finished[index] = Some(result);
            }
        }
        for call in &mut calls {
            if call.pending.is_some() {
                call.commit(true);
            }
        }
        if finished.iter().all(Option::is_some) {
            break;
        }
    }
    let successful = finished
        .iter()
        .filter(|answer| matches!(answer, Some(Ok(_))))
        .count();
    assert_eq!(
        successful, 8,
        "healthy quota contention must not become a store failure: {finished:?}"
    );
    let book = host.borrow();
    assert_eq!(total(&book), 8);
    assert_eq!(principal_count(&book, ALICE), 8);
    assert_eq!(
        calls
            .iter()
            .flat_map(|call| call.committed.values())
            .filter(|applied| **applied)
            .count(),
        8
    );
    for index in 0..8 {
        let id = format!("concurrent-{index}");
        assert!(book.value(KIND_TASK, &task_key(ALICE, &id)).is_some());
        assert!(book
            .value(KIND_TASK_EVENT, &event_key(ALICE, &id, 1))
            .is_some());
        assert!(book
            .value(KIND_TASK_EVENT, &event_key(ALICE, &id, 2))
            .is_some());
        assert!(book
            .value(KIND_TASK_EVENT, &event_key(ALICE, &id, 3))
            .is_none());
    }
}

#[test]
fn quota_retry_never_resubmits_a_stale_task_plan() {
    let host = Rc::new(RefCell::new(initialized(0)));
    let mut first = Call::new(&host);
    let mut second = Call::new(&host);
    for call in [&mut first, &mut second] {
        assert_eq!(
            open_configured(call, &step(ALICE, 200), row("same", 200), "planner", None),
            Err(Halt::Pending)
        );
    }
    assert!(first.commit(true));
    assert!(!second.commit(true));
    assert!(finish_open(&mut first, ALICE, "same").is_ok());
    assert!(matches!(
        finish_open(&mut second, ALICE, "same"),
        Err(Halt::Failed(_))
    ));
    assert_eq!(second.committed.len(), 1);
    assert_eq!(total(&host.borrow()), 1);
    assert_eq!(principal_count(&host.borrow(), ALICE), 1);
    assert_eq!(
        host.borrow_mut().list(KIND_TASK_EVENT, "").unwrap().len(),
        2
    );
}

#[test]
fn quota_retry_active_to_active_changes_do_not_rewrite_counts() {
    let mut book = initialized(1);
    transition(
        &mut book,
        &step(ALICE, 200),
        "existing-0",
        TaskState::Working,
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(total(&book), 1);
    assert_eq!(principal_count(&book, ALICE), 1);
    let writes = book.publications.last().unwrap();
    assert!(writes.iter().any(|write| write.kind == KIND_TASK));
    assert!(writes.iter().any(|write| write.kind == KIND_TASK_EVENT));
    assert!(!writes.iter().any(|write| write.kind == KIND_TASK_QUOTA));
}

#[test]
fn quota_retry_deadline_or_cancel_stops_without_partial_task_or_charge() {
    for cancel in [false, true] {
        let host = Rc::new(RefCell::new(initialized(0)));
        let mut call = Call::new(&host);
        call.quota_now_ns = Some(0);
        assert_eq!(
            open_configured(
                &mut call,
                &step(ALICE, 200),
                row("waiting", 200),
                "planner",
                None
            ),
            Err(Halt::Pending)
        );
        open_configured(
            &mut *host.borrow_mut(),
            &step(BOB, 200),
            row("competitor-1", 200),
            "planner",
            None,
        )
        .unwrap();
        assert!(!call.commit(true));
        call.replay();
        assert_eq!(
            open_configured(
                &mut call,
                &step(ALICE, 200),
                row("waiting", 200),
                "planner",
                None
            ),
            Err(Halt::Pending)
        );
        open_configured(
            &mut *host.borrow_mut(),
            &step(BOB, 200),
            row("competitor-2", 200),
            "planner",
            None,
        )
        .unwrap();
        assert!(!call.commit(true));
        if cancel {
            call.quota_retry.cancelled();
        }
        call.quota_now_ns = Some(1_000_000_000);
        call.replay();
        assert!(matches!(
            open_configured(
                &mut call,
                &step(ALICE, 200),
                row("waiting", 200),
                "planner",
                None
            ),
            Err(Halt::Failed(_))
        ));
        assert!(call.pending.is_none());
        assert_eq!(call.committed.len(), 2);
        assert!(call.committed.values().all(|applied| !applied));
        let book = host.borrow();
        assert_eq!(total(&book), 2);
        assert_eq!(principal_count(&book, ALICE), 0);
        assert_eq!(principal_count(&book, BOB), 2);
        assert!(book.value(KIND_TASK, &task_key(ALICE, "waiting")).is_none());
        assert!(book
            .value(KIND_TASK_EVENT, &event_key(ALICE, "waiting", 1))
            .is_none());
    }
}

fn open_laned(call: &mut Call, id: &str) -> Result<TaskRow, Halt> {
    open_configured(call, &step(ALICE, 200), row(id, 200), "planner", None)
}

/// The task row keys of the host's acknowledged publications, in order.
fn published_tasks(book: &Book) -> Vec<String> {
    book.publications
        .iter()
        .filter_map(|writes| {
            writes
                .iter()
                .find(|write| write.kind == KIND_TASK)
                .map(|write| write.key.clone())
        })
        .collect()
}

/// RED today (no lane): ticket 2 publishes against the same gate bytes as ticket 1 and conflicts.
/// With the lane, ticket 2 pends at its lane point with no host call after it, then publishes
/// against ticket 1's written gate bytes; a ticket 3 arriving between the hand-off and ticket 2's
/// replay queues behind it (no barging), and an active-to-active change takes no lane at all.
#[test]
fn quota_lane_serialises_counter_changes_fifo_on_fresh_reads() {
    let host = Rc::new(RefCell::new(initialized(1)));
    let lanes = Lanes::new();
    let mut first = Call::laned(&host, &lanes, 1);
    let mut second = Call::laned(&host, &lanes, 2);
    let mut third = Call::laned(&host, &lanes, 3);
    assert_eq!(open_laned(&mut first, "one"), Err(Halt::Pending));
    assert!(first.pending.is_some(), "the head publishes");
    assert_eq!(open_laned(&mut second, "two"), Err(Halt::Pending));
    assert!(
        second.pending.is_none(),
        "a waiter publishes nothing while the head holds the lane"
    );
    assert!(
        matches!(second.answers.last(), Some(Answer::Lane)),
        "no host call after the lane point"
    );

    let mut active = Call::laned(&host, &lanes, 9);
    assert_eq!(
        transition(
            &mut active,
            &step(ALICE, 200),
            "existing-0",
            TaskState::Working,
            &mut Vec::new()
        ),
        Err(Halt::Pending)
    );
    assert!(!active.answers.iter().any(|a| matches!(a, Answer::Lane)));
    assert!(active
        .offered()
        .predicates
        .iter()
        .all(|predicate| predicate.kind != KIND_TASK_QUOTA));
    assert!(active.commit(true));

    assert!(first.commit(true));
    let written = host.borrow().value(KIND_TASK_QUOTA, GLOBAL).cloned();
    first.replay();
    assert!(open_laned(&mut first, "one").is_ok());
    assert_eq!(lanes.clock.woken(), vec![ticket(2)]);

    assert_eq!(open_laned(&mut third, "three"), Err(Halt::Pending));
    assert!(third.pending.is_none(), "a newcomer never barges");

    second.replay();
    assert_eq!(open_laned(&mut second, "two"), Err(Halt::Pending));
    let gate = second
        .offered()
        .predicates
        .iter()
        .find(|predicate| predicate.kind == KIND_TASK_QUOTA && predicate.key == GLOBAL)
        .map(|predicate| predicate.expected.clone());
    assert_eq!(
        gate,
        Some(written),
        "the woken ticket reads fresh gate bytes"
    );
    assert!(second.commit(true));
    second.replay();
    assert!(open_laned(&mut second, "two").is_ok());
    assert_eq!(lanes.clock.woken(), vec![ticket(2), ticket(3)]);

    third.replay();
    assert_eq!(open_laned(&mut third, "three"), Err(Halt::Pending));
    assert!(third.commit(true));
    third.replay();
    assert!(open_laned(&mut third, "three").is_ok());

    for call in [&first, &second, &third] {
        assert!(
            call.committed.values().all(|applied| *applied),
            "zero conflicts"
        );
    }
    let book = host.borrow();
    let order: Vec<String> = published_tasks(&book)
        .into_iter()
        .filter(|key| !key.ends_with("existing-0"))
        .collect();
    assert_eq!(order, ["one", "two", "three"].map(|id| task_key(ALICE, id)));
    assert_eq!(total(&book), 4);
    assert_eq!(principal_count(&book, ALICE), 4);
}

/// How the lane's head leaves without a confirmed store write.
#[derive(Clone, Copy, Debug)]
enum HeadExit {
    Capacity,
    NotReady,
    CorruptCount,
    MixedReads,
    Panic,
}

/// RED first (no lane): the waiter never waits. With the lane, every exit of the head that is
/// not PENDING releases it: the next ticket is woken and publishes.
#[test]
fn quota_lane_hands_off_on_every_head_exit() {
    for exit in [
        HeadExit::Capacity,
        HeadExit::NotReady,
        HeadExit::CorruptCount,
        HeadExit::MixedReads,
        HeadExit::Panic,
    ] {
        let host = Rc::new(RefCell::new(initialized(1)));
        let lanes = Lanes::new();
        let mut head = Call::laned(&host, &lanes, 1);
        let mut leaving = Call::laned(&host, &lanes, 2);
        let mut next = Call::laned(&host, &lanes, 3);
        let complete = |call: &mut Call| {
            transition(
                call,
                &step(ALICE, 200),
                "existing-0",
                TaskState::Completed,
                &mut Vec::new(),
            )
        };
        assert_eq!(open_laned(&mut head, "head"), Err(Halt::Pending));
        assert_eq!(open_laned(&mut leaving, "leaving"), Err(Halt::Pending));
        assert!(leaving.pending.is_none(), "{exit:?}: queued");
        assert_eq!(complete(&mut next), Err(Halt::Pending));
        assert!(next.pending.is_none(), "{exit:?}: queued");
        assert!(head.commit(true));
        head.replay();
        assert!(open_laned(&mut head, "head").is_ok());
        assert_eq!(lanes.clock.woken(), vec![ticket(2)], "{exit:?}");

        let saved = host.borrow().clone();
        let principal = format!("1/{ALICE}");
        {
            let mut book = host.borrow_mut();
            let put = |book: &mut Book, key: &str, value: &[u8]| {
                book.apply(&[Write {
                    kind: KIND_TASK_QUOTA,
                    key: key.into(),
                    value: value.to_vec(),
                }]);
            };
            let max = crate::task_quota::MAX_ACTIVE;
            match exit {
                HeadExit::Capacity => {
                    let full = format!(r#"{{"version":1,"epoch":1,"active":{max}}}"#);
                    put(&mut book, GLOBAL, full.as_bytes());
                    put(&mut book, &principal, full.as_bytes());
                }
                HeadExit::NotReady => {
                    put(&mut book, GLOBAL, br#"{"version":9,"epoch":1,"active":2}"#);
                }
                HeadExit::CorruptCount => put(&mut book, &principal, b"not a count"),
                HeadExit::MixedReads => {
                    put(
                        &mut book,
                        &principal,
                        br#"{"version":1,"epoch":1,"active":99}"#,
                    );
                }
                HeadExit::Panic => {}
            }
        }
        if matches!(exit, HeadExit::Panic) {
            leaving.before_get = Some((KIND_TASK_QUOTA.into(), principal.clone(), |_| {
                panic!("the head panics inside the lane")
            }));
        }
        leaving.replay();
        let left = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            open_laned(&mut leaving, "leaving")
        }));
        match exit {
            HeadExit::Panic => assert!(left.is_err()),
            HeadExit::MixedReads => {}
            _ => assert!(
                matches!(left, Ok(Err(Halt::Failed(_)))),
                "{exit:?}: {left:?}"
            ),
        }
        assert!(leaving.pending.is_none(), "{exit:?}: no store write");
        *host.borrow_mut() = saved;

        assert_eq!(
            lanes.clock.woken(),
            vec![ticket(2), ticket(3)],
            "{exit:?}: the next ticket is woken"
        );
        next.replay();
        assert_eq!(complete(&mut next), Err(Halt::Pending));
        assert!(
            next.pending.is_some(),
            "{exit:?}: the next ticket publishes"
        );
        assert!(next.commit(true), "{exit:?}");
    }
}

/// A head that pends forever is evicted at `LANE_HEAD_NS`, and the waiter publishes.
#[test]
fn quota_lane_evicts_a_head_that_pends_forever() {
    let host = Rc::new(RefCell::new(initialized(0)));
    let lanes = Lanes::new();
    let mut head = Call::laned(&host, &lanes, 1);
    let mut next = Call::laned(&host, &lanes, 2);
    assert_eq!(open_laned(&mut head, "stuck"), Err(Halt::Pending));
    assert_eq!(open_laned(&mut next, "next"), Err(Halt::Pending));
    assert!(next.pending.is_none());
    lanes.lane.tick(crate::task_quota::LANE_HEAD_NS - 1);
    assert!(lanes.clock.woken().is_empty());
    lanes.clock.set(crate::task_quota::LANE_HEAD_NS);
    lanes.lane.tick(crate::task_quota::LANE_HEAD_NS);
    assert_eq!(lanes.clock.woken(), vec![ticket(2)]);
    next.replay();
    assert_eq!(open_laned(&mut next, "next"), Err(Halt::Pending));
    assert!(next.pending.is_some());
    assert!(next.commit(true));
}

/// RED on a RAM-only lane: the evicted head re-entered past its wait and was refused
/// `LANE_TIMEOUT`. Admission is latched in the journal: it replays its steps, consumes its
/// receipt and answers normally, and its release never moves the new head.
#[test]
fn quota_lane_admission_is_latched_across_eviction() {
    let host = Rc::new(RefCell::new(initialized(0)));
    let lanes = Lanes::new();
    let mut first = Call::laned(&host, &lanes, 1);
    let mut second = Call::laned(&host, &lanes, 2);
    assert_eq!(open_laned(&mut first, "one"), Err(Halt::Pending));
    assert!(first.pending.is_some());
    assert_eq!(open_laned(&mut second, "two"), Err(Halt::Pending));
    assert!(second.pending.is_none());

    let evicted = crate::task_quota::LANE_HEAD_NS + 1;
    lanes.clock.set(evicted);
    lanes.lane.tick(evicted);
    assert_eq!(lanes.lane.head(), Some(ticket(2)));
    assert_eq!(lanes.clock.woken(), vec![ticket(2)]);

    assert!(first.commit(true));
    lanes
        .clock
        .set(evicted + crate::task_quota::LANE_WAIT_NS + 1);
    first.replay();
    assert!(open_laned(&mut first, "one").is_ok());
    assert_eq!(
        lanes.lane.head(),
        Some(ticket(2)),
        "the release moves no head"
    );
    assert_eq!(total(&host.borrow()), 1);
    assert_eq!(principal_count(&host.borrow(), ALICE), 1);

    second.replay();
    assert_eq!(open_laned(&mut second, "two"), Err(Halt::Pending));
    assert!(second.commit(true));
    second.replay();
    assert!(open_laned(&mut second, "two").is_ok());
    assert_eq!(total(&host.borrow()), 2);
}

/// RED on r5 (the hint read from plane memory on every re-run): after the drain's listing and
/// first release, another ticket consumed the hint and the re-run took the plain capacity `503`.
/// The ticket's drain decision is latched: every re-run replays its listing and release
/// receipts, runs the retried open, and is admitted.
#[test]
fn quota_refused_open_drain_decision_is_latched_per_ticket() {
    let max = crate::task_quota::MAX_ACTIVE;
    let mut book = initialized(0);
    for id in ["owed-1", "owed-2"] {
        open_configured(&mut book, &step(ALICE, 100), row(id, 100), "planner", None).unwrap();
        transition(
            &mut book,
            &step(ALICE, 100),
            id,
            TaskState::Completed,
            &mut Vec::new(),
        )
        .unwrap();
        let key = task_key(ALICE, id);
        let mut held: HeldTask =
            serde_json::from_slice(book.value(KIND_TASK, &key).unwrap()).unwrap();
        held.release_owed = true;
        book.apply(&[Write {
            kind: KIND_TASK,
            key,
            value: serde_json::to_vec(&held).unwrap(),
        }]);
    }
    let full = format!(r#"{{"version":1,"epoch":1,"active":{max}}}"#).into_bytes();
    book.apply(&[
        Write {
            kind: KIND_TASK_QUOTA,
            key: GLOBAL.into(),
            value: full.clone(),
        },
        Write {
            kind: KIND_TASK_QUOTA,
            key: format!("1/{ALICE}"),
            value: full,
        },
    ]);
    let host = Rc::new(RefCell::new(book));
    let owed = std::sync::Arc::new(OwedHint::default());
    let mut third = Call::new(&host);
    third.owed = Some(owed.clone());
    let envelope =
        serde_json::json!({ "jsonrpc": "2.0", "id": 7, "method": "SendMessage", "params": {} });
    let req = crate::task_hop::Request {
        envelope: &envelope,
        relayed: None,
        relayed_bytes: None,
        caller: ALICE,
        member: "planner",
        addressed: None,
        now: 300,
        sweep: false,
    };
    let mut latch = None;
    let run = |call: &mut Call, latch: &mut Option<bool>| {
        crate::task_hop::open_latched(
            call,
            &req,
            &serde_json::json!(7),
            &|_| None,
            &mut Vec::new(),
            latch,
        )
    };
    assert_eq!(run(&mut third, &mut latch), Err(Halt::Pending));
    assert_eq!(latch, Some(true), "the first refusal reads the hint");
    assert!(third.commit(true), "the first release applies");

    owed.deferred();
    assert!(
        owed.due(301),
        "another ticket's refused open consumes the hint"
    );

    third.replay();
    assert_eq!(run(&mut third, &mut latch), Err(Halt::Pending));
    assert!(third.commit(true), "the second release applies");
    third.replay();
    assert_eq!(run(&mut third, &mut latch), Err(Halt::Pending));
    assert!(third.commit(true), "the retried open applies");
    third.replay();
    let opened = run(&mut third, &mut latch).unwrap();
    assert!(
        matches!(opened, crate::task_hop::Opened::Hop { .. }),
        "admitted, not the plain 503: {opened:?}"
    );
    let book = host.borrow();
    assert_eq!(total(&book), max - 1);
    assert_eq!(principal_count(&book, ALICE), max - 1);
    for id in ["owed-1", "owed-2"] {
        let held: HeldTask =
            serde_json::from_slice(book.value(KIND_TASK, &task_key(ALICE, id)).unwrap()).unwrap();
        assert!(!held.release_owed);
    }
}
