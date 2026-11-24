// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_abi::plane::{tag, LookupHit};
use busbar_plugin_abi::records::{Reply, Writer};

use super::{record_task, state_reread, Call};
use crate::{proto::Op, task};

fn stream() -> Call {
    Call {
        op: Op::Stream,
        task: Some("ours".to_owned()),
        agent: Some("agent".to_owned()),
        ids: Some(task::Ids::held("ours".to_owned(), "far".to_owned())),
        held_state: Some("submitted"),
        ..Call::default()
    }
}

fn observe(call: &mut Call, state: &'static str, context: Option<&str>) {
    record_task(
        10,
        call,
        &mut Reply::new(),
        task::Seen {
            id: Some("far".to_owned()),
            state: Some(state),
            context: context.map(str::to_owned),
        },
        None,
    )
    .expect("record observation");
}

// Pointer identity works for the old String and the shared representation: this regression
// compiles before the fix and fails without a large allocation, allocator hook or benchmark.
#[test]
fn pending_context_storage_is_shared_for_omitted_and_explicit_repeats() {
    for explicit in [false, true] {
        let mut call = stream();
        observe(&mut call, "working", Some("shared context"));
        for state in ["input-required", "working", "input-required", "working"] {
            observe(&mut call, state, explicit.then_some("shared context"));
        }
        assert_eq!(call.state_writes.pending.len(), 5);
        let held = call.held_context.as_deref().expect("held context");
        for observation in &call.state_writes.pending {
            let context = observation.context.as_deref().expect("observed context");
            assert_eq!(context, "shared context");
            assert_eq!(context.as_ptr(), held.as_ptr(), "one retained allocation");
        }
    }
}

#[test]
fn pending_contexts_preserve_changes_and_id_mapping_across_rebase() {
    let mut call = stream();
    observe(&mut call, "working", Some("first"));
    observe(&mut call, "input-required", Some("second"));
    observe(&mut call, "working", None);
    observe(&mut call, "auth-required", Some("far"));
    let contexts = || [Some("first"), Some("second"), Some("second"), Some("ours")];
    assert_eq!(
        call.state_writes
            .pending
            .iter()
            .map(|o| o.context.as_deref())
            .collect::<Vec<_>>(),
        contexts()
    );
    let (key_len, record) = task::record_stamped(
        "ours",
        "agent",
        Some("submitted"),
        "far",
        Some((9, "concurrent")),
    );
    let mut lookup = Reply::new();
    lookup
        .put_pod_tail(
            tag::LOOKUP_HIT,
            &LookupHit {
                lookup: 0,
                key_len: key_len as u32,
            },
            &record,
        )
        .expect("lookup hit");
    state_reread(&mut call, lookup.as_bytes(), &mut Reply::new()).expect("rebase");
    assert_eq!(
        call.state_writes
            .pending
            .iter()
            .map(|o| o.context.as_deref())
            .collect::<Vec<_>>(),
        contexts()
    );
    let proposed = task::held(
        call.state_writes
            .proposed
            .as_deref()
            .expect("proposed record"),
    )
    .expect("read proposed record");
    assert_eq!(proposed.context.as_deref(), Some("ours"));
    assert_eq!(proposed.state, Some("auth-required"));
}

#[test]
fn old_record_without_context_keeps_none_until_an_event_names_one() {
    let old = task::held(b"agent\nsubmitted\nfar").expect("old record");
    assert!(old.context.is_none());
    let mut call = stream();
    observe(&mut call, "working", None);
    assert!(call.held_context.is_none());
    assert!(call.state_writes.pending[0].context.is_none());
    observe(&mut call, "input-required", Some("later"));
    observe(&mut call, "working", None);
    assert_eq!(call.held_context.as_deref(), Some("later"));
    assert_eq!(
        call.state_writes.pending[1].context.as_deref(),
        Some("later")
    );
    assert_eq!(
        call.state_writes.pending[2].context.as_deref(),
        Some("later")
    );
}
