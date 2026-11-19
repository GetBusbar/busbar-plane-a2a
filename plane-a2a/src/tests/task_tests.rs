// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! WBS P r12 (d): a task's record lives until the plane sees it end, then for the terminal TTL; each state the
//! plane sees the task in is one entry of its event chain. Pure functions, no host.

use crate::task::{
    chain_key, event_entry, event_kind, heard, is_terminal, record_key, state_word, ttl_for, Seen,
    TERMINAL_TTL_S,
};

/// What one answer says about its task.
fn seen_in(body: &[u8]) -> Seen {
    heard(body, &[]).0
}

#[test]
fn both_spellings_of_a_state_are_one_state() {
    for (v03, v10) in [
        ("submitted", "TASK_STATE_SUBMITTED"),
        ("working", "TASK_STATE_WORKING"),
        ("input-required", "TASK_STATE_INPUT_REQUIRED"),
        ("auth-required", "TASK_STATE_AUTH_REQUIRED"),
        ("completed", "TASK_STATE_COMPLETED"),
        ("failed", "TASK_STATE_FAILED"),
        ("canceled", "TASK_STATE_CANCELED"),
        ("rejected", "TASK_STATE_REJECTED"),
    ] {
        assert_eq!(state_word(v03), Some(v03));
        assert_eq!(state_word(v10), Some(v03));
    }
    assert_eq!(state_word("TASK_STATE_UNSPECIFIED"), None);
    assert_eq!(state_word("done"), None);
}

#[test]
fn an_active_task_never_expires_and_a_terminal_one_keeps_the_terminal_ttl() {
    assert_eq!(ttl_for(None), 0);
    for active in ["submitted", "working", "input-required", "auth-required"] {
        assert!(!is_terminal(active));
        assert_eq!(ttl_for(Some(active)), 0, "{active}");
    }
    for terminal in ["completed", "failed", "canceled", "rejected"] {
        assert!(is_terminal(terminal));
        assert_eq!(ttl_for(Some(terminal)), TERMINAL_TTL_S, "{terminal}");
    }
    assert_eq!(TERMINAL_TTL_S, 300);
}

#[test]
fn the_record_and_the_chain_have_their_own_keys() {
    assert_eq!(record_key("t1"), "task/t1");
    assert_eq!(chain_key("t1"), "task_event/t1");
}

#[test]
fn an_event_kind_names_the_move() {
    assert_eq!(event_kind(None, "submitted"), "task.submitted");
    assert_eq!(event_kind(Some("submitted"), "working"), "task.working");
    assert_eq!(
        event_kind(Some("input-required"), "working"),
        "task.resumed"
    );
    assert_eq!(event_kind(Some("auth-required"), "working"), "task.resumed");
    assert_eq!(
        event_kind(Some("working"), "input-required"),
        "task.interrupted"
    );
    for terminal in ["completed", "failed", "canceled", "rejected"] {
        assert_eq!(event_kind(Some("working"), terminal), "task.terminal");
    }
}

#[test]
fn a_chain_entry_length_prefixes_every_field() {
    let entry = event_entry(160, "task.working", "ctx-1", "planner", "working");
    let mut want = Vec::new();
    for field in ["160", "task.working", "ctx-1", "planner", "working"] {
        want.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
        want.extend_from_slice(field.as_bytes());
    }
    assert_eq!(entry, want);
    // A field boundary cannot be moved by the content: "ab"+"c" and "a"+"bc" differ.
    assert_ne!(
        event_entry(1, "ab", "c", "x", "working"),
        event_entry(1, "a", "bc", "x", "working")
    );
}

#[test]
fn a_task_is_read_in_every_answer_shape() {
    let want = |id: &str, ctx: &str, state: &'static str| Seen {
        id: Some(id.to_owned()),
        context: Some(ctx.to_owned()),
        state: Some(state),
    };
    // JSON-RPC v1.0 `{task}` and a bare task (v0.3, and HTTP+JSON).
    assert_eq!(
        seen_in(br#"{"jsonrpc":"2.0","id":1,"result":{"task":{"id":"t1","contextId":"c1","status":{"state":"TASK_STATE_WORKING"}}}}"#),
        want("t1", "c1", "working")
    );
    assert_eq!(
        seen_in(br#"{"jsonrpc":"2.0","id":1,"result":{"kind":"task","id":"t1","contextId":"c1","status":{"state":"completed"}}}"#),
        want("t1", "c1", "completed")
    );
    assert_eq!(
        seen_in(br#"{"id":"t2","contextId":"c2","status":{"state":"TASK_STATE_FAILED"}}"#),
        want("t2", "c2", "failed")
    );
    // A message result names no task.
    assert_eq!(
        seen_in(br#"{"jsonrpc":"2.0","id":1,"result":{"message":{"messageId":"m1","parts":[]}}}"#),
        Seen::default()
    );
    assert_eq!(
        seen_in(br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"no"}}"#),
        Seen::default()
    );
}

#[test]
fn a_stream_is_folded_in_order_and_its_last_state_wins() {
    let stream = concat!(
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"task\":{\"id\":\"t1\",\"contextId\":\"c1\",\"status\":{\"state\":\"TASK_STATE_SUBMITTED\"}}}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"statusUpdate\":{\"taskId\":\"t1\",\"contextId\":\"c1\",\"status\":{\"state\":\"TASK_STATE_WORKING\"}}}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"artifactUpdate\":{\"taskId\":\"t1\",\"artifact\":{\"artifactId\":\"a\"}}}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"status-update\",\"taskId\":\"t1\",\"contextId\":\"c1\",\"status\":{\"state\":\"completed\"}}}\n\n",
    );
    assert_eq!(
        seen_in(stream.as_bytes()),
        Seen {
            id: Some("t1".to_owned()),
            context: Some("c1".to_owned()),
            state: Some("completed"),
        }
    );
}

/// The head of a long answer ends where the capture bound falls, which can be inside a character: the events
/// before the cut are still read.
#[test]
fn a_stream_cut_inside_a_character_still_yields_the_events_before_the_cut() {
    let mut head = b"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"task\":{\"id\":\"t1\",\"contextId\":\"c1\",\"status\":{\"state\":\"TASK_STATE_WORKING\"}}}}\n\n".to_vec();
    // The next event is cut inside the two-byte `é`.
    head.extend_from_slice(b"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"message\":{\"parts\":[{\"text\":\"caf\xc3");
    let seen = seen_in(&head);
    assert_eq!(seen.id.as_deref(), Some("t1"));
    assert_eq!(seen.context.as_deref(), Some("c1"));
    assert_eq!(seen.state, Some("working"));
}
