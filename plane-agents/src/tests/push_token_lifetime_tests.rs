// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The lifetime of the callback token busbar registers with a backend agent (rc1 promise suite: CHANGELOG 1.6.0
//! "The A2A push-notification callback token was replayable; it is not any more" and "the same token lifetime now
//! holds on the A2A plane that serves the binary"). Each test states the clause of the promise it asserts:
//! the token is live while its task is non-terminal and carries every callback of a running task; the update that
//! ends the task revokes it, and a replay of it is refused from that moment on; re-reporting a state busbar already
//! holds is not a transition (no webhook is re-notified); a token naming no held registration is refused (fail
//! closed); a refused callback meters and audits nothing.

use std::sync::Mutex;

use busbar_plugin_sdk::host::{Ctx, Host, HostFns};
use busbar_plugin_sdk::records::{tag as generic, Records};
use busbar_plugin_sdk::types::Str;

use super::{configured, held_set, pushed_at, reference_sha256, response_status, PUBLISHED};
use crate::push;
use crate::sunk::Sunk as Reply;
use busbar_plugin_sdk::plane::tag;

const SET_AT: u64 = 5_000_000_000;

const WORKING: &[u8] = br#"{"id":"far-1","kind":"task","status":{"state":"working"}}"#;
const INPUT_REQUIRED: &[u8] =
    br#"{"id":"far-1","kind":"task","status":{"state":"input-required"}}"#;
const COMPLETED: &[u8] = br#"{"id":"far-1","kind":"task","status":{"state":"completed"}}"#;

fn token() -> String {
    push::token("far-1", &[7; push::NONCE_LEN])
}

fn is_delivery(inbound: &push::Inbound) -> bool {
    matches!(inbound, push::Inbound::Taken(Some(_)))
}

fn is_taken_without_delivery(inbound: &push::Inbound) -> bool {
    matches!(inbound, push::Inbound::Taken(None))
}

fn is_401(inbound: &push::Inbound) -> bool {
    matches!(inbound, push::Inbound::Refused { status: 401, .. })
}

/// Live while the task is non-terminal: the same token carries every callback of a task that is still running, and
/// each real transition is relayed to the caller's webhook once.
#[test]
fn the_callback_token_carries_every_callback_of_a_task_that_is_still_running() {
    let a2a = configured(PUBLISHED);
    held_set(&a2a, "t1", "far-1", 7, SET_AT);
    let at = SET_AT + 1_000;
    assert!(is_delivery(&pushed_at(&a2a, &token(), INPUT_REQUIRED, at)));
    assert!(is_delivery(&pushed_at(&a2a, &token(), WORKING, at + 1)));
    assert!(is_delivery(&pushed_at(
        &a2a,
        &token(),
        INPUT_REQUIRED,
        at + 2
    )));
    assert!(is_delivery(&pushed_at(&a2a, &token(), WORKING, at + 3)));
    assert!(
        a2a.agents["vendor"].pushes.held_mac("far-1").is_some(),
        "a running task keeps its token"
    );
}

/// Revoked by the update that ends the task, refused from that moment on: the terminal push is itself taken and
/// relayed once, and every replay of the token afterwards is 401, whichever state the replay reports.
#[test]
fn the_update_that_ends_the_task_revokes_the_token_and_every_replay_is_refused() {
    for ending in ["completed", "failed", "canceled", "rejected"] {
        let a2a = configured(PUBLISHED);
        held_set(&a2a, "t1", "far-1", 7, SET_AT);
        let at = SET_AT + 1_000;
        let end = format!(r#"{{"id":"far-1","kind":"task","status":{{"state":"{ending}"}}}}"#);
        assert!(
            is_delivery(&pushed_at(&a2a, &token(), end.as_bytes(), at)),
            "{ending}: the ending update is relayed"
        );
        assert!(
            a2a.agents["vendor"].pushes.held_mac("far-1").is_none(),
            "{ending}: the held hash is gone"
        );
        assert!(a2a.agents["vendor"].pushes.view("far-1", "t1").is_none());
        for (n, replay) in [WORKING, INPUT_REQUIRED, COMPLETED, end.as_bytes()]
            .into_iter()
            .enumerate()
        {
            assert!(
                is_401(&pushed_at(&a2a, &token(), replay, at + 10 + n as u64)),
                "{ending}: replay {n} is refused"
            );
        }
        assert_eq!(a2a.pushes_held(), 0, "{ending}: no registration is left");
    }
}

/// Re-reporting a state busbar already holds is not a transition: the push is taken (202, so the agent does not
/// retry-loop) and relays nothing, so the caller's webhook is not notified again and no provenance link is added.
#[test]
fn re_reporting_a_state_busbar_already_holds_notifies_nobody() {
    let a2a = configured(PUBLISHED);
    held_set(&a2a, "t1", "far-1", 7, SET_AT);
    let at = SET_AT + 1_000;
    assert!(is_delivery(&pushed_at(&a2a, &token(), INPUT_REQUIRED, at)));
    for n in 1..=5 {
        assert!(
            is_taken_without_delivery(&pushed_at(&a2a, &token(), INPUT_REQUIRED, at + n)),
            "re-report {n} relays nothing"
        );
    }
    // The ending update is the one that is relayed; its re-report is refused, not relayed again.
    assert!(is_delivery(&pushed_at(&a2a, &token(), COMPLETED, at + 10)));
    assert!(is_401(&pushed_at(&a2a, &token(), COMPLETED, at + 11)));
}

/// Fail closed: a token that names no held registration (never set, forgotten, or minted under another secret) is
/// refused, never accepted for want of an answer.
#[test]
fn a_token_that_names_no_held_registration_is_refused() {
    let a2a = configured(PUBLISHED);
    assert!(is_401(&pushed_at(&a2a, &token(), WORKING, SET_AT)));
    held_set(&a2a, "t1", "far-1", 7, SET_AT);
    let other_secret = push::token("far-1", &[8; push::NONCE_LEN]);
    assert!(is_401(&pushed_at(&a2a, &other_secret, WORKING, SET_AT + 1)));
    let other_task = push::token("far-2", &[7; push::NONCE_LEN]);
    assert!(is_401(&pushed_at(&a2a, &other_task, WORKING, SET_AT + 2)));
    assert!(is_delivery(&pushed_at(
        &a2a,
        &token(),
        INPUT_REQUIRED,
        SET_AT + 3
    )));
}

static LOGGED: Mutex<Vec<String>> = Mutex::new(Vec::new());

extern "C" fn log(_: Ctx<'_>, _level: u32, _error: u32, text: Str<'_>) {
    if let Ok(mut lines) = LOGGED.lock() {
        lines.push(text.get().to_owned());
    }
}
extern "C" fn every_level(_: Ctx<'_>) -> u32 {
    7
}
extern "C" fn mono(_: Ctx<'_>) -> u64 {
    SET_AT + 2_000
}
extern "C" fn now(_: Ctx<'_>) -> u64 {
    1_000_000_000
}

static HOST: Host = Host::new(
    0,
    HostFns {
        now: Some(now),
        mono: Some(mono),
        random: None,
        crypto: None,
        log: Some(log),
        log_level: Some(every_level),
        grow: None,
        deployment: None,
        service: None,
    },
);

/// A refused callback meters nothing and audits nothing: the answer to a replayed token carries no ledger row, no
/// audit row and no delivery, only the endpoint's unchanged 401 and its one label-free refusal count.
#[test]
fn a_refused_callback_meters_nothing_and_audits_nothing() {
    let a2a = configured(PUBLISHED);
    held_set(&a2a, "t1", "far-1", 7, SET_AT);
    assert!(is_delivery(&pushed_at(
        &a2a,
        &token(),
        COMPLETED,
        SET_AT + 1_000
    )));
    let mut out = Reply::new();
    let auth = token();
    a2a.push_in(
        &HOST,
        Some(auth.as_bytes()),
        0,
        COMPLETED,
        &mut out,
        &reference_sha256,
    )
    .expect("answered");
    assert_eq!(response_status(&out), 401);
    let tags: Vec<u16> = Records::new(out.as_bytes())
        .flatten()
        .map(|record| record.tag)
        .collect();
    for forbidden in [
        generic::LEDGER,
        tag::AUDIT,
        tag::PUSH,
        tag::JUDGE,
        tag::FORWARD,
    ] {
        assert!(!tags.contains(&forbidden), "tag {forbidden:#x} in {tags:?}");
    }
}
