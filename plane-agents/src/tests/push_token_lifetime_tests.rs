// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Push-notification callback token lifetime, revocation on terminal state, replay refusal, and deduplication tests.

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
    let lines = LOGGED.lock().expect("the captured log");
    for line in lines.iter() {
        assert!(
            !line.contains(&auth) && !line.contains("far-1"),
            "the refusal logged `{line}`"
        );
    }
}
