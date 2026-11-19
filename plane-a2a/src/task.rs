// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A task's record and its event chain (IF 8.6 / 12.5, WBS P r12 (d)). Pure functions, no host.
//!
//! - The record `task/<id>` (caller-scoped) names the agent that holds the task. An active task is stored with
//!   `ttl_s` 0 (no expiry, bounded by the instance's records quota, IF 16.111); once the plane sees it in a
//!   terminal state it re-stores it with [`TERMINAL_TTL_S`].
//! - The chain `task_event/<id>` (caller-scoped, STORE `LK_CHAIN`) gets one entry per state the plane sees the
//!   task in. Core frames, links, seals and verifies it (host_chains); the plane computes no hash (I12).

use sonic_rs::{JsonValueTrait, Value};

/// How long a terminal task stays readable after the plane saw it end (1.5.5's `TERMINAL_TTL_SECS`).
pub(crate) const TERMINAL_TTL_S: u64 = 300;

/// The record key of one task.
pub(crate) fn record_key(task: &str) -> String {
    format!("task/{task}")
}

/// The chain key of one task's events.
pub(crate) fn chain_key(task: &str) -> String {
    format!("task_event/{task}")
}

/// A task state the protocol names, folded to one spelling: v0.3's kebab word (`input-required`) and v1.0's enum
/// token (`TASK_STATE_INPUT_REQUIRED`) are the same state. None for anything else.
pub(crate) fn state_word(text: &str) -> Option<&'static str> {
    const WORDS: [&str; 8] = [
        "submitted",
        "working",
        "input-required",
        "auth-required",
        "completed",
        "failed",
        "canceled",
        "rejected",
    ];
    let text = text.strip_prefix("TASK_STATE_").unwrap_or(text);
    // v0.3 also spells the cancelled state with two `l`s in some agents.
    if folds_to(text, "cancelled") {
        return Some("canceled");
    }
    WORDS.into_iter().find(|word| folds_to(text, word))
}

/// `text` is `word` once its `_` read as `-` and its letters as lowercase.
fn folds_to(text: &str, word: &str) -> bool {
    text.len() == word.len()
        && text.bytes().zip(word.bytes()).all(|(t, w)| match t {
            b'_' => w == b'-',
            t => t.to_ascii_lowercase() == w,
        })
}

/// A state nothing leaves.
pub(crate) fn is_terminal(word: &str) -> bool {
    matches!(word, "completed" | "failed" | "canceled" | "rejected")
}

/// The `ttl_s` a task record is stored with in `state` (None = not known yet: active).
pub(crate) fn ttl_for(state: Option<&str>) -> u64 {
    if state.is_some_and(is_terminal) {
        TERMINAL_TTL_S
    } else {
        0
    }
}

/// The chain event kind for a task seen in `state`, coming from `from` (None = first sight).
pub(crate) fn event_kind(from: Option<&str>, state: &str) -> &'static str {
    match state {
        "submitted" => "task.submitted",
        "working" if from.is_some_and(|f| matches!(f, "input-required" | "auth-required")) => {
            "task.resumed"
        }
        "working" => "task.working",
        "input-required" | "auth-required" => "task.interrupted",
        _ => "task.terminal",
    }
}

/// One chain entry: `ts`, `kind`, `context_id`, `agent_id`, `state`, each a u32 big-endian length then its bytes,
/// so no byte can cross a field boundary unseen (1.5.5 `tasks.rs` suffix fields, the principal now being the
/// chain's own caller scope).
pub(crate) fn event_entry(ts: u64, kind: &str, context: &str, agent: &str, state: &str) -> Vec<u8> {
    let ts = ts.to_string();
    let fields = [ts.as_str(), kind, context, agent, state];
    let mut out = Vec::with_capacity(fields.iter().map(|f| 4 + f.len()).sum());
    for field in fields {
        let len = u32::try_from(field.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    out
}

/// What one answer said about one task: its id, its context and its state, as far as it said.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Seen {
    pub id: Option<String>,
    pub context: Option<String>,
    pub state: Option<&'static str>,
}

/// What an agent's answer says about the task it answers about, in every shape the protocol answers with: a
/// JSON-RPC result or an HTTP+JSON body (a task, v1.0's `{task}` or `{statusUpdate}`, v0.3's `kind:
/// status-update`), or the events of an SSE stream, where the last event to state a value is the one that stands.
/// A message result names no task. `head` is the answer from its start and `tail` the end of a long one.
///
/// The second value is an `id` the answer carries where a task's would be in a shape that names no task (the
/// first such in `head`): a create whose answer names no task otherwise is recorded under it.
pub(crate) fn heard(head: &[u8], tail: &[u8]) -> (Seen, Option<String>) {
    let mut seen = Seen::default();
    let mut loose = None;
    read(tail, &mut seen, None);
    read(head, &mut seen, Some(&mut loose));
    (seen, loose)
}

/// Fill what `seen` lacks from `body`. A stream's events are read last first and only until nothing is lacking,
/// so a long stream costs its last event, not every one. Lines are split as bytes: a stream cut at a byte bound
/// loses the line it was cut in, never the lines before it.
fn read(body: &[u8], seen: &mut Seen, mut loose: Option<&mut Option<String>>) {
    if let Ok(root) = crate::json::parse(body) {
        return note(&root, seen, loose);
    }
    for line in body.split(|b| *b == b'\n').rev() {
        if seen.id.is_some() && seen.context.is_some() && seen.state.is_some() {
            return;
        }
        let event = line
            .strip_prefix(b"data:")
            .and_then(|data| std::str::from_utf8(data).ok())
            .and_then(|data| crate::json::parse(data.trim().as_bytes()).ok());
        if let Some(event) = event {
            note(&event, seen, loose.as_deref_mut());
        }
    }
}

fn text(value: Option<&Value>) -> Option<&str> {
    value.and_then(|v| v.as_str())
}

/// Fill what `seen` lacks from one answer or event; it is read after every later one, so what is held stands.
fn note(root: &Value, seen: &mut Seen, loose: Option<&mut Option<String>>) {
    let holder = if root.get("jsonrpc").is_some() {
        match root.get("result") {
            Some(result) => result,
            None => return,
        }
    } else {
        root
    };
    // v1.0 wraps the payload in a one-member object; v0.3 tags it with `kind`. Each names its task in its own member.
    let named = if let Some(task) = holder.get("task") {
        Some((task, "id"))
    } else if let Some(update) = holder.get("statusUpdate") {
        Some((update, "taskId"))
    } else if holder.get("message").is_some() || holder.get("artifactUpdate").is_some() {
        None
    } else {
        match holder.get("kind").and_then(|k| k.as_str()) {
            Some("status-update") => Some((holder, "taskId")),
            Some("message" | "artifact-update") => None,
            _ => Some((holder, "id")),
        }
    };
    let id = named.and_then(|(payload, key)| text(payload.get(key)));
    if let Some((payload, _)) = named {
        if seen.context.is_none() {
            seen.context = text(payload.get("contextId")).map(str::to_owned);
        }
        if seen.state.is_none() {
            seen.state =
                text(payload.get("status").and_then(|s| s.get("state"))).and_then(state_word);
        }
    }
    match (id, loose) {
        (Some(id), _) if seen.id.is_none() => seen.id = Some(id.to_owned()),
        // Earlier events are read later, so the first event's is the one left standing.
        (None, Some(loose)) => {
            if let Some(id) = text(holder.get("task").unwrap_or(holder).get("id")) {
                *loose = Some(id.to_owned());
            }
        }
        _ => {}
    }
}
