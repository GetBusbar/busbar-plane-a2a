// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A task's record and its event chain (IF 8.6 / 12.5, WBS P r12 (d)). Pure functions, no host.
//!
//! - The record `task/<id>` (caller-scoped) names the agent that holds the task. An active task is stored with
//!   `ttl_s` 0 (no expiry, bounded by the instance's records quota, IF 16.111); once the plane sees it in a
//!   terminal state it re-stores it with [`TERMINAL_TTL_S`].
//! - The chain `task_event/<id>` (caller-scoped, STORE `LK_CHAIN`) gets one entry per state the plane sees the
//!   task in. Core frames, links, seals and verifies it (host_chains); the plane computes no hash (I12).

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
    let folded: String = text
        .strip_prefix("TASK_STATE_")
        .unwrap_or(text)
        .chars()
        .map(|c| match c {
            '_' => '-',
            c => c.to_ascii_lowercase(),
        })
        .collect();
    // v0.3 also spells the cancelled state with two `l`s in some agents.
    let folded = if folded == "cancelled" {
        "canceled".to_owned()
    } else {
        folded
    };
    WORDS.into_iter().find(|w| *w == folded)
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

impl Seen {
    /// Fold a later observation over this one: later values win, absent ones keep what was seen.
    pub(crate) fn absorb(&mut self, later: Seen) {
        if later.id.is_some() {
            self.id = later.id;
        }
        if later.context.is_some() {
            self.context = later.context;
        }
        if later.state.is_some() {
            self.state = later.state;
        }
    }
}

/// What `body` says about the task it answers about, in every shape the protocol answers with: a JSON-RPC result
/// or an HTTP+JSON body (a task, v1.0's `{task}` or `{statusUpdate}`, v0.3's `kind: status-update`), or the
/// events of an SSE stream, folded in order (the last state wins). A message result names no task.
pub(crate) fn seen_in(body: &[u8]) -> Seen {
    use sonic_rs::Value;
    if let Ok(root) = sonic_rs::from_slice::<Value>(body) {
        return seen_in_value(&root);
    }
    let mut seen = Seen::default();
    let Ok(text) = std::str::from_utf8(body) else {
        return seen;
    };
    for data in text.lines().filter_map(|line| line.strip_prefix("data:")) {
        if let Ok(event) = sonic_rs::from_str::<Value>(data.trim()) {
            seen.absorb(seen_in_value(&event));
        }
    }
    seen
}

fn seen_in_value(root: &sonic_rs::Value) -> Seen {
    use sonic_rs::JsonValueTrait;
    let holder = if root.get("jsonrpc").is_some() {
        match root.get("result") {
            Some(result) => result,
            None => return Seen::default(),
        }
    } else {
        root
    };
    let text = |v: Option<&sonic_rs::Value>| v.and_then(|v| v.as_str()).map(str::to_owned);
    // v1.0 wraps the payload in a one-member object; v0.3 tags it with `kind`.
    let (payload, update) = if let Some(task) = holder.get("task") {
        (task, false)
    } else if let Some(update) = holder.get("statusUpdate") {
        (update, true)
    } else if holder.get("message").is_some() || holder.get("artifactUpdate").is_some() {
        return Seen::default();
    } else {
        match holder.get("kind").and_then(|k| k.as_str()) {
            Some("status-update") => (holder, true),
            Some("message" | "artifact-update") => return Seen::default(),
            _ => (holder, false),
        }
    };
    let id = if update {
        text(payload.get("taskId"))
    } else {
        text(payload.get("id"))
    };
    let state = payload
        .get("status")
        .and_then(|s| s.get("state"))
        .and_then(|s| s.as_str())
        .and_then(state_word);
    Seen {
        id,
        context: text(payload.get("contextId")),
        state,
    }
}
