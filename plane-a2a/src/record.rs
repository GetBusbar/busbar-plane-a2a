// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE A2A PLANE'S OWN DURABLE RECORD TYPES: the task row and the task-event row, each the JSON
//! value of one host record of its kind ([`crate::records`]).

/// DIGEST FRAMING VERSION 1 — the LEGACY ambiguous pipe-join (`{prev_hash}|{task_id}|…|{state}`),
/// retained only so a chain persisted before the fix still verifies.
#[cfg_attr(not(test), allow(dead_code))]
pub const DIGEST_VERSION_LEGACY_PIPE: u8 = 1;

/// DIGEST FRAMING VERSION 2 — the INJECTIVE length-prefixed framing every new event is sealed
/// under, so no field's content can be read as another field's.
#[cfg_attr(not(test), allow(dead_code))]
pub const DIGEST_VERSION_LEN_PREFIXED: u8 = 2;

/// The framing a row that predates the versioned digest is read under: the legacy pipe-join, which
/// serde defaults to when a row carries no `digest_version`.
#[cfg_attr(not(test), allow(dead_code))]
fn default_digest_version() -> u8 {
    DIGEST_VERSION_LEGACY_PIPE
}

/// ONE A2A TASK, as a `task` host record's value. [`crate::a2a::task::Task`] is read from it
/// ([`crate::a2a::task::Task::from_row`]); this side is plain data with the enums flattened to
/// their stable wire tokens, so a row written before a task state was added still reads.
///
/// The callback URL may contain a caller credential and is omitted from `Debug`.
/// `principal` is the caller reference the kernel lends on every piece (the
/// per-principal reference the task's records are keyed under, [`crate::tasks::task_key`]);
/// `agent_id` is a busbar-local registration id.
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct TaskRow {
    /// Protocol task id — busbar's own, unique within its caller; the record's key is
    /// `<principal>/<task_id>`.
    pub task_id: String,
    /// The A2A `contextId` grouping related tasks into a session — the resume key.
    pub context_id: String,
    /// The caller reference this task is attributed to and scoped under.
    pub principal: String,
    /// `inbound` (busbar is the server) or `outbound` (busbar is the client).
    pub direction: String,
    /// The canonical task-state token (`submitted`, `working`, `input-required`, `auth-required`,
    /// `completed`, `failed`, `canceled`, `rejected`).
    pub state: String,
    /// The chosen (outbound) or fronted (inbound) agent's busbar-local id. Empty before dispatch.
    pub agent_id: String,
    /// The LAST ARTIFACT CURSOR: how many artifact chunks have been durably relayed.
    pub artifact_cursor: u64,
    /// The push-notification callback URL registered for this task, or empty for none.
    pub push_callback: String,
    /// The A2A version the callback was registered under (`0.3` or `1.0`): the shape its
    /// notifications take. Empty on a row written before the field existed, read as `1.0`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub push_version: String,
    /// Unix seconds the task was first recorded.
    pub created_at: u64,
    /// Unix seconds of the most recent state change. The retention sweep's age key.
    pub updated_at: u64,
}

/// Keep a callback owned while Serde is still decoding later record fields.
pub(crate) fn callback_field<'de, D: serde::Deserializer<'de>>(
    de: D,
) -> Result<crate::proto::custody::Guard<String>, D::Error> {
    <String as serde::Deserialize>::deserialize(de).map(crate::proto::custody::Guard::new)
}

impl<'de> serde::Deserialize<'de> for TaskRow {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        struct Wire {
            task_id: String,
            context_id: String,
            principal: String,
            direction: String,
            state: String,
            agent_id: String,
            artifact_cursor: u64,
            #[serde(deserialize_with = "callback_field")]
            push_callback: crate::proto::custody::Guard<String>,
            #[serde(default)]
            push_version: String,
            created_at: u64,
            updated_at: u64,
        }
        let mut wire = Wire::deserialize(de)?;
        Ok(Self {
            task_id: wire.task_id,
            context_id: wire.context_id,
            principal: wire.principal,
            direction: wire.direction,
            state: wire.state,
            agent_id: wire.agent_id,
            artifact_cursor: wire.artifact_cursor,
            push_callback: wire.push_callback.take(),
            push_version: wire.push_version,
            created_at: wire.created_at,
            updated_at: wire.updated_at,
        })
    }
}

impl zeroize::Zeroize for TaskRow {
    fn zeroize(&mut self) {
        crate::request_json::wipe_string(&mut self.push_callback);
    }
}

impl Drop for TaskRow {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(self);
    }
}

impl std::fmt::Debug for TaskRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TaskRow")
            .field("task_id", &self.task_id)
            .field("context_id", &self.context_id)
            .field("principal", &self.principal)
            .field("direction", &self.direction)
            .field("state", &self.state)
            .field("agent_id", &self.agent_id)
            .field("artifact_cursor", &self.artifact_cursor)
            .field("push_callback", &"[redacted]")
            .field("push_version", &self.push_version)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// ONE PER-TASK PROVENANCE EVENT, as it crosses the store seam. Hash-chained WITHIN a task, and
/// `prev_hash` is the preceding event's `hash` (empty for `seq` 1). Per-TASK rather than one global
/// chain: tasks are concurrent and long-lived, and a per-task chain is independently verifiable and
/// independently exportable to the caller whose task it is.
///
/// The plane itself writes only an event's framed bytes (`tasks::suffix` reads them off
/// this row; the plane frames them straight off the task row, never building one), so outside
/// tests this row is the seam's documented shape only.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TaskEventRow {
    /// The task this event belongs to — the chain's scope.
    pub task_id: String,
    /// 1-based sequence WITHIN this task. Gaps and reordering are detectable, which is the point.
    pub seq: u64,
    /// Unix seconds the event was emitted.
    pub ts: u64,
    /// The event kind (`task.submitted`, `task.working`, …). Stable tokens; tooling branches on them.
    pub kind: String,
    /// The session id (see [`TaskRow::context_id`]).
    pub context_id: String,
    /// The attributed caller reference (see [`TaskRow::principal`]).
    pub principal: String,
    /// The agent this event concerns, or empty.
    pub agent_id: String,
    /// The task state AFTER this event.
    pub state: String,
    /// Correlation metadata supplied with the task change; current task-hop callers
    /// use the task id. Serialized with the event but not chained into its digest.
    pub request_id: String,
    /// The preceding event's `hash` (empty for `seq` 1).
    pub prev_hash: String,
    /// The tamper-evidence digest over this event's chained fields (computed + verified engine-side).
    pub hash: String,
    /// WHICH DIGEST FRAMING `hash` was computed under — the version gate that lets a chain persisted
    /// before the field-injection fix (framing v1, ambiguous pipe-join) keep verifying while every new
    /// event is sealed under the injective framing v2. Absent on pre-fix rows, where serde defaults it
    /// to [`DIGEST_VERSION_LEGACY_PIPE`]; new events set [`DIGEST_VERSION_LEN_PREFIXED`].
    #[serde(default = "default_digest_version")]
    pub digest_version: u8,
}

#[cfg(test)]
#[path = "tests/record_tests.rs"]
mod record_tests;
