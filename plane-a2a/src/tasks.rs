// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The task store, over host records. The plane holds no store: it reads through `records.get` /
//! `records.list`, then conditionally publishes exact row comparisons and mutations through the
//! host's atomic record exchange.

use busbar_contract::vocab::{EV_ARTIFACT, EV_DELEGATED, EV_SUBMITTED};
use serde::{Deserialize, Serialize};

use crate::a2a::task::{plan_transition, readable_row, TaskState};
#[cfg(test)]
use crate::record::DIGEST_VERSION_LEN_PREFIXED;
use crate::records::{retention_of, KIND_PUSH_CONFIG, KIND_TASK, KIND_TASK_EVENT};
use crate::relay::RawBytes;
#[cfg(test)]
use crate::TaskEventRow;
use crate::TaskRow;

/// How long a terminal task stays readable after its terminal transition, in seconds.
pub const TERMINAL_TTL_SECS: u64 = 300;
/// The most terminal tasks kept; past it the oldest go first. An active task is never counted
/// against it and never evicted.
pub const MAX_RETAINED: usize = 4096;
/// How many times a change rereads after a definitive atomic condition conflict.
const TRIES: usize = 3;
/// The most settled tasks one submit's [`retention_sweep`] retires: a submit opens one task, so a
/// sweep that may retire this many keeps the settled tasks bounded under any mix of submits, the
/// rest waiting for the next submit's.
pub const SWEEP_BUDGET: usize = 32;

/// How long a sweep that left nothing behind holds off the next one, in seconds: the sweep reads
/// every caller's task rows, so it is not paid on every submit.
pub const SWEEP_INTERVAL_SECS: u64 = 30;

/// WHEN THE NEXT [`retention_sweep`] IS DUE, per instance: after one second when the last spent its
/// whole budget (more may wait), else [`SWEEP_INTERVAL_SECS`] after it. Plane memory; a restart
/// sweeps on its first submit.
#[derive(Debug, Default)]
pub struct SweepGate {
    last: busbar_contract::abi::sdk::publish::Keyed<(), (u64, bool)>,
}

impl SweepGate {
    /// Reserve the next sweep at `now`; failures retain the interval backoff.
    #[must_use]
    pub fn due(&self, now: u64) -> bool {
        self.last.with_all(|m| {
            let due = m.get(&()).is_none_or(|(at, backlog)| {
                (*backlog && now > *at) || now >= at.saturating_add(SWEEP_INTERVAL_SECS)
            });
            if due {
                m.insert((), (now, false));
            }
            due
        })
    }

    /// A sweep at `now` retired `touched` tasks of its `budget`.
    pub fn swept(&self, now: u64, touched: usize, budget: usize) {
        self.last
            .with_all(|m| m.insert((), (now, touched >= budget)));
    }
}

/// WHETHER A REFUSED OPEN SHOULD DRAIN DEFERRED RELEASES ([`drain_owed`]), per instance: when
/// this instance deferred a release since its last such drain, on the first refusal after a
/// restart, or when the last one is older than [`SWEEP_INTERVAL_SECS`]. Plane memory.
#[derive(Debug, Default)]
pub struct OwedHint {
    /// Whether a release was deferred, and when the last refused-open drain ran.
    last: busbar_contract::abi::sdk::publish::Keyed<(), (bool, u64)>,
}

impl OwedHint {
    /// Consume the hint at `now`: `true` when a refused open is due to drain.
    #[must_use]
    pub fn due(&self, now: u64) -> bool {
        self.last.with_all(|m| {
            let due = m.get(&()).is_none_or(|(deferred, at)| {
                *deferred || now >= at.saturating_add(SWEEP_INTERVAL_SECS)
            });
            if due {
                m.insert((), (false, now));
            }
            due
        })
    }

    /// This instance deferred a release: the next refused open drains.
    pub fn deferred(&self) {
        self.last.with_all(|m| {
            let at = m.get(&()).map(|(_, at)| *at);
            if let Some(at) = at {
                m.insert((), (true, at));
            }
        });
    }
}

/// Why a step on the records did not finish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Halt {
    /// A records call pends: the op answers PENDING and runs again from the top.
    Pending,
    /// The host failed the call, or the change could not be made; the words say which.
    Failed(String),
}

/// The host records as the store reaches them. Every call is made in the same order on every entry
/// of an op, so a re-run reads the answers the host stored for it (the replay rule).
pub trait Records {
    /// Host attestation that writers are fenced and all their writes settled before fresh-store
    /// quota initialization. It never authorizes reconstructing quota from existing task rows.
    fn quota_bootstrap_allowed(&mut self) -> Result<bool, Halt> {
        Ok(false)
    }

    /// The record of `kind` under `key`; `None` when absent or a tombstone.
    fn get(&mut self, kind: &str, key: &str) -> Result<Option<Vec<u8>>, Halt>;
    /// Every live record of `kind` whose key starts with `prefix`, in key order.
    fn list(&mut self, kind: &str, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, Halt>;

    /// Compare every predicate and publish all writes in one host transaction. `true` means
    /// Applied; `false` means a definitive condition conflict with no effects.
    fn publish(
        &mut self,
        _predicates: &[Predicate],
        _chains: &[ChainLife],
        _writes: &[Write],
    ) -> Result<bool, Halt> {
        Err(Halt::Failed(
            "conditional record publication unavailable".into(),
        ))
    }

    /// Acknowledge exact read evidence without task, notification or mapping effects.
    /// The host still requires a nonempty compare-and-write transaction.
    fn publish_read_guard(
        &mut self,
        predicates: &[Predicate],
        chains: &[ChainLife],
        writes: &[Write],
    ) -> Result<bool, Halt> {
        self.publish(predicates, chains, writes)
    }

    /// Permit another quota-only conflict attempt. Adapters with callback replay must retain
    /// each decision and enforce their elapsed-time/cancellation budget. Other stores keep the
    /// caller's bounded task retries.
    fn retry_quota(&mut self) -> Result<bool, Halt> {
        Ok(false)
    }

    /// Observe the chain incarnation before reading the task for a mutation. Replayed reads retain
    /// this exact answer; a definitive conflict starts a fresh observation and task read.
    fn observe_chain_life(&mut self, _kind: &str, _scope: &str) -> Result<Option<Vec<u8>>, Halt> {
        Err(Halt::Failed(
            "conditional chain observation unavailable".into(),
        ))
    }

    /// Enter the instance's quota lane before a counter change's first quota read. Adapters with
    /// callback replay latch the admission in their journal; others serialise nothing.
    fn quota_lane(&mut self) -> Result<crate::task_quota::LaneHeld, Halt> {
        Ok(crate::task_quota::LaneHeld::none())
    }

    /// Consume the instance's [`OwedHint`] at `now`: whether a refused open drains.
    fn owed_due(&mut self, _now: u64) -> bool {
        false
    }

    /// This instance deferred a task's release ([`HeldTask::release_owed`]).
    fn owed_deferred(&mut self) {}
}

/// An exact pre-state comparison. Bytes come directly from the host, without reserialization.
#[derive(Clone, PartialEq, Eq)]
pub struct Predicate {
    /// The declared record kind.
    pub kind: &'static str,
    /// The existing logical key, including its caller scope.
    pub key: String,
    /// Exact existing bytes, or absence.
    pub expected: Option<Vec<u8>>,
}

impl Drop for Predicate {
    fn drop(&mut self) {
        if let Some(bytes) = &mut self.expected {
            crate::record_custody::bytes(bytes);
        }
    }
}

impl std::fmt::Debug for Predicate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Predicate")
            .field("kind", &self.kind)
            .field("key", &self.key)
            .field("expected", &"[REDACTED]")
            .finish()
    }
}

/// The original incarnation of a chain, observed before the task bytes used by a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainLife {
    /// The declared chained kind.
    pub kind: &'static str,
    /// The existing caller/task chain scope.
    pub scope: String,
    /// Exact host life bytes, or absence for a chain with no recorded incarnation yet.
    pub expected: Option<Vec<u8>>,
}

fn observe(rec: &mut dyn Records, key: &str) -> Result<ChainLife, Halt> {
    Ok(ChainLife {
        kind: KIND_TASK_EVENT,
        scope: key.to_string(),
        expected: rec.observe_chain_life(KIND_TASK_EVENT, key)?,
    })
}

/// THE RECORDS AS ONE PIECE SEES THEM ONCE IT HAS WRITTEN: a read of a record the piece already
/// wrote answers that write, so several changes of one chain in one answer chain over each other
/// (each claims the sequence the one before it left) rather than over the store's older value.
pub struct Staged<'r> {
    rec: &'r mut dyn Records,
    written: &'r [Write],
}

impl<'r> Staged<'r> {
    /// `rec`, seen through the `written` writes of the piece so far.
    pub fn new(rec: &'r mut dyn Records, written: &'r [Write]) -> Self {
        Self { rec, written }
    }
}

/// Whether `kind` is the chained kind: its writes are appends the host seals once the store took
/// them, so a read never answers them from the piece's writes.
fn chained(kind: &str) -> bool {
    kind == KIND_TASK_EVENT
}

impl Records for Staged<'_> {
    fn retry_quota(&mut self) -> Result<bool, Halt> {
        self.rec.retry_quota()
    }

    fn quota_bootstrap_allowed(&mut self) -> Result<bool, Halt> {
        self.rec.quota_bootstrap_allowed()
    }

    fn get(&mut self, kind: &str, key: &str) -> Result<Option<Vec<u8>>, Halt> {
        match self
            .written
            .iter()
            .rev()
            .find(|w| !chained(w.kind) && w.kind == kind && w.key == key)
        {
            Some(w) if w.value.is_empty() => Ok(None),
            Some(w) => Ok(Some(w.value.clone())),
            None => self.rec.get(kind, key),
        }
    }

    fn list(&mut self, kind: &str, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, Halt> {
        let mut listed = crate::proto::custody::Guard::new(
            self.rec
                .list(kind, prefix)?
                .into_iter()
                .collect::<std::collections::BTreeMap<String, Vec<u8>>>(),
        );
        for w in self
            .written
            .iter()
            .filter(|w| !chained(w.kind) && w.kind == kind && w.key.starts_with(prefix))
        {
            if w.value.is_empty() {
                drop(listed.remove(&w.key).map(crate::relay::RawBytes::from));
            } else {
                drop(
                    listed
                        .insert(w.key.clone(), w.value.clone())
                        .map(crate::relay::RawBytes::from),
                );
            }
        }
        Ok(listed.take().into_iter().collect())
    }

    fn publish(
        &mut self,
        predicates: &[Predicate],
        chains: &[ChainLife],
        writes: &[Write],
    ) -> Result<bool, Halt> {
        self.rec.publish(predicates, chains, writes)
    }

    fn publish_read_guard(
        &mut self,
        predicates: &[Predicate],
        chains: &[ChainLife],
        writes: &[Write],
    ) -> Result<bool, Halt> {
        self.rec.publish_read_guard(predicates, chains, writes)
    }

    fn observe_chain_life(&mut self, kind: &str, scope: &str) -> Result<Option<Vec<u8>>, Halt> {
        self.rec.observe_chain_life(kind, scope)
    }

    fn quota_lane(&mut self) -> Result<crate::task_quota::LaneHeld, Halt> {
        self.rec.quota_lane()
    }

    fn owed_due(&mut self, now: u64) -> bool {
        self.rec.owed_due(now)
    }

    fn owed_deferred(&mut self) {
        self.rec.owed_deferred();
    }
}

/// One record write the answer carries out: a `RECORD_PUT`; an empty value is a tombstone. On the
/// chained kind it is an append to the chain `key` names (an empty value drops the chain).
#[derive(Clone, PartialEq, Eq)]
pub struct Write {
    /// The record kind.
    pub kind: &'static str,
    /// The key.
    pub key: String,
    /// The value; empty = tombstone.
    pub value: Vec<u8>,
}

impl Drop for Write {
    fn drop(&mut self) {
        crate::record_custody::bytes(&mut self.value);
    }
}

impl std::fmt::Debug for Write {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Write")
            .field("kind", &self.kind)
            .field("key", &self.key)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

/// A TASK AS IT IS HELD: the row, and the sequence its chain's next event takes (the host holds the
/// chain itself; the sequence is what a change claims).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldTask {
    /// The row.
    #[serde(flatten)]
    pub row: TaskRow,
    /// The sequence the next event takes.
    pub next_seq: u64,
    /// A terminal task whose active-task release is still owed: it counts against the quota
    /// until [`drain_owed`] publishes the release with this flag cleared, in one commit.
    #[serde(default, skip_serializing_if = "is_false")]
    pub release_owed: bool,
}

const fn is_false(value: &bool) -> bool {
    !*value
}

/// The key prefix of everything `caller` holds.
fn scope(caller: &str) -> String {
    format!("{caller}/")
}

/// The key of `caller`'s task `task`.
#[must_use]
pub fn task_key(caller: &str, task: &str) -> String {
    format!("{caller}/{task}")
}

/// The refusal of a change to a task the caller does not hold.
fn no_such_task(task: &str) -> Halt {
    // TODO(cold): the refusal names the task the caller does not hold
    let words = format!("no such task `{task}`");
    Halt::Failed(words)
}

/// Whether `caller` is a reference a key may start with: non-empty lower-case hex.
#[must_use]
pub fn is_caller(caller: &str) -> bool {
    !caller.is_empty()
        && caller
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether `state` is a terminal task-state token.
fn terminal(state: &str) -> bool {
    TaskState::parse(state).is_ok_and(TaskState::is_terminal)
}

/// The cutoff of the task kind's purge at `now`: a row unchanged since before it is past its
/// window.
fn cutoff(now: u64) -> u64 {
    now.saturating_sub(TERMINAL_TTL_SECS)
}

/// Whether a held task is past its window at `now`: the task kind's rule
/// ([`retention_of`]`(KIND_TASK)`, terminal-only) drops it against the cutoff, so it is terminal
/// and unchanged for longer than [`TERMINAL_TTL_SECS`].
#[must_use]
pub fn expired(row: &TaskRow, now: u64) -> bool {
    retention_of(KIND_TASK).drops(row.updated_at, cutoff(now), terminal(&row.state))
}

fn decode(bytes: &[u8]) -> Option<HeldTask> {
    crate::request_json::from_slice(bytes).ok()
}

fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>, Halt> {
    match serde_json::to_vec(v) {
        Ok(bytes) => Ok(bytes),
        Err(e) => {
            // TODO(cold): the words of a record that could not be encoded
            let words = e.to_string();
            Err(Halt::Failed(words))
        }
    }
}

/// One event's own bytes on its task's chain, in the declared length-prefixed framing: `ts` (its eight big-endian bytes), `kind`, `context_id`,
/// `principal`, `agent_id`, `state`, each after its length as eight big-endian bytes.
#[cfg(test)]
#[must_use]
pub fn suffix(ev: &TaskEventRow) -> Vec<u8> {
    framed_suffix(
        ev.ts,
        [
            &ev.kind,
            &ev.context_id,
            &ev.principal,
            &ev.agent_id,
            &ev.state,
        ],
    )
}

/// `suffix` of the event `seal_event` seals over `row` as `kind` at `ts`: the same bytes, read
/// off the row itself rather than off an event holding copies of its strings.
fn event_suffix(row: &TaskRow, kind: &str, ts: u64) -> Vec<u8> {
    framed_suffix(
        ts,
        [
            kind,
            &row.context_id,
            &row.principal,
            &row.agent_id,
            &row.state,
        ],
    )
}

/// `ts` then each of `texts`, every field after its length as eight big-endian bytes.
fn framed_suffix(ts: u64, texts: [&str; 5]) -> Vec<u8> {
    // Sized once: the `ts` field and every text field, each after its eight-byte length.
    let len = 16 + texts.iter().map(|text| 8 + text.len()).sum::<usize>();
    let mut out = Vec::with_capacity(len);
    let mut field = |bytes: &[u8]| {
        out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        out.extend_from_slice(bytes);
    };
    field(&ts.to_be_bytes());
    for text in texts {
        field(text.as_bytes());
    }
    out
}

/// Event `kind` over `row` at `held`'s chain position, stamped `ts`; its chain fields are the
/// host's.
#[cfg(test)]
fn seal_event(
    held: &HeldTask,
    row: &TaskRow,
    kind: &str,
    request_id: &str,
    ts: u64,
) -> TaskEventRow {
    TaskEventRow {
        task_id: row.task_id.clone(),
        seq: held.next_seq,
        ts,
        kind: kind.to_string(),
        context_id: row.context_id.clone(),
        principal: row.principal.clone(),
        agent_id: row.agent_id.clone(),
        state: row.state.clone(),
        request_id: request_id.to_string(),
        prev_hash: String::new(),
        hash: String::new(),
        digest_version: DIGEST_VERSION_LEN_PREFIXED,
    }
}

/// `caller`'s task `task` as held, or `None`: absent, another caller's, unreadable, or past its
/// window at `now`.
pub fn get(
    rec: &mut dyn Records,
    caller: &str,
    task: &str,
    now: u64,
) -> Result<Option<HeldTask>, Halt> {
    if !is_caller(caller) {
        return Ok(None);
    }
    Ok(rec
        .get(KIND_TASK, &task_key(caller, task))?
        .map(RawBytes::from)
        .and_then(|b| decode(&b))
        .filter(|h| !expired(&h.row, now)))
}

/// Every task `caller` holds at `now`, by task id.
pub fn list(rec: &mut dyn Records, caller: &str, now: u64) -> Result<Vec<TaskRow>, Halt> {
    if !is_caller(caller) {
        return Ok(Vec::new());
    }
    let mut rows: Vec<TaskRow> = rec
        .list(KIND_TASK, &scope(caller))?
        .into_iter()
        .filter_map(|(_, b)| decode(&RawBytes::from(b)))
        .map(|h| h.row)
        .filter(|r| !expired(r, now))
        .collect();
    rows.sort_by(|a, b| a.task_id.cmp(&b.task_id));
    Ok(rows)
}

/// What a [`restore`] found: the boot rehydrate counts, over the records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Restored {
    /// Tasks in flight: their chains were read back verified.
    pub active: usize,
    /// Terminal tasks: counted, their chains not read back (nothing resumes them, and their rows
    /// stay for the provenance window).
    pub terminal: usize,
    /// Task rows this build cannot read back: counted, never skipped silently.
    pub unreadable: usize,
    /// The in-flight tasks whose chain the host reported broken: the chain's scope
    /// (`<caller>/<task>`) and the break in the host's words. The task is still held: a break is
    /// reported, never a deletion.
    pub chain_breaks: Vec<(String, String)>,
}

/// The restore, over host records: every task row read and counted active, terminal or unreadable;
/// then each in-flight task's chain, and no other, read back through the host, which verifies the
/// chains it lists, and a break it announces on that task's chain is named.
pub fn restore(rec: &mut dyn Records) -> Result<Restored, Halt> {
    let mut out = Restored::default();
    let mut active = Vec::new();
    let listed: Vec<_> = rec
        .list(KIND_TASK, "")?
        .into_iter()
        .map(|(key, bytes)| (key, RawBytes::from(bytes)))
        .collect();
    for (key, bytes) in listed {
        let Some(held) = decode(&bytes).filter(|h| readable_row(&h.row).is_ok()) else {
            out.unreadable += 1;
            continue;
        };
        if terminal(&held.row.state) {
            out.terminal += 1;
        } else {
            out.active += 1;
            active.push((key, held.next_seq));
        }
    }
    for (chain_scope, next_seq) in active {
        let listed: Vec<_> = rec
            .list(KIND_TASK_EVENT, &chain_scope)?
            .into_iter()
            .map(|(key, bytes)| (key, RawBytes::from(bytes)))
            .collect();
        if let Some((_, words)) = listed.iter().find(|(key, _)| *key == chain_scope) {
            let words = String::from_utf8_lossy(words).into_owned();
            out.chain_breaks.push((chain_scope, words));
            continue;
        }

        let reached = listed
            .iter()
            .filter_map(|(key, _)| busbar_contract::services::chain_key_parts(key.as_bytes()))
            .filter(|(chain, _)| *chain == chain_scope.as_bytes())
            .map(|(_, seq)| seq)
            .max()
            .unwrap_or(0);
        let committed = next_seq.saturating_sub(1);
        if reached < committed {
            let words = format!(
                "the chain for scope `{chain_scope}` ends at seq {reached}, but its task row committed \
                 events through seq {committed}: entries are missing from the chain's end (cut \
                 from it, or never written to it)"
            );
            out.chain_breaks.push((chain_scope, words));
        }
    }
    Ok(out)
}

/// Who writes, and when: what each task change is stamped with.
#[derive(Debug, Clone, Copy)]
pub struct Stamp<'a> {
    /// The caller's reference: the key prefix.
    pub caller: &'a str,
    /// Now, in seconds: the event's stamp.
    pub now: u64,
}

/// Compare the exact prior bytes and atomically publish the next task row and its event.
fn commit(
    rec: &mut dyn Records,
    at: &Stamp<'_>,
    held: &HeldTask,
    observed: (Option<Vec<u8>>, ChainLife),
    row: TaskRow,
    kind: &str,
    config: Option<(Option<Vec<u8>>, Vec<u8>)>,
) -> Result<Option<HeldTask>, Halt> {
    let mut config = crate::proto::custody::Guard::new(config);
    let (expected, chain) = observed;
    let expected = expected.map(crate::relay::RawBytes::from);
    let event = event_suffix(&row, kind, at.now);
    let next = HeldTask {
        next_seq: held
            .next_seq
            .checked_add(1)
            .ok_or_else(|| Halt::Failed("task event sequence exhausted".into()))?,
        row,
        release_owed: held.release_owed,
    };
    let key = task_key(at.caller, &next.row.task_id);
    let mut writes = vec![
        Write {
            kind: KIND_TASK,
            key: key.clone(),
            value: encode(&next)?,
        },
        Write {
            kind: KIND_TASK_EVENT,
            key: key.clone(),
            value: event,
        },
    ];
    let mut predicates = vec![Predicate {
        kind: KIND_TASK,
        key: key.clone(),
        expected: expected.map(crate::relay::RawBytes::into_vec),
    }];
    if let Some((expected, value)) = config.take() {
        predicates.push(Predicate {
            kind: KIND_PUSH_CONFIG,
            key: key.clone(),
            expected,
        });
        writes.push(Write {
            kind: KIND_PUSH_CONFIG,
            key,
            value,
        });
    }
    let applied = crate::task_quota::publish(rec, &predicates, &[chain], &writes)?;
    Ok(applied.then_some(next))
}

/// Open a task and its optional inline config in the same publication as both genesis events.
pub(crate) fn open_configured(
    rec: &mut dyn Records,
    at: &Stamp<'_>,
    mut row: TaskRow,
    agent_id: &str,
    config: Option<Vec<u8>>,
) -> Result<TaskRow, Halt> {
    let config = config.map(crate::relay::RawBytes::from);
    if !is_caller(at.caller) {
        return Err(Halt::Failed("no caller to hold the task under".into()));
    }
    if row.principal != at.caller {
        row.principal.clear();
        row.principal.push_str(at.caller);
    }
    for _ in 0..TRIES {
        let key = task_key(at.caller, &row.task_id);
        let chain = observe(rec, &key)?;
        if rec.get(KIND_TASK, &key)?.is_some() {
            // TODO(cold): the refusal names the task that already exists
            let words = format!("task `{}` already exists", row.task_id);
            return Err(Halt::Failed(words));
        }
        // The submitted event (chain position 1, stamped at the row's creation) and the delegated
        // one (position 2): only their framed bytes are written.
        let submitted = event_suffix(&row, EV_SUBMITTED, row.created_at);
        let mut next = row.clone();
        next.agent_id = agent_id.to_string();
        next.updated_at = at.now;
        let delegated = event_suffix(&next, EV_DELEGATED, at.now);
        let next = HeldTask {
            row: next,
            next_seq: 3,
            release_owed: false,
        };
        let mut writes = vec![
            Write {
                kind: KIND_TASK,
                key: key.clone(),
                value: encode(&next)?,
            },
            Write {
                kind: KIND_TASK_EVENT,
                key: key.clone(),
                value: submitted,
            },
            Write {
                kind: KIND_TASK_EVENT,
                key: key.clone(),
                value: delegated,
            },
        ];
        let mut predicates = vec![Predicate {
            kind: KIND_TASK,
            key: key.clone(),
            expected: None,
        }];
        if let Some(value) = config.as_deref() {
            let expected = rec.get(KIND_PUSH_CONFIG, &key)?;
            predicates.push(Predicate {
                kind: KIND_PUSH_CONFIG,
                key: key.clone(),
                expected,
            });
            writes.push(Write {
                kind: KIND_PUSH_CONFIG,
                key,
                value: value.to_vec(),
            });
        }
        if crate::task_quota::publish(rec, &predicates, &[chain], &writes)? {
            return Ok(next.row);
        }
    }
    // TODO(cold): the refusal names the task that kept changing under its open
    let words = format!("task `{}` kept changing under this open", row.task_id);
    Err(Halt::Failed(words))
}

/// What a change does to one held row: the new row and its event, `None` for nothing to do, or the
/// refusal's words.
pub type Planned = Result<Option<(TaskRow, &'static str)>, String>;

/// A change's plan over the held row.
pub type Plan<'p> = dyn FnMut(&TaskRow) -> Planned + 'p;

/// Change task `task` by `plan`: read exact bytes, plan and atomically compare/publish.
pub fn change(
    rec: &mut dyn Records,
    at: &Stamp<'_>,
    task: &str,
    plan: &mut Plan<'_>,
    _out: &mut Vec<Write>,
) -> Result<Option<TaskRow>, Halt> {
    change_configured(rec, at, task, plan, None)
}

/// Change a task and replace an optional inline config in one atomic publication.
pub(crate) fn change_configured(
    rec: &mut dyn Records,
    at: &Stamp<'_>,
    task: &str,
    plan: &mut Plan<'_>,
    config: Option<&[u8]>,
) -> Result<Option<TaskRow>, Halt> {
    change_owed(rec, at, task, plan, config, false)
}

/// [`change`] as a DEFERRED RELEASE: the planned row is written with
/// [`HeldTask::release_owed`] set, so a terminal transition changes neither counter and takes no
/// lane; [`drain_owed`] publishes the release later.
pub fn change_deferred(
    rec: &mut dyn Records,
    at: &Stamp<'_>,
    task: &str,
    plan: &mut Plan<'_>,
) -> Result<Option<TaskRow>, Halt> {
    change_owed(rec, at, task, plan, None, true)
}

fn change_owed(
    rec: &mut dyn Records,
    at: &Stamp<'_>,
    task: &str,
    plan: &mut Plan<'_>,
    config: Option<&[u8]>,
    release_owed: bool,
) -> Result<Option<TaskRow>, Halt> {
    let mut original_chain = None;
    for attempt in 0..TRIES {
        if !is_caller(at.caller) {
            return Err(no_such_task(task));
        }
        let key = task_key(at.caller, task);
        let chain = observe(rec, &key)?;
        if original_chain.is_none() {
            original_chain = Some(chain.clone());
        }
        let raw = rec.get(KIND_TASK, &task_key(at.caller, task))?;
        let Some(held) = raw
            .as_deref()
            .and_then(decode)
            .filter(|h| !expired(&h.row, at.now))
        else {
            return Err(no_such_task(task));
        };
        let Some((row, kind)) = plan(&held.row).map_err(Halt::Failed)? else {
            if attempt == 0 {
                return Ok(None);
            }
            // A prior conditional conflict still owes publication authority. A fresh
            // observation alone cannot authorize this no-op's reply at the host.
            if held.row.task_id != task
                || held.row.principal != at.caller
                || original_chain.as_ref() != Some(&chain)
            {
                return Err(Halt::Failed(
                    "task identity changed before read acknowledgement".into(),
                ));
            }
            let Some(raw) = raw else {
                return Err(Halt::Failed(
                    "task disappeared before read acknowledgement".into(),
                ));
            };
            if rec.publish_read_guard(
                &[Predicate {
                    kind: KIND_TASK,
                    key: key.clone(),
                    expected: Some(raw.clone()),
                }],
                &[chain],
                &[Write {
                    kind: KIND_TASK,
                    key,
                    value: raw,
                }],
            )? {
                return Ok(None);
            }
            continue;
        };
        if row.task_id != task || row.principal != held.row.principal {
            return Err(Halt::Failed(
                "a task change cannot change its identity".into(),
            ));
        }
        let config = config
            .map(|value| {
                rec.get(KIND_PUSH_CONFIG, &task_key(at.caller, task))
                    .map(|expected| (expected, value.to_vec()))
            })
            .transpose()?;
        // A deferred release writes the row with its release owed; a flagged row stays flagged.
        let held = HeldTask {
            release_owed: held.release_owed || release_owed,
            ..held
        };
        if commit(rec, at, &held, (raw, chain), row.clone(), kind, config)?.is_some() {
            return Ok(Some(row));
        }
    }
    // TODO(cold): the refusal names the task that kept changing under its write
    let words = format!("task `{task}` kept changing under this write");
    Err(Halt::Failed(words))
}

/// Guard a backend mapping against the exact live task and its original chain incarnation.
/// Republish the exact row bytes so the Store receives a supported nonempty transaction.
/// No event, quota grant or state transition is created; the journal owns the mapping.
pub(crate) fn guard_backend(rec: &mut dyn Records, at: &Stamp<'_>, task: &str) -> Result<(), Halt> {
    if !is_caller(at.caller) {
        return Err(Halt::Failed("no caller to hold the task under".into()));
    }
    let key = task_key(at.caller, task);
    for _ in attempts() {
        let chain = observe(rec, &key)?;
        let raw = rec
            .get(KIND_TASK, &key)?
            .ok_or_else(|| no_such_task(task))?;
        let held = decode(&raw).filter(|held| {
            !expired(&held.row, at.now)
                && held.row.task_id == task
                && held.row.principal == at.caller
        });
        if held.is_none() {
            return Err(no_such_task(task));
        }
        if rec.publish(
            &[Predicate {
                kind: KIND_TASK,
                key: key.clone(),
                expected: Some(raw.clone()),
            }],
            &[chain],
            &[Write {
                kind: KIND_TASK,
                key: key.clone(),
                value: raw,
            }],
        )? {
            return Ok(());
        }
    }
    // TODO(cold): the refusal names the task that kept changing under its publication
    let words = format!("task `{task}` kept changing under backend publication");
    Err(Halt::Failed(words))
}

/// TRANSITION task `task` to `to`, with the event the move names.
pub fn transition(
    rec: &mut dyn Records,
    at: &Stamp<'_>,
    task: &str,
    to: TaskState,
    out: &mut Vec<Write>,
) -> Result<Option<TaskRow>, Halt> {
    let mut plan = |row: &TaskRow| -> Planned { plan_transition(to, at.now)(row).map(Some) };
    change(rec, at, task, &mut plan, out)
}

/// ADVANCE the artifact cursor by one chunk, with a `task.artifact` event, per relayed artifact
/// event, counted on from where the task left off (a resumed stream does not count from zero).
pub fn bump_cursor(
    rec: &mut dyn Records,
    at: &Stamp<'_>,
    task: &str,
    out: &mut Vec<Write>,
) -> Result<Option<TaskRow>, Halt> {
    let mut plan = |row: &TaskRow| -> Planned {
        let mut next = row.clone();
        next.artifact_cursor = row.artifact_cursor.saturating_add(1);
        next.updated_at = at.now;
        Ok(Some((next, EV_ARTIFACT)))
    };
    change(rec, at, task, &mut plan, out)
}

/// RECORD one push delivery outcome `kind` on the task's chain; the row itself is unchanged.
pub fn record_push_delivery(
    rec: &mut dyn Records,
    at: &Stamp<'_>,
    task: &str,
    kind: &'static str,
    out: &mut Vec<Write>,
) -> Result<(), Halt> {
    let mut plan = |row: &TaskRow| -> Planned { Ok(Some((row.clone(), kind))) };
    change(rec, at, task, &mut plan, out).map(|_| ())
}

/// THE RETENTION SWEEP at `now`, the plane's own purge of the task kind under its rule
/// ([`retention_of`]`(KIND_TASK)`, [`crate::records::Retention::TerminalOnly`]: busbar dev's tail
/// declares no retention, so the plane holds it), over the TERMINAL tasks this instance holds and
/// no others: one past its window is tombstoned with its events and its push config; while
/// more than [`MAX_RETAINED`] terminal ones are held, the oldest go too.
pub fn retention_sweep(
    rec: &mut dyn Records,
    now: u64,
    budget: usize,
    _out: &mut Vec<Write>,
) -> Result<usize, Halt> {
    let rule = retention_of(KIND_TASK);
    if budget == 0 {
        return Ok(0);
    }
    let mut held: Vec<(String, HeldTask, RawBytes)> = Vec::new();
    let mut owed: Vec<(String, RawBytes)> = Vec::new();
    let mut kept = 0usize;
    let listed: Vec<_> = rec
        .list(KIND_TASK, "")?
        .into_iter()
        .map(|(key, bytes)| (key, RawBytes::from(bytes)))
        .collect();
    for (key, bytes) in listed {
        let Some(candidate) = decode(&bytes) else {
            return Err(Halt::Failed(
                "unreadable task record during retention".into(),
            ));
        };
        let Some((caller, _)) = key.split_once('/') else {
            return Err(Halt::Failed(
                "invalid task record key during retention".into(),
            ));
        };
        if !is_caller(caller) || key != task_key(caller, &candidate.row.task_id) {
            return Err(Halt::Failed(
                "task record identity mismatch during retention".into(),
            ));
        }
        if candidate.release_owed {
            if owed.len() < budget {
                owed.push((key, bytes));
            }
            continue;
        }
        if !rule.reaches(terminal(&candidate.row.state)) {
            continue;
        }
        kept += 1;
        let position = held.partition_point(|(_, prior, _)| {
            (prior.row.updated_at, &prior.row.task_id)
                <= (candidate.row.updated_at, &candidate.row.task_id)
        });
        if position < budget {
            held.insert(position, (key, candidate, bytes));
            if held.len() > budget {
                held.pop();
            }
        }
    }
    let mut touched = 0usize;
    for (key, candidate, expected) in &held {
        let row = &candidate.row;
        if touched < budget && (kept > MAX_RETAINED || expired(row, now)) {
            let chain = observe(rec, key)?;

            let current = rec.get(KIND_TASK, key)?.map(RawBytes::from);
            if current.as_deref() != Some(expected.as_slice())
                || !forget(rec, key, expected, chain)?
            {
                continue;
            }
            kept -= 1;
            touched += 1;
        }
    }
    drain_listed(rec, owed)?;
    Ok(touched)
}

/// DRAIN DEFERRED RELEASES: list the task kind once and, for up to `budget` rows with
/// [`HeldTask::release_owed`], publish the same row with the flag cleared. The listed bytes are
/// the row's predicate and the release is its `-1`, in one commit; whatever the receipt, the next
/// drain re-reads and acts only on a row still flagged, so a release is never applied twice.
/// Answers how many releases applied.
pub fn drain_owed(rec: &mut dyn Records, budget: usize) -> Result<usize, Halt> {
    if budget == 0 {
        return Ok(0);
    }
    let mut owed: Vec<(String, RawBytes)> = Vec::new();
    for (key, bytes) in rec.list(KIND_TASK, "")? {
        let bytes = RawBytes::from(bytes);
        if owed.len() < budget && decode(&bytes).is_some_and(|held| held.release_owed) {
            owed.push((key, bytes));
        }
    }
    drain_listed(rec, owed)
}

/// Publish each listed flagged row's release.
fn drain_listed(rec: &mut dyn Records, owed: Vec<(String, RawBytes)>) -> Result<usize, Halt> {
    let mut applied = 0usize;
    for (key, expected) in owed {
        let Some(mut held) = decode(&expected) else {
            continue;
        };
        held.release_owed = false;
        let chain = observe(rec, &key)?;
        let write = Write {
            kind: KIND_TASK,
            key: key.clone(),
            value: encode(&held)?,
        };
        if crate::task_quota::publish(
            rec,
            &[Predicate {
                kind: KIND_TASK,
                key,
                expected: Some(expected.into_vec()),
            }],
            &[chain],
            &[write],
        )? {
            applied += 1;
        }
    }
    Ok(applied)
}

/// Tombstone `caller`'s task `task`, its push config, and its events (the chain dropped whole).
fn forget(
    rec: &mut dyn Records,
    key: &str,
    expected: &[u8],
    chain: ChainLife,
) -> Result<bool, Halt> {
    let writes = [KIND_TASK_EVENT, KIND_TASK, KIND_PUSH_CONFIG].map(|kind| Write {
        kind,
        key: key.to_string(),
        value: Vec::new(),
    });
    crate::task_quota::publish(
        rec,
        &[Predicate {
            kind: KIND_TASK,
            key: key.to_string(),
            expected: Some(expected.to_vec()),
        }],
        &[chain],
        &writes,
    )
}

/// Atomically replace or delete a config only while its task still has the exact observed row.
pub(crate) fn write_config(
    rec: &mut dyn Records,
    at: &Stamp<'_>,
    task: &str,
    expected: Option<Vec<u8>>,
    value: Vec<u8>,
) -> Result<bool, Halt> {
    let expected = expected.map(crate::relay::RawBytes::from);
    let value = crate::relay::RawBytes::from(value);
    if !is_caller(at.caller) {
        return Err(Halt::Failed("no caller to hold the task under".into()));
    }
    let key = task_key(at.caller, task);
    let chain = observe(rec, &key)?;
    let raw = rec.get(KIND_TASK, &key)?;
    if raw
        .as_deref()
        .and_then(decode)
        .filter(|held| !expired(&held.row, at.now))
        .is_none()
    {
        return Err(no_such_task(task));
    }
    crate::task_quota::publish(
        rec,
        &[
            Predicate {
                kind: KIND_TASK,
                key: key.clone(),
                expected: raw,
            },
            Predicate {
                kind: KIND_PUSH_CONFIG,
                key: key.clone(),
                expected: expected.map(crate::relay::RawBytes::into_vec),
            },
        ],
        &[chain],
        &[Write {
            kind: KIND_PUSH_CONFIG,
            key,
            value: value.into_vec(),
        }],
    )
}

/// The existing bounded conflict retry policy for task and config writers.
pub(crate) const fn attempts() -> std::ops::Range<usize> {
    0..TRIES
}

#[cfg(test)]
#[path = "tests/tasks.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "tests/record_raw_custody.rs"]
mod raw_custody_tests;
