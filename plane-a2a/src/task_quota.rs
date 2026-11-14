// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Durable active-task admission, in the same conditional transaction as each task change.
//!
//! Initializing a fresh store requires the host's instance/store-bound cold bootstrap receipt.
//! Unsupported or unattested hosts refuse initialization. Reloading a generation is not that
//! barrier. Existing task-owned records or principal quota metadata without a ready gate are
//! inconsistent state, never input to a quota reconstruction. An interrupted empty-store
//! initialization may resume under the same durable gate; ready current-format stores restart
//! directly from their persisted quota state.

// busbar:request-path
#![cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]

use serde::{Deserialize, Serialize};

use crate::records::{KIND_PUSH_CONFIG, KIND_TASK, KIND_TASK_EVENT, KIND_TASK_QUOTA};
use crate::tasks::{ChainLife, Halt, HeldTask, Predicate, Records, Write};

/// The fixed active-task bound, for both one instance and one principal.
pub(crate) const MAX_ACTIVE: u64 = 4096;
/// Public-safe refusal words for exhausted durable active-task capacity.
pub(crate) const CAPACITY_REFUSAL: &str = "active task capacity reached";
const GLOBAL: &str = "active/v1";
const VERSION: u8 = 1;
const EPOCH: u64 = 1;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Gate {
    version: u8,
    epoch: u64,
    // None is the durable writer barrier. Some is the complete active count.
    active: Option<u64>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Count {
    version: u8,
    epoch: u64,
    active: u64,
}

fn failed() -> Halt {
    Halt::Failed("active task quota is unavailable or inconsistent".into())
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>, Halt> {
    let bytes = serde_json::to_vec(value).map_err(|_| failed())?;
    if bytes.len() > busbar_contract::bounded::MAX_RECORD_BYTES {
        return Err(failed());
    }
    Ok(bytes)
}

fn principal_key(epoch: u64, principal: &str) -> String {
    format!("{epoch}/{principal}")
}

fn task(bytes: &[u8], key: &str) -> Result<HeldTask, Halt> {
    let held: HeldTask = crate::request_json::from_slice(bytes).map_err(|_| failed())?;
    crate::a2a::task::readable_row(&held.row).map_err(|_| failed())?;
    if !crate::tasks::is_caller(&held.row.principal)
        || crate::tasks::task_key(&held.row.principal, &held.row.task_id) != key
        || held.next_seq == 0
    {
        return Err(failed());
    }
    Ok(held)
}

/// Whether `held` counts against the quota: an active task, or a terminal one whose release is
/// still owed ([`HeldTask::release_owed`], drained by [`crate::tasks::drain_owed`]).
fn active(held: &HeldTask) -> bool {
    // task() has already validated this closed-domain token.
    held.release_owed
        || !crate::a2a::task::TaskState::parse(&held.row.state)
            .expect("validated task state")
            .is_terminal()
}

fn gate_predicate(bytes: Vec<u8>) -> Predicate {
    Predicate {
        kind: KIND_TASK_QUOTA,
        key: GLOBAL.into(),
        expected: Some(bytes),
    }
}

/// Initialization never reconstructs quota from task-owned state, even terminal rows. If a
/// concurrent initializer has advanced the gate, retry instead of mistaking its valid rows for
/// corruption. A listing failure is never evidence of emptiness.
fn initialization_empty(rec: &mut dyn Records, expected: Option<&[u8]>) -> Result<bool, Halt> {
    for kind in [
        KIND_TASK_QUOTA,
        KIND_TASK,
        KIND_TASK_EVENT,
        KIND_PUSH_CONFIG,
    ] {
        let listed = crate::proto::custody::Guard::new(rec.list(kind, "")?);
        let populated = listed
            .iter()
            .any(|(key, _)| kind != KIND_TASK_QUOTA || expected.is_none() || key != GLOBAL);
        if populated {
            if rec.get(KIND_TASK_QUOTA, GLOBAL)?.as_deref() != expected {
                return Ok(false);
            }
            return Err(failed());
        }
    }
    Ok(true)
}

/// Finish only an empty initialization, guarded by the exact durable initializing bytes.
fn bootstrap(rec: &mut dyn Records, gate: &Gate, bytes: Vec<u8>) -> Result<bool, Halt> {
    if !initialization_empty(rec, Some(&bytes))? {
        return Ok(false);
    }
    rec.publish(
        &[gate_predicate(bytes)],
        &[],
        &[Write {
            kind: KIND_TASK_QUOTA,
            key: GLOBAL.into(),
            value: encode(&Gate {
                active: Some(0),
                ..gate.clone()
            })?,
        }],
    )
}

fn ready(rec: &mut dyn Records) -> Result<(Gate, Vec<u8>), Halt> {
    for _ in crate::tasks::attempts() {
        let raw = rec.get(KIND_TASK_QUOTA, GLOBAL)?;
        let (gate, bytes) = if let Some(bytes) = raw {
            let gate: Gate = crate::request_json::from_slice(&bytes).map_err(|_| failed())?;
            if gate.version != VERSION || gate.epoch != EPOCH {
                return Err(failed());
            }
            if gate.active.is_some() {
                return Ok((gate, bytes));
            }
            if !rec.quota_bootstrap_allowed()? {
                return Err(failed());
            }
            (gate, bytes)
        } else {
            if !rec.quota_bootstrap_allowed()? {
                return Err(failed());
            }
            if !initialization_empty(rec, None)? {
                continue;
            }
            let gate = Gate {
                version: VERSION,
                epoch: EPOCH,
                active: None,
            };
            let bytes = encode(&gate)?;
            if !rec.publish(
                &[Predicate {
                    kind: KIND_TASK_QUOTA,
                    key: GLOBAL.into(),
                    expected: None,
                }],
                &[],
                &[Write {
                    kind: KIND_TASK_QUOTA,
                    key: GLOBAL.into(),
                    value: bytes.clone(),
                }],
            )? {
                continue;
            }
            (gate, bytes)
        };
        if bootstrap(rec, &gate, bytes)? {
            // Read again on a fresh replay handle: another admitted transaction may already
            // have changed the ready count after the activation receipt.
            continue;
        }
    }
    Err(failed())
}

/// Initialize or validate the durable gate during the instance's ticketed READY crossing.
/// This uses the same exact observations and conditional transactions as task admission.
pub(crate) fn initialize(rec: &mut dyn Records) -> Result<(), Halt> {
    ready(rec).map(|_| ())
}

/// Publish a task/config change with its durable admission or release. Replay retains every
/// metadata read and exact transaction through the existing Records implementation.
pub(crate) fn publish(
    rec: &mut dyn Records,
    predicates: &[Predicate],
    chains: &[ChainLife],
    writes: &[Write],
) -> Result<bool, Halt> {
    let mut changed = writes.iter().filter(|write| write.kind == KIND_TASK);
    let row = changed.next();
    if changed.next().is_some() {
        return Err(failed());
    }
    if row.is_none() && !writes.iter().any(|write| write.kind == KIND_PUSH_CONFIG) {
        return Err(failed());
    }
    let mutation = row
        .map(|write| -> Result<_, Halt> {
            let mut observed = predicates
                .iter()
                .filter(|p| p.kind == KIND_TASK && p.key == write.key);
            let observed = observed.next().ok_or_else(failed)?;
            let mut before = observed
                .expected
                .as_deref()
                .map(|bytes| task(bytes, &write.key))
                .transpose()?;
            let mut after = (!write.value.is_empty())
                .then(|| task(&write.value, &write.key))
                .transpose()?;
            if let (Some(before), Some(after)) = (&before, &after) {
                if before.row.principal != after.row.principal {
                    return Err(failed());
                }
            }
            let (was, is) = (
                before.as_ref().is_some_and(active),
                after.as_ref().is_some_and(active),
            );
            // The decoded row is this closure's own: its principal moves out, not copied.
            let principal = std::mem::take(
                &mut after
                    .as_mut()
                    .or(before.as_mut())
                    .ok_or_else(failed)?
                    .row
                    .principal,
            );
            Ok((principal, was, is))
        })
        .transpose()?;
    // Only a counter change takes the lane, before any quota read. A write that changes neither
    // counter takes no lane and guards no shared row: the gate never returns from `Some` to
    // `None`, so `ready()` alone still refuses an uninitialised store.
    let Some((principal, before, after)) = mutation.filter(|(_, before, after)| before != after)
    else {
        ready(rec)?;
        return rec.publish(predicates, chains, writes);
    };
    let lane = rec.quota_lane()?;
    let published = counted(
        rec,
        predicates,
        chains,
        writes,
        (principal.as_str(), before, after),
    );
    if matches!(published, Err(Halt::Pending)) {
        lane.pend();
    }
    published
}

/// The counter-changing publication, inside the quota lane: fresh gate and principal reads, then
/// one atomic transaction guarded by both.
fn counted(
    rec: &mut dyn Records,
    predicates: &[Predicate],
    chains: &[ChainLife],
    writes: &[Write],
    (principal, before, after): (&str, bool, bool),
) -> Result<bool, Halt> {
    let mut mixed_reads = crate::tasks::attempts();
    loop {
        let (gate, gate_bytes) = ready(rec)?;
        let total = gate.active.ok_or_else(failed)?;
        let mut guarded = predicates.to_vec();
        let mut mutations = writes.to_vec();
        guarded.push(gate_predicate(gate_bytes));
        if let Some((principal, before, after)) = &mutation {
            let key = principal_key(gate.epoch, principal);
            let raw = rec.get(KIND_TASK_QUOTA, &key)?;
            let count = match raw.as_deref() {
                Some(bytes) => {
                    let count: Count =
                        crate::request_json::from_slice(bytes).map_err(|_| failed())?;
                    if count.version != VERSION || count.epoch != gate.epoch {
                        return Err(failed());
                    }
                    count.active
                }
                None => 0,
            };
            if count > total || (before && (count == 0 || total == 0)) {
                // These independent reads may straddle another valid publication. Never call
                // that corruption or release from a mixed snapshot. A persistent mismatch
                // fails closed as a conflict, letting the caller replan its task as well.
                let _ = mixed_reads.next();
                if mixed_reads.is_empty() {
                    return Ok(false);
                }
                continue;
            }
            let adjust = |value: u64| {
                value
                    .checked_sub(u64::from(before))
                    .and_then(|value| value.checked_add(u64::from(after)))
                    .ok_or_else(failed)
            };
            let next_total = adjust(total)?;
            let next_count = adjust(count)?;
            if !before && after && (next_total > MAX_ACTIVE || next_count > MAX_ACTIVE) {
                return Err(Halt::Failed(CAPACITY_REFUSAL.into()));
            }
            guarded.push(Predicate {
                kind: KIND_TASK_QUOTA,
                key: key.clone(),
                expected: raw,
            });
            mutations.push(Write {
                kind: KIND_TASK_QUOTA,
                key,
                value: if next_count == 0 {
                    Vec::new()
                } else {
                    encode(&Count {
                        version: VERSION,
                        epoch: gate.epoch,
                        active: next_count,
                    })?
                },
            });
            mutations.push(Write {
                kind: KIND_TASK_QUOTA,
                key: GLOBAL.into(),
                value: encode(&Gate {
                    active: Some(next_total),
                    ..gate
                })?,
            });
        }
        if rec.publish(&guarded, chains, &mutations)? {
            return Ok(true);
        }
        // A shared quota conflict is not a change to this task. Recheck the entire original
        // plan before spending another quota attempt; a task/config/life change still belongs
        // to the task planner. Every retry retains all predicates in the atomic transaction.
        for predicate in predicates {
            let current = rec
                .get(predicate.kind, &predicate.key)?
                .map(crate::relay::RawBytes::from);
            if current.as_deref() != predicate.expected.as_deref() {
                return Ok(false);
            }
        }
        for chain in chains {
            if rec.observe_chain_life(chain.kind, &chain.scope)? != chain.expected {
                return Ok(false);
            }
        }
        if !rec.retry_quota()? {
            return Ok(false);
        }
    }
}

/// How long the lane's head may hold it: the quota retry budget plus one store round trip.
pub(crate) const LANE_HEAD_NS: u64 = 1_500_000_000;
/// How long a ticket may wait in the lane before its counter change fails.
pub(crate) const LANE_WAIT_NS: u64 = 3_000_000_000;

/// The host reach the lane needs outside any one call: the clock a hand-off stamps the new head's
/// deadline with, and the wake that re-runs a ticket.
pub(crate) trait LaneHost: Send + Sync {
    /// The monotonic clock, read on `ticket`; `None` when it does not answer.
    fn now_ns(&self, ticket: Ticket) -> Option<u64>;
    /// Wake `ticket`, so its op runs again.
    fn wake(&self, ticket: Ticket);
}

/// What [`QuotaLane::enter`] decided for one ticket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Entry {
    /// The ticket holds the lane.
    Admitted,
    /// The ticket waits behind the head.
    Queued,
    /// The ticket waited past its deadline.
    TimedOut,
}

#[derive(Debug, Default)]
struct LaneState {
    /// The ticket holding the lane, and when it may be evicted.
    head: Option<(Ticket, u64)>,
    /// The tickets waiting, first in first out, each with its wait deadline.
    waiters: VecDeque<(Ticket, u64)>,
    /// Waiters a tick found past their deadline, woken to fail their wait.
    timed_out: Vec<Ticket>,
    /// The latest clock reading the lane saw, for a hand-off the clock did not answer.
    seen_ns: u64,
}

/// THE INSTANCE'S QUOTA LANE: one counter change at a time, FIFO without barging. Plane memory
/// only; the durable CAS still guards every change across nodes.
#[derive(Default)]
pub(crate) struct QuotaLane {
    state: Mutex<LaneState>,
    host: Mutex<Option<Arc<dyn LaneHost>>>,
}

impl std::fmt::Debug for QuotaLane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuotaLane")
            .field("state", &*self.lock())
            .finish_non_exhaustive()
    }
}

impl QuotaLane {
    fn lock(&self) -> std::sync::MutexGuard<'_, LaneState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn host(&self) -> Option<Arc<dyn LaneHost>> {
        self.host
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The host reach hand-offs and evictions use.
    pub(crate) fn attach(&self, host: Arc<dyn LaneHost>) {
        *self.host.lock().unwrap_or_else(PoisonError::into_inner) = Some(host);
    }

    /// Admit `ticket` at `now_ns`: the head only when the lane is empty (no head and no waiters),
    /// else queued once behind the others. A waiter past its deadline fails its wait; a head past
    /// its deadline is evicted first.
    pub(crate) fn enter(&self, ticket: Ticket, now_ns: u64) -> Entry {
        let (entry, woken) = {
            let mut s = self.lock();
            s.seen_ns = s.seen_ns.max(now_ns);
            if let Some(at) = s.timed_out.iter().position(|t| *t == ticket) {
                s.timed_out.swap_remove(at);
                return Entry::TimedOut;
            }
            if let Some(at) = s.waiters.iter().position(|(t, _)| *t == ticket) {
                if s.waiters[at].1 <= now_ns {
                    s.waiters.remove(at);
                    return Entry::TimedOut;
                }
            }
            let mut woken = None;
            if s.head
                .is_some_and(|(head, until)| head != ticket && until <= now_ns)
            {
                woken = Self::hand_off(&mut s, now_ns);
            }
            let entry = if s.head.is_some_and(|(head, _)| head == ticket) {
                Entry::Admitted
            } else if s.waiters.iter().any(|(t, _)| *t == ticket) {
                Entry::Queued
            } else if s.head.is_none() && s.waiters.is_empty() {
                s.head = Some((ticket, now_ns.saturating_add(LANE_HEAD_NS)));
                Entry::Admitted
            } else {
                s.waiters
                    .push_back((ticket, now_ns.saturating_add(LANE_WAIT_NS)));
                Entry::Queued
            };
            (entry, woken)
        };
        self.wake(woken.into_iter());
        entry
    }

    /// The only way the head changes: the first waiter becomes the head with a fresh deadline.
    fn hand_off(s: &mut LaneState, now_ns: u64) -> Option<Ticket> {
        s.head = s
            .waiters
            .pop_front()
            .map(|(ticket, _)| (ticket, now_ns.saturating_add(LANE_HEAD_NS)));
        s.head.map(|(ticket, _)| ticket)
    }

    fn wake(&self, woken: impl Iterator<Item = Ticket>) {
        let mut woken = woken.peekable();
        if woken.peek().is_none() {
            return;
        }
        if let Some(host) = self.host() {
            for ticket in woken {
                host.wake(ticket);
            }
        }
    }

    /// `ticket` left the lane: hand off only when it still holds the head, so an evicted ticket
    /// that finishes later never releases another's head.
    pub(crate) fn release(&self, ticket: Ticket) {
        let now = self.host().and_then(|host| host.now_ns(ticket));
        let woken = {
            let mut s = self.lock();
            let now = now.unwrap_or(s.seen_ns).max(s.seen_ns);
            s.seen_ns = now;
            if s.head.is_some_and(|(head, _)| head == ticket) {
                Self::hand_off(&mut s, now)
            } else {
                None
            }
        };
        self.wake(woken.into_iter());
    }

    /// A cancelled ticket leaves the lane, whether it waits or holds it.
    pub(crate) fn abandon(&self, ticket: Ticket) {
        let now = self.host().and_then(|host| host.now_ns(ticket));
        let woken = {
            let mut s = self.lock();
            let now = now.unwrap_or(s.seen_ns).max(s.seen_ns);
            s.seen_ns = now;
            s.waiters.retain(|(t, _)| *t != ticket);
            s.timed_out.retain(|t| *t != ticket);
            if s.head.is_some_and(|(head, _)| head == ticket) {
                Self::hand_off(&mut s, now)
            } else {
                None
            }
        };
        self.wake(woken.into_iter());
    }

    /// TICK at `now_ns`: every waiter past its deadline leaves the queue and is woken to fail its
    /// wait; then a head past its deadline is evicted (it keeps its journal latch and finishes
    /// unserialised) and the next waiter takes the lane.
    pub(crate) fn tick(&self, now_ns: u64) {
        let woken: Vec<Ticket> = {
            let mut s = self.lock();
            s.seen_ns = s.seen_ns.max(now_ns);
            let mut woken = Vec::new();
            let mut waiting = VecDeque::with_capacity(s.waiters.len());
            for (ticket, until) in std::mem::take(&mut s.waiters) {
                if until <= now_ns {
                    s.timed_out.push(ticket);
                    woken.push(ticket);
                } else {
                    waiting.push_back((ticket, until));
                }
            }
            s.waiters = waiting;
            if s.head.is_some_and(|(_, until)| until <= now_ns) {
                woken.extend(Self::hand_off(&mut s, now_ns));
            }
            woken
        };
        self.wake(woken.into_iter());
    }

    /// The earliest lane deadline, for the next tick; `None` when the lane is empty.
    pub(crate) fn next_deadline_ns(&self) -> Option<u64> {
        let s = self.lock();
        s.head
            .iter()
            .map(|(_, until)| *until)
            .chain(s.waiters.iter().map(|(_, until)| *until))
            .min()
    }

    /// The ticket holding the lane.
    #[cfg(test)]
    pub(crate) fn head(&self) -> Option<Ticket> {
        self.lock().head.map(|(ticket, _)| ticket)
    }
}

/// A counter change's hold on the lane: released on every exit of the publication except
/// PENDING, including an unwinding panic.
#[must_use]
pub(crate) struct LaneHeld(Option<(Arc<QuotaLane>, Ticket)>);

impl LaneHeld {
    /// No lane: the adapter serialises nothing.
    pub(crate) const fn none() -> Self {
        Self(None)
    }

    /// `ticket`'s hold on `lane`.
    pub(crate) fn held(lane: Arc<QuotaLane>, ticket: Ticket) -> Self {
        Self(Some((lane, ticket)))
    }

    /// The publication pends: the hold survives until the ticket runs again.
    pub(crate) fn pend(mut self) {
        self.0 = None;
    }
}

impl Drop for LaneHeld {
    fn drop(&mut self) {
        if let Some((lane, ticket)) = self.0.take() {
            lane.release(ticket);
        }
    }
}
