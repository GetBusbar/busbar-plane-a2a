// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `health` admin verb: does every task's event chain hold up (IF 8.6 / 12.5, WBS P r12 (d), C-PLANE-CHAIN).
//!
//! 1.5.5 read the `task_event` chains of the tasks it held when an instance opened and reported a break or a chain
//! cut short at its end (`tasks.rs` `restore`, BUSBAR-2030). A MIN-3 plane has no records at open, so the same
//! read is an operator verb. It lists the tasks the request's subject holds (`LOOKUP` `LK_PREFIX`) and asks
//! for indexed `CHAIN_STATE` in batches of `LK_CHAIN` lookups. Core verifies each chain up to its observed
//! head or first break even with a zero hit limit. A nonzero `broken_at` gives the first missing or invalid
//! entry. When it equals `len` the break is at the tail, with the cause unavailable through the ABI.

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::plane::{self, tag, ChainState, LookupHit, LookupRec};
use busbar_plugin_abi::records::{Records, Writer};

use crate::task;

/// The most tasks one health read lists.
pub(crate) const TASKS_MAX: u32 = 256;
/// The most chain lookups in one answer (at most 17 rounds including the listing).
const CHAIN_BATCH: usize = 16;
/// The audit action of the verb.
pub(crate) const AUDIT_ACTION: &str = "a2a.health";

/// The key prefix of the task records.
const TASK_PREFIX: &str = "task/";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Phase {
    #[default]
    Listing,
    Reading,
}

#[derive(Clone, Copy)]
enum Slot {
    Missing,
    Valid(ChainState),
    Invalid,
}

/// One chain core could not vouch for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Break {
    pub task: String,
    pub len: u64,
    pub broken_at: u64,
}

impl Break {
    /// The chain's first unverified entry is the last one at the observed head.
    fn break_at_tail(&self) -> bool {
        self.broken_at == self.len
    }
}

/// A health read in progress (one per admin request).
#[derive(Debug, Default)]
pub(crate) struct Health {
    phase: Phase,
    tasks: Vec<String>,
    truncated: bool,
    cursor: usize,
    intact: usize,
    breaks: Vec<Break>,
    unread: Vec<String>,
}

impl Health {
    /// Begin: ask core for the tasks the caller holds and one extra hit to detect truncation.
    pub(crate) fn start<W: Writer>(out: &mut W) -> Result<Health, Fail> {
        out.put_pod_tail(
            tag::LOOKUP,
            &LookupRec {
                flags: plane::LK_PREFIX | plane::LK_CALLER,
                limit: TASKS_MAX + 1,
            },
            TASK_PREFIX.as_bytes(),
        )?;
        Ok(Health::default())
    }

    /// Take core's lookup answer and ask for the next batch or return the finished report.
    pub(crate) fn step<W: Writer>(
        &mut self,
        bytes: &[u8],
        out: &mut W,
    ) -> Result<Option<Vec<u8>>, Fail> {
        match self.phase {
            Phase::Listing => {
                let mut hits = 0u32;
                for rec in Records::new(bytes).flatten() {
                    if rec.tag != tag::LOOKUP_HIT {
                        continue;
                    }
                    if hits == TASKS_MAX {
                        self.truncated = true;
                        break;
                    }
                    hits += 1;
                    if let Ok((head, tail)) = rec.pod_tail::<LookupHit>() {
                        let key = usize::try_from(head.key_len)
                            .ok()
                            .and_then(|n| tail.get(..n))
                            .map(String::from_utf8_lossy);
                        if let Some(id) = key.as_deref().and_then(|k| k.strip_prefix(TASK_PREFIX)) {
                            self.tasks.push(id.to_owned());
                        }
                    }
                }
                self.tasks.sort();
                self.tasks.dedup();
                self.phase = Phase::Reading;
            }
            Phase::Reading => self.fold_batch(bytes),
        }
        if self.cursor == self.tasks.len() {
            return Ok(Some(self.report()));
        }
        for task in &self.tasks[self.cursor..self.batch_end()] {
            let mut tail = task::chain_key(task).into_bytes();
            tail.extend_from_slice(&0u64.to_le_bytes()); // after
            out.put_pod_tail(
                tag::LOOKUP,
                &LookupRec {
                    flags: plane::LK_CALLER | plane::LK_CHAIN,
                    limit: 0,
                },
                &tail,
            )?;
        }
        Ok(None)
    }

    fn batch_end(&self) -> usize {
        (self.cursor + CHAIN_BATCH).min(self.tasks.len())
    }

    /// Match each state to its slot in the outstanding batch, then report in task order.
    fn fold_batch(&mut self, bytes: &[u8]) {
        let end = self.batch_end();
        let tasks = &self.tasks[self.cursor..end];
        let mut slots = [Slot::Missing; CHAIN_BATCH];
        let slots = &mut slots[..tasks.len()];
        for rec in Records::new(bytes).flatten() {
            if rec.tag != tag::CHAIN_STATE {
                continue;
            }
            // A malformed state can still identify the slot by its leading lookup index.
            let Some((index, _)) = rec.body.split_first_chunk::<4>() else {
                continue;
            };
            let Some(slot) = slots.get_mut(u32::from_le_bytes(*index) as usize) else {
                continue;
            };
            *slot = match rec.pod::<ChainState>() {
                Ok(state)
                    if matches!(slot, Slot::Missing)
                        && state._r == 0
                        && state.broken_at <= state.len =>
                {
                    Slot::Valid(state)
                }
                _ => Slot::Invalid,
            };
        }
        for (task, slot) in tasks.iter().zip(slots.iter()) {
            match slot {
                Slot::Valid(state) if state.broken_at == 0 => self.intact += 1,
                Slot::Valid(state) => self.breaks.push(Break {
                    task: task.clone(),
                    len: state.len,
                    broken_at: state.broken_at,
                }),
                Slot::Missing | Slot::Invalid => self.unread.push(task.clone()),
            }
        }
        self.cursor = end;
    }

    /// The answer: counts, then every chain core could not vouch for.
    fn report(&self) -> Vec<u8> {
        let quote = |s: &str| sonic_rs::to_string(s).unwrap_or_else(|_| "\"\"".to_owned());
        let breaks: Vec<String> = self
            .breaks
            .iter()
            .map(|b| {
                let break_at_tail = b.break_at_tail();
                format!(
                    r#"{{"task":{},"len":{},"broken_at":{},"break_at_tail":{break_at_tail},"missing_tail":{break_at_tail}}}"#,
                    quote(&b.task),
                    b.len,
                    b.broken_at
                )
            })
            .collect();
        let unread: Vec<String> = self.unread.iter().map(|t| quote(t)).collect();
        format!(
            r#"{{"healthy":{},"tasks":{},"intact":{},"truncated":{},"chain_breaks":[{}],"unread":[{}]}}"#,
            self.breaks.is_empty() && self.unread.is_empty(),
            self.tasks.len(),
            self.intact,
            self.truncated,
            breaks.join(","),
            unread.join(",")
        )
        .into_bytes()
    }
}
