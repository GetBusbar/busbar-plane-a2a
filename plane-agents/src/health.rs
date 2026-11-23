// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `health` admin verb: does every task's event chain hold up (IF 8.6 / 12.5, WBS P r12 (d), C-PLANE-CHAIN).
//!
//! 1.5.5 read the `task_event` chains of the tasks it held when an instance opened and reported a break or a chain
//! cut short at its end (`tasks.rs` `restore`, BUSBAR-2030). A MIN-3 plane has no records at open, so the same
//! read is an operator verb: it lists the tasks the request's subject holds (`LOOKUP` `LK_PREFIX`), pages each
//! task's chain with `LOOKUP` `LK_CHAIN` (`after`/`limit`) and reports what core's `CHAIN_STATE` says: `len` and
//! `broken_at` (0 = intact; else the first entry that failed verification or is missing, a missing tail included,
//! which is `broken_at == len`). Core frames, links and verifies; the plane computes no hash (I12).

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::plane::{self, tag, ChainState, LookupHit, LookupRec};
use busbar_plugin_abi::records::{Records, Writer};

use crate::task;

/// The most tasks one health read lists.
pub(crate) const TASKS_MAX: u32 = 256;
/// The entries one chain LOOKUP asks for.
pub(crate) const PAGE: u32 = 100;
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

/// One chain core could not vouch for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Break {
    pub task: String,
    pub len: u64,
    pub broken_at: u64,
}

impl Break {
    /// The chain ends short: its last entry is the one missing.
    pub(crate) fn missing_tail(&self) -> bool {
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
    after: u64,
    /// The first chain length observed for the current task.
    through: Option<u64>,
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

    /// Take core's answer to the last LOOKUP. Asks the next one and returns None, or returns the finished
    /// report (the JSON the verb answers with).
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
            Phase::Reading => self.page(bytes),
        }
        match self.tasks.get(self.cursor) {
            Some(task) => {
                self.ask(task, out)?;
                Ok(None)
            }
            None => Ok(Some(self.report())),
        }
    }

    /// Ask for the next page of `task`'s chain.
    fn ask<W: Writer>(&self, task: &str, out: &mut W) -> Result<(), Fail> {
        let mut tail = task::chain_key(task).into_bytes();
        tail.extend_from_slice(&self.after.to_le_bytes());
        out.put_pod_tail(
            tag::LOOKUP,
            &LookupRec {
                flags: plane::LK_CALLER | plane::LK_CHAIN,
                limit: PAGE,
            },
            &tail,
        )?;
        Ok(())
    }

    /// Fold one chain page in: a break ends the task's read, a full page asks for the next one.
    fn page(&mut self, bytes: &[u8]) {
        let task = self.tasks.get(self.cursor).cloned().unwrap_or_default();
        let mut hits = 0u32;
        let mut last = self.after;
        let mut state: Option<ChainState> = None;
        for rec in Records::new(bytes).flatten() {
            match rec.tag {
                tag::LOOKUP_HIT => {
                    hits += 1;
                    if let Ok((head, tail)) = rec.pod_tail::<LookupHit>() {
                        let seq = usize::try_from(head.key_len)
                            .ok()
                            .and_then(|n| tail.get(..n))
                            .and_then(|key| key.len().checked_sub(8).map(|at| &key[at..]))
                            .and_then(|b| <[u8; 8]>::try_from(b).ok())
                            .map(u64::from_be_bytes);
                        if let Some(seq) = seq {
                            last = last.max(seq);
                        }
                    }
                }
                tag::CHAIN_STATE => state = rec.pod::<ChainState>().ok(),
                _ => {}
            }
        }
        let Some(state) = state else {
            self.unread.push(task);
            self.next_task();
            return;
        };
        let through = *self.through.get_or_insert(state.len);
        if state.broken_at != 0 {
            self.breaks.push(Break {
                task,
                len: state.len,
                broken_at: state.broken_at,
            });
            self.next_task();
        } else if hits >= PAGE && last > self.after && last < through {
            self.after = last;
        } else {
            self.intact += 1;
            self.next_task();
        }
    }

    fn next_task(&mut self) {
        self.cursor += 1;
        self.after = 0;
        self.through = None;
    }

    /// The answer: counts, then every chain core could not vouch for.
    fn report(&self) -> Vec<u8> {
        let quote = |s: &str| sonic_rs::to_string(s).unwrap_or_else(|_| "\"\"".to_owned());
        let breaks: Vec<String> = self
            .breaks
            .iter()
            .map(|b| {
                format!(
                    r#"{{"task":{},"len":{},"broken_at":{},"missing_tail":{}}}"#,
                    quote(&b.task),
                    b.len,
                    b.broken_at,
                    b.missing_tail()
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
