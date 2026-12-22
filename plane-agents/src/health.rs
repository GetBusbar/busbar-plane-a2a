// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Admin `health` verb: lists caller-scoped tasks and verifies each task's event chain in batches via `LK_CHAIN` lookups.

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::plane;
use busbar_plugin_sdk::typed::plane::{Answer, Answers};

use crate::wire::OutSink;

use crate::task;

pub(crate) const TASKS_MAX: u32 = 256;
const CHAIN_BATCH: usize = 16;
pub(crate) const AUDIT_ACTION: &str = "a2a.health";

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
    Valid { len: u64, broken_at: u64 },
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Break {
    pub task: String,
    pub len: u64,
    pub broken_at: u64,
}

impl Break {
    fn break_at_tail(&self) -> bool {
        self.broken_at == self.len
    }
}

#[derive(Debug, Default)]
pub(crate) struct Health {
    phase: Phase,
    tasks: Vec<String>,
    truncated: bool,
    listing_unread: bool,
    cursor: usize,
    intact: usize,
    breaks: Vec<Break>,
    unread: Vec<String>,
}

impl Health {
    // Requests `TASKS_MAX + 1` keys to detect truncation in one lookup.
    pub(crate) fn start(out: &mut dyn OutSink) -> Result<Health, Fail> {
        out.lookup(
            plane::LK_PREFIX | plane::LK_CALLER,
            TASKS_MAX + 1,
            TASK_PREFIX.as_bytes(),
        )?;
        Ok(Health::default())
    }

    pub(crate) fn step(
        &mut self,
        bytes: &[u8],
        out: &mut dyn OutSink,
    ) -> Result<Option<Vec<u8>>, Fail> {
        match self.phase {
            Phase::Listing => {
                let mut hits = 0u32;
                for answer in Answers::new(bytes) {
                    let key = match answer {
                        Ok(Answer::LookupHit { key, .. }) => key,
                        Ok(_) => continue,
                        Err(_) => {
                            self.listing_unread = true;
                            continue;
                        }
                    };
                    if hits == TASKS_MAX {
                        self.truncated = true;
                        break;
                    }
                    hits += 1;
                    let key = String::from_utf8_lossy(key);
                    if let Some(id) = key.strip_prefix(TASK_PREFIX) {
                        self.tasks.push(id.to_owned());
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
            out.lookup(plane::LK_CALLER | plane::LK_CHAIN, 0, &tail)?;
        }
        Ok(None)
    }

    fn batch_end(&self) -> usize {
        (self.cursor + CHAIN_BATCH).min(self.tasks.len())
    }

    fn fold_batch(&mut self, bytes: &[u8]) {
        let end = self.batch_end();
        let tasks = &self.tasks[self.cursor..end];
        let mut slots = [Slot::Missing; CHAIN_BATCH];
        let slots = &mut slots[..tasks.len()];
        for item in Answers::new(bytes) {
            match item {
                Ok(Answer::ChainState {
                    lookup,
                    len,
                    broken_at,
                }) => {
                    let Some(slot) = slots.get_mut(lookup as usize) else {
                        continue;
                    };
                    *slot = if matches!(slot, Slot::Missing) && broken_at <= len {
                        Slot::Valid { len, broken_at }
                    } else {
                        Slot::Invalid
                    };
                }
                Err(err) => {
                    if let Some(slot) = err.lookup.and_then(|l| slots.get_mut(l as usize)) {
                        *slot = Slot::Invalid;
                    }
                }
                _ => {}
            }
        }
        for (task, slot) in tasks.iter().zip(slots.iter()) {
            match slot {
                Slot::Valid { broken_at: 0, .. } => self.intact += 1,
                Slot::Valid { len, broken_at } => self.breaks.push(Break {
                    task: task.clone(),
                    len: *len,
                    broken_at: *broken_at,
                }),
                Slot::Missing | Slot::Invalid => self.unread.push(task.clone()),
            }
        }
        self.cursor = end;
    }

    fn report(&self) -> Vec<u8> {
        let quote =
            |s: &str| busbar_plugin_sdk::json::to_string(s).unwrap_or_else(|_| "\"\"".to_owned());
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
            !self.listing_unread && self.breaks.is_empty() && self.unread.is_empty(),
            self.tasks.len(),
            self.intact,
            self.truncated,
            breaks.join(","),
            unread.join(",")
        )
        .into_bytes()
    }
}
