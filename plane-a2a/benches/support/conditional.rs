// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE BENCH HOST'S CONDITIONAL PUBLICATION: the bridge exchange a task opening crosses (the
//! door's observation or publication intent, the host's atomic decision over the store, and the
//! receipt the resumed piece reads), and the replay of every read a cycle made. The happy path of
//! the door-driven tests' `tests/support/conditional_callback_host.rs`, with none of its failure
//! switches or bookkeeping.

use std::collections::HashMap;

use busbar_contract::abi::host::service::ServiceHead;
use busbar_contract::abi::mechanism::call::Outcome;
use busbar_contract::abi::mechanism::ticket::Ticket;
use busbar_contract::abi::sdk::plane::conditional as wire;
use busbar_contract::host_records::conditional::{Decision, Expected};

use crate::host::{store, HELD_KINDS};

/// A cycle's owner: its ticket's `(slot, generation)`.
type Owner = (u32, u32);

/// One service call of a cycle: `(epoch, seq)`.
type Call = (u64, u32);

/// What the door last asked the host to settle.
#[derive(Clone)]
enum Intent {
    Observe(wire::Observation),
    Publish(wire::Request),
}

/// One owner's current cycle.
#[derive(Default)]
struct Cycle {
    epoch: u64,
    unfinished: bool,
    pending: Option<Intent>,
    receipt: Vec<u8>,
}

/// The conditional host's state.
#[derive(Default)]
pub(crate) struct Host {
    cycles: HashMap<Owner, Cycle>,
    next_epoch: u64,
    next_life: u64,
    lives: HashMap<(u32, Vec<u8>), Vec<u8>>,
    gets: HashMap<Call, Option<Vec<u8>>>,
    lists: HashMap<Call, Vec<(String, Vec<u8>)>>,
    random: HashMap<Call, u8>,
    decisions: HashMap<(u64, u64), Vec<u8>>,
}

/// The owner of `t`'s cycles.
fn owner(t: Ticket) -> Owner {
    (t.slot, t.generation)
}

/// A held kind's name.
fn name(kind: u32) -> String {
    HELD_KINDS[kind as usize].to_string()
}

/// A record key as text.
fn bytes_key(key: &[u8]) -> String {
    String::from_utf8(key.to_vec()).expect("a record key is text")
}

impl Host {
    /// The extensions a piece on `ticket` crosses with: its capability and any receipt owed.
    pub(crate) fn begin(&mut self, ticket: Ticket) -> Vec<u8> {
        let key = owner(ticket);
        if !self.cycles.get(&key).is_some_and(|c| c.unfinished) {
            self.next_epoch = self.next_epoch.checked_add(1).expect("an epoch");
            self.cycles.insert(
                key,
                Cycle {
                    epoch: self.next_epoch,
                    unfinished: true,
                    ..Cycle::default()
                },
            );
        }
        self.complete(ticket);
        self.input(ticket)
    }

    /// The capability of `ticket`'s cycle and its receipt.
    fn input(&self, ticket: Ticket) -> Vec<u8> {
        let cycle = &self.cycles[&owner(ticket)];
        let mut input = wire::encode_capability(wire::Capability {
            ticket,
            epoch: cycle.epoch,
        });
        input.extend_from_slice(&cycle.receipt);
        input
    }

    /// The door answered `outcome` with `extensions`: the extensions to re-call it with, when it
    /// published an intent the host settled.
    pub(crate) fn returned(
        &mut self,
        ticket: Ticket,
        outcome: Outcome,
        short: bool,
        extensions: &[u8],
    ) -> Option<Vec<u8>> {
        let observed = wire::read_observation(extensions).expect("an observation reads");
        let published = wire::read_request(extensions).expect("a request reads");
        assert!(!(observed.is_some() && published.is_some()));
        let intent = observed
            .map(Intent::Observe)
            .or_else(|| published.map(Intent::Publish));
        if let Some(intent) = intent {
            assert_eq!(
                outcome,
                Outcome::Pending,
                "intent is only published PENDING"
            );
            let c = self
                .cycles
                .get_mut(&owner(ticket))
                .expect("the cycle began");
            c.pending = Some(intent);
            c.receipt.clear();
            c.unfinished = true;
            if self.complete(ticket) {
                Some(self.input(ticket))
            } else {
                None
            }
        } else {
            self.cycles
                .get_mut(&owner(ticket))
                .expect("the cycle began")
                .unfinished = outcome == Outcome::Pending || short;
            None
        }
    }

    /// Settle `ticket`'s pending intent, if any: whether a receipt is now owed.
    fn complete(&mut self, ticket: Ticket) -> bool {
        let key = owner(ticket);
        let Some(intent) = self.cycles[&key].pending.clone() else {
            return false;
        };
        let (epoch, correlation) = match &intent {
            Intent::Observe(r) => (r.capability.epoch, r.correlation),
            Intent::Publish(r) => (r.capability.epoch, r.candidate.correlation),
        };
        let receipt = if let Some(receipt) = self.decisions.get(&(epoch, correlation)).cloned() {
            receipt
        } else {
            let receipt = match intent {
                Intent::Observe(request) => {
                    let life = self
                        .lives
                        .get(&(request.kind, request.scope.clone()))
                        .cloned()
                        .map_or(Expected::Absent, Expected::Bytes);
                    wire::encode_observed(
                        &request,
                        &wire::ObservationResult {
                            correlation,
                            result: Ok(life),
                        },
                    )
                    .expect("an observation encodes")
                }
                Intent::Publish(request) => {
                    let decision = self.apply(&request);
                    wire::encode_result(
                        &request,
                        &wire::ConditionalResult {
                            correlation,
                            decision: Ok(decision),
                        },
                    )
                    .expect("a result encodes")
                }
            };
            self.decisions.insert((epoch, correlation), receipt.clone());
            receipt
        };
        let cycle = self.cycles.get_mut(&key).expect("the cycle began");
        cycle.receipt = receipt;
        cycle.pending = None;
        true
    }

    /// Decide `request` over the store, atomically.
    fn apply(&mut self, request: &wire::Request) -> Decision {
        let c = &request.candidate;
        let mut rows = store();
        for p in &c.predicates {
            let actual = rows
                .iter()
                .find(|(k, key, _)| *k == name(p.kind) && *key == bytes_key(&p.key))
                .map(|(_, _, v)| v.clone());
            if actual.map_or(Expected::Absent, Expected::Bytes) != p.expected {
                return Decision::ConditionConflict;
            }
        }
        for chain in &c.chains {
            let (kind, scope, life) = match chain {
                wire::ChainMutation::Check { kind, scope, life }
                | wire::ChainMutation::Append {
                    kind, scope, life, ..
                }
                | wire::ChainMutation::Drop { kind, scope, life } => (*kind, scope, life),
            };
            let actual = self
                .lives
                .get(&(kind, scope.clone()))
                .cloned()
                .map_or(Expected::Absent, Expected::Bytes);
            if &actual != life {
                return Decision::ConditionConflict;
            }
        }
        for mutation in &c.mutations {
            let (kind, key, value) = match mutation {
                wire::RecordMutation::Put { kind, key, value } => (*kind, key, Some(value.clone())),
                wire::RecordMutation::Delete { kind, key } => (*kind, key, None),
            };
            let name = name(kind);
            let key = bytes_key(key);
            rows.retain(|(k, id, _)| *k != name || *id != key);
            if let Some(value) = value {
                rows.push((name, key, value));
            }
        }
        for chain in &c.chains {
            match chain {
                wire::ChainMutation::Check { .. } => {}
                wire::ChainMutation::Append { kind, scope, .. } => {
                    let next_life = &mut self.next_life;
                    self.lives.entry((*kind, scope.clone())).or_insert_with(|| {
                        *next_life = next_life.checked_add(1).expect("a life");
                        next_life.to_le_bytes().to_vec()
                    });
                }
                wire::ChainMutation::Drop { kind, scope, .. } => {
                    self.next_life = self.next_life.checked_add(1).expect("a life");
                    self.lives.insert(
                        (*kind, scope.clone()),
                        self.next_life.to_le_bytes().to_vec(),
                    );
                    let name = name(*kind);
                    let key = bytes_key(scope);
                    rows.retain(|(k, id, _)| {
                        *k != name || (*id != key && !id.starts_with(&format!("{key}/")))
                    });
                }
            }
        }
        Decision::Applied
    }

    /// The call `head` makes within its owner's unfinished cycle, if one is.
    fn call(&self, head: ServiceHead) -> Option<Call> {
        self.cycles
            .get(&owner(head.handle.ticket))
            .filter(|c| c.unfinished)
            .map(|c| (c.epoch, head.handle.seq))
    }

    /// `records.get` of `(kind, key)`, the same answer every time a cycle's call repeats.
    pub(crate) fn get(&mut self, head: ServiceHead, kind: &str, key: &str) -> Option<Vec<u8>> {
        let read = || {
            store()
                .iter()
                .find(|(k, id, _)| k == kind && id == key)
                .map(|(_, _, v)| v.clone())
        };
        match self.call(head) {
            Some(call) => self.gets.entry(call).or_insert_with(read).clone(),
            None => read(),
        }
    }

    /// `records.list` of `kind` under `prefix` after `after`, at most `limit` rows in key order,
    /// the same page every time a cycle's call repeats.
    pub(crate) fn list(
        &mut self,
        head: ServiceHead,
        kind: &str,
        prefix: &str,
        after: &str,
        limit: usize,
    ) -> Vec<(String, Vec<u8>)> {
        let read = || {
            let mut rows: Vec<_> = store()
                .iter()
                .filter(|(k, key, _)| {
                    k == kind
                        && key.starts_with(prefix)
                        && (after.is_empty() || key.as_str() > after)
                })
                .map(|(_, k, v)| (k.clone(), v.clone()))
                .collect();
            rows.sort();
            rows.truncate(limit);
            rows
        };
        match self.call(head) {
            Some(call) => self.lists.entry(call).or_insert_with(read).clone(),
            None => read(),
        }
    }

    /// `random.fill`'s byte, `next` unless a cycle's call repeats.
    pub(crate) fn random(&mut self, head: ServiceHead, next: u8) -> u8 {
        match self.call(head) {
            Some(call) => *self.random.entry(call).or_insert(next),
            None => next,
        }
    }
}
