// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The agent cards the plane holds, in plugin-owned memory: the mirror of the `card` host records
//! ([`crate::records::KIND_CARD`], keyed by agent id, operator scope).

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

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use crate::a2a::agent_card::AgentCard;
use crate::skill::{TaskShape, Unfit, Unreadable};

use busbar_contract::abi::sdk::publish::Keyed;
use serde_json::Value;

/// The most cards held at once; past it, the smallest agent ids are dropped first.
pub const MAX_CARDS: usize = 4096;

/// The held cards, by agent and live generation. Only retirement removes a generation's card;
/// a slow admitted unit may outlive any number of later refreshes.
#[derive(Debug, Default)]
pub struct Cards {
    by_agent: Keyed<String, Generations>,
}

/// One agent's held cards, by live generation.
type Generations = BTreeMap<u64, Arc<HeldCard>>;

/// `agent`'s held cards in `m`, its entry made on its first card: the map owns the id from then on,
/// and every later look borrows it.
fn generations_of<'m>(
    m: &'m mut BTreeMap<String, Generations>,
    agent: &str,
) -> &'m mut Generations {
    if !m.contains_key(agent) {
        #[expect(
            clippy::disallowed_methods,
            reason = "config: the held map owns an agent's id once, on its first card"
        )]
        m.insert(agent.to_owned(), Generations::new());
    }
    m.get_mut(agent)
        .expect("the agent's entry is held just above")
}

#[derive(Debug)]
struct HeldCard {
    document: Arc<Value>,
    typed: OnceLock<Result<AgentCard, Unreadable>>,
}

impl HeldCard {
    fn new(document: Arc<Value>) -> Arc<Self> {
        Arc::new(Self {
            document,
            typed: OnceLock::new(),
        })
    }
}

impl Cards {
    /// Hold `card` for `agent` under `generation`, replacing only that generation's earlier card.
    pub fn hold(&self, agent: &str, generation: u64, card: Value) {
        self.hold_shared(agent, generation, Arc::new(card));
    }

    /// Keep the same card under another live generation without copying its document.
    pub fn hold_shared(&self, agent: &str, generation: u64, card: Arc<Value>) {
        self.by_agent.with_all(|m| {
            while m.len() >= MAX_CARDS && !m.contains_key(agent) {
                if m.pop_first().is_none() {
                    break;
                }
            }
            let cards = generations_of(m, agent);
            let held = cards
                .values()
                .find(|held| Arc::ptr_eq(&held.document, &card))
                .cloned()
                .unwrap_or_else(|| HeldCard::new(card));
            cards.insert(generation, held);
        });
    }

    /// A restart's warm only fills a gap: a card held for `agent` under `generation` since the
    /// listing began wins, and a card held under another generation is no such card.
    pub fn hold_if_none(&self, agent: &str, generation: u64, card: Value) -> bool {
        self.by_agent.with_all(|m| {
            if m.get(agent)
                .is_some_and(|held| held.contains_key(&generation))
            {
                return false;
            }
            while m.len() >= MAX_CARDS && !m.contains_key(agent) {
                if m.pop_first().is_none() {
                    break;
                }
            }
            generations_of(m, agent).insert(generation, HeldCard::new(Arc::new(card)));
            true
        })
    }

    /// Extend a completed warm to an unchanged registration without replacing a newer look.
    pub fn hold_shared_if_absent(&self, agent: &str, generation: u64, card: Arc<Value>) {
        self.by_agent.with_all(|m| {
            if let Some(held) = m.get_mut(agent) {
                let cached = held
                    .values()
                    .find(|held| Arc::ptr_eq(&held.document, &card))
                    .cloned()
                    .unwrap_or_else(|| HeldCard::new(card));
                held.entry(generation).or_insert(cached);
            }
        });
    }

    /// The card held for `agent` under `generation`; `None` when none is, or it was held under
    /// another generation.
    #[must_use]
    pub fn at(&self, agent: &str, generation: u64) -> Option<Arc<Value>> {
        self.by_agent.with_all(|m| {
            m.get(agent).and_then(|cards| {
                cards
                    .get(&generation)
                    .map(|card| Arc::clone(&card.document))
            })
        })
    }

    /// Judge a request against a card parsed only once for this held document.
    pub fn fit(
        &self,
        agent: &str,
        generation: u64,
        shape: &TaskShape,
    ) -> Result<Option<String>, Unfit> {
        let held = self
            .by_agent
            .with_all(|m| {
                m.get(agent)
                    .and_then(|cards| cards.get(&generation).cloned())
            })
            .ok_or(Unfit::NoCachedCard)?;
        match held.typed.get_or_init(|| {
            crate::a2a::agent_card::parse(&held.document).ok_or_else(|| {
                if held.document.is_object() {
                    Unreadable::NotACard
                } else {
                    Unreadable::NotAnObject
                }
            })
        }) {
            Ok(card) => crate::skill::judge(card, shape),
            Err(reason) => Err(Unfit::Unreadable(*reason)),
        }
    }

    /// Drop every card held under `generation` (its retire).
    pub fn retire(&self, generation: u64) {
        self.by_agent.with_all(|m| {
            #[expect(
                clippy::disallowed_methods,
                reason = "config: a generation's retire visits each held agent once"
            )]
            m.retain(|_, cards| {
                cards.remove(&generation);
                !cards.is_empty()
            });
        });
    }
}

#[cfg(test)]
#[path = "tests/cards_tests.rs"]
mod tests;
