// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DOOR'S UNIT FACTS the unit-driven tests (`tests/unit_lifetime.rs`) restate.

/// `plane_door::MAX_UNITS`: the most units the instance keeps state for at once.
pub const MAX_UNITS: usize = 4096;
/// `statement::CLASS_BYTES_INDEX`: the bytes class's tail index.
pub const CLASS_BYTES_INDEX: u32 = 0;

/// `statement::CLASS_FEE_INDEX`: the fee unit's class's tail index.
pub const CLASS_FEE_INDEX: u32 = 1;

/// The crate root's `WELL_KNOWN_CARD_PATH`: the protocol's canonical card discovery path.
pub const WELL_KNOWN_CARD_PATH: &str = "/.well-known/agent-card.json";

/// `records::HELD_KINDS`: the host-record kinds the door's tail states, in order.
pub const HELD_KINDS: &[&str] = &[
    "task",
    "task_event",
    "push_config",
    "card",
    "card_approval",
    "task_quota",
];
