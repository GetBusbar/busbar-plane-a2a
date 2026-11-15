// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DOOR'S FACTS THE UNIT-DRIVEN TESTS NAME (`tests/unit_lifetime.rs` and its support cases): the
//! route table, the unit facts and the wire facts, each restated in its own file so every test
//! target includes exactly the facts it names (`tests/project_session.rs` takes the route table
//! alone, the plugin crate's both-ways script `door_facts_both_ways.rs`).

#[path = "door_routes.rs"]
mod routes;
#[path = "door_unit_facts.rs"]
mod unit;
#[path = "door_wire_facts.rs"]
mod wire;

pub use routes::claim;
pub use unit::{CLASS_BYTES_INDEX, CLASS_FEE_INDEX, HELD_KINDS, MAX_UNITS, WELL_KNOWN_CARD_PATH};
pub use wire::{DIALECT_DOCUMENT, SERVICE_PATH};
