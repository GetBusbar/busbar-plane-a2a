// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DOOR'S FACTS THE PLUGIN CRATE'S BOTH-WAYS SCRIPT NAMES (`plane-a2a-plugin/tests/both_ways.rs`):
//! the route table, the wire facts and the line facts.

#[path = "door_line_facts.rs"]
mod line;
#[path = "door_routes.rs"]
mod routes;
#[path = "door_wire_facts.rs"]
mod wire;

pub use line::{
    CLIENT_IDENTITY_FROM, DIALECT_FRAMED, DIALECT_TARGET, FRAMED_TRANSPORT, MEMBER_TARGET,
    MOUNT_PATH, NEED_AGENT, NEED_GRPC, NEED_OPEN_WEB, PUSH_TRUST_FROM, ROUTE_AGENT,
    ROUTE_AGENT_CARD, ROUTE_MESSAGE_SEND, ROUTE_TASK, ROUTE_TASKS,
};
pub use routes::{claim, ROUTES};
pub use wire::{DIALECT_DOCUMENT, SERVICE_PATH};
