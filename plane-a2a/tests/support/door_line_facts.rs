// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DOOR'S LINE FACTS the plugin crate's both-ways script (`plane-a2a-plugin/tests/both_ways.rs`)
//! restates: its dialects, mount, routes, needs and where their settings come from.

/// `statement::DIALECT_TARGET`: the HTTP+JSON line's dialect index.
pub const DIALECT_TARGET: u32 = 1;

/// `statement::DIALECT_FRAMED`: the framed (gRPC) line's dialect index.
pub const DIALECT_FRAMED: u32 = 2;

/// The crate root's `MOUNT_PATH`: the plane's mount.
pub const MOUNT_PATH: &str = "/a2a";

/// The crate root's `ROUTE_MESSAGE_SEND`, under the mount.
pub const ROUTE_MESSAGE_SEND: &str = "/message:send";

/// The crate root's `ROUTE_TASKS`, under the mount.
pub const ROUTE_TASKS: &str = "/tasks";

/// The crate root's `ROUTE_TASK`, under the mount.
pub const ROUTE_TASK: &str = "/tasks/{id}";

/// The crate root's `ROUTE_AGENT`, under the mount: one fronted agent's endpoint.
pub const ROUTE_AGENT: &str = "/agents/{agent_id}";

/// The crate root's `ROUTE_AGENT_CARD`, under the mount: one fronted agent's own card (R-15).
pub const ROUTE_AGENT_CARD: &str = "/agents/{agent_id}/.well-known/agent-card.json";

/// `statement::NEED_OPEN_WEB`: the `NEEDS` index of the open-web need a push delivery rides.
pub const NEED_OPEN_WEB: u32 = 0;

/// `statement::NEED_AGENT`: the `NEEDS` index of the relayed calls to the registered agents.
pub const NEED_AGENT: u32 = 1;

/// `statement::NEED_GRPC`: the `NEEDS` index of the relayed calls to a gRPC-bound agent.
pub const NEED_GRPC: u32 = 2;

/// `claims::FRAMED_TRANSPORT`: the transport the framed binding is made against.
pub const FRAMED_TRANSPORT: &str = "grpc";

/// `statement::MEMBER_TARGET`: where a member need's target comes from.
pub const MEMBER_TARGET: &str = "settings.*.url";

/// `statement::CLIENT_IDENTITY_FROM`: where a member need's client identity comes from.
pub const CLIENT_IDENTITY_FROM: &str = "settings.*.client_identity";

/// `statement::PUSH_TRUST_FROM`: where the push need's trust anchor comes from.
pub const PUSH_TRUST_FROM: &str = "owned.agent_push.ca";
