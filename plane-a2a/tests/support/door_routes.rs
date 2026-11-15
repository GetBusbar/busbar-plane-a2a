// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DOOR'S ROUTE TABLE, as the door-driven tests restate it (`statement::ROUTES`), and the claim
//! (route index) an arrival on one of its routes carries.

/// `statement::ROUTES` as `(verb, target)`, in order: a route's index is the claim an arrival
/// carries.
pub const ROUTES: &[(&str, &str)] = &[
    ("POST", "/a2a/message:send"),
    ("POST", "/a2a/message:stream"),
    ("GET", "/a2a/tasks"),
    ("GET", "/a2a/tasks/{id}"),
    ("POST", "/a2a/tasks/{id}"),
    ("POST", "/a2a/tasks/{id}/pushNotificationConfigs"),
    ("GET", "/a2a/tasks/{id}/pushNotificationConfigs"),
    ("GET", "/a2a/tasks/{id}/pushNotificationConfigs/{config_id}"),
    (
        "DELETE",
        "/a2a/tasks/{id}/pushNotificationConfigs/{config_id}",
    ),
    ("GET", "/a2a/extendedAgentCard"),
    ("GET", "/.well-known/oauth-protected-resource/a2a"),
    ("GET", "/.well-known/agent-card.json"),
    ("GET", "/a2a/agents/{agent_id}/.well-known/agent-card.json"),
    ("GET", "/a2a/agents/{agent_id}"),
    ("POST", "/a2a/agents/{agent_id}"),
    ("POST", "/a2a"),
    ("POST", "/a2a/"),
    ("POST", "/lf.a2a.v1.A2AService/{method}"),
];

/// The claim (route index) of `(verb, target)`.
#[must_use]
pub fn claim(verb: &str, target: &str) -> u32 {
    let i = ROUTES
        .iter()
        .position(|&(v, t)| v == verb && t == target)
        .unwrap_or_else(|| panic!("the door routes {verb} {target}"));
    u32::try_from(i).unwrap()
}
