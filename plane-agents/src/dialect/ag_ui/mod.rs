// SPDX-License-Identifier: Apache-2.0
//! Browser ingress for agent runs. The request path selects the caller's wire.

// Test-only until the browser line in session.rs calls it: an unused item fails clippy -D warnings,
// and the fleet bans a dead_code escape (busbar-release LINT-RULES LR-110, BP06).
#[cfg(test)]
pub(crate) mod chat;
mod exchange;
pub(super) mod stream;
pub use exchange::RunExchange;
#[cfg(test)]
mod chat_tests;
#[cfg(test)]
mod exchange_tests;
#[cfg(test)]
mod tests;

use crate::ir::RpcFail;
use serde::Serialize;
use sonic_rs::{JsonValueTrait, Value};

#[derive(Clone, Copy, Debug)]
pub(crate) enum BrowserLine {
    Run,
    Chat,
}

impl BrowserLine {
    pub(crate) const RUN_ID: u32 = 14;
    pub(crate) const CHAT_ID: u32 = 15;
    pub(crate) const RUN_ROUTE: &'static str = "/a2a/ag-ui/{agent_id}";
    pub(crate) const CHAT_ROUTE: &'static str = "/a2a/ui-message-stream/{agent_id}";

    pub(crate) fn at(route: u32) -> Option<Self> {
        match route {
            Self::RUN_ID => Some(Self::Run),
            Self::CHAT_ID => Some(Self::Chat),
            _ => None,
        }
    }

    /// A browser submission accidentally sent to an A2A send endpoint. An A2A
    /// envelope may itself carry opaque extension fields named by a browser.
    pub(crate) fn submission(root: &Value) -> Option<Self> {
        if root.get("message").is_some()
            || root.get("method").is_some()
            || !root.get("messages").is_array()
        {
            return None;
        }
        if root.get("threadId").is_str() && root.get("runId").is_str() {
            Some(Self::Run)
        } else if root.get("id").is_str() {
            Some(Self::Chat)
        } else {
            None
        }
    }

    fn pattern(self) -> &'static str {
        match self {
            Self::Run => Self::RUN_ROUTE,
            Self::Chat => Self::CHAT_ROUTE,
        }
    }

    pub(crate) fn agent(self, path: &str) -> Option<&str> {
        let prefix = self.pattern().strip_suffix("{agent_id}")?;
        let agent = path.strip_prefix(prefix)?.trim_end_matches('/');
        (!agent.is_empty() && !agent.contains('/')).then_some(agent)
    }

    pub(crate) fn incompatible(self, protocol: &str) -> RpcFail {
        let caller = match self {
            Self::Run => stream::RUN_PROTOCOL,
            Self::Chat => "ui-message-stream",
        };
        RpcFail::invalid_request(&format!(
            "the {caller} line cannot call an agent using protocol {protocol}"
        ))
    }

    // A non-successful HTTP request has no SSE stream. This document precedes the
    // AG-UI or UI Message Stream decoder on the client.
    pub(crate) fn error(fail: &RpcFail) -> Vec<u8> {
        #[derive(Serialize)]
        struct Error<'a> {
            message: &'a str,
        }
        sonic_rs::to_vec(&Error {
            message: &fail.message,
        })
        .expect("a string serializes to JSON")
    }
}
