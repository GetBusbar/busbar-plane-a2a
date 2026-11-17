// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE HOOK PROJECTION OF AN A2A REQUEST (IF 8.6 `RQ_PROJECT`; docs/a2a.md "Hooks"): a request is one
//! conversation turn, the method its target and `params` (a message's `parts` included) its arguments. The turn's
//! author is `user` and its text the params as JSON, with the size facts a hook screens on. A hook's REWRITE of
//! that conversation is read back by [`rewritten`] as the request's params.
//!
//! The params are where the binding carries them: a JSON-RPC (and a gRPC call, composed to JSON-RPC) request's
//! `params` member, absent read as `{}`; an HTTP+JSON request's body.

use serde::Serialize;
use sonic_rs::{JsonValueMutTrait, JsonValueTrait, Value};

use crate::json;
use crate::proto::{Binding, Op};

/// What a `request` (or `rewrite`) answer carries for a hook: the facts and the conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Projection {
    /// `PJ_TOTAL_CHARS`: the characters of the params as JSON text.
    pub total_chars: u64,
    /// `PJ_STREAM`: the method answers a stream of events.
    pub stream: bool,
    /// The `CONVERSATION` JSON: `{"messages": [{"role": "user", "content": <params as JSON text>}]}`.
    pub conversation: Vec<u8>,
}

impl Projection {
    /// `PJ_MESSAGE_COUNT`: one turn.
    pub(crate) const MESSAGES: u64 = 1;
    /// `PJ_TOOL_COUNT`: the one method the request names.
    pub(crate) const TOOLS: u64 = 1;
    /// `PJ_SYSTEM_CHARS`: none, a request has no system prompt.
    pub(crate) const SYSTEM_CHARS: u64 = 0;
}

#[derive(Serialize)]
struct Conversation<'a> {
    messages: [Turn<'a>; 1],
}

#[derive(Serialize)]
struct Turn<'a> {
    role: &'static str,
    content: &'a str,
}

/// The params `body` carries in `binding`; `None` when the body is not one readable request.
fn params_of(binding: Binding, body: &[u8]) -> Option<Value> {
    let root = json::parse(body).ok()?;
    let params = match binding {
        Binding::JsonRpc | Binding::Grpc => {
            if !root.is_object() {
                return None;
            }
            root.get("params")
                .cloned()
                .unwrap_or_else(Value::new_object)
        }
        Binding::Rest => root,
    };
    params.is_object().then_some(params)
}

/// The projection of `op`'s request `body`. `None` when the body carries no params object: an HTTP+JSON
/// request without a body (its params are its path and query) is not projected.
pub(crate) fn project(binding: Binding, op: Op, body: &[u8]) -> Option<Projection> {
    let params = params_of(binding, body)?;
    let text = sonic_rs::to_string(&params).ok()?;
    let conversation = sonic_rs::to_vec(&Conversation {
        messages: [Turn {
            role: "user",
            content: &text,
        }],
    })
    .ok()?;
    Some(Projection {
        total_chars: u64::try_from(text.chars().count()).unwrap_or(u64::MAX),
        stream: op.streams(),
        conversation,
    })
}

/// Why a hook's rewrite was not applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unfit {
    /// The bytes are not JSON, or not a `messages` list (`a2a-hook-rewrite-unreadable`).
    Unreadable,
    /// The messages yield no params object (`a2a-hook-rewrite-not-applied`).
    NoParams,
}

/// The params a hook's rewrite of the projected conversation names: the last turn's content, an object or a
/// JSON string that parses to one. A turn with no content and no role is read as the content itself.
pub(crate) fn rewritten(conversation: &[u8]) -> Result<Value, Unfit> {
    let reply = json::parse(conversation).map_err(|_| Unfit::Unreadable)?;
    let messages = reply
        .get("messages")
        .and_then(|m| m.as_array())
        .ok_or(Unfit::Unreadable)?;
    let mut params: Option<Value> = None;
    for message in messages.iter() {
        let candidate = match message.get("content") {
            Some(content) => content,
            None if message.get("role").is_none() => message,
            None => {
                params = None;
                continue;
            }
        };
        params = if candidate.is_object() {
            Some(candidate.clone())
        } else {
            candidate
                .as_str()
                .and_then(|text| json::parse(text.as_bytes()).ok())
                .filter(|params| params.is_object())
        };
    }
    params.ok_or(Unfit::NoParams)
}

/// `body` with its params replaced by `params`, every other member as the caller wrote it; `None` when `body`
/// carries no params object to replace.
pub(crate) fn with_params(binding: Binding, body: &[u8], params: Value) -> Option<Vec<u8>> {
    params_of(binding, body)?;
    match binding {
        Binding::JsonRpc | Binding::Grpc => {
            let mut root = json::parse(body).ok()?;
            root.as_object_mut()?.insert("params", params);
            sonic_rs::to_vec(&root).ok()
        }
        Binding::Rest => sonic_rs::to_vec(&params).ok(),
    }
}
