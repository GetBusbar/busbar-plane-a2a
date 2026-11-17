// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE HOOK PROJECTION OF AN A2A REQUEST (IF 8.6 `RQ_PROJECT`; docs/a2a.md "Hooks"): a request is one
//! conversation turn, the method its target and `params` (a message's `parts` included) its arguments. The turn's
//! author is `user` and its text the params as JSON, with the size facts a hook screens on. A hook's REWRITE of
//! that conversation is read back by [`rewritten`] as the request's params.
//!
//! The params are where the binding carries them: a JSON-RPC (and a gRPC call, composed to JSON-RPC) request's
//! `params` member, absent read as `{}`; an HTTP+JSON request's body or, without one, the JSON-RPC-equivalent params
//! of its path and query.

use serde::Serialize;
use sonic_rs::{JsonContainerTrait, JsonValueMutTrait, JsonValueTrait, Value};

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

/// The params of a request: what `body` carries in `binding` or, for an HTTP+JSON request without a body, the
/// JSON-RPC-equivalent params from its path and query (DES-a2a-rq C3): `id` the task the path names, beside each
/// query parameter in URL order (an integer value as a number, any other as text). `None` when the
/// body is not one readable request, or a bodyless request names no task or an undecodable query.
pub(crate) fn params(
    binding: Binding,
    body: &[u8],
    task: Option<&str>,
    query: &str,
) -> Option<Value> {
    if bodyless(binding, body) {
        return path_params(task?, query);
    }
    params_of(binding, body)
}

/// An HTTP+JSON request without a body: its params are its path and query, and a rewrite cannot re-encode them.
pub(crate) fn bodyless(binding: Binding, body: &[u8]) -> bool {
    binding == Binding::Rest && body.is_empty()
}

/// The JSON-RPC-equivalent params of a bodyless request for `task` with `query`: `id` first, then each query
/// parameter in the order the URL gives it (no sort on the request path, BLD-9). `None` when a name repeats
/// (`id` included): the params would be ambiguous, so the request is not projected and a rewrite of it is
/// REFUSED R_INVALID.
fn path_params(task: &str, query: &str) -> Option<Value> {
    let mut params = Value::new_object();
    let object = params.as_object_mut()?;
    object.insert("id", Value::from(task));
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let name = decoded(name)?;
        if object.get(&name).is_some() {
            return None;
        }
        let value = decoded(value)?;
        let value = match value.parse::<i64>() {
            Ok(number) => Value::from(number),
            Err(_) => Value::from(value.as_str()),
        };
        object.insert(&name, value);
    }
    Some(params)
}

/// `text` with its `%XX` escapes decoded; `None` when an escape is malformed or the result is not UTF-8.
fn decoded(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&b) = bytes.get(at) {
        if b == b'%' {
            let hex = std::str::from_utf8(bytes.get(at + 1..at + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            at += 3;
        } else {
            out.push(b);
            at += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// The same params: the same members with equal values, in any order.
pub(crate) fn same_params(a: &Value, b: &Value) -> bool {
    match (a.as_object(), b.as_object()) {
        (Some(a), Some(b)) => {
            a.len() == b.len() && a.iter().all(|(name, value)| b.get(&name) == Some(value))
        }
        _ => false,
    }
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

/// The projection of `op`'s request whose params are `params` (see [`params`]).
pub(crate) fn project(params: &Value, op: Op) -> Option<Projection> {
    let text = sonic_rs::to_string(params).ok()?;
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
