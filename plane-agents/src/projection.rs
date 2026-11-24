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

use std::borrow::Cow;
use std::collections::BTreeSet;

use serde::Serialize;
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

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

/// A request's params as the JSON text of one object, member order as written (or, for a bodyless request, as
/// built: `id` first, then the query in URL order). The text is kept, never rebuilt from a `Value`: the platform's
/// JSON writes every built object's members in key order (sonic-rs `sort_keys`, busbar dd39de9dbd), and a hook sees,
/// and a rewrite sends, the params in the order the caller (or the hook) wrote them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Params<'a>(Cow<'a, str>);

impl<'a> Params<'a> {
    /// `text` when it is one JSON object (depth-bounded read); `None` otherwise.
    pub(crate) fn from_text(text: &'a str) -> Option<Self> {
        let value = json::parse(text.as_bytes()).ok()?;
        value.is_object().then_some(Self(Cow::Borrowed(text)))
    }

    /// The params as JSON text.
    pub(crate) fn text(&self) -> &str {
        &self.0
    }

    /// `PJ_TOTAL_CHARS`: the characters of the params as JSON text.
    pub(crate) fn chars(&self) -> u64 {
        u64::try_from(self.0.chars().count()).unwrap_or(u64::MAX)
    }

    /// The params as a tree, to compare them member by member.
    pub(crate) fn value(&self) -> Option<Value> {
        json::parse(self.0.as_bytes()).ok()
    }

    /// The params kept past the bytes they were read from.
    fn owned(self) -> Params<'static> {
        Params(Cow::Owned(self.0.into_owned()))
    }
}

/// The params of a request: what `body` carries in `binding` (lent from it, `read` giving `body` as read) or, for
/// an HTTP+JSON request without a body, the JSON-RPC-equivalent params from its path and query (DES-a2a-rq C3):
/// `id` the task the path names, beside each query parameter in URL order (an integer value as a number, any
/// other as text). `None` when the body is not one readable request, or a bodyless request names no task or an
/// undecodable query.
pub(crate) fn params<'a, 'r>(
    binding: Binding,
    body: &'a [u8],
    task: Option<&str>,
    query: &str,
    read: impl FnOnce() -> &'r Result<Value, json::Unread>,
) -> Option<Params<'a>> {
    if bodyless(binding, body) {
        return path_params(task?, query);
    }
    params_in(binding, body, read().as_ref().ok()?)
}

/// An HTTP+JSON request without a body: its params are its path and query, and a rewrite cannot re-encode them.
pub(crate) fn bodyless(binding: Binding, body: &[u8]) -> bool {
    binding == Binding::Rest && body.is_empty()
}

/// The JSON-RPC-equivalent params of a bodyless request for `task` with `query`: `id` first, then each query
/// parameter in the order the URL gives it (no sort on the request path, BLD-9), written member by member.
/// `None` when a name repeats (`id` included): the params would be ambiguous, so the request is not projected
/// and a rewrite of it is REFUSED R_INVALID.
pub(crate) fn path_params(task: &str, query: &str) -> Option<Params<'static>> {
    let mut names = BTreeSet::new();
    let mut text = String::from("{\"id\":");
    text.push_str(&sonic_rs::to_string(task).ok()?);
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let name = decoded(name)?;
        if name == "id" {
            return None;
        }
        text.push(',');
        text.push_str(&sonic_rs::to_string(&name).ok()?);
        if !names.insert(name) {
            return None;
        }
        text.push(':');
        let value = decoded(value)?;
        match value.parse::<i64>() {
            Ok(number) => text.push_str(&number.to_string()),
            Err(_) => text.push_str(&sonic_rs::to_string(&value).ok()?),
        }
    }
    text.push('}');
    Some(Params(Cow::Owned(text)))
}

/// `text` with its `%XX` escapes decoded; `None` when an escape is malformed or the result is not UTF-8.
fn decoded(text: &str) -> Option<Cow<'_, str>> {
    let bytes = text.as_bytes();
    if !bytes.contains(&b'%') {
        return Some(Cow::Borrowed(text));
    }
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
    String::from_utf8(out).ok().map(Cow::Owned)
}

/// The same params: the same members with equal values, in any order.
pub(crate) fn same_params(a: &Params<'_>, b: &Params<'_>) -> bool {
    let (Some(a), Some(b)) = (a.value(), b.value()) else {
        return false;
    };
    match (a.as_object(), b.as_object()) {
        (Some(a), Some(b)) => {
            a.len() == b.len() && a.iter().all(|(name, value)| b.get(&name) == Some(value))
        }
        _ => false,
    }
}

/// Where the `params` member's value lies in `body`: its byte range, `None` when the request names none.
fn params_span(body: &[u8]) -> Option<std::ops::Range<usize>> {
    let lazy = sonic_rs::get(body, ["params"]).ok()?;
    let raw = lazy.as_raw_str();
    let start = (raw.as_ptr() as usize).checked_sub(body.as_ptr() as usize)?;
    let end = start.checked_add(raw.len())?;
    (body.get(start..end) == Some(raw.as_bytes())).then_some(start..end)
}

/// The params `body` carries in `binding`, as written and lent from it, `root` being `body` as read; `None` when
/// the body is not one request.
fn params_in<'a>(binding: Binding, body: &'a [u8], root: &Value) -> Option<Params<'a>> {
    if !root.is_object() {
        return None;
    }
    let text = match binding {
        Binding::JsonRpc | Binding::Grpc => match root.get("params") {
            None => "{}",
            Some(params) if params.is_object() => {
                std::str::from_utf8(&body[params_span(body)?]).ok()?
            }
            Some(_) => return None,
        },
        Binding::Rest => std::str::from_utf8(body).ok()?.trim(),
    };
    Some(Params(Cow::Borrowed(text)))
}

/// The projection of `op`'s request whose params are `params` (see [`params`]).
pub(crate) fn project(params: &Params<'_>, op: Op) -> Option<Projection> {
    let conversation = sonic_rs::to_vec(&Conversation {
        messages: [Turn {
            role: "user",
            content: params.text(),
        }],
    })
    .ok()?;
    Some(Projection {
        total_chars: params.chars(),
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

/// The params a hook's rewrite of the projected conversation names: the last turn's content, an object (kept as
/// the hook wrote it) or a JSON string that parses to one. A turn with no content and no role is read as the
/// content itself.
pub(crate) fn rewritten(conversation: &[u8]) -> Result<Params<'static>, Unfit> {
    let count = json::parse(conversation)
        .map_err(|_| Unfit::Unreadable)?
        .get("messages")
        .and_then(|m| m.as_array())
        .ok_or(Unfit::Unreadable)?
        .len();
    let messages = sonic_rs::get(conversation, ["messages"]).map_err(|_| Unfit::Unreadable)?;
    let mut params: Option<Params<'static>> = None;
    let mut seen = 0usize;
    for message in sonic_rs::to_array_iter(messages.as_raw_str()) {
        let message = message.map_err(|_| Unfit::Unreadable)?;
        seen += 1;
        let raw = message.as_raw_str();
        let tree = json::parse(raw.as_bytes()).map_err(|_| Unfit::Unreadable)?;
        let content;
        let candidate = match tree.get("content") {
            Some(_) => {
                content = sonic_rs::get(raw, ["content"]).map_err(|_| Unfit::Unreadable)?;
                content.as_raw_str()
            }
            None if tree.get("role").is_none() => raw,
            None => continue,
        };
        // Only the final turn supplies params. Earlier turns still undergo the same structural checks.
        if seen == count {
            params = match json::parse(candidate.as_bytes()) {
                Ok(value) if value.is_object() => Some(Params(Cow::Owned(candidate.to_owned()))),
                Ok(value) => value
                    .as_str()
                    .and_then(Params::from_text)
                    .map(Params::owned),
                Err(_) => None,
            };
        }
    }
    if seen != count {
        return Err(Unfit::Unreadable);
    }
    params.ok_or(Unfit::NoParams)
}

/// `body` with its params replaced by `params`, every other member (and its order) as the caller wrote it; `None`
/// when `body` carries no params object to replace.
pub(crate) fn with_params(binding: Binding, body: &[u8], params: &Params<'_>) -> Option<Vec<u8>> {
    let root = json::parse(body).ok()?;
    if !root.is_object() {
        return None;
    }
    if binding == Binding::Rest {
        drop(root);
        std::str::from_utf8(body).ok()?;
        return Some(params.text().as_bytes().to_vec());
    }
    let (span, prefix) = match root.get("params") {
        Some(original) if original.is_object() => (params_span(body)?, b"".as_slice()),
        Some(_) => return None,
        None => {
            // Missing params are an implicit object. Insert them as the envelope's last member.
            let close = body.iter().rposition(|&b| b == b'}')?;
            let empty = body[..close]
                .iter()
                .rev()
                .find(|b| !b.is_ascii_whitespace())
                == Some(&b'{');
            let prefix = if empty {
                b"\"params\":".as_slice()
            } else {
                b",\"params\":".as_slice()
            };
            (close..close, prefix)
        }
    };
    drop(root);
    let mut out = Vec::with_capacity(body.len() - span.len() + prefix.len() + params.text().len());
    out.extend_from_slice(&body[..span.start]);
    out.extend_from_slice(prefix);
    out.extend_from_slice(params.text().as_bytes());
    out.extend_from_slice(&body[span.end..]);
    Some(out)
}
