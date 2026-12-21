// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hook projection of A2A requests into a single-turn conversation and reverse mapping of hook rewrites back to params.

use std::borrow::Cow;
use std::collections::BTreeSet;

use serde::Serialize;
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

use crate::json;
use crate::proto::{Binding, Op};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Projection {
    pub total_chars: u64,
    pub stream: bool,
    pub conversation: Vec<u8>,
}

impl Projection {
    pub(crate) const TOOLS: u64 = 1;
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

// Preserves raw JSON text rather than re-serializing from `Value` so key order stays as written
// (sonic-rs `sort_keys` would otherwise sort keys).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Params<'a>(Cow<'a, str>);

impl<'a> Params<'a> {
    pub(crate) fn from_text(text: &'a str) -> Option<Self> {
        let value = json::parse(text.as_bytes()).ok()?;
        value.is_object().then_some(Self(Cow::Borrowed(text)))
    }

    pub(crate) fn text(&self) -> &str {
        &self.0
    }

    pub(crate) fn chars(&self) -> u64 {
        u64::try_from(self.0.chars().count()).unwrap_or(u64::MAX)
    }

    pub(crate) fn value(&self) -> Option<Value> {
        json::parse(self.0.as_bytes()).ok()
    }

    fn owned(self) -> Params<'static> {
        Params(Cow::Owned(self.0.into_owned()))
    }
}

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

pub(crate) fn bodyless(binding: Binding, body: &[u8]) -> bool {
    binding == Binding::Rest && body.is_empty()
}

// Builds JSON-RPC-equivalent params (`id` plus URL-ordered query params); rejects duplicate keys.
pub(crate) fn path_params(task: &str, query: &str) -> Option<Params<'static>> {
    let mut names = BTreeSet::from(["id".to_owned()]);
    let mut text = String::from("{\"id\":");
    text.push_str(&sonic_rs::to_string(task).ok()?);
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let name = decoded(name)?;
        text.push(',');
        text.push_str(&sonic_rs::to_string(name.as_str()).ok()?);
        if !names.insert(name) {
            return None;
        }
        let value = decoded(value)?;
        text.push(':');
        match value.parse::<i64>() {
            Ok(number) => text.push_str(&number.to_string()),
            Err(_) => text.push_str(&sonic_rs::to_string(value.as_str()).ok()?),
        }
    }
    text.push('}');
    Some(Params(Cow::Owned(text)))
}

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

fn params_span(body: &[u8]) -> Option<std::ops::Range<usize>> {
    let lazy = sonic_rs::get(body, ["params"]).ok()?;
    let raw = lazy.as_raw_str();
    let start = (raw.as_ptr() as usize).checked_sub(body.as_ptr() as usize)?;
    let end = start.checked_add(raw.len())?;
    (body.get(start..end) == Some(raw.as_bytes())).then_some(start..end)
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unfit {
    Unreadable,
    NoParams,
}

pub(crate) fn rewritten(conversation: &[u8]) -> Result<Params<'static>, Unfit> {
    let reply = json::parse(conversation).map_err(|_| Unfit::Unreadable)?;
    let messages = reply
        .get("messages")
        .and_then(|m| m.as_array())
        .ok_or(Unfit::Unreadable)?;
    let index = messages.len().checked_sub(1).ok_or(Unfit::NoParams)?;
    let last = &messages[index];
    let array_text = sonic_rs::get(conversation, ["messages"]).map_err(|_| Unfit::Unreadable)?;
    let last_text =
        sonic_rs::get(array_text.as_raw_str(), [index]).map_err(|_| Unfit::Unreadable)?;
    let content;
    let candidate = if last.get("content").is_some() {
        content =
            sonic_rs::get(last_text.as_raw_str(), ["content"]).map_err(|_| Unfit::Unreadable)?;
        content.as_raw_str()
    } else if last.get("role").is_none() {
        last_text.as_raw_str()
    } else {
        return Err(Unfit::NoParams);
    };
    Params::from_text(candidate)
        .map(Params::owned)
        .or_else(|| {
            sonic_rs::from_str::<String>(candidate)
                .ok()
                .and_then(|text| Params::from_text(&text).map(Params::owned))
        })
        .ok_or(Unfit::NoParams)
}

pub(crate) fn with_params(binding: Binding, body: &[u8], params: &Params<'_>) -> Option<Vec<u8>> {
    params_in(binding, body, &json::parse(body).ok()?)?;
    match binding {
        Binding::JsonRpc | Binding::Grpc => {
            let mut out = Vec::with_capacity(body.len() + params.text().len());
            match params_span(body) {
                Some(span) => {
                    out.extend_from_slice(&body[..span.start]);
                    out.extend_from_slice(params.text().as_bytes());
                    out.extend_from_slice(&body[span.end..]);
                }
                None => {
                    // No `params` member (read as `{}`): it is added as the object's last member.
                    let close = body.iter().rposition(|&b| b == b'}')?;
                    let head = &body[..close];
                    let empty = head.iter().rev().find(|b| !b.is_ascii_whitespace()) == Some(&b'{');
                    out.extend_from_slice(head);
                    out.extend_from_slice(if empty {
                        b"\"params\":"
                    } else {
                        b",\"params\":"
                    });
                    out.extend_from_slice(params.text().as_bytes());
                    out.extend_from_slice(&body[close..]);
                }
            }
            Some(out)
        }
        Binding::Rest => Some(params.text().as_bytes().to_vec()),
    }
}
