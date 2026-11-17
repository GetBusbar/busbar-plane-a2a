// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hook projection of A2A requests into a single-turn conversation and reverse mapping of hook rewrites back to params.

use std::borrow::Cow;
use std::collections::BTreeSet;

use busbar_plugin_sdk::spans;
use serde::Serialize;

use crate::json::{self, Value};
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
// (DOM serialization sorts object keys).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Params<'a>(Cow<'a, str>);

impl<'a> Params<'a> {
    pub(crate) fn from_text(text: &'a str) -> Option<Self> {
        let bytes = text.as_bytes();
        (json::valid(bytes) && json::is_object_bytes(bytes)).then_some(Self(Cow::Borrowed(text)))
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
    let mut names = BTreeSet::from([Cow::Borrowed("id")]);
    let mut text = Vec::with_capacity(task.len() + query.len() + 16);
    text.extend_from_slice(b"{\"id\":");
    json::quote_bytes_into(&mut text, task);
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let name = decoded(name)?;
        text.push(b',');
        json::quote_bytes_into(&mut text, &name);
        if !names.insert(name) {
            return None;
        }
        let value = decoded(value)?;
        text.push(b':');
        match value.parse::<i64>() {
            Ok(number) => text.extend_from_slice(number.to_string().as_bytes()),
            Err(_) => json::quote_bytes_into(&mut text, &value),
        }
    }
    text.push(b'}');
    String::from_utf8(text)
        .ok()
        .map(|text| Params(Cow::Owned(text)))
}

fn decoded(text: &str) -> Option<Cow<'_, str>> {
    let bytes = text.as_bytes();
    let Some(first) = bytes.iter().position(|&b| b == b'%') else {
        return Some(Cow::Borrowed(text));
    };
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[..first]);
    let mut at = first;
    while let Some(&b) = bytes.get(at) {
        if b == b'%' {
            // `from_str_radix` also takes a sign, which is no hex digit.
            let hex = bytes.get(at + 1..at + 3)?;
            if !hex.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            let hex = std::str::from_utf8(hex).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            at += 3;
        } else {
            let start = at;
            at += 1;
            while bytes.get(at).is_some_and(|&next| next != b'%') {
                at += 1;
            }
            out.extend_from_slice(&bytes[start..at]);
        }
    }
    String::from_utf8(out).ok().map(Cow::Owned)
}

pub(crate) fn same_params(a: &Params<'_>, b: &Params<'_>) -> bool {
    let (Some(a), Some(b)) = (a.value(), b.value()) else {
        return false;
    };
    match (a.as_object(), b.as_object()) {
        (Some(a), Some(b)) => {
            a.len() == b.len() && a.iter().all(|(name, value)| b.get(name) == Some(value))
        }
        _ => false,
    }
}

fn params_span(body: &[u8]) -> Option<std::ops::Range<usize>> {
    json::last_member(body, 0, "params").map(|span| span.start..span.end)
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

fn shown(text: &str) -> Option<Cow<'_, str>> {
    let b = text.as_bytes();
    if memchr::memchr(b'\\', b).is_none() {
        return Some(Cow::Borrowed(text));
    }
    let mut out = Vec::with_capacity(b.len());
    let mut at = 0;
    while let Some(open) = memchr::memchr(b'"', &b[at..]).map(|i| at + i) {
        let end = spans::value_end(b, open)?;
        out.extend_from_slice(&b[at..open]);
        let decoded = busbar_plugin_sdk::json::parse_str::<String>(&text[open..end]).ok()?;
        json::quote_bytes_into(&mut out, &decoded);
        at = end;
    }
    out.extend_from_slice(&b[at..]);
    String::from_utf8(out).ok().map(Cow::Owned)
}

pub(crate) fn project(params: &Params<'_>, op: Op) -> Option<Projection> {
    let text = shown(params.text())?;
    let conversation = busbar_plugin_sdk::json::to_vec(&Conversation {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unfit {
    Unreadable,
    NoParams,
    /// It also rewrites a member only an AG-UI run has.
    NotOurs,
}

pub(crate) fn rewritten(conversation: &[u8]) -> Result<Params<'static>, Unfit> {
    if !json::valid(conversation) || !json::is_object_bytes(conversation) {
        return Err(Unfit::Unreadable);
    }
    let mut foreign = false;
    spans::scan(conversation, 0, |m| {
        foreign |= crate::dialect::CARRIED.iter().any(|name| m.is(name));
    })
    .ok_or(Unfit::Unreadable)?;
    if foreign {
        return Err(Unfit::NotOurs);
    }
    let messages = json::last_member(conversation, 0, "messages").ok_or(Unfit::Unreadable)?;
    let mut last = None;
    json::for_each_array(conversation, messages.start, |span| last = Some(span))
        .ok_or(Unfit::Unreadable)?;
    let last = last.ok_or(Unfit::NoParams)?;
    let candidate_span = if json::is_object_bytes(last.of(conversation)) {
        let mut content = None;
        let mut has_role = false;
        spans::scan(conversation, last.start, |m| {
            if m.is("content") {
                content = Some(m.value());
            } else if m.is("role") {
                has_role = true;
            }
        })
        .ok_or(Unfit::Unreadable)?;
        match content {
            Some(span) => span,
            None if has_role => return Err(Unfit::NoParams),
            None => last,
        }
    } else {
        last
    };
    let candidate =
        std::str::from_utf8(candidate_span.of(conversation)).map_err(|_| Unfit::Unreadable)?;
    Params::from_text(candidate)
        .map(Params::owned)
        .or_else(|| {
            busbar_plugin_sdk::json::parse_str::<String>(candidate)
                .ok()
                .and_then(|text| Params::from_text(&text).map(Params::owned))
        })
        .ok_or(Unfit::NoParams)
}

pub(crate) fn with_params(binding: Binding, body: &[u8], params: &Params<'_>) -> Option<Vec<u8>> {
    if !json::valid(body) || !json::is_object_bytes(body) {
        return None;
    }
    match binding {
        Binding::JsonRpc | Binding::Grpc => {
            let mut out = Vec::with_capacity(body.len() + params.text().len());
            match json::last_member(body, 0, "params") {
                Some(span) => {
                    // An earlier repeat would travel beside the rewritten member, unread by the hook.
                    let repeated = json::unique_member(body, 0, "params").is_none();
                    if repeated || !json::is_object_bytes(span.of(body)) {
                        return None;
                    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoded_borrows_when_no_percent_escape_is_present() {
        assert!(matches!(
            decoded("historyLength"),
            Some(Cow::Borrowed("historyLength"))
        ));
        assert!(matches!(decoded(""), Some(Cow::Borrowed(""))));
        assert!(matches!(
            decoded("a%20b%C3%A9"),
            Some(Cow::Owned(ref s)) if s == "a bé"
        ));
        assert_eq!(decoded("bad%2"), None);
        assert_eq!(decoded("bad%zz"), None);
    }

    #[test]
    fn decoded_refuses_a_signed_percent_escape() {
        assert_eq!(decoded("bad%+f"), None);
    }

    #[test]
    fn quoting_matches_the_json_serializer_for_ascii_controls_and_utf8() {
        let mut samples: Vec<String> = vec![
            String::new(),
            "plain-id_123".to_owned(),
            "say \"hi\" \\ path\t\r\n\u{08}\u{0c} ☃ cé".to_owned(),
        ];
        for b in 0u8..0x20 {
            samples.push(format!("x{}y", char::from(b)));
        }
        for sample in samples {
            let mut buf = Vec::new();
            json::quote_bytes_into(&mut buf, &sample);
            assert_eq!(buf, busbar_plugin_sdk::json::to_vec(&sample).unwrap());
        }
    }
}
