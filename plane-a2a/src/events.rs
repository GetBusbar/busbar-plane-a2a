// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One event off a relayed event stream, pure: the relay feeds it frames
//! ([`crate::sse::SseReader`]) and the door writes what it answers.

// busbar:request-path
#![cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]

use std::borrow::Cow;

use busbar_contract::jsonrpc::{read_response, Reply};
use serde_json::Value;

use crate::a2a::task::TaskState;
use crate::agent_arrival::AgentRefusal;
use crate::relay::HopRefusal;
use crate::relay::RawBytes;
use crate::request_json::RequestJson;
use crate::sse::sse_data;
use crate::task_identity;

/// The media type of an event stream: what a relayed stream's answer is.
pub const EVENTS_MEDIA_TYPE: &str = "text/event-stream";

/// What a hop that may answer with events accepts: an event stream, or one document.
pub const ACCEPT_EVENTS: &str = "text/event-stream, application/json";

/// ONE EVENT, read: its bytes for the caller (identity substituted), and what it said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// The event, framed for the caller.
    pub sse: Vec<u8>,
    /// The task state it reported, if it reported one this build can read.
    pub state: Option<TaskState>,
    /// It carried an artifact chunk: the resume cursor advances.
    pub artifact: bool,
    /// The far end's own task id, before the substitution.
    pub backend_task_id: Option<String>,
    /// It was a message naming no task ([`task_identity::names_no_task`]).
    pub names_no_task: bool,
}

impl Drop for Event {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.sse.zeroize();
    }
}

/// One JSON value as a complete event.
fn json_event(value: &Value) -> Vec<u8> {
    let mut out = RawBytes::default();
    out.extend_from_slice(b"data: ");
    serde_json::to_writer(&mut out, value).expect("JSON Value serialization succeeds");
    out.extend_from_slice(b"\n\n");
    out.into_vec()
}

/// `payload` as one complete event: each of its lines a `data:` line of its own, as the
/// event-stream format joins them back.
fn data_event(payload: &[u8]) -> Vec<u8> {
    let mut out = RawBytes::default();
    for line in payload.split(|b| *b == b'\n') {
        out.extend_from_slice(b"data: ");
        out.extend_from_slice(line);
        out.extend_from_slice(b"\n");
    }
    out.extend_from_slice(b"\n");
    out.into_vec()
}

/// The words a far end's `error` event is relayed with: its own prose never travels.
pub const BACKEND_ERROR_TEXT: &str = "the backend agent refused this request";

/// A far end's `error` event as the caller's stream carries it: the far end's code when A2A
/// defines it (else `InvalidAgentResponse`), fixed words, and the task it is about, never the far
/// end's own `message` or `data`.
fn error_event(reply: &Reply, rpc_id: &Value, task_id: &str) -> Value {
    let code = match reply {
        Reply::Error { code, .. } => code.as_ref().and_then(Value::as_i64),
        Reply::Result(_) => None,
    }
    .filter(|code| task_identity::status_of_code(*code).is_some())
    .unwrap_or(crate::relay::CODE_INVALID_AGENT_RESPONSE);
    let refusal = AgentRefusal::new(0, Some(rpc_id.clone()), code, BACKEND_ERROR_TEXT);
    if task_id.is_empty() {
        refusal.envelope()
    } else {
        task_identity::about_task(&refusal, task_id)
    }
}

/// READ ONE FAR-END EVENT `frame_text` and frame it for the caller of request `rpc_id`, under
/// busbar's `task_id`, `context_id` and the matched `skill`.
pub fn read_event(
    frame_text: &str,
    rpc_id: &Value,
    task_id: &str,
    context_id: &str,
    skill: Option<&str>,
    references: &[(String, String)],
) -> Result<Event, HopRefusal> {
    let verbatim = || {
        Ok(Event {
            sse: frame_text.as_bytes().to_vec(),
            state: None,
            artifact: false,
            backend_task_id: None,
            names_no_task: false,
        })
    };
    let Some(data) = sse_data(frame_text) else {
        return verbatim();
    };
    let data = busbar_contract::secure::SecureString::from(data);
    let readable = crate::answer_bytes::readable(data.as_bytes());
    let readable = match readable {
        Cow::Owned(bytes) => Some(RawBytes::from(bytes)),
        Cow::Borrowed(_) => None,
    };
    let Ok(envelope) = crate::request_json::parse(readable.as_deref().unwrap_or(data.as_bytes()))
    else {
        return Err(HopRefusal::NotJson);
    };
    let mut envelope = envelope;
    let is_response = envelope.get("result").is_some()
        || envelope.get("error").filter(|e| !e.is_null()).is_some();
    if !is_response {
        return Err(HopRefusal::NotJson);
    }
    let reply = read_response(&envelope, rpc_id).map_err(|_| HopRefusal::Uncorrelated)?;
    if let Some(obj) = envelope.as_object_mut() {
        drop(
            obj.insert("id".to_string(), rpc_id.clone())
                .map(RequestJson::new),
        );
    }
    let Reply::Result(_) = reply else {
        return Ok(Event {
            sse: json_event(&error_event(&reply, rpc_id, task_id)),
            state: None,
            artifact: false,
            backend_task_id: None,
            names_no_task: false,
        });
    };
    let Some(result) = envelope.get_mut("result") else {
        return verbatim();
    };
    if !result.is_object() {
        return Err(HopRefusal::NotJson);
    }
    let payload = task_identity::payload_of(result);

    let artifact = payload.get("artifact").is_some() || result.get("artifactUpdate").is_some();
    let state = task_identity::reported_task_state(result);
    let backend_task_id = task_identity::backend_task_id(result);
    let names_no_task = task_identity::names_no_task(result);

    let spliced = crate::answer_bytes::result_span(data.as_bytes()).and_then(|r| {
        crate::answer_bytes::rewrite_identity(
            &data.as_bytes()[r],
            (&task_identity::WRAPPERS, &task_identity::KINDS),
            task_id,
            context_id,
            skill.map(|s| (task_identity::SKILL_METADATA_KEY, s)),
            references,
        )
    });
    let sse = match spliced {
        Some(bytes) => {
            let bytes = RawBytes::from(bytes);
            let reply = RawBytes::from(crate::answer_bytes::result_reply(rpc_id, &bytes));
            data_event(&reply)
        }
        None => {
            if !task_identity::rewrite_identity(result, task_id, context_id, skill, references) {
                return Err(HopRefusal::NotJson);
            }
            json_event(&envelope)
        }
    };
    Ok(Event {
        sse,
        state,
        artifact,
        backend_task_id,
        names_no_task,
    })
}

/// AN HTTP+JSON FAR END'S FRAME, wrapped back into the one dialect: its `data:` payload is the bare
/// event, so it becomes `result` under `rpc_id`.
#[must_use]
pub fn rewrap<'f>(frame_text: &'f str, rpc_id: &Value) -> Cow<'f, str> {
    sse_data(frame_text)
        .map(busbar_contract::secure::SecureString::from)
        .filter(|d| !d.trim().is_empty())
        .and_then(|d| crate::answer_bytes::rewrap(d.as_bytes(), rpc_id).ok())
        .and_then(|envelope| {
            let envelope = RawBytes::from(envelope);
            String::from_utf8(data_event(&envelope)).ok()
        })
        .map_or(Cow::Borrowed(frame_text), Cow::Owned)
}

/// THE HTTP+JSON LINE'S EVENTS: every event of `buf` whose data is a JSON-RPC `result` becomes the
/// bare result, and everything else passes byte for byte.
#[must_use]
pub fn reframe_events(buf: &[u8]) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(buf) else {
        return buf.to_vec();
    };
    let mut out = RawBytes::default();
    // Each event is a span of `text` (its lines, terminators included), cut where a blank line ends it.
    let mut start = 0;
    let mut end = 0;
    for line in text.split_inclusive('\n') {
        end += line.len();
        if line.trim_end_matches(['\r', '\n']).is_empty() {
            reframe_event(&text[start..end], &mut out);
            start = end;
        }
    }
    reframe_event(&text[start..end], &mut out);
    out.into_vec()
}

/// The value of a `data` field line, or `None` for another line.
fn data_field(line: &str) -> Option<&str> {
    let field = line.trim_end_matches(['\r', '\n']);
    match field.strip_prefix("data:") {
        Some(value) => Some(value.strip_prefix(' ').unwrap_or(value)),
        None => (field == "data").then_some(""),
    }
}

/// One event's lines `event` (each with its terminator) onto `out`: its data lines replaced, where
/// they join to a JSON-RPC `result`, by that result's own bytes.
fn reframe_event(event: &str, out: &mut RawBytes) {
    let lines = || event.split_inclusive('\n');
    let mut data = lines().filter_map(data_field);
    // One data line (the usual event) is its own join, borrowed; only a multi-line payload is
    // joined into a buffer of its own.
    let (first, second) = (data.next(), data.next());
    let owned = second.map(|_| {
        let mut joined = busbar_contract::secure::SecureString::new();
        for (n, line) in lines().filter_map(data_field).enumerate() {
            if n != 0 {
                joined.push_str("\n");
            }
            joined.push_str(line);
        }
        joined
    });
    let joined = owned.as_deref().or(first);
    let result = joined.and_then(|joined| {
        crate::answer_bytes::result_span(joined.as_bytes()).map(|span| &joined[span])
    });
    let Some(result) = result else {
        out.extend_from_slice(event.as_bytes());
        return;
    };
    let mut written = false;
    for line in lines() {
        if data_field(line).is_none() {
            out.extend_from_slice(line.as_bytes());
            continue;
        }
        if written {
            continue;
        }
        written = true;
        let field = line.trim_end_matches(['\r', '\n']);
        let end = &line[field.len()..];
        let between = if end.is_empty() { "\n" } else { end };
        let mut pieces = result.split('\n').peekable();
        while let Some(piece) = pieces.next() {
            out.extend_from_slice(b"data: ");
            out.extend_from_slice(piece.as_bytes());
            let tail = if pieces.peek().is_some() {
                between
            } else {
                end
            };
            out.extend_from_slice(tail.as_bytes());
        }
    }
}

#[cfg(test)]
#[path = "tests/events_tests.rs"]
mod tests;
