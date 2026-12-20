// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A task's record and its event chain (IF 8.6 / 12.5, WBS P r12 (d)). Pure functions, no host.
//!
//! - The record `task/<id>` (caller-scoped) names the agent that holds the task. An active task is stored with
//!   `ttl_s` 0 (no expiry, bounded by the instance's records quota, IF 16.111); once the plane sees it in a
//!   terminal state it re-stores it with [`TERMINAL_TTL_S`].
//! - The chain `task_event/<id>` (caller-scoped, STORE `LK_CHAIN`) gets one entry per accepted state transition.
//!   Core frames, links, seals and verifies it (host_chains); the plane computes no hash (I12).
//! - A task's id is busbar's own (docs/a2a.md "Task ids"): [`mint`]ed from the host's randomness for a fresh
//!   task, the agent's own id held in the task's record. Every message that names the task is translated both
//!   ways ([`to_agent`], [`tail_to_agent`], [`to_caller`], [`event_to_caller`]): the agent's id never reaches a
//!   caller and a caller's id never reaches the agent. For an anonymous caller the id is the whole capability
//!   to the task, so its entropy is the host's, never the agent's.

use std::borrow::Cow;
use std::io;

use busbar_plugin_sdk::plane;
use serde::ser::{Serialize, SerializeMap, SerializeSeq, Serializer};
use sonic_rs::{Array, JsonContainerTrait, JsonValueMutTrait, JsonValueTrait, Object, Value};

use crate::json::members;
use crate::proto::{self, Op};

/// How long a terminal task stays readable after the plane saw it end.
pub(crate) const TERMINAL_TTL_S: u64 = 300;

/// The most finished tasks one instance keeps, stated to core as `D_RETAIN_MAX` (docs/a2a.md): a finished task's
/// record is stored `LK_RETAIN`, and core deletes the oldest-written one in the commit of the write that passes it.
pub(crate) const FINISHED_MAX: u64 = 4096;

/// The longest a streamed answer runs, in seconds (predev's `RELAY_STREAM_TIMEOUT`, 600 s, which the plane's
/// STREAM-CEILING ruling of 2026-10-07 carried as `STREAM_CEILING_SECS`; the site's "A stream runs at most 600
/// seconds"). Stated to core as `D_SESSION_CEILING_S`; core cuts the stream there and the plane ends its task.
pub(crate) const STREAM_CEILING_S: u64 = 600;

/// The bytes of host randomness one task id carries (docs/a2a.md "Task ids").
pub(crate) const MINT_BYTES: usize = 16;

/// The `resourceType` of the `google.rpc.ResourceInfo` a refusal that ended a task carries (docs/a2a.md "What a
/// tripped agent returns"), and its `description`.
pub(crate) const RESOURCE_TYPE: &str = "a2a.busbar/task";
pub(crate) const ABOUT_TASK: &str = "about_task";

/// A refusal's error body (JSON-RPC's `error.data`, HTTP+JSON's `error.details`) with one more detail: a
/// `google.rpc.ResourceInfo` naming busbar's task `ours`, the task the refusal ended. JSON-RPC 2.0 section 5
/// admits only `code`, `message` and `data` in an error, so the task rides in `data`, never as a member of its
/// own. A body that is not one is returned as it came.
pub(crate) fn about(body: &[u8], ours: &str) -> Vec<u8> {
    let Ok(mut root) = crate::json::parse(body) else {
        return body.to_vec();
    };
    let info = sonic_rs::json!({
        "@type": "type.googleapis.com/google.rpc.ResourceInfo",
        "resourceType": RESOURCE_TYPE,
        "resourceName": ours,
        "description": ABOUT_TASK,
    });
    let Some(error) = root.get_mut("error") else {
        return body.to_vec();
    };
    let member = if error.get("data").is_some() {
        "data"
    } else {
        "details"
    };
    let Some(list) = error
        .get_mut(member)
        .and_then(JsonValueMutTrait::as_array_mut)
    else {
        return body.to_vec();
    };
    list.push(info);
    sonic_rs::to_vec(&root).unwrap_or_else(|_| body.to_vec())
}

/// A finished task busbar holds no agent's id for (one a refusal ended before any request reached the agent), as
/// its caller reads it: its id, its state, nothing else known. A rejected task is its own context. `v1`: A2A
/// v1.0's shape (the ProtoJSON state token); else v0.3's `Task` (`kind: task`, the lower-case word).
pub(crate) fn unreached(ours: &str, state: &str, v1: bool) -> Value {
    if v1 {
        let token = format!(
            "TASK_STATE_{}",
            state.replace('-', "_").to_ascii_uppercase()
        );
        sonic_rs::json!({"id": ours, "contextId": ours, "status": {"state": token}})
    } else {
        sonic_rs::json!({"kind": "task", "id": ours, "contextId": ours, "status": {"state": state}})
    }
}

/// The record key of one task.
pub(crate) fn record_key(task: &str) -> String {
    format!("task/{task}")
}

/// Busbar's id for a fresh task: `random`, the host's bytes, in unpadded base64url (RFC 4648 section 5), 22
/// characters. The plane holds no random source of its own.
pub(crate) fn mint(random: &[u8; MINT_BYTES]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(MINT_BYTES.div_ceil(3) * 4);
    for chunk in random.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let sextets = [
            b0 >> 2,
            ((b0 & 0x03) << 4) | (b1 >> 4),
            ((b1 & 0x0f) << 2) | (b2 >> 6),
            b2 & 0x3f,
        ];
        // n bytes carry n + 1 characters; no padding is written.
        for sextet in &sextets[..=chunk.len()] {
            out.push(char::from(ALPHABET[usize::from(*sextet)]));
        }
    }
    out
}

/// One task's id on each side of busbar: the caller's (`ours`, busbar's own) and the agent's (`far`), once known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Ids {
    pub ours: String,
    pub far: Option<String>,
}

impl Ids {
    /// A fresh task: busbar's id is minted, the agent's is the first its answer names.
    pub(crate) fn fresh(ours: String) -> Self {
        Ids { ours, far: None }
    }

    /// A task the caller holds: its record names the agent's id.
    pub(crate) fn held(ours: String, far: String) -> Self {
        Ids {
            ours,
            far: Some(far),
        }
    }

    fn far_is(&self, text: &str) -> bool {
        self.far.as_deref() == Some(text)
    }
}

/// One task's record, `(key length, key then value)`: keyed by busbar's id `ours`, its value
/// `<agent>\n<state>\n<agent's task id>` (the state empty while none was seen; the agent's id last, so it may hold
/// any character).
#[cfg(test)]
pub(crate) fn record(ours: &str, agent: &str, state: Option<&str>, far: &str) -> (usize, Vec<u8>) {
    record_stamped(ours, agent, state, far, None, None)
}

/// Encode the task record with its optional status timestamp (UNIX seconds) and context id for listing.
/// They ride in the state field after a unit separator (`<state>\x1f<seconds>\x1f<context>`, the context with `%`,
/// line feed and unit separator percent-escaped), so a record from an earlier build still reads.
#[cfg(test)]
pub(crate) fn record_stamped(
    ours: &str,
    agent: &str,
    state: Option<&str>,
    far: &str,
    at: Option<u64>,
    context: Option<&str>,
) -> (usize, Vec<u8>) {
    record_bound(ours, agent, state, far, at, context, None)
}

/// Encode the task record with its optional status timestamp, context id, and bound A2A 1.0 tenant.
/// When `tenant` is non-empty, it rides as a fourth unit-separated field
/// (`<state>\x1f<seconds>\x1f<context>\x1f<tenant>`, percent-escaped like `context`), keeping records
/// without a tenant byte-identical to [`record_stamped`].
pub(crate) fn record_bound(
    ours: &str,
    agent: &str,
    state: Option<&str>,
    far: &str,
    at: Option<u64>,
    context: Option<&str>,
    tenant: Option<&str>,
) -> (usize, Vec<u8>) {
    let mut tail = record_key(ours).into_bytes();
    let key_len = tail.len();
    let mut state = state.unwrap_or_default().to_owned();
    let tenant = tenant.filter(|t| !t.is_empty());
    if at.is_some() || context.is_some() || tenant.is_some() {
        state.push(UNIT);
        if let Some(at) = at {
            state.push_str(&at.to_string());
        }
        state.push(UNIT);
        escape_unit(&mut state, context.unwrap_or_default());
        if let Some(tenant) = tenant {
            state.push(UNIT);
            escape_unit(&mut state, tenant);
        }
    }
    tail.reserve(agent.len() + state.len() + far.len() + 2);
    tail.extend_from_slice(agent.as_bytes());
    tail.push(b'\n');
    tail.extend_from_slice(state.as_bytes());
    tail.push(b'\n');
    tail.extend_from_slice(far.as_bytes());
    (key_len, tail)
}

fn escape_unit(out: &mut String, text: &str) {
    for c in text.chars() {
        match c {
            '%' => out.push_str("%25"),
            '\n' => out.push_str("%0A"),
            UNIT => out.push_str("%1F"),
            c => out.push(c),
        }
    }
}

fn unescape_unit(text: &str) -> String {
    text.replace("%0A", "\n")
        .replace("%1F", "\u{1f}")
        .replace("%25", "%")
}

/// What a task's record holds: the agent that holds the task, the last state seen, and the agent's own id. A
/// record that names no agent's id (`far` None) holds a task nothing may be sent to the agent about: a request
/// that would reach the agent with it is `TASK_NOT_FOUND`, as for a missing record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Held {
    pub agent: String,
    pub state: Option<&'static str>,
    pub far: Option<String>,
    /// When the state last moved, UNIX seconds (None: a record from before it was kept).
    pub at: Option<u64>,
    /// The task's context id as the agent named it, busbar's id where it is the task's own (None: none known).
    pub context: Option<String>,
    /// The A2A 1.0 upstream tenant the task was created under (None: default / untenanted).
    pub tenant: Option<String>,
}

/// The separator of the state field's parts ([`record_stamped`]).
const UNIT: char = '\u{1f}';

/// A task record's value ([`record_stamped`]). None if the value is unreadable, names no agent, or names an unknown state.
pub(crate) fn held(value: &[u8]) -> Option<Held> {
    let text = std::str::from_utf8(value).ok()?;
    let mut fields = text.splitn(3, '\n');
    let agent = fields.next().filter(|agent| !agent.is_empty())?;
    let mut parts = fields.next().unwrap_or_default().splitn(4, UNIT);
    let state = match parts.next().unwrap_or_default() {
        "" => None,
        word => Some(state_word(word)?),
    };
    let at = parts.next().and_then(|at| at.parse().ok());
    let context = parts.next().filter(|c| !c.is_empty()).map(unescape_unit);
    let tenant = parts.next().filter(|t| !t.is_empty()).map(unescape_unit);
    let far = fields
        .next()
        .filter(|far| !far.is_empty())
        .map(str::to_owned);
    Some(Held {
        agent: agent.to_owned(),
        state,
        far,
        at,
        context,
        tenant,
    })
}

/// Why the agent's request could not be prepared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RequestRewriteError {
    AmbiguousTask,
    Limit,
    Serialization,
    Allocation,
}

/// Rewrite only the named task and remove other references. Fresh submissions send no references. On
/// success, `None` lets the caller use the original bytes.
pub(crate) fn to_agent(
    op: Op,
    rpc: bool,
    v1: bool,
    root: &Value,
    named: Option<(&str, &str)>,
    limit: usize,
) -> Result<Option<Vec<u8>>, RequestRewriteError> {
    if !matches_admitted_task(root, op, rpc, named.map(|(ours, _)| ours)) {
        return Err(RequestRewriteError::AmbiguousTask);
    }
    let v1_send = v1 && op.creates_task();
    let scope = if rpc {
        Scope::Envelope(v1_send)
    } else {
        Scope::Params(v1_send)
    };
    let request = RequestValue::object(root, scope, named);
    let mut remaining = limit;
    if !request.check_replacements(&mut remaining)? {
        return Ok(None);
    }

    // Count the actual JSON bytes, including escaping and syntax, before allocating the output.
    let mut count = RewriteCount { remaining: limit };
    sonic_rs::to_writer_io(&mut count, &request).map_err(|error| {
        if error.io_error_kind() == Some(io::ErrorKind::FileTooLarge) {
            RequestRewriteError::Limit
        } else {
            RequestRewriteError::Serialization
        }
    })?;
    let len = limit - count.remaining;
    let mut out = Vec::new();
    out.try_reserve_exact(len)
        .map_err(|_| RequestRewriteError::Allocation)?;
    out.resize(len, 0);
    let mut remaining = out.as_mut_slice();
    sonic_rs::to_writer_io(&mut remaining, &request)
        .map_err(|_| RequestRewriteError::Serialization)?;
    if !remaining.is_empty() {
        return Err(RequestRewriteError::Serialization);
    }
    Ok(Some(out))
}

/// Every occurrence of an effective task selector must agree with the admitted task. For a task verb
/// an explicit string id has the same precedence over the resource name as in `proto::task_reference`.
/// REST task verbs are bound by the path. Send and stream select a task through each message's taskId.
fn matches_admitted_task(root: &Value, op: Op, rpc: bool, admitted: Option<&str>) -> bool {
    if op.creates_task() {
        return proto::message_task(root, rpc).is_ok_and(|selected| selected == admitted);
    }
    if !rpc || !op.needs_task() {
        return true;
    }
    let matches = |params: &Value| {
        let mut ids = members(params, "id").map(|value| value.as_str());
        let first = ids.next().flatten();
        if ids.any(|id| id != first) {
            return false;
        }
        if first.is_some() {
            return first == admitted;
        }
        all_name_task(
            members(params, "name").map(|value| value.as_str().and_then(proto::task_of_name)),
            admitted,
        )
    };
    let mut params = members(root, "params");
    params.next().map_or(admitted.is_none(), &matches) && params.all(matches)
}

fn all_name_task<'a>(
    mut values: impl Iterator<Item = Option<&'a str>>,
    task: Option<&str>,
) -> bool {
    values.next().flatten() == task && values.all(|candidate| candidate == task)
}

struct RewriteCount {
    remaining: usize,
}

impl io::Write for RewriteCount {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        debit(&mut self.remaining, bytes.len())
            .map_err(|_| io::Error::from(io::ErrorKind::FileTooLarge))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A lower bound on the JSON bytes: all the raw replacement bytes together, before syntax and escaping.
fn debit(remaining: &mut usize, bytes: usize) -> Result<(), RequestRewriteError> {
    *remaining = remaining
        .checked_sub(bytes)
        .ok_or(RequestRewriteError::Limit)?;
    Ok(())
}

#[derive(Clone, Copy)]
enum Scope {
    Envelope(bool),
    Params(bool),
    Message(bool),
}

impl Scope {
    // A2A 1.0 Message has a closed protobuf schema. Its metadata and part contents are opaque.
    fn omits(self, key: &str) -> bool {
        if matches!(self, Self::Params(true)) {
            return !matches!(key, "tenant" | "message" | "configuration" | "metadata");
        }
        matches!(self, Self::Message(true))
            && !matches!(
                key,
                "messageId"
                    | "message_id"
                    | "contextId"
                    | "context_id"
                    | "taskId"
                    | "task_id"
                    | "role"
                    | "parts"
                    | "metadata"
                    | "extensions"
                    | "referenceTaskIds"
                    | "reference_task_ids"
            )
    }
}

/// An immutable view of the rewrite. Sonic's mutable objects collapse duplicate members. Iterating the parsed
/// objects instead lets us check and emit every occurrence while borrowing task ids and opaque values.
enum RequestValue<'a> {
    Original(&'a Value),
    Object(&'a Object, Scope, Option<(&'a str, &'a str)>),
    TaskId(&'a str),
    ResourceName(&'a str, &'a str),
    References(&'a Array, &'a str, &'a str),
    EmptyReferences,
}

const TASK_NAME_PREFIX: &str = "tasks/";

impl<'a> RequestValue<'a> {
    fn object(value: &'a Value, scope: Scope, named: Option<(&'a str, &'a str)>) -> Self {
        match value.as_object() {
            Some(fields) => Self::Object(fields, scope, named),
            None => Self::Original(value),
        }
    }

    fn field(value: &'a Value, scope: Scope, key: &str, named: Option<(&'a str, &'a str)>) -> Self {
        match (scope, key) {
            (Scope::Envelope(v1), "params") => Self::object(value, Scope::Params(v1), named),
            (Scope::Params(v1), "message") => Self::object(value, Scope::Message(v1), named),
            (Scope::Params(_), "id" | "taskId")
            | (Scope::Message(_), "taskId" | "contextId" | "context_id") => match named {
                Some((ours, far)) if value.as_str() == Some(ours) => Self::TaskId(far),
                _ => Self::Original(value),
            },
            (Scope::Params(_), "name") => {
                if let (Some((ours, far)), Some(rest)) = (
                    named,
                    value
                        .as_str()
                        .and_then(|name| name.strip_prefix(TASK_NAME_PREFIX)),
                ) {
                    let (id, suffix) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
                    if id == ours {
                        return Self::ResourceName(far, suffix);
                    }
                }
                Self::Original(value)
            }
            (Scope::Message(_), "referenceTaskIds" | "reference_task_ids") => {
                match value.as_array() {
                    Some(refs) if !refs.is_empty() => match named {
                        Some((ours, far)) => Self::References(refs, ours, far),
                        None => Self::EmptyReferences,
                    },
                    None if !value.is_null() => Self::EmptyReferences,
                    _ => Self::Original(value),
                }
            }
            _ => Self::Original(value),
        }
    }

    fn check_replacements(&self, remaining: &mut usize) -> Result<bool, RequestRewriteError> {
        match *self {
            Self::Original(_) => return Ok(false),
            Self::Object(fields, scope, named) => {
                let mut changed = false;
                for (key, value) in fields.iter() {
                    if scope.omits(key) {
                        changed = true;
                        continue;
                    }
                    changed |=
                        Self::field(value, scope, key, named).check_replacements(remaining)?;
                }
                return Ok(changed);
            }
            Self::TaskId(far) => debit(remaining, far.len())?,
            Self::ResourceName(far, suffix) => {
                debit(remaining, TASK_NAME_PREFIX.len())?;
                debit(remaining, far.len())?;
                debit(remaining, suffix.len())?;
            }
            Self::References(refs, ours, far) => {
                for _ in refs
                    .iter()
                    .filter(|reference| reference.as_str() == Some(ours))
                {
                    debit(remaining, far.len())?;
                }
            }
            Self::EmptyReferences => {}
        }
        Ok(true)
    }
}

impl Serialize for RequestValue<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match *self {
            Self::Original(value) => value.serialize(serializer),
            Self::Object(fields, scope, named) => {
                let mut object = serializer.serialize_map(None)?;
                for (key, value) in fields.iter() {
                    if scope.omits(key) {
                        continue;
                    }
                    object.serialize_entry(key, &Self::field(value, scope, key, named))?;
                }
                object.end()
            }
            Self::TaskId(far) => serializer.serialize_str(far),
            Self::ResourceName(far, suffix) => {
                serializer.collect_str(&format_args!("{TASK_NAME_PREFIX}{far}{suffix}"))
            }
            Self::References(refs, ours, far) => {
                let mut array = serializer.serialize_seq(None)?;
                for _ in refs
                    .iter()
                    .filter(|reference| reference.as_str() == Some(ours))
                {
                    array.serialize_element(far)?;
                }
                array.end()
            }
            Self::EmptyReferences => serializer.serialize_seq(Some(0))?.end(),
        }
    }
}

fn push_path_segment(out: &mut String, segment: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let dot_segment = segment == "." || segment == "..";
    for b in segment.bytes() {
        if !dot_segment && (b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')) {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
    }
}

/// An HTTP+JSON request's path (and query) as the agent is sent it: `/tasks/<ours>...` (A2A 0.3.0's
/// `/v1/tasks/<ours>...` too) names `/tasks/<far>...`, the agent's id percent-encoded as one path segment.
/// When `tenant` is given for an A2A 1.0 path, the bound tenant segment is prepended before `/tasks/`.
/// None: the path names no task by `ours`.
pub(crate) fn tail_to_agent_bound(
    tail: &str,
    ours: &str,
    far: &str,
    tenant: Option<&str>,
) -> Option<String> {
    let is_v03 = crate::proto::rest_v03(tail);
    let (prefix, tail) = if is_v03 {
        tail.split_at(crate::proto::REST_V03_PREFIX.len())
    } else {
        ("", tail)
    };
    let rest = tail.strip_prefix("/tasks/")?;
    let (id, after) = rest.split_at(rest.find(['/', ':', '?']).unwrap_or(rest.len()));
    if id != ours {
        return None;
    }
    let tenant = tenant.filter(|t| !is_v03 && !t.is_empty());
    let mut out = String::with_capacity(
        prefix.len() + tail.len() + 3 * far.len() + tenant.map_or(0, |t| 1 + 3 * t.len()),
    );
    out.push_str(prefix);
    if let Some(tenant) = tenant {
        out.push('/');
        push_path_segment(&mut out, tenant);
    }
    out.push_str("/tasks/");
    push_path_segment(&mut out, far);
    out.push_str(after);
    Some(out)
}

/// An HTTP+JSON request's path (and query) as the agent is sent it without a tenant segment.
pub(crate) fn tail_to_agent(tail: &str, ours: &str, far: &str) -> Option<String> {
    tail_to_agent_bound(tail, ours, far, None)
}

/// An agent's answer (a JSON body, or one event's data) as the caller reads it: every task id it states, in
/// every shape the protocol answers with, is busbar's id `ids.ours`; a context id that is the
/// agent's task id is too, and a task reference other than this task is not relayed. The first task id the
/// answer states is the agent's, held in `ids.far` when it was not known. The JSON-RPC envelope's `id`, an error
/// and a part's content are left as the agent wrote them. When given, `seen` reads task metadata before the
/// ids are rewritten. None: not JSON, nothing to rewrite.
pub(crate) fn to_caller(json: &[u8], ids: &mut Ids, seen: Option<&mut Seen>) -> Option<Vec<u8>> {
    let mut root = crate::json::parse(json).ok()?;
    if let Some(seen) = seen {
        note(&root, seen, None);
    }
    if root.get("jsonrpc").is_some() {
        payload(root.get_mut("result")?, ids);
    } else {
        payload(&mut root, ids);
    }
    sonic_rs::to_vec(&root).ok()
}

/// Split an SSE event into lines on `\r\n`, `\n`, or bare `\r` per WHATWG EventSource framing.
pub(crate) fn sse_lines(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = text;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        match rest.find(['\r', '\n']) {
            Some(i) => {
                let line = &rest[..i];
                rest = if rest.as_bytes()[i] == b'\r' && rest.as_bytes().get(i + 1) == Some(&b'\n')
                {
                    &rest[i + 2..]
                } else {
                    &rest[i + 1..]
                };
                Some(line)
            }
            None => {
                let line = rest;
                rest = "";
                Some(line)
            }
        }
    })
}

/// One server-sent event of an agent's stream as the caller reads it: its data, read as one JSON text, is
/// [`to_caller`]'s, stated on one `data:` line where its first data line stood; every other line is kept, and
/// the event ends with its blank line. An event whose data is not JSON is relayed as it came.
pub(crate) fn event_to_caller(event: &[u8], ids: &mut Ids, seen: Option<&mut Seen>) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(event) else {
        return event.to_vec();
    };
    let mut data: Option<Cow<'_, str>> = None;
    for line in sse_lines(text) {
        if let Some(part) = line.strip_prefix("data:") {
            let part = part.strip_prefix(' ').unwrap_or(part);
            match data.as_mut() {
                Some(all) => {
                    let all = all.to_mut();
                    all.push('\n');
                    all.push_str(part);
                }
                None => data = Some(Cow::Borrowed(part)),
            }
        }
    }
    let Some(json) = data.and_then(|data| to_caller(data.as_bytes(), ids, seen)) else {
        return event.to_vec();
    };
    let mut out = Vec::with_capacity(event.len() + json.len());
    let mut stated = false;
    for line in sse_lines(text) {
        if line.starts_with("data:") {
            if !stated {
                out.extend_from_slice(b"data: ");
                out.extend_from_slice(&json);
                out.push(b'\n');
                stated = true;
            }
        } else if !line.is_empty() {
            out.extend_from_slice(line.as_bytes());
            out.push(b'\n');
        }
    }
    out.push(b'\n');
    out
}

/// The payload of one answer or event, in the shapes `note` reads.
fn payload(holder: &mut Value, ids: &mut Ids) {
    if let Some(task) = holder.get_mut("task") {
        return task_object(task, ids);
    }
    if let Some(update) = holder.get_mut("statusUpdate") {
        return status_update(update, ids);
    }
    if let Some(update) = holder.get_mut("artifactUpdate") {
        status_update(update, ids);
        return loose(holder, ids);
    }
    if let Some(message) = holder.get_mut("message") {
        standalone_message(message, ids);
        return loose(holder, ids);
    }
    match holder.get("kind").and_then(|k| k.as_str()) {
        Some("status-update") => status_update(holder, ids),
        Some("artifact-update") => {
            status_update(holder, ids);
            loose(holder, ids);
        }
        Some("message") => {
            standalone_message(holder, ids);
            loose(holder, ids);
        }
        _ => task_object(holder, ids),
    }
}

/// A slot that names the task: busbar's id, the agent's held when it was not known.
/// Once `ids.far` is bound to an upstream task id, a different upstream id is never rewritten into `ids.ours`.
fn task_slot(slot: Option<&mut Value>, ids: &mut Ids) {
    let Some(slot) = slot else {
        return;
    };
    let Some(text) = slot.as_str().filter(|text| !text.is_empty()) else {
        return;
    };
    match ids.far.as_deref() {
        None => ids.far = Some(text.to_owned()),
        Some(expected) if expected != text => return,
        Some(_) => {}
    }
    *slot = Value::from(ids.ours.as_str());
}

/// A context id: busbar's id where it is the agent's task id (an agent may make a task its own context).
fn context_slot(slot: Option<&mut Value>, ids: &Ids) {
    if let Some(slot) = slot.filter(|slot| slot.as_str().is_some_and(|text| ids.far_is(text))) {
        *slot = Value::from(ids.ours.as_str());
    }
}

/// An `id` beside a payload that names no task (a message or an artifact update) is read as the task's.
fn loose(holder: &mut Value, ids: &mut Ids) {
    task_slot(holder.get_mut("id"), ids);
}

/// A task: its id, its context, its status message and its history.
fn task_object(task: &mut Value, ids: &mut Ids) {
    task_slot(task.get_mut("id"), ids);
    context_slot(task.get_mut("contextId"), ids);
    if let Some(message) = task.get_mut("status").and_then(|s| s.get_mut("message")) {
        message_object(message, ids);
    }
    if let Some(history) = task
        .get_mut("history")
        .and_then(JsonValueMutTrait::as_array_mut)
    {
        for message in history.iter_mut() {
            message_object(message, ids);
        }
    }
}

/// A status or artifact update: its task, its context and its status message.
fn status_update(update: &mut Value, ids: &mut Ids) {
    task_slot(update.get_mut("taskId"), ids);
    context_slot(update.get_mut("contextId"), ids);
    if let Some(message) = update.get_mut("status").and_then(|s| s.get_mut("message")) {
        message_object(message, ids);
    }
}

/// A standalone message can identify its task. A message nested in a task or update can only reference it.
fn standalone_message(message: &mut Value, ids: &mut Ids) {
    if ids.far.is_none() {
        ids.far = message
            .get("taskId")
            .or_else(|| message.get("task_id"))
            .and_then(|value| value.as_str())
            .filter(|id| !id.is_empty())
            .map(str::to_owned);
    }
    message_object(message, ids);
}

/// Translate only references to the selected task. A historic message cannot create a public task.
fn message_object(message: &mut Value, ids: &Ids) {
    let Some(fields) = message.as_object_mut() else {
        return;
    };
    // If the nested task used its own private id for its context, omit that reference as well.
    let private_task = fields
        .get(&"taskId")
        .or_else(|| fields.get(&"task_id"))
        .and_then(|value| value.as_str())
        .filter(|id| !id.is_empty() && !ids.far_is(id))
        .map(str::to_owned);
    fields.retain(|key, slot| {
        match key {
            "taskId" | "task_id" => match slot.as_str() {
                Some("") => {}
                Some(id) if ids.far_is(id) => *slot = Value::from(ids.ours.as_str()),
                _ => return false,
            },
            "contextId" | "context_id" => {
                if private_task
                    .as_deref()
                    .is_some_and(|id| slot.as_str() == Some(id))
                {
                    return false;
                }
                context_slot(Some(slot), ids);
            }
            "referenceTaskIds" | "reference_task_ids" => {
                let Some(refs) = slot.as_array_mut() else {
                    return false;
                };
                refs.retain_mut(|reference| {
                    if reference.as_str().is_some_and(|id| ids.far_is(id)) {
                        *reference = Value::from(ids.ours.as_str());
                        true
                    } else {
                        false
                    }
                });
            }
            _ => {}
        }
        true
    });
}

/// The chain key of one task's events.
pub(crate) fn chain_key(task: &str) -> String {
    format!("task_event/{task}")
}

/// A task state the protocol names, folded to one spelling: v0.3's kebab word (`input-required`) and v1.0's enum
/// token (`TASK_STATE_INPUT_REQUIRED`) are the same state. None for anything else.
pub(crate) fn state_word(text: &str) -> Option<&'static str> {
    const WORDS: [&str; 8] = [
        "submitted",
        "working",
        "input-required",
        "auth-required",
        "completed",
        "failed",
        "canceled",
        "rejected",
    ];
    let text = text.strip_prefix("TASK_STATE_").unwrap_or(text);
    // v0.3 also spells the cancelled state with two `l`s in some agents.
    if folds_to(text, "cancelled") {
        return Some("canceled");
    }
    WORDS.into_iter().find(|word| folds_to(text, word))
}

/// `text` is `word` once its `_` read as `-` and its letters as lowercase.
fn folds_to(text: &str, word: &str) -> bool {
    text.len() == word.len()
        && text.bytes().zip(word.bytes()).all(|(t, w)| match t {
            b'_' => w == b'-',
            t => t.to_ascii_lowercase() == w,
        })
}

/// A state nothing leaves.
pub(crate) fn is_terminal(word: &str) -> bool {
    matches!(word, "completed" | "failed" | "canceled" | "rejected")
}

/// Whether a task last recorded in `from` can enter `to`. The first observation may be any state. Only an
/// active task can move to a different state, and it cannot return to `submitted`.
pub(crate) fn moves(from: Option<&str>, to: &str) -> bool {
    match from {
        None => true,
        Some(from) => from != to && !is_terminal(from) && to != "submitted",
    }
}

/// The STORE flags of a task record in `state`: the caller's own, and `LK_RETAIN` once it has finished.
pub(crate) fn record_flags(state: Option<&str>) -> u32 {
    if state.is_some_and(is_terminal) {
        plane::LK_CALLER | plane::LK_RETAIN
    } else {
        plane::LK_CALLER
    }
}

/// The `ttl_s` a task record is stored with in `state` (None = not known yet: active).
pub(crate) fn ttl_for(state: Option<&str>) -> u64 {
    if state.is_some_and(is_terminal) {
        TERMINAL_TTL_S
    } else {
        0
    }
}

/// The chain event kind for a task seen in `state`, coming from `from` (None = first sight).
pub(crate) fn event_kind(from: Option<&str>, state: &str) -> &'static str {
    match state {
        "submitted" => "task.submitted",
        "working" if from.is_some_and(|f| matches!(f, "input-required" | "auth-required")) => {
            "task.resumed"
        }
        "working" => "task.working",
        "input-required" | "auth-required" => "task.interrupted",
        _ => "task.terminal",
    }
}

/// One chain entry: `ts`, `kind`, `context_id`, `agent_id`, `state`, each a u32 big-endian length then its bytes,
/// so no byte can cross a field boundary unseen (the principal is the chain's own caller scope).
pub(crate) fn event_entry(ts: u64, kind: &str, context: &str, agent: &str, state: &str) -> Vec<u8> {
    let ts = ts.to_string();
    let fields = [ts.as_str(), kind, context, agent, state];
    let mut out = Vec::with_capacity(fields.iter().map(|f| 4 + f.len()).sum());
    for field in fields {
        let len = u32::try_from(field.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    out
}

/// What one answer said about one task: its id, its context and its state, as far as it said.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Seen {
    pub id: Option<String>,
    pub context: Option<String>,
    pub state: Option<&'static str>,
}

/// Task metadata in one already parsed JSON answer.
pub(crate) fn seen(root: &Value) -> Seen {
    let mut seen = Seen::default();
    note(root, &mut seen, None);
    seen
}

/// What an agent's answer says about the task it answers about, in every shape the protocol answers with: a
/// JSON-RPC result or an HTTP+JSON body (a task, v1.0's `{task}` or `{statusUpdate}`, v0.3's `kind:
/// status-update`), or the events of an SSE stream, where the last event to state a value is the one that stands.
/// A message result names no task. `head` is the answer from its start and `tail` the end of a long one. The
/// task's id is read from the answer as the agent sent it: the agent's own (the caller reads busbar's,
/// [`to_caller`]).
///
/// The second value is an `id` the answer carries where a task's would be in a shape that names no task (the
/// first such in `head`), which [`to_caller`] reads as the task's too.
#[cfg(test)]
pub(crate) fn heard(head: &[u8], tail: &[u8]) -> (Seen, Option<String>) {
    let mut seen = Seen::default();
    let mut loose = None;
    read(tail, &mut seen, None);
    read(head, &mut seen, Some(&mut loose));
    (seen, loose)
}

/// Fill what `seen` lacks from `body`. A stream's events are read last first and only until nothing is lacking,
/// so a long stream costs its last event, not every one. Lines are split as bytes: a stream cut at a byte bound
/// loses the line it was cut in, never the lines before it.
#[cfg(test)]
fn read(body: &[u8], seen: &mut Seen, mut loose: Option<&mut Option<String>>) {
    if let Ok(root) = crate::json::parse(body) {
        return note(&root, seen, loose);
    }
    for line in body.split(|b| *b == b'\n').rev() {
        if seen.id.is_some() && seen.context.is_some() && seen.state.is_some() {
            return;
        }
        let event = line
            .strip_prefix(b"data:")
            .and_then(|data| std::str::from_utf8(data).ok())
            .and_then(|data| crate::json::parse(data.trim().as_bytes()).ok());
        if let Some(event) = event {
            note(&event, seen, loose.as_deref_mut());
        }
    }
}

fn text(value: Option<&Value>) -> Option<&str> {
    value.and_then(|v| v.as_str())
}

/// Fill what `seen` lacks from one answer or event; it is read after every later one, so what is held stands.
fn note(root: &Value, seen: &mut Seen, loose: Option<&mut Option<String>>) {
    let holder = if root.get("jsonrpc").is_some() {
        match root.get("result") {
            Some(result) => result,
            None => return,
        }
    } else {
        root
    };
    // v1.0 wraps the payload in a one-member object; v0.3 tags it with `kind`. Each names its task in its own member.
    let named = if let Some(task) = holder.get("task") {
        Some((task, "id", None, true))
    } else if let Some(update) = holder.get("statusUpdate") {
        Some((update, "taskId", Some("task_id"), true))
    } else if let Some(message) = holder.get("message") {
        Some((message, "taskId", Some("task_id"), false))
    } else if let Some(update) = holder.get("artifactUpdate") {
        Some((update, "taskId", Some("task_id"), false))
    } else {
        match holder.get("kind").and_then(|k| k.as_str()) {
            Some("status-update") => Some((holder, "taskId", Some("task_id"), true)),
            Some("message" | "artifact-update") => Some((holder, "taskId", Some("task_id"), false)),
            _ => Some((holder, "id", None, true)),
        }
    };
    let id = named.and_then(|(payload, k1, k2, _)| {
        text(payload.get(k1)).or_else(|| k2.and_then(|k| text(payload.get(k))))
    });
    if let Some((payload, _, _, has_status)) = named {
        if (has_status || id.is_some()) && seen.context.is_none() {
            seen.context = text(payload.get("contextId"))
                .or_else(|| text(payload.get("context_id")))
                .map(str::to_owned);
        }
        if has_status && seen.state.is_none() {
            seen.state =
                text(payload.get("status").and_then(|s| s.get("state"))).and_then(state_word);
        }
    }
    match (id, loose) {
        (Some(id), _) if seen.id.is_none() => seen.id = Some(id.to_owned()),
        // Earlier events are read later, so the first event's is the one left standing.
        (None, Some(loose)) => {
            if let Some(id) = text(holder.get("task").unwrap_or(holder).get("id")) {
                *loose = Some(id.to_owned());
            }
        }
        _ => {}
    }
}
