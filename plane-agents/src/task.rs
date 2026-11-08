// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Caller-scoped task records (`task/<id>`), transition event chains (`task_event/<id>`), and bidirectional task ID translation.
//! Busbar mints caller-facing IDs from host CSPRNG so upstream IDs never leak to callers (for anonymous callers, the ID is the bearer capability).

use std::borrow::Cow;
use std::io;

use busbar_plugin_sdk::plane;
use busbar_plugin_sdk::spans::{self, Span};
use serde::ser::{SerializeMap, SerializeSeq, Serializer};
use serde::Serialize;

use crate::canonical;
use crate::json::{self, members, Array, Object, Value};
use crate::proto::{self, Op};

pub(crate) const TERMINAL_TTL_S: u64 = 300;
pub(crate) const FINISHED_MAX: u64 = 4096;
pub(crate) const STREAM_CEILING_S: u64 = 600;
pub(crate) const MINT_BYTES: usize = 16;
pub(crate) const RESOURCE_TYPE: &str = "a2a.busbar/task";
pub(crate) const ABOUT_TASK: &str = "about_task";

#[derive(Serialize)]
struct UnreachedStatus<'a> {
    state: &'a str,
}

#[derive(Serialize)]
struct UnreachedV1<'a> {
    #[serde(rename = "contextId")]
    context_id: &'a str,
    id: &'a str,
    status: UnreachedStatus<'a>,
}

#[derive(Serialize)]
struct UnreachedV03<'a> {
    #[serde(rename = "contextId")]
    context_id: &'a str,
    id: &'a str,
    kind: &'static str,
    status: UnreachedStatus<'a>,
}

/// A canonical state word ([`state_word`]) as A2A 1.0 spells it; no state, or a word that is none, is unspecified.
pub(crate) fn v1_state(state: Option<&str>) -> &'static str {
    match state {
        Some("submitted") => "TASK_STATE_SUBMITTED",
        Some("working") => "TASK_STATE_WORKING",
        Some("input-required") => "TASK_STATE_INPUT_REQUIRED",
        Some("auth-required") => "TASK_STATE_AUTH_REQUIRED",
        Some("completed") => "TASK_STATE_COMPLETED",
        Some("failed") => "TASK_STATE_FAILED",
        Some("canceled") => "TASK_STATE_CANCELED",
        Some("rejected") => "TASK_STATE_REJECTED",
        _ => "TASK_STATE_UNSPECIFIED",
    }
}

pub(crate) fn write_unreached(
    ours: &str,
    state: &str,
    v1: bool,
) -> Result<Vec<u8>, crate::json::Error> {
    if v1 {
        busbar_plugin_sdk::json::to_vec(&UnreachedV1 {
            context_id: ours,
            id: ours,
            status: UnreachedStatus {
                state: v1_state(Some(state)),
            },
        })
    } else {
        busbar_plugin_sdk::json::to_vec(&UnreachedV03 {
            context_id: ours,
            id: ours,
            kind: "task",
            status: UnreachedStatus { state },
        })
    }
}

pub(crate) fn record_key(task: &str) -> String {
    format!("task/{task}")
}

// Encodes 16 random bytes as 22-char unpadded base64url (RFC 4648 §5).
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
        for sextet in &sextets[..=chunk.len()] {
            out.push(char::from(ALPHABET[usize::from(*sextet)]));
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Ids {
    pub ours: String,
    pub far: Option<String>,
}

impl Ids {
    pub(crate) fn fresh(ours: String) -> Self {
        Ids { ours, far: None }
    }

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

#[cfg(test)]
pub(crate) fn record(ours: &str, agent: &str, state: Option<&str>, far: &str) -> (usize, Vec<u8>) {
    record_stamped(ours, agent, state, far, None, None)
}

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

// Value layout: `<agent>\n<state>[\x1f<at>\x1f<context>[\x1f<tenant>]]\n<far>` (`far` last so it may contain newlines).
pub(crate) fn record_bound(
    ours: &str,
    agent: &str,
    state: Option<&str>,
    far: &str,
    at: Option<u64>,
    context: Option<&str>,
    tenant: Option<&str>,
) -> (usize, Vec<u8>) {
    let state_str = state.unwrap_or_default();
    let tenant = tenant.filter(|t| !t.is_empty());
    let key_len = 5 + ours.len();
    let extra = if at.is_some() || context.is_some() || tenant.is_some() {
        24 + context.map_or(0, str::len) + tenant.map_or(0, str::len)
    } else {
        0
    };
    let mut tail =
        Vec::with_capacity(key_len + agent.len() + state_str.len() + far.len() + extra + 2);
    tail.extend_from_slice(b"task/");
    tail.extend_from_slice(ours.as_bytes());
    tail.extend_from_slice(agent.as_bytes());
    tail.push(b'\n');
    tail.extend_from_slice(state_str.as_bytes());
    if at.is_some() || context.is_some() || tenant.is_some() {
        tail.push(UNIT_BYTE);
        if let Some(at) = at {
            let mut buf = [0u8; 20];
            tail.extend_from_slice(json::format_u64(at, &mut buf).as_bytes());
        }
        tail.push(UNIT_BYTE);
        escape_unit_bytes(&mut tail, context.unwrap_or_default());
        if let Some(tenant) = tenant {
            tail.push(UNIT_BYTE);
            escape_unit_bytes(&mut tail, tenant);
        }
    }
    tail.push(b'\n');
    tail.extend_from_slice(far.as_bytes());
    (key_len, tail)
}

fn escape_unit_bytes(out: &mut Vec<u8>, text: &str) {
    let bytes = text.as_bytes();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        let esc: &[u8] = match b {
            b'%' => b"%25",
            b'\n' => b"%0A",
            UNIT_BYTE => b"%1F",
            _ => continue,
        };
        out.extend_from_slice(&bytes[start..i]);
        out.extend_from_slice(esc);
        start = i + 1;
    }
    out.extend_from_slice(&bytes[start..]);
}

fn unescape_unit(text: &str) -> String {
    text.replace("%0A", "\n")
        .replace("%1F", "\u{1f}")
        .replace("%25", "%")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Held {
    pub agent: String,
    pub state: Option<&'static str>,
    // `None` means the task was refused before reaching an agent; any upstream request must treat it as TASK_NOT_FOUND.
    pub far: Option<String>,
    pub at: Option<u64>,
    pub context: Option<String>,
    pub tenant: Option<String>,
}

const UNIT: char = '\u{1f}';
const UNIT_BYTE: u8 = 0x1f;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RequestRewriteError {
    AmbiguousTask,
    Limit,
    Serialization,
    Allocation,
}

// Rewrites only the admitted task ID and strips other task references; `Ok(None)` keeps the original bytes.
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
    let mut count = RewriteCount {
        remaining: limit,
        exceeded: false,
    };
    if busbar_plugin_sdk::json::to_writer(&mut count, &request).is_err() {
        return Err(if count.exceeded {
            RequestRewriteError::Limit
        } else {
            RequestRewriteError::Serialization
        });
    }
    let len = limit - count.remaining;
    let mut out = Vec::new();
    out.try_reserve_exact(len)
        .map_err(|_| RequestRewriteError::Allocation)?;
    out.resize(len, 0);
    let mut remaining = out.as_mut_slice();
    busbar_plugin_sdk::json::to_writer(&mut remaining, &request)
        .map_err(|_| RequestRewriteError::Serialization)?;
    if !remaining.is_empty() {
        return Err(RequestRewriteError::Serialization);
    }
    Ok(Some(out))
}

fn folds_to_name(key: &str, name: &str) -> bool {
    if key == name {
        return false;
    }
    let mut kb = key.chars().map(|c| match c {
        '\u{017f}' => 's',
        '\u{212a}' => 'k',
        c => c.to_ascii_lowercase(),
    });
    let mut nb = name.chars().map(|c| c.to_ascii_lowercase());
    loop {
        match (kb.next(), nb.next()) {
            (Some(a), Some(b)) if a == b => continue,
            (None, None) => return true,
            _ => return false,
        }
    }
}

fn has_shadow_member(value: &Value, names: &[&str]) -> bool {
    value
        .as_object()
        .into_iter()
        .flat_map(crate::json::Object::iter)
        .any(|(k, _)| names.iter().any(|n| folds_to_name(k, n)))
}

// Every occurrence of a task selector must agree with `admitted` (id takes precedence over name as in `proto::task_reference`).
fn matches_admitted_task(root: &Value, op: Op, rpc: bool, admitted: Option<&str>) -> bool {
    if rpc {
        if has_shadow_member(root, &["jsonrpc", "id", "method", "params"]) {
            return false;
        }
        for params in members(root, "params") {
            if has_shadow_member(
                params,
                &["id", "name", "taskId", "message", "configuration"],
            ) {
                return false;
            }
            for message in members(params, "message") {
                if has_shadow_member(message, &["taskId", "contextId", "referenceTaskIds"]) {
                    return false;
                }
            }
        }
    }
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
        // The agent may read another selector than the one admitted here, so none may name another task. On a
        // push-config verb `id` and `name` can be the config's own.
        if !op.is_push_config()
            && (members(params, "taskId")
                .any(|value| !value.is_null() && value.as_str() != admitted)
                || members(params, "name")
                    .filter_map(|value| value.as_str().and_then(proto::task_of_name))
                    .any(|task| Some(task) != admitted))
        {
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
    exceeded: bool,
}

impl io::Write for RewriteCount {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if debit(&mut self.remaining, bytes.len()).is_err() {
            self.exceeded = true;
            return Err(io::Error::from(io::ErrorKind::FileTooLarge));
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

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

// Immutable view preserving duplicate keys in document order so we validate and emit every occurrence.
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

// Rewrites `/tasks/<ours>` (and `/v1/tasks/<ours>`) to `/tasks/<far>`, prepending any bound A2A 1.0 tenant.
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

pub(crate) fn tail_to_agent(tail: &str, ours: &str, far: &str) -> Option<String> {
    tail_to_agent_bound(tail, ours, far, None)
}

// Replaces unpaired UTF-16 surrogate escapes (`\uD800`-`\uDFFF`) with `\ufffd` in place (same byte length).
pub(crate) fn mend_lone_surrogates(json: &[u8]) -> Cow<'_, [u8]> {
    fn hex4(bytes: &[u8]) -> Option<u16> {
        if bytes.len() < 4 {
            return None;
        }
        let mut val = 0u16;
        for &b in &bytes[..4] {
            let d = match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => return None,
            };
            val = (val << 4) | u16::from(d);
        }
        Some(val)
    }

    if memchr::memmem::find(json, b"\\u").is_none() {
        return Cow::Borrowed(json);
    }
    let mut out: Option<Vec<u8>> = None;
    let mut in_str = false;
    let mut i = 0;
    while i < json.len() {
        let b = json[i];
        if !in_str {
            if b == b'"' {
                in_str = true;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = false;
            i += 1;
            continue;
        }
        if b != b'\\' {
            i += 1;
            continue;
        }
        if json.get(i + 1) == Some(&b'u') {
            if let Some(code) = json.get(i + 2..).and_then(hex4) {
                if (0xD800..=0xDBFF).contains(&code) {
                    let paired = json.get(i + 6..i + 8) == Some(b"\\u")
                        && json
                            .get(i + 8..)
                            .and_then(hex4)
                            .is_some_and(|low| (0xDC00..=0xDFFF).contains(&low));
                    if paired {
                        i += 12;
                        continue;
                    }
                    let buf = out.get_or_insert_with(|| json.to_vec());
                    buf[i + 2..i + 6].copy_from_slice(b"fffd");
                    i += 6;
                    continue;
                } else if (0xDC00..=0xDFFF).contains(&code) {
                    let buf = out.get_or_insert_with(|| json.to_vec());
                    buf[i + 2..i + 6].copy_from_slice(b"fffd");
                    i += 6;
                    continue;
                }
                i += 6;
                continue;
            }
        }
        i += 2;
    }
    match out {
        Some(buf) => Cow::Owned(buf),
        None => Cow::Borrowed(json),
    }
}

// Rewrites upstream task IDs in a JSON response/event back to `ids.ours`, binding `ids.far` on first sight.
// Validates and rewrites directly over wire spans without building a `Value` DOM tree.
pub(crate) fn to_caller(json: &[u8], ids: &mut Ids, seen: Option<&mut Seen>) -> Option<Vec<u8>> {
    let json = mend_lone_surrogates(json);
    let json = json.as_ref();
    if !crate::json::valid(json) {
        return None;
    }
    let root = Span::new(json::skip_ws(json, 0), json.len());

    let mut edits = CallerEdits::default();
    if json.get(root.start) == Some(&b'{') {
        let mut has_jsonrpc = false;
        let mut has_payload = false;
        let mut results = Vec::new();
        spans::scan(json, root.start, |m| {
            if m.is("jsonrpc") {
                has_jsonrpc = true;
            } else if m.is("result") {
                results.push(m.value());
            } else if PAYLOAD_MEMBERS.iter().any(|name| m.is(name)) {
                has_payload = true;
            }
        })?;
        // An envelope that forgot its `jsonrpc` member still holds its payload in `result`: its own `id` is the
        // request's. A payload never needs `result`, so one that states a payload member is read as the payload.
        let envelope = has_jsonrpc || (!results.is_empty() && !has_payload);
        let last = if envelope { *results.last()? } else { root };
        if let Some(seen) = seen {
            note_holder_span(json, last, seen);
        }
        plan_payload(json, last, ids, &mut edits);
        if envelope {
            // The caller is sent every repeat; only the last one binds the task.
            for &earlier in &results[..results.len() - 1] {
                plan_payload(json, earlier, ids, &mut edits);
            }
        }
        edits.finish();
    }

    let mut out = Vec::with_capacity(json.len().saturating_add(32));
    let rewrite = CallerRewrite {
        edits: &edits,
        ours: &ids.ours,
    };
    canonical::write(json, &rewrite, &mut out)?;
    Some(out)
}

// What tells a bare or wrapped payload from a JSON-RPC envelope.
const PAYLOAD_MEMBERS: [&str; 6] = [
    "task",
    "message",
    "statusUpdate",
    "artifactUpdate",
    "kind",
    "status",
];

// WHATWG EventSource line splitting (`\r\n`, `\n`, or bare `\r`).
pub(crate) fn sse_lines(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = text;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        match memchr::memchr2(b'\r', b'\n', rest.as_bytes()) {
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

pub(crate) fn event_to_caller(event: &[u8], ids: &mut Ids, seen: Option<&mut Seen>) -> Vec<u8> {
    // An SSE reader replaces invalid bytes and still reads the event, so its ids are rewritten all the same.
    let text = String::from_utf8_lossy(event);
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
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

#[derive(Default)]
struct CallerEdits {
    /// Sorted `value_start` byte offsets of string values to replace with `ids.ours`.
    replace_with_ours: Vec<usize>,
    /// Sorted `key_start` byte offsets of object members to drop.
    remove_member: Vec<usize>,
    /// Sorted `(value_start, kept_count)` of `referenceTaskIds` arrays to emit as `[ours, ...]`.
    replace_refs: Vec<(usize, usize)>,
}

impl CallerEdits {
    fn finish(&mut self) {
        self.replace_with_ours.sort_unstable();
        self.remove_member.sort_unstable();
        self.replace_refs.sort_unstable_by_key(|&(start, _)| start);
    }

    fn replaces_with_ours(&self, start: usize) -> bool {
        self.replace_with_ours.binary_search(&start).is_ok()
    }

    fn removes_member(&self, key_start: usize) -> bool {
        self.remove_member.binary_search(&key_start).is_ok()
    }

    fn replaces_refs(&self, start: usize) -> Option<usize> {
        self.replace_refs
            .binary_search_by_key(&start, |&(s, _)| s)
            .ok()
            .map(|idx| self.replace_refs[idx].1)
    }
}

struct CallerRewrite<'a> {
    edits: &'a CallerEdits,
    ours: &'a str,
}

impl canonical::Edits for CallerRewrite<'_> {
    fn removes_member(&self, key_start: usize) -> bool {
        self.edits.removes_member(key_start)
    }

    fn replace(&self, value_start: usize, out: &mut Vec<u8>) -> bool {
        if self.edits.replaces_with_ours(value_start) {
            json::quote_bytes_into(out, self.ours);
            return true;
        }
        let Some(count) = self.edits.replaces_refs(value_start) else {
            return false;
        };
        out.push(b'[');
        for i in 0..count {
            if i > 0 {
                out.push(b',');
            }
            json::quote_bytes_into(out, self.ours);
        }
        out.push(b']');
        true
    }
}

fn note_holder_span(doc: &[u8], holder: Span, seen: &mut Seen) {
    if doc.get(holder.start) != Some(&b'{') {
        return;
    }
    let mut task_span = None;
    let mut status_update_span = None;
    let mut message_span = None;
    let mut artifact_update_span = None;
    let mut kind_span = None;
    if spans::scan(doc, holder.start, |m| {
        if m.is("task") {
            task_span = Some(m.value());
        } else if m.is("statusUpdate") {
            status_update_span = Some(m.value());
        } else if m.is("message") {
            message_span = Some(m.value());
        } else if m.is("artifactUpdate") {
            artifact_update_span = Some(m.value());
        } else if m.is("kind") {
            kind_span = Some(m.value());
        }
    })
    .is_none()
    {
        return;
    }
    let (payload_span, k1, k2, has_status) = if let Some(span) = task_span {
        (span, "id", None, true)
    } else if let Some(span) = status_update_span {
        (span, "taskId", Some("task_id"), true)
    } else if let Some(span) = message_span {
        (span, "taskId", Some("task_id"), false)
    } else if let Some(span) = artifact_update_span {
        (span, "taskId", Some("task_id"), false)
    } else {
        match kind_span
            .and_then(|s| json::decode_string(s.of(doc)))
            .as_deref()
        {
            Some("status-update") => (holder, "taskId", Some("task_id"), true),
            Some("message" | "artifact-update") => (holder, "taskId", Some("task_id"), false),
            _ => (holder, "id", None, true),
        }
    };
    if doc.get(payload_span.start) != Some(&b'{') {
        return;
    }
    let mut id1 = None;
    let mut id2 = None;
    let mut ctx1 = None;
    let mut ctx2 = None;
    let mut status_span = None;
    let _ = spans::scan(doc, payload_span.start, |m| {
        if m.is(k1) {
            id1 = Some(m.value());
        } else if k2.is_some_and(|k| m.is(k)) {
            id2 = Some(m.value());
        } else if m.is("contextId") {
            ctx1 = Some(m.value());
        } else if m.is("context_id") {
            ctx2 = Some(m.value());
        } else if m.is("status") {
            status_span = Some(m.value());
        }
    });
    let id = id1
        .and_then(|s| json::decode_string(s.of(doc)))
        .or_else(|| id2.and_then(|s| json::decode_string(s.of(doc))));
    if (has_status || id.is_some()) && seen.context.is_none() {
        seen.context = ctx1
            .and_then(|s| json::decode_string(s.of(doc)))
            .or_else(|| ctx2.and_then(|s| json::decode_string(s.of(doc))))
            .map(Cow::into_owned);
    }
    if has_status && seen.state.is_none() {
        if let Some(st) = status_span {
            seen.state = json::last_member(doc, st.start, "state")
                .and_then(|s| json::decode_string(s.of(doc)))
                .and_then(|s| state_word(&s));
        }
    }
    if let Some(id) = id {
        if seen.id.is_none() {
            seen.id = Some(id.into_owned());
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Arm {
    Task,
    StatusUpdate,
    ArtifactUpdate,
    Message,
}

// Every payload arm is rewritten, repeats included: the caller is sent all of them. The first arm in `Arm` order that
// names a task binds it.
fn plan_payload(doc: &[u8], holder: Span, ids: &mut Ids, edits: &mut CallerEdits) {
    if doc.get(holder.start) != Some(&b'{') {
        return;
    }
    let mut arms: Vec<(Arm, Span)> = Vec::new();
    let mut kind_span = None;
    let mut loose_id = None;
    if spans::scan(doc, holder.start, |m| {
        if m.is("task") {
            arms.push((Arm::Task, m.value()));
        } else if m.is("statusUpdate") {
            arms.push((Arm::StatusUpdate, m.value()));
        } else if m.is("artifactUpdate") {
            arms.push((Arm::ArtifactUpdate, m.value()));
        } else if m.is("message") {
            arms.push((Arm::Message, m.value()));
        } else if m.is("kind") {
            kind_span = Some(m.value());
        } else if m.is("id") {
            loose_id = Some(m.value());
        }
    })
    .is_none()
    {
        return;
    }
    let mut loose = [loose_id];
    if arms.is_empty() {
        let arm = match kind_span
            .and_then(|s| json::decode_string(s.of(doc)))
            .as_deref()
        {
            Some("status-update") => Arm::StatusUpdate,
            Some("artifact-update") => Arm::ArtifactUpdate,
            Some("message") => Arm::Message,
            _ => Arm::Task,
        };
        plan_arm(doc, arm, holder, ids, edits);
        if matches!(arm, Arm::ArtifactUpdate | Arm::Message) {
            plan_ids(doc, holder, &loose, &["id"], ids, edits);
        }
        return;
    }
    arms.sort_by_key(|&(arm, _)| arm);
    if matches!(arms[0].0, Arm::Task | Arm::StatusUpdate) {
        // Such an arm names its own task: an `id` beside it only ever restates one.
        loose = [None];
    }
    for &(arm, span) in &arms {
        plan_arm(doc, arm, span, ids, edits);
    }
    plan_ids(doc, holder, &loose, &["id"], ids, edits);
}

fn plan_arm(doc: &[u8], arm: Arm, span: Span, ids: &mut Ids, edits: &mut CallerEdits) {
    match arm {
        Arm::Task => plan_task_object(doc, span, ids, edits),
        Arm::StatusUpdate | Arm::ArtifactUpdate => plan_status_update(doc, span, ids, edits),
        Arm::Message => plan_standalone_message(doc, span, ids, edits),
    }
}

// Binds `ids.far` on first sight from the first of `selectors` that names a task, then rewrites every occurrence of
// `names` in `holder` that states it, repeats included. Once `ids.far` is bound, a different upstream task ID is
// never rewritten into `ids.ours`.
fn plan_ids(
    doc: &[u8],
    holder: Span,
    selectors: &[Option<Span>],
    names: &[&str],
    ids: &mut Ids,
    edits: &mut CallerEdits,
) {
    if ids.far.is_none() {
        ids.far = selectors
            .iter()
            .flatten()
            .filter_map(|span| json::decode_string(span.of(doc)))
            .find(|id| !id.is_empty())
            .map(Cow::into_owned);
    }
    let _ = spans::scan(doc, holder.start, |m| {
        if names.iter().any(|name| m.is(name))
            && json::decode_string(m.value().of(doc)).is_some_and(|text| ids.far_is(&text))
        {
            edits.replace_with_ours.push(m.value_start);
        }
    });
}

fn plan_task_object(doc: &[u8], task: Span, ids: &mut Ids, edits: &mut CallerEdits) {
    if doc.get(task.start) != Some(&b'{') {
        return;
    }
    let mut id_span = None;
    let mut statuses = Vec::new();
    let mut histories = Vec::new();
    let _ = spans::scan(doc, task.start, |m| {
        if m.is("id") {
            id_span = Some(m.value());
        } else if m.is("status") {
            statuses.push(m.value());
        } else if m.is("history") {
            histories.push(m.value());
        }
    });
    let names = ["id", "contextId", "context_id"];
    plan_ids(doc, task, &[id_span], &names, ids, edits);
    plan_statuses(doc, &statuses, ids, edits);
    for history in histories {
        let _ = json::for_each_array(doc, history.start, |msg| {
            plan_message_object(doc, msg, ids, edits);
        });
    }
}

fn plan_statuses(doc: &[u8], statuses: &[Span], ids: &Ids, edits: &mut CallerEdits) {
    for status in statuses {
        let _ = spans::scan(doc, status.start, |m| {
            if m.is("message") {
                plan_message_object(doc, m.value(), ids, edits);
            }
        });
    }
}

fn plan_status_update(doc: &[u8], update: Span, ids: &mut Ids, edits: &mut CallerEdits) {
    if doc.get(update.start) != Some(&b'{') {
        return;
    }
    let mut camel = None;
    let mut snake = None;
    let mut statuses = Vec::new();
    let _ = spans::scan(doc, update.start, |m| {
        if m.is("taskId") {
            camel = Some(m.value());
        } else if m.is("task_id") {
            snake = Some(m.value());
        } else if m.is("status") {
            statuses.push(m.value());
        }
    });
    let names = ["taskId", "task_id", "contextId", "context_id"];
    plan_ids(doc, update, &[camel, snake], &names, ids, edits);
    plan_statuses(doc, &statuses, ids, edits);
}

// A standalone message may bind `ids.far`; nested/history messages only translate references to the selected task.
fn plan_standalone_message(doc: &[u8], message: Span, ids: &mut Ids, edits: &mut CallerEdits) {
    if doc.get(message.start) != Some(&b'{') {
        return;
    }
    if ids.far.is_none() {
        let mut camel = None;
        let mut snake = None;
        let _ = spans::scan(doc, message.start, |m| {
            if m.is("taskId") {
                camel = Some(m.value());
            } else if m.is("task_id") {
                snake = Some(m.value());
            }
        });
        ids.far = camel
            .or(snake)
            .and_then(|span| json::decode_string(span.of(doc)))
            .filter(|id| !id.is_empty())
            .map(Cow::into_owned);
    }
    plan_message_object(doc, message, ids, edits);
}

fn plan_message_object(doc: &[u8], message: Span, ids: &Ids, edits: &mut CallerEdits) {
    if doc.get(message.start) != Some(&b'{') {
        return;
    }
    let mut last_camel = None;
    let mut last_snake = None;
    let _ = spans::scan(doc, message.start, |m| {
        if m.is("taskId") {
            last_camel = Some(m.value());
        } else if m.is("task_id") {
            last_snake = Some(m.value());
        }
    });
    // If the nested task used its own private id for its context, omit that reference as well.
    let private_task = last_camel
        .or(last_snake)
        .and_then(|span| json::decode_string(span.of(doc)))
        .filter(|id| !id.is_empty() && !ids.far_is(id));

    let _ = spans::scan(doc, message.start, |m| {
        if m.is("taskId") || m.is("task_id") {
            match json::decode_string(m.value().of(doc)) {
                Some(ref s) if s.is_empty() => {}
                Some(ref s) if ids.far_is(s) => edits.replace_with_ours.push(m.value_start),
                _ => edits.remove_member.push(m.key_start),
            }
        } else if m.is("contextId") || m.is("context_id") {
            if let Some(ref s) = json::decode_string(m.value().of(doc)) {
                if private_task.as_deref().is_some_and(|id| id == s.as_ref()) {
                    edits.remove_member.push(m.key_start);
                } else if ids.far_is(s) {
                    edits.replace_with_ours.push(m.value_start);
                }
            }
        } else if m.is("referenceTaskIds") || m.is("reference_task_ids") {
            if doc.get(m.value_start) != Some(&b'[') {
                edits.remove_member.push(m.key_start);
            } else {
                let mut count = 0usize;
                let _ = json::for_each_array(doc, m.value_start, |el| {
                    if json::decode_string(el.of(doc)).is_some_and(|s| ids.far_is(&s)) {
                        count += 1;
                    }
                });
                edits.replace_refs.push((m.value_start, count));
            }
        }
    });
}

pub(crate) fn chain_key(task: &str) -> String {
    format!("task_event/{task}")
}

// Normalizes v0.3 kebab-case and v1.0 `TASK_STATE_*` enum spellings to one canonical word.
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
    // Some v0.3 agents spell "canceled" with two `l`s.
    if folds_to(text, "cancelled") {
        return Some("canceled");
    }
    WORDS.into_iter().find(|word| folds_to(text, word))
}

fn folds_to(text: &str, word: &str) -> bool {
    text.len() == word.len()
        && text.bytes().zip(word.bytes()).all(|(t, w)| match t {
            b'_' => w == b'-',
            t => t.to_ascii_lowercase() == w,
        })
}

pub(crate) fn is_terminal(word: &str) -> bool {
    matches!(word, "completed" | "failed" | "canceled" | "rejected")
}

pub(crate) fn moves(from: Option<&str>, to: &str) -> bool {
    match from {
        None => true,
        Some(from) => from != to && !is_terminal(from) && to != "submitted",
    }
}

pub(crate) fn record_flags(state: Option<&str>) -> u32 {
    if state.is_some_and(is_terminal) {
        plane::LK_CALLER | plane::LK_RETAIN
    } else {
        plane::LK_CALLER
    }
}

pub(crate) fn ttl_for(state: Option<&str>) -> u64 {
    if state.is_some_and(is_terminal) {
        TERMINAL_TTL_S
    } else {
        0
    }
}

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

// Length-prefixed (u32 BE) fields prevent field-boundary smuggling in the sealed event chain.
pub(crate) fn event_entry(ts: u64, kind: &str, context: &str, agent: &str, state: &str) -> Vec<u8> {
    let mut ts_buf = [0u8; 20];
    let ts = json::format_u64(ts, &mut ts_buf);
    let fields = [ts, kind, context, agent, state];
    let mut out = Vec::with_capacity(fields.iter().map(|f| 4 + f.len()).sum());
    for field in fields {
        let len = u32::try_from(field.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    out
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Seen {
    pub id: Option<String>,
    pub context: Option<String>,
    pub state: Option<&'static str>,
}

pub(crate) fn seen(root: &Value) -> Seen {
    let mut seen = Seen::default();
    note(root, &mut seen, None);
    seen
}

#[cfg(test)]
pub(crate) fn heard(head: &[u8], tail: &[u8]) -> (Seen, Option<String>) {
    let mut seen = Seen::default();
    let mut loose = None;
    read(tail, &mut seen, None);
    read(head, &mut seen, Some(&mut loose));
    (seen, loose)
}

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
