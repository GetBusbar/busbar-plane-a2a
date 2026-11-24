// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CLIENT LEGS (docs/a2a.md "Reaching an agent over the binding its card declares"; PM ruling XD-5). Busbar
//! reaches each registered agent at its configured `url` over the binding its verified card declares: JSON-RPC,
//! HTTP+JSON or gRPC, at A2A 0.3 or 1.0. A caller's call is spelled the way the agent's interface takes it, and the
//! agent's answer the way the caller asked, both ways through the one A2A data model the two versions share.
//!
//! * [`declared`] reads the interfaces a card declares into one word an agent keeps beside its verification
//!   (`crate::Agent::legs`): only a card the trust book just served is ever read for it, so the leg a call goes out on
//!   is always one a verified card named. A card's interface URLs are never dialled: core dials the registration's
//!   configured `url`, as for every call.
//! * [`reach`] picks the leg: the caller's own when the card declares it, else the plane's relay form, else the
//!   card's first, in the card's order.
//! * [`request`] spells a call (the relay form's body, or an HTTP+JSON tail) on a leg; [`mirror`] spells busbar's own
//!   push-callback registration on it.
//! * [`Answer`] reads the agent's answer on its leg (whole, or event by event) and states it in the relay form, which
//!   the session then relays under busbar's task id exactly as it relays an agent on the caller's own leg.
//!
//! Every map is pure and writes its members in a fixed order ([`J`]), so one call is always spelled the same bytes.

use std::borrow::Cow;

use serde::ser::{SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::records::{tag as generic, Records};

use crate::grpc;
use crate::json;
use crate::proto::{self, Binding, Op, RpcFail};
use crate::task;

/// One interface busbar can speak: a binding at an A2A version (`v1`: 1.0; else 0.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Leg {
    pub(crate) binding: Binding,
    pub(crate) v1: bool,
}

impl Leg {
    pub(crate) const fn new(binding: Binding, v1: bool) -> Leg {
        Leg { binding, v1 }
    }

    /// Busbar has a client for it: every binding at either version, but gRPC at 1.0 only. A2A 0.3.0's own gRPC
    /// binding (package `a2a.v1`) is another service with other messages, which busbar does not speak.
    const fn speakable(self) -> bool {
        !matches!(self.binding, Binding::Grpc) || self.v1
    }

    const fn code(self) -> u64 {
        let binding = match self.binding {
            Binding::JsonRpc => 0,
            Binding::Rest => 1,
            Binding::Grpc => 2,
        };
        binding * 2 + self.v1 as u64 + 1
    }

    const fn of_code(code: u64) -> Option<Leg> {
        let binding = match code {
            1 | 2 => Binding::JsonRpc,
            3 | 4 => Binding::Rest,
            5 | 6 => Binding::Grpc,
            _ => return None,
        };
        Some(Leg {
            binding,
            v1: code % 2 == 0,
        })
    }

    /// The `A2A-Version` the agent is sent on this leg (A2A 1.0 section 3.6: `Major.Minor`).
    pub(crate) const fn version(self) -> &'static [u8] {
        if self.v1 {
            b"1.0"
        } else {
            b"0.3"
        }
    }
}

/// [`declared`]'s word: set once a card was read.
const READ: u64 = 1 << 63;
/// [`declared`]'s word: the card declared at least one interface (busbar may have a client for none of them).
const ANY: u64 = 1 << 62;
/// How many legs one word holds (four bits each, in the card's order).
const SLOTS: u64 = 15;

/// The legs a [`declared`] word names, in the card's order.
fn legs(word: u64) -> impl Iterator<Item = Leg> {
    (0..SLOTS).map_while(move |slot| Leg::of_code((word >> (4 * slot)) & 0xF))
}

/// The interfaces a verified card declares, as one word (0 is "no card read yet"): A2A 1.0's
/// `supportedInterfaces[]` (`protocolBinding`, `protocolVersion`), else A2A 0.3.0's `preferredTransport` (JSON-RPC
/// when it names none, as 0.3.0 section 5.6 says) and `additionalInterfaces[].transport` at the card's
/// `protocolVersion`. An interface busbar has no client for is counted as declared, never kept.
pub(crate) fn declared(card: &[u8]) -> u64 {
    let mut word = READ;
    let Ok(root) = json::parse(card) else {
        return word;
    };
    let mut add = |binding: Option<&str>, v1: Option<bool>| {
        word |= ANY;
        let Some((binding, v1)) = binding.and_then(binding_of).zip(v1) else {
            return;
        };
        let leg = Leg::new(binding, v1);
        let held = legs(word).count() as u64;
        if leg.speakable() && held < SLOTS && legs(word).all(|have| have != leg) {
            word |= leg.code() << (4 * held);
        }
    };
    let listed = root
        .get("supportedInterfaces")
        .and_then(|list| list.as_array())
        .filter(|list| !list.is_empty());
    if let Some(list) = listed {
        for interface in list.iter() {
            add(
                interface.get("protocolBinding").as_str(),
                version_v1(interface.get("protocolVersion"), true),
            );
        }
    } else if ["url", "preferredTransport", "additionalInterfaces"]
        .iter()
        .any(|key| root.get(*key).is_some())
    {
        let v1 = version_v1(root.get("protocolVersion"), false);
        add(
            Some(root.get("preferredTransport").as_str().unwrap_or("JSONRPC")),
            v1,
        );
        let more = root
            .get("additionalInterfaces")
            .and_then(|list| list.as_array());
        for interface in more.into_iter().flat_map(|list| list.iter()) {
            add(interface.get("transport").as_str(), v1);
        }
    }
    word
}

/// An interface's binding word (A2A: `JSONRPC`, `HTTP+JSON`, `GRPC`, case-insensitively).
fn binding_of(word: &str) -> Option<Binding> {
    let word = word.trim();
    if word.eq_ignore_ascii_case("JSONRPC") {
        Some(Binding::JsonRpc)
    } else if word.eq_ignore_ascii_case("HTTP+JSON") || word.eq_ignore_ascii_case("REST") {
        Some(Binding::Rest)
    } else if word.eq_ignore_ascii_case("GRPC") {
        Some(Binding::Grpc)
    } else {
        None
    }
}

/// Only the supported major/minor pairs are selectable. Numeric patch versions do not
/// affect compatibility (A2A 1.0 §3.6); only a genuinely absent field uses the legacy default.
fn version_v1(version: Option<&Value>, default: bool) -> Option<bool> {
    let Some(version) = version else {
        return Some(default);
    };
    let pair = proto::version_parts(version.as_str()?.trim().as_bytes())?;
    match pair {
        (b"0", b"3") => Some(false),
        (b"1", b"0") => Some(true),
        _ => None,
    }
}

/// Which leg a call goes out on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    /// The card declares no interface at all (a card from before interfaces were declared): the call goes out as
    /// it came, on the caller's own leg.
    Undeclared,
    /// This leg.
    Over(Leg),
    /// The card declares interfaces, none of them one busbar has a client for: nothing is dialled.
    Unreachable,
}

/// The leg a call from `caller` (whose body the plane holds in its `relay` form) goes out on to the agent whose
/// card declared `word`: the caller's own when declared (nothing to map), else the relay form, else the card's
/// first.
pub(crate) fn reach(word: u64, caller: Leg, relay: Leg) -> Reach {
    if word & READ == 0 || word & ANY == 0 {
        return Reach::Undeclared;
    }
    if legs(word).any(|leg| leg == caller) {
        return Reach::Over(caller);
    }
    if legs(word).any(|leg| leg == relay) {
        return Reach::Over(relay);
    }
    legs(word).next().map_or(Reach::Unreachable, Reach::Over)
}

/// A JSON document written in a fixed member order: what every map here builds, borrowing what it keeps.
enum J<'a> {
    /// A value kept as the input wrote it.
    Raw(&'a Value),
    Str(&'a str),
    Text(String),
    Bool(bool),
    Num(u64),
    Obj(Vec<(&'a str, J<'a>)>),
    Arr(Vec<J<'a>>),
}

impl Serialize for J<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            J::Raw(value) => value.serialize(s),
            J::Str(text) => s.serialize_str(text),
            J::Text(text) => s.serialize_str(text),
            J::Bool(b) => s.serialize_bool(*b),
            J::Num(n) => s.serialize_u64(*n),
            J::Obj(members) => {
                let mut map = s.serialize_map(Some(members.len()))?;
                for (name, value) in members {
                    map.serialize_entry(name, value)?;
                }
                map.end()
            }
            J::Arr(items) => {
                let mut seq = s.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(item)?;
                }
                seq.end()
            }
        }
    }
}

fn bytes_of(j: &J<'_>) -> Result<Vec<u8>, RpcFail> {
    sonic_rs::to_vec(j).map_err(|e| RpcFail::invalid_params(&e.to_string()))
}

/// Append a mapped JSON value directly to its transport framing.
fn write_json(out: &mut Vec<u8>, value: &J<'_>) -> Result<(), RpcFail> {
    sonic_rs::to_writer(out, value).map_err(|e| RpcFail::invalid_params(&e.to_string()))
}

/// An object's members in their order; nothing for any other value.
fn members(value: &Value) -> impl Iterator<Item = (&str, &Value)> {
    value
        .as_object()
        .into_iter()
        .flat_map(|object| object.iter())
}

fn list<'a>(value: &'a Value, each: impl Fn(&'a Value) -> J<'a>) -> J<'a> {
    J::Arr(
        value
            .as_array()
            .into_iter()
            .flat_map(|items| items.iter())
            .map(each)
            .collect(),
    )
}

/// A `Message` at the target version: A2A 0.3 tags it `kind: message` and spells the role `user`/`agent`, A2A 1.0
/// spells it `ROLE_USER`/`ROLE_AGENT`. Read in either version's spelling; only the members the model carries.
fn message(value: &Value, v1: bool) -> J<'_> {
    let mut out = Vec::new();
    if !v1 {
        out.push(("kind", J::Str("message")));
    }
    for (name, member) in members(value) {
        match name {
            "messageId" | "contextId" | "taskId" | "metadata" | "extensions"
            | "referenceTaskIds" => out.push((name, J::Raw(member))),
            "role" => out.push(("role", role(member, v1))),
            "parts" => out.push(("parts", list(member, |p| part(p, v1)))),
            _ => {}
        }
    }
    J::Obj(out)
}

fn role(value: &Value, v1: bool) -> J<'_> {
    match value.as_str() {
        Some(r) if r.eq_ignore_ascii_case("user") || r == "ROLE_USER" => {
            J::Str(if v1 { "ROLE_USER" } else { "user" })
        }
        Some(r) if r.eq_ignore_ascii_case("agent") || r == "ROLE_AGENT" => {
            J::Str(if v1 { "ROLE_AGENT" } else { "agent" })
        }
        _ => J::Raw(value),
    }
}

/// A `Part`: A2A 0.3's `kind`-tagged `text`, `file` (`bytes` or `uri`, `mimeType`, `name`) and `data`, and A2A
/// 1.0's one-of `text`, `raw`, `url`, `data` beside `filename` and `mediaType`.
fn part(value: &Value, v1: bool) -> J<'_> {
    let kind = value.get("kind").and_then(|k| k.as_str());
    let metadata = value.get("metadata");
    let mut out = Vec::new();
    if v1 {
        match kind {
            Some("text") => out.push(("text", value.get("text").map_or(J::Str(""), J::Raw))),
            Some("file") => {
                let file = value.get("file");
                if let Some(bytes) = file.and_then(|f| f.get("bytes")) {
                    out.push(("raw", J::Raw(bytes)));
                } else if let Some(uri) = file.and_then(|f| f.get("uri")) {
                    out.push(("url", J::Raw(uri)));
                }
                if let Some(name) = file.and_then(|f| f.get("name")) {
                    out.push(("filename", J::Raw(name)));
                }
                if let Some(mime) = file.and_then(|f| f.get("mimeType")) {
                    out.push(("mediaType", J::Raw(mime)));
                }
            }
            Some("data") => {
                if let Some(data) = value.get("data") {
                    out.push(("data", J::Raw(data)));
                }
            }
            _ => {
                for (name, member) in members(value) {
                    if matches!(
                        name,
                        "text" | "raw" | "url" | "data" | "filename" | "mediaType"
                    ) {
                        out.push((name, J::Raw(member)));
                    }
                }
                return with_metadata(out, metadata);
            }
        }
        return with_metadata(out, metadata);
    }
    if kind.is_some() {
        for (name, member) in members(value) {
            if matches!(name, "kind" | "text" | "file" | "data" | "metadata") {
                out.push((name, J::Raw(member)));
            }
        }
        return J::Obj(out);
    }
    if let Some(text) = value.get("text") {
        out.push(("kind", J::Str("text")));
        out.push(("text", J::Raw(text)));
    } else if let Some(raw) = value.get("raw") {
        out.push(("kind", J::Str("file")));
        out.push(("file", file_v03("bytes", raw, value)));
    } else if let Some(url) = value.get("url") {
        out.push(("kind", J::Str("file")));
        out.push(("file", file_v03("uri", url, value)));
    } else if let Some(data) = value.get("data") {
        out.push(("kind", J::Str("data")));
        out.push(("data", J::Raw(data)));
    } else {
        out.push(("kind", J::Str("text")));
        out.push(("text", J::Str("")));
    }
    with_metadata(out, metadata)
}

/// An A2A 0.3 `file` object for an A2A 1.0 part's `raw` (`bytes`) or `url` (`uri`), its `mediaType` and `filename`.
fn file_v03<'a>(key: &'static str, content: &'a Value, part: &'a Value) -> J<'a> {
    let mut inner = vec![(key, J::Raw(content))];
    if let Some(mime) = part.get("mediaType") {
        inner.push(("mimeType", J::Raw(mime)));
    }
    if let Some(name) = part.get("filename") {
        inner.push(("name", J::Raw(name)));
    }
    J::Obj(inner)
}
fn with_metadata<'a>(mut out: Vec<(&'a str, J<'a>)>, metadata: Option<&'a Value>) -> J<'a> {
    if let Some(metadata) = metadata {
        out.push(("metadata", J::Raw(metadata)));
    }
    J::Obj(out)
}

/// A2A 1.0's `TaskState` token for a folded state word ([`task::state_word`]).
fn state_token(word: &str) -> &'static str {
    match word {
        "submitted" => "TASK_STATE_SUBMITTED",
        "working" => "TASK_STATE_WORKING",
        "input-required" => "TASK_STATE_INPUT_REQUIRED",
        "auth-required" => "TASK_STATE_AUTH_REQUIRED",
        "completed" => "TASK_STATE_COMPLETED",
        "failed" => "TASK_STATE_FAILED",
        "canceled" => "TASK_STATE_CANCELED",
        "rejected" => "TASK_STATE_REJECTED",
        _ => "TASK_STATE_UNSPECIFIED",
    }
}

/// A task state at the target version: A2A 1.0's token, A2A 0.3's word (`unknown` for none).
fn state(value: &Value, v1: bool) -> J<'_> {
    match value.as_str().and_then(task::state_word) {
        Some(word) if v1 => J::Str(state_token(word)),
        Some(word) => J::Str(word),
        None if v1 => J::Str("TASK_STATE_UNSPECIFIED"),
        None => J::Str("unknown"),
    }
}

fn status(value: &Value, v1: bool) -> J<'_> {
    let mut out = Vec::new();
    for (name, member) in members(value) {
        match name {
            "state" => out.push(("state", state(member, v1))),
            "message" => out.push(("message", message(member, v1))),
            "timestamp" => out.push((name, J::Raw(member))),
            _ => {}
        }
    }
    J::Obj(out)
}

fn task_object(value: &Value, v1: bool) -> J<'_> {
    let mut out = Vec::new();
    if !v1 {
        out.push(("kind", J::Str("task")));
    }
    for (name, member) in members(value) {
        match name {
            "id" | "contextId" | "metadata" => out.push((name, J::Raw(member))),
            "status" => out.push(("status", status(member, v1))),
            "artifacts" => out.push(("artifacts", list(member, |a| artifact(a, v1)))),
            "history" => out.push(("history", list(member, |m| message(m, v1)))),
            _ => {}
        }
    }
    J::Obj(out)
}

fn artifact(value: &Value, v1: bool) -> J<'_> {
    let mut out = Vec::new();
    for (name, member) in members(value) {
        match name {
            "artifactId" | "name" | "description" | "metadata" | "extensions" => {
                out.push((name, J::Raw(member)));
            }
            "parts" => out.push(("parts", list(member, |p| part(p, v1)))),
            _ => {}
        }
    }
    J::Obj(out)
}

/// A status update: A2A 0.3 tags it `kind: status-update` and states `final` (true once the task is terminal or
/// interrupted, when the agent did not say); A2A 1.0 has neither.
fn status_update(value: &Value, v1: bool) -> J<'_> {
    let mut out = Vec::new();
    if !v1 {
        out.push(("kind", J::Str("status-update")));
    }
    let mut said_final = false;
    for (name, member) in members(value) {
        match name {
            "taskId" | "contextId" | "metadata" => out.push((name, J::Raw(member))),
            "status" => out.push(("status", status(member, v1))),
            "final" if !v1 => {
                said_final = true;
                out.push((name, J::Raw(member)));
            }
            _ => {}
        }
    }
    if !v1 && !said_final {
        let ends = value
            .get("status")
            .get("state")
            .as_str()
            .and_then(task::state_word)
            .is_some_and(|word| {
                task::is_terminal(word) || matches!(word, "input-required" | "auth-required")
            });
        out.push(("final", J::Bool(ends)));
    }
    J::Obj(out)
}

fn artifact_update(value: &Value, v1: bool) -> J<'_> {
    let mut out = Vec::new();
    if !v1 {
        out.push(("kind", J::Str("artifact-update")));
    }
    for (name, member) in members(value) {
        match name {
            "taskId" | "contextId" | "append" | "lastChunk" | "metadata" => {
                out.push((name, J::Raw(member)));
            }
            "artifact" => out.push(("artifact", artifact(member, v1))),
            _ => {}
        }
    }
    J::Obj(out)
}

/// What one answer or event carries, in either version's shape: A2A 1.0 wraps it in a one-member object
/// (`task`, `message`, `statusUpdate`, `artifactUpdate`), A2A 0.3 tags it with `kind`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Payload {
    Task,
    Message,
    StatusUpdate,
    ArtifactUpdate,
}

fn payload_of(value: &Value) -> (Payload, &Value) {
    for (name, payload) in [
        ("task", Payload::Task),
        ("message", Payload::Message),
        ("statusUpdate", Payload::StatusUpdate),
        ("artifactUpdate", Payload::ArtifactUpdate),
    ] {
        if let Some(inner) = value.get(name).filter(|inner| inner.is_object()) {
            return (payload, inner);
        }
    }
    let payload = match value.get("kind").as_str() {
        Some("message") => Payload::Message,
        Some("status-update") => Payload::StatusUpdate,
        Some("artifact-update") => Payload::ArtifactUpdate,
        _ => Payload::Task,
    };
    (payload, value)
}

/// Check task-bearing operations before translation can invent an empty task from an unread payload.
/// Other operations (including a delete's empty response) have their own response shapes.
fn valid_answer_payload(op: Op, from: Leg, value: &Value) -> Result<(), RpcFail> {
    if !matches!(
        op,
        Op::Send | Op::Stream | Op::Subscribe | Op::GetTask | Op::CancelTask
    ) {
        return Ok(());
    }
    let invalid = || {
        grpc::invalid_answer("the agent's answer does not carry the payload its operation requires")
    };
    if !value.is_object() {
        return Err(invalid());
    }
    let mut arms = [
        ("task", Payload::Task),
        ("message", Payload::Message),
        ("statusUpdate", Payload::StatusUpdate),
        ("artifactUpdate", Payload::ArtifactUpdate),
    ]
    .into_iter()
    .filter_map(|(name, kind)| value.get(name).map(|inner| (kind, inner)));
    let arm = arms.next();
    let tag = value.get("kind");
    let legacy_kind = |tag: &Value| match tag.as_str() {
        Some("task") => Some(Payload::Task),
        Some("message") => Some(Payload::Message),
        Some("status-update") => Some(Payload::StatusUpdate),
        Some("artifact-update") => Some(Payload::ArtifactUpdate),
        _ => None,
    };
    let (kind, inner) = if matches!(op, Op::GetTask | Op::CancelTask) {
        // Both versions' REST and JSON-RPC methods return a bare task.
        if arm.is_some() || tag.is_some_and(|tag| from.v1 || tag.as_str() != Some("task")) {
            return Err(invalid());
        }
        (Payload::Task, value)
    } else if let Some((kind, inner)) = arm {
        // 0.3 REST uses proto oneof wrappers; legacy bare tagged objects remain accepted too.
        if (!from.v1 && from.binding != Binding::Rest)
            || tag.is_some()
            || arms.next().is_some()
            || !inner.is_object()
            || (!from.v1
                && inner
                    .get("kind")
                    .is_some_and(|tag| legacy_kind(tag) != Some(kind)))
        {
            return Err(invalid());
        }
        (kind, inner)
    } else {
        if from.v1 {
            return Err(invalid());
        }
        (tag.and_then(legacy_kind).ok_or_else(invalid)?, value)
    };
    if !op.streams() && matches!(kind, Payload::StatusUpdate | Payload::ArtifactUpdate) {
        return Err(invalid());
    }
    if matches!(kind, Payload::Task | Payload::StatusUpdate) {
        let id = if kind == Payload::Task {
            "id"
        } else {
            "taskId"
        };
        // Keep previously accepted default/partial task statuses. Identity alone distinguishes
        // a task from the empty object that the old fallback silently manufactured.
        if inner
            .get(id)
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        {
            return Err(invalid());
        }
    }
    Ok(())
}

/// One answer's (or one event's) payload at the target version: `SendMessageResponse`/`StreamResponse` (A2A 1.0,
/// wrapped), or A2A 0.3's bare JSON-RPC result or wrapped REST payload. Task reads/cancels remain bare.
fn answer_payload(op: Op, value: &Value, to: Leg) -> J<'_> {
    let v1 = to.v1;
    let (payload, inner) = payload_of(value);
    if matches!(op, Op::GetTask | Op::CancelTask) {
        return task_object(inner, v1);
    }
    let (name, mapped) = match payload {
        Payload::Task => ("task", task_object(inner, v1)),
        Payload::Message => ("message", message(inner, v1)),
        Payload::StatusUpdate => ("statusUpdate", status_update(inner, v1)),
        Payload::ArtifactUpdate => ("artifactUpdate", artifact_update(inner, v1)),
    };
    if v1 || to.binding == Binding::Rest {
        J::Obj(vec![(name, mapped)])
    } else {
        mapped
    }
}

/// A send's `configuration`: A2A 0.3's `blocking` is A2A 1.0's `returnImmediately` negated. A push config set
/// inline is never forwarded (the request is refused before), so none is carried.
fn configuration(
    value: &Value,
    v1: bool,
    default_blocking: Option<bool>,
    source_v1: bool,
) -> J<'_> {
    let preferred = if source_v1 {
        "returnImmediately"
    } else {
        "blocking"
    };
    // Keep the tolerated alternate spelling only when the caller's own field is absent.
    // Select before writing, so mixed shapes cannot produce duplicate target members.
    let selected = if value.get(preferred).is_some() {
        preferred
    } else if source_v1 {
        "blocking"
    } else {
        "returnImmediately"
    };
    let mut out = Vec::new();
    let mut flag_seen = false;
    for (name, member) in members(value) {
        if matches!(name, "blocking" | "returnImmediately") {
            if name != selected || flag_seen {
                continue;
            }
            flag_seen = true;
        }
        match (name, v1) {
            ("acceptedOutputModes" | "historyLength", _) => out.push((name, J::Raw(member))),
            ("blocking", true) => {
                if let Some(b) = member.as_bool() {
                    out.push(("returnImmediately", J::Bool(!b)));
                }
            }
            ("returnImmediately", false) => {
                if let Some(b) = member.as_bool() {
                    out.push(("blocking", J::Bool(!b)));
                }
            }
            ("blocking", false) | ("returnImmediately", true) => {
                if !member.is_null() || default_blocking.is_none() {
                    out.push((name, J::Raw(member)));
                }
            }
            _ => {}
        }
    }
    if value.get(selected).is_none_or(Value::is_null) {
        if let Some(blocking) = default_blocking {
            out.push(if v1 {
                ("returnImmediately", J::Bool(!blocking))
            } else {
                ("blocking", J::Bool(blocking))
            });
        }
    }
    J::Obj(out)
}

/// A call's params at the target version, only the members the target's request carries.
fn params(op: Op, value: &Value, from: Leg, to: Leg) -> J<'_> {
    let v1 = to.v1;
    // 1.0 §3.2.2 defaults to waiting. The 0.3 REST proto defaults blocking to false;
    // the 0.3 JSON-RPC schema assigns no default, so leave that omission unspecified.
    let default_blocking = if op != Op::Send || from == to {
        None
    } else if from.v1 && !to.v1 {
        Some(true)
    } else if !from.v1 && from.binding == Binding::Rest {
        Some(false)
    } else {
        None
    };
    let keep: &[&str] = match op {
        Op::Send | Op::Stream => &["tenant", "metadata"],
        Op::GetTask => &["tenant", "id", "historyLength"],
        Op::CancelTask => &["tenant", "id", "metadata"],
        Op::Subscribe => &["tenant", "id"],
        _ => return J::Raw(value),
    };
    let mut out = Vec::new();
    for (name, member) in members(value) {
        match name {
            "message" if op.creates_task() => out.push(("message", message(member, v1))),
            "configuration" if op.creates_task() => {
                out.push((
                    "configuration",
                    configuration(member, v1, default_blocking, from.v1),
                ));
            }
            "tenant" if !v1 => {}
            _ if keep.contains(&name) => out.push((name, J::Raw(member))),
            _ => {}
        }
    }
    if value.get("configuration").is_none() {
        if let Some(blocking) = default_blocking {
            let flag = if v1 { "returnImmediately" } else { "blocking" };
            out.push((
                "configuration",
                J::Obj(vec![(flag, J::Bool(if v1 { !blocking } else { blocking }))]),
            ));
        }
    }
    J::Obj(out)
}

/// One call as the agent's leg takes it: method, the path after the agent's base (empty: the base itself), the
/// body's content type (none: no body) and the body.
#[derive(Debug)]
pub(crate) struct Outbound {
    pub(crate) method: &'static str,
    pub(crate) path: String,
    pub(crate) content_type: Option<&'static str>,
    pub(crate) body: Vec<u8>,
}

/// The JSON-RPC method of `op` at a version.
const fn method_name(op: Op, v1: bool) -> Option<&'static str> {
    Some(match (op, v1) {
        (Op::Send, true) => "SendMessage",
        (Op::Send, false) => "message/send",
        (Op::Stream, true) => "SendStreamingMessage",
        (Op::Stream, false) => "message/stream",
        (Op::GetTask, true) => "GetTask",
        (Op::GetTask, false) => "tasks/get",
        (Op::CancelTask, true) => "CancelTask",
        (Op::CancelTask, false) => "tasks/cancel",
        (Op::Subscribe, true) => "SubscribeToTask",
        (Op::Subscribe, false) => "tasks/resubscribe",
        (Op::PushSet, true) => "CreateTaskPushNotificationConfig",
        (Op::PushSet, false) => "tasks/pushNotificationConfig/set",
        _ => return None,
    })
}

fn never() -> RpcFail {
    RpcFail::invalid_params("this operation is never sent to an agent")
}

fn blank(body: &[u8]) -> bool {
    body.iter().all(u8::is_ascii_whitespace)
}

/// `name`'s value in a `a=b&c=d` query.
fn query_param<'q>(query: &'q str, name: &str) -> Option<&'q str> {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find_map(|(k, v)| k.eq_ignore_ascii_case(name).then_some(v))
}

/// An HTTP+JSON call's params, read from its path, query and body: the task its path names (`/tasks/<id>...`,
/// `/v1/tasks/<id>...`), a `GetTask`'s `historyLength`, a `CancelTask`'s `metadata`; a send's body as it is.
fn rest_params(op: Op, body: &[u8], tail: &str) -> Result<Value, RpcFail> {
    let read = |bytes: &[u8]| json::parse(bytes).map_err(|e| RpcFail::unread(&e));
    match op {
        Op::Send | Op::Stream | Op::PushSet if blank(body) => Ok(Value::new_object()),
        Op::Send | Op::Stream | Op::PushSet => read(body),
        Op::GetTask | Op::CancelTask | Op::Subscribe => {
            let (path, query) = tail.split_once('?').unwrap_or((tail, ""));
            let path = if proto::rest_v03(path) {
                &path[proto::REST_V03_PREFIX.len()..]
            } else {
                path
            };
            let id = path
                .strip_prefix("/tasks/")
                .and_then(|rest| rest.split([':', '/']).next())
                .filter(|id| !id.is_empty())
                .map(|id| grpc::unpercent(id.as_bytes()))
                .ok_or_else(|| RpcFail::invalid_params("the request names no task"))?;
            let held = if op == Op::CancelTask && !blank(body) {
                Some(read(body)?)
            } else {
                None
            };
            let mut out = vec![("id", J::Text(id))];
            if op == Op::GetTask {
                if let Some(n) = query_param(query, "historyLength").and_then(|n| n.parse().ok()) {
                    out.push(("historyLength", J::Num(n)));
                }
            }
            if let Some(metadata) = held.as_ref().and_then(|held| held.get("metadata")) {
                out.push(("metadata", J::Raw(metadata)));
            }
            read(&bytes_of(&J::Obj(out))?)
        }
        _ => Err(never()),
    }
}

/// One path segment, percent-encoded (RFC 3986 unreserved characters as they are).
fn push_segment(out: &mut String, segment: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for b in segment.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
    }
}

/// The call `op` the caller made, held in its `relay` form (`body`, and for HTTP+JSON its `tail`: the path after
/// the agent, the agent's own task id in it), as the agent's leg `to` takes it. `rpc_id` is the caller's JSON-RPC
/// id as JSON text (a call that had none is sent id `1`).
///
/// # Errors
/// The caller's call cannot be stated on the leg (a member the leg's message cannot hold): `INVALID_PARAMS`.
pub(crate) fn request(
    op: Op,
    relay: Leg,
    to: Leg,
    body: &[u8],
    tail: &str,
    rpc_id: Option<&str>,
) -> Result<Outbound, RpcFail> {
    let empty = Value::new_object();
    let root;
    let built;
    let held: &Value = match relay.binding {
        Binding::JsonRpc | Binding::Grpc => {
            root = json::parse(body).map_err(|e| RpcFail::unread(&e))?;
            root.get("params").unwrap_or(&empty)
        }
        Binding::Rest => {
            built = rest_params(op, body, tail)?;
            &built
        }
    };
    let mapped = params(op, held, relay, to);
    match to.binding {
        Binding::JsonRpc => {
            let method = method_name(op, to.v1).ok_or_else(never)?;
            let mut body = Vec::new();
            write_envelope(
                &mut body,
                rpc_id.unwrap_or("1"),
                "method",
                Some(method),
                &mapped,
            )?;
            Ok(Outbound {
                method: "POST",
                path: String::new(),
                content_type: Some("application/json"),
                body,
            })
        }
        Binding::Rest => rest_outbound(op, to.v1, held, &mapped),
        Binding::Grpc => {
            let (name, message) = grpc::request_message(op, &bytes_of(&mapped)?)?;
            Ok(Outbound {
                method: "POST",
                path: grpc_path(name),
                content_type: Some("application/grpc"),
                body: grpc::frame(&message),
            })
        }
    }
}

fn grpc_path(method: &str) -> String {
    let mut path = String::with_capacity(24 + method.len());
    path.push_str("/lf.a2a.v1.A2AService/");
    path.push_str(method);
    path
}

/// `{"jsonrpc":"2.0","id":<id>,<member>:...}`: a request (`member` "method", then `params`) or a response (`member`
/// "result", `method` None).
fn write_envelope(
    out: &mut Vec<u8>,
    id: &str,
    member: &str,
    method: Option<&str>,
    value: &J<'_>,
) -> Result<(), RpcFail> {
    out.extend_from_slice(br#"{"jsonrpc":"2.0","id":"#);
    out.extend_from_slice(id.as_bytes());
    out.extend_from_slice(b",\"");
    out.extend_from_slice(member.as_bytes());
    out.extend_from_slice(b"\":");
    if let Some(method) = method {
        write_json(out, &J::Str(method))?;
        out.extend_from_slice(br#","params":"#);
    }
    write_json(out, value)?;
    out.push(b'}');
    Ok(())
}

/// The HTTP+JSON route of `op` (A2A 1.0 section 11.3; A2A 0.3.0 section 3.2, under `/v1`): its method, path and
/// body. The task is named by the path; a body is sent only where the route takes one.
fn rest_outbound(op: Op, v1: bool, held: &Value, mapped: &J<'_>) -> Result<Outbound, RpcFail> {
    let mut path = String::new();
    if !v1 {
        path.push_str(proto::REST_V03_PREFIX);
    }
    let task = |key: &str| {
        held.get(key)
            .and_then(|id| id.as_str())
            .filter(|id| !id.is_empty())
            .ok_or_else(|| RpcFail::invalid_params("the request names no task"))
    };
    let json = |body: Vec<u8>| (Some("application/json"), body);
    let (method, (content_type, body)) = match op {
        Op::Send => {
            path.push_str("/message:send");
            ("POST", json(bytes_of(mapped)?))
        }
        Op::Stream => {
            path.push_str("/message:stream");
            ("POST", json(bytes_of(mapped)?))
        }
        Op::GetTask => {
            path.push_str("/tasks/");
            push_segment(&mut path, task("id")?);
            if let Some(n) = held.get("historyLength").as_u64() {
                path.push_str("?historyLength=");
                path.push_str(&n.to_string());
            }
            ("GET", (None, Vec::new()))
        }
        Op::CancelTask => {
            path.push_str("/tasks/");
            push_segment(&mut path, task("id")?);
            path.push_str(":cancel");
            let body = match held.get("metadata") {
                Some(metadata) => json(bytes_of(&J::Obj(vec![("metadata", J::Raw(metadata))]))?),
                None => (None, Vec::new()),
            };
            ("POST", body)
        }
        Op::Subscribe => {
            path.push_str("/tasks/");
            push_segment(&mut path, task("id")?);
            path.push_str(":subscribe");
            ("POST", (None, Vec::new()))
        }
        Op::PushSet => {
            path.push_str("/tasks/");
            push_segment(&mut path, task("taskId")?);
            path.push_str("/pushNotificationConfigs");
            ("POST", json(bytes_of(mapped)?))
        }
        _ => return Err(never()),
    };
    Ok(Outbound {
        method,
        path,
        content_type,
        body,
    })
}

/// Busbar's own push-callback registration for the agent's task `far` ([`crate::push::mirror`]), on the agent's leg.
///
/// # Errors
/// The registration could not be written.
pub(crate) fn mirror(to: Leg, far: &str, callback: &str, token: &str) -> Result<Outbound, Fail> {
    let rpc = to.binding == Binding::JsonRpc;
    let body = crate::push::mirror(
        rpc,
        to.v1 || to.binding == Binding::Grpc,
        far,
        callback,
        token,
    )?;
    match to.binding {
        Binding::JsonRpc => Ok(Outbound {
            method: "POST",
            path: String::new(),
            content_type: Some("application/json"),
            body,
        }),
        Binding::Rest => {
            let mut path = String::new();
            if !to.v1 {
                path.push_str(proto::REST_V03_PREFIX);
            }
            path.push_str("/tasks/");
            push_segment(&mut path, far);
            path.push_str("/pushNotificationConfigs");
            Ok(Outbound {
                method: "POST",
                path,
                content_type: Some("application/json"),
                body,
            })
        }
        Binding::Grpc => {
            let (name, message) =
                grpc::request_message(Op::PushSet, &body).map_err(|_| Fail::unsupported())?;
            Ok(Outbound {
                method: "POST",
                path: grpc_path(name),
                content_type: Some("application/grpc"),
                body: grpc::frame(&message),
            })
        }
    }
}

/// The most of one answer (or one gRPC message) the translation holds: past it the answer is no answer busbar reads.
pub(crate) const HELD_MAX: usize = 16 * 1024 * 1024;

/// Fill only the available staging space. Complete units must be drained before taking
/// another prefix; no room with input remaining means the current unit exceeds its bound.
pub(crate) fn stage_prefix<'a>(
    held: &mut Vec<u8>,
    bytes: &'a [u8],
    limit: usize,
) -> Option<&'a [u8]> {
    let take = bytes.len().min(limit.saturating_sub(held.len()));
    if take == 0 {
        return None;
    }
    let (prefix, rest) = bytes.split_at(take);
    held.extend_from_slice(prefix);
    Some(rest)
}

/// The A2A error a JSON-RPC error code names (A2A 1.0 section 5.4), with the agent's message.
pub(crate) fn fail_of(code: i64, message: &str) -> RpcFail {
    let (reason, http) = match code {
        -32001 => ("TASK_NOT_FOUND", 404),
        -32002 => ("TASK_NOT_CANCELABLE", 409),
        -32003 => ("PUSH_NOTIFICATION_NOT_SUPPORTED", 400),
        -32004 => ("UNSUPPORTED_OPERATION", 400),
        -32005 => ("CONTENT_TYPE_NOT_SUPPORTED", 415),
        -32006 => ("INVALID_AGENT_RESPONSE", 502),
        -32007 => ("EXTENDED_AGENT_CARD_NOT_CONFIGURED", 400),
        -32008 => ("EXTENSION_SUPPORT_REQUIRED", 400),
        -32009 => ("VERSION_NOT_SUPPORTED", 400),
        -32700 => ("PARSE_ERROR", 400),
        -32600 => ("INVALID_REQUEST", 400),
        -32601 => ("METHOD_NOT_FOUND", 404),
        -32602 => ("INVALID_PARAMS", 400),
        _ => ("INTERNAL", 500),
    };
    RpcFail {
        code,
        reason,
        message: message.to_owned(),
        http,
        id: None,
    }
}

/// The JSON-RPC code an A2A `ErrorInfo.reason` names.
pub(crate) fn code_of_reason(reason: &str) -> Option<i64> {
    Some(match reason {
        "TASK_NOT_FOUND" => -32001,
        "TASK_NOT_CANCELABLE" => -32002,
        "PUSH_NOTIFICATION_NOT_SUPPORTED" => -32003,
        "UNSUPPORTED_OPERATION" => -32004,
        "CONTENT_TYPE_NOT_SUPPORTED" => -32005,
        "INVALID_AGENT_RESPONSE" => -32006,
        "EXTENDED_AGENT_CARD_NOT_CONFIGURED" => -32007,
        "EXTENSION_SUPPORT_REQUIRED" => -32008,
        "VERSION_NOT_SUPPORTED" => -32009,
        "INVALID_PARAMS" => -32602,
        "METHOD_NOT_FOUND" => -32601,
        "INVALID_REQUEST" => -32600,
        "PARSE_ERROR" => -32700,
        _ => return None,
    })
}

/// A JSON-RPC `error` member, as the A2A error it names.
pub(crate) fn rpc_error(error: &Value) -> RpcFail {
    let code = error.get("code").as_i64().unwrap_or(-32603);
    let message = error
        .get("message")
        .and_then(|m| m.as_str())
        .unwrap_or("the agent refused the request");
    fail_of(code, message)
}

/// An HTTP+JSON error (`google.rpc.Status` as JSON, A2A 1.0 section 11.6) at `status`, as the A2A error its
/// `ErrorInfo.reason` names; one that names none is a refusal at the agent's status.
fn rest_error(root: &Value, status: u16) -> RpcFail {
    let error = root.get("error").filter(|e| e.is_object());
    let message = error
        .and_then(|e| e.get("message"))
        .and_then(|m| m.as_str())
        .unwrap_or("the agent refused the request");
    let reason = error
        .and_then(|e| e.get("details"))
        .and_then(|details| details.as_array())
        .into_iter()
        .flat_map(|details| details.iter())
        .find_map(|detail| detail.get("reason").and_then(|r| r.as_str()));
    match reason.and_then(code_of_reason) {
        Some(code) => fail_of(code, message),
        None if (400..600).contains(&status) => RpcFail::refused(status, message),
        None => RpcFail::refused(502, message),
    }
}

/// The gRPC status and message in a head or trailers piece (`grpc-status`, `grpc-message` percent-decoded).
#[derive(Debug)]
struct GrpcStatus {
    failure: Option<RpcFail>,
}

fn grpc_status(bytes: &[u8]) -> Option<GrpcStatus> {
    let mut code = None;
    let mut message = String::new();
    let mut details = None;
    let mut duplicate_details = false;
    for rec in Records::new(bytes).flatten() {
        if rec.tag != generic::PAIR {
            continue;
        }
        if let Ok((name, value)) = rec.pair() {
            if name.eq_ignore_ascii_case("grpc-status") {
                code = std::str::from_utf8(value)
                    .ok()
                    .and_then(|v| v.trim().parse().ok());
            } else if name.eq_ignore_ascii_case("grpc-message") {
                message = grpc::unpercent(value);
            } else if name.eq_ignore_ascii_case("grpc-status-details-bin") {
                duplicate_details |= details.replace(value).is_some();
            }
        }
    }
    code.map(|code| GrpcStatus {
        failure: details
            .filter(|_| !duplicate_details)
            .and_then(|details| grpc::detailed_fail(code, &message, details))
            .or_else(|| grpc::status_fail(code, &message)),
    })
}

/// How a translated answer ends: a stream's last events, or a whole answer (its status, content type and body), each
/// in the relay form.
#[derive(Debug)]
pub(crate) enum End {
    GrpcFailure(RpcFail),
    Events(Vec<Vec<u8>>),
    Whole {
        status: u16,
        content_type: &'static str,
        body: Vec<u8>,
    },
}

/// The agent's answer on its leg `from`, read as it arrives and stated in the relay form `to` (a JSON-RPC response
/// under the caller's id, or an HTTP+JSON body; a stream's events framed `data: <json>` and a blank line).
#[derive(Debug)]
pub(crate) struct Answer {
    op: Op,
    from: Leg,
    to: Leg,
    /// The caller's JSON-RPC id as JSON text (`null` when it had none).
    id: String,
    status: u16,
    stream: bool,
    held: Vec<u8>,
    searched: usize,
    sse_started: bool,
    grpc: Option<GrpcStatus>,
    over: bool,
}

impl Answer {
    pub(crate) fn new(op: Op, from: Leg, to: Leg, rpc_id: Option<&str>) -> Answer {
        Answer {
            op,
            from,
            to,
            id: rpc_id.unwrap_or("null").to_owned(),
            status: 0,
            stream: false,
            held: Vec::new(),
            searched: 0,
            sse_started: false,
            grpc: None,
            over: false,
        }
    }

    /// The agent's head, served or relayed by the attempt rule: whether its answer is a stream of events (a stream
    /// verb answered 2xx with server-sent events, or by gRPC with no status in its head).
    pub(crate) fn head(&mut self, status: u16, content_type: Option<&str>, head: &[u8]) -> bool {
        self.status = status;
        self.grpc = (self.from.binding == Binding::Grpc)
            .then(|| grpc_status(head))
            .flatten();
        self.stream = self.op.streams()
            && (200..300).contains(&status)
            && match self.from.binding {
                Binding::Grpc => self.grpc.is_none(),
                Binding::JsonRpc | Binding::Rest => content_type.is_some_and(|ct| {
                    ct.as_bytes()
                        .windows(12)
                        .any(|w| w.eq_ignore_ascii_case(b"event-stream"))
                }),
            };
        self.stream
    }

    /// The agent's trailers: a gRPC agent's status.
    pub(crate) fn trailers(&mut self, bytes: &[u8]) {
        if self.from.binding == Binding::Grpc {
            if let Some(status) = grpc_status(bytes) {
                self.grpc = Some(status);
            }
        }
    }

    /// One piece of the agent's answer; a stream's events it completes are pushed to `events`, each in the relay form.
    pub(crate) fn body(&mut self, bytes: &[u8], events: &mut Vec<Vec<u8>>) {
        let limit = if self.from.binding == Binding::Grpc {
            HELD_MAX + 5 // The payload bound excludes gRPC's framing bytes.
        } else {
            HELD_MAX
        };
        let mut rest = bytes;
        while !self.over && !rest.is_empty() {
            // A CR at the exact bound may finish the frame. A following non-LF byte
            // resolves it without staging an extra byte beyond the unit's ceiling.
            if self.stream
                && self.from.binding != Binding::Grpc
                && self.held.len() == limit
                && self.held.last() == Some(&b'\r')
                && rest.first() != Some(&b'\n')
            {
                self.read_events(events, true);
            }
            let Some(next) = stage_prefix(&mut self.held, rest, limit) else {
                self.over = true;
                self.held = Vec::new();
                if self.stream {
                    events.push(self.event(Err(grpc::invalid_answer(
                        "the agent answered an event larger than busbar reads",
                    ))));
                }
                return;
            };
            rest = next;
            if self.stream
                && (self.from.binding == Binding::Grpc
                    || crate::session::sse_start(&mut self.held, &mut self.sse_started))
            {
                self.read_events(events, false);
            }
        }
    }

    fn read_events(&mut self, events: &mut Vec<Vec<u8>>, complete_cr: bool) {
        let mut done = 0;
        if self.from.binding == Binding::Grpc {
            loop {
                match grpc::unframe(&self.held[done..], HELD_MAX) {
                    Ok(Some((start, end))) => {
                        let message = &self.held[done + start..done + end];
                        let read = grpc::answer_message(self.op, message);
                        let event = self.event(read.as_ref().map_err(Clone::clone));
                        events.push(event);
                        done += end;
                    }
                    Ok(None) => break,
                    Err(fail) => {
                        events.push(self.event(Err(fail)));
                        self.over = true;
                        self.held = Vec::new();
                        return;
                    }
                }
            }
        } else {
            for event in
                crate::session::complete_events_at_end(&self.held, self.searched, complete_cr)
            {
                if let Some(data) = sse_data(event) {
                    events.push(self.read_event(&data));
                }
                done += event.len();
            }
        }
        self.held.drain(..done);
        self.searched = self.held.len();
    }

    /// A size or framing failure has already emitted a terminal error event.
    pub(crate) fn stopped(&self) -> bool {
        self.stream && self.over
    }

    /// The answer ended.
    pub(crate) fn end(&mut self) -> End {
        let held = std::mem::take(&mut self.held);
        if self.stream {
            let mut events = Vec::new();
            if self.from.binding == Binding::Grpc {
                if !held.is_empty() && !self.over {
                    return End::GrpcFailure(grpc::invalid_answer(
                        "the agent ended its stream inside a gRPC message",
                    ));
                } else if let Some(fail) = self.grpc_fail() {
                    return End::GrpcFailure(fail);
                }
            } else {
                for event in crate::session::complete_events_at_end(&held, 0, true) {
                    if let Some(data) = sse_data(event) {
                        events.push(self.read_event(&data));
                    }
                }
            }
            return End::Events(events);
        }
        let result = if self.over {
            self.render(Err(grpc::invalid_answer(
                "the agent answered more than busbar reads",
            )))
        } else {
            self.whole(&held)
        };
        let (status, body) = match result {
            Ok(body) => (200, body),
            Err(fail) if self.to.binding == Binding::Grpc => return End::GrpcFailure(fail),
            Err(fail) => (fail.http, self.error_body(&fail)),
        };
        End::Whole {
            status,
            content_type: "application/json",
            body,
        }
    }

    fn grpc_fail(&self) -> Option<RpcFail> {
        match &self.grpc {
            Some(status) => status.failure.clone(),
            None if !(200..300).contains(&self.status) => Some(RpcFail::refused(
                if (400..600).contains(&self.status) {
                    self.status
                } else {
                    502
                },
                "the agent refused the request",
            )),
            None => Some(grpc::invalid_answer(
                "the agent's gRPC answer omitted grpc-status",
            )),
        }
    }

    /// A whole answer, in the relay form.
    fn whole(&self, held: &[u8]) -> Result<Vec<u8>, RpcFail> {
        if self.from.binding == Binding::Grpc {
            if let Some(fail) = self.grpc_fail() {
                return self.render(Err(fail));
            }
            let message = match grpc::unframe(held, HELD_MAX) {
                Ok(Some((start, end))) if end == held.len() => &held[start..end],
                Ok(_) => {
                    return self.render(Err(grpc::invalid_answer(
                        "the agent's gRPC answer is not one message",
                    )))
                }
                Err(fail) => return self.render(Err(fail)),
            };
            let read = grpc::answer_message(self.op, message);
            return self.render(read.as_ref().map_err(Clone::clone));
        }
        match json::parse(held) {
            Ok(root) => {
                let payload = self.payload(&root, self.status);
                self.render(payload)
            }
            Err(_) if (400..600).contains(&self.status) => self.render(Err(RpcFail::refused(
                self.status,
                "the agent refused the request",
            ))),
            Err(_) => self.render(Err(grpc::invalid_answer(
                "the agent's answer is not one JSON document",
            ))),
        }
    }

    /// One event's data from a JSON agent, as the relay form's event.
    fn read_event(&self, data: &[u8]) -> Vec<u8> {
        match json::parse(data) {
            Ok(root) => self.event(self.payload(&root, 200)),
            Err(_) => self.event(Err(grpc::invalid_answer(
                "the agent's event is not one JSON document",
            ))),
        }
    }

    /// What one JSON document from the agent carries: its payload, or the error it states.
    fn payload<'v>(&self, root: &'v Value, status: u16) -> Result<&'v Value, RpcFail> {
        match self.from.binding {
            Binding::JsonRpc => {
                if let Some(error) = root.get("error").filter(|e| !e.is_null()) {
                    return Err(rpc_error(error));
                }
                root.get("result").ok_or_else(|| {
                    grpc::invalid_answer("the agent's JSON-RPC answer carries no result")
                })
            }
            Binding::Rest | Binding::Grpc => {
                if !(200..300).contains(&status) || root.get("error").is_some_and(Value::is_object)
                {
                    return Err(rest_error(root, status));
                }
                Ok(root)
            }
        }
    }

    /// Preserve the classified failure until the caller binding renders it.
    fn render(&self, read: Result<&Value, RpcFail>) -> Result<Vec<u8>, RpcFail> {
        let payload = read?;
        valid_answer_payload(self.op, self.from, payload)?;
        let mapped = answer_payload(self.op, payload, self.to);
        let mut body = Vec::new();
        match self.to.binding {
            Binding::JsonRpc | Binding::Grpc => {
                write_envelope(&mut body, &self.id, "result", None, &mapped)?;
            }
            Binding::Rest => write_json(&mut body, &mapped)?,
        }
        Ok(body)
    }

    fn error_body(&self, fail: &RpcFail) -> Vec<u8> {
        let binding = match self.to.binding {
            Binding::Rest => Binding::Rest,
            Binding::JsonRpc | Binding::Grpc => Binding::JsonRpc,
        };
        let id_value = sonic_rs::from_str::<Value>(&self.id).unwrap_or_default();
        proto::error_body(binding, Some(&id_value), fail)
    }

    /// One event in the relay form: `data: <json>` and a blank line.
    fn event(&self, read: Result<&Value, RpcFail>) -> Vec<u8> {
        let body = self
            .render(read)
            .unwrap_or_else(|fail| self.error_body(&fail));
        let mut out = Vec::with_capacity(body.len() + 8);
        out.extend_from_slice(b"data: ");
        out.extend_from_slice(&body);
        out.extend_from_slice(b"\n\n");
        out
    }
}

/// A server-sent event's data: its `data:` lines joined by line breaks; `None` when it has none.
fn sse_data(event: &[u8]) -> Option<Cow<'_, [u8]>> {
    crate::session::event_data(crate::session::event_lines(event)).filter(|data| !blank(data))
}

#[cfg(test)]
#[path = "tests/leg_tests.rs"]
mod leg_tests;
