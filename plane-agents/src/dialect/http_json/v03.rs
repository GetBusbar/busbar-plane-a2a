// SPDX-License-Identifier: Apache-2.0
use crate::ir::{Event, Op, Request};
use crate::json::{Object, Value};

pub(super) const CODEC: super::Codec = super::Codec {
    read,
    write,
    answer,
};

fn read(op: Op, body: &[u8], tail: &str) -> Result<super::Input, super::RpcFail> {
    let tail = if rest_v03(tail) {
        &tail[REST_V03_PREFIX.len()..]
    } else {
        tail
    };
    super::rest_params(op, body, tail).map(super::Input::Body)
}

fn write(request: Request<'_>, _: &str) -> Result<super::Outbound, super::RpcFail> {
    super::rest_outbound(request, REST_V03_PREFIX, false)
}

fn answer(op: Op, event: Event<'_>, _: &str) -> Result<Vec<u8>, super::RpcFail> {
    super::bytes_of(&event.write(op, false))
}

// A2A 0.3.0 §3.2 prefixes HTTP+JSON routes with `/v1`.
pub(crate) const REST_V03_PREFIX: &str = "/v1";

pub(crate) fn rest_v03(rest: &str) -> bool {
    rest.strip_prefix(REST_V03_PREFIX)
        .is_some_and(|after| after.starts_with('/'))
}

// Normalizes A2A 0.3.0 HTTP+JSON `a2a.v1` ProtoJSON send bodies (§3.2.3) into the 0.3 JSON model. A body that states a
// member in both spellings (`content` and `parts`) comes out repeating it, which admission refuses as ambiguous.
pub(crate) fn send_body(body: &[u8]) -> Option<Vec<u8>> {
    const SIGNS: [&[u8]; 8] = [
        b"\"content\"",
        b"\"ROLE_",
        b"\"request\"",
        b"_id\"",
        b"_modes\"",
        b"\"history_length\"",
        b"\"pushNotification\"",
        b"\"push_notification\"",
    ];
    if !SIGNS
        .iter()
        .any(|sign| memchr::memmem::find(body, sign).is_some())
    {
        return None;
    }
    let root = crate::json::parse(body).ok()?;
    if !root.is_object() {
        return None;
    }
    let message = root.get("message").or_else(|| root.get("request"));
    let configuration = root.get("configuration");
    let shaped = root.get("request").is_some()
        || message.is_some_and(proto_message)
        || configuration.is_some_and(|c| {
            PROTO_CONFIGURATION
                .iter()
                .any(|(name, _)| c.get(*name).is_some())
        });
    if !shaped {
        return None;
    }
    let mut out = Vec::new();
    for (name, value) in members(&root) {
        out.push(match name {
            "message" | "request" => ("message", respell_message(value)),
            "configuration" => ("configuration", renamed(value, &PROTO_CONFIGURATION)),
            _ => (name, P::Raw(value)),
        });
    }
    busbar_plugin_sdk::json::to_vec(&P::Obj(out)).ok()
}

const PROTO_CONFIGURATION: [(&str, &str); 4] = [
    ("accepted_output_modes", "acceptedOutputModes"),
    ("history_length", "historyLength"),
    ("push_notification", "pushNotificationConfig"),
    ("pushNotification", "pushNotificationConfig"),
];

const PROTO_MESSAGE: [(&str, &str); 4] = [
    ("message_id", "messageId"),
    ("context_id", "contextId"),
    ("task_id", "taskId"),
    ("reference_task_ids", "referenceTaskIds"),
];

fn proto_message(message: &Value) -> bool {
    message.get("content").is_some()
        || message
            .get("role")
            .and_then(|r| r.as_str())
            .is_some_and(|r| r.starts_with("ROLE_"))
        || PROTO_MESSAGE
            .iter()
            .any(|(name, _)| message.get(*name).is_some())
}

fn members(value: &Value) -> impl Iterator<Item = (&str, &Value)> {
    value
        .as_object()
        .into_iter()
        .flat_map(|object| object.iter())
}

fn renamed<'a>(value: &'a Value, names: &[(&str, &'static str)]) -> P<'a> {
    if !value.is_object() {
        return P::Raw(value);
    }
    P::Obj(
        members(value)
            .map(|(name, member)| {
                let name = names
                    .iter()
                    .find_map(|(wire_name, json_name)| (*wire_name == name).then_some(*json_name))
                    .unwrap_or(name);
                (name, P::Raw(member))
            })
            .collect(),
    )
}

fn respell_message(message: &Value) -> P<'_> {
    if !message.is_object() {
        return P::Raw(message);
    }
    let mut out = Vec::new();
    if message.get("kind").is_none() {
        out.push(("kind", P::Str("message")));
    }
    for (name, value) in members(message) {
        out.push(match name {
            "content" | "parts" => ("parts", respell_parts(value)),
            "role" => (
                "role",
                match value.as_str() {
                    Some("ROLE_USER") => P::Str("user"),
                    Some("ROLE_AGENT") => P::Str("agent"),
                    _ => P::Raw(value),
                },
            ),
            _ => (
                PROTO_MESSAGE
                    .iter()
                    .find_map(|(wire_name, json_name)| (*wire_name == name).then_some(*json_name))
                    .unwrap_or(name),
                P::Raw(value),
            ),
        });
    }
    P::Obj(out)
}

fn respell_parts(parts: &Value) -> P<'_> {
    match parts.as_array() {
        Some(parts) => P::Arr(parts.iter().map(respell_part).collect()),
        None => P::Raw(parts),
    }
}

fn respell_part(part: &Value) -> P<'_> {
    if part.get("kind").is_some() {
        return P::Raw(part);
    }
    let (kind, member) = if let Some(text) = part.get("text") {
        ("text", P::Raw(text))
    } else if let Some(file) = part.get("file") {
        ("file", respell_file(file))
    } else if let Some(data) = part.get("data") {
        // `DataPart` is `{"data": Struct}`: the part's `data` member is that message.
        ("data", P::Raw(data.get("data").unwrap_or(data)))
    } else {
        return P::Raw(part);
    };
    let mut out = vec![("kind", P::Str(kind)), (kind, member)];
    if let Some(metadata) = part.get("metadata") {
        out.push(("metadata", P::Raw(metadata)));
    }
    P::Obj(out)
}

fn respell_file(file: &Value) -> P<'_> {
    if !file.is_object() {
        return P::Raw(file);
    }
    let set = |v: &&Value| v.as_str().is_some_and(|s| !s.is_empty());
    let has_non_empty_bytes = file
        .get("fileWithBytes")
        .or_else(|| file.get("file_with_bytes"))
        .filter(set)
        .is_some();
    let has_non_empty_uri = file
        .get("fileWithUri")
        .or_else(|| file.get("file_with_uri"))
        .filter(set)
        .is_some();
    // Prefer non-empty bytes over uri; if neither is non-empty, keep an explicit empty bytes member rather than dropping it.
    let use_bytes = has_non_empty_bytes
        || (!has_non_empty_uri
            && file
                .get("fileWithBytes")
                .or_else(|| file.get("file_with_bytes"))
                .is_some_and(|v| !v.is_null()));
    let mut out = Vec::new();
    for (name, value) in members(file) {
        let name = match name {
            "fileWithBytes" | "file_with_bytes" if use_bytes => "bytes",
            "fileWithUri" | "file_with_uri" if !use_bytes => "uri",
            "fileWithBytes" | "file_with_bytes" | "fileWithUri" | "file_with_uri" => continue,
            "mime_type" => "mimeType",
            _ => name,
        };
        out.push((name, P::Raw(value)));
    }
    P::Obj(out)
}

// The answer half of `send_body`: an A2A 0.3 agent that speaks `a2a.v1` ProtoJSON on HTTP+JSON carries a message's
// parts in `content` and tags nothing. Brought into the 0.3 JSON model in place; an answer already in it is untouched.
pub(crate) fn respell_answer(root: &mut Value) {
    let Some(object) = root.as_object_mut() else {
        return;
    };
    let mut wrapped = false;
    for (name, inner) in object.iter_mut() {
        match name {
            "task" | "statusUpdate" | "artifactUpdate" => respell_payload(inner),
            "message" => model_message(inner),
            _ => continue,
        }
        wrapped = true;
    }
    if wrapped {
        return;
    }
    if object.get("kind").and_then(Value::as_str) == Some("message")
        || object.contains_key("content")
    {
        model_message(root);
    } else {
        respell_payload(root);
    }
}

// A task, or a status or artifact update.
fn respell_payload(payload: &mut Value) {
    let Some(fields) = payload.as_object_mut() else {
        return;
    };
    for (name, value) in fields.iter_mut() {
        match name {
            "status" => {
                for (name, value) in value.as_object_mut().into_iter().flat_map(Object::iter_mut) {
                    if name == "message" {
                        model_message(value);
                    }
                }
            }
            "history" => value
                .as_array_mut()
                .into_iter()
                .flatten()
                .for_each(model_message),
            "artifacts" => value
                .as_array_mut()
                .into_iter()
                .flatten()
                .for_each(model_artifact),
            "artifact" => model_artifact(value),
            _ => {}
        }
    }
}

fn model_artifact(artifact: &mut Value) {
    for (name, value) in artifact
        .as_object_mut()
        .into_iter()
        .flat_map(Object::iter_mut)
    {
        if name == "parts" {
            model_parts(value);
        }
    }
}

fn model_message(message: &mut Value) {
    let Some(fields) = message.as_object_mut() else {
        return;
    };
    // A message that states both keeps both, repeated, and is refused as ambiguous.
    fields.rename("content", "parts");
    for (name, value) in fields.iter_mut() {
        if name == "parts" {
            model_parts(value);
        }
    }
}

fn model_parts(parts: &mut Value) {
    parts
        .as_array_mut()
        .into_iter()
        .flatten()
        .for_each(model_part);
}

fn model_part(part: &mut Value) {
    let Some(fields) = part.as_object_mut() else {
        return;
    };
    if fields.contains_key("kind") {
        return;
    }
    let kind = if fields.contains_key("text") {
        "text"
    } else if let Some(file) = fields.get_mut("file") {
        model_file(file);
        "file"
    } else if let Some(data) = fields.get_mut("data") {
        // `DataPart` is `{"data": Struct}`: the part's `data` member is that message.
        if let Some(inner) = data.as_object_mut().and_then(|data| data.remove("data")) {
            *data = inner;
        }
        "data"
    } else {
        return;
    };
    fields.insert("kind", kind);
}

fn model_file(file: &mut Value) {
    let Some(fields) = file.as_object_mut() else {
        return;
    };
    let bytes = ["fileWithBytes", "file_with_bytes"].iter().any(|name| {
        fields
            .get(name)
            .and_then(Value::as_str)
            .is_some_and(|text| !text.is_empty())
    });
    let (kept, dropped, name) = if bytes {
        (
            ["fileWithBytes", "file_with_bytes"],
            ["fileWithUri", "file_with_uri"],
            "bytes",
        )
    } else {
        (
            ["fileWithUri", "file_with_uri"],
            ["fileWithBytes", "file_with_bytes"],
            "uri",
        )
    };
    fields.retain(|key, _| !dropped.contains(&key));
    for spelling in kept {
        fields.rename(spelling, name);
    }
    fields.rename("mime_type", "mimeType");
}

// Inverse of `send_body`: re-encodes 0.3 JSON model into `a2a.v1` ProtoJSON for same-dialect 0.3 REST upstreams.
pub(crate) fn send_body_proto(body: &[u8]) -> Option<Vec<u8>> {
    let root = crate::json::parse(body).ok()?;
    if !root.is_object() {
        return None;
    }
    let mut out = Vec::new();
    for (name, value) in members(&root) {
        out.push(match name {
            "message" => ("message", proto_message_out(value)),
            "configuration" => ("configuration", renamed(value, &PROTO_CONFIGURATION_OUT)),
            _ => (name, P::Raw(value)),
        });
    }
    busbar_plugin_sdk::json::to_vec(&P::Obj(out)).ok()
}

const PROTO_CONFIGURATION_OUT: [(&str, &str); 3] = [
    ("acceptedOutputModes", "accepted_output_modes"),
    ("historyLength", "history_length"),
    ("pushNotificationConfig", "push_notification"),
];

const PROTO_MESSAGE_OUT: [(&str, &str); 4] = [
    ("messageId", "message_id"),
    ("contextId", "context_id"),
    ("taskId", "task_id"),
    ("referenceTaskIds", "reference_task_ids"),
];

fn proto_message_out(message: &Value) -> P<'_> {
    if !message.is_object() {
        return P::Raw(message);
    }
    let mut out = Vec::new();
    for (name, value) in members(message) {
        if name == "kind" {
            continue;
        }
        out.push(match name {
            "parts" => ("content", proto_parts_out(value)),
            "role" => (
                "role",
                match value.as_str() {
                    Some("user") => P::Str("ROLE_USER"),
                    Some("agent") => P::Str("ROLE_AGENT"),
                    _ => P::Raw(value),
                },
            ),
            _ => (
                PROTO_MESSAGE_OUT
                    .iter()
                    .find_map(|(json_name, wire_name)| (*json_name == name).then_some(*wire_name))
                    .unwrap_or(name),
                P::Raw(value),
            ),
        });
    }
    P::Obj(out)
}

fn proto_parts_out(parts: &Value) -> P<'_> {
    match parts.as_array() {
        Some(parts) => P::Arr(parts.iter().map(proto_part_out).collect()),
        None => P::Raw(parts),
    }
}

fn proto_part_out(part: &Value) -> P<'_> {
    if !part.is_object() {
        return P::Raw(part);
    }
    let mut out = Vec::new();
    match part.get("kind").and_then(|k| k.as_str()) {
        Some("text") => {
            if let Some(text) = part.get("text") {
                out.push(("text", P::Raw(text)));
            }
        }
        Some("file") => {
            if let Some(file) = part.get("file") {
                out.push(("file", proto_file_out(file)));
            }
        }
        Some("data") => {
            if let Some(data) = part.get("data") {
                out.push(("data", P::Obj(vec![("data", P::Raw(data))])));
            }
        }
        _ => return P::Raw(part),
    }
    if let Some(metadata) = part.get("metadata") {
        out.push(("metadata", P::Raw(metadata)));
    }
    P::Obj(out)
}

fn proto_file_out(file: &Value) -> P<'_> {
    if !file.is_object() {
        return P::Raw(file);
    }
    let has_bytes = file
        .get("bytes")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.is_empty());
    let mut out = Vec::new();
    for (name, value) in members(file) {
        let name = match name {
            "bytes" if has_bytes => "file_with_bytes",
            "uri" if !has_bytes => "file_with_uri",
            "bytes" | "uri" => continue,
            "mimeType" => "mime_type",
            _ => name,
        };
        out.push((name, P::Raw(value)));
    }
    P::Obj(out)
}

enum P<'a> {
    Raw(&'a Value),
    Str(&'static str),
    Obj(Vec<(&'a str, P<'a>)>),
    Arr(Vec<P<'a>>),
}

impl serde::Serialize for P<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{SerializeMap, SerializeSeq};
        match self {
            P::Raw(value) => value.serialize(s),
            P::Str(text) => s.serialize_str(text),
            P::Obj(members) => {
                let mut map = s.serialize_map(Some(members.len()))?;
                for (name, value) in members {
                    map.serialize_entry(name, value)?;
                }
                map.end()
            }
            P::Arr(items) => {
                let mut seq = s.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(item)?;
                }
                seq.end()
            }
        }
    }
}
