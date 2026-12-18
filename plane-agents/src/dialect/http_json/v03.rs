// SPDX-License-Identifier: Apache-2.0
use crate::ir::{Event, Op, Request};
use sonic_rs::{JsonContainerTrait, JsonValueTrait};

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

/// The prefix A2A 0.3.0's HTTP+JSON binding puts before every route (A2A 0.3.0 section 3.2: `/v1/message:send`,
/// `/v1/tasks/{id}`, `/v1/card`); A2A 1.0's routes have none.
pub(crate) const REST_V03_PREFIX: &str = "/v1";

/// `rest` (the path after the mount and agent) is spelled on A2A 0.3.0's HTTP+JSON routes: under `/v1/`.
pub(crate) fn rest_v03(rest: &str) -> bool {
    rest.strip_prefix(REST_V03_PREFIX)
        .is_some_and(|after| after.starts_with('/'))
}

/// A2A 0.3.0's HTTP+JSON binding carries the ProtoJSON of its `a2a.v1` messages (A2A 0.3.0 section 3.2.3 and its
/// `a2a.proto`): a send's body is a `SendMessageRequest` whose message holds `content` parts (`{"text"}`,
/// `{"file":{"fileWithUri"|"fileWithBytes","mimeType"}}`, `{"data":{"data":{..}}}`) and a `ROLE_*` role, each member
/// under its JSON name or its proto name (a2a-python 0.3's REST handler reads it with `json_format.Parse`; a2a-tck
/// 0.3 sends it so). The plane reads the 0.3 JSON data model (`kind`-tagged `parts`, `user`/`agent`), so such a body
/// is respelled in that model once, when the call is read. A body already in it, or one that is not JSON, is left as
/// it came: `None`.
pub(crate) fn send_body(body: &[u8]) -> Option<Vec<u8>> {
    const SIGNS: [&[u8]; 7] = [
        b"\"content\"",
        b"\"ROLE_",
        b"\"request\"",
        b"_id\"",
        b"_modes\"",
        b"\"history_length\"",
        b"\"pushNotification\"",
    ];
    if !SIGNS
        .iter()
        .any(|sign| body.windows(sign.len()).any(|w| w == *sign))
    {
        return None;
    }
    let root = crate::json::parse(body).ok()?;
    if !root.is_object() || (root.get("message").is_some() && root.get("request").is_some()) {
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
    if !shaped || message.is_some_and(|m| m.get("content").is_some() && m.get("parts").is_some()) {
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
    sonic_rs::to_vec(&P::Obj(out)).ok()
}

/// A `SendMessageConfiguration` member's proto name and its JSON-model name.
const PROTO_CONFIGURATION: [(&str, &str); 4] = [
    ("accepted_output_modes", "acceptedOutputModes"),
    ("history_length", "historyLength"),
    ("push_notification", "pushNotificationConfig"),
    ("pushNotification", "pushNotificationConfig"),
];

/// A `Message` member's proto name and its JSON-model name (the parts are respelled by [`respell_parts`]).
const PROTO_MESSAGE: [(&str, &str); 4] = [
    ("message_id", "messageId"),
    ("context_id", "contextId"),
    ("task_id", "taskId"),
    ("reference_task_ids", "referenceTaskIds"),
];

/// A message spelled in ProtoJSON: `content` parts, a `ROLE_*` role, or a member under its proto name.
fn proto_message(message: &sonic_rs::Value) -> bool {
    message.get("content").is_some()
        || message
            .get("role")
            .and_then(|r| r.as_str())
            .is_some_and(|r| r.starts_with("ROLE_"))
        || PROTO_MESSAGE
            .iter()
            .any(|(name, _)| message.get(*name).is_some())
}

fn members(value: &sonic_rs::Value) -> impl Iterator<Item = (&str, &sonic_rs::Value)> {
    value
        .as_object()
        .into_iter()
        .flat_map(|object| object.iter())
}

/// `value`'s members, those named in `names` under their JSON-model name; anything not an object as it is.
fn renamed<'a>(value: &'a sonic_rs::Value, names: &[(&str, &'static str)]) -> P<'a> {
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

fn respell_message(message: &sonic_rs::Value) -> P<'_> {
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

fn respell_parts(parts: &sonic_rs::Value) -> P<'_> {
    match parts.as_array() {
        Some(parts) => P::Arr(parts.iter().map(respell_part).collect()),
        None => P::Raw(parts),
    }
}

/// One `Part` (a oneof of `text`, `file`, `data`) as the 0.3 model tags it. A part that already names its `kind`,
/// or names none of the three, is left as it came (the latter is refused as untagged when it is read).
fn respell_part(part: &sonic_rs::Value) -> P<'_> {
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

/// A `FilePart` (`fileWithUri` or `fileWithBytes`, then `mimeType`) as the 0.3 model's file: `uri` or `bytes`,
/// `mimeType`, `name`. An empty one of the two is not the one set; other members are kept as they came.
fn respell_file(file: &sonic_rs::Value) -> P<'_> {
    if !file.is_object() {
        return P::Raw(file);
    }
    let set = |v: &&sonic_rs::Value| v.as_str().is_some_and(|s| !s.is_empty());
    let bytes = file
        .get("fileWithBytes")
        .or_else(|| file.get("file_with_bytes"))
        .filter(set);
    let mut out = Vec::new();
    for (name, value) in members(file) {
        let name = match name {
            "fileWithBytes" | "file_with_bytes" if bytes.is_some() => "bytes",
            "fileWithUri" | "file_with_uri" if bytes.is_none() => "uri",
            "fileWithBytes" | "file_with_bytes" | "fileWithUri" | "file_with_uri" => continue,
            "mime_type" => "mimeType",
            _ => name,
        };
        out.push((name, P::Raw(value)));
    }
    P::Obj(out)
}

/// The inverse of [`send_body`]: spell a 0.3 JSON data model `SendMessageRequest` (`parts`, `user`/`agent`,
/// `kind`-tagged message and parts) back into the ProtoJSON of A2A 0.3.0's `a2a.v1.SendMessageRequest`
/// (`content`, `ROLE_USER`/`ROLE_AGENT`, no `kind` field) so same-dialect HTTP+JSON 0.3 agents reading it with
/// ProtoJSON parsers accept it after internal validation, task-id rewriting, and hook rewrites.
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
    sonic_rs::to_vec(&P::Obj(out)).ok()
}

/// A `SendMessageConfiguration` member's JSON-model name and its proto name.
const PROTO_CONFIGURATION_OUT: [(&str, &str); 3] = [
    ("acceptedOutputModes", "accepted_output_modes"),
    ("historyLength", "history_length"),
    ("pushNotificationConfig", "push_notification"),
];

/// A `Message` member's JSON-model name and its proto name.
const PROTO_MESSAGE_OUT: [(&str, &str); 4] = [
    ("messageId", "message_id"),
    ("contextId", "context_id"),
    ("taskId", "task_id"),
    ("referenceTaskIds", "reference_task_ids"),
];

fn proto_message_out(message: &sonic_rs::Value) -> P<'_> {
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

fn proto_parts_out(parts: &sonic_rs::Value) -> P<'_> {
    match parts.as_array() {
        Some(parts) => P::Arr(parts.iter().map(proto_part_out).collect()),
        None => P::Raw(parts),
    }
}

fn proto_part_out(part: &sonic_rs::Value) -> P<'_> {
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

fn proto_file_out(file: &sonic_rs::Value) -> P<'_> {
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

/// The respelled body, borrowing every value it keeps.
enum P<'a> {
    Raw(&'a sonic_rs::Value),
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
