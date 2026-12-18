// SPDX-License-Identifier: Apache-2.0
//! An A2A 1.0 call's params, checked against the A2A 1.0 `lf.a2a.v1` proto (`proto/a2a.proto`, its
//! `google.api.field_behavior = REQUIRED` members) before anything is asked of core or relayed (docs/a2a.md "The
//! error vocabulary"): a refusal is InvalidParams (-32602; gRPC INVALID_ARGUMENT). The JSON-RPC and HTTP+JSON
//! bindings carry the ProtoJSON of the request message; the gRPC binding its protobuf, judged on the decoded message
//! where it is composed (`grpc::compose`).
use crate::ir::{Op, RpcFail};
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

/// The params of a 1.0 `SendMessage` or `SendStreamingMessage` (a JSON-RPC request's `params`, or an HTTP+JSON
/// send's body), or of a 1.0 `GetTask`: the refusal if the proto refuses them. Other verbs are not judged here.
///
/// A `SendMessageRequest` is an object holding a `message` object; the `Message` has a non-empty `messageId`, a
/// `role` of `ROLE_USER` or `ROLE_AGENT` (ProtoJSON also spells an enum by its number), and a `parts` array of at
/// least one `Part`; each part is an object setting at most one member of its `content` oneof: `text`, `raw` or
/// `url` (strings) or `data` (any JSON value). A `GetTaskRequest`'s `historyLength`, when set, is a count: a
/// non-negative int32 (ProtoJSON also spells one as a decimal string). ProtoJSON's proto field names
/// (`message_id`, `history_length`) are read as well. Optional members and members the proto does not name are not
/// judged.
pub(crate) fn check(op: Op, params: Option<&Value>) -> Result<(), RpcFail> {
    match op {
        Op::Send | Op::Stream => message_send(params),
        Op::GetTask => match params.and_then(|p| member(p, "historyLength", "history_length")) {
            Some(n) if !n.is_null() => history_length(count(n)),
            _ => Ok(()),
        },
        _ => Ok(()),
    }
}

/// A 1.0 HTTP+JSON `GET /tasks/{id}`'s `historyLength` query value, when given: a non-negative int32.
pub(crate) fn check_history_query(value: Option<&str>) -> Result<(), RpcFail> {
    value.map_or(Ok(()), |n| {
        history_length(n.parse::<i64>().is_ok_and(in_count))
    })
}

const MESSAGE_ID: &str = "message.messageId is required (a non-empty string)";
const ROLE: &str = "message.role is required: \"ROLE_USER\" or \"ROLE_AGENT\"";
const PARTS: &str = "message.parts is required (an array of at least one part)";
const PART: &str =
    "each message part must be an object setting at most one of `text`, `raw`, `url` (strings) or `data`";

fn fail(detail: &str) -> Result<(), RpcFail> {
    Err(RpcFail::invalid_params(detail))
}

fn history_length(count: bool) -> Result<(), RpcFail> {
    if count {
        Ok(())
    } else {
        fail("historyLength must be a non-negative integer")
    }
}

fn in_count(n: i64) -> bool {
    (0..=i64::from(i32::MAX)).contains(&n)
}

/// A ProtoJSON int32 count: a JSON integer, or a decimal string of one.
fn count(n: &Value) -> bool {
    n.as_i64()
        .or_else(|| n.as_str().and_then(|s| s.parse::<i64>().ok()))
        .is_some_and(in_count)
}

/// The member spelled `json` (ProtoJSON's lowerCamelCase) or `field` (the proto field name).
fn member<'v>(object: &'v Value, json: &str, field: &str) -> Option<&'v Value> {
    object.get(json).or_else(|| object.get(field))
}

fn message_send(params: Option<&Value>) -> Result<(), RpcFail> {
    let Some(message) = params
        .filter(|p| p.is_object())
        .and_then(|p| p.get("message"))
    else {
        return fail("params must be a SendMessageRequest object holding a message");
    };
    if !message.is_object() {
        return fail("params.message must be a Message object");
    }
    if !member(message, "messageId", "message_id")
        .and_then(|id| id.as_str())
        .is_some_and(|id| !id.is_empty())
    {
        return fail(MESSAGE_ID);
    }
    let role = message.get("role");
    let named = role
        .and_then(|r| r.as_str())
        .is_some_and(|r| matches!(r, "ROLE_USER" | "ROLE_AGENT"));
    let numbered = role
        .and_then(|r| r.as_i64())
        .is_some_and(|n| matches!(n, 1 | 2));
    if !(named || numbered) {
        return fail(ROLE);
    }
    let Some(parts) = message.get("parts").and_then(|p| p.as_array()) else {
        return fail(PARTS);
    };
    if parts.is_empty() {
        return fail(PARTS);
    }
    if !parts.iter().all(part) {
        return fail(PART);
    }
    Ok(())
}

/// One `Part`: an object setting at most one member of the `content` oneof (two are a ProtoJSON parse error), each of
/// its type. The oneof is not REQUIRED (an unset one reads as an empty `text`, as the gRPC line normalises it). A
/// null member is not set (ProtoJSON), except `data`, a `google.protobuf.Value`, whose null is the value `null`.
fn part(part: &Value) -> bool {
    if !part.is_object() {
        return false;
    }
    let string = |name: &str| match part.get(name) {
        None => Some(0),
        Some(v) if v.is_null() => Some(0),
        Some(v) if v.is_str() => Some(1),
        Some(_) => None,
    };
    let data = usize::from(part.get("data").is_some());
    match (string("text"), string("raw"), string("url")) {
        (Some(t), Some(r), Some(u)) => t + r + u + data <= 1,
        _ => false,
    }
}
