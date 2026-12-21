// SPDX-License-Identifier: Apache-2.0
//! Validates A2A 1.0 JSON-RPC/HTTP+JSON params against `lf.a2a.v1` proto REQUIRED fields.
use crate::ir::{Op, RpcFail};
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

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

fn count(n: &Value) -> bool {
    n.as_i64()
        .or_else(|| n.as_str().and_then(|s| s.parse::<i64>().ok()))
        .is_some_and(in_count)
}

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

// ProtoJSON treats null as unset except on `data` (`google.protobuf.Value`), where null is a valid value.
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
