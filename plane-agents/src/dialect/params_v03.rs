// SPDX-License-Identifier: Apache-2.0
//! An A2A 0.3 call's params, checked against the A2A 0.3 schema (`a2a-0.3.0.json`) before anything is asked of
//! core or relayed (docs/a2a.md "The error vocabulary"): a refusal is InvalidParams (-32602).
use crate::ir::{Op, RpcFail};
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

/// The params of a 0.3 `message/send` or `message/stream` (a JSON-RPC request's `params`, or an HTTP+JSON send's
/// body in the 0.3 JSON data model), or of a 0.3 `tasks/get`: the refusal if the schema refuses them. Other verbs
/// are not judged here.
///
/// A `MessageSendParams` is an object holding a `message` object; the `Message` has a string `messageId`, a
/// `role` of `user` or `agent`, and a `parts` array of at least one part (A2A 0.3.0 section 2: a Message contains one
/// or more Parts); each part is an object whose `kind` is `text` (with a string `text`), `file` (with a `file`
/// object) or `data` (with a `data` object). A `TaskQueryParams`'s `historyLength`, when set, is a count: a
/// non-negative integer. Optional members (null or absent) and members the schema does not name are not judged.
pub(crate) fn check(op: Op, params: Option<&Value>) -> Result<(), RpcFail> {
    match op {
        Op::Send | Op::Stream => message_send(params),
        Op::GetTask => match params.and_then(|p| p.get("historyLength")) {
            Some(n) if !n.is_null() => history_length(n.as_u64().is_some()),
            _ => Ok(()),
        },
        _ => Ok(()),
    }
}

/// A 0.3 HTTP+JSON `GET /v1/tasks/{id}`'s `historyLength` query value, when given: a non-negative integer.
pub(crate) fn check_history_query(value: Option<&str>) -> Result<(), RpcFail> {
    value.map_or(Ok(()), |n| history_length(n.parse::<u64>().is_ok()))
}

fn history_length(count: bool) -> Result<(), RpcFail> {
    if count {
        Ok(())
    } else {
        Err(RpcFail::invalid_params(
            "historyLength must be a non-negative integer",
        ))
    }
}

fn message_send(params: Option<&Value>) -> Result<(), RpcFail> {
    let fail = |detail: &str| Err(RpcFail::invalid_params(detail));
    let Some(message) = params
        .filter(|p| p.is_object())
        .and_then(|p| p.get("message"))
    else {
        return fail("params must be a MessageSendParams object holding a message");
    };
    if !message.is_object() {
        return fail("params.message must be a Message object");
    }
    if !message.get("messageId").is_some_and(|id| id.is_str()) {
        return fail("message.messageId is required (a string)");
    }
    if !message
        .get("role")
        .and_then(|r| r.as_str())
        .is_some_and(|r| matches!(r, "user" | "agent"))
    {
        return fail("message.role is required: \"user\" or \"agent\"");
    }
    let Some(parts) = message.get("parts").and_then(|p| p.as_array()) else {
        return fail("message.parts is required (an array of parts)");
    };
    if parts.is_empty() {
        return fail("message.parts must hold at least one part");
    }
    if !parts.iter().all(part) {
        return fail(
            "each message part must be a `text` part with a string `text`, a `file` part with a `file` object, \
             or a `data` part with a `data` object",
        );
    }
    Ok(())
}

/// One part of the 0.3 `Part` union: its `kind` and that kind's required member.
fn part(part: &Value) -> bool {
    match part.get("kind").and_then(|k| k.as_str()) {
        Some("text") => part.get("text").is_some_and(|t| t.is_str()),
        Some("file") => part.get("file").is_some_and(|f| f.is_object()),
        Some("data") => part.get("data").is_some_and(|d| d.is_object()),
        _ => false,
    }
}
