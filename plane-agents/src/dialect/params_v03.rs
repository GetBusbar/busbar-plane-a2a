// SPDX-License-Identifier: Apache-2.0
//! Validates A2A 0.3 params against the A2A 0.3.0 JSON schema (`InvalidParams` on mismatch).
use crate::ir::{Op, RpcFail};
use crate::json::Value;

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
            "each message part must be a `text` part with a string `text`, a `file` part with a `file` object holding `bytes` or `uri`, \
             or a `data` part with a `data` object",
        );
    }
    Ok(())
}

fn part(part: &Value) -> bool {
    match part.get("kind").and_then(|k| k.as_str()) {
        Some("text") => part.get("text").is_some_and(|t| t.is_str()),
        Some("file") => part.get("file").is_some_and(|f| {
            ["bytes", "uri"].iter().any(|k| {
                f.get(*k)
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| !s.is_empty())
            })
        }),
        Some("data") => part.get("data").is_some_and(|d| d.is_object()),
        _ => false,
    }
}
