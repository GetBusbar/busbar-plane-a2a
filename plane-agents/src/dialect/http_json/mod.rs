// SPDX-License-Identifier: Apache-2.0
//! HTTP+JSON request paths and Status errors shared by the two route prefixes.
use super::{bytes_of, never, Codec, Input, Outbound};
use crate::ir::{wire::J, Op, Request, RpcFail};
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};
mod v03;
mod v10;
pub(crate) use v03::{rest_v03, REST_V03_PREFIX};

pub(super) const V03: Codec = v03::CODEC;
pub(super) const V10: Codec = v10::CODEC;

fn bare_payload(value: &Value, status: u16) -> Result<&Value, RpcFail> {
    if !(200..300).contains(&status) || value.get("error").is_some_and(Value::is_object) {
        return Err(rest_error(value, status));
    }
    Ok(value)
}
fn blank(body: &[u8]) -> bool {
    body.iter().all(u8::is_ascii_whitespace)
}

/// `name`'s percent-decoded value in an `a=b&c=d` query.
fn query_param(query: &str, name: &str) -> Option<String> {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find_map(|(key, value)| {
            super::unpercent(key.as_bytes())
                .eq_ignore_ascii_case(name)
                .then(|| super::unpercent(value.as_bytes()))
        })
}

/// An HTTP+JSON call's params, read from its path, query and body: the task its path names (`/tasks/<id>...`,
/// `/v1/tasks/<id>...`), a `GetTask`'s `historyLength`, a `CancelTask`'s `metadata`; a send's body as it is.
fn rest_params(op: Op, body: &[u8], tail: &str) -> Result<Value, RpcFail> {
    let read = |bytes: &[u8]| super::parse(bytes).map_err(|e| RpcFail::unread(&e));
    match op {
        Op::Send | Op::Stream | Op::PushSet if blank(body) => Ok(Value::new_object()),
        Op::Send | Op::Stream | Op::PushSet => read(body),
        Op::GetTask | Op::CancelTask | Op::Subscribe => {
            let (path, query) = tail.split_once('?').unwrap_or((tail, ""));
            let id = path
                .strip_prefix("/tasks/")
                .and_then(|rest| rest.split([':', '/']).next())
                .filter(|id| !id.is_empty())
                .map(|id| super::unpercent(id.as_bytes()))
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

/// The HTTP+JSON route of `op` (A2A 1.0 section 11.3; A2A 0.3.0 section 3.2, under `/v1`): its method, path and
/// body. The task is named by the path; a body is sent only where the route takes one.
fn rest_outbound(request: Request<'_>, prefix: &str, v1: bool) -> Result<Outbound, RpcFail> {
    let mut path = String::from(prefix);
    if let Some(tenant) = request.route_tenant().filter(|_| v1) {
        let tenant = tenant
            .as_str()
            .ok_or_else(|| RpcFail::invalid_params("tenant must be a string"))?;
        if matches!(tenant, "." | "..") {
            return Err(RpcFail::invalid_params(
                "tenant cannot be a dot path segment",
            ));
        }
        if !tenant.is_empty() {
            path.push('/');
            push_segment(&mut path, tenant);
        }
    }
    fn task<'r>(request: &'r Request<'_>) -> Result<&'r str, RpcFail> {
        request
            .id()
            .filter(|id| !id.is_empty())
            .ok_or_else(|| RpcFail::invalid_params("the request names no task"))
    }
    let json = |body: Vec<u8>| (Some("application/json"), body);
    let (method, (content_type, body)) = match request.op {
        Op::Send => {
            path.push_str("/message:send");
            ("POST", json(bytes_of(&request.write(v1))?))
        }
        Op::Stream => {
            path.push_str("/message:stream");
            ("POST", json(bytes_of(&request.write(v1))?))
        }
        Op::GetTask => {
            path.push_str("/tasks/");
            push_segment(&mut path, task(&request)?);
            if let Some(n) = request.history_length() {
                path.push_str("?historyLength=");
                path.push_str(&n.to_string());
            }
            ("GET", (None, Vec::new()))
        }
        Op::CancelTask => {
            path.push_str("/tasks/");
            push_segment(&mut path, task(&request)?);
            path.push_str(":cancel");
            let body = match request.metadata() {
                Some(metadata) => json(bytes_of(&J::Obj(vec![("metadata", J::Raw(metadata))]))?),
                None => (None, Vec::new()),
            };
            ("POST", body)
        }
        Op::Subscribe => {
            path.push_str("/tasks/");
            push_segment(&mut path, task(&request)?);
            path.push_str(":subscribe");
            ("POST", (None, Vec::new()))
        }

        Op::PushSet => {
            path.push_str("/tasks/");
            push_segment(&mut path, task(&request)?);
            path.push_str("/pushNotificationConfigs");
            ("POST", json(bytes_of(&request.write(v1))?))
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

/// The JSON-RPC code an A2A `ErrorInfo.reason` names.
fn code_of_reason(reason: &str) -> Option<i64> {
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
        .find_map(|detail| {
            if detail.get("@type").as_str() != Some(crate::proto::ERROR_INFO_TYPE)
                || detail.get("domain").as_str() != Some(crate::proto::ERROR_INFO_DOMAIN)
            {
                return None;
            }
            detail.get("reason").as_str().and_then(code_of_reason)
        });
    match reason {
        Some(code) => super::fail_of(code, message),
        None if (400..600).contains(&status) => RpcFail::refused(status, message),
        None => RpcFail::refused(502, message),
    }
}
