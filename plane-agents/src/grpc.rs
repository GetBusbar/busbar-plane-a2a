// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A2A gRPC final status and protobuf wire custody.

use crate::proto::RpcFail;
use crate::wire::OutSink;
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine as _,
};
use busbar_plugin_sdk::fail::Fail;
use prost::Message as _;

fn code(fail: &RpcFail) -> u32 {
    match fail.code {
        crate::proto::CODE_REFUSED => match fail.http {
            400 => 3,
            401 => 16,
            404 => 12,
            429 => 8,
            402..=499 => 7,
            503 => 14,
            _ => 13,
        },
        // A2A v1.0 §5.4: NOT_FOUND, FAILED_PRECONDITION, UNIMPLEMENTED, INVALID_ARGUMENT.
        -32001 => 5,
        -32002 | -32007 | -32008 => 9,
        -32003 | -32004 | -32009 | -32601 => 12,
        -32005 | -32600 | -32602 | -32700 => 3,
        _ => 13,
    }
}

fn message(text: &str) -> String {
    const HEX: &[u8] = b"0123456789ABCDEF";
    let mut out = String::new();
    for b in text.bytes() {
        if (0x21..=0x7e).contains(&b) && !b"\"#%<>`?{}".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 15)]));
        }
    }
    out
}

fn varint(out: &mut Vec<u8>, mut n: usize) {
    while n >= 128 {
        out.push((n as u8 & 127) | 128);
        n >>= 7;
    }
    out.push(n as u8);
}

fn field(out: &mut Vec<u8>, number: u8, bytes: &[u8]) {
    out.push(number << 3 | 2);
    varint(out, bytes.len());
    out.extend_from_slice(bytes);
}

pub(crate) fn refuse(out: &mut dyn OutSink, fail: &RpcFail) -> Result<(), Fail> {
    out.respond(200, 0)?;
    out.pair("content-type", b"application/grpc")?;
    trailers(out, fail)?;
    out.end().map_err(Fail::from)
}

pub(crate) fn refuse_about(out: &mut dyn OutSink, fail: &RpcFail, task: &str) -> Result<(), Fail> {
    let mut info = Vec::new();
    field(&mut info, 1, crate::task::RESOURCE_TYPE.as_bytes());
    field(&mut info, 2, task.as_bytes());
    field(&mut info, 4, crate::task::ABOUT_TASK.as_bytes());
    let mut any = Vec::new();
    field(&mut any, 1, b"type.googleapis.com/google.rpc.ResourceInfo");
    field(&mut any, 2, &info);
    out.respond(200, 0)?;
    out.pair("content-type", b"application/grpc")?;
    status_trailers(out, fail, &any)?;
    out.end().map_err(Fail::from)
}

pub(crate) fn trailers(out: &mut dyn OutSink, fail: &RpcFail) -> Result<(), Fail> {
    status_trailers(out, fail, &[])
}

fn status_trailers(out: &mut dyn OutSink, fail: &RpcFail, more: &[u8]) -> Result<(), Fail> {
    let code = code(fail);
    let mut info = Vec::new();
    field(&mut info, 1, fail.reason.as_bytes());
    field(&mut info, 2, crate::proto::ERROR_INFO_DOMAIN.as_bytes());
    let mut any = Vec::new();
    field(&mut any, 1, crate::proto::ERROR_INFO_TYPE.as_bytes());
    field(&mut any, 2, &info);
    let mut status = vec![8, code as u8];
    field(&mut status, 2, fail.message.as_bytes());
    field(&mut status, 3, &any);
    if !more.is_empty() {
        field(&mut status, 3, more);
    }
    out.trailers()?;
    out.pair("grpc-status", code.to_string().as_bytes())?;
    out.pair("grpc-message", message(&fail.message).as_bytes())?;
    out.pair(
        "grpc-status-details-bin",
        STANDARD_NO_PAD.encode(&status).as_bytes(),
    )
    .map_err(Fail::from)
}

pub(crate) const SERVICE: &str = "/lf.a2a.v1.A2AService/";

pub(crate) fn method(path: &str) -> Option<&str> {
    path.rsplit_once(SERVICE).map(|(_, name)| name)
}

// Extracts exactly one uncompressed gRPC Length-Prefixed-Message from a unary/server-streaming request.
pub(crate) fn unframe_one(body: &[u8]) -> Result<&[u8], RpcFail> {
    let Some((head, message)) = body.split_first_chunk::<5>() else {
        return Err(RpcFail::invalid_request(
            "a gRPC request carries one length-prefixed message",
        ));
    };
    if head[0] != 0 {
        return Err(RpcFail::invalid_request(
            "a compressed gRPC message is not accepted",
        ));
    }
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]);
    if usize::try_from(len).ok() != Some(message.len()) {
        return Err(RpcFail::invalid_request(
            "a gRPC request carries exactly one whole length-prefixed message",
        ));
    }
    Ok(message)
}

pub(crate) fn list_request(
    body: &[u8],
) -> Result<crate::grpc_model::pb::ListTasksRequest, RpcFail> {
    decode_message(unframe_one(body)?)
}

pub(crate) fn list_query(
    request: &crate::grpc_model::pb::ListTasksRequest,
) -> Result<crate::list::Query, RpcFail> {
    let params = proto_json(request)?;
    crate::list::query_json(Some(&params))
}

#[cfg(test)]
pub(crate) fn request_frame(
    op: crate::proto::Op,
    json: &[u8],
) -> Result<(&'static str, Vec<u8>), RpcFail> {
    let (name, message) = crate::grpc_model::request_json(op, json)?;
    Ok((name, frame(&message)))
}

pub(crate) fn compose(path: &str, body: &[u8]) -> Result<Vec<u8>, RpcFail> {
    use crate::grpc_model::pb;
    let method = method(path).ok_or_else(|| RpcFail::method_not_found(path))?;
    let op = crate::proto::op_of(method).ok_or_else(|| RpcFail::method_not_found(method))?;
    let bytes = unframe_one(body)?;
    match op {
        // Check proto REQUIRED fields before `normal()` fills defaults.
        crate::proto::Op::Send | crate::proto::Op::Stream => {
            compose_checked(method, bytes, check_send)
        }
        crate::proto::Op::GetTask => compose_checked(method, bytes, check_get_task),
        crate::proto::Op::ListTasks => compose_message::<pb::ListTasksRequest>(method, bytes),
        crate::proto::Op::CancelTask => compose_message::<pb::CancelTaskRequest>(method, bytes),
        crate::proto::Op::Subscribe => compose_message::<pb::SubscribeToTaskRequest>(method, bytes),
        crate::proto::Op::PushSet => {
            compose_message::<pb::TaskPushNotificationConfig>(method, bytes)
        }
        crate::proto::Op::PushGet => {
            compose_message::<pb::GetTaskPushNotificationConfigRequest>(method, bytes)
        }
        crate::proto::Op::PushList => {
            compose_message::<pb::ListTaskPushNotificationConfigsRequest>(method, bytes)
        }
        crate::proto::Op::PushDelete => {
            compose_message::<pb::DeleteTaskPushNotificationConfigRequest>(method, bytes)
        }
        crate::proto::Op::ExtendedCard => {
            compose_message::<pb::GetExtendedAgentCardRequest>(method, bytes)
        }
        crate::proto::Op::Card => unreachable!(),
    }
}

fn compose_checked<M>(
    method: &str,
    bytes: &[u8],
    check: fn(&M) -> Result<(), RpcFail>,
) -> Result<Vec<u8>, RpcFail>
where
    M: prost::Message + Default + crate::grpc_model::Normal + serde::Serialize,
{
    let message: M = decode_message(bytes)?;
    check(&message)?;
    compose_decoded(method, message)
}

fn compose_message<M>(method: &str, bytes: &[u8]) -> Result<Vec<u8>, RpcFail>
where
    M: prost::Message + Default + crate::grpc_model::Normal + serde::Serialize,
{
    let message: M = decode_message(bytes)?;
    compose_decoded(method, message)
}

fn compose_decoded<M>(method: &str, mut message: M) -> Result<Vec<u8>, RpcFail>
where
    M: prost::Message + Default + crate::grpc_model::Normal + serde::Serialize,
{
    message
        .normal()
        .map_err(|e| RpcFail::invalid_params(&e.to_string()))?;
    #[derive(serde::Serialize)]
    struct Request<'a, M> {
        jsonrpc: &'static str,
        id: u32,
        method: &'a str,
        params: M,
    }
    sonic_rs::to_vec(&Request {
        jsonrpc: "2.0",
        id: 1,
        method,
        params: message,
    })
    .map_err(|e| RpcFail::invalid_params(&e.to_string()))
}

fn decode_message<M: prost::Message + Default>(bytes: &[u8]) -> Result<M, RpcFail> {
    M::decode(bytes).map_err(|e| RpcFail::invalid_params(&e.to_string()))
}

fn proto_json(message: &impl serde::Serialize) -> Result<sonic_rs::Value, RpcFail> {
    crate::grpc_model::with_json(message, |json| {
        sonic_rs::from_slice(json).map_err(|e| RpcFail::invalid_params(&e.to_string()))
    })
}
pub(crate) fn answer_message(
    op: crate::proto::Op,
    bytes: &[u8],
) -> Result<sonic_rs::Value, RpcFail> {
    use crate::{grpc_model::pb, proto::Op};
    match op {
        Op::Send => from_proto(bytes, |m: &pb::SendMessageResponse| match &m.payload {
            Some(pb::send_message_response::Payload::Task(t)) => Some(("task", &t.status)),
            _ => None,
        }),
        Op::Stream | Op::Subscribe => {
            from_proto(bytes, |m: &pb::StreamResponse| match &m.payload {
                Some(pb::stream_response::Payload::Task(t)) => Some(("task", &t.status)),
                Some(pb::stream_response::Payload::StatusUpdate(u)) => {
                    Some(("statusUpdate", &u.status))
                }
                _ => None,
            })
        }
        Op::GetTask | Op::CancelTask => from_proto(bytes, |m: &pb::Task| Some(("", &m.status))),
        Op::PushSet => from_proto(bytes, |_: &pb::TaskPushNotificationConfig| None),
        _ => Err(invalid_answer("this operation is never sent to an agent")),
    }
}

fn from_proto<M>(
    bytes: &[u8],
    task_status: impl FnOnce(&M) -> Option<(&'static str, &Option<crate::grpc_model::pb::TaskStatus>)>,
) -> Result<sonic_rs::Value, RpcFail>
where
    M: prost::Message + Default + crate::grpc_model::Normal + serde::Serialize,
{
    use crate::grpc_model::pb::TaskState;
    use sonic_rs::{JsonValueMutTrait, Value};

    let mut message = M::decode(bytes).map_err(|_| {
        invalid_answer("the agent's gRPC answer is not the message its method answers with")
    })?;
    // The SDK normalizer supplies missing statuses and folds unknown enum values to zero.
    // At the agent boundary both would hide malformed input.
    let mut unspecified = None;
    if let Some((arm, status)) = task_status(&message) {
        let status = status
            .as_ref()
            .ok_or_else(|| invalid_answer("the agent's gRPC task or update requires a status"))?;
        let state = TaskState::try_from(status.state)
            .map_err(|_| invalid_answer("the agent's gRPC task status names an unknown state"))?;
        if state == TaskState::Unspecified {
            unspecified = Some(arm);
        }
    }
    message
        .normal()
        .map_err(|_| invalid_answer("the agent's gRPC answer misses data its message requires"))?;
    let mut value: Value = crate::grpc_model::with_json(&message, |json| {
        sonic_rs::from_slice(json)
            .map_err(|_| invalid_answer("the agent's gRPC answer cannot be read as ProtoJSON"))
    })
    .map_err(|_| invalid_answer("the agent's gRPC answer cannot be read as ProtoJSON"))?;
    // ProtoJSON omits the zero enum. A present TaskStatus with that state is indeterminate.
    if let Some(arm) = unspecified {
        let payload = if arm.is_empty() {
            Some(&mut value)
        } else {
            value.get_mut(arm)
        };
        let status = payload
            .and_then(|p| p.get_mut("status"))
            .and_then(|s| s.as_object_mut())
            .ok_or_else(|| invalid_answer("the agent's gRPC task status could not be rendered"))?;
        status.insert("state", Value::from(TaskState::Unspecified.as_str_name()));
    }
    Ok(value)
}

pub(crate) fn invalid_answer(text: &str) -> RpcFail {
    RpcFail {
        code: -32006,
        reason: "INVALID_AGENT_RESPONSE",
        message: text.to_owned(),
        http: 502,
        id: None,
    }
}

pub(crate) fn frame(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(message.len() + 5);
    out.push(0);
    out.extend_from_slice(
        &u32::try_from(message.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    out.extend_from_slice(message);
    out
}

pub(crate) fn unframe(held: &[u8], max: usize) -> Result<Option<(usize, usize)>, RpcFail> {
    let Some(prefix) = held.get(..5) else {
        return Ok(None);
    };
    if prefix[0] != 0 {
        return Err(invalid_answer(
            "the agent answered a compressed gRPC message, which busbar did not ask for",
        ));
    }
    let len = u32::from_be_bytes([prefix[1], prefix[2], prefix[3], prefix[4]]) as usize;
    if len > max {
        return Err(invalid_answer(
            "the agent answered a gRPC message larger than busbar reads",
        ));
    }
    Ok((held.len() >= 5 + len).then_some((5, 5 + len)))
}

// The fields of google.rpc.Status, google.protobuf.Any, and google.rpc.ErrorInfo
// used for classification. Prost skips other fields, including provider metadata.
#[derive(Clone, PartialEq, prost::Message)]
struct StatusDetails {
    #[prost(int32, tag = "1")]
    code: i32,
    #[prost(message, repeated, tag = "3")]
    details: Vec<StatusDetail>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct StatusDetail {
    #[prost(string, tag = "1")]
    type_url: String,
    #[prost(bytes = "vec", tag = "2")]
    value: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct ErrorInfo {
    #[prost(string, tag = "1")]
    reason: String,
    #[prost(string, tag = "2")]
    domain: String,
}

fn detailed_fail(status: u32, message: &str, encoded: &[u8]) -> Option<RpcFail> {
    // Cap metadata decoding independently of message size limits.
    if encoded.len() > 64 * 1024 {
        return None;
    }
    let engine = if encoded.ends_with(b"=") {
        &STANDARD
    } else {
        &STANDARD_NO_PAD
    };
    let bytes = engine.decode(encoded).ok()?;
    let rich = StatusDetails::decode(bytes.as_slice()).ok()?;
    if u32::try_from(rich.code).ok() != Some(status) {
        return None;
    }
    rich.details
        .iter()
        .filter(|detail| detail.type_url == crate::proto::ERROR_INFO_TYPE)
        .find_map(|detail| {
            let info = ErrorInfo::decode(detail.value.as_slice()).ok()?;
            if info.domain != crate::proto::ERROR_INFO_DOMAIN {
                return None;
            }
            let fail = crate::leg::fail_of(crate::leg::code_of_reason(&info.reason)?, message);
            (code(&fail) == status).then_some(fail)
        })
}

// Inverse of `code()` per A2A 1.0 §5.4; returns `None` for status 0 (OK).
pub(crate) fn status_fail(status: u32, message: &str, details: Option<&[u8]>) -> Option<RpcFail> {
    if status == 0 {
        return None;
    }
    if let Some(fail) = details.and_then(|encoded| detailed_fail(status, message, encoded)) {
        return Some(fail);
    }
    let (code, reason, http) = match status {
        3 => (-32602, "INVALID_PARAMS", 400),
        5 => (-32001, "TASK_NOT_FOUND", 404),
        9 => (-32002, "TASK_NOT_CANCELABLE", 409),
        12 => (-32004, "UNSUPPORTED_OPERATION", 400),
        16 => return Some(RpcFail::refused(401, message)),
        7 => return Some(RpcFail::refused(403, message)),
        8 => return Some(RpcFail::refused(429, message)),
        14 => return Some(RpcFail::refused(503, message)),
        4 => return Some(RpcFail::refused(504, message)),
        _ => (-32603, "INTERNAL", 500),
    };
    Some(RpcFail {
        code,
        reason,
        message: message.to_owned(),
        http,
        id: None,
    })
}

pub(crate) fn unpercent(text: &[u8]) -> String {
    let hex = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        let decoded = (text[i] == b'%')
            .then(|| Some((hex(*text.get(i + 1)?)? << 4) | hex(*text.get(i + 2)?)?))
            .flatten();
        match decoded {
            Some(b) => {
                out.push(b);
                i += 3;
            }
            None => {
                out.push(text[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) fn answer(op: crate::proto::Op, bytes: &[u8]) -> Result<Vec<u8>, RpcFail> {
    use sonic_rs::JsonValueTrait;
    let root = crate::json::parse(bytes).map_err(|e| match e {
        crate::json::Unread::TooDeep => RpcFail::refused(
            500,
            &format!(
                "the agent's answer nests JSON deeper than {} levels",
                crate::json::MAX_JSON_DEPTH
            ),
        ),
        crate::json::Unread::Invalid(_) => RpcFail::refused(500, "the agent answered invalid JSON"),
    })?;
    if let Some(error) = root.get("error").filter(|v| !v.is_null()) {
        let code = error.get("code").and_then(|v| v.as_i64()).unwrap_or(-32603);
        let message = error
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("the request was refused");
        // The reason token is protocol-defined; never accept backend-provided free text as a reason.
        return Err(RpcFail {
            http: 500,
            ..crate::leg::fail_of(code, message)
        });
    }
    let value = root.get("result").unwrap_or(&root);
    crate::grpc_model::write_answer(op, value)
}

#[cfg(test)]
#[path = "tests/grpc_tests.rs"]
mod tests;

// Validate proto3 REQUIRED fields on `SendMessageRequest` (absent message stays for `normal()`'s `MissingPayload`).
fn check_send(request: &crate::grpc_model::pb::SendMessageRequest) -> Result<(), RpcFail> {
    use crate::grpc_model::pb::Role;
    let Some(message) = request.message.as_ref() else {
        return Ok(());
    };
    let refusal = if message.message_id.is_empty() {
        "message.messageId is required (a non-empty string)"
    } else if !matches!(Role::try_from(message.role), Ok(Role::User | Role::Agent)) {
        "message.role is required: \"ROLE_USER\" or \"ROLE_AGENT\""
    } else if message.parts.is_empty() {
        "message.parts is required (an array of at least one part)"
    } else {
        return Ok(());
    };
    Err(RpcFail::invalid_params(refusal))
}

fn check_get_task(request: &crate::grpc_model::pb::GetTaskRequest) -> Result<(), RpcFail> {
    if request.history_length.is_some_and(|n| n < 0) {
        Err(RpcFail::invalid_params(
            "historyLength must be a non-negative integer",
        ))
    } else {
        Ok(())
    }
}
