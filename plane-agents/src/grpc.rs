// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A2A gRPC final status and protobuf wire custody.

use crate::proto::RpcFail;
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine as _,
};
use busbar_plugin_abi::{
    fail::Fail,
    plane::{tag, Respond},
    records::{tag as generic, Writer},
};
use prost::Message as _;

/// The gRPC status of `fail`. A refusal ([`crate::proto::CODE_REFUSED`]) is keyed on its HTTP status (DES-a2a-rq C4):
/// 401 UNAUTHENTICATED, 403 and any other policy 4xx PERMISSION_DENIED, 429 RESOURCE_EXHAUSTED, 503 UNAVAILABLE;
/// 400 stays INVALID_ARGUMENT and 404 UNIMPLEMENTED, as before.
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
        // A2A v1.0 section 5.4: NOT_FOUND, FAILED_PRECONDITION, UNIMPLEMENTED, INVALID_ARGUMENT.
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

/// The historical google.rpc.Status / Any / ErrorInfo bytes, without a body message.
pub(crate) fn refuse<W: Writer>(out: &mut W, fail: &RpcFail) -> Result<(), Fail> {
    out.put_pod(
        tag::RESPOND,
        &Respond {
            status: 200,
            flags: 0,
        },
    )?;
    out.put_pair(generic::PAIR, "content-type", b"application/grpc")?;
    trailers(out, fail)?;
    out.put(tag::END, &[]).map_err(Fail::from)
}

/// [`refuse`], the status details naming busbar's task `task` as a `google.rpc.ResourceInfo` after the
/// `ErrorInfo` (docs/a2a.md "What a tripped agent returns": a submission ended `rejected` names its task).
pub(crate) fn refuse_about<W: Writer>(out: &mut W, fail: &RpcFail, task: &str) -> Result<(), Fail> {
    let mut info = Vec::new();
    field(&mut info, 1, crate::task::RESOURCE_TYPE.as_bytes());
    field(&mut info, 2, task.as_bytes());
    field(&mut info, 4, crate::task::ABOUT_TASK.as_bytes());
    let mut any = Vec::new();
    field(&mut any, 1, b"type.googleapis.com/google.rpc.ResourceInfo");
    field(&mut any, 2, &info);
    out.put_pod(
        tag::RESPOND,
        &Respond {
            status: 200,
            flags: 0,
        },
    )?;
    out.put_pair(generic::PAIR, "content-type", b"application/grpc")?;
    status_trailers(out, fail, &any)?;
    out.put(tag::END, &[]).map_err(Fail::from)
}

pub(crate) fn trailers<W: Writer>(out: &mut W, fail: &RpcFail) -> Result<(), Fail> {
    status_trailers(out, fail, &[])
}

/// The status trailers of `fail`: its `ErrorInfo`, then `more` (one encoded `Any`) when it is not empty.
fn status_trailers<W: Writer>(out: &mut W, fail: &RpcFail, more: &[u8]) -> Result<(), Fail> {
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
    out.put(tag::TRAILERS, &[])?;
    out.put_pair(generic::PAIR, "grpc-status", code.to_string().as_bytes())?;
    out.put_pair(
        generic::PAIR,
        "grpc-message",
        message(&fail.message).as_bytes(),
    )?;
    out.put_pair(
        generic::PAIR,
        "grpc-status-details-bin",
        STANDARD_NO_PAD.encode(&status).as_bytes(),
    )
    .map_err(Fail::from)
}

const SERVICE: &str = "/lf.a2a.v1.A2AService/";

pub(crate) fn method(path: &str) -> Option<&str> {
    path.rsplit_once(SERVICE).map(|(_, name)| name)
}

/// The one message a gRPC request body carries (gRPC over HTTP/2, `Length-Prefixed-Message`): the compression
/// flag, the message's length as four big-endian bytes, then the message. A unary or server-streaming A2A call
/// sends exactly one; a body that is anything else, or a compressed message (no `grpc-encoding` is accepted), is
/// INVALID_ARGUMENT and nothing is decoded.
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

/// Decode the inbound ListTasks message without changing the filters it supplied.
pub(crate) fn list_request(
    body: &[u8],
) -> Result<crate::grpc_model::pb::ListTasksRequest, RpcFail> {
    decode_message(unframe_one(body)?)
}

/// Interpret the filters through the same validator as JSON-RPC, including ProtoJSON conversion errors.
pub(crate) fn list_query(
    request: &crate::grpc_model::pb::ListTasksRequest,
) -> Result<crate::list::Query, RpcFail> {
    let params = proto_json(request)?;
    crate::list::query_json(Some(&params))
}

pub(crate) fn compose(path: &str, body: &[u8]) -> Result<Vec<u8>, RpcFail> {
    use crate::grpc_model::pb;
    let method = method(path).ok_or_else(|| RpcFail::method_not_found(path))?;
    let op = crate::proto::op_of(method).ok_or_else(|| RpcFail::method_not_found(method))?;
    let bytes = unframe_one(body)?;
    match op {
        crate::proto::Op::Send | crate::proto::Op::Stream => {
            compose_message::<pb::SendMessageRequest>(method, bytes)
        }
        crate::proto::Op::GetTask => compose_message::<pb::GetTaskRequest>(method, bytes),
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

fn compose_message<M>(method: &str, bytes: &[u8]) -> Result<Vec<u8>, RpcFail>
where
    M: prost::Message + Default + crate::grpc_model::Normal + serde::Serialize,
{
    let mut message: M = decode_message(bytes)?;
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
    let json = sonic_rs::to_vec(message).map_err(|e| RpcFail::invalid_params(&e.to_string()))?;
    sonic_rs::from_slice(&json).map_err(|e| RpcFail::invalid_params(&e.to_string()))
}

/// Direct Value deserialization loses the raw spelling of numbers under arbitrary_precision.
/// Serializing first also preserves the selected object-key order for nullable protobuf oneof arms.
fn requires_text_decode(value: &sonic_rs::Value) -> bool {
    use sonic_rs::JsonValueTrait;
    if value.is_number() {
        return true;
    }
    if let Some(object) = value.as_object() {
        return object
            .iter()
            .any(|(_, member)| member.is_null() || requires_text_decode(member));
    }
    value
        .as_array()
        .is_some_and(|array| array.iter().any(requires_text_decode))
}

fn encode<M>(value: &sonic_rs::Value) -> Result<Vec<u8>, RpcFail>
where
    M: prost::Message + crate::grpc_model::Normal + serde::de::DeserializeOwned,
{
    let decoded = if requires_text_decode(value) {
        let bytes = sonic_rs::to_vec(value).map_err(|e| RpcFail::invalid_params(&e.to_string()))?;
        sonic_rs::from_slice(&bytes)
    } else {
        sonic_rs::from_value(value)
    };
    let mut message: M = decoded
        .map_err(|_| RpcFail::refused(500, "the answer could not be rendered as ProtoJSON"))?;
    message
        .normal()
        .map_err(|_| RpcFail::refused(500, "the answer could not be rendered as ProtoJSON"))?;
    Ok(message.encode_to_vec())
}

/// The client leg's request (docs/a2a.md "Reaching an agent over the binding its card declares"): `json`, the
/// call's A2A 1.0 ProtoJSON params, as the framed `lf.a2a.v1` request its method takes, and the method's name.
///
/// # Errors
/// `INVALID_PARAMS` for params the message cannot hold, or an operation that is never relayed.
pub(crate) fn request_frame(
    op: crate::proto::Op,
    json: &[u8],
) -> Result<(&'static str, Vec<u8>), RpcFail> {
    use crate::{grpc_model::pb, proto::Op};
    Ok(match op {
        Op::Send => ("SendMessage", to_proto::<pb::SendMessageRequest>(json)?),
        Op::Stream => (
            "SendStreamingMessage",
            to_proto::<pb::SendMessageRequest>(json)?,
        ),
        Op::GetTask => ("GetTask", to_proto::<pb::GetTaskRequest>(json)?),
        Op::CancelTask => ("CancelTask", to_proto::<pb::CancelTaskRequest>(json)?),
        Op::Subscribe => (
            "SubscribeToTask",
            to_proto::<pb::SubscribeToTaskRequest>(json)?,
        ),
        Op::PushSet => (
            "CreateTaskPushNotificationConfig",
            to_proto::<pb::TaskPushNotificationConfig>(json)?,
        ),
        _ => {
            return Err(RpcFail::invalid_params(
                "this operation is never sent to an agent",
            ))
        }
    })
}

fn to_proto<M>(json: &[u8]) -> Result<Vec<u8>, RpcFail>
where
    M: prost::Message + crate::grpc_model::Normal + serde::de::DeserializeOwned,
{
    let refused = |why: &dyn std::fmt::Display| {
        RpcFail::invalid_params(&format!(
            "the request cannot be stated on the agent's gRPC interface: {why}"
        ))
    };
    let mut message: M = sonic_rs::from_slice(json).map_err(|e| refused(&e))?;
    message.normal().map_err(|e| refused(&e))?;
    let len = message.encoded_len();
    let wire_len = u32::try_from(len).map_err(|e| refused(&e))?;
    let capacity = len
        .checked_add(5)
        .ok_or_else(|| refused(&"message is too large"))?;
    let mut frame = Vec::with_capacity(capacity);
    frame.push(0);
    frame.extend_from_slice(&wire_len.to_be_bytes());
    message.encode(&mut frame).map_err(|e| refused(&e))?;
    Ok(frame)
}

/// The client leg's answer: one `lf.a2a.v1` message an agent answered `op` with, as its A2A 1.0 ProtoJSON.
///
/// # Errors
/// `INVALID_AGENT_RESPONSE` (-32006, 502) for bytes that are not the message the method answers with.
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
    let json = sonic_rs::to_vec(&message)
        .map_err(|_| invalid_answer("the agent's gRPC answer cannot be read as ProtoJSON"))?;
    let mut value: Value = sonic_rs::from_slice(&json)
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

/// A2A's `InvalidAgentResponseError` (A2A 1.0 section 5.4: -32006, INTERNAL, 502).
pub(crate) fn invalid_answer(text: &str) -> RpcFail {
    RpcFail {
        code: -32006,
        reason: "INVALID_AGENT_RESPONSE",
        message: text.to_owned(),
        http: 502,
        id: None,
    }
}

/// One gRPC length-prefixed message (uncompressed): flag 0, the length big-endian, the message.
#[cfg(test)]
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

/// The first whole length-prefixed message `held` starts with: `Ok(Some((message start, message end)))`, `Ok(None)`
/// while it is not all there yet.
///
/// # Errors
/// A compressed message (busbar asks for none) or one longer than `max`.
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

/// A recognized A2A reason consistent with both the rich status and the transport status.
fn detailed_fail(status: u32, message: &str, encoded: &[u8]) -> Option<RpcFail> {
    // Bound the allocation for an optional metadata field independently of the agent's message size.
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

/// The A2A error a gRPC status names (A2A 1.0 section 5.4, read the other way), `message` the agent's
/// `grpc-message` (percent-decoded). `None` for OK.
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

/// A `grpc-message` value, percent-decoded (gRPC's own encoding of it).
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
    use crate::{grpc_model::pb, proto::Op};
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
    match op {
        Op::Send => encode::<pb::SendMessageResponse>(value),
        Op::Stream | Op::Subscribe => encode::<pb::StreamResponse>(value),
        Op::GetTask | Op::CancelTask => encode::<pb::Task>(value),
        Op::ListTasks => encode::<pb::ListTasksResponse>(value),
        Op::PushSet | Op::PushGet => encode::<pb::TaskPushNotificationConfig>(value),
        Op::PushList => encode::<pb::ListTaskPushNotificationConfigsResponse>(value),
        Op::ExtendedCard | Op::Card => encode::<pb::AgentCard>(value),
        Op::PushDelete => Ok(Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    use busbar_plugin_abi::plane::tag;
    use busbar_plugin_abi::records::{Records, Reply};

    #[test]
    fn c_plane_trailers_refusal_has_no_body() {
        let mut out = Reply::new();
        super::refuse(&mut out, &crate::proto::RpcFail::refused(403, "denied")).expect("refusal");
        let details = Records::new(out.as_bytes())
            .flatten()
            .find_map(|r| {
                r.pair()
                    .ok()
                    .filter(|(name, _)| *name == "grpc-status-details-bin")
                    .map(|(_, value)| value)
            })
            .expect("status details");
        // google.rpc.Status(7, "denied", Any(ErrorInfo(PERMISSION_DENIED, a2a-protocol.org))).
        assert_eq!(details, b"CAcSBmRlbmllZBpRCih0eXBlLmdvb2dsZWFwaXMuY29tL2dvb2dsZS5ycGMuRXJyb3JJbmZvEiUKEVBFUk1JU1NJT05fREVOSUVEEhBhMmEtcHJvdG9jb2wub3Jn");
        let tags: Vec<_> = Records::new(out.as_bytes())
            .map(|r| r.expect("record").tag)
            .collect();
        assert_eq!(
            tags,
            [
                tag::RESPOND,
                busbar_plugin_abi::records::tag::PAIR,
                tag::TRAILERS,
                busbar_plugin_abi::records::tag::PAIR,
                busbar_plugin_abi::records::tag::PAIR,
                busbar_plugin_abi::records::tag::PAIR,
                tag::END
            ]
        );
    }

    #[test]
    fn c_plane_trailers_status_matches_frozen_mapping() {
        for (http, code) in [
            (401, 16),
            (403, 7),
            (404, 12),
            (429, 8),
            (451, 7),
            (503, 14),
        ] {
            assert_eq!(
                super::code(&crate::proto::RpcFail::refused(http, "denied")),
                code
            );
        }
        assert_eq!(super::message("a b%é"), "a%20b%25%C3%A9");
    }

    #[test]
    fn only_matching_grpc_details_refine_the_transport_status() {
        use base64::Engine as _;
        use prost::Message as _;
        let detail = |ty: &str, domain: &str, reason: &str| super::StatusDetail {
            type_url: ty.to_owned(),
            value: super::ErrorInfo {
                reason: reason.to_owned(),
                domain: domain.to_owned(),
            }
            .encode_to_vec(),
        };
        let ty = crate::proto::ERROR_INFO_TYPE;
        let domain = crate::proto::ERROR_INFO_DOMAIN;
        let mut rich = super::StatusDetails {
            code: 9,
            details: vec![
                detail("other.Detail", domain, "EXTENSION_SUPPORT_REQUIRED"),
                detail(ty, "example.org", "EXTENSION_SUPPORT_REQUIRED"),
                detail(ty, domain, "VERSION_NOT_SUPPORTED"),
                detail(ty, domain, "OTHER_REASON"),
            ],
        };
        let mapped = |rich: &super::StatusDetails| {
            let data = super::STANDARD.encode(rich.encode_to_vec());
            super::status_fail(9, "refused", Some(data.as_bytes()))
                .unwrap()
                .code
        };
        assert_eq!(mapped(&rich), -32002);
        rich.details
            .push(detail(ty, domain, "EXTENSION_SUPPORT_REQUIRED"));
        assert_eq!(mapped(&rich), -32008);
        rich.code = 12;
        assert_eq!(mapped(&rich), -32002);
        assert_eq!(
            super::status_fail(9, "refused", Some(b"invalid!"))
                .unwrap()
                .code,
            -32002
        );
    }

    #[test]
    fn rpc_errors_supply_canonical_grpc_reasons() {
        for (code, status, reason) in [
            (-32005, 3, "CONTENT_TYPE_NOT_SUPPORTED"),
            (-32007, 9, "EXTENDED_AGENT_CARD_NOT_CONFIGURED"),
            (-32008, 9, "EXTENSION_SUPPORT_REQUIRED"),
            (-32009, 12, "VERSION_NOT_SUPPORTED"),
            (-32601, 12, "METHOD_NOT_FOUND"),
            (-32500, 13, "INTERNAL"),
        ] {
            let bytes = format!(
                r#"{{"error":{{"code":{code},"message":"refused","data":[{{"reason":"UPSTREAM_REASON"}}]}}}}"#
            );
            let fail = super::answer(crate::proto::Op::Send, bytes.as_bytes())
                .expect_err("an error answer");
            assert_eq!(
                (fail.code, super::code(&fail), fail.reason),
                (code, status, reason)
            );
            assert_eq!(fail.message, "refused");
        }
    }

    /// A2A v1.0 section 5.4 (GRPC-ERR-002): each A2A error's gRPC status.
    #[test]
    fn tck_a2a_errors_keep_the_spec_grpc_status() {
        use crate::proto::RpcFail;
        let of = |code: i64| {
            let mut fail = RpcFail::refused(500, "x");
            fail.code = code;
            super::code(&fail)
        };
        for (code, status) in [
            (-32001, 5),
            (-32002, 9),
            (-32003, 12),
            (-32004, 12),
            (-32005, 3),
            (-32006, 13),
            (-32007, 9),
            (-32008, 9),
            (-32009, 12),
        ] {
            assert_eq!(of(code), status, "{code}");
        }
        assert_eq!(super::code(&RpcFail::push_not_supported("x")), 12);
    }
}
