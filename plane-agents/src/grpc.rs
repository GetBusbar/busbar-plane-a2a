// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A2A gRPC final status and protobuf wire custody.

use crate::proto::RpcFail;
use base64::prelude::{Engine as _, BASE64_STANDARD, BASE64_STANDARD_NO_PAD};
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
        BASE64_STANDARD_NO_PAD.encode(&status).as_bytes(),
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

pub(crate) fn compose(path: &str, body: &[u8]) -> Result<Vec<u8>, RpcFail> {
    use crate::grpc_model::pb;
    let method = method(path).ok_or_else(|| RpcFail::method_not_found(path))?;
    let op = crate::proto::op_of(method).ok_or_else(|| RpcFail::method_not_found(method))?;
    let bytes = unframe_one(body)?;
    let params = match op {
        crate::proto::Op::Send | crate::proto::Op::Stream => {
            decode::<pb::SendMessageRequest>(bytes)
        }
        crate::proto::Op::GetTask => decode::<pb::GetTaskRequest>(bytes),
        crate::proto::Op::ListTasks => decode::<pb::ListTasksRequest>(bytes),
        crate::proto::Op::CancelTask => decode::<pb::CancelTaskRequest>(bytes),
        crate::proto::Op::Subscribe => decode::<pb::SubscribeToTaskRequest>(bytes),
        crate::proto::Op::PushSet => decode::<pb::TaskPushNotificationConfig>(bytes),
        crate::proto::Op::PushGet => decode::<pb::GetTaskPushNotificationConfigRequest>(bytes),
        crate::proto::Op::PushList => decode::<pb::ListTaskPushNotificationConfigsRequest>(bytes),
        crate::proto::Op::PushDelete => {
            decode::<pb::DeleteTaskPushNotificationConfigRequest>(bytes)
        }
        crate::proto::Op::ExtendedCard => decode::<pb::GetExtendedAgentCardRequest>(bytes),
        crate::proto::Op::Card => unreachable!(),
    }?;
    #[derive(serde::Serialize)]
    struct Request<'a> {
        jsonrpc: &'static str,
        id: u32,
        method: &'a str,
        params: sonic_rs::Value,
    }
    sonic_rs::to_vec(&Request {
        jsonrpc: "2.0",
        id: 1,
        method,
        params,
    })
    .map_err(|e| RpcFail::invalid_params(&e.to_string()))
}

fn decode<M>(bytes: &[u8]) -> Result<sonic_rs::Value, RpcFail>
where
    M: prost::Message + Default + crate::grpc_model::Normal + serde::Serialize,
{
    // A message that is not the method's request is the caller's fault: INVALID_ARGUMENT, never INTERNAL.
    let mut message = M::decode(bytes).map_err(|e| RpcFail::invalid_params(&e.to_string()))?;
    message
        .normal()
        .map_err(|e| RpcFail::invalid_params(&e.to_string()))?;
    let json = sonic_rs::to_vec(&message).map_err(|e| RpcFail::invalid_params(&e.to_string()))?;
    sonic_rs::from_slice(&json).map_err(|e| RpcFail::invalid_params(&e.to_string()))
}

fn encode<M>(value: &sonic_rs::Value) -> Result<Vec<u8>, RpcFail>
where
    M: prost::Message + crate::grpc_model::Normal + serde::de::DeserializeOwned,
{
    let bytes = sonic_rs::to_vec(value).map_err(|e| RpcFail::invalid_params(&e.to_string()))?;
    let mut message: M = sonic_rs::from_slice(&bytes)
        .map_err(|_| RpcFail::refused(500, "the answer could not be rendered as ProtoJSON"))?;
    message
        .normal()
        .map_err(|_| RpcFail::refused(500, "the answer could not be rendered as ProtoJSON"))?;
    Ok(message.encode_to_vec())
}

/// The client leg's request (docs/a2a.md "Reaching an agent over the binding its card declares"): `json`, the
/// call's A2A 1.0 ProtoJSON params, as the `lf.a2a.v1` request message its method takes, and the method's name.
///
/// # Errors
/// `INVALID_PARAMS` for params the message cannot hold, or an operation that is never relayed.
pub(crate) fn request_message(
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
    Ok(message.encode_to_vec())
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
        Op::Send => from_proto::<pb::SendMessageResponse>(bytes),
        Op::Stream | Op::Subscribe => from_proto::<pb::StreamResponse>(bytes),
        Op::GetTask | Op::CancelTask => from_proto::<pb::Task>(bytes),
        Op::PushSet => from_proto::<pb::TaskPushNotificationConfig>(bytes),
        _ => Err(invalid_answer("this operation is never sent to an agent")),
    }
}

fn from_proto<M>(bytes: &[u8]) -> Result<sonic_rs::Value, RpcFail>
where
    M: prost::Message + Default + crate::grpc_model::Normal + serde::Serialize,
{
    let mut message = M::decode(bytes).map_err(|_| {
        invalid_answer("the agent's gRPC answer is not the message its method answers with")
    })?;
    message
        .normal()
        .map_err(|_| invalid_answer("the agent's gRPC answer misses data its message requires"))?;
    let json = sonic_rs::to_vec(&message)
        .map_err(|_| invalid_answer("the agent's gRPC answer cannot be read as ProtoJSON"))?;
    sonic_rs::from_slice(&json)
        .map_err(|_| invalid_answer("the agent's gRPC answer cannot be read as ProtoJSON"))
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

// The classification fields of google.rpc.Status, Any and ErrorInfo. Unknown fields are skipped.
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

/// Refine a transport status only with a matching typed A2A ErrorInfo.
pub(crate) fn detailed_fail(status: u32, message: &str, details: &[u8]) -> Option<RpcFail> {
    if status == 0 || details.len() > 64 * 1024 {
        return None;
    }
    // Binary metadata can arrive decoded from the SDK carrier or as HTTP base64 text.
    let rich = StatusDetails::decode(details).ok().or_else(|| {
        let engine = if details.ends_with(b"=") {
            &BASE64_STANDARD
        } else {
            &BASE64_STANDARD_NO_PAD
        };
        let decoded = engine.decode(details).ok()?;
        StatusDetails::decode(decoded.as_slice()).ok()
    })?;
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
pub(crate) fn status_fail(code: u32, message: &str) -> Option<RpcFail> {
    let (code, reason, http) = match code {
        0 => return None,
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
        return Err(crate::leg::rpc_error(error));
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
    fn translated_errors_preserve_a2a_and_policy_reasons() {
        use crate::proto::Op;
        for (code, reason, status) in [
            (-32005, "CONTENT_TYPE_NOT_SUPPORTED", 3),
            (-32007, "EXTENDED_AGENT_CARD_NOT_CONFIGURED", 9),
            (-32008, "EXTENSION_SUPPORT_REQUIRED", 9),
            (-32009, "VERSION_NOT_SUPPORTED", 12),
        ] {
            let body = format!(r#"{{"error":{{"code":{code},"message":"denied"}}}}"#);
            let fail = super::answer(Op::Send, body.as_bytes()).unwrap_err();
            assert_eq!(fail.reason, reason);
            assert_eq!(super::code(&fail), status);
        }
        for body in [
            r#"{"error":{"code":-32000,"message":"vendor"}}"#,
            r#"{"error":{"code":-32123,"message":"vendor"}}"#,
            r#"{"error":{"code":-32000,"message":"vendor","data":[{"reason":"UNAVAILABLE"}]}}"#,
            r#"{"error":{"code":-32000,"message":"vendor","data":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"vendor","reason":"UNAVAILABLE"}]}}"#,
        ] {
            let fail = super::answer(Op::Send, body.as_bytes()).unwrap_err();
            assert_eq!(fail.reason, "INTERNAL");
            assert_eq!(super::code(&fail), 13);
            assert_eq!(fail.message, "vendor");
        }
    }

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
