// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE gRPC LINE'S MESSAGES and the SDK's conversion rules over them.

// busbar:request-path
#![cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]

use std::cell::{RefCell, RefMut};

use busbar_plugin_sdk::secure::SecureVec;

use crate::ir::{Op, Request, RpcFail};
use crate::wkt::{value::Kind, Struct, Timestamp, Value};

/// The `lf.a2a.v1` package (generated; `proto` is crate-private, so its items are not exported and
/// need no docs).
pub mod pb {
    include!(concat!(env!("OUT_DIR"), "/lf.a2a.v1.rs"));
    include!(concat!(env!("OUT_DIR"), "/lf.a2a.v1.serde.rs"));
}

/// The interface binding whose URL the model writes without an `http://` scheme.
const GRPC_BINDING: &str = "GRPC";

/// A message missing required data (the SDK's `MissingPayload`, named by the model type it was for).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MissingPayload(pub &'static str);

impl std::fmt::Display for MissingPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ProtoJSON payload missing required data for {}", self.0)
    }
}

/// THE MODEL'S ROUND TRIP over one message, in place.
pub trait Normal {
    /// Apply it.
    fn normal(&mut self) -> Result<(), MissingPayload>;
}

fn value(v: &mut Value) {
    match &mut v.kind {
        None | Some(Kind::Null(_)) => v.kind = Some(Kind::Null(0)),
        Some(Kind::Number(n)) if !n.is_finite() => v.kind = Some(Kind::Null(0)),
        Some(Kind::List(list)) => list.values.iter_mut().for_each(value),
        Some(Kind::Struct(s)) => strukt(s),
        Some(Kind::Number(_) | Kind::String(_) | Kind::Bool(_)) => {}
    }
}

fn strukt(s: &mut Struct) {
    s.fields.values_mut().for_each(value);
}

fn metadata(s: &mut Option<Struct>) {
    if let Some(s) = s.as_mut() {
        strukt(s);
    }
}

/// A timestamp the model cannot represent is dropped.
fn timestamp(ts: &mut Option<Timestamp>) {
    let representable = ts
        .as_ref()
        .is_none_or(|t| crate::wkt::representable(t.seconds, t.nanos));
    if !representable {
        *ts = None;
    }
}

fn role(r: &mut i32) {
    if !matches!(pb::Role::try_from(*r), Ok(pb::Role::User | pb::Role::Agent)) {
        *r = pb::Role::Unspecified as i32;
    }
}

fn task_state(s: &mut i32) {
    if pb::TaskState::try_from(*s).is_err() {
        *s = pb::TaskState::Unspecified as i32;
    }
}

impl Normal for pb::Part {
    fn normal(&mut self) -> Result<(), MissingPayload> {
        match &mut self.content {
            None => self.content = Some(pb::part::Content::Text(String::new())),
            Some(pb::part::Content::Data(d)) => value(d),
            Some(_) => {}
        }
        metadata(&mut self.metadata);
        Ok(())
    }
}

impl Normal for pb::Message {
    fn normal(&mut self) -> Result<(), MissingPayload> {
        role(&mut self.role);
        for p in &mut self.parts {
            p.normal()?;
        }
        metadata(&mut self.metadata);
        Ok(())
    }
}

impl Normal for pb::TaskStatus {
    fn normal(&mut self) -> Result<(), MissingPayload> {
        task_state(&mut self.state);
        if let Some(m) = self.message.as_mut() {
            m.normal()?;
        }
        timestamp(&mut self.timestamp);
        Ok(())
    }
}

impl Normal for pb::Artifact {
    fn normal(&mut self) -> Result<(), MissingPayload> {
        for p in &mut self.parts {
            p.normal()?;
        }
        metadata(&mut self.metadata);
        Ok(())
    }
}

fn status(s: &mut Option<pb::TaskStatus>) -> Result<(), MissingPayload> {
    s.get_or_insert_with(pb::TaskStatus::default).normal()
}

impl Normal for pb::Task {
    fn normal(&mut self) -> Result<(), MissingPayload> {
        status(&mut self.status)?;
        for a in &mut self.artifacts {
            a.normal()?;
        }
        for m in &mut self.history {
            m.normal()?;
        }
        metadata(&mut self.metadata);
        Ok(())
    }
}

/// The messages the model carries field for field.
macro_rules! identity {
    ($($t:ty),* $(,)?) => {
        $(impl Normal for $t {
            fn normal(&mut self) -> Result<(), MissingPayload> {
                Ok(())
            }
        })*
    };
}

identity!(
    pb::TaskPushNotificationConfig,
    pb::GetTaskRequest,
    pb::SubscribeToTaskRequest,
    pb::GetExtendedAgentCardRequest,
    pb::GetTaskPushNotificationConfigRequest,
    pb::DeleteTaskPushNotificationConfigRequest,
    pb::ListTaskPushNotificationConfigsRequest,
    pb::ListTaskPushNotificationConfigsResponse,
);

impl Normal for pb::SendMessageRequest {
    fn normal(&mut self) -> Result<(), MissingPayload> {
        self.message
            .as_mut()
            .ok_or(MissingPayload("SendMessageRequest.message"))?
            .normal()?;
        metadata(&mut self.metadata);
        Ok(())
    }
}

impl Normal for pb::ListTasksRequest {
    fn normal(&mut self) -> Result<(), MissingPayload> {
        task_state(&mut self.status);
        self.page_size = self.page_size.filter(|n| *n > 0);
        timestamp(&mut self.status_timestamp_after);
        Ok(())
    }
}

impl Normal for pb::ListTasksResponse {
    fn normal(&mut self) -> Result<(), MissingPayload> {
        for t in &mut self.tasks {
            t.normal()?;
        }
        Ok(())
    }
}

impl Normal for pb::CancelTaskRequest {
    fn normal(&mut self) -> Result<(), MissingPayload> {
        metadata(&mut self.metadata);
        Ok(())
    }
}

impl Normal for pb::SendMessageResponse {
    fn normal(&mut self) -> Result<(), MissingPayload> {
        use pb::send_message_response::Payload;
        match &mut self.payload {
            Some(Payload::Task(t)) => t.normal(),
            Some(Payload::Message(m)) => m.normal(),
            None => Err(MissingPayload("SendMessageResponse")),
        }
    }
}

impl Normal for pb::TaskStatusUpdateEvent {
    fn normal(&mut self) -> Result<(), MissingPayload> {
        status(&mut self.status)?;
        metadata(&mut self.metadata);
        Ok(())
    }
}

impl Normal for pb::TaskArtifactUpdateEvent {
    fn normal(&mut self) -> Result<(), MissingPayload> {
        self.artifact
            .get_or_insert_with(pb::Artifact::default)
            .normal()?;
        metadata(&mut self.metadata);
        Ok(())
    }
}

impl Normal for pb::StreamResponse {
    fn normal(&mut self) -> Result<(), MissingPayload> {
        use pb::stream_response::Payload;
        match &mut self.payload {
            Some(Payload::Task(t)) => t.normal(),
            Some(Payload::Message(m)) => m.normal(),
            Some(Payload::StatusUpdate(s)) => s.normal(),
            Some(Payload::ArtifactUpdate(a)) => a.normal(),
            None => Err(MissingPayload("StreamResponse")),
        }
    }
}

impl Normal for pb::AgentInterface {
    fn normal(&mut self) -> Result<(), MissingPayload> {
        if self.protocol_binding.eq_ignore_ascii_case(GRPC_BINDING) {
            const SCHEME: &str = "http://";
            if self.url.starts_with(SCHEME) {
                // Shifted down in its own allocation; the bytes the shift leaves past the end are
                // overwritten before the length drops, so no copy of the URL is left behind.
                let len = self.url.len();
                self.url.replace_range(..SCHEME.len(), "");
                self.url.extend(std::iter::repeat_n('\0', SCHEME.len()));
                self.url.truncate(len - SCHEME.len());
            }
        }
        Ok(())
    }
}

impl Normal for pb::AgentCapabilities {
    fn normal(&mut self) -> Result<(), MissingPayload> {
        for e in &mut self.extensions {
            metadata(&mut e.params);
        }
        Ok(())
    }
}

impl Normal for pb::SecurityScheme {
    fn normal(&mut self) -> Result<(), MissingPayload> {
        if let Some(pb::security_scheme::Scheme::Oauth2(oa)) = &mut self.scheme {
            let flowless = oa.flows.as_ref().is_none_or(|f| f.flow.is_none());
            if flowless {
                oa.flows = Some(pb::OAuthFlows {
                    flow: Some(pb::o_auth_flows::Flow::ClientCredentials(
                        pb::ClientCredentialsOAuthFlow::default(),
                    )),
                });
            }
        }
        Ok(())
    }
}

impl Normal for pb::AgentCard {
    fn normal(&mut self) -> Result<(), MissingPayload> {
        for i in &mut self.supported_interfaces {
            i.normal()?;
        }
        self.capabilities
            .get_or_insert_with(pb::AgentCapabilities::default)
            .normal()?;

        // A scheme with no member is dropped: the map is moved out (leaving an empty map, no
        // allocation) and its schemes that state one are moved back in, in key order.
        let schemes = std::mem::take(&mut self.security_schemes);
        self.security_schemes.extend(
            schemes
                .into_iter()
                .filter(|(_, scheme)| scheme.scheme.is_some()),
        );
        for s in self.security_schemes.values_mut() {
            s.normal()?;
        }
        for s in &mut self.signatures {
            metadata(&mut s.header);
        }
        Ok(())
    }
}

/// Decode the method-specific prost model once, normalize it, and append its ProtoJSON object to `out`.
pub(crate) fn write_request_json(
    op: Op,
    bytes: &[u8],
    out: &mut dyn std::io::Write,
) -> Result<(), RpcFail> {
    match op {
        Op::Send | Op::Stream => write_model::<pb::SendMessageRequest>(bytes, out),
        Op::GetTask => write_model::<pb::GetTaskRequest>(bytes, out),
        Op::ListTasks => write_model::<pb::ListTasksRequest>(bytes, out),
        Op::CancelTask => write_model::<pb::CancelTaskRequest>(bytes, out),
        Op::Subscribe => write_model::<pb::SubscribeToTaskRequest>(bytes, out),
        Op::PushSet => write_model::<pb::TaskPushNotificationConfig>(bytes, out),
        Op::PushGet => write_model::<pb::GetTaskPushNotificationConfigRequest>(bytes, out),
        Op::PushList => write_model::<pb::ListTaskPushNotificationConfigsRequest>(bytes, out),
        Op::PushDelete => write_model::<pb::DeleteTaskPushNotificationConfigRequest>(bytes, out),
        Op::ExtendedCard => write_model::<pb::GetExtendedAgentCardRequest>(bytes, out),
        Op::Card => Err(RpcFail::invalid_params(
            "this operation is never sent to an agent",
        )),
    }
}

/// Decode the method-specific prost model once and apply the SDK normalization before reading IR fields.
pub(crate) fn read_request(op: Op, bytes: &[u8]) -> Result<sonic_rs::Value, RpcFail> {
    with_scratch(|json| {
        write_request_json(op, bytes, json)?;
        if crate::json::exceeds_max_depth(json.as_slice(), crate::json::MAX_JSON_DEPTH) {
            return Err(RpcFail::invalid_params("JSON nesting depth exceeded"));
        }
        sonic_rs::from_slice(json.as_slice()).map_err(RpcFail::invalid_params_detail)
    })
}

fn write_model<M>(bytes: &[u8], out: &mut dyn std::io::Write) -> Result<(), RpcFail>
where
    M: prost::Message + Default + Normal + serde::Serialize,
{
    // A message that is not the method's request is the caller's fault: INVALID_ARGUMENT, never INTERNAL.
    let mut message = M::decode(bytes).map_err(RpcFail::invalid_params_detail)?;
    message.normal().map_err(RpcFail::invalid_params_detail)?;
    sonic_rs::to_writer_io(out, &message).map_err(RpcFail::invalid_params_detail)
}

/// Peak capacity retained on the thread-local JSON conversion buffer; larger spikes are released on exit.
const JSON_BUF_KEEP_CAP: usize = 16 * 1024;

thread_local! {
    /// The JSON text a model conversion passes through: one wiping buffer per thread, cleared and
    /// bounded on exit (none runs inside another), so payload bytes never linger and peak spikes
    /// are released back to the allocator.
    static JSON: RefCell<SecureVec> = RefCell::new(SecureVec::new());
}

/// Wipes and bounds the thread-local JSON buffer on every exit path (normal return, error, or unwind).
struct WipeOnExit<'a>(RefMut<'a, SecureVec>);

impl Drop for WipeOnExit<'_> {
    fn drop(&mut self) {
        self.0.clear();
        self.0.shrink_when_empty(JSON_BUF_KEEP_CAP);
    }
}

fn with_scratch<T>(then: impl FnOnce(&mut SecureVec) -> Result<T, RpcFail>) -> Result<T, RpcFail> {
    JSON.with(|buffer| {
        let mut guard = WipeOnExit(buffer.borrow_mut());
        guard.0.clear();
        then(&mut guard.0)
    })
}

/// Serialize `value` into the thread's reused wiping JSON buffer and hand the text to `then`.
pub(crate) fn with_json<T>(
    value: &impl serde::Serialize,
    then: impl FnOnce(&[u8]) -> Result<T, RpcFail>,
) -> Result<T, RpcFail> {
    with_scratch(|json| {
        sonic_rs::to_writer_io(&mut *json, value).map_err(RpcFail::invalid_params_detail)?;
        then(json.as_slice())
    })
}

/// ProtoJSON read into a pbjson message. pbjson reads every number member through an untagged
/// "string or number" enum, which serde buffers; under the fleet's `arbitrary_precision` feature
/// `sonic_rs::from_slice` turns on raw numbers, and a buffered raw number is a one-entry map that
/// neither arm matches ("data did not match any variant of untagged enum Content"), so every request
/// or answer with a number member (`historyLength`, a timestamp's nanos) was refused. This reader is
/// `from_slice` without raw numbers: integers still arrive exact (u64/i64), and the whole input must be
/// one UTF-8 JSON document, as `from_slice` requires.
fn from_proto_json<M: serde::de::DeserializeOwned>(json: &[u8]) -> sonic_rs::Result<M> {
    if crate::json::exceeds_max_depth(json, crate::json::MAX_JSON_DEPTH) {
        return Err(<sonic_rs::Error as serde::de::Error>::custom(
            "JSON nesting exceeds limit",
        ));
    }
    let text = std::str::from_utf8(json).map_err(<sonic_rs::Error as serde::de::Error>::custom)?;
    let mut de = sonic_rs::Deserializer::from_str(text);
    let message = de.deserialize()?;
    de.end()?;
    Ok(message)
}

fn encode_json<M>(bytes: &[u8]) -> Result<Vec<u8>, RpcFail>
where
    M: prost::Message + Normal + serde::de::DeserializeOwned,
{
    let mut message: M = from_proto_json(bytes)
        .map_err(|_| RpcFail::refused(500, "the answer could not be rendered as ProtoJSON"))?;
    message
        .normal()
        .map_err(|_| RpcFail::refused(500, "the answer could not be rendered as ProtoJSON"))?;
    Ok(message.encode_to_vec())
}

/// Write the typed request as the normalized protobuf message for its service method.
///
/// # Errors
/// `INVALID_PARAMS` for params the message cannot hold, or an operation that is never relayed.
pub(crate) fn write_request(request: Request<'_>) -> Result<(&'static str, Vec<u8>), RpcFail> {
    let op = request.op;
    with_json(&request.write(true), |json| request_json(op, json))
}

/// The call's A2A 1.0 ProtoJSON params as the normalized protobuf request its method takes, and the method's name.
pub(crate) fn request_json(op: Op, json: &[u8]) -> Result<(&'static str, Vec<u8>), RpcFail> {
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
    M: prost::Message + Normal + serde::de::DeserializeOwned,
{
    let refused = |why: &dyn std::fmt::Display| {
        RpcFail::invalid_params_detail(format_args!(
            "the request cannot be stated on the agent's gRPC interface: {why}"
        ))
    };
    let mut message: M = from_proto_json(json).map_err(|e| refused(&e))?;
    message.normal().map_err(|e| refused(&e))?;
    Ok(message.encode_to_vec())
}

fn write_answer_json(op: Op, json: &[u8]) -> Result<Vec<u8>, RpcFail> {
    match op {
        Op::Send => encode_json::<pb::SendMessageResponse>(json),
        Op::Stream | Op::Subscribe => encode_json::<pb::StreamResponse>(json),
        Op::GetTask | Op::CancelTask => encode_json::<pb::Task>(json),
        Op::ListTasks => encode_json::<pb::ListTasksResponse>(json),
        Op::PushSet | Op::PushGet => encode_json::<pb::TaskPushNotificationConfig>(json),
        Op::PushList => encode_json::<pb::ListTaskPushNotificationConfigsResponse>(json),
        Op::ExtendedCard | Op::Card => encode_json::<pb::AgentCard>(json),
        Op::PushDelete => Ok(Vec::new()),
    }
}

/// Render either typed event fields or the relay's strict ProtoJSON reply with the same prost model.
pub(crate) fn write_answer(op: Op, value: &impl serde::Serialize) -> Result<Vec<u8>, RpcFail> {
    if op == Op::PushDelete {
        return Ok(Vec::new());
    }
    with_json(value, |json| write_answer_json(op, json))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_proto_json_refuses_excessive_nesting_depth() {
        let deep = format!(
            "{{\"metadata\":{{\"x\":{}{}}}}}",
            "[".repeat(crate::json::MAX_JSON_DEPTH + 1),
            "]".repeat(crate::json::MAX_JSON_DEPTH + 1)
        );
        assert!(from_proto_json::<pb::SendMessageRequest>(deep.as_bytes()).is_err());
    }

    #[test]
    fn with_json_wipes_and_shrinks_thread_local_buffer_on_exit() {
        let payload = "s".repeat(JSON_BUF_KEEP_CAP * 4);
        let res: Result<usize, RpcFail> = with_json(&payload, |bytes| Ok(bytes.len()));
        assert!(res.unwrap() > JSON_BUF_KEEP_CAP * 4);
        JSON.with(|buf| {
            let b = buf.borrow();
            assert!(b.is_empty());
            assert!(b.capacity() <= JSON_BUF_KEEP_CAP);
        });

        let err: Result<(), RpcFail> =
            with_json(&payload, |_| Err(RpcFail::invalid_params("boom")));
        assert!(err.is_err());
        JSON.with(|buf| {
            let b = buf.borrow();
            assert!(b.is_empty());
            assert!(b.capacity() <= JSON_BUF_KEEP_CAP);
        });
    }
}
