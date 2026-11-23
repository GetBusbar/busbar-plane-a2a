// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Upstream client leg selection and cross-binding/cross-version translation (JSON-RPC, HTTP+JSON, gRPC across A2A 0.3/1.0).
//! Only verified agent cards supply declared interfaces and paths; core always dials the configured origin, never a card-supplied host.

use std::borrow::Cow;
use std::sync::Arc;

use crate::json::{JsonValueTrait, Value};

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::typed::plane::{Answer as Core, Answers};

pub(crate) use crate::dialect::Outbound;
use crate::grpc;
use crate::ir::{self, payload_of, Payload, PAYLOAD_ARMS};
use crate::json;
use crate::proto::{self, Binding, Op, RpcFail};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Leg {
    pub(crate) binding: Binding,
    pub(crate) v1: bool,
}

impl Leg {
    pub(crate) const fn new(binding: Binding, v1: bool) -> Leg {
        Leg { binding, v1 }
    }

    // A2A 0.3 gRPC (`a2a.v1`) uses a distinct proto package and is not supported.
    const fn speakable(self) -> bool {
        !matches!(self.binding, Binding::Grpc) || self.v1
    }

    const fn code(self) -> u64 {
        let binding = match self.binding {
            Binding::JsonRpc => 0,
            Binding::Rest => 1,
            Binding::Grpc => 2,
        };
        binding * 2 + self.v1 as u64 + 1
    }

    const fn of_code(code: u64) -> Option<Leg> {
        let binding = match code {
            1 | 2 => Binding::JsonRpc,
            3 | 4 => Binding::Rest,
            5 | 6 => Binding::Grpc,
            _ => return None,
        };
        Some(Leg {
            binding,
            v1: code.is_multiple_of(2),
        })
    }

    // A2A 1.0 §3.6: `Major.Minor`.
    pub(crate) const fn version(self) -> &'static [u8] {
        if self.v1 {
            b"1.0"
        } else {
            b"0.3"
        }
    }
}

// Packed declared-legs bitfield: bit 63 = card read, bit 62 = any interface declared, bits 0..60 = up to 15 4-bit leg codes.
const READ: u64 = 1 << 63;
const ANY: u64 = 1 << 62;
const SLOTS: u64 = 15;

fn legs(word: u64) -> impl Iterator<Item = Leg> {
    (0..SLOTS).map_while(move |slot| Leg::of_code((word >> (4 * slot)) & 0xF))
}

// Encodes declared interfaces from A2A 1.0 `supportedInterfaces` or A2A 0.3 `preferredTransport`/`additionalInterfaces` (defaults to JSON-RPC per 0.3 §5.6).
pub(crate) fn declared(root: &Value) -> u64 {
    let mut word = READ;
    let mut add = |binding: Option<&str>, v1: Option<bool>| {
        word |= ANY;
        let (Some(binding), Some(v1)) = (binding.and_then(binding_of), v1) else {
            return;
        };
        let leg = Leg::new(binding, v1);
        let held = legs(word).count() as u64;
        if leg.speakable() && held < SLOTS && legs(word).all(|have| have != leg) {
            word |= leg.code() << (4 * held);
        }
    };
    let listed = root
        .get("supportedInterfaces")
        .and_then(|list| list.as_array())
        .filter(|list| !list.is_empty());
    if let Some(list) = listed {
        for interface in list.iter() {
            add(
                interface.get("protocolBinding").as_str(),
                version_v1(interface.get("protocolVersion"), true),
            );
        }
    } else if ["url", "preferredTransport", "additionalInterfaces"]
        .iter()
        .any(|key| root.get(*key).is_some())
    {
        let v1 = version_v1(root.get("protocolVersion"), false);
        add(
            Some(root.get("preferredTransport").as_str().unwrap_or("JSONRPC")),
            v1,
        );
        let more = root
            .get("additionalInterfaces")
            .and_then(|list| list.as_array());
        for interface in more.into_iter().flat_map(|list| list.iter()) {
            add(interface.get("transport").as_str(), v1);
        }
    }
    word
}

fn binding_of(word: &str) -> Option<Binding> {
    let word = word.trim();
    if word.eq_ignore_ascii_case("JSONRPC") {
        Some(Binding::JsonRpc)
    } else if word.eq_ignore_ascii_case("HTTP+JSON") || word.eq_ignore_ascii_case("REST") {
        Some(Binding::Rest)
    } else if word.eq_ignore_ascii_case("GRPC") {
        Some(Binding::Grpc)
    } else {
        None
    }
}

fn version_v1(version: Option<&Value>, default: bool) -> Option<bool> {
    let Some(version) = version else {
        return Some(default);
    };
    match proto::version_major(version.as_str()?.as_bytes())? {
        b"0" => Some(false),
        b"1" => Some(true),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    Undeclared,
    Over(Leg),
    Unreachable,
}

// Prefers caller's leg, then relay form, then the card's first speakable interface.
pub(crate) fn reach(word: u64, caller: Leg, relay: Leg) -> Reach {
    if word & READ == 0 || word & ANY == 0 {
        return Reach::Undeclared;
    }
    if legs(word).any(|leg| leg == caller) {
        return Reach::Over(caller);
    }
    if legs(word).any(|leg| leg == relay) {
        return Reach::Over(relay);
    }
    legs(word).next().map_or(Reach::Unreachable, Reach::Over)
}

type LegPath = (Arc<str>, Option<Arc<str>>);

// Stores only interface paths (and optional 1.0 tenant) per leg; core always dials the registration's configured origin.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Paths([Option<LegPath>; 6]);

impl Paths {
    pub(crate) const EMPTY: Paths = Paths([None, None, None, None, None, None]);

    pub(crate) fn of(root: &Value) -> Paths {
        let mut paths = Paths::default();
        let mut add =
            |binding: Option<&str>, v1: Option<bool>, url: Option<&str>, tenant: Option<&str>| {
                let (Some(binding), Some(v1)) = (binding.and_then(binding_of), v1) else {
                    return;
                };
                let slot = &mut paths.0[Leg::new(binding, v1).code() as usize - 1];
                if slot.is_none() {
                    if let Some(path) = url.and_then(interface_path) {
                        let tenant = tenant.filter(|t| !t.is_empty()).map(Arc::from);
                        *slot = Some((Arc::from(path), tenant));
                    }
                }
            };
        let listed = root
            .get("supportedInterfaces")
            .and_then(|list| list.as_array())
            .filter(|list| !list.is_empty());
        if let Some(list) = listed {
            for interface in list.iter() {
                add(
                    interface.get("protocolBinding").as_str(),
                    version_v1(interface.get("protocolVersion"), true),
                    interface.get("url").as_str(),
                    interface.get("tenant").as_str(),
                );
            }
        } else {
            let v1 = version_v1(root.get("protocolVersion"), false);
            add(
                Some(root.get("preferredTransport").as_str().unwrap_or("JSONRPC")),
                v1,
                root.get("url").as_str(),
                None,
            );
            let more = root
                .get("additionalInterfaces")
                .and_then(|list| list.as_array());
            for interface in more.into_iter().flat_map(|list| list.iter()) {
                add(
                    interface.get("transport").as_str(),
                    v1,
                    interface.get("url").as_str(),
                    None,
                );
            }
        }
        paths
    }

    #[cfg(test)]
    pub(crate) fn get(&self, leg: Leg) -> Option<&str> {
        self.0[leg.code() as usize - 1]
            .as_ref()
            .map(|(path, _)| path.as_ref())
    }

    pub(crate) fn get_shared(&self, leg: Leg) -> Option<Arc<str>> {
        self.0[leg.code() as usize - 1]
            .as_ref()
            .map(|(path, _)| Arc::clone(path))
    }

    pub(crate) fn tenant_shared(&self, leg: Leg) -> Option<Arc<str>> {
        self.0[leg.code() as usize - 1]
            .as_ref()
            .and_then(|(_, tenant)| tenant.as_ref().map(Arc::clone))
    }
}

// Extracts an absolute `http`/`https` URL path, rejecting traversal (literal or encoded) and non-printable ASCII.
pub(crate) fn interface_path(url: &str) -> Option<&str> {
    let (scheme, rest) = url.split_once("://")?;
    if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")) {
        return None;
    }
    let at = rest.find('/')?;
    let (authority, path) = rest.split_at(at);
    if authority.is_empty() || authority.contains(['?', '#']) {
        return None;
    }
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let printable = path.bytes().all(|b| b.is_ascii_graphic());
    if !printable
        || may_climb(path.as_bytes())
        || !busbar_plugin_sdk::plane::origin_path_ok(path.as_bytes())
    {
        return None;
    }
    Some(path)
}

// Whether an upstream that decodes or normalizes the path could leave the directory it names: a `..` segment in
// any spelling, or a separator the textual prefix check in `dial_base` cannot see.
fn may_climb(path: &[u8]) -> bool {
    path.contains(&b'\\')
        || path
            .windows(3)
            .any(|w| w.eq_ignore_ascii_case(b"%2f") || w.eq_ignore_ascii_case(b"%5c"))
        || path.split(|b| *b == b'/').any(is_parent_segment)
}

fn is_parent_segment(segment: &[u8]) -> bool {
    // Strip matrix parameters (`..;foo`) so Tomcat-style servers cannot traverse out of the base path.
    let mut segment = segment.split(|&b| b == b';').next().unwrap_or(segment);
    let mut dots = 0usize;
    while !segment.is_empty() {
        segment = match segment {
            [b'.', rest @ ..] | [b'%', b'2', b'e' | b'E', rest @ ..] => rest,
            _ => return false,
        };
        dots += 1;
    }
    dots == 2
}

pub(crate) fn confined(declared: &str, base: &str) -> bool {
    let root = base.trim_end_matches('/');
    declared
        .strip_prefix(root)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

// Accepts the card's declared path only when confined under the registration's configured `base` path.
#[cfg(test)]
pub(crate) fn dial_base<'a>(declared: Option<&'a str>, base: &'a str) -> &'a str {
    match declared {
        Some(path) if confined(path, base) => path,
        _ => base,
    }
}

fn legacy_payload_kind(tag: &Value) -> Option<Payload> {
    match tag.as_str()? {
        "task" => Some(Payload::Task),
        "message" => Some(Payload::Message),
        "status-update" => Some(Payload::StatusUpdate),
        "artifact-update" => Some(Payload::ArtifactUpdate),
        _ => None,
    }
}

fn checked_payload(op: Op, from: Leg, value: &Value) -> Result<(Payload, &Value), RpcFail> {
    let invalid = || {
        grpc::invalid_answer("the agent's answer does not carry the payload its operation requires")
    };
    if !value.is_object() {
        return Err(invalid());
    }
    let mut arms = [
        ("task", Payload::Task),
        ("message", Payload::Message),
        ("statusUpdate", Payload::StatusUpdate),
        ("artifactUpdate", Payload::ArtifactUpdate),
    ]
    .into_iter()
    .filter_map(|(name, kind)| {
        value
            .get(name)
            .filter(|inner| !inner.is_null())
            .map(|inner| (kind, inner))
    });
    let arm = arms.next();
    let tag = value.get("kind");
    let (kind, inner) = if matches!(op, Op::GetTask | Op::CancelTask) {
        // Both versions return a bare task. Legacy agents may supply its kind tag.
        if arm.is_some() || tag.is_some_and(|tag| from.v1 || tag.as_str() != Some("task")) {
            return Err(invalid());
        }
        (Payload::Task, value)
    } else if let Some((kind, inner)) = arm {
        let legacy_rest = from.binding == Binding::Rest && (op == Op::Send || op.streams());
        if (!from.v1 && !legacy_rest)
            || tag.is_some()
            || arms.next().is_some()
            || !inner.is_object()
        {
            return Err(invalid());
        }
        if !from.v1
            && inner
                .get("kind")
                .is_some_and(|tag| legacy_payload_kind(tag) != Some(kind))
        {
            return Err(invalid());
        }
        (kind, inner)
    } else {
        if from.v1 {
            return Err(invalid());
        }
        let kind = tag.and_then(legacy_payload_kind).ok_or_else(invalid)?;
        (kind, value)
    };
    if !op.streams() && matches!(kind, Payload::ArtifactUpdate | Payload::StatusUpdate) {
        return Err(invalid());
    }
    if matches!(kind, Payload::Task | Payload::StatusUpdate) {
        let id = if kind == Payload::Task {
            "id"
        } else {
            "taskId"
        };
        let state = inner
            .get("status")
            .and_then(|status| status.get("state"))
            .and_then(Value::as_str);
        if inner.get(id).as_str().is_none_or(str::is_empty)
            || !state.is_some_and(|s| {
                crate::task::state_word(s).is_some()
                    || matches!(s, "unknown" | "TASK_STATE_UNSPECIFIED")
            })
        {
            return Err(grpc::invalid_answer(
                "the agent's task or status update requires an ID and a valid status state",
            ));
        }
    }
    Ok((kind, inner))
}

pub(crate) use crate::dialect::TaskBinding;

#[cfg(test)]
pub(crate) fn request(
    op: Op,
    relay: Leg,
    to: Leg,
    body: &[u8],
    tail: &str,
    rpc_id: Option<&str>,
    resolved_task: Option<&str>,
) -> Result<Outbound, RpcFail> {
    request_bound(
        op,
        relay,
        to,
        body,
        tail,
        rpc_id,
        resolved_task.map(|far| TaskBinding { far, tenant: None }),
    )
}

#[cfg(test)]
pub(crate) fn request_bound(
    op: Op,
    relay: Leg,
    to: Leg,
    body: &[u8],
    tail: &str,
    rpc_id: Option<&str>,
    resolved: Option<TaskBinding<'_>>,
) -> Result<Outbound, RpcFail> {
    request_bound_with_tenant(op, relay, to, body, tail, rpc_id, resolved, None)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn request_bound_with_tenant(
    op: Op,
    relay: Leg,
    to: Leg,
    body: &[u8],
    tail: &str,
    rpc_id: Option<&str>,
    resolved: Option<TaskBinding<'_>>,
    interface_tenant: Option<&str>,
) -> Result<Outbound, RpcFail> {
    crate::dialect::translate_bound_with_tenant(
        op,
        relay,
        to,
        body,
        tail,
        rpc_id.unwrap_or("1"),
        resolved,
        interface_tenant,
    )
}

#[cfg(test)]
pub(crate) fn mirror(to: Leg, far: &str, callback: &str, token: &str) -> Result<Outbound, Fail> {
    mirror_bound(to, far, None, callback, token)
}

// Registers Busbar's callback with the per-task token in `token` (for `X-A2A-Notification-Token`), never `authentication`.
pub(crate) fn mirror_bound(
    to: Leg,
    far: &str,
    tenant: Option<&str>,
    callback: &str,
    token: &str,
) -> Result<Outbound, Fail> {
    let id = format!("busbar-{far}");
    let tenant_value = tenant.filter(|t| to.v1 && !t.is_empty()).map(Value::from);
    let config = ir::PushConfig {
        tenant: tenant_value.as_ref(),
        task_id: Some(far),
        id: Some(&id),
        url: callback,
        token: Some(token),
        authentication: None,
    };
    crate::dialect::registration(to, config).map_err(|_| Fail::unsupported())
}

pub(crate) const HELD_MAX: usize = 16 * 1024 * 1024;

pub(crate) fn stage_prefix<'a>(
    held: &mut Vec<u8>,
    bytes: &'a [u8],
    limit: usize,
) -> Option<&'a [u8]> {
    let take = bytes.len().min(limit.saturating_sub(held.len()));
    if take == 0 {
        return None;
    }
    let (prefix, rest) = bytes.split_at(take);
    held.extend_from_slice(prefix);
    Some(rest)
}

// A2A 1.0 §5.4 JSON-RPC error code mapping.
pub(crate) fn fail_of(code: i64, message: &str) -> RpcFail {
    let (reason, http) = match code {
        -32001 => ("TASK_NOT_FOUND", 404),
        -32002 => ("TASK_NOT_CANCELABLE", 409),
        -32003 => ("PUSH_NOTIFICATION_NOT_SUPPORTED", 400),
        -32004 => ("UNSUPPORTED_OPERATION", 400),
        -32005 => ("CONTENT_TYPE_NOT_SUPPORTED", 415),
        -32006 => ("INVALID_AGENT_RESPONSE", 502),
        -32007 => ("EXTENDED_AGENT_CARD_NOT_CONFIGURED", 400),
        -32008 => ("EXTENSION_SUPPORT_REQUIRED", 400),
        -32009 => ("VERSION_NOT_SUPPORTED", 400),
        -32700 => ("PARSE_ERROR", 400),
        -32600 => ("INVALID_REQUEST", 400),
        -32601 => ("METHOD_NOT_FOUND", 404),
        -32602 => ("INVALID_PARAMS", 400),
        _ => ("INTERNAL", 500),
    };
    RpcFail {
        code,
        reason,
        message: message.to_owned(),
        http,
        id: None,
    }
}

pub(crate) fn code_of_reason(reason: &str) -> Option<i64> {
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

fn rpc_error(error: &Value, status: u16) -> RpcFail {
    let code = error.get("code").as_i64().unwrap_or(-32603);
    let message = error
        .get("message")
        .and_then(|m| m.as_str())
        .unwrap_or("the agent refused the request");
    if code == proto::CODE_REFUSED && (400..600).contains(&status) {
        RpcFail::refused(status, message)
    } else {
        fail_of(code, message)
    }
}

fn rest_error(root: &Value, status: u16, source_v1: bool) -> RpcFail {
    if !source_v1 && root.get("error").and_then(|e| e.as_str()) == Some("TaskNotCancelableError") {
        let message = root
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("the task cannot be canceled");
        return fail_of(-32002, message);
    }
    let error = root.get("error").filter(|e| e.is_object());
    let message = error
        .and_then(|e| e.get("message"))
        .and_then(|m| m.as_str())
        .unwrap_or("the agent refused the request");
    let code = error
        .and_then(|e| e.get("details"))
        .and_then(|details| details.as_array())
        .into_iter()
        .flat_map(|details| details.iter())
        .find_map(|detail| {
            if detail.get("@type").as_str() != Some(proto::ERROR_INFO_TYPE)
                || detail.get("domain").as_str() != Some(proto::ERROR_INFO_DOMAIN)
            {
                return None;
            }
            detail.get("reason").as_str().and_then(code_of_reason)
        });
    match code {
        Some(code) => fail_of(code, message),
        None if (400..600).contains(&status) => RpcFail::refused(status, message),
        None => RpcFail::refused(502, message),
    }
}

#[derive(Debug)]
enum GrpcStatus {
    Missing,
    Malformed,
    Present(u32, Option<RpcFail>),
}

// Fixed caller-facing messages per gRPC status; upstream `grpc-message`/`grpc-status-details-bin` are never read.
fn far_status_text(code: u32) -> &'static str {
    match code {
        0 => "",
        1 => "the far end cancelled the call",
        3 => "the far end refused the call's argument as invalid",
        4 => "the far end's deadline for the call passed",
        5 => "the far end found no such entity",
        6 => "the far end says the entity already exists",
        7 => "the far end denied permission for the call",
        8 => "the far end ran out of a resource for the call",
        9 => "the far end refused the call in its current state",
        10 => "the far end aborted the call",
        11 => "the far end says the call is out of range",
        12 => "the far end does not implement the call",
        13 => "the far end failed the call with an internal error",
        14 => "the far end is unavailable",
        15 => "the far end lost data for the call",
        16 => "the far end did not authenticate the call",
        _ => "the far end failed the call for an unknown reason",
    }
}

fn grpc_status(bytes: &[u8]) -> GrpcStatus {
    let mut code = None;
    for record in Answers::new(bytes).flatten() {
        if let Core::Pair(name, value) = record {
            if name.eq_ignore_ascii_case("grpc-status") {
                if code.is_some()
                    || (value.len() > 1 && value[0] == b'0')
                    || !value.iter().all(u8::is_ascii_digit)
                {
                    return GrpcStatus::Malformed;
                }
                let Some(parsed) = std::str::from_utf8(value)
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .filter(|&v| v <= 16)
                else {
                    return GrpcStatus::Malformed;
                };
                code = Some(parsed);
            }
        }
    }
    code.map_or(GrpcStatus::Missing, |code| {
        GrpcStatus::Present(code, grpc::status_fail(code, far_status_text(code)))
    })
}

#[derive(Debug)]
pub(crate) enum End {
    GrpcFailure(RpcFail),
    Events(Vec<Vec<u8>>),
    RpcError {
        status: u16,
        body: Vec<u8>,
    },
    Whole {
        status: u16,
        content_type: Cow<'static, str>,
        body: Vec<u8>,
    },
}

impl End {
    /// The agent's payload, rewritten for the caller.
    fn translated(body: Vec<u8>) -> End {
        End::Whole {
            status: 200,
            content_type: Cow::Borrowed("application/json"),
            body,
        }
    }
}

#[derive(Debug)]
pub(crate) struct Answer {
    op: Op,
    from: Leg,
    to: Leg,
    id: String,
    status: u16,
    relay_media: Option<String>,
    stream: bool,
    held: Vec<u8>,
    searched: usize,
    sse_after_cr: bool,
    grpc: GrpcStatus,
    over: bool,
    refused: bool,
    output: Option<Output>,
}

#[derive(Debug, Default)]
pub(crate) struct Output {
    pub(crate) bytes: Vec<u8>,
    pub(crate) unread: bool,
}

impl Output {
    fn state(&mut self, answer: crate::output::Answer<'_>) {
        self.unread |= answer.unread();
        let start = self.bytes.len();
        if answer.write(&mut self.bytes).is_err() {
            self.bytes.truncate(start);
            self.unread = true;
        }
    }

    fn payload(&mut self, value: &Value) {
        let mut arms = 0;
        for (name, kind) in PAYLOAD_ARMS {
            if let Some(inner) = value.get(name) {
                arms += 1;
                self.unread |= unread_fields(kind, inner);
                self.state(output_answer(kind, inner));
            }
        }
        if arms == 0 {
            let (kind, inner) = payload_of(value);
            self.unread |= unread_fields(kind, inner);
            self.state(output_answer(kind, inner));
        } else {
            self.unread |= arms != 1 || members(value).count() != 1;
        }
    }

    /// The unchanged JSON leg still reads the semantic payload. An error's extra details
    /// or an unknown envelope member also travel on this leg.
    fn relay_json(&mut self, binding: Binding, root: &Value) {
        use crate::output::Answer as Fact;
        if let Some(error) = root.get("error").filter(|e| !e.is_null()) {
            self.unread |=
                extra(root, &["jsonrpc", "id", "error"]) || extra(error, &["code", "message"]);
            match (error.get("code").as_i64(), error.get("message").as_str()) {
                (Some(code), Some(message)) => self.state(Fact::Error { code, message }),
                _ => self.state(Fact::Unread),
            }
            if let Some(result) = root.get("result") {
                self.payload(result);
            }
        } else if binding == Binding::JsonRpc {
            self.unread |= extra(root, &["jsonrpc", "id", "result"]);
            match root.get("result") {
                Some(payload) => self.payload(payload),
                None => self.state(Fact::Unread),
            }
        } else {
            self.payload(root);
        }
    }

    fn relay_event(&mut self, binding: Binding, event: &[u8], data: Option<&Value>) {
        self.unread |= event
            .split(|b| matches!(*b, b'\r' | b'\n'))
            .any(|line| !line.trim_ascii().is_empty() && !line.starts_with(b"data:"));
        match data {
            Some(root) => self.relay_json(binding, root),
            None => self.state(crate::output::Answer::Unread),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SameLeg {
    Refused,
    Repeated,
}

const REPEATED: &str = "the agent's answer repeats a member name";

#[derive(Clone)]
enum ReadFailure {
    Error(RpcFail),
    Unread(RpcFail),
}

impl ReadFailure {
    fn invalid(message: &str) -> Self {
        Self::Unread(grpc::invalid_answer(message))
    }

    fn into_rpc(self) -> RpcFail {
        match self {
            Self::Error(fail) | Self::Unread(fail) => fail,
        }
    }
}

impl Answer {
    pub(crate) fn new(op: Op, from: Leg, to: Leg, rpc_id: Option<&str>) -> Answer {
        Answer {
            op,
            from,
            to,
            id: rpc_id.unwrap_or("null").to_owned(),
            status: 0,
            relay_media: None,
            stream: false,
            held: Vec::new(),
            searched: 0,
            sse_after_cr: false,
            grpc: GrpcStatus::Missing,
            over: false,
            refused: false,
            output: None,
        }
    }

    /// Whether [`Answer::end`] answered the caller with an error rather than the agent's payload.
    pub(crate) fn refused(&self) -> bool {
        self.refused
    }

    pub(crate) fn screen_output(&mut self) {
        self.output = Some(Output::default());
    }

    pub(crate) fn take_output(&mut self) -> Option<Output> {
        self.output.as_mut().map(std::mem::take)
    }

    pub(crate) fn head(&mut self, status: u16, content_type: Option<&str>, head: &[u8]) -> bool {
        self.status = status;
        if self.from.binding == Binding::Grpc {
            self.grpc = grpc_status(head);
        }
        self.stream = self.op.streams()
            && (200..300).contains(&status)
            && match self.from.binding {
                Binding::Grpc => matches!(self.grpc, GrpcStatus::Missing),
                Binding::JsonRpc | Binding::Rest => content_type.is_some_and(|ct| {
                    ct.as_bytes()
                        .windows(12)
                        .any(|w| w.eq_ignore_ascii_case(b"event-stream"))
                }),
            };
        if !self.stream && self.from == self.to && self.output.is_some() {
            self.relay_media = content_type.map(str::to_owned);
        }
        self.stream
    }

    pub(crate) fn accepted(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub(crate) fn trailers(&mut self, bytes: &[u8]) {
        if self.from.binding == Binding::Grpc {
            let status = grpc_status(bytes);
            if !matches!(status, GrpcStatus::Missing) {
                self.grpc = status;
            }
        }
    }

    pub(crate) fn body(&mut self, bytes: &[u8], events: &mut Vec<Vec<u8>>) {
        self.body_limited(bytes, events, HELD_MAX);
    }

    fn body_limited(&mut self, bytes: &[u8], events: &mut Vec<Vec<u8>>, payload_limit: usize) {
        let limit = if self.from.binding == Binding::Grpc {
            payload_limit + 5 // +5 bytes for the uncompressed gRPC frame prefix.
        } else {
            payload_limit
        };
        let mut rest = bytes;
        while !self.over && !rest.is_empty() {
            let Some(next) = stage_prefix(&mut self.held, rest, limit) else {
                self.over = true;
                self.held = Vec::new();
                if self.stream {
                    events.push(self.event(Err(ReadFailure::invalid(
                        "the agent answered an event larger than busbar reads",
                    ))));
                }
                return;
            };
            rest = next;
            if self.stream {
                self.read_events(events, payload_limit);
            }
        }
    }

    fn read_events(&mut self, events: &mut Vec<Vec<u8>>, payload_limit: usize) {
        let mut done = 0;
        if self.from.binding == Binding::Grpc {
            loop {
                match grpc::unframe(&self.held[done..], payload_limit) {
                    Ok(Some((start, end))) => {
                        let message = &self.held[done + start..done + end];
                        let read =
                            grpc::answer_message(self.op, message).map_err(ReadFailure::Unread);
                        let event = self.event(read.as_ref().map_err(Clone::clone));
                        events.push(event);
                        done += end;
                    }
                    Ok(None) => break,
                    Err(fail) => {
                        events.push(self.event(Err(ReadFailure::Unread(fail))));
                        self.over = true;
                        self.held = Vec::new();
                        return;
                    }
                }
            }
        } else {
            done = crate::session::sse_start(&self.held, &mut self.sse_after_cr);
            let mut searched = self.searched;
            while let Some(len) = crate::session::event_len(&self.held[done..], searched) {
                let frame = &self.held[done..done + len];
                if self.output.is_some() && self.from == self.to {
                    let frame = frame.to_vec();
                    events.push(self.screened_event(frame));
                } else if let Some(data) = sse_data(frame) {
                    let event = self.read_event(&data);
                    events.push(event);
                }
                done += len;
                searched = 0;
            }
            if done > 0 {
                self.sse_after_cr = done == self.held.len() && self.held[done - 1] == b'\r';
            }
        }
        self.held.drain(..done);
        self.searched = self.held.len();
    }

    pub(crate) fn grpc_verdict(&self) -> Option<crate::attempt::Verdict> {
        let GrpcStatus::Present(code, Some(_)) = &self.grpc else {
            return None;
        };
        let class = match code {
            8 => busbar_plugin_sdk::plane::FC_RATE_LIMIT,
            14 => busbar_plugin_sdk::plane::FC_OVERLOADED,
            2 | 4 | 13 | 15 => busbar_plugin_sdk::plane::FC_SERVER,
            _ => busbar_plugin_sdk::plane::FC_CLIENT,
        };
        Some(crate::attempt::Verdict {
            verdict: busbar_plugin_sdk::plane::ATT_RELAY,
            class,
            retry_after_s: 0,
        })
    }

    pub(crate) fn end(&mut self) -> End {
        let held = std::mem::take(&mut self.held);
        if self.stream {
            let mut events = Vec::new();
            if self.from.binding == Binding::Grpc {
                // A stream already failed has said so. Otherwise the status the agent gave explains a message cut
                // short better than the cut does.
                let stated = matches!(self.grpc, GrpcStatus::Present(_, Some(_)));
                if self.over {
                    return self.ended(Vec::new());
                }
                if !held.is_empty() && !stated {
                    events.push(self.event(Err(ReadFailure::invalid(
                        "the agent ended its stream inside a gRPC message",
                    ))));
                } else if let Some(fail) = self.grpc_fail() {
                    if self.to.binding == Binding::Grpc {
                        self.project(Err(&fail));
                        return End::GrpcFailure(fail.into_rpc());
                    }
                    events.push(self.event(Err(fail)));
                }
            } else if self.output.is_some() && self.from == self.to && !held.is_empty() {
                events.push(self.screened_event(held));
            } else if let Some(data) = sse_data(&held) {
                events.push(self.read_event(&data));
            }
            return self.ended(events);
        }
        if self.over {
            let fail = ReadFailure::invalid("the agent answered more than busbar reads");
            self.project(Err(&fail));
            return self.refusal(fail.into_rpc());
        }
        let result = if self.from.binding == Binding::Grpc {
            self.whole_grpc(&held)
        } else {
            let root = json::parse(crate::task::mend_lone_surrogates(&held).as_ref()).ok();
            if self.from == self.to && self.output.is_some() {
                self.whole_screened(root, held)
            } else {
                self.whole(root)
            }
        };
        result.unwrap_or_else(|fail| self.refusal(fail))
    }

    fn ended(&mut self, events: Vec<Vec<u8>>) -> End {
        if let Some(output) = &mut self.output {
            if output.bytes.is_empty()
                && crate::output::Answer::End.write(&mut output.bytes).is_err()
            {
                output.unread = true;
            }
        }
        End::Events(events)
    }

    fn refusal(&mut self, fail: RpcFail) -> End {
        self.refused = true;
        if self.to.binding == Binding::Grpc {
            return End::GrpcFailure(fail);
        }
        End::Whole {
            status: self.fail_status(&fail),
            content_type: Cow::Borrowed("application/json"),
            body: self.error_body(&fail),
        }
    }

    /// A screened answer on the caller's own leg. It is first validated through the translated reader, so that a hook
    /// and the caller cannot read it two ways (ambiguous wrappers, repeated members, malformed errors); an accepted
    /// body, and a well-formed JSON-RPC error, pass through verbatim.
    fn whole_screened(&mut self, root: Option<Value>, held: Vec<u8>) -> Result<End, RpcFail> {
        if root
            .as_ref()
            .is_some_and(|root| self.project_rpc_error(root, self.status))
        {
            return Ok(End::RpcError {
                status: self.status,
                body: held,
            });
        }
        let accepted = match root {
            Some(root) => match self.same_leg_rejected(&root, self.status) {
                None => root,
                Some(SameLeg::Refused) => {
                    self.mark_unread();
                    return self.whole(Some(root));
                }
                Some(SameLeg::Repeated) => {
                    self.mark_unread();
                    let fail = ReadFailure::invalid(REPEATED);
                    self.project(Err(&fail));
                    return Err(fail.into_rpc());
                }
            },
            None => {
                self.mark_unread();
                return self.whole(None);
            }
        };
        let media = self
            .relay_media
            .take()
            .map_or(Cow::Borrowed("application/json"), Cow::Owned);
        if let Some(output) = &mut self.output {
            output.relay_json(self.from.binding, &accepted);
            output.unread |= !proto::json_media(media.as_bytes());
        }
        Ok(End::Whole {
            status: self.status,
            content_type: media,
            body: held,
        })
    }

    fn grpc_fail(&self) -> Option<ReadFailure> {
        match &self.grpc {
            GrpcStatus::Missing => Some(grpc::invalid_answer(
                "the agent's gRPC answer omitted grpc-status",
            )),
            GrpcStatus::Malformed => Some(grpc::invalid_answer(
                "the agent's gRPC answer carried malformed grpc-status",
            )),
            GrpcStatus::Present(_, fail) => fail.clone(),
        }
        .map(ReadFailure::Error)
    }

    fn whole_grpc(&mut self, held: &[u8]) -> Result<End, RpcFail> {
        let read = if matches!(self.grpc, GrpcStatus::Missing) && (400..600).contains(&self.status)
        {
            Err(ReadFailure::Error(RpcFail::refused(
                self.status,
                "the agent refused the request",
            )))
        } else if let Some(fail) = self.grpc_fail() {
            Err(fail)
        } else {
            match grpc::unframe(held, HELD_MAX) {
                Ok(Some((start, end))) if end == held.len() => {
                    grpc::answer_message(self.op, &held[start..end]).map_err(ReadFailure::Unread)
                }
                Ok(_) => Err(ReadFailure::invalid(
                    "the agent's gRPC answer is not one message",
                )),
                Err(fail) => Err(ReadFailure::Unread(fail)),
            }
        };
        self.render(read.as_ref().map_err(Clone::clone))
            .map(End::translated)
    }

    /// `root` is the agent's answer, `None` when it is not one JSON document.
    fn whole(&mut self, root: Option<Value>) -> Result<End, RpcFail> {
        let read = match root {
            Some(root) => {
                let root = self.modelled(root);
                let payload = self.unambiguous(&root, self.status);
                self.render(payload)
            }
            None if (400..600).contains(&self.status) => self.render(Err(ReadFailure::Error(
                RpcFail::refused(self.status, "the agent refused the request"),
            ))),
            None => self.render(Err(ReadFailure::invalid(
                "the agent's answer is not one JSON document",
            ))),
        };
        read.map(End::translated)
    }

    /// The answer of an A2A 0.3 HTTP+JSON agent, in the JSON model whichever of its two spellings it used.
    fn modelled(&self, mut root: Value) -> Value {
        if self.from.binding == Binding::Rest && !self.from.v1 && self.from != self.to {
            crate::dialect::respell_answer_v03(&mut root);
        }
        root
    }

    /// The payload of an answer about to be rewritten. The projection and the writer could each pick another
    /// occurrence of a repeated member, so one that repeats any is no answer. An error is re-encoded from its own.
    fn unambiguous<'v>(&self, root: &'v Value, status: u16) -> Result<&'v Value, ReadFailure> {
        let payload = self.payload(root, status)?;
        if json::repeated_keys(root) {
            return Err(ReadFailure::invalid(REPEATED));
        }
        Ok(payload)
    }

    /// Project an unchanged error on a screened JSON-RPC leg. Its envelope and vendor details belong to the caller.
    fn project_rpc_error(&mut self, root: &Value, status: u16) -> bool {
        if self.from != self.to || self.from.binding != Binding::JsonRpc {
            return false;
        }
        let Some(output) = &mut self.output else {
            return false;
        };
        let Some(envelope) = root.as_object() else {
            return false;
        };
        let Some(error) = root.get("error") else {
            return false;
        };
        let Some(error_object) = error.as_object() else {
            return false;
        };
        let valid_id = root
            .get("id")
            .is_some_and(|id| id.is_null() || id.is_number() || id.as_str().is_some());
        if root.get("result").is_some()
            || root.get("jsonrpc").as_str() != Some("2.0")
            || !valid_id
            || error.get("code").as_i64().is_none()
            || error.get("message").as_str().is_none()
        {
            return false;
        }
        // The parsed object retains repeated keys. Raw forwarding requires unique protocol members.
        let envelope_fields = envelope
            .iter()
            .filter(|(name, _)| matches!(*name, "jsonrpc" | "id" | "error"));
        let error_fields = error_object
            .iter()
            .filter(|(name, _)| matches!(*name, "code" | "message" | "data"));
        if envelope_fields.count() != 3
            || error_fields.count() != 2 + usize::from(error.get("data").is_some())
        {
            return false;
        }
        // The error facts cover code and message. Any retained extra member is outside the projection.
        output.unread |= envelope.len() > 3 || error_object.len() > 2;
        self.project(Err(&ReadFailure::Error(rpc_error(error, status))));
        true
    }

    fn same_leg_rejected(&self, root: &Value, status: u16) -> Option<SameLeg> {
        if json::repeated_keys(root) {
            // Errors are re-encoded cleanly; repeated keys in a payload would create a parser differential.
            let error = root.get("error");
            let errs = match self.from.binding {
                Binding::JsonRpc => error.is_some_and(|e| !e.is_null()),
                Binding::Rest | Binding::Grpc => error.is_some_and(Value::is_object),
            };
            return Some(if errs {
                SameLeg::Refused
            } else {
                SameLeg::Repeated
            });
        }
        let refused = match self.payload(root, status) {
            Ok(value) => checked_payload(self.op, self.from, value).is_err(),
            Err(ReadFailure::Unread(_)) => true,
            Err(ReadFailure::Error(_)) => !readable_error(self.from.binding, root),
        };
        refused.then_some(SameLeg::Refused)
    }

    fn screened_event(&mut self, frame: Vec<u8>) -> Vec<u8> {
        let data = sse_data(&frame);
        let root = data
            .as_deref()
            .and_then(|data| json::parse(crate::task::mend_lone_surrogates(data).as_ref()).ok());
        if let Some(data) = &data {
            let rejected = match &root {
                Some(root) => self.same_leg_rejected(root, 200),
                None => Some(SameLeg::Refused),
            };
            if let Some(why) = rejected {
                self.mark_unread();
                return match why {
                    SameLeg::Refused => self.read_event_as(data, root),
                    SameLeg::Repeated => self.event(Err(ReadFailure::invalid(REPEATED))),
                };
            }
        }
        if let Some(output) = self.output.as_mut() {
            output.relay_event(self.from.binding, &frame, root.as_ref());
        }
        frame
    }

    fn mark_unread(&mut self) {
        if let Some(output) = &mut self.output {
            output.unread = true;
        }
    }

    fn read_event(&mut self, data: &[u8]) -> Vec<u8> {
        self.read_event_as(
            data,
            json::parse(crate::task::mend_lone_surrogates(data).as_ref()).ok(),
        )
    }

    fn read_event_as(&mut self, data: &[u8], root: Option<Value>) -> Vec<u8> {
        match root {
            Some(root) if self.project_rpc_error(&root, 200) => {
                let mut event = Vec::with_capacity(data.len() + 8);
                for line in data.split(|byte| *byte == b'\n') {
                    event.extend_from_slice(b"data: ");
                    event.extend_from_slice(line);
                    event.push(b'\n');
                }
                event.push(b'\n');
                event
            }
            Some(root) => {
                let root = self.modelled(root);
                let payload = self.unambiguous(&root, 200);
                self.event(payload)
            }
            None => self.event(Err(ReadFailure::invalid(
                "the agent's event is not one JSON document",
            ))),
        }
    }

    fn payload<'v>(&self, root: &'v Value, status: u16) -> Result<&'v Value, ReadFailure> {
        match self.from.binding {
            Binding::JsonRpc => {
                if let Some(error) = root.get("error").filter(|e| !e.is_null()) {
                    return Err(ReadFailure::Error(rpc_error(error, status)));
                }
                if !(200..300).contains(&status) {
                    let http = if (400..600).contains(&status) {
                        status
                    } else {
                        502
                    };
                    return Err(ReadFailure::Error(RpcFail::refused(
                        http,
                        "the agent refused the request",
                    )));
                }
                root.get("result").ok_or_else(|| {
                    ReadFailure::invalid("the agent's JSON-RPC answer carries no result")
                })
            }
            Binding::Rest | Binding::Grpc => {
                if !(200..300).contains(&status)
                    || root.get("error").is_some_and(Value::is_object)
                    || (!self.from.v1
                        && root.get("error").and_then(|e| e.as_str())
                            == Some("TaskNotCancelableError"))
                {
                    return Err(ReadFailure::Error(rest_error(root, status, self.from.v1)));
                }
                Ok(root)
            }
        }
    }

    fn project(&mut self, read: Result<(Payload, &Value), &ReadFailure>) {
        if let Some(output) = &mut self.output {
            match read {
                Ok((kind, inner)) => {
                    output.unread |= unread_fields(kind, inner);
                    output.state(output_answer(kind, inner));
                }
                Err(ReadFailure::Error(fail)) => output.state(crate::output::Answer::Error {
                    code: fail.code,
                    message: &fail.message,
                }),
                Err(ReadFailure::Unread(_)) => output.state(crate::output::Answer::Unread),
            }
        }
    }

    fn render(&mut self, read: Result<&Value, ReadFailure>) -> Result<Vec<u8>, RpcFail> {
        let read = read.and_then(|value| {
            checked_payload(self.op, self.from, value)
                .map(|(kind, inner)| (kind, inner, value))
                .map_err(ReadFailure::Unread)
        });
        self.project(read.as_ref().map(|&(kind, inner, _)| (kind, inner)));
        let (_, _, value) = read.map_err(ReadFailure::into_rpc)?;
        // gRPC callers relay via A2A 1.0 JSON-RPC; session renames the task ID and encodes protobuf once at egress.
        let relay = match self.to.binding {
            Binding::Grpc => Leg::new(Binding::JsonRpc, true),
            Binding::JsonRpc | Binding::Rest => self.to,
        };
        let mut event = ir::Event::read(self.op, value);
        if self.from.v1 {
            event.untag();
        }
        crate::dialect::codec(relay)
            .and_then(|codec| (codec.answer)(self.op, event, &self.id))
            .map_err(|fail| grpc::invalid_answer(&fail.message))
    }

    fn fail_status(&self, fail: &RpcFail) -> u16 {
        if self.to.v1 {
            proto::answer_status(self.to.binding, fail)
        } else {
            fail.http
        }
    }

    fn error_body(&self, fail: &RpcFail) -> Vec<u8> {
        if !self.to.v1 && self.to.binding == Binding::Rest && fail.code == -32002 {
            return proto::rest03_task_not_cancelable_body(fail);
        }
        let id_value = json::id_value(&self.id).unwrap_or_default();
        let binding = match self.to.binding {
            Binding::Rest => Binding::Rest,
            Binding::JsonRpc | Binding::Grpc => Binding::JsonRpc,
        };
        proto::error_body(binding, Some(&id_value), fail)
    }

    fn event(&mut self, read: Result<&Value, ReadFailure>) -> Vec<u8> {
        let body = self
            .render(read)
            .unwrap_or_else(|fail| self.error_body(&fail));
        let mut out = Vec::with_capacity(body.len() + 8);
        out.extend_from_slice(b"data: ");
        out.extend_from_slice(&body);
        out.extend_from_slice(b"\n\n");
        out
    }
}

fn sse_data(event: &[u8]) -> Option<Vec<u8>> {
    let event = event.strip_prefix(b"\xef\xbb\xbf").unwrap_or(event);
    let mut data: Option<Vec<u8>> = None;
    for line in event.split(|b| matches!(*b, b'\r' | b'\n')) {
        let Some(part) = line.strip_prefix(b"data:") else {
            continue;
        };
        let part = part.strip_prefix(b" ").unwrap_or(part);
        match data.as_mut() {
            Some(all) => {
                all.push(b'\n');
                all.extend_from_slice(part);
            }
            None => data = Some(part.to_vec()),
        }
    }
    data.filter(|data| !data.iter().all(u8::is_ascii_whitespace))
}

#[cfg(test)]
#[path = "tests/leg_tests.rs"]
mod leg_tests;

#[cfg(test)]
#[path = "tests/interface_path_tests.rs"]
mod interface_path_tests;

#[cfg(test)]
mod ir_mapping_tests {
    use crate::dialect::bytes_of;
    use crate::ir::wire::J;
    use crate::json::Value;
    use crate::{ir, json};

    fn message(value: &Value, v1: bool) -> J<'_> {
        ir::write_message(ir::read_message(value), v1)
    }

    #[test]
    fn message_parts_round_trip_across_versions_without_original_bytes() {
        let original = br#"{"messageId":"m","role":"user","parts":[{"kind":"text","text":"hello"},{"kind":"file","file":{"bytes":"aGk=","mimeType":"text/plain","name":"hi.txt"}},{"kind":"file","file":{"uri":"https://example.com/a"}},{"kind":"data","data":{"n":7},"metadata":{"x":true}}]}"#;
        let read = json::parse(original).expect("message");
        let encoded = bytes_of(&message(&read, true)).expect("v1 writer");
        assert_eq!(encoded, br#"{"messageId":"m","role":"ROLE_USER","parts":[{"text":"hello"},{"raw":"aGk=","filename":"hi.txt","mediaType":"text/plain"},{"url":"https://example.com/a"},{"data":{"n":7},"metadata":{"x":true}}]}"#);
        drop(read);
        let read = json::parse(&encoded).expect("v1 message");
        let returned = bytes_of(&message(&read, false)).expect("v03 writer");
        assert_eq!(returned, br#"{"kind":"message","messageId":"m","role":"user","parts":[{"kind":"text","text":"hello"},{"kind":"file","file":{"bytes":"aGk=","mimeType":"text/plain","name":"hi.txt"}},{"kind":"file","file":{"uri":"https://example.com/a"}},{"kind":"data","data":{"n":7},"metadata":{"x":true}}]}"#);
    }

    #[test]
    fn same_version_parts_keep_file_extensions_and_member_order() {
        let original = br#"{"metadata":{"a":1},"file":{"name":"a","vendor":"kept","uri":"https://example.com/a"},"kind":"file"}"#;
        let read = json::parse(original).expect("part");
        let part = ir::read_part(&read);
        assert_eq!(
            bytes_of(&ir::write_part(&part, false)).expect("writer"),
            original
        );
    }

    #[test]
    fn missing_content_and_unknown_roles_keep_existing_mapping() {
        let read = json::parse(br#"{"role":"future-role","parts":[{}, {"kind":"text"}]}"#)
            .expect("message");
        assert_eq!(
            bytes_of(&message(&read, true)).expect("writer"),
            br#"{"role":"future-role","parts":[{},{"text":""}]}"#
        );
        assert_eq!(bytes_of(&message(&read, false)).expect("writer"), br#"{"kind":"message","role":"future-role","parts":[{"kind":"text","text":""},{"kind":"text"}]}"#);
    }
}

#[cfg(test)]
#[path = "task_ir_tests.rs"]
mod task_ir_tests;

/// Read content once at the binding boundary, before rendering it into the caller's dialect.
/// Unknown or ill-typed parts stay explicitly unread rather than disappearing from the projection.
fn output_part(value: &Value) -> crate::output::Part<'_> {
    use crate::output::Part;
    let metadata = |name| value.get(name).and_then(Value::as_str);
    let kind = metadata("kind");
    let file = value.get("file");
    let alternatives = ["text", "data", "raw", "url", "file"]
        .iter()
        .filter(|name| value.get(**name).is_some())
        .count();
    if alternatives != 1 {
        return Part::Unread;
    }

    let media_type = metadata("mediaType")
        .or_else(|| file.and_then(|f| f.get("mimeType")).and_then(Value::as_str));
    let name =
        metadata("filename").or_else(|| file.and_then(|f| f.get("name")).and_then(Value::as_str));
    match kind {
        Some("text") | None if value.get("text").is_some() => match metadata("text") {
            Some(text) => Part::Text { text },
            None => Part::Unread,
        },
        Some("data") if !value.get("data").is_object() => Part::Unread,
        Some("data") | None if value.get("data").is_some() => Part::Data {
            value: &value["data"],
        },
        Some("file") | None => {
            let bytes = metadata("raw")
                .or_else(|| file.and_then(|f| f.get("bytes")).and_then(Value::as_str));
            let uri =
                metadata("url").or_else(|| file.and_then(|f| f.get("uri")).and_then(Value::as_str));
            match (bytes, uri) {
                (Some(bytes), None) => Part::FileInline {
                    bytes,
                    media_type,
                    name,
                },
                (None, Some(uri)) => Part::FileReference {
                    uri,
                    media_type,
                    name,
                },
                _ => Part::Unread,
            }
        }
        _ => Part::Unread,
    }
}

fn output_parts(value: &Value) -> Vec<crate::output::Part<'_>> {
    use crate::output::Part;
    let Some(parts) = value.get("parts").and_then(Value::as_array) else {
        return vec![Part::Unread];
    };
    let mut facts = Vec::with_capacity(parts.len());
    for value in parts {
        let part = output_part(value);
        if matches!(part, Part::Unread) {
            // A malformed oneof can still contain text/data sent on the unchanged leg.
            if let Some(text) = value.get("text").and_then(Value::as_str) {
                facts.push(Part::Text { text });
            }
            if let Some(data) = value.get("data") {
                facts.push(Part::Data { value: data });
            }
        }
        facts.push(part);
    }
    facts
}

fn output_message(value: &Value) -> crate::output::Message<'_> {
    crate::output::Message {
        parts: output_parts(value),
    }
}

fn output_artifact(value: &Value) -> crate::output::Artifact<'_> {
    crate::output::Artifact {
        name: value.get("name").and_then(Value::as_str),
        description: value.get("description").and_then(Value::as_str),
        parts: output_parts(value),
    }
}

fn members(value: &Value) -> impl Iterator<Item = (&str, &Value)> {
    value
        .as_object()
        .into_iter()
        .flat_map(|object| object.iter())
}

fn readable_error(binding: Binding, root: &Value) -> bool {
    let Some(error) = root.get("error").filter(|error| error.is_object()) else {
        return false;
    };
    let alone = match binding {
        Binding::JsonRpc => root.get("result").is_none(),
        Binding::Rest | Binding::Grpc => members(root).all(|(name, _)| name == "error"),
    };
    alone && error.get("code").as_i64().is_some() && error.get("message").as_str().is_some()
}

fn extra(value: &Value, known: &[&str]) -> bool {
    !value.is_object() || members(value).any(|(name, _)| !known.contains(&name))
}

fn not_text(value: &Value, name: &str) -> bool {
    value.get(name).is_some_and(|v| v.as_str().is_none())
}

// File content `output_part` does not carry: unknown or ill-typed members, and a name or media type the part's
// own member shadows.
fn unread_file(part: &Value) -> bool {
    const KNOWN: [&str; 4] = ["bytes", "uri", "name", "mimeType"];
    part.get("file").is_some_and(|file| {
        extra(file, &KNOWN)
            || KNOWN.iter().any(|name| not_text(file, name))
            || (file.get("name").is_some() && part.get("filename").is_some())
            || (file.get("mimeType").is_some() && part.get("mediaType").is_some())
    })
}

fn unread_parts(value: &Value) -> bool {
    value
        .get("parts")
        .and_then(Value::as_array)
        .is_some_and(|parts| {
            parts.iter().any(|p| {
                extra(
                    p,
                    &[
                        "kind",
                        "text",
                        "data",
                        "raw",
                        "url",
                        "file",
                        "filename",
                        "mediaType",
                    ],
                ) || ["kind", "filename", "mediaType"]
                    .iter()
                    .any(|name| not_text(p, name))
                    || unread_file(p)
                    || (p.get("text").is_some() || p.get("data").is_some())
                        && (p.get("filename").is_some() || p.get("mediaType").is_some())
            })
        })
}

fn unread_message(value: &Value) -> bool {
    extra(
        value,
        &[
            "kind",
            "messageId",
            "contextId",
            "taskId",
            "referenceTaskIds",
            "role",
            "parts",
        ],
    ) || unread_parts(value)
}

fn unread_artifact(value: &Value) -> bool {
    extra(value, &["artifactId", "name", "description", "parts"])
        || ["name", "description"]
            .iter()
            .any(|name| value.get(*name).is_some_and(|v| v.as_str().is_none()))
        || unread_parts(value)
}

fn unread_fields(kind: Payload, value: &Value) -> bool {
    let status = || {
        value.get("status").is_some_and(|s| {
            extra(s, &["state", "message", "timestamp"])
                || s.get("state")
                    .as_str()
                    .and_then(crate::task::state_word)
                    .is_none()
                || s.get("message").is_some_and(unread_message)
        })
    };
    match kind {
        Payload::Message => unread_message(value),
        Payload::Task => {
            extra(
                value,
                &["kind", "id", "contextId", "status", "history", "artifacts"],
            ) || value.get("status").is_none()
                || ["history", "artifacts"]
                    .iter()
                    .any(|name| value.get(*name).is_some_and(|v| !v.is_array()))
                || status()
                || value
                    .get("history")
                    .and_then(Value::as_array)
                    .is_some_and(|v| v.iter().any(unread_message))
                || value
                    .get("artifacts")
                    .and_then(Value::as_array)
                    .is_some_and(|v| v.iter().any(unread_artifact))
        }
        Payload::StatusUpdate => {
            extra(value, &["kind", "taskId", "contextId", "status", "final"])
                || value.get("status").is_none()
                || status()
        }
        Payload::ArtifactUpdate => {
            extra(
                value,
                &[
                    "kind",
                    "taskId",
                    "contextId",
                    "artifact",
                    "append",
                    "lastChunk",
                ],
            ) || value.get("artifact").is_some_and(unread_artifact)
        }
    }
}

/// Both versions' envelopes converge here; the output serializer only sees semantic IR.
fn output_answer(kind: Payload, value: &Value) -> crate::output::Answer<'_> {
    use crate::output::Answer;
    let status = value.get("status");
    let message = status.and_then(|s| s.get("message")).map(output_message);
    let state = status
        .and_then(|s| s.get("state"))
        .and_then(Value::as_str)
        .and_then(crate::task::state_word);
    match kind {
        Payload::Message => Answer::Message {
            message: output_message(value),
        },
        Payload::Task => Answer::Task {
            state,
            message,
            history: value
                .get("history")
                .and_then(Value::as_array)
                .into_iter()
                .flat_map(|a| a.iter())
                .map(output_message)
                .collect(),
            artifacts: value
                .get("artifacts")
                .and_then(Value::as_array)
                .into_iter()
                .flat_map(|a| a.iter())
                .map(output_artifact)
                .collect(),
        },
        Payload::StatusUpdate => Answer::Status { state, message },
        Payload::ArtifactUpdate => match value.get("artifact") {
            Some(artifact) => Answer::Artifact {
                artifact: output_artifact(artifact),
                append: value.get("append").as_bool().unwrap_or(false),
                last_chunk: value.get("lastChunk").as_bool().unwrap_or(false),
            },
            None => Answer::Unread,
        },
    }
}

#[cfg(test)]
mod sse_data_tests {
    #[test]
    fn bare_cr_separates_metadata_and_multiline_data() {
        let event = b"id: a\rdata: {\rdata: }\r\r";
        assert_eq!(super::sse_data(event).as_deref(), Some(&b"{\n}"[..]));
    }
}
