// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CLIENT LEGS (docs/a2a.md "Reaching an agent over the binding its card declares"; PM ruling XD-5). Busbar
//! reaches each registered agent at its configured `url` over the binding its verified card declares: JSON-RPC,
//! HTTP+JSON or gRPC, at A2A 0.3 or 1.0. A caller's call is spelled the way the agent's interface takes it, and the
//! agent's answer the way the caller asked, both ways through the one A2A data model the two versions share.
//!
//! * [`declared`] reads the interfaces a card declares into one word an agent keeps beside its verification
//!   (`crate::Agent::legs`): only a card the trust book just served is ever read for it, so the leg a call goes out on
//!   is always one a verified card named. Core dials the registration's configured origin, as for every call; a card
//!   can only name the path under it ([`Paths`]: an `http`/`https` interface URL's path, taken only when it lies
//!   under the registration's base path), never another host.
//! * [`reach`] picks the leg: the caller's own when the card declares it, else the plane's relay form, else the
//!   card's first, in the card's order.
//! * [`request`] spells a call (the relay form's body, or an HTTP+JSON tail) on a leg; [`mirror`] spells busbar's own
//!   push-callback registration on it.
//! * [`Answer`] reads the agent's answer on its leg (whole, or event by event) and states it in the relay form, which
//!   the session then relays under busbar's task id exactly as it relays an agent on the caller's own leg.
//!
//! Every map is pure and writes its members in a fixed order ([`ir::wire::J`]), so one call is always spelled the same bytes.

use std::borrow::Cow;

use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::typed::plane::{Answer as Core, Answers};

pub(crate) use crate::dialect::Outbound;
use crate::grpc;
use crate::ir::{self, payload_of, Payload, PAYLOAD_ARMS};
use crate::json;
use crate::proto::{self, Binding, Op, RpcFail};

/// One interface busbar can speak: a binding at an A2A version (`v1`: 1.0; else 0.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Leg {
    pub(crate) binding: Binding,
    pub(crate) v1: bool,
}

impl Leg {
    pub(crate) const fn new(binding: Binding, v1: bool) -> Leg {
        Leg { binding, v1 }
    }

    /// Busbar has a client for it: every binding at either version, but gRPC at 1.0 only. A2A 0.3.0's own gRPC
    /// binding (package `a2a.v1`) is another service with other messages, which busbar does not speak.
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

    /// The `A2A-Version` the agent is sent on this leg (A2A 1.0 section 3.6: `Major.Minor`).
    pub(crate) const fn version(self) -> &'static [u8] {
        if self.v1 {
            b"1.0"
        } else {
            b"0.3"
        }
    }
}

/// [`declared`]'s word: set once a card was read.
const READ: u64 = 1 << 63;
/// [`declared`]'s word: the card declared at least one interface (busbar may have a client for none of them).
const ANY: u64 = 1 << 62;
/// How many legs one word holds (four bits each, in the card's order).
const SLOTS: u64 = 15;

/// The legs a [`declared`] word names, in the card's order.
fn legs(word: u64) -> impl Iterator<Item = Leg> {
    (0..SLOTS).map_while(move |slot| Leg::of_code((word >> (4 * slot)) & 0xF))
}

/// The interfaces a verified card declares, as one word (0 is "no card read yet"): A2A 1.0's
/// `supportedInterfaces[]` (`protocolBinding`, `protocolVersion`), else A2A 0.3.0's `preferredTransport` (JSON-RPC
/// when it names none, as 0.3.0 section 5.6 says) and `additionalInterfaces[].transport` at the card's
/// `protocolVersion`. An interface busbar has no client for is counted as declared, never kept.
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

/// An interface's binding word (A2A: `JSONRPC`, `HTTP+JSON`, `GRPC`, case-insensitively).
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

/// The card's version is 1.x (`true`) or 0.x (`false`), defaulting only when the field is absent.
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

/// Which leg a call goes out on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    /// The card declares no interface at all (a card from before interfaces were declared): the call goes out as
    /// it came, on the caller's own leg.
    Undeclared,
    /// This leg.
    Over(Leg),
    /// The card declares interfaces, none of them one busbar has a client for: nothing is dialled.
    Unreachable,
}

/// The leg a call from `caller` (whose body the plane holds in its `relay` form) goes out on to the agent whose
/// card declared `word`: the caller's own when declared (nothing to map), else the relay form, else the card's
/// first.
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

/// The path each leg a verified card declares is served at, read from the first interface of that leg whose URL is an
/// absolute `http`/`https` URL ([`interface_path`]). Only the path is kept: core dials the registration's
/// configured origin, always, so a card can name where under that origin its interface listens, never another
/// host. A leg whose interface names no path (a bare gRPC authority) keeps the registration's own base.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Paths([Option<Box<str>>; 6]);

impl Paths {
    /// The paths `root`'s interfaces declare, by the same reading as [`declared`].
    pub(crate) fn of(root: &Value) -> Paths {
        let mut paths = Paths::default();
        let mut add = |binding: Option<&str>, v1: Option<bool>, url: Option<&str>| {
            let (Some(binding), Some(v1)) = (binding.and_then(binding_of), v1) else {
                return;
            };
            let slot = &mut paths.0[Leg::new(binding, v1).code() as usize - 1];
            if slot.is_none() {
                *slot = url.and_then(interface_path).map(Box::from);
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
                );
            }
        } else {
            let v1 = version_v1(root.get("protocolVersion"), false);
            add(
                Some(root.get("preferredTransport").as_str().unwrap_or("JSONRPC")),
                v1,
                root.get("url").as_str(),
            );
            let more = root
                .get("additionalInterfaces")
                .and_then(|list| list.as_array());
            for interface in more.into_iter().flat_map(|list| list.iter()) {
                add(
                    interface.get("transport").as_str(),
                    v1,
                    interface.get("url").as_str(),
                );
            }
        }
        paths
    }

    /// The path the card declared for `leg`, if any.
    pub(crate) fn get(&self, leg: Leg) -> Option<&str> {
        self.0[leg.code() as usize - 1].as_deref()
    }
}

/// The path of an absolute `http`/`https` interface URL (its query and fragment dropped). A URL with no
/// authority, no path, a `..` segment or a byte outside printable ASCII names none.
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
    if !printable || path.split('/').any(|segment| segment == "..") {
        return None;
    }
    Some(path)
}

/// The base a call is dialled at: the declared interface path when it lies under the registration's base path
/// (`base`), else `base` itself.
pub(crate) fn dial_base<'a>(declared: Option<&'a str>, base: &'a str) -> &'a str {
    let root = base.trim_end_matches('/');
    match declared {
        Some(path)
            if path
                .strip_prefix(root)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/')) =>
        {
            path
        }
        _ => base,
    }
}

/// What one answer or event carries. A2A 1.0 and A2A 0.3 REST use oneof wrappers for sends and streams.
/// A2A 0.3 JSON-RPC uses bare `kind`-tagged objects, which the legacy REST reader also accepts. The answer is
/// checked against its operation and version before the dialect writes it.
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
    .filter_map(|(name, kind)| value.get(name).map(|inner| (kind, inner)));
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

/// The call `op` the caller made, held in its `relay` form (`body`, and for HTTP+JSON its `tail`: the path after
/// the agent, the agent's own task id in it), as the agent's leg `to` takes it. `rpc_id` is the caller's JSON-RPC
/// id as JSON text (a call that had none is sent id `1`). `resolved_task` is the agent's opaque id from the
/// caller's task record, if the caller named the task by resource name.
///
/// # Errors
/// The caller's call cannot be stated on the leg (a member the leg's message cannot hold): `INVALID_PARAMS`.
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

/// Like [`request`], enforcing `resolved`'s bound tenant when translating a request for an existing task so a
/// caller cannot swap A2A 1.0 tenants on a resolved task id.
pub(crate) fn request_bound(
    op: Op,
    relay: Leg,
    to: Leg,
    body: &[u8],
    tail: &str,
    rpc_id: Option<&str>,
    resolved: Option<TaskBinding<'_>>,
) -> Result<Outbound, RpcFail> {
    crate::dialect::translate_bound(op, relay, to, body, tail, rpc_id.unwrap_or("1"), resolved)
}

/// Busbar's own push-callback registration for the agent's task `far`, on the agent's leg. The per-task token
/// travels in the config's own `token` member (the agent presents it back in `X-A2A-Notification-Token`), never as
/// an `authentication` credential the agent would put in `Authorization`.
///
/// # Errors
/// The registration could not be written.
#[cfg(test)]
pub(crate) fn mirror(to: Leg, far: &str, callback: &str, token: &str) -> Result<Outbound, Fail> {
    mirror_bound(to, far, None, callback, token)
}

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

/// The most of one answer (or one gRPC message) the translation holds: past it the answer is no answer busbar reads.
pub(crate) const HELD_MAX: usize = 16 * 1024 * 1024;

/// Fill the staging buffer up to one wire unit. The caller drains complete units before
/// taking more input. A full buffer with input left and no completed unit is over the limit.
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

/// The A2A error a JSON-RPC error code names (A2A 1.0 section 5.4), with the agent's message.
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

/// The JSON-RPC code an A2A `ErrorInfo.reason` names.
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

/// A JSON-RPC `error` member, as the A2A error it names.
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

/// An HTTP+JSON error (`google.rpc.Status` as JSON, A2A 1.0 section 11.6, or A2A 0.3's legacy
/// string-typed `TaskNotCancelableError`) at `status`, as the A2A error its `ErrorInfo.reason` names;
/// one that names none is a refusal at the agent's status.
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
    Present(Option<RpcFail>),
}

/// The fixed sentence the caller is told for a far-end gRPC status (never the far end's own words).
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

/// The gRPC status and message in a head or trailers piece (`grpc-status`, `grpc-message` percent-decoded).
fn grpc_status(bytes: &[u8]) -> GrpcStatus {
    let mut code = None;
    let mut message = String::new();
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
        // The agent's `grpc-message` and `grpc-status-details-bin` are never read: the caller is
        // told a fixed sentence per status.
        message.push_str(far_status_text(code));
        GrpcStatus::Present(grpc::status_fail(code, &message, None))
    })
}

/// How a translated answer ends: a stream's last events, or a whole answer (its status, content type and body), each
/// in the relay form.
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

/// The agent's answer on its leg `from`, read as it arrives and stated in the relay form `to` (a JSON-RPC response
/// under the caller's id, or an HTTP+JSON body; a stream's events framed `data: <json>` and a blank line).
#[derive(Debug)]
pub(crate) struct Answer {
    op: Op,
    from: Leg,
    to: Leg,
    /// The caller's JSON-RPC id as JSON text (`null` when it had none).
    id: String,
    status: u16,
    relay_media: Option<String>,
    stream: bool,
    held: Vec<u8>,
    searched: usize,
    sse_after_cr: bool,
    grpc: GrpcStatus,
    over: bool,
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

    /// The unchanged JSON leg still reads the semantic payload. An error's extra details,
    /// an unknown envelope member or an unreadable document also travel on this leg.
    fn relay_json(&mut self, binding: Binding, bytes: &[u8]) {
        use crate::output::Answer as Fact;
        let Ok(root) = json::parse(bytes) else {
            self.state(Fact::Unread);
            return;
        };
        if let Some(error) = root.get("error").filter(|e| !e.is_null()) {
            self.unread |=
                extra(&root, &["jsonrpc", "id", "error"]) || extra(error, &["code", "message"]);
            match (error.get("code").as_i64(), error.get("message").as_str()) {
                (Some(code), Some(message)) => self.state(Fact::Error { code, message }),
                _ => self.state(Fact::Unread),
            }
            if let Some(result) = root.get("result") {
                self.payload(result);
            }
        } else if binding == Binding::JsonRpc {
            self.unread |= extra(&root, &["jsonrpc", "id", "result"]);
            match root.get("result") {
                Some(payload) => self.payload(payload),
                None => self.state(Fact::Unread),
            }
        } else {
            self.payload(&root);
        }
    }

    fn relay_event(&mut self, binding: Binding, event: &[u8]) {
        self.unread |= event
            .split(|b| matches!(*b, b'\r' | b'\n'))
            .any(|line| !line.trim_ascii().is_empty() && !line.starts_with(b"data:"));
        match sse_data(event) {
            Some(data) => self.relay_json(binding, &data),
            None => self.state(crate::output::Answer::Unread),
        }
    }
}

/// Why the translated reader refuses a screened answer on the caller's own leg (PLUG-A2A-SAME-LEG-SCREEN).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SameLeg {
    /// The reader refuses it: answered as the translated path answers it.
    Refused,
    /// A member name repeats: answered as an invalid answer (the reader would take one of the readings).
    Repeated,
}

const REPEATED: &str = "the agent's answer repeats a member name";

/// A failure can carry readable error facts or leave the answer's content unread.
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
            output: None,
        }
    }

    pub(crate) fn screen_output(&mut self) {
        self.output = Some(Output::default());
    }

    pub(crate) fn take_output(&mut self) -> Option<Output> {
        self.output.as_mut().map(std::mem::take)
    }

    /// The agent's head, served or relayed by the attempt rule: whether its answer is a stream of events (a stream
    /// verb answered 2xx with server-sent events, or by gRPC with no status in its head).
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

    /// The agent's trailers: a gRPC agent's status.
    pub(crate) fn trailers(&mut self, bytes: &[u8]) {
        if self.from.binding == Binding::Grpc {
            let status = grpc_status(bytes);
            if !matches!(status, GrpcStatus::Missing) {
                self.grpc = status;
            }
        }
    }

    /// One piece of the agent's answer; a stream's events it completes are pushed to `events`, each in the relay form.
    pub(crate) fn body(&mut self, bytes: &[u8], events: &mut Vec<Vec<u8>>) {
        self.body_limited(bytes, events, HELD_MAX);
    }

    fn body_limited(&mut self, bytes: &[u8], events: &mut Vec<Vec<u8>>, payload_limit: usize) {
        let limit = if self.from.binding == Binding::Grpc {
            payload_limit + 5 // The bound is on the protobuf payload.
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

    /// The answer ended.
    pub(crate) fn end(&mut self) -> End {
        let held = std::mem::take(&mut self.held);
        if self.stream {
            let mut events = Vec::new();
            if self.from.binding == Binding::Grpc {
                if !held.is_empty() && !self.over {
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
            if let Some(output) = &mut self.output {
                if output.bytes.is_empty()
                    && crate::output::Answer::End.write(&mut output.bytes).is_err()
                {
                    output.unread = true;
                }
            }
            return End::Events(events);
        }
        let same_dialect = !self.over && self.from == self.to && self.from.binding != Binding::Grpc;
        // A screened JSON-RPC error on the caller's own leg keeps its response and is projected as an error.
        if same_dialect && self.output.is_some() && self.from.binding == Binding::JsonRpc {
            if let Ok(root) = json::parse(&held) {
                if self.project_rpc_error(&root, self.status) {
                    return End::RpcError {
                        status: self.status,
                        body: held,
                    };
                }
            }
        }
        // PLUG-A2A-SAME-LEG-SCREEN (2A-sec ruling a): a screened answer on the caller's own leg is read by the
        // translated path's reader first. One it refuses (an ambiguous wrapper, an error beside a result, repeated
        // keys, a malformed error, not one JSON document) is a parser differential: the hook would judge one reading
        // and the caller read another. It is answered as the translated path answers it (normalized, 502 -32006 for
        // an unreadable shape) and its output is unread. One it accepts is relayed byte for byte (003f2ac).
        let rejected = if same_dialect && self.output.is_some() {
            self.same_leg_rejected(&held, self.status)
        } else {
            None
        };
        if rejected.is_some() {
            self.mark_unread();
        }
        if rejected == Some(SameLeg::Repeated) {
            // The translated reader would read one of the repeated members and answer it; the caller might
            // read the other. Neither reading is relayed.
            let fail = ReadFailure::invalid(REPEATED);
            self.project(Err(&fail));
            let fail = fail.into_rpc();
            return End::Whole {
                status: self.fail_status(&fail),
                content_type: Cow::Borrowed("application/json"),
                body: self.error_body(&fail),
            };
        }
        if let Some(output) = self
            .output
            .as_mut()
            .filter(|_| same_dialect && rejected.is_none())
        {
            output.relay_json(self.from.binding, &held);
            let media = self
                .relay_media
                .take()
                .map_or(Cow::Borrowed("application/json"), Cow::Owned);
            output.unread |= !proto::json_media(media.as_bytes());
            return End::Whole {
                status: self.status,
                content_type: media,
                body: held,
            };
        }
        let result = if self.over {
            let fail = ReadFailure::invalid("the agent answered more than busbar reads");
            self.project(Err(&fail));
            Err(fail.into_rpc())
        } else {
            self.whole(held)
        };
        match result {
            Ok(response) => response,
            Err(fail) if self.to.binding == Binding::Grpc => End::GrpcFailure(fail),
            Err(fail) => End::Whole {
                status: self.fail_status(&fail),
                content_type: Cow::Borrowed("application/json"),
                body: self.error_body(&fail),
            },
        }
    }

    fn grpc_fail(&self) -> Option<ReadFailure> {
        match &self.grpc {
            GrpcStatus::Missing => Some(grpc::invalid_answer(
                "the agent's gRPC answer omitted grpc-status",
            )),
            GrpcStatus::Malformed => Some(grpc::invalid_answer(
                "the agent's gRPC answer carried malformed grpc-status",
            )),
            GrpcStatus::Present(fail) => fail.clone(),
        }
        .map(ReadFailure::Error)
    }

    /// A whole answer, in the relay form.
    fn whole(&mut self, held: Vec<u8>) -> Result<End, RpcFail> {
        let body = if self.from.binding == Binding::Grpc {
            let read = if let Some(fail) = self.grpc_fail() {
                Err(fail)
            } else {
                match grpc::unframe(&held, HELD_MAX) {
                    Ok(Some((start, end))) if end == held.len() => {
                        grpc::answer_message(self.op, &held[start..end])
                            .map_err(ReadFailure::Unread)
                    }
                    Ok(_) => Err(ReadFailure::invalid(
                        "the agent's gRPC answer is not one message",
                    )),
                    Err(fail) => Err(ReadFailure::Unread(fail)),
                }
            };
            self.render(read.as_ref().map_err(Clone::clone))
        } else {
            match json::parse(&held) {
                Ok(root) if self.project_rpc_error(&root, self.status) => {
                    return Ok(End::RpcError {
                        status: self.status,
                        body: held,
                    });
                }
                Ok(root) => {
                    let payload = self.payload(&root, self.status);
                    self.render(payload)
                }
                Err(_) if (400..600).contains(&self.status) => {
                    self.render(Err(ReadFailure::Error(RpcFail::refused(
                        self.status,
                        "the agent refused the request",
                    ))))
                }
                Err(_) => self.render(Err(ReadFailure::invalid(
                    "the agent's answer is not one JSON document",
                ))),
            }
        }?;
        Ok(End::Whole {
            status: 200,
            content_type: Cow::Borrowed("application/json"),
            body,
        })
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

    /// Whether the translated path's reader refuses `bytes` (a whole answer at `status`, or one event's data at 200)
    /// from the caller's own leg (PLUG-A2A-SAME-LEG-SCREEN, ruling a). Accepted: one JSON document with no repeated
    /// member name at any depth, whose payload the operation takes ([`checked_payload`]) or which states one
    /// well-formed error ([`readable_error`]). Unknown members are not a refusal: they travel unread.
    fn same_leg_rejected(&self, bytes: &[u8], status: u16) -> Option<SameLeg> {
        let Ok(root) = json::parse(bytes) else {
            return Some(SameLeg::Refused);
        };
        if repeated_keys(&root) {
            // An error the translated reader reads is answered as its normalized error (one reading, re-encoded);
            // anything else it would re-encode as a payload, so it is the invalid answer.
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
        let refused = match self.payload(&root, status) {
            Ok(value) => checked_payload(self.op, self.from, value).is_err(),
            Err(ReadFailure::Unread(_)) => true,
            Err(ReadFailure::Error(_)) => !readable_error(self.from.binding, &root),
        };
        refused.then_some(SameLeg::Refused)
    }

    /// One whole event of a screened stream on the caller's own leg: relayed unchanged when the translated reader
    /// accepts its data (or it has none), else the translated path's event and the output unread.
    fn screened_event(&mut self, frame: Vec<u8>) -> Vec<u8> {
        let rejected = sse_data(&frame)
            .and_then(|data| self.same_leg_rejected(&data, 200).map(|why| (data, why)));
        if let Some((data, why)) = rejected {
            self.mark_unread();
            return match why {
                SameLeg::Refused => self.read_event(&data),
                SameLeg::Repeated => self.event(Err(ReadFailure::invalid(REPEATED))),
            };
        }
        if let Some(output) = self.output.as_mut() {
            output.relay_event(self.from.binding, &frame);
        }
        frame
    }

    fn mark_unread(&mut self) {
        if let Some(output) = &mut self.output {
            output.unread = true;
        }
    }

    /// One event's data from a JSON agent, as the relay form's event.
    fn read_event(&mut self, data: &[u8]) -> Vec<u8> {
        match json::parse(data) {
            Ok(root) if self.project_rpc_error(&root, 200) => {
                let mut event = Vec::with_capacity(data.len() + 8);
                for line in data.split(|byte| *byte == b'\n') {
                    event.extend_from_slice(b"data: ");
                    event.extend_from_slice(line);
                    event.push(b'\n');
                }
                event.push(b'\n');
                event
            }
            Ok(root) => self.event(self.payload(&root, 200)),
            Err(_) => self.event(Err(ReadFailure::invalid(
                "the agent's event is not one JSON document",
            ))),
        }
    }

    /// What one JSON document from the agent carries: its payload, or the error it states.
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

    /// One answer in the relay form, preserving its classified failure until the caller binding renders it.
    fn render(&mut self, read: Result<&Value, ReadFailure>) -> Result<Vec<u8>, RpcFail> {
        let read = read.and_then(|value| {
            checked_payload(self.op, self.from, value)
                .map(|(kind, inner)| (kind, inner, value))
                .map_err(ReadFailure::Unread)
        });
        self.project(read.as_ref().map(|&(kind, inner, _)| (kind, inner)));
        let (_, _, value) = read.map_err(ReadFailure::into_rpc)?;
        // A gRPC caller's relay form is the A2A 1.0 JSON-RPC answer it composed to (`session::Call::relay`), as
        // its error body is ([`Self::error_body`]): the session renames the task there and renders the protobuf
        // message once (`session::grpc_unary`, `session::grpc_events`). Rendering it here as well left framed
        // protobuf where that JSON is read (loop 40638: every translated answer to a gRPC caller ended
        // grpc-status 13).
        let relay = match self.to.binding {
            Binding::Grpc => Leg::new(Binding::JsonRpc, true),
            Binding::JsonRpc | Binding::Rest => self.to,
        };
        crate::dialect::codec(relay)
            .and_then(|codec| (codec.answer)(self.op, ir::Event::read(self.op, value), &self.id))
            .map_err(|fail| grpc::invalid_answer(&fail.message))
    }

    /// The HTTP status of a translated error answered whole to the caller: on an A2A 1.0 JSON-RPC caller's verb that
    /// answers whole, [`proto::answer_status`] (`200` unless busbar's own refusal); otherwise the error's own status.
    /// A stream verb's keeps its own: a `2xx` whole answer to a stream verb is relayed as the stream's one event.
    fn fail_status(&self, fail: &RpcFail) -> u16 {
        if self.to.v1 && !self.op.streams() {
            proto::answer_status(self.to.binding, fail)
        } else {
            fail.http
        }
    }

    fn error_body(&self, fail: &RpcFail) -> Vec<u8> {
        if !self.to.v1 && self.to.binding == Binding::Rest && fail.code == -32002 {
            return proto::rest03_task_not_cancelable_body(fail);
        }
        let id_value = sonic_rs::from_str::<Value>(&self.id).unwrap_or_default();
        let binding = match self.to.binding {
            Binding::Rest => Binding::Rest,
            Binding::JsonRpc | Binding::Grpc => Binding::JsonRpc,
        };
        proto::error_body(binding, Some(&id_value), fail)
    }

    /// One event in the relay form: `data: <json>` and a blank line.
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

/// A server-sent event's data: its `data:` lines joined by line breaks; `None` when it has none.
fn sse_data(event: &[u8]) -> Option<Vec<u8>> {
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
    use crate::{ir, json};
    use sonic_rs::Value;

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

/// Protocol control fields have no content projection. Everything outside the fields
/// understood at this level (including extension metadata) must be declared unread.
/// An object's members in their order; nothing for any other value.
fn members(value: &Value) -> impl Iterator<Item = (&str, &Value)> {
    value
        .as_object()
        .into_iter()
        .flat_map(|object| object.iter())
}

/// Whether a member name repeats in any object of `value`: the parsed object keeps every occurrence, and a caller's
/// parser may read another one than ours (the bound depth of [`json::parse`] bounds the recursion).
fn repeated_keys(value: &Value) -> bool {
    if let Some(object) = value.as_object() {
        let mut names: Vec<&str> = object.iter().map(|(name, _)| name).collect();
        names.sort_unstable();
        return names.windows(2).any(|pair| pair[0] == pair[1])
            || object.iter().any(|(_, inner)| repeated_keys(inner));
    }
    value
        .as_array()
        .is_some_and(|items| items.iter().any(repeated_keys))
}

/// An error answer the screen reads one way only: an `error` object with an integer `code` and a string `message`,
/// and no payload beside it (JSON-RPC: no `result` member; HTTP+JSON: `error` is the document's only member).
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
                ) || p.get("kind").is_some_and(|k| k.as_str().is_none())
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
