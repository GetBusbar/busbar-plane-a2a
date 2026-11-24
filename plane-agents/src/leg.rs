// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CLIENT LEGS (docs/a2a.md "Reaching an agent over the binding its card declares"; PM ruling XD-5). Busbar
//! reaches each registered agent at its configured `url` over the binding its verified card declares: JSON-RPC,
//! HTTP+JSON or gRPC, at A2A 0.3 or 1.0. A caller's call is spelled the way the agent's interface takes it, and the
//! agent's answer the way the caller asked, both ways through the one A2A data model the two versions share.
//!
//! * [`declared`] reads the interfaces a card declares into one word an agent keeps beside its verification
//!   (`crate::Agent::legs`): only a card the trust book just served is ever read for it, so the leg a call goes out on
//!   is always one a verified card named. A card's interface URLs are never dialled: core dials the registration's
//!   configured `url`, as for every call.
//! * [`reach`] picks the leg: the caller's own when the card declares it, else the plane's relay form, else the
//!   card's first, in the card's order.
//! * [`request`] spells a call (the relay form's body, or an HTTP+JSON tail) on a leg; [`mirror`] spells busbar's own
//!   push-callback registration on it.
//! * [`Answer`] reads the agent's answer on its leg (whole, or event by event) and states it in the relay form, which
//!   the session then relays under busbar's task id exactly as it relays an agent on the caller's own leg.
//!
//! Every map is pure and writes its members in a fixed order ([`J`]), so one call is always spelled the same bytes.

use sonic_rs::{JsonContainerTrait, JsonValueMutTrait, JsonValueTrait, Value};

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::records::{tag as generic, Records};

use crate::grpc;
use crate::ir::{self, wire::J};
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
            v1: code % 2 == 0,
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

fn bytes_of(j: &J<'_>) -> Result<Vec<u8>, RpcFail> {
    sonic_rs::to_vec(j).map_err(|e| RpcFail::invalid_params(&e.to_string()))
}

/// An object's members in their order; nothing for any other value.
fn members(value: &Value) -> impl Iterator<Item = (&str, &Value)> {
    value
        .as_object()
        .into_iter()
        .flat_map(|object| object.iter())
}

/// Message mapping through the plane-owned IR.
fn message(value: &Value, v1: bool) -> J<'_> {
    ir::write_message(ir::read_message(value), v1)
}

fn task_object(value: &Value, v1: bool) -> J<'_> {
    ir::write_task(ir::read_task(value), v1)
}

fn status_update(value: &Value, v1: bool) -> J<'_> {
    ir::write_status_update(ir::read_status_update(value), v1)
}

fn artifact_update(value: &Value, v1: bool) -> J<'_> {
    ir::write_artifact_update(ir::read_artifact_update(value), v1)
}

/// What one answer or event carries. A2A 1.0 and A2A 0.3 REST use oneof wrappers for sends and streams.
/// A2A 0.3 JSON-RPC uses bare `kind`-tagged objects, which the legacy REST reader also accepts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Payload {
    Task,
    Message,
    StatusUpdate,
    ArtifactUpdate,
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

fn payload_of(op: Op, from: Leg, value: &Value) -> Result<(Payload, &Value), RpcFail> {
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

/// One answer's (or one event's) payload at the target version: `SendMessageResponse`/`StreamResponse` (A2A 1.0,
/// wrapped) or the bare kind-tagged object (A2A 0.3); a `GetTask` or `CancelTask` answer is the task itself in both.
fn answer_payload(op: Op, payload: Payload, inner: &Value, v1: bool) -> J<'_> {
    if matches!(op, Op::GetTask | Op::CancelTask) {
        return task_object(inner, v1);
    }
    let (name, mapped) = match payload {
        Payload::Task => ("task", task_object(inner, v1)),
        Payload::Message => ("message", message(inner, v1)),
        Payload::StatusUpdate => ("statusUpdate", status_update(inner, v1)),
        Payload::ArtifactUpdate => ("artifactUpdate", artifact_update(inner, v1)),
    };
    if v1 {
        J::Obj(vec![(name, mapped)])
    } else {
        mapped
    }
}

/// A send's `configuration`: A2A 0.3's `blocking` is A2A 1.0's `returnImmediately` negated. A push config set
/// inline is never forwarded (the request is refused before), so none is carried.
fn configuration(value: Option<&Value>, source_v1: bool, v1: bool, include_default: bool) -> J<'_> {
    ir::write_configuration(
        ir::read_configuration(value, source_v1, include_default),
        v1,
    )
}

/// A call's params at the target version, only the members the target's request carries.
fn params(op: Op, value: &Value, source_v1: bool, target: Leg) -> J<'_> {
    let v1 = target.v1;
    // Only unary sends have binding-dependent defaults for the execution mode.
    let include_default = op == Op::Send && source_v1 != v1;
    let keep: &[&str] = match op {
        Op::Send | Op::Stream => &["tenant", "metadata"],
        Op::GetTask => &["tenant", "id", "historyLength"],
        Op::CancelTask => &["tenant", "id", "metadata"],
        Op::Subscribe => &["tenant", "id"],
        _ => return J::Raw(value),
    };
    let mut out = Vec::new();
    for (name, member) in members(value) {
        match name {
            "message" if op.creates_task() => out.push(("message", message(member, v1))),
            "configuration" if op.creates_task() => {
                out.push((
                    "configuration",
                    configuration(Some(member), source_v1, v1, include_default),
                ));
            }
            "tenant" if !v1 || target.binding == Binding::Rest => {}
            _ if keep.contains(&name) => out.push((name, J::Raw(member))),
            _ => {}
        }
    }
    if include_default && value.get("configuration").is_none() {
        out.push(("configuration", configuration(None, source_v1, v1, true)));
    }
    J::Obj(out)
}

/// One call as the agent's leg takes it: method, the path after the agent's base (empty: the base itself), the
/// body's content type (none: no body) and the body.
#[derive(Debug)]
pub(crate) struct Outbound {
    pub(crate) method: &'static str,
    pub(crate) path: String,
    pub(crate) content_type: Option<&'static str>,
    pub(crate) body: Vec<u8>,
}

/// The JSON-RPC method of `op` at a version.
const fn method_name(op: Op, v1: bool) -> Option<&'static str> {
    Some(match (op, v1) {
        (Op::Send, true) => "SendMessage",
        (Op::Send, false) => "message/send",
        (Op::Stream, true) => "SendStreamingMessage",
        (Op::Stream, false) => "message/stream",
        (Op::GetTask, true) => "GetTask",
        (Op::GetTask, false) => "tasks/get",
        (Op::CancelTask, true) => "CancelTask",
        (Op::CancelTask, false) => "tasks/cancel",
        (Op::Subscribe, true) => "SubscribeToTask",
        (Op::Subscribe, false) => "tasks/resubscribe",
        (Op::PushSet, true) => "CreateTaskPushNotificationConfig",
        (Op::PushSet, false) => "tasks/pushNotificationConfig/set",
        _ => return None,
    })
}

fn never() -> RpcFail {
    RpcFail::invalid_params("this operation is never sent to an agent")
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
            grpc::unpercent(key.as_bytes())
                .eq_ignore_ascii_case(name)
                .then(|| grpc::unpercent(value.as_bytes()))
        })
}

/// An HTTP+JSON call's params, read from its path, query and body: the task its path names (`/tasks/<id>...`,
/// `/v1/tasks/<id>...`), a `GetTask`'s `historyLength`, a `CancelTask`'s `metadata`; a send's body as it is.
fn rest_params(op: Op, body: &[u8], tail: &str) -> Result<Value, RpcFail> {
    let read = |bytes: &[u8]| json::parse(bytes).map_err(|e| RpcFail::unread(&e));
    match op {
        Op::Send | Op::Stream | Op::PushSet if blank(body) => Ok(Value::new_object()),
        Op::Send | Op::Stream | Op::PushSet => read(body),
        Op::GetTask | Op::CancelTask | Op::Subscribe => {
            let (path, query) = tail.split_once('?').unwrap_or((tail, ""));
            let path = if proto::rest_v03(path) {
                &path[proto::REST_V03_PREFIX.len()..]
            } else {
                path
            };
            let id = path
                .strip_prefix("/tasks/")
                .and_then(|rest| rest.split([':', '/']).next())
                .filter(|id| !id.is_empty())
                .map(|id| grpc::unpercent(id.as_bytes()))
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
    let mut empty = Value::new_object();
    let mut root;
    let mut built;
    let held = match relay.binding {
        Binding::JsonRpc | Binding::Grpc => {
            root = json::parse(body).map_err(|e| RpcFail::unread(&e))?;
            root.get_mut("params").unwrap_or(&mut empty)
        }
        Binding::Rest => {
            built = rest_params(op, body, tail)?;
            &mut built
        }
    };
    // All target bindings take a bare id. Resource names may have child segments, so prefer the opaque
    // id from the task record to parsing the rewritten name.
    if matches!(op, Op::GetTask | Op::CancelTask | Op::Subscribe)
        && held.get("id").as_str().is_none()
    {
        let id = resolved_task
            .or_else(|| proto::task_reference(held))
            .map(Value::from);
        if let (Some(params), Some(id)) = (held.as_object_mut(), id) {
            params.insert("id", id);
        }
    }
    let mapped = params(op, held, relay.v1, to);
    match to.binding {
        Binding::JsonRpc => {
            let method = method_name(op, to.v1).ok_or_else(never)?;
            Ok(Outbound {
                method: "POST",
                path: String::new(),
                content_type: Some("application/json"),
                body: envelope(rpc_id.unwrap_or("1"), "method", Some(method), &mapped)?,
            })
        }
        Binding::Rest => rest_outbound(op, relay.v1, to.v1, held, &mapped),
        Binding::Grpc => {
            let (name, body) = grpc::request_frame(op, &bytes_of(&mapped)?)?;
            Ok(Outbound {
                method: "POST",
                path: grpc_path(name),
                content_type: Some("application/grpc"),
                body,
            })
        }
    }
}

fn grpc_path(method: &str) -> String {
    let mut path = String::with_capacity(24 + method.len());
    path.push_str("/lf.a2a.v1.A2AService/");
    path.push_str(method);
    path
}

/// `{"jsonrpc":"2.0","id":<id>,<member>:...}`: a request (`member` "method", then `params`) or a response (`member`
/// "result", `method` None).
fn envelope(
    id: &str,
    member: &str,
    method: Option<&str>,
    value: &J<'_>,
) -> Result<Vec<u8>, RpcFail> {
    let mut out = Vec::with_capacity(id.len() + 64);
    out.extend_from_slice(br#"{"jsonrpc":"2.0","id":"#);
    out.extend_from_slice(id.as_bytes());
    out.extend_from_slice(b",\"");
    out.extend_from_slice(member.as_bytes());
    out.extend_from_slice(b"\":");
    if let Some(method) = method {
        sonic_rs::to_writer(&mut out, method)
            .map_err(|e| RpcFail::invalid_params(&e.to_string()))?;
        out.extend_from_slice(br#","params":"#);
    }
    sonic_rs::to_writer(&mut out, value).map_err(|e| RpcFail::invalid_params(&e.to_string()))?;
    out.push(b'}');
    Ok(out)
}

/// The HTTP+JSON route of `op` (A2A 1.0 section 11.3; A2A 0.3.0 section 3.2, under `/v1`): its method, path and
/// body. The task is named by the path; a body is sent only where the route takes one.
fn rest_outbound(
    op: Op,
    source_v1: bool,
    v1: bool,
    held: &Value,
    mapped: &J<'_>,
) -> Result<Outbound, RpcFail> {
    let mut path = String::new();
    if !v1 {
        path.push_str(proto::REST_V03_PREFIX);
    } else if let Some(tenant) = held.get("tenant").filter(|_| source_v1) {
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
    let task = |key: &str| {
        held.get(key)
            .and_then(|id| id.as_str())
            .filter(|id| !id.is_empty())
            .ok_or_else(|| RpcFail::invalid_params("the request names no task"))
    };
    let json = |body: Vec<u8>| (Some("application/json"), body);
    let (method, (content_type, body)) = match op {
        Op::Send => {
            path.push_str("/message:send");
            ("POST", json(bytes_of(mapped)?))
        }
        Op::Stream => {
            path.push_str("/message:stream");
            ("POST", json(bytes_of(mapped)?))
        }
        Op::GetTask => {
            path.push_str("/tasks/");
            push_segment(&mut path, task("id")?);
            if let Some(n) = held.get("historyLength").as_u64() {
                path.push_str("?historyLength=");
                path.push_str(&n.to_string());
            }
            ("GET", (None, Vec::new()))
        }
        Op::CancelTask => {
            path.push_str("/tasks/");
            push_segment(&mut path, task("id")?);
            path.push_str(":cancel");
            let body = match held.get("metadata") {
                Some(metadata) => json(bytes_of(&J::Obj(vec![("metadata", J::Raw(metadata))]))?),
                None => (None, Vec::new()),
            };
            ("POST", body)
        }
        Op::Subscribe => {
            path.push_str("/tasks/");
            push_segment(&mut path, task("id")?);
            path.push_str(":subscribe");
            ("POST", (None, Vec::new()))
        }
        Op::PushSet => {
            path.push_str("/tasks/");
            push_segment(&mut path, task("taskId")?);
            path.push_str("/pushNotificationConfigs");
            ("POST", json(bytes_of(mapped)?))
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

/// Busbar's own push-callback registration for the agent's task `far` ([`crate::push::mirror`]), on the agent's leg.
///
/// # Errors
/// The registration could not be written.
pub(crate) fn mirror(to: Leg, far: &str, callback: &str, token: &str) -> Result<Outbound, Fail> {
    let rpc = to.binding == Binding::JsonRpc;
    let body = crate::push::mirror(
        rpc,
        to.v1 || to.binding == Binding::Grpc,
        far,
        callback,
        token,
    )?;
    match to.binding {
        Binding::JsonRpc => Ok(Outbound {
            method: "POST",
            path: String::new(),
            content_type: Some("application/json"),
            body,
        }),
        Binding::Rest => {
            let mut path = String::new();
            if !to.v1 {
                path.push_str(proto::REST_V03_PREFIX);
            }
            path.push_str("/tasks/");
            push_segment(&mut path, far);
            path.push_str("/pushNotificationConfigs");
            Ok(Outbound {
                method: "POST",
                path,
                content_type: Some("application/json"),
                body,
            })
        }
        Binding::Grpc => {
            let (name, body) =
                grpc::request_frame(Op::PushSet, &body).map_err(|_| Fail::unsupported())?;
            Ok(Outbound {
                method: "POST",
                path: grpc_path(name),
                content_type: Some("application/grpc"),
                body,
            })
        }
    }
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

/// An HTTP+JSON error (`google.rpc.Status` as JSON, A2A 1.0 section 11.6) at `status`, as the A2A error its
/// `ErrorInfo.reason` names; one that names none is a refusal at the agent's status.
fn rest_error(root: &Value, status: u16) -> RpcFail {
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

/// The gRPC status and message in a head or trailers piece (`grpc-status`, `grpc-message` percent-decoded).
fn grpc_status(bytes: &[u8]) -> GrpcStatus {
    let mut code = None;
    let mut message = String::new();
    let mut details = None;
    let mut duplicate_details = false;
    for rec in Records::new(bytes).flatten() {
        if rec.tag != generic::PAIR {
            continue;
        }
        if let Ok((name, value)) = rec.pair() {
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
            } else if name.eq_ignore_ascii_case("grpc-message") {
                message = grpc::unpercent(value);
            } else if name.eq_ignore_ascii_case("grpc-status-details-bin") {
                duplicate_details |= details.replace(value).is_some();
            }
        }
    }
    code.map_or(GrpcStatus::Missing, |code| {
        GrpcStatus::Present(grpc::status_fail(
            code,
            &message,
            details.filter(|_| !duplicate_details),
        ))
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
        content_type: &'static str,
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
    stream: bool,
    held: Vec<u8>,
    searched: usize,
    grpc: GrpcStatus,
    over: bool,
    output: Option<Output>,
}

#[derive(Debug, Default)]
pub(crate) struct Output {
    pub(crate) bytes: Vec<u8>,
    pub(crate) unread: bool,
}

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
            stream: false,
            held: Vec::new(),
            searched: 0,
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
            let mut searched = self.searched;
            while let Some(len) = crate::session::event_len(&self.held[done..], searched) {
                if let Some(data) = sse_data(&self.held[done..done + len]) {
                    let event = self.read_event(&data);
                    events.push(event);
                }
                done += len;
                searched = 0;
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
                status: fail.http,
                content_type: "application/json",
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
            content_type: "application/json",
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
                if !(200..300).contains(&status) || root.get("error").is_some_and(Value::is_object)
                {
                    return Err(ReadFailure::Error(rest_error(root, status)));
                }
                Ok(root)
            }
        }
    }

    fn project(&mut self, read: Result<(Payload, &Value), &ReadFailure>) {
        if let Some(output) = &mut self.output {
            let facts = match read {
                Ok((kind, inner)) => output_answer(kind, inner),
                Err(ReadFailure::Error(fail)) => crate::output::Answer::Error {
                    code: fail.code,
                    message: &fail.message,
                },
                Err(ReadFailure::Unread(_)) => crate::output::Answer::Unread,
            };
            output.unread |= facts.unread();
            if facts.write(&mut output.bytes).is_err() {
                output.unread = true;
            }
        }
    }

    /// One answer in the relay form, preserving its classified failure until the caller binding renders it.
    fn render(&mut self, read: Result<&Value, ReadFailure>) -> Result<Vec<u8>, RpcFail> {
        let read = read
            .and_then(|value| payload_of(self.op, self.from, value).map_err(ReadFailure::Unread));
        self.project(read.as_ref().copied());
        let (kind, inner) = read.map_err(ReadFailure::into_rpc)?;
        let mapped = answer_payload(self.op, kind, inner, self.to.v1);
        match self.to.binding {
            Binding::JsonRpc | Binding::Grpc => envelope(&self.id, "result", None, &mapped),
            Binding::Rest => bytes_of(&mapped),
        }
        .map_err(|fail| grpc::invalid_answer(&fail.message))
    }

    fn error_body(&self, fail: &RpcFail) -> Vec<u8> {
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
    for line in event.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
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
    data.filter(|data| !blank(data))
}

#[cfg(test)]
#[path = "tests/leg_tests.rs"]
mod leg_tests;

#[cfg(test)]
mod ir_mapping_tests {
    use super::{bytes_of, message};
    use crate::{ir, json};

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
    let kind = value.get("kind").as_str();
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
    match value.get("parts").and_then(Value::as_array) {
        Some(parts) => parts.iter().map(output_part).collect(),
        None => vec![crate::output::Part::Unread],
    }
}

fn output_message(value: &Value) -> crate::output::Message<'_> {
    crate::output::Message {
        parts: output_parts(value),
    }
}

fn output_artifact(value: &Value) -> crate::output::Artifact<'_> {
    crate::output::Artifact {
        name: value.get("name").as_str(),
        description: value.get("description").as_str(),
        parts: output_parts(value),
    }
}

/// Both versions' envelopes converge here; the output serializer only sees semantic IR.
fn output_answer(kind: Payload, value: &Value) -> crate::output::Answer<'_> {
    use crate::output::Answer;
    if matches!(kind, Payload::Task)
        && ["history", "artifacts"]
            .iter()
            .any(|name| value.get(*name).is_some_and(|v| !v.is_array()))
    {
        return Answer::Unread;
    }
    let status = value.get("status");
    let message = status.and_then(|s| s.get("message")).map(output_message);
    let state = status
        .and_then(|s| s.get("state"))
        .and_then(Value::as_str)
        .and_then(task::state_word);
    match kind {
        Payload::Message => Answer::Message {
            message: output_message(value),
        },
        Payload::Task if state.is_none() => Answer::Unread,
        Payload::StatusUpdate if state.is_none() => Answer::Unread,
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
