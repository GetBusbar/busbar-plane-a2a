// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The A2A protocol layer, pure: which operation a request is (v0.3 and v1.0 spellings, over JSON-RPC and
//! HTTP+JSON), which agent and task it names, and what an A2A error looks like on the wire. No host, no records.

use serde::Serialize;
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Object, Value};

use crate::json;

/// The `@type` of the detail entry an A2A error carries: `google.rpc.ErrorInfo`.
pub(crate) const ERROR_INFO_TYPE: &str = "type.googleapis.com/google.rpc.ErrorInfo";
/// The `ErrorInfo.domain` every A2A error is reported under.
pub(crate) const ERROR_INFO_DOMAIN: &str = "a2a-protocol.org";

pub(crate) use crate::ir::{Op, RpcFail, CODE_REFUSED};

/// The complete major component of a dotted numeric A2A version.
pub(crate) fn version_major(version: &[u8]) -> Option<&[u8]> {
    let mut parts = version.trim_ascii().split(|&b| b == b'.');
    let major = parts.next()?;
    let numeric = |part: &[u8]| !part.is_empty() && part.iter().all(u8::is_ascii_digit);
    (numeric(major) && parts.all(numeric)).then_some(major)
}

/// Which wire the request came in on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Binding {
    #[default]
    JsonRpc,
    Rest,
    Grpc,
}

/// A request, understood.
#[derive(Debug, Clone)]
pub(crate) struct Parsed {
    pub op: Op,
    /// The task the request names (by id, resource name, or a message continuing one).
    pub task: Option<String>,
    /// The JSON-RPC `id` to echo (None on HTTP+JSON).
    pub rpc_id: Option<Value>,
}

pub(crate) use crate::dialect::operation as op_of;

/// The task a resource name (`tasks/<id>` or `tasks/<id>/pushNotificationConfigs/<c>`) names.
pub(crate) fn task_of_name(name: &str) -> Option<&str> {
    let rest = name.strip_prefix("tasks/")?;
    let id = rest.split('/').next().unwrap_or("");
    (!id.is_empty()).then_some(id)
}

/// A task reference in request params. A string `id` takes precedence over a resource `name`.
pub(crate) fn task_reference(params: &Value) -> Option<&str> {
    params.get("id").and_then(|v| v.as_str()).or_else(|| {
        params
            .get("name")
            .and_then(|v| v.as_str())
            .and_then(task_of_name)
    })
}

/// The task a send or stream continues. All protocol containers must agree on the task or its
/// absence. Only the canonical direct `message.taskId` names a task.
pub(crate) fn message_task(root: &Value, rpc: bool) -> Result<Option<&str>, &'static str> {
    if rpc {
        agreed_message_task(json::members(root, "params").map(message_params_task))
    } else {
        message_params_task(root)
    }
}

fn message_params_task(params: &Value) -> Result<Option<&str>, &'static str> {
    agreed_message_task(json::members(params, "message").map(message_selector))
}

fn message_selector(message: &Value) -> Result<Option<&str>, &'static str> {
    let tasks = message
        .as_object()
        .into_iter()
        .flat_map(Object::iter)
        .filter_map(|(key, value)| match key {
            "taskId" => Some(Ok(value.as_str())),
            "task_id" => Some(Err("use message.taskId to select a task")),
            _ => None,
        });
    agreed_message_task(tasks)
}

fn agreed_message_task<'a>(
    mut tasks: impl Iterator<Item = Result<Option<&'a str>, &'static str>>,
) -> Result<Option<&'a str>, &'static str> {
    let task = tasks.next().transpose()?.flatten();
    for candidate in tasks {
        if candidate? != task {
            return Err("the message task selectors disagree");
        }
    }
    Ok(task)
}

/// Understand one JSON-RPC request, `root` being its body as read ([`crate::json::parse`]).
///
/// # Errors
/// -32600 for a body that is not a JSON-RPC 2.0 request, -32601 for an unknown method, -32602 for a task verb
/// with no task or an ambiguous message task selector. Errors echo a valid request `id`.
pub(crate) fn parse_rpc(root: &Value) -> Result<Parsed, RpcFail> {
    parse_rpc_with(root, |_| None)
}

/// Check the capability of a recognized operation after validating its envelope and before reading its params.
pub(crate) fn parse_rpc_with(
    root: &Value,
    unsupported: impl FnOnce(Op) -> Option<RpcFail>,
) -> Result<Parsed, RpcFail> {
    if !root.is_object() {
        return Err(RpcFail::invalid_request("a JSON-RPC request is one object"));
    }
    let id = root.get("id");
    if id.is_some_and(|id| id.as_str().is_none() && !id.is_number() && !id.is_null()) {
        return Err(RpcFail::invalid_request(
            "the request id must be a string, number, or null",
        ));
    }
    let mut methods = json::members(root, "method");
    let method = methods.next();
    if methods.next().is_some() {
        let id = id.filter(|_| json::members(root, "id").nth(1).is_none());
        return Err(RpcFail::invalid_request("the request repeats method").with_id(id.cloned()));
    }
    let id = id.cloned();
    if root.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        return Err(RpcFail::invalid_request("the jsonrpc version must be 2.0").with_id(id));
    }
    let Some(method) = method.and_then(|method| method.as_str()) else {
        return Err(RpcFail::invalid_request("the request names no method").with_id(id));
    };
    let Some(op) = op_of(method) else {
        return Err(RpcFail::method_not_found(method).with_id(id));
    };
    if let Some(fail) = unsupported(op) {
        return Err(fail.with_id(id));
    }
    let params = root.get("params");
    // A push-config verb names its task as `taskId` (v1.0, and v0.3's `set`), where `id` is the config's own id;
    // v0.3's `get`/`list`/`delete` name it as `id`. Every other task verb names it as `id` or a resource name.
    // A present `taskId` is the only answer: an empty one names no task (never the config's `id`).
    let task = if op.needs_task() {
        params.and_then(|p| {
            let task_id = p.get("taskId").filter(|_| op.is_push_config());
            let task = match task_id {
                Some(v) => v.as_str().filter(|s| !s.is_empty()),
                None => task_reference(p),
            };
            task.map(str::to_owned)
        })
    } else if op.creates_task() {
        message_task(root, true)
            .map_err(|detail| RpcFail::invalid_params(detail).with_id(id.clone()))?
            .map(str::to_owned)
    } else {
        None
    };
    if op.needs_task() && task.is_none() {
        return Err(RpcFail::invalid_params(
            "the request names no task (params.id, params.name, or params.taskId on a push-config verb)",
        )
        .with_id(id));
    }
    Ok(Parsed {
        op,
        task,
        rpc_id: id,
    })
}

pub(crate) use crate::dialect::{rest_v03, REST_V03_PREFIX};

/// Parse one HTTP+JSON request: `rest` is the path after the mount (and agent), without its query. A2A 0.3.0's
/// spelling of each route (under [`REST_V03_PREFIX`], its authenticated card at `/v1/card`) is the same operation.
///
/// # Errors
/// 404 `METHOD_NOT_FOUND` for a route the binding does not have.
pub(crate) fn parse_rest(method: &str, rest: &str) -> Result<Parsed, RpcFail> {
    let no_route = || RpcFail::method_not_found(&format!("{method} {rest}"));
    let rest = if rest_v03(rest) {
        if method == "GET" && rest == "/v1/card" {
            return Ok(Parsed {
                op: Op::ExtendedCard,
                task: None,
                rpc_id: None,
            });
        }
        &rest[REST_V03_PREFIX.len()..]
    } else {
        rest
    };
    let done = |op: Op, task: Option<&str>| {
        Ok(Parsed {
            op,
            task: task.map(str::to_owned),
            rpc_id: None,
        })
    };
    match (method, rest) {
        ("POST", "/message:send") => return done(Op::Send, None),
        ("POST", "/message:stream") => return done(Op::Stream, None),
        ("GET", "/tasks") => return done(Op::ListTasks, None),
        ("GET", "/extendedAgentCard") => return done(Op::ExtendedCard, None),
        _ => {}
    }
    let Some(under) = rest.strip_prefix("/tasks/") else {
        return Err(no_route());
    };
    let (segment, sub) = under.split_once('/').unwrap_or((under, ""));
    if sub.is_empty() {
        if let Some(id) = segment.strip_suffix(":cancel").filter(|_| method == "POST") {
            return nonempty(id)
                .map_or_else(|| Err(no_route()), |id| done(Op::CancelTask, Some(id)));
        }
        if let Some(id) = segment
            .strip_suffix(":subscribe")
            .filter(|_| matches!(method, "GET" | "POST"))
        {
            return nonempty(id)
                .map_or_else(|| Err(no_route()), |id| done(Op::Subscribe, Some(id)));
        }
        if method == "GET" && !segment.contains(':') {
            return nonempty(segment)
                .map_or_else(|| Err(no_route()), |id| done(Op::GetTask, Some(id)));
        }
        return Err(no_route());
    }
    let Some(id) = nonempty(segment) else {
        return Err(no_route());
    };
    if sub == "pushNotificationConfigs" {
        return match method {
            "POST" => done(Op::PushSet, Some(id)),
            "GET" => done(Op::PushList, Some(id)),
            _ => Err(no_route()),
        };
    }
    match sub.strip_prefix("pushNotificationConfigs/") {
        Some(config) if nonempty(config).is_some() && !config.contains('/') => match method {
            "GET" => done(Op::PushGet, Some(id)),
            "DELETE" => done(Op::PushDelete, Some(id)),
            _ => Err(no_route()),
        },
        _ => Err(no_route()),
    }
}

fn nonempty(s: &str) -> Option<&str> {
    (!s.is_empty()).then_some(s)
}

/// Where a request path points: the agent it names and what follows the mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Located<'a> {
    pub agent: Option<&'a str>,
    /// Starts with `/` or is empty.
    pub rest: &'a str,
}

/// Locate `path` under the plane's mount: `/a2a/agents/{agent}[/...]` names one agent, any other `/a2a[/...]`
/// none; a path outside the mount is neither.
pub(crate) fn locate(path: &str) -> Located<'_> {
    let rest = path
        .strip_prefix("/a2a")
        .filter(|rest| rest.is_empty() || rest.starts_with('/'))
        .unwrap_or("");
    let named = rest.strip_prefix("/agents/").and_then(|under| {
        let id = nonempty(under.split('/').next().unwrap_or(""))?;
        Some(Located {
            agent: Some(id),
            rest: &under[id.len()..],
        })
    });
    named.unwrap_or(Located { agent: None, rest })
}

/// The body of an error in the binding's own shape.
///
/// Rendered from typed structs, never from a `sonic_rs::json!` object: an owned `sonic_rs::Value` object is
/// a hash map, so its member order changes from one render to the next, and two refusals that must read the
/// same (a foreign task and an absent one, `AUTH-SCOPE-003`) would differ on the wire in member order alone.
/// A struct serializes its fields in declaration order, every time.
/// A2A 0.3 HTTP+JSON error payload for `TaskNotCancelableError` (`-32002`): names the A2A 0.3
/// error type string so 0.3 REST clients (which do not map bare HTTP 409 by status code) decode
/// `-32002`, while A2A 1.0 HTTP+JSON keeps `google.rpc.Status`.
pub(crate) fn rest03_task_not_cancelable_body(fail: &RpcFail) -> Vec<u8> {
    #[derive(Serialize)]
    struct Rest03Error<'a> {
        error: &'static str,
        message: &'a str,
    }
    sonic_rs::to_vec(&Rest03Error {
        error: "TaskNotCancelableError",
        message: fail.message.as_str(),
    })
    .unwrap_or_default()
}

pub(crate) fn error_body(binding: Binding, id: Option<&Value>, fail: &RpcFail) -> Vec<u8> {
    let detail = [ErrorInfo {
        kind: ERROR_INFO_TYPE,
        reason: fail.reason,
        domain: ERROR_INFO_DOMAIN,
    }];
    let message = fail.message.as_str();
    let rendered = match binding {
        Binding::JsonRpc => {
            let null = Value::default();
            sonic_rs::to_vec(&RpcErrorBody {
                jsonrpc: "2.0",
                id: id.unwrap_or(&null),
                error: RpcError {
                    code: fail.code,
                    message,
                    data: detail,
                },
            })
        }
        Binding::Grpc => return Vec::new(),
        Binding::Rest => return rest_body(fail, None),
    };
    rendered.unwrap_or_default()
}

/// [`error_body`] of a refusal that ended busbar's task `ours`: the body names the task as a
/// `google.rpc.ResourceInfo` in the error's details (JSON-RPC's `data`, HTTP+JSON's `details`).
pub(crate) fn error_body_about(
    binding: Binding,
    id: Option<&Value>,
    fail: &RpcFail,
    ours: &str,
) -> Vec<u8> {
    match binding {
        Binding::Rest => rest_body(fail, Some(ours)),
        Binding::JsonRpc | Binding::Grpc => {
            crate::task::about(&error_body(binding, id, fail), ours)
        }
    }
}

/// An HTTP+JSON error body (AIP-193, A2A 1.0 section 11.6): the status, the code word and the text. Its
/// details are decided here, once: a `google.rpc.ErrorInfo` only for an A2A-specific error, -32001..-32009
/// (never for the gateway's own refusal nor a JSON-RPC parse/request/params/internal error), then the `google.rpc.ResourceInfo` of the task `ours` when a refusal ended one.
fn rest_body(fail: &RpcFail, ours: Option<&str>) -> Vec<u8> {
    let mut details = Vec::new();
    if fail.is_a2a_error() {
        details.push(Detail::Error(ErrorInfo {
            kind: ERROR_INFO_TYPE,
            reason: fail.reason,
            domain: ERROR_INFO_DOMAIN,
        }));
    }
    if let Some(name) = ours {
        details.push(Detail::Task(ResourceInfo {
            kind: RESOURCE_INFO_TYPE,
            resource_type: crate::task::RESOURCE_TYPE,
            resource_name: name,
            description: crate::task::ABOUT_TASK,
        }));
    }
    sonic_rs::to_vec(&RestErrorBody {
        error: RestError {
            code: fail.http,
            status: match fail.code {
                // A2A 1.0 section 5.4 gives these errors distinct RPC words even when they share HTTP 400.
                -32002 | -32007 | -32008 => "FAILED_PRECONDITION",
                -32003 | -32004 | -32009 => "UNIMPLEMENTED",
                _ => status_word(fail.http),
            },
            message: fail.message.as_str(),
            details,
        },
    })
    .unwrap_or_default()
}

/// The `@type` of the detail entry that names the task a refusal ended: `google.rpc.ResourceInfo`.
const RESOURCE_INFO_TYPE: &str = "type.googleapis.com/google.rpc.ResourceInfo";

/// One entry of an HTTP+JSON error's `details`.
#[derive(Serialize)]
#[serde(untagged)]
enum Detail<'a> {
    Error(ErrorInfo),
    Task(ResourceInfo<'a>),
}

/// The `google.rpc.ResourceInfo` detail entry naming busbar's task.
#[derive(Serialize)]
struct ResourceInfo<'a> {
    #[serde(rename = "@type")]
    kind: &'static str,
    #[serde(rename = "resourceType")]
    resource_type: &'static str,
    #[serde(rename = "resourceName")]
    resource_name: &'a str,
    description: &'static str,
}

/// The `google.rpc.ErrorInfo` detail entry an A2A error carries.
#[derive(Serialize)]
struct ErrorInfo {
    #[serde(rename = "@type")]
    kind: &'static str,
    reason: &'static str,
    domain: &'static str,
}

/// A JSON-RPC 2.0 error response.
#[derive(Serialize)]
struct RpcErrorBody<'a> {
    jsonrpc: &'static str,
    id: &'a Value,
    error: RpcError<'a>,
}

/// The `error` member of a JSON-RPC 2.0 error response.
#[derive(Serialize)]
struct RpcError<'a> {
    code: i64,
    message: &'a str,
    data: [ErrorInfo; 1],
}

/// An HTTP+JSON error body (`google.rpc.Status` in its JSON form).
#[derive(Serialize)]
struct RestErrorBody<'a> {
    error: RestError<'a>,
}

/// The `error` member of an HTTP+JSON error body.
#[derive(Serialize)]
struct RestError<'a> {
    code: u16,
    status: &'static str,
    message: &'a str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    details: Vec<Detail<'a>>,
}

/// The `google.rpc.Code` word for an HTTP status.
const fn status_word(http: u16) -> &'static str {
    match http {
        400 => "INVALID_ARGUMENT",
        401 => "UNAUTHENTICATED",
        403 => "PERMISSION_DENIED",
        404 => "NOT_FOUND",
        // ContentTypeNotSupported's gRPC status (A2A v1.0 section 5.4).
        415 => "INVALID_ARGUMENT",
        429 => "RESOURCE_EXHAUSTED",
        503 => "UNAVAILABLE",
        _ => "INTERNAL",
    }
}

/// Check explicit part media on the gateway's own send routes. Named agent routes publish the agent's modes.
pub(crate) fn check_part_media(params: &Value, v1: bool) -> Result<(), RpcFail> {
    let parts = params
        .get("message")
        .and_then(|m| m.get("parts"))
        .and_then(|p| p.as_array());
    for part in parts.into_iter().flat_map(|p| p.iter()) {
        let media = if v1 {
            part.get("mediaType").or_else(|| part.get("media_type"))
        } else {
            part.get("file").and_then(|file| file.get("mimeType"))
        };
        if let Some(media) = media.and_then(|m| m.as_str()).filter(|m| !m.is_empty()) {
            let essence = media.split(';').next().unwrap_or_default().trim();
            if !crate::card::INPUT_MODES
                .iter()
                .any(|mode| essence.eq_ignore_ascii_case(mode))
            {
                return Err(RpcFail::unsupported_part_media(media));
            }
        }
    }
    Ok(())
}

/// A `content-type` value names a JSON body: `application/json` or `application/a2a+json`, any parameters
/// (`; charset=utf-8`) aside, in any case.
pub(crate) fn json_media(value: &[u8]) -> bool {
    let media = value
        .split(|&b| b == b';')
        .next()
        .unwrap_or_default()
        .trim_ascii();
    media.eq_ignore_ascii_case(b"application/json")
        || media.eq_ignore_ascii_case(b"application/a2a+json")
}

/// The HTTP status busbar answers `fail` with to a caller on `binding`. On JSON-RPC an A2A or JSON-RPC error is a
/// served JSON-RPC response: `200`, the error object as the body. A2A 1.0 section 9.5 binds the error to the JSON-RPC
/// 2.0 error object, not to an HTTP status, and the A2A SDKs answer it `200` (their JSON-RPC clients raise on any
/// other status before they read the error, so `TaskNotFound` would reach them as a bare HTTP failure; a2aproject
/// ACTS JSONRPC-ERR-001..003, CORE-ERR-008). Busbar's own refusals ([`CODE_REFUSED`]) keep their status, so a client
/// still tells a refusal from a served call by it. HTTP+JSON and gRPC answer the error's own status.
pub(crate) fn answer_status(binding: Binding, fail: &RpcFail) -> u16 {
    if binding == Binding::JsonRpc && fail.code != CODE_REFUSED {
        200
    } else {
        fail.http
    }
}
