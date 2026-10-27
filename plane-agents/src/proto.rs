// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Pure A2A request classification (v0.3/v1.0 over JSON-RPC and HTTP+JSON), path routing, and wire error formatting.

use serde::Serialize;

use crate::json::{self, Object, Value};

pub(crate) const ERROR_INFO_TYPE: &str = "type.googleapis.com/google.rpc.ErrorInfo";
pub(crate) const ERROR_INFO_DOMAIN: &str = "a2a-protocol.org";

pub(crate) use crate::ir::{Op, RpcFail, CODE_REFUSED};

pub(crate) fn version_major(version: &[u8]) -> Option<&[u8]> {
    let mut parts = version.trim_ascii().split(|&b| b == b'.');
    let major = parts.next()?;
    let numeric = |part: &[u8]| !part.is_empty() && part.iter().all(u8::is_ascii_digit);
    (numeric(major) && parts.all(numeric)).then_some(major)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Binding {
    #[default]
    JsonRpc,
    Rest,
    Grpc,
}

#[derive(Debug, Clone)]
pub(crate) struct Parsed {
    pub op: Op,
    pub task: Option<String>,
    pub rpc_id: Option<Value>,
}

pub(crate) use crate::dialect::operation as op_of;

pub(crate) fn task_of_name(name: &str) -> Option<&str> {
    let rest = name.strip_prefix("tasks/")?;
    let id = rest.split('/').next().unwrap_or("");
    (!id.is_empty()).then_some(id)
}

pub(crate) fn task_reference(params: &Value) -> Option<&str> {
    params
        .get("id")
        .and_then(|v| v.as_str())
        .or_else(|| task_name(params))
}

fn task_name(params: &Value) -> Option<&str> {
    params
        .get("name")
        .and_then(|v| v.as_str())
        .and_then(task_of_name)
}

// All duplicate containers must agree on the selected task (or absence); only `message.taskId` is valid.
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

// The agent reads the same member, perhaps more leniently: a value or a spelling this reader would pass over could
// still select a task there, one whose owner was never looked up.
fn message_selector(message: &Value) -> Result<Option<&str>, &'static str> {
    let tasks = message
        .as_object()
        .into_iter()
        .flat_map(Object::iter)
        .filter_map(|(key, value)| match (key, value) {
            ("taskId", Value::Null) => Some(Ok(None)),
            // ProtoJSON printers that emit defaults state an unset id as "".
            ("taskId", Value::String(id)) => {
                Some(Ok(Some(id.as_str()).filter(|id| !id.is_empty())))
            }
            ("taskId", _) => Some(Err("message.taskId must be a string")),
            _ if folds_to_task_id(key) => Some(Err("use message.taskId to select a task")),
            _ => None,
        });
    agreed_message_task(tasks)
}

// Whether a case-insensitive reader takes `key` for `taskId` or `task_id`. Such readers (Go's `encoding/json`) fold by
// Unicode simple folding, under which U+017F is an `s` and U+212A a `k`.
fn folds_to_task_id(key: &str) -> bool {
    let folded = |word: &str| {
        let mut letters = key.chars().map(|c| match c {
            '\u{17f}' => 's',
            '\u{212a}' => 'k',
            c => c.to_ascii_lowercase(),
        });
        word.chars().all(|c| letters.next() == Some(c)) && letters.next().is_none()
    };
    folded("taskid") || folded("task_id")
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

pub(crate) const REPEATED: &str = "the request repeats a member name";

pub(crate) fn parse_rpc(root: &Value) -> Result<Parsed, RpcFail> {
    parse_rpc_with(root, |_| None)
}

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
    // Hooks and rewrites read one `params`; a repeat would reach the agent unread.
    if json::members(root, "params").nth(1).is_some() {
        return Err(RpcFail::invalid_params("the request repeats params").with_id(id));
    }
    let params = root.get("params");
    // A push-config verb names its task as `taskId` (v1.0, and v0.3's `set`), where `id` is the config's own id;
    // v0.3's `get`/`list`/`delete` name it as `id`. Every other task verb names it as `id` or a resource name.
    // A present `taskId` is the only answer: an empty one names no task (never the config's `id`, which on a v1.0
    // verb is never read as a task at all).
    let task = if op.needs_task() {
        params.and_then(|p| {
            let task_id = p.get("taskId").filter(|_| op.is_push_config());
            let task = match task_id {
                Some(v) => v.as_str().filter(|s| !s.is_empty()),
                None if op.is_push_config() && !method.contains('/') => task_name(p),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Located<'a> {
    pub agent: Option<&'a str>,
    pub rest: &'a str,
}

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

// A2A 0.3 REST clients decode `-32002` from the error type string rather than HTTP 409 alone.
pub(crate) fn rest03_task_not_cancelable_body(fail: &RpcFail) -> Vec<u8> {
    #[derive(Serialize)]
    struct Rest03Error<'a> {
        error: &'static str,
        message: &'a str,
    }
    busbar_plugin_sdk::json::to_vec(&Rest03Error {
        error: "TaskNotCancelableError",
        message: fail.message.as_str(),
    })
    .unwrap_or_default()
}

// Rendered via typed structs (never dynamic JSON maps) so wire field order is deterministic
// and indistinguishable between foreign-task and absent-task refusals.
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
            busbar_plugin_sdk::json::to_vec(&RpcErrorBody {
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

pub(crate) fn error_body_about(
    binding: Binding,
    id: Option<&Value>,
    fail: &RpcFail,
    ours: &str,
) -> Vec<u8> {
    match binding {
        Binding::Rest => rest_body(fail, Some(ours)),
        Binding::Grpc => Vec::new(),
        Binding::JsonRpc => {
            let null = Value::default();
            let data = [
                SortedDetail::Error(SortedErrorInfo {
                    kind: ERROR_INFO_TYPE,
                    domain: ERROR_INFO_DOMAIN,
                    reason: fail.reason,
                }),
                SortedDetail::Task(SortedResourceInfo {
                    kind: RESOURCE_INFO_TYPE,
                    description: crate::task::ABOUT_TASK,
                    resource_name: ours,
                    resource_type: crate::task::RESOURCE_TYPE,
                }),
            ];
            busbar_plugin_sdk::json::to_vec(&RpcErrorBodyAbout {
                error: RpcErrorAbout {
                    code: fail.code,
                    data,
                    message: fail.message.as_str(),
                },
                id: id.unwrap_or(&null),
                jsonrpc: "2.0",
            })
            .unwrap_or_default()
        }
    }
}

// AIP-193 / A2A 1.0 §11.6: include `ErrorInfo` only for A2A-specific errors (-32001..-32009).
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
    busbar_plugin_sdk::json::to_vec(&RestErrorBody {
        error: RestError {
            code: fail.http,
            status: match fail.code {
                // A2A 1.0 §5.4 assigns distinct RPC statuses even when HTTP status is 400.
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

const RESOURCE_INFO_TYPE: &str = "type.googleapis.com/google.rpc.ResourceInfo";

#[derive(Serialize)]
#[serde(untagged)]
enum Detail<'a> {
    Error(ErrorInfo),
    Task(ResourceInfo<'a>),
}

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

#[derive(Serialize)]
struct ErrorInfo {
    #[serde(rename = "@type")]
    kind: &'static str,
    reason: &'static str,
    domain: &'static str,
}

#[derive(Serialize)]
struct RpcErrorBody<'a> {
    jsonrpc: &'static str,
    id: &'a Value,
    error: RpcError<'a>,
}

#[derive(Serialize)]
struct RpcError<'a> {
    code: i64,
    message: &'a str,
    data: [ErrorInfo; 1],
}

#[derive(Serialize)]
#[serde(untagged)]
enum SortedDetail<'a> {
    Error(SortedErrorInfo),
    Task(SortedResourceInfo<'a>),
}

#[derive(Serialize)]
struct SortedErrorInfo {
    #[serde(rename = "@type")]
    kind: &'static str,
    domain: &'static str,
    reason: &'static str,
}

#[derive(Serialize)]
struct SortedResourceInfo<'a> {
    #[serde(rename = "@type")]
    kind: &'static str,
    description: &'static str,
    #[serde(rename = "resourceName")]
    resource_name: &'a str,
    #[serde(rename = "resourceType")]
    resource_type: &'static str,
}

#[derive(Serialize)]
struct RpcErrorBodyAbout<'a> {
    error: RpcErrorAbout<'a>,
    id: &'a Value,
    jsonrpc: &'static str,
}

#[derive(Serialize)]
struct RpcErrorAbout<'a> {
    code: i64,
    data: [SortedDetail<'a>; 2],
    message: &'a str,
}

#[derive(Serialize)]
struct RestErrorBody<'a> {
    error: RestError<'a>,
}

#[derive(Serialize)]
struct RestError<'a> {
    code: u16,
    status: &'static str,
    message: &'a str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    details: Vec<Detail<'a>>,
}

const fn status_word(http: u16) -> &'static str {
    match http {
        400 => "INVALID_ARGUMENT",
        401 => "UNAUTHENTICATED",
        403 => "PERMISSION_DENIED",
        404 => "NOT_FOUND",
        // ContentTypeNotSupported maps to INVALID_ARGUMENT per A2A 1.0 §5.4.
        415 => "INVALID_ARGUMENT",
        429 => "RESOURCE_EXHAUSTED",
        503 => "UNAVAILABLE",
        _ => "INTERNAL",
    }
}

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

pub(crate) fn json_media(value: &[u8]) -> bool {
    let media = value
        .split(|&b| b == b';')
        .next()
        .unwrap_or_default()
        .trim_ascii();
    media.eq_ignore_ascii_case(b"application/json")
        || media.eq_ignore_ascii_case(b"application/a2a+json")
}

// A2A 1.0 §9.5: JSON-RPC protocol errors return HTTP 200 (SDK clients raise on non-200 before parsing the error object);
// Busbar gateway refusals (`CODE_REFUSED`) preserve their HTTP status.
pub(crate) fn answer_status(binding: Binding, fail: &RpcFail) -> u16 {
    if binding == Binding::JsonRpc && fail.code != CODE_REFUSED {
        200
    } else {
        fail.http
    }
}
