// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The A2A protocol layer, pure: which operation a request is (v0.3 and v1.0 spellings, over JSON-RPC and
//! HTTP+JSON), which agent and task it names, and what an A2A error looks like on the wire. No host, no records.

use serde::Serialize;
use sonic_rs::{JsonValueTrait, Value};

use crate::json;

/// The `@type` of the detail entry an A2A error carries: `google.rpc.ErrorInfo`.
pub(crate) const ERROR_INFO_TYPE: &str = "type.googleapis.com/google.rpc.ErrorInfo";
/// The `ErrorInfo.domain` every A2A error is reported under.
pub(crate) const ERROR_INFO_DOMAIN: &str = "a2a-protocol.org";

/// The JSON-RPC code of a refusal (a core decision, or the plane's own refusal at an HTTP status): JSON-RPC's
/// implementation-defined server error.
pub(crate) const CODE_REFUSED: i64 = -32000;

/// One A2A operation, spelling-independent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Op {
    #[default]
    Send,
    Stream,
    GetTask,
    ListTasks,
    CancelTask,
    Subscribe,
    PushSet,
    PushGet,
    PushList,
    PushDelete,
    ExtendedCard,
    /// The public card (not a protocol method: a GET of the discovery path).
    Card,
}

impl Op {
    /// The operation names one existing task (its record says which agent holds it).
    pub(crate) const fn needs_task(self) -> bool {
        matches!(
            self,
            Op::GetTask
                | Op::CancelTask
                | Op::Subscribe
                | Op::PushSet
                | Op::PushGet
                | Op::PushList
                | Op::PushDelete
        )
    }

    /// A push-notification config verb (its task may be named `taskId`, beside the config's own `id`).
    pub(crate) const fn is_push_config(self) -> bool {
        matches!(
            self,
            Op::PushSet | Op::PushGet | Op::PushList | Op::PushDelete
        )
    }

    /// The answer is a stream of events.
    pub(crate) const fn streams(self) -> bool {
        matches!(self, Op::Stream | Op::Subscribe)
    }

    /// The response may create a task whose id the plane records (Send, Stream).
    pub(crate) const fn creates_task(self) -> bool {
        matches!(self, Op::Send | Op::Stream)
    }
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

/// A refusal in A2A's own vocabulary: JSON-RPC code, `ErrorInfo.reason`, HTTP status, text.
#[derive(Debug, Clone)]
pub(crate) struct RpcFail {
    pub code: i64,
    pub reason: &'static str,
    pub message: String,
    pub http: u16,
    pub id: Option<Value>,
}

impl RpcFail {
    fn new(code: i64, reason: &'static str, http: u16, message: impl Into<String>) -> Self {
        RpcFail {
            code,
            reason,
            message: message.into(),
            http,
            id: None,
        }
    }
    pub(crate) fn with_id(mut self, id: Option<Value>) -> Self {
        self.id = id;
        self
    }
    pub(crate) fn parse_error(detail: &str) -> Self {
        Self::new(
            -32700,
            "PARSE_ERROR",
            400,
            format!("the request is not valid JSON: {detail}"),
        )
    }
    /// A request body [`json::parse`] did not read: a parse error, naming the nesting bound when that is why.
    pub(crate) fn unread(why: &json::Unread) -> Self {
        match why {
            json::Unread::TooDeep => Self::new(
                -32700,
                "PARSE_ERROR",
                400,
                format!(
                    "the request nests JSON deeper than {} levels",
                    json::MAX_JSON_DEPTH
                ),
            ),
            json::Unread::Invalid(e) => Self::parse_error(&e.to_string()),
        }
    }
    pub(crate) fn invalid_request(detail: &str) -> Self {
        Self::new(-32600, "INVALID_REQUEST", 400, detail)
    }
    pub(crate) fn method_not_found(method: &str) -> Self {
        Self::new(
            -32601,
            "METHOD_NOT_FOUND",
            404,
            format!("no such method: {method}"),
        )
    }
    pub(crate) fn invalid_params(detail: &str) -> Self {
        Self::new(-32602, "INVALID_PARAMS", 400, detail)
    }
    pub(crate) fn task_not_found(task: &str) -> Self {
        Self::new(
            -32001,
            "TASK_NOT_FOUND",
            404,
            format!("task not found: {task}"),
        )
    }
    /// ContentTypeNotSupported: the request's `content-type` names a media type that is not JSON.
    pub(crate) fn content_type_not_supported(media: &str) -> Self {
        Self::new(
            -32005,
            "CONTENT_TYPE_NOT_SUPPORTED",
            415,
            format!("the request body must be application/json, not {media}"),
        )
    }
    /// PushNotificationNotSupported: busbar holds and relays no push notification config.
    pub(crate) fn push_not_supported(detail: &str) -> Self {
        Self::new(-32003, "PUSH_NOTIFICATION_NOT_SUPPORTED", 400, detail)
    }
    /// VersionNotSupported (A2A 1.0 section 5.4: -32009, UNIMPLEMENTED, 400): the call names an A2A version the
    /// binding it came on does not serve.
    pub(crate) fn version_not_supported(detail: &str) -> Self {
        Self::new(-32009, "VERSION_NOT_SUPPORTED", 400, detail)
    }
    /// UnsupportedOperation: the requested optional operation is not supported.
    pub(crate) fn unsupported_operation(detail: &str) -> Self {
        Self::new(-32004, "UNSUPPORTED_OPERATION", 400, detail)
    }
    /// ExtendedAgentCardNotConfigured: support is declared but no extended card is configured.
    /// Also the legacy 0.3 refusal when no authenticated extended card is configured.
    pub(crate) fn extended_card_not_configured(detail: &str) -> Self {
        Self::new(-32007, "EXTENDED_AGENT_CARD_NOT_CONFIGURED", 400, detail)
    }
    /// A core refusal rendered in this plane's dialect (status core chose, text core wrote). JSON-RPC states it
    /// as the one implementation-defined server error [`CODE_REFUSED`] (A2A reserves -32001..-32009 for its own
    /// errors, none of them a refusal); the reason and, on gRPC, the status follow the HTTP status, never the
    /// REFUSAL's code (DES-a2a-rq C4).
    pub(crate) fn refused(status: u16, text: &str) -> Self {
        let reason = match status {
            401 => "UNAUTHENTICATED",
            403 => "PERMISSION_DENIED",
            404 => "NOT_FOUND",
            429 => "RESOURCE_EXHAUSTED",
            400..=499 => "INVALID_REQUEST",
            503 => "UNAVAILABLE",
            _ => "INTERNAL",
        };
        Self::new(CODE_REFUSED, reason, status, text)
    }
}

/// Read Major.Minor and an optional numeric patch, which does not affect negotiation.
pub(crate) fn version_parts(named: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut parts = named.split(|b| *b == b'.');
    let major = parts.next()?;
    let minor = parts.next()?;
    let numeric = |part: &[u8]| !part.is_empty() && part.iter().all(u8::is_ascii_digit);
    if !numeric(major) || !numeric(minor) {
        return None;
    }
    if parts.next().is_some_and(|patch| !numeric(patch)) || parts.next().is_some() {
        return None;
    }
    Some((major, minor))
}

/// `method` (either spelling) to its operation.
pub(crate) fn op_of(method: &str) -> Option<Op> {
    Some(match method {
        "message/send" | "SendMessage" => Op::Send,
        "message/stream" | "SendStreamingMessage" => Op::Stream,
        "tasks/get" | "GetTask" => Op::GetTask,
        "tasks/list" | "ListTasks" => Op::ListTasks,
        "tasks/cancel" | "CancelTask" => Op::CancelTask,
        "tasks/resubscribe" | "SubscribeToTask" => Op::Subscribe,
        "tasks/pushNotificationConfig/set" | "CreateTaskPushNotificationConfig" => Op::PushSet,
        "tasks/pushNotificationConfig/get" | "GetTaskPushNotificationConfig" => Op::PushGet,
        "tasks/pushNotificationConfig/list"
        | "ListTaskPushNotificationConfigs"
        | "ListTaskPushNotificationConfig" => Op::PushList,
        "tasks/pushNotificationConfig/delete" | "DeleteTaskPushNotificationConfig" => {
            Op::PushDelete
        }
        "agent/getAuthenticatedExtendedCard" | "GetExtendedAgentCard" => Op::ExtendedCard,
        _ => return None,
    })
}

/// The task a resource name (`tasks/<id>` or `tasks/<id>/pushNotificationConfigs/<c>`) names.
fn task_of_name(name: &str) -> Option<&str> {
    let rest = name.strip_prefix("tasks/")?;
    let id = rest.split('/').next().unwrap_or("");
    (!id.is_empty()).then_some(id)
}

/// The task a message continues (`message.taskId`).
pub(crate) fn message_task(root: &Value) -> Option<String> {
    root.get("message")?
        .get("taskId")?
        .as_str()
        .map(str::to_owned)
}

/// Check only the protocol containers and direct task selector read by a submission.
/// Parts, metadata, extensions and arbitrary nested data are never traversed or normalized.
pub(crate) fn message_fields(root: &Value) -> Result<(), RpcFail> {
    if !json::unique_fields(root, &["message"])
        || root
            .get("message")
            .is_some_and(|message| !json::unique_fields(message, &["taskId"]))
    {
        return Err(RpcFail::invalid_params(
            "the request repeats a message task selector",
        ));
    }
    Ok(())
}

/// Understand one JSON-RPC request, `root` being its body as read ([`json::parse`]).
///
/// # Errors
/// -32600 for an invalid envelope, -32601 for an unknown method, -32602 for non-object parameters or a task
/// verb with no task. Errors echo a valid request id; an invalid id is answered with null.
pub(crate) fn parse_rpc(root: &Value) -> Result<Parsed, RpcFail> {
    if !root.is_object() {
        return Err(RpcFail::invalid_request("a JSON-RPC request is one object"));
    }
    if !json::unique_fields(root, &["jsonrpc", "id", "method", "params"]) {
        // An ambiguous envelope has no request id safe to echo.
        return Err(RpcFail::invalid_request(
            "the request repeats a JSON-RPC envelope member",
        ));
    }
    let id = root.get("id");
    if id.is_some_and(|id| id.as_str().is_none() && !id.is_number() && !id.is_null()) {
        return Err(RpcFail::invalid_request(
            "the request id must be a string, number, or null",
        ));
    }
    if root.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        return Err(
            RpcFail::invalid_request("the jsonrpc version must be 2.0").with_id(id.cloned())
        );
    }
    let id = id.cloned();
    let Some(method) = root.get("method").and_then(|m| m.as_str()) else {
        return Err(RpcFail::invalid_request("the request names no method").with_id(id));
    };
    let Some(op) = op_of(method) else {
        return Err(RpcFail::method_not_found(method).with_id(id));
    };
    let params = root.get("params");
    // A2A's named parameters are an object, including on the internal gRPC envelope. Absent params remain
    // valid for parameterless methods and notifications; task verbs still require their task below.
    if params.is_some_and(|params| !params.is_object()) {
        return Err(RpcFail::invalid_params("params must be an object").with_id(id));
    }
    if let Some(params) = params {
        if op.creates_task() {
            message_fields(params).map_err(|fail| fail.with_id(id.clone()))?;
        } else if op.needs_task() {
            let selectors: &[&str] = if op.is_push_config() {
                &["id", "name", "taskId"]
            } else {
                &["id", "name"]
            };
            if !json::unique_fields(params, selectors) {
                return Err(
                    RpcFail::invalid_params("the request repeats a task selector").with_id(id),
                );
            }
        }
    }
    // A push-config verb names its task as `taskId` (v1.0, and v0.3's `set`), where `id` is the config's own id;
    // v0.3's `get`/`list`/`delete` name it as `id`. Every other task verb names it as `id` or a resource name.
    // A present `taskId` is the only answer: an empty one names no task (never the config's `id`).
    let task = if op.needs_task() {
        params.and_then(|p| {
            let task_id = p.get("taskId").filter(|_| op.is_push_config());
            let task = match task_id {
                Some(v) => v.as_str().filter(|s| !s.is_empty()),
                None => p.get("id").and_then(|v| v.as_str()).or_else(|| {
                    p.get("name")
                        .and_then(|v| v.as_str())
                        .and_then(task_of_name)
                }),
            };
            task.map(str::to_owned)
        })
    } else if op.creates_task() {
        params.and_then(message_task)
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

/// The prefix A2A 0.3.0's HTTP+JSON binding puts before every route (A2A 0.3.0 section 3.2: `/v1/message:send`,
/// `/v1/tasks/{id}`, `/v1/card`); A2A 1.0's routes have none.
pub(crate) const REST_V03_PREFIX: &str = "/v1";

/// `rest` (the path after the mount and agent) is spelled on A2A 0.3.0's HTTP+JSON routes: under `/v1/`.
pub(crate) fn rest_v03(rest: &str) -> bool {
    rest.strip_prefix(REST_V03_PREFIX)
        .is_some_and(|after| after.starts_with('/'))
}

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
pub(crate) fn error_body(binding: Binding, id: Option<&Value>, fail: &RpcFail) -> Vec<u8> {
    let mut out = Vec::new();
    write_error_body(&mut out, binding, id, fail);
    out
}

/// Append the error in its binding's wire format, retaining the caller's framing on serialization failure.
pub(crate) fn write_error_body(
    out: &mut Vec<u8>,
    binding: Binding,
    id: Option<&Value>,
    fail: &RpcFail,
) {
    let start = out.len();
    let detail = [ErrorInfo {
        kind: ERROR_INFO_TYPE,
        reason: fail.reason,
        domain: ERROR_INFO_DOMAIN,
    }];
    let message = fail.message.as_str();
    let rendered = match binding {
        Binding::JsonRpc => {
            let null = Value::default();
            sonic_rs::to_writer(
                &mut *out,
                &RpcErrorBody {
                    jsonrpc: "2.0",
                    id: id.unwrap_or(&null),
                    error: RpcError {
                        code: fail.code,
                        message,
                        data: detail,
                    },
                },
            )
        }
        Binding::Grpc => return,
        Binding::Rest => sonic_rs::to_writer(
            &mut *out,
            &RestErrorBody {
                error: RestError {
                    code: fail.http,
                    status: status_word(fail.http),
                    message,
                    details: detail,
                },
            },
        ),
    };
    if rendered.is_err() {
        out.truncate(start);
    }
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
    details: [ErrorInfo; 1],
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
