// SPDX-License-Identifier: Apache-2.0
//! Plane operations and the failures a binding can render.

use crate::json;
use sonic_rs::Value;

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

/// The JSON-RPC code of a refusal (a core decision, or the plane's own refusal at an HTTP status): JSON-RPC's
/// implementation-defined server error.
pub(crate) const CODE_REFUSED: i64 = -32000;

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
    pub(crate) fn new(
        code: i64,
        reason: &'static str,
        http: u16,
        message: impl Into<String>,
    ) -> Self {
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
    pub(crate) fn task_not_cancelable() -> Self {
        Self::new(
            -32002,
            "TASK_NOT_CANCELABLE",
            409,
            "the task has already ended",
        )
    }
    pub(crate) fn unsupported_operation(status: u16, message: impl Into<String>) -> Self {
        Self::new(-32004, "UNSUPPORTED_OPERATION", status, message)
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
    pub(crate) fn unsupported_part_media(media: &str) -> Self {
        Self::new(
            -32005,
            "CONTENT_TYPE_NOT_SUPPORTED",
            415,
            format!("unsupported message part media type: {media}"),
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
    /// ExtendedAgentCardNotConfigured: no extended card is served.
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
    /// An A2A-specific error (A2A 1.0 section 5.4: -32001..-32009), the only errors A2A 1.0 section 11.6 has
    /// HTTP+JSON name a `google.rpc.ErrorInfo` for. The gateway's own refusal ([`RpcFail::refused`]) and the
    /// JSON-RPC errors (parse, invalid request, method not found, invalid params, internal) are not: their
    /// reason stays the plane's own, for JSON-RPC and gRPC.
    pub(crate) const fn is_a2a_error(&self) -> bool {
        matches!(self.code, -32009..=-32001)
    }
}
