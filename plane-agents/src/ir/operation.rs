// SPDX-License-Identifier: Apache-2.0
//! Plane operations and the failures a binding can render.

use crate::json;
use crate::json::Value;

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
    Card,
}

impl Op {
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

    pub(crate) const fn is_push_config(self) -> bool {
        matches!(
            self,
            Op::PushSet | Op::PushGet | Op::PushList | Op::PushDelete
        )
    }

    pub(crate) const fn streams(self) -> bool {
        matches!(self, Op::Stream | Op::Subscribe)
    }

    pub(crate) const fn creates_task(self) -> bool {
        matches!(self, Op::Send | Op::Stream)
    }
}

// JSON-RPC implementation-defined server error used for Busbar gateway refusals (A2A reserves -32001..-32009).
pub(crate) const CODE_REFUSED: i64 = -32000;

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
    pub(crate) fn push_not_supported(detail: &str) -> Self {
        Self::new(-32003, "PUSH_NOTIFICATION_NOT_SUPPORTED", 400, detail)
    }
    pub(crate) fn version_not_supported(detail: &str) -> Self {
        Self::new(-32009, "VERSION_NOT_SUPPORTED", 400, detail)
    }
    pub(crate) fn extended_card_not_configured(detail: &str) -> Self {
        Self::new(-32007, "EXTENDED_AGENT_CARD_NOT_CONFIGURED", 400, detail)
    }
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
    // A2A 1.0 §5.4 / §11.6: only -32009..=-32001 carry `google.rpc.ErrorInfo` on HTTP+JSON.
    pub(crate) const fn is_a2a_error(&self) -> bool {
        matches!(self.code, -32009..=-32001)
    }
}
