// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ONE ARRIVAL ON THE JSON-RPC LINE, decided once and purely: a reader over the request's head
//! fields and the body in, a [`AgentDisposition`] out. The door's `arrive` states the disposition in the
//! plane ABI's words, and its `refusal` renders a refused one ([`render`]); this module is the
//! disposition and the words, so both are tested without a door.
//!
//! The steps before it are the kernel's: whether the plane is present, and governance (the kernel
//! owns admission). What the plane decides:
//!
//! 0. An `Origin` that is neither loopback nor listed is `403` + `-32004`, judged first, by the
//!    contract's one rule ([`busbar_contract::jsonrpc::origin_admitted`]); this plane lists none.
//! 1. A declared `Content-Type` that is not a JSON media type is `415` + `-32005`, judged BEFORE the
//!    body is parsed, so a header fault is never answered as a body fault. No `Content-Type` at all
//!    is not refused here.
//! 2. An `A2A-Version` this endpoint does not speak is `400` + `-32009`. Absent or empty is `0.3`;
//!    negotiation is on `Major.Minor`.
//! 3. The local request body limit is checked without decoding; above it is `400` + `-32602`.
//!    The body must be JSON (`400` + `-32700`) and one JSON-RPC message (`400` + `-32600`, the
//!    contract's reader, echoing the id it could read).
//! 4. A NOTIFICATION is acknowledged and never answered.
//! 5. A request names a method; [`crate::ops::relay_class`] classes it, a method the vocabulary
//!    does not list included: that one is relayed verbatim, so it is never refused here.
//!    Send requests must give the structural skill and output-mode fields their stated types;
//!    malformed explicit constraints are `400` + `-32602`, not silently dropped before routing.
//!
//! Every refusal before the body is read carries the id `null` (JSON-RPC 2.0 section 5).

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

use serde_json::{json, Value};

use crate::ops::{self, MethodRow};

/// The media type the JSON-RPC binding names.
pub const JSON_MEDIA_TYPE: &str = "application/json";

/// Maximum inbound A2A request body, in bytes, before any document or protobuf decoding.
/// This is a local admission policy, not an A2A protocol limit. Keep the independent
/// 512 KiB reply cap unchanged; bounded input does not guarantee bounded backend output.
pub const MAX_REQUEST_BYTES: usize = 256 * 1024;

/// Refuse input above the local body policy without reading its contents or its request id.
/// All bindings use invalid-parameters semantics; no task or backend attempt has begun.
#[must_use]
pub fn request_body_refusal(body: &[u8]) -> Option<AgentRefusal> {
    (body.len() > MAX_REQUEST_BYTES).then(|| {
        AgentRefusal::unnamed(
            STATUS_BAD_REQUEST,
            CODE_INVALID_PARAMS,
            "A2A request body exceeds the local 262144-byte admission limit",
        )
    })
}

/// The A2A protocol versions this endpoint speaks, oldest first.
pub const SUPPORTED_VERSIONS: &[&str] = &["0.3", "1.0"];

/// The version a caller that names none speaks: A2A's own default.
pub const DEFAULT_VERSION: &str = "0.3";

/// The head field naming the body's media type.
pub const H_CONTENT_TYPE: &str = "content-type";

/// The head field naming the protocol version the caller asks for.
pub const H_VERSION: &str = "a2a-version";

/// The head field naming the browser origin a request was driven from.
pub const H_ORIGIN: &str = "origin";

/// The message an `Origin` this plane does not admit is refused with.
pub const ORIGIN_REFUSED: &str =
    "this Origin is not allowed: a browser origin may drive this plane only from loopback";

/// The message a body that is not JSON is refused with.
pub const NOT_JSON: &str = "the request body is not JSON";

/// `-32700`: the body is not JSON.
pub const CODE_PARSE: i64 = busbar_contract::jsonrpc::PARSE_ERROR;

/// `-32004`: the operation is not supported here; the code a kernel refusal is rendered under.
pub const CODE_UNSUPPORTED_OPERATION: i64 = -32004;

/// `-32005`: the declared media type is not one this endpoint reads.
pub const CODE_CONTENT_TYPE_NOT_SUPPORTED: i64 = -32005;

/// `-32009`: the asked version is not one this endpoint speaks.
pub const CODE_VERSION_NOT_SUPPORTED: i64 = -32009;

/// `-32001`: no such task for this caller.
pub const CODE_TASK_NOT_FOUND: i64 = -32001;

/// `-32002`: the task cannot be moved.
pub const CODE_TASK_NOT_CANCELABLE: i64 = -32002;

/// `-32601`: the method is not one this binding defines.
pub const CODE_METHOD_NOT_FOUND: i64 = -32601;

/// `-32603`: busbar failed.
pub const CODE_INTERNAL: i64 = -32603;

/// The status of malformed requests.
pub const STATUS_BAD_REQUEST: u32 = 400;

/// The status of a media type this endpoint does not read.
pub const STATUS_UNSUPPORTED_MEDIA_TYPE: u32 = 415;

/// The status of an `Origin` this plane does not admit.
pub const STATUS_FORBIDDEN: u32 = 403;

/// The status of a notification: received, never answered.
pub const STATUS_ACCEPTED: u32 = 202;

/// A refusal decided at arrival, or rendered for the kernel: its status, the id it echoes, its code
/// and its sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRefusal {
    /// The status.
    pub status: u32,
    /// The request id the body echoes; `None` = `null`.
    pub id: Option<Value>,
    /// The JSON-RPC error code.
    pub code: i64,
    /// The sentence.
    pub message: String,
}

impl AgentRefusal {
    /// A refusal answering the request `id` (`None` = `null`).
    #[must_use]
    pub fn new(status: u32, id: Option<Value>, code: i64, message: impl Into<String>) -> Self {
        AgentRefusal {
            status,
            id,
            code,
            message: message.into(),
        }
    }

    /// A refusal before any id could be read.
    fn unnamed(status: u32, code: i64, message: impl Into<String>) -> Self {
        Self::new(status, None, code, message)
    }

    /// The words a refused `arrive` carries in its `head.error`, read back by [`AgentRefusal::from_words`]:
    #[must_use]
    pub fn words(&self) -> String {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: a refused arrival's words carry its status, code, id and sentence"
        )]
        let words = match &self.id {
            Some(id) => format!("{} {} {id}\n{}", self.status, self.code, self.message),
            None => format!("{} {} null\n{}", self.status, self.code, self.message),
        };
        words
    }

    /// A refused arrival's words read back; `None` when they are not this plane's.
    #[must_use]
    pub fn from_words(text: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(text).ok()?;
        let (head, message) = text.split_once('\n')?;
        let mut head = head.splitn(3, ' ');
        let status = head.next()?.parse().ok()?;
        let code = head.next()?.parse().ok()?;
        let id: crate::request_json::RequestJson =
            crate::request_json::from_str(head.next()?).ok()?;
        #[expect(
            clippy::disallowed_methods,
            reason = "error: a refused arrival's sentence, read back from its words"
        )]
        let message = message.to_string();
        Some(AgentRefusal::new(
            status,
            (!id.is_null()).then(|| id.into_value()),
            code,
            message,
        ))
    }

    /// The JSON-RPC error object, with the `google.rpc.ErrorInfo` entry an A2A-defined code carries.
    #[must_use]
    pub fn error(&self) -> Value {
        #[expect(
            clippy::disallowed_macros,
            clippy::disallowed_methods,
            clippy::disallowed_types,
            reason = "error: a refusal's JSON-RPC error object"
        )]
        let mut error = json!({ "code": self.code, "message": self.message });
        if let Some(reason) = reason_of(self.code) {
            #[expect(
                clippy::disallowed_macros,
                clippy::disallowed_methods,
                clippy::disallowed_types,
                reason = "error: the ErrorInfo entry of a refusal's error object"
            )]
            let data = json!([{
                "@type": crate::ERROR_INFO_TYPE,
                "domain": crate::ERROR_INFO_DOMAIN,
                "reason": reason,
            }]);
            error["data"] = data;
        }
        error
    }

    /// The JSON-RPC line's body: the one error envelope.
    #[must_use]
    pub fn envelope(&self) -> Value {
        #[expect(
            clippy::disallowed_macros,
            clippy::disallowed_methods,
            clippy::disallowed_types,
            reason = "error: a refusal's JSON-RPC error envelope"
        )]
        let envelope = json!({
            "jsonrpc": "2.0",
            "id": self.id.clone().unwrap_or(Value::Null),
            "error": self.error(),
        });
        envelope
    }

    /// The HTTP+JSON line's body: the AIP-193 error document a JSON-RPC error is turned into.
    #[must_use]
    pub fn aip193(&self) -> Value {
        aip193(self.status, &self.error())
    }
}

/// A JSON-RPC `error` object at `http_status` as the AIP-193 error document the HTTP+JSON line
/// answers: the status name is the error code's when it has one (the catch-all `-32004` only at 400
/// or 501), else the HTTP status's; `details` is the error's `data` array, only when there is one.
#[must_use]
pub fn aip193(http_status: u32, error: &Value) -> Value {
    let message = error
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or_default();

    let status = error
        .get("code")
        .and_then(Value::as_i64)
        .filter(|code| *code != CODE_UNSUPPORTED_OPERATION || matches!(http_status, 400 | 501))
        .and_then(status_name_of)
        .unwrap_or_else(|| status_name_of_http(http_status));
    #[expect(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        reason = "error: a refusal's AIP-193 error document"
    )]
    let mut out = json!({
        "code": http_status,
        "status": status,
        "message": message,
    });
    if let Some(details) = error.get("data").filter(|d| d.is_array()) {
        out["details"] = details.clone();
    }
    #[expect(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        reason = "error: a refusal's AIP-193 error document"
    )]
    let document = json!({ "error": out });
    document
}

/// The `ErrorInfo` reason an A2A-defined code carries ([`crate::ERRORS`]); JSON-RPC's own codes
/// carry none.
#[must_use]
pub fn reason_of(code: i64) -> Option<&'static str> {
    crate::ERRORS
        .iter()
        .find(|(c, _)| *c == code)
        .map(|(_, reason)| *reason)
}

/// The canonical status name a known code maps to: the `gRPC Status` column of A2A section 5.4,
/// which AIP-193 puts in `error.status`; `None` for a code A2A and JSON-RPC do not define.
#[must_use]
pub fn status_name_of(code: i64) -> Option<&'static str> {
    Some(match code {
        -32001 => "NOT_FOUND",
        -32002 | -32003 | -32004 | -32007 | -32008 => "FAILED_PRECONDITION",
        -32009 | -32601 => "UNIMPLEMENTED",
        -32005 | -32700 | -32600 | -32602 => "INVALID_ARGUMENT",
        -32006 | -32603 => "INTERNAL",
        _ => return None,
    })
}

/// The canonical status name of an HTTP status, for a code with none of its own.
fn status_name_of_http(status: u32) -> &'static str {
    match status {
        400 | 415 => "INVALID_ARGUMENT",
        401 => "UNAUTHENTICATED",
        403 => "PERMISSION_DENIED",
        404 => "NOT_FOUND",
        409 => "FAILED_PRECONDITION",
        429 => "RESOURCE_EXHAUSTED",
        503 => "UNAVAILABLE",
        504 => "DEADLINE_EXCEEDED",
        _ => "INTERNAL",
    }
}

/// What one arrival on the JSON-RPC line is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentDisposition {
    /// A request whose method the vocabulary classes.
    Request {
        /// Its row.
        row: &'static MethodRow,
        /// The request id.
        id: Value,
        /// The version it negotiated, restated on the hop.
        version: &'static str,
    },
    /// A request whose method the vocabulary does not class; it is relayed verbatim.
    Unlisted {
        /// The method.
        method: String,
        /// The request id.
        id: Value,
        /// The version it negotiated.
        version: &'static str,
    },
    /// A notification: acknowledged, never answered.
    Notice {
        /// Its method.
        method: String,
    },
    /// Refused at arrival.
    Refused(AgentRefusal),
    /// A read of a card busbar serves on its open line ([`crate::served_card`]).
    Card(CardAsk),
}

/// WHICH CARD an open-line read asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardAsk {
    /// Busbar's own card, at the well-known path: unauthenticated, answered by the plane.
    Own,
    /// A fronted agent's card, `GET /a2a/agents/{agent_id}`: the agent the target names.
    Agent,
    /// Busbar's EXTENDED card, `GetExtendedAgentCard` on the plane's own endpoint (no agent
    /// named): built from the caller's own catalogue and answered by the plane.
    Extended,
}

impl AgentDisposition {
    /// The request id the unit answers, when it names one (never `null`).
    #[must_use]
    pub fn rpc_id(&self) -> Option<Value> {
        match self {
            Self::Request { id, .. } | Self::Unlisted { id, .. } => {
                (!id.is_null()).then(|| id.clone())
            }
            _ => None,
        }
    }

    /// The operation class an admitted arrival is a unit of: its row's, or for a method the
    /// vocabulary does not list, the class it is relayed as ([`crate::ops::relay_class`]).
    #[must_use]
    pub fn op_class(&self) -> Option<busbar_contract::ids::OpClassId> {
        match self {
            AgentDisposition::Request { row, .. } => Some(row.op),
            AgentDisposition::Unlisted { method, .. } | AgentDisposition::Notice { method } => {
                Some(ops::relay_class(method))
            }
            AgentDisposition::Refused(_) => None,
            AgentDisposition::Card(_) => Some(ops::OP_AGENT_CARD),
        }
    }
}

/// Whether a declared media type is one this endpoint reads: `application/json`, or any RFC 6839
/// `+json` type.
#[must_use]
pub fn is_json_media_type(media: &str) -> bool {
    media.eq_ignore_ascii_case(JSON_MEDIA_TYPE)
        || media.split_once('/').is_some_and(|(kind, subtype)| {
            !kind.is_empty()
                && subtype.rsplit_once('+').is_some_and(|(base, suffix)| {
                    !base.is_empty() && suffix.eq_ignore_ascii_case("json")
                })
        })
}

/// The asked version at `Major.Minor`.
fn major_minor(asked: &str) -> &str {
    let mut parts = asked.split('.');
    match (parts.next(), parts.next()) {
        // `Major.Minor` is the head of what was asked: the first two parts and the dot between.
        (Some(major), Some(minor)) => &asked[..major.len() + 1 + minor.len()],
        _ => asked,
    }
}

/// An explicitly advertised version this endpoint can speak, compared as ingress compares it.
pub(crate) fn supports_version(version: &str) -> bool {
    SUPPORTED_VERSIONS.contains(&major_minor(version.trim()))
}

/// The request line's refusal, judged before the body: the media type, then the version. `Ok`
pub fn head_refusal<'a>(
    field: impl Fn(&str) -> Option<&'a str>,
) -> Result<&'static str, AgentRefusal> {
    if let Some(ct) = field(H_CONTENT_TYPE) {
        let media = ct.split(';').next().unwrap_or_default().trim();
        if !is_json_media_type(media) {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: the refusal names the media type the request declared"
            )]
            let refusal = format!(
                "this endpoint reads `{JSON_MEDIA_TYPE}` and any `+json` media type; the \
                 request declared `{media}`"
            );
            return Err(AgentRefusal::unnamed(
                STATUS_UNSUPPORTED_MEDIA_TYPE,
                CODE_CONTENT_TYPE_NOT_SUPPORTED,
                refusal,
            ));
        }
    }
    let asked = field(H_VERSION).unwrap_or_default().trim();
    if asked.is_empty() {
        return Ok(DEFAULT_VERSION);
    }
    let wanted = major_minor(asked);
    if let Some(v) = SUPPORTED_VERSIONS.iter().copied().find(|v| *v == wanted) {
        return Ok(v);
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the refusal names the versions spoken and the one asked for"
    )]
    let refusal = format!(
        "this endpoint speaks A2A {}; the request asked for `{asked}`",
        SUPPORTED_VERSIONS.join(" and ")
    );
    Err(AgentRefusal::unnamed(
        STATUS_BAD_REQUEST,
        CODE_VERSION_NOT_SUPPORTED,
        refusal,
    ))
}

/// The `Origin` refusal: a request driven from a browser origin that is neither loopback nor one
/// this plane lists (it lists none).
pub fn origin_refusal<'a>(field: impl Fn(&str) -> Option<&'a str>) -> Result<(), AgentRefusal> {
    match field(H_ORIGIN) {
        Some(origin) if !busbar_contract::jsonrpc::origin_admitted(origin, &[]) => Err(
            AgentRefusal::unnamed(STATUS_FORBIDDEN, CODE_UNSUPPORTED_OPERATION, ORIGIN_REFUSED),
        ),
        _ => Ok(()),
    }
}

/// Read a head field without treating an unreadable value as an absent field.
pub(crate) fn read_head_field<'a>(
    name: &str,
    value: Option<&'a [u8]>,
) -> Result<Option<&'a str>, AgentRefusal> {
    value
        .map(std::str::from_utf8)
        .transpose()
        .map_err(|_| match name {
            H_ORIGIN => {
                AgentRefusal::unnamed(STATUS_FORBIDDEN, CODE_UNSUPPORTED_OPERATION, ORIGIN_REFUSED)
            }
            H_CONTENT_TYPE => AgentRefusal::unnamed(
                STATUS_UNSUPPORTED_MEDIA_TYPE,
                CODE_CONTENT_TYPE_NOT_SUPPORTED,
                "the request's content-type could not be read",
            ),
            _ => AgentRefusal::unnamed(
                STATUS_BAD_REQUEST,
                CODE_VERSION_NOT_SUPPORTED,
                "the request's a2a-version could not be read",
            ),
        })
}

/// DECIDE ONE ARRIVAL on the JSON-RPC line, and hand back the body as the JSON it was read as
/// (`None` when the head was refused before it, or it is not JSON): the door keeps that value as
/// the unit's request, so the body is parsed once.
pub fn decide_and_read<'a>(
    body: &[u8],
    field: impl Fn(&str) -> Option<&'a str> + Copy,
) -> (AgentDisposition, Option<Value>) {
    if let Err(refusal) = origin_refusal(field) {
        return (AgentDisposition::Refused(refusal), None);
    }
    let version = match head_refusal(field) {
        Ok(v) => v,
        Err(refusal) => return (AgentDisposition::Refused(refusal), None),
    };
    if let Some(refusal) = request_body_refusal(body) {
        return (AgentDisposition::Refused(refusal), None);
    }
    let Ok(value) = crate::request_json::from_slice::<crate::request_json::RequestJson>(body)
    else {
        let refusal = AgentRefusal::unnamed(STATUS_BAD_REQUEST, CODE_PARSE, NOT_JSON);
        return (AgentDisposition::Refused(refusal), None);
    };
    let disposition = match busbar_contract::jsonrpc::read(&value) {
        Err(invalid) => {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: an invalid envelope is refused with the reader's sentence"
            )]
            let message = invalid.message.to_string();
            AgentDisposition::Refused(AgentRefusal::new(
                STATUS_BAD_REQUEST,
                (!invalid.id.is_null()).then_some(invalid.id),
                invalid.code,
                message,
            ))
        }
        Ok(busbar_contract::jsonrpc::Envelope::Notification { method }) => {
            AgentDisposition::Notice { method }
        }
        Ok(busbar_contract::jsonrpc::Envelope::Request { id, method }) => {
            match ops::row_for(&method) {
                Some(row) if row.op == ops::OP_MESSAGE_SEND || row.op == ops::OP_MESSAGE_STREAM => {
                    match crate::skill::validate_fields(&value) {
                        Ok(()) => AgentDisposition::Request { row, id, version },
                        Err(message) => AgentDisposition::Refused(AgentRefusal::new(
                            STATUS_BAD_REQUEST,
                            (!id.is_null()).then_some(id),
                            CODE_INVALID_PARAMS,
                            message,
                        )),
                    }
                }
                Some(row) => AgentDisposition::Request { row, id, version },
                None => AgentDisposition::Unlisted {
                    method,
                    id,
                    version,
                },
            }
        }
    };
    (disposition, Some(value.into_value()))
}

/// THE RENDERED REFUSAL: a status (`0` keeps the kernel's), the body, and the one head field it
/// carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendered {
    /// The status the rendering answers with; `0` = the kernel's.
    pub status: u32,
    /// The body.
    pub body: Vec<u8>,
    /// The `content-type` value.
    pub content_type: &'static str,
}

/// Which line's refusal dialect a rendering speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    /// The JSON-RPC line: the error envelope.
    JsonRpc,
    /// The HTTP+JSON line: the AIP-193 document.
    RestJson,
    /// The gRPC line: the JSON-RPC error envelope, which the plane's refusal then reads as the
    /// status the call ends with ([`crate::framed::refusal`]).
    Framed,
}

/// Render `refusal` in `dialect`. `own_status` is whether the status is the plane's own (a refused
/// arrival's) rather than the kernel's.
#[must_use]
pub fn render(dialect: Dialect, refusal: &AgentRefusal, own_status: bool) -> Rendered {
    let doc = match dialect {
        Dialect::JsonRpc | Dialect::Framed => refusal.envelope(),
        Dialect::RestJson => refusal.aip193(),
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "error: a refusal's body, rendered once on the refusal path"
    )]
    let body = serde_json::to_vec(&doc).unwrap_or_default();
    Rendered {
        status: if own_status { refusal.status } else { 0 },
        body,
        content_type: JSON_MEDIA_TYPE,
    }
}

/// Render `refusal` in `dialect`, naming the task it is about (`task_id`): its `ResourceInfo` after the `ErrorInfo` in `error.data`, which the
/// HTTP+JSON line carries as `details`.
#[must_use]
pub fn render_about_task(dialect: Dialect, refusal: &AgentRefusal, task_id: &str) -> Rendered {
    let doc = crate::task_identity::about_task(refusal, task_id);
    let doc = match dialect {
        Dialect::JsonRpc | Dialect::Framed => doc,
        Dialect::RestJson => aip193(refusal.status, &doc["error"]),
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "error: a refusal's body, rendered once on the refusal path"
    )]
    let body = serde_json::to_vec(&doc).unwrap_or_default();
    Rendered {
        status: refusal.status,
        body,
        content_type: JSON_MEDIA_TYPE,
    }
}

/// The message for a call refused by the caller's budget; the caller chooses status and code.
pub const BUDGET_SPENT: &str = "this key's budget is spent";

/// A refusal the kernel made (a key not live, a scope not held, a budget spent, a gate's no), as
/// the plane words it: `-32004` with the kernel's text and no id, at the kernel's status.
#[must_use]
pub fn kernel_refusal(status: u32, text: &str) -> AgentRefusal {
    AgentRefusal::unnamed(status, CODE_UNSUPPORTED_OPERATION, text)
}

/// THE CLASS-TO-WIRE TABLE (the P-item "refusal-reason collapse"): the JSON-RPC code a kernel
/// refusal of `class` is rendered under.
#[must_use]
pub const fn class_code(class: busbar_contract::abi::plane::RefusalClass) -> i64 {
    use busbar_contract::abi::plane::RefusalClass as C;
    match class {
        C::PlaneFault | C::NodeFault => CODE_INTERNAL,
        C::Unreadable
        | C::Rejected
        | C::Unauthenticated
        | C::Forbidden
        | C::TooLarge
        | C::Throttled
        | C::Busy
        | C::QuotaExhausted
        | C::NotFound
        | C::Unreachable
        | C::Unavailable
        | C::Timeout => CODE_UNSUPPORTED_OPERATION,
    }
}

/// A KERNEL REFUSAL OF WIRE REASON `reason` at `status` in the words `text`: [`kernel_refusal`]
#[must_use]
pub fn kernel_refusal_of(reason: u32, status: u32, text: &str) -> AgentRefusal {
    let code = busbar_contract::abi::plane::RefusalCode::of(reason)
        .map_or(CODE_UNSUPPORTED_OPERATION, |c| class_code(c.class()));
    AgentRefusal::unnamed(status, code, text)
}

/// The ungranted caller's sentence: the caller's grant does not reach `resource` (`agent:<id>`).
#[must_use]
pub fn not_granted_sentence(resource: &str) -> String {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the ungranted caller's sentence names the resource"
    )]
    let sentence = format!("this key is not granted `{resource}`");
    sentence
}

/// The status a unit addressed to an agent this deployment does not front answers with.
pub const STATUS_NO_SUCH_AGENT: u32 = 404;

/// The unknown agent's refusal: `404`, `-32004`, no id, "no fronted agent `<agent>`".
#[must_use]
pub fn no_such_agent(agent: &str) -> AgentRefusal {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the unknown agent's refusal names the agent"
    )]
    let sentence = format!("no fronted agent `{agent}`");
    kernel_refusal(STATUS_NO_SUCH_AGENT, &sentence)
}

/// The status a unit whose caller's key is no longer live answers with.
pub const STATUS_NOT_LIVE: u32 = 401;

/// The caller whose key is no longer live: `401`, `-32004`, no id. It says `this key` rather than
/// the key's id: a plane never sees the raw principal, as [`not_granted_sentence`] words it.
#[must_use]
pub fn not_live() -> AgentRefusal {
    kernel_refusal(STATUS_NOT_LIVE, "this key is not live")
}

/// The status an arrival is refused with while the instance holds as many live units as it keeps
/// ([`crate::plane_door::MAX_UNITS`]): the caller may try again once one ends.
pub const STATUS_TOO_MANY_REQUESTS: u32 = 429;

/// The full instance's refusal: every unit the instance keeps is live work, and none is ever pushed
/// out for a new one (admission bounds live work, nothing evicts it), so the arrival is refused
/// with the busy class's code (`-32004`, [`class_code`]), no id, at `429`.
#[must_use]
pub fn units_full() -> AgentRefusal {
    kernel_refusal(
        STATUS_TOO_MANY_REQUESTS,
        "busbar is holding as many A2A calls as it admits at once; retry once one has ended",
    )
}

/// The status a unit refused by its agent's open breaker answers with.
pub const STATUS_UNAVAILABLE: u32 = 503;

/// The open breaker's refusal: the agent `agent` the unit addressed is not dialled while its breaker is open,
/// and the caller is told the seconds until it may be, `retry_after_s` (the same figure the
/// `Retry-After` field carries); `503`, `-32004`, echoing the request id `id`.
#[must_use]
pub fn breaker_refusal(agent: &str, id: Option<Value>, retry_after_s: u32) -> AgentRefusal {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the open breaker's refusal names the agent and the seconds to wait"
    )]
    let message = format!(
        "a2a.hop.breaker_open: agent `{agent}` is unavailable: its circuit breaker is open \
         after repeated backend failures; busbar did not dispatch this request. Retry after \
         {retry_after_s}s"
    );
    AgentRefusal::new(STATUS_UNAVAILABLE, id, CODE_UNSUPPORTED_OPERATION, message)
}

/// The pooled agent's card read, refused: a pool's members are distinct backends that may each
/// present a different extended card, so there is no one card to relay; `400`, `-32004`, echoing
/// the request id `id`.
#[must_use]
pub fn pooled_card(id: Value) -> AgentRefusal {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the pooled agent's card read is refused"
    )]
    let message =
        "GetExtendedAgentCard is not defined for a pooled agent: its members may present \
                  different cards"
            .to_string();
    AgentRefusal::new(
        STATUS_BAD_REQUEST,
        (!id.is_null()).then_some(id),
        CODE_UNSUPPORTED_OPERATION,
        message,
    )
}

/// The pinned hop's grant refusal: a request about a task held by a pool member other than the one
/// addressed is judged on that member's grant, `resource` (`agent:<id>`), and one the caller's key
/// does not reach (or a key that is no longer live) is refused before the socket: `403`, `-32004`,
/// echoing the request id `id`.
#[must_use]
pub fn pinned_ungranted(id: Value, resource: &str, live: bool) -> AgentRefusal {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the pinned hop's grant refusal names the resource not granted"
    )]
    let message = if live {
        format!(
            "this key holds no `{resource}` grant, so NO outbound credential is selected for it: \
             busbar does not spend its own credential on behalf of a caller that is not itself \
             authorised for the backend agent"
        )
    } else {
        "this key is not live, so no outbound credential is leased for it".to_string()
    };
    AgentRefusal::new(
        STATUS_FORBIDDEN,
        (!id.is_null()).then_some(id),
        CODE_UNSUPPORTED_OPERATION,
        message,
    )
}

/// The walk's words for a pool member not interchangeable with its primary: their approved card fingerprints differ (or one has
/// none), so a request is not moved between them.
#[must_use]
pub fn not_interchangeable(
    pool: &str,
    (primary, primary_key): (&str, Option<&str>),
    (other, other_key): (&str, Option<&str>),
) -> String {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the walk's refusal names the pool members and their fingerprints"
    )]
    let words = format!(
        "`{other}` is not interchangeable with `{primary}` in pool `{pool}`: their approved \
         fingerprints differ ({} vs {}), so busbar cannot show they are the same deployment and \
         will not move a request between them",
        primary_key.unwrap_or("<nothing approved>"),
        other_key.unwrap_or("<nothing approved>"),
    );
    words
}

/// `-32602`: the request's parameters cannot be served as given.
pub const CODE_INVALID_PARAMS: i64 = -32602;

/// The unaddressed unit's refusal: `reachable` is the agents the caller's grant reaches, joined by
/// [`busbar_contract::abi::plane::ROUTE_SCOPE_SEPARATOR`] (empty = none).
#[must_use]
pub fn scope_refusal(reachable: &str) -> AgentRefusal {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the unaddressed unit's refusal lists the agents the key reaches"
    )]
    let ids: Vec<&str> = reachable
        .split(busbar_contract::abi::plane::ROUTE_SCOPE_SEPARATOR)
        .filter(|id| !id.is_empty())
        .collect();
    if ids.is_empty() {
        return AgentRefusal::unnamed(
            STATUS_BAD_REQUEST,
            CODE_UNSUPPORTED_OPERATION,
            "no agent this key may reach can serve this shape of task",
        );
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the unaddressed unit's refusal lists the agents the key reaches"
    )]
    let message = format!(
        "{} agents this key may reach can serve this shape of task, so this endpoint \
         cannot choose one for you. Address the agent directly at \
         `/a2a/agents/{{id}}` — the ids are: {}",
        ids.len(),
        ids.join(", ")
    );
    AgentRefusal::unnamed(STATUS_BAD_REQUEST, CODE_INVALID_PARAMS, message)
}

#[cfg(test)]
#[path = "tests/agent_arrival.rs"]
mod tests;
