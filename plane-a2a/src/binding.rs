// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The outbound binding: which of A2A's bindings a hop speaks to an agent, read off the agent's
//! held card (JSON-RPC when no card is held), and the HTTP+JSON framing the relay composes in
//! that binding.
//!
//! The card says HOW, the operator's `url:` says WHERE: a binding's own URL on the card is never
//! dialled. All three of A2A's bindings are spoken (JSON-RPC, REST and gRPC are
//! its lines): gRPC is dialled over the door's own gRPC need, at the operator's origin, its request
//! the rpc's message ([`crate::framed::request_message`]).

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

use serde_json::Value;
use zeroize::Zeroizing;

use crate::request_json::RequestJson;
use crate::task_identity::TASK_ID_MEMBERS;

/// The JSON-RPC binding's card word.
pub const BINDING_JSONRPC: &str = "JSONRPC";
/// The HTTP+JSON binding's card word.
pub const BINDING_HTTP_JSON: &str = "HTTP+JSON";
/// The gRPC binding's card word.
pub const BINDING_GRPC: &str = "GRPC";

/// The JSON-RPC binding's name, as the Statement and a published card spell it lower-cased.
pub const BINDING_DOCUMENT: &str = "jsonrpc";
/// The HTTP+JSON binding's lower-cased name.
pub const BINDING_TARGET: &str = "http+json";
/// The gRPC binding's lower-cased name.
pub const BINDING_FRAMED: &str = "grpc";

/// A binding the plane frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Binding {
    /// JSON-RPC: the caller's bytes, verbatim.
    #[default]
    JsonRpc,
    /// HTTP+JSON (A2A section 11.3): the operation's request line, its params as the body.
    HttpJson,
    /// gRPC: the rpc's path under the service, its params as the rpc's request message, carried
    /// over the grpc transport ([`crate::statement::NEED_GRPC`]).
    Grpc,
}

impl Binding {
    /// The card word this binding answers to.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Binding::JsonRpc => BINDING_JSONRPC,
            Binding::HttpJson => BINDING_HTTP_JSON,
            Binding::Grpc => BINDING_GRPC,
        }
    }
}

/// The lookup: the binding a card word names, if the plane frames it: an unknown word is `None`, and the hop is refused naming it.
#[must_use]
pub fn speakable(word: &str) -> Option<Binding> {
    let word = word.trim();
    if word.eq_ignore_ascii_case(BINDING_JSONRPC) {
        Some(Binding::JsonRpc)
    } else if word.eq_ignore_ascii_case(BINDING_HTTP_JSON) {
        Some(Binding::HttpJson)
    } else if word.eq_ignore_ascii_case(BINDING_GRPC) {
        Some(Binding::Grpc)
    } else {
        None
    }
}

/// A transport choice for the operator's unchanged endpoint.
pub struct Selected<'a> {
    /// The configured endpoint, unchanged: advertised URLs are compared, never dialled.
    pub endpoint: &'a str,
    /// The card's binding word, borrowed from the card; an unsupported word remains explicit for
    /// refusal.
    pub word: &'a str,
}

/// Select HOW the configured endpoint speaks without changing WHERE the operator sends it.
/// Matching declared interfaces take precedence. For an operator alias/private route, use the
/// first speakable declared interface. An absent or malformed interface declaration never
/// implies an older protocol or an invented transport.
#[must_use]
pub fn select<'a>(card: Option<&'a Value>, configured_url: &'a str) -> Selected<'a> {
    let configured = url::Url::parse(configured_url).ok();
    let endpoint_matches = |advertised: &str| {
        configured.as_ref().is_some_and(|configured| {
            !advertised.is_empty()
                && configured
                    .join(advertised)
                    .is_ok_and(|resolved| resolved == *configured)
        })
    };
    let word = match card {
        Some(card) => match card.get("supportedInterfaces").and_then(Value::as_array) {
            Some(interfaces) if crate::a2a::agent_card::validate_interfaces(card).is_ok() => {
                let words = || {
                    interfaces
                        .iter()
                        .filter_map(|i| i.get("protocolBinding").and_then(Value::as_str))
                        .filter(|word| !word.trim().is_empty())
                };
                interfaces
                    .iter()
                    .find_map(|interface| {
                        let word = interface.get("protocolBinding")?.as_str()?;
                        (speakable(word).is_some()
                            && endpoint_matches(interface.get("url")?.as_str()?))
                        .then_some(word)
                    })
                    .or_else(|| words().find(|word| speakable(word).is_some()))
                    .or_else(|| words().next())
                    .unwrap_or("INVALID")
            }
            _ => "INVALID",
        },
        None => BINDING_JSONRPC,
    };
    Selected {
        endpoint: configured_url,
        word,
    }
}

/// One untrusted word made safe for a caller's error body: at most 48 characters of an
/// identifier-shaped alphabet, everything else `?` (a lone `?` for the empty word), written where
/// the body is.
#[must_use]
pub fn bounded_word(word: &str) -> BoundedWord<'_> {
    BoundedWord(word)
}

/// [`bounded_word`]'s word, displayed bounded.
#[derive(Clone, Copy, Debug)]
pub struct BoundedWord<'w>(&'w str);

impl std::fmt::Display for BoundedWord<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use std::fmt::Write;
        const MAX: usize = 48;
        if self.0.is_empty() {
            return f.write_char('?');
        }
        for c in self.0.chars().take(MAX) {
            f.write_char(
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '/') {
                    c
                } else {
                    '?'
                },
            )?;
        }
        Ok(())
    }
}

/// The stable token of a hop the plane cannot frame.
pub const UNFRAMABLE_CODE: &str = "a2a.hop.unframable";

/// The caller's sentence for `method` that cannot be carried over `binding`.
#[must_use]
pub fn unframable_text(method: &str, binding: &str) -> String {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the unframable refusal names the method and the binding, bounded"
    )]
    let text = format!(
        "{UNFRAMABLE_CODE}: `{}` could not be carried to this agent over its `{}` binding",
        bounded_word(method),
        bounded_word(binding),
    );
    text
}

/// One operation's place on the HTTP+JSON binding: its request line, the `params` members its query
/// string carries, and whether what is left of `params` is the body.
struct RestOp {
    verb: &'static str,
    path: &'static str,
    query: &'static [&'static str],
    body: bool,
}

/// The HTTP+JSON row of `method`, from either A2A dialect's spelling.
fn rest_op(method: &str) -> Option<RestOp> {
    let (verb, path, query, body): (_, _, &'static [&'static str], _) = match method {
        "SendMessage" | "message/send" => ("POST", "/message:send", &[], true),
        "SendStreamingMessage" | "message/stream" => ("POST", "/message:stream", &[], true),
        "GetTask" | "tasks/get" => ("GET", "/tasks/{id}", &["historyLength"], false),
        "ListTasks" | "tasks/list" => (
            "GET",
            "/tasks",
            &[
                "contextId",
                "status",
                "pageSize",
                "pageToken",
                "historyLength",
                "statusTimestampAfter",
                "includeArtifacts",
            ],
            false,
        ),
        "CancelTask" | "tasks/cancel" => ("POST", "/tasks/{id}:cancel", &[], true),
        "SubscribeToTask" | "tasks/resubscribe" => ("GET", "/tasks/{id}:subscribe", &[], false),
        "CreateTaskPushNotificationConfig" | "tasks/pushNotificationConfig/set" => {
            ("POST", "/tasks/{taskId}/pushNotificationConfigs", &[], true)
        }
        "ListTaskPushNotificationConfigs" | "tasks/pushNotificationConfig/list" => (
            "GET",
            "/tasks/{taskId}/pushNotificationConfigs",
            &["pageSize", "pageToken"],
            false,
        ),
        "GetTaskPushNotificationConfig" | "tasks/pushNotificationConfig/get" => (
            "GET",
            "/tasks/{taskId}/pushNotificationConfigs/{id}",
            &[],
            false,
        ),
        "DeleteTaskPushNotificationConfig" | "tasks/pushNotificationConfig/delete" => (
            "DELETE",
            "/tasks/{taskId}/pushNotificationConfigs/{id}",
            &[],
            false,
        ),
        "GetExtendedAgentCard" | "agent/getAuthenticatedExtendedCard" => {
            ("GET", "/extendedAgentCard", &[], false)
        }
        _ => return None,
    };
    Some(RestOp {
        verb,
        path,
        query,
        body,
    })
}

/// One HTTP+JSON request: its verb, its target under the agent's origin, whether it carries a
/// document, and the document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Framed {
    /// The request line's verb.
    pub verb: &'static str,
    /// The path and query, under the agent's origin.
    pub target: String,
    /// The request carries a body (and so a `content-type`).
    pub has_body: bool,
    /// The body.
    pub body: Vec<u8>,
}

impl Drop for Framed {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        #[cfg(test)]
        crate::tests::raw_custody_probe::before_wipe(&self.body);
        self.body.as_mut_slice().zeroize();
        #[cfg(test)]
        crate::tests::raw_custody_probe::after_wipe(&self.body);
        self.body.clear();
    }
}

/// COMPOSE `method` with `params` on the HTTP+JSON binding under the agent URL `base` (A2A section
/// 11.3): the path joined onto the operator's, its `{member}`s taken from `params`, the query
/// members on the query string, what is left as the body.
///
/// # Errors
/// Why the request cannot be carried on this binding (never shown to the caller).
pub fn compose(base: &str, method: &str, params: &Value) -> Result<Framed, String> {
    let op = rest_op(method).ok_or_else(|| {
        cannot_carry(format_args!(
            "`{method}` is not one of the eleven operations A2A's HTTP+JSON binding defines"
        ))
    })?;
    let mut url = url::Url::parse(base)
        .map_err(|e| cannot_carry(format_args!("the agent URL does not parse: {e}")))?;
    let mut remaining = RequestJson::new(Value::Object(
        params
            .as_object()
            .ok_or_else(|| cannot_carry(format_args!("`{method}` params must be an object")))?
            .clone(),
    ));
    let left = remaining
        .as_object_mut()
        .expect("an object was constructed");
    // The request line is written straight into the target the request carries: the operator's
    // path, then the operation's, then (once the URL has judged it) the query.
    let mut framed = Framed {
        verb: op.verb,
        target: String::new(),
        has_body: op.body,
        body: Vec::new(),
    };
    let path = &mut framed.target;
    path.push_str(url.path().trim_end_matches('/'));

    if let Some(tenant) = left.remove("tenant") {
        let tenant = RequestJson::new(tenant);
        if !tenant.is_null() {
            with_scalar(&tenant, |tenant| {
                if tenant == "." || tenant == ".." {
                    return Err(cannot_carry(format_args!(
                        "`{method}`'s `tenant` is a dot segment, which would re-point the request line"
                    )));
                }
                if !tenant.is_empty() {
                    path.push('/');
                    percent_into(path, tenant);
                }
                Ok(())
            })?;
        }
    }
    let mut rest = op.path;
    while let Some(open) = rest.find('{') {
        path.push_str(&rest[..open]);
        let close = rest[open..].find('}').ok_or_else(|| {
            cannot_carry(format_args!(
                "the route template `{}` is malformed",
                op.path
            ))
        })? + open;
        let name = &rest[open + 1..close];

        let spellings: &[&str] = match name {
            "id" if !op.path.contains("{taskId}") => &TASK_ID_MEMBERS,
            "taskId" => &["taskId", "task_id"],
            _ => &[],
        };
        let value = spellings
            .iter()
            .find_map(|s| left.remove(*s))
            .or_else(|| left.remove(name))
            .ok_or_else(|| cannot_carry(format_args!("`{method}` names no `{name}` to address")))?;
        let value = RequestJson::new(value);
        let value = value
            .as_str()
            .ok_or_else(|| cannot_carry(format_args!("`{method}`'s `{name}` must be a string")))?;
        if value.is_empty() {
            return Err(cannot_carry(format_args!("`{method}`'s `{name}` is empty")));
        }

        if value == "." || value == ".." {
            return Err(cannot_carry(format_args!(
                "`{method}`'s `{name}` is a dot segment, which would re-point the request line"
            )));
        }
        percent_into(path, value);
        rest = &rest[close + 1..];
    }
    path.push_str(rest);
    url.set_path(path.as_str());
    {
        let mut query = url.query_pairs_mut();
        for name in op.query {
            if let Some(value) = left.remove(*name) {
                let value = RequestJson::new(value);
                if !value.is_null() {
                    with_scalar(&value, |value| {
                        query.append_pair(name, value);
                    });
                }
            }
        }
    }
    if url.query() == Some("") {
        url.set_query(None);
    }
    if !op.body && !left.is_empty() {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: the refusal lists the members the request line has nowhere to put"
        )]
        let mut names: Vec<&String> = left.keys().collect();
        names.sort_unstable();
        return Err(cannot_carry(format_args!(
            "`{method}` carries {names:?}, which A2A's HTTP+JSON binding has nowhere to put on a \
             `{}` request",
            op.verb
        )));
    }
    path.clear();
    path.push_str(url.path());
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }
    if op.body {
        framed.body = crate::relay::json_bytes(&remaining).map_err(|e| {
            cannot_carry(format_args!(
                "the request params could not be rendered: {e}"
            ))
        })?;
    }
    Ok(framed)
}

/// Why a request cannot be carried on this binding, as the hop's error text.
fn cannot_carry(why: std::fmt::Arguments<'_>) -> String {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the hop's refusal says what it cannot carry"
    )]
    let text = std::fmt::format(why);
    text
}

/// `read` over a query-string value: a string as itself, anything else as its JSON rendering.
fn with_scalar<R>(value: &Value, read: impl FnOnce(&str) -> R) -> R {
    match value.as_str() {
        Some(text) => read(text),
        None => read(&Zeroizing::new(value.to_string())),
    }
}

/// Percent-encode one path segment onto `out` against an allowlist, so no `/`, `?`, `#` or `%` in
/// an id can re-point the request line ([`compose`] refuses the dot segments, which the allowlist
/// passes).
fn percent_into(out: &mut String, raw: &str) {
    out.reserve(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 15)]));
        }
    }
}

#[cfg(test)]
#[path = "tests/binding_tests.rs"]
mod tests;
