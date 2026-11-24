// SPDX-License-Identifier: Apache-2.0
//! JSON-RPC request and result envelopes common to both method vocabularies.
use super::{never, Codec, Input, Outbound};
use crate::ir::{wire::J, Op, RpcFail};
use sonic_rs::{JsonValueTrait, Value};
mod v03;
mod v10;
pub(super) const V03: Codec = v03::CODEC;
pub(super) const V10: Codec = v10::CODEC;

/// A slash identifies the legacy method vocabulary. The caller's version and its operation
/// therefore come from the same name the writer emits.
pub(crate) fn operation(method: &str) -> Option<Op> {
    let methods = if method.contains('/') {
        v03::METHODS
    } else {
        v10::METHODS
    };
    methods
        .iter()
        .find_map(|&(word, op)| (word == method).then_some(op))
}

fn rpc_request(
    request: crate::ir::Request<'_>,
    id: &str,
    v1: bool,
    methods: &[(&str, Op)],
) -> Result<Outbound, RpcFail> {
    let method = methods
        .iter()
        .find_map(|&(name, op)| (op == request.op).then_some(name))
        .ok_or_else(never)?;
    Ok(Outbound {
        method: "POST",
        path: String::new(),
        content_type: Some("application/json"),
        body: envelope(id, "method", Some(method), &request.write(v1))?,
    })
}

fn rpc_input(_: Op, body: &[u8], _: &str) -> Result<Input, RpcFail> {
    super::parse(body)
        .map(Input::Envelope)
        .map_err(|e| RpcFail::unread(&e))
}

fn rpc_payload(value: &Value, status: u16) -> Result<&Value, RpcFail> {
    if let Some(error) = value.get("error").filter(|e| !e.is_null()) {
        return Err(rpc_error(error, status));
    }
    if !(200..300).contains(&status) {
        let http = if (400..600).contains(&status) {
            status
        } else {
            502
        };
        return Err(RpcFail::refused(http, "the agent refused the request"));
    }
    value
        .get("result")
        .ok_or_else(|| super::invalid_answer("the agent's JSON-RPC answer carries no result"))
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

/// A JSON-RPC `error` member, as the A2A error it names.
fn rpc_error(error: &Value, status: u16) -> RpcFail {
    let code = error.get("code").as_i64().unwrap_or(-32603);
    let message = error
        .get("message")
        .and_then(|m| m.as_str())
        .unwrap_or("the agent refused the request");
    if code == crate::ir::CODE_REFUSED && (400..600).contains(&status) {
        RpcFail::refused(status, message)
    } else {
        super::fail_of(code, message)
    }
}
