// SPDX-License-Identifier: Apache-2.0
//! Binding/version registry. Shared envelope and path rules are used by both revisions.
use crate::grpc::{frame, unframe_one, unpercent, SERVICE};
use crate::grpc_model::{read_request, write_answer, write_request};
use crate::ir::RpcFail;
use crate::ir::{wire::J, Event, Op, Request};
use crate::json::parse;
use crate::json::Value;
use crate::leg::Leg;
use crate::proto::Binding;

pub(crate) use busbar_plugin_sdk::jsonrpc::origin_admitted;

mod ag_ui;
pub(crate) use ag_ui::stream::{AdmittedRun, CARRIED};
pub use ag_ui::stream::{RunFrame, RunStream, RunSubmission, StreamError, RUN_PROTOCOL};
pub use ag_ui::RunExchange;
pub(crate) use ag_ui::{chat, BrowserLine};

mod grpc_v03;
mod grpc_v10;
mod http_json;
mod jsonrpc;
// busbar:request-path
#[cfg_attr(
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
mod params_v03;
// busbar:request-path
#[cfg_attr(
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
mod params_v10;

pub(crate) struct Codec {
    read: fn(Op, &[u8], &str) -> Result<Input, RpcFail>,
    write: fn(Request<'_>, &str) -> Result<Outbound, RpcFail>,
    pub(crate) answer: fn(Op, Event<'_>, &str) -> Result<Vec<u8>, RpcFail>,
}

pub(crate) fn codec(line: Leg) -> Result<&'static Codec, RpcFail> {
    Ok(match (line.binding, line.v1) {
        (Binding::JsonRpc, false) => &jsonrpc::V03,
        (Binding::JsonRpc, true) => &jsonrpc::V10,
        (Binding::Rest, false) => &http_json::V03,
        (Binding::Rest, true) => &http_json::V10,
        (Binding::Grpc, true) => &grpc_v10::CODEC,
        (Binding::Grpc, false) => return Err(grpc_v03::refusal(b"0.3")),
    })
}

pub(crate) use http_json::{
    respell_answer_v03, rest_v03, send_body_v03, send_body_v03_proto, REST_V03_PREFIX,
};
pub(crate) use jsonrpc::operation;
pub(crate) use params_v03::{
    check as check_params_v03, check_history_query as check_history_query_v03,
};
pub(crate) use params_v10::{
    check as check_params_v10, check_history_query as check_history_query_v10,
};

pub(crate) fn grpc_version(version: Option<&[u8]>) -> Option<RpcFail> {
    let version = version?.trim_ascii();
    (!version.is_empty()
        && !crate::proto::version_major(version).is_some_and(|major| major == b"1"))
    .then(|| grpc_v03::refusal(version))
}

enum Input {
    Envelope(Value),
    Body(Value),
}

impl Input {
    fn params(&self) -> Option<&Value> {
        match self {
            Self::Envelope(root) => root.get("params"),
            Self::Body(root) => Some(root),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct TaskBinding<'a> {
    pub(crate) far: &'a str,
    pub(crate) tenant: Option<&'a str>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn translate_bound_with_tenant(
    op: Op,
    from: Leg,
    to: Leg,
    body: &[u8],
    tail: &str,
    id: &str,
    resolved: Option<TaskBinding<'_>>,
    interface_tenant: Option<&str>,
) -> Result<Outbound, RpcFail> {
    let (source, target) = (from, to);
    let from = codec(from)?;
    let to = codec(to)?;
    let input = (from.read)(op, body, tail)?;
    let params = input.params();
    // The reader, the hooks and the writer could each pick another occurrence.
    if params.is_some_and(crate::json::repeated_keys) {
        return Err(RpcFail::invalid_params(crate::proto::REPEATED));
    }
    let mut request = Request::read(op, params, source.v1, target.v1)?;
    if let Some(binding) = resolved {
        let actual = match request.tenant() {
            None => None,
            Some(value) => {
                let text = value
                    .as_str()
                    .ok_or_else(|| RpcFail::invalid_params("tenant must be a string"))?;
                (!text.is_empty()).then_some(text)
            }
        };
        let rest_without_tenant = source.binding == Binding::Rest && source.v1 && actual.is_none();
        if !rest_without_tenant && actual != binding.tenant {
            return Err(RpcFail::task_not_found(binding.far));
        }
        if rest_without_tenant {
            if let Some(tenant) = binding.tenant {
                request.resolve_tenant(tenant.to_owned());
            }
        }
    }
    if let Some(t) = interface_tenant.filter(|_| target.v1 && request.tenant().is_none()) {
        request.resolve_tenant(t.to_owned());
    }
    // Resource names may have child segments, so the opaque id from the task record is preferred to parsing the
    // rewritten name.
    if let Some(task) = resolved
        .map(|b| b.far)
        .or_else(|| params.and_then(crate::proto::task_reference))
    {
        request.resolve_id(task.to_owned());
    }
    if target.binding == Binding::Rest {
        // Carry a 1.0 tenant (from a 1.0 caller or from the target interface) on a 1.0 REST route.
        request.tenant_to_route(target.v1);
    }
    (to.write)(request, id)
}

/// Only the plane's own mirror enters the upstream registration writer.
pub(crate) fn registration(
    to: Leg,
    config: crate::ir::PushConfig<'_>,
) -> Result<Outbound, RpcFail> {
    let mut request = Request::registration(config);
    if to.binding == Binding::Rest {
        request.tenant_to_route(to.v1);
    }
    (codec(to)?.write)(request, "1")
}

pub(crate) fn bytes_of(j: &J<'_>) -> Result<Vec<u8>, RpcFail> {
    busbar_plugin_sdk::json::to_vec(j).map_err(|e| RpcFail::invalid_params(&e.to_string()))
}

#[derive(Debug)]
pub(crate) struct Outbound {
    pub(crate) method: &'static str,
    pub(crate) path: String,
    pub(crate) content_type: Option<&'static str>,
    pub(crate) body: Vec<u8>,
}

fn never() -> RpcFail {
    RpcFail::invalid_params("this operation is never sent to an agent")
}
