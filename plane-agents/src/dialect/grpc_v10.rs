// SPDX-License-Identifier: Apache-2.0
use crate::ir::{Event, Op, Request};

pub(super) const CODEC: super::Codec = super::Codec {
    read,
    write,
    payload: |value, _| Ok(value),
    answer,
};

fn read(op: Op, body: &[u8], _: &str) -> Result<super::Input, super::RpcFail> {
    request_params(op, body).map(super::Input::Body)
}

fn write(request: Request<'_>, _: &str) -> Result<super::Outbound, super::RpcFail> {
    let (name, message) = super::write_request(request)?;
    Ok(super::Outbound {
        method: "POST",
        path: format!("{}{name}", super::SERVICE),
        content_type: Some("application/grpc"),
        body: super::frame(&message),
    })
}

fn answer(op: Op, event: Event<'_>, _: &str) -> Result<Vec<u8>, super::RpcFail> {
    let message = super::write_answer(op, &event.write(op, true))?;
    Ok(super::frame(&message))
}

pub(crate) fn request_params(op: Op, body: &[u8]) -> Result<sonic_rs::Value, super::RpcFail> {
    super::read_request(op, super::unframe_one(body)?)
}
