// SPDX-License-Identifier: Apache-2.0
use crate::ir::{Event, Op, Request};

pub(super) const CODEC: super::Codec = super::Codec {
    read,
    write,
    payload: super::bare_payload,
    answer,
};

fn read(op: Op, body: &[u8], tail: &str) -> Result<super::Input, super::RpcFail> {
    super::rest_params(op, body, tail).map(super::Input::Body)
}

fn write(request: Request<'_>, _: &str) -> Result<super::Outbound, super::RpcFail> {
    super::rest_outbound(request, "", true)
}

fn answer(op: Op, event: Event<'_>, _: &str) -> Result<Vec<u8>, super::RpcFail> {
    super::bytes_of(&event.write(op, true))
}
