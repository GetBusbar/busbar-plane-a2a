// SPDX-License-Identifier: Apache-2.0
use crate::ir::{Event, Op, Request};

pub(super) const CODEC: super::Codec = super::Codec {
    read,
    write,
    payload: super::bare_payload,
    answer,
};

fn read(op: Op, body: &[u8], tail: &str) -> Result<super::Input, super::RpcFail> {
    let tail = if rest_v03(tail) {
        &tail[REST_V03_PREFIX.len()..]
    } else {
        tail
    };
    super::rest_params(op, body, tail).map(super::Input::Body)
}

fn write(request: Request<'_>, _: &str) -> Result<super::Outbound, super::RpcFail> {
    super::rest_outbound(request, REST_V03_PREFIX, false)
}

fn answer(op: Op, event: Event<'_>, _: &str) -> Result<Vec<u8>, super::RpcFail> {
    super::bytes_of(&event.write(op, false))
}

/// The prefix A2A 0.3.0's HTTP+JSON binding puts before every route (A2A 0.3.0 section 3.2: `/v1/message:send`,
/// `/v1/tasks/{id}`, `/v1/card`); A2A 1.0's routes have none.
pub(crate) const REST_V03_PREFIX: &str = "/v1";

/// `rest` (the path after the mount and agent) is spelled on A2A 0.3.0's HTTP+JSON routes: under `/v1/`.
pub(crate) fn rest_v03(rest: &str) -> bool {
    rest.strip_prefix(REST_V03_PREFIX)
        .is_some_and(|after| after.starts_with('/'))
}
