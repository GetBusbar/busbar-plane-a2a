// SPDX-License-Identifier: Apache-2.0
use crate::ir::{Event, Op, Request};

pub(super) const METHODS: &[(&str, Op)] = &[
    ("SendMessage", Op::Send),
    ("SendStreamingMessage", Op::Stream),
    ("GetTask", Op::GetTask),
    ("CancelTask", Op::CancelTask),
    ("SubscribeToTask", Op::Subscribe),
    ("CreateTaskPushNotificationConfig", Op::PushSet),
    ("ListTasks", Op::ListTasks),
    ("GetTaskPushNotificationConfig", Op::PushGet),
    ("ListTaskPushNotificationConfigs", Op::PushList),
    ("ListTaskPushNotificationConfig", Op::PushList),
    ("DeleteTaskPushNotificationConfig", Op::PushDelete),
    ("GetExtendedAgentCard", Op::ExtendedCard),
];

pub(super) const CODEC: super::Codec = super::Codec {
    read: super::rpc_input,
    write,
    payload: super::rpc_payload,
    answer,
};

fn write(request: Request<'_>, id: &str) -> Result<super::Outbound, super::RpcFail> {
    super::rpc_request(request, id, true, METHODS)
}

fn answer(op: Op, event: Event<'_>, id: &str) -> Result<Vec<u8>, super::RpcFail> {
    super::envelope(id, "result", None, &event.write(op, true))
}
