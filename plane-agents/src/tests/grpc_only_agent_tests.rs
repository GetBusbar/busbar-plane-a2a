// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! rc1 promise suite (CHANGELOG 1.6.0 "gRPC-only A2A agents are dialled"): an A2A agent whose verified card declares
//! only the gRPC binding is reached over gRPC, whichever binding the caller used, and the call is spelled as a
//! gRPC message of the A2A service.

use super::*;

/// Every caller binding reaches a gRPC-only agent on its one declared leg and its `message/send` goes out as one
/// gRPC-framed `lf.a2a.v1.A2AService/SendMessage` request.
#[test]
fn an_a2a_agent_that_declares_only_grpc_is_dialled_over_grpc_from_every_caller_binding() {
    let card = br#"{"supportedInterfaces":[{"url":"agent.internal:50051","protocolBinding":"GRPC","protocolVersion":"1.0"}]}"#;
    let word = declared(card);
    assert_eq!(legs(word).collect::<Vec<_>>(), [GRPC_V10]);
    for (caller, body, tail) in [
        (JSONRPC_V03, SEND_V03_RPC, ""),
        (JSONRPC_V10, SEND_V10_RPC, ""),
        (REST_V03, SEND_V03_REST, "/v1/message:send"),
        (REST_V10, SEND_V10_REST, "/message:send"),
    ] {
        assert_eq!(
            reach(word, caller, caller),
            Reach::Over(GRPC_V10),
            "{caller:?}"
        );
        let rpc_id = (caller.binding == Binding::JsonRpc).then_some("1");
        let sent = request(
            Op::Send,
            caller,
            GRPC_V10,
            body.as_bytes(),
            tail,
            rpc_id,
            None,
        )
        .expect("spelled on the gRPC leg");
        assert_eq!(sent.path, "/lf.a2a.v1.A2AService/SendMessage", "{caller:?}");
        assert_eq!(sent.content_type, Some("application/grpc"), "{caller:?}");
        assert_eq!(sent.body[0], 0, "{caller:?}: an uncompressed gRPC message");
        let framed = u32::from_be_bytes(sent.body[1..5].try_into().expect("a 5-byte prefix"));
        assert_eq!(
            usize::try_from(framed).expect("fits"),
            sent.body.len() - 5,
            "{caller:?}: one whole gRPC message"
        );
    }
}
