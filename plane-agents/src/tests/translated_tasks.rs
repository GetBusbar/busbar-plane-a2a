// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::sunk::Sunk as Reply;
use busbar_plugin_sdk::plane::tag;
use busbar_plugin_sdk::records::{tag as generic, Records};

#[test]
fn an_unversioned_grpc_caller_sets_the_composed_http_calls_version() {
    let mut call = Call {
        binding: Binding::Grpc,
        v1: true,
        op: Op::GetTask,
        body: br#"{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"t"}}"#.to_vec(),
        ..Call::default()
    };
    let mut out = Reply::new();
    call.upstream_body = call.prepare_body(&call.body, None).expect("prepare");
    encode_call(&mut call, "/agent", &mut out, true).expect("encode");
    let versions: Vec<_> = Records::new(out.as_bytes())
        .flatten()
        .filter(|record| record.tag == generic::PAIR)
        .filter_map(|record| record.pair().ok())
        .filter(|(key, _)| key.eq_ignore_ascii_case("a2a-version"))
        .map(|(_, value)| value)
        .collect();
    assert_eq!(versions, [b"1.0".as_slice()]);
}

#[test]
fn outbound_sends_keep_only_the_resolved_task_reference() {
    for (binding, v1, op, method, tail) in [
        (Binding::JsonRpc, false, Op::Send, "message/send", ""),
        (
            Binding::JsonRpc,
            true,
            Op::Stream,
            "SendStreamingMessage",
            "",
        ),
        (Binding::Rest, false, Op::Stream, "", "/v1/message:stream"),
        (Binding::Rest, true, Op::Send, "", "/message:send"),
        (Binding::Grpc, true, Op::Send, "SendMessage", ""),
    ] {
        for key in ["referenceTaskIds", "reference_task_ids"] {
            for held in [false, true] {
                let mut message = serde_json::json!({
                    "messageId": "message-1",
                    "role": if v1 { "ROLE_USER" } else { "user" },
                    "parts": [{"text": "hello"}],
                });
                if !v1 {
                    message["parts"][0]["kind"] = serde_json::json!("text");
                }
                message[key] = serde_json::json!(["local-task", "another-task"]);
                if held {
                    message["taskId"] = serde_json::json!("local-task");
                }
                let params = serde_json::json!({"message": message});
                let request = if binding == Binding::Rest {
                    params
                } else {
                    serde_json::json!({
                        "jsonrpc": "2.0", "id": 1, "method": method, "params": params,
                    })
                };
                let original = serde_json::to_vec(&request).expect("JSON");
                for to in [
                    None,
                    Some(Leg::new(Binding::JsonRpc, false)),
                    Some(Leg::new(Binding::Rest, true)),
                    Some(Leg::new(Binding::Grpc, true)),
                ] {
                    let ids = if held {
                        task::Ids::held("local-task".to_owned(), "agent-task".to_owned())
                    } else {
                        task::Ids::fresh("new-task".to_owned())
                    };
                    let mut call = Call {
                        binding,
                        v1,
                        op,
                        tail: tail.to_owned(),
                        rpc_id: Some("1".to_owned()),
                        body: original.clone(),
                        ids: Some(ids),
                        far: to,
                        ..Call::default()
                    };
                    let mut out = Reply::new();
                    call.upstream_body = call.prepare_body(&call.body, None).expect("prepare");
                    encode_call(&mut call, "", &mut out, true).expect("encode");
                    let field = |tag| {
                        Records::new(out.as_bytes())
                            .flatten()
                            .find(|record| record.tag == tag)
                            .expect("outbound record")
                    };
                    let wire = field(tag::UP_BODY).body;
                    let to = to.unwrap_or_else(|| call.relay());
                    let composed;
                    let outbound = if to.binding == Binding::Grpc {
                        let path = field(generic::H_PATH).text().expect("path");
                        composed = grpc::compose(path, wire).expect("gRPC request");
                        composed.as_slice()
                    } else {
                        wire
                    };
                    let sent: serde_json::Value = serde_json::from_slice(outbound).expect("JSON");
                    let msg = if to.binding == Binding::Rest {
                        &sent["message"]
                    } else {
                        &sent["params"]["message"]
                    };
                    let refs = msg.get("referenceTaskIds").or_else(|| msg.get(key));
                    if held {
                        assert_eq!(refs, Some(&serde_json::json!(["agent-task"])));
                        assert_eq!(msg["taskId"], "agent-task");
                    } else {
                        assert!(refs.is_none_or(|refs| refs == &serde_json::json!([])));
                        assert!(msg.get("taskId").is_none());
                    }
                    assert_eq!(msg["parts"][0]["text"], "hello");
                    assert_eq!(call.body, original);
                }
            }
        }
    }
}

#[test]
fn encoding_a_resolved_task_uses_the_entire_agent_id() {
    for (method, suffix) in [
        ("GetTask", ""),
        ("CancelTask", ":cancel"),
        ("SubscribeToTask", ":subscribe"),
    ] {
        for (explicit, ours, far) in [
            (None, "local-task", "team/task"),
            (Some("direct-task"), "direct-task", "batch/direct"),
        ] {
            let mut request = serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": method,
                "params": {"name": format!("tasks/{ours}/child")}
            });
            if let Some(id) = explicit {
                request["params"]["id"] = serde_json::json!(id);
            }
            let body = serde_json::to_vec(&request).expect("JSON");
            let parsed = proto::parse_rpc(&json::parse(&body).expect("request")).expect("task");
            assert_eq!(parsed.task.as_deref(), Some(ours));

            for leg in [
                Leg::new(Binding::Rest, true),
                Leg::new(Binding::JsonRpc, false),
                Leg::new(Binding::Grpc, true),
            ] {
                let mut call = Call {
                    binding: Binding::JsonRpc,
                    v1: true,
                    op: parsed.op,
                    rpc_id: Some("1".to_owned()),
                    body: body.clone(),
                    ids: Some(task::Ids::held(ours.to_owned(), far.to_owned())),
                    far: Some(leg),
                    ..Call::default()
                };
                let mut out = Reply::new();
                call.upstream_body = call.prepare_body(&call.body, None).expect("prepare");
                encode_call(&mut call, "", &mut out, true).expect("encode");
                let field = |tag| {
                    Records::new(out.as_bytes())
                        .map(|record| record.expect("record"))
                        .find(|record| record.tag == tag)
                        .expect("field")
                };
                let path = field(generic::H_PATH).text().expect("path");
                if leg.binding == Binding::Rest {
                    let encoded = far.replace('/', "%2F");
                    assert_eq!(path, format!("/tasks/{encoded}{suffix}"));
                    continue;
                }
                let body = field(tag::UP_BODY).body;
                let composed;
                let body = if leg.binding == Binding::Grpc {
                    composed = grpc::compose(path, body).expect("gRPC request");
                    composed.as_slice()
                } else {
                    body
                };
                let sent: serde_json::Value = serde_json::from_slice(body).expect("JSON");
                assert_eq!(sent["params"]["id"], far);
                assert!(sent["params"].get("name").is_none());
            }
        }
    }
}

#[test]
fn v1_send_consumes_unknown_message_fields_before_forwarding() {
    for binding in [Binding::JsonRpc, Binding::Rest] {
        let params = serde_json::json!({"futureParameter": 1, "metadata": {"futureParameter": 2}, "message": {
            "messageId": "one", "role": "ROLE_USER", "parts": [{"text":"hello"}],
            "futureField": 7, "metadata": {"futureField": 8}
        }});
        let body = if binding == Binding::JsonRpc {
            serde_json::json!({"id":1,"jsonrpc":"2.0","method":"SendMessage","params":params})
        } else {
            params
        };
        let call = Call {
            binding,
            v1: true,
            op: Op::Send,
            body: body.to_string().into_bytes(),
            ..Call::default()
        };
        let prepared = call.prepare_body(&call.body, None).expect("prepare");
        let forwarded: serde_json::Value =
            serde_json::from_slice(prepared.as_deref().unwrap_or(&call.body)).expect("json");
        let params = if binding == Binding::JsonRpc {
            &forwarded["params"]
        } else {
            &forwarded
        };
        assert!(params.get("futureParameter").is_none());
        assert_eq!(params["metadata"]["futureParameter"], 2);
        let message = forwarded
            .pointer(if binding == Binding::JsonRpc {
                "/params/message"
            } else {
                "/message"
            })
            .expect("message");
        assert!(message.get("futureField").is_none());
        assert_eq!(message["metadata"]["futureField"], 8);
        assert_eq!(message["parts"][0]["text"], "hello");
    }
}

#[test]
fn card_declared_interface_path_emits_up_origin_path() {
    const BODY: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"messageId":"m1","role":"user","parts":[{"kind":"text","text":"hi"}]}}}"#;
    for (far, expected_path) in [
        (None, "/agent"),
        (Some(Leg::new(Binding::JsonRpc, true)), "/agent"),
        (Some(Leg::new(Binding::Rest, true)), "/agent/message:send"),
    ] {
        let mut call = Call {
            binding: Binding::JsonRpc,
            v1: false,
            op: Op::Send,
            rpc_id: Some("1".to_owned()),
            body: BODY.to_vec(),
            interface: Some(std::sync::Arc::from("/agent")),
            far,
            ..Call::default()
        };
        let mut out = Reply::new();
        call.upstream_body = call.prepare_body(&call.body, None).expect("prepare");
        encode_call(&mut call, "/agent", &mut out, true).expect("encode");
        let path = Records::new(out.as_bytes())
            .flatten()
            .find(|r| r.tag == generic::H_PATH)
            .and_then(|r| std::str::from_utf8(r.body).ok())
            .expect("UP_PATH");
        assert_eq!(path, expected_path);
        assert!(
            Records::new(out.as_bytes())
                .flatten()
                .any(|r| r.tag == tag::UP_ORIGIN_PATH),
            "card-declared interface path must emit UP_ORIGIN_PATH (far={far:?})"
        );
    }
    let mut plain = Call {
        binding: Binding::JsonRpc,
        v1: false,
        op: Op::Send,
        rpc_id: Some("1".to_owned()),
        body: BODY.to_vec(),
        ..Call::default()
    };
    let mut out = Reply::new();
    plain.upstream_body = plain.prepare_body(&plain.body, None).expect("prepare");
    encode_call(&mut plain, "/agent", &mut out, true).expect("encode");
    assert!(
        !Records::new(out.as_bytes())
            .flatten()
            .any(|r| r.tag == tag::UP_ORIGIN_PATH),
        "registration base without card interface must not emit UP_ORIGIN_PATH"
    );
}

#[test]
fn a_declared_path_is_dialled_only_under_the_configured_one() {
    const BODY: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hi"}]}}}"#;
    for (declared, base, dialled) in [
        ("/agent/v2", "/agent", "/agent/v2/message:send"),
        ("/agent", "/agent", "/agent/message:send"),
        ("/admin", "/agent", "/agent/message:send"),
        ("/agent-two", "/agent", "/agent/message:send"),
    ] {
        let mut call = Call {
            binding: Binding::JsonRpc,
            v1: true,
            op: Op::Send,
            rpc_id: Some("1".to_owned()),
            body: BODY.to_vec(),
            interface: Some(std::sync::Arc::from(declared)),
            far: Some(Leg::new(Binding::Rest, true)),
            ..Call::default()
        };
        let mut out = Reply::new();
        encode_call(&mut call, base, &mut out, true).expect("encode");
        let path = Records::new(out.as_bytes())
            .flatten()
            .find(|r| r.tag == generic::H_PATH)
            .and_then(|r| std::str::from_utf8(r.body).ok())
            .expect("a path")
            .to_owned();
        assert_eq!(path, dialled, "{declared} under {base}");
    }
}
