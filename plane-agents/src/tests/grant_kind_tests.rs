// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::sunk::Sunk as Reply;
use busbar_plugin_sdk::plane::{self, tag, EntitleAns, Respond, TrustAns};
use busbar_plugin_sdk::records::{Records, Writer};
use sonic_rs::{JsonValueTrait, Value};

use super::{grant, unexpected_push_nonce, unhashed, Call, Stage, CHECK_GATE};
use crate::json::Unread;
use crate::proto::{Binding, Op, RpcFail, CODE_REFUSED};
use crate::route::KIND_AGENT;
use crate::A2a;

/// What the caller's call sends the agent.
const BODY: &[u8] =
    br#"{"jsonrpc":"2.0","id":7,"method":"message/send","params":{"message":{"role":"user"}}}"#;

/// docs/a2a.md "The error vocabulary", row by row: each error's JSON-RPC code and the HTTP status A2A
/// section 5.4 binds to it.
const VOCABULARY: [(i64, u16); 14] = [
    (-32001, 404),
    (-32002, 409),
    (-32003, 400),
    (-32004, 400),
    (-32005, 415),
    (-32006, 502),
    (-32007, 400),
    (-32008, 400),
    (-32009, 400),
    (-32600, 400),
    (-32601, 404),
    (-32602, 400),
    (-32603, 500),
    (-32700, 400),
];

/// The plane with one registration, `billing`.
fn a2a() -> A2a {
    let bag = br#"{"format": 2, "public_url": null, "agents": {"billing": {"pin": "cert_spki", "reverify_ttl": "5s"}}}"#;
    let s = crate::migrate::settle(bag).expect("the bag settles");
    A2a {
        agents: crate::registrations(&s.agents).expect("the registrations are read"),
        card: None,
        resource_metadata: None,
        converted: None,
        push_ca: None,
        push_lookups: Default::default(),
        push_budgets: Default::default(),
        push_installs: Default::default(),
    }
}

/// A `message/send` to `billing` on `binding`, waiting on core's ENTITLE answer.
fn entitling(binding: Binding) -> Call {
    Call {
        binding,
        op: Op::Send,
        rpc_id: (binding == Binding::JsonRpc).then(|| "7".to_owned()),
        agent: Some("billing".to_owned()),
        body: BODY.to_vec(),
        stage: Stage::Entitling,
        ..Call::default()
    }
}

/// Core's ENTITLE_ANS for check 1.
fn entitled(granted: u32) -> Vec<u8> {
    let mut r = Reply::new();
    r.put_pod(tag::ENTITLE_ANS, &EntitleAns { check: 1, granted })
        .expect("fits");
    r.as_bytes().to_vec()
}

/// The HTTP status the caller was answered with.
fn status(out: &Reply) -> Option<u32> {
    Records::new(out.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::RESPOND)
        .and_then(|r| r.pod::<Respond>().ok().map(|r| r.status))
}

/// The body the caller was answered with, read.
fn body(out: &Reply) -> Value {
    let body = Records::new(out.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::BODY)
        .expect("the caller is answered");
    sonic_rs::from_slice(body.body).expect("the body is JSON")
}

fn count(out: &Reply, wanted: u16) -> usize {
    Records::new(out.as_bytes())
        .flatten()
        .filter(|r| r.tag == wanted)
        .count()
}

/// The JSON-RPC error's `data[0]` (the `ErrorInfo`) member `name`.
fn info(body: &Value, name: &str) -> Option<String> {
    body.get("error")
        .and_then(|e| e.get("data"))
        .and_then(|d| d.get(0))
        .and_then(|i| i.get(name))
        .and_then(|v| v.as_str().map(str::to_owned))
}

/// (a) The ENTITLE the plane states for an agent (`request` writes `grant(agent)` as its tail, verbatim) asks
/// the kind the plane declares, `agent`: a kind core never heard of is refused for every caller, so no real
/// grant would ever be judged.
#[test]
fn grant_kind_entitle_asks_the_declared_agent_kind() {
    assert_eq!(KIND_AGENT, "agent");
    assert_eq!(grant("billing"), "agent:billing");
    assert_eq!(grant("billing"), format!("{KIND_AGENT}:billing"));
}

/// (b) Core refuses the grant: the caller is answered 403 on JSON-RPC as on HTTP+JSON, the body the documented
/// error naming the grant, and nothing is asked of the trust book or forwarded.
#[test]
fn grant_kind_refused_grant_is_403_with_the_documented_error() {
    let a2a = a2a();
    for binding in [Binding::JsonRpc, Binding::Rest] {
        let mut s = entitling(binding);
        let mut out = Reply::new();
        a2a.core_answer(
            &mut s,
            plane::P_ENTITLE,
            &entitled(0),
            &mut out,
            &unhashed,
            unexpected_push_nonce,
        )
        .expect("answered");
        assert_eq!(status(&out), Some(403), "{binding:?}");
        assert_eq!(s.stage, Stage::Answered, "{binding:?}");
        assert_eq!(count(&out, tag::TRUST), 0, "{binding:?}");
        assert_eq!(count(&out, tag::FORWARD), 0, "{binding:?}");
        let body = body(&out);
        let error = body.get("error").expect("an error member");
        let message = error
            .get("message")
            .and_then(|m| m.as_str().map(str::to_owned));
        assert!(
            message
                .as_deref()
                .is_some_and(|m| m.contains("agent:billing")),
            "{binding:?}: {message:?}"
        );
        match binding {
            Binding::JsonRpc => {
                assert_eq!(body.get("jsonrpc").and_then(|v| v.as_str()), Some("2.0"));
                assert_eq!(body.get("id").and_then(|v| v.as_i64()), Some(7));
                assert_eq!(
                    error.get("code").and_then(|v| v.as_i64()),
                    Some(CODE_REFUSED)
                );
                assert_eq!(info(&body, "reason").as_deref(), Some("PERMISSION_DENIED"));
                assert_eq!(info(&body, "domain").as_deref(), Some("a2a-protocol.org"));
            }
            _ => {
                assert_eq!(error.get("code").and_then(|v| v.as_u64()), Some(403));
                assert_eq!(
                    error.get("status").and_then(|v| v.as_str()),
                    Some("PERMISSION_DENIED")
                );
            }
        }
    }
}

/// (c) Core grants it: the call goes on to the trust book (TRUST, nothing answered, nothing forwarded), and on
/// the book's DISTRUST_NONE to FORWARD, as before.
#[test]
fn grant_kind_granted_call_goes_on_to_trust_then_forward() {
    let a2a = a2a();
    let mut s = entitling(Binding::JsonRpc);
    let mut out = Reply::new();
    a2a.core_answer(
        &mut s,
        plane::P_ENTITLE,
        &entitled(1),
        &mut out,
        &unhashed,
        unexpected_push_nonce,
    )
    .expect("answered");
    assert_eq!(status(&out), None, "a granted call is not answered here");
    assert_eq!(count(&out, tag::TRUST), 1);
    assert_eq!(count(&out, tag::FORWARD), 0);
    assert_eq!(s.stage, Stage::Trusting);

    let mut trust = Reply::new();
    trust
        .put_pod_tail(
            tag::TRUST_ANS,
            &TrustAns {
                check: CHECK_GATE,
                verdict: plane::DISTRUST_NONE,
            },
            &[],
        )
        .expect("fits");
    let mut out = Reply::new();
    a2a.core_answer(
        &mut s,
        plane::P_TRUST,
        trust.as_bytes(),
        &mut out,
        &unhashed,
        unexpected_push_nonce,
    )
    .expect("answered");
    assert_eq!(status(&out), None);
    assert_eq!(count(&out, tag::FORWARD), 1);
    assert_eq!(s.stage, Stage::Forwarded);
}

/// (d) Every refusal `Call::refuse` answers carries the status the error vocabulary binds to its code, on
/// JSON-RPC as on HTTP+JSON; a refusal at a status (core's, or the plane's own) carries that status.
#[test]
fn grant_kind_every_refusal_carries_its_documented_status() {
    let documented = [
        RpcFail::parse_error("x"),
        RpcFail::unread(&Unread::TooDeep),
        RpcFail::invalid_request("x"),
        RpcFail::method_not_found("x"),
        RpcFail::invalid_params("x"),
        RpcFail::task_not_found("t"),
        RpcFail::push_not_supported("x"),
        RpcFail::extended_card_not_configured("x"),
        RpcFail::unsupported_operation(400, "x"),
    ];
    let at_status = [401, 403, 404, 429, 503].map(|http| RpcFail::refused(http, "x"));
    for fail in documented.iter().chain(at_status.iter()) {
        let expected = if fail.code == CODE_REFUSED {
            fail.http
        } else {
            VOCABULARY
                .iter()
                .find(|(code, _)| *code == fail.code)
                .map(|(_, http)| *http)
                .unwrap_or_else(|| panic!("{} is a row of the error vocabulary", fail.code))
        };
        for binding in [Binding::JsonRpc, Binding::Rest] {
            let mut s = Call {
                binding,
                rpc_id: (binding == Binding::JsonRpc).then(|| "7".to_owned()),
                ..Call::default()
            };
            let mut out = Reply::new();
            s.refuse(&mut out, fail).expect("answered");
            // On JSON-RPC an A2A or JSON-RPC error is a served response (`200`); a refusal keeps its status.
            let expected = if binding == Binding::JsonRpc && fail.code != CODE_REFUSED {
                200
            } else {
                expected
            };
            assert_eq!(
                status(&out),
                Some(u32::from(expected)),
                "{binding:?} {} ({})",
                fail.code,
                fail.reason
            );
            if binding == Binding::JsonRpc {
                let body = body(&out);
                let code = body
                    .get("error")
                    .and_then(|e| e.get("code"))
                    .and_then(|v| v.as_i64());
                assert_eq!(code, Some(fail.code));
            }
        }
    }
}
