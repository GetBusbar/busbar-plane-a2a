// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image (describe, check, open; the conformance cases it answers itself; a call through ENTITLE, TRUST, the card
//! look and the call's own exchange; task lookups; a denied caller; the failed, exhausted and cut attempts; a
//! hook's rewrite; the sighting probe; a pushed callback; the browser run line; a cancelled session; and the
//! refusal renders) was recorded from the image before its port to the typed interface, and the image must answer
//! exactly it. A changed byte fails here with the transcript.

#[allow(dead_code)]
mod golden;

use busbar_plugin_sdk::fail::refused;
use busbar_plugin_sdk::plane::{
    self as wire, P_BODY, P_END, P_ENTITLE, P_ERROR, P_EXHAUSTED, P_HEAD, P_JUDGED, P_LOOKUP,
    P_TRUST, RENDER_CATALOG, RENDER_REFUSAL, TGT_SIGHT,
};
use busbar_plugin_sdk::records::Reply;
use golden::{core, head, refusal, up, Open, Render, Req, Script, Step, Tgt};

/// One ID_SUBJECT record: the verified subject `alice`.
const ALICE: &[u8] = &[
    0x50, 0, 0, 0, 5, 0, 0, 0, b'a', b'l', b'i', b'c', b'e', 0, 0, 0,
];
const JSON: &[(&str, &str)] = &[("content-type", "application/json")];
const GRPC: &[(&str, &str)] = &[("content-type", "application/grpc")];

const OPEN: &[u8] =
    br#"{"format":2,"public_url":"https://gw.example","agents":{"vendor":{"pin":"cert_spki"}}}"#;
const OPEN_BARE: &[u8] =
    br#"{"format":2,"public_url":null,"agents":{"vendor":{"pin":"cert_spki"}}}"#;
const OPEN_BROWSER: &[u8] = br#"{"format":2,"public_url":"https://gw.example","agents":{"vendor":{"pin":"cert_spki"},"browser":{"protocol":"ag-ui","pin":"mtls"}}}"#;
const OPEN_BAD: &[u8] = br#"{"format":3,"agents":{}}"#;

const CARD: &[u8] = br#"{"protocolVersion":"0.3.0","name":"vendor","description":"d","url":"https://agent.example.com/a2a","preferredTransport":"JSONRPC","version":"1","capabilities":{"streaming":true,"pushNotifications":false},"defaultInputModes":["text"],"defaultOutputModes":["text"],"skills":[]}"#;
const SEND: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"messageId":"m1","role":"user","kind":"message","parts":[{"kind":"text","text":"hello"}]}}}"#;
const SEND_V1: &[u8] = br#"{"jsonrpc":"2.0","id":2,"method":"SendMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hello"}]}}}"#;
const STREAM: &[u8] = br#"{"jsonrpc":"2.0","id":3,"method":"message/stream","params":{"message":{"messageId":"m2","role":"user","kind":"message","parts":[{"kind":"text","text":"hello"}]}}}"#;
const GET_TASK: &[u8] = br#"{"jsonrpc":"2.0","id":4,"method":"tasks/get","params":{"id":"t1"}}"#;
const CANCEL_TASK: &[u8] =
    br#"{"jsonrpc":"2.0","id":5,"method":"tasks/cancel","params":{"id":"t1"}}"#;
const SEND_PUSH: &[u8] = br#"{"jsonrpc":"2.0","id":6,"method":"message/send","params":{"message":{"messageId":"m3","role":"user","kind":"message","parts":[{"kind":"text","text":"hi"}]},"configuration":{"pushNotificationConfig":{"url":"https://hooks.example.com/a2a/cb","token":"tok"}}}}"#;
const SET_PUSH: &[u8] = br#"{"jsonrpc":"2.0","id":7,"method":"tasks/pushNotificationConfig/set","params":{"taskId":"t1","pushNotificationConfig":{"url":"https://hooks.example.com/a2a/cb","token":"tok"}}}"#;
const LIST: &[u8] = br#"{"jsonrpc":"2.0","id":8,"method":"ListTasks","params":{"pageSize":5}}"#;
const RESULT: &[u8] = br#"{"jsonrpc":"2.0","id":1,"result":{"kind":"task","id":"far1","contextId":"c1","status":{"state":"completed"},"artifacts":[{"artifactId":"a1","parts":[{"kind":"text","text":"done"}]}]}}"#;
const SSE: &[u8] = b"data: {\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"kind\":\"task\",\"id\":\"far2\",\"contextId\":\"c2\",\"status\":{\"state\":\"working\"}}}\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"kind\":\"status-update\",\"taskId\":\"far2\",\"contextId\":\"c2\",\"status\":{\"state\":\"completed\"},\"final\":true}}\n\n";
const RUN: &[u8] = br#"{"threadId":"th1","runId":"r1","messages":[{"id":"u1","role":"user","content":"hi"}],"tools":[],"context":[],"state":{},"forwardedProps":{}}"#;
const RUN_SSE: &[u8] = b"data: {\"type\":\"RUN_STARTED\",\"threadId\":\"th1\",\"runId\":\"r1\"}\n\ndata: {\"type\":\"RUN_FINISHED\",\"threadId\":\"th1\",\"runId\":\"r1\"}\n\n";

fn req(route: u32, method: &'static str, path: &'static str, body: &'static [u8]) -> Req<'static> {
    Req {
        route,
        method,
        path,
        headers: JSON,
        identity: ALICE,
        body,
        ..Req::default()
    }
}

fn rpc(body: &'static [u8]) -> Req<'static> {
    req(5, "POST", "/a2a", body)
}

fn agent(protocol: &'static str, upstream: &'static str, attempt: u32) -> Tgt<'static> {
    Tgt {
        attempt,
        protocol,
        member: upstream,
        upstream,
        base_path: "/a2a",
        ..Tgt::default()
    }
}

fn entitle(check: u32, granted: u32) -> Step<'static> {
    let mut r = Reply::new();
    r.put_pod(wire::tag::ENTITLE_ANS, &wire::EntitleAns { check, granted })
        .expect("ENTITLE_ANS");
    core(P_ENTITLE, r.as_bytes().to_vec())
}

fn trust(check: u32, verdict: u32) -> Step<'static> {
    let mut r = Reply::new();
    r.put_pod_tail(
        wire::tag::TRUST_ANS,
        &wire::TrustAns { check, verdict },
        &[],
    )
    .expect("TRUST_ANS");
    core(P_TRUST, r.as_bytes().to_vec())
}

fn judged(check: u32, verdict: u32) -> Step<'static> {
    let mut r = Reply::new();
    r.put_pod_tail(
        wire::tag::JUDGE_ANS,
        &wire::JudgeAns { check, verdict },
        &[],
    )
    .expect("JUDGE_ANS");
    core(P_JUDGED, r.as_bytes().to_vec())
}

fn hit(key: &str, value: &str) -> Step<'static> {
    let mut tail = key.as_bytes().to_vec();
    tail.extend_from_slice(value.as_bytes());
    let mut r = Reply::new();
    r.put_pod_tail(
        wire::tag::LOOKUP_HIT,
        &wire::LookupHit {
            lookup: 0,
            key_len: key.len() as u32,
        },
        &tail,
    )
    .expect("LOOKUP_HIT");
    core(P_LOOKUP, r.as_bytes().to_vec())
}

fn on(exchange: u32, flags: u32, bytes: &[u8]) -> Step<'static> {
    Step::Piece {
        from: wire::FROM_UPSTREAM,
        exchange,
        flags,
        bytes: bytes.to_vec(),
    }
}

/// The card look (exchange 0): fetched, then the book's word on the card just sighted.
fn look(tgt: Tgt<'static>) -> Vec<Step<'static>> {
    vec![
        Step::Upstream(tgt),
        up(P_HEAD, head(200, JSON)),
        up(P_BODY, CARD.to_vec()),
        up(P_END, Vec::new()),
        trust(3, wire::DISTRUST_NONE),
    ]
}

/// A call through the grant, the gate and the look, then its own exchange answered `body` and ended.
fn called(label: &'static str, request: Req<'static>, answer: &'static [u8]) -> Script<'static> {
    let mut steps = vec![entitle(1, 1), trust(1, wire::DISTRUST_NONE)];
    steps.extend(look(agent("a2a", "vendor", 0)));
    steps.extend([
        on(1, P_HEAD, &head(200, JSON)),
        on(1, P_BODY, answer),
        on(1, P_END, &[]),
        Step::End,
    ]);
    Script {
        label,
        open: Open::Request(request),
        steps,
    }
}

fn local(label: &'static str, request: Req<'static>) -> Script<'static> {
    Script {
        label,
        open: Open::Request(request),
        steps: vec![Step::End],
    }
}

fn case(
    label: &'static str,
    route: u32,
    method: &'static str,
    path: &'static str,
    body: &'static [u8],
) -> Script<'static> {
    local(label, req(route, method, path, body))
}

fn conformance() -> Vec<Script<'static>> {
    vec![
        case("conf.not-json", 5, "POST", "/a2a", b"{not json"),
        case("conf.empty", 5, "POST", "/a2a", b""),
        case("conf.array", 5, "POST", "/a2a", b"[]"),
        case("conf.unknown-method", 5, "POST", "/a2a", br#"{"jsonrpc":"2.0","id":1,"method":"tasks/launch","params":{}}"#),
        case("conf.send-no-name", 5, "POST", "/a2a", br#"{"jsonrpc":"2.0","id":1,"method":"sendMessage","params":{}}"#),
        case("conf.rest-nothing", 6, "GET", "/a2a/nothing", b""),
        case("conf.rest-delete", 6, "DELETE", "/a2a/tasks/t1", b""),
        case("conf.rest-nobody", 4, "POST", "/a2a/agents/nobody/message:send", br#"{"message":{"messageId":"m1","parts":[]}}"#),
        case("conf.rest-send", 6, "POST", "/a2a/message:send", br#"{"message":{"messageId":"m1","parts":[]}}"#),
        case("conf.card", 1, "GET", "/.well-known/agent-card.json", b""),
        case("conf.agent-card", 2, "GET", "/a2a/agents/vendor/.well-known/agent-card.json", b""),
        case("conf.extended-card", 4, "GET", "/a2a/agents/vendor/extendedAgentCard", b""),
        case("conf.client-push", 4, "POST", "/a2a/agents/vendor/message:send", br#"{"message":{"messageId":"m1","role":"user","parts":[]},"configuration":{"pushNotificationConfig":{"url":"https://hooks.example.com/a2a/cb","authentication":{"schemes":["Bearer"],"credentials":"caller-secret"}}}}"#),
        case("unknown-route", 99, "POST", "/nowhere", b"{}"),
        case("resource-metadata", 13, "GET", "/.well-known/oauth-protected-resource/a2a", b""),
        local("bad-content-type", Req { headers: &[("content-type", "text/plain")], ..rpc(b"x") }),
    ]
}

fn flows() -> Vec<Script<'static>> {
    let mut v = conformance();
    v.push(called("send", rpc(SEND), RESULT));
    v.push(called("send-v1", rpc(SEND_V1), RESULT));
    v.push(called(
        "rest-send",
        req(
            4,
            "POST",
            "/a2a/agents/vendor/message:send",
            br#"{"message":{"messageId":"m1","role":"user","parts":[{"text":"hello"}]}}"#,
        ),
        br#"{"task":{"id":"far1","contextId":"c1","status":{"state":"TASK_STATE_COMPLETED"}}}"#,
    ));
    // A streamed call: the answer arrives as events.
    let mut steps = vec![entitle(1, 1), trust(1, wire::DISTRUST_NONE)];
    steps.extend(look(agent("a2a", "vendor", 0)));
    steps.extend([
        on(
            1,
            P_HEAD,
            &head(200, &[("content-type", "text/event-stream")]),
        ),
        on(1, P_BODY, &SSE[..90]),
        on(1, P_BODY, &SSE[90..]),
        on(1, P_END, &[]),
        Step::End,
    ]);
    v.push(Script {
        label: "stream",
        open: Open::Request(rpc(STREAM)),
        steps,
    });
    // An existing task: found, then the same walk.
    for (label, body) in [("get-task", GET_TASK), ("cancel-task", CANCEL_TASK)] {
        let mut steps = vec![
            hit("task/t1", "vendor\nworking\nfar1"),
            trust(1, wire::DISTRUST_NONE),
        ];
        steps.extend(look(agent("a2a", "vendor", 0)));
        steps.extend([
            on(1, P_HEAD, &head(200, JSON)),
            on(1, P_BODY, RESULT),
            on(1, P_END, &[]),
            Step::End,
        ]);
        v.push(Script {
            label,
            open: Open::Request(rpc(body)),
            steps,
        });
    }
    v.push(Script {
        label: "get-task-unknown",
        open: Open::Request(rpc(GET_TASK)),
        steps: vec![core(P_LOOKUP, Vec::new()), Step::End],
    });
    v.push(Script {
        label: "get-task-finished",
        open: Open::Request(rpc(GET_TASK)),
        steps: vec![hit("task/t1", "vendor\ncompleted\nfar1"), Step::End],
    });
    // Refused: no grant; the book will not serve the agent; each ending.
    v.push(Script {
        label: "denied",
        open: Open::Request(rpc(SEND)),
        steps: vec![entitle(1, 0), Step::End],
    });
    for (label, verdict) in [
        ("quarantined", wire::DISTRUST_QUARANTINED),
        ("unknown", wire::DISTRUST_UNKNOWN),
    ] {
        v.push(Script {
            label,
            open: Open::Request(rpc(SEND)),
            steps: vec![entitle(1, 1), trust(1, verdict), Step::End],
        });
    }
    v.push(Script {
        label: "resighted-changed",
        open: Open::Request(rpc(SEND)),
        steps: {
            let mut steps = vec![entitle(1, 1), trust(1, wire::DISTRUST_NONE)];
            steps.push(Step::Upstream(agent("a2a", "vendor", 0)));
            steps.extend([
                up(P_HEAD, head(200, JSON)),
                up(P_BODY, CARD.to_vec()),
                up(P_END, Vec::new()),
                trust(3, wire::DISTRUST_CHANGED),
                Step::End,
            ]);
            steps
        },
    });
    // The card cannot be fetched: retried, then exhausted.
    v.push(Script {
        label: "card-down",
        open: Open::Request(rpc(SEND)),
        steps: vec![
            entitle(1, 1),
            trust(1, wire::DISTRUST_NONE),
            Step::Upstream(agent("a2a", "vendor", 0)),
            up(P_HEAD, head(503, JSON)),
            up(P_END, Vec::new()),
            Step::Upstream(agent("a2a", "vendor", 1)),
            up(P_HEAD, head(429, &[("retry-after", "7")])),
            up(P_END, Vec::new()),
            core(
                P_EXHAUSTED,
                refusal(503, refused::R_NO_ROUTE, "every member failed"),
            ),
            Step::End,
        ],
    });
    v.push(Script {
        label: "other-agent",
        open: Open::Request(rpc(SEND)),
        steps: vec![
            entitle(1, 1),
            trust(1, wire::DISTRUST_NONE),
            Step::Upstream(agent("a2a", "other", 0)),
            Step::End,
        ],
    });
    // The call's own exchange fails: a rejected head, a cut stream.
    for (label, status) in [("agent-422", 422), ("agent-500", 500), ("agent-401", 401)] {
        let mut steps = vec![entitle(1, 1), trust(1, wire::DISTRUST_NONE)];
        steps.extend(look(agent("a2a", "vendor", 0)));
        steps.extend([
            on(1, P_HEAD, &head(status, JSON)),
            on(
                1,
                P_BODY,
                br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"no"}}"#,
            ),
            on(1, P_END, &[]),
            core(
                P_EXHAUSTED,
                refusal(502, refused::R_NO_ROUTE, "no member answered"),
            ),
            Step::End,
        ]);
        v.push(Script {
            label,
            open: Open::Request(rpc(SEND)),
            steps,
        });
    }
    let mut steps = vec![entitle(1, 1), trust(1, wire::DISTRUST_NONE)];
    steps.extend(look(agent("a2a", "vendor", 0)));
    steps.extend([
        on(1, P_HEAD, &head(200, JSON)),
        on(1, P_BODY, &RESULT[..40]),
        on(1, P_ERROR, &refusal(502, refused::R_NO_ROUTE, "reset")),
        Step::End,
    ]);
    v.push(Script {
        label: "cut",
        open: Open::Request(rpc(SEND)),
        steps,
    });
    // A hook's rewrite of the conversation, and one that does not fit.
    for (label, rewrite) in [
        (
            "rewrite",
            &br#"{"messages":[{"role":"user","text":"rewritten"}]}"#[..],
        ),
        ("rewrite-bad", &b"nonsense"[..]),
    ] {
        let mut steps = vec![
            entitle(1, 1),
            trust(1, wire::DISTRUST_NONE),
            Step::Rewrite(rewrite),
        ];
        steps.extend(look(agent("a2a", "vendor", 0)));
        steps.extend([
            on(1, P_HEAD, &head(200, JSON)),
            on(1, P_BODY, RESULT),
            on(1, P_END, &[]),
            Step::End,
        ]);
        v.push(Script {
            label,
            open: Open::Request(rpc(SEND)),
            steps,
        });
    }
    // The call names no agent in a deployment with several, and the cancelled session.
    v.push(Script {
        label: "cancelled",
        open: Open::Request(rpc(SEND)),
        steps: vec![entitle(1, 1)],
    });
    // A push callback set inline, judged; a push-config set and a list.
    v.push(Script {
        label: "send-push",
        open: Open::Request(rpc(SEND_PUSH)),
        steps: vec![judged(1, 0), Step::End],
    });
    v.push(Script {
        label: "set-push",
        open: Open::Request(rpc(SET_PUSH)),
        steps: vec![
            hit("task/t1", "vendor\nworking\nfar1"),
            judged(1, 0),
            Step::End,
        ],
    });
    v.push(Script {
        label: "list",
        open: Open::Request(rpc(LIST)),
        steps: vec![entitle(1, 1), core(P_LOOKUP, Vec::new()), Step::End],
    });
    // The agent's push arriving at busbar's callback endpoint.
    v.push(Script {
        label: "push-in",
        open: Open::Request(Req {
            headers: &[
                ("content-type", "application/json"),
                ("x-a2a-notification-token", "nope"),
            ],
            ..req(
                11,
                "POST",
                "/a2a/push",
                br#"{"kind":"task","id":"far1","status":{"state":"completed"}}"#,
            )
        }),
        steps: vec![Step::End],
    });
    // The operator's verbs.
    v.push(case("admin-health", 8, "GET", "/health", b""));
    v.push(case(
        "admin-connect-unknown",
        9,
        "POST",
        "/agents/nobody/connect",
        b"",
    ));
    v.push(Script {
        label: "admin-connect",
        open: Open::Request(req(9, "POST", "/agents/vendor/connect", b"")),
        steps: vec![
            Step::Upstream(agent("a2a", "vendor", 0)),
            up(P_HEAD, head(200, JSON)),
            up(P_BODY, CARD.to_vec()),
            up(P_END, Vec::new()),
            trust(1, wire::DISTRUST_NONE),
            Step::End,
        ],
    });
    // gRPC: a version this line does not speak, and one framed call.
    v.push(Script {
        label: "grpc-version",
        open: Open::Request(Req {
            headers: &[("content-type", "application/grpc"), ("a2a-version", "0.3")],
            ..req(10, "POST", "/lf.a2a.v1.A2AService/SendMessage", b"")
        }),
        steps: vec![Step::End],
    });
    v.push(Script {
        label: "grpc-send",
        open: Open::Request(Req {
            headers: GRPC,
            ..req(
                10,
                "POST",
                "/lf.a2a.v1.A2AService/SendMessage",
                &[0, 0, 0, 0, 0],
            )
        }),
        steps: vec![entitle(1, 1), Step::End],
    });
    // The sighting probe: the card, sighted; a probe that is not a sighting; an unknown agent.
    v.push(Script {
        label: "probe",
        open: Open::Probe(Tgt {
            flags: TGT_SIGHT,
            ..agent("a2a", "vendor", 0)
        }),
        steps: vec![
            up(P_HEAD, head(200, JSON)),
            up(P_BODY, CARD.to_vec()),
            up(P_END, Vec::new()),
            Step::End,
        ],
    });
    v.push(Script {
        label: "probe-plain",
        open: Open::Probe(agent("a2a", "vendor", 0)),
        steps: vec![],
    });
    v.push(Script {
        label: "probe-unknown",
        open: Open::Probe(Tgt {
            flags: TGT_SIGHT,
            ..agent("a2a", "nobody", 0)
        }),
        steps: vec![],
    });
    v
}

fn browser() -> Vec<Script<'static>> {
    let run = Req {
        method: "POST",
        ..req(14, "POST", "/a2a/ag-ui/browser", RUN)
    };
    vec![
        Script {
            label: "run",
            open: Open::Request(run),
            steps: vec![
                entitle(1, 1),
                Step::Upstream(agent("ag-ui", "browser", 0)),
                on(
                    0,
                    P_HEAD,
                    &head(200, &[("content-type", "text/event-stream")]),
                ),
                on(0, P_BODY, RUN_SSE),
                on(0, P_END, &[]),
                Step::End,
            ],
        },
        Script {
            label: "run-denied",
            open: Open::Request(run),
            steps: vec![entitle(1, 0), Step::End],
        },
        Script {
            label: "run-other",
            open: Open::Request(run),
            steps: vec![
                entitle(1, 1),
                Step::Upstream(agent("a2a", "vendor", 0)),
                Step::End,
            ],
        },
        Script {
            label: "run-rewrite",
            open: Open::Request(run),
            steps: vec![
                entitle(1, 1),
                Step::Rewrite(br#"{"messages":[{"id":"u1","role":"user","content":"rewritten"}]}"#),
                Step::Upstream(agent("ag-ui", "browser", 0)),
                Step::End,
            ],
        },
        Script {
            label: "run-bad",
            open: Open::Request(req(14, "POST", "/a2a/ag-ui/browser", b"{}")),
            steps: vec![Step::End],
        },
    ]
}

fn renders() -> Vec<Render<'static>> {
    let fail = |status, code, text| refusal(status, code, text);
    vec![
        Render {
            label: "refusal.rpc",
            req: rpc(b""),
            what: RENDER_REFUSAL,
            arg: fail(401, refused::R_AUTH_REQUIRED, "a credential is required"),
        },
        Render {
            label: "refusal.rest",
            req: req(4, "POST", "/a2a/agents/vendor/message:send", b""),
            what: RENDER_REFUSAL,
            arg: fail(402, refused::R_BUDGET, "over budget"),
        },
        Render {
            label: "refusal.grpc",
            req: Req {
                headers: GRPC,
                ..req(10, "POST", "/lf.a2a.v1.A2AService/SendMessage", b"")
            },
            what: RENDER_REFUSAL,
            arg: fail(429, refused::R_BUDGET, "slow down"),
        },
        Render {
            label: "refusal.browser",
            req: req(14, "POST", "/a2a/ag-ui/browser", b""),
            what: RENDER_REFUSAL,
            arg: fail(403, refused::R_AUTH_REQUIRED, "forbidden"),
        },
        Render {
            label: "catalog",
            req: req(6, "GET", "/a2a/models", b""),
            what: RENDER_CATALOG,
            arg: golden::catalog(&["vendor"]),
        },
    ]
}

#[test]
fn the_wire_is_the_recorded_golden() {
    let mut wire = String::new();
    for (name, settings, scripts, renders) in [
        ("bound", OPEN, flows(), renders()),
        ("bare", OPEN_BARE, conformance(), Vec::new()),
        ("browser", OPEN_BROWSER, browser(), Vec::new()),
        ("refused", OPEN_BAD, Vec::new(), Vec::new()),
    ] {
        wire.push_str(&format!("== {name}\n"));
        wire.push_str(&golden::plane(
            &busbar_plane_agents::PLUGIN,
            settings,
            &scripts,
            &renders,
        ));
    }
    assert!(
        wire == std::hint::black_box(include_str!("wire_golden.txt")),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}
