// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Byte-for-byte wire golden transcript (`wire_golden.txt`) across all plugin ABI crossings.

mod golden;

use busbar_plugin_sdk::fail::refused;
use busbar_plugin_sdk::plane::{
    self as wire, DEST_ALLOWED, DEST_INTERNAL, P_BODY, P_COMMITTED, P_END, P_ENTITLE, P_ERROR,
    P_EXHAUSTED, P_HEAD, P_JUDGED, P_LOOKUP, P_PUSH, P_TRUST, RENDER_CATALOG, RENDER_REFUSAL,
    RQ_OUTPUT, RQ_PROJECT, TGT_SIGHT,
};
use busbar_plugin_sdk::records::commit::{APPLIED, CONFLICT};
use busbar_plugin_sdk::records::{Reply, Writer};
use golden::{core, head, refusal, up, Open, Render, Req, Script, Step, Tgt};

const ALICE: &[u8] = &[
    0x50, 0, 0, 0, 5, 0, 0, 0, b'a', b'l', b'i', b'c', b'e', 0, 0, 0,
];
const JSON: &[(&str, &str)] = &[("content-type", "application/json")];
const GRPC: &[(&str, &str)] = &[("content-type", "application/grpc")];

const OPEN: &[u8] =
    br#"{"format":2,"public_url":"https://gw.example","agents":{"vendor":{"pin":"cert_spki"}}}"#;
const OPEN_BARE: &[u8] =
    br#"{"format":2,"public_url":null,"agents":{"vendor":{"pin":"cert_spki"}}}"#;
const OPEN_BROWSER: &[u8] = br#"{"format":2,"public_url":"https://gw.example","agents":{"vendor":{"pin":"cert_spki"},"browser":{"protocol":"ag-ui","pin":"mtls","browser_origins":["https://App.example:443"]}}}"#;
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

fn look(tgt: Tgt<'static>) -> Vec<Step<'static>> {
    vec![
        Step::Upstream(tgt),
        up(P_HEAD, head(200, JSON)),
        up(P_BODY, CARD.to_vec()),
        up(P_END, Vec::new()),
        trust(3, wire::DISTRUST_NONE),
    ]
}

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
            br#"{"message":{"messageId":"m1","role":"user","parts":[{"kind":"text","text":"hello"}]}}"#,
        ),
        RESULT,
    ));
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
    v.push(Script {
        label: "cancelled",
        open: Open::Request(rpc(SEND)),
        steps: vec![entitle(1, 1)],
    });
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
    v.extend(coverage());
    v
}

// Additional crossings where the card is already verified within `reverify_ttl` (clocks are fixed),
// so each call proceeds directly on exchange 0 without a card lookup.

const RESULT_FILE: &[u8] = br#"{"jsonrpc":"2.0","id":1,"result":{"kind":"task","id":"far8","contextId":"c8","status":{"state":"completed"},"artifacts":[{"artifactId":"a1","parts":[{"kind":"file","file":{"uri":"https://files.example.com/r.pdf","mimeType":"application/pdf"}}]}]}}"#;
const GET_TASK_T2: &[u8] = br#"{"jsonrpc":"2.0","id":4,"method":"tasks/get","params":{"id":"t2"}}"#;
const GET_TASK_T3: &[u8] = br#"{"jsonrpc":"2.0","id":4,"method":"tasks/get","params":{"id":"t3"}}"#;
const WORKING_T2: &[u8] = br#"{"jsonrpc":"2.0","id":4,"result":{"kind":"task","id":"far2","contextId":"ctx2","status":{"state":"working"}}}"#;
const WORKING_T3: &[u8] = br#"{"jsonrpc":"2.0","id":4,"result":{"kind":"task","id":"far3","contextId":"ctx3","status":{"state":"working"}}}"#;
const REWRITE_PARTS: &[u8] = br#"{"messages":[{"role":"user","content":{"message":{"messageId":"m1","role":"user","kind":"message","parts":[{"kind":"text","text":"rewritten"}]}}}]}"#;
const REWRITE_PARTS_TEXT: &[u8] = br#"{"messages":[{"role":"user","content":"{\"message\":{\"messageId\":\"m1\",\"role\":\"user\",\"kind\":\"message\",\"parts\":[{\"kind\":\"text\",\"text\":\"rewritten\"}]}}"}]}"#;
const REWRITE_PUSH: &[u8] = br#"{"messages":[{"role":"user","content":{"message":{"messageId":"m1","role":"user","kind":"message","parts":[{"kind":"text","text":"hi"}]},"configuration":{"pushNotificationConfig":{"url":"https://hooks.example.com/a2a/cb"}}}}]}"#;
const REWRITE_TASK: &[u8] = br#"{"messages":[{"role":"user","content":{"message":{"messageId":"m1","role":"user","kind":"message","taskId":"t9","parts":[{"kind":"text","text":"hi"}]}}}]}"#;
/// gRPC `SendMessageRequest{message: {message_id: "m1", role: ROLE_USER, parts: [{text: "hello"}]}}`, framed.
const GRPC_SEND: &[u8] = &[
    0, 0, 0, 0, 17, 0x12, 15, 0x0a, 2, b'm', b'1', 0x20, 1, 0x2a, 7, 0x0a, 5, b'h', b'e', b'l',
    b'l', b'o',
];
/// gRPC `ListTasksRequest{page_size: 2}`, framed.
const GRPC_LIST: &[u8] = &[0, 0, 0, 0, 2, 0x20, 2];
const GRPC_SSE: &[u8] = b"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"task\",\"id\":\"far7\",\"contextId\":\"c7\",\"status\":{\"state\":\"working\"}}}\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"status-update\",\"taskId\":\"far7\",\"contextId\":\"c7\",\"status\":{\"state\":\"completed\"},\"final\":true}}\n\n";
const LIST_FILTERED: &[u8] = br#"{"jsonrpc":"2.0","id":8,"method":"ListTasks","params":{"status":"TASK_STATE_WORKING","contextId":"ctx1"}}"#;
const LIST_BAD_SIZE: &[u8] =
    br#"{"jsonrpc":"2.0","id":8,"method":"ListTasks","params":{"pageSize":0}}"#;
/// A push-config set naming the webhook's credential in `authentication` (a caller's `token` is refused above).
const SET_PUSH_HELD: &[u8] = br#"{"jsonrpc":"2.0","id":7,"method":"tasks/pushNotificationConfig/set","params":{"taskId":"t5","pushNotificationConfig":{"url":"https://hooks.example.com/a2a/cb","authentication":{"schemes":["Bearer"],"credentials":"caller-secret"}}}}"#;
const SET_PUSH_T6: &[u8] = br#"{"jsonrpc":"2.0","id":7,"method":"tasks/pushNotificationConfig/set","params":{"taskId":"t6","pushNotificationConfig":{"url":"https://hooks.example.com/a2a/cb","authentication":{"schemes":["Bearer"],"credentials":"caller-secret"}}}}"#;
const SET_PUSH_T7: &[u8] = br#"{"jsonrpc":"2.0","id":7,"method":"tasks/pushNotificationConfig/set","params":{"taskId":"t7","pushNotificationConfig":{"url":"https://hooks.example.com/a2a/cb","authentication":{"schemes":["Bearer"],"credentials":"caller-secret"}}}}"#;
const GET_PUSH: &[u8] =
    br#"{"jsonrpc":"2.0","id":9,"method":"tasks/pushNotificationConfig/get","params":{"id":"t5"}}"#;
/// What the agent answers busbar's own registration with.
const MIRRORED: &[u8] = br#"{"jsonrpc":"2.0","id":7,"result":{"taskId":"far5","pushNotificationConfig":{"url":"https://gw.example/a2a/push"}}}"#;
/// The reference core answers a held push target with (32 lower-case hex digits).
const TARGET_REF: &str = "0123456789abcdef0123456789abcdef";
const RUN_TEXT_SSE: &[u8] = b"data: {\"type\":\"RUN_STARTED\",\"threadId\":\"th1\",\"runId\":\"r1\"}\n\ndata: {\"type\":\"TEXT_MESSAGE_START\",\"messageId\":\"a1\",\"role\":\"assistant\"}\n\ndata: {\"type\":\"TEXT_MESSAGE_CONTENT\",\"messageId\":\"a1\",\"delta\":\"hello\"}\n\ndata: {\"type\":\"TEXT_MESSAGE_END\",\"messageId\":\"a1\"}\n\ndata: {\"type\":\"RUN_FINISHED\",\"threadId\":\"th1\",\"runId\":\"r1\"}\n\n";

/// One request opened as `label` and the calls core makes on it.
fn script(
    label: &'static str,
    request: Req<'static>,
    steps: Vec<Step<'static>>,
) -> Script<'static> {
    Script {
        label,
        open: Open::Request(request),
        steps,
    }
}

/// `request` with the request flags `flags` (RQ_OUTPUT, RQ_PROJECT).
fn flagged(flags: u32, request: Req<'static>) -> Req<'static> {
    Req { flags, ..request }
}

/// One gRPC call on the line's `method`.
fn grpc(method: &'static str, body: &'static [u8]) -> Req<'static> {
    Req {
        headers: GRPC,
        ..req(10, "POST", method, body)
    }
}

fn pushed(
    label: &'static str,
    far: &'static str,
    body: &'static [u8],
    steps: Vec<Step<'static>>,
) -> Script<'static> {
    Script {
        label,
        open: Open::Minted {
            req: req(11, "POST", "/a2a/push", body),
            far,
        },
        steps,
    }
}

fn row(
    id: &str,
    agent: &str,
    state: &str,
    stamp: Option<(u64, &str)>,
    far: &str,
) -> (String, String) {
    let state = match stamp {
        Some((at, context)) => format!("{state}\u{1f}{at}\u{1f}{context}"),
        None => state.to_owned(),
    };
    (format!("task/{id}"), format!("{agent}\n{state}\n{far}"))
}

fn hits(rows: &[(String, String)]) -> Step<'static> {
    let mut r = Reply::new();
    for (key, value) in rows {
        let mut tail = key.as_bytes().to_vec();
        tail.extend_from_slice(value.as_bytes());
        r.put_pod_tail(
            wire::tag::LOOKUP_HIT,
            &wire::LookupHit {
                lookup: 0,
                key_len: u32::try_from(key.len()).expect("a short key"),
            },
            &tail,
        )
        .expect("LOOKUP_HIT");
    }
    core(P_LOOKUP, r.as_bytes().to_vec())
}

fn others(n: usize) -> Vec<(String, String)> {
    (0..n)
        .map(|i| {
            row(
                &format!("n{i}"),
                "other",
                "working",
                None,
                &format!("far-n{i}"),
            )
        })
        .collect()
}

fn chain_states(states: &[(u32, u64, u64)]) -> Step<'static> {
    let mut r = Reply::new();
    for &(lookup, len, broken_at) in states {
        r.put_pod(
            wire::tag::CHAIN_STATE,
            &wire::ChainState {
                lookup,
                _r: 0,
                len,
                broken_at,
            },
        )
        .expect("CHAIN_STATE");
    }
    core(P_LOOKUP, r.as_bytes().to_vec())
}

fn committed(check: u32, outcome: u32) -> Step<'static> {
    let mut r = Reply::new();
    r.put_pod(
        wire::tag::COMMITTED,
        &wire::CommittedRec {
            check,
            outcome,
            failed: 0,
            status: 0,
        },
    )
    .expect("COMMITTED");
    core(P_COMMITTED, r.as_bytes().to_vec())
}

fn target(status: u32, reference: &str) -> Step<'static> {
    let mut r = Reply::new();
    r.put_pod_tail(
        wire::tag::PUSH_TARGET,
        &wire::PushAns { check: 1, status },
        reference.as_bytes(),
    )
    .expect("PUSH_TARGET");
    core(P_PUSH, r.as_bytes().to_vec())
}

fn answered(
    content_type: &'static str,
    body: &'static [u8],
    split: Option<usize>,
) -> Vec<Step<'static>> {
    let mut steps = vec![
        Step::Upstream(agent("a2a", "vendor", 0)),
        up(P_HEAD, head(200, &[("content-type", content_type)])),
    ];
    match split {
        Some(at) => steps.extend([
            up(P_BODY, body[..at].to_vec()),
            up(P_BODY, body[at..].to_vec()),
        ]),
        None => steps.push(up(P_BODY, body.to_vec())),
    }
    steps.extend([up(P_END, Vec::new()), Step::End]);
    steps
}

fn granted(
    label: &'static str,
    request: Req<'static>,
    rest: Vec<Step<'static>>,
) -> Script<'static> {
    let mut steps = vec![entitle(1, 1), trust(1, wire::DISTRUST_NONE)];
    steps.extend(rest);
    script(label, request, steps)
}

fn rewritten(label: &'static str, conversation: &'static [u8]) -> Script<'static> {
    let mut steps = vec![Step::Rewrite(conversation)];
    steps.extend(answered("application/json", RESULT, None));
    granted(label, flagged(RQ_PROJECT, rpc(SEND)), steps)
}

fn listing(
    label: &'static str,
    request: Req<'static>,
    rows: &[(String, String)],
) -> Script<'static> {
    script(label, request, vec![entitle(1, 1), hits(rows), Step::End])
}

fn health_read(label: &'static str, tasks: &[&str], states: &[(u32, u64, u64)]) -> Script<'static> {
    let rows: Vec<(String, String)> = tasks
        .iter()
        .map(|t| row(t, "vendor", "working", None, &format!("far-{t}")))
        .collect();
    let mut steps = vec![hits(&rows)];
    if !tasks.is_empty() {
        steps.push(chain_states(states));
    }
    steps.push(Step::End);
    script(label, req(8, "GET", "/health", b""), steps)
}

fn coverage() -> Vec<Script<'static>> {
    let json = "application/json";
    let sse = "text/event-stream";
    let mut v = vec![
        granted(
            "send-output",
            flagged(RQ_OUTPUT, rpc(SEND)),
            answered(json, RESULT, None),
        ),
        granted(
            "stream-output",
            flagged(RQ_OUTPUT, rpc(STREAM)),
            answered(sse, SSE, Some(90)),
        ),
        granted(
            "send-output-file",
            flagged(RQ_OUTPUT, rpc(SEND)),
            answered(json, RESULT_FILE, None),
        ),
        script(
            "denied-output",
            flagged(RQ_OUTPUT, rpc(SEND)),
            vec![entitle(1, 0), Step::End],
        ),
        local("conf-output", flagged(RQ_OUTPUT, rpc(b"{not json"))),
        script(
            "send-project",
            flagged(RQ_PROJECT, rpc(SEND)),
            vec![entitle(1, 1), Step::End],
        ),
        granted(
            "send-v1-project-output",
            flagged(RQ_PROJECT | RQ_OUTPUT, rpc(SEND_V1)),
            answered(json, RESULT, None),
        ),
        script(
            "get-project",
            flagged(RQ_PROJECT, rpc(GET_TASK)),
            vec![hits(&[]), Step::End],
        ),
        script(
            "rest-get-project",
            flagged(
                RQ_PROJECT,
                req(4, "GET", "/a2a/agents/vendor/v1/tasks/t1", b""),
            ),
            vec![hits(&[]), Step::End],
        ),
        script(
            "send-push-project",
            flagged(RQ_PROJECT, rpc(SEND_PUSH)),
            vec![judged(1, DEST_ALLOWED), Step::End],
        ),
        rewritten("rewrite-parts", REWRITE_PARTS),
        rewritten("rewrite-parts-text", REWRITE_PARTS_TEXT),
        rewritten("rewrite-push", REWRITE_PUSH),
        rewritten("rewrite-task", REWRITE_TASK),
    ];
    for (label, body, ours, far, answer, outcome) in [
        (
            "get-task-context",
            GET_TASK_T2,
            "t2",
            "far2",
            WORKING_T2,
            APPLIED,
        ),
        (
            "get-task-context-conflict",
            GET_TASK_T3,
            "t3",
            "far3",
            WORKING_T3,
            CONFLICT,
        ),
    ] {
        let mut steps = vec![
            hits(&[row(ours, "vendor", "working", None, far)]),
            trust(1, wire::DISTRUST_NONE),
        ];
        steps.extend(answered(json, answer, None));
        steps.insert(steps.len() - 1, committed(1, outcome));
        v.push(script(label, rpc(body), steps));
    }
    v.extend([
        granted(
            "grpc-send-ok",
            grpc("/lf.a2a.v1.A2AService/SendMessage", GRPC_SEND),
            answered(json, RESULT, None),
        ),
        granted(
            "grpc-stream",
            grpc("/lf.a2a.v1.A2AService/SendStreamingMessage", GRPC_SEND),
            answered(sse, GRPC_SSE, Some(120)),
        ),
        script(
            "grpc-denied",
            grpc("/lf.a2a.v1.A2AService/SendMessage", GRPC_SEND),
            vec![entitle(1, 0), Step::End],
        ),
        granted(
            "grpc-agent-500",
            grpc("/lf.a2a.v1.A2AService/SendMessage", GRPC_SEND),
            vec![
                Step::Upstream(agent("a2a", "vendor", 0)),
                up(P_HEAD, head(500, JSON)),
                up(
                    P_BODY,
                    br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"no"}}"#.to_vec(),
                ),
                up(P_END, Vec::new()),
                core(
                    P_EXHAUSTED,
                    refusal(502, refused::R_NO_ROUTE, "no member answered"),
                ),
                Step::End,
            ],
        ),
    ]);
    let listed = [
        row(
            "a1",
            "vendor",
            "working",
            Some((1_767_225_000, "ctx1")),
            "far-a1",
        ),
        row(
            "a2",
            "vendor",
            "completed",
            Some((1_767_225_100, "ctx1")),
            "far-a2",
        ),
        row(
            "a3",
            "vendor",
            "working",
            Some((1_767_225_200, "ctx2")),
            "far-a3",
        ),
        row(
            "a4",
            "vendor",
            "input-required",
            Some((1_767_225_300, "ctx1")),
            "far-a4",
        ),
        row(
            "a5",
            "vendor",
            "failed",
            Some((1_767_225_400, "")),
            "far-a5",
        ),
        row("a6", "vendor", "working", None, "far-a6"),
        row(
            "a7",
            "vendor",
            "canceled",
            Some((1_767_225_500, "ctx3")),
            "far-a7",
        ),
        row("b1", "other", "working", None, "far-b1"),
        row("c1", "vendor", "working", None, ""),
    ];
    v.extend([
        listing("list-page", rpc(LIST), &listed[..]),
        listing("list-filtered", rpc(LIST_FILTERED), &listed[..]),
        listing(
            "list-grpc",
            grpc("/lf.a2a.v1.A2AService/ListTasks", GRPC_LIST),
            &listed[..],
        ),
        listing(
            "list-rest",
            Req {
                query: "pageSize=2&status=TASK_STATE_WORKING",
                ..req(4, "GET", "/a2a/agents/vendor/tasks", b"")
            },
            &listed[..],
        ),
        script(
            "list-bad-size",
            rpc(LIST_BAD_SIZE),
            vec![entitle(1, 1), Step::End],
        ),
        script("list-denied", rpc(LIST), vec![entitle(1, 0), Step::End]),
        listing("list-at-bound", rpc(LIST), &others(256)[..]),
        listing("list-over-bound", rpc(LIST), &others(257)[..]),
    ]);
    v.extend([
        health_read("health-empty", &[], &[]),
        health_read("health-intact", &["a", "b"], &[(0, 3, 0), (1, 2, 0)]),
        health_read(
            "health-faults",
            &["a", "b", "c", "d", "e"],
            &[(0, 4, 0), (1, 5, 3), (2, 4, 4), (3, 2, 7)],
        ),
    ]);
    let mut set = vec![
        hits(&[row("t5", "vendor", "working", None, "far5")]),
        judged(1, DEST_ALLOWED),
        target(0, TARGET_REF),
        trust(1, wire::DISTRUST_NONE),
    ];
    set.extend(answered(json, MIRRORED, None));
    v.push(script("set-push-held", rpc(SET_PUSH_HELD), set));
    v.push(script(
        "get-push",
        rpc(GET_PUSH),
        vec![
            hits(&[row("t5", "vendor", "working", None, "far5")]),
            Step::End,
        ],
    ));
    v.extend([
        pushed(
            "push-in-moved",
            "far5",
            br#"{"kind":"task","id":"far5","status":{"state":"input-required"}}"#,
            vec![judged(1, DEST_ALLOWED), Step::End],
        ),
        pushed(
            "push-in-other-task",
            "far5",
            br#"{"kind":"task","id":"far9","status":{"state":"working"}}"#,
            vec![Step::End],
        ),
        pushed("push-in-not-json", "far5", b"{nope", vec![Step::End]),
        pushed(
            "push-in-refused-callback",
            "far5",
            br#"{"kind":"task","id":"far5","status":{"state":"working"}}"#,
            vec![judged(1, DEST_INTERNAL), Step::End],
        ),
        pushed(
            "push-in-ended",
            "far5",
            br#"{"kind":"task","id":"far5","status":{"state":"completed"}}"#,
            vec![judged(1, DEST_ALLOWED), Step::End],
        ),
        pushed(
            "push-in-retired",
            "far5",
            br#"{"kind":"task","id":"far5","status":{"state":"working"}}"#,
            vec![Step::End],
        ),
    ]);
    v.push(script(
        "set-push-target-refused",
        rpc(SET_PUSH_T6),
        vec![
            hits(&[row("t6", "vendor", "working", None, "far6")]),
            judged(1, DEST_ALLOWED),
            target(1, ""),
            Step::End,
        ],
    ));
    v.push(script(
        "set-push-no-target",
        rpc(SET_PUSH_T7),
        vec![
            hits(&[row("t7", "vendor", "working", None, "far7")]),
            judged(1, DEST_ALLOWED),
            trust(1, wire::DISTRUST_NONE),
            Step::End,
        ],
    ));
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
        script(
            "run-output",
            flagged(RQ_OUTPUT, run),
            vec![
                entitle(1, 1),
                Step::Upstream(agent("ag-ui", "browser", 0)),
                on(
                    0,
                    P_HEAD,
                    &head(200, &[("content-type", "text/event-stream")]),
                ),
                on(0, P_BODY, &RUN_TEXT_SSE[..100]),
                on(0, P_BODY, &RUN_TEXT_SSE[100..]),
                on(0, P_END, &[]),
                Step::End,
            ],
        ),
        script(
            "run-project",
            flagged(RQ_PROJECT, run),
            vec![entitle(1, 1), Step::End],
        ),
        script(
            "run-output-denied",
            flagged(RQ_OUTPUT, run),
            vec![entitle(1, 0), Step::End],
        ),
        script(
            "run-origin-listed",
            Req {
                headers: &[("origin", "https://app.example")],
                ..run
            },
            vec![entitle(1, 1), Step::End],
        ),
        script(
            "run-origin-unlisted",
            flagged(
                RQ_OUTPUT,
                Req {
                    headers: &[("origin", "https://evil.example")],
                    ..run
                },
            ),
            vec![Step::End],
        ),
        script(
            "run-no-agent",
            flagged(RQ_OUTPUT, req(14, "POST", "/a2a/ag-ui/nobody", RUN)),
            vec![Step::End],
        ),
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

#[test]
fn malformed_chain_states_remain_unread_through_the_plugin_entry() {
    let mut request = health_read("malformed-health", &["a", "b"], &[]);
    let mut states = Reply::new();
    for (lookup, reserved) in [(0, 0), (0, 1)] {
        states
            .put_pod(
                wire::tag::CHAIN_STATE,
                &wire::ChainState {
                    lookup,
                    _r: reserved,
                    len: 3,
                    broken_at: 0,
                },
            )
            .expect("state");
    }
    states
        .put(wire::tag::CHAIN_STATE, &1_u32.to_le_bytes())
        .expect("short state");
    states
        .put_pod(
            wire::tag::CHAIN_STATE,
            &wire::ChainState {
                lookup: 1,
                _r: 0,
                len: 3,
                broken_at: 0,
            },
        )
        .expect("state");
    request.steps[1] = core(P_LOOKUP, states.as_bytes().to_vec());
    let transcript = golden::plane(&busbar_plane_agents::PLUGIN, OPEN, &[request], &[]);
    let encoded = transcript
        .lines()
        .find_map(|line| line.strip_prefix("malformed-health.1.piece 0 "))
        .expect("successful health response");
    let bytes: Vec<u8> = encoded
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).expect("hex"), 16).expect("byte"))
        .collect();
    let start = bytes
        .iter()
        .position(|byte| *byte == b'{')
        .expect("JSON body");
    let end = bytes
        .iter()
        .rposition(|byte| *byte == b'}')
        .expect("JSON end");
    let report: serde_json::Value =
        serde_json::from_slice(&bytes[start..=end]).expect("health JSON");
    assert_eq!(report["healthy"], false);
    assert_eq!(report["intact"], 0);
    assert_eq!(report["unread"], serde_json::json!(["a", "b"]));
}
