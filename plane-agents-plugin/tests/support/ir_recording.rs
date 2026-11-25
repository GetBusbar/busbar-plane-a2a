// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Capture the native gate's effects, never expected answers reconstructed from cases.
//! Input fixtures are encoded below; only `Seen::take` supplies recorded output bytes.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use busbar_plugin_test::spec::{MessageKind, Shapes, Table};
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Default)]
struct Seen {
    inner: super::Seen,
    tape: Vec<Value>,
}
impl std::ops::Deref for Seen {
    type Target = super::Seen;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}
impl std::ops::DerefMut for Seen {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}
impl Seen {
    fn take(&mut self, item: PlaneOut<'_>) {
        let event = match &item {
            PlaneOut::Respond { status } => json!(["respond", status]),
            PlaneOut::Header(name, bytes) => json!(["header", name, STANDARD.encode(bytes)]),
            PlaneOut::Trailers => json!(["trailers"]),
            PlaneOut::Body(bytes) => json!(["body", STANDARD.encode(bytes)]),
            PlaneOut::Msg { flags, bytes } => json!(["msg", flags, STANDARD.encode(bytes)]),
            PlaneOut::End => json!(["end"]),
            PlaneOut::UpCarrier { carrier, outbound } => json!(["up_carrier", carrier, outbound]),
            PlaneOut::UpNew {
                exchange,
                carrier,
                outbound,
            } => json!(["up_new", exchange, carrier, outbound]),
            PlaneOut::UpProtocol(word) => json!(["up_protocol", word]),
            PlaneOut::UpMethod(method) => json!(["up_method", method]),
            PlaneOut::UpPath(path) => json!(["up_path", path]),
            PlaneOut::UpBody(bytes) => json!(["up_body", STANDARD.encode(bytes)]),
            PlaneOut::UpScope(scope) => json!(["up_scope", scope]),
            PlaneOut::UpEnd => json!(["up_end"]),
            PlaneOut::UpCut => json!(["up_cut"]),
            PlaneOut::UpMsg { flags, bytes } => json!(["up_msg", flags, STANDARD.encode(bytes)]),
            PlaneOut::ExMsg {
                exchange,
                flags,
                stream,
                bytes,
            } => json!(["ex_msg", exchange, flags, stream, STANDARD.encode(bytes)]),
            PlaneOut::Audit {
                verdict,
                action,
                resource,
            } => json!(["audit", verdict, action, resource]),
            PlaneOut::Entitle { check, grant } => json!(["entitle", check, grant]),
            PlaneOut::Lookup { flags, limit, key } => {
                json!(["lookup", flags, limit, STANDARD.encode(key)])
            }
            PlaneOut::Trust {
                check,
                op,
                party,
                item,
            } => json!(["trust", check, op, party, item]),
            PlaneOut::Forward { stream } => json!(["forward", stream]),
            PlaneOut::Sight {
                party,
                catalog,
                items,
            } => json!(["sight", party, catalog, STANDARD.encode(items.rest())]),
            PlaneOut::Store {
                flags,
                ttl_s,
                key,
                value,
            } => {
                json!([
                    "store",
                    flags,
                    ttl_s,
                    STANDARD.encode(key),
                    STANDARD.encode(value)
                ])
            }
            _ => Value::Null,
        };
        if !event.is_null() {
            self.tape.push(event);
        }
        self.inner.take(item);
    }
}

fn recorded_pairs(pairs: &[Pair<'_>]) -> Vec<Value> {
    pairs
        .iter()
        .map(|pair| json!([pair.name.get(), STANDARD.encode(pair.value.get())]))
        .collect()
}

impl SessionInput<'_> {
    fn recorded(&self) -> Value {
        match self {
            Self::Piece {
                from,
                exchange,
                flags,
                bytes,
            } => json!(["piece", from, exchange, flags, STANDARD.encode(bytes)]),
            Self::Upstream(target) => json!(["upstream", {
                "attempt": target.attempt, "flags": target.flags, "protocol": target.protocol,
                "member": target.member, "base_path": target.base_path, "upstream": target.upstream,
                "provider": target.provider, "params": recorded_pairs(target.params),
                "admission": STANDARD.encode(target.admission)
            }]),
        }
    }
}

fn fixture_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vendor_spec/xdialect")
}
fn output() -> PathBuf {
    // The fleet's test job already uploads this directory on success AND failure.
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../ci-reports/cargo-timings/a2a-ir-wire")
}

/// One fixture message (ProtoJSON, as the case authors it) encoded with the pinned A2A 1.0 protobuf
/// document the table's `shapes.tsv` names: the same encoder the table's own guard bills bytes with.
fn proto(shapes: &Shapes, op: &str, kind: MessageKind, message: &Value) -> Vec<u8> {
    let message = serde_json::from_value(message.clone()).expect("ProtoJSON fixture message");
    shapes
        .encode_proto("grpc-v10", op, kind, &message)
        .unwrap_or_else(|why| panic!("{op} {kind:?}: the pinned protobuf encodes: {why}"))
}

#[test]
fn v1_agent_stream_fixtures_open_with_the_current_task() {
    for case in ["stream", "subscribe"] {
        let bytes = std::fs::read(fixture_root().join("cases").join(format!("{case}.json")))
            .expect("case file");
        let fixture: Value = serde_json::from_slice(&bytes).expect("case JSON");
        for binding in ["jsonrpc-v10", "http_json-v10", "grpc-v10"] {
            let first = &fixture["upstream"][binding]["stream"]["answer"]["events"][0]["data"];
            let payload = if binding == "jsonrpc-v10" {
                &first["result"]
            } else {
                first
            };
            assert_eq!(payload["task"]["id"], "far-task-1", "{case}/{binding}");
            assert_eq!(payload["task"]["contextId"], "ctx-1");
            assert_eq!(payload["task"]["status"]["state"], "TASK_STATE_WORKING");
            assert!(payload.get("statusUpdate").is_none());
        }
    }
}

const HELD_TASK: &str = "t-1";

fn record_cell(
    shapes: &Shapes,
    caller: &str,
    upstream: &str,
    op: &str,
    mode: &str,
    case: &str,
) -> Value {
    let path = fixture_root().join("cases").join(format!("{case}.json"));
    let fixture: Value =
        serde_json::from_slice(&std::fs::read(path).expect("case")).expect("case JSON");
    let input = &fixture["caller"][caller][mode];
    assert!(input.is_object(), "{caller} {case}: caller fixture");
    let path = input["path"]
        .as_str()
        .expect("caller path")
        .replace("{upstream}", "vendor")
        .replace("{task}", HELD_TASK);
    let method = input["method"].as_str().unwrap_or("POST");
    let body = if let Some(messages) = input["messages"].as_array() {
        // A caller with a `before` prerequisite names the task by the Busbar id that prerequisite
        // returned (the table's runner captures it); here that id is the held task, t-1.
        let captured = fixture["caller"][caller]["before"].is_array();
        messages
            .iter()
            .flat_map(|m| {
                let mut message: Value = serde_json::from_str(
                    &serde_json::to_string(m)
                        .expect("message JSON")
                        .replace("{task}", "t-1"),
                )
                .expect("message JSON");
                if captured && message.get("id").is_some() {
                    message["id"] = json!("t-1");
                }
                framed(&proto(shapes, op, MessageKind::Request, &message))
            })
            .collect()
    } else if input["body"].is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(&input["body"]).expect("request JSON")
    };
    // Placeholders are input substitutions only. Captured output is never parsed or rewritten.
    let body = if caller.starts_with("grpc") {
        body
    } else {
        String::from_utf8(body)
            .expect("JSON input")
            .replace("{task}", "t-1")
            .into_bytes()
    };
    let mut header_values = vec![(
        "content-type".to_owned(),
        if caller.starts_with("grpc") {
            "application/grpc".to_owned()
        } else {
            "application/json".to_owned()
        },
    )];
    if let Some(headers) = input["headers"].as_object() {
        header_values.extend(
            headers
                .iter()
                .map(|(k, v)| (k.clone(), v.as_str().expect("header").to_owned())),
        );
    }
    let headers: Vec<_> = header_values
        .iter()
        .map(|(k, v)| pair(k, v.as_bytes()))
        .collect();
    let route = if caller.starts_with("grpc") {
        GRPC
    } else if caller.starts_with("jsonrpc") {
        AGENT_RPC
    } else {
        AGENT_REST
    };
    let mut req = request(route, method, &path);
    req.headers = &headers;
    let name = format!("capture-{caller}-{upstream}-{case}");
    let host = harness();
    let port = host
        .open_plane(&name, CANONICAL)
        .expect("open recorder plane");
    let mut inputs = vec![
        json!(["open", name, STANDARD.encode(CANONICAL)]),
        json!(["request", {
            "route": req.route, "flags": req.flags, "auth": req.auth,
            "method": req.method, "path": req.path, "query": req.query,
            "headers": recorded_pairs(req.headers), "identity": STANDARD.encode(req.identity),
            "request_id": req.request_id, "carrier": req.carrier, "work": req.work,
            "ticket_record": STANDARD.encode(req.ticket_record), "body": STANDARD.encode(&body)
        }]),
    ];
    let mut observe = |input: &SessionInput<'_>| inputs.push(input.recorded());
    let (mut session, mut seen) = if caller == "grpc-v03" {
        let mut seen = Seen::default();
        let session = port
            .request(&req, &body, &mut |item| seen.take(item))
            .expect("refused request");
        (session, seen)
    } else {
        let card = match upstream {
            "jsonrpc-v03" => CARD_JSONRPC_V03,
            "jsonrpc-v10" => CARD_JSONRPC_V10,
            "http_json-v03" => CARD_HTTP_JSON_V03,
            "http_json-v10" => CARD_HTTP_JSON_V10,
            "grpc-v10" => CARD_GRPC_V10,
            other => panic!("unknown upstream {other}"),
        };
        let held = if matches!(op, "GetTask" | "CancelTask" | "SubscribeToTask") {
            Some((HELD_TASK, "vendor\nworking\nfar-task-1"))
        } else {
            None
        };
        let (session, seen) = called!(port, req, &body, held, card, observe);
        // The deployment fixtures mount HTTP agents at /agent and gRPC at the root.
        // The native test host selects /peer as the base for every target.
        let route = fixture["upstream"][upstream][mode]["route"]
            .as_str()
            .expect("upstream route");
        let (method, path) = route.split_once(' ').expect("fixture method and path");
        let (carrier, suffix) = if upstream == "grpc-v10" {
            (plane::CARRIER_DEFAULT, path)
        } else {
            (
                plane::CARRIER_DEFAULT,
                path.strip_prefix("/agent").expect("fixture agent mount"),
            )
        };
        let expected_path = format!("/peer{suffix}");
        let call = seen.call();
        assert_eq!(call.method.as_deref(), Some(method), "{name}");
        assert_eq!(call.path.as_deref(), Some(expected_path.as_str()), "{name}");
        assert_eq!(call.carrier, carrier, "{name}");
        if held.is_some() {
            // REST carries the far ID in the checked path. RPC carries it in the body.
            if upstream == "grpc-v10" {
                assert_eq!(call.body, framed(&field(2, b"far-task-1")), "{name}");
            } else if upstream.starts_with("jsonrpc") {
                let request: Value = serde_json::from_slice(&call.body).expect("upstream RPC");
                assert_eq!(request["params"]["id"], "far-task-1", "{name}");
            }
        }
        (session, seen)
    };
    if caller != "grpc-v03" {
        let answer = &fixture["upstream"][upstream][mode]["answer"];
        assert!(answer.is_object(), "upstream fixture");
        let status =
            u32::try_from(answer["status"].as_u64().expect("answer status")).expect("status");
        let content_type = answer["content_type"]
            .as_str()
            .expect("answer content type");
        let head = head(status, &[("content-type", content_type)]);
        let mut answer_piece = |flags, bytes: &[u8]| {
            deliver!(
                port,
                session,
                seen,
                SessionInput::answer(CALL, flags, bytes),
                observe
            )
            .expect("answer piece");
        };
        answer_piece(plane::P_HEAD, head.as_bytes());
        let grpc = upstream == "grpc-v10";
        let mut chunks = Vec::new();
        if let Some(events) = answer["events"].as_array() {
            for event in events {
                chunks.push(if grpc {
                    framed(&proto(shapes, op, MessageKind::Event, &event["data"]))
                } else {
                    format!(
                        "data: {}\n\n",
                        serde_json::to_string(&event["data"]).expect("SSE input")
                    )
                    .into_bytes()
                });
            }
        } else {
            let value = &answer["body"];
            chunks.push(if grpc {
                framed(&proto(shapes, op, MessageKind::Answer, value))
            } else {
                serde_json::to_vec(value).expect("answer input")
            });
        }
        for chunk in chunks {
            // Deliberately split the frame prefix / SSE token too; preserve both pieces in the tape.
            let split = chunk.len().min(3);
            for piece in [&chunk[..split], &chunk[split..]] {
                answer_piece(plane::P_BODY, piece);
            }
        }
        if grpc {
            answer_piece(plane::P_TRAILERS, grpc_trailers("0").as_bytes());
        }
        answer_piece(plane::P_END, &[]);
    }
    inputs.push(json!(["end"]));
    port.end(session, &mut |item| seen.take(item))
        .expect("session end");
    assert_eq!(seen.ends, 1, "{name}: complete caller answer");
    assert_eq!(seen.statuses, [200], "{name}: transport status");
    if caller.starts_with("grpc") {
        let expected: &[u8] = if caller == "grpc-v03" { b"12" } else { b"0" };
        let codes: Vec<_> = seen
            .trailers
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case("grpc-status"))
            .map(|(_, bytes)| bytes.as_slice())
            .collect();
        assert_eq!(codes, [expected], "{name}: one final gRPC status");
        let markers = seen
            .tape
            .iter()
            .filter_map(|event| match event[0].as_str()? {
                "header" if event[1].as_str()?.eq_ignore_ascii_case("grpc-status") => {
                    Some("grpc-status")
                }
                kind @ ("trailers" | "end") => Some(kind),
                _ => None,
            });
        assert!(
            markers.eq(["trailers", "grpc-status", "end"]),
            "{name}: final status before END"
        );
    }
    if caller == "grpc-v03" {
        assert!(
            seen.exchanges.is_empty() && seen.forwards.is_empty(),
            "{name}: refusal never dials"
        );
        assert!(
            seen.msgs.is_empty() && seen.body.is_empty(),
            "{name}: trailers-only refusal"
        );
        assert_eq!(
            seen.audits,
            [(
                plane::AUDIT_REJECTED,
                "agent.call".to_owned(),
                "vendor".to_owned()
            )]
        );
    } else if caller == "grpc-v10" {
        assert!(
            seen.msgs.is_empty() && !seen.grpc_messages().is_empty(),
            "{name}: gRPC messages, length-prefixed in the response body"
        );
    } else {
        assert!(!seen.body.is_empty(), "{name}: caller response body");
    }
    if mode == "stream" && upstream.ends_with("-v10") && caller.ends_with("-v10") {
        let public_id = if op == "SubscribeToTask" {
            HELD_TASK.to_owned()
        } else {
            seen.minted()
        };
        if caller == "grpc-v10" {
            let mut task = field(1, public_id.as_bytes());
            task.extend(field(2, b"ctx-1"));
            task.extend(field(3, &[0x08, 2])); // TaskStatus.state = WORKING.
                                               // The response body carries each protobuf payload in its gRPC length-prefixed frame.
            assert_eq!(
                seen.grpc_messages().first(),
                Some(&field(1, &task)),
                "{name}: first StreamResponse.task"
            );
        } else {
            let events = seen.events();
            let first = events.first().expect("initial event");
            let payload = if caller == "jsonrpc-v10" {
                &first["result"]
            } else {
                first
            };
            assert_eq!(
                payload["task"]["id"], public_id,
                "{name}: initial caller task"
            );
            assert_eq!(payload["task"]["contextId"], "ctx-1");
            assert_eq!(payload["task"]["status"]["state"], "TASK_STATE_WORKING");
        }
    }
    host.assert_needs_declared(&name);
    json!({"caller": caller, "upstream": upstream, "op": op, "mode": mode, "case": case,
        "inputs": inputs, "effects": seen.tape,
        "task_records": seen.tape.iter().filter(|event| event[0] == "store").collect::<Vec<_>>()})
}

#[test]
fn every_cell_records_both_wires_as_a_ci_artifact() {
    let table = std::fs::read_to_string(fixture_root().join("cells.tsv")).expect("cells");
    let shapes = Table::load(&fixture_root())
        .unwrap_or_else(|why| panic!("the xdialect table loads:\n{why}"))
        .shapes;
    let mut cells = Vec::new();
    for row in table
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .skip(1)
    {
        let c: Vec<_> = row.split('\t').collect();
        cells.push(record_cell(&shapes, c[0], c[1], c[2], c[3], c[4]));
    }
    assert_eq!(
        cells.len(),
        150,
        "six callers by five upstreams by five operations"
    );
    let revision = std::env::var("CI_COMMIT_SHA").unwrap_or_else(|_| {
        let result = std::process::Command::new("git")
            .args(["-C", env!("CARGO_MANIFEST_DIR"), "rev-parse", "HEAD"])
            .output()
            .expect("recording revision");
        assert!(result.status.success(), "recording revision must be known");
        String::from_utf8(result.stdout)
            .expect("revision UTF-8")
            .trim()
            .to_owned()
    });
    let capture = json!({
        "format": 2,
        "recording_revision": revision,
        "pipeline": std::env::var("CI_PIPELINE_URL").ok(),
        "job": std::env::var("CI_JOB_URL").ok(),
        "table": table,
        "ids": "Raw host-minted IDs are retained in effects and task_records; no response byte is normalized. Golden replay must use the recorded task mapping.",
        "cells": cells,
    });
    std::fs::create_dir_all(output()).expect("create artifact directory");
    std::fs::write(
        output().join("capture.json"),
        serde_json::to_vec_pretty(&capture).expect("serialize capture"),
    )
    .expect("persist actual wire capture");
    let manifest = output().join("capture.json");
    let bytes = std::fs::read(&manifest)
        .expect("all actual gate captures must be persisted for artifact retrieval");
    let saved: Value = serde_json::from_slice(&bytes).expect("capture manifest JSON");
    assert_eq!(
        saved["cells"],
        json!(cells),
        "artifact contains the actual effects without reserialization as expected answers"
    );
}
