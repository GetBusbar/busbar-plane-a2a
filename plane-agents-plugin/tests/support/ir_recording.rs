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
            PlaneOut::Store { key, value, .. } => {
                json!(["store", STANDARD.encode(key), STANDARD.encode(value)])
            }
            _ => Value::Null,
        };
        if !event.is_null() {
            self.tape.push(event);
        }
        self.inner.take(item);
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
        .replace("{task}", "t-1");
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
    let mut inputs = vec![json!([
        "request",
        route,
        method,
        path,
        header_values,
        STANDARD.encode(&body)
    ])];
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
            Some(("t-1", "vendor\nworking\nfar-task-1"))
        } else {
            None
        };
        let (session, seen) = called!(port, req, &body, held, card);
        assert_eq!(seen.call().number, CALL);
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
        inputs.push(json!([
            "piece",
            CALL,
            plane::P_HEAD,
            STANDARD.encode(head.as_bytes())
        ]));
        port.piece(
            &mut session,
            plane::FROM_UPSTREAM,
            CALL,
            plane::P_HEAD,
            head.as_bytes(),
            &mut |item| seen.take(item),
        )
        .expect("answer head");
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
                inputs.push(json!([
                    "piece",
                    CALL,
                    plane::P_BODY,
                    STANDARD.encode(piece)
                ]));
                port.piece(
                    &mut session,
                    plane::FROM_UPSTREAM,
                    CALL,
                    plane::P_BODY,
                    piece,
                    &mut |item| seen.take(item),
                )
                .expect("answer piece");
            }
        }
        if grpc {
            let trailers = grpc_trailers("0");
            inputs.push(json!([
                "piece",
                CALL,
                plane::P_TRAILERS,
                STANDARD.encode(trailers.as_bytes())
            ]));
            port.piece(
                &mut session,
                plane::FROM_UPSTREAM,
                CALL,
                plane::P_TRAILERS,
                trailers.as_bytes(),
                &mut |item| seen.take(item),
            )
            .expect("trailers");
        }
        inputs.push(json!(["piece", CALL, plane::P_END, ""]));
        inputs.push(json!(["piece", CALL, plane::P_END, ""]));
        port.piece(
            &mut session,
            plane::FROM_UPSTREAM,
            CALL,
            plane::P_END,
            &[],
            &mut |item| seen.take(item),
        )
        .expect("answer end");
    }
    port.end(session, &mut |item| seen.take(item))
        .expect("session end");
    assert_eq!(seen.ends, 1, "{name}: complete caller answer");
    assert_eq!(seen.statuses, [200], "{name}: transport status");
    if caller == "grpc-v03" {
        assert!(seen.exchanges.is_empty(), "refusal never dials");
        assert_eq!(
            seen.trailers
                .iter()
                .find(|(k, _)| k == "grpc-status")
                .map(|(_, v)| v.as_slice()),
            Some(b"12".as_slice())
        );
        assert_eq!(
            seen.audits,
            [(
                plane::AUDIT_REJECTED,
                "agent.call".to_owned(),
                "vendor".to_owned()
            )]
        );
    } else {
        assert!(
            seen.trailers
                .iter()
                .filter(|(k, _)| k == "grpc-status")
                .all(|(_, v)| v == b"0"),
            "{name}: successful gRPC"
        );
        assert!(
            !seen.body.is_empty() || !seen.msgs.is_empty(),
            "{name}: caller bytes"
        );
    }
    host.assert_needs_declared(&name);
    json!({"caller": caller, "upstream": upstream, "op": op, "mode": mode, "case": case,
        "inputs": inputs, "effects": seen.tape,
        "task_records": seen.stores.iter().map(|(_,k,v)| json!([STANDARD.encode(k), STANDARD.encode(v)])).collect::<Vec<_>>()})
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
        "format": 1,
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
