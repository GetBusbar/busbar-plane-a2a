// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE GUARD of the A2A cross-dialect table (`vendor_spec/xdialect/`, card XD-5). OUR OWN TEST, never called
//! conformance: the third-party A2A TCK judges one side of one binding; this table holds both sides of every pair.
//!
//! The engine's runner (`dist/default/tests/e2e_support/xdialect.rs`) runs the table on the real binary at the
//! revision the engine pins; this file holds the table itself, here, on every plane build:
//!
//! - the table is one `busbar_plugin_test::spec::Table` (every document verified by digest, every shape compiled,
//!   every case read, every dropped entry's documentation line found);
//! - caller binding x version x agent binding x version x operation: every combination is a row, and no other row
//!   (a binding or version added without its rows fails here); the gRPC line's 0.3 caller is refused with A2A's
//!   VersionNotSupported (A2A 1.0 section 5.4), every other row expects the call served;
//! - the verbs Busbar answers itself (`local.tsv`): one row per caller dialect and verb;
//! - the pinned documents (`vendor_spec/PINS.tsv`): each file's SHA-256 is the one recorded at its fetch, and the
//!   `a2a.proto` the plane is generated from (`plane-agents/proto/a2a.proto`) is the pinned A2A 1.0 document byte for
//!   byte.
//!
//! What a row expects is not what a run found: only the runner's `XDIALECT a2a` lines say PASS or FAIL.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use busbar_plugin_test::spec::{self, Expect, MessageKind, Mode, Table};

/// The bindings of the A2A specification (A2A 1.0 section 5; 0.3.0 section 3.2), as the table spells them.
const BINDINGS: [&str; 3] = ["jsonrpc", "http_json", "grpc"];
/// The protocol versions the plane accepts (docs/a2a.md "The eleven operations": both dialects are accepted).
const VERSIONS: [&str; 2] = ["v03", "v10"];
/// The relayed operations: (operation, mode, case).
const RELAYED: [(&str, Mode, &str); 5] = [
    ("SendMessage", Mode::Whole, "send"),
    ("SendStreamingMessage", Mode::Stream, "stream"),
    ("GetTask", Mode::Whole, "get"),
    ("CancelTask", Mode::Whole, "cancel"),
    ("SubscribeToTask", Mode::Stream, "subscribe"),
];
/// The verbs Busbar answers from its own records (docs/a2a.md: ListTasks and the four push-config verbs).
const LOCAL: [&str; 5] = [
    "ListTasks",
    "CreateTaskPushNotificationConfig",
    "GetTaskPushNotificationConfig",
    "ListTaskPushNotificationConfigs",
    "DeleteTaskPushNotificationConfig",
];
/// The one pair that is no dialect Busbar serves: 0.3 on the gRPC line (Busbar's gRPC service is `lf.a2a.v1`).
const UNSERVED_CALLER: &str = "grpc-v03";
/// What that caller is answered: A2A 1.0 section 5.4, `VersionNotSupportedError`, HTTP 400.
const VERSION_REFUSAL: (u16, &str) = (400, "VERSION_NOT_SUPPORTED");

fn plugin_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn vendor_spec() -> PathBuf {
    plugin_dir().join("tests").join("vendor_spec")
}

fn xdialect() -> PathBuf {
    vendor_spec().join("xdialect")
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The data rows of a TSV file: comments and blank lines skipped, the header checked and dropped.
fn rows(path: &Path, header: &[&str]) -> Vec<Vec<String>> {
    let text = read(path);
    let mut lines = text
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'));
    let head: Vec<&str> = lines.next().expect("a header").split('\t').collect();
    assert_eq!(head, header, "{}: the header", path.display());
    lines
        .map(|l| {
            let columns: Vec<String> = l.split('\t').map(str::to_owned).collect();
            assert_eq!(
                columns.len(),
                header.len(),
                "{}: `{l}` has {} columns",
                path.display(),
                columns.len()
            );
            columns
        })
        .collect()
}

/// Every caller dialect: each binding in each version.
fn callers() -> Vec<String> {
    BINDINGS
        .iter()
        .flat_map(|b| VERSIONS.iter().map(move |v| format!("{b}-{v}")))
        .collect()
}

/// Every agent dialect: an agent whose card declares one interface. A gRPC interface is 1.0 only (the plane's
/// gRPC client is `lf.a2a.v1`); a card declaring 0.3 gRPC is a card the plane can never reach, so it is no row.
fn agents() -> Vec<String> {
    callers()
        .into_iter()
        .filter(|d| d != UNSERVED_CALLER)
        .collect()
}

#[test]
fn the_table_loads_every_document_verified_and_every_case_read() {
    let table =
        Table::load(&xdialect()).unwrap_or_else(|why| panic!("the table is refused:\n{why}"));
    assert_eq!(
        table.shapes.documents(),
        2,
        "shapes.tsv reads exactly the pinned 0.3 JSON Schema and 1.0 protobuf document"
    );
    let cases: BTreeSet<&str> = table.cases.keys().map(String::as_str).collect();
    let want: BTreeSet<&str> = RELAYED
        .iter()
        .map(|(_, _, case)| *case)
        .chain(["working"])
        .collect();
    assert_eq!(cases, want, "one case per relayed operation");
}

#[test]
fn every_caller_by_every_agent_by_every_operation_is_a_row_and_no_other() {
    let cells = spec::cells(&read(&xdialect().join("cells.tsv"))).expect("cells.tsv reads");
    let mut want: BTreeSet<(String, String, String)> = BTreeSet::new();
    for caller in callers() {
        for agent in agents() {
            for (op, _, _) in RELAYED {
                want.insert((caller.clone(), agent.clone(), op.to_owned()));
            }
        }
    }
    let have: BTreeSet<(String, String, String)> = cells
        .iter()
        .map(|c| (c.caller.clone(), c.upstream.clone(), c.op.clone()))
        .collect();
    let missing: Vec<_> = want.difference(&have).collect();
    let extra: Vec<_> = have.difference(&want).collect();
    assert!(missing.is_empty(), "no row for {missing:?}");
    assert!(extra.is_empty(), "rows of no known dialect: {extra:?}");
    assert_eq!(cells.len(), want.len(), "one row per combination");
    for cell in &cells {
        let (_, mode, case) = RELAYED
            .iter()
            .find(|(op, _, _)| *op == cell.op)
            .expect("a relayed operation");
        assert_eq!(cell.mode, *mode, "{}: its mode", cell.label());
        assert_eq!(cell.case, *case, "{}: its case", cell.label());
        match (&cell.expect, cell.caller == UNSERVED_CALLER) {
            (Expect::Served, false) => {}
            (Expect::Refused(refusal), true) => {
                assert_eq!(
                    (refusal.status, refusal.kind.as_str()),
                    VERSION_REFUSAL,
                    "{}: A2A 1.0 section 5.4 VersionNotSupported",
                    cell.label()
                );
                assert_eq!(
                    refusal.audit.as_deref(),
                    Some("agent.call"),
                    "{}: an admitted unit's refusal is an agent.call row (docs/a2a.md Governance)",
                    cell.label()
                );
            }
            (expect, _) => panic!(
                "{}: {expect:?}; only the 0.3 gRPC caller is refused, every other pair is promised served \
                 (docs/a2a.md: each agent is reached over the binding its verified card declares)",
                cell.label()
            ),
        }
    }
}

#[test]
fn every_agent_dialect_is_one_registration_and_one_far_end() {
    let deploy = read(&xdialect().join("deploy.yaml"));
    for agent in agents() {
        let transport = if agent == "grpc-v10" { "grpc" } else { "http" };
        assert!(
            deploy.contains(&format!("  {agent}: {{transport: {transport}}}")),
            "deploy.yaml has no far end for {agent}"
        );
        assert!(
            deploy.contains(&format!(
                "      {agent}:\n        url: \"{{far_end:{agent}}}"
            )),
            "deploy.yaml registers no agent {agent} at its far end"
        );
        assert!(
            deploy.contains(&format!("  {agent}: {{\"name\": \"{agent}\"")),
            "deploy.yaml states no card for {agent}"
        );
    }
}

#[test]
fn every_caller_has_a_row_for_every_verb_busbar_answers_itself() {
    let rows = rows(
        &xdialect().join("local.tsv"),
        &["caller", "op", "expect", "document", "note"],
    );
    let have: BTreeSet<(String, String)> =
        rows.iter().map(|r| (r[0].clone(), r[1].clone())).collect();
    for caller in callers() {
        for op in LOCAL {
            assert!(
                have.contains(&(caller.clone(), op.to_owned())),
                "local.tsv has no row for {caller} {op}"
            );
        }
    }
    assert_eq!(rows.len(), callers().len() * LOCAL.len(), "one row each");
    for r in &rows {
        let want = if r[0] == UNSERVED_CALLER {
            "refused 400 VERSION_NOT_SUPPORTED"
        } else {
            "answered"
        };
        assert_eq!(r[2], want, "local.tsv {} {}", r[0], r[1]);
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn every_pinned_document_is_the_one_fetched_and_the_plane_builds_from_the_pinned_proto() {
    let pins = rows(
        &vendor_spec().join("PINS.tsv"),
        &["file", "sha256", "tag", "commit", "source_path", "fetched"],
    );
    let names: BTreeSet<&str> = pins.iter().map(|r| r[0].as_str()).collect();
    for needed in [
        "a2a-1.0.0.proto",
        "a2a-0.3.0.json",
        "a2a-0.3.0-grpc.proto",
        "specification-1.0.0.md",
        "specification-0.3.0.md",
    ] {
        assert!(names.contains(needed), "PINS.tsv pins no {needed}");
    }
    for pin in &pins {
        let path = vendor_spec().join(&pin[0]);
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        spec::verify_digest(&pin[0], &bytes, &pin[1]).unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(sha256_hex(&bytes), pin[1], "{}", pin[0]);
        assert_eq!(pin[3].len(), 40, "{}: a full source commit", pin[0]);
        assert!(
            pin[3].bytes().all(|b| b.is_ascii_hexdigit()),
            "{}: the commit is hex",
            pin[0]
        );
    }
    // The proto the plane's build.rs generates its gRPC messages from is the pinned A2A 1.0 document.
    let built = plugin_dir().join("../plane-agents/proto/a2a.proto");
    let built = std::fs::read(&built).unwrap_or_else(|e| panic!("{}: {e}", built.display()));
    let pinned = std::fs::read(vendor_spec().join("a2a-1.0.0.proto")).expect("the pinned proto");
    assert!(
        built == pinned,
        "plane-agents/proto/a2a.proto is not A2A v1.0.0's specification/a2a.proto (sha256 {} vs {})",
        sha256_hex(&built),
        sha256_hex(&pinned)
    );
    let text = String::from_utf8(pinned).expect("UTF-8");
    assert!(text.contains("package lf.a2a.v1;"), "the 1.0 package");
    let v03 = read(&vendor_spec().join("a2a-0.3.0-grpc.proto"));
    assert!(
        v03.contains("package a2a.v1;"),
        "A2A 0.3.0 published its gRPC binding under package a2a.v1"
    );
}

#[test]
fn every_grpc_case_bills_exactly_its_pinned_protobuf_frames() {
    let table = Table::load(&xdialect()).expect("the table loads");
    for case in table.cases.values() {
        let raw: serde_json::Value = serde_json::from_str(&read(
            &xdialect().join("cases").join(format!("{}.json", case.id)),
        ))
        .expect("the authored case reads");
        let caller = &raw["caller"]["grpc-v10"];
        let mode = if caller["stream"].is_object() {
            "stream"
        } else {
            "whole"
        };
        let mut request = caller[mode]["messages"][0].clone();
        if let Some(before) = caller["before"].as_array() {
            assert_eq!(
                request["id"], "{task}",
                "the caller uses the captured public task ID"
            );
            let prerequisite = before[0]["case"].as_str().expect("a prerequisite case");
            let upstream: serde_json::Value =
                serde_json::to_value(&table.cases[prerequisite].upstream["grpc-v10"])
                    .expect("the prerequisite serializes");
            request["id"] = upstream["whole"]["answer"]["body"]["task"]["id"].clone();
        }
        let request = serde_json::from_value(request).expect("ProtoJSON request");
        let sent = table
            .shapes
            .encode_proto("grpc-v10", &case.op, MessageKind::Request, &request)
            .expect("the pinned request encodes")
            .len() as u64
            + 5;
        let answer = &raw["upstream"]["grpc-v10"][mode]["answer"];
        let (kind, messages) = if mode == "whole" {
            (MessageKind::Answer, vec![answer["body"].clone()])
        } else {
            (
                MessageKind::Event,
                answer["events"]
                    .as_array()
                    .expect("stream events")
                    .iter()
                    .map(|event| event["data"].clone())
                    .collect(),
            )
        };
        let received: u64 = messages
            .into_iter()
            .map(|message| {
                let message = serde_json::from_value(message).expect("ProtoJSON answer");
                table
                    .shapes
                    .encode_proto("grpc-v10", &case.op, kind, &message)
                    .expect("the pinned answer encodes")
                    .len() as u64
                    + 5
            })
            .sum();
        let units = case.units_for("grpc-v10");
        assert_eq!(
            units.get("a2a.request_bytes"),
            Some(&sent),
            "{} request",
            case.id
        );
        assert_eq!(
            units.get("a2a.response_bytes"),
            Some(&received),
            "{} answer",
            case.id
        );
        // The plane declares no per-request unit (USAGE_CLASSES: request bytes, response bytes, tasks), so a case
        // never expects one: core counts none for this plane.
        assert_eq!(
            units.get("per_request"),
            None,
            "{} bills no per_request unit",
            case.id
        );
    }
}
