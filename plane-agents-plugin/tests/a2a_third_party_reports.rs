// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `a2a-acts` and `a2a-compliance` rows' `$CONFORMANCE_OUT/report.json` (busbar.conformance.report/1).
//! Each report is built from a captured fixture of the judge's OWN output: pass/total/failed/skipped are
//! the judge's numbers, never a harness count. The driver's code is included here as it is.

#[allow(dead_code)]
#[path = "../examples/a2a_conformance/control.rs"]
mod control;
#[allow(dead_code)]
#[path = "../examples/a2a_conformance/report.rs"]
mod report;

use report::Pin;
use serde_json::{json, Value};

/// a2a-itk's runner stdout (the tally lines the driver already parses), three bindings.
const ACTS_STDOUT: &str = "\
ACTS busbar / jsonrpc \u{2014} 41 cases
  MUST 40/41 passed (2 skipped)
  SHOULD 5/5 passed
ACTS busbar / grpc \u{2014} 38 cases
  MUST 38/38 passed
ACTS busbar / rest \u{2014} 41 cases
  MUST 37/39 passed (1 skipped)
";

const COMPLIANCE_REAL: &str = include_str!("fixtures/a2a_compliance_job122245.json");
const COMPLIANCE_SECURITY: &str = include_str!("fixtures/a2a_compliance_security.json");

const ITK: &str = "604239c697f03f9b1c012c918caf3bb543c8e4ed";
const COMPLIANCE_REF: &str = "d5415ceb1fefcfcaf522a342cf35d9b67f161e2f";

type Legs = Vec<(&'static str, Result<String, String>)>;

fn legs(control: bool, negative: bool) -> Legs {
    let r = |ok: bool| {
        if ok {
            Ok("x".to_owned())
        } else {
            Err("y".to_owned())
        }
    };
    vec![
        ("control", r(control)),
        ("negative-control", r(negative)),
        ("subject", Err("subject red".to_owned())),
    ]
}

fn record(subject: Value) -> serde_json::Map<String, Value> {
    let mut m = serde_json::Map::new();
    m.insert("subject".to_owned(), subject);
    m
}

#[test]
fn acts_report_sums_the_runners_own_must_tallies() {
    let c = report::acts_counts(ACTS_STDOUT, &["jsonrpc", "grpc", "rest"]).expect("tallies");
    assert_eq!((c.passed, c.failed, c.skipped), (115, 3, 3));
    let pin = Pin {
        name: report::ACTS_NAME,
        version: ITK,
        commit: ITK,
    };
    let rec = record(json!({ "exit": 1, "must_counts": report::counts_value(c) }));
    let r = report::for_suite("a2a-acts", &pin, &legs(true, true), &rec).expect("acts report");
    assert_eq!(r["schema"], "busbar.conformance.report/1");
    assert_eq!(
        r["suite"],
        json!({ "name": "a2aproject/a2a-itk", "version": ITK, "commit": ITK })
    );
    assert_eq!(
        (
            r["passed"].as_u64(),
            r["total"].as_u64(),
            r["failed"].as_u64(),
            r["skipped"].as_u64()
        ),
        (Some(115), Some(118), Some(3), Some(3))
    );
    assert_eq!(r["controls"]["control"], "pass");
    assert_eq!(r["controls"]["negative_control"], "graded-red");
    assert!(r["controls"]["baseline"].is_null());
}

#[test]
fn acts_without_a_readable_tally_is_never_counted() {
    assert!(report::acts_counts("no tally here\n", &["jsonrpc"]).is_none());
    // A binding missing from the output is not a zero: the whole count is unknown.
    assert!(report::acts_counts(ACTS_STDOUT, &["jsonrpc", "websocket"]).is_none());
    let pin = Pin {
        name: report::ACTS_NAME,
        version: ITK,
        commit: ITK,
    };
    let rec = record(json!({ "error": "ACTS wrote no report" }));
    let r = report::for_suite("a2a-acts", &pin, &legs(false, false), &rec).expect("report");
    assert_eq!(
        (r["passed"].as_u64(), r["total"].as_u64()),
        (Some(0), Some(0))
    );
    assert_eq!(r["controls"]["control"], "fail");
    assert_eq!(r["controls"]["negative_control"], "not-red");
}

#[test]
fn compliance_report_is_the_clis_own_summary() {
    let cli: Value = serde_json::from_str(COMPLIANCE_REAL).expect("captured CLI output");
    let pin = Pin {
        name: report::COMPLIANCE_NAME,
        version: "0.3.3",
        commit: COMPLIANCE_REF,
    };
    let rec = record(json!({ "exit": 1, "summary": cli["summary"] }));
    let r = report::for_suite("a2a-compliance", &pin, &legs(true, false), &rec).expect("report");
    assert_eq!(r["suite"]["name"], "UltraSkye/a2a-compliance");
    assert_eq!(r["suite"]["version"], "0.3.3");
    assert_eq!(r["suite"]["commit"], COMPLIANCE_REF);
    assert_eq!(
        (
            r["passed"].as_u64(),
            r["total"].as_u64(),
            r["failed"].as_u64(),
            r["skipped"].as_u64()
        ),
        (Some(3), Some(5), Some(1), Some(1))
    );
    assert_eq!(r["controls"]["control"], "pass");
    assert_eq!(r["controls"]["negative_control"], "not-red");
    assert!(r["controls"]["baseline"].is_null());
}

#[test]
fn compliance_security_failures_stay_counted_as_failed() {
    let cli: Value = serde_json::from_str(COMPLIANCE_SECURITY).expect("captured CLI output");
    let failed_ids: Vec<&str> = cli["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["status"] == "fail")
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(failed_ids, ["sec.tls.https", "sec.ssrf"]);
    let pin = Pin {
        name: report::COMPLIANCE_NAME,
        version: "0.3.3",
        commit: COMPLIANCE_REF,
    };
    let rec = record(json!({ "summary": cli["summary"] }));
    let r = report::for_suite("a2a-compliance", &pin, &legs(true, true), &rec).expect("report");
    // 5 passed, 2 failed (both security checks), 1 skipped, 1 warn: the CLI's own total of 9.
    assert_eq!(
        (
            r["passed"].as_u64(),
            r["total"].as_u64(),
            r["failed"].as_u64(),
            r["skipped"].as_u64()
        ),
        (Some(5), Some(9), Some(2), Some(1))
    );
}

#[test]
fn a_leg_that_did_not_run_is_not_run() {
    let only_subject: Legs = vec![("instrument", Err("no bundle".to_owned()))];
    assert_eq!(report::controls(&only_subject), ("not-run", "not-run"));
    let pin = Pin {
        name: report::COMPLIANCE_NAME,
        version: "0.3.3",
        commit: COMPLIANCE_REF,
    };
    let r = report::for_suite(
        "a2a-compliance",
        &pin,
        &only_subject,
        &serde_json::Map::new(),
    )
    .expect("report");
    assert_eq!(r["controls"]["control"], "not-run");
    assert_eq!(r["controls"]["negative_control"], "not-run");
    assert!(report::for_suite("a2a", &pin, &only_subject, &serde_json::Map::new()).is_none());
}

/// M10 (conformance-integrity audit, 1 Dec): ACTS reads the behaviours file the A2A project ships beside the itk
/// agent it judges with (a2a-python `acts/sut-behaviors.yaml`, staged in the a2a-acts bundle at its pinned commit),
/// unchanged. A copy of ours (which dropped the upstream artifact expectations) is never passed in its place.
#[test]
fn acts_reads_the_staged_upstream_behaviours_file_never_a_copy_of_ours() {
    let judges = include_str!("../examples/a2a_conformance/judges.rs");
    assert!(
        judges.contains("\"a2a-python/acts/sut-behaviors.yaml\""),
        "the judge does not pass the staged upstream behaviours file"
    );
    assert!(
        !judges.contains("include_str!(\"acts-behaviors.yaml\")"),
        "the judge still embeds a behaviours file of ours"
    );
    assert!(
        !std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("examples/a2a_conformance/acts-behaviors.yaml")
            .exists(),
        "the hand copy acts-behaviors.yaml still exists"
    );
}

/// P7 (MR job 251457): ACTS starts its own webhook receiver with the uv it documents as a prerequisite (its
/// acts_runner runs uvicorn through uv in its own directory) and died `No such file or directory: 'uv'` on every
/// leg, so no report was written. The judge gives ACTS the bundle's pinned uv on PATH and the bundle's own ACTS venv
/// and interpreter, frozen and offline, so that receiver runs from what was staged.
#[test]
fn acts_runs_with_the_bundles_uv_on_path_for_its_webhook_receiver() {
    let judges = include_str!("../examples/a2a_conformance/judges.rs");
    for needed in [
        "\"uv/bin\"",
        ".env(\"PATH\"",
        ".env(\"UV_PROJECT_ENVIRONMENT\"",
        ".env(\"UV_FROZEN\", \"1\")",
        ".env(\"UV_OFFLINE\", \"1\")",
    ] {
        assert!(judges.contains(needed), "the ACTS run lacks {needed}");
    }
}
