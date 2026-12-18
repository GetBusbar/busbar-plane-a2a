// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `a2a-acts` and `a2a-compliance` rows' `$CONFORMANCE_OUT/report.json` (busbar.conformance.report/1).
//! Each report is built from a captured fixture of the judge's OWN output: pass/total/failed/skipped are
//! the judge's numbers, never a harness count. The driver's code is included here as it is.

#[path = "../examples/a2a_conformance/report.rs"]
mod report;
#[path = "../examples/a2a_conformance/tally.rs"]
mod tally;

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
const COMPLIANCE_REF: &str = "bef75e08efd24d1522a07b87eabe811f69d8a6db";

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
fn acts_keeps_failed_and_skipped_must_counts_from_the_runner() {
    let tally = "ACTS busbar / jsonrpc — 101 tests in 10321ms\n  MUST   ";
    for (line, expected) in [
        ("49/53 passed (4 failed, 6 skipped)", Some((49, 4, 6))),
        ("49/53 passed (4 failed)", Some((49, 4, 0))),
        (
            "49/53 passed (3 failed, 1 errors, 6 skipped)",
            Some((49, 4, 6)),
        ),
        ("49/53 passed (4 errors)", Some((49, 4, 0))),
        ("49/53 passed (3 failed, 6 skipped)", None),
        ("49/53 passed (4 failed, 1 failed)", None),
        ("49/53 passed (4 failed, unknown skipped)", None),
    ] {
        let counts = report::acts_counts(&format!("{tally}{line}\n"), &["jsonrpc"]);
        assert_eq!(
            counts.map(|c| (c.passed, c.failed, c.skipped)),
            expected,
            "{line}"
        );
    }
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
fn tck03_reports_the_subject_counts_even_when_the_reference_fails() {
    // The nine pytest summaries in plane project 23, job 360603.
    let categories = json!({
        "capabilities_jsonrpc": {"passed":23,"failed":2,"skipped":52,"xfailed":1,"total":78},
        "capabilities_rest": {"passed":20,"failed":1,"skipped":56,"xfailed":1,"total":78},
        "features_jsonrpc": {"passed":15,"skipped":1,"xfailed":1,"total":17},
        "features_rest": {"passed":15,"skipped":1,"xfailed":1,"total":17},
        "mandatory_jsonrpc": {"passed":26,"failed":4,"skipped":3,"deselected":67,"total":33},
        "mandatory_rest": {"passed":14,"failed":4,"skipped":3,"deselected":14,"total":21},
        "quality_jsonrpc": {"passed":11,"failed":3,"total":14},
        "quality_rest": {"passed":10,"failed":4,"total":14},
        "transport-equivalence": {"passed":11,"skipped":5,"total":16}
    });
    let pin = Pin {
        name: "a2aproject/a2a-tck",
        version: "0.3.0.beta6",
        commit: "917352a0f63e8c1ed728507e7d2e0d0f8d291b04",
    };
    let report = |categories| {
        let rec = json!({"v0_3": {"per_category_and_binding": categories}});
        report::for_suite(
            "a2a-0.3",
            &pin,
            &legs(false, true),
            rec.as_object().unwrap(),
        )
        .expect("0.3 gate report")
    };
    let r = report(categories.clone());
    assert_eq!(
        (r["passed"].as_u64(), r["failed"].as_u64()),
        (Some(145), Some(18))
    );
    assert_eq!(
        (r["total"].as_u64(), r["skipped"].as_u64()),
        (Some(163), Some(125))
    );
    assert_eq!(r["controls"]["control"], "fail");
    assert_eq!(r["controls"]["negative_control"], "graded-red");
    let mut incomplete = categories;
    incomplete.as_object_mut().unwrap().remove("quality_rest");
    assert_eq!(report(incomplete)["total"], 0);
}

/// The counts come from the CLI's own check rows (`checks`, read whole from its `--json` report), graded as the CLI
/// grades them under `--fail-on must`: a MUST failure fails the row; a SHOULD or INFO row the CLI marks `fail` or
/// `warn` still lets the CLI exit 0 (its MANDATORY tier), so the row lists it as the suite's own non-strict result,
/// inside `total`, never a pass. Skips are outside `total`.
#[test]
fn compliance_report_is_the_clis_own_check_rows() {
    let cli: Value = serde_json::from_str(COMPLIANCE_REAL).expect("captured CLI output");
    let pin = Pin {
        name: report::COMPLIANCE_NAME,
        version: "0.4.0",
        commit: COMPLIANCE_REF,
    };
    let rec = record(json!({ "exit": 1, "summary": cli["summary"], "checks": cli["checks"] }));
    let r = report::for_suite("a2a-compliance", &pin, &legs(true, false), &rec).expect("report");
    assert_eq!(r["suite"]["name"], "UltraSkye/a2a-compliance");
    assert_eq!(r["suite"]["version"], "0.4.0");
    assert_eq!(r["suite"]["commit"], COMPLIANCE_REF);
    // 3 passed, card.schema failed, sec.card.fetch skipped; the two loopback security probes did not run
    // (that run had none) and are declared, so the total is 3 + 1 + 2.
    assert_eq!(
        (
            r["passed"].as_u64(),
            r["total"].as_u64(),
            r["failed"].as_u64(),
            r["skipped"].as_u64()
        ),
        (Some(3), Some(6), Some(1), Some(1))
    );
    assert_eq!(r["controls"]["control"], "pass");
    assert_eq!(r["controls"]["negative_control"], "not-red");
    assert!(r["controls"]["baseline"].is_null());
    // Without the CLI's own rows nothing is counted.
    let bare = record(json!({ "exit": 1, "summary": cli["summary"] }));
    let r = report::for_suite("a2a-compliance", &pin, &legs(true, false), &bare).expect("report");
    assert_eq!(r["total"], 0);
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
        version: "0.4.0",
        commit: COMPLIANCE_REF,
    };
    let rec = record(json!({ "summary": cli["summary"], "checks": cli["checks"] }));
    let r = report::for_suite("a2a-compliance", &pin, &legs(true, true), &rec).expect("report");
    // 5 passed, 2 failed (both security checks ran, so neither is declared), card.cors a SHOULD warn
    // (non-strict), 1 skipped: total 8.
    assert_eq!(
        (
            r["passed"].as_u64(),
            r["total"].as_u64(),
            r["failed"].as_u64(),
            r["skipped"].as_u64()
        ),
        (Some(5), Some(8), Some(2), Some(1))
    );
    assert_eq!(r["non_strict"], json!(["card.cors"]));
    assert!(r
        .get("declared_not_run")
        .is_none_or(|d| d.as_array().is_some_and(Vec::is_empty)));
}

/// Owner ruling (5 Dec): the CLI runs in upstream's local mode (`--skip-security`, as its own e2e runs its reference
/// agent), plus `--only sec.cors.wildcardWithCreds` so the one security probe a loopback subject can answer is still
/// judged. The two it cannot (sec.tls.https: an https card URL; sec.ssrf: a public one) are declared not run under the
/// guards busbar-release's conformance/declared-not-run.tsv allow-lists, never counted as passed.
#[test]
fn compliance_local_mode_declares_the_two_loopback_probes_not_run() {
    let checks = json!([
        { "id": "card.reachable", "severity": "must", "status": "pass" },
        { "id": "rpc.messageSend.shape", "severity": "must", "status": "pass" },
        { "id": "rpc.tasksResubscribe.notFound", "severity": "should", "status": "fail" },
        { "id": "rpc.pushNotifications.capability", "severity": "info", "status": "skip" },
        { "id": "sec.cors.wildcardWithCreds", "severity": "must", "status": "pass" }
    ]);
    let pin = Pin {
        name: report::COMPLIANCE_NAME,
        version: "0.4.0",
        commit: COMPLIANCE_REF,
    };
    let rec = record(json!({ "exit": 0, "checks": checks }));
    let r = report::for_suite("a2a-compliance", &pin, &legs(true, true), &rec).expect("report");
    assert_eq!(
        (
            r["passed"].as_u64(),
            r["total"].as_u64(),
            r["failed"].as_u64(),
            r["skipped"].as_u64()
        ),
        (Some(3), Some(6), Some(0), Some(1))
    );
    assert_eq!(r["non_strict"], json!(["rpc.tasksResubscribe.notFound"]));
    assert_eq!(
        r["declared_not_run"],
        json!([
            { "case": "sec.tls.https", "guard": "A2A-CONF-LOOPBACK-CLEARTEXT" },
            { "case": "sec.ssrf", "guard": "A2A-CONF-LOOPBACK-PRIVATE" }
        ])
    );
    // A MUST warn is not a pass: it fails the row.
    let warned = record(json!({ "checks": [
        { "id": "card.reachable", "severity": "must", "status": "warn" }
    ] }));
    let r = report::for_suite("a2a-compliance", &pin, &legs(true, true), &warned).expect("report");
    assert_eq!(r["failed"], 1);
    // A row without an id or with an unknown status is unreadable: nothing is counted.
    for bad in [
        json!([{ "severity": "must", "status": "pass" }]),
        json!([{ "id": "x", "severity": "must", "status": "maybe" }]),
    ] {
        let r = report::for_suite(
            "a2a-compliance",
            &pin,
            &legs(true, true),
            &record(json!({ "checks": bad })),
        )
        .expect("report");
        assert_eq!(r["total"], 0);
    }
}

/// The negative control holds only when a MUST case that passed on the CLI's own reference fails behind the JSON-RPC
/// 1.0 front with the CLI's evidence naming the corrupted member (`jsonrpc`, expected "2.0"): the one fault injected.
#[test]
fn compliance_negative_control_needs_a_reference_pass_failing_at_the_version_member() {
    let mismatch = json!([{
        "code": "invalid_value", "values": ["2.0"], "path": ["jsonrpc"],
        "message": "Invalid input: expected \"2.0\""
    }]);
    let control = json!({ "checks": [
        { "id": "rpc.methodNotFound", "severity": "must", "status": "pass" },
        { "id": "rpc.parseError", "severity": "must", "status": "fail" },
        { "id": "rpc.tasksGet.notFound", "severity": "should", "status": "pass" }
    ] });
    let negative = json!({ "checks": [
        { "id": "rpc.methodNotFound", "severity": "must", "status": "fail", "evidence": mismatch },
        { "id": "rpc.parseError", "severity": "must", "status": "fail", "evidence": mismatch },
        { "id": "rpc.tasksGet.notFound", "severity": "should", "status": "fail", "evidence": mismatch }
    ] });
    assert_eq!(
        report::compliance_version_fault(&control, &negative),
        ["rpc.methodNotFound"]
    );
    // A failure without the version evidence, or at another member, proves nothing.
    let other = json!([{ "code": "invalid_type", "path": ["id"], "message": "x" }]);
    for evidence in [Value::Null, other] {
        let negative = json!({ "checks": [
            { "id": "rpc.methodNotFound", "severity": "must", "status": "fail", "evidence": evidence }
        ] });
        assert!(report::compliance_version_fault(&control, &negative).is_empty());
    }
    // Nothing passed on the reference: nothing can be graded red.
    assert!(report::compliance_version_fault(&json!({ "checks": [] }), &negative).is_empty());
}

/// The driver runs the pinned v0.4.0 release binary in upstream's local mode plus the CORS probe, and grades its
/// negative control from the reports, never a fixed answer.
#[test]
fn compliance_driver_runs_local_mode_and_grades_its_negative_control() {
    let judges = include_str!("../examples/a2a_conformance/judges.rs");
    assert!(judges.contains("const COMPLIANCE_VERSION: &str = \"0.4.0\";"));
    assert!(judges.contains(
        "const COMPLIANCE_REFERENCE_REF: &str = \"bef75e08efd24d1522a07b87eabe811f69d8a6db\";"
    ));
    assert!(judges.contains("\"--skip-security\""));
    assert!(judges.contains("\"--only\", \"sec.cors.wildcardWithCreds\""));
    assert!(judges.contains("report::compliance_version_fault("));
    assert!(
        !judges.contains(
            "no report evidence that a passing reference case received JSON-RPC 1.0\"))\n    });"
        ),
        "the negative control is no longer a fixed Err"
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
