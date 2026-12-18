// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The A2A suite's control leg (2A H2 at PM-INBOX 20955): the pinned a2a-tck against its own
//! reference SUT must fail EXACTLY the cases of testing/conformance/baselines/a2a-tck-control.json,
//! with their messages, and nothing else. The baseline applies to the control leg only; the subject
//! is judged on every MUST with zero failures. The driver's control logic lives in
//! examples/a2a_conformance/control.rs and is included here as it is.

#[path = "../examples/a2a_conformance/control.rs"]
mod control;
#[path = "../examples/a2a_conformance/tally.rs"]
mod tally;

use control::{baseline, counts, failures, held, keyed, report, BASELINE_TEXT, TCK_REF};
use tally::Counts;

/// The push case the 38ab89eb pin failed on the reference (FAILED_PRECONDITION is an accepted status from 5e6f37c on).
const PUSH: &str = "tests/compatibility/grpc/test_status_codes.py::TestGrpcStatusCodes::test_push_not_supported_returns_unimplemented";
const PUSH_RENAMED: &str = "tests/compatibility/grpc/test_status_codes.py::TestGrpcStatusCodes::test_push_not_supported_returns_expected_error";
const CORE_SEND_GRPC: &str = "tests/compatibility/core_operations/test_requirements.py::test_must_requirement[CORE-SEND-003-grpc]";
const CORE_SEND_JSONRPC: &str = "tests/compatibility/core_operations/test_requirements.py::test_must_requirement[CORE-SEND-003-jsonrpc]";
const CORE_SEND_HTTP: &str = "tests/compatibility/core_operations/test_requirements.py::test_must_requirement[CORE-SEND-003-http_json]";
const SUB_TERM_GRPC: &str = "tests/compatibility/core_operations/test_task_lifecycle.py::TestSubscribeLifecycle::test_subscribe_rejects_terminal_task[grpc]";
const SUB_TERM_JSONRPC: &str = "tests/compatibility/core_operations/test_task_lifecycle.py::TestSubscribeLifecycle::test_subscribe_rejects_terminal_task[jsonrpc]";
const SUB_TERM_HTTP: &str = "tests/compatibility/core_operations/test_task_lifecycle.py::TestSubscribeLifecycle::test_subscribe_rejects_terminal_task[http_json]";
const VERSION: &str = "tests/compatibility/grpc/test_status_codes.py::TestGrpcStatusCodes::test_version_not_supported_returns_expected_error";
const CT_HTTP: &str = "tests/compatibility/http_json/test_http_status.py::TestHttpJsonStatusCodes::test_content_type_not_supported_returns_expected_error";
const OLD_PIN: &str = "38ab89eb41e9b309c1ac0a75c8de4962d08bf546";

/// Captured pytest `-q` output of the direct, no-Busbar run at 5e6f37c against reference a2a-sdk 1.1.2.
const REFERENCE_RUN: &str = "\
FAILED REQUIREMENTS:
  x CORE-SEND-003
=================================== FAILURES ===================================
__________________ test_must_requirement[CORE-SEND-003-grpc] ___________________
E   AssertionError: CORE-SEND-003 [SendMessage returns ContentTypeNotSupportedError for unsupported media] failed on grpc: Expected ContentTypeNotSupportedError but operation succeeded (see specification/specification.md#311-send-message)
_________________ test_must_requirement[CORE-SEND-003-jsonrpc] _________________
E   AssertionError: CORE-SEND-003 [SendMessage returns ContentTypeNotSupportedError for unsupported media] failed on jsonrpc: Expected ContentTypeNotSupportedError but operation succeeded (see specification/specification.md#311-send-message)
________________ test_must_requirement[CORE-SEND-003-http_json] ________________
E   AssertionError: CORE-SEND-003 [SendMessage returns ContentTypeNotSupportedError for unsupported media] failed on http_json: Expected ContentTypeNotSupportedError but operation succeeded (see specification/specification.md#311-send-message)
______ TestSubscribeLifecycle.test_subscribe_rejects_terminal_task[grpc] _______
E   AssertionError: STREAM-SUB-003 [SubscribeToTask rejects terminal tasks] failed on grpc: gRPC status mismatch: expected UnsupportedOperationError (FAILED_PRECONDITION, UNIMPLEMENTED), got INVALID_ARGUMENT (could be: ContentTypeNotSupportedError) (see specification/specification.md#316-subscribe-to-task)
_____ TestSubscribeLifecycle.test_subscribe_rejects_terminal_task[jsonrpc] _____
E   AssertionError: STREAM-SUB-003 [SubscribeToTask rejects terminal tasks] failed on jsonrpc: Expected error code -32004 (UnsupportedOperationError), got -32602 (see specification/specification.md#316-subscribe-to-task)
____ TestSubscribeLifecycle.test_subscribe_rejects_terminal_task[http_json] ____
E   AssertionError: STREAM-SUB-003 [SubscribeToTask rejects terminal tasks] failed on http_json: AIP-193 status does not match UnsupportedOperationError (see specification/specification.md#316-subscribe-to-task)
____ TestGrpcStatusCodes.test_version_not_supported_returns_expected_error _____
E   Failed: GRPC-ERR-002 [A2A error types mapped to correct gRPC status codes] failed on grpc: Server MUST return VersionNotSupportedError (FAILED_PRECONDITION) for unsupported A2A-Version, but processed the request normally (see specification/specification.md#54-error-code-mappings)
_ TestHttpJsonStatusCodes.test_content_type_not_supported_returns_expected_error _
E   AssertionError: HTTP_JSON-STATUS-001 [A2A errors map to correct HTTP status codes] failed on http_json: Status code mismatch: expected ContentTypeNotSupportedError (400, 415), got 200 (could be: ) (see specification/specification.md#54-error-code-mappings)
- Generated html report: file:///tmp/tck_report.html -
=========================== short test summary info ============================
FAILED tests/compatibility/core_operations/test_requirements.py::test_must_requirement[CORE-SEND-003-grpc]
FAILED tests/compatibility/core_operations/test_requirements.py::test_must_requirement[CORE-SEND-003-jsonrpc]
FAILED tests/compatibility/core_operations/test_requirements.py::test_must_requirement[CORE-SEND-003-http_json]
FAILED tests/compatibility/core_operations/test_task_lifecycle.py::TestSubscribeLifecycle::test_subscribe_rejects_terminal_task[grpc]
FAILED tests/compatibility/core_operations/test_task_lifecycle.py::TestSubscribeLifecycle::test_subscribe_rejects_terminal_task[jsonrpc]
FAILED tests/compatibility/core_operations/test_task_lifecycle.py::TestSubscribeLifecycle::test_subscribe_rejects_terminal_task[http_json]
FAILED tests/compatibility/grpc/test_status_codes.py::TestGrpcStatusCodes::test_version_not_supported_returns_expected_error
FAILED tests/compatibility/http_json/test_http_status.py::TestHttpJsonStatusCodes::test_content_type_not_supported_returns_expected_error
8 failed, 175 passed, 46 skipped, 34 deselected in 122.48s (0:02:02)
";

#[test]
fn the_committed_baseline_is_keyed_on_the_pinned_tck_and_sdk_with_exactly_the_version_case() {
    let b = baseline(BASELINE_TEXT).expect("the committed baseline parses");
    assert_eq!(b.tck, TCK_REF);
    assert_eq!(b.tck, "5e6f37c2d38eb3d7684686243c34d365c83df49b");
    assert_eq!(TCK_REF, "5e6f37c2d38eb3d7684686243c34d365c83df49b");
    assert_eq!(b.sdk_version, "1.1.2");
    assert_eq!(b.sdk_commit, "3e6fa6a41d64f0581202df214a0515a0b0194832");
    let ids: Vec<&str> = b.cases.iter().map(|c| c.case.as_str()).collect();
    assert_eq!(
        ids,
        [
            CORE_SEND_GRPC,
            CORE_SEND_JSONRPC,
            CORE_SEND_HTTP,
            SUB_TERM_GRPC,
            SUB_TERM_JSONRPC,
            SUB_TERM_HTTP,
            VERSION,
            CT_HTTP,
        ]
    );
    assert!(!BASELINE_TEXT.contains(PUSH) && !BASELINE_TEXT.contains(PUSH_RENAMED));
    assert!(keyed(&b, TCK_REF, Some("1.1.2")).is_ok());
    assert!(keyed(&b, OLD_PIN, Some("1.1.2"))
        .unwrap_err()
        .contains("TCK"));
    assert!(keyed(&b, TCK_REF, Some("1.3.1"))
        .unwrap_err()
        .contains("1.3.1"));
    assert!(keyed(&b, TCK_REF, None).is_err());
}

#[test]
fn a_baseline_with_no_cases_or_another_leg_is_refused() {
    let empty = BASELINE_TEXT.replace("\"cases\": [", "\"cases_\": [");
    assert!(baseline(&empty).is_err());
    let subject = BASELINE_TEXT.replace("\"leg\": \"control\"", "\"leg\": \"subject\"");
    assert!(baseline(&subject).unwrap_err().contains("control"));
}

#[test]
fn the_reference_runs_failures_are_read_from_the_suites_own_summary() {
    let got = failures(REFERENCE_RUN);
    assert_eq!(got.len(), 8);
    assert_eq!(got[6].0, VERSION);
    assert!(got[6].1.contains("(FAILED_PRECONDITION)"));
    assert_eq!(
        counts(REFERENCE_RUN),
        Some(Counts {
            passed: 175,
            failed: 8,
            skipped: 46
        })
    );
    assert_eq!(
        counts("==================== 190 passed, 3 skipped in 4.01s ====================\n"),
        Some(Counts {
            passed: 190,
            failed: 0,
            skipped: 3
        })
    );
    assert_eq!(counts("no summary at all\n"), None);
}

#[test]
fn the_control_holds_on_exactly_the_baseline() {
    let b = baseline(BASELINE_TEXT).expect("baseline");
    let note = held(&b, &failures(REFERENCE_RUN)).expect("the reference run holds the control");
    assert!(note.contains("GRPC-ERR-002"));
}

#[test]
fn the_control_goes_red_when_a_baseline_case_stops_failing() {
    let b = baseline(BASELINE_TEXT).expect("baseline");
    let why = held(&b, &[]).unwrap_err();
    assert!(
        why.contains(VERSION) && why.contains("stopped failing"),
        "{why}"
    );
}

#[test]
fn the_push_case_the_old_pin_failed_is_no_longer_a_baseline_failure() {
    // 5e6f37c accepts FAILED_PRECONDITION for PushNotificationNotSupportedError (tck/requirements/base.py), which is
    // what the reference SDK answers, so it must pass; a failure of it now is a new failure and goes red.
    let b = baseline(BASELINE_TEXT).expect("baseline");
    let mut run = failures(REFERENCE_RUN);
    run.push((
        PUSH_RENAMED.to_owned(),
        "AssertionError: GRPC-ERR-002".to_owned(),
    ));
    let why = held(&b, &run).unwrap_err();
    assert!(why.contains(PUSH_RENAMED), "{why}");
}

#[test]
fn the_control_goes_red_on_any_other_failure_or_another_message() {
    let b = baseline(BASELINE_TEXT).expect("baseline");
    let mut more = failures(REFERENCE_RUN);
    more.push((
        "tests/compatibility/jsonrpc/test_x.py::test_y".to_owned(),
        "AssertionError: JSONRPC-001".to_owned(),
    ));
    let why = held(&b, &more).unwrap_err();
    assert!(why.contains("test_x.py::test_y"), "{why}");
    let mut reworded = failures(REFERENCE_RUN);
    for (id, msg) in &mut reworded {
        if id == VERSION {
            *msg = "Failed: GRPC-ERR-002 [A2A error types mapped to correct gRPC status codes] failed on grpc: Server MUST return VersionNotSupportedError (UNIMPLEMENTED) for unsupported A2A-Version, but processed the request normally".to_owned();
        }
    }
    let why = held(&b, &reworded).unwrap_err();
    assert!(why.contains(VERSION), "{why}");
}

#[test]
fn the_report_carries_the_suites_counts_and_both_controls() {
    let r = report(
        Some(Counts {
            passed: 190,
            failed: 0,
            skipped: 3,
        }),
        "pass",
        "graded-red",
        Some(8),
    );
    assert_eq!(r["schema"], "busbar.conformance.report/1");
    assert_eq!(r["suite"]["name"], "a2aproject/a2a-tck");
    assert_eq!(r["suite"]["commit"], TCK_REF);
    assert_eq!(r["passed"], 190);
    assert_eq!(r["total"], 190);
    assert_eq!(r["failed"], 0);
    assert_eq!(r["skipped"], 3);
    assert_eq!(r["controls"]["control"], "pass");
    assert_eq!(r["controls"]["negative_control"], "graded-red");
    assert_eq!(
        r["controls"]["baseline"]["file"],
        "testing/conformance/baselines/a2a-tck-control.json"
    );
    assert_eq!(r["controls"]["baseline"]["cases"], 8);
    let none = report(None, "fail", "not-run", None);
    assert_eq!(none["total"], 0);
    assert!(none["controls"]["baseline"].is_null());
}

/// The kit adds every registry requirement it cannot automate as `MANUAL` (tck/reporting/aggregator.py
/// `_add_untested_requirements`; at 5e6f37c2 seven MUST rows, CARD-SIGN-001..004 among them). That is the kit's
/// own neutral word, as SKIPPED and NOT TESTED are: a strict run over such a report is read, never refused as
/// malformed. A word the kit never writes is still refused, and a report with nothing executed still is.
#[test]
fn a_manual_must_row_is_the_kits_own_neutral_verdict() {
    let per = |rows: serde_json::Value| rows.as_object().expect("an object").clone();
    let with_manual = per(serde_json::json!({
        "CORE-SEND-001": { "level": "MUST", "status": "PASS" },
        "CARD-SIGN-001": { "level": "MUST", "status": "MANUAL" },
        "AUTH-TLS-001": { "level": "MUST", "status": "MANUAL" },
        "CORE-MULTI-002": { "level": "MUST", "status": "NOT TESTED" },
        "CORE-CAP-001": { "level": "MUST", "status": "SKIPPED" },
    }));
    assert_eq!(control::verdicts(&with_manual, true), Ok(()));
    assert_eq!(control::verdicts(&with_manual, false), Ok(()));

    let malformed = per(serde_json::json!({
        "CORE-SEND-001": { "level": "MUST", "status": "PASS" },
        "CORE-SEND-002": { "level": "MUST", "status": "MAYBE" },
    }));
    assert!(control::verdicts(&malformed, true)
        .unwrap_err()
        .contains("CORE-SEND-002"));

    let none_executed = per(serde_json::json!({
        "CARD-SIGN-001": { "level": "MUST", "status": "MANUAL" },
    }));
    assert!(control::verdicts(&none_executed, true)
        .unwrap_err()
        .contains("no executed requirement"));
}

/// Ruling #39.2: the control leg (the kit against its own reference) is control health, published in the report
/// as `controls.control`, and never fails the subject's verdict. The a2a row's verdict and exit are the negative
/// control's and the 1.0 subject's alone; the 0.3 kit is the a2a-0.3 row's, never folded into this one.
#[test]
fn a_red_control_leg_is_control_health_and_never_decides_the_a2a_verdict() {
    assert!(!control::decides("a2a", "control"));
    assert!(control::decides("a2a", "negative-control"));
    assert!(control::decides("a2a", "subject"));
    assert!(control::decides("a2a", "instrument"));
}

/// Ruling #39.2 holds for the a2a-0.3 row too: its control (the 0.3 kit against its own unmodified reference, which
/// declares no HTTP+JSON interface, so every rest category errs "No supported transports") is control health,
/// published and never the row's verdict; the negative control and the subject decide.
#[test]
fn a_red_control_leg_is_control_health_and_never_decides_the_a2a_0_3_verdict() {
    assert!(!control::decides("a2a-0.3", "control"));
    assert!(control::decides("a2a-0.3", "negative-control"));
    assert!(control::decides("a2a-0.3", "subject"));
}

/// `BINDINGS` unset (or empty) is every binding, exactly as before the selector: the 1.0 kit over
/// `jsonrpc,http_json,grpc`, ACTS over `all` (subject and control) with its raw row on JSON-RPC, and no selector
/// line, verdict field or baseline change.
#[test]
fn bindings_unset_judges_every_binding_as_before() {
    for suite in ["a2a", "a2a-0.3", "a2a-acts", "a2a-compliance"] {
        assert_eq!(control::bindings(suite, None), Ok(control::Bindings::All));
        assert_eq!(
            control::bindings(suite, Some("")),
            Ok(control::Bindings::All)
        );
    }
    let all = control::Bindings::All;
    assert_eq!(all.tck_transport(), "jsonrpc,http_json,grpc");
    assert_eq!(all.acts(), ["all"]);
    assert_eq!(all.acts_control(), ["all"]);
    assert_eq!(all.acts_raw(), ["jsonrpc"]);
    assert_eq!(all.described(), "every binding");
    assert!(all.line("a2a").is_none());
    assert!(all.record("a2a").is_none());
    let b = all.subset(baseline(BASELINE_TEXT).unwrap());
    assert_eq!(b.cases.len(), 8);
}

/// `BINDINGS=grpc` drives only the gRPC binding of the subject: the 1.0 kit with `--transport grpc`, ACTS with
/// `--transport grpc`. The TCK control runs that same subset (control health, ruling #39.2). ACTS's control adds
/// JSON-RPC only because its negative control needs a reference pass of JSON-RPC's envelope case. The driver
/// prints one line naming the selection and every transport argument, and the verdict records it.
#[test]
fn bindings_grpc_drives_only_the_grpc_legs_and_says_so() {
    for suite in ["a2a", "a2a-acts"] {
        assert_eq!(
            control::bindings(suite, Some("grpc")),
            Ok(control::Bindings::Grpc)
        );
    }
    let grpc = control::Bindings::Grpc;
    assert_eq!(grpc.tck_transport(), "grpc");
    assert_eq!(grpc.acts(), ["grpc"]);
    assert_eq!(grpc.acts_control(), ["grpc", "jsonrpc"]);
    assert_eq!(grpc.acts_raw(), ["grpc"]);
    assert_eq!(grpc.described(), "the gRPC binding");

    let tck = grpc.line("a2a").expect("a selector line");
    assert!(tck.starts_with("a2a: BINDINGS=grpc selected [grpc] for suite a2a:"));
    assert!(tck.contains("subject a2a-tck --transport grpc"));
    assert!(tck.contains("control a2a-tck --transport grpc"));
    assert!(tck.contains("negative-control a2a-tck --transport jsonrpc"));
    assert!(!tck.contains("http_json"));
    let acts = grpc.line("a2a-acts").expect("a selector line");
    assert!(acts.starts_with("a2a: BINDINGS=grpc selected [grpc] for suite a2a-acts:"));
    assert!(acts.contains("subject ACTS --transport grpc"));
    assert!(acts.contains("control ACTS --transport grpc --transport jsonrpc"));
    assert!(acts.contains("negative-control ACTS --transport jsonrpc"));
    assert!(!acts.contains("--transport all") && !acts.contains("rest"));

    let record = grpc
        .record("a2a")
        .expect("the verdict records the selection");
    assert_eq!(record["selected"], serde_json::json!(["grpc"]));
    assert_eq!(record["tck_transport"]["subject"], "grpc");
    assert_eq!(record["tck_transport"]["control"], "grpc");
    assert_eq!(record["tck_transport"]["negative-control"], "jsonrpc");
    let record = grpc
        .record("a2a-acts")
        .expect("the verdict records the selection");
    assert_eq!(
        record["acts_transport"]["subject"],
        serde_json::json!(["grpc"])
    );
    assert_eq!(
        record["acts_transport"]["control"],
        serde_json::json!(["grpc", "jsonrpc"])
    );
}

/// The control under `BINDINGS=grpc` is judged against the baseline's gRPC cases only (`--transport grpc`
/// emits only those failures), so the grpc-only subset holds against a `--transport grpc` reference run.
#[test]
fn bindings_grpc_keeps_the_control_baseline_consistent() {
    let b = control::Bindings::Grpc.subset(baseline(BASELINE_TEXT).unwrap());
    let ids: Vec<&str> = b.cases.iter().map(|c| c.case.as_str()).collect();
    assert_eq!(ids, [CORE_SEND_GRPC, SUB_TERM_GRPC, VERSION]);
    let grpc_failures: Vec<(String, String)> = failures(REFERENCE_RUN)
        .into_iter()
        .filter(|(id, _)| ids.contains(&id.as_str()))
        .collect();
    assert!(held(&b, &grpc_failures).is_ok());
}

/// An unknown selector, or one naming a binding the suite does not run (A2A 0.3 over gRPC is not spoken;
/// a2a-compliance is JSON-RPC only), fails the driver loudly and never runs everything.
#[test]
fn bindings_unknown_or_unspoken_fail_loudly() {
    for raw in ["rest", "GRPC", "grpc,jsonrpc", "all", "jsonrpc", " grpc"] {
        let why = control::bindings("a2a", Some(raw)).unwrap_err();
        assert!(why.contains("BINDINGS"), "{why}");
    }
    for suite in ["a2a-0.3", "a2a-compliance", "a2a-mystery"] {
        let why = control::bindings(suite, Some("grpc")).unwrap_err();
        assert!(why.contains(suite) && why.contains("grpc"), "{why}");
    }
}
