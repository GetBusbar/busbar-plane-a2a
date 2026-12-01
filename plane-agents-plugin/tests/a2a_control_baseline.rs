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
const VERSION: &str = "tests/compatibility/grpc/test_status_codes.py::TestGrpcStatusCodes::test_version_not_supported_returns_expected_error";
const OLD_PIN: &str = "38ab89eb41e9b309c1ac0a75c8de4962d08bf546";

/// The short summary of the direct, no-Busbar run at 5e6f37c, SHAPED from the kit's own source (tests/compatibility/
/// grpc/test_status_codes.py and tck/requirements/base.py at that commit, whose failure text it reproduces) and the
/// reference SDK 1.1.2: the pass/skip counts are placeholders for the parser, not a captured run. The captured run
/// replaces it when the control first runs at the new pin.
const REFERENCE_RUN: &str = "\
....sF.........ss........ [ 91%]
FAILED tests/compatibility/grpc/test_status_codes.py::TestGrpcStatusCodes::test_version_not_supported_returns_expected_error - Failed: GRPC-ERR-002 [A2A error types mapped to correct gRPC status codes] failed on grpc: Server MUST return VersionNotSupportedError (FAILED_PRECONDITION) for unsupported A2A-Version, but processed the request normally (see specification/specification.md#54-error-code-mappings)
1 failed, 187 passed, 47 skipped, 30 deselected in 122.38s (0:02:02)
";

fn owned(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
        .collect()
}

#[test]
fn the_committed_baseline_is_keyed_on_the_pinned_tck_and_sdk_with_exactly_the_version_case() {
    let b = baseline(BASELINE_TEXT).expect("the committed baseline parses");
    assert_eq!(b.tck, TCK_REF);
    assert_eq!(b.tck, "5e6f37c2d38eb3d7684686243c34d365c83df49b");
    assert_eq!(TCK_REF, "5e6f37c2d38eb3d7684686243c34d365c83df49b");
    assert_eq!(b.sdk_version, "1.1.2");
    assert_eq!(b.sdk_commit, "3e6fa6a41d64f0581202df214a0515a0b0194832");
    let ids: Vec<&str> = b.cases.iter().map(|c| c.case.as_str()).collect();
    assert_eq!(ids, [VERSION]);
    assert!(!BASELINE_TEXT.contains(PUSH) && !BASELINE_TEXT.contains(PUSH_RENAMED));
    assert!(b
        .cases
        .iter()
        .all(|c| c.requirement == "GRPC-ERR-002" && c.transport == "grpc"));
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
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0, VERSION);
    assert!(got[0].1.contains("(FAILED_PRECONDITION)"));
    assert_eq!(
        counts(REFERENCE_RUN),
        Some(Counts {
            passed: 187,
            failed: 1,
            skipped: 47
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
    let reworded = owned(&[
        (VERSION, "Failed: GRPC-ERR-002 [A2A error types mapped to correct gRPC status codes] failed on grpc: Server MUST return VersionNotSupportedError (UNIMPLEMENTED) for unsupported A2A-Version, but processed the request normally"),
    ]);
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
        Some(1),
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
    assert_eq!(r["controls"]["baseline"]["cases"], 1);
    let none = report(None, "fail", "not-run", None);
    assert_eq!(none["total"], 0);
    assert!(none["controls"]["baseline"].is_null());
}
