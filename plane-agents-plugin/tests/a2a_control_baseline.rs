// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The A2A suite's control leg (2A H2 at PM-INBOX 20955): the pinned a2a-tck against its own
//! reference SUT must fail EXACTLY the cases of testing/conformance/baselines/a2a-tck-control.json,
//! with their messages, and nothing else. The baseline applies to the control leg only; the subject
//! is judged on every MUST with zero failures. The driver's control logic lives in
//! examples/a2a_conformance/control.rs and is included here as it is.

#[allow(dead_code)]
#[path = "../examples/a2a_conformance/control.rs"]
mod control;

use control::{baseline, counts, failures, held, keyed, report, Counts, BASELINE_TEXT, TCK_REF};

const PUSH: &str = "tests/compatibility/grpc/test_status_codes.py::TestGrpcStatusCodes::test_push_not_supported_returns_unimplemented";
const VERSION: &str = "tests/compatibility/grpc/test_status_codes.py::TestGrpcStatusCodes::test_version_not_supported_returns_unimplemented";

/// The short summary of the direct, no-Busbar run (product pipeline 35235, job 122245), verbatim.
const JOB_122245: &str = "\
....sFF........ss........ [ 91%]
FAILED tests/compatibility/grpc/test_status_codes.py::TestGrpcStatusCodes::test_push_not_supported_returns_unimplemented - AssertionError: GRPC-ERR-002 [A2A error types mapped to correct gRPC status codes] failed on grpc: gRPC status mismatch: expected PushNotificationNotSupportedError (UNIMPLEMENTED), got FAILED_PRECONDITION (could be: TaskNotCancelableError, ExtendedAgentCardNotConfiguredError, ExtensionSupportRequiredError) (see specification/specification.md#54-error-code-mappings)
FAILED tests/compatibility/grpc/test_status_codes.py::TestGrpcStatusCodes::test_version_not_supported_returns_unimplemented - Failed: GRPC-ERR-002 [A2A error types mapped to correct gRPC status codes] failed on grpc: Server MUST return VersionNotSupportedError (UNIMPLEMENTED) for unsupported A2A-Version, but processed the request normally (see specification/specification.md#54-error-code-mappings)
2 failed, 186 passed, 47 skipped, 30 deselected in 122.38s (0:02:02)
";

fn owned(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
        .collect()
}

#[test]
fn the_committed_baseline_is_keyed_on_the_pinned_tck_and_sdk_with_exactly_two_cases() {
    let b = baseline(BASELINE_TEXT).expect("the committed baseline parses");
    assert_eq!(b.tck, TCK_REF);
    assert_eq!(b.tck, "38ab89eb41e9b309c1ac0a75c8de4962d08bf546");
    assert_eq!(b.sdk_version, "1.1.2");
    assert_eq!(b.sdk_commit, "3e6fa6a41d64f0581202df214a0515a0b0194832");
    let ids: Vec<&str> = b.cases.iter().map(|c| c.case.as_str()).collect();
    assert_eq!(ids, [PUSH, VERSION]);
    assert!(b
        .cases
        .iter()
        .all(|c| c.requirement == "GRPC-ERR-002" && c.transport == "grpc"));
    assert!(keyed(&b, TCK_REF, Some("1.1.2")).is_ok());
    assert!(keyed(
        &b,
        "5e6f37c0000000000000000000000000000000000",
        Some("1.1.2")
    )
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
    let got = failures(JOB_122245);
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].0, PUSH);
    assert!(got[0].1.contains("got FAILED_PRECONDITION"));
    assert_eq!(got[1].0, VERSION);
    assert_eq!(
        counts(JOB_122245),
        Some(Counts {
            passed: 186,
            failed: 2,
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
    let note = held(&b, &failures(JOB_122245)).expect("job 122245 holds the control");
    assert!(note.contains("GRPC-ERR-002"));
}

#[test]
fn the_control_goes_red_when_a_baseline_case_stops_failing() {
    let b = baseline(BASELINE_TEXT).expect("baseline");
    let only_version: Vec<(String, String)> = failures(JOB_122245)
        .into_iter()
        .filter(|(id, _)| id == VERSION)
        .collect();
    let why = held(&b, &only_version).unwrap_err();
    assert!(
        why.contains(PUSH) && why.contains("stopped failing"),
        "{why}"
    );
    assert!(held(&b, &[]).is_err());
}

#[test]
fn the_control_goes_red_on_any_other_failure_or_another_message() {
    let b = baseline(BASELINE_TEXT).expect("baseline");
    let mut more = failures(JOB_122245);
    more.push((
        "tests/compatibility/jsonrpc/test_x.py::test_y".to_owned(),
        "AssertionError: JSONRPC-001".to_owned(),
    ));
    let why = held(&b, &more).unwrap_err();
    assert!(why.contains("test_x.py::test_y"), "{why}");
    let reworded = owned(&[
        (PUSH, "AssertionError: GRPC-ERR-002 got INTERNAL"),
        (VERSION, "Failed: GRPC-ERR-002 [A2A error types mapped to correct gRPC status codes] failed on grpc: Server MUST return VersionNotSupportedError (UNIMPLEMENTED) for unsupported A2A-Version, but processed the request normally"),
    ]);
    let why = held(&b, &reworded).unwrap_err();
    assert!(why.contains(PUSH), "{why}");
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
        Some(2),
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
    assert_eq!(r["controls"]["baseline"]["cases"], 2);
    let none = report(None, "fail", "not-run", None);
    assert_eq!(none["total"], 0);
    assert!(none["controls"]["baseline"].is_null());
}
