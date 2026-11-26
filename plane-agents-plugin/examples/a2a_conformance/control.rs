// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CONTROL LEG and the suite's report (2A H2 and g5, PM-INBOX 20955).
//!
//! The control is the pinned a2a-tck run directly against its own unmodified reference SUT
//! (`sut/a2a-python`), exactly as the subject is run: `--transport jsonrpc,http_json,grpc --level
//! must`. At this pin the reference fails one of its own gRPC MUST cases (GRPC-ERR-002), so the
//! control holds iff that run fails EXACTLY the cases of [`BASELINE_FILE`] with their messages and
//! nothing else, and it goes red the moment one of them stops failing (the baseline must then drop
//! it). The baseline is keyed on the TCK commit and the reference SDK; another pin is refused. It
//! applies to the control only: the subject (Busbar) passes every MUST with zero failures.
//!
//! Every count is the suite's own: pytest's short summary (`FAILED <case> - <message>`) and its
//! final `N failed, M passed, K skipped` line. The report (`$CONFORMANCE_OUT/report.json`,
//! busbar.conformance.report/1) is what busbar-conformance gate turns into the row.

use std::path::Path;

use serde_json::{json, Value};

/// `a2aproject/a2a-tck` main by commit (past tag `1.0.0.alpha3`; requires Python >=3.15, staged by the gate's a2a-stage.sh).
pub const TCK_REF: &str = "5e6f37c2d38eb3d7684686243c34d365c83df49b";
pub const TCK_NAME: &str = "a2aproject/a2a-tck";
pub const TCK_VERSION: &str = "1.0.0";
/// The control leg's exact baseline, in the repository.
pub const BASELINE_FILE: &str = "testing/conformance/baselines/a2a-tck-control.json";
pub const BASELINE_TEXT: &str =
    include_str!("../../../testing/conformance/baselines/a2a-tck-control.json");
pub const REPORT_SCHEMA: &str = "busbar.conformance.report/1";

/// One case the reference is expected to fail.
#[derive(Debug)]
pub struct Case {
    pub case: String,
    pub requirement: String,
    pub transport: String,
    /// A substring of the failure message the reference must produce.
    pub expected: String,
}

#[derive(Debug)]
pub struct Baseline {
    pub tck: String,
    pub sdk_version: String,
    pub sdk_commit: String,
    pub cases: Vec<Case>,
}

fn text(v: &Value, key: &str) -> Result<String, String> {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| format!("the control baseline has no `{key}`"))
}

pub fn baseline(raw: &str) -> Result<Baseline, String> {
    let v: Value =
        serde_json::from_str(raw).map_err(|e| format!("the control baseline is not JSON: {e}"))?;
    if text(&v, "schema")? != "busbar.conformance.baseline/1" {
        return Err("the control baseline is not busbar.conformance.baseline/1".to_owned());
    }
    if text(&v, "leg")? != "control" {
        return Err("a baseline applies to the control leg only".to_owned());
    }
    let sdk = v
        .get("sdk")
        .ok_or("the control baseline names no reference SDK")?;
    let cases = v
        .get("cases")
        .and_then(Value::as_array)
        .filter(|c| !c.is_empty())
        .ok_or("the control baseline lists no case")?
        .iter()
        .map(|c| {
            Ok(Case {
                case: text(c, "case")?,
                requirement: text(c, "requirement")?,
                transport: text(c, "transport")?,
                expected: text(c, "expected")?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok(Baseline {
        tck: text(&v, "tck")?,
        sdk_version: text(sdk, "version")?,
        sdk_commit: text(sdk, "commit")?,
        cases,
    })
}

/// The baseline was made at this pin: the same TCK commit and the same reference SDK version.
pub fn keyed(b: &Baseline, tck: &str, sdk_version: Option<&str>) -> Result<(), String> {
    if b.tck != tck {
        return Err(format!(
            "the control baseline is keyed on TCK {}, the suite pins {tck}: re-derive it at the new pin",
            b.tck
        ));
    }
    match sdk_version {
        Some(v) if v == b.sdk_version => Ok(()),
        Some(v) => Err(format!(
            "the reference SUT runs a2a-sdk {v}, the control baseline is keyed on {}",
            b.sdk_version
        )),
        None => Err("the reference SUT's a2a-sdk version could not be read".to_owned()),
    }
}

/// pytest's short summary: `(case, message)` for each `FAILED <case> - <message>` line.
pub fn failures(log: &str) -> Vec<(String, String)> {
    log.lines()
        .filter_map(|line| line.trim_end().strip_prefix("FAILED "))
        .map(|rest| match rest.split_once(" - ") {
            Some((case, message)) => (case.trim().to_owned(), message.to_owned()),
            None => (rest.trim().to_owned(), String::new()),
        })
        .collect()
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Counts {
    pub passed: u64,
    pub failed: u64,
    pub skipped: u64,
}

/// pytest's final line (`2 failed, 186 passed, 47 skipped, 30 deselected in 122.38s`, with or
/// without the `=` rule): the last such line in the log.
pub fn counts(log: &str) -> Option<Counts> {
    log.lines().rev().find_map(|line| {
        let line = line.trim().trim_matches('=').trim();
        let (tally, _) = line.rsplit_once(" in ")?;
        let mut c = Counts {
            passed: 0,
            failed: 0,
            skipped: 0,
        };
        let mut any = false;
        for part in tally.split(", ") {
            let (n, what) = part.trim().split_once(' ')?;
            let n: u64 = n.parse().ok()?;
            match what {
                "passed" => c.passed = n,
                "failed" => c.failed = n,
                "skipped" => c.skipped = n,
                "error" | "errors" => c.failed += n,
                "deselected" | "xfailed" | "xpassed" | "warning" | "warnings" => {}
                _ => return None,
            }
            any = true;
        }
        any.then_some(c)
    })
}

/// The control holds iff the reference failed exactly the baseline's cases, each with its message.
pub fn held(b: &Baseline, failed: &[(String, String)]) -> Result<String, String> {
    let mut wrong = Vec::new();
    for case in &b.cases {
        match failed.iter().find(|(id, _)| *id == case.case) {
            None => wrong.push(format!(
                "{} stopped failing on the reference (drop it from {BASELINE_FILE})",
                case.case
            )),
            Some((_, message)) if !message.contains(&case.expected) => wrong.push(format!(
                "{} failed with another message: {message}",
                case.case
            )),
            Some(_) => {}
        }
    }
    for (id, message) in failed {
        if !b.cases.iter().any(|c| c.case == *id) {
            wrong.push(format!(
                "the reference failed {id}, which the baseline does not list: {message}"
            ));
        }
    }
    if wrong.is_empty() {
        let ids: Vec<String> = b
            .cases
            .iter()
            .map(|c| {
                format!(
                    "{} on {} ({})",
                    c.requirement,
                    c.transport,
                    c.case.rsplit("::").next().unwrap_or("")
                )
            })
            .collect();
        Ok(format!(
            "the reference failed exactly its {} baseline case(s): {}",
            b.cases.len(),
            ids.join(", ")
        ))
    } else {
        Err(format!("the control does not hold: {}", wrong.join("; ")))
    }
}

/// The reference SUT venv's installed a2a-sdk version (`lib/python*/site-packages/a2a_sdk-<v>.dist-info`).
pub fn sdk_version(venv: &Path) -> Option<String> {
    let lib = std::fs::read_dir(venv.join("lib")).ok()?;
    for python in lib.flatten() {
        let Ok(site) = std::fs::read_dir(python.path().join("site-packages")) else {
            continue;
        };
        for entry in site.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if let Some(v) = name
                .strip_prefix("a2a_sdk-")
                .and_then(|r| r.strip_suffix(".dist-info"))
            {
                return Some(v.to_owned());
            }
        }
    }
    None
}

/// `$CONFORMANCE_OUT/report.json`: the subject's MUST counts (pytest's own), both controls, and
/// the control baseline the gate re-hashes.
pub fn report(
    subject: Option<Counts>,
    control: &str,
    negative_control: &str,
    baseline_cases: Option<usize>,
) -> Value {
    let c = subject.unwrap_or(Counts {
        passed: 0,
        failed: 0,
        skipped: 0,
    });
    let baseline = baseline_cases.map_or(Value::Null, |cases| {
        json!({ "file": BASELINE_FILE, "sha256": sha256_hex(BASELINE_TEXT.as_bytes()), "cases": cases })
    });
    json!({
        "schema": REPORT_SCHEMA,
        "suite": { "name": TCK_NAME, "version": TCK_VERSION, "commit": TCK_REF },
        "passed": c.passed,
        "total": c.passed + c.failed,
        "failed": c.failed,
        "skipped": c.skipped,
        "controls": {
            "control": control,
            "negative_control": negative_control,
            "baseline": baseline,
        },
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
