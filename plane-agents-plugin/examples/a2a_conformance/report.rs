// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `$CONFORMANCE_OUT/report.json` (busbar.conformance.report/1) for the two third-party judges
//! (`a2a-acts`, `a2a-compliance`). Every count is the judge's OWN output, never a harness count:
//!
//!   a2a-acts        the runner's printed `MUST <passed>/<executed> passed [(<n> skipped)]` line of each
//!                   binding (the same line `acts_reports` cross-checks against the report rows), summed.
//!   a2a-compliance  the CLI's own JSON `summary` (`total`, `pass`, `fail`, `skip`). The security checks
//!                   (`sec.tls.https`, `sec.ssrf`) are in that summary as the CLI reports them: a failure
//!                   is a failure, a skip is a skip. Nothing is hidden or dropped (NO-SUITE-HIDE).
//!
//! Neither judge has a baseline, so `controls.baseline` is null. A leg that did not run is `not-run`.

use serde_json::{json, Value};

use crate::control::{Counts, REPORT_SCHEMA};

pub const ACTS_NAME: &str = "a2aproject/a2a-itk";
pub const COMPLIANCE_NAME: &str = "UltraSkye/a2a-compliance";

pub struct Pin<'a> {
    pub name: &'a str,
    pub version: &'a str,
    pub commit: &'a str,
}

pub struct ActsMustScore {
    pub passed: usize,
    pub executed: usize,
    pub skipped_on_pass: Option<usize>,
}

/// The pinned runner prints the number of passed and executed MUST cases for each binding.
/// The executed denominator excludes skips, which are reported in the suffix.
pub fn acts_must_score(stdout: &str, binding: &str) -> Option<ActsMustScore> {
    let heading = format!("ACTS busbar / {binding} \u{2014} ");
    let score = stdout
        .lines()
        .skip_while(|line| !line.starts_with(&heading))
        .skip(1)
        .take_while(|line| line.starts_with(' '))
        .find_map(|line| line.trim_start().strip_prefix("MUST "))?;
    let mut fields = score.split_whitespace();
    let (passed, executed) = fields.next()?.split_once('/')?;
    if fields.next()? != "passed" {
        return None;
    }
    let skipped_on_pass = match (fields.next(), fields.next(), fields.next()) {
        (None, None, None) => Some(0),
        (Some(count), Some("skipped)"), None) => {
            count.strip_prefix('(').and_then(|count| count.parse().ok())
        }
        _ => None,
    };
    Some(ActsMustScore {
        passed: passed.parse().ok()?,
        executed: executed.parse().ok()?,
        skipped_on_pass,
    })
}

/// The ACTS MUST counts over `bindings`, summed from the runner's own tally lines. `None` when a
/// binding printed no readable tally: a count is never guessed.
pub fn acts_counts(stdout: &str, bindings: &[&str]) -> Option<Counts> {
    let mut c = Counts {
        passed: 0,
        failed: 0,
        skipped: 0,
    };
    for binding in bindings {
        let s = acts_must_score(stdout, binding)?;
        c.passed += s.passed as u64;
        c.failed += s.executed.checked_sub(s.passed)? as u64;
        c.skipped += s.skipped_on_pass? as u64;
    }
    Some(c)
}

/// `Counts` as the subject's counts record carries it.
pub fn counts_value(c: Counts) -> Value {
    json!({ "passed": c.passed, "failed": c.failed, "skipped": c.skipped })
}

fn counts_of(v: &Value) -> Option<Counts> {
    Some(Counts {
        passed: v.get("passed")?.as_u64()?,
        failed: v.get("failed")?.as_u64()?,
        skipped: v.get("skipped")?.as_u64()?,
    })
}

/// a2a-compliance's own summary: `(counts, total)`. `total` is the CLI's, so its `warn` rows stay
/// in it (they are neither passed nor failed nor skipped).
pub fn compliance_counts(summary: &Value) -> Option<(Counts, u64)> {
    let n = |k: &str| summary.get(k).and_then(Value::as_u64);
    Some((
        Counts {
            passed: n("pass")?,
            failed: n("fail")?,
            skipped: n("skip")?,
        },
        n("total")?,
    ))
}

/// The two control states from the legs that ran: `("pass"|"fail"|"not-run", "graded-red"|"not-red"|"not-run")`.
pub fn controls<S: AsRef<str>, E>(legs: &[(S, Result<String, E>)]) -> (&'static str, &'static str) {
    let leg = |name: &str| {
        legs.iter()
            .find(|(l, _)| l.as_ref() == name)
            .map(|(_, r)| r.is_ok())
    };
    (
        match leg("control") {
            Some(true) => "pass",
            Some(false) => "fail",
            None => "not-run",
        },
        match leg("negative-control") {
            Some(true) => "graded-red",
            Some(false) => "not-red",
            None => "not-run",
        },
    )
}

/// The report. `counts` is `None` when the judge did not report (zeros, so the gate never passes it).
pub fn build(
    pin: &Pin,
    counts: Option<(Counts, u64)>,
    control: &str,
    negative_control: &str,
) -> Value {
    let (c, total) = counts.unwrap_or((
        Counts {
            passed: 0,
            failed: 0,
            skipped: 0,
        },
        0,
    ));
    json!({
        "schema": REPORT_SCHEMA,
        "suite": { "name": pin.name, "version": pin.version, "commit": pin.commit },
        "passed": c.passed,
        "total": total,
        "failed": c.failed,
        "skipped": c.skipped,
        "controls": {
            "control": control,
            "negative_control": negative_control,
            "baseline": Value::Null,
        },
    })
}

/// The row's report for `suite` from the legs and the counts record `judge` returned.
pub fn for_suite<S: AsRef<str>, E>(
    suite: &str,
    pin: &Pin,
    legs: &[(S, Result<String, E>)],
    record: &serde_json::Map<String, Value>,
) -> Option<Value> {
    let subject = record.get("subject");
    let counts = match suite {
        "a2a-acts" => subject
            .and_then(|s| s.get("must_counts"))
            .and_then(counts_of)
            .map(|c| (c, c.passed + c.failed)),
        "a2a-compliance" => subject
            .and_then(|s| s.get("summary"))
            .and_then(compliance_counts),
        _ => return None,
    };
    let (control, negative) = controls(legs);
    Some(build(pin, counts, control, negative))
}
