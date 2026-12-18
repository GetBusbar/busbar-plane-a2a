// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The 0.3 TCK, ACTS and compliance reports use each judge's own counts.
//! The gate reads them from `$CONFORMANCE_OUT/report.json` (busbar.conformance.report/1).
//!
//!   a2a-0.3         the nine per-category pytest summaries from the subject run.
//!   a2a-acts        the runner's printed MUST tally and outcome breakdown for each
//!                   binding (the same line `acts_reports` cross-checks against the report rows), summed.
//!   a2a-compliance  the CLI's own check rows (`checks` of its `--json` report), graded as the CLI grades them under
//!                   `--fail-on must`: a MUST `fail` or `warn` is failed; a SHOULD or INFO `fail` or `warn` leaves
//!                   the CLI at exit 0 (its MANDATORY tier), so it is listed as the suite's own non-strict result,
//!                   inside `total` and never a pass; skips are outside `total`. The CLI runs in upstream's local mode
//!                   (`--skip-security`) plus a `--only sec.cors.wildcardWithCreds` run, so `sec.tls.https` and
//!                   `sec.ssrf` (they need a public https card URL; the subject is booted on loopback over cleartext)
//!                   are declared not run under the guards busbar-release's conformance/declared-not-run.tsv
//!                   allow-lists, inside `total`, never passed. A declared probe that did run counts as it ran.
//!
//! These suites publish both controls and use a null baseline.

use serde_json::{json, Value};

use crate::tally::{Counts, REPORT_SCHEMA};

pub const ACTS_NAME: &str = "a2aproject/a2a-itk";
pub const COMPLIANCE_NAME: &str = "UltraSkye/a2a-compliance";

pub const TCK03_CATEGORIES: [&str; 9] = [
    "mandatory_jsonrpc",
    "capabilities_jsonrpc",
    "quality_jsonrpc",
    "features_jsonrpc",
    "mandatory_rest",
    "capabilities_rest",
    "quality_rest",
    "features_rest",
    "transport-equivalence",
];

pub struct Pin<'a> {
    pub name: &'a str,
    pub version: &'a str,
    pub commit: &'a str,
}

pub struct ActsMustScore {
    pub passed: usize,
    pub executed: usize,
    pub skipped: Option<usize>,
}

/// The runner omits zero counts from its breakdown of failures, errors and skips.
fn reported_skips(suffix: &str, passed: usize, executed: usize) -> Option<usize> {
    if suffix.is_empty() {
        return Some(0);
    }
    let mut failed = None;
    let mut errors = None;
    let mut skipped = None;
    for part in suffix.strip_prefix('(')?.strip_suffix(')')?.split(", ") {
        let (count, outcome) = part.split_once(' ')?;
        let slot = match outcome {
            "failed" => &mut failed,
            "errors" => &mut errors,
            "skipped" => &mut skipped,
            _ => return None,
        };
        if slot.replace(count.parse::<usize>().ok()?).is_some() {
            return None;
        }
    }
    if failed.is_some() || errors.is_some() {
        let nonpasses = failed.unwrap_or(0).checked_add(errors.unwrap_or(0))?;
        if nonpasses == 0 || executed.checked_sub(passed) != Some(nonpasses) {
            return None;
        }
    }
    Some(skipped.unwrap_or(0))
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
    let (ratio, detail) = score.trim().split_once(char::is_whitespace)?;
    let detail = detail.trim_start();
    let (word, suffix) = detail
        .split_once(char::is_whitespace)
        .unwrap_or((detail, ""));
    if word != "passed" {
        return None;
    }
    let (passed, executed) = ratio.split_once('/')?;
    let passed = passed.parse().ok()?;
    let executed = executed.parse().ok()?;
    Some(ActsMustScore {
        passed,
        executed,
        skipped: reported_skips(suffix.trim(), passed, executed),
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
        c.skipped += s.skipped? as u64;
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

/// The a2a-compliance probes the loopback subject cannot answer, each with the guard busbar-release's
/// conformance/declared-not-run.tsv allow-lists for it: both need a public https card URL, and the subject is booted on
/// loopback over cleartext (docs/a2a.md, Conformance). The CLI runs them only outside its local mode.
const COMPLIANCE_DECLARED_NOT_RUN: [(&str, &str); 2] = [
    ("sec.tls.https", "A2A-CONF-LOOPBACK-CLEARTEXT"),
    ("sec.ssrf", "A2A-CONF-LOOPBACK-PRIVATE"),
];

/// a2a-compliance graded from its own check rows.
struct Compliance {
    counts: Counts,
    total: u64,
    non_strict: Vec<String>,
    declared: Vec<(&'static str, &'static str)>,
}

/// The CLI's `checks` graded as its `--fail-on must` does (module doc). `None` when a row has no id or an unknown
/// status: a count is never guessed.
fn compliance_counts(checks: &Value) -> Option<Compliance> {
    let mut counts = Counts {
        passed: 0,
        failed: 0,
        skipped: 0,
    };
    let mut non_strict = Vec::new();
    let mut ids = std::collections::BTreeSet::new();
    for c in checks.as_array()? {
        let id = c
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())?;
        let must = c.get("severity").and_then(Value::as_str) == Some("must");
        match c.get("status").and_then(Value::as_str)? {
            "pass" => counts.passed += 1,
            "skip" => counts.skipped += 1,
            "fail" | "warn" if must => counts.failed += 1,
            "fail" | "warn" => non_strict.push(id.to_owned()),
            _ => return None,
        }
        ids.insert(id);
    }
    let declared: Vec<_> = COMPLIANCE_DECLARED_NOT_RUN
        .into_iter()
        .filter(|(case, _)| !ids.contains(case))
        .collect();
    let total = counts.passed + counts.failed + (non_strict.len() + declared.len()) as u64;
    Some(Compliance {
        counts,
        total,
        non_strict,
        declared,
    })
}

/// The MUST cases that passed on the CLI's own reference (`control`) and failed behind the JSON-RPC 1.0 front
/// (`negative`) with the CLI's evidence naming the corrupted member: a schema issue at `jsonrpc` expecting "2.0".
/// Each argument is a run record carrying the CLI's `checks`.
pub fn compliance_version_fault(control: &Value, negative: &Value) -> Vec<String> {
    let rows = |run: &Value| {
        run.get("checks")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let passed: std::collections::BTreeSet<String> = rows(control)
        .iter()
        .filter(|c| c["severity"] == "must" && c["status"] == "pass")
        .filter_map(|c| c["id"].as_str().map(str::to_owned))
        .collect();
    let at_version = |issue: &Value| {
        issue["path"] == json!(["jsonrpc"])
            && issue["values"]
                .as_array()
                .is_some_and(|v| v.contains(&json!("2.0")))
    };
    rows(negative)
        .iter()
        .filter(|c| c["severity"] == "must" && c["status"] == "fail")
        .filter(|c| {
            c["evidence"]
                .as_array()
                .is_some_and(|issues| issues.iter().any(at_version))
        })
        .filter_map(|c| c["id"].as_str().map(str::to_owned))
        .filter(|id| passed.contains(id))
        .collect()
}

/// Pytest omits zero outcomes. Its total includes skips, while the gate's total counts executed cases.
fn tck03_counts(summary: &Value) -> Option<(Counts, u64)> {
    let categories = summary.get("per_category_and_binding")?.as_object()?;
    if categories.len() != TCK03_CATEGORIES.len() {
        return None;
    }
    let mut counts = Counts {
        passed: 0,
        failed: 0,
        skipped: 0,
    };
    for name in TCK03_CATEGORIES {
        let category = categories.get(name)?;
        let outcome = |key: &str| category.get(key).map_or(Some(0), Value::as_u64);
        let passed = outcome("passed")?.checked_add(outcome("xpassed")?)?;
        let failed = outcome("failed")?.checked_add(outcome("error")?)?;
        let skipped = outcome("skipped")?.checked_add(outcome("xfailed")?)?;
        if category.get("total")?.as_u64()? != passed.checked_add(failed)?.checked_add(skipped)? {
            return None;
        }
        counts.passed = counts.passed.checked_add(passed)?;
        counts.failed = counts.failed.checked_add(failed)?;
        counts.skipped = counts.skipped.checked_add(skipped)?;
    }
    Some((counts, counts.passed.checked_add(counts.failed)?))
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
    let (control, negative) = controls(legs);
    let counts = match suite {
        "a2a-0.3" => record.get("v0_3").and_then(tck03_counts),
        "a2a-acts" => subject
            .and_then(|s| s.get("must_counts"))
            .and_then(counts_of)
            .map(|c| (c, c.passed + c.failed)),
        "a2a-compliance" => {
            let graded = subject
                .and_then(|s| s.get("checks"))
                .and_then(compliance_counts);
            let mut report = build(
                pin,
                graded.as_ref().map(|g| (g.counts, g.total)),
                control,
                negative,
            );
            if let Some(g) = graded {
                if !g.non_strict.is_empty() {
                    report["non_strict"] = json!(g.non_strict);
                }
                if !g.declared.is_empty() {
                    report["declared_not_run"] = g
                        .declared
                        .iter()
                        .map(|(case, guard)| json!({ "case": case, "guard": guard }))
                        .collect();
                }
            }
            return Some(report);
        }
        _ => return None,
    };
    Some(build(pin, counts, control, negative))
}
