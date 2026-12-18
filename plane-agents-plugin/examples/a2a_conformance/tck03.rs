// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Upstream's 0.3 reference (a2a-java's tck server), unchanged, and three independent runs of the same full suite.
use super::*;

type Reports = Vec<(String, Value)>;

fn reports(dir: &Path) -> Res<Reports> {
    let mut reports = Vec::new();
    let report_dir = dir.join(TCK03_TREE).join("reports");
    // These are the nine files run_all_categories writes for jsonrpc,rest at TCK03_REF.
    for stem in report::TCK03_CATEGORIES {
        let path = report_dir.join(format!("{stem}_results.json"));
        let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let report: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        if !matches!(report["exitcode"].as_i64(), Some(0 | 1)) {
            return Err(format!("{stem}: pytest did not complete a test run"));
        }
        let tests = report
            .get("tests")
            .and_then(Value::as_array)
            .ok_or("missing tests")?;
        if report["summary"]["total"].as_u64() != Some(tests.len() as u64) {
            return Err(format!("{stem}: summary does not match the test rows"));
        }
        if tests.iter().any(|t| {
            !matches!(
                t["outcome"].as_str(),
                Some("passed" | "xpassed" | "failed" | "error" | "skipped" | "xfailed")
            )
        }) {
            return Err(format!("{stem}: unrecognized test outcome"));
        }
        reports.push((stem.to_owned(), report));
    }
    Ok(reports)
}

fn start_reference(i: &Instrument, dir: &Path) -> Res<Proc> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    // Upstream's 0.3 reference, as its own TCK job runs it (a2a-java run-tck.yml): the tck server on port 9999,
    // its card naming http://localhost:9999 for JSON-RPC, gRPC and HTTP+JSON. Refuse a collision; never rewrite it
    // or mistake an already running peer for this child. CI runs this suite in its own job.
    let available = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 9999))
        .map_err(|e| format!("the unmodified 0.3 reference requires port 9999: {e}"))?;
    let stated = std::fs::read_to_string(&i.java_ref).unwrap_or_default();
    if stated.trim() != A2A_JAVA_REF {
        return Err(format!(
            "the bundle's 0.3 reference is a2a-java `{}`, this suite pins {A2A_JAVA_REF}",
            stated.trim()
        ));
    }
    if !i.java_tck.is_file() || !i.java.is_file() {
        return Err("the 0.3 reference (a2a-java tck server) or its pinned JDK is absent".into());
    }
    let url = "http://localhost:9999";
    let mut cmd = Command::new(&i.java);
    cmd.arg("-Dquarkus.http.port=9999")
        .arg("-jar")
        .arg(&i.java_tck)
        .env("SUT_JSONRPC_URL", url)
        .env("SUT_GRPC_URL", url)
        .env("SUT_REST_URL", url)
        .current_dir(dir);
    drop(available);
    let mut peer = Proc::spawn(cmd, "the unmodified 0.3 TCK reference", dir.join("sut.log"))?;
    wait_until(
        "the 0.3 reference serving its card",
        120,
        Some(&mut peer),
        || status(9999, CARD, None) == 200,
    )?;
    Ok(peer)
}

fn control(i: &Instrument, work: &Path) -> Res<String> {
    let dir = work.join("control03");
    let mut peer = start_reference(i, &dir)?;
    let (exit, _) = run_tck03(i, &dir, "http://localhost:9999/")?;
    peer.alive()?;
    let reports = reports(&dir)?;
    let mut passed = 0;
    let mut failed = Vec::new();
    for (stem, report) in &reports {
        for test in report["tests"].as_array().ok_or("missing tests")? {
            match test["outcome"].as_str() {
                Some("passed" | "xpassed") => passed += 1,
                Some("failed" | "error") => failed.push(format!("{stem}:{}", test["nodeid"])),
                _ => {}
            }
        }
    }
    if exit != 0 || passed == 0 || !failed.is_empty() {
        return Err(format!(
            "the unmodified 0.3 reference exited {exit}, passed {passed}, failed: {}",
            failed.join(", ")
        ));
    }
    Ok(format!(
        "the full 0.3 kit passed its own reference ({passed} passes)"
    ))
}

fn negative(i: &Instrument, work: &Path) -> Res<String> {
    let dir = work.join("negative-control03");
    let mut peer = start_reference(i, &dir)?;
    let front = serve_backend(9999, 9999, None, true)?;
    let (exit, _) = run_tck03(i, &dir, &format!("http://127.0.0.1:{front}/"))?;
    peer.alive()?;
    let positive = reports(&work.join("control03"))?;
    let negative = reports(&dir)?;
    let mut attributed = Vec::new();
    for (stem, report) in &negative {
        let baseline = positive
            .iter()
            .find(|(name, _)| name == stem)
            .ok_or("no matching control report")?;
        for test in report["tests"].as_array().ok_or("missing tests")? {
            let why = test["call"]["longrepr"].as_str().unwrap_or_default();
            let was_pass = baseline.1["tests"]
                .as_array()
                .ok_or("missing control tests")?
                .iter()
                .any(|p| {
                    p["nodeid"] == test["nodeid"]
                        && matches!(p["outcome"].as_str(), Some("passed" | "xpassed"))
                });
            if test["outcome"] == "failed"
                && was_pass
                && (why.contains("is_json_rpc_error_response")
                    || why.contains("is_json_rpc_success_response"))
                && why.lines().any(|line| {
                    line.starts_with('E')
                        && (line.contains("'jsonrpc': '1.0'")
                            || line.contains("\"jsonrpc\": \"1.0\""))
                })
            {
                attributed.push(format!("{stem}:{}", test["nodeid"]));
            }
        }
    }
    if exit != 1 || attributed.is_empty() {
        return Err(format!("the 0.3 negative exited {exit}; no passing reference case failed with the injected JSON-RPC 1.0 response"));
    }
    Ok(format!(
        "the 0.3 kit detected the injected JSON-RPC 1.0: {}",
        attributed.join(", ")
    ))
}

fn binding_passes(reports: &Reports, binding: &str) -> usize {
    let suffix = format!("_{binding}");
    reports
        .iter()
        .filter(|(stem, _)| stem.ends_with(&suffix))
        .flat_map(|(_, report)| report["tests"].as_array().into_iter().flatten())
        .filter(|test| {
            matches!(test["outcome"].as_str(), Some("passed" | "xpassed"))
                && test["nodeid"].as_str().is_some_and(|id| !id.is_empty())
        })
        .count()
}

fn subject(
    i: &Instrument,
    work: &Path,
    counts: &mut serde_json::Map<String, Value>,
) -> Res<String> {
    // The product's operator flow (register, connect, approve, the credential front) before upstream's 0.3 reference
    // agent (a2a-java's tck server), unmodified: the agent upstream runs the kit's task-lifecycle cases against
    // (a task that is still running when it is cancelled, continued or read; PM ruling 1 Dec).
    // Port 9999 is free again: the control legs ended.
    let Deployed {
        mut busbar,
        ports,
        dir,
        findings,
        _backend,
    } = deploy(
        &|dir| start_reference(i, dir).map(|peer| ReferenceAgent::shared((peer, 9999))),
        work,
        Judge::Tck03,
    )?;
    let (exit, summary) = run_tck03(
        i,
        &dir.join("tck03"),
        &format!("http://127.0.0.1:{}/a2a", ports.public),
    )?;
    busbar.alive()?;
    let emitted_failure = summary["failed"]
        .as_array()
        .is_none_or(|rows| !rows.is_empty());
    counts.insert("v0_3".into(), summary);
    write_counts(counts);
    let reports = reports(&dir.join("tck03"))?;
    let failed = reports.iter().any(|(_, report)| {
        report["tests"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|test| matches!(test["outcome"].as_str(), Some("failed" | "error")))
    });
    if exit != 0 || emitted_failure || failed || !findings.is_empty() {
        return Err(format!(
            "the 0.3 kit exited {exit}; operator findings: {}",
            findings.join("; ")
        ));
    }
    let missing: Vec<_> = ["jsonrpc", "rest"]
        .into_iter()
        .filter(|binding| binding_passes(&reports, binding) == 0)
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "the 0.3 kit recorded no passing subject cases on {}",
            missing.join(", ")
        ));
    }
    Ok("the full 0.3 kit passed the product".into())
}

pub(super) fn run(
    i: &Instrument,
    work: &Path,
    counts: &mut serde_json::Map<String, Value>,
) -> Vec<(&'static str, Res<String>)> {
    // A reference failure must not prevent either of the other legs from producing evidence.
    vec![
        ("control", control(i, work)),
        ("negative-control", negative(i, work)),
        ("subject", subject(i, work, counts)),
    ]
}
