// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE TWO FURTHER THIRD-PARTY A2A JUDGES (suite ids `a2a-acts` and `a2a-compliance`), each run once against the
//! same booted deployment the TCK suite judges (a registered agent behind busbar, a caller key, the credential front).
//!
//!   a2a-acts        the A2A project's own ACTS corpus (`a2aproject/a2a-itk`, its `run_acts.py --sut-url`), over
//!                   JSON-RPC, gRPC and REST. ACTS needs an agent that answers its `tck-*` behaviours, which a
//!                   gateway cannot, so the registered agent is the a2a-python SDK's own itk agent. The behaviours
//!                   file is that SDK's own `acts/sut-behaviors.yaml`, from the staged bundle, unchanged.
//!   a2a-compliance  UltraSkye/a2a-compliance (MIT), its v0.4.0 release binary: `run <address>`, JSON-RPC 2.0 for
//!                   A2A 0.2, 0.3 and 1.0, agent-card and security probes, in upstream's local mode
//!                   (`--skip-security`, as its own e2e runs its reference) plus a `--only sec.cors.wildcardWithCreds`
//!                   run; the two probes a loopback cleartext subject cannot answer are declared not run (report.rs).
//!                   The registered agent is that release's own reference agent (an A2A 0.3 JSON-RPC agent).
//!
//! Neither tool documents a credential option (read from each tool's own `--help` at its pin: ACTS has
//! `--sut-url`, `--behaviors`, `--reduced-sut-url`, `--auth-sut-url` and a fixed `Bearer itk-valid-token` of its own;
//! the CLI has no auth option), so the credential front puts busbar's key on every request (replacing the tool's own
//! HTTP/1.1 token). The raw row (no front, straight at the data port) is kept beside it. Keys are never printed.
//!
//!   CONTROL           the same tool against the known-good agent directly (no busbar).
//!   NEGATIVE CONTROL  the same tool against that agent behind a front that answers JSON-RPC 1.0.
//!                     A case that passed on the reference must fail with evidence of the changed version.
//!   SUBJECT           the tool against busbar. `pass` only when its own exit status is 0.
//! A tool that cannot judge busbar unmodified is written `not-run` with the reason, never a count.

use std::collections::{BTreeMap, BTreeSet};

use super::*;
use report::{acts_must_score, ActsMustScore};

/// `a2aproject/a2a-itk`, by commit: the ACTS corpus and runner.
const ITK_REF: &str = "604239c697f03f9b1c012c918caf3bb543c8e4ed";
/// `a2aproject/a2a-python` v1.3.1, by commit: the SDK whose `itk/` agent implements the ACTS behaviours.
const A2A_PYTHON_REF: &str = "a01d990fba5053e475b2689b2960389051b585f7";
/// The UltraSkye/a2a-compliance release whose binary the bundle carries (published only as release binaries).
const COMPLIANCE_VERSION: &str = "0.4.0";
/// UltraSkye/a2a-compliance v0.4.0, including the unmodified reference peer for that CLI.
const COMPLIANCE_REFERENCE_REF: &str = "bef75e08efd24d1522a07b87eabe811f69d8a6db";

const ACTS_HOME: &str = "/opt/busbar-conformance/a2a-acts";
const COMPLIANCE_HOME: &str = "/opt/busbar-conformance/a2a-compliance";
/// The behaviours file a2a-python ships beside its itk agent (ACTS section 11), staged in the bundle at the pin.
const BEHAVIORS: &str = "a2a-python/acts/sut-behaviors.yaml";
const JUDGE_BUDGET: Duration = Duration::from_secs(40 * 60);
const ACTS_BINDINGS: &[&str] = &["jsonrpc", "grpc", "rest"];
const ACTS_ENVELOPE_CASE: &str = "JSONRPC-ENV-001";
const ACTS_VERSION_MISMATCH: &str = "JSONRPC-ENV-001: body.jsonrpc should equal 2.0, got 1.0";

fn home(var: &str, default: &str) -> PathBuf {
    std::env::var_os(var).map_or_else(|| PathBuf::from(default), PathBuf::from)
}

fn stated(home: &Path, file: &str, want: &str, what: &str) -> Res<()> {
    let got = std::fs::read_to_string(home.join(file)).map_err(|e| {
        format!(
            "{what} is not provisioned at {} ({e}); the CI image provides it",
            home.display()
        )
    })?;
    if got.trim() == want {
        Ok(())
    } else {
        Err(format!(
            "the image provides {what} {}, this suite pins {want}",
            got.trim()
        ))
    }
}

/// One tool run: stdout and stderr to their own files, killed at `budget`. `(exit code, stdout)`.
fn run_tool(mut cmd: Command, dir: &Path, name: &str, budget: Duration) -> Res<(i32, String)> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let (out, err) = (
        dir.join(format!("{name}.out")),
        dir.join(format!("{name}.err")),
    );
    let open = |p: &Path| {
        std::fs::File::create(p).map_err(|e| format!("{name}: no log at {}: {e}", p.display()))
    };
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::from(open(&out)?))
        .stderr(Stdio::from(open(&err)?))
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .spawn()
        .map_err(|e| format!("{name} did not start: {e}"))?;
    let deadline = Instant::now() + budget;
    let code = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s.code().unwrap_or(-1),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(500)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{name} ran past {}s", budget.as_secs()));
            }
            Err(e) => return Err(format!("{name} could not be polled: {e}")),
        }
    };
    let text = std::fs::read_to_string(&out).unwrap_or_default();
    eprintln!("a2a: {name} exited {code}:\n{}", tail(&out));
    Ok((code, text))
}

// ------------------------------------------------------------------------------------------------
// ACTS
// ------------------------------------------------------------------------------------------------

struct Acts {
    runner: PathBuf,
    python: PathBuf,
    agent_python: PathBuf,
    agent_dir: PathBuf,
    behaviors: PathBuf,
    /// The bundle root: its pinned uv (uv/bin), the ACTS venv (itk-venv) and the interpreter both run on.
    home: PathBuf,
}

impl Acts {
    fn find() -> Res<Self> {
        let h = home("A2A_ACTS_HOME", ACTS_HOME);
        stated(&h, "itk-ref", ITK_REF, "a2a-itk")?;
        stated(&h, "a2a-python-ref", A2A_PYTHON_REF, "a2a-python")?;
        let a = Self {
            runner: h.join("itk"),
            python: h.join("itk-venv/bin/python"),
            agent_python: h.join("agent-venv/bin/python"),
            agent_dir: h.join("a2a-python/itk"),
            behaviors: h.join(BEHAVIORS),
            home: h.clone(),
        };
        for needed in [
            a.runner.join("run_acts.py"),
            a.python.clone(),
            a.agent_python.clone(),
            a.agent_dir.join("main.py"),
            a.agent_dir.join("pyproto"),
            a.behaviors.clone(),
            a.home.join("uv/bin/uv"),
        ] {
            if !needed.exists() {
                return Err(format!(
                    "the a2a-itk bundle lacks {}; the CI image stages it",
                    needed.display()
                ));
            }
        }
        Ok(a)
    }

    /// The itk agent (a2a-python), serving its card; `env` puts it in a deviation mode.
    fn agent(&self, dir: &Path, tag: &str, env: &[(&str, &str)]) -> Res<(Proc, u16)> {
        let port = port_pair()?;
        let mut cmd = Command::new(&self.agent_python);
        cmd.arg("main.py")
            .args([
                "--httpPort",
                &port.to_string(),
                "--grpcPort",
                &(port + 1).to_string(),
            ])
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .current_dir(&self.agent_dir);
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut agent = Proc::spawn(cmd, "the itk agent", dir.join(format!("agent-{tag}.log")))?;
        wait_until(
            "the itk agent serving its card",
            120,
            Some(&mut agent),
            || status(port, CARD, None) == 200,
        )?;
        Ok((agent, port))
    }

    /// One ACTS run: `run_acts.py --sut-url <base> --transport <t>... --behaviors <file>`, its own report files read back.
    fn run(
        &self,
        dir: &Path,
        base: &str,
        bindings: &[&str],
        deviation: Option<(u16, u16)>,
    ) -> Res<Value> {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        // The runner uses its own working directory. Give it absolute artifact paths.
        let dir = std::fs::canonicalize(dir).map_err(|e| e.to_string())?;
        let reports = dir.join("reports");
        let mut cmd = Command::new(&self.python);
        cmd.arg("run_acts.py")
            .args([
                "--sut-url",
                base,
                "--sdk",
                "busbar",
                "--sdk-version",
                env!("CARGO_PKG_VERSION"),
                "--language",
                "rust",
            ])
            .arg("--behaviors")
            .arg(&self.behaviors)
            .arg("--out")
            .arg(&reports)
            .current_dir(&self.runner);
        // ACTS starts its own webhook receiver through uv (a prerequisite its README names): the bundle's pinned uv,
        // first on PATH, running the receiver from the ACTS venv and interpreter staged beside it, frozen, offline and
        // without re-syncing, so nothing outside the bundle is resolved or fetched.
        let path = std::env::var_os("PATH").unwrap_or_default();
        let path = std::env::join_paths(
            std::iter::once(self.home.join("uv/bin")).chain(std::env::split_paths(&path)),
        )
        .map_err(|e| e.to_string())?;
        cmd.env("PATH", path)
            .env("UV_PROJECT_ENVIRONMENT", self.home.join("itk-venv"))
            .env("UV_PYTHON_INSTALL_DIR", self.home.join("interpreter"))
            .env("UV_PYTHON_PREFERENCE", "only-managed")
            .env("UV_PYTHON_DOWNLOADS", "never")
            .env("UV_FROZEN", "1")
            .env("UV_OFFLINE", "1")
            .env("UV_NO_SYNC", "1")
            .env("UV_NO_CONFIG", "1")
            .env("UV_CACHE_DIR", dir.join("uv-cache"));
        if let Some((reduced, auth)) = deviation {
            cmd.args(["--reduced-sut-url", &format!("http://127.0.0.1:{reduced}")])
                .args(["--auth-sut-url", &format!("http://127.0.0.1:{auth}")]);
        }
        for b in bindings {
            cmd.args(["--transport", b]);
        }
        let (code, stdout) = run_tool(cmd, &dir, "acts", JUDGE_BUDGET)?;
        let expected = if bindings == ["all"] {
            ACTS_BINDINGS
        } else {
            bindings
        };
        acts_reports(&reports, expected, code, &stdout)
    }
}

fn acts_reports(dir: &Path, expected: &[&str], code: i32, stdout: &str) -> Res<Value> {
    let mut per_binding = serde_json::Map::new();
    let mut report_paths = serde_json::Map::new();
    let mut failed_must = Vec::new();
    let mut all_pass_labels = BTreeMap::new();
    let mut jsonrpc_results = None;
    let mut envelope_results = Vec::new();
    let mut envelope_mismatch = false;
    for reported in stdout
        .lines()
        .filter_map(|line| line.strip_prefix("report: "))
    {
        let path = Path::new(reported);
        let error = |why: &str| format!("{}: {why}", path.display());
        if path.parent() != Some(dir)
            || path.extension().and_then(std::ffi::OsStr::to_str) != Some("json")
        {
            return Err(error("unexpected ACTS report path"));
        }
        let bytes = std::fs::read(path).map_err(|e| error(&e.to_string()))?;
        let report: Value = serde_json::from_slice(&bytes).map_err(|e| error(&e.to_string()))?;
        let binding = report["transport"]
            .as_str()
            .ok_or_else(|| error("missing binding"))?;
        if !expected.contains(&binding) || per_binding.contains_key(binding) {
            return Err(error(&format!("unexpected or duplicate binding {binding}")));
        }
        let summary = report
            .get("summary")
            .filter(|summary| !summary.is_null())
            .ok_or_else(|| error("missing summary"))?;
        let suites = report["suites"]
            .as_array()
            .ok_or_else(|| error("missing suites"))?;
        let failures_before = failed_must.len();
        let mut must_rows = 0;
        let mut must_ids = BTreeSet::new();
        let mut must_results = BTreeMap::new();
        for suite in suites {
            let tests = suite["tests"]
                .as_array()
                .ok_or_else(|| error("missing suite tests"))?;
            for test in tests.iter().filter(|test| test["level"] == "must") {
                let id = test["id"]
                    .as_str()
                    .filter(|id| !id.trim().is_empty())
                    .ok_or_else(|| error("MUST row is missing a case ID"))?;
                let result = test["result"]
                    .as_str()
                    .filter(|result| !result.trim().is_empty())
                    .ok_or_else(|| error(&format!("MUST case {id} is missing a result")))?;
                must_rows += 1;
                must_ids.insert(id.trim());
                *must_results.entry(result.to_owned()).or_insert(0) += 1;
                if binding == "jsonrpc" && id == ACTS_ENVELOPE_CASE {
                    envelope_results.push(result.to_owned());
                }
                if matches!(result, "fail" | "error") {
                    failed_must.push(format!("{binding}: {id}"));
                }
            }
        }
        let ActsMustScore {
            passed,
            executed,
            skipped,
        } = acts_must_score(stdout, binding)
            .ok_or_else(|| error("missing MUST execution tally in acts.out"))?;
        let failures = failed_must.len() - failures_before;
        if executed > must_rows || executed.checked_sub(passed) != Some(failures) {
            return Err(error("MUST execution tally disagrees with the report rows"));
        }
        // The printed tally establishes successful execution. The report rows establish
        // case identities and corroborate failures.
        if code == 0 && (passed == 0 || failures != 0) {
            return Err(error("no successful MUST run despite exit 0"));
        }
        let complete_pass = code == 0
            && must_ids.len() == must_rows
            && skipped.and_then(|count| executed.checked_add(count)) == Some(must_rows);
        if complete_pass && passed == must_rows && must_results.len() == 1 {
            // Every named MUST row passed, so its shared label is affirmative in this run.
            all_pass_labels.insert(
                binding.to_owned(),
                must_results
                    .keys()
                    .next()
                    .expect("one result label")
                    .clone(),
            );
        }
        if binding == "jsonrpc" {
            if complete_pass {
                jsonrpc_results = Some((passed, must_results));
            }
            envelope_mismatch = code == 1
                && envelope_results.as_slice() == ["fail"]
                && stdout
                    .lines()
                    .any(|line| line.trim() == ACTS_VERSION_MISMATCH);
        }
        per_binding.insert(binding.to_owned(), summary.clone());
        report_paths.insert(binding.to_owned(), json!(path.to_string_lossy()));
    }
    for binding in expected {
        if !per_binding.contains_key(*binding) {
            return Err(format!(
                "{}: ACTS (exit {code}) wrote no {binding} report",
                dir.display()
            ));
        }
    }
    let pass_label_from_binding = jsonrpc_results.and_then(|(passed, results)| {
        let [target] = envelope_results.as_slice() else {
            return None;
        };
        if results.get(target) != Some(&passed) {
            return None;
        }
        if all_pass_labels.get("jsonrpc") == Some(target) {
            return Some("jsonrpc");
        }
        // A different binding can identify the passing label when JSON-RPC had skips.
        let (binding, label) = all_pass_labels.first_key_value()?;
        (label == target && all_pass_labels.values().all(|observed| observed == label))
            .then_some(binding.as_str())
    });
    failed_must.sort();
    Ok(json!({
        "exit": code,
        "must_counts": report::acts_counts(stdout, expected).map_or(Value::Null, report::counts_value),
        "per_binding": per_binding,
        "failed_must": failed_must,
        "reports": report_paths,
        "jsonrpc_envelope_case": {
            "id": ACTS_ENVELOPE_CASE,
            "report_results": envelope_results,
            "pass_label_from_binding": pass_label_from_binding,
            "observed_version_mismatch": envelope_mismatch,
        },
    }))
}

fn exit_of(report: &Value) -> i64 {
    report.get("exit").and_then(Value::as_i64).unwrap_or(-1)
}

type Legs = Vec<(&'static str, Res<String>)>;
type Counts = serde_json::Map<String, Value>;

fn acts(work: &Path, sel: control::Bindings) -> (Legs, Counts) {
    let mut counts = serde_json::Map::new();
    let mut legs: Legs = Vec::new();
    let a = match Acts::find() {
        Ok(a) => a,
        Err(why) => {
            legs.push(("instrument", Err(why)));
            return (legs, counts);
        }
    };
    let dir = work.join("control");
    // CONTROL: ACTS against the itk agent directly, with the two deviation instances ACTS asks for. Under
    // `BINDINGS=grpc` it runs gRPC plus JSON-RPC: the negative control needs a reference pass of JSON-RPC's envelope
    // case (control.rs `Bindings`).
    let control = (|| -> Res<Value> {
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let (_agent, port) = a.agent(&dir, "default", &[])?;
        let (_reduced, reduced) =
            a.agent(&dir, "reduced", &[("ITK_ACTS_REDUCED_CAPABILITIES", "1")])?;
        let (_auth, auth) = a.agent(&dir, "auth", &[("ITK_ACTS_AUTH", "1")])?;
        a.run(
            &dir,
            &format!("http://127.0.0.1:{port}"),
            sel.acts_control(),
            Some((reduced, auth)),
        )
    })();
    let control_result = control.as_ref().map_err(Clone::clone).and_then(|report| {
        let exit = exit_of(report);
        if exit == 0 {
            Ok(format!(
                "ACTS passed its own reference agent on {}",
                if sel == control::Bindings::All {
                    "every binding"
                } else {
                    "the gRPC and JSON-RPC bindings"
                }
            ))
        } else {
            Err(format!(
                "ACTS against its own reference agent exited {exit}; failed MUSTs: {}",
                report["failed_must"]
            ))
        }
    });
    legs.push(("control", control_result.clone()));
    counts.insert(
        "control".to_owned(),
        control.clone().unwrap_or_else(|e| json!({ "error": e })),
    );

    // NEGATIVE CONTROL: the same agent behind a JSON-RPC 1.0 front, JSON-RPC binding.
    let neg_dir = work.join("negative-control");
    let negative = (|| -> Res<Value> {
        std::fs::create_dir_all(&neg_dir).map_err(|e| e.to_string())?;
        let (_agent, port) = a.agent(&neg_dir, "default", &[])?;
        let front = front_backend(port, None, true)?;
        wait_until("the corrupting front serving the card", 30, None, || {
            status(front, CARD, None) == 200
        })?;
        a.run(
            &neg_dir,
            &format!("http://127.0.0.1:{front}"),
            &["jsonrpc"],
            None,
        )
    })();
    let negative_result = negative.as_ref().map_err(Clone::clone).and_then(|red| {
        let exit = exit_of(red);
        if let Err(why) = &control_result {
            return Err(format!("ACTS negative control is inconclusive (exit {exit}): {why}"));
        }
        if red["jsonrpc_envelope_case"]["observed_version_mismatch"].as_bool() != Some(true) {
            return Err(format!(
                "ACTS negative control is inconclusive (exit {exit}): no verified 2.0 vs 1.0 assertion failure in {ACTS_ENVELOPE_CASE}"
            ));
        }
        let baseline = control.as_ref().map_err(Clone::clone)?;
        if baseline["jsonrpc_envelope_case"]["pass_label_from_binding"].as_str().is_none() {
            return Err(format!(
                "ACTS negative control is inconclusive (exit {exit}): {ACTS_ENVELOPE_CASE} observed JSON-RPC 1.0. A verified reference pass for the same case is required."
            ));
        }
        Ok(format!("ACTS detected the injected JSON-RPC 1.0 in {ACTS_ENVELOPE_CASE} after the same case passed on its reference"))
    });
    legs.push(("negative-control", negative_result));
    counts.insert(
        "negative-control".to_owned(),
        negative.unwrap_or_else(|e| json!({ "error": e })),
    );

    // SUBJECT.
    let subject = (|| -> Res<String> {
        let start = |dir: &Path| a.agent(dir, "subject", &[]).map(split_reference_ports);
        let d = deploy(&start, work, Judge::Acts)?;
        let Deployed {
            mut busbar,
            ports: p,
            dir,
            findings,
            _backend,
        } = d;
        let _ = _backend;
        let base = format!("http://127.0.0.1:{}", p.public);
        let raw = a.run(
            &dir.join("acts-raw"),
            &format!("http://127.0.0.1:{}", p.data),
            sel.acts_raw(),
            None,
        );
        counts.insert(
            format!("subject_raw_no_credential_{}", sel.acts_raw().join("_")),
            raw.unwrap_or_else(|e| json!({ "error": e })),
        );
        busbar.alive()?;
        // ACTS's reduced-capability and auth MUST cases run only against the two deviation instances its runner
        // names (`--reduced-sut-url`, `--auth-sut-url`); without them they stay skipped. As the control does, the
        // subject is given both, each an itk agent in that mode fronted by busbar exactly as the default one is.
        // A deviation busbar cannot front is the subject's red, never a skipped case read as a pass.
        let deviation = |mode: &'static str, var: &'static str| {
            let start = |dir: &Path| {
                a.agent(dir, &format!("subject-{mode}"), &[(var, "1")])
                    .map(split_reference_ports)
            };
            deploy(&start, &work.join(mode), Judge::Acts)
        };
        let mut reduced = deviation("reduced", "ITK_ACTS_REDUCED_CAPABILITIES")?;
        let mut auth = deviation("auth", "ITK_ACTS_AUTH")?;
        let run = a.run(
            &dir.join("acts"),
            &base,
            sel.acts(),
            Some((reduced.ports.public, auth.ports.public)),
        );
        busbar.alive()?;
        reduced.busbar.alive()?;
        auth.busbar.alive()?;
        counts.insert(
            "subject".to_owned(),
            run.clone().unwrap_or_else(|e| json!({ "error": e })),
        );
        let findings: Vec<String> = findings
            .into_iter()
            .chain(reduced.findings.iter().map(|f| format!("reduced: {f}")))
            .chain(auth.findings.iter().map(|f| format!("auth: {f}")))
            .collect();
        counts.insert("operator_steps_wrong".to_owned(), json!(findings));
        let run = run?;
        if exit_of(&run) == 0 && findings.is_empty() {
            Ok(format!("ACTS passed busbar on {}", sel.described()))
        } else {
            Err(format!(
                "ACTS exited {} against busbar; failed MUSTs: {}; operator steps busbar got wrong: {}",
                exit_of(&run),
                run.get("failed_must").map_or(String::new(), show),
                if findings.is_empty() { "none".to_owned() } else { findings.join("; ") }
            ))
        }
    })();
    legs.push(("subject", subject));
    (legs, counts)
}

// ------------------------------------------------------------------------------------------------
// a2a-compliance
// ------------------------------------------------------------------------------------------------

struct Compliance {
    cli: PathBuf,
    reference: PathBuf,
}

impl Compliance {
    fn find() -> Res<Self> {
        let h = home("A2A_COMPLIANCE_HOME", COMPLIANCE_HOME);
        stated(
            &h,
            "compliance-version",
            COMPLIANCE_VERSION,
            "@a2a-compliance/cli",
        )?;
        stated(
            &h,
            "reference-ref",
            COMPLIANCE_REFERENCE_REF,
            "a2a-compliance reference agent",
        )?;
        let c = Self {
            cli: h.join("cli/a2a-compliance"),
            reference: h.join("reference/examples/reference-agent/server.js"),
        };
        for needed in [&c.cli, &c.reference] {
            if !needed.exists() {
                return Err(format!(
                    "the a2a-compliance bundle lacks {}; the CI image stages it",
                    needed.display()
                ));
            }
        }
        Ok(c)
    }

    /// Launch the pinned CLI's own peer, with the same public address on every leg.
    fn agent(&self, dir: &Path) -> Res<(Proc, u16)> {
        let port = port_pair()?;
        let mut cmd = Command::new("node");
        cmd.arg(&self.reference)
            .env("HOST", "127.0.0.1")
            .env("PORT", port.to_string())
            .env("PUBLIC_BASE", format!("http://127.0.0.1:{port}"));
        let mut agent = Proc::spawn(cmd, "a2a-compliance's reference agent", dir.join("sut.log"))?;
        wait_until(
            "a2a-compliance's reference agent serving its card",
            120,
            Some(&mut agent),
            || status(port, CARD, None) == 200,
        )?;
        Ok((agent, port))
    }

    /// One CLI run, `run <base> --json --fail-on must <extra>`, in `dir`: `(exit, its JSON report)`.
    fn once(&self, dir: &Path, base: &str, extra: &[&str]) -> Res<(i32, Value)> {
        let mut cmd = Command::new(&self.cli);
        cmd.args(["run", base, "--json", "--fail-on", "must"])
            .args(extra);
        let (code, out) = run_tool(cmd, dir, "compliance", JUDGE_BUDGET)?;
        let report: Value = serde_json::from_str(&out).map_err(|e| {
            format!(
                "{}: a2a-compliance (exit {code}) wrote no JSON report: {e}",
                dir.join("compliance.out").display()
            )
        })?;
        Ok((code, report))
    }

    /// The CLI in upstream's local mode (`--skip-security`, with `--junit <file>`), then `--only
    /// sec.cors.wildcardWithCreds` in `<dir>/cors`: the one security probe a loopback subject can answer stays judged.
    /// `sec.tls.https` and `sec.ssrf` are not run (report.rs declares them). Exit: the first nonzero of the two.
    fn run(&self, dir: &Path, base: &str) -> Res<Value> {
        let junit = dir.join("report.xml");
        let junit_arg = junit.to_string_lossy();
        let (code, report) = self.once(dir, base, &["--skip-security", "--junit", &*junit_arg])?;
        let cors_dir = dir.join("cors");
        let (cors_code, cors) =
            self.once(&cors_dir, base, &["--only", "sec.cors.wildcardWithCreds"])?;
        let rows = |r: &Value| -> Res<Vec<Value>> {
            r.get("checks")
                .and_then(Value::as_array)
                .cloned()
                .ok_or_else(|| "the report has no checks".to_owned())
        };
        let mut checks = rows(&report)?;
        let cors_rows = rows(&cors)?;
        if cors_rows.len() != 1 || cors_rows[0]["id"] != "sec.cors.wildcardWithCreds" {
            return Err(format!(
                "{}: the --only sec.cors.wildcardWithCreds run reported {} rows, not that probe alone",
                cors_dir.display(),
                cors_rows.len()
            ));
        }
        checks.extend(cors_rows);
        let code = if code == 0 { cors_code } else { code };
        let failed_must: Vec<&str> = checks
            .iter()
            .filter(|c| {
                c.get("status").and_then(Value::as_str) == Some("fail")
                    && c.get("severity").and_then(Value::as_str) == Some("must")
            })
            .map(|c| c["id"].as_str().unwrap_or("?"))
            .collect();
        let passed_must = checks
            .iter()
            .filter(|c| {
                c["status"] == "pass"
                    && c["severity"] == "must"
                    && c["id"].as_str().is_some_and(|id| !id.is_empty())
            })
            .count();
        Ok(json!({
            "exit": code,
            "summary": report.get("summary").cloned().unwrap_or(Value::Null),
            "cors_summary": cors.get("summary").cloned().unwrap_or(Value::Null),
            "failed_must": failed_must,
            "passed_must": passed_must,
            "checks": checks,
            "report": dir.join("compliance.out").to_string_lossy(),
            "cors_report": cors_dir.join("compliance.out").to_string_lossy(),
            "junit": junit.is_file().then(|| junit.to_string_lossy()),
        }))
    }
}

fn compliance(work: &Path) -> (Legs, Counts) {
    let mut counts = serde_json::Map::new();
    let mut legs: Legs = Vec::new();
    let c = match Compliance::find() {
        Ok(c) => c,
        Err(why) => {
            legs.push(("instrument", Err(why)));
            return (legs, counts);
        }
    };
    let dir = work.join("control");
    let control = (|| -> Res<Value> {
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let (_sut, port) = c.agent(&dir)?;
        c.run(&dir, &format!("http://127.0.0.1:{port}"))
    })();
    let control_result = control.as_ref().map_err(Clone::clone).and_then(|report| {
        let exit = exit_of(report);
        if exit == 0
            && report["passed_must"].as_u64().is_some_and(|n| n > 0)
            && report["failed_must"].as_array().is_some_and(Vec::is_empty)
        {
            Ok("a2a-compliance passed its own reference agent".to_owned())
        } else {
            Err(format!(
                "a2a-compliance against its own reference agent exited {exit}; passed MUSTs: {}; failed MUSTs: {}",
                report["passed_must"], report["failed_must"]
            ))
        }
    });
    legs.push(("control", control_result.clone()));
    counts.insert(
        "control".to_owned(),
        control.clone().unwrap_or_else(|e| json!({ "error": e })),
    );

    let neg_dir = work.join("negative-control");
    let negative = (|| -> Res<Value> {
        std::fs::create_dir_all(&neg_dir).map_err(|e| e.to_string())?;
        let (_sut, port) = c.agent(&neg_dir)?;
        let front = serve_backend(port, port, None, true)?;
        wait_until("the corrupting front serving the card", 30, None, || {
            status(front, CARD, None) == 200
        })?;
        c.run(&neg_dir, &format!("http://127.0.0.1:{front}"))
    })();
    let negative_result = negative.as_ref().map_err(Clone::clone).and_then(|red| {
        let exit = exit_of(red);
        if let Err(why) = &control_result {
            return Err(format!("a2a-compliance negative control is inconclusive (exit {exit}): {why}"));
        }
        // The CLI's own evidence for a JSON-RPC envelope failure is the schema issue at `jsonrpc` (expected "2.0"): the
        // only member the front changes. A MUST case that passed on the reference must fail with it, and the CLI must
        // exit nonzero for it under --fail-on must.
        let baseline = control.as_ref().map_err(Clone::clone)?;
        let faulted = report::compliance_version_fault(baseline, red);
        if exit == 0 || faulted.is_empty() {
            return Err(format!(
                "a2a-compliance negative control is inconclusive (exit {exit}): no MUST case that passed on the reference failed at the JSON-RPC version member"
            ));
        }
        Ok(format!(
            "a2a-compliance detected the injected JSON-RPC 1.0 in {} after the same cases passed on its reference",
            faulted.join(", ")
        ))
    });
    legs.push(("negative-control", negative_result));
    counts.insert(
        "negative-control".to_owned(),
        negative.unwrap_or_else(|e| json!({ "error": e })),
    );

    let subject = (|| -> Res<String> {
        let start = |dir: &Path| c.agent(dir).map(ReferenceAgent::shared);
        let Deployed {
            mut busbar,
            ports: p,
            dir,
            findings,
            _backend,
        } = deploy(&start, work, Judge::Compliance)?;
        let _ = _backend;
        let raw = c.run(
            &dir.join("compliance-raw"),
            &format!("http://127.0.0.1:{}", p.data),
        );
        counts.insert(
            "subject_raw_no_credential".to_owned(),
            raw.unwrap_or_else(|e| json!({ "error": e })),
        );
        busbar.alive()?;
        let run = c.run(
            &dir.join("compliance"),
            &format!("http://127.0.0.1:{}", p.public),
        );
        busbar.alive()?;
        let run = run?;
        counts.insert("subject".to_owned(), run.clone());
        counts.insert("operator_steps_wrong".to_owned(), json!(findings));
        if exit_of(&run) == 0 && findings.is_empty() {
            Ok("a2a-compliance passed busbar".to_owned())
        } else {
            Err(format!(
                "a2a-compliance exited {} against busbar; failed MUSTs: {}; operator steps busbar got wrong: {}",
                exit_of(&run),
                run.get("failed_must").map_or(String::new(), show),
                if findings.is_empty() { "none".to_owned() } else { findings.join("; ") }
            ))
        }
    })();
    legs.push(("subject", subject));
    (legs, counts)
}

/// The legs and counts of the third-party judge `suite` names, or `None` for the TCK suite.
pub(crate) fn judge(
    suite: &str,
    work: &Path,
    sel: control::Bindings,
) -> Option<(Legs, Counts, String, String)> {
    let (legs, counts) = match suite {
        "a2a-acts" => acts(work, sel),
        "a2a-compliance" => compliance(work),
        _ => return None,
    };
    let (standard, spec) = if suite == "a2a-acts" {
        (
            "Agent2Agent (A2A) protocol, specification v1.0: the ACTS conformance corpus",
            format!(
                "a2aproject/a2a-itk@{ITK_REF} (ACTS), reference agent a2a-python@{A2A_PYTHON_REF}"
            ),
        )
    } else {
        (
            "Agent2Agent (A2A) protocol, 0.3 and 1.0: agent card, JSON-RPC 2.0 and security probes",
            format!("@a2a-compliance/cli@{COMPLIANCE_VERSION} (UltraSkye/a2a-compliance)"),
        )
    };
    Some((legs, counts, standard.to_owned(), spec))
}

/// The pinned suite a `judge` row reports as, for `$CONFORMANCE_OUT/report.json`. a2a-itk has no
/// release tag: its pin is the commit.
pub(crate) fn pin(suite: &str) -> Option<report::Pin<'static>> {
    match suite {
        "a2a-0.3" => Some(report::Pin {
            name: "a2aproject/a2a-tck",
            version: "0.3.0.beta4",
            commit: super::TCK03_REF,
        }),
        "a2a-acts" => Some(report::Pin {
            name: report::ACTS_NAME,
            version: ITK_REF,
            commit: ITK_REF,
        }),
        "a2a-compliance" => Some(report::Pin {
            name: report::COMPLIANCE_NAME,
            version: COMPLIANCE_VERSION,
            commit: COMPLIANCE_REFERENCE_REF,
        }),
        _ => None,
    }
}
