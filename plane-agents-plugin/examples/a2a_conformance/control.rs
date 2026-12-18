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

use serde_json::{json, Value};

use crate::tally::{Counts, REPORT_SCHEMA};

/// `a2aproject/a2a-tck` main by commit (past tag `1.0.0.alpha3`; requires Python >=3.15, staged by the gate's a2a-stage.sh).
pub const TCK_REF: &str = "5e6f37c2d38eb3d7684686243c34d365c83df49b";
const TCK_NAME: &str = "a2aproject/a2a-tck";
const TCK_VERSION: &str = "1.0.0";
/// The control leg's exact baseline, in the repository.
const BASELINE_FILE: &str = "testing/conformance/baselines/a2a-tck-control.json";
pub const BASELINE_TEXT: &str =
    include_str!("../../../testing/conformance/baselines/a2a-tck-control.json");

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

/// pytest's short summary: `(case, message)` for each `FAILED <case> [- <message>]` line.
///
/// Ignores non-test summary headers such as `FAILED REQUIREMENTS:`. When `-q` omits `- <message>`
/// on the `FAILED` line, falls back to the `E   ...` line inside the matching `FAILURES` block.
pub fn failures(log: &str) -> Vec<(String, String)> {
    log.lines()
        .filter_map(|line| line.trim_end().strip_prefix("FAILED "))
        .filter(|rest| rest.contains("::"))
        .map(|rest| match rest.split_once(" - ") {
            Some((case, message)) => (case.trim().to_owned(), message.to_owned()),
            None => {
                let case = rest.trim().to_owned();
                let msg = section_error(log, &case).unwrap_or_default();
                (case, msg)
            }
        })
        .collect()
}

fn section_error(log: &str, case: &str) -> Option<String> {
    let target = case.split_once("::")?.1.replace("::", ".");
    let mut in_section = false;
    for line in log.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('_') && trimmed.ends_with('_') {
            let inner = trimmed.trim_matches('_').trim();
            if in_section {
                break;
            }
            if inner == target {
                in_section = true;
            }
            continue;
        }
        if in_section {
            if trimmed.starts_with("===") || trimmed.starts_with("- Generated html report:") {
                break;
            }
            if let Some(err) = line.strip_prefix("E   ") {
                return Some(err.trim().to_owned());
            }
        }
    }
    None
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

/// Whether a red `leg` of `suite` decides the driver's verdict and exit. The a2a and a2a-0.3 rows' control (the
/// kit against its own reference) is control health (ruling #39.2): published as `controls.control`, never the
/// subject's verdict. Each row's verdict is its negative control's and its subject's.
pub fn decides(suite: &str, leg: &str) -> bool {
    !(matches!(suite, "a2a" | "a2a-0.3") && leg == "control")
}

/// The kit's per-requirement statuses (`reports/compatibility.json` `per_requirement`), read: PASS and FAIL were
/// executed, the kit's other words are neutral, and anything else is a malformed report. With `strict` the report
/// must also record at least one executed requirement; without it, statuses the instrument words differently
/// pass.
pub fn verdicts(per: &serde_json::Map<String, Value>, strict: bool) -> Result<(), String> {
    let mut executed = false;
    for (id, row) in per {
        match row.get("status").and_then(Value::as_str) {
            Some("PASS" | "FAIL") => executed = true,
            Some("SKIPPED" | "NOT TESTED" | "MANUAL") => {}
            _ if !strict => {}
            other => {
                return Err(format!(
                    "requirement {id} has the malformed verdict {other:?}"
                ))
            }
        }
    }
    if strict && !executed {
        return Err("the compatibility report records no executed requirement".to_owned());
    }
    Ok(())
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

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0_u32; 64];
        for (word, &chunk) in w.iter_mut().zip(block.as_chunks::<4>().0) {
            *word = u32::from_be_bytes(chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for (k, wi) in K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(*k)
                .wrapping_add(*wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, add) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(add);
        }
    }
    let mut state: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let mut block = [0_u8; 64];
    let mut filled = 0_usize;
    for &byte in bytes {
        block[filled] = byte;
        filled += 1;
        if filled == 64 {
            compress(&mut state, &block);
            filled = 0;
        }
    }
    let bits = (bytes.len() as u64).wrapping_mul(8);
    block[filled] = 0x80;
    filled += 1;
    if filled > 56 {
        block[filled..].fill(0);
        compress(&mut state, &block);
        filled = 0;
    }
    block[filled..56].fill(0);
    block[56..].copy_from_slice(&bits.to_be_bytes());
    compress(&mut state, &block);
    let mut out = String::with_capacity(64);
    for word in state {
        for byte in word.to_be_bytes() {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{byte:02x}");
        }
    }
    out
}

/// The environment variable that selects which bindings a run judges.
pub const BINDINGS_VAR: &str = "BINDINGS";

/// The bindings a run judges (`BINDINGS`). `All` is the driver as it always ran. `Grpc` (suites `a2a` and
/// `a2a-acts` only) judges only the gRPC binding: it is how busbar-transport-grpc's suite judges its carrier
/// through this plane (PM ruling b, W-GRPC-99).
///
/// Under `Grpc` the TCK control runs the same subset as the subject (`--transport grpc`), and its baseline is cut to
/// its gRPC cases ([`Bindings::subset`]). Both negative controls stay on JSON-RPC: the fault they inject is a JSON-RPC
/// 1.0 envelope (main.rs `front_backend(.., true)`), which has no gRPC form. They prove that the instrument can fail
/// a broken peer, and they do not judge the subject's binding. ACTS's control therefore runs gRPC plus JSON-RPC.
/// Its negative control is conclusive only after the reference passes the JSON-RPC envelope case
/// (judges.rs `acts_reports`, `pass_label_from_binding` reads the JSON-RPC results).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bindings {
    All,
    Grpc,
}

/// The selection for `suite` from `BINDINGS` (`raw`). Unset or empty is every binding. `grpc` is accepted only for
/// a suite that runs a gRPC binding the driver can isolate (`a2a`, `a2a-acts`). Anything else is an error, so the
/// driver fails instead of silently running everything.
pub fn bindings(suite: &str, raw: Option<&str>) -> Result<Bindings, String> {
    match raw {
        None | Some("") => Ok(Bindings::All),
        Some("grpc") => match suite {
            "a2a" | "a2a-acts" => Ok(Bindings::Grpc),
            "a2a-0.3" => Err(format!(
                "{BINDINGS_VAR}=grpc names a binding suite {suite} does not run: A2A 0.3 over gRPC is not spoken (the 0.3 kit runs jsonrpc,rest)"
            )),
            "a2a-compliance" => Err(format!(
                "{BINDINGS_VAR}=grpc names a binding suite {suite} does not run: a2a-compliance judges JSON-RPC 2.0 only"
            )),
            _ => Err(format!(
                "{BINDINGS_VAR}=grpc names a binding suite {suite} does not run: only a2a and a2a-acts select grpc"
            )),
        },
        Some(other) => Err(format!(
            "{BINDINGS_VAR}={other:?} is not a selector this driver knows: the only one is `grpc` (suites a2a and a2a-acts); unset runs every binding"
        )),
    }
}

impl Bindings {
    /// The 1.0 TCK's `--transport` for the subject and the control.
    pub fn tck_transport(self) -> &'static str {
        match self {
            Self::All => "jsonrpc,http_json,grpc",
            Self::Grpc => "grpc",
        }
    }

    /// ACTS's `--transport` values for the subject.
    pub fn acts(self) -> &'static [&'static str] {
        match self {
            Self::All => &["all"],
            Self::Grpc => &["grpc"],
        }
    }

    /// ACTS's `--transport` values for the control (see [`Bindings`] for why `Grpc` adds JSON-RPC).
    pub fn acts_control(self) -> &'static [&'static str] {
        match self {
            Self::All => &["all"],
            Self::Grpc => &["grpc", "jsonrpc"],
        }
    }

    /// ACTS's `--transport` values for the subject's raw no-credential row (counts only, never a leg).
    pub fn acts_raw(self) -> &'static [&'static str] {
        match self {
            Self::All => &["jsonrpc"],
            Self::Grpc => &["grpc"],
        }
    }

    /// The words a leg's note uses for what was judged.
    pub fn described(self) -> &'static str {
        match self {
            Self::All => "every binding",
            Self::Grpc => "the gRPC binding",
        }
    }

    /// The control baseline cut to the selected bindings' cases.
    pub fn subset(self, mut b: Baseline) -> Baseline {
        if self == Self::Grpc {
            b.cases.retain(|c| c.transport == "grpc");
        }
        b
    }

    /// The one log line that names the selection and the exact transport argument each instrument is given. `None`
    /// when unset: the driver then prints and records nothing new.
    pub fn line(self, suite: &str) -> Option<String> {
        if self == Self::All {
            return None;
        }
        let flags = |t: &[&str]| {
            t.iter()
                .map(|b| format!("--transport {b}"))
                .collect::<Vec<_>>()
                .join(" ")
        };
        let legs = if suite == "a2a-acts" {
            format!(
                "subject ACTS {}; subject-raw ACTS {}; control ACTS {}; negative-control ACTS --transport jsonrpc",
                flags(self.acts()),
                flags(self.acts_raw()),
                flags(self.acts_control())
            )
        } else {
            let t = self.tck_transport();
            format!(
                "subject a2a-tck --transport {t} (must, should, may); subject-raw a2a-tck --transport {t}; control a2a-tck --transport {t}; negative-control a2a-tck --transport jsonrpc"
            )
        };
        Some(format!(
            "a2a: {BINDINGS_VAR}=grpc selected [grpc] for suite {suite}: {legs}"
        ))
    }

    /// What the verdict records about the selection. `None` when unset, so an unselected verdict is unchanged.
    pub fn record(self, suite: &str) -> Option<Value> {
        if self == Self::All {
            return None;
        }
        let mut v = json!({
            "env": format!("{BINDINGS_VAR}=grpc"),
            "selected": ["grpc"],
            "line": self.line(suite),
        });
        if suite == "a2a-acts" {
            v["acts_transport"] = json!({
                "subject": self.acts(),
                "subject-raw": self.acts_raw(),
                "control": self.acts_control(),
                "negative-control": ["jsonrpc"],
            });
        } else {
            v["tck_transport"] = json!({
                "subject": self.tck_transport(),
                "subject-raw": self.tck_transport(),
                "control": self.tck_transport(),
                "negative-control": "jsonrpc",
            });
        }
        Some(v)
    }
}
