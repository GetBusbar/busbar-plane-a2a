// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE `a2a` CONFORMANCE SUITE (`testing/conformance/suites.tsv`): the official Agent2Agent
//! Technology Compatibility Kit, `a2aproject/a2a-tck` at [`TCK_REF`], judging this plane as core
//! serves it. It writes `$CONFORMANCE_OUT/verdict.json`; `pass` only when every leg held.
//!
//!   NEGATIVE CONTROL  the TCK's own SUT agent behind a front that answers JSON-RPC 1.0. The TCK must
//!                     grade it red, with a failed MUST that names the injected version: an
//!                     instrument that cannot fail a broken peer would make the subject's green
//!                     worthless.
//!   SUBJECT           core's PUBLISHED test-harness build (`BUSBAR_TEST_HARNESS_BIN`, the same
//!                     commit as `.busbar-ref` built with the test-harness feature; HARNESS-SIGN)
//!                     with this plane's harness-signed pack (`BUSBAR_CONFORMANCE_SELF_PACK`) dropped
//!                     into `plugins.dir`. The plane relays to its agents, and core grants provider
//!                     egress to first-party plugins only; an unsigned pack under `allow_unsigned` is
//!                     never first-party. So the pack is signed with the job's throwaway key, which
//!                     only the harness build trusts (`BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY`). Nothing
//!                     is loosened: no `allow_unsigned`, and a missing variable is a FAILURE. Booted
//!                     on loopback, fronting the TCK's own SUT agent as a registered agent
//!                     (its card JWS-signed by a vendor front, the registration connected and
//!                     approved through the admin API the way an operator does it). The extended
//!                     card is read in both spellings, and then the TCK runs over all three bindings
//!                     (JSON-RPC, HTTP+JSON, gRPC) through a front that holds the caller's key. The
//!                     TCK's own exit status is the verdict: no waiver turns a failed MUST green.
//!
//!                     The audience boundary of the caller's key (no credential, a plain key, a key
//!                     for another audience and a flipped signature refused; the bound key
//!                     admitted) is core's key verifier, not this plane, so it is judged in the qa
//!                     pipeline (owner ruling Q2, 2026-11-15), not here.
//!
//!   PRODUCT STAGE     with `A2A_CONFORMANCE_PRODUCT_BIN` set, the SUBJECT is that binary instead: the
//!                     assembled product, which already carries this plane signed by the release
//!                     key. No pack is dropped in, no throwaway key is trusted, and the settings
//!                     carry no `plugins:` block. Everything else (the signed card, connect and
//!                     approve, the three bindings, the negative control) is the same run.
//!
//! THE INSTRUMENT is upstream's, used as a tool and never vendored here: the CI image provides it
//! under [`INSTRUMENT_HOME`] (`tck-ref`, `tck/`, `venv/`, `sut-venv/`; see the image's own notes).
//! Its pinned commit is stated here and checked against the image's. A missing or different
//! instrument is a FAILURE, never a skip. Nothing here builds core.

mod http;
mod sign;

use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

/// `a2aproject/a2a-tck`, by commit (a tag is mutable; a commit is not). The suite defines what
/// "conformant" means here, so a silent upgrade would silently change the answer.
const TCK_REF: &str = "5996b79f9cefa6fc390980e383e358a66fb9e49e";

/// Where the CI image provisions the pinned instrument (`A2A_CONFORMANCE_HOME` overrides it).
const INSTRUMENT_HOME: &str = "/opt/busbar-conformance/a2a";

/// The product stage's subject: the assembled product binary (example-private/busbar-release,
/// `busbar-conformance product suite a2a`). Unset in plugin CI, which judges the harness build.
const PRODUCT_BIN: &str = "A2A_CONFORMANCE_PRODUCT_BIN";

/// The fronted agent's registration name.
const AGENT_ID: &str = "conformance";

/// The protected-resource metadata path the plane mounts when it serves.
const METADATA: &str = "/.well-known/oauth-protected-resource/a2a";

/// One TCK run's budget.
const TCK_BUDGET: Duration = Duration::from_secs(20 * 60);

type Res<T> = Result<T, String>;

/// The pinned instrument as the image provides it.
struct Instrument {
    tck: PathBuf,
    python: PathBuf,
    sut_python: PathBuf,
}

impl Instrument {
    fn find() -> Res<Self> {
        let home = std::env::var_os("A2A_CONFORMANCE_HOME")
            .map_or_else(|| PathBuf::from(INSTRUMENT_HOME), PathBuf::from);
        let stated = std::fs::read_to_string(home.join("tck-ref")).map_err(|e| {
            format!(
                "the pinned a2a-tck is not provisioned at {} ({e}); the CI image provides it",
                home.display()
            )
        })?;
        if stated.trim() != TCK_REF {
            return Err(format!(
                "the image provides a2a-tck {}, this suite pins {TCK_REF}",
                stated.trim()
            ));
        }
        let i = Self {
            tck: home.join("tck"),
            python: home.join("venv/bin/python"),
            sut_python: home.join("sut-venv/bin/python"),
        };
        for needed in [
            i.tck.join("run_tck.py"),
            i.tck.join("tests/compatibility"),
            i.tck.join("sut/a2a-python/sut_agent.py"),
            i.python.clone(),
            i.sut_python.clone(),
        ] {
            if !needed.exists() {
                return Err(format!(
                    "the a2a instrument at {} lacks {}",
                    home.display(),
                    needed.display()
                ));
            }
        }
        Ok(i)
    }
}

/// A child process, killed and reaped when it drops: a failed leg never leaks one.
struct Proc {
    child: Child,
    what: String,
    log: PathBuf,
}

impl Proc {
    fn spawn(mut cmd: Command, what: &str, log: PathBuf) -> Res<Self> {
        let out = std::fs::File::create(&log)
            .map_err(|e| format!("{what}: no log at {}: {e}", log.display()))?;
        let err = out.try_clone().map_err(|e| format!("{what}: {e}"))?;
        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::from(out))
            .stderr(Stdio::from(err))
            .spawn()
            .map_err(|e| format!("{what} did not start: {e}"))?;
        Ok(Self {
            child,
            what: what.to_owned(),
            log,
        })
    }

    fn alive(&mut self) -> Res<()> {
        match self.child.try_wait() {
            Ok(None) => Ok(()),
            Ok(Some(status)) => Err(format!(
                "{} exited ({status}): {}",
                self.what,
                tail(&self.log)
            )),
            Err(e) => Err(format!("{} could not be polled: {e}", self.what)),
        }
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The last few KiB of a log, cut at a character boundary.
fn tail(log: &Path) -> String {
    let text = std::fs::read_to_string(log).unwrap_or_default();
    let start = text.len().saturating_sub(6000);
    let start = (start..=text.len())
        .find(|i| text.is_char_boundary(*i))
        .unwrap_or(0);
    text[start..].to_owned()
}

/// Poll `ready` until it holds, `proc` (if any) still running, for at most `secs`.
fn wait_until(
    what: &str,
    secs: u64,
    mut proc: Option<&mut Proc>,
    mut ready: impl FnMut() -> bool,
) -> Res<()> {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(p) = proc.as_deref_mut() {
            p.alive()?;
        }
        if ready() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            let log = proc.map(|p| tail(&p.log)).unwrap_or_default();
            return Err(format!("{what} did not happen within {secs}s. {log}"));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn listener() -> Res<TcpListener> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| format!("no loopback port: {e}"))
}

fn port_of(l: &TcpListener) -> Res<u16> {
    l.local_addr()
        .map(|a| a.port())
        .map_err(|e| format!("a listener has no address: {e}"))
}

fn free_port() -> Res<u16> {
    port_of(&listener()?)
}

/// A port `p` with `p + 1` free as well (the SUT serves gRPC on the next one).
fn port_pair() -> Res<u16> {
    for _ in 0..64 {
        let first = listener()?;
        let p = port_of(&first)?;
        if p < u16::MAX && TcpListener::bind((Ipv4Addr::UNSPECIFIED, p + 1)).is_ok() {
            return Ok(p);
        }
    }
    Err("no two adjacent free loopback ports".to_owned())
}

fn get(port: u16, path: &str, bearer: Option<&str>) -> std::io::Result<http::Response> {
    let auth = bearer.map(|b| format!("Bearer {b}"));
    let headers: Vec<(&str, &str)> = auth.iter().map(|a| ("authorization", a.as_str())).collect();
    http::call(port, "GET", path, &headers, b"", 15)
}

fn status(port: u16, path: &str, bearer: Option<&str>) -> u16 {
    get(port, path, bearer).map_or(0, |r| r.status)
}

fn post_json(port: u16, path: &str, headers: &[(&str, &str)], body: &Value) -> Res<(u16, Value)> {
    let mut all = vec![("content-type", "application/json")];
    all.extend_from_slice(headers);
    let bytes = serde_json::to_vec(body).map_err(|e| e.to_string())?;
    let r = http::call(port, "POST", path, &all, &bytes, 60)
        .map_err(|e| format!("POST {path} failed outright: {e}"))?;
    let v = serde_json::from_slice(&r.body).unwrap_or(Value::Null);
    Ok((r.status, v))
}

fn show(v: &Value) -> String {
    let s = v.to_string();
    s.chars().take(600).collect()
}

/// An absolute file named by `var`: unset or missing is a failure, never a skip.
fn named(var: &str) -> Res<PathBuf> {
    let path = std::env::var_os(var).map(PathBuf::from).ok_or_else(|| {
        format!(
            "{var} is unset: plugin CI exports it for core at .busbar-ref (HARNESS-SIGN: a core \
             published without busbar-testharness-x86_64 leaves BUSBAR_TEST_HARNESS_BIN and \
             BUSBAR_CONFORMANCE_SELF_PACK unset, and this suite cannot judge the plane)"
        )
    })?;
    if path.is_absolute() && path.is_file() {
        Ok(path)
    } else {
        Err(format!(
            "{var}={} does not name an absolute file",
            path.display()
        ))
    }
}

/// The public half of the job's throwaway first-party key (`BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY`), which
/// the harness build trusts and which signed every pack this suite drops in. Unset is a failure.
fn first_party_key() -> Res<String> {
    std::env::var("BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY")
        .ok()
        .map(|k| k.trim().to_owned())
        .filter(|k| !k.is_empty())
        .ok_or_else(|| {
            "BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY is unset: plugin CI exports it beside \
             BUSBAR_TEST_HARNESS_BIN (HARNESS-SIGN), and without it the harness build trusts no pack \
             as first-party"
                .to_owned()
        })
}

/// Every string in `v` that is `from` or a path under it, rebased onto `to`.
fn rebase(v: &mut Value, from: &str, to: &str) {
    match v {
        Value::String(s) => {
            if s.as_str() == from || s.starts_with(&format!("{from}/")) {
                *s = format!("{to}{}", &s[from.len()..]);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|i| rebase(i, from, to)),
        Value::Object(map) => map.values_mut().for_each(|i| rebase(i, from, to)),
        _ => {}
    }
}

/// The backend's card as the front publishes it: its addresses the front's, and (for the vendor)
/// signed by the issuer.
fn fronted_card(sut: u16, front: u16, issuer: Option<&sign::Issuer>) -> Res<Vec<u8>> {
    let r = get(sut, "/.well-known/agent-card.json", None)
        .map_err(|e| format!("the backend's card could not be read: {e}"))?;
    if r.status != 200 {
        return Err(format!("the backend answered its card with {}", r.status));
    }
    let mut card: Value = serde_json::from_slice(&r.body)
        .map_err(|e| format!("the backend's card is not JSON: {e}"))?;
    rebase(
        &mut card,
        &format!("http://127.0.0.1:{sut}"),
        &format!("http://127.0.0.1:{front}"),
    );
    if let Some(issuer) = issuer {
        issuer.sign_card(&mut card)?;
    }
    serde_json::to_vec(&card).map_err(|e| e.to_string())
}

/// A front for the backend on a fresh port: its card rebased (and signed, given an issuer), its
/// answers corrupted when asked.
fn front_backend(sut: u16, issuer: Option<sign::Issuer>, corrupt_version: bool) -> Res<u16> {
    let l = listener()?;
    let port = port_of(&l)?;
    http::serve(
        l,
        http::Front {
            upstream: sut,
            bearer: None,
            card: Some(Box::new(move || fronted_card(sut, port, issuer.as_ref()))),
            corrupt_version,
        },
    );
    Ok(port)
}

/// The TCK's own SUT agent (`sut/a2a-python`), serving its card.
fn start_sut(i: &Instrument, dir: &Path) -> Res<(Proc, u16)> {
    let port = port_pair()?;
    let mut cmd = Command::new(&i.sut_python);
    cmd.arg(i.tck.join("sut/a2a-python/sut_agent.py"))
        .env("SUT_HOST", format!("127.0.0.1:{port}"))
        .env("GRPC_PORT", (port + 1).to_string())
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .current_dir(dir);
    let mut sut = Proc::spawn(cmd, "the TCK's SUT agent", dir.join("sut.log"))?;
    wait_until(
        "the TCK's SUT agent serving its card",
        120,
        Some(&mut sut),
        || status(port, "/.well-known/agent-card.json", None) == 200,
    )?;
    Ok((sut, port))
}

fn copy_tree(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        if entry.file_name().to_str() == Some(".git") {
            continue;
        }
        let (src, dst) = (entry.path(), to.join(entry.file_name()));
        if std::fs::metadata(&src)?.is_dir() {
            copy_tree(&src, &dst)?;
        } else {
            std::fs::copy(src, dst)?;
        }
    }
    Ok(())
}

/// One TCK run against `sut_host` from a private copy of the pinned tree (the suite writes its
/// reports beside itself): its exit code and its fresh compatibility report.
fn run_tck(i: &Instrument, dir: &Path, sut_host: &str, args: &[&str]) -> Res<(i32, Value)> {
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("no TCK work directory at {}: {e}", dir.display()))?;
    let tree = dir.join("a2a-tck");
    let _ = std::fs::remove_dir_all(&tree);
    copy_tree(&i.tck, &tree).map_err(|e| format!("the pinned a2a-tck could not be staged: {e}"))?;
    // No report but this run's may be read as its evidence.
    let _ = std::fs::remove_dir_all(tree.join("reports"));
    let mut cmd = Command::new(&i.python);
    cmd.arg("run_tck.py")
        .arg("--sut-host")
        .arg(sut_host)
        .args(args)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .current_dir(&tree);
    let log = dir.join("tck.txt");
    let mut tck = Proc::spawn(cmd, "a2a-tck", log.clone())?;
    let deadline = Instant::now() + TCK_BUDGET;
    let code = loop {
        match tck.child.try_wait() {
            Ok(Some(s)) => break s.code().unwrap_or(-1),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(500)),
            Ok(None) => return Err(format!("a2a-tck ran past {}s", TCK_BUDGET.as_secs())),
            Err(e) => return Err(format!("a2a-tck could not be polled: {e}")),
        }
    };
    let text = std::fs::read_to_string(&log).unwrap_or_default();
    let summary = text
        .find("A2A TCK Compatibility Report")
        .map_or_else(|| tail(&log), |at| text[at..].to_owned());
    eprintln!("a2a: TCK against {sut_host} exited {code}:\n{summary}");
    let report_path = tree.join("reports/compatibility.json");
    let raw = std::fs::read(&report_path).map_err(|_| {
        format!(
            "a2a-tck (exit {code}) wrote no compatibility report: {}",
            tail(&log)
        )
    })?;
    let _ = std::fs::copy(report_path, dir.join("compatibility.json"));
    let report: Value = serde_json::from_slice(&raw)
        .map_err(|e| format!("the compatibility report is not JSON: {e}"))?;
    let per = report
        .get("per_requirement")
        .and_then(Value::as_object)
        .filter(|m| !m.is_empty())
        .ok_or("the compatibility report has no requirement results")?;
    let mut executed = false;
    for (id, row) in per {
        match row.get("status").and_then(Value::as_str) {
            Some("PASS" | "FAIL") => executed = true,
            Some("SKIPPED" | "NOT TESTED") => {}
            other => {
                return Err(format!(
                    "requirement {id} has the malformed verdict {other:?}"
                ))
            }
        }
    }
    if !executed {
        return Err("the compatibility report records no executed requirement".to_owned());
    }
    Ok((code, report))
}

/// The MUST rows the report records as failed: `(id, errors)`.
fn failed_musts(report: &Value) -> Vec<(String, Vec<String>)> {
    report
        .get("per_requirement")
        .and_then(Value::as_object)
        .map(|per| {
            per.iter()
                .filter(|(_, row)| {
                    row.get("level").and_then(Value::as_str) == Some("MUST")
                        && row.get("status").and_then(Value::as_str) == Some("FAIL")
                })
                .map(|(id, row)| {
                    let errors: Vec<String> = row
                        .get("errors")
                        .and_then(Value::as_array)
                        .map(|e| {
                            e.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_owned)
                                .collect()
                        })
                        .unwrap_or_default();
                    (id.clone(), errors)
                })
                .collect()
        })
        .unwrap_or_default()
}

/// `MUST: <n> PASS, <n> FAIL, ...` over the report's MUST rows.
fn must_tally(report: &Value) -> String {
    let mut tally: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    if let Some(per) = report.get("per_requirement").and_then(Value::as_object) {
        for row in per.values() {
            if row.get("level").and_then(Value::as_str) == Some("MUST") {
                let s = row.get("status").and_then(Value::as_str).unwrap_or("?");
                *tally.entry(s).or_default() += 1;
            }
        }
    }
    let parts: Vec<String> = tally.iter().map(|(s, n)| format!("{n} {s}")).collect();
    format!("MUST: {}", parts.join(", "))
}

// ------------------------------------------------------------------------------------------------
// NEGATIVE CONTROL
// ------------------------------------------------------------------------------------------------

fn negative_control(i: &Instrument, work: &Path) -> Res<String> {
    let dir = work.join("negative-control");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let (_sut, sut) = start_sut(i, &dir)?;
    let front = front_backend(sut, None, true)?;
    wait_until("the corrupting front serving the card", 30, None, || {
        status(front, "/.well-known/agent-card.json", None) == 200
    })?;
    let (code, report) = run_tck(
        i,
        &dir,
        &format!("http://127.0.0.1:{front}"),
        &["--transport", "jsonrpc", "--level", "must"],
    )?;
    if code == 0 {
        return Err("the TCK passed a peer that answers JSON-RPC 1.0".to_owned());
    }
    let attributed: Vec<String> = failed_musts(&report)
        .into_iter()
        .filter(|(_, errors)| {
            errors.iter().any(|e| {
                e.contains("$.jsonrpc: expected '2.0', got '1.0'")
                    || (e.contains("jsonrpc") && e.contains("'1.0'"))
            })
        })
        .map(|(id, _)| id)
        .collect();
    if attributed.is_empty() {
        return Err(format!(
            "the TCK failed the broken peer (exit {code}) but no failed MUST names the injected JSON-RPC 1.0 ({})",
            must_tally(&report)
        ));
    }
    Ok(format!(
        "the TCK graded the JSON-RPC 1.0 peer red: {}",
        attributed.join(", ")
    ))
}

// ------------------------------------------------------------------------------------------------
// SUBJECT
// ------------------------------------------------------------------------------------------------

struct Ports {
    data: u16,
    admin: u16,
    public: u16,
    vendor: u16,
}

/// The two packs in `plugins.dir`, each by its complete-archive pin: this plane and the `file`
/// secret source the signing key is read through. Both are harness-signed (no `allow_unsigned`).
struct Pins {
    plane: String,
    secret_file: String,
}

/// The `plugins:` block that drops the two harness-signed packs in, each by its pin.
fn plugins_block(plugins: &Path, pins: &Pins) -> String {
    format!(
        "plugins:\n  enabled: true\n  dir: \"{plugins}\"\n  fetch:\n    - url: \"https://plugins.example/busbar-plane-a2a.tar.gz\"\n      sha256: \"{plane}\"\n    - url: \"https://plugins.example/busbar-secret-file.tar.gz\"\n      sha256: \"{secret_file}\"\n",
        plugins = plugins.display(),
        plane = pins.plane,
        secret_file = pins.secret_file,
    )
}

/// The subject's settings. `plugins_block` is [`plugins_block`]'s text for the harness build and
/// empty for the assembled product, which carries its plugins.
fn config(p: &Ports, plugins_block: &str, key: &Path, issuer_key: &str) -> String {
    format!(
        "listen: \"127.0.0.1:{data}\"\n\
         admin_listen: \"127.0.0.1:{admin}\"\n\
         admin_require_mtls: false\n\
         public_url: \"http://127.0.0.1:{public}\"\n\
         store: {{ module: memory }}\n\
         {plugins_block}\
         providers: {{}}\n\
         models: {{}}\n\
         auth:\n  chain: [keys]\n  admin_auth: []\n  signing_key: {{ file: \"{key}\" }}\n\
         advanced:\n  allow_destinations: [\"127.0.0.1\"]\n\
         agents:\n  {AGENT_ID}:\n    url: \"http://127.0.0.1:{vendor}/\"\n    pin: {{ mechanism: jws_issuer_key, key: \"{issuer_key}\" }}\n",
        data = p.data,
        admin = p.admin,
        public = p.public,
        vendor = p.vendor,
        key = key.display(),
    )
}

fn mint(admin: u16, name: &str) -> Res<String> {
    let (code, v) = post_json(admin, "/api/v1/admin/keys", &[], &json!({ "name": name }))?;
    v.get("token")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| format!("the admin API minted no key ({code}): {}", show(&v)))
}

/// Connect, then approve the fingerprint `connect` reported: the operator's two acts, in order.
fn promote(admin: u16, dir: &Path) -> Res<String> {
    let base = format!("/api/v1/admin/agents/{AGENT_ID}");
    // `connect` takes no body: it fetches, verifies and reports, and approves nothing.
    let connected = http::call(admin, "POST", &format!("{base}/connect"), &[], b"", 60)
        .map_err(|e| format!("`connect` failed outright: {e}"))?;
    let (code, preview) = (
        connected.status,
        serde_json::from_slice::<Value>(&connected.body).unwrap_or(Value::Null),
    );
    let _ = std::fs::write(dir.join("connect.json"), preview.to_string());
    let fingerprint = preview
        .get("fingerprint")
        .and_then(Value::as_str)
        .filter(|f| !f.is_empty())
        .ok_or_else(|| {
            format!(
                "`connect` reported no fingerprint ({code}): {}",
                show(&preview)
            )
        })?
        .to_owned();
    let (code, approved) = post_json(
        admin,
        &format!("{base}/approve"),
        &[],
        &json!({ "fingerprint": fingerprint }),
    )?;
    let _ = std::fs::write(dir.join("approve.json"), approved.to_string());
    match approved.get("state").and_then(Value::as_str) {
        Some("approved") => Ok(fingerprint),
        _ => Err(format!(
            "`approve` did not approve `{AGENT_ID}` ({code}): {}",
            show(&approved)
        )),
    }
}

/// The extended card in both live spellings of its name: it states the capability, names the
/// caller's agents, and never the backend's authority.
fn read_the_extended_card(data: u16, bound: &str, backends: &[u16]) -> Res<()> {
    let auth = format!("Bearer {bound}");
    for method in ["GetExtendedAgentCard", "agent/getAuthenticatedExtendedCard"] {
        let (code, doc) = post_json(
            data,
            "/a2a",
            &[("authorization", auth.as_str()), ("a2a-version", "1.0")],
            &json!({ "jsonrpc": "2.0", "id": "xcard", "method": method }),
        )?;
        if doc.get("error").is_some() {
            return Err(format!("{method} -> {code}: {}", show(&doc)));
        }
        let card = doc.get("result").cloned().unwrap_or(Value::Null);
        if card.pointer("/capabilities/extendedAgentCard") != Some(&Value::Bool(true)) {
            return Err(format!(
                "{method}: the extended card denies the capability that served it"
            ));
        }
        if card
            .get("skills")
            .and_then(Value::as_array)
            .is_none_or(Vec::is_empty)
        {
            return Err(format!(
                "{method}: the caller is entitled to an agent and the card names none"
            ));
        }
        let text = card.to_string();
        if let Some(port) = backends
            .iter()
            .find(|p| text.contains(&format!("127.0.0.1:{p}")))
        {
            return Err(format!(
                "{method}: the extended card names the backend authority 127.0.0.1:{port}"
            ));
        }
    }
    Ok(())
}

/// The binary the subject leg boots, the `plugins:` block of its settings, and (harness build
/// only) the throwaway first-party key it is told to trust.
struct Build {
    bin: PathBuf,
    plugins_block: String,
    first_party: Option<String>,
}

/// THE PRODUCT STAGE (`A2A_CONFORMANCE_PRODUCT_BIN`): the assembled product, as released. It already
/// holds this plane and its secret source, signed by the release key, so nothing is dropped in, no
/// key is injected and the settings carry no `plugins:` block. An unset variable means plugin CI.
fn product_build() -> Res<Option<Build>> {
    let Some(path) = std::env::var_os(PRODUCT_BIN).map(PathBuf::from) else {
        return Ok(None);
    };
    if !(path.is_absolute() && path.is_file()) {
        return Err(format!(
            "{PRODUCT_BIN}={} does not name an absolute file",
            path.display()
        ));
    }
    Ok(Some(Build {
        bin: path,
        plugins_block: String::new(),
        first_party: None,
    }))
}

/// PLUGIN CI (HARNESS-SIGN): the harness build at .busbar-ref, the key it trusts as first-party,
/// and this plane's own pack signed with it (made by the conformance job from this repo's release
/// cdylib), dropped into `<dir>/plugins` beside the `file` secret source's pack.
fn harness_build(dir: &Path) -> Res<Build> {
    let bin = named("BUSBAR_TEST_HARNESS_BIN")?;
    let first_party = first_party_key()?;
    let self_pack = named("BUSBAR_CONFORMANCE_SELF_PACK")?;
    let plugins = dir.join("plugins");
    std::fs::create_dir_all(&plugins).map_err(|e| e.to_string())?;
    let archive = plugins.join("busbar-plane-a2a.tar.gz");
    std::fs::copy(&self_pack, &archive)
        .map_err(|e| format!("this plane's signed pack {}: {e}", self_pack.display()))?;
    // Core declares no secret source of its own, so the signing key's `{ file: … }` reference is
    // served by busbar-secret-file: the conformance job provides its pack
    // (`testing/conformance/plugins`, harness-signed beside this one), and it is dropped in beside
    // this plane under its own pin.
    let provided = named("BUSBAR_CONFORMANCE_PACK_BUSBAR_SECRET_FILE")?;
    let secret_file = plugins.join("busbar-secret-file.tar.gz");
    std::fs::copy(&provided, &secret_file)
        .map_err(|e| format!("the busbar-secret-file pack {}: {e}", provided.display()))?;
    let pins = Pins {
        plane: sha256_hex(&std::fs::read(archive).map_err(|e| format!("the plane's pack: {e}"))?),
        secret_file: sha256_hex(
            &std::fs::read(&secret_file)
                .map_err(|e| format!("the busbar-secret-file pack: {e}"))?,
        ),
    };
    Ok(Build {
        bin,
        plugins_block: plugins_block(&plugins, &pins),
        first_party: Some(first_party),
    })
}

fn subject(i: &Instrument, work: &Path) -> Res<String> {
    let dir = work.join("subject");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let build = match product_build()? {
        Some(product) => product,
        None => harness_build(&dir)?,
    };
    let bin = build.bin.clone();

    // The backend: the TCK's own SUT agent, behind the vendor that signs its card.
    let (_sut, sut) = start_sut(i, &dir)?;
    let issuer = sign::Issuer::generate()?;
    let issuer_key = issuer.key_info();
    let vendor = front_backend(sut, Some(issuer), false)?;
    wait_until("the vendor serving the signed card", 30, None, || {
        status(vendor, "/.well-known/agent-card.json", None) == 200
    })?;

    // The deployment's signing key, generated by busbar itself.
    let generated = Command::new(&bin)
        .arg("--generate-signing-key")
        .output()
        .map_err(|e| format!("busbar --generate-signing-key did not run: {e}"))?;
    if !generated.status.success() {
        return Err(format!(
            "busbar --generate-signing-key exited {}: {}",
            generated.status,
            String::from_utf8_lossy(&generated.stderr)
        ));
    }
    let key_file = dir.join("signing.key");
    std::fs::write(&key_file, &generated.stdout).map_err(|e| e.to_string())?;
    let key_hex = String::from_utf8_lossy(&generated.stdout).trim().to_owned();

    // The suite-facing front is bound now, so `public_url` names the address the TCK will post to.
    let shim = listener()?;
    let p = Ports {
        data: free_port()?,
        admin: free_port()?,
        public: port_of(&shim)?,
        vendor,
    };
    std::fs::write(dir.join("providers.yaml"), "{}\n").map_err(|e| e.to_string())?;
    std::fs::write(
        dir.join("config.yaml"),
        config(&p, &build.plugins_block, &key_file, &issuer_key),
    )
    .map_err(|e| e.to_string())?;
    let mut cmd = Command::new(bin);
    cmd.env("BUSBAR_CONFIG", dir.join("config.yaml"))
        .env("BUSBAR_STATE_FILE", "")
        .current_dir(&dir);
    match &build.first_party {
        Some(first_party) => cmd.env("BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY", first_party),
        // The released product is never told to trust a throwaway key, whatever the job exports.
        None => cmd.env_remove("BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY"),
    };
    let mut busbar = Proc::spawn(cmd, "busbar", dir.join("busbar.log"))?;
    wait_until(
        "busbar publishing the A2A protected-resource metadata",
        90,
        Some(&mut busbar),
        || status(p.data, METADATA, None) == 200,
    )?;
    wait_until(
        "busbar listening on its admin port",
        30,
        Some(&mut busbar),
        || TcpStream::connect((Ipv4Addr::LOCALHOST, p.admin)).is_ok(),
    )?;

    let metadata = get(p.data, METADATA, None).map_err(|e| e.to_string())?;
    let canonical = serde_json::from_slice::<Value>(&metadata.body)
        .ok()
        .and_then(|v| v.get("resource").and_then(Value::as_str).map(str::to_owned))
        .ok_or("the protected-resource metadata names no resource")?;
    let expected = format!("http://127.0.0.1:{}/a2a", p.public);
    if canonical != expected {
        return Err(format!(
            "busbar publishes the audience {canonical}, but the TCK posts to {expected}"
        ));
    }

    let plain = mint(p.admin, "a2a-conformance-subject")?;
    let bound = sign::audience_key(&key_hex, &plain, &canonical)?;

    let fingerprint = promote(p.admin, &dir)?;
    let direct = format!("/a2a/agents/{AGENT_ID}");
    wait_until(
        "busbar serving the fronted agent's card",
        180,
        Some(&mut busbar),
        || {
            get(p.data, &direct, Some(&bound)).is_ok_and(|r| {
                let body = String::from_utf8_lossy(&r.body);
                r.status == 200
                    && (body.contains("supportedInterfaces") || body.contains("protocolVersion"))
            })
        },
    )?;

    // What busbar answers the bound key directly; the credential front must reproduce it.
    let admitted = status(p.data, &direct, Some(&bound));
    read_the_extended_card(p.data, &bound, &[vendor, sut])?;

    http::serve(
        shim,
        http::Front {
            upstream: p.data,
            bearer: Some(bound.clone()),
            card: None,
            corrupt_version: false,
        },
    );
    wait_until(
        "the credential front reproducing busbar's own answer",
        30,
        Some(&mut busbar),
        || status(p.public, &direct, None) == admitted,
    )?;

    let (code, report) = run_tck(
        i,
        &dir.join("tck"),
        &format!("http://127.0.0.1:{}", p.public),
        &[],
    )?;
    busbar.alive()?;
    let tally = must_tally(&report);
    if code == 0 {
        return Ok(format!(
            "the TCK passed busbar fronting the approved agent (fingerprint {fingerprint}): {tally}"
        ));
    }
    let failed: Vec<String> = failed_musts(&report)
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    Err(format!(
        "the TCK failed busbar (exit {code}); failed MUSTs: {}; {tally}",
        if failed.is_empty() {
            "none recorded".to_owned()
        } else {
            failed.join(", ")
        }
    ))
}

// ------------------------------------------------------------------------------------------------

fn main() -> ExitCode {
    let Some(out) = std::env::var_os("CONFORMANCE_OUT").map(PathBuf::from) else {
        eprintln!("a2a: CONFORMANCE_OUT names the verdict directory");
        return ExitCode::from(2);
    };
    let suite = std::env::var("CONFORMANCE_SUITE").unwrap_or_else(|_| "a2a".to_owned());
    let work = out.join("work");
    let _ = std::fs::remove_dir_all(&work);
    if let Err(e) = std::fs::create_dir_all(&work) {
        eprintln!("a2a: no work directory at {}: {e}", work.display());
        return ExitCode::from(2);
    }
    let mut legs: Vec<(&str, Res<String>)> = Vec::new();
    match Instrument::find() {
        Ok(i) => {
            legs.push(("negative-control", negative_control(&i, &work)));
            legs.push(("subject", subject(&i, &work)));
        }
        Err(why) => {
            legs.push(("instrument", Err(why)));
            legs.push((
                "subject",
                Err("not judged: the pinned instrument is unavailable".to_owned()),
            ));
        }
    }
    let mut failed = Vec::new();
    for (name, result) in &legs {
        match result {
            Ok(note) => eprintln!("a2a: ok  {name}: {note}"),
            Err(why) => {
                eprintln!("a2a: RED {name}: {why}");
                failed.push(format!("{name}: {why}"));
            }
        }
    }
    let pass = failed.is_empty();
    // Which subject was judged is part of the verdict: the two are never described alike.
    let product = std::env::var_os(PRODUCT_BIN).is_some();
    let (subject_was, plan_subject) = if product {
        (
            "the assembled product, as released",
            "the assembled product (A2A_CONFORMANCE_PRODUCT_BIN), which carries this plane signed by the release key; nothing dropped in, no key injected",
        )
    } else {
        (
            "core's published test-harness build with this plane's signed pack dropped in",
            "core's published test-harness build at .busbar-ref (HARNESS-SIGN) with this plane's harness-signed pack dropped in (no allow_unsigned)",
        )
    };
    let reason = if pass {
        format!("the TCK graded the broken peer red with the injected violation named, and passed {subject_was}, fronting the TCK's own SUT agent, on every binding")
    } else {
        failed.join("; ")
    };
    let verdict = json!({
        "suite": suite,
        "status": if pass { "pass" } else { "fail" },
        "armed": true,
        "standard": "Agent2Agent (A2A) protocol, specification v1.0",
        "plan": format!("a2aproject/a2a-tck (upstream, from the CI image) against {plan_subject}, fronting the TCK's own SUT agent over JSON-RPC, HTTP+JSON and gRPC; negative control: the same TCK must grade a JSON-RPC 1.0 peer red"),
        "spec_version": format!("a2a-tck@{TCK_REF}"),
        "reason": reason,
    });
    let text = serde_json::to_string_pretty(&verdict).unwrap_or_default();
    if let Err(e) = std::fs::write(out.join("verdict.json"), &text) {
        eprintln!("a2a: the verdict could not be written: {e}");
        return ExitCode::from(2);
    }
    println!("{text}");
    if pass {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Lowercase hex of the SHA-256 of `bytes`: the pin a signed pack is dropped in under.
fn sha256_hex(bytes: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
