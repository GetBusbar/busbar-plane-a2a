// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE `a2a` CONFORMANCE SUITE (`testing/conformance/suites.tsv`): the official Agent2Agent
//! Technology Compatibility Kit, `a2aproject/a2a-tck` at [`TCK_REF`], judging this plane as core
//! serves it. It writes `$CONFORMANCE_OUT/verdict.json`; `pass` only when every leg held.
//!
//!   CONTROL           the TCK directly against its own unmodified reference SUT, run as the subject
//!                     is (all three bindings, MUST). At this pin the reference fails two of its own
//!                     gRPC MUST cases, so the control holds iff it fails EXACTLY the cases of
//!                     `testing/conformance/baselines/a2a-tck-control.json` (keyed on the TCK commit
//!                     and the reference SDK) and nothing else; it goes red if one stops failing
//!                     (2A H2). The baseline never touches the subject. See `control.rs`.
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
//!                     key. The 1.0 TCK and ACTS also need the release-sealed gRPC archive and its
//!                     SHA-256 receipt beside the binary. The product verifies the seal at boot.
//!                     For a paired dev qualification the product runner passes engine-green's
//!                     test harness as its binary. The driver verifies the declared engine,
//!                     plane and transport digests and boots the gate's dev-signed packs.
//!                     The gate names the executable and primary pack with its usual SUBJECT
//!                     and SUBJECT_PLUGIN variables and SHA256 companions. The other pack pin
//!                     is `BUSBAR_CONFORMANCE_PACK_<REPO>_SHA256`. For both candidates the
//!                     independent build receipt supplies `BUSBAR_CONFORMANCE_PACK_<REPO>_LIBRARY_SHA256`.
//!                     The verified inputs are recorded in `work/subject/paired-subject.json`.
//!                     The signed card, registration, bindings and negative control follow the same flow.
//!
//! THE INSTRUMENT is upstream's, used as a tool and never vendored here: the CI image provides it
//! under [`INSTRUMENT_HOME`] (`tck-ref`, `tck/`, `venv/`, `sut-venv/`; see the image's own notes).
//! Its pinned commit is stated here and checked against the image's. A missing or different
//! instrument is a FAILURE, never a skip. Nothing here builds core.
//!
//! BINDINGS (control.rs `Bindings`): unset is every binding, as above. `BINDINGS=grpc` judges only the gRPC binding
//! of the a2a and a2a-acts suites, with the controls as `Bindings` states; any other value exits 2 before any
//! instrument starts. The driver prints one `a2a: BINDINGS=grpc selected [grpc] ...` line with every transport
//! argument, and the verdict records the selection under `bindings`.

mod companions;
mod control;
mod http;
mod judges;
mod report;
mod sign;
mod tally;
mod tck03;

use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

// `a2aproject/a2a-tck`, by commit (a tag is mutable; a commit is not). The suite defines what
// "conformant" means here, so a silent upgrade would silently change the answer. The control
// baseline is keyed on it (control.rs).
use control::TCK_REF;

/// The subject's MUST run counts (pytest's own summary), for the report.
static SUBJECT_COUNTS: OnceLock<tally::Counts> = OnceLock::new();

/// `a2aproject/a2a-tck` tag `0.3.0.beta4` (the A2A 0.3 line), by commit: the kit upstream runs its own 0.3
/// reference against (a2a-java `run-tck.yml`, `TCK_VERSION`). `1.0.0.alpha3` is the tag that contains
/// [`TCK_REF`]; the two kits are different generations of the instrument.
const TCK03_REF: &str = "eb1f804c27ea25db8805264d9ed2d7ca077a7776";

/// `a2aproject/a2a-java` tag `v0.3.4`, by commit: its `tck/` server is the 0.3 reference agent (port 9999;
/// JSON-RPC, gRPC and HTTP+JSON), staged built and unmodified at `a2a-java-tck/` on the staged JDK (`jdk/`).
const A2A_JAVA_REF: &str = "c33ff5a5eb51e210b4ece95b145ad4fc2212e6d6";

/// Where the CI image provisions the pinned instrument (`A2A_CONFORMANCE_HOME` overrides it).
const INSTRUMENT_HOME: &str = "/opt/busbar-conformance/a2a";

/// The product stage's subject: the assembled product binary (example-private/busbar-release,
/// `busbar-conformance product suite a2a`). Unset in plugin CI, which judges the harness build.
const PRODUCT_BIN: &str = "A2A_CONFORMANCE_PRODUCT_BIN";

/// The fronted agent's registration name.
const AGENT_ID: &str = "conformance";

/// The protected-resource metadata path the plane mounts when it serves.
const METADATA: &str = "/.well-known/oauth-protected-resource/a2a";

/// Busbar's own agent card, at the protocol's well-known path on the public base.
const CARD: &str = "/.well-known/agent-card.json";

/// The card path of the A2A 0.2 line, which the 0.3 kit falls back to: where an agent on a 0.2 SDK serves its card.
const LEGACY_CARD: &str = "/.well-known/agent.json";

/// One TCK run's budget.
const TCK_BUDGET: Duration = Duration::from_secs(20 * 60);

type Res<T> = Result<T, String>;

/// The pinned instrument as the image provides it.
struct Instrument {
    tck: PathBuf,
    python: PathBuf,
    sut_python: PathBuf,
    /// The 0.3 kit (tag 0.3.0.beta4): its own tree and venv.
    tck03: PathBuf,
    python03: PathBuf,
    /// The 0.3 reference: a2a-java's tck server ([`A2A_JAVA_REF`]), its stated commit and the JDK it runs on.
    java: PathBuf,
    java_tck: PathBuf,
    java_ref: PathBuf,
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
        let stated03 = std::fs::read_to_string(home.join("tck03-ref")).map_err(|e| {
            format!(
                "the pinned a2a-tck 0.3 (tag 0.3.0.beta4) is not provisioned at {} ({e}); the CI image provides it",
                home.display()
            )
        })?;
        if stated03.trim() != TCK03_REF {
            return Err(format!(
                "the image provides a2a-tck 0.3 {}, this suite pins {TCK03_REF}",
                stated03.trim()
            ));
        }
        let i = Self {
            tck: home.join("tck"),
            python: home.join("venv/bin/python"),
            sut_python: home.join("sut-venv/bin/python"),
            tck03: home.join("tck03"),
            python03: home.join("venv03/bin/python"),
            java: home.join("jdk/bin/java"),
            java_tck: home.join("a2a-java-tck/quarkus-run.jar"),
            java_ref: home.join("a2a-java-ref"),
        };
        for needed in [
            i.tck.join("run_tck.py"),
            i.tck.join("tests/compatibility"),
            i.tck.join("sut/a2a-python/sut_agent.py"),
            i.python.clone(),
            i.sut_python.clone(),
            i.tck03.join("run_tck.py"),
            i.tck03.join("tests"),
            i.python03.clone(),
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

/// The first port of the range a shared machine gave this run (`A2A_CONFORMANCE_PORT_BASE`), and the
/// next one to try. Unset: the system picks every port.
const PORT_BASE: &str = "A2A_CONFORMANCE_PORT_BASE";

/// How many ports past the base the run may use.
const PORT_SPAN: u16 = 400;

fn port_range() -> Option<&'static (u16, AtomicU16)> {
    static RANGE: OnceLock<Option<(u16, AtomicU16)>> = OnceLock::new();
    RANGE
        .get_or_init(|| {
            let base = std::env::var(PORT_BASE).ok()?.trim().parse::<u16>().ok()?;
            Some((base, AtomicU16::new(base)))
        })
        .as_ref()
}

fn listener() -> Res<TcpListener> {
    let Some((base, next)) = port_range() else {
        return TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|e| format!("no loopback port: {e}"));
    };
    let end = base.saturating_add(PORT_SPAN);
    loop {
        let p = next.fetch_add(1, Ordering::SeqCst);
        if p >= end {
            return Err(format!("no free loopback port in {base}..{end}"));
        }
        if let Ok(l) = TcpListener::bind((Ipv4Addr::LOCALHOST, p)) {
            return Ok(l);
        }
    }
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
            // The SUT takes `p + 1` too: no later listener of this run is given it.
            if let Some((_, next)) = port_range() {
                next.fetch_max(p + 2, Ordering::SeqCst);
            }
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
fn fronted_card(
    sut: u16,
    grpc_port: u16,
    front: u16,
    issuer: Option<&sign::Issuer>,
) -> Res<Vec<u8>> {
    // A2A 0.3 names `/.well-known/agent-card.json`; an agent on an SDK of the 0.2 line (the 0.3 kit's own
    // reference, on the SDK it is written against) serves `/.well-known/agent.json`, where the kit itself looks next.
    let mut r =
        get(sut, CARD, None).map_err(|e| format!("the backend's card could not be read: {e}"))?;
    if r.status == 404 {
        r = get(sut, LEGACY_CARD, None)
            .map_err(|e| format!("the backend's card could not be read: {e}"))?;
    }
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
    rebase(
        &mut card,
        &format!("http://localhost:{sut}"),
        &format!("http://127.0.0.1:{front}"),
    );
    // The 1.0 reference publishes gRPC as a bare authority. Rebase only the fixture's own listener.
    if let Some(interfaces) = card
        .get_mut("supportedInterfaces")
        .and_then(Value::as_array_mut)
    {
        for interface in interfaces {
            if interface["protocolBinding"] == "GRPC" {
                for host in ["localhost", "127.0.0.1"] {
                    rebase(
                        &mut interface["url"],
                        &format!("{host}:{grpc_port}"),
                        &format!("127.0.0.1:{front}"),
                    );
                    rebase(
                        &mut interface["url"],
                        &format!("http://{host}:{grpc_port}"),
                        &format!("http://127.0.0.1:{front}"),
                    );
                }
            }
        }
    }
    if let Some(issuer) = issuer {
        issuer.sign_card(&mut card)?;
    }
    serde_json::to_vec(&card).map_err(|e| e.to_string())
}

/// A front for the backend on a fresh port: its card rebased (and signed, given an issuer), its
/// answers corrupted when asked.
fn front_backend(sut: u16, issuer: Option<sign::Issuer>, corrupt_version: bool) -> Res<u16> {
    serve_backend(sut, sut + 1, issuer, corrupt_version)
}

fn serve_backend(
    sut: u16,
    grpc_port: u16,
    issuer: Option<sign::Issuer>,
    corrupt_version: bool,
) -> Res<u16> {
    let l = listener()?;
    let port = port_of(&l)?;
    http::serve(
        l,
        http::Front {
            upstream: sut,
            grpc_upstream: grpc_port,
            bearer: None,
            card: Some(Box::new(move || {
                fronted_card(sut, grpc_port, port, issuer.as_ref())
            })),
            corrupt_version,
            replace_authorization: false,
            acts_grpc: false,
        },
    );
    Ok(port)
}

struct ReferenceAgent {
    process: Proc,
    http_port: u16,
    grpc_port: u16,
}

impl ReferenceAgent {
    fn shared((process, port): (Proc, u16)) -> Self {
        Self {
            process,
            http_port: port,
            grpc_port: port,
        }
    }
}

/// Both the 1.0 TCK and ACTS start their gRPC listener on the second port of the reserved pair.
fn split_reference_ports((process, port): (Proc, u16)) -> ReferenceAgent {
    ReferenceAgent {
        process,
        http_port: port,
        grpc_port: port + 1,
    }
}

/// The TCK's own SUT agent (`sut/a2a-python`), serving its card.
fn start_sut(i: &Instrument, dir: &Path) -> Res<(Proc, u16)> {
    start_sut_at(&i.tck, &i.sut_python, dir)
}

/// [`start_sut`] for a tree and interpreter named directly (another bundle carries the same SUT).
fn start_sut_at(tck: &Path, sut_python: &Path, dir: &Path) -> Res<(Proc, u16)> {
    let port = port_pair()?;
    let mut cmd = Command::new(sut_python);
    cmd.arg(tck.join("sut/a2a-python/sut_agent.py"))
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
    run_tck_as(i, dir, sut_host, args, true)
}

/// [`run_tck`]; with `strict` false a report whose requirements all skipped, or whose statuses the
/// instrument words differently (SHOULD rows are expected-failures there), is still returned and counted.
fn run_tck_as(
    i: &Instrument,
    dir: &Path,
    sut_host: &str,
    args: &[&str],
    strict: bool,
) -> Res<(i32, Value)> {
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
    control::verdicts(per, strict)?;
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

/// One level's true counts from a compatibility report: the requirement rows of that level by
/// status (and the failed ids), and the instrument's own per-binding test counts. `exit` is the
/// kit's exit status. An instrument that did not report is `{"error": ...}`: never a zero count.
fn counted(run: Res<(i32, Value)>, level: &str) -> Value {
    let (exit, report) = match run {
        Ok(done) => done,
        Err(why) => return json!({ "error": why }),
    };
    let mut rows: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let mut failed = Vec::new();
    if let Some(per) = report.get("per_requirement").and_then(Value::as_object) {
        for (id, row) in per {
            if row.get("level").and_then(Value::as_str) == Some(level) {
                let status = row.get("status").and_then(Value::as_str).unwrap_or("?");
                *rows.entry(status.to_owned()).or_default() += 1;
                if status == "FAIL" {
                    failed.push(id.clone());
                }
            }
        }
    }
    json!({
        "exit": exit,
        "level": level,
        "requirements": rows,
        "failed": failed,
        "per_binding": report.get("per_transport").cloned().unwrap_or(Value::Null),
    })
}

/// Keep the counts as an artifact (`$CONFORMANCE_OUT/counts.json`) after every step, so a run that
/// stops early still shows what it counted.
fn write_counts(counts: &serde_json::Map<String, Value>) {
    if let Some(out) = std::env::var_os("CONFORMANCE_OUT") {
        let text = serde_json::to_string_pretty(&Value::Object(counts.clone())).unwrap_or_default();
        let _ = std::fs::write(PathBuf::from(out).join("counts.json"), text);
    }
}

/// The 0.3 kit's budget (it runs every category once per binding, then the equivalence category).
const TCK03_BUDGET: Duration = Duration::from_secs(30 * 60);
const TCK03_TREE: &str = "a2a-tck03";

/// The 0.3 kit (tag 0.3.0.beta4) once, by its own entry command, over JSON-RPC and HTTP+JSON:
/// `run_tck.py --sut-url <base> --category all --transports jsonrpc,rest`. Its exit status and the
/// kit's own per-category, per-binding pytest summaries (`reports/*_results.json`) are the result;
/// nothing is excluded. gRPC is not armed: A2A 0.3 over gRPC is not spoken (the plane's gRPC is the
/// lf.a2a.v1 service only).
fn run_tck03(i: &Instrument, dir: &Path, sut_url: &str) -> Res<(i32, Value)> {
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("no 0.3 TCK work directory at {}: {e}", dir.display()))?;
    let tree = dir.join(TCK03_TREE);
    let clear = |path: &Path| match std::fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("could not clear {}: {e}", path.display())),
    };
    clear(&tree)?;
    copy_tree(&i.tck03, &tree)
        .map_err(|e| format!("the pinned a2a-tck 0.3 could not be staged: {e}"))?;
    let report_dir = tree.join("reports");
    clear(&report_dir)?;
    let mut cmd = Command::new(&i.python03);
    cmd.arg("run_tck.py")
        .arg("--sut-url")
        .arg(sut_url)
        .args(["--category", "all", "--transports", "jsonrpc,rest"])
        .args(["--compliance-report", "compliance.json"])
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .current_dir(&tree);
    let log = dir.join("tck03.txt");
    let mut tck = Proc::spawn(cmd, "a2a-tck 0.3", log.clone())?;
    let deadline = Instant::now() + TCK03_BUDGET;
    let code = loop {
        match tck.child.try_wait() {
            Ok(Some(s)) => break s.code().unwrap_or(-1),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(500)),
            Ok(None) => return Err(format!("a2a-tck 0.3 ran past {}s", TCK03_BUDGET.as_secs())),
            Err(e) => return Err(format!("a2a-tck 0.3 could not be polled: {e}")),
        }
    };
    eprintln!(
        "a2a: TCK 0.3 against {sut_url} exited {code}:\n{}",
        tail(&log)
    );
    std::fs::write(dir.join("exit.json"), code.to_string()).map_err(|e| e.to_string())?;
    let kept = dir.join("reports");
    let _ = std::fs::create_dir_all(&kept);
    let mut summaries = serde_json::Map::new();
    let mut failed = Vec::new();
    let entries = std::fs::read_dir(&report_dir)
        .map_err(|e| format!("a2a-tck 0.3 (exit {code}) wrote no reports directory: {e}"))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let _ = std::fs::copy(&path, kept.join(&name));
        let Some(stem) = name.strip_suffix("_results.json") else {
            continue;
        };
        let Ok(report) = std::fs::read(&path)
            .map_err(|e| e.to_string())
            .and_then(|b| serde_json::from_slice::<Value>(&b).map_err(|e| e.to_string()))
        else {
            summaries.insert(stem.to_owned(), json!({ "error": "unreadable report" }));
            continue;
        };
        summaries.insert(
            stem.to_owned(),
            report.get("summary").cloned().unwrap_or(Value::Null),
        );
        for t in report
            .get("tests")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if matches!(
                t.get("outcome").and_then(Value::as_str),
                Some("failed" | "error")
            ) {
                if let Some(id) = t.get("nodeid").and_then(Value::as_str) {
                    failed.push(format!("{stem}: {id}"));
                }
            }
        }
    }
    if summaries.is_empty() {
        return Err(format!(
            "a2a-tck 0.3 (exit {code}) wrote no per-category summary: {}",
            tail(&log)
        ));
    }
    Ok((
        code,
        json!({
            "exit": code,
            "kit": "a2aproject/a2a-tck tag 0.3.0.beta4",
            "bindings": "jsonrpc, rest (HTTP+JSON); grpc not armed: A2A 0.3 over gRPC is not spoken",
            "per_category_and_binding": summaries,
            "failed": failed,
        }),
    ))
}

// ------------------------------------------------------------------------------------------------
// NEGATIVE CONTROL
// ------------------------------------------------------------------------------------------------

/// THE CONTROL (2A H2): the pinned TCK directly against its own reference SUT, as the subject is
/// run. It holds iff the reference fails exactly the baseline's cases (control.rs).
fn control(i: &Instrument, work: &Path, sel: control::Bindings) -> Res<String> {
    let b = sel.subset(control::baseline(control::BASELINE_TEXT)?);
    let venv = i
        .sut_python
        .parent()
        .and_then(Path::parent)
        .ok_or("the reference SUT's interpreter is not in a venv")?;
    control::keyed(&b, TCK_REF, sdk_version(venv).as_deref())?;
    let dir = work.join("control");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let (_sut, sut) = start_sut(i, &dir)?;
    let (code, _) = run_tck(
        i,
        &dir,
        &format!("http://127.0.0.1:{sut}"),
        &["--transport", sel.tck_transport(), "--level", "must"],
    )?;
    let log = std::fs::read_to_string(dir.join("tck.txt"))
        .map_err(|e| format!("the control's TCK log: {e}"))?;
    control::held(&b, &control::failures(&log)).map(|note| {
        format!(
            "{note} (TCK exit {code}; reference a2a-sdk {} at {})",
            b.sdk_version, b.sdk_commit
        )
    })
}

/// The reference SUT venv's installed a2a-sdk version (`lib/python*/site-packages/a2a_sdk-<v>.dist-info`).
fn sdk_version(venv: &Path) -> Option<String> {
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

/// How the registration is written: the plane's section key, and where the issuer key lives.
#[derive(Clone, Copy)]
struct Form {
    /// The top-level key of the plane's section.
    section: &'static str,
    /// `Some(k)`: `pin: jws_issuer_key` with the key at `trust.<k>.<agent>.root`; `None`: the key
    /// inline in the pin, `pin: {mechanism: jws_issuer_key, key}`.
    trust: Option<&'static str>,
    /// Where this form is written down, for the report.
    source: &'static str,
}

/// The forms tried, in order; the first that boots is judged. The first is the current one, so a
/// binary that refuses it is reported; the others are what earlier 1.6 builds booted.
const FORMS: [Form; 3] = [
    Form {
        section: "agents",
        trust: Some("agents"),
        source: "engine docs/configuration.md `trust` (section key `agents`, key at trust.agents.<agent>.root)",
    },
    Form {
        section: "a2a",
        trust: Some("a2a"),
        source: "section `a2a`, key at trust.a2a.<agent>.root",
    },
    Form {
        section: "a2a",
        trust: None,
        source: "section `a2a`, plane docs/a2a.md inline `pin: {mechanism, key}`",
    },
];

/// The reason written beside each loopback plaintext acceptance (the 1.6 grammar asks for one).
const PLAINTEXT_REASON: &str =
    "a2a conformance run on loopback: the TCK and its SUT speak plain HTTP";

/// The subject's settings, in the 1.6 grammar (docs/configuration.md; docs/a2a.md): both loopback
/// listeners accept plaintext with a stated reason, the operator credential is the digest of its
/// token, and the plane's section (`format: 2`) registers the vendor-fronted agent under its JWS
/// issuer key, reached on loopback (`allow_private`) over plaintext (`insecure_transport`), written
/// in `form`. The plugin block pins the packs installed for this subject's binding profile.
fn config(
    p: &Ports,
    plugins_block: &str,
    key: &Path,
    issuer_key: &str,
    operator_sha256: &str,
    form: Form,
) -> String {
    let (pin, trust) = match form.trust {
        None => (
            format!("{{ mechanism: jws_issuer_key, key: \"{issuer_key}\" }}"),
            String::new(),
        ),
        Some(at) => (
            "jws_issuer_key".to_owned(),
            format!(
                "trust:\n  {at}:\n    {AGENT_ID}:\n      \
                 root: {{ mechanism: jws_issuer_key, key: \"{issuer_key}\" }}\n"
            ),
        ),
    };
    format!(
        "config_version: 1\n\
         listen: \"127.0.0.1:{data}\"\n\
         listen_insecure_transport: {{ accept: [plaintext], reason: \"{PLAINTEXT_REASON}\" }}\n\
         admin_listen: \"127.0.0.1:{admin}\"\n\
         admin_listen_insecure_transport: {{ accept: [plaintext], reason: \"{PLAINTEXT_REASON}\" }}\n\
         admin_require_mtls: false\n\
         public_url: \"http://127.0.0.1:{public}\"\n\
         store: {{ module: memory }}\n\
         secrets:\n  file: {{ module: file }}\n\
         {plugins_block}\
         identity-providers:\n  admin-tokens: {{ module: admin-tokens, settings: {{ sha256: \"{operator_sha256}\" }} }}\n\
         auth:\n  chain: [keys]\n  signing_key: {{ file: \"{key}\" }}\n  admin_auth: [admin-tokens]\n\
         {section}:\n  insecure_transport: {{ accept: plaintext, reason: \"{PLAINTEXT_REASON}\" }}\n  format: 2\n  \
         agents:\n    {AGENT_ID}:\n      url: \"http://127.0.0.1:{vendor}/\"\n      \
         pin: {pin}\n      allow_private: true\n\
         {trust}",
        section = form.section,
        data = p.data,
        admin = p.admin,
        public = p.public,
        vendor = p.vendor,
        key = key.display(),
    )
}

/// The line of a log that says why busbar stopped: its last `[error]` line, else its last line.
fn refusal(log: &Path) -> String {
    let text = std::fs::read_to_string(log).unwrap_or_default();
    let line = text
        .lines()
        .rev()
        .find(|l| l.contains("[error]"))
        .or_else(|| text.lines().rev().find(|l| !l.trim().is_empty()))
        .unwrap_or("no log line");
    line.chars().take(400).collect()
}

/// The caller's key, minted by busbar over its admin API: bound to `audience` (RFC 8707) and
/// granted the one fronted agent (`allowed_agents`).
fn mint(admin: u16, operator: &str, name: &str, audience: &str) -> Res<String> {
    let auth = format!("Bearer {operator}");
    let (code, v) = post_json(
        admin,
        "/api/v1/admin/keys",
        &[("authorization", auth.as_str())],
        &json!({ "name": name, "audience": audience, "allowed_agents": [AGENT_ID] }),
    )?;
    v.get("token")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            let mut shown = v.clone();
            if let Some(map) = shown.as_object_mut() {
                map.remove("token");
            }
            format!("the admin API minted no key ({code}): {}", show(&shown))
        })
}

/// Connect, then approve the fingerprint `connect` reported: the operator's two acts, in order.
fn promote(admin: u16, operator: &str, dir: &Path) -> Res<String> {
    let base = format!("/api/v1/admin/agents/{AGENT_ID}");
    let auth = format!("Bearer {operator}");
    let headers = [("authorization", auth.as_str())];
    // `connect` takes no body: it fetches, verifies and reports, and approves nothing.
    let connected = http::call(admin, "POST", &format!("{base}/connect"), &headers, b"", 60)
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
                String::from_utf8_lossy(&connected.body)
                    .chars()
                    .take(600)
                    .collect::<String>()
            )
        })?
        .to_owned();
    let (code, approved) = post_json(
        admin,
        &format!("{base}/approve"),
        &headers,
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

/// The extended card in both live spellings of its name, as docs/a2a.md "The two cards" states it: disabled. The
/// A2A 1.0 operation is answered UnsupportedOperation (-32004) and the 0.3 one ExtendedAgentCardNotConfigured
/// (-32007), by busbar, naming no backend authority. A served card, or any other answer, is a finding.
fn read_the_extended_card(data: u16, bound: &str, backends: &[u16]) -> Res<()> {
    let auth = format!("Bearer {bound}");
    for (method, documented) in [
        ("GetExtendedAgentCard", -32004),
        ("agent/getAuthenticatedExtendedCard", -32007),
    ] {
        let (code, doc) = post_json(
            data,
            "/a2a",
            &[("authorization", auth.as_str()), ("a2a-version", "1.0")],
            &json!({ "jsonrpc": "2.0", "id": "xcard", "method": method }),
        )?;
        if doc.pointer("/error/code").and_then(Value::as_i64) != Some(documented) {
            return Err(format!(
                "{method} -> {code}: {} (documented: disabled, error {documented})",
                show(&doc)
            ));
        }
        let text = doc.to_string();
        if let Some(port) = backends
            .iter()
            .find(|p| text.contains(&format!("127.0.0.1:{p}")))
        {
            return Err(format!(
                "{method}: the refusal names the backend authority 127.0.0.1:{port}"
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

/// Stage the producer's release-sealed transport beside the subject under the operator's archive pin.
/// The producer supplies a single sha256sum row with the binary. Boot verifies release trust.
fn product_grpc_plugins(bin: &Path, subject: &Path) -> Res<String> {
    const REPO: &str = "busbar-transport-grpc";
    let file = companions::archive(REPO);
    let source = bin.with_file_name(&file);
    let receipt = bin.with_file_name(format!("{file}.sha256"));
    let bytes = std::fs::read(&source)
        .map_err(|e| format!("release transport {}: {e}", source.display()))?;
    let checksum = std::fs::read_to_string(&receipt)
        .map_err(|e| format!("release transport receipt {}: {e}", receipt.display()))?;
    let digest = sha256_hex(&bytes);
    if checksum.trim_end() != format!("{digest}  {file}") {
        return Err(format!(
            "release transport does not match {}",
            receipt.display()
        ));
    }
    let dir = std::path::absolute(subject.join("plugins")).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let staged = dir.join(&file);
    std::fs::write(&staged, bytes).map_err(|e| format!("{}: {e}", staged.display()))?;
    eprintln!("a2a: product transport {file} SHA-256 {digest}");
    Ok(companions::plugins_block(
        dir.to_str().ok_or("the product plugin path is not UTF-8")?,
        &[(REPO.to_owned(), digest)],
    ))
}

/// The product carries the plane and loads the separate gRPC transport for suites using that binding.
fn product_build(product: Option<PathBuf>, subject: &Path, grpc: bool) -> Res<Option<Build>> {
    if paired_dev_requested() {
        let engine = named("BUSBAR_CONFORMANCE_SUBJECT")?;
        if product.as_ref().is_some_and(|path| path != &engine)
            || named("BUSBAR_TEST_HARNESS_BIN")? != engine
        {
            return Err(
                "the paired dev job must judge its declared engine-green test harness".to_owned(),
            );
        }
        if std::env::var_os("BUSBAR_CONFORMANCE_RC_PACK").is_some() {
            return Err("an RC product cannot use the dev test harness".to_owned());
        }
        return harness_build(subject, true).map(Some);
    }
    let Some(path) = product else {
        return Ok(None);
    };
    if !(path.is_absolute() && path.is_file()) {
        return Err(format!(
            "{PRODUCT_BIN}={} does not name an absolute file",
            path.display()
        ));
    }
    if std::env::var_os("BUSBAR_TEST_HARNESS_BIN").as_deref() == Some(path.as_os_str()) {
        return Err(
            "the dev product requires the plane and transport library SHA-256 inputs".to_owned(),
        );
    }
    let plugins_block = if grpc {
        product_grpc_plugins(&path, subject)?
    } else {
        String::new()
    };
    Ok(Some(Build {
        bin: path,
        plugins_block,
        first_party: None,
    }))
}

fn paired_dev_requested() -> bool {
    [
        "BUSBAR_CONFORMANCE_PACK_BUSBAR_PLANE_A2A_LIBRARY_SHA256",
        "BUSBAR_CONFORMANCE_PACK_BUSBAR_TRANSPORT_GRPC_LIBRARY_SHA256",
    ]
    .iter()
    .any(|name| std::env::var_os(name).is_some())
}

/// PLUGIN CI (HARNESS-SIGN): the harness build at .busbar-ref, the key it trusts as first-party,
/// and this plane's own pack signed with it (made by the conformance job from this repo's release
/// cdylib), dropped into `<dir>/plugins` beside every companion pack `testing/conformance/plugins`
/// lists ([`companions`]): core's test-harness build links no store, no secret source, no
/// admin-token provider and no outbound HTTP carrier, so each module the settings name is one of them.
fn harness_build(dir: &Path, paired: bool) -> Res<Build> {
    let mut bin = named("BUSBAR_TEST_HARNESS_BIN")?;
    let first_party = first_party_key()?;
    let self_pack = named("BUSBAR_CONFORMANCE_SELF_PACK")?;
    let plugins = std::path::absolute(dir.join("plugins")).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&plugins).map_err(|e| e.to_string())?;
    let mut receipt = serde_json::Map::new();
    let primary = if paired {
        // Execute the same bytes we checked, even if the upstream artifact path is replaced.
        let executable =
            std::path::absolute(dir.join("engine-green")).map_err(|e| e.to_string())?;
        std::fs::copy(&bin, &executable).map_err(|e| format!("stage engine: {e}"))?;
        let bytes = std::fs::read(&executable).map_err(|e| format!("read engine: {e}"))?;
        let digest = sha256_hex(&bytes);
        verify_pin("engine", "BUSBAR_CONFORMANCE_SUBJECT_SHA256", &digest)?;
        receipt.insert("engine".to_owned(), json!({ "sha256": digest }));
        bin = executable;
        Some(named("BUSBAR_CONFORMANCE_SUBJECT_PLUGIN")?)
    } else {
        None
    };
    let mut packs = vec![("busbar-plane-a2a", self_pack)];
    for repo in companions::companions(companions::LISTED) {
        packs.push((repo, named(&companions::pack_var(repo))?));
    }
    let mut pins = Vec::with_capacity(packs.len());
    let mut found_primary = false;
    for (repo, provided) in packs {
        let archive = plugins.join(companions::archive(repo));
        std::fs::copy(&provided, &archive)
            .map_err(|e| format!("the {repo} pack {}: {e}", provided.display()))?;
        let bytes = std::fs::read(&archive).map_err(|e| format!("the {repo} pack: {e}"))?;
        let digest = sha256_hex(&bytes);
        let library_member = match repo {
            "busbar-plane-a2a" => Some("libbusbar_plane_agents_plugin.so"),
            "busbar-transport-grpc" => Some("libbusbar_transport_grpc_plugin.so"),
            _ => None,
        };
        if let (Some(candidate), Some(member)) = (&primary, library_member) {
            let pack_var = companions::pack_var(repo);
            let pin_var = if provided == *candidate {
                if found_primary {
                    return Err("plane and transport name the same primary candidate".to_owned());
                }
                found_primary = true;
                "BUSBAR_CONFORMANCE_SUBJECT_PLUGIN_SHA256".to_owned()
            } else {
                format!("{pack_var}_SHA256")
            };
            verify_pin(repo, &pin_var, &digest)?;
            // A dev job signs its own pack. Bind the enclosed image to the independent
            // build-linux receipt too. Engine admission still verifies the entire pack at boot.
            let image = Command::new("tar")
                .arg("-xOzf")
                .arg(&archive)
                .arg(member)
                .output()
                .map_err(|e| format!("read {repo} library: {e}"))?;
            if !image.status.success() {
                return Err(format!(
                    "could not read {member} from {}",
                    archive.display()
                ));
            }
            let library_digest = sha256_hex(&image.stdout);
            verify_pin(
                member,
                &format!("{pack_var}_LIBRARY_SHA256"),
                &library_digest,
            )?;
            receipt.insert(
                repo.to_owned(),
                json!({ "pack_sha256": digest, "library_sha256": library_digest }),
            );
        }
        pins.push((repo.to_owned(), digest));
    }
    if paired {
        if !found_primary
            || !receipt.contains_key("busbar-plane-a2a")
            || !receipt.contains_key("busbar-transport-grpc")
        {
            return Err(
                "a paired subject requires both candidates and must name one as primary".to_owned(),
            );
        }
        std::fs::write(dir.join("paired-subject.json"), json!(receipt).to_string())
            .map_err(|e| format!("record paired subject: {e}"))?;
    }
    Ok(Build {
        bin,
        plugins_block: companions::plugins_block(&plugins.display().to_string(), &pins),
        first_party: Some(first_party),
    })
}

fn verify_pin(label: &str, variable: &str, actual: &str) -> Res<()> {
    let expected =
        std::env::var(variable).map_err(|_| format!("{label}: missing SHA-256 in {variable}"))?;
    if expected != actual {
        return Err(format!("{label}: SHA-256 {actual} differs from {variable}"));
    }
    eprintln!("a2a: {label} SHA-256 {actual}");
    Ok(())
}

/// A booted busbar fronting one registered agent, as an operator sets it up: what a judge is pointed at.
struct Deployed {
    busbar: Proc,
    ports: Ports,
    dir: PathBuf,
    /// The operator steps busbar got wrong (the run goes on: the judge still judges what busbar serves).
    findings: Vec<String>,
    _backend: Proc,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Judge {
    Tck,
    Tck03,
    Acts,
    Compliance,
}

/// Boot busbar (the product, or the harness build with this plane dropped in), register the backend agent that
/// `start` starts (its card signed by a vendor front), connect and approve it over the admin API, and put the
/// credential front (`ports.public`) before it. With `third_party` (a judge that sends a token of its own) the front replaces a credential the
/// caller itself sends (HTTP/1.1) instead of only supplying a missing one.
fn deploy(
    start: &dyn Fn(&Path) -> Res<ReferenceAgent>,
    work: &Path,
    judge: Judge,
) -> Res<Deployed> {
    let dir = work.join("subject");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let third_party = matches!(judge, Judge::Acts | Judge::Compliance);
    let grpc = matches!(judge, Judge::Tck | Judge::Acts);
    let product = std::env::var_os(PRODUCT_BIN).map(PathBuf::from);
    let build = match product_build(product, &dir, grpc)? {
        Some(product) => product,
        None => harness_build(&dir, false)?,
    };
    let bin = build.bin.clone();

    // The backend agent, behind the vendor that signs its card.
    let ReferenceAgent {
        process: backend,
        http_port: sut,
        grpc_port,
    } = start(&dir)?;
    let issuer = sign::Issuer::generate()?;
    let issuer_key = issuer.key_info();
    let vendor = serve_backend(sut, grpc_port, Some(issuer), false)?;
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
    // The operator's admin credential: busbar holds only its digest.
    let operator = sign::random_hex(24)?;
    let operator_sha256 = sha256_hex(operator.as_bytes());

    // The suite-facing front is bound now, so `public_url` names the address the TCK will post to.
    let shim = listener()?;
    let p = Ports {
        data: free_port()?,
        admin: free_port()?,
        public: port_of(&shim)?,
        vendor,
    };
    std::fs::write(dir.join("providers.yaml"), "{}\n").map_err(|e| e.to_string())?;
    // Every documented operator step is taken and judged, but a step busbar gets wrong does not
    // stop the run: the TCK still judges what busbar serves, and the step is reported beside it.
    let mut findings: Vec<String> = Vec::new();
    let mut booted = None;
    let mut refused: Vec<String> = Vec::new();
    for (n, form) in FORMS.iter().copied().enumerate() {
        let name = format!("config-{n}.yaml");
        std::fs::write(
            dir.join(&name),
            config(
                &p,
                &build.plugins_block,
                &key_file,
                &issuer_key,
                &operator_sha256,
                form,
            ),
        )
        .map_err(|e| e.to_string())?;
        let mut cmd = Command::new(&bin);
        cmd.arg("-c")
            .arg(dir.join(&name))
            .arg("--providers")
            .arg(dir.join("providers.yaml"))
            .current_dir(&dir);
        match &build.first_party {
            Some(first_party) => cmd.env("BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY", first_party),
            // The released product is never told to trust a throwaway key, whatever the job exports.
            None => cmd.env_remove("BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY"),
        };
        let log = dir.join(format!("busbar-{n}.log"));
        let mut busbar = Proc::spawn(cmd, "busbar", log.clone())?;
        // Busbar's own card (docs/a2a.md "The three bindings"): public, served once the plane
        // claims its routes. It is the document the TCK starts from.
        let up = wait_until(
            "busbar serving its own agent card",
            90,
            Some(&mut busbar),
            || status(p.data, CARD, None) == 200,
        );
        if up.is_ok() {
            eprintln!(
                "a2a: subject: booted with the registration form {}",
                form.source
            );
            if n > 0 {
                findings.push(format!(
                    "the current registration form ({}) does not boot: {}; judged under {}",
                    FORMS[0].source,
                    refused.first().map_or("", String::as_str),
                    form.source
                ));
            }
            booted = Some(busbar);
            break;
        }
        drop(busbar);
        refused.push(refusal(&log));
    }
    let Some(mut busbar) = booted else {
        return Err(format!(
            "busbar booted under no registration form: {}",
            FORMS
                .iter()
                .zip(&refused)
                .map(|(f, why)| format!("{}: {why}", f.source))
                .collect::<Vec<_>>()
                .join("; ")
        ));
    };
    wait_until(
        "busbar listening on its admin port",
        30,
        Some(&mut busbar),
        || TcpStream::connect((Ipv4Addr::LOCALHOST, p.admin)).is_ok(),
    )?;

    // The audience is derived, never configured (docs/a2a.md "The audience"): `<public_url>/a2a`.
    let canonical = format!("http://127.0.0.1:{}/a2a", p.public);
    let bound = mint(p.admin, &operator, "a2a-conformance-subject", &canonical)?;

    // RFC 9728 metadata: unauthenticated, naming the derived audience.
    match get(p.data, METADATA, None) {
        Ok(r) if r.status == 200 => {
            let named = serde_json::from_slice::<Value>(&r.body)
                .ok()
                .and_then(|v| v.get("resource").and_then(Value::as_str).map(str::to_owned));
            if named.as_deref() != Some(canonical.as_str()) {
                findings.push(format!(
                    "{METADATA} names the resource {named:?}, the audience is {canonical}"
                ));
            }
        }
        Ok(r) => findings.push(format!(
            "{METADATA} answered {} (documented: unauthenticated): {}",
            r.status,
            String::from_utf8_lossy(&r.body)
                .chars()
                .take(300)
                .collect::<String>()
        )),
        Err(e) => findings.push(format!("{METADATA} could not be read: {e}")),
    }

    let direct = format!("/a2a/agents/{AGENT_ID}");
    match promote(p.admin, &operator, &dir) {
        Ok(fingerprint) => {
            eprintln!("a2a: subject: `{AGENT_ID}` approved at fingerprint {fingerprint}");
            let served = wait_until(
                "busbar serving the fronted agent's card",
                120,
                Some(&mut busbar),
                || {
                    get(p.data, &direct, Some(&bound)).is_ok_and(|r| {
                        let body = String::from_utf8_lossy(&r.body);
                        r.status == 200
                            && (body.contains("supportedInterfaces")
                                || body.contains("protocolVersion"))
                    })
                },
            );
            if let Err(why) = served {
                busbar.alive()?;
                let answer = get(p.data, &direct, Some(&bound)).map_or_else(
                    |e| e.to_string(),
                    |r| {
                        format!(
                            "{} {}",
                            r.status,
                            String::from_utf8_lossy(&r.body)
                                .chars()
                                .take(300)
                                .collect::<String>()
                        )
                    },
                );
                findings.push(format!("GET {direct}: {why} (last answer: {answer})"));
            }
            let extended = if third_party {
                Ok(())
            } else {
                read_the_extended_card(p.data, &bound, &[vendor, sut])
            };
            if let Err(why) = extended {
                findings.push(format!("the extended card: {why}"));
            }
        }
        Err(why) => findings.push(format!("connect and approve: {why}")),
    }

    http::serve(
        shim,
        http::Front {
            upstream: p.data,
            grpc_upstream: p.data,
            bearer: Some(bound.clone()),
            card: None,
            corrupt_version: false,
            replace_authorization: third_party,
            acts_grpc: judge == Judge::Acts,
        },
    );
    let admitted = status(p.data, CARD, None);
    wait_until(
        "the credential front reproducing busbar's own answer",
        30,
        Some(&mut busbar),
        || status(p.public, CARD, None) == admitted,
    )?;
    Ok(Deployed {
        busbar,
        ports: p,
        dir,
        findings,
        _backend: backend,
    })
}

fn subject(i: &Instrument, work: &Path, sel: control::Bindings) -> Res<String> {
    let Deployed {
        mut busbar,
        ports: p,
        dir,
        findings,
        _backend,
    } = deploy(
        &|dir| start_sut(i, dir).map(split_reference_ports),
        work,
        Judge::Tck,
    )?;

    // The TCK starts at busbar's own card on the public base (the credential front), over every
    // binding the card offers (JSON-RPC, HTTP+JSON, gRPC). The 1.0 kit runs once at each level:
    // MUST decides the verdict; SHOULD and MAY are published as they are. The raw row (no
    // credential, straight at the data port) is kept beside the proxied one. Every count is the
    // instrument's own. The 0.3 kit is the a2a-0.3 row's (`tck03`), never folded into this verdict.
    let base = format!("http://127.0.0.1:{}", p.public);
    // `BINDINGS=grpc` narrows it to the gRPC binding (control.rs `Bindings`).
    let bindings = sel.tck_transport();
    let mut counts = serde_json::Map::new();
    let raw = run_tck_as(
        i,
        &dir.join("tck-raw"),
        &format!("http://127.0.0.1:{}", p.data),
        &["--transport", bindings, "--level", "must"],
        false,
    );
    counts.insert(
        "v1_0_must_raw_no_credential".to_owned(),
        counted(raw, "MUST"),
    );
    write_counts(&counts);
    let mut must: Option<(i32, Value)> = None;
    for level in ["must", "should", "may"] {
        let run = run_tck_as(
            i,
            &dir.join(format!("tck-{level}")),
            &base,
            &["--transport", bindings, "--level", level],
            level == "must",
        );
        busbar.alive()?;
        counts.insert(
            format!("v1_0_{level}"),
            counted(run.clone(), &level.to_uppercase()),
        );
        write_counts(&counts);
        if level == "must" {
            must = Some(run?);
        }
    }
    if let Some(c) = std::fs::read_to_string(dir.join("tck-must").join("tck.txt"))
        .ok()
        .as_deref()
        .and_then(control::counts)
    {
        let _ = SUBJECT_COUNTS.set(c);
    }
    let (code, report) = must.ok_or("the MUST run did not happen")?;
    let tally = must_tally(&report);
    let failed: Vec<String> = failed_musts(&report)
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    let steps = if findings.is_empty() {
        String::new()
    } else {
        format!("; operator steps busbar got wrong: {}", findings.join("; "))
    };
    if code == 0 && findings.is_empty() {
        return Ok(format!(
            "the 1.0 TCK passed busbar fronting the approved agent: {tally}"
        ));
    }
    Err(format!(
        "the 1.0 TCK exited {code} against busbar; failed MUSTs: {}; {tally}{steps}",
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
    // `BINDINGS` (control.rs `Bindings`): unset is every binding; `grpc` judges only the gRPC binding of a2a and
    // a2a-acts; anything else stops the run here, before any instrument starts.
    let raw_bindings = std::env::var(control::BINDINGS_VAR).ok();
    let sel = match control::bindings(&suite, raw_bindings.as_deref()) {
        Ok(sel) => sel,
        Err(why) => {
            eprintln!("a2a: RED bindings: {why}");
            return ExitCode::from(2);
        }
    };
    if let Some(line) = sel.line(&suite) {
        eprintln!("{line}");
    }
    let work = out.join("work");
    let _ = std::fs::remove_dir_all(&work);
    if let Err(e) = std::fs::create_dir_all(&work) {
        eprintln!("a2a: no work directory at {}: {e}", work.display());
        return ExitCode::from(2);
    }
    let mut legs: Vec<(&str, Res<String>)> = Vec::new();
    let mut third_party = None;
    let mut record = serde_json::Map::new();
    if let Some((l, counts, standard, spec)) = judges::judge(&suite, &work, sel) {
        legs = l;
        write_counts(&counts);
        record = counts;
        third_party = Some((standard, spec));
    } else {
        match Instrument::find() {
            Ok(i) => {
                if suite == "a2a-0.3" {
                    legs = tck03::run(&i, &work, &mut record);
                } else {
                    legs.push(("control", control(&i, &work, sel)));
                    legs.push(("negative-control", negative_control(&i, &work)));
                    legs.push(("subject", subject(&i, &work, sel)));
                    if std::env::var_os(PRODUCT_BIN).is_some() {
                        match write_own_tests(&out, &work) {
                            Ok(count) => {
                                eprintln!("a2a: ok  own-tests: recorded {count} plane unit tests");
                            }
                            Err(why) => {
                                eprintln!("a2a: RED own-tests: {why}");
                            }
                        }
                    }
                }
            }
            Err(why) => {
                legs.push(("instrument", Err(why)));
                legs.push((
                    "subject",
                    Err("not judged: the pinned instrument is unavailable".to_owned()),
                ));
            }
        }
    }
    let mut failed = Vec::new();
    // A red leg that does not decide the verdict (ruling #39.2: the control is control health) is published, in
    // the log, the reason and the report's `controls`, and never fails the subject.
    let mut health = Vec::new();
    for (name, result) in &legs {
        match result {
            Ok(note) => eprintln!("a2a: ok  {name}: {note}"),
            Err(why) if !control::decides(&suite, name) => {
                eprintln!("a2a: RED {name} (control health, not the subject's verdict): {why}");
                health.push(format!("{name}: {why}"));
            }
            Err(why) => {
                eprintln!("a2a: RED {name}: {why}");
                failed.push(format!("{name}: {why}"));
            }
        }
    }
    let pass = failed.is_empty();
    // Which subject was judged is part of the verdict: the two are never described alike.
    let product = std::env::var_os(PRODUCT_BIN).is_some();
    let (subject_was, plan_subject) = if paired_dev_requested() {
        (
            "the paired dev plane and transport on engine-green",
            "engine-green's dev test harness with the plane and gRPC transport pinned by SHA-256",
        )
    } else if product {
        (
            "the assembled product, as released",
            "the assembled product (A2A_CONFORMANCE_PRODUCT_BIN), which carries the plane and uses a separately installed release-sealed transport for the gRPC suites",
        )
    } else {
        (
            "core's published test-harness build with this plane's signed pack dropped in",
            "core's published test-harness build at .busbar-ref (HARNESS-SIGN) with this plane's harness-signed pack dropped in (no allow_unsigned)",
        )
    };
    let reason = if pass {
        match &third_party {
            Some(_) => format!("the judge detected the injected JSON-RPC 1.0 in a passing reference case and passed {subject_was}"),
            None if health.is_empty() => format!("the reference SUT failed exactly its control baseline, the TCK graded the broken peer red with the injected violation named, and passed {subject_was}, fronting the TCK's own SUT agent, on {}", sel.described()),
            None => format!("the TCK graded the broken peer red with the injected violation named, and passed {subject_was}, fronting the TCK's own SUT agent, on {}; control health (not the subject's verdict): {}", sel.described(), health.join("; ")),
        }
    } else {
        failed.extend(health);
        failed.join("; ")
    };
    let controls_held = ["control", "negative-control"].iter().all(|name| {
        legs.iter()
            .any(|(leg, result)| leg == name && result.is_ok())
    });
    let profile03 = suite == "a2a-0.3";
    let armed = !(profile03 || third_party.is_some()) || controls_held;
    let status = if !armed {
        "not-run"
    } else if pass {
        "pass"
    } else {
        "fail"
    };
    let mut verdict = json!({
        "suite": suite,
        "status": status,
        "armed": armed,
        "standard": third_party.as_ref().map_or(if suite == "a2a-0.3" { "Agent2Agent (A2A) protocol, specification v0.3" } else { "Agent2Agent (A2A) protocol, specification v1.0" }, |t| t.0.as_str()),
        "plan": if profile03 { format!("the full pinned 0.3 kit over jsonrpc,rest against its own unmodified reference directly, a JSON-RPC 1.0 corrupting front of that reference, and {plan_subject} through the credential front; only a passing reference case failing on the injected response proves the negative") } else if third_party.is_some() { format!("the pinned third-party A2A judge against its own reference agent, a JSON-RPC 1.0 corrupting front of that reference, and {plan_subject} through the credential front. The negative control requires a passing reference case to fail with evidence of the injected version. The raw no-credential result is kept in counts.json.") } else { format!("a2aproject/a2a-tck (upstream, from the CI image) against {plan_subject}, fronting the TCK's own SUT agent over JSON-RPC, HTTP+JSON and gRPC; control: the same TCK against its own reference SUT must fail exactly the cases of testing/conformance/baselines/a2a-tck-control.json; negative control: the same TCK must grade a JSON-RPC 1.0 peer red") },
        "spec_version": if profile03 { format!("a2a-tck@{TCK03_REF} (A2A 0.3, tag 0.3.0.beta4)") } else { third_party.as_ref().map_or_else(|| format!("a2a-tck@{TCK_REF} (A2A 1.0, tag 1.0.0.alpha3)"), |t| t.1.clone()) },
        "reason": reason,
    });
    // The selection is part of the verdict: a gRPC-only run is never read as one over every binding.
    if let Some(record) = sel.record(&suite) {
        verdict["plan"] = json!(format!(
            "{}. {}=grpc: only the gRPC binding is judged",
            verdict["plan"].as_str().unwrap_or_default(),
            control::BINDINGS_VAR
        ));
        verdict["bindings"] = record;
    }
    let text = serde_json::to_string_pretty(&verdict).unwrap_or_default();
    if let Err(e) = std::fs::write(out.join("verdict.json"), &text) {
        eprintln!("a2a: the verdict could not be written: {e}");
        return ExitCode::from(2);
    }
    println!("{text}");
    // The suite's own counts and both controls, for busbar-conformance gate's row (g5).
    let written = if suite == "a2a" {
        let (control_state, negative) = report::controls(&legs);
        let cases = control::baseline(control::BASELINE_TEXT)
            .ok()
            .map(|b| sel.subset(b).cases.len());
        Some(control::report(
            SUBJECT_COUNTS.get().copied(),
            control_state,
            negative,
            cases,
        ))
    } else {
        // The third-party judges: the judge's own summary, its pin, and the legs that ran.
        judges::pin(&suite).and_then(|pin| report::for_suite(&suite, &pin, &legs, &record))
    };
    if let Some(report) = written {
        let text = serde_json::to_string_pretty(&report).unwrap_or_default();
        if let Err(e) = std::fs::write(out.join("report.json"), text) {
            eprintln!("a2a: the report could not be written: {e}");
            return ExitCode::from(2);
        }
    }
    if status == "pass" {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Lowercase hex of the SHA-256 of `bytes`: the pin a signed pack is dropped in under.
fn sha256_hex(bytes: &[u8]) -> String {
    control::sha256_hex(bytes)
}

/// Parses `cargo test` stdout into `busbar_plane_agents::<path> -> ok`.
fn parse_own_tests(stdout: &str) -> std::collections::BTreeMap<String, bool> {
    let mut results = std::collections::BTreeMap::new();
    for line in stdout.lines() {
        let Some(rest) = line.strip_prefix("test ") else {
            continue;
        };
        let Some((name, outcome)) = rest.split_once(" ... ") else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() || name.bytes().any(|b| b.is_ascii_whitespace()) {
            continue;
        }
        let ok = match outcome.trim() {
            "ok" => true,
            "FAILED" => false,
            _ => continue,
        };
        results.insert(format!("busbar_plane_agents::{name}"), ok);
    }
    results
}

/// Runs the plane's own unit tests against the candidate commit and writes `work/own-tests.tsv`
/// for `busbar-conformance` (`readers::own_tests_at`: first line `# busbar-plane-a2a <sha>`,
/// followed by `<test id>\t<ok|failed>`).
fn write_own_tests(out: &Path, work: &Path) -> Res<usize> {
    let head = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("git rev-parse HEAD failed: {e}"))?;
    let rev = String::from_utf8_lossy(&head.stdout).trim().to_owned();
    if !head.status.success() || rev.len() != 40 || !rev.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "git rev-parse HEAD did not yield a 40-hex commit: {}",
            String::from_utf8_lossy(&head.stderr).trim()
        ));
    }
    let mut cmd = Command::new("cargo");
    cmd.args(["test", "--color", "never"]);
    if let Some(cfg) = out
        .parent()
        .map(|p| p.join("driver-engine.toml"))
        .filter(|p| p.is_file())
    {
        cmd.arg("--config").arg(cfg);
    }
    cmd.args([
        "-p",
        "busbar-plane-agents",
        "--lib",
        "--",
        "--color",
        "never",
    ])
    .stdin(Stdio::null());
    let output = cmd
        .output()
        .map_err(|e| format!("cargo test -p busbar-plane-agents --lib failed to start: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let results = parse_own_tests(&stdout);
    if results.is_empty() {
        return Err(format!(
            "cargo test produced no test lines (status {}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let mut tsv = format!("# busbar-plane-a2a {rev}\n");
    for (id, ok) in &results {
        tsv.push_str(id);
        tsv.push('\t');
        tsv.push_str(if *ok { "ok" } else { "failed" });
        tsv.push('\n');
    }
    let dest = work.join("own-tests.tsv");
    std::fs::write(&dest, tsv).map_err(|e| format!("could not write {}: {e}", dest.display()))?;
    Ok(results.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpStream};

    #[test]
    fn dev_product_checks_both_candidates_and_the_engine_before_boot() {
        const CASE: &str = "A2A_TEST_SUBJECT_DIGEST_CASE";
        if let Ok(case) = std::env::var(CASE) {
            let bin = named("BUSBAR_CONFORMANCE_SUBJECT").expect("fixture engine");
            let dir = bin.with_file_name("subject");
            let result = product_build(Some(bin), &dir, true);
            if case == "valid" {
                let build = result
                    .expect("valid dev artifacts")
                    .expect("product subject");
                assert!(build.first_party.is_some());
                for name in ["busbar-plane-a2a", "busbar-transport-grpc"] {
                    assert_eq!(
                        std::fs::read(dir.join("plugins").join(companions::archive(name)))
                            .expect("staged candidate"),
                        std::fs::read(dir.with_file_name(name)).expect("producer pack")
                    );
                }
            } else {
                let why = result.err().expect("a digest mismatch must refuse the run");
                assert!(why.contains(&case) && why.contains("SHA-256"), "{why}");
            }
            return;
        }
        let root = std::env::temp_dir().join(sign::random_hex(16).expect("fixture identifier"));
        std::fs::create_dir(&root).expect("fixture directory");
        let engine = root.join("engine");
        std::fs::write(&engine, b"engine").expect("engine");
        let plane = "busbar-plane-a2a";
        let grpc = "busbar-transport-grpc";
        let mut cmd = Command::new(std::env::current_exe().expect("test executable"));
        cmd.args([
            "--exact",
            "tests::dev_product_checks_both_candidates_and_the_engine_before_boot",
        ])
        .env("BUSBAR_TEST_HARNESS_BIN", &engine)
        .env("BUSBAR_CONFORMANCE_SUBJECT", &engine)
        .env("BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY", "fixture")
        .env("BUSBAR_CONFORMANCE_SUBJECT_PLUGIN", root.join(plane))
        .env("BUSBAR_CONFORMANCE_SELF_PACK", root.join(plane));
        for repo in std::iter::once(plane).chain(companions::companions(companions::LISTED)) {
            let member = match repo {
                "busbar-plane-a2a" => Some("libbusbar_plane_agents_plugin.so"),
                "busbar-transport-grpc" => Some("libbusbar_transport_grpc_plugin.so"),
                _ => None,
            };
            if let Some(member) = member {
                std::fs::write(root.join(member), repo).expect("fixture library");
                assert!(Command::new("tar")
                    .current_dir(&root)
                    .args(["-czf", repo, member])
                    .status()
                    .expect("fixture pack")
                    .success());
            } else {
                std::fs::write(root.join(repo), repo).expect("fixture companion");
            }
            cmd.env(companions::pack_var(repo), root.join(repo));
        }
        let pins = [
            ("engine", "BUSBAR_CONFORMANCE_SUBJECT_SHA256"),
            (plane, "BUSBAR_CONFORMANCE_SUBJECT_PLUGIN_SHA256"),
            (grpc, "BUSBAR_CONFORMANCE_PACK_BUSBAR_TRANSPORT_GRPC_SHA256"),
        ];
        let mut results = Vec::new();
        let plane_image = "libbusbar_plane_agents_plugin.so";
        let grpc_image = "libbusbar_transport_grpc_plugin.so";
        for case in ["engine", plane, grpc, plane_image, grpc_image, "valid"] {
            for (name, var) in pins {
                let bytes = std::fs::read(root.join(name)).expect("producer bytes");
                cmd.env(
                    var,
                    sha256_hex(if case == name { b"wrong" } else { &bytes }),
                );
            }
            for (repo, image) in [(plane, plane_image), (grpc, grpc_image)] {
                cmd.env(
                    format!("{}_LIBRARY_SHA256", companions::pack_var(repo)),
                    sha256_hex(if case == image {
                        b"wrong"
                    } else {
                        repo.as_bytes()
                    }),
                );
            }
            results.push((case, cmd.env(CASE, case).output().expect("test subprocess")));
        }
        std::fs::remove_dir_all(root).expect("remove fixture");
        for (case, output) in results {
            assert!(
                output.status.success(),
                "{case}: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn grpc_product_stages_and_pins_only_the_supplied_release_transport() {
        let root = std::env::temp_dir().join(sign::random_hex(16).expect("fixture identifier"));
        std::fs::create_dir(&root).expect("fixture directory");
        let bin = root.join("busbar-product");
        std::fs::write(&bin, []).expect("fixture binary");
        let subject = root.join("subject");
        let archive = "busbar-transport-grpc.tar.gz";
        let payload = b"fixture bytes for staging, not a native plugin";
        let pin = sha256_hex(payload);
        let receipt = root.join(format!("{archive}.sha256"));
        std::fs::write(&receipt, format!("{pin}  {archive}\n")).expect("release checksum");
        let build = || product_build(Some(bin.clone()), &subject, true);
        let missing = build().is_err();
        std::fs::write(root.join(archive), b"different bytes").expect("wrong archive");
        let mismatch = build().is_err();
        std::fs::write(root.join(archive), payload).expect("release archive");
        let result = build();
        let staged = std::fs::read(subject.join("plugins").join(archive));
        let json_only = product_build(Some(bin), &subject, false);
        std::fs::remove_dir_all(&root).expect("remove fixture");

        assert!(missing, "a gRPC product ran without its transport archive");
        assert!(
            mismatch,
            "a gRPC product accepted bytes outside the release pin"
        );
        let product = result.expect("stage transport").expect("product build");
        assert!(product.first_party.is_none());
        assert_eq!(staged.expect("staged transport"), payload);
        let expected = companions::plugins_block(
            &subject.join("plugins").display().to_string(),
            &[("busbar-transport-grpc".to_owned(), pin)],
        );
        assert_eq!(product.plugins_block, expected);
        assert!(json_only
            .expect("JSON-only suite")
            .expect("product")
            .plugins_block
            .is_empty());
    }

    #[test]
    fn vendor_front_routes_the_card_and_grpc_to_their_reference_listeners() {
        let port = port_pair().expect("reference port pair");
        let http = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).expect("HTTP listener");
        let grpc = TcpListener::bind((Ipv4Addr::LOCALHOST, port + 1)).expect("gRPC listener");
        let timeout = Some(Duration::from_secs(5));
        let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        let card = format!(
            r#"{{"supportedInterfaces":[{{"protocolBinding":"GRPC","url":"127.0.0.1:{}"}}]}}"#,
            port + 1
        );
        let server = std::thread::spawn(move || {
            let (mut stream, _) = http.accept().expect("card read");
            stream.set_read_timeout(timeout).expect("HTTP timeout");
            let mut request = [0; 4];
            stream.read_exact(&mut request).expect("HTTP verb");
            assert_eq!(&request, b"GET ");
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{card}",
                card.len()
            )
            .expect("card response");
            stream.shutdown(Shutdown::Write).expect("end response");
            let _ = std::io::copy(&mut stream, &mut std::io::sink());
        });
        let front = front_backend(port, None, false).expect("vendor front");
        let card = get(front, CARD, None).expect("fronted card");
        server.join().expect("HTTP listener served the card");
        let body: Value = serde_json::from_slice(&card.body).expect("card JSON");
        assert_eq!(
            body["supportedInterfaces"][0]["url"],
            format!("127.0.0.1:{front}")
        );

        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, front)).expect("front");
        client.write_all(preface).expect("h2 preface");
        // Wait only until the front connects, so a port regression fails within the test deadline.
        grpc.set_nonblocking(true).expect("nonblocking listener");
        let mut received = None;
        wait_until("the dedicated gRPC listener", 5, None, || {
            received = grpc.accept().ok();
            received.is_some()
        })
        .expect("gRPC connection");
        let (mut backend, _) = received.expect("accepted gRPC connection");
        backend.set_read_timeout(timeout).expect("gRPC timeout");
        let mut bytes = [0; 24];
        backend
            .read_exact(&mut bytes)
            .expect("forwarded h2 preface");
        assert_eq!(&bytes, preface);
    }

    #[test]
    fn an_unarmed_03_run_reports_not_run_and_fails_the_job() {
        const CHILD: &str = "A2A_TEST_UNAVAILABLE_03_INSTRUMENT";
        if std::env::var_os(CHILD).is_some() {
            assert_eq!(super::main(), ExitCode::FAILURE);
            return;
        }
        let root = std::env::temp_dir().join(sign::random_hex(16).expect("fixture identifier"));
        let result = Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "tests::an_unarmed_03_run_reports_not_run_and_fails_the_job",
            ])
            .env(CHILD, "1")
            .env_remove("BINDINGS")
            .env("A2A_CONFORMANCE_HOME", root.join("missing-instrument"))
            .env("CONFORMANCE_SUITE", "a2a-0.3")
            .env("CONFORMANCE_OUT", &root)
            .status()
            .expect("run the 0.3 driver with its instrument absent");
        let bytes = std::fs::read(root.join("verdict.json")).expect("driver verdict");
        std::fs::remove_dir_all(root).expect("clean fixture directory");
        assert!(result.success());
        let verdict: Value = serde_json::from_slice(&bytes).expect("valid JSON");
        assert_eq!(verdict["armed"], false);
        assert_eq!(verdict["status"], "not-run");
        assert!(verdict["reason"]
            .as_str()
            .expect("reason")
            .contains("not provisioned"));
    }

    #[test]
    fn parse_own_tests_reads_passed_failed_and_skips_ignored() {
        let sample = "\
running 3 tests
test adversarial_tests::a_foreign_task_and_an_absent_one_read_the_same ... ok
test session::kit_untestable_tests::outbound_agent_calls_always_send_a2a_version_header ... FAILED
test some_mod::skipped_case ... ignored

test result: FAILED. 1 passed; 1 failed; 1 ignored; 0 measured; 0 filtered out
";
        let got = parse_own_tests(sample);
        assert_eq!(got.len(), 2);
        assert_eq!(
            got.get("busbar_plane_agents::adversarial_tests::a_foreign_task_and_an_absent_one_read_the_same"),
            Some(&true)
        );
        assert_eq!(
            got.get("busbar_plane_agents::session::kit_untestable_tests::outbound_agent_calls_always_send_a2a_version_header"),
            Some(&false)
        );
    }
}
