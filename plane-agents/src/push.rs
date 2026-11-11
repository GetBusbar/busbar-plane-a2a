// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Push notification config management and callback relay.
//! Caller webhook URLs and credentials are never sent to the agent: credentials are sealed once in core's held `PUSH_TARGET`,
//! while Busbar registers its own `/a2a/push` callback with a per-task CSPRNG token (storing only its SHA-256).

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::ct_eq;
use busbar_plugin_sdk::plane;
use busbar_plugin_sdk::typed::egress;
use busbar_plugin_sdk::typed::plane::{Answer as Rec, Answers, Sink, Staged};
use serde::Serialize;

use crate::json::Value;
use crate::proto::{Binding, Op, RpcFail};
use crate::wire::OutSink;

use crate::task;

const CHECK: u32 = 1;
const DEST_MAX: usize = 2048;
// ProtoJSON readers also take the proto field names, so an agent would read those spellings too.
const INLINE_KEYS: &[&str] = &[
    "pushNotificationConfig",
    "taskPushNotificationConfig",
    "push_notification_config",
    "task_push_notification_config",
    // A2A 0.3's own ProtoJSON (`a2a.v1`) names the field without `config`.
    "push_notification",
    "pushNotification",
];

pub(crate) const CALLBACK_PATH: &str = "/a2a/push";
pub(crate) const TOKEN_FIELD: &str = "x-a2a-notification-token";
pub(crate) const NONCE_LEN: usize = 32;
const MAC_LEN: usize = 32;
pub(crate) const HELD_MAX: usize = 4096;
const HELD_TTL_NS: u64 = HELD_TTL_S * 1_000_000_000;
const HELD_TTL_S: u64 = 86_400;
const TARGET_CHECK: u32 = 1;
const TARGET_REF_LEN: usize = 32;
pub(crate) const REFUSED_METRIC: u32 = 1;
const WINDOW_NS: u64 = 60_000_000_000;
const WINDOW_PUSHES: u32 = 60;
pub(crate) const RETRY_AFTER: &str = "60";
const BODY_MAX: usize = 64 * 1024;
// Uniform 401 message so invalid tokens never reveal task or registration existence.
const UNADDRESSED: &str =
    "this endpoint is addressed by the push token busbar registered with the agent";

const NOT_INLINE: &str = "a push notification config is not taken inline on a message: busbar never hands a \
     caller's callback or credential to the agent; set it with the push-config verb once the task exists";

pub(crate) fn not_served() -> RpcFail {
    RpcFail::push_not_supported(NOT_INLINE)
}

const URL_PATHS: [&[&str]; 4] = [
    &["url"],
    &["pushNotificationConfig", "url"],
    &["config", "url"],
    &["config", "pushNotificationConfig", "url"],
];

// Inspects duplicate keys in document order so an upstream parser cannot see a config we skipped.
fn first<'a, T>(
    root: &'a Value,
    path: &[&str],
    f: &mut impl FnMut(&'a Value) -> Option<T>,
) -> Option<T> {
    let Some((key, rest)) = path.split_first() else {
        return f(root);
    };
    root.as_object()?
        .iter()
        .filter(|(k, _)| k == key)
        .find_map(|(_, v)| first(v, rest, &mut *f))
}

pub(crate) fn callback<'a>(
    op: Op,
    binding: Binding,
    read: impl FnOnce() -> &'a Result<Value, crate::json::Unread>,
) -> Option<Result<String, RpcFail>> {
    if !matches!(op, Op::PushSet | Op::Send | Op::Stream) {
        return None;
    }
    let root = match read() {
        Ok(root) => root,
        Err(e) => return Some(Err(RpcFail::unread(e))),
    };
    let mount: &[&str] = match binding {
        Binding::JsonRpc | Binding::Grpc => &["params"],
        Binding::Rest => &[],
    };
    let mut set = op == Op::PushSet;
    let mut url_of = |config: &'a Value| {
        set = true;
        URL_PATHS
            .iter()
            .find_map(|path| first(config, path, &mut |v| v.as_str()))
    };
    let url = first(root, mount, &mut |scope| {
        if op == Op::PushSet {
            return url_of(scope);
        }
        first(scope, &["configuration"], &mut |cfg| {
            cfg.as_object()?.iter().find_map(|(key, config)| {
                if config.is_null()
                    || !INLINE_KEYS
                        .iter()
                        .any(|expected| key.eq_ignore_ascii_case(expected))
                {
                    None
                } else {
                    url_of(config)
                }
            })
        })
    });
    if !set {
        return None;
    }
    Some(url.map(str::to_owned).ok_or_else(|| {
        RpcFail::invalid_params("a push notification config must name the `url` busbar is to call")
    }))
}

// Strips path, query, and userinfo before logging or surfacing a URL in error messages.
fn origin(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return "<URL omitted>".to_owned();
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.contains('@') {
        return "<URL omitted>".to_owned();
    }
    format!("{scheme}://{authority}")
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Callback {
    url: String,
    scheme: String,
    host: String,
}

impl fmt::Debug for Callback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Callback")
            .field("origin", &origin(&self.url))
            .finish_non_exhaustive()
    }
}

impl Callback {
    pub(crate) fn read(url: &str) -> Result<Callback, String> {
        if url.len() > DEST_MAX {
            return Err(format!(
                "push callback URL is malformed: exceeds {DEST_MAX} bytes"
            ));
        }
        let malformed = || format!("push callback URL is malformed: `{}`", origin(url));
        if url
            .bytes()
            .any(|b| b.is_ascii_control() || b == b' ' || b == b'\\')
        {
            return Err(malformed());
        }
        let Some((scheme, rest)) = url.split_once("://") else {
            return Err(malformed());
        };
        if scheme.is_empty()
            || !scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return Err(malformed());
        }
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.contains('@') {
            return Err(malformed());
        }
        let host = if authority.starts_with('[') {
            authority
                .find(']')
                .map_or(authority, |end| &authority[..=end])
        } else {
            authority.split(':').next().unwrap_or("")
        };
        if host.is_empty() {
            return Err("push callback URL has no host".to_owned());
        }
        Ok(Callback {
            url: url.to_owned(),
            scheme: scheme.to_ascii_lowercase(),
            host: host.to_ascii_lowercase(),
        })
    }

    pub(crate) fn refusal(&self, verdict: u32) -> Option<String> {
        let host = &self.host;
        let text = match verdict {
            plane::DEST_ALLOWED => return None,
            plane::DEST_NO_HOST => format!(
                "push callback URL is malformed: `{}`",
                origin(&self.url)
            ),
            plane::DEST_SCHEME | plane::DEST_PLAINTEXT => format!(
                "push callback scheme `{}` is refused; a callback carries task metadata off-box and must be \
                 https",
                self.scheme
            ),
            plane::DEST_OBFUSCATED => format!(
                "push callback host `{host}` is an alternate IPv4 encoding, which resolves to an address a \
                 canonical literal check would not see"
            ),
            plane::DEST_UNRESOLVABLE | plane::DEST_NO_ADDRESSES => format!(
                "push callback host `{host}` resolved to no addresses; nothing was checked, so nothing is \
                 allowed"
            ),
            plane::DEST_INTERNAL | plane::DEST_METADATA => format!(
                "push callback resolves to the INTERNAL address {host}; delivering there would lend busbar's \
                 network position to the caller"
            ),
            _ => "the destination judge refused the push callback with an unrecognized verdict".to_owned(),
        };
        Some(text)
    }

    pub(crate) fn url(&self) -> &str {
        &self.url
    }

    // HTTPS is mandatory regardless of core's destination verdict.
    fn https(&self) -> bool {
        self.scheme == "https"
    }

    pub(crate) fn scheme_refused(&self) -> Option<RpcFail> {
        if self.https() {
            return None;
        }
        self.refusal(plane::DEST_SCHEME)
            .map(|text| RpcFail::invalid_params(&text))
    }

    pub(crate) fn refused(&self, verdict: u32) -> Option<RpcFail> {
        self.scheme_refused().or_else(|| {
            self.refusal(verdict)
                .map(|text| RpcFail::invalid_params(&text))
        })
    }

    pub(crate) fn answer(&self, verdict: u32) -> RpcFail {
        self.refused(verdict).unwrap_or_else(not_served)
    }
}

pub(crate) fn judge(out: &mut dyn OutSink, callback: &Callback) -> Result<(), Fail> {
    out.judge(
        CHECK,
        egress::OPEN_WEB,
        plane::JUDGE_RESOLVE | plane::JUDGE_REFUSE_PRIVATE,
        &callback.url,
    )?;
    Ok(())
}

pub(crate) fn verdict_in(bytes: &[u8]) -> Option<u32> {
    Answers::new(bytes)
        .flatten()
        .find_map(|answer| match answer {
            Rec::JudgeAns { check, verdict, .. } if check == CHECK => Some(verdict),
            _ => None,
        })
}

// Returns `None` for non-HTTPS `public_url` so Busbar never registers a plaintext callback.
pub(crate) fn callback_at(public_url: &str) -> Option<String> {
    let (scheme, rest) = public_url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if authority.is_empty() || authority.starts_with(':') {
        return None;
    }
    Some(format!("https://{authority}{CALLBACK_PATH}"))
}

// Intentionally no `Display`/`Clone` and redacted `Debug`; consumed once into core's `PUSH_TARGET`.
#[derive(PartialEq, Eq)]
pub(crate) struct Credential(String);

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credential(<redacted>)")
    }
}

#[derive(Debug, Default)]
pub(crate) struct SetCfg {
    id: Option<String>,
    credential: Option<Credential>,
}

impl SetCfg {
    pub(crate) fn id_or<'a>(&'a self, ours: &'a str) -> &'a str {
        self.id.as_deref().unwrap_or(ours)
    }

    pub(crate) fn take_credential(&mut self) -> Option<Credential> {
        self.credential.take()
    }
}

// Consumes `credential` once so core seals it in the held target and the plane retains nothing.
pub(crate) fn set_target(
    out: &mut dyn OutSink,
    callback: &Callback,
    ours: &str,
    credential: Option<Credential>,
    push_ca: Option<u32>,
) -> Result<(), Fail> {
    let mut nested = Staged::new();
    nested.method("POST")?;
    nested.push_url(&callback.url)?;
    if let Some(handle) = push_ca {
        nested.push_trust(handle)?;
    }
    nested.push_ref(ours)?;
    nested.pair("content-type", b"application/json")?;
    if let Some(credential) = credential {
        nested.pair("authorization", credential.0.as_bytes())?;
    }
    out.push_target(TARGET_CHECK, 0, HELD_TTL_S, &nested)?;
    Ok(())
}

pub(crate) fn delete_target(out: &mut dyn OutSink, ours: &str) -> Result<(), Fail> {
    let mut nested = Staged::new();
    nested.push_ref(ours)?;
    out.push_target(TARGET_CHECK, plane::PT_DELETE, 0, &nested)?;
    Ok(())
}

pub(crate) fn target_answer(bytes: &[u8]) -> Option<String> {
    Answers::new(bytes)
        .flatten()
        .find_map(|answer| match answer {
            Rec::PushTarget {
                check,
                status,
                reference,
            } if check == TARGET_CHECK => Some((status, reference)),
            _ => None,
        })
        .filter(|(status, _)| *status == 0)
        .and_then(|(_, reference)| std::str::from_utf8(reference).ok())
        .filter(|reference| {
            reference.len() == TARGET_REF_LEN
                && reference
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
        .map(str::to_owned)
}

pub(crate) fn error_body(text: &str) -> Vec<u8> {
    #[derive(Serialize)]
    struct Message<'a> {
        message: &'a str,
    }
    #[derive(Serialize)]
    struct Error<'a> {
        error: Message<'a>,
    }
    busbar_plugin_sdk::json::to_vec(&Error {
        error: Message { message: text },
    })
    .unwrap_or_default()
}

pub(crate) fn set_fields(
    binding: Binding,
    read: &Result<Value, crate::json::Unread>,
) -> Result<SetCfg, RpcFail> {
    let root = read.as_ref().map_err(RpcFail::unread)?;
    let scope = match binding {
        Binding::Rest => Some(root),
        Binding::JsonRpc | Binding::Grpc => root.get("params"),
    };
    let config = crate::ir::PushConfig::read(scope)?;
    if let Some(refused) = config.caller_token_refused() {
        return Err(refused);
    }
    Ok(SetCfg {
        id: config.id.map(str::to_owned),
        credential: config.authentication.and_then(|a| {
            a.credentials
                .map(|text| Credential(format!("{} {text}", a.scheme)))
        }),
    })
}

/// A missing selector is supported only by the legacy get operation. Keep malformed and required
/// selectors distinct until the task lookup has established ownership.
pub(crate) fn named_config(
    op: Op,
    v1: bool,
    binding: Binding,
    read: Option<&Value>,
    tail: &str,
    task: Option<&str>,
) -> Option<Result<String, RpcFail>> {
    if !matches!(op, Op::PushGet | Op::PushDelete) {
        return None;
    }
    let invalid =
        || RpcFail::invalid_params("the request must name a nonempty push notification config id");
    if binding == Binding::Rest {
        let path = tail.split_once('?').map_or(tail, |(path, _)| path);
        let id = path
            .rsplit_once("/pushNotificationConfigs/")
            .map(|(_, id)| id)
            .filter(|id| !id.is_empty());
        return Some(id.map(str::to_owned).ok_or_else(invalid));
    }
    let params = read.and_then(|root| root.get("params"));
    let optional = !v1 && op == Op::PushGet;
    let mut child = None;
    let name = params.and_then(|p| p.get("name"));
    if let Some(name) = name {
        let Some(path) = name.as_str().and_then(|name| name.strip_prefix("tasks/")) else {
            return Some(Err(invalid()));
        };
        let (parent, suffix) = path
            .split_once('/')
            .map_or((path, None), |(parent, suffix)| (parent, Some(suffix)));
        if parent.is_empty() || Some(parent) != task {
            return Some(Err(invalid()));
        }
        if let Some(suffix) = suffix {
            child = suffix
                .strip_prefix("pushNotificationConfigs/")
                .filter(|id| !id.is_empty() && !id.contains('/'));
            if child.is_none() {
                return Some(Err(invalid()));
            }
        }
    }
    let canonical_parent = if v1 { "taskId" } else { "id" };
    if let Some(parent) = params.and_then(|p| p.get(canonical_parent)) {
        if parent.as_str() != task {
            return Some(Err(invalid()));
        }
    } else if name.is_none() {
        return Some(Err(invalid()));
    }
    let field = if v1 { "id" } else { "pushNotificationConfigId" };
    if let Some(value) = params.and_then(|p| p.get(field)) {
        let id = value
            .as_str()
            .filter(|id| !id.is_empty() && child.is_none_or(|named| named == *id));
        return Some(id.map(str::to_owned).ok_or_else(invalid));
    }
    match child {
        Some(id) => Some(Ok(id.to_owned())),
        None if optional => None,
        None => Some(Err(invalid())),
    }
}

pub(crate) fn token(far: &str, secret: &[u8; NONCE_LEN]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(far.len() + 1 + 2 * NONCE_LEN);
    out.push_str(far);
    out.push('.');
    for b in secret {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

pub(crate) type Sha256<'a> = &'a dyn Fn(&[u8]) -> Result<[u8; 32], Fail>;

fn held_of(secret: &[u8; NONCE_LEN], sha256: Sha256<'_>) -> Result<[u8; MAC_LEN], Fail> {
    sha256(secret)
}

fn read_token(text: &str) -> Option<(&str, [u8; NONCE_LEN])> {
    let (far, hex) = text.rsplit_once('.')?;
    if far.is_empty() || hex.len() != 2 * NONCE_LEN {
        return None;
    }
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let mut secret = [0; NONCE_LEN];
    for (slot, pair) in secret.iter_mut().zip(hex.as_bytes().as_chunks::<2>().0) {
        *slot = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Some((far, secret))
}

// Accepts either a bare token or a `Bearer <token>` spelling.
fn presented(value: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(value).ok()?.trim();
    let token = match text.split_once(' ') {
        Some((scheme, token)) if scheme.eq_ignore_ascii_case("bearer") => token.trim_start(),
        Some(_) => return None,
        None => text,
    };
    (!token.is_empty()).then_some(token)
}

// Retains each authenticated task's count for the full fixed window even after token revocation.
#[derive(Debug, Default)]
pub(crate) struct Budgets {
    counts: BTreeMap<Arc<str>, u32>,
    starts: VecDeque<(u64, Arc<str>)>,
    latest_ns: u64,
}

#[derive(Debug, PartialEq, Eq)]
enum BudgetRefusal {
    Spent,
    Capacity,
}

impl Budgets {
    // Only advance on valid monotonic samples; zero-stamped tail windows start on the first valid sample.
    fn advance(&mut self, now_ns: u64) -> u64 {
        if now_ns == 0 || now_ns < self.latest_ns {
            return 0;
        }
        self.latest_ns = now_ns;
        while let Some((start, task)) = self.starts.front() {
            if *start == 0 || now_ns.saturating_sub(*start) < WINDOW_NS {
                break;
            }
            self.counts.remove(task);
            self.starts.pop_front();
        }
        for (start, _) in self.starts.iter_mut().rev() {
            if *start != 0 {
                break;
            }
            *start = now_ns;
        }
        now_ns
    }

    fn spend(&mut self, ours: &str, now_ns: u64) -> Result<(), BudgetRefusal> {
        let start = self.advance(now_ns);
        if let Some(count) = self.counts.get_mut(ours) {
            if *count >= WINDOW_PUSHES {
                return Err(BudgetRefusal::Spent);
            }
            *count += 1;
        } else {
            if self.counts.len() >= HELD_MAX {
                return Err(BudgetRefusal::Capacity);
            }
            let task: Arc<str> = ours.into();
            self.starts.push_back((start, Arc::clone(&task)));
            self.counts.insert(task, 1);
        }
        Ok(())
    }
}

pub(crate) struct Reg {
    ours: String,
    context: Option<String>,
    mac: Option<[u8; MAC_LEN]>,
    id: String,
    url: Callback,
    target: Option<String>,
    v1: bool,
    state: Option<&'static str>,
    ended: bool,
    // Monotonic ns; 0 until stamped by the first non-zero clock sample.
    born_ns: u64,
}

impl Reg {
    pub(crate) fn new(
        ours: &str,
        secret: Option<[u8; NONCE_LEN]>,
        set: &SetCfg,
        url: &Callback,
        (v1, state): (bool, Option<&'static str>),
        context: Option<&str>,
        sha256: Sha256<'_>,
    ) -> Result<Reg, Fail> {
        Ok(Reg {
            ours: ours.to_owned(),
            context: context
                .filter(|context| !context.is_empty())
                .map(str::to_owned),
            mac: secret
                .as_ref()
                .map(|secret| held_of(secret, sha256))
                .transpose()?,
            id: set.id.clone().unwrap_or_else(|| ours.to_owned()),
            url: url.clone(),
            target: None,
            v1,
            state,
            ended: false,
            born_ns: 0,
        })
    }

    fn lapsed(&mut self, now_ns: u64) -> bool {
        if now_ns == 0 {
            return false;
        }
        if self.born_ns == 0 {
            self.born_ns = now_ns;
            return false;
        }
        now_ns.saturating_sub(self.born_ns) >= HELD_TTL_NS
    }
}

/// Sets awaiting a caller-scoped lookup share a generation for Busbar's globally minted task id.
#[derive(Clone, Debug, Default)]
pub(crate) struct Lookups {
    tasks: Arc<Mutex<BTreeMap<String, Generation>>>,
}

#[derive(Debug, Default)]
struct Generation {
    version: Arc<()>,
    readers: usize,
}

impl Lookups {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, Generation>> {
        self.tasks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn begin(&self, ours: &str) -> Lookup {
        let mut tasks = self.lock();
        let generation = tasks.entry(ours.to_owned()).or_default();
        generation.readers += 1;
        Lookup {
            lookups: self.clone(),
            ours: ours.to_owned(),
            version: generation.version.clone(),
        }
    }

    pub(crate) fn retire(&self, ours: &str) {
        if let Some(generation) = self.lock().get_mut(ours) {
            generation.version = Arc::new(());
        }
    }

    pub(crate) fn watching(&self, ours: &str) -> bool {
        self.lock().contains_key(ours)
    }
}

/// This watcher does not reserve a task or reveal its existence before the scoped lookup succeeds.
#[derive(Debug)]
pub(crate) struct Lookup {
    lookups: Lookups,
    ours: String,
    version: Arc<()>,
}

impl Drop for Lookup {
    fn drop(&mut self) {
        let mut tasks = self.lookups.lock();
        if let Some(generation) = tasks.get_mut(&self.ours) {
            generation.readers -= 1;
            if generation.readers == 0 {
                tasks.remove(&self.ours);
            }
        }
    }
}

// Per-agent in-memory registrations keyed by upstream task ID (instance-local, lost on restart/reload).
#[derive(Clone, Default)]
pub(crate) struct Book {
    state: Arc<Mutex<BookState>>,
}

#[derive(Default)]
struct BookState {
    held: BTreeMap<String, Reg>,
    pending: BTreeMap<String, Pending>,
}

struct Pending {
    ours: String,
    retired: bool,
    // The newest state seen while the set was in flight; the config it installs starts from it.
    state: Option<&'static str>,
}

impl BookState {
    fn retire(&mut self, lookups: &Lookups, far: &str, ours: &str) {
        lookups.retire(ours);
        if self.held.get(far).is_some_and(|reg| reg.ours == ours) {
            self.held.remove(far);
        }
        if let Some(set) = self.pending.get_mut(far).filter(|set| set.ours == ours) {
            set.retired = true;
        }
    }

    // A set in flight has no registration to move yet, so what is seen meanwhile waits on it.
    fn note_pending(&mut self, far: &str, ours: &str, state: &'static str) {
        if let Some(set) = self
            .pending
            .get_mut(far)
            .filter(|set| set.ours == ours && task::moves(set.state, state))
        {
            set.state = Some(state);
        }
    }

    // Expiry does not end the task or retire lookup generations; an in-flight set may still install.
    fn expire_at(&mut self, far: &str, now_ns: u64) {
        if self.held.get_mut(far).is_some_and(|reg| reg.lapsed(now_ns)) {
            self.held.remove(far);
        }
    }
}

impl fmt::Debug for Book {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Book").field("held", &self.len()).finish()
    }
}

// Releases the pending slot on drop if the set request is cancelled mid-flight.
#[derive(Debug)]
pub(crate) struct Reservation {
    book: Book,
    far: String,
}

impl Reservation {
    // Caller must hold `push_installs` and sweep expired registrations before checking `at_capacity`.
    pub(crate) fn hold(&self, mut reg: Reg, at_capacity: bool, now_ns: u64) -> Result<(), RpcFail> {
        reg.born_ns = now_ns;
        let mut state = self.book.lock();
        let Some(set) = state
            .pending
            .get(&self.far)
            .filter(|set| !set.retired && set.ours == reg.ours)
        else {
            return Err(task_ended());
        };
        let observed = set.state;
        if let Some(old) = state.held.get(&self.far).filter(|old| old.ours == reg.ours) {
            // Preserve state/context observed while preparing the replacement config.
            reg.state = old.state.or(reg.state);
            if reg.context.is_none() {
                reg.context.clone_from(&old.context);
            }
        } else if at_capacity {
            return Err(RpcFail::refused(
                503,
                "this instance holds as many push notification configs as it may (4096); try again once a task \
                 has ended",
            ));
        }
        reg.state = observed.or(reg.state);
        state.held.insert(self.far.clone(), reg);
        Ok(())
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.book.lock().pending.remove(&self.far);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct View {
    pub(crate) id: String,
    pub(crate) url: String,
}

impl Book {
    fn lock(&self) -> MutexGuard<'_, BookState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn len(&self) -> usize {
        self.lock().held.len()
    }

    pub(crate) fn expire(&self, now_ns: u64) {
        self.lock().held.retain(|_, reg| !reg.lapsed(now_ns));
    }

    pub(crate) fn expire_at(&self, far: &str, now_ns: u64) {
        self.lock().expire_at(far, now_ns);
    }

    pub(crate) fn is_idle(&self) -> bool {
        let state = self.lock();
        state.held.is_empty() && state.pending.is_empty()
    }

    pub(crate) fn reserve(&self, far: &str, lookup: &Lookup) -> Result<Reservation, RpcFail> {
        let mut state = self.lock();
        // Lock ordering: both retirement and reservation lock the agent book before `lookups`.
        if !lookup
            .lookups
            .lock()
            .get(&lookup.ours)
            .is_some_and(|generation| Arc::ptr_eq(&generation.version, &lookup.version))
        {
            return Err(task_ended());
        }
        if state.pending.contains_key(far)
            || state
                .held
                .get(far)
                .is_some_and(|reg| reg.ours != lookup.ours)
        {
            return Err(RpcFail::refused(
                503,
                "a push notification config cannot be set for this task right now; try again later",
            ));
        }
        state.pending.insert(
            far.to_owned(),
            Pending {
                ours: lookup.ours.clone(),
                retired: false,
                state: None,
            },
        );
        Ok(Reservation {
            book: self.clone(),
            far: far.to_owned(),
        })
    }

    pub(crate) fn view(&self, far: &str, ours: &str) -> Option<View> {
        self.lock()
            .held
            .get(far)
            .filter(|reg| reg.ours == ours && !reg.ended)
            .map(|reg| View {
                id: reg.id.clone(),
                url: reg.url.url.clone(),
            })
    }

    #[cfg(test)]
    pub(crate) fn held_mac(&self, far: &str) -> Option<[u8; MAC_LEN]> {
        self.lock().held.get(far).and_then(|reg| reg.mac)
    }

    pub(crate) fn delete(
        &self,
        far: &str,
        ours: &str,
        named: Option<&str>,
    ) -> Result<bool, RpcFail> {
        let mut state = self.lock();
        if state.pending.get(far).is_some_and(|set| set.ours == ours) {
            return Err(set_in_progress());
        }
        let matches = state
            .held
            .get(far)
            .is_some_and(|reg| reg.ours == ours && named.is_none_or(|id| reg.id == id));
        if matches {
            state.held.remove(far);
        }
        Ok(matches)
    }

    // Attaches core's target reference, or drops the registration if core refused it.
    pub(crate) fn targeted(&self, far: &str, ours: &str, reference: Option<String>) -> bool {
        let mut state = self.lock();
        if !state.held.get(far).is_some_and(|reg| reg.ours == ours) {
            return false;
        }
        match reference {
            Some(reference) => {
                if let Some(reg) = state.held.get_mut(far) {
                    reg.target = Some(reference);
                }
                true
            }
            None => {
                state.held.remove(far);
                false
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn observe(&self, lookups: &Lookups, far: &str, ours: &str, state: &'static str) {
        self.observe_at(lookups, far, ours, state, 0);
    }

    pub(crate) fn observe_at(
        &self,
        lookups: &Lookups,
        far: &str,
        ours: &str,
        state: &'static str,
        now_ns: u64,
    ) {
        const TERMINAL_GRACE_NS: u64 = 300 * 1_000_000_000;
        let mut book = self.lock();
        if task::is_terminal(state) {
            lookups.retire(ours);
            if let Some(set) = book.pending.get_mut(far).filter(|set| set.ours == ours) {
                set.retired = true;
            }
            if now_ns == 0 {
                if book.held.get(far).is_some_and(|reg| reg.ours == ours) {
                    book.held.remove(far);
                }
            } else if let Some(reg) = book.held.get_mut(far).filter(|reg| reg.ours == ours) {
                reg.ended = true;
                reg.born_ns = now_ns.saturating_sub(HELD_TTL_NS.saturating_sub(TERMINAL_GRACE_NS));
            }
            return;
        }
        book.note_pending(far, ours, state);
    }
}

pub(crate) fn task_ended() -> RpcFail {
    RpcFail::invalid_params("the task has ended: no push notification can follow it")
}

fn set_in_progress() -> RpcFail {
    RpcFail::refused(
        503,
        "a push notification config is being set for this task; try again when it finishes",
    )
}

#[derive(Debug)]
pub(crate) enum Inbound {
    Refused {
        status: u16,
        text: &'static str,
        retry_after: bool,
    },
    Taken(Option<Onward>),
}

impl Inbound {
    const fn refused(status: u16, text: &'static str) -> Inbound {
        Inbound::Refused {
            status,
            text,
            retry_after: false,
        }
    }
}

// Admission order: constant-time token MAC -> per-task budget (429/503) -> body size (413) -> JSON (400) -> state transition.
pub(crate) fn inbound<'b>(
    books: impl Iterator<Item = &'b Book>,
    lookups: &Lookups,
    budgets: &Mutex<Budgets>,
    token: Option<&[u8]>,
    body: &[u8],
    (now_ns, now_s): (u64, u64),
    sha256: Sha256<'_>,
) -> Inbound {
    let Some((far, secret)) = token.and_then(presented).and_then(read_token) else {
        return Inbound::refused(401, UNADDRESSED);
    };
    let Ok(mac) = held_of(&secret, sha256) else {
        return Inbound::refused(503, "the callback endpoint could not hash the token");
    };
    for book in books {
        let mut registrations = book.lock();
        registrations.expire_at(far, now_ns);
        let Some(reg) = registrations
            .held
            .get_mut(far)
            .filter(|reg| reg.mac.as_ref().is_some_and(|m| ct_eq(m, &mac)))
        else {
            continue;
        };
        if let Err(refusal) = budgets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .spend(&reg.ours, now_ns)
        {
            let (status, text) = match refusal {
                BudgetRefusal::Spent => (
                    429,
                    "this task's push budget is spent: at most 60 pushes in each 60-second window",
                ),
                BudgetRefusal::Capacity => (
                    503,
                    "this instance is tracking 4096 active push windows; retry after a window expires",
                ),
            };
            return Inbound::Refused {
                status,
                text,
                retry_after: true,
            };
        }
        if body.len() > BODY_MAX {
            return Inbound::refused(413, "a push body is at most 64 KiB");
        }
        let Ok(root) = crate::json::parse(body) else {
            return Inbound::refused(400, "a push body is one JSON value");
        };
        let seen = task::seen(&root);
        // Ignore pushes naming a different task than the token's.
        let Some(state) = seen
            .state
            .filter(|_| seen.id.as_deref().is_none_or(|id| id == far))
        else {
            return Inbound::Taken(None);
        };
        if !task::moves(reg.state, state) {
            return Inbound::Taken(None);
        }
        reg.state = Some(state);
        let onward = Onward {
            url: reg.url.clone(),
            target: reg.target.clone(),
            ours: reg.ours.clone(),
            context: reg.context.clone(),
            state,
            v1: reg.v1,
            at_s: now_s,
        };
        if task::is_terminal(state) {
            registrations.retire(lookups, far, &onward.ours);
        } else {
            registrations.note_pending(far, &onward.ours, state);
        }
        return Inbound::Taken(Some(onward));
    }
    Inbound::refused(401, UNADDRESSED)
}

pub(crate) struct Onward {
    context: Option<String>,
    url: Callback,
    target: Option<String>,
    ours: String,
    state: &'static str,
    v1: bool,
    at_s: u64,
}

impl fmt::Debug for Onward {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Onward")
            .field("url", &self.url)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

fn rfc3339(secs: u64) -> String {
    let (days, rem) = (secs / 86_400, secs % 86_400);
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem / 60 % 60,
        rem % 60
    )
}

impl Onward {
    pub(crate) fn callback(&self) -> &Callback {
        &self.url
    }

    pub(crate) fn targeted(&self) -> bool {
        self.target.is_some()
    }

    // Emits a held `PUSH` (`PUSH_REF` + body only; no URL/headers/credentials) because `/a2a/push` is an anonymous DATA unit.
    pub(crate) fn put(&self, out: &mut dyn OutSink) -> Result<(), Fail> {
        #[derive(Serialize)]
        struct Status<'a> {
            state: &'a str,
            timestamp: &'a str,
        }
        #[derive(Serialize)]
        struct TaskV1<'a> {
            id: &'a str,
            status: Status<'a>,
        }
        #[derive(Serialize)]
        struct StreamV1<'a> {
            task: TaskV1<'a>,
        }
        #[derive(Serialize)]
        struct TaskV03<'a> {
            id: &'a str,
            #[serde(rename = "contextId")]
            context: &'a str,
            kind: &'static str,
            status: Status<'a>,
        }
        let Some(target) = self.target.as_deref() else {
            return Ok(());
        };
        let timestamp = rfc3339(self.at_s);
        let body = if self.v1 {
            busbar_plugin_sdk::json::to_vec(&StreamV1 {
                task: TaskV1 {
                    id: &self.ours,
                    status: Status {
                        state: task::v1_state(Some(self.state)),
                        timestamp: &timestamp,
                    },
                },
            })
        } else {
            busbar_plugin_sdk::json::to_vec(&TaskV03 {
                id: &self.ours,
                // Records predating context storage use the caller's task as its own context.
                context: self.context.as_deref().unwrap_or(&self.ours),
                kind: "task",
                status: Status {
                    state: self.state,
                    timestamp: &timestamp,
                },
            })
        }
        .map_err(|_| Fail::unsupported())?;
        let mut nested = Staged::new();
        nested.push_ref(&format!("{target}.{}", self.ours))?;
        nested.body(&body)?;
        out.push(0, &nested)?;
        Ok(())
    }
}

pub(crate) use crate::ir::WirePush as Shown;

#[derive(Serialize)]
#[serde(untagged)]
pub(crate) enum Answer<'a> {
    One(Shown<'a>),
    ListV1 { configs: Vec<Shown<'a>> },
    ListV03(Vec<Shown<'a>>),
    DeletedV1 {},
    DeletedV03(Option<()>),
}

pub(crate) fn render(answer: &Answer<'_>, rpc_id: Option<&Value>) -> Vec<u8> {
    #[derive(Serialize)]
    struct Rpc<'a> {
        jsonrpc: &'static str,
        id: &'a Value,
        result: &'a Answer<'a>,
    }
    let rendered = match rpc_id {
        Some(id) => busbar_plugin_sdk::json::to_vec(&Rpc {
            jsonrpc: "2.0",
            id,
            result: answer,
        }),
        None => busbar_plugin_sdk::json::to_vec(answer),
    };
    rendered.unwrap_or_default()
}

#[cfg(test)]
mod budget_tests {
    use super::{
        inbound, token, Book, BudgetRefusal, Budgets, Callback, Inbound, Lookups, Mutex, Reg,
        SetCfg, HELD_MAX, NONCE_LEN, WINDOW_NS, WINDOW_PUSHES,
    };

    fn reference_sha256(bytes: &[u8]) -> Result<[u8; 32], busbar_plugin_sdk::fail::Fail> {
        let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
        Ok(digest.as_ref().try_into().expect("a SHA-256 is 32 bytes"))
    }

    #[test]
    fn delete_and_reinstall_preserve_the_task_window() {
        let book = Book::default();
        let lookups = Lookups::default();
        let budgets = Mutex::default();
        let url = Callback::read("https://example.org/hook").expect("callback");
        let register = |mac| {
            let lookup = lookups.begin("ours");
            let reservation = book.reserve("far", &lookup).expect("reserved");
            let reg = Reg::new(
                "ours",
                Some(mac),
                &SetCfg::default(),
                &url,
                (false, None),
                None,
                &reference_sha256,
            )
            .expect("hashed");
            reservation.hold(reg, false, 0).expect("installed");
            format!("Bearer {}", token("far", &mac))
        };
        let send = |bearer: &str, now_ns| {
            inbound(
                std::iter::once(&book),
                &lookups,
                &budgets,
                Some(bearer.as_bytes()),
                b"{}",
                (now_ns, 0),
                &reference_sha256,
            )
        };
        let first = register([1; NONCE_LEN]);
        assert!(matches!(send(&first, 0), Inbound::Taken(None)));
        for _ in 1..WINDOW_PUSHES {
            assert!(matches!(send(&first, WINDOW_NS), Inbound::Taken(None)));
        }
        let replacement = register([2; NONCE_LEN]);
        assert!(matches!(
            send(&replacement, WINDOW_NS),
            Inbound::Refused { status: 429, .. }
        ));
        assert!(book.delete("far", "ours", None).expect("deleted"));
        let next = register([3; NONCE_LEN]);
        assert!(matches!(
            send(&replacement, WINDOW_NS),
            Inbound::Refused { status: 401, .. }
        ));
        for earlier in [0, WINDOW_NS - 1, 2 * WINDOW_NS - 1] {
            assert!(matches!(
                send(&next, earlier),
                Inbound::Refused {
                    status: 429,
                    retry_after: true,
                    ..
                }
            ));
        }
        assert!(matches!(send(&next, 2 * WINDOW_NS), Inbound::Taken(None)));
    }

    #[test]
    fn full_instance_preserves_active_windows_until_their_monotonic_expiry() {
        let mut budgets = Budgets::default();
        for n in 0..HELD_MAX {
            budgets.spend(&n.to_string(), 0).expect("space");
        }
        for now in [0, WINDOW_NS, WINDOW_NS - 1, 2 * WINDOW_NS - 1] {
            assert_eq!(budgets.spend("new", now), Err(BudgetRefusal::Capacity));
            assert!(budgets.spend("0", now).is_ok());
            assert_eq!(budgets.counts.len(), HELD_MAX);
        }
        budgets.spend("new", 2 * WINDOW_NS).expect("expired slots");
        assert_eq!(budgets.counts.len(), 1);
        assert_eq!(budgets.starts.len(), 1);
    }
}
