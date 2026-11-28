// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Push notifications (docs/a2a.md "Push notifications"; IF 8.6 `dest.judge` mapping row, round 16; 12.9;
//! C-A2A-PUSH-URL).
//!
//! A push config names a URL busbar is to call and, often, the credential to call it with. The plane never hands
//! either to the agent: a request that carries one is never relayed. The plane reads the URL itself (scheme,
//! userinfo, host), then asks core to judge it (JUDGE with OPEN_WEB, JUDGE_RESOLVE | JUDGE_REFUSE_PRIVATE). A
//! callback that is not `https` is refused by its scheme whatever the verdict (no setting relaxes it), and a
//! refused verdict is answered in that verdict's own words.
//!
//! A callback the set verb registers is stated to core as a held PUSH target (INTERFACE-MOVE row 9,
//! DATA-PUSH-HELD-TARGET): one PUSH_TARGET SET from the verified caller's session, naming the caller's URL, the
//! task (busbar's own id) and the headers every delivery presents, the caller's credential among them. Core judges
//! the address, seals the headers, binds the target to the verified subject, the instance and the task, and
//! answers one reference ([`target_answer`]). The caller's credential is handed to core there, once, and is held
//! by the plane nowhere: this instance's [`Book`] keeps, for the task's agent, the config's id and URL (what the
//! read verbs answer), the target's reference and the token's hash, until the task ends, the config is deleted
//! (and its target with it, PT_DELETE) or [`HELD_TTL_NS`] (24 hours) pass. Busbar registers its OWN callback with
//! the agent, `<public_url>/a2a/push`, under a per-task token ([`token`]) in the config's own `token` member: 256
//! bits from the host's CSPRNG, as 64 lower-case hex digits after the agent's task id. Nothing is signed: core is
//! asked for no signature. The plane holds only the secret's SHA-256, and a replacement registration rotates it.
//! When the agent pushes an event to that endpoint ([`inbound`]) it presents the token in
//! `X-A2A-Notification-Token`; the presented secret's SHA-256 is compared in constant time with the hash held for
//! that one task. The push is bounded (a fixed 60-second window of 60, 64 KiB), the reported state goes through
//! the transition rule, and a move is delivered onward ([`Onward`]): judged again by core, then one held PUSH
//! naming the target's reference and the task, and a body composed from busbar's own ids, never from the pushed
//! body. That push carries no address, method or header (the callback is a DATA unit, the anonymous caller: core
//! refuses an addressed push there, BUSBAR-7120). Core resolves the reference, dials the address the verified
//! caller set through its guard (judging every connection again) with the headers it sealed, retries and drops
//! it; the plane opens no socket and states each event once.
//!
//! A config set inline on a message (`configuration.pushNotificationConfig`) is never taken: a message carrying
//! one is never relayed, and the caller is told to set it with the push-config verb once the task exists.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::ct_eq;
use busbar_plugin_sdk::need::egress;
use busbar_plugin_sdk::plane::{self, tag, JudgeAns, JudgeRec, PushAns, PushRec, PushTargetRec};
use busbar_plugin_sdk::records::{tag as generic, Records, Reply, U32Rec, Writer};
use serde::Serialize;
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

use crate::proto::{Binding, Op, RpcFail};

use crate::task;

/// The JUDGE check number of a callback (one per request).
const CHECK: u32 = 1;
/// The longest destination text core judges (IF 8.6 JudgeRec: longer is DEST_NO_HOST).
const DEST_MAX: usize = 2048;
/// The members of a message's `configuration` that set a push callback (v0.3 and v1.0 spellings).
const INLINE_KEYS: &[&str] = &["pushNotificationConfig", "taskPushNotificationConfig"];

/// Busbar's own callback endpoint under `public_url`'s origin (the plane's [`crate::route::PUSH_IN`] route).
pub(crate) const CALLBACK_PATH: &str = "/a2a/push";
/// The head field an agent presents busbar's per-task token in at [`CALLBACK_PATH`]: A2A's own notification-token
/// field, which no auth kind carries (stated in [`crate::HEAD_READ`] so core lends it; `authorization` never is).
pub(crate) const TOKEN_FIELD: &str = "x-a2a-notification-token";
/// The bytes of a token's secret: 256 bits drawn from the host's CSPRNG per registration (docs/a2a.md: 64
/// lower-case hex digits after the agent's task id).
pub(crate) const NONCE_LEN: usize = 32;
/// The bytes the plane holds per token: the SHA-256 of its secret.
const MAC_LEN: usize = 32;
/// The most registrations one instance holds (docs/a2a.md: at most 4096 tokens per instance).
pub(crate) const HELD_MAX: usize = 4096;
/// How long a registration lives after its set whatever its task does (docs/a2a.md: 24 hours on the instance's
/// monotonic clock): a task that never reaches a terminal state keeps neither its token nor its slot forever.
const HELD_TTL_NS: u64 = HELD_TTL_S * 1_000_000_000;
/// The same bound in seconds: the `ttl_s` of the held PUSH target a set states, so core forgets the target when the
/// plane forgets the registration (core clamps it to its own ceiling).
const HELD_TTL_S: u64 = 86_400;
/// The check number of a set's PUSH_TARGET: core's P_PUSH answer to it echoes it ([`target_answer`]).
const TARGET_CHECK: u32 = 1;
/// The length of a held target's reference: 32 lower-case hex digits (128 bits from core's generator).
const TARGET_REF_LEN: usize = 32;
/// The plane's counter of refused pushes at [`CALLBACK_PATH`] (every 401): `push_callbacks_refused_total`, with no
/// label, so an operator sees refusals while no token, secret or hash is ever stated.
pub(crate) const REFUSED_METRIC: u32 = 1;
/// A task's push budget: at most [`WINDOW_PUSHES`] in each fixed window of 60 seconds (docs/a2a.md).
const WINDOW_NS: u64 = 60_000_000_000;
const WINDOW_PUSHES: u32 = 60;
/// The `Retry-After` of a spent budget: the window (docs/a2a.md).
pub(crate) const RETRY_AFTER: &str = "60";
/// The largest pushed body taken (docs/a2a.md: 64 KiB).
const BODY_MAX: usize = 64 * 1024;
/// The one sentence of every 401 at the callback endpoint (docs/a2a.md): existence is never revealed.
const UNADDRESSED: &str =
    "this endpoint is addressed by the push token busbar registered with the agent";

/// Why a config set inline on a message is not taken, whatever the judge says.
const NOT_INLINE: &str = "a push notification config is not taken inline on a message: busbar never hands a \
     caller's callback or credential to the agent; set it with the push-config verb once the task exists";

/// PushNotificationNotSupported (-32003), the answer to a config set inline that the judge does not refuse.
pub(crate) fn not_served() -> RpcFail {
    RpcFail::push_not_supported(NOT_INLINE)
}

/// Where a push config carries its url, flat or nested.
const URL_PATHS: [&[&str]; 4] = [
    &["url"],
    &["pushNotificationConfig", "url"],
    &["config", "url"],
    &["config", "pushNotificationConfig", "url"],
];

/// The first answer `f` gives for a value at `path` under `root`, in document order, duplicate members
/// included: a parser that keeps the last duplicate must not see a config this one missed.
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

/// The callback URL a request sets, `read` giving its body as read (asked only of a request that can set one):
/// None when it sets no push config; `Some(Err)` for a body the plane cannot read or a config that names no url
/// (refused, never relayed for the agent to read differently).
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
    // The set verb's params (or body) are the config; a message carries one inline.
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
        INLINE_KEYS.iter().find_map(|key| {
            first(scope, &["configuration", *key], &mut |config| {
                if config.is_null() {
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

/// `url` as a log line, an error text or a debug print may repeat it: its origin (scheme and authority) only. A
/// path or a query may carry a secret; a userinfo or no origin at all is named by nothing.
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

/// A callback URL the plane has read: the text core judges, and the scheme and host its refusals name.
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
    /// The plane's own read before core judges (IF 8.6: "after its own scheme/userinfo parse").
    ///
    /// # Errors
    /// The refusal text: a URL with a userinfo, no scheme, no host, a control byte, a space or a backslash, or
    /// longer than core judges.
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

    /// The refusal for core's `verdict`, in today's words; None for DEST_ALLOWED.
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

    /// The URL as the caller wrote it.
    pub(crate) fn url(&self) -> &str {
        &self.url
    }

    /// Whether busbar may deliver to it at all: an `https` callback. Any other scheme is refused before its host
    /// is judged, whatever core's verdict, and no setting relaxes it.
    fn https(&self) -> bool {
        self.scheme == "https"
    }

    /// The local refusal for a disallowed callback scheme, before any destination judgment.
    pub(crate) fn scheme_refused(&self) -> Option<RpcFail> {
        if self.https() {
            return None;
        }
        self.refusal(plane::DEST_SCHEME)
            .map(|text| RpcFail::invalid_params(&text))
    }

    /// Why a callback is refused once core has answered `verdict`. Its scheme remains mandatory.
    pub(crate) fn refused(&self, verdict: u32) -> Option<RpcFail> {
        self.scheme_refused().or_else(|| {
            self.refusal(verdict)
                .map(|text| RpcFail::invalid_params(&text))
        })
    }

    /// The answer to a config set inline on a message once core has answered: the refusal, or
    /// PushNotificationNotSupported (an inline config is never taken).
    pub(crate) fn answer(&self, verdict: u32) -> RpcFail {
        self.refused(verdict).unwrap_or_else(not_served)
    }
}

/// Ask core to judge `callback` (IF 8.6 JUDGE: OPEN_WEB, JUDGE_RESOLVE | JUDGE_REFUSE_PRIVATE, the URL as text).
pub(crate) fn judge<W: Writer>(out: &mut W, callback: &Callback) -> Result<(), Fail> {
    out.put_pod_tail(
        tag::JUDGE,
        &JudgeRec {
            check: CHECK,
            class: egress::OPEN_WEB,
            flags: plane::JUDGE_RESOLVE | plane::JUDGE_REFUSE_PRIVATE,
            _r: 0,
        },
        callback.url.as_bytes(),
    )?;
    Ok(())
}

/// Core's verdict on the callback (P_JUDGED), or None when its answer holds none.
pub(crate) fn verdict_in(bytes: &[u8]) -> Option<u32> {
    Records::new(bytes)
        .flatten()
        .filter(|rec| rec.tag == tag::JUDGE_ANS)
        .filter_map(|rec| rec.pod::<JudgeAns>().ok())
        .find(|ans| ans.check == CHECK)
        .map(|ans| ans.verdict)
}

/// Busbar's own callback URL for `public_url`: its origin (scheme and authority, any userinfo dropped) and
/// [`CALLBACK_PATH`]. None unless `public_url` is an absolute `https` URL with a host: busbar registers no
/// callback an agent would reach in plain text.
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

/// The caller's credential for its webhook, as the `Authorization` value its deliveries present
/// (`<scheme> <credentials>`). It is handed to core once, in the set's PUSH_TARGET ([`set_target`]), and then
/// dropped: the plane holds it in no registration and states it in no push. It has no `Display` and no `Clone`,
/// its `Debug` is redacted, and it reaches no log line, error text, push record or agent.
#[derive(PartialEq, Eq)]
pub(crate) struct Credential(String);

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credential(<redacted>)")
    }
}

/// What a set verb names besides its url: the config's own id and the caller's credential (taken out once, for
/// the set's PUSH_TARGET: [`SetCfg::take_credential`]).
#[derive(Debug, Default)]
pub(crate) struct SetCfg {
    id: Option<String>,
    credential: Option<Credential>,
}

impl SetCfg {
    /// The config's id: the one the caller named, else busbar's task id `ours` (A2A's default).
    pub(crate) fn id_or<'a>(&'a self, ours: &'a str) -> &'a str {
        self.id.as_deref().unwrap_or(ours)
    }

    /// The caller's credential, taken out of the set: what the set's PUSH_TARGET hands to core, after which the
    /// set holds none.
    pub(crate) fn take_credential(&mut self) -> Option<Credential> {
        self.credential.take()
    }
}

/// The held PUSH target a set states for busbar's task `ours` (INTERFACE-MOVE row 9): PUSH_TARGET SET from the
/// verified caller's session, nested H_METHOD POST, PUSH_URL (the caller's callback as judged), PUSH_TRUST (the
/// operator CA `push_ca`, when configured), PUSH_REF (the task), then the headers every delivery presents: the
/// JSON content type and the caller's `credential` as `Authorization`. Core seals the headers, binds the target
/// to the verified subject, the instance and the task, and answers its reference in P_PUSH ([`target_answer`]).
/// The credential is consumed here: nothing of it stays with the plane.
///
/// # Errors
/// The record does not fit.
pub(crate) fn set_target<W: Writer>(
    out: &mut W,
    callback: &Callback,
    ours: &str,
    credential: Option<Credential>,
    push_ca: Option<u32>,
) -> Result<(), Fail> {
    let mut nested = Reply::new();
    nested.put_text(generic::H_METHOD, "POST")?;
    nested.put_text(tag::PUSH_URL, &callback.url)?;
    if let Some(handle) = push_ca {
        nested.put_pod(
            tag::PUSH_TRUST,
            &U32Rec {
                value: handle,
                _r: 0,
            },
        )?;
    }
    nested.put_text(tag::PUSH_REF, ours)?;
    nested.put_pair(generic::PAIR, "content-type", b"application/json")?;
    if let Some(credential) = credential {
        nested.put_pair(generic::PAIR, "authorization", credential.0.as_bytes())?;
    }
    out.put_pod_tail(
        tag::PUSH_TARGET,
        &PushTargetRec {
            check: TARGET_CHECK,
            flags: 0,
            ttl_s: HELD_TTL_S,
        },
        nested.as_bytes(),
    )?;
    Ok(())
}

/// The delete of busbar's task `ours`'s held PUSH target, where A2A deletes the config: PUSH_TARGET PT_DELETE,
/// nested PUSH_REF (the task) alone.
///
/// # Errors
/// The record does not fit.
pub(crate) fn delete_target<W: Writer>(out: &mut W, ours: &str) -> Result<(), Fail> {
    let mut nested = Reply::new();
    nested.put_text(tag::PUSH_REF, ours)?;
    out.put_pod_tail(
        tag::PUSH_TARGET,
        &PushTargetRec {
            check: TARGET_CHECK,
            flags: plane::PT_DELETE,
            ttl_s: 0,
        },
        nested.as_bytes(),
    )?;
    Ok(())
}

/// Core's answer (P_PUSH) to a set's PUSH_TARGET: the target's reference when it is held (status 0, 32 lower-case
/// hex digits); None when core refused it, answered something else, or did not answer it.
pub(crate) fn target_answer(bytes: &[u8]) -> Option<String> {
    Records::new(bytes)
        .flatten()
        .filter(|rec| rec.tag == tag::PUSH_TARGET)
        .filter_map(|rec| rec.pod_tail::<PushAns>().ok())
        .find(|(ans, _)| ans.check == TARGET_CHECK)
        .filter(|(ans, _)| ans.status == 0)
        .and_then(|(_, reference)| std::str::from_utf8(reference).ok())
        .filter(|reference| {
            reference.len() == TARGET_REF_LEN
                && reference
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
        .map(str::to_owned)
}

/// `{"error":{"message":…}}`, the callback endpoint's refusal body (not a JSON-RPC error).
pub(crate) fn error_body(text: &str) -> Vec<u8> {
    #[derive(Serialize)]
    struct Message<'a> {
        message: &'a str,
    }
    #[derive(Serialize)]
    struct Error<'a> {
        error: Message<'a>,
    }
    sonic_rs::to_vec(&Error {
        error: Message { message: text },
    })
    .unwrap_or_default()
}

/// The id and credential a set verb names (its url is [`callback`]'s). A config `token` is UnsupportedOperation:
/// there is no header or body member a delivery would put it in. An `authentication` must name its scheme
/// (`scheme`, or `schemes[0]`), and its `credentials` must be bytes an HTTP header can carry.
///
/// # Errors
/// The refusal the caller is answered with.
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

/// The token the agent presents for its task `far`: `<far>.<64 lower-case hex>`, the hex the task's
/// [`NONCE_LEN`]-byte random secret. It is answered to the agent once, in its registration, and never held.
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

/// The host's SHA-256 (`connect::sha256`); a test hands in its own.
pub(crate) type Sha256<'a> = &'a dyn Fn(&[u8]) -> Result<[u8; 32], Fail>;

/// What the plane holds for a token: the SHA-256 of its secret, never the secret.
fn held_of(secret: &[u8; NONCE_LEN], sha256: Sha256<'_>) -> Result<[u8; MAC_LEN], Fail> {
    sha256(secret)
}

/// A presented token's task id and secret; None unless it is `<id>.<64 lower-case hex>`.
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
    for (slot, pair) in secret.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
        *slot = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Some((far, secret))
}

/// The token an `X-A2A-Notification-Token` value presents: the token itself (a leading `Bearer ` scheme word is
/// read past, so a value copied from an `Authorization` spelling still names the same token).
fn presented(value: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(value).ok()?.trim();
    let token = match text.split_once(' ') {
        Some((scheme, token)) if scheme.eq_ignore_ascii_case("bearer") => token.trim_start(),
        Some(_) => return None,
        None => text,
    };
    (!token.is_empty()).then_some(token)
}

/// The instance retains each authenticated task's count for the whole fixed window, even after
/// its token is revoked. The expiry queue and the counts share one task id allocation per window.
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
    /// Advance only on a valid monotonic sample. Windows opened without one occupy the tail
    /// with a zero start. Their first reliable sample starts the clock with their counts intact.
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

/// One task's registration: busbar's id for it, the SHA-256 of its token's secret (None: no token was minted, so
/// the agent cannot push; the secret itself is never held), the caller's config id and URL (what the read verbs
/// answer; never the credential, which only core holds), the reference of the held PUSH target core answered for
/// it (None until core answered: nothing is delivered without one), the version it was set in, the state the task
/// was last seen in, and the monotonic instant it was set. It is forgotten when the task ends, the config is
/// deleted, or [`HELD_TTL_NS`] after it was set.
pub(crate) struct Reg {
    ours: String,
    context: Option<String>,
    mac: Option<[u8; MAC_LEN]>,
    id: String,
    url: Callback,
    target: Option<String>,
    v1: bool,
    state: Option<&'static str>,
    /// When it was set (monotonic ns); 0 until a valid clock sample is seen, which then stamps it.
    born_ns: u64,
}

impl Reg {
    /// The registration a set verb makes for busbar's task `ours`, last seen in `state`, under the token minted from
    /// `secret` (of which only its SHA-256 is kept). Its bound starts when it is held ([`Reservation::hold`]).
    pub(crate) fn new(
        ours: &str,
        secret: Option<[u8; NONCE_LEN]>,
        set: &SetCfg,
        url: &Callback,
        v1: bool,
        state: Option<&'static str>,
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
            born_ns: 0,
        })
    }

    /// Whether it has outlived [`HELD_TTL_NS`] at monotonic `now_ns`. A zero sample decides nothing; a registration
    /// set without a valid sample is stamped by the first one, so it still expires a bounded time later.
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

/// One agent's registrations in this instance, keyed by the agent's own task id. Plane memory: a restart or a
/// reload forgets every one (and refuses every earlier token); another replica holds its own.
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

    /// Forget the agent's task `far`'s registration if it has lapsed at `now_ns` (its task is not ended: no lookup
    /// generation is retired, and a set underway may still install).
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

/// A set owns the slot after its scoped lookup through its mirror. Dropping the call releases the slot on cancellation.
#[derive(Debug)]
pub(crate) struct Reservation {
    book: Book,
    far: String,
}

impl Reservation {
    /// Install the config and its token if the task stayed live while the host prepared them, its bound starting at
    /// monotonic `now_ns` (a replacement starts a new one). The caller excludes other installers while checking
    /// instance capacity and holding the config, and has forgotten every lapsed registration first ([`Book::expire`]).
    pub(crate) fn hold(&self, mut reg: Reg, at_capacity: bool, now_ns: u64) -> Result<(), RpcFail> {
        reg.born_ns = now_ns;
        let mut state = self.book.lock();
        if state
            .pending
            .get(&self.far)
            .is_none_or(|set| set.retired || set.ours != reg.ours)
        {
            return Err(task_ended());
        }
        if let Some(old) = state.held.get(&self.far).filter(|old| old.ours == reg.ours) {
            // The held state includes pushes and relay observations made while preparing the new config.
            reg.state = old.state;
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
        state.held.insert(self.far.clone(), reg);
        Ok(())
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.book.lock().pending.remove(&self.far);
    }
}

/// A registration as a read verb answers it: its id and url, never the credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct View {
    pub(crate) id: String,
    pub(crate) url: String,
}

impl Book {
    fn lock(&self) -> MutexGuard<'_, BookState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many registrations it holds.
    pub(crate) fn len(&self) -> usize {
        self.lock().held.len()
    }

    /// Forget every registration that has lapsed at monotonic `now_ns` ([`HELD_TTL_NS`] after its set). Swept only
    /// when a set is installed (an authenticated verb), so instance capacity never counts a lapsed one.
    pub(crate) fn expire(&self, now_ns: u64) {
        self.lock().held.retain(|_, reg| !reg.lapsed(now_ns));
    }

    /// Forget the agent's task `far`'s registration if it has lapsed at monotonic `now_ns`.
    pub(crate) fn expire_at(&self, far: &str, now_ns: u64) {
        self.lock().expire_at(far, now_ns);
    }

    /// Whether there are any registrations or sets in progress to observe.
    pub(crate) fn is_idle(&self) -> bool {
        let state = self.lock();
        state.held.is_empty() && state.pending.is_empty()
    }

    /// Reserve the agent's task for one set. Its current config remains live while the new one is prepared.
    pub(crate) fn reserve(&self, far: &str, lookup: &Lookup) -> Result<Reservation, RpcFail> {
        let mut state = self.lock();
        // Both retirement and promotion hold the agent book before examining the lookup generation.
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
            },
        );
        Ok(Reservation {
            book: self.clone(),
            far: far.to_owned(),
        })
    }

    /// The registration of busbar's task `ours` (the agent's `far`), as a read verb answers it.
    pub(crate) fn view(&self, far: &str, ours: &str) -> Option<View> {
        self.lock()
            .held
            .get(far)
            .filter(|reg| reg.ours == ours)
            .map(|reg| View {
                id: reg.id.clone(),
                url: reg.url.url.clone(),
            })
    }

    /// The bytes held to check the agent's token for its task `far` (tests only: never answered to anyone).
    #[cfg(test)]
    pub(crate) fn held_mac(&self, far: &str) -> Option<[u8; MAC_LEN]> {
        self.lock().held.get(far).and_then(|reg| reg.mac)
    }

    /// Delete the task's matching registration and token unless that task has a set underway.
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

    /// Core answered the held PUSH target of busbar's task `ours` (the agent's `far`): its `reference` is kept with
    /// the registration, whose deliveries then name it. None (core refused the target): the registration is
    /// forgotten, so its token is refused and nothing is ever delivered for it. Whether a registration holds a
    /// target now.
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

    /// A relayed answer saw busbar's task `ours` (the agent's `far`) in `state`: the registration follows it, and
    /// a terminal state forgets it (the token dies with the task).
    pub(crate) fn observe(&self, lookups: &Lookups, far: &str, ours: &str, state: &'static str) {
        let mut book = self.lock();
        if task::is_terminal(state) {
            book.retire(lookups, far, ours);
        } else if let Some(reg) = book
            .held
            .get_mut(far)
            .filter(|reg| reg.ours == ours && task::moves(reg.state, state))
        {
            reg.state = Some(state);
        }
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

/// What the callback endpoint answers the agent.
#[derive(Debug)]
pub(crate) enum Inbound {
    /// A refusal: its status, its text, and whether it carries `Retry-After`.
    Refused {
        status: u16,
        text: &'static str,
        retry_after: bool,
    },
    /// 202: the push is taken; with the delivery it moves on, if any.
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

/// One push the agent made to busbar's callback endpoint (docs/a2a.md "Busbar's callback endpoint"), judged in
/// order. A missing or malformed token, or one that fails to match a held registration, is 401. A spent budget
/// is 429, a new budget at instance capacity is 503, a body over 64 KiB is 413, and invalid JSON is 400.
/// Otherwise 202, with an [`Onward`] delivery for each admitted transition. A terminal transition revokes
/// the registration. `token` is the presented `X-A2A-Notification-Token` value ([`presented`]); its secret's SHA-256
/// is compared in constant time with the hash held for the task it names, and for no other. `now_ns` is monotonic
/// for admission and `now_s` dates the onward webhook.
pub(crate) fn inbound<'b>(
    books: impl Iterator<Item = &'b Book>,
    lookups: &Lookups,
    budgets: &Mutex<Budgets>,
    token: Option<&[u8]>,
    body: &[u8],
    now_ns: u64,
    now_s: u64,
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
        // A registration past its bound is forgotten here, so its token is refused like any unknown one.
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
        // A push about another task than the token's, or with no state this build reads, moves nothing.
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
        }
        return Inbound::Taken(Some(onward));
    }
    Inbound::refused(401, UNADDRESSED)
}

/// One delivery to the caller's webhook: its callback (judged again before anything is queued; never stated in
/// the push), the reference of the held PUSH target core answered for the set (None: core has not answered or
/// refused it, and nothing is delivered), and the notification busbar composes from its own ids and the reported
/// state. It carries no credential: only core holds it.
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

/// A v1.0 `TaskState` token for a folded state word.
fn v1_state(word: &str) -> &'static str {
    match word {
        "submitted" => "TASK_STATE_SUBMITTED",
        "working" => "TASK_STATE_WORKING",
        "input-required" => "TASK_STATE_INPUT_REQUIRED",
        "auth-required" => "TASK_STATE_AUTH_REQUIRED",
        "completed" => "TASK_STATE_COMPLETED",
        "failed" => "TASK_STATE_FAILED",
        "canceled" => "TASK_STATE_CANCELED",
        "rejected" => "TASK_STATE_REJECTED",
        _ => "TASK_STATE_UNSPECIFIED",
    }
}

/// UNIX seconds as RFC 3339 UTC (`YYYY-MM-DDThh:mm:ssZ`), by the civil-from-days rule.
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
    /// The callback a delivery is judged by before it is queued.
    pub(crate) fn callback(&self) -> &Callback {
        &self.url
    }

    /// Whether core holds a target for it: without one there is nothing to name, so nothing is judged or stated.
    pub(crate) fn targeted(&self) -> bool {
        self.target.is_some()
    }

    /// Queue it: one held PUSH (INTERFACE-MOVE row 9): PUSH_REF `<target reference>.<busbar's task id>`, then the
    /// body, busbar's own: a v1.0 `StreamResponse` with the task under `task`, or the v0.3 `Task`. Nothing else:
    /// no address, no method, no header, no credential. Core resolves the reference to the target the verified
    /// caller set (refusing an unknown, expired or other instance's reference, or another task), delivers it
    /// through its guard with the headers it sealed (the operator CA the set named included), and retries it; the
    /// plane states it once. No target held (core has not answered the set, or refused it): nothing is stated.
    ///
    /// # Errors
    /// The notification could not be rendered or the record does not fit.
    pub(crate) fn put<W: Writer>(&self, out: &mut W) -> Result<(), Fail> {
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
            sonic_rs::to_vec(&StreamV1 {
                task: TaskV1 {
                    id: &self.ours,
                    status: Status {
                        state: v1_state(self.state),
                        timestamp: &timestamp,
                    },
                },
            })
        } else {
            sonic_rs::to_vec(&TaskV03 {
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
        let mut nested = Reply::new();
        // The held target's reference and busbar's own task id (never the agent's id or the URL): the tail opens
        // with PUSH_REF, which makes this the held push.
        nested.put_text(tag::PUSH_REF, &format!("{target}.{}", self.ours))?;
        nested.put(tag::BODY, &body)?;
        out.put_pod_tail(tag::PUSH, &PushRec { ttl_s: 0 }, nested.as_bytes())?;
        Ok(())
    }
}

/// One config as a read or set verb answers it, in the caller's version: v1.0's flat
/// `TaskPushNotificationConfig`, or v0.3's `{taskId, pushNotificationConfig}`. Never the credential.
pub(crate) use crate::ir::WirePush as Shown;

/// A verb's answer: one config (set, get), the task's configs (list: v1.0's `{configs}`, v0.3's array), or a
/// delete's (v1.0's empty object, v0.3's null).
#[derive(Serialize)]
#[serde(untagged)]
pub(crate) enum Answer<'a> {
    One(Shown<'a>),
    ListV1 { configs: Vec<Shown<'a>> },
    ListV03(Vec<Shown<'a>>),
    DeletedV1 {},
    DeletedV03(Option<()>),
}

/// `answer` as its binding carries it: the JSON-RPC response echoing `rpc_id`, or the bare body.
pub(crate) fn render(answer: &Answer<'_>, rpc_id: Option<&Value>) -> Vec<u8> {
    #[derive(Serialize)]
    struct Rpc<'a> {
        jsonrpc: &'static str,
        id: &'a Value,
        result: &'a Answer<'a>,
    }
    let rendered = match rpc_id {
        Some(id) => sonic_rs::to_vec(&Rpc {
            jsonrpc: "2.0",
            id,
            result: answer,
        }),
        None => sonic_rs::to_vec(answer),
    };
    rendered.unwrap_or_default()
}

#[cfg(test)]
mod budget_tests {
    use super::{
        inbound, token, Book, BudgetRefusal, Budgets, Callback, Inbound, Lookups, Mutex, Reg,
        SetCfg, HELD_MAX, NONCE_LEN, WINDOW_NS, WINDOW_PUSHES,
    };

    /// The reference SHA-256 a test hashes with in place of the host's crypto.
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
                false,
                None,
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
                now_ns,
                0,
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
