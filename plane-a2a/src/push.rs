// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Push callbacks a client sets (IF 8.6 `dest.judge` mapping row, round 16; 12.9; C-A2A-PUSH-URL).
//!
//! A push config names a URL busbar is to call and, often, the credential to call it with. The plane never hands
//! either to the agent: a request that carries one is never FORWARDed. The plane reads the URL itself (scheme,
//! userinfo, host), then asks core to judge it (JUDGE with OPEN_WEB, JUDGE_RESOLVE | JUDGE_REFUSE_PRIVATE), and a
//! refused verdict is answered in that verdict's own words. Busbar-side delivery (the callback route and core's
//! PUSH queue) is not in this build, so a callback the judge allows is still refused, with
//! PushNotificationNotSupported; nothing is stored.

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::need::egress;
use busbar_plugin_abi::plane::{self, tag, JudgeAns, JudgeRec};
use busbar_plugin_abi::records::{Records, Writer};
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

use crate::proto::{Binding, Op, RpcFail};

/// The JUDGE check number of a callback (one per request).
const CHECK: u32 = 1;
/// The longest destination text core judges (IF 8.6 JudgeRec: longer is DEST_NO_HOST).
const DEST_MAX: usize = 2048;
/// The members of a message's `configuration` that set a push callback (v0.3 and v1.0 spellings).
const INLINE_KEYS: &[&str] = &["pushNotificationConfig", "taskPushNotificationConfig"];

/// Why every push config is refused, whatever the judge says.
const NOT_SERVED: &str = "push notifications are not served: busbar 1.6.0 neither stores a push \
     notification config nor hands a caller's callback or credential to the agent";

/// PushNotificationNotSupported (-32003), the answer to every push config the judge does not refuse.
pub(crate) fn not_served() -> RpcFail {
    RpcFail::push_not_supported(NOT_SERVED)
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

/// `url` as a refusal may repeat it: any userinfo replaced by `***`.
fn redacted(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return if url.contains('@') {
            "<URL with userinfo omitted>".to_owned()
        } else {
            url.to_owned()
        };
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    match authority.rfind('@') {
        Some(i) => format!("{scheme}://***{}{path}", &authority[i..]),
        None => url.to_owned(),
    }
}

/// A callback URL the plane has read: the text core judges, and the scheme and host its refusals name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Callback {
    url: String,
    scheme: String,
    host: String,
}

impl Callback {
    /// The plane's own read before core judges (IF 8.6: "after its own scheme/userinfo parse").
    ///
    /// # Errors
    /// The refusal text: a URL with a userinfo, no scheme, no host, a control byte, a space or a backslash, or
    /// longer than core judges.
    pub(crate) fn read(url: &str) -> Result<Callback, String> {
        let malformed = || format!("push callback URL is malformed: `{}`", redacted(url));
        if url.len() > DEST_MAX
            || url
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
                redacted(&self.url)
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

    /// The refusal the client gets once core has answered: the verdict's words, or PushNotificationNotSupported
    /// for an allowed callback (no busbar-side delivery in this build).
    pub(crate) fn answer(&self, verdict: u32) -> RpcFail {
        self.refusal(verdict)
            .map_or_else(not_served, |text| RpcFail::invalid_params(&text))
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
