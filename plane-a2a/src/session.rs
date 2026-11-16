// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `Plane` impl: one A2A request is one [`Call`]. The flow, in IF 8.6's terms:
//!
//! 1. `request` classifies the request (route, path, body). A malformed one is answered here, in A2A's own error
//!    shape. A card fetch, the extended card and the push-config reads are refused here and never relayed (#19,
//!    #20): the agent's own card names its addresses, not busbar's. A request naming an existing task
//!    (`tasks/get`, `tasks/cancel`, a message continuing a task, a push-config set) asks core to `LOOKUP` the
//!    caller's record of which agent created it; any other asks core whether the caller holds the agent's grant
//!    (`ENTITLE`).
//! 2. `piece(FROM_CORE)` carries core's answers: the lookup hit becomes the deferred `FORWARD` pinned to that
//!    agent (`W_UPSTREAM`), a miss is `TASK_NOT_FOUND`; a grant becomes `FORWARD`, a refusal a 403. A request
//!    that sets a push callback is never forwarded: the access answer becomes a `JUDGE` of the callback
//!    ([`crate::push`]) and the verdict a refusal.
//! 3. `upstream` encodes exchange 0 for core's chosen attempt; `piece(FROM_UPSTREAM)` classifies the agent's
//!    answer (`ATTEMPT`), relays it, records the task a create produced (`STORE`) and reports the bytes (`USAGE`).
//! 4. `render` states a core refusal in A2A's error shape; `end` has nothing left to say.

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::Host;
use busbar_plugin_abi::plane::{
    self, tag, EntitleAns, EntitleRec, LookupHit, LookupRec, PlaneReq, RefusalRec, StoreRec, Target,
};
use busbar_plugin_abi::records::{tag as generic, Out, Records, U32Rec, Writer};
use busbar_plugin_abi::types::Bytes;
use busbar_plugin_abi::Plane;
use sonic_rs::Value;

use crate::attempt::{classify, Verdict};
use crate::proto::{self, Binding, Op, Parsed, RpcFail};
use crate::push::{self, Callback};
use crate::wire;
use crate::{route, A2a, CLASS_REQUEST_BYTES, CLASS_RESPONSE_BYTES};

/// How long a task's agent record is kept. IF 8.6 keeps an active task with ttl 0 and re-stores it with a
/// terminal TTL; the plane does not yet see task states, so every record carries this finite one.
const TASK_TTL_S: u64 = 7 * 24 * 3600;
/// The most of a response the plane holds to find the task a create produced.
const CAPTURE_MAX: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Stage {
    /// The client has its answer (a protocol error, rendered locally).
    #[default]
    Answered,
    /// Waiting on core's ENTITLE answer.
    Entitling,
    /// Waiting on core's LOOKUP answer.
    Looking,
    /// Waiting on core's JUDGE answer for the push callback the request sets.
    Judging,
    /// FORWARD answered; core drives upstream attempts.
    Forwarded,
}

/// One A2A request in flight (the session type of IF 6.5).
#[derive(Debug, Default)]
pub struct Call {
    binding: Binding,
    op: Op,
    task: Option<String>,
    /// The JSON-RPC `id`, as JSON text.
    rpc_id: Option<String>,
    /// The agent named by the path or query (a hint for a task verb, the target for any other).
    agent: Option<String>,
    http_method: String,
    /// REST path after the mount plus its query; empty for JSON-RPC.
    tail: String,
    body: Vec<u8>,
    version: Option<Vec<u8>>,
    extensions: Option<Vec<u8>>,
    /// The push callback the request sets, read by the plane; judged by core and never relayed.
    callback: Option<Callback>,
    stage: Stage,
    /// The attempt in progress was classified RETRY or HARD: no client record may follow it.
    failed: bool,
    responded: bool,
    captured: Vec<u8>,
    sent_bytes: u64,
    received_bytes: u64,
}

impl Call {
    fn rpc_id_value(&self) -> Option<Value> {
        self.rpc_id
            .as_deref()
            .and_then(|s| sonic_rs::from_str(s).ok())
    }

    /// Write `fail` to the client in this call's binding.
    fn refuse<W: Writer>(&mut self, out: &mut W, fail: &RpcFail) -> Result<(), Fail> {
        self.stage = Stage::Answered;
        self.responded = true;
        let id = fail.id.clone().or_else(|| self.rpc_id_value());
        let body = proto::error_body(self.binding, id.as_ref(), fail);
        // JSON-RPC carries its errors in a 200 body; HTTP+JSON states the status.
        let status = if self.binding == Binding::JsonRpc && fail.http < 500 {
            200
        } else {
            fail.http
        };
        wire::respond(out, status, "application/json", &body)
    }
}

/// `name`'s value in a `a=b&c=d` query.
fn query_param(query: &str, name: &str) -> Option<String> {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find_map(|(k, v)| (k == name).then(|| v.to_owned()))
}

/// The head an upstream answered with: status, content type and `retry-after`.
fn upstream_head(bytes: &[u8]) -> Option<(u16, Option<String>, Option<String>)> {
    let mut status = None;
    let mut content_type = None;
    let mut retry_after = None;
    for rec in Records::new(bytes).flatten() {
        match rec.tag {
            generic::H_STATUS => {
                status = rec
                    .pod::<U32Rec>()
                    .ok()
                    .and_then(|r| u16::try_from(r.value).ok());
            }
            generic::PAIR => {
                if let Ok((name, value)) = rec.pair() {
                    let value = String::from_utf8_lossy(value).into_owned();
                    if name.eq_ignore_ascii_case("content-type") {
                        content_type = Some(value);
                    } else if name.eq_ignore_ascii_case("retry-after") {
                        retry_after = Some(value);
                    }
                }
            }
            _ => {}
        }
    }
    status.map(|s| (s, content_type, retry_after))
}

/// `base` joined to `suffix` with exactly one `/` between.
fn join(base: &str, suffix: &str) -> String {
    format!(
        "{}/{}",
        base.trim_end_matches('/'),
        suffix.trim_start_matches('/')
    )
}

impl Plane for A2a {
    type Session = Call;

    fn request(
        &self,
        _h: &Host,
        req: &PlaneReq<'_>,
        body: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<Call, Fail> {
        let loc = proto::locate(req.path.get());
        let http_method = req.method.get().to_ascii_uppercase();
        let query = req.query.get();
        let body = body.get();
        let rpc_route = matches!(req.route, route::AGENT_RPC | route::ROOT_RPC);
        let mut call = Call {
            binding: if rpc_route {
                Binding::JsonRpc
            } else {
                Binding::Rest
            },
            op: Op::Card,
            task: None,
            rpc_id: None,
            agent: loc
                .agent
                .map(str::to_owned)
                .or_else(|| query_param(query, "agent"))
                .or_else(|| {
                    (self.agents.len() == 1)
                        .then(|| self.agents.keys().next().cloned())
                        .flatten()
                }),
            tail: String::new(),
            body: body.to_vec(),
            version: None,
            extensions: None,
            callback: None,
            stage: Stage::Answered,
            failed: false,
            responded: false,
            captured: Vec::new(),
            sent_bytes: 0,
            received_bytes: 0,
            http_method,
        };
        for pair in req.headers.get() {
            let name = pair.name.get();
            if name.eq_ignore_ascii_case("a2a-version") {
                call.version = Some(pair.value.get().to_vec());
            } else if name.eq_ignore_ascii_case("a2a-extensions") {
                call.extensions = Some(pair.value.get().to_vec());
            }
        }

        let parsed: Result<Parsed, RpcFail> = match req.route {
            route::CARD | route::CARD_ROOT => Ok(Parsed {
                binding: Binding::Rest,
                op: Op::Card,
                task: None,
                rpc_id: None,
            }),
            route::AGENT_RPC | route::ROOT_RPC => proto::parse_rpc(body),
            route::AGENT_REST | route::ROOT_REST => proto::parse_rest(&call.http_method, loc.rest)
                .map(|mut p| {
                    if p.op.creates_task() {
                        p.task = proto::rest_message_task(body);
                    }
                    p
                }),
            _ => Err(RpcFail::method_not_found(req.path.get())),
        };
        let parsed = match parsed {
            Ok(parsed) => parsed,
            Err(fail) => {
                call.refuse(out, &fail)?;
                return Ok(call);
            }
        };
        call.op = parsed.op;
        call.task = parsed.task;
        call.rpc_id = parsed.rpc_id.and_then(|v| sonic_rs::to_string(&v).ok());
        if call.binding == Binding::Rest && !loc.rest.is_empty() {
            call.tail = loc.rest.to_owned();
            if !query.is_empty() {
                call.tail.push('?');
                call.tail.push_str(query);
            }
        }

        if let Some(fail) = answered_here(call.op) {
            call.refuse(out, &fail)?;
            return Ok(call);
        }
        match push::callback(call.op, call.binding, body) {
            None => {}
            Some(Ok(url)) => match Callback::read(&url) {
                Ok(callback) => call.callback = Some(callback),
                Err(text) => {
                    call.refuse(out, &RpcFail::invalid_params(&text))?;
                    return Ok(call);
                }
            },
            Some(Err(fail)) => {
                call.refuse(out, &fail)?;
                return Ok(call);
            }
        }

        if let Some(task) = call.task.clone() {
            // An existing task: only the caller's own record says which agent holds it.
            out.put_pod_tail(
                tag::LOOKUP,
                &LookupRec {
                    flags: plane::LK_CALLER,
                    limit: 1,
                },
                task_key(&task).as_bytes(),
            )?;
            call.stage = Stage::Looking;
            return Ok(call);
        }
        let Some(agent) = call.agent.clone() else {
            let fail = RpcFail::invalid_params("name the agent: /agents/{agent} (or ?agent=)");
            call.refuse(out, &fail)?;
            return Ok(call);
        };
        if !self.agents.contains_key(&agent) {
            let fail = RpcFail::refused(404, &format!("no such agent: {agent}"));
            call.refuse(out, &fail)?;
            return Ok(call);
        }
        out.put_pod_tail(
            tag::ENTITLE,
            &EntitleRec { check: 1, _r: 0 },
            grant(&agent).as_bytes(),
        )?;
        call.stage = Stage::Entitling;
        Ok(call)
    }

    fn upstream(
        &self,
        _h: &Host,
        s: &mut Call,
        target: &Target<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        s.failed = false;
        if s.agent.as_deref() != Some(target.upstream.get()) {
            // Not the agent this request names: core's walk moves on without dialling.
            let declined = Verdict {
                verdict: plane::ATT_DECLINE,
                class: plane::FC_NONE,
                retry_after_s: 0,
            };
            return wire::attempt(out, declined, "not the agent this request names");
        }
        let base = target.base_path.get();
        let (method, path) = match (s.op, s.binding) {
            (_, Binding::JsonRpc) => (
                "POST",
                if base.is_empty() {
                    "/".to_owned()
                } else {
                    base.to_owned()
                },
            ),
            (_, Binding::Rest) => (s.http_method.as_str(), join(base, &s.tail)),
        };
        out.put_text(generic::H_METHOD, method)?;
        out.put_text(generic::H_PATH, &path)?;
        let accept = if s.op.streams() {
            "text/event-stream"
        } else {
            "application/json"
        };
        out.put_pair(generic::PAIR, "accept", accept.as_bytes())?;
        if !s.body.is_empty() {
            out.put_pair(generic::PAIR, "content-type", b"application/json")?;
        }
        if let Some(version) = &s.version {
            out.put_pair(generic::PAIR, "a2a-version", version)?;
        }
        if let Some(extensions) = &s.extensions {
            out.put_pair(generic::PAIR, "a2a-extensions", extensions)?;
        }
        out.put(tag::UP_BODY, &s.body)?;
        s.sent_bytes = s.sent_bytes.saturating_add(s.body.len() as u64);
        Ok(())
    }

    fn piece(
        &self,
        _h: &Host,
        s: &mut Call,
        from: u32,
        _exchange: u32,
        flags: u32,
        bytes: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let bytes = bytes.get();
        match from {
            plane::FROM_UPSTREAM => from_upstream(s, flags, bytes, out),
            plane::FROM_CORE => self.from_core(s, flags, bytes, out),
            _ => Ok(()),
        }
    }

    fn end(&self, _h: &Host, _s: Call, _out: &mut Out<'_>) -> Result<(), Fail> {
        Ok(())
    }

    fn render(
        &self,
        _h: &Host,
        req: &PlaneReq<'_>,
        what: u32,
        arg: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if what != plane::RENDER_REFUSAL {
            return Err(Fail::unsupported());
        }
        let (status, text) = refusal_of(arg.get());
        let binding = if matches!(req.route, route::AGENT_RPC | route::ROOT_RPC) {
            Binding::JsonRpc
        } else {
            Binding::Rest
        };
        let fail = RpcFail::refused(status, &text);
        let body = proto::error_body(binding, None, &fail);
        wire::respond(out, status, "application/json", &body)
    }
}

/// The grant name core's entitlements are written in.
fn grant(agent: &str) -> String {
    format!("a2a_agent:{agent}")
}

/// The record key of one task's agent.
fn task_key(task: &str) -> String {
    format!("task/{task}")
}

/// A REFUSAL record's status and text (a core decision, IF 8.6); 503 when the bytes are not one.
fn refusal_of(bytes: &[u8]) -> (u16, String) {
    for rec in Records::new(bytes).flatten() {
        if rec.tag == tag::REFUSAL {
            if let Ok((head, text)) = rec.pod_tail::<RefusalRec>() {
                let status = u16::try_from(head.status).unwrap_or(503).clamp(400, 599);
                return (status, String::from_utf8_lossy(text).into_owned());
            }
        }
    }
    (503, "the request could not be served".to_owned())
}

/// The agent's answer, piece by piece (IF 8.6 attempt rule).
fn from_upstream(s: &mut Call, flags: u32, bytes: &[u8], out: &mut Out<'_>) -> Result<(), Fail> {
    if flags & plane::P_HEAD != 0 {
        let Some((status, content_type, retry_after)) = upstream_head(bytes) else {
            s.failed = true;
            let v = Verdict {
                verdict: plane::ATT_RETRY,
                class: plane::FC_PROTOCOL,
                retry_after_s: 0,
            };
            return wire::attempt(out, v, "the upstream head carried no status");
        };
        let verdict = classify(status, retry_after.as_deref());
        if matches!(verdict.verdict, plane::ATT_RETRY | plane::ATT_HARD) {
            s.failed = true;
            return wire::attempt(out, verdict, &format!("the agent answered {status}"));
        }
        if verdict.verdict == plane::ATT_RELAY {
            wire::attempt(out, verdict, &format!("the agent answered {status}"))?;
        }
        s.responded = true;
        out.put_pod(
            tag::RESPOND,
            &plane::Respond {
                status: u32::from(status),
                flags: 0,
            },
        )?;
        let content_type = content_type.unwrap_or_else(|| "application/json".to_owned());
        out.put_pair(generic::PAIR, "content-type", content_type.as_bytes())?;
        return Ok(());
    }
    if flags & plane::P_ERROR != 0 && !s.responded {
        s.failed = true;
        let v = Verdict {
            verdict: plane::ATT_RETRY,
            class: plane::FC_SERVER,
            retry_after_s: 0,
        };
        return wire::attempt(out, v, "the exchange with the agent failed");
    }
    if s.failed {
        return Ok(());
    }
    if flags & plane::P_BODY != 0 && !bytes.is_empty() {
        out.put(tag::BODY, bytes)?;
        s.received_bytes = s.received_bytes.saturating_add(bytes.len() as u64);
        if s.op.creates_task() && s.captured.len() < CAPTURE_MAX {
            let room = CAPTURE_MAX - s.captured.len();
            s.captured
                .extend_from_slice(&bytes[..bytes.len().min(room)]);
        }
    }
    if flags & plane::P_END != 0 {
        out.put(tag::END, &[])?;
        wire::usage(out, CLASS_REQUEST_BYTES, s.sent_bytes)?;
        wire::usage(out, CLASS_RESPONSE_BYTES, s.received_bytes)?;
        if let (true, Some(agent)) = (s.op.creates_task(), s.agent.as_deref()) {
            if let Some(task) = proto::task_id_of(&s.captured) {
                store_task(out, &task, agent)?;
                out.put_fact_text(plane::F_TASK_ID, &task)?;
            }
        }
    }
    Ok(())
}

/// Record, in the caller's scope, which agent holds `task`.
fn store_task(out: &mut Out<'_>, task: &str, agent: &str) -> Result<(), Fail> {
    let key = task_key(task);
    let mut tail = Vec::with_capacity(key.len() + agent.len());
    tail.extend_from_slice(key.as_bytes());
    tail.extend_from_slice(agent.as_bytes());
    out.put_pod_tail(
        tag::STORE,
        &StoreRec {
            flags: plane::LK_CALLER,
            key_len: u32::try_from(key.len()).map_err(|_| Fail::unsupported())?,
            ttl_s: TASK_TTL_S,
        },
        &tail,
    )?;
    Ok(())
}

impl A2a {
    /// Core's answers: lookup hits, entitlement answers, or its refusal after the walk gave up.
    fn from_core<W: Writer>(
        &self,
        s: &mut Call,
        flags: u32,
        bytes: &[u8],
        out: &mut W,
    ) -> Result<(), Fail> {
        if flags & plane::P_EXHAUSTED != 0 {
            let (status, text) = refusal_of(bytes);
            let fail = RpcFail::refused(status, &text);
            return s.refuse(out, &fail);
        }
        let mut hit: Option<String> = None;
        let mut granted: Option<bool> = None;
        for rec in Records::new(bytes).flatten() {
            match rec.tag {
                tag::LOOKUP_HIT => {
                    if let Ok((head, tail)) = rec.pod_tail::<LookupHit>() {
                        let value = usize::try_from(head.key_len)
                            .ok()
                            .and_then(|n| tail.get(n..));
                        hit = value.map(|v| String::from_utf8_lossy(v).into_owned());
                    }
                }
                tag::ENTITLE_ANS => {
                    if let Ok(ans) = rec.pod::<EntitleAns>() {
                        granted = Some(ans.granted == 1);
                    }
                }
                _ => {}
            }
        }
        match s.stage {
            Stage::Looking if flags & plane::P_LOOKUP != 0 => {
                let task = s.task.clone().unwrap_or_default();
                match hit {
                    Some(agent)
                        if self.agents.contains_key(&agent)
                            && s.agent.as_deref().is_none_or(|hint| hint == agent) =>
                    {
                        go(s, &agent, out)?;
                        s.agent = Some(agent);
                        Ok(())
                    }
                    _ => s.refuse(out, &RpcFail::task_not_found(&task)),
                }
            }
            Stage::Entitling if flags & plane::P_ENTITLE != 0 => {
                let agent = s.agent.clone().unwrap_or_default();
                if granted == Some(true) {
                    go(s, &agent, out)
                } else {
                    let fail = RpcFail::refused(
                        403,
                        &format!("the caller does not hold the grant {}", grant(&agent)),
                    );
                    s.refuse(out, &fail)
                }
            }
            Stage::Judging if flags & plane::P_JUDGED != 0 => {
                // Whatever the verdict, the callback is refused: busbar-side delivery is not in this build.
                let verdict = push::verdict_in(bytes).unwrap_or(u32::MAX);
                let fail = s
                    .callback
                    .as_ref()
                    .map_or_else(push::not_served, |callback| callback.answer(verdict));
                s.refuse(out, &fail)
            }
            _ => Ok(()),
        }
    }
}

/// What the plane refuses before asking core or any agent anything (#19, #20): a card (the agent's own card names
/// its addresses and security schemes, not busbar's; the card busbar serves itself is not in this build) and the
/// push-config reads (busbar holds no push config, and relays none).
fn answered_here(op: Op) -> Option<RpcFail> {
    match op {
        Op::Card => Some(RpcFail::refused(
            404,
            "no agent card is served here: busbar does not relay an agent's own card, which names the agent's \
             addresses rather than this gateway's",
        )),
        Op::ExtendedCard => Some(RpcFail::extended_card_not_configured(
            "no extended agent card is served here: busbar does not relay an agent's own card",
        )),
        Op::PushGet | Op::PushList | Op::PushDelete => Some(push::not_served()),
        _ => None,
    }
}

/// The caller may reach `agent`: FORWARD, unless the request sets a push callback, which core judges instead and
/// which is never relayed, so the caller's URL and credential never reach the agent (C-A2A-PUSH-URL).
fn go<W: Writer>(s: &mut Call, agent: &str, out: &mut W) -> Result<(), Fail> {
    if let Some(callback) = &s.callback {
        push::judge(out, callback)?;
        s.stage = Stage::Judging;
        return Ok(());
    }
    wire::forward(out, agent, s.op.streams())?;
    s.stage = Stage::Forwarded;
    Ok(())
}

#[cfg(test)]
#[path = "tests/push_tests.rs"]
mod push_tests;
