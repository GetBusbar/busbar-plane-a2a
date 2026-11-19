// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `Plane` impl: one A2A request is one [`Call`]. The flow, in IF 8.6's terms:
//!
//! 1. `request` classifies the request (route, path, body). A malformed one is answered here, in A2A's own error
//!    shape. A card fetch, the extended card and the push-config reads are refused here and never relayed (#19,
//!    #20): the agent's own card names its addresses, not busbar's. A request naming an existing task
//!    (`tasks/get`, `tasks/cancel`, a message continuing a task, a push-config set) asks core to `LOOKUP` the
//!    caller's record of which agent created it; any other asks core whether the caller holds the agent's grant
//!    (`ENTITLE`). When a hook on the route screens it (`RQ_PROJECT`), the answer also carries its projection
//!    ([`crate::projection`]): the PJ_* size facts and one CONVERSATION.
//! 2. `piece(FROM_CORE)` carries core's answers: the lookup hit becomes the deferred `FORWARD` pinned to that
//!    agent (`W_UPSTREAM`), a miss is `TASK_NOT_FOUND`; a grant becomes `FORWARD`, a refusal a 403. A request
//!    that sets a push callback is never forwarded: the access answer becomes a `JUDGE` of the callback
//!    ([`crate::push`]) and the verdict a refusal. Core then runs the route's hooks; a hook's rewrite reaches
//!    `rewrite`, which replaces the params the agent is sent.
//! 3. `upstream` encodes exchange 0 for core's chosen attempt; `piece(FROM_UPSTREAM)` classifies the agent's
//!    answer (`ATTEMPT`), relays it, records the task it names (`STORE`: ttl 0 while active, the terminal TTL
//!    once ended) with one `STORE(LK_CHAIN)` event per state seen, and reports the bytes (`USAGE`).
//! 4. `render` states a core refusal in A2A's error shape; `end` has nothing left to say.

use busbar_plugin_abi::fail::{fact, refused, Fail};
use busbar_plugin_abi::host::{Host, HostExt};
use busbar_plugin_abi::plane::{
    self, tag, EntitleAns, EntitleRec, LookupHit, LookupRec, PlaneReq, RefusalRec, StoreRec, Target,
};
use busbar_plugin_abi::records::{tag as generic, Out, Records, U32Rec, Writer};
use busbar_plugin_abi::types::Bytes;
use busbar_plugin_abi::Plane;
use sonic_rs::Value;

use crate::attempt::{classify, Verdict};
use crate::grpc;
use crate::connect::{self, Connect};
use crate::health::{self, Health};
use crate::projection::{self, Projection, Unfit};
use crate::proto::{self, Binding, Op, Parsed, RpcFail};
use crate::push::{self, Callback};
use crate::task::{self, Seen};
use crate::wire;
use crate::{route, A2a, CLASS_REQUEST_BYTES, CLASS_RESPONSE_BYTES};

/// The most of a response's head the plane holds to find the task it names.
const CAPTURE_MAX: usize = 256 * 1024;
/// The most of a long (streamed) response's tail the plane holds to find the task's last state.
const TAIL_MAX: usize = 64 * 1024;
/// `a2a-hook-rewrite-not-applied`: a hook's rewrite yields no params this request can carry.
const ERR_REWRITE_NOT_APPLIED: u16 = 7045;
/// `a2a-hook-rewrite-unreadable`: a hook's rewrite is not a conversation's messages list.
const ERR_REWRITE_UNREADABLE: u16 = 7046;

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
    /// The `connect` admin verb: the agent's card is being fetched, then the trust book asked.
    Connecting,
    /// The `health` admin verb is paging task chains through core.
    Healthing,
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
    /// The head of the answer (up to CAPTURE_MAX), read for the task it names.
    captured: Vec<u8>,
    /// The latest TAIL_MAX bytes past the head, read for the task's last state in a long stream.
    seen_tail: Vec<u8>,
    /// The state the caller's record held for the task this request names (None = none recorded, or a create).
    held_state: Option<&'static str>,
    /// The `health` read in progress.
    health: Option<Health>,
    /// The `connect` in progress.
    connect: Option<Connect>,
    sent_bytes: u64,
    received_bytes: u64,
    grpc_pending: Vec<u8>,
    grpc_ended: bool,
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
        if self.binding == Binding::Grpc {
            return grpc::refuse(out, fail);
        }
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
            binding: if grpc::method(req.path.get()).is_some() {
                Binding::Grpc
            } else if rpc_route {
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
            seen_tail: Vec::new(),
            held_state: None,
            health: None,
            sent_bytes: 0,
            received_bytes: 0,
            grpc_pending: Vec::new(),
            grpc_ended: false,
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

        if req.route == route::ADMIN_CONNECT {
            // The operator names one registered agent; an unknown name is the admin envelope's 404
            // and nothing is dialled.
            let named = connect::agent_of(req.path.get()).unwrap_or_default();
            if !self.agents.contains_key(named) {
                call.stage = Stage::Answered;
                call.responded = true;
                wire::respond(out, 404, "application/json", &connect::unknown(named))?;
                return Ok(call);
            }
            call.agent = Some(named.to_owned());
            call.connect = Some(Connect::start(out, named)?);
            call.stage = Stage::Connecting;
            return Ok(call);
        }

        if req.route == route::ADMIN_HEALTH {
            call.health = Some(Health::start(out)?);
            call.stage = Stage::Healthing;
            return Ok(call);
        }

        if call.binding == Binding::Grpc {
            match grpc::compose(req.path.get(), body) {
                Ok(json) => call.body = json,
                Err(fail) => {
                    call.refuse(out, &fail)?;
                    return Ok(call);
                }
            }
        }
        let parsed: Result<Parsed, RpcFail> = if call.binding == Binding::Grpc {
            proto::parse_rpc(&call.body)
        } else {
            match req.route {
                route::CARD | route::CARD_ROOT => Ok(Parsed {
                    binding: Binding::Rest,
                    op: Op::Card,
                    task: None,
                    rpc_id: None,
                }),
                route::AGENT_RPC | route::ROOT_RPC => proto::parse_rpc(body),
                route::AGENT_REST | route::ROOT_REST => {
                    proto::parse_rest(&call.http_method, loc.rest).map(|mut p| {
                        if p.op.creates_task() {
                            p.task = proto::rest_message_task(body);
                        }
                        p
                    })
                }
                _ => Err(RpcFail::method_not_found(req.path.get())),
            }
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
            loc.rest.clone_into(&mut call.tail);
            if !query.is_empty() {
                call.tail.push('?');
                call.tail.push_str(query);
            }
        }

        if let Some(fail) = answered_here(call.op) {
            call.refuse(out, &fail)?;
            return Ok(call);
        }
        match push::callback(call.op, call.binding, &call.body) {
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
                task::record_key(&task).as_bytes(),
            )?;
            project(req.flags, &call, out)?;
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
        project(req.flags, &call, out)?;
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
        if let Some(connect) = &s.connect {
            return connect.encode(base, out);
        }
        let (method, path) = match (s.op, s.binding) {
            (_, Binding::JsonRpc | Binding::Grpc) => (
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
        h: &Host,
        s: &mut Call,
        from: u32,
        _exchange: u32,
        flags: u32,
        bytes: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        let bytes = bytes.get();
        match from {
            plane::FROM_UPSTREAM => from_upstream(h, s, flags, bytes, out),
            plane::FROM_CORE => self.from_core(s, flags, bytes, out),
            _ => Ok(()),
        }
    }

    fn end(&self, _h: &Host, _s: Call, _out: &mut Out<'_>) -> Result<(), Fail> {
        Ok(())
    }

    /// A hook's rewrite of the projected conversation, read back as the request's params (IF 8.6 `rewrite`).
    /// The request was admitted and routed before core ran the hooks: by the caller's grant for the agent, or by
    /// its record of the task the request names. So a rewrite edits what the agent is sent and never moves the
    /// request: it keeps the method and the task it names, and sets no push callback (core judges a callback,
    /// and a request setting one is never forwarded). A rewrite that does not fit is REFUSED R_INVALID and core
    /// keeps the original. Applied, the answer re-projects the size facts; core holds the conversation itself.
    fn rewrite(
        &self,
        _h: &Host,
        s: &mut Call,
        conversation: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if s.stage != Stage::Forwarded {
            return Err(not_applied("this request holds no submission to rewrite"));
        }
        let params = projection::rewritten(conversation.get()).map_err(|unfit| match unfit {
            Unfit::Unreadable => Fail::refused_because(
                refused::R_INVALID,
                "the rewrite is not a conversation's messages list",
            )
            .with_error(ERR_REWRITE_UNREADABLE),
            Unfit::NoParams => not_applied("the rewrite's messages yield no params object"),
        })?;
        if projection::bodyless(s.binding, &s.body) {
            // Its params are its path and query, which a rewrite does not re-encode: unchanged is a no-op.
            if !params_of(s).is_some_and(|held| projection::same_params(&held, &params)) {
                return Err(not_applied(
                    "a request without a body takes its params from its path, which a rewrite does not change",
                ));
            }
            return put_projected_facts(s, out);
        }
        let Some(body) = projection::with_params(s.binding, &s.body, params) else {
            return Err(not_applied("this request carries no params to rewrite"));
        };
        let moved = match s.binding {
            Binding::JsonRpc | Binding::Grpc => match proto::parse_rpc(&body) {
                Ok(parsed) if parsed.op == s.op => parsed.task != s.task,
                _ => return Err(not_applied("a rewrite keeps the method a request names")),
            },
            Binding::Rest => s.op.creates_task() && proto::rest_message_task(&body) != s.task,
        };
        if moved {
            return Err(not_applied(
                "a rewrite does not change the task a request names",
            ));
        }
        if push::callback(s.op, s.binding, &body).is_some() {
            return Err(not_applied("a rewrite does not set a push callback"));
        }
        s.body = body;
        put_projected_facts(s, out)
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
        if grpc::method(req.path.get()).is_some() {
            return grpc::refuse(out, &RpcFail::refused(status, &text));
        }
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

/// On `RQ_PROJECT` (a hook on this route screens the request), the request answer's projection: the PJ_* size
/// facts and one CONVERSATION. A request that sets a push callback is never forwarded, so no hook screens it.
fn project<W: Writer>(flags: u32, s: &Call, out: &mut W) -> Result<(), Fail> {
    if flags & plane::RQ_PROJECT == 0 || s.callback.is_some() {
        return Ok(());
    }
    let Some(p) = params_of(s).and_then(|params| projection::project(&params, s.op)) else {
        return Ok(());
    };
    put_facts(&p, out)?;
    out.put(generic::CONVERSATION, &p.conversation)?;
    Ok(())
}

/// The params of the request `s` holds ([`projection::params`]); a bodyless request's query is in its tail.
fn params_of(s: &Call) -> Option<Value> {
    let query = s.tail.split_once('?').map_or("", |(_, query)| query);
    projection::params(s.binding, &s.body, s.task.as_deref(), query)
}

/// After an applied (or unchanged) rewrite, the size facts of the params `s` now holds.
fn put_projected_facts(s: &Call, out: &mut Out<'_>) -> Result<(), Fail> {
    match params_of(s).and_then(|params| projection::project(&params, s.op)) {
        Some(p) => put_facts(&p, out),
        None => Ok(()),
    }
}

/// The PJ_* size facts of `p`.
fn put_facts<W: Writer>(p: &Projection, out: &mut W) -> Result<(), Fail> {
    out.put_fact(fact::PJ_TOTAL_CHARS, p.total_chars)?;
    out.put_fact(fact::PJ_MESSAGE_COUNT, Projection::MESSAGES)?;
    out.put_fact(fact::PJ_TOOL_COUNT, Projection::TOOLS)?;
    out.put_fact(fact::PJ_SYSTEM_CHARS, Projection::SYSTEM_CHARS)?;
    out.put_fact(fact::PJ_STREAM, u64::from(p.stream))?;
    // The params as JSON text, read back whole by `projection::rewritten`: the conversation is lossless.
    out.put_fact(fact::PJ_TEXT_COMPLETE, 1)?;
    Ok(())
}

/// A rewrite that does not fit this request: REFUSED R_INVALID, and core keeps the original.
fn not_applied(why: &'static str) -> Fail {
    Fail::refused_because(refused::R_INVALID, why).with_error(ERR_REWRITE_NOT_APPLIED)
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
fn from_upstream(
    h: &Host,
    s: &mut Call,
    flags: u32,
    bytes: &[u8],
    out: &mut Out<'_>,
) -> Result<(), Fail> {
    if s.connect.is_some() {
        return connect_piece(s, flags, bytes, out);
    }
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
        let content_type = if s.binding == Binding::Grpc {
            "application/grpc".to_owned()
        } else {
            content_type.unwrap_or_else(|| "application/json".to_owned())
        };
        out.put_pair(generic::PAIR, "content-type", content_type.as_bytes())?;
        return Ok(());
    }
    if s.binding == Binding::Grpc && flags & plane::P_ERROR != 0 && s.responded {
        let (status, text) = refusal_of(bytes);
        grpc::trailers(out, &RpcFail::refused(status, &text))?;
        s.grpc_ended = true;
        return out.put(tag::END, &[]).map_err(Fail::from);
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
    if s.failed || s.grpc_ended {
        return Ok(());
    }
    if flags & plane::P_BODY != 0 && !bytes.is_empty() {
        if s.binding == Binding::Grpc {
            s.grpc_pending.extend_from_slice(bytes);
            if s.op.streams() {
                grpc_events(s, out)?;
            }
        } else {
            out.put(tag::BODY, bytes)?;
        }
        s.received_bytes = s.received_bytes.saturating_add(bytes.len() as u64);
        if tracks(s.op) {
            let room = CAPTURE_MAX.saturating_sub(s.captured.len());
            let (head, rest) = bytes.split_at(bytes.len().min(room));
            s.captured.extend_from_slice(head);
            s.seen_tail.extend_from_slice(rest);
            if s.seen_tail.len() > TAIL_MAX {
                let over = s.seen_tail.len() - TAIL_MAX;
                s.seen_tail.drain(..over);
            }
        }
    }
    if flags & plane::P_END != 0 {
        if s.binding == Binding::Grpc && !s.grpc_ended {
            if !s.op.streams() {
                match grpc::answer(s.op, &s.grpc_pending) {
                    Ok(message) => grpc_message(out, &message)?,
                    Err(fail) => {
                        grpc::trailers(out, &fail)?;
                        out.put(tag::END, &[])?;
                        s.grpc_ended = true;
                    }
                }
            } else if !s.grpc_pending.is_empty() {
                grpc::trailers(
                    out,
                    &RpcFail::refused(500, "the agent ended an incomplete event"),
                )?;
                out.put(tag::END, &[])?;
                s.grpc_ended = true;
            }
            if !s.grpc_ended {
                out.put(tag::TRAILERS, &[])?;
                out.put_pair(generic::PAIR, "grpc-status", b"0")?;
            }
        }
        if !s.grpc_ended {
            out.put(tag::END, &[])?;
        }

        wire::usage(out, CLASS_REQUEST_BYTES, s.sent_bytes)?;
        wire::usage(out, CLASS_RESPONSE_BYTES, s.received_bytes)?;
        if let Some(agent) = s.agent.clone() {
            record_task(h, s, &agent, out)?;
        }
    }
    Ok(())
}

/// The operations whose answer names a task the plane keeps a record of: a create (or a message continuing a
/// task) and the relayed verbs on one task.
const fn tracks(op: Op) -> bool {
    matches!(
        op,
        Op::Send | Op::Stream | Op::GetTask | Op::CancelTask | Op::Subscribe
    )
}

/// WBS P r12 (d): what the relayed answer said about its task. A fresh task's record names its agent; the record
/// keeps the last state seen, with ttl 0 while the task is active and the terminal TTL once it has ended; each
/// state seen that the record did not hold is one entry of the task's event chain.
fn record_task(h: &Host, s: &Call, agent: &str, out: &mut Out<'_>) -> Result<(), Fail> {
    if !tracks(s.op) {
        return Ok(());
    }
    let mut seen: Seen = task::seen_in(&s.captured);
    if !s.seen_tail.is_empty() {
        // The tail starts mid-line: read it from its first line break.
        let from = s
            .seen_tail
            .iter()
            .position(|b| *b == b'\n')
            .map_or(s.seen_tail.len(), |i| i + 1);
        seen.absorb(task::seen_in(&s.seen_tail[from..]));
    }
    // A create names its task in the answer; a verb on a task (or a message continuing one) names it in the request.
    let fresh = s.op.creates_task() && s.task.is_none();
    let id = if fresh {
        seen.id.clone().or_else(|| proto::task_id_of(&s.captured))
    } else {
        s.task.clone()
    };
    let Some(id) = id else {
        return Ok(());
    };
    let moved = seen.state.filter(|state| Some(*state) != s.held_state);
    if fresh || moved.is_some() {
        let state = seen.state.or(s.held_state);
        store_task(out, &id, agent, state, task::ttl_for(state))?;
    }
    if fresh {
        out.put_fact_text(plane::F_TASK_ID, &id)?;
    }
    if let Some(state) = moved {
        let entry = task::event_entry(
            h.now_s(),
            task::event_kind(s.held_state, state),
            seen.context.as_deref().unwrap_or_default(),
            agent,
            state,
        );
        store_chain(out, &id, &entry)?;
    }
    Ok(())
}

/// Record, in the caller's scope, which agent holds `task` and the last state seen (`<agent>` or
/// `<agent>\n<state>`), with `ttl_s` 0 while it is active and the terminal TTL once it has ended.
fn store_task(
    out: &mut Out<'_>,
    task: &str,
    agent: &str,
    state: Option<&str>,
    ttl_s: u64,
) -> Result<(), Fail> {
    let key = task::record_key(task);
    let mut tail = Vec::with_capacity(key.len() + agent.len() + 16);
    tail.extend_from_slice(key.as_bytes());
    tail.extend_from_slice(agent.as_bytes());
    if let Some(state) = state {
        tail.push(b'\n');
        tail.extend_from_slice(state.as_bytes());
    }
    out.put_pod_tail(
        tag::STORE,
        &StoreRec {
            flags: plane::LK_CALLER,
            key_len: u32::try_from(key.len()).map_err(|_| Fail::unsupported())?,
            ttl_s,
        },
        &tail,
    )?;
    Ok(())
}

/// Append one entry to the caller's event chain of `task` (STORE `LK_CHAIN`: ttl 0, core frames and seals it).
fn store_chain(out: &mut Out<'_>, task: &str, entry: &[u8]) -> Result<(), Fail> {
    let key = task::chain_key(task);
    let mut tail = Vec::with_capacity(key.len() + entry.len());
    tail.extend_from_slice(key.as_bytes());
    tail.extend_from_slice(entry);
    out.put_pod_tail(
        tag::STORE,
        &StoreRec {
            flags: plane::LK_CALLER | plane::LK_CHAIN,
            key_len: u32::try_from(key.len()).map_err(|_| Fail::unsupported())?,
            ttl_s: 0,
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
                        // `<agent>`, or `<agent>\n<state>` once a state was seen.
                        if let Some(v) = value {
                            let text = String::from_utf8_lossy(v);
                            let (agent, state) =
                                text.split_once('\n').unwrap_or((text.as_ref(), ""));
                            s.held_state = task::state_word(state);
                            hit = Some(agent.to_owned());
                        }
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
            Stage::Connecting if flags & plane::P_TRUST != 0 => {
                let Some(report) = s.connect.as_ref().and_then(|c| c.trust(bytes)) else {
                    return Ok(());
                };
                let agent = s.connect.as_ref().map(|c| c.agent().to_owned());
                s.stage = Stage::Answered;
                s.responded = true;
                wire::respond(out, 200, "application/json", &report)?;
                wire::audit(
                    out,
                    plane::AUDIT_APPLIED,
                    connect::AUDIT_ACTION,
                    agent.as_deref().unwrap_or_default(),
                )
            }
            Stage::Healthing if flags & plane::P_LOOKUP != 0 => {
                let Some(read) = s.health.as_mut() else {
                    return Ok(());
                };
                if let Some(report) = read.step(bytes, out)? {
                    s.stage = Stage::Answered;
                    s.responded = true;
                    wire::respond(out, 200, "application/json", &report)?;
                    wire::audit(
                        out,
                        plane::AUDIT_APPLIED,
                        health::AUDIT_ACTION,
                        "task_event",
                    )?;
                }
                Ok(())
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

/// The agent's answer to a `connect` card fetch, piece by piece. Nothing is relayed to the
/// operator: the card is held, and the verb answers with its report (or the fetch's failure).
fn connect_piece(s: &mut Call, flags: u32, bytes: &[u8], out: &mut Out<'_>) -> Result<(), Fail> {
    if flags & plane::P_HEAD != 0 {
        let Some((status, _, retry_after)) = upstream_head(bytes) else {
            s.failed = true;
            let v = Verdict {
                verdict: plane::ATT_RETRY,
                class: plane::FC_PROTOCOL,
                retry_after_s: 0,
            };
            return wire::attempt(out, v, "the upstream head carried no status");
        };
        // An agent that is down or throttling is core's to retry, as for any call to it; any
        // answer the agent did give (a 404 for its card included) is what the operator is told.
        let verdict = classify(status, retry_after.as_deref());
        if verdict.verdict == plane::ATT_RETRY {
            s.failed = true;
            return wire::attempt(out, verdict, &format!("the agent answered {status}"));
        }
        if let Some(connect) = s.connect.as_mut() {
            connect.head(status);
        }
        return Ok(());
    }
    if flags & plane::P_ERROR != 0 {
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
    if flags & plane::P_BODY != 0 {
        if let Some(connect) = s.connect.as_mut() {
            connect.body(bytes);
        }
        s.received_bytes = s.received_bytes.saturating_add(bytes.len() as u64);
    }
    if flags & plane::P_END != 0 {
        let finished = match s.connect.as_mut() {
            Some(connect) => connect.finish(out)?,
            None => None,
        };
        if let Some((status, body)) = finished {
            s.stage = Stage::Answered;
            s.responded = true;
            wire::respond(out, status, "application/json", &body)?;
            let agent = s.agent.clone().unwrap_or_default();
            wire::audit(out, plane::AUDIT_REJECTED, connect::AUDIT_ACTION, &agent)?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/push_tests.rs"]
mod push_tests;

#[cfg(test)]
#[path = "tests/health_tests.rs"]
mod health_tests;

fn grpc_message<W: Writer>(out: &mut W, bytes: &[u8]) -> Result<(), Fail> {
    out.put_pod_tail(
        tag::MSG,
        &plane::MsgRec {
            flags: plane::MSG_BINARY | plane::MSG_FIN,
            _r: 0,
        },
        bytes,
    )
    .map_err(Fail::from)
}

fn grpc_events<W: Writer>(s: &mut Call, out: &mut W) -> Result<(), Fail> {
    while let Some((at, size)) = s
        .grpc_pending
        .windows(2)
        .position(|w| w == b"\n\n")
        .map(|at| (at, 2))
        .or_else(|| {
            s.grpc_pending
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|at| (at, 4))
        })
    {
        let event: Vec<_> = s.grpc_pending.drain(..at + size).collect();
        let text = String::from_utf8_lossy(&event);
        let data = text
            .lines()
            .filter_map(|line| line.strip_prefix("data:"))
            .map(str::trim_start)
            .collect::<Vec<_>>()
            .join("\n");
        if data.is_empty() {
            continue;
        }
        match grpc::answer(s.op, data.as_bytes()) {
            Ok(message) => grpc_message(out, &message)?,
            Err(fail) => {
                grpc::trailers(out, &fail)?;
                out.put(tag::END, &[])?;
                s.grpc_ended = true;
                break;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod grpc_conformance {
    use super::*;
    use busbar_plugin_abi::records::Reply;

    #[test]
    fn c_plane_trailers_two_messages_then_refusal() {
        let mut call = Call {
            binding: Binding::Grpc,
            op: Op::Stream,
            ..Call::default()
        };
        let event = b"data: {\"result\":{\"task\":{\"id\":\"t\",\"status\":{\"state\":\"TASK_STATE_WORKING\"}}}}\n\n";
        call.grpc_pending.extend_from_slice(event);
        call.grpc_pending.extend_from_slice(event);
        call.grpc_pending.extend_from_slice(
            b"data: {\"error\":{\"code\":-32001,\"message\":\"task missing\"}}\n\n",
        );
        let mut out = Reply::new();
        grpc_events(&mut call, &mut out).expect("stream");
        let records: Vec<_> = Records::new(out.as_bytes())
            .map(|r| r.expect("record"))
            .collect();
        assert_eq!(records.iter().filter(|r| r.tag == tag::MSG).count(), 2);
        assert_eq!(records.iter().filter(|r| r.tag == tag::TRAILERS).count(), 1);
        assert_eq!(records.last().expect("end").tag, tag::END);
        let fields: Vec<_> = records
            .iter()
            .filter(|r| r.tag == generic::PAIR)
            .map(|r| r.pair().expect("pair"))
            .collect();
        assert!(fields
            .iter()
            .any(|(name, value)| *name == "grpc-status" && *value == b"5"));
        assert!(fields
            .iter()
            .any(|(name, value)| *name == "grpc-message" && *value == b"task%20missing"));
        assert!(fields
            .iter()
            .any(|(name, value)| *name == "grpc-status-details-bin" && !value.is_empty()));
        assert!(call.grpc_ended);
    }

    #[test]
    fn grpc_stream_preserves_split_event_boundaries() {
        let mut call = Call {
            binding: Binding::Grpc,
            op: Op::Stream,
            ..Call::default()
        };
        let mut out = Reply::new();
        call.grpc_pending
            .extend_from_slice(b"data: {\"result\":{\"task\":{\"id\":\"t\"}}}");
        grpc_events(&mut call, &mut out).expect("partial");
        assert!(out.as_bytes().is_empty());
        call.grpc_pending.extend_from_slice(b"\r\n\r\n");
        grpc_events(&mut call, &mut out).expect("complete");
        assert_eq!(
            Records::new(out.as_bytes())
                .next()
                .expect("message")
                .expect("record")
                .tag,
            tag::MSG
        );
    }
}
