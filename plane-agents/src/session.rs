// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `Plane` session driver for A2A (JSON-RPC, HTTP+JSON, gRPC) and AG-UI browser lines.
//! Coordinates classification, grant/task-ownership lookup, trust gating, card re-verification, relay/translation, and task/push state.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::sync::Arc;

use crate::json::Value;
use busbar_plugin_sdk::fail::{fact, refused, Fail};
use busbar_plugin_sdk::host::{CryptoErr, HostExt};
use busbar_plugin_sdk::plane;
use busbar_plugin_sdk::spans::Span;
use busbar_plugin_sdk::typed::plane::{
    Answer, Answers, Body, CandidateTarget, Held, Out, Piece, Plane, Req, Res, Sink, Staged,
    Target, APPLIED, CONFLICT, MX_ADD, PRED_EQUALS, REC_CALLER,
};
use busbar_plugin_sdk::typed::Ctx;

use crate::attempt::{classify, Verdict};
use crate::card_verify::{self, Asked};
use crate::connect::{self, Connect};
use crate::dialect::{
    chat, AdmittedRun, BrowserLine, RunExchange, RunSubmission, CARRIED, RUN_PROTOCOL,
};
use crate::fronted;
use crate::grpc;
use crate::health::{self, Health};
use crate::ir::ContentFacts;
use crate::json::{self, Unread};
use crate::leg::{self, Leg, Reach};
use crate::list;
use crate::migrate::{Mechanism, Protocol};
use crate::projection::{self, Projection, Unfit};
use crate::proto::{self, Binding, Op, Parsed, RpcFail};
use crate::push::{self, Callback};
use crate::task;
use crate::wire::{self, commit, upstream_head, OutSink};
use crate::{route, A2a, CLASS_REQUEST_BYTES, CLASS_RESPONSE_BYTES, CLASS_TASKS};

const ERR_REWRITE_NOT_APPLIED: u16 = 7045;
const ERR_REWRITE_UNREADABLE: u16 = 7046;
const TASK_REWRITE_REFUSAL: &str = "the request could not be rewritten for the agent";
const ERR_PUSH_MINT: u16 = 7050;
// Consecutive lost commits after which a call stops reading its row again: a store that refuses every commit must
// not keep the exchange going.
const RELOADS_MAX: u32 = 3;
const CHECK_GATE: u32 = 1;
const CHECK_VERIFY: u32 = 2;
const CHECK_RESIGHTED: u32 = 3;
const CARD_ACTION: &str = "agent.card";
const CALL_EXCHANGE: u32 = 1;
const NOT_SERVING: u16 = 403;
const CALL_ACTION: &str = "agent.call";
const NOT_VERIFIED: &str = "its card no longer verifies against its pin";
const UNPINNED: &str = "it is unpinned, so its card cannot be verified";

type Sha256<'a> = &'a dyn Fn(&[u8]) -> Result<[u8; 32], Fail>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Stage {
    #[default]
    Answered,
    Entitling,
    Looking,
    Listing,
    Judging,
    Trusting,
    Forwarded,
    Connecting,
    Healthing,
    Delivering,
}

/// Per-request session state for an A2A or AG-UI call.
#[derive(Debug, Default)]
pub struct Call {
    browser_line: Option<BrowserLine>,
    binding: Binding,
    screen_output: bool,
    op: Op,
    task: Option<String>,
    rpc_id: Option<String>,
    agent: Option<String>,
    unnamed: Vec<String>,
    http_method: &'static str,
    tail: String,
    body: Vec<u8>,
    held_body: Option<Held>,
    read: Option<Result<Value, Unread>>,
    upstream_body: Option<Vec<u8>>,
    // The call as `take_leg` translated it, for the first attempt to send.
    outbound: Option<leg::Outbound>,
    // `body` as `request` or a rewrite read it, for the first attempt to run.
    admitted_run: Option<AdmittedRun>,
    rewrote: bool,
    #[cfg(test)]
    test_rewrite_limit: Option<usize>,
    version: Option<Vec<u8>>,
    extensions: Option<Vec<u8>>,
    callback: Option<Callback>,
    stage: Stage,
    failed: bool,
    responded: bool,
    // Buffered until the first event or whole body so a pre-first-event failure can still fail the attempt.
    held_head: Option<(u16, String)>,
    dialled: bool,
    cut: bool,
    recorded: bool,
    delivered_state: Option<&'static str>,
    held_state: Option<&'static str>,
    held_at: Option<u64>,
    held_context: Option<String>,
    tenant: Option<String>,
    held_tenant: Option<String>,
    held_record: Option<Vec<u8>>,
    context_basis: Option<Vec<u8>>,
    pending_context: Option<String>,
    pending_context_record: Option<Vec<u8>>,
    context_check: u32,
    record_check: u32,
    pending_state: Option<&'static str>,
    pending_records: std::collections::BTreeMap<u32, PendingRecord>,
    // A lost commit's row is being read again; `unrecorded` is the newest observation waiting for it.
    refreshing: bool,
    reloads: u32,
    unrecorded: task::Seen,
    upstream_json: bool,
    ids: Option<task::Ids>,
    withheld: Vec<u8>,
    withheld_searched: usize,
    sse_after_cr: bool,
    health: Option<Health>,
    connect: Option<Connect>,
    list: list::Query,
    list_refused: Option<RpcFail>,
    now_ns: u64,
    look: Option<Look>,
    base: String,
    sent_bytes: u64,
    received_bytes: u64,
    grpc_pending: Vec<u8>,
    grpc_searched: usize,
    grpc_ended: bool,
    push_set: Option<push::SetCfg>,
    push_named: Option<Result<String, RpcFail>>,
    push_lookup: Option<push::Lookup>,
    push_reservation: Option<push::Reservation>,
    push_target: bool,
    mirror: Option<Vec<u8>>,
    onward: Option<push::Onward>,
    v1: bool,
    rpc03: bool,
    rest_v03_proto: bool,
    far: Option<Leg>,
    interface: Option<Arc<str>>,
    interface_tenant: Option<Arc<str>>,
    answer: Option<leg::Answer>,
    events_scratch: Vec<Vec<u8>>,
    mirror_of: Option<(String, String, String)>,
    run: Option<Run>,
}

#[derive(Debug)]
struct PendingRecord {
    id: String,
    agent: String,
    from_state: Option<&'static str>,
    state: Option<&'static str>,
    moved: Option<&'static str>,
    context: Option<String>,
    chain_context: String,
    at: u64,
    key_len: usize,
    record: Vec<u8>,
}

struct Run(RunExchange);

impl std::fmt::Debug for Run {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Run")
    }
}

impl Call {
    fn body_bytes(&self) -> &[u8] {
        self.held_body
            .as_ref()
            .map_or(self.body.as_slice(), Held::get)
    }

    fn set_body(&mut self, bytes: Vec<u8>) {
        self.held_body = None;
        self.body = bytes;
    }

    // Requires an exact 1:1 ENTITLE_ANS per asked check; a missing check is never treated as "not granted".
    fn choose(&mut self, answered: &[(u32, bool)]) -> Result<(), RpcFail> {
        let asked = std::mem::take(&mut self.unnamed);
        let whole = answered.len() == asked.len()
            && (1..)
                .take(asked.len())
                .all(|check: u32| answered.iter().filter(|(c, _)| *c == check).count() == 1);
        if !whole {
            return Err(RpcFail::invalid_params(&format!(
                "the caller's grants were not all answered: {NAME_THE_AGENT}"
            )));
        }
        let mut granted = (1..)
            .zip(asked)
            .filter(|(check, _)| answered.contains(&(*check, true)))
            .map(|(_, agent)| agent);
        match (granted.next(), granted.next()) {
            (Some(agent), None) => {
                self.agent = Some(agent);
                Ok(())
            }
            (None, _) => Err(RpcFail::invalid_params(NAME_THE_AGENT)),
            (Some(_), Some(_)) => Err(RpcFail::invalid_params(&format!(
                "the caller is granted more than one agent: {NAME_THE_AGENT}"
            ))),
        }
    }

    fn rpc_id_value(&self) -> Option<Value> {
        self.rpc_id.as_deref().and_then(json::id_value)
    }

    fn caller_leg(&self) -> Leg {
        Leg::new(self.binding, self.binding == Binding::Grpc || self.v1)
    }

    // gRPC calls are held and relayed internally as A2A 1.0 JSON-RPC.
    fn relay(&self) -> Leg {
        match self.binding {
            Binding::Grpc => Leg::new(Binding::JsonRpc, true),
            _ => self.caller_leg(),
        }
    }

    fn named_task(&self) -> Option<(&str, &str)> {
        let ids = self.ids.as_ref()?;
        Some((ids.ours.as_str(), ids.far.as_deref()?))
    }

    fn prepare_body(
        &self,
        body: &[u8],
        read: Option<&Result<Value, Unread>>,
    ) -> Result<Option<Vec<u8>>, task::RequestRewriteError> {
        let named = self.named_task();
        if self.mirror.is_some() || (named.is_none() && !self.op.creates_task()) || body.is_empty()
        {
            return Ok(None);
        }
        let parsed;
        let read = match read {
            Some(read) => read,
            None => {
                parsed = json::parse(body);
                &parsed
            }
        };
        let Ok(root) = read else {
            return Ok(None);
        };
        let limit = body.len().max(leg::HELD_MAX);
        #[cfg(test)]
        let limit = self.test_rewrite_limit.unwrap_or(limit);
        let relay = self.relay();
        task::to_agent(
            self.op,
            relay.binding != Binding::Rest,
            relay.v1,
            root,
            named,
            limit,
        )
    }

    fn take_leg(&mut self, word: u64, paths: &leg::Paths) -> Result<(), RpcFail> {
        self.far = None;
        self.interface = None;
        self.interface_tenant = None;
        self.outbound = None;
        let relay = self.relay();
        match leg::reach(word, self.caller_leg(), relay) {
            Reach::Undeclared => Ok(()),
            Reach::Over(leg) if leg == relay => {
                self.interface = paths.get_shared(leg);
                self.interface_tenant = paths.tenant_shared(leg);
                Ok(())
            }
            Reach::Over(leg) => {
                self.interface = paths.get_shared(leg);
                self.interface_tenant = paths.tenant_shared(leg);
                if self.mirror.is_none() {
                    self.outbound = Some(self.translated(leg)?);
                }
                self.far = Some(leg);
                Ok(())
            }
            Reach::Unreachable => Err(RpcFail::refused(
                502,
                &format!(
                    "fronted agent `{}` cannot be reached: its verified card declares no binding busbar has a \
                     client for",
                    self.agent.as_deref().unwrap_or_default()
                ),
            )),
        }
    }

    fn translated(&self, to: Leg) -> Result<leg::Outbound, RpcFail> {
        let named = self.named_task();
        let tail = named.and_then(|(ours, far)| task::tail_to_agent(&self.tail, ours, far));
        leg::request_bound_with_tenant(
            self.op,
            self.relay(),
            to,
            self.upstream_body
                .as_deref()
                .unwrap_or_else(|| self.body_bytes()),
            tail.as_deref().unwrap_or(self.tail.as_str()),
            self.rpc_id.as_deref(),
            named.map(|(_, far)| leg::TaskBinding {
                far,
                tenant: self.held_tenant.as_deref(),
            }),
            self.interface_tenant.as_deref(),
        )
    }

    fn refuse(&mut self, out: &mut dyn OutSink, fail: &RpcFail) -> Result<(), Fail> {
        drop(self.push_lookup.take());
        drop(self.push_reservation.take());
        self.stage = Stage::Answered;
        self.responded = true;
        if self.screen_output {
            state_error(out, fail)?;
        }
        if self.browser_line.is_some() {
            return wire::respond(
                out,
                fail.http,
                "application/json",
                &BrowserLine::error(fail),
            );
        }
        if self.binding == Binding::Grpc {
            return grpc::refuse(out, fail);
        }
        let id = fail.id.clone().or_else(|| self.rpc_id_value());
        let body = if self.binding == Binding::Rest && !self.v1 && fail.code == -32002 {
            proto::rest03_task_not_cancelable_body(fail)
        } else {
            proto::error_body(self.binding, id.as_ref(), fail)
        };
        if self.rpc03 && fail.code != proto::CODE_REFUSED {
            return rpc03_error(out, self.op.streams(), &body);
        }
        wire::respond(
            out,
            proto::answer_status(self.binding, fail),
            "application/json",
            &body,
        )
    }
}

// A2A 0.3 JSON-RPC errors return HTTP 200; stream verbs wrap the error in a single SSE event (A2A 0.3 §7.2).
fn rpc03_error(out: &mut dyn OutSink, stream: bool, body: &[u8]) -> Result<(), Fail> {
    if stream {
        return wire::respond(out, 200, "text/event-stream", &sse_event(body));
    }
    wire::respond(out, 200, "application/json", body)
}

fn sse_event(body: &[u8]) -> Vec<u8> {
    let mut event = Vec::with_capacity(body.len() + 16);
    let mut rest = body;
    loop {
        event.extend_from_slice(b"data: ");
        let Some(i) = memchr::memchr2(b'\r', b'\n', rest) else {
            event.extend_from_slice(rest);
            event.push(b'\n');
            break;
        };
        event.extend_from_slice(&rest[..i]);
        event.push(b'\n');
        if rest[i] == b'\r' && rest.get(i + 1) == Some(&b'\n') {
            rest = &rest[i + 2..];
        } else {
            rest = &rest[i + 1..];
        }
    }
    event.push(b'\n');
    event
}

/// A2A 1.0 JSON-RPC methods contain no slash; missing or slash-delimited
/// methods indicate A2A 0.3.
fn spelled_v1(root: &Value) -> bool {
    root.get("method")
        .and_then(|m| m.as_str())
        .is_some_and(|m| !m.contains('/'))
}

fn entitle_agent(call: &mut Call, out: &mut dyn OutSink) -> Result<(), Fail> {
    let agent = call.agent.as_deref().ok_or_else(Fail::unsupported)?;
    out.entitle(1, &grant(agent))?;
    call.stage = Stage::Entitling;
    Ok(())
}

const NAME_THE_AGENT: &str = "name the agent: /a2a/agents/{agent} (or ?agent=)";

// Cap unnamed-agent ENTITLE fan-out to <= 1/16 of the 1 MiB output limit and well below the 16 MiB reply limit.
const UNNAMED_MAX: usize = 256;
const UNNAMED_ASK_BYTES: usize = (8usize + 8 + 6 + 64).div_ceil(8) * 8;
const UNNAMED_ANS_BYTES: usize = 8 + 8;
const _: () = assert!(UNNAMED_MAX * UNNAMED_ASK_BYTES <= (1 << 20) / 16);
const _: () = assert!(UNNAMED_MAX * UNNAMED_ANS_BYTES <= 16 << 20);

impl A2a {
    fn unresolvable(&self, agent: Option<&str>) -> Option<RpcFail> {
        match agent {
            Some(agent) if !self.agents.contains_key(agent) => {
                Some(RpcFail::refused(404, &format!("no such agent: {agent}")))
            }
            None if self.agents.is_empty() || self.agents.len() > UNNAMED_MAX => {
                Some(RpcFail::invalid_params(NAME_THE_AGENT))
            }
            _ => None,
        }
    }

    fn entitle(&self, call: &mut Call, out: &mut dyn OutSink) -> Result<(), Fail> {
        if call.agent.is_some() {
            return entitle_agent(call, out);
        }
        for (check, agent) in (1..).zip(self.agents.keys()) {
            out.entitle(check, &grant(agent))?;
        }
        call.unnamed = self.agents.keys().cloned().collect();
        call.stage = Stage::Entitling;
        Ok(())
    }
}

const RUN_INVALID: &str = "the body is not a valid AG-UI RunAgentInput";
const CHAT_INVALID: &str =
    "the body is not a valid useChat request: it needs an id and messages whose parts are all text";

const RUN_ID_BYTES: usize = 8;

fn run_id(random: &[u8; RUN_ID_BYTES]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut id = String::with_capacity(4 + 2 * RUN_ID_BYTES);
    id.push_str("run-");
    for byte in random {
        id.push(char::from(HEX[usize::from(byte >> 4)]));
        id.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    id
}

/// `None` when `input` is no run this plane admits.
fn observe_run(
    input: &[u8],
    flags: u32,
    out: &mut dyn OutSink,
) -> Result<Option<AdmittedRun>, Fail> {
    let Ok(submission) = RunSubmission::parse(input) else {
        return Ok(None);
    };
    let content = ContentFacts {
        messages: submission.messages(),
        parts: submission.parts(),
    };
    content.observe(out)?;
    if flags & plane::RQ_PROJECT != 0 {
        let conversation = submission.conversation().map_err(|_| Fail::unsupported())?;
        run_facts(&conversation, content, submission.text_complete(), out)?;
        put_tool_count(submission.tools() as u64, out)?;
        out.conversation(&conversation)?;
    }
    Ok(Some(submission.into_admitted()))
}

fn run_facts(
    conversation: &[u8],
    content: ContentFacts,
    complete: bool,
    out: &mut dyn OutSink,
) -> Result<(), Fail> {
    let text = std::str::from_utf8(conversation).unwrap_or_default();
    out.fact(fact::PJ_TOTAL_CHARS, text.chars().count() as u64)?;
    out.fact(fact::PJ_STREAM, 1)?;
    out.fact(fact::PJ_TEXT_COMPLETE, u64::from(complete))?;
    content.project(out)
}

fn speaks_ag_ui(agent: &str) -> RpcFail {
    let line = BrowserLine::RUN_ROUTE
        .strip_suffix("{agent_id}")
        .unwrap_or(BrowserLine::RUN_ROUTE);
    RpcFail::refused(
        400,
        &format!("agent `{agent}` speaks ag-ui; call {line}{agent}"),
    )
}

fn no_card(agent: &str) -> Vec<u8> {
    #[derive(serde::Serialize)]
    struct NoCardError<'a> {
        code: &'static str,
        message: &'a str,
    }
    #[derive(serde::Serialize)]
    struct NoCard<'a> {
        agent: &'a str,
        error: NoCardError<'a>,
    }
    let message = format!(
        "agent `{agent}` speaks ag-ui and publishes no card, so there is nothing to connect to; \
         approve it in config under trust.agents.{agent}.items"
    );
    busbar_plugin_sdk::json::to_vec(&NoCard {
        agent,
        error: NoCardError {
            code: "no_card",
            message: message.as_str(),
        },
    })
    .unwrap_or_default()
}

trait ReqView<'a> {
    fn route(&self) -> u32;
    fn flags(&self) -> u32;
    fn method(&self) -> &'a str;
    fn path(&self) -> &'a str;
    fn query(&self) -> &'a str;
    fn headers(&self) -> impl Iterator<Item = (&'a str, &'a [u8])> + 'a;
    fn candidate_target(&self) -> Option<CandidateTarget<'a>>;
}

impl<'a> ReqView<'a> for Req<'a> {
    fn route(&self) -> u32 {
        Req::route(self)
    }
    fn flags(&self) -> u32 {
        Req::flags(self)
    }
    fn method(&self) -> &'a str {
        Req::method(self)
    }
    fn path(&self) -> &'a str {
        Req::path(self)
    }
    fn query(&self) -> &'a str {
        Req::query(self)
    }
    fn headers(&self) -> impl Iterator<Item = (&'a str, &'a [u8])> + 'a {
        Req::headers(self)
    }
    fn candidate_target(&self) -> Option<CandidateTarget<'a>> {
        Req::candidate_target(self)
    }
}

#[cfg(test)]
impl<'a> ReqView<'a> for busbar_plugin_sdk::plane::PlaneReq<'a> {
    fn route(&self) -> u32 {
        self.route
    }
    fn flags(&self) -> u32 {
        self.flags
    }
    fn method(&self) -> &'a str {
        self.method.get()
    }
    fn path(&self) -> &'a str {
        self.path.get()
    }
    fn query(&self) -> &'a str {
        self.query.get()
    }
    fn headers(&self) -> impl Iterator<Item = (&'a str, &'a [u8])> + 'a {
        self.headers
            .get()
            .iter()
            .map(|p| (p.name.get(), p.value.get()))
    }
    fn candidate_target(&self) -> Option<CandidateTarget<'a>> {
        None
    }
}

impl A2a {
    fn ag_ui(&self, agent: Option<&str>) -> bool {
        agent
            .and_then(|name| self.agents.get(name))
            .is_some_and(|agent| agent.protocol == Protocol::AgUi)
    }

    // Checked only after grant/task lookup so ungranted callers learn nothing about the agent's protocol.
    fn admit_a2a(&self, s: &mut Call, out: &mut dyn OutSink) -> Result<(), Fail> {
        if self.ag_ui(s.agent.as_deref()) {
            let agent = s.agent.clone().unwrap_or_default();
            s.refuse(out, &speaks_ag_ui(&agent))?;
            return wire::audit(out, plane::AUDIT_REJECTED, action_of(s.op), &agent);
        }
        admit(s, out)
    }

    // AG-UI agents have no card; core's Verify step on FORWARD serves as the trust gate.
    fn browser_granted(
        &self,
        s: &mut Call,
        line: BrowserLine,
        out: &mut dyn OutSink,
    ) -> Result<(), Fail> {
        let agent = s.agent.clone().unwrap_or_default();
        if !self.ag_ui(Some(&agent)) {
            s.refuse(out, &line.incompatible(crate::UPSTREAM_DIALECT))?;
            return wire::audit(out, plane::AUDIT_REJECTED, CALL_ACTION, &agent);
        }
        wire::forward_as(out, &agent, true, CALL_ACTION)?;
        s.stage = Stage::Forwarded;
        Ok(())
    }

    fn browser_request<'a>(
        &self,
        h: &impl HostExt,
        req: &impl ReqView<'a>,
        line: BrowserLine,
        body: Body<'_>,
        out: &mut dyn OutSink,
    ) -> Result<Call, Fail> {
        let mut call = Call {
            browser_line: Some(line),
            screen_output: req.flags() & plane::RQ_OUTPUT != 0,
            ..Call::default()
        };
        let registered = line
            .agent(req.path())
            .and_then(|name| self.agents.get_key_value(name));
        let Some((name, agent)) = registered else {
            call.refuse(out, &RpcFail::refused(404, "no such agent"))?;
            return Ok(call);
        };
        let mut origins = req
            .headers()
            .filter(|(name, _)| name.eq_ignore_ascii_case("origin"))
            .map(|(_, value)| value);
        if let Some(origin) = origins.next() {
            if origins.next().is_some()
                || !std::str::from_utf8(origin).is_ok_and(|value| {
                    crate::dialect::origin_admitted(value, &agent.browser_origins)
                })
            {
                call.refuse(
                    out,
                    &RpcFail::refused(403, "origin is not allowed for this agent"),
                )?;
                wire::audit(out, plane::AUDIT_REJECTED, CALL_ACTION, name)?;
                return Ok(call);
            }
        }
        call.agent = Some(name.clone());
        let bytes = body.get();
        let run_body: Cow<'_, [u8]> = match line {
            BrowserLine::Run => Cow::Borrowed(bytes),
            BrowserLine::Chat => {
                let Ok(random) = h.random::<RUN_ID_BYTES>() else {
                    call.refuse(out, &RpcFail::refused(503, "the run could not be started"))?;
                    wire::audit(out, plane::AUDIT_REJECTED, CALL_ACTION, name)?;
                    return Ok(call);
                };
                match chat::to_run_input(bytes, &run_id(&random)) {
                    Ok(input) => Cow::Owned(input),
                    Err(_) => {
                        call.refuse(out, &RpcFail::invalid_request(CHAT_INVALID))?;
                        wire::audit(out, plane::AUDIT_REJECTED, CALL_ACTION, name)?;
                        return Ok(call);
                    }
                }
            }
        };
        call.admitted_run = observe_run(&run_body, req.flags(), out)?;
        if call.admitted_run.is_none() {
            let why = match line {
                BrowserLine::Run => RUN_INVALID,
                BrowserLine::Chat => CHAT_INVALID,
            };
            call.refuse(out, &RpcFail::invalid_request(why))?;
            wire::audit(out, plane::AUDIT_REJECTED, CALL_ACTION, name)?;
            return Ok(call);
        }
        match run_body {
            Cow::Borrowed(_) => {
                if let Some(held) = body.hold() {
                    call.held_body = Some(held);
                } else {
                    call.body = bytes.to_vec();
                }
            }
            Cow::Owned(input) => call.body = input,
        }
        entitle_agent(&mut call, out)?;
        Ok(call)
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Step {
    #[default]
    Fetching,
    Verifying,
    Resighted,
    Passed,
    Done,
}

#[derive(Debug)]
struct Look {
    pin: Mechanism,
    probe: bool,
    status: u16,
    card: Vec<u8>,
    legs: u64,
    paths: Option<Arc<leg::Paths>>,
    for_rewrite: Option<Value>,
    over: bool,
    step: Step,
}

impl Look {
    fn call(pin: Mechanism) -> Look {
        Look {
            pin,
            probe: false,
            status: 0,
            card: Vec::new(),
            legs: 0,
            paths: None,
            for_rewrite: None,
            over: false,
            step: Step::Fetching,
        }
    }

    fn probe(pin: Mechanism) -> Look {
        Look {
            probe: true,
            ..Look::call(pin)
        }
    }

    fn fetching(&self) -> bool {
        self.step == Step::Fetching
    }

    fn restart(&mut self) {
        self.status = 0;
        self.card.clear();
        self.legs = 0;
        self.paths = None;
        self.for_rewrite = None;
        self.over = false;
    }

    fn body(&mut self, bytes: &[u8]) {
        let room = connect::CARD_MAX.saturating_sub(self.card.len());
        if bytes.len() > room {
            self.over = true;
        }
        self.card.extend_from_slice(&bytes[..bytes.len().min(room)]);
    }

    fn read(&self) -> Result<Value, Cow<'static, str>> {
        if !(200..300).contains(&self.status) {
            return Err(Cow::Owned(format!(
                "the agent answered its card with {}",
                self.status
            )));
        }
        if self.over {
            return Err(Cow::Borrowed(
                "the agent's card is larger than a card may be",
            ));
        }
        crate::json::parse(&self.card).map_err(|_| Cow::Borrowed(card_verify::NOT_JSON))
    }
}

fn query_param(query: &str, name: &str) -> Option<String> {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find_map(|(k, v)| (k == name).then(|| v.to_owned()))
}

fn rest_version(header: Option<&[u8]>, query: &str) -> Result<bool, RpcFail> {
    let named = header
        .map(Cow::Borrowed)
        .or_else(|| {
            query
                .split('&')
                .filter_map(|pair| pair.split_once('='))
                .find(|(key, _)| list::unquery(key).eq_ignore_ascii_case("a2a-version"))
                .map(|(_, value)| Cow::Owned(list::unquery(value).into_bytes()))
        })
        .unwrap_or_default();
    let named = named.trim_ascii();
    if named.is_empty() {
        return Ok(false);
    }
    match proto::version_major(named) {
        Some(b"0") => Ok(false),
        Some(b"1") => Ok(true),
        _ => Err(RpcFail::version_not_supported(
            "the A2A version named is not served on the HTTP+JSON binding",
        )),
    }
}

fn jsonrpc_version(header: Option<&[u8]>) -> Result<(), RpcFail> {
    let Some(named) = header.map(<[u8]>::trim_ascii).filter(|v| !v.is_empty()) else {
        return Ok(());
    };
    match proto::version_major(named) {
        Some(b"0" | b"1") => Ok(()),
        _ => Err(RpcFail::version_not_supported(
            "the A2A version named is not served on the JSON-RPC binding",
        )),
    }
}

/// Whether an HTTP+JSON operation defines the query parameter `pair` beside a body.
fn defines(op: Op, pair: &str) -> bool {
    let name = pair.split_once('=').map_or(pair, |(name, _)| name);
    op == Op::GetTask && list::unquery(name).eq_ignore_ascii_case("historyLength")
}

fn query_of(tail: &str) -> &str {
    tail.split_once('?').map_or("", |(_, query)| query)
}

// Trailing-slash POSTs (`/a2a/`, `/a2a/agents/{id}/`) match core's REST route but are JSON-RPC requests.
fn binding_of(route_id: u32, method: &str, path: &str) -> Binding {
    if grpc::method(path).is_some() {
        Binding::Grpc
    } else if route::is_json_rpc(route_id)
        || (matches!(route_id, route::AGENT_REST | route::ROOT_REST)
            && method.eq_ignore_ascii_case("POST")
            && proto::locate(path).rest == "/")
    {
        Binding::JsonRpc
    } else {
        Binding::Rest
    }
}

fn verb(method: &str) -> Option<&'static str> {
    ["GET", "POST", "DELETE"]
        .into_iter()
        .find(|verb| method.eq_ignore_ascii_case(verb))
}

trait Head<'a> {
    fn route(&self) -> u32;
    fn flags(&self) -> u32;
    fn method(&self) -> &'a str;
    fn path(&self) -> &'a str;
    fn query(&self) -> &'a str;
    fn headers(&self) -> impl Iterator<Item = (&'a str, &'a [u8])>;
    fn candidate_target(&self) -> Option<CandidateTarget<'a>> {
        None
    }
}

struct ViewHead<'r, R>(&'r R);

impl<'a, R: ReqView<'a>> Head<'a> for ViewHead<'_, R> {
    fn route(&self) -> u32 {
        self.0.route()
    }
    fn flags(&self) -> u32 {
        self.0.flags()
    }
    fn method(&self) -> &'a str {
        self.0.method()
    }
    fn path(&self) -> &'a str {
        self.0.path()
    }
    fn query(&self) -> &'a str {
        self.0.query()
    }
    fn headers(&self) -> impl Iterator<Item = (&'a str, &'a [u8])> {
        self.0.headers()
    }
    fn candidate_target(&self) -> Option<CandidateTarget<'a>> {
        self.0.candidate_target()
    }
}

trait Seeds {
    fn mono_ns(&self) -> u64;
    fn mint(&self) -> Result<[u8; task::MINT_BYTES], CryptoErr>;
}

struct HostSeeds<'h, H>(&'h H);

impl<H: HostExt> Seeds for HostSeeds<'_, H> {
    fn mono_ns(&self) -> u64 {
        self.0.mono_ns()
    }
    fn mint(&self) -> Result<[u8; task::MINT_BYTES], CryptoErr> {
        self.0.random::<{ task::MINT_BYTES }>()
    }
}

impl A2a {
    fn read_request<'a>(
        &self,
        h: &impl HostExt,
        req: &impl ReqView<'a>,
        body: Body<'_>,
        out: &mut dyn OutSink,
    ) -> Result<Call, Fail> {
        if req.route() == route::PUSH_IN {
            let token = req
                .headers()
                .find(|(name, _)| name.eq_ignore_ascii_case(push::TOKEN_FIELD))
                .map(|(_, value)| value);
            let sha256 = |bytes: &[u8]| connect::sha256(h, bytes);
            return self.push_in(h, token, req.flags(), body.get(), out, &sha256);
        }
        if let Some(line) = BrowserLine::at(req.route()) {
            return self.browser_request(h, req, line, body, out);
        }
        self.read_call_with(
            &HostSeeds(h),
            &ViewHead(req),
            body.get(),
            || body.hold(),
            out,
        )
    }

    #[cfg(test)]
    fn read_call<'a>(
        &self,
        h: &impl Seeds,
        req: &impl Head<'a>,
        body: &[u8],
        out: &mut dyn OutSink,
    ) -> Result<Call, Fail> {
        self.read_call_with(h, req, body, || None, out)
    }

    fn read_call_with<'a>(
        &self,
        h: &impl Seeds,
        req: &impl Head<'a>,
        body: &[u8],
        hold: impl FnOnce() -> Option<Held>,
        out: &mut dyn OutSink,
    ) -> Result<Call, Fail> {
        let path = req.path();
        let loc = proto::locate(path);
        let query = req.query();
        let grpc_method = grpc::method(path);
        let mut call = Call {
            binding: binding_of(req.route(), req.method(), path),
            screen_output: req.flags() & plane::RQ_OUTPUT != 0,
            op: Op::Card,
            agent: loc
                .agent
                .map(str::to_owned)
                .or_else(|| query_param(query, "agent"))
                .or_else(|| {
                    (self.agents.len() == 1)
                        .then(|| self.agents.keys().next().cloned())
                        .flatten()
                }),
            ..Call::default()
        };
        let mut content_type = None;
        for (name, value) in req.headers() {
            if name.eq_ignore_ascii_case("content-type") {
                content_type = Some(value);
            } else if name.eq_ignore_ascii_case("a2a-version") {
                call.version = Some(value.to_vec());
            } else if name.eq_ignore_ascii_case("a2a-extensions")
                || name.eq_ignore_ascii_case("x-a2a-extensions")
            {
                call.extensions = Some(value.to_vec());
            }
        }

        if req.route() == route::ADMIN_CONNECT {
            let named = connect::agent_of(req.path()).unwrap_or_default();
            let Some(registered) = self.agents.get(named) else {
                call.stage = Stage::Answered;
                call.responded = true;
                wire::respond(out, 404, "application/json", &connect::unknown(named))?;
                return Ok(call);
            };
            call.agent = Some(named.to_owned());
            if registered.protocol == Protocol::AgUi {
                call.stage = Stage::Answered;
                call.responded = true;
                wire::respond(out, 400, "application/json", &no_card(named))?;
                wire::audit(out, plane::AUDIT_REJECTED, connect::AUDIT_ACTION, named)?;
                return Ok(call);
            }
            let mut connect = Connect::start(out, named)?.pinned(registered.pin);
            if let Some(cand) = req.candidate_target() {
                if cand.upstream == named && cand.protocol == crate::UPSTREAM_DIALECT {
                    connect.encode(cand.base_path, out)?;
                }
            }
            call.connect = Some(connect);
            call.stage = Stage::Connecting;
            return Ok(call);
        }

        if req.route() == route::ADMIN_HEALTH {
            call.health = Some(Health::start(out)?);
            call.stage = Stage::Healthing;
            return Ok(call);
        }

        if req.route() == route::RESOURCE_METADATA {
            call.stage = Stage::Answered;
            call.responded = true;
            match &self.resource_metadata {
                Some(document) => wire::respond(out, 200, "application/json", document)?,
                None => wire::respond(
                    out,
                    404,
                    "application/json",
                    br#"{"error":"not_found","error_description":"no public_url is configured, so this deployment names no protected resource"}"#,
                )?,
            }
            return Ok(call);
        }

        if call.binding != Binding::Grpc && req.method().eq_ignore_ascii_case("POST") {
            if let Some(media) = content_type.filter(|v| !proto::json_media(v)) {
                let fail = RpcFail::content_type_not_supported(&String::from_utf8_lossy(media));
                call.refuse(out, &fail)?;
                return Ok(call);
            }
        }

        if req.route() == route::CARD_ROOT {
            if let Some(published) = &self.card {
                call.stage = Stage::Answered;
                call.responded = true;
                wire::respond_with(
                    out,
                    200,
                    "application/json",
                    &[
                        ("cache-control", crate::card::CACHE_CONTROL),
                        ("etag", &published.etag),
                    ],
                    &published.card,
                )?;
                return Ok(call);
            }
        }

        if let Some(method) = grpc_method {
            if let Some(fail) = crate::dialect::grpc_version(call.version.as_deref()) {
                call.refuse(out, &fail)?;
                wire::audit(
                    out,
                    plane::AUDIT_REJECTED,
                    CALL_ACTION,
                    call.agent
                        .as_deref()
                        .filter(|a| a.len() <= 256)
                        .unwrap_or_default(),
                )?;
                return Ok(call);
            }
            let op = grpc::op(method);
            if let Some(fail) = op.and_then(|op| self.push_unsupported(op)) {
                call.refuse(out, &fail)?;
                return Ok(call);
            }
            if op == Some(Op::ListTasks) {
                self.list_grpc(&mut call, body, out)?;
                return Ok(call);
            }
        }

        let composed = match grpc_method.map(|_| grpc::compose(path, body)) {
            Some(Err(fail)) => {
                call.refuse(out, &fail)?;
                return Ok(call);
            }
            Some(Ok(json)) => Some(json),
            None => None,
        };
        // A2A 0.3 HTTP+JSON sends arrive in `a2a.v1` ProtoJSON; normalize once into the 0.3 JSON model.
        let composed = composed.or_else(|| {
            let respelled = (call.binding == Binding::Rest
                && req.method().eq_ignore_ascii_case("POST")
                && matches!(loc.rest, "/v1/message:send" | "/v1/message:stream"))
            .then(|| crate::dialect::send_body_v03(body))
            .flatten();
            call.rest_v03_proto = respelled.is_some();
            respelled
        });
        let text = composed.as_deref().unwrap_or(body);
        let mut root = OnceCell::new();
        let read = || root.get_or_init(|| json::parse(text));
        let parsed: Result<Parsed, RpcFail> = match (call.binding, req.route()) {
            (Binding::Rest, card) if route::is_card(card) => Ok(Parsed {
                op: Op::Card,
                task: None,
                rpc_id: None,
            }),
            (Binding::Rest, route::AGENT_REST | route::ROOT_REST) => {
                let parsed = match verb(req.method()) {
                    Some(method) => {
                        call.http_method = method;
                        proto::parse_rest(method, loc.rest)
                    }
                    None => proto::parse_rest(&req.method().to_ascii_uppercase(), loc.rest),
                };
                parsed.and_then(|mut p| {
                    if p.op.creates_task() {
                        let root = read();
                        if let Some(line) = root.as_ref().ok().and_then(BrowserLine::submission) {
                            return Err(line.incompatible(crate::UPSTREAM_DIALECT));
                        }
                        p.task = rest_message_task(root)
                            .map_err(RpcFail::invalid_params)?
                            .map(str::to_owned);
                    }
                    Ok(p)
                })
            }
            (Binding::Rest, _) => Err(RpcFail::method_not_found(path)),
            (Binding::JsonRpc | Binding::Grpc, _) => match read() {
                Ok(root) => {
                    proto::parse_rpc_with(root, |op| self.push_unsupported(op)).map_err(|fail| {
                        BrowserLine::submission(root)
                            .map_or(fail, |line| line.incompatible(crate::UPSTREAM_DIALECT))
                    })
                }
                Err(why) => Err(RpcFail::unread(why)),
            },
        };
        if call.binding == Binding::JsonRpc {
            call.rpc03 = read()
                .as_ref()
                .is_ok_and(|root| root.is_object() && !spelled_v1(root));
        }
        let as_written = |id| json::exact_member(id, text, "id");
        let parsed = match parsed {
            Ok(parsed) => parsed,
            Err(mut fail) => {
                // The refusal of a streaming verb is framed as that verb's answer is.
                if let Some(op) = read()
                    .as_ref()
                    .ok()
                    .filter(|_| call.binding == Binding::JsonRpc)
                    .and_then(|root| root.get("method"))
                    .and_then(|method| method.as_str())
                    .and_then(proto::op_of)
                {
                    call.op = op;
                }
                fail.id = fail.id.map(as_written);
                call.refuse(out, &fail)?;
                return Ok(call);
            }
        };
        call.op = parsed.op;
        call.task = parsed.task;
        call.rpc_id = parsed
            .rpc_id
            .and_then(|id| json::to_string(&as_written(id)).ok());
        call.v1 = match call.binding {
            Binding::Grpc => true,
            Binding::JsonRpc => {
                if let Err(fail) = jsonrpc_version(call.version.as_deref()) {
                    call.refuse(out, &fail)?;
                    return Ok(call);
                }
                read().as_ref().is_ok_and(spelled_v1)
            }
            Binding::Rest if proto::rest_v03(loc.rest) => false,
            Binding::Rest => match rest_version(call.version.as_deref(), query) {
                Ok(v1) => v1,
                Err(fail) => {
                    call.refuse(out, &fail)?;
                    return Ok(call);
                }
            },
        };
        if call.v1
            && (call.binding != Binding::Rest || call.op.creates_task() || call.op == Op::PushSet)
        {
            match request_tenant(call.binding, true, read()) {
                Ok(tenant) => call.tenant = tenant,
                Err(fail) => {
                    call.refuse(out, &fail)?;
                    return Ok(call);
                }
            }
        }
        // Checks, hooks and the agent could each read another occurrence of a repeated member.
        if call.op.creates_task() || call.op == Op::PushSet {
            let repeats = read().as_ref().is_ok_and(|root| match call.binding {
                Binding::Rest => json::repeated_keys(root),
                Binding::JsonRpc | Binding::Grpc => {
                    json::members(root, "params").count() > 1
                        || root.get("params").is_some_and(json::repeated_keys)
                }
            });
            if repeats {
                call.refuse(out, &RpcFail::invalid_params(proto::REPEATED))?;
                return Ok(call);
            }
        }
        if call.binding == Binding::Rest && !loc.rest.is_empty() {
            loc.rest.clone_into(&mut call.tail);
            // Hooks are lent a request's query only when it has no body.
            let mut kept = query
                .split('&')
                .filter(|pair| body.is_empty() || defines(call.op, pair));
            if let Some(first) = kept.next().filter(|_| !query.is_empty()) {
                call.tail.push('?');
                call.tail.push_str(first);
                for pair in kept {
                    call.tail.push('&');
                    call.tail.push_str(pair);
                }
            }
        }

        let fronted_card =
            call.op == Op::Card && req.route() != route::CARD_ROOT && self.card.is_some();
        if let Some(fail) = answered_here(call.op, call.v1).filter(|_| !fronted_card) {
            call.refuse(out, &fail)?;
            return Ok(call);
        }
        // Validate v0.3 JSON Schema / v1.0 proto REQUIRED params locally before hitting core (gRPC checked in compose).
        let v03_route = call.binding != Binding::Rest || proto::rest_v03(loc.rest);
        if call.binding != Binding::Grpc
            && (call.v1 || v03_route)
            && matches!(call.op, Op::Send | Op::Stream | Op::GetTask)
        {
            let v1 = call.v1;
            let params = |op: Op, p: Option<&Value>| {
                if v1 {
                    crate::dialect::check_params_v10(op, p)
                } else {
                    crate::dialect::check_params_v03(op, p)
                }
            };
            let checked = match (call.binding, call.op) {
                (Binding::Rest, Op::GetTask) => {
                    let named = query
                        .split('&')
                        .filter_map(|pair| pair.split_once('='))
                        .find(|(key, _)| list::unquery(key).eq_ignore_ascii_case("historyLength"))
                        .map(|(_, value)| list::unquery(value));
                    if v1 {
                        crate::dialect::check_history_query_v10(named.as_deref())
                    } else {
                        crate::dialect::check_history_query_v03(named.as_deref())
                    }
                }
                (Binding::Rest, _) => read()
                    .as_ref()
                    .map_or(Ok(()), |root| params(call.op, Some(root))),
                (Binding::JsonRpc | Binding::Grpc, _) => read()
                    .as_ref()
                    .map_or(Ok(()), |root| params(call.op, root.get("params"))),
            };
            if let Err(fail) = checked {
                call.refuse(out, &fail)?;
                return Ok(call);
            }
        }
        if matches!(
            req.route(),
            route::ROOT_RPC | route::ROOT_REST | route::GRPC
        ) && call.op.creates_task()
        {
            if let Ok(root) = read() {
                let params = if call.binding == Binding::Rest {
                    Some(root)
                } else {
                    root.get("params")
                };
                if let Some(Err(fail)) = params.map(|p| proto::check_part_media(p, call.v1)) {
                    call.refuse(out, &fail)?;
                    return Ok(call);
                }
            }
        }
        if call.op == Op::ListTasks {
            let parsed = match call.binding {
                Binding::Rest => list::query_rest(query),
                Binding::JsonRpc | Binding::Grpc => match read() {
                    Ok(root) => list::query_json(root.get("params")),
                    Err(why) => Err(RpcFail::unread(why)),
                },
            };
            let tenant = match call.binding {
                Binding::Rest => call.v1.then(|| list::tenant_of(query)).flatten(),
                Binding::JsonRpc | Binding::Grpc => call.tenant.clone(),
            };
            let parsed = parsed.map(|query| list::Query { tenant, ..query });
            self.list_entitle(&mut call, parsed, out)?;
            return Ok(call);
        }
        // A2A §3.3.4: return PushNotificationNotSupported before task lookup can return TaskNotFound.
        if let Some(fail) = self.push_unsupported(call.op) {
            call.refuse(out, &fail)?;
            return Ok(call);
        }
        match push::callback(call.op, call.binding, read) {
            None => {}
            Some(Ok(url)) => {
                if let Some(fail) = self.push_off() {
                    call.refuse(out, &fail)?;
                    return Ok(call);
                }
                match Callback::read(&url) {
                    Ok(callback) => call.callback = Some(callback),
                    Err(text) => {
                        call.refuse(out, &RpcFail::invalid_params(&text))?;
                        return Ok(call);
                    }
                }
            }
            Some(Err(fail)) => {
                call.refuse(out, &fail)?;
                return Ok(call);
            }
        }
        if call.op.is_push_config() {
            if call.op == Op::PushSet {
                match push::set_fields(call.binding, read()) {
                    Ok(set) => call.push_set = Some(set),
                    Err(fail) => {
                        call.refuse(out, &fail)?;
                        return Ok(call);
                    }
                }
            } else {
                call.push_named = push::named_config(
                    call.op,
                    call.v1,
                    call.binding,
                    read().as_ref().ok(),
                    &call.tail,
                    call.task.as_deref(),
                );
            }
        }

        call.now_ns = h.mono_ns();
        // User A2A routes gate every forward behind task ownership (`LOOKUP`) or per-agent
        // entitlement (`ENTITLE` on `agent:{name}`) plus fail-closed card trust (`TRUST_SERVES`),
        // so `req.candidate_target()` is never forwarded inline ahead of those gates.
        let _ = req.candidate_target();
        if let Some(task) = &call.task {
            call.push_lookup = self.lookup_task(call.op, task, out)?;
            call.stage = Stage::Looking;
        } else {
            if let Some(fail) = self.unresolvable(call.agent.as_deref()) {
                call.refuse(out, &fail)?;
                return Ok(call);
            }
            if call.op.creates_task() {
                match h.mint() {
                    Ok(random) => call.ids = Some(task::Ids::fresh(task::mint(&random))),
                    Err(_) => {
                        let fail = RpcFail::refused(503, "the task could not be recorded");
                        call.refuse(out, &fail)?;
                        return Ok(call);
                    }
                }
            }
            self.entitle(&mut call, out)?;
        }
        project(req.flags(), &call, text, read, out)?;
        if call.callback.is_none() {
            match composed {
                Some(bytes) => call.body = bytes,
                None => {
                    if let Some(held) = hold() {
                        call.held_body = Some(held);
                    } else {
                        call.body = body.to_vec();
                    }
                }
            }
            call.read = root.take();
        }
        Ok(call)
    }

    fn read_piece(
        &self,
        h: &impl HostExt,
        s: &mut Call,
        piece: Piece,
        out: &mut dyn OutSink,
    ) -> Result<bool, Fail> {
        let Piece {
            from,
            exchange,
            flags,
            bytes,
        } = piece;
        let sha256 = |card: &[u8]| connect::sha256(h, card);
        match from {
            plane::FROM_UPSTREAM
                if exchange == 0 && s.look.as_ref().is_some_and(Look::fetching) =>
            {
                self.look_upstream(s, flags, bytes, out, &sha256)?;
                Ok(false)
            }
            plane::FROM_UPSTREAM if s.run.is_some() => run_piece(s, flags, bytes, out),
            plane::FROM_UPSTREAM => {
                let already_ended = s.grpc_ended || s.cut;
                let cut = s.cut;
                let was_terminal = s.held_state.is_some_and(task::is_terminal);
                from_upstream(h, s, flags, bytes, out)?;
                let became_terminal = !was_terminal && s.held_state.is_some_and(task::is_terminal);
                if !cut && (s.cut || flags & plane::P_END != 0 || became_terminal) {
                    self.push_observe(s);
                }
                let close = if s.connect.is_some() {
                    s.stage == Stage::Answered && s.responded && !s.failed
                } else if s.mirror.is_some() {
                    flags & (plane::P_END | plane::P_ERROR) != 0
                        && s.stage == Stage::Answered
                        && s.responded
                } else {
                    !already_ended
                        && !s.failed
                        && s.responded
                        && s.held_head.is_none()
                        && (flags & plane::P_END != 0 || s.grpc_ended || s.cut)
                        && s.pending_context.is_none()
                        && s.pending_records.is_empty()
                        && !s.refreshing
                };
                Ok(close)
            }
            plane::FROM_CORE => {
                let prev_stage = s.stage;
                let was_terminal = s.held_state.is_some_and(task::is_terminal);
                if flags & plane::P_EXHAUSTED != 0 {
                    if s.responded {
                        return Ok(false);
                    }
                    if s.browser_line.is_some() {
                        let (status, text) = refusal_of(bytes);
                        s.refuse(out, &RpcFail::refused(status, &text))?;
                        return Ok(true);
                    }
                    if unaccepted(s, bytes) {
                        reject(h, s, bytes, out)?;
                        return Ok(true);
                    }
                    if s.failed && s.dialled && s.mirror.is_none() && s.received_bytes > 0 {
                        report_usage(s, out)?;
                    }
                }
                self.core_answer(s, flags, bytes, out, &sha256, || {
                    h.random().inspect_err(|_| {
                        h.log_error(
                            busbar_plugin_sdk::host::level::WARN,
                            ERR_PUSH_MINT,
                            "push token randomness unavailable",
                        )
                    })
                })?;
                if !s.refreshing {
                    let seen = std::mem::take(&mut s.unrecorded);
                    if seen.state.is_some() || seen.context.is_some() {
                        record_event(h, s, out, seen)?;
                    }
                }
                // A terminal state written, or found written, after the agent's own piece was observed.
                if prev_stage == Stage::Forwarded
                    && !was_terminal
                    && s.held_state.is_some_and(task::is_terminal)
                {
                    self.push_observe(s);
                }
                let emitted_intent = prev_stage == Stage::Delivering
                    || (prev_stage == Stage::Looking && s.op == Op::PushDelete);
                Ok(s.stage == Stage::Answered && s.responded && !emitted_intent)
            }
            _ => Ok(false),
        }
    }
}

fn request_closed(call: &Call) -> bool {
    call.stage == Stage::Answered && call.responded
}

impl Plane for A2a {
    type Session = Call;
    const SCHEMA_IN_DESCRIBE: bool = true;

    fn request(&self, cx: Ctx, req: &Req, body: Body, out: &mut Out) -> Res<Call> {
        let call = if req.flags() & plane::RQ_OUTPUT == 0 {
            self.read_request(cx.services(), req, body, out)?
        } else {
            let mut records = Staged::new();
            let call = self.read_request(cx.services(), req, body, &mut records)?;
            finish_output(out, &records, None)?;
            call
        };
        if request_closed(&call) {
            out.finish_closed()?;
        }
        Ok(call)
    }

    fn upstream(&self, _cx: Ctx, s: &mut Call, target: &Target, out: &mut Out) -> Res {
        if let Some(line) = s.browser_line {
            return run_attempt(s, line, target, out);
        }
        if s.agent.as_deref() != Some(target.upstream()) {
            let declined = Verdict {
                verdict: plane::ATT_DECLINE,
                class: plane::FC_NONE,
                retry_after_s: 0,
            };
            return wire::attempt(out, declined, "not the agent this request names");
        }
        if !s.responded {
            s.failed = false;
            s.held_head = None;
            s.answer = None;
            s.withheld.clear();
            s.sse_after_cr = false;
            s.withheld_searched = 0;
            s.grpc_pending.clear();
            s.grpc_searched = 0;
            s.upstream_json = false;
            s.delivered_state = None;
        }
        exchange_zero(s, target.base_path(), out)
    }

    fn piece(&self, cx: Ctx, s: &mut Call, piece: Piece, out: &mut Out) -> Res {
        let close = if !s.screen_output {
            self.read_piece(cx.services(), s, piece, out)?
        } else {
            let mut records = Staged::new();
            let close = self.read_piece(cx.services(), s, piece, &mut records)?;
            let facts = s.answer.as_mut().and_then(leg::Answer::take_output);
            finish_output(out, &records, facts)?;
            close
        };
        if close {
            out.finish_closed()?;
        }
        Ok(())
    }

    fn probe(&self, cx: Ctx, target: &Target, out: &mut Out) -> Res<Call> {
        if target.flags() & plane::TGT_SIGHT == 0 {
            return Err(Fail::unsupported());
        }
        let name = target.upstream();
        let Some(agent) = self.agents.get(name) else {
            return Err(Fail::refused_because(
                refused::R_INVALID,
                "the sighting probe names no agent this plane registers",
            ));
        };
        if agent.protocol == Protocol::AgUi {
            // Decline rather than refuse: AG-UI agents have no card and must not accumulate probe errors.
            let declined = Verdict {
                verdict: plane::ATT_DECLINE,
                class: plane::FC_NONE,
                retry_after_s: 0,
            };
            wire::attempt(
                out,
                declined,
                "the sighting probe names an agent that speaks ag-ui and publishes no card",
            )?;
            return Ok(Call {
                agent: Some(name.to_owned()),
                ..Call::default()
            });
        }
        let mut call = Call {
            agent: Some(name.to_owned()),
            now_ns: cx.services().mono_ns(),
            stage: Stage::Forwarded,
            look: Some(Look::probe(agent.pin)),
            ..Call::default()
        };
        exchange_zero(&mut call, target.base_path(), out)?;
        Ok(call)
    }

    fn end(&self, _cx: Ctx, mut s: Call, out: &mut Out) -> Res {
        if let Some(Run(run)) = s.run.as_mut() {
            run.settle(out)?;
        } else if s.received_bytes > 0 && s.mirror.is_none() && s.connect.is_none() {
            report_usage(&s, out)?;
        }
        Ok(())
    }

    fn rewrite(&self, _cx: Ctx, s: &mut Call, conversation: &[u8], out: &mut Out) -> Res {
        rewrite_submission(s, conversation, out)
    }

    fn render(&self, _cx: Ctx, req: &Req, what: u32, arg: &[u8], out: &mut Out) -> Res {
        if what != plane::RENDER_REFUSAL {
            return Err(Fail::unsupported());
        }
        let (status, text) = refusal_of(arg);
        let fail = RpcFail::refused(status, &text);
        if BrowserLine::at(req.route()).is_some() {
            return wire::respond(out, status, "application/json", &BrowserLine::error(&fail));
        }
        if grpc::method(req.path()).is_some() {
            return grpc::refuse(out, &fail);
        }
        let binding = binding_of(req.route(), req.method(), req.path());
        let body = proto::error_body(binding, None, &fail);
        wire::respond(out, status, "application/json", &body)
    }
}

/// Couple the semantic delta to the records that actually leave this native call. A head,
/// an intent or a partial event has no output. A local response without a content reader
/// explicitly marks its content unread. An empty END has no hidden content.
fn finish_output<S: Sink>(
    out: &mut S,
    records: &Staged,
    facts: Option<leg::Output>,
) -> Result<(), Fail> {
    let mut facts = facts.unwrap_or_default();
    let screened = records.screened_into(out)?;
    for document in screened.outputs() {
        facts.bytes.extend_from_slice(document);
    }
    facts.unread |= screened.unread;
    let (payload, ended) = (screened.payload, screened.ended);
    if !(payload || ended) {
        return Ok(());
    }
    if facts.bytes.is_empty() {
        let fallback = if payload || facts.unread {
            crate::output::Answer::Unread
        } else {
            crate::output::Answer::End
        };
        return state_output(out, &fallback);
    }
    out.output(&facts.bytes)?;
    if facts.unread {
        out.output_unread()?;
    }
    Ok(())
}

fn state_output(out: &mut dyn OutSink, answer: &crate::output::Answer<'_>) -> Result<(), Fail> {
    let mut bytes = Vec::new();
    answer.write(&mut bytes).map_err(|_| Fail::unsupported())?;
    out.output(&bytes)?;
    if answer.unread() {
        out.output_unread()?;
    }
    Ok(())
}

fn state_error(out: &mut dyn OutSink, fail: &RpcFail) -> Result<(), Fail> {
    state_output(
        out,
        &crate::output::Answer::Error {
            code: fail.code,
            message: &fail.message,
        },
    )
}

fn rewrite_submission(
    s: &mut Call,
    conversation: &[u8],
    out: &mut dyn OutSink,
) -> Result<(), Fail> {
    if s.stage != Stage::Forwarded {
        return Err(not_applied("this request holds no submission to rewrite"));
    }
    if s.browser_line.is_some() {
        return rewrite_run(s, conversation, out);
    }
    let params = projection::rewritten(conversation).map_err(|unfit| match unfit {
        Unfit::Unreadable => Fail::refused_because(
            refused::R_INVALID,
            "the rewrite is not a conversation's messages list",
        )
        .with_error(ERR_REWRITE_UNREADABLE),
        Unfit::NoParams => not_applied("the rewrite's messages yield no params object"),
        Unfit::NotOurs => not_applied("an A2A request has only messages to rewrite"),
    })?;
    if projection::bodyless(s.binding, s.body_bytes()) {
        // Its params are its path and query, which a rewrite does not re-encode: unchanged is a no-op.
        let held = s
            .task
            .as_deref()
            .and_then(|task| projection::path_params(task, query_of(&s.tail)));
        return match held {
            Some(held) if projection::same_params(&held, &params) => {
                put_facts(held.chars(), s.op.streams(), ContentFacts::default(), out)
            }
            _ => Err(not_applied(
                "a request without a body takes its params from its path, which a rewrite does not change",
            )),
        };
    }
    let Some(body) = projection::with_params(s.binding, s.body_bytes(), &params) else {
        return Err(not_applied("this request carries no params to rewrite"));
    };
    // The rewritten request, read once for the three things it must not change.
    let read = json::parse(&body);
    let moved = match s.binding {
        Binding::JsonRpc | Binding::Grpc => match read.as_ref().ok().map(proto::parse_rpc) {
            Some(Ok(parsed)) if parsed.op == s.op => parsed.task != s.task,
            Some(Err(_)) if s.op.creates_task() => return Err(not_applied(TASK_REWRITE_REFUSAL)),
            _ => return Err(not_applied("a rewrite keeps the method a request names")),
        },
        Binding::Rest if s.op.creates_task() => {
            rest_message_task(&read).map_err(not_applied)? != s.task.as_deref()
        }
        Binding::Rest => false,
    };
    if moved {
        return Err(not_applied(
            "a rewrite does not change the task a request names",
        ));
    }
    if s.v1
        && (s.binding != Binding::Rest || s.op.creates_task() || s.op == Op::PushSet)
        && request_tenant(s.binding, true, &read)
            .map_err(|_| not_applied("a rewrite keeps the tenant a request names"))?
            != s.tenant
    {
        return Err(not_applied(
            "a rewrite does not change the tenant a request names",
        ));
    }
    if push::callback(s.op, s.binding, || &read).is_some() {
        return Err(not_applied("a rewrite does not set a push callback"));
    }
    let upstream_body = s
        .prepare_body(&body, Some(&read))
        .map_err(|_| not_applied(TASK_REWRITE_REFUSAL))?;
    let content = submission(s.binding, s.op, || &read);
    if let Some(chars) =
        projection::params(s.binding, &body, None, "", || &read).map(|held| held.chars())
    {
        put_facts(chars, s.op.streams(), content, out)?;
    }
    // `rewrite_submission` only runs after `go()` (`Stage::Forwarded`) and has already prepared
    // `upstream_body`, so release the rewritten DOM rather than retaining it across upstream RTT.
    s.read = None;
    s.set_body(body);
    s.upstream_body = upstream_body;
    s.outbound = None;
    s.rewrote = true;
    Ok(())
}

fn rewrite_run(s: &mut Call, conversation: &[u8], out: &mut dyn OutSink) -> Result<(), Fail> {
    let unreadable = || {
        Fail::refused_because(
            refused::R_INVALID,
            "the rewrite is not a conversation's messages list",
        )
        .with_error(ERR_REWRITE_UNREADABLE)
    };
    if !json::valid(conversation) || !json::is_object_bytes(conversation) {
        return Err(unreadable());
    }
    if !json::last_member(conversation, 0, "messages")
        .is_some_and(|span| json::is_array_bytes(span.of(conversation)))
    {
        return Err(unreadable());
    }
    let Some(body) = with_members(s.body_bytes(), conversation) else {
        return Err(not_applied("this run carries no messages to rewrite"));
    };
    let Ok(submission) = RunSubmission::parse(&body) else {
        return Err(not_applied(
            "the rewrite does not make a valid AG-UI RunAgentInput",
        ));
    };
    let rewritten = submission
        .conversation()
        .map_err(|_| not_applied("the rewrite's messages cannot be projected"))?;
    let content = ContentFacts {
        messages: submission.messages(),
        parts: submission.parts(),
    };
    run_facts(&rewritten, content, submission.text_complete(), out)?;
    let admitted = submission.into_admitted();
    s.set_body(body);
    s.admitted_run = Some(admitted);
    s.read = None;
    s.rewrote = true;
    Ok(())
}

/// The run `body` with `messages`, and every [`CARRIED`] member `conversation` states, taken from `conversation`. A
/// member the rewrite leaves out stays as the caller wrote it.
fn with_members(body: &[u8], conversation: &[u8]) -> Option<Vec<u8>> {
    let mut changed: Vec<(Span, &[u8])> = Vec::with_capacity(1 + CARRIED.len());
    let mut added = Vec::new();
    for name in std::iter::once("messages").chain(CARRIED) {
        let Some(value) = json::last_member(conversation, 0, name) else {
            continue;
        };
        let value = value.of(conversation);
        match json::last_member(body, 0, name) {
            Some(held) => changed.push((held, value)),
            None if name == "messages" => return None,
            None => {
                added.push(b',');
                json::quote_bytes_into(&mut added, name);
                added.push(b':');
                added.extend_from_slice(value);
            }
        }
    }
    changed.sort_unstable_by_key(|(held, _)| held.start);
    let close = body.iter().rposition(|&b| b == b'}')?;
    let mut out = Vec::with_capacity(body.len() + conversation.len());
    let mut copied = 0;
    for (held, value) in changed {
        out.extend_from_slice(body.get(copied..held.start)?);
        out.extend_from_slice(value);
        copied = held.end;
    }
    out.extend_from_slice(body.get(copied..close)?);
    out.extend_from_slice(&added);
    out.extend_from_slice(&body[close..]);
    Some(out)
}

fn run_attempt(
    s: &mut Call,
    line: BrowserLine,
    target: &Target,
    out: &mut dyn OutSink,
) -> Result<(), Fail> {
    s.run = None;
    if s.agent.as_deref() != Some(target.upstream()) || target.protocol() != RUN_PROTOCOL {
        let declined = Verdict {
            verdict: plane::ATT_DECLINE,
            class: plane::FC_NONE,
            retry_after_s: 0,
        };
        return wire::attempt(out, declined, "not the ag-ui agent this run names");
    }
    let submission = match s.admitted_run.take() {
        Some(admitted) => RunSubmission::admitted(s.body_bytes(), admitted),
        None => match RunSubmission::parse(s.body_bytes()) {
            Ok(submission) => submission,
            Err(_) => {
                let hard = Verdict {
                    verdict: plane::ATT_HARD,
                    class: plane::FC_CLIENT,
                    retry_after_s: 0,
                };
                return wire::attempt(out, hard, RUN_INVALID);
            }
        },
    };
    let body_unchanged =
        matches!(line, BrowserLine::Run) && !s.rewrote && !submission.render().is_empty();
    let run = RunExchange::open_with(
        submission,
        line,
        target.base_path(),
        s.screen_output,
        body_unchanged,
        out,
    )?;
    s.dialled = true;
    s.run = Some(Run(run));
    Ok(())
}

fn run_piece(s: &mut Call, flags: u32, bytes: &[u8], out: &mut dyn OutSink) -> Result<bool, Fail> {
    let Some(Run(run)) = s.run.as_mut() else {
        return Ok(false);
    };
    let already_closed = run.is_closed();
    let mut records = Staged::new();
    run.piece(flags, bytes, &mut records)?;
    s.responded |= records.responds();
    out.staged(&records)?;
    Ok(!already_closed && run.is_closed())
}

fn rest_message_task(read: &Result<Value, Unread>) -> Result<Option<&str>, &'static str> {
    match read {
        Ok(root) => proto::message_task(root, false),
        Err(_) => Ok(None),
    }
}

fn exchange_zero(s: &mut Call, base: &str, out: &mut dyn OutSink) -> Result<(), Fail> {
    if let Some(connect) = &mut s.connect {
        return connect.encode(base, out);
    }
    if let Some(look) = s.look.as_mut().filter(|look| look.fetching()) {
        look.restart();
        base.clone_into(&mut s.base);
        let mut path = String::with_capacity(base.len() + connect::CARD_PATH.len());
        path.push_str(base.trim_end_matches('/'));
        path.push_str(connect::CARD_PATH);
        out.method("GET")?;
        out.path(&path)?;
        out.pair("accept", b"application/json")?;
        out.up_body(&[])?;
        return Ok(());
    }
    encode_call(s, base, out, true)
}

const GRPC_PROTOCOL: &str = "grpc";

fn put_outbound(
    out: &mut dyn OutSink,
    (base, origin_path): (&str, bool),
    sent: &leg::Outbound,
    far: Leg,
    opening: bool,
    accept: &str,
    extensions: Option<&[u8]>,
) -> Result<(), Fail> {
    if opening && far.binding == Binding::Grpc {
        out.up_carrier(plane::CARRIER_DEFAULT, plane::OUTBOUND_DEFAULT)?;
        out.t_protocol(GRPC_PROTOCOL)?;
    }
    out.method(sent.method)?;
    let full_path = if sent.path.is_empty() {
        if base.is_empty() {
            Cow::Borrowed("/")
        } else {
            Cow::Borrowed(base)
        }
    } else {
        Cow::Owned(format!("{}{}", base.trim_end_matches('/'), sent.path))
    };
    let origin_path = origin_path && plane::origin_path_ok(full_path.as_bytes());
    out.path(&full_path)?;
    if origin_path {
        out.up_origin_path()?;
    }
    if far.binding != Binding::Grpc {
        out.pair("accept", accept.as_bytes())?;
    }
    if let Some(content_type) = sent.content_type {
        out.pair("content-type", content_type.as_bytes())?;
    }
    out.pair("a2a-version", far.version())?;
    if let Some(extensions) = extensions {
        out.pair(
            if far.v1 {
                "a2a-extensions"
            } else {
                "x-a2a-extensions"
            },
            extensions,
        )?;
    }
    out.up_body(&sent.body)?;
    Ok(())
}

fn encode_call(s: &mut Call, base: &str, out: &mut dyn OutSink, opening: bool) -> Result<(), Fail> {
    s.dialled = true;
    s.answer = None;
    let interface = s.interface.clone();
    let declared = interface
        .as_deref()
        .filter(|p| leg::confined(p, base) && plane::origin_path_ok(p.as_bytes()));
    let (base, origin_path) = declared.map_or((base, false), |p| (p, true));
    if let (Some(to), Some((far_task, at, token)), true) =
        (s.far, s.mirror_of.as_ref(), s.mirror.is_some())
    {
        let sent = leg::mirror_bound(to, far_task, s.held_tenant.as_deref(), at, token)?;
        return put_outbound(
            out,
            (base, origin_path),
            &sent,
            to,
            opening,
            "application/json",
            None,
        );
    }
    if let (Some(to), None) = (s.far, &s.mirror) {
        let sent = match s.outbound.take().map_or_else(|| s.translated(to), Ok) {
            Ok(sent) => sent,
            Err(fail) => {
                // Only a hook rewrite can invalidate translation after `take_leg` already verified it.
                s.failed = true;
                let v = Verdict {
                    verdict: plane::ATT_HARD,
                    class: plane::FC_CLIENT,
                    retry_after_s: 0,
                };
                return wire::attempt(out, v, &fail.message);
            }
        };
        let accept = if s.op.streams() {
            "text/event-stream"
        } else {
            "application/json"
        };
        put_outbound(
            out,
            (base, origin_path),
            &sent,
            to,
            opening,
            accept,
            s.extensions.as_deref(),
        )?;
        s.sent_bytes = s.sent_bytes.saturating_add(sent.body.len() as u64);
        let mut answer = leg::Answer::new(s.op, to, s.caller_leg(), s.rpc_id.as_deref());
        if s.screen_output {
            answer.screen_output();
        }
        s.answer = Some(answer);

        return Ok(());
    }
    let named = s.named_task();
    let body = s.upstream_body.as_deref().unwrap_or_else(|| s.body_bytes());
    let wire_version = s.relay().version();
    let rest_tenant = s.v1.then_some(s.held_tenant.as_deref()).flatten();
    if let Some(mirror) = &s.mirror {
        out.method("POST")?;
        let full_path = match s.binding {
            Binding::JsonRpc | Binding::Grpc => {
                if base.is_empty() {
                    Cow::Borrowed("/")
                } else {
                    Cow::Borrowed(base)
                }
            }
            Binding::Rest => {
                let tail = named.and_then(|(ours, far)| {
                    task::tail_to_agent_bound(&s.tail, ours, far, rest_tenant)
                });
                Cow::Owned(format!(
                    "{}/{}",
                    base.trim_end_matches('/'),
                    tail.as_deref()
                        .unwrap_or(s.tail.as_str())
                        .trim_start_matches('/')
                ))
            }
        };
        out.path(&full_path)?;
        if origin_path && plane::origin_path_ok(full_path.as_bytes()) {
            out.up_origin_path()?;
        }
        out.pair("accept", b"application/json")?;
        out.pair("content-type", b"application/json")?;
        out.pair("a2a-version", wire_version)?;
        out.up_body(mirror)?;
        return Ok(());
    }
    let proto_body;
    let body = if s.rest_v03_proto {
        proto_body = crate::dialect::send_body_v03_proto(body);
        proto_body.as_deref().unwrap_or(body)
    } else {
        body
    };
    let full_path = match s.binding {
        Binding::JsonRpc | Binding::Grpc => {
            out.method("POST")?;
            if base.is_empty() {
                Cow::Borrowed("/")
            } else {
                Cow::Borrowed(base)
            }
        }
        Binding::Rest => {
            let tail = named
                .and_then(|(ours, far)| task::tail_to_agent_bound(&s.tail, ours, far, rest_tenant));
            out.method(s.http_method)?;
            Cow::Owned(format!(
                "{}/{}",
                base.trim_end_matches('/'),
                tail.as_deref()
                    .unwrap_or(s.tail.as_str())
                    .trim_start_matches('/')
            ))
        }
    };
    out.path(&full_path)?;
    if origin_path && plane::origin_path_ok(full_path.as_bytes()) {
        out.up_origin_path()?;
    }
    let accept = if s.op.streams() {
        "text/event-stream"
    } else {
        "application/json"
    };
    out.pair("accept", accept.as_bytes())?;
    if !body.is_empty() {
        out.pair("content-type", b"application/json")?;
    }
    out.pair("a2a-version", wire_version)?;
    if let Some(extensions) = &s.extensions {
        out.pair(
            if s.relay().v1 {
                "a2a-extensions"
            } else {
                "x-a2a-extensions"
            },
            extensions,
        )?;
    }
    let body_unchanged = opening
        && !s.rewrote
        && s.upstream_body.is_none()
        && !s.rest_v03_proto
        && s.binding != Binding::Grpc
        && !body.is_empty();
    if body_unchanged {
        out.up_body_unchanged()?;
    } else {
        out.up_body(body)?;
    }
    let sent = body.len() as u64;
    s.sent_bytes = s.sent_bytes.saturating_add(sent);
    if s.screen_output {
        let mut answer = leg::Answer::new(s.op, s.relay(), s.caller_leg(), s.rpc_id.as_deref());
        answer.screen_output();
        s.answer = Some(answer);
    }
    Ok(())
}

fn grant(agent: &str) -> String {
    format!("{}:{agent}", route::KIND_AGENT)
}

fn project<'r>(
    flags: u32,
    s: &Call,
    body: &[u8],
    read: impl Fn() -> &'r Result<Value, Unread>,
    out: &mut dyn OutSink,
) -> Result<(), Fail> {
    if s.callback.is_some() {
        return Ok(());
    }
    let content = submission(s.binding, s.op, &read);
    content.observe(out)?;
    if flags & plane::RQ_PROJECT == 0 {
        return Ok(());
    }
    let params = projection::params(s.binding, body, s.task.as_deref(), query_of(&s.tail), read);
    let Some(p) = params.and_then(|params| projection::project(&params, s.op)) else {
        return Ok(());
    };
    put_facts(p.total_chars, p.stream, content, out)?;
    put_tool_count(Projection::TOOLS, out)?;
    out.conversation(&p.conversation)?;
    Ok(())
}

fn submission<'a>(
    binding: Binding,
    op: Op,
    read: impl FnOnce() -> &'a Result<Value, Unread>,
) -> ContentFacts {
    if !op.creates_task() {
        return ContentFacts::default();
    }
    let params = read().as_ref().ok().and_then(|root| match binding {
        Binding::Rest => Some(root),
        Binding::JsonRpc | Binding::Grpc => root.get("params"),
    });
    ContentFacts::submission(op, params)
}

fn put_facts(
    total_chars: u64,
    stream: bool,
    content: ContentFacts,
    out: &mut dyn OutSink,
) -> Result<(), Fail> {
    out.fact(fact::PJ_TOTAL_CHARS, total_chars)?;
    out.fact(fact::PJ_STREAM, u64::from(stream))?;
    out.fact(fact::PJ_TEXT_COMPLETE, 1)?;
    content.project(out)
}

// `PROJECT_FIELD` is valid only in `request` under `RQ_PROJECT`; core treats it in `rewrite` as a plane fault.
fn put_tool_count(tools: u64, out: &mut dyn OutSink) -> Result<(), Fail> {
    let mut buf = [0u8; 20];
    out.project_field(
        crate::content::TOOL_COUNT_KEY,
        json::format_u64(tools, &mut buf).as_bytes(),
    )?;
    Ok(())
}

fn not_applied(why: &'static str) -> Fail {
    Fail::refused_because(refused::R_INVALID, why).with_error(ERR_REWRITE_NOT_APPLIED)
}

fn refusal_of(bytes: &[u8]) -> (u16, String) {
    for answer in Answers::new(bytes).flatten() {
        if let Answer::Refusal { status, text, .. } = answer {
            let status = u16::try_from(status).unwrap_or(503).clamp(400, 599);
            return (status, String::from_utf8_lossy(text).into_owned());
        }
    }
    (503, "the request could not be served".to_owned())
}

fn stream_failure(s: &Call, bytes: &[u8]) -> RpcFail {
    if let Some((status, code, text)) =
        Answers::new(bytes)
            .flatten()
            .find_map(|answer| match answer {
                Answer::Refusal { status, code, text } => Some((status, code, text)),
                _ => None,
            })
    {
        let status = u16::try_from(status).unwrap_or(503).clamp(400, 599);
        let text = String::from_utf8_lossy(text);
        if s.screen_output
            && s.op.streams()
            && matches!(
                code,
                refused::R_POLICY | busbar_plugin_sdk::fail::failed::F_UNAVAILABLE
            )
        {
            return RpcFail::unsupported_operation(status, text);
        }
        if code == refused::R_NO_ROUTE {
            // Upstream stream broke after commitment: classify as A2A InvalidAgentResponse, not a gateway refusal.
            return grpc::invalid_answer(&text);
        }
        return RpcFail::refused(status, &text);
    }
    RpcFail::refused(503, "the request could not be served")
}

// True when core exhausted routing on a fresh submission before reaching any agent (excluding budget/rate admission refusals).
fn unaccepted(s: &Call, bytes: &[u8]) -> bool {
    let mut code = None;
    let mut unsent = false;
    for answer in Answers::new(bytes).flatten() {
        match answer {
            Answer::Refusal { code: at, .. } => {
                code.get_or_insert(at);
            }
            Answer::Fact(key, _) if key == fact::FACT_UNSENT => unsent = true,
            _ => {}
        }
    }
    let admission = matches!(code, Some(refused::R_BUDGET | refused::R_RATE_LIMITED));
    let walk_gave_up = (code == Some(refused::R_NO_ROUTE) && !s.dialled) || unsent;
    s.mirror.is_none()
        && s.op.creates_task()
        && s.task.is_none()
        && s.ids.as_ref().is_some_and(|ids| ids.far.is_none())
        && walk_gave_up
        && !admission
}

// Records an unreached fresh submission as `rejected` and names its task ID in `google.rpc.ResourceInfo`.
fn reject(h: &impl HostExt, s: &mut Call, bytes: &[u8], out: &mut dyn OutSink) -> Result<(), Fail> {
    const REJECTED: &str = "rejected";
    let (status, text) = refusal_of(bytes);
    let fail = RpcFail::refused(status, &text);
    let (Some(agent), Some(id)) = (s.agent.clone(), s.ids.as_ref().map(|ids| ids.ours.clone()))
    else {
        return s.refuse(out, &fail);
    };
    handle(out, &id)?;
    let (key_len, record) = task::record_bound(
        &id,
        &agent,
        Some(REJECTED),
        "",
        Some(h.now_s()),
        Some(&id),
        s.tenant.as_deref(),
    );
    store(
        out,
        task::record_flags(Some(REJECTED)),
        key_len,
        task::ttl_for(Some(REJECTED)),
        &record,
    )?;
    chain(h, out, &id, None, REJECTED, "", &agent)?;
    out.fact_text(crate::content::TASK_ID, &id)?;
    s.recorded = true;
    s.held_state = Some(REJECTED);
    s.stage = Stage::Answered;
    s.responded = true;
    if s.screen_output {
        state_error(out, &fail)?;
    }
    if s.binding == Binding::Grpc {
        return grpc::refuse_about(out, &fail, &id);
    }
    let body = proto::error_body_about(s.binding, s.rpc_id_value().as_ref(), &fail, &id);
    wire::respond(out, fail.http, "application/json", &body)
}

fn answer_unreached(s: &mut Call, state: &str, out: &mut dyn OutSink) -> Result<(), Fail> {
    let ours = s.task.as_deref().unwrap_or_default();
    let task = task::write_unreached(ours, state, s.v1).map_err(|_| Fail::unsupported())?;
    let body = match s.binding {
        Binding::Rest => task,
        Binding::JsonRpc | Binding::Grpc => {
            let id = s.rpc_id.as_deref().unwrap_or("null").as_bytes();
            let mut body = Vec::with_capacity(task.len() + id.len() + 32);
            body.extend_from_slice(br#"{"jsonrpc":"2.0","id":"#);
            body.extend_from_slice(id);
            body.extend_from_slice(br#","result":"#);
            body.extend_from_slice(&task);
            body.push(b'}');
            body
        }
    };
    wire::audit(
        out,
        plane::AUDIT_APPLIED,
        CALL_ACTION,
        s.agent.as_deref().unwrap_or_default(),
    )?;
    s.stage = Stage::Answered;
    s.responded = true;
    if s.binding != Binding::Grpc {
        return wire::respond(out, 200, "application/json", &body);
    }
    let message = match grpc::answer(Op::GetTask, &body) {
        Ok(message) => message,
        Err(fail) => return s.refuse(out, &fail),
    };
    out.respond(200, 0)?;
    out.pair("content-type", b"application/grpc")?;
    grpc_message(out, &message)?;
    out.trailers()?;
    out.pair("grpc-status", b"0")?;
    out.end()?;
    Ok(())
}

fn from_upstream(
    h: &impl HostExt,
    s: &mut Call,
    flags: u32,
    bytes: &[u8],
    out: &mut dyn OutSink,
) -> Result<(), Fail> {
    if s.connect.is_some() {
        return connect_piece(h, s, flags, bytes, out);
    }
    if s.mirror.is_some() {
        return mirror_piece(s, flags, out);
    }
    if s.answer.is_some() {
        return translated(h, s, flags, bytes, out);
    }
    relayed(h, s, flags, bytes, out)
}

fn split_upstream(flags: u32, bytes: &[u8]) -> Option<(Option<&[u8]>, &[u8])> {
    if flags & plane::P_HEAD == 0 {
        return Some((None, bytes));
    }
    let piece = Piece {
        from: plane::FROM_UPSTREAM,
        exchange: 0,
        flags,
        bytes,
    };
    let (head, body) = piece.head_and_body()?;
    Some((Some(head), body))
}

fn translated(
    h: &impl HostExt,
    s: &mut Call,
    flags: u32,
    bytes: &[u8],
    out: &mut dyn OutSink,
) -> Result<(), Fail> {
    if s.failed || s.grpc_ended || s.cut {
        return Ok(());
    }
    let Some((head_bytes, body_bytes)) = split_upstream(flags, bytes) else {
        return relayed(h, s, plane::P_HEAD, bytes, out);
    };
    if let Some(head) = head_bytes {
        let Some((status, content_type, retry_after)) = upstream_head(head) else {
            return relayed(h, s, plane::P_HEAD, head, out);
        };
        let verdict = classify(status, retry_after.as_deref());
        if matches!(verdict.verdict, plane::ATT_RETRY | plane::ATT_HARD) {
            return relayed(h, s, plane::P_HEAD, head, out);
        }
        if verdict.verdict == plane::ATT_RELAY {
            // The agent's own refusal, relayed (as on the caller's leg): read back once it has ended.
            wire::attempt(out, verdict, &format!("the agent answered {status}"))?;
        }
        let streams = s
            .answer
            .as_mut()
            .is_some_and(|answer| answer.head(status, content_type.as_deref(), head));
        if let Some(v) = s.answer.as_ref().and_then(leg::Answer::grpc_verdict) {
            wire::attempt(out, v, "the agent answered a gRPC failure")?;
        }
        if streams {
            if s.far.is_none() && s.binding != Binding::Grpc {
                head_ok(
                    s,
                    status,
                    content_type.as_deref().unwrap_or("text/event-stream"),
                    out,
                )?;
            } else {
                head_ok(s, 200, "text/event-stream", out)?;
            }
        }
        if flags & (plane::P_BODY | plane::P_END | plane::P_TRAILERS | plane::P_ERROR) == 0 {
            return Ok(());
        }
    }
    if flags & plane::P_ERROR != 0 {
        return relayed(h, s, plane::P_ERROR, body_bytes, out);
    }
    if flags & plane::P_TRAILERS != 0 {
        if let Some(answer) = s.answer.as_mut() {
            answer.trailers(body_bytes);
        }
        if let Some(v) = s.answer.as_ref().and_then(leg::Answer::grpc_verdict) {
            wire::attempt(out, v, "the agent answered a gRPC failure")?;
        }
    }
    if flags & plane::P_BODY != 0 && !body_bytes.is_empty() {
        s.received_bytes = s.received_bytes.saturating_add(body_bytes.len() as u64);
        let mut events = std::mem::take(&mut s.events_scratch);
        events.clear();
        if let Some(answer) = s.answer.as_mut() {
            answer.body(body_bytes, &mut events);
        }
        let mut ended = false;
        for event in &events {
            if let Err(err) = relayed(h, s, plane::P_BODY, event, out) {
                events.clear();
                s.events_scratch = events;
                return Err(err);
            }
            if s.grpc_ended {
                ended = true;
                break;
            }
        }
        events.clear();
        s.events_scratch = events;
        if ended {
            return Ok(());
        }
    }
    if flags & plane::P_END != 0 {
        let Some(end) = s.answer.as_mut().map(leg::Answer::end) else {
            return Ok(());
        };
        match end {
            leg::End::GrpcFailure(fail) => {
                if !s.responded && s.held_head.is_none() {
                    head_ok(s, 200, "application/grpc", out)?;
                }
                commit(&mut s.held_head, &mut s.responded, out)?;
                grpc::trailers(out, &fail)?;
                out.end()?;
                s.grpc_ended = true;
                return report_usage(s, out);
            }
            leg::End::Events(events) => {
                for event in &events {
                    relayed(h, s, plane::P_BODY, event, out)?;
                }
            }
            leg::End::RpcError { status, body } => {
                if s.rpc03 {
                    let stream = s.op.streams();
                    head_ok(
                        s,
                        200,
                        if stream {
                            "text/event-stream"
                        } else {
                            "application/json"
                        },
                        out,
                    )?;
                    commit(&mut s.held_head, &mut s.responded, out)?;
                    if stream {
                        out.body(&sse_event(&body))?;
                    } else {
                        out.body(&body)?;
                    }
                } else {
                    head_ok(s, status, "application/json", out)?;
                    commit(&mut s.held_head, &mut s.responded, out)?;
                    out.body(&body)?;
                }
            }
            leg::End::Whole {
                status,
                content_type,
                body,
            } if s.rpc03
                && !(200..300).contains(&status)
                && proto::json_media(content_type.as_bytes()) =>
            {
                let stream = s.op.streams();
                if stream {
                    head_ok(s, 200, "text/event-stream", out)?;
                    relayed(h, s, plane::P_BODY, &sse_event(&body), out)?;
                } else {
                    head_ok(s, 200, "application/json", out)?;
                    relayed(h, s, plane::P_BODY, &body, out)?;
                }
            }
            leg::End::Whole {
                status,
                content_type,
                body,
            } => {
                // A refusal stays the plain document busbar's own refusal of the verb is.
                let refused = s.answer.as_ref().is_some_and(leg::Answer::refused);
                if s.op.streams()
                    && !refused
                    && (200..300).contains(&status)
                    && (s.binding == Binding::Grpc || s.far.is_some())
                {
                    let event = sse_event(&body);
                    head_ok(s, 200, "text/event-stream", out)?;
                    relayed(h, s, plane::P_BODY, &event, out)?;
                } else {
                    head_ok(s, status, &content_type, out)?;
                    relayed(h, s, plane::P_BODY, &body, out)?;
                }
            }
        }
        relayed(h, s, plane::P_END, &[], out)?;
    }
    Ok(())
}

// Holds stream and task-rewritten heads until body/first event so pre-commit failures remain replaceable.
fn head_ok(
    s: &mut Call,
    status: u16,
    content_type: &str,
    out: &mut dyn OutSink,
) -> Result<(), Fail> {
    let (status, content_type) = if s.binding == Binding::Grpc {
        (200, "application/grpc")
    } else {
        (status, content_type)
    };
    s.held_head = Some((status, content_type.to_owned()));
    if !s.op.streams() && (s.binding == Binding::Grpc || s.ids.is_none()) {
        commit(&mut s.held_head, &mut s.responded, out)?;
    }
    Ok(())
}

fn relayed(
    h: &impl HostExt,
    s: &mut Call,
    flags: u32,
    bytes: &[u8],
    out: &mut dyn OutSink,
) -> Result<(), Fail> {
    if s.failed || s.grpc_ended || s.cut {
        return Ok(());
    }
    let Some((head_bytes, body_bytes)) = split_upstream(flags, bytes) else {
        s.failed = true;
        let v = Verdict {
            verdict: plane::ATT_RETRY,
            class: plane::FC_PROTOCOL,
            retry_after_s: 0,
        };
        return wire::attempt(out, v, "the upstream head carried no status");
    };
    if let Some(head) = head_bytes {
        let Some((status, content_type, retry_after)) = upstream_head(head) else {
            s.failed = true;
            let v = Verdict {
                verdict: plane::ATT_RETRY,
                class: plane::FC_PROTOCOL,
                retry_after_s: 0,
            };
            return wire::attempt(out, v, "the upstream head carried no status");
        };
        let verdict = classify(status, retry_after.as_deref());
        if verdict.verdict != plane::ATT_OK {
            wire::attempt(out, verdict, &format!("the agent answered {status}"))?;
            if verdict.verdict != plane::ATT_RELAY {
                s.failed = true;
                return Ok(());
            }
        }
        let content_type = content_type.as_deref().unwrap_or("application/json");
        s.upstream_json = proto::json_media(content_type.as_bytes());
        head_ok(s, status, content_type, out)?;
        if flags & (plane::P_BODY | plane::P_END | plane::P_ERROR) == 0 {
            return Ok(());
        }
    }
    if flags & plane::P_ERROR != 0 {
        if s.responded {
            if s.grpc_ended {
                return Ok(());
            }
            let fail = stream_failure(s, body_bytes);
            return end_broken(h, s, &fail, out);
        }
        // The peer may already have acted on a unary SendMessage. A lost response
        // after acceptance must not dispatch the same submission a second time.
        if s.op == Op::Send
            && (s
                .held_head
                .as_ref()
                .is_some_and(|(status, _)| (200..300).contains(status))
                || s.answer.as_ref().is_some_and(leg::Answer::accepted))
        {
            let fail = grpc::invalid_answer(
                "the agent accepted the message but its reply was interrupted",
            );
            return end_broken(h, s, &fail, out);
        }
        s.failed = true;
        s.held_head = None;
        let v = Verdict {
            verdict: plane::ATT_RETRY,
            class: plane::FC_SERVER,
            retry_after_s: 0,
        };
        return wire::attempt(out, v, "the exchange with the agent failed");
    }
    // Emit CL_BODY_UNCHANGED only on direct, unscreened, non-gRPC FROM_UPSTREAM slices.
    let allow_unchanged = s.answer.is_none() && !s.screen_output && s.binding != Binding::Grpc;
    // Fast path for complete single-piece non-streaming JSON-RPC/REST responses with task tracking:
    // inspect `body_bytes` directly without buffering into `s.withheld`, and emit `CL_BODY_UNCHANGED`
    // when `task::to_caller` leaves the payload unmodified.
    if flags & plane::P_BODY != 0
        && flags & plane::P_END != 0
        && !body_bytes.is_empty()
        && !s.op.streams()
        && s.binding != Binding::Grpc
        && s.ids.is_some()
        && s.withheld.is_empty()
    {
        let limit = if s.answer.is_none() {
            s.received_bytes = s.received_bytes.saturating_add(body_bytes.len() as u64);
            leg::HELD_MAX
        } else {
            usize::MAX
        };
        if body_bytes.len() > limit {
            let fail = grpc::invalid_answer("the agent answered more than busbar reads");
            return end_broken(h, s, &fail, out);
        }
        commit(&mut s.held_head, &mut s.responded, out)?;
        let mut seen = task::Seen::default();
        let rewritten = s
            .ids
            .as_mut()
            .and_then(|ids| task::to_caller(body_bytes, ids, Some(&mut seen)));
        match rewritten {
            Some(ref json) if allow_unchanged && json.as_slice() == body_bytes => {
                out.body_unchanged()?;
            }
            Some(ref json) => out.body(json)?,
            None if allow_unchanged => out.body_unchanged()?,
            None => out.body(body_bytes)?,
        }
        out.end()?;
        report_usage(s, out)?;
        let far_mismatch = s
            .ids
            .as_ref()
            .and_then(|ids| ids.far.as_deref())
            .is_some_and(|far| seen.id.as_deref().is_some_and(|id| id != far));
        if !far_mismatch {
            s.delivered_state = seen.state;
            record_task(h, s, out, seen, None)?;
        }
        return Ok(());
    }
    if flags & plane::P_BODY != 0 && !body_bytes.is_empty() {
        // Translated answers are billed on their incoming wire in translated().
        let limit = if s.answer.is_none() {
            s.received_bytes = s.received_bytes.saturating_add(body_bytes.len() as u64);
            leg::HELD_MAX
        } else {
            // A bounded input message may expand when rendered on the relay leg.
            usize::MAX
        };
        if !relay_body(h, s, body_bytes, limit, out)? {
            let fail = grpc::invalid_answer("the agent answered more than busbar reads");
            return end_broken(h, s, &fail, out);
        }
        if s.grpc_ended {
            return report_usage(s, out);
        }
    }
    if flags & plane::P_END != 0 {
        let mut seen = task::Seen::default();
        if s.binding == Binding::Grpc {
            commit(&mut s.held_head, &mut s.responded, out)?;
            if !s.op.streams() {
                match grpc_unary(s) {
                    Ok((message, observation)) => {
                        grpc_message(out, &message)?;
                        seen = observation;
                    }
                    Err(fail) => {
                        if s.screen_output {
                            state_error(out, &fail)?;
                        }
                        grpc::trailers(out, &fail)?;
                        out.end()?;
                        s.grpc_ended = true;
                        return report_usage(s, out);
                    }
                }
            } else if !s.grpc_pending.is_empty() {
                // An agent may answer a streaming verb with one JSON document: the stream's only message.
                let only = if s.upstream_json {
                    grpc_unary(s)
                } else {
                    Err(RpcFail::refused(500, "the agent ended an incomplete event"))
                };
                match only {
                    Ok((message, observation)) => {
                        grpc_message(out, &message)?;
                        s.grpc_pending = Vec::new();
                        s.grpc_searched = 0;
                        record_event(h, s, out, observation)?;
                    }
                    Err(fail) => {
                        if s.screen_output {
                            state_error(out, &fail)?;
                        }
                        grpc::trailers(out, &fail)?;
                        out.end()?;
                        s.grpc_ended = true;
                    }
                }
            }
            if !s.grpc_ended {
                out.trailers()?;
                out.pair("grpc-status", b"0")?;
            }
        }
        if !s.grpc_ended {
            commit(&mut s.held_head, &mut s.responded, out)?;
            relay_withheld(h, s, out, &mut seen)?;
            out.end()?;
            s.grpc_ended = s.binding == Binding::Grpc;
        }

        report_usage(s, out)?;
        if !s.op.streams() {
            let far_mismatch = s
                .ids
                .as_ref()
                .and_then(|ids| ids.far.as_deref())
                .is_some_and(|far| seen.id.as_deref().is_some_and(|id| id != far));
            if !far_mismatch {
                s.delivered_state = seen.state;
                record_task(h, s, out, seen, None)?;
            }
        }
    }
    Ok(())
}

/// Relay complete events as space fills. False means one unit exceeds the wire limit.
fn relay_body(
    h: &impl HostExt,
    s: &mut Call,
    mut bytes: &[u8],
    limit: usize,
    out: &mut dyn OutSink,
) -> Result<bool, Fail> {
    if s.binding != Binding::Grpc && s.ids.is_none() {
        commit(&mut s.held_head, &mut s.responded, out)?;
        if s.answer.is_none() && !s.screen_output {
            out.body_unchanged()?;
        } else {
            out.body(bytes)?;
        }
        return Ok(true);
    }
    while !bytes.is_empty() {
        let pending = if s.binding == Binding::Grpc {
            &mut s.grpc_pending
        } else {
            &mut s.withheld
        };
        let Some(rest) = leg::stage_prefix(pending, bytes, limit) else {
            return Ok(false);
        };
        bytes = rest;
        if s.op.streams() {
            if s.binding == Binding::Grpc {
                if !s.upstream_json {
                    grpc_events(h, s, out)?;
                    if s.grpc_ended {
                        break;
                    }
                }
            } else {
                relay_events(h, s, out)?;
            }
        }
    }
    Ok(true)
}

/// Render a unary gRPC reply and keep the metadata only when its protobuf message is valid.
fn grpc_unary(s: &mut Call) -> Result<(Vec<u8>, task::Seen), RpcFail> {
    let mut seen = task::Seen::default();
    let mut ids = s.ids.as_mut();
    let fresh_mapping = ids.as_ref().is_some_and(|ids| ids.far.is_none());
    let renamed = ids
        .as_deref_mut()
        .and_then(|ids| task::to_caller(&s.grpc_pending, ids, Some(&mut seen)));
    let answer = renamed.as_deref().unwrap_or(&s.grpc_pending);
    match grpc::answer(s.op, answer) {
        Ok(message) => Ok((message, seen)),
        Err(error) => {
            if let Some(ids) = ids.filter(|_| fresh_mapping) {
                ids.far = None;
            }
            Err(error)
        }
    }
}

fn report_usage(s: &Call, out: &mut dyn OutSink) -> Result<(), Fail> {
    crate::ledger::put(out, CLASS_REQUEST_BYTES, s.sent_bytes)?;
    crate::ledger::put(out, CLASS_RESPONSE_BYTES, s.received_bytes)?;
    Ok(())
}

const fn tracks(op: Op) -> bool {
    matches!(
        op,
        Op::Send | Op::Stream | Op::GetTask | Op::CancelTask | Op::Subscribe
    )
}

fn record_task(
    h: &impl HostExt,
    s: &mut Call,
    out: &mut dyn OutSink,
    seen: task::Seen,
    ended: Option<&'static str>,
) -> Result<(), Fail> {
    let (true, Some(agent), Some(ids)) = (tracks(s.op), s.agent.as_deref(), s.ids.as_ref()) else {
        return Ok(());
    };
    let (id, Some(far)) = (ids.ours.as_str(), ids.far.as_deref()) else {
        return Ok(());
    };
    if s.refreshing {
        follow(&mut s.unrecorded, seen);
        return Ok(());
    }
    let fresh = s.op.creates_task() && s.task.is_none() && !s.recorded;
    let base_state = s.pending_state.or(s.held_state);
    let moved = ended
        .or(seen.state)
        .filter(|state| task::moves(base_state, state));
    let state = moved.or(base_state);
    let seen_context = seen
        .context
        .as_deref()
        .filter(|context| !context.is_empty() && seen.id.as_deref() == Some(far))
        .map(|context| if context == far { id } else { context });
    let tenant = if fresh {
        s.tenant.as_deref()
    } else {
        s.held_tenant.as_deref()
    };
    if !fresh && moved.is_none() {
        if let (Some(context), Some(previous)) = (seen_context, s.context_basis.as_deref()) {
            // The state this write repeats may still be on its way to the store: its time goes with it.
            let at = s
                .pending_records
                .values()
                .map(|pending| pending.at)
                .max()
                .or(s.held_at);
            let (key_len, record) =
                task::record_bound(id, agent, state, far, at, Some(context), tenant);
            handle(out, id)?;
            let check = s.context_check.wrapping_add(1);
            commit_record(out, check, 0, key_len, previous, &record)?;
            s.context_check = check;
            s.pending_context = Some(context.to_owned());
            s.pending_context_record = Some(record);
            s.context_basis = None;
        } else if !s.op.streams() {
            handle(out, id)?;
        }
        return Ok(());
    }
    handle(out, id)?;
    let context = s
        .held_context
        .as_deref()
        .or_else(|| {
            s.pending_records
                .values()
                .find_map(|pending| pending.context.as_deref())
        })
        .or(s.pending_context.as_deref())
        .or(seen_context)
        .map(str::to_owned);
    let at_s = h.now_s();
    let at = Some(at_s);
    let (key_len, record) =
        task::record_bound(id, agent, state, far, at, context.as_deref(), tenant);
    let terminal = state.is_some_and(task::is_terminal);
    if fresh {
        store(
            out,
            task::record_flags(state),
            key_len,
            task::ttl_for(state),
            &record,
        )?;
        s.held_tenant.clone_from(&s.tenant);
        if terminal {
            s.held_record = None;
            s.context_basis = None;
        } else {
            s.held_record = Some(record.clone());
            s.context_basis = context.is_none().then_some(record);
        }
        s.pending_context = None;
        s.pending_context_record = None;
        s.held_at = at;
        out.fact_text(crate::content::TASK_ID, id)?;
        crate::ledger::put(out, CLASS_TASKS, 1)?;
        if let Some(moved) = moved {
            let context = if s.op.streams() {
                context.as_deref()
            } else {
                seen_context
            }
            .unwrap_or_default();
            chain(h, out, id, s.held_state, moved, context, agent)?;
        }
        s.held_state = state;
        if s.held_context.is_none() {
            s.held_context = seen_context.map(str::to_owned);
        }
        s.recorded = true;
    } else if let Some(previous) = s
        .pending_context_record
        .as_deref()
        .or(s.held_record.as_deref())
    {
        // CAS against the last observed active row so stale concurrent requests cannot overwrite terminal state.
        let check = next_record_check(s.record_check);
        commit_record(out, check, task::ttl_for(state), key_len, previous, &record)?;
        s.record_check = check;
        let pending_record = record.clone();
        if terminal {
            s.held_record = None;
            s.context_basis = None;
        } else {
            s.held_record = Some(record.clone());
            s.context_basis = context.is_none().then_some(record);
        }
        s.pending_context = None;
        s.pending_context_record = None;
        let chain_context = if s.op.streams() {
            context.as_deref()
        } else {
            seen_context
        }
        .unwrap_or_default()
        .to_owned();
        s.pending_state = state;
        s.pending_records.insert(
            check,
            PendingRecord {
                id: id.to_owned(),
                agent: agent.to_owned(),
                from_state: base_state,
                state,
                moved,
                context,
                chain_context,
                at: at_s,
                key_len,
                record: pending_record,
            },
        );
    } else {
        s.context_basis = None;
        return Ok(());
    }
    Ok(())
}

// Moves `last` on to what `seen` adds; a finished task stays finished.
fn follow(last: &mut task::Seen, seen: task::Seen) {
    if let Some(state) = seen.state.filter(|state| task::moves(last.state, state)) {
        last.state = Some(state);
    }
    if last.context.is_none() {
        last.id = seen.id;
        last.context = seen.context;
    }
}

// A lost commit means another call wrote the row first. Nothing is written over it: the row is read again, and what
// the lost commit held waits to be judged against it.
fn reload_record(
    s: &mut Call,
    out: &mut dyn OutSink,
    context: Option<String>,
    state: Option<&'static str>,
) -> Result<(), Fail> {
    s.held_record = None;
    s.context_basis = None;
    let Some(ids) = s.ids.as_ref() else {
        return Ok(());
    };
    if !s.refreshing {
        if s.reloads == RELOADS_MAX {
            return Ok(());
        }
        out.lookup(plane::LK_CALLER, 1, task::record_key(&ids.ours).as_bytes())?;
        s.reloads += 1;
        s.refreshing = true;
    }
    let lost = task::Seen {
        id: ids.far.clone(),
        context,
        state,
    };
    follow(&mut s.unrecorded, lost);
    Ok(())
}

// High bit keeps state CAS check IDs disjoint from `context_check`.
fn next_record_check(current: u32) -> u32 {
    0x8000_0000 | (current.wrapping_add(1) & 0x7fff_ffff)
}

fn request_tenant(
    binding: Binding,
    v1: bool,
    read: &Result<Value, Unread>,
) -> Result<Option<String>, RpcFail> {
    if !v1 {
        return Ok(None);
    }
    let Ok(root) = read else {
        return Ok(None);
    };
    let params = match binding {
        Binding::Rest => Some(root),
        Binding::JsonRpc | Binding::Grpc => root.get("params"),
    };
    let Some(params) = params else {
        return Ok(None);
    };
    let mut tenant: Option<Option<&str>> = None;
    for value in json::members(params, "tenant") {
        let Some(text) = value.as_str() else {
            return Err(RpcFail::invalid_params("tenant must be a string"));
        };
        let normalized = (!text.is_empty()).then_some(text);
        if let Some(prev) = tenant {
            if prev != normalized {
                return Err(RpcFail::invalid_params("the request repeats tenant"));
            }
        } else {
            tenant = Some(normalized);
        }
    }
    Ok(tenant.flatten().map(str::to_owned))
}

fn commit_record(
    out: &mut dyn OutSink,
    check: u32,
    ttl_s: u64,
    key_len: usize,
    previous: &[u8],
    record: &[u8],
) -> Result<(), Fail> {
    let (Some((held_key, held_value)), Some((new_key, new_value))) = (
        previous.split_at_checked(key_len),
        record.split_at_checked(key_len),
    ) else {
        return Err(Fail::unsupported());
    };
    let mut ops = Staged::new();
    ops.rec_pred(PRED_EQUALS | REC_CALLER, held_key, held_value)?;
    ops.rec_put(REC_CALLER, ttl_s, new_key, new_value)?;
    out.commit(check, &ops)?;
    Ok(())
}

fn record_event(
    h: &impl HostExt,
    s: &mut Call,
    out: &mut dyn OutSink,
    seen: task::Seen,
) -> Result<(), Fail> {
    let Some(far) = s.ids.as_ref().and_then(|ids| ids.far.as_deref()) else {
        return Ok(());
    };
    if seen.id.as_deref().is_some_and(|id| id != far) {
        return Ok(());
    }
    let state = seen.state;
    record_task(h, s, out, seen, None)?;
    if state.is_some() && state == s.pending_state.or(s.held_state) {
        s.delivered_state = state;
    }
    Ok(())
}

fn chain(
    h: &impl HostExt,
    out: &mut dyn OutSink,
    id: &str,
    from: Option<&str>,
    state: &str,
    context: &str,
    agent: &str,
) -> Result<(), Fail> {
    chain_at(h.now_s(), out, id, from, state, context, agent)
}

fn chain_at(
    now_s: u64,
    out: &mut dyn OutSink,
    id: &str,
    from: Option<&str>,
    state: &str,
    context: &str,
    agent: &str,
) -> Result<(), Fail> {
    let mut entry = task::chain_key(id).into_bytes();
    let key_len = entry.len();
    entry.extend_from_slice(&task::event_entry(
        now_s,
        task::event_kind(from, state),
        context,
        agent,
        state,
    ));
    store(out, plane::LK_CALLER | plane::LK_CHAIN, key_len, 0, &entry)
}

fn end_broken(
    h: &impl HostExt,
    s: &mut Call,
    fail: &RpcFail,
    out: &mut dyn OutSink,
) -> Result<(), Fail> {
    s.cut = true;
    s.withheld = Vec::new();
    s.withheld_searched = 0;
    s.grpc_pending = Vec::new();
    s.grpc_searched = 0;
    s.held_head = None;
    if !s.responded {
        s.answer = None;
        s.refuse(out, fail)?;
        return report_usage(s, out);
    }
    if s.screen_output {
        state_error(out, fail)?;
    }
    if s.binding == Binding::Grpc {
        grpc::trailers(out, fail)?;
        s.grpc_ended = true;
    } else if s.op.streams() {
        let body = proto::error_body(s.binding, s.rpc_id_value().as_ref(), fail);
        let mut event = Vec::with_capacity(body.len() + 8);
        event.extend_from_slice(b"data: ");
        event.extend_from_slice(&body);
        event.extend_from_slice(b"\n\n");
        out.body(&event)?;
    }
    out.end()?;
    report_usage(s, out)?;
    // Losing the agent says nothing about its task: the row keeps the state the agent last stated.
    record_task(h, s, out, task::Seen::default(), None)
}

fn relay_events(h: &impl HostExt, s: &mut Call, out: &mut dyn OutSink) -> Result<(), Fail> {
    let mut done = sse_start(&s.withheld, &mut s.sse_after_cr);
    let mut searched = s.withheld_searched;
    while let Some(len) = event_len(&s.withheld[done..], searched) {
        let Some(ids) = s.ids.as_mut() else {
            break;
        };
        commit(&mut s.held_head, &mut s.responded, out)?;
        let mut seen = task::Seen::default();
        let event = task::event_to_caller(&s.withheld[done..done + len], ids, Some(&mut seen));
        out.body(&event)?;
        record_event(h, s, out, seen)?;
        done += len;
        searched = 0;
    }
    if done > 0 {
        s.sse_after_cr = done == s.withheld.len() && s.withheld[done - 1] == b'\r';
    }
    s.withheld.drain(..done);
    s.withheld_searched = s.withheld.len();
    Ok(())
}

fn relay_withheld(
    h: &impl HostExt,
    s: &mut Call,
    out: &mut dyn OutSink,
    seen: &mut task::Seen,
) -> Result<(), Fail> {
    if s.withheld.is_empty() {
        return Ok(());
    }
    let held = std::mem::take(&mut s.withheld);
    s.withheld_searched = 0;
    let streams = s.op.streams();
    let relayed = match s.ids.as_mut() {
        Some(ids) => match task::to_caller(&held, ids, Some(seen)) {
            Some(json) => json,
            None if streams => task::event_to_caller(&held, ids, Some(seen)),
            None => held,
        },
        None => held,
    };
    out.body(&relayed)?;
    if streams {
        record_event(h, s, out, std::mem::take(seen))?;
    }
    Ok(())
}

// `HANDLE` is bounded to 1..=128 bytes by the plugin ABI.
fn handle(out: &mut dyn OutSink, id: &str) -> Result<(), Fail> {
    if (1..=128).contains(&id.len()) {
        out.handle(id)?;
    }
    Ok(())
}

fn store(
    out: &mut dyn OutSink,
    flags: u32,
    key_len: usize,
    ttl_s: u64,
    tail: &[u8],
) -> Result<(), Fail> {
    let (key, value) = tail
        .split_at_checked(key_len)
        .ok_or_else(Fail::unsupported)?;
    out.store(flags, ttl_s, key, value)?;
    Ok(())
}

impl A2a {
    fn lookup_task(
        &self,
        op: Op,
        task: &str,
        out: &mut dyn OutSink,
    ) -> Result<Option<push::Lookup>, Fail> {
        let lookup = (op == Op::PushSet).then(|| self.push_lookups.begin(task));
        handle(out, task)?;
        out.lookup(plane::LK_CALLER, 1, task::record_key(task).as_bytes())?;
        Ok(lookup)
    }

    fn core_answer(
        &self,
        s: &mut Call,
        flags: u32,
        bytes: &[u8],
        out: &mut dyn OutSink,
        sha256: Sha256<'_>,
        push_nonce: impl FnOnce() -> Result<[u8; push::NONCE_LEN], CryptoErr>,
    ) -> Result<(), Fail> {
        if flags & plane::P_EXHAUSTED != 0 {
            if s.mirror.is_some() {
                return finish_set(s, out);
            }
            let (status, text) = refusal_of(bytes);
            if let Some(connect) = &s.connect {
                let (status, report) = connect.unreached(&text);
                return connect_answered(s, status, &report, out);
            }
            let fail = RpcFail::refused(status, &text);
            return s.refuse(out, &fail);
        }
        if flags & plane::P_PUSH != 0 {
            return self.push_targeted(s, bytes, out);
        }
        let mut hit: Option<task::Held> = None;
        let mut granted: Option<bool> = None;
        let mut answered: Vec<(u32, bool)> = Vec::new();
        let reloaded = s.refreshing && flags & plane::P_LOOKUP != 0;
        for answer in Answers::new(bytes).flatten() {
            match answer {
                Answer::LookupHit { key, value, .. } => {
                    if let Some(held) = task::held(value) {
                        // CAS must compare against the exact stored bytes, including legacy state spellings.
                        let active_basis = ((s.stage == Stage::Looking || reloaded)
                            && !held.state.is_some_and(task::is_terminal)
                            && s.task
                                .as_deref()
                                .or_else(|| s.ids.as_ref().map(|ids| ids.ours.as_str()))
                                .is_some_and(|id| key == task::record_key(id).as_bytes()))
                        .then(|| [key, value].concat());
                        s.context_basis = active_basis
                            .as_ref()
                            .filter(|_| held.context.is_none())
                            .cloned();
                        s.held_record = active_basis;
                        s.held_state = held.state;
                        s.held_at = held.at;
                        s.held_context.clone_from(&held.context);
                        s.held_tenant.clone_from(&held.tenant);
                        hit = Some(held);
                    }
                }
                Answer::Committed { check, outcome, .. } if flags & plane::P_COMMITTED != 0 => {
                    if check == s.context_check && s.pending_context.is_some() {
                        let proposed = s.pending_context.take();
                        let proposed_record = s.pending_context_record.take();
                        if outcome == APPLIED && proposed.is_some() {
                            s.held_context = proposed;
                            s.held_record = proposed_record;
                            s.reloads = 0;
                        } else if s.op.streams() {
                            reload_record(s, out, proposed, None)?;
                        } else {
                            // A unary answer states no later state, so its row is not needed again.
                            s.held_record = None;
                            s.context_basis = None;
                        }
                    } else if let Some(pending) = s.pending_records.remove(&check) {
                        let applied = if outcome == APPLIED {
                            true
                        } else if outcome != CONFLICT {
                            store(
                                out,
                                task::record_flags(pending.state),
                                pending.key_len,
                                task::ttl_for(pending.state),
                                &pending.record,
                            )?;
                            true
                        } else {
                            false
                        };
                        if applied {
                            s.held_at = Some(pending.at);
                            if let Some(moved) = pending.moved {
                                chain_at(
                                    pending.at,
                                    out,
                                    &pending.id,
                                    pending.from_state,
                                    moved,
                                    &pending.chain_context,
                                    &pending.agent,
                                )?;
                            }
                            s.held_state = pending.state;
                            if s.held_context.is_none() {
                                s.held_context = pending.context;
                            }
                            s.reloads = 0;
                        } else {
                            reload_record(s, out, pending.context, pending.state)?;
                        }
                        if s.pending_records.is_empty() {
                            s.pending_state = None;
                        }
                    } else if s.record_check != 0 && check == s.record_check && outcome != APPLIED {
                        s.held_record = None;
                        s.context_basis = None;
                    }
                }
                Answer::EntitleAns { check, granted: g } => {
                    granted = Some(g == 1);
                    answered.push((check, g == 1));
                }
                _ => {}
            }
        }
        if reloaded {
            s.refreshing = false;
            // The row is gone or its task has ended: nothing more is written to it.
            if s.held_record.is_none() {
                s.unrecorded = task::Seen::default();
            }
        }
        match s.stage {
            // Without an agent task id, answer only operations that can be handled locally.
            Stage::Looking if flags & plane::P_LOOKUP != 0 => match hit {
                Some(held)
                    if self.agents.contains_key(&held.agent)
                        && s.agent.as_deref().is_none_or(|hint| hint == held.agent)
                        && (s.tenant == held.tenant
                            || (s.v1 && s.binding == Binding::Rest && s.tenant.is_none()))
                        && (held.far.is_some()
                            || (s.v1
                                && (s.op == Op::Subscribe || s.op.creates_task())
                                && held.state.is_some_and(task::is_terminal))
                            || s.callback.is_some()
                            || (matches!(s.op, Op::GetTask | Op::CancelTask)
                                && held.state.is_some_and(task::is_terminal))) =>
                {
                    let unreached = held.far.is_none();
                    s.ids = s
                        .task
                        .clone()
                        .zip(held.far)
                        .map(|(ours, far)| task::Ids::held(ours, far));
                    s.agent = Some(held.agent);
                    if let Some(state) = s.held_state.filter(|state| task::is_terminal(state)) {
                        if let Some((agent, ours, far)) = self.push_task(s) {
                            agent.pushes.observe_at(
                                &self.push_lookups,
                                &far,
                                &ours,
                                state,
                                s.now_ns,
                            );
                        } else if let Some(ours) = &s.task {
                            self.push_lookups.retire(ours);
                        }
                        match s.op {
                            Op::CancelTask => {
                                return s.refuse(out, &RpcFail::task_not_cancelable())
                            }
                            Op::Send | Op::Stream if s.v1 => {
                                return s.refuse(
                                    out,
                                    &RpcFail::unsupported_operation(
                                        400,
                                        "a terminal task cannot accept another message",
                                    ),
                                )
                            }
                            Op::Subscribe if s.v1 => {
                                return s.refuse(
                                    out,
                                    &RpcFail::unsupported_operation(
                                        400,
                                        "a terminal task cannot be subscribed to",
                                    ),
                                )
                            }
                            Op::GetTask if unreached => return answer_unreached(s, state, out),
                            Op::PushSet => return s.refuse(out, &push::task_ended()),
                            _ => {}
                        }
                    }
                    if s.op.is_push_config() {
                        return self.push_held(s, out);
                    }
                    self.admit_a2a(s, out)
                }
                _ => {
                    let fail = RpcFail::task_not_found(s.task.as_deref().unwrap_or_default());
                    s.refuse(out, &fail)
                }
            },
            Stage::Entitling if flags & plane::P_ENTITLE != 0 => {
                if !s.unnamed.is_empty() {
                    // The call named no agent: the one the caller holds is its agent, decided here, once.
                    if let Err(fail) = s.choose(&answered) {
                        return if s.op == Op::ListTasks {
                            refuse_list(s, out, &fail)
                        } else {
                            s.refuse(out, &fail)
                        };
                    }
                    granted = Some(true);
                }
                if s.op == Op::ListTasks {
                    return list_granted(s, granted == Some(true), out);
                }
                if granted == Some(true) {
                    if let Some(line) = s.browser_line {
                        return self.browser_granted(s, line, out);
                    }
                    return self.admit_a2a(s, out);
                }
                let agent = s.agent.as_deref().unwrap_or_default();
                let fail = RpcFail::refused(
                    403,
                    &format!("the caller does not hold the grant {}", grant(agent)),
                );
                s.refuse(out, &fail)
            }
            Stage::Listing if flags & plane::P_LOOKUP != 0 => list_answer(s, bytes, out),
            Stage::Trusting if flags & plane::P_TRUST != 0 => {
                // Core delivers `P_PUSH` ahead of `P_TRUST`; if `push_target` is still pending, core refused/omitted it.
                if s.push_target {
                    return self.push_refused(s, out);
                }
                let Some(verdict) = trust_verdict(bytes, CHECK_GATE) else {
                    return Ok(());
                };
                if verdict != plane::DISTRUST_NONE {
                    return not_serving(s, out, serving_state(verdict), None);
                }
                self.go(s, out)
            }
            Stage::Forwarded if flags & plane::P_TRUST != 0 => {
                self.look_answer(s, bytes, out, sha256)
            }
            Stage::Connecting if flags & plane::P_TRUST != 0 => {
                let report = match s.connect.as_mut() {
                    Some(connect) => connect.answer(out, bytes, sha256)?,
                    None => None,
                };
                let Some(report) = report else {
                    return Ok(());
                };
                connect_answered(s, 200, &report, out)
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
                let verdict = push::verdict_in(bytes).unwrap_or(u32::MAX);
                if s.op == Op::PushSet {
                    return self.push_judged(s, verdict, out, push_nonce, sha256);
                }
                let fail = s
                    .callback
                    .as_ref()
                    .map_or_else(push::not_served, |callback| callback.answer(verdict));
                s.refuse(out, &fail)
            }
            Stage::Delivering if flags & plane::P_JUDGED != 0 => {
                // Re-judged per delivery (SSRF/DNS rebinding guard); agent callback still returns 202.
                let verdict = push::verdict_in(bytes).unwrap_or(u32::MAX);
                if let Some(onward) = s.onward.take() {
                    if onward.callback().refused(verdict).is_none() {
                        onward.put(out)?;
                    }
                }
                s.stage = Stage::Answered;
                s.responded = true;
                wire::respond(out, 202, "application/json", &[])
            }
            _ => Ok(()),
        }
    }
}

fn answered_here(op: Op, v1: bool) -> Option<RpcFail> {
    match op {
        Op::Card => Some(RpcFail::refused(
            404,
            "no agent card is served here: busbar does not relay an agent's own card, which names the agent's \
             addresses rather than this gateway's",
        )),
        Op::ExtendedCard if v1 => Some(RpcFail::unsupported_operation(400, "this gateway does not support an extended agent card")),
        Op::ExtendedCard => Some(RpcFail::extended_card_not_configured(
            "no extended agent card is served here: busbar does not relay an agent's own card",
        )),
        _ => None,
    }
}

impl A2a {
    fn list_grpc(&self, s: &mut Call, body: &[u8], out: &mut dyn OutSink) -> Result<(), Fail> {
        let request = match grpc::list_request(body) {
            Ok(request) => request,
            Err(fail) => return s.refuse(out, &fail),
        };
        s.op = Op::ListTasks;
        s.v1 = true;
        let query = grpc::list_query(&request).map(|query| list::Query {
            tenant: Some(request.tenant).filter(|tenant| !tenant.is_empty()),
            ..query
        });
        self.list_entitle(s, query, out)
    }

    fn list_entitle(
        &self,
        s: &mut Call,
        query: Result<list::Query, RpcFail>,
        out: &mut dyn OutSink,
    ) -> Result<(), Fail> {
        match query {
            Ok(query) => s.list = query,
            Err(fail) => s.list_refused = Some(fail),
        }
        if let Some(fail) = self.unresolvable(s.agent.as_deref()) {
            return refuse_list(s, out, &fail);
        }
        self.entitle(s, out)
    }
}

fn list_granted(s: &mut Call, granted: bool, out: &mut dyn OutSink) -> Result<(), Fail> {
    if !granted {
        let agent = s.agent.as_deref().unwrap_or_default();
        let fail = RpcFail::refused(
            403,
            &format!("the caller does not hold the grant {}", grant(agent)),
        );
        return refuse_list(s, out, &fail);
    }
    if let Some(fail) = s.list_refused.take() {
        return refuse_list(s, out, &fail);
    }
    list::ask(out)?;
    s.stage = Stage::Listing;
    Ok(())
}

fn list_answer(s: &mut Call, bytes: &[u8], out: &mut dyn OutSink) -> Result<(), Fail> {
    let Some((held, tasks)) = list::held(bytes, s.agent.as_deref().unwrap_or_default()) else {
        return refuse_list(s, out, &list::unreadable());
    };
    if held > list::HELD_MAX as usize {
        return refuse_list(s, out, &list::over_bound());
    }
    let page = list::page(&s.list, tasks);
    let body = match s.binding {
        Binding::Rest => list::render(&page, s.v1, None)?,
        Binding::JsonRpc => list::render(&page, s.v1, Some(&s.rpc_id_value().unwrap_or_default()))?,
        Binding::Grpc => list::message(&page),
    };
    wire::audit(
        out,
        plane::AUDIT_APPLIED,
        list::AUDIT_ACTION,
        s.agent.as_deref().unwrap_or_default(),
    )?;
    s.stage = Stage::Answered;
    s.responded = true;
    if s.binding != Binding::Grpc {
        return wire::respond(out, 200, "application/json", &body);
    }
    out.respond(200, 0)?;
    out.pair("content-type", b"application/grpc")?;
    grpc_message(out, &body)?;
    out.trailers()?;
    out.pair("grpc-status", b"0")?;
    out.end()?;
    Ok(())
}

fn refuse_list(s: &mut Call, out: &mut dyn OutSink, fail: &RpcFail) -> Result<(), Fail> {
    wire::audit(
        out,
        plane::AUDIT_REJECTED,
        list::AUDIT_ACTION,
        s.agent
            .as_deref()
            .filter(|a| a.len() <= 256)
            .unwrap_or_default(),
    )?;
    s.refuse(out, fail)
}

impl A2a {
    fn push_in(
        &self,
        h: &impl HostExt,
        token: Option<&[u8]>,
        flags: u32,
        body: &[u8],
        out: &mut dyn OutSink,
        sha256: Sha256<'_>,
    ) -> Result<Call, Fail> {
        let mut call = Call {
            binding: Binding::Rest,
            screen_output: flags & plane::RQ_OUTPUT != 0,
            responded: true,
            ..Call::default()
        };
        let books = self.agents.values().map(|agent| &agent.pushes);
        match push::inbound(
            books,
            &self.push_lookups,
            &self.push_budgets,
            token,
            body,
            (h.mono_ns(), h.now_s()),
            sha256,
        ) {
            push::Inbound::Refused {
                status,
                text,
                retry_after,
            } => {
                if status == 401 {
                    out.metric(push::REFUSED_METRIC, MX_ADD, 1.0, &[])?;
                }
                let headers: &[(&str, &str)] = if retry_after {
                    &[("retry-after", push::RETRY_AFTER)]
                } else {
                    &[]
                };
                wire::respond_with(
                    out,
                    status,
                    "application/json",
                    headers,
                    &push::error_body(text),
                )?;
            }
            push::Inbound::Taken(None) => wire::respond(out, 202, "application/json", &[])?,
            push::Inbound::Taken(Some(onward)) if !onward.targeted() => {
                wire::respond(out, 202, "application/json", &[])?;
            }
            push::Inbound::Taken(Some(onward)) => {
                push::judge(out, onward.callback())?;
                call.responded = false;
                call.stage = Stage::Delivering;
                call.onward = Some(onward);
            }
        }
        Ok(call)
    }

    fn push_targeted(&self, s: &mut Call, bytes: &[u8], out: &mut dyn OutSink) -> Result<(), Fail> {
        if !std::mem::take(&mut s.push_target) {
            return Ok(());
        }
        let Some((agent, ours, far)) = self.push_task(s) else {
            return Ok(());
        };
        if agent
            .pushes
            .targeted(&far, &ours, push::target_answer(bytes))
        {
            return Ok(());
        }
        self.push_refused(s, out)
    }

    fn push_refused(&self, s: &mut Call, out: &mut dyn OutSink) -> Result<(), Fail> {
        s.push_target = false;
        if let Some((agent, ours, far)) = self.push_task(s) {
            agent.pushes.targeted(&far, &ours, None);
        }
        s.mirror = None;
        s.mirror_of = None;
        let fail = RpcFail::refused(
            503,
            "the push notification config could not be held: its delivery target was refused",
        );
        s.refuse(out, &fail)
    }

    fn pushes_held(&self) -> usize {
        self.agents.values().map(|agent| agent.pushes.len()).sum()
    }

    fn hold_push(
        &self,
        reservation: &push::Reservation,
        reg: push::Reg,
        now_ns: u64,
    ) -> Result<(), RpcFail> {
        let _installs = self
            .push_installs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for agent in self.agents.values() {
            agent.pushes.expire(now_ns);
        }
        reservation.hold(reg, self.pushes_held() >= push::HELD_MAX, now_ns)
    }

    fn push_held(&self, s: &mut Call, out: &mut dyn OutSink) -> Result<(), Fail> {
        let task = self.push_task(s);
        if let Some((agent, _, far)) = &task {
            agent.pushes.expire_at(far, s.now_ns);
        }
        if s.op == Op::PushSet {
            let lookup = s.push_lookup.take().ok_or_else(Fail::unsupported)?;
            let reservation = match task {
                Some((agent, _, far)) => match agent.pushes.reserve(&far, &lookup) {
                    Ok(reservation) => Some(reservation),
                    Err(fail) => return s.refuse(out, &fail),
                },
                None => None,
            };
            self.admit_a2a(s, out)?;
            if s.stage == Stage::Judging {
                s.push_reservation = reservation;
            }
            return Ok(());
        }
        let Some((agent, ours, far)) = task else {
            let fail = RpcFail::task_not_found(s.task.as_deref().unwrap_or_default());
            return s.refuse(out, &fail);
        };
        let named = match s.push_named.take().transpose() {
            Ok(named) => named,
            Err(fail) => return s.refuse(out, &fail),
        };
        let found = || {
            agent
                .pushes
                .view(&far, &ours)
                .filter(|view| named.as_deref().is_none_or(|id| id == view.id))
        };
        let missing = || {
            RpcFail::invalid_params(&format!(
                "task {ours} has no push notification config{}",
                named
                    .as_deref()
                    .map(|id| format!(" `{id}`"))
                    .unwrap_or_default()
            ))
        };
        let v1 = s.v1;
        match s.op {
            Op::PushGet => match found() {
                Some(view) => push_reply(
                    s,
                    out,
                    &push::Answer::One(push::Shown::of(v1, &ours, &view.id, &view.url)),
                ),
                None => s.refuse(out, &missing()),
            },
            Op::PushList => {
                let found = found();
                let shown: Vec<push::Shown<'_>> = found
                    .iter()
                    .map(|view| push::Shown::of(v1, &ours, &view.id, &view.url))
                    .collect();
                let answer = if v1 {
                    push::Answer::ListV1 { configs: shown }
                } else {
                    push::Answer::ListV03(shown)
                };
                push_reply(s, out, &answer)
            }
            _ => {
                match agent.pushes.delete(&far, &ours, named.as_deref()) {
                    Ok(true) => push::delete_target(out, &ours)?,
                    Ok(false) => return s.refuse(out, &missing()),
                    Err(fail) => return s.refuse(out, &fail),
                }
                let answer = if v1 {
                    push::Answer::DeletedV1 {}
                } else {
                    push::Answer::DeletedV03(None)
                };
                push_reply(s, out, &answer)
            }
        }
    }

    fn push_judged(
        &self,
        s: &mut Call,
        verdict: u32,
        out: &mut dyn OutSink,
        push_nonce: impl FnOnce() -> Result<[u8; push::NONCE_LEN], CryptoErr>,
        sha256: Sha256<'_>,
    ) -> Result<(), Fail> {
        if let Some(fail) = s.callback.as_ref().and_then(|cb| cb.refused(verdict)) {
            return s.refuse(out, &fail);
        }
        if self.push_task(s).is_none() {
            let fail = RpcFail::invalid_params(
                "the agent has not named this task yet: a push notification config can follow once it has",
            );
            return s.refuse(out, &fail);
        }
        if self.callback().is_none() {
            return self.push_minted(s, None, out, sha256);
        }
        let Ok(secret) = push_nonce() else {
            let fail = RpcFail::refused(503, "the push notification token could not be minted");
            return s.refuse(out, &fail);
        };
        self.push_minted(s, Some(secret), out, sha256)
    }

    pub(crate) fn push_unsupported(&self, op: Op) -> Option<RpcFail> {
        if op.is_push_config() {
            self.push_off()
        } else {
            None
        }
    }

    fn push_off(&self) -> Option<RpcFail> {
        self.card
            .as_ref()
            .is_some_and(|c| c.callback.is_none())
            .then(|| {
                RpcFail::push_not_supported(
                    "this gateway's agent card says pushNotifications is false: no push notification config \
                     is held; set public_url to an https address to serve them",
                )
            })
    }

    fn callback(&self) -> Option<&str> {
        self.card.as_ref()?.callback.as_deref()
    }

    fn push_task(&self, s: &Call) -> Option<(&crate::Agent, String, String)> {
        let ids = s.ids.as_ref()?;
        let far = ids.far.clone()?;
        let agent = self.agents.get(s.agent.as_deref()?)?;
        Some((agent, ids.ours.clone(), far))
    }

    fn push_minted(
        &self,
        s: &mut Call,
        secret: Option<[u8; push::NONCE_LEN]>,
        out: &mut dyn OutSink,
        sha256: Sha256<'_>,
    ) -> Result<(), Fail> {
        let (Some((_, ours, far)), Some(callback), Some(reservation)) = (
            self.push_task(s),
            s.callback.clone(),
            s.push_reservation.take(),
        ) else {
            let fail = RpcFail::task_not_found(s.task.as_deref().unwrap_or_default());
            return s.refuse(out, &fail);
        };
        let at = self.callback();
        if at.is_some() && secret.is_none() {
            let fail = RpcFail::refused(503, "the push notification token could not be minted");
            return s.refuse(out, &fail);
        }
        let binding = if s.binding == Binding::Grpc {
            Binding::JsonRpc
        } else {
            s.binding
        };
        // Built before anything is held: an id or tenant the agent's paths cannot carry leaves nothing registered.
        let mirror = match (secret, at) {
            (Some(secret), Some(at)) => {
                let token = push::token(&far, &secret);
                let Ok(sent) = leg::mirror_bound(
                    Leg::new(binding, s.v1),
                    &far,
                    s.held_tenant.as_deref(),
                    at,
                    &token,
                ) else {
                    let fail = RpcFail::invalid_params(
                        "the task or its tenant cannot be named in a push registration with the agent",
                    );
                    return s.refuse(out, &fail);
                };
                Some((sent.body, (far, at.to_owned(), token)))
            }
            _ => None,
        };
        let named = push::SetCfg::default();
        let set = s.push_set.as_ref().unwrap_or(&named);
        let reg = push::Reg::new(
            &ours,
            secret,
            set,
            &callback,
            (s.v1, s.held_state),
            s.held_context.as_deref(),
            sha256,
        )?;
        if let Err(fail) = self.hold_push(&reservation, reg, s.now_ns) {
            return s.refuse(out, &fail);
        }
        // Consume the caller's credential here: passed once to core's `PUSH_TARGET` or dropped.
        let credential = s.push_set.as_mut().and_then(push::SetCfg::take_credential);
        let Some((mirror, mirror_of)) = mirror else {
            drop(credential);
            return set_answer(s, out);
        };
        push::set_target(out, &callback, &ours, credential, self.push_ca)?;
        s.push_target = true;
        serves(out, s.agent.as_deref().unwrap_or_default(), CHECK_GATE)?;
        s.mirror = Some(mirror);
        s.mirror_of = Some(mirror_of);
        s.push_reservation = Some(reservation);
        s.stage = Stage::Trusting;
        Ok(())
    }

    fn push_observe(&self, s: &Call) {
        let (true, Some(ids)) = (tracks(s.op), s.ids.as_ref()) else {
            return;
        };
        let (Some(far), Some(agent)) = (
            ids.far.as_deref(),
            s.agent.as_deref().and_then(|name| self.agents.get(name)),
        ) else {
            return;
        };
        let state = if s.cut || s.held_state.is_some_and(task::is_terminal) {
            s.held_state
        } else if s.op.streams() || self.push_lookups.watching(&ids.ours) || !agent.pushes.is_idle()
        {
            s.delivered_state
        } else {
            None
        };
        if let Some(state) = state {
            agent
                .pushes
                .observe_at(&self.push_lookups, far, &ids.ours, state, s.now_ns);
        }
    }
}

fn mirror_piece(s: &mut Call, flags: u32, out: &mut dyn OutSink) -> Result<(), Fail> {
    if flags & (plane::P_END | plane::P_ERROR) != 0 {
        return finish_set(s, out);
    }
    if !s.responded && flags & plane::P_HEAD != 0 {
        return set_answer(s, out);
    }
    Ok(())
}

fn finish_set(s: &mut Call, out: &mut dyn OutSink) -> Result<(), Fail> {
    drop(s.push_reservation.take());
    if s.responded {
        return Ok(());
    }
    set_answer(s, out)
}

fn set_answer(s: &mut Call, out: &mut dyn OutSink) -> Result<(), Fail> {
    if let Some(look) = s.look.as_mut() {
        look.step = Step::Done;
    }
    let (Some(ours), Some(callback)) = (s.task.clone(), s.callback.clone()) else {
        let fail = RpcFail::task_not_found(s.task.as_deref().unwrap_or_default());
        return s.refuse(out, &fail);
    };
    let id = s
        .push_set
        .as_ref()
        .map_or(ours.as_str(), |set| set.id_or(&ours))
        .to_owned();
    let answer = push::Answer::One(push::Shown::of(s.v1, &ours, &id, callback.url()));
    push_reply(s, out, &answer)
}

fn push_reply(s: &mut Call, out: &mut dyn OutSink, answer: &push::Answer<'_>) -> Result<(), Fail> {
    let rpc_id = s.rpc_id_value();
    let null = Value::default();
    let body = match s.binding {
        Binding::Rest => push::render(answer, None),
        Binding::JsonRpc | Binding::Grpc => {
            push::render(answer, Some(rpc_id.as_ref().unwrap_or(&null)))
        }
    };
    if s.binding != Binding::Grpc {
        s.stage = Stage::Answered;
        s.responded = true;
        return wire::respond(out, 200, "application/json", &body);
    }
    let message = match grpc::answer(s.op, &body) {
        Ok(message) => message,
        Err(fail) => return s.refuse(out, &fail),
    };
    s.stage = Stage::Answered;
    s.responded = true;
    out.respond(200, 0)?;
    out.pair("content-type", b"application/grpc")?;
    grpc_message(out, &message)?;
    out.trailers()?;
    out.pair("grpc-status", b"0")?;
    out.end()?;
    Ok(())
}

fn admit(s: &mut Call, out: &mut dyn OutSink) -> Result<(), Fail> {
    if let Some(callback) = &s.callback {
        if let Some(fail) = callback.scheme_refused() {
            return s.refuse(out, &fail);
        }
        push::judge(out, callback)?;
        s.stage = Stage::Judging;
        return Ok(());
    }
    serves(out, s.agent.as_deref().unwrap_or_default(), CHECK_GATE)?;
    s.stage = Stage::Trusting;
    Ok(())
}

fn serves(out: &mut dyn OutSink, agent: &str, check: u32) -> Result<(), Fail> {
    let mut tail = Staged::new();
    tail.tr_party(agent)?;
    tail.tr_item(connect::ITEM, &[])?;
    out.trust(check, plane::TRUST_SERVES, &tail)?;
    Ok(())
}

fn sight(out: &mut dyn OutSink, agent: &str, digest: &[u8; 32]) -> Result<(), Fail> {
    let mut tail = Staged::new();
    tail.tr_party(agent)?;
    tail.tr_catalog(digest)?;
    tail.tr_item(connect::ITEM, digest)?;
    out.sight(0, &tail)?;
    Ok(())
}

fn trust_verdict(bytes: &[u8], check: u32) -> Option<u32> {
    Answers::new(bytes)
        .flatten()
        .find_map(|answer| match answer {
            Answer::TrustAns {
                check: at, verdict, ..
            } if at == check => Some(verdict),
            _ => None,
        })
}

const fn serving_state(verdict: u32) -> &'static str {
    match verdict {
        plane::DISTRUST_CHANGED | plane::DISTRUST_QUARANTINED => "quarantined",
        _ => "pending",
    }
}

fn not_serving(
    s: &mut Call,
    out: &mut dyn OutSink,
    state: &str,
    why: Option<&str>,
) -> Result<(), Fail> {
    if s.mirror.is_some() {
        return finish_set(s, out);
    }
    let agent = s.agent.clone().unwrap_or_default();
    let mut text = format!("fronted agent `{agent}` is not serving ({state})");
    if let Some(why) = why {
        text.push_str(": ");
        text.push_str(why);
    }
    if let Some(look) = s.look.as_mut() {
        look.step = Step::Done;
    }
    s.refuse(out, &RpcFail::refused(NOT_SERVING, &text))?;
    wire::audit(out, plane::AUDIT_REJECTED, action_of(s.op), &agent)
}

/// Maps an operation to its audit action (`agent.card` or `agent.call`).
const fn action_of(op: Op) -> &'static str {
    match op {
        Op::Card => CARD_ACTION,
        _ => CALL_ACTION,
    }
}

/// Refuses the call when the verified card exposes no supported leg,
/// emitting no upstream hop and recording a rejected audit entry.
fn unreachable(s: &mut Call, out: &mut dyn OutSink, fail: &RpcFail) -> Result<(), Fail> {
    if let Some(look) = s.look.as_mut() {
        look.step = Step::Done;
    }
    if s.mirror.is_some() {
        // Best-effort mirror registration: preserve the caller's set on failure.
        return finish_set(s, out);
    }
    let agent = s.agent.clone().unwrap_or_default();
    s.refuse(out, fail)?;
    wire::audit(out, plane::AUDIT_REJECTED, CALL_ACTION, &agent)
}

/// Handles a failed card fetch or pin verification: probes finish silently,
/// while caller requests fail closed with 403 and no upstream hop.
fn failed_look(s: &mut Call, out: &mut dyn OutSink, why: &str) -> Result<(), Fail> {
    match s.look.as_mut() {
        Some(look) if look.probe => {
            look.step = Step::Done;
            Ok(())
        }
        _ => not_serving(s, out, "error", Some(why)),
    }
}

impl crate::Agent {
    #[cfg(test)]
    fn cached_legs(&self, now: u64) -> Option<u64> {
        self.cached(now).map(|(legs, _)| legs)
    }

    fn cached(&self, now: u64) -> Option<(u64, Option<Arc<leg::Paths>>)> {
        let card = self
            .verified
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let age = now.checked_sub(card.at)?;
        (card.at != 0 && age < self.reverify_ns)
            .then(|| (card.legs, card.paths.as_ref().map(Arc::clone)))
    }

    #[cfg(test)]
    fn passed(&self, now: u64, legs: u64) {
        self.passed_at(now, legs, None);
    }

    fn passed_at(&self, now: u64, legs: u64, paths: Option<Arc<leg::Paths>>) {
        let mut card = self
            .verified
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if now > card.at {
            *card = crate::VerifiedCard {
                at: now,
                legs,
                paths,
            };
        }
    }
}

impl A2a {
    fn go(&self, s: &mut Call, out: &mut dyn OutSink) -> Result<(), Fail> {
        let name = s.agent.clone().unwrap_or_default();
        let Some(agent) = self.agents.get(&name) else {
            let fail = RpcFail::refused(404, &format!("no such agent: {name}"));
            return s.refuse(out, &fail);
        };
        if agent.protocol == Protocol::AgUi {
            s.refuse(out, &speaks_ag_ui(&name))?;
            return wire::audit(out, plane::AUDIT_REJECTED, action_of(s.op), &name);
        }
        // Release the cached request DOM before upstream RTT/streaming.
        let parsed = s.read.take();
        s.upstream_body = match s.prepare_body(s.body_bytes(), parsed.as_ref()) {
            Ok(body) => body,
            Err(_) => {
                s.refuse(out, &RpcFail::invalid_params(TASK_REWRITE_REFUSAL))?;
                return wire::audit(out, plane::AUDIT_REJECTED, action_of(s.op), &name);
            }
        };
        // Card reads always re-fetch and re-verify live; never serve a cached card.
        let cached = if s.op == Op::Card {
            None
        } else {
            agent.cached(s.now_ns)
        };
        if let Some((legs, paths)) = cached {
            if let Err(fail) = s.take_leg(legs, paths.as_deref().unwrap_or(&leg::Paths::EMPTY)) {
                return unreachable(s, out, &fail);
            }
        } else {
            s.look = Some(Look::call(agent.pin));
        }
        wire::forward_as(out, &name, s.op.streams(), action_of(s.op))?;
        s.stage = Stage::Forwarded;
        Ok(())
    }

    fn look_upstream(
        &self,
        s: &mut Call,
        flags: u32,
        bytes: &[u8],
        out: &mut dyn OutSink,
        sha256: Sha256<'_>,
    ) -> Result<(), Fail> {
        let Some((head_bytes, body_bytes)) = split_upstream(flags, bytes) else {
            s.failed = true;
            if s.look.as_ref().is_some_and(|look| look.probe) {
                return Ok(());
            }
            let verdict = Verdict {
                verdict: plane::ATT_RETRY,
                class: plane::FC_PROTOCOL,
                retry_after_s: 0,
            };
            return wire::attempt(out, verdict, "the agent's card could not be fetched");
        };
        let failed = if let Some(head) = head_bytes {
            let verdict = match upstream_head(head) {
                Some((status, _, retry_after)) => {
                    if let Some(look) = s.look.as_mut() {
                        look.status = status;
                    }
                    classify(status, retry_after.as_deref())
                }
                None => Verdict {
                    verdict: plane::ATT_RETRY,
                    class: plane::FC_PROTOCOL,
                    retry_after_s: 0,
                },
            };
            matches!(verdict.verdict, plane::ATT_RETRY | plane::ATT_HARD).then_some(verdict)
        } else if flags & plane::P_ERROR != 0 {
            Some(Verdict {
                verdict: plane::ATT_RETRY,
                class: plane::FC_SERVER,
                retry_after_s: 0,
            })
        } else {
            None
        };
        if let Some(verdict) = failed {
            s.failed = true;
            if s.look.as_ref().is_some_and(|look| look.probe) {
                return Ok(());
            }
            return wire::attempt(out, verdict, "the agent's card could not be fetched");
        }
        if s.failed || (flags & plane::P_HEAD != 0 && flags & (plane::P_BODY | plane::P_END) == 0) {
            return Ok(());
        }
        self.look_fetched(s, flags, body_bytes, out, sha256)
    }

    fn look_fetched(
        &self,
        s: &mut Call,
        flags: u32,
        bytes: &[u8],
        out: &mut dyn OutSink,
        sha256: Sha256<'_>,
    ) -> Result<(), Fail> {
        let agent = s.agent.as_deref().unwrap_or_default();
        let Some(look) = s.look.as_mut() else {
            return Ok(());
        };
        if flags & plane::P_BODY != 0 {
            look.body(bytes);
        }
        if flags & plane::P_END == 0 {
            return Ok(());
        }
        let parsed = match look.read() {
            Ok(card) => card,
            Err(why) => return failed_look(s, out, &why),
        };
        let digest = match look.pin {
            Mechanism::Unpinned => return failed_look(s, out, UNPINNED),
            Mechanism::CertSpki | Mechanism::Mtls => Some(sha256(&look.card)?),
            Mechanism::JwsIssuerKey => {
                match card_verify::ask(out, agent, &look.card, &parsed, CHECK_VERIFY)? {
                    Asked::Put => look.step = Step::Verifying,
                    Asked::Refused(why) => return failed_look(s, out, why),
                }
                None
            }
        };
        look.legs = leg::declared(&parsed);
        look.paths = Some(Arc::new(leg::Paths::of(&parsed)));
        if s.op == Op::Card && !look.probe {
            look.for_rewrite = Some(parsed);
        }
        match digest {
            Some(digest) => self.sighted(s, out, &digest),
            None => Ok(()),
        }
    }

    fn sighted(&self, s: &mut Call, out: &mut dyn OutSink, digest: &[u8; 32]) -> Result<(), Fail> {
        let agent = s.agent.as_deref().unwrap_or_default();
        sight(out, agent, digest)?;
        let Some(look) = s.look.as_mut() else {
            return Ok(());
        };
        look.card = Vec::new();
        if look.probe {
            look.step = Step::Done;
            if let Some(registered) = self.agents.get(agent) {
                registered.passed_at(s.now_ns, look.legs, look.paths.as_ref().map(Arc::clone));
            }
            return Ok(());
        }
        serves(out, agent, CHECK_RESIGHTED)?;
        look.step = Step::Resighted;
        Ok(())
    }

    fn look_answer(
        &self,
        s: &mut Call,
        bytes: &[u8],
        out: &mut dyn OutSink,
        sha256: Sha256<'_>,
    ) -> Result<(), Fail> {
        match s.look.as_ref().map(|look| look.step) {
            Some(Step::Verifying) => {
                let Some(verdict) = trust_verdict(bytes, CHECK_VERIFY) else {
                    return Ok(());
                };
                if verdict != plane::SIGNED_VERIFIED {
                    return failed_look(s, out, NOT_VERIFIED);
                }
                let digest = match s.look.as_ref() {
                    Some(look) => sha256(&look.card)?,
                    None => return Ok(()),
                };
                self.sighted(s, out, &digest)
            }
            Some(Step::Resighted) => {
                let Some(verdict) = trust_verdict(bytes, CHECK_RESIGHTED) else {
                    return Ok(());
                };
                if verdict != plane::DISTRUST_NONE {
                    return not_serving(s, out, serving_state(verdict), None);
                }
                let (word, paths) = s.look.as_ref().map_or((0, None), |look| {
                    (look.legs, look.paths.as_ref().map(Arc::clone))
                });
                if let Some(agent) = s.agent.as_deref().and_then(|name| self.agents.get(name)) {
                    agent.passed_at(s.now_ns, word, paths.as_ref().map(Arc::clone));
                }
                if s.op == Op::Card {
                    return self.serve_card(s, out);
                }
                if let Err(fail) = s.take_leg(word, paths.as_deref().unwrap_or(&leg::Paths::EMPTY))
                {
                    return unreachable(s, out, &fail);
                }
                if let Some(look) = s.look.as_mut() {
                    look.step = Step::Passed;
                }
                let grpc = s.far.is_some_and(|far| far.binding == Binding::Grpc);
                out.up_new(
                    CALL_EXCHANGE,
                    plane::CARRIER_DEFAULT,
                    plane::OUTBOUND_DEFAULT,
                )?;
                if grpc {
                    out.t_protocol(GRPC_PROTOCOL)?;
                }
                let base = std::mem::take(&mut s.base);
                let sent = encode_call(s, &base, out, false);
                s.base = base;
                sent
            }
            _ => Ok(()),
        }
    }

    fn serve_card(&self, s: &mut Call, out: &mut dyn OutSink) -> Result<(), Fail> {
        let agent = s.agent.clone().unwrap_or_default();
        let card = match s.look.as_mut() {
            Some(look) => {
                look.step = Step::Done;
                look.for_rewrite.take()
            }
            None => None,
        };
        let Some(published) = &self.card else {
            let fail = RpcFail::refused(
                404,
                "no agent card is served here: no public_url is configured to serve it at",
            );
            return s.refuse(out, &fail);
        };
        let at = format!("{}{agent}", published.agents_at);
        match card
            .ok_or(card_verify::NOT_JSON)
            .and_then(|card| fronted::rewrite(card, &at))
        {
            Ok(served) => {
                s.stage = Stage::Answered;
                s.responded = true;
                wire::respond(out, 200, "application/json", &served)
            }
            Err(why) => {
                let fail = RpcFail::refused(
                    502,
                    &format!("fronted agent `{agent}`'s card is not served: {why}"),
                );
                s.refuse(out, &fail)?;
                wire::audit(out, plane::AUDIT_REJECTED, CARD_ACTION, &agent)
            }
        }
    }
}

fn connect_piece(
    h: &impl HostExt,
    s: &mut Call,
    flags: u32,
    bytes: &[u8],
    out: &mut dyn OutSink,
) -> Result<(), Fail> {
    let Some((head_bytes, body_bytes)) = split_upstream(flags, bytes) else {
        s.failed = true;
        let v = Verdict {
            verdict: plane::ATT_RETRY,
            class: plane::FC_PROTOCOL,
            retry_after_s: 0,
        };
        return wire::attempt(out, v, "the upstream head carried no status");
    };
    if let Some(head) = head_bytes {
        let Some((status, _, retry_after)) = upstream_head(head) else {
            s.failed = true;
            let v = Verdict {
                verdict: plane::ATT_RETRY,
                class: plane::FC_PROTOCOL,
                retry_after_s: 0,
            };
            return wire::attempt(out, v, "the upstream head carried no status");
        };
        let verdict = classify(status, retry_after.as_deref());
        if verdict.verdict == plane::ATT_RETRY {
            s.failed = true;
            return wire::attempt(out, verdict, &format!("the agent answered {status}"));
        }
        if let Some(connect) = s.connect.as_mut() {
            connect.head(status);
        }
        if flags & (plane::P_BODY | plane::P_END | plane::P_ERROR) == 0 {
            return Ok(());
        }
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
            connect.body(body_bytes);
        }
        s.received_bytes = s.received_bytes.saturating_add(body_bytes.len() as u64);
    }
    if flags & plane::P_END != 0 {
        let finished = match s.connect.as_mut() {
            Some(connect) => connect.finish(out, |card| connect::sha256(h, card))?,
            None => None,
        };
        if let Some((status, body)) = finished {
            connect_answered(s, status, &body, out)?;
        }
    }
    Ok(())
}

fn connect_answered(
    s: &mut Call,
    status: u16,
    report: &[u8],
    out: &mut dyn OutSink,
) -> Result<(), Fail> {
    s.stage = Stage::Answered;
    s.responded = true;
    wire::respond(out, status, "application/json", report)?;
    wire::audit(
        out,
        if connect::failed(status, report) {
            plane::AUDIT_REJECTED
        } else {
            plane::AUDIT_APPLIED
        },
        connect::AUDIT_ACTION,
        s.connect.as_ref().map_or("", Connect::agent),
    )
}

#[cfg(test)]
#[path = "tests/push_tests.rs"]
mod push_tests;

#[cfg(test)]
#[path = "tests/health_tests.rs"]
mod health_tests;

#[cfg(test)]
#[path = "tests/trust_gate_tests.rs"]
mod trust_gate_tests;

#[cfg(test)]
#[path = "tests/list_tasks_tests.rs"]
mod list_tasks_tests;

#[cfg(test)]
#[path = "tests/parse_once_tests.rs"]
mod parse_once_tests;

#[cfg(test)]
#[path = "tests/params03_tests.rs"]
mod params03_tests;

#[cfg(test)]
#[path = "tests/params10_tests.rs"]
mod params10_tests;

#[cfg(test)]
#[path = "tests/tck03_tests.rs"]
mod tck03_tests;

#[cfg(test)]
#[path = "tests/grant_kind_tests.rs"]
mod grant_kind_tests;

#[cfg(test)]
fn unhashed(_: &[u8]) -> Result<[u8; 32], Fail> {
    Err(Fail::unsupported())
}

#[cfg(test)]
fn unexpected_push_nonce() -> Result<[u8; push::NONCE_LEN], CryptoErr> {
    panic!("this step should not mint a push token")
}

// Writes framed protobuf to `BODY` (not `MSG`, which core only permits on upgraded message exchanges).
fn grpc_message(out: &mut dyn OutSink, bytes: &[u8]) -> Result<(), Fail> {
    out.body(&grpc::frame(bytes)).map_err(Fail::from)
}

// Consume an optional LF when the previous chunk ended on a blank line's CR.
pub(crate) fn sse_start(bytes: &[u8], after_cr: &mut bool) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    usize::from(std::mem::take(after_cr) && bytes[0] == b'\n')
}

pub(crate) fn event_len(bytes: &[u8], searched: usize) -> Option<usize> {
    let mut cursor = searched.saturating_sub(2);
    if cursor >= bytes.len() {
        return None;
    }
    while let Some(rel) = memchr::memchr2(b'\r', b'\n', &bytes[cursor..]) {
        let pos = cursor + rel;
        let &next = bytes.get(pos + 1)?;
        match (bytes[pos], next) {
            (b'\n', b'\n') => return Some(pos + 2),
            (b'\n' | b'\r', b'\r') => {
                let end = pos + 2;
                return Some(end + usize::from(bytes.get(end) == Some(&b'\n')));
            }
            _ => cursor = pos + 1,
        }
    }
    None
}

fn grpc_events(h: &impl HostExt, s: &mut Call, out: &mut dyn OutSink) -> Result<(), Fail> {
    let mut done = sse_start(&s.grpc_pending, &mut s.sse_after_cr);
    let mut searched = s.grpc_searched;
    while let Some(len) = event_len(&s.grpc_pending[done..], searched) {
        let mut seen = task::Seen::default();
        let outcome = {
            let slice = &s.grpc_pending[done..done + len];
            done += len;
            searched = 0;
            let text = String::from_utf8_lossy(slice);
            let mut lines = task::sse_lines(&text)
                .filter_map(|line| line.strip_prefix("data:"))
                .map(|line| line.strip_prefix(' ').unwrap_or(line));
            let data = match (lines.next(), lines.next()) {
                (None, _) => None,
                (Some(only), None) => Some(Cow::Borrowed(only)),
                (Some(first), Some(second)) => {
                    let mut data = [first, second].join("\n");
                    for line in lines {
                        data.push('\n');
                        data.push_str(line);
                    }
                    Some(Cow::Owned(data))
                }
            };
            match data {
                Some(data) if !data.is_empty() => {
                    commit(&mut s.held_head, &mut s.responded, out)?;
                    let named = s
                        .ids
                        .as_mut()
                        .and_then(|ids| task::to_caller(data.as_bytes(), ids, Some(&mut seen)));
                    Some(grpc::answer(
                        s.op,
                        named.as_deref().unwrap_or(data.as_bytes()),
                    ))
                }
                _ => None,
            }
        };
        let Some(answer) = outcome else {
            continue;
        };
        match answer {
            Ok(message) => {
                grpc_message(out, &message)?;
                record_event(h, s, out, seen)?;
            }
            Err(fail) => {
                if s.screen_output {
                    state_error(out, &fail)?;
                }
                grpc::trailers(out, &fail)?;
                out.end()?;
                s.grpc_ended = true;
                break;
            }
        }
    }
    if s.grpc_ended {
        s.grpc_pending = Vec::new();
    } else {
        if done > 0 {
            s.sse_after_cr = done == s.grpc_pending.len() && s.grpc_pending[done - 1] == b'\r';
        }
        s.grpc_pending.drain(..done);
    }
    s.grpc_searched = s.grpc_pending.len();
    Ok(())
}

#[cfg(test)]
#[path = "tests/translated_tasks.rs"]
mod translated_tasks;

#[cfg(test)]
#[path = "tests/grpc_conformance.rs"]
mod grpc_conformance;

#[cfg(test)]
#[path = "tests/submission_tests.rs"]
mod submission_tests;

#[cfg(test)]
#[path = "tests/kit_untestable_tests.rs"]
mod kit_untestable_tests;

#[cfg(test)]
#[path = "tests/single_ask_tests.rs"]
mod single_ask_tests;
