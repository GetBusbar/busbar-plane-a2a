// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `Plane` impl: one A2A request is one [`Call`]. The flow, in IF 8.6's terms:
//!
//! 1. `request` classifies the request (route, path, body). A malformed one is answered here, in A2A's own error
//!    shape. Busbar's own card is answered here ([`crate::card`]). The extended card and the push-config reads are
//!    refused here and never relayed (#19, #20). A fronted agent's card is never relayed as the agent sent it: with
//!    core's `public_url` bound it is asked for like a call (grant, trust gate, a look that fetches and verifies the
//!    card) and served rewritten to busbar's address and scheme, unsigned ([`crate::fronted`]); without
//!    one it is refused here. `ListTasks` is never relayed either (an agent's own list names every caller's
//!    tasks): once core grants the caller the agent, it is answered from the caller's own task records
//!    ([`crate::list`]). A request naming an existing task
//!    (`tasks/get`, `tasks/cancel`, a message continuing a task, a push-config set) asks core to `LOOKUP` the
//!    caller's record of which agent created it; any other asks core whether the caller holds the agent's grant
//!    (`ENTITLE`). When a hook on the route screens it (`RQ_PROJECT`), the answer also carries its projection
//!    ([`crate::projection`]): the PJ_* size facts and one CONVERSATION.
//! 2. `piece(FROM_CORE)` carries core's answers: a lookup hit or a grant asks core's trust book whether the agent's
//!    card serves (`TRUST(TRUST_SERVES)`); only `DISTRUST_NONE` becomes the deferred `FORWARD` pinned to that
//!    agent (`W_UPSTREAM`), any other verdict a 403 naming the agent's state, with nothing dialled. A card due a
//!    look (`reverify_ttl`) is fetched on exchange 0, verified by the agent's pin, sighted and judged again before
//!    the call goes out on its own exchange. A miss is `TASK_NOT_FOUND`, a refused grant a 403. A request
//!    that sets a push callback is never forwarded: the access answer becomes a `JUDGE` of the callback
//!    ([`crate::push`]) and the verdict a refusal. Core then runs the route's hooks; a hook's rewrite reaches
//!    `rewrite`, which replaces the params the agent is sent.
//! 3. `upstream` encodes exchange 0 for core's chosen attempt; `piece(FROM_UPSTREAM)` classifies the agent's
//!    answer (`ATTEMPT`), relays it, records the task it names (`STORE`: ttl 0 while active, the terminal TTL
//!    once ended) with one `STORE(LK_CHAIN)` event per accepted state transition, and reports the bytes (`USAGE`).
//! 4. `render` states a core refusal in A2A's error shape; `end` has nothing left to say for an A2A call.
//!
//! The browser lines (`/a2a/ag-ui/{agent}`, `/a2a/ui-message-stream/{agent}`) serve agents that speak AG-UI
//! (docs/a2a.md "Browser callers addressing an agent"): the origin is checked, the body is read as a RunAgentInput
//! (the useChat line's translated to one) and refused 400 if it is none, then the grant is asked. Granted, an
//! AG-UI agent is forwarded at once (it has no card; core's Verify step is the trust gate), each attempt POSTs the
//! run over SSE through a [`RunExchange`], and `end` bills a run the browser left. An A2A agent is never served on a
//! browser line, and an AG-UI agent is never dialled as A2A.

use std::borrow::Cow;
use std::cell::OnceCell;

use busbar_plugin_sdk::fail::{fact, refused, Fail};
use busbar_plugin_sdk::host::{CryptoErr, HostExt};
use busbar_plugin_sdk::plane;
use busbar_plugin_sdk::typed::plane::{
    Answer, Answers, Body, Out, Piece, Plane, Req, Res, Sink, Staged, Target, APPLIED, MX_ADD,
    PRED_EQUALS, REC_CALLER,
};
use busbar_plugin_sdk::typed::Ctx;
use sonic_rs::{JsonValueTrait, Value};

use crate::attempt::{classify, Verdict};
use crate::card_verify::{self, Asked};
use crate::connect::{self, Connect};
use crate::dialect::{chat, BrowserLine, RunExchange, RunSubmission, RUN_PROTOCOL};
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

/// `a2a-hook-rewrite-not-applied`: a hook's rewrite yields no params this request can carry.
const ERR_REWRITE_NOT_APPLIED: u16 = 7045;
/// `a2a-hook-rewrite-unreadable`: a hook's rewrite is not a conversation's messages list.
const ERR_REWRITE_UNREADABLE: u16 = 7046;
const TASK_REWRITE_REFUSAL: &str = "the request could not be rewritten for the agent";
const ERR_PUSH_MINT: u16 = 7050;
/// The `check` words of the delegation path's trust intents: the gate before any FORWARD, the card's signature
/// on a look, and the book's word on the card a look just sighted.
const CHECK_GATE: u32 = 1;
const CHECK_VERIFY: u32 = 2;
const CHECK_RESIGHTED: u32 = 3;
/// The audit action of a read of a fronted agent's card.
const CARD_ACTION: &str = "agent.card";
/// The upstream exchange a call goes out on once a look at the agent's card took exchange 0.
const CALL_EXCHANGE: u32 = 1;
/// The status of a call to an agent that is not serving.
const NOT_SERVING: u16 = 403;
/// The audit action of a call to an agent (`wire::forward`'s row).
const CALL_ACTION: &str = "agent.call";
/// Why a card that did not verify is a failed look, in the caller's refusal (the verdict is core's audit).
const NOT_VERIFIED: &str = "its card no longer verifies against its pin";
/// Why an unpinned agent's card is a failed look: it has no authenticity root to verify against.
const UNPINNED: &str = "it is unpinned, so its card cannot be verified";

/// The host's SHA-256 of a card (`connect::sha256`); a test hands in its own.
type Sha256<'a> = &'a dyn Fn(&[u8]) -> Result<[u8; 32], Fail>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Stage {
    /// The client has its answer (a protocol error, rendered locally).
    #[default]
    Answered,
    /// Waiting on core's ENTITLE answer.
    Entitling,
    /// Waiting on core's LOOKUP answer.
    Looking,
    /// A granted `ListTasks`: waiting on core's LOOKUP of the caller's task records.
    Listing,
    /// Waiting on core's JUDGE answer for the push callback the request sets.
    Judging,
    /// Waiting on the trust book's word on the agent's card (TRUST_SERVES) before anything is dialled.
    Trusting,
    /// FORWARD answered; core drives upstream attempts (or a sighting probe's card fetch).
    Forwarded,
    /// The `connect` admin verb: the agent's card is being fetched, then the trust book asked.
    Connecting,
    /// The `health` admin verb is paging task chains through core.
    Healthing,
    /// A push the agent made to busbar's callback endpoint moves the task: waiting on core's judge of the caller's
    /// callback before the delivery is queued.
    Delivering,
}

/// One A2A request in flight (the session type of IF 6.5).
#[derive(Debug, Default)]
pub struct Call {
    browser_line: Option<BrowserLine>,
    binding: Binding,
    screen_output: bool,
    op: Op,
    task: Option<String>,
    /// The JSON-RPC `id`, as JSON text.
    rpc_id: Option<String>,
    /// The agent named by the path or query (a hint for a task verb, the target for any other).
    agent: Option<String>,
    /// The call named no agent: every registered agent, in the order core was asked for the caller's grant on
    /// each (check 1 the first); emptied once core's answer decided the agent ([`Call::choose`]).
    unnamed: Vec<String>,
    /// The HTTP+JSON request's method ([`verb`]); empty for the other bindings, which POST.
    http_method: &'static str,
    /// REST path after the mount plus its query; empty for JSON-RPC.
    tail: String,
    /// The caller's request body, composed to JSON-RPC for gRPC. Hooks read and replace this form.
    body: Vec<u8>,
    /// `body` as read once by the request, for `go` to prepare the upstream body from; `None` when not read.
    read: Option<Result<Value, Unread>>,
    /// The accepted copy with task ids rewritten, when different from the caller's body.
    upstream_body: Option<Vec<u8>>,
    #[cfg(test)]
    test_rewrite_limit: Option<usize>,
    version: Option<Vec<u8>>,
    extensions: Option<Vec<u8>>,
    /// The push callback the request sets, read by the plane; judged by core and never relayed.
    callback: Option<Callback>,
    stage: Stage,
    /// The attempt in progress was classified RETRY or HARD: no client record may follow it.
    failed: bool,
    responded: bool,
    /// A held answer's head (status, content type), emitted with the first event or whole body. The caller's
    /// answer is committed to a stream at the first event, so a hop that fails before it is still a failed
    /// attempt (docs/a2a.md "Delegating work").
    held_head: Option<(u16, String)>,
    /// The call itself went out to the agent (not only a look at its card).
    dialled: bool,
    /// A broken or oversized response was ended. Ignore further upstream pieces.
    cut: bool,
    /// A fresh task's record and its id fact were stated.
    recorded: bool,
    /// The latest task state observed while rewriting the answer for the caller.
    delivered_state: Option<&'static str>,
    /// The last accepted state of this call's task, initially read from its record for an existing task.
    held_state: Option<&'static str>,
    /// Wall-clock time of the last recorded state transition, when available.
    held_at: Option<u64>,
    /// The context id last recorded for that task.
    held_context: Option<String>,
    /// The A2A 1.0 tenant named by the incoming request (None: default / untenanted).
    tenant: Option<String>,
    /// The A2A 1.0 tenant bound to the task's ownership record (None: default / untenanted).
    held_tenant: Option<String>,
    /// Exact key and value of the last active row observed or written, for CAS on non-terminal updates.
    held_record: Option<Vec<u8>>,
    /// Exact key and value of the last active, contextless row, for a conditional update.
    context_basis: Option<Vec<u8>>,
    /// One proposed context, adopted only when core confirms the write.
    pending_context: Option<String>,
    /// Exact key and value proposed alongside `pending_context`, adopted on `APPLIED`.
    pending_context_record: Option<Vec<u8>>,
    context_check: u32,
    /// Monotonic check id for non-terminal state CAS commits.
    record_check: u32,
    /// Latest proposed state across in-flight CAS commits (not yet applied by core).
    pending_state: Option<&'static str>,
    /// State transitions awaiting `P_COMMITTED(APPLIED)` before updating `held_state` and chain.
    pending_records: std::collections::BTreeMap<u32, PendingRecord>,
    /// Whether the current upstream attempt answered with `application/json` (whole JSON error).
    upstream_json: bool,
    /// The task's id on each side (docs/a2a.md "Task ids"): busbar's minted for a create, or the one the caller
    /// named with the agent's from its record. Set, the agent's answer is held back until whole and leaves under
    /// busbar's id.
    ids: Option<task::Ids>,
    /// The agent's answer held back for [`task::to_caller`]: a stream's next event, any other answer whole.
    withheld: Vec<u8>,
    /// How much of `withheld` was searched without finding an event's end.
    withheld_searched: usize,
    /// A final CR may be followed by the LF of the same delimiter on the next piece.
    sse_after_cr: bool,
    /// The `health` read in progress.
    health: Option<Health>,
    /// The `connect` in progress.
    connect: Option<Connect>,
    /// A `ListTasks`' parameters, read with the request.
    list: list::Query,
    /// Why a `ListTasks`' parameters are refused: judged after the grant, which is asked first.
    list_refused: Option<RpcFail>,
    /// The call's one monotonic clock reading (`h.mono_ns`), taken when it was read: what decides whether the
    /// agent's card is due a look, and what a look that passes records.
    now_ns: u64,
    /// The look at the agent's card this call (or sighting probe) runs on exchange 0 before the call goes out.
    look: Option<Look>,
    /// The agent's base path core's target named, kept for the call a look sends on [`CALL_EXCHANGE`].
    base: String,
    sent_bytes: u64,
    received_bytes: u64,
    grpc_pending: Vec<u8>,
    /// How much of `grpc_pending` was searched without finding an event's end.
    grpc_searched: usize,
    grpc_ended: bool,
    /// A push-config set's id and credential, read with the request (never relayed).
    push_set: Option<push::SetCfg>,
    /// The config id a push-config get or delete names.
    push_named: Option<Result<String, RpcFail>>,
    /// Watches for terminal state while the caller-scoped lookup is outstanding.
    push_lookup: Option<push::Lookup>,
    /// The remote task reserved by a push-config set until its mirror finishes.
    push_reservation: Option<push::Reservation>,
    /// A push-config set stated its held PUSH target (PUSH_TARGET SET) and core's answer (P_PUSH) is owed: the
    /// reference it answers is kept with the registration, a refusal refuses the set ([`A2a::push_targeted`]).
    push_target: bool,
    /// Busbar's own callback registration for the agent (the mirror of a set): while it is held, the call to the
    /// agent is this and nothing the caller sent, and the caller's answer is its config whatever the agent says.
    mirror: Option<Vec<u8>>,
    /// The delivery a push to busbar's callback endpoint moves on, once core judged the caller's callback again.
    onward: Option<push::Onward>,
    /// The caller spoke A2A 1.0 (the gRPC line; a JSON-RPC method spelled the 1.0 way; an HTTP+JSON call off the
    /// 0.3 `/v1` routes naming an `A2A-Version` of 1.x); else A2A 0.3 (docs/a2a.md).
    v1: bool,
    /// The call is a JSON-RPC request object spelled the A2A 0.3 way (a slash-spelled method, or none): its errors
    /// are answered as A2A 0.3's JSON-RPC binding answers them ([`Call::refuse`], [`rpc03_error`]). Set once its
    /// body is read.
    rpc03: bool,
    /// The call arrived on A2A 0.3's HTTP+JSON send/stream route in ProtoJSON and was respelled into the 0.3
    /// JSON data model on ingress ([`crate::dialect::send_body_v03`]); same-dialect forwarding spells it back
    /// into ProtoJSON ([`crate::dialect::send_body_v03_proto`]).
    rest_v03_proto: bool,
    /// The leg the agent's verified card declares when it is not the one the call is held in ([`Call::relay`]): the
    /// call is spelled on it and its answer read back (docs/a2a.md "Reaching an agent over the binding its card
    /// declares"). None: the call goes out as it came.
    far: Option<Leg>,
    /// The path the agent's verified card declares for the leg the call goes out on ([`leg::Paths`]); dialled under
    /// the registration's origin when it lies under its base path ([`leg::dial_base`]). None: the registration's base.
    interface: Option<Box<str>>,
    /// The agent's answer on [`Call::far`], read back into the relay form; set per attempt by the call's encoding.
    answer: Option<leg::Answer>,
    /// What busbar's own callback registration names (the agent's task id, the callback, the token), to spell it on
    /// the agent's leg.
    mirror_of: Option<(String, String, String)>,
    /// A browser line's AG-UI attempt in progress (a new one per attempt): it owns the run's stream and its usage.
    run: Option<Run>,
}

/// One A2A state transition whose CAS commit is in flight, applied to `held_state` and the event
/// chain only once core confirms `APPLIED`.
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
}

/// One AG-UI attempt ([`RunExchange`]) a browser line's [`Call`] holds.
struct Run(RunExchange);

impl std::fmt::Debug for Run {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Run")
    }
}

impl Call {
    /// Core answered the grants a call that named no agent asked ([`A2a::entitle`]); `answered` = the
    /// `(check, granted)` of each ENTITLE_ANS. The one agent the caller holds is the call's agent. Several are
    /// never chosen among, and none is no agent: either is refused with how to name one, naming no agent the
    /// caller holds. An answer that is not exactly one ENTITLE_ANS per check asked (a check missing, one never
    /// asked, one answered twice) is refused the same way: a check with no answer is never read as "not
    /// granted", which would choose among agents the plane has no answer for.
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
        self.rpc_id
            .as_deref()
            .and_then(|s| sonic_rs::from_str(s).ok())
    }

    /// The leg the caller spoke: its binding at its version.
    fn caller_leg(&self) -> Leg {
        Leg::new(self.binding, self.binding == Binding::Grpc || self.v1)
    }

    /// The leg the call is held in, and its answer relayed from: the caller's own, but a gRPC call, which is held
    /// as the A2A 1.0 JSON-RPC request it composes to ([`grpc::compose`]).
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

    /// The leg the agent is reached over, as its card declared it in `word` ([`leg::declared`]). A call that cannot
    /// be spelled on that leg, or an agent whose card declares no binding busbar has a client for, is refused with
    /// nothing dialled for it.
    /// The path the card declares for that leg is kept in [`Call::interface`].
    fn take_leg(&mut self, word: u64, paths: &leg::Paths) -> Result<(), RpcFail> {
        self.far = None;
        self.interface = None;
        let relay = self.relay();
        match leg::reach(word, self.caller_leg(), relay) {
            Reach::Undeclared => Ok(()),
            Reach::Over(leg) if leg == relay => {
                self.interface = paths.get(leg).map(Box::from);
                Ok(())
            }
            Reach::Over(leg) => {
                self.interface = paths.get(leg).map(Box::from);
                if self.mirror.is_none() {
                    leg::request(
                        self.op,
                        relay,
                        leg,
                        &self.body,
                        &self.tail,
                        self.rpc_id.as_deref(),
                        None,
                    )?;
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

    /// Write `fail` to the client in this call's binding. On HTTP+JSON its HTTP status is the one docs/a2a.md "The
    /// error vocabulary" binds to the error (each [`RpcFail`] constructor states its row; a refusal states core's or
    /// the plane's own status); on JSON-RPC an A2A or JSON-RPC error is answered `200`, the error in the body, and a
    /// refusal keeps its status ([`proto::answer_status`]): a client tells a refusal from a served call by its status.
    /// An A2A 0.3 JSON-RPC call's A2A or JSON-RPC error is answered `200` too, a stream verb's as the stream's one
    /// event, as A2A 0.3's JSON-RPC binding answers it ([`rpc03_error`]); busbar's own refusals
    /// ([`proto::CODE_REFUSED`]) keep their status. gRPC ends the call with its own status in the trailers.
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

/// An A2A 0.3 JSON-RPC error answer: `200 OK` with the JSON-RPC error response as the body, as JSON-RPC over HTTP
/// and A2A 0.3's SDKs answer it (a2a-tck 0.3: "JSON-RPC errors are returned with 200"); a stream verb's error is
/// the one event of a `text/event-stream`, so a client reading the stream reads the error (A2A 0.3.0 section 7.2).
fn rpc03_error(out: &mut dyn OutSink, stream: bool, body: &[u8]) -> Result<(), Fail> {
    if stream {
        return wire::respond(out, 200, "text/event-stream", &sse_event(body));
    }
    wire::respond(out, 200, "application/json", body)
}

/// One server-sent event carrying `body` as its data, prefixing every physical line with `data: `.
fn sse_event(body: &[u8]) -> Vec<u8> {
    let mut event = Vec::with_capacity(body.len() + 16);
    let mut rest = body;
    loop {
        event.extend_from_slice(b"data: ");
        let mut i = 0;
        while i < rest.len() && rest[i] != b'\n' && rest[i] != b'\r' {
            i += 1;
        }
        event.extend_from_slice(&rest[..i]);
        event.push(b'\n');
        if i == rest.len() {
            break;
        }
        if rest[i] == b'\r' && rest.get(i + 1) == Some(&b'\n') {
            rest = &rest[i + 2..];
        } else {
            rest = &rest[i + 1..];
        }
    }
    event.push(b'\n');
    event
}

/// A JSON-RPC request object spells the A2A 1.0 vocabulary: its method is a string with no slash (docs/a2a.md
/// "The eleven operations"). One that names no method, or a slash-spelled one, is A2A 0.3's.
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

/// How a call that names no agent names one (docs/a2a.md "Resolving an agent at the plane endpoint").
const NAME_THE_AGENT: &str = "name the agent: /a2a/agents/{agent} (or ?agent=)";

/// The most registered agents a call that names no agent asks core about: one ENTITLE per registered agent, all in
/// the one request answer, and one ENTITLE_ANS each in core's one answer. A deployment registering more refuses the
/// unnamed call with [`NAME_THE_AGENT`] before asking anything (docs/a2a.md "Resolving an agent at the plane
/// endpoint" states the number).
///
/// Sized from the ABI's record limits (busbar-plugin-abi `records.rs`: every record is the 8-byte head plus its
/// body zero-padded to 8, `record_size`). One ask is the head, `EntitleRec` (8 bytes, `kinds/plane.rs`) and the
/// grant `agent:<name>`, a name at most 64 bytes (`migrate::check_name`): at most [`UNNAMED_ASK_BYTES`]. One
/// answer is the head and `EntitleAns` (8 bytes): [`UNNAMED_ANS_BYTES`]. At the cap the asks take 22,528 bytes, a
/// sixteenth at most of the 1 MiB output ceiling core clamps a plane's answer to (`plugin.rs` `max_out`: "default
/// 1 MiB"), leaving the rest to the call's projection; the answers take 4,096 bytes of core's Reply, whose cap is
/// 16 MiB (`records.rs` `REPLY_CAP`, IF section 3.2), so core never drops one for want of room.
const UNNAMED_MAX: usize = 256;
/// One unnamed call's ENTITLE ask at most: head 8 + `EntitleRec` 8 + `agent:` 6 + a 64-byte name, padded to 8.
const UNNAMED_ASK_BYTES: usize = (8usize + 8 + 6 + 64).div_ceil(8) * 8;
/// One ENTITLE_ANS: head 8 + `EntitleAns` 8.
const UNNAMED_ANS_BYTES: usize = 8 + 8;
const _: () = assert!(UNNAMED_MAX * UNNAMED_ASK_BYTES <= (1 << 20) / 16);
const _: () = assert!(UNNAMED_MAX * UNNAMED_ANS_BYTES <= 16 << 20);

impl A2a {
    /// Why a call for `agent` (None: it names none) can reach no agent at all, before core is asked anything: a
    /// name this plane does not register, or no name in a deployment that registers no agent, or more agents than
    /// an unnamed call asks about ([`UNNAMED_MAX`]).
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

    /// Asks core for the caller's grant on the call's agent. A call that names none asks, in this one answer, for
    /// the grant of every agent this plane registers (check `n` = the `n`th by name); the agent is decided once,
    /// on core's answer ([`Call::choose`]): the one the caller holds, if it holds exactly one.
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

/// Why a browser body is refused before core is asked anything (docs/a2a.md "The order of checks", step 3).
const RUN_INVALID: &str = "the body is not a valid AG-UI RunAgentInput";
const CHAT_INVALID: &str =
    "the body is not a valid useChat request: it needs an id and messages whose parts are all text";

/// The bytes of host randomness in the run id busbar picks for a useChat request.
const RUN_ID_BYTES: usize = 8;

/// `run-` and `random` in lowercase hex: the run id of a useChat request (the host's randomness, never the caller's).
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

/// State a browser run's content facts and, on `RQ_PROJECT`, its projection (the PJ_* facts and one CONVERSATION).
/// False, with nothing stated, when `input` is no valid RunAgentInput.
fn observe_run(input: &[u8], flags: u32, out: &mut dyn OutSink) -> Result<bool, Fail> {
    let Ok(submission) = RunSubmission::parse(input) else {
        return Ok(false);
    };
    let content = ContentFacts {
        messages: submission.messages(),
        parts: submission.parts(),
    };
    content.observe(out)?;
    if flags & plane::RQ_PROJECT != 0 {
        let conversation = submission.conversation().map_err(|_| Fail::unsupported())?;
        run_facts(&conversation, content, out)?;
        put_tool_count(submission.tools() as u64, out)?;
        out.conversation(&conversation)?;
    }
    Ok(true)
}

/// The PJ_* facts of a browser run whose CONVERSATION is `conversation` (its messages, as the agent is sent them):
/// the conversation is the run's whole history, so it is lossless and a rewrite replaces it whole. Facts only, so
/// a `rewrite` answer states them too; the `request` answer adds the tool count ([`put_tool_count`]).
/// The run's message count is this plane's own declared fact (`message_count`, [`ContentFacts`]), never a
/// core projection key.
fn run_facts(
    conversation: &[u8],
    content: ContentFacts,
    out: &mut dyn OutSink,
) -> Result<(), Fail> {
    let text = std::str::from_utf8(conversation).unwrap_or_default();
    out.fact(fact::PJ_TOTAL_CHARS, text.chars().count() as u64)?;
    out.fact(fact::PJ_STREAM, 1)?;
    out.fact(fact::PJ_TEXT_COMPLETE, 1)?;
    content.project(out)
}

/// The refusal of an A2A route (or the operator's `connect`) naming an agent that speaks AG-UI: it is never
/// dialled as A2A, and the caller is pointed at its browser line. It is busbar's own refusal (`400`, like no such
/// agent), not an A2A error: on JSON-RPC it keeps its status ([`proto::answer_status`]).
fn speaks_ag_ui(agent: &str) -> RpcFail {
    let line = BrowserLine::RUN_ROUTE
        .strip_suffix("{agent_id}")
        .unwrap_or(BrowserLine::RUN_ROUTE);
    RpcFail::refused(
        400,
        &format!("agent `{agent}` speaks ag-ui; call {line}{agent}"),
    )
}

/// The operator's `connect` of an agent that speaks AG-UI (the admin envelope): it publishes no card, so there is
/// nothing to fetch, verify or sight; its trust is its pinned connection and its approval in config.
fn no_card(agent: &str) -> Vec<u8> {
    let body = sonic_rs::json!({
        "error": {
            "code": "no_card",
            "message": format!(
                "agent `{agent}` speaks ag-ui and publishes no card, so there is nothing to connect to; \
                 approve it in config under trust.agents.{agent}.items"
            ),
        },
        "agent": agent,
    });
    sonic_rs::to_vec(&body).unwrap_or_default()
}

trait ReqView<'a> {
    fn route(&self) -> u32;
    fn flags(&self) -> u32;
    fn method(&self) -> &'a str;
    fn path(&self) -> &'a str;
    fn query(&self) -> &'a str;
    fn headers(&self) -> impl Iterator<Item = (&'a str, &'a [u8])> + 'a;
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
}

impl A2a {
    /// Whether `agent` is registered speaking AG-UI.
    fn ag_ui(&self, agent: Option<&str>) -> bool {
        agent
            .and_then(|name| self.agents.get(name))
            .is_some_and(|agent| agent.protocol == Protocol::AgUi)
    }

    /// An A2A call the caller may make ([`admit`]), unless its agent speaks AG-UI: that agent is never dialled as A2A,
    /// so the call is refused 400 pointing at its browser line and audited rejected. This runs only after the grant
    /// (or the caller's own task record), so a caller without it learns nothing about the agent's protocol
    /// (docs/a2a.md "The order of checks").
    fn admit_a2a(&self, s: &mut Call, out: &mut dyn OutSink) -> Result<(), Fail> {
        if self.ag_ui(s.agent.as_deref()) {
            let agent = s.agent.clone().unwrap_or_default();
            s.refuse(out, &speaks_ag_ui(&agent))?;
            return wire::audit(out, plane::AUDIT_REJECTED, action_of(s.op), &agent);
        }
        admit(s, out)
    }

    /// A browser run the caller holds the grant for. An A2A agent is refused, naming its protocol (stated only now,
    /// so an ungranted caller learns nothing about the agent). An AG-UI agent has no card, so there is no card look
    /// and no TRUST_SERVES: the run is forwarded at once, and core's Verify step on that FORWARD is its trust gate
    /// (its approval under `trust.agents.<name>.items`; fails closed, audited `destination_unverified`).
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
        body: &[u8],
        out: &mut dyn OutSink,
    ) -> Result<Call, Fail> {
        let mut call = Call {
            browser_line: Some(line),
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
        call.screen_output = req.flags() & plane::RQ_OUTPUT != 0;
        // What the agent is sent: the browser's own RunAgentInput, or the run its useChat request translates to
        // (thread = the chat's id, run = a fresh id from the host's randomness). Kept whole: every attempt reads it.
        call.body = match line {
            BrowserLine::Run => body.to_vec(),
            BrowserLine::Chat => {
                let Ok(random) = h.random::<RUN_ID_BYTES>() else {
                    call.refuse(out, &RpcFail::refused(503, "the run could not be started"))?;
                    wire::audit(out, plane::AUDIT_REJECTED, CALL_ACTION, name)?;
                    return Ok(call);
                };
                match chat::to_run_input(body, &run_id(&random)) {
                    Ok(input) => input,
                    Err(_) => {
                        call.refuse(out, &RpcFail::invalid_request(CHAT_INVALID))?;
                        wire::audit(out, plane::AUDIT_REJECTED, CALL_ACTION, name)?;
                        return Ok(call);
                    }
                }
            }
        };
        // A body the agent could not take is refused here: nothing is asked of core and nothing is dialled.
        if !observe_run(&call.body, req.flags(), out)? {
            let why = match line {
                BrowserLine::Run => RUN_INVALID,
                BrowserLine::Chat => CHAT_INVALID,
            };
            call.refuse(out, &RpcFail::invalid_request(why))?;
            wire::audit(out, plane::AUDIT_REJECTED, CALL_ACTION, name)?;
            return Ok(call);
        }
        entitle_agent(&mut call, out)?;
        Ok(call)
    }
}

/// Where a look at an agent's card stands.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Exchange 0 is fetching the card.
    #[default]
    Fetching,
    /// TRUST(TRUST_VERIFY) is stated; core's verdict on the card's signature is owed.
    Verifying,
    /// SIGHT and TRUST(TRUST_SERVES) are stated; the book's word on the card just sighted is owed.
    Resighted,
    /// The book serves the card: the call went out on [`CALL_EXCHANGE`].
    Passed,
    /// The look is over without a call (a failed look, or a sighting probe).
    Done,
}

/// A look at an agent's card (docs/a2a.md "Re-verification is on the call"): exchange 0 fetches it, the agent's
/// pin decides what it must prove (a signature against core's root, or the pinned connection it came over), it
/// is sighted, and on a call the book is asked again before the call goes out. A fetch that fails or a card that
/// does not verify is a failed look: nothing is sighted and the call is refused.
#[derive(Debug)]
struct Look {
    pin: Mechanism,
    /// Core's TGT_SIGHT probe: the look sights the card and asks nothing more; nobody is answered.
    probe: bool,
    status: u16,
    card: Vec<u8>,
    /// Interfaces from this fetch, published only after trust succeeds.
    legs: u64,
    /// The paths this fetch's interfaces declare, published with [`Look::legs`].
    paths: leg::Paths,
    /// Only discovery keeps the parsed card for rewriting after the trust verdict.
    for_rewrite: Option<Value>,
    /// The card ran past [`connect::CARD_MAX`].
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
            paths: leg::Paths::default(),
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

    /// Another attempt fetches the card afresh.
    fn restart(&mut self) {
        self.status = 0;
        self.card.clear();
        self.legs = 0;
        self.paths = leg::Paths::default();
        self.for_rewrite = None;
        self.over = false;
    }

    /// One piece of the card, held up to [`connect::CARD_MAX`].
    fn body(&mut self, bytes: &[u8]) {
        let room = connect::CARD_MAX.saturating_sub(self.card.len());
        if bytes.len() > room {
            self.over = true;
        }
        self.card.extend_from_slice(&bytes[..bytes.len().min(room)]);
    }

    /// Read the complete successful response within the card and JSON depth bounds.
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

/// `name`'s value in a `a=b&c=d` query.
fn query_param(query: &str, name: &str) -> Option<String> {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find_map(|(k, v)| (k == name).then(|| v.to_owned()))
}

/// The dialect of an unversioned HTTP+JSON route. The header takes precedence over the query.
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

/// Reject an unsupported `A2A-Version` header on the JSON-RPC binding before the outbound call
/// normalizes the header to the selected relay leg's version.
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

/// The query of a REST tail (`<path>?<query>`); empty when it has none.
fn query_of(tail: &str) -> &str {
    tail.split_once('?').map_or("", |(_, query)| query)
}

/// The binding a request came in on: the gRPC service path is gRPC; a JSON-RPC route is JSON-RPC, and so is a
/// `POST` to the mount's or an agent's endpoint spelled with a trailing `/` (`/a2a/`, `/a2a/agents/{id}/`). Core
/// puts that path on the HTTP+JSON route, where it names no operation, and a JSON-RPC client that joins `/` to
/// the card's `/a2a` url posts there. Both routes admit a call alike; any other request is HTTP+JSON.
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

/// The HTTP+JSON binding's methods, as its routes spell them; `None` for any other.
fn verb(method: &str) -> Option<&'static str> {
    ["GET", "POST", "DELETE"]
        .into_iter()
        .find(|verb| method.eq_ignore_ascii_case(verb))
}

/// What reading a call takes of the request: core's [`Req`], or a unit test's own (a test cannot build a `Req`).
trait Head<'a> {
    fn route(&self) -> u32;
    fn flags(&self) -> u32;
    fn method(&self) -> &'a str;
    fn path(&self) -> &'a str;
    fn query(&self) -> &'a str;
    fn headers(&self) -> impl Iterator<Item = (&'a str, &'a [u8])>;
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
}

/// What reading a call takes of the host: the call's clock and a fresh task id's randomness. Core's host, or a unit
/// test's own (a test cannot lend random bytes through a `Host`).
trait Seeds {
    fn mono_ns(&self) -> u64;
    fn mint(&self) -> Result<[u8; task::MINT_BYTES], CryptoErr>;
}

/// [`Seeds`] read from core's host.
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
        body: &[u8],
        out: &mut dyn OutSink,
    ) -> Result<Call, Fail> {
        if req.route() == route::PUSH_IN {
            let token = req
                .headers()
                .find(|(name, _)| name.eq_ignore_ascii_case(push::TOKEN_FIELD))
                .map(|(_, value)| value);
            let sha256 = |bytes: &[u8]| connect::sha256(h, bytes);
            return self.push_in(h, token, req.flags(), body, out, &sha256);
        }
        if let Some(line) = BrowserLine::at(req.route()) {
            return self.browser_request(h, req, line, body, out);
        }
        self.read_call(&HostSeeds(h), &ViewHead(req), body, out)
    }

    /// A call on one of the agent routes (every route but the push callback and the browser lines), read.
    fn read_call<'a>(
        &self,
        h: &impl Seeds,
        req: &impl Head<'a>,
        body: &[u8],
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
            } else if name.eq_ignore_ascii_case("a2a-extensions") {
                call.extensions = Some(value.to_vec());
            }
        }

        if req.route() == route::ADMIN_CONNECT {
            // The operator names one registered agent; an unknown name is the admin envelope's 404
            // and nothing is dialled.
            let named = connect::agent_of(req.path()).unwrap_or_default();
            let Some(registered) = self.agents.get(named) else {
                call.stage = Stage::Answered;
                call.responded = true;
                wire::respond(out, 404, "application/json", &connect::unknown(named))?;
                return Ok(call);
            };
            call.agent = Some(named.to_owned());
            if registered.protocol == Protocol::AgUi {
                // An AG-UI agent publishes no card: nothing is fetched or sighted, and the report says so.
                call.stage = Stage::Answered;
                call.responded = true;
                wire::respond(out, 400, "application/json", &no_card(named))?;
                wire::audit(out, plane::AUDIT_REJECTED, connect::AUDIT_ACTION, named)?;
                return Ok(call);
            }
            // The agent's pin decides what its card must prove before it is sighted.
            call.connect = Some(Connect::start(out, named)?.pinned(registered.pin));
            call.stage = Stage::Connecting;
            return Ok(call);
        }

        if req.route() == route::ADMIN_HEALTH {
            call.health = Some(Health::start(out)?);
            call.stage = Stage::Healthing;
            return Ok(call);
        }

        // The RFC 9728 document naming this plane's resource, built from core's `public_url` alone. Without one
        // there is no resource to name: 404.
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

        // A JSON-RPC or HTTP+JSON body is JSON: one whose `content-type` names another media type is
        // ContentTypeNotSupported (415, -32005) before it is read or anything is asked of core. A body sent with
        // no `content-type` is read as JSON. (Every route that takes a POST past here is a call's.)
        if call.binding != Binding::Grpc && req.method().eq_ignore_ascii_case("POST") {
            if let Some(media) = content_type.filter(|v| !proto::json_media(v)) {
                let fail = RpcFail::content_type_not_supported(&String::from_utf8_lossy(media));
                call.refuse(out, &fail)?;
                return Ok(call);
            }
        }

        // Busbar's own card (never an agent's): protocol content built from core's `public_url` alone. Without
        // one, the route answers the card refusal below.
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

        // The gRPC line is A2A 1.0's `lf.a2a.v1` service: a call naming another version (A2A 0.3.0's gRPC binding
        // is its own `a2a.v1` service) is refused VersionNotSupported, never translated, with nothing asked of core.
        if let Some(method) = grpc_method {
            if let Some(fail) = crate::dialect::grpc_version(call.version.as_deref()) {
                call.refuse(out, &fail)?;
                wire::audit(
                    out,
                    plane::AUDIT_REJECTED,
                    CALL_ACTION,
                    call.agent.as_deref().unwrap_or_default(),
                )?;
                return Ok(call);
            }
            if let Some(fail) = proto::op_of(method).and_then(|op| self.push_unsupported(op)) {
                call.refuse(out, &fail)?;
                return Ok(call);
            }
            if proto::op_of(method) == Some(Op::ListTasks) {
                self.list_grpc(&mut call, body, out)?;
                return Ok(call);
            }
        }

        // Other gRPC calls are composed to the JSON-RPC request they state. JSON bodies are read as they came.
        let composed = match grpc_method.map(|_| grpc::compose(path, body)) {
            Some(Err(fail)) => {
                call.refuse(out, &fail)?;
                return Ok(call);
            }
            Some(Ok(json)) => Some(json),
            None => None,
        };
        // An A2A 0.3 HTTP+JSON send carries the ProtoJSON of its `a2a.v1` SendMessageRequest: it is respelled once,
        // here, in the 0.3 JSON data model every reader of the call reads (docs/a2a.md "The three bindings").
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
        // Read at most once, and only if something asks: the method, the task a message continues, a push
        // callback and the projection all read this one tree.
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
                    // No route takes any other method: the refusal names it as the routes spell methods.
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
            // Judged before any refusal of the envelope: a request object naming no method, or a slash-spelled one,
            // is answered as A2A 0.3's JSON-RPC binding answers an error. A body that is not one object is neither.
            call.rpc03 = read()
                .as_ref()
                .is_ok_and(|root| root.is_object() && !spelled_v1(root));
        }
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
        // The version the caller spoke (docs/a2a.md): the gRPC line is 1.0; on JSON-RPC the method's spelling
        // decides; on HTTP+JSON the 0.3 `/v1` routes are 0.3, any other route names its version in `A2A-Version`
        // (header or query, A2A 1.0 section 3.6), none being 0.3.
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
        if call.binding == Binding::Rest && !loc.rest.is_empty() {
            loc.rest.clone_into(&mut call.tail);
            if !query.is_empty() {
                call.tail.push('?');
                call.tail.push_str(query);
            }
        }

        // A fronted agent's card, where core bound a `public_url` to rewrite it to, is asked for like a call.
        let fronted_card =
            call.op == Op::Card && req.route() != route::CARD_ROOT && self.card.is_some();
        if let Some(fail) = answered_here(call.op, call.v1).filter(|_| !fronted_card) {
            call.refuse(out, &fail)?;
            return Ok(call);
        }
        // An A2A send's or task read's params are checked against the version's own schema here, before anything is
        // asked of core or relayed: a refusal is InvalidParams (docs/a2a.md "The error vocabulary"). A 0.3 call is
        // judged by the 0.3 JSON schema, a 1.0 call by the `lf.a2a.v1` proto's REQUIRED members. A JSON-RPC call's
        // are its `params`; an HTTP+JSON send's are its body (a 0.3 one respelled into the 0.3 JSON data model
        // above), a task read's its `historyLength` query value; 0.3 HTTP+JSON is judged on 0.3's own `/v1` routes
        // only (an unversioned route's body is not respelled into that model). A gRPC call was judged on its
        // decoded protobuf when it was composed. A body that is not JSON is refused where it is read.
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
            // Never relayed (docs/a2a.md "ListTasks"): its parameters are read now and judged once the grant is
            // answered; nothing is sent to the agent, so no body is kept.
            let parsed = match call.binding {
                Binding::Rest => list::query_rest(query),
                Binding::JsonRpc | Binding::Grpc => match read() {
                    Ok(root) => list::query_json(root.get("params")),
                    Err(why) => Err(RpcFail::unread(why)),
                },
            };
            self.list_entitle(&mut call, parsed, out)?;
            return Ok(call);
        }
        // A card that says `pushNotifications: false` answers every push-config verb PushNotificationNotSupported
        // (A2A 3.3.4), before any lookup can answer TaskNotFound.
        if let Some(fail) = self.push_unsupported(call.op) {
            call.refuse(out, &fail)?;
            return Ok(call);
        }
        match push::callback(call.op, call.binding, read) {
            None => {}
            Some(Ok(url)) => {
                // The same card answers a message carrying an inline config the same way: no push is served,
                // so the callback is not read or judged (its scheme refusal would be InvalidParams).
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
            // Read a set's id and credential (its body is never kept), or a get's or delete's config id.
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

        // The call's one clock reading: whether the agent's card is due a look is decided on it.
        call.now_ns = h.mono_ns();
        if let Some(task) = &call.task {
            // An existing task: only the caller's own record says which agent holds it. Its id is the
            // anonymous caller's caller reference (HANDLE): a foreign or guessed id finds no record.
            call.push_lookup = self.lookup_task(call.op, task, out)?;
            call.stage = Stage::Looking;
        } else {
            if let Some(fail) = self.unresolvable(call.agent.as_deref()) {
                call.refuse(out, &fail)?;
                return Ok(call);
            }
            if call.op.creates_task() {
                // A fresh task's id is busbar's own, from the host's randomness (docs/a2a.md "Task ids").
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
        // What the agent is sent. A request that sets a push callback is never forwarded: its body is not kept.
        if call.callback.is_none() {
            call.body = composed.unwrap_or_else(|| body.to_vec());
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
    ) -> Result<(), Fail> {
        let Piece {
            from,
            exchange,
            flags,
            bytes,
        } = piece;
        let sha256 = |card: &[u8]| connect::sha256(h, card);
        match from {
            // Exchange 0 of a look is the agent's card, never the call.
            plane::FROM_UPSTREAM
                if exchange == 0 && s.look.as_ref().is_some_and(Look::fetching) =>
            {
                self.look_upstream(s, flags, bytes, out, &sha256)
            }
            // A browser line's AG-UI run: its exchange verifies, relays and bills the agent's event stream.
            plane::FROM_UPSTREAM if s.run.is_some() => run_piece(s, flags, bytes, out),
            plane::FROM_UPSTREAM => {
                let cut = s.cut;
                let was_terminal = s.held_state.is_some_and(task::is_terminal);
                from_upstream(h, s, flags, bytes, out)?;
                let became_terminal = !was_terminal && s.held_state.is_some_and(task::is_terminal);
                if !cut && (s.cut || flags & plane::P_END != 0 || became_terminal) {
                    self.push_observe(s);
                }
                Ok(())
            }
            plane::FROM_CORE => {
                if flags & plane::P_EXHAUSTED != 0 {
                    if s.responded {
                        return Ok(());
                    }
                    if s.browser_line.is_some() {
                        // An AG-UI run is no A2A task: no record, no chain, no A2A envelope. The browser gets
                        // core's refusal as its JSON error; `end` bills what the last attempt moved.
                        let (status, text) = refusal_of(bytes);
                        return s.refuse(out, &RpcFail::refused(status, &text));
                    }
                    if unaccepted(s, bytes) {
                        return reject(h, s, bytes, out);
                    }
                    // A retryable partial call body still counts if the walk has no next attempt.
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
                })
            }
            _ => Ok(()),
        }
    }
}

impl Plane for A2a {
    type Session = Call;
    const SCHEMA_IN_DESCRIBE: bool = true;

    fn request(&self, cx: Ctx, req: &Req, body: Body, out: &mut Out) -> Res<Call> {
        if req.flags() & plane::RQ_OUTPUT == 0 {
            return self.read_request(cx.services(), req, body.get(), out);
        }
        let mut records = Staged::new();
        let call = self.read_request(cx.services(), req, body.get(), &mut records)?;
        finish_output(out, &records, None)?;
        Ok(call)
    }

    fn upstream(&self, _cx: Ctx, s: &mut Call, target: &Target, out: &mut Out) -> Res {
        if let Some(line) = s.browser_line {
            return run_attempt(s, line, target, out);
        }
        if s.agent.as_deref() != Some(target.upstream()) {
            // Not the agent this request names: core's walk moves on without dialling.
            let declined = Verdict {
                verdict: plane::ATT_DECLINE,
                class: plane::FC_NONE,
                retry_after_s: 0,
            };
            return wire::attempt(out, declined, "not the agent this request names");
        }
        if !s.responded {
            // Start this attempt with an empty response while keeping the call's identity and usage.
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
        if !s.screen_output {
            return self.read_piece(cx.services(), s, piece, out);
        }
        let mut records = Staged::new();
        self.read_piece(cx.services(), s, piece, &mut records)?;
        let facts = s.answer.as_mut().and_then(leg::Answer::take_output);
        finish_output(out, &records, facts)
    }

    /// Core's sighting probe (TGT_SIGHT: the trust book says this agent is due): the same look as a call's, on
    /// the probe's exchange 0, which sights the card and asks nothing more. Only a sighting probe is served.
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
            // An AG-UI agent publishes no card: nothing is fetched and nothing is sighted. The probe is declined
            // (ATTEMPT ATT_DECLINE alone, which core reads as no verdict), never refused: an error would count
            // against an agent the plane serves.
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

    /// An A2A call has nothing left to say. A browser run states its running usage on every piece once the browser
    /// has bytes (USAGE is cumulative: the last value per class wins); here it states whatever moved since, such as
    /// bytes received before the first frame. Dropping the exchange then closes the agent's stream, which is the
    /// cancel (AG-UI has no cancel verb).
    fn end(&self, _cx: Ctx, mut s: Call, out: &mut Out) -> Res {
        if let Some(Run(run)) = s.run.as_mut() {
            run.settle(out)?;
        }
        Ok(())
    }

    /// A hook's rewrite of the projected conversation, read back as the request's params (IF 8.6 `rewrite`).
    /// The request was admitted and routed before core ran the hooks: by the caller's grant for the agent, or by
    /// its record of the task the request names. So a rewrite edits what the agent is sent and never moves the
    /// request: it keeps the method and the task it names, and sets no push callback (core judges a callback,
    /// and a request setting one is never forwarded). A rewrite that does not fit is REFUSED R_INVALID and core
    /// keeps the original. Applied, the answer re-projects the size facts; core holds the conversation itself.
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
    })?;
    if projection::bodyless(s.binding, &s.body) {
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
    let Some(body) = projection::with_params(s.binding, &s.body, &params) else {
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
    s.body = body;
    s.upstream_body = upstream_body;
    Ok(())
}

/// A hook's rewrite of a browser run's conversation: the RunAgentInput's `messages` become the rewrite's, and the
/// rest of the run (its thread and run ids, tools, state) is kept as the browser sent it. The result must still be
/// a valid RunAgentInput; one that is not is REFUSED R_INVALID and core keeps the original. Applied, the run's
/// facts are stated again.
fn rewrite_run(s: &mut Call, conversation: &[u8], out: &mut dyn OutSink) -> Result<(), Fail> {
    let unreadable = || {
        Fail::refused_because(
            refused::R_INVALID,
            "the rewrite is not a conversation's messages list",
        )
        .with_error(ERR_REWRITE_UNREADABLE)
    };
    if !json::parse(conversation).is_ok_and(|root| root.get("messages").is_array()) {
        return Err(unreadable());
    }
    let messages = sonic_rs::get(conversation, ["messages"]).map_err(|_| unreadable())?;
    let Some(body) = with_messages(&s.body, messages.as_raw_str()) else {
        return Err(not_applied("this run carries no messages to rewrite"));
    };
    let Ok(submission) = RunSubmission::parse(&body) else {
        return Err(not_applied(
            "the rewrite's messages do not make a valid AG-UI RunAgentInput",
        ));
    };
    let rewritten = submission
        .conversation()
        .map_err(|_| not_applied("the rewrite's messages cannot be projected"))?;
    let content = ContentFacts {
        messages: submission.messages(),
        parts: submission.parts(),
    };
    run_facts(&rewritten, content, out)?;
    drop(submission);
    s.body = body;
    s.read = None;
    Ok(())
}

/// `body` (a RunAgentInput) with its `messages` member's value replaced by `messages` (JSON text), every other byte
/// kept as written; None when it has no `messages` member.
fn with_messages(body: &[u8], messages: &str) -> Option<Vec<u8>> {
    let held = sonic_rs::get(body, ["messages"]).ok()?;
    let raw = held.as_raw_str();
    let start = (raw.as_ptr() as usize).checked_sub(body.as_ptr() as usize)?;
    let end = start.checked_add(raw.len())?;
    if body.get(start..end) != Some(raw.as_bytes()) {
        return None;
    }
    let mut out = Vec::with_capacity(body.len().saturating_sub(raw.len()) + messages.len());
    out.extend_from_slice(&body[..start]);
    out.extend_from_slice(messages.as_bytes());
    out.extend_from_slice(&body[end..]);
    Some(out)
}

/// Exchange 0 of a browser run's attempt. Only the agent the run names, as core resolved it speaking ag-ui, is
/// dialled (defence in depth: core lends the protocol word on every attempt); any other member is declined unsent.
/// Each attempt opens a new exchange on the run as last rewritten.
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
    let Ok(submission) = RunSubmission::parse(&s.body) else {
        // Checked when read and on every rewrite: a run that does not parse is never sent.
        let hard = Verdict {
            verdict: plane::ATT_HARD,
            class: plane::FC_CLIENT,
            retry_after_s: 0,
        };
        return wire::attempt(out, hard, RUN_INVALID);
    };
    let run = RunExchange::open(submission, line, target.base_path(), s.screen_output, out)?;
    s.dialled = true;
    s.run = Some(Run(run));
    Ok(())
}

/// One piece of a browser run's agent stream, through its exchange. A RESPOND the exchange states (its commit at the
/// first verified frame, or a relayed refusal) means the browser has its answer: core's exhaustion after it answers
/// no one again.
fn run_piece(s: &mut Call, flags: u32, bytes: &[u8], out: &mut dyn OutSink) -> Result<(), Fail> {
    let Some(Run(run)) = s.run.as_mut() else {
        return Ok(());
    };
    let mut records = Staged::new();
    run.piece(flags, bytes, &mut records)?;
    s.responded |= records.responds();
    out.staged(&records)?;
    Ok(())
}

fn rest_message_task(read: &Result<Value, Unread>) -> Result<Option<&str>, &'static str> {
    match read {
        Ok(root) => proto::message_task(root, false),
        Err(_) => Ok(None),
    }
}

/// Exchange 0 for the agent at `base`: a `connect`'s card fetch, a look's card fetch (afresh on each attempt), or
/// the call itself.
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

/// `T_PROTOCOL`: the protocol word a gRPC leg's exchange names (on CARRIER_DEFAULT); core dials it over the client
/// transport whose `D_PROTOCOL` is this word.
const GRPC_PROTOCOL: &str = "grpc";

/// One call spelled on the agent's leg ([`leg::Outbound`]) to the agent at `base`. On the `opening` exchange (0) a
/// gRPC leg names its protocol first ([`GRPC_PROTOCOL`] on the default carrier); a call a look's UP_NEW opened
/// named it there.
fn put_outbound(
    out: &mut dyn OutSink,
    base: &str,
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
    if sent.path.is_empty() {
        out.path(if base.is_empty() { "/" } else { base })?;
    } else {
        out.path_parts(&[base.trim_end_matches('/').as_bytes(), sent.path.as_bytes()])?;
    }
    if far.binding != Binding::Grpc {
        out.pair("accept", accept.as_bytes())?;
    }
    if let Some(content_type) = sent.content_type {
        out.pair("content-type", content_type.as_bytes())?;
    }
    out.pair("a2a-version", far.version())?;
    if let Some(extensions) = extensions {
        out.pair("a2a-extensions", extensions)?;
    }
    out.up_body(&sent.body)?;
    Ok(())
}

/// The caller's call to the agent at `base`, as the request's binding spells it, or as the agent's leg takes it
/// when its card declares another ([`Call::far`]); exchange 0 (`opening`), or the call exchange a look's UP_NEW
/// opened.
fn encode_call(s: &mut Call, base: &str, out: &mut dyn OutSink, opening: bool) -> Result<(), Fail> {
    s.dialled = true;
    s.answer = None;
    // The interface the card declares for this leg is dialled at its own path when that path lies under the
    // registration's base (docs/a2a.md "Reaching an agent over the binding its card declares"); core dials the
    // registration's origin either way.
    let interface = s.interface.clone();
    let base = leg::dial_base(interface.as_deref(), base);
    // A task the caller names by busbar's id reaches the agent under the agent's own id (docs/a2a.md "Task ids").
    let named = s.named_task();
    if let (Some(to), Some((far_task, at, token)), true) =
        (s.far, s.mirror_of.as_ref(), s.mirror.is_some())
    {
        // Busbar's own callback registration, on the agent's leg. No usage is reported for it.
        let sent = leg::mirror_bound(to, far_task, s.held_tenant.as_deref(), at, token)?;
        return put_outbound(out, base, &sent, to, opening, "application/json", None);
    }
    let body = s.upstream_body.as_deref().unwrap_or(s.body.as_slice());
    if let (Some(to), None) = (s.far, &s.mirror) {
        let tail = named.and_then(|(ours, far)| task::tail_to_agent(&s.tail, ours, far));
        let tail = tail.as_deref().unwrap_or(s.tail.as_str());
        let resolved = named.map(|(_, far)| leg::TaskBinding {
            far,
            tenant: s.held_tenant.as_deref(),
        });
        let sent = match leg::request_bound(
            s.op,
            s.relay(),
            to,
            body,
            tail,
            s.rpc_id.as_deref(),
            resolved,
        ) {
            Ok(sent) => sent,
            Err(fail) => {
                // Only a hook's rewrite can make the call one the leg cannot hold (it was checked when the leg
                // was chosen): this member is not tried with it.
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
            base,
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
    // Derive the outbound A2A-Version from the selected relay leg, matching put_outbound.
    let wire_version = s.relay().version();
    let rest_tenant = s.v1.then_some(s.held_tenant.as_deref()).flatten();
    if let Some(mirror) = &s.mirror {
        // Busbar's own callback registration, never the caller's request: the set verb's path (the agent's task
        // id in it) on HTTP+JSON, the agent's endpoint on JSON-RPC. No usage is reported for it.
        out.method("POST")?;
        match s.binding {
            Binding::JsonRpc | Binding::Grpc => {
                out.path(if base.is_empty() { "/" } else { base })?;
            }
            Binding::Rest => {
                let tail = named.and_then(|(ours, far)| {
                    task::tail_to_agent_bound(&s.tail, ours, far, rest_tenant)
                });
                out.path_parts(&[
                    base.trim_end_matches('/').as_bytes(),
                    b"/".as_slice(),
                    tail.as_deref()
                        .unwrap_or(s.tail.as_str())
                        .trim_start_matches('/')
                        .as_bytes(),
                ])?;
            }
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
    match s.binding {
        Binding::JsonRpc | Binding::Grpc => {
            out.method("POST")?;
            out.path(if base.is_empty() { "/" } else { base })?;
        }
        // The agent's base joined to the request's tail with exactly one `/` between, written in place.
        Binding::Rest => {
            let tail = named
                .and_then(|(ours, far)| task::tail_to_agent_bound(&s.tail, ours, far, rest_tenant));
            out.method(s.http_method)?;
            out.path_parts(&[
                base.trim_end_matches('/').as_bytes(),
                b"/".as_slice(),
                tail.as_deref()
                    .unwrap_or(s.tail.as_str())
                    .trim_start_matches('/')
                    .as_bytes(),
            ])?;
        }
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
        out.pair("a2a-extensions", extensions)?;
    }
    out.up_body(body)?;
    let sent = body.len() as u64;
    s.sent_bytes = s.sent_bytes.saturating_add(sent);
    if s.screen_output {
        let mut answer = leg::Answer::new(s.op, s.relay(), s.caller_leg(), s.rpc_id.as_deref());
        answer.screen_output();
        s.answer = Some(answer);
    }
    Ok(())
}

/// The grant core's ENTITLE judges: `<kind>:<agent>`, under the one kind this plane declares
/// ([`route::KIND_AGENT`]). Core refuses a kind the plane never declared for every caller.
fn grant(agent: &str) -> String {
    format!("{}:{agent}", route::KIND_AGENT)
}

/// On `RQ_PROJECT` (a hook on this route screens the request), the request answer's projection: the PJ_* size
/// facts and one CONVERSATION. A request that sets a push callback is never forwarded, so no hook screens it.
/// `body` is what the agent would be sent and `read` gives it as read; a bodyless request's query is in its tail.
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

/// The PJ_* size facts of a request whose params are `total_chars` long as JSON text. Facts only: a `rewrite`
/// answer re-states them, and the `request` answer adds the tool count ([`put_tool_count`]).
fn put_facts(
    total_chars: u64,
    stream: bool,
    content: ContentFacts,
    out: &mut dyn OutSink,
) -> Result<(), Fail> {
    out.fact(fact::PJ_TOTAL_CHARS, total_chars)?;
    out.fact(fact::PJ_STREAM, u64::from(stream))?;
    // The params as JSON text, read back whole by `projection::rewritten`: the conversation is lossless.
    out.fact(fact::PJ_TEXT_COMPLETE, 1)?;
    content.project(out)
}

/// The projection's `tool_count`, the PROJECT_FIELD this plane declares (D_PROJECT_KEY): stated in a `request`
/// answer under RQ_PROJECT only. Core takes a PROJECT_FIELD in no other answer (a `rewrite` answer stating one is
/// a plane fault), so the rewrite paths re-state the facts without it.
fn put_tool_count(tools: u64, out: &mut dyn OutSink) -> Result<(), Fail> {
    out.project_field(crate::content::TOOL_COUNT_KEY, tools.to_string().as_bytes())?;
    Ok(())
}

/// A rewrite that does not fit this request: REFUSED R_INVALID, and core keeps the original.
fn not_applied(why: &'static str) -> Fail {
    Fail::refused_because(refused::R_INVALID, why).with_error(ERR_REWRITE_NOT_APPLIED)
}

/// A REFUSAL record's status and text (a core decision, IF 8.6); 503 when the bytes are not one.
fn refusal_of(bytes: &[u8]) -> (u16, String) {
    for answer in Answers::new(bytes).flatten() {
        if let Answer::Refusal { status, text, .. } = answer {
            let status = u16::try_from(status).unwrap_or(503).clamp(400, 599);
            return (status, String::from_utf8_lossy(text).into_owned());
        }
    }
    (503, "the request could not be served".to_owned())
}

/// After core has released an HTTP window, it reports an output refusal as P_ERROR; an agent reply that broke
/// off after the caller's stream began arrives the same way (R_NO_ROUTE) and is an InvalidAgentResponse.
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
            // The agent's reply broke off after the caller's stream began (core: "the upstream failed before
            // its reply ended"): the agent's response went bad, A2A's InvalidAgentResponse, not a refusal of
            // busbar's own, so HTTP+JSON names its ErrorInfo as JSON-RPC and gRPC do.
            return grpc::invalid_answer(&text);
        }
        return RpcFail::refused(status, &text);
    }
    RpcFail::refused(503, "the request could not be served")
}

/// Core's walk gave up on a fresh submission before any request reached the agent: the plane never sent the call
/// (an open breaker offers no member to send it to), or core states that no attempt sent it
/// ([`fact::FACT_UNSENT`]). The work was never accepted (docs/a2a.md "What a tripped agent returns"). A refusal of
/// core's own admission (a spend budget, a rate or quota policy) is not the walk giving up: an over-budget call never
/// starts a task, so it leaves no record (C53).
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

/// Answer an [`unaccepted`] submission: core's status and text (an open breaker's 503, to which core adds the
/// `Retry-After` of the remaining cooldown) as the implementation-defined server error
/// [`proto::CODE_REFUSED`], naming busbar's task as a `google.rpc.ResourceInfo` in the error's details. The task
/// ends `rejected`, not `failed`: its record (no agent's id: nothing reached the agent) is kept for the terminal
/// TTL like any finished task, its chain says so, and its id is stated, so the caller has a task to read.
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
    if s.binding == Binding::Grpc {
        return grpc::refuse_about(out, &fail, &id);
    }
    let body = proto::error_body_about(s.binding, s.rpc_id_value().as_ref(), &fail, &id);
    wire::respond(out, fail.http, "application/json", &body)
}

/// A `GetTask` of a finished task the caller holds that never reached an agent ([`reject`]): answered by busbar
/// from the caller's own record, in the version the request is spelled in; nothing is sent to any agent.
fn answer_unreached(s: &mut Call, state: &str, out: &mut dyn OutSink) -> Result<(), Fail> {
    let ours = s.task.clone().unwrap_or_default();
    let task =
        sonic_rs::to_vec(&task::unreached(&ours, state, s.v1)).map_err(|_| Fail::unsupported())?;
    let body = match s.binding {
        Binding::Rest => task,
        Binding::JsonRpc | Binding::Grpc => {
            let null = Value::default();
            let rpc_id = s.rpc_id_value();
            let id = sonic_rs::to_vec(rpc_id.as_ref().unwrap_or(&null))
                .map_err(|_| Fail::unsupported())?;
            let mut body = Vec::with_capacity(task.len() + id.len() + 32);
            body.extend_from_slice(br#"{"jsonrpc":"2.0","id":"#);
            body.extend_from_slice(&id);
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

/// The agent's answer, piece by piece (IF 8.6 attempt rule).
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

/// The agent's answer on its own leg ([`Call::far`]), read back into the relay form and relayed from there as an
/// answer on the caller's own leg is ([`relayed`]): a head the attempt rule fails is the attempt's, as ever; a
/// stream's events are relayed as each arrives; a whole answer once it has ended. What is billed is what the agent
/// answered.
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
    if flags & plane::P_HEAD != 0 {
        let Some((status, content_type, retry_after)) = upstream_head(bytes) else {
            return relayed(h, s, flags, bytes, out);
        };
        let verdict = classify(status, retry_after.as_deref());
        if matches!(verdict.verdict, plane::ATT_RETRY | plane::ATT_HARD) {
            return relayed(h, s, flags, bytes, out);
        }
        if verdict.verdict == plane::ATT_RELAY {
            // The agent's own refusal, relayed (as on the caller's leg): read back once it has ended.
            wire::attempt(out, verdict, &format!("the agent answered {status}"))?;
        }
        let streams = s
            .answer
            .as_mut()
            .is_some_and(|answer| answer.head(status, content_type.as_deref(), bytes));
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
        return Ok(());
    }
    if flags & plane::P_ERROR != 0 {
        return relayed(h, s, flags, bytes, out);
    }
    if flags & plane::P_TRAILERS != 0 {
        if let Some(answer) = s.answer.as_mut() {
            answer.trailers(bytes);
        }
    }
    if flags & plane::P_BODY != 0 && !bytes.is_empty() {
        s.received_bytes = s.received_bytes.saturating_add(bytes.len() as u64);
        let mut events = Vec::new();
        if let Some(answer) = s.answer.as_mut() {
            answer.body(bytes, &mut events);
        }
        for event in &events {
            relayed(h, s, plane::P_BODY, event, out)?;
            if s.grpc_ended {
                return Ok(());
            }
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
                // A JSON-RPC refusal can finish the HTTP exchange before any event stream opens.
                if s.rpc03 {
                    // A2A 0.3's JSON-RPC binding answers it `200` (a stream verb's as the stream's one event).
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
                // The agent's (or the translation's) JSON-RPC error, for an A2A 0.3 JSON-RPC caller: `200`, the
                // error as the body, a stream verb's as the stream's one event ([`rpc03_error`]).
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
                if s.op.streams()
                    && (200..300).contains(&status)
                    && (s.binding == Binding::Grpc || s.far.is_some())
                {
                    // A stream verb the agent answered whole: one event, the stream's only.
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

/// Hold a stream's head to its first event. Also hold an HTTP task answer's head while
/// its whole body is staged for rewriting, so a failure can still replace an incomplete reply.
fn head_ok(
    s: &mut Call,
    status: u16,
    content_type: &str,
    out: &mut dyn OutSink,
) -> Result<(), Fail> {
    let content_type = if s.binding == Binding::Grpc {
        "application/grpc"
    } else {
        content_type
    };
    s.held_head = Some((status, content_type.to_owned()));
    if !s.op.streams() && (s.binding == Binding::Grpc || s.ids.is_none()) {
        commit(&mut s.held_head, &mut s.responded, out)?;
    }
    Ok(())
}

/// The agent's answer as it is relayed to the caller, piece by piece, in the caller's own leg.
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
        if verdict.verdict != plane::ATT_OK {
            wire::attempt(out, verdict, &format!("the agent answered {status}"))?;
            if verdict.verdict != plane::ATT_RELAY {
                s.failed = true;
                return Ok(());
            }
        }
        let content_type = content_type.as_deref().unwrap_or("application/json");
        s.upstream_json = proto::json_media(content_type.as_bytes());
        return head_ok(s, status, content_type, out);
    }
    if flags & plane::P_ERROR != 0 {
        if s.responded {
            if s.grpc_ended {
                return Ok(());
            }
            let fail = stream_failure(s, bytes);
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
    if flags & plane::P_BODY != 0 && !bytes.is_empty() {
        // Translated answers are billed on their incoming wire in translated().
        let limit = if s.answer.is_none() {
            s.received_bytes = s.received_bytes.saturating_add(bytes.len() as u64);
            leg::HELD_MAX
        } else {
            // A bounded input message may expand when rendered on the relay leg.
            usize::MAX
        };
        if !relay_body(h, s, bytes, limit, out)? {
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
                let fail = if s.upstream_json {
                    match grpc::answer(s.op, &s.grpc_pending) {
                        Err(fail) => fail,
                        Ok(_) => RpcFail::refused(500, "the agent ended an incomplete event"),
                    }
                } else {
                    RpcFail::refused(500, "the agent ended an incomplete event")
                };
                if s.screen_output {
                    state_error(out, &fail)?;
                }
                grpc::trailers(out, &fail)?;
                out.end()?;
                s.grpc_ended = true;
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
        out.body(bytes)?;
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

/// The exchange's running byte totals as LEDGER rows (core keeps the latest total per thing).
fn report_usage(s: &Call, out: &mut dyn OutSink) -> Result<(), Fail> {
    crate::ledger::put(out, CLASS_REQUEST_BYTES, s.sent_bytes)?;
    crate::ledger::put(out, CLASS_RESPONSE_BYTES, s.received_bytes)?;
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
/// keeps the last accepted state, with ttl 0 while the task is active and the terminal TTL once it has ended.
/// Each accepted transition is one entry of the task's event chain. A stream's task is recorded
/// at the first event that names it (the caller holds its id from then on, so a restart finds it) and again at
/// each later state; `ended` is the state the plane ends the task in whatever the agent said (`failed`, a hop
/// that broke after the caller's answer began).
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
    // The task is busbar's id: a create's minted one once its answer named the agent's (which the caller was
    // given as busbar's), or the one a verb on a task (or a message continuing one) names, whose record holds
    // the agent's. An answer that named no task made none.
    let (id, Some(far)) = (ids.ours.as_str(), ids.far.as_deref()) else {
        return Ok(());
    };
    let fresh = s.op.creates_task() && s.task.is_none() && !s.recorded;
    // The transition rules also preserve a terminal state already recorded before a cut.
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
            let (key_len, record) =
                task::record_bound(id, agent, state, far, s.held_at, Some(context), tenant);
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
    let context = s.held_context.as_deref().or(seen_context);
    let at_s = h.now_s();
    let at = Some(at_s);
    let (key_len, record) = task::record_bound(id, agent, state, far, at, context, tenant);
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
        // An acknowledgement for an earlier row must not change the new state snapshot.
        s.pending_context = None;
        s.pending_context_record = None;
        s.held_at = at;
        out.fact_text(crate::content::TASK_ID, id)?;
        // The agent accepted a fresh task: the session's one task, a LEDGER total of 1 (`recorded` is set below, so a
        // later record of the same task states no more; a restated total would change nothing anyway).
        crate::ledger::put(out, CLASS_TASKS, 1)?;
        if let Some(moved) = moved {
            // One entry of the task's event chain (STORE `LK_CHAIN`: ttl 0, core frames and seals it). A context
            // that is the agent's task id is busbar's, as the caller read it.
            let context = if s.op.streams() {
                context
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
    } else if let Some(previous) = s.held_record.as_deref() {
        // Updates on an existing task (both non-terminal and terminal) compare against the last
        // observed active row so a stale concurrent request cannot overwrite a terminal state
        // (`completed`/`failed`/`canceled`/`rejected`). Proposed state and chain entry stay
        // pending until core confirms `APPLIED`.
        let check = next_record_check(s.record_check);
        commit_record(out, check, task::ttl_for(state), key_len, previous, &record)?;
        s.record_check = check;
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
            context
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
                context: seen_context.map(str::to_owned),
                chain_context,
                at: at_s,
            },
        );
    } else {
        s.context_basis = None;
        return Ok(());
    }
    Ok(())
}

/// Monotonic check id for non-terminal state CAS commits, kept disjoint from `context_check`.
fn next_record_check(current: u32) -> u32 {
    0x8000_0000 | (current.wrapping_add(1) & 0x7fff_ffff)
}

/// The A2A 1.0 tenant named by the incoming request, if non-empty.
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

/// Update an active task row only if core still holds the exact active row this call observed.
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

/// Record one delivered event's evidence, still under the agent's id. Only this call's selected task can move.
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

/// One entry of task `id`'s event chain: it moved `from` (None = first sight) to `state`.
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

/// Finish a broken response with a refusal before commitment, or an error on the existing
/// stream after commitment. Discard unfinished data and close an active submission's task.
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
    let ended = s.op.creates_task().then_some("failed");
    record_task(h, s, out, task::Seen::default(), ended)
}

/// Relay every whole event of the agent's stream held so far, each under busbar's task id
/// ([`task::event_to_caller`]); what follows them waits for more, and is searched for its end only from where the
/// last search stopped.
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

/// At the answer's end, what was held back of it, under busbar's task id: a whole JSON answer, or a stream's last
/// event that no blank line ended.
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

/// HANDLE: the task id this session acts on, the anonymous caller's caller reference (core keys its
/// records by it; nothing for a verified caller). The IF bounds it at 1..=128 bytes: a longer id an
/// agent named is stated as none, so an anonymous caller keeps no record of it.
fn handle(out: &mut dyn OutSink, id: &str) -> Result<(), Fail> {
    if (1..=128).contains(&id.len()) {
        out.handle(id)?;
    }
    Ok(())
}

/// One STORE in the caller's scope: `tail` is the key (its first `key_len` bytes) then the value.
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

    /// Core's answers: lookup hits, entitlement answers, the trust book's word, or its refusal after the walk gave
    /// up. `sha256` hashes a card a verified signature lets be sighted. `push_nonce` supplies entropy for an
    /// admitted push registration that needs a token.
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
                // Busbar's own registration with the agent is best effort: the caller's set stands.
                return finish_set(s, out);
            }
            let (status, text) = refusal_of(bytes);
            let fail = RpcFail::refused(status, &text);
            return s.refuse(out, &fail);
        }
        if flags & plane::P_PUSH != 0 {
            return self.push_targeted(s, bytes, out);
        }
        let mut hit: Option<task::Held> = None;
        let mut granted: Option<bool> = None;
        let mut answered: Vec<(u32, bool)> = Vec::new();
        for answer in Answers::new(bytes).flatten() {
            match answer {
                Answer::LookupHit { key, value, .. } => {
                    // `<agent>\n<state>\n<agent's task id>` (`task::record`).
                    if let Some(held) = task::held(value) {
                        // A conditional put must compare the original bytes, including legacy state spellings.
                        let active_basis = (s.stage == Stage::Looking
                            && !held.state.is_some_and(task::is_terminal)
                            && s.task
                                .as_deref()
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
                        } else {
                            s.held_record = None;
                            s.context_basis = None;
                        }
                    } else if let Some(pending) = s.pending_records.remove(&check) {
                        if outcome == APPLIED {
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
                        } else {
                            s.held_record = None;
                            s.context_basis = None;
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
                            agent.pushes.observe(&self.push_lookups, &far, &ours, state);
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
                // A set's target answer (P_PUSH) is a piece of its own that core writes before the trust book's
                // (port_intents.rs, one `records_piece` per kind, P_PUSH ahead of P_TRUST), so the trust word
                // with the answer still owed means none will come: nothing can be delivered, the set is refused.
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
                // A verified signature goes on to SIGHT and TRUST_STATE (no report yet); any other answer that
                // ends the verb is its report.
                let report = match s.connect.as_mut() {
                    Some(connect) => connect.answer(out, bytes, sha256)?,
                    None => None,
                };
                let Some(report) = report else {
                    return Ok(());
                };
                let agent = s.connect.as_ref().map(|c| c.agent().to_owned());
                s.stage = Stage::Answered;
                s.responded = true;
                wire::respond(out, 200, "application/json", &report)?;
                // A card that failed verification is a failed sighting: the verb did not apply.
                let failed = sonic_rs::get_from_slice(&report, ["state"])
                    .ok()
                    .is_some_and(|state| state.as_str() == Some("error"));
                wire::audit(
                    out,
                    if failed {
                        plane::AUDIT_REJECTED
                    } else {
                        plane::AUDIT_APPLIED
                    },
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
                let verdict = push::verdict_in(bytes).unwrap_or(u32::MAX);
                if s.op == Op::PushSet {
                    return self.push_judged(s, verdict, out, push_nonce, sha256);
                }
                // A config set inline on a message is refused whatever the verdict: it is never taken.
                let fail = s
                    .callback
                    .as_ref()
                    .map_or_else(push::not_served, |callback| callback.answer(verdict));
                s.refuse(out, &fail)
            }
            Stage::Delivering if flags & plane::P_JUDGED != 0 => {
                // The caller's callback is judged again for every delivery: a host that turned private (or a
                // verdict that is missing) queues nothing. The agent's push itself was taken either way. What is
                // queued is the held push: the target's reference and the body, no address and no header (core
                // judges the address it dials once more).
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

/// What the plane refuses before asking core or any agent anything (#19, #20): a card where core bound no
/// `public_url` (the agent's own card names its addresses and security schemes, not busbar's, and there is no busbar
/// address to rewrite it to; busbar's own card and, with a `public_url`, a fronted agent's rewritten card are
/// answered in `request` and [`A2a::serve_card`]). `ListTasks` is answered by busbar too, but never refused outright: the caller's
/// grant is asked first, and the list is built from the caller's own task records ([`A2a::list_entitle`]); the
/// push-config verbs are answered by busbar once the caller's own task record is found ([`A2a::push_held`]).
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
        // Framing and protobuf decode are transport checks. Filter errors follow the grant.
        let request = match grpc::list_request(body) {
            Ok(request) => request,
            Err(fail) => return s.refuse(out, &fail),
        };
        s.op = Op::ListTasks;
        s.v1 = true;
        self.list_entitle(s, grpc::list_query(&request), out)
    }

    /// A `ListTasks` (docs/a2a.md "ListTasks"): the agent it names must be one this plane registers, and the
    /// caller's grant for it is asked first, by the same ENTITLE every verb asks. No upstream is selected and
    /// nothing is dialled, now or later.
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

/// Core answered a `ListTasks`' grant. Refused: the usual 403, nothing looked up. Granted: parameters the list
/// cannot answer are refused now; else core LOOKUPs the caller's task records ([`list::ask`]).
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

/// Core's LOOKUP of the caller's task records: more than [`list::HELD_MAX`] across all agents is refused, never
/// answered truncated; else the page the request asks for of the tasks on the agent it names, under Busbar's ids.
/// One applied `a2a.list_tasks` row, then the answer.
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

/// Refuse a `ListTasks`: one rejected `a2a.list_tasks` row before the answer (docs/a2a.md "ListTasks", "Audit").
fn refuse_list(s: &mut Call, out: &mut dyn OutSink, fail: &RpcFail) -> Result<(), Fail> {
    wire::audit(
        out,
        plane::AUDIT_REJECTED,
        list::AUDIT_ACTION,
        s.agent.as_deref().unwrap_or_default(),
    )?;
    s.refuse(out, fail)
}

impl A2a {
    /// `POST /a2a/push`, busbar's own callback endpoint (docs/a2a.md "Busbar's callback endpoint"): public, the
    /// agent presenting the per-task token in the protocol's own `X-A2A-Notification-Token` field
    /// ([`push::TOKEN_FIELD`]; `authorization` is core's and never read here). A refusal costs nothing further; a push
    /// that moves its task asks core to judge the caller's callback again before the delivery is queued
    /// ([`push::inbound`]). `sha256` is the host's SHA-256 the presented token's secret is hashed with; a test
    /// hands in its own.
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
                    // Operator-visible and label-free: the count is all that is stated, never the token or a hash.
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
            // No held target (core has not answered the set, or refused it): nothing to name, nothing judged.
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

    /// Core's P_PUSH answers. A set's held PUSH target (owed while [`Call::push_target`]): its reference is kept
    /// with the registration and the set goes on to the trust book; refused, the registration is forgotten and the
    /// set refused (503), nothing sent to the agent. The answer to a held push or a target delete waits on nothing.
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

    /// The set's held target is not held (refused, or never answered): the registration is forgotten, nothing is
    /// sent to the agent, and the set is refused (503).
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

    /// The registrations this instance holds, every agent's.
    fn pushes_held(&self) -> usize {
        self.agents.values().map(|agent| agent.pushes.len()).sum()
    }

    /// Count and install under one instance-wide lock, at monotonic `now_ns`: every registration past its bound is
    /// forgotten first, so a task that never ended holds no slot. Deletions may free space while this runs.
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

    /// A push-config verb on the caller's own task (its record found). A set on a task that has ended is refused;
    /// a live one has its callback judged by core next ([`admit`]). Get, list and delete are answered from busbar's
    /// registration for the task, never relayed, and never repeat the caller's credential.
    fn push_held(&self, s: &mut Call, out: &mut dyn OutSink) -> Result<(), Fail> {
        let task = self.push_task(s);
        // A registration past its bound is neither answered, deleted nor in the way of a new set.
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
                    // The held PUSH target goes with the config (INTERFACE-MOVE row 9), stated from this verified
                    // caller's session; core's answer waits on nothing.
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

    /// Core judged a set's callback. Its scheme is judged first (only `https`, whatever the verdict), then the
    /// verdict. If Busbar has an `https` callback, the task's token is minted from a fresh 256-bit secret drawn from
    /// the host's CSPRNG before any held config is replaced; core is asked to sign nothing. Without a callback, the
    /// registration is held without a token.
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

    /// PushNotificationNotSupported for a push-config verb when busbar's published card says
    /// `pushNotifications: false` (its `public_url` is not `https`, so it has no callback to register).
    pub(crate) fn push_unsupported(&self, op: Op) -> Option<RpcFail> {
        if op.is_push_config() {
            self.push_off()
        } else {
            None
        }
    }

    /// PushNotificationNotSupported when busbar's published card says `pushNotifications: false`, whatever
    /// carries the config (a push-config verb or a message's inline config).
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

    /// Busbar's own callback URL, when `public_url` is `https`.
    fn callback(&self) -> Option<&str> {
        self.card.as_ref()?.callback.as_deref()
    }

    /// The agent, busbar's task id and the agent's task id of the push-config verb `s`.
    fn push_task(&self, s: &Call) -> Option<(&crate::Agent, String, String)> {
        let ids = s.ids.as_ref()?;
        let far = ids.far.clone()?;
        let agent = self.agents.get(s.agent.as_deref()?)?;
        Some((agent, ids.ours.clone(), far))
    }

    /// The task's token is minted from `secret` (None: no gateway callback, so no token). A live task's config is
    /// registered holding only the secret's SHA-256; the token itself (`<far>.<hex of secret>`) goes to the agent
    /// once, in the config's `token` member of busbar's registration, which follows once the trust book serves the
    /// agent's card.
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
        // A set that named neither an id nor a credential is the default config.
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
        // The caller's credential leaves the set here: handed to core in the held target below, or dropped (no
        // gateway callback: no push can ever be delivered). The plane holds it nowhere after this.
        let credential = s.push_set.as_mut().and_then(push::SetCfg::take_credential);
        let (Some(secret), Some(at)) = (secret, at) else {
            drop(credential);
            return set_answer(s, out);
        };
        // INTERFACE-MOVE row 9: the set is stated to core as a held PUSH target, from this verified caller's
        // session; core answers its reference in P_PUSH (before the trust book's word on the agent's card).
        push::set_target(out, &callback, &ours, credential, self.push_ca)?;
        s.push_target = true;
        let token = push::token(&far, &secret);
        let binding = if s.binding == Binding::Grpc {
            Binding::JsonRpc
        } else {
            s.binding
        };
        let mirror = leg::mirror_bound(
            Leg::new(binding, s.v1),
            &far,
            s.held_tenant.as_deref(),
            at,
            &token,
        )?
        .body;
        serves(out, s.agent.as_deref().unwrap_or_default(), CHECK_GATE)?;
        s.mirror = Some(mirror);
        // Spelled again on the agent's own leg once its card is read, when that is another ([`encode_call`]).
        s.mirror_of = Some((far, at.to_owned(), token));
        s.push_reservation = Some(reservation);
        s.stage = Stage::Trusting;
        Ok(())
    }

    /// A relayed answer recorded a terminal state or ended. The registration follows the task's state, and
    /// a terminal state retires the registration and any pending set.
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
                .observe(&self.push_lookups, far, &ids.ours, state);
        }
    }
}

/// A mirror is best effort and is never relayed. Respond at its head and reserve the task through its end.
fn mirror_piece(s: &mut Call, flags: u32, out: &mut dyn OutSink) -> Result<(), Fail> {
    if flags & (plane::P_END | plane::P_ERROR) != 0 {
        return finish_set(s, out);
    }
    if !s.responded && flags & plane::P_HEAD != 0 {
        return set_answer(s, out);
    }
    Ok(())
}

/// The mirror ended or was skipped, so another set or a delete may proceed.
fn finish_set(s: &mut Call, out: &mut dyn OutSink) -> Result<(), Fail> {
    drop(s.push_reservation.take());
    if s.responded {
        return Ok(());
    }
    set_answer(s, out)
}

/// A set is answered: the caller's config (its id and url, never its credential), in its version and binding.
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

/// A push-config verb's answer in the request's binding: the JSON-RPC response, the HTTP+JSON body, or the gRPC
/// message.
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

/// The caller may reach the agent `s` names (its grant, or its record of the task). A push callback is checked
/// for HTTPS before core judges it and its URL and credential stay with Busbar (C-A2A-PUSH-URL). Any other call
/// first asks the trust book whether the agent's card serves (TRUST_SERVES, the card at its last sighting).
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

/// TRUST(TRUST_SERVES) under `check`: does the book serve `agent`'s card at its last sighting (an empty digest)?
fn serves(out: &mut dyn OutSink, agent: &str, check: u32) -> Result<(), Fail> {
    let mut tail = Staged::new();
    tail.tr_party(agent)?;
    tail.tr_item(connect::ITEM, &[])?;
    out.trust(check, plane::TRUST_SERVES, &tail)?;
    Ok(())
}

/// SIGHT: the agent offered its card with this digest. What it means is the book's (a digest that drifted from
/// the approval quarantines the agent); the plane only reports it.
fn sight(out: &mut dyn OutSink, agent: &str, digest: &[u8; 32]) -> Result<(), Fail> {
    let mut tail = Staged::new();
    tail.tr_party(agent)?;
    tail.tr_catalog(digest)?;
    tail.tr_item(connect::ITEM, digest)?;
    out.sight(0, &tail)?;
    Ok(())
}

/// The verdict of core's TRUST_ANS under `check` in `bytes`.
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

/// The state a refused caller reads for the book's verdict (docs/a2a.md: an agent leaves service through its trust
/// state): a drifted or quarantined card is `quarantined`; never sighted, never approved or unknown is `pending`.
const fn serving_state(verdict: u32) -> &'static str {
    match verdict {
        plane::DISTRUST_CHANGED | plane::DISTRUST_QUARANTINED => "quarantined",
        _ => "pending",
    }
}

/// Refuse the call: its agent is not serving. The refusal names the agent's state (and why a look failed), never
/// a fingerprint, and nothing is sent to the agent for the call.
fn not_serving(
    s: &mut Call,
    out: &mut dyn OutSink,
    state: &str,
    why: Option<&str>,
) -> Result<(), Fail> {
    if s.mirror.is_some() {
        // Busbar's own registration is not sent to an agent that is not serving; the caller's set stands.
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

/// The audit action of a request to an agent: a card read, or a call.
const fn action_of(op: Op) -> &'static str {
    match op {
        Op::Card => CARD_ACTION,
        _ => CALL_ACTION,
    }
}

/// Refuse the call: the agent's verified card names no leg busbar can spell it on. Nothing is sent for the call,
/// and the audit row says rejected.
fn unreachable(s: &mut Call, out: &mut dyn OutSink, fail: &RpcFail) -> Result<(), Fail> {
    if let Some(look) = s.look.as_mut() {
        look.step = Step::Done;
    }
    if s.mirror.is_some() {
        // Busbar's own registration is best effort: the caller's set stands.
        return finish_set(s, out);
    }
    let agent = s.agent.clone().unwrap_or_default();
    s.refuse(out, fail)?;
    wire::audit(out, plane::AUDIT_REJECTED, CALL_ACTION, &agent)
}

/// A look that failed (the card was not fetched whole, is no card, or does not verify against the pin): nothing is
/// sighted, and a call is refused with no hop. A probe answers no one.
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
    /// Interfaces from a verified card still within its TTL at this reading. A clock failure or
    /// backward step requires another look.
    #[cfg(test)]
    fn cached_legs(&self, now: u64) -> Option<u64> {
        self.cached(now).map(|(legs, _)| legs)
    }

    /// [`Self::cached_legs`] with the paths the same card declared ([`leg::Paths`]).
    fn cached(&self, now: u64) -> Option<(u64, leg::Paths)> {
        let card = self
            .verified
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let age = now.checked_sub(card.at)?;
        (card.at != 0 && age < self.reverify_ns).then(|| (card.legs, card.paths.clone()))
    }

    /// Record the timestamp and interfaces from the newest look. A zero clock reading, an older
    /// completion, or a second completion at the same reading leaves the published card intact.
    #[cfg(test)]
    fn passed(&self, now: u64, legs: u64) {
        self.passed_at(now, legs, leg::Paths::default());
    }

    /// [`Self::passed`] with the paths the same card declared.
    fn passed_at(&self, now: u64, legs: u64, paths: leg::Paths) {
        let mut card = self
            .verified
            .lock()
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
    /// The book serves the agent's card: FORWARD pinned to the agent. When the card is due a look, exchange 0 is
    /// the look and the call follows it.
    fn go(&self, s: &mut Call, out: &mut dyn OutSink) -> Result<(), Fail> {
        let name = s.agent.clone().unwrap_or_default();
        let Some(agent) = self.agents.get(&name) else {
            let fail = RpcFail::refused(404, &format!("no such agent: {name}"));
            return s.refuse(out, &fail);
        };
        if agent.protocol == Protocol::AgUi {
            // Never dialled as A2A, whichever way the call reached here (an agent's task record names it).
            s.refuse(out, &speaks_ag_ui(&name))?;
            return wire::audit(out, plane::AUDIT_REJECTED, action_of(s.op), &name);
        }
        // Prepare the upstream body before admitting the call or initiating a card fetch,
        // releasing the cached request DOM immediately so it is not retained across RTT/streaming.
        let parsed = s.read.take();
        s.upstream_body = match s.prepare_body(&s.body, parsed.as_ref()) {
            Ok(body) => body,
            Err(_) => {
                s.refuse(out, &RpcFail::invalid_params(TASK_REWRITE_REFUSAL))?;
                return wire::audit(out, plane::AUDIT_REJECTED, action_of(s.op), &name);
            }
        };
        // A card read always looks: what is served is the card fetched and verified now, never a remembered one.
        let cached = if s.op == Op::Card {
            None
        } else {
            agent.cached(s.now_ns)
        };
        if let Some((legs, paths)) = cached {
            if let Err(fail) = s.take_leg(legs, &paths) {
                return unreachable(s, out, &fail);
            }
        } else {
            s.look = Some(Look::call(agent.pin));
        }
        wire::forward_as(out, &name, s.op.streams(), action_of(s.op))?;
        s.stage = Stage::Forwarded;
        Ok(())
    }

    /// Exchange 0 of a look: the agent's card, piece by piece. A head core may retry (the agent is down or
    /// throttling, or refused busbar's credential) is core's to decide, as for any call; a probe states no attempt
    /// and sights nothing.
    fn look_upstream(
        &self,
        s: &mut Call,
        flags: u32,
        bytes: &[u8],
        out: &mut dyn OutSink,
        sha256: Sha256<'_>,
    ) -> Result<(), Fail> {
        let failed = if flags & plane::P_HEAD != 0 {
            let verdict = match upstream_head(bytes) {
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
        if flags & plane::P_HEAD != 0 || s.failed {
            return Ok(());
        }
        self.look_fetched(s, flags, bytes, out, sha256)
    }

    /// The card's pieces after its head. At its end the agent's pin decides what the card must prove: a signature
    /// against core's root (asked first and alone), or the pinned connection it came over; an unpinned agent has
    /// no root, so its card never verifies.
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
        look.paths = leg::Paths::of(&parsed);
        if s.op == Op::Card && !look.probe {
            look.for_rewrite = Some(parsed);
        }
        match digest {
            Some(digest) => self.sighted(s, out, &digest),
            None => Ok(()),
        }
    }

    /// The card may be sighted: SIGHT it. A call then asks the book whether it serves the card just sighted; a
    /// probe is done, and its sighting counts as this instance's verification.
    fn sighted(&self, s: &mut Call, out: &mut dyn OutSink, digest: &[u8; 32]) -> Result<(), Fail> {
        let agent = s.agent.as_deref().unwrap_or_default();
        sight(out, agent, digest)?;
        let Some(look) = s.look.as_mut() else {
            return Ok(());
        };
        // The digest was taken over the fetched bytes. Only discovery needs the parsed card now.
        look.card = Vec::new();
        if look.probe {
            look.step = Step::Done;
            if let Some(registered) = self.agents.get(agent) {
                // The probe's sighting is this instance's verification: the calls that reuse it go out over the
                // interfaces this card declares.
                registered.passed_at(s.now_ns, look.legs, look.paths.clone());
            }
            return Ok(());
        }
        serves(out, agent, CHECK_RESIGHTED)?;
        look.step = Step::Resighted;
        Ok(())
    }

    /// Core's answers to a look: the verdict on the card's signature, then (a call) the book's word on the card
    /// just sighted. Only DISTRUST_NONE sends the call, on [`CALL_EXCHANGE`].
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
                // The card the book just served names the leg the call goes out on (docs/a2a.md "Reaching an
                // agent over the binding its card declares"); it is kept for the calls that reuse this look.
                let (word, paths) = s.look.as_ref().map_or((0, leg::Paths::default()), |look| {
                    (look.legs, look.paths.clone())
                });
                if let Some(agent) = s.agent.as_deref().and_then(|name| self.agents.get(name)) {
                    agent.passed_at(s.now_ns, word, paths.clone());
                }
                if s.op == Op::Card {
                    return self.serve_card(s, out);
                }
                if let Err(fail) = s.take_leg(word, &paths) {
                    return unreachable(s, out, &fail);
                }
                if let Some(look) = s.look.as_mut() {
                    look.step = Step::Passed;
                }
                // Exchange 0 carried the card: the call goes out on its own exchange, over the agent's leg.
                let grpc = s.far.is_some_and(|far| far.binding == Binding::Grpc);
                out.up_new(
                    CALL_EXCHANGE,
                    plane::CARRIER_DEFAULT,
                    plane::OUTBOUND_DEFAULT,
                )?;
                // A gRPC leg names its protocol right after its opener: core picks the transport declaring it.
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

    /// The look verified a fronted agent's card and the book serves it: rewrite it to busbar's address and scheme
    /// ([`crate::fronted`]) and serve it unsigned: the host is asked to sign nothing. A card that cannot be rewritten
    /// (no endpoint of its own, no JSON-RPC interface, a backend address that survives) is refused, never relayed.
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

/// The agent's answer to a `connect` card fetch, piece by piece. Nothing is relayed to the
/// operator: the card is held, and the verb answers with its report (or the fetch's failure).
fn connect_piece(
    h: &impl HostExt,
    s: &mut Call,
    flags: u32,
    bytes: &[u8],
    out: &mut dyn OutSink,
) -> Result<(), Fail> {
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
            Some(connect) => connect.finish(out, |card| connect::sha256(h, card))?,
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

#[cfg(test)]
#[path = "tests/trust_gate_tests.rs"]
mod trust_gate_tests;

#[cfg(test)]
#[path = "tests/list_tasks_tests.rs"]
mod list_tasks_tests;

#[cfg(test)]
#[path = "tests/parse_once_tests.rs"]
mod parse_once_tests;

/// An A2A 0.3 call's params checked against the 0.3 schema before anything is relayed: InvalidParams.
#[cfg(test)]
#[path = "tests/params03_tests.rs"]
mod params03_tests;

/// An A2A 1.0 call's params checked against the 1.0 proto's REQUIRED members before anything is relayed: InvalidParams.
#[cfg(test)]
#[path = "tests/params10_tests.rs"]
mod params10_tests;

/// A2A 0.3 as a2a-tck 0.3 judges it (our own unit tests; the kit runs in the a2a-0.3 conformance row): a JSON-RPC
/// error answered `200`, an HTTP+JSON send in ProtoJSON read, a 0.3 part's kind required.
#[cfg(test)]
#[path = "tests/tck03_tests.rs"]
mod tck03_tests;

/// The grant the plane asks core about is its own declared kind (docs/a2a.md "What a caller can see and call": one
/// scope kind, `agent`), and every refusal it answers carries the HTTP status docs/a2a.md "The error vocabulary"
/// binds to it, on JSON-RPC as on HTTP+JSON, never a `200`. The plane is driven here with canned core answers.
#[cfg(test)]
#[path = "tests/grant_kind_tests.rs"]
mod grant_kind_tests;

/// The hasher of a test whose answers hash no card: one it is asked for fails the step.
#[cfg(test)]
fn unhashed(_: &[u8]) -> Result<[u8; 32], Fail> {
    Err(Fail::unsupported())
}

/// Test entropy source for stages that never mint a push token.
#[cfg(test)]
fn unexpected_push_nonce() -> Result<[u8; push::NONCE_LEN], CryptoErr> {
    panic!("this step should not mint a push token")
}

/// One gRPC response message to the caller: its length-prefixed bytes in the response BODY, as the caller's
/// request message arrived in its body ([`grpc::unframe_one`]). A gRPC call rides the HTTP carrier, a byte
/// stream: core drives MSG only on an upgraded session's message exchange and resets a response that
/// carries one (busbar-kernel `plane_driver::port_session` "the answer writes a message to the caller").
fn grpc_message(out: &mut dyn OutSink, bytes: &[u8]) -> Result<(), Fail> {
    out.body(&grpc::frame(bytes)).map_err(Fail::from)
}

/// Consume the optional LF when the previous piece ended on the blank line's CR.
pub(crate) fn sse_start(bytes: &[u8], after_cr: &mut bool) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    usize::from(std::mem::take(after_cr) && bytes[0] == b'\n')
}

/// A line ending followed by a blank line. CRLF is one terminator, including across pieces.
pub(crate) fn event_len(bytes: &[u8], searched: usize) -> Option<usize> {
    let from = searched.saturating_sub(2);
    for (i, pair) in bytes.get(from..)?.windows(2).enumerate() {
        match pair {
            b"\n\n" => return Some(from + i + 2),
            b"\n\r" | b"\r\r" => {
                let end = from + i + 2;
                return Some(end + usize::from(bytes.get(end) == Some(&b'\n')));
            }
            _ => {}
        }
    }
    None
}

/// Relay every whole event the agent's stream holds so far as one gRPC message; what follows them waits for
/// more, and is searched for its end only from where the last search stopped.
fn grpc_events(h: &impl HostExt, s: &mut Call, out: &mut dyn OutSink) -> Result<(), Fail> {
    let mut done = sse_start(&s.grpc_pending, &mut s.sse_after_cr);
    let mut searched = s.grpc_searched;
    while let Some(len) = event_len(&s.grpc_pending[done..], searched) {
        let text = String::from_utf8_lossy(&s.grpc_pending[done..done + len]).into_owned();
        done += len;
        searched = 0;
        // The event's data lines, joined by line breaks: one line is lent, not copied.
        let mut lines = task::sse_lines(&text)
            .filter_map(|line| line.strip_prefix("data:"))
            .map(|line| line.strip_prefix(' ').unwrap_or(line));
        let data = match (lines.next(), lines.next()) {
            (None, _) => continue,
            (Some(only), None) => Cow::Borrowed(only),
            (Some(first), Some(second)) => {
                let mut data = [first, second].join("\n");
                for line in lines {
                    data.push('\n');
                    data.push_str(line);
                }
                Cow::Owned(data)
            }
        };
        if data.is_empty() {
            continue;
        }
        commit(&mut s.held_head, &mut s.responded, out)?;
        // The event leaves under busbar's task id (docs/a2a.md "Task ids").
        let mut seen = task::Seen::default();
        let named = s
            .ids
            .as_mut()
            .and_then(|ids| task::to_caller(data.as_bytes(), ids, Some(&mut seen)));
        match grpc::answer(s.op, named.as_deref().unwrap_or(data.as_bytes())) {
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
