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

use busbar_plugin_abi::fail::{fact, refused, Fail};
use busbar_plugin_abi::host::{CryptoErr, Host, HostExt};
use busbar_plugin_abi::plane::{
    self, tag, EntitleAns, EntitleRec, LookupHit, LookupRec, PlaneReq, RefusalRec, SightRec,
    StoreRec, Target, TrustAns, TrustRec, UpNew,
};
use busbar_plugin_abi::records::{
    commit as record_commit, tag as generic, FactRec, Out, RecPredRec, RecPutRec, Records, Reply,
    Writer,
};
use busbar_plugin_abi::types::Bytes;
use busbar_plugin_abi::Plane;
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
use crate::wire::{self, commit, upstream_head};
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
    /// Exact key and value of the last active, contextless row, for a conditional update.
    context_basis: Option<Vec<u8>>,
    /// One proposed context, adopted only when core confirms the write.
    pending_context: Option<String>,
    context_check: u32,
    /// The task's id on each side (docs/a2a.md "Task ids"): busbar's minted for a create, or the one the caller
    /// named with the agent's from its record. Set, the agent's answer is held back until whole and leaves under
    /// busbar's id.
    ids: Option<task::Ids>,
    /// The agent's answer held back for [`task::to_caller`]: a stream's next event, any other answer whole.
    withheld: Vec<u8>,
    /// How much of `withheld` was searched without finding an event's end.
    withheld_searched: usize,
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
    /// The request and response bytes already stated as LEDGER rows: each statement adds only what grew.
    stated_sent: crate::ledger::Stated,
    stated_received: crate::ledger::Stated,
    /// The fresh task's one LEDGER row was written (set as soon as it is, so an answer that fills after it never
    /// leads to a second row).
    task_stated: bool,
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
    /// The leg the agent's verified card declares when it is not the one the call is held in ([`Call::relay`]): the
    /// call is spelled on it and its answer read back (docs/a2a.md "Reaching an agent over the binding its card
    /// declares"). None: the call goes out as it came.
    far: Option<Leg>,
    /// The agent's answer on [`Call::far`], read back into the relay form; set per attempt by the call's encoding.
    answer: Option<leg::Answer>,
    /// What busbar's own callback registration names (the agent's task id, the callback, the token), to spell it on
    /// the agent's leg.
    mirror_of: Option<(String, String, String)>,
    /// A browser line's AG-UI attempt in progress (a new one per attempt): it owns the run's stream and its usage.
    run: Option<Run>,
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
        task::to_agent(self.op, self.binding != Binding::Rest, root, named, limit)
    }

    /// The leg the agent is reached over, as its card declared it in `word` ([`leg::declared`]). A call that cannot
    /// be spelled on that leg, or an agent whose card declares no binding busbar has a client for, is refused with
    /// nothing dialled for it.
    fn take_leg(&mut self, word: u64) -> Result<(), RpcFail> {
        self.far = None;
        let relay = self.relay();
        match leg::reach(word, self.caller_leg(), relay) {
            Reach::Undeclared => Ok(()),
            Reach::Over(leg) if leg == relay => Ok(()),
            Reach::Over(leg) => {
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

    /// Write `fail` to the client in this call's binding. Its HTTP status is the one docs/a2a.md "The error
    /// vocabulary" binds to the error (each [`RpcFail`] constructor states its row; a refusal states core's or the
    /// plane's own status), on JSON-RPC as on HTTP+JSON, never a `200`: a client tells a refusal from a served call
    /// by its status. gRPC ends the call with its own status in the trailers.
    fn refuse<W: Writer>(&mut self, out: &mut W, fail: &RpcFail) -> Result<(), Fail> {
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
        let body = proto::error_body(self.binding, id.as_ref(), fail);
        wire::respond(out, fail.http, "application/json", &body)
    }
}

fn entitle_agent(call: &mut Call, out: &mut impl Writer) -> Result<(), Fail> {
    let agent = call.agent.as_deref().ok_or_else(Fail::unsupported)?;
    out.put_pod_tail(
        tag::ENTITLE,
        &EntitleRec { check: 1, _r: 0 },
        grant(agent).as_bytes(),
    )?;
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
    fn entitle<W: Writer>(&self, call: &mut Call, out: &mut W) -> Result<(), Fail> {
        if call.agent.is_some() {
            return entitle_agent(call, out);
        }
        for (check, agent) in (1..).zip(self.agents.keys()) {
            out.put_pod_tail(
                tag::ENTITLE,
                &EntitleRec { check, _r: 0 },
                grant(agent).as_bytes(),
            )?;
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
fn observe_run<W: Writer>(input: &[u8], flags: u32, out: &mut W) -> Result<bool, Fail> {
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
        out.put(generic::CONVERSATION, &conversation)?;
    }
    Ok(true)
}

/// The PJ_* facts of a browser run whose CONVERSATION is `conversation` (its messages, as the agent is sent them):
/// the conversation is the run's whole history, so it is lossless and a rewrite replaces it whole. Facts only, so
/// a `rewrite` answer states them too; the `request` answer adds the tool count ([`put_tool_count`]).
/// The run's message count is this plane's own declared fact (`message_count`, [`ContentFacts`]), never a
/// core projection key.
fn run_facts<W: Writer>(
    conversation: &[u8],
    content: ContentFacts,
    out: &mut W,
) -> Result<(), Fail> {
    let text = std::str::from_utf8(conversation).unwrap_or_default();
    out.put_fact(fact::PJ_TOTAL_CHARS, text.chars().count() as u64)?;
    out.put_fact(fact::PJ_STREAM, 1)?;
    out.put_fact(fact::PJ_TEXT_COMPLETE, 1)?;
    content.project(out)
}

/// The refusal of an A2A route (or the operator's `connect`) naming an agent that speaks AG-UI: it is never
/// dialled as A2A, and the caller is pointed at its browser line.
fn speaks_ag_ui(agent: &str) -> RpcFail {
    let line = BrowserLine::RUN_ROUTE
        .strip_suffix("{agent_id}")
        .unwrap_or(BrowserLine::RUN_ROUTE);
    RpcFail::invalid_request(&format!("agent `{agent}` speaks ag-ui; call {line}{agent}"))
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
    fn admit_a2a<W: Writer>(&self, s: &mut Call, out: &mut W) -> Result<(), Fail> {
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
    fn browser_granted<W: Writer>(
        &self,
        s: &mut Call,
        line: BrowserLine,
        out: &mut W,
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

    fn browser_request(
        &self,
        h: &Host,
        req: &PlaneReq<'_>,
        line: BrowserLine,
        body: &[u8],
        out: &mut impl Writer,
    ) -> Result<Call, Fail> {
        let mut call = Call {
            browser_line: Some(line),
            ..Call::default()
        };
        let registered = line
            .agent(req.path.get())
            .and_then(|name| self.agents.get_key_value(name));
        let Some((name, agent)) = registered else {
            call.refuse(out, &RpcFail::refused(404, "no such agent"))?;
            return Ok(call);
        };
        let mut origins = req
            .headers
            .get()
            .iter()
            .filter(|pair| pair.name.get().eq_ignore_ascii_case("origin"))
            .map(|pair| pair.value.get());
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
        call.screen_output = req.flags & plane::RQ_OUTPUT != 0;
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
        if !observe_run(&call.body, req.flags, out)? {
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

impl A2a {
    fn read_request<W: Writer>(
        &self,
        h: &Host,
        req: &PlaneReq<'_>,
        body: Bytes<'_>,
        out: &mut W,
    ) -> Result<Call, Fail> {
        if req.route == route::PUSH_IN {
            return self.push_in(h, req, body.get(), out);
        }
        if let Some(line) = BrowserLine::at(req.route) {
            return self.browser_request(h, req, line, body.get(), out);
        }
        let path = req.path.get();
        let loc = proto::locate(path);
        let query = req.query.get();
        let body = body.get();
        let grpc_method = grpc::method(path);
        let mut call = Call {
            binding: binding_of(req.route, req.method.get(), path),
            screen_output: req.flags & plane::RQ_OUTPUT != 0,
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
        for pair in req.headers.get() {
            let name = pair.name.get();
            if name.eq_ignore_ascii_case("content-type") {
                content_type = Some(pair.value.get());
            } else if name.eq_ignore_ascii_case("a2a-version") {
                call.version = Some(pair.value.get().to_vec());
            } else if name.eq_ignore_ascii_case("a2a-extensions") {
                call.extensions = Some(pair.value.get().to_vec());
            }
        }

        if req.route == route::ADMIN_CONNECT {
            // The operator names one registered agent; an unknown name is the admin envelope's 404
            // and nothing is dialled.
            let named = connect::agent_of(req.path.get()).unwrap_or_default();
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

        if req.route == route::ADMIN_HEALTH {
            call.health = Some(Health::start(out)?);
            call.stage = Stage::Healthing;
            return Ok(call);
        }

        // The RFC 9728 document naming this plane's resource, built from core's `public_url` alone. Without one
        // there is no resource to name: 404.
        if req.route == route::RESOURCE_METADATA {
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
        if call.binding != Binding::Grpc && req.method.get().eq_ignore_ascii_case("POST") {
            if let Some(media) = content_type.filter(|v| !proto::json_media(v)) {
                let fail = RpcFail::content_type_not_supported(&String::from_utf8_lossy(media));
                call.refuse(out, &fail)?;
                return Ok(call);
            }
        }

        // Busbar's own card (never an agent's): protocol content built from core's `public_url` alone. Without
        // one, the route answers the card refusal below.
        if req.route == route::CARD_ROOT {
            if let Some(published) = &self.card {
                call.stage = Stage::Answered;
                call.responded = true;
                wire::respond_with(
                    out,
                    200,
                    "application/json",
                    &[("cache-control", crate::card::CACHE_CONTROL)],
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
        let text = composed.as_deref().unwrap_or(body);
        // Read at most once, and only if something asks: the method, the task a message continues, a push
        // callback and the projection all read this one tree.
        let root = OnceCell::new();
        let read = || root.get_or_init(|| json::parse(text));
        let parsed: Result<Parsed, RpcFail> = match (call.binding, req.route) {
            (Binding::Rest, card) if route::is_card(card) => Ok(Parsed {
                op: Op::Card,
                task: None,
                rpc_id: None,
            }),
            (Binding::Rest, route::AGENT_REST | route::ROOT_REST) => {
                let parsed = match verb(req.method.get()) {
                    Some(method) => {
                        call.http_method = method;
                        proto::parse_rest(method, loc.rest)
                    }
                    // No route takes any other method: the refusal names it as the routes spell methods.
                    None => proto::parse_rest(&req.method.get().to_ascii_uppercase(), loc.rest),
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
                Ok(root) => proto::parse_rpc(root).map_err(|fail| {
                    BrowserLine::submission(root)
                        .map_or(fail, |line| line.incompatible(crate::UPSTREAM_DIALECT))
                }),
                Err(why) => Err(RpcFail::unread(why)),
            },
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
        // The version the caller spoke (docs/a2a.md): the gRPC line is 1.0; on JSON-RPC the method's spelling
        // decides; on HTTP+JSON the 0.3 `/v1` routes are 0.3, any other route names its version in `A2A-Version`
        // (header or query, A2A 1.0 section 3.6), none being 0.3.
        call.v1 = match call.binding {
            Binding::Grpc => true,
            Binding::JsonRpc => read()
                .as_ref()
                .ok()
                .and_then(|root| root.get("method"))
                .and_then(|m| m.as_str())
                .is_some_and(|m| !m.contains('/')),
            Binding::Rest if proto::rest_v03(loc.rest) => false,
            Binding::Rest => match rest_version(call.version.as_deref(), query) {
                Ok(v1) => v1,
                Err(fail) => {
                    call.refuse(out, &fail)?;
                    return Ok(call);
                }
            },
        };
        if call.binding == Binding::Rest && !loc.rest.is_empty() {
            loc.rest.clone_into(&mut call.tail);
            if !query.is_empty() {
                call.tail.push('?');
                call.tail.push_str(query);
            }
        }

        // A fronted agent's card, where core bound a `public_url` to rewrite it to, is asked for like a call.
        let fronted_card =
            call.op == Op::Card && req.route != route::CARD_ROOT && self.card.is_some();
        if let Some(fail) = answered_here(call.op, call.v1).filter(|_| !fronted_card) {
            call.refuse(out, &fail)?;
            return Ok(call);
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
                match h.random::<{ task::MINT_BYTES }>() {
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
        project(req.flags, &call, text, read, out)?;
        // What the agent is sent. A request that sets a push callback is never forwarded: its body is not kept.
        if call.callback.is_none() {
            call.body = composed.unwrap_or_else(|| body.to_vec());
        }
        Ok(call)
    }

    fn read_piece<W: Writer>(
        &self,
        h: &Host,
        s: &mut Call,
        from: u32,
        exchange: u32,
        flags: u32,
        bytes: Bytes<'_>,
        out: &mut W,
    ) -> Result<(), Fail> {
        let bytes = bytes.get();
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
                            busbar_plugin_abi::host::level::WARN,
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

    fn request(
        &self,
        h: &Host,
        req: &PlaneReq<'_>,
        body: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<Call, Fail> {
        if req.flags & plane::RQ_OUTPUT == 0 {
            return self.read_request(h, req, body, out);
        }
        let mut records = Reply::new();
        let call = self.read_request(h, req, body, &mut records)?;
        finish_output(out, &records, None)?;
        Ok(call)
    }

    fn upstream(
        &self,
        _h: &Host,
        s: &mut Call,
        target: &Target<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if let Some(line) = s.browser_line {
            return run_attempt(s, line, target, out);
        }
        if s.agent.as_deref() != Some(target.upstream.get()) {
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
            s.withheld_searched = 0;
            s.grpc_pending.clear();
            s.grpc_searched = 0;
            s.delivered_state = None;
        }
        exchange_zero(s, target.base_path.get(), out)
    }

    fn piece(
        &self,
        h: &Host,
        s: &mut Call,
        from: u32,
        exchange: u32,
        flags: u32,
        bytes: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        if !s.screen_output {
            return self.read_piece(h, s, from, exchange, flags, bytes, out);
        }
        let mut records = Reply::new();
        self.read_piece(h, s, from, exchange, flags, bytes, &mut records)?;
        let facts = s.answer.as_mut().and_then(leg::Answer::take_output);
        finish_output(out, &records, facts)
    }

    /// Core's sighting probe (TGT_SIGHT: the trust book says this agent is due): the same look as a call's, on
    /// the probe's exchange 0, which sights the card and asks nothing more. Only a sighting probe is served.
    fn probe(&self, h: &Host, target: &Target<'_>, out: &mut Out<'_>) -> Result<Call, Fail> {
        if target.flags & plane::TGT_SIGHT == 0 {
            return Err(Fail::unsupported());
        }
        let name = target.upstream.get();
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
            now_ns: h.mono_ns(),
            stage: Stage::Forwarded,
            look: Some(Look::probe(agent.pin)),
            ..Call::default()
        };
        exchange_zero(&mut call, target.base_path.get(), out)?;
        Ok(call)
    }

    /// An A2A call has nothing left to say. A browser run states its running usage on every piece once the browser
    /// has bytes (USAGE is cumulative: the last value per class wins); here it states whatever moved since, such as
    /// bytes received before the first frame. Dropping the exchange then closes the agent's stream, which is the
    /// cancel (AG-UI has no cancel verb).
    fn end(&self, _h: &Host, mut s: Call, out: &mut Out<'_>) -> Result<(), Fail> {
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
    fn rewrite(
        &self,
        _h: &Host,
        s: &mut Call,
        conversation: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        rewrite_submission(s, conversation.get(), out)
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
        let fail = RpcFail::refused(status, &text);
        if BrowserLine::at(req.route).is_some() {
            return wire::respond(out, status, "application/json", &BrowserLine::error(&fail));
        }
        if grpc::method(req.path.get()).is_some() {
            return grpc::refuse(out, &fail);
        }
        let binding = binding_of(req.route, req.method.get(), req.path.get());
        let body = proto::error_body(binding, None, &fail);
        wire::respond(out, status, "application/json", &body)
    }
}

/// Couple the semantic delta to the records that actually leave this native call. A head,
/// an intent or a partial event has no output. A local response without a content reader
/// explicitly marks its content unread. An empty END has no hidden content.
fn finish_output<W: Writer>(
    out: &mut W,
    records: &Reply,
    facts: Option<leg::Output>,
) -> Result<(), Fail> {
    let mut facts = facts.unwrap_or_default();
    let mut payload = false;
    let mut ended = false;
    for rec in Records::new(records.as_bytes()) {
        let rec = rec?;
        match rec.tag {
            tag::OUTPUT => facts.bytes.extend_from_slice(rec.body),
            tag::OUTPUT_UNREAD => facts.unread = true,
            _ => {
                payload |= matches!(rec.tag, tag::BODY | tag::MSG);
                ended |= rec.tag == tag::END;
                out.put(rec.tag, rec.body)?;
            }
        }
    }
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
    out.put(tag::OUTPUT, &facts.bytes)?;
    if facts.unread {
        out.put(tag::OUTPUT_UNREAD, &[])?;
    }
    Ok(())
}

fn state_output<W: Writer>(out: &mut W, answer: &crate::output::Answer<'_>) -> Result<(), Fail> {
    let mut bytes = Vec::new();
    answer.write(&mut bytes).map_err(|_| Fail::unsupported())?;
    out.put(tag::OUTPUT, &bytes)?;
    if answer.unread() {
        out.put(tag::OUTPUT_UNREAD, &[])?;
    }
    Ok(())
}

fn state_error<W: Writer>(out: &mut W, fail: &RpcFail) -> Result<(), Fail> {
    state_output(
        out,
        &crate::output::Answer::Error {
            code: fail.code,
            message: &fail.message,
        },
    )
}

fn rewrite_submission<W: Writer>(
    s: &mut Call,
    conversation: &[u8],
    out: &mut W,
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
    s.body = body;
    s.upstream_body = upstream_body;
    Ok(())
}

/// A hook's rewrite of a browser run's conversation: the RunAgentInput's `messages` become the rewrite's, and the
/// rest of the run (its thread and run ids, tools, state) is kept as the browser sent it. The result must still be
/// a valid RunAgentInput; one that is not is REFUSED R_INVALID and core keeps the original. Applied, the run's
/// facts are stated again.
fn rewrite_run<W: Writer>(s: &mut Call, conversation: &[u8], out: &mut W) -> Result<(), Fail> {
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
fn run_attempt<W: Writer>(
    s: &mut Call,
    line: BrowserLine,
    target: &Target<'_>,
    out: &mut W,
) -> Result<(), Fail> {
    s.run = None;
    if s.agent.as_deref() != Some(target.upstream.get()) || target.protocol.get() != RUN_PROTOCOL {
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
    let run = RunExchange::open(
        submission,
        line,
        target.base_path.get(),
        s.screen_output,
        out,
    )?;
    s.dialled = true;
    s.run = Some(Run(run));
    Ok(())
}

/// One piece of a browser run's agent stream, through its exchange. A RESPOND the exchange states (its commit at the
/// first verified frame, or a relayed refusal) means the browser has its answer: core's exhaustion after it answers
/// no one again.
fn run_piece<W: Writer>(s: &mut Call, flags: u32, bytes: &[u8], out: &mut W) -> Result<(), Fail> {
    let Some(Run(run)) = s.run.as_mut() else {
        return Ok(());
    };
    let mut records = Reply::new();
    run.piece(flags, bytes, &mut records)?;
    for rec in Records::new(records.as_bytes()) {
        let rec = rec?;
        s.responded |= rec.tag == tag::RESPOND;
        out.put(rec.tag, rec.body)?;
    }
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
fn exchange_zero<W: Writer>(s: &mut Call, base: &str, out: &mut W) -> Result<(), Fail> {
    if let Some(connect) = &mut s.connect {
        return connect.encode(base, out);
    }
    if let Some(look) = s.look.as_mut().filter(|look| look.fetching()) {
        look.restart();
        base.clone_into(&mut s.base);
        let mut path = String::with_capacity(base.len() + connect::CARD_PATH.len());
        path.push_str(base.trim_end_matches('/'));
        path.push_str(connect::CARD_PATH);
        out.put_text(generic::H_METHOD, "GET")?;
        out.put_text(generic::H_PATH, &path)?;
        out.put_pair(generic::PAIR, "accept", b"application/json")?;
        out.put(tag::UP_BODY, &[])?;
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
fn put_outbound<W: Writer>(
    out: &mut W,
    base: &str,
    sent: &leg::Outbound,
    far: Leg,
    opening: bool,
    accept: &str,
    extensions: Option<&[u8]>,
) -> Result<(), Fail> {
    if opening && far.binding == Binding::Grpc {
        out.put_pod(
            tag::UP_CARRIER,
            &plane::UpCarrier {
                carrier: plane::CARRIER_DEFAULT,
                outbound: plane::OUTBOUND_DEFAULT,
            },
        )?;
        out.put_text(tag::T_PROTOCOL, GRPC_PROTOCOL)?;
    }
    out.put_text(generic::H_METHOD, sent.method)?;
    if sent.path.is_empty() {
        out.put_text(generic::H_PATH, if base.is_empty() { "/" } else { base })?;
    } else {
        out.put_parts(
            generic::H_PATH,
            &[base.trim_end_matches('/').as_bytes(), sent.path.as_bytes()],
        )?;
    }
    if far.binding != Binding::Grpc {
        out.put_pair(generic::PAIR, "accept", accept.as_bytes())?;
    }
    if let Some(content_type) = sent.content_type {
        out.put_pair(generic::PAIR, "content-type", content_type.as_bytes())?;
    }
    out.put_pair(generic::PAIR, "a2a-version", far.version())?;
    if let Some(extensions) = extensions {
        out.put_pair(generic::PAIR, "a2a-extensions", extensions)?;
    }
    out.put(tag::UP_BODY, &sent.body)?;
    Ok(())
}

/// The caller's call to the agent at `base`, as the request's binding spells it, or as the agent's leg takes it
/// when its card declares another ([`Call::far`]); exchange 0 (`opening`), or the call exchange a look's UP_NEW
/// opened.
fn encode_call<W: Writer>(
    s: &mut Call,
    base: &str,
    out: &mut W,
    opening: bool,
) -> Result<(), Fail> {
    s.dialled = true;
    s.answer = None;
    // A task the caller names by busbar's id reaches the agent under the agent's own id (docs/a2a.md "Task ids").
    let named = s.named_task();
    if let (Some(to), Some((far_task, at, token)), true) =
        (s.far, s.mirror_of.as_ref(), s.mirror.is_some())
    {
        // Busbar's own callback registration, on the agent's leg. No usage is reported for it.
        let sent = leg::mirror(to, far_task, at, token)?;
        return put_outbound(out, base, &sent, to, opening, "application/json", None);
    }
    let body = s.upstream_body.as_deref().unwrap_or(s.body.as_slice());
    if let (Some(to), None) = (s.far, &s.mirror) {
        let tail = named.and_then(|(ours, far)| task::tail_to_agent(&s.tail, ours, far));
        let tail = tail.as_deref().unwrap_or(s.tail.as_str());
        let sent = match leg::request(
            s.op,
            s.relay(),
            to,
            body,
            tail,
            s.rpc_id.as_deref(),
            named.map(|(_, far)| far),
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
    // Plain HTTP fallback from gRPC is a composed 1.0 JSON-RPC call, including when gRPC omitted its version.
    let wire_version = if s.binding == Binding::Grpc {
        Some(Leg::new(Binding::JsonRpc, true).version())
    } else {
        s.version.as_deref()
    };
    if let Some(mirror) = &s.mirror {
        // Busbar's own callback registration, never the caller's request: the set verb's path (the agent's task
        // id in it) on HTTP+JSON, the agent's endpoint on JSON-RPC. No usage is reported for it.
        out.put_text(generic::H_METHOD, "POST")?;
        match s.binding {
            Binding::JsonRpc | Binding::Grpc => {
                out.put_text(generic::H_PATH, if base.is_empty() { "/" } else { base })?;
            }
            Binding::Rest => {
                let tail = named.and_then(|(ours, far)| task::tail_to_agent(&s.tail, ours, far));
                out.put_parts(
                    generic::H_PATH,
                    &[
                        base.trim_end_matches('/').as_bytes(),
                        b"/".as_slice(),
                        tail.as_deref()
                            .unwrap_or(s.tail.as_str())
                            .trim_start_matches('/')
                            .as_bytes(),
                    ],
                )?;
            }
        }
        out.put_pair(generic::PAIR, "accept", b"application/json")?;
        out.put_pair(generic::PAIR, "content-type", b"application/json")?;
        if let Some(version) = wire_version {
            out.put_pair(generic::PAIR, "a2a-version", version)?;
        }
        out.put(tag::UP_BODY, mirror)?;
        return Ok(());
    }
    match s.binding {
        Binding::JsonRpc | Binding::Grpc => {
            out.put_text(generic::H_METHOD, "POST")?;
            out.put_text(generic::H_PATH, if base.is_empty() { "/" } else { base })?;
        }
        // The agent's base joined to the request's tail with exactly one `/` between, written in place.
        Binding::Rest => {
            let tail = named.and_then(|(ours, far)| task::tail_to_agent(&s.tail, ours, far));
            out.put_text(generic::H_METHOD, s.http_method)?;
            out.put_parts(
                generic::H_PATH,
                &[
                    base.trim_end_matches('/').as_bytes(),
                    b"/".as_slice(),
                    tail.as_deref()
                        .unwrap_or(s.tail.as_str())
                        .trim_start_matches('/')
                        .as_bytes(),
                ],
            )?;
        }
    }
    let accept = if s.op.streams() {
        "text/event-stream"
    } else {
        "application/json"
    };
    out.put_pair(generic::PAIR, "accept", accept.as_bytes())?;
    if !body.is_empty() {
        out.put_pair(generic::PAIR, "content-type", b"application/json")?;
    }
    if let Some(version) = wire_version {
        out.put_pair(generic::PAIR, "a2a-version", version)?;
    }
    if let Some(extensions) = &s.extensions {
        out.put_pair(generic::PAIR, "a2a-extensions", extensions)?;
    }
    out.put(tag::UP_BODY, body)?;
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
fn project<'r, W: Writer>(
    flags: u32,
    s: &Call,
    body: &[u8],
    read: impl Fn() -> &'r Result<Value, Unread>,
    out: &mut W,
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
    out.put(generic::CONVERSATION, &p.conversation)?;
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
fn put_facts<W: Writer>(
    total_chars: u64,
    stream: bool,
    content: ContentFacts,
    out: &mut W,
) -> Result<(), Fail> {
    out.put_fact(fact::PJ_TOTAL_CHARS, total_chars)?;
    out.put_fact(fact::PJ_STREAM, u64::from(stream))?;
    // The params as JSON text, read back whole by `projection::rewritten`: the conversation is lossless.
    out.put_fact(fact::PJ_TEXT_COMPLETE, 1)?;
    content.project(out)
}

/// The projection's `tool_count`, the PROJECT_FIELD this plane declares (D_PROJECT_KEY): stated in a `request`
/// answer under RQ_PROJECT only. Core takes a PROJECT_FIELD in no other answer (a `rewrite` answer stating one is
/// a plane fault), so the rewrite paths re-state the facts without it.
fn put_tool_count<W: Writer>(tools: u64, out: &mut W) -> Result<(), Fail> {
    out.put_pair(
        busbar_plugin_abi::plane::tag::PROJECT_FIELD,
        crate::content::TOOL_COUNT_KEY,
        tools.to_string().as_bytes(),
    )?;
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

/// After core has released an HTTP window, it reports an output refusal as P_ERROR; an agent reply that broke
/// off after the caller's stream began arrives the same way (R_NO_ROUTE) and is an InvalidAgentResponse.
fn stream_failure(s: &Call, bytes: &[u8]) -> RpcFail {
    if let Some((head, text)) = Records::new(bytes)
        .flatten()
        .find(|rec| rec.tag == tag::REFUSAL)
        .and_then(|rec| rec.pod_tail::<RefusalRec>().ok())
    {
        let status = u16::try_from(head.status).unwrap_or(503).clamp(400, 599);
        let text = String::from_utf8_lossy(text);
        if s.screen_output
            && s.op.streams()
            && matches!(
                head.code,
                refused::R_POLICY | busbar_plugin_abi::fail::failed::F_UNAVAILABLE
            )
        {
            return RpcFail::unsupported_operation(status, text);
        }
        if head.code == refused::R_NO_ROUTE {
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
    for rec in Records::new(bytes).flatten() {
        if rec.tag == tag::REFUSAL {
            if let Ok((head, _)) = rec.pod_tail::<RefusalRec>() {
                code.get_or_insert(head.code);
            }
        } else if rec.tag == generic::FACT
            && rec
                .pod::<FactRec>()
                .is_ok_and(|f| f.key == fact::FACT_UNSENT)
        {
            unsent = true;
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
fn reject<W: Writer>(h: &Host, s: &mut Call, bytes: &[u8], out: &mut W) -> Result<(), Fail> {
    const REJECTED: &str = "rejected";
    let (status, text) = refusal_of(bytes);
    let fail = RpcFail::refused(status, &text);
    let (Some(agent), Some(id)) = (s.agent.clone(), s.ids.as_ref().map(|ids| ids.ours.clone()))
    else {
        return s.refuse(out, &fail);
    };
    handle(out, &id)?;
    let (key_len, record) =
        task::record_stamped(&id, &agent, Some(REJECTED), "", Some(h.now_s()), Some(&id));
    store(
        out,
        task::record_flags(Some(REJECTED)),
        key_len,
        task::ttl_for(Some(REJECTED)),
        &record,
    )?;
    chain(h, out, &id, None, REJECTED, "", &agent)?;
    out.put_fact_text(crate::content::TASK_ID, &id)?;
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
fn answer_unreached<W: Writer>(s: &mut Call, state: &str, out: &mut W) -> Result<(), Fail> {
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
    out.put_pod(
        tag::RESPOND,
        &plane::Respond {
            status: 200,
            flags: 0,
        },
    )?;
    out.put_pair(generic::PAIR, "content-type", b"application/grpc")?;
    grpc_message(out, &message)?;
    out.put(tag::TRAILERS, &[])?;
    out.put_pair(generic::PAIR, "grpc-status", b"0")?;
    out.put(tag::END, &[])?;
    Ok(())
}

/// The agent's answer, piece by piece (IF 8.6 attempt rule).
fn from_upstream<W: Writer>(
    h: &Host,
    s: &mut Call,
    flags: u32,
    bytes: &[u8],
    out: &mut W,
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
fn translated<W: Writer>(
    h: &Host,
    s: &mut Call,
    flags: u32,
    bytes: &[u8],
    out: &mut W,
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
                out.put(tag::END, &[])?;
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
                head_ok(s, status, "application/json", out)?;
                commit(&mut s.held_head, &mut s.responded, out)?;
                out.put(tag::BODY, &body)?;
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
                    let mut event = Vec::with_capacity(body.len() + 8);
                    event.extend_from_slice(b"data: ");
                    event.extend_from_slice(&body);
                    event.extend_from_slice(b"\n\n");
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
fn head_ok<W: Writer>(
    s: &mut Call,
    status: u16,
    content_type: &str,
    out: &mut W,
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
fn relayed<W: Writer>(
    h: &Host,
    s: &mut Call,
    flags: u32,
    bytes: &[u8],
    out: &mut W,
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
                        out.put(tag::END, &[])?;
                        s.grpc_ended = true;
                        return report_usage(s, out);
                    }
                }
            } else if !s.grpc_pending.is_empty() {
                let fail = RpcFail::refused(500, "the agent ended an incomplete event");
                if s.screen_output {
                    state_error(out, &fail)?;
                }
                grpc::trailers(out, &fail)?;
                out.put(tag::END, &[])?;
                s.grpc_ended = true;
            }
            if !s.grpc_ended {
                out.put(tag::TRAILERS, &[])?;
                out.put_pair(generic::PAIR, "grpc-status", b"0")?;
            }
        }
        if !s.grpc_ended {
            commit(&mut s.held_head, &mut s.responded, out)?;
            relay_withheld(h, s, out, &mut seen)?;
            out.put(tag::END, &[])?;
            s.grpc_ended = s.binding == Binding::Grpc;
        }

        report_usage(s, out)?;
        if !s.op.streams() {
            s.delivered_state = seen.state;
            record_task(h, s, out, seen, None)?;
        }
    }
    Ok(())
}

/// Relay complete events as space fills. False means one unit exceeds the wire limit.
fn relay_body<W: Writer>(
    h: &Host,
    s: &mut Call,
    mut bytes: &[u8],
    limit: usize,
    out: &mut W,
) -> Result<bool, Fail> {
    if s.binding != Binding::Grpc && s.ids.is_none() {
        commit(&mut s.held_head, &mut s.responded, out)?;
        out.put(tag::BODY, bytes)?;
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
                grpc_events(h, s, out)?;
                if s.grpc_ended {
                    break;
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

/// The exchange's bytes as LEDGER rows: what grew since the last statement (core sums the rows per request).
fn report_usage<W: Writer>(s: &mut Call, out: &mut W) -> Result<(), Fail> {
    s.stated_sent.put(out, CLASS_REQUEST_BYTES, s.sent_bytes)?;
    s.stated_received
        .put(out, CLASS_RESPONSE_BYTES, s.received_bytes)?;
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
fn record_task<W: Writer>(
    h: &Host,
    s: &mut Call,
    out: &mut W,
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
    let moved = ended
        .or(seen.state)
        .filter(|state| task::moves(s.held_state, state));
    let state = moved.or(s.held_state);
    let seen_context = seen
        .context
        .as_deref()
        .filter(|context| !context.is_empty() && seen.id.as_deref() == Some(far))
        .map(|context| if context == far { id } else { context });
    if !fresh && moved.is_none() {
        if let (Some(context), Some(previous)) = (seen_context, s.context_basis.as_deref()) {
            let (key_len, record) =
                task::record_stamped(id, agent, state, far, s.held_at, Some(context));
            handle(out, id)?;
            let check = s.context_check.wrapping_add(1);
            commit_context(out, check, key_len, previous, &record)?;
            s.context_check = check;
            s.pending_context = Some(context.to_owned());
            s.context_basis = None;
        } else if !s.op.streams() {
            handle(out, id)?;
        }
        return Ok(());
    }
    handle(out, id)?;
    let context = s.held_context.as_deref().or(seen_context);
    let at = Some(h.now_s());
    let (key_len, record) = task::record_stamped(id, agent, state, far, at, context);
    store(
        out,
        task::record_flags(state),
        key_len,
        task::ttl_for(state),
        &record,
    )?;
    s.context_basis =
        (context.is_none() && !state.is_some_and(task::is_terminal)).then_some(record);
    // An acknowledgement for an earlier row must not change the new state snapshot.
    s.pending_context = None;
    s.held_at = at;
    if fresh {
        out.put_fact_text(crate::content::TASK_ID, id)?;
        // The agent accepted a fresh task: the session's one task, one LEDGER row of 1, stated once. The mark moves
        // as the row is written, not with `recorded` below: an answer that fills after the row (core keeps
        // what it took) must not lead to a second row.
        if !s.task_stated {
            crate::ledger::put(out, CLASS_TASKS, 1)?;
            s.task_stated = true;
        }
    }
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
    s.recorded |= fresh;
    Ok(())
}

/// Attach the first context only if core still holds the exact active row this call observed.
fn commit_context<W: Writer>(
    out: &mut W,
    check: u32,
    key_len: usize,
    previous: &[u8],
    record: &[u8],
) -> Result<(), Fail> {
    let key_len = u32::try_from(key_len).map_err(|_| Fail::unsupported())?;
    let mut ops = Reply::new();
    ops.put_pod_tail(
        generic::REC_PRED,
        &RecPredRec {
            flags: record_commit::PRED_EQUALS | record_commit::REC_CALLER,
            key_len,
        },
        previous,
    )?;
    ops.put_pod_tail(
        generic::REC_PUT,
        &RecPutRec {
            flags: record_commit::REC_CALLER,
            key_len,
            ttl_s: 0,
        },
        record,
    )?;
    out.put_pod_tail(
        tag::COMMIT,
        &plane::CommitRec { check, _r: 0 },
        ops.as_bytes(),
    )?;
    Ok(())
}

/// Record one delivered event's evidence, still under the agent's id. Only this call's selected task can move.
fn record_event<W: Writer>(
    h: &Host,
    s: &mut Call,
    out: &mut W,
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
    if state.is_some() && state == s.held_state {
        s.delivered_state = state;
    }
    Ok(())
}

/// One entry of task `id`'s event chain: it moved `from` (None = first sight) to `state`.
fn chain<W: Writer>(
    h: &Host,
    out: &mut W,
    id: &str,
    from: Option<&str>,
    state: &str,
    context: &str,
    agent: &str,
) -> Result<(), Fail> {
    let mut entry = task::chain_key(id).into_bytes();
    let key_len = entry.len();
    entry.extend_from_slice(&task::event_entry(
        h.now_s(),
        task::event_kind(from, state),
        context,
        agent,
        state,
    ));
    store(out, plane::LK_CALLER | plane::LK_CHAIN, key_len, 0, &entry)
}

/// Finish a broken response with a refusal before commitment, or an error on the existing
/// stream after commitment. Discard unfinished data and close an active submission's task.
fn end_broken<W: Writer>(h: &Host, s: &mut Call, fail: &RpcFail, out: &mut W) -> Result<(), Fail> {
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
        out.put(tag::BODY, &event)?;
    }
    out.put(tag::END, &[])?;
    report_usage(s, out)?;
    let ended = s.op.creates_task().then_some("failed");
    record_task(h, s, out, task::Seen::default(), ended)
}

/// Relay every whole event of the agent's stream held so far, each under busbar's task id
/// ([`task::event_to_caller`]); what follows them waits for more, and is searched for its end only from where the
/// last search stopped.
fn relay_events<W: Writer>(h: &Host, s: &mut Call, out: &mut W) -> Result<(), Fail> {
    let mut done = 0;
    let mut searched = s.withheld_searched;
    while let Some(len) = event_len(&s.withheld[done..], searched) {
        let Some(ids) = s.ids.as_mut() else {
            break;
        };
        commit(&mut s.held_head, &mut s.responded, out)?;
        let mut seen = task::Seen::default();
        let event = task::event_to_caller(&s.withheld[done..done + len], ids, Some(&mut seen));
        out.put(tag::BODY, &event)?;
        record_event(h, s, out, seen)?;
        done += len;
        searched = 0;
    }
    s.withheld.drain(..done);
    s.withheld_searched = s.withheld.len();
    Ok(())
}

/// At the answer's end, what was held back of it, under busbar's task id: a whole JSON answer, or a stream's last
/// event that no blank line ended.
fn relay_withheld<W: Writer>(
    h: &Host,
    s: &mut Call,
    out: &mut W,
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
    out.put(tag::BODY, &relayed)?;
    if streams {
        record_event(h, s, out, std::mem::take(seen))?;
    }
    Ok(())
}

/// HANDLE: the task id this session acts on, the anonymous caller's caller reference (core keys its
/// records by it; nothing for a verified caller). The IF bounds it at 1..=128 bytes: a longer id an
/// agent named is stated as none, so an anonymous caller keeps no record of it.
fn handle<W: Writer>(out: &mut W, id: &str) -> Result<(), Fail> {
    if (1..=128).contains(&id.len()) {
        out.put_text(tag::HANDLE, id)?;
    }
    Ok(())
}

/// One STORE in the caller's scope: `tail` is the key (its first `key_len` bytes) then the value.
fn store<W: Writer>(
    out: &mut W,
    flags: u32,
    key_len: usize,
    ttl_s: u64,
    tail: &[u8],
) -> Result<(), Fail> {
    out.put_pod_tail(
        tag::STORE,
        &StoreRec {
            flags,
            key_len: u32::try_from(key_len).map_err(|_| Fail::unsupported())?,
            ttl_s,
        },
        tail,
    )?;
    Ok(())
}

impl A2a {
    fn lookup_task<W: Writer>(
        &self,
        op: Op,
        task: &str,
        out: &mut W,
    ) -> Result<Option<push::Lookup>, Fail> {
        let lookup = (op == Op::PushSet).then(|| self.push_lookups.begin(task));
        handle(out, task)?;
        out.put_pod_tail(
            tag::LOOKUP,
            &LookupRec {
                flags: plane::LK_CALLER,
                limit: 1,
            },
            task::record_key(task).as_bytes(),
        )?;
        Ok(lookup)
    }

    /// Core's answers: lookup hits, entitlement answers, the trust book's word, or its refusal after the walk gave
    /// up. `sha256` hashes a card a verified signature lets be sighted. `push_nonce` supplies entropy for an
    /// admitted push registration that needs a token.
    fn core_answer<W: Writer>(
        &self,
        s: &mut Call,
        flags: u32,
        bytes: &[u8],
        out: &mut W,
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
        for rec in Records::new(bytes).flatten() {
            match rec.tag {
                tag::LOOKUP_HIT => {
                    if let Ok((head, tail)) = rec.pod_tail::<LookupHit>() {
                        // `<agent>\n<state>\n<agent's task id>` (`task::record`).
                        let held = usize::try_from(head.key_len)
                            .ok()
                            .and_then(|n| tail.get(n..))
                            .and_then(task::held);
                        if let Some(held) = held {
                            // A conditional put must compare the original bytes, including legacy state spellings.
                            s.context_basis = (s.stage == Stage::Looking
                                && held.context.is_none()
                                && !held.state.is_some_and(task::is_terminal)
                                && s.task.as_deref().is_some_and(|id| {
                                    tail.get(..head.key_len as usize)
                                        == Some(task::record_key(id).as_bytes())
                                }))
                            .then(|| tail.to_vec());
                            s.held_state = held.state;
                            s.held_at = held.at;
                            s.held_context.clone_from(&held.context);
                            hit = Some(held);
                        }
                    }
                }
                tag::COMMITTED if flags & plane::P_COMMITTED != 0 => {
                    if let Ok(answer) = rec.pod::<plane::CommittedRec>() {
                        if answer.check == s.context_check {
                            let proposed = s.pending_context.take();
                            if answer.outcome == record_commit::APPLIED && proposed.is_some() {
                                s.held_context = proposed;
                            }
                        }
                    }
                }
                tag::ENTITLE_ANS => {
                    if let Ok(ans) = rec.pod::<EntitleAns>() {
                        granted = Some(ans.granted == 1);
                        answered.push((ans.check, ans.granted == 1));
                    }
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
                        && (held.far.is_some()
                            || (s.v1
                                && s.op == Op::Subscribe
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
                    return self.push_judged(s, verdict, out, push_nonce);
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
    fn list_grpc<W: Writer>(&self, s: &mut Call, body: &[u8], out: &mut W) -> Result<(), Fail> {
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
    fn list_entitle<W: Writer>(
        &self,
        s: &mut Call,
        query: Result<list::Query, RpcFail>,
        out: &mut W,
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
fn list_granted<W: Writer>(s: &mut Call, granted: bool, out: &mut W) -> Result<(), Fail> {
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
fn list_answer<W: Writer>(s: &mut Call, bytes: &[u8], out: &mut W) -> Result<(), Fail> {
    let (held, tasks) = list::held(bytes, s.agent.as_deref().unwrap_or_default());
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
    out.put_pod(
        tag::RESPOND,
        &plane::Respond {
            status: 200,
            flags: 0,
        },
    )?;
    out.put_pair(generic::PAIR, "content-type", b"application/grpc")?;
    grpc_message(out, &body)?;
    out.put(tag::TRAILERS, &[])?;
    out.put_pair(generic::PAIR, "grpc-status", b"0")?;
    out.put(tag::END, &[])?;
    Ok(())
}

/// Refuse a `ListTasks`: one rejected `a2a.list_tasks` row before the answer (docs/a2a.md "ListTasks", "Audit").
fn refuse_list<W: Writer>(s: &mut Call, out: &mut W, fail: &RpcFail) -> Result<(), Fail> {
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
    /// ([`push::inbound`]).
    fn push_in<W: Writer>(
        &self,
        h: &Host,
        req: &PlaneReq<'_>,
        body: &[u8],
        out: &mut W,
    ) -> Result<Call, Fail> {
        let token = req
            .headers
            .get()
            .iter()
            .find(|pair| pair.name.get().eq_ignore_ascii_case(push::TOKEN_FIELD))
            .map(|pair| pair.value.get());
        let mut call = Call {
            binding: Binding::Rest,
            screen_output: req.flags & plane::RQ_OUTPUT != 0,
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
            h.mono_ns(),
            h.now_s(),
        ) {
            push::Inbound::Refused {
                status,
                text,
                retry_after,
            } => {
                if status == 401 {
                    // Operator-visible and label-free: the count is all that is stated, never the token or a hash.
                    out.put_metric(
                        push::REFUSED_METRIC,
                        busbar_plugin_abi::records::metric::MX_ADD,
                        1.0,
                        &[],
                    )?;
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
    fn push_targeted<W: Writer>(
        &self,
        s: &mut Call,
        bytes: &[u8],
        out: &mut W,
    ) -> Result<(), Fail> {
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
    fn push_refused<W: Writer>(&self, s: &mut Call, out: &mut W) -> Result<(), Fail> {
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
    fn push_held<W: Writer>(&self, s: &mut Call, out: &mut W) -> Result<(), Fail> {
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
    fn push_judged<W: Writer>(
        &self,
        s: &mut Call,
        verdict: u32,
        out: &mut W,
        push_nonce: impl FnOnce() -> Result<[u8; push::NONCE_LEN], CryptoErr>,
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
            return self.push_minted(s, None, out);
        }
        let Ok(secret) = push_nonce() else {
            let fail = RpcFail::refused(503, "the push notification token could not be minted");
            return s.refuse(out, &fail);
        };
        self.push_minted(s, Some(secret), out)
    }

    /// PushNotificationNotSupported for a push-config verb when busbar's published card says
    /// `pushNotifications: false` (its `public_url` is not `https`, so it has no callback to register).
    pub(crate) fn push_unsupported(&self, op: Op) -> Option<RpcFail> {
        (op.is_push_config() && self.card.as_ref().is_some_and(|c| c.callback.is_none())).then(
            || {
                RpcFail::push_not_supported(
                    "this gateway's agent card says pushNotifications is false: no push notification config \
                     is held; set public_url to an https address to serve them",
                )
            },
        )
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
    fn push_minted<W: Writer>(
        &self,
        s: &mut Call,
        secret: Option<[u8; push::NONCE_LEN]>,
        out: &mut W,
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
            s.v1,
            s.held_state,
            s.held_context.as_deref(),
        );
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
        let mirror = leg::mirror(Leg::new(binding, s.v1), &far, at, &token)?.body;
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
fn mirror_piece<W: Writer>(s: &mut Call, flags: u32, out: &mut W) -> Result<(), Fail> {
    if flags & (plane::P_END | plane::P_ERROR) != 0 {
        return finish_set(s, out);
    }
    if !s.responded && flags & plane::P_HEAD != 0 {
        return set_answer(s, out);
    }
    Ok(())
}

/// The mirror ended or was skipped, so another set or a delete may proceed.
fn finish_set<W: Writer>(s: &mut Call, out: &mut W) -> Result<(), Fail> {
    drop(s.push_reservation.take());
    if s.responded {
        return Ok(());
    }
    set_answer(s, out)
}

/// A set is answered: the caller's config (its id and url, never its credential), in its version and binding.
fn set_answer<W: Writer>(s: &mut Call, out: &mut W) -> Result<(), Fail> {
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
fn push_reply<W: Writer>(s: &mut Call, out: &mut W, answer: &push::Answer<'_>) -> Result<(), Fail> {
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
    out.put_pod(
        tag::RESPOND,
        &plane::Respond {
            status: 200,
            flags: 0,
        },
    )?;
    out.put_pair(generic::PAIR, "content-type", b"application/grpc")?;
    grpc_message(out, &message)?;
    out.put(tag::TRAILERS, &[])?;
    out.put_pair(generic::PAIR, "grpc-status", b"0")?;
    out.put(tag::END, &[])?;
    Ok(())
}

/// The caller may reach the agent `s` names (its grant, or its record of the task). A push callback is checked
/// for HTTPS before core judges it and its URL and credential stay with Busbar (C-A2A-PUSH-URL). Any other call
/// first asks the trust book whether the agent's card serves (TRUST_SERVES, the card at its last sighting).
fn admit<W: Writer>(s: &mut Call, out: &mut W) -> Result<(), Fail> {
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
fn serves<W: Writer>(out: &mut W, agent: &str, check: u32) -> Result<(), Fail> {
    let mut tail = Reply::new();
    tail.put_text(tag::TR_PARTY, agent)?;
    tail.put_pair(tag::TR_ITEM, connect::ITEM, &[])?;
    out.put_pod_tail(
        tag::TRUST,
        &TrustRec {
            check,
            op: plane::TRUST_SERVES,
        },
        tail.as_bytes(),
    )?;
    Ok(())
}

/// SIGHT: the agent offered its card with this digest. What it means is the book's (a digest that drifted from
/// the approval quarantines the agent); the plane only reports it.
fn sight<W: Writer>(out: &mut W, agent: &str, digest: &[u8; 32]) -> Result<(), Fail> {
    let mut tail = Reply::new();
    tail.put_text(tag::TR_PARTY, agent)?;
    tail.put(tag::TR_CATALOG, digest)?;
    tail.put_pair(tag::TR_ITEM, connect::ITEM, digest)?;
    out.put_pod_tail(tag::SIGHT, &SightRec { flags: 0, _r: 0 }, tail.as_bytes())?;
    Ok(())
}

/// The verdict of core's TRUST_ANS under `check` in `bytes`.
fn trust_verdict(bytes: &[u8], check: u32) -> Option<u32> {
    Records::new(bytes)
        .flatten()
        .filter(|rec| rec.tag == tag::TRUST_ANS)
        .filter_map(|rec| rec.pod_tail::<TrustAns>().ok())
        .find(|(ans, _)| ans.check == check)
        .map(|(ans, _)| ans.verdict)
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
fn not_serving<W: Writer>(
    s: &mut Call,
    out: &mut W,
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
fn unreachable<W: Writer>(s: &mut Call, out: &mut W, fail: &RpcFail) -> Result<(), Fail> {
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
fn failed_look<W: Writer>(s: &mut Call, out: &mut W, why: &str) -> Result<(), Fail> {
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
    fn cached_legs(&self, now: u64) -> Option<u64> {
        let card = self
            .verified
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let age = now.checked_sub(card.at)?;
        (card.at != 0 && age < self.reverify_ns).then_some(card.legs)
    }

    /// Record the timestamp and interfaces from the newest look. A zero clock reading, an older
    /// completion, or a second completion at the same reading leaves the published card intact.
    fn passed(&self, now: u64, legs: u64) {
        let mut card = self
            .verified
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if now > card.at {
            *card = crate::VerifiedCard { at: now, legs };
        }
    }
}

impl A2a {
    /// The book serves the agent's card: FORWARD pinned to the agent. When the card is due a look, exchange 0 is
    /// the look and the call follows it.
    fn go<W: Writer>(&self, s: &mut Call, out: &mut W) -> Result<(), Fail> {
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
        // Prepare the upstream body before admitting the call or initiating a card fetch.
        s.upstream_body = match s.prepare_body(&s.body, None) {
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
            agent.cached_legs(s.now_ns)
        };
        if let Some(legs) = cached {
            if let Err(fail) = s.take_leg(legs) {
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
    fn look_upstream<W: Writer>(
        &self,
        s: &mut Call,
        flags: u32,
        bytes: &[u8],
        out: &mut W,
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
    fn look_fetched<W: Writer>(
        &self,
        s: &mut Call,
        flags: u32,
        bytes: &[u8],
        out: &mut W,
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
    fn sighted<W: Writer>(&self, s: &mut Call, out: &mut W, digest: &[u8; 32]) -> Result<(), Fail> {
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
                registered.passed(s.now_ns, look.legs);
            }
            return Ok(());
        }
        serves(out, agent, CHECK_RESIGHTED)?;
        look.step = Step::Resighted;
        Ok(())
    }

    /// Core's answers to a look: the verdict on the card's signature, then (a call) the book's word on the card
    /// just sighted. Only DISTRUST_NONE sends the call, on [`CALL_EXCHANGE`].
    fn look_answer<W: Writer>(
        &self,
        s: &mut Call,
        bytes: &[u8],
        out: &mut W,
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
                let word = s.look.as_ref().map_or(0, |look| look.legs);
                if let Some(agent) = s.agent.as_deref().and_then(|name| self.agents.get(name)) {
                    agent.passed(s.now_ns, word);
                }
                if s.op == Op::Card {
                    return self.serve_card(s, out);
                }
                if let Err(fail) = s.take_leg(word) {
                    return unreachable(s, out, &fail);
                }
                if let Some(look) = s.look.as_mut() {
                    look.step = Step::Passed;
                }
                // Exchange 0 carried the card: the call goes out on its own exchange, over the agent's leg.
                let grpc = s.far.is_some_and(|far| far.binding == Binding::Grpc);
                out.put_pod(
                    tag::UP_NEW,
                    &UpNew {
                        exchange: CALL_EXCHANGE,
                        carrier: plane::CARRIER_DEFAULT,
                        outbound: plane::OUTBOUND_DEFAULT,
                        _r: 0,
                    },
                )?;
                // A gRPC leg names its protocol right after its opener: core picks the transport declaring it.
                if grpc {
                    out.put_text(tag::T_PROTOCOL, GRPC_PROTOCOL)?;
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
    fn serve_card<W: Writer>(&self, s: &mut Call, out: &mut W) -> Result<(), Fail> {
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
fn connect_piece<W: Writer>(
    h: &Host,
    s: &mut Call,
    flags: u32,
    bytes: &[u8],
    out: &mut W,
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
#[path = "tests/browser_line_tests.rs"]
mod browser_line_tests;

/// The grant the plane asks core about is its own declared kind (docs/a2a.md "What a caller can see and call": one
/// scope kind, `agent`), and every refusal it answers carries the HTTP status docs/a2a.md "The error vocabulary"
/// binds to it, on JSON-RPC as on HTTP+JSON, never a `200`. The plane is driven here with canned core answers.
#[cfg(test)]
mod grant_kind_tests {
    use busbar_plugin_abi::plane::{self, tag, EntitleAns, Respond, TrustAns};
    use busbar_plugin_abi::records::{Records, Reply, Writer};
    use sonic_rs::{JsonValueTrait, Value};

    use super::{grant, unexpected_push_nonce, unhashed, Call, Stage, CHECK_GATE};
    use crate::json::Unread;
    use crate::proto::{Binding, Op, RpcFail, CODE_REFUSED};
    use crate::route::KIND_AGENT;
    use crate::A2a;

    /// What the caller's call sends the agent.
    const BODY: &[u8] =
        br#"{"jsonrpc":"2.0","id":7,"method":"message/send","params":{"message":{"role":"user"}}}"#;

    /// docs/a2a.md "The error vocabulary", row by row: each error's JSON-RPC code and the HTTP status A2A
    /// section 5.4 binds to it.
    const VOCABULARY: [(i64, u16); 14] = [
        (-32001, 404),
        (-32002, 409),
        (-32003, 400),
        (-32004, 400),
        (-32005, 415),
        (-32006, 502),
        (-32007, 400),
        (-32008, 400),
        (-32009, 400),
        (-32600, 400),
        (-32601, 404),
        (-32602, 400),
        (-32603, 500),
        (-32700, 400),
    ];

    /// The plane with one registration, `billing`.
    fn a2a() -> A2a {
        let bag = br#"{"format": 2, "public_url": null, "agents": {"billing": {"pin": "cert_spki", "reverify_ttl": "5s"}}}"#;
        let s = crate::migrate::settle(bag).expect("the bag settles");
        A2a {
            agents: crate::registrations(&s.agents).expect("the registrations are read"),
            card: None,
            resource_metadata: None,
            converted: None,
            push_ca: None,
            push_lookups: Default::default(),
            push_budgets: Default::default(),
            push_installs: Default::default(),
        }
    }

    /// A `message/send` to `billing` on `binding`, waiting on core's ENTITLE answer.
    fn entitling(binding: Binding) -> Call {
        Call {
            binding,
            op: Op::Send,
            rpc_id: (binding == Binding::JsonRpc).then(|| "7".to_owned()),
            agent: Some("billing".to_owned()),
            body: BODY.to_vec(),
            stage: Stage::Entitling,
            ..Call::default()
        }
    }

    /// Core's ENTITLE_ANS for check 1.
    fn entitled(granted: u32) -> Vec<u8> {
        let mut r = Reply::new();
        r.put_pod(tag::ENTITLE_ANS, &EntitleAns { check: 1, granted })
            .expect("fits");
        r.as_bytes().to_vec()
    }

    /// The HTTP status the caller was answered with.
    fn status(out: &Reply) -> Option<u32> {
        Records::new(out.as_bytes())
            .flatten()
            .find(|r| r.tag == tag::RESPOND)
            .and_then(|r| r.pod::<Respond>().ok().map(|r| r.status))
    }

    /// The body the caller was answered with, read.
    fn body(out: &Reply) -> Value {
        let body = Records::new(out.as_bytes())
            .flatten()
            .find(|r| r.tag == tag::BODY)
            .expect("the caller is answered");
        sonic_rs::from_slice(body.body).expect("the body is JSON")
    }

    fn count(out: &Reply, wanted: u16) -> usize {
        Records::new(out.as_bytes())
            .flatten()
            .filter(|r| r.tag == wanted)
            .count()
    }

    /// The JSON-RPC error's `data[0]` (the `ErrorInfo`) member `name`.
    fn info(body: &Value, name: &str) -> Option<String> {
        body.get("error")
            .and_then(|e| e.get("data"))
            .and_then(|d| d.get(0))
            .and_then(|i| i.get(name))
            .and_then(|v| v.as_str().map(str::to_owned))
    }

    /// (a) The ENTITLE the plane states for an agent (`request` writes `grant(agent)` as its tail, verbatim) asks
    /// the kind the plane declares, `agent`: a kind core never heard of is refused for every caller, so no real
    /// grant would ever be judged.
    #[test]
    fn grant_kind_entitle_asks_the_declared_agent_kind() {
        assert_eq!(KIND_AGENT, "agent");
        assert_eq!(grant("billing"), "agent:billing");
        assert_eq!(grant("billing"), format!("{KIND_AGENT}:billing"));
    }

    /// (b) Core refuses the grant: the caller is answered 403 on JSON-RPC as on HTTP+JSON, the body the documented
    /// error naming the grant, and nothing is asked of the trust book or forwarded.
    #[test]
    fn grant_kind_refused_grant_is_403_with_the_documented_error() {
        let a2a = a2a();
        for binding in [Binding::JsonRpc, Binding::Rest] {
            let mut s = entitling(binding);
            let mut out = Reply::new();
            a2a.core_answer(
                &mut s,
                plane::P_ENTITLE,
                &entitled(0),
                &mut out,
                &unhashed,
                unexpected_push_nonce,
            )
            .expect("answered");
            assert_eq!(status(&out), Some(403), "{binding:?}");
            assert_eq!(s.stage, Stage::Answered, "{binding:?}");
            assert_eq!(count(&out, tag::TRUST), 0, "{binding:?}");
            assert_eq!(count(&out, tag::FORWARD), 0, "{binding:?}");
            let body = body(&out);
            let error = body.get("error").expect("an error member");
            let message = error
                .get("message")
                .and_then(|m| m.as_str().map(str::to_owned));
            assert!(
                message
                    .as_deref()
                    .is_some_and(|m| m.contains("agent:billing")),
                "{binding:?}: {message:?}"
            );
            match binding {
                Binding::JsonRpc => {
                    assert_eq!(body.get("jsonrpc").and_then(|v| v.as_str()), Some("2.0"));
                    assert_eq!(body.get("id").and_then(|v| v.as_i64()), Some(7));
                    assert_eq!(
                        error.get("code").and_then(|v| v.as_i64()),
                        Some(CODE_REFUSED)
                    );
                    assert_eq!(info(&body, "reason").as_deref(), Some("PERMISSION_DENIED"));
                    assert_eq!(info(&body, "domain").as_deref(), Some("a2a-protocol.org"));
                }
                _ => {
                    assert_eq!(error.get("code").and_then(|v| v.as_u64()), Some(403));
                    assert_eq!(
                        error.get("status").and_then(|v| v.as_str()),
                        Some("PERMISSION_DENIED")
                    );
                }
            }
        }
    }

    /// (c) Core grants it: the call goes on to the trust book (TRUST, nothing answered, nothing forwarded), and on
    /// the book's DISTRUST_NONE to FORWARD, as before.
    #[test]
    fn grant_kind_granted_call_goes_on_to_trust_then_forward() {
        let a2a = a2a();
        let mut s = entitling(Binding::JsonRpc);
        let mut out = Reply::new();
        a2a.core_answer(
            &mut s,
            plane::P_ENTITLE,
            &entitled(1),
            &mut out,
            &unhashed,
            unexpected_push_nonce,
        )
        .expect("answered");
        assert_eq!(status(&out), None, "a granted call is not answered here");
        assert_eq!(count(&out, tag::TRUST), 1);
        assert_eq!(count(&out, tag::FORWARD), 0);
        assert_eq!(s.stage, Stage::Trusting);

        let mut trust = Reply::new();
        trust
            .put_pod_tail(
                tag::TRUST_ANS,
                &TrustAns {
                    check: CHECK_GATE,
                    verdict: plane::DISTRUST_NONE,
                },
                &[],
            )
            .expect("fits");
        let mut out = Reply::new();
        a2a.core_answer(
            &mut s,
            plane::P_TRUST,
            trust.as_bytes(),
            &mut out,
            &unhashed,
            unexpected_push_nonce,
        )
        .expect("answered");
        assert_eq!(status(&out), None);
        assert_eq!(count(&out, tag::FORWARD), 1);
        assert_eq!(s.stage, Stage::Forwarded);
    }

    /// (d) Every refusal `Call::refuse` answers carries the status the error vocabulary binds to its code, on
    /// JSON-RPC as on HTTP+JSON; a refusal at a status (core's, or the plane's own) carries that status.
    #[test]
    fn grant_kind_every_refusal_carries_its_documented_status() {
        let documented = [
            RpcFail::parse_error("x"),
            RpcFail::unread(&Unread::TooDeep),
            RpcFail::invalid_request("x"),
            RpcFail::method_not_found("x"),
            RpcFail::invalid_params("x"),
            RpcFail::task_not_found("t"),
            RpcFail::push_not_supported("x"),
            RpcFail::extended_card_not_configured("x"),
            RpcFail::unsupported_operation(400, "x"),
        ];
        let at_status = [401, 403, 404, 429, 503].map(|http| RpcFail::refused(http, "x"));
        for fail in documented.iter().chain(at_status.iter()) {
            let expected = if fail.code == CODE_REFUSED {
                fail.http
            } else {
                VOCABULARY
                    .iter()
                    .find(|(code, _)| *code == fail.code)
                    .map(|(_, http)| *http)
                    .unwrap_or_else(|| panic!("{} is a row of the error vocabulary", fail.code))
            };
            for binding in [Binding::JsonRpc, Binding::Rest] {
                let mut s = Call {
                    binding,
                    rpc_id: (binding == Binding::JsonRpc).then(|| "7".to_owned()),
                    ..Call::default()
                };
                let mut out = Reply::new();
                s.refuse(&mut out, fail).expect("answered");
                assert_eq!(
                    status(&out),
                    Some(u32::from(expected)),
                    "{binding:?} {} ({})",
                    fail.code,
                    fail.reason
                );
                if binding == Binding::JsonRpc {
                    let body = body(&out);
                    let code = body
                        .get("error")
                        .and_then(|e| e.get("code"))
                        .and_then(|v| v.as_i64());
                    assert_eq!(code, Some(fail.code));
                }
            }
        }
    }
}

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
fn grpc_message<W: Writer>(out: &mut W, bytes: &[u8]) -> Result<(), Fail> {
    out.put(tag::BODY, &grpc::frame(bytes)).map_err(Fail::from)
}

/// End of the first blank SSE line, including its LF or CRLF terminator. Resume just
/// before the last search stopped so delimiters split across pieces are recognized.
pub(crate) fn event_len(bytes: &[u8], searched: usize) -> Option<usize> {
    let from = searched.saturating_sub(2);
    let tail = bytes.get(from..)?;
    for (i, byte) in tail.iter().enumerate() {
        if *byte == b'\n' {
            let rest = &tail[i + 1..];
            if rest.starts_with(b"\n") {
                return Some(from + i + 2);
            }
            if rest.starts_with(b"\r\n") {
                return Some(from + i + 3);
            }
        }
    }
    None
}

/// Relay every whole event the agent's stream holds so far as one gRPC message; what follows them waits for
/// more, and is searched for its end only from where the last search stopped.
fn grpc_events<W: Writer>(h: &Host, s: &mut Call, out: &mut W) -> Result<(), Fail> {
    let mut done = 0;
    let mut searched = s.grpc_searched;
    while let Some(len) = event_len(&s.grpc_pending[done..], searched) {
        let text = String::from_utf8_lossy(&s.grpc_pending[done..done + len]);
        done += len;
        searched = 0;
        // The event's data lines, joined by line breaks: one line is lent, not copied.
        let mut lines = text
            .lines()
            .filter_map(|line| line.strip_prefix("data:"))
            .map(str::trim_start);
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
                out.put(tag::END, &[])?;
                s.grpc_ended = true;
                break;
            }
        }
    }
    if s.grpc_ended {
        s.grpc_pending = Vec::new();
    } else {
        s.grpc_pending.drain(..done);
    }
    s.grpc_searched = s.grpc_pending.len();
    Ok(())
}

#[cfg(test)]
mod translated_tasks {
    use super::*;

    #[test]
    fn an_unversioned_grpc_caller_sets_the_composed_http_calls_version() {
        let mut call = Call {
            binding: Binding::Grpc,
            v1: true,
            op: Op::GetTask,
            body: br#"{"jsonrpc":"2.0","id":1,"method":"GetTask","params":{"id":"t"}}"#.to_vec(),
            ..Call::default()
        };
        let mut out = Reply::new();
        call.upstream_body = call.prepare_body(&call.body, None).expect("prepare");
        encode_call(&mut call, "/agent", &mut out, true).expect("encode");
        let versions: Vec<_> = Records::new(out.as_bytes())
            .flatten()
            .filter(|record| record.tag == generic::PAIR)
            .filter_map(|record| record.pair().ok())
            .filter(|(key, _)| key.eq_ignore_ascii_case("a2a-version"))
            .map(|(_, value)| value)
            .collect();
        assert_eq!(versions, [b"1.0".as_slice()]);
    }

    #[test]
    fn outbound_sends_keep_only_the_resolved_task_reference() {
        for (binding, v1, op, method, tail) in [
            (Binding::JsonRpc, false, Op::Send, "message/send", ""),
            (
                Binding::JsonRpc,
                true,
                Op::Stream,
                "SendStreamingMessage",
                "",
            ),
            (Binding::Rest, false, Op::Stream, "", "/v1/message:stream"),
            (Binding::Rest, true, Op::Send, "", "/message:send"),
            (Binding::Grpc, true, Op::Send, "SendMessage", ""),
        ] {
            for key in ["referenceTaskIds", "reference_task_ids"] {
                for held in [false, true] {
                    let mut message = serde_json::json!({
                        "messageId": "message-1",
                        "role": if v1 { "ROLE_USER" } else { "user" },
                        "parts": [{"text": "hello"}],
                    });
                    message[key] = serde_json::json!(["local-task", "another-task"]);
                    if held {
                        message["taskId"] = serde_json::json!("local-task");
                    }
                    let params = serde_json::json!({"message": message});
                    let request = if binding == Binding::Rest {
                        params
                    } else {
                        serde_json::json!({
                            "jsonrpc": "2.0", "id": 1, "method": method, "params": params,
                        })
                    };
                    let original = serde_json::to_vec(&request).expect("JSON");
                    for to in [
                        None,
                        Some(Leg::new(Binding::JsonRpc, false)),
                        Some(Leg::new(Binding::Rest, true)),
                        Some(Leg::new(Binding::Grpc, true)),
                    ] {
                        let ids = if held {
                            task::Ids::held("local-task".to_owned(), "agent-task".to_owned())
                        } else {
                            task::Ids::fresh("new-task".to_owned())
                        };
                        let mut call = Call {
                            binding,
                            v1,
                            op,
                            tail: tail.to_owned(),
                            rpc_id: Some("1".to_owned()),
                            body: original.clone(),
                            ids: Some(ids),
                            far: to,
                            ..Call::default()
                        };
                        let mut out = Reply::new();
                        call.upstream_body = call.prepare_body(&call.body, None).expect("prepare");
                        encode_call(&mut call, "", &mut out, true).expect("encode");
                        let field = |tag| {
                            Records::new(out.as_bytes())
                                .flatten()
                                .find(|record| record.tag == tag)
                                .expect("outbound record")
                        };
                        let wire = field(tag::UP_BODY).body;
                        let to = to.unwrap_or_else(|| call.relay());
                        let composed;
                        let outbound = if to.binding == Binding::Grpc {
                            let path = field(generic::H_PATH).text().expect("path");
                            composed = grpc::compose(path, wire).expect("gRPC request");
                            composed.as_slice()
                        } else {
                            wire
                        };
                        let sent: serde_json::Value =
                            serde_json::from_slice(outbound).expect("JSON");
                        let msg = if to.binding == Binding::Rest {
                            &sent["message"]
                        } else {
                            &sent["params"]["message"]
                        };
                        let refs = msg.get("referenceTaskIds").or_else(|| msg.get(key));
                        if held {
                            assert_eq!(refs, Some(&serde_json::json!(["agent-task"])));
                            assert_eq!(msg["taskId"], "agent-task");
                        } else {
                            assert!(refs.is_none_or(|refs| refs == &serde_json::json!([])));
                            assert!(msg.get("taskId").is_none());
                        }
                        assert_eq!(msg["parts"][0]["text"], "hello");
                        assert_eq!(call.body, original);
                    }
                }
            }
        }
    }

    #[test]
    fn encoding_a_resolved_task_uses_the_entire_agent_id() {
        for (method, suffix) in [
            ("GetTask", ""),
            ("CancelTask", ":cancel"),
            ("SubscribeToTask", ":subscribe"),
        ] {
            for (explicit, ours, far) in [
                (None, "local-task", "team/task"),
                (Some("direct-task"), "direct-task", "batch/direct"),
            ] {
                let mut request = serde_json::json!({
                    "jsonrpc": "2.0", "id": 1, "method": method,
                    "params": {"name": "tasks/local-task/child"}
                });
                if let Some(id) = explicit {
                    request["params"]["id"] = serde_json::json!(id);
                }
                let body = serde_json::to_vec(&request).expect("JSON");
                let parsed = proto::parse_rpc(&json::parse(&body).expect("request")).expect("task");
                assert_eq!(parsed.task.as_deref(), Some(ours));

                for leg in [
                    Leg::new(Binding::Rest, true),
                    Leg::new(Binding::JsonRpc, false),
                    Leg::new(Binding::Grpc, true),
                ] {
                    let mut call = Call {
                        binding: Binding::JsonRpc,
                        v1: true,
                        op: parsed.op,
                        rpc_id: Some("1".to_owned()),
                        body: body.clone(),
                        ids: Some(task::Ids::held(ours.to_owned(), far.to_owned())),
                        far: Some(leg),
                        ..Call::default()
                    };
                    let mut out = Reply::new();
                    call.upstream_body = call.prepare_body(&call.body, None).expect("prepare");
                    encode_call(&mut call, "", &mut out, true).expect("encode");
                    let field = |tag| {
                        Records::new(out.as_bytes())
                            .map(|record| record.expect("record"))
                            .find(|record| record.tag == tag)
                            .expect("field")
                    };
                    let path = field(generic::H_PATH).text().expect("path");
                    if leg.binding == Binding::Rest {
                        let encoded = far.replace('/', "%2F");
                        assert_eq!(path, format!("/tasks/{encoded}{suffix}"));
                        continue;
                    }
                    let body = field(tag::UP_BODY).body;
                    let composed;
                    let body = if leg.binding == Binding::Grpc {
                        composed = grpc::compose(path, body).expect("gRPC request");
                        composed.as_slice()
                    } else {
                        body
                    };
                    let sent: serde_json::Value = serde_json::from_slice(body).expect("JSON");
                    assert_eq!(sent["params"]["id"], far);
                    assert!(sent["params"].get("name").is_none());
                }
            }
        }
    }
}

#[cfg(test)]
mod grpc_conformance {
    use super::*;
    use busbar_plugin_abi::host::HostFns;
    use busbar_plugin_abi::records::Reply;

    static HOST: Host = Host::new(
        0,
        HostFns {
            now: None,
            mono: None,
            random: None,
            crypto: None,
            log: None,
            log_level: None,
            grow: None,
            deployment: None,
            service: None,
        },
    );

    /// A fresh task's one LEDGER row (`tasks` 1) is stated once even when the answer carrying it fills
    /// partway after it (core keeps the rows it took): the next answer for the task states no second row, so
    /// the session bills one task.
    #[test]
    fn a_fresh_task_row_a_partly_filled_answer_carried_is_not_stated_again() {
        use busbar_plugin_abi::records::Fixed;
        let fresh = || Call {
            op: Op::Send,
            agent: Some("vendor".into()),
            ids: Some(task::Ids {
                ours: "task-ours".into(),
                far: Some("task-far".into()),
            }),
            ..Call::default()
        };
        let seen = || task::Seen {
            id: Some("task-far".into()),
            context: None,
            state: Some("working"),
        };
        let tasks = |records: &[u8]| -> u64 {
            Records::new(records)
                .flatten()
                .filter(|r| r.tag == crate::ledger::LEDGER)
                .filter_map(|r| crate::ledger::row(r.body))
                .filter(|(thing, _)| *thing == CLASS_TASKS)
                .map(|(_, n)| n)
                .sum()
        };
        // The whole answer, and the room up to the end of its task row: a later record does not fit.
        let mut whole = Reply::new();
        record_task(&HOST, &mut fresh(), &mut whole, seen(), None).expect("record");
        assert_eq!(tasks(whole.as_bytes()), 1);
        let mut upto = Reply::new();
        let mut later = false;
        for rec in Records::new(whole.as_bytes()).flatten() {
            if later {
                break;
            }
            upto.put(rec.tag, rec.body).expect("room");
            later = rec.tag == crate::ledger::LEDGER;
        }
        assert!(
            upto.as_bytes().len() < whole.as_bytes().len(),
            "a record follows the task row"
        );

        let mut call = fresh();
        let mut room = vec![0u8; upto.as_bytes().len()];
        let mut partial = Fixed::new(&mut room);
        assert!(record_task(&HOST, &mut call, &mut partial, seen(), None).is_err());
        let taken = partial.len();
        let mut next = Reply::new();
        record_task(&HOST, &mut call, &mut next, seen(), None).expect("record");
        assert_eq!(
            tasks(&room[..taken]) + tasks(next.as_bytes()),
            1,
            "one task, stated once"
        );
    }

    #[test]
    fn a_first_context_compares_the_observed_active_row_before_adopting_it() {
        let a2a = super::trust_gate_tests::a2a("cert_spki", "0s");
        let key = "task/public";
        for (stored, at) in [
            ("TASK_STATE_WORKING", None),
            ("working\x1f41\x1f", Some(41)),
        ] {
            for (op, outcome) in [
                (Op::GetTask, record_commit::APPLIED),
                (Op::Subscribe, record_commit::CONFLICT),
            ] {
                let previous = format!("{key}vendor\n{stored}\nfar");
                let mut call = Call {
                    op,
                    stage: Stage::Looking,
                    task: Some("public".into()),
                    ..Call::default()
                };
                let mut lookup = Reply::new();
                lookup
                    .put_pod_tail(
                        tag::LOOKUP_HIT,
                        &LookupHit {
                            lookup: 0,
                            key_len: key.len() as u32,
                        },
                        previous.as_bytes(),
                    )
                    .expect("lookup");
                a2a.core_answer(
                    &mut call,
                    plane::P_LOOKUP,
                    lookup.as_bytes(),
                    &mut Reply::new(),
                    &unhashed,
                    unexpected_push_nonce,
                )
                .expect("lookup answer");

                let observation = |id: Option<&str>| task::Seen {
                    id: id.map(str::to_owned),
                    context: Some("chat".into()),
                    state: Some("working"),
                };
                let observe = |call: &mut Call, id| {
                    let mut out = Reply::new();
                    record_task(&HOST, call, &mut out, observation(id), None).expect("observe");
                    assert!(
                        !Records::new(out.as_bytes())
                            .flatten()
                            .any(|r| r.tag == tag::STORE),
                        "no transition or unconditional write"
                    );
                    out
                };
                for id in [None, Some("another")] {
                    let out = observe(&mut call, id);
                    assert!(!Records::new(out.as_bytes())
                        .flatten()
                        .any(|r| r.tag == tag::COMMIT));
                }
                let out = observe(&mut call, Some("far"));
                let mut commits = Records::new(out.as_bytes())
                    .flatten()
                    .filter(|r| r.tag == tag::COMMIT);
                let (commit, ops) = commits
                    .next()
                    .expect("conditional update")
                    .pod_tail::<plane::CommitRec>()
                    .expect("commit header");
                assert!(commits.next().is_none());
                let mut ops = Records::new(ops).map(|op| op.expect("commit record"));
                let pred = ops.next().expect("one predicate");
                assert_eq!(pred.tag, generic::REC_PRED);
                let (pred, expected) = pred.pod_tail::<RecPredRec>().expect("predicate");
                assert_eq!(
                    pred.flags,
                    record_commit::PRED_EQUALS | record_commit::REC_CALLER
                );
                assert_eq!(pred.key_len as usize, key.len());
                assert_eq!(
                    expected,
                    previous.as_bytes(),
                    "compare the exact lookup bytes"
                );
                let put = ops.next().expect("one put");
                assert_eq!(put.tag, generic::REC_PUT);
                let (put, replacement) = put.pod_tail::<RecPutRec>().expect("put");
                assert_eq!(
                    (put.flags, put.ttl_s, put.key_len),
                    (record_commit::REC_CALLER, 0, pred.key_len)
                );
                let (target, replacement) = replacement.split_at(put.key_len as usize);
                assert_eq!(target, key.as_bytes());
                let held = task::held(replacement).expect("new row");
                assert_eq!(
                    (
                        held.at,
                        held.state,
                        held.context.as_deref(),
                        held.far.as_deref()
                    ),
                    (at, Some("working"), Some("chat"), Some("far"))
                );
                assert!(ops.next().is_none());
                assert!(call.held_context.is_none());

                let mut answer = Reply::new();
                answer
                    .put_pod(
                        tag::COMMITTED,
                        &plane::CommittedRec {
                            check: commit.check,
                            outcome,
                            failed: 0,
                            status: 0,
                        },
                    )
                    .expect("core answer");
                a2a.core_answer(
                    &mut call,
                    plane::P_COMMITTED,
                    answer.as_bytes(),
                    &mut Reply::new(),
                    &unhashed,
                    unexpected_push_nonce,
                )
                .expect("commit answer");
                assert_eq!(
                    call.held_context.as_deref(),
                    (outcome == record_commit::APPLIED).then_some("chat")
                );
                let mut out = Reply::new();
                record_task(
                    &HOST,
                    &mut call,
                    &mut out,
                    task::Seen {
                        context: Some("different".into()),
                        ..observation(Some("far"))
                    },
                    None,
                )
                .expect("repeat observation");
                assert!(!Records::new(out.as_bytes())
                    .flatten()
                    .any(|r| matches!(r.tag, tag::COMMIT | tag::STORE)));
            }
        }
    }

    #[test]
    fn grpc_checks_the_complete_named_major_version() {
        use crate::dialect::grpc_version;
        assert!(grpc_version(None).is_none());
        for version in [b"".as_slice(), b"1.0", b"1.7.2", b" 1.2 "] {
            assert!(grpc_version(Some(version)).is_none());
        }
        for version in [b"10.0".as_slice(), b"0.3", b"1invalid", b"1."] {
            let error = grpc_version(Some(version)).expect("unsupported version");
            assert_eq!(error.code, -32009);
        }
    }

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
        grpc_events(&HOST, &mut call, &mut out).expect("stream");
        let records: Vec<_> = Records::new(out.as_bytes())
            .map(|r| r.expect("record"))
            .collect();
        assert_eq!(records.iter().filter(|r| r.tag == tag::BODY).count(), 2);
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
    fn a_screened_stream_operation_can_receive_a_whole_json_rpc_error() {
        let raw = br#"{
  "jsonrpc": "2.0",
  "id": 7,

  "error": {
    "code": -32001,
    "message": "missing",
    "data": {"vendor": "preserved"}
  }
}"#;
        for v1 in [false, true] {
            for status in [200, 404] {
                let leg = Leg::new(Binding::JsonRpc, v1);
                let mut answer = leg::Answer::new(Op::Stream, leg, leg, Some("7"));
                answer.screen_output();
                let mut call = Call {
                    binding: Binding::JsonRpc,
                    v1,
                    op: Op::Stream,
                    ids: Some(task::Ids::fresh("ours".to_owned())),
                    answer: Some(answer),
                    ..Call::default()
                };
                let mut head = Reply::new();
                head.put_pod(
                    generic::H_STATUS,
                    &busbar_plugin_abi::records::U32Rec {
                        value: status,
                        _r: 0,
                    },
                )
                .expect("head status");
                head.put_pair(generic::PAIR, "content-type", b"application/json")
                    .expect("head MIME type");
                let mut out = Reply::new();
                translated(&HOST, &mut call, plane::P_HEAD, head.as_bytes(), &mut out)
                    .expect("head");
                let (first, rest) = raw.split_at(raw.len() / 2);
                translated(&HOST, &mut call, plane::P_BODY, first, &mut out).expect("body");
                assert!(!call.responded);
                translated(&HOST, &mut call, plane::P_BODY, rest, &mut out).expect("body");
                assert!(!call.responded);
                translated(&HOST, &mut call, plane::P_END, &[], &mut out).expect("end");

                let records: Vec<_> = Records::new(out.as_bytes())
                    .map(|record| record.expect("response record"))
                    .filter(|record| {
                        matches!(
                            record.tag,
                            tag::RESPOND | generic::PAIR | tag::BODY | tag::END
                        )
                    })
                    .collect();
                let [response, header, body, end] = records.as_slice() else {
                    panic!("one head, one body and one end");
                };
                assert_eq!(response.tag, tag::RESPOND);
                assert_eq!(
                    response.pod::<plane::Respond>().expect("status").status,
                    status
                );
                assert_eq!(header.tag, generic::PAIR);
                assert_eq!(
                    header.pair().expect("header"),
                    ("content-type", b"application/json".as_slice())
                );
                assert_eq!(body.tag, tag::BODY);
                assert_eq!(body.body, raw);
                assert_eq!(end.tag, tag::END);
                let output = call
                    .answer
                    .as_mut()
                    .and_then(leg::Answer::take_output)
                    .expect("error projection");
                assert!(output.unread);
                let facts: serde_json::Value =
                    serde_json::from_slice(&output.bytes).expect("error facts");
                assert_eq!(
                    facts,
                    serde_json::json!({"kind": "error", "code": -32001, "message": "missing"})
                );
                assert!(call.ids.expect("task ids").far.is_none());
            }
        }
    }

    #[test]
    fn whole_unary_reply_supplies_task_metadata_past_the_former_capture_limit() {
        let mut call = Call {
            op: Op::Send,
            ids: Some(task::Ids::fresh("ours".to_owned())),
            withheld: format!(
                r#"{{"padding":"{}","id":"far","contextId":"context","status":{{"state":"completed"}}}}"#,
                "a".repeat(300 * 1024)
            ).into_bytes(),
            ..Call::default()
        };
        let mut seen = task::Seen::default();
        relay_withheld(&HOST, &mut call, &mut Reply::new(), &mut seen).expect("rewrite");
        assert_eq!(
            call.ids.as_ref().and_then(|ids| ids.far.as_deref()),
            Some("far")
        );
        assert_eq!(seen.context.as_deref(), Some("context"));
        assert_eq!(seen.state, Some("completed"));
    }

    #[test]
    fn an_unrenderable_unary_grpc_task_does_not_establish_a_remote_mapping() {
        let mut call = Call {
            op: Op::GetTask,
            ids: Some(task::Ids::fresh("ours".to_owned())),
            grpc_pending: br#"{"jsonrpc":"2.0","id":1,"result":{"id":"far","status":{"state":"TASK_STATE_COMPLETED","timestamp":"invalid"}}}"#.to_vec(),
            ..Call::default()
        };
        assert!(grpc_unary(&mut call).is_err());
        assert_eq!(call.ids.and_then(|ids| ids.far), None);
    }

    /// XD-A2A-GRPC (loop 40638): a gRPC caller's unary answer, whichever leg the agent answered on, leaves as
    /// one length-prefixed protobuf message in the response BODY under busbar's task id, then `grpc-status: 0`.
    /// The agent's answer is read back into the relay form (A2A 1.0 JSON-RPC) and rendered as protobuf once;
    /// the message is BODY bytes, as the request's was (core drives MSG only on an upgraded session's
    /// message exchange, never on an HTTP response).
    #[test]
    fn a_grpc_callers_unary_answer_is_one_framed_message_in_its_body() {
        const V03_TASK: &str = r#"{"kind":"task","id":"far-task-1","contextId":"ctx-1","status":{"state":"completed"},"artifacts":[{"artifactId":"a-1","parts":[{"kind":"text","text":"hi back"}]}]}"#;
        const V10_TASK: &str = r#"{"id":"far-task-1","contextId":"ctx-1","status":{"state":"TASK_STATE_COMPLETED"},"artifacts":[{"artifactId":"a-1","parts":[{"text":"hi back"}]}]}"#;
        let caller = Leg::new(Binding::Grpc, true);
        let far_answers = [
            (
                Some(Leg::new(Binding::JsonRpc, false)),
                format!(r#"{{"jsonrpc":"2.0","id":1,"result":{V03_TASK}}}"#),
            ),
            (Some(Leg::new(Binding::Rest, false)), V03_TASK.to_owned()),
            (
                Some(Leg::new(Binding::Rest, true)),
                format!(r#"{{"task":{V10_TASK}}}"#),
            ),
            // The relay leg itself (A2A 1.0 JSON-RPC): the answer is relayed, not translated.
            (
                None,
                format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"task":{V10_TASK}}}}}"#),
            ),
        ];
        for (far, body) in far_answers {
            let mut call = Call {
                binding: Binding::Grpc,
                v1: true,
                op: Op::Send,
                rpc_id: Some("1".to_owned()),
                ids: Some(task::Ids::fresh("ours".to_owned())),
                far,
                answer: far.map(|from| leg::Answer::new(Op::Send, from, caller, Some("1"))),
                ..Call::default()
            };
            let mut head = Reply::new();
            head.put_pod(
                generic::H_STATUS,
                &busbar_plugin_abi::records::U32Rec { value: 200, _r: 0 },
            )
            .expect("head status");
            head.put_pair(generic::PAIR, "content-type", b"application/json")
                .expect("head MIME type");
            let mut out = Reply::new();
            from_upstream(&HOST, &mut call, plane::P_HEAD, head.as_bytes(), &mut out)
                .expect("head");
            from_upstream(&HOST, &mut call, plane::P_BODY, body.as_bytes(), &mut out)
                .expect("body");
            from_upstream(&HOST, &mut call, plane::P_END, &[], &mut out).expect("end");

            let records: Vec<_> = Records::new(out.as_bytes())
                .map(|record| record.expect("response record"))
                .collect();
            assert!(
                records.iter().all(|record| record.tag != tag::MSG),
                "{far:?}: no MSG on an HTTP response"
            );
            let statuses: Vec<_> = records
                .iter()
                .filter(|record| record.tag == generic::PAIR)
                .filter_map(|record| record.pair().ok())
                .filter(|(name, _)| *name == "grpc-status")
                .map(|(_, value)| value.to_vec())
                .collect();
            assert_eq!(statuses, [b"0".to_vec()], "{far:?}: one served status");
            let bodies: Vec<_> = records
                .iter()
                .filter(|record| record.tag == tag::BODY)
                .map(|record| record.body)
                .collect();
            let [message] = bodies.as_slice() else {
                panic!("{far:?}: one BODY, got {}", bodies.len());
            };
            assert_eq!(
                grpc::unframe(message, usize::MAX).expect("uncompressed"),
                Some((5, message.len())),
                "{far:?}: exactly one length-prefixed message"
            );
            let answer =
                grpc::answer_message(Op::Send, &message[5..]).expect("a SendMessageResponse");
            assert_eq!(answer["task"]["id"].as_str(), Some("ours"), "{far:?}");
            assert_eq!(
                answer["task"]["status"]["state"].as_str(),
                Some("TASK_STATE_COMPLETED"),
                "{far:?}"
            );
            assert_eq!(
                answer["task"]["artifacts"][0]["parts"][0]["text"].as_str(),
                Some("hi back"),
                "{far:?}"
            );
            // END closes the caller's response; the answer's USAGE and task record follow it (not client records).
            let last_client = records
                .iter()
                .rev()
                .find(|record| {
                    matches!(
                        record.tag,
                        tag::RESPOND | tag::BODY | tag::MSG | tag::TRAILERS | tag::END
                    )
                })
                .map(|record| record.tag);
            assert_eq!(last_client, Some(tag::END), "{far:?}");
        }
    }

    #[test]
    fn same_leg_staging_bounds_each_unit_across_pieces() {
        let event = b"data: {\"result\":{\"task\":{\"id\":\"t\"}}}\n\n";
        for binding in [Binding::Grpc, Binding::JsonRpc] {
            let mut call = Call {
                binding,
                op: Op::Subscribe,
                ids: Some(task::Ids::fresh("ours".to_owned())),
                ..Call::default()
            };
            let mut out = Reply::new();
            let batch = event.repeat(3);
            let limit = event.len();
            assert!(
                relay_body(&HOST, &mut call, &batch[..limit - 1], limit, &mut out)
                    .expect("partial")
            );
            assert!(out.as_bytes().is_empty());
            assert!(
                relay_body(&HOST, &mut call, &batch[limit - 1..], limit, &mut out)
                    .expect("complete")
            );
            assert_eq!(Records::new(out.as_bytes()).count(), 3);

            for op in [Op::Subscribe, Op::GetTask] {
                call.op = op;
                let mut out = Reply::new();
                assert!(relay_body(&HOST, &mut call, b"abcd", 4, &mut out).expect("at limit"));
                assert!(!relay_body(&HOST, &mut call, b"e", 4, &mut out).expect("past limit"));
                assert!(out.as_bytes().is_empty());
                assert_eq!(call.grpc_pending.len() + call.withheld.len(), 4);
                call.withheld.clear();
                call.withheld_searched = 0;
                call.grpc_pending.clear();
                call.grpc_searched = 0;
            }
        }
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
        grpc_events(&HOST, &mut call, &mut out).expect("partial");
        assert!(out.as_bytes().is_empty());
        call.grpc_pending.extend_from_slice(b"\r\n\r\n");
        grpc_events(&HOST, &mut call, &mut out).expect("complete");
        assert_eq!(
            Records::new(out.as_bytes())
                .next()
                .expect("message")
                .expect("record")
                .tag,
            tag::BODY
        );
    }

    #[test]
    fn sse_line_endings_preserve_event_order_and_caller_ids_across_chunks() {
        let events = [
            ("\r\n\r\n", "TASK_STATE_SUBMITTED"),
            ("\n\n", "TASK_STATE_WORKING"),
            ("\r\n\n", "TASK_STATE_INPUT_REQUIRED"),
            ("\n\r\n", "TASK_STATE_COMPLETED"),
        ];
        let stream: String = events
            .iter()
            .enumerate()
            .map(|(index, (end, state))| {
                format!(
                    "id: event-{index}\r\ndata: {{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":\r\n\
                     data: {{\"task\":{{\"id\":\"agent-task\",\"status\":{{\"state\":\"{state}\"}}}}}}}}{end}"
                )
            })
            .collect();
        for split in 0..=stream.len() {
            let mut http = Call {
                binding: Binding::JsonRpc,
                op: Op::Stream,
                ids: Some(task::Ids::fresh("caller-task".to_owned())),
                ..Call::default()
            };
            let mut rpc = Call {
                binding: Binding::Grpc,
                op: Op::Stream,
                ids: http.ids.clone(),
                ..Call::default()
            };
            let mut http_out = Reply::new();
            let mut rpc_out = Reply::new();
            let (head, tail) = stream.as_bytes().split_at(split);
            for chunk in [head, tail] {
                http.withheld.extend_from_slice(chunk);
                relay_events(&HOST, &mut http, &mut http_out).expect("relay event");
                rpc.grpc_pending.extend_from_slice(chunk);
                grpc_events(&HOST, &mut rpc, &mut rpc_out).expect("translate event");
            }
            let mut bodies = Records::new(http_out.as_bytes());
            let mut messages = Records::new(rpc_out.as_bytes());
            for (index, (_, state)) in events.into_iter().enumerate() {
                let event = bodies.next().expect("SSE event").expect("body record");
                assert_eq!(event.tag, tag::BODY, "split at {split}");
                let event = std::str::from_utf8(event.body).expect("SSE text");
                let mut lines = event.lines();
                assert_eq!(
                    lines.next(),
                    Some(format!("id: event-{index}").as_str()),
                    "split at {split}"
                );
                let data = lines
                    .next()
                    .and_then(|line| line.strip_prefix("data: "))
                    .expect("SSE data");
                assert_eq!(lines.next(), Some(""));
                assert_eq!(lines.next(), None);
                let data: Value = sonic_rs::from_str(data).expect("JSON-RPC answer");
                assert_eq!(data["id"].as_u64(), Some(7));
                assert_eq!(data["result"]["task"]["id"].as_str(), Some("caller-task"));
                assert_eq!(
                    data["result"]["task"]["status"]["state"].as_str(),
                    Some(state)
                );

                let message = messages
                    .next()
                    .expect("gRPC message")
                    .expect("message record");
                assert_eq!(message.tag, tag::BODY, "split at {split}");
                let bytes = grpc::unframe_one(message.body).expect("one length-prefixed message");
                let data = grpc::answer_message(Op::Stream, bytes).expect("decoded gRPC message");
                assert_eq!(data["task"]["id"].as_str(), Some("caller-task"));
                assert_eq!(data["task"]["status"]["state"].as_str(), Some(state));
            }
            assert!(bodies.next().is_none(), "split at {split}");
            assert!(messages.next().is_none(), "split at {split}");
            assert!(http.withheld.is_empty(), "split at {split}");
            assert!(rpc.grpc_pending.is_empty(), "split at {split}");
        }
    }

    #[test]
    fn grpc_records_only_events_it_encodes_and_sends() {
        let mut call = Call {
            binding: Binding::Grpc,
            op: Op::Stream,
            agent: Some("vendor".to_owned()),
            ids: Some(task::Ids::fresh("ours".to_owned())),
            ..Call::default()
        };
        call.grpc_pending.extend_from_slice(concat!(
            "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"task\":{\"id\":\"far\",\"contextId\":\"far\",\"status\":{\"state\":\"TASK_STATE_WORKING\"}}}}\n\n",
            "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"statusUpdate\":{\"taskId\":\"far\",\n",
            "data: \"status\":{\"state\":\"TASK_STATE_INPUT_REQUIRED\"}}}}\n\n",
            "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"task\":{\"id\":\"far\",\"contextId\":42,\"status\":{\"state\":\"TASK_STATE_COMPLETED\"}}}}\n\n",
        ).as_bytes());
        let mut out = Reply::new();
        grpc_events(&HOST, &mut call, &mut out).expect("stream");
        let tags: Vec<_> = Records::new(out.as_bytes())
            .map(|r| r.expect("record").tag)
            .filter(|tag| matches!(*tag, tag::BODY | tag::STORE | tag::END))
            .collect();
        assert_eq!(
            tags,
            [
                tag::BODY,
                tag::STORE,
                tag::STORE,
                tag::BODY,
                tag::STORE,
                tag::STORE,
                tag::END
            ]
        );
        assert_eq!(call.held_context.as_deref(), Some("ours"));
        assert_eq!(call.held_state, Some("input-required"));
        assert_eq!(call.delivered_state, Some("input-required"));
        assert!(call.grpc_ended);
    }
}

#[cfg(test)]
mod submission_tests {
    use super::*;
    use busbar_plugin_abi::records::{metric, MetricObs};

    #[test]
    fn submitted_parts_are_observed_once_with_or_without_a_hook() {
        let body = br#"{"message":{"parts":[{"text":"hello"},{"data":{"parts":[1,2]}}]}}"#;
        let read = json::parse(body);
        let call = Call {
            binding: Binding::Rest,
            op: Op::Send,
            ..Call::default()
        };
        for flags in [0, plane::RQ_PROJECT] {
            let mut out = Reply::new();
            project(flags, &call, body, || &read, &mut out).expect("submission");
            let mut facts = Vec::new();
            let mut counters = Vec::new();
            for rec in Records::new(out.as_bytes()) {
                let rec = rec.expect("valid record");
                match rec.tag {
                    generic::FACT => {
                        let fact = rec.pod::<FactRec>().expect("numeric fact");
                        if fact.key >= plane::FACT_KEY_FIRST {
                            facts.push((fact.key, fact.value));
                        }
                    }
                    generic::METRIC => {
                        let (obs, labels) = rec.pod_tail::<MetricObs>().expect("counter");
                        assert_eq!(obs.op, metric::MX_ADD);
                        assert!(labels.is_empty());
                        counters.push((obs.id, obs.value));
                    }
                    crate::ledger::LEDGER => panic!("submitted content is not a ledger thing"),
                    _ => {}
                }
            }
            let messages = plane::FACT_KEY_FIRST;
            let parts = messages + 1;
            assert_eq!(counters, [(messages, 1.0), (parts, 2.0)]);
            if flags == 0 {
                assert!(facts.is_empty());
            } else {
                assert_eq!(facts, [(messages, 1), (parts, 2)]);
            }
        }
    }
}
