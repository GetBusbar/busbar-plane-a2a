// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `Plane` impl: one A2A request is one [`Call`]. The flow, in IF 8.6's terms:
//!
//! 1. `request` classifies the request (route, path, body). A malformed one is answered here, in A2A's own error
//!    shape. Busbar's own card is answered here ([`crate::card`]). The extended card and the push-config reads are
//!    refused here and never relayed (#19, #20). A fronted agent's card is never relayed as the agent sent it: with
//!    core's `public_url` bound it is asked for like a call (grant, trust gate, a look that fetches and verifies the
//!    card) and served rewritten to busbar's address and scheme, signed by the host ([`crate::fronted`]); without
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
//!    once ended) with one `STORE(LK_CHAIN)` event per state seen, and reports the bytes (`USAGE`).
//! 4. `render` states a core refusal in A2A's error shape; `end` has nothing left to say.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::sync::Arc;

use busbar_plugin_abi::fail::{fact, refused, Fail};
use busbar_plugin_abi::host::{Host, HostExt};
use busbar_plugin_abi::plane::{
    self, tag, EntitleAns, EntitleRec, LookupHit, LookupRec, PlaneReq, RefusalRec, SightRec,
    StoreRec, Target, TrustAns, TrustRec, UpNew,
};
use busbar_plugin_abi::records::{tag as generic, FactRec, Out, Records, Reply, U32Rec, Writer};
use busbar_plugin_abi::types::Bytes;
use busbar_plugin_abi::Plane;
use sonic_rs::{JsonValueTrait, Value};

use crate::attempt::{classify, Verdict};
use crate::card_verify::{self, Asked};
use crate::connect::{self, Connect};
use crate::fronted::{self, Signature};
use crate::grpc;
use crate::health::{self, Health};
use crate::json::{self, Unread};
use crate::leg::{self, Leg, Reach};
use crate::list;
use crate::migrate::Mechanism;
use crate::projection::{self, Projection, Unfit};
use crate::proto::{self, Binding, Op, Parsed, RpcFail};
use crate::push::{self, Callback};
use crate::task;
use crate::wire;
use crate::{route, A2a, CLASS_REQUEST_BYTES, CLASS_RESPONSE_BYTES};

/// The most finished task records retained by an instance.
const FINISHED_MAX: usize = 4096;

/// `a2a-hook-rewrite-not-applied`: a hook's rewrite yields no params this request can carry.
const ERR_REWRITE_NOT_APPLIED: u16 = 7045;
/// `a2a-hook-rewrite-unreadable`: a hook's rewrite is not a conversation's messages list.
const ERR_REWRITE_UNREADABLE: u16 = 7046;
/// The `check` words of the delegation path's trust intents: the gate before any FORWARD, the card's signature
/// on a look, and the book's word on the card a look just sighted.
const CHECK_GATE: u32 = 1;
const CHECK_VERIFY: u32 = 2;
const CHECK_RESIGHTED: u32 = 3;
/// The `check` word of the host's signature over a fronted agent's rewritten card.
const CHECK_CARD_SIGN: u32 = 4;
/// The audit action of a read of a fronted agent's card.
const CARD_ACTION: &str = "agent.card";
/// The upstream exchange a call goes out on once a look at the agent's card took exchange 0.
const CALL_EXCHANGE: u32 = 1;
/// The status of a call to an agent that is not serving (1.5.5's `UNTRUSTED_STATUS`).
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
    /// A push-config set whose callback core allowed: waiting on the host's signature for the task's token.
    Minting,
    /// A push the agent made to busbar's callback endpoint moves the task: waiting on core's judge of the caller's
    /// callback before the delivery is queued.
    Delivering,
    /// A fronted agent's card is rewritten: waiting on the host's signature over it before it is served.
    Signing,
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
    /// The HTTP+JSON request's method ([`verb`]); empty for the other bindings, which POST.
    http_method: &'static str,
    /// REST path after the mount plus its query; empty for JSON-RPC.
    tail: String,
    /// What the agent is sent: the request's body, a gRPC call's composed to JSON-RPC.
    body: Vec<u8>,
    version: Option<Vec<u8>>,
    extensions: Option<Vec<u8>>,
    /// The push callback the request sets, read by the plane; judged by core and never relayed.
    callback: Option<Callback>,
    stage: Stage,
    /// The attempt in progress was classified RETRY or HARD: no client record may follow it.
    failed: bool,
    responded: bool,
    /// Task and usage bookkeeping has been emitted for this response.
    finalized: bool,
    /// A streamed answer's head (status, content type), held until its first bytes are relayed: the caller's
    /// answer is committed to a stream at the first event, so a hop that fails before it is still a failed
    /// attempt (docs/a2a.md "Delegating work").
    held_head: Option<(u16, String)>,
    /// The call itself went out to the agent (not only a look at its card).
    dialled: bool,
    /// The agent's answer was cut after the caller's answer began: the stream is ended, nothing more is relayed.
    cut: bool,
    /// A fresh task's record and its id fact were stated.
    recorded: bool,
    /// The id of a task this exchange just stored finished: the plane keeps at most [`FINISHED_MAX`] such
    /// records, so [`A2a::keep_finished`] takes it into the ledger once the piece is handled.
    ended_now: Option<String>,
    /// The state the caller's record held for the task this request names (None = none recorded, or a create).
    held_state: Option<&'static str>,
    state_writes: StateWrites,
    /// The context id the caller's record held for that task.
    held_context: Option<Arc<str>>,
    /// The task's id on each side (docs/a2a.md "Task ids"): busbar's minted for a create, or the one the caller
    /// named with the agent's from its record. Set, the agent's answer is held back until whole and leaves under
    /// busbar's id.
    ids: Option<task::Ids>,
    /// The agent's answer held back for [`task::to_caller`]: a stream's next event, any other answer whole.
    withheld: Vec<u8>,
    /// How much of `withheld` was searched without finding an event's end.
    withheld_searched: usize,
    /// Whether this attempt's SSE prefix has been decided.
    sse_started: bool,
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
    push_named: Option<String>,
    /// Watches locally observed terminal state while the caller-scoped lookup is outstanding.
    push_lookup: Option<push::Lookup>,
    /// Owns the backend task slot while a push set is prepared and mirrored.
    push_reservation: Option<push::Reservation>,
    /// The push-config verb is spelled in A2A v1.0 (the request's `v1`): it is answered (and mirrored) in v1.0's shapes.
    push_v1: bool,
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
    /// A fronted agent's rewritten card, held while the host signs it ([`Stage::Signing`]).
    served: Vec<u8>,
}

impl Call {
    fn rpc_id_value(&self) -> Option<Value> {
        self.rpc_id
            .as_deref()
            .and_then(|s| sonic_rs::from_str(s).ok())
    }

    /// The leg the caller spoke: its binding at its version (busbar's own callback registration at the version
    /// the caller's set was spelled in).
    fn caller_leg(&self) -> Leg {
        let v1 = match self.binding {
            Binding::Grpc => true,
            _ if self.mirror.is_some() => self.push_v1,
            _ => self.v1,
        };
        Leg::new(self.binding, v1)
    }

    /// The leg the call is held in, and its answer relayed from: the caller's own, but a gRPC call, which is held
    /// as the A2A 1.0 JSON-RPC request it composes to ([`grpc::compose`]).
    fn relay(&self) -> Leg {
        match self.binding {
            Binding::Grpc => Leg::new(Binding::JsonRpc, true),
            _ => self.caller_leg(),
        }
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
        if self.binding == Binding::Grpc {
            return grpc::refuse(out, fail);
        }
        let id = fail.id.clone().or_else(|| self.rpc_id_value());
        let body = proto::error_body(self.binding, id.as_ref(), fail);
        wire::respond(out, fail.http, "application/json", &body)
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

    /// Why the card held is no card to verify; `None` when it is one.
    fn unread(&self) -> Option<Cow<'static, str>> {
        if !(200..300).contains(&self.status) {
            return Some(Cow::Owned(format!(
                "the agent answered its card with {}",
                self.status
            )));
        }
        if self.over {
            return Some(Cow::Borrowed(
                "the agent's card is larger than a card may be",
            ));
        }
        crate::json::parse(&self.card)
            .is_err()
            .then_some(Cow::Borrowed(card_verify::NOT_JSON))
    }
}

/// `name`'s value in a `a=b&c=d` query.
fn query_param(query: &str, name: &str) -> Option<String> {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find_map(|(k, v)| (k == name).then(|| v.to_owned()))
}

/// Unversioned HTTP+JSON defaults to 0.3; an explicit unsupported version never falls back.
fn rest_version(version: Option<&[u8]>) -> Result<bool, RpcFail> {
    let named = version.unwrap_or_default().trim_ascii();
    if named.is_empty() {
        return Ok(false);
    }
    match proto::version_parts(named) {
        Some((b"1", _)) => Ok(true),
        Some((b"0", b"3")) => Ok(false),
        _ => Err(RpcFail::version_not_supported(
            "the A2A version named is not served on the HTTP+JSON binding",
        )),
    }
}

/// The refusal of a gRPC call that names an A2A version other than 1.x in `a2a-version` (docs/a2a.md "The three
/// bindings"): the line serves `lf.a2a.v1`, A2A 1.0, only. A call that names none is a 1.0 call.
fn grpc_version(version: Option<&[u8]>) -> Option<RpcFail> {
    let named = version?.trim_ascii();
    if named.is_empty() || proto::version_parts(named).is_some_and(|(major, _)| major == b"1") {
        return None;
    }
    // The version is the caller's own text: it is repeated only when it is a short `major.minor`.
    let shown = std::str::from_utf8(named)
        .ok()
        .filter(|v| v.len() <= 16 && v.bytes().all(|b| b.is_ascii_digit() || b == b'.'));
    Some(RpcFail::version_not_supported(&match shown {
        Some(v) => format!("A2A version {v} is not served on the gRPC binding"),
        None => "the A2A version named is not served on the gRPC binding".to_owned(),
    }))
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

/// A header value an upstream sent, lent from the head it came in.
type Sent<'a> = Option<Cow<'a, str>>;

/// The head an upstream answered with: status, content type and `retry-after`.
fn upstream_head(bytes: &[u8]) -> Option<(u16, Sent<'_>, Sent<'_>)> {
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
                    if name.eq_ignore_ascii_case("content-type") {
                        content_type = Some(String::from_utf8_lossy(value));
                    } else if name.eq_ignore_ascii_case("retry-after") {
                        retry_after = Some(String::from_utf8_lossy(value));
                    }
                }
            }
            _ => {}
        }
    }
    status.map(|s| (s, content_type, retry_after))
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
        if req.route == route::PUSH_IN {
            return self.push_in(h, req, body.get(), out);
        }
        let path = req.path.get();
        let loc = proto::locate(path);
        let query = req.query.get();
        let body = body.get();
        let is_grpc = grpc::method(path).is_some();
        let mut call = Call {
            binding: binding_of(req.route, req.method.get(), path),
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
        if is_grpc {
            if let Some(fail) = grpc_version(call.version.as_deref()) {
                call.refuse(out, &fail)?;
                wire::audit(
                    out,
                    plane::AUDIT_REJECTED,
                    CALL_ACTION,
                    call.agent.as_deref().unwrap_or_default(),
                )?;
                return Ok(call);
            }
        }

        // A gRPC call is composed to the JSON-RPC request it states; any other body is JSON as it came.
        let composed = match is_grpc.then(|| grpc::compose(path, body)) {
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
                        if let Ok(root) = read() {
                            proto::message_fields(root)?;
                            p.task = proto::message_task(root);
                        }
                    }
                    Ok(p)
                })
            }
            (Binding::Rest, _) => Err(RpcFail::method_not_found(path)),
            (Binding::JsonRpc | Binding::Grpc, _) => match read() {
                Ok(root) => proto::parse_rpc(root),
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
            Binding::Rest => {
                let version = call.version.as_deref().or_else(|| {
                    query
                        .split('&')
                        .filter_map(|pair| pair.split_once('='))
                        .find(|(k, _)| k.eq_ignore_ascii_case("a2a-version"))
                        .map(|(_, v)| v.as_bytes())
                });
                match rest_version(version) {
                    Ok(v1) => v1,
                    Err(fail) => {
                        call.refuse(out, &fail)?;
                        return Ok(call);
                    }
                }
            }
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
        if let Some(fail) = answered_here(call.op).filter(|_| !fronted_card) {
            // 1.0 distinguishes an absent capability from declared-but-unconfigured support.
            // The legacy 0.3 operation retains its not-configured refusal.
            let fail = if call.op == Op::ExtendedCard && call.caller_leg().v1 {
                RpcFail::unsupported_operation("this gateway does not support extended agent cards")
            } else {
                fail
            };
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
            match parsed {
                Ok(query) => {
                    call.list = list::Query {
                        v1: call.v1,
                        ..query
                    }
                }
                Err(fail) => call.list_refused = Some(fail),
            }
            self.list_entitle(&mut call, out)?;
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
            // A push-config verb is answered by busbar in the version it is spelled in; a set's id and
            // credential are read now (its body is never kept), a get's or delete's config id from its params.
            call.push_v1 = call.v1;
            if call.op == Op::PushSet {
                match push::set_fields(call.binding, read()) {
                    Ok(set) => call.push_set = Some(set),
                    Err(fail) => {
                        call.refuse(out, &fail)?;
                        return Ok(call);
                    }
                }
            } else {
                call.push_named =
                    push::named_config(call.binding, read().as_ref().ok(), &call.tail);
            }
        }

        // The call's one clock reading: whether the agent's card is due a look is decided on it.
        call.now_ns = h.mono_ns();
        if let Some(task) = &call.task {
            // An existing task: only the caller's own record says which agent holds it. Its id is the
            // anonymous caller's caller reference (HANDLE): a foreign or guessed id finds no record.
            call.push_lookup = (call.op == Op::PushSet).then(|| self.push_lookups.begin(task));
            handle(out, task)?;
            out.put_pod_tail(
                tag::LOOKUP,
                &LookupRec {
                    flags: plane::LK_CALLER,
                    limit: 1,
                },
                task::record_key(task).as_bytes(),
            )?;
            call.stage = Stage::Looking;
        } else {
            let Some(agent) = &call.agent else {
                let fail =
                    RpcFail::invalid_params("name the agent: /a2a/agents/{agent} (or ?agent=)");
                call.refuse(out, &fail)?;
                return Ok(call);
            };
            if !self.agents.contains_key(agent) {
                let fail = RpcFail::refused(404, &format!("no such agent: {agent}"));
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
            out.put_pod_tail(
                tag::ENTITLE,
                &EntitleRec { check: 1, _r: 0 },
                grant(agent).as_bytes(),
            )?;
            call.stage = Stage::Entitling;
        }
        project(req.flags, &call, text, read, out)?;
        // What the agent is sent. A request that sets a push callback is never forwarded: its body is not kept.
        if call.callback.is_none() {
            call.body = composed.unwrap_or_else(|| body.to_vec());
        }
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
        s.held_head = None;
        s.answer = None;
        if s.agent.as_deref() != Some(target.upstream.get()) {
            // Not the agent this request names: core's walk moves on without dialling.
            let declined = Verdict {
                verdict: plane::ATT_DECLINE,
                class: plane::FC_NONE,
                retry_after_s: 0,
            };
            return wire::attempt(out, declined, "not the agent this request names");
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
        let bytes = bytes.get();
        let sha256 = |card: &[u8]| connect::sha256(h, card);
        match from {
            // Exchange 0 of a look is the agent's card, never the call.
            plane::FROM_UPSTREAM
                if exchange == 0 && s.look.as_ref().is_some_and(Look::fetching) =>
            {
                self.look_upstream(s, flags, bytes, out, &sha256)
            }
            plane::FROM_UPSTREAM => {
                from_upstream(h, s, flags, bytes, out)?;
                flush_states(s, out)?;
                Ok(())
            }
            plane::FROM_CORE if flags & plane::P_EXHAUSTED != 0 && unaccepted(s, bytes) => {
                reject(h, s, bytes, out)?;
                flush_states(s, out)
            }
            plane::FROM_CORE => self.core_answer(s, flags, bytes, out, &sha256),
            _ => Ok(()),
        }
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
            let held = s
                .task
                .as_deref()
                .and_then(|task| projection::path_params(task, query_of(&s.tail)));
            return match held {
                Some(held) if projection::same_params(&held, &params) => {
                    put_facts(held.chars(), s.op.streams(), out)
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
                _ => return Err(not_applied("a rewrite keeps the method a request names")),
            },
            Binding::Rest => {
                if s.op.creates_task() {
                    if let Ok(root) = &read {
                        proto::message_fields(root).map_err(|_| {
                            not_applied("a rewrite does not repeat a message task selector")
                        })?;
                    }
                }
                s.op.creates_task() && read.as_ref().ok().and_then(proto::message_task) != s.task
            }
        };
        if moved {
            return Err(not_applied(
                "a rewrite does not change the task a request names",
            ));
        }
        if push::callback(s.op, s.binding, || &read).is_some() {
            return Err(not_applied("a rewrite does not set a push callback"));
        }
        let chars =
            projection::params(s.binding, &body, None, "", || &read).map(|held| held.chars());
        s.body = body;
        match chars {
            Some(chars) => put_facts(chars, s.op.streams(), out),
            None => Ok(()),
        }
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
        if grpc::method(req.path.get()).is_some() {
            return grpc::refuse(out, &fail);
        }
        let binding = binding_of(req.route, req.method.get(), req.path.get());
        let body = proto::error_body(binding, None, &fail);
        wire::respond(out, status, "application/json", &body)
    }
}

/// Exchange 0 for the agent at `base`: a `connect`'s card fetch, a look's card fetch (afresh on each attempt), or
/// the call itself.
fn exchange_zero<W: Writer>(s: &mut Call, base: &str, out: &mut W) -> Result<(), Fail> {
    // Core may retry before any response was committed. An incomplete unit belongs only
    // to the previous attempt; task identity, request bytes and cumulative usage survive.
    s.withheld.clear();
    s.withheld_searched = 0;
    s.sse_started = false;
    s.grpc_pending.clear();
    s.grpc_searched = 0;
    if let Some(connect) = s.connect.as_mut() {
        connect.restart();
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

/// One call spelled on the agent's leg ([`leg::Outbound`]) to the agent at `base`. On the `opening` exchange (0) a
/// gRPC leg names its carrier first; a call a look's UP_NEW opened named it there.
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
                carrier: plane::CARRIER_GRPC,
                outbound: plane::OUTBOUND_DEFAULT,
            },
        )?;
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
    let named = s
        .ids
        .as_ref()
        .and_then(|ids| Some((ids.ours.as_str(), ids.far.as_deref()?)));
    if let (Some(to), Some((far_task, at, token)), true) =
        (s.far, s.mirror_of.as_ref(), s.mirror.is_some())
    {
        // Busbar's own callback registration, on the agent's leg. No usage is reported for it.
        let sent = leg::mirror(to, far_task, at, token)?;
        return put_outbound(out, base, &sent, to, opening, "application/json", None);
    }
    if let (Some(to), None) = (s.far, &s.mirror) {
        let tail = named.and_then(|(ours, far)| task::tail_to_agent(&s.tail, ours, far));
        let tail = tail.as_deref().unwrap_or(s.tail.as_str());
        let spliced = named
            .and_then(|(ours, far)| task::to_agent(s.binding != Binding::Rest, &s.body, ours, far));
        let body = spliced.as_deref().unwrap_or(s.body.as_slice());
        let sent = match leg::request(s.op, s.relay(), to, body, tail, s.rpc_id.as_deref()) {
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
        s.answer = Some(leg::Answer::new(
            s.op,
            to,
            s.caller_leg(),
            s.rpc_id.as_deref(),
        ));
        return Ok(());
    }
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
        if let Some(version) = &s.version {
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
    let spliced = named
        .and_then(|(ours, far)| task::to_agent(s.binding != Binding::Rest, &s.body, ours, far));
    let body = spliced.as_deref().unwrap_or(s.body.as_slice());
    let accept = if s.op.streams() {
        "text/event-stream"
    } else {
        "application/json"
    };
    out.put_pair(generic::PAIR, "accept", accept.as_bytes())?;
    if !body.is_empty() {
        out.put_pair(generic::PAIR, "content-type", b"application/json")?;
    }
    if let Some(version) = &s.version {
        out.put_pair(generic::PAIR, "a2a-version", version)?;
    }
    if let Some(extensions) = &s.extensions {
        out.put_pair(generic::PAIR, "a2a-extensions", extensions)?;
    }
    out.put(tag::UP_BODY, body)?;
    let sent = body.len() as u64;
    s.sent_bytes = s.sent_bytes.saturating_add(sent);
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
    read: impl FnOnce() -> &'r Result<Value, Unread>,
    out: &mut W,
) -> Result<(), Fail> {
    if flags & plane::RQ_PROJECT == 0 || s.callback.is_some() {
        return Ok(());
    }
    let params = projection::params(s.binding, body, s.task.as_deref(), query_of(&s.tail), read);
    let Some(p) = params.and_then(|params| projection::project(&params, s.op)) else {
        return Ok(());
    };
    put_facts(p.total_chars, p.stream, out)?;
    out.put(generic::CONVERSATION, &p.conversation)?;
    Ok(())
}

/// The PJ_* size facts of a request whose params are `total_chars` long as JSON text.
fn put_facts<W: Writer>(total_chars: u64, stream: bool, out: &mut W) -> Result<(), Fail> {
    out.put_fact(fact::PJ_TOTAL_CHARS, total_chars)?;
    out.put_fact(fact::PJ_MESSAGE_COUNT, Projection::MESSAGES)?;
    out.put_fact(fact::PJ_TOOL_COUNT, Projection::TOOLS)?;
    out.put_fact(fact::PJ_SYSTEM_CHARS, Projection::SYSTEM_CHARS)?;
    out.put_fact(fact::PJ_STREAM, u64::from(stream))?;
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
fn reject(h: &Host, s: &mut Call, bytes: &[u8], out: &mut Out<'_>) -> Result<(), Fail> {
    const REJECTED: &str = "rejected";
    let (status, text) = refusal_of(bytes);
    let fail = RpcFail::refused(status, &text);
    let (Some(_agent), Some(id)) = (s.agent.clone(), s.ids.as_ref().map(|ids| ids.ours.clone()))
    else {
        return s.refuse(out, &fail);
    };
    handle(out, &id)?;
    s.state_writes.pending.push(StateObservation {
        at: h.now_s(),
        state: Some(REJECTED),
        context: Some(Arc::from(id.as_str())),
    });
    out.put_fact_text(plane::F_TASK_ID, &id)?;
    s.recorded = true;
    s.held_state = Some(REJECTED);
    s.stage = Stage::Answered;
    s.responded = true;
    if s.binding == Binding::Grpc {
        return grpc::refuse_about(out, &fail, &id);
    }
    let body = proto::error_body(s.binding, s.rpc_id_value().as_ref(), &fail);
    wire::respond(out, fail.http, "application/json", &task::about(&body, &id))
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
fn from_upstream(
    h: &Host,
    s: &mut Call,
    flags: u32,
    bytes: &[u8],
    out: &mut Out<'_>,
) -> Result<(), Fail> {
    if s.connect.is_some() {
        return connect_piece(h, s, flags, bytes, out);
    }
    if s.mirror.is_some() {
        // Busbar's own registration with the agent: best effort, billed nothing, and whatever the agent answers
        // (or if the exchange fails) the caller is answered its config. Nothing the agent says is relayed.
        if !s.responded && flags & (plane::P_HEAD | plane::P_ERROR) != 0 {
            set_answer(s, out)?;
        }
        if flags & (plane::P_END | plane::P_ERROR) != 0 {
            drop(s.push_reservation.take());
        }
        return Ok(());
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
    h: &Host,
    s: &mut Call,
    flags: u32,
    bytes: &[u8],
    out: &mut Out<'_>,
) -> Result<(), Fail> {
    if s.finalized {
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
            head_ok(s, 200, "text/event-stream", out)?;
        }
        return Ok(());
    }
    if flags & plane::P_ERROR != 0 {
        return relayed(h, s, flags, bytes, out);
    }
    if s.failed || s.grpc_ended || s.cut {
        return Ok(());
    }
    if flags & plane::P_TRAILERS != 0 {
        if let Some(answer) = s.answer.as_mut() {
            answer.trailers(bytes);
        }
    }
    if flags & plane::P_BODY != 0 && !bytes.is_empty() {
        s.received_bytes = s.received_bytes.saturating_add(bytes.len() as u64);
        // Bound temporary rendered events independently of the host's piece size.
        for prefix in bytes.chunks(64 * 1024) {
            let mut events = Vec::new();
            if let Some(answer) = s.answer.as_mut() {
                answer.body(prefix, &mut events);
            }
            for event in &events {
                relayed(h, s, plane::P_BODY, event, out)?;
                if s.grpc_ended || s.cut {
                    return Ok(());
                }
            }
            if s.answer.as_ref().is_some_and(leg::Answer::stopped) {
                s.cut = true;
                out.put(tag::END, &[])?;
                let ended = s.op.creates_task().then_some("failed");
                return finalize(h.now_s(), s, out, task::Seen::default(), ended);
            }
        }
    }
    if flags & plane::P_END != 0 {
        let Some(end) = s.answer.as_mut().map(leg::Answer::end) else {
            return Ok(());
        };
        match end {
            leg::End::GrpcFailure(fail) => {
                if !s.responded && s.binding == Binding::Grpc {
                    head_ok(s, 200, "application/grpc", out)?;
                }
                // A failed gRPC ending is a failed submission on every caller binding.
                // The shared cut path emits the caller's error once, records failure only
                // for creates, and preserves any terminal task state already observed.
                return cut_with_failure(h.now_s(), s, &fail, out);
            }
            leg::End::Events(events) => {
                for event in &events {
                    relayed(h, s, plane::P_BODY, event, out)?;
                }
            }
            leg::End::Whole {
                status,
                content_type,
                body,
            } => {
                if s.op.streams() && (200..300).contains(&status) {
                    // A stream verb the agent answered whole: one event, the stream's only.
                    let mut event = Vec::with_capacity(body.len() + 8);
                    event.extend_from_slice(b"data: ");
                    event.extend_from_slice(&body);
                    event.extend_from_slice(b"\n\n");
                    head_ok(s, 200, "text/event-stream", out)?;
                    relayed(h, s, plane::P_BODY, &event, out)?;
                } else {
                    head_ok(s, status, content_type, out)?;
                    relayed(h, s, plane::P_BODY, &body, out)?;
                }
            }
        }
        relayed(h, s, plane::P_END, &[], out)?;
    }
    Ok(())
}

/// The answer's head is the caller's: a gRPC caller's response begins now; any other is held to a stream's first
/// event, and a whole answer's goes out at once.
fn head_ok<W: Writer>(
    s: &mut Call,
    status: u16,
    content_type: &str,
    out: &mut W,
) -> Result<(), Fail> {
    if s.binding == Binding::Grpc {
        s.responded = true;
        out.put_pod(
            tag::RESPOND,
            &plane::Respond {
                status: u32::from(status),
                flags: 0,
            },
        )?;
        out.put_pair(generic::PAIR, "content-type", b"application/grpc")?;
        return Ok(());
    }
    s.held_head = Some((status, content_type.to_owned()));
    if !s.op.streams() {
        // Only a stream is held to its first event; any other answer's head is the caller's now.
        commit(&mut s.held_head, &mut s.responded, out)?;
    }
    Ok(())
}

/// The agent's answer as it is relayed to the caller, piece by piece, in the caller's own leg.
fn relayed(
    h: &Host,
    s: &mut Call,
    flags: u32,
    bytes: &[u8],
    out: &mut Out<'_>,
) -> Result<(), Fail> {
    if s.finalized {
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
    if flags & plane::P_ERROR != 0 && !s.responded {
        s.failed = true;
        s.held_head = None;
        let v = Verdict {
            verdict: plane::ATT_RETRY,
            class: plane::FC_SERVER,
            retry_after_s: 0,
        };
        return wire::attempt(out, v, "the exchange with the agent failed");
    }
    if flags & plane::P_ERROR != 0 && !s.grpc_ended {
        return cut(h.now_s(), s, bytes, out);
    }
    if s.failed || s.grpc_ended || s.cut {
        return Ok(());
    }
    if flags & plane::P_BODY != 0 && !bytes.is_empty() {
        if s.answer.is_none() {
            s.received_bytes = s.received_bytes.saturating_add(bytes.len() as u64);
        }
        let limit = if s.answer.is_some() {
            usize::MAX
        } else {
            leg::HELD_MAX
        };
        if !relay_body(h.now_s(), s, bytes, limit, out)? {
            return oversized(h.now_s(), s, out);
        }
    }
    if s.grpc_ended {
        return cut(h.now_s(), s, &[], out);
    }
    if flags & plane::P_END != 0 {
        let mut seen = task::Seen::default();
        if s.binding == Binding::Grpc && !s.grpc_ended {
            if !s.op.streams() {
                let fresh_mapping = s.ids.as_ref().is_some_and(|ids| ids.far.is_none());
                let named = s
                    .ids
                    .as_mut()
                    .and_then(|ids| task::to_caller_seen(&s.grpc_pending, ids));
                let answer = named
                    .as_ref()
                    .map_or(s.grpc_pending.as_slice(), |(body, _)| body.as_slice());
                match grpc::answer(s.op, answer) {
                    Ok(message) => {
                        grpc_message(out, &message)?;
                        seen = named.map_or_else(task::Seen::default, |(_, seen)| seen);
                    }
                    Err(fail) => {
                        if fresh_mapping {
                            if let Some(ids) = s.ids.as_mut() {
                                ids.far = None;
                            }
                        }
                        grpc::trailers(out, &fail)?;
                        out.put(tag::END, &[])?;
                        s.grpc_ended = true;
                    }
                }
            } else {
                grpc_events_at_end(h.now_s(), s, out, true)?;
                // SSE discards an event without a terminating blank line at EOF.
                s.grpc_pending.clear();
                s.grpc_searched = 0;
            }
            if !s.grpc_ended {
                out.put(tag::TRAILERS, &[])?;
                out.put_pair(generic::PAIR, "grpc-status", b"0")?;
            }
        }
        if !s.grpc_ended {
            commit(&mut s.held_head, &mut s.responded, out)?;
            let withheld_seen = relay_withheld(h.now_s(), s, out)?;
            if s.binding != Binding::Grpc {
                seen = withheld_seen;
            }
            out.put(tag::END, &[])?;
        }

        let ended = (s.grpc_ended && s.op.creates_task()).then_some("failed");
        finalize(h.now_s(), s, out, seen, ended)?;
    }
    Ok(())
}

/// Drain complete events between bounded staging prefixes. False means the retained
/// incomplete event (or unary body) exceeds the limit, regardless of host piece boundaries.
fn relay_body<W: Writer>(
    now_s: u64,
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
        // Resolve a full buffer's trailing CR using the next byte before rejecting
        // a unit that is already complete at the exact limit.
        let pending = if s.binding == Binding::Grpc {
            &s.grpc_pending
        } else {
            &s.withheld
        };
        if s.op.streams()
            && pending.len() == limit
            && pending.last() == Some(&b'\r')
            && bytes.first() != Some(&b'\n')
        {
            if s.binding == Binding::Grpc {
                grpc_events_at_end(now_s, s, out, true)?;
                if s.grpc_ended {
                    break;
                }
            } else {
                relay_events_at_end(now_s, s, out, true)?;
            }
        }
        let pending = if s.binding == Binding::Grpc {
            &mut s.grpc_pending
        } else {
            &mut s.withheld
        };
        let Some(rest) = leg::stage_prefix(pending, bytes, limit) else {
            return Ok(false);
        };
        bytes = rest;
        if s.op.streams() && sse_start(pending, &mut s.sse_started) {
            if s.binding == Binding::Grpc {
                grpc_events(now_s, s, out)?;
                if s.grpc_ended {
                    break;
                }
            } else {
                relay_events(now_s, s, out)?;
            }
        }
    }
    Ok(true)
}

/// Stop an oversized response through the terminal bookkeeping path.
fn oversized<W: Writer>(now_s: u64, s: &mut Call, out: &mut W) -> Result<(), Fail> {
    let fail = grpc::invalid_answer("the agent answered more than busbar reads");
    if !s.responded {
        s.held_head = None;
        s.refuse(out, &fail)?;
        s.grpc_ended = true; // refuse already emitted the terminal response
    }
    cut_with_failure(now_s, s, &fail, out)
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
/// state seen that the record did not hold is one entry of the task's event chain. A stream's task is recorded
/// at the first event that names it (the caller holds its id from then on, so a restart finds it) and again at
/// each later state; `ended` is the state the plane ends the task in whatever the agent said (`failed`, a hop
/// that broke after the caller's answer began).
fn record_task<W: Writer>(
    now_s: u64,
    s: &mut Call,
    out: &mut W,
    seen: task::Seen,
    ended: Option<&'static str>,
) -> Result<(), Fail> {
    if s.state_writes.abandoned {
        return Ok(());
    }
    let (true, Some(_agent), Some(ids)) = (tracks(s.op), s.agent.as_deref(), s.ids.as_ref()) else {
        return Ok(());
    };
    // The task is busbar's id: a create's minted one once its answer named the agent's (which the caller was
    // given as busbar's), or the one a verb on a task (or a message continuing one) names, whose record holds
    // the agent's. An answer that named no task made none.
    let (id, Some(far)) = (ids.ours.as_str(), ids.far.as_deref()) else {
        return Ok(());
    };
    // A task the agent already ended keeps the agent's word; any other ends as `ended` says.
    if s.held_state.is_some_and(task::is_terminal) {
        return Ok(());
    }
    let agent_said = seen.state.or(s.held_state);
    let seen_state = match ended {
        Some(_) if agent_said.is_some_and(task::is_terminal) => agent_said,
        Some(end) => Some(end),
        None => seen.state,
    };
    let fresh = s.op.creates_task() && s.task.is_none() && !s.recorded;
    // The task id is the anonymous caller's caller reference (HANDLE): its records are made under it,
    // and reached only by presenting it. Nothing for a verified caller.
    handle(out, id)?;
    let moved = seen_state.filter(|state| Some(*state) != s.held_state);
    let state = seen_state.or(s.held_state);
    // The task's context as the caller reads it: the agent's (busbar's id where it is the agent's task id), else
    // the one the record held.
    // Every observation keeps its exact context, but unchanged contexts share one allocation
    // through the pending batch and any CAS rebase. Compare explicit repeats before copying too.
    let context = match seen
        .context
        .as_deref()
        .map(|c| if c == far { id } else { c })
    {
        Some(context) if s.held_context.as_deref() != Some(context) => Some(Arc::from(context)),
        _ => s.held_context.clone(),
    };
    if fresh || moved.is_some() {
        s.state_writes.pending.push(StateObservation {
            at: now_s,
            state,
            context: context.clone(),
        });
    }
    if fresh {
        out.put_fact_text(plane::F_TASK_ID, id)?;
    }
    s.held_state = state;
    s.held_context = context;
    s.recorded |= fresh;
    Ok(())
}

/// The observations from one upstream piece form one conditional update. Core resolves it before
/// delivering the next piece, including when this piece already ended the client response.
#[derive(Debug, Default)]
struct StateWrites {
    expected: Option<Vec<u8>>,
    pending: Vec<StateObservation>,
    proposed: Option<Vec<u8>>,
    reread: bool,
    conflicts: u8,
    abandoned: bool,
}

#[derive(Debug)]
struct StateObservation {
    at: u64,
    state: Option<&'static str>,
    context: Option<Arc<str>>,
}

const CHECK_TASK_STATE: u32 = 5;

fn flush_states<W: Writer>(s: &mut Call, out: &mut W) -> Result<(), Fail> {
    use busbar_plugin_abi::records::{commit as cas, RecPredRec, RecPutRec};
    let Some(last) = s.state_writes.pending.last() else {
        return Ok(());
    };
    if s.state_writes.proposed.is_some() || s.state_writes.reread {
        return Err(Fail::unsupported());
    }
    let ids = s.ids.as_ref().ok_or_else(Fail::unsupported)?;
    let agent = s.agent.as_deref().ok_or_else(Fail::unsupported)?;
    let (key_len, record) = task::record_stamped(
        &ids.ours,
        agent,
        last.state,
        ids.far.as_deref().unwrap_or_default(),
        Some((last.at, last.context.as_deref().unwrap_or_default())),
    );
    handle(out, &ids.ours)?;
    let mut pred = record[..key_len].to_vec();
    if let Some(expected) = &s.state_writes.expected {
        pred.extend_from_slice(expected);
    }
    let mut nested = Reply::new();
    nested.put_pod_tail(
        generic::REC_PRED,
        &RecPredRec {
            flags: cas::REC_CALLER
                | if s.state_writes.expected.is_some() {
                    cas::PRED_EQUALS
                } else {
                    cas::PRED_ABSENT
                },
            key_len: u32::try_from(key_len).map_err(|_| Fail::unsupported())?,
        },
        &pred,
    )?;
    nested.put_pod_tail(
        generic::REC_PUT,
        &RecPutRec {
            flags: cas::REC_CALLER,
            key_len: u32::try_from(key_len).map_err(|_| Fail::unsupported())?,
            ttl_s: task::ttl_for(last.state),
        },
        &record,
    )?;
    out.put_pod_tail(
        tag::COMMIT,
        &plane::CommitRec {
            check: CHECK_TASK_STATE,
            _r: 0,
        },
        nested.as_bytes(),
    )?;
    s.state_writes.proposed = Some(record[key_len..].to_vec());
    Ok(())
}

/// Only accepted observations enter the chain. These metadata records remain legal after END;
/// no response is produced by either CAS callback.
fn state_committed<W: Writer>(s: &mut Call, bytes: &[u8], out: &mut W) -> Result<bool, Fail> {
    use busbar_plugin_abi::records::commit as cas;
    let Some(answer) = Records::new(bytes)
        .flatten()
        .filter(|r| r.tag == tag::COMMITTED)
        .filter_map(|r| r.pod::<plane::CommittedRec>().ok())
        .find(|r| r.check == CHECK_TASK_STATE)
    else {
        return Ok(false);
    };
    let proposed = s
        .state_writes
        .proposed
        .take()
        .ok_or_else(Fail::unsupported)?;
    let ids = s.ids.as_ref().ok_or_else(Fail::unsupported)?;
    match answer.outcome {
        cas::APPLIED => {
            handle(out, &ids.ours)?;
            let mut from = s
                .state_writes
                .expected
                .as_deref()
                .and_then(task::held)
                .and_then(|h| h.state);
            for observed in &s.state_writes.pending {
                if let Some(state) = observed.state.filter(|state| Some(*state) != from) {
                    let mut entry = task::chain_key(&ids.ours).into_bytes();
                    let key_len = entry.len();
                    entry.extend_from_slice(&task::event_entry(
                        observed.at,
                        task::event_kind(from, state),
                        observed.context.as_deref().unwrap_or_default(),
                        s.agent.as_deref().unwrap_or_default(),
                        state,
                    ));
                    store(out, plane::LK_CALLER | plane::LK_CHAIN, key_len, 0, &entry)?;
                    from = Some(state);
                }
            }
            if let Some(last) = s.state_writes.pending.last() {
                s.held_state = last.state;
                s.held_context = last.context.clone();
                if last.state.is_some_and(task::is_terminal) {
                    s.ended_now = Some(ids.ours.clone());
                }
            }
            s.state_writes.expected = Some(proposed);
            s.state_writes.pending.clear();
            s.state_writes.conflicts = 0;
            Ok(true)
        }
        cas::CONFLICT => {
            // A fresh id collision is not permission to mutate the record that already owns it.
            if s.state_writes.expected.is_none() || s.state_writes.conflicts >= 24 {
                return Err(Fail::refused_because(
                    refused::R_INVALID,
                    "the task state could not be committed",
                ));
            }
            s.state_writes.conflicts += 1;
            s.state_writes.reread = true;
            handle(out, &ids.ours)?;
            out.put_pod_tail(
                tag::LOOKUP,
                &LookupRec {
                    flags: plane::LK_CALLER,
                    limit: 1,
                },
                task::record_key(&ids.ours).as_bytes(),
            )?;
            Ok(false)
        }
        _ => Err(Fail::refused_because(
            refused::R_INVALID,
            "the task state could not be committed",
        )),
    }
}

fn state_reread<W: Writer>(s: &mut Call, bytes: &[u8], out: &mut W) -> Result<(), Fail> {
    s.state_writes.reread = false;
    let ids = s.ids.as_ref().ok_or_else(Fail::unsupported)?;
    let key = task::record_key(&ids.ours);
    let value = Records::new(bytes)
        .flatten()
        .filter(|r| r.tag == tag::LOOKUP_HIT)
        .filter_map(|r| r.pod_tail::<LookupHit>().ok())
        .find_map(|(head, tail)| {
            let n = usize::try_from(head.key_len).ok()?;
            (head.lookup == 0 && tail.get(..n)? == key.as_bytes())
                .then(|| tail.get(n..))
                .flatten()
        });
    let held = value.and_then(task::held);
    let Some(held) =
        held.filter(|h| Some(h.agent) == s.agent.as_deref() && h.far == ids.far.as_deref())
    else {
        // Expiry/deletion is not an invitation to recreate a task from an old call.
        s.state_writes.pending.clear();
        s.state_writes.expected = None;
        s.state_writes.abandoned = true;
        return Ok(());
    };
    s.held_state = held.state;
    s.held_context = held.context.map(|context| Arc::from(context.as_ref()));
    s.state_writes.expected = value.map(<[u8]>::to_vec);
    if s.held_state.is_some_and(task::is_terminal) {
        s.state_writes.pending.clear();
        return Ok(());
    }
    // Rebase the observed sequence on the actual record, dropping repeated states. The queue
    // already stops at its first terminal observation, so the final mutation cannot reopen it.
    let mut state = s.held_state;
    s.state_writes.pending.retain(|observation| {
        if observation.state == state {
            return false;
        }
        state = observation.state;
        true
    });
    flush_states(s, out)
}

/// The held head of a streamed answer, written as the caller's once the stream's first bytes are relayed (or it
/// ends): from then on the caller's answer is committed to the stream.
fn commit<W: Writer>(
    held: &mut Option<(u16, String)>,
    responded: &mut bool,
    out: &mut W,
) -> Result<(), Fail> {
    let Some((status, content_type)) = held.take() else {
        return Ok(());
    };
    *responded = true;
    out.put_pod(
        tag::RESPOND,
        &plane::Respond {
            status: u32::from(status),
            flags: 0,
        },
    )?;
    out.put_pair(generic::PAIR, "content-type", content_type.as_bytes())?;
    Ok(())
}

/// The agent's answer broke after the caller's answer began (core's `P_ERROR`: the hop failed mid-answer, or core
/// cut it at the plane's stream ceiling, [`task::STREAM_CEILING_S`]). What was held of an unfinished event is
/// dropped; a stream ends with one event stating the failure in the binding's error shape; the answer ends; and a
/// submission's task ends `failed` rather than being left in its last state (docs/a2a.md "Delegating work").
fn finalize<W: Writer>(
    now_s: u64,
    s: &mut Call,
    out: &mut W,
    seen: task::Seen,
    ended: Option<&'static str>,
) -> Result<(), Fail> {
    if s.finalized {
        return Ok(());
    }
    wire::usage(out, CLASS_REQUEST_BYTES, s.sent_bytes)?;
    wire::usage(out, CLASS_RESPONSE_BYTES, s.received_bytes)?;
    record_task(now_s, s, out, seen, ended)?;
    s.finalized = true;
    Ok(())
}

fn cut<W: Writer>(now_s: u64, s: &mut Call, bytes: &[u8], out: &mut W) -> Result<(), Fail> {
    let (status, text) = refusal_of(bytes);
    cut_with_failure(now_s, s, &RpcFail::refused(status, &text), out)
}

fn cut_with_failure<W: Writer>(
    now_s: u64,
    s: &mut Call,
    fail: &RpcFail,
    out: &mut W,
) -> Result<(), Fail> {
    if s.finalized {
        return Ok(());
    }
    s.cut = true;
    s.withheld.clear();
    s.withheld_searched = 0;
    s.grpc_pending.clear();
    s.grpc_searched = 0;
    if !s.grpc_ended {
        commit(&mut s.held_head, &mut s.responded, out)?;
        if s.binding == Binding::Grpc {
            grpc::trailers(out, fail)?;
            s.grpc_ended = true;
        } else if s.op.streams() {
            let body = proto::error_body(s.binding, s.rpc_id_value().as_ref(), fail);
            out.put_parts(tag::BODY, &[b"data: ", &body, b"\n\n"])?;
        }
        out.put(tag::END, &[])?;
    }
    let ended = s.op.creates_task().then_some("failed");
    finalize(now_s, s, out, task::Seen::default(), ended)
}

/// Relay every whole event of the agent's stream held so far, each under busbar's task id
/// ([`task::event_to_caller_seen`]); what follows them waits for more, and is searched for its end only from where the
/// last search stopped.
fn relay_events<W: Writer>(now_s: u64, s: &mut Call, out: &mut W) -> Result<(), Fail> {
    relay_events_at_end(now_s, s, out, false)
}

fn relay_events_at_end<W: Writer>(
    now_s: u64,
    s: &mut Call,
    out: &mut W,
    complete_cr: bool,
) -> Result<(), Fail> {
    // Keep the buffer outside Call while observing each event so its writes can update the session.
    let mut held = std::mem::take(&mut s.withheld);
    let mut done = 0;
    for event in complete_events_at_end(&held, s.withheld_searched, complete_cr) {
        let Some(ids) = s.ids.as_mut() else {
            break;
        };
        let (body, seen) = task::event_to_caller_seen(event, ids);
        commit(&mut s.held_head, &mut s.responded, out)?;
        out.put(tag::BODY, &body)?;
        record_event(now_s, s, out, seen)?;
        done += event.len();
    }
    held.drain(..done);
    s.withheld_searched = held.len();
    s.withheld = held;
    Ok(())
}

/// Persist metadata only after the corresponding event was emitted, and only for the selected task.
fn record_event<W: Writer>(
    now_s: u64,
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
    record_task(now_s, s, out, seen, None)
}

/// Finish a whole answer or the stream's final event, using all of the JSON for task metadata.
fn relay_withheld<W: Writer>(now_s: u64, s: &mut Call, out: &mut W) -> Result<task::Seen, Fail> {
    if s.withheld.is_empty() {
        return Ok(task::Seen::default());
    }
    if s.op.streams() && crate::json::parse(&s.withheld).is_err() {
        let held = std::mem::take(&mut s.withheld);
        s.withheld_searched = 0;
        for event in complete_events_at_end(&held, 0, true) {
            let Some(ids) = s.ids.as_mut() else {
                break;
            };
            let (body, seen) = task::event_to_caller_seen(event, ids);
            out.put(tag::BODY, &body)?;
            record_event(now_s, s, out, seen)?;
        }
        return Ok(task::Seen::default());
    }
    let held = std::mem::take(&mut s.withheld);
    s.withheld_searched = 0;
    let (body, seen) = match s.ids.as_mut() {
        Some(ids) => match task::to_caller_seen(&held, ids) {
            Some((body, seen)) => (Cow::Owned(body), seen),
            None if s.op.streams() => task::event_to_caller_seen(&held, ids),
            None => (Cow::Borrowed(held.as_slice()), task::Seen::default()),
        },
        None => (Cow::Borrowed(held.as_slice()), task::Seen::default()),
    };
    out.put(tag::BODY, &body)?;
    if s.op.streams() {
        record_event(now_s, s, out, seen.clone())?;
    }
    Ok(seen)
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
    /// A task this exchange just stored finished joins the ledger of the finished tasks this instance keeps; past
    /// [`FINISHED_MAX`] the oldest record is deleted (a STORE of its key with no value), whatever its age.
    fn keep_finished<W: Writer>(&self, s: &mut Call, out: &mut W) -> Result<(), Fail> {
        let Some(id) = s.ended_now.take() else {
            return Ok(());
        };
        let oldest = {
            let mut ledger = self
                .finished
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            ledger.push_back(id);
            if ledger.len() > FINISHED_MAX {
                ledger.pop_front()
            } else {
                None
            }
        };
        if let Some(old) = oldest {
            handle(out, &old)?;
            let key = task::record_key(&old);
            store(out, plane::LK_CALLER, key.len(), 0, key.as_bytes())?;
        }
        Ok(())
    }
}

impl A2a {
    /// Core's answers: lookup hits, entitlement answers, the trust book's word, or its refusal after the walk gave
    /// up. `sha256` hashes a card a verified signature lets be sighted.
    fn core_answer<W: Writer>(
        &self,
        s: &mut Call,
        flags: u32,
        bytes: &[u8],
        out: &mut W,
        sha256: Sha256<'_>,
    ) -> Result<(), Fail> {
        if flags & plane::P_COMMITTED != 0 {
            if state_committed(s, bytes, out)? {
                self.keep_finished(s, out)?;
                self.push_observe(s);
            }
            return Ok(());
        }
        if s.state_writes.reread && flags & plane::P_LOOKUP != 0 {
            state_reread(s, bytes, out)?;
            if !s.state_writes.abandoned {
                self.push_observe(s);
            }
            return Ok(());
        }
        if flags & plane::P_EXHAUSTED != 0 {
            if s.mirror.is_some() {
                // Busbar's own registration with the agent is best effort: the caller's set stands.
                drop(s.push_reservation.take());
                return set_answer(s, out);
            }
            let (status, text) = refusal_of(bytes);
            let fail = RpcFail::refused(status, &text);
            return s.refuse(out, &fail);
        }
        let mut hit: Option<task::Held<'_>> = None;
        let mut granted: Option<bool> = None;
        for rec in Records::new(bytes).flatten() {
            match rec.tag {
                tag::LOOKUP_HIT => {
                    if let Ok((head, tail)) = rec.pod_tail::<LookupHit>() {
                        // `<agent>\n<state>\n<agent's task id>` (`task::record_stamped`).
                        let held = usize::try_from(head.key_len)
                            .ok()
                            .and_then(|n| tail.get(n..))
                            .and_then(task::held);
                        if held.is_some() {
                            if s.stage == Stage::Looking {
                                s.state_writes.expected =
                                    tail.get(head.key_len as usize..).map(<[u8]>::to_vec);
                            }
                            hit = held;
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
        if let Some(held) = &mut hit {
            s.held_state = held.state;
            s.held_context = held
                .context
                .take()
                .map(|context| Arc::from(context.as_ref()));
            if let Some(state) = held.state.filter(|state| task::is_terminal(state)) {
                if let Some(agent) = self.agents.get(held.agent) {
                    if let (Some(far), Some(ours)) = (held.far, s.task.as_deref()) {
                        agent.pushes.observe(&self.push_lookups, far, ours, state);
                    } else if let Some(ours) = s.task.as_deref() {
                        self.push_lookups.retire(ours);
                    }
                }
            }
        }
        match s.stage {
            // A record that names no agent's id holds a task nothing may be sent to the agent about: only a
            // request that is never relayed (one setting a push callback) is admitted on it.
            Stage::Looking if flags & plane::P_LOOKUP != 0 => match hit {
                // A finished task that never reached an agent is read from the caller's own record.
                Some(task::Held {
                    agent,
                    state: Some(state),
                    far: None,
                    ..
                }) if s.op == Op::GetTask
                    && task::is_terminal(state)
                    && self.agents.contains_key(agent)
                    && s.agent.as_deref().is_none_or(|hint| hint == agent) =>
                {
                    s.agent = Some(agent.to_owned());
                    answer_unreached(s, state, out)
                }
                Some(held)
                    if self.agents.contains_key(held.agent)
                        && s.agent.as_deref().is_none_or(|hint| hint == held.agent)
                        && (held.far.is_some() || s.callback.is_some()) =>
                {
                    s.ids = s
                        .task
                        .as_deref()
                        .zip(held.far)
                        .map(|(ours, far)| task::Ids::held(ours.to_owned(), far.to_owned()));
                    s.agent = Some(held.agent.to_owned());
                    if s.op.is_push_config() {
                        return self.push_held(s, out);
                    }
                    admit(s, out)
                }
                _ => {
                    let fail = RpcFail::task_not_found(s.task.as_deref().unwrap_or_default());
                    s.refuse(out, &fail)
                }
            },
            Stage::Entitling if flags & plane::P_ENTITLE != 0 => {
                if s.op == Op::ListTasks {
                    return list_granted(s, granted == Some(true), out);
                }
                if granted == Some(true) {
                    return admit(s, out);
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
                    return self.push_judged(s, verdict, out);
                }
                // A config set inline on a message is refused whatever the verdict: it is never taken.
                let fail = s
                    .callback
                    .as_ref()
                    .map_or_else(push::not_served, |callback| callback.answer(verdict));
                s.refuse(out, &fail)
            }
            Stage::Minting if flags & plane::P_SIGNED != 0 => {
                self.push_minted(s, push::mac_in(bytes), out)
            }
            Stage::Signing if flags & plane::P_SIGNED != 0 => card_signed(s, bytes, out),
            Stage::Delivering if flags & plane::P_JUDGED != 0 => {
                // The caller's callback is judged again for every delivery: a host that turned private (or a
                // verdict that is missing) queues nothing. The agent's push itself was taken either way.
                let verdict = push::verdict_in(bytes).unwrap_or(u32::MAX);
                if let Some(onward) = s.onward.take() {
                    if onward.callback().refused(verdict).is_none() {
                        onward.put(out, self.push_ca)?;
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
        _ => None,
    }
}

impl A2a {
    /// A `ListTasks` (docs/a2a.md "ListTasks"): the agent it names must be one this plane registers, and the
    /// caller's grant for it is asked first, by the same ENTITLE every verb asks. No upstream is selected and
    /// nothing is dialled, now or later.
    fn list_entitle<W: Writer>(&self, s: &mut Call, out: &mut W) -> Result<(), Fail> {
        let Some(agent) = s.agent.as_deref() else {
            let fail = RpcFail::invalid_params("name the agent: /a2a/agents/{agent} (or ?agent=)");
            return refuse_list(s, out, &fail);
        };
        if !self.agents.contains_key(agent) {
            let fail = RpcFail::refused(404, &format!("no such agent: {agent}"));
            return refuse_list(s, out, &fail);
        }
        out.put_pod_tail(
            tag::ENTITLE,
            &EntitleRec { check: 1, _r: 0 },
            grant(agent).as_bytes(),
        )?;
        s.stage = Stage::Entitling;
        Ok(())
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
    wire::audit(
        out,
        plane::AUDIT_APPLIED,
        list::AUDIT_ACTION,
        s.agent.as_deref().unwrap_or_default(),
    )?;
    s.stage = Stage::Answered;
    s.responded = true;
    if s.binding != Binding::Grpc {
        let rpc_id = (s.binding == Binding::JsonRpc).then(|| s.rpc_id_value().unwrap_or_default());
        let body = list::render(&page, s.list.v1, rpc_id.as_ref());
        return wire::respond(out, 200, "application/json", &body);
    }
    let message = list::message(page);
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
    /// agent presenting the per-task token. A refusal costs nothing further; a push that moves its task asks core
    /// to judge the caller's callback again before the delivery is queued ([`push::inbound`]).
    fn push_in(
        &self,
        h: &Host,
        req: &PlaneReq<'_>,
        body: &[u8],
        out: &mut Out<'_>,
    ) -> Result<Call, Fail> {
        let authorization = req
            .headers
            .get()
            .iter()
            .find(|pair| pair.name.get().eq_ignore_ascii_case("authorization"))
            .map(|pair| pair.value.get());
        let mut call = Call {
            binding: Binding::Rest,
            responded: true,
            ..Call::default()
        };
        let books = self.agents.values().map(|agent| &agent.pushes);
        match push::inbound(books, &self.push_lookups, authorization, body, h.now_s()) {
            push::Inbound::Refused {
                status,
                text,
                retry_after,
            } => {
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
            push::Inbound::Taken(Some(onward)) => {
                push::judge(out, onward.callback())?;
                call.responded = false;
                call.stage = Stage::Delivering;
                call.onward = Some(onward);
            }
        }
        Ok(call)
    }

    /// The registrations this instance holds, every agent's.
    fn pushes_held(&self) -> usize {
        self.agents.values().map(|agent| agent.pushes.len()).sum()
    }

    /// A push-config verb on the caller's own task (its record found). A set on a task that has ended is refused;
    /// a live one has its callback judged by core next ([`admit`]). Get, list and delete are answered from busbar's
    /// registration for the task, never relayed, and never repeat the caller's credential.
    fn push_held<W: Writer>(&self, s: &mut Call, out: &mut W) -> Result<(), Fail> {
        if s.op == Op::PushSet {
            if s.held_state.is_some_and(task::is_terminal) {
                let fail = RpcFail::invalid_params(
                    "the task has ended: no push notification can follow it",
                );
                return s.refuse(out, &fail);
            }
            let Some(lookup) = s.push_lookup.take() else {
                return Err(Fail::unsupported());
            };
            if let Some((agent, _, far)) = self.push_task(s) {
                match agent.pushes.reserve(&far, &lookup) {
                    Ok(reservation) => s.push_reservation = Some(reservation),
                    Err(fail) => return s.refuse(out, &fail),
                }
            }
            return admit(s, out);
        }
        let Some((agent, ours, far)) = self.push_task(s) else {
            let fail = RpcFail::task_not_found(s.task.as_deref().unwrap_or_default());
            return s.refuse(out, &fail);
        };
        let view = agent.pushes.view(&far, &ours);
        let named = s.push_named.clone();
        let found = view.filter(|view| named.as_deref().is_none_or(|id| id == view.id));
        let missing = || {
            RpcFail::invalid_params(&format!(
                "task {ours} has no push notification config{}",
                named
                    .as_deref()
                    .map(|id| format!(" `{id}`"))
                    .unwrap_or_default()
            ))
        };
        let v1 = s.push_v1;
        match s.op {
            Op::PushGet => match &found {
                Some(view) => push_reply(
                    s,
                    out,
                    &push::Answer::One(push::Shown::of(v1, &ours, &view.id, &view.url)),
                ),
                None => s.refuse(out, &missing()),
            },
            Op::PushList => {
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
                    Ok(true) => {}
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
    /// verdict. An allowed one is registered for the task: with a token, signed by the host, when busbar has an
    /// `https` `public_url` for the agent to call back; else held without one (nothing can be delivered, and the
    /// card says so).
    fn push_judged<W: Writer>(&self, s: &mut Call, verdict: u32, out: &mut W) -> Result<(), Fail> {
        if let Some(fail) = s.callback.as_ref().and_then(|cb| cb.refused(verdict)) {
            return s.refuse(out, &fail);
        }
        let Some((agent, ours, far)) = self.push_task(s) else {
            let fail = RpcFail::invalid_params(
                "the agent has not named this task yet: a push notification config can follow once it has",
            );
            return s.refuse(out, &fail);
        };
        if agent.pushes.view(&far, &ours).is_none() && self.pushes_held() >= push::HELD_MAX {
            let fail = RpcFail::refused(
                503,
                "this instance holds as many push notification configs as it may (4096); try again once a task \
                 has ended",
            );
            return s.refuse(out, &fail);
        }
        if self.callback().is_none() {
            return self.push_minted(s, None, out);
        }
        push::ask_token(out, &ours)?;
        s.stage = Stage::Minting;
        Ok(())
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

    /// The host signed the task's token (`mac` its first 32 bytes; None: refused, or no `https` public_url). The
    /// caller's config is registered; with a token, busbar's own callback is then registered with the agent (the
    /// mirror) once the trust book serves the agent's card, else the caller is answered now.
    fn push_minted<W: Writer>(
        &self,
        s: &mut Call,
        mac: Option<[u8; 32]>,
        out: &mut W,
    ) -> Result<(), Fail> {
        // A tokenless config is only meaningful when this gateway has no HTTPS callback.
        // A failed signer must not replace a working registration or acknowledge a new one.
        if mac.is_none() && self.callback().is_some() {
            return s.refuse(
                out,
                &RpcFail::refused(503, "the push notification token could not be signed"),
            );
        }
        let (Some((_, ours, far)), Some(callback), Some(reservation)) = (
            self.push_task(s),
            s.callback.clone(),
            s.push_reservation.take(),
        ) else {
            let fail = RpcFail::task_not_found(s.task.as_deref().unwrap_or_default());
            return s.refuse(out, &fail);
        };
        // A set that named neither an id nor a credential is the default config.
        let named = push::SetCfg::default();
        let set = s.push_set.as_ref().unwrap_or(&named);
        let reg = push::Reg::new(&ours, mac, set, &callback, s.push_v1, s.held_state);
        let installed = {
            let _install = self
                .push_installs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            reservation.hold(reg, self.pushes_held() >= push::HELD_MAX)
        };
        if let Err(fail) = installed {
            return s.refuse(out, &fail);
        }
        let (Some(mac), Some(at)) = (mac, self.callback()) else {
            return set_answer(s, out);
        };
        let token = push::token(&far, &mac);
        s.mirror = Some(push::mirror(
            s.binding != Binding::Rest,
            s.push_v1,
            &far,
            at,
            &token,
        )?);
        // Spelled again on the agent's own leg once its card is read, when that is another ([`encode_call`]).
        s.mirror_of = Some((far, at.to_owned(), token));
        s.push_reservation = Some(reservation);
        serves(out, s.agent.as_deref().unwrap_or_default(), CHECK_GATE)?;
        s.stage = Stage::Trusting;
        Ok(())
    }

    /// A relayed answer about a task ended: its push registration follows the state it saw, and a terminal one
    /// forgets it (the token dies with the task).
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
        if self.push_lookups.watching(&ids.ours) || !agent.pushes.is_idle() {
            if let Some(state) = s.held_state {
                agent
                    .pushes
                    .observe(&self.push_lookups, far, &ids.ours, state);
            }
        }
    }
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
    let answer = push::Answer::One(push::Shown::of(s.push_v1, &ours, &id, callback.url()));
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

/// The caller may reach the agent `s` names (its grant, or its record of the task). A request that sets a push
/// callback is judged by core instead and never relayed, so the caller's URL and credential never reach the agent
/// (C-A2A-PUSH-URL). Any other call first asks the trust book whether the agent's card serves (TRUST_SERVES, the
/// card at its last sighting): nothing is forwarded or dialled before its answer.
fn admit<W: Writer>(s: &mut Call, out: &mut W) -> Result<(), Fail> {
    if let Some(callback) = &s.callback {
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
        if let Some(look) = s.look.as_mut() {
            look.step = Step::Done;
        }
        drop(s.push_reservation.take());
        return set_answer(s, out);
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
        drop(s.push_reservation.take());
        return set_answer(s, out);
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
    /// Copy the interfaces from the same snapshot whose timestamp passes the freshness check.
    /// Zero, a backwards clock, and an expired or disabled TTL always require a fresh look.
    fn cached_legs(&self, now: u64) -> Option<u64> {
        let verified = *self
            .verified
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (self.reverify_ns != 0
            && now != 0
            && verified.at_ns != 0
            && now >= verified.at_ns
            && now - verified.at_ns < self.reverify_ns)
            .then_some(verified.legs)
    }

    /// Publish both fields only when this look has a strictly newer nonzero reading.
    /// The first successful look wins a clock tie; zero and rollback cannot refresh or
    /// replace an existing snapshot. Each request still uses its own freshly verified card.
    fn passed(&self, now: u64, legs: u64) {
        let mut verified = self
            .verified
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if now > verified.at_ns {
            *verified = crate::VerifiedCard { at_ns: now, legs };
        }
    }
}

impl A2a {
    /// The book serves the agent's card: FORWARD pinned to the agent. When the card is due a look, exchange 0 is
    /// the look and the call follows it.
    fn go<W: Writer>(&self, s: &mut Call, out: &mut W) -> Result<(), Fail> {
        let name = s.agent.as_deref().unwrap_or_default();
        let Some((name, agent)) = self.agents.get_key_value(name) else {
            let fail = RpcFail::refused(404, &format!("no such agent: {name}"));
            return s.refuse(out, &fail);
        };
        // A card read always looks. Every other call either takes one coherent cached
        // snapshot or reads the interfaces afresh through the look's trust callbacks.
        match (s.op, agent.cached_legs(s.now_ns)) {
            (Op::Card, _) | (_, None) => s.look = Some(Look::call(agent.pin)),
            (_, Some(word)) => {
                if let Err(fail) = s.take_leg(word) {
                    return unreachable(s, out, &fail);
                }
            }
        }
        wire::forward_as(out, name, s.op.streams(), action_of(s.op))?;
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
        out: &mut Out<'_>,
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
        let next = match look.unread() {
            Some(why) => Err(why),
            None => match look.pin {
                Mechanism::Unpinned => Err(Cow::Borrowed(UNPINNED)),
                Mechanism::CertSpki | Mechanism::Mtls => Ok(Some(sha256(&look.card)?)),
                Mechanism::JwsIssuerKey => {
                    match card_verify::ask(out, agent, &look.card, CHECK_VERIFY)? {
                        Asked::Put => {
                            look.step = Step::Verifying;
                            Ok(None)
                        }
                        Asked::Refused(why) => Err(Cow::Borrowed(why)),
                    }
                }
            },
        };
        match next {
            Ok(None) => Ok(()),
            Ok(Some(digest)) => self.sighted(s, out, &digest),
            Err(why) => failed_look(s, out, &why),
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
        if look.probe {
            look.step = Step::Done;
            if let Some(registered) = self.agents.get(agent) {
                // The probe's sighting is this instance's verification: the calls that reuse it go out over the
                // interfaces this card declares.
                registered.passed(s.now_ns, leg::declared(&look.card));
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
                let word = s.look.as_ref().map_or(0, |look| leg::declared(&look.card));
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
                        carrier: if grpc {
                            plane::CARRIER_GRPC
                        } else {
                            plane::CARRIER_DEFAULT
                        },
                        outbound: plane::OUTBOUND_DEFAULT,
                        _r: 0,
                    },
                )?;
                let base = std::mem::take(&mut s.base);
                let sent = encode_call(s, &base, out, false);
                s.base = base;
                sent
            }
            _ => Ok(()),
        }
    }

    /// The look verified a fronted agent's card and the book serves it: rewrite it to busbar's address and scheme
    /// ([`crate::fronted`]) and ask the host to sign exactly what will be served. A card that cannot be rewritten
    /// (no endpoint of its own, no JSON-RPC interface, a backend address that survives) is refused, never relayed.
    fn serve_card<W: Writer>(&self, s: &mut Call, out: &mut W) -> Result<(), Fail> {
        let agent = s.agent.clone().unwrap_or_default();
        let card = match s.look.as_mut() {
            Some(look) => {
                look.step = Step::Done;
                std::mem::take(&mut look.card)
            }
            None => Vec::new(),
        };
        let Some(published) = &self.card else {
            let fail = RpcFail::refused(
                404,
                "no agent card is served here: no public_url is configured to serve it at",
            );
            return s.refuse(out, &fail);
        };
        let at = format!("{}{agent}", published.agents_at);
        match fronted::rewrite(&card, &at) {
            Ok(served) => {
                fronted::ask_signature(out, &served, CHECK_CARD_SIGN)?;
                s.served = served;
                s.stage = Stage::Signing;
                Ok(())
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

/// The host's word on a fronted agent's rewritten card: signed, the card carries busbar's signature and no other;
/// no signing key, it is served unsigned; a key that would not sign refuses the card, so a missing signature always
/// means "no key".
fn card_signed<W: Writer>(s: &mut Call, bytes: &[u8], out: &mut W) -> Result<(), Fail> {
    let Some(signature) = fronted::signature_in(bytes, CHECK_CARD_SIGN) else {
        return Ok(());
    };
    let served = std::mem::take(&mut s.served);
    let body = match signature {
        Signature::By {
            protected,
            signature,
        } => fronted::signed(&served, &protected, &signature),
        Signature::NoKey => Some(served),
        Signature::Refused(_) => None,
    };
    let Some(body) = body else {
        let agent = s.agent.clone().unwrap_or_default();
        let fail = RpcFail::refused(
            503,
            &format!("fronted agent `{agent}`'s card could not be signed"),
        );
        s.refuse(out, &fail)?;
        return wire::audit(out, plane::AUDIT_REJECTED, CARD_ACTION, &agent);
    };
    s.stage = Stage::Answered;
    s.responded = true;
    wire::respond(out, 200, "application/json", &body)
}

/// The agent's answer to a `connect` card fetch, piece by piece. Nothing is relayed to the
/// operator: the card is held, and the verb answers with its report (or the fetch's failure).
fn connect_piece(
    h: &Host,
    s: &mut Call,
    flags: u32,
    bytes: &[u8],
    out: &mut Out<'_>,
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

/// The grant the plane asks core about is its own declared kind (docs/a2a.md "What a caller can see and call": one
/// scope kind, `agent`), and every refusal it answers carries the HTTP status docs/a2a.md "The error vocabulary"
/// binds to it, on JSON-RPC as on HTTP+JSON, never a `200`. The plane is driven here with canned core answers.
#[cfg(test)]
mod grant_kind_tests {
    use busbar_plugin_abi::plane::{self, tag, EntitleAns, Respond, TrustAns};
    use busbar_plugin_abi::records::{Records, Reply, Writer};
    use sonic_rs::{JsonValueTrait, Value};

    use super::{grant, unhashed, Call, Stage, CHECK_GATE};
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
            finished: Default::default(),
            push_lookups: Default::default(),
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
            a2a.core_answer(&mut s, plane::P_ENTITLE, &entitled(0), &mut out, &unhashed)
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
        a2a.core_answer(&mut s, plane::P_ENTITLE, &entitled(1), &mut out, &unhashed)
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

/// Join an SSE event's data fields with a newline. A single field borrows its bytes from the input.
pub(crate) fn event_data<'a>(lines: impl Iterator<Item = &'a [u8]>) -> Option<Cow<'a, [u8]>> {
    let mut parts = lines.filter_map(|line| {
        let part = line.strip_prefix(b"data:")?;
        Some(part.strip_prefix(b" ").unwrap_or(part))
    });
    let first = parts.next()?;
    let Some(second) = parts.next() else {
        return Some(Cow::Borrowed(first));
    };
    let mut joined = Vec::with_capacity(first.len() + second.len() + 1);
    joined.extend_from_slice(first);
    for part in std::iter::once(second).chain(parts) {
        joined.push(b'\n');
        joined.extend_from_slice(part);
    }
    Some(Cow::Owned(joined))
}

/// Remove one optional UTF-8 BOM at the start of an SSE stream. A possible split
/// prefix stays staged until decided; later events and opaque payload bytes are untouched.
pub(crate) fn sse_start(held: &mut Vec<u8>, started: &mut bool) -> bool {
    const BOM: &[u8] = b"\xef\xbb\xbf";
    if *started {
        return true;
    }
    if held.len() < BOM.len() && BOM.starts_with(held) {
        return false;
    }
    if held.starts_with(BOM) {
        held.drain(..BOM.len());
    }
    *started = true;
    true
}

/// SSE lines, accepting LF, CRLF and bare CR without changing field bytes.
pub(crate) fn event_lines(mut bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        if bytes.is_empty() {
            return None;
        }
        let end = bytes
            .iter()
            .position(|b| matches!(b, b'\r' | b'\n'))
            .unwrap_or(bytes.len());
        let line = &bytes[..end];
        let step = if bytes.get(end..end + 2) == Some(b"\r\n") {
            2
        } else {
            1
        };
        bytes = bytes.get(end + step..).unwrap_or_default();
        Some(line)
    })
}

/// Complete SSE frames, scanning new bytes once. A final CR waits for its possible LF.
#[cfg(test)]
pub(crate) fn complete_events(bytes: &[u8], searched: usize) -> impl Iterator<Item = &[u8]> {
    complete_events_at_end(bytes, searched, false)
}

pub(crate) fn complete_events_at_end(
    mut bytes: &[u8],
    mut searched: usize,
    eof: bool,
) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        let mut i = searched.saturating_sub(3);
        // Align the overlap with a whole CRLF token.
        if i > 0 && bytes.get(i) == Some(&b'\n') && bytes[i - 1] == b'\r' {
            i -= 1;
        }
        let mut previous_end = None;
        while i < bytes.len() {
            if !matches!(bytes[i], b'\r' | b'\n') {
                previous_end = None;
                i += 1;
                continue;
            }
            if bytes[i] == b'\r' && i + 1 == bytes.len() && !eof {
                return None;
            }
            let end = i + if bytes.get(i..i + 2) == Some(b"\r\n") {
                2
            } else {
                1
            };
            if previous_end == Some(i) {
                let (event, rest) = bytes.split_at(end);
                bytes = rest;
                searched = 0;
                return Some(event);
            }
            previous_end = Some(end);
            i = end;
        }
        None
    })
}

/// Relay every whole event the agent's stream holds so far as one gRPC message; what follows them waits for
/// more, and is searched for its end only from where the last search stopped.
fn grpc_events<W: Writer>(now_s: u64, s: &mut Call, out: &mut W) -> Result<(), Fail> {
    grpc_events_at_end(now_s, s, out, false)
}

fn grpc_events_at_end<W: Writer>(
    now_s: u64,
    s: &mut Call,
    out: &mut W,
    eof: bool,
) -> Result<(), Fail> {
    let mut done = 0;
    let mut pending = std::mem::take(&mut s.grpc_pending);
    for event in complete_events_at_end(&pending, s.grpc_searched, eof) {
        done += event.len();
        let Some(data) = event_data(event_lines(event)) else {
            continue;
        };
        if data.is_empty() {
            continue;
        }
        // The event leaves under busbar's task id (docs/a2a.md "Task ids").
        let fresh_mapping = s.ids.as_ref().is_some_and(|ids| ids.far.is_none());
        let named = s
            .ids
            .as_mut()
            .and_then(|ids| task::to_caller_seen(&data, ids));
        let answer = named
            .as_ref()
            .map_or(data.as_ref(), |(body, _)| body.as_slice());
        match grpc::answer(s.op, answer) {
            Ok(message) => {
                grpc_message(out, &message)?;
                if let Some((_, seen)) = named {
                    record_event(now_s, s, out, seen)?;
                }
            }
            Err(fail) => {
                if fresh_mapping {
                    if let Some(ids) = s.ids.as_mut() {
                        ids.far = None;
                    }
                }
                grpc::trailers(out, &fail)?;
                out.put(tag::END, &[])?;
                s.grpc_ended = true;
                break;
            }
        }
    }
    pending.drain(..done);
    s.grpc_pending = pending;
    s.grpc_searched = if s.grpc_ended {
        0
    } else {
        s.grpc_pending.len()
    };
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
        grpc_events(0, &mut call, &mut out).expect("stream");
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
        grpc_events(0, &mut call, &mut out).expect("partial");
        assert!(out.as_bytes().is_empty());
        call.grpc_pending.extend_from_slice(b"\r\n\r\n");
        grpc_events(0, &mut call, &mut out).expect("complete");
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

#[cfg(test)]
mod interrupted_bookkeeping {
    use super::*;

    fn working(binding: Binding) -> Call {
        Call {
            binding,
            op: Op::Stream,
            agent: Some("planner".into()),
            ids: Some(task::Ids::held("ours".into(), "far".into())),
            held_state: Some("working"),
            state_writes: StateWrites {
                expected: Some(b"planner\nworking\nfar".to_vec()),
                ..StateWrites::default()
            },
            recorded: true,
            responded: true,
            sent_bytes: 17,
            received_bytes: 23,
            ..Call::default()
        }
    }

    fn assert_finished(call: &mut Call, out: &mut Reply, bodies: usize, trailers: usize) {
        use busbar_plugin_abi::records::{commit as cas, RecPredRec, RecPutRec};
        flush_states(call, out).expect("flush task state");
        let (commit, nested) = Records::new(out.as_bytes())
            .flatten()
            .find(|r| r.tag == tag::COMMIT)
            .expect("conditional task update")
            .pod_tail::<plane::CommitRec>()
            .expect("commit header");
        let (predicate, expected) = Records::new(nested)
            .flatten()
            .find(|r| r.tag == generic::REC_PRED)
            .expect("predicate")
            .pod_tail::<RecPredRec>()
            .expect("predicate header");
        assert_eq!(predicate.flags, cas::REC_CALLER | cas::PRED_EQUALS);
        assert_eq!(&expected[..predicate.key_len as usize], b"task/ours");
        assert_eq!(
            &expected[predicate.key_len as usize..],
            b"planner\nworking\nfar"
        );
        let (put, value) = Records::new(nested)
            .flatten()
            .find(|r| r.tag == generic::REC_PUT)
            .expect("mutation")
            .pod_tail::<RecPutRec>()
            .expect("put header");
        assert_eq!(put.flags, cas::REC_CALLER);
        assert_eq!(put.ttl_s, task::TERMINAL_TTL_S);
        assert_eq!(
            task::held(&value[put.key_len as usize..])
                .expect("task")
                .state,
            Some("failed")
        );
        let check = commit.check;
        let mut response = Reply::new();
        response
            .put_pod(
                tag::COMMITTED,
                &plane::CommittedRec {
                    check,
                    outcome: cas::APPLIED,
                    failed: 0,
                    status: 0,
                },
            )
            .expect("host commit answer");
        assert!(state_committed(call, response.as_bytes(), out).expect("commit callback"));
        let records: Vec<_> = Records::new(out.as_bytes()).flatten().collect();
        assert_eq!(records.iter().filter(|r| r.tag == tag::END).count(), 1);
        assert_eq!(
            records.iter().filter(|r| r.tag == tag::BODY).count(),
            bodies
        );
        assert_eq!(
            records.iter().filter(|r| r.tag == tag::TRAILERS).count(),
            trailers
        );
        assert_eq!(records.iter().filter(|r| r.tag == tag::USAGE).count(), 2);
        let chains: Vec<_> = records
            .iter()
            .filter(|r| r.tag == tag::STORE)
            .filter_map(|r| r.pod_tail::<StoreRec>().ok())
            .collect();
        assert_eq!(
            chains.len(),
            1,
            "accepted transition appends one chain entry"
        );
        let (head, tail) = chains[0];
        assert_eq!(head.flags, plane::LK_CALLER | plane::LK_CHAIN);
        assert_eq!(&tail[..head.key_len as usize], b"task_event/ours");
        assert_eq!(
            &tail[head.key_len as usize..],
            task::event_entry(42, "task.terminal", "", "planner", "failed")
        );
        assert_eq!(call.held_state, Some("failed"));
    }

    #[test]
    fn grpc_transport_cut_records_failure_and_usage_once() {
        let mut call = working(Binding::Grpc);
        let mut out = Reply::new();
        cut(42, &mut call, &[], &mut out).expect("cut");
        cut(43, &mut call, &[], &mut out).expect("duplicate cut");
        assert_finished(&mut call, &mut out, 0, 1);
    }

    #[test]
    fn sse_transport_cut_records_failure_and_usage_once() {
        let mut call = working(Binding::JsonRpc);
        let mut out = Reply::new();
        cut(42, &mut call, &[], &mut out).expect("cut");
        assert_finished(&mut call, &mut out, 1, 0);
    }

    #[test]
    fn grpc_event_error_keeps_existing_trailers_and_end() {
        let mut call = working(Binding::Grpc);
        call.grpc_pending
            .extend_from_slice(b"data: {\"error\":{\"code\":-32001,\"message\":\"missing\"}}\n\n");
        let mut out = Reply::new();
        grpc_events(42, &mut call, &mut out).expect("event error");
        cut(42, &mut call, &[], &mut out).expect("bookkeeping");
        assert_finished(&mut call, &mut out, 0, 1);
    }
}

#[cfg(test)]
#[path = "tests/retry_errors.rs"]
mod retry_errors;

#[cfg(test)]
#[path = "tests/context_storage_tests.rs"]
mod context_storage_tests;

#[cfg(test)]
mod initial_sse_bom {
    use super::*;
    use busbar_plugin_abi::records::{Records, Reply};

    #[test]
    fn same_binding_task_rewrite_reads_a_split_bom_and_preserves_part_content() {
        let bytes = "\u{feff}data: {\"kind\":\"task\",\"id\":\"far\",\"status\":{\"state\":\"working\"},\"artifacts\":[{\"artifactId\":\"a\",\"parts\":[{\"kind\":\"text\",\"text\":\"\u{feff}opaque\"}]}]}\n\n".as_bytes();
        for binding in [Binding::Rest, Binding::JsonRpc, Binding::Grpc] {
            for split in 0..=3 {
                let mut call = Call {
                    binding,
                    op: Op::Stream,
                    ids: Some(task::Ids::fresh("ours".into())),
                    ..Call::default()
                };
                let mut out = Reply::new();
                // gRPC callers decode a 1.0 JSON-RPC stream; the HTTP callers use the bare 0.3 payload.
                let grpc_bytes = "\u{feff}data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"task\":{\"id\":\"far\",\"status\":{\"state\":\"TASK_STATE_WORKING\"}}}}\n\n".as_bytes();
                let bytes = if binding == Binding::Grpc {
                    grpc_bytes
                } else {
                    bytes
                };
                assert!(
                    relay_body(1, &mut call, &bytes[..split], leg::HELD_MAX, &mut out).unwrap()
                );
                assert!(
                    relay_body(1, &mut call, &bytes[split..], leg::HELD_MAX, &mut out).unwrap()
                );
                assert_eq!(call.ids.as_ref().unwrap().far.as_deref(), Some("far"));
                if binding != Binding::Grpc {
                    let body: Vec<u8> = Records::new(out.as_bytes())
                        .flatten()
                        .filter(|rec| rec.tag == tag::BODY)
                        .flat_map(|rec| rec.body.iter().copied())
                        .collect();
                    let text = std::str::from_utf8(&body).unwrap();
                    assert!(text.contains("\"id\":\"ours\""));
                    assert!(text.contains("\u{feff}opaque"));
                }
            }
        }
    }

    #[test]
    fn direct_sse_passthrough_keeps_all_original_bytes() {
        let bytes = b"\xef\xbb\xbfdata: opaque\n\n";
        let mut call = Call {
            op: Op::Stream,
            binding: Binding::Rest,
            ..Call::default()
        };
        let mut out = Reply::new();
        for piece in bytes.chunks(1) {
            assert!(relay_body(1, &mut call, piece, leg::HELD_MAX, &mut out).unwrap());
        }
        let shown: Vec<u8> = Records::new(out.as_bytes())
            .flatten()
            .filter(|rec| rec.tag == tag::BODY)
            .flat_map(|rec| rec.body.iter().copied())
            .collect();
        assert_eq!(shown, bytes);
    }
}

#[cfg(test)]
mod requested_version_tests {
    #[test]
    fn grpc_versions_require_a_complete_major_and_minor() {
        for version in [
            "10.0",
            "11.0",
            "1garbage",
            "1",
            "1.",
            "1..0",
            "1.0.extra",
            "2.0",
            "0.3",
        ] {
            let fail = super::grpc_version(Some(version.as_bytes())).expect("unsupported version");
            assert_eq!(fail.code, -32009, "{version}");
        }
        for version in ["", "1.0", "1.9", "1.0.7", " 1.2 "] {
            assert!(
                super::grpc_version(Some(version.as_bytes())).is_none(),
                "{version}"
            );
        }
        assert!(super::grpc_version(None).is_none());
    }
}
