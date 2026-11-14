// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The task a relayed hop is for: opened at the unit's first ATTEMPT over the task store's host
//! records, and settled on the far end's answer.

use std::collections::BTreeMap;

use busbar_contract::abi::sdk::publish::Keyed;
use serde_json::Value;

use crate::a2a::task::{plan_transition, Direction, Task, TaskState};
use crate::agent_arrival::AgentRefusal;
use crate::local::{self, Reach};
use crate::push::DeliveryAuth;
use crate::records::KIND_PUSH_CONFIG;
use crate::relay::{RelayReply, TaskHop, TaskSettled};
use crate::rest::STATUS_NOT_FOUND;
use crate::skill::CALLBACK_CONFIG_POINTERS;
use crate::task_identity::{self, MINT_BYTES};
use crate::tasks::{self, Halt, Planned, Records, Stamp, Write};
use crate::TaskRow;

use crate::agent_arrival::{
    CODE_INTERNAL, CODE_INVALID_PARAMS, CODE_TASK_NOT_CANCELABLE, CODE_TASK_NOT_FOUND,
    STATUS_BAD_REQUEST, STATUS_UNAVAILABLE,
};
/// The plane's words for a task verb whose `params` name no task id as a string.
pub const TASK_UNNAMED: &str = "a task verb must name its task: `params.id` is required, a string";
/// The status a cancel of a task busbar holds as terminal answers with (`TaskNotCancelableError`).
const STATUS_CONFLICT: u32 = STATUS_BAD_REQUEST;
/// The words for a task that could not be recorded.
pub const TASK_UNRECORDED: &str = "the task could not be recorded";
/// The plane's words for a cancel of a task it holds as terminal (in the style of the subscribe
/// refusal, `local::subscribe_refusal`).
pub const TASK_NOT_CANCELABLE: &str =
    "this task has reached a terminal state, so it cannot be canceled";
/// The words for an interrupted task that could not be moved back to `working`.
pub const TASK_UNRESUMED: &str = "this task cannot be resumed";
/// The words for a held task whose inline push callback could not be recorded.
pub const CALLBACK_UNRECORDED: &str = "this task's push notification config could not be recorded";
pub const TASK_NAMED_TWICE: &str = "a request must name only one task";

/// Different aliases cannot choose different task owners before admission.
pub fn conflicting_tasks(envelope: &Value) -> bool {
    let mut named = task_identity::translatable(envelope);
    named
        .next()
        .is_some_and(|first| named.any(|id| id != first))
}

/// The host's reach opening a task needs beyond the records and the destination judge: the kernel's
/// random bytes.
pub trait Mint: Reach {
    /// `random.fill` into `buf`.
    fn random(&mut self, buf: &mut [u8]) -> Result<(), Halt>;
}

/// One relayed request, as its first ATTEMPT sees it.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    /// The caller's JSON-RPC envelope.
    pub envelope: &'a Value,
    /// The envelope a request-stage rewrite left, when one did: the request relayed (its task ids
    /// translated over it). The task is opened from [`Request::envelope`].
    pub relayed: Option<&'a Value>,
    /// The bytes the hop relays, when the hop kept them (a request naming a task, or one a
    /// request-stage rewrite or a minted message id rewrote): its task ids are translated in place
    /// in these (Law 5), every other byte as the caller wrote it.
    pub relayed_bytes: Option<&'a [u8]>,
    /// The caller's reference: the task store's key prefix.
    pub caller: &'a str,
    /// The agent the kernel picked.
    pub member: &'a str,
    /// The agent the caller addressed, a fresh task's id is minted for (`a2a-{admitted agent}-…`,
    /// the agent admitted, not the pool member the walk placed it on);
    /// `None` = the member.
    pub addressed: Option<&'a str>,
    /// Now, in seconds.
    pub now: u64,
    /// Whether the instance retention gate admits this fresh submit.
    pub sweep: bool,
}

/// The accepted inline URL and credential, staged into the task's durable push config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Callback {
    /// The URL, as registered.
    pub url: String,
    /// The credential, if the config named one.
    pub auth: Option<DeliveryAuth>,
}

/// The inline callback as an opening reads it: the URL borrowed from the caller's envelope, and
/// the credential, until both are staged into the task's push config.
struct Inline<'a> {
    url: &'a str,
    auth: Option<DeliveryAuth>,
}

/// A push config as it is staged, borrowed from the request it rides in: the record's value has
/// [`local::PushConfig`]'s members, in its order.
#[derive(serde::Serialize)]
struct StagedConfig<'a> {
    id: &'a str,
    url: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    authentication: Option<&'a DeliveryAuth>,
    #[serde(skip_serializing_if = "unversioned")]
    version: &'a str,
}

/// A config staged with no version (`PushConfig::version` empty) carries no `version` member.
fn unversioned(version: &&str) -> bool {
    version.is_empty()
}

/// What opening answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opened {
    /// The hop goes ahead for this task, sending `instead` in place of the caller's bytes when a
    /// task id was translated.
    Hop {
        /// The task, boxed: the hop's answer is the larger arm by far.
        task: Box<TaskHop>,
        /// The translated request, if any id was.
        instead: Option<Vec<u8>>,
        /// Always `None`: an inline callback and its credential are held durably in the task's
        /// push config, never by the hop.
        callback: Option<Callback>,
        /// Completed retention work, for the instance gate.
        swept: Option<usize>,
        /// The refusal matching this opening's record writes (a fresh task: `503`, `-32603`,
        /// [`TASK_UNRECORDED`]; a resumed one: `503`, `-32603`, [`TASK_UNRESUMED`]; `None` for an
        /// addressed task). `open` publishes those writes itself and answers [`Opened::Refused`]
        /// when the store refuses them, so this is never the answer of a write already refused.
        unrecorded: Option<Box<AgentRefusal>>,
    },
    /// The hop does not go ahead: the caller's whole answer.
    Refused(RelayReply),
    /// A fresh task the store did not record (or refused for capacity): the caller's `503`, which
    /// the door answers with `Retry-After: 1` and a rejected audit row of action `audit`. The
    /// agent was never called, so retrying is correct.
    Unrecorded {
        /// The caller's whole answer.
        reply: RelayReply,
        /// The audit action ([`crate::statement::AUDIT_TASK_UNRECORDED`] or
        /// [`crate::statement::AUDIT_TASK_CAPACITY`]).
        audit: &'static str,
    },
}

/// The refusal an opening gives, echoing `rpc_id`.
fn refusal(status: u32, rpc_id: &Value, code: i64, message: &str) -> AgentRefusal {
    AgentRefusal::new(status, Some(rpc_id.clone()), code, message.to_string())
}

/// The answer a refused opening gives.
fn refused(status: u32, rpc_id: &Value, code: i64, message: &str) -> Opened {
    Opened::Refused(RelayReply::refused(
        &refusal(status, rpc_id, code, message),
        None,
    ))
}

/// The `503` a fresh open the store did not record answers, audited as `audit`.
fn not_recorded(rpc_id: &Value, message: &str, audit: &'static str) -> Opened {
    Opened::Unrecorded {
        reply: RelayReply::refused(
            &refusal(STATUS_UNAVAILABLE, rpc_id, CODE_INTERNAL, message),
            None,
        ),
        audit,
    }
}

/// The newest of the caller's tasks under `context_id` on `member` that is interrupted.
fn resumable(rows: Vec<TaskRow>, context_id: &str, member: &str) -> Option<TaskRow> {
    newest_interrupted(rows, context_id, |agent| agent == member)
}

/// The newest (the last listed among equals) of `rows` under `context_id` that is interrupted and
/// whose agent `on` admits: the one rule [`resumable`] and [`holder`] both pick by.
fn newest_interrupted(
    rows: Vec<TaskRow>,
    context_id: &str,
    on: impl Fn(&str) -> bool,
) -> Option<TaskRow> {
    rows.into_iter()
        .filter(|r| {
            r.context_id == context_id
                && on(&r.agent_id)
                && TaskState::parse(&r.state).is_ok_and(TaskState::is_interrupted)
        })
        .max_by_key(|r| r.updated_at)
}

/// The member holding the task a request to a failover pool is about, read off the caller's task records: the `agent_id` of the task
/// the request names (in its `params` or its message) and the caller holds, else of the newest of
/// the caller's interrupted tasks under the `contextId` it names held by ANY of the pool's
/// `members` (it resumes AT that member).
pub fn holder(
    reach: &mut dyn Records,
    envelope: &Value,
    caller: &str,
    now: u64,
    members: &[String],
) -> Result<Option<String>, Halt> {
    if conflicting_tasks(envelope) {
        return Err(Halt::Failed(TASK_NAMED_TWICE.into()));
    }
    for named in task_identity::translatable(envelope) {
        if let Some(held) = tasks::get(reach, caller, named, now)? {
            return Ok(Some(held.row.agent_id.clone()));
        }
    }
    let context = task_identity::context_of(envelope);
    if context.is_empty() {
        return Ok(None);
    }
    let rows = tasks::list(reach, caller, now)?;
    Ok(
        newest_interrupted(rows, context, |agent| members.iter().any(|m| m == agent))
            .map(|r| r.agent_id.clone()),
    )
}

/// OPEN the task request `req` is for; its record writes go to `out`. `backends` answers the far
/// end's id busbar learnt for one of the caller's task ids.
#[cfg(test)]
pub fn open(
    reach: &mut dyn Mint,
    req: &Request<'_>,
    rpc_id: &Value,
    backends: &dyn Fn(&str) -> Option<String>,
    out: &mut Vec<Write>,
) -> Result<Opened, Halt> {
    open_latched(reach, req, rpc_id, backends, out, &mut None)
}

/// [`open`], with the ticket's refused-open drain decision `owed_drain` latched across its
/// re-entries: read from the instance's hint ([`Records::owed_due`]) only on the first capacity
/// refusal, so every re-run replays its drain and reaches the retried open.
pub fn open_latched(
    reach: &mut dyn Mint,
    req: &Request<'_>,
    rpc_id: &Value,
    backends: &dyn Fn(&str) -> Option<String>,
    out: &mut Vec<Write>,
    owed_drain: &mut Option<bool>,
) -> Result<Opened, Halt> {
    if conflicting_tasks(req.envelope) {
        return Ok(refused(
            STATUS_BAD_REQUEST,
            rpc_id,
            CODE_INVALID_PARAMS,
            TASK_NAMED_TWICE,
        ));
    }
    let mut swept = None;
    if is_task_verb(req.envelope) && task_identity::named_tasks(req.envelope).is_empty() {
        return Ok(refused(
            STATUS_BAD_REQUEST,
            rpc_id,
            CODE_INVALID_PARAMS,
            TASK_UNNAMED,
        ));
    }
    let callback = match inline_callback(reach, req.envelope)? {
        Ok(callback) => callback,
        Err(message) => {
            return Ok(refused(
                STATUS_BAD_REQUEST,
                rpc_id,
                CODE_INVALID_PARAMS,
                &message,
            ))
        }
    };
    let url = callback.as_ref().map(|c| c.url);

    let version = local::Dialect::of_method(
        req.envelope
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default(),
    )
    .version();
    let mut addressed = None;
    for named in task_identity::translatable(req.envelope) {
        if let Some(held) = tasks::get(reach, req.caller, named, req.now)? {
            addressed = Some(held.row);
            break;
        }
    }
    if addressed.is_none() && addresses_a_task(req.envelope) {
        return Ok(refused(
            STATUS_NOT_FOUND,
            rpc_id,
            CODE_TASK_NOT_FOUND,
            local::NO_SUCH_TASK,
        ));
    }
    let context = task_identity::context_of(req.envelope);
    let resumed = match (&addressed, context.is_empty()) {
        (None, false) => resumable(
            tasks::list(reach, req.caller, req.now)?,
            context,
            req.member,
        ),
        _ => None,
    };
    let (task, unrecorded) = match (addressed, resumed) {
        (Some(row), _)
            if is_cancel(req.envelope)
                && TaskState::parse(&row.state).is_ok_and(TaskState::is_terminal) =>
        {
            return Ok(refused(
                STATUS_CONFLICT,
                rpc_id,
                CODE_TASK_NOT_CANCELABLE,
                TASK_NOT_CANCELABLE,
            ));
        }
        (Some(mut row), _) => {
            match put_config(reach, req, callback.as_ref(), version, &row.task_id) {
                Err(Halt::Pending) => return Err(Halt::Pending),
                Err(Halt::Failed(_)) => {
                    unrecorded_warning("callback", req.member, &row.task_id);
                    return Ok(refused(
                        STATUS_UNAVAILABLE,
                        rpc_id,
                        CODE_INTERNAL,
                        CALLBACK_UNRECORDED,
                    ));
                }
                Ok(()) => {}
            }
            let task = TaskHop {
                task_id: std::mem::take(&mut row.task_id),
                context_id: std::mem::take(&mut row.context_id),
                addressed: true,
                skill: None,
                references: Vec::new(),
            };
            (task, None)
        }
        (None, Some(mut row)) => {
            let at = Stamp {
                caller: req.caller,
                request_id: &row.task_id,
                now: req.now,
            };
            let mut plan = |held: &TaskRow| -> Planned {
                plan_transition(TaskState::Working, at.now)(held).map(|(mut next, kind)| {
                    if url.is_some() {
                        crate::request_json::wipe_string(&mut next.push_callback);
                        next.push_version.clear();
                    }
                    Some((next, kind))
                })
            };
            let config =
                config_value(req, callback.as_ref(), version)?.map(crate::relay::RawBytes::from);
            match tasks::change_configured(reach, &at, &row.task_id, &mut plan, config.as_deref()) {
                Err(Halt::Pending) => return Err(Halt::Pending),
                Err(Halt::Failed(_)) => {
                    unrecorded_warning("task_resume", req.member, &row.task_id);
                    return Ok(refused(
                        STATUS_UNAVAILABLE,
                        rpc_id,
                        CODE_INTERNAL,
                        TASK_UNRESUMED,
                    ));
                }
                Ok(_) => {}
            }
            let task = TaskHop {
                task_id: std::mem::take(&mut row.task_id),
                context_id: std::mem::take(&mut row.context_id),
                addressed: false,
                skill: None,
                references: Vec::new(),
            };
            let unresumed = refusal(STATUS_UNAVAILABLE, rpc_id, CODE_INTERNAL, TASK_UNRESUMED);
            (task, Some(unresumed))
        }
        (None, None) => {
            let mut random = [0u8; MINT_BYTES];
            reach.random(&mut random)?;
            let task_id = task_identity::mint(req.addressed.unwrap_or(req.member), random);
            let context_id = if context.is_empty() {
                task_id.clone()
            } else {
                context.to_string()
            };
            let at = Stamp {
                caller: req.caller,
                now: req.now,
            };
            let config =
                config_value(req, callback.as_ref(), version)?.map(crate::relay::RawBytes::from);
            let submitted = match Task::submitted(
                task_id.as_str(),
                context_id.as_str(),
                req.caller,
                Direction::Inbound,
                req.now,
            ) {
                Ok(task) => Ok(task),
                Err(e) => {
                    // TODO(cold): the words of a task that could not be opened
                    let words = e.to_string();
                    Err(Halt::Failed(words))
                }
            };
            let opened = submitted.and_then(|mut t| {
                t.push_callback = None;
                t.to_row()
            });
            let attempt = |reach: &mut dyn Mint| {
                submitted.clone().and_then(|row| {
                    tasks::open_configured(
                        reach,
                        &at,
                        row,
                        req.member,
                        config.clone().map(crate::relay::RawBytes::into_vec),
                    )
                })
            };
            let capacity = |opened: &Result<TaskRow, Halt>| matches!(opened, Err(Halt::Failed(words)) if words == crate::task_quota::CAPACITY_REFUSAL);
            let mut opened = attempt(reach);
            // A full quota may be held by deferred releases: drain them on this same submit and
            // retry once with a fresh publication. The decision is latched per ticket.
            if capacity(&opened) && *owed_drain.get_or_insert_with(|| reach.owed_due(req.now)) {
                match tasks::drain_owed(reach, tasks::SWEEP_BUDGET) {
                    Err(Halt::Pending) => return Err(Halt::Pending),
                    Ok(cleared) if cleared > 0 => opened = attempt(reach),
                    Ok(_) | Err(Halt::Failed(_)) => {}
                }
            }
            match opened {
                Err(Halt::Pending) => return Err(Halt::Pending),
                Err(Halt::Failed(words)) if words == crate::task_quota::CAPACITY_REFUSAL => {
                    return Ok(not_recorded(
                        rpc_id,
                        crate::task_quota::CAPACITY_REFUSAL,
                        crate::statement::AUDIT_TASK_CAPACITY,
                    ));
                }
                Err(Halt::Failed(_)) => {
                    unrecorded_warning("task_open", req.member, &task_id);
                    return Ok(not_recorded(
                        rpc_id,
                        TASK_UNRECORDED,
                        crate::statement::AUDIT_TASK_UNRECORDED,
                    ));
                }
                Ok(_) => {}
            }

            if req.sweep {
                match tasks::retention_sweep(reach, req.now, tasks::SWEEP_BUDGET, out) {
                    Err(Halt::Pending) => return Err(Halt::Pending),
                    Err(Halt::Failed(_)) => busbar_contract::diag_warn!(
                        crate::diagnostics::A2A_TASK_STATE_UNREAD,
                        stage = "retention_sweep",
                        agent = %req.member,
                        task = %task_id,
                        "a2a: the task retention sweep did not complete; the submission continues"
                    ),
                    Ok(touched) => swept = Some(touched),
                }
            }
            let task = TaskHop {
                task_id,
                context_id,
                addressed: false,
                skill: None,
                references: Vec::new(),
            };
            let unrecorded = refusal(STATUS_UNAVAILABLE, rpc_id, CODE_INTERNAL, TASK_UNRECORDED);
            (task, Some(unrecorded))
        }
    };
    // Only an addressed task was read as held: its id is the one the hop carries.
    let held = task.addressed.then_some(task.task_id.as_str());
    let (instead, references) = translated(reach, req, backends, held)?;
    Ok(Opened::Hop {
        task: Box::new(TaskHop { references, ..task }),
        instead,

        callback: None,
        swept,
        unrecorded: unrecorded.map(Box::new),
    })
}

/// Warn that an opening's record writes at `stage` failed for `task` on `agent`; the store's words
/// are never logged (they may carry stored bytes), only where the write failed.
fn unrecorded_warning(stage: &str, agent: &str, task: &str) {
    busbar_contract::diag_warn!(
        crate::diagnostics::A2A_TASK_STATE_UNREAD,
        stage = %stage,
        agent = %agent,
        task = %task,
        "a2a: the task's record writes did not complete; the request is refused"
    );
}

fn put_config(
    reach: &mut dyn Records,
    req: &Request<'_>,
    callback: Option<&Inline<'_>>,
    version: &str,
    task_id: &str,
) -> Result<(), Halt> {
    let Some(value) = config_value(req, callback, version)? else {
        return Ok(());
    };
    let value = crate::relay::RawBytes::from(value);
    let at = Stamp {
        caller: req.caller,
        now: req.now,
    };
    for _ in tasks::attempts() {
        let expected = reach.get(KIND_PUSH_CONFIG, &tasks::task_key(req.caller, task_id))?;
        if tasks::write_config(reach, &at, task_id, expected, value.clone().into_vec())? {
            return Ok(());
        }
    }
    Err(Halt::Failed(
        "inline push config kept changing under this write".into(),
    ))
}

fn config_value(
    req: &Request<'_>,
    callback: Option<&Inline<'_>>,
    version: &str,
) -> Result<Option<Vec<u8>>, Halt> {
    let Some(callback) = callback else {
        return Ok(None);
    };
    let stored = StagedConfig {
        id: inline_config(req.envelope)
            .and_then(|c| c.get("id"))
            .and_then(Value::as_str)
            .unwrap_or_default(),
        url: callback.url,
        authentication: callback.auth.as_ref(),
        version,
    };
    let value = crate::push::record_value(&stored)
        .map_err(|_| Halt::Failed("push config could not be encoded".into()))?;
    Ok(Some(value))
}

/// The answer of a request that would OPEN A FRESH TASK when the store refuses a write its unit
/// needs before the opening records the task (the kernel ends the unit `durability_unavailable`
/// ahead of its first ATTEMPT, as when the caller's binding cannot be written): the task could not
/// be recorded, `503`, `-32603`, [`TASK_UNRECORDED`], echoing `rpc_id`, as the opening itself
/// answers a refused record. `None` for a request that names a task: its opening reads that task
/// before it decides what a refused write means.
pub(crate) fn unopened(envelope: &Value, rpc_id: &Value) -> Option<AgentRefusal> {
    (task_identity::translatable(envelope).is_empty() && !addresses_a_task(envelope))
        .then(|| refusal(STATUS_UNAVAILABLE, rpc_id, CODE_INTERNAL, TASK_UNRECORDED))
}

/// Whether `envelope` is ADDRESSED to a task, so that a task the caller does not hold refuses it:
fn addresses_a_task(envelope: &Value) -> bool {
    is_task_verb(envelope) || !task_identity::message_tasks(envelope).is_empty()
}

/// Whether `envelope` is a task verb (`GetTask`, `CancelTask`, `SubscribeToTask`, either spelling):
/// a request about one task, which it must name.
fn is_task_verb(envelope: &Value) -> bool {
    use crate::ops::{row_for, OP_TASK_CANCEL, OP_TASK_GET, OP_TASK_SUBSCRIBE};
    envelope
        .get("method")
        .and_then(Value::as_str)
        .and_then(row_for)
        .is_some_and(|row| [OP_TASK_GET, OP_TASK_CANCEL, OP_TASK_SUBSCRIBE].contains(&row.op))
}

/// Whether `envelope` is a `CancelTask`, in either spelling.
fn is_cancel(envelope: &Value) -> bool {
    envelope
        .get("method")
        .and_then(Value::as_str)
        .and_then(crate::ops::row_for)
        .is_some_and(|row| row.op == crate::ops::OP_TASK_CANCEL)
}

/// THE INLINE CONFIG OBJECT whose `url` is the callback: the first supported spelling that carries
/// a non-empty one, so the credential is read out of the same object as the URL.
fn inline_config(envelope: &Value) -> Option<&Value> {
    CALLBACK_CONFIG_POINTERS.into_iter().find_map(|p| {
        crate::request_json::pointer(envelope, p).filter(|cfg| {
            cfg.get("url")
                .and_then(Value::as_str)
                .is_some_and(|u| !u.is_empty())
        })
    })
}

/// THE PUSH CALLBACK `envelope` carries inline, judged: `Ok(None)` for none, the callback as it
/// passed, or the refusal's words (a credential busbar cannot present, or a URL the floor refuses).
fn inline_callback<'e>(
    reach: &mut dyn Reach,
    envelope: &'e Value,
) -> Result<Result<Option<Inline<'e>>, String>, Halt> {
    let Some(cfg) = inline_config(envelope) else {
        return Ok(Ok(None));
    };
    if cfg
        .get("token")
        .is_some_and(|token| !token.is_null() && token.as_str() != Some(""))
    {
        // TODO(cold): the refusal of an inline config that carries a token
        let refusal = local::TOKEN_UNCARRIED.to_string();
        return Ok(Err(refusal));
    }
    let auth = match local::delivery_auth(cfg) {
        Ok(auth) => auth,
        Err(message) => return Ok(Err(message)),
    };
    let url = cfg.get("url").and_then(Value::as_str).unwrap_or_default();
    Ok(local::judge_callback(reach, url)?.map(|()| Some(Inline { url, auth })))
}

/// The request with every task id the caller holds, and whose far-end id busbar learnt, sent on as
/// the far end's; `None` when none is. `held` is the task id [`open`] already read as held, not
/// read again.
fn translated(
    reach: &mut dyn Mint,
    req: &Request<'_>,
    backends: &dyn Fn(&str) -> Option<String>,
    held: Option<&str>,
) -> Result<Translated, Halt> {
    let mut owned = BTreeMap::new();
    let relayed = req.relayed.unwrap_or(req.envelope);
    let ids = task_identity::translatable(relayed).chain(task_identity::referenced_tasks(relayed));
    for id in ids {
        if owned.contains_key(id) {
            continue;
        }
        let Some(backend) = backends(id).filter(|b| b != id) else {
            continue;
        };
        if held == Some(id) || tasks::get(reach, req.caller, id, req.now)?.is_some() {
            owned.insert(id.to_string(), backend);
        }
    }
    if owned.is_empty() {
        return Ok((None, Vec::new()));
    }
    let printed;
    let bytes = match req.relayed_bytes {
        Some(bytes) => bytes,
        None => {
            let rendered = match crate::relay::json_bytes(relayed) {
                Ok(rendered) => rendered,
                Err(e) => {
                    // TODO(cold): the words of a relayed request that could not be rendered
                    let words = e.to_string();
                    return Err(Halt::Failed(words));
                }
            };
            printed = crate::relay::RawBytes::from(rendered);
            printed.as_slice()
        }
    };
    let instead = task_identity::translate_request(bytes, &|id| owned.get(id).cloned());
    let references = owned
        .into_iter()
        .map(|(ours, theirs)| (theirs, ours))
        .collect();
    Ok((instead, references))
}

/// What [`translated`] answers: the request to send in place of the caller's bytes, when an id was
/// translated, and each translated task as the far end's id then busbar's, for the answer.
type Translated = (Option<Vec<u8>>, Vec<(String, String)>);

/// The error-once latches of the refused record writes, one per condition: a store outage persists across
/// every relayed outcome, so the first refusal of a kind is an error and the rest hold at debug.
/// Plane memory of the door instance (a restart forgets it), never a process global.
#[derive(Debug, Default)]
pub struct Latches {
    tripped: Keyed<u8, ()>,
}

/// The [`Latches`] kind of a refused unary outcome write.
const LATCH_RELAYED: u8 = 0;
/// The [`Latches`] kind of a refused streamed transition write.
const LATCH_STREAMED: u8 = 1;
/// The [`Latches`] kind of a refused `failed` write.
const LATCH_FAILURE: u8 = 2;
/// The [`Latches`] kind of a refused artifact cursor write.
const LATCH_CURSOR: u8 = 3;
/// The [`Latches`] kind of a deferred terminal release.
const LATCH_DEFERRED: u8 = 4;

impl Latches {
    /// Trip latch `kind`; `true` when this is the first trip.
    fn first(&self, kind: u8) -> bool {
        self.tripped.with_all(|m| m.insert(kind, ()).is_none())
    }
}

/// Emit the diagnostic at warning the first time `latch` is tripped and at debug after that.
macro_rules! latched {
    ($latches:expr, $kind:expr, $diag:expr, $($rest:tt)*) => {
        if $latches.first($kind) {
            busbar_contract::diag_warn!($diag, $($rest)*)
        } else {
            busbar_contract::diag_debug!($diag, $($rest)*)
        }
    };
}

/// A record write the store refused, reported and never fatal: the hop SUCCEEDED, the caller is
/// owed its answer, and the stream keeps flowing.
pub(crate) enum WriteRefused {
    /// The unary hop's reported state.
    Relayed,
    /// A streamed event's state.
    Streamed(TaskState),
    /// The hop's task ended `failed`.
    Failure,
    /// The artifact resume cursor.
    Cursor,
}

impl WriteRefused {
    pub(crate) fn report(&self, latches: &Latches, task: &str, error: &str) {
        use crate::diagnostics::{A2A_FAILURE_UNRECORDED, A2A_RELAYED_OUTCOME_UNRECORDED};
        match self {
            Self::Relayed => latched!(
                latches, LATCH_RELAYED,
                A2A_RELAYED_OUTCOME_UNRECORDED,
                task = %task,
                error = %error,
                "a2a: the relayed task's outcome could not be recorded"
            ),
            Self::Streamed(state) => latched!(
                latches, LATCH_STREAMED,
                A2A_RELAYED_OUTCOME_UNRECORDED,
                task = %task,
                state = %state.as_str(),
                error = %error,
                "a2a: a streamed task transition could not be recorded"
            ),
            Self::Failure => latched!(
                latches, LATCH_FAILURE,
                A2A_FAILURE_UNRECORDED,
                task = %task,
                error = %error,
                "a2a: a failed task could not be recorded as failed"
            ),
            Self::Cursor => latched!(
                latches, LATCH_CURSOR,
                A2A_RELAYED_OUTCOME_UNRECORDED,
                task = %task,
                error = %error,
                "a2a: a streamed task's artifact resume cursor could not be recorded"
            ),
        }
    }
}

/// SETTLE `task` on what its answer said; the record writes go to `out`. A write the store refuses
/// is not the caller's failure: the answer stands.
pub fn settle_on_answer(
    rec: &mut dyn Records,
    task: &TaskHop,
    settled: &TaskSettled,
    caller: &str,
    now: u64,
    out: &mut [Write],
    latches: &Latches,
) -> Result<Option<TaskRow>, Halt> {
    let (to, artifact) = match settled {
        TaskSettled::Reported { state, .. } if *state == TaskState::Submitted => return Ok(None),
        TaskSettled::Reported { state, .. } => (Some(*state), false),
        TaskSettled::Failed => (Some(TaskState::Failed), false),
        TaskSettled::Event {
            state, artifact, ..
        } => (
            state.filter(|state| *state != TaskState::Submitted),
            *artifact,
        ),
    };
    let at = Stamp { caller, now };
    let mut moved = None;
    if let Some(to) = to {
        // A change publishes its own writes (`tasks::change` stages nothing into its `out`).
        let transitioned = {
            let mut staged = tasks::Staged::new(&mut *rec, out);
            let mut plan = |row: &TaskRow| -> Planned {
                if TaskState::parse(&row.state).is_ok_and(|held| held == to) {
                    return Ok(None);
                }
                plan_transition(to, now)(row).map(Some)
            };
            tasks::change(&mut staged, &at, &task.task_id, &mut plan, &mut Vec::new())
        };
        // A terminal transition whose counter change lost its lane wait or its retry budget is
        // re-planned as a DEFERRED RELEASE: the terminal row with its release owed, which changes
        // neither counter, so the caller's answer is delivered over a clean commit.
        let transitioned = match transitioned {
            Err(Halt::Failed(words)) if to.is_terminal() && deferrable(&words) => {
                let deferred = {
                    let mut staged = tasks::Staged::new(&mut *rec, out);
                    let mut plan = |row: &TaskRow| -> Planned {
                        if TaskState::parse(&row.state).is_ok_and(|held| held == to) {
                            return Ok(None);
                        }
                        plan_transition(to, now)(row).map(Some)
                    };
                    tasks::change_deferred(&mut staged, &at, &task.task_id, &mut plan)
                };
                if let Ok(Some(_)) = &deferred {
                    rec.owed_deferred();
                    latched!(
                        latches, LATCH_DEFERRED,
                        crate::diagnostics::A2A_RELAYED_OUTCOME_UNRECORDED,
                        stage = "a2a.task.release_deferred",
                        task = %task.task_id,
                        "a2a: the relayed task's terminal state is recorded; its active-task release is deferred"
                    );
                }
                deferred
            }
            other => other,
        };
        match transitioned {
            Err(Halt::Pending) => return Err(Halt::Pending),
            Err(Halt::Failed(words)) => {
                let refused = match settled {
                    TaskSettled::Failed => WriteRefused::Failure,
                    TaskSettled::Reported { .. } => WriteRefused::Relayed,
                    TaskSettled::Event { .. } => WriteRefused::Streamed(to),
                };
                refused.report(latches, &task.task_id, &words);
            }
            Ok(row) => moved = row,
        }
    }
    if artifact {
        let bumped = {
            let mut staged = tasks::Staged::new(&mut *rec, out);
            tasks::bump_cursor(&mut staged, &at, &task.task_id, &mut Vec::new())
        };
        match bumped {
            Err(Halt::Pending) => return Err(Halt::Pending),
            Err(Halt::Failed(words)) => WriteRefused::Cursor.report(latches, &task.task_id, &words),
            Ok(_) => {}
        }
    }
    Ok(moved)
}

/// Whether a failed counter change may be deferred: it lost its lane wait or its retry budget.
fn deferrable(words: &str) -> bool {
    words == crate::conditional_publication::LANE_TIMEOUT
        || words == crate::conditional_publication::QUOTA_DEADLINE
}

#[cfg(test)]
#[path = "tests/task_hop_tests.rs"]
mod tests;
