// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `ListTasks`, answered here from the caller's own task records (docs/a2a.md "ListTasks"). Pure: no host.
//!
//! An agent's own task list names every caller's tasks under the agent's own ids, and a task id is the whole
//! capability to read or cancel a task (for an anonymous caller the only one), so the list is never relayed. Once
//! core granted the caller the agent (the grant every verb asks), the plane LOOKUPs its task records in the
//! caller's scope ([`ask`]), keeps those on the agent the request names ([`page`]) and answers with Busbar's ids
//! and the last state it saw, nothing else ([`render`]). The plane keeps no list of its own.

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::plane;
use busbar_plugin_sdk::typed::plane::{Answer as Rec, Answers};

use crate::wire::OutSink;
use serde::Serialize;
use sonic_rs::{JsonValueTrait, Value};

use crate::proto::RpcFail;
use crate::task;
use crate::wkt::Timestamp;

/// The audit action of a ListTasks: one rejected row per refusal, one applied row per answered list.
pub(crate) const AUDIT_ACTION: &str = "a2a.list_tasks";
/// The most tasks held for one caller, across all agents, that a list is answered over.
pub(crate) const HELD_MAX: u32 = 256;
/// `pageSize` when the request names none, and its bounds.
pub(crate) const PAGE_DEFAULT: u32 = 50;
pub(crate) const PAGE_MAX: u32 = 100;
/// The first byte of every page token this build issues (its format's version).
const TOKEN_VERSION: u8 = 2;
/// The longest task id listed (the bound of a task id as a caller reference, `HANDLE`).
const ID_MAX: usize = 128;
const TOKEN_TIME_BYTES: usize = std::mem::size_of::<u64>();
/// One version byte, the timestamp, and the longest ID, at six bits per unpadded base64url character.
const TOKEN_MAX: usize = ((1 + TOKEN_TIME_BYTES + ID_MAX) * 8).div_ceil(6);
const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// A task id a list names and a page token carries: 1 to [`ID_MAX`] printable ASCII characters, as every id
/// Busbar mints is (22 characters of base64url).
fn listable(id: &[u8]) -> bool {
    (1..=ID_MAX).contains(&id.len()) && id.iter().all(u8::is_ascii_graphic)
}

/// What a ListTasks asks for, judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Query {
    pub page_size: u32,
    /// The place after the last task of the page before (the page token, read): its status time and id; None from
    /// the first task.
    pub after: Option<(u64, String)>,
    /// Only tasks of this context.
    pub context: Option<String>,
    /// Only tasks whose status moved after this instant (UNIX seconds, nanoseconds).
    pub changed_after: Option<(i64, i32)>,
    /// Only tasks last seen in this state.
    pub status: Option<&'static str>,
}

impl Default for Query {
    fn default() -> Self {
        Query {
            page_size: PAGE_DEFAULT,
            after: None,
            context: None,
            changed_after: None,
            status: None,
        }
    }
}

/// One of a ListTasks' parameters, as the request carried it: a JSON member (JSON-RPC, and a gRPC call composed to
/// JSON-RPC) or a query value (HTTP+JSON).
#[derive(Clone, Copy)]
enum Param<'a> {
    Json(&'a Value),
    Text(&'a str),
}

impl<'a> Param<'a> {
    /// Absent in effect: a JSON `null`, or an empty query value.
    fn unset(self) -> bool {
        match self {
            Param::Json(v) => v.is_null(),
            Param::Text(t) => t.is_empty(),
        }
    }

    /// The text of a string member or a query value; None for any other JSON.
    fn text(self) -> Option<&'a str> {
        match self {
            Param::Json(v) => v.as_str(),
            Param::Text(t) => Some(t),
        }
    }

    /// An integer: a JSON integer, or its decimal text (ProtoJSON writes an int as either).
    fn int(self) -> Option<i64> {
        match self {
            Param::Json(v) if v.is_number() => v.as_i64(),
            _ => self.text().and_then(|t| t.parse().ok()),
        }
    }

    /// A boolean: a JSON boolean, or the query words `true`/`false`.
    fn boolean(self) -> Option<bool> {
        match self {
            Param::Json(v) => v.as_bool(),
            Param::Text("true") => Some(true),
            Param::Text("false") => Some(false),
            Param::Text(_) => None,
        }
    }
}

/// The parameters of a JSON-RPC (or composed gRPC) ListTasks: `params` an object, or absent.
pub(crate) fn query_json(params: Option<&Value>) -> Result<Query, RpcFail> {
    let Some(params) = params.filter(|p| !p.is_null()) else {
        return judge(|_| None);
    };
    if !params.is_object() {
        return Err(RpcFail::invalid_params("ListTasks params are one object"));
    }
    judge(|name| params.get(name).map(Param::Json))
}

/// The parameters of an HTTP+JSON ListTasks: its query (`a=b&c=d`). A name the list does not read (the
/// mount's `agent`, say) is no parameter of it.
pub(crate) fn query_rest(query: &str) -> Result<Query, RpcFail> {
    let pairs: Vec<(String, String)> = query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(k, v)| (unquery(k), unquery(v)))
        .collect();
    judge(|name| {
        pairs
            .iter()
            .find_map(|(k, v)| (k == name).then_some(Param::Text(v.as_str())))
    })
}

/// A query component, percent-decoded (`+` is a space); a malformed escape stays as written.
pub(crate) fn unquery(text: &str) -> String {
    let bytes = text.as_bytes();
    let hex = |at: usize| {
        bytes
            .get(at)
            .and_then(|b| char::from(*b).to_digit(16))
            .and_then(|d| u8::try_from(d).ok())
    };
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match (bytes[i], hex(i + 1), hex(i + 2)) {
            (b'%', Some(h), Some(l)) => {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
            (b'+', ..) => out.push(b' '),
            (b, ..) => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Judge each parameter by name.
fn judge<'a>(get: impl Fn(&str) -> Option<Param<'a>>) -> Result<Query, RpcFail> {
    let set = |name| get(name).filter(|p| !p.unset());
    let page_size = match set("pageSize") {
        None => PAGE_DEFAULT,
        Some(p) => p
            .int()
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| (1..=PAGE_MAX).contains(n))
            .ok_or_else(|| {
                RpcFail::invalid_params("pageSize must be an integer from 1 to 100 (default 50)")
            })?,
    };
    let after = match set("pageToken") {
        None => None,
        Some(p) => Some(p.text().and_then(token_id).ok_or_else(|| {
            RpcFail::invalid_params(
                "pageToken was not issued by Busbar: resume with a nextPageToken this list answered",
            )
        })?),
    };
    let status = match set("status") {
        None => None,
        Some(p) => status_of(p)?,
    };
    // An empty contextId names no conversation: it filters nothing.
    let context = match set("contextId") {
        None => None,
        Some(p) => Some(
            p.text()
                .ok_or_else(|| RpcFail::invalid_params("contextId must be a string"))?
                .to_owned(),
        )
        .filter(|c| !c.is_empty()),
    };
    let changed_after = match set("statusTimestampAfter") {
        None => None,
        Some(p) => {
            let at = p
                .text()
                .and_then(|t| t.parse::<Timestamp>().ok())
                .ok_or_else(|| {
                    RpcFail::invalid_params(
                        "statusTimestampAfter must be an RFC 3339 timestamp, e.g. 2025-10-27T10:00:00Z",
                    )
                })?;
            Some((at.seconds, at.nanos))
        }
    };
    // Busbar keeps no artifacts, so a list carries none either way; the flag is judged, not ignored.
    if set("includeArtifacts").is_some_and(|p| p.boolean().is_none()) {
        return Err(RpcFail::invalid_params(
            "includeArtifacts must be a boolean",
        ));
    }
    // No history is answered, so any historyLength is met; one that is not a count is malformed.
    if set("historyLength").is_some_and(|p| p.int().is_none_or(|n| n < 0)) {
        return Err(RpcFail::invalid_params(
            "historyLength must be a non-negative integer",
        ));
    }
    Ok(Query {
        page_size,
        after,
        context,
        changed_after,
        status,
    })
}

/// The `status` filter: a state in either spelling (`TASK_STATE_WORKING`, `working`), or its ProtoJSON enum
/// number. The unspecified state filters nothing.
fn status_of(p: Param<'_>) -> Result<Option<&'static str>, RpcFail> {
    const NUMBERED: [Option<&str>; 9] = [
        None,
        Some("submitted"),
        Some("working"),
        Some("completed"),
        Some("failed"),
        Some("canceled"),
        Some("input-required"),
        Some("rejected"),
        Some("auth-required"),
    ];
    let named = match p {
        Param::Json(v) if v.is_number() => v
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .and_then(|n| NUMBERED.get(n).copied()),
        _ => p.text().and_then(|text| {
            if text == "TASK_STATE_UNSPECIFIED" {
                Some(None)
            } else {
                task::state_word(text).map(Some)
            }
        }),
    };
    named.ok_or_else(|| RpcFail::invalid_params("status names no task state"))
}

/// LOOKUP the task records the caller holds, one more than [`HELD_MAX`] so the bound is judged in one read.
/// Caller-scoped: core reads only this caller's records (and an anonymous caller, who names no task here, none).
pub(crate) fn ask(out: &mut dyn OutSink) -> Result<(), Fail> {
    out.lookup(
        plane::LK_PREFIX | plane::LK_CALLER,
        HELD_MAX + 1,
        task::record_key("").as_bytes(),
    )?;
    Ok(())
}

/// One listed task: Busbar's id and the last state Busbar saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Listed {
    pub id: String,
    pub state: Option<&'static str>,
    /// When the state last moved (UNIX seconds), when the record says.
    pub at: Option<u64>,
    /// The task's context id, when the record says.
    pub context: Option<String>,
}

/// What core's LOOKUP answer holds for `agent`: every task the caller holds there, and how many task records the
/// caller holds across all agents. A record that names no agent's id holds a task nothing may be done with
/// (A2A-TASKIDS: `GetTask` on it is `TASK_NOT_FOUND`), so it is not listed; it still counts toward the bound.
/// None when a record of the answer cannot be read: it may be a task record, and one dropped would let a list over
/// the bound, or missing a task, be answered as whole ([`unreadable`]).
pub(crate) fn held(bytes: &[u8], agent: &str) -> Option<(usize, Vec<Listed>)> {
    let prefix = task::record_key("");
    let mut count = 0;
    let mut tasks = Vec::new();
    for answer in Answers::new(bytes) {
        let Rec::LookupHit { key, value, .. } = answer.ok()? else {
            continue;
        };
        count += 1;
        let id = std::str::from_utf8(key)
            .ok()
            .and_then(|key| key.strip_prefix(prefix.as_str()))
            .filter(|id| listable(id.as_bytes()));
        let (Some(id), Some(held)) = (id, task::held(value)) else {
            continue;
        };
        if held.agent == agent && held.far.is_some() {
            tasks.push(Listed {
                id: id.to_owned(),
                state: held.state,
                at: held.at.filter(|at| stamp(Some(*at)).is_some()),
                context: held.context,
            });
        }
    }
    Some((count, tasks))
}

/// Core's answer held a record the plane cannot read: refused, never answered over the records that could be read.
pub(crate) fn unreadable() -> RpcFail {
    RpcFail::refused(
        500,
        "a task record core answered for this caller could not be read: Busbar refuses rather than answer a list \
         it cannot bound; read each task with GetTask",
    )
}

/// The list over the bound: refused, never answered truncated.
pub(crate) fn over_bound() -> RpcFail {
    RpcFail::unsupported_operation(400, format!(
        "more than {HELD_MAX} tasks are held for this caller across all agents: Busbar refuses rather than \
         answer a truncated list; read each task with GetTask"
    ))
}

/// One page of the list: the tasks after the token, in id order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Page {
    pub tasks: Vec<Listed>,
    /// Empty on the last page.
    pub next_page_token: String,
    pub page_size: u32,
    /// The tasks matching the filter when this page was read.
    pub total_size: usize,
}

/// The page as the gRPC line's one `lf.a2a.v1.ListTasksResponse` message, built from the records directly: each task
/// its id and state (A2A 1.0's `TaskState`, the 1.0 spelling being the gRPC line's), nothing else.
pub(crate) fn message(page: &Page) -> Vec<u8> {
    use crate::grpc_model::pb;
    use prost::Message as _;
    let tasks = page
        .tasks
        .iter()
        .map(|t| pb::Task {
            id: t.id.clone(),
            context_id: t.context.clone().unwrap_or_default(),
            status: Some(pb::TaskStatus {
                timestamp: stamp(t.at),
                state: pb::TaskState::from_str_name(spelled(t.state, true))
                    .unwrap_or(pb::TaskState::Unspecified) as i32,
                ..pb::TaskStatus::default()
            }),
            ..pb::Task::default()
        })
        .collect();
    pb::ListTasksResponse {
        tasks,
        next_page_token: page.next_page_token.clone(),
        page_size: i32::try_from(page.page_size).unwrap_or(i32::MAX),
        total_size: i32::try_from(page.total_size).unwrap_or(i32::MAX),
    }
    .encode_to_vec()
}

/// The page `query` asks for of `tasks` (one caller's, on one agent).
pub(crate) fn page(query: &Query, mut tasks: Vec<Listed>) -> Page {
    if let Some(status) = query.status {
        tasks.retain(|t| t.state == Some(status));
    }
    if let Some(context) = query.context.as_deref() {
        tasks.retain(|t| t.context.as_deref() == Some(context));
    }
    if let Some((secs, nanos)) = query.changed_after {
        // A task whose record holds no status time cannot be shown to have moved after it.
        let after = i128::from(secs) * 1_000_000_000 + i128::from(nanos);
        tasks.retain(|t| {
            t.at.is_some_and(|at| i128::from(at) * 1_000_000_000 > after)
        });
    }
    // Most recently moved first, as A2A 3.1.4 sorts; the id breaks a tie so the order is total.
    tasks.sort_by(|a, b| order(a).cmp(&order(b)));
    tasks.dedup_by(|a, b| a.id == b.id);
    let total_size = tasks.len();
    let start = query.after.as_ref().map_or(0, |(at, id)| {
        tasks.partition_point(|t| order(t) <= (std::cmp::Reverse(*at), id.as_str()))
    });
    let size = usize::try_from(query.page_size).unwrap_or(usize::MAX);
    let end = start.saturating_add(size).min(total_size);
    tasks.truncate(end);
    tasks.drain(..start.min(end));
    let next_page_token = match tasks.last() {
        Some(last) if end < total_size => token(last.at.unwrap_or(0), &last.id),
        _ => String::new(),
    };
    Page {
        tasks,
        next_page_token,
        page_size: query.page_size,
        total_size,
    }
}

/// A task's place in the list: most recently moved first, then by id.
fn order(t: &Listed) -> (std::cmp::Reverse<u64>, &str) {
    (std::cmp::Reverse(t.at.unwrap_or(0)), t.id.as_str())
}

/// A page token: the version byte, the last listed task's status time (8 bytes, big-endian) then its id, in
/// unpadded base64url. It names a place in the caller's own list and grants nothing.
fn token(at: u64, id: &str) -> String {
    let mut raw = Vec::with_capacity(1 + TOKEN_TIME_BYTES + id.len());
    raw.push(TOKEN_VERSION);
    raw.extend_from_slice(&at.to_be_bytes());
    raw.extend_from_slice(id.as_bytes());
    let mut out = String::with_capacity(raw.len().div_ceil(3) * 4);
    for chunk in raw.chunks(3) {
        let bits = (u32::from(chunk[0]) << 16)
            | (u32::from(chunk.get(1).copied().unwrap_or(0)) << 8)
            | u32::from(chunk.get(2).copied().unwrap_or(0));
        for shift in [18, 12, 6, 0].into_iter().take(chunk.len() + 1) {
            out.push(char::from(BASE64URL[((bits >> shift) & 63) as usize]));
        }
    }
    out
}

/// The id a page token this build issued names; None for any other text (not canonical unpadded base64url, a
/// version this build does not write, or no id a task can have).
fn token_id(text: &str) -> Option<(u64, String)> {
    if text.len() > TOKEN_MAX {
        return None;
    }
    let mut raw = Vec::with_capacity(text.len() * 3 / 4);
    let mut bits = 0u32;
    let mut held = 0u32;
    for b in text.bytes() {
        let sextet = BASE64URL.iter().position(|c| *c == b)?;
        bits = (bits << 6) | u32::try_from(sextet).ok()?;
        held += 6;
        if held >= 8 {
            held -= 8;
            raw.push(u8::try_from((bits >> held) & 0xff).ok()?);
        }
    }
    // Left-over bits are padding: fewer than a character's and all zero, or the text is not one this build wrote.
    if held >= 6 || bits & ((1 << held) - 1) != 0 {
        return None;
    }
    let (&version, rest) = raw.split_first()?;
    let (at, id) = rest.split_at_checked(TOKEN_TIME_BYTES)?;
    if version != TOKEN_VERSION || !listable(id) {
        return None;
    }
    let at = u64::from_be_bytes(at.try_into().ok()?);
    Some((at, String::from_utf8(id.to_vec()).ok()?))
}

/// A state as the request's protocol version spells it; the unknown state when none was seen.
fn spelled(state: Option<&'static str>, v1: bool) -> &'static str {
    match (state, v1) {
        (None, true) => "TASK_STATE_UNSPECIFIED",
        (None, false) => "unknown",
        (Some(word), false) => word,
        (Some(word), true) => match word {
            "submitted" => "TASK_STATE_SUBMITTED",
            "working" => "TASK_STATE_WORKING",
            "input-required" => "TASK_STATE_INPUT_REQUIRED",
            "auth-required" => "TASK_STATE_AUTH_REQUIRED",
            "completed" => "TASK_STATE_COMPLETED",
            "failed" => "TASK_STATE_FAILED",
            "canceled" => "TASK_STATE_CANCELED",
            "rejected" => "TASK_STATE_REJECTED",
            _ => "TASK_STATE_UNSPECIFIED",
        },
    }
}

/// `ListTasksResponse` as JSON: typed, so its members leave in one order every time.
#[derive(Serialize)]
struct Answer<'a> {
    tasks: Vec<TaskOut<'a>>,
    #[serde(rename = "nextPageToken")]
    next_page_token: &'a str,
    #[serde(rename = "pageSize")]
    page_size: u32,
    #[serde(rename = "totalSize")]
    total_size: usize,
}

/// A listed task: `{id, contextId, status: {state, timestamp}}`, nothing else (Busbar keeps no history, status
/// message or artifacts: `GetTask` relays them).
#[derive(Serialize)]
struct TaskOut<'a> {
    id: &'a str,
    #[serde(rename = "contextId", skip_serializing_if = "Option::is_none")]
    context_id: Option<&'a str>,
    status: StatusOut,
}

#[derive(Serialize)]
struct StatusOut {
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    timestamp: Option<Timestamp>,
}

/// A status time (UNIX seconds) as a protobuf timestamp.
fn stamp(at: Option<u64>) -> Option<Timestamp> {
    at.and_then(|s| i64::try_from(s).ok())
        .filter(|seconds| crate::wkt::representable(*seconds, 0))
        .map(|seconds| Timestamp { seconds, nanos: 0 })
}

/// A JSON-RPC 2.0 response carrying the answer.
#[derive(Serialize)]
struct RpcAnswer<'a> {
    jsonrpc: &'static str,
    id: &'a Value,
    result: Answer<'a>,
}

/// The answer's JSON: the JSON-RPC response echoing `rpc_id` (Some), or the bare `ListTasksResponse` (None, the
/// HTTP+JSON body).
pub(crate) fn render(page: &Page, v1: bool, rpc_id: Option<&Value>) -> Result<Vec<u8>, Fail> {
    let answer = Answer {
        tasks: page
            .tasks
            .iter()
            .map(|t| TaskOut {
                id: &t.id,
                context_id: t.context.as_deref(),
                status: StatusOut {
                    state: spelled(t.state, v1),
                    timestamp: stamp(t.at),
                },
            })
            .collect(),
        next_page_token: &page.next_page_token,
        page_size: page.page_size,
        total_size: page.total_size,
    };
    let rendered = match rpc_id {
        Some(id) => sonic_rs::to_vec(&RpcAnswer {
            jsonrpc: "2.0",
            id,
            result: answer,
        }),
        None => sonic_rs::to_vec(&answer),
    };
    rendered.map_err(|_| Fail::unsupported())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stored_timestamp_beyond_the_protobuf_calendar_is_omitted() {
        assert!(stamp(Some(253_402_300_799)).is_some());
        assert!(stamp(Some(253_402_300_800)).is_none());
        assert!(stamp(Some(u64::MAX)).is_none());
    }

    #[test]
    fn list_tasks_token_round_trips_and_refuses_what_it_did_not_issue() {
        let id = task::mint(&[9; task::MINT_BYTES]);
        assert_eq!(
            token_id(&token(1_761_559_200, &id)),
            Some((1_761_559_200, id.clone()))
        );
        assert_eq!(token_id(&id), None, "a bare id is no token");
        assert_eq!(token_id(""), None);
        assert_eq!(token_id("not base64!"), None);
        assert_eq!(token_id("AQAAAAAAAAAFdGFzaw"), None, "version 1 is refused");
        let issued = token(5, &id);
        let mut other_version = issued.clone();
        other_version.replace_range(..1, "B");
        assert_eq!(
            token_id(&other_version),
            None,
            "a version this build never wrote"
        );
        let mut cut = issued;
        cut.push_str("AA");
        assert_eq!(token_id(&cut), None, "no whole number of bytes");
    }

    #[test]
    fn list_tasks_token_length_is_bounded_by_the_longest_id() {
        let id = "x".repeat(ID_MAX);
        let longest = token(5, &id);
        assert_eq!(longest.len(), 183);
        assert_eq!(token_id(&longest), Some((5, id.clone())));

        let oversized = token(5, &(id + "x"));
        assert_eq!(oversized.len(), longest.len() + 1);
        assert_eq!(token_id(&oversized), None);
    }
}
