// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `ListTasks` answered locally from caller-scoped `LOOKUP` records.
//! Never relayed upstream: an agent's task list exposes all callers' task IDs (which act as bearer capabilities).

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::plane;
use busbar_plugin_sdk::typed::plane::{Answer as Rec, Answers};

use crate::json::Value;
use crate::wire::OutSink;
use serde::Serialize;

use crate::proto::RpcFail;
use crate::task;
use crate::wkt::Timestamp;

pub(crate) const AUDIT_ACTION: &str = "a2a.list_tasks";
pub(crate) const HELD_MAX: u32 = 256;
pub(crate) const PAGE_DEFAULT: u32 = 50;
pub(crate) const PAGE_MAX: u32 = 100;
const TOKEN_VERSION: u8 = 2;
const ID_MAX: usize = 128;
const TOKEN_TIME_BYTES: usize = std::mem::size_of::<u64>();
const TOKEN_MAX: usize = ((1 + TOKEN_TIME_BYTES + ID_MAX) * 8).div_ceil(6);
const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn listable(id: &[u8]) -> bool {
    (1..=ID_MAX).contains(&id.len()) && id.iter().all(u8::is_ascii_graphic)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Query {
    pub page_size: u32,
    pub after: Option<(u64, String)>,
    pub context: Option<String>,
    pub changed_after: Option<(i64, i32)>,
    pub status: Option<&'static str>,
    /// The tenant an A2A 1.0 caller names; an A2A 0.3 request has none to name.
    pub tenant: Option<String>,
}

impl Default for Query {
    fn default() -> Self {
        Query {
            page_size: PAGE_DEFAULT,
            after: None,
            context: None,
            changed_after: None,
            status: None,
            tenant: None,
        }
    }
}

#[derive(Clone, Copy)]
enum Param<'a> {
    Json(&'a Value),
    Text(&'a str),
}

impl<'a> Param<'a> {
    fn unset(self) -> bool {
        match self {
            Param::Json(v) => v.is_null(),
            Param::Text(t) => t.is_empty(),
        }
    }

    fn text(self) -> Option<&'a str> {
        match self {
            Param::Json(v) => v.as_str(),
            Param::Text(t) => Some(t),
        }
    }

    // ProtoJSON allows integer fields as either JSON numbers or decimal strings.
    fn int(self) -> Option<i64> {
        match self {
            Param::Json(v) if v.is_number() => v.as_i64(),
            _ => self.text().and_then(|t| t.parse().ok()),
        }
    }

    fn boolean(self) -> Option<bool> {
        match self {
            Param::Json(v) => v.as_bool(),
            Param::Text("true") => Some(true),
            Param::Text("false") => Some(false),
            Param::Text(_) => None,
        }
    }
}

pub(crate) fn query_json(params: Option<&Value>) -> Result<Query, RpcFail> {
    let Some(params) = params.filter(|p| !p.is_null()) else {
        return judge(|_| None);
    };
    if !params.is_object() {
        return Err(RpcFail::invalid_params("ListTasks params are one object"));
    }
    judge(|name| params.get(name).map(Param::Json))
}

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
        Some(p) => match p.text() {
            Some("") => None,
            Some(t) => Some(token_id(t).ok_or_else(|| {
                RpcFail::invalid_params(
                    "pageToken was not issued by Busbar: resume with a nextPageToken this list answered",
                )
            })?),
            None => {
                return Err(RpcFail::invalid_params(
                    "pageToken was not issued by Busbar: resume with a nextPageToken this list answered",
                ));
            }
        },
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
    // Validated even though Busbar stores no artifacts or history.
    if set("includeArtifacts").is_some_and(|p| p.boolean().is_none()) {
        return Err(RpcFail::invalid_params(
            "includeArtifacts must be a boolean",
        ));
    }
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
        tenant: None,
    })
}

/// The `tenant` an HTTP+JSON list names in its query; an empty one names none.
pub(crate) fn tenant_of(query: &str) -> Option<String> {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| unquery(key) == "tenant")
        .map(|(_, value)| unquery(value))
        .filter(|tenant| !tenant.is_empty())
}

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
            } else if text.eq_ignore_ascii_case("unknown") || text == "TASK_STATE_UNKNOWN" {
                Some(Some("unknown"))
            } else {
                task::state_word(text).map(Some)
            }
        }),
    };
    named.ok_or_else(|| RpcFail::invalid_params("status names no task state"))
}

// Requests HELD_MAX + 1 caller-scoped records to detect overflow in a single lookup.
pub(crate) fn ask(out: &mut dyn OutSink) -> Result<(), Fail> {
    out.lookup(
        plane::LK_PREFIX | plane::LK_CALLER,
        HELD_MAX + 1,
        task::record_key("").as_bytes(),
    )?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Listed {
    pub id: String,
    pub state: Option<&'static str>,
    pub at: Option<u64>,
    pub context: Option<String>,
    pub tenant: Option<String>,
}

// Fail closed (`None`) on any unreadable record so overflow or omissions cannot be masked.
// Records lacking an upstream task ID still count toward HELD_MAX but are omitted from results.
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
            .filter(|id| listable(id.as_bytes()))?;
        let held = task::held(value)?;
        if held.agent == agent && held.far.is_some() {
            tasks.push(Listed {
                id: id.to_owned(),
                state: held.state,
                at: held.at.filter(|at| stamp(Some(*at)).is_some()),
                context: held.context,
                tenant: held.tenant,
            });
        }
    }
    Some((count, tasks))
}

pub(crate) fn unreadable() -> RpcFail {
    RpcFail::refused(
        500,
        "a task record core answered for this caller could not be read: Busbar refuses rather than answer a list \
         it cannot bound; read each task with GetTask",
    )
}

pub(crate) fn over_bound() -> RpcFail {
    RpcFail::unsupported_operation(400, format!(
        "more than {HELD_MAX} tasks are held for this caller across all agents: Busbar refuses rather than \
         answer a truncated list; read each task with GetTask"
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Page {
    pub tasks: Vec<Listed>,
    pub next_page_token: String,
    pub page_size: u32,
    pub total_size: usize,
}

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

pub(crate) fn page(query: &Query, mut tasks: Vec<Listed>) -> Page {
    if let Some(status) = query.status {
        if status == "unknown" {
            tasks.retain(|t| t.state.is_none());
        } else {
            tasks.retain(|t| t.state == Some(status));
        }
    }
    if let Some(context) = query.context.as_deref() {
        tasks.retain(|t| t.context.as_deref() == Some(context));
    }
    if let Some(tenant) = query.tenant.as_deref() {
        tasks.retain(|t| t.tenant.as_deref() == Some(tenant));
    }
    if let Some((secs, nanos)) = query.changed_after {
        let after = i128::from(secs) * 1_000_000_000 + i128::from(nanos);
        // A2A 1.0 `status_timestamp_after` is inclusive: at or after the given instant.
        tasks.retain(|t| {
            t.at.is_some_and(|at| i128::from(at) * 1_000_000_000 >= after)
        });
    }
    // Sort most recently updated first per A2A §3.1.4; task ID breaks ties for a total order.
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

fn order(t: &Listed) -> (std::cmp::Reverse<u64>, &str) {
    (std::cmp::Reverse(t.at.unwrap_or(0)), t.id.as_str())
}

// Encodes `[version, be64(at), id]` as unpadded base64url; opaque cursor only, grants no access.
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
    // Reject non-canonical base64url (extra bits or non-zero trailing padding bits).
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

fn spelled(state: Option<&'static str>, v1: bool) -> &'static str {
    if v1 {
        task::v1_state(state)
    } else {
        state.unwrap_or("unknown")
    }
}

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

fn stamp(at: Option<u64>) -> Option<Timestamp> {
    at.and_then(|s| i64::try_from(s).ok())
        .filter(|seconds| crate::wkt::representable(*seconds, 0))
        .map(|seconds| Timestamp { seconds, nanos: 0 })
}

#[derive(Serialize)]
struct RpcAnswer<'a> {
    jsonrpc: &'static str,
    id: &'a Value,
    result: Answer<'a>,
}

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
        Some(id) => busbar_plugin_sdk::json::to_vec(&RpcAnswer {
            jsonrpc: "2.0",
            id,
            result: answer,
        }),
        None => busbar_plugin_sdk::json::to_vec(&answer),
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
