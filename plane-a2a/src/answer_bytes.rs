// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The far end's answer, spliced, never re-serialised (a relay sends the client's bytes with governed byte-level splices).

// busbar:request-path
#![cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]

use std::borrow::Cow;
use std::ops::Range;

use busbar_contract::spans::{resolve_pointer, Resolved};
use serde_json::Value;
use zeroize::Zeroize;

use crate::relay::RawBytes;
use crate::request_json::RequestJson;

/// One member of a JSON object: its decoded key and its value's span.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ObjectMember {
    key: String,
    value: Range<usize>,
}

impl Drop for ObjectMember {
    fn drop(&mut self) {
        #[cfg(test)]
        crate::tests::raw_custody_probe::before_wipe(self.key.as_bytes());
        self.key.as_mut_str().zeroize();
        #[cfg(test)]
        crate::tests::raw_custody_probe::after_wipe(self.key.as_bytes());
        self.key.zeroize();
    }
}

/// `i` moved past the JSON whitespace at it.
fn past_blank(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') {
        i += 1;
    }
    i
}

/// The span of the JSON value at `i` (whitespace before it allowed), read by the contract's one span grammar (`busbar_contract::spans`), never a plane-local copy of it.
fn value_at(b: &[u8], i: usize) -> Option<Range<usize>> {
    let rest = b.get(i..)?;
    match resolve_pointer(rest, "") {
        Resolved::Found(span) => Some(i + span.start..i + span.end),
        Resolved::NeedMore => {
            let at = past_blank(b, i);
            let digits = b.get(at..)?;
            let number = matches!(digits.first(), Some(b'-' | b'0'..=b'9'))
                && digits
                    .iter()
                    .all(|c| matches!(c, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'));
            number.then_some(at..b.len())
        }
        Resolved::Missing | Resolved::Malformed => None,
    }
}

/// The span of the one JSON value `b` holds (whitespace around it allowed), or `None`.
fn document(b: &[u8]) -> Option<Range<usize>> {
    let span = value_at(b, 0)?;
    (past_blank(b, span.end) == b.len()).then_some(span)
}

/// The members of the object spanning `span` (`b[span.start]` is `{`), in byte order.
fn object_members(b: &[u8], span: &Range<usize>) -> Option<Vec<ObjectMember>> {
    if b.get(span.start) != Some(&b'{') {
        return None;
    }
    let mut out = Vec::new();
    let mut j = past_blank(b, span.start + 1);
    if b.get(j) == Some(&b'}') {
        return Some(out);
    }
    loop {
        if b.get(j) != Some(&b'"') {
            return None;
        }
        let key_span = value_at(b, j)?;
        let mut member = ObjectMember {
            key: crate::request_json::from_slice(&b[key_span.clone()]).ok()?,
            value: 0..0,
        };
        j = past_blank(b, key_span.end);
        if b.get(j) != Some(&b':') {
            return None;
        }
        let value = value_at(b, j + 1)?;
        j = past_blank(b, value.end);
        member.value = value;
        out.push(member);
        match b.get(j)? {
            b',' => j = past_blank(b, j + 1),
            b'}' => return Some(out),
            _ => return None,
        }
    }
}

/// The value of the LAST `key` among `members` (a duplicate reads as the last, as a parse does).
fn last<'m>(members: &'m [ObjectMember], key: &str) -> Option<&'m ObjectMember> {
    members.iter().rev().find(|m| m.key == key)
}

/// Borrow the original JSON bytes. The guarded parser stores numbers exactly, including
/// protocol IDs outside f64's range; replacing them would change response correlation.
#[must_use]
pub fn readable(b: &[u8]) -> Cow<'_, [u8]> {
    Cow::Borrowed(b)
}

/// Read the original bytes without a numeric conversion or an extra owned scratch copy.
pub(crate) fn with_readable<T>(bytes: &[u8], read: impl FnOnce(&[u8]) -> T) -> T {
    read(bytes)
}

/// Parse the original bytes directly into the exact DOM's wiping owner.
pub(crate) fn read_json(bytes: &[u8]) -> Result<RequestJson, serde_json::Error> {
    with_readable(bytes, crate::request_json::parse)
}

/// The span of `result` in the JSON-RPC envelope `envelope` (its last `result` member).
#[must_use]
pub fn result_span(envelope: &[u8]) -> Option<Range<usize>> {
    member_span(envelope, "result")
}

/// The span of the object `doc`'s last `key` member.
#[must_use]
pub fn member_span(doc: &[u8], key: &str) -> Option<Range<usize>> {
    let span = document(doc)?;
    last(&object_members(doc, &span)?, key).map(|m| m.value.clone())
}

/// WHETHER `b` IS THE JSON A PARSE TO A VALUE READS (every token, every string, the parse's depth bound), read through and dropped: no value is built.
#[must_use]
pub fn is_json(b: &[u8]) -> bool {
    crate::request_json::valid(b)
}

/// THE JSON-RPC ANSWER `envelope` AS THE CONTRACT'S READER JUDGES IT, read off its bytes: its `jsonrpc` and `id` as values (through the reading copy), its `error` as present (`null` kept `null`) and its `result` as present, and the span of its `result`.
#[must_use]
pub fn envelope_reading(envelope: &[u8]) -> Option<(Value, Option<Range<usize>>)> {
    let members = object_members(envelope, &document(envelope)?)?;
    let mut judged = RequestJson::new(Value::Object(serde_json::Map::new()));
    for key in ["jsonrpc", "id"] {
        if let Some(m) = last(&members, key) {
            let value = read_json(&envelope[m.value.clone()]).ok()?;
            judged
                .as_object_mut()?
                .insert(key.to_string(), value.into_value());
        }
    }
    if let Some(m) = last(&members, "error") {
        let error = if envelope[m.value.start] == b'n' {
            Value::Null
        } else {
            Value::Bool(true)
        };
        judged.as_object_mut()?.insert("error".to_string(), error);
    }
    let result = last(&members, "result").map(|m| m.value.clone());
    if result.is_some() {
        judged
            .as_object_mut()?
            .insert("result".to_string(), Value::Null);
    }
    Some((judged.into_value(), result))
}

/// The caller's reply: `result` (the far end's bytes, spliced) under the caller's own `id`.
#[must_use]
pub fn result_reply(id: &Value, result: &[u8]) -> Vec<u8> {
    let mut id_bytes = RawBytes::default();
    serde_json::to_writer(&mut id_bytes, id).expect("JSON Value serialization succeeds");
    let mut out = RawBytes::default();
    out.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":");
    out.extend_from_slice(&id_bytes);
    out.extend_from_slice(b",\"result\":");
    out.extend_from_slice(result);
    out.extend_from_slice(b"}");
    out.into_vec()
}

/// An HTTP+JSON answer `body` re-framed as the JSON-RPC envelope answering `id`, its `result` the body's own bytes (an empty body is `null`).
pub fn rewrap(body: &[u8], id: &Value) -> Result<Vec<u8>, &'static str> {
    const NOT_JSON: &str = "the answer is not JSON";
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(result_reply(id, b"null"));
    }
    let span = document(body).ok_or(NOT_JSON)?;
    with_readable(&body[span.clone()], |bytes| {
        serde_json::from_slice::<serde::de::IgnoredAny>(bytes)
    })
    .map_err(|_| NOT_JSON)?;
    Ok(result_reply(id, &body[span]))
}

/// The edits to one object: values replaced, and members appended before its closing brace.
#[derive(Default)]
struct Edits {
    /// Each span replaced, and the index in `values` of its bytes (one value may replace several
    /// spans: a duplicated member's every occurrence).
    replace: Vec<(Range<usize>, usize)>,
    values: Vec<RawBytes>,
    /// The closing braces a member was appended before.
    appended: std::collections::BTreeSet<usize>,
}

impl Edits {
    fn set(&mut self, at: Range<usize>, bytes: Vec<u8>) {
        let value = self.values.len();
        self.values.push(bytes.into());
        self.replace.push((at, value));
    }

    /// How many edits are held, to [`Self::truncate`] back to.
    fn mark(&self) -> (usize, usize) {
        (self.replace.len(), self.values.len())
    }

    /// Drop the edits made since `mark`.
    fn truncate(&mut self, (replace, values): (usize, usize)) {
        self.replace.truncate(replace);
        self.values.truncate(values);
    }

    /// Set `key` of the object `obj` (its members `ms`) to `value`: every occurrence replaced, or the member appended.
    fn put(
        &mut self,
        b: &[u8],
        obj: &Range<usize>,
        ms: &[ObjectMember],
        key: &str,
        value: Vec<u8>,
    ) {
        let value = RawBytes::from(value);
        let mut found = ms.iter().filter(|m| m.key == key).peekable();
        if found.peek().is_none() {
            self.append(b, obj, ms.is_empty(), key, &value);
            return;
        }
        let held = self.values.len();
        self.values.push(value);
        for m in found {
            self.replace.push((m.value.clone(), held));
        }
    }

    fn append(&mut self, b: &[u8], obj: &Range<usize>, empty: bool, key: &str, value: &[u8]) {
        let close = obj.end - 1;
        debug_assert_eq!(b[close], b'}');

        let earlier = !self.appended.insert(close);
        let mut ins = RawBytes::default();
        if !empty || earlier {
            ins.extend_from_slice(b",");
        }
        serde_json::to_writer(&mut ins, key).expect("JSON string serialization succeeds");
        ins.extend_from_slice(b":");
        ins.extend_from_slice(value);
        self.set(close..close, ins.into_vec());
    }

    fn apply(mut self, b: &[u8]) -> Vec<u8> {
        // TODO(request-path): keep `replace` ordered at insertion (the truncate rollback needs redesign) so
        // this sort goes and the module can carry the request-path marker again.
        self.replace.sort_by_key(|(r, _)| r.start);
        let mut out = RawBytes::default();
        let mut at = 0;
        for (r, value) in &self.replace {
            out.extend_from_slice(&b[at..r.start]);
            out.extend_from_slice(&self.values[*value]);
            at = r.end;
        }
        out.extend_from_slice(&b[at..]);
        out.into_vec()
    }
}

fn json_str(s: &str) -> Vec<u8> {
    let mut out = RawBytes::default();
    serde_json::to_writer(&mut out, s).expect("JSON string serialization succeeds");
    out.into_vec()
}

/// The span of every item of the array spanning `span` (`b[span.start]` is `[`), in byte order,
/// read as they are walked: `Some(None)` is an item that does not read, and ends the walk.
fn array_items<'b>(b: &'b [u8], span: &Range<usize>) -> Option<ArrayItems<'b>> {
    if b.get(span.start) != Some(&b'[') {
        return None;
    }
    Some(ArrayItems {
        b,
        at: past_blank(b, span.start + 1),
        end: span.end - 1,
    })
}

/// The walk [`array_items`] answers.
struct ArrayItems<'b> {
    b: &'b [u8],
    at: usize,
    end: usize,
}

impl Iterator for ArrayItems<'_> {
    type Item = Option<Range<usize>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.at >= self.end {
            return None;
        }
        let Some(item) = value_at(self.b, self.at) else {
            self.at = self.end;
            return Some(None);
        };
        self.at = past_blank(self.b, item.end);
        if self.b.get(self.at) == Some(&b',') {
            self.at = past_blank(self.b, self.at + 1);
        }
        Some(Some(item))
    }
}

/// The string the JSON value at `span` spells, when it is one.
fn string_at(b: &[u8], span: &Range<usize>) -> Option<String> {
    if b.get(span.start) != Some(&b'"') {
        return None;
    }
    crate::request_json::from_slice(&b[span.clone()]).ok()
}

/// Every string of the array spanning `list` that `to` answers for, replaced by its answer.
fn translate_list(
    b: &[u8],
    list: &Range<usize>,
    to: &dyn Fn(&str) -> Option<String>,
    e: &mut Edits,
) {
    let Some(items) = array_items(b, list) else {
        return;
    };
    // A list with an item that does not read is translated not at all.
    let mark = e.mark();
    for item in items {
        let Some(item) = item else {
            e.truncate(mark);
            return;
        };
        if let Some(id) = string_at(b, &item).and_then(|s| to(&s)) {
            e.set(item, json_str(&id));
        }
    }
}

/// The members a message names the tasks it refers to under (A2A `Message.reference_task_ids`, `Message.reference_task_ids` in the vendored proto, in either JSON spelling).
pub const REFERENCE_MEMBERS: [&str; 2] = ["referenceTaskIds", "reference_task_ids"];

/// A message's identity: its `taskId` and `contextId`, where it names them, are busbar's, and every task it refers to that `refer` knows is named by busbar's id.
fn message_identity(
    b: &[u8],
    msg: &Range<usize>,
    (task_id, context_id): (&str, &str),
    refer: &dyn Fn(&str) -> Option<String>,
    e: &mut Edits,
) {
    let Some(ms) = object_members(b, msg) else {
        return;
    };
    for m in &ms {
        match m.key.as_str() {
            "taskId" => e.set(m.value.clone(), json_str(task_id)),
            "contextId" => e.set(m.value.clone(), json_str(context_id)),
            key if REFERENCE_MEMBERS.contains(&key) => translate_list(b, &m.value, refer, e),
            _ => {}
        }
    }
}

/// A table of `(name, identity member)` pairs: [`crate::task_identity::WRAPPERS`] (a wrapper and the member naming the task inside it) or [`crate::task_identity::KINDS`] (a `kind` and the member naming its task).
pub type IdMembers<'a> = &'a [(&'a str, &'a str)];

/// THE BYTE TWIN OF `task_identity::rewrite_identity`: the far end's `result` bytes with busbar's task and context ids (and the matched skill) spliced in, every other byte as the far end wrote it.
#[must_use]
pub fn rewrite_identity(
    result: &[u8],
    (wrappers, kinds): (IdMembers<'_>, IdMembers<'_>),
    task_id: &str,
    context_id: &str,
    skill: Option<(&str, &str)>,
    references: &[(String, String)],
) -> Option<Vec<u8>> {
    let b = result;
    let top = document(b)?;
    let top_ms = object_members(b, &top)?;
    let wrapped = wrappers.iter().find_map(|(w, id)| {
        last(&top_ms, w)
            .filter(|m| b[m.value.start] == b'{')
            .map(|m| (*w, *id, m.value.clone()))
    });
    let kind = last(&top_ms, "kind").and_then(|m| string_at(b, &m.value));
    let (wrapper, id_member, payload, ms) = match wrapped {
        Some((w, id, span)) => {
            let ms = object_members(b, &span)?;
            (Some(w), id, span, ms)
        }
        None => {
            let by_kind = kinds
                .iter()
                .find(|(k, _)| Some(*k) == kind.as_deref())
                .map_or("id", |(_, id)| *id);
            (None, by_kind, top, top_ms)
        }
    };
    let message = match wrapper {
        Some(w) => w == "message",
        None => kind.as_deref() == Some("message"),
    };

    let own = last(&ms, id_member)
        .and_then(|m| string_at(b, &m.value))
        .filter(|s| !s.is_empty());
    let refer = |far: &str| {
        if own.as_deref() == Some(far) {
            return Some(task_id.to_string());
        }
        references
            .iter()
            .find(|(theirs, _)| theirs == far)
            .map(|(_, ours)| ours.clone())
    };
    let mut e = Edits::default();

    if !message || last(&ms, "taskId").is_some() {
        e.put(b, &payload, &ms, id_member, json_str(task_id));
    }
    e.put(b, &payload, &ms, "contextId", json_str(context_id));
    for m in ms
        .iter()
        .filter(|m| REFERENCE_MEMBERS.contains(&m.key.as_str()))
    {
        translate_list(b, &m.value, &refer, &mut e);
    }
    if let Some(status) = last(&ms, "status").filter(|m| b[m.value.start] == b'{') {
        if let Some(msg) = object_members(b, &status.value)
            .as_deref()
            .and_then(|s| last(s, "message"))
            .filter(|m| b[m.value.start] == b'{')
        {
            message_identity(b, &msg.value, (task_id, context_id), &refer, &mut e);
        }
    }
    if let Some(history) = last(&ms, "history").filter(|m| b[m.value.start] == b'[') {
        for item in array_items(b, &history.value)? {
            let item = item?;
            if b[item.start] == b'{' {
                message_identity(b, &item, (task_id, context_id), &refer, &mut e);
            }
        }
    }
    if let Some((key, name)) = skill {
        let entry = || {
            let mut v = RawBytes::default();
            v.extend_from_slice(b"{");
            serde_json::to_writer(&mut v, key).expect("JSON string serialization succeeds");
            v.extend_from_slice(b":");
            serde_json::to_writer(&mut v, name).expect("JSON string serialization succeeds");
            v.extend_from_slice(b"}");
            v.into_vec()
        };
        match last(&ms, "metadata") {
            Some(meta) if b[meta.value.start] == b'{' => {
                let span = meta.value.clone();
                let meta_ms = object_members(b, &span)?;
                e.put(b, &span, &meta_ms, key, json_str(name));
            }
            Some(_) => {
                for m in ms.iter().filter(|m| m.key == "metadata") {
                    e.set(m.value.clone(), entry());
                }
            }
            None => {
                let value = RawBytes::from(entry());
                e.append(b, &payload, ms.is_empty(), "metadata", &value);
            }
        }
    }
    Some(e.apply(b))
}

/// THE CALLER'S REQUEST `envelope` WITH THE TASK IDS `to` ANSWERS FOR SPLICED IN, every other byte as the caller wrote it: each string member of `params` named in `top`, each of its `message`'s named in `message`, and each id in the message's [`REFERENCE_MEMBERS`] lists.
#[must_use]
pub fn translate_ids(
    envelope: &[u8],
    top: &[&str],
    message: &[&str],
    to: &dyn Fn(&str) -> Option<String>,
) -> Option<Vec<u8>> {
    let b = envelope;
    let doc = document(b)?;
    let params = last(&object_members(b, &doc)?, "params")?.value.clone();
    let params_ms = object_members(b, &params)?;
    let mut e = Edits::default();
    let strings = |ms: &[ObjectMember], keys: &[&str], e: &mut Edits| {
        for m in ms.iter().filter(|m| keys.contains(&m.key.as_str())) {
            if let Some(id) = string_at(b, &m.value).and_then(|s| to(&s)) {
                e.set(m.value.clone(), json_str(&id));
            }
        }
    };
    strings(params_ms.as_slice(), top, &mut e);
    if let Some(msg) = last(&params_ms, "message").filter(|m| b[m.value.start] == b'{') {
        if let Some(msg_ms) = object_members(b, &msg.value) {
            strings(msg_ms.as_slice(), message, &mut e);
            for m in msg_ms
                .iter()
                .filter(|m| REFERENCE_MEMBERS.contains(&m.key.as_str()))
            {
                translate_list(b, &m.value, to, &mut e);
            }
        }
    }
    if e.replace.is_empty() {
        return None;
    }
    Some(e.apply(b))
}

#[cfg(test)]
#[path = "tests/answer_bytes_tests.rs"]
mod tests;
