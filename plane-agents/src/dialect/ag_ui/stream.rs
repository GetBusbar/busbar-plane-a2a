// SPDX-License-Identifier: Apache-2.0
//! Sans-I/O run admission and same-wire response decoding.
use std::sync::{Arc, OnceLock};

use agui_sdk::content::Content;
use agui_sdk::diagnostics::{DiagnosticSink, NullSink, Reporter};
use agui_sdk::pipeline::{enforce::Enforcer, Limits, Processed, Processor, Termination};
use agui_sdk::version::PeerVersion;
use agui_sdk::{Event, Message, RunAgentInput};
use busbar_plugin_sdk::protocol::{sse_lines, SseFrames};
use sonic_rs::{JsonContainerTrait, JsonValueTrait};

use crate::ir::{ContentFacts, OutputAnswer, OutputMessage, OutputPart};

fn null_sink() -> Arc<dyn DiagnosticSink> {
    static SHARED: OnceLock<Arc<dyn DiagnosticSink>> = OnceLock::new();
    Arc::clone(SHARED.get_or_init(|| Arc::new(NullSink)))
}

const MAX_FRAME: usize = 512 * 1024;
pub(super) const RUN_ERROR: &[u8] =
    b"data: {\"type\":\"RUN_ERROR\",\"message\":\"agent run failed\"}\n\n";

/// Longest thread, run or message id a browser may name.
const MAX_ID: usize = 256;

/// A caller-chosen id: 1 to [`MAX_ID`] bytes of printable ASCII without spaces. Ids are untrusted text the
/// plane hands to the agent and checks the agent's events against, so anything else is refused.
pub(super) fn fits_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ID && id.bytes().all(|b| b.is_ascii_graphic())
}

/// The protocol word of a run backend.
pub const RUN_PROTOCOL: &str = "ag-ui";

/// A verified submission and its same-dialect representation.
pub struct RunSubmission<'a> {
    wire: &'a [u8],
    input: RunAgentInput,
    facts: ContentFacts,
}

/// Failure before release of a frame. No error includes provider or caller content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamError {
    /// Malformed request or unsupported major protocol version.
    InvalidRequest,
    /// A response frame exceeds the 512 KiB limit.
    Oversize,
    /// Invalid encoding, known event, ordering or correlation.
    InvalidEvent,
    /// Missing requested run, unfinished run, or unfinished SSE frame at EOF.
    Incomplete,
    /// The consumer declined to release the frame.
    Withheld,
}

fn content_parts(content: &Content) -> usize {
    match content {
        Content::Parts(parts) => parts.len(),
        _ => 1,
    }
}

impl<'a> RunSubmission<'a> {
    /// Read RunAgentInput, preserving every input byte for the backend.
    pub fn parse(wire: &'a [u8]) -> Result<Self, StreamError> {
        let mut limits = Limits::default();
        // Request size has already been bounded at the HTTP boundary. The response
        // frame limit does not apply to the submitted history.
        limits.max_frame_bytes = wire.len();
        let mut reporter = Reporter::new(null_sink(), limits.max_diagnostics_per_event);
        let input = Enforcer::new(limits)
            .enforce_incoming_input(wire, &mut reporter)
            .map_err(|_| StreamError::InvalidRequest)?;
        if !fits_id(input.thread_id.as_str()) || !fits_id(input.run_id.as_str()) {
            return Err(StreamError::InvalidRequest);
        }
        // The SDK's compatibility boundary drops a message whose role it does not know, but the backend is sent
        // these bytes whole ([`Self::render`]): a dropped message would reach the agent unread by any hook and
        // uncounted. Every listed message must be one the typed input kept.
        let listed = crate::json::parse(wire)
            .ok()
            .and_then(|root| {
                root.get("messages")
                    .and_then(|messages| messages.as_array())
                    .map(|messages| messages.len())
            })
            .unwrap_or(0);
        if listed != input.messages.len() {
            return Err(StreamError::InvalidRequest);
        }
        if matches!(
            PeerVersion::classify(input.protocol_version.as_deref()),
            PeerVersion::UnsupportedMajor(_)
        ) {
            return Err(StreamError::InvalidRequest);
        }
        let facts = ContentFacts {
            messages: input.messages.len() as u64,
            parts: input
                .messages
                .iter()
                .map(|m| {
                    let content = match m {
                        Message::User(user) => content_parts(&user.content),
                        Message::Tool(tool) => content_parts(&tool.content),
                        Message::Activity(_) => 1,
                        _ => usize::from(m.text().is_some()),
                    };
                    (content + m.tool_calls().len()) as u64
                })
                .sum(),
        };
        Ok(Self { wire, input, facts })
    }

    /// Body for the selected same-protocol backend.
    pub fn render(&self) -> &'a [u8] {
        self.wire
    }

    /// Messages in the submitted conversation.
    pub fn messages(&self) -> u64 {
        self.facts.messages
    }

    /// Content parts and tool calls in the submitted conversation.
    pub fn parts(&self) -> u64 {
        self.facts.parts
    }

    /// Typed message history for a request hook's CONVERSATION record.
    pub fn conversation(&self) -> Result<Vec<u8>, StreamError> {
        #[derive(serde::Serialize)]
        struct Conversation<'a> {
            messages: &'a [Message],
        }
        sonic_rs::to_vec(&Conversation {
            messages: &self.input.messages,
        })
        .map_err(|_| StreamError::InvalidRequest)
    }

    /// Frontend tools declared in the request.
    pub fn tools(&self) -> usize {
        self.input.tools().len()
    }

    /// Validated run identifier from the submitted input.
    pub(crate) fn run_id(&self) -> &str {
        self.input.run_id.as_str()
    }

    /// Start a fresh response verifier, scoped to this history, thread and run.
    pub fn into_stream(self) -> RunStream {
        let config = agui_sdk::pipeline::PipelineConfig::default();
        let reporter = Reporter::new(null_sink(), config.limits.max_diagnostics_per_event);
        let state = self
            .input
            .state
            .unwrap_or_else(|| serde_json::Value::Object(serde_json::Map::new()));
        let processor = Processor::with_history(config, self.input.messages, state)
            .expecting(self.input.thread_id, self.input.run_id);
        RunStream {
            frames: SseFrames::new(),
            state: DecodeState {
                processor,
                reporter,
                verified: Vec::new(),
                output: Vec::new(),
                sanitized: Vec::new(),
                data_buf: String::new(),
            },
            first: true,
            failed: None,
        }
    }
}

/// One validated SSE frame and the plane IR output projection to judge before sending it.
pub struct RunFrame<'a> {
    /// Exact source bytes, except for sanitized agent errors.
    pub wire: &'a [u8],
    /// Semantic JSON lines in the agents plane's OUTPUT representation.
    pub output: &'a [u8],
    /// The frame contains content outside the projection.
    pub unread: bool,
    /// The frame's validated AG-UI events, empty when the frame carried no data or was dropped.
    pub events: &'a [Processed],
}

struct DecodeState {
    processor: Processor,
    reporter: Reporter,
    verified: Vec<Processed>,
    output: Vec<u8>,
    sanitized: Vec<u8>,
    data_buf: String,
}

/// Per-attempt decoder. Dropping it releases the pending frame and the SDK verifier.
pub struct RunStream {
    frames: SseFrames,
    state: DecodeState,
    first: bool,
    failed: Option<StreamError>,
}

impl RunStream {
    /// Decode arbitrary body pieces. A refusal or decoder failure permanently stops release.
    pub fn push(
        &mut self,
        mut bytes: &[u8],
        mut accept: impl FnMut(RunFrame<'_>) -> Result<(), StreamError>,
    ) -> Result<(), StreamError> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        while !bytes.is_empty() {
            // One lookahead byte distinguishes a final CR from CRLF.
            let count = bytes.len().min(MAX_FRAME + 1 - self.frames.pending());
            self.frames.push(&bytes[..count]);
            bytes = &bytes[count..];
            while let Some(frame) = self.frames.next_frame() {
                let first = std::mem::take(&mut self.first);
                let result = decode(frame, first, &mut self.state, &mut accept);
                self.state.verified.clear();
                if let Err(error) = result {
                    self.failed = Some(error);
                    return Err(error);
                }
            }
            if self.frames.pending() > MAX_FRAME {
                self.failed = Some(StreamError::Oversize);
                return Err(StreamError::Oversize);
            }
        }
        Ok(())
    }

    /// Process a final bare CR and require a complete response for the requested run.
    pub fn finish(
        mut self,
        mut accept: impl FnMut(RunFrame<'_>) -> Result<(), StreamError>,
    ) -> Result<(), StreamError> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        if self.frames.pending() != 0 && self.frames.buffer().ends_with(b"\r") {
            // SseFrames holds a trailing CR for lookahead. Complete the terminator
            // internally, but expose only bytes actually received from the backend.
            self.frames.push(b"\n");
            if let Some(frame) = self.frames.next_frame() {
                let result = decode(
                    &frame[..frame.len() - 1],
                    self.first,
                    &mut self.state,
                    &mut accept,
                );
                self.state.verified.clear();
                result?;
            }
        }
        if self.frames.pending() != 0
            || !matches!(
                self.state.processor.finish_checked(),
                Ok(Termination::Complete)
            )
        {
            return Err(StreamError::Incomplete);
        }
        Ok(())
    }
}

fn decode(
    wire: &[u8],
    first: bool,
    state: &mut DecodeState,
    accept: &mut impl FnMut(RunFrame<'_>) -> Result<(), StreamError>,
) -> Result<(), StreamError> {
    if wire.len() > MAX_FRAME {
        return Err(StreamError::Oversize);
    }
    let text = std::str::from_utf8(wire).map_err(|_| StreamError::InvalidEvent)?;
    let text = if first {
        text.strip_prefix('\u{feff}').unwrap_or(text)
    } else {
        text
    };
    let mut single: Option<&str> = None;
    let mut multi = false;
    let mut side_fields = false;
    for line in sse_lines(text) {
        let (key, value) = line.split_once(':').unwrap_or((line, ""));
        if key == "data" {
            let value = value.strip_prefix(' ').unwrap_or(value);
            if multi {
                state.data_buf.push('\n');
                state.data_buf.push_str(value);
            } else if let Some(prev) = single {
                state.data_buf.clear();
                state.data_buf.push_str(prev);
                state.data_buf.push('\n');
                state.data_buf.push_str(value);
                multi = true;
            } else {
                single = Some(value);
            }
        } else if !line.is_empty() {
            side_fields = true;
        }
    }
    state.output.clear();
    let data: &str = if multi {
        state.data_buf.as_str()
    } else if let Some(only) = single {
        only
    } else {
        if side_fields {
            write(&OutputAnswer::Unread, &mut state.output)?;
        }
        return accept(RunFrame {
            wire,
            output: state.output.as_slice(),
            unread: side_fields,
            events: &[],
        });
    };
    let data_bytes = data.as_bytes();
    if crate::json::exceeds_max_depth(data_bytes, crate::json::MAX_JSON_DEPTH) {
        return Err(StreamError::InvalidEvent);
    }
    state.verified.clear();
    state
        .processor
        .push_json(data_bytes, &mut state.reporter, &mut state.verified)
        .map_err(|_| StreamError::InvalidEvent)?;
    let mut unread = side_fields;
    let rendered: &[u8] = if let [item] = state.verified.as_slice() {
        match item.event.as_ref() {
            Event::RunError(_) => {
                write(&failure_output("agent run failed"), &mut state.output)?;
                unread = false;
                RUN_ERROR
            }
            Event::SubagentError(err) => {
                state.sanitized.clear();
                state
                    .sanitized
                    .extend_from_slice(b"data: {\"type\":\"SUBAGENT_ERROR\",\"subagentRunId\":");
                quote_json_bytes(err.subagent_run_id.as_str(), &mut state.sanitized);
                state
                    .sanitized
                    .extend_from_slice(b",\"message\":\"subagent failed\"}\n\n");
                write(&failure_output("subagent failed"), &mut state.output)?;
                unread = true; // The caller still receives the provider's subagent identifier.
                state.sanitized.as_slice()
            }
            event => {
                // The raw semantic data covers extension fields even when the SDK discarded them.
                write_raw_data_output(data_bytes, &mut state.output);
                let (answer, complete) = project(event, data_bytes);
                write(&answer, &mut state.output)?;
                unread |= !complete;
                wire
            }
        }
    } else {
        // Covers unknown/dropped events (`verified.is_empty()`) and expanded multi-event chunks.
        write_raw_data_output(data_bytes, &mut state.output);
        unread |= state.verified.is_empty();
        for item in &state.verified {
            let (answer, complete) = project(item.event.as_ref(), data_bytes);
            write(&answer, &mut state.output)?;
            unread |= !complete;
        }
        wire
    };
    accept(RunFrame {
        wire: rendered,
        output: state.output.as_slice(),
        unread,
        events: state.verified.as_slice(),
    })
}

pub(super) fn failure_output(message: &str) -> OutputAnswer<'_> {
    OutputAnswer::Status {
        state: Some("failed"),
        message: Some(OutputMessage {
            parts: vec![OutputPart::Text { text: message }],
        }),
    }
}

fn write(answer: &OutputAnswer<'_>, output: &mut Vec<u8>) -> Result<(), StreamError> {
    answer.write(output).map_err(|_| StreamError::InvalidEvent)
}

fn write_raw_data_output(data: &[u8], output: &mut Vec<u8>) {
    output.extend_from_slice(br#"{"kind":"message","message":{"parts":[{"kind":"data","value":"#);
    compact_json_into(data, output);
    output.extend_from_slice(b"}]}}\n");
}

pub(super) fn compact_json_into(src: &[u8], dst: &mut Vec<u8>) {
    dst.reserve(src.len());
    let start_len = dst.len();
    let mut pos = 0;
    if write_canonical_json(src, &mut pos, dst, 0) && skip_ws(src, pos) == src.len() {
        return;
    }
    dst.truncate(start_len);
    compact_json_raw(src, dst);
}

fn compact_json_raw(src: &[u8], dst: &mut Vec<u8>) {
    let mut i = 0;
    let mut start = 0;
    let mut in_string = false;
    while i < src.len() {
        let b = src[i];
        if in_string {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
            i += 1;
        } else if b == b'"' {
            in_string = true;
            i += 1;
        } else if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
            if start < i {
                dst.extend_from_slice(&src[start..i]);
            }
            i += 1;
            start = i;
        } else {
            i += 1;
        }
    }
    if start < src.len() {
        dst.extend_from_slice(&src[start..]);
    }
}

fn scan_json_string<'a>(src: &'a [u8], pos: &mut usize) -> Option<(&'a [u8], bool)> {
    if src.get(*pos) != Some(&b'"') {
        return None;
    }
    let start = *pos;
    let mut i = start + 1;
    let mut escaped = false;
    while let Some(&b) = src.get(i) {
        if b == b'\\' {
            escaped = true;
            i = i.checked_add(2)?;
            if i > src.len() {
                return None;
            }
            continue;
        }
        if b == b'"' {
            *pos = i + 1;
            return Some((&src[start..=i], escaped));
        }
        i += 1;
    }
    None
}

fn skip_json_value(src: &[u8], pos: &mut usize, depth: usize) -> bool {
    if depth > crate::json::MAX_JSON_DEPTH + 1 {
        return false;
    }
    *pos = skip_ws(src, *pos);
    match src.get(*pos) {
        Some(&b'"') => scan_json_string(src, pos).is_some(),
        Some(&b'{') | Some(&b'[') => {
            let mut nest = 0usize;
            while let Some(&b) = src.get(*pos) {
                match b {
                    b'"' => {
                        if scan_json_string(src, pos).is_none() {
                            return false;
                        }
                    }
                    b'{' | b'[' => {
                        nest += 1;
                        if depth.saturating_add(nest) > crate::json::MAX_JSON_DEPTH + 1 {
                            return false;
                        }
                        *pos += 1;
                    }
                    b'}' | b']' => {
                        nest -= 1;
                        *pos += 1;
                        if nest == 0 {
                            return true;
                        }
                    }
                    _ => *pos += 1,
                }
            }
            false
        }
        Some(_) => {
            let start = *pos;
            while let Some(&b) = src.get(*pos) {
                if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b',' | b']' | b'}') {
                    break;
                }
                *pos += 1;
            }
            *pos > start
        }
        None => false,
    }
}

fn decode_json_key(raw: &[u8], escaped: bool) -> std::borrow::Cow<'_, str> {
    match (!escaped)
        .then(|| std::str::from_utf8(&raw[1..raw.len() - 1]).ok())
        .flatten()
    {
        Some(s) => std::borrow::Cow::Borrowed(s),
        None => sonic_rs::from_slice::<String>(raw)
            .map(std::borrow::Cow::Owned)
            .unwrap_or(std::borrow::Cow::Borrowed("")),
    }
}

fn write_canonical_json(src: &[u8], pos: &mut usize, dst: &mut Vec<u8>, depth: usize) -> bool {
    if depth > crate::json::MAX_JSON_DEPTH + 1 {
        return false;
    }
    *pos = skip_ws(src, *pos);
    match src.get(*pos) {
        Some(&b'{') => {
            *pos = skip_ws(src, *pos + 1);
            if src.get(*pos) == Some(&b'}') {
                *pos += 1;
                dst.extend_from_slice(b"{}");
                return true;
            }
            let mut entries: Vec<(&[u8], &[u8], bool)> = Vec::new();
            let mut any_escaped = false;
            loop {
                let Some((key, escaped)) = scan_json_string(src, pos) else {
                    return false;
                };
                any_escaped |= escaped;
                *pos = skip_ws(src, *pos);
                if src.get(*pos) != Some(&b':') {
                    return false;
                }
                *pos = skip_ws(src, *pos + 1);
                let val_start = *pos;
                if !skip_json_value(src, pos, depth + 1) {
                    return false;
                }
                entries.push((key, &src[val_start..*pos], escaped));
                *pos = skip_ws(src, *pos);
                match src.get(*pos) {
                    Some(&b',') => *pos = skip_ws(src, *pos + 1),
                    Some(&b'}') => {
                        *pos += 1;
                        break;
                    }
                    _ => return false,
                }
            }
            if any_escaped {
                entries.sort_by(|a, b| decode_json_key(a.0, a.2).cmp(&decode_json_key(b.0, b.2)));
            } else {
                entries.sort_by(|a, b| a.0[1..a.0.len() - 1].cmp(&b.0[1..b.0.len() - 1]));
            }
            dst.push(b'{');
            for (idx, &(key, val, escaped)) in entries.iter().enumerate() {
                if idx > 0 {
                    dst.push(b',');
                }
                if escaped {
                    let decoded = decode_json_key(key, true);
                    quote_json_bytes(decoded.as_ref(), dst);
                } else {
                    dst.extend_from_slice(key);
                }
                dst.push(b':');
                let mut sub = 0;
                if !write_canonical_json(val, &mut sub, dst, depth + 1) {
                    return false;
                }
            }
            dst.push(b'}');
            true
        }
        Some(&b'[') => {
            *pos = skip_ws(src, *pos + 1);
            dst.push(b'[');
            if src.get(*pos) == Some(&b']') {
                *pos += 1;
                dst.push(b']');
                return true;
            }
            loop {
                if !write_canonical_json(src, pos, dst, depth + 1) {
                    return false;
                }
                *pos = skip_ws(src, *pos);
                match src.get(*pos) {
                    Some(&b',') => {
                        *pos += 1;
                        dst.push(b',');
                    }
                    Some(&b']') => {
                        *pos += 1;
                        dst.push(b']');
                        return true;
                    }
                    _ => return false,
                }
            }
        }
        Some(&b'"') => {
            let Some((slice, _)) = scan_json_string(src, pos) else {
                return false;
            };
            dst.extend_from_slice(slice);
            true
        }
        Some(_) => {
            let start = *pos;
            while let Some(&b) = src.get(*pos) {
                if matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b',' | b']' | b'}') {
                    break;
                }
                *pos += 1;
            }
            if *pos == start {
                return false;
            }
            dst.extend_from_slice(&src[start..*pos]);
            true
        }
        None => false,
    }
}

fn quote_json_bytes(text: &str, out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b'"');
    let bytes = text.as_bytes();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        let esc: &[u8] = match b {
            b'"' => b"\\\"",
            b'\\' => b"\\\\",
            0x08 => b"\\b",
            0x0c => b"\\f",
            b'\n' => b"\\n",
            b'\r' => b"\\r",
            b'\t' => b"\\t",
            0x00..=0x1f => {
                out.extend_from_slice(&bytes[start..i]);
                out.extend_from_slice(&[
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[usize::from(b >> 4)],
                    HEX[usize::from(b & 0x0f)],
                ]);
                start = i + 1;
                continue;
            }
            _ => continue,
        };
        out.extend_from_slice(&bytes[start..i]);
        out.extend_from_slice(esc);
        start = i + 1;
    }
    out.extend_from_slice(&bytes[start..]);
    out.push(b'"');
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while bytes
        .get(i)
        .is_some_and(|b| matches!(*b, b' ' | b'\t' | b'\n' | b'\r'))
    {
        i += 1;
    }
    i
}

pub(super) fn top_level_keys_allowed(json: &[u8], allowed: &[&str]) -> bool {
    let mut i = skip_ws(json, 0);
    if json.get(i) != Some(&b'{') {
        return false;
    }
    i = skip_ws(json, i + 1);
    if json.get(i) == Some(&b'}') {
        return true;
    }
    loop {
        if json.get(i) != Some(&b'"') {
            return false;
        }
        let quote_start = i;
        i += 1;
        let key_start = i;
        let mut escaped = false;
        while let Some(&b) = json.get(i) {
            if b == b'\\' {
                escaped = true;
                i = i.saturating_add(2);
                continue;
            }
            if b == b'"' {
                break;
            }
            i += 1;
        }
        if json.get(i) != Some(&b'"') {
            return false;
        }
        let key_end = i;
        i += 1;
        let ok = if !escaped {
            std::str::from_utf8(&json[key_start..key_end])
                .is_ok_and(|k| matches!(k, "type" | "timestamp") || allowed.contains(&k))
        } else {
            sonic_rs::from_slice::<String>(&json[quote_start..=key_end]).is_ok_and(|k| {
                matches!(k.as_str(), "type" | "timestamp") || allowed.contains(&k.as_str())
            })
        };
        if !ok {
            return false;
        }
        i = skip_ws(json, i);
        if json.get(i) != Some(&b':') {
            return false;
        }
        i = skip_ws(json, i + 1);
        let mut depth = 0usize;
        let mut in_string = false;
        while let Some(&b) = json.get(i) {
            if in_string {
                if b == b'\\' {
                    i = i.saturating_add(2);
                    continue;
                }
                if b == b'"' {
                    in_string = false;
                }
                i += 1;
                continue;
            }
            match b {
                b'"' => {
                    in_string = true;
                    i += 1;
                }
                b'{' | b'[' => {
                    depth += 1;
                    i += 1;
                }
                b'}' | b']' => {
                    if depth == 0 {
                        return b == b'}';
                    }
                    depth -= 1;
                    i += 1;
                }
                b',' if depth == 0 => {
                    i = skip_ws(json, i + 1);
                    break;
                }
                _ => i += 1,
            }
        }
        if i >= json.len() {
            return false;
        }
    }
}

fn project<'a>(event: &'a Event, raw: &[u8]) -> (OutputAnswer<'a>, bool) {
    let text = |text| OutputAnswer::Message {
        message: OutputMessage {
            parts: vec![OutputPart::Text { text }],
        },
    };
    let status = |state| OutputAnswer::Status {
        state: Some(state),
        message: None,
    };
    let (answer, keys): (_, &[&str]) = match event {
        Event::RunStarted(_) => (status("working"), &["threadId", "runId", "protocolVersion"]),
        // The run's terminal state, never the response's end: a stream may finish an earlier run before the requested
        // one, and the exchange states `end` once, when the upstream ends ([`super::exchange`]).
        Event::RunFinished(_) => (status("completed"), &["threadId", "runId"]),
        Event::TextMessageStart(_) | Event::TextMessageEnd(_) => {
            (status("working"), &["messageId", "role"])
        }
        Event::TextMessageContent(m) => (text(&m.delta), &["messageId", "delta"]),
        Event::ReasoningMessageContent(m) => (text(&m.delta), &["messageId", "delta"]),
        Event::ToolCallArgs(t) => (text(&t.delta), &["toolCallId", "delta"]),
        _ => return (OutputAnswer::Unread, false),
    };
    let complete = top_level_keys_allowed(raw, keys);
    (answer, complete)
}
