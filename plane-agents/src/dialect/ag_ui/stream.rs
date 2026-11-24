// SPDX-License-Identifier: Apache-2.0
//! Sans-I/O run admission and same-wire response decoding.
use std::sync::{Arc, OnceLock};

use agui_sdk::content::Content;
use agui_sdk::diagnostics::{
    CollectingSink, Diagnostic, DiagnosticCode, DiagnosticSink, NullSink, Reporter,
};
use agui_sdk::pipeline::{
    compat::Boundary, enforce::Enforcer, Limits, Processed, Processor, Termination,
};
use agui_sdk::version::PeerVersion;
use agui_sdk::{Event, Message, RunAgentInput};
use busbar_plugin_sdk::protocol::{sse_lines, SseFrames};
use busbar_plugin_sdk::spans::{self, Span};

use crate::ir::{ContentFacts, OutputAnswer, OutputMessage, OutputPart};
use crate::json::skip_ws;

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

/// The members beside `messages` that carry the caller's content. A request hook is lent each as the caller wrote it,
/// and may replace it.
pub(crate) const CARRIED: [&str; 5] = ["context", "forwardedProps", "resume", "state", "tools"];

/// The members that only name the conversation, the run and the protocol.
const NAMING: [&str; 4] = ["threadId", "runId", "parentRunId", "protocolVersion"];

/// A verified submission and its same-dialect representation.
pub struct RunSubmission<'a> {
    wire: &'a [u8],
    run: AdmittedRun,
}

/// What reading a submission found, apart from its bytes.
pub(crate) struct AdmittedRun {
    input: RunAgentInput,
    facts: ContentFacts,
    carried: [Option<Span>; CARRIED.len()],
    text_complete: bool,
}

impl std::fmt::Debug for AdmittedRun {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdmittedRun")
            .field("facts", &self.facts)
            .finish_non_exhaustive()
    }
}

/// One relayed run's budget. The SDK's defaults are a single client's: about 250 MiB for one stream.
fn relay_limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_frame_bytes = MAX_FRAME;
    limits.max_container_entries = 50_000;
    limits.patch.max_nodes = 60_000;
    limits.max_history_bytes = 16 * 1024 * 1024;
    limits
}

fn holds_nothing(raw: &[u8]) -> bool {
    match raw {
        b"null" | b"\"\"" => true,
        [b'{', inner @ .., b'}'] | [b'[', inner @ .., b']'] => inner.trim_ascii().is_empty(),
        _ => false,
    }
}

fn under_messages(finding: &Diagnostic) -> bool {
    finding
        .pointer
        .strip_prefix("/messages")
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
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
        // The backend is sent these bytes whole, and its parser need not keep the copy this one does.
        if !crate::json::unique_members(wire) {
            return Err(StreamError::InvalidRequest);
        }
        let findings = Arc::new(CollectingSink::new());
        let mut reporter = Reporter::new(findings.clone(), limits.max_diagnostics_per_event);
        let input = Enforcer::new(limits)
            .enforce_incoming_input(wire, &mut reporter)
            .map_err(|_| StreamError::InvalidRequest)?;
        if !fits_id(input.thread_id.as_str()) || !fits_id(input.run_id.as_str()) {
            return Err(StreamError::InvalidRequest);
        }
        let findings = findings.take();
        let mut listed = 0;
        let mut carried = [None; CARRIED.len()];
        // Members that only name the run must look like names, or they could carry text no hook is lent.
        let mut text_complete = findings.len() < limits.max_diagnostics_per_event
            && input
                .parent_run_id
                .as_ref()
                .is_none_or(|id| fits_id(id.as_str()))
            && input.protocol_version.as_deref().is_none_or(fits_id);
        spans::scan(wire, 0, |member| {
            if let Some(slot) = CARRIED.iter().position(|name| member.is(name)) {
                carried[slot] = Some(member.value()).filter(|value| !holds_nothing(value.of(wire)));
            } else if member.is("messages") {
                listed = crate::json::array_len(wire, member.value().start).unwrap_or(0);
            } else if !NAMING.iter().any(|name| member.is(name)) {
                text_complete = false;
            }
        })
        .ok_or(StreamError::InvalidRequest)?;
        // The SDK's compatibility boundary drops a message, or a part of one, whose kind it does not know, but the
        // backend is sent these bytes whole ([`Self::render`]): what was dropped would reach the agent unread by any
        // hook and uncounted.
        if listed != input.messages.len()
            || findings
                .iter()
                .any(|found| found.code == DiagnosticCode::UnknownVariant && under_messages(found))
        {
            return Err(StreamError::InvalidRequest);
        }
        text_complete &= !findings
            .iter()
            .any(|found| found.code != DiagnosticCode::OptionalNull && under_messages(found));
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
        Ok(Self {
            wire,
            run: AdmittedRun {
                input,
                facts,
                carried,
                text_complete,
            },
        })
    }

    /// The submission `wire` was already read as.
    pub(crate) fn admitted(wire: &'a [u8], run: AdmittedRun) -> Self {
        Self { wire, run }
    }

    /// What was read, to pair with the same bytes again by [`Self::admitted`].
    pub(crate) fn into_admitted(self) -> AdmittedRun {
        self.run
    }

    /// Body for the selected same-protocol backend.
    pub fn render(&self) -> &'a [u8] {
        self.wire
    }

    /// Messages in the submitted conversation.
    pub fn messages(&self) -> u64 {
        self.run.facts.messages
    }

    /// Content parts and tool calls in the submitted conversation.
    pub fn parts(&self) -> u64 {
        self.run.facts.parts
    }

    /// Whether [`Self::conversation`] holds everything the caller wrote.
    pub(crate) fn text_complete(&self) -> bool {
        self.run.text_complete
    }

    /// A request hook's CONVERSATION record: the typed message history, then every [`CARRIED`] member that holds
    /// anything, as written.
    pub fn conversation(&self) -> Result<Vec<u8>, StreamError> {
        #[derive(serde::Serialize)]
        struct Conversation<'a> {
            messages: &'a [Message],
        }
        let mut document = busbar_plugin_sdk::json::to_vec(&Conversation {
            messages: &self.run.input.messages,
        })
        .map_err(|_| StreamError::InvalidRequest)?;
        // Reopens the object the serializer closed.
        document.pop();
        for (name, value) in CARRIED.iter().zip(&self.run.carried) {
            if let Some(value) = value {
                document.push(b',');
                crate::json::quote_bytes_into(&mut document, name);
                document.push(b':');
                document.extend_from_slice(value.of(self.wire));
            }
        }
        document.push(b'}');
        Ok(document)
    }

    /// Frontend tools declared in the request.
    pub fn tools(&self) -> usize {
        self.run.input.tools().len()
    }

    /// Validated run identifier from the submitted input.
    pub(crate) fn run_id(&self) -> &str {
        self.run.input.run_id.as_str()
    }

    /// Start a fresh response verifier, scoped to this history, thread and run.
    pub fn into_stream(self) -> RunStream {
        let input = self.run.input;
        let mut config = agui_sdk::pipeline::PipelineConfig::default();
        config.limits = relay_limits();
        let reporter = Reporter::new(null_sink(), config.limits.max_diagnostics_per_event);
        let state = input
            .state
            .unwrap_or_else(|| serde_json::Value::Object(serde_json::Map::new()));
        let processor = Processor::with_history(config, input.messages, state)
            .expecting(input.thread_id, input.run_id);
        RunStream {
            frames: SseFrames::new(),
            state: DecodeState {
                boundary: Boundary::new(),
                processor,
                reporter,
                verified: Vec::new(),
                output: Vec::new(),
                sanitized: Vec::new(),
                data_buf: String::new(),
                projects: true,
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
    boundary: Boundary,
    processor: Processor,
    reporter: Reporter,
    verified: Vec<Processed>,
    output: Vec<u8>,
    sanitized: Vec<u8>,
    data_buf: String,
    projects: bool,
}

/// Per-attempt decoder. Dropping it releases the pending frame and the SDK verifier.
pub struct RunStream {
    frames: SseFrames,
    state: DecodeState,
    first: bool,
    failed: Option<StreamError>,
}

impl RunStream {
    /// Leaves [`RunFrame::output`] empty: no hook reads this run's answer.
    pub(crate) fn unprojected(mut self) -> Self {
        self.state.projects = false;
        self
    }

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
        // Blank lines and comment lines after the last event are no unfinished frame.
        let buffer = self.frames.buffer();
        let pending = &buffer[buffer.len().saturating_sub(self.frames.pending())..];
        let ignorable = pending
            .split(|&b| matches!(b, b'\r' | b'\n'))
            .all(|line| line.is_empty() || line.starts_with(b":"));
        if !ignorable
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
    // Parse into serde_json::Value and feed Processor::push_value after the compatibility
    // boundary so agui_sdk::Event::from_tag is not also monomorphized over the streaming byte
    // enforcer's ObjAccess and OpenMap deserializers.
    let mut value: serde_json::Value =
        serde_json::from_slice(data_bytes).map_err(|_| StreamError::InvalidEvent)?;
    if state.boundary.upgrade(&mut value, &mut state.reporter) {
        state
            .processor
            .push_value(value, &mut state.reporter, &mut state.verified)
            .map_err(|_| StreamError::InvalidEvent)?;
    } else {
        state.reporter.end_event(None);
    }
    let mut unread = side_fields;
    // An error first ends any chunk stream it leaves open, so it need not be the frame's only event.
    let failure = state
        .verified
        .iter()
        .map(|item| item.event.as_ref())
        .find(|event| matches!(event, Event::RunError(_) | Event::SubagentError(_)));
    let rendered: &[u8] = match failure {
        Some(Event::RunError(_)) => {
            write(&failure_output("agent run failed"), &mut state.output)?;
            unread = false;
            RUN_ERROR
        }
        Some(Event::SubagentError(err)) => {
            state.sanitized.clear();
            state
                .sanitized
                .extend_from_slice(b"data: {\"type\":\"SUBAGENT_ERROR\",\"subagentRunId\":");
            crate::json::quote_bytes_into(&mut state.sanitized, err.subagent_run_id.as_str());
            state
                .sanitized
                .extend_from_slice(b",\"message\":\"subagent failed\"}\n\n");
            write(&failure_output("subagent failed"), &mut state.output)?;
            unread = true; // The caller still receives the provider's subagent identifier.
            state.sanitized.as_slice()
        }
        _ if !state.projects => wire,
        _ => {
            // The raw semantic data covers extension fields even when the SDK discarded them. No
            // verified event at all is an unknown or dropped one.
            write_raw_data_output(data_bytes, &mut state.output);
            unread |= state.verified.is_empty();
            for item in &state.verified {
                let (answer, complete) = project(item.event.as_ref(), data_bytes);
                write(&answer, &mut state.output)?;
                unread |= !complete;
            }
            wire
        }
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
    if crate::canonical::write(src, &crate::canonical::Unedited, dst).is_none() {
        dst.truncate(start_len);
        compact_json_raw(src, dst);
    }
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
            busbar_plugin_sdk::json::parse::<String>(&json[quote_start..=key_end]).is_ok_and(|k| {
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
