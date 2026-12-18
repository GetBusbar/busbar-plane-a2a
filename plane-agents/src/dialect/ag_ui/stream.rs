// SPDX-License-Identifier: Apache-2.0
//! Sans-I/O run admission and same-wire response decoding.
use std::sync::Arc;

use agui_sdk::content::Content;
use agui_sdk::diagnostics::{NullSink, Reporter};
use agui_sdk::pipeline::{enforce::Enforcer, Limits, Processor, Termination};
use agui_sdk::version::PeerVersion;
use agui_sdk::{Event, Message, RunAgentInput};
use busbar_plugin_sdk::protocol::{sse_lines, SseFrames};
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

use crate::ir::{ContentFacts, OutputAnswer, OutputMessage, OutputPart};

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
        let mut reporter = Reporter::new(Arc::new(NullSink), limits.max_diagnostics_per_event);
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

    /// Start a fresh response verifier, scoped to this history, thread and run.
    pub fn into_stream(self) -> RunStream {
        let config = agui_sdk::pipeline::PipelineConfig::default();
        let reporter = Reporter::new(Arc::new(NullSink), config.limits.max_diagnostics_per_event);
        let state = self
            .input
            .state
            .unwrap_or_else(|| serde_json::Value::Object(serde_json::Map::new()));
        let processor = Processor::with_history(config, self.input.messages, state)
            .expecting(self.input.thread_id, self.input.run_id);
        RunStream {
            frames: SseFrames::new(),
            processor,
            reporter,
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
    /// The frame's parsed JSON event, or None for a frame without data. Parsed once, here.
    pub event: Option<&'a Value>,
}

/// Per-attempt decoder. Dropping it releases the pending frame and the SDK verifier.
pub struct RunStream {
    frames: SseFrames,
    processor: Processor,
    reporter: Reporter,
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
                if let Err(error) = decode(
                    frame,
                    first,
                    &mut self.processor,
                    &mut self.reporter,
                    &mut accept,
                ) {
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
                decode(
                    &frame[..frame.len() - 1],
                    self.first,
                    &mut self.processor,
                    &mut self.reporter,
                    &mut accept,
                )?;
            }
        }
        if self.frames.pending() != 0
            || !matches!(self.processor.finish_checked(), Ok(Termination::Complete))
        {
            return Err(StreamError::Incomplete);
        }
        Ok(())
    }
}

fn decode(
    wire: &[u8],
    first: bool,
    processor: &mut Processor,
    reporter: &mut Reporter,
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
    let mut fields = Vec::new();
    let mut side_fields = false;
    for line in sse_lines(text) {
        let (key, value) = line.split_once(':').unwrap_or((line, ""));
        if key == "data" {
            fields.push(value.strip_prefix(' ').unwrap_or(value));
        } else if !line.is_empty() {
            side_fields = true;
        }
    }
    if fields.is_empty() {
        let mut output = Vec::new();
        if side_fields {
            write(&OutputAnswer::Unread, &mut output)?;
        }
        return accept(RunFrame {
            wire,
            output: &output,
            unread: side_fields,
            event: None,
        });
    }
    let data = fields.join("\n");
    let mut verified = Vec::new();
    processor
        .push_json(data.as_bytes(), reporter, &mut verified)
        .map_err(|_| StreamError::InvalidEvent)?;
    let value = crate::json::parse(data.as_bytes()).map_err(|_| StreamError::InvalidEvent)?;
    let event_type = value
        .get("type")
        .and_then(Value::as_str)
        .ok_or(StreamError::InvalidEvent)?;
    let mut output = Vec::new();
    let mut unread = side_fields;
    let mut rendered = wire;
    let sanitized;
    if event_type == "RUN_ERROR" {
        rendered = RUN_ERROR;
        write(&failure_output("agent run failed"), &mut output)?;
        unread = false;
    } else if event_type == "SUBAGENT_ERROR" {
        let id = value
            .get("subagentRunId")
            .and_then(Value::as_str)
            .ok_or(StreamError::InvalidEvent)?;
        let id = sonic_rs::to_string(id).map_err(|_| StreamError::InvalidEvent)?;
        sanitized = format!("data: {{\"type\":\"SUBAGENT_ERROR\",\"subagentRunId\":{id},\"message\":\"subagent failed\"}}\n\n");
        rendered = sanitized.as_bytes();
        write(&failure_output("subagent failed"), &mut output)?;
        unread = true; // The caller still receives the provider's subagent identifier.
    } else {
        // The raw semantic data covers extension fields even when the SDK discarded them.
        write(
            &OutputAnswer::Message {
                message: OutputMessage {
                    parts: vec![OutputPart::Data { value: &value }],
                },
            },
            &mut output,
        )?;
        unread |= verified.is_empty();
        for item in &verified {
            let (answer, complete) = project(item.event.as_ref(), &value);
            write(&answer, &mut output)?;
            unread |= !complete;
        }
    }
    accept(RunFrame {
        wire: rendered,
        output: &output,
        unread,
        event: Some(&value),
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

fn project<'a>(event: &'a Event, raw: &Value) -> (OutputAnswer<'a>, bool) {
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
    let complete = raw.as_object().is_some_and(|fields| {
        fields
            .iter()
            .all(|(k, _)| matches!(k, "type" | "timestamp") || keys.contains(&k))
    });
    (answer, complete)
}
