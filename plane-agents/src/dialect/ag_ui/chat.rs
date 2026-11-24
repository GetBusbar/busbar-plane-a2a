// SPDX-License-Identifier: Apache-2.0
//! Sans-I/O translation between the Vercel AI SDK useChat line (UI message stream v1) and an AG-UI run.
//!
//! The request carries text parts only: any other part is refused, never dropped. The response carries
//! the requested run's text and reasoning. Every other event is left out of the client body, and an
//! agent's error text never crosses.

use busbar_contract::protocol::sse_lines;
use serde::Serialize;
use sonic_rs::{JsonValueTrait, Value};

use super::stream::StreamError;
use crate::json;

/// Longest chat or message id carried into the agent's run input.
const MAX_ID: usize = 256;
const DONE: &[u8] = b"data: [DONE]\n\n";
const RUN_FAILED: &str = "agent run failed";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RunInput<'a> {
    thread_id: &'a str,
    run_id: &'a str,
    messages: Vec<RunMessage<'a>>,
    tools: [Empty; 0],
    context: [Empty; 0],
    state: Empty,
    forwarded_props: Empty,
}

#[derive(Serialize)]
struct RunMessage<'a> {
    id: &'a str,
    role: &'a str,
    content: String,
}

#[derive(Serialize)]
struct Empty {}

/// The one member named `key`. An absent or repeated member is refused.
fn one<'a>(value: &'a Value, key: &'a str) -> Result<&'a Value, StreamError> {
    let mut found = json::members(value, key);
    match (found.next(), found.next()) {
        (Some(value), None) => Ok(value),
        _ => Err(StreamError::InvalidRequest),
    }
}

fn text<'a>(value: &'a Value, key: &'a str) -> Result<&'a str, StreamError> {
    one(value, key)?.as_str().ok_or(StreamError::InvalidRequest)
}

/// A caller-chosen id: printable ASCII without spaces, at most [`MAX_ID`] bytes.
fn id(value: &Value) -> Result<&str, StreamError> {
    let id = text(value, "id")?;
    let fits = !id.is_empty() && id.len() <= MAX_ID && id.bytes().all(|b| b.is_ascii_graphic());
    fits.then_some(id).ok_or(StreamError::InvalidRequest)
}

/// Render a useChat submission `{id, messages: [{id, role, parts}]}` as the RunAgentInput for run
/// `run_id`. Only `text` parts of `user`, `assistant` and `system` messages are read.
///
/// # Errors
/// [`StreamError::InvalidRequest`] for a body that is not one JSON object, a missing or repeated `id`
/// or `messages`, an id outside the id rule, another role, or a part other than text.
pub(crate) fn to_run_input(body: &[u8], run_id: &str) -> Result<Vec<u8>, StreamError> {
    let root = json::parse(body).map_err(|_| StreamError::InvalidRequest)?;
    let thread_id = id(&root)?;
    let messages = one(&root, "messages")?
        .as_array()
        .ok_or(StreamError::InvalidRequest)?
        .iter()
        .map(|message| {
            let role = text(message, "role")?;
            if !matches!(role, "user" | "assistant" | "system") {
                return Err(StreamError::InvalidRequest);
            }
            let mut content = String::new();
            for part in one(message, "parts")?
                .as_array()
                .ok_or(StreamError::InvalidRequest)?
            {
                if text(part, "type")? != "text" {
                    return Err(StreamError::InvalidRequest);
                }
                content.push_str(text(part, "text")?);
            }
            Ok(RunMessage {
                id: id(message)?,
                role,
                content,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    sonic_rs::to_vec(&RunInput {
        thread_id,
        run_id,
        messages,
        tools: [],
        context: [],
        state: Empty {},
        forwarded_props: Empty {},
    })
    .map_err(|_| StreamError::InvalidRequest)
}

/// One UI message stream v1 chunk.
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
enum Chunk<'a> {
    Start,
    TextStart {
        id: &'a str,
    },
    TextDelta {
        id: &'a str,
        delta: &'a str,
    },
    TextEnd {
        id: &'a str,
    },
    ReasoningStart {
        id: &'a str,
    },
    ReasoningDelta {
        id: &'a str,
        delta: &'a str,
    },
    ReasoningEnd {
        id: &'a str,
    },
    Finish,
    Error {
        #[serde(rename = "errorText")]
        error_text: &'a str,
    },
}

impl Chunk<'_> {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"data: ");
        out.extend_from_slice(
            &sonic_rs::to_vec(self).expect("a chunk of strings serializes to JSON"),
        );
        out.extend_from_slice(b"\n\n");
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Before the requested run's RUN_STARTED: replayed runs are not this chat turn.
    Waiting,
    Running,
    /// The run ended with an error chunk; only `[DONE]` remains.
    Failed,
    Closed,
}

/// Turns the verified AG-UI frames of one run into UI message stream SSE.
pub(crate) struct Transcoder {
    run_id: String,
    phase: Phase,
}

impl Transcoder {
    /// A transcoder for the run the plane submitted as `run_id`.
    pub(crate) fn new(run_id: &str) -> Self {
        Self {
            run_id: run_id.to_owned(),
            phase: Phase::Waiting,
        }
    }

    /// Chunks for one verified frame, as `RunFrame::wire` gives it. A comment, another run's frame or an
    /// event the chat line does not carry gives nothing.
    pub(crate) fn frame(&mut self, wire: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        if matches!(self.phase, Phase::Failed | Phase::Closed) {
            return out;
        }
        let Some(event) = data(wire) else {
            return out;
        };
        let Some(kind) = field(&event, "type") else {
            return out;
        };
        // An error ends the stream wherever it arrives; the agent's message is never read.
        if kind == "RUN_ERROR" {
            Chunk::Error {
                error_text: RUN_FAILED,
            }
            .write(&mut out);
            self.phase = Phase::Failed;
            return out;
        }
        if self.phase == Phase::Waiting {
            if kind == "RUN_STARTED" && field(&event, "runId") == Some(self.run_id.as_str()) {
                Chunk::Start.write(&mut out);
                self.phase = Phase::Running;
            }
            return out;
        }
        let id = field(&event, "messageId");
        let delta = field(&event, "delta");
        let chunk = match (kind, id, delta) {
            ("TEXT_MESSAGE_START", Some(id), _) => Chunk::TextStart { id },
            ("TEXT_MESSAGE_CONTENT", Some(id), Some(delta)) => Chunk::TextDelta { id, delta },
            ("TEXT_MESSAGE_END", Some(id), _) => Chunk::TextEnd { id },
            ("REASONING_MESSAGE_START", Some(id), _) => Chunk::ReasoningStart { id },
            ("REASONING_MESSAGE_CONTENT", Some(id), Some(delta)) => {
                Chunk::ReasoningDelta { id, delta }
            }
            ("REASONING_MESSAGE_END", Some(id), _) => Chunk::ReasoningEnd { id },
            ("RUN_FINISHED", ..) if field(&event, "runId") == Some(self.run_id.as_str()) => {
                Chunk::Finish.write(&mut out);
                out.extend_from_slice(DONE);
                self.phase = Phase::Closed;
                return out;
            }
            _ => return out,
        };
        chunk.write(&mut out);
        out
    }

    /// The stream's close. A run that did not finish ends with the fixed error; every stream ends with
    /// `[DONE]` exactly once.
    pub(crate) fn finish(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        match self.phase {
            Phase::Closed => return out,
            Phase::Failed => {}
            Phase::Waiting | Phase::Running => Chunk::Error {
                error_text: RUN_FAILED,
            }
            .write(&mut out),
        }
        out.extend_from_slice(DONE);
        self.phase = Phase::Closed;
        out
    }
}

fn field<'a>(event: &'a Value, key: &str) -> Option<&'a str> {
    event.get(key).and_then(Value::as_str)
}

/// The JSON event of an SSE frame, or None for a frame without data.
fn data(wire: &[u8]) -> Option<Value> {
    let text = std::str::from_utf8(wire).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let fields: Vec<_> = sse_lines(text)
        .into_iter()
        .filter_map(|line| {
            let (key, value) = line.split_once(':').unwrap_or((line, ""));
            (key == "data").then(|| value.strip_prefix(' ').unwrap_or(value))
        })
        .collect();
    if fields.is_empty() {
        return None;
    }
    json::parse(fields.join("\n").as_bytes()).ok()
}
