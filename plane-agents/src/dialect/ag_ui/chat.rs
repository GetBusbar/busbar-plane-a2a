// SPDX-License-Identifier: Apache-2.0
//! Sans-I/O translation between Vercel AI SDK useChat (UI message stream v1) and AG-UI runs.
//! Refuses non-text request parts rather than drop them, except the reasoning `useChat` returns on the assistant
//! messages it was streamed for, and sanitizes upstream error text.

use std::borrow::Cow;

use agui_sdk::pipeline::Processed;
use agui_sdk::Event;
use busbar_plugin_sdk::spans::Span;
use serde::Serialize;

use super::stream::{fits_id, StreamError};
use crate::json;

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
    id: Cow<'a, str>,
    role: Cow<'a, str>,
    content: String,
}

#[derive(Serialize)]
struct Empty {}

fn one_span(doc: &[u8], at: usize, key: &str) -> Result<Span, StreamError> {
    json::unique_member(doc, at, key).ok_or(StreamError::InvalidRequest)
}

fn text_span<'a>(doc: &'a [u8], at: usize, key: &str) -> Result<Cow<'a, str>, StreamError> {
    let span = one_span(doc, at, key)?;
    json::decode_string(span.of(doc)).ok_or(StreamError::InvalidRequest)
}

fn id_span(doc: &[u8], at: usize) -> Result<Cow<'_, str>, StreamError> {
    let id = text_span(doc, at, "id")?;
    fits_id(id.as_ref())
        .then_some(id)
        .ok_or(StreamError::InvalidRequest)
}

pub(crate) fn to_run_input(body: &[u8], run_id: &str) -> Result<Vec<u8>, StreamError> {
    if !json::valid(body) || !json::is_object_bytes(body) {
        return Err(StreamError::InvalidRequest);
    }
    let thread_id = id_span(body, 0)?;
    let messages_span = one_span(body, 0, "messages")?;
    let mut messages = Vec::new();
    json::try_for_each_array(body, messages_span.start, |message| {
        let role = text_span(body, message.start, "role")?;
        if !matches!(role.as_ref(), "user" | "assistant" | "system") {
            return Err(StreamError::InvalidRequest);
        }
        let parts_span = one_span(body, message.start, "parts")?;
        let mut content = String::new();
        json::try_for_each_array(body, parts_span.start, |part| {
            match text_span(body, part.start, "type")?.as_ref() {
                "text" => {}
                // This plane's own `reasoning-*` chunks, sent back with the history. AG-UI has the agent keep its own.
                "reasoning" if role == "assistant" => return Ok(()),
                _ => return Err(StreamError::InvalidRequest),
            }
            content.push_str(text_span(body, part.start, "text")?.as_ref());
            Ok(())
        })?
        .ok_or(StreamError::InvalidRequest)?;
        messages.push(RunMessage {
            id: id_span(body, message.start)?,
            role,
            content,
        });
        Ok(())
    })?
    .ok_or(StreamError::InvalidRequest)?;
    busbar_plugin_sdk::json::to_vec(&RunInput {
        thread_id: thread_id.as_ref(),
        run_id,
        messages,
        tools: [],
        context: [],
        state: Empty {},
        forwarded_props: Empty {},
    })
    .map_err(|_| StreamError::InvalidRequest)
}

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
        busbar_plugin_sdk::json::to_writer(&mut *out, self)
            .expect("a chunk of strings serializes to JSON");
        out.extend_from_slice(b"\n\n");
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Waiting,
    Running,
    Failed,
    Closed,
}

pub(crate) struct Transcoder {
    run_id: String,
    phase: Phase,
}

impl Transcoder {
    pub(crate) fn new(run_id: &str) -> Self {
        Self {
            run_id: run_id.to_owned(),
            phase: Phase::Waiting,
        }
    }

    pub(crate) fn push_events(&mut self, events: &[Processed], out: &mut Vec<u8>) {
        for item in events {
            self.push_event(item.event.as_ref(), out);
        }
    }

    pub(crate) fn push_event(&mut self, event: &Event, out: &mut Vec<u8>) {
        if matches!(self.phase, Phase::Failed | Phase::Closed) {
            return;
        }
        // An error ends the stream wherever it arrives; the agent's message is never read.
        if matches!(event, Event::RunError(_)) {
            Chunk::Error {
                error_text: RUN_FAILED,
            }
            .write(out);
            self.phase = Phase::Failed;
            return;
        }
        if self.phase == Phase::Waiting {
            if let Event::RunStarted(started) = event {
                if started.run_id.as_str() == self.run_id {
                    Chunk::Start.write(out);
                    self.phase = Phase::Running;
                }
            }
            return;
        }
        let chunk = match event {
            Event::TextMessageStart(e) => Chunk::TextStart {
                id: e.message_id.as_str(),
            },
            Event::TextMessageContent(e) => Chunk::TextDelta {
                id: e.message_id.as_str(),
                delta: &e.delta,
            },
            Event::TextMessageEnd(e) => Chunk::TextEnd {
                id: e.message_id.as_str(),
            },
            Event::ReasoningMessageStart(e) => Chunk::ReasoningStart {
                id: e.message_id.as_str(),
            },
            Event::ReasoningMessageContent(e) => Chunk::ReasoningDelta {
                id: e.message_id.as_str(),
                delta: &e.delta,
            },
            Event::ReasoningMessageEnd(e) => Chunk::ReasoningEnd {
                id: e.message_id.as_str(),
            },
            Event::RunFinished(e) if e.run_id.as_str() == self.run_id => {
                Chunk::Finish.write(out);
                out.extend_from_slice(DONE);
                self.phase = Phase::Closed;
                return;
            }
            _ => return,
        };
        chunk.write(out);
    }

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
