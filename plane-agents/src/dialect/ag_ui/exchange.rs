// SPDX-License-Identifier: Apache-2.0
//! Single AG-UI upstream exchange after routing, entitlement, and destination selection.
use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::plane;
use busbar_plugin_sdk::typed::plane::{Piece as PlanePiece, Sink};

use agui_sdk::pipeline::Processed;
use agui_sdk::Event;

use super::chat::Transcoder;
use super::stream::{failure_output, RunFrame, RunStream, RunSubmission, RUN_ERROR};
use super::BrowserLine;
use crate::attempt::{classify, Verdict};
use crate::ir::OutputAnswer;
use crate::wire::OutSink;
use crate::{wire, CLASS_REQUEST_BYTES, CLASS_RESPONSE_BYTES};

const SSE: &str = "text/event-stream";
const MAX_OUTPUT: usize = 4 * 1024 * 1024;
// Bytes relayed without an event (keep-alive comments) that are held back before the answer is committed anyway.
const MAX_UNCOMMITTED: usize = 512 * 1024;
const UI_MESSAGE_STREAM: (&str, &[u8]) = ("x-vercel-ai-ui-message-stream", b"v1");

/// Exchange state for one AG-UI upstream attempt.
pub struct RunExchange {
    stream: Option<RunStream>,
    head: Option<(u16, String)>,
    committed: bool,
    // What arrived before the first event, which the attempt may still fail without.
    held: Piece,
    run_id: String,
    // The requested run's end has been relayed: whatever breaks after it did not fail the run.
    ended: bool,
    screen: bool,
    chat: Option<Transcoder>,
    sent: u64,
    received: u64,
    stated: Option<(u64, u64)>,
    closed: bool,
}

#[derive(Default)]
struct Piece {
    body: Vec<u8>,
    output: Vec<u8>,
    unread: bool,
    // Marks the commit point once a verified event is accepted, even if chat transcoding drops it.
    seen: bool,
}

/// Whether the run `run_id` has ended once `events` are relayed.
fn ends_run(events: &[Processed], run_id: &str, ended: bool) -> bool {
    events
        .iter()
        .fold(ended, |ended, item| match item.event.as_ref() {
            Event::RunStarted(_) => false,
            Event::RunFinished(finished) => ended || finished.run_id.as_str() == run_id,
            Event::RunError(_) => true,
            _ => ended,
        })
}

impl Piece {
    fn observe(&mut self, doc: &[u8], unread: bool) {
        if self.output.len().saturating_add(doc.len()) <= MAX_OUTPUT {
            self.output.extend_from_slice(doc);
        } else {
            self.unread = true;
            if self.output.is_empty() {
                self.output.extend_from_slice(b"{\"kind\":\"unread\"}\n");
            }
        }
        self.unread |= unread;
    }

    fn frame(&mut self, frame: RunFrame<'_>, screen: bool, chat: Option<&mut Transcoder>) {
        self.seen |= !frame.events.is_empty();
        match chat {
            Some(chat) => chat.push_events(frame.events, &mut self.body),
            None => self.body.extend_from_slice(frame.wire),
        }
        if screen {
            self.observe(frame.output, frame.unread);
        }
    }
}

impl RunExchange {
    #[cfg(test)]
    pub(crate) fn open(
        input: RunSubmission<'_>,
        line: BrowserLine,
        base: &str,
        screen: bool,
        out: &mut dyn OutSink,
    ) -> Result<Self, Fail> {
        Self::open_with(input, line, base, screen, false, out)
    }

    pub(crate) fn open_with(
        input: RunSubmission<'_>,
        line: BrowserLine,
        base: &str,
        screen: bool,
        body_unchanged: bool,
        out: &mut dyn OutSink,
    ) -> Result<Self, Fail> {
        let chat = match line {
            BrowserLine::Run => None,
            BrowserLine::Chat => Some(Transcoder::new(input.run_id())),
        };
        let run_id = input.run_id().to_owned();
        let rendered = input.render();
        out.method("POST")?;
        out.path(if base.is_empty() { "/" } else { base })?;
        out.pair("content-type", b"application/json")?;
        out.pair("accept", SSE.as_bytes())?;
        if body_unchanged && !rendered.is_empty() {
            out.up_body_unchanged()?;
        } else {
            out.up_body(rendered)?;
        }
        Ok(Self {
            sent: rendered.len() as u64,
            stream: Some(if screen {
                input.into_stream()
            } else {
                input.into_stream().unprojected()
            }),
            head: None,
            committed: false,
            held: Piece::default(),
            run_id,
            ended: false,
            screen,
            chat,
            received: 0,
            stated: None,
            closed: false,
        })
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed
    }

    /// Consume a FROM_UPSTREAM callback. Frames and their output facts travel in the same answer.
    pub fn piece(&mut self, flags: u32, bytes: &[u8], out: &mut impl Sink) -> Result<(), Fail> {
        self.piece_dyn(flags, bytes, out)
    }

    #[inline(never)]
    fn piece_dyn(&mut self, flags: u32, bytes: &[u8], out: &mut dyn OutSink) -> Result<(), Fail> {
        if self.stream.is_none() {
            return Ok(());
        }
        let body = if flags & plane::P_HEAD != 0 {
            let piece = PlanePiece {
                from: plane::FROM_UPSTREAM,
                exchange: 0,
                flags,
                bytes,
            };
            let Some((head_bytes, body_bytes)) = piece.head_and_body() else {
                self.stream = None;
                self.attempt_failure(out, plane::FC_PROTOCOL)?;
                return Ok(());
            };
            if !self.header(head_bytes, out)? || flags & (plane::P_BODY | plane::P_END) == 0 {
                return Ok(());
            }
            body_bytes
        } else {
            bytes
        };
        let mut window = std::mem::take(&mut self.held);
        let ending = flags & plane::P_END != 0;
        let mut broken = flags & plane::P_ERROR != 0 || (!self.committed && self.head.is_none());
        let screen = self.screen;
        let run_id = self.run_id.as_str();
        let mut ended = self.ended;
        if !broken && flags & plane::P_BODY != 0 && !body.is_empty() {
            self.received = self.received.saturating_add(body.len() as u64);
            if let Some(stream) = self.stream.as_mut() {
                let chat = &mut self.chat;
                broken = stream
                    .push(body, |frame| {
                        ended = ends_run(frame.events, run_id, ended);
                        window.frame(frame, screen, chat.as_mut());
                        Ok(())
                    })
                    .is_err();
            }
        }
        if ending && !broken {
            if let Some(stream) = self.stream.take() {
                let chat = &mut self.chat;
                broken = stream
                    .finish(|frame| {
                        ended = ends_run(frame.events, run_id, ended);
                        window.frame(frame, screen, chat.as_mut());
                        Ok(())
                    })
                    .is_err();
            }
            if !broken {
                if let Some(chat) = self.chat.as_mut() {
                    window.body.extend_from_slice(&chat.finish());
                }
            }
        }
        self.ended = ended;
        if broken {
            self.stream = None;
            if !self.committed && !window.seen {
                return self.attempt_failure(
                    out,
                    if flags & plane::P_ERROR != 0 {
                        plane::FC_SERVER
                    } else {
                        plane::FC_PROTOCOL
                    },
                );
            }
            match self.chat.as_mut() {
                // The fixed error chunk and `[DONE]`, never the agent's text.
                Some(chat) => window.body.extend_from_slice(&chat.finish()),
                None if ended => {}
                None => window.body.extend_from_slice(RUN_ERROR),
            }
        }
        if !self.committed && !ending && !window.seen && window.body.len() <= MAX_UNCOMMITTED {
            self.held = window;
            return Ok(());
        }
        if window.seen || !window.body.is_empty() {
            self.commit(out)?;
        }
        if !window.body.is_empty() {
            out.body(&window.body)?;
        }
        // Emit running usage on every committed piece so abrupt drops still bill transferred bytes.
        if self.committed {
            self.usage(out)?;
        }
        if ending || broken {
            out.end()?;
            self.usage(out)?;
            self.closed = true;
            if self.screen {
                let terminal = if broken && !ended {
                    failure_output("agent run failed")
                } else {
                    OutputAnswer::End
                };
                let mut doc = Vec::new();
                terminal.write(&mut doc).map_err(|_| Fail::unsupported())?;
                window.observe(&doc, false);
            }
        }
        if self.screen && !window.output.is_empty() {
            out.output(&window.output)?;
            if window.unread {
                out.output_unread()?;
            }
        }
        Ok(())
    }

    /// Emits final cumulative request/response byte totals if the client disconnected early.
    pub fn settle(&mut self, out: &mut impl Sink) -> Result<(), Fail> {
        self.settle_dyn(out)
    }

    fn settle_dyn(&mut self, out: &mut dyn OutSink) -> Result<(), Fail> {
        if self.sent == 0 || (self.stream.is_none() && !self.committed) {
            return Ok(());
        }
        self.usage(out)
    }

    fn commit(&mut self, out: &mut dyn OutSink) -> Result<(), Fail> {
        let committed = self.committed;
        wire::commit(&mut self.head, &mut self.committed, out)?;
        if !committed && self.committed && self.chat.is_some() {
            let (name, value) = UI_MESSAGE_STREAM;
            out.pair(name, value)?;
        }
        Ok(())
    }

    fn header(&mut self, bytes: &[u8], out: &mut dyn OutSink) -> Result<bool, Fail> {
        if let Some((status, media, delay)) = wire::upstream_head(bytes) {
            let verdict = classify(status, delay.as_deref());
            if verdict.verdict != plane::ATT_OK {
                self.stream = None;
                wire::attempt(out, verdict, "agent refused the run")?;
                if verdict.verdict == plane::ATT_RELAY {
                    wire::respond(
                        out,
                        status,
                        "application/json",
                        br#"{"message":"agent refused the run"}"#,
                    )?;
                    if self.screen {
                        let mut doc = Vec::new();
                        failure_output("agent refused the run")
                            .write(&mut doc)
                            .map_err(|_| Fail::unsupported())?;
                        out.output(&doc)?;
                    }
                    self.usage(out)?;
                    self.closed = true;
                }
                return Ok(false);
            }
            if media
                .as_deref()
                .and_then(|m| m.split(';').next())
                .is_some_and(|m| m.trim().eq_ignore_ascii_case(SSE))
            {
                self.head = Some((status, SSE.to_owned()));
                return Ok(true);
            }
        }
        self.stream = None;
        self.attempt_failure(out, plane::FC_PROTOCOL)?;
        Ok(false)
    }

    fn attempt_failure(&self, out: &mut dyn OutSink, class: u32) -> Result<(), Fail> {
        wire::attempt(
            out,
            Verdict {
                verdict: plane::ATT_RETRY,
                class,
                retry_after_s: 0,
            },
            "agent run did not return a valid event stream",
        )
    }

    fn usage(&mut self, out: &mut dyn OutSink) -> Result<(), Fail> {
        let totals = (self.sent, self.received);
        if self.stated == Some(totals) {
            return Ok(());
        }
        crate::ledger::put(out, CLASS_REQUEST_BYTES, self.sent)?;
        crate::ledger::put(out, CLASS_RESPONSE_BYTES, self.received)?;
        self.stated = Some(totals);
        Ok(())
    }
}
