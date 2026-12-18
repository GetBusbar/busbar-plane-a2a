// SPDX-License-Identifier: Apache-2.0
//! A selected AG-UI attempt on MIN-3. Routing, entitlement and destination selection precede open.
use busbar_plugin_sdk::fail::{failed, Fail};
use busbar_plugin_sdk::plane;
use busbar_plugin_sdk::typed::plane::Sink;
use sonic_rs::JsonValueTrait;

use super::chat::Transcoder;
use super::stream::{failure_output, RunFrame, RunStream, RunSubmission, RUN_ERROR};
use super::BrowserLine;
use crate::attempt::{classify, Verdict};
use crate::ir::OutputAnswer;
use crate::wire::OutSink;
use crate::{json, wire, CLASS_REQUEST_BYTES, CLASS_RESPONSE_BYTES};

const SSE: &str = "text/event-stream";
const MAX_OUTPUT: usize = 4 * 1024 * 1024; // MIN-3 OUTPUT record limit.
/// The response head pair a useChat client reads to know the body is a UI message stream v1.
const UI_MESSAGE_STREAM: (&str, &[u8]) = ("x-vercel-ai-ui-message-stream", b"v1");

/// Exchange zero for an already selected AG-UI registration. Each instance owns one attempt.
pub struct RunExchange {
    stream: Option<RunStream>,
    head: Option<(u16, String)>,
    committed: bool,
    screen: bool,
    /// The useChat line's translator; None on the AG-UI run line, which relays the frames as they came.
    chat: Option<Transcoder>,
    sent: u64,
    /// Upstream body bytes: what the agent sent, on either line.
    received: u64,
    /// The (request, response) bytes last stated as LEDGER totals, so they are restated only when they moved;
    /// None until the first statement.
    stated: Option<(u64, u64)>,
}

#[derive(Default)]
struct Piece {
    body: Vec<u8>,
    output: Vec<u8>,
    unread: bool,
    /// A verified frame was accepted in this piece (the commit point, even when the chat line drops it).
    seen: bool,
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

    /// The client bytes are the frame itself on the run line and its UI message stream chunks on the
    /// chat line. The projection is always the AG-UI frame's.
    fn frame(&mut self, frame: RunFrame<'_>, screen: bool, chat: Option<&mut Transcoder>) {
        self.seen = true;
        match chat {
            Some(chat) => self.body.extend_from_slice(&chat.frame(frame.event)),
            None => self.body.extend_from_slice(frame.wire),
        }
        if screen {
            self.observe(frame.output, frame.unread);
        }
    }
}

impl RunExchange {
    /// Write the POST records for a resolved target. Core supplies the connector and credential.
    /// `line` is the caller's wire: the AG-UI run line or the useChat line.
    pub(crate) fn open(
        input: RunSubmission<'_>,
        line: BrowserLine,
        base: &str,
        screen: bool,
        out: &mut dyn OutSink,
    ) -> Result<Self, Fail> {
        let chat = match line {
            BrowserLine::Run => None,
            BrowserLine::Chat => Some(Transcoder::new(&run_id(input.render())?)),
        };
        out.method("POST")?;
        out.path(if base.is_empty() { "/" } else { base })?;
        out.pair("content-type", b"application/json")?;
        out.pair("accept", SSE.as_bytes())?;
        out.up_body(input.render())?;
        Ok(Self {
            sent: input.render().len() as u64,
            stream: Some(input.into_stream()),
            head: None,
            committed: false,
            screen,
            chat,
            received: 0,
            stated: None,
        })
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
        if flags & plane::P_HEAD != 0 && (!self.header(bytes, out)? || flags & plane::P_END == 0) {
            return Ok(());
        }
        let mut window = Piece::default();
        let ending = flags & plane::P_END != 0;
        let mut broken = flags & plane::P_ERROR != 0 || (!self.committed && self.head.is_none());
        let screen = self.screen;
        if !broken && flags & plane::P_BODY != 0 && flags & plane::P_HEAD == 0 {
            self.received = self.received.saturating_add(bytes.len() as u64);
            if let Some(stream) = self.stream.as_mut() {
                let chat = &mut self.chat;
                broken = stream
                    .push(bytes, |frame| {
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
        if broken {
            self.stream = None;
            if !self.committed && !window.seen && window.body.is_empty() {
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
                None => window.body.extend_from_slice(RUN_ERROR),
            }
        }
        if window.seen || !window.body.is_empty() {
            self.commit(out)?;
        }
        if !window.body.is_empty() {
            out.body(&window.body)?;
        }
        // Once the client has bytes, every piece states the running totals: a session core drops without `end`
        // (abort, timeout, shutdown) is billed from the USAGE it already holds.
        if self.committed {
            self.usage(out)?;
        }
        if ending || broken {
            out.end()?;
            self.usage(out)?;
            if self.screen {
                let terminal = if broken {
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

    /// State the running request and response bytes, for a client that went away before the run ended.
    /// Totals already stated are not repeated, and an attempt that failed before the client saw anything
    /// (core retries it or refuses the call) states nothing, as at its failure.
    pub fn settle(&mut self, out: &mut impl Sink) -> Result<(), Fail> {
        self.settle_dyn(out)
    }

    fn settle_dyn(&mut self, out: &mut dyn OutSink) -> Result<(), Fail> {
        if self.sent == 0 || (self.stream.is_none() && !self.committed) {
            return Ok(());
        }
        self.usage(out)
    }

    /// RESPOND and the content type at the first client byte; the chat line names its stream.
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

    /// The running totals as LEDGER rows, unless they are the ones last stated.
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

/// The run id the plane submitted. A parsed RunAgentInput always has one; its absence fails closed.
fn run_id(input: &[u8]) -> Result<String, Fail> {
    json::parse(input)
        .ok()
        .and_then(|root| {
            root.get("runId")
                .and_then(|id| id.as_str().map(str::to_owned))
        })
        .ok_or_else(|| {
            Fail::failed_because(
                failed::F_INTERNAL,
                "the AG-UI run input has no runId to answer the useChat line with",
            )
        })
}
