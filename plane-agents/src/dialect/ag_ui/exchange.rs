// SPDX-License-Identifier: Apache-2.0
//! A selected AG-UI attempt on MIN-3. Routing, entitlement and destination selection precede open.
use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::plane::{self, tag};
use busbar_plugin_abi::records::{tag as generic, Writer};

use super::stream::{failure_output, RunFrame, RunStream, RunSubmission, RUN_ERROR};
use crate::attempt::{classify, Verdict};
use crate::ir::OutputAnswer;
use crate::{wire, CLASS_REQUEST_BYTES, CLASS_RESPONSE_BYTES};

const SSE: &str = "text/event-stream";
const MAX_OUTPUT: usize = 4 * 1024 * 1024; // MIN-3 OUTPUT record limit.

/// Exchange zero for an already selected AG-UI registration. Each instance owns one attempt.
pub struct RunExchange {
    stream: Option<RunStream>,
    head: Option<(u16, String)>,
    committed: bool,
    screen: bool,
    sent: u64,
    received: u64,
}

#[derive(Default)]
struct Piece {
    body: Vec<u8>,
    output: Vec<u8>,
    unread: bool,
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

    fn frame(&mut self, frame: RunFrame<'_>, screen: bool) {
        self.body.extend_from_slice(frame.wire);
        if screen {
            self.observe(frame.output, frame.unread);
        }
    }
}

impl RunExchange {
    /// Write the POST records for a resolved target. Core supplies the connector and credential.
    pub fn open(
        input: RunSubmission<'_>,
        base: &str,
        screen: bool,
        out: &mut impl Writer,
    ) -> Result<Self, Fail> {
        out.put_text(generic::H_METHOD, "POST")?;
        out.put_text(generic::H_PATH, if base.is_empty() { "/" } else { base })?;
        out.put_pair(generic::PAIR, "content-type", b"application/json")?;
        out.put_pair(generic::PAIR, "accept", SSE.as_bytes())?;
        out.put(tag::UP_BODY, input.render())?;
        Ok(Self {
            sent: input.render().len() as u64,
            stream: Some(input.into_stream()),
            head: None,
            committed: false,
            screen,
            received: 0,
        })
    }

    /// Consume a FROM_UPSTREAM callback. Frames and their output facts travel in the same answer.
    pub fn piece(&mut self, flags: u32, bytes: &[u8], out: &mut impl Writer) -> Result<(), Fail> {
        if self.stream.is_none() {
            return Ok(());
        }
        if flags & plane::P_HEAD != 0 {
            if !self.header(bytes, out)? || flags & plane::P_END == 0 {
                return Ok(());
            }
        }
        let mut window = Piece::default();
        let ending = flags & plane::P_END != 0;
        let mut broken = flags & plane::P_ERROR != 0 || (!self.committed && self.head.is_none());
        if !broken && flags & plane::P_BODY != 0 && flags & plane::P_HEAD == 0 {
            self.received = self.received.saturating_add(bytes.len() as u64);
            if let Some(stream) = self.stream.as_mut() {
                broken = stream
                    .push(bytes, |frame| {
                        window.frame(frame, self.screen);
                        Ok(())
                    })
                    .is_err();
            }
        }
        if ending && !broken {
            if let Some(stream) = self.stream.take() {
                broken = stream
                    .finish(|frame| {
                        window.frame(frame, self.screen);
                        Ok(())
                    })
                    .is_err();
            }
        }
        if broken {
            self.stream = None;
            if !self.committed && window.body.is_empty() {
                return self.attempt_failure(
                    out,
                    if flags & plane::P_ERROR != 0 {
                        plane::FC_SERVER
                    } else {
                        plane::FC_PROTOCOL
                    },
                );
            }
            window.body.extend_from_slice(RUN_ERROR);
        }
        if !window.body.is_empty() {
            wire::commit(&mut self.head, &mut self.committed, out)?;
            out.put(tag::BODY, &window.body)?;
        }
        if ending || broken {
            out.put(tag::END, &[])?;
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
            out.put(tag::OUTPUT, &window.output)?;
            if window.unread {
                out.put(tag::OUTPUT_UNREAD, &[])?;
            }
        }
        Ok(())
    }

    fn header(&mut self, bytes: &[u8], out: &mut impl Writer) -> Result<bool, Fail> {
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
                        out.put(tag::OUTPUT, &doc)?;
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

    fn attempt_failure(&self, out: &mut impl Writer, class: u32) -> Result<(), Fail> {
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

    fn usage(&self, out: &mut impl Writer) -> Result<(), Fail> {
        wire::usage(out, CLASS_REQUEST_BYTES, self.sent)?;
        wire::usage(out, CLASS_RESPONSE_BYTES, self.received)
    }
}
