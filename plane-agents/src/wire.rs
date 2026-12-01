// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Record writing the plane repeats: the answers every flow ends in, through the SDK's typed sink.

use std::borrow::Cow;

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::plane;
use busbar_plugin_sdk::typed::plane::{Answer, Answers, Sink};

/// Answer the client locally: RESPOND, its content type, one BODY, END.
pub(crate) fn respond<S: Sink>(
    out: &mut S,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> Result<(), Fail> {
    respond_with(out, status, content_type, &[], body)
}

/// [`respond`] with more header pairs after the content type.
pub(crate) fn respond_with<S: Sink>(
    out: &mut S,
    status: u16,
    content_type: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<(), Fail> {
    out.respond(u32::from(status), 0)?;
    out.pair("content-type", content_type.as_bytes())?;
    for &(name, value) in headers {
        out.pair(name, value.as_bytes())?;
    }
    if !body.is_empty() {
        out.body(body)?;
    }
    out.end()?;
    Ok(())
}

/// FORWARD with the want that names the agent, and the audit row for the call.
pub(crate) fn forward<S: Sink>(out: &mut S, agent: &str, stream: bool) -> Result<(), Fail> {
    forward_as(out, agent, stream, "agent.call")
}

/// [`forward`], its AUDIT row naming `action` (a fronted agent's card read is `agent.card`, never a call).
pub(crate) fn forward_as<S: Sink>(
    out: &mut S,
    agent: &str,
    stream: bool,
    action: &str,
) -> Result<(), Fail> {
    out.forward(if stream { plane::FWD_STREAM } else { 0 })?;
    out.fact_text(plane::W_UPSTREAM, agent)?;
    out.audit(plane::AUDIT_APPLIED, action, agent)?;
    Ok(())
}

/// One ATTEMPT record: what the agent's answer was, for core to decide on.
pub(crate) fn attempt<S: Sink>(
    out: &mut S,
    verdict: crate::attempt::Verdict,
    reason: &str,
) -> Result<(), Fail> {
    out.attempt(
        verdict.verdict,
        verdict.class,
        verdict.retry_after_s,
        reason,
    )?;
    Ok(())
}

/// A header value an upstream sent, lent from the head it came in.
type Sent<'a> = Option<Cow<'a, str>>;

/// The head an upstream answered with: status, content type and `retry-after`.
pub(crate) fn upstream_head(bytes: &[u8]) -> Option<(u16, Sent<'_>, Sent<'_>)> {
    let mut status = None;
    let mut content_type = None;
    let mut retry_after = None;
    for answer in Answers::new(bytes).flatten() {
        match answer {
            Answer::HeadStatus(value) => status = u16::try_from(value).ok(),
            Answer::Pair(name, value) => {
                if name.eq_ignore_ascii_case("content-type") {
                    content_type = Some(String::from_utf8_lossy(value));
                } else if name.eq_ignore_ascii_case("retry-after") {
                    retry_after = Some(String::from_utf8_lossy(value));
                }
            }
            _ => {}
        }
    }
    status.map(|s| (s, content_type, retry_after))
}

/// The held head of a streamed answer, written as the caller's once the stream's first bytes are relayed (or it
/// ends): from then on the caller's answer is committed to the stream.
pub(crate) fn commit<S: Sink>(
    held: &mut Option<(u16, String)>,
    responded: &mut bool,
    out: &mut S,
) -> Result<(), Fail> {
    let Some((status, content_type)) = held.take() else {
        return Ok(());
    };
    *responded = true;
    out.respond(u32::from(status), 0)?;
    out.pair("content-type", content_type.as_bytes())?;
    Ok(())
}

/// One AUDIT row: action, then the resource it was done to.
pub(crate) fn audit<S: Sink>(
    out: &mut S,
    verdict: u32,
    action: &str,
    resource: &str,
) -> Result<(), Fail> {
    out.audit(verdict, action, resource)?;
    Ok(())
}
