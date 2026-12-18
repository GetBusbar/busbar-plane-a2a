// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Record writing the plane repeats: the answers every flow ends in, through the SDK's typed sink.

use std::borrow::Cow;

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::plane;
use busbar_plugin_sdk::typed::plane::{Answer, Answers, Sink, Staged};
use busbar_plugin_sdk::typed::Full;

macro_rules! out_sink {
    ($(fn $name:ident => $inner:ident($($arg:ident: $ty:ty),* $(,)?);)*) => {
        /// Object-safe record sink: collapses `Out` and `Staged` callers onto one compiled body
        /// instead of monomorphizing the plane twice at `opt-level = 3`.
        pub(crate) trait OutSink {
            $(fn $inner(&mut self, $($arg: $ty),*) -> Result<(), Full>;)*
        }

        impl<T: Sink> OutSink for T {
            $(
                fn $inner(&mut self, $($arg: $ty),*) -> Result<(), Full> {
                    Sink::$name(self, $($arg),*)
                }
            )*
        }

        impl dyn OutSink + '_ {
            $(
                #[inline(never)]
                pub(crate) fn $name(&mut self, $($arg: $ty),*) -> Result<(), Full> {
                    self.$inner($($arg),*)
                }
            )*
        }
    };
}

out_sink! {
    fn respond => sink_respond(status: u32, flags: u32);
    fn pair => sink_pair(name: &str, value: &[u8]);
    fn body => sink_body(bytes: &[u8]);
    fn trailers => sink_trailers();
    fn end => sink_end();
    fn output => sink_output(document: &[u8]);
    fn output_unread => sink_output_unread();
    fn up_carrier => sink_up_carrier(carrier: u32, outbound: u32);
    fn method => sink_method(verb: &str);
    fn path => sink_path(target: &str);
    fn path_parts => sink_path_parts(parts: &[&[u8]]);
    fn up_body => sink_up_body(bytes: &[u8]);
    fn up_new => sink_up_new(exchange: u32, carrier: u32, outbound: u32);
    fn forward => sink_forward(flags: u32);
    fn fact => sink_fact(key: u32, value: u64);
    fn fact_text => sink_fact_text(key: u32, value: &str);
    fn attempt => sink_attempt(verdict: u32, class: u32, retry_after_s: u64, reason: &str);
    fn audit => sink_audit(verdict: u32, action: &str, resource: &str);
    fn lookup => sink_lookup(flags: u32, limit: u32, key: &[u8]);
    fn store => sink_store(flags: u32, ttl_s: u64, key: &[u8], value: &[u8]);
    fn commit => sink_commit(check: u32, ops: &Staged);
    fn conversation => sink_conversation(json: &[u8]);
    fn project_field => sink_project_field(name: &str, value: &[u8]);
    fn ledger => sink_ledger(thing: &str, total_micros: u64);
    fn metric => sink_metric(id: u32, op: u32, value: f64, labels: &[&str]);
    fn staged => sink_staged(staged: &Staged);
    fn entitle => sink_entitle(check: u32, grant: &str);
    fn judge => sink_judge(check: u32, class: u32, flags: u32, dest: &str);
    fn trust => sink_trust(check: u32, op: u32, tail: &Staged);
    fn sight => sink_sight(flags: u32, tail: &Staged);
    fn handle => sink_handle(id: &str);
    fn push_target => sink_push_target(check: u32, flags: u32, ttl_s: u64, tail: &Staged);
    fn push => sink_push(ttl_s: u64, tail: &Staged);
    fn t_protocol => sink_t_protocol(word: &str);
}

/// Answer the client locally: RESPOND, its content type, one BODY, END.
#[inline(never)]
pub(crate) fn respond(
    out: &mut dyn OutSink,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> Result<(), Fail> {
    respond_with(out, status, content_type, &[], body)
}

/// [`respond`] with more header pairs after the content type.
#[inline(never)]
pub(crate) fn respond_with(
    out: &mut dyn OutSink,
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
pub(crate) fn forward(out: &mut dyn OutSink, agent: &str, stream: bool) -> Result<(), Fail> {
    forward_as(out, agent, stream, "agent.call")
}

/// [`forward`], its AUDIT row naming `action` (a fronted agent's card read is `agent.card`, never a call).
#[inline(never)]
pub(crate) fn forward_as(
    out: &mut dyn OutSink,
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
#[inline(never)]
pub(crate) fn attempt(
    out: &mut dyn OutSink,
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
#[inline(never)]
pub(crate) fn commit(
    held: &mut Option<(u16, String)>,
    responded: &mut bool,
    out: &mut dyn OutSink,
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
pub(crate) fn audit(
    out: &mut dyn OutSink,
    verdict: u32,
    action: &str,
    resource: &str,
) -> Result<(), Fail> {
    out.audit(verdict, action, resource)?;
    Ok(())
}
