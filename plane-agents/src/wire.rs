// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Record writing the plane repeats: describe item bodies and the answers every flow ends in.

use std::borrow::Cow;

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::plane::{self, tag, AttemptRec, AuditRec, Forward, Respond, UsageRec};
use busbar_plugin_abi::records::{tag as generic, Records, U32Rec, Writer};

/// A D_ROUTE body: `RouteRec { route, methods, flags, auth }` (four little-endian u32) then the pattern text.
pub(crate) fn route_body(
    route: u32,
    methods: u32,
    flags: u32,
    auth: u32,
    pattern: &str,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(16 + pattern.len());
    for word in [route, methods, flags, auth] {
        body.extend_from_slice(&word.to_le_bytes());
    }
    body.extend_from_slice(pattern.as_bytes());
    body
}

/// A D_USAGE_CLASS body: `UsageClassRec { unit, flags, expected_units }` then the class text. NaN = no default.
/// INTERFACE-MOVE row 10: flags 0, every class PRICE-REQUIRED (fail closed: a lane whose rate card leaves one
/// unpriced is refused at config apply); this plane states no UC_PRICE_OPTIONAL class.
pub(crate) fn usage_class_body(unit: u32, class: &str) -> Vec<u8> {
    const FLAGS: u32 = 0;
    let mut body = Vec::with_capacity(16 + class.len());
    body.extend_from_slice(&unit.to_le_bytes());
    body.extend_from_slice(&FLAGS.to_le_bytes());
    body.extend_from_slice(&f64::NAN.to_le_bytes());
    body.extend_from_slice(class.as_bytes());
    body
}

/// Answer the client locally: RESPOND, its content type, one BODY, END.
pub(crate) fn respond<W: Writer>(
    out: &mut W,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> Result<(), Fail> {
    respond_with(out, status, content_type, &[], body)
}

/// [`respond`] with more header pairs after the content type.
pub(crate) fn respond_with<W: Writer>(
    out: &mut W,
    status: u16,
    content_type: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<(), Fail> {
    out.put_pod(
        tag::RESPOND,
        &Respond {
            status: u32::from(status),
            flags: 0,
        },
    )?;
    out.put_pair(generic::PAIR, "content-type", content_type.as_bytes())?;
    for &(name, value) in headers {
        out.put_pair(generic::PAIR, name, value.as_bytes())?;
    }
    if !body.is_empty() {
        out.put(tag::BODY, body)?;
    }
    out.put(tag::END, &[])?;
    Ok(())
}

/// FORWARD with the want that names the agent, and the audit row for the call.
pub(crate) fn forward<W: Writer>(out: &mut W, agent: &str, stream: bool) -> Result<(), Fail> {
    forward_as(out, agent, stream, "agent.call")
}

/// [`forward`], its AUDIT row naming `action` (a fronted agent's card read is `agent.card`, never a call).
pub(crate) fn forward_as<W: Writer>(
    out: &mut W,
    agent: &str,
    stream: bool,
    action: &str,
) -> Result<(), Fail> {
    out.put_pod(
        tag::FORWARD,
        &Forward {
            flags: if stream { plane::FWD_STREAM } else { 0 },
            _r: 0,
        },
    )?;
    out.put_fact_text(plane::W_UPSTREAM, agent)?;
    audit(out, plane::AUDIT_APPLIED, action, agent)
}

/// One AUDIT row: action, then the resource it was done to.
pub(crate) fn audit<W: Writer>(
    out: &mut W,
    verdict: u32,
    action: &str,
    resource: &str,
) -> Result<(), Fail> {
    let mut tail = Vec::with_capacity(action.len() + resource.len());
    tail.extend_from_slice(action.as_bytes());
    tail.extend_from_slice(resource.as_bytes());
    out.put_pod_tail(
        tag::AUDIT,
        &AuditRec {
            verdict,
            action_len: u32::try_from(action.len()).map_err(|_| Fail::unsupported())?,
        },
        &tail,
    )?;
    Ok(())
}

/// One ATTEMPT record: what the agent's answer was, for core to decide on.
pub(crate) fn attempt<W: Writer>(
    out: &mut W,
    verdict: crate::attempt::Verdict,
    reason: &str,
) -> Result<(), Fail> {
    out.put_pod_tail(
        tag::ATTEMPT,
        &AttemptRec {
            verdict: verdict.verdict,
            class: verdict.class,
            retry_after_s: verdict.retry_after_s,
        },
        reason.as_bytes(),
    )?;
    Ok(())
}

/// The running total of one billable class (cumulative: a later USAGE replaces an earlier one).
pub(crate) fn usage<W: Writer>(out: &mut W, class: &str, amount: u64) -> Result<(), Fail> {
    out.put_pod_tail(
        tag::USAGE,
        &UsageRec {
            amount,
            scale: 0,
            source: plane::SRC_REPORTED,
        },
        class.as_bytes(),
    )?;
    Ok(())
}

/// A D_ROUTE_CALLER body: `RouteCallerRec { route, class }` (two little-endian u32), no tail.
pub(crate) fn route_caller_body(route: u32, class: u32) -> Vec<u8> {
    let mut body = Vec::with_capacity(8);
    for word in [route, class] {
        body.extend_from_slice(&word.to_le_bytes());
    }
    body
}

/// A header value an upstream sent, lent from the head it came in.
type Sent<'a> = Option<Cow<'a, str>>;

/// The head an upstream answered with: status, content type and `retry-after`.
pub(crate) fn upstream_head(bytes: &[u8]) -> Option<(u16, Sent<'_>, Sent<'_>)> {
    let mut status = None;
    let mut content_type = None;
    let mut retry_after = None;
    for rec in Records::new(bytes).flatten() {
        match rec.tag {
            generic::H_STATUS => {
                status = rec
                    .pod::<U32Rec>()
                    .ok()
                    .and_then(|r| u16::try_from(r.value).ok());
            }
            generic::PAIR => {
                if let Ok((name, value)) = rec.pair() {
                    if name.eq_ignore_ascii_case("content-type") {
                        content_type = Some(String::from_utf8_lossy(value));
                    } else if name.eq_ignore_ascii_case("retry-after") {
                        retry_after = Some(String::from_utf8_lossy(value));
                    }
                }
            }
            _ => {}
        }
    }
    status.map(|s| (s, content_type, retry_after))
}

/// The held head of a streamed answer, written as the caller's once the stream's first bytes are relayed (or it
/// ends): from then on the caller's answer is committed to the stream.
pub(crate) fn commit<W: Writer>(
    held: &mut Option<(u16, String)>,
    responded: &mut bool,
    out: &mut W,
) -> Result<(), Fail> {
    let Some((status, content_type)) = held.take() else {
        return Ok(());
    };
    *responded = true;
    out.put_pod(
        tag::RESPOND,
        &plane::Respond {
            status: u32::from(status),
            flags: 0,
        },
    )?;
    out.put_pair(generic::PAIR, "content-type", content_type.as_bytes())?;
    Ok(())
}
