// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CLIENT LEGS (docs/a2a.md "Reaching an agent over the binding its card declares"; PM ruling XD-5). Busbar
//! reaches each registered agent at its configured `url` over the binding its verified card declares: JSON-RPC,
//! HTTP+JSON or gRPC, at A2A 0.3 or 1.0. A caller's call is spelled the way the agent's interface takes it, and the
//! agent's answer the way the caller asked, both ways through the one A2A data model the two versions share.
//!
//! * [`declared`] reads the interfaces a card declares into one word an agent keeps beside its verification
//!   (`crate::Agent::legs`): only a card the trust book just served is ever read for it, so the leg a call goes out on
//!   is always one a verified card named. A card's interface URLs are never dialled: core dials the registration's
//!   configured `url`, as for every call.
//! * [`reach`] picks the leg: the caller's own when the card declares it, else the plane's relay form, else the
//!   card's first, in the card's order.
//! * [`request`] spells a call (the relay form's body, or an HTTP+JSON tail) on a leg; [`mirror`] spells busbar's own
//!   push-callback registration on it.
//! * [`Answer`] reads the agent's answer on its leg (whole, or event by event) and states it in the relay form, which
//!   the session then relays under busbar's task id exactly as it relays an agent on the caller's own leg.
//!
//! Every map is pure and writes its members in a fixed order ([`ir::wire::J`]), so one call is always spelled the same bytes.

use std::borrow::Cow;

use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::records::{tag as generic, Records};

pub(crate) use crate::dialect::Outbound;
use crate::grpc;
use crate::ir::{self, payload_of, Payload, PAYLOAD_ARMS};
use crate::json;
use crate::proto::{self, Binding, Op, RpcFail};

/// One interface busbar can speak: a binding at an A2A version (`v1`: 1.0; else 0.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Leg {
    pub(crate) binding: Binding,
    pub(crate) v1: bool,
}

impl Leg {
    pub(crate) const fn new(binding: Binding, v1: bool) -> Leg {
        Leg { binding, v1 }
    }

    /// Busbar has a client for it: every binding at either version, but gRPC at 1.0 only. A2A 0.3.0's own gRPC
    /// binding (package `a2a.v1`) is another service with other messages, which busbar does not speak.
    const fn speakable(self) -> bool {
        !matches!(self.binding, Binding::Grpc) || self.v1
    }

    const fn code(self) -> u64 {
        let binding = match self.binding {
            Binding::JsonRpc => 0,
            Binding::Rest => 1,
            Binding::Grpc => 2,
        };
        binding * 2 + self.v1 as u64 + 1
    }

    const fn of_code(code: u64) -> Option<Leg> {
        let binding = match code {
            1 | 2 => Binding::JsonRpc,
            3 | 4 => Binding::Rest,
            5 | 6 => Binding::Grpc,
            _ => return None,
        };
        Some(Leg {
            binding,
            v1: code % 2 == 0,
        })
    }

    /// The `A2A-Version` the agent is sent on this leg (A2A 1.0 section 3.6: `Major.Minor`).
    pub(crate) const fn version(self) -> &'static [u8] {
        if self.v1 {
            b"1.0"
        } else {
            b"0.3"
        }
    }
}

/// [`declared`]'s word: set once a card was read.
const READ: u64 = 1 << 63;
/// [`declared`]'s word: the card declared at least one interface (busbar may have a client for none of them).
const ANY: u64 = 1 << 62;
/// How many legs one word holds (four bits each, in the card's order).
const SLOTS: u64 = 15;

/// The legs a [`declared`] word names, in the card's order.
fn legs(word: u64) -> impl Iterator<Item = Leg> {
    (0..SLOTS).map_while(move |slot| Leg::of_code((word >> (4 * slot)) & 0xF))
}

/// The interfaces a verified card declares, as one word (0 is "no card read yet"): A2A 1.0's
/// `supportedInterfaces[]` (`protocolBinding`, `protocolVersion`), else A2A 0.3.0's `preferredTransport` (JSON-RPC
/// when it names none, as 0.3.0 section 5.6 says) and `additionalInterfaces[].transport` at the card's
/// `protocolVersion`. An interface busbar has no client for is counted as declared, never kept.
pub(crate) fn declared(card: &[u8]) -> u64 {
    let mut word = READ;
    let Ok(root) = json::parse(card) else {
        return word;
    };
    let mut add = |binding: Option<&str>, v1: bool| {
        word |= ANY;
        let Some(leg) = binding.and_then(binding_of).map(|b| Leg::new(b, v1)) else {
            return;
        };
        let held = legs(word).count() as u64;
        if leg.speakable() && held < SLOTS && legs(word).all(|have| have != leg) {
            word |= leg.code() << (4 * held);
        }
    };
    let listed = root
        .get("supportedInterfaces")
        .and_then(|list| list.as_array())
        .filter(|list| !list.is_empty());
    if let Some(list) = listed {
        for interface in list.iter() {
            add(
                interface.get("protocolBinding").as_str(),
                version_v1(interface.get("protocolVersion").as_str(), true),
            );
        }
    } else if ["url", "preferredTransport", "additionalInterfaces"]
        .iter()
        .any(|key| root.get(*key).is_some())
    {
        let v1 = version_v1(root.get("protocolVersion").as_str(), false);
        add(
            Some(root.get("preferredTransport").as_str().unwrap_or("JSONRPC")),
            v1,
        );
        let more = root
            .get("additionalInterfaces")
            .and_then(|list| list.as_array());
        for interface in more.into_iter().flat_map(|list| list.iter()) {
            add(interface.get("transport").as_str(), v1);
        }
    }
    word
}

/// An interface's binding word (A2A: `JSONRPC`, `HTTP+JSON`, `GRPC`, case-insensitively).
fn binding_of(word: &str) -> Option<Binding> {
    let word = word.trim();
    if word.eq_ignore_ascii_case("JSONRPC") {
        Some(Binding::JsonRpc)
    } else if word.eq_ignore_ascii_case("HTTP+JSON") || word.eq_ignore_ascii_case("REST") {
        Some(Binding::Rest)
    } else if word.eq_ignore_ascii_case("GRPC") {
        Some(Binding::Grpc)
    } else {
        None
    }
}

/// A version text is 1.x (`true`) or 0.x (`false`); none, or another, is `default`.
fn version_v1(version: Option<&str>, default: bool) -> bool {
    match version.map(str::trim) {
        Some(v) if v.starts_with('0') => false,
        Some(v) if v.starts_with('1') => true,
        _ => default,
    }
}

/// Which leg a call goes out on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    /// The card declares no interface at all (a card from before interfaces were declared): the call goes out as
    /// it came, on the caller's own leg.
    Undeclared,
    /// This leg.
    Over(Leg),
    /// The card declares interfaces, none of them one busbar has a client for: nothing is dialled.
    Unreachable,
}

/// The leg a call from `caller` (whose body the plane holds in its `relay` form) goes out on to the agent whose
/// card declared `word`: the caller's own when declared (nothing to map), else the relay form, else the card's
/// first.
pub(crate) fn reach(word: u64, caller: Leg, relay: Leg) -> Reach {
    if word & READ == 0 || word & ANY == 0 {
        return Reach::Undeclared;
    }
    if legs(word).any(|leg| leg == caller) {
        return Reach::Over(caller);
    }
    if legs(word).any(|leg| leg == relay) {
        return Reach::Over(relay);
    }
    legs(word).next().map_or(Reach::Unreachable, Reach::Over)
}

/// The call `op` the caller made, held in its `relay` form (`body`, and for HTTP+JSON its `tail`: the path after
/// the agent, the agent's own task id in it), as the agent's leg `to` takes it. `rpc_id` is the caller's JSON-RPC
/// id as JSON text (a call that had none is sent id `1`).
///
/// # Errors
/// The caller's call cannot be stated on the leg (a member the leg's message cannot hold): `INVALID_PARAMS`.
pub(crate) fn request(
    op: Op,
    relay: Leg,
    to: Leg,
    body: &[u8],
    tail: &str,
    rpc_id: Option<&str>,
) -> Result<Outbound, RpcFail> {
    crate::dialect::translate(op, relay, to, body, tail, rpc_id.unwrap_or("1"))
}

/// Busbar's own push-callback registration for the agent's task `far`, on the agent's leg.
///
/// # Errors
/// The registration could not be written.
pub(crate) fn mirror(to: Leg, far: &str, callback: &str, token: &str) -> Result<Outbound, Fail> {
    let id = format!("busbar-{far}");
    let config = ir::PushConfig {
        tenant: None,
        task_id: Some(far),
        id: Some(&id),
        url: callback,
        authentication: Some(ir::Authentication {
            scheme: "Bearer",
            credentials: Some(token),
        }),
    };
    crate::dialect::registration(to, config).map_err(|_| Fail::unsupported())
}

/// The most of one answer (or one gRPC message) the translation holds: past it the answer is no answer busbar reads.
pub(crate) const HELD_MAX: usize = 16 * 1024 * 1024;

/// The gRPC status and message in a head or trailers piece (`grpc-status`, `grpc-message` percent-decoded).
pub(crate) fn grpc_status(bytes: &[u8]) -> Option<(u32, String)> {
    let mut code = None;
    let mut message = String::new();
    for rec in Records::new(bytes).flatten() {
        if rec.tag != generic::PAIR {
            continue;
        }
        if let Ok((name, value)) = rec.pair() {
            if name.eq_ignore_ascii_case("grpc-status") {
                code = std::str::from_utf8(value)
                    .ok()
                    .and_then(|v| v.trim().parse().ok());
            } else if name.eq_ignore_ascii_case("grpc-message") {
                message = grpc::unpercent(value);
            }
        }
    }
    code.map(|code| (code, message))
}

/// How a translated answer ends: a stream's last events, or a whole answer (its status, content type and body), each
/// in the relay form.
#[derive(Debug)]
pub(crate) enum End {
    Events(Vec<Vec<u8>>),
    Whole {
        status: u16,
        content_type: Cow<'static, str>,
        body: Vec<u8>,
    },
}

/// The agent's answer on its leg `from`, read as it arrives and stated in the relay form `to` (a JSON-RPC response
/// under the caller's id, or an HTTP+JSON body; a stream's events framed `data: <json>` and a blank line).
#[derive(Debug)]
pub(crate) struct Answer {
    op: Op,
    from: Leg,
    to: Leg,
    /// The caller's JSON-RPC id as JSON text (`null` when it had none).
    id: String,
    status: u16,
    relay_media: Option<String>,
    stream: bool,
    held: Vec<u8>,
    searched: usize,
    grpc: Option<(u32, String)>,
    over: bool,
    output: Option<Output>,
}

#[derive(Debug, Default)]
pub(crate) struct Output {
    pub(crate) bytes: Vec<u8>,
    pub(crate) unread: bool,
}

impl Output {
    fn state(&mut self, answer: crate::output::Answer<'_>) {
        self.unread |= answer.unread();
        let start = self.bytes.len();
        if answer.write(&mut self.bytes).is_err() {
            self.bytes.truncate(start);
            self.unread = true;
        }
    }

    fn payload(&mut self, value: &Value) {
        let mut arms = 0;
        for (name, kind) in PAYLOAD_ARMS {
            if let Some(inner) = value.get(name) {
                arms += 1;
                self.unread |= unread_fields(kind, inner);
                self.state(output_answer(kind, inner));
            }
        }
        if arms == 0 {
            let (kind, inner) = payload_of(value);
            self.unread |= unread_fields(kind, inner);
            self.state(output_answer(kind, inner));
        } else {
            self.unread |= arms != 1 || members(value).count() != 1;
        }
    }

    /// The unchanged JSON leg still reads the semantic payload. An error's extra details,
    /// an unknown envelope member or an unreadable document also travel on this leg.
    fn relay_json(&mut self, binding: Binding, bytes: &[u8]) {
        use crate::output::Answer as Fact;
        let Ok(root) = json::parse(bytes) else {
            self.state(Fact::Unread);
            return;
        };
        if let Some(error) = root.get("error").filter(|e| !e.is_null()) {
            self.unread |=
                extra(&root, &["jsonrpc", "id", "error"]) || extra(error, &["code", "message"]);
            match (error.get("code").as_i64(), error.get("message").as_str()) {
                (Some(code), Some(message)) => self.state(Fact::Error { code, message }),
                _ => self.state(Fact::Unread),
            }
            if let Some(result) = root.get("result") {
                self.payload(result);
            }
        } else if binding == Binding::JsonRpc {
            self.unread |= extra(&root, &["jsonrpc", "id", "result"]);
            match root.get("result") {
                Some(payload) => self.payload(payload),
                None => self.state(Fact::Unread),
            }
        } else {
            self.payload(&root);
        }
    }

    fn relay_event(&mut self, binding: Binding, event: &[u8]) {
        self.unread |= event
            .split(|b| *b == b'\n')
            .any(|line| !line.trim_ascii().is_empty() && !line.starts_with(b"data:"));
        match sse_data(event) {
            Some(data) => self.relay_json(binding, &data),
            None => self.state(crate::output::Answer::Unread),
        }
    }
}

impl Answer {
    pub(crate) fn new(op: Op, from: Leg, to: Leg, rpc_id: Option<&str>) -> Answer {
        Answer {
            op,
            from,
            to,
            id: rpc_id.unwrap_or("null").to_owned(),
            status: 0,
            relay_media: None,
            stream: false,
            held: Vec::new(),
            searched: 0,
            grpc: None,
            over: false,
            output: None,
        }
    }

    pub(crate) fn screen_output(&mut self) {
        self.output = Some(Output::default());
    }

    pub(crate) fn take_output(&mut self) -> Option<Output> {
        self.output.as_mut().map(std::mem::take)
    }

    /// The agent's head, served or relayed by the attempt rule: whether its answer is a stream of events (a stream
    /// verb answered 2xx with server-sent events, or by gRPC with no status in its head).
    pub(crate) fn head(&mut self, status: u16, content_type: Option<&str>, head: &[u8]) -> bool {
        self.status = status;
        self.grpc = (self.from.binding == Binding::Grpc)
            .then(|| grpc_status(head))
            .flatten();
        self.stream = self.op.streams()
            && (200..300).contains(&status)
            && match self.from.binding {
                Binding::Grpc => self.grpc.is_none(),
                Binding::JsonRpc | Binding::Rest => content_type.is_some_and(|ct| {
                    ct.as_bytes()
                        .windows(12)
                        .any(|w| w.eq_ignore_ascii_case(b"event-stream"))
                }),
            };
        if !self.stream && self.from == self.to && self.output.is_some() {
            self.relay_media = content_type.map(str::to_owned);
        }
        self.stream
    }

    /// The agent's trailers: a gRPC agent's status.
    pub(crate) fn trailers(&mut self, bytes: &[u8]) {
        if self.from.binding == Binding::Grpc {
            if let Some(status) = grpc_status(bytes) {
                self.grpc = Some(status);
            }
        }
    }

    /// One piece of the agent's answer; a stream's events it completes are pushed to `events`, each in the relay form.
    pub(crate) fn body(&mut self, bytes: &[u8], events: &mut Vec<Vec<u8>>) {
        if self.over {
            return;
        }
        if self.held.len() + bytes.len() > HELD_MAX {
            self.over = true;
            self.held = Vec::new();
            if self.stream {
                events.push(self.event(Err(grpc::invalid_answer(
                    "the agent answered an event larger than busbar reads",
                ))));
            }
            return;
        }
        self.held.extend_from_slice(bytes);
        if !self.stream {
            return;
        }
        let mut done = 0;
        if self.from.binding == Binding::Grpc {
            loop {
                match grpc::unframe(&self.held[done..], HELD_MAX) {
                    Ok(Some((start, end))) => {
                        let message = &self.held[done + start..done + end];
                        let read = grpc::answer_message(self.op, message);
                        let event = self.event(read.as_ref().map_err(Clone::clone));
                        events.push(event);
                        done += end;
                    }
                    Ok(None) => break,
                    Err(fail) => {
                        events.push(self.event(Err(fail)));
                        self.over = true;
                        self.held = Vec::new();
                        return;
                    }
                }
            }
        } else {
            let mut searched = self.searched;
            while let Some(len) = crate::session::event_len(&self.held[done..], searched) {
                let frame = &self.held[done..done + len];
                if let Some(output) = self.output.as_mut().filter(|_| self.from == self.to) {
                    output.relay_event(self.from.binding, frame);
                    events.push(frame.to_vec());
                } else if let Some(data) = sse_data(frame) {
                    let event = self.read_event(&data);
                    events.push(event);
                }
                done += len;
                searched = 0;
            }
        }
        self.held.drain(..done);
        self.searched = self.held.len();
    }

    /// The answer ended.
    pub(crate) fn end(&mut self) -> End {
        let held = std::mem::take(&mut self.held);
        if self.stream {
            let mut events = Vec::new();
            if self.from.binding == Binding::Grpc {
                if !held.is_empty() && !self.over {
                    events.push(self.event(Err(grpc::invalid_answer(
                        "the agent ended its stream inside a gRPC message",
                    ))));
                } else if let Some(fail) = self.grpc_fail() {
                    events.push(self.event(Err(fail)));
                }
            } else if let Some(output) = self
                .output
                .as_mut()
                .filter(|_| self.from == self.to && !held.is_empty())
            {
                output.relay_event(self.from.binding, &held);
                events.push(held);
            } else if let Some(data) = sse_data(&held) {
                events.push(self.read_event(&data));
            }
            if let Some(output) = &mut self.output {
                if output.bytes.is_empty()
                    && crate::output::Answer::End.write(&mut output.bytes).is_err()
                {
                    output.unread = true;
                }
            }
            return End::Events(events);
        }
        if let Some(output) = self
            .output
            .as_mut()
            .filter(|_| !self.over && self.from == self.to && self.from.binding != Binding::Grpc)
        {
            output.relay_json(self.from.binding, &held);
            let media = self
                .relay_media
                .take()
                .map_or(Cow::Borrowed("application/json"), Cow::Owned);
            output.unread |= !proto::json_media(media.as_bytes());
            return End::Whole {
                status: self.status,
                content_type: media,
                body: held,
            };
        }
        let (status, body) = if self.over {
            self.render(Err(grpc::invalid_answer(
                "the agent answered more than busbar reads",
            )))
        } else {
            self.whole(&held)
        };
        End::Whole {
            status,
            content_type: Cow::Borrowed("application/json"),
            body,
        }
    }

    fn grpc_fail(&self) -> Option<RpcFail> {
        let (code, message) = self.grpc.as_ref()?;
        grpc::status_fail(*code, message)
    }

    /// A whole answer, in the relay form.
    fn whole(&mut self, held: &[u8]) -> (u16, Vec<u8>) {
        if self.from.binding == Binding::Grpc {
            if let Some(fail) = self.grpc_fail() {
                return self.render(Err(fail));
            }
            let message = match grpc::unframe(held, HELD_MAX) {
                Ok(Some((start, end))) if end == held.len() => &held[start..end],
                Ok(_) => {
                    return self.render(Err(grpc::invalid_answer(
                        "the agent's gRPC answer is not one message",
                    )));
                }
                Err(fail) => return self.render(Err(fail)),
            };
            let read = grpc::answer_message(self.op, message);
            return self.render(read.as_ref().map_err(Clone::clone));
        }
        match json::parse(held) {
            Ok(root) => {
                let payload = self.payload(&root, self.status);
                self.render(payload)
            }
            Err(_) if (400..600).contains(&self.status) => self.render(Err(RpcFail::refused(
                self.status,
                "the agent refused the request",
            ))),
            Err(_) => self.render(Err(grpc::invalid_answer(
                "the agent's answer is not one JSON document",
            ))),
        }
    }

    /// One event's data from a JSON agent, as the relay form's event.
    fn read_event(&mut self, data: &[u8]) -> Vec<u8> {
        match json::parse(data) {
            Ok(root) => self.event(self.payload(&root, 200)),
            Err(_) => self.event(Err(grpc::invalid_answer(
                "the agent's event is not one JSON document",
            ))),
        }
    }

    /// What one JSON document from the agent carries: its payload, or the error it states.
    fn payload<'v>(&self, root: &'v Value, status: u16) -> Result<&'v Value, RpcFail> {
        (crate::dialect::codec(self.from)?.payload)(root, status)
    }

    /// One answer in the relay form: its status and body.
    fn render(&mut self, read: Result<&Value, RpcFail>) -> (u16, Vec<u8>) {
        if let Some(output) = &mut self.output {
            match &read {
                Ok(payload) => output.payload(payload),
                Err(fail) => output.state(crate::output::Answer::Error {
                    code: fail.code,
                    message: &fail.message,
                }),
            }
        }
        let id_value = sonic_rs::from_str::<Value>(&self.id).unwrap_or_default();

        let fail = match read {
            Ok(payload) => {
                let body = crate::dialect::codec(self.to).and_then(|codec| {
                    (codec.answer)(self.op, ir::Event::read(self.op, payload), &self.id)
                });
                match body {
                    Ok(body) => return (200, body),
                    Err(fail) => fail,
                }
            }
            Err(fail) => fail,
        };
        let binding = match self.to.binding {
            Binding::Rest => Binding::Rest,
            Binding::JsonRpc | Binding::Grpc => Binding::JsonRpc,
        };
        (
            fail.http,
            proto::error_body(binding, Some(&id_value), &fail),
        )
    }

    /// One event in the relay form: `data: <json>` and a blank line.
    fn event(&mut self, read: Result<&Value, RpcFail>) -> Vec<u8> {
        let (_, body) = self.render(read);
        let mut out = Vec::with_capacity(body.len() + 8);
        out.extend_from_slice(b"data: ");
        out.extend_from_slice(&body);
        out.extend_from_slice(b"\n\n");
        out
    }
}

/// A server-sent event's data: its `data:` lines joined by line breaks; `None` when it has none.
fn sse_data(event: &[u8]) -> Option<Vec<u8>> {
    let mut data: Option<Vec<u8>> = None;
    for line in event.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(part) = line.strip_prefix(b"data:") else {
            continue;
        };
        let part = part.strip_prefix(b" ").unwrap_or(part);
        match data.as_mut() {
            Some(all) => {
                all.push(b'\n');
                all.extend_from_slice(part);
            }
            None => data = Some(part.to_vec()),
        }
    }
    data.filter(|data| !data.iter().all(u8::is_ascii_whitespace))
}

#[cfg(test)]
#[path = "tests/leg_tests.rs"]
mod leg_tests;

#[cfg(test)]
mod ir_mapping_tests {
    use crate::dialect::bytes_of;
    use crate::ir::wire::J;
    use crate::{ir, json};
    use sonic_rs::Value;

    fn message(value: &Value, v1: bool) -> J<'_> {
        ir::write_message(ir::read_message(value), v1)
    }

    #[test]
    fn message_parts_round_trip_across_versions_without_original_bytes() {
        let original = br#"{"messageId":"m","role":"user","parts":[{"kind":"text","text":"hello"},{"kind":"file","file":{"bytes":"aGk=","mimeType":"text/plain","name":"hi.txt"}},{"kind":"file","file":{"uri":"https://example.com/a"}},{"kind":"data","data":{"n":7},"metadata":{"x":true}}]}"#;
        let read = json::parse(original).expect("message");
        let encoded = bytes_of(&message(&read, true)).expect("v1 writer");
        assert_eq!(encoded, br#"{"messageId":"m","role":"ROLE_USER","parts":[{"text":"hello"},{"raw":"aGk=","filename":"hi.txt","mediaType":"text/plain"},{"url":"https://example.com/a"},{"data":{"n":7},"metadata":{"x":true}}]}"#);
        drop(read);
        let read = json::parse(&encoded).expect("v1 message");
        let returned = bytes_of(&message(&read, false)).expect("v03 writer");
        assert_eq!(returned, br#"{"kind":"message","messageId":"m","role":"user","parts":[{"kind":"text","text":"hello"},{"kind":"file","file":{"bytes":"aGk=","mimeType":"text/plain","name":"hi.txt"}},{"kind":"file","file":{"uri":"https://example.com/a"}},{"kind":"data","data":{"n":7},"metadata":{"x":true}}]}"#);
    }

    #[test]
    fn same_version_parts_keep_file_extensions_and_member_order() {
        let original = br#"{"metadata":{"a":1},"file":{"name":"a","vendor":"kept","uri":"https://example.com/a"},"kind":"file"}"#;
        let read = json::parse(original).expect("part");
        let part = ir::read_part(&read);
        assert_eq!(
            bytes_of(&ir::write_part(&part, false)).expect("writer"),
            original
        );
    }

    #[test]
    fn missing_content_and_unknown_roles_keep_existing_mapping() {
        let read = json::parse(br#"{"role":"future-role","parts":[{}, {"kind":"text"}]}"#)
            .expect("message");
        assert_eq!(
            bytes_of(&message(&read, true)).expect("writer"),
            br#"{"role":"future-role","parts":[{},{"text":""}]}"#
        );
        assert_eq!(bytes_of(&message(&read, false)).expect("writer"), br#"{"kind":"message","role":"future-role","parts":[{"kind":"text","text":""},{"kind":"text"}]}"#);
    }
}

#[cfg(test)]
#[path = "task_ir_tests.rs"]
mod task_ir_tests;

/// Read content once at the binding boundary, before rendering it into the caller's dialect.
/// Unknown or ill-typed parts stay explicitly unread rather than disappearing from the projection.
fn output_part(value: &Value) -> crate::output::Part<'_> {
    use crate::output::Part;
    let metadata = |name| value.get(name).and_then(Value::as_str);
    let kind = metadata("kind");
    let file = value.get("file");
    let alternatives = ["text", "data", "raw", "url", "file"]
        .iter()
        .filter(|name| value.get(**name).is_some())
        .count();
    if alternatives != 1 {
        return Part::Unread;
    }

    let media_type = metadata("mediaType")
        .or_else(|| file.and_then(|f| f.get("mimeType")).and_then(Value::as_str));
    let name =
        metadata("filename").or_else(|| file.and_then(|f| f.get("name")).and_then(Value::as_str));
    match kind {
        Some("text") | None if value.get("text").is_some() => match metadata("text") {
            Some(text) => Part::Text { text },
            None => Part::Unread,
        },
        Some("data") | None if value.get("data").is_some() => Part::Data {
            value: &value["data"],
        },
        Some("file") | None => {
            let bytes = metadata("raw")
                .or_else(|| file.and_then(|f| f.get("bytes")).and_then(Value::as_str));
            let uri =
                metadata("url").or_else(|| file.and_then(|f| f.get("uri")).and_then(Value::as_str));
            match (bytes, uri) {
                (Some(bytes), None) => Part::FileInline {
                    bytes,
                    media_type,
                    name,
                },
                (None, Some(uri)) => Part::FileReference {
                    uri,
                    media_type,
                    name,
                },
                _ => Part::Unread,
            }
        }
        _ => Part::Unread,
    }
}

fn output_parts(value: &Value) -> Vec<crate::output::Part<'_>> {
    use crate::output::Part;
    let Some(parts) = value.get("parts").and_then(Value::as_array) else {
        return vec![Part::Unread];
    };
    let mut facts = Vec::with_capacity(parts.len());
    for value in parts {
        let part = output_part(value);
        if matches!(part, Part::Unread) {
            // A malformed oneof can still contain text/data sent on the unchanged leg.
            if let Some(text) = value.get("text").and_then(Value::as_str) {
                facts.push(Part::Text { text });
            }
            if let Some(data) = value.get("data") {
                facts.push(Part::Data { value: data });
            }
        }
        facts.push(part);
    }
    facts
}

fn output_message(value: &Value) -> crate::output::Message<'_> {
    crate::output::Message {
        parts: output_parts(value),
    }
}

fn output_artifact(value: &Value) -> crate::output::Artifact<'_> {
    crate::output::Artifact {
        name: value.get("name").and_then(Value::as_str),
        description: value.get("description").and_then(Value::as_str),
        parts: output_parts(value),
    }
}

/// Protocol control fields have no content projection. Everything outside the fields
/// understood at this level (including extension metadata) must be declared unread.
/// An object's members in their order; nothing for any other value.
fn members(value: &Value) -> impl Iterator<Item = (&str, &Value)> {
    value
        .as_object()
        .into_iter()
        .flat_map(|object| object.iter())
}

fn extra(value: &Value, known: &[&str]) -> bool {
    !value.is_object() || members(value).any(|(name, _)| !known.contains(&name))
}

fn unread_parts(value: &Value) -> bool {
    value
        .get("parts")
        .and_then(Value::as_array)
        .is_some_and(|parts| {
            parts.iter().any(|p| {
                extra(
                    p,
                    &[
                        "kind",
                        "text",
                        "data",
                        "raw",
                        "url",
                        "file",
                        "filename",
                        "mediaType",
                    ],
                ) || p.get("kind").is_some_and(|k| k.as_str().is_none())
                    || (p.get("text").is_some() || p.get("data").is_some())
                        && (p.get("filename").is_some() || p.get("mediaType").is_some())
            })
        })
}

fn unread_message(value: &Value) -> bool {
    extra(
        value,
        &[
            "kind",
            "messageId",
            "contextId",
            "taskId",
            "referenceTaskIds",
            "role",
            "parts",
        ],
    ) || unread_parts(value)
}

fn unread_artifact(value: &Value) -> bool {
    extra(value, &["artifactId", "name", "description", "parts"])
        || ["name", "description"]
            .iter()
            .any(|name| value.get(*name).is_some_and(|v| v.as_str().is_none()))
        || unread_parts(value)
}

fn unread_fields(kind: Payload, value: &Value) -> bool {
    let status = || {
        value.get("status").is_some_and(|s| {
            extra(s, &["state", "message", "timestamp"])
                || s.get("state")
                    .as_str()
                    .and_then(crate::task::state_word)
                    .is_none()
                || s.get("message").is_some_and(unread_message)
        })
    };
    match kind {
        Payload::Message => unread_message(value),
        Payload::Task => {
            extra(
                value,
                &["kind", "id", "contextId", "status", "history", "artifacts"],
            ) || value.get("status").is_none()
                || ["history", "artifacts"]
                    .iter()
                    .any(|name| value.get(*name).is_some_and(|v| !v.is_array()))
                || status()
                || value
                    .get("history")
                    .and_then(Value::as_array)
                    .is_some_and(|v| v.iter().any(unread_message))
                || value
                    .get("artifacts")
                    .and_then(Value::as_array)
                    .is_some_and(|v| v.iter().any(unread_artifact))
        }
        Payload::StatusUpdate => {
            extra(value, &["kind", "taskId", "contextId", "status", "final"])
                || value.get("status").is_none()
                || status()
        }
        Payload::ArtifactUpdate => {
            extra(
                value,
                &[
                    "kind",
                    "taskId",
                    "contextId",
                    "artifact",
                    "append",
                    "lastChunk",
                ],
            ) || value.get("artifact").is_some_and(unread_artifact)
        }
    }
}

/// Both versions' envelopes converge here; the output serializer only sees semantic IR.
fn output_answer(kind: Payload, value: &Value) -> crate::output::Answer<'_> {
    use crate::output::Answer;
    let status = value.get("status");
    let message = status.and_then(|s| s.get("message")).map(output_message);
    let state = status
        .and_then(|s| s.get("state"))
        .and_then(Value::as_str)
        .and_then(crate::task::state_word);
    match kind {
        Payload::Message => Answer::Message {
            message: output_message(value),
        },
        Payload::Task => Answer::Task {
            state,
            message,
            history: value
                .get("history")
                .and_then(Value::as_array)
                .into_iter()
                .flat_map(|a| a.iter())
                .map(output_message)
                .collect(),
            artifacts: value
                .get("artifacts")
                .and_then(Value::as_array)
                .into_iter()
                .flat_map(|a| a.iter())
                .map(output_artifact)
                .collect(),
        },
        Payload::StatusUpdate => Answer::Status { state, message },
        Payload::ArtifactUpdate => match value.get("artifact") {
            Some(artifact) => Answer::Artifact {
                artifact: output_artifact(artifact),
                append: value.get("append").as_bool().unwrap_or(false),
                last_chunk: value.get("lastChunk").as_bool().unwrap_or(false),
            },
            None => Answer::Unread,
        },
    }
}
