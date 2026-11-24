// SPDX-License-Identifier: Apache-2.0
use super::stream::{RunSubmission, StreamError};

const INPUT: &[u8] = include_bytes!("fixtures/run.json");
// RunStarted, TextMessageStart/Content/End and RunFinished from the AG-UI event
// schema at https://docs.ag-ui.com/concepts/events, with a replay and an extension.
const EVENTS: &[u8] = include_bytes!("fixtures/events.sse");

#[test]
fn fragmented_frames_render_exactly_and_project_before_delivery() {
    let input = RunSubmission::parse(INPUT).expect("run input");
    assert_eq!(input.render(), INPUT);
    assert_eq!((input.messages(), input.parts()), (1, 1));
    let mut stream = input.into_stream();
    let mut rendered = Vec::new();
    let mut saw_text = false;
    let mut saw_unknown = false;
    for byte in EVENTS.chunks(1) {
        stream
            .push(byte, |frame| {
                let output = std::str::from_utf8(frame.output).expect("output JSON");
                saw_text |= output.contains(r#""text":"Hello""#) && !frame.unread;
                saw_unknown |= frame.unread && frame.wire.windows(12).any(|w| w == b"FUTURE_EVENT");
                rendered.extend_from_slice(frame.wire);
                Ok(())
            })
            .expect("valid frame");
    }
    stream
        .finish(|_| panic!("all frames dispatched"))
        .expect("requested run complete");
    assert_eq!(rendered, EVENTS);
    assert!(saw_text && saw_unknown);
}

#[test]
fn a_valid_replay_alone_does_not_complete_the_requested_run() {
    let mut stream = RunSubmission::parse(INPUT).unwrap().into_stream();
    let replay = EVENTS
        .split(|&b| b == b'\n')
        .take(4)
        .collect::<Vec<_>>()
        .join(&b'\n');
    stream.push(&replay, |_| Ok(())).unwrap();
    stream.push(b"\n", |_| Ok(())).unwrap();
    assert!(stream.finish(|_| Ok(())).is_err());
}

#[test]
fn invalid_events_never_reach_the_gate() {
    for data in [
        b"data: {\"type\":\"RUN_STARTED\",\"threadId\":\"other\",\"runId\":\"run-1\"}\n\n"
            .as_slice(),
        b"data: {\"type\":\"RUN_STARTED\",\"threadId\":true}\n\n",
        b"data: \xff\n\n",
    ] {
        let mut stream = RunSubmission::parse(INPUT).unwrap().into_stream();
        assert!(stream
            .push(data, |_| panic!("invalid event released"))
            .is_err());
        assert!(stream
            .push(EVENTS, |_| panic!("spent stream released a frame"))
            .is_err());
    }
}

#[test]
fn a_gate_refusal_stops_the_current_piece() {
    let mut stream = RunSubmission::parse(INPUT).unwrap().into_stream();
    let mut count = 0;
    let verdict = stream.push(EVENTS, |_| {
        count += 1;
        Err(StreamError::Withheld)
    });
    assert_eq!(verdict, Err(StreamError::Withheld));
    assert_eq!(count, 1);
}

#[test]
fn multiline_crlf_and_final_bare_cr_keep_the_original_bytes() {
    let wire = b"\xef\xbb\xbfdata: {\"type\":\"RUN_STARTED\",\r\ndata: \"threadId\":\"thread-1\",\"runId\":\"run-1\"}\r\n\r\ndata: {\"type\":\"RUN_FINISHED\",\"threadId\":\"thread-1\",\"runId\":\"run-1\"}\r\r";
    let mut stream = RunSubmission::parse(INPUT).unwrap().into_stream();
    let mut rendered = Vec::new();
    for chunk in wire.chunks(1) {
        stream
            .push(chunk, |frame| {
                rendered.extend_from_slice(frame.wire);
                Ok(())
            })
            .unwrap();
    }
    stream
        .finish(|frame| {
            rendered.extend_from_slice(frame.wire);
            Ok(())
        })
        .unwrap();
    assert_eq!(rendered, wire);
}

#[test]
fn provider_errors_are_sanitized_before_the_client_or_output_projection() {
    let mut stream = RunSubmission::parse(INPUT).unwrap().into_stream();
    stream
        .push(
            b"data: {\"type\":\"RUN_STARTED\",\"threadId\":\"thread-1\",\"runId\":\"run-1\"}\n\n",
            |_| Ok(()),
        )
        .unwrap();
    stream
        .push(
            b"data: {\"type\":\"RUN_ERROR\",\"message\":\"private error text\"}\n\n",
            |frame| {
                for bytes in [frame.wire, frame.output] {
                    let text = std::str::from_utf8(bytes).unwrap();
                    assert!(text.contains("agent run failed"));
                    assert!(!text.contains("private"));
                }
                Ok(())
            },
        )
        .unwrap();
    stream.finish(|_| panic!("unexpected frame")).unwrap();
}

/// An open chunk lane makes the verifier end the message ahead of the error, so the frame holds two events.
#[test]
fn provider_errors_are_sanitized_while_a_chunked_message_is_open() {
    let started: &[u8] =
        b"data: {\"type\":\"RUN_STARTED\",\"threadId\":\"thread-1\",\"runId\":\"run-1\"}\n\n";
    let run: &[&[u8]] = &[
        started,
        b"data: {\"type\":\"TEXT_MESSAGE_CHUNK\",\"messageId\":\"chunk-1\",\"delta\":\"hi\"}\n\n",
    ];
    let subagent: &[&[u8]] = &[
        started,
        b"data: {\"type\":\"SUBAGENT_STARTED\",\"subagentRunId\":\"sub-1\",\"name\":\"helper\"}\n\n",
        b"data: {\"type\":\"TEXT_MESSAGE_CHUNK\",\"messageId\":\"chunk-1\",\"delta\":\"hi\",\"subagentRunId\":\"sub-1\"}\n\n",
    ];
    let cases: [(&[&[u8]], &[u8]); 2] = [
        (
            run,
            b"data: {\"type\":\"RUN_ERROR\",\"message\":\"private error text\"}\n\n",
        ),
        (
            subagent,
            b"data: {\"type\":\"SUBAGENT_ERROR\",\"subagentRunId\":\"sub-1\",\"message\":\"private error text\"}\n\n",
        ),
    ];
    for (before, error) in cases {
        let mut stream = RunSubmission::parse(INPUT).unwrap().into_stream();
        for event in before {
            stream.push(event, |_| Ok(())).expect("a valid event");
        }
        let mut released = 0;
        stream
            .push(error, |frame| {
                released += 1;
                for bytes in [frame.wire, frame.output] {
                    let text = std::str::from_utf8(bytes).unwrap();
                    assert!(!text.contains("private"), "{text}");
                }
                Ok(())
            })
            .expect("a valid error event");
        assert!(released > 0, "the caller still learns of the failure");
    }
}

#[test]
fn a_partial_oversize_frame_is_refused_before_release() {
    let mut stream = RunSubmission::parse(INPUT).unwrap().into_stream();
    assert_eq!(
        stream.push(&vec![b'x'; 512 * 1024 + 1], |_| panic!(
            "oversize frame released"
        )),
        Err(StreamError::Oversize)
    );
}

#[test]
fn run_input_preserves_extension_bytes_and_projects_typed_messages() {
    let original = br#"{"threadId":"t","runId":"r","messages":[{"id":"m","role":"user","content":"hello"}],"future":{"sequence":1},"forwardedProps":{"scope":"opaque"}}"#;
    let input = RunSubmission::parse(original).unwrap();
    assert_eq!(input.render(), original);
    assert_eq!(input.tools(), 0);
    let conversation: serde_json::Value =
        serde_json::from_slice(&input.conversation().unwrap()).unwrap();
    assert_eq!(conversation["messages"][0]["content"], "hello");
    assert!(RunSubmission::parse(
        br#"{"threadId":"t","runId":"r","messages":[],"protocolVersion":"2.0"}"#
    )
    .is_err());
}

#[test]
fn run_submission_parse_avoids_dom_parsing() {
    let before = crate::json::PARSES.with(std::cell::Cell::get);
    let input = RunSubmission::parse(INPUT).expect("run input");
    let after = crate::json::PARSES.with(std::cell::Cell::get);
    assert_eq!(
        after - before,
        0,
        "RunSubmission::parse must count wire messages without a secondary DOM parse"
    );
    assert_eq!(input.messages(), 1);
}

#[test]
fn stream_events_are_decoded_once_without_secondary_dom_parse() {
    let input = RunSubmission::parse(INPUT).expect("run input");
    let mut stream = input.into_stream();
    let before = crate::json::PARSES.with(std::cell::Cell::get);
    stream.push(EVENTS, |_| Ok(())).expect("valid stream");
    stream.finish(|_| Ok(())).expect("complete stream");
    let after = crate::json::PARSES.with(std::cell::Cell::get);
    assert_eq!(
        after - before,
        0,
        "RunStream must share the validated AG-UI event instead of re-parsing each SSE frame with json::parse"
    );
}

#[test]
fn top_level_keys_and_compact_json_match_dom_oracle() {
    use super::stream::{compact_json_into, top_level_keys_allowed};

    let keys: &[&str] = &["messageId", "delta"];
    let cases = [
        br#"{"type":"TEXT_MESSAGE_CONTENT","messageId":"m1","delta":"hi"}"#.as_slice(),
        b"{\n  \"type\" : \"TEXT_MESSAGE_CONTENT\",\r\n  \"messageId\" : \"m1\",\n  \"delta\" : \"a, } { \\\"b\\\"\"\n}",
        br#"{"type":"TEXT_MESSAGE_CONTENT","message\u0049d":"m1","delta":"hi","timestamp":123}"#,
        br#"{"type":"TEXT_MESSAGE_CONTENT","messageId":"m1","delta":"hi","extra":{"nested":"x,y}"}}"#,
        br#"{"type":"TEXT_MESSAGE_CONTENT","messageId":"m1","delta":"hi","metadata":{"a":[1,2,3]}}"#,
        br#"{}"#,
    ];
    for raw in cases {
        let dom = crate::json::parse(raw).expect("valid JSON");
        let dom_complete = dom.as_object().is_some_and(|fields| {
            fields
                .iter()
                .all(|(k, _)| matches!(k, "type" | "timestamp") || keys.contains(&k))
        });
        assert_eq!(
            top_level_keys_allowed(raw, keys),
            dom_complete,
            "{}",
            String::from_utf8_lossy(raw)
        );
        let mut compacted = Vec::new();
        compact_json_into(raw, &mut compacted);
        assert!(!compacted.contains(&b'\n') && !compacted.contains(&b'\r'));
        assert_eq!(compacted, crate::json::to_vec(&dom).unwrap());
        assert_eq!(crate::json::parse(&compacted).unwrap(), dom);
    }
}

#[test]
fn subagent_errors_are_sanitized_preserving_subagent_id() {
    let mut stream = RunSubmission::parse(INPUT).unwrap().into_stream();
    stream
        .push(
            b"data: {\"type\":\"RUN_STARTED\",\"threadId\":\"thread-1\",\"runId\":\"run-1\"}\n\n",
            |_| Ok(()),
        )
        .unwrap();
    stream
        .push(
            b"data: {\"type\":\"SUBAGENT_STARTED\",\"subagentRunId\":\"sub-1\",\"name\":\"helper\"}\n\n",
            |_| Ok(()),
        )
        .unwrap();
    let mut saw = false;
    stream
        .push(
            b"data: {\"type\":\"SUBAGENT_ERROR\",\"subagentRunId\":\"sub-1\",\"message\":\"secret details\"}\n\n",
            |frame| {
                saw = true;
                let wire = std::str::from_utf8(frame.wire).unwrap();
                let output = std::str::from_utf8(frame.output).unwrap();
                assert_eq!(
                    wire,
                    "data: {\"type\":\"SUBAGENT_ERROR\",\"subagentRunId\":\"sub-1\",\"message\":\"subagent failed\"}\n\n"
                );
                assert!(output.contains("subagent failed"));
                assert!(!output.contains("secret"));
                assert!(frame.unread);
                Ok(())
            },
        )
        .unwrap();
    assert!(saw);
}

/// The conversation a hook is lent for a run whose body also holds `more`, and whether it is told that is everything.
fn lent(more: &str) -> (serde_json::Value, bool) {
    let body = format!(
        r#"{{"threadId":"t","runId":"r","messages":[{{"id":"m","role":"user","content":"hi"}}]{more}}}"#
    );
    let run = RunSubmission::parse(body.as_bytes()).expect(more);
    assert_eq!(run.render(), body.as_bytes());
    let conversation = serde_json::from_slice(&run.conversation().expect("lent")).expect("JSON");
    (conversation, run.text_complete())
}

#[test]
fn every_member_that_carries_text_is_lent_to_the_request_hook() {
    for (name, value) in [
        ("context", r#"[{"description":"notes","value":"SSN 123"}]"#),
        ("state", r#"{"note":"SSN 123"}"#),
        ("forwardedProps", r#"{"note":["SSN 123"]}"#),
        (
            "tools",
            r#"[{"name":"t","description":"SSN 123","parameters":{}}]"#,
        ),
    ] {
        let (conversation, complete) = lent(&format!(r#","{name}":{value}"#));
        let expected: serde_json::Value = serde_json::from_str(value).expect("JSON");
        assert_eq!(conversation[name], expected);
        assert_eq!(conversation["messages"][0]["content"], "hi");
        assert!(complete, "{name}");
    }
    let (conversation, complete) =
        lent(r#","context":[ ],"state":{ },"tools":[],"forwardedProps":{}"#);
    assert_eq!(conversation.as_object().expect("an object").len(), 1);
    assert!(complete);
}

#[test]
fn a_body_holding_more_than_was_lent_is_not_called_complete() {
    for more in [
        r#","future":{"note":"SSN 123"}"#,
        r#","parentRunId":"SSN 123""#,
    ] {
        assert!(!lent(more).1, "{more}");
    }
    assert!(lent(r#","parentRunId":"run-0","protocolVersion":"1.0""#).1);
    let body = br#"{"threadId":"t","runId":"r","messages":[{"id":"m","role":"user","content":"hi","note":"SSN 123"}]}"#;
    let run = RunSubmission::parse(body).expect("an extension field");
    assert!(!run.text_complete(), "the typed message dropped a field");
}

#[test]
fn a_message_or_part_the_plane_does_not_know_refuses_the_run() {
    for messages in [
        r#"{"id":"m","role":"oracle","content":"blocked"}"#,
        r#"{"id":"m","role":"user","content":"hi"},{"id":"n","role":"oracle","content":"blocked"}"#,
        r#"{"id":"m","role":"user","content":[{"type":"text","text":"hi"},{"type":"note","text":"blocked"}]}"#,
    ] {
        let body = format!(r#"{{"threadId":"t","runId":"r","messages":[{messages}]}}"#);
        assert_eq!(
            RunSubmission::parse(body.as_bytes()).err(),
            Some(StreamError::InvalidRequest),
            "{messages}"
        );
    }
}

#[test]
fn a_repeated_member_anywhere_refuses_the_run() {
    const HI: &str = r#"[{"id":"m","role":"user","content":"hi"}]"#;
    for body in [
        format!(r#"{{"threadId":"t","runId":"r","messages":{HI},"messages":{HI}}}"#),
        format!(r#"{{"threadId":"t","runId":"r","messages":{HI},"state":{{"a":1,"\u0061":2}}}}"#),
        r#"{"threadId":"t","runId":"r","messages":[{"id":"m","role":"user","content":"a","content":"b"}]}"#.to_owned(),
    ] {
        assert!(RunSubmission::parse(body.as_bytes()).is_err(), "{body}");
    }
}

#[test]
fn blank_lines_after_the_last_event_do_not_unfinish_the_run() {
    for trailing in ["\n", "\r\n", "\r", "\n\r\n"] {
        let mut stream = RunSubmission::parse(INPUT).unwrap().into_stream();
        stream.push(EVENTS, |_| Ok(())).expect("valid events");
        stream
            .push(trailing.as_bytes(), |_| Ok(()))
            .expect("blank lines");
        assert_eq!(stream.finish(|_| Ok(())), Ok(()), "{trailing:?}");
    }
    let mut stream = RunSubmission::parse(INPUT).unwrap().into_stream();
    stream.push(EVENTS, |_| Ok(())).expect("valid events");
    stream.push(b"data: {", |_| Ok(())).expect("held");
    assert_eq!(stream.finish(|_| Ok(())), Err(StreamError::Incomplete));
}

#[test]
fn a_run_no_hook_reads_is_not_projected() {
    let mut stream = RunSubmission::parse(INPUT)
        .unwrap()
        .into_stream()
        .unprojected();
    let mut wire = Vec::new();
    stream
        .push(EVENTS, |frame| {
            wire.extend_from_slice(frame.wire);
            if !frame.events.is_empty() {
                assert!(frame.output.is_empty());
            }
            Ok(())
        })
        .expect("valid events");
    assert_eq!(wire, EVENTS);
}

#[test]
fn one_relayed_run_holds_a_bounded_state() {
    let entries = vec!["0"; 50_001].join(",");
    let snapshot =
        format!("data: {{\"type\":\"STATE_SNAPSHOT\",\"snapshot\":{{\"a\":[{entries}]}}}}\n\n");
    let mut stream = RunSubmission::parse(INPUT).unwrap().into_stream();
    stream
        .push(
            b"data: {\"type\":\"RUN_STARTED\",\"threadId\":\"thread-1\",\"runId\":\"run-1\"}\n\n",
            |_| Ok(()),
        )
        .expect("started");
    assert!(stream.push(snapshot.as_bytes(), |_| Ok(())).is_err());
}

#[test]
fn many_long_escaped_keys_are_put_in_order_once_decoded() {
    use super::stream::compact_json_into;
    let key = |n: usize| format!("{}\\u00{:02x}", "k".repeat(4096), 0x7A - (n % 26));
    let members: Vec<String> = (0..26).map(|n| format!("\"{}\":{n}", key(n))).collect();
    let raw = format!("{{{}}}", members.join(" , "));
    let mut compacted = Vec::new();
    compact_json_into(raw.as_bytes(), &mut compacted);
    let dom = crate::json::parse(raw.as_bytes()).expect("JSON");
    assert_eq!(compacted, crate::json::to_vec(&dom).unwrap());
}
