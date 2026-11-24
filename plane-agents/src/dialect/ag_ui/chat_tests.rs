// SPDX-License-Identifier: Apache-2.0
use super::chat::{to_run_input, Transcoder};
use super::stream::{RunSubmission, StreamError};

const INPUT: &[u8] = include_bytes!("fixtures/run.json");
const EVENTS: &[u8] = include_bytes!("fixtures/events.sse");
// A Vercel AI SDK useChat submission (UIMessage parts) and the same one carrying a file part.
const USE_CHAT: &[u8] = include_bytes!("fixtures/use-chat.json");
const USE_CHAT_FILE: &[u8] = include_bytes!("fixtures/use-chat-file.json");
const STARTED: &[u8] =
    b"data: {\"type\":\"RUN_STARTED\",\"threadId\":\"thread-1\",\"runId\":\"run-1\"}\n\n";

/// Feed a raw wire frame as `RunStream` would: its data lines joined and decoded once.
fn feed(chat: &mut Transcoder, wire: &[u8]) -> Vec<u8> {
    let data: Vec<&str> = std::str::from_utf8(wire)
        .unwrap()
        .lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .map(|value| value.strip_prefix(' ').unwrap_or(value))
        .collect();
    let mut out = Vec::new();
    if !data.is_empty() {
        let event: agui_sdk::Event = serde_json::from_str(&data.join("\n")).unwrap();
        chat.push_event(&event, &mut out);
    }
    out
}

#[test]
fn to_run_input_avoids_dom_parsing() {
    let before = crate::json::PARSES.with(std::cell::Cell::get);
    let wire = to_run_input(USE_CHAT, "run-1").expect("text-only useChat body");
    let after = crate::json::PARSES.with(std::cell::Cell::get);
    assert_eq!(
        after - before,
        0,
        "to_run_input must read useChat submissions without building a DOM Value tree"
    );
    assert!(!wire.is_empty());
}

#[test]
fn a_use_chat_submission_becomes_a_run_input() {
    let wire = to_run_input(USE_CHAT, "run-1").expect("text-only useChat body");
    let input: serde_json::Value = serde_json::from_slice(&wire).unwrap();
    assert_eq!(input["threadId"], "chat-1");
    assert_eq!(input["runId"], "run-1");
    let messages = input["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0]["id"], "m1");
    assert_eq!(messages[0]["role"], "user");
    assert_eq!(messages[0]["content"], "Hello");
    for key in ["tools", "context"] {
        assert_eq!(input[key], serde_json::json!([]));
    }
    for key in ["state", "forwardedProps"] {
        assert_eq!(input[key], serde_json::json!({}));
    }
    let submission = RunSubmission::parse(&wire).expect("a valid RunAgentInput");
    assert_eq!(submission.messages(), 1);
}

#[test]
fn a_use_chat_file_part_is_refused() {
    assert_eq!(
        to_run_input(USE_CHAT_FILE, "run-1").err(),
        Some(StreamError::InvalidRequest)
    );
}

#[test]
fn malformed_use_chat_bodies_are_refused() {
    for body in [
        br#"{"messages":[{"id":"m1","role":"user","parts":[{"type":"text","text":"Hi"}]}]}"#
            .as_slice(),
        br#"{"id":"chat-1"}"#,
        br#"{"id":"chat-1","messages":{}}"#,
        br#"{"id":"chat-1","messages":[{"role":"user","parts":[{"type":"text","text":"Hi"}]}]}"#,
        br#"{"id":"chat-1","messages":[{"id":"m1","role":"tool","parts":[{"type":"text","text":"Hi"}]}]}"#,
        br#"{"id":"chat-1","messages":[{"id":"m1","role":"user","parts":[{"type":"reasoning","text":"Hi"}]}]}"#,
        br#"{"id":"chat-1","messages":[{"id":"m1","role":"user","parts":[{"type":"text"}]}]}"#,
        br#"{"id":"chat-1","id":"chat-2","messages":[]}"#,
        br#"{"id":"chat 1","messages":[]}"#,
        br#"{"id":"","messages":[]}"#,
        b"not json",
    ] {
        assert_eq!(
            to_run_input(body, "run-1").err(),
            Some(StreamError::InvalidRequest),
            "{}",
            String::from_utf8_lossy(body)
        );
    }
    let long = format!(r#"{{"id":"{}","messages":[]}}"#, "a".repeat(257));
    assert!(to_run_input(long.as_bytes(), "run-1").is_err());
}

#[test]
fn text_parts_join_and_every_chat_role_is_kept() {
    let body = br#"{"id":"chat-1","messages":[{"id":"s","role":"system","parts":[{"type":"text","text":"Be brief."}]},{"id":"u","role":"user","parts":[{"type":"text","text":"Hel"},{"type":"text","text":"lo"}]},{"id":"a","role":"assistant","parts":[{"type":"text","text":"Hi"}]}]}"#;
    let wire = to_run_input(body, "run-1").unwrap();
    let input: serde_json::Value = serde_json::from_slice(&wire).unwrap();
    let roles: Vec<_> = input["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| (m["role"].as_str().unwrap(), m["content"].as_str().unwrap()))
        .collect();
    assert_eq!(
        roles,
        [
            ("system", "Be brief."),
            ("user", "Hello"),
            ("assistant", "Hi")
        ]
    );
    assert_eq!(RunSubmission::parse(&wire).unwrap().messages(), 3);
}

#[test]
fn ag_ui_text_events_become_ui_message_stream_chunks() {
    let mut stream = RunSubmission::parse(INPUT).unwrap().into_stream();
    let mut chat = Transcoder::new("run-1");
    let mut out = Vec::new();
    for byte in EVENTS.chunks(1) {
        stream
            .push(byte, |frame| {
                chat.push_events(frame.events, &mut out);
                Ok(())
            })
            .unwrap();
    }
    stream
        .finish(|frame| {
            chat.push_events(frame.events, &mut out);
            Ok(())
        })
        .unwrap();
    out.extend(chat.finish());
    // The replayed earlier run, the comment and the unknown event reach no chunk.
    assert_eq!(
        std::str::from_utf8(&out).unwrap(),
        concat!(
            "data: {\"type\":\"start\"}\n\n",
            "data: {\"type\":\"text-start\",\"id\":\"assistant-1\"}\n\n",
            "data: {\"type\":\"text-delta\",\"id\":\"assistant-1\",\"delta\":\"Hello\"}\n\n",
            "data: {\"type\":\"text-end\",\"id\":\"assistant-1\"}\n\n",
            "data: {\"type\":\"finish\"}\n\n",
            "data: [DONE]\n\n",
        )
    );
}

#[test]
fn reasoning_events_become_reasoning_chunks() {
    let mut chat = Transcoder::new("run-1");
    let mut out = feed(&mut chat, STARTED);
    for frame in [
        b"data: {\"type\":\"REASONING_MESSAGE_START\",\"messageId\":\"r1\",\"role\":\"reasoning\"}\n\n"
            .as_slice(),
        b"data: {\"type\":\"REASONING_MESSAGE_CONTENT\",\"messageId\":\"r1\",\"delta\":\"Think\"}\n\n",
        b"data: {\"type\":\"REASONING_MESSAGE_END\",\"messageId\":\"r1\"}\n\n",
    ] {
        out.extend(feed(&mut chat, frame));
    }
    assert_eq!(
        std::str::from_utf8(&out).unwrap(),
        concat!(
            "data: {\"type\":\"start\"}\n\n",
            "data: {\"type\":\"reasoning-start\",\"id\":\"r1\"}\n\n",
            "data: {\"type\":\"reasoning-delta\",\"id\":\"r1\",\"delta\":\"Think\"}\n\n",
            "data: {\"type\":\"reasoning-end\",\"id\":\"r1\"}\n\n",
        )
    );
}

#[test]
fn a_run_error_becomes_a_fixed_error_chunk() {
    const FIXED: &[u8] = b"data: {\"type\":\"error\",\"errorText\":\"agent run failed\"}\n\n";
    let provider = b"data: {\"type\":\"RUN_ERROR\",\"message\":\"private error text\"}\n\n";
    let mut stream = RunSubmission::parse(INPUT).unwrap().into_stream();
    let mut chat = Transcoder::new("run-1");
    stream
        .push(STARTED, |frame| {
            let mut ignored = Vec::new();
            chat.push_events(frame.events, &mut ignored);
            Ok(())
        })
        .unwrap();
    let mut out = Vec::new();
    stream
        .push(provider, |frame| {
            chat.push_events(frame.events, &mut out);
            Ok(())
        })
        .unwrap();
    assert_eq!(out, FIXED);
    assert_eq!(chat.finish(), b"data: [DONE]\n\n");
    assert!(feed(&mut chat, STARTED).is_empty());
    assert!(chat.finish().is_empty());

    // Even an uncleaned provider frame yields only the fixed text.
    let mut chat = Transcoder::new("run-1");
    feed(&mut chat, STARTED);
    assert_eq!(feed(&mut chat, provider), FIXED);
}

#[test]
fn an_unterminated_run_ends_with_the_fixed_error() {
    let mut chat = Transcoder::new("run-1");
    feed(&mut chat, STARTED);
    assert_eq!(
        chat.finish(),
        b"data: {\"type\":\"error\",\"errorText\":\"agent run failed\"}\n\ndata: [DONE]\n\n"
    );
}

#[test]
fn a_multi_line_frame_is_parsed_once_and_transcodes_like_its_single_line_form() {
    let multi = b": keep-alive\nevent: message\ndata: {\"type\":\"TEXT_MESSAGE_CONTENT\",\ndata: \"messageId\":\"assistant-1\",\ndata: \"delta\":\"Hello\"}\n\n";
    let single = b"data: {\"type\":\"TEXT_MESSAGE_CONTENT\",\"messageId\":\"assistant-1\",\"delta\":\"Hello\"}\n\n";
    let opened = b"data: {\"type\":\"TEXT_MESSAGE_START\",\"messageId\":\"assistant-1\",\"role\":\"assistant\"}\n\n";
    let mut stream = RunSubmission::parse(INPUT).unwrap().into_stream();
    let mut chat = Transcoder::new("run-1");
    let mut out = Vec::new();
    let mut events = 0;
    for bytes in [STARTED, opened.as_slice(), multi.as_slice()] {
        stream
            .push(bytes, |frame| {
                events += usize::from(!frame.events.is_empty());
                chat.push_events(frame.events, &mut out);
                Ok(())
            })
            .unwrap();
    }
    assert_eq!(events, 3);
    let mut reference = Transcoder::new("run-1");
    let mut expected = feed(&mut reference, STARTED);
    expected.extend(feed(&mut reference, opened));
    expected.extend(feed(&mut reference, single));
    assert_eq!(out, expected);
    assert!(std::str::from_utf8(&out).unwrap().ends_with(
        "data: {\"type\":\"text-delta\",\"id\":\"assistant-1\",\"delta\":\"Hello\"}\n\n"
    ));
}

#[test]
fn to_run_input_handles_escaped_keys_and_rejects_duplicate_keys() {
    let escaped = br#"{"\u0069d":"th-1","messages":[{"\u0069d":"m1","role":"user","parts":[{"type":"text","text":"a\"b"}]}]}"#;
    let wire = to_run_input(escaped, "run-9").expect("escaped keys");
    let parsed: serde_json::Value = serde_json::from_slice(&wire).unwrap();
    assert_eq!(parsed["threadId"], "th-1");
    assert_eq!(parsed["messages"][0]["content"], "a\"b");

    for bad in [
        br#"{"id":"a","id":"b","messages":[]}"#.as_slice(),
        br#"{"id":"a","messages":[],"messages":[]}"#,
        br#"{"id":"a","messages":[{"id":"m1","role":"user","role":"user","parts":[]}]}"#,
        br#"{"id":"a","messages":[{"id":"m1","role":"user","parts":[{"type":"text","text":"x","text":"y"}]}]}"#,
        br#"[]"#,
    ] {
        assert_eq!(
            to_run_input(bad, "run-9").err(),
            Some(StreamError::InvalidRequest),
            "{}",
            String::from_utf8_lossy(bad)
        );
    }
}

#[test]
fn reasoning_comes_back_on_assistant_messages_and_is_left_out() {
    let body = |role: &str| {
        format!(
            r#"{{"id":"chat-1","messages":[{{"id":"u","role":"user","parts":[{{"type":"text","text":"Hello"}}]}},{{"id":"a","role":"{role}","parts":[{{"type":"reasoning","text":"thinking"}},{{"type":"text","text":"Hi"}}]}}]}}"#
        )
    };
    let wire = to_run_input(body("assistant").as_bytes(), "run-1").expect("the next turn");
    let input: serde_json::Value = serde_json::from_slice(&wire).unwrap();
    assert_eq!(input["messages"][1]["content"], "Hi");
    assert!(!std::str::from_utf8(&wire).unwrap().contains("thinking"));
    for role in ["user", "system"] {
        assert_eq!(
            to_run_input(body(role).as_bytes(), "run-1"),
            Err(StreamError::InvalidRequest),
            "{role}"
        );
    }
}
