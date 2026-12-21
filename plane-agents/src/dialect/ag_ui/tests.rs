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
