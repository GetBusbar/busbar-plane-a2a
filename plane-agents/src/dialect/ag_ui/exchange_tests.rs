// SPDX-License-Identifier: Apache-2.0
use super::BrowserLine;
use crate::sunk::Sunk as Reply;
use crate::{RunExchange, RunSubmission, CLASS_REQUEST_BYTES, CLASS_RESPONSE_BYTES};
use busbar_plugin_sdk::plane::{self, tag};
use busbar_plugin_sdk::records::{tag as generic, Records, U32Rec, Writer};

#[test]
fn a_governed_piece_returns_one_projection_alongside_its_client_bytes() {
    let input = RunSubmission::parse(include_bytes!("fixtures/run.json")).unwrap();
    let mut request = Reply::new();
    let mut exchange =
        RunExchange::open(input, BrowserLine::Run, "/backend", true, &mut request).unwrap();
    let request: Vec<_> = Records::new(request.as_bytes())
        .map(Result::unwrap)
        .collect();
    assert!(request.iter().any(|r| r.tag == generic::PAIR
        && r.pair().unwrap() == ("accept", b"text/event-stream".as_slice())));
    assert!(request
        .iter()
        .any(|r| r.tag == tag::UP_BODY && r.body == include_bytes!("fixtures/run.json")));

    let mut head = Reply::new();
    head.put_pod(generic::H_STATUS, &U32Rec { value: 200, _r: 0 })
        .unwrap();
    head.put_pair(
        generic::PAIR,
        "content-type",
        b"text/event-stream; charset=utf-8",
    )
    .unwrap();
    let mut out = Reply::new();
    exchange
        .piece(plane::P_HEAD, head.as_bytes(), &mut out)
        .unwrap();
    assert!(out.as_bytes().is_empty());
    let wire = include_bytes!("fixtures/events.sse");
    exchange
        .piece(plane::P_BODY | plane::P_END, wire, &mut out)
        .unwrap();
    let answer: Vec<_> = Records::new(out.as_bytes()).map(Result::unwrap).collect();
    assert!(answer.iter().any(|r| r.tag == tag::BODY && r.body == wire));
    assert_eq!(answer.iter().filter(|r| r.tag == tag::OUTPUT).count(), 1);
    assert!(answer.iter().any(|r| r.tag == tag::OUTPUT_UNREAD));
    assert!(answer.iter().any(|r| r.tag == tag::END));
    assert_eq!(
        answer
            .iter()
            .filter(|r| r.tag == crate::ledger::LEDGER)
            .count(),
        2
    );
}

fn opened() -> RunExchange {
    opened_on(BrowserLine::Run)
}

fn opened_on(line: BrowserLine) -> RunExchange {
    let input = RunSubmission::parse(include_bytes!("fixtures/run.json")).unwrap();
    RunExchange::open(input, line, "", true, &mut Reply::new()).unwrap()
}

fn head(media: &str) -> Reply {
    let mut records = Reply::new();
    records
        .put_pod(generic::H_STATUS, &U32Rec { value: 200, _r: 0 })
        .unwrap();
    records
        .put_pair(generic::PAIR, "content-type", media.as_bytes())
        .unwrap();
    records
}

#[test]
fn wrong_response_media_fails_the_attempt_before_any_client_records() {
    let mut exchange = opened();
    let mut out = Reply::new();
    exchange
        .piece(plane::P_HEAD, head("application/json").as_bytes(), &mut out)
        .unwrap();
    let tags: Vec<_> = Records::new(out.as_bytes())
        .map(|r| r.unwrap().tag)
        .collect();
    assert_eq!(tags, [tag::ATTEMPT]);
}

#[test]
fn a_malformed_event_after_commit_ends_with_a_projected_fixed_error() {
    let mut exchange = opened();
    exchange
        .piece(
            plane::P_HEAD,
            head("text/event-stream").as_bytes(),
            &mut Reply::new(),
        )
        .unwrap();
    let mut first = Reply::new();
    exchange
        .piece(
            plane::P_BODY,
            b"data: {\"type\":\"RUN_STARTED\",\"threadId\":\"thread-1\",\"runId\":\"run-1\"}\n\n",
            &mut first,
        )
        .unwrap();
    assert!(Records::new(first.as_bytes()).any(|r| r.unwrap().tag == tag::RESPOND));
    let mut last = Reply::new();
    exchange
        .piece(plane::P_BODY, b"data: bad provider bytes\n\n", &mut last)
        .unwrap();
    let records: Vec<_> = Records::new(last.as_bytes()).map(Result::unwrap).collect();
    assert!(records.iter().any(|r| r.tag == tag::END));
    assert!(records
        .iter()
        .all(|r| !matches!(r.tag, tag::ATTEMPT | tag::RESPOND)));
    for key in [tag::BODY, tag::OUTPUT] {
        let bytes = records.iter().find(|r| r.tag == key).unwrap().body;
        let text = std::str::from_utf8(bytes).unwrap();
        assert!(text.contains("agent run failed"));
        assert!(!text.contains("bad provider bytes"));
    }
}

fn usages(out: &Reply) -> Vec<(String, u64)> {
    Records::new(out.as_bytes())
        .map(Result::unwrap)
        .filter(|r| r.tag == crate::ledger::LEDGER)
        .map(|r| {
            let (thing, count) = crate::ledger::row(r.body).expect("a whole LEDGER count");
            (thing.to_owned(), count)
        })
        .collect()
}

const STARTED: &[u8] =
    b"data: {\"type\":\"RUN_STARTED\",\"threadId\":\"thread-1\",\"runId\":\"run-1\"}\n\n";

#[test]
fn the_chat_line_answers_a_ui_message_stream() {
    let mut exchange = opened_on(BrowserLine::Chat);
    let mut out = Reply::new();
    exchange
        .piece(
            plane::P_HEAD,
            head("text/event-stream").as_bytes(),
            &mut out,
        )
        .unwrap();
    let wire = include_bytes!("fixtures/events.sse");
    exchange
        .piece(plane::P_BODY | plane::P_END, wire, &mut out)
        .unwrap();
    let answer: Vec<_> = Records::new(out.as_bytes()).map(Result::unwrap).collect();
    assert!(answer.iter().any(|r| r.tag == tag::RESPOND));
    assert!(answer.iter().any(|r| r.tag == generic::PAIR
        && r.pair().unwrap() == ("x-vercel-ai-ui-message-stream", b"v1".as_slice())));
    let body: Vec<u8> = answer
        .iter()
        .filter(|r| r.tag == tag::BODY)
        .flat_map(|r| r.body.iter().copied())
        .collect();
    let body = std::str::from_utf8(&body).unwrap();
    assert!(body.contains(r#""type":"text-delta""#));
    assert!(body.contains(r#""delta":"Hello""#));
    assert!(body.ends_with("data: [DONE]\n\n"));
    assert!(!body.contains("RUN_STARTED"));
    assert_eq!(answer.iter().filter(|r| r.tag == tag::OUTPUT).count(), 1);
    assert_eq!(
        answer
            .iter()
            .filter(|r| r.tag == crate::ledger::LEDGER)
            .count(),
        2
    );
}

#[test]
fn settle_after_a_partial_stream_bills_once() {
    let mut exchange = opened();
    exchange
        .piece(
            plane::P_HEAD,
            head("text/event-stream").as_bytes(),
            &mut Reply::new(),
        )
        .unwrap();
    // Part of the first frame: the client has nothing yet, so nothing is stated until `settle`.
    let part = &STARTED[..STARTED.len() - 2];
    let mut first = Reply::new();
    exchange.piece(plane::P_BODY, part, &mut first).unwrap();
    assert!(usages(&first).is_empty());

    let mut settled = Reply::new();
    exchange.settle(&mut settled).unwrap();
    let billed = usages(&settled);
    assert_eq!(billed.len(), 2);
    let request = include_bytes!("fixtures/run.json").len() as u64;
    assert!(billed.contains(&(CLASS_REQUEST_BYTES.to_owned(), request)));
    assert!(billed.contains(&(CLASS_RESPONSE_BYTES.to_owned(), part.len() as u64)));

    let mut again = Reply::new();
    exchange.settle(&mut again).unwrap();
    assert!(usages(&again).is_empty());
}

#[test]
fn settle_after_end_states_nothing() {
    let mut exchange = opened();
    let mut out = Reply::new();
    exchange
        .piece(
            plane::P_HEAD,
            head("text/event-stream").as_bytes(),
            &mut out,
        )
        .unwrap();
    exchange
        .piece(
            plane::P_BODY | plane::P_END,
            include_bytes!("fixtures/events.sse"),
            &mut out,
        )
        .unwrap();
    assert_eq!(usages(&out).len(), 2);
    let mut settled = Reply::new();
    exchange.settle(&mut settled).unwrap();
    assert!(usages(&settled).is_empty());
}

fn last(stated: &[(String, u64)], class: &str) -> Option<u64> {
    stated
        .iter()
        .rev()
        .find(|(c, _)| c == class)
        .map(|(_, amount)| *amount)
}

#[test]
fn every_committed_piece_states_the_running_usage() {
    let mut exchange = opened();
    exchange
        .piece(
            plane::P_HEAD,
            head("text/event-stream").as_bytes(),
            &mut Reply::new(),
        )
        .unwrap();
    let request = include_bytes!("fixtures/run.json").len() as u64;
    let mut first = Reply::new();
    exchange.piece(plane::P_BODY, STARTED, &mut first).unwrap();
    let first = usages(&first);
    assert_eq!(last(&first, CLASS_REQUEST_BYTES), Some(request));
    assert_eq!(
        last(&first, CLASS_RESPONSE_BYTES),
        Some(STARTED.len() as u64)
    );

    const TEXT: &[u8] =
        b"data: {\"type\":\"TEXT_MESSAGE_START\",\"messageId\":\"m1\",\"role\":\"assistant\"}\n\n";
    let mut second = Reply::new();
    exchange.piece(plane::P_BODY, TEXT, &mut second).unwrap();
    let second = usages(&second);
    assert_eq!(last(&second, CLASS_REQUEST_BYTES), Some(request));
    assert_eq!(
        last(&second, CLASS_RESPONSE_BYTES),
        Some((STARTED.len() + TEXT.len()) as u64),
        "cumulative, not the piece alone"
    );

    // Nothing new to state: `settle` adds nothing, and the last value per class stands.
    let mut settled = Reply::new();
    exchange.settle(&mut settled).unwrap();
    assert!(usages(&settled).is_empty());
}

#[test]
fn an_attempt_failed_before_commit_states_no_usage() {
    let mut exchange = opened();
    exchange
        .piece(
            plane::P_HEAD,
            head("text/event-stream").as_bytes(),
            &mut Reply::new(),
        )
        .unwrap();
    let mut out = Reply::new();
    exchange
        .piece(plane::P_BODY, b"data: not an event\n\n", &mut out)
        .unwrap();
    assert!(usages(&out).is_empty());
    let mut settled = Reply::new();
    exchange.settle(&mut settled).unwrap();
    assert!(usages(&settled).is_empty());
}

fn ends(out: &Reply) -> usize {
    Records::new(out.as_bytes())
        .map(Result::unwrap)
        .filter(|r| r.tag == tag::OUTPUT)
        .map(|r| {
            std::str::from_utf8(r.body)
                .unwrap()
                .matches(r#"{"kind":"end"}"#)
                .count()
        })
        .sum()
}

#[test]
fn the_projection_states_end_once_at_the_end_of_the_response() {
    let mut exchange = opened();
    let mut out = Reply::new();
    exchange
        .piece(
            plane::P_HEAD,
            head("text/event-stream").as_bytes(),
            &mut out,
        )
        .unwrap();
    exchange
        .piece(
            plane::P_BODY | plane::P_END,
            include_bytes!("fixtures/events.sse"),
            &mut out,
        )
        .unwrap();
    assert_eq!(ends(&out), 1, "two runs finished, one response ended");
    let output: Vec<u8> = Records::new(out.as_bytes())
        .map(Result::unwrap)
        .filter(|r| r.tag == tag::OUTPUT)
        .flat_map(|r| r.body.to_vec())
        .collect();
    let text = std::str::from_utf8(&output).unwrap();
    assert!(text.trim_end().ends_with(r#"{"kind":"end"}"#), "{text}");

    let mut exchange = opened();
    exchange
        .piece(
            plane::P_HEAD,
            head("text/event-stream").as_bytes(),
            &mut Reply::new(),
        )
        .unwrap();
    let mut body = Reply::new();
    exchange
        .piece(
            plane::P_BODY,
            b"data: {\"type\":\"RUN_STARTED\",\"threadId\":\"thread-1\",\"runId\":\"run-1\"}\n\n\
              data: {\"type\":\"RUN_FINISHED\",\"threadId\":\"thread-1\",\"runId\":\"run-1\"}\n\n",
            &mut body,
        )
        .unwrap();
    let mut end = Reply::new();
    exchange.piece(plane::P_END, b"", &mut end).unwrap();
    assert_eq!(
        ends(&body),
        0,
        "the run finished; the response has not ended"
    );
    assert_eq!(ends(&end), 1, "the response ended once");
}

#[test]
fn chat_exchange_open_reuses_parsed_run_id_without_reparsing() {
    let input = RunSubmission::parse(include_bytes!("fixtures/run.json")).unwrap();
    let before = crate::json::PARSES.with(std::cell::Cell::get);
    let _exchange =
        RunExchange::open(input, BrowserLine::Chat, "", true, &mut Reply::new()).unwrap();
    let after = crate::json::PARSES.with(std::cell::Cell::get);
    assert_eq!(
        after - before,
        0,
        "RunExchange::open must reuse RunSubmission's parsed runId instead of re-parsing the body"
    );
}

fn tags(out: &Reply) -> Vec<u16> {
    Records::new(out.as_bytes())
        .map(|r| r.unwrap().tag)
        .collect()
}

fn body_of(out: &Reply) -> String {
    let body: Vec<u8> = Records::new(out.as_bytes())
        .map(Result::unwrap)
        .filter(|r| r.tag == tag::BODY)
        .flat_map(|r| r.body.to_vec())
        .collect();
    String::from_utf8(body).unwrap()
}

fn started_exchange(line: BrowserLine) -> RunExchange {
    let mut exchange = opened_on(line);
    exchange
        .piece(
            plane::P_HEAD,
            head("text/event-stream").as_bytes(),
            &mut Reply::new(),
        )
        .unwrap();
    exchange
}

#[test]
fn a_keep_alive_commits_nothing_until_an_event_arrives() {
    for line in [BrowserLine::Run, BrowserLine::Chat] {
        let mut exchange = started_exchange(line);
        let mut quiet = Reply::new();
        exchange
            .piece(plane::P_BODY, b": keepalive\n\n", &mut quiet)
            .unwrap();
        assert!(quiet.as_bytes().is_empty(), "{line:?}");
        let mut failed = Reply::new();
        exchange.piece(plane::P_ERROR, b"", &mut failed).unwrap();
        assert_eq!(tags(&failed), [tag::ATTEMPT], "{line:?}");
    }
    // The held comment is relayed once the answer is committed.
    let mut exchange = started_exchange(BrowserLine::Run);
    exchange
        .piece(plane::P_BODY, b": keepalive\n\n", &mut Reply::new())
        .unwrap();
    let mut out = Reply::new();
    exchange.piece(plane::P_BODY, STARTED, &mut out).unwrap();
    assert!(tags(&out).contains(&tag::RESPOND));
    assert!(body_of(&out).starts_with(": keepalive\n\ndata: "));
}

#[test]
fn a_reset_after_the_runs_end_does_not_fail_the_run() {
    let finished = [
        STARTED,
        b"data: {\"type\":\"RUN_FINISHED\",\"threadId\":\"thread-1\",\"runId\":\"run-1\"}\n\n",
    ]
    .concat();
    for line in [BrowserLine::Run, BrowserLine::Chat] {
        let mut exchange = started_exchange(line);
        exchange
            .piece(plane::P_BODY, &finished, &mut Reply::new())
            .unwrap();
        let mut last = Reply::new();
        exchange.piece(plane::P_ERROR, b"", &mut last).unwrap();
        assert!(!body_of(&last).contains("agent run failed"), "{line:?}");
        assert!(tags(&last).contains(&tag::END));
        assert_eq!(ends(&last), 1, "{line:?}");

        let mut exchange = started_exchange(line);
        exchange
            .piece(plane::P_BODY, STARTED, &mut Reply::new())
            .unwrap();
        let mut last = Reply::new();
        exchange.piece(plane::P_ERROR, b"", &mut last).unwrap();
        assert!(body_of(&last).contains("agent run failed"), "{line:?}");
    }
}

#[test]
fn a_refused_run_answers_without_the_agents_text() {
    let mut records = Reply::new();
    records
        .put_pod(generic::H_STATUS, &U32Rec { value: 422, _r: 0 })
        .unwrap();
    records
        .put_pair(generic::PAIR, "content-type", b"application/json")
        .unwrap();
    let mut exchange = opened();
    let mut out = Reply::new();
    exchange
        .piece(plane::P_HEAD, records.as_bytes(), &mut out)
        .unwrap();
    let tags = tags(&out);
    assert!(tags.contains(&tag::ATTEMPT) && tags.contains(&tag::RESPOND));
    assert!(tags.contains(&tag::OUTPUT));
    assert!(body_of(&out).contains("agent refused the run"));
    assert!(exchange.is_closed());
}
