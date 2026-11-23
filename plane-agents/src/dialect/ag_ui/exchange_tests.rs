// SPDX-License-Identifier: Apache-2.0
use crate::{RunExchange, RunSubmission};
use busbar_plugin_abi::plane::{self, tag};
use busbar_plugin_abi::records::{tag as generic, Records, Reply, U32Rec, Writer};

#[test]
fn a_governed_piece_returns_one_projection_alongside_its_client_bytes() {
    let input = RunSubmission::parse(include_bytes!("fixtures/run.json")).unwrap();
    let mut request = Reply::new();
    let mut exchange = RunExchange::open(input, "/backend", true, &mut request).unwrap();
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
    assert_eq!(answer.iter().filter(|r| r.tag == tag::USAGE).count(), 2);
}

fn opened() -> RunExchange {
    let input = RunSubmission::parse(include_bytes!("fixtures/run.json")).unwrap();
    RunExchange::open(input, "", true, &mut Reply::new()).unwrap()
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
