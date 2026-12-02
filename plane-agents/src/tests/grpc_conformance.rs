// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::sunk::Sunk as Reply;
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};
use busbar_plugin_sdk::host::{Host, HostFns};
use busbar_plugin_sdk::plane::{tag, LookupHit};
use busbar_plugin_sdk::records::{
    commit as record_commit, tag as generic, RecPredRec, RecPutRec, Records, Writer,
};

static HOST: Host = Host::new(
    0,
    HostFns {
        now: None,
        mono: None,
        random: None,
        crypto: None,
        log: None,
        log_level: None,
        grow: None,
        deployment: None,
        service: None,
    },
);

#[test]
fn grpc_sends_to_a_held_terminal_task_return_unsupported_operation() {
    let a2a = super::trust_gate_tests::a2a("cert_spki", "0s");
    let key = "task/public";
    for op in [Op::Send, Op::Stream] {
        for state in ["completed", "failed", "canceled", "rejected"] {
            let mut call = Call {
                op,
                binding: Binding::Grpc,
                v1: true,
                stage: Stage::Looking,
                task: Some("public".into()),
                ..Call::default()
            };
            let mut lookup = Reply::new();
            lookup
                .put_pod_tail(
                    tag::LOOKUP_HIT,
                    &LookupHit {
                        lookup: 0,
                        key_len: key.len() as u32,
                    },
                    format!("{key}vendor\n{state}\nfar").as_bytes(),
                )
                .expect("terminal task lookup");
            let mut out = Reply::new();
            a2a.core_answer(
                &mut call,
                plane::P_LOOKUP,
                lookup.as_bytes(),
                &mut out,
                &unhashed,
                unexpected_push_nonce,
            )
            .expect("lookup answer");
            assert_eq!(call.stage, Stage::Answered, "{op:?} to {state}");
            let fields: Vec<_> = Records::new(out.as_bytes())
                .map(|record| record.expect("response record"))
                .filter(|record| record.tag == generic::PAIR)
                .map(|record| record.pair().expect("trailer field"))
                .collect();
            let details = fields
                .iter()
                .find(|(name, _)| *name == "grpc-status-details-bin")
                .expect("rich error details")
                .1;
            assert!(fields.contains(&("grpc-status", b"12".as_slice())));
            let details = STANDARD_NO_PAD.decode(details).expect("base64");
            assert!(details
                .windows(21)
                .any(|word| word == b"UNSUPPORTED_OPERATION"));
        }
    }
}

#[test]
fn a_first_context_compares_the_observed_active_row_before_adopting_it() {
    let a2a = super::trust_gate_tests::a2a("cert_spki", "0s");
    let key = "task/public";
    for (stored, at) in [
        ("TASK_STATE_WORKING", None),
        ("working\x1f41\x1f", Some(41)),
    ] {
        for (op, outcome) in [
            (Op::GetTask, record_commit::APPLIED),
            (Op::Subscribe, record_commit::CONFLICT),
        ] {
            let previous = format!("{key}vendor\n{stored}\nfar");
            let mut call = Call {
                op,
                stage: Stage::Looking,
                task: Some("public".into()),
                ..Call::default()
            };
            let mut lookup = Reply::new();
            lookup
                .put_pod_tail(
                    tag::LOOKUP_HIT,
                    &LookupHit {
                        lookup: 0,
                        key_len: key.len() as u32,
                    },
                    previous.as_bytes(),
                )
                .expect("lookup");
            a2a.core_answer(
                &mut call,
                plane::P_LOOKUP,
                lookup.as_bytes(),
                &mut Reply::new(),
                &unhashed,
                unexpected_push_nonce,
            )
            .expect("lookup answer");

            let observation = |id: Option<&str>| task::Seen {
                id: id.map(str::to_owned),
                context: Some("chat".into()),
                state: Some("working"),
            };
            let observe = |call: &mut Call, id| {
                let mut out = Reply::new();
                record_task(&HOST, call, &mut out, observation(id), None).expect("observe");
                assert!(
                    !Records::new(out.as_bytes())
                        .flatten()
                        .any(|r| r.tag == tag::STORE),
                    "no transition or unconditional write"
                );
                out
            };
            for id in [None, Some("another")] {
                let out = observe(&mut call, id);
                assert!(!Records::new(out.as_bytes())
                    .flatten()
                    .any(|r| r.tag == tag::COMMIT));
            }
            let out = observe(&mut call, Some("far"));
            let mut commits = Records::new(out.as_bytes())
                .flatten()
                .filter(|r| r.tag == tag::COMMIT);
            let (commit, ops) = commits
                .next()
                .expect("conditional update")
                .pod_tail::<plane::CommitRec>()
                .expect("commit header");
            assert!(commits.next().is_none());
            let mut ops = Records::new(ops).map(|op| op.expect("commit record"));
            let pred = ops.next().expect("one predicate");
            assert_eq!(pred.tag, generic::REC_PRED);
            let (pred, expected) = pred.pod_tail::<RecPredRec>().expect("predicate");
            assert_eq!(
                pred.flags,
                record_commit::PRED_EQUALS | record_commit::REC_CALLER
            );
            assert_eq!(pred.key_len as usize, key.len());
            assert_eq!(
                expected,
                previous.as_bytes(),
                "compare the exact lookup bytes"
            );
            let put = ops.next().expect("one put");
            assert_eq!(put.tag, generic::REC_PUT);
            let (put, replacement) = put.pod_tail::<RecPutRec>().expect("put");
            assert_eq!(
                (put.flags, put.ttl_s, put.key_len),
                (record_commit::REC_CALLER, 0, pred.key_len)
            );
            let (target, replacement) = replacement.split_at(put.key_len as usize);
            assert_eq!(target, key.as_bytes());
            let held = task::held(replacement).expect("new row");
            assert_eq!(
                (
                    held.at,
                    held.state,
                    held.context.as_deref(),
                    held.far.as_deref()
                ),
                (at, Some("working"), Some("chat"), Some("far"))
            );
            assert!(ops.next().is_none());
            assert!(call.held_context.is_none());

            let mut answer = Reply::new();
            answer
                .put_pod(
                    tag::COMMITTED,
                    &plane::CommittedRec {
                        check: commit.check,
                        outcome,
                        failed: 0,
                        status: 0,
                    },
                )
                .expect("core answer");
            a2a.core_answer(
                &mut call,
                plane::P_COMMITTED,
                answer.as_bytes(),
                &mut Reply::new(),
                &unhashed,
                unexpected_push_nonce,
            )
            .expect("commit answer");
            assert_eq!(
                call.held_context.as_deref(),
                (outcome == record_commit::APPLIED).then_some("chat")
            );
            let mut out = Reply::new();
            record_task(
                &HOST,
                &mut call,
                &mut out,
                task::Seen {
                    context: Some("different".into()),
                    ..observation(Some("far"))
                },
                None,
            )
            .expect("repeat observation");
            assert!(!Records::new(out.as_bytes())
                .flatten()
                .any(|r| matches!(r.tag, tag::COMMIT | tag::STORE)));
        }
    }
}

#[test]
fn grpc_checks_the_complete_named_major_version() {
    use crate::dialect::grpc_version;
    assert!(grpc_version(None).is_none());
    for version in [b"".as_slice(), b"1.0", b"1.7.2", b" 1.2 "] {
        assert!(grpc_version(Some(version)).is_none());
    }
    for version in [b"10.0".as_slice(), b"0.3", b"1invalid", b"1."] {
        let error = grpc_version(Some(version)).expect("unsupported version");
        assert_eq!(error.code, -32009);
    }
}

#[test]
fn c_plane_trailers_two_messages_then_refusal() {
    let mut call = Call {
        binding: Binding::Grpc,
        op: Op::Stream,
        ..Call::default()
    };
    let event = b"data: {\"result\":{\"task\":{\"id\":\"t\",\"status\":{\"state\":\"TASK_STATE_WORKING\"}}}}\n\n";
    call.grpc_pending.extend_from_slice(event);
    call.grpc_pending.extend_from_slice(event);
    call.grpc_pending
        .extend_from_slice(b"data: {\"error\":{\"code\":-32001,\"message\":\"task missing\"}}\n\n");
    let mut out = Reply::new();
    grpc_events(&HOST, &mut call, &mut out).expect("stream");
    let records: Vec<_> = Records::new(out.as_bytes())
        .map(|r| r.expect("record"))
        .collect();
    assert_eq!(records.iter().filter(|r| r.tag == tag::BODY).count(), 2);
    assert_eq!(records.iter().filter(|r| r.tag == tag::TRAILERS).count(), 1);
    assert_eq!(records.last().expect("end").tag, tag::END);
    let fields: Vec<_> = records
        .iter()
        .filter(|r| r.tag == generic::PAIR)
        .map(|r| r.pair().expect("pair"))
        .collect();
    assert!(fields
        .iter()
        .any(|(name, value)| *name == "grpc-status" && *value == b"5"));
    assert!(fields
        .iter()
        .any(|(name, value)| *name == "grpc-message" && *value == b"task%20missing"));
    assert!(fields
        .iter()
        .any(|(name, value)| *name == "grpc-status-details-bin" && !value.is_empty()));
    assert!(call.grpc_ended);
}

#[test]
fn a_screened_stream_operation_can_receive_a_whole_json_rpc_error() {
    let raw = br#"{
  "jsonrpc": "2.0",
  "id": 7,

  "error": {
"code": -32001,
"message": "missing",
"data": {"vendor": "preserved"}
  }
}"#;
    for v1 in [false, true] {
        for status in [200, 404] {
            let leg = Leg::new(Binding::JsonRpc, v1);
            let mut answer = leg::Answer::new(Op::Stream, leg, leg, Some("7"));
            answer.screen_output();
            let mut call = Call {
                binding: Binding::JsonRpc,
                v1,
                rpc03: !v1,
                op: Op::Stream,
                ids: Some(task::Ids::fresh("ours".to_owned())),
                answer: Some(answer),
                ..Call::default()
            };
            let mut head = Reply::new();
            head.put_pod(
                generic::H_STATUS,
                &busbar_plugin_sdk::records::U32Rec {
                    value: status,
                    _r: 0,
                },
            )
            .expect("head status");
            head.put_pair(generic::PAIR, "content-type", b"application/json")
                .expect("head MIME type");
            let mut out = Reply::new();
            translated(&HOST, &mut call, plane::P_HEAD, head.as_bytes(), &mut out).expect("head");
            let (first, rest) = raw.split_at(raw.len() / 2);
            translated(&HOST, &mut call, plane::P_BODY, first, &mut out).expect("body");
            assert!(!call.responded);
            translated(&HOST, &mut call, plane::P_BODY, rest, &mut out).expect("body");
            assert!(!call.responded);
            translated(&HOST, &mut call, plane::P_END, &[], &mut out).expect("end");

            let records: Vec<_> = Records::new(out.as_bytes())
                .map(|record| record.expect("response record"))
                .filter(|record| {
                    matches!(
                        record.tag,
                        tag::RESPOND | generic::PAIR | tag::BODY | tag::END
                    )
                })
                .collect();
            let [response, header, body, end] = records.as_slice() else {
                panic!("one head, one body and one end");
            };
            assert_eq!(response.tag, tag::RESPOND);
            if v1 {
                assert_eq!(
                    response.pod::<plane::Respond>().expect("status").status,
                    status
                );
                assert_eq!(header.tag, generic::PAIR);
                assert_eq!(
                    header.pair().expect("header"),
                    ("content-type", b"application/json".as_slice())
                );
                assert_eq!(body.tag, tag::BODY);
                assert_eq!(body.body, raw);
            } else {
                assert_eq!(
                    response.pod::<plane::Respond>().expect("status").status,
                    200
                );
                assert_eq!(header.tag, generic::PAIR);
                assert_eq!(
                    header.pair().expect("header"),
                    ("content-type", b"text/event-stream".as_slice())
                );
                assert_eq!(body.tag, tag::BODY);
                assert_eq!(body.body, sse_event(raw));
            }
            assert_eq!(end.tag, tag::END);
            let output = call
                .answer
                .as_mut()
                .and_then(leg::Answer::take_output)
                .expect("error projection");
            assert!(output.unread);
            let facts: serde_json::Value =
                serde_json::from_slice(&output.bytes).expect("error facts");
            assert_eq!(
                facts,
                serde_json::json!({"kind": "error", "code": -32001, "message": "missing"})
            );
            assert!(call.ids.expect("task ids").far.is_none());
        }
    }
}

#[test]
fn whole_unary_reply_supplies_task_metadata_past_the_former_capture_limit() {
    let mut call = Call {
        op: Op::Send,
        ids: Some(task::Ids::fresh("ours".to_owned())),
        withheld: format!(
            r#"{{"padding":"{}","id":"far","contextId":"context","status":{{"state":"completed"}}}}"#,
            "a".repeat(300 * 1024)
        ).into_bytes(),
        ..Call::default()
    };
    let mut seen = task::Seen::default();
    relay_withheld(&HOST, &mut call, &mut Reply::new(), &mut seen).expect("rewrite");
    assert_eq!(
        call.ids.as_ref().and_then(|ids| ids.far.as_deref()),
        Some("far")
    );
    assert_eq!(seen.context.as_deref(), Some("context"));
    assert_eq!(seen.state, Some("completed"));
}

#[test]
fn an_unrenderable_unary_grpc_task_does_not_establish_a_remote_mapping() {
    let mut call = Call {
        op: Op::GetTask,
        ids: Some(task::Ids::fresh("ours".to_owned())),
        grpc_pending: br#"{"jsonrpc":"2.0","id":1,"result":{"id":"far","status":{"state":"TASK_STATE_COMPLETED","timestamp":"invalid"}}}"#.to_vec(),
        ..Call::default()
    };
    assert!(grpc_unary(&mut call).is_err());
    assert_eq!(call.ids.and_then(|ids| ids.far), None);
}

#[test]
fn a_grpc_callers_unary_answer_is_one_framed_message_in_its_body() {
    const V03_TASK: &str = r#"{"kind":"task","id":"far-task-1","contextId":"ctx-1","status":{"state":"completed"},"artifacts":[{"artifactId":"a-1","parts":[{"kind":"text","text":"hi back"}]}]}"#;
    const V10_TASK: &str = r#"{"id":"far-task-1","contextId":"ctx-1","status":{"state":"TASK_STATE_COMPLETED"},"artifacts":[{"artifactId":"a-1","parts":[{"text":"hi back"}]}]}"#;
    let caller = Leg::new(Binding::Grpc, true);
    let far_answers = [
        (
            Some(Leg::new(Binding::JsonRpc, false)),
            format!(r#"{{"jsonrpc":"2.0","id":1,"result":{V03_TASK}}}"#),
        ),
        (Some(Leg::new(Binding::Rest, false)), V03_TASK.to_owned()),
        (
            Some(Leg::new(Binding::Rest, true)),
            format!(r#"{{"task":{V10_TASK}}}"#),
        ),
        // The relay leg itself (A2A 1.0 JSON-RPC): the answer is relayed, not translated.
        (
            None,
            format!(r#"{{"jsonrpc":"2.0","id":1,"result":{{"task":{V10_TASK}}}}}"#),
        ),
    ];
    for (far, body) in far_answers {
        let mut call = Call {
            binding: Binding::Grpc,
            v1: true,
            op: Op::Send,
            rpc_id: Some("1".to_owned()),
            ids: Some(task::Ids::fresh("ours".to_owned())),
            far,
            answer: far.map(|from| leg::Answer::new(Op::Send, from, caller, Some("1"))),
            ..Call::default()
        };
        let mut head = Reply::new();
        head.put_pod(
            generic::H_STATUS,
            &busbar_plugin_sdk::records::U32Rec { value: 200, _r: 0 },
        )
        .expect("head status");
        head.put_pair(generic::PAIR, "content-type", b"application/json")
            .expect("head MIME type");
        let mut out = Reply::new();
        from_upstream(&HOST, &mut call, plane::P_HEAD, head.as_bytes(), &mut out).expect("head");
        from_upstream(&HOST, &mut call, plane::P_BODY, body.as_bytes(), &mut out).expect("body");
        from_upstream(&HOST, &mut call, plane::P_END, &[], &mut out).expect("end");

        let records: Vec<_> = Records::new(out.as_bytes())
            .map(|record| record.expect("response record"))
            .collect();
        assert!(
            records.iter().all(|record| record.tag != tag::MSG),
            "{far:?}: no MSG on an HTTP response"
        );
        let statuses: Vec<_> = records
            .iter()
            .filter(|record| record.tag == generic::PAIR)
            .filter_map(|record| record.pair().ok())
            .filter(|(name, _)| *name == "grpc-status")
            .map(|(_, value)| value.to_vec())
            .collect();
        assert_eq!(statuses, [b"0".to_vec()], "{far:?}: one served status");
        let bodies: Vec<_> = records
            .iter()
            .filter(|record| record.tag == tag::BODY)
            .map(|record| record.body)
            .collect();
        let [message] = bodies.as_slice() else {
            panic!("{far:?}: one BODY, got {}", bodies.len());
        };
        assert_eq!(
            grpc::unframe(message, usize::MAX).expect("uncompressed"),
            Some((5, message.len())),
            "{far:?}: exactly one length-prefixed message"
        );
        let answer = grpc::answer_message(Op::Send, &message[5..]).expect("a SendMessageResponse");
        assert_eq!(answer["task"]["id"].as_str(), Some("ours"), "{far:?}");
        assert_eq!(
            answer["task"]["status"]["state"].as_str(),
            Some("TASK_STATE_COMPLETED"),
            "{far:?}"
        );
        assert_eq!(
            answer["task"]["artifacts"][0]["parts"][0]["text"].as_str(),
            Some("hi back"),
            "{far:?}"
        );
        // END closes the caller's response; the answer's USAGE and task record follow it (not client records).
        let last_client = records
            .iter()
            .rev()
            .find(|record| {
                matches!(
                    record.tag,
                    tag::RESPOND | tag::BODY | tag::MSG | tag::TRAILERS | tag::END
                )
            })
            .map(|record| record.tag);
        assert_eq!(last_client, Some(tag::END), "{far:?}");
    }
}

#[test]
fn same_leg_staging_bounds_each_unit_across_pieces() {
    let event = b"data: {\"result\":{\"task\":{\"id\":\"t\"}}}\n\n";
    for binding in [Binding::Grpc, Binding::JsonRpc] {
        let mut call = Call {
            binding,
            op: Op::Subscribe,
            ids: Some(task::Ids::fresh("ours".to_owned())),
            ..Call::default()
        };
        let mut out = Reply::new();
        let batch = event.repeat(3);
        let limit = event.len();
        assert!(
            relay_body(&HOST, &mut call, &batch[..limit - 1], limit, &mut out).expect("partial")
        );
        assert!(out.as_bytes().is_empty());
        assert!(
            relay_body(&HOST, &mut call, &batch[limit - 1..], limit, &mut out).expect("complete")
        );
        assert_eq!(Records::new(out.as_bytes()).count(), 3);

        for op in [Op::Subscribe, Op::GetTask] {
            call.op = op;
            let mut out = Reply::new();
            assert!(relay_body(&HOST, &mut call, b"abcd", 4, &mut out).expect("at limit"));
            assert!(!relay_body(&HOST, &mut call, b"e", 4, &mut out).expect("past limit"));
            assert!(out.as_bytes().is_empty());
            assert_eq!(call.grpc_pending.len() + call.withheld.len(), 4);
            call.withheld.clear();
            call.withheld_searched = 0;
            call.grpc_pending.clear();
            call.grpc_searched = 0;
        }
    }
}

#[test]
fn grpc_stream_preserves_split_event_boundaries() {
    let mut call = Call {
        binding: Binding::Grpc,
        op: Op::Stream,
        ..Call::default()
    };
    let mut out = Reply::new();
    call.grpc_pending
        .extend_from_slice(b"data: {\"result\":{\"task\":{\"id\":\"t\"}}}");
    grpc_events(&HOST, &mut call, &mut out).expect("partial");
    assert!(out.as_bytes().is_empty());
    call.grpc_pending.extend_from_slice(b"\r\n\r\n");
    grpc_events(&HOST, &mut call, &mut out).expect("complete");
    assert_eq!(
        Records::new(out.as_bytes())
            .next()
            .expect("message")
            .expect("record")
            .tag,
        tag::BODY
    );
}

#[test]
fn sse_line_endings_preserve_event_order_and_caller_ids_across_chunks() {
    let events = [
        ("\r\r", "TASK_STATE_SUBMITTED"),
        ("\r\r\n", "TASK_STATE_WORKING"),
        ("\n\r", "TASK_STATE_WORKING"),
        ("\r\n\r\n", "TASK_STATE_WORKING"),
        ("\n\n", "TASK_STATE_WORKING"),
        ("\r\n\n", "TASK_STATE_INPUT_REQUIRED"),
        ("\n\r\n", "TASK_STATE_COMPLETED"),
    ];
    let stream: String = events
        .iter()
        .enumerate()
        .map(|(index, (end, state))| {
            format!(
                "id: event-{index}\rdata: {{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":\r\
                 data: {{\"task\":{{\"id\":\"agent-task\",\"status\":{{\"state\":\"{state}\"}}}}}}}}{end}"
            )
        })
        .collect();
    for split in 0..=stream.len() {
        let mut http = Call {
            binding: Binding::JsonRpc,
            op: Op::Stream,
            ids: Some(task::Ids::fresh("caller-task".to_owned())),
            ..Call::default()
        };
        let mut rpc = Call {
            binding: Binding::Grpc,
            op: Op::Stream,
            ids: http.ids.clone(),
            ..Call::default()
        };
        let mut http_out = Reply::new();
        let mut rpc_out = Reply::new();
        let (head, tail) = stream.as_bytes().split_at(split);
        for chunk in [head, tail] {
            http.withheld.extend_from_slice(chunk);
            relay_events(&HOST, &mut http, &mut http_out).expect("relay event");
            rpc.grpc_pending.extend_from_slice(chunk);
            grpc_events(&HOST, &mut rpc, &mut rpc_out).expect("translate event");
        }
        let mut bodies = Records::new(http_out.as_bytes());
        let mut messages = Records::new(rpc_out.as_bytes());
        for (index, (_, state)) in events.into_iter().enumerate() {
            let event = bodies.next().expect("SSE event").expect("body record");
            assert_eq!(event.tag, tag::BODY, "split at {split}");
            let event = std::str::from_utf8(event.body).expect("SSE text");
            let mut lines = event.lines();
            assert_eq!(
                lines.next(),
                Some(format!("id: event-{index}").as_str()),
                "split at {split}"
            );
            let data = lines
                .next()
                .and_then(|line| line.strip_prefix("data: "))
                .expect("SSE data");
            assert_eq!(lines.next(), Some(""));
            assert_eq!(lines.next(), None);
            let data: Value = crate::json::from_str(data).expect("JSON-RPC answer");
            assert_eq!(data["id"].as_u64(), Some(7));
            assert_eq!(data["result"]["task"]["id"].as_str(), Some("caller-task"));
            assert_eq!(
                data["result"]["task"]["status"]["state"].as_str(),
                Some(state)
            );

            let message = messages
                .next()
                .expect("gRPC message")
                .expect("message record");
            assert_eq!(message.tag, tag::BODY, "split at {split}");
            let bytes = grpc::unframe_one(message.body).expect("one length-prefixed message");
            let data = grpc::answer_message(Op::Stream, bytes).expect("decoded gRPC message");
            assert_eq!(data["task"]["id"].as_str(), Some("caller-task"));
            assert_eq!(data["task"]["status"]["state"].as_str(), Some(state));
        }
        assert!(bodies.next().is_none(), "split at {split}");
        assert!(messages.next().is_none(), "split at {split}");
        assert!(http.withheld.is_empty(), "split at {split}");
        assert!(rpc.grpc_pending.is_empty(), "split at {split}");
    }
}

#[test]
fn grpc_records_only_events_it_encodes_and_sends() {
    let mut call = Call {
        binding: Binding::Grpc,
        op: Op::Stream,
        agent: Some("vendor".to_owned()),
        ids: Some(task::Ids::fresh("ours".to_owned())),
        ..Call::default()
    };
    call.grpc_pending.extend_from_slice(concat!(
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"task\":{\"id\":\"far\",\"contextId\":\"far\",\"status\":{\"state\":\"TASK_STATE_WORKING\"}}}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"statusUpdate\":{\"taskId\":\"far\",\n",
        "data: \"status\":{\"state\":\"TASK_STATE_INPUT_REQUIRED\"}}}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"task\":{\"id\":\"far\",\"contextId\":42,\"status\":{\"state\":\"TASK_STATE_COMPLETED\"}}}}\n\n",
    ).as_bytes());
    let mut out = Reply::new();
    grpc_events(&HOST, &mut call, &mut out).expect("stream");
    let tags: Vec<_> = Records::new(out.as_bytes())
        .map(|r| r.expect("record").tag)
        .filter(|tag| matches!(*tag, tag::BODY | tag::STORE | tag::COMMIT | tag::END))
        .collect();
    assert_eq!(
        tags,
        [
            tag::BODY,
            tag::STORE,
            tag::STORE,
            tag::BODY,
            tag::COMMIT,
            tag::END
        ]
    );
    assert_eq!(call.held_context.as_deref(), Some("ours"));
    assert_eq!(call.held_state, Some("working"));
    assert_eq!(call.pending_state, Some("input-required"));
    assert_eq!(call.pending_records.len(), 1);
    assert_eq!(call.delivered_state, Some("input-required"));
    assert!(call.grpc_ended);
}

#[test]
fn non_terminal_update_uses_cas_and_never_overwrites_terminal_state() {
    let a2a = super::trust_gate_tests::a2a("cert_spki", "0s");
    let key = "task/public";
    let previous = format!("{key}vendor\nworking\x1f41\x1fctx\nfar");
    let mut call = Call {
        op: Op::Subscribe,
        stage: Stage::Looking,
        task: Some("public".into()),
        ..Call::default()
    };
    let mut lookup = Reply::new();
    lookup
        .put_pod_tail(
            tag::LOOKUP_HIT,
            &LookupHit {
                lookup: 0,
                key_len: key.len() as u32,
            },
            previous.as_bytes(),
        )
        .expect("lookup");
    a2a.core_answer(
        &mut call,
        plane::P_LOOKUP,
        lookup.as_bytes(),
        &mut Reply::new(),
        &unhashed,
        unexpected_push_nonce,
    )
    .expect("lookup answer");

    let mut out = Reply::new();
    record_task(
        &HOST,
        &mut call,
        &mut out,
        task::Seen {
            id: Some("far".into()),
            context: Some("ctx".into()),
            state: Some("input-required"),
        },
        None,
    )
    .expect("non-terminal transition");
    // The task row update uses CAS (`COMMIT`) against the observed active row, not unconditional `STORE`.
    let commit = Records::new(out.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::COMMIT)
        .expect("CAS commit for non-terminal state transition");
    let (commit_rec, ops) = commit
        .pod_tail::<plane::CommitRec>()
        .expect("commit header");
    let mut ops = Records::new(ops).map(|op| op.expect("op"));
    let pred = ops.next().expect("predicate");
    assert_eq!(pred.tag, generic::REC_PRED);
    let (_, expected) = pred.pod_tail::<RecPredRec>().expect("pred");
    assert_eq!(expected, previous.as_bytes());
    let put = ops.next().expect("put");
    assert_eq!(put.tag, generic::REC_PUT);
    assert!(ops.next().is_none());

    // Simulate a concurrent request completing the task so the CAS conflicts.
    let mut conflict = Reply::new();
    conflict
        .put_pod(
            tag::COMMITTED,
            &plane::CommittedRec {
                check: commit_rec.check,
                outcome: record_commit::CONFLICT,
                failed: 0,
                status: 0,
            },
        )
        .expect("conflict");
    a2a.core_answer(
        &mut call,
        plane::P_COMMITTED,
        conflict.as_bytes(),
        &mut Reply::new(),
        &unhashed,
        unexpected_push_nonce,
    )
    .expect("conflict processed");
    assert!(call.held_record.is_none());

    // A further stale non-terminal observation must not issue any unconditional `STORE` or `COMMIT`.
    let mut after = Reply::new();
    record_task(
        &HOST,
        &mut call,
        &mut after,
        task::Seen {
            id: Some("far".into()),
            context: Some("ctx".into()),
            state: Some("working"),
        },
        None,
    )
    .expect("stale non-terminal ignored");
    assert!(!Records::new(after.as_bytes())
        .flatten()
        .any(|r| matches!(r.tag, tag::STORE | tag::COMMIT)));
}

#[test]
fn a_lost_commit_reloads_the_row_so_a_later_state_is_still_recorded() {
    const RELOADED: &str = "task/publicvendor\nworking\x1f50\x1fctx\nfar";
    let a2a = super::trust_gate_tests::a2a("cert_spki", "0s");
    let key = "task/public";
    let hit = |row: &str| {
        let mut lookup = Reply::new();
        lookup
            .put_pod_tail(
                tag::LOOKUP_HIT,
                &LookupHit {
                    lookup: 0,
                    key_len: key.len() as u32,
                },
                row.as_bytes(),
            )
            .expect("lookup");
        lookup
    };
    let seen = |state: &'static str| task::Seen {
        id: Some("far".into()),
        context: Some("ctx".into()),
        state: Some(state),
    };
    let mut call = Call {
        op: Op::Subscribe,
        stage: Stage::Looking,
        task: Some("public".into()),
        ..Call::default()
    };
    a2a.core_answer(
        &mut call,
        plane::P_LOOKUP,
        hit("task/publicvendor\nworking\x1f41\x1fctx\nfar").as_bytes(),
        &mut Reply::new(),
        &unhashed,
        unexpected_push_nonce,
    )
    .expect("lookup answer");
    call.stage = Stage::Forwarded;

    let mut out = Reply::new();
    record_task(&HOST, &mut call, &mut out, seen("input-required"), None).expect("transition");
    let commit = Records::new(out.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::COMMIT)
        .expect("a commit");
    let (lost, _) = commit.pod_tail::<plane::CommitRec>().expect("commit");
    let mut conflict = Reply::new();
    conflict
        .put_pod(
            tag::COMMITTED,
            &plane::CommittedRec {
                check: lost.check,
                outcome: record_commit::CONFLICT,
                failed: 0,
                status: 0,
            },
        )
        .expect("conflict");
    let mut asked = Reply::new();
    a2a.core_answer(
        &mut call,
        plane::P_COMMITTED,
        conflict.as_bytes(),
        &mut asked,
        &unhashed,
        unexpected_push_nonce,
    )
    .expect("conflict processed");
    let reload = Records::new(asked.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::LOOKUP)
        .expect("the row that won is read again");
    let (lookup, asked_key) = reload.pod_tail::<plane::LookupRec>().expect("lookup");
    assert_ne!(lookup.flags & plane::LK_CALLER, 0);
    assert_eq!(asked_key, key.as_bytes());
    assert!(!Records::new(asked.as_bytes())
        .flatten()
        .any(|r| matches!(r.tag, tag::STORE | tag::COMMIT)));

    // The winner is still active, so what the agent says next is recorded against it.
    let mut after = Reply::new();
    a2a.core_answer(
        &mut call,
        plane::P_LOOKUP,
        hit(RELOADED).as_bytes(),
        &mut after,
        &unhashed,
        unexpected_push_nonce,
    )
    .expect("reload answer");
    record_task(&HOST, &mut call, &mut after, seen("completed"), None).expect("completion");
    let commits: Vec<_> = Records::new(after.as_bytes())
        .flatten()
        .filter(|r| r.tag == tag::COMMIT)
        .map(|commit| {
            let (_, ops) = commit.pod_tail::<plane::CommitRec>().expect("commit");
            let mut ops = Records::new(ops).map(|op| op.expect("op"));
            let pred = ops.next().expect("predicate");
            let (_, expected) = pred.pod_tail::<RecPredRec>().expect("pred");
            let put = ops.next().expect("put");
            let (_, replacement) = put.pod_tail::<RecPutRec>().expect("put");
            (expected.to_vec(), replacement.to_vec())
        })
        .collect();
    let (expected, _) = commits.first().expect("the completion is committed");
    assert_eq!(expected, RELOADED.as_bytes());
    let (_, row) = commits.last().expect("the completion is committed");
    let held = task::held(&row[key.len()..]).expect("persisted row");
    assert_eq!(held.state, Some("completed"));
}

const LOST_KEY: &str = "task/public";

/// A subscription whose move to `input-required` is committed and not yet answered.
fn moving_call() -> Call {
    let mut call = Call {
        op: Op::Subscribe,
        stage: Stage::Forwarded,
        agent: Some("vendor".into()),
        task: Some("public".into()),
        ids: Some(task::Ids::held("public".into(), "far".into())),
        held_state: Some("working"),
        held_record: Some(lost_row("working")),
        ..Call::default()
    };
    let seen = task::Seen {
        id: Some("far".into()),
        context: Some("ctx".into()),
        state: Some("input-required"),
    };
    record_task(&HOST, &mut call, &mut Reply::new(), seen, None).expect("transition");
    assert_eq!(call.pending_records.len(), 1);
    call
}

fn lost_row(state: &str) -> Vec<u8> {
    format!("{LOST_KEY}vendor\n{state}\x1f50\x1fctx\nfar").into_bytes()
}

fn from_core(call: &mut Call, flags: u32, answer: &Reply) -> Reply {
    let a2a = super::trust_gate_tests::a2a("cert_spki", "0s");
    let piece = Piece {
        from: plane::FROM_CORE,
        exchange: 0,
        flags,
        bytes: answer.as_bytes(),
    };
    let mut out = Reply::new();
    a2a.read_piece(&HOST, call, piece, &mut out)
        .expect("core answer");
    out
}

fn lose_commit(call: &mut Call) -> Reply {
    let mut answer = Reply::new();
    answer
        .put_pod(
            tag::COMMITTED,
            &plane::CommittedRec {
                check: call.record_check,
                outcome: record_commit::CONFLICT,
                failed: 0,
                status: 0,
            },
        )
        .expect("conflict");
    from_core(call, plane::P_COMMITTED, &answer)
}

fn reload(call: &mut Call, state: &str) -> Reply {
    let mut answer = Reply::new();
    answer
        .put_pod_tail(
            tag::LOOKUP_HIT,
            &LookupHit {
                lookup: 0,
                key_len: LOST_KEY.len() as u32,
            },
            &lost_row(state),
        )
        .expect("lookup");
    from_core(call, plane::P_LOOKUP, &answer)
}

fn count(out: &Reply, wanted: u16) -> usize {
    Records::new(out.as_bytes())
        .flatten()
        .filter(|record| record.tag == wanted)
        .count()
}

#[test]
fn a_lost_state_is_judged_against_the_row_that_won() {
    for (winner, commits, state) in [
        ("working", 1, Some("input-required")),
        ("completed", 0, None),
    ] {
        let mut call = moving_call();
        let asked = lose_commit(&mut call);
        assert_eq!(count(&asked, tag::LOOKUP), 1, "{winner}");
        assert_eq!(count(&asked, tag::COMMIT), 0, "{winner}");
        assert!(call.refreshing, "{winner}: the answer is awaited");

        let written = reload(&mut call, winner);
        assert!(!call.refreshing, "{winner}");
        assert_eq!(count(&written, tag::COMMIT), commits, "{winner}");
        assert_eq!(count(&written, tag::STORE), 0, "{winner}");
        assert_eq!(call.pending_state, state, "{winner}");
    }

    // A row that is gone is not written again.
    let mut call = moving_call();
    lose_commit(&mut call);
    let written = from_core(&mut call, plane::P_LOOKUP, &Reply::new());
    assert!(!call.refreshing);
    assert_eq!(count(&written, tag::COMMIT), 0);
    assert_eq!(count(&written, tag::STORE), 0);
}

#[test]
fn a_store_that_refuses_every_commit_is_not_asked_forever() {
    let mut call = moving_call();
    for _ in 0..RELOADS_MAX {
        assert_eq!(count(&lose_commit(&mut call), tag::LOOKUP), 1);
        assert_eq!(count(&reload(&mut call, "working"), tag::COMMIT), 1);
    }
    assert_eq!(count(&lose_commit(&mut call), tag::LOOKUP), 0);
    assert!(!call.refreshing);
    assert!(call.pending_records.is_empty());
}

#[test]
fn batched_state_transitions_preserve_pending_context() {
    let a2a = super::trust_gate_tests::a2a("cert_spki", "0s");
    let key = "task/public";
    let (_, initial) = task::record_bound(
        "public",
        "vendor",
        Some("submitted"),
        "far",
        Some(41),
        None,
        None,
    );
    let mut call = Call {
        op: Op::Subscribe,
        stage: Stage::Looking,
        task: Some("public".into()),
        ..Call::default()
    };
    let mut lookup = Reply::new();
    lookup
        .put_pod_tail(
            tag::LOOKUP_HIT,
            &LookupHit {
                lookup: 0,
                key_len: key.len() as u32,
            },
            &initial,
        )
        .expect("lookup");
    a2a.core_answer(
        &mut call,
        plane::P_LOOKUP,
        lookup.as_bytes(),
        &mut Reply::new(),
        &unhashed,
        unexpected_push_nonce,
    )
    .expect("lookup answer");
    assert!(call.held_context.is_none());

    let mut out = Reply::new();
    record_task(
        &HOST,
        &mut call,
        &mut out,
        task::Seen {
            id: Some("far".into()),
            context: Some("ctx-1".into()),
            state: Some("working"),
        },
        None,
    )
    .expect("first transition introduces context");
    record_task(
        &HOST,
        &mut call,
        &mut out,
        task::Seen {
            id: Some("far".into()),
            context: None,
            state: Some("completed"),
        },
        None,
    )
    .expect("second transition omits context");

    let commits: Vec<_> = Records::new(out.as_bytes())
        .flatten()
        .filter(|r| r.tag == tag::COMMIT)
        .map(|commit| {
            let (_, ops) = commit
                .pod_tail::<plane::CommitRec>()
                .expect("commit header");
            let mut ops = Records::new(ops).map(|op| op.expect("op"));
            let pred = ops.next().expect("predicate");
            assert_eq!(pred.tag, generic::REC_PRED);
            let (_, expected) = pred.pod_tail::<RecPredRec>().expect("pred");
            let put = ops.next().expect("put");
            assert_eq!(put.tag, generic::REC_PUT);
            let (_, replacement) = put.pod_tail::<RecPutRec>().expect("put");
            assert!(ops.next().is_none());
            (expected.to_vec(), replacement.to_vec())
        })
        .collect();
    assert_eq!(
        commits.len(),
        2,
        "both transitions emit chained CAS commits"
    );

    let (pred1, put1) = &commits[0];
    let (pred2, put2) = &commits[1];
    assert_eq!(pred1, &initial);
    assert_eq!(pred2, put1, "second CAS chains directly off first put");

    let held1 = task::held(&put1[key.len()..]).expect("first persisted row");
    assert_eq!(held1.state, Some("working"));
    assert_eq!(held1.context.as_deref(), Some("ctx-1"));

    let held2 = task::held(&put2[key.len()..]).expect("second persisted row");
    assert_eq!(held2.state, Some("completed"));
    assert_eq!(
        held2.context.as_deref(),
        Some("ctx-1"),
        "batched transition omitting context must preserve pending context"
    );
    assert!(
        call.pending_records
            .values()
            .all(|pending| pending.chain_context == "ctx-1"),
        "stream chain transitions must retain pending context"
    );
}

#[test]
fn task_lookup_rejects_mismatched_tenant() {
    let a2a = super::trust_gate_tests::a2a("cert_spki", "0s");
    let (key_len, record) = task::record_bound(
        "public",
        "vendor",
        Some("working"),
        "far",
        Some(41),
        Some("ctx"),
        Some("tenant-a"),
    );
    let run_lookup = |tenant: Option<&str>| {
        let mut call = Call {
            op: Op::GetTask,
            v1: true,
            stage: Stage::Looking,
            task: Some("public".into()),
            tenant: tenant.map(str::to_owned),
            ..Call::default()
        };
        let mut lookup = Reply::new();
        lookup
            .put_pod_tail(
                tag::LOOKUP_HIT,
                &LookupHit {
                    lookup: 0,
                    key_len: key_len as u32,
                },
                &record,
            )
            .expect("lookup");
        let mut out = Reply::new();
        a2a.core_answer(
            &mut call,
            plane::P_LOOKUP,
            lookup.as_bytes(),
            &mut out,
            &unhashed,
            unexpected_push_nonce,
        )
        .expect("lookup answer");
        (call, out)
    };

    let (ok_call, _) = run_lookup(Some("tenant-a"));
    assert_eq!(ok_call.held_tenant.as_deref(), Some("tenant-a"));
    assert_eq!(
        ok_call.ids.as_ref().and_then(|ids| ids.far.as_deref()),
        Some("far")
    );
    assert!(!ok_call.responded);

    for wrong in [Some("tenant-b"), None] {
        let (bad_call, out) = run_lookup(wrong);
        assert!(
            bad_call.responded,
            "mismatched tenant {wrong:?} must be refused"
        );
        assert!(bad_call.ids.is_none());
        let body = Records::new(out.as_bytes())
            .flatten()
            .find(|r| r.tag == tag::BODY)
            .expect("error body");
        assert!(
            std::str::from_utf8(body.body)
                .expect("utf8")
                .contains("TASK_NOT_FOUND"),
            "mismatched tenant {wrong:?} must answer TASK_NOT_FOUND"
        );
    }
}

#[test]
fn rest_v1_create_then_get_finds_tenanted_task() {
    let a2a = super::trust_gate_tests::a2a("cert_spki", "0s");
    let (key_len, record) = task::record_bound(
        "public",
        "vendor",
        Some("working"),
        "far",
        Some(41),
        Some("ctx"),
        Some("acme"),
    );
    let mut call = Call {
        op: Op::GetTask,
        binding: Binding::Rest,
        v1: true,
        stage: Stage::Looking,
        task: Some("public".into()),
        tail: "/tasks/public".to_owned(),
        ..Call::default()
    };
    let mut lookup = Reply::new();
    lookup
        .put_pod_tail(
            tag::LOOKUP_HIT,
            &LookupHit {
                lookup: 0,
                key_len: key_len as u32,
            },
            &record,
        )
        .expect("lookup");
    let mut out = Reply::new();
    a2a.core_answer(
        &mut call,
        plane::P_LOOKUP,
        lookup.as_bytes(),
        &mut out,
        &unhashed,
        unexpected_push_nonce,
    )
    .expect("lookup answer");
    assert!(
        !call.responded,
        "REST v1 GetTask without tenant must find tenanted task"
    );
    assert_eq!(call.held_tenant.as_deref(), Some("acme"));
    assert_eq!(
        call.ids.as_ref().and_then(|ids| ids.far.as_deref()),
        Some("far")
    );
    let sent = leg::request_bound(
        Op::GetTask,
        Leg::new(Binding::Rest, true),
        Leg::new(Binding::JsonRpc, true),
        b"",
        "/tasks/far",
        Some("7"),
        Some(leg::TaskBinding {
            far: "far",
            tenant: call.held_tenant.as_deref(),
        }),
    )
    .expect("cross-binding REST v1 GetTask must not fail held-tenant mismatch");
    let rpc: Value = crate::json::from_slice(&sent.body).expect("jsonrpc outbound body");
    assert_eq!(
        rpc["params"]["tenant"].as_str(),
        Some("acme"),
        "JSON-RPC v1 outbound must carry the bound tenant"
    );

    let card: Value = crate::json::from_slice(
        br#"{"supportedInterfaces":[{"url":"https://agent.example/a2a","protocolBinding":"HTTP+JSON","protocolVersion":"1.0"}]}"#,
    )
    .expect("REST 1.0 card");
    call.http_method = "GET";
    call.take_leg(leg::declared(&card), &leg::Paths::of(&card))
        .expect("declared REST 1.0 interface must match relay leg");
    assert!(
        call.far.is_none(),
        "matching REST 1.0 interface stays on the relay leg"
    );
    let mut rest_out = Reply::new();
    encode_call(&mut call, "/a2a", &mut rest_out, true)
        .expect("encode_call REST v1 GetTask must forward bound tenant");
    let outbound_path = Records::new(rest_out.as_bytes())
        .flatten()
        .find(|record| record.tag == generic::H_PATH)
        .map(|record| String::from_utf8_lossy(record.body).into_owned());
    assert_eq!(
        outbound_path.as_deref(),
        Some("/a2a/acme/tasks/far"),
        "REST v1 outbound H_PATH must carry /acme/tasks/far"
    );
}
