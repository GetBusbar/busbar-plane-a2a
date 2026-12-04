// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Unit tests for task record encoding, event chain entries, and Busbar-minted task ID translation.

use crate::proto::Op;
use crate::task::{
    chain_key, event_entry, event_kind, event_to_caller, heard, held, is_terminal, mint, moves,
    record, record_bound, record_key, record_stamped, state_word, tail_to_agent, to_agent,
    to_caller, ttl_for, Ids, RequestRewriteError, Seen, MINT_BYTES, TERMINAL_TTL_S,
};

fn seen_in(body: &[u8]) -> Seen {
    heard(body, &[]).0
}

#[test]
fn both_spellings_of_a_state_are_one_state() {
    for (v03, v10) in [
        ("submitted", "TASK_STATE_SUBMITTED"),
        ("working", "TASK_STATE_WORKING"),
        ("input-required", "TASK_STATE_INPUT_REQUIRED"),
        ("auth-required", "TASK_STATE_AUTH_REQUIRED"),
        ("completed", "TASK_STATE_COMPLETED"),
        ("failed", "TASK_STATE_FAILED"),
        ("canceled", "TASK_STATE_CANCELED"),
        ("rejected", "TASK_STATE_REJECTED"),
    ] {
        assert_eq!(state_word(v03), Some(v03));
        assert_eq!(state_word(v10), Some(v03));
    }
    assert_eq!(state_word("TASK_STATE_UNSPECIFIED"), None);
    assert_eq!(state_word("done"), None);
}

#[test]
fn an_active_task_never_expires_and_a_terminal_one_keeps_the_terminal_ttl() {
    assert_eq!(ttl_for(None), 0);
    for active in ["submitted", "working", "input-required", "auth-required"] {
        assert!(!is_terminal(active));
        assert_eq!(ttl_for(Some(active)), 0, "{active}");
    }
    for terminal in ["completed", "failed", "canceled", "rejected"] {
        assert!(is_terminal(terminal));
        assert_eq!(ttl_for(Some(terminal)), TERMINAL_TTL_S, "{terminal}");
    }
    assert_eq!(TERMINAL_TTL_S, 300);
}

#[test]
fn the_record_and_the_chain_have_their_own_keys() {
    assert_eq!(record_key("t1"), "task/t1");
    assert_eq!(chain_key("t1"), "task_event/t1");
}

#[test]
fn an_event_kind_names_the_move() {
    assert_eq!(event_kind(None, "submitted"), "task.submitted");
    assert_eq!(event_kind(Some("submitted"), "working"), "task.working");
    assert_eq!(
        event_kind(Some("input-required"), "working"),
        "task.resumed"
    );
    assert_eq!(event_kind(Some("auth-required"), "working"), "task.resumed");
    assert_eq!(
        event_kind(Some("working"), "input-required"),
        "task.interrupted"
    );
    for terminal in ["completed", "failed", "canceled", "rejected"] {
        assert_eq!(event_kind(Some("working"), terminal), "task.terminal");
    }
}

#[test]
fn a_chain_entry_length_prefixes_every_field() {
    let entry = event_entry(160, "task.working", "ctx-1", "planner", "working");
    let mut want = Vec::new();
    for field in ["160", "task.working", "ctx-1", "planner", "working"] {
        want.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
        want.extend_from_slice(field.as_bytes());
    }
    assert_eq!(entry, want);
    // A field boundary cannot be moved by the content: "ab"+"c" and "a"+"bc" differ.
    assert_ne!(
        event_entry(1, "ab", "c", "x", "working"),
        event_entry(1, "a", "bc", "x", "working")
    );
}

#[test]
fn a_task_is_read_in_every_answer_shape() {
    let want = |id: &str, ctx: &str, state: &'static str| Seen {
        id: Some(id.to_owned()),
        context: Some(ctx.to_owned()),
        state: Some(state),
    };
    // JSON-RPC v1.0 `{task}` and a bare task (v0.3, and HTTP+JSON).
    assert_eq!(
        seen_in(br#"{"jsonrpc":"2.0","id":1,"result":{"task":{"id":"t1","contextId":"c1","status":{"state":"TASK_STATE_WORKING"}}}}"#),
        want("t1", "c1", "working")
    );
    assert_eq!(
        seen_in(br#"{"jsonrpc":"2.0","id":1,"result":{"kind":"task","id":"t1","contextId":"c1","status":{"state":"completed"}}}"#),
        want("t1", "c1", "completed")
    );
    assert_eq!(
        seen_in(br#"{"id":"t2","contextId":"c2","status":{"state":"TASK_STATE_FAILED"}}"#),
        want("t2", "c2", "failed")
    );
    // A message result names no task.
    assert_eq!(
        seen_in(br#"{"jsonrpc":"2.0","id":1,"result":{"message":{"messageId":"m1","parts":[]}}}"#),
        Seen::default()
    );
    assert_eq!(
        seen_in(br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"no"}}"#),
        Seen::default()
    );
}

#[test]
fn a_stream_is_folded_in_order_and_its_last_state_wins() {
    let stream = concat!(
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"task\":{\"id\":\"t1\",\"contextId\":\"c1\",\"status\":{\"state\":\"TASK_STATE_SUBMITTED\"}}}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"statusUpdate\":{\"taskId\":\"t1\",\"contextId\":\"c1\",\"status\":{\"state\":\"TASK_STATE_WORKING\"}}}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"artifactUpdate\":{\"taskId\":\"t1\",\"artifact\":{\"artifactId\":\"a\"}}}}\n\n",
        "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"status-update\",\"taskId\":\"t1\",\"contextId\":\"c1\",\"status\":{\"state\":\"completed\"}}}\n\n",
    );
    assert_eq!(
        seen_in(stream.as_bytes()),
        Seen {
            id: Some("t1".to_owned()),
            context: Some("c1".to_owned()),
            state: Some("completed"),
        }
    );
}

#[test]
fn a_stream_cut_inside_a_character_still_yields_the_events_before_the_cut() {
    let mut head = b"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"task\":{\"id\":\"t1\",\"contextId\":\"c1\",\"status\":{\"state\":\"TASK_STATE_WORKING\"}}}}\n\n".to_vec();
    // The next event is cut inside the two-byte `é`.
    head.extend_from_slice(b"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"message\":{\"parts\":[{\"text\":\"caf\xc3");
    let seen = seen_in(&head);
    assert_eq!(seen.id.as_deref(), Some("t1"));
    assert_eq!(seen.context.as_deref(), Some("c1"));
    assert_eq!(seen.state, Some("working"));
}

fn text_at(json: &[u8], pointer: &[&str]) -> Option<String> {
    let mut at = &crate::json::parse(json).expect("json");
    for step in pointer {
        at = match step.parse::<usize>() {
            Ok(i) => at.get(i)?,
            Err(_) => at.get(*step)?,
        };
    }
    at.as_str().map(str::to_owned)
}

#[test]
fn an_agent_task_id_never_reaches_the_caller_and_the_minted_id_reaches_the_agent_as_its_own() {
    let ours = mint(&[0x5a; MINT_BYTES]);
    assert_eq!(ours.len(), 22);
    let mut ids = Ids::fresh(ours.clone());
    let answer = br#"{"jsonrpc":"2.0","id":"1","result":{"kind":"task","id":"1","contextId":"1","status":{"state":"submitted","message":{"kind":"message","messageId":"m","taskId":"1","contextId":"1","parts":[{"kind":"data","data":{"taskId":"1"}}]}},"history":[{"messageId":"h","taskId":"1","referenceTaskIds":["1","elsewhere"]}]}}"#;
    let relayed = to_caller(answer, &mut ids, None).expect("a JSON answer is rewritten");
    assert_eq!(ids.far.as_deref(), Some("1"), "the agent's id is held");
    // The JSON-RPC id is the caller's own, and a data part is the agent's content: neither is a task id.
    assert_eq!(text_at(&relayed, &["id"]).as_deref(), Some("1"));
    let data = [
        "result", "status", "message", "parts", "0", "data", "taskId",
    ];
    assert_eq!(text_at(&relayed, &data).as_deref(), Some("1"));
    for at in [
        &["result", "id"][..],
        &["result", "contextId"],
        &["result", "status", "message", "taskId"],
        &["result", "status", "message", "contextId"],
        &["result", "history", "0", "taskId"],
        &["result", "history", "0", "referenceTaskIds", "0"],
    ] {
        assert_eq!(
            text_at(&relayed, at).as_deref(),
            Some(ours.as_str()),
            "{at:?}"
        );
    }
    // A reference to a task busbar cannot name for this caller is not relayed.
    assert_eq!(
        text_at(
            &relayed,
            &["result", "history", "0", "referenceTaskIds", "1"]
        ),
        None
    );

    // The record is made under busbar's id and holds the agent's.
    let (key_len, tail) = record(&ours, "planner", Some("submitted"), "1");
    let store =
        std::collections::HashMap::from([(tail[..key_len].to_vec(), tail[key_len..].to_vec())]);
    assert!(
        !store.contains_key(record_key("1").as_bytes()),
        "get with \"1\" is TASK_NOT_FOUND"
    );
    let held = held(&store[record_key(&ours).as_bytes()]).expect("the minted id's record");
    assert_eq!(held.agent, "planner");
    assert_eq!(held.state, Some("submitted"));
    let far = held.far.expect("the agent's id");
    assert_eq!(far, "1");

    // A get naming the minted id reaches the agent as "1", in every binding's shape.
    let get =
        format!(r#"{{"jsonrpc":"2.0","id":2,"method":"tasks/get","params":{{"id":"{ours}"}}}}"#);
    let sent = rewrite_body(Op::GetTask, true, get.as_bytes(), Some((&ours, &far)), 1024)
        .expect("in budget")
        .expect("spliced");
    assert_eq!(text_at(&sent, &["params", "id"]).as_deref(), Some("1"));
    assert_eq!(
        crate::json::parse(&sent)
            .expect("json")
            .get("id")
            .and_then(|v| v.as_u64()),
        Some(2),
        "the JSON-RPC id is the caller's"
    );
    let named = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"GetTask","params":{{"name":"tasks/{ours}"}}}}"#
    );
    let sent = rewrite_body(
        Op::GetTask,
        true,
        named.as_bytes(),
        Some((&ours, &far)),
        1024,
    )
    .expect("in budget")
    .expect("spliced");
    assert_eq!(
        text_at(&sent, &["params", "name"]).as_deref(),
        Some("tasks/1")
    );
    let foreign = r#"{"jsonrpc":"2.0","id":2,"method":"tasks/get","params":{"id":"1"}}"#;
    assert_eq!(
        rewrite_body(
            Op::GetTask,
            true,
            foreign.as_bytes(),
            Some((&ours, &far)),
            1024
        ),
        Err(RequestRewriteError::AmbiguousTask),
        "only the admitted task reaches the agent"
    );
    let more = format!(
        r#"{{"message":{{"messageId":"m2","taskId":"{ours}","contextId":"{ours}","referenceTaskIds":["{ours}","x"]}}}}"#
    );
    let sent = rewrite_body(Op::Send, false, more.as_bytes(), Some((&ours, &far)), 1024)
        .expect("in budget")
        .expect("spliced");
    assert_eq!(text_at(&sent, &["message", "taskId"]).as_deref(), Some("1"));
    assert_eq!(
        text_at(&sent, &["message", "contextId"]).as_deref(),
        Some("1")
    );
    assert_eq!(
        text_at(&sent, &["message", "referenceTaskIds", "0"]).as_deref(),
        Some("1")
    );
    assert_eq!(text_at(&sent, &["message", "referenceTaskIds", "1"]), None);
    assert_eq!(
        tail_to_agent(&format!("/tasks/{ours}:cancel"), &ours, "1").as_deref(),
        Some("/tasks/1:cancel")
    );
    assert_eq!(
        tail_to_agent(&format!("/tasks/{ours}?historyLength=2"), &ours, "a/b c").as_deref(),
        Some("/tasks/a%2Fb%20c?historyLength=2")
    );
    assert_eq!(
        tail_to_agent("/tasks/1", &ours, "1"),
        None,
        "a foreign id is not spliced"
    );
}

#[test]
fn a_minted_id_is_sixteen_bytes_in_unpadded_base64url() {
    assert_eq!(mint(&[0; MINT_BYTES]), "AAAAAAAAAAAAAAAAAAAAAA");
    assert_eq!(mint(&[0xff; MINT_BYTES]), "_____________________w");
    let mut counting = [0u8; MINT_BYTES];
    for (i, b) in counting.iter_mut().enumerate() {
        *b = u8::try_from(i * 17).expect("byte");
    }
    assert_eq!(mint(&counting), "ABEiM0RVZneImaq7zN3u_w");
}

#[test]
fn a_record_names_the_agents_id_or_none_to_send() {
    assert!(held(b"").is_none(), "a record names its agent");
    assert!(held(b"\nworking\n1").is_none(), "a record names its agent");
    for value in [
        &b"planner"[..],
        &b"planner\nworking"[..],
        &b"planner\nworking\n"[..],
    ] {
        let held = held(value).expect("a record");
        assert_eq!(held.agent, "planner");
        assert_eq!(held.far, None, "{value:?} names no agent's id");
    }
    let held = held(b"planner\n\nid\nwith\nbreaks").expect("record");
    assert_eq!(held.state, None);
    assert_eq!(held.far.as_deref(), Some("id\nwith\nbreaks"));
}

#[test]
fn a_record_rejects_unknown_states_and_reads_empty_ones() {
    assert!(held(b"planner\npaused\nfar").is_none());
    assert!(held(b"planner\npaused\x1f42\x1fctx\nfar").is_none());
    assert_eq!(held(b"planner").expect("legacy record").state, None);
    let stamped = held(b"planner\n\x1f42\x1fctx\nfar").expect("record with no state");
    assert_eq!(stamped.state, None);
    assert_eq!(stamped.at, Some(42));
    assert_eq!(stamped.context.as_deref(), Some("ctx"));
    assert_eq!(stamped.far.as_deref(), Some("far"));
}

#[test]
fn a_stream_event_and_a_continued_task_leave_under_busbars_id() {
    let ours = mint(&[1; MINT_BYTES]);
    let mut ids = Ids::held(ours.clone(), "far-1".to_owned());
    let event = b"event: update\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"statusUpdate\":\r\ndata: {\"taskId\":\"far-1\",\"contextId\":\"ctx\",\"status\":{\"state\":\"TASK_STATE_WORKING\"}}}}\r\n\r\n";
    let relayed = event_to_caller(event, &mut ids, None);
    let text = String::from_utf8(relayed).expect("utf-8");
    assert!(text.starts_with("event: update\n"), "{text}");
    assert!(text.ends_with("\n\n"), "{text}");
    let data = text
        .lines()
        .find_map(|line| line.strip_prefix("data: "))
        .expect("one data line");
    assert_eq!(
        text_at(data.as_bytes(), &["result", "statusUpdate", "taskId"]).as_deref(),
        Some(ours.as_str())
    );
    assert_eq!(
        text_at(data.as_bytes(), &["result", "statusUpdate", "contextId"]).as_deref(),
        Some("ctx"),
        "a context that is not the agent's task id is the caller's to read"
    );
    // Once `ids.far` is bound to `far-1`, an answer naming another upstream id (`far-2`) must NOT
    // be rewritten into `ours`, while a `contextId` matching `far-1` still maps to `ours`.
    let other = to_caller(
        br#"{"task":{"id":"far-2","contextId":"far-1"}}"#,
        &mut ids,
        None,
    )
    .expect("json");
    assert_eq!(text_at(&other, &["task", "id"]).as_deref(), Some("far-2"));
    assert_eq!(
        text_at(&other, &["task", "contextId"]).as_deref(),
        Some(ours.as_str())
    );
    assert_eq!(ids.far.as_deref(), Some("far-1"));
    // Not JSON: nothing to rewrite.
    assert!(to_caller(b"upstream exploded", &mut ids, None).is_none());
}

#[test]
fn record_keeps_status_time_and_context_and_reads_the_old_form() {
    for context in ["ctx-1", "a\nb", "100%0A", "x\u{1f}y", ""] {
        let (key_len, tail) = record_stamped(
            "o",
            "planner",
            Some("working"),
            "far\nid",
            Some(42),
            Some(context),
        );
        let held = held(&tail[key_len..]).expect("a record");
        assert_eq!(held.agent, "planner");
        assert_eq!(held.state, Some("working"));
        assert_eq!(held.far.as_deref(), Some("far\nid"));
        assert_eq!(held.at, Some(42));
        assert_eq!(
            held.context.as_deref(),
            Some(context).filter(|c| !c.is_empty())
        );
    }
    let (key_len, tail) = record("o", "planner", Some("working"), "far");
    let old = held(&tail[key_len..]).expect("an old record");
    assert_eq!(
        (old.state, old.at, old.context, old.tenant),
        (Some("working"), None, None, None)
    );
}

#[test]
fn record_bound_round_trips_tenant_and_matches_record_stamped_when_absent() {
    for tenant in ["tenant-a", "team/a\nb", "100%1F", "x\u{1f}y", ""] {
        let (key_len, tail) = record_bound(
            "o",
            "planner",
            Some("working"),
            "far",
            Some(99),
            Some("ctx-1"),
            Some(tenant),
        );
        let parsed = held(&tail[key_len..]).expect("record");
        assert_eq!(parsed.agent, "planner");
        assert_eq!(parsed.state, Some("working"));
        assert_eq!(parsed.far.as_deref(), Some("far"));
        assert_eq!(parsed.at, Some(99));
        assert_eq!(parsed.context.as_deref(), Some("ctx-1"));
        assert_eq!(
            parsed.tenant.as_deref(),
            Some(tenant).filter(|t| !t.is_empty())
        );
    }
    assert_eq!(
        record_bound(
            "o",
            "planner",
            Some("working"),
            "far",
            Some(42),
            Some("ctx"),
            None
        ),
        record_stamped(
            "o",
            "planner",
            Some("working"),
            "far",
            Some(42),
            Some("ctx")
        ),
    );
}

#[test]
fn empty_remote_ids_never_become_a_new_public_mapping() {
    for (input, path) in [
        (
            r#"{"task":{"id":"","status":{"state":"working"}}}"#,
            ["task", "id"],
        ),
        (r#"{"message":{"taskId":""}}"#, ["message", "taskId"]),
        (
            r#"{"statusUpdate":{"taskId":""}}"#,
            ["statusUpdate", "taskId"],
        ),
    ] {
        let mut ids = Ids::fresh("public".to_owned());
        let answer = to_caller(input.as_bytes(), &mut ids, None).expect("JSON");
        let json: serde_json::Value = serde_json::from_slice(&answer).expect("rewritten JSON");
        assert_eq!(json[path[0]][path[1]], "");
        assert!(ids.far.is_none());
    }
}

#[test]
fn a_nested_message_can_only_reference_an_already_selected_task() {
    let nested = serde_json::json!({
        "taskId": "private", "contextId": "private", "referenceTaskIds": ["private"],
        "reference_task_ids": ["private"]
    });
    for wrap in ["task", "statusUpdate"] {
        for id in [None, Some("")] {
            let mut payload = serde_json::json!({"status": {"message": nested}});
            if wrap == "task" {
                payload["history"] = serde_json::json!([nested]);
            }
            if let Some(id) = id {
                payload[if wrap == "task" { "id" } else { "taskId" }] = id.into();
            }
            let answer = serde_json::json!({(wrap):payload});
            let mut ids = Ids::fresh("public".into());
            let result = to_caller(answer.to_string().as_bytes(), &mut ids, None).expect("answer");
            assert!(ids.far.is_none());
            let result = String::from_utf8(result).expect("JSON");
            assert!(
                !result.contains("private") && !result.contains("public"),
                "{result}"
            );
        }
    }
    let mut ids = Ids::fresh("public".into());
    let message = serde_json::json!({"message": nested});
    let answer = to_caller(message.to_string().as_bytes(), &mut ids, None).expect("answer");
    assert_eq!(ids.far.as_deref(), Some("private"));
    assert_eq!(
        text_at(&answer, &["message", "taskId"]).as_deref(),
        Some("public")
    );
    assert_eq!(
        text_at(&answer, &["message", "referenceTaskIds", "0"]).as_deref(),
        Some("public")
    );
}

fn rewrite_body(
    op: Op,
    rpc: bool,
    body: &[u8],
    named: Option<(&str, &str)>,
    limit: usize,
) -> Result<Option<Vec<u8>>, RequestRewriteError> {
    let root = crate::json::parse(body).expect("request JSON");
    to_agent(op, rpc, false, &root, named, limit)
}

#[test]
fn the_budget_counts_exact_escaped_json_and_resource_suffixes() {
    let body = br#"{"name":"tasks/local/child","id":"local","taskId":"local","message":{"taskId":"local","contextId":"local"}}"#;
    let expected = br#"{"name":"tasks/agent\"task/child","id":"agent\"task","taskId":"agent\"task","message":{"taskId":"agent\"task","contextId":"agent\"task"}}"#;
    let rewrite =
        |limit| rewrite_body(Op::Send, false, body, Some(("local", "agent\"task")), limit);
    assert_eq!(
        rewrite(expected.len()).expect("in budget").as_deref(),
        Some(expected.as_slice())
    );
    assert_eq!(rewrite(expected.len() - 1), Err(RequestRewriteError::Limit));
}

#[test]
fn duplicate_containers_and_reference_aliases_share_one_rewrite_budget() {
    let body = br#"{"params":{"message":{"taskId":"a","referenceTaskIds":["a","b"],"referenceTaskIds":7},"message":{"taskId":"a","reference_task_ids":["c","a"]}},"params":{"message":{"taskId":"a","referenceTaskIds":["a"],"reference_task_ids":null,"parts":[{"data":{"label":1,"label":2}}]}}}"#;
    let expected = br#"{"params":{"message":{"taskId":"agent-one","referenceTaskIds":["agent-one"],"referenceTaskIds":[]},"message":{"taskId":"agent-one","reference_task_ids":["agent-one"]}},"params":{"message":{"taskId":"agent-one","referenceTaskIds":["agent-one"],"reference_task_ids":null,"parts":[{"data":{"label":1,"label":2}}]}}}"#;
    let rewrite = |limit| rewrite_body(Op::Send, true, body, Some(("a", "agent-one")), limit);
    assert_eq!(
        rewrite(5 * "agent-one".len()),
        Err(RequestRewriteError::Limit)
    );
    assert_eq!(
        rewrite(expected.len()).expect("in budget").as_deref(),
        Some(expected.as_slice())
    );
}

#[test]
fn duplicate_direct_selectors_must_agree_with_the_admitted_task() {
    for body in [
        br#"{"params":{"message":{"taskId":"a","taskId":"b"}}}"#.as_slice(),
        br#"{"params":{"message":{"taskId":"a"},"message":{"taskId":"b"}}}"#,
        br#"{"params":{"message":{"taskId":"a"}},"params":{"message":{"taskId":"b"}}}"#,
    ] {
        assert_eq!(
            rewrite_body(Op::Send, true, body, Some(("a", "agent-one")), 256),
            Err(RequestRewriteError::AmbiguousTask)
        );
    }

    let conflicting = br#"{"params":{"name":"tasks/a/child","name":"tasks/b/child"}}"#;
    assert_eq!(
        rewrite_body(
            Op::GetTask,
            true,
            conflicting,
            Some(("a", "agent-one")),
            256
        ),
        Err(RequestRewriteError::AmbiguousTask)
    );
    let consistent = br#"{"params":{"id":"a","id":"a","name":"tasks/a/child"}}"#;
    let expected =
        br#"{"params":{"id":"agent-one","id":"agent-one","name":"tasks/agent-one/child"}}"#;
    assert_eq!(
        rewrite_body(Op::GetTask, true, consistent, Some(("a", "agent-one")), 256)
            .expect("consistent ids")
            .as_deref(),
        Some(expected.as_slice())
    );
}

#[test]
fn a_second_selector_naming_another_task_is_never_forwarded() {
    for body in [
        br#"{"params":{"id":"a","taskId":"b"}}"#.as_slice(),
        br#"{"params":{"id":"a","name":"tasks/b"}}"#,
    ] {
        assert_eq!(
            rewrite_body(Op::GetTask, true, body, Some(("a", "agent-one")), 256),
            Err(RequestRewriteError::AmbiguousTask),
            "{}",
            String::from_utf8_lossy(body)
        );
    }
}

#[test]
fn an_event_that_is_not_utf_8_never_carries_the_agents_task_id() {
    let event = b"data: {\"task\":{\"id\":\"far-1\",\"status\":{\"state\":\"TASK_STATE_WORKING\"},\"x\":\"\xff\"}}\n\n";
    let mut ids = Ids::held("ours-1".to_owned(), "far-1".to_owned());
    let out = event_to_caller(event, &mut ids, None);
    assert!(
        !out.windows(5).any(|w| w == b"far-1"),
        "{}",
        String::from_utf8_lossy(&out)
    );
}

#[test]
fn every_repeat_of_the_agents_task_id_is_rewritten() {
    let repeated =
        br#"{"task":{"id":"far-1","id":"far-1","status":{"state":"TASK_STATE_WORKING"}}}"#;
    let out = to_caller(repeated, &mut Ids::fresh("ours".to_owned()), None).expect("JSON");
    let text = String::from_utf8(out).expect("UTF-8");
    assert!(!text.contains("far-1"), "{text}");
}

#[test]
fn snake_case_ids_on_an_update_are_rewritten_and_bound() {
    let answer = br#"{"statusUpdate":{"task_id":"far-1","context_id":"far-1","status":{"state":"TASK_STATE_WORKING"}}}"#;
    let mut ids = Ids::fresh("ours".to_owned());
    let out = to_caller(answer, &mut ids, None).expect("JSON");
    let text = String::from_utf8(out).expect("UTF-8");
    assert!(!text.contains("far-1"), "{text}");
    assert_eq!(ids.far.as_deref(), Some("far-1"));
}

#[test]
fn fresh_references_are_removed_and_unchanged_source_bytes_are_borrowed() {
    let body = br#"{"message":{"referenceTaskIds":["a"],"reference_task_ids":["b"],"contextId":"context"}}"#;
    let expected =
        br#"{"message":{"referenceTaskIds":[],"reference_task_ids":[],"contextId":"context"}}"#;
    assert_eq!(
        rewrite_body(Op::Send, false, body, None, expected.len())
            .expect("in budget")
            .as_deref(),
        Some(expected.as_slice())
    );

    let opaque = format!(
        r#" {{ "message": {{ "parts": [{{"data": {{"taskId":"a","text":"{}"}}}}] }} }} "#,
        "ordinary text ".repeat(40)
    );
    let body = opaque.as_bytes();
    let rewritten = rewrite_body(Op::Send, false, body, None, 16).expect("unchanged");
    assert_eq!(rewritten.as_deref().unwrap_or(body), body);
    assert!(rewritten.is_none());
}

#[test]
fn to_caller_and_event_to_caller_avoid_dom_parsing() {
    let ours = mint(&[0x33; MINT_BYTES]);
    let mut ids = Ids::fresh(ours.clone());
    let answer = br#"{"jsonrpc":"2.0","id":1,"result":{"kind":"task","id":"far-9","contextId":"far-9","status":{"state":"working"}}}"#;
    let event = b"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"kind\":\"status-update\",\"taskId\":\"far-9\",\"contextId\":\"far-9\",\"status\":{\"state\":\"completed\"}}}\n\n";
    let mut seen_unary = Seen::default();
    let mut seen_event = Seen::default();

    let before = crate::json::PARSES.with(std::cell::Cell::get);
    let relayed = to_caller(answer, &mut ids, Some(&mut seen_unary)).expect("unary rewritten");
    let relayed_event = event_to_caller(event, &mut ids, Some(&mut seen_event));
    let after = crate::json::PARSES.with(std::cell::Cell::get);

    assert_eq!(
        after - before,
        0,
        "to_caller and event_to_caller must rewrite task IDs directly on the wire without DOM parsing"
    );
    assert_eq!(ids.far.as_deref(), Some("far-9"));
    assert_eq!(seen_unary.state, Some("working"));
    assert_eq!(seen_event.state, Some("completed"));
    assert_eq!(
        text_at(&relayed, &["result", "id"]).as_deref(),
        Some(ours.as_str())
    );
    let text = String::from_utf8(relayed_event).expect("utf-8");
    assert!(text.contains(&ours));
    assert!(!text.contains("far-9"));
}

#[test]
fn zero_dom_to_caller_matches_dom_oracle_on_adversarial_shapes() {
    use crate::json::{self, Value};

    fn oracle_task_slot(slot: Option<&mut Value>, ids: &mut Ids) {
        let Some(slot) = slot else { return };
        let Some(text) = slot.as_str().filter(|t| !t.is_empty()) else {
            return;
        };
        match ids.far.as_deref() {
            None => ids.far = Some(text.to_owned()),
            Some(expected) if expected != text => return,
            Some(_) => {}
        }
        *slot = Value::from(ids.ours.as_str());
    }

    fn oracle_context_slot(slot: Option<&mut Value>, ids: &Ids) {
        if let Some(slot) =
            slot.filter(|s| s.as_str().is_some_and(|t| ids.far.as_deref() == Some(t)))
        {
            *slot = Value::from(ids.ours.as_str());
        }
    }

    fn oracle_message(message: &mut Value, ids: &Ids) {
        let Some(fields) = message.as_object_mut() else {
            return;
        };
        let private_task = fields
            .get("taskId")
            .or_else(|| fields.get("task_id"))
            .and_then(|v| v.as_str())
            .filter(|id| !id.is_empty() && ids.far.as_deref() != Some(*id))
            .map(str::to_owned);
        fields.retain(|key, slot| {
            match key {
                "taskId" | "task_id" => match slot.as_str() {
                    Some("") => {}
                    Some(id) if ids.far.as_deref() == Some(id) => {
                        *slot = Value::from(ids.ours.as_str())
                    }
                    _ => return false,
                },
                "contextId" | "context_id" => {
                    if private_task
                        .as_deref()
                        .is_some_and(|id| slot.as_str() == Some(id))
                    {
                        return false;
                    }
                    oracle_context_slot(Some(slot), ids);
                }
                "referenceTaskIds" | "reference_task_ids" => {
                    let Some(refs) = slot.as_array_mut() else {
                        return false;
                    };
                    refs.retain_mut(|r| {
                        if r.as_str().is_some_and(|id| ids.far.as_deref() == Some(id)) {
                            *r = Value::from(ids.ours.as_str());
                            true
                        } else {
                            false
                        }
                    });
                }
                _ => {}
            }
            true
        });
    }

    fn oracle_to_caller(raw: &[u8], ids: &mut Ids, seen: &mut Seen) -> Option<Vec<u8>> {
        let mut root = json::parse(raw).ok()?;
        *seen = crate::task::seen(&root);
        let holder = if root.get("jsonrpc").is_some() {
            root.get_mut("result")?
        } else {
            &mut root
        };
        if let Some(task) = holder.get_mut("task") {
            oracle_task_slot(task.get_mut("id"), ids);
            oracle_context_slot(task.get_mut("contextId"), ids);
            if let Some(m) = task.get_mut("status").and_then(|s| s.get_mut("message")) {
                oracle_message(m, ids);
            }
            if let Some(h) = task.get_mut("history").and_then(Value::as_array_mut) {
                for m in h.iter_mut() {
                    oracle_message(m, ids);
                }
            }
        } else if let Some(upd) = holder.get_mut("statusUpdate") {
            oracle_task_slot(upd.get_mut("taskId"), ids);
            oracle_context_slot(upd.get_mut("contextId"), ids);
            if let Some(m) = upd.get_mut("status").and_then(|s| s.get_mut("message")) {
                oracle_message(m, ids);
            }
        } else if let Some(upd) = holder.get_mut("artifactUpdate") {
            oracle_task_slot(upd.get_mut("taskId"), ids);
            oracle_context_slot(upd.get_mut("contextId"), ids);
            if let Some(m) = upd.get_mut("status").and_then(|s| s.get_mut("message")) {
                oracle_message(m, ids);
            }
            oracle_task_slot(holder.get_mut("id"), ids);
        } else if let Some(msg) = holder.get_mut("message") {
            if ids.far.is_none() {
                ids.far = msg
                    .get("taskId")
                    .or_else(|| msg.get("task_id"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
            }
            oracle_message(msg, ids);
            oracle_task_slot(holder.get_mut("id"), ids);
        } else {
            match holder.get("kind").and_then(|k| k.as_str()) {
                Some("status-update") => {
                    oracle_task_slot(holder.get_mut("taskId"), ids);
                    oracle_context_slot(holder.get_mut("contextId"), ids);
                    if let Some(m) = holder.get_mut("status").and_then(|s| s.get_mut("message")) {
                        oracle_message(m, ids);
                    }
                }
                Some("artifact-update") => {
                    oracle_task_slot(holder.get_mut("taskId"), ids);
                    oracle_context_slot(holder.get_mut("contextId"), ids);
                    if let Some(m) = holder.get_mut("status").and_then(|s| s.get_mut("message")) {
                        oracle_message(m, ids);
                    }
                    oracle_task_slot(holder.get_mut("id"), ids);
                }
                Some("message") => {
                    if ids.far.is_none() {
                        ids.far = holder
                            .get("taskId")
                            .or_else(|| holder.get("task_id"))
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned);
                    }
                    oracle_message(holder, ids);
                    oracle_task_slot(holder.get_mut("id"), ids);
                }
                _ => {
                    oracle_task_slot(holder.get_mut("id"), ids);
                    oracle_context_slot(holder.get_mut("contextId"), ids);
                    if let Some(m) = holder.get_mut("status").and_then(|s| s.get_mut("message")) {
                        oracle_message(m, ids);
                    }
                    if let Some(h) = holder.get_mut("history").and_then(Value::as_array_mut) {
                        for m in h.iter_mut() {
                            oracle_message(m, ids);
                        }
                    }
                }
            }
        }
        json::to_vec(&root).ok()
    }

    // Include an object with > 16 members to exercise CanonicalMembers overflow spill.
    let wide = br#"{"k01":1,"k02":2,"k03":3,"k04":4,"k05":5,"k06":6,"k07":7,"k08":8,"k09":9,"k10":10,"k11":11,"k12":12,"k13":13,"k14":14,"k15":15,"k16":16,"k17":17,"k18":18,"id":"far-1","contextId":"far-1","status":{"state":"TASK_STATE_WORKING","message":{"taskId":"far-1","taskId":"priv","contextId":"priv","referenceTaskIds":["far-1","other",123,"far-1"],"reference_task_ids":"bad"}}}"#;

    let cases: &[&[u8]] = &[
        wide,
        br#"{"jsonrpc":"2.0","id":1,"result":{"task":{"\u0069d":"far-1","contextId":"far-1","status":{"state":"TASK_STATE_COMPLETED"},"history":[{"taskId":"far-1","contextId":"far-1","referenceTaskIds":["far-1","x"]},{"taskId":"priv","contextId":"priv","task_id":null}]}}}"#,
        br#"{"jsonrpc":"2.0","id":"req","result":{"artifactUpdate":{"taskId":"far-1","contextId":"far-1","artifact":{"name":"a\u0062c","score":1e2,"neg":-0}},"id":"far-1"}}"#,
        br#"{"jsonrpc":"2.0","id":null,"result":{"message":{"task_id":"far-1","context_id":"far-1","reference_task_ids":["far-1","other"]},"id":"far-1"}}"#,
        br#"{"kind":"message","taskId":"far-1","contextId":"far-1","referenceTaskIds":["far-1"],"id":"far-1"}"#,
        br#"{"kind":"artifact-update","taskId":"far-1","contextId":"ctx","id":"far-1"}"#,
        br#"{"kind":"status-update","taskId":"far-1","status":{"state":"input-required","message":{"taskId":"","contextId":"far-1"}}}"#,
        br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"nope"}}"#,
        br#"[1, 2.5, true, false, null, "hi\n"]"#,
        b"not json",
    ];

    for initial_far in [None, Some("far-1"), Some("other-bound")] {
        for &raw in cases {
            let mut ids_fast = match initial_far {
                Some(far) => Ids::held("ours\"id".to_owned(), far.to_owned()),
                None => Ids::fresh("ours\"id".to_owned()),
            };
            let mut ids_ref = ids_fast.clone();
            let mut seen_fast = Seen::default();
            let mut seen_ref = Seen::default();

            let actual = to_caller(raw, &mut ids_fast, Some(&mut seen_fast));
            let expected = oracle_to_caller(raw, &mut ids_ref, &mut seen_ref);
            assert_eq!(
                actual,
                expected,
                "wire mismatch for {}",
                String::from_utf8_lossy(raw)
            );
            assert_eq!(
                ids_fast,
                ids_ref,
                "ids mismatch for {}",
                String::from_utf8_lossy(raw)
            );
            assert_eq!(
                seen_fast,
                seen_ref,
                "seen mismatch for {}",
                String::from_utf8_lossy(raw)
            );
        }
    }
}

#[test]
fn a_task_moves_only_forward() {
    const ENDED: [&str; 4] = ["completed", "failed", "canceled", "rejected"];
    const ACTIVE: [&str; 4] = ["submitted", "working", "input-required", "auth-required"];
    for to in ENDED.into_iter().chain(ACTIVE) {
        assert!(moves(None, to), "a task with no state takes {to}");
        for from in ENDED {
            assert!(!moves(Some(from), to), "{from} is final, not {to}");
        }
        for from in ACTIVE {
            let allowed = from != to && to != "submitted";
            assert_eq!(moves(Some(from), to), allowed, "{from} to {to}");
        }
    }
}

#[test]
fn an_envelope_without_its_version_still_binds_the_task_in_its_result() {
    let mut ids = Ids::fresh("ours".to_owned());
    let mut seen = Seen::default();
    let answer = br#"{"id":"req-1","result":{"id":"far-1","status":{"state":"working"}}}"#;
    let out = to_caller(answer, &mut ids, Some(&mut seen)).expect("JSON");
    assert_eq!(ids.far.as_deref(), Some("far-1"));
    assert_eq!(seen.id.as_deref(), Some("far-1"));
    assert_eq!(text_at(&out, &["id"]).as_deref(), Some("req-1"));
    assert_eq!(text_at(&out, &["result", "id"]).as_deref(), Some("ours"));
}

#[test]
fn no_arm_or_repeat_of_an_answer_carries_the_agents_task_id() {
    for answer in [
        r#"{"task":{"id":"far-1","status":{"state":"working"}},"message":{"taskId":"far-1","parts":[]}}"#,
        r#"{"task":{"id":"far-1","history":[{"taskId":"far-1"}],"history":[{"taskId":"far-1"}]}}"#,
        r#"{"task":{"id":"far-1","status":{"message":{"taskId":"far-1"}},"status":{"message":{"taskId":"far-1"},"message":{"taskId":"far-1"}}}}"#,
        r#"{"statusUpdate":{"taskId":"far-1"},"artifactUpdate":{"taskId":"far-1"}}"#,
        r#"{"jsonrpc":"2.0","id":1,"result":{"id":"far-1"},"result":{"id":"far-1"}}"#,
    ] {
        let mut ids = Ids::held("ours".to_owned(), "far-1".to_owned());
        let out = to_caller(answer.as_bytes(), &mut ids, None).expect("JSON");
        let text = String::from_utf8(out).expect("UTF-8");
        assert!(!text.contains("far-1"), "{answer} left as {text}");
    }
}

#[test]
fn a_deep_answer_is_written_as_its_dom_would_be() {
    let depth = crate::json::MAX_JSON_DEPTH - 8;
    let mut inner = r#"{"b":"\u0041","a":[1.50,-0,1e2]}"#.to_owned();
    for _ in 0..depth {
        inner = format!(r#"{{ "z" : 1 , "x\"y" : {inner} }}"#);
    }
    let answer = format!(r#"{{"id":"far-1","metadata":{inner}}}"#);
    let out =
        to_caller(answer.as_bytes(), &mut Ids::fresh("far-1".to_owned()), None).expect("JSON");
    let dom = crate::json::parse(answer.as_bytes()).expect("JSON");
    assert_eq!(out, crate::json::to_vec(&dom).expect("JSON"));
}

#[test]
fn an_integer_past_64_bits_keeps_its_digits() {
    let answer =
        br#"{"jsonrpc":"2.0","id":123456789012345678901234567890,"result":{"id":"far-1"}}"#;
    let out = to_caller(answer, &mut Ids::fresh("ours".to_owned()), None).expect("JSON");
    let text = String::from_utf8(out).expect("UTF-8");
    assert!(
        text.contains(r#""id":123456789012345678901234567890"#),
        "{text}"
    );
}
