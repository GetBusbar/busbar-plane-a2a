// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! WBS P r12 (d): a task's record lives until the plane sees it end, then for the terminal TTL; each state the
//! plane sees the task in is one entry of its event chain. A task's id is busbar's own, never the agent's (docs/a2a.md
//! "Task ids"). Pure functions, no host.

use sonic_rs::JsonValueTrait;

use crate::task::{
    chain_key, event_entry, event_kind, event_to_caller, heard, held, is_terminal, mint,
    record_key, record_stamped, state_word, tail_to_agent, to_agent, to_caller, ttl_for, Ids, Seen,
    MINT_BYTES, TERMINAL_TTL_S,
};

/// What one answer says about its task.
fn seen_in(body: &[u8]) -> Seen {
    heard(body, &[])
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

/// The head of a long answer ends where the capture bound falls, which can be inside a character: the events
/// before the cut are still read.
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

/// What one JSON text says at `pointer` (a path of object keys and array indexes), as text.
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

/// docs/a2a.md "Task ids": an agent that answers task id "1" yields busbar's 22-character id to the caller; a get
/// naming "1" finds no record (TASK_NOT_FOUND); a get naming the minted id reaches the agent as "1".
#[test]
fn an_agent_task_id_never_reaches_the_caller_and_the_minted_id_reaches_the_agent_as_its_own() {
    let ours = mint(&[0x5a; MINT_BYTES]);
    assert_eq!(ours.len(), 22);
    let mut ids = Ids::fresh(ours.clone());
    let answer = br#"{"jsonrpc":"2.0","id":"1","result":{"kind":"task","id":"1","contextId":"1","status":{"state":"submitted","message":{"kind":"message","messageId":"m","taskId":"1","contextId":"1","parts":[{"kind":"data","data":{"taskId":"1"}}]}},"history":[{"messageId":"h","taskId":"1","referenceTaskIds":["1","elsewhere"]}]}}"#;
    let relayed = to_caller(answer, &mut ids).expect("a JSON answer is rewritten");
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
    let (key_len, tail) = record_stamped(&ours, "planner", Some("submitted"), "1", None);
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
    let sent = to_agent(true, get.as_bytes(), &ours, far).expect("spliced");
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
    let sent = to_agent(true, named.as_bytes(), &ours, far).expect("spliced");
    assert_eq!(
        text_at(&sent, &["params", "name"]).as_deref(),
        Some("tasks/1")
    );
    let foreign = r#"{"jsonrpc":"2.0","id":2,"method":"tasks/get","params":{"id":"1"}}"#;
    assert!(
        to_agent(true, foreign.as_bytes(), &ours, far).is_none(),
        "only busbar's id is spliced"
    );
    let more = format!(
        r#"{{"message":{{"messageId":"m2","taskId":"{ours}","contextId":"{ours}","referenceTaskIds":["{ours}","x"]}}}}"#
    );
    let sent = to_agent(false, more.as_bytes(), &ours, far).expect("spliced");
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
    assert_eq!(held.far, Some("id\nwith\nbreaks"));
}

#[test]
fn a_stream_event_and_a_continued_task_leave_under_busbars_id() {
    let ours = mint(&[1; MINT_BYTES]);
    let mut ids = Ids::held(ours.clone(), "far-1".to_owned());
    let event = b"event: update\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"statusUpdate\":\r\ndata: {\"taskId\":\"far-1\",\"contextId\":\"ctx\",\"status\":{\"state\":\"TASK_STATE_WORKING\"}}}}\r\n\r\n";
    let relayed = event_to_caller(event, &mut ids);
    let text = std::str::from_utf8(&relayed).expect("utf-8");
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
    // An answer naming another id of the agent's still leaves as the task this call is about.
    let other =
        to_caller(br#"{"task":{"id":"far-2","contextId":"far-1"}}"#, &mut ids).expect("json");
    assert_eq!(
        text_at(&other, &["task", "id"]).as_deref(),
        Some(ours.as_str())
    );
    assert_eq!(
        text_at(&other, &["task", "contextId"]).as_deref(),
        Some(ours.as_str())
    );
    assert_eq!(ids.far.as_deref(), Some("far-1"));
    // Not JSON: nothing to rewrite.
    assert!(to_caller(b"upstream exploded", &mut ids).is_none());
}

/// The status time and context a record keeps round-trip whatever the context holds, and a record from before
/// they were kept still reads.
#[test]
fn record_keeps_status_time_and_context_and_reads_the_old_form() {
    for context in ["ctx-1", "a\nb", "100%0A", "x\u{1f}y", ""] {
        let (key_len, tail) = record_stamped(
            "o",
            "planner",
            Some("working"),
            "far\nid",
            Some((42, context)),
        );
        let held = held(&tail[key_len..]).expect("a record");
        assert_eq!(held.agent, "planner");
        assert_eq!(held.state, Some("working"));
        assert_eq!(held.far, Some("far\nid"));
        assert_eq!(held.at, Some(42));
        assert_eq!(
            held.context.as_deref(),
            Some(context).filter(|c| !c.is_empty())
        );
    }
    let (key_len, tail) = record_stamped("o", "planner", Some("working"), "far", None);
    let old = held(&tail[key_len..]).expect("an old record");
    assert_eq!(
        (old.state, old.at, old.context),
        (Some("working"), None, None)
    );
}

#[test]
fn sse_boundaries_follow_wire_order_at_every_chunk_split() {
    use crate::session::complete_events;
    let events: &[&[u8]] = &[b"data: {}\r\n\r\n", b"data: {}\n\n", b"data: {}\r\n\n"];
    let wire = events.concat();
    assert_eq!(complete_events(&wire, 0).collect::<Vec<_>>(), events);
    for split in 0..=wire.len() {
        let mut pending = wire[..split].to_vec();
        let mut found = Vec::new();
        let mut consumed = 0;
        for event in complete_events(&pending, 0) {
            found.push(event.to_vec());
            consumed += event.len();
        }
        pending.drain(..consumed);
        let searched = pending.len();
        pending.extend_from_slice(&wire[split..]);
        found.extend(complete_events(&pending, searched).map(<[u8]>::to_vec));
        assert_eq!(found, events, "split {split}");
    }
}

#[test]
fn multiline_sse_tracks_latest_state_and_preserves_tail_priority() {
    let head = b"data: {\n data: ignored\ndata: \"id\":\"t\",\ndata: \"contextId\":\"c\",\ndata: \"status\":{\"state\":\"working\"}}\n\n";
    let tail =
        b"data: {\r\ndata: \"id\":\"t\",\r\ndata: \"status\":{\"state\":\"completed\"}}\r\n\r\n";
    assert_eq!(
        heard(&[head.as_slice(), tail.as_slice()].concat(), &[]).state,
        Some("completed")
    );
    let seen = heard(head, tail);
    assert_eq!(seen.id.as_deref(), Some("t"));
    assert_eq!(seen.context.as_deref(), Some("c"));
    assert_eq!(seen.state, Some("completed"));
    assert_eq!(ttl_for(seen.state), TERMINAL_TTL_S);
}

#[test]
fn sse_data_removes_only_one_ascii_space() {
    use crate::session::event_data;
    assert_eq!(
        event_data([b"data:  x".as_slice()].into_iter())
            .unwrap()
            .as_ref(),
        b" x"
    );
    assert_eq!(
        event_data([b"data:\tx".as_slice()].into_iter())
            .unwrap()
            .as_ref(),
        b"\tx"
    );
}

#[test]
fn unframed_sse_payload_waits_for_its_blank_line() {
    let complete =
        b"data: {\"id\":\"t\",\"contextId\":\"c\",\"status\":{\"state\":\"working\"}}\n\n";
    let partial = b"data: {\"id\":\"t\",\"status\":{\"state\":\"completed\"}}\n";
    let mut stream = [complete.as_slice(), partial.as_slice()].concat();
    assert_eq!(heard(&stream, &[]).state, Some("working"));
    assert_eq!(heard(partial, &[]), Seen::default());
    stream.extend_from_slice(b"data: additional payload\n\n");
    assert_eq!(heard(&stream, &[]).state, Some("working"));
    let framed = [partial.as_slice(), b"\n"].concat();
    assert_eq!(heard(&framed, &[]).state, Some("completed"));
}

#[test]
fn sse_all_line_endings_and_chunk_boundaries() {
    use crate::session::complete_events;
    for first in ["\n", "\r", "\r\n"] {
        for second in ["\n", "\r", "\r\n"] {
            if first == "\r" && second == "\n" {
                continue;
            }
            let wire = format!("data: {{}}{first}{second}data: {{}}\n\n").into_bytes();
            for split in 0..=wire.len() {
                let mut held = wire[..split].to_vec();
                let mut got = Vec::new();
                let mut done = 0;
                for event in complete_events(&held, 0) {
                    got.push(event.to_vec());
                    done += event.len();
                }
                held.drain(..done);
                let searched = held.len();
                held.extend_from_slice(&wire[split..]);
                got.extend(complete_events(&held, searched).map(<[u8]>::to_vec));
                assert_eq!(got.concat(), wire, "{first:?} {second:?} at {split}");
                assert_eq!(got.len(), 2, "{first:?} {second:?} at {split}");
            }
        }
    }
}

#[test]
fn bare_cr_multiline_event_is_rewritten_and_observed() {
    let event = b"data: {\rdata: \"id\":\"far\",\rdata: \"status\":{\"state\":\"completed\"}}\r\r";
    let mut ids = Ids::fresh("ours".into());
    let body = event_to_caller(event, &mut ids);
    assert_eq!(ids.far.as_deref(), Some("far"));
    assert!(String::from_utf8_lossy(&body).contains("ours"));
}
