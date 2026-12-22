// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hook request projection and rewrite tests.

use crate::json::{self, Value};

use crate::projection::{
    self, project, rewritten, same_params, with_params, Params, Projection, Unfit,
};
use crate::proto::{Binding, Op};

fn params<'a>(
    binding: Binding,
    body: &'a [u8],
    task: Option<&str>,
    query: &str,
) -> Option<Params<'a>> {
    let read = crate::json::parse(body);
    projection::params(binding, body, task, query, || &read)
}

const PARAMS: &str =
    r#"{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"say \"hi\" ☃"}]}}"#;

fn rpc(params: &str) -> Vec<u8> {
    format!(r#"{{"jsonrpc":"2.0","id":7,"method":"SendMessage","params":{params}}}"#).into_bytes()
}

fn projected(binding: Binding, op: Op, body: &[u8]) -> Option<Projection> {
    params(binding, body, None, "").and_then(|p| project(&p, op))
}

fn content(conversation: &[u8]) -> String {
    let value: Value = json::from_slice(conversation).expect("the conversation is JSON");
    let messages = value["messages"].as_array().expect("a messages list");
    assert_eq!(messages.len(), 1, "one turn");
    assert_eq!(messages[0]["role"].as_str(), Some("user"));
    messages[0]["content"]
        .as_str()
        .expect("the content is text")
        .to_owned()
}

#[test]
fn the_params_are_one_user_turn_and_the_size_facts_count_their_text() {
    let p = projected(Binding::JsonRpc, Op::Send, &rpc(PARAMS)).expect("projected");
    assert_eq!(content(&p.conversation), PARAMS);
    assert_eq!(
        p.total_chars,
        u64::try_from(PARAMS.chars().count()).unwrap()
    );
    assert!(!p.stream);

    let p = projected(Binding::Grpc, Op::Stream, &rpc(PARAMS)).expect("projected");
    assert_eq!(content(&p.conversation), PARAMS);
    assert!(p.stream, "a streamed method says so");

    let p = projected(Binding::Rest, Op::Send, PARAMS.as_bytes()).expect("projected");
    assert_eq!(
        content(&p.conversation),
        PARAMS,
        "an HTTP+JSON body is the params"
    );
}

#[test]
fn absent_params_are_the_empty_object_and_a_bodyless_request_naming_no_task_is_not_projected() {
    let body = br#"{"jsonrpc":"2.0","id":7,"method":"GetExtendedAgentCard"}"#;
    let p = projected(Binding::JsonRpc, Op::ExtendedCard, body).expect("projected");
    assert_eq!(content(&p.conversation), "{}");
    assert_eq!(p.total_chars, 2);

    assert_eq!(projected(Binding::Rest, Op::GetTask, b""), None);
    assert_eq!(projected(Binding::JsonRpc, Op::Send, b"[1]"), None);
    assert_eq!(
        projected(Binding::JsonRpc, Op::Send, &rpc(r#""text""#)),
        None,
        "params that are not an object are not projected"
    );
}

#[test]
fn a_rewrite_reads_back_the_last_turns_params() {
    let object = format!(r#"{{"messages":[{{"role":"user","content":{PARAMS}}}]}}"#);
    let params = rewritten(object.as_bytes()).expect("an object content");
    assert_eq!(
        params.text(),
        PARAMS,
        "the hook's object, member order as written"
    );

    let text = br#"{"messages":[{"role":"user","content":"{\"a\":1}"},{"role":"user","content":"{\"b\":2}"}]}"#;
    let params = rewritten(text).expect("a JSON string content");
    assert_eq!(
        params.value().unwrap()["b"].as_u64(),
        Some(2),
        "the last turn's params"
    );

    let bare = br#"{"messages":[{"c":3}]}"#;
    let params = rewritten(bare).expect("a role-less turn is the params");
    assert_eq!(params.value().unwrap()["c"].as_u64(), Some(3));

    assert_eq!(
        rewritten(br#"{"messages":[{"role":"user","content":"[REDACTED]"}]}"#).err(),
        Some(Unfit::NoParams)
    );
    assert_eq!(
        rewritten(br#"{"messages":[{"role":"user","content":{"a":1}},{"role":"user"}]}"#).err(),
        Some(Unfit::NoParams),
        "a last turn with no content leaves no params"
    );
    assert_eq!(rewritten(b"not json").err(), Some(Unfit::Unreadable));
    assert_eq!(rewritten(br#"{"turns":[]}"#).err(), Some(Unfit::Unreadable));
}

#[test]
fn a_rewrite_replaces_the_params_and_keeps_every_other_member() {
    let params = Params::from_text(r#"{"x":1}"#).unwrap();
    let body = with_params(Binding::JsonRpc, &rpc(PARAMS), &params).expect("replaced");
    assert_eq!(body, rpc(r#"{"x":1}"#));

    let body = with_params(Binding::Rest, PARAMS.as_bytes(), &params).expect("replaced");
    assert_eq!(body, br#"{"x":1}"#);

    assert_eq!(
        with_params(Binding::Rest, b"", &params),
        None,
        "no params to replace"
    );
}

#[test]
fn a_bodyless_request_projects_its_jsonrpc_equivalent_params() {
    // Projects `id` first, followed by query params in URL order.
    let held = params(Binding::Rest, b"", Some("t1"), "historyLength=3").expect("params");
    assert_eq!(held.text(), r#"{"id":"t1","historyLength":3}"#);
    let body = rpc(r#"{"id":"t1","historyLength":3}"#);
    let rpc_params = params(Binding::JsonRpc, &body, Some("t1"), "").expect("params");
    assert_eq!(
        project(&held, Op::GetTask).map(|p| p.conversation),
        project(&rpc_params, Op::GetTask).map(|p| p.conversation),
        "the binding does not change what a hook sees"
    );

    let text = params(Binding::Rest, b"", Some("t%2F1"), "a%20b=c%C3%A9").expect("params");
    assert_eq!(
        text.text(),
        r#"{"id":"t%2F1","a b":"cé"}"#,
        "the query is decoded; the task is the path's"
    );
    assert_eq!(params(Binding::Rest, b"", Some("t1"), "x=%zz"), None);
    assert_eq!(
        params(Binding::Rest, b"", Some("t1"), "a=1&a=2"),
        None,
        "a repeated name is ambiguous"
    );
    assert_eq!(
        params(Binding::Rest, b"", Some("t1"), "id=t9"),
        None,
        "the query does not restate the path's id"
    );
    assert_eq!(params(Binding::Rest, b"", None, ""), None);
}

#[test]
fn same_params_ignore_member_order_only() {
    let a = Params::from_text(r#"{"id":"t1","historyLength":2}"#).unwrap();
    let b = Params::from_text(r#"{"historyLength":2,"id":"t1"}"#).unwrap();
    let c = Params::from_text(r#"{"historyLength":5,"id":"t1"}"#).unwrap();
    let d = Params::from_text(r#"{"id":"t1"}"#).unwrap();
    assert!(same_params(&a, &b));
    assert!(!same_params(&a, &c));
    assert!(!same_params(&a, &d));
}

#[test]
fn content_facts_count_the_submitted_message_and_its_own_parts() {
    let params =
        crate::json::parse(br#"{"message":{"parts":[{"text":"a"},{"data":{"parts":[1,2]}}]}}"#)
            .expect("params");
    let facts = crate::ir::ContentFacts::submission(Op::Send, Some(&params));
    assert_eq!((facts.messages, facts.parts), (1, 2));
    let facts = crate::ir::ContentFacts::submission(Op::GetTask, Some(&params));
    assert_eq!((facts.messages, facts.parts), (0, 0));
}

#[test]
fn a_body_repeating_params_takes_no_rewrite() {
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"parts":[{"text":"hidden"}]}},"params":{"message":{"parts":[{"text":"shown"}]}}}"#;
    let params = Params::from_text(r#"{"x":1}"#).unwrap();
    for binding in [Binding::JsonRpc, Binding::Grpc] {
        assert_eq!(
            with_params(binding, body, &params),
            None,
            "{binding:?}: the other params would travel unrewritten"
        );
    }
}

#[test]
fn projection_from_text_rewritten_and_with_params_avoid_dom_parsing() {
    let conv = format!(r#"{{"messages":[{{"role":"user","content":{PARAMS}}}]}}"#);
    let rpc_body = rpc(PARAMS);

    let before = crate::json::PARSES.with(std::cell::Cell::get);
    let direct = Params::from_text(PARAMS).expect("params");
    let parsed_rw = rewritten(conv.as_bytes()).expect("rewritten");
    let replaced = with_params(Binding::JsonRpc, &rpc_body, &parsed_rw).expect("with_params");
    let after = crate::json::PARSES.with(std::cell::Cell::get);

    assert_eq!(
        after - before,
        0,
        "projection helpers must validate and splice wire spans without DOM parsing"
    );
    assert_eq!(direct.text(), PARAMS);
    assert_eq!(parsed_rw.text(), PARAMS);
    assert_eq!(replaced, rpc_body);
}

#[test]
fn rewritten_and_with_params_handle_escaped_keys_and_non_object_params() {
    let escaped_conv = br#"{"\u006dessages":[{"role":"user","\u0063ontent":{"k":1}}]}"#;
    let rw = rewritten(escaped_conv).expect("escaped keys");
    assert_eq!(rw.text(), r#"{"k":1}"#);

    assert_eq!(
        rewritten(br#"{"messages":[]}"#).err(),
        Some(Unfit::NoParams)
    );
    assert_eq!(
        rewritten(br#"{"messages":["{\"k\":2}"]}"#)
            .expect("string-encoded last turn")
            .text(),
        r#"{"k":2}"#
    );

    let new_params = Params::from_text(r#"{"z":9}"#).unwrap();
    assert_eq!(
        with_params(
            Binding::JsonRpc,
            br#"{"jsonrpc":"2.0","id":1,"method":"m","params":"bad"}"#,
            &new_params
        ),
        None
    );
    let inserted = with_params(
        Binding::JsonRpc,
        br#"{"jsonrpc":"2.0","id":1,"method":"m"}"#,
        &new_params,
    )
    .expect("inserted params");
    assert_eq!(
        inserted,
        br#"{"jsonrpc":"2.0","id":1,"method":"m","params":{"z":9}}"#
    );
}
