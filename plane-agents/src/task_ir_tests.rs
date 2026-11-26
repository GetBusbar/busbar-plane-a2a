// SPDX-License-Identifier: Apache-2.0
//! Compatibility at the production Task/event/configuration entry points.
use crate::dialect::bytes_of;
use crate::ir;
use crate::json;

#[test]
fn nested_task_round_trip_with_source_bytes_withheld() {
    let source = br#"{"id":"t","contextId":"c","status":{"state":"working","message":{"kind":"message","messageId":"m","role":"agent","parts":[{"kind":"text","text":"hi"}]},"timestamp":"2026-11-22T00:00:00Z"},"artifacts":[{"artifactId":"a","parts":[{"kind":"data","data":{"n":7}}]}],"history":[],"metadata":{"x":true}}"#;
    let read = json::parse(source).expect("task");
    let v1 = bytes_of(&ir::write_task(ir::read_task(&read), true)).expect("v1");
    assert_eq!(v1, br#"{"id":"t","contextId":"c","status":{"state":"TASK_STATE_WORKING","message":{"messageId":"m","role":"ROLE_AGENT","parts":[{"text":"hi"}]},"timestamp":"2026-11-22T00:00:00Z"},"artifacts":[{"artifactId":"a","parts":[{"data":{"n":7}}]}],"history":[],"metadata":{"x":true}}"#);
    drop(read);
    let read = json::parse(&v1).expect("only target bytes");
    let v03 = bytes_of(&ir::write_task(ir::read_task(&read), false)).expect("v03");
    let mut expected = b"{\"kind\":\"task\",".to_vec();
    expected.extend_from_slice(&source[1..]);
    assert_eq!(v03, expected);
}

#[test]
fn status_updates_preserve_explicit_final_and_infer_terminal_states() {
    for (state, ends) in [
        ("working", false),
        ("completed", true),
        // f2c8c7b: a task that needs more input ends the legacy stream.
        ("input-required", true),
        ("auth-required", false),
        ("future", false),
    ] {
        let source = format!(r#"{{"taskId":"t","status":{{"state":"{state}"}}}}"#);
        let read = json::parse(source.as_bytes()).expect("update");
        let encoded = bytes_of(&ir::write_status_update(
            ir::read_status_update(&read),
            false,
        ))
        .expect("v03");
        let expected_state = if state == "future" { "unknown" } else { state };
        assert_eq!(encoded, format!(r#"{{"kind":"status-update","taskId":"t","status":{{"state":"{expected_state}"}},"final":{ends}}}"#).as_bytes());
    }
    let read =
        json::parse(br#"{"final":false,"status":{"state":"TASK_STATE_COMPLETED"},"taskId":"t"}"#)
            .expect("explicit final");
    assert_eq!(
        bytes_of(&ir::write_status_update(
            ir::read_status_update(&read),
            false
        ))
        .expect("v03"),
        br#"{"kind":"status-update","final":false,"status":{"state":"completed"},"taskId":"t"}"#
    );
    assert_eq!(
        bytes_of(&ir::write_status_update(
            ir::read_status_update(&read),
            true
        ))
        .expect("v1"),
        br#"{"status":{"state":"TASK_STATE_COMPLETED"},"taskId":"t"}"#
    );
}

#[test]
fn artifact_updates_keep_flags_metadata_and_file_fields() {
    let read = json::parse(br#"{"taskId":"t","artifact":{"artifactId":"a","parts":[{"kind":"file","file":{"uri":"https://example.com/a","mimeType":"text/plain"}}]},"append":true,"lastChunk":false,"metadata":{"x":1}}"#).expect("artifact update");
    let encoded = bytes_of(&ir::write_artifact_update(
        ir::read_artifact_update(&read),
        true,
    ))
    .expect("v1");
    assert_eq!(encoded, br#"{"taskId":"t","artifact":{"artifactId":"a","parts":[{"url":"https://example.com/a","mediaType":"text/plain"}]},"append":true,"lastChunk":false,"metadata":{"x":1}}"#);
    drop(read);
    let read = json::parse(&encoded).expect("only target bytes");
    assert_eq!(bytes_of(&ir::write_artifact_update(ir::read_artifact_update(&read), false)).expect("v03"), br#"{"kind":"artifact-update","taskId":"t","artifact":{"artifactId":"a","parts":[{"kind":"file","file":{"uri":"https://example.com/a","mimeType":"text/plain"}}]},"append":true,"lastChunk":false,"metadata":{"x":1}}"#);
}

#[test]
fn send_configuration_inverts_blocking_without_forwarding_push() {
    let read = json::parse(br#"{"acceptedOutputModes":["text/plain"],"blocking":false,"historyLength":2,"pushNotificationConfig":{"url":"https://example.com/push"}}"#).expect("configuration");
    let encoded = bytes_of(&ir::write_configuration(
        &ir::read_configuration(Some(&read), false, true),
        true,
    ))
    .expect("v1");
    assert_eq!(
        encoded,
        br#"{"acceptedOutputModes":["text/plain"],"returnImmediately":true,"historyLength":2}"#
    );
    drop(read);
    let read = json::parse(&encoded).expect("only target bytes");
    assert_eq!(
        bytes_of(&ir::write_configuration(
            &ir::read_configuration(Some(&read), true, true),
            false
        ))
        .expect("v03"),
        br#"{"acceptedOutputModes":["text/plain"],"blocking":false,"historyLength":2}"#
    );
}
