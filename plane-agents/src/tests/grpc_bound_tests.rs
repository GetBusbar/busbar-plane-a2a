// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for the bound on the records one protobuf message may expand to.

use crate::grpc;
use crate::grpc_bound::{check, Shape, Unbounded, RECORDS_MAX};
use crate::proto::Op;

const SEND: &str = "/lf.a2a.v1.A2AService/SendMessage";

fn record(field: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![field << 3 | 2];
    let mut len = body.len();
    while len >= 0x80 {
        out.push((len as u8 & 0x7F) | 0x80);
        len >>= 7;
    }
    out.push(len as u8);
    out.extend_from_slice(body);
    out
}

/// A message with an id, a role and `parts` empty parts.
fn message(parts: usize) -> Vec<u8> {
    let mut message = record(1, b"m");
    message.extend_from_slice(&[0x20, 1]);
    message.extend_from_slice(&[0x2A, 0].repeat(parts));
    message
}

#[test]
fn a_message_is_counted_up_to_the_bound_and_no_further() {
    // The message, its id and its parts.
    let at = record(2, &message(RECORDS_MAX - 2));
    assert_eq!(check(Shape::SendRequest, &at), Ok(()));
    let over = record(2, &message(RECORDS_MAX - 1));
    assert_eq!(check(Shape::SendRequest, &over), Err(Unbounded::TooMany));
}

#[test]
fn an_expanding_request_or_answer_is_refused_before_it_is_decoded() {
    let request = grpc::frame(&record(2, &message(RECORDS_MAX)));
    let fail = grpc::compose(SEND, &request).expect_err("over the bound");
    assert_eq!(fail.code, -32602);
    assert_eq!(fail.message, Unbounded::TooMany.text());

    let answer = record(2, &message(RECORDS_MAX));
    let fail = grpc::answer_message(Op::Send, &answer).expect_err("over the bound");
    assert_eq!(fail.code, -32006);

    let request = grpc::frame(&record(2, &message(3)));
    assert!(grpc::compose(SEND, &request).is_ok());
}

#[test]
fn records_nested_in_metadata_are_counted_too() {
    // Struct { fields { key: "k", value: ListValue { values: <empty>* } } }
    let values = record(6, &[0x0A, 0].repeat(RECORDS_MAX));
    let mut entry = record(1, b"k");
    entry.extend(record(2, &values));
    let request = record(4, &record(1, &entry));
    assert_eq!(check(Shape::SendRequest, &request), Err(Unbounded::TooMany));
    // The same bytes in a string field are text, not records.
    let mut text = message(0);
    text.extend(record(5, &record(1, &[0x0A, 0].repeat(RECORDS_MAX))));
    assert_eq!(check(Shape::SendRequest, &record(2, &text)), Ok(()));
}

#[test]
fn malformed_protobuf_is_refused_as_such() {
    for bytes in [
        &[0x0A][..],
        &[0x0A, 5, b'a'],
        &[0x80],
        &[0xFF; 11],
        // A group, which proto3 has not.
        &[0x0B, 0x0C],
    ] {
        assert_eq!(
            check(Shape::SendRequest, bytes),
            Err(Unbounded::Malformed),
            "{bytes:?}"
        );
    }
    let mut nested = Vec::new();
    for _ in 0..200 {
        nested = record(1, &record(6, &nested));
    }
    assert_eq!(check(Shape::List, &nested), Err(Unbounded::Malformed));
}
