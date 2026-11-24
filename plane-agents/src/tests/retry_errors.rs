// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[test]
fn retry_discards_partial_events_but_keeps_request_identity_and_accounting() {
    let mut s = Call {
        binding: Binding::JsonRpc,
        op: Op::Stream,
        agent: Some("vendor".into()),
        body: br#"{"jsonrpc":"2.0","id":7,"method":"message/stream","params":{}}"#.to_vec(),
        ids: Some(task::Ids::held("ours".into(), "far".into())),
        withheld: b"data: {\"unfinished\":".to_vec(),
        withheld_searched: 20,
        grpc_pending: b"data: {\"unfinished\":".to_vec(),
        grpc_searched: 20,
        sent_bytes: 11,
        received_bytes: 13,
        ..Call::default()
    };
    let body = s.body.clone();
    exchange_zero(&mut s, "/agent", &mut Reply::new()).expect("retry encoding");
    assert!(s.withheld.is_empty());
    assert!(s.grpc_pending.is_empty());
    assert_eq!((s.withheld_searched, s.grpc_searched), (0, 0));
    assert_eq!(s.ids, Some(task::Ids::held("ours".into(), "far".into())));
    assert_eq!(s.body, body);
    assert_eq!(s.sent_bytes, 11 + body.len() as u64);
    assert_eq!(s.received_bytes, 13);
    let mut out = Reply::new();
    relay_body(
        42,
        &mut s,
        b"data: {\"kind\":\"task\",\"id\":\"far\",\"status\":{\"state\":\"working\"}}\n\n",
        leg::HELD_MAX,
        &mut out,
    )
    .expect("successful retry");
    assert!(s.withheld.is_empty());
    let event = Records::new(out.as_bytes())
        .flatten()
        .find(|r| r.tag == tag::BODY)
        .expect("event");
    assert!(std::str::from_utf8(event.body).unwrap().contains("ours"));
    assert!(!std::str::from_utf8(event.body)
        .unwrap()
        .contains("unfinished"));
}

#[test]
fn connect_retry_fetches_a_new_card_after_partial_or_oversized_attempts() {
    for prefix in [
        b"{\"partial\":".as_slice(),
        &vec![b'x'; connect::CARD_MAX + 1],
    ] {
        let mut out = Reply::new();
        let mut s = Call {
            connect: Some(
                Connect::start(&mut out, "vendor")
                    .unwrap()
                    .pinned(Mechanism::CertSpki),
            ),
            ..Call::default()
        };
        exchange_zero(&mut s, "/agent", &mut Reply::new()).unwrap();
        let c = s.connect.as_mut().unwrap();
        c.head(200);
        c.body(prefix);
        exchange_zero(&mut s, "/agent", &mut Reply::new()).unwrap();
        let c = s.connect.as_mut().unwrap();
        c.head(200);
        c.body(br#"{"name":"Recovered"}"#);
        let mut out = Reply::new();
        assert!(c.finish(&mut out, |_| Ok([7; 32])).unwrap().is_none());
        assert!(Records::new(out.as_bytes())
            .flatten()
            .any(|r| r.tag == tag::SIGHT));
    }
}
