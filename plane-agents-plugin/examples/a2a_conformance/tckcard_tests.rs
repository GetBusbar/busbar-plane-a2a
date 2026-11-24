// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use std::io::{Read, Write};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

struct Peer {
    port: u16,
    stop: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<usize>>,
}

impl Peer {
    fn start(discovery_status: u16, discovery: Value, reply_status: u16, reply: Value) -> Self {
        Self::with_legacy(
            discovery_status,
            discovery,
            reply_status,
            reply.clone(),
            reply,
        )
    }

    fn with_legacy(
        discovery_status: u16,
        discovery: Value,
        reply_status: u16,
        reply: Value,
        legacy: Value,
    ) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listener");
        let port = listener.local_addr().expect("address").port();
        listener.set_nonblocking(true).expect("nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let worker = std::thread::spawn(move || {
            let mut calls = 0;
            while !stopped.load(Ordering::SeqCst) {
                let (mut stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    Err(e) => panic!("accept: {e}"),
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .expect("timeout");
                let mut head = Vec::new();
                let mut byte = [0];
                while !head.ends_with(b"\r\n\r\n") {
                    stream.read_exact(&mut byte).expect("request head");
                    head.push(byte[0]);
                }
                let head = String::from_utf8(head).expect("UTF-8 head");
                let len = head
                    .lines()
                    .find_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().expect("length"))
                    })
                    .unwrap_or(0);
                let mut body = vec![0; len];
                stream.read_exact(&mut body).expect("request body");
                let (status, body) = if head.starts_with("GET /.well-known/agent-card.json ") {
                    (discovery_status, discovery.to_string())
                } else {
                    assert!(head.starts_with("POST /a2a "));
                    let request: Value = serde_json::from_slice(&body).expect("RPC request");
                    assert!(matches!(
                        request["method"].as_str(),
                        Some("GetExtendedAgentCard" | "agent/getAuthenticatedExtendedCard")
                    ));
                    calls += 1;
                    let response = if request["method"] == "agent/getAuthenticatedExtendedCard" {
                        &legacy
                    } else {
                        &reply
                    };
                    (reply_status, response.to_string())
                };
                write!(stream, "HTTP/1.1 {status} Test\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).expect("reply");
            }
            calls
        });
        Self {
            port,
            stop,
            worker: Some(worker),
        }
    }

    fn finish(mut self) -> usize {
        self.stop.store(true, Ordering::SeqCst);
        self.worker.take().expect("worker").join().expect("peer")
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[test]
fn absent_extended_capability_requires_the_explicit_refusal_in_both_spellings() {
    for capabilities in [json!({}), json!({"extendedAgentCard": false})] {
        let peer = Peer::with_legacy(
            200,
            json!({"capabilities": capabilities}),
            400,
            json!({"jsonrpc":"2.0", "id":"xcard", "error":{"code":-32004}}),
            json!({"jsonrpc":"2.0", "id":"xcard", "error":{"code":-32007}}),
        );
        let result = read_the_extended_card(peer.port, "caller", &[]);
        let calls = peer.finish();
        assert!(result.is_ok(), "{result:?}");
        assert_eq!(calls, 2);
    }
}

#[test]
fn absent_capability_does_not_excuse_arbitrary_errors_or_success() {
    for (status, reply) in [
        (400, json!({"error":{"code":-32007}})),
        (500, json!({"error":{"code":-32603}})),
        (200, json!({"result":{}})),
        (200, json!({"error":{"code":-32007}})),
    ] {
        let peer = Peer::start(
            200,
            json!({"capabilities":{"extendedAgentCard":false}}),
            status,
            reply,
        );
        assert!(read_the_extended_card(peer.port, "caller", &[]).is_err());
    }
}

#[test]
fn advertised_extended_card_keeps_success_and_backend_checks() {
    for (skills, expected) in [
        (json!([{"id":"agent"}]), true),
        (json!([]), false),
        (json!([{"url":"http://127.0.0.1:1234"}]), false),
    ] {
        let peer = Peer::start(
            200,
            json!({"capabilities":{"extendedAgentCard":true}}),
            200,
            json!({"result":{"capabilities":{"extendedAgentCard":true}, "skills":skills}}),
        );
        assert_eq!(
            read_the_extended_card(peer.port, "caller", &[1234]).is_ok(),
            expected
        );
    }
}

#[test]
fn failed_or_malformed_discovery_is_not_an_absent_capability() {
    for (status, discovery) in [
        (503, json!({})),
        (200, json!([])),
        (200, json!({"capabilities":{"extendedAgentCard":"false"}})),
    ] {
        let peer = Peer::start(
            status,
            discovery,
            200,
            json!({"result":{"capabilities":{"extendedAgentCard":true},"skills":[{"id":"agent"}]}}),
        );
        assert!(read_the_extended_card(peer.port, "caller", &[]).is_err());
    }
}

#[test]
fn discovery_transport_failure_is_reported() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listener");
    let port = listener.local_addr().expect("address").port();
    let peer = std::thread::spawn(move || {
        let (connection, _) = listener.accept().expect("accept discovery request");
        drop(connection);
    });
    assert!(read_the_extended_card(port, "caller", &[]).is_err());
    peer.join().expect("peer thread");
}

#[test]
fn legacy_absent_card_keeps_its_not_configured_error() {
    let peer = Peer::start(
        200,
        json!({"capabilities":{"extendedAgentCard":false}}),
        400,
        json!({"error":{"code":-32004}}),
    );
    assert!(read_the_extended_card(peer.port, "caller", &[]).is_err());
    assert_eq!(peer.finish(), 2);
}

#[test]
fn declared_but_missing_card_is_distinct_from_unsupported() {
    for (code, expected) in [(-32007, true), (-32004, false)] {
        let peer = Peer::start(
            200,
            json!({"capabilities":{"extendedAgentCard":true}}),
            400,
            json!({"error":{"code":code}}),
        );
        assert_eq!(
            read_the_extended_card(peer.port, "caller", &[]).is_ok(),
            expected
        );
    }
}
