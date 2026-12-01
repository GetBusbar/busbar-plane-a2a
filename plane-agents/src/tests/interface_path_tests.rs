// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for deriving outbound dial paths from declared card interface URLs.

use super::*;

const JSONRPC_V03: Leg = Leg::new(Binding::JsonRpc, false);
const JSONRPC_V10: Leg = Leg::new(Binding::JsonRpc, true);
const REST_V03: Leg = Leg::new(Binding::Rest, false);
const REST_V10: Leg = Leg::new(Binding::Rest, true);
const GRPC_V10: Leg = Leg::new(Binding::Grpc, true);

/// The a2a-python ITK agent's card: JSON-RPC and HTTP+JSON under their own paths, gRPC at a bare authority.
const ITK_V10: &[u8] = br#"{"name":"itk","supportedInterfaces":[{"url":"http://127.0.0.1:20010/jsonrpc/","protocolBinding":"JSONRPC","protocolVersion":"1.0"},{"url":"http://127.0.0.1:20010/rest/","protocolBinding":"HTTP+JSON","protocolVersion":"1.0"},{"url":"127.0.0.1:20020","protocolBinding":"GRPC","protocolVersion":"1.0"}]}"#;
/// The same agent's A2A 0.3 view: the top-level `url` is the bare gRPC authority.
const ITK_V03: &[u8] = br#"{"name":"itk","protocolVersion":"0.3.0","url":"127.0.0.1:20020","preferredTransport":"GRPC","additionalInterfaces":[{"url":"http://127.0.0.1:20010/jsonrpc/","transport":"JSONRPC"},{"url":"http://127.0.0.1:20010/rest/","transport":"HTTP+JSON"},{"url":"127.0.0.1:20020","transport":"GRPC"}]}"#;

fn paths_of(bytes: &[u8]) -> Paths {
    Paths::of(&json::parse(bytes).expect("card"))
}

#[test]
fn an_itk_card_s_interfaces_are_dialled_at_their_own_paths() {
    let paths: Paths = paths_of(ITK_V10);
    assert_eq!(paths.get(JSONRPC_V10), Some("/jsonrpc/"));
    assert_eq!(paths.get(REST_V10), Some("/rest/"));
    // A bare gRPC authority names no path: the gRPC method path goes under the registration's base.
    assert_eq!(paths.get(GRPC_V10), None);
    assert_eq!(paths.get(JSONRPC_V03), None);

    let paths: Paths = paths_of(ITK_V03);
    assert_eq!(paths.get(JSONRPC_V03), Some("/jsonrpc/"));
    assert_eq!(paths.get(REST_V03), Some("/rest/"));
    assert_eq!(paths.get(JSONRPC_V10), None);
}

#[test]
fn the_first_interface_a_leg_declares_names_its_path() {
    let card = br#"{"supportedInterfaces":[{"url":"https://a.example/one","protocolBinding":"JSONRPC","protocolVersion":"1.0"},{"url":"https://a.example/two","protocolBinding":"JSONRPC","protocolVersion":"1.0"}]}"#;
    let paths: Paths = paths_of(card);
    assert_eq!(paths.get(JSONRPC_V10), Some("/one"));
}

#[test]
fn only_an_absolute_http_interface_url_names_a_path() {
    assert_eq!(interface_path("127.0.0.1:20020"), None);
    assert_eq!(interface_path("grpc://h:1/x"), None);
    assert_eq!(interface_path("ftp://h/x"), None);
    assert_eq!(interface_path("http://h:1"), None);
    assert_eq!(interface_path("http://h:1/"), Some("/"));
    assert_eq!(interface_path("HTTPS://h/jsonrpc/"), Some("/jsonrpc/"));
    assert_eq!(interface_path("http://h:1/x?q=1#f"), Some("/x"));
    assert_eq!(interface_path("http://h/a/../b"), None);
    assert_eq!(interface_path("http://h/a b"), None);
    assert_eq!(interface_path("http:///x"), None);
}

#[test]
fn an_encoded_or_backslash_traversal_names_no_path() {
    for url in [
        "http://h/base/%2e%2e/admin",
        "http://h/base/.%2E/admin",
        "http://h/base/..%2fadmin",
        r"http://h/base/..\admin",
    ] {
        assert_eq!(interface_path(url), None, "{url}");
    }
}

#[test]
fn a_declared_path_is_dialled_only_under_the_registration_s_base() {
    assert_eq!(dial_base(Some("/jsonrpc/"), "/"), "/jsonrpc/");
    assert_eq!(dial_base(Some("/jsonrpc/"), ""), "/jsonrpc/");
    assert_eq!(dial_base(Some("/agent/rpc"), "/agent"), "/agent/rpc");
    assert_eq!(dial_base(Some("/agent/rpc"), "/agent/"), "/agent/rpc");
    // Outside the registration's base path: the registration's own url, as before.
    assert_eq!(dial_base(Some("/other/rpc"), "/agent"), "/agent");
    assert_eq!(dial_base(Some("/agentx/rpc"), "/agent"), "/agent");
    assert_eq!(dial_base(None, "/agent"), "/agent");
}
