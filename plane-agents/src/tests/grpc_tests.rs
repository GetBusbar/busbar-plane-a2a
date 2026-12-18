// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::sunk::Sunk as Reply;
use busbar_plugin_sdk::plane::tag;
use busbar_plugin_sdk::records::Records;

#[test]
fn c_plane_trailers_refusal_has_no_body() {
    let mut out = Reply::new();
    super::refuse(&mut out, &crate::proto::RpcFail::refused(403, "denied")).expect("refusal");
    let details = Records::new(out.as_bytes())
        .flatten()
        .find_map(|r| {
            r.pair()
                .ok()
                .filter(|(name, _)| *name == "grpc-status-details-bin")
                .map(|(_, value)| value)
        })
        .expect("status details");
    // google.rpc.Status(7, "denied", Any(ErrorInfo(PERMISSION_DENIED, a2a-protocol.org))).
    assert_eq!(details, b"CAcSBmRlbmllZBpRCih0eXBlLmdvb2dsZWFwaXMuY29tL2dvb2dsZS5ycGMuRXJyb3JJbmZvEiUKEVBFUk1JU1NJT05fREVOSUVEEhBhMmEtcHJvdG9jb2wub3Jn");
    let tags: Vec<_> = Records::new(out.as_bytes())
        .map(|r| r.expect("record").tag)
        .collect();
    assert_eq!(
        tags,
        [
            tag::RESPOND,
            busbar_plugin_sdk::records::tag::PAIR,
            tag::TRAILERS,
            busbar_plugin_sdk::records::tag::PAIR,
            busbar_plugin_sdk::records::tag::PAIR,
            busbar_plugin_sdk::records::tag::PAIR,
            tag::END
        ]
    );
}

#[test]
fn c_plane_trailers_status_matches_frozen_mapping() {
    for (http, code) in [
        (401, 16),
        (403, 7),
        (404, 12),
        (429, 8),
        (451, 7),
        (503, 14),
    ] {
        assert_eq!(
            super::code(&crate::proto::RpcFail::refused(http, "denied")),
            code
        );
    }
    assert_eq!(super::message("a b%é"), "a%20b%25%C3%A9");
}

#[derive(Clone, PartialEq, prost::Message)]
struct StatusDetails {
    #[prost(int32, tag = "1")]
    code: i32,
    #[prost(message, repeated, tag = "3")]
    details: Vec<StatusDetail>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct StatusDetail {
    #[prost(string, tag = "1")]
    type_url: String,
    #[prost(bytes = "vec", tag = "2")]
    value: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct ErrorInfo {
    #[prost(string, tag = "1")]
    reason: String,
    #[prost(string, tag = "2")]
    domain: String,
}

#[test]
fn only_matching_grpc_details_refine_the_transport_status() {
    use base64::Engine as _;
    use prost::Message as _;
    let detail = |ty: &str, domain: &str, reason: &str| StatusDetail {
        type_url: ty.to_owned(),
        value: ErrorInfo {
            reason: reason.to_owned(),
            domain: domain.to_owned(),
        }
        .encode_to_vec(),
    };
    let ty = crate::proto::ERROR_INFO_TYPE;
    let domain = crate::proto::ERROR_INFO_DOMAIN;
    let mut rich = StatusDetails {
        code: 9,
        details: vec![
            detail("other.Detail", domain, "EXTENSION_SUPPORT_REQUIRED"),
            detail(ty, "example.org", "EXTENSION_SUPPORT_REQUIRED"),
            detail(ty, domain, "VERSION_NOT_SUPPORTED"),
            detail(ty, domain, "OTHER_REASON"),
        ],
    };
    let mapped = |rich: &StatusDetails| {
        let data = super::STANDARD.encode(rich.encode_to_vec());
        super::status_fail(9, "refused", Some(data.as_bytes()))
            .unwrap()
            .code
    };
    assert_eq!(mapped(&rich), -32002);
    rich.details
        .push(detail(ty, domain, "EXTENSION_SUPPORT_REQUIRED"));
    assert_eq!(mapped(&rich), -32008);
    rich.code = 12;
    assert_eq!(mapped(&rich), -32002);
    assert_eq!(
        super::status_fail(9, "refused", Some(b"invalid!"))
            .unwrap()
            .code,
        -32002
    );
}

#[test]
fn rpc_errors_supply_canonical_grpc_reasons() {
    for (code, status, reason) in [
        (-32005, 3, "CONTENT_TYPE_NOT_SUPPORTED"),
        (-32007, 9, "EXTENDED_AGENT_CARD_NOT_CONFIGURED"),
        (-32008, 9, "EXTENSION_SUPPORT_REQUIRED"),
        (-32009, 12, "VERSION_NOT_SUPPORTED"),
        (-32601, 12, "METHOD_NOT_FOUND"),
        (-32500, 13, "INTERNAL"),
    ] {
        let bytes = format!(
            r#"{{"error":{{"code":{code},"message":"refused","data":[{{"reason":"UPSTREAM_REASON"}}]}}}}"#
        );
        let fail =
            super::answer(crate::proto::Op::Send, bytes.as_bytes()).expect_err("an error answer");
        assert_eq!(
            (fail.code, super::code(&fail), fail.reason),
            (code, status, reason)
        );
        assert_eq!(fail.message, "refused");
    }
}

/// A2A v1.0 section 5.4 (GRPC-ERR-002): each A2A error's gRPC status.
#[test]
fn tck_a2a_errors_keep_the_spec_grpc_status() {
    use crate::proto::RpcFail;
    let of = |code: i64| {
        let mut fail = RpcFail::refused(500, "x");
        fail.code = code;
        super::code(&fail)
    };
    for (code, status) in [
        (-32001, 5),
        (-32002, 9),
        (-32003, 12),
        (-32004, 12),
        (-32005, 3),
        (-32006, 13),
        (-32007, 9),
        (-32008, 9),
        (-32009, 12),
    ] {
        assert_eq!(of(code), status, "{code}");
    }
    assert_eq!(super::code(&RpcFail::push_not_supported("x")), 12);
}
