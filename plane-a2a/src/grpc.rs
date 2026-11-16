// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A2A gRPC final status and protobuf wire custody.

#[cfg(test)]
mod tests {
    use busbar_plugin_abi::plane::tag;
    use busbar_plugin_abi::records::{Records, Reply};

    #[test]
    fn c_plane_trailers_refusal_has_no_body() {
        let mut out = Reply::new();
        super::refuse(&mut out, &crate::proto::RpcFail::refused(403, "denied"))
            .expect("refusal");
        let tags: Vec<_> = Records::new(out.as_bytes()).map(|r| r.expect("record").tag).collect();
        assert_eq!(tags, [tag::RESPOND, busbar_plugin_abi::records::tag::PAIR, tag::TRAILERS,
            busbar_plugin_abi::records::tag::PAIR, busbar_plugin_abi::records::tag::PAIR,
            busbar_plugin_abi::records::tag::PAIR, tag::END]);
    }

    #[test]
    fn c_plane_trailers_status_matches_frozen_mapping() {
        for (http, code) in [(401, 3), (403, 3), (404, 12), (429, 13), (503, 13)] {
            assert_eq!(super::code(&crate::proto::RpcFail::refused(http, "denied")), code);
        }
        assert_eq!(super::message("a b%é"), "a%20b%25%C3%A9");
    }
}
