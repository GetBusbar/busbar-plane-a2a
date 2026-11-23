// SPDX-License-Identifier: Apache-2.0
//! The legacy service is refused before its body is decoded.
use crate::ir::RpcFail;

pub(super) fn refusal(named: &[u8]) -> RpcFail {
    // The version is the caller's own text: it is repeated only when it is a short `major.minor`.
    let shown = std::str::from_utf8(named)
        .ok()
        .filter(|v| v.len() <= 16 && v.bytes().all(|b| b.is_ascii_digit() || b == b'.'));
    RpcFail::version_not_supported(&match shown {
        Some(v) => format!("A2A version {v} is not served on the gRPC binding"),
        None => "the A2A version named is not served on the gRPC binding".to_owned(),
    })
}
