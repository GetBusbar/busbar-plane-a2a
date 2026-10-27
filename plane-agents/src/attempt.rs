// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Upstream attempt status classification for core retry and circuit-breaker decisions.

use busbar_plugin_sdk::plane::{
    ATT_HARD, ATT_OK, ATT_RELAY, ATT_RETRY, FC_AUTH, FC_CLIENT, FC_NONE, FC_OVERLOADED,
    FC_RATE_LIMIT, FC_SERVER, FC_TIMEOUT,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Verdict {
    pub verdict: u32,
    pub class: u32,
    pub retry_after_s: u64,
}

const fn verdict(verdict: u32, class: u32, retry_after_s: u64) -> Verdict {
    Verdict {
        verdict,
        class,
        retry_after_s,
    }
}

pub(crate) fn classify(status: u16, retry_after: Option<&str>) -> Verdict {
    let retry_after_s = || {
        retry_after
            .map(|value| value.trim_matches([' ', '\t']))
            .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|value| value.parse().ok())
            .unwrap_or(0)
    };
    match status {
        200..=299 => verdict(ATT_OK, FC_NONE, 0),
        // Upstream auth uses Busbar's own credential, so 401/403 is a hard upstream failure.
        401 | 403 => verdict(ATT_HARD, FC_AUTH, 0),
        408 | 504 => verdict(ATT_RETRY, FC_TIMEOUT, 0),
        429 => verdict(ATT_RETRY, FC_RATE_LIMIT, retry_after_s()),
        503 | 529 => verdict(ATT_RETRY, FC_OVERLOADED, retry_after_s()),
        500..=599 => verdict(ATT_RETRY, FC_SERVER, 0),
        _ => verdict(ATT_RELAY, FC_CLIENT, 0),
    }
}
