// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SINGLE-PATH COUNT (SINGLE-PATH §8, plugin side): each site that derives a stage's input or
//! asks the kernel a stage's question ticks its [`Derive`] here, so a test can pin how many times
//! one unit derived it. Compiled only under `cfg(test)`; the count is the test thread's own, and
//! every slot a test drives runs on that thread.

use std::cell::Cell;

/// One counted derivation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Derive {
    /// `trust.serves` asked of the kernel ([`crate::plane_door::verdict`]).
    TrustVerdict,
    /// `entitlement.check` of a scope (`agent:<member>`): a grant question.
    ScopeCheck,
    /// `entitlement.check` of the principal's standing
    /// ([`busbar_contract::abi::host::service::ENTITLEMENT_STANDING`]).
    StandingCheck,
    /// A request's [`crate::skill::TaskShape`] read off its envelope.
    TaskShape,
    /// The request line's media type and version judged ([`crate::agent_arrival::head_refusal`]).
    HeadCheck,
    /// The request body measured against the admission limit
    /// ([`crate::agent_arrival::request_body_refusal`]).
    BodySize,
    /// The host's clock read across the seam (`clock.now`).
    HostClock,
    /// Request JSON parsed from bytes ([`crate::request_json`]).
    RequestParse,
    /// A gRPC request message decoded from its protobuf bytes.
    ProtoDecode,
}

/// How many [`Derive`] variants there are.
const DERIVES: usize = Derive::ProtoDecode as usize + 1;

thread_local! {
    static COUNTS: Cell<[u32; DERIVES]> = const { Cell::new([0; DERIVES]) };
}

/// Count one `derive`.
pub(crate) fn tick(derive: Derive) {
    COUNTS.with(|counts| {
        let mut all = counts.get();
        all[derive as usize] += 1;
        counts.set(all);
    });
}

/// How many times `derive` ran on this thread since the last [`reset`].
pub(crate) fn count(derive: Derive) -> u32 {
    COUNTS.with(|counts| counts.get()[derive as usize])
}

/// Start this thread's counts again from zero, with request JSON parses
/// ([`crate::request_json::ON_PARSE`]) counted as [`Derive::RequestParse`].
pub(crate) fn reset() {
    COUNTS.with(|counts| counts.set([0; DERIVES]));
    crate::request_json::ON_PARSE.with(|hook| hook.set(request_parsed));
}

/// Count one request JSON parse.
fn request_parsed() {
    tick(Derive::RequestParse);
}
