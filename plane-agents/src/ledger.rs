// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The generic ledger record (SDK rc.2, owner final): each `LEDGER` row is this request's total so far for one
//! thing, in millionths (1 request byte, 1 task = 1_000_000). Core keeps the latest row per (request, thing)
//! and bills the last one, so a correction is a lower total and stating a total twice changes nothing. The
//! words are the engine's (`Sink::ledger`, `Describe::ledger`); this module adds only the plane's whole-count
//! scaling, and the tests read rows back with the engine's layout.

use busbar_plugin_sdk::typed::plane::MICROS;
use busbar_plugin_sdk::typed::Full;

use crate::wire::OutSink;

#[cfg(test)]
pub(crate) use tests::{row, LEDGER};

/// One `LEDGER` row: the request's total so far of `thing`, `count` whole units.
pub(crate) fn put(out: &mut dyn OutSink, thing: &str, count: u64) -> Result<(), Full> {
    out.ledger(thing, count.saturating_mul(MICROS))
}

#[cfg(test)]
#[path = "tests/ledger_tests.rs"]
mod tests;
