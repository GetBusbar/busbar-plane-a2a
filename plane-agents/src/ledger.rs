// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Whole-unit scaling wrapper for cumulative `LEDGER` usage rows (core bills the latest total per `(request, thing)`).

use busbar_plugin_sdk::typed::plane::MICROS;
use busbar_plugin_sdk::typed::Full;

use crate::wire::OutSink;

#[cfg(test)]
pub(crate) use tests::{row, LEDGER};

pub(crate) fn put(out: &mut dyn OutSink, thing: &str, count: u64) -> Result<(), Full> {
    out.ledger(thing, count.saturating_mul(MICROS))
}

#[cfg(test)]
#[path = "tests/ledger_tests.rs"]
mod tests;
