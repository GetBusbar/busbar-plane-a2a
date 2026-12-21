// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Shared pass/fail/skip tally and `$CONFORMANCE_OUT/report.json` schema.

pub const REPORT_SCHEMA: &str = "busbar.conformance.report/1";

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Counts {
    pub passed: u64,
    pub failed: u64,
    pub skipped: u64,
}
