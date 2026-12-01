// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What both report builders share: a suite's own pass/fail/skip tally and the report schema
//! (`$CONFORMANCE_OUT/report.json`) they write. The TCK report is built in `control.rs`, the
//! third-party judges' in `report.rs`.

pub const REPORT_SCHEMA: &str = "busbar.conformance.report/1";

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Counts {
    pub passed: u64,
    pub failed: u64,
    pub skipped: u64,
}
