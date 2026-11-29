// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::sunk::Sunk;
use busbar_plugin_sdk::records::ledger::{valid_thing, MICROS};
use busbar_plugin_sdk::records::Records;

pub(crate) use busbar_plugin_sdk::records::tag::LEDGER;

/// A `LEDGER` row body read back as (thing, whole units); `None` when it is not a whole count.
pub(crate) fn row(body: &[u8]) -> Option<(&str, u64)> {
    let total = u64::from_le_bytes(body.get(..8)?.try_into().ok()?);
    let thing = core::str::from_utf8(&body[8..]).ok()?;
    (valid_thing(thing) && total % MICROS == 0).then_some((thing, total / MICROS))
}

/// The engine's number and layout (mr/sdk-ledger), as this plane reads them back: a row is its whole count in
/// millionths, stated as it is, zero included (a lower total is a correction).
#[test]
fn a_row_is_the_total_in_millionths() {
    assert_eq!(LEDGER, 0x0061);
    let mut out = Sunk::new();
    put(&mut out, "request_bytes", 7).expect("room");
    put(&mut out, "tasks", 0).expect("room");
    let rows: Vec<_> = Records::new(out.as_bytes())
        .map(|r| r.expect("framed"))
        .filter(|r| r.tag == LEDGER)
        .map(|r| {
            (
                row(r.body).expect("a LEDGER row").0.to_owned(),
                r.body[..8].to_vec(),
            )
        })
        .collect();
    assert_eq!(rows[0].1, 7_000_000u64.to_le_bytes());
    assert_eq!(rows[1].1, 0u64.to_le_bytes());
    assert!(!valid_thing("Bytes"));
}
