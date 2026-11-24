// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PLANE'S LADDER, PINNED BY GOLDENS (DESIGN-REFINE M3, M6, flag 10; MG-5): one golden bag per rung the
//! plane converts from, each settled to the current format and compared byte for byte with its expected bag
//! (`plane-a2a/tests/goldens/format-<n>/`: `bag.json` and `current.json`, one line each). Format 0 is the
//! bag with no marker, the 1.5.x section. The plane adopts no root (it declares no `D_ADOPTS_ROOT`), so it has
//! no adopted-root landing case.
//!
//! KNOWN DIFFERENCE from plane-mcp, stated and not changed here: a current bag is returned as `Some(bag)`
//! (`current` in `migrate.rs`), so "nothing written for a current bag" holds as "the written bag is the bag".
//! The registration's core-owned fields (`url`, `tls`, `auth`) are in the format-0 current bag because
//! `settle` returns them in CONFIG for core to lift; a format-2 bag as core stores it carries none of them.

use busbar_plugin_abi::fail::refused;
use serde_json::Value;

use crate::migrate::{settle, FORMAT};

/// One rung: the marker it carries (0 = none), its golden bag and the current bag it settles to.
struct Rung {
    format: u64,
    bag: &'static [u8],
    current: &'static [u8],
}

/// Every rung the plane converts from. Format 1 was never an a2a bag shape (it is refused as unknown);
/// format [`FORMAT`] is current and has no rung.
const RUNGS: &[Rung] = &[Rung {
    format: 0,
    bag: include_bytes!("../../tests/goldens/format-0/bag.json"),
    current: include_bytes!("../../tests/goldens/format-0/current.json"),
}];

/// A golden bag of the current format, as core stores it (the registrations' core-owned fields lifted off).
const CURRENT_BAG: &[u8] = include_bytes!("../../tests/goldens/format-2/bag.json");

/// The `CORE_CFG(TRUST_APPROVAL)` records the format-0 bag gives, in agent order.
const APPROVALS: &[(&str, &[u8])] = &[
    ("pinned", br#"{"fingerprint":"fp2"}"#),
    (
        "signed",
        br#"{"fingerprint":"fp1","root":{"mechanism":"jws_issuer_key","key":"ISSUERKEY"}}"#,
    ),
];

/// The one rung the plane has: the 1.5.x section.
fn landed() -> &'static Rung {
    RUNGS.first().expect("the plane converts a 1.5.x section")
}

/// A golden file's bytes without the line end the file is stored with.
fn golden(file: &[u8]) -> &[u8] {
    file.strip_suffix(b"\n").unwrap_or(file)
}

/// The marker a golden bag carries (0 = none).
fn marker(bag: &[u8]) -> u64 {
    let value: Value = serde_json::from_slice(bag).expect("a golden bag is JSON");
    value.get("format").map_or(0, |format| {
        format.as_u64().expect("a golden marker is a number")
    })
}

#[test]
fn every_rung_settles_to_its_golden_current_bag_byte_for_byte() {
    for rung in RUNGS {
        assert_eq!(
            marker(rung.bag),
            rung.format,
            "format-{} bag carries its rung's marker",
            rung.format
        );
        let settled = settle(rung.bag)
            .unwrap_or_else(|fail| panic!("format-{} settles: {}", rung.format, fail.text()));
        let written = settled.config.expect("an older bag writes its CONFIG");
        assert_eq!(
            String::from_utf8_lossy(&written),
            String::from_utf8_lossy(golden(rung.current)),
            "format-{} settles to its golden current bag",
            rung.format
        );
        assert_eq!(written.as_slice(), golden(rung.current));
        assert_eq!(marker(&written), FORMAT, "format-{}", rung.format);
        assert!(settled.upstreams.is_empty());
    }
}

#[test]
fn a_current_bag_is_written_as_it_is() {
    assert_eq!(marker(CURRENT_BAG), FORMAT);
    let bag = golden(CURRENT_BAG);
    let settled = settle(bag).expect("a current bag reads");
    assert_eq!(settled.config.as_deref(), Some(bag));
    assert!(settled.approvals.is_empty());
}

#[test]
fn the_signed_root_and_fingerprints_settle_to_their_golden_approvals() {
    let settled = settle(landed().bag).expect("the rung settles");
    assert_eq!(settled.approvals.len(), APPROVALS.len());
    for ((agent, record), (want_agent, want)) in settled.approvals.iter().zip(APPROVALS) {
        assert_eq!(agent, want_agent);
        assert_eq!(
            String::from_utf8_lossy(record),
            String::from_utf8_lossy(want),
            "the approval of `{agent}`"
        );
        assert_eq!(record.as_slice(), *want);
    }
}

#[test]
fn every_rung_reads_to_the_settings_its_current_bag_reads_to() {
    let older = settle(landed().bag).expect("the rung settles");
    let current = settle(golden(CURRENT_BAG)).expect("the current bag reads");
    assert_eq!(older.agents, current.agents);
    assert_eq!(older.hooks, current.hooks);
    assert_eq!(older.push_ca, current.push_ca);
    assert_eq!(older.push_ca, Some(7));
}

#[test]
fn a_marker_above_current_is_refused_newer_and_writes_nothing() {
    let newer = FORMAT.saturating_add(1);
    let bag = format!(r#"{{"format":{newer}}}"#);
    let fail = settle(bag.as_bytes()).expect_err("a newer bag is refused");
    assert_eq!(fail.code(), refused::R_VERSION);
    assert!(fail.text().starts_with("NEWER"), "{}", fail.text());
}

/// `check` and `open` settle every golden through the one conversion: the same bag gives the same bytes
/// every time it is settled, CONFIG and approvals alike.
#[test]
fn check_and_open_settle_the_same_bytes_for_every_golden() {
    for bag in [landed().bag, golden(CURRENT_BAG)] {
        let first = settle(bag).expect("the golden settles");
        let again = settle(bag).expect("the golden settles");
        assert_eq!(first.config, again.config);
        assert_eq!(first.approvals, again.approvals);
    }
}

// Exercise the real describe/check/open entry points, including CONFIG and CORE_CFG framing.
#[test]
fn declared_formats_and_check_records_match_open_for_all_goldens() {
    use busbar_plugin_abi::host::{Host, HostFns};
    use busbar_plugin_abi::plugin::__rt::{
        host::{OpenAnswer, OutLease},
        image::Admitted,
        kind,
    };
    use busbar_plugin_abi::plugin::OPEN_DRY_RUN;
    use busbar_plugin_abi::records::{core_cfg, tag, CoreCfgRec, Records, FMT_CHECK_SETTLES};
    use busbar_plugin_abi::types::Status;

    static HOST: Host = Host::new(
        0,
        HostFns {
            now: None,
            mono: None,
            random: None,
            crypto: None,
            log: None,
            log_level: None,
            grow: None,
            deployment: None,
            service: None,
        },
    );
    let image = Admitted::linked(&crate::PLUGIN).expect("linked plane");
    let mut out = OutLease::new(vec![0; 65536], 65536).expect("answer storage");
    assert_eq!(image.describe(&HOST, &mut out), Status::OK);
    let formats = out.with_answer(|bytes| {
        Records::new(bytes)
            .map(|r| r.expect("describe record"))
            .find(|r| r.tag == tag::D_FORMATS)
            .expect("D_FORMATS")
            .body
            .to_vec()
    });
    let words: Vec<u32> = formats
        .chunks_exact(4)
        .map(|w| u32::from_le_bytes(w.try_into().expect("format word")))
        .collect();
    assert_eq!(
        words,
        vec![
            u32::try_from(FORMAT).unwrap(),
            0,
            0,
            0,
            FMT_CHECK_SETTLES,
            0
        ]
    );
    let declared: Vec<u64> = (u64::from(words[1])..u64::from(words[0]))
        .filter(|format| *format != 1)
        .collect();
    assert_eq!(RUNGS.iter().map(|r| r.format).collect::<Vec<_>>(), declared);
    assert_eq!(
        settle(br#"{"format":1}"#)
            .expect_err("format 1 never shipped")
            .code(),
        refused::R_VERSION
    );

    let records = |bytes: &[u8]| -> Vec<(u16, Vec<u8>)> {
        Records::new(bytes)
            .map(|r| r.expect("settled record"))
            .filter(|r| matches!(r.tag, tag::CONFIG | tag::CORE_CFG))
            .map(|r| (r.tag, r.body.to_vec()))
            .collect()
    };
    for bag in RUNGS
        .iter()
        .map(|r| r.bag)
        .chain(std::iter::once(golden(CURRENT_BAG)))
    {
        let mut checked = OutLease::new(vec![0; 65536], 65536).unwrap();
        let OpenAnswer::Done(status, instance) =
            image.open::<kind::Plane>(&HOST, bag.to_vec(), OPEN_DRY_RUN, &mut checked)
        else {
            panic!("check must perform no I/O")
        };
        assert_eq!(status, Status::OK, "check format {}", marker(bag));
        assert!(instance.is_none());
        let mut opened = OutLease::new(vec![0; 65536], 65536).unwrap();
        let OpenAnswer::Done(status, instance) =
            image.open::<kind::Plane>(&HOST, bag.to_vec(), 0, &mut opened)
        else {
            panic!("opening the golden needs no I/O")
        };
        assert_eq!(status, Status::OK, "open format {}", marker(bag));
        assert!(instance.is_some());
        let expected = if marker(bag) == 0 { APPROVALS } else { &[] };
        checked.with_answer(|bytes| {
            let mut approvals = Vec::new();
            for record in Records::new(bytes).map(|r| r.expect("valid record")) {
                if record.tag == tag::CORE_CFG {
                    let (head, tail) = record.pod_tail::<CoreCfgRec>().expect("core config");
                    assert_eq!(head.section, core_cfg::TRUST_APPROVAL);
                    let (name, value) =
                        tail.split_at(usize::try_from(head.name_len).expect("name length"));
                    approvals.push((std::str::from_utf8(name).expect("agent name"), value));
                }
            }
            assert_eq!(approvals.as_slice(), expected);
        });
        assert_eq!(
            checked.with_answer(records),
            opened.with_answer(records),
            "format {}",
            marker(bag)
        );
        drop(instance);
    }
}
