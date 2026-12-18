// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `BINDINGS=grpc` (busbar-transport-grpc's suite runs the a2a and a2a-acts rows this way): the driver must read the
//! selector before any instrument starts, refuse an unknown value with exit 2, and hand the selection to every leg
//! that names a transport, never a fixed "every binding" argument. Without it a gRPC-only run silently judges every
//! binding and its verdict cannot say which binding carried it.
//!
//! The driver is an example (`test = false`), so this reads its source as written, the way a2a_harness_companions.rs
//! reads main.rs. The selector's behaviour itself is pinned in a2a_control_baseline.rs.

use syn::spanned::Spanned;

const MAIN: &str = include_str!("../examples/a2a_conformance/main.rs");
const JUDGES: &str = include_str!("../examples/a2a_conformance/judges.rs");
const SUITES: &str = include_str!("../../testing/conformance/suites.tsv");

/// The source text of `node`, whitespace removed, so rustfmt's line breaks never decide the test.
fn text(source: &str, node: &impl Spanned) -> String {
    let (start, end) = (node.span().start().line, node.span().end().line);
    source
        .lines()
        .skip(start - 1)
        .take(end + 1 - start)
        .collect::<String>()
        .split_whitespace()
        .collect()
}

/// Each statement of `fn main`, whitespace removed, in order.
fn main_statements() -> Vec<String> {
    let file = syn::parse_file(MAIN).expect("the driver parses");
    let main = file
        .items
        .iter()
        .find_map(|item| match item {
            syn::Item::Fn(f) if f.sig.ident == "main" => Some(f),
            _ => None,
        })
        .expect("the driver has a main");
    main.block.stmts.iter().map(|s| text(MAIN, s)).collect()
}

fn first(stmts: &[String], needle: &str) -> Option<usize> {
    stmts.iter().position(|s| s.contains(needle))
}

#[test]
fn the_driver_reads_bindings_before_any_instrument_and_refuses_an_unknown_one() {
    let stmts = main_statements();
    let read = first(&stmts, "std::env::var(control::BINDINGS_VAR)")
        .expect("main reads BINDINGS (control::BINDINGS_VAR)");
    let refuse = first(&stmts, "control::bindings(&suite,")
        .expect("main judges the BINDINGS value for its suite (control::bindings)");
    assert!(
        stmts[refuse].contains("Err(") && stmts[refuse].contains("returnExitCode::from(2)"),
        "an unknown BINDINGS value exits 2: {}",
        stmts[refuse]
    );
    let judge = first(&stmts, "judges::judge(").expect("main runs the third-party judges");
    let instrument = first(&stmts, "Instrument::find()").expect("main finds the instrument");
    assert!(
        read < refuse && refuse < judge && refuse < instrument,
        "BINDINGS is judged before any instrument starts (read {read}, refuse {refuse}, judge {judge}, instrument {instrument})"
    );
    assert!(
        stmts
            .iter()
            .any(|s| s.contains(".line(&suite)") && s.contains("eprintln!")),
        "the driver prints the selection line"
    );
    assert!(
        stmts
            .iter()
            .any(|s| s.contains(".record(&suite)") && s.contains("verdict[\"bindings\"]")),
        "verdict.json records the selection under bindings"
    );
}

#[test]
fn no_leg_names_a_fixed_every_binding_transport() {
    let main: String = MAIN.split_whitespace().collect();
    assert!(
        !main.contains("\"jsonrpc,http_json,grpc\""),
        "the 1.0 TCK's subject and control take the selection's transport (Bindings::tck_transport), not a fixed one"
    );
    assert!(main.contains("judges::judge(&suite,&work,sel)"));
    assert!(main.contains("control(&i,&work,sel)") && main.contains("subject(&i,&work,sel)"));
    let judges: String = JUDGES.split_whitespace().collect();
    assert!(
        !judges.contains("&[\"all\"]"),
        "ACTS's subject and control take the selection's transports (Bindings::acts, acts_control), not `all`"
    );
    for call in ["sel.acts()", "sel.acts_control()", "sel.acts_raw()"] {
        assert!(judges.contains(call), "judges.rs ACTS passes {call}");
    }
}

#[test]
fn the_suites_table_states_the_selector_for_a2a_and_a2a_acts() {
    let head: Vec<&str> = SUITES.lines().filter(|l| l.starts_with('#')).collect();
    let said = head.join(" ");
    assert!(
        said.contains("BINDINGS=grpc"),
        "suites.tsv states BINDINGS=grpc"
    );
    assert!(
        said.contains("a2a-acts") && said.contains("exits 2"),
        "suites.tsv states which rows take it and that anything else exits 2"
    );
}
