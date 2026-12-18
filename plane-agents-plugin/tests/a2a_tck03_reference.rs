// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The a2a-0.3 row's reference agent and kit are the pair upstream runs: a2aproject/a2a-java's tck server (v0.3.4,
//! `tck/`, port 9999, its card naming JSON-RPC, gRPC and HTTP+JSON) against a2aproject/a2a-tck tag 0.3.0.beta4
//! (a2a-java's run-tck.yml `TCK_VERSION`). The kit's own python-sut, which the driver used to start, is a 0.2 agent on
//! every SDK (a2a-sdk 0.2.16 serves a 0.2.6 card and no HTTP+JSON; 0.3.x fails on its camelCase executor), so the
//! control failed its own reference and the row had no verdict (plane job 386088).
//!
//! The driver is an example (`test = false`), so this reads its source as written, the way a2a_bindings_selector.rs
//! does; the staged bundle (busbar-release conformance/instruments/a2a-java-stage.sh) is the instrument's.

const MAIN: &str = include_str!("../examples/a2a_conformance/main.rs");
const TCK03: &str = include_str!("../examples/a2a_conformance/tck03.rs");
const JUDGES: &str = include_str!("../examples/a2a_conformance/judges.rs");

/// `const <name>: &str = "<value>";` in `source`, whitespace removed.
fn constant(source: &str, name: &str) -> Option<String> {
    let flat: String = source.split_whitespace().collect();
    let pattern = format!("const{name}:&str=\"");
    let at = flat.find(&pattern)? + pattern.len();
    flat[at..].split('"').next().map(str::to_owned)
}

/// The item `fn <name>` (to its closing brace in column 0) in `source`, whitespace removed.
fn function(source: &str, name: &str) -> String {
    let start = source
        .find(&format!("fn {name}("))
        .unwrap_or_else(|| panic!("no fn {name}"));
    let rest = &source[start..];
    let end = rest.find("\n}\n").map_or(rest.len(), |e| e + 2);
    rest[..end].split_whitespace().collect()
}

#[test]
fn the_0_3_kit_is_tag_0_3_0_beta4() {
    assert_eq!(
        constant(MAIN, "TCK03_REF").as_deref(),
        Some("eb1f804c27ea25db8805264d9ed2d7ca077a7776"),
        "a2a-tck 0.3.0.beta4 by commit"
    );
    let flat: String = JUDGES.split_whitespace().collect();
    assert!(
        flat.contains(
            "\"a2a-0.3\"=>Some(report::Pin{name:\"a2aproject/a2a-tck\",version:\"0.3.0.beta4\","
        ),
        "the a2a-0.3 report names the kit it ran"
    );
    assert!(!MAIN.contains("0.3.0.beta6") && !JUDGES.contains("0.3.0.beta6"));
}

#[test]
fn the_0_3_reference_is_upstreams_a2a_java_tck_server_on_port_9999() {
    assert_eq!(
        constant(MAIN, "A2A_JAVA_REF").as_deref(),
        Some("c33ff5a5eb51e210b4ece95b145ad4fc2212e6d6"),
        "a2a-java v0.3.4 by commit"
    );
    let main: String = MAIN.split_whitespace().collect();
    for path in [
        "home.join(\"jdk/bin/java\")",
        "home.join(\"a2a-java-tck/quarkus-run.jar\")",
        "home.join(\"a2a-java-ref\")",
    ] {
        assert!(main.contains(path), "the instrument does not name {path}");
    }
    let start = function(TCK03, "start_reference");
    for needed in [
        "Command::new(&i.java)",
        ".arg(\"-Dquarkus.http.port=9999\")",
        ".arg(&i.java_tck)",
        "\"SUT_JSONRPC_URL\"",
        "\"SUT_GRPC_URL\"",
        "\"SUT_REST_URL\"",
        "A2A_JAVA_REF",
        "status(9999,CARD,None)==200",
    ] {
        assert!(start.contains(needed), "start_reference lacks {needed}");
    }
    assert!(
        !TCK03.contains("python-sut") && !MAIN.contains("sut_python03"),
        "the kit's 0.2 python-sut is still the 0.3 reference"
    );
}
