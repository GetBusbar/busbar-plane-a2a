// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A2A-IR stage 1: inventory the existing core/dialect dependencies before moving them.
//! A row is one dependency (source file, dialect identifier), not a source line: formatting cannot hide it.
//! The baseline must shrink as dependencies move into their binding/version modules. Stale rows fail too.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use proc_macro2::{TokenStream, TokenTree};
use syn::visit::{self, Visit};

const LEGACY: &[&str] = &[
    "jsonrpc",
    "http_json",
    "leg",
    "proto",
    "grpc",
    "grpc_model",
    "wkt",
    "JsonRpc",
    "Rest",
    "Grpc",
];
const BINDINGS: &[&str] = &[
    "jsonrpc_v03",
    "jsonrpc_v10",
    "http_json_v03",
    "http_json_v10",
    "grpc_v03",
    "grpc_v10",
];

struct Names(BTreeSet<String>);

impl Names {
    fn tokens(&mut self, stream: TokenStream) {
        for token in stream {
            match token {
                TokenTree::Ident(ident) => {
                    self.0.insert(ident.to_string());
                }
                TokenTree::Group(group) => self.tokens(group.stream()),
                TokenTree::Punct(_) | TokenTree::Literal(_) => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for Names {
    fn visit_ident(&mut self, ident: &'ast proc_macro2::Ident) {
        self.0.insert(ident.to_string());
    }

    // Documentation, fixture strings and test-only modules are not production dependencies.
    fn visit_attribute(&mut self, _: &'ast syn::Attribute) {}

    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        let test_only = item.attrs.iter().any(|attr| {
            attr.path().is_ident("cfg")
                && attr
                    .parse_args::<syn::Path>()
                    .is_ok_and(|path| path.is_ident("test"))
        });
        if !test_only {
            visit::visit_item_mod(self, item);
        }
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        visit::visit_macro(self, mac);
        self.tokens(mac.tokens.clone());
    }
}

fn identifiers(source: &str) -> BTreeSet<String> {
    let file = syn::parse_file(source).expect("production Rust parses");
    let mut names = Names(BTreeSet::new());
    names.visit_file(&file);
    names.0
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("source directory") {
        let path = entry.expect("source entry").path();
        if path.is_dir() {
            if path.file_name().expect("directory name") != "tests" {
                rust_files(&path, out);
            }
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn dependencies(path: &str, source: &str, dialects: &BTreeSet<String>) -> BTreeSet<String> {
    let mut names = identifiers(source);
    let mut forbidden: BTreeSet<String> = LEGACY.iter().map(|word| (*word).to_owned()).collect();
    forbidden.extend(dialects.iter().cloned());
    // Only this const registry may name all dialect implementations. It is the core's entry point.
    if path == "dialect/mod.rs" {
        forbidden.clear();
    } else if let Some(rest) = path.strip_prefix("dialect/") {
        let own = rest.split('/').next().expect("dialect directory");
        forbidden.remove(own);
    }
    names.retain(|name| forbidden.contains(name));
    names
        .into_iter()
        .map(|name| format!("{path}\t{name}"))
        .collect()
}

#[test]
fn core_and_dialects_have_only_the_recorded_dependencies() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let src = root.join("../plane-agents/src");
    let mut dialects: BTreeSet<String> = BINDINGS.iter().map(|name| (*name).to_owned()).collect();
    let registry = src.join("dialect");
    if registry.exists() {
        for entry in std::fs::read_dir(registry).expect("dialect directory") {
            let path = entry.expect("dialect entry").path();
            let name = if path.is_dir() {
                path.file_name()
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                path.file_stem()
            } else {
                None
            };
            if let Some(name) = name.filter(|name| *name != "mod") {
                dialects.insert(name.to_str().expect("UTF-8").to_owned());
            }
        }
    }
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let mut actual = BTreeSet::new();
    for path in files {
        let relative = path
            .strip_prefix(&src)
            .expect("under src")
            .to_str()
            .expect("UTF-8");
        actual.extend(dependencies(
            relative,
            &std::fs::read_to_string(&path).expect("source"),
            &dialects,
        ));
    }
    let baseline = std::fs::read_to_string(root.join("tests/ir_architecture.tsv"))
        .expect("architecture inventory");
    let recorded: BTreeSet<String> = baseline
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect();
    let added: Vec<_> = actual.difference(&recorded).collect();
    let stale: Vec<_> = recorded.difference(&actual).collect();
    assert!(
        added.is_empty(),
        "new core/dialect dependencies: {added:#?}"
    );
    assert!(
        stale.is_empty(),
        "remove resolved inventory entries: {stale:#?}"
    );
}

#[test]
fn dependency_guard_ignores_comments_and_literals_but_sees_macro_identifiers() {
    let dialects = BINDINGS.iter().map(|word| (*word).to_owned()).collect();
    let source = "// grpc\nfn f() { let _ = \"JsonRpc\"; call!(grpc_v10); }";
    assert_eq!(
        dependencies("session.rs", source, &dialects),
        BTreeSet::from(["session.rs\tgrpc_v10".to_owned()])
    );
}

#[test]
fn dialects_can_name_themselves_but_cannot_import_a_sibling() {
    let dialects = BINDINGS.iter().map(|word| (*word).to_owned()).collect();
    assert_eq!(
        dependencies(
            "dialect/jsonrpc_v03/read.rs",
            "use super::jsonrpc_v03; use crate::dialect::grpc_v10;",
            &dialects
        ),
        BTreeSet::from(["dialect/jsonrpc_v03/read.rs\tgrpc_v10".to_owned()])
    );
    assert!(dependencies(
        "dialect/mod.rs",
        "mod jsonrpc_v03; mod grpc_v10;",
        &dialects
    )
    .is_empty());
}

#[test]
fn message_and_part_mapping_crosses_the_plane_owned_ir() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../plane-agents/src");
    for (path, name, required) in [
        ("leg.rs", "message", "ir"),
        ("ir/write.rs", "write_part", "Part"),
    ] {
        let source = std::fs::read_to_string(src.join(path)).expect("mapper source");
        let file = syn::parse_file(&source).expect("Rust source");
        let function = file
            .items
            .iter()
            .find_map(|item| match item {
                syn::Item::Fn(function) if function.sig.ident == name => Some(function),
                _ => None,
            })
            .expect("mapper exists");
        let mut names = Names(BTreeSet::new());
        names.visit_block(&function.block);
        assert!(
            names.0.contains(required),
            "{name} must read and write the plane IR"
        );
        assert_eq!(
            (names.0.contains("members"), names.0.contains("get")),
            (false, false),
            "{name} must not inspect or map wire fields directly"
        );
    }
}

#[test]
fn task_updates_and_configuration_cross_the_plane_owned_ir() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../plane-agents/src");
    let source = std::fs::read_to_string(src.join("leg.rs")).expect("leg source");
    let file = syn::parse_file(&source).expect("Rust source");
    for name in [
        "task_object",
        "status_update",
        "artifact_update",
        "configuration",
    ] {
        let function = file
            .items
            .iter()
            .find_map(|item| match item {
                syn::Item::Fn(function) if function.sig.ident == name => Some(function),
                _ => None,
            })
            .expect("mapper exists");
        let mut names = Names(BTreeSet::new());
        names.visit_block(&function.block);
        assert!(
            names.0.contains("ir"),
            "{name} must read and write the plane IR"
        );
        assert_eq!(
            (names.0.contains("members"), names.0.contains("get")),
            (false, false),
            "{name} must not inspect or map wire fields directly"
        );
    }
}
