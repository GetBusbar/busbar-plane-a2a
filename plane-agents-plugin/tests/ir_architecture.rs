// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Enforces the core/dialect dependency inventory by AST identifier so formatting cannot mask drift.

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
        match rest.rsplit('/').next() {
            Some("v03.rs") => {
                forbidden.insert("v10".to_owned());
            }
            Some("v10.rs") => {
                forbidden.insert("v03".to_owned());
            }
            _ => {}
        }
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
    assert_eq!(
        dependencies(
            "dialect/jsonrpc/v03.rs",
            "use super::v10::CODEC;",
            &dialects
        ),
        BTreeSet::from(["dialect/jsonrpc/v03.rs\tv10".to_owned()])
    );
    assert!(dependencies(
        "dialect/mod.rs",
        "mod jsonrpc_v03; mod grpc_v10;",
        &dialects
    )
    .is_empty());
}

fn source(path: &str) -> syn::File {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../plane-agents/src");
    syn::parse_file(&std::fs::read_to_string(root.join(path)).expect("mapper source"))
        .expect("Rust source")
}

fn function(file: &syn::File, name: &str) -> BTreeSet<String> {
    let function = file
        .items
        .iter()
        .find_map(|item| match item {
            syn::Item::Fn(f) if f.sig.ident == name => Some(f),
            _ => None,
        })
        .expect("codec function");
    let mut names = Names(BTreeSet::new());
    names.visit_item_fn(function);
    names.0
}

#[test]
fn binding_writers_accept_only_typed_request_and_event_content() {
    for binding in BINDINGS.iter().filter(|&&binding| binding != "grpc_v03") {
        let path = match binding.rsplit_once('_') {
            Some((family @ ("jsonrpc" | "http_json"), version)) => {
                format!("dialect/{family}/{version}.rs")
            }
            _ => format!("dialect/{binding}.rs"),
        };
        let file = source(&path);
        for (name, input) in [("write", "Request"), ("answer", "Event")] {
            let names = function(&file, name);
            assert!(names.contains(input), "{binding} {name} must take {input}");
            for raw in ["Value", "Input", "get", "members", "from_slice"] {
                assert!(!names.contains(raw), "{binding} {name} reads {raw}");
            }
        }
    }
    assert!(function(&source("dialect/grpc_v03.rs"), "refusal").contains("version_not_supported"));
}

#[test]
fn request_and_event_writers_dispatch_all_content_through_the_ir() {
    let file = source("ir/exchange.rs");
    for (ty, method_name, required) in [
        (
            "Request",
            "serialize",
            &["WrittenMessage", "write_configuration", "registration"][..],
        ),
        (
            "Event",
            "write",
            &[
                "write_message",
                "write_task",
                "write_status_update",
                "write_artifact_update",
            ][..],
        ),
    ] {
        let writer = file
            .items
            .iter()
            .find_map(|item| {
                let syn::Item::Impl(item) = item else {
                    return None;
                };
                let syn::Type::Path(path) = item.self_ty.as_ref() else {
                    return None;
                };
                if path.path.segments.last().is_none_or(|s| s.ident != ty) {
                    return None;
                }
                item.items.iter().find_map(|method| match method {
                    syn::ImplItem::Fn(f) if f.sig.ident == method_name => Some(f),
                    _ => None,
                })
            })
            .expect("IR writer");
        let mut names = Names(BTreeSet::new());
        names.visit_block(&writer.block);
        for field in required {
            assert!(names.0.contains(*field), "{ty} does not use {field}");
        }
        assert!(!names.0.contains("members") && !names.0.contains("get"));
    }

    let part = function(&source("ir/write.rs"), "write_part");
    assert!(part.contains("Part") && !part.contains("Value") && !part.contains("get"));
}

fn version(text: &str) -> (u64, u64, u64) {
    let mut parts = text
        .split('.')
        .map(|part| part.parse::<u64>().expect("a version number"));
    let mut next = || parts.next().expect("three version parts");
    (next(), next(), next())
}

#[test]
fn the_pinned_dimpl_version_is_outside_every_banned_range() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let read = |file: &str| std::fs::read_to_string(root.join(file)).expect("a workspace file");
    let (manifest, policy) = (read("Cargo.toml"), read("deny.toml"));
    let pinned = manifest
        .lines()
        .find_map(|line| line.strip_prefix("dimpl = { version = \"="))
        .and_then(|rest| rest.split('"').next())
        .map(version)
        .expect("the exact dimpl pin");
    let mut rows = 0;
    for range in policy
        .lines()
        .filter_map(|line| line.trim().strip_prefix("{ crate = \"dimpl:"))
        .filter_map(|rest| rest.split('"').next())
    {
        rows += 1;
        let banned = match range.strip_prefix(">=") {
            Some(low) => pinned >= version(low),
            None => pinned < version(range.strip_prefix('<').expect("an upper bound")),
        };
        assert!(
            !banned,
            "deny.toml bans dimpl {range}, which holds {pinned:?}"
        );
    }
    assert_eq!(rows, 2, "one row below the pinned line and one above it");
}
