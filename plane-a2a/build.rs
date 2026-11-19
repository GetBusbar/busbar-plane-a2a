// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE gRPC LINE'S MESSAGES, generated from the a2aproject's own `a2a.proto` (vendored verbatim in `proto/`, with the minimal `google.api` option stubs it imports, from the `a2a-pb` 0.2.0 crate, Apache-2.0), as `a2a-pb` generated them: the prost messages with the well-known types mapped to the plane's own (`crate::wkt`, `pbjson-types`' mapping without its calendar crate), and pbjson's ProtoJSON serde for the `lf.a2a.v1` package, patched as `a2a-pb` patched it so a JSON `null` for a repeated or map member reads as empty (ARCHITECT ruling Q1 (C), 2026-10-04: the plane generates its messages; no gRPC server stack in a plane's closure).

use std::error::Error;
use std::path::PathBuf;

const PROTO_FILES: &[&str] = &["proto/a2a.proto"];
const PROTO_INCLUDES: &[&str] = &["proto"];
const PROTOJSON_PACKAGES: &[&str] = &[".lf.a2a.v1"];

/// The repeated members a `null` reads as empty for (`a2a-pb`'s own patch list).
const NULL_REPEATED: &[&str] = &[
    "extensions",
    "supported_interfaces",
    "security_requirements",
    "default_input_modes",
    "default_output_modes",
    "skills",
    "signatures",
    "tags",
    "examples",
    "input_modes",
    "output_modes",
    "parts",
    "reference_task_ids",
    "accepted_output_modes",
    "list",
    "configs",
    "tasks",
    "artifacts",
    "history",
];

const NULL_MAP: (&str, &str) = (
    "map_.next_value::<std::collections::HashMap<_, _>>()?",
    "map_.next_value::<Option<std::collections::HashMap<_, _>>>()?.unwrap_or_default()",
);

/// How many map fields the vendored proto has: the null-map patch must match each.
const NULL_MAP_FIELDS: usize = 7;

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo::rerun-if-changed=proto");

    let out_dir = PathBuf::from(std::env::var("OUT_DIR")?);
    let descriptor_path = out_dir.join("a2a-descriptor.bin");
    let mut config = prost_build::Config::new();
    config
        .protoc_executable(protoc_bin_vendored::protoc_bin_path()?)
        .out_dir(&out_dir)
        .file_descriptor_set_path(&descriptor_path)
        .compile_well_known_types()
        .extern_path(".google.protobuf", "crate::wkt");
    config.compile_protos(PROTO_FILES, PROTO_INCLUDES)?;

    let descriptor_set = std::fs::read(&descriptor_path)?;
    pbjson_build::Builder::new()
        .out_dir(&out_dir)
        .register_descriptors(&descriptor_set)?
        .build(PROTOJSON_PACKAGES)?;

    let serde_path = out_dir.join("lf.a2a.v1.serde.rs");
    let mut generated = std::fs::read_to_string(&serde_path)?;

    let proto = std::fs::read_to_string(PROTO_FILES[0])?;
    let maps = generated.matches(NULL_MAP.0).count();
    if maps != NULL_MAP_FIELDS {
        return Err(format!(
            "the null-map patch matched {maps} map field(s), not the vendored proto's {NULL_MAP_FIELDS}"
        )
        .into());
    }
    generated = generated.replace(NULL_MAP.0, NULL_MAP.1);
    for member in NULL_REPEATED {
        let needle = format!("{member}__ = Some(map_.next_value()?);");
        let patch =
            format!("{member}__ = Some(map_.next_value::<Option<_>>()?.unwrap_or_default());");
        let (patched, hits) = replace_whole(&generated, &needle, &patch);
        let declared = repeated_fields(&proto, member);
        if declared == 0 || hits != declared {
            return Err(format!(
                "the null-repeated patch for `{member}` matched {hits} field(s), not the vendored \
                 proto's {declared}"
            )
            .into());
        }
        generated = patched;
    }
    // pbjson writes its visitors' expectation as `write!(.., "{:?}", &FIELDS)`: the borrow is
    // redundant (`FIELDS` is already a reference), and clippy says so over the included file.
    generated = generated.replace("&FIELDS)", "FIELDS)");
    // Every allowance the generators write is stated with its reason: a bare `#[allow]` is an
    // escape nobody can review (lint rule LR-110).
    let (generated, serde_allows) = reasoned(&generated, "pbjson-build")?;
    let prost_path = out_dir.join("lf.a2a.v1.rs");
    let (messages, prost_allows) = reasoned(&std::fs::read_to_string(&prost_path)?, "prost-build")?;
    std::fs::write(&prost_path, messages)?;
    println!(
        "cargo::warning=a2a generated code: {} allowances given their reason",
        serde_allows + prost_allows
    );
    std::fs::write(serde_path, generated)?;
    Ok(())
}

/// How many fields named `name` the proto source `proto` declares `repeated`: every line `repeated <type> <name> = <tag>;`.
fn repeated_fields(proto: &str, name: &str) -> usize {
    proto
        .lines()
        .filter(|line| {
            let mut words = line.split_whitespace();
            words.next() == Some("repeated")
                && words.next().is_some()
                && words
                    .next()
                    .is_some_and(|field| field.split('=').next() == Some(name))
        })
        .count()
}

/// `text` with every `needle` that starts a whole identifier replaced by `with`, and how many were:
fn replace_whole(text: &str, needle: &str, with: &str) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let (mut at, mut hits) = (0, 0);
    while let Some(found) = text[at..].find(needle) {
        let start = at + found;
        let whole = text[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));
        out.push_str(&text[at..start]);
        if whole {
            out.push_str(with);
            hits += 1;
        } else {
            out.push_str(needle);
        }
        at = start + needle.len();
    }
    out.push_str(&text[at..]);
    (out, hits)
}

/// `text` with every bare `#[allow(..)]` the generator `tool` wrote given its reason, and how
/// many were. An allowance the generator already reasoned is left as written. Errors when an
/// attribute is not closed where it should be: the generator's output changed shape and the
/// pass must be read again, never guessed through.
fn reasoned(text: &str, tool: &str) -> Result<(String, usize), Box<dyn Error>> {
    const OPEN: &str = "#[allow(";
    let reason = format!(
        ", reason = \"written by {tool} over the vendored a2a.proto; the generated code is not \
         edited by hand\")]"
    );
    let mut out = String::with_capacity(text.len() + text.matches(OPEN).count() * reason.len());
    let (mut at, mut hits) = (0, 0);
    while let Some(found) = text[at..].find(OPEN) {
        let start = at + found;
        let Some(close) = text[start..].find(")]") else {
            return Err(format!("a generated `#[allow(` at byte {start} is never closed").into());
        };
        let end = start + close;
        let inside = &text[start + OPEN.len()..end];
        if inside.contains('\n') || inside.contains('[') {
            return Err(format!(
                "a generated `#[allow(..)]` at byte {start} is not one line of lint names"
            )
            .into());
        }
        out.push_str(&text[at..end]);
        if inside.contains("reason") {
            out.push_str(")]");
        } else {
            out.push_str(&reason);
            hits += 1;
        }
        at = end + 2;
    }
    out.push_str(&text[at..]);
    Ok((out, hits))
}
