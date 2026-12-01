// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE gRPC LINE'S MESSAGES, generated from the a2aproject's own `a2a.proto` (vendored verbatim in `proto/`, with the minimal `google.api` option stubs it imports, from the `a2a-pb` 0.2.0 crate, Apache-2.0), as `a2a-pb` generated them: the prost messages with the well-known types mapped to the plane's own (`crate::wkt`, `pbjson-types`' mapping without its calendar crate), and pbjson's ProtoJSON serde for the `lf.a2a.v1` package, patched as `a2a-pb` patched it so a JSON `null` for a repeated or map member reads as empty (ARCHITECT ruling Q1 (C), 2026-10-04: the plane generates its messages; no gRPC server stack in a plane's closure).

use std::collections::BTreeMap;
use std::error::Error;
use std::path::{Path, PathBuf};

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
    "map_.next_value::<std::collections::BTreeMap<_, _>>()?",
    "map_.next_value::<Option<std::collections::BTreeMap<_, _>>>()?.unwrap_or_default()",
);

/// A null google.protobuf.Value is a selected oneof arm. Read it with Value's
/// deserializer before the surrounding Option can interpret it as an absent field.
const PART_DATA: (&str, &str) = (
    "map_.next_value::<::std::option::Option<_>>()?.map(part::Content::Data)",
    "Some(part::Content::Data(map_.next_value()?))",
);

/// Every proto `map` field becomes a `BTreeMap`, in prost's messages and in pbjson's serde alike:
/// the request-path module that includes them bans `std::collections::HashMap` (SipHash), and
/// neither generator can name another hasher. A map's members are the same; only the order they
/// are walked in (and written out in) is now the key order instead of a per-process random one.
const BTREE_MAP_PATHS: &[&str] = &["."];

/// pbjson writes an enum member it cannot name as
/// `serde::ser::Error::custom(format!("Invalid variant {}", v))`: `format!` allocates a String the
/// request path bans. `Error::custom` takes any `Display`, so the same text goes through
/// `format_args!` (no String).
const INVALID_VARIANT: (&str, &str) = (
    "serde::ser::Error::custom(format!(",
    "serde::ser::Error::custom(format_args!(",
);

/// How many map fields the vendored proto has: the null-map patch must match each.
const NULL_MAP_FIELDS: usize = 7;

/// Preserve the OS error along with the stage and file that produced it.
fn file_error(stage: &str, path: &Path, error: std::io::Error) -> std::io::Error {
    std::io::Error::new(error.kind(), format!("{stage} {}: {error}", path.display()))
}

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
        .extern_path(".google.protobuf", "crate::wkt")
        .btree_map(BTREE_MAP_PATHS);
    config.compile_protos(PROTO_FILES, PROTO_INCLUDES)?;

    let descriptor_set = std::fs::read(&descriptor_path)
        .map_err(|e| file_error("read descriptor", &descriptor_path, e))?;
    pbjson_build::Builder::new()
        .out_dir(&out_dir)
        .register_descriptors(&descriptor_set)?
        .btree_map(BTREE_MAP_PATHS.iter().copied())
        .build(PROTOJSON_PACKAGES)?;

    let serde_path = out_dir.join("lf.a2a.v1.serde.rs");
    let mut generated = std::fs::read_to_string(&serde_path)
        .map_err(|e| file_error("read generated serde", &serde_path, e))?;

    let proto = std::fs::read_to_string(PROTO_FILES[0])
        .map_err(|e| file_error("read vendored proto", Path::new(PROTO_FILES[0]), e))?;
    if generated.matches(PART_DATA.0).count() != 1 {
        return Err("expected one generated Part.data oneof deserializer".into());
    }
    generated = generated.replace(PART_DATA.0, PART_DATA.1);
    let maps = generated.matches(NULL_MAP.0).count();
    if maps != NULL_MAP_FIELDS {
        return Err(format!(
            "the null-map patch matched {maps} map field(s), not the vendored proto's {NULL_MAP_FIELDS}"
        )
        .into());
    }
    generated = generated.replace(NULL_MAP.0, NULL_MAP.1);
    generated = patch_null_repeated(&generated, &proto)?;
    // pbjson writes its visitors' expectation as `write!(.., "{:?}", &FIELDS)`: the borrow is
    // redundant (`FIELDS` is already a reference), and clippy says so over the included file.
    generated = generated.replace("&FIELDS)", "FIELDS)");
    // pbjson writes a bytes field through base64's deprecated `encode`, which is the standard engine's
    // `encode`; the generated text calls that directly (same output), so nothing names the deprecated item.
    // Its borrow of a value that is already a reference (`&v`, which the generator allowed) goes with it.
    generated = generated.replace(
        "pbjson::private::base64::encode(&v)",
        "pbjson::private::base64::Engine::encode(&pbjson::private::base64::engine::general_purpose::STANDARD, v)",
    );
    generated = generated.replace(
        "pbjson::private::base64::encode(",
        "pbjson::private::base64::Engine::encode(&pbjson::private::base64::engine::general_purpose::STANDARD, ",
    );
    let variants = generated.matches(INVALID_VARIANT.0).count();
    generated = generated.replace(INVALID_VARIANT.0, INVALID_VARIANT.1);
    if variants == 0 || generated.contains("format!(") {
        return Err(format!(
            "the invalid-variant patch matched {variants} site(s) and left a `format!` in the \
             generated serde"
        )
        .into());
    }
    if generated.contains("HashMap") {
        return Err("pbjson wrote a HashMap although every map path is a BTreeMap".into());
    }
    // The generators write lint allowances; the crate bans every `#[allow]` (lint rule LR-110),
    // so the generated text is made not to need one. Each allowance the generators are known to
    // write is dropped, and the code it covered is made right here instead.
    let (generated, _) = without_allows(&generated, "pbjson-build")?;
    let prost_path = out_dir.join("lf.a2a.v1.rs");
    let messages = std::fs::read_to_string(&prost_path)
        .map_err(|e| file_error("read generated messages", &prost_path, e))?;
    // `#[allow(deprecated)]` covered pbjson's reading and writing of the proto's two
    // `[deprecated = true]` fields (OAuthFlows `implicit` and `password`), which prost marks
    // `#[deprecated]`. The plane must still carry them on the wire (the deprecation is the
    // protocol's, not a reason to drop the member), so the Rust marker goes, each one matched
    // to a field the proto declares deprecated.
    let (messages, marked) = replace_lines(&messages, "#[deprecated]");
    let declared = proto.matches("deprecated = true").count();
    if marked != declared {
        return Err(format!(
            "prost marked {marked} item(s) `#[deprecated]`, not the vendored proto's {declared}"
        )
        .into());
    }
    let (messages, _) = without_allows(&messages, "prost-build")?;
    let (messages, generated) = rename_scheme_variants(&messages, &generated)?;
    std::fs::write(&prost_path, messages)
        .map_err(|e| file_error("write patched messages", &prost_path, e))?;
    std::fs::write(&serde_path, generated)
        .map_err(|e| file_error("write patched serde", &serde_path, e))?;
    Ok(())
}

/// The `SecurityScheme.scheme` oneof's Rust variants (prost's `security_scheme::Scheme` and pbjson's field enum),
/// each named after its message (`ApiKeySecurityScheme`, ..): every one ends with the enum's name and all share the
/// `SecurityScheme` postfix (clippy `enum_variant_names`, which the generators allowed). The Rust names go short;
/// the wire is untouched (prost encodes by tag, pbjson by the JSON names it writes as strings).
const SCHEME_VARIANTS: [(&str, &str); 5] = [
    ("ApiKeySecurityScheme", "ApiKey"),
    ("HttpAuthSecurityScheme", "HttpAuth"),
    ("Oauth2SecurityScheme", "Oauth2"),
    ("OpenIdConnectSecurityScheme", "OpenIdConnect"),
    ("MtlsSecurityScheme", "Mtls"),
];

/// `messages` (prost) and `serde` (pbjson) with each `SCHEME_VARIANTS` variant renamed at its definition and every
/// path naming it; errors when a definition is not found exactly once (the generators' output changed shape).
fn rename_scheme_variants(messages: &str, serde: &str) -> Result<(String, String), Box<dyn Error>> {
    let mut messages = messages.to_owned();
    let mut serde = serde.to_owned();
    for (from, to) in SCHEME_VARIANTS {
        let def = format!("{from}(super::");
        if messages.matches(&def).count() != 1 {
            return Err(format!("prost's Scheme oneof does not define `{from}` once").into());
        }
        messages = messages.replace(&def, &format!("{to}(super::"));
        messages = messages.replace(&format!("Scheme::{from}"), &format!("Scheme::{to}"));
        let path = format!("Scheme::{from}");
        let field = format!("GeneratedField::{from}");
        if !serde.contains(&path) || !serde.contains(&field) {
            return Err(format!("pbjson's SecurityScheme serde does not name `{from}`").into());
        }
        serde = serde.replace(&path, &format!("Scheme::{to}"));
        serde = serde.replace(&field, &format!("GeneratedField::{to}"));
        let mut out = String::with_capacity(serde.len());
        let mut defs = 0;
        let def_line = format!("{from},");
        for line in serde.split_inclusive('\n') {
            if line.trim() == def_line {
                defs += 1;
                out.push_str(&line.replacen(from, to, 1));
            } else {
                out.push_str(line);
            }
        }
        if defs != 1 {
            return Err(
                format!("pbjson's field enum defines `{from}` {defs} time(s), not once").into(),
            );
        }
        serde = out;
    }
    Ok((messages, serde))
}

/// `text` without its lines that are exactly `needle` (once trimmed), and how many were.
fn replace_lines(text: &str, needle: &str) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let mut hits = 0;
    for line in text.split_inclusive('\n') {
        if line.trim() == needle {
            hits += 1;
        } else {
            out.push_str(line);
        }
    }
    (out, hits)
}

/// Treat null as empty for the listed repeated fields, matching each occurrence to a proto declaration.
fn patch_null_repeated(text: &str, proto: &str) -> Result<String, Box<dyn Error>> {
    const ASSIGNMENT: &str = "__ = Some(map_.next_value()?);";
    const NULL_ASSIGNMENT: &str = "__ = Some(map_.next_value::<Option<_>>()?.unwrap_or_default());";

    let mut counts: BTreeMap<_, (usize, usize)> =
        NULL_REPEATED.iter().map(|&name| (name, (0, 0))).collect();
    for line in proto.lines() {
        let mut words = line.split_whitespace();
        if words.next() != Some("repeated") {
            continue;
        }
        let count = words
            .nth(1)
            .and_then(|field| field.split('=').next())
            .and_then(|name| counts.get_mut(name));
        if let Some((declared, _)) = count {
            *declared += 1;
        }
    }

    let total: usize = counts.values().map(|&(declared, _)| declared).sum();
    let mut out =
        String::with_capacity(text.len() + total * (NULL_ASSIGNMENT.len() - ASSIGNMENT.len()));
    let mut copied = 0;
    for (at, _) in text.match_indices(ASSIGNMENT) {
        // Read the complete name so `default_input_modes` counts only for itself.
        let before = &text[..at];
        let start = before
            .trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_')
            .len();
        if let Some((_, hits)) = counts.get_mut(&text[start..at]) {
            out.push_str(&text[copied..at]);
            out.push_str(NULL_ASSIGNMENT);
            copied = at + ASSIGNMENT.len();
            *hits += 1;
        }
    }
    out.push_str(&text[copied..]);

    for &member in NULL_REPEATED {
        let (declared, hits) = counts[member];
        if declared == 0 || hits != declared {
            return Err(format!(
                "the null-repeated patch for `{member}` matched {hits} field(s), not the vendored \
                 proto's {declared}"
            )
            .into());
        }
    }
    Ok(out)
}

/// The lints the generators are known to allow, one `#[allow(..)]` line each. Dropping one of
/// these is safe: `deprecated` is answered by `replace_lines` above; the others only silence
/// style or unused-name lints over code the generator writes (`needless_borrow*` over a borrow
/// that generic argument position needs, `unused_variables` over a visitor argument,
/// `enum_variant_names` over the field-name enum).
const KNOWN_ALLOWS: &[&str] = &[
    "deprecated",
    "unused_variables",
    "clippy::enum_variant_names",
    "clippy::needless_borrow",
    "clippy::needless_borrows_for_generic_args",
];

/// `text` without every `#[allow(..)]` line the generator `tool` wrote, and how many were.
/// Errors on an allowance that is not one line naming only `KNOWN_ALLOWS`: the generator's
/// output changed shape and the pass must be read again, never guessed through.
fn without_allows(text: &str, tool: &str) -> Result<(String, usize), Box<dyn Error>> {
    let mut out = String::with_capacity(text.len());
    let mut hits = 0;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim();
        if !trimmed.contains("#[allow(") {
            out.push_str(line);
            continue;
        }
        let names = trimmed
            .strip_prefix("#[allow(")
            .and_then(|rest| rest.strip_suffix(")]"));
        match names {
            Some(names) if names.split(',').all(|n| KNOWN_ALLOWS.contains(&n.trim())) => {
                hits += 1;
            }
            _ => {
                return Err(format!(
                    "{tool} wrote an allowance this pass does not know: `{trimmed}`"
                )
                .into());
            }
        }
    }
    Ok((out, hits))
}
