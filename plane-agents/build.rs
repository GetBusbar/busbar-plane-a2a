// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Generates `lf.a2a.v1` prost messages and pbjson ProtoJSON serde from vendored `proto/a2a.proto`,
//! patched for `crate::wkt`, `BTreeMap`, null-as-default fields, and zero-`#[allow]` request-path lints.

use std::collections::BTreeMap;
use std::error::Error;
use std::path::{Path, PathBuf};

const PROTO_FILES: &[&str] = &["proto/a2a.proto"];
const PROTO_INCLUDES: &[&str] = &["proto"];
const PROTOJSON_PACKAGES: &[&str] = &[".lf.a2a.v1"];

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

// A null `google.protobuf.Value` is a valid selected oneof arm, not an absent field.
const PART_DATA: (&str, &str) = (
    "map_.next_value::<::std::option::Option<_>>()?.map(part::Content::Data)",
    "Some(part::Content::Data(map_.next_value()?))",
);

// Request-path lints ban `HashMap` (SipHash) and `format!`; force `BTreeMap` and `format_args!`.
const BTREE_MAP_PATHS: &[&str] = &["."];

const INVALID_VARIANT: (&str, &str) = (
    "serde::ser::Error::custom(format!(",
    "serde::ser::Error::custom(format_args!(",
);

const NULL_MAP_FIELDS: usize = 7;

// ProtoJSON reads a null singular field as its default. pbjson does so only for messages and `optional` fields.
const NULL_TEXT: (&str, &str) = (
    "__ = Some(map_.next_value()?);",
    "__ = Some(map_.next_value::<Option<_>>()?.unwrap_or_default());",
);
const NULL_NUMBER: (&str, &str) = (
    "Some(map_.next_value::<::pbjson::private::NumberDeserialize<_>>()?.0)",
    "Some(map_.next_value::<Option<::pbjson::private::NumberDeserialize<_>>>()?.map(|x| x.0).unwrap_or_default())",
);
const NULL_STATE: (&str, &str) = (
    "Some(map_.next_value::<TaskState>()? as i32)",
    "Some(map_.next_value::<Option<TaskState>>()?.unwrap_or_default() as i32)",
);
const NULL_ROLE: (&str, &str) = (
    "Some(map_.next_value::<Role>()? as i32)",
    "Some(map_.next_value::<Option<Role>>()?.unwrap_or_default() as i32)",
);
const NULL_SINGULAR: [(&[&str], (&str, &str)); 4] = [
    (&["string", "bool"], NULL_TEXT),
    (&["int32"], NULL_NUMBER),
    (&["TaskState"], NULL_STATE),
    (&["Role"], NULL_ROLE),
];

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
    generated = patch_null_singular(generated, &proto)?;
    // Remove redundant `&` on `&FIELDS` and replace deprecated `base64::encode` for clippy cleanliness.
    generated = generated.replace("&FIELDS)", "FIELDS)");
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
    // Request-path lints forbid `#[allow(...)]`; strip generator allowances and fix their root causes.
    let (generated, _) = without_allows(&generated, "pbjson-build")?;
    let prost_path = out_dir.join("lf.a2a.v1.rs");
    let messages = std::fs::read_to_string(&prost_path)
        .map_err(|e| file_error("read generated messages", &prost_path, e))?;
    // Strip `#[deprecated]` from proto-deprecated OAuthFlows fields so pbjson needs no `#[allow(deprecated)]`.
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

// Shorten `SecurityScheme.scheme` Rust variant names to satisfy `clippy::enum_variant_names` without changing wire format.
const SCHEME_VARIANTS: [(&str, &str); 5] = [
    ("ApiKeySecurityScheme", "ApiKey"),
    ("HttpAuthSecurityScheme", "HttpAuth"),
    ("Oauth2SecurityScheme", "Oauth2"),
    ("OpenIdConnectSecurityScheme", "OpenIdConnect"),
    ("MtlsSecurityScheme", "Mtls"),
];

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

// Runs after `patch_null_repeated`, which leaves only singular fields spelled as `NULL_TEXT.0`.
fn patch_null_singular(mut text: String, proto: &str) -> Result<String, Box<dyn Error>> {
    for (types, (from, to)) in NULL_SINGULAR {
        let declared = singular_fields(proto, types);
        let hits = text.matches(from).count();
        if declared == 0 || hits != declared {
            return Err(format!(
                "the null-singular patch for {types:?} matched {hits} field(s), not the vendored \
                 proto's {declared}"
            )
            .into());
        }
        text = text.replace(from, to);
    }
    Ok(text)
}

// Counts the fields of `types` that are neither `repeated`, `optional` nor members of a `oneof`.
fn singular_fields(proto: &str, types: &[&str]) -> usize {
    let mut in_oneof = false;
    let mut count = 0;
    for line in proto.lines() {
        let line = line.trim();
        if line.starts_with("oneof ") {
            in_oneof = true;
        } else if in_oneof {
            in_oneof = !line.starts_with('}');
        } else if line
            .split_whitespace()
            .next()
            .is_some_and(|word| types.contains(&word))
        {
            count += 1;
        }
    }
    count
}

fn patch_null_repeated(text: &str, proto: &str) -> Result<String, Box<dyn Error>> {
    const ASSIGNMENT: &str = NULL_TEXT.0;
    const NULL_ASSIGNMENT: &str = NULL_TEXT.1;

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

const KNOWN_ALLOWS: &[&str] = &[
    "deprecated",
    "unused_variables",
    "clippy::enum_variant_names",
    "clippy::needless_borrow",
    "clippy::needless_borrows_for_generic_args",
];

// Fails closed if codegen emits an unrecognized `#[allow(...)]`.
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
