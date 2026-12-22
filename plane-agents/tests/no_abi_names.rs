// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Ensures non-test plugin source names no raw `busbar_plugin_sdk` wire path.

const ROOT: &str = "busbar_plugin_sdk";

const MODULES: &[&str] = &[
    "__wire", "records", "ffi", "types", "call", "wire", "bridge", "kinds",
];

const PAIRS: &[(&str, &str)] = &[
    ("need", "need"),
    ("need", "ChainBytes"),
    ("host", "Host"),
    ("host", "HostFns"),
    ("secret", "tag"),
    ("auth", "tag"),
    ("hook", "tag"),
    ("export", "tag"),
    ("store", "tag"),
    ("plane", "tag"),
    ("transport", "tag"),
];

const ITEMS: &[&str] = &["Call", "RawOut", "Status", "HostFns"];

#[derive(PartialEq)]
enum Tok {
    Word(String),
    Path,
    Open,
    Close,
    Comma,
    End,
}

/// A name an import brings into scope and the full path it stands for.
type Binding = (String, Vec<String>);

fn scan(src: &str) -> Vec<(usize, String)> {
    let toks = tokens(src);
    let mut imports = Vec::new();
    // Tokens inside a `use` tree, past its first: a path there starts at the tree's own prefix.
    let mut inside = vec![false; toks.len()];
    for (i, (_, tok)) in toks.iter().enumerate() {
        if matches!(tok, Tok::Word(word) if word == "use") {
            let start = i + 1 + usize::from(is_path(&toks, i + 1));
            let end = bind_tree(&toks, start, &mut Vec::new(), &mut imports);
            for flag in inside.iter_mut().take(end).skip(start + 1) {
                *flag = true;
            }
        }
    }
    let bound = sdk_bindings(&imports);
    let mut found = Vec::new();
    for (i, (_, tok)) in toks.iter().enumerate() {
        let Tok::Word(word) = tok else { continue };
        if !is_path(&toks, i + 1) {
            continue;
        }
        if word == ROOT {
            walk_tree(&toks, i + 2, &mut vec![ROOT.to_owned()], &mut found);
        } else if !inside[i] && !(i > 0 && is_path(&toks, i - 1)) {
            for (_, path) in bound.iter().filter(|(name, _)| name == word) {
                walk_tree(&toks, i + 2, &mut path.clone(), &mut found);
            }
        }
    }
    found
}

fn is_path(toks: &[(usize, Tok)], at: usize) -> bool {
    toks.get(at).is_some_and(|t| t.1 == Tok::Path)
}

/// Collects the names the `use` tree at `at` binds and returns the index after the tree.
fn bind_tree(
    toks: &[(usize, Tok)],
    at: usize,
    prefix: &mut Vec<String>,
    imports: &mut Vec<Binding>,
) -> usize {
    match toks.get(at) {
        Some((_, Tok::Word(seg))) if is_path(toks, at + 1) => {
            prefix.push(seg.clone());
            let end = bind_tree(toks, at + 2, prefix, imports);
            prefix.pop();
            end
        }
        Some((_, Tok::Word(seg))) => {
            let mut path = prefix.clone();
            if seg != "self" {
                path.push(seg.clone());
            }
            let alias = match (toks.get(at + 1), toks.get(at + 2)) {
                (Some((_, Tok::Word(word))), Some((_, Tok::Word(alias)))) if word == "as" => {
                    Some(alias)
                }
                _ => None,
            };
            if let Some(name) = alias.or(path.last()).cloned() {
                imports.push((name, path));
            }
            if alias.is_some() {
                at + 3
            } else {
                at + 1
            }
        }
        Some((_, Tok::Open)) => {
            let mut i = at + 1;
            while let Some((_, t)) = toks.get(i) {
                match t {
                    Tok::Close => return i + 1,
                    Tok::Comma => i += 1,
                    _ => i = bind_tree(toks, i, prefix, imports).max(i + 1),
                }
            }
            i
        }
        _ => at,
    }
}

/// The imports that stand for an SDK path, spelled in full. An import may itself start at an imported
/// name, so each pass resolves one more link of such a chain.
fn sdk_bindings(imports: &[Binding]) -> Vec<Binding> {
    let mut bound: Vec<Binding> = Vec::new();
    for _ in imports {
        let before = bound.len();
        for (name, path) in imports {
            let Some((head, rest)) = path.split_first() else {
                continue;
            };
            let full = if head == ROOT {
                path.clone()
            } else if let Some((_, base)) = bound.iter().find(|(known, _)| known == head) {
                [base.as_slice(), rest].concat()
            } else {
                continue;
            };
            let binding = (name.clone(), full);
            if !bound.contains(&binding) {
                bound.push(binding);
            }
        }
        if bound.len() == before {
            break;
        }
    }
    bound
}

fn walk_tree(
    toks: &[(usize, Tok)],
    at: usize,
    prefix: &mut Vec<String>,
    found: &mut Vec<(usize, String)>,
) -> usize {
    match toks.get(at) {
        Some((line, Tok::Word(seg))) => {
            prefix.push(seg.clone());
            if banned(&prefix[1..]) {
                found.push((*line, prefix.join("::")));
            }
            let end = if is_path(toks, at + 1) {
                walk_tree(toks, at + 2, prefix, found)
            } else {
                at + 1
            };
            prefix.pop();
            end
        }
        Some((_, Tok::Open)) => {
            let mut i = at + 1;
            while let Some((_, t)) = toks.get(i) {
                match t {
                    Tok::Close => return i + 1,
                    Tok::Comma => i += 1,
                    _ => {
                        let next = walk_tree(toks, i, prefix, found);
                        i = next.max(i + 1);
                    }
                }
            }
            i
        }
        _ => at,
    }
}

fn banned(path: &[String]) -> bool {
    match path {
        [first] => MODULES.contains(&first.as_str()) || ITEMS.contains(&first.as_str()),
        [first, second] => PAIRS.contains(&(first.as_str(), second.as_str())),
        _ => false,
    }
}

fn tokens(src: &str) -> Vec<(usize, Tok)> {
    let mut out = Vec::new();
    let (mut line, mut chars) = (1, src.chars().peekable());
    while let Some(c) = chars.next() {
        let mut look = chars.clone();
        match (c, look.next(), look.next()) {
            ('\n', _, _) => line += 1,
            ('/', Some('/'), _) => skip_to(&mut chars, &mut line, "\n"),
            ('/', Some('*'), _) => skip_to(&mut chars, &mut line, "*/"),
            ('"', _, _) => skip_string(&mut chars, &mut line, 0),
            ('\'', Some('\\'), _) => skip_to(&mut chars, &mut line, "'"),
            ('\'', Some(_), Some('\'')) => {
                chars.nth(1);
            }
            (':', Some(':'), _) => {
                chars.next();
                out.push((line, Tok::Path));
            }
            ('{', _, _) => out.push((line, Tok::Open)),
            ('}', _, _) => out.push((line, Tok::Close)),
            (',', _, _) => out.push((line, Tok::Comma)),
            (';', _, _) => out.push((line, Tok::End)),
            (c, _, _) if c.is_alphabetic() || c == '_' => {
                let mut word = String::from(c);
                while let Some(c) = chars.next_if(|c| c.is_alphanumeric() || *c == '_') {
                    word.push(c);
                }
                if matches!(word.as_str(), "r" | "br") {
                    let (mut ahead, mut hashes) = (chars.clone(), 0);
                    while ahead.next_if_eq(&'#').is_some() {
                        hashes += 1;
                    }
                    if ahead.next_if_eq(&'"').is_some() {
                        chars = ahead;
                        skip_string(&mut chars, &mut line, hashes);
                        continue;
                    }
                    // `r#name` is a raw identifier: the name itself is the next word.
                    if word == "r" && hashes == 1 {
                        chars.next();
                        continue;
                    }
                }
                out.push((line, Tok::Word(word)));
            }
            _ => {}
        }
    }
    out
}

type Chars<'a> = std::iter::Peekable<std::str::Chars<'a>>;

fn skip_to(chars: &mut Chars<'_>, line: &mut usize, end: &str) {
    let mut tail = String::new();
    for c in chars.by_ref() {
        if c == '\n' {
            *line += 1;
        }
        tail.push(c);
        if tail.ends_with(end) {
            return;
        }
    }
}

fn skip_string(chars: &mut Chars<'_>, line: &mut usize, hashes: usize) {
    while let Some(c) = chars.next() {
        match c {
            '\\' if hashes == 0 => {
                chars.next();
            }
            '\n' => *line += 1,
            '"' if (0..hashes).all(|_| chars.next_if_eq(&'#').is_some()) => return,
            _ => {}
        }
    }
}

fn scan_dir(dir: &std::path::Path, found: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).expect("src is readable") {
        let path = entry.expect("an entry").path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        if path.is_dir() {
            if name != "tests" {
                scan_dir(&path, found);
            }
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            for (line, sdk_path) in scan(&std::fs::read_to_string(&path).expect("a source file")) {
                found.push(format!("{}:{line}: names `{sdk_path}`", path.display()));
            }
        }
    }
}

#[test]
fn the_source_names_no_sdk_wire_path() {
    let mut found = Vec::new();
    for krate in [
        env!("CARGO_MANIFEST_DIR"),
        concat!(env!("CARGO_MANIFEST_DIR"), "-plugin"),
    ] {
        scan_dir(&std::path::Path::new(krate).join("src"), &mut found);
    }
    assert!(
        found.is_empty(),
        "the typed interface hides the wire:\n{}",
        found.join("\n")
    );
}

#[test]
fn a_wire_path_through_an_imported_module_is_found() {
    assert!(!scan("use busbar_plugin_sdk::plane;\nfn f() { plane::tag::TRUST; }").is_empty());
}

#[test]
fn a_wire_path_through_a_crate_alias_is_found() {
    assert!(!scan("use busbar_plugin_sdk as sdk;\nfn f() { sdk::records::Records; }").is_empty());
}

#[test]
fn a_raw_identifier_does_not_hide_the_source_after_it() {
    assert!(!scan("let r#type = 1; use busbar_plugin_sdk::records::Records;").is_empty());
}

#[test]
fn a_wire_path_inside_a_raw_string_is_not_a_name() {
    for source in [
        "let s = r\"busbar_plugin_sdk::records\";",
        "let s = r#\"busbar_plugin_sdk::records\"#;",
        "let s = br##\"a \"# busbar_plugin_sdk::records\"##;",
    ] {
        assert!(scan(source).is_empty(), "{source}");
    }
}
