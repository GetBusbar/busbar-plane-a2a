// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One-pass canonical JSON writer over wire spans: object members sorted by name (repeats kept in order), no
//! whitespace, no DOM. Every value's end is found while it is written, so nesting costs no rescan.

use std::borrow::Cow;

use busbar_plugin_sdk::spans::{self, Span};

use crate::json;

/// Changes made to a document while it is written, each addressed by a byte offset in the source.
pub(crate) trait Edits {
    /// Whether the member whose key opens at `key_start` is dropped.
    fn removes_member(&self, key_start: usize) -> bool;
    /// Writes what stands in place of the value at `value_start`; `false` keeps the value.
    fn replace(&self, value_start: usize, out: &mut Vec<u8>) -> bool;
}

/// The document as it came.
pub(crate) struct Unedited;

impl Edits for Unedited {
    fn removes_member(&self, _: usize) -> bool {
        false
    }

    fn replace(&self, _: usize, _: &mut Vec<u8>) -> bool {
        false
    }
}

/// Appends the one JSON document in `doc`. `None` when it is not one; `out` then holds a partial document.
pub(crate) fn write(doc: &[u8], edits: &impl Edits, out: &mut Vec<u8>) -> Option<()> {
    let mut writer = Writer {
        doc,
        edits,
        out,
        members: Members::new(),
        scratch: Vec::new(),
    };
    let end = writer.value(0, 0)?;
    (json::skip_ws(doc, end) == doc.len()).then_some(())
}

struct Writer<'d, 'o, E> {
    doc: &'d [u8],
    edits: &'o E,
    out: &'o mut Vec<u8>,
    /// The members written so far of every open object, as spans of `out`.
    members: Members<'d>,
    scratch: Vec<u8>,
}

impl<E: Edits> Writer<'_, '_, E> {
    /// Writes the value at or after `at` and returns one past its end in the source.
    fn value(&mut self, at: usize, depth: usize) -> Option<usize> {
        if depth > json::MAX_JSON_DEPTH + 1 {
            return None;
        }
        let doc = self.doc;
        let start = json::skip_ws(doc, at);
        if self.edits.replace(start, self.out) {
            return spans::value_end(doc, start);
        }
        match *doc.get(start)? {
            b'{' => self.object(start, depth),
            b'[' => self.array(start, depth),
            b'"' => {
                let end = spans::string_end(doc, start)?;
                let raw = doc.get(start..end)?;
                if memchr::memchr(b'\\', raw).is_none() {
                    self.out.extend_from_slice(raw);
                } else {
                    json::quote_bytes_into(self.out, &json::decode_string(raw)?);
                }
                Some(end)
            }
            b't' | b'f' | b'n' => {
                let end = spans::value_end(doc, start)?;
                self.out.extend_from_slice(doc.get(start..end)?);
                Some(end)
            }
            _ => {
                let end = spans::value_end(doc, start)?;
                json::write_canonical_number(doc.get(start..end)?, self.out)?;
                Some(end)
            }
        }
    }

    fn object(&mut self, open: usize, depth: usize) -> Option<usize> {
        let doc = self.doc;
        self.out.push(b'{');
        let base = self.members.len();
        let body = self.out.len();
        let mut sorted = true;
        let mut i = json::skip_ws(doc, open + 1);
        while doc.get(i) != Some(&b'}') {
            let key_start = i;
            let key_end = spans::string_end(doc, key_start)?;
            i = json::skip_ws(doc, key_end);
            if doc.get(i) != Some(&b':') {
                return None;
            }
            let value_start = json::skip_ws(doc, i + 1);
            let value_end = if self.edits.removes_member(key_start) {
                spans::value_end(doc, value_start)?
            } else {
                let key = json::decode_string(doc.get(key_start..key_end)?)?;
                if self.members.len() > base {
                    sorted &= self.members.last_key() <= &*key;
                    self.out.push(b',');
                }
                let from = self.out.len();
                json::quote_bytes_into(self.out, &key);
                self.out.push(b':');
                let end = self.value(value_start, depth + 1)?;
                self.members.push(key, Span::new(from, self.out.len()));
                end
            };
            i = json::skip_ws(doc, value_end);
            match doc.get(i) {
                Some(b',') => i = json::skip_ws(doc, i + 1),
                Some(b'}') => {}
                _ => return None,
            }
        }
        if !sorted {
            self.reorder(base, body);
        }
        self.members.truncate(base);
        self.out.push(b'}');
        Some(i + 1)
    }

    /// Puts the members written from `body` on into name order.
    fn reorder(&mut self, base: usize, body: usize) {
        self.members.sort_from(base);
        self.scratch.clear();
        self.scratch.extend_from_slice(&self.out[body..]);
        self.out.truncate(body);
        for index in base..self.members.len() {
            if index > base {
                self.out.push(b',');
            }
            let span = self.members.span(index);
            self.out
                .extend_from_slice(&self.scratch[span.start - body..span.end - body]);
        }
    }

    fn array(&mut self, open: usize, depth: usize) -> Option<usize> {
        let doc = self.doc;
        self.out.push(b'[');
        let mut i = json::skip_ws(doc, open + 1);
        while doc.get(i) != Some(&b']') {
            i = json::skip_ws(doc, self.value(i, depth + 1)?);
            match doc.get(i) {
                Some(b',') => {
                    self.out.push(b',');
                    i = json::skip_ws(doc, i + 1);
                }
                Some(b']') => {}
                _ => return None,
            }
        }
        self.out.push(b']');
        Some(i + 1)
    }
}

const INLINE_MEMBERS: usize = 16;

/// A stack of written members that allocates only past [`INLINE_MEMBERS`].
struct Members<'a> {
    inline: [(Cow<'a, str>, Span); INLINE_MEMBERS],
    inline_len: usize,
    overflow: Vec<(Cow<'a, str>, Span)>,
}

impl<'a> Members<'a> {
    fn new() -> Self {
        Self {
            inline: [const { (Cow::Borrowed(""), Span::new(0, 0)) }; INLINE_MEMBERS],
            inline_len: 0,
            overflow: Vec::new(),
        }
    }

    fn held(&self) -> &[(Cow<'a, str>, Span)] {
        if self.overflow.is_empty() {
            &self.inline[..self.inline_len]
        } else {
            &self.overflow
        }
    }

    fn len(&self) -> usize {
        self.held().len()
    }

    fn last_key(&self) -> &str {
        self.held().last().map_or("", |(key, _)| key.as_ref())
    }

    fn span(&self, index: usize) -> Span {
        self.held()[index].1
    }

    fn push(&mut self, key: Cow<'a, str>, span: Span) {
        if self.overflow.is_empty() && self.inline_len < INLINE_MEMBERS {
            self.inline[self.inline_len] = (key, span);
            self.inline_len += 1;
            return;
        }
        if self.overflow.is_empty() {
            self.overflow.reserve(INLINE_MEMBERS * 2);
            for slot in &mut self.inline[..self.inline_len] {
                let moved = std::mem::replace(slot, (Cow::Borrowed(""), Span::new(0, 0)));
                self.overflow.push(moved);
            }
            self.inline_len = 0;
        }
        self.overflow.push((key, span));
    }

    fn sort_from(&mut self, base: usize) {
        let held = if self.overflow.is_empty() {
            &mut self.inline[base..self.inline_len]
        } else {
            &mut self.overflow[base..]
        };
        held.sort_by(|a, b| a.0.as_ref().cmp(b.0.as_ref()));
    }

    fn truncate(&mut self, base: usize) {
        if self.overflow.is_empty() {
            for slot in &mut self.inline[base..self.inline_len] {
                *slot = (Cow::Borrowed(""), Span::new(0, 0));
            }
            self.inline_len = base;
        } else {
            self.overflow.truncate(base);
        }
    }
}
