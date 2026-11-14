// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Decode strings directly into guarded, preallocated owners after a non-copying grammar pass.

use serde_json::Value;

use super::RequestJson;
use crate::proto::custody::Guard;

pub(super) fn parse(
    bytes: &[u8],
    allow_duplicates: bool,
) -> Result<RequestJson, serde_json::Error> {
    read(bytes, allow_duplicates, usize::MAX)
}

/// [`parse`] with duplicate members allowed (the last one kept), every array and object nested
/// `prune_at` deep or deeper judged as [`parse`] judges it but kept empty: the same accept and
/// refuse, a tree holding only what is shallower.
pub(super) fn parse_to(bytes: &[u8], prune_at: usize) -> Result<RequestJson, serde_json::Error> {
    read(bytes, true, prune_at)
}

fn read(
    bytes: &[u8],
    allow_duplicates: bool,
    prune_at: usize,
) -> Result<RequestJson, serde_json::Error> {
    serde_json::from_slice::<serde::de::IgnoredAny>(bytes)?;
    let mut cursor = Cursor {
        bytes,
        at: 0,
        allow_duplicates,
        retain: true,
        prune_at,
    };
    let value = cursor
        .value(0)
        .ok_or_else(|| <serde_json::Error as serde::de::Error>::custom("invalid JSON value"))?;
    cursor.whitespace();
    if cursor.at != bytes.len() {
        return Err(<serde_json::Error as serde::de::Error>::custom(
            "trailing JSON value",
        ));
    }
    Ok(value)
}

pub(super) fn validate(bytes: &[u8]) -> bool {
    if serde_json::from_slice::<serde::de::IgnoredAny>(bytes).is_err() {
        return false;
    }
    let mut cursor = Cursor {
        bytes,
        at: 0,
        allow_duplicates: true,
        retain: false,
        prune_at: usize::MAX,
    };
    cursor.value(0).is_some()
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
    allow_duplicates: bool,
    retain: bool,
    /// The nesting at which a retained array or object is read as validation alone, and kept empty.
    prune_at: usize,
}

impl<'a> Cursor<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.at += 1;
        }
    }

    fn eat(&mut self, byte: u8) -> bool {
        if self.peek() != Some(byte) {
            return false;
        }
        self.at += 1;
        true
    }

    fn value(&mut self, depth: usize) -> Option<RequestJson> {
        if depth >= 128 {
            return None;
        }
        self.whitespace();
        match self.peek()? {
            b'[' | b'{' if self.retain && depth >= self.prune_at => {
                // Validation alone answers an empty array or object (below), never its members.
                self.retain = false;
                let pruned = self.value(depth);
                self.retain = true;
                pruned
            }
            b'"' => Some(RequestJson::new(if self.retain {
                Value::String(self.string()?.take())
            } else {
                self.skip_string()?;
                Value::Null
            })),
            b'[' => {
                self.at += 1;
                let mut values = Guard::new(Vec::<Value>::new());
                self.whitespace();
                if !self.eat(b']') {
                    loop {
                        let value = self.value(depth + 1)?;
                        if self.retain {
                            values.push(value.into_value());
                        }
                        self.whitespace();
                        if self.eat(b']') {
                            break;
                        }
                        if !self.eat(b',') {
                            return None;
                        }
                    }
                }
                Some(RequestJson::new(Value::Array(values.take())))
            }
            b'{' => {
                self.at += 1;
                let mut document = RequestJson::new(Value::Object(serde_json::Map::new()));
                self.whitespace();
                if !self.eat(b'}') {
                    loop {
                        self.whitespace();
                        let mut key = if self.retain {
                            Some(self.string()?)
                        } else {
                            self.skip_string()?;
                            None
                        };
                        self.whitespace();
                        if !self.eat(b':') {
                            return None;
                        }
                        let value = self.value(depth + 1)?;
                        if let Some(key) = key.as_mut() {
                            let map = document.as_object_mut()?;
                            if let Some(previous) = map.get_mut(&**key) {
                                if !self.allow_duplicates {
                                    return None;
                                }
                                super::wipe(previous);
                                *previous = value.into_value();
                            } else {
                                map.insert(key.take(), value.into_value());
                            }
                        }
                        self.whitespace();
                        if self.eat(b'}') {
                            break;
                        }
                        if !self.eat(b',') {
                            return None;
                        }
                    }
                }
                Some(document)
            }
            _ => {
                let start = self.at;
                while !matches!(
                    self.peek(),
                    None | Some(b' ' | b'\t' | b'\r' | b'\n' | b',' | b']' | b'}')
                ) {
                    self.at += 1;
                }
                let raw = self.bytes.get(start..self.at)?;
                let value = match raw {
                    b"null" => Value::Null,
                    b"true" => Value::Bool(true),
                    b"false" => Value::Bool(false),
                    _ => Value::Number(serde_json::from_slice(raw).ok()?),
                };
                Some(RequestJson::new(value))
            }
        }
    }

    /// The string at the cursor, unescaped into a guarded owner.
    fn string(&mut self) -> Option<Guard<String>> {
        let raw = self.string_raw()?;
        let mut out = Guard::new(String::with_capacity(raw.len()));
        unescape(raw, &mut *out)?;
        Some(out)
    }

    /// The string at the cursor, judged exactly as [`Self::string`] judges it, without building it.
    fn skip_string(&mut self) -> Option<()> {
        let raw = self.string_raw()?;
        unescape(raw, &mut Discard)
    }

    /// The raw bytes between the string's quotes, the cursor moved past the closing one: the next
    /// quote not taken by an escape (a backslash takes the byte after it, whatever it is).
    fn string_raw(&mut self) -> Option<&'a [u8]> {
        if !self.eat(b'"') {
            return None;
        }
        let bytes: &'a [u8] = self.bytes;
        let start = self.at;
        loop {
            self.at += memchr::memchr2(b'"', b'\\', bytes.get(self.at..)?)?;
            if bytes[self.at] == b'"' {
                let raw = bytes.get(start..self.at)?;
                self.at += 1;
                return Some(raw);
            }
            self.at += 2;
        }
    }
}

/// Where [`unescape`] puts what it reads.
trait Sink {
    fn push_str(&mut self, text: &str);
    fn push(&mut self, character: char);
}

impl Sink for String {
    fn push_str(&mut self, text: &str) {
        String::push_str(self, text);
    }
    fn push(&mut self, character: char) {
        String::push(self, character);
    }
}

/// A sink that keeps nothing: the string is judged, never built.
struct Discard;

impl Sink for Discard {
    fn push_str(&mut self, _: &str) {}
    fn push(&mut self, _: char) {}
}

/// Unescape `raw` into `out`; `None` for an escape or UTF-8 sequence the reader refuses. Escapes
/// never expand beyond their encoded width, so an `out` sized to `raw` never reallocates.
fn unescape(raw: &[u8], out: &mut impl Sink) -> Option<()> {
    let mut at = 0;
    loop {
        let start = at;
        at = memchr::memchr(b'\\', &raw[start..]).map_or(raw.len(), |k| start + k);
        out.push_str(std::str::from_utf8(raw.get(start..at)?).ok()?);
        if at == raw.len() {
            return Some(());
        }
        let escaped = *raw.get(at + 1)?;
        at += 2;
        let character = match escaped {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let high = hex4(raw.get(at..at + 4)?)?;
                at += 4;
                if (0xD800..0xDC00).contains(&high) {
                    if raw.get(at..at + 2)? != b"\\u" {
                        return None;
                    }
                    let low = hex4(raw.get(at + 2..at + 6)?)?;
                    at += 6;
                    if !(0xDC00..0xE000).contains(&low) {
                        return None;
                    }
                    char::from_u32(0x10000 + ((high - 0xD800) << 10) + low - 0xDC00)?
                } else {
                    char::from_u32(high)?
                }
            }
            _ => return None,
        };
        out.push(character);
    }
}

fn hex4(bytes: &[u8]) -> Option<u32> {
    bytes.iter().try_fold(0u32, |value, byte| {
        Some(value * 16 + char::from(*byte).to_digit(16)?)
    })
}
