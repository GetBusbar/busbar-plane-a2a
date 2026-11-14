// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! JSON CANONICALIZATION SCHEME, RFC 8785, over `serde_json::Value`.
//!
//! WHY THIS EXISTS RATHER THAN `serde_json::to_string`. Two things on the A2A plane hash a document
//! that arrived over the network, and both of them are security decisions:
//!
//! 1. A signed Agent Card's JWS payload is the card serialized per RFC 8785 with the `signatures`
//!    member removed. Verifying a signature against anything else verifies a different document.
//! 2. The pinned card FINGERPRINT is a hash of the whole received card. If two byte-different but
//!    semantically identical serializations hash differently, every proxy that re-serializes a card
//!    manufactures a drift alarm; if two semantically different cards can be made to hash the same,
//!    the pin is worthless.
//!
//! `serde_json::to_string` gives neither guarantee: it preserves neither a canonical key order for
//! every input path nor RFC 8785's number formatting. So the canonicalizer is written out, and its
//! tests (`tests/canonical_tests.rs`) are the RFC's own vectors rather than our idea of what they
//! should say.
//!
//! DELIBERATELY OVER `Value`, NOT OVER OUR OWN STRUCTS. Hashing a busbar-owned projection of a card
//! would mean any field busbar does not model could change without registering as drift, which is
//! precisely the silent rug-pull the pin exists to catch. The canonical form is taken over the
//! document AS RECEIVED.

// busbar:request-path
#![cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]

use serde_json::Value;

/// A document that cannot be canonicalized. Every arm is a case where producing SOME string would be
/// worse than refusing: a fingerprint nobody can reproduce is a permanent false drift alarm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CanonicalError {
    /// RFC 8785 section 3.2.2.3: NaN and the infinities have no canonical form. JSON cannot even
    /// carry them, so their presence means the document was built in memory, not parsed.
    ///
    /// NOT REACHABLE THROUGH ANY WIRE PATH TODAY, and the tests say so rather than pretending
    /// otherwise: `serde_json::Number` refuses to build a non-finite value at all (`from_f64`
    /// answers `None`) and `to_value` degrades one to `null`, so no `Value` handed to
    /// [`canonicalize`] can carry one while the default (non-`arbitrary_precision`) serde_json is
    /// what parses cards. The arm stays because it is a DEFENCE against a `Value` some future
    /// in-memory path builds, not a case a card can arrive in — and a canonicalizer that emitted
    /// `null` or `0` for such a number would mint a fingerprint no second implementation could
    /// reproduce, which is a permanent false drift alarm on Agent Card signature verification.
    NonFiniteNumber,
}

impl std::fmt::Display for CanonicalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CanonicalError::NonFiniteNumber => {
                write!(f, "cannot canonicalize: a number is NaN or infinite")
            }
        }
    }
}

/// The RFC 8785 canonical serialization of `value`, written onto the end of `out`.
pub fn canonicalize(value: &Value, out: &mut String) -> Result<(), CanonicalError> {
    write_value(value, out)
}

pub(super) fn write_value(value: &Value, out: &mut String) -> Result<(), CanonicalError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => write_number(n, out)?,
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut names: Vec<&String> = map.keys().collect();
            names.sort_unstable_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, name) in names.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(name, out);
                out.push(':');
                write_value(&map[name.as_str()], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// RFC 8785 section 3.2.2.2: the SHORTEST escape wins, `\u` only below U+0020, and every other character is emitted literally as UTF-8.
pub(crate) fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                // Writing into a String cannot fail.
                let _ = std::fmt::Write::write_fmt(out, format_args!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// RFC 8785 section 3.2.2.3: EVERY number is an IEEE-754 double, printed as ECMAScript `Number.prototype.toString`.
fn write_number(n: &serde_json::Number, out: &mut String) -> Result<(), CanonicalError> {
    let f = if let Some(i) = n.as_i64() {
        i as f64
    } else if let Some(u) = n.as_u64() {
        u as f64
    } else {
        n.as_f64().ok_or(CanonicalError::NonFiniteNumber)?
    };
    if !f.is_finite() {
        return Err(CanonicalError::NonFiniteNumber);
    }
    write_ecmascript_number(f, out);
    Ok(())
}

/// `count` zero digits onto `out`.
fn push_zeros(out: &mut String, count: i32) {
    for _ in 0..count {
        out.push('0');
    }
}

/// ECMAScript `Number::toString` for a finite double (ECMA-262 Number::toString steps 5-12), written onto `out`.
fn write_ecmascript_number(f: f64, out: &mut String) {
    use std::fmt::Write as _;
    if f == 0.0 {
        out.push('0');
        return;
    }
    let (digits, point) = shortest_digits(f.abs());
    let digits = digits.as_str();
    let k = digits.len() as i32;

    let n = point + 1;
    if f < 0.0 {
        out.push('-');
    }
    if k <= n && n <= 21 {
        out.push_str(digits);
        push_zeros(out, n - k);
    } else if 0 < n && n <= 21 {
        out.push_str(&digits[..n as usize]);
        out.push('.');
        out.push_str(&digits[n as usize..]);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        push_zeros(out, -n);
        out.push_str(digits);
    } else {
        let e = n - 1;
        out.push_str(&digits[..1]);
        if k > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        out.push(if e < 0 { '-' } else { '+' });
        // Writing an integer into a String cannot fail.
        let _ = write!(out, "{}", e.abs());
    }
}

/// ASCII text formatted on the stack: a double's digits, never longer than `N` bytes.
#[derive(Clone, Copy)]
struct Ascii<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> Ascii<N> {
    const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    /// The text written so far.
    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len]).unwrap_or_default()
    }

    /// `s` in its own buffer, or `None` when it does not fit.
    fn of(s: &str) -> Option<Self> {
        let mut out = Self::new();
        std::fmt::Write::write_str(&mut out, s).ok()?;
        Some(out)
    }
}

impl<const N: usize> std::fmt::Write for Ascii<N> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let end = self.len + s.len();
        let slot = self.buf.get_mut(self.len..end).ok_or(std::fmt::Error)?;
        slot.copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// The digits `{abs:e}` prints, enough for the shortest round-trip form of any double.
type ShortDigits = Ascii<32>;

/// The digits `{abs:.800e}` prints: a double's exact decimal expansion fits.
type ExactDigits = Ascii<832>;

/// The shortest decimal digit string that round-trips to `abs` (a finite positive double) and the decimal exponent of its first digit, with an exact halfway tie settled to the even last digit.
fn shortest_digits(abs: f64) -> (ShortDigits, i32) {
    use std::fmt::Write as _;
    let mut scientific = ShortDigits::new();
    // `{:e}` of a double is at most 24 bytes, so it fits.
    let _ = write!(scientific, "{abs:e}");
    let (digits, exp) = split_scientific::<32>(scientific.as_str());
    let k = digits.len;
    let halfway = |precision: usize| {
        let mut full = ExactDigits::new();
        write!(full, "{abs:.precision$e}").ok()?;
        let (exact, exact_exp) = split_scientific::<832>(full.as_str());
        let exact = exact.as_str().trim_end_matches('0');
        if exact_exp == exp && exact.len() == k + 1 && exact.ends_with('5') {
            ShortDigits::of(&exact[..k])
        } else {
            None
        }
    };
    let Some(lower) = halfway(HALFWAY_SCREEN_DIGITS).and_then(|_| halfway(800)) else {
        return (digits, exp);
    };
    let mut upper = lower;

    if let Some(last) = upper.buf[..upper.len].last_mut() {
        if *last == b'9' {
            return (digits, exp);
        }
        *last += 1;
    }
    let round_trips = |d: &str| {
        let mut text = Ascii::<64>::new();
        write!(text, "{d}e{}", exp - (k as i32 - 1)).is_ok()
            && text.as_str().parse::<f64>() == Ok(abs)
    };
    if !(round_trips(lower.as_str()) && round_trips(upper.as_str())) {
        return (digits, exp);
    }
    let even = |d: &str| {
        d.as_bytes()
            .last()
            .is_some_and(|b| (b - b'0').is_multiple_of(2))
    };
    if even(lower.as_str()) {
        (lower, exp)
    } else {
        (upper, exp)
    }
}

/// A halfway case has at most 18 significant digits, so this many fractional digits render it
/// exactly: a number that is no halfway candidate at this precision is none at full precision.
const HALFWAY_SCREEN_DIGITS: usize = 40;

/// `d.ddde-N` (Rust `{:e}`) to its digits with the point removed and its decimal exponent.
fn split_scientific<const N: usize>(s: &str) -> (Ascii<N>, i32) {
    let (mantissa, exp) = s.split_once('e').unwrap_or((s, "0"));
    let mut digits = Ascii::<N>::new();
    for piece in mantissa.split('.') {
        // The mantissa is never longer than the text it came from, which fit in `N`.
        let _ = std::fmt::Write::write_str(&mut digits, piece);
    }
    (digits, exp.parse().unwrap_or(0))
}

#[cfg(test)]
#[path = "tests/canonical_tests.rs"]
mod canonical_tests;
