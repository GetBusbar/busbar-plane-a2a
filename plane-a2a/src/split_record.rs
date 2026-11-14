// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A VALUE OF ANY SIZE AS HOST RECORDS OF AT MOST [`MAX_RECORD_BYTES`] EACH.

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

use busbar_contract::abi::sdk::digest::{lower_hex, sha256};
use busbar_contract::bounded::MAX_RECORD_BYTES;

use crate::tasks::Write;

/// What a head record's value starts with: a split value's head, never a value the plane writes
/// whole (those are JSON objects).
pub const HEAD_TAG: &str = "split/1 ";

/// How many hex digits of the whole value's digest a part key carries.
pub(crate) const PART_DIGEST_HEX: usize = 16;

/// Whether `key` names a part of a split value rather than a value or a head.
#[must_use]
pub fn is_part(key: &str) -> bool {
    key.contains('/')
}

/// The key a part key is a part of.
#[must_use]
pub fn owner(part: &str) -> &str {
    part.split_once('/').map_or(part, |(key, _)| key)
}

/// The key of part `n` of the value whose digest is `hex`, under `key`.
fn part_key(key: &str, hex: &str, n: usize) -> String {
    format!("{key}/{}/{n}", &hex[..PART_DIGEST_HEX.min(hex.len())])
}

/// The records that keep `value` under `key` of `kind`, in the order they are to be written: the
/// one record when it fits the ceiling, otherwise every part, then the head.
#[must_use]
pub fn split_value(kind: &'static str, key: &str, value: &[u8]) -> Vec<Write> {
    if value.len() <= MAX_RECORD_BYTES {
        return vec![Write {
            kind,
            key: key.to_string(),
            value: value.to_vec(),
        }];
    }
    let hex = lower_hex(&sha256(value));
    let parts = value.chunks(MAX_RECORD_BYTES);
    let count = parts.len();
    let mut writes: Vec<Write> = parts
        .enumerate()
        .map(|(n, part)| Write {
            kind,
            key: part_key(key, &hex, n),
            value: part.to_vec(),
        })
        .collect();
    writes.push(Write {
        kind,
        key: key.to_string(),
        value: format!("{HEAD_TAG}{count} {} {hex}", value.len()).into_bytes(),
    });
    writes
}

/// What a [`rejoin`] of one kind's records read.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Joined {
    /// Every value read whole, by its key.
    pub whole: Vec<(String, Vec<u8>)>,
    /// Every head whose parts are missing or do not verify, by its key, and why: never read.
    pub refused: Vec<(String, &'static str)>,
    /// Every part key no whole value names.
    pub stray: Vec<String>,
}

/// One kind's `rows` (`(key, value)`, as `records.list` answers them) read back: each value written
/// whole, and each split value reassembled from its parts and verified.
#[must_use]
pub fn rejoin(rows: Vec<(String, Vec<u8>)>) -> Joined {
    // The parts move into the index; every head and whole value moves on to be read.
    let mut parts = std::collections::BTreeMap::new();
    let mut heads = Vec::with_capacity(rows.len());
    for (key, value) in rows {
        if is_part(&key) {
            parts.insert(key, value);
        } else {
            heads.push((key, value));
        }
    }
    let mut joined = Joined::default();
    for (key, value) in heads {
        let Some(head) = value.strip_prefix(HEAD_TAG.as_bytes()) else {
            joined.whole.push((key, value));
            continue;
        };
        match assemble(&key, head, &mut parts) {
            Ok(whole) => joined.whole.push((key, whole)),
            Err(why) => joined.refused.push((key, why)),
        }
    }
    joined.stray = parts.into_keys().collect();
    joined
}

/// The value the head `head` (past its tag) of `key` names, its parts taken out of `parts` once it
/// verifies, or why not when the head is unreadable, a part is missing, or the whole does not
/// verify.
fn assemble(
    key: &str,
    head: &[u8],
    parts: &mut std::collections::BTreeMap<String, Vec<u8>>,
) -> Result<Vec<u8>, &'static str> {
    const UNREADABLE: &str = "an unreadable head";
    let head = std::str::from_utf8(head).map_err(|_| UNREADABLE)?;
    let mut fields = head.split(' ');
    let (Some(count), Some(len), Some(hex), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return Err(UNREADABLE);
    };
    let (Ok(count), Ok(len)) = (count.parse::<usize>(), len.parse::<usize>()) else {
        return Err(UNREADABLE);
    };

    let digest = hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !digest || len <= MAX_RECORD_BYTES || count != len.div_ceil(MAX_RECORD_BYTES) {
        return Err(UNREADABLE);
    }

    if count > parts.len() {
        return Err("a part is missing");
    }
    let keys: Vec<String> = (0..count).map(|n| part_key(key, hex, n)).collect();
    let mut whole = Vec::with_capacity(len.min(count.saturating_mul(MAX_RECORD_BYTES)));
    for k in &keys {
        whole.extend_from_slice(parts.get(k).ok_or("a part is missing")?);
    }
    if whole.len() != len || lower_hex(&sha256(&whole)) != hex {
        return Err("its parts do not verify against its digest");
    }
    for k in &keys {
        parts.remove(k);
    }
    Ok(whole)
}

#[cfg(test)]
#[path = "tests/split_record.rs"]
mod tests;
