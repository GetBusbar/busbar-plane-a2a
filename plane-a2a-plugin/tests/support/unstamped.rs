// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The task-record stamp reader, shared by the native tests that read stored task records.

/// What the plane stored under `key`, with a task record's status time and context (kept after a unit separator in
/// its state field, `<state>\x1f<seconds>\x1f<context>`) checked and removed, so a test reads the record's
/// `<agent>\n<state>\n<agent's task id>` as before. Any other value is returned as it is.
pub fn unstamped(key: &[u8], value: &[u8]) -> Vec<u8> {
    if !key.starts_with(b"task/") {
        return value.to_vec();
    }
    let Some(first) = value.iter().position(|b| *b == b'\n') else {
        return value.to_vec();
    };
    let Some(len) = value[first + 1..].iter().position(|b| *b == b'\n') else {
        return value.to_vec();
    };
    let field = &value[first + 1..first + 1 + len];
    let mut parts = field.splitn(3, |b| *b == 0x1f);
    let state = parts.next().unwrap_or_default();
    let Some(at) = parts.next() else {
        return value.to_vec();
    };
    assert!(
        !at.is_empty() && at.iter().all(u8::is_ascii_digit) && parts.next().is_some(),
        "a task record keeps its status time and context: {field:?}"
    );
    let mut out = value[..=first].to_vec();
    out.extend_from_slice(state);
    out.extend_from_slice(&value[first + 1 + len..]);
    out
}
