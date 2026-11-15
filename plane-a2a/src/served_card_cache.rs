// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Bounded signed-card reuse, invalidated by generation, source document and current signer id.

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

use std::sync::Arc;

use busbar_contract::abi::sdk::Keyed;
use serde_json::Value;

use crate::relay::RawBytes;
use crate::served_card::{sign_card, Signer};

type CacheKey = (u64, Option<String>);
const MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_ENTRIES: usize = 128;

struct Cached {
    source: Option<Arc<Value>>,
    kid: Option<String>,
    body: Arc<RawBytes>,
    /// The ETag of `body`, computed once when it was cached.
    etag: Arc<str>,
    modified: Option<u64>,
}

/// A served card: its signed bytes, shared with the cache entry that holds them, and their ETag.
pub(crate) struct Served {
    /// The signed representation.
    pub(crate) body: Arc<RawBytes>,
    /// The strong validator of `body`.
    pub(crate) etag: Arc<str>,
}

/// The strong ETag of `body`: its quoted sha256.
fn etag_of(body: &[u8]) -> Arc<str> {
    use busbar_contract::abi::sdk::digest::{lower_hex, sha256};
    #[cfg(test)]
    ETAG_HASHES.with(|n| n.set(n.get() + 1));
    Arc::from(format!("\"{}\"", lower_hex(&sha256(body))))
}

#[derive(Default)]
pub(crate) struct CardCache {
    entries: Keyed<CacheKey, Cached>,
}

impl CardCache {
    /// The own card's `Last-Modified`: the modification time of the actual signed
    /// representation `body`. It stays stable while those bytes remain cached, including
    /// short-write re-entry, and is learned only from a successful host-clock reading: `now` is
    /// read only while the cached bytes have none yet.
    pub(crate) fn last_modified(
        &self,
        generation: u64,
        body: &Arc<RawBytes>,
        now: impl FnOnce() -> Option<u64>,
    ) -> Option<String> {
        let key = (generation, None);
        let same = |cached: &Cached| {
            Arc::ptr_eq(&cached.body, body) || cached.body.as_slice() == body.as_slice()
        };
        let known = self.entries.with(&key, |cached| {
            cached.filter(|c| same(c)).map(|c| c.modified)
        })?;
        let modified = match known {
            Some(modified) => modified,
            None => {
                // The clock is a host crossing: read outside the entry's lock.
                let now = now()?;
                self.entries.with(&key, |cached| {
                    let cached = cached.filter(|c| same(c))?;
                    if cached.modified.is_none() {
                        cached.modified = Some(now);
                    }
                    cached.modified
                })?
            }
        };
        http_date(modified)
    }

    pub(crate) fn retire(&self, generation: u64) {
        // Keys order by generation first, and `(generation, None)` is that generation's least key:
        // its entries are one contiguous range, cut out by key instead of swept.
        self.entries.with_all(|entries| {
            let first: CacheKey = (generation, None);
            let mut from = entries.split_off(&first);
            if let Some(next) = generation.checked_add(1) {
                let after: CacheKey = (next, None);
                entries.append(&mut from.split_off(&after));
            }
        });
    }

    pub(crate) fn serve(
        &self,
        generation: u64,
        allow_cached: bool,
        agent: Option<&str>,
        source: Option<&Arc<Value>>,
        signer: &mut dyn Signer,
        build: impl FnOnce() -> Result<Value, String>,
    ) -> Result<Served, String> {
        let key = (generation, agent.map(str::to_owned));
        let kid = signer.kid();
        if let Some(body) = self.entries.with(&key, |cached| {
            cached
                .filter(|cached| {
                    allow_cached
                        && cached.kid == kid
                        && match (&cached.source, source) {
                            (None, None) => true,
                            (Some(previous), Some(current)) => Arc::ptr_eq(previous, current),
                            _ => false,
                        }
                })
                .map(|cached| Served {
                    body: cached.body.clone(),
                    etag: cached.etag.clone(),
                })
        }) {
            return Ok(body);
        }
        let card = build()?;
        let signed = sign_card(
            &card,
            &mut KnownKey {
                signer,
                kid: kid.clone(),
            },
        )?;
        let body =
            crate::relay::json_bytes(&signed).map_err(|_| "card encoding failed".to_string())?;
        let etag = etag_of(&body);
        let body = Arc::new(RawBytes::from(body));
        if body.len() <= MAX_BYTES {
            let modified = self.entries.with(&key, |previous| {
                previous
                    .filter(|previous| previous.body.as_slice() == body.as_slice())
                    .and_then(|previous| previous.modified)
            });
            let cached = Cached {
                source: source.cloned(),
                kid,
                body: body.clone(),
                etag: etag.clone(),
                modified,
            };
            self.entries.with_all(|entries| {
                entries.remove(&key);
                let mut bytes: usize = entries.values().map(|entry| entry.body.len()).sum();
                while entries.len() >= MAX_ENTRIES
                    || bytes.saturating_add(cached.body.len()) > MAX_BYTES
                {
                    let Some((_, old)) = entries.pop_first() else {
                        break;
                    };
                    bytes = bytes.saturating_sub(old.body.len());
                }
                entries.insert(key, cached);
            });
        }
        Ok(Served { body, etag })
    }
}

/// The IMF-fixdate (RFC 9110 section 5.6.7) for `seconds` after the epoch; `None` past
/// 9999-12-31T23:59:59Z, the last instant an HTTP-date can name (httpdate refuses it by panicking).
fn http_date(seconds: u64) -> Option<String> {
    const LAST_HTTP_DATE: u64 = 253_402_300_799;
    (seconds <= LAST_HTTP_DATE).then(|| {
        httpdate::fmt_http_date(std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds))
    })
}

struct KnownKey<'a> {
    signer: &'a mut dyn Signer,
    kid: Option<String>,
}

impl Signer for KnownKey<'_> {
    fn kid(&mut self) -> Option<String> {
        self.kid.clone()
    }
    fn sign(&mut self, input: &[u8]) -> Option<Vec<u8>> {
        self.signer.sign(input)
    }
}

#[cfg(test)]
thread_local! {
    /// Test-only: own-card ETag digests computed on this thread.
    pub(crate) static ETAG_HASHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
#[path = "tests/served_card_cache_tests.rs"]
mod tests;
