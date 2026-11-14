// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use std::cell::Cell;

struct Signing {
    kid: String,
    signs: usize,
}

struct Unsigned;
impl Signer for Unsigned {
    fn kid(&mut self) -> Option<String> {
        None
    }
    fn sign(&mut self, _: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

/// The own card's validators as the card GET writes them: the served ETag and `Last-Modified`.
fn validators(
    cache: &CardCache,
    generation: u64,
    served: &Served,
    now: Option<u64>,
) -> (String, Option<String>) {
    (
        served.etag.to_string(),
        cache.last_modified(generation, &served.body, || now),
    )
}

#[test]
fn own_card_validators_follow_representation_and_generation() {
    let cache = CardCache::default();
    let serve = |generation, cached, card: Value| {
        cache
            .serve(generation, cached, None, None, &mut Unsigned, || Ok(card))
            .unwrap()
    };
    let body = serve(1, true, serde_json::json!({}));
    let initial = validators(&cache, 1, &body, Some(0));
    assert_eq!(
        initial.0,
        "\"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a\""
    );
    assert_eq!(initial.1.as_deref(), Some("Thu, 01 Jan 1970 00:00:00 GMT"));
    assert_eq!(validators(&cache, 1, &body, Some(60)), initial);
    let retry = serve(1, false, serde_json::json!({}));
    assert_eq!(
        validators(&cache, 1, &retry, Some(120)),
        initial,
        "short-write re-entry keeps validators"
    );
    let changed = serve(1, true, serde_json::json!({"name":"changed"}));
    // A cached own card is reused until its generation changes.
    assert_eq!(changed.body.as_slice(), body.body.as_slice());
    let changed = serve(2, true, serde_json::json!({"name":"changed"}));
    let updated = validators(&cache, 2, &changed, Some(86_400));
    assert_ne!(updated.0, initial.0);
    assert_eq!(updated.1.as_deref(), Some("Fri, 02 Jan 1970 00:00:00 GMT"));
    let third = serve(3, true, serde_json::json!({}));
    assert_eq!(
        validators(&cache, 3, &third, None).1,
        None,
        "no fabricated clock reading"
    );
    assert_eq!(
        validators(&cache, 3, &third, Some(951_782_400))
            .1
            .as_deref(),
        Some("Tue, 29 Feb 2000 00:00:00 GMT")
    );
}
impl Signer for Signing {
    fn kid(&mut self) -> Option<String> {
        Some(self.kid.clone())
    }
    fn sign(&mut self, _: &[u8]) -> Option<Vec<u8>> {
        self.signs += 1;
        Some(vec![7; 64])
    }
}

#[test]
fn cards_reuse_signatures_until_document_generation_or_key_changes() {
    let cache = CardCache::default();
    let source = Arc::new(serde_json::json!({"name":"agent"}));
    let built = Cell::new(0);
    let mut signer = Signing {
        kid: "first".into(),
        signs: 0,
    };
    let serve = |generation, source: &Arc<Value>, signer: &mut Signing, allowed| {
        cache
            .serve(
                generation,
                allowed,
                Some("agent"),
                Some(source),
                signer,
                || {
                    built.set(built.get() + 1);
                    Ok((**source).clone())
                },
            )
            .unwrap()
            .body
            .as_slice()
            .to_vec()
    };
    let first = serve(1, &source, &mut signer, true);
    assert_eq!(first, serve(1, &source, &mut signer, true));
    assert_eq!((built.get(), signer.signs), (1, 1));
    // Output SHORT re-entry repeats the original service sequence even if another unit cached it.
    assert_eq!(first, serve(1, &source, &mut signer, false));
    assert_eq!((built.get(), signer.signs), (2, 2));
    signer.kid = "second".into();
    assert_ne!(first, serve(1, &source, &mut signer, true));
    let replacement = Arc::new(serde_json::json!({"name":"changed"}));
    let _ = serve(1, &replacement, &mut signer, true);
    let _ = serve(2, &replacement, &mut signer, true);
    assert_eq!((built.get(), signer.signs), (5, 5));
    cache.retire(2);
    let _ = serve(2, &replacement, &mut signer, true);
    assert_eq!((built.get(), signer.signs), (6, 6));
}

#[test]
fn cache_caps_entries_and_does_not_reuse_other_agents_documents() {
    let cache = CardCache::default();
    let mut signer = Signing {
        kid: "key".into(),
        signs: 0,
    };
    for i in 0..MAX_ENTRIES + 1 {
        cache
            .serve(1, true, Some(&i.to_string()), None, &mut signer, || {
                Ok(serde_json::json!({"name":i}))
            })
            .unwrap();
    }
    assert_eq!(cache.entries.with_all(|entries| entries.len()), MAX_ENTRIES);
    assert!(
        cache
            .entries
            .with_all(|entries| entries.values().map(|e| e.body.len()).sum::<usize>())
            <= MAX_BYTES
    );
}

/// WASTE-PLANES W5: the own card's ETag is the digest of the immutable cached body, computed once
/// when the body is cached, not again on every GET; the validators stay byte-identical.
#[test]
fn own_card_etag_hashed_once() {
    let cache = CardCache::default();
    let hashes = ETAG_HASHES.with(Cell::get);
    let clock = Cell::new(0);
    let mut first = None;
    let mut bodies = Vec::new();
    for _ in 0..100 {
        let served = cache
            .serve(1, true, None, None, &mut Unsigned, || {
                Ok(serde_json::json!({}))
            })
            .unwrap();
        let validators = (
            served.etag.to_string(),
            cache.last_modified(1, &served.body, || {
                clock.set(clock.get() + 1);
                Some(0)
            }),
        );
        assert_eq!(first.get_or_insert_with(|| validators.clone()), &validators);
        bodies.push(served.body);
    }
    assert_eq!(clock.get(), 1, "the clock is read once, for the first GET");
    assert!(
        bodies.iter().all(|body| Arc::ptr_eq(body, &bodies[0])),
        "every GET serves the cached bytes, never a copy"
    );
    assert_eq!(
        first.as_ref().unwrap().1.as_deref(),
        Some("Thu, 01 Jan 1970 00:00:00 GMT")
    );
    assert_eq!(
        first.unwrap().0,
        "\"44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a\""
    );
    assert_eq!(
        ETAG_HASHES.with(Cell::get) - hashes,
        1,
        "one digest per cached body"
    );
}

/// LAST-MODIFIED IS AN IMF-FIXDATE OR NOTHING: the last second an HTTP-date can name (year 9999)
/// is formatted, and a host clock past it sends no `Last-Modified` rather than a five-digit year.
#[test]
fn last_modified_stops_at_the_last_http_date() {
    let cache = CardCache::default();
    let body = cache
        .serve(1, true, None, None, &mut Unsigned, || {
            Ok(serde_json::json!({}))
        })
        .unwrap();
    assert_eq!(
        validators(&cache, 1, &body, Some(253_402_300_799))
            .1
            .as_deref(),
        Some("Fri, 31 Dec 9999 23:59:59 GMT")
    );
    let body = cache
        .serve(2, true, None, None, &mut Unsigned, || {
            Ok(serde_json::json!({}))
        })
        .unwrap();
    assert_eq!(validators(&cache, 2, &body, Some(253_402_300_800)).1, None);
    let body = cache
        .serve(3, true, None, None, &mut Unsigned, || {
            Ok(serde_json::json!({}))
        })
        .unwrap();
    assert_eq!(validators(&cache, 3, &body, Some(u64::MAX)).1, None);
}
