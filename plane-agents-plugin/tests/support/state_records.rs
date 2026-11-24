// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Opt-in host record resolution for native task-response fixtures. Existing observers still
//! receive each applied plain mutation and each independently emitted chain append.
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::ops::Deref;

use busbar_plugin_abi::plane::{self, tag, CommittedRec, LookupHit};
use busbar_plugin_abi::records::{
    commit, tag as generic, RecPredRec, RecPutRec, Records, Reply, Writer,
};
use busbar_plugin_test::PlaneOut;

pub struct Resolved<P> {
    pub port: P,
    pub records: RefCell<RecordHost>,
}
impl<P> Deref for Resolved<P> {
    type Target = P;
    fn deref(&self) -> &P {
        &self.port
    }
}
pub fn with_records<P>(port: P) -> Resolved<P> {
    Resolved {
        port,
        records: RefCell::new(RecordHost::default()),
    }
}

#[derive(Default)]
pub struct RecordHost {
    values: BTreeMap<Vec<u8>, Vec<u8>>,
    replies: VecDeque<(u32, Vec<u8>)>,
    conflicting: bool,
}
impl RecordHost {
    /// Canned initial lookup answers are the fixture's authoritative durable records. Preserve
    /// their exact bytes, including stamps, rather than accepting whatever a CAS predicate asks.
    pub fn seed(&mut self, from: u32, flags: u32, bytes: &[u8]) {
        if from != plane::FROM_CORE || flags & plane::P_LOOKUP == 0 {
            return;
        }
        for rec in Records::new(bytes)
            .flatten()
            .filter(|r| r.tag == tag::LOOKUP_HIT)
        {
            let (head, tail) = rec.pod_tail::<LookupHit>().expect("lookup hit");
            let (key, value) = tail.split_at(head.key_len as usize);
            self.values.insert(key.to_vec(), value.to_vec());
        }
    }
    pub fn next(&mut self) -> Option<(u32, Vec<u8>)> {
        self.replies.pop_front()
    }
    pub fn take(&mut self, item: PlaneOut<'_>, sink: &mut dyn FnMut(PlaneOut<'_>)) {
        match item {
            PlaneOut::Commit { check, ops } => {
                let mut applied = true;
                let mut failed = 0;
                let mut predicates = 0;
                let mut writes = Vec::new();
                for rec in Records::new(ops.rest()).flatten() {
                    match rec.tag {
                        generic::REC_PRED => {
                            let (head, tail) = rec.pod_tail::<RecPredRec>().expect("predicate");
                            assert_ne!(
                                head.flags & commit::REC_CALLER,
                                0,
                                "task predicate is caller scoped"
                            );
                            let (key, wanted) = tail.split_at(head.key_len as usize);
                            let old = self.values.get(key).map(Vec::as_slice);
                            let matches = match head.flags & commit::PRED_MASK {
                                commit::PRED_ABSENT => old.is_none(),
                                commit::PRED_EQUALS => old == Some(wanted),
                                _ => panic!("unexpected predicate"),
                            };
                            if applied && !matches {
                                failed = predicates;
                            }
                            applied &= matches;
                            predicates += 1;
                        }
                        generic::REC_PUT => {
                            let (head, tail) = rec.pod_tail::<RecPutRec>().expect("put");
                            assert_ne!(
                                head.flags & commit::REC_CALLER,
                                0,
                                "task mutation is caller scoped"
                            );
                            let (key, value) = tail.split_at(head.key_len as usize);
                            writes.push((head.ttl_s, key.to_vec(), value.to_vec()));
                        }
                        _ => panic!("unexpected task commit member"),
                    }
                }
                assert!(predicates > 0, "state mutation must be conditional");
                if applied {
                    for (ttl_s, key, value) in writes {
                        self.values.insert(key.clone(), value.clone());
                        // Expose an actual applied mutation to the suite's existing store assertions;
                        // rejected predicates produce neither this observation nor a chain append.
                        sink(PlaneOut::Store {
                            flags: plane::LK_CALLER,
                            ttl_s,
                            key: &key,
                            value: &value,
                        });
                    }
                }
                self.conflicting = !applied;
                let mut reply = Reply::new();
                reply
                    .put_pod(
                        tag::COMMITTED,
                        &CommittedRec {
                            check,
                            outcome: if applied {
                                commit::APPLIED
                            } else {
                                commit::CONFLICT
                            },
                            failed,
                            status: 0,
                        },
                    )
                    .expect("commit result");
                self.replies
                    .push_back((plane::P_COMMITTED, reply.as_bytes().to_vec()));
            }
            PlaneOut::Lookup { key, .. } if self.conflicting => {
                self.conflicting = false;
                let mut reply = Reply::new();
                if let Some(value) = self.values.get(key) {
                    let mut tail = key.to_vec();
                    tail.extend_from_slice(value);
                    reply
                        .put_pod_tail(
                            tag::LOOKUP_HIT,
                            &LookupHit {
                                lookup: 0,
                                key_len: u32::try_from(key.len()).expect("record key"),
                            },
                            &tail,
                        )
                        .expect("lookup");
                }
                self.replies
                    .push_back((plane::P_LOOKUP, reply.as_bytes().to_vec()));
            }
            PlaneOut::Store {
                flags, key, value, ..
            } if flags & plane::LK_CHAIN == 0 => {
                if value.is_empty() {
                    self.values.remove(key);
                } else {
                    self.values.insert(key.to_vec(), value.to_vec());
                }
                sink(item);
            }
            PlaneOut::Delete { key, .. } => {
                self.values.remove(key);
                sink(item);
            }
            _ => sink(item),
        }
    }
}

/// Mirrors the production resolver: process all record callbacks before accepting the next
/// external piece. Never invokes a second client completion and never synthesizes chain entries.
#[macro_export]
macro_rules! state_piece {
    ($port:expr, $session:expr, $from:expr, $exchange:expr, $flags:expr, $bytes:expr, $sink:expr $(,)?) => {{
        let port = &$port;
        let session = $session;
        let (from, exchange, flags) = ($from, $exchange, $flags);
        let bytes: Vec<u8> = ($bytes).to_vec();
        let sink: &mut dyn FnMut(busbar_plugin_test::PlaneOut<'_>) = $sink;
        port.records.borrow_mut().seed(from, flags, &bytes);
        let mut result = port
            .port
            .piece(session, from, exchange, flags, &bytes, &mut |item| {
                port.records.borrow_mut().take(item, sink);
            });
        let mut rounds = 0;
        while result.is_ok() {
            let next = port.records.borrow_mut().next();
            let Some((flags, bytes)) = next else {
                break;
            };
            rounds += 1;
            assert!(rounds <= 64, "production intent-round bound");
            result = port.port.piece(
                session,
                busbar_plugin_abi::plane::FROM_CORE,
                0,
                flags,
                &bytes,
                &mut |item| {
                    port.records.borrow_mut().take(item, sink);
                },
            );
        }
        result
    }};
}
