// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_plugin_abi::records::{commit, tag as generic, RecPredRec, RecPutRec, Records};
use std::collections::{BTreeMap, VecDeque};
use std::ops::{Deref, DerefMut};

/// A shared host store, applying the existing unconditional and conditional record vocabulary.
#[derive(Default)]
struct CasCaller {
    caller: Caller,
    values: BTreeMap<Vec<u8>, Vec<u8>>,
    replies: VecDeque<(u32, Vec<u8>)>,
    commits: usize,
}
impl Deref for CasCaller {
    type Target = Caller;
    fn deref(&self) -> &Caller {
        &self.caller
    }
}
impl DerefMut for CasCaller {
    fn deref_mut(&mut self) -> &mut Caller {
        &mut self.caller
    }
}
impl CasCaller {
    fn take(&mut self, item: PlaneOut<'_>) {
        match item {
            PlaneOut::Store {
                flags, key, value, ..
            } if flags & plane::LK_CHAIN == 0 => {
                if value.is_empty() {
                    self.values.remove(key);
                } else {
                    self.values.insert(key.to_vec(), value.to_vec());
                }
                self.caller.take(item);
            }
            PlaneOut::Commit { check, ops } => {
                self.commits += 1;
                let mut applied = true;
                let mut writes = Vec::new();
                for rec in Records::new(ops.rest()).flatten() {
                    match rec.tag {
                        generic::REC_PRED => {
                            let (head, tail) = rec.pod_tail::<RecPredRec>().expect("predicate");
                            assert_ne!(head.flags & commit::REC_CALLER, 0);
                            let (key, wanted) = tail.split_at(head.key_len as usize);
                            let old = self.values.get(key).map(Vec::as_slice);
                            applied &= match head.flags & commit::PRED_MASK {
                                commit::PRED_ABSENT => old.is_none(),
                                commit::PRED_EQUALS => old == Some(wanted),
                                _ => panic!("unexpected predicate"),
                            };
                        }
                        generic::REC_PUT => {
                            let (head, tail) = rec.pod_tail::<RecPutRec>().expect("put");
                            assert_ne!(head.flags & commit::REC_CALLER, 0);
                            let (key, value) = tail.split_at(head.key_len as usize);
                            writes.push((head.ttl_s, key.to_vec(), value.to_vec()));
                        }
                        _ => panic!("unexpected commit member"),
                    }
                }
                if applied {
                    for (ttl, key, value) in writes {
                        self.values.insert(key.clone(), value.clone());
                        self.caller.stores.push((
                            plane::LK_CALLER,
                            ttl,
                            key.clone(),
                            unstamped::unstamped(&key, &value),
                        ));
                    }
                }
                let mut reply = Reply::new();
                reply
                    .put_pod(
                        tag::COMMITTED,
                        &plane::CommittedRec {
                            check,
                            outcome: if applied {
                                commit::APPLIED
                            } else {
                                commit::CONFLICT
                            },
                            failed: 0,
                            status: 0,
                        },
                    )
                    .expect("commit result");
                self.replies
                    .push_back((plane::P_COMMITTED, reply.as_bytes().to_vec()));
            }
            PlaneOut::Lookup { key, .. } => {
                let mut reply = Reply::new();
                if let Some(value) = self.values.get(key) {
                    let mut tail = key.to_vec();
                    tail.extend_from_slice(value);
                    reply
                        .put_pod_tail(
                            tag::LOOKUP_HIT,
                            &LookupHit {
                                lookup: 0,
                                key_len: key.len() as u32,
                            },
                            &tail,
                        )
                        .expect("lookup");
                }
                self.replies
                    .push_back((plane::P_LOOKUP, reply.as_bytes().to_vec()));
            }
            _ => self.caller.take(item),
        }
    }
}
macro_rules! submitted {
    ($port:expr, $rpc:expr, $stream:expr, $out:expr) => {{
        let (port, rpc, stream, out) = (&$port, $rpc, $stream, &mut $out);
        let req = match (rpc, stream) {
            (true, _) => request(ROOT_RPC, "POST", "/a2a"),
            (false, true) => request(ROOT_REST, "POST", "/a2a/message:stream"),
            (false, false) => request(ROOT_REST, "POST", "/a2a/message:send"),
        };
        let body = match (rpc, stream) {
            (true, true) => STREAM_RPC,
            (true, false) => SEND_RPC,
            (false, _) => MESSAGE,
        };
        let mut session = port
            .request(&req, body, &mut |item| out.take(item))
            .expect("request");
        assert_eq!(out.grants, [(1, "agent:vendor".to_owned())]);
        out.grants.clear();
        port.piece(
            &mut session,
            plane::FROM_CORE,
            0,
            plane::P_ENTITLE,
            entitlement(1).as_bytes(),
            &mut |item| out.take(item),
        )
        .expect("grant");
        assert_eq!(
            out.asks,
            [ask(GATE)],
            "the book is asked before any FORWARD"
        );
        out.asks.clear();
        gate!(port, session, Book::Approved, &mut |item| out.take(item));
        assert_eq!(out.forwards, [stream]);
        session
    }};
}

macro_rules! settled {
    ($port:expr, $session:expr, $out:expr, $flags:expr, $bytes:expr) => {{
        $port
            .piece(
                &mut $session,
                plane::FROM_UPSTREAM,
                CALL_EXCHANGE,
                $flags,
                $bytes,
                &mut |item| $out.take(item),
            )
            .expect("agent piece");
        let mut rounds = 0;
        while let Some((flags, bytes)) = $out.replies.pop_front() {
            rounds += 1;
            assert!(rounds <= 64, "production resolver bound");
            $port
                .piece(
                    &mut $session,
                    plane::FROM_CORE,
                    0,
                    flags,
                    &bytes,
                    &mut |item| $out.take(item),
                )
                .expect("core callback");
        }
    }};
}

#[test]
fn another_replica_terminal_state_wins_over_an_old_live_stream() {
    for cut in [false, true] {
        let host = harness();
        let port = host.open_plane("cas-terminal", CANONICAL).expect("open");
        let mut out = CasCaller::default();
        let mut session = submitted!(port, true, true, out);
        let _far = dialled!(port, session);
        settled!(
            port,
            session,
            out,
            plane::P_HEAD,
            head(200, "text/event-stream").as_bytes()
        );
        settled!(
            port,
            session,
            out,
            plane::P_BODY,
            &event(true, &opened("TASK_STATE_WORKING"))
        );
        let ours = out.minted();
        let key = format!("task/{ours}").into_bytes();
        let terminal = format!("vendor\ncompleted\n{FAR}").into_bytes();
        // A different replica commits terminal after this Call's last read.
        out.values.insert(key.clone(), terminal.clone());
        let chain_before = out.chain(&ours);
        if cut {
            settled!(port, session, out, plane::P_ERROR, &[]);
        } else {
            settled!(
                port,
                session,
                out,
                plane::P_BODY,
                &event(true, &moved("TASK_STATE_INPUT_REQUIRED", false))
            );
            settled!(port, session, out, plane::P_END, &[]);
        }
        assert_eq!(
            out.values.get(&key),
            Some(&terminal),
            "stale writer must not reopen or replace terminal"
        );
        assert_eq!(
            out.chain(&ours),
            chain_before,
            "rejected state creates no chain entry"
        );
        assert_eq!(out.ends, 1, "CAS callback after END emits no client output");
        port.end(session, &mut |item| out.take(item)).expect("end");
    }
}

#[test]
fn one_large_piece_batches_states_and_stops_at_the_first_terminal_state() {
    let host = harness();
    let port = host.open_plane("cas-batch", CANONICAL).expect("open");
    let mut out = CasCaller::default();
    let mut session = submitted!(port, true, true, out);
    let _far = dialled!(port, session);
    settled!(
        port,
        session,
        out,
        plane::P_HEAD,
        head(200, "text/event-stream").as_bytes()
    );
    let mut events = event(true, &opened("TASK_STATE_WORKING"));
    for i in 0..100 {
        events.extend_from_slice(&event(
            true,
            &moved(
                if i % 2 == 0 {
                    "TASK_STATE_INPUT_REQUIRED"
                } else {
                    "TASK_STATE_WORKING"
                },
                false,
            ),
        ));
    }
    events.extend_from_slice(&event(true, &moved("TASK_STATE_COMPLETED", true)));
    events.extend_from_slice(&event(true, &moved("TASK_STATE_WORKING", false)));
    settled!(port, session, out, plane::P_BODY, &events);
    settled!(port, session, out, plane::P_END, &[]);
    let ours = out.minted();
    assert_eq!(out.commits, 1, "batch uses constant host rounds");
    assert_eq!(
        out.chain(&ours),
        102,
        "all accepted transitions preserve event order"
    );
    let key = format!("task/{ours}");
    assert_eq!(
        unstamped::unstamped(
            key.as_bytes(),
            out.values.get(key.as_bytes()).expect("record")
        ),
        format!("vendor\ncompleted\n{FAR}").as_bytes()
    );
    port.end(session, &mut |item| out.take(item)).expect("end");
}
