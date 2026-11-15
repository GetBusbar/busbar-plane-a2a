// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Read-only restarted-store fixture for actual READY crossings. The quota gate is already
//! initialized; fresh-store bootstrap and conditional publication have their own regressions.
//!
//! The host reads plane records only through its canonical persistence owner (`CoreStore`), so
//! the restarted rows are seeded through that owner over a small in-memory primitive backend.
//! Once seeded the backend is sealed: any commit READY makes panics, as a rewrite of the quota
//! gate or a claim would.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use busbar_contract::ids::RecordSchemaId;
use busbar_contract::persistence::{
    Address, BackendInfo, Call, ClockObservation, CommitKey, DatasetId, Decision, Durability,
    ExpectedValue, Mutation, Page, PersistenceBackend, PreparedCandidate, Read, ReadResult, Scan,
};
use busbar_contract::Secret;
use busbar_kernel::host_services::{AsyncJob, InstanceFacts, KernelServices, Offload};
use busbar_kernel::persistence::facade::{CoreStore, Limits};
use busbar_kernel::persistence::scoped::{Outcome, ScopedStore};
use busbar_kernel::persistence::startup::{Progress, Startup};

const KINDS: [&str; 3] = ["task_quota", "card", "card_approval"];
const AUTHORITY: [u8; 16] = [3; 16];

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the wall clock is after the epoch")
        .as_secs()
}

fn observed() -> ClockObservation {
    ClockObservation {
        authority: AUTHORITY,
        unix_seconds: now(),
    }
}

#[derive(Default)]
struct Rows {
    rows: BTreeMap<Address, Secret<Vec<u8>>>,
    receipts: HashMap<[u8; 16], [u8; 32]>,
    generations: HashMap<[u8; 16], u64>,
}

#[derive(Default)]
struct ReadyBackend {
    state: Mutex<Rows>,
    sealed: AtomicBool,
}

impl ReadyBackend {
    fn state(&self) -> std::sync::MutexGuard<'_, Rows> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl PersistenceBackend for ReadyBackend {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            dataset: DatasetId([1; 16]),
            atomic_domain: [2; 16],
            clock_authority: AUTHORITY,
            physical_version: 1,
            durability: Durability::Local,
        }
    }

    fn read(&self, request: Arc<Read>) -> Call<'_, ReadResult> {
        Box::pin(async move {
            if request.time.is_some_and(|guard| !guard.permits(now())) {
                return Ok(ReadResult::TimeGuardFailed {
                    observed_at: observed(),
                });
            }
            let state = self.state();
            Ok(ReadResult::Values {
                observed_at: observed(),
                values: request
                    .addresses
                    .iter()
                    .map(|at| state.rows.get(at).cloned())
                    .collect(),
            })
        })
    }

    fn scan(&self, request: Arc<Scan>) -> Call<'_, Page> {
        Box::pin(async move {
            let state = self.state();
            let generation = state
                .generations
                .get(&request.namespace.0)
                .copied()
                .unwrap_or(0);
            if request.generation.is_some_and(|n| n != generation) {
                return Err(busbar_contract::persistence::Failure::StaleScan);
            }
            let seal = busbar_kernel::seal::lend();
            let mut bytes = 0;
            let mut rows = Vec::new();
            let mut more = false;
            for (at, value) in &state.rows {
                if at.namespace != request.namespace.0
                    || !at.key.starts_with(&request.prefix)
                    || request.after.as_ref().is_some_and(|key| key >= &at.key)
                {
                    continue;
                }
                bytes += at.key.len() + value.expose(&seal).len();
                if rows.len() == request.max_items || bytes > request.max_bytes {
                    more = true;
                    break;
                }
                rows.push((at.clone(), value.clone()));
            }
            Ok(Page {
                generation,
                next: if more {
                    rows.last().map(|(at, _)| at.key.clone())
                } else {
                    None
                },
                rows,
            })
        })
    }

    fn clock(&self, _: DatasetId) -> Call<'_, ClockObservation> {
        Box::pin(async { Ok(observed()) })
    }

    fn commit(&self, prepared: PreparedCandidate, _: CommitKey) -> Call<'_, Decision> {
        Box::pin(async move {
            assert!(
                !self.sealed.load(Ordering::SeqCst),
                "a restarted READY must not rewrite its quota gate or claim"
            );
            let mut state = self.state();
            let candidate = prepared.candidate();
            if let Some(digest) = state.receipts.get(&candidate.id.operation) {
                return Ok(if *digest == prepared.fingerprint() {
                    Decision::Applied(candidate.result.clone())
                } else {
                    Decision::OpIdConflict
                });
            }
            for predicate in &candidate.predicates {
                let found = state.rows.get(&predicate.address);
                let matches = match &predicate.expected {
                    ExpectedValue::Absent => found.is_none(),
                    ExpectedValue::Exact(bytes) => found == Some(bytes),
                };
                if !matches {
                    return Ok(Decision::ConditionConflict);
                }
            }
            let mut changed = BTreeSet::new();
            for mutation in &candidate.mutations {
                match mutation {
                    Mutation::Put { address, value } => {
                        changed.insert(address.namespace);
                        state.rows.insert(address.clone(), value.clone());
                    }
                    Mutation::Delete(at) => {
                        changed.insert(at.namespace);
                        state.rows.remove(at);
                    }
                    Mutation::DeleteRange {
                        namespace,
                        prefix,
                        exact_key_length,
                    } => {
                        changed.insert(namespace.0);
                        state.rows.retain(|at, _| {
                            !(at.namespace == namespace.0
                                && at.key.starts_with(prefix)
                                && u64::try_from(at.key.len())
                                    .is_ok_and(|n| n == *exact_key_length))
                        });
                    }
                }
            }
            for namespace in changed {
                *state.generations.entry(namespace).or_default() += 1;
            }
            state
                .receipts
                .insert(candidate.id.operation, prepared.fingerprint());
            Ok(Decision::Applied(candidate.result.clone()))
        })
    }
}

/// Host jobs run on their own thread, answering later as the runtime's pool does.
struct Threaded;
impl Offload for Threaded {
    fn run(&self, job: Box<dyn FnOnce() + Send>) {
        std::thread::spawn(job);
    }

    fn run_async(&self, job: AsyncJob) {
        std::thread::spawn(move || futures::executor::block_on(job));
    }
}

fn core_store(backend: Arc<ReadyBackend>) -> Arc<CoreStore> {
    let mut startup = Startup::new(
        backend,
        Limits {
            pending_operations: 64,
            conflict_retries: 8,
            scan_items: 128,
            scan_bytes: 1024 * 1024,
        },
        true,
    )
    .expect("core admits the in-memory backend identity");
    for _ in 0..16 {
        match futures::executor::block_on(startup.advance()).expect("core starts the store") {
            Progress::Admitted => {
                return startup.store().expect("startup admits persistence");
            }
            Progress::Advanced => {}
            other => panic!("unexpected in-memory startup progress: {other:?}"),
        }
    }
    panic!("in-memory startup did not finish")
}

fn seed(store: &Arc<CoreStore>, instance: &str, schema: &str, key: &[u8], value: &[u8]) {
    let records = ScopedStore::authorized(
        Arc::clone(store),
        instance,
        KINDS.into_iter().map(str::to_owned),
    )
    .expect("the host binds the plane's declared kinds");
    let outcome =
        futures::executor::block_on(records.put(schema, key, Secret::new(value.to_vec())))
            .expect("core seeds the restarted row");
    assert!(matches!(outcome, Outcome::Applied), "{outcome:?}");
}

pub fn services(instance: &'static str, stray_card_part: bool) -> KernelServices {
    let backend = Arc::new(ReadyBackend::default());
    let store = core_store(Arc::clone(&backend));
    seed(
        &store,
        instance,
        "task_quota",
        b"active/v1",
        br#"{"version":1,"epoch":1,"active":0}"#,
    );
    if stray_card_part {
        seed(
            &store,
            instance,
            "card",
            b"vendor/0123456789abcdef/0",
            b"{}",
        );
    }
    let services = KernelServices::new().with_pool(Arc::new(Threaded));
    assert!(services.attach_persistence(store));
    futures::executor::block_on(services.admit(
        instance,
        InstanceFacts {
            record_kinds: KINDS.into_iter().map(RecordSchemaId::new).collect(),
            ..Default::default()
        },
    ))
    .expect("admit read-only READY record namespaces");
    backend.sealed.store(true, Ordering::SeqCst);
    services
}
