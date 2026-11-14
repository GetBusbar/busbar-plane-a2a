// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Push delivery, in plane memory: up to three attempts per notification (waits of 250/500 ms
//! ±20 %, retried on a transport error, 5xx or 429 only), queued in order per task, at most 64.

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

use busbar_contract::abi::mechanism::ticket::Ticket;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use busbar_contract::abi::sdk::cred::{Cred, Seal};
use busbar_contract::abi::sdk::exchange::{Request, SealedField};
use busbar_contract::abi::sdk::publish::Keyed;
use busbar_contract::vocab;

use crate::a2a::task::Task;

/// At most this many attempts for one notification: the first and up to two retries.
pub const MAX_ATTEMPTS: u32 = 3;

/// The wait before the 2nd and the 3rd attempt, before jitter, milliseconds.
pub const RETRY_DELAYS_MS: [u64; (MAX_ATTEMPTS - 1) as usize] = [250, 500];

/// The jitter on each wait, in percent either way.
pub const JITTER_PERCENT: u64 = 20;

/// The most notifications one task's queue holds; past it, the oldest waiting one is dropped.
pub const QUEUE_CAPACITY: usize = 64;

/// The most callback tokens one instance holds; past it, no token is minted (and busbar registers
/// no callback of its own with that backend).
pub const MAX_TOKENS: usize = 4096;

/// The domain a callback token's signature is made in: what the host signs is this, then the task
/// id, so no other signature the instance asks for verifies as a token.
pub const TOKEN_DOMAIN: &[u8] = b"busbar-a2a-push-token\0";

/// The fixed push-rate window, seconds.
pub const PUSH_RATE_WINDOW_SECS: u64 = 60;

/// The pushes one task's token may spend in one window.
pub const PUSH_RATE_LIMIT: u32 = 60;

/// The scheme busbar's callback token rides on: registered as the config's
/// `authentication.scheme` (its `credentials` = the token), presented back as
/// `Authorization: Bearer <token>`.
pub const TOKEN_SCHEME: &str = "Bearer";

/// The most attempt outcomes held for their chains at once; past it, the oldest is dropped and
/// counted.
pub const MAX_OWED: usize = 4096;

/// The bound on one attempt's request, milliseconds: the connector's default bound, ten seconds,
/// after which an unanswered attempt ends as a transport error.
pub const ATTEMPT_TIMEOUT_MS: u64 = 10_000;

/// The field every delivery carries, and its value.
pub const CONTENT_TYPE: (&str, &str) = ("content-type", "application/json");

/// The field a webhook credential is presented on.
pub const AUTHORIZATION: &str = "authorization";

/// A notification's `status` member: the state token and the move's stamp.
#[derive(serde::Serialize)]
struct BodyStatus<'a> {
    state: &'static str,
    timestamp: &'a str,
}

/// The v0.3 notification body: the `Task` object itself.
#[derive(serde::Serialize)]
struct BodyV03<'a> {
    id: &'a str,
    #[serde(rename = "contextId")]
    context_id: &'a str,
    kind: &'static str,
    status: BodyStatus<'a>,
}

/// The task a v1.0 `StreamResponse` carries.
#[derive(serde::Serialize)]
struct BodyTask<'a> {
    id: &'a str,
    #[serde(rename = "contextId")]
    context_id: &'a str,
    status: BodyStatus<'a>,
}

/// The v1.0 notification body: a `StreamResponse` under `task`.
#[derive(serde::Serialize)]
struct BodyV10<'a> {
    task: BodyTask<'a>,
}

/// One notification body, in its callback's version.
#[derive(serde::Serialize)]
#[serde(untagged)]
enum Body<'a> {
    V03(BodyV03<'a>),
    V10(BodyV10<'a>),
}

/// The A2A push notification body, in the shape of the version its callback was registered under
/// ([`Task::push_version`]): the v0.3 `Task` object, else a v1.0 `StreamResponse` under `task`.
#[must_use]
pub fn notification_body(task: &Task) -> Vec<u8> {
    let timestamp = busbar_contract::civil::rfc3339_from_secs(task.updated_at);
    let body = if task.push_version == crate::local::Dialect::V03.version() {
        Body::V03(BodyV03 {
            id: &task.task_id,
            context_id: &task.context_id,
            kind: "task",
            status: BodyStatus {
                state: task.state.as_str(),
                timestamp: &timestamp,
            },
        })
    } else {
        Body::V10(BodyV10 {
            task: BodyTask {
                id: &task.task_id,
                context_id: &task.context_id,
                status: BodyStatus {
                    state: crate::local::wire_state(task.state),
                    timestamp: &timestamp,
                },
            },
        })
    };
    serde_json::to_vec(&body).unwrap_or_default()
}

/// THE CREDENTIAL THE CALLER ASKED BUSBAR TO PRESENT AT ITS WEBHOOK. The caller's own secret for
/// the caller's own receiver, captured as a [`Cred`] where the caller's body is read
/// ([`crate::local::delivery_auth`]): the plane holds no getter for it, no `Display`, `Debug` or
/// `Serialize` of it. Its one way onto the wire is the sealed `Authorization` field [`request`]
/// hands the SDK ([`DeliveryAuth::authorization`]); its home is the push_config host record, which
/// only the SDK's record encoder writes it into
/// ([`busbar_contract::abi::sdk::cred::record::to_vec`], [`record_value`]). Plane memory holds it
/// until the task ends or its config is deleted; it is never logged, printed, or echoed on a read
/// verb.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DeliveryAuth {
    /// The HTTP authentication scheme, as the caller wrote it.
    pub scheme: String,
    /// The credential itself; empty for a bare scheme.
    #[serde(with = "busbar_contract::abi::sdk::cred::record")]
    pub credentials: Cred,
}

impl DeliveryAuth {
    /// The sealed `Authorization` value for a delivery to `url`: `<scheme> <credentials>`, or the
    /// bare scheme when there are none, required to go out secured when `url` is `https`.
    #[must_use]
    pub fn authorization(&self, url: &str) -> Seal {
        self.credentials
            .clone()
            .require_secure_if(
                url.split_once("://")
                    .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("https")),
            )
            .scheme(self.scheme.as_bytes())
    }
}

/// A push_config record's value, through the SDK's record encoder: the one place a
/// [`DeliveryAuth`]'s credential is written out.
///
/// # Errors
/// What the encoder answers; no error quotes the credential.
pub fn record_value<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, serde_json::Error> {
    busbar_contract::abi::sdk::cred::record::to_vec(value).map(|mut v| std::mem::take(&mut *v))
}

/// Written, not derived: the credential never reaches a log line, an assert message or a panic.
impl std::fmt::Debug for DeliveryAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "DeliveryAuth {{ scheme: {:?}, credentials: <redacted> }}",
            self.scheme
        )
    }
}

/// How one attempt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attempted {
    /// The receiver answered 2xx.
    Delivered,
    /// The destination judge refused (its `DEST_*` verdict); nothing went out.
    Judged(u64),
    /// The connection or the exchange failed.
    Transport,
    /// The receiver answered this non-2xx status.
    Status(u16),
}

impl Attempted {
    /// The end of an exchange that reached a receiver.
    #[must_use]
    pub const fn of_status(status: u16) -> Self {
        match status {
            200..=299 => Self::Delivered,
            s => Self::Status(s),
        }
    }

    /// Worth another attempt: a transport error, a 5xx or a 429. A judge refusal or any other 4xx
    /// would answer the same "no" again.
    #[must_use]
    pub const fn retryable(self) -> bool {
        match self {
            Self::Transport | Self::Status(429) => true,
            Self::Status(s) => matches!(s, 500..=599),
            Self::Delivered | Self::Judged(_) => false,
        }
    }

    /// The task-chain record kind the attempt files: delivered, refused before anything went out,
    /// or failed at the receiver.
    #[must_use]
    pub const fn record_kind(self) -> &'static str {
        match self {
            Self::Delivered => vocab::EV_PUSH_DELIVERED,
            Self::Judged(_) => vocab::EV_PUSH_REFUSED,
            Self::Transport | Self::Status(_) => vocab::EV_PUSH_FAILED,
        }
    }
}

/// `base_ms` moved by up to ±[`JITTER_PERCENT`], `byte` (a random byte) choosing where: `0` is the
/// low end, `255` the high end.
#[must_use]
pub fn jittered_ms(base_ms: u64, byte: u8) -> u64 {
    let span = 2 * JITTER_PERCENT;
    base_ms * (100 - JITTER_PERCENT + span * u64::from(byte) / 255) / 100
}

/// One notification to deliver.
#[derive(Clone, PartialEq, Eq)]
pub struct Delivery {
    /// The task it is about.
    pub task_id: String,
    /// Who holds the task (the row's principal: the caller reference its records are keyed by).
    pub caller: String,
    /// The caller's callback URL.
    pub url: String,
    /// The body ([`notification_body`]).
    pub body: Vec<u8>,
    /// The task had reached a terminal state: the last delivery it gets.
    pub terminal: bool,
    /// The credential registered with [`Delivery::url`], taken when the delivery was queued.
    pub auth: Option<DeliveryAuth>,
    /// Queued under the task's durable push config, whether registered inline or through CRUD.
    /// Deleting that config withdraws this authority ([`Deliveries::forget_task`]).
    pub from_config: bool,
    /// A move whose config read failed; resolved by the delivery worker before judging or sending.
    pub(crate) unresolved: Option<Box<crate::TaskRow>>,
}

impl Drop for Delivery {
    fn drop(&mut self) {
        crate::request_json::wipe_string(&mut self.url);
        crate::record_custody::bytes(&mut self.body);
    }
}

impl std::fmt::Debug for Delivery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Delivery")
            .field("task_id", &self.task_id)
            .field("caller", &self.caller)
            .field("url", &"[redacted]")
            .field("body", &"[redacted]")
            .field("terminal", &self.terminal)
            .field("auth", &"[redacted]")
            .field("from_config", &self.from_config)
            .field("unresolved", &self.unresolved)
            .finish()
    }
}

impl Delivery {
    /// The notification for `task`, when it has a callback.
    #[must_use]
    pub fn of(task: &Task) -> Option<Self> {
        Some(Self {
            task_id: task.task_id.clone(),
            caller: task.principal.clone(),
            url: task.push_callback.clone()?,
            body: notification_body(task),
            terminal: task.state.is_terminal(),
            auth: None,
            from_config: false,
            unresolved: None,
        })
    }
}

/// One queued notification and where its attempts stand.
#[derive(Debug)]
struct Waiting {
    delivery: Delivery,
    attempts: u32,
    not_before_ns: u64,
    /// A retry's wait not yet counted from a clock reading: the attempt ended where no clock is
    /// read (`drive`), so the next `tick` counts it from its own `now` ([`Deliveries::anchor`]).
    wait_ns: Option<u64>,
    open: bool,
}

/// One attempt's end, owed to its task's chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owed {
    /// Who holds the task.
    pub caller: String,
    /// The task.
    pub task_id: String,
    /// The task-chain record kind the attempt files ([`Attempted::record_kind`]).
    pub kind: &'static str,
}

/// An exact entry of this delivery book, retained until its filing is acknowledged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OwedReceipt {
    id: u64,
    owner: Option<Ticket>,
    pub(crate) outcome: Owed,
}

/// The instance's push book: the queues, the drops, the captured credentials, the outcomes owed.
#[derive(Debug, Default)]
struct Book {
    /// Original callback attempts survive cancellation and SDK parked-state destruction.
    publications: Vec<crate::conditional_publication::Journal>,
    queues: BTreeMap<String, VecDeque<Waiting>>,
    dropped: u64,
    owed: VecDeque<OwedReceipt>,
    next_owed: u64,
    unfiled: u64,
    /// The [`Book::dropped`] and [`Book::unfiled`] counts already reported as metrics.
    reported: (u64, u64),
    /// The task the pump attempted last: the next turn starts after it.
    last_served: Option<String>,
    /// An attempt is held across `drive` entries: no wake is raised for a queued notification.
    holding: bool,
}

impl Book {
    fn enqueue(&mut self, delivery: Delivery, now_ns: u64) -> bool {
        let queue = self.queues.entry(delivery.task_id.clone()).or_default();
        let mut dropped = false;
        if queue.len() >= QUEUE_CAPACITY {
            // The oldest waiting one goes: the head, unless an attempt is open on it, then the one
            // behind it (the open head set aside and put back, both ends O(1)).
            let open = queue
                .front()
                .is_some_and(|waiting| waiting.open)
                .then(|| queue.pop_front())
                .flatten();
            dropped = queue.pop_front().is_some();
            if let Some(head) = open {
                queue.push_front(head);
            }
            self.dropped += u64::from(dropped);
        }
        queue.push_back(Waiting {
            delivery,
            attempts: 0,
            not_before_ns: now_ns,
            wait_ns: None,
            open: false,
        });
        dropped
    }

    fn forget_config(&mut self, key: &str) {
        let Some((caller, task_id)) = key.split_once('/') else {
            return;
        };
        if let Some(queue) = self.queues.get_mut(task_id) {
            queue.retain(|waiting| {
                !(waiting.delivery.from_config && waiting.delivery.caller == caller)
            });
            if queue.is_empty() {
                self.queues.remove(task_id);
            }
        }
        for journal in &self.publications {
            journal.withdraw_config(key);
        }
    }
}

/// What [`Deliveries::settle`] did with the head of a task's queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliverySettled {
    /// It is done (delivered, refused, or out of attempts): the record kind to file.
    Done(&'static str),
    /// It waits for another attempt at this time.
    Retry(u64),
    /// No attempt was open on that task.
    Unknown,
}

/// THE INSTANCE'S DELIVERIES, held in plane memory (never process-global).
#[derive(Debug, Default)]
pub struct Deliveries {
    book: Keyed<(), Book>,
    wake: Arc<Wakeup>,
}

/// The way to wake the instance's driver ticket (R-PUSH): armed by the first `tick`, which is the
/// op that carries the ticket.
pub(crate) type Wakeup = Keyed<(), Arc<dyn Fn() + Send + Sync>>;

impl Deliveries {
    /// Retain the exact shared attempt before lending its Commit intent to the host.
    pub(crate) fn retain_publication(&self, journal: &crate::conditional_publication::Journal) {
        if !journal.has_commit() {
            return;
        }
        journal.owner_wake(Arc::downgrade(&self.wake));
        self.with(|b| {
            if journal.completed() || !journal.has_commit() {
                return;
            }
            if !b.publications.iter().any(|held| held.same_owner(journal)) {
                b.publications.push(journal.clone());
            }
        });
    }

    pub(crate) fn publications(&self) -> Vec<crate::conditional_publication::Journal> {
        self.with(|b| b.publications.clone())
    }

    pub(crate) fn release_publication(&self, journal: &crate::conditional_publication::Journal) {
        self.with(|b| {
            journal.released();
            b.publications.retain(|held| !held.same_owner(journal));
        });
    }

    /// Deletion and retained-notification enqueue share this existing book lock. A late receipt
    /// cannot restore delivery authority after another callback withdrew the configuration.
    pub(crate) fn apply_publication(
        &self,
        journal: &crate::conditional_publication::Journal,
    ) -> crate::conditional_publication::Applied {
        let (effects, queued, deleted, deferred) = self.with(|book| {
            let effects = journal.applied_effects();
            let deleted: Vec<_> = effects
                .deletes
                .iter()
                .filter(|write| {
                    write.kind == crate::records::KIND_PUSH_CONFIG && write.value.is_empty()
                })
                .map(|write| write.key.as_str())
                .collect();
            for key in &deleted {
                book.forget_config(key);
            }
            let mut queued = false;
            let mut deferred = 0;
            for (row, config) in &effects.notify {
                let key = crate::tasks::task_key(&row.principal, &row.task_id);
                if deleted.contains(&key.as_str()) {
                    continue;
                }
                let delivery = match config {
                    Some(Ok(Some(config))) => crate::push_door::captured(row, Some(config)),
                    Some(Ok(None)) => None,
                    None | Some(Err(())) => {
                        deferred += 1;
                        Some(crate::push_door::deferred(row))
                    }
                };
                if let Some(delivery) = delivery {
                    book.enqueue(delivery, 0);
                    queued = true;
                }
            }
            let withdrew = !deleted.is_empty();
            (effects, queued, withdrew, deferred)
        });
        for _ in 0..deferred {
            busbar_contract::diag_warn!(
                crate::diagnostics::A2A_PUSH_CHECK_UNAVAILABLE,
                "a2a: notification config unavailable; retained for delivery retry"
            );
        }
        if deleted {
            self.wake_unconditionally();
        } else if queued {
            self.wake();
        }
        effects
    }

    /// Ordinary replay still authenticates before notification/token effects. Deletion custody
    /// alone can be drained early, atomically with retained-journal suppression.
    pub(crate) fn apply_deletions(&self, journal: &crate::conditional_publication::Journal) {
        let deleted = self.with(|book| {
            let mut deleted = false;
            for write in journal.committed_writes() {
                if write.kind == crate::records::KIND_PUSH_CONFIG && write.value.is_empty() {
                    book.forget_config(&write.key);
                    deleted = true;
                }
            }
            deleted
        });
        if deleted {
            self.wake_unconditionally();
        }
    }

    fn wake_unconditionally(&self) {
        let wake = self.wake.with(&(), |armed| armed.cloned());
        if let Some(wake) = wake {
            wake();
        }
    }

    /// Frame the credential captured with this delivery's URL, never a later task config.
    #[must_use]
    pub fn request(&self, delivery: &Delivery) -> (Request, Vec<SealedField>) {
        request(delivery)
    }

    /// Whether this is still the open head. Deleting its config withdraws it before a pending
    /// attempt resumes; another waiting delivery cannot be mistaken for an open attempt.
    pub(crate) fn current(&self, delivery: &Delivery) -> bool {
        self.with(|b| {
            b.queues
                .get(&delivery.task_id)
                .and_then(|q| q.front())
                .is_some_and(|w| w.open && w.delivery == *delivery)
        })
    }

    fn with<R>(&self, f: impl FnOnce(&mut Book) -> R) -> R {
        self.book
            .with_all(|m| f(m.entry(()).or_insert_with(Book::default)))
    }

    pub(crate) fn resolve(&self, old: &Delivery, replacement: Delivery) -> bool {
        self.with(|b| {
            let Some(head) = b
                .queues
                .get_mut(&old.task_id)
                .and_then(|q| q.front_mut())
                .filter(|w| w.open && w.delivery == *old)
            else {
                return false;
            };
            head.delivery = replacement;
            true
        })
    }

    pub(crate) fn discard(&self, delivery: &Delivery) {
        self.with(|b| {
            let Some(q) = b.queues.get_mut(&delivery.task_id) else {
                return;
            };
            if q.front().is_some_and(|w| w.open && w.delivery == *delivery) {
                q.pop_front();
            }
            if q.is_empty() {
                b.queues.remove(&delivery.task_id);
            }
        });
    }

    /// Arm the wake of the instance's driver ticket, once: a queued delivery is attempted on that
    /// wake, not at the next scheduled `tick` (R-PUSH: a wake runs `drive`, then re-polls `tick`).
    pub fn arm(&self, wake: impl FnOnce() -> Box<dyn Fn() + Send + Sync>) {
        self.wake.with_all(|armed| {
            // busbar:expect(bp::into_alloc, reason = "boot: the driver ticket's wake is armed once per instance, by its first tick")
            armed.entry(()).or_insert_with(|| Arc::from(wake()));
        });
    }

    /// Wake the driver ticket so the kernel ticks now; a no-op until armed (the first `tick` runs
    /// at boot and finds what is queued) and while an attempt is held ([`Deliveries::holding`]).
    pub fn wake(&self) {
        if self.with(|b| b.holding) {
            return;
        }
        let wake = self.wake.with(&(), |armed| armed.cloned());
        if let Some(wake) = wake {
            wake();
        }
    }

    /// Whether an attempt is held across `drive` entries (set while its exchange pends, cleared when
    /// it ends or is abandoned).
    pub fn holding(&self, held: bool) {
        self.with(|b| b.holding = held);
    }

    /// The one delivery to attempt now, for one `tick` op: the tasks' queues are served in turn,
    /// the first due head after the task attempted last (wrapping round); `None` when none is due.
    #[must_use]
    pub fn next_due(&self, now_ns: u64) -> Option<Delivery> {
        self.with(|b| {
            let due = |w: &Waiting| !w.open && w.not_before_ns <= now_ns;
            use std::ops::Bound::{Excluded, Unbounded};
            let after = b.last_served.as_deref().unwrap_or("");
            let id = b
                .queues
                .range::<str, _>((Excluded(after), Unbounded))
                .chain(
                    b.queues
                        .range::<str, _>((Unbounded, std::ops::Bound::Included(after))),
                )
                .find(|(_, q)| q.front().is_some_and(due))
                .map(|(id, _)| id.clone())?;
            let head = b.queues.get_mut(&id)?.front_mut()?;
            head.open = true;
            head.attempts += 1;
            let delivery = head.delivery.clone();
            b.last_served = Some(id);
            Some(delivery)
        })
    }

    /// OWE `end`'s record kind to `delivery`'s task chain. Past [`MAX_OWED`] the oldest unclaimed
    /// outcome (or, with none unclaimed, this one) is dropped and counted as unfiled.
    pub fn owe(&self, delivery: &Delivery, end: Attempted) {
        self.with(|b| {
            let Some(id) = b.next_owed.checked_add(1) else {
                b.unfiled += 1;
                return;
            };
            b.next_owed = id;
            if b.owed.len() >= MAX_OWED {
                let Some(unowned) = b.owed.iter().position(|receipt| receipt.owner.is_none())
                else {
                    b.unfiled += 1;
                    return;
                };
                b.owed.remove(unowned);
                b.unfiled += 1;
            }
            b.owed.push_back(OwedReceipt {
                id,
                owner: None,
                outcome: Owed {
                    caller: delivery.caller.clone(),
                    task_id: delivery.task_id.clone(),
                    kind: end.record_kind(),
                },
            });
        });
    }

    /// Inspect the same bounded outcome selection without transferring ownership before Applied.
    pub(crate) fn peek_owed(
        &self,
        owner: Ticket,
        caller: &str,
        except: Option<&str>,
    ) -> Vec<OwedReceipt> {
        self.with(|b| {
            let mut selected: Vec<OwedReceipt> = Vec::new();
            let mut seen = std::collections::BTreeSet::new();
            for receipt in &mut b.owed {
                let owed = &receipt.outcome;
                if owed.caller == caller
                    && except != Some(owed.task_id.as_str())
                    && seen.insert(owed.task_id.as_str())
                {
                    let held = receipt.owner.get_or_insert(owner);
                    if *held == owner {
                        selected.push(receipt.clone());
                    }
                }
            }
            selected
        })
    }

    /// Remove only the exact locally numbered outcome whose conditional filing applied.
    pub(crate) fn acknowledge_owed(&self, receipt: &OwedReceipt) {
        self.with(|b| {
            if let Some(at) = b.owed.iter().position(|held| held == receipt) {
                b.owed.remove(at);
            }
        });
    }

    /// Return an unsubmitted filing to the queue; a submitted unknown attempt stays held.
    pub(crate) fn release_owed(&self, receipt: &OwedReceipt) {
        self.with(|b| {
            if let Some(held) = b.owed.iter_mut().find(|held| &**held == receipt) {
                held.owner = None;
            }
        });
    }

    /// The notifications dropped and the outcomes dropped unfiled SINCE THE LAST CALL: the
    /// increments the door reports on its push-dropped and push-unfiled counters.
    pub fn take_counted(&self) -> (u64, u64) {
        self.with(|b| {
            let counted = (
                b.dropped.saturating_sub(b.reported.0),
                b.unfiled.saturating_sub(b.reported.1),
            );
            b.reported = (b.dropped, b.unfiled);
            counted
        })
    }

    /// Settle the open attempt on `task_id`'s head, the attempt having ENDED at `now_ns`: done, or
    /// back in the queue for its next attempt, its wait counted from `now_ns`.
    pub fn settle(
        &self,
        task_id: &str,
        end: Attempted,
        now_ns: u64,
        jitter: u8,
    ) -> DeliverySettled {
        self.settle_at(task_id, end, Some(now_ns), jitter)
    }

    /// [`Deliveries::settle`] for an attempt that ended where no clock is read (`drive`): a retry's
    /// wait counts from the next [`Deliveries::anchor`], its `Retry` time `u64::MAX` until then.
    pub fn settle_ended(&self, task_id: &str, end: Attempted, jitter: u8) -> DeliverySettled {
        self.settle_at(task_id, end, None, jitter)
    }

    /// COUNT every wait [`Deliveries::settle_ended`] left from `now_ns`, the clock of the `tick`
    /// that follows the attempt's end.
    pub fn anchor(&self, now_ns: u64) {
        self.with(|b| {
            for w in b.queues.values_mut().filter_map(VecDeque::front_mut) {
                if let Some(wait) = w.wait_ns.take() {
                    w.not_before_ns = now_ns.saturating_add(wait);
                }
            }
        });
    }

    fn settle_at(
        &self,
        task_id: &str,
        end: Attempted,
        ended_ns: Option<u64>,
        jitter: u8,
    ) -> DeliverySettled {
        self.with(|b| {
            let Some(queue) = b.queues.get_mut(task_id) else {
                return DeliverySettled::Unknown;
            };
            let Some(head) = queue.front_mut().filter(|w| w.open) else {
                return DeliverySettled::Unknown;
            };
            head.open = false;
            if end.retryable() && head.attempts < MAX_ATTEMPTS {
                let wait = jittered_ms(RETRY_DELAYS_MS[(head.attempts - 1) as usize], jitter)
                    .saturating_mul(1_000_000);
                match ended_ns {
                    Some(ended) => head.not_before_ns = ended.saturating_add(wait),
                    None => {
                        head.not_before_ns = u64::MAX;
                        head.wait_ns = Some(wait);
                    }
                }
                return DeliverySettled::Retry(head.not_before_ns);
            }
            queue.pop_front();
            if queue.is_empty() {
                b.queues.remove(task_id);
            }
            DeliverySettled::Done(end.record_kind())
        })
    }

    /// When the lifecycle tick is next wanted: the earliest head no attempt is open on (at once
    /// for a wait not yet counted, so a tick counts it); `0` when none waits.
    #[must_use]
    pub fn next_tick_ns(&self) -> u64 {
        self.with(|b| {
            b.queues
                .values()
                .filter_map(VecDeque::front)
                .filter(|w| !w.open)
                .map(|w| {
                    if w.wait_ns.is_some() {
                        1
                    } else {
                        w.not_before_ns.max(1)
                    }
                })
                .min()
                .unwrap_or(0)
        })
    }
}

/// The POST one delivery sends: the callback's path and query as the target, the content type,
/// the credential registered with its URL as a sealed field after it, and the body.
#[must_use]
pub fn request(delivery: &Delivery) -> (Request, Vec<SealedField>) {
    let auth = delivery.auth.as_ref();
    let target = url::Url::parse(&delivery.url).map_or_else(
        |_| "/".to_string(),
        |u| {
            let target = match u.query() {
                Some(q) => format!("{}?{q}", u.path()),
                None => u.path().to_string(),
            };
            // Url owns a normalized copy, including the callback's query credential.
            drop(crate::proto::custody::Guard::<String>::new(u.into()));
            target
        },
    );
    let fields = vec![(
        CONTENT_TYPE.0.as_bytes().to_vec(),
        CONTENT_TYPE.1.as_bytes().to_vec(),
    )];
    let sealed = auth
        .map(|auth| {
            (
                fields.len(),
                AUTHORIZATION.as_bytes().to_vec(),
                auth.authorization(&delivery.url),
            )
        })
        .into_iter()
        .collect();
    let request = Request {
        method: b"POST".to_vec(),
        target: target.into_bytes(),
        fields,
        body: delivery.body.clone(),
        timeout_ms: ATTEMPT_TIMEOUT_MS,
    };
    (request, sealed)
}

/// What the host signs for `task_id`'s callback token ([`TOKEN_DOMAIN`], then the id).
#[must_use]
pub fn token_input(task_id: &str) -> Vec<u8> {
    let mut input = TOKEN_DOMAIN.to_vec();
    input.extend_from_slice(task_id.as_bytes());
    input
}

/// The signature bytes a token carries: its first [`TOKEN_MAC_BYTES`], so the token keeps
/// the wire shape (`<task-id>.` and 64 lower-case hex digits).
pub const TOKEN_MAC_BYTES: usize = 32;

/// A signature, as the lower-case hex a token carries it in (its first [`TOKEN_MAC_BYTES`]).
#[must_use]
pub fn hex(signature: &[u8]) -> String {
    busbar_contract::abi::sdk::digest::lower_hex(&signature[..signature.len().min(TOKEN_MAC_BYTES)])
}

/// BUSBAR'S OWN CALLBACK TOKENS: `<task-id>.<hex signature>`, one per task, the signature the
/// host's over [`token_input`]. A capability for that task alone. The instance remembers whose
/// task each minted token names (a task's records are keyed under its caller), so a restart refuses
/// every earlier token (the secret is process-local).
#[derive(Debug, Default)]
pub struct Tokens {
    callers: Keyed<String, String>,
}

impl Tokens {
    /// The token for `caller`'s task `task_id` over the host's `signature` of [`token_input`];
    /// `None` past [`MAX_TOKENS`] or for an empty id or signature.
    #[must_use]
    pub fn mint(&self, caller: &str, task_id: &str, signature: &[u8]) -> Option<String> {
        if task_id.is_empty() || signature.is_empty() {
            return None;
        }
        let held = self.callers.with_all(|m| {
            if m.contains_key(task_id) {
                return true;
            }
            if m.len() >= MAX_TOKENS {
                return false;
            }
            m.insert(task_id.to_string(), caller.to_string());
            true
        });
        held.then(|| format!("{task_id}.{}", hex(signature)))
    }

    /// The task a presented token CLAIMS, its caller, and its signature as presented: `None` for a
    /// token this instance never minted for that task; it holds only once [`verified`] passes.
    #[must_use]
    pub fn claim<'t>(&self, presented: &'t str) -> Option<(String, String, &'t str)> {
        let (task_id, signature) = presented.rsplit_once('.')?;
        if task_id.is_empty() || signature.is_empty() {
            return None;
        }
        let caller = self.callers.with_all(|m| m.get(task_id).cloned())?;
        Some((task_id.to_string(), caller, signature))
    }

    /// The claim an `Authorization` value (`Bearer <token>`, the scheme case-insensitive) makes
    /// ([`Tokens::claim`]).
    #[must_use]
    pub fn claim_of_authorization<'t>(
        &self,
        authorization: &'t str,
    ) -> Option<(String, String, &'t str)> {
        let (scheme, token) = authorization.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case(TOKEN_SCHEME) {
            return None;
        }
        self.claim(token.trim())
    }

    /// Drop `task_id`'s token (its task reached a terminal state).
    pub fn forget(&self, task_id: &str) {
        self.callers.with_all(|m| m.remove(task_id));
    }
}

/// Whether `presented` is the host's `signature` of the claimed task's [`token_input`], compared in
/// constant time.
#[must_use]
pub fn verified(signature: &[u8], presented: &str) -> bool {
    let expected = zeroize::Zeroizing::new(hex(signature));
    busbar_contract::constant_time_eq(expected.as_str(), presented)
}

/// The push-volume bound: a fixed window of
/// [`PUSH_RATE_WINDOW_SECS`], [`PUSH_RATE_LIMIT`] pushes per task in it, judged against the newest
/// window ever seen (a wall clock that steps back cannot reopen a spent budget), every window older
/// than the one judged dropped on each check.
#[derive(Debug, Default)]
pub struct PushLimiter {
    latest: Keyed<(), u64>,
    windows: Keyed<String, Arc<PushWindow>>,
}

#[derive(Debug)]
struct PushWindow {
    start: u64,
    used: AtomicU32,
}

/// One admitted push. Dropping it preserves the charge; only a terminal SHORT refunds it.
#[derive(Debug)]
pub(crate) struct PushCharge(Arc<PushWindow>);

impl PushCharge {
    pub(crate) fn refund(self) {
        self.0
            .used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_sub(1)
            })
            .expect("a linear push charge can be refunded once");
    }
}

impl PushLimiter {
    /// Reserve the existing charge, keeping its exact window alive across a pending callback.
    pub(crate) fn charge(&self, task_id: &str, now: u64) -> Option<PushCharge> {
        let arrived_in = now - (now % PUSH_RATE_WINDOW_SECS);
        let window = self.latest.with_all(|m| {
            let w = arrived_in.max(m.get(&()).copied().unwrap_or(0));
            m.insert((), w);
            w
        });
        self.windows.with_all(|m| {
            let window = self
                .latest
                .with_all(|latest| window.max(latest.get(&()).copied().unwrap_or(0)));
            if m.values().next().is_some_and(|held| held.start < window) {
                m.clear();
            }
            let entry = if let Some(entry) = m.get(task_id) {
                entry
            } else {
                m.entry(task_id.to_string()).or_insert_with(|| {
                    Arc::new(PushWindow {
                        start: window,
                        used: AtomicU32::new(0),
                    })
                })
            };
            entry
                .used
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                    used.checked_add(1).filter(|next| *next <= PUSH_RATE_LIMIT)
                })
                .ok()
                .map(|_| PushCharge(Arc::clone(entry)))
        })
    }
}

#[cfg(test)]
#[path = "tests/push.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "tests/push_wake_custody.rs"]
mod wake_custody_tests;
