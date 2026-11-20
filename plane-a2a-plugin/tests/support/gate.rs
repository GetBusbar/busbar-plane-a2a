// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The trust gate as core and the agent play it (docs/tool-and-agent-trust.md "Verify-on-call", "Fail-closed";
//! docs/a2a.md "Re-verification is on the call"). Before any call the plane states
//! `TRUST(TRUST_SERVES, check 1, agent, card with an empty digest)` and FORWARDs only on `DISTRUST_NONE`; a
//! registration with `reverify_ttl: 0s` (the support `CANONICAL`) is due a look on every call, so exchange 0 is
//! `GET <base>/.well-known/agent-card.json`, the card is sighted, the book is asked again (check 3), and only then
//! does the call go out, on its own exchange. Included (by path) only by the test binaries that drive a call
//! through the gate, so no binary carries it unused. No plane source is touched: this is the fake core's table
//! (`Book`) and the far end's ledger (`FarEnd`), and the macros that walk the gate step by step.

use busbar_plugin_abi::plane::{self, tag, TrustAns};
use busbar_plugin_abi::records::{tag as generic, Reply, U32Rec, Writer};
use busbar_plugin_test::PlaneOut;

/// The exchange the call goes out on once a look took exchange 0.
pub const CALL_EXCHANGE: u32 = 1;
/// The `check` of the gate before any FORWARD.
pub const GATE: u32 = 1;
/// The `check` of the book's word on the card a look just sighted.
pub const RESIGHT: u32 = 3;
/// The path an agent's card is read at, below the agent's base.
pub const CARD_PATH: &str = "/.well-known/agent-card.json";
/// The signed card the far end serves (the plane states it; judging a signature is core's).
pub const CARD: &[u8] =
    br#"{"name":"Vendor","version":"1.0","signatures":[{"protected":"e30","signature":"c2ln"}]}"#;

/// What core's trust book says of the agent's card: its table, one row per test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Book {
    /// Approved and unchanged: `DISTRUST_NONE`.
    Approved,
    /// Sighted or never approved: `DISTRUST_NOT_APPROVED`.
    Pending,
    /// Drifted from its approval and quarantined: `DISTRUST_QUARANTINED`.
    Quarantined,
}

impl Book {
    /// Every row of the table.
    pub const ALL: [Book; 3] = [Book::Approved, Book::Pending, Book::Quarantined];

    /// The `TRUST_ANS` verdict for a card the book holds in this state.
    pub const fn verdict(self) -> u32 {
        match self {
            Book::Approved => plane::DISTRUST_NONE,
            Book::Pending => plane::DISTRUST_NOT_APPROVED,
            Book::Quarantined => plane::DISTRUST_QUARANTINED,
        }
    }

    /// The state a refused caller reads (docs/a2a.md: an agent leaves service through its trust state).
    pub const fn state(self) -> &'static str {
        match self {
            Book::Approved => "serving",
            Book::Pending => "pending",
            Book::Quarantined => "quarantined",
        }
    }

    /// The rows that are not served.
    pub fn refused() -> impl Iterator<Item = Book> {
        Book::ALL.into_iter().filter(|book| *book != Book::Approved)
    }
}

/// Core's `TRUST_ANS` under `check` with `verdict`, as one `piece(FROM_CORE, P_TRUST)` answer.
pub fn trust_answer(check: u32, verdict: u32) -> Reply {
    let mut answer = Reply::new();
    answer
        .put_pod_tail(tag::TRUST_ANS, &TrustAns { check, verdict }, &[])
        .expect("trust answer");
    answer
}

/// An upstream head: status and content type.
pub fn head(status: u32, content_type: &str) -> Reply {
    let mut answer = Reply::new();
    answer
        .put_pod(
            generic::H_STATUS,
            &U32Rec {
                value: status,
                _r: 0,
            },
        )
        .expect("status");
    answer
        .put_pair(generic::PAIR, "content-type", content_type.as_bytes())
        .expect("content type");
    answer
}

/// One TRUST intent as the plane states it: check, op, party, and the item with its digest.
pub type Ask = (u32, u32, String, Option<(String, Option<[u8; 32]>)>);

/// The `TRUST(TRUST_SERVES)` for `vendor`'s card at its last sighting (an empty digest) under `check`.
pub fn ask(check: u32) -> Ask {
    (
        check,
        plane::TRUST_SERVES,
        "vendor".to_owned(),
        Some(("card".to_owned(), None)),
    )
}

/// One request the far end received.
#[derive(Default)]
pub struct Exchange {
    pub number: u32,
    pub method: Option<String>,
    pub path: Option<String>,
    pub headers: Vec<(String, Vec<u8>)>,
    pub body: Option<Vec<u8>>,
}

/// The far end's ledger: every request it received (counted, in order) and everything else the plane said while
/// the gate and the look ran. An effect the gate has no business with fails loudly.
#[derive(Default)]
pub struct FarEnd {
    pub exchanges: Vec<Exchange>,
    pub asks: Vec<Ask>,
    pub sights: Vec<(String, Option<[u8; 32]>)>,
    pub attempts: Vec<(u32, u32, u64, String)>,
    pub statuses: Vec<u16>,
    pub body: Vec<u8>,
    pub ends: usize,
    pub audits: Vec<(u32, String, String)>,
}

impl FarEnd {
    fn current(&mut self) -> &mut Exchange {
        if self.exchanges.is_empty() {
            self.exchanges.push(Exchange::default());
        }
        self.exchanges.last_mut().expect("an exchange")
    }

    pub fn take(&mut self, item: PlaneOut<'_>) {
        match item {
            PlaneOut::UpNew { exchange, .. } => self.exchanges.push(Exchange {
                number: exchange,
                ..Exchange::default()
            }),
            PlaneOut::UpMethod(method) => self.current().method = Some(method.to_owned()),
            PlaneOut::UpPath(path) => self.current().path = Some(path.to_owned()),
            PlaneOut::UpBody(bytes) => self.current().body = Some(bytes.to_vec()),
            PlaneOut::Header(name, value) if self.statuses.is_empty() => {
                self.current().headers.push((name.to_owned(), value.to_vec()));
            }
            PlaneOut::Header(name, value) => {
                assert_eq!(name, "content-type");
                assert_eq!(value, b"application/json");
            }
            PlaneOut::Trust {
                check,
                op,
                party,
                item,
            } => self.asks.push((
                check,
                op,
                party.to_owned(),
                item.map(|(name, digest)| (name.to_owned(), digest)),
            )),
            PlaneOut::Sight { party, catalog, .. } => {
                self.sights.push((party.to_owned(), catalog));
            }
            PlaneOut::Attempt {
                verdict,
                class,
                retry_after_s,
                reason,
            } => self
                .attempts
                .push((verdict, class, retry_after_s, reason.to_owned())),
            PlaneOut::Respond { status } => self.statuses.push(status),
            PlaneOut::Body(bytes) => self.body.extend_from_slice(bytes),
            PlaneOut::End => self.ends += 1,
            PlaneOut::Audit {
                verdict,
                action,
                resource,
            } => self
                .audits
                .push((verdict, action.to_owned(), resource.to_owned())),
            _ => panic!("unexpected plane effect while the gate and the look ran"),
        }
    }

    /// The call as it went out after the look.
    pub fn call(&self) -> &Exchange {
        assert_eq!(self.exchanges.len(), 2, "the card look, then the call");
        let call = &self.exchanges[1];
        assert_eq!(call.number, CALL_EXCHANGE, "the call has its own exchange");
        call
    }

    /// The caller was refused and nothing was relayed for the call: the refusal names `state` and no
    /// fingerprint, the audit row says rejected, and the far end saw exactly `exchanges` requests (the
    /// card look at most, never the call).
    pub fn assert_refused(&self, state: &str, exchanges: usize) {
        assert_eq!(self.statuses, [403], "the caller is refused");
        assert_eq!(self.ends, 1, "the refusal is the whole answer");
        let body: serde_json::Value =
            serde_json::from_slice(&self.body).expect("the refusal is JSON");
        let text = body["error"]["message"].as_str().expect("a message");
        assert!(
            text.contains(&format!("fronted agent `vendor` is not serving ({state})")),
            "{text}"
        );
        assert!(!text.contains("sha256"), "no fingerprint: {text}");
        assert_eq!(
            self.audits,
            [(
                plane::AUDIT_REJECTED,
                "agent.call".to_owned(),
                "vendor".to_owned()
            )]
        );
        assert!(self.attempts.is_empty(), "a refusal states no attempt");
        assert_eq!(
            self.exchanges.len(),
            exchanges,
            "the far end received {exchanges} request(s), none of them the call"
        );
        assert!(
            self.exchanges
                .iter()
                .all(|exchange| exchange.number != CALL_EXCHANGE),
            "no call exchange was opened"
        );
    }
}

/// Core's word at the gate (check 1) for `$book`: the answer goes to `$sink`.
macro_rules! gate {
    ($port:expr, $session:expr, $book:expr, $sink:expr) => {{
        $port
            .piece(
                &mut $session,
                busbar_plugin_abi::plane::FROM_CORE,
                0,
                busbar_plugin_abi::plane::P_TRUST,
                $crate::gate::trust_answer($crate::gate::GATE, $crate::gate::Book::verdict($book))
                    .as_bytes(),
                $sink,
            )
            .expect("the book's word on the gate");
    }};
}

/// Exchange 0 as the far end sees it, with the card it serves: core dials `vendor` at `$base` and the plane asks
/// for the card; the far end answers `$status` with `$card`; every effect lands in `$far`. When the plane sights
/// the card and asks the book again (check 3), core answers for `$book`.
macro_rules! look_with {
    ($port:expr, $session:expr, $base:expr, $book:expr, $far:expr, $status:expr, $card:expr) => {{
        let (far, base, card): (&mut $crate::gate::FarEnd, &str, &[u8]) = (&mut $far, $base, $card);
        $port
            .upstream(
                &mut $session,
                &busbar_plugin_test::TargetIn {
                    attempt: 0,
                    flags: 0,
                    dialect: "a2a",
                    model: "",
                    base_path: base,
                    upstream: "vendor",
                    provider: "",
                    params: &[],
                    admission: &[],
                },
                &mut |item| far.take(item),
            )
            .expect("the card look");
        assert_eq!(far.exchanges.len(), 1, "exchange 0 is the card look");
        let look = &far.exchanges[0];
        assert_eq!(look.number, 0);
        assert_eq!(look.method.as_deref(), Some("GET"));
        assert_eq!(
            look.path.as_deref(),
            Some(format!("{}{}", base.trim_end_matches('/'), $crate::gate::CARD_PATH).as_str())
        );
        assert_eq!(
            look.headers,
            [("accept".to_owned(), b"application/json".to_vec())],
            "the look carries no caller credential, version or extension"
        );
        assert_eq!(look.body.as_deref(), Some(&[][..]));
        $port
            .piece(
                &mut $session,
                busbar_plugin_abi::plane::FROM_UPSTREAM,
                0,
                busbar_plugin_abi::plane::P_HEAD,
                $crate::gate::head($status, "application/json").as_bytes(),
                &mut |item| far.take(item),
            )
            .expect("the card's head");
        $port
            .piece(
                &mut $session,
                busbar_plugin_abi::plane::FROM_UPSTREAM,
                0,
                busbar_plugin_abi::plane::P_BODY | busbar_plugin_abi::plane::P_END,
                card,
                &mut |item| far.take(item),
            )
            .expect("the card's body");
        if !far.asks.is_empty() {
            let digest = <[u8; 32]>::try_from(
                ring::digest::digest(&ring::digest::SHA256, card).as_ref(),
            )
            .expect("a SHA-256 digest");
            assert_eq!(far.sights, [("vendor".to_owned(), Some(digest))]);
            assert_eq!(far.asks, [$crate::gate::ask($crate::gate::RESIGHT)]);
            far.asks.clear();
            $port
                .piece(
                    &mut $session,
                    busbar_plugin_abi::plane::FROM_CORE,
                    0,
                    busbar_plugin_abi::plane::P_TRUST,
                    $crate::gate::trust_answer(
                        $crate::gate::RESIGHT,
                        $crate::gate::Book::verdict($book),
                    )
                    .as_bytes(),
                    &mut |item| far.take(item),
                )
                .expect("the book's word on the sighted card");
        }
    }};
}

/// The agent serves its good signed card, 200.
macro_rules! look {
    ($port:expr, $session:expr, $base:expr, $book:expr, $far:expr) => {
        look_with!(
            $port,
            $session,
            $base,
            $book,
            $far,
            200,
            $crate::gate::CARD
        )
    };
}
