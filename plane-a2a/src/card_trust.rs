// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE TRUST SURFACE, PLANE SIDE: what a registered agent's card was last seen to BE, judged
//! against the identity the operator APPROVED, and the two admin answers that render it (`connect`,
//! `approve`).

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

use std::collections::BTreeMap;

use busbar_contract::abi::host::service as svc;
use serde_json::Value;

use crate::a2a::card::{self, CardError};
use crate::a2a::config::{AgentDefCfg, AgentPinCfg, PinMechanism};

/// The well-known card path an agent pinned to an older protocol revision still serves.
pub const WELL_KNOWN_CARD_PATH_LEGACY: &str = "/.well-known/agent.json";

/// The largest card body accepted: a card is a small JSON document. This bounds what is PARSED; the
/// read itself is bounded by the SDK exchange's own reply ceiling
/// (`busbar_contract::abi::sdk::exchange::REPLY_MAX`), which a plane cannot lower, so a far end can
/// still make the exchange buffer up to that ceiling before this check refuses the card.
pub const MAX_CARD_BYTES: usize = 512 * 1024;

/// How long one card fetch may take: ten seconds.
pub const CARD_FETCH_TIMEOUT_MS: u64 = 10 * 1_000;

/// The identity a card verified as. The mechanism is part of the value, so a registration cannot
/// claim one root while carrying another's material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CardPin {
    /// A root: the operator's out-of-band material, and the canonical fingerprint of the card it
    /// signed or served.
    Rooted {
        /// The mechanism.
        mechanism: PinMechanism,
        /// The operator's material, as written.
        key: String,
        /// The canonical card fingerprint.
        fingerprint: String,
    },
    /// No authenticity root: inspectable, never approvable.
    Unpinned,
}

impl CardPin {
    /// The canonical fingerprint this pin is bound to, where it has one.
    #[must_use]
    pub fn fingerprint(&self) -> Option<&str> {
        match self {
            CardPin::Rooted { fingerprint, .. } => Some(fingerprint),
            CardPin::Unpinned => None,
        }
    }

    /// The mechanism's config word.
    #[must_use]
    pub fn mechanism(&self) -> &'static str {
        match self {
            CardPin::Rooted { mechanism, .. } => mechanism.token(),
            CardPin::Unpinned => PinMechanism::Unpinned.token(),
        }
    }
}

/// What a verified card presented: its identity, and its skills by id, each at the digest of its
/// canonical form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardObservation {
    /// The identity.
    pub pin: CardPin,
    /// `skill id -> digest`.
    pub skills: BTreeMap<String, String>,
}

/// The last contact with an agent: the SDK's one shape of a sighting
/// ([`busbar_contract::abi::sdk::trust::Sighting`]), over what a verified card presented.
pub type Sighting = busbar_contract::abi::sdk::trust::Sighting<CardObservation>;

/// The mechanism the OBSERVED identity of `sighting` names, or `unpinned` where nothing was
/// observed: what the endpoint proved, never the operator's own input echoed back.
fn sighted_mechanism(sighting: &Sighting) -> &'static str {
    sighting
        .seen()
        .map_or_else(|| PinMechanism::Unpinned.token(), |o| o.pin.mechanism())
}

/// How many skills the last verified card of `sighting` offered.
fn sighted_skills(sighting: &Sighting) -> usize {
    sighting.seen().map_or(0, |o| o.skills.len())
}

/// The derived trust state: the SDK's one state word of a trust view
/// ([`busbar_contract::abi::sdk::trust::State`]).
pub use busbar_contract::abi::sdk::trust::State;

/// ONE REGISTRATION'S TRUST, as the plane holds it in memory: the last sighting, the
/// re-verification ledger verify-on-call keeps, and the skills of the card `approve` held (also
/// its `card_approval` host record, so a restart keeps them).
/// What the registration is trusted to SERVE is not here: it is the kernel's trust book.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TrustStanding {
    /// The last sighting.
    pub sighting: Sighting,
    /// When verify-on-call last looked.
    pub ledger: Ledger,
    /// The skills (`id -> digest`) of the card the operator approved, held by `approve` for the
    /// trust view's drift lists only: what serves is the
    /// kernel's book, which pins the fingerprint and nothing per skill. `None` = nothing approved.
    pub approved: Option<BTreeMap<String, String>>,
}

/// The re-verification ledger of one registration: when
/// verify-on-call last looked. Drift and its recovery backoff are the kernel's trust book's.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ledger {
    /// The last look, milliseconds on the host's wall clock; `None` = never.
    pub last_checked_ms: Option<u64>,
}

/// A registration's re-verification cadence (`reverify_ttl`), milliseconds. Its
/// `recovery_backoff` is the kernel's trust book's to apply (a declared trust key).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cadence {
    /// The longest a verification is reused before the card is re-fetched; `0` is strict-live.
    pub ttl_ms: u64,
}

impl Cadence {
    /// The cadence `def` spells, its absent key at its declared default. The kernel judged the key
    /// at parse, so a duration that does not read here reads as its default.
    #[must_use]
    pub fn of(def: &AgentDefCfg) -> Self {
        let secs = |text: &str| busbar_contract::duration::parse_duration_secs(text).ok();
        Self {
            ttl_ms: def
                .reverify_ttl
                .as_deref()
                .and_then(secs)
                .or_else(|| secs(crate::a2a::config::DEFAULT_REVERIFY_TTL))
                .unwrap_or(0)
                .saturating_mul(1_000),
        }
    }

    /// Is a look due at `now_ms`? Never looked, a clock that went backwards, and a lapsed `ttl_ms`
    /// are each due.
    #[must_use]
    pub fn due(&self, ledger: &Ledger, now_ms: u64) -> bool {
        ledger
            .last_checked_ms
            .is_none_or(|last| now_ms < last || now_ms - last >= self.ttl_ms)
    }

    /// RECORD one look: stamped on the ledger, and what it `observed` is the sighting now (a failed
    /// contact is recorded as failed, never read as "unchanged"; what it means for serving is the
    /// kernel's verdict, which an unreachable card leaves where it was).
    pub fn settle(&self, observed: Sighting, ledger: &mut Ledger, now_ms: u64) -> Sighting {
        ledger.last_checked_ms = Some(now_ms);
        observed
    }
}

/// THE KERNEL'S VERDICT IN THE ADMISSION'S WORDS: a `trust.serves` answer (`DISTRUST_*`, the one
/// trust vocabulary, also `RefusalIn.trust`) as the state an operator and a refused caller read.
#[must_use]
pub fn verdict_state(distrust: u64) -> State {
    match distrust {
        svc::DISTRUST_NONE => State::Approved,
        svc::DISTRUST_QUARANTINED | svc::DISTRUST_CHANGED => State::Quarantined,
        _ => State::Pending,
    }
}

/// The refusal of a unit whose agent is not serving, at `status`:
#[must_use]
pub fn not_serving(
    addressed: Option<&str>,
    state: State,
    status: u32,
) -> crate::agent_arrival::AgentRefusal {
    match addressed {
        Some(agent) => {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: the refusal names the fronted agent and the state it stands in"
            )]
            let message = format!("fronted agent `{agent}` is not serving ({state:?})");
            crate::agent_arrival::kernel_refusal(status, &message)
        }
        None => crate::agent_arrival::scope_refusal(""),
    }
}

/// The status a unit is refused with when the kernel's trust book does not trust its agent
/// (`untrusted`: never approved, or quarantined).
pub const UNTRUSTED_STATUS: u32 = 403;

/// The two well-known discovery URLs of `endpoint`'s origin, canonical first.
pub fn discovery_urls(endpoint: &str) -> Result<[String; 2], String> {
    let Ok(base) = url::Url::parse(endpoint) else {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: the refusal quotes the card URL that does not parse"
        )]
        let refusal = format!("agent card URL is not a URL: `{}`", endpoint.trim());
        return Err(refusal);
    };
    let at = |path: &str| -> String {
        let mut u = base.clone();
        u.set_path(path);
        u.set_query(None);
        u.set_fragment(None);
        u.into()
    };
    Ok([
        at(crate::WELL_KNOWN_CARD_PATH),
        at(WELL_KNOWN_CARD_PATH_LEGACY),
    ])
}

/// The refusal of a card URL a registration may not be fetched at: a scheme other than `https`,
/// unless the registration's `allow_private` admits plaintext.
#[must_use]
pub fn scheme_refusal(url: &str, allow_private: bool) -> Option<String> {
    let scheme = url.split(':').next().unwrap_or_default();
    if scheme.eq_ignore_ascii_case("https")
        || (scheme.eq_ignore_ascii_case("http") && allow_private)
    {
        return None;
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the refusal quotes the card URL and its scheme, lower-cased"
    )]
    let refusal = format!(
        "agent card URL `{url}` uses scheme `{scheme}`; a card fetched over plaintext can be \
         rewritten in flight. Use https://, or set this registration's `allow_private: true` if \
         the endpoint is a loopback or private one you meant.",
        scheme = scheme.to_ascii_lowercase()
    );
    Some(refusal)
}

/// How many redirects one card fetch follows.
pub const MAX_REDIRECTS: u8 = 3;

/// The next hop of a card fetch that answered `status` at `url`: `Ok(None)` when no redirect
/// is needed (non-3xx status), `Ok(Some(next))` with the resolved redirect target, or `Err`
/// when the redirect limit is exceeded or the `Location` header is missing or unusable.
pub fn next_hop(
    url: &str,
    status: u16,
    location: Option<&str>,
    redirects: u8,
) -> Result<Option<String>, String> {
    if !(300..400).contains(&status) {
        return Ok(None);
    }
    if MAX_REDIRECTS <= redirects {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: the refusal names the redirect limit and the URL still redirecting"
        )]
        let refusal = format!(
            "agent card fetch exceeded {MAX_REDIRECTS} redirect(s), still redirecting at `{url}`"
        );
        return Err(refusal);
    }
    let without = || {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: the refusal names the status and the URL whose Location is unusable"
        )]
        let refusal = format!(
            "agent card fetch got HTTP {status} from `{url}` with no usable Location header"
        );
        refusal
    };
    let location = location
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .ok_or_else(without)?;
    let base = url::Url::parse(url).map_err(|_| without())?;
    base.join(location)
        .map(|next| Some(next.into()))
        .map_err(|_| without())
}

/// The host a card URL names: an IPv6 literal unbracketed and a trailing root dot dropped; `None`
/// for a URL with no host.
#[must_use]
pub fn host_of(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url).ok()?;
    let raw = parsed.host_str()?;
    let host = raw.strip_prefix('[').unwrap_or(raw);
    let host = host.strip_suffix(']').unwrap_or(host);
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the host is named only by a card fetch's refusals"
    )]
    let host = host.strip_suffix('.').unwrap_or(host).to_string();
    Some(host)
}

/// The guard's refusal of a card host by its name (the `DEST_*` verdict the destination judge gave
/// the name alone); `None` for a verdict that admits it.
#[must_use]
pub fn refused_name(url: &str, verdict: u64) -> Option<String> {
    let host = host_of(url).unwrap_or_default();
    let why = match verdict {
        svc::DEST_ALLOWED => return None,
        svc::DEST_SCHEME | svc::DEST_PLAINTEXT => {
            return scheme_refusal(url, false).or_else(|| Some(no_host(url)))
        }
        svc::DEST_NO_HOST => return Some(no_host(url)),
        svc::DEST_METADATA => "a cloud-metadata name",
        svc::DEST_INTERNAL => {
            "a loopback name; set this registration's `allow_private: true` if that is \
             deliberate"
        }
        svc::DEST_OBFUSCATED => {
            "an alternate IPv4 encoding a resolver still expands to an internal address"
        }
        svc::DEST_NO_ADDRESSES => return Some(no_addresses(&host)),
        svc::DEST_UNRESOLVABLE => return Some(unresolvable(&host, "")),
        _ => {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: the refusal of a verdict this build does not know"
            )]
            let refusal =
                "the destination judge refused the agent card fetch with an unrecognized verdict"
                    .to_string();
            return Some(refusal);
        }
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the refusal names the card host and what the judge found it to be"
    )]
    let refusal = format!("SSRF guard refused the agent card fetch: host `{host}` is {why}");
    Some(refusal)
}

/// A card URL with no host.
fn no_host(url: &str) -> String {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the refusal quotes the card URL that names no host"
    )]
    let refusal = format!("agent card URL `{url}` has no host");
    refusal
}

/// The guard's refusal of an address a card host resolved to (a cloud-metadata address and an
/// internal one alike: the sentence says which the knob speaks for).
#[must_use]
pub fn refused_address(url: &str, addr: &str) -> String {
    let host = host_of(url).unwrap_or_default();
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the refusal names the card host and the internal address it resolved to"
    )]
    let refusal = format!(
        "SSRF guard refused the agent card fetch: host `{host}` resolved to the internal address \
         {addr}; set this registration's `allow_private: true` if reaching it is deliberate. A \
         cloud-metadata address is refused whatever that is set to."
    );
    refusal
}

/// `host` as the URL a destination judge reads an address literal by; `None` when `host` is a name,
/// not an address.
#[must_use]
pub fn literal_url(host: &str) -> Option<String> {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: an address literal is read only to word a card fetch's refusal"
    )]
    let literal = match url::Host::parse(host).or_else(|_| url::Host::parse(&format!("[{host}]"))) {
        Ok(url::Host::Ipv4(v4)) => Some(format!("https://{v4}/")),
        Ok(url::Host::Ipv6(v6)) => Some(format!("https://[{v6}]/")),
        _ => None,
    };
    literal
}

/// A card host that resolved to nothing.
#[must_use]
pub fn no_addresses(host: &str) -> String {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the refusal names the card host that resolved to nothing"
    )]
    let refusal = format!(
        "agent card host `{host}` resolved to no addresses at all; there is nothing to connect to \
         and nothing to have judged"
    );
    refusal
}

/// A card host that did not resolve, naming the resolver's `reason` (none named when the judge gave
/// none).
#[must_use]
pub fn unresolvable(host: &str, reason: &str) -> String {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the refusal names the card host that did not resolve, and why"
    )]
    let refusal = if reason.is_empty() {
        format!("agent card host `{host}` did not resolve")
    } else {
        format!("agent card host `{host}` did not resolve: {reason}")
    };
    refusal
}

/// The guard's refusal of a card hop, from the destination judge's `verdict` and what it named as
/// deciding it (`detail`: the refused address, or the resolver's reason): an address refusal — a
/// literal host's, or one the name resolved to, cloud-metadata or internal alike — names the
/// address; a failed resolution names the resolver's reason; any other refusal is the name's.
#[must_use]
pub fn refused_judgement(url: &str, verdict: u64, detail: Option<&str>) -> String {
    let host = host_of(url).unwrap_or_default();
    let address = match verdict {
        svc::DEST_INTERNAL | svc::DEST_METADATA => {
            detail.or_else(|| literal_url(&host).map(|_| host.as_str()))
        }
        svc::DEST_UNRESOLVABLE => return unresolvable(&host, detail.unwrap_or_default()),
        _ => None,
    };
    match address {
        Some(addr) => refused_address(url, addr),
        None => refused_name(url, verdict).unwrap_or_else(|| {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: the refusal of a judgement that gave no reason"
            )]
            let refusal = "the destination judge supplied no refusal reason for the agent card \
                           fetch"
                .to_string();
            refusal
        }),
    }
}

/// The words the HTTP client gives a hop whose deadline passed.
pub const HOP_DEADLINE_CAUSE: &str = "governed egress hop exceeded its deadline";

/// The connection's failure in words: what the card fetch prints after "failed: ", the HTTP
/// client's error with its cause chain flattened.
#[must_use]
pub fn transport_err(cause: u64, failure: &busbar_contract::abi::sdk::conn::ConnFailure) -> String {
    use busbar_contract::abi::host::conn::connector::{
        CAUSE_CONNECT, CAUSE_DEADLINE, CAUSE_EXCHANGE, CAUSE_FRAMER, CAUSE_SECURITY,
    };
    #[expect(
        clippy::disallowed_methods,
        reason = "error: a failed card fetch words the connection's failure"
    )]
    let words = match cause {
        CAUSE_CONNECT => format!("client error (Connect): tcp connect error: {failure}"),
        CAUSE_SECURITY => format!("client error (Connect): {failure}"),
        CAUSE_EXCHANGE => format!("client error (SendRequest): connection error: {failure}"),
        CAUSE_FRAMER => format!("client error (SendRequest): {failure}"),
        CAUSE_DEADLINE => HOP_DEADLINE_CAUSE.to_string(),
        _ => failure.to_string(),
    };
    words
}

/// THE CARD one fetch of `url` answered: `answer` is the far end's status and body, or why the
/// connection failed.
pub fn read_card(url: &str, answer: Result<(u16, &[u8]), String>) -> Result<Value, String> {
    let refused = |why: &dyn std::fmt::Display| {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: the refusal names the card URL and why its fetch is refused"
        )]
        let refusal = format!("agent card fetch of `{url}` {why}");
        refusal
    };
    let (status, body) = match answer {
        Ok(answered) => answered,
        Err(e) => return Err(refused(&format_args!("failed: {e}"))),
    };
    if !(200..300).contains(&status) {
        return Err(refused(&format_args!("returned HTTP {status}")));
    }
    if body.len() > MAX_CARD_BYTES {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: the refusal names the card URL and its size over the limit"
        )]
        let refusal = format!(
            "agent card at `{url}` is {} bytes, over the fixed card limit",
            body.len()
        );
        return Err(refusal);
    }
    let not_a_card = |err: &dyn std::fmt::Display| {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: the refusal names the document that is not an agent card, and why"
        )]
        let refusal = format!("the document at `{url}` is not an agent card: {err}");
        refusal
    };
    let document: crate::request_json::RequestJson =
        crate::request_json::from_slice(body).map_err(|e| not_a_card(&e))?;
    if !document.is_object() {
        return Err(not_a_card(&"the document is not a JSON object"));
    }
    Ok(document.into_value())
}

/// What the hop that served a card observed, as the connector's facts say (`peer_key_pin` off the
/// accepted handshake, `client_identity_offered`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Handshake {
    /// The far end's key pin; `None` = the hop carried no certificate.
    pub peer_key_pin: Option<String>,
    /// Whether busbar presented its client identity in that handshake.
    pub client_identity_offered: bool,
}

/// The transport-layer root, checked. Returns the OBSERVED value, never the configured one: the pin
/// recorded is a fact about the connection.
fn transport_pin(
    mechanism: &str,
    expected: &str,
    observed: Option<&str>,
) -> Result<String, String> {
    let observed = observed
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| not_observed(mechanism))?;
    if observed != expected {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: the refusal names the key the endpoint served and the one pinned"
        )]
        let refusal = format!(
            "`pin.mechanism: {mechanism}`: the card endpoint served a certificate whose \
             subject-public-key-info is `{observed}`, and the operator pinned `{expected}`. The \
             endpoint answered and it is not the endpoint the operator supplied a root for."
        );
        return Err(refusal);
    }
    Ok(observed.to_string())
}

/// A transport-pinned fetch that observed no certificate.
fn not_observed(mechanism: &str) -> String {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the refusal names the mechanism whose certificate was not observed"
    )]
    let refusal = format!(
        "`pin.mechanism: {mechanism}` binds the CARD ENDPOINT's certificate, and this fetch \
         observed none — the hop was plaintext, or the peer's certificate yielded no \
         subject-public-key-info. Refused rather than recorded as satisfied: a fetch that \
         succeeded is not a transport binding that was checked."
    );
    refusal
}

/// `mtls` over a hop that presented no client certificate of busbar's.
const MUTUAL_TLS_NOT_PRESENTED: &str = "`pin.mechanism: mtls` requires busbar to present a client \
     certificate, and the hop that served this card carried none, so it arrived over a connection \
     authenticated in one direction only. The peer half is checked exactly as `cert_spki`'s is; \
     refused because an operator who chose `mtls` over `cert_spki` chose it for the mutual half. \
     Name the certificate with this registration's `client_identity.cert:` and \
     `client_identity.key:`, or use `cert_spki` for a one-way binding.";

/// THE REFUSAL A FAILED CARD FETCH OF A TRANSPORT-PINNED REGISTRATION READS AS, where the hop says
/// why: the connector refused a far end serving another key than the pinned one (`hop` names the
/// key it served), or refused a plaintext card URL (`url`), which has no certificate to observe
/// (its not-observed refusal).
#[must_use]
pub fn hop_refusal(pin: &AgentPinCfg, hop: &Handshake, url: &str) -> Option<String> {
    if !matches!(
        pin.mechanism,
        PinMechanism::CertKeyPin | PinMechanism::MutualTls
    ) {
        return None;
    }
    let expected = pin
        .key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())?;
    let mechanism = pin.mechanism.token();
    match hop.peer_key_pin.as_deref() {
        Some(observed) => transport_pin(mechanism, expected, Some(observed)).err(),
        None if url
            .trim_start()
            .get(..5)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("http:")) =>
        {
            Some(not_observed(mechanism))
        }
        None => None,
    }
}

/// What the kernel's `trust.verify` is handed for a signed card: the detached payload (the
/// canonical card minus its `signatures`) and the signatures as written (empty = none).
pub fn signed_parts(card: &Value) -> Result<(Vec<u8>, Vec<u8>), String> {
    let payload = match card::signing_payload(card) {
        Ok(payload) => payload,
        Err(e) => {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: the refusal words why the card has no signing payload"
            )]
            let refusal = e.to_string();
            return Err(refusal);
        }
    };
    let signatures = card
        .get("signatures")
        .map(|s| serde_json::to_vec(s).unwrap_or_default())
        .unwrap_or_default();
    Ok((payload.into_bytes(), signatures))
}

/// The kernel's `SIGNED_*` verdict on `card`, in this plane's words: `None` when it verified;
/// `named` is the algorithm or critical member it refused.
#[must_use]
pub fn jws_refusal(verdict: u64, named: &str, card: &Value) -> Option<String> {
    if verdict == svc::SIGNED_VERIFIED {
        return None;
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the refusal words the kernel's verdict on the card's signatures"
    )]
    let refusal = match verdict {
        svc::SIGNED_MALFORMED_ROOT => {
            "the pinned issuer key is not an Ed25519 SubjectPublicKeyInfo".to_string()
        }
        svc::SIGNED_TOO_MANY => format!(
            "the agent card carries {} signatures, more than any legitimate card needs",
            card.get("signatures")
                .and_then(Value::as_array)
                .map_or(0, Vec::len)
        ),
        svc::SIGNED_MALFORMED_HEADER => {
            "a signature's protected header is not a base64url JSON object".to_string()
        }
        svc::SIGNED_ALGORITHM => format!(
            "signature algorithm `{named}` is refused: the pinned key selects the algorithm, and a \
             header that disagrees with it is not honored"
        ),
        svc::SIGNED_CRITICAL => {
            format!("a signature marks `{named}` critical and this verifier does not implement it")
        }
        svc::SIGNED_MALFORMED_SIGNATURE => "a signature is not 64 bytes of base64url".to_string(),
        svc::SIGNED_NOT_BY_ROOT => {
            "the agent card is signed, but not by the pinned issuer key".to_string()
        }
        _ => "the agent card carries no signature".to_string(),
    };
    Some(refusal)
}

/// VERIFY one fetched card against the registration's declared pin. `signed` is the kernel's
/// verdict on the card's signatures (`trust.verify`), asked only for a signed root: `Ok` when they
/// verified, else the refusal in this plane's words.
pub fn verify_card(
    pin: &AgentPinCfg,
    card: &Value,
    hop: &Handshake,
    signed: impl FnOnce() -> Result<(), String>,
) -> Result<CardObservation, String> {
    if let Err(invalid) = crate::a2a::agent_card::validate(card) {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: the refusal words why the card is not a valid agent card"
        )]
        let refusal = invalid.to_string();
        return Err(refusal);
    }
    let key = pin.key.as_deref().map(str::trim).filter(|k| !k.is_empty());
    let mechanism = pin.mechanism;
    let fingerprint = |card: &Value| match card::fingerprint(card) {
        Ok(fingerprint) => Ok(fingerprint),
        Err(e) => {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: the refusal words why the card has no canonical fingerprint"
            )]
            let refusal = e.to_string();
            Err(refusal)
        }
    };
    let pin = match (mechanism, key) {
        (PinMechanism::JwsIssuerKey, None) => {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: the refusal of a signed root that carries no key"
            )]
            let refusal = "`pin.mechanism: jws_issuer_key` carries no `pin.key:`; a registration \
                           that claims a signed root and has nothing to verify with has no root"
                .to_string();
            return Err(refusal);
        }
        (PinMechanism::JwsIssuerKey, Some(key)) => {
            signed()?;
            CardPin::Rooted {
                mechanism,
                key: key.to_string(),
                fingerprint: fingerprint(card)?,
            }
        }
        (PinMechanism::CertKeyPin | PinMechanism::MutualTls, None) => {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: the refusal names the transport mechanism that carries no key"
            )]
            let refusal = format!(
                "`pin.mechanism: {}` carries no `pin.key:`; it binds the card endpoint's \
                 certificate and there is no SubjectPublicKeyInfo hash to bind it to",
                mechanism.token()
            );
            return Err(refusal);
        }
        (PinMechanism::CertKeyPin | PinMechanism::MutualTls, Some(expected)) => {
            let key = transport_pin(mechanism.token(), expected, hop.peer_key_pin.as_deref())?;
            if mechanism == PinMechanism::MutualTls && !hop.client_identity_offered {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "error: the refusal of an mtls hop that presented no client certificate"
                )]
                let refusal = MUTUAL_TLS_NOT_PRESENTED.to_string();
                return Err(refusal);
            }
            CardPin::Rooted {
                mechanism,
                key,
                fingerprint: fingerprint(card)?,
            }
        }
        (PinMechanism::Unpinned, Some(_)) => {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: the refusal of an unpinned registration that carries a key"
            )]
            let refusal =
                "`pin.mechanism: unpinned` carries `pin.key:`. `unpinned` means there is \
                           no authenticity root; key material that is never verified against \
                           reads to an operator as protection that does not exist"
                    .to_string();
            return Err(refusal);
        }
        (PinMechanism::Unpinned, None) => CardPin::Unpinned,
    };
    let skills = match card::skill_digests(card) {
        Ok(skills) => skills,
        Err(e) => {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: the refusal words why the card's skills have no digests"
            )]
            let refusal = e.to_string();
            return Err(refusal);
        }
    };
    Ok(CardObservation { pin, skills })
}

/// The trust view of one registered agent: what both verbs answer with. Its `state` is the kernel's verdict on the agent's trust key (or the plane's own
/// `error`), and `pin_changed` says the kernel quarantined a moved card. The per-skill queue
/// (`added`, `changed`, `removed`) is the drift: the sighted card's skills against the skills of
/// the card the operator approved, which the plane holds for this view only
/// ([`TrustStanding::approved`]).
#[derive(serde::Serialize)]
struct AgentTrustView<'a> {
    name: &'a str,
    state: &'static str,
    pin_mechanism: &'static str,
    fingerprint: Option<&'a str>,
    pin_changed: bool,
    added: Vec<String>,
    changed: Vec<String>,
    removed: Vec<String>,
    observed_skills: usize,
    failure: Option<&'a str>,
}

/// The drift queue of one sighting against what was approved: each sighted skill nobody approved is
/// `added`, each approved at another digest `changed` (both in skill-id order), then each approved
/// skill the card no longer offers `removed`.
fn skill_drift(
    approved: Option<&BTreeMap<String, String>>,
    sighting: &Sighting,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let (mut added, mut changed, mut removed) = (Vec::new(), Vec::new(), Vec::new());
    let Some(seen) = sighting.seen() else {
        return (added, changed, removed);
    };
    let none = BTreeMap::new();
    let approved = approved.unwrap_or(&none);
    for (id, digest) in &seen.skills {
        match approved.get(id) {
            Some(at) if at == digest => {}
            Some(_) => changed.push(id.clone()),
            None => added.push(id.clone()),
        }
    }
    for id in approved.keys() {
        if !seen.skills.contains_key(id) {
            removed.push(id.clone());
        }
    }
    (added, changed, removed)
}

/// The view, `state` being the state the verb answers and `distrust` the kernel's own verdict (a
/// `trust.serves` answer): a key the kernel holds no approval for (`pending`) has approved nothing,
/// whatever skills the plane last held for it, and `pin_changed` is the kernel's own word that the
/// card moved (`DISTRUST_CHANGED`), whatever the latest look did.
fn agent_view(
    name: &str,
    state: State,
    distrust: u64,
    sighting: &Sighting,
    approved: Option<&BTreeMap<String, String>>,
) -> String {
    let kernel = verdict_state(distrust);
    let state = if sighting.failure().is_some() {
        State::Error
    } else {
        state
    };
    let approved = approved.filter(|_| kernel != State::Pending);
    let (added, changed, removed) = skill_drift(approved, sighting);
    #[expect(
        clippy::disallowed_methods,
        reason = "config: the operator's connect and approve verbs answer with the trust view"
    )]
    let view = serde_json::to_string(&AgentTrustView {
        name,
        state: state.word(),
        pin_mechanism: sighted_mechanism(sighting),
        fingerprint: sighting.seen().and_then(|o| o.pin.fingerprint()),
        pin_changed: distrust == svc::DISTRUST_CHANGED,
        added,
        changed,
        removed,
        observed_skills: sighted_skills(sighting),
        failure: sighting.failure(),
    })
    .unwrap_or_default();
    view
}

/// `connect`'s answer: a PREVIEW of what the card presented (`sighting`, which this look sighted on
/// the kernel's trust book) under the state the agent's key stands in (`state`), its drift against
/// the skills the operator approved (`approved`).
#[must_use]
pub fn connect_view(
    name: &str,
    distrust: u64,
    sighting: &Sighting,
    approved: Option<&BTreeMap<String, String>>,
) -> String {
    let shown = match verdict_state(distrust) {
        State::Approved => State::Pending,
        other => other,
    };
    agent_view(name, shown, distrust, sighting, approved)
}

/// `approve`'s answer: the registration as it now stands on the kernel's trust book (`state`), its
/// fingerprint the one approved, its drift against the skills now approved (`approved`).
#[must_use]
pub fn registration_view(
    name: &str,
    distrust: u64,
    sighting: &Sighting,
    approved: Option<&BTreeMap<String, String>>,
) -> String {
    agent_view(name, verdict_state(distrust), distrust, sighting, approved)
}

/// DOES WHAT THE ENDPOINT SERVES NOW AGREE WITH WHAT THE OPERATOR SAYS THEY APPROVED? Every arm is
/// a refusal but the one where the observed fingerprint is the one `claimed` names.
pub fn agrees(sighting: &Sighting, claimed: &str) -> Result<(), String> {
    if claimed.is_empty() {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: the refusal of an approval that names no fingerprint"
        )]
        let refusal = "`fingerprint` must name the canonical card fingerprint `connect` reported. \
                       An approval with nothing to compare is trust-on-first-use with a button on \
                       it."
        .to_string();
        return Err(refusal);
    }
    if let Some(reason) = sighting.failure() {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: the refusal names why the card could not be authenticated"
        )]
        let refusal = format!(
            "the agent's card could not be authenticated, so there is nothing to approve: {reason}"
        );
        return Err(refusal);
    }
    match sighting.seen().and_then(|o| o.pin.fingerprint()) {
        Some(observed) if observed == claimed => Ok(()),
        None => {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: the refusal of an approval of a card with no authenticity root"
            )]
            let refusal = "this registration has no authenticity root (`pin.mechanism: \
                           unpinned`), so the card it serves has no fingerprint to approve. \
                           Supply an issuer key or a certificate SPKI out of band and name it in \
                           `pin:`."
                .to_string();
            Err(refusal)
        }
        Some(observed) => {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: the refusal names the fingerprint served and the one approved"
            )]
            let refusal = format!(
                "the endpoint is serving fingerprint `{observed}` and the approval names \
                 `{claimed}`. The card moved between the preview and the approval, or the \
                 approval is for a different agent; re-run `connect` and read the new \
                 fingerprint before approving."
            );
            Err(refusal)
        }
    }
}

/// The `approve` body, `{"fingerprint": "…"}`: a JSON media type first, then the one field and no other. The fingerprint, or the refusal.
pub fn approve_body(content_type: Option<&str>, body: &[u8]) -> Result<String, String> {
    let refused = |e: &dyn std::fmt::Display| {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: the refusal of an approve body, naming what was wrong with it"
        )]
        let refusal = format!(
            "the approve body must be `{{\"fingerprint\": \"…\"}}` naming the fingerprint \
             `connect` reported: {e}"
        );
        refusal
    };
    if !content_type.is_some_and(is_json_media_type) {
        return Err(refused(
            &"Expected request with `Content-Type: application/json`",
        ));
    }
    let mut inside = None;
    let mut reader = serde_json::Deserializer::from_slice(body);
    let fingerprint =
        serde::de::DeserializeSeed::deserialize(ApproveSeed(&mut inside), &mut reader)
            .and_then(|fp| reader.end().map(|()| fp));
    fingerprint.map_err(|e| {
        let (seg, sep) = inside.map_or(("", ""), |seg| (seg, ": "));
        match e.classify() {
            serde_json::error::Category::Data => refused(&format_args!(
                "Failed to deserialize the JSON body into the target type: {seg}{sep}{e}"
            )),
            _ => refused(&format_args!(
                "Failed to parse the request body as JSON: {seg}{sep}{e}"
            )),
        }
    })
}

/// `application/json`, or any `application/*+json`, parameters aside.
fn is_json_media_type(value: &str) -> bool {
    let essence = value.split(';').next().unwrap_or_default().trim();
    let Some((kind, sub)) = essence.split_once('/') else {
        return false;
    };
    kind.eq_ignore_ascii_case("application")
        && (sub.eq_ignore_ascii_case("json")
            || sub
                .len()
                .checked_sub(5)
                .and_then(|at| sub.as_bytes().get(at..))
                .is_some_and(|tail| tail.eq_ignore_ascii_case(b"+json")))
}

/// The one field of the `approve` body, read with the path the reader was at when it failed
/// recorded in `.0` (the field's name, or `[0]` for the array spelling).
struct ApproveSeed<'a>(&'a mut Option<&'static str>);

impl<'de> serde::de::DeserializeSeed<'de> for ApproveSeed<'_> {
    type Value = String;

    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<String, D::Error> {
        d.deserialize_struct("ApproveReq", &["fingerprint"], self)
    }
}

impl<'de> serde::de::Visitor<'de> for ApproveSeed<'_> {
    type Value = String;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("struct ApproveReq")
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<String, A::Error> {
        *self.0 = Some("[0]");
        let fingerprint = seq.next_element::<String>()?;
        *self.0 = None;
        fingerprint
            .ok_or_else(|| serde::de::Error::invalid_length(0, &"struct ApproveReq with 1 element"))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<String, A::Error> {
        let mut fingerprint = None;
        while let Some(key) = map.next_key::<String>()? {
            if key != "fingerprint" {
                return Err(serde::de::Error::unknown_field(&key, &["fingerprint"]));
            }
            if fingerprint.is_some() {
                return Err(serde::de::Error::duplicate_field("fingerprint"));
            }
            *self.0 = Some("fingerprint");
            fingerprint = Some(map.next_value::<String>()?);
            *self.0 = None;
        }
        fingerprint.ok_or_else(|| serde::de::Error::missing_field("fingerprint"))
    }
}

#[cfg(test)]
#[path = "tests/card_trust_tests.rs"]
mod tests;
