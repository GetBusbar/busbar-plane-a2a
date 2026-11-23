// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The per-agent endpoint (docs/a2a.md "The three bindings, and what is mounted"): `POST /a2a/agents/{agent_id}`,
//! and its `/` spelling, is the JSON-RPC binding addressed to one agent; `GET /a2a/agents/{agent_id}` and
//! `GET /a2a/agents/{agent_id}/.well-known/agent-card.json` are that agent's card. Core picks the route a request
//! is on from the routes the plane declares, the most specific match first (CG-62); the plane then reads the
//! request by that route. Both halves are driven here: the table as `describe` declares it, and the plane's
//! answer on the route core picks from it. Never an HTTP+JSON row's "no such method".

#[path = "support/observed.rs"]
mod observed;
mod support;

use busbar_plugin_abi::plane::{self, tag};
use busbar_plugin_test::suites::harness::Harness;
use busbar_plugin_test::FakeNeeds;
use observed::Observed;
use support::{harness, request, CANONICAL};

/// Two registrations, so no request reaches an agent by the one-registration fallback: the path must name it.
const TWO: &[u8] = br#"{"format":2,"public_url":null,"agents":{"billing":{"pin":"cert_spki","reverify_ttl":"0s"},"travel":{"pin":"cert_spki","reverify_ttl":"0s"}}}"#;

/// Core's method bits (`busbar_contract::route::METHOD_GET`, `METHOD_POST`), the encoding `RouteRec.methods` keeps.
const GET: u32 = 1;
const POST: u32 = 1 << 2;

/// A v1.0 `SendMessage` that continues no task.
const SEND: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"post entry 42"}]}}}"#;

/// One data route as `describe` declares it (D_ROUTE: `RouteRec { route, methods, flags, auth }`, then the pattern).
struct Declared {
    route: u32,
    methods: u32,
    pattern: String,
}

/// The plane's data routes (its admin verbs are mounted under the admin listener, not here).
fn declared() -> Vec<Declared> {
    let harness =
        Harness::admit_linked(&busbar_plane_agents::PLUGIN, FakeNeeds::new()).expect("admitted");
    let described = harness
        .registry()
        .described(harness.identity())
        .expect("describe");
    described
        .items
        .iter()
        .filter(|(t, _)| *t == tag::D_ROUTE)
        .filter_map(|(_, body)| {
            let word = |i: usize| {
                u32::from_le_bytes(body[i * 4..i * 4 + 4].try_into().expect("a RouteRec word"))
            };
            (word(2) & plane::ROUTE_ADMIN == 0).then(|| Declared {
                route: word(0),
                methods: word(1),
                pattern: String::from_utf8(body[16..].to_vec()).expect("the pattern is text"),
            })
        })
        .collect()
}

/// One segment of a path pattern, as core's grammar reads it (`busbar_contract::route::pattern_segments`): empty
/// segments are no segments, `{*name}` (last) takes what is left, `{name}` takes one segment.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Seg<'a> {
    Lit(&'a str),
    Var,
    Tail,
}

fn segments(pattern: &str) -> Vec<Seg<'_>> {
    pattern
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.starts_with("{*") {
                Seg::Tail
            } else if s.starts_with('{') {
                Seg::Var
            } else {
                Seg::Lit(s)
            }
        })
        .collect()
}

/// Whether `path` is on `pattern`: a pattern with no variable is an exact path, any other is matched segment by
/// segment (core's `path_matches` in the form it gives the route).
fn on(pattern: &str, path: &str) -> bool {
    if !pattern.contains('{') {
        return pattern == path;
    }
    let mut rest = path.split('/').filter(|s| !s.is_empty());
    for seg in segments(pattern) {
        match seg {
            Seg::Tail => return true,
            Seg::Var => {
                if rest.next().is_none() {
                    return false;
                }
            }
            Seg::Lit(lit) => {
                if rest.next() != Some(lit) {
                    return false;
                }
            }
        }
    }
    rest.next().is_none()
}

/// Core's precedence of a path route (busbar-kernel `grammar::specificity`): an exact path above every pattern; a
/// pattern by its literals, then its length, an open tail counting against it.
fn specificity(pattern: &str) -> usize {
    if !pattern.contains('{') {
        return 10_000_000 + pattern.len();
    }
    let segs = segments(pattern);
    let literals = segs.iter().filter(|s| matches!(s, Seg::Lit(_))).count();
    let tails = segs.iter().filter(|s| **s == Seg::Tail).count();
    9_000_000 + (literals * 100 + segs.len()).saturating_sub(tails * 50)
}

/// The route core puts `method path` on, if the plane declares one.
fn route_of(table: &[Declared], method: u32, path: &str) -> Option<u32> {
    table
        .iter()
        .filter(|d| d.methods & method != 0 && on(&d.pattern, path))
        .max_by_key(|d| specificity(&d.pattern))
        .map(|d| d.route)
}

/// The JSON-RPC route and the card routes are mounted at `/a2a/agents/{agent_id}`, apart from the mount's HTTP+JSON
/// rows, so neither falls to an HTTP+JSON row.
#[test]
fn the_per_agent_endpoint_is_its_own_json_rpc_route_and_its_card_route() {
    let table = declared();
    let rows = route_of(&table, POST, "/a2a/message:send").expect("the HTTP+JSON rows are mounted");
    let rpc = route_of(&table, POST, "/a2a/agents/billing")
        .expect("POST /a2a/agents/{agent_id} is mounted");
    assert_ne!(
        rpc, rows,
        "the per-agent JSON-RPC endpoint is an HTTP+JSON row"
    );
    assert_eq!(
        route_of(&table, POST, "/a2a/agents/billing/"),
        Some(rpc),
        "the `/` spelling is the same endpoint"
    );
    let card = route_of(&table, GET, "/a2a/agents/billing")
        .expect("GET /a2a/agents/{agent_id} is mounted");
    assert_ne!(
        Some(card),
        route_of(&table, GET, "/a2a/tasks"),
        "the agent's card is an HTTP+JSON row"
    );
    assert_ne!(card, rpc, "the card is not the JSON-RPC endpoint");
    let well_known = route_of(
        &table,
        GET,
        "/a2a/agents/billing/.well-known/agent-card.json",
    )
    .expect("the agent's card is mounted at the well-known path under its endpoint");
    assert_ne!(
        Some(well_known),
        route_of(&table, GET, "/a2a/tasks"),
        "the well-known card is an HTTP+JSON row"
    );
}

/// A JSON-RPC `SendMessage` on the per-agent endpoint is read as JSON-RPC, for the agent its path names: the plane
/// asks core for the caller's grant on that agent and answers nothing yet, on both spellings, in a deployment of
/// two registrations and of one.
#[test]
fn a_json_rpc_call_on_the_per_agent_endpoint_asks_for_the_agent_it_names() {
    let table = declared();
    let host = harness();
    for (bag, agent) in [(TWO, "billing"), (CANONICAL, "vendor")] {
        let port = host.open_plane("agent-route-rpc", bag).expect("open");
        for path in [
            format!("/a2a/agents/{agent}"),
            format!("/a2a/agents/{agent}/"),
        ] {
            let route = route_of(&table, POST, &path).expect("mounted");
            let mut observed = Observed::default();
            port.request(&request(route, "POST", &path), SEND, &mut |item| {
                observed.take(item)
            })
            .expect("request");
            assert!(
                observed.statuses.is_empty(),
                "{path}: answered {:?} before any grant: {}",
                observed.statuses,
                String::from_utf8_lossy(&observed.body)
            );
            assert_eq!(observed.grants, [(1, format!("agent:{agent}"))], "{path}");
        }
    }
}

/// A JSON-RPC call to a name the deployment does not register is refused in JSON-RPC's own envelope, echoing the
/// request's id: the request was read as JSON-RPC, never as an HTTP+JSON row.
#[test]
fn a_json_rpc_call_for_an_unregistered_agent_is_refused_in_json_rpc() {
    let table = declared();
    let host = harness();
    let port = host.open_plane("agent-route-unknown", TWO).expect("open");
    let path = "/a2a/agents/nobody";
    let route = route_of(&table, POST, path).expect("mounted");
    let mut observed = Observed::default();
    port.request(&request(route, "POST", path), SEND, &mut |item| {
        observed.take(item)
    })
    .expect("request");
    let body = observed.json(404);
    assert_eq!(body["jsonrpc"], "2.0", "{body}");
    assert_eq!(body["id"], 1, "{body}");
    let message = body["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("no such agent: nobody"), "{body}");
}

/// `GET /a2a/agents/{agent_id}` and the well-known path under it are the agent's card, answered as the card is.
#[test]
fn a_get_on_the_per_agent_endpoint_is_the_agents_card() {
    let table = declared();
    let host = harness();
    let port = host.open_plane("agent-route-card", TWO).expect("open");
    for path in [
        "/a2a/agents/billing",
        "/a2a/agents/billing/",
        "/a2a/agents/billing/.well-known/agent-card.json",
    ] {
        let route = route_of(&table, GET, path).expect("mounted");
        let mut observed = Observed::default();
        port.request(&request(route, "GET", path), b"", &mut |item| {
            observed.take(item)
        })
        .expect("request");
        let body = observed.json(404);
        let message = body["error"]["message"].as_str().unwrap_or_default();
        assert!(
            message.contains("no agent card is served here"),
            "{path}: not answered as the agent's card: {body}"
        );
    }
}

// AG-UI RunAgentInput (https://docs.ag-ui.com/concepts/agents) and the Vercel
// DefaultChatTransport submit envelope (https://ai-sdk.dev/docs/ai-sdk-ui/transport).
const WEB_CALLS: [(&str, &[u8]); 2] = [
    (
        "ag-ui",
        include_bytes!("../../plane-agents/src/dialect/ag_ui/fixtures/run.json"),
    ),
    (
        "ui-message-stream",
        include_bytes!("../../plane-agents/src/dialect/ag_ui/fixtures/use-chat.json"),
    ),
];

#[test]
fn browser_agent_lines_check_the_named_origin_and_grant_before_protocol_selection() {
    use busbar_plugin_abi::plane::EntitleAns;
    use busbar_plugin_abi::records::{Reply, Writer};
    use busbar_plugin_abi::types::{Bytes, Pair, Str};

    let table = declared();
    let rest =
        route_of(&table, POST, "/a2a/agents/vendor/message:send").expect("existing REST route");
    let host = harness();
    let config = br#"{"format":2,"agents":{"vendor":{"pin":"cert_spki","browser_origins":["https://app.example"]},"other":{"pin":"cert_spki"}}}"#;
    let port = host.open_plane("ui-agent-routes", config).expect("open");
    for (line, body) in WEB_CALLS {
        for (agent, origins, grant, expected) in [
            ("vendor", vec![], true, 400),
            ("vendor", vec!["https://app.example"], true, 400),
            ("vendor", vec!["https://app.example"], false, 403),
            ("other", vec!["https://app.example"], true, 403),
            ("vendor", vec!["http://localhost"], true, 403),
            (
                "vendor",
                vec!["https://app.example.attacker.example"],
                true,
                403,
            ),
            (
                "vendor",
                vec!["https://app.example", "https://app.example"],
                true,
                403,
            ),
        ] {
            let path = format!("/a2a/{line}/{agent}");
            let route = route_of(&table, POST, &path).expect("browser route");
            assert_ne!(route, rest);
            assert_ne!(Some(route), route_of(&table, POST, "/a2a/message:send"));
            let headers: Vec<_> = origins
                .iter()
                .map(|origin| Pair {
                    name: Str::new("oRiGiN"),
                    value: Bytes::new(origin.as_bytes()),
                })
                .collect();
            let mut req = request(route, "POST", &path);
            req.headers = &headers;
            let mut observed = Observed::default();
            let mut session = port
                .request(&req, body, &mut |item| observed.take(item))
                .expect("request");
            if observed.statuses.is_empty() {
                assert_eq!(observed.grants, [(1, format!("agent:{agent}"))]);
                observed.grants.clear();
                let mut answer = Reply::new();
                answer
                    .put_pod(
                        tag::ENTITLE_ANS,
                        &EntitleAns {
                            check: 1,
                            granted: u32::from(grant),
                        },
                    )
                    .expect("grant answer");
                port.piece(
                    &mut session,
                    plane::FROM_CORE,
                    0,
                    plane::P_ENTITLE,
                    answer.as_bytes(),
                    &mut |item| observed.take(item),
                )
                .expect("entitlement");
            } else {
                assert!(
                    expected == 403 && grant,
                    "the grant precedes protocol selection"
                );
            }
            let refusal = observed.json(expected);
            if expected == 400 {
                assert!(
                    refusal["message"]
                        .as_str()
                        .unwrap_or_default()
                        .contains("a2a"),
                    "{refusal}"
                );
            }
        }
    }
}

#[test]
fn posting_a_browser_submission_to_an_a2a_send_endpoint_names_the_protocol() {
    let table = declared();
    let host = harness();
    let port = host
        .open_plane("cross-protocol-body", CANONICAL)
        .expect("open");
    for path in ["/a2a/agents/vendor", "/a2a/agents/vendor/message:send"] {
        for (_, body) in WEB_CALLS {
            let route = route_of(&table, POST, path).expect("A2A route");
            let mut observed = Observed::default();
            port.request(&request(route, "POST", path), body, &mut |item| {
                observed.take(item)
            })
            .expect("request");
            let error = observed.json(400);
            assert!(error["error"]["message"]
                .as_str()
                .expect("error text")
                .contains("a2a"));
        }
    }
}
