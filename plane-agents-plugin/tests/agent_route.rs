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

/// A call that names no agent (no `/a2a/agents/{agent_id}`, no `?agent=`) in a deployment of more than one: the
/// gRPC line (whose path a client cannot choose) and the mount's JSON-RPC endpoint. docs/a2a.md "Resolving an
/// agent at the plane endpoint": the caller's grants decide, and only when they name exactly one agent.
mod unnamed {
    use busbar_plugin_abi::plane::{self, tag, EntitleAns};
    use busbar_plugin_abi::records::{Reply, Writer};
    use busbar_plugin_abi::types::{Bytes, Pair, Str};
    use busbar_plugin_test::PlaneOut;

    use super::{declared, harness, request, route_of, POST, TWO};

    /// What the plane said: its ENTITLE asks, the parties it asks the trust book about, its answer.
    #[derive(Default)]
    struct Said {
        grants: Vec<(u32, String)>,
        trusted: Vec<String>,
        lookups: usize,
        statuses: Vec<u16>,
        trailing: bool,
        trailers: Vec<(String, Vec<u8>)>,
        body: Vec<u8>,
    }

    impl Said {
        fn take(&mut self, out: PlaneOut<'_>) {
            match out {
                PlaneOut::Entitle { check, grant } => self.grants.push((check, grant.to_owned())),
                PlaneOut::Trust { party, .. } => self.trusted.push(party.to_owned()),
                PlaneOut::Lookup { .. } => self.lookups += 1,
                PlaneOut::Respond { status } => self.statuses.push(status),
                PlaneOut::Trailers => self.trailing = true,
                PlaneOut::Header(name, value) if self.trailing => {
                    self.trailers.push((name.to_owned(), value.to_vec()));
                }
                PlaneOut::Body(bytes) => self.body.extend_from_slice(bytes),
                _ => {}
            }
        }

        fn trailer(&self, name: &str) -> Option<String> {
            self.trailers
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
        }
    }

    /// One gRPC length-prefixed message (uncompressed).
    fn framed(message: &[u8]) -> Vec<u8> {
        let mut out = vec![0];
        out.extend_from_slice(&u32::try_from(message.len()).expect("small").to_be_bytes());
        out.extend_from_slice(message);
        out
    }

    /// One length-delimited protobuf field.
    fn field(number: u8, bytes: &[u8]) -> Vec<u8> {
        let mut out = vec![number << 3 | 2, u8::try_from(bytes.len()).expect("short")];
        out.extend_from_slice(bytes);
        out
    }

    /// `SendMessageRequest { message: Message { message_id "m-1", role USER, parts [text hello] } }`, framed.
    fn grpc_send() -> Vec<u8> {
        let mut message = field(1, b"m-1");
        message.extend([0x20, 1]);
        message.extend(field(5, &field(1, b"hello")));
        framed(&field(2, &message))
    }

    const RPC_SEND: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"SendMessage","params":{"message":{"messageId":"m1","role":"ROLE_USER","parts":[{"text":"hi"}]}}}"#;
    const RPC_LIST: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"ListTasks","params":{}}"#;

    /// Core's ENTITLE_ANS for each `(check, granted)`, in one answer.
    fn answers(granted: &[(u32, bool)]) -> Reply {
        let mut answer = Reply::new();
        for &(check, granted) in granted {
            answer
                .put_pod(
                    tag::ENTITLE_ANS,
                    &EntitleAns {
                        check,
                        granted: u32::from(granted),
                    },
                )
                .expect("grant answer");
        }
        answer
    }

    /// Sends `body` on `path` (TWO: `billing` and `travel` registered, neither named), checks the plane asked core
    /// about each registered agent's grant in one answer, then answers those asks with `granted` (billing's, then
    /// travel's) and returns what the plane said after.
    fn unnamed(path: &str, body: &[u8], granted: [bool; 2]) -> Said {
        answered(path, body, &[(1, granted[0]), (2, granted[1])])
    }

    /// As [`unnamed`], with core's answer stated whole: `answer` = the `(check, granted)` of each ENTITLE_ANS.
    fn answered(path: &str, body: &[u8], answer: &[(u32, bool)]) -> Said {
        let table = declared();
        let route = route_of(&table, POST, path).expect("mounted");
        let host = harness();
        let port = host.open_plane("agent-from-grant", TWO).expect("open");
        let content_type = [Pair {
            name: Str::new("content-type"),
            value: Bytes::new(if path.starts_with("/lf.") {
                b"application/grpc"
            } else {
                b"application/json"
            }),
        }];
        let mut req = request(route, "POST", path);
        req.headers = &content_type;
        let mut asked = Said::default();
        let mut session = port
            .request(&req, body, &mut |item| asked.take(item))
            .expect("request");
        assert!(
            asked.statuses.is_empty(),
            "{path}: answered {:?} before any grant: {}",
            asked.statuses,
            String::from_utf8_lossy(&asked.body)
        );
        assert_eq!(
            asked.grants,
            [
                (1, "agent:billing".to_owned()),
                (2, "agent:travel".to_owned())
            ],
            "{path}: every registered agent's grant is asked, once, in one answer"
        );
        let mut said = Said::default();
        port.piece(
            &mut session,
            plane::FROM_CORE,
            0,
            plane::P_ENTITLE,
            answers(answer).as_bytes(),
            &mut |item| said.take(item),
        )
        .expect("entitlement");
        said
    }

    /// One grant and no name: that agent is the call's target, on the gRPC line as on JSON-RPC, and the call goes
    /// on to the trust book for it, as a call that named it does.
    #[test]
    fn a_call_naming_no_agent_goes_to_the_one_agent_the_caller_is_granted() {
        for (path, body) in [
            ("/lf.a2a.v1.A2AService/SendMessage", grpc_send()),
            ("/a2a", RPC_SEND.to_vec()),
        ] {
            for (granted, agent) in [([false, true], "travel"), ([true, false], "billing")] {
                let said = unnamed(path, &body, granted);
                assert!(
                    said.statuses.is_empty(),
                    "{path}: refused {:?}: {}",
                    said.statuses,
                    String::from_utf8_lossy(&said.body)
                );
                assert!(said.grants.is_empty(), "{path}: the grant is asked once");
                assert_eq!(said.trusted, [agent], "{path}");
            }
        }
    }

    /// One grant and no name on a `ListTasks`: the list is the granted agent's (core's LOOKUP of the caller's
    /// records is asked, nothing refused).
    #[test]
    fn a_list_naming_no_agent_lists_the_one_agent_the_caller_is_granted() {
        let said = unnamed("/a2a", RPC_LIST, [false, true]);
        assert!(
            said.statuses.is_empty(),
            "refused {:?}: {}",
            said.statuses,
            String::from_utf8_lossy(&said.body)
        );
        assert_eq!(said.lookups, 1);
    }

    /// Two grants and no name: never one picked among several. Refused INVALID_PARAMS (gRPC INVALID_ARGUMENT)
    /// with the remedy naming how to choose; no grant at all is refused the same way, as before.
    #[test]
    fn a_call_naming_no_agent_with_several_grants_or_none_is_refused_with_how_to_choose() {
        for granted in [[true, true], [false, false]] {
            let said = unnamed("/lf.a2a.v1.A2AService/SendMessage", &grpc_send(), granted);
            assert!(said.trusted.is_empty(), "{granted:?}: no agent is chosen");
            assert_eq!(said.statuses, [200], "gRPC states its refusal in trailers");
            assert_eq!(
                said.trailer("grpc-status").as_deref(),
                Some("3"),
                "{granted:?}"
            );
            let words = said.trailer("grpc-message").unwrap_or_default();
            assert!(words.contains("agents"), "{granted:?}: {words}");
            assert!(words.contains("agent="), "{granted:?}: {words}");

            let said = unnamed("/a2a", RPC_SEND, granted);
            assert!(said.trusted.is_empty(), "{granted:?}: no agent is chosen");
            assert_eq!(said.statuses, [400], "{granted:?}");
            let body: serde_json::Value = serde_json::from_slice(&said.body).expect("JSON");
            assert_eq!(body["error"]["code"], -32602, "{body}");
            let message = body["error"]["message"].as_str().unwrap_or_default();
            assert!(message.contains("/a2a/agents/{agent}"), "{body}");
            assert!(message.contains("?agent="), "{body}");
            if granted == [true, true] {
                assert!(message.contains("more than one agent"), "{body}");
                assert!(
                    !message.contains("billing") && !message.contains("travel"),
                    "the refusal names no agent: {body}"
                );
            }
        }
    }

    /// A named agent the caller is not granted is refused as before: its grant alone is asked, and a refused grant
    /// is the 403, whatever else the caller holds.
    #[test]
    fn a_named_agent_outside_the_grants_is_refused_as_before() {
        let table = declared();
        let path = "/a2a/agents/billing";
        let route = route_of(&table, POST, path).expect("mounted");
        let host = harness();
        let port = host
            .open_plane("agent-from-grant-named", TWO)
            .expect("open");
        let mut asked = Said::default();
        let mut session = port
            .request(&request(route, "POST", path), RPC_SEND, &mut |item| {
                asked.take(item)
            })
            .expect("request");
        assert_eq!(asked.grants, [(1, "agent:billing".to_owned())]);
        let mut said = Said::default();
        port.piece(
            &mut session,
            plane::FROM_CORE,
            0,
            plane::P_ENTITLE,
            answers(&[(1, false)]).as_bytes(),
            &mut |item| said.take(item),
        )
        .expect("entitlement");
        assert!(said.trusted.is_empty());
        assert_eq!(said.statuses, [403]);
        let body: serde_json::Value = serde_json::from_slice(&said.body).expect("JSON");
        let message = body["error"]["message"].as_str().unwrap_or_default();
        assert!(message.contains("agent:billing"), "{body}");
    }

    /// Core's answer must carry one ENTITLE_ANS for each check asked, by its number. A short answer (a check with
    /// no answer, a check never asked, a check answered twice) is never read as "not granted": the plane would then
    /// choose among agents it has no answer for. It is refused as several grants are, and no agent is chosen.
    #[test]
    fn an_answer_missing_a_check_is_refused() {
        for answer in [
            &[(2, true)][..],
            &[(1, true)][..],
            &[(1, false), (3, true)][..],
            &[(2, true), (2, true)][..],
        ] {
            let said = answered("/lf.a2a.v1.A2AService/SendMessage", &grpc_send(), answer);
            assert!(said.trusted.is_empty(), "{answer:?}: no agent is chosen");
            assert_eq!(said.statuses, [200], "gRPC states its refusal in trailers");
            assert_eq!(
                said.trailer("grpc-status").as_deref(),
                Some("3"),
                "{answer:?}"
            );

            let said = answered("/a2a", RPC_SEND, answer);
            assert!(said.trusted.is_empty(), "{answer:?}: no agent is chosen");
            assert_eq!(said.statuses, [400], "{answer:?}");
            let body: serde_json::Value = serde_json::from_slice(&said.body).expect("JSON");
            assert_eq!(body["error"]["code"], -32602, "{body}");
            let message = body["error"]["message"].as_str().unwrap_or_default();
            assert!(message.contains("/a2a/agents/{agent}"), "{body}");
            assert!(message.contains("?agent="), "{body}");
            assert!(
                !message.contains("billing") && !message.contains("travel"),
                "the refusal names no agent: {body}"
            );

            let said = answered("/a2a", RPC_LIST, answer);
            assert_eq!(said.lookups, 0, "{answer:?}: nothing is listed");
            assert_eq!(said.statuses, [400], "{answer:?}");
        }
    }

    /// The most agents a call that names no agent asks core about (docs/a2a.md "Resolving an agent at the plane
    /// endpoint"): one grant check per registered agent, so a deployment over it asks none.
    const UNNAMED_CAP: usize = 256;

    /// A deployment registering `n` agents (`a000`, `a001`, ...).
    fn deployment(n: usize) -> Vec<u8> {
        let agents: Vec<String> = (0..n)
            .map(|i| format!(r#""a{i:03}":{{"pin":"cert_spki","reverify_ttl":"0s"}}"#))
            .collect();
        format!(
            r#"{{"format":2,"public_url":null,"agents":{{{}}}}}"#,
            agents.join(",")
        )
        .into_bytes()
    }

    /// What the plane says on `path` to a call that names no agent, in a deployment of `n` agents, before core
    /// answers anything.
    fn asked_of(n: usize, path: &str, body: &[u8]) -> Said {
        let table = declared();
        let route = route_of(&table, POST, path).expect("mounted");
        let host = harness();
        let bag = deployment(n);
        let port = host.open_plane("agent-from-grant-cap", &bag).expect("open");
        let content_type = [Pair {
            name: Str::new("content-type"),
            value: Bytes::new(if path.starts_with("/lf.") {
                b"application/grpc"
            } else {
                b"application/json"
            }),
        }];
        let mut req = request(route, "POST", path);
        req.headers = &content_type;
        let mut asked = Said::default();
        let _session = port
            .request(&req, body, &mut |item| asked.take(item))
            .expect("request");
        asked
    }

    /// At the cap every registered agent's grant is asked, once each, in one answer.
    #[test]
    fn a_call_naming_no_agent_at_the_cap_asks_every_registered_agent() {
        for (path, body) in [
            ("/lf.a2a.v1.A2AService/SendMessage", grpc_send()),
            ("/a2a", RPC_SEND.to_vec()),
            ("/a2a", RPC_LIST.to_vec()),
        ] {
            let asked = asked_of(UNNAMED_CAP, path, &body);
            assert!(
                asked.statuses.is_empty(),
                "{path}: answered {:?} before any grant: {}",
                asked.statuses,
                String::from_utf8_lossy(&asked.body)
            );
            let expected: Vec<(u32, String)> = (1..)
                .zip(0..UNNAMED_CAP)
                .map(|(check, i)| (check, format!("agent:a{i:03}")))
                .collect();
            assert_eq!(asked.grants, expected, "{path}");
        }
    }

    /// One agent over the cap: the call that names no agent is refused with how to name one, before core is asked
    /// any grant; a named agent is reached as always.
    #[test]
    fn a_call_naming_no_agent_over_the_cap_is_refused_before_asking_anything() {
        let over = UNNAMED_CAP + 1;
        let asked = asked_of(over, "/lf.a2a.v1.A2AService/SendMessage", &grpc_send());
        assert!(asked.grants.is_empty(), "no grant is asked");
        assert!(asked.trusted.is_empty());
        assert_eq!(asked.statuses, [200], "gRPC states its refusal in trailers");
        assert_eq!(asked.trailer("grpc-status").as_deref(), Some("3"));
        let words = asked.trailer("grpc-message").unwrap_or_default();
        assert!(words.contains("agent="), "{words}");

        for body in [RPC_SEND, RPC_LIST] {
            let asked = asked_of(over, "/a2a", body);
            assert!(asked.grants.is_empty(), "no grant is asked");
            assert_eq!(asked.lookups, 0);
            assert_eq!(asked.statuses, [400]);
            let body: serde_json::Value = serde_json::from_slice(&asked.body).expect("JSON");
            assert_eq!(body["error"]["code"], -32602, "{body}");
            let message = body["error"]["message"].as_str().unwrap_or_default();
            assert!(message.contains("/a2a/agents/{agent}"), "{body}");
            assert!(message.contains("?agent="), "{body}");
        }

        let asked = asked_of(over, "/a2a/agents/a256", RPC_SEND);
        assert_eq!(asked.grants, [(1, "agent:a256".to_owned())]);
        assert!(asked.statuses.is_empty());
    }

    /// PROBE (temporary, removed with the cap fix): which deployment sizes `open` admits on the safe host.
    #[test]
    fn probe_open_by_deployment_size() {
        let mut seen = Vec::new();
        for n in [1, 16, 32, 48, 64, 80, 96, 128, 160, 192, 224, 255, 256, 257] {
            let host = harness();
            let bag = deployment(n);
            let opened = host.open_plane("agent-probe", &bag).map(|_| ());
            seen.push(format!("{n} agents, {} bytes: {opened:?}", bag.len()));
        }
        panic!("PROBE\n{}", seen.join("\n"));
    }
}
