# A2A

Busbar fronts your A2A agents and delegates to the ones you register, over all three of the specification's bindings — JSON-RPC, HTTP+JSON and gRPC. A caller authenticates against Busbar with an audience-bound token, sees only the agents its key grants it, submits work that becomes a durable task, and gets a task id back. The key, its grants, its budget, hooks and the audit trail apply to an agent task as they do to a model request.

This page is the operator's reference: what a deployment gets by turning it on, the configuration grammar and its refusals, how identity is established, the three bindings and their routes, the task lifecycle, push-notification delivery, what a tripped agent returns, and what the plane emits.

The A2A plane is not code in this repository. It is the plane plugin built from GetBusbar/busbar-plane-a2a, which the host links and which can also be dropped in as a signed plugin. The plane maps the protocol; Busbar's core authenticates, routes, stores, meters and delivers.

Cross-references: [MCP](/docs/mcp/) (the sibling plane, one vocabulary) · [Circuit breaker](/docs/circuit-breaker/) · [Configuration](/docs/configuration/) · [Observability](/docs/observability/) · [Hooks](/docs/hooks/).

---

## What the plane is

The `agents:` section registers external A2A agents. Registering one turns on **two** directions, and they are gated separately.

**The receiving side** — Busbar *fronts* those agents. It serves its own agent card, rewritten discovery cards for registered agents, and the A2A operation surface on three bindings. A caller talks to Busbar; Busbar relays to the registered backend.

**The delegating side** — Busbar reaches each registered agent as a client, at that agent's own `url`, over the binding its verified card declares (see [Reaching an agent over the binding its card declares](#reaching-an-agent-over-the-binding-its-card-declares)), presenting busbar's own credential for it where one is configured.

### A deployment that registers no agent gains no route

An `agents:` section that registers no agent — absent, or carrying only its reserved section-level keys — states no route at all: no claim, no audience, no metadata document, and not busbar's public push callback. The plane's two trust verbs stay stated and answer every name `404`, because none is registered.

### And neither does a deployment with no `public_url:`

The receiving side additionally needs a top-level **`public_url:`**. Without a readable one the plane claims nothing: a plane with no public base has no audience a token could name and no metadata document to point a refused caller at (`agents_snapshot_spec`). An operator may configure `agents:` for the delegating direction alone; refusing to boot would make the receiving side's requirement the whole plane's.

Concretely, with `agents:` but no `public_url:` you get none of `/a2a`, `/a2a/`, `/a2a/agents/{agent_id}`, the HTTP+JSON routes, `/lf.a2a.v1.A2AService/*`, `/.well-known/agent-card.json` or `/.well-known/oauth-protected-resource/a2a`.

Busbar's own push callback has one further condition: Busbar registers its callback with a backend only when `public_url` is `https`. A task token in cleartext is refused, with no knob.

---

## Configuration

### Legacy registration input and migration

The following unstamped 1.5 input is converted to format 2 on load; its pin objects are migration input, not canonical format-2 grammar. Split client identity references require the operator to combine the certificate chain and private key PEM into one secret before migration. For current inline and provider registrations, see [Registering an agent](#registering-an-agent).

`agents:` is a sibling of `tools:` and the model plane's `pools:`: a map whose keys are registrations, with the same two words reserved at the section level on every plane.

| Reserved section key | Type | Combine rule |
|---|---|---|
| `agents.hooks` | list of bare hook names | **ADDITIVE** — union with each agent's own `hooks:`, deduped by name |
| `agents.upstream_credentials` | `own` (`passthrough` refused) | **OVERRIDE** — an entry's own value replaces it |
| `agents.push` | `{ca: <PEM>}` | the operator CA every push delivery of this instance trusts **instead of** the public roots (see Push notifications) |

Naming an agent `hooks` or `upstream_credentials` is refused by the shared section parser; `push` is reserved the same way.

#### `agents.<name>` — one registered agent

`deny_unknown_fields`: a typo'd key fails boot rather than silently un-pinning an agent.

| Key | Type | Required | Default | Notes |
|---|---|---|---|---|
| `url` | string | **yes** | — | The agent's A2A endpoint. `http://` or `https://`, with a host and **no userinfo** (a `user@` or `user:password@` is refused without being repeated; the credential belongs under `upstream_credential:`). Never client-visible: callers reach it through Busbar. |
| `pin` | object | **yes** | — | The out-of-band trust root. Required even when it is `unpinned`. A kernel-owned trust key: the kernel parses and judges it before the plane sees the section. |
| `pin.mechanism` | `jws_issuer_key` \| `cert_spki` \| `mtls` \| `unpinned` | **yes** | — | The first three are authenticity roots; `unpinned` is not. Under `cert_spki` and `mtls` the pinned key is the far end's key, which the connector holds every connection to the agent to. `cert_spki`/`mtls` are checked on top of public-root chain validation; this build has no per-agent private root. |
| `pin.key` | string | required for the three rooted mechanisms; refused for `unpinned` | — | JWS verification key, or a certificate SPKI hash. |
| `pin.fingerprint` | string | no | absent | A canonical card fingerprint you already have. It is intent, not an approval: the registration still serves nothing until an operator runs `approve`. Absent is the normal first registration: capture the fingerprint at `connect` and approve it. |
| `client_identity` | object | **required** when `pin.mechanism: mtls`; optional otherwise; **refused** on an `http://` URL | absent | The certificate Busbar PRESENTS to this endpoint. |
| `client_identity.cert` | `SecretRef` | yes (within the block) | — | PEM chain, leaf first. |
| `client_identity.key` | `SecretRef` | yes (within the block) | — | PEM private key (PKCS#8, PKCS#1 or SEC1). **There is deliberately no way to write PEM bytes here** — an inlined private key is a private key in every config dump, every `--validate` output and every admin GET. |
| `reverify_ttl` | `<n><s\|m\|h\|d>` | no | `5s` | The longest a verification may be reused on the delegation path before the card is re-fetched and re-verified. `0` = strict-live; a larger value is an explicit security downgrade. A kernel-owned trust key. See [Tool and agent trust](/docs/tool-and-agent-trust/). |
| `recovery_backoff` | `<n><s\|m\|h\|d>` | no | `15m` | How long after a DRIFT a clean answer is disbelieved. The only half of the cadence that is ever held. A kernel-owned trust key. |
| `protocol_version` | string | no | absent | **Accepted and read by nothing.** The key is kept so an older config still parses; the plane pins nothing on it, and fetches the card at both well-known paths, canonical first, whatever version it names. |
| `allow_private` | bool | no | `false` | Lets this agent's own private, loopback or link-local host be reached. It is judged for this registration alone and widens nothing else; a cloud-metadata address stays refused whatever is written. |
| `upstream_credentials` | `own` | no; **`passthrough` refused** | | |
| `upstream_credential` | object | no | absent | Busbar's own credential for this agent. See below. Absent ⇒ the agent is dialled with no credential. |
| `egress_scopes` | list of strings | no | `[]` | **Refused when non-empty during migration** because no request is judged against this list. An empty list migrates; canonical registrations do not accept this key. What gates a hop is the caller key's own `agent:<id>` grant for the agent it reaches. |
| `hooks` | list of bare names | no | `[]` | Adds to `agents.hooks:`. |

**`upstream_credential`**, `deny_unknown_fields`, three fields and no more:

| Field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `secret` | `SecretRef` | **yes** | — | A reference, never the secret, never the caller's. |
| `placement` | `bearer` \| `{ header: <name> }` | no | `bearer` | `bearer` sends `Authorization: Bearer <secret>`; `header:` sends the named header carrying the secret verbatim, which is several vendors' `APIKey` scheme. It is an enum precisely so a secret cannot be placed in a query string, which lands in every access log on the path. |
| `lease_ttl_ms` | u64 milliseconds | **yes** | — | Must be > 0: a lease that expires at the instant it is minted is a credential that can never be presented. |

The credential is **busbar's own**, never the caller's, and the plane never holds it: minting and presenting a lease is the host's. The plane's Statement lists `settings.*.upstream_credential.secret`, `settings.*.client_identity.cert` and `settings.*.client_identity.key` as the section's secret references, so `--validate` and boot resolve each one. A hop the host refuses because the agent's credential could not be leased is refused and logged as `BUSBAR-busbar-plane-agents-7013`. The host-side cause is logged beside it: `BUSBAR-8026` while a renewal fails (the held credential is still presented until its lease ends) and `BUSBAR-8027` when the lease ends unrenewed or the source confirms the credential revoked (not found or permission denied twice, one second apart). The door's public card fetch carries no credential.

```yaml
public_url: https://gateway.example.com     # REQUIRED for the receiving side

agents:
  hooks: [pii-guard]                        # fires for every fronted agent

  planner:
    url: https://planner.vendor.example/a2a
    pin: { mechanism: jws_issuer_key, key: "MCowBQYDK2Vw…" }
    reverify_ttl: 5s
    recovery_backoff: 15m
    upstream_credential:
      secret: { env: PLANNER_API_KEY }
      placement: { header: X-API-Key }
      lease_ttl_ms: 30000
    hooks: [planner-audit]
```

#### Registering an agent

Canonical registrations live under `a2a.agents` in a format-2 bag. An inline registration supplies `url`:

```yaml
a2a:
  format: 2
  agents:
    planner:
      url: https://planner.vendor.example/a2a
      pin: unpinned
      reverify_ttl: 5s
      hooks: [planner-audit]
```

`unpinned` has no authenticity root and cannot be approved. Use a rooted pin and configure its host-owned trust material before serving a fronted agent.

A registration states where the agent is in one of two forms. Both are judged by core's one connection resolver, and the plane's own bag holds the same thing either way: this plane's keys, never a url, `auth` or `tls`.

The library form names an entry of the top-level `providers:` library. The entry belongs to this plane when its `protocol` is `a2a` (the one upstream dialect word this plane declares) or when it states no protocol, since this is a single-word plane. It carries the connection (`url`, `tls`, `auth`, `upstream_credentials`, `allow_private`, `insecure_transport`); core refuses a reference to an entry whose protocol is another plane's, naming the entry, its protocol and both blocks. The entry says only that the endpoint is an A2A agent: which of the three bindings is used is negotiated from the agent's card.

```yaml
providers:
  planner-a2a:
    protocol: a2a
    url: https://planner.vendor.example/a2a
    auth: planner-outbound

a2a:
  format: 2
  agents:
    planner:
      provider: planner-a2a                # the connection comes from the entry
      pin: jws_issuer_key                  # the signing root belongs to the host trust book
      reverify_ttl: 5s
      hooks: [planner-audit]
```

The inline form writes the connection keys in the registration. A registration naming `provider:` may not combine it with `url`, `tls`, `auth`, `upstream_credentials`, `allow_private`, `insecure_transport` or `resource`; configure the connection on the provider entry.

`pin`, the cadence (`reverify_ttl`, `recovery_backoff`) and `hooks` stay on the registration: they say what this deployment trusts and when it looks again, not how to reach the agent. `url`, `tls`, `auth`, `upstream_credentials`, `allow_private` and `insecure_transport` are the connection's, whichever form carries them.

### Boot refusals: the `agents:` section

`validate_agent` is called both when the section is read from the config file and from the host's admin write path, so the API refuses exactly what the file refuses. The pin and the two cadence durations are kernel-owned trust keys and are judged by the kernel before the section reaches the validator.

| Refusal | Condition | Judged by |
|---|---|---|
| `url:` must name the agent's A2A endpoint | empty | `validate_agent` |
| `url:` must be an http:// or https:// endpoint | any other scheme, checked at boot rather than at the first delegation | `validate_agent` |
| `url:` carries a userinfo | `user@` or `user:password@` in the authority | `validate_agent` |
| rooted `pin.mechanism` with no `pin.key`; `unpinned` carrying `pin.key`; an unparseable `reverify_ttl:` / `recovery_backoff:` | | the kernel (trust keys) |
| `pin.mechanism: mtls` with no `client_identity:` | a client with nothing to present is refused at the handshake with `CertificateRequired`, not at the pin | `validate_agent` |
| `client_identity:` on an `http://` URL | plaintext has no handshake to present a certificate in | `validate_agent` |
| **`upstream_credentials: passthrough`** | per entry, and at the section level | `validate_agent`; the kernel for the section key |
| `upstream_credential.lease_ttl_ms: 0` | | `validate_agent` |
| `upstream_credential.placement.header:` empty | | `validate_agent` |
| `egress_scopes:` is non-empty | the list is not enforced, so migration refuses it; canonical registrations refuse the key | the plane settings parser (`migrate.rs`) |
| a dotted `hooks:` reference | the kernel sees every section; the plane's validator sees only its own | the kernel |

**The `passthrough` refusal is the one to understand.** `passthrough` means "forward the CALLER's credential upstream". On the delegation plane that would hand a third-party vendor a working Busbar credential belonging to somebody else — the caller's key authenticated them *to Busbar* and authorised them against *Busbar's* scopes, and it means nothing anywhere else. **Busbar delegates as itself.** The word stays reserved on every plane so the vocabulary is learned once; the value is refused loudly.

### Auth is core's, as on every plane

The plane carries no auth policy of its own. A caller is admitted by the same `auth.chain`, role bindings and budgets as on every other plane: with a credentialed chain, an audience on a Busbar-minted token plus that key's `agent` grants; with `auth: { chain: [anonymous] }`, the principal `anonymous`, narrowed by `role_bindings.anonymous` exactly as on the LLM plane (each role names a scope, here `allowed_agents`; admin scopes and verbs are refused) and billed to that binding. An empty `auth.chain` is refused for every plane alike.

**Anonymous tasks are reached by their id alone.** The anonymous principal is one subject every credential-less caller shares, so its task records are never keyed by it: the plane states the task id to core as the session's handle, and core derives the caller scope from that id alone. A task one anonymous caller created is reached only by presenting its id; a foreign or guessed id finds no record (`TaskNotFound`), and nothing lists tasks across anonymous callers (an anonymous `ListTasks` is empty). The id is Busbar's own, 16 bytes of the host's randomness (see [Task ids](#task-ids)), never the agent's, so its unguessability does not depend on which ids the agent issues, and the agent's own id for the task never reaches the caller.

### Failover pools: `agents.pools`

A pool under the `agents:` section's reserved `pools` sub-key is an A2A failover pool; the top-level `pools:` map belongs to the model plane, and which plane a pool is on is where you wrote it. It tells Busbar that two registrations are **the same agent registered twice**. The host hands the section its own pools, each pool's members in declared order, the first the primary.

It is **opt-in, and declaring no A2A pool is exactly today's behaviour**.

```yaml
agents:
  planner-eu: { url: https://eu.agents.example, pin: { mechanism: unpinned } }
  planner-us: { url: https://us.agents.example, pin: { mechanism: unpinned } }
  pools:
    planner:
      members: [planner-eu, planner-us]
```

**Interchangeability is checked, not asserted.** A fresh submission the walk places on a member whose approved card fingerprint is not the pool primary's is refused rather than relayed, logged as `BUSBAR-busbar-plane-agents-7003`. You are asserting only *"these names are the same deployment"*.

Reroute never means Busbar found somewhere else to send a task on its own: there is no discovery, and no member you did not write down. It also applies to **fresh submissions only**: a request naming an existing task — or resuming an interrupted one under its `contextId` — goes to the member that holds it.

---

## The three bindings, and what is mounted

The A2A specification models three bindings as three interfaces of **one** agent, and Busbar mounts them that way. The plane declares three dialects, in order, with JSON-RPC first.

| Route | Method | Auth | What it is |
|---|---|---|---|
| `/.well-known/oauth-protected-resource/a2a` | GET | **none** | RFC 9728 metadata. |
| `/.well-known/agent-card.json` | GET | **none** | Busbar's own agent card. |
| `/a2a` and `/a2a/` | POST | chain | The JSON-RPC binding, plane-scoped: the agent is resolved from the caller's catalogue. |
| `/a2a/agents/{agent_id}` | GET | chain | One fronted agent's rewritten card. |
| `/a2a/agents/{agent_id}/.well-known/agent-card.json` | GET | chain | The same card at the protocol's well-known path under the agent's endpoint. |
| `/a2a/agents/{agent_id}` (and `/a2a/agents/{agent_id}/`) | POST | chain | The JSON-RPC binding, addressed to one agent. |
| `/a2a/message:send`, `/a2a/message:stream`, `/a2a/tasks`, `/a2a/tasks/{id}` (GET, and POST for the colon verbs), `/a2a/tasks/{id}/pushNotificationConfigs[/{config_id}]`, `/a2a/extendedAgentCard` | per row | chain | The HTTP+JSON binding (A2A 1.0 §11.3), also under `/a2a/agents/{agent_id}`. A2A 0.3.0's spelling of each route (§3.2), under `/v1` (`/a2a/v1/message:send`, `/a2a/agents/{agent_id}/v1/tasks/{id}`, ...; its authenticated card `/v1/card`), is the same operation in 0.3. |
| `/a2a/push` | POST | **none** (own token) | Busbar's own push-notification callback. See [Push notifications](#push-notifications). |
| `/lf.a2a.v1.A2AService/{method}` | POST | chain | The gRPC binding. |

The push callback is a public route on the data listener, declared among the plane's admin routes and served to an agent that holds no Busbar key. `/a2a/` with a trailing slash is a second claim rather than a redirect, and each configured agent's `/a2a/agents/<id>/` spelling is claimed exactly, because an A2A client joins relative calls to the card's `url` and arrives there.

The gRPC binding is served at the path the vendored `a2a.proto`'s package and service name dictate and **cannot** be served under `/a2a`: a gRPC client is given an authority, never a path prefix. That path is claimed for the plane explicitly, so the gRPC leg's tokens are audience-checked too. The line is a transcoding: the call's protobuf request is composed into the v1.0 JSON-RPC request it is, served exactly as the JSON-RPC line serves its own, and the answer transcoded back.

### The eleven operations

Both dialects are accepted. The method spelling decides the dialect: v0.3's are slash paths, v1.0's PascalCase.

| v1.0 | v0.3 | HTTP+JSON row |
|---|---|---|
| `SendMessage` | `message/send` | `POST /message:send` |
| `SendStreamingMessage` | `message/stream` | `POST /message:stream` |
| `GetTask` | `tasks/get` | `GET /tasks/{id}` |
| `ListTasks` | `tasks/list` | `GET /tasks` |
| `CancelTask` | `tasks/cancel` | `POST /tasks/{id}:cancel` |
| `SubscribeToTask` | `tasks/resubscribe` | `POST /tasks/{id}:subscribe` |
| `CreateTaskPushNotificationConfig` | `tasks/pushNotificationConfig/set` | `POST /tasks/{id}/pushNotificationConfigs` |
| `GetTaskPushNotificationConfig` | `tasks/pushNotificationConfig/get` | `GET /tasks/{id}/pushNotificationConfigs/{config_id}` |
| `ListTaskPushNotificationConfigs` | `tasks/pushNotificationConfig/list` | `GET /tasks/{id}/pushNotificationConfigs` |
| `DeleteTaskPushNotificationConfig` | `tasks/pushNotificationConfig/delete` | `DELETE /tasks/{id}/pushNotificationConfigs/{config_id}` |
| `GetExtendedAgentCard` | `agent/getAuthenticatedExtendedCard` | `GET /extendedAgentCard` |

`ListTasks`, the four push-config verbs, and the refusals of `SubscribeToTask` are answered by Busbar itself from its own task records; every other method is relayed.

### `ListTasks`

An agent's own task list names every caller's tasks under the agent's own ids, and a task id is the whole capability to read or cancel a task, so Busbar never relays `ListTasks`: the agent is never asked and nothing is dialled. Busbar checks the caller's `agent:<id>` grant first (the plane's one scope kind, the same grant every call to the agent asks), and the call is admitted and metered as a call Busbar answers itself: nothing is sent to the agent, so no `a2a.request_bytes` or `a2a.response_bytes` are billed for it. A caller without the grant gets the usual `403`. Busbar then answers from the task records it keeps in the caller's own scope: one record for each task the caller created through Busbar, naming the agent that holds it. Only tasks on the agent the request names are listed. Another caller's tasks, and the agent's own ids for any task, are never in the answer. The parameters are judged after the grant, so a caller without it reads the `403` whatever it asked.

- **What each task carries.** Each task is `{id, contextId, status: {state, timestamp}}`, the id Busbar's own (see [Task ids](#task-ids)). The state is the last one Busbar saw, spelled as the request's protocol version spells it: `TASK_STATE_WORKING` on a v1.0 request (the gRPC line, a request naming an `a2a-version` of 1.x, or the JSON-RPC method spelled `ListTasks`), `working` on a v0.3 one. When Busbar has seen none it is `TASK_STATE_UNSPECIFIED` (v0.3: `unknown`). `contextId` is the task's context as the agent named it (Busbar's id where the agent used its own task id), and `status.timestamp` is when Busbar last saw the state move (RFC 3339, UTC); either is omitted for a task whose record predates them. The answer has no history, status message or artifacts: Busbar keeps none, and `GetTask` returns the full task. A record from an earlier build that holds no agent's id for its task is not listed, since nothing can be done with that task (`GetTask` reads it as `TaskNotFound`).
- **Paging.** Tasks are sorted by status timestamp, most recently moved first (A2A 3.1.4), the id breaking a tie; a task with no recorded time sorts last. `pageSize` is 1 to 100 (default 50); any other value is refused with `INVALID_PARAMS` (-32602). `nextPageToken` resumes after the last task of the page, and is empty on the last page; the token is opaque, names only a place in the caller's own list, and grants nothing. A `pageToken` Busbar did not issue is refused with `INVALID_PARAMS`. On the HTTP+JSON line the parameters are the query of `GET /tasks`; on JSON-RPC and gRPC they are the request's `params`.
- **`totalSize`** is the number of matching tasks when that page was read. A terminal task's record expires 300 seconds after Busbar saw it end, so the count can fall between pages.
- **The bound.** If more than 256 tasks are held for this caller **across all agents**, the list is refused with `UNSUPPORTED_OPERATION` (-32004). Busbar refuses rather than answer with a truncated list. The count spans all agents because a task record's key does not name the agent.
- **Filters.** `status` is applied, in either version's spelling; `TASK_STATE_UNSPECIFIED` filters nothing, and a word that names no state is refused with `INVALID_PARAMS`. `historyLength` is satisfied, since no history is returned (one that is not a non-negative integer is refused as malformed). `contextId` keeps only the caller's tasks of that context (an empty one filters nothing; another caller's task is never listed whatever its context). `statusTimestampAfter` (RFC 3339; on the HTTP+JSON line percent-encode `:` and `+`) keeps only tasks whose status moved strictly after it, and a task with no recorded time is not kept; a value that is not a timestamp is refused with `INVALID_PARAMS`. `includeArtifacts` must be a boolean, and is met either way: Busbar keeps no artifacts, so no task of the list carries an `artifacts` member (`GetTask` relays them). A filter is never silently ignored.
- **Anonymous callers.** An anonymous caller's task records are keyed by each task's id, never by a caller (see [Auth is core's](#auth-is-cores-as-on-every-plane)). A list names no task, so it has no caller scope: an anonymous caller's list is empty, and it is never the agent's list.
- **Audit.** Each refused `ListTasks` writes one rejected audit row (`a2a.list_tasks`) before the answer. Each answered list writes one applied row.

This list is not the agent's own list: see [the 1.6.0 upgrade notes](/docs/migration-1.6/#requests-and-callers).

On the HTTP lines a request that names no protocol version is a 0.3 request (A2A 1.0 §3.6.2: an empty `A2A-Version` is 0.3), and a request on A2A 0.3.0's HTTP+JSON routes (`/v1/message:send`, `/v1/tasks/{id}`, ..., §3.2) is a 0.3 request whatever it names. On the JSON-RPC line the method's spelling decides. On the gRPC line a request is a 1.0 request: Busbar serves `lf.a2a.v1`, A2A 1.0's service, only. A2A 0.3.0 did publish a gRPC binding of its own (package `a2a.v1`, other messages); Busbar does not translate it, and a gRPC call that names an `a2a-version` other than 1.x is refused `VersionNotSupported` (`-32009`, gRPC `UNIMPLEMENTED`, "A2A version 0.3 is not served on the gRPC binding"), audited `agent.call` rejected, with nothing asked of core or dialled. A gRPC call that names no version is a 1.0 call. The version metadata key is `a2a-version`.

### Reaching an agent over the binding its card declares

Busbar dials a registered agent at its configured `url`, always, and **speaks to it over the binding and version its verified card declares**, whatever binding and version the caller used. The caller is answered in its own binding and version.

- **What the card declares.** An A2A 1.0 card's `supportedInterfaces[]` (`protocolBinding`, `protocolVersion`), in the card's order. An A2A 0.3 card's `preferredTransport` (JSON-RPC when it names none, as 0.3.0 §5.6 says), then its `additionalInterfaces[].transport`, all at the card's `protocolVersion`. The interfaces' URLs are read for nothing: the address dialled is the operator's `url`, never one a card names, so a card cannot redirect a call.
- **Which card.** Only a card the trust book has just served is read for this: the card a call's look fetched, verified by the pin, sighted and served (or a sighting probe's), and while that verification is reused within `reverify_ttl`, the interfaces it declared. A card that fails verification serves nothing, as ever; nothing here relaxes a check.
- **Which leg.** The caller's own binding and version when the card declares it: the call is relayed as it came. A gRPC call is next served by a JSON-RPC 1.0 interface, the request it composes to (see the gRPC line above). Otherwise the agent's first declared interface that Busbar has a client for. Busbar has clients for JSON-RPC and HTTP+JSON at A2A 0.3 and 1.0, and for gRPC at A2A 1.0 (`lf.a2a.v1`). A2A 0.3.0's own gRPC binding (package `a2a.v1`) is another service; an interface declaring it is never chosen.
- **A card that declares no interface at all** (one from before interfaces were declared) is called on the caller's own binding and version, as it came.
- **A card whose every interface is one Busbar has no client for** is refused `502` with nothing sent for the call: "fronted agent `<name>` cannot be reached: its verified card declares no binding busbar has a client for", audited `agent.call` rejected.

What is mapped, both ways, is the A2A data model the two versions share: the request's params, the message (A2A 0.3 `kind`-tagged parts with `user`/`agent` roles, A2A 1.0 one-of parts with `ROLE_USER`/`ROLE_AGENT`), the task, its status and state (`working` and `TASK_STATE_WORKING` are one state), artifacts, the two update events (0.3's `final` is stated where an agent left it out), `blocking` and `returnImmediately`, and the A2A errors of §5.4, by code, `ErrorInfo.reason` or gRPC status. A member the target version does not carry is not sent. On HTTP+JSON the task is named in the route, as each version spells it; on gRPC the call is the `lf.a2a.v1` protobuf message over core's gRPC carrier, so a gRPC-only agent needs the `grpc` transport installed. A call carries the `A2A-Version` of the leg it is sent on. Task ids are Busbar's on the caller's side and the agent's on the agent's side, exactly as on the caller's own leg ([Task ids](#task-ids)), and `a2a.request_bytes` and `a2a.response_bytes` are what the agent was sent and answered on its own leg.

### Response staging limits

Busbar retains at most **16 MiB per response unit** while translating an agent's answer or rewriting task ids. A unit is a whole unary JSON body, one SSE event including its framing, or one gRPC protobuf payload (the five framing bytes are additional). Complete stream events are drained before more input is staged, so the limit is independent of upstream piece boundaries and does not cap the stream's total bytes. A unit that exceeds the bound ends the answer with `InvalidAgentResponse`; further pieces are ignored. Translation may expand a unit's output. Core's plugin output and transport limits apply separately and can reject output below this staging ceiling.

### What Busbar publishes

Busbar's own card advertises every binding the plane serves at its mount — `JSONRPC`, `HTTP+JSON`, `GRPC` — and the gRPC entry's address is the authority of `public_url`. A *fronted agent's* rewritten card advertises **`JSONRPC` only**, because the only thing mounted at `/a2a/agents/{id}` is the JSON-RPC endpoint: an interface entry busbar cannot serve there is dropped, and a card that offers no binding busbar serves there is refused. The rewrite sweeps every URL whose host is the backend's and refuses a card that still names the backend authority afterwards, so the backend endpoint is never published.

### A gRPC-specific limit, stated

The gRPC binding is a typed parse, so a proto field the SDK's conversions do not carry is a field dropped on this binding only.

---

## Authentication and identity

### The audience

The A2A plane's RFC 8707 resource indicator is **`<public_url>/a2a`**, derived rather than configured separately, so the audience a caller reads off the card and the one Busbar checks cannot be edited apart. The metadata document is at `<public_url>/.well-known/oauth-protected-resource/a2a` (`agents_snapshot_spec`). Both `/a2a` and `/lf.a2a.v1.A2AService` are claimed for the plane, so the gRPC leg's tokens are audience-checked too. An opaque bearer — one with no readable claims — is refused, for the reason given in [the MCP guide](/docs/mcp/#what-busbar-issues-and-what-it-does-not).

For translated unary sends, the 1.0 default of waiting is written explicitly as 0.3 `blocking: true`. A 0.3 HTTP+JSON request follows its proto default of non-blocking, translated as `returnImmediately: true` in 1.0 and `blocking: false` on the 0.3 JSON-RPC binding. Omitted 0.3 JSON-RPC `blocking` has no default in its schema and is left unspecified. Explicit flags are inverted between versions.

### The scheme Busbar advertises

Each rewritten fronted-agent card advertises **`busbarA2aInbound`**, a `Bearer` scheme on the `authorization` header, in that card's protocol-version shape. The backend's own security schemes and requirements are replaced. The public gateway card is served without authentication and advertises no security scheme; it names no fronted agents. See [card.rs](../plane-agents/src/card.rs) and [fronted.rs](../plane-agents/src/fronted.rs).

### What Busbar signs, and what it does not

**Rewritten fronted-agent cards are signed after the rewrite**, over the published document. The vendor's own `signatures` member is **dropped**: a signature over a document Busbar has changed would not verify. The public gateway card is built at open and served unsigned, including when the host has a signing key ([card.rs](../plane-agents/src/card.rs), `own`; [session.rs](../plane-agents/src/session.rs), the `CARD_ROOT` request branch).

The plane holds no signing key: it reaches the host's signing service, under the domain `a2a/agent-card-signing/v1`, with a `kid` prefixed `busbar-a2a-card-`, and the JWS header names `EdDSA`. A rewritten fronted-agent card is served unsigned when the host reports **no** signing key; a key that will not sign refuses that card. This signing behavior does not apply to the unsigned public gateway card.

**There is no message-level signing of outbound requests.** The only other signature Busbar makes on this plane is the per-task push-callback token, which authenticates a backend calling *in*.

### What Busbar verifies

A fetched card is verified against the operator's out-of-band root before its fingerprint is taken; a failed verification is recorded as a failed sighting, which derives an error state and serves nothing. **`unpinned` is registrable and never approvable** — there is no root, so there is nothing to approve. There is no knob that slows detection or delays a demotion; only recovery is held (`recovery_backoff:`). A stale card is re-verified **on the call** — see [Tool and agent trust](/docs/tool-and-agent-trust/).

---

## What a caller can see and call

One scope kind gates this plane:

| Scope kind | Grants |
|---|---|
| `agent` | may this key reach fronted agent X |

```yaml
allowed_scopes:
  - { kind: agent, value: planner }
```

### The two cards

**The public card** at `/.well-known/agent-card.json` is unauthenticated and therefore carries **no enumeration of fronted agents** — it cannot ask who is asking.

Fronted cards also publish extended-card support as false (1.0 `capabilities.extendedAgentCard`, 0.3 `supportsAuthenticatedExtendedCard`); other backend capability data is preserved. The public card declares `extendedAgentCard: false`. A2A 1.0 extended-card requests return `UnsupportedOperation` (`-32004`, HTTP 400, gRPC `UNIMPLEMENTED`), as required by §3.3.4. The legacy 0.3 method and `/v1/card` route retain `AuthenticatedExtendedCardNotConfigured` (`-32007`, HTTP 400). In 1.0, `ExtendedAgentCardNotConfigured` remains distinct: it describes an agent that advertises support but has no extended card configured.

### Resolving an agent at the plane endpoint

A `POST /a2a` names no agent, so Busbar resolves one from **this caller's grants**: exactly one reachable entry is dispatched to; several are refused, naming them, telling the caller to address `/a2a/agents/{id}`.

### The error vocabulary

Every refusal on this plane is a JSON-RPC error whose HTTP status is the one A2A §5.4 binds to it, rather than `200`. `data` is a ProtoJSON **array** carrying a `google.rpc.ErrorInfo` with `domain: "a2a-protocol.org"` and the specification's `reason` token for the A2A-specific codes. On the gRPC line the error ends the call with a status and the `ErrorInfo` in its details.

| Error | Code | HTTP | `reason` |
|---|---|---|---|
| `TaskNotFound` | `-32001` | 404 | `TASK_NOT_FOUND` |
| `TaskNotCancelable` | `-32002` | 409 | `TASK_NOT_CANCELABLE` |
| `PushNotificationNotSupported` | `-32003` | 400 | `PUSH_NOTIFICATION_NOT_SUPPORTED` |
| `UnsupportedOperation` | `-32004` | 400 | `UNSUPPORTED_OPERATION` |
| `ContentTypeNotSupported` | `-32005` | 415 | `CONTENT_TYPE_NOT_SUPPORTED` |
| `InvalidAgentResponse` | `-32006` | 502 | `INVALID_AGENT_RESPONSE` |
| `ExtendedAgentCardNotConfigured` | `-32007` | 400 | `EXTENDED_AGENT_CARD_NOT_CONFIGURED` |
| `ExtensionSupportRequired` | `-32008` | 400 | `EXTENSION_SUPPORT_REQUIRED` |
| `VersionNotSupported` | `-32009` | 400 | `VERSION_NOT_SUPPORTED` |
| `InvalidRequest` | `-32600` | 400 | — |
| `MethodNotFound` | `-32601` | 404 | — |
| `InvalidParams` | `-32602` | 400 | — |
| `Internal` | `-32603` | 500 | — |
| `Parse` | `-32700` | 400 | — |

`TaskNotFound` is Busbar's own word for a task this caller does not hold: every local verb, and every relayed request addressed to a task (a task verb, or a message whose `taskId` names one), answers `404`, `-32001`, "no task with that id is open for this caller", and relays nothing. Another caller's task, a retired one and one that never existed read alike, so the refusal is no existence oracle. A `CancelTask` of a task Busbar holds as terminal answers `409`, `-32002`, from Busbar's own row. Busbar's own refusals of work it will not do for you are rendered as `UnsupportedOperation` with the reason in the message.

---

## Tasks

### States and legal transitions

Eight states: `submitted`, `working`, `input-required`, `auth-required`, `completed`, `failed`, `canceled`, `rejected`. The last four are terminal; `input-required` and `auth-required` are *interrupted* — paused awaiting the caller, and the rows the durable store exists for.

`can_transition_to` is total over the pair rather than a set of guards at call sites, so the combination nobody thought about is refused by default:

| From | Legal `to` |
|---|---|
| `submitted` | anything except itself |
| `working` | anything except itself and `submitted` — **never back to `submitted`** |
| `input-required` | `working`, `auth-required`, and the four terminals |
| `auth-required` | `working`, `input-required`, and the four terminals |
| any terminal | **nothing, including itself** |

A repeated `completed` is refused because it is the shape of a duplicate delivery. An unknown state token from the store **fails closed**: a row this binary cannot classify as terminal or interrupted is refused rather than guessed at, because "unknown means terminal" is the guess that deletes a live task on a downgrade.

### Task ids

A fresh task's id is Busbar's own: **16 bytes from the host's random service, written as 22 characters of unpadded base64url** (RFC 4648 section 5). It names nothing: not the agent the caller addressed, not the pool member the walk placed it on, and not the agent's own id for the task, which never reaches a caller. A host whose randomness fails refuses the request `503` ("the task could not be recorded"); no other id is ever made up. No new id is minted when the request names a task the caller holds (in its `params`, or its message's `taskId`), or when its `contextId` names one of the caller's interrupted tasks on that agent — the newest such task moves back to `working` instead.

The agent's answer leaves under Busbar's identity: the far end's own task id is read first, then every task-id slot of the answer (the task's id, each `taskId`, its status message and its history) is written as Busbar's id, and a `contextId` equal to the far end's task id becomes Busbar's id too. A `referenceTaskIds` entry naming this task is translated; any other reference is dropped, in both directions, so neither side's ids cross. A JSON answer is held back until whole, a stream is rewritten one event at a time, and the JSON-RPC envelope's `id`, error objects and part content are left as the agent wrote them. A later request naming Busbar's id is sent on with the far end's id spliced in, every other byte as the caller wrote it.

The map from Busbar's task id to the far end's is **kept in the task's own record, in the caller's scope** (the agent that holds the task, the last state seen, the agent's id for it), so it survives a restart and the plane holds no map in memory. Every lookup goes through the caller's own scoped read, so an id only translates for a task that caller holds.

### Durability and on-demand integrity checks

Tasks are caller-scoped host records: a `task/<id>` record holds the last state and the agent's task id, and `task_event/<id>` is a separate hash chain. Each request reads its own task record. Every write of a task first claims the next sequence of its chain, so concurrent writers cannot interleave. Push configurations and webhook credentials are held in this plane instance's memory and do not survive a restart.

A fresh task is submitted and its dispatch recorded before the hop; a task that cannot be recorded refuses the request `503`, `-32603`, "the task could not be recorded". Concurrent state observations use a conditional record commit; only accepted observations are appended to the task's event chain ([session.rs](../plane-agents/src/session.rs), `flush_states` and `state_committed`).

Opening the plane does **not** scan or verify stored tasks. Integrity checking is an explicit operator request: `GET /api/v1/admin/health`, the plane's declared `health` operation. It lists at most 256 task records in the requesting subject's caller scope, then pages their chains through core's verified chain reader. Its report names `chain_breaks` and `unread`, and `truncated` indicates that the listing reached its bound. A break never deletes a task. A report for one subject does not establish integrity for other callers' records ([health.rs](../plane-agents/src/health.rs); [admin_openapi.json](../plane-agents/src/admin_openapi.json)).

The old startup-restore diagnostics `2030`, `7024` and `7025` remain catalogue identifiers; do not rely on them as automatic restart integrity checks. Read the health report explicitly.

### Retention

A task observed in a terminal state is written with a **300-second host record TTL**; active task records use TTL zero (no expiry). These are task-record settings, not a promise that the event chain or a push configuration shares the same storage lifetime ([task.rs](../plane-agents/src/task.rs), `ttl_for`; [session.rs](../plane-agents/src/session.rs), `flush_states`).

The retention contract remains:

- at most **4096** terminal tasks are kept; past that the oldest go first, whatever their age;
- **an active task — working or interrupted — is never touched**, however long it has been idle. Live tasks are bounded at admission by the kernel instead.

There is no 32-task submission sweep in this implementation. Completion bookkeeping runs when a terminal state is recorded ([session.rs](../plane-agents/src/session.rs), `keep_finished`).

---

## Push notifications

A caller registers a push-notification config with the push-config verbs (`tasks/pushNotificationConfig/set` and `CreateTaskPushNotificationConfig`, `POST /tasks/{id}/pushNotificationConfigs`, and the gRPC method) on a task Busbar holds as live, that the caller created, and whose agent has named it; it expects a callback when its task moves. Busbar holds exactly **one config per task**: a second set replaces the first, and its token. A config set inline on a message (`configuration.pushNotificationConfig`) is not taken: the message is refused with `PushNotificationNotSupported`, never relayed, and the caller sets the config once the task exists.

**What Busbar holds.** The config — the callback URL, the A2A version it was registered under (which decides the notification's shape), and, if the caller gave one, its `authentication` credential — is held in the instance's memory for the task's agent, from the set until the task ends or the config is deleted. A read verb answers `id` and `url` only and never echoes the credential. Because it is memory, **a restart or a reload forgets every config and refuses every earlier token**, and another replica holds its own: the caller sets the config again. The credential type has no `Display` and a redacted `Debug`; it reaches no log line, error text, record or agent, only the delivery's `Authorization` header.

A config's `authentication` must name a `scheme` (an HTTP authentication scheme token such as `Bearer`), or `schemes[0]`; its `credentials` must be bytes an HTTP header can carry. A config `token` is refused with `UnsupportedOperation`: there is no header or body member a delivery would put it in. A config `id` is 1 to 128 letters, digits, `-`, `.`, `_` or `~`; without one the config's id is Busbar's task id.

**The callback floor.** A callback URL is judged when it is registered and again for every delivery, by the host's destination judge — the one check every outbound connection passes — with private reach refused whatever the deployment's private-address setting, and core's push queue judges every connection it opens once more. **The callback must be `https`**: any other scheme is refused by its scheme, before its host is judged, whatever the judge answers, and no setting relaxes it. The words a refused callback gets (`push.rs`, `Callback::refusal`):

- a scheme other than **https** — "a callback carries task metadata off-box and must be https";
- a URL with no host, or one carrying a userinfo, is malformed;
- an alternate IPv4 encoding of the host is refused;
- a host that resolves to no addresses — "nothing was checked, so nothing is allowed";
- an internal or metadata address.

**Busbar's own callback at the agent.** Busbar does not hand the caller's URL or credential to the backend. When a set is taken, Busbar registers its own callback with the agent, `<public_url>/a2a/push`, under config id `busbar-<agent's task id>`, with `authentication: {scheme: Bearer, credentials: <token>}` (v0.3: `schemes: [Bearer]`), on the binding and version the agent's verified card declares (the caller's own when the card declares it), once the trust book serves the agent's card. The registration is best effort, never changes the caller's answer, and bills nothing. With a mounted HTTP `public_url`, Busbar's card says `pushNotifications: false` and every push-config verb returns `PushNotificationNotSupported` before task lookup or config storage. No config is held; configure an HTTPS `public_url` to serve these operations ([session.rs](../plane-agents/src/session.rs), `push_unsupported`). A delete forgets the config and its token, so the agent's registration is inert; get and list are answered from Busbar's registration and never reach the agent.

**The callback token.** The token is `<agent's task id>.<64 lower-case hex>`: the first 32 bytes of the host signing service's signature over the domain `busbar-a2a-push-token\0` followed by Busbar's task id, which never leaves Busbar. The plane never holds the key: the host signs once, at the set, and the plane keeps the token's signature bytes for the task's life and compares a presented token against them in constant time, so a wrong token costs no host call. At most **4096** configs are held per instance; past that a set is refused (`503`) until a task ends.

**Busbar's callback endpoint** (`POST /a2a/push`) takes no Busbar key. The backend presents the token as `Authorization: Bearer <token>`. In order, each step a refusal that costs nothing further:

| Condition | Answer |
|---|---|
| no token, a token this instance did not mint (another task's, a forged signature), or a task that has ended or was deleted | `401` |
| the task's push-volume budget is spent: more than **60** pushes in its fixed **60-second** window | `429`, `Retry-After: 60` |
| body over **64 KiB** | `413` |
| body not JSON | `400` |
| otherwise | `202` with an empty body |

Every `401` carries the one sentence "this endpoint is addressed by the push token busbar registered with the agent", so existence is never revealed. Refusals are `{"error":{"message":…}}`, not a JSON-RPC error body.

**The token's lifetime is the task's.** It is a capability for one task, not a one-time nonce: a backend reports `working`, then `input-required`, then `completed` with the same token. The report that moves the task to a terminal state is the last one it authorises: the token is forgotten once that report is taken, and it is also forgotten whenever the task ends any other way (a relayed answer, a cancel) or the config is deleted. An active task's token is never retired for idling.

**What a push moves.** The reported state goes through the transition rule: a terminal state is left by nothing, a state is not re-entered, and nothing goes back to `submitted`. A push that reports no state this build can read, the state the task already holds, a move the rule refuses, or a task other than the token's is `202` and moves nothing, so the backend does not retry-loop. **Nothing from the pushed body reaches the caller's webhook**: the onward delivery is composed from Busbar's own task id and the state.

**The onward delivery** is shaped by the version the config was registered under, always with Busbar's ids:

```json
{ "task": { "id": "…", "status": { "state": "TASK_STATE_COMPLETED", "timestamp": "2026-02-14T00:00:00Z" } } }
```

That is v1.0: a `StreamResponse` with the task under `"task"` and the ProtoJSON state token. A v0.3 config gets the `Task` object itself, `"kind": "task"` and the lower-case state word. `status.timestamp` is RFC 3339.

**Delivery.** A move the caller's callback still passes the judge for is stated once, as one core `PUSH` (POST, JSON, the caller's credential as `Authorization: <scheme> <credentials>`, attached only after the judge has passed); a refused callback queues nothing. Core's durable push queue delivers it through the connector's guarded fetch, which judges every connection again, follows no redirect, and counts a `2xx` as success; the plane opens no socket and never re-sends. A failed delivery is retried by core's push retry policy: **at most three attempts in all**, 250 ms then 500 ms apart with up to 20% jitter added, and only for a transport error, a `5xx` or a `429`; any other answer (a `4xx`, a redirect) or a refused destination ends the delivery at once. Delivery is best-effort: a failure never touches the task.

**Which certificates a delivery trusts.** Without `agents.push.ca`, a delivery verifies the webhook's certificate chain and name against the public roots. With it, every delivery of this plane instance trusts **only** that CA: the webhook's certificate must chain to it, and the public roots are not trusted beside it, so a publicly-trusted certificate that does not chain to the CA is refused. `agents.push` is a reserved section-level key beside `agents.hooks` and `agents.upstream_credentials`, holding exactly `ca:` (PEM text; any other key or shape is refused). Core reads the PEM where it reads every operator CA (the plane sees a handle only), names it on each queued push, and keeps it with the queued delivery. The destination guard judges the webhook the same way with or without it. Pinned delivery rides core's production push fetch, which is being built (PUSH-DELIVERY).

**Each delivery's outcome is audited.** Every push names busbar's own task id as its reference. When it leaves core's queue, core writes one row to its audit chain: `plane_push_delivered`, `plane_push_refused` (a non-retryable answer or a refused destination), `plane_push_failed` (the last allowed attempt failed) or `plane_push_expired`, with resource `<instance>/<task id>`, never the callback URL or its credential. Core then hands the outcome back to the plane (`admin(ADMIN_PUSH_OUTCOME)`). Chaining it into the task's own provenance is not done in this build: that chain is held in the calling caller's scope, and an outcome carries none.

---

## What a tripped agent returns

The circuit breaker runs on every plane, and a registered A2A agent is a cell on the same breaker a model lane sits on. See [Circuit breaker](/docs/circuit-breaker/) for the state machine.

**These cells refuse on a trip and nothing less.** The plane declares `bench_below_trip_threshold: false` (its `declares.json` in GetBusbar/busbar-plane-a2a): one transient failure below the trip threshold never benches an agent's cell. An upstream's own `Retry-After` is still honoured. A failover pool's `breaker:` block, where its `agents.pools` entry states one, is read for an A2A pool exactly as for any other; otherwise the built-in defaults apply.

A tripped agent answers **HTTP `503`** with a `Retry-After` and a JSON-RPC error. **A fresh submission the open breaker refused before the socket is opened and ended `rejected`, not `failed`**, and the refusal names its task id as a `google.rpc.ResourceInfo` in `error.data` (`resourceType: "a2a.busbar/task"`, `about_task`). The task id rides there rather than as a `taskId` member of the error object, because JSON-RPC 2.0 §5 admits only `code`, `message` and `data`. `failed` means *we tried and it broke*; `rejected` means *we did not accept this work*, which is what a breaker refusing to start a call has done. The calling agent decides whether and when to retry.

**An addressed task is different.** A verb naming an existing task does not end it: that task exists at exactly one backend, and the row keeps its last-known state.

For a member of an `agents.pools` failover pool, a fresh submission is placed by the pool's walk, so a tripped member is not by itself what produces a `rejected` task.

---

## Observability

The plane declares the byte usage classes `a2a.request_bytes` and `a2a.response_bytes`; it does not declare custom push-drop counters ([lib.rs](../plane-agents/src/lib.rs), `Describe`). The names `busbar_a2a_push_notifications_dropped_total` and `busbar_a2a_push_outcomes_unfiled_total` are not emitted by this implementation and must not be used as evidence that no delivery was dropped.

Requests use the host's shared plane request metrics. For push delivery, inspect core's `plane_push_delivered`, `plane_push_refused`, `plane_push_failed` and `plane_push_expired` audit outcomes described under [Push notifications](#push-notifications). The plane queues delivery with a `PUSH` intent; it maintains no notification queue or owed-outcome metric book of its own ([push.rs](../plane-agents/src/push.rs), `Onward::put`).

**Diagnostics.** The plane declares nineteen catalogue codes (its own `docs/diagnostics.json` holds each code's meaning and action):

| Code | Slug |
|---|---|
| `BUSBAR-busbar-plane-agents-2030` | `a2a-task-chain-verify-failed` |
| `BUSBAR-busbar-plane-agents-7003` | `a2a-pool-not-interchangeable` |
| `BUSBAR-busbar-plane-agents-7013` | `a2a-outbound-cred-unleased` |
| `BUSBAR-busbar-plane-agents-7018` | `a2a-relayed-stream-refused` |
| `BUSBAR-busbar-plane-agents-7020` | `a2a-relayed-outcome-unrecorded` |
| `BUSBAR-busbar-plane-agents-7021` | `a2a-relayed-submission-failed` |
| `BUSBAR-busbar-plane-agents-7023` | `a2a-failure-unrecorded` |
| `BUSBAR-busbar-plane-agents-7024` | `a2a-task-rows-unreadable` |
| `BUSBAR-busbar-plane-agents-7025` | `a2a-task-state-unread` |
| `BUSBAR-busbar-plane-agents-7031` | `a2a-split-record-unread` |
| `BUSBAR-busbar-plane-agents-7032` | `a2a-split-record-stray-parts` |
| `BUSBAR-busbar-plane-agents-7040` | `a2a-backend-task-id-unheld` |
| `BUSBAR-busbar-plane-agents-7041` | `a2a-relay-endpoint-refused` |
| `BUSBAR-busbar-plane-agents-7042` | `a2a-trust-sighting-unrecorded` |
| `BUSBAR-busbar-plane-agents-7044` | `a2a-card-record-unread` |
| `BUSBAR-busbar-plane-agents-7045` | `a2a-hook-rewrite-not-applied` |
| `BUSBAR-busbar-plane-agents-7046` | `a2a-hook-rewrite-unreadable` |
| `BUSBAR-busbar-plane-agents-7050` | `a2a-push-check-unavailable` |
| `BUSBAR-busbar-plane-agents-7104` | `plane-sse-frame-not-utf8` |

Codes the plane no longer raises stay reserved in its catalogue and are never reissued to another meaning.

---

## Governance

**Every admitted unit leaves an audit row**, action `agent.call`, resource `agent:<agent_id>`: `applied` when the unit was served (its hop left the plane, or the plane answered it), rejected when it was refused after its admission — a gate, a budget, a breaker, a hop that never left.

**Billing.** The plane reports units and never a price: a hop's moved bytes, and a fee unit, `per_request`, reported `1` once the unit is served, so a unit refused before that has its fee refunded. Verbs Busbar answers itself (`ListTasks`, the push-config verbs) are metered against the agent they named. The task store records no charge: a charge, an audit row, a breaker verdict and an outbound credential are the kernel's.

**Hooks** attach as `agents.hooks:` ∪ `agents.<agent>.hooks:`. The plane's tail declares its hooks gated. Busbar runs an agent's rewrites first, then its gates, so a gate screens what would be sent to the agent, never the caller's original: the projected `{tool, arguments}` (the method as the target, `params` as the arguments), and the message parts for a gate granted `prompt`. A veto is answered at the hook's own status. A hook that fails, or a rewrite the plane cannot apply to the message, follows that hook's `on_error`: `reject` refuses the call, any other lets it go on unchanged. A `prompt: rw` hook that names no `on_error` gets `reject`.

**The per-task provenance chain** is one hash chain per task, kept and verified by the host. Each event carries `ts`, `kind`, `context_id`, `principal`, `agent_id` and `state`, each length-prefixed so no byte can cross a field boundary unseen; the host frames the previous hash, the chain's scope and the sequence ahead of them. `request_id` is not chained. Event kinds include `task.submitted`, `task.delegated`, `task.artifact`, the state moves, and the three push kinds above. The claim is **tamper-evidence, not tamper-prevention**: the caller-scoped health read reports breaks while keeping task rows.

**Egress is gated by the caller's grant.** A hop reaches an agent only when the caller's key holds the `agent:<id>` grant for that agent; Busbar does not spend its own credential on behalf of a caller that is not itself authorised for the backend agent. `egress_scopes:` is refused in canonical registrations; a non-empty legacy list is refused during migration.

---

## Operator surfaces

| Operation | What it does |
|---|---|
| `POST /api/v1/admin/agents/{name}/connect` | Fetches and verifies the registered agent's card and records its sighting. It approves nothing. Returns `agent`, `fingerprint`, `state`, `pin_mechanism`, `approvable`, `failure` and a `card` summary (`name`, `version`, `protocolVersion`, `url`). A verification failure is a `200` with `state: error` and a reason in `failure`. |
| `POST /api/v1/admin/agents/{name}/approve` | Core's trust operation accepts `{"fingerprint":"…"}` for the sighting reported by `connect`. It compares the reviewed fingerprint with the current trust-book sighting, without fetching the card again. A stale fingerprint returns `409 reviewed_digest_stale`. |

These operations are served at the absolute admin paths above. `connect` deliberately does not approve: adopting a sighting is a separate operator act. `unpinned` cannot be approved.

---

## Conformance

Busbar's A2A claims are checked by the official A2A TCK (the publisher's own conformance suite, pinned), driven from the plane's own repository, GetBusbar/busbar-plane-a2a, against a Busbar binary with the plane dropped in. The suite and its driver live and run there, in that repository's CI; this repository does not carry them.

The subject is booted on loopback rather than against a deployed URL, with a signing key generated by `busbar --generate-signing-key` and one audience-correct token: Busbar's A2A mount refuses any credential whose audience is not exactly `<public_url>/a2a`, and an opaque API key is refused outright, so there is no "just use an API key" path.

**Stated gaps, worth knowing before you read a number:** the delegating direction is exercised only as far as the suite drives it, and a *fronted agent's* card advertises `JSONRPC` only, because `/a2a/agents/{id}` mounts a JSON-RPC endpoint and nothing else.
